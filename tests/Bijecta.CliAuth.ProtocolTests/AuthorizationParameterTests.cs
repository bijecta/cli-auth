using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.ProtocolTests;

// Request options reach the wire: authorization, device authorization, device token, and refresh requests.
public sealed class AuthorizationParameterTests
{
    private const string Audience = "https://api.example.test";
    private const string Claims = "{\"id_token\":{}}";
    private static readonly string[] NewKeys = ["acr_values", "max_age", "claims", "audience"];

    private static OidcProfile Profile(bool defaults = true)
    {
        var settings = new CliAuthProfileSettings
        {
            Issuer = BrowserFixture.Issuer,
            ClientId = BrowserFixture.ClientId,
            Scopes = ["profile"],
            AcrValues = defaults ? ["a", "b"] : null,
            MaxAgeSeconds = defaults ? 300 : null,
            ClaimsRequest = defaults ? Claims : null
        };
        if (defaults)
        {
            settings.AdditionalAuthorizationParameters["audience"] = Audience;
        }

        return ProfileDefinition.Validate("protocol-tests", "work", settings, PersistenceMode.MemoryOnly);
    }

    // A fixture whose ID tokens satisfy the profile's requested acr and max_age.
    private static BrowserFixture Satisfying(string acr = "a", bool device = false) => new()
    {
        Acr = acr,
        AuthTime = new DateTimeOffset(2031, 1, 1, 0, 0, 0, TimeSpan.Zero),
        Device = device
    };

    [Fact]
    public async Task BrowserLoginSendsProfileDefaults()
    {
        using var f = Satisfying();
        await f.Auth(profile: Profile()).LoginAsync("work", new LoginOptions(), TestContext.Current.CancellationToken);
        Assert.Equal("a b", f.Front!["acr_values"]);
        Assert.Equal("300", f.Front["max_age"]);
        Assert.Equal(Claims, f.Front["claims"]);
        Assert.Equal(Audience, f.Front["audience"]);
    }

    [Fact]
    public async Task LoginOptionsReplaceProfileDefaults()
    {
        using var f = Satisfying("c");
        await f.Auth(profile: Profile()).LoginAsync("work", new LoginOptions(acrValues: ["c"]), TestContext.Current.CancellationToken);
        Assert.Equal("c", f.Front!["acr_values"]);
        Assert.Equal("300", f.Front["max_age"]);
        Assert.Equal(Claims, f.Front["claims"]);

        await f.Auth(profile: Profile()).LoginAsync("work",
            new LoginOptions(acrValues: [], maxAge: TimeSpan.Zero, claimsRequest: "{}"), TestContext.Current.CancellationToken);
        Assert.False(f.Front.ContainsKey("acr_values"));
        Assert.Equal("0", f.Front["max_age"]);
        Assert.Equal("{}", f.Front["claims"]);
        Assert.Equal(Audience, f.Front["audience"]);
    }

    [Fact(Timeout = 15_000)]
    public async Task DeviceLoginSendsParametersOnDeviceRequest()
    {
        using var f = Satisfying(device: true);
        var login = f.Auth(profile: Profile()).LoginAsync("work",
            new LoginOptions(LoginFlow.Device, (_, _) => Task.CompletedTask, claimsRequest: "{}"), TestContext.Current.CancellationToken);
        await f.Time.AdvanceDelayAsync(5, TestContext.Current.CancellationToken);
        await login;
        Assert.Equal("a b", f.DeviceRequest!["acr_values"]);
        Assert.Equal("300", f.DeviceRequest["max_age"]);
        Assert.Equal("{}", f.DeviceRequest["claims"]);
        Assert.Equal(Audience, f.DeviceRequest["audience"]);
        Assert.Equal(Audience, f.Exchange!["audience"]);
        Assert.Equal(["audience", "client_id", "device_code", "grant_type"], f.Exchange.Keys.Order().ToArray());
    }

    [Fact]
    public async Task RefreshSendsAdditionalParametersOnly()
    {
        using var f = new BrowserFixture();
        var profile = Profile();
        var now = f.Time.GetUtcNow();
        await f.Store.WriteAsync(SessionKey.ForProfile(profile), new StoredSession(4, Guid.NewGuid(), SessionLifecycleState.Active,
            new AccessToken("stored-access", now.AddSeconds(30), profile.Scopes), "stored-refresh", new Uri(BrowserFixture.Issuer),
            BrowserFixture.ClientId, "test-subject"), TestContext.Current.CancellationToken);
        await f.Auth(profile: profile).GetAccessTokenAsync("work", TestContext.Current.CancellationToken);
        Assert.Equal("refresh_token", f.Exchange!["grant_type"]);
        Assert.Equal(Audience, f.Exchange["audience"]);
        Assert.False(f.Exchange.ContainsKey("acr_values"));
        Assert.False(f.Exchange.ContainsKey("max_age"));
        Assert.False(f.Exchange.ContainsKey("claims"));
    }

    [Fact(Timeout = 15_000)]
    public async Task NoOptionsSendsNoNewParameters()
    {
        using var f = new BrowserFixture();
        await f.Auth(profile: Profile(defaults: false)).LoginAsync("work", new LoginOptions(), TestContext.Current.CancellationToken);
        Assert.All(NewKeys, key => Assert.False(f.Front!.ContainsKey(key)));
        Assert.All(NewKeys, key => Assert.False(f.Exchange!.ContainsKey(key)));

        using var d = new BrowserFixture { Device = true };
        var login = d.Auth(profile: Profile(defaults: false)).LoginAsync("work",
            new LoginOptions(LoginFlow.Device, (_, _) => Task.CompletedTask), TestContext.Current.CancellationToken);
        await d.Time.AdvanceDelayAsync(5, TestContext.Current.CancellationToken);
        await login;
        Assert.All(NewKeys, key => Assert.False(d.DeviceRequest!.ContainsKey(key)));
        Assert.All(NewKeys, key => Assert.False(d.Exchange!.ContainsKey(key)));
    }
}
