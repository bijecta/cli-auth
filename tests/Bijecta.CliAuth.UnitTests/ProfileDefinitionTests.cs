using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.UnitTests;

public sealed class ProfileDefinitionTests
{
    private const string Issuer = "Profiles:work:Issuer";

    private sealed record Case(Action<CliAuthSettings> Change, string Path, string Problem);

    // Keyed by name and built in code: a lone surrogate does not survive attribute metadata.
    private static readonly Dictionary<string, Case> Cases = new()
    {
        ["HostId null"] = new(s => s.HostId = null, "HostId", ConfigurationProblem.Required),
        ["HostId blank"] = new(s => s.HostId = " ", "HostId", ConfigurationProblem.Identifier),
        ["HostId surrogate"] = new(s => s.HostId = "\ud800", "HostId", ConfigurationProblem.Identifier),
        ["no Profiles"] = new(s => s.Profiles.Clear(), "Profiles", ConfigurationProblem.NoProfiles),
        ["duplicate"] = new(s => s.Profiles["Work"] = Minimal(), "Profiles:Work", ConfigurationProblem.DuplicateProfile),
        ["unsafe name"] = new(s => s.Profiles["bad\nname"] = Minimal(), "Profiles:#2", ConfigurationProblem.Identifier),
        ["long name"] = new(s => s.Profiles[new string('x', 65)] = new(), "Profiles:#2:Issuer", ConfigurationProblem.Required),
        ["null Profile"] = new(s => s.Profiles["work"] = null!, Issuer, ConfigurationProblem.Required),
        ["Issuer null"] = Option(p => p.Issuer = null, "Issuer", ConfigurationProblem.Required),
        ["Issuer text"] = Option(p => p.Issuer = "not a url", "Issuer", ConfigurationProblem.Issuer),
        ["Issuer http"] = Option(p => p.Issuer = "http://id.example.test", "Issuer", ConfigurationProblem.Issuer),
        ["Issuer query"] = Option(p => p.Issuer = "https://id.example.test?q=1", "Issuer", ConfigurationProblem.Issuer),
        ["Issuer localhost"] = Option(p => { p.Issuer = "http://localhost:8080"; p.AllowLoopbackHttp = true; },
            "Issuer", ConfigurationProblem.IssuerOrLoopback),
        ["Issuer text with loopback"] = Option(p => { p.Issuer = "not a url"; p.AllowLoopbackHttp = true; },
            "Issuer", ConfigurationProblem.IssuerOrLoopback),
        ["ClientId null"] = Option(p => p.ClientId = null, "ClientId", ConfigurationProblem.Required),
        ["ClientId blank"] = Option(p => p.ClientId = " ", "ClientId", ConfigurationProblem.Identifier),
        ["Scopes space"] = Option(p => p.Scopes = ["a b"], "Scopes", ConfigurationProblem.Scopes),
        ["Scopes null entry"] = Option(p => p.Scopes = [null!], "Scopes", ConfigurationProblem.Scopes),
        ["port low"] = Option(p => p.CallbackPort = -1, "CallbackPort", ConfigurationProblem.CallbackPort),
        ["port high"] = Option(p => p.CallbackPort = 65536, "CallbackPort", ConfigurationProblem.CallbackPort),
        ["path no slash"] = Option(p => p.CallbackPath = "/callback", "CallbackPath", ConfigurationProblem.CallbackPath),
        ["path double slash"] = Option(p => p.CallbackPath = "//callback/", "CallbackPath", ConfigurationProblem.CallbackPath),
        ["path escape"] = Option(p => p.CallbackPath = "/%2fcallback/", "CallbackPath", ConfigurationProblem.CallbackPath),
        ["path dots"] = Option(p => p.CallbackPath = "/../callback/", "CallbackPath", ConfigurationProblem.CallbackPath),
        ["origin with path"] = Option(p => p.AllowedEndpointOrigins = ["https://x.test/path"],
            "AllowedEndpointOrigins", ConfigurationProblem.Origins),
        ["origin relative"] = Option(p => p.AllowedEndpointOrigins = ["x"], "AllowedEndpointOrigins", ConfigurationProblem.Origins),
        ["origin null entry"] = Option(p => p.AllowedEndpointOrigins = [null!], "AllowedEndpointOrigins", ConfigurationProblem.Origins),
        ["margin low"] = Option(p => p.ExpiryMarginSeconds = -1, "ExpiryMarginSeconds", ConfigurationProblem.ExpiryMargin),
        ["margin high"] = Option(p => p.ExpiryMarginSeconds = 301, "ExpiryMarginSeconds", ConfigurationProblem.ExpiryMargin),
        ["refresh low"] = Option(p => p.RefreshAheadSeconds = 59, "RefreshAheadSeconds", ConfigurationProblem.RefreshAhead),
        ["refresh high"] = Option(p => p.RefreshAheadSeconds = 1801, "RefreshAheadSeconds", ConfigurationProblem.RefreshAhead),
        ["max age low"] = Option(p => p.MaxAgeSeconds = -1, "MaxAgeSeconds", ConfigurationProblem.MaxAge),
        ["max age high"] = Option(p => p.MaxAgeSeconds = 2592001, "MaxAgeSeconds", ConfigurationProblem.MaxAge),
        ["variable empty"] = Option(p => p.AccessTokenEnvironmentVariable = "",
            "AccessTokenEnvironmentVariable", ConfigurationProblem.EnvironmentVariable),
        ["variable equals"] = Option(p => p.AccessTokenEnvironmentVariable = "A=B",
            "AccessTokenEnvironmentVariable", ConfigurationProblem.EnvironmentVariable),
        ["acr space"] = Option(p => p.AcrValues = ["a b"], "AcrValues", ConfigurationProblem.AcrValues),
        ["claims array"] = Option(p => p.ClaimsRequest = "[]", "ClaimsRequest", ConfigurationProblem.ClaimsRequest),
        ["parameter reserved"] = Option(p => p.AdditionalAuthorizationParameters = new() { ["client_id"] = "x" },
            "AdditionalAuthorizationParameters", ConfigurationProblem.Parameters),
        ["parameter blank"] = Option(p => p.AdditionalAuthorizationParameters = new() { ["audience"] = " " },
            "AdditionalAuthorizationParameters", ConfigurationProblem.Parameters),
    };

    public static TheoryData<string> CaseNames => [.. Cases.Keys];

    [Fact]
    public void FillsDefaults()
    {
        var profile = Assert.Single(ProfileDefinition.Validate(Valid(), PersistenceMode.Protected));

        Assert.Equal("my-cli", profile.ApplicationId);
        Assert.Equal("work", profile.ProfileName);
        Assert.Equal("https://id.example.test", profile.Issuer.OriginalString);
        Assert.Equal(PersistenceMode.Protected, profile.Persistence);
        Assert.Equal(TimeSpan.FromSeconds(60), profile.ExpiryMargin);
        Assert.Equal(TimeSpan.FromMinutes(5), profile.RefreshAhead);
        Assert.Equal("127.0.0.1", profile.Callback.Address);
        Assert.Equal(0, profile.Callback.Port);
        Assert.Equal("/callback/", profile.Callback.Path);
        Assert.Equal(["openid"], profile.Scopes);
        Assert.Null(profile.MaxAge);
    }

    [Fact]
    public void EveryOptionReachesTheProfile()
    {
        var profile = Assert.Single(ProfileDefinition.Validate(Full(), PersistenceMode.Plaintext));

        Assert.Equal("my-cli", profile.ApplicationId);
        Assert.Equal("work", profile.ProfileName);
        Assert.Equal("http://127.0.0.1:8080/Realm", profile.Issuer.OriginalString);
        Assert.Equal("client", profile.ClientId);
        Assert.Equal(["api.read", "openid"], profile.Scopes);
        Assert.Equal(PersistenceMode.Plaintext, profile.Persistence);
        Assert.Equal(7777, profile.Callback.Port);
        Assert.Equal("/done/", profile.Callback.Path);
        Assert.True(profile.AllowLoopbackHttp);
        Assert.Equal("https://api.example.test", Assert.Single(profile.AllowedEndpointOrigins).GetLeftPart(UriPartial.Authority));
        Assert.Equal(TimeSpan.FromSeconds(30), profile.ExpiryMargin);
        Assert.Equal(TimeSpan.FromSeconds(600), profile.RefreshAhead);
        Assert.Equal("MY_TOKEN", profile.AccessTokenEnvironmentVariable);
        Assert.Equal(["urn:mfa"], profile.AcrValues);
        Assert.Equal(TimeSpan.FromSeconds(900), profile.MaxAge);
        Assert.Equal("{\"id_token\":{}}", profile.ClaimsRequest);
        Assert.Equal([new("audience", "https://api.example")], profile.AdditionalAuthorizationParameters);
    }

    [Theory]
    [MemberData(nameof(CaseNames))]
    public void NamesTheOptionAtFault(string name)
    {
        var (change, path, problem) = Cases[name];
        var settings = Valid();
        change(settings);

        AssertOption(path, problem, settings);
    }

    [Fact]
    public void OneProfileCanBeValidatedAlone()
    {
        var profile = ProfileDefinition.Validate("my-cli", "work", Minimal(), PersistenceMode.Protected);

        Assert.Equal("my-cli", profile.ApplicationId);
        Assert.Equal("work", profile.ProfileName);
        var error = Assert.Throws<CliAuthException>(
            () => ProfileDefinition.Validate("my-cli", "work", new(), PersistenceMode.Protected));
        Assert.Equal(Issuer, error.ConfigurationPath);
    }

    [Fact]
    public void MissingSettingsAreAMissingHostId() => AssertOption("HostId", ConfigurationProblem.Required, null);

    [Fact]
    public void AnUndefinedPersistenceHasNoPath()
    {
        var error = Assert.Throws<CliAuthException>(() => ProfileDefinition.Validate(Valid(), (PersistenceMode)99));

        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
        Assert.Null(error.ConfigurationPath);
    }

    [Fact]
    public void NeverRepeatsAValue()
    {
        const string marker = "marker value\n";
        Action<CliAuthSettings>[] changes =
        [
            s => s.HostId = marker,
            s => s.Profiles[marker] = Minimal(),
            s => s.Profiles["work"].Issuer = marker,
            s => s.Profiles["work"].ClientId = marker,
            s => s.Profiles["work"].Scopes = [marker],
            s => s.Profiles["work"].CallbackPath = marker,
            s => s.Profiles["work"].AllowedEndpointOrigins = [marker],
            s => s.Profiles["work"].AccessTokenEnvironmentVariable = marker,
            s => s.Profiles["work"].AcrValues = [marker],
            s => s.Profiles["work"].ClaimsRequest = marker,
            s => s.Profiles["work"].AdditionalAuthorizationParameters = new() { ["audience"] = marker },
            s => s.Profiles["work"].AdditionalAuthorizationParameters = new() { [marker] = "x" },
        ];

        foreach (var change in changes)
        {
            var settings = Valid();
            change(settings);

            var error = Assert.Throws<CliAuthException>(
                () => ProfileDefinition.Validate(settings, PersistenceMode.Protected));

            Assert.DoesNotContain("marker", error.ToString());
            Assert.Null(error.InnerException);
        }
    }

    [Fact]
    public async Task SettingsAreCopied()
    {
        var settings = Full();
        var store = new MemoryTokenStore();
        var profile = Assert.Single(ProfileDefinition.Validate(settings, PersistenceMode.MemoryOnly));
        var auth = new CliAuthenticator(settings, store, PersistenceMode.MemoryOnly);
        var key = SessionKey.ForProfile(profile);
        var options = settings.Profiles["work"];

        settings.HostId = "changed";
        options.Scopes![0] = "changed";
        options.AllowedEndpointOrigins![0] = "https://changed.example.test";
        options.AcrValues![0] = "changed";
        options.AdditionalAuthorizationParameters!["audience"] = "changed";
        settings.Profiles.Clear();

        Assert.Equal("my-cli", profile.ApplicationId);
        Assert.Equal(["api.read", "openid"], profile.Scopes);
        Assert.Equal("https://api.example.test", Assert.Single(profile.AllowedEndpointOrigins).GetLeftPart(UriPartial.Authority));
        Assert.Equal(["urn:mfa"], profile.AcrValues);
        Assert.Equal("https://api.example", Assert.Single(profile.AdditionalAuthorizationParameters).Value);
        var ct = TestContext.Current.CancellationToken;
        await store.WriteAsync(key, new StoredSession(0, Guid.NewGuid(), SessionLifecycleState.Uncertain), ct);
        // The variable name is unlikely to be set, so status comes from the store under the original key.
        Assert.Equal(SessionStatusKind.Uncertain, (await auth.GetStatusAsync("work", ct)).Kind);
    }

    [Fact]
    public void PersistenceMismatchSaysSo()
    {
        var error = Assert.Throws<CliAuthException>(() => new CliAuthenticator(Valid(), new MemoryTokenStore()));

        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
        Assert.Null(error.ConfigurationPath);
        Assert.Equal("The token store does not provide the required persistence.", error.Message);
    }

    private static void AssertOption(string path, string problem, CliAuthSettings? settings)
    {
        var error = Assert.Throws<CliAuthException>(() => ProfileDefinition.Validate(settings, PersistenceMode.Protected));

        Assert.Equal(path, error.ConfigurationPath);
        Assert.Equal($"{path} {problem}", error.Message);
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    private static Case Option(Action<CliAuthProfileSettings> change, string option, string problem) =>
        new(s => change(s.Profiles["work"]), $"Profiles:work:{option}", problem);

    private static CliAuthProfileSettings Minimal() => new() { Issuer = "https://id.example.test", ClientId = "client" };

    private static CliAuthSettings Valid() => new() { HostId = "my-cli", Profiles = { ["work"] = Minimal() } };

    private static CliAuthSettings Full() => new()
    {
        HostId = "my-cli",
        Profiles =
        {
            ["work"] = new()
            {
                Issuer = "http://127.0.0.1:8080/Realm",
                ClientId = "client",
                Scopes = ["api.read"],
                CallbackPort = 7777,
                CallbackPath = "/done/",
                AllowLoopbackHttp = true,
                AllowedEndpointOrigins = ["https://api.example.test"],
                ExpiryMarginSeconds = 30,
                RefreshAheadSeconds = 600,
                AccessTokenEnvironmentVariable = "MY_TOKEN",
                AcrValues = ["urn:mfa"],
                MaxAgeSeconds = 900,
                ClaimsRequest = "{\"id_token\":{}}",
                AdditionalAuthorizationParameters = new() { ["audience"] = "https://api.example" }
            }
        }
    };
}
