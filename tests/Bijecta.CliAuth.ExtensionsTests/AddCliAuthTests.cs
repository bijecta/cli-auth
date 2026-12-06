using System.Net;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Extensions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Bijecta.CliAuth.ExtensionsTests;

public sealed class AddCliAuthTests
{
    private static OidcProfile Profile(string name = "work") =>
        new("example.app", name, new Uri("https://id.example.test"), "client", ["api.read"],
            persistence: PersistenceMode.MemoryOnly);

    private static IConfiguration Config(Dictionary<string, string?> values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values).Build();

    private static CliAuthException Resolve(Action<CliAuthBuilder> configure)
    {
        using var provider = new ServiceCollection().AddCliAuth(configure).BuildServiceProvider();
        return Assert.Throws<CliAuthException>(() => provider.GetRequiredService<ICliAuthenticator>());
    }

    [Fact]
    public async Task RegistersSingletonAuthenticator()
    {
        var store = new MemoryTokenStore();
        using var provider = new ServiceCollection()
            .AddCliAuth(b => b.AddProfile(Profile("work")).AddProfile(Profile("admin")).UseTokenStore(store))
            .BuildServiceProvider();

        var first = provider.GetRequiredService<ICliAuthenticator>();
        Assert.Same(first, provider.GetRequiredService<ICliAuthenticator>());
        var sessions = await first.ListSessionsAsync(TestContext.Current.CancellationToken);
        Assert.Equal(["admin", "work"], sessions.Select(s => s.ProfileName).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void MissingTokenStoreFailsAtResolveWithInvalidConfiguration()
    {
        var ex = Resolve(b => b.AddProfile(Profile()));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, ex.ErrorCode);
    }

    [Fact]
    public void NoProfilesFailsWithInvalidConfiguration()
    {
        var ex = Resolve(b => b.UseTokenStore(new MemoryTokenStore()));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, ex.ErrorCode);
    }

    [Fact]
    public void BindsProfilesFromConfiguration()
    {
        var section = Config(new()
        {
            ["Auth:work:ApplicationId"] = "example.app",
            ["Auth:work:Issuer"] = "https://id.example.test",
            ["Auth:work:ClientId"] = "client",
            ["Auth:work:Scopes:0"] = "api.read",
            ["Auth:work:Scopes:1"] = "offline_access",
            ["Auth:work:Persistence"] = "Plaintext",
            ["Auth:work:CallbackPort"] = "43823",
            ["Auth:work:AcrValues:0"] = "mfa",
            ["Auth:work:AcrValues:1"] = "1",
            ["Auth:work:MaxAgeSeconds"] = "300",
            ["Auth:work:AllowedEndpointOrigins:0"] = "https://cdn.example.test",
            ["Auth:work:AccessTokenEnvironmentVariable"] = "MY_TOKEN",
            ["Auth:work:ClaimsRequest"] = "{\"id_token\":{\"acr\":null}}",
            ["Auth:work:AdditionalAuthorizationParameters:audience"] = "https://api.example.test",
            ["Auth:admin:ApplicationId"] = "example.app",
            ["Auth:admin:Issuer"] = "http://127.0.0.1:5000",
            ["Auth:admin:ClientId"] = "dev",
            ["Auth:admin:AllowLoopbackHttp"] = "true"
        }).GetSection("Auth");
        var builder = new CliAuthBuilder().AddProfiles(section);

        var profiles = builder.ResolveProfiles().ToDictionary(p => p.ProfileName);

        Assert.Equal(["admin", "work"], profiles.Keys.Order(StringComparer.Ordinal));
        var work = profiles["work"];
        Assert.Equal("example.app", work.ApplicationId);
        Assert.Equal(new Uri("https://id.example.test"), work.Issuer);
        Assert.Equal("client", work.ClientId);
        Assert.Equal(["api.read", "offline_access", "openid"], work.Scopes.Order(StringComparer.Ordinal));
        Assert.Equal(PersistenceMode.Plaintext, work.Persistence);
        Assert.Equal(43823, work.Callback.Port);
        Assert.Equal(["mfa", "1"], work.AcrValues);
        Assert.Equal(TimeSpan.FromSeconds(300), work.MaxAge);
        Assert.Equal([new Uri("https://cdn.example.test")], work.AllowedEndpointOrigins);
        Assert.Equal("MY_TOKEN", work.AccessTokenEnvironmentVariable);
        Assert.Equal("{\"id_token\":{\"acr\":null}}", work.ClaimsRequest);
        Assert.Equal([new KeyValuePair<string, string>("audience", "https://api.example.test")],
            work.AdditionalAuthorizationParameters);
        var admin = profiles["admin"];
        Assert.True(admin.AllowLoopbackHttp);
        Assert.Equal(PersistenceMode.Protected, admin.Persistence);
        Assert.Null(admin.MaxAge);
        Assert.Empty(admin.AcrValues);
    }

    [Fact]
    public void ConfigurationProfilesAreUsableThroughAddCliAuth()
    {
        var section = Config(new()
        {
            ["Auth:work:ApplicationId"] = "example.app",
            ["Auth:work:Issuer"] = "https://id.example.test",
            ["Auth:work:ClientId"] = "client",
            ["Auth:work:Persistence"] = "MemoryOnly"
        }).GetSection("Auth");
        using var provider = new ServiceCollection()
            .AddCliAuth(b => b.AddProfiles(section).UseTokenStore(new MemoryTokenStore()))
            .BuildServiceProvider();

        Assert.NotNull(provider.GetRequiredService<ICliAuthenticator>());
    }

    [Theory]
    [InlineData("Issuer", "not-a-secret-looking-url")]
    [InlineData("AdditionalAuthorizationParameters:client_id", "secret-parameter-value")]
    [InlineData("CallbackPort", "secret-port-value")]
    [InlineData("Persistence", "secret-mode-value")]
    [InlineData("MaxAgeSeconds", "secret-age-value")]
    [InlineData("AllowedEndpointOrigins:0", "secret-origin-value")]
    public void InvalidConfigurationValueFailsWithoutEcho(string key, string value)
    {
        var values = new Dictionary<string, string?>
        {
            ["Auth:work:ApplicationId"] = "example.app",
            ["Auth:work:Issuer"] = "https://id.example.test",
            ["Auth:work:ClientId"] = "client",
            ["Auth:work:" + key] = value
        };
        var section = Config(values).GetSection("Auth");

        var ex = Resolve(b => b.AddProfiles(section).UseTokenStore(new MemoryTokenStore()));

        Assert.Equal(AuthErrorCode.InvalidConfiguration, ex.ErrorCode);
        Assert.DoesNotContain("secret", ex.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(value, ex.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void MissingRequiredSettingFailsWithInvalidConfiguration()
    {
        var section = Config(new() { ["Auth:work:ApplicationId"] = "example.app" }).GetSection("Auth");
        var ex = Resolve(b => b.AddProfiles(section).UseTokenStore(new MemoryTokenStore()));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, ex.ErrorCode);
    }

    private sealed class FakeAuthenticator : ICliAuthenticator
    {
        public Task<AccessToken> GetAccessTokenAsync(string profile, CancellationToken cancellationToken = default) =>
            Task.FromResult(new AccessToken("fake-token", DateTimeOffset.UtcNow.AddHours(1)));

        public Task<AccessToken> RenewAccessTokenAsync(string profile, AccessToken rejected, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<LoginResult> LoginAsync(string profile, LoginOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<SessionStatus> GetStatusAsync(string profile, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ProfileSessionStatus>> ListSessionsAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<LogoutResult> LogoutAsync(string profile, LogoutOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class CapturingHandler : HttpMessageHandler
    {
        public string? Authorization { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Authorization = request.Headers.Authorization?.ToString();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }

    [Fact]
    public async Task AddCliAuthHandlerAttachesToken()
    {
        var inner = new CapturingHandler();
        var services = new ServiceCollection();
        services.AddSingleton<ICliAuthenticator>(new FakeAuthenticator());
        services.AddHttpClient("api").AddCliAuthHandler("work", new Uri("https://api.example.test"))
            .ConfigurePrimaryHttpMessageHandler(() => inner);
        await using var provider = services.BuildServiceProvider();

        using var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient("api");
        using var response = await client.GetAsync(new Uri("https://api.example.test/items"), TestContext.Current.CancellationToken);

        Assert.Equal("Bearer fake-token", inner.Authorization);

        var other = await Assert.ThrowsAsync<CliAuthException>(() =>
            client.GetAsync(new Uri("https://other.example.test/"), TestContext.Current.CancellationToken));
        Assert.Equal(AuthErrorCode.DestinationNotAllowed, other.ErrorCode);
    }
}
