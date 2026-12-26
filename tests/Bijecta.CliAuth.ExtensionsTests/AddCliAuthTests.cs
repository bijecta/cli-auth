using System.Net;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Extensions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Bijecta.CliAuth.ExtensionsTests;

public sealed class AddCliAuthTests
{
    private static CliAuthSettings Settings(string hostId = "example.app", params string[] profiles)
    {
        var settings = new CliAuthSettings { HostId = hostId };
        foreach (var name in profiles.Length == 0 ? ["work"] : profiles)
        {
            settings.Profiles[name] = new() { Issuer = "https://id.example.test", ClientId = "client" };
        }

        return settings;
    }

    private static IConfiguration Section(Dictionary<string, string?> values) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(v => KeyValuePair.Create("Auth:" + v.Key, v.Value)))
            .Build()
            .GetSection("Auth");

    // A valid definition with one Profile, "work", and one more entry.
    private static Dictionary<string, string?> Valid(string? key = null, string? value = null)
    {
        var values = new Dictionary<string, string?>
        {
            ["HostId"] = "example.app",
            ["Profiles:work:Issuer"] = "https://id.example.test",
            ["Profiles:work:ClientId"] = "client"
        };
        if (key is not null)
        {
            values[key] = value;
        }

        return values;
    }

    private static CliAuthBuilder Memory(CliAuthBuilder builder) =>
        builder.RequirePersistence(PersistenceMode.MemoryOnly).UseTokenStore(new MemoryTokenStore());

    private static ServiceProvider Provider(Action<CliAuthBuilder> configure) =>
        new ServiceCollection().AddCliAuth(configure).BuildServiceProvider();

    private static CliAuthException Resolve(Action<CliAuthBuilder> configure)
    {
        using var provider = Provider(configure);
        return Assert.Throws<CliAuthException>(() => provider.GetRequiredService<ICliAuthenticator>());
    }

    private static CliAuthException Fails(Dictionary<string, string?> values) =>
        Resolve(b => Memory(b).AddSettings(Section(values)));

    private static async Task<IEnumerable<string>> ProfileNames(Action<CliAuthBuilder> configure)
    {
        using var provider = Provider(configure);
        var sessions = await provider.GetRequiredService<ICliAuthenticator>()
            .ListSessionsAsync(TestContext.Current.CancellationToken);
        return sessions.Select(s => s.ProfileName).Order(StringComparer.Ordinal);
    }

    private static void AssertNoEcho(CliAuthException ex, string? value)
    {
        Assert.Equal(AuthErrorCode.InvalidConfiguration, ex.ErrorCode);
        Assert.Null(ex.InnerException);
        if (value is not null)
        {
            // Without the stack trace, whose line numbers and paths are not configured values.
            Assert.DoesNotContain(value, ex.ToString().Replace(ex.StackTrace!, "", StringComparison.Ordinal),
                StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task RegistersSingletonAuthenticator()
    {
        using var provider = Provider(b => Memory(b).AddSettings(Settings("example.app", "work", "admin")));

        var first = provider.GetRequiredService<ICliAuthenticator>();
        Assert.Same(first, provider.GetRequiredService<ICliAuthenticator>());
        var sessions = await first.ListSessionsAsync(TestContext.Current.CancellationToken);
        Assert.Equal(["admin", "work"], sessions.Select(s => s.ProfileName).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void MissingTokenStoreFailsAtResolveWithInvalidConfiguration()
    {
        var ex = Resolve(b => b.AddSettings(Settings()));
        AssertSentence(ex, "No token store is configured.");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void InvalidSettingsAreReportedBeforeAnyFactoryRuns(bool storeThrows)
    {
        var calls = new List<string>();
        var settings = Settings();
        settings.Profiles["work"].Issuer = "not a url";

        var ex = Resolve(b => b.AddSettings(settings)
            .RequirePersistence(PersistenceMode.MemoryOnly)
            .UseTokenStore(_ =>
            {
                calls.Add("store");
                return storeThrows ? throw new InvalidOperationException("store") : new MemoryTokenStore();
            })
            .UseSessionLocks(_ =>
            {
                calls.Add("locks");
                return new MemoryTokenStore();
            })
            .UseHttpMessageHandler(_ =>
            {
                calls.Add("handler");
                return new CapturingHandler();
            }));

        Assert.Equal("Profiles:work:Issuer", ex.ConfigurationPath);
        Assert.Empty(calls);
    }

    [Fact]
    public void InvalidSettingsAreReportedBeforeAMissingStore()
    {
        var ex = Resolve(b => b.AddSettings(new CliAuthSettings()));

        Assert.Equal("HostId is required.", ex.Message);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ASectionWithATextValueIsReported(bool otherSource)
    {
        var section = new ConfigurationBuilder()
            .AddInMemoryCollection([KeyValuePair.Create("Auth", (string?)"secret")])
            .Build()
            .GetSection("Auth");

        var ex = Resolve(b =>
        {
            Memory(b).AddSettings(section);
            if (otherSource)
            {
                b.AddSettings(Settings());
            }
        });

        AssertSentence(ex, "The settings section must be a map of names to values.");
        AssertNoEcho(ex, "secret");
    }

    [Fact]
    public async Task AMissingSectionBesideAnotherSourceIsAllowed()
    {
        var names = await ProfileNames(b => Memory(b)
            .AddSettings(Settings())
            .AddSettings(new ConfigurationBuilder().Build().GetSection("Auth")));

        Assert.Equal(["work"], names);
    }

    [Fact]
    public async Task OtherAllDigitNamesAreValid()
    {
        var values = Valid("Profiles:work:AdditionalAuthorizationParameters:123456", "x");
        values["Profiles:work:AdditionalAuthorizationParameters:00"] = "x";
        values["Profiles:123456:Issuer"] = "https://id.example.test";
        values["Profiles:123456:ClientId"] = "client";

        var names = await ProfileNames(b => Memory(b).AddSettings(Section(values)));

        Assert.Equal(["123456", "work"], names);
    }

    [Fact]
    public void AProfileAndAParameterNamedZeroAreAllowedInCode()
    {
        var settings = Settings("example.app", "0");
        settings.Profiles["0"].AdditionalAuthorizationParameters["0"] = "x";
        using var provider = Provider(b => Memory(b).AddSettings(settings));

        Assert.NotNull(provider.GetRequiredService<ICliAuthenticator>());
    }

    [Fact]
    public void NoSettingsFailsOnTheHostId()
    {
        var ex = Resolve(b => Memory(b));
        Assert.Equal("HostId is required.", ex.Message);
    }

    [Fact]
    public void NoProfilesFailsWithInvalidConfiguration()
    {
        var ex = Fails(new() { ["HostId"] = "example.app" });
        Assert.Equal("Profiles must define at least one Profile.", ex.Message);
    }

    [Fact]
    public void BindsProfilesFromConfiguration()
    {
        var settings = SettingsBinder.Bind(Section(new()
        {
            ["HostId"] = "example.app",
            ["Profiles:work:Issuer"] = "https://id.example.test",
            ["Profiles:work:ClientId"] = "client",
            ["Profiles:work:Scopes:0"] = "api.read",
            ["Profiles:work:Scopes:1"] = "offline_access",
            ["Profiles:work:CallbackPort"] = "43823",
            ["Profiles:work:CallbackPath"] = "/done/",
            ["Profiles:work:ExpiryMarginSeconds"] = "30",
            ["Profiles:work:RefreshAheadSeconds"] = "600",
            ["Profiles:work:AcrValues:0"] = "mfa",
            ["Profiles:work:AcrValues:1"] = "1",
            ["Profiles:work:MaxAgeSeconds"] = "300",
            ["Profiles:work:AllowedEndpointOrigins:0"] = "https://cdn.example.test",
            ["Profiles:work:AccessTokenEnvironmentVariable"] = "MY_TOKEN",
            ["Profiles:work:ClaimsRequest"] = "{\"id_token\":{\"acr\":null}}",
            ["Profiles:work:AdditionalAuthorizationParameters:audience"] = "https://api.example.test",
            ["Profiles:admin:Issuer"] = "http://127.0.0.1:5000",
            ["Profiles:admin:ClientId"] = "dev",
            ["Profiles:admin:AllowLoopbackHttp"] = "true"
        }));

        Assert.Equal("example.app", settings.HostId);
        Assert.Equal(["admin", "work"], settings.Profiles.Keys.Order(StringComparer.Ordinal));
        var work = settings.Profiles["work"];
        Assert.Equal("https://id.example.test", work.Issuer);
        Assert.Equal("client", work.ClientId);
        Assert.Equal(["api.read", "offline_access"], work.Scopes!);
        Assert.Equal(43823, work.CallbackPort);
        Assert.Equal("/done/", work.CallbackPath);
        Assert.False(work.AllowLoopbackHttp);
        Assert.Equal(30, work.ExpiryMarginSeconds);
        Assert.Equal(600, work.RefreshAheadSeconds);
        Assert.Equal(["mfa", "1"], work.AcrValues!);
        Assert.Equal(300, work.MaxAgeSeconds);
        Assert.Equal(["https://cdn.example.test"], work.AllowedEndpointOrigins!);
        Assert.Equal("MY_TOKEN", work.AccessTokenEnvironmentVariable);
        Assert.Equal("{\"id_token\":{\"acr\":null}}", work.ClaimsRequest);
        Assert.Equal([new KeyValuePair<string, string>("audience", "https://api.example.test")],
            work.AdditionalAuthorizationParameters);
        var admin = settings.Profiles["admin"];
        Assert.True(admin.AllowLoopbackHttp);
        Assert.Null(admin.MaxAgeSeconds);
        Assert.Null(admin.AcrValues);
    }

    [Fact]
    public void ConfigurationProfilesAreUsableThroughAddCliAuth()
    {
        using var provider = Provider(b => Memory(b).AddSettings(Section(Valid())));

        Assert.NotNull(provider.GetRequiredService<ICliAuthenticator>());
    }

    [Fact]
    public void AnEmptyJsonListIsAccepted()
    {
        // The JSON provider reports an empty list as its key with a blank value.
        using var provider = Provider(b => Memory(b).AddSettings(Section(Valid("Profiles:work:Scopes", ""))));

        Assert.NotNull(provider.GetRequiredService<ICliAuthenticator>());
    }

    [Theory]
    [InlineData("Profiles:work:Issuer", "not-a-secret-looking-url", "Profiles:work:Issuer")]
    [InlineData("Profiles:work:AdditionalAuthorizationParameters:client_id", "secret-parameter-value",
        "Profiles:work:AdditionalAuthorizationParameters")]
    [InlineData("Profiles:work:CallbackPort", "secret-port-value", "Profiles:work:CallbackPort")]
    [InlineData("Profiles:work:MaxAgeSeconds", "secret-age-value", "Profiles:work:MaxAgeSeconds")]
    [InlineData("Profiles:work:AllowedEndpointOrigins:0", "secret-origin-value", "Profiles:work:AllowedEndpointOrigins")]
    public void InvalidConfigurationValueFailsWithoutEcho(string key, string value, string path)
    {
        var ex = Fails(Valid(key, value));

        Assert.Equal(path, ex.ConfigurationPath);
        AssertNoEcho(ex, value);
        AssertNoEcho(ex, "secret");
    }

    [Fact]
    public void MissingRequiredSettingFailsWithInvalidConfiguration()
    {
        var ex = Fails(new() { ["HostId"] = "example.app", ["Profiles:work:ClientId"] = "client" });
        Assert.Equal("Profiles:work:Issuer is required.", ex.Message);
    }

    [Fact]
    public void MissingSectionFailsOnTheHostId()
    {
        var ex = Resolve(b => Memory(b).AddSettings(new ConfigurationBuilder().Build().GetSection("Auth")));

        Assert.Equal("HostId is required.", ex.Message);
        AssertNoEcho(ex, null);
    }

    [Theory]
    [InlineData("HostIdd", "secret", "HostIdd is not a known option.")]
    [InlineData("Profiles:work:ClientIdd", "secret", "Profiles:work:ClientIdd is not a known option.")]
    [InlineData("Profiles:work:Persistence", "Plaintext", "Profiles:work:Persistence is not a known option.")]
    [InlineData("Profiles:work:CallbackPort", "secret", "Profiles:work:CallbackPort has a value of the wrong type.")]
    [InlineData("Profiles:work:MaxAgeSeconds", "99999999999", "Profiles:work:MaxAgeSeconds has a value of the wrong type.")]
    [InlineData("Profiles:work:Scopes", "api.read offline_access", "Profiles:work:Scopes must be a list.")]
    [InlineData("Profiles:work:AdditionalAuthorizationParameters", "audience=x",
        "Profiles:work:AdditionalAuthorizationParameters must be a map of names to values.")]
    [InlineData("Profiles:work:ClaimsRequest:id_token:acr:essential", "true",
        "Profiles:work:ClaimsRequest must be a JSON object written as text.")]
    [InlineData("Profiles:work:MaxAgeSeconds:value", "30",
        "Profiles:work:MaxAgeSeconds must be a single value, not a list or an object.")]
    [InlineData("HostId:value", "secret", "HostId must be a single value, not a list or an object.")]
    [InlineData("Profiles:work:Scopes:0:x", "secret", "Profiles:work:Scopes must be a list.")]
    [InlineData("Profiles:work:AdditionalAuthorizationParameters:audience:x", "secret",
        "Profiles:work:AdditionalAuthorizationParameters must be a map of names to values.")]
    [InlineData("Profiles:other", "secret", "Profiles:other must be a map of names to values.")]
    [InlineData("Profiles", "secret", "Profiles must be a map of names to values.")]
    [InlineData("Profiles:work:Scopes:read", "true", "Profiles:work:Scopes must be a list.")]
    [InlineData("HostIdd", null, "HostIdd is not a known option.")]
    [InlineData("Profiles:work:Scopez", null, "Profiles:work:Scopez is not a known option.")]
    [InlineData("Profiles:work:Foo:bar", "secret", "Profiles:work:Foo is not a known option.")]
    // A list always has an entry 0, so a map written as a list is found by that name.
    [InlineData("Profiles:work:AdditionalAuthorizationParameters:0", "secret=x",
        "Profiles:work:AdditionalAuthorizationParameters must be a map of names to values.")]
    [InlineData("Profiles:work:AdditionalAuthorizationParameters:0:name", "secret",
        "Profiles:work:AdditionalAuthorizationParameters must be a map of names to values.")]
    [InlineData("Profiles:0:ClientId", "secret", "Profiles must be a map of names to values.")]
    [InlineData("Profiles:0:Name", "secret", "Profiles must be a map of names to values.")]
    [InlineData("Profiles:work:CallbackPort", "", "Profiles:work:CallbackPort has a value of the wrong type.")]
    [InlineData("Profiles:work:CallbackPort", "  ", "Profiles:work:CallbackPort has a value of the wrong type.")]
    [InlineData("Profiles:work:AllowLoopbackHttp", "", "Profiles:work:AllowLoopbackHttp has a value of the wrong type.")]
    [InlineData("Profiles:work:AllowLoopbackHttp", "  ", "Profiles:work:AllowLoopbackHttp has a value of the wrong type.")]
    [InlineData("Profiles:work:ExpiryMarginSeconds", "", "Profiles:work:ExpiryMarginSeconds has a value of the wrong type.")]
    [InlineData("Profiles:work:ExpiryMarginSeconds", "  ", "Profiles:work:ExpiryMarginSeconds has a value of the wrong type.")]
    [InlineData("Profiles:work:RefreshAheadSeconds", "", "Profiles:work:RefreshAheadSeconds has a value of the wrong type.")]
    [InlineData("Profiles:work:RefreshAheadSeconds", "  ", "Profiles:work:RefreshAheadSeconds has a value of the wrong type.")]
    [InlineData("Profiles:work:MaxAgeSeconds", "", "Profiles:work:MaxAgeSeconds has a value of the wrong type.")]
    [InlineData("Profiles:work:maxageseconds", "  ", "Profiles:work:maxageseconds has a value of the wrong type.")]
    public void ConfigurationMistakeNamesTheOptionWithoutEcho(string key, string? value, string message)
    {
        var ex = Fails(Valid(key, value));

        Assert.Equal(message, ex.Message);
        Assert.Equal(message[..message.IndexOf(' ', StringComparison.Ordinal)], ex.ConfigurationPath);
        // A blank value is part of every message.
        AssertNoEcho(ex, string.IsNullOrWhiteSpace(value) ? null : value);
    }

    // Known options and sections without a value are unset, not mistakes.
    [Theory]
    [InlineData("HostId")]
    [InlineData("Profiles")]
    [InlineData("Profiles:work")]
    [InlineData("Profiles:work:Scopes")]
    [InlineData("Profiles:work:Scopes:0")]
    [InlineData("Profiles:work:CallbackPort")]
    [InlineData("Profiles:work:AllowLoopbackHttp")]
    [InlineData("Profiles:work:AdditionalAuthorizationParameters")]
    [InlineData("Profiles:work:AdditionalAuthorizationParameters:audience")]
    public void ANullValueIsNotReportedForAnotherMistake(string key)
    {
        var values = Valid("Profiles:work:Zzz", "1");
        values[key] = values.GetValueOrDefault(key);

        var ex = Fails(values);

        Assert.Equal("Profiles:work:Zzz is not a known option.", ex.Message);
    }

    [Fact]
    public void ListIndexesMayHaveGaps()
    {
        var values = Valid("Profiles:work:Scopes:3", "api.read");
        values["Profiles:work:Scopes:12"] = "offline_access";

        Assert.Equal(["api.read", "offline_access"], SettingsBinder.Bind(Section(values)).Profiles["work"].Scopes!);
    }

    [Theory]
    [InlineData("Bogus", "1", "Profiles:#1:Bogus is not a known option.")]
    [InlineData("MaxAgeSeconds", "secret", "Profiles:#1:MaxAgeSeconds has a value of the wrong type.")]
    [InlineData("Scopes", "secret", "Profiles:#1:Scopes must be a list.")]
    public void UnsafeProfileNameIsReportedByPosition(string option, string value, string message)
    {
        // Configuration lists the children by key, so the long name comes before "work".
        var ex = Fails(Valid($"Profiles:{new string('a', 65)}:{option}", value));

        Assert.Equal(message, ex.Message);
    }

    [Fact]
    public async Task CodeAndConfigurationProfilesAreMerged()
    {
        var names = await ProfileNames(b => Memory(b)
            .AddSettings(Settings())
            .AddSettings(Section(new()
            {
                ["Profiles:admin:Issuer"] = "https://id.example.test",
                ["Profiles:admin:ClientId"] = "client"
            })));

        Assert.Equal(["admin", "work"], names);
    }

    [Theory]
    [InlineData("work", "Profiles:work")]
    [InlineData("WORK", "Profiles:WORK")]
    public void AProfileInBothSourcesIsDefinedTwice(string name, string path)
    {
        var ex = Resolve(b => Memory(b)
            .AddSettings(Settings())
            .AddSettings(Section(new() { [$"Profiles:{name}:ClientId"] = "secret" })));

        Assert.Equal($"{path} is defined more than once; Profile names ignore case.", ex.Message);
        AssertNoEcho(ex, "secret");
    }

    [Fact]
    public void AHostIdInBothSourcesIsSetTwiceEvenWhenEqual()
    {
        var ex = Resolve(b => Memory(b)
            .AddSettings(Settings())
            .AddSettings(Section(new() { ["HostId"] = "example.app" })));

        Assert.Equal("HostId is set more than once.", ex.Message);
        Assert.Equal("HostId", ex.ConfigurationPath);
    }

    [Fact]
    public async Task SettingsAreReadAtResolveAndTheHostsObjectIsNotChanged()
    {
        var code = Settings();
        var names = await ProfileNames(b =>
        {
            Memory(b).AddSettings(code).AddSettings(Section(new()
            {
                ["Profiles:admin:Issuer"] = "https://id.example.test",
                ["Profiles:admin:ClientId"] = "client"
            }));
            code.Profiles["late"] = new() { Issuer = "https://id.example.test", ClientId = "client" };
        });

        Assert.Equal(["admin", "late", "work"], names);
        Assert.Equal(["late", "work"], code.Profiles.Keys.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void RequiredPersistenceIsForwardedAndTheLastCallWins()
    {
        var ex = Resolve(b => Memory(b).AddSettings(Settings()).RequirePersistence(PersistenceMode.Plaintext));

        Assert.Equal("The token store does not provide the required persistence.", ex.Message);
    }

    [Fact]
    public void RequiredPersistenceDefaultsToProtected()
    {
        var ex = Resolve(b => b.AddSettings(Settings()).UseTokenStore(new MemoryTokenStore()));

        Assert.Equal("The token store does not provide the required persistence.", ex.Message);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(2147483648)]
    public void SessionLeaseTimeoutIsForwarded(long milliseconds)
    {
        var ex = Resolve(b => Memory(b).AddSettings(Settings())
            .UseSessionLeaseTimeout(TimeSpan.FromMilliseconds(milliseconds)));

        AssertSentence(ex, "The session lease timeout is out of range.");
    }

    private static void AssertSentence(CliAuthException ex, string message)
    {
        Assert.Equal(message, ex.Message);
        Assert.Equal(AuthErrorCode.InvalidConfiguration, ex.ErrorCode);
        Assert.Null(ex.ConfigurationPath);
        Assert.Null(ex.InnerException);
    }

    private sealed class FakeAuthenticator : ICliAuthenticator
    {
        public List<string?> Gets { get; } = [];

        public Task<AccessToken> GetAccessTokenAsync(string? profile, CancellationToken cancellationToken = default)
        {
            Gets.Add(profile);
            return Task.FromResult(new AccessToken("fake-token", DateTimeOffset.UtcNow.AddHours(1)));
        }

        public Task<AccessToken> RenewAccessTokenAsync(string? profile, AccessToken rejected, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<LoginResult> LoginAsync(string? profile, LoginOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<SessionStatus> GetStatusAsync(string? profile, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ProfileSessionStatus>> ListSessionsAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<LogoutResult> LogoutAsync(string? profile, LogoutOptions options, CancellationToken cancellationToken = default) => throw new NotSupportedException();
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

    [Fact]
    public async Task AddCliAuthHandlerWithoutAProfileNamePassesNull()
    {
        var auth = new FakeAuthenticator();
        var inner = new CapturingHandler();
        var services = new ServiceCollection();
        services.AddSingleton<ICliAuthenticator>(auth);
        services.AddHttpClient("api").AddCliAuthHandler(new Uri("https://api.example.test"))
            .ConfigurePrimaryHttpMessageHandler(() => inner);
        await using var provider = services.BuildServiceProvider();

        using var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient("api");
        using var response = await client.GetAsync(new Uri("https://api.example.test/items"), TestContext.Current.CancellationToken);

        Assert.Equal("Bearer fake-token", inner.Authorization);
        Assert.Equal([null], auth.Gets);
    }

    // Profiles of all sources are counted, and the handler learns this only when it asks for a token.
    [Fact]
    public async Task WithSeveralProfilesANamelessHandlerFailsAtTheFirstRequest()
    {
        var services = new ServiceCollection();
        services.AddCliAuth(b => Memory(b)
            .AddSettings(Settings())
            .AddSettings(Section(new()
            {
                ["Profiles:admin:Issuer"] = "https://id.example.test",
                ["Profiles:admin:ClientId"] = "client"
            })));
        services.AddHttpClient("api").AddCliAuthHandler(new Uri("https://api.example.test"))
            .ConfigurePrimaryHttpMessageHandler(() => new CapturingHandler());
        await using var provider = services.BuildServiceProvider();
        using var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient("api");

        var error = await Assert.ThrowsAsync<CliAuthException>(() =>
            client.GetAsync(new Uri("https://api.example.test/items"), TestContext.Current.CancellationToken));

        Assert.Equal(AuthErrorCode.InvalidRequest, error.ErrorCode);
    }
}
