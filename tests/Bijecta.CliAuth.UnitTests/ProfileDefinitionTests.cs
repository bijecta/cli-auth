using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.UnitTests;

public sealed class ProfileDefinitionTests
{
    private const string Issuer = "Profiles:work:Issuer";

    private const string LoopbackOrigins =
        "must contain only absolute HTTPS origins, or HTTP origins with a literal loopback address, without a path.";

    private sealed record Case(Action<CliAuthSettings> Change, string Path, string Problem);

    // Keyed by name and built in code: a lone surrogate does not survive attribute metadata.
    private static readonly Dictionary<string, Case> Cases = new()
    {
        ["HostId null"] = new(s => s.HostId = null, "HostId", ConfigurationProblem.Required),
        ["HostId blank"] = new(s => s.HostId = " ", "HostId", ConfigurationProblem.Identifier),
        ["HostId surrogate"] = new(s => s.HostId = "\ud800", "HostId", ConfigurationProblem.Identifier),
        ["HostId empty"] = new(s => s.HostId = "", "HostId", ConfigurationProblem.Identifier),
        ["HostId control"] = new(s => s.HostId = "bad\nname", "HostId", ConfigurationProblem.Identifier),
        ["no Profiles"] = new(s => s.Profiles.Clear(), "Profiles", ConfigurationProblem.NoProfiles),
        ["duplicate"] = new(s => s.Profiles["Work"] = Minimal(), "Profiles:Work", ConfigurationProblem.DuplicateProfile),
        ["unsafe name"] = new(s => s.Profiles["bad\nname"] = Minimal(), "Profiles:#2", ConfigurationProblem.Identifier),
        ["long name"] = new(s => s.Profiles[new string('x', 65)] = new(), "Profiles:#2:Issuer", ConfigurationProblem.Required),
        ["null Profile"] = new(s => s.Profiles["work"] = null!, Issuer, ConfigurationProblem.Required),
        ["Issuer null"] = Option(p => p.Issuer = null, "Issuer", ConfigurationProblem.Required),
        ["Issuer text"] = Option(p => p.Issuer = "not a url", "Issuer", ConfigurationProblem.Issuer),
        ["Issuer http"] = Option(p => p.Issuer = "http://id.example.test", "Issuer", ConfigurationProblem.Issuer),
        ["Issuer query"] = Option(p => p.Issuer = "https://id.example.test?q=1", "Issuer", ConfigurationProblem.Issuer),
        ["Issuer empty query"] = Option(p => p.Issuer = "https://id.example.test?", "Issuer", ConfigurationProblem.Issuer),
        ["Issuer fragment"] = Option(p => p.Issuer = "https://id.example.test#f", "Issuer", ConfigurationProblem.Issuer),
        ["Issuer user info"] = Option(p => p.Issuer = "https://user:password@id.example.test",
            "Issuer", ConfigurationProblem.Issuer),
        ["Issuer ftp"] = Option(p => p.Issuer = "ftp://id.example.test", "Issuer", ConfigurationProblem.Issuer),
        ["Issuer loopback without opt-in"] = Option(p => p.Issuer = "http://127.0.0.1:8080",
            "Issuer", ConfigurationProblem.Issuer),
        ["Issuer private address"] = Option(p => { p.Issuer = "http://10.0.0.1:8080"; p.AllowLoopbackHttp = true; },
            "Issuer", ConfigurationProblem.IssuerOrLoopback),
        ["Issuer localhost"] = Option(p => { p.Issuer = "http://localhost:8080"; p.AllowLoopbackHttp = true; },
            "Issuer", ConfigurationProblem.IssuerOrLoopback),
        ["Issuer text with loopback"] = Option(p => { p.Issuer = "not a url"; p.AllowLoopbackHttp = true; },
            "Issuer", ConfigurationProblem.IssuerOrLoopback),
        ["Issuer invalid international name"] = Option(p => { p.Issuer = "http://xn--é/"; p.AllowLoopbackHttp = true; },
            "Issuer", ConfigurationProblem.IssuerOrLoopback),
        ["ClientId null"] = Option(p => p.ClientId = null, "ClientId", ConfigurationProblem.Required),
        ["ClientId blank"] = Option(p => p.ClientId = " ", "ClientId", ConfigurationProblem.Identifier),
        ["Scopes space"] = Option(p => p.Scopes = ["a b"], "Scopes", ConfigurationProblem.Scopes),
        ["Scopes null entry"] = Option(p => p.Scopes = [null!], "Scopes", ConfigurationProblem.Scopes),
        ["Scopes empty"] = Option(p => p.Scopes = [""], "Scopes", ConfigurationProblem.Scopes),
        ["Scopes blank"] = Option(p => p.Scopes = [" "], "Scopes", ConfigurationProblem.Scopes),
        ["Scopes newline"] = Option(p => p.Scopes = ["api\nread"], "Scopes", ConfigurationProblem.Scopes),
        ["Scopes backslash"] = Option(p => p.Scopes = ["api\\read"], "Scopes", ConfigurationProblem.Scopes),
        ["Scopes quote"] = Option(p => p.Scopes = ["api\"read"], "Scopes", ConfigurationProblem.Scopes),
        ["Scopes non-ASCII"] = Option(p => p.Scopes = ["café"], "Scopes", ConfigurationProblem.Scopes),
        ["port low"] = Option(p => p.CallbackPort = -1, "CallbackPort", ConfigurationProblem.CallbackPort),
        ["port high"] = Option(p => p.CallbackPort = 65536, "CallbackPort", ConfigurationProblem.CallbackPort),
        ["path no slash"] = Option(p => p.CallbackPath = "/callback", "CallbackPath", ConfigurationProblem.CallbackPath),
        ["path double slash"] = Option(p => p.CallbackPath = "//callback/", "CallbackPath", ConfigurationProblem.CallbackPath),
        ["path escape"] = Option(p => p.CallbackPath = "/%2fcallback/", "CallbackPath", ConfigurationProblem.CallbackPath),
        ["path dots"] = Option(p => p.CallbackPath = "/../callback/", "CallbackPath", ConfigurationProblem.CallbackPath),
        ["path relative"] = Option(p => p.CallbackPath = "callback/", "CallbackPath", ConfigurationProblem.CallbackPath),
        ["path query"] = Option(p => p.CallbackPath = "/callback/?query", "CallbackPath", ConfigurationProblem.CallbackPath),
        ["origin with path"] = Option(p => p.AllowedEndpointOrigins = ["https://x.test/path"],
            "AllowedEndpointOrigins", ConfigurationProblem.Origins),
        ["origin relative"] = Option(p => p.AllowedEndpointOrigins = ["x"], "AllowedEndpointOrigins", ConfigurationProblem.Origins),
        ["origin null entry"] = Option(p => p.AllowedEndpointOrigins = [null!], "AllowedEndpointOrigins", ConfigurationProblem.Origins),
        ["origin with path and loopback"] = Option(
            p => (p.AllowedEndpointOrigins, p.AllowLoopbackHttp) = (["https://x.test/path"], true),
            "AllowedEndpointOrigins", LoopbackOrigins),
        ["origin private address"] = Option(
            p => (p.AllowedEndpointOrigins, p.AllowLoopbackHttp) = (["http://10.0.0.1"], true),
            "AllowedEndpointOrigins", LoopbackOrigins),
        ["origin invalid international name"] = Option(
            p => (p.AllowedEndpointOrigins, p.AllowLoopbackHttp) = (["http://xn--é"], true),
            "AllowedEndpointOrigins", LoopbackOrigins),
        ["margin low"] = Option(p => p.ExpiryMarginSeconds = -1, "ExpiryMarginSeconds", ConfigurationProblem.ExpiryMargin),
        ["margin high"] = Option(p => p.ExpiryMarginSeconds = 301, "ExpiryMarginSeconds", ConfigurationProblem.ExpiryMargin),
        ["refresh low"] = Option(p => p.RefreshAheadSeconds = 59, "RefreshAheadSeconds", ConfigurationProblem.RefreshAhead),
        ["refresh high"] = Option(p => p.RefreshAheadSeconds = 1801, "RefreshAheadSeconds", ConfigurationProblem.RefreshAhead),
        ["refresh below margin"] = Option(p => { p.ExpiryMarginSeconds = 120; p.RefreshAheadSeconds = 119; },
            "RefreshAheadSeconds", ConfigurationProblem.RefreshAhead),
        ["max age low"] = Option(p => p.MaxAgeSeconds = -1, "MaxAgeSeconds", ConfigurationProblem.MaxAge),
        ["max age high"] = Option(p => p.MaxAgeSeconds = 2592001, "MaxAgeSeconds", ConfigurationProblem.MaxAge),
        ["variable empty"] = Option(p => p.AccessTokenEnvironmentVariable = "",
            "AccessTokenEnvironmentVariable", ConfigurationProblem.EnvironmentVariable),
        ["variable blank"] = Option(p => p.AccessTokenEnvironmentVariable = " ",
            "AccessTokenEnvironmentVariable",
            "must be a non-blank variable name without '=' or control characters."),
        ["variable equals"] = Option(p => p.AccessTokenEnvironmentVariable = "A=B",
            "AccessTokenEnvironmentVariable", ConfigurationProblem.EnvironmentVariable),
        ["variable NUL"] = Option(p => p.AccessTokenEnvironmentVariable = "A\0B",
            "AccessTokenEnvironmentVariable", ConfigurationProblem.EnvironmentVariable),
        ["acr space"] = Option(p => p.AcrValues = ["a b"], "AcrValues", ConfigurationProblem.AcrValues),
        ["acr empty"] = Option(p => p.AcrValues = ["ok", ""], "AcrValues", ConfigurationProblem.AcrValues),
        ["acr tab"] = Option(p => p.AcrValues = ["ok", "a\tb"], "AcrValues", ConfigurationProblem.AcrValues),
        ["claims array"] = Option(p => p.ClaimsRequest = "[]", "ClaimsRequest", ConfigurationProblem.ClaimsRequest),
        ["claims text"] = Option(p => p.ClaimsRequest = "not json", "ClaimsRequest", ConfigurationProblem.ClaimsRequest),
        ["claims unclosed"] = Option(p => p.ClaimsRequest = "{", "ClaimsRequest", ConfigurationProblem.ClaimsRequest),
        ["claims empty"] = Option(p => p.ClaimsRequest = "", "ClaimsRequest", ConfigurationProblem.ClaimsRequest),
        ["claims two objects"] = Option(p => p.ClaimsRequest = "{} {}", "ClaimsRequest", ConfigurationProblem.ClaimsRequest),
        ["claims trailing comma"] = Option(p => p.ClaimsRequest = "{\"a\":1,}",
            "ClaimsRequest", ConfigurationProblem.ClaimsRequest),
        ["claims over 8 KiB"] = Option(p => p.ClaimsRequest = ClaimsOfLength(8193),
            "ClaimsRequest", ConfigurationProblem.ClaimsRequest),
        ["parameter reserved"] = Option(p => p.AdditionalAuthorizationParameters["client_id"] = "x",
            "AdditionalAuthorizationParameters", ConfigurationProblem.Parameters),
        ["parameter blank"] = Option(p => p.AdditionalAuthorizationParameters["audience"] = " ",
            "AdditionalAuthorizationParameters", ConfigurationProblem.Parameters),
    };

    public static TheoryData<string> CaseNames => [.. Cases.Keys];

    [Fact]
    public void FillsDefaults()
    {
        var profile = Assert.Single(ProfileDefinition.Validate(Valid(), PersistenceMode.Protected));

        Assert.Equal("my-cli", profile.HostId);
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
        Assert.Null(profile.AccessTokenEnvironmentVariable);
        Assert.Null(profile.ClaimsRequest);
        Assert.Empty(profile.AcrValues);
        Assert.Empty(profile.AdditionalAuthorizationParameters);
    }

    [Fact]
    public void TheParameterMapStartsEmptyAndTellsSpellingsApart()
    {
        var parameters = new CliAuthProfileSettings().AdditionalAuthorizationParameters;

        Assert.Empty(parameters);
        parameters["audience"] = "a";
        parameters["Audience"] = "b";
        Assert.Equal(2, parameters.Count);
    }

    [Fact]
    public void ScopesAreDistinctSortedCaseSensitiveAndReadOnly()
    {
        var settings = Minimal();
        var scopes = new List<string> { "api.read", "api.read", "API.read" };
        settings.Scopes = scopes;

        var profile = Validated(settings);
        scopes[0] = "admin";

        Assert.Equal(["API.read", "api.read", "openid"], profile.Scopes);
        Assert.Throws<NotSupportedException>(() => ((IList<string>)profile.Scopes).Add("admin"));
    }

    [Theory]
    [InlineData(null, 60, 60)]
    [InlineData(null, 1800, 1800)]
    // The default early margin is never below the largest allowed expiry margin.
    [InlineData(300, null, 300)]
    public void AcceptsTheEarlyRefreshBounds(int? margin, int? refreshAhead, int expected)
    {
        var settings = Minimal();
        settings.ExpiryMarginSeconds = margin;
        settings.RefreshAheadSeconds = refreshAhead;

        Assert.Equal(TimeSpan.FromSeconds(expected), Validated(settings).RefreshAhead);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2592000)]
    public void AcceptsTheMaxAgeBounds(int seconds)
    {
        var settings = Minimal();
        settings.MaxAgeSeconds = seconds;

        Assert.Equal(TimeSpan.FromSeconds(seconds), Validated(settings).MaxAge);
    }

    [Fact]
    public void AcceptsAClaimsRequestOf8KiB()
    {
        var settings = Minimal();
        settings.ClaimsRequest = ClaimsOfLength(8192);

        Assert.Equal(8192, settings.ClaimsRequest.Length);
        Assert.Equal(settings.ClaimsRequest, Validated(settings).ClaimsRequest);
    }

    [Theory]
    [InlineData("client_id")]
    [InlineData("redirect_uri")]
    [InlineData("response_type")]
    [InlineData("scope")]
    [InlineData("state")]
    [InlineData("nonce")]
    [InlineData("code_challenge")]
    [InlineData("code_challenge_method")]
    [InlineData("prompt")]
    [InlineData("login_hint")]
    [InlineData("acr_values")]
    [InlineData("max_age")]
    [InlineData("claims")]
    [InlineData("grant_type")]
    [InlineData("code")]
    [InlineData("code_verifier")]
    [InlineData("refresh_token")]
    [InlineData("device_code")]
    [InlineData("request")]
    [InlineData("request_uri")]
    [InlineData("client_secret")]
    [InlineData("client_assertion")]
    [InlineData("client_assertion_type")]
    [InlineData("CLIENT_ID")]
    [InlineData("Scope")]
    [InlineData("")]
    [InlineData("a b")]
    [InlineData("a&b")]
    public void RejectsReservedOrMalformedParameterNames(string name)
    {
        var settings = Valid();
        settings.Profiles["work"].AdditionalAuthorizationParameters[name] = "value";

        AssertOption("Profiles:work:AdditionalAuthorizationParameters", ConfigurationProblem.Parameters, settings);
    }

    [Fact]
    public void EveryOptionReachesTheProfile()
    {
        var profile = Assert.Single(ProfileDefinition.Validate(Full(), PersistenceMode.Plaintext));

        Assert.Equal("my-cli", profile.HostId);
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

        Assert.Equal("my-cli", profile.HostId);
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
            s => s.Profiles["work"].AdditionalAuthorizationParameters["audience"] = marker,
            s => s.Profiles["work"].AdditionalAuthorizationParameters[marker] = "x",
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
        var options = settings.Profiles["work"];
        var scopes = new List<string> { "api.read" };
        var origins = new List<string> { "https://api.example.test" };
        var acrValues = new List<string> { "urn:mfa" };
        (options.Scopes, options.AllowedEndpointOrigins, options.AcrValues) = (scopes, origins, acrValues);
        var store = new MemoryTokenStore();
        var profile = Assert.Single(ProfileDefinition.Validate(settings, PersistenceMode.MemoryOnly));
        var auth = new CliAuthenticator(settings, store, PersistenceMode.MemoryOnly);
        var key = SessionKey.ForProfile(profile);

        settings.HostId = "changed";
        scopes[0] = "changed";
        origins[0] = "https://changed.example.test";
        acrValues[0] = "changed";
        options.AdditionalAuthorizationParameters["audience"] = "changed";
        settings.Profiles.Clear();

        Assert.Equal("my-cli", profile.HostId);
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

    [Fact]
    public void TheRequiredPersistenceDefaultsToProtected()
    {
        var accepted = new CoordinatorTestData.Store(PersistenceMode.Protected);
        _ = new CliAuthenticator(Valid(), accepted, sessionLocks: accepted.Inner);

        var rejected = new CoordinatorTestData.Store(PersistenceMode.Plaintext);
        var error = Assert.Throws<CliAuthException>(
            () => new CliAuthenticator(Valid(), rejected, sessionLocks: rejected.Inner));

        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
        Assert.Equal("The token store does not provide the required persistence.", error.Message);
    }

    [Fact]
    public void EachAllowedOriginCountsOnceInCanonicalOrder()
    {
        var settings = Minimal();
        settings.AllowedEndpointOrigins =
            ["https://b.example.test", "https://A.example.test/", "https://a.example.test:443"];

        Assert.Equal(["https://a.example.test", "https://b.example.test"],
            Validated(settings).AllowedEndpointOrigins.Select(origin => origin.OriginalString));
    }

    private static void AssertOption(string path, string problem, CliAuthSettings? settings)
    {
        var error = Assert.Throws<CliAuthException>(() => ProfileDefinition.Validate(settings, PersistenceMode.Protected));

        Assert.Equal(path, error.ConfigurationPath);
        Assert.Equal($"{path} {problem}", error.Message);
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    private static OidcProfile Validated(CliAuthProfileSettings settings) =>
        ProfileDefinition.Validate("my-cli", "work", settings, PersistenceMode.Protected);

    // A JSON object of exactly this many ASCII bytes.
    private static string ClaimsOfLength(int length) => "{\"x\":\"" + new string('a', length - 8) + "\"}";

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
                AdditionalAuthorizationParameters = { ["audience"] = "https://api.example" }
            }
        }
    };
}
