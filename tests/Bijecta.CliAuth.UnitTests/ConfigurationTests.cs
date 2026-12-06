using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.UnitTests;

public sealed class ConfigurationTests
{
    [Fact]
    public void ScopeConfigurationIsDefensiveDistinctAndCaseSensitive()
    {
        var input = new List<string> { "api.read", "api.read", "API.read" };
        var profile = CoreTestData.Profile(scopes: input);
        input.Add("admin");
        Assert.Equal(["API.read", "api.read", "openid"], profile.Scopes);
        Assert.DoesNotContain("profile", profile.Scopes);
        Assert.DoesNotContain("offline_access", profile.Scopes);
        Assert.Throws<NotSupportedException>(() => ((IList<string>)profile.Scopes).Add("admin"));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("api read")]
    [InlineData("api\nread")]
    [InlineData("api\\read")]
    [InlineData("api\"read")]
    [InlineData("café")]
    public void RejectsMalformedScopeTokens(string scope)
    {
        var error = Assert.Throws<CliAuthException>(() => CoreTestData.Profile(scopes: [scope]));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
    }

    [Theory]
    [InlineData("http://issuer.example.test")]
    [InlineData("http://127.0.0.1:8080")]
    [InlineData("https://user:password@issuer.example.test")]
    [InlineData("https://issuer.example.test?query=value")]
    [InlineData("https://issuer.example.test?")]
    [InlineData("https://issuer.example.test#fragment")]
    [InlineData("ftp://issuer.example.test")]
    public void RejectsUnsafeIssuerConfiguration(string issuer)
    {
        var error = Assert.Throws<CliAuthException>(() => CoreTestData.Profile(issuer: issuer));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
    }

    [Fact]
    public void LoopbackDevelopmentExceptionRequiresLiteralAddressAndExplicitOptIn()
    {
        var profile = CoreTestData.Profile(issuer: "http://127.0.0.1:8080", allowLoopbackHttp: true);
        Assert.Equal("http://127.0.0.1:8080", profile.Issuer.OriginalString);
        Assert.Throws<CliAuthException>(() => CoreTestData.Profile(issuer: "http://localhost:8080", allowLoopbackHttp: true));
        Assert.Throws<CliAuthException>(() => CoreTestData.Profile(issuer: "http://10.0.0.1:8080", allowLoopbackHttp: true));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(301)]
    public void RejectsOutOfRangeExpiryMargin(int seconds)
    {
        var error = Assert.Throws<CliAuthException>(() => CoreTestData.Profile(margin: TimeSpan.FromSeconds(seconds)));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("bad\nname")]
    public void RejectsInvalidNamespaceIdentifiersWithoutEchoingInput(string application)
    {
        var error = Assert.Throws<CliAuthException>(() => CoreTestData.Profile(application: application));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
        Assert.Equal("Authentication configuration is invalid.", error.Message);
    }

    [Fact]
    public void RejectsInvalidUtf16RatherThanHashingReplacementCharacters()
    {
        var identifier = new string((char)0xd800, 1);
        var error = Assert.Throws<CliAuthException>(() => CoreTestData.Profile(application: identifier));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
    }

    [Theory]
    [InlineData(-1, "/callback/")]
    [InlineData(65536, "/callback/")]
    [InlineData(0, "callback/")]
    [InlineData(0, "/callback")]
    [InlineData(0, "/../callback/")]
    [InlineData(0, "/%2fcallback/")]
    [InlineData(0, "//callback/")]
    [InlineData(0, "/callback/?query")]
    public void RejectsAmbiguousCallbackSettings(int port, string path)
    {
        Assert.Throws<CliAuthException>(() => new BrowserCallbackOptions(port, path));
    }

    [Fact]
    public void FlowSelectionRequiresOnlyItsOwnInteractionSettings()
    {
        var browser = new LoginOptions();
        Assert.Equal(LoginFlow.Browser, browser.Flow);
        Assert.Null(browser.DeviceAuthorizationHandler);
        Assert.Throws<CliAuthException>(() => new LoginOptions(LoginFlow.Device));
        Assert.Throws<CliAuthException>(() => new LoginOptions(LoginFlow.Browser, Present));
        Assert.Throws<CliAuthException>(() => new LoginOptions(LoginFlow.Device, Present, loginHint: "account"));
        Assert.Throws<CliAuthException>(() => new LoginOptions(LoginFlow.Device, Present, forceReauthentication: true));
        Assert.Throws<CliAuthException>(() => new LoginOptions((LoginFlow)99));
        Assert.Equal(LoginFlow.Device, new LoginOptions(LoginFlow.Device, Present).Flow);
    }

    [Fact]
    public void DefaultsRequireProtectedStorageWithoutSelectingAnOs()
    {
        var profile = new OidcProfile("sample", "work", new Uri("https://issuer.example.test"), "client");
        Assert.Equal(PersistenceMode.Protected, profile.Persistence);
        Assert.Equal("127.0.0.1", profile.Callback.Address);
        Assert.Equal(0, profile.Callback.Port);
        Assert.Equal("/callback/", profile.Callback.Path);
        Assert.Equal(TimeSpan.FromSeconds(60), profile.ExpiryMargin);
        Assert.Equal(TimeSpan.FromMinutes(5), profile.RefreshAhead);
    }

    [Theory]
    [InlineData(0, 59)]
    [InlineData(120, 119)]
    [InlineData(60, 1801)]
    public void RejectsAnEarlyRefreshMarginOutsideTheExpiryMarginAndThirtyMinutes(int marginSeconds, int aheadSeconds)
    {
        var error = Assert.Throws<CliAuthException>(() => CoreTestData.Profile(
            margin: marginSeconds == 0 ? null : TimeSpan.FromSeconds(marginSeconds), refreshAhead: TimeSpan.FromSeconds(aheadSeconds)));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
    }

    [Fact]
    public void AnEarlyRefreshMarginEqualToTheExpiryMarginOrThirtyMinutesIsAccepted()
    {
        Assert.Equal(TimeSpan.FromSeconds(60), CoreTestData.Profile(refreshAhead: TimeSpan.FromSeconds(60)).RefreshAhead);
        Assert.Equal(TimeSpan.FromMinutes(30), CoreTestData.Profile(refreshAhead: TimeSpan.FromMinutes(30)).RefreshAhead);
        // The default early margin is never below the largest allowed expiry margin.
        Assert.Equal(TimeSpan.FromMinutes(5), CoreTestData.Profile(margin: TimeSpan.FromSeconds(300)).RefreshAhead);
    }

    [Theory]
    [InlineData("")]
    [InlineData("A=B")]
    [InlineData("A\0B")]
    public void AccessTokenEnvironmentVariableIsValidated(string name)
    {
        var error = Assert.Throws<CliAuthException>(() => CoreTestData.Profile(tokenVariable: name));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
    }

    [Fact]
    public void AccessTokenEnvironmentVariableDoesNotChangeSessionKey()
    {
        var with = CoreTestData.Profile(tokenVariable: "SAMPLE_CLI_TOKEN");
        Assert.Equal("SAMPLE_CLI_TOKEN", with.AccessTokenEnvironmentVariable);
        Assert.Null(CoreTestData.Profile().AccessTokenEnvironmentVariable);
        Assert.Equal(SessionKey.ForProfile(CoreTestData.Profile()), SessionKey.ForProfile(with));
    }

    [Theory]
    [InlineData("")]
    [InlineData("a b")]
    [InlineData("a\tb")]
    public void AcrValuesRejectEmptyOrSpaceContainingEntries(string value)
    {
        var profile = Assert.Throws<CliAuthException>(() => CoreTestData.Profile(acrValues: ["ok", value]));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, profile.ErrorCode);
        var login = Assert.Throws<CliAuthException>(() => new LoginOptions(acrValues: [value]));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, login.ErrorCode);
    }

    [Theory]
    [InlineData(-1000)]
    [InlineData(1500)]
    [InlineData(30L * 86_400_000 + 1000)]
    public void MaxAgeMustBeWholeSecondsWithinThirtyDays(long milliseconds)
    {
        var age = TimeSpan.FromMilliseconds(milliseconds);
        Assert.Equal(AuthErrorCode.InvalidConfiguration, Assert.Throws<CliAuthException>(() => CoreTestData.Profile(maxAge: age)).ErrorCode);
        Assert.Equal(AuthErrorCode.InvalidConfiguration, Assert.Throws<CliAuthException>(() => new LoginOptions(maxAge: age)).ErrorCode);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(30L * 86_400_000)]
    public void MaxAgeAcceptsTheBounds(long milliseconds)
    {
        var age = TimeSpan.FromMilliseconds(milliseconds);
        Assert.Equal(age, CoreTestData.Profile(maxAge: age).MaxAge);
        Assert.Equal(age, new LoginOptions(maxAge: age).MaxAge);
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("not json")]
    [InlineData("{")]
    [InlineData("")]
    [InlineData("{} {}")]
    [InlineData("{\"a\":1,}")]
    public void ClaimsRequestMustBeJsonObjectUnder8KiB(string claims)
    {
        AssertClaimsRejected(claims);
    }

    [Fact]
    public void ClaimsRequestOverTheLimitIsRejectedAndAtTheLimitAccepted()
    {
        const string prefix = "{\"x\":\"";
        var padding = 8192 - prefix.Length - 2;
        var accepted = prefix + new string('a', padding) + "\"}";
        Assert.Equal(8192, accepted.Length);
        Assert.Equal(accepted, CoreTestData.Profile(claims: accepted).ClaimsRequest);
        AssertClaimsRejected(prefix + new string('a', padding + 1) + "\"}");
    }

    [Fact]
    public void ClaimsRequestAcceptsAnObject()
    {
        const string claims = "{\"id_token\":{\"acr\":{\"essential\":true}}}";
        Assert.Equal(claims, CoreTestData.Profile(claims: claims).ClaimsRequest);
        Assert.Equal(claims, new LoginOptions(claimsRequest: claims).ClaimsRequest);
    }

    private static void AssertClaimsRejected(string claims)
    {
        var profile = Assert.Throws<CliAuthException>(() => CoreTestData.Profile(claims: claims));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, profile.ErrorCode);
        if (claims.Length > 0)
        {
            Assert.DoesNotContain(claims.Length > 8 ? claims[..8] : claims, profile.Message);
        }
        var login = Assert.Throws<CliAuthException>(() => new LoginOptions(claimsRequest: claims));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, login.ErrorCode);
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
    [InlineData("")]
    [InlineData("a b")]
    [InlineData("a&b")]
    public void AdditionalParametersRejectReservedOrMalformedNames(string name)
    {
        var error = Assert.Throws<CliAuthException>(() => CoreTestData.Profile(parameters: [new(name, "value")]));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
        Assert.DoesNotContain("value", error.Message);
    }

    [Fact]
    public void AdditionalParametersRejectDuplicateNamesAndAcceptAudience()
    {
        var duplicate = Assert.Throws<CliAuthException>(() =>
            CoreTestData.Profile(parameters: [new("audience", "https://one.example.test"), new("audience", "https://two.example.test")]));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, duplicate.ErrorCode);
        var profile = CoreTestData.Profile(parameters: [new("audience", "https://api.example.test")]);
        Assert.Equal([new KeyValuePair<string, string>("audience", "https://api.example.test")], profile.AdditionalAuthorizationParameters);
        Assert.Empty(CoreTestData.Profile().AdditionalAuthorizationParameters);
        Assert.Empty(CoreTestData.Profile().AcrValues);
    }

    [Fact]
    public void NewProfileOptionsDoNotChangeSessionKey()
    {
        var with = CoreTestData.Profile(acrValues: ["mfa"], maxAge: TimeSpan.FromMinutes(5), claims: "{}",
            parameters: [new("audience", "https://api.example.test")]);
        Assert.Equal(SessionKey.ForProfile(CoreTestData.Profile()), SessionKey.ForProfile(with));
    }

    [Fact]
    public void DeviceLoginAcceptsAcrMaxAgeAndClaims()
    {
        var options = new LoginOptions(LoginFlow.Device, Present, acrValues: ["x"], maxAge: TimeSpan.FromMinutes(5), claimsRequest: "{}");
        Assert.Equal(["x"], options.AcrValues);
        Assert.Equal(TimeSpan.FromMinutes(5), options.MaxAge);
        Assert.Null(new LoginOptions().AcrValues);
    }

    private static Task Present(DeviceAuthorizationPrompt prompt, CancellationToken ct) => Task.CompletedTask;
}
