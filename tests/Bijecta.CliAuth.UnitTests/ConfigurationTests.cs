using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.UnitTests;

// LoginOptions validation. ProfileDefinitionTests covers the Profile options.
public sealed class ConfigurationTests
{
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

    [Theory]
    [InlineData("")]
    [InlineData("a b")]
    [InlineData("a\tb")]
    public void AcrValuesRejectEmptyOrSpaceContainingEntries(string value)
    {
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
        Assert.Equal(AuthErrorCode.InvalidConfiguration, Assert.Throws<CliAuthException>(() => new LoginOptions(maxAge: age)).ErrorCode);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(30L * 86_400_000)]
    public void MaxAgeAcceptsTheBounds(long milliseconds)
    {
        var age = TimeSpan.FromMilliseconds(milliseconds);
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
    public void ClaimsRequestOverTheLimitIsRejected()
    {
        const string prefix = "{\"x\":\"";
        var padding = 8192 - prefix.Length - 2;
        AssertClaimsRejected(prefix + new string('a', padding + 1) + "\"}");
    }

    [Fact]
    public void ClaimsRequestAcceptsAnObject()
    {
        const string claims = "{\"id_token\":{\"acr\":{\"essential\":true}}}";
        Assert.Equal(claims, new LoginOptions(claimsRequest: claims).ClaimsRequest);
    }

    private static void AssertClaimsRejected(string claims)
    {
        var login = Assert.Throws<CliAuthException>(() => new LoginOptions(claimsRequest: claims));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, login.ErrorCode);
        if (claims.Length > 0)
        {
            Assert.DoesNotContain(claims.Length > 8 ? claims[..8] : claims, login.Message);
        }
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
