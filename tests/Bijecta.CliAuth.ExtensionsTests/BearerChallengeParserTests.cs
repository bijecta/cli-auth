using System.Net.Http.Headers;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Extensions;

namespace Bijecta.CliAuth.ExtensionsTests;

public sealed class BearerChallengeParserTests
{
    private const string EntraClaims = "eyJhY2Nlc3NfdG9rZW4iOnsiYWNycyI6eyJlc3NlbnRpYWwiOnRydWUsInZhbHVlIjoiYzEifX19";

    private static HttpResponseHeaders Headers(params string[] lines)
    {
        using var response = new HttpResponseMessage();
        foreach (var line in lines)
        {
            response.Headers.TryAddWithoutValidation("WWW-Authenticate", line);
        }

        return response.Headers;
    }

    private static string Base64Url(string json) =>
        Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    [Fact]
    public void Rfc9470ChallengeParses()
    {
        var challenge = BearerChallengeParser.TryParse(Headers(
            "Bearer error=\"insufficient_user_authentication\", error_description=\"x\", acr_values=\"urn:a urn:b\", max_age=\"300\""));

        Assert.NotNull(challenge);
        Assert.Equal(["urn:a", "urn:b"], challenge.AcrValues);
        Assert.Equal(TimeSpan.FromSeconds(300), challenge.MaxAge);
        Assert.Null(challenge.ClaimsRequest);
    }

    [Fact]
    public void EntraClaimsChallengeParses()
    {
        var challenge = BearerChallengeParser.TryParse(Headers(
            $"Bearer realm=\"\", error=\"insufficient_claims\", claims=\"{EntraClaims}\""));

        Assert.NotNull(challenge);
        Assert.Equal("{\"access_token\":{\"acrs\":{\"essential\":true,\"value\":\"c1\"}}}", challenge.ClaimsRequest);
        Assert.Empty(challenge.AcrValues);
        Assert.Null(challenge.MaxAge);
    }

    [Fact]
    public void StandardBase64ClaimsAreAccepted()
    {
        var json = "{\"a\":\"??>>\"}";
        var standard = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(json));
        Assert.Contains('+', standard);
        var challenge = BearerChallengeParser.TryParse(Headers(
            $"Bearer error=\"insufficient_claims\", claims=\"{standard}\""));
        Assert.Equal(json, challenge?.ClaimsRequest);

        challenge = BearerChallengeParser.TryParse(Headers(
            $"Bearer error=\"insufficient_claims\", claims=\"{Base64Url(json)}\""));
        Assert.Equal(json, challenge?.ClaimsRequest);
    }

    [Fact]
    public void ChallengeAmongSeveralSchemes()
    {
        var challenge = BearerChallengeParser.TryParse(Headers(
            "Basic realm=\"x\", Bearer error=\"insufficient_user_authentication\", acr_values=\"a\""));

        Assert.NotNull(challenge);
        Assert.Equal(["a"], challenge.AcrValues);
    }

    [Fact]
    public void ChallengeInSecondHeaderLineParses()
    {
        var challenge = BearerChallengeParser.TryParse(Headers(
            "Basic realm=\"x\"",
            "Bearer error=\"insufficient_user_authentication\", acr_values=\"a\""));

        Assert.Equal(["a"], challenge?.AcrValues);
    }

    [Fact]
    public void QuotedStringEscapesAreDecoded()
    {
        var challenge = BearerChallengeParser.TryParse(Headers(
            "Bearer error=\"insufficient_user_authentication\", error_description=\"a, \\\"b\\\"\", acr_values=\"a\""));

        Assert.Equal(["a"], challenge?.AcrValues);
    }

    [Theory]
    [InlineData("Bearer error=\"insufficient_user_authentication\", acr_values=\"a")]
    [InlineData("Bearer error=\"insufficient_claims\", claims=\"!!!not-base64!!!\"")]
    [InlineData("Bearer error=\"insufficient_claims\", claims=\"W10\"")]
    [InlineData("Bearer error=\"insufficient_user_authentication\", acr_values=\"a\", max_age=\"-5\"")]
    [InlineData("Bearer error=\"insufficient_user_authentication\", acr_values=\"a\", max_age=\"abc\"")]
    [InlineData("Bearer error=\"insufficient_user_authentication\", acr_values=\"a\", max_age=\"99999999999999999999\"")]
    [InlineData("Bearer error=\"insufficient_user_authentication\", acr_values=\"a\", max_age=\"2592001\"")]
    [InlineData("Bearer error=\"insufficient_claims\"")]
    [InlineData("Basic realm=\"x\"")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(",,, = =")]
    [InlineData("Bearer error=")]
    [InlineData("Bearer \"\"")]
    public void MalformedChallengesDegradeToNoStepUp(string header)
    {
        Assert.Null(BearerChallengeParser.TryParse(Headers(header)));
    }

    [Fact]
    public void StepUpChallengeWithoutRequirementsIsEmpty()
    {
        var challenge = BearerChallengeParser.TryParse(Headers("Bearer error=\"insufficient_user_authentication\""));

        Assert.NotNull(challenge);
        Assert.Empty(challenge.AcrValues);
        Assert.Null(challenge.MaxAge);
        Assert.Null(challenge.ClaimsRequest);
        var options = challenge.ToLoginOptions();
        Assert.True(options.ForceReauthentication);
        Assert.Null(options.AcrValues);
        Assert.Null(options.MaxAge);
        Assert.Null(options.ClaimsRequest);
    }

    [Fact]
    public void MissingHeaderDegradesToNoStepUp()
    {
        Assert.Null(BearerChallengeParser.TryParse(Headers()));
    }

    [Fact]
    public void OversizedClaimsDegradeToNoStepUp()
    {
        var json = "{\"a\":\"" + new string('x', 9000) + "\"}";
        Assert.Null(BearerChallengeParser.TryParse(Headers(
            $"Bearer error=\"insufficient_claims\", claims=\"{Base64Url(json)}\"")));
    }

    [Theory]
    [InlineData("Bearer error=\"invalid_token\"", true)]
    [InlineData("Bearer error=\"invalid_token\", error_description=\"expired\"", true)]
    [InlineData("Bearer", true)]
    [InlineData("Bearer realm=\"api\"", true)]
    [InlineData("Bearer error=\"insufficient_scope\"", false)]
    [InlineData("Bearer error=\"insufficient_user_authentication\", acr_values=\"a\"", false)]
    [InlineData("Basic realm=\"x\"", false)]
    [InlineData("", false)]
    public void InvalidTokenOrBareDetection(string header, bool expected)
    {
        Assert.Equal(expected, BearerChallengeParser.IsInvalidTokenOrBare(Headers(header)));
    }

    [Fact]
    public void NoHeaderIsNotInvalidTokenOrBare()
    {
        Assert.False(BearerChallengeParser.IsInvalidTokenOrBare(Headers()));
    }

    [Fact]
    public void ExceptionNeverExposesClaims()
    {
        var challenge = BearerChallengeParser.TryParse(Headers(
            $"Bearer error=\"insufficient_claims\", claims=\"{EntraClaims}\""))!;
        var exception = new StepUpRequiredException("work", challenge);

        Assert.Equal("The API requires stronger authentication; log in again with the requested requirements.", exception.Message);
        Assert.Equal("work", exception.Profile);
        Assert.Same(challenge, exception.Challenge);
        Assert.DoesNotContain("access_token", exception.ToString());
        Assert.DoesNotContain("essential", exception.ToString());
        Assert.DoesNotContain("essential", exception.Message);
        Assert.DoesNotContain(EntraClaims, exception.ToString());
        Assert.DoesNotContain("access_token", challenge.ToString());
    }

    [Fact]
    public void ToLoginOptionsCarriesRequirements()
    {
        var challenge = BearerChallengeParser.TryParse(Headers(
            "Bearer error=\"insufficient_user_authentication\", acr_values=\"urn:a urn:b\", max_age=\"300\""))!;

        var browser = challenge.ToLoginOptions();
        Assert.Equal(LoginFlow.Browser, browser.Flow);
        Assert.True(browser.ForceReauthentication);
        Assert.Equal(["urn:a", "urn:b"], browser.AcrValues);
        Assert.Equal(TimeSpan.FromSeconds(300), browser.MaxAge);

        Task Handler(DeviceAuthorizationPrompt prompt, CancellationToken token) => Task.CompletedTask;
        var device = challenge.ToLoginOptions(LoginFlow.Device, Handler);
        Assert.Equal(LoginFlow.Device, device.Flow);
        Assert.False(device.ForceReauthentication);
        Assert.Equal(["urn:a", "urn:b"], device.AcrValues);
        Assert.Equal(TimeSpan.FromSeconds(300), device.MaxAge);
    }

    [Fact]
    public void ToLoginOptionsCarriesClaimsAndLeavesAbsentRequirementsUnset()
    {
        var challenge = BearerChallengeParser.TryParse(Headers(
            $"Bearer error=\"insufficient_claims\", claims=\"{EntraClaims}\""))!;

        var options = challenge.ToLoginOptions();
        Assert.Equal(challenge.ClaimsRequest, options.ClaimsRequest);
        Assert.Null(options.AcrValues);
        Assert.Null(options.MaxAge);
    }
}
