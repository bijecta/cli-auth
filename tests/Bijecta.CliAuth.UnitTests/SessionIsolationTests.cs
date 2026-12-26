using System.Globalization;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.UnitTests;

public sealed class SessionIsolationTests
{
    [Fact]
    public void ScopeOrderingAndDuplicatesDoNotCreateDifferentSessions()
    {
        var first = CoreTestData.Profile(scopes: ["b", "a", "a"]);
        var second = CoreTestData.Profile(scopes: ["openid", "a", "b"]);
        Assert.Equal(SessionKey.ForProfile(first), SessionKey.ForProfile(second));
    }

    [Fact]
    public void IdentityAndSecurityPolicyChangesAreIsolated()
    {
        var baseline = SessionKey.ForProfile(CoreTestData.Profile());
        OidcProfile[] alternatives =
        [
            CoreTestData.Profile(application: "another.cli"),
            CoreTestData.Profile(name: "other"),
            CoreTestData.Profile(issuer: "https://issuer.example.test/"),
            CoreTestData.Profile(issuer: "https://issuer.example.test/Realm"),
            CoreTestData.Profile(issuer: "https://issuer.example.test/realm"),
            CoreTestData.Profile(client: "other-client"),
            CoreTestData.Profile(scopes: ["api.read"]),
            CoreTestData.Profile(scopes: ["API.read"]),
            CoreTestData.Profile(allowLoopbackHttp: true),
            CoreTestData.Profile(persistence: PersistenceMode.Protected),
            CoreTestData.Profile(origins: [new("https://login.example.test")])
        ];
        var keys = alternatives.Select(SessionKey.ForProfile).ToArray();
        Assert.DoesNotContain(baseline, keys);
        Assert.Equal(keys.Length, keys.Distinct().Count());
    }

    [Fact]
    public void KeysAreFixed()
    {
        Assert.Equal("0a9006e5480a091d23d8111a1e4bf9b4f1338047d9a4da760b838200958971d2",
            SessionKey.ForProfile(CoreTestData.Profile(persistence: PersistenceMode.Protected)).Value);
        Assert.Equal("70983f3ddf5fcf58101b428c626e0a314dc4df184bd5f5a8d87d915d62320efb",
            SessionKey.ForProfile(CoreTestData.Profile(scopes: ["offline_access", "api.read"],
                persistence: PersistenceMode.Plaintext)).Value);
        Assert.Equal("f8f4a8be1cf6c297586dcee37988d9e11347d218d40f0bff983a71bddeb2411f",
            SessionKey.ForProfile(CoreTestData.Profile(issuer: "http://127.0.0.1:8080/realm", scopes: ["api.read"],
                allowLoopbackHttp: true, persistence: PersistenceMode.MemoryOnly,
                origins: [new("https://b.example.test:8443"), new("https://a.example.test")])).Value);
        Assert.Equal("3529df9764660826d5d28ec8c58f8bc0b6304ad700505aeab42286db0b36e6b9",
            SessionKey.ForProfile(CoreTestData.Profile(name: "ÉQUIPE", persistence: PersistenceMode.Protected)).Value);
    }

    [Fact]
    public void KeyDoesNotDependOnTheCurrentCulture()
    {
        var culture = CultureInfo.CurrentCulture;
        try
        {
            // Turkish lowercases "I" to a dotless "ı".
            CultureInfo.CurrentCulture = new CultureInfo("tr-TR");
            Assert.Equal("3529df9764660826d5d28ec8c58f8bc0b6304ad700505aeab42286db0b36e6b9",
                SessionKey.ForProfile(CoreTestData.Profile(name: "ÉQUIPE", persistence: PersistenceMode.Protected)).Value);
        }
        finally
        {
            CultureInfo.CurrentCulture = culture;
        }
    }

    [Fact]
    public void TuningAProfileKeepsItsSession()
    {
        var baseline = SessionKey.ForProfile(CoreTestData.Profile());
        OidcProfile[] tuned =
        [
            CoreTestData.Profile(callbackPort: 43821),
            CoreTestData.Profile(callbackPath: "/other/"),
            CoreTestData.Profile(margin: TimeSpan.Zero),
            CoreTestData.Profile(refreshAhead: TimeSpan.FromMinutes(10)),
            CoreTestData.Profile(name: "WORK"),
            CoreTestData.Profile(tokenVariable: "SAMPLE_CLI_TOKEN"),
            CoreTestData.Profile(acrValues: ["mfa"], maxAge: TimeSpan.FromMinutes(5), claims: "{}",
                parameters: [new("audience", "https://api.example.test")])
        ];
        Assert.All(tuned, profile => Assert.Equal(baseline, SessionKey.ForProfile(profile)));
    }

    [Fact]
    public void ListingTheIssuerOriginKeepsTheSession() =>
        Assert.Equal(SessionKey.ForProfile(CoreTestData.Profile()),
            SessionKey.ForProfile(CoreTestData.Profile(origins: [new("https://issuer.example.test")])));

    [Fact]
    public void LengthPrefixesPreventIdentifierConcatenationCollisions()
    {
        Assert.NotEqual(
            SessionKey.ForProfile(CoreTestData.Profile(application: "ab", name: "c")),
            SessionKey.ForProfile(CoreTestData.Profile(application: "a", name: "bc")));
    }

    [Fact]
    public void KeyContainsNoRawConfigurationAndCanBeReconstructed()
    {
        var key = SessionKey.ForProfile(CoreTestData.Profile());
        Assert.Equal(64, key.Value.Length);
        Assert.DoesNotContain("issuer", key.ToString());
        Assert.DoesNotContain("sample", key.ToString());
        Assert.Equal(key, new SessionKey(key.Value.ToUpperInvariant()));
        Assert.Throws<CliAuthException>(() => new SessionKey("../../session"));
    }
}
