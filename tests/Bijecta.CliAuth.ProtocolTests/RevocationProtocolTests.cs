using System.Net;
using System.Text;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.ProtocolTests;

// Logout with revocation through the real protocol adapter and coordinator, against the fake provider (ADR 0007).
public sealed class RevocationProtocolTests
{
    private const string Endpoint = BrowserFixture.Issuer + "/revoke";
    private const string OtherOrigin = "https://other.example.test";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // The Session key depends on the Profile, so seed and check with the one that logs out.
    private static async Task SeedAsync(BrowserFixture f, OidcProfile? profile = null)
    {
        profile ??= f.Profile();
        var session = new StoredSession(4, Guid.NewGuid(), SessionLifecycleState.Active,
            new AccessToken("stored-access", f.Time.GetUtcNow().AddHours(1), profile.Scopes),
            "stored-refresh", new Uri(BrowserFixture.Issuer), BrowserFixture.ClientId, "test-subject");
        await f.Store.WriteAsync(SessionKey.ForProfile(profile), session, Ct);
    }

    private static async Task<RevocationOutcome> LogoutAsync(BrowserFixture f, OidcProfile? profile = null,
        CancellationToken? ct = null)
    {
        var result = await f.Auth(profile: profile).LogoutAsync("work", new LogoutOptions(revokeRefreshToken: true), ct ?? Ct);
        Assert.True(result.LocalSessionRemoved);
        await AssertRemovedAsync(f, profile);
        return result.RevocationOutcome;
    }

    private static async Task AssertRemovedAsync(BrowserFixture f, OidcProfile? profile = null) =>
        Assert.Null(await f.Store.ReadAsync(SessionKey.ForProfile(profile ?? f.Profile()), Ct));

    private static HttpResponseMessage Reply(int status, string body) => new((HttpStatusCode)status)
    {
        Content = new StringContent(body, Encoding.UTF8, "application/json")
    };

    [Theory]
    [InlineData(200, "", RevocationOutcome.Succeeded)]
    [InlineData(200, """{"error":"invalid_token"}""", RevocationOutcome.Succeeded)] // Keycloak, token already invalid
    [InlineData(200, "not json", RevocationOutcome.Succeeded)]
    [InlineData(400, """{"error":"unsupported_token_type"}""", RevocationOutcome.Unsupported)]
    [InlineData(400, """{"error":"invalid_request"}""", RevocationOutcome.Failed)]
    [InlineData(400, "not json", RevocationOutcome.Failed)]
    [InlineData(400, "[]", RevocationOutcome.Failed)]
    [InlineData(400, """{"error":7}""", RevocationOutcome.Failed)]
    [InlineData(400, """{"error":"unsupported_token_type","error":"x"}""", RevocationOutcome.Failed)]
    [InlineData(401, """{"error":"invalid_client"}""", RevocationOutcome.Failed)]
    [InlineData(201, "", RevocationOutcome.Failed)]
    [InlineData(302, "", RevocationOutcome.Failed)]
    [InlineData(503, "", RevocationOutcome.Failed)]
    public async Task TheProvidersAnswerDecidesTheOutcome(int status, string body, RevocationOutcome expected)
    {
        using var f = new BrowserFixture { RevocationEndpoint = Endpoint };
        f.OnRevokeRequest = _ => Task.FromResult(Reply(status, body));
        await SeedAsync(f);

        Assert.Equal(expected, await LogoutAsync(f));

        // No retry, whatever the answer.
        Assert.Equal(1, f.RevokeCalls);
    }

    [Fact]
    public async Task TheRequestCarriesOnlyTheTokenItsTypeAndTheClient()
    {
        using var f = new BrowserFixture { RevocationEndpoint = Endpoint };
        var settings = f.Settings();
        settings.AdditionalAuthorizationParameters.Add("audience", "api");
        var profile = ProfileDefinition.Validate("protocol-tests", "work", settings, PersistenceMode.MemoryOnly);
        await SeedAsync(f, profile);

        await LogoutAsync(f, profile);

        Assert.Equal(new Dictionary<string, string>
        {
            ["token"] = "stored-refresh",
            ["token_type_hint"] = "refresh_token",
            ["client_id"] = BrowserFixture.ClientId
        }, f.RevokeRequest);
    }

    [Fact]
    public async Task RevocationLoadsNoSigningKeys()
    {
        using var f = new BrowserFixture { RevocationEndpoint = Endpoint };
        await SeedAsync(f);
        Assert.Equal(RevocationOutcome.Succeeded, await LogoutAsync(f));
        Assert.Equal(0, f.KeyCalls);
    }

    [Fact]
    public async Task AProviderWithoutTheEndpointIsUnsupported()
    {
        using var f = new BrowserFixture();
        await SeedAsync(f);
        Assert.Equal(RevocationOutcome.Unsupported, await LogoutAsync(f));
        Assert.Equal(0, f.RevokeCalls);
    }

    [Fact]
    public async Task AnEndpointOnAnotherOriginGetsNoToken()
    {
        using var f = new BrowserFixture { RevocationEndpoint = OtherOrigin + "/revoke" };
        await SeedAsync(f);
        Assert.Equal(RevocationOutcome.Failed, await LogoutAsync(f));
        Assert.Equal(0, f.RevokeCalls);
    }

    [Fact]
    public async Task AnEndpointOnAnAllowedOriginIsUsed()
    {
        using var f = new BrowserFixture { RevocationEndpoint = OtherOrigin + "/revoke" };
        var profile = f.Profile(origins: [new Uri(OtherOrigin)]);
        await SeedAsync(f, profile);
        Assert.Equal(RevocationOutcome.Succeeded, await LogoutAsync(f, profile));
        Assert.Equal(1, f.RevokeCalls);
    }

    [Fact]
    public async Task AnUnencryptedEndpointGetsNoToken()
    {
        using var f = new BrowserFixture { RevocationEndpoint = "http://issuer.example.test/realm/revoke" };
        await SeedAsync(f);
        Assert.Equal(RevocationOutcome.Failed, await LogoutAsync(f));
        Assert.Equal(0, f.RevokeCalls);
    }

    [Fact]
    public async Task AnotherIssuersDiscoveryDocumentIsRefused()
    {
        using var f = new BrowserFixture { RevocationEndpoint = Endpoint };
        f.ChangeMetadata = m => { m["issuer"] = OtherOrigin; return m; };
        await SeedAsync(f);
        Assert.Equal(RevocationOutcome.Failed, await LogoutAsync(f));
        Assert.Equal(0, f.RevokeCalls);
    }

    [Fact]
    public async Task AnUnreachableProviderEndsInFailed()
    {
        using var f = new BrowserFixture { RevocationEndpoint = Endpoint };
        f.Override = (_, _) => throw new HttpRequestException("no route");
        await SeedAsync(f);
        Assert.Equal(RevocationOutcome.Failed, await LogoutAsync(f));
        Assert.Equal(0, f.RevokeCalls);
    }

    [Fact]
    public async Task WithoutTheOptionLogoutMakesNoRequest()
    {
        using var f = new BrowserFixture { RevocationEndpoint = Endpoint };
        await SeedAsync(f);

        var result = await f.Auth().LogoutAsync("work", new LogoutOptions(), Ct);

        Assert.True(result.LocalSessionRemoved);
        await AssertRemovedAsync(f);
        Assert.Equal(RevocationOutcome.NotRequested, result.RevocationOutcome);
        Assert.Equal(0, f.MetadataCalls);
        Assert.Equal(0, f.RevokeCalls);
    }

    [Fact(Timeout = 15_000)]
    public async Task ASilentProviderEndsInFailedAfterThirtySeconds()
    {
        using var f = new BrowserFixture { RevocationEndpoint = Endpoint };
        var entered = Silence(f);
        await SeedAsync(f);

        var logout = LogoutAsync(f);
        await entered.WaitAsync(TestContext.Current.CancellationToken);
        f.Time.Advance(TimeSpan.FromSeconds(30));

        Assert.Equal(RevocationOutcome.Failed, await logout);
    }

    [Fact(Timeout = 15_000)]
    public async Task CancellingWhileRevokingKeepsTheSessionRemoved()
    {
        using var f = new BrowserFixture { RevocationEndpoint = Endpoint };
        var entered = Silence(f);
        await SeedAsync(f);
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        var logout = LogoutAsync(f, ct: caller.Token);
        await entered.WaitAsync(TestContext.Current.CancellationToken);
        await caller.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => logout);
        await AssertRemovedAsync(f);
    }

    [Fact]
    public async Task ATransportErrorDoesNotRevealTheToken()
    {
        using var f = new BrowserFixture { RevocationEndpoint = Endpoint };
        f.OnRevokeRequest = _ => throw new InvalidOperationException("stored-refresh");

        var error = await Assert.ThrowsAsync<CliAuthException>(() =>
            f.RevocationProtocol().RevokeAsync(f.Profile(), "stored-refresh", Ct));

        Assert.Equal(AuthErrorCode.NetworkFailure, error.ErrorCode);
        Assert.Null(error.InnerException);
        Assert.DoesNotContain("stored-refresh", error.ToString(), StringComparison.Ordinal);
        Assert.Equal(1, f.RevokeCalls);
    }

    // The revocation request is never answered. The task completes once the request has arrived.
    private static Task Silence(BrowserFixture f)
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        f.OnRevokeRequest = async ct =>
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            throw new InvalidOperationException();
        };
        return entered.Task;
    }
}
