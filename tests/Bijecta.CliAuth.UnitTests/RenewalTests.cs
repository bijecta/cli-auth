using Bijecta.CliAuth.Core;
using static Bijecta.CliAuth.UnitTests.CoordinatorTestData;

namespace Bijecta.CliAuth.UnitTests;

// TOK-03: renewing after an API rejected a token, without discarding a newer one (ADR 0009).
public sealed class RenewalTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static AccessToken Rejected(string value = "synthetic-cached-access", DateTimeOffset? expiry = null) =>
        new(value, expiry ?? CoreTestData.Now.AddMinutes(5), ["api.read"]);

    [Fact]
    public async Task RenewWithCurrentTokenRefreshes()
    {
        var fixture = new Fixture();
        await fixture.SeedAsync(Session(fixture.Profile, generation: 2));

        var token = await fixture.Auth().RenewAccessTokenAsync("work", Rejected(), Ct);

        Assert.Equal("synthetic-refreshed-access", token.Value);
        Assert.Equal(1, fixture.Protocol.RefreshCalls);
        var stored = (await fixture.ReadAsync())!;
        Assert.Same(token, stored.AccessToken);
        Assert.Equal(3, stored.Generation);
        Assert.Equal("synthetic-rotated-refresh", stored.RefreshToken);
    }

    [Fact]
    public async Task RenewWithStaleRejectedTokenReturnsStoredWithoutNetwork()
    {
        var fixture = new Fixture();
        await fixture.SeedAsync(Session(fixture.Profile, generation: 2));

        var token = await fixture.Auth().RenewAccessTokenAsync("work", Rejected("synthetic-older-access"), Ct);

        Assert.Equal("synthetic-cached-access", token.Value);
        Assert.Equal(0, fixture.Protocol.RefreshCalls);
        Assert.Equal(0, fixture.Protocol.LoginCalls);
        Assert.Equal(0, fixture.Store.Writes);
        Assert.Equal(2, (await fixture.ReadAsync())!.Generation);
    }

    [Fact]
    public async Task ConcurrentRenewalsRefreshOnce()
    {
        var fixture = new Fixture();
        await fixture.SeedAsync(Session(fixture.Profile, generation: 2));
        var entered = Signal<bool>();
        var release = Signal<bool>();
        fixture.Protocol.Refresh = async (_, _, _) =>
        {
            entered.TrySetResult(true);
            await release.Task;
            return Refreshed();
        };
        var auth = fixture.Auth();
        var first = auth.RenewAccessTokenAsync("work", Rejected(), Ct);
        await Bounded(entered.Task);
        var second = auth.RenewAccessTokenAsync("work", Rejected(), Ct);
        release.SetResult(true);

        var tokens = await Bounded(Task.WhenAll(first, second));
        Assert.Same(tokens[0], tokens[1]);
        Assert.Equal("synthetic-refreshed-access", tokens[0].Value);
        Assert.Equal(1, fixture.Protocol.RefreshCalls);
        Assert.Equal(3, (await fixture.ReadAsync())!.Generation);
    }

    [Fact]
    public async Task RenewEnvironmentTokenIsReauthenticationRequired()
    {
        var profile = CoordinatorTestData.Profile(tokenVariable: "SAMPLE_CLI_TOKEN");
        var store = new Store();
        var failure = new InvalidOperationException("store used");
        store.ReadError = failure;
        store.WriteError = failure;
        store.DeleteError = failure;
        var locks = new ThrowingLocks();
        var protocol = new Protocol();
        var auth = new CliAuthenticator([profile], store, protocol, locks, new Browser(), new Clock(),
            environment: name => name == "SAMPLE_CLI_TOKEN" ? "synthetic-env-token" : null);

        var error = await Assert.ThrowsAsync<CliAuthException>(() =>
            auth.RenewAccessTokenAsync("work", AccessToken.FromEnvironment("synthetic-env-token"), Ct));

        Assert.Equal(AuthErrorCode.ReauthenticationRequired, error.ErrorCode);
        Assert.Equal(0, store.Reads);
        Assert.Equal(0, locks.Calls);
        Assert.Equal(0, protocol.RefreshCalls);
        Assert.Equal(0, protocol.LoginCalls);
    }

    [Fact]
    public async Task RenewWithoutRefreshTokenIsReauthenticationRequired()
    {
        var fixture = new Fixture();
        var original = Session(fixture.Profile, refreshToken: null);
        await fixture.SeedAsync(original);
        await AssertReauthenticationAsync(fixture, Rejected());
        Assert.Same(original, await fixture.ReadAsync());
    }

    [Fact]
    public async Task RenewWhenSignedOutIsReauthenticationRequired()
    {
        var fixture = new Fixture();
        await AssertReauthenticationAsync(fixture, Rejected());

        await fixture.SeedAsync(new StoredSession(1, Guid.NewGuid(), SessionLifecycleState.ReauthenticationRequired));
        await AssertReauthenticationAsync(fixture, Rejected());
    }

    [Fact]
    public async Task RenewComparesTokenValueOrdinal()
    {
        var fixture = new Fixture();
        var expiry = CoreTestData.Now.AddMinutes(5);
        await fixture.SeedAsync(Session(fixture.Profile, expiry: expiry));

        // Same expiry, different value (and different case): stale.
        var token = await fixture.Auth().RenewAccessTokenAsync("work", Rejected("SYNTHETIC-CACHED-ACCESS", expiry), Ct);

        Assert.Equal("synthetic-cached-access", token.Value);
        Assert.Equal(0, fixture.Protocol.RefreshCalls);
    }

    [Fact]
    public async Task RenewWithStaleRejectedTokenRefreshesAnExpiredStoredToken()
    {
        var fixture = new Fixture();
        await fixture.SeedAsync(Session(fixture.Profile, expiry: CoreTestData.Now.AddSeconds(30), generation: 2));

        var token = await fixture.Auth().RenewAccessTokenAsync("work", Rejected("synthetic-older-access"), Ct);

        Assert.Equal("synthetic-refreshed-access", token.Value);
        Assert.Equal(1, fixture.Protocol.RefreshCalls);
    }

    [Fact]
    public async Task RenewAppliesTheAcrCheckAndKeepsTheStoredSession()
    {
        var fixture = new Fixture();
        var original = Session(fixture.Profile, generation: 2,
            context: new AuthenticationContext("urn:mfa", [], null, ["urn:mfa"]));
        await fixture.SeedAsync(original);
        fixture.Protocol.Refresh = (_, _, _) =>
            Task.FromResult(Refreshed(context: new AuthenticationContext("urn:pwd", [], null, [])));

        var error = await Assert.ThrowsAsync<CliAuthException>(() =>
            fixture.Auth().RenewAccessTokenAsync("work", Rejected(), Ct));

        Assert.Equal(AuthErrorCode.ReauthenticationRequired, error.ErrorCode);
        Assert.Same(original, await fixture.ReadAsync());
    }

    [Fact]
    public async Task RenewFailureDoesNotFallBackToTheRejectedToken()
    {
        var fixture = new Fixture();
        await fixture.SeedAsync(Session(fixture.Profile));
        fixture.Protocol.Refresh = (_, _, _) => throw new CliAuthException(AuthErrorCode.NetworkFailure);

        var error = await Assert.ThrowsAsync<CliAuthException>(() =>
            fixture.Auth().RenewAccessTokenAsync("work", Rejected(), Ct));

        Assert.Equal(AuthErrorCode.NetworkFailure, error.ErrorCode);
    }

    private static async Task AssertReauthenticationAsync(Fixture fixture, AccessToken rejected)
    {
        var error = await Assert.ThrowsAsync<CliAuthException>(() =>
            fixture.Auth().RenewAccessTokenAsync("work", rejected, Ct));
        Assert.Equal(AuthErrorCode.ReauthenticationRequired, error.ErrorCode);
        Assert.Equal(0, fixture.Protocol.RefreshCalls);
        Assert.Equal(0, fixture.Protocol.LoginCalls);
    }

    private sealed class ThrowingLocks : ISessionLockProvider
    {
        internal int Calls;
        public ValueTask<IAsyncDisposable> AcquireAsync(SessionKey key, TimeSpan timeout, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            throw new InvalidOperationException("lock used");
        }
    }
}
