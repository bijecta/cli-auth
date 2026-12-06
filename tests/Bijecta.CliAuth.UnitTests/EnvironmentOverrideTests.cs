using Bijecta.CliAuth.Core;
using static Bijecta.CliAuth.UnitTests.CoordinatorTestData;

namespace Bijecta.CliAuth.UnitTests;

public sealed class EnvironmentOverrideTests
{
    private const string Variable = "SAMPLE_CLI_TOKEN";

    [Fact]
    public async Task SetVariableReturnsEnvironmentToken()
    {
        var harness = new Harness();
        harness.Environment[Variable] = "synthetic-env-token";
        var token = await harness.Auth().GetAccessTokenAsync("work", TestContext.Current.CancellationToken);
        Assert.Equal("synthetic-env-token", token.Value);
        Assert.Equal(AccessTokenSource.Environment, token.Source);
        Assert.Null(token.ExpiresAtUtc);
    }

    [Fact]
    public async Task OverrideDoesNotTouchStoreOrLocks()
    {
        var harness = new Harness();
        harness.Environment[Variable] = "synthetic-env-token";
        var failure = new InvalidOperationException("store used");
        harness.Store.ReadError = failure;
        harness.Store.WriteError = failure;
        harness.Store.DeleteError = failure;
        var locks = new ThrowingLocks();
        var auth = new CliAuthenticator([harness.Profile], harness.Store, harness.Protocol, locks, harness.Browser,
            harness.Clock, environment: harness.Read);
        var token = await auth.GetAccessTokenAsync("work", TestContext.Current.CancellationToken);
        Assert.Equal("synthetic-env-token", token.Value);
        Assert.Equal(0, harness.Store.Reads);
        Assert.Equal(0, harness.Store.Writes);
        Assert.Equal(0, harness.Store.Deletes);
        Assert.Equal(0, locks.Calls);
        Assert.Equal(0, harness.Protocol.RefreshCalls);
        Assert.Equal(0, harness.Protocol.LoginCalls);
    }

    [Fact]
    public async Task OverrideLeavesStoredSessionUntouched()
    {
        var harness = new Harness();
        var ct = TestContext.Current.CancellationToken;
        await harness.SeedAsync(Session(harness.Profile, generation: 3));
        harness.Environment[Variable] = "synthetic-env-token";
        Assert.Equal("synthetic-env-token", (await harness.Auth().GetAccessTokenAsync("work", ct)).Value);
        harness.Environment.Remove(Variable);
        var stored = await harness.Auth().GetAccessTokenAsync("work", ct);
        Assert.Equal("synthetic-cached-access", stored.Value);
        Assert.Equal(AccessTokenSource.Stored, stored.Source);
        Assert.Equal(3, (await harness.ReadAsync())!.Generation);
    }

    [Fact]
    public async Task NewlineTerminatedValueIsTrimmed()
    {
        var harness = new Harness();
        harness.Environment[Variable] = "synthetic-env-token\n";
        var token = await harness.Auth().GetAccessTokenAsync("work", TestContext.Current.CancellationToken);
        Assert.Equal("synthetic-env-token", token.Value);
    }

    [Fact]
    public Task WhitespaceOnlyValueIsIgnored() => AssertIgnoredAsync(" \t\n");

    [Fact]
    public Task EmptyValueIsIgnored() => AssertIgnoredAsync("");

    private static async Task AssertIgnoredAsync(string value)
    {
        var harness = new Harness();
        harness.Environment[Variable] = value;
        var error = await Assert.ThrowsAsync<CliAuthException>(() =>
            harness.Auth().GetAccessTokenAsync("work", TestContext.Current.CancellationToken));
        Assert.Equal(AuthErrorCode.ReauthenticationRequired, error.ErrorCode);
        Assert.Equal(1, harness.Store.Reads);
    }

    [Fact]
    public async Task InnerWhitespaceIsInvalidRequest()
    {
        var harness = new Harness();
        harness.Environment[Variable] = "a b";
        var error = await Assert.ThrowsAsync<CliAuthException>(() =>
            harness.Auth().GetAccessTokenAsync("work", TestContext.Current.CancellationToken));
        Assert.Equal(AuthErrorCode.InvalidRequest, error.ErrorCode);
        Assert.Equal(0, harness.Store.Reads);
    }

    [Fact]
    public async Task ErrorsDoNotContainValue()
    {
        const string secret = "synthetic-secret-value with-space";
        var harness = new Harness();
        harness.Environment[Variable] = secret;
        var error = await Assert.ThrowsAsync<CliAuthException>(() =>
            harness.Auth().GetAccessTokenAsync("work", TestContext.Current.CancellationToken));
        Assert.DoesNotContain("synthetic-secret-value", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("synthetic-secret-value", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoginAndLogoutUnaffectedByOverride()
    {
        var harness = new Harness();
        var ct = TestContext.Current.CancellationToken;
        harness.Environment[Variable] = "synthetic-env-token";
        var auth = harness.Auth();
        await auth.LoginAsync("work", new LoginOptions(), ct);
        Assert.Equal(1, harness.Protocol.LoginCalls);
        Assert.Equal("synthetic-access-synthetic-subject", (await harness.ReadAsync())!.AccessToken!.Value);
        Assert.True((await auth.LogoutAsync("work", new LogoutOptions(), ct)).LocalSessionRemoved);
        Assert.Null(await harness.ReadAsync());
        harness.Environment.Remove(Variable);
        Assert.Equal(SessionStatusKind.None, (await auth.GetStatusAsync("work", ct)).Kind);
    }

    [Fact]
    public async Task UnsetVariableUsesNormalPath()
    {
        var harness = new Harness();
        await harness.SeedAsync(Session(harness.Profile));
        var token = await harness.Auth().GetAccessTokenAsync("work", TestContext.Current.CancellationToken);
        Assert.Equal("synthetic-cached-access", token.Value);
        Assert.Equal(AccessTokenSource.Stored, token.Source);
        Assert.Equal(1, harness.Store.Reads);
    }

    [Fact]
    public async Task ProfileWithoutVariableIgnoresEnvironment()
    {
        var harness = new Harness(Profile());
        var other = Profile("other", tokenVariable: Variable);
        harness.Environment[Variable] = "synthetic-env-token";
        await harness.SeedAsync(Session(harness.Profile));
        var auth = new CliAuthenticator([harness.Profile, other], harness.Store, harness.Protocol, harness.Store.Inner,
            harness.Browser, harness.Clock, environment: harness.Read);
        var token = await auth.GetAccessTokenAsync("work", TestContext.Current.CancellationToken);
        Assert.Equal("synthetic-cached-access", token.Value);
        Assert.Equal("synthetic-env-token", (await auth.GetAccessTokenAsync("other", TestContext.Current.CancellationToken)).Value);
    }

    [Fact]
    public async Task StatusReportsEnvironmentOverride()
    {
        var harness = new Harness();
        harness.Environment[Variable] = "synthetic-env-token";
        var status = await harness.Auth().GetStatusAsync("work", TestContext.Current.CancellationToken);
        Assert.Equal(SessionStatusKind.EnvironmentOverride, status.Kind);
        Assert.Null(status.ExpiresAtUtc);
        Assert.Null(status.Subject);
        Assert.Null(status.Issuer);
    }

    [Fact]
    public async Task StatusIgnoresUnreadableStoreWhenOverridden()
    {
        var harness = new Harness();
        harness.Environment[Variable] = "synthetic-env-token";
        harness.Store.ReadError = new CliAuthException(AuthErrorCode.StorageCorrupt);
        var locks = new ThrowingLocks();
        var auth = new CliAuthenticator([harness.Profile], harness.Store, harness.Protocol, locks, harness.Browser,
            harness.Clock, environment: harness.Read);
        var status = await auth.GetStatusAsync("work", TestContext.Current.CancellationToken);
        Assert.Equal(SessionStatusKind.EnvironmentOverride, status.Kind);
        Assert.Equal(0, harness.Store.Reads);
        Assert.Equal(0, locks.Calls);
    }

    [Fact]
    public async Task ListReportsOverridePerProfile()
    {
        var harness = new Harness();
        var other = Profile("other", tokenVariable: "OTHER_CLI_TOKEN");
        harness.Environment[Variable] = "synthetic-env-token";
        var auth = new CliAuthenticator([harness.Profile, other], harness.Store, harness.Protocol, harness.Store.Inner,
            harness.Browser, harness.Clock, environment: harness.Read);
        var entries = await auth.ListSessionsAsync(TestContext.Current.CancellationToken);
        Assert.Equal(SessionStatusKind.EnvironmentOverride, entries.Single(e => e.ProfileName == "work").Status!.Kind);
        Assert.Equal(SessionStatusKind.None, entries.Single(e => e.ProfileName == "other").Status!.Kind);
    }

    [Fact]
    public async Task ListWithCorruptRecordStillReportsOverride()
    {
        var harness = new Harness();
        harness.Environment[Variable] = "synthetic-env-token";
        harness.Store.ReadError = new CliAuthException(AuthErrorCode.StorageCorrupt);
        var entry = Assert.Single(await harness.Auth().ListSessionsAsync(TestContext.Current.CancellationToken));
        Assert.Null(entry.Error);
        Assert.Equal(SessionStatusKind.EnvironmentOverride, entry.Status!.Kind);
    }

    [Fact]
    public async Task ListReportsMalformedValueAsProfileError()
    {
        var harness = new Harness();
        harness.Environment[Variable] = "a b";
        var entry = Assert.Single(await harness.Auth().ListSessionsAsync(TestContext.Current.CancellationToken));
        Assert.Equal(AuthErrorCode.InvalidRequest, entry.Error);
    }

    [Theory]
    [InlineData("synthetic-env-token")]
    [InlineData(" \t\n")]
    public async Task StatusAndTokenAgree(string value)
    {
        var harness = new Harness();
        var ct = TestContext.Current.CancellationToken;
        harness.Environment[Variable] = value;
        var auth = harness.Auth();
        var status = await auth.GetStatusAsync("work", ct);
        if (status.Kind == SessionStatusKind.EnvironmentOverride)
        {
            Assert.Equal(value, (await auth.GetAccessTokenAsync("work", ct)).Value);
        }
        else
        {
            Assert.NotEqual(SessionStatusKind.EnvironmentOverride, status.Kind);
            await Assert.ThrowsAsync<CliAuthException>(() => auth.GetAccessTokenAsync("work", ct));
        }
    }

    private sealed class Harness(OidcProfile? profile = null)
    {
        internal OidcProfile Profile { get; } = profile ?? CoordinatorTestData.Profile(tokenVariable: Variable);
        internal Dictionary<string, string> Environment { get; } = new(StringComparer.Ordinal);
        internal Store Store { get; } = new();
        internal Protocol Protocol { get; } = new();
        internal Clock Clock { get; } = new();
        internal Browser Browser { get; } = new();
        internal SessionKey Key => SessionKey.ForProfile(Profile);
        internal string? Read(string name) => Environment.TryGetValue(name, out var value) ? value : null;
        internal CliAuthenticator Auth() =>
            new([Profile], Store, Protocol, Store.Inner, Browser, Clock, environment: Read);
        internal ValueTask SeedAsync(StoredSession session) => Store.Inner.WriteAsync(Key, session, TestContext.Current.CancellationToken);
        internal ValueTask<StoredSession?> ReadAsync() => Store.Inner.ReadAsync(Key, TestContext.Current.CancellationToken);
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
