using Bijecta.CliAuth.Core;
using static Bijecta.CliAuth.UnitTests.CoordinatorTestData;

namespace Bijecta.CliAuth.UnitTests;

public sealed class AuthenticatorCompositionTests
{
    [Fact]
    public void ConstructionSnapshotsProfilesWithoutProviderStorageBrowserOrClockWork()
    {
        var fixture = new Fixture();
        var profiles = new List<OidcProfile> { fixture.Profile };
        _ = new CliAuthenticator(profiles, fixture.Store, fixture.Protocol, fixture.Store.Inner,
            fixture.Browser, fixture.Clock);
        profiles.Clear();
        Assert.Equal(0, fixture.Store.Reads);
        Assert.Equal(0, fixture.Store.Writes);
        Assert.Equal(0, fixture.Store.Deletes);
        Assert.Equal(0, fixture.Protocol.LoginCalls);
        Assert.Equal(0, fixture.Protocol.RevokeCalls);
        Assert.Equal(0, fixture.Browser.Calls);
        Assert.Equal(0, fixture.Clock.Reads);
    }

    [Fact]
    public async Task SnapshotSurvivesCallerCollectionChangesAndNamesIgnoreCase()
    {
        var profiles = new List<OidcProfile> { Profile("Work") };
        var auth = new CliAuthenticator(profiles, new MemoryTokenStore(), new Protocol());
        profiles.Clear();
        var ct = TestContext.Current.CancellationToken;
        Assert.Equal(SessionStatusKind.None, (await auth.GetStatusAsync("work", ct)).Kind);
        Assert.Equal(SessionStatusKind.None, (await auth.GetStatusAsync("WORK", ct)).Kind);
        Assert.Equal("Work", Assert.Single(await auth.ListSessionsAsync(ct)).ProfileName);
    }

    [Fact]
    public void NamesThatDifferOnlyInCaseAreDuplicates() =>
        AssertConfiguration(() => new CliAuthenticator([Profile("work"), Profile("Work")], new MemoryTokenStore(), new Protocol()));

    [Fact]
    public void NamesAreComparedByTheirLowercaseForm() =>
        _ = new CliAuthenticator([Profile("\u03C2"), Profile("\u03C3")], new MemoryTokenStore(), new Protocol());

    [Fact]
    public void RejectsDuplicateProfilesMissingLocksAndForeignIntrinsicLocks()
    {
        var memory = new MemoryTokenStore();
        AssertConfiguration(() => new CliAuthenticator([Profile(), Profile()], memory, new Protocol()));
        AssertConfiguration(() => new CliAuthenticator([], memory, new Protocol()));
        AssertConfiguration(() => new CliAuthenticator(null!, memory, new Protocol()));
        AssertConfiguration(() => new CliAuthenticator([Profile()], null!, new Protocol()));
        AssertConfiguration(() => new CliAuthenticator([null!], memory, new Protocol()));
        AssertConfiguration(() => new CliAuthenticator([Profile()], new Store(), new Protocol()));
        AssertConfiguration(() => new CliAuthenticator([Profile()], memory, new Protocol(), sessionLocks: new MemoryTokenStore()));
    }

    [Fact]
    public void PersistenceMustMatchTheBackendForEveryProfile()
    {
        Assert.Equal(PersistenceMode.MemoryOnly, new MemoryTokenStore().PersistenceMode);
        AssertConfiguration(() => new CliAuthenticator([Profile(persistence: PersistenceMode.Protected)], new MemoryTokenStore(), new Protocol()));
        AssertConfiguration(() => new CliAuthenticator([Profile(), Profile("other", PersistenceMode.Protected)], new MemoryTokenStore(), new Protocol()));
        var protectedFake = new Store(PersistenceMode.Protected);
        AssertConfiguration(() => new CliAuthenticator([Profile()], protectedFake, new Protocol(), protectedFake.Inner));
        _ = new CliAuthenticator([Profile(persistence: PersistenceMode.Protected)], protectedFake, new Protocol(), protectedFake.Inner);
        var invalid = new Store((PersistenceMode)99);
        AssertConfiguration(() => new CliAuthenticator([Profile()], invalid, new Protocol(), invalid.Inner));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(2147483648)]
    public void RejectsInvalidLockTimeouts(long milliseconds)
    {
        var error = Assert.Throws<CliAuthException>(() => new CliAuthenticator([Profile()], new MemoryTokenStore(),
            new Protocol(), sessionLeaseTimeout: TimeSpan.FromMilliseconds(milliseconds)));

        Assert.Equal("The session lease timeout is out of range.", error.Message);
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
        Assert.Null(error.ConfigurationPath);
    }

    [Fact]
    public async Task PublicInstanceHasLocalOperationsWithoutNetwork()
    {
        var ct = TestContext.Current.CancellationToken;
        var memory = new MemoryTokenStore();
        var settings = new CliAuthSettings
        {
            HostId = "sample.cli",
            Profiles = { ["work"] = new() { Issuer = "https://issuer.example.test", ClientId = "sample-client" } }
        };
        var auth = new CliAuthenticator(settings, memory, PersistenceMode.MemoryOnly);
        Assert.Equal(SessionStatusKind.None, (await auth.GetStatusAsync("work", ct)).Kind);
        var missing = await Assert.ThrowsAsync<CliAuthException>(() => auth.GetAccessTokenAsync("work", ct));
        Assert.Equal(AuthErrorCode.ReauthenticationRequired, missing.ErrorCode);
        Assert.True((await auth.LogoutAsync("work", new LogoutOptions(), ct)).LocalSessionRemoved);
    }

    [Fact]
    public async Task InvalidLockLeaseFailsBeforeAnyStoreRead()
    {
        var store = new Store();
        var auth = new CliAuthenticator([Profile()], store, new Protocol(), new EmptyLocks());
        var error = await Assert.ThrowsAsync<CliAuthException>(() =>
            auth.GetStatusAsync("work", TestContext.Current.CancellationToken));
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Equal(0, store.Reads);
    }

    private sealed class EmptyLocks : ISessionLockProvider
    {
        public ValueTask<IAsyncDisposable> AcquireAsync(SessionKey key, TimeSpan timeout, CancellationToken ct) =>
            ValueTask.FromResult<IAsyncDisposable>(null!);
    }

    private static void AssertConfiguration(Func<CliAuthenticator> construct) =>
        Assert.Equal(AuthErrorCode.InvalidConfiguration, Assert.Throws<CliAuthException>(construct).ErrorCode);
}
