using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Linux;
using Bijecta.CliAuth.Storage.MacOS;
using Bijecta.CliAuth.Storage.Protected;
using Bijecta.CliAuth.Storage.Windows;
using static Bijecta.CliAuth.KeyringTests.KeyringTestHelpers;

namespace Bijecta.CliAuth.KeyringTests;

// The selection package: it returns the current OS's own store, so only the choice and its edges are tested here.
public sealed class ProtectedTokenStoreTests
{
    private const string DirectoryPrefix = "bijecta-protected-";

    private static readonly SessionKey Key = new(new string('c', 64));

    [Fact]
    public void ReturnsTheStoreOfTheCurrentOs()
    {
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        var store = ProtectedTokenStore.ForCurrentPlatform(directory.Path);

        if (OperatingSystem.IsWindows()) { Assert.IsType<DpapiTokenStore>(store); }
        else if (OperatingSystem.IsMacOS()) { Assert.IsType<KeychainTokenStore>(store); }
        else if (OperatingSystem.IsLinux()) { Assert.IsType<SecretServiceTokenStore>(store); }
        else { Assert.Skip("No protected store on this OS."); }
        Assert.Equal(PersistenceMode.Protected, store.PersistenceMode);
        // CliAuthenticator accepts the store without separate locks.
        Assert.IsAssignableFrom<ISessionLockProvider>(store);
        Assert.False(Directory.Exists(directory.Path));
    }

    // A Host that replaces its own choice of store with the factory keeps its Users' Sessions.
    [Fact]
    [Trait("Category", "Keyring")]
    public async Task ReadsASessionThePlatformStoreWrote()
    {
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        var session = Session();
        if (OperatingSystem.IsWindows())
        {
            KeyringTestSupport.RequireAvailable(await DpapiTokenStore.ProbeAsync(Ct));
            await new DpapiTokenStore(directory.Path).WriteAsync(Key, session, Ct);
            await AssertFactoryReadsAsync(directory.Path, session);
        }
        else if (OperatingSystem.IsMacOS())
        {
            KeyringTestSupport.RequireAvailable(await KeychainTokenStore.ProbeAsync(Ct));
            await using var items = new KeychainItems();
            await items.NewStore(directory.Path).WriteAsync(Key, session, Ct);
            await AssertFactoryReadsAsync(directory.Path, session);
        }
        else if (OperatingSystem.IsLinux())
        {
            KeyringTestSupport.RequireAvailable(await SecretServiceTokenStore.ProbeAsync(Ct));
            await using var items = new SecretServiceItems();
            await items.NewStore(directory.Path).WriteAsync(Key, session, Ct);
            await AssertFactoryReadsAsync(directory.Path, session);
        }
        else
        {
            Assert.Skip("No protected store on this OS.");
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("relative/dir")]
    public void InvalidDirectoryIsInvalidConfiguration(string storageDirectory)
    {
        var error = Assert.Throws<CliAuthException>(() => ProtectedTokenStore.ForCurrentPlatform(storageDirectory));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public async Task AnotherOsHasNoProtectedStore()
    {
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        // The OS is checked before the directory, as in the platform stores.
        foreach (var storageDirectory in new[] { directory.Path, "relative/dir" })
        {
            var error = Assert.Throws<CliAuthException>(() => ProtectedTokenStore.Create(storageDirectory, otherOs: true));
            Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
            Assert.Null(error.InnerException);
        }
        Assert.Equal(ProtectedStoreAvailability.ServiceMissing,
            await ProtectedTokenStore.ProbeAsync(otherOs: true, Ct));
    }

    [Fact]
    public async Task ProbeMatchesThePlatformProbe()
    {
        ProtectedStoreAvailability expected;
        if (OperatingSystem.IsWindows()) { expected = await DpapiTokenStore.ProbeAsync(Ct); }
        else if (OperatingSystem.IsMacOS()) { expected = await KeychainTokenStore.ProbeAsync(Ct); }
        else if (OperatingSystem.IsLinux()) { expected = await SecretServiceTokenStore.ProbeAsync(Ct); }
        else { expected = ProtectedStoreAvailability.ServiceMissing; }

        Assert.Equal(expected, await ProtectedTokenStore.ProbeAsync(Ct));
    }

    [Fact]
    public async Task ProbeObservesCancellation()
    {
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => ProtectedTokenStore.ProbeAsync(cancelled.Token).AsTask());
    }

    private static async Task AssertFactoryReadsAsync(string directory, StoredSession written)
    {
        // The factory's store only reads here, so it creates no keyring entry.
        var read = await ProtectedTokenStore.ForCurrentPlatform(directory).ReadAsync(Key, Ct);
        Assert.NotNull(read);
        Assert.Equal(written.Subject, read.Subject);
        Assert.Equal(written.AccessToken!.Value, read.AccessToken!.Value);
    }
}
