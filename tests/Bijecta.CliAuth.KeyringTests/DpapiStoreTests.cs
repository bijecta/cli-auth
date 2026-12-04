using System.Runtime.Versioning;
using System.Text.Json;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Windows;
using Bijecta.CliAuth.Storage.Windows.Internal;
using Bijecta.CliAuth.StorageTests;
using Microsoft.Extensions.Time.Testing;

namespace Bijecta.CliAuth.KeyringTests;

// The shared store behaviour against the Windows store with real DPAPI; skipped on other OSes.
[Trait("Category", "Keyring")]
public sealed class DpapiStoreConformanceTests : TokenStoreConformance, IAsyncDisposable
{
    private readonly List<DpapiTokenStore> _stores = [];

    protected override PersistenceMode ExpectedMode => PersistenceMode.Protected;

    protected override string RecordFileName(SessionKey key) => key.Value + ".session";

    protected override async ValueTask<(ITokenStore Store, ISessionLockProvider Locks)> CreateStoreAsync(string directory)
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Windows DPAPI only.");
            return default;
        }
        KeyringTestSupport.RequireAvailable(await DpapiTokenStore.ProbeAsync(TestContext.Current.CancellationToken));
        var store = new DpapiTokenStore(directory);
        _stores.Add(store);
        return (store, store);
    }

    public async ValueTask DisposeAsync()
    {
        if (!OperatingSystem.IsWindows()) { return; }
        foreach (var store in _stores)
        {
            // The base class removes its temporary directory, and store.key with it, before this runs; deleting the
            // key then would recreate the directory for the store-wide lease.
            if (Directory.Exists(store.StorageDirectory))
            {
                await store.DeleteStoreKeyAsync(TestContext.Current.CancellationToken);
            }
        }
    }
}

[Trait("Category", "Keyring")]
public sealed class DpapiStoreTests
{
    private const string KeyFileName = "store.key";
    private const int ErrorAccessDenied = 5;
    private const int ErrorInvalidData = 13;
    private const int NteBadData = unchecked((int)0x80090005);

    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);
    private static readonly SessionKey Key = new(new string('d', 64));

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static StoredSession Session() =>
        new(1, Guid.NewGuid(), SessionLifecycleState.Active,
            new AccessToken("synthetic-access", DateTimeOffset.UtcNow.AddMinutes(10), ["openid"]),
            "synthetic-refresh", new Uri("https://issuer.example.test/realm"), "cli", "synthetic-subject");

    [Fact]
    public async Task ProbeReportsAvailable()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Windows DPAPI only.");
            return;
        }
        Assert.Equal(ProtectedStoreAvailability.Available, await DpapiTokenStore.ProbeAsync(Ct));
    }

    // Annotated as well as guarded: the platform analyzer does not carry the guard into the recording lambda.
    [Fact]
    [SupportedOSPlatform("windows")]
    public async Task KeyFileHoldsNoRawKey()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Windows DPAPI only.");
            return;
        }
        using var directory = new TemporaryDirectory();
        byte[]? rawKey = null;
        // Real DPAPI, observed: the recorder copies the 32-byte key the protector hands to CryptProtectData.
        DpapiTransform recordingProtect = (byte[] input, out int error) =>
        {
            rawKey = input.ToArray();
            return Crypt32.Protect(input, out error);
        };
        var store = new DpapiTokenStore(directory.Path, null, TimeProvider.System, recordingProtect, Crypt32.Unprotect);
        try
        {
            await store.WriteAsync(Key, Session(), Ct);

            Assert.NotNull(rawKey);
            Assert.Equal(32, rawKey.Length);
            var keyFile = await File.ReadAllBytesAsync(Path.Combine(directory.Path, KeyFileName), Ct);
            Assert.True(keyFile.Length > 16 + rawKey.Length);
            Assert.Equal(-1, keyFile.AsSpan().IndexOf(rawKey));
            // The file starts with the key id named by store.json, then the DPAPI blob.
            using var storeFile = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(directory.Path, "store.json"), Ct));
            var keyId = Guid.ParseExact(storeFile.RootElement.GetProperty("keyId").GetString()!, "N");
            Assert.Equal(keyId.ToByteArray(bigEndian: true), keyFile[..16]);

            // Another instance unprotects the key with real DPAPI and reads the record.
            var reader = new DpapiTokenStore(directory.Path);
            Assert.NotNull(await reader.ReadAsync(Key, Ct));
        }
        finally
        {
            await store.DeleteStoreKeyAsync(Ct);
        }
        Assert.False(File.Exists(Path.Combine(directory.Path, KeyFileName)));
    }

    [Fact]
    public void ConstructingOnAnotherOsIsStorageUnavailable()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("macOS and Linux only.");
            return;
        }
        var directory = Path.Combine(Path.GetTempPath(), "bijecta-dpapi-" + Guid.NewGuid().ToString("N"));
#pragma warning disable CA1416 // Deliberately constructs the Windows store on another OS to check that it refuses.
        var error = Assert.Throws<CliAuthException>(() => new DpapiTokenStore(directory));
#pragma warning restore CA1416
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
        Assert.False(Directory.Exists(directory));
    }

    // The tests below drive DpapiKeyProtector through its internal seam with substitute DPAPI operations, so they never
    // call crypt32 and run on every OS. KeyLookup is a shared internal type this project must not name, so lookup
    // outcomes are compared by their status names.
#pragma warning disable CA1416 // The substitute operations never call crypt32; the protector's file logic is portable.

    [Fact]
    public async Task StuckDpapiUnprotectIsStorageUnavailable()
    {
        using var directory = new TemporaryDirectory();
        var keyId = Guid.NewGuid();
        await NewProtector(directory.Path).SaveAsync(keyId, SyntheticKey(), Ct);

        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var stuck = new DpapiKeyProtector(directory.Path, null, time, FakeProtect, Stuck(release));
            var loading = stuck.LoadAsync(keyId, Ct).AsTask();
            await time.Armed.WaitAsync(Wait, Ct);

            time.Advance(TimeSpan.FromSeconds(9));
            Assert.False(loading.IsCompleted);
            time.Advance(TimeSpan.FromSeconds(2));

            var error = await Assert.ThrowsAsync<CliAuthException>(() => loading.WaitAsync(Wait, Ct));
            Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
            Assert.Null(error.InnerException);
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task StuckDpapiProtectIsStorageUnavailable()
    {
        using var directory = new TemporaryDirectory();
        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var stuck = new DpapiKeyProtector(directory.Path, null, time, Stuck(release), FakeUnprotect);
            var saving = stuck.SaveAsync(Guid.NewGuid(), SyntheticKey(), Ct).AsTask();
            await time.Armed.WaitAsync(Wait, Ct);

            time.Advance(KeyringDeadline + TimeSpan.FromSeconds(1));

            var error = await Assert.ThrowsAsync<CliAuthException>(() => saving.WaitAsync(Wait, Ct));
            Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
            Assert.Null(error.InnerException);
            Assert.False(File.Exists(Path.Combine(directory.Path, KeyFileName)));
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task KeyFileLookupOutcomes()
    {
        using var directory = new TemporaryDirectory();
        var keyId = Guid.NewGuid();
        Assert.Equal("NotFound", (await NewProtector(directory.Path).LoadAsync(keyId, Ct)).Status.ToString());

        var key = SyntheticKey();
        byte[]? protectInput = null;
        var saver = NewProtector(directory.Path, protect: (byte[] input, out int error) =>
        {
            protectInput = input;
            return FakeProtect(input, out error);
        });
        await saver.SaveAsync(keyId, key, Ct);
        // The native call got the protector's own copy, cleared afterwards; the caller's array is untouched.
        Assert.NotNull(protectInput);
        Assert.NotSame(key, protectInput);
        Assert.All(protectInput, b => Assert.Equal(0, b));
        Assert.Equal(SyntheticKey(), key);

        var found = await NewProtector(directory.Path).LoadAsync(keyId, Ct);
        Assert.Equal("Found", found.Status.ToString());
        Assert.Equal(key, found.Key);

        // Another key id's file is not this key's.
        Assert.Equal("NotFound", (await NewProtector(directory.Path).LoadAsync(Guid.NewGuid(), Ct)).Status.ToString());

        // DPAPI rejecting the blob as invalid means the key is gone; any other failure is unavailable.
        foreach (var (code, expected) in new[] { (ErrorInvalidData, "NotFound"), (NteBadData, "NotFound"),
            (ErrorAccessDenied, "Unavailable"), (0, "Unavailable") })
        {
            var failing = NewProtector(directory.Path, unprotect: (byte[] _, out int error) =>
            {
                error = code;
                return null;
            });
            Assert.Equal(expected, (await failing.LoadAsync(keyId, Ct)).Status.ToString());
        }
    }

    [Fact]
    public async Task ProtectFailureIsStorageUnavailableAndWritesNoKeyFile()
    {
        using var directory = new TemporaryDirectory();
        var failing = NewProtector(directory.Path, protect: (byte[] _, out int error) =>
        {
            error = ErrorAccessDenied;
            return null;
        });
        var error = await Assert.ThrowsAsync<CliAuthException>(() => failing.SaveAsync(Guid.NewGuid(), SyntheticKey(), Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
        Assert.False(File.Exists(Path.Combine(directory.Path, KeyFileName)));
    }

    [Fact]
    public async Task DeleteRemovesTheKeyFileOnlyForItsKeyId()
    {
        using var directory = new TemporaryDirectory();
        var protector = NewProtector(directory.Path);
        var keyId = Guid.NewGuid();
        var path = Path.Combine(directory.Path, KeyFileName);

        await protector.DeleteAsync(keyId, Ct); // No file: success.
        await protector.SaveAsync(keyId, SyntheticKey(), Ct);
        await protector.DeleteAsync(Guid.NewGuid(), Ct);
        Assert.True(File.Exists(path));
        await protector.DeleteAsync(keyId, Ct);
        Assert.False(File.Exists(path));
        await protector.DeleteAsync(keyId, Ct);
    }

    private static DpapiKeyProtector NewProtector(string directory, DpapiTransform? protect = null,
        DpapiTransform? unprotect = null) =>
        new(directory, null, new FakeTimeProvider(), protect ?? FakeProtect, unprotect ?? FakeUnprotect);

#pragma warning restore CA1416

    private static readonly TimeSpan KeyringDeadline = TimeSpan.FromSeconds(10);

    private static byte[] SyntheticKey() => [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

    // A reversible stand-in for DPAPI: a marker, then the input with every byte flipped.
    private static byte[]? FakeProtect(byte[] input, out int error)
    {
        error = 0;
        return [0xB1, 0x0B, .. input.Select(b => (byte)~b)];
    }

    private static byte[]? FakeUnprotect(byte[] input, out int error)
    {
        if (input.Length < 2 || input[0] != 0xB1 || input[1] != 0x0B)
        {
            error = ErrorInvalidData;
            return null;
        }
        error = 0;
        return [.. input.Skip(2).Select(b => (byte)~b)];
    }

    // Blocks a pool thread like a stuck native call, but never longer than the test's own wait.
    private static DpapiTransform Stuck(TaskCompletionSource release) => (byte[] _, out int error) =>
    {
        release.Task.Wait(Wait);
        error = ErrorAccessDenied;
        return null;
    };

    // Signals once a timer (the keyring call's deadline) is armed, so the test advances the clock only after that.
    private sealed class ArmedTimeProvider : FakeTimeProvider
    {
        private readonly TaskCompletionSource _armed = new(TaskCreationOptions.RunContinuationsAsynchronously);

        internal Task Armed => _armed.Task;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = base.CreateTimer(callback, state, dueTime, period);
            _armed.TrySetResult();
            return timer;
        }
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        internal string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(),
            "bijecta-dpapi-" + Guid.NewGuid().ToString("N"));

        public void Dispose()
        {
            if (Directory.Exists(Path)) { Directory.Delete(Path, recursive: true); }
        }
    }
}
