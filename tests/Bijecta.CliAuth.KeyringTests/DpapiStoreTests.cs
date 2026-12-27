using System.Runtime.Versioning;
using System.Text.Json;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Windows;
using Bijecta.CliAuth.Storage.Windows.Internal;
using Bijecta.CliAuth.StorageTests;
using Microsoft.Extensions.Time.Testing;
using static Bijecta.CliAuth.KeyringTests.KeyringTestHelpers;

namespace Bijecta.CliAuth.KeyringTests;

// The shared store behaviour against the Windows store with real DPAPI; skipped on other OSes. Nothing needs cleaning
// up: store.key lives in the store directory, which the base class removes.
[Trait("Category", "Keyring")]
public sealed class DpapiStoreConformanceTests : TokenStoreConformance
{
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
        return (store, store);
    }
}

[Trait("Category", "Keyring")]
public sealed class DpapiStoreTests
{
    private const string KeyFileName = "store.key";
    private const int ErrorAccessDenied = 5;
    private const int ErrorInvalidData = 13;
    private const int NteBadData = unchecked((int)0x80090005);
    private const int NteBadKeyState = unchecked((int)0x8009000B);
    private const string DirectoryPrefix = "bijecta-dpapi-";

    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);
    private static readonly SessionKey Key = new(new string('d', 64));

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
        using var directory = new TemporaryDirectory(DirectoryPrefix);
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
            Assert.Equal("DpapiTokenStore (protected)", reader.ToString());
        }
        finally
        {
            await store.DeleteStoreKeyAsync(Ct);
        }
        Assert.False(File.Exists(Path.Combine(directory.Path, KeyFileName)));
    }

    // A store.key that real DPAPI rejects, as for a copied directory, a new machine, or another user's blob, is
    // definitively not found: the record reads as StorageCorrupt and the next write replaces the key (one login).
    [Fact]
    [SupportedOSPlatform("windows")]
    public async Task ForeignOrDamagedKeyFileIsNotFoundAndLoginRecovers()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Windows DPAPI only.");
            return;
        }
        KeyringTestSupport.RequireAvailable(await DpapiTokenStore.ProbeAsync(Ct));
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        var path = Path.Combine(directory.Path, KeyFileName);
        await new DpapiTokenStore(directory.Path).WriteAsync(Key, Session(), Ct);

        // store.key is the 16-byte key id, then the DPAPI blob: dwVersion (4 bytes) and the provider GUID (16), then
        // dwMasterKeyVersion (4) and the master-key GUID (16), so that GUID is at file offset 40..55.
        foreach (var (name, damage) in new (string, Action<byte[]>)[]
        {
            ("payload byte near the end", contents => contents[^8] ^= 0x5A),
            ("master-key GUID", contents => Guid.NewGuid().ToByteArray().CopyTo(contents, 16 + 24)),
        })
        {
            var contents = await File.ReadAllBytesAsync(path, Ct);
            Assert.True(contents.Length > 16 + 40, name);
            var keyId = new Guid(contents.AsSpan(0, 16), bigEndian: true);
            damage(contents);
            // Overwriting keeps the file's private ACL.
            await File.WriteAllBytesAsync(path, contents, Ct);

            var status = (await new DpapiKeyProtector(directory.Path, null).LoadAsync(keyId, Ct)).Status.ToString();
            Assert.True(status == "NotFound", $"Damaged {name}: lookup status {status}.");
            var error = await Assert.ThrowsAsync<CliAuthException>(
                () => new DpapiTokenStore(directory.Path).ReadAsync(Key, Ct).AsTask());
            Assert.Equal(AuthErrorCode.StorageCorrupt, error.ErrorCode);

            // Login writes the record again under a new key, readable by a fresh instance.
            await new DpapiTokenStore(directory.Path).WriteAsync(Key, Session(), Ct);
            Assert.NotEqual(keyId, await ReadKeyIdAsync(directory.Path));
            Assert.NotNull(await new DpapiTokenStore(directory.Path).ReadAsync(Key, Ct));
        }
    }

    [Fact]
    public async Task ConstructingOnAnotherOsIsStorageUnavailable()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("macOS and Linux only.");
            return;
        }
        var directory = Path.Combine(Path.GetTempPath(), DirectoryPrefix + Guid.NewGuid().ToString("N"));
#pragma warning disable CA1416 // Deliberately uses the Windows store on another OS to check that it refuses.
        var error = Assert.Throws<CliAuthException>(() => new DpapiTokenStore(directory));
        Assert.Equal(ProtectedStoreAvailability.ServiceMissing, await DpapiTokenStore.ProbeAsync(Ct));
#pragma warning restore CA1416
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
        Assert.False(Directory.Exists(directory));
    }

    // Annotated as well as guarded: the platform analyzer does not carry the guard into the lambda.
    [Fact]
    [SupportedOSPlatform("windows")]
    public void InvalidDirectoryIsInvalidConfigurationOnWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Windows only: elsewhere the OS check comes first.");
            return;
        }
        foreach (var path in new[] { "", "   ", @"relative\dir" })
        {
            var error = Assert.Throws<CliAuthException>(() => new DpapiTokenStore(path));
            Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
            Assert.Null(error.InnerException);
        }
    }

    // The tests below drive DpapiKeyProtector through its internal seam with substitute DPAPI operations, so they never
    // call crypt32 and run on every OS. KeyLookup is a shared internal type this project must not name, so lookup
    // outcomes are compared by their status names.
#pragma warning disable CA1416 // The substitute operations never call crypt32; the protector's file logic is portable.

    [Fact]
    public async Task StuckDpapiUnprotectIsStorageUnavailable()
    {
        using var directory = new TemporaryDirectory(DirectoryPrefix);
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
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var stuck = new DpapiKeyProtector(directory.Path, null, time, Stuck(release), FakeUnprotect);
            var saving = stuck.SaveAsync(Guid.NewGuid(), SyntheticKey(), Ct).AsTask();
            await time.Armed.WaitAsync(Wait, Ct);

            time.Advance(TimeSpan.FromSeconds(9));
            Assert.False(saving.IsCompleted);
            time.Advance(TimeSpan.FromSeconds(2));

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

    // The save is abandoned while DPAPI is still running; the caller then clears its own array.
    [Fact]
    public async Task LateSaveUsesItsOwnCopy()
    {
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var protectedInput = new TaskCompletionSource<(byte[] Array, byte[] Seen)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var key = SyntheticKey();
        try
        {
            var protector = new DpapiKeyProtector(directory.Path, null, time, (byte[] input, out int error) =>
            {
                release.Task.Wait(Wait);
                protectedInput.TrySetResult((input, input.ToArray()));
                return FakeProtect(input, out error);
            }, FakeUnprotect);
            var saving = protector.SaveAsync(Guid.NewGuid(), key, Ct).AsTask();
            await time.Armed.WaitAsync(Wait, Ct);

            time.Advance(TimeSpan.FromSeconds(11));
            await Assert.ThrowsAsync<CliAuthException>(() => saving.WaitAsync(Wait, Ct));
            Array.Clear(key);
        }
        finally
        {
            release.TrySetResult();
        }

        var (array, seen) = await protectedInput.Task.WaitAsync(Wait, Ct);
        Assert.Equal(SyntheticKey(), seen);
        AssertGetsCleared(array);
        Assert.False(File.Exists(Path.Combine(directory.Path, KeyFileName)));
    }

    [Fact]
    public async Task LateLoadedKeyIsCleared()
    {
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        var keyId = Guid.NewGuid();
        await NewProtector(directory.Path).SaveAsync(keyId, SyntheticKey(), Ct);

        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var loaded = SyntheticKey();
        try
        {
            var protector = new DpapiKeyProtector(directory.Path, null, time, FakeProtect, (byte[] _, out int error) =>
            {
                release.Task.Wait(Wait);
                error = 0;
                return loaded;
            });
            var loading = protector.LoadAsync(keyId, Ct).AsTask();
            await time.Armed.WaitAsync(Wait, Ct);

            time.Advance(TimeSpan.FromSeconds(11));
            await Assert.ThrowsAsync<CliAuthException>(() => loading.WaitAsync(Wait, Ct));
        }
        finally
        {
            release.TrySetResult();
        }

        AssertGetsCleared(loaded);
    }

    [Fact]
    public async Task StuckProbeIsRefusedAfterTheDefaultDeadline()
    {
        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var probing = DpapiKeyProtector.ProbeAsync(time, Stuck(release), FakeUnprotect, Ct).AsTask();
            await time.Armed.WaitAsync(Wait, Ct);

            time.Advance(TimeSpan.FromSeconds(9));
            Assert.False(probing.IsCompleted);
            time.Advance(TimeSpan.FromSeconds(2));

            Assert.Equal(ProtectedStoreAvailability.Refused, await probing.WaitAsync(Wait, Ct));
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task ProbeOutcomes()
    {
        DpapiTransform failing = (byte[] _, out int error) =>
        {
            error = ErrorAccessDenied;
            return null;
        };
        DpapiTransform otherBytes = (byte[] input, out int error) =>
        {
            error = 0;
            return new byte[input.Length - 2];
        };
        DpapiTransform throwing = (byte[] _, out int _) => throw new DllNotFoundException("synthetic");
        foreach (var (protect, unprotect, expected) in new (DpapiTransform, DpapiTransform, ProtectedStoreAvailability)[]
        {
            (FakeProtect, FakeUnprotect, ProtectedStoreAvailability.Available),
            (failing, FakeUnprotect, ProtectedStoreAvailability.Refused),
            (FakeProtect, failing, ProtectedStoreAvailability.Refused),
            (FakeProtect, otherBytes, ProtectedStoreAvailability.Refused),
            (throwing, FakeUnprotect, ProtectedStoreAvailability.Refused),
        })
        {
            Assert.Equal(expected, await DpapiKeyProtector.ProbeAsync(new FakeTimeProvider(), protect, unprotect, Ct));
        }
    }

    [Fact]
    public async Task KeyFileLookupOutcomes()
    {
        using var directory = new TemporaryDirectory(DirectoryPrefix);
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

        // DPAPI rejecting the blob as invalid, or as another user's or machine's, means the key is gone; any other
        // failure is unavailable.
        foreach (var (code, expected) in new[] { (ErrorInvalidData, "NotFound"), (NteBadData, "NotFound"),
            (NteBadKeyState, "NotFound"), (ErrorAccessDenied, "Unavailable"), (0, "Unavailable") })
        {
            var failing = NewProtector(directory.Path, unprotect: (byte[] _, out int error) =>
            {
                error = code;
                return null;
            });
            Assert.Equal(expected, (await failing.LoadAsync(keyId, Ct)).Status.ToString());
        }
    }

    // Atomic writes never leave a malformed store.key, so only outside tampering can; it reads as not found and the next
    // write replaces it, which costs one login instead of blocking every write.
    [Fact]
    public async Task MalformedKeyFileIsNotFoundAndReplaced()
    {
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        var path = Path.Combine(directory.Path, KeyFileName);
        var keyId = Guid.NewGuid();
        // A real save first, so the directory and file have their private permissions; overwriting keeps them.
        await NewProtector(directory.Path).SaveAsync(keyId, SyntheticKey(), Ct);
        var keyIdBytes = keyId.ToByteArray(bigEndian: true);
        // Shorter than a key id, a key id without a blob, and one byte over the 1 MiB read bound.
        foreach (var malformed in new byte[][] { keyIdBytes[..8], keyIdBytes,
            [.. keyIdBytes, .. new byte[1024 * 1024 - 15]] })
        {
            await File.WriteAllBytesAsync(path, malformed, Ct);
            Assert.Equal("NotFound", (await NewProtector(directory.Path).LoadAsync(keyId, Ct)).Status.ToString());

            await NewProtector(directory.Path).SaveAsync(keyId, SyntheticKey(), Ct);
            var found = await NewProtector(directory.Path).LoadAsync(keyId, Ct);
            Assert.Equal("Found", found.Status.ToString());
            Assert.Equal(SyntheticKey(), found.Key);
        }
    }

    [Fact]
    public async Task ProtectFailureIsStorageUnavailableAndWritesNoKeyFile()
    {
        using var directory = new TemporaryDirectory(DirectoryPrefix);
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
        using var directory = new TemporaryDirectory(DirectoryPrefix);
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
}
