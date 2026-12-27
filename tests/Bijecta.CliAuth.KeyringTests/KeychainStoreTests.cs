using System.Diagnostics;
using System.Runtime.ExceptionServices;
using System.Runtime.Versioning;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.MacOS;
using Bijecta.CliAuth.Storage.MacOS.Internal;
using Bijecta.CliAuth.StorageTests;
using Microsoft.Extensions.Time.Testing;
using static Bijecta.CliAuth.KeyringTests.KeyringTestHelpers;

namespace Bijecta.CliAuth.KeyringTests;

// The shared store behaviour against the macOS store with the real login keychain; skipped on other OSes. Every
// keychain item a test creates is recorded and deleted when the test class is disposed, even after a failure: the base
// class removes each temporary directory, and store.json with it, before that.
[Trait("Category", "Keyring")]
public sealed class KeychainStoreConformanceTests : TokenStoreConformance, IAsyncDisposable
{
    private KeychainItems? _items;

    protected override PersistenceMode ExpectedMode => PersistenceMode.Protected;

    protected override string RecordFileName(SessionKey key) => key.Value + ".session";

    protected override async ValueTask<(ITokenStore Store, ISessionLockProvider Locks)> CreateStoreAsync(string directory)
    {
        if (!OperatingSystem.IsMacOS())
        {
            Assert.Skip("macOS Keychain only.");
            return default;
        }
        KeyringTestSupport.RequireAvailable(await KeychainTokenStore.ProbeAsync(TestContext.Current.CancellationToken));
        _items ??= new KeychainItems();
        var store = _items.NewStore(directory);
        return (store, store);
    }

    public async ValueTask DisposeAsync()
    {
        if (OperatingSystem.IsMacOS() && _items is { } items) { await items.DisposeAsync(); }
    }
}

[Trait("Category", "Keyring")]
public sealed class KeychainStoreTests
{
    private const string Service = "Bijecta.CliAuth";
    private const string Label = "Bijecta.CliAuth store key";
    private const int ErrSecItemNotFound = -25300;
    private const int ErrSecDuplicateItem = -25299;
    private const int ErrSecInteractionNotAllowed = -25308;
    private const int ErrSecAuthFailed = -25293;
    private const int ErrSecNoDefaultKeychain = -25307;
    private const string DirectoryPrefix = "bijecta-keychain-";

    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);
    private static readonly SessionKey Key = new(new string('e', 64));

    [Fact]
    public async Task ProbeReportsAvailable()
    {
        if (!OperatingSystem.IsMacOS())
        {
            Assert.Skip("macOS Keychain only.");
            return;
        }
        var availability = await KeychainTokenStore.ProbeAsync(Ct);
        // Locally a missing or locked keychain skips; CI requires an unlocked one.
        KeyringTestSupport.RequireAvailable(availability);
        Assert.Equal(ProtectedStoreAvailability.Available, availability);
    }

    [Fact]
    [SupportedOSPlatform("macos")]
    public async Task ItemIsNamedByServiceAndKeyIdOnly()
    {
        if (!OperatingSystem.IsMacOS())
        {
            Assert.Skip("macOS Keychain only.");
            return;
        }
        KeyringTestSupport.RequireAvailable(await KeychainTokenStore.ProbeAsync(Ct));
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        await using var items = new KeychainItems();
        var store = items.NewStore(directory.Path);
        await store.WriteAsync(Key, Session(), Ct);

        var keyId = await ReadKeyIdAsync(directory.Path);
        // The item is found by service and key id alone, through the protector's own lookup.
        var found = await items.NewProtector().LoadAsync(keyId, Ct);
        Assert.Equal("Found", found.Status.ToString());
        Assert.Equal(32, found.Key!.Length);

        // Its attributes, read with the security tool (attributes only, never the secret).
        var attributes = await FindItemAttributesAsync(keyId.ToString("N"));
        Assert.Contains($"\"svce\"<blob>=\"{Service}\"", attributes, StringComparison.Ordinal);
        Assert.Contains($"\"acct\"<blob>=\"{keyId:N}\"", attributes, StringComparison.Ordinal);
        // The label is printed by its attribute number (kSecLabelItemAttr is 7).
        Assert.Contains($"0x00000007 <blob>=\"{Label}\"", attributes, StringComparison.Ordinal);
        Assert.DoesNotContain(directory.Path, attributes, StringComparison.Ordinal);
        Assert.DoesNotContain(Path.GetFileName(directory.Path), attributes, StringComparison.Ordinal);
        Assert.DoesNotContain(Key.Value, attributes, StringComparison.Ordinal);
        Assert.Equal("KeychainTokenStore (protected)", store.ToString());
    }

    [Fact]
    [SupportedOSPlatform("macos")]
    public async Task DeletedItemReadsAsCorruptAndLoginRecovers()
    {
        if (!OperatingSystem.IsMacOS())
        {
            Assert.Skip("macOS Keychain only.");
            return;
        }
        KeyringTestSupport.RequireAvailable(await KeychainTokenStore.ProbeAsync(Ct));
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        await using var items = new KeychainItems();
        await items.NewStore(directory.Path).WriteAsync(Key, Session(), Ct);
        var oldKeyId = await ReadKeyIdAsync(directory.Path);

        // Out of band: the keychain item disappears (keychain reset, another tool).
        await items.NewProtector().DeleteAsync(oldKeyId, Ct);
        Assert.Equal("NotFound", (await items.NewProtector().LoadAsync(oldKeyId, Ct)).Status.ToString());

        var error = await Assert.ThrowsAsync<CliAuthException>(() => items.NewStore(directory.Path).ReadAsync(Key, Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageCorrupt, error.ErrorCode);
        Assert.Null(error.InnerException);

        // Login writes the record again under a new key, readable by a fresh instance.
        await items.NewStore(directory.Path).WriteAsync(Key, Session(), Ct);
        Assert.NotEqual(oldKeyId, await ReadKeyIdAsync(directory.Path));
        Assert.NotNull(await items.NewStore(directory.Path).ReadAsync(Key, Ct));
    }

    [Fact]
    public async Task ConstructingOnAnotherOsIsStorageUnavailable()
    {
        if (OperatingSystem.IsMacOS())
        {
            Assert.Skip("Windows and Linux only.");
            return;
        }
        var directory = Path.Combine(Path.GetTempPath(), DirectoryPrefix + Guid.NewGuid().ToString("N"));
#pragma warning disable CA1416 // Deliberately uses the macOS store on another OS to check that it refuses.
        var error = Assert.Throws<CliAuthException>(() => new KeychainTokenStore(directory));
        Assert.Equal(ProtectedStoreAvailability.ServiceMissing, await KeychainTokenStore.ProbeAsync(Ct));
#pragma warning restore CA1416
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
        Assert.False(Directory.Exists(directory));
    }

    // Annotated as well as guarded: the platform analyzer does not carry the guard into the lambda.
    [Fact]
    [SupportedOSPlatform("macos")]
    public void InvalidDirectoryIsInvalidConfigurationOnMacOS()
    {
        if (!OperatingSystem.IsMacOS())
        {
            Assert.Skip("macOS only: elsewhere the OS check comes first.");
            return;
        }
        foreach (var path in new[] { "", "   ", "relative/dir" })
        {
            var error = Assert.Throws<CliAuthException>(() => new KeychainTokenStore(path));
            Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
            Assert.Null(error.InnerException);
        }
    }

    // The tests below drive KeychainKeyProtector through its internal seam with substitute keychain operations, so they
    // never call Security.framework and run on every OS. KeyLookup is a shared internal type this project must not name,
    // so lookup outcomes are compared by their status names.
#pragma warning disable CA1416 // The substitute operations never call Security.framework; the protector's logic is portable.

    [Fact]
    public async Task StuckKeychainReadIsStorageUnavailableAfterTheInteractiveDeadline()
    {
        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var fake = new FakeKeychain();
            var stuck = new KeychainKeyProtector(time, fake.Operations with
            {
                Read = (string _, string _, out byte[]? data) =>
                {
                    release.Task.Wait(Wait);
                    data = null;
                    return ErrSecInteractionNotAllowed;
                },
            });
            var loading = stuck.LoadAsync(Guid.NewGuid(), Ct).AsTask();
            await time.Armed.WaitAsync(Wait, Ct);

            time.Advance(TimeSpan.FromSeconds(59));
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
    public async Task StuckKeychainSaveIsStorageUnavailableAfterTheDefaultDeadline()
    {
        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var fake = new FakeKeychain();
            var stuck = new KeychainKeyProtector(time, fake.Operations with
            {
                Add = (_, _, _, _) =>
                {
                    release.Task.Wait(Wait);
                    return ErrSecAuthFailed;
                },
            });
            var saving = stuck.SaveAsync(Guid.NewGuid(), SyntheticKey(), Ct).AsTask();
            await time.Armed.WaitAsync(Wait, Ct);

            time.Advance(TimeSpan.FromSeconds(9));
            Assert.False(saving.IsCompleted);
            time.Advance(TimeSpan.FromSeconds(2));

            var error = await Assert.ThrowsAsync<CliAuthException>(() => saving.WaitAsync(Wait, Ct));
            Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
            Assert.Null(error.InnerException);
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task StuckKeychainDeleteIsStorageUnavailableAfterTheDefaultDeadline()
    {
        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var stuck = new KeychainKeyProtector(time, new FakeKeychain().Operations with
            {
                Delete = (_, _) =>
                {
                    release.Task.Wait(Wait);
                    return 0;
                },
            });
            var deleting = stuck.DeleteAsync(Guid.NewGuid(), Ct).AsTask();
            await time.Armed.WaitAsync(Wait, Ct);

            time.Advance(TimeSpan.FromSeconds(9));
            Assert.False(deleting.IsCompleted);
            time.Advance(TimeSpan.FromSeconds(2));

            var error = await Assert.ThrowsAsync<CliAuthException>(() => deleting.WaitAsync(Wait, Ct));
            Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
            Assert.Null(error.InnerException);
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task KeychainLookupOutcomes()
    {
        var fake = new FakeKeychain();
        var keyId = Guid.NewGuid();
        var protector = new KeychainKeyProtector(new FakeTimeProvider(), fake.Operations);
        Assert.Equal("NotFound", (await protector.LoadAsync(keyId, Ct)).Status.ToString());

        var key = SyntheticKey();
        await protector.SaveAsync(keyId, key, Ct);
        // Saved under the fixed service, the key id as account, and the fixed label; the native call got the
        // protector's own copy, cleared afterwards, and the caller's array is untouched.
        var (service, account, label, input) = Assert.Single(fake.Added);
        Assert.Equal(Service, service);
        Assert.Equal(keyId.ToString("N"), account);
        Assert.Equal(Label, label);
        Assert.NotSame(key, input);
        Assert.All(input, b => Assert.Equal(0, b));
        Assert.Equal(SyntheticKey(), key);

        // Found returns the stored bytes as they are, in an array the caller owns.
        var found = await protector.LoadAsync(keyId, Ct);
        Assert.Equal("Found", found.Status.ToString());
        Assert.Equal(key, found.Key);
        Assert.NotSame(fake.Items[(Service, keyId.ToString("N"))], found.Key);
        fake.Items[(Service, keyId.ToString("N"))] = [1, 2, 3];
        var malformed = await protector.LoadAsync(keyId, Ct);
        Assert.Equal("Found", malformed.Status.ToString());
        Assert.Equal(new byte[] { 1, 2, 3 }, malformed.Key);

        // Another key id is not found.
        Assert.Equal("NotFound", (await protector.LoadAsync(Guid.NewGuid(), Ct)).Status.ToString());

        // errSecItemNotFound is the only definitive "not found"; every other failure is unavailable.
        foreach (var (status, expected) in new[] { (ErrSecItemNotFound, "NotFound"),
            (ErrSecInteractionNotAllowed, "Unavailable"), (ErrSecAuthFailed, "Unavailable"), (-1, "Unavailable") })
        {
            var failing = new KeychainKeyProtector(new FakeTimeProvider(), fake.Operations with
            {
                Read = (string _, string _, out byte[]? data) =>
                {
                    data = null;
                    return status;
                },
            });
            Assert.Equal(expected, (await failing.LoadAsync(keyId, Ct)).Status.ToString());
        }

        // Success without data is not a key.
        var empty = new KeychainKeyProtector(new FakeTimeProvider(), fake.Operations with
        {
            Read = (string _, string _, out byte[]? data) =>
            {
                data = null;
                return 0;
            },
        });
        Assert.Equal("Unavailable", (await empty.LoadAsync(keyId, Ct)).Status.ToString());
    }

    [Fact]
    public async Task DuplicateItemOnSaveUpdatesIt()
    {
        var fake = new FakeKeychain();
        var keyId = Guid.NewGuid();
        var protector = new KeychainKeyProtector(new FakeTimeProvider(), fake.Operations);
        fake.Items[(Service, keyId.ToString("N"))] = [9, 9, 9];

        await protector.SaveAsync(keyId, SyntheticKey(), Ct);

        var (service, account, input) = Assert.Single(fake.Updated);
        Assert.Equal(Service, service);
        Assert.Equal(keyId.ToString("N"), account);
        Assert.All(input, b => Assert.Equal(0, b));
        Assert.Equal(SyntheticKey(), fake.Items[(Service, keyId.ToString("N"))]);
    }

    [Fact]
    public async Task DuplicateItemUpdateGetsTheFullKey()
    {
        var fake = new FakeKeychain();
        var keyId = Guid.NewGuid();
        byte[]? added = null;
        var protector = new KeychainKeyProtector(new FakeTimeProvider(), fake.Operations with
        {
            Add = (_, _, _, data) =>
            {
                added = data;
                return ErrSecDuplicateItem;
            },
        });
        fake.Items[(Service, keyId.ToString("N"))] = [9, 9, 9];

        await protector.SaveAsync(keyId, SyntheticKey(), Ct);

        Assert.Equal(SyntheticKey(), fake.Items[(Service, keyId.ToString("N"))]);
        Assert.NotNull(added);
        AssertGetsCleared(added);
        AssertGetsCleared(Assert.Single(fake.Updated).Data);
    }

    // The save is abandoned while the lock check is still running; the caller then clears its own array.
    [Fact]
    public async Task LateSaveUsesItsOwnCopy()
    {
        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var added = new TaskCompletionSource<(byte[] Array, byte[] Seen)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var key = SyntheticKey();
        try
        {
            var protector = new KeychainKeyProtector(time, new FakeKeychain().Operations with
            {
                DefaultStatus = (out uint s) =>
                {
                    release.Task.Wait(Wait);
                    s = 1;
                    return 0;
                },
                Add = (_, _, _, data) =>
                {
                    added.TrySetResult((data, data.ToArray()));
                    return 0;
                },
            });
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

        var (array, seen) = await added.Task.WaitAsync(Wait, Ct);
        Assert.Equal(SyntheticKey(), seen);
        AssertGetsCleared(array);
    }

    [Fact]
    public async Task LateLoadedKeyIsCleared()
    {
        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var loaded = SyntheticKey();
        try
        {
            var protector = new KeychainKeyProtector(time, new FakeKeychain().Operations with
            {
                Read = (string _, string _, out byte[]? data) =>
                {
                    release.Task.Wait(Wait);
                    data = loaded;
                    return 0;
                },
            });
            var loading = protector.LoadAsync(Guid.NewGuid(), Ct).AsTask();
            await time.Armed.WaitAsync(Wait, Ct);

            time.Advance(TimeSpan.FromSeconds(61));
            await Assert.ThrowsAsync<CliAuthException>(() => loading.WaitAsync(Wait, Ct));
        }
        finally
        {
            release.TrySetResult();
        }

        AssertGetsCleared(loaded);
    }

    [Fact]
    public async Task SaveFailuresAreStorageUnavailable()
    {
        var keyId = Guid.NewGuid();
        var failingAdd = new KeychainKeyProtector(new FakeTimeProvider(), new FakeKeychain().Operations with
        {
            Add = (_, _, _, _) => ErrSecInteractionNotAllowed,
        });
        var error = await Assert.ThrowsAsync<CliAuthException>(() => failingAdd.SaveAsync(keyId, SyntheticKey(), Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);

        var fake = new FakeKeychain();
        fake.Items[(Service, keyId.ToString("N"))] = [9];
        var failingUpdate = new KeychainKeyProtector(new FakeTimeProvider(), fake.Operations with
        {
            Update = (_, _, _) => ErrSecAuthFailed,
        });
        error = await Assert.ThrowsAsync<CliAuthException>(() => failingUpdate.SaveAsync(keyId, SyntheticKey(), Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);

        // A native exception (a missing framework, for example) carries no details either.
        var throwing = new KeychainKeyProtector(new FakeTimeProvider(), new FakeKeychain().Operations with
        {
            Add = (_, _, _, _) => throw new DllNotFoundException("synthetic"),
        });
        error = await Assert.ThrowsAsync<CliAuthException>(() => throwing.SaveAsync(keyId, SyntheticKey(), Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public async Task DeleteTreatsAMissingItemAsSuccessAndOtherFailuresAsUnavailable()
    {
        var fake = new FakeKeychain();
        var keyId = Guid.NewGuid();
        var protector = new KeychainKeyProtector(new FakeTimeProvider(), fake.Operations);

        await protector.DeleteAsync(keyId, Ct); // errSecItemNotFound: success.
        await protector.SaveAsync(keyId, SyntheticKey(), Ct);
        await protector.DeleteAsync(keyId, Ct);
        Assert.Empty(fake.Items);

        var failing = new KeychainKeyProtector(new FakeTimeProvider(), fake.Operations with
        {
            Delete = (_, _) => ErrSecInteractionNotAllowed,
        });
        var error = await Assert.ThrowsAsync<CliAuthException>(() => failing.DeleteAsync(keyId, Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    // A locked keychain, or one whose status cannot be read, is unavailable before any item call, so nothing prompts to
    // unlock it.
    [Theory]
    [InlineData(0, 0u)]
    [InlineData(0, 6u)]
    [InlineData(ErrSecNoDefaultKeychain, 0u)]
    [InlineData(ErrSecInteractionNotAllowed, 1u)]
    public async Task LockedKeychainIsUnavailableWithoutAnItemCall(int status, uint keychainStatus)
    {
        var fake = new FakeKeychain { DefaultStatus = (status, keychainStatus) };
        var keyId = Guid.NewGuid();
        fake.Items[(Service, keyId.ToString("N"))] = SyntheticKey();
        var protector = new KeychainKeyProtector(new FakeTimeProvider(), fake.Operations);

        Assert.Equal("Unavailable", (await protector.LoadAsync(keyId, Ct)).Status.ToString());
        var error = await Assert.ThrowsAsync<CliAuthException>(() => protector.SaveAsync(keyId, SyntheticKey(), Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
        error = await Assert.ThrowsAsync<CliAuthException>(() => protector.DeleteAsync(keyId, Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);

        Assert.Equal(3, fake.StatusChecks);
        Assert.Equal(0, fake.Reads);
        Assert.Empty(fake.Added);
        Assert.Empty(fake.Updated);
        Assert.Equal(0, fake.Deletes);
        Assert.Equal(SyntheticKey(), fake.Items[(Service, keyId.ToString("N"))]);
    }

    [Fact]
    public async Task KeychainLockedBeforeTheDuplicateUpdateIsStorageUnavailable()
    {
        var fake = new FakeKeychain();
        var keyId = Guid.NewGuid();
        fake.Items[(Service, keyId.ToString("N"))] = [9, 9, 9];
        var checks = 0;
        var protector = new KeychainKeyProtector(new FakeTimeProvider(), fake.Operations with
        {
            // Unlocked for the add, locked by the time of the update.
            DefaultStatus = (out uint s) =>
            {
                s = ++checks == 1 ? 1u : 0u;
                return 0;
            },
        });

        var error = await Assert.ThrowsAsync<CliAuthException>(() => protector.SaveAsync(keyId, SyntheticKey(), Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Equal(2, checks);
        Assert.Single(fake.Added);
        Assert.Empty(fake.Updated);
        Assert.Equal(new byte[] { 9, 9, 9 }, fake.Items[(Service, keyId.ToString("N"))]);
    }

    [Fact]
    public async Task ProbeOutcomes()
    {
        const uint Unlocked = 1;
        foreach (var (status, keychainStatus, expected) in new[]
        {
            (0, Unlocked, ProtectedStoreAvailability.Available),
            (0, Unlocked | 2u | 4u, ProtectedStoreAvailability.Available),
            (0, 0u, ProtectedStoreAvailability.Locked),
            (0, 6u, ProtectedStoreAvailability.Locked),
            (ErrSecNoDefaultKeychain, 0u, ProtectedStoreAvailability.NoSession),
            (ErrSecInteractionNotAllowed, 0u, ProtectedStoreAvailability.NoSession),
        })
        {
            var actual = await KeychainKeyProtector.ProbeAsync(new FakeTimeProvider(), (out uint s) =>
            {
                s = keychainStatus;
                return status;
            }, Ct);
            Assert.Equal(expected, actual);
        }

        var throwing = await KeychainKeyProtector.ProbeAsync(new FakeTimeProvider(),
            (out uint _) => throw new EntryPointNotFoundException("synthetic"), Ct);
        Assert.Equal(ProtectedStoreAvailability.Refused, throwing);
    }

    [Fact]
    public async Task StuckProbeIsRefusedAfterTheDefaultDeadline()
    {
        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var probing = KeychainKeyProtector.ProbeAsync(time, (out uint s) =>
            {
                release.Task.Wait(Wait);
                s = 1;
                return 0;
            }, Ct).AsTask();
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

#pragma warning restore CA1416

    // `security find-generic-password` without -g or -w prints the item's attributes only, never its data.
    private static async Task<string> FindItemAttributesAsync(string account)
    {
        var start = new ProcessStartInfo("/usr/bin/security")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var argument in new[] { "find-generic-password", "-s", Service, "-a", account }) { start.ArgumentList.Add(argument); }
        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync(Ct);
        var errors = process.StandardError.ReadToEndAsync(Ct);
        await process.WaitForExitAsync(Ct);
        Assert.Equal(0, process.ExitCode);
        return await output + await errors;
    }

    // An in-memory keychain recording what the protector asks of it.
    private sealed class FakeKeychain
    {
        internal Dictionary<(string Service, string Account), byte[]> Items { get; } = [];
        internal List<(string Service, string Account, string Label, byte[] Data)> Added { get; } = [];
        internal List<(string Service, string Account, byte[] Data)> Updated { get; } = [];
        internal (int Status, uint KeychainStatus) DefaultStatus { get; set; } = (0, 1); // An unlocked default keychain.
        internal int StatusChecks { get; private set; }
        internal int Reads { get; private set; }
        internal int Deletes { get; private set; }

#pragma warning disable CA1416 // A record of substitute operations; nothing here calls Security.framework.
        internal KeychainOperations Operations => new(Read, Add, Update, Delete, Status);
#pragma warning restore CA1416

        private int Status(out uint keychainStatus)
        {
            StatusChecks++;
            keychainStatus = DefaultStatus.KeychainStatus;
            return DefaultStatus.Status;
        }

        private int Read(string service, string account, out byte[]? data)
        {
            Reads++;
            data = Items.TryGetValue((service, account), out var stored) ? stored.ToArray() : null;
            return data is null ? ErrSecItemNotFound : 0;
        }

        private int Add(string service, string account, string label, byte[] data)
        {
            Added.Add((service, account, label, data));
            if (Items.ContainsKey((service, account))) { return ErrSecDuplicateItem; }
            Items[(service, account)] = data.ToArray();
            return 0;
        }

        private int Update(string service, string account, byte[] data)
        {
            Updated.Add((service, account, data));
            if (!Items.ContainsKey((service, account))) { return ErrSecItemNotFound; }
            Items[(service, account)] = data.ToArray();
            return 0;
        }

        private int Delete(string service, string account)
        {
            Deletes++;
            return Items.Remove((service, account)) ? 0 : ErrSecItemNotFound;
        }
    }
}

// Creates real-keychain stores whose item additions are recorded, and deletes every recorded item on disposal, so a
// test leaves nothing in the login keychain even when it fails or its directory (and store.json) is already gone. Every
// delete is attempted even when one fails; the failures are rethrown afterwards.
[SupportedOSPlatform("macos")]
internal sealed class KeychainItems : IAsyncDisposable
{
    private readonly Lock _gate = new();
    private readonly HashSet<string> _accounts = [];

    internal KeychainTokenStore NewStore(string directory) =>
        new(directory, null, TimeProvider.System, Recording());

    internal KeychainKeyProtector NewProtector() => new(TimeProvider.System, Recording());

    private KeychainOperations Recording() => KeychainOperations.Native with
    {
        Add = (service, account, label, data) =>
        {
            lock (_gate) { _accounts.Add(account); }
            return KeychainOperations.Native.Add(service, account, label, data);
        },
    };

    public async ValueTask DisposeAsync()
    {
        string[] accounts;
        lock (_gate) { accounts = [.. _accounts]; }
        var protector = new KeychainKeyProtector(TimeProvider.System, KeychainOperations.Native);
        // Every delete is attempted even when one fails; the failures are rethrown afterwards.
        var failures = new List<Exception>();
        foreach (var account in accounts)
        {
            try { await protector.DeleteAsync(Guid.ParseExact(account, "N"), CancellationToken.None); }
            catch (Exception error) { failures.Add(error); }
        }
        if (failures.Count == 1) { ExceptionDispatchInfo.Throw(failures[0]); }
        if (failures.Count > 1) { throw new AggregateException(failures); }
    }
}
