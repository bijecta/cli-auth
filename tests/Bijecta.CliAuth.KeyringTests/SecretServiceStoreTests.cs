using System.Diagnostics;
using System.Runtime.ExceptionServices;
using System.Runtime.Versioning;
using System.Text;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Linux;
using Bijecta.CliAuth.Storage.Linux.Internal;
using Bijecta.CliAuth.StorageTests;
using Microsoft.Extensions.Time.Testing;
using static Bijecta.CliAuth.KeyringTests.KeyringTestHelpers;

namespace Bijecta.CliAuth.KeyringTests;

// The shared store behaviour against the Linux store with the real Secret Service; skipped on other OSes. Every secret
// a test stores is recorded and cleared when the test class is disposed, even after a failure: the base class removes
// each temporary directory, and store.json with it, before that.
[Trait("Category", "Keyring")]
public sealed class SecretServiceStoreConformanceTests : TokenStoreConformance, IAsyncDisposable
{
    private SecretServiceItems? _items;

    protected override PersistenceMode ExpectedMode => PersistenceMode.Protected;

    protected override string RecordFileName(SessionKey key) => key.Value + ".session";

    protected override async ValueTask<(ITokenStore Store, ISessionLockProvider Locks)> CreateStoreAsync(string directory)
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("Linux Secret Service only.");
            return default;
        }
        KeyringTestSupport.RequireAvailable(await SecretServiceTokenStore.ProbeAsync(TestContext.Current.CancellationToken));
        _items ??= new SecretServiceItems();
        var store = _items.NewStore(directory);
        return (store, store);
    }

    public async ValueTask DisposeAsync()
    {
        if (OperatingSystem.IsLinux() && _items is { } items) { await items.DisposeAsync(); }
    }
}

[Trait("Category", "Keyring")]
public sealed class SecretServiceStoreTests
{
    private const string Service = "Bijecta.CliAuth";
    private const string Label = "Bijecta.CliAuth store key";
    private const string DirectoryPrefix = "bijecta-secret-service-";

    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);
    private static readonly SessionKey Key = new(new string('f', 64));

    [Fact]
    public async Task ProbeReportsAvailable()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("Linux Secret Service only.");
            return;
        }
        var availability = await SecretServiceTokenStore.ProbeAsync(Ct);
        // Locally a missing or locked Secret Service skips; CI requires an unlocked one.
        KeyringTestSupport.RequireAvailable(availability);
        Assert.Equal(ProtectedStoreAvailability.Available, availability);
    }

    [Fact]
    public async Task ProbeWithoutSessionBusIsNoSession()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("Linux Secret Service only.");
            return;
        }
        // Without libsecret the probe reports ServiceMissing before it looks at the session bus.
        KeyringTestSupport.RequireAvailable(await SecretServiceTokenStore.ProbeAsync(Ct));
        Assert.Equal(nameof(ProtectedStoreAvailability.NoSession), await RunWithoutSessionBusAsync("probe"));
    }

    // A Host creates its store for every command, so `--help` on a machine without a keyring depends on this.
    [Fact]
    public async Task CreatingTheSelectedStoreNeedsNoKeyring()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("Linux Secret Service only.");
            return;
        }
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        Assert.Equal(nameof(SecretServiceTokenStore), await RunWithoutSessionBusAsync("create", directory.Path));
        Assert.False(Directory.Exists(directory.Path));
    }

    // Runs the helper process in this environment without a session bus and returns what it prints: no
    // DBUS_SESSION_BUS_ADDRESS, and XDG_RUNTIME_DIR pointing at an empty directory, so there is no $XDG_RUNTIME_DIR/bus
    // socket for the probe (or GDBus) to fall back to.
    private static async Task<string> RunWithoutSessionBusAsync(params string[] arguments)
    {
        var start = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } host ? host : "dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "SessionProcess", "Bijecta.CliAuth.SessionProcess.dll"));
        foreach (var argument in arguments) { start.ArgumentList.Add(argument); }
        start.Environment.Remove("DBUS_SESSION_BUS_ADDRESS");
        using var runtimeDirectory = new TemporaryDirectory(DirectoryPrefix);
        Directory.CreateDirectory(runtimeDirectory.Path);
        start.Environment["XDG_RUNTIME_DIR"] = runtimeDirectory.Path;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        using var process = Process.Start(start)!;
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(deadline.Token);
            var errors = process.StandardError.ReadToEndAsync(deadline.Token);
            await process.WaitForExitAsync(deadline.Token);
            Assert.Equal("", await errors);
            Assert.Equal(0, process.ExitCode);
            return (await output).Trim();
        }
        finally
        {
            if (!process.HasExited) { process.Kill(entireProcessTree: true); }
        }
    }

    [Fact]
    [SupportedOSPlatform("linux")]
    public async Task SecretIsFoundByServiceAndKeyIdOnly()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("Linux Secret Service only.");
            return;
        }
        KeyringTestSupport.RequireAvailable(await SecretServiceTokenStore.ProbeAsync(Ct));
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        await using var items = new SecretServiceItems();
        var store = items.NewStore(directory.Path);
        await store.WriteAsync(Key, Session(), Ct);

        var keyId = await ReadKeyIdAsync(directory.Path);
        // The secret is found by service and key id alone, through the protector's own lookup, and decodes to a key.
        var found = await items.NewProtector().LoadAsync(keyId, Ct);
        Assert.Equal("Found", found.Status.ToString());
        Assert.Equal(32, found.Key!.Length);
        var (service, account, label) = Assert.Single(items.Stored);
        Assert.Equal(Service, service);
        Assert.Equal(keyId.ToString("N"), account);
        Assert.Equal(Label, label);
        Assert.Equal("SecretServiceTokenStore (protected)", store.ToString());
    }

    [Fact]
    [SupportedOSPlatform("linux")]
    public async Task DeletedItemReadsAsCorruptAndLoginRecovers()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("Linux Secret Service only.");
            return;
        }
        KeyringTestSupport.RequireAvailable(await SecretServiceTokenStore.ProbeAsync(Ct));
        using var directory = new TemporaryDirectory(DirectoryPrefix);
        await using var items = new SecretServiceItems();
        await items.NewStore(directory.Path).WriteAsync(Key, Session(), Ct);
        var oldKeyId = await ReadKeyIdAsync(directory.Path);

        // Out of band: the secret disappears (keyring reset, another tool).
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
        if (OperatingSystem.IsLinux())
        {
            Assert.Skip("Windows and macOS only.");
            return;
        }
        var directory = Path.Combine(Path.GetTempPath(), DirectoryPrefix + Guid.NewGuid().ToString("N"));
#pragma warning disable CA1416 // Deliberately uses the Linux store on another OS to check that it refuses.
        var error = Assert.Throws<CliAuthException>(() => new SecretServiceTokenStore(directory));
        Assert.Equal(ProtectedStoreAvailability.ServiceMissing, await SecretServiceTokenStore.ProbeAsync(Ct));
#pragma warning restore CA1416
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
        Assert.False(Directory.Exists(directory));
    }

    // Annotated as well as guarded: the platform analyzer does not carry the guard into the lambda.
    [Fact]
    [SupportedOSPlatform("linux")]
    public void InvalidDirectoryIsInvalidConfigurationOnLinux()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("Linux only: elsewhere the OS check comes first.");
            return;
        }
        foreach (var path in new[] { "", "   ", "relative/dir" })
        {
            var error = Assert.Throws<CliAuthException>(() => new SecretServiceTokenStore(path));
            Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
            Assert.Null(error.InnerException);
        }
    }

    // The tests below drive SecretServiceKeyProtector through its internal seam with substitute Secret Service
    // operations, so they never call libsecret and run on every OS. KeyLookup is a shared internal type this project
    // must not name, so lookup outcomes are compared by their status names.
#pragma warning disable CA1416 // The substitute operations never call libsecret; the protector's logic is portable.

    [Fact]
    public async Task StuckLookupIsStorageUnavailableAfterTheDefaultDeadline()
    {
        var time = new ArmedTimeProvider();
        var fake = new FakeSecretService();
        var observed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stuck = new SecretServiceKeyProtector(time, fake.Operations with
        {
            Lookup = (string _, string _, CancellationToken token, out byte[]? key) =>
            {
                // Stands in for libsecret blocked until its GCancellable is cancelled.
                token.WaitHandle.WaitOne(Wait);
                if (token.IsCancellationRequested) { observed.TrySetResult(); }
                key = null;
                return SecretStatus.Failed;
            },
        });
        var loading = stuck.LoadAsync(Guid.NewGuid(), Ct).AsTask();
        await time.Armed.WaitAsync(Wait, Ct);

        time.Advance(TimeSpan.FromSeconds(9));
        Assert.False(loading.IsCompleted);
        time.Advance(TimeSpan.FromSeconds(2));

        var error = await Assert.ThrowsAsync<CliAuthException>(() => loading.WaitAsync(Wait, Ct));
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
        // The abandoned call's token was cancelled, which is what cancels its GCancellable.
        await observed.Task.WaitAsync(Wait, Ct);
    }

    [Fact]
    public async Task StuckStoreIsStorageUnavailableAfterTheDefaultDeadline()
    {
        var time = new ArmedTimeProvider();
        var fake = new FakeSecretService();
        var observed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stuck = new SecretServiceKeyProtector(time, fake.Operations with
        {
            Store = (_, _, _, _, token) =>
            {
                token.WaitHandle.WaitOne(Wait);
                if (token.IsCancellationRequested) { observed.TrySetResult(); }
                return SecretStatus.Failed;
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
        await observed.Task.WaitAsync(Wait, Ct);
    }

    [Fact]
    public async Task StuckClearIsStorageUnavailableAfterTheDefaultDeadline()
    {
        var time = new ArmedTimeProvider();
        var fake = new FakeSecretService();
        var observed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stuck = new SecretServiceKeyProtector(time, fake.Operations with
        {
            Clear = (_, _, token) =>
            {
                token.WaitHandle.WaitOne(Wait);
                if (token.IsCancellationRequested) { observed.TrySetResult(); }
                return SecretStatus.Success;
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
        await observed.Task.WaitAsync(Wait, Ct);
    }

    [Fact]
    public async Task StuckProbeIsRefusedAfterTheDefaultDeadline()
    {
        var time = new ArmedTimeProvider();
        var fake = new FakeSecretService();
        var observed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var probing = SecretServiceKeyProtector.ProbeAsync(time, fake.Operations with
        {
            DefaultCollection = token =>
            {
                token.WaitHandle.WaitOne(Wait);
                if (token.IsCancellationRequested) { observed.TrySetResult(); }
                return DefaultCollectionState.Unlocked;
            },
        }, Ct).AsTask();
        await time.Armed.WaitAsync(Wait, Ct);

        time.Advance(TimeSpan.FromSeconds(9));
        Assert.False(probing.IsCompleted);
        time.Advance(TimeSpan.FromSeconds(2));

        Assert.Equal(ProtectedStoreAvailability.Refused, await probing.WaitAsync(Wait, Ct));
        await observed.Task.WaitAsync(Wait, Ct);
    }

    [Fact]
    public async Task LookupOutcomes()
    {
        var fake = new FakeSecretService();
        var keyId = Guid.NewGuid();
        var protector = new SecretServiceKeyProtector(new FakeTimeProvider(), fake.Operations);
        // NULL without a GError: definitively not found.
        Assert.Equal("NotFound", (await protector.LoadAsync(keyId, Ct)).Status.ToString());

        var key = SyntheticKey();
        await protector.SaveAsync(keyId, key, Ct);
        // Saved under the fixed service, the key id, and the fixed label; the native call got the protector's own copy,
        // cleared afterwards, and the caller's array is untouched.
        var (service, account, label, input) = Assert.Single(fake.Stored);
        Assert.Equal(Service, service);
        Assert.Equal(keyId.ToString("N"), account);
        Assert.Equal(Label, label);
        Assert.NotSame(key, input);
        Assert.All(input, b => Assert.Equal(0, b));
        Assert.Equal(SyntheticKey(), key);

        // Found returns the decoded bytes as they are, in an array the caller owns.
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

        // Any GError is unavailable, and so is success without a secret. Data returned alongside a failure is cleared.
        foreach (var (status, data) in new[] { (SecretStatus.Failed, (byte[]?)null), (SecretStatus.Failed, SyntheticKey()),
            (SecretStatus.Success, null) })
        {
            var failing = new SecretServiceKeyProtector(new FakeTimeProvider(), fake.Operations with
            {
                Lookup = (string _, string _, CancellationToken _, out byte[]? key) =>
                {
                    key = data;
                    return status;
                },
            });
            var lookup = await failing.LoadAsync(keyId, Ct);
            Assert.Equal("Unavailable", lookup.Status.ToString());
            Assert.Null(lookup.Key);
            if (data is not null) { Assert.All(data, b => Assert.Equal(0, b)); }
        }

        // A native exception (a missing library, for example) carries no details either.
        var throwing = new SecretServiceKeyProtector(new FakeTimeProvider(), fake.Operations with
        {
            Lookup = (string _, string _, CancellationToken _, out byte[]? _) => throw new DllNotFoundException("synthetic"),
        });
        var error = await Assert.ThrowsAsync<CliAuthException>(() => throwing.LoadAsync(keyId, Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public async Task UnusableDefaultCollectionIsUnavailableBeforeAnyLookupOrStore()
    {
        foreach (var state in new[] { DefaultCollectionState.Locked, DefaultCollectionState.Missing,
            DefaultCollectionState.ServiceUnavailable })
        {
            var fake = new FakeSecretService { State = state };
            var keyId = Guid.NewGuid();
            fake.Items[(Service, keyId.ToString("N"))] = SyntheticKey();
            var protector = new SecretServiceKeyProtector(new FakeTimeProvider(), fake.Operations);

            Assert.Equal("Unavailable", (await protector.LoadAsync(keyId, Ct)).Status.ToString());
            var error = await Assert.ThrowsAsync<CliAuthException>(() => protector.SaveAsync(keyId, SyntheticKey(), Ct).AsTask());
            Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
            Assert.Null(error.InnerException);
            error = await Assert.ThrowsAsync<CliAuthException>(() => protector.DeleteAsync(keyId, Ct).AsTask());
            Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
            Assert.Null(error.InnerException);

            // Never a lookup, store, or clear that could prompt to unlock.
            Assert.Equal(3, fake.CollectionChecks);
            Assert.Equal(0, fake.Lookups);
            Assert.Empty(fake.Stored);
            Assert.Equal(0, fake.Clears);
        }
    }

    // The save is abandoned while the collection check is still running; the caller then clears its own array.
    [Fact]
    public async Task LateSaveUsesItsOwnCopy()
    {
        var time = new ArmedTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stored = new TaskCompletionSource<(byte[] Array, byte[] Seen)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var key = SyntheticKey();
        try
        {
            var protector = new SecretServiceKeyProtector(time, new FakeSecretService().Operations with
            {
                // Ignores its token, so the call is still here after the deadline.
                DefaultCollection = _ =>
                {
                    release.Task.Wait(Wait);
                    return DefaultCollectionState.Unlocked;
                },
                Store = (_, _, _, data, _) =>
                {
                    stored.TrySetResult((data, data.ToArray()));
                    return SecretStatus.Success;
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

        var (array, seen) = await stored.Task.WaitAsync(Wait, Ct);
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
            var protector = new SecretServiceKeyProtector(time, new FakeSecretService().Operations with
            {
                Lookup = (string _, string _, CancellationToken _, out byte[]? key) =>
                {
                    release.Task.Wait(Wait);
                    key = loaded;
                    return SecretStatus.Success;
                },
            });
            var loading = protector.LoadAsync(Guid.NewGuid(), Ct).AsTask();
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
    public async Task StoreFailuresAreStorageUnavailable()
    {
        var keyId = Guid.NewGuid();
        var fake = new FakeSecretService();
        byte[]? seen = null;
        var failing = new SecretServiceKeyProtector(new FakeTimeProvider(), fake.Operations with
        {
            Store = (_, _, _, data, _) =>
            {
                seen = data.ToArray();
                return SecretStatus.Failed;
            },
        });
        var error = await Assert.ThrowsAsync<CliAuthException>(() => failing.SaveAsync(keyId, SyntheticKey(), Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
        // The locked check passed, so the store was attempted with the key.
        Assert.Equal(SyntheticKey(), seen);

        var throwing = new SecretServiceKeyProtector(new FakeTimeProvider(), fake.Operations with
        {
            Store = (_, _, _, _, _) => throw new EntryPointNotFoundException("synthetic"),
        });
        error = await Assert.ThrowsAsync<CliAuthException>(() => throwing.SaveAsync(keyId, SyntheticKey(), Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public async Task ClearTreatsAMissingItemAsSuccessAndAnErrorAsUnavailable()
    {
        var fake = new FakeSecretService();
        var keyId = Guid.NewGuid();
        var protector = new SecretServiceKeyProtector(new FakeTimeProvider(), fake.Operations);

        await protector.DeleteAsync(keyId, Ct); // Nothing cleared, no GError: success.
        await protector.SaveAsync(keyId, SyntheticKey(), Ct);
        await protector.DeleteAsync(keyId, Ct);
        Assert.Empty(fake.Items);
        Assert.Equal(2, fake.Clears);

        var failing = new SecretServiceKeyProtector(new FakeTimeProvider(), fake.Operations with
        {
            Clear = (_, _, _) => SecretStatus.Failed,
        });
        var error = await Assert.ThrowsAsync<CliAuthException>(() => failing.DeleteAsync(keyId, Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public async Task ProbeOutcomes()
    {
        foreach (var (library, bus, state, expected) in new[]
        {
            (false, true, DefaultCollectionState.Unlocked, ProtectedStoreAvailability.ServiceMissing),
            (false, false, DefaultCollectionState.Unlocked, ProtectedStoreAvailability.ServiceMissing),
            (true, false, DefaultCollectionState.Unlocked, ProtectedStoreAvailability.NoSession),
            (true, true, DefaultCollectionState.ServiceUnavailable, ProtectedStoreAvailability.ServiceMissing),
            (true, true, DefaultCollectionState.Missing, ProtectedStoreAvailability.ServiceMissing),
            (true, true, DefaultCollectionState.Locked, ProtectedStoreAvailability.Locked),
            (true, true, DefaultCollectionState.Unlocked, ProtectedStoreAvailability.Available),
        })
        {
            var fake = new FakeSecretService { LibraryPresent = library, SessionBusPresent = bus, State = state };
            Assert.Equal(expected, await SecretServiceKeyProtector.ProbeAsync(new FakeTimeProvider(), fake.Operations, Ct));
            // The Secret Service is asked only once libsecret and a session bus are there; nothing else is called.
            Assert.Equal(library && bus ? 1 : 0, fake.CollectionChecks);
            Assert.Equal(0, fake.Lookups);
            Assert.Empty(fake.Stored);
            Assert.Equal(0, fake.Clears);
        }

        var throwing = new FakeSecretService().Operations with
        {
            DefaultCollection = _ => throw new EntryPointNotFoundException("synthetic"),
        };
        Assert.Equal(ProtectedStoreAvailability.Refused,
            await SecretServiceKeyProtector.ProbeAsync(new FakeTimeProvider(), throwing, Ct));
    }

    [Fact]
    public void SecretIsTheKeyInBase64AndMalformedSecretsDecodeToNoKey()
    {
        var key = SyntheticKey();
        var encoded = new byte[SecretText.MaxEncodedLength(key.Length)];
        var length = SecretText.Encode(key, encoded);
        Assert.Equal(Convert.ToBase64String(key), Encoding.ASCII.GetString(encoded, 0, length));

        Assert.Equal(key, SecretText.Decode(encoded.AsSpan(0, length)));
        Assert.Equal(new byte[] { 1, 2, 3 }, SecretText.Decode("AQID"u8));
        // Present but not Base64: an empty key, which the store reports as StorageCorrupt, never as missing.
        Assert.Empty(SecretText.Decode("not base64!"u8));
        Assert.Empty(SecretText.Decode("AQI"u8));
        Assert.Empty(SecretText.Decode(""u8));
    }

    [Fact]
    public void SecretSchemaMatchesTheLibsecretLayout()
    {
        if (!Environment.Is64BitProcess)
        {
            Assert.Skip("64-bit layout only.");
            return;
        }
        // secret-schema.h on LP64: name, flags (padded to 8), 32 × { name, type (padded to 8) }, reserved (padded),
        // then seven pointers.
        var layout = LibSecret.SchemaLayout();
        Assert.Equal(592, layout.Size);
        Assert.Equal(8, layout.FlagsOffset);
        Assert.Equal(16, layout.AttributesOffset);
        Assert.Equal(16, layout.AttributeSize);
        Assert.Equal(528, layout.ReservedOffset);
        Assert.Equal(536, layout.Reserved1Offset);
    }

#pragma warning restore CA1416

    // An in-memory Secret Service recording what the protector asks of it.
    private sealed class FakeSecretService
    {
        internal Dictionary<(string Service, string KeyId), byte[]> Items { get; } = [];
        internal List<(string Service, string KeyId, string Label, byte[] Data)> Stored { get; } = [];
        internal DefaultCollectionState State { get; set; } = DefaultCollectionState.Unlocked;
        internal bool LibraryPresent { get; set; } = true;
        internal bool SessionBusPresent { get; set; } = true;
        internal int CollectionChecks { get; private set; }
        internal int Lookups { get; private set; }
        internal int Clears { get; private set; }

#pragma warning disable CA1416 // A record of substitute operations; nothing here calls libsecret.
        internal SecretServiceOperations Operations => new(Lookup, Store, Clear, Check, () => LibraryPresent,
            () => SessionBusPresent);
#pragma warning restore CA1416

        private DefaultCollectionState Check(CancellationToken token)
        {
            CollectionChecks++;
            return State;
        }

        private SecretStatus Lookup(string service, string keyId, CancellationToken token, out byte[]? key)
        {
            Lookups++;
            key = Items.TryGetValue((service, keyId), out var stored) ? stored.ToArray() : null;
            return key is null ? SecretStatus.NotFound : SecretStatus.Success;
        }

        private SecretStatus Store(string service, string keyId, string label, byte[] key, CancellationToken token)
        {
            Stored.Add((service, keyId, label, key));
            Items[(service, keyId)] = key.ToArray();
            return SecretStatus.Success;
        }

        private SecretStatus Clear(string service, string keyId, CancellationToken token)
        {
            Clears++;
            return Items.Remove((service, keyId)) ? SecretStatus.Success : SecretStatus.NotFound;
        }
    }
}

// Creates real-Secret-Service stores whose stored secrets are recorded, and clears every recorded secret on disposal,
// so a test leaves nothing in the keyring even when it fails or its directory (and store.json) is already gone. Every
// clear is attempted even when one fails; the failures are rethrown afterwards.
[SupportedOSPlatform("linux")]
internal sealed class SecretServiceItems : IAsyncDisposable
{
    private readonly Lock _gate = new();
    private readonly List<(string Service, string KeyId, string Label)> _stored = [];

    internal IReadOnlyList<(string Service, string KeyId, string Label)> Stored
    {
        get { lock (_gate) { return [.. _stored]; } }
    }

    internal SecretServiceTokenStore NewStore(string directory) =>
        new(directory, null, TimeProvider.System, Recording());

    internal SecretServiceKeyProtector NewProtector() => new(TimeProvider.System, Recording());

    private SecretServiceOperations Recording() => SecretServiceOperations.Native with
    {
        Store = (service, keyId, label, key, token) =>
        {
            lock (_gate) { _stored.Add((service, keyId, label)); }
            return SecretServiceOperations.Native.Store(service, keyId, label, key, token);
        },
    };

    public async ValueTask DisposeAsync()
    {
        string[] keyIds;
        lock (_gate) { keyIds = [.. _stored.Select(s => s.KeyId).Distinct()]; }
        var protector = new SecretServiceKeyProtector(TimeProvider.System, SecretServiceOperations.Native);
        var failures = new List<Exception>();
        foreach (var keyId in keyIds)
        {
            try { await protector.DeleteAsync(Guid.ParseExact(keyId, "N"), CancellationToken.None); }
            catch (Exception error) { failures.Add(error); }
        }
        if (failures.Count == 1) { ExceptionDispatchInfo.Throw(failures[0]); }
        if (failures.Count > 1) { throw new AggregateException(failures); }
    }
}
