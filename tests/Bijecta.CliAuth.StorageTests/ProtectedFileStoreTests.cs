using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.File;
using Bijecta.CliAuth.Storage.Internal;

namespace Bijecta.CliAuth.StorageTests;

public sealed class ProtectedFileStoreTests
{
    private static readonly SessionKey Key = new(new string('a', 64));
    private static readonly SessionKey OtherKey = new(new string('b', 64));
    private static readonly SessionKey StoreLease = new(new string('0', 64));
    private static readonly DateTimeOffset Expiry = new(2030, 1, 2, 3, 4, 5, TimeSpan.Zero);
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static StoredSession Session(long generation = 1, string access = "synthetic-access") =>
        new(generation, Guid.NewGuid(), SessionLifecycleState.Active, new AccessToken(access, Expiry, ["openid"]),
            "synthetic-refresh", new Uri("https://issuer.example.test/realm"), "cli", "synthetic-subject");

    [Fact]
    public async Task RecordOnDiskContainsNoPlaintextToken()
    {
        using var location = new TestDirectory();
        await new ProtectedFileStore(location.Path, new FakeKeyProtector()).WriteAsync(Key, Session(), Ct);

        var bytes = await System.IO.File.ReadAllBytesAsync(location.RecordPath(Key), Ct);
        Assert.Equal("BCAP"u8.ToArray(), bytes[..4]);
        Assert.Equal(-1, bytes.AsSpan().IndexOf("synthetic-access"u8));
        Assert.Equal(-1, bytes.AsSpan().IndexOf("synthetic-refresh"u8));
        // Only the record and store.json hold data; neither is a plaintext record.
        Assert.False(System.IO.File.Exists(Path.Combine(location.Path, Key.Value + ".json")));
        var store = await System.IO.File.ReadAllTextAsync(location.StoreFile, Ct);
        Assert.DoesNotContain("synthetic", store);
    }

    [Fact]
    public async Task RecordWithoutStoreFileIsCorrupt()
    {
        using var location = new TestDirectory();
        var keyring = new FakeKeyProtector();
        await new ProtectedFileStore(location.Path, keyring).WriteAsync(Key, Session(), Ct);
        System.IO.File.Delete(location.StoreFile);
        var calls = keyring.Log.Count;

        await AssertErrorAsync(AuthErrorCode.StorageCorrupt, new ProtectedFileStore(location.Path, keyring), Key);
        Assert.Equal(calls, keyring.Log.Count);
    }

    [Fact]
    public async Task RecordAfterKeyLossIsCorruptAndLoginReplacesIt()
    {
        using var location = new TestDirectory();
        var keyring = new FakeKeyProtector();
        var store = new ProtectedFileStore(location.Path, keyring);
        await store.WriteAsync(Key, Session(1, "first-access"), Ct);
        var lost = Assert.Single(keyring.Keys).Key;

        // The same instance must not keep decrypting with its cached copy of the deleted key.
        await store.DeleteStoreKeyAsync(Ct);
        Assert.Empty(keyring.Keys);
        await AssertErrorAsync(AuthErrorCode.StorageCorrupt, store, Key);
        await AssertErrorAsync(AuthErrorCode.StorageCorrupt, new ProtectedFileStore(location.Path, keyring), Key);

        var replacement = Session(2, "second-access");
        await store.WriteAsync(Key, replacement, Ct);
        var created = Assert.Single(keyring.Keys).Key;
        Assert.NotEqual(lost, created);
        foreach (var reader in new[] { store, new ProtectedFileStore(location.Path, keyring) })
        {
            var result = await reader.ReadAsync(Key, Ct);
            Assert.NotNull(result);
            Assert.Equal(replacement.Epoch, result.Epoch);
            Assert.Equal("second-access", result.AccessToken!.Value);
        }
    }

    [Fact]
    public async Task MissingRecordMakesNoKeyringCall()
    {
        using var location = new TestDirectory();
        var keyring = new FakeKeyProtector();
        Assert.Null(await new ProtectedFileStore(location.Path, keyring).ReadAsync(Key, Ct));
        Assert.Empty(keyring.Log);
        Assert.False(Directory.Exists(location.Path));

        // Also when the store already has a key: another session's missing record needs no key.
        await new ProtectedFileStore(location.Path, keyring).WriteAsync(Key, Session(), Ct);
        var calls = keyring.Log.Count;
        Assert.Null(await new ProtectedFileStore(location.Path, keyring).ReadAsync(OtherKey, Ct));
        Assert.Equal(calls, keyring.Log.Count);
    }

    [Fact]
    public async Task UnavailableKeyringOnReadIsStorageUnavailable()
    {
        using var location = new TestDirectory();
        var keyring = new FakeKeyProtector();
        await new ProtectedFileStore(location.Path, keyring).WriteAsync(Key, Session(), Ct);
        var keyId = Assert.Single(keyring.Keys).Key;

        keyring.Unavailable = true;
        await AssertErrorAsync(AuthErrorCode.StorageUnavailable, new ProtectedFileStore(location.Path, keyring), Key);

        // Unavailable never replaces the key, and the record reads once the keyring is back.
        keyring.Unavailable = false;
        Assert.Equal(keyId, Assert.Single(keyring.Keys).Key);
        Assert.NotNull(await new ProtectedFileStore(location.Path, keyring).ReadAsync(Key, Ct));
    }

    [Fact]
    public async Task KeyReplacedByAnotherInstanceIsPickedUp()
    {
        using var location = new TestDirectory();
        var keyring = new FakeKeyProtector();
        var first = new ProtectedFileStore(location.Path, keyring);
        await first.WriteAsync(Key, Session(1, "first-access"), Ct);
        var original = Assert.Single(keyring.Keys).Key;

        // The keyring loses the key; another instance logs in and creates a replacement.
        keyring.Remove(original);
        var second = new ProtectedFileStore(location.Path, keyring);
        var replacement = Session(2, "second-access");
        await second.WriteAsync(Key, replacement, Ct);
        var current = Assert.Single(keyring.Keys).Key;
        Assert.NotEqual(original, current);

        // The first instance, still caching the old key, follows store.json to the new one.
        var result = await first.ReadAsync(Key, Ct);
        Assert.NotNull(result);
        Assert.Equal(replacement.Epoch, result.Epoch);
        await first.WriteAsync(OtherKey, Session(3), Ct);
        Assert.NotNull(await second.ReadAsync(OtherKey, Ct));
        Assert.Equal(2, keyring.Log.Count(entry => entry.Operation == "Save"));
        Assert.Equal(current, Assert.Single(keyring.Keys).Key);
    }

    [Fact]
    public async Task KeyChangedDuringReadIsRetriedOnce()
    {
        using var location = new TestDirectory();
        using var elsewhere = new TestDirectory();
        var keyring = new FakeKeyProtector();
        await new ProtectedFileStore(location.Path, keyring).WriteAsync(Key, Session(1, "old-access"), Ct);
        var oldKeyId = Assert.Single(keyring.Keys).Key;
        var replacement = Session(2, "new-access");
        await new ProtectedFileStore(elsewhere.Path, keyring).WriteAsync(Key, replacement, Ct);
        var newKeyId = Assert.Single(keyring.Keys.Keys, id => id != oldKeyId);

        // The old key no longer decrypts its record, and while it is being looked up another instance replaces
        // the key and rewrites the record (overwriting in place keeps the files private).
        keyring.Put(oldKeyId, new byte[ProtectedRecordCodec.KeySize]);
        keyring.OnLoad = keyId =>
        {
            if (keyId != oldKeyId) { return; }
            System.IO.File.WriteAllBytes(location.StoreFile, System.IO.File.ReadAllBytes(elsewhere.StoreFile));
            System.IO.File.WriteAllBytes(location.RecordPath(Key), System.IO.File.ReadAllBytes(elsewhere.RecordPath(Key)));
        };

        var result = await new ProtectedFileStore(location.Path, keyring).ReadAsync(Key, Ct);
        Assert.NotNull(result);
        Assert.Equal(replacement.Epoch, result.Epoch);
        Assert.Equal("new-access", result.AccessToken!.Value);
        Assert.Equal([oldKeyId, newKeyId], keyring.Log.Where(entry => entry.Operation == "Load").Select(entry => entry.KeyId));
    }

    [Fact]
    public async Task UndecryptableRecordWithUnchangedKeyIsCorruptWithoutRetry()
    {
        using var location = new TestDirectory();
        var keyring = new FakeKeyProtector();
        await new ProtectedFileStore(location.Path, keyring).WriteAsync(Key, Session(), Ct);
        var keyId = Assert.Single(keyring.Keys).Key;
        keyring.Put(keyId, new byte[ProtectedRecordCodec.KeySize]);

        await AssertErrorAsync(AuthErrorCode.StorageCorrupt, new ProtectedFileStore(location.Path, keyring), Key);
        Assert.Single(keyring.Log, entry => entry.Operation == "Load");
        Assert.Equal(keyId, Assert.Single(keyring.Keys).Key); // Never replaced by a read.
    }

    [Fact]
    public async Task MalformedKeyringKeyIsCorruptAndBlocksWrites()
    {
        using var location = new TestDirectory();
        var keyring = new FakeKeyProtector();
        await new ProtectedFileStore(location.Path, keyring).WriteAsync(Key, Session(), Ct);
        var keyId = Assert.Single(keyring.Keys).Key;
        keyring.Put(keyId, new byte[5]);
        var record = await System.IO.File.ReadAllBytesAsync(location.RecordPath(Key), Ct);

        var store = new ProtectedFileStore(location.Path, keyring);
        await AssertErrorAsync(AuthErrorCode.StorageCorrupt, store, Key);
        var error = await Assert.ThrowsAsync<CliAuthException>(async () => await store.WriteAsync(Key, Session(2), Ct));
        Assert.Equal(AuthErrorCode.StorageCorrupt, error.ErrorCode);
        Assert.Null(error.InnerException);

        // Neither the key nor the record is replaced; recovery is manual.
        Assert.Equal(keyId, Assert.Single(keyring.Keys).Key);
        Assert.Equal(record, await System.IO.File.ReadAllBytesAsync(location.RecordPath(Key), Ct));
        Assert.Single(keyring.Log, entry => entry.Operation == "Save");
    }

    [Fact]
    public async Task PlaintextAndProtectedStoresInOneDirectoryStaySeparate()
    {
        using var location = new TestDirectory();
        var keyring = new FakeKeyProtector();
        var plaintext = new FileTokenStore(location.Path);
        var protectedStore = new ProtectedFileStore(location.Path, keyring);
        Assert.Null(await protectedStore.ReadAsync(Key, Ct));

        var plain = Session(1, "plain-access");
        await plaintext.WriteAsync(Key, plain, Ct);
        Assert.Null(await protectedStore.ReadAsync(Key, Ct));
        var encrypted = Session(2, "protected-access");
        await protectedStore.WriteAsync(Key, encrypted, Ct);

        Assert.Equal(plain.Epoch, (await plaintext.ReadAsync(Key, Ct))!.Epoch);
        Assert.Equal(encrypted.Epoch, (await protectedStore.ReadAsync(Key, Ct))!.Epoch);

        await plaintext.DeleteAsync(Key, Ct);
        Assert.Null(await plaintext.ReadAsync(Key, Ct));
        Assert.Equal(encrypted.Epoch, (await protectedStore.ReadAsync(Key, Ct))!.Epoch);

        await plaintext.WriteAsync(Key, plain, Ct);
        await protectedStore.DeleteAsync(Key, Ct);
        Assert.Null(await protectedStore.ReadAsync(Key, Ct));
        Assert.Equal(plain.Epoch, (await plaintext.ReadAsync(Key, Ct))!.Epoch);

        // Both use the same per-session lease file, so they exclude each other.
        await using (await plaintext.AcquireAsync(Key, TimeSpan.FromSeconds(10), Ct))
        {
            var busy = await Assert.ThrowsAsync<CliAuthException>(async () =>
                await protectedStore.AcquireAsync(Key, TimeSpan.FromMilliseconds(100), Ct));
            Assert.Equal(AuthErrorCode.SessionBusy, busy.ErrorCode);
            Assert.Null(busy.InnerException);
        }
    }

    [Fact]
    public async Task CopiedDirectoryKeepsWorkingWhileTheKeyExists()
    {
        using var location = new TestDirectory();
        using var copy = new TestDirectory();
        var keyring = new FakeKeyProtector();
        var session = Session();
        await new ProtectedFileStore(location.Path, keyring).WriteAsync(Key, session, Ct);

        PrivateTestFiles.CreateDirectory(copy.Path);
        foreach (var file in new[] { StoreKeyManager.StoreFileName, Key.Value + ".session" })
        {
            await WritePrivateBytesAsync(Path.Combine(copy.Path, file),
                await System.IO.File.ReadAllBytesAsync(Path.Combine(location.Path, file), Ct));
        }
        Assert.Equal(await System.IO.File.ReadAllBytesAsync(location.RecordPath(Key), Ct),
            await System.IO.File.ReadAllBytesAsync(copy.RecordPath(Key), Ct));

        var result = await new ProtectedFileStore(copy.Path, keyring).ReadAsync(Key, Ct);
        Assert.NotNull(result);
        Assert.Equal(session.Epoch, result.Epoch);

        // On another machine or user the key does not come along: the copy is unreadable, not exposed.
        await AssertErrorAsync(AuthErrorCode.StorageCorrupt, new ProtectedFileStore(copy.Path, new FakeKeyProtector()), Key);
    }

    [Fact]
    public async Task NearLimitSessionRoundTripsAndOversizeIsCorrupt()
    {
        using var location = new TestDirectory();
        var keyring = new FakeKeyProtector();
        var store = new ProtectedFileStore(location.Path, keyring);
        const int Limit = SessionRecordFiles.MaxRecordBytes - ProtectedRecordCodec.HeaderSize - ProtectedRecordCodec.TagSize;
        var overhead = SessionFileSerializer.Serialize(Key, Session(access: "x")).Length - 1;

        // A session whose JSON is exactly at the limit fills the record file bound exactly and reads back.
        var largest = Session(access: new string('x', Limit - overhead));
        Assert.Equal(Limit, SessionFileSerializer.Serialize(Key, largest).Length);
        await store.WriteAsync(Key, largest, Ct);
        Assert.Equal(SessionRecordFiles.MaxRecordBytes, new FileInfo(location.RecordPath(Key)).Length);
        var result = await new ProtectedFileStore(location.Path, keyring).ReadAsync(Key, Ct);
        Assert.NotNull(result);
        Assert.Equal(largest.AccessToken!.Value, result.AccessToken!.Value);

        // One byte more is rejected before anything is written, as the plaintext store rejects an oversize session.
        var record = await System.IO.File.ReadAllBytesAsync(location.RecordPath(Key), Ct);
        var error = await Assert.ThrowsAsync<CliAuthException>(async () =>
            await store.WriteAsync(Key, Session(access: new string('x', Limit - overhead + 1)), Ct));
        Assert.Equal(AuthErrorCode.InvalidRequest, error.ErrorCode);
        Assert.Null(error.InnerException);
        Assert.Equal(record, await System.IO.File.ReadAllBytesAsync(location.RecordPath(Key), Ct));

        // A record file over the bound is corrupt, without reading it into memory or asking for the key.
        await PrivateTestFiles.WriteAsync(location.RecordPath(Key), new string('x', SessionRecordFiles.MaxRecordBytes + 1), Ct);
        var loads = keyring.Log.Count(entry => entry.Operation == "Load");
        await AssertErrorAsync(AuthErrorCode.StorageCorrupt, new ProtectedFileStore(location.Path, keyring), Key);
        Assert.Equal(loads, keyring.Log.Count(entry => entry.Operation == "Load"));
    }

    [Fact]
    public async Task ProtectorThatZeroesItsInputDoesNotCorruptTheCachedKey()
    {
        using var location = new TestDirectory();
        var keyring = new FakeKeyProtector { ZeroesBuffers = true };
        var session = Session(1, "zeroing-access");
        await new ProtectedFileStore(location.Path, keyring).WriteAsync(Key, session, Ct);

        var reader = new ProtectedFileStore(location.Path, keyring);
        var first = await reader.ReadAsync(Key, Ct);
        Assert.NotNull(first);
        Assert.Equal("zeroing-access", first.AccessToken!.Value);

        // The protector clears the array it returned; the reader's cached key must be its own copy.
        keyring.ZeroReturnedKeys();
        var again = await reader.ReadAsync(Key, Ct);
        Assert.NotNull(again);
        Assert.Equal(session.Epoch, again.Epoch);
    }

    [Fact]
    public async Task DeleteRemovesTheRecordButNeverTheKey()
    {
        using var location = new TestDirectory();
        var keyring = new FakeKeyProtector();
        var store = new ProtectedFileStore(location.Path, keyring);
        await store.WriteAsync(Key, Session(), Ct);
        var keyId = Assert.Single(keyring.Keys).Key;

        await store.DeleteAsync(Key, Ct);
        Assert.False(System.IO.File.Exists(location.RecordPath(Key)));
        Assert.True(System.IO.File.Exists(location.StoreFile));
        Assert.Equal(keyId, Assert.Single(keyring.Keys).Key);
        Assert.DoesNotContain(keyring.Log, entry => entry.Operation == "Delete");

        // The next login reuses the key.
        await store.WriteAsync(Key, Session(2), Ct);
        Assert.Equal(keyId, Assert.Single(keyring.Keys).Key);
    }

    [Fact]
    public async Task FirstWriteReleasesTheStoreWideLease()
    {
        using var location = new TestDirectory();
        var store = new ProtectedFileStore(location.Path, new FakeKeyProtector());
        await store.WriteAsync(Key, Session(), Ct);
        await using var lease = await store.AcquireAsync(StoreLease, TimeSpan.FromMilliseconds(100), Ct);
    }

    [Fact]
    public async Task ConstructionDoesNoIoAndHidesThePath()
    {
        using var location = new TestDirectory();
        var keyring = new FakeKeyProtector();
        var store = new ProtectedFileStore(location.Path, keyring);
        Assert.Equal(PersistenceMode.Protected, store.PersistenceMode);
        Assert.Equal(Path.GetFullPath(location.Path), store.StorageDirectory);
        Assert.DoesNotContain(location.Path, store.ToString());
        Assert.False(Directory.Exists(location.Path));
        Assert.Empty(keyring.Log);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("relative-directory")]
    public void DirectoryMustBeExplicitAndAbsolute(string? path)
    {
        var error = Assert.Throws<CliAuthException>(() => new ProtectedFileStore(path!, new FakeKeyProtector()));
        Assert.Equal(AuthErrorCode.InvalidConfiguration, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    // Created like the store's own files: 0600 on Unix, inheriting the private directory ACL on Windows.
    private static async Task WritePrivateBytesAsync(string path, byte[] contents)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) { options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite; }
        await using var stream = new FileStream(path, options);
        await stream.WriteAsync(contents, Ct);
    }

    private static async Task AssertErrorAsync(AuthErrorCode expected, ProtectedFileStore store, SessionKey key)
    {
        var error = await Assert.ThrowsAsync<CliAuthException>(async () => await store.ReadAsync(key, Ct));
        Assert.Equal(expected, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    private sealed class TestDirectory : IDisposable
    {
        internal string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "bijecta-protected-" + Guid.NewGuid().ToString("N"));
        internal string StoreFile => System.IO.Path.Combine(Path, StoreKeyManager.StoreFileName);
        internal string RecordPath(SessionKey key) => System.IO.Path.Combine(Path, key.Value + ".session");

        public void Dispose()
        {
            if (Directory.Exists(Path)) { Directory.Delete(Path, recursive: true); }
        }
    }
}
