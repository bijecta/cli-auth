using System.Text.Json;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Internal;
using Microsoft.Extensions.Time.Testing;

namespace Bijecta.CliAuth.StorageTests;

public sealed class StoreKeyManagerTests
{
    private static readonly SessionKey StoreLease = new(new string('0', 64));
    private static readonly TimeSpan LeaseTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ReadsNeverCreateAKey()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector();
        var manager = NewManager(directory.Path, fake);

        Assert.Null(await manager.GetForReadAsync(Ct));
        Assert.Null(await manager.ReadKeyIdAsync(Ct));

        Assert.False(File.Exists(directory.StoreFile));
        Assert.False(Directory.Exists(directory.Path));
        Assert.Empty(fake.Log);
    }

    [Fact]
    public async Task FirstWriteCreatesOneStoreFileAndOneKey()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector();
        var key = await NewManager(directory.Path, fake).GetOrCreateForWriteAsync(Ct);

        var text = await File.ReadAllTextAsync(directory.StoreFile, Ct);
        Assert.Equal($"{{\"format\":1,\"keyId\":\"{key.KeyId:N}\"}}", text);
        using (var json = JsonDocument.Parse(text))
        {
            Assert.Equal(1, json.RootElement.GetProperty("format").GetInt32());
            Assert.Equal(key.KeyId, Guid.ParseExact(json.RootElement.GetProperty("keyId").GetString()!, "N"));
        }
        var stored = Assert.Single(fake.Keys);
        Assert.Equal(key.KeyId, stored.Key);
        Assert.Equal(ProtectedRecordCodec.KeySize, stored.Value.Length);
        Assert.Equal(stored.Value, key.Key);

        // A later read by another instance finds the same key without creating anything.
        var read = await NewManager(directory.Path, fake).GetForReadAsync(Ct);
        Assert.NotNull(read);
        Assert.Equal(key.KeyId, read.KeyId);
        Assert.Equal(key.Key, read.Key);
        Assert.Single(fake.Log, entry => entry.Operation == "Save");
    }

    [Fact]
    public async Task ConcurrentFirstWritesCreateOneKey()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector();
        var managers = Enumerable.Range(0, 8).Select(_ => NewManager(directory.Path, fake)).ToArray();
        using var start = new ManualResetEventSlim();

        var writes = managers.Select(manager => Task.Run(async () =>
        {
            start.Wait(Ct);
            return await manager.GetOrCreateForWriteAsync(Ct);
        }, Ct)).ToArray();
        start.Set();
        var keys = await Task.WhenAll(writes).WaitAsync(TimeSpan.FromSeconds(30), Ct);

        var stored = Assert.Single(fake.Keys);
        Assert.All(keys, key =>
        {
            Assert.Equal(stored.Key, key.KeyId);
            Assert.Equal(stored.Value, key.Key);
        });
        Assert.Single(fake.Log, entry => entry.Operation == "Save");
        Assert.Equal(stored.Key, await managers[0].ReadKeyIdAsync(Ct));
    }

    [Fact]
    public async Task MissingKeyIsReplacedAndTheOldEntryDeleted()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector();
        var old = await NewManager(directory.Path, fake).GetOrCreateForWriteAsync(Ct);
        fake.Remove(old.KeyId);

        var manager = NewManager(directory.Path, fake);
        Assert.Null(await manager.GetForReadAsync(Ct));
        Assert.Equal(old.KeyId, await manager.ReadKeyIdAsync(Ct));
        var replacement = await manager.GetOrCreateForWriteAsync(Ct);

        Assert.NotEqual(old.KeyId, replacement.KeyId);
        Assert.Equal(replacement.KeyId, await manager.ReadKeyIdAsync(Ct));
        Assert.Equal(replacement.KeyId, Assert.Single(fake.Keys).Key);
        Assert.Contains(("Delete", old.KeyId), fake.Log);
    }

    [Fact]
    public async Task UnreadableStoreFileIsReplacedOnWrite()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector();
        await PrivateTestFiles.WriteAsync(directory.StoreFile, "not json", Ct);
        var manager = NewManager(directory.Path, fake);
        Assert.Null(await manager.ReadKeyIdAsync(Ct));
        Assert.Null(await manager.GetForReadAsync(Ct));

        var key = await manager.GetOrCreateForWriteAsync(Ct);

        Assert.Equal(key.KeyId, await manager.ReadKeyIdAsync(Ct));
        Assert.Equal(key.KeyId, Assert.Single(fake.Keys).Key);
        Assert.DoesNotContain(fake.Log, entry => entry.Operation == "Delete");
    }

    // Garbage: not one JSON object, or a format-1 object without a usable key id. May be replaced by the next write.
    [Theory]
    [InlineData("")]
    [InlineData("{}")]
    [InlineData("[]")]
    [InlineData("{\"format\":1}")]
    [InlineData("{\"keyId\":\"7348885f33f443b0b6364c40eb5dd4a2\"}")]
    [InlineData("{\"format\":\"1\",\"keyId\":\"7348885f33f443b0b6364c40eb5dd4a2\"}")]
    [InlineData("{\"format\":1,\"keyId\":\"7348885f-33f4-43b0-b636-4c40eb5dd4a2\"}")]
    [InlineData("{\"format\":1,\"keyId\":\"not-a-guid\"}")]
    [InlineData("{\"format\":1,\"keyId\":\"00000000000000000000000000000000\"}")]
    [InlineData("{\"format\":1,\"keyId\":7}")]
    [InlineData("{\"format\":1,\"format\":1,\"keyId\":\"7348885f33f443b0b6364c40eb5dd4a2\"}")]
    [InlineData("{\"format\":1,\"keyId\":\"7348885f33f443b0b6364c40eb5dd4a2\"}{}")]
    [InlineData("{\"format\":1,\"keyId\":\"7348885f33f443b0b6364c40eb5dd4a2\"")]
    public async Task UnreadableStoreFileReadsAsNoKeyId(string content)
    {
        using var directory = new TestDirectory();
        await PrivateTestFiles.WriteAsync(directory.StoreFile, content, Ct);
        Assert.Null(await NewManager(directory.Path, new FakeKeyProtector()).ReadKeyIdAsync(Ct));
    }

    // Well-formed objects from an unknown (newer) format: a numeric format other than 1, or properties beyond format
    // and keyId. Corrupt, never replaced, whatever else they contain.
    [Theory]
    [InlineData("{\"format\":2,\"keyId\":\"7348885f33f443b0b6364c40eb5dd4a2\"}")]
    [InlineData("{\"format\":1.5,\"keyId\":\"7348885f33f443b0b6364c40eb5dd4a2\"}")]
    [InlineData("{\"format\":1,\"keyId\":\"7348885f33f443b0b6364c40eb5dd4a2\",\"extra\":0}")]
    [InlineData("{\"format\":2}")]
    [InlineData("{\"format\":2,\"keys\":[{\"id\":\"7348885f33f443b0b6364c40eb5dd4a2\"}]}")]
    [InlineData("{\"keyId\":\"7348885f33f443b0b6364c40eb5dd4a2\",\"extra\":{\"a\":[1,{\"b\":2}]}}")]
    public async Task UnknownStoreFormatReadsAsCorrupt(string content)
    {
        using var directory = new TestDirectory();
        await PrivateTestFiles.WriteAsync(directory.StoreFile, content, Ct);
        var error = await Assert.ThrowsAsync<CliAuthException>(() =>
            NewManager(directory.Path, new FakeKeyProtector()).ReadKeyIdAsync(Ct).AsTask());
        Assert.Equal(AuthErrorCode.StorageCorrupt, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public async Task UnknownStoreFormatIsCorruptAndNeverReplaced()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector();
        await PrivateTestFiles.WriteAsync(directory.StoreFile,
            "{\"format\":2,\"keyId\":\"7348885f33f443b0b6364c40eb5dd4a2\"}", Ct);
        fake.Put(Guid.Parse("7348885f33f443b0b6364c40eb5dd4a2"), new byte[ProtectedRecordCodec.KeySize]);
        var before = await File.ReadAllBytesAsync(directory.StoreFile, Ct);
        var manager = NewManager(directory.Path, fake);

        AssertCorrupt(await Assert.ThrowsAsync<CliAuthException>(() => manager.GetForReadAsync(Ct).AsTask()));
        AssertCorrupt(await Assert.ThrowsAsync<CliAuthException>(() => manager.GetOrCreateForWriteAsync(Ct).AsTask()));
        AssertCorrupt(await Assert.ThrowsAsync<CliAuthException>(() => manager.DeleteKeyAsync(Ct).AsTask()));
        var session = new StoredSession(1, Guid.NewGuid(), SessionLifecycleState.Active,
            new AccessToken("synthetic-access", DateTimeOffset.UtcNow.AddHours(1), ["openid"]), null,
            new Uri("https://issuer.example.test"), "cli", "synthetic-subject");
        AssertCorrupt(await Assert.ThrowsAsync<CliAuthException>(async () =>
            await new ProtectedFileStore(directory.Path, fake).WriteAsync(new SessionKey(new string('a', 64)), session, Ct)));

        Assert.Equal(before, await File.ReadAllBytesAsync(directory.StoreFile, Ct));
        Assert.DoesNotContain(fake.Log, entry => entry.Operation is "Save" or "Delete");
        Assert.Single(fake.Keys);

        static void AssertCorrupt(CliAuthException error)
        {
            Assert.Equal(AuthErrorCode.StorageCorrupt, error.ErrorCode);
            Assert.Null(error.InnerException);
        }
    }

    [Fact]
    public async Task OversizeStoreFileReadsAsNoKeyId()
    {
        using var directory = new TestDirectory();
        var valid = "{\"format\":1,\"keyId\":\"7348885f33f443b0b6364c40eb5dd4a2\"}";
        var manager = NewManager(directory.Path, new FakeKeyProtector());
        await PrivateTestFiles.WriteAsync(directory.StoreFile, valid + new string(' ', 4096 - valid.Length), Ct);
        Assert.Equal(Guid.Parse("7348885f33f443b0b6364c40eb5dd4a2"), await manager.ReadKeyIdAsync(Ct));
        await PrivateTestFiles.WriteAsync(directory.StoreFile, valid + new string(' ', 4097 - valid.Length), Ct);
        Assert.Null(await manager.ReadKeyIdAsync(Ct));
        await PrivateTestFiles.WriteAsync(directory.StoreFile, valid + new string(' ', SessionRecordFiles.MaxRecordBytes), Ct);
        Assert.Null(await manager.ReadKeyIdAsync(Ct));
    }

    [Fact]
    public async Task UnavailableKeyringNeverReplacesTheKey()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector();
        await NewManager(directory.Path, fake).GetOrCreateForWriteAsync(Ct);
        var before = await File.ReadAllBytesAsync(directory.StoreFile, Ct);
        var savesBefore = fake.Log.Count(entry => entry.Operation == "Save");
        fake.Unavailable = true;

        var manager = NewManager(directory.Path, fake);
        AssertStorageUnavailable(await Assert.ThrowsAsync<CliAuthException>(() => manager.GetOrCreateForWriteAsync(Ct).AsTask()));
        AssertStorageUnavailable(await Assert.ThrowsAsync<CliAuthException>(() => manager.GetForReadAsync(Ct).AsTask()));

        Assert.Equal(before, await File.ReadAllBytesAsync(directory.StoreFile, Ct));
        Assert.Equal(savesBefore, fake.Log.Count(entry => entry.Operation == "Save"));
        Assert.DoesNotContain(fake.Log, entry => entry.Operation == "Delete");
        Assert.Single(fake.Keys);
    }

    [Fact]
    public async Task CachedKeySurvivesLaterUnavailability()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector();
        await NewManager(directory.Path, fake).GetOrCreateForWriteAsync(Ct);
        var manager = NewManager(directory.Path, fake);
        var loaded = await manager.GetForReadAsync(Ct);
        Assert.NotNull(loaded);
        var calls = fake.Log.Count;
        fake.Unavailable = true;

        Assert.Same(loaded, await manager.GetForReadAsync(Ct));
        Assert.Same(loaded, await manager.GetOrCreateForWriteAsync(Ct));
        Assert.Equal(calls, fake.Log.Count);

        AssertStorageUnavailable(await Assert.ThrowsAsync<CliAuthException>(() =>
            NewManager(directory.Path, fake).GetForReadAsync(Ct).AsTask()));
    }

    [Fact]
    public async Task SaveFailureAfterStoreFilePublishedRecoversOnNextWrite()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector();
        var manager = NewManager(directory.Path, fake);
        fake.FailNextSave();

        AssertStorageUnavailable(await Assert.ThrowsAsync<CliAuthException>(() => manager.GetOrCreateForWriteAsync(Ct).AsTask()));
        var orphan = await manager.ReadKeyIdAsync(Ct);
        Assert.NotNull(orphan);
        Assert.Empty(fake.Keys);

        var key = await manager.GetOrCreateForWriteAsync(Ct);

        Assert.NotEqual(orphan, key.KeyId);
        var stored = Assert.Single(fake.Keys);
        Assert.Equal(key.KeyId, stored.Key);
        Assert.Equal(key.KeyId, await manager.ReadKeyIdAsync(Ct));
    }

    [Theory]
    [InlineData("success")]
    [InlineData("failure")]
    [InlineData("deadline")]
    [InlineData("cancellation")]
    public async Task SaveCopyIsCleared(string outcome)
    {
        using var directory = new TestDirectory();
        var time = new FakeTimeProvider();
        var fake = new FakeKeyProtector { SlowSaveClock = outcome is "deadline" or "cancellation" ? time : null };
        if (outcome == "failure") { fake.FailNextSave(); }
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var writing = NewManager(directory.Path, fake).GetOrCreateForWriteAsync(cancel.Token).AsTask();

        switch (outcome)
        {
            case "success":
                await writing.WaitAsync(Wait, Ct);
                break;
            case "failure":
                AssertStorageUnavailable(await Assert.ThrowsAsync<CliAuthException>(() => writing.WaitAsync(Wait, Ct)));
                break;
            case "deadline":
                await fake.SlowSaveStarted.WaitAsync(Wait, Ct);
                time.Advance(KeyringCall.DefaultDeadline + TimeSpan.FromSeconds(1));
                AssertStorageUnavailable(await Assert.ThrowsAsync<CliAuthException>(() => writing.WaitAsync(Wait, Ct)));
                break;
            default:
                await fake.SlowSaveStarted.WaitAsync(Wait, Ct);
                await cancel.CancelAsync();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => writing.WaitAsync(Wait, Ct));
                break;
        }

        var saved = Assert.Single(fake.SaveArrays);
        Assert.All(saved, value => Assert.Equal(0, value));
    }

    [Fact]
    public async Task AFailedSaveIsReplacedByTheNextWrite()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector();
        var manager = NewManager(directory.Path, fake);
        fake.FailNextSave();
        await Assert.ThrowsAsync<CliAuthException>(() => manager.GetOrCreateForWriteAsync(Ct).AsTask());
        var failed = await manager.ReadKeyIdAsync(Ct);

        var key = await manager.GetOrCreateForWriteAsync(Ct);

        Assert.NotEqual(failed, key.KeyId);
        Assert.Contains(key.Key, value => value != 0);
        Assert.Equal(key.Key, Assert.Single(fake.Keys).Value);
        var read = await NewManager(directory.Path, fake).GetForReadAsync(Ct);
        Assert.NotNull(read);
        Assert.Equal(key.KeyId, read.KeyId);
        Assert.Equal(key.Key, read.Key);
    }

    [Fact]
    public async Task KeyIdChangeOnDiskIsPickedUp()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector();
        var first = NewManager(directory.Path, fake);
        var original = await first.GetOrCreateForWriteAsync(Ct);
        fake.Remove(original.KeyId);

        var replacement = await NewManager(directory.Path, fake).GetOrCreateForWriteAsync(Ct);
        Assert.NotEqual(original.KeyId, replacement.KeyId);

        var read = await first.GetForReadAsync(Ct);
        Assert.NotNull(read);
        Assert.Equal(replacement.KeyId, read.KeyId);
        Assert.Equal(replacement.Key, read.Key);
        var written = await first.GetOrCreateForWriteAsync(Ct);
        Assert.Equal(replacement.KeyId, written.KeyId);
    }

    [Fact]
    public async Task SlowKeyringReleasesTheStoreLease()
    {
        using var directory = new TestDirectory();
        var time = new FakeTimeProvider();
        var fake = new FakeKeyProtector { SlowSaveClock = time };
        var writing = NewManager(directory.Path, fake).GetOrCreateForWriteAsync(Ct).AsTask();
        await fake.SlowSaveStarted.WaitAsync(Wait, Ct);

        // The stuck keyring call holds the store-wide lease ...
        var busy = await Assert.ThrowsAsync<CliAuthException>(() =>
            NewLocks(directory.Path).AcquireAsync(StoreLease, TimeSpan.FromMilliseconds(50), Ct).AsTask());
        Assert.Equal(AuthErrorCode.SessionBusy, busy.ErrorCode);

        // ... until its deadline, which fails the write and releases the lease.
        time.Advance(KeyringCall.DefaultDeadline + TimeSpan.FromSeconds(1));
        AssertStorageUnavailable(await Assert.ThrowsAsync<CliAuthException>(() => writing.WaitAsync(Wait, Ct)));
        await using var lease = await NewLocks(directory.Path).AcquireAsync(StoreLease, TimeSpan.FromMilliseconds(500), Ct);
        Assert.Empty(fake.Keys);
    }

    [Fact]
    public async Task CallerCancellationDuringSaveReleasesTheStoreLease()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector { SlowSaveClock = new FakeTimeProvider() };
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var writing = NewManager(directory.Path, fake).GetOrCreateForWriteAsync(cancel.Token).AsTask();
        await fake.SlowSaveStarted.WaitAsync(Wait, Ct);

        var busy = await Assert.ThrowsAsync<CliAuthException>(() =>
            NewLocks(directory.Path).AcquireAsync(StoreLease, TimeSpan.FromMilliseconds(50), Ct).AsTask());
        Assert.Equal(AuthErrorCode.SessionBusy, busy.ErrorCode);

        await cancel.CancelAsync();
        var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => writing.WaitAsync(Wait, Ct));
        Assert.IsNotType<CliAuthException>(error);
        await using var lease = await NewLocks(directory.Path).AcquireAsync(StoreLease, TimeSpan.FromMilliseconds(500), Ct);
        Assert.Empty(fake.Keys);
    }

    [Fact]
    public async Task CallerCancellationDuringLoadRaisesOperationCanceled()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector { SlowLoadClock = new FakeTimeProvider() };
        // The first write finds no store.json, so it creates the key without a load.
        await NewManager(directory.Path, fake).GetOrCreateForWriteAsync(Ct);
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var reading = NewManager(directory.Path, fake).GetForReadAsync(cancel.Token).AsTask();
        await fake.SlowLoadStarted.WaitAsync(Wait, Ct);

        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reading.WaitAsync(Wait, Ct));
        Assert.Single(fake.Keys);
    }

    [Fact]
    public async Task WrongSizeKeyIsCorruptAndNeverReplaced()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector();
        var original = await NewManager(directory.Path, fake).GetOrCreateForWriteAsync(Ct);
        fake.Put(original.KeyId, new byte[16]);
        var before = await File.ReadAllBytesAsync(directory.StoreFile, Ct);

        var manager = NewManager(directory.Path, fake);
        AssertCorrupt(await Assert.ThrowsAsync<CliAuthException>(() => manager.GetForReadAsync(Ct).AsTask()));
        AssertCorrupt(await Assert.ThrowsAsync<CliAuthException>(() => manager.GetOrCreateForWriteAsync(Ct).AsTask()));

        Assert.Equal(before, await File.ReadAllBytesAsync(directory.StoreFile, Ct));
        Assert.Single(fake.Log, entry => entry.Operation == "Save");
        Assert.DoesNotContain(fake.Log, entry => entry.Operation == "Delete");
        Assert.Equal(16, Assert.Single(fake.Keys).Value.Length);

        static void AssertCorrupt(CliAuthException error)
        {
            Assert.Equal(AuthErrorCode.StorageCorrupt, error.ErrorCode);
            Assert.Null(error.InnerException);
        }
    }

    [Fact]
    public async Task WrongSizeKeyBufferIsClearedBeforeReportingCorrupt()
    {
        using var directory = new TestDirectory();
        var fake = new FakeKeyProtector { ZeroesBuffers = true };
        var original = await NewManager(directory.Path, fake).GetOrCreateForWriteAsync(Ct);
        fake.Put(original.KeyId, [1, 2, 3, 4, 5]);

        await Assert.ThrowsAsync<CliAuthException>(() => NewManager(directory.Path, fake).GetForReadAsync(Ct).AsTask());

        var returned = Assert.Single(fake.ReturnedKeys, key => key.Length == 5);
        Assert.All(returned, value => Assert.Equal(0, value));
    }

    private static void AssertStorageUnavailable(CliAuthException error)
    {
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    private static StoreKeyManager NewManager(string directory, IStoreKeyProtector protector) =>
        new(new SessionRecordFiles(directory, null), NewLocks(directory), protector, LeaseTimeout);

    private static FileSessionLockProvider NewLocks(string directory) =>
        new(directory, TimeProvider.System, () => TimeSpan.FromMilliseconds(Random.Shared.Next(20, 31)), null);

    private sealed class TestDirectory : IDisposable
    {
        internal string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "bijecta-storekey-" + Guid.NewGuid().ToString("N"));
        internal string StoreFile => System.IO.Path.Combine(Path, "store.json");
        public void Dispose()
        {
            if (Directory.Exists(Path)) { Directory.Delete(Path, recursive: true); }
        }
    }
}
