using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.StorageTests;

/// <summary>Behaviour every session store must share; a derived class supplies the store under test.</summary>
/// <remarks>
/// Public and abstract so xUnit discovers the tests through derived classes. Each test starts by calling
/// <see cref="CreateStoreAsync"/>, so a subclass may skip there when its backend is unavailable.
/// </remarks>
public abstract class TokenStoreConformance
{
    private static readonly SessionKey Key = new(new string('a', 64));
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    protected abstract ValueTask<(ITokenStore Store, ISessionLockProvider Locks)> CreateStoreAsync(string directory);
    protected abstract string RecordFileName(SessionKey key);
    protected abstract PersistenceMode ExpectedMode { get; }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static StoredSession Session(long generation = 1, string access = "synthetic-access") =>
        new(generation, Guid.NewGuid(), SessionLifecycleState.Active,
            new AccessToken(access, DateTimeOffset.UtcNow.AddMinutes(10), ["openid", "offline_access"]),
            "synthetic-refresh", new Uri("https://issuer.example.test/realm"), "cli", "synthetic-subject");

    [Fact]
    public async Task DeclaresItsModeWithoutIo()
    {
        using var location = new ConformanceDirectory();
        var (store, _) = await CreateStoreAsync(location.Path);
        Assert.Equal(ExpectedMode, store.PersistenceMode);
        Assert.False(Directory.Exists(location.Path));
    }

    [Fact]
    public async Task MissingRecordReadsNullWithoutCreatingTheDirectory()
    {
        using var location = new ConformanceDirectory();
        var (store, _) = await CreateStoreAsync(location.Path);
        Assert.Null(await store.ReadAsync(Key, Ct));
        Assert.False(Directory.Exists(location.Path));
    }

    [Fact]
    public async Task WrittenSessionRoundTripsThroughAnotherInstance()
    {
        using var location = new ConformanceDirectory();
        var session = Session();
        var (writer, _) = await CreateStoreAsync(location.Path);
        await writer.WriteAsync(Key, session, Ct);
        var (reader, _) = await CreateStoreAsync(location.Path);
        var result = await reader.ReadAsync(Key, Ct);
        Assert.NotNull(result);
        Assert.Equal(session.Generation, result.Generation);
        Assert.Equal(session.Epoch, result.Epoch);
        Assert.Equal(session.State, result.State);
        Assert.Equal(session.AccessToken!.Value, result.AccessToken!.Value);
        Assert.Equal(session.AccessToken.ExpiresAtUtc, result.AccessToken.ExpiresAtUtc);
        Assert.Equal(session.AccessToken.GrantedScopes, result.AccessToken.GrantedScopes);
        Assert.Equal(session.RefreshToken, result.RefreshToken);
        Assert.Equal(session.Issuer!.OriginalString, result.Issuer!.OriginalString);
        Assert.Equal(session.ClientId, result.ClientId);
        Assert.Equal(session.Subject, result.Subject);
    }

    [Fact]
    public async Task OverwriteReplacesTheWholeRecord()
    {
        using var location = new ConformanceDirectory();
        var (store, _) = await CreateStoreAsync(location.Path);
        await store.WriteAsync(Key, Session(1, "first-access"), Ct);
        var second = Session(2, "second-access");
        await store.WriteAsync(Key, second, Ct);
        var result = await store.ReadAsync(Key, Ct);
        Assert.NotNull(result);
        Assert.Equal(2, result.Generation);
        Assert.Equal(second.Epoch, result.Epoch);
        Assert.Equal("second-access", result.AccessToken!.Value);
    }

    [Fact]
    public async Task DeleteOfMissingRecordSucceeds()
    {
        using var location = new ConformanceDirectory();
        var (store, _) = await CreateStoreAsync(location.Path);
        await store.DeleteAsync(Key, Ct);
        Assert.False(Directory.Exists(location.Path));
    }

    [Fact]
    public async Task DeleteRemovesTheRecordFile()
    {
        using var location = new ConformanceDirectory();
        var (store, _) = await CreateStoreAsync(location.Path);
        await store.WriteAsync(Key, Session(), Ct);
        var path = System.IO.Path.Combine(location.Path, RecordFileName(Key));
        Assert.True(System.IO.File.Exists(path));
        await store.DeleteAsync(Key, Ct);
        Assert.False(System.IO.File.Exists(path));
        Assert.Null(await store.ReadAsync(Key, Ct));
    }

    [Fact]
    public async Task SecondLeaseOnTheSameKeyTimesOutAsSessionBusy()
    {
        using var location = new ConformanceDirectory();
        var (_, locks) = await CreateStoreAsync(location.Path);
        await using var owner = await locks.AcquireAsync(Key, Timeout, Ct);
        var error = await Assert.ThrowsAsync<CliAuthException>(async () =>
            await locks.AcquireAsync(Key, TimeSpan.FromMilliseconds(100), Ct));
        Assert.Equal(AuthErrorCode.SessionBusy, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public async Task GarbageRecordReadsAsStorageCorrupt()
    {
        using var location = new ConformanceDirectory();
        var (store, _) = await CreateStoreAsync(location.Path);
        await store.WriteAsync(Key, Session(), Ct);
        // Overwrite the record in place: no file or directory is created, and its permissions or ACL are kept.
        var options = new FileStreamOptions { Mode = FileMode.Truncate, Access = FileAccess.Write };
        await using (var stream = new FileStream(System.IO.Path.Combine(location.Path, RecordFileName(Key)), options))
        {
            await stream.WriteAsync("{\"broken"u8.ToArray(), Ct);
        }
        var error = await Assert.ThrowsAsync<CliAuthException>(async () => await store.ReadAsync(Key, Ct));
        Assert.Equal(AuthErrorCode.StorageCorrupt, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public async Task GroupWritableDirectoryIsStorageInsecure()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix permission bits only.");
            return;
        }
        using var location = new ConformanceDirectory();
        var (store, _) = await CreateStoreAsync(location.Path);
        await store.WriteAsync(Key, Session(), Ct);
        System.IO.File.SetUnixFileMode(location.Path, UnixFileMode.UserRead | UnixFileMode.UserWrite |
            UnixFileMode.UserExecute | UnixFileMode.GroupWrite);
        var error = await Assert.ThrowsAsync<CliAuthException>(async () => await store.ReadAsync(Key, Ct));
        Assert.Equal(AuthErrorCode.StorageInsecure, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    private sealed class ConformanceDirectory : IDisposable
    {
        internal string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(),
            "bijecta-conformance-" + Guid.NewGuid().ToString("N"));

        public void Dispose()
        {
            if (!Directory.Exists(Path)) { return; }
            if (!OperatingSystem.IsWindows()) { System.IO.File.SetUnixFileMode(Path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); }
            Directory.Delete(Path, recursive: true);
        }
    }
}
