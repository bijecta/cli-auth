using System.Diagnostics;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Internal;

namespace Bijecta.CliAuth.Storage.File;

/// <summary>An explicitly selected plaintext session store with matching local session leases.</summary>
/// <remarks>
/// Pass it to CliAuthenticator with profiles requiring <see cref="PersistenceMode.Plaintext"/>. Credentials are
/// stored unencrypted. Direct callers hold a matching lease across compound operations.
/// Replacement and locking target supported stable local filesystems, without full power-loss durability.
/// </remarks>
[DebuggerDisplay("FileTokenStore (plaintext)")]
public sealed class FileTokenStore : ITokenStore, ISessionLockProvider
{
    private readonly SessionRecordFiles _files;
    private readonly FileSessionLockProvider _locks;

    /// <summary>Validates an explicitly supplied absolute directory without accessing the filesystem.</summary>
    public FileTokenStore(string storageDirectory) : this(storageDirectory, null)
    {
    }

    // Internal test seams for publication, lock timing, and the ownership handoff boundary.
    internal FileTokenStore(string storageDirectory, Func<string, CancellationToken, Task>? beforePublish,
        TimeProvider? timeProvider = null, Func<TimeSpan>? retryDelay = null, Action? beforeLockHandoff = null)
    {
        if (string.IsNullOrWhiteSpace(storageDirectory) || !Path.IsPathFullyQualified(storageDirectory))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }
        try { StorageDirectory = Path.GetFullPath(storageDirectory); }
        catch (Exception error) when (error is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }
        _files = new SessionRecordFiles(StorageDirectory, beforePublish);
        _locks = new FileSessionLockProvider(StorageDirectory, timeProvider ?? TimeProvider.System,
            retryDelay ?? (() => TimeSpan.FromMilliseconds(Random.Shared.Next(20, 31))), beforeLockHandoff);
    }

    /// <summary>Acquires the matching per-session lease across instances and cooperating local processes.</summary>
    /// <remarks>Hold this lease across compound reads and mutations. Lock files are retained after release.</remarks>
    public ValueTask<IAsyncDisposable> AcquireAsync(SessionKey key, TimeSpan timeout, CancellationToken ct) =>
        _locks.AcquireAsync(key, timeout, ct);

    /// <summary>Always Plaintext; declared without I/O.</summary>
    public PersistenceMode PersistenceMode => PersistenceMode.Plaintext;

    /// <summary>The host-selected directory; individual file names are derived from session keys.</summary>
    public string StorageDirectory { get; }

    /// <summary>Reads one session, or returns null for a missing directory/file. Never creates directories.</summary>
    public async ValueTask<StoredSession?> ReadAsync(SessionKey key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(key);
        var bytes = await _files.ReadAsync(FileName(key), ct).ConfigureAwait(false);
        return bytes is null ? null : SessionFileSerializer.Deserialize(key, bytes);
    }

    /// <summary>Stages and flushes one complete compact JSON file, then replaces its destination.</summary>
    /// <remarks>Cancellation is observed before publication. A successful replacement is the commit boundary.</remarks>
    public async ValueTask WriteAsync(SessionKey key, StoredSession session, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(session);
        // Validate/serialize before touching the existing file or creating a directory.
        var bytes = SessionFileSerializer.Serialize(key, session);
        ct.ThrowIfCancellationRequested();
        await _files.WriteAsync(FileName(key), bytes, ct).ConfigureAwait(false);
    }

    /// <summary>Removes one session record without reading it, then this key's orphaned staging files.</summary>
    /// <remarks>
    /// Missing records succeed without creating anything. Unreadable records are removed too. Removal of the
    /// record is the commit boundary; orphan cleanup afterwards is best effort. The lock file is retained.
    /// Location checks are skipped: removing our record is always safe, even from an insecure directory.
    /// </remarks>
    public ValueTask DeleteAsync(SessionKey key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(key);
        return _files.DeleteAsync(FileName(key), ct);
    }

    private static string FileName(SessionKey key) => key.Value + ".json";

    /// <summary>Formats without exposing the storage path or session contents.</summary>
    public override string ToString() => "FileTokenStore (plaintext)";
}
