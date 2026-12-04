using System.Security.Cryptography;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.Storage.Internal;

/// <summary>
/// The platform-neutral protected session store (ADR 0011): one AES-256-GCM encrypted file per session,
/// <c>&lt;session key&gt;.session</c>, under one key per store directory kept by an <see cref="IStoreKeyProtector"/>.
/// The public platform stores wrap it with their own protector.
/// </summary>
/// <remarks>
/// File handling, location checks, and leases are those of the plaintext store, and the lock files are shared with
/// it, so plaintext and protected stores on one directory exclude each other per session. Callers hold the session
/// lease across compound operations.
/// </remarks>
internal sealed class ProtectedFileStore : ITokenStore, ISessionLockProvider
{
    // An encrypted record adds the header and tag, and the whole file must fit the record file bound.
    internal const int MaxSessionDocumentBytes =
        SessionRecordFiles.MaxRecordBytes - ProtectedRecordCodec.HeaderSize - ProtectedRecordCodec.TagSize;

    // How long a first write waits for another process creating or replacing the store's key: longer than the 60 s
    // macOS keychain read deadline that process may be waiting on, plus margin. Contention beyond it is SessionBusy.
    internal static readonly TimeSpan StoreLeaseTimeout = TimeSpan.FromSeconds(75);

    private readonly SessionRecordFiles _files;
    private readonly FileSessionLockProvider _locks;
    private readonly StoreKeyManager _keys;

    /// <summary>Validates an explicitly supplied absolute directory without accessing the filesystem or keyring.</summary>
    internal ProtectedFileStore(string storageDirectory, IStoreKeyProtector protector,
        Func<string, CancellationToken, Task>? beforePublish = null, TimeProvider? timeProvider = null)
        : this(storageDirectory, NotNull(protector), beforePublish, timeProvider)
    {
    }

    /// <summary>
    /// Validates the directory as above, then creates the protector for the validated full path; the platform stores
    /// use this so the directory is validated in one place.
    /// </summary>
    internal ProtectedFileStore(string storageDirectory, Func<string, IStoreKeyProtector> createProtector,
        Func<string, CancellationToken, Task>? beforePublish = null, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(createProtector);
        if (string.IsNullOrWhiteSpace(storageDirectory) || !Path.IsPathFullyQualified(storageDirectory))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }
        try { StorageDirectory = Path.GetFullPath(storageDirectory); }
        catch (Exception error) when (error is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }
        var protector = createProtector(StorageDirectory) ?? throw new ArgumentNullException(nameof(createProtector));
        _files = new SessionRecordFiles(StorageDirectory, beforePublish);
        _locks = new FileSessionLockProvider(StorageDirectory, timeProvider ?? TimeProvider.System,
            () => TimeSpan.FromMilliseconds(Random.Shared.Next(20, 31)), null);
        _keys = new StoreKeyManager(_files, _locks, protector, StoreLeaseTimeout);
    }

    /// <summary>Always Protected; declared without I/O.</summary>
    public PersistenceMode PersistenceMode => PersistenceMode.Protected;

    internal string StorageDirectory { get; }

    /// <summary>Acquires the per-session lease, shared with the plaintext store's lock files.</summary>
    public ValueTask<IAsyncDisposable> AcquireAsync(SessionKey key, TimeSpan timeout, CancellationToken ct) =>
        _locks.AcquireAsync(key, timeout, ct);

    /// <summary>
    /// Reads one session, or returns null for a missing directory or record without calling the keyring. A record
    /// without a usable key or failing authentication is StorageCorrupt; an unavailable keyring is StorageUnavailable.
    /// </summary>
    public async ValueTask<StoredSession?> ReadAsync(SessionKey key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(key);
        if (await _files.ReadAsync(FileName(key), ct).ConfigureAwait(false) is not { } record) { return null; }
        // A malformed keyring key (StorageCorrupt) or an unavailable keyring propagates unchanged.
        var storeKey = await _keys.GetForReadAsync(ct).ConfigureAwait(false)
            ?? throw new CliAuthException(AuthErrorCode.StorageCorrupt);
        byte[] plaintext;
        try
        {
            plaintext = ProtectedRecordCodec.Decrypt(storeKey.Key, storeKey.KeyId, key, record);
        }
        catch (CliAuthException error) when (error.ErrorCode == AuthErrorCode.StorageCorrupt)
        {
            // The record is read before store.json. Coordinator reads hold the session lease, so a cooperating writer
            // cannot rewrite the record mid-read; this one retry (record, then key, re-read) helps only when
            // store.json's key id changed after the record's key id was used, for example when another instance
            // replaced a lost key and rewrote the record in between. It needs no cached key. If store.json still
            // names the same key, the record is corrupt.
            if (await _keys.ReadKeyIdAsync(ct).ConfigureAwait(false) is not Guid current || current == storeKey.KeyId)
            {
                throw;
            }
            if (await _files.ReadAsync(FileName(key), ct).ConfigureAwait(false) is not { } retried) { return null; }
            var replaced = await _keys.GetForReadAsync(ct).ConfigureAwait(false)
                ?? throw new CliAuthException(AuthErrorCode.StorageCorrupt);
            plaintext = ProtectedRecordCodec.Decrypt(replaced.Key, replaced.KeyId, key, retried);
        }
        try
        {
            return SessionFileSerializer.Deserialize(key, plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Encrypts the session under the store's key, creating the key on first use, then stages and atomically
    /// replaces its record. A session whose JSON exceeds <see cref="MaxSessionDocumentBytes"/> is InvalidRequest.
    /// </summary>
    /// <remarks>Cancellation is observed before publication. A successful replacement is the commit boundary.</remarks>
    public async ValueTask WriteAsync(SessionKey key, StoredSession session, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(session);
        // Validate/serialize before touching the keyring, the existing file, or the directory.
        var plaintext = SessionFileSerializer.Serialize(key, session, MaxSessionDocumentBytes);
        byte[] record;
        try
        {
            var storeKey = await _keys.GetOrCreateForWriteAsync(ct).ConfigureAwait(false);
            record = ProtectedRecordCodec.Encrypt(storeKey.Key, storeKey.KeyId, key, plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
        ct.ThrowIfCancellationRequested();
        await _files.WriteAsync(FileName(key), record, ct).ConfigureAwait(false);
    }

    /// <summary>Removes one session record without reading it, then its orphaned staging files. Never the key.</summary>
    /// <remarks>Missing records succeed without creating anything; unreadable records are removed too.</remarks>
    public ValueTask DeleteAsync(SessionKey key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(key);
        return _files.DeleteAsync(FileName(key), ct);
    }

    /// <summary>
    /// Deletes the store's key from the keyring (for tests and a future reset method). Records then read as
    /// StorageCorrupt until a write creates a new key.
    /// </summary>
    internal ValueTask DeleteStoreKeyAsync(CancellationToken ct) => _keys.DeleteKeyAsync(ct);

    private static Func<string, IStoreKeyProtector> NotNull(IStoreKeyProtector protector)
    {
        ArgumentNullException.ThrowIfNull(protector);
        return _ => protector;
    }

    private static string FileName(SessionKey key) => key.Value + ".session";

    /// <summary>Formats without exposing the storage path or session contents.</summary>
    public override string ToString() => "ProtectedFileStore (protected)";
}
