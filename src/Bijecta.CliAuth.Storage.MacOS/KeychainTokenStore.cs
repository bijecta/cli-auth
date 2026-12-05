using System.Diagnostics;
using System.Runtime.Versioning;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Internal;
using Bijecta.CliAuth.Storage.MacOS.Internal;

namespace Bijecta.CliAuth.Storage.MacOS;

/// <summary>
/// An explicitly selected protected session store for macOS: one AES-256-GCM encrypted file per session, under a
/// per-directory key kept as a generic password in the user's default (login) keychain (ADR 0011).
/// </summary>
/// <remarks>
/// Pass it to CliAuthenticator with profiles requiring <see cref="PersistenceMode.Protected"/>. There is no fallback to
/// plaintext: when the keychain is unavailable, operations fail with <see cref="AuthErrorCode.StorageUnavailable"/>;
/// use <see cref="ProbeAsync"/> to decide up front. The keychain item keeps the default access control, so only the
/// program that created it reads it silently: sign the CLI with a stable identity, or macOS asks the user to allow
/// access after each update (and without a GUI, such as over SSH, the read fails as StorageUnavailable until the user
/// approves at the Mac). Direct callers hold a matching lease across compound operations.
/// </remarks>
[SupportedOSPlatform("macos")]
[DebuggerDisplay("KeychainTokenStore (protected)")]
public sealed class KeychainTokenStore : ITokenStore, ISessionLockProvider
{
    private readonly ProtectedFileStore _store;

    /// <summary>
    /// Validates an explicitly supplied absolute directory without accessing the filesystem or the keychain. On another
    /// OS it throws <see cref="CliAuthException"/> with <see cref="AuthErrorCode.StorageUnavailable"/>.
    /// </summary>
    public KeychainTokenStore(string storageDirectory) : this(storageDirectory, null)
    {
    }

    // Internal test seam for publication.
    internal KeychainTokenStore(string storageDirectory, Func<string, CancellationToken, Task>? beforePublish)
        : this(storageDirectory, beforePublish, TimeProvider.System, KeychainOperations.Native)
    {
    }

    // Internal test seam: the keyring deadline's clock and substitute keychain operations.
    internal KeychainTokenStore(string storageDirectory, Func<string, CancellationToken, Task>? beforePublish,
        TimeProvider keyringTime, KeychainOperations keychain)
    {
        if (!OperatingSystem.IsMacOS()) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
        // ProtectedFileStore validates the directory (absolute, else InvalidConfiguration) before creating the protector.
        _store = new ProtectedFileStore(storageDirectory, _ => new KeychainKeyProtector(keyringTime, keychain),
            beforePublish);
    }

    /// <summary>Always Protected; declared without I/O.</summary>
    public PersistenceMode PersistenceMode => PersistenceMode.Protected;

    /// <summary>The host-selected directory; individual file names are derived from session keys.</summary>
    public string StorageDirectory => _store.StorageDirectory;

    /// <summary>
    /// Reports whether the default keychain is usable: Available when it exists and is unlocked, Locked when it is
    /// locked, NoSession without one or when it cannot report its status, ServiceMissing on another OS, and Refused on
    /// any other failure or after the keyring deadline. Reads and writes no session or key, never prompts.
    /// </summary>
    public static ValueTask<ProtectedStoreAvailability> ProbeAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsMacOS()) { return ValueTask.FromResult(ProtectedStoreAvailability.ServiceMissing); }
        return KeychainKeyProtector.ProbeAsync(TimeProvider.System, KeychainOperations.Native.DefaultStatus, ct);
    }

    /// <summary>Acquires the matching per-session lease across instances and cooperating local processes.</summary>
    /// <remarks>Hold this lease across compound reads and mutations. Lock files are retained after release.</remarks>
    public ValueTask<IAsyncDisposable> AcquireAsync(SessionKey key, TimeSpan timeout, CancellationToken ct) =>
        _store.AcquireAsync(key, timeout, ct);

    /// <summary>
    /// Reads one session, or returns null for a missing directory or record without calling the keychain. A record
    /// without a usable key or failing authentication is StorageCorrupt; the keychain being unavailable (locked, access
    /// not allowed, or past the read deadline) is StorageUnavailable.
    /// </summary>
    public ValueTask<StoredSession?> ReadAsync(SessionKey key, CancellationToken ct = default) =>
        _store.ReadAsync(key, ct);

    /// <summary>
    /// Encrypts the session under the store's key, creating the key on first use, then stages and atomically replaces
    /// its record.
    /// </summary>
    /// <remarks>Cancellation is observed before publication. A successful replacement is the commit boundary.</remarks>
    public ValueTask WriteAsync(SessionKey key, StoredSession session, CancellationToken ct = default) =>
        _store.WriteAsync(key, session, ct);

    /// <summary>Removes one session record without reading it, then its orphaned staging files. Never the key.</summary>
    /// <remarks>Missing records succeed without creating anything; unreadable records are removed too.</remarks>
    public ValueTask DeleteAsync(SessionKey key, CancellationToken ct = default) => _store.DeleteAsync(key, ct);

    /// <summary>Deletes the store's key (for tests and a future reset method). Records then read as StorageCorrupt.</summary>
    internal ValueTask DeleteStoreKeyAsync(CancellationToken ct) => _store.DeleteStoreKeyAsync(ct);

    /// <summary>Formats without exposing the storage path or session contents.</summary>
    public override string ToString() => "KeychainTokenStore (protected)";
}
