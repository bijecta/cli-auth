using System.Diagnostics;
using System.Runtime.Versioning;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Internal;
using Bijecta.CliAuth.Storage.Linux.Internal;

namespace Bijecta.CliAuth.Storage.Linux;

/// <summary>
/// An explicitly selected protected session store for Linux: one AES-256-GCM encrypted file per session, under a
/// per-directory key kept as a secret in the Secret Service's default collection through libsecret (ADR 0011).
/// </summary>
/// <remarks>
/// Pass it to CliAuthenticator with profiles requiring <see cref="PersistenceMode.Protected"/>. There is no fallback to
/// plaintext: without libsecret (<c>libsecret-1.so.0</c>), a D-Bus session bus, or an unlocked default collection,
/// operations fail with <see cref="AuthErrorCode.StorageUnavailable"/>, and the store never prompts to unlock. Servers
/// and containers without a Secret Service need the explicit plaintext store; use <see cref="ProbeAsync"/> to decide up
/// front. Direct callers hold a matching lease across compound operations.
/// </remarks>
[SupportedOSPlatform("linux")]
[DebuggerDisplay("SecretServiceTokenStore (protected)")]
public sealed class SecretServiceTokenStore : ITokenStore, ISessionLockProvider
{
    private readonly ProtectedFileStore _store;

    /// <summary>
    /// Validates an explicitly supplied absolute directory without accessing the filesystem or the Secret Service. On
    /// another OS it throws <see cref="CliAuthException"/> with <see cref="AuthErrorCode.StorageUnavailable"/>.
    /// </summary>
    public SecretServiceTokenStore(string storageDirectory) : this(storageDirectory, null)
    {
    }

    // Internal test seam for publication.
    internal SecretServiceTokenStore(string storageDirectory, Func<string, CancellationToken, Task>? beforePublish)
        : this(storageDirectory, beforePublish, TimeProvider.System, SecretServiceOperations.Native)
    {
    }

    // Internal test seam: the keyring deadline's clock and substitute Secret Service operations.
    internal SecretServiceTokenStore(string storageDirectory, Func<string, CancellationToken, Task>? beforePublish,
        TimeProvider keyringTime, SecretServiceOperations secrets)
    {
        if (!OperatingSystem.IsLinux()) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
        // ProtectedFileStore validates the directory (absolute, else InvalidConfiguration) before creating the protector.
        _store = new ProtectedFileStore(storageDirectory, _ => new SecretServiceKeyProtector(keyringTime, secrets),
            beforePublish);
    }

    /// <summary>Always Protected; declared without I/O.</summary>
    public PersistenceMode PersistenceMode => PersistenceMode.Protected;

    /// <summary>The host-selected directory; individual file names are derived from session keys.</summary>
    public string StorageDirectory => _store.StorageDirectory;

    /// <summary>
    /// Reports whether the Secret Service is usable: ServiceMissing when libsecret is missing, the Secret Service
    /// cannot be reached, or it has no default collection (and on another OS); NoSession without a D-Bus session bus
    /// (neither <c>DBUS_SESSION_BUS_ADDRESS</c> nor an existing <c>$XDG_RUNTIME_DIR/bus</c>); Locked when the default collection is locked; Refused on any other failure or after the keyring
    /// deadline; otherwise Available. Reads and writes no session or key, never prompts.
    /// </summary>
    public static ValueTask<ProtectedStoreAvailability> ProbeAsync(CancellationToken ct = default)
    {
        if (!OperatingSystem.IsLinux()) { return ValueTask.FromResult(ProtectedStoreAvailability.ServiceMissing); }
        return SecretServiceKeyProtector.ProbeAsync(TimeProvider.System, SecretServiceOperations.Native, ct);
    }

    /// <summary>Acquires the matching per-session lease across instances and cooperating local processes.</summary>
    /// <remarks>Hold this lease across compound reads and mutations. Lock files are retained after release.</remarks>
    public ValueTask<IAsyncDisposable> AcquireAsync(SessionKey key, TimeSpan timeout, CancellationToken ct) =>
        _store.AcquireAsync(key, timeout, ct);

    /// <summary>
    /// Reads one session, or returns null for a missing directory or record without calling the Secret Service. A
    /// record without a usable key or failing authentication is StorageCorrupt; the Secret Service being unavailable
    /// (missing, locked, no session bus, or past the deadline) is StorageUnavailable.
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
    public override string ToString() => "SecretServiceTokenStore (protected)";
}
