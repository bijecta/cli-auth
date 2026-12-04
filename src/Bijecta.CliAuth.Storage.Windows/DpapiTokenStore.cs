using System.Diagnostics;
using System.Runtime.Versioning;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Internal;
using Bijecta.CliAuth.Storage.Windows.Internal;

namespace Bijecta.CliAuth.Storage.Windows;

/// <summary>
/// An explicitly selected protected session store for Windows: one AES-256-GCM encrypted file per session, under a
/// per-directory key kept in <c>store.key</c> and protected with DPAPI for the current user (ADR 0011).
/// </summary>
/// <remarks>
/// Pass it to CliAuthenticator with profiles requiring <see cref="PersistenceMode.Protected"/>. There is no fallback to
/// plaintext: when DPAPI is unavailable, operations fail with <see cref="AuthErrorCode.StorageUnavailable"/>; use
/// <see cref="ProbeAsync"/> to decide up front. Direct callers hold a matching lease across compound operations.
/// </remarks>
[SupportedOSPlatform("windows")]
[DebuggerDisplay("DpapiTokenStore (protected)")]
public sealed class DpapiTokenStore : ITokenStore, ISessionLockProvider
{
    private readonly ProtectedFileStore _store;

    /// <summary>
    /// Validates an explicitly supplied absolute directory without accessing the filesystem or DPAPI. On another OS it
    /// throws <see cref="CliAuthException"/> with <see cref="AuthErrorCode.StorageUnavailable"/>.
    /// </summary>
    public DpapiTokenStore(string storageDirectory) : this(storageDirectory, null)
    {
    }

    // Internal test seam for publication.
    internal DpapiTokenStore(string storageDirectory, Func<string, CancellationToken, Task>? beforePublish)
        : this(storageDirectory, beforePublish, TimeProvider.System, Crypt32.Protect, Crypt32.Unprotect)
    {
    }

    // Internal test seam: the keyring deadline's clock and substitute DPAPI operations.
    internal DpapiTokenStore(string storageDirectory, Func<string, CancellationToken, Task>? beforePublish,
        TimeProvider keyringTime, DpapiTransform protect, DpapiTransform unprotect)
    {
        if (!OperatingSystem.IsWindows()) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
        if (string.IsNullOrWhiteSpace(storageDirectory) || !Path.IsPathFullyQualified(storageDirectory))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }
        try { StorageDirectory = Path.GetFullPath(storageDirectory); }
        catch (Exception error) when (error is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }
        var protector = new DpapiKeyProtector(StorageDirectory, beforePublish, keyringTime, protect, unprotect);
        _store = new ProtectedFileStore(StorageDirectory, protector, beforePublish);
    }

    /// <summary>Always Protected; declared without I/O.</summary>
    public PersistenceMode PersistenceMode => PersistenceMode.Protected;

    /// <summary>The host-selected directory; individual file names are derived from session keys.</summary>
    public string StorageDirectory { get; }

    /// <summary>
    /// Reports whether DPAPI works for the current user: Available when a protect/unprotect round trip of throwaway
    /// bytes succeeds within the keyring deadline, otherwise Refused. Reads and writes no session or key, never prompts.
    /// </summary>
    public static ValueTask<ProtectedStoreAvailability> ProbeAsync(CancellationToken ct = default) =>
        DpapiKeyProtector.ProbeAsync(TimeProvider.System, Crypt32.Protect, Crypt32.Unprotect, ct);

    /// <summary>Acquires the matching per-session lease across instances and cooperating local processes.</summary>
    /// <remarks>Hold this lease across compound reads and mutations. Lock files are retained after release.</remarks>
    public ValueTask<IAsyncDisposable> AcquireAsync(SessionKey key, TimeSpan timeout, CancellationToken ct) =>
        _store.AcquireAsync(key, timeout, ct);

    /// <summary>
    /// Reads one session, or returns null for a missing directory or record without calling DPAPI. A record without a
    /// usable key or failing authentication is StorageCorrupt; DPAPI being unavailable is StorageUnavailable.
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
    public override string ToString() => "DpapiTokenStore (protected)";
}
