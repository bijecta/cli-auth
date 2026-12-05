using System.Runtime.Versioning;
using System.Security.Cryptography;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Internal;

namespace Bijecta.CliAuth.Storage.Windows.Internal;

/// <summary>
/// Keeps a store's key in <c>store.key</c> beside the records (ADR 0011, "Platform key storage"): the key id's 16 bytes
/// (big-endian, as in the records' associated data), then the DPAPI blob of the key. The file gets the same location
/// and private-file checks as session records. Every DPAPI call runs through <see cref="KeyringCall"/>.
/// </summary>
/// <remarks>
/// No file or another key id's file: NotFound. DPAPI rejecting the blob as invalid or as another user's or machine's
/// (<c>ERROR_INVALID_DATA</c>, <c>NTE_BAD_DATA</c>, <c>NTE_BAD_KEY_STATE</c>): NotFound, so a copied directory is
/// replaced on the next write. Any other DPAPI failure: Unavailable. A malformed <c>store.key</c> (no blob after the
/// key id, or larger than 1 MiB) is also NotFound and replaced on the next write: atomic writes never produce one, so
/// only outside tampering can, and replacing it costs one login, whereas refusing would block every write.
/// </remarks>
[SupportedOSPlatform("windows")]
internal sealed class DpapiKeyProtector : IStoreKeyProtector
{
    internal const string KeyFileName = "store.key";

    private const int KeyIdSize = 16;

    private readonly SessionRecordFiles _files;
    private readonly TimeProvider _time;
    private readonly DpapiTransform _protect;
    private readonly DpapiTransform _unprotect;

    internal DpapiKeyProtector(string storageDirectory, Func<string, CancellationToken, Task>? beforePublish)
        : this(storageDirectory, beforePublish, TimeProvider.System, Crypt32.Protect, Crypt32.Unprotect)
    {
    }

    // Test seam: the keyring deadline's clock and substitute DPAPI operations.
    internal DpapiKeyProtector(string storageDirectory, Func<string, CancellationToken, Task>? beforePublish,
        TimeProvider time, DpapiTransform protect, DpapiTransform unprotect)
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(protect);
        ArgumentNullException.ThrowIfNull(unprotect);
        _files = new SessionRecordFiles(storageDirectory, beforePublish);
        _time = time;
        _protect = protect;
        _unprotect = unprotect;
    }

    /// <summary>
    /// Available when a protect/unprotect round trip of throwaway bytes succeeds within the keyring deadline;
    /// otherwise Refused. Reads and writes no file.
    /// </summary>
    internal static async ValueTask<ProtectedStoreAvailability> ProbeAsync(TimeProvider time, DpapiTransform protect,
        DpapiTransform unprotect, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        try
        {
            var roundTripped = await KeyringCall.RunAsync(_ =>
            {
                var probe = RandomNumberGenerator.GetBytes(32);
                var blob = protect(probe, out int _);
                var back = blob is null ? null : unprotect(blob, out int _);
                var same = back is not null && CryptographicOperations.FixedTimeEquals(probe, back);
                CryptographicOperations.ZeroMemory(probe);
                if (back is not null) { CryptographicOperations.ZeroMemory(back); }
                return same;
            }, KeyringCall.DefaultDeadline, time, ct).ConfigureAwait(false);
            return roundTripped ? ProtectedStoreAvailability.Available : ProtectedStoreAvailability.Refused;
        }
        catch (CliAuthException)
        {
            return ProtectedStoreAvailability.Refused;
        }
    }

    public async ValueTask<KeyLookup> LoadAsync(Guid keyId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (await ReadKeyFileAsync(ct).ConfigureAwait(false) is not { } contents ||
            contents.Length <= KeyIdSize || !HoldsKeyId(contents, keyId))
        {
            return new KeyLookup(KeyLookupStatus.NotFound, null);
        }
        var blob = contents[KeyIdSize..];
        return await KeyringCall.RunAsync(token => Unprotect(blob, token), KeyringCall.DefaultDeadline, _time, ct)
            .ConfigureAwait(false);
    }

    public async ValueTask SaveAsync(Guid keyId, byte[] key, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(key);
        ct.ThrowIfCancellationRequested();
        var blob = await KeyringCall.RunAsync(_ => Protect(key), KeyringCall.DefaultDeadline, _time, ct)
            .ConfigureAwait(false);
        var contents = new byte[KeyIdSize + blob.Length];
        keyId.TryWriteBytes(contents, bigEndian: true, out _);
        blob.CopyTo(contents, KeyIdSize);
        // store.json and store.key share the staging stem ".store.", so each write's orphan cleanup may remove the
        // other's staging files; that is safe because both are written only under the store-wide lease.
        await _files.WriteAsync(KeyFileName, contents, ct).ConfigureAwait(false);
    }

    public async ValueTask DeleteAsync(Guid keyId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        // After a key replacement store.key already holds the new key, so the old key id's delete leaves it alone.
        if (await ReadKeyFileAsync(ct).ConfigureAwait(false) is { } contents && HoldsKeyId(contents, keyId))
        {
            // Called under the store-wide lease, so the shared ".store." staging cleanup is safe here too.
            await _files.DeleteAsync(KeyFileName, ct).ConfigureAwait(false);
        }
    }

    // Null when there is no key file, or one larger than any record, which no key id could have written.
    private async ValueTask<byte[]?> ReadKeyFileAsync(CancellationToken ct)
    {
        try
        {
            return await _files.ReadAsync(KeyFileName, ct).ConfigureAwait(false);
        }
        catch (CliAuthException error) when (error.ErrorCode == AuthErrorCode.StorageCorrupt)
        {
            return null;
        }
    }

    private static bool HoldsKeyId(byte[] contents, Guid keyId)
    {
        if (contents.Length < KeyIdSize) { return false; }
        Span<byte> expected = stackalloc byte[KeyIdSize];
        keyId.TryWriteBytes(expected, bigEndian: true, out _);
        return contents.AsSpan(0, KeyIdSize).SequenceEqual(expected);
    }

    // Runs inside KeyringCall. The native call gets this call's own copy of the caller's key, cleared afterwards even
    // when the call has been abandoned at its deadline.
    private byte[] Protect(byte[] key)
    {
        var input = key.ToArray();
        try
        {
            return _protect(input, out _) ?? throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    // Runs inside KeyringCall. A key unprotected after the call was abandoned is cleared instead of left to the GC.
    private KeyLookup Unprotect(byte[] blob, CancellationToken token)
    {
        var key = _unprotect(blob, out var error);
        if (key is null)
        {
            return error is Crypt32.ErrorInvalidData or Crypt32.NteBadData or Crypt32.NteBadKeyState
                ? new KeyLookup(KeyLookupStatus.NotFound, null)
                : new KeyLookup(KeyLookupStatus.Unavailable, null);
        }
        if (token.IsCancellationRequested)
        {
            CryptographicOperations.ZeroMemory(key);
            return new KeyLookup(KeyLookupStatus.Unavailable, null);
        }
        return new KeyLookup(KeyLookupStatus.Found, key);
    }
}
