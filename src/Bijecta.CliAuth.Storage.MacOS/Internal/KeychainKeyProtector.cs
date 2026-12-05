using System.Runtime.Versioning;
using System.Security.Cryptography;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Internal;

namespace Bijecta.CliAuth.Storage.MacOS.Internal;

/// <summary>
/// Keeps a store's key as a generic password in the default (login) keychain (ADR 0011, "Platform key storage"):
/// service <c>Bijecta.CliAuth</c>, account the key id (<c>"N"</c>), a fixed label, the 32 key bytes as data, and the
/// default (creator-only) access control. Every keychain call runs through <see cref="KeyringCall"/>: reads with the
/// interactive deadline, because they may wait on the system "allow access" dialog; everything else with the default.
/// </summary>
/// <remarks>
/// Before every read, save, and delete the default keychain's status is checked inside the same keyring call (so under
/// that call's deadline): a locked keychain, or one whose status cannot be read, is Unavailable without calling the item
/// API, so the keychain never prompts to unlock, as on Linux. The status check and the call that follows are not
/// atomic; a keychain that locks between them fails the call as Unavailable. <c>errSecItemNotFound</c>: NotFound. Any
/// other failure, including <c>errSecInteractionNotAllowed</c> in a session without a GUI: Unavailable.
/// <c>errSecDuplicateItem</c> on add: the item's data is updated instead.
/// </remarks>
[SupportedOSPlatform("macos")]
internal sealed class KeychainKeyProtector : IStoreKeyProtector
{
    internal const string Service = "Bijecta.CliAuth";
    internal const string Label = "Bijecta.CliAuth store key";

    private readonly TimeProvider _time;
    private readonly KeychainOperations _keychain;

    // Test seam: the keyring deadline's clock and substitute keychain operations.
    internal KeychainKeyProtector(TimeProvider time, KeychainOperations keychain)
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(keychain);
        _time = time;
        _keychain = keychain;
    }

    /// <summary>
    /// NoSession without a default keychain (or one that cannot report its status); Locked when it is not unlocked;
    /// otherwise Available. A failure or the deadline is Refused. Never prompts, and reads or writes no item.
    /// </summary>
    internal static async ValueTask<ProtectedStoreAvailability> ProbeAsync(TimeProvider time,
        KeychainDefaultStatus defaultStatus, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(defaultStatus);
        ct.ThrowIfCancellationRequested();
        try
        {
            return await KeyringCall.RunAsync(_ =>
            {
                var status = defaultStatus(out var keychainStatus);
                if (status != SecurityFramework.ErrSecSuccess) { return ProtectedStoreAvailability.NoSession; }
                return (keychainStatus & SecurityFramework.UnlockStateStatus) != 0
                    ? ProtectedStoreAvailability.Available
                    : ProtectedStoreAvailability.Locked;
            }, KeyringCall.DefaultDeadline, time, ct).ConfigureAwait(false);
        }
        catch (CliAuthException)
        {
            return ProtectedStoreAvailability.Refused;
        }
    }

    public async ValueTask<KeyLookup> LoadAsync(Guid keyId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var account = Account(keyId);
        return await KeyringCall.RunAsync(token => Read(account, token), KeyringCall.InteractiveReadDeadline, _time, ct)
            .ConfigureAwait(false);
    }

    public async ValueTask SaveAsync(Guid keyId, byte[] key, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(key);
        ct.ThrowIfCancellationRequested();
        var account = Account(keyId);
        var status = await KeyringCall.RunAsync(
            _ => Unlocked() ? WithCopy(key, data => _keychain.Add(Service, account, Label, data)) : KeychainLocked,
            KeyringCall.DefaultDeadline, _time, ct).ConfigureAwait(false);
        if (status == SecurityFramework.ErrSecDuplicateItem)
        {
            // Only after an abandoned save, or a key id reused by chance: replace the data of the existing item.
            status = await KeyringCall.RunAsync(
                _ => Unlocked() ? WithCopy(key, data => _keychain.Update(Service, account, data)) : KeychainLocked,
                KeyringCall.DefaultDeadline, _time, ct).ConfigureAwait(false);
        }
        if (status != SecurityFramework.ErrSecSuccess) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
    }

    public async ValueTask DeleteAsync(Guid keyId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var account = Account(keyId);
        // A locked keychain cannot delete either; like Linux, it is unavailable without calling the item API.
        var status = await KeyringCall.RunAsync(_ => Unlocked() ? _keychain.Delete(Service, account) : KeychainLocked,
            KeyringCall.DefaultDeadline, _time, ct).ConfigureAwait(false);
        if (status is not (SecurityFramework.ErrSecSuccess or SecurityFramework.ErrSecItemNotFound))
        {
            throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
    }

    // errSecNotAvailable: reported in place of an item call's status when the keychain is locked or cannot report its
    // status.
    private const int KeychainLocked = -25291;

    private static string Account(Guid keyId) => keyId.ToString("N");

    // Runs inside KeyringCall, before every item call: only an unlocked default keychain is used, so nothing prompts to
    // unlock it. Reads the status the way the probe does.
    private bool Unlocked() =>
        _keychain.DefaultStatus(out var keychainStatus) == SecurityFramework.ErrSecSuccess &&
        (keychainStatus & SecurityFramework.UnlockStateStatus) != 0;

    // Runs inside KeyringCall. The native call gets this call's own copy of the caller's key, cleared afterwards even
    // when the call has been abandoned at its deadline.
    private static int WithCopy(byte[] key, Func<byte[], int> call)
    {
        var data = key.ToArray();
        try
        {
            return call(data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    // Runs inside KeyringCall. A key read after the call was abandoned is cleared instead of left to the GC.
    private KeyLookup Read(string account, CancellationToken token)
    {
        if (!Unlocked()) { return new KeyLookup(KeyLookupStatus.Unavailable, null); }
        var status = _keychain.Read(Service, account, out var data);
        if (status == SecurityFramework.ErrSecItemNotFound) { return new KeyLookup(KeyLookupStatus.NotFound, null); }
        if (status != SecurityFramework.ErrSecSuccess || data is null)
        {
            if (data is not null) { CryptographicOperations.ZeroMemory(data); }
            return new KeyLookup(KeyLookupStatus.Unavailable, null);
        }
        if (token.IsCancellationRequested)
        {
            CryptographicOperations.ZeroMemory(data);
            return new KeyLookup(KeyLookupStatus.Unavailable, null);
        }
        return new KeyLookup(KeyLookupStatus.Found, data);
    }
}
