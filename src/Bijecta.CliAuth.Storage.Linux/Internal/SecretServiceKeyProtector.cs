using System.Runtime.Versioning;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Internal;

namespace Bijecta.CliAuth.Storage.Linux.Internal;

/// <summary>
/// Keeps a store's key as a secret in the Secret Service's default collection (ADR 0011, "Platform key storage"):
/// schema <c>dev.bijecta.CliAuth.StoreKey</c> with attributes <c>service</c> = <c>Bijecta.CliAuth</c> and
/// <c>key-id</c> = the key id (<c>"N"</c>), a fixed label, and the key in Base64 as the secret. Every call, including
/// the default-collection check that comes first, runs through <see cref="KeyringCall"/> with the 10 s deadline; the
/// call's token cancels libsecret's <c>GCancellable</c>.
/// </summary>
/// <remarks>
/// A default collection that is locked, missing, or unreachable is Unavailable before any lookup, store, or clear, so
/// libsecret never prompts to unlock. A lookup returning no secret and no <c>GError</c>: NotFound. Any <c>GError</c>:
/// Unavailable. A clear with nothing to remove: success.
/// </remarks>
[SupportedOSPlatform("linux")]
internal sealed class SecretServiceKeyProtector : IStoreKeyProtector
{
    internal const string Service = "Bijecta.CliAuth";
    internal const string Label = "Bijecta.CliAuth store key";

    private readonly TimeProvider _time;
    private readonly SecretServiceOperations _secrets;

    // Test seam: the keyring deadline's clock and substitute Secret Service operations.
    internal SecretServiceKeyProtector(TimeProvider time, SecretServiceOperations secrets)
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(secrets);
        _time = time;
        _secrets = secrets;
    }

    /// <summary>
    /// ServiceMissing when libsecret does not load; NoSession without a D-Bus session bus (no
    /// <c>DBUS_SESSION_BUS_ADDRESS</c> and no <c>$XDG_RUNTIME_DIR/bus</c>); ServiceMissing when
    /// the Secret Service fails or has no default collection; Locked when that collection is locked; otherwise
    /// Available. A failure or the deadline is Refused. Never prompts, and reads or writes no secret.
    /// </summary>
    internal static async ValueTask<ProtectedStoreAvailability> ProbeAsync(TimeProvider time,
        SecretServiceOperations secrets, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        ct.ThrowIfCancellationRequested();
        try
        {
            return await KeyringCall.RunAsync(token =>
            {
                if (!secrets.LibraryPresent()) { return ProtectedStoreAvailability.ServiceMissing; }
                if (!secrets.SessionBusPresent()) { return ProtectedStoreAvailability.NoSession; }
                return secrets.DefaultCollection(token) switch
                {
                    DefaultCollectionState.Unlocked => ProtectedStoreAvailability.Available,
                    DefaultCollectionState.Locked => ProtectedStoreAvailability.Locked,
                    _ => ProtectedStoreAvailability.ServiceMissing,
                };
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
        return await KeyringCall.LoadKeyAsync(token => Read(account, token), KeyringCall.DefaultDeadline, _time, ct)
            .ConfigureAwait(false);
    }

    public async ValueTask SaveAsync(Guid keyId, byte[] key, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(key);
        ct.ThrowIfCancellationRequested();
        var account = Account(keyId);
        var status = await KeyringCall.UseKeyAsync(key,
            (data, token) => Usable(token) ? _secrets.Store(Service, account, Label, data, token) : SecretStatus.Failed,
            KeyringCall.DefaultDeadline, _time, ct).ConfigureAwait(false);
        if (status != SecretStatus.Success) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
    }

    public async ValueTask DeleteAsync(Guid keyId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var account = Account(keyId);
        // libsecret clears only unlocked secrets, so a locked collection would silently keep the key: unavailable.
        var status = await KeyringCall.RunAsync(
            token => Usable(token) ? _secrets.Clear(Service, account, token) : SecretStatus.Failed,
            KeyringCall.DefaultDeadline, _time, ct).ConfigureAwait(false);
        if (status is not (SecretStatus.Success or SecretStatus.NotFound))
        {
            throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
    }

    private static string Account(Guid keyId) => keyId.ToString("N");

    // Runs inside KeyringCall: only an unlocked default collection is used, so libsecret never prompts to unlock.
    private bool Usable(CancellationToken token) =>
        _secrets.DefaultCollection(token) == DefaultCollectionState.Unlocked;

    // Runs inside KeyringCall, which clears any bytes returned without Found.
    private KeyLookup Read(string account, CancellationToken token)
    {
        if (!Usable(token)) { return new KeyLookup(KeyLookupStatus.Unavailable, null); }
        var status = _secrets.Lookup(Service, account, token, out var data);
        if (status == SecretStatus.NotFound) { return new KeyLookup(KeyLookupStatus.NotFound, data); }
        if (status != SecretStatus.Success || data is null)
        {
            return new KeyLookup(KeyLookupStatus.Unavailable, data);
        }
        return new KeyLookup(KeyLookupStatus.Found, data);
    }
}
