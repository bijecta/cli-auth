namespace Bijecta.CliAuth.Storage.Internal;

/// <summary>The three outcomes of a key lookup (ADR 0011, "Key lifecycle").</summary>
internal enum KeyLookupStatus
{
    /// <summary>The keyring returned the key.</summary>
    Found,

    /// <summary>The keyring definitively reported that no key exists under this id.</summary>
    NotFound,

    /// <summary>Locked, refused, no session bus, a missing library, a timeout, or any other failure.</summary>
    Unavailable
}

/// <summary>
/// A lookup result. A protector returns <see cref="Key"/> only with Found. Inside <see cref="KeyringCall.LoadKeyAsync"/>
/// another status may still carry bytes, which that method clears and removes.
/// </summary>
internal readonly record struct KeyLookup(KeyLookupStatus Status, byte[]? Key);

/// <summary>
/// Keeps a store's key in the OS keyring under its key id. Platform implementations run native calls through
/// <see cref="KeyringCall"/>.
/// </summary>
internal interface IStoreKeyProtector
{
    /// <summary>Looks up the key without ever creating one.</summary>
    /// <remarks>
    /// Return Found with the stored bytes as they are, even when they are not
    /// <see cref="ProtectedRecordCodec.KeySize"/> bytes: the caller reports such a key as StorageCorrupt and never
    /// replaces it. Return NotFound only when the OS definitively reports no entry; every other failure is
    /// Unavailable (or <c>CliAuthException(StorageUnavailable)</c>). The returned array is owned by the caller: do not
    /// retain, reuse, or modify it after returning.
    /// </remarks>
    ValueTask<KeyLookup> LoadAsync(Guid keyId, CancellationToken ct);

    /// <summary>Stores the key; failure is <c>CliAuthException(StorageUnavailable)</c>.</summary>
    /// <remarks>
    /// <paramref name="key"/> stays owned by the caller: do not retain or modify it. Do not read <c>key</c> after the
    /// returned task has completed: the caller clears it then. A native call that may outlive the task gets its own copy,
    /// which <see cref="KeyringCall.UseKeyAsync"/> makes and clears.
    /// </remarks>
    ValueTask SaveAsync(Guid keyId, byte[] key, CancellationToken ct);

    /// <summary>Removes the key, best effort; a missing key is success.</summary>
    ValueTask DeleteAsync(Guid keyId, CancellationToken ct);
}

/// <summary>
/// A store's resolved key. The bytes are the manager's cached copy, never an array a protector saw, and must not be
/// modified.
/// </summary>
internal sealed record StoreKey(Guid KeyId, byte[] Key);
