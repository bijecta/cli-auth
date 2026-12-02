using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.Storage.Internal;

/// <summary>
/// Decides when a store's key is created or replaced (ADR 0011, "Key lifecycle"). <c>store.json</c> names the key id;
/// the key lives with the protector. Reads never create anything. A key is created, under the store-wide lease, only
/// when <c>store.json</c> is missing or unreadable or its key is definitively not found; an unavailable keyring fails
/// with StorageUnavailable and never replaces the key.
/// </summary>
/// <remarks>
/// <c>store.json</c> is read on every call; the protector is called only when its key id differs from the cached one,
/// so a cached key keeps working when the keyring later becomes unavailable.
/// </remarks>
internal sealed class StoreKeyManager(SessionRecordFiles files, FileSessionLockProvider locks,
    IStoreKeyProtector protector, TimeSpan leaseTimeout)
{
    internal const string StoreFileName = "store.json";
    internal const int MaxStoreFileBytes = 4 * 1024;

    private const int Format = 1;
    private static readonly SessionKey StoreLease = new(new string('0', 64));

    private volatile StoreKey? _cached;

    /// <summary>The key id named by <c>store.json</c>; null when the file is missing or unreadable.</summary>
    internal async ValueTask<Guid?> ReadKeyIdAsync(CancellationToken ct)
    {
        byte[]? contents;
        try
        {
            contents = await files.ReadAsync(StoreFileName, ct).ConfigureAwait(false);
        }
        catch (CliAuthException error) when (error.ErrorCode == AuthErrorCode.StorageCorrupt)
        {
            return null; // Larger than any record: unreadable.
        }
        return contents is null ? null : Parse(contents);
    }

    /// <summary>The store's key; null when there is no <c>store.json</c> or its key is not found. Never creates.</summary>
    internal async ValueTask<StoreKey?> GetForReadAsync(CancellationToken ct)
    {
        if (await ReadKeyIdAsync(ct).ConfigureAwait(false) is not Guid keyId) { return null; }
        return await FindAsync(keyId, ct).ConfigureAwait(false);
    }

    /// <summary>The store's key, creating or replacing it under the store-wide lease when it is missing.</summary>
    internal async ValueTask<StoreKey> GetOrCreateForWriteAsync(CancellationToken ct)
    {
        // Most writes find the current key without the store-wide lease.
        if (await ReadKeyIdAsync(ct).ConfigureAwait(false) is Guid current &&
            await FindAsync(current, ct).ConfigureAwait(false) is { } found)
        {
            return found;
        }

        var lease = await locks.AcquireAsync(StoreLease, leaseTimeout, ct).ConfigureAwait(false);
        await using (lease.ConfigureAwait(false))
        {
            // Another process may have created or replaced the key while this one waited.
            var oldKeyId = await ReadKeyIdAsync(ct).ConfigureAwait(false);
            if (oldKeyId is Guid known && await FindAsync(known, ct).ConfigureAwait(false) is { } existing)
            {
                return existing;
            }

            var created = new StoreKey(Guid.NewGuid(), RandomNumberGenerator.GetBytes(ProtectedRecordCodec.KeySize));
            await files.WriteAsync(StoreFileName, Serialize(created.KeyId), ct).ConfigureAwait(false);
            // A failed save leaves store.json naming a key that is not found, so the next write replaces it.
            // A save abandoned at its deadline may still complete later, leaving a rare orphaned keyring entry;
            // deletion of old entries is best effort.
            await CallProtectorAsync(() => protector.SaveAsync(created.KeyId, created.Key, ct)).ConfigureAwait(false);
            _cached = created;

            if (oldKeyId is Guid replaced && replaced != created.KeyId)
            {
                // Best effort: the replacement is committed, so a failure here must not fail the write.
                try { await protector.DeleteAsync(replaced, ct).ConfigureAwait(false); }
                catch (Exception) { }
            }
            return created;
        }
    }

    /// <summary>
    /// Removes the key named by <c>store.json</c> from the keyring and forgets the cached key, under the store-wide
    /// lease. <c>store.json</c> stays, so records read as StorageCorrupt and the next write creates a new key.
    /// </summary>
    /// <remarks>Not best effort: a keyring failure is StorageUnavailable. No <c>store.json</c> is success.</remarks>
    internal async ValueTask DeleteKeyAsync(CancellationToken ct)
    {
        var lease = await locks.AcquireAsync(StoreLease, leaseTimeout, ct).ConfigureAwait(false);
        await using (lease.ConfigureAwait(false))
        {
            _cached = null;
            if (await ReadKeyIdAsync(ct).ConfigureAwait(false) is Guid keyId)
            {
                await CallProtectorAsync(() => protector.DeleteAsync(keyId, ct)).ConfigureAwait(false);
            }
        }
    }

    // Found: the key (cached). Found with a malformed key: StorageCorrupt. NotFound: null. Unavailable: StorageUnavailable.
    private async ValueTask<StoreKey?> FindAsync(Guid keyId, CancellationToken ct)
    {
        if (_cached is { } cached && cached.KeyId == keyId) { return cached; }
        var lookup = await CallProtectorAsync(() => protector.LoadAsync(keyId, ct)).ConfigureAwait(false);
        switch (lookup.Status)
        {
            case KeyLookupStatus.Found when lookup.Key is { Length: ProtectedRecordCodec.KeySize } key:
                var found = new StoreKey(keyId, key);
                _cached = found;
                return found;
            case KeyLookupStatus.Found:
                // Present but bad: corrupt, never treated as missing, so the key is never replaced.
                throw new CliAuthException(AuthErrorCode.StorageCorrupt);
            case KeyLookupStatus.NotFound:
                return null;
            default:
                // Unavailable: never treated as missing, so the key is never replaced.
                throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
    }

    private static async ValueTask CallProtectorAsync(Func<ValueTask> call) =>
        await CallProtectorAsync(async () => { await call().ConfigureAwait(false); return true; }).ConfigureAwait(false);

    // Platform protectors apply their own deadlines; anything unexpected from them is StorageUnavailable.
    private static async ValueTask<T> CallProtectorAsync<T>(Func<ValueTask<T>> call)
    {
        try
        {
            return await call().ConfigureAwait(false);
        }
        catch (Exception error) when (error is not (CliAuthException or OperationCanceledException))
        {
            throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
    }

    internal static byte[] Serialize(Guid keyId)
    {
        var buffer = new ArrayBufferWriter<byte>(64);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("format"u8, Format);
            writer.WriteString("keyId"u8, keyId.ToString("N"));
            writer.WriteEndObject();
        }
        return buffer.WrittenSpan.ToArray();
    }

    // Exactly {"format":1,"keyId":"<32 hex>"}; anything else is unreadable.
    internal static Guid? Parse(ReadOnlySpan<byte> contents)
    {
        if (contents.Length > MaxStoreFileBytes) { return null; }
        try
        {
            var reader = new Utf8JsonReader(contents, new JsonReaderOptions { MaxDepth = 2 });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject) { return null; }
            int? format = null;
            Guid? keyId = null;
            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                if (reader.ValueTextEquals("format"u8))
                {
                    if (format is not null || !reader.Read() || reader.TokenType != JsonTokenType.Number ||
                        !reader.TryGetInt32(out var value))
                    {
                        return null;
                    }
                    format = value;
                }
                else if (reader.ValueTextEquals("keyId"u8))
                {
                    if (keyId is not null || !reader.Read() || reader.TokenType != JsonTokenType.String ||
                        !Guid.TryParseExact(reader.GetString(), "N", out var value))
                    {
                        return null;
                    }
                    keyId = value;
                }
                else
                {
                    return null;
                }
            }
            // Trailing content after the object throws; whitespace is allowed.
            if (reader.TokenType != JsonTokenType.EndObject || reader.Read()) { return null; }
            return format == Format && keyId is Guid id && id != Guid.Empty ? id : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
