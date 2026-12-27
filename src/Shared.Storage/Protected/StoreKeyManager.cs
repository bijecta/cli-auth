using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.Storage.Internal;

/// <summary>
/// Decides when a store's key is created or replaced (ADR 0011, "Key lifecycle"). <c>store.json</c> names the key id;
/// the key lives with the protector. Reads never create anything. A key is created, under the store-wide lease, only
/// when <c>store.json</c> is missing or unreadable or its key is definitively not found; an unavailable keyring fails
/// with StorageUnavailable and never replaces the key. A <c>store.json</c> from an unknown (newer) format is
/// StorageCorrupt on every path and is never replaced.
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

    /// <summary>
    /// The key id named by <c>store.json</c>; null when the file is missing or unreadable. A <c>store.json</c> from an
    /// unknown format is StorageCorrupt.
    /// </summary>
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

            var newKeyId = Guid.NewGuid();
            await files.WriteAsync(StoreFileName, Serialize(newKeyId), ct).ConfigureAwait(false);
            // Generated only now, so a failed write leaves no key bytes behind.
            var created = new StoreKey(newKeyId, RandomNumberGenerator.GetBytes(ProtectedRecordCodec.KeySize));
            // A failed save leaves store.json naming a key that is not found, so the next write replaces it.
            // A save abandoned at its deadline may still complete later, leaving a rare orphaned keyring entry;
            // deletion of old entries is best effort.
            // The protector gets its own copy, so nothing it does to the array can change the cached key.
            var toSave = created.Key.ToArray();
            try
            {
                await CallProtectorAsync(() => protector.SaveAsync(created.KeyId, toSave, ct)).ConfigureAwait(false);
            }
            catch
            {
                // Never cached or returned, so nothing will use this key.
                CryptographicOperations.ZeroMemory(created.Key);
                throw;
            }
            finally
            {
                // A protector does not read the array once its task has completed, even for an abandoned save.
                CryptographicOperations.ZeroMemory(toSave);
            }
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
            try
            {
                if (await ReadKeyIdAsync(ct).ConfigureAwait(false) is Guid keyId)
                {
                    await CallProtectorAsync(() => protector.DeleteAsync(keyId, ct)).ConfigureAwait(false);
                }
            }
            finally
            {
                // A concurrent read on this instance may have cached the key while it was being deleted.
                _cached = null;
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
                // The returned array is ours, but cache a copy in case the protector still clears it, then clear it.
                var found = new StoreKey(keyId, key.ToArray());
                CryptographicOperations.ZeroMemory(key);
                _cached = found;
                return found;
            case KeyLookupStatus.Found:
                // Present but bad: corrupt, never treated as missing, so the key is never replaced.
                if (lookup.Key is { } bad) { CryptographicOperations.ZeroMemory(bad); }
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

    // {"format":1,"keyId":"<32 hex, not all zero>"} is the key id. A well-formed object from an unknown (newer) format,
    // one with a numeric format other than 1 or any property besides format and keyId, is StorageCorrupt, so it is
    // never replaced and a downgrade never destroys a newer store. Anything else (not one JSON object within the bound,
    // or a format-1 object without a usable key id) is unreadable: null, and the next write may replace it.
    internal static Guid? Parse(ReadOnlySpan<byte> contents)
    {
        if (contents.Length > MaxStoreFileBytes) { return null; }
        bool unknown = false, duplicate = false, formatOne = false;
        Guid? keyId = null;
        try
        {
            var reader = new Utf8JsonReader(contents, new JsonReaderOptions { MaxDepth = 64 });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject) { return null; }
            bool sawFormat = false, sawKeyId = false;
            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                if (reader.ValueTextEquals("format"u8))
                {
                    duplicate |= sawFormat;
                    sawFormat = true;
                    reader.Read();
                    if (reader.TokenType == JsonTokenType.Number)
                    {
                        if (reader.TryGetInt32(out var value) && value == Format) { formatOne = true; }
                        else { unknown = true; }
                    }
                    else
                    {
                        reader.Skip();
                    }
                }
                else if (reader.ValueTextEquals("keyId"u8))
                {
                    duplicate |= sawKeyId;
                    sawKeyId = true;
                    reader.Read();
                    if (reader.TokenType == JsonTokenType.String &&
                        Guid.TryParseExact(reader.GetString(), "N", out var value) && value != Guid.Empty)
                    {
                        keyId = value;
                    }
                    else
                    {
                        reader.Skip();
                    }
                }
                else
                {
                    unknown = true;
                    reader.Read();
                    reader.Skip();
                }
            }
            // Trailing content after the object throws; whitespace is allowed.
            if (reader.TokenType != JsonTokenType.EndObject || reader.Read()) { return null; }
        }
        catch (JsonException)
        {
            return null;
        }
        if (unknown) { throw new CliAuthException(AuthErrorCode.StorageCorrupt); }
        return formatOne && !duplicate && keyId is Guid id ? id : null;
    }
}
