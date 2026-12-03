using System.Security.Cryptography;
using System.Text;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.Storage.Internal;

/// <summary>
/// AES-256-GCM record format for protected session files (ADR 0011, "File format"):
/// magic <c>BCAP</c>, version byte, 12-byte random nonce, ciphertext, 16-byte tag. The associated data binds
/// a record to its format version, key id, and session key.
/// </summary>
internal static class ProtectedRecordCodec
{
    internal const int KeySize = 32, NonceSize = 12, TagSize = 16, HeaderSize = 17; // "BCAP" + version + nonce

    private const byte Version = 1;
    private static ReadOnlySpan<byte> Magic => "BCAP"u8;
    private static ReadOnlySpan<byte> Domain => "Bijecta.CliAuth.Protected/v1"u8;

    internal static byte[] Encrypt(ReadOnlySpan<byte> key, Guid keyId, SessionKey sessionKey, ReadOnlySpan<byte> plaintext)
    {
        ArgumentNullException.ThrowIfNull(sessionKey);
        ThrowIfUnsupported();
        if (key.Length != KeySize)
        {
            throw new CliAuthException(AuthErrorCode.InvalidRequest);
        }

        var record = new byte[HeaderSize + plaintext.Length + TagSize];
        Magic.CopyTo(record);
        record[4] = Version;
        var nonce = record.AsSpan(5, NonceSize);
        RandomNumberGenerator.Fill(nonce);

        var associatedData = AssociatedData(keyId, sessionKey);
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, plaintext, record.AsSpan(HeaderSize, plaintext.Length),
                record.AsSpan(HeaderSize + plaintext.Length, TagSize), associatedData);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(associatedData);
        }

        return record;
    }

    internal static byte[] Decrypt(ReadOnlySpan<byte> key, Guid keyId, SessionKey sessionKey, ReadOnlySpan<byte> record)
    {
        ArgumentNullException.ThrowIfNull(sessionKey);
        ThrowIfUnsupported();
        if (key.Length != KeySize
            || record.Length < HeaderSize + TagSize
            || !record[..4].SequenceEqual(Magic)
            || record[4] != Version)
        {
            throw new CliAuthException(AuthErrorCode.StorageCorrupt);
        }

        var cipherLength = record.Length - HeaderSize - TagSize;
        var plaintext = new byte[cipherLength];
        var associatedData = AssociatedData(keyId, sessionKey);
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(record.Slice(5, NonceSize), record.Slice(HeaderSize, cipherLength),
                record.Slice(HeaderSize + cipherLength, TagSize), plaintext, associatedData);
            return plaintext;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new CliAuthException(AuthErrorCode.StorageCorrupt);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(associatedData);
        }
    }

    // No PlatformNotSupportedException escapes: a runtime without AES-GCM cannot protect anything.
    private static void ThrowIfUnsupported()
    {
        if (!AesGcm.IsSupported) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
    }

    // Domain (UTF-8), version byte, key id (16 bytes, big-endian), session key (UTF-8); no separators.
    private static byte[] AssociatedData(Guid keyId, SessionKey sessionKey)
    {
        var value = sessionKey.Value;
        var data = new byte[Domain.Length + 1 + 16 + Encoding.UTF8.GetByteCount(value)];
        var span = data.AsSpan();
        Domain.CopyTo(span);
        span[Domain.Length] = Version;
        keyId.TryWriteBytes(span.Slice(Domain.Length + 1, 16), bigEndian: true, out _);
        Encoding.UTF8.GetBytes(value, span[(Domain.Length + 17)..]);
        return data;
    }
}
