using System.Security.Cryptography;
using System.Text;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Internal;

namespace Bijecta.CliAuth.StorageTests;

public sealed class ProtectedRecordCodecTests
{
    private static readonly SessionKey Session = new(new string('a', 64));
    private static readonly SessionKey OtherSession = new(new string('b', 64));
    private static readonly Guid KeyId = Guid.Parse("7348885f-33f4-43b0-b636-4c40eb5dd4a2");
    private static readonly byte[] Plaintext = Encoding.UTF8.GetBytes("{\"synthetic\":\"session\"}");

    private static byte[] NewKey() => RandomNumberGenerator.GetBytes(ProtectedRecordCodec.KeySize);

    [Fact]
    public void AesGcmIsSupportedOnThisOs() => Assert.True(AesGcm.IsSupported);

    [Fact]
    public void RoundTripRestoresThePlaintext()
    {
        var key = NewKey();
        var record = ProtectedRecordCodec.Encrypt(key, KeyId, Session, Plaintext);
        Assert.Equal(Plaintext, ProtectedRecordCodec.Decrypt(key, KeyId, Session, record));
    }

    [Fact]
    public void RoundTripRestoresAnEmptyPlaintext()
    {
        var key = NewKey();
        var record = ProtectedRecordCodec.Encrypt(key, KeyId, Session, []);
        Assert.Empty(ProtectedRecordCodec.Decrypt(key, KeyId, Session, record));
    }

    [Fact]
    public void HeaderIsMagicVersionAndNonce()
    {
        var record = ProtectedRecordCodec.Encrypt(NewKey(), KeyId, Session, Plaintext);
        Assert.True(record.AsSpan(0, 4).SequenceEqual("BCAP"u8));
        Assert.Equal(1, record[4]);
        Assert.Equal(ProtectedRecordCodec.HeaderSize + Plaintext.Length + ProtectedRecordCodec.TagSize, record.Length);
    }

    [Fact]
    public void TwoEncryptionsUseDifferentNonces()
    {
        var key = NewKey();
        var first = ProtectedRecordCodec.Encrypt(key, KeyId, Session, Plaintext);
        var second = ProtectedRecordCodec.Encrypt(key, KeyId, Session, Plaintext);
        Assert.False(first.AsSpan(5, 12).SequenceEqual(second.AsSpan(5, 12)));
    }

    [Fact]
    public void EncryptRejectsAKeyThatIsNot32Bytes()
    {
        var error = Assert.Throws<CliAuthException>(() => ProtectedRecordCodec.Encrypt(new byte[16], KeyId, Session, Plaintext));
        Assert.Equal(AuthErrorCode.InvalidRequest, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public void DecryptRejectsAKeyThatIsNot32Bytes()
    {
        var record = ProtectedRecordCodec.Encrypt(NewKey(), KeyId, Session, Plaintext);
        var error = Assert.Throws<CliAuthException>(() => ProtectedRecordCodec.Decrypt(new byte[16], KeyId, Session, record));
        Assert.Equal(AuthErrorCode.StorageCorrupt, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Theory]
    [InlineData("flipped-ciphertext-byte")]
    [InlineData("flipped-tag-byte")]
    [InlineData("flipped-nonce-byte")]
    [InlineData("wrong-key")]
    [InlineData("wrong-key-id")]
    [InlineData("other-session-key")]
    [InlineData("bad-magic")]
    [InlineData("version-2")]
    public void TamperedOrMismatchedRecordsAreCorrupt(string change)
    {
        var key = NewKey();
        var keyId = KeyId;
        var sessionKey = Session;
        var record = ProtectedRecordCodec.Encrypt(key, keyId, sessionKey, Plaintext);
        switch (change)
        {
            case "flipped-ciphertext-byte": record[ProtectedRecordCodec.HeaderSize] ^= 0x01; break;
            case "flipped-tag-byte": record[^1] ^= 0x01; break;
            case "flipped-nonce-byte": record[5] ^= 0x01; break;
            case "wrong-key": key = NewKey(); break;
            case "wrong-key-id": keyId = Guid.Parse("00000000-0000-0000-0000-000000000001"); break;
            case "other-session-key": sessionKey = OtherSession; break;
            case "bad-magic": record[0] = (byte)'X'; break;
            case "version-2": record[4] = 2; break;
            default: throw new ArgumentOutOfRangeException(nameof(change), change, null);
        }

        var error = Assert.Throws<CliAuthException>(() => ProtectedRecordCodec.Decrypt(key, keyId, sessionKey, record));
        Assert.Equal(AuthErrorCode.StorageCorrupt, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(16)]
    [InlineData(32)]
    public void RecordsShorterThanHeaderPlusTagAreCorrupt(int length)
    {
        var key = NewKey();
        var record = ProtectedRecordCodec.Encrypt(key, KeyId, Session, Plaintext);
        var error = Assert.Throws<CliAuthException>(() => ProtectedRecordCodec.Decrypt(key, KeyId, Session, record.AsSpan(0, length)));
        Assert.Equal(AuthErrorCode.StorageCorrupt, error.ErrorCode);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public void AssociatedDataMatchesTheSpecifiedLayout()
    {
        var key = NewKey();
        var record = ProtectedRecordCodec.Encrypt(key, KeyId, Session, Plaintext);

        var domain = Encoding.UTF8.GetBytes("Bijecta.CliAuth.Protected/v1");
        var sessionKeyBytes = Encoding.UTF8.GetBytes(Session.Value);
        var associatedData = new byte[domain.Length + 1 + 16 + sessionKeyBytes.Length];
        domain.CopyTo(associatedData, 0);
        associatedData[domain.Length] = 1;
        Assert.True(KeyId.TryWriteBytes(associatedData.AsSpan(domain.Length + 1, 16), bigEndian: true, out _));
        sessionKeyBytes.CopyTo(associatedData, domain.Length + 17);

        var decrypted = new byte[Plaintext.Length];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(record.AsSpan(5, 12), record.AsSpan(17, record.Length - 17 - 16), record.AsSpan(record.Length - 16), decrypted, associatedData);
        Assert.Equal(Plaintext, decrypted);
    }

    [Fact]
    public void NullSessionKeyIsAProgrammingError()
    {
        var key = NewKey();
        var record = ProtectedRecordCodec.Encrypt(key, KeyId, Session, Plaintext);
        Assert.Throws<ArgumentNullException>(() => ProtectedRecordCodec.Encrypt(key, KeyId, null!, Plaintext));
        Assert.Throws<ArgumentNullException>(() => ProtectedRecordCodec.Decrypt(key, KeyId, null!, record));
    }
}
