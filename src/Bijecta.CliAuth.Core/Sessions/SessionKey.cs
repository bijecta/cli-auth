using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Bijecta.CliAuth.Core;

/// <summary>A non-secret SHA-256 identifier isolating an application profile and security policy.</summary>
public sealed record SessionKey
{
    /// <summary>Reconstructs a key from its hexadecimal representation for storage extensions.</summary>
    public SessionKey(string value)
    {
        if (value is null || value.Length != 64 || value.Any(c => !Uri.IsHexDigit(c)))
        {
            throw new CliAuthException(AuthErrorCode.InvalidRequest);
        }
        Value = value.ToLowerInvariant();
    }

    /// <summary>The lowercase hexadecimal key; this is not encryption.</summary>
    public string Value { get; }

    /// <summary>
    /// Creates a stable key using length-prefixed UTF-8 fields. The issuer keeps its exact spelling and the profile name
    /// ignores case. Callback settings and the expiry and refresh-ahead margins are not part of the key, and neither is
    /// the issuer's own origin when listed as an allowed endpoint origin.
    /// </summary>
    public static SessionKey ForProfile(OidcProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        var policyFields = new List<string>
        {
            "Bijecta.CliAuth.Policy/v2", profile.AllowLoopbackHttp ? "allow-loopback-http" : "https-only",
            profile.Persistence.ToString(), "id-token-algorithms:RS256,ES256", "validation-skew-seconds:60"
        };
        // The issuer's origin is always trusted, so listing it changes nothing.
        var issuerOrigin = profile.Issuer.GetLeftPart(UriPartial.Authority);
        policyFields.AddRange(profile.AllowedEndpointOrigins.Select(origin => origin.GetLeftPart(UriPartial.Authority))
            .Where(origin => !string.Equals(origin, issuerOrigin, StringComparison.Ordinal)));
        var policy = Hash(policyFields);
        var fields = new List<string>
        {
            "Bijecta.CliAuth.Session/v2", profile.ApplicationId, profile.CanonicalName,
            profile.Issuer.OriginalString, profile.ClientId,
            // An explicit scope count keeps the boundary before the policy unambiguous.
            profile.Scopes.Count.ToString(System.Globalization.CultureInfo.InvariantCulture)
        };
        fields.AddRange(profile.Scopes);
        fields.Add(policy);
        return new SessionKey(Hash(fields));
    }

    /// <summary>Formats the non-secret key without profile or issuer metadata.</summary>
    public override string ToString() => Value;

    private static string Hash(IEnumerable<string> fields)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> length = stackalloc byte[4];
        foreach (var field in fields)
        {
            var bytes = Encoding.UTF8.GetBytes(field);
            BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
            hash.AppendData(length);
            hash.AppendData(bytes);
        }
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }
}
