using System.Diagnostics;
using System.Text.Json.Serialization;

namespace Bijecta.CliAuth.Core;

/// <summary>An opaque bearer token with explicit sensitive-value access.</summary>
[DebuggerDisplay("AccessToken (redacted)")]
public sealed class AccessToken
{
    /// <summary>Creates a stored-session token without decoding its value or inferring identity or expiry.</summary>
    /// <remarks>Always produces <see cref="AccessTokenSource.Stored"/> with a known expiry.</remarks>
    public AccessToken(string value, DateTimeOffset expiresAtUtc, IEnumerable<string>? grantedScopes = null,
        string tokenType = "Bearer", DateTimeOffset? obtainedAtUtc = null)
    {
        if (!IsValidValue(value) || !string.Equals(tokenType, "Bearer", StringComparison.OrdinalIgnoreCase) ||
            obtainedAtUtc > expiresAtUtc)
        {
            throw new CliAuthException(AuthErrorCode.InvalidRequest);
        }
        Value = value;
        Source = AccessTokenSource.Stored;
        ExpiresAtUtc = expiresAtUtc.ToUniversalTime();
        ObtainedAtUtc = obtainedAtUtc?.ToUniversalTime();
        GrantedScopes = ContractValidation.Scopes(grantedScopes, includeOpenId: false, AuthErrorCode.InvalidRequest);
    }

    private AccessToken(string value)
    {
        Value = value;
        Source = AccessTokenSource.Environment;
        GrantedScopes = [];
    }

    /// <summary>Wraps an environment-supplied value: unknown expiry, unknown receipt time, no scopes.</summary>
    internal static AccessToken FromEnvironment(string value) =>
        IsValidValue(value) ? new AccessToken(value) : throw new CliAuthException(AuthErrorCode.InvalidRequest);

    private static bool IsValidValue(string value) =>
        !string.IsNullOrEmpty(value) && !value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c));

    /// <summary>The credential; read only for intentional protocol use and never log it.</summary>
    [JsonIgnore, DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public string Value { get; }
    /// <summary>Where the token came from.</summary>
    public AccessTokenSource Source { get; }
    /// <summary>Expiry derived from the provider's response, normalized to UTC.</summary>
    /// <remarks>
    /// Always set for <see cref="AccessTokenSource.Stored"/>; <see langword="null"/> for
    /// <see cref="AccessTokenSource.Environment"/>. Treat <see langword="null"/> as unknown, never as valid forever.
    /// </remarks>
    public DateTimeOffset? ExpiresAtUtc { get; }
    /// <summary>The expiry of a stored-session token; environment tokens are rejected.</summary>
    internal DateTimeOffset StoredExpiresAtUtc =>
        ExpiresAtUtc ?? throw new CliAuthException(AuthErrorCode.InvalidRequest);
    /// <summary>Local time the token response was received, when known; bounds early refresh to the token's lifetime.</summary>
    public DateTimeOffset? ObtainedAtUtc { get; }
    /// <summary>The granted scopes, without inventing missing grants.</summary>
    public IReadOnlyList<string> GrantedScopes { get; }
    /// <summary>The canonical bearer token type.</summary>
    public string TokenType => "Bearer";
    /// <summary>Formats without including the credential.</summary>
    public override string ToString() => "AccessToken (redacted)";
}
