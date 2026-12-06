namespace Bijecta.CliAuth.Core;

/// <summary>Credential-free local session metadata.</summary>
public sealed class SessionStatus
{
    /// <summary>Creates a status result without token values or provider requests.</summary>
    public SessionStatus(SessionStatusKind kind, DateTimeOffset? expiresAtUtc = null,
        string? subject = null, Uri? issuer = null, string? authenticationContext = null,
        IEnumerable<string>? authenticationMethods = null, DateTimeOffset? authenticatedAtUtc = null)
    {
        if (!Enum.IsDefined(kind))
        {
            throw new CliAuthException(AuthErrorCode.InvalidRequest);
        }
        Kind = kind;
        ExpiresAtUtc = expiresAtUtc?.ToUniversalTime();
        Subject = subject;
        Issuer = issuer;
        AuthenticationContext = authenticationContext;
        AuthenticationMethods = Array.AsReadOnly((authenticationMethods ?? []).ToArray());
        AuthenticatedAtUtc = authenticatedAtUtc?.ToUniversalTime();
    }

    /// <summary>The time-dependent local state.</summary>
    public SessionStatusKind Kind { get; }
    /// <summary>Local expiry metadata, if available.</summary>
    public DateTimeOffset? ExpiresAtUtc { get; }
    /// <summary>Validated local subject metadata; not a live identity check.</summary>
    public string? Subject { get; }
    /// <summary>The stored issuer binding, if available.</summary>
    public Uri? Issuer { get; }
    /// <summary>The <c>acr</c> of the last login or refresh, if recorded.</summary>
    public string? AuthenticationContext { get; }
    /// <summary>The <c>amr</c> values of the last login or refresh; empty when unknown.</summary>
    public IReadOnlyList<string> AuthenticationMethods { get; }
    /// <summary>When the user last authenticated (<c>auth_time</c>), if recorded.</summary>
    public DateTimeOffset? AuthenticatedAtUtc { get; }
    /// <summary>Formats without personal metadata.</summary>
    public override string ToString() => $"SessionStatus ({Kind})";
}
