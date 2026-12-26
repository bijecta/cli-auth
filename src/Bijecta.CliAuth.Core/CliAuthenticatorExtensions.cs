namespace Bijecta.CliAuth.Core;

/// <summary>Calls without a Profile name, for a Host with exactly one Profile.</summary>
/// <remarks>Each method passes a null name to <see cref="ICliAuthenticator"/>. With several Profiles that is
/// <see cref="AuthErrorCode.InvalidRequest"/>: the library never chooses one.</remarks>
public static class CliAuthenticatorExtensions
{
    /// <summary>Explicitly logs into the only Profile using the selected browser or device flow.</summary>
    public static Task<LoginResult> LoginAsync(this ICliAuthenticator auth, LoginOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(auth);
        return auth.LoginAsync(null, options, cancellationToken);
    }

    /// <summary>Acquires a usable access token for the only Profile silently.</summary>
    public static Task<AccessToken> GetAccessTokenAsync(this ICliAuthenticator auth,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(auth);
        return auth.GetAccessTokenAsync(null, cancellationToken);
    }

    /// <summary>Renews the only Profile's access token after an API rejected it (HTTP 401).</summary>
    public static Task<AccessToken> RenewAccessTokenAsync(this ICliAuthenticator auth, AccessToken rejected,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(auth);
        return auth.RenewAccessTokenAsync(null, rejected, cancellationToken);
    }

    /// <summary>Reports the only Profile's local status without discovery or refresh.</summary>
    public static Task<SessionStatus> GetStatusAsync(this ICliAuthenticator auth,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(auth);
        return auth.GetStatusAsync(null, cancellationToken);
    }

    /// <summary>Removes the only Profile's local credentials before any optional best-effort revocation.</summary>
    public static Task<LogoutResult> LogoutAsync(this ICliAuthenticator auth, LogoutOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(auth);
        return auth.LogoutAsync(null, options, cancellationToken);
    }
}
