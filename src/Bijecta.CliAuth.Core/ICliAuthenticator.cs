namespace Bijecta.CliAuth.Core;

/// <summary>Framework-independent authentication operations; only LoginAsync initiates interaction.</summary>
/// <remarks>A null profile name means the only configured Profile. With several Profiles it fails with
/// <see cref="AuthErrorCode.InvalidRequest"/>, because the library never chooses one. A blank or unknown name is
/// <see cref="AuthErrorCode.InvalidConfiguration"/>. <see cref="CliAuthenticatorExtensions"/> has the calls without a name.</remarks>
public interface ICliAuthenticator
{
    /// <summary>Explicitly logs into a profile using the selected browser or device flow.</summary>
    Task<LoginResult> LoginAsync(string? profile, LoginOptions options, CancellationToken cancellationToken = default);
    /// <summary>Acquires a usable access token silently, refreshing it with the stored refresh token when it is near expiry.</summary>
    /// <remarks>When the profile's <see cref="CliAuthProfileSettings.AccessTokenEnvironmentVariable"/> is set to a non-blank value, acquisition returns that value without storage or network.</remarks>
    Task<AccessToken> GetAccessTokenAsync(string? profile, CancellationToken cancellationToken = default);
    /// <summary>Renews the access token after an API rejected it (HTTP 401).</summary>
    /// <remarks>Refreshes when the stored access token is the rejected one; returns the stored token without network I/O when another caller already renewed. Never starts interaction.
    /// Throws <see cref="AuthErrorCode.ReauthenticationRequired"/> for an environment token, a signed-out session, or a session without a refresh token.</remarks>
    Task<AccessToken> RenewAccessTokenAsync(string? profile, AccessToken rejected, CancellationToken cancellationToken = default);
    /// <summary>Reports local status without discovery or refresh.</summary>
    /// <remarks>When the profile's <see cref="CliAuthProfileSettings.AccessTokenEnvironmentVariable"/> is set to a non-blank value, the status is <see cref="SessionStatusKind.EnvironmentOverride"/>, without storage or network.</remarks>
    Task<SessionStatus> GetStatusAsync(string? profile, CancellationToken cancellationToken = default);
    /// <summary>Reports local status for every configured profile, sorted by name ignoring case, without discovery or refresh.</summary>
    /// <remarks>A profile whose record cannot be read is reported in its own entry rather than failing the list.
    /// A profile whose <see cref="CliAuthProfileSettings.AccessTokenEnvironmentVariable"/> is set to a non-blank value is reported as <see cref="SessionStatusKind.EnvironmentOverride"/>.</remarks>
    Task<IReadOnlyList<ProfileSessionStatus>> ListSessionsAsync(CancellationToken cancellationToken = default);
    /// <summary>Removes local credentials before any optional best-effort revocation.</summary>
    Task<LogoutResult> LogoutAsync(string? profile, LogoutOptions options, CancellationToken cancellationToken = default);
}
