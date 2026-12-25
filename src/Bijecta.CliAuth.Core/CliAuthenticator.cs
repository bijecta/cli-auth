namespace Bijecta.CliAuth.Core;

/// <summary>Coordinates named profiles sharing one explicitly selected store and lock domain.</summary>
/// <remarks>Browser login uses authorization code with PKCE. Device login uses host presentation and polling. Token acquisition refreshes silently under the session lock (ADR 0009). Remote revocation is deferred.</remarks>
public sealed class CliAuthenticator : ICliAuthenticator
{
    private readonly SessionCoordinator _coordinator;

    /// <summary>Creates an authenticator using local validation only, without discovery or store I/O.</summary>
    /// <param name="profiles">Immutable named profiles sharing the store's persistence policy.</param>
    /// <param name="tokenStore">The explicitly selected backend, owned by the host.</param>
    /// <param name="sessionLocks">Matching locks; omitted when the store itself implements the lock provider.</param>
    /// <param name="browser">Optional host browser launcher; defaults to the system browser.</param>
    /// <param name="timeProvider">Clock for expiry decisions; defaults to the system clock.</param>
    /// <param name="sessionLockTimeout">Positive bounded wait; defaults to 30 seconds.</param>
    /// <param name="httpMessageHandler">Optional innermost transport for discovery, login, refresh, and (once implemented) revocation,
    /// for example a <see cref="SocketsHttpHandler"/> with a proxy, custom CA validation, or client certificates.
    /// It must be thread-safe; the host owns and disposes it, and Core never disposes it. Core's per-request
    /// deadlines, response-size bounds, endpoint-origin checks, and no-redirect policy still apply, and handler
    /// exceptions map to <see cref="AuthErrorCode.NetworkFailure"/>. A handler that follows redirects itself or
    /// relaxes TLS validation is the host's responsibility. Defaults to Core's own transport.</param>
    public CliAuthenticator(IEnumerable<OidcProfile> profiles, ITokenStore tokenStore,
        ISessionLockProvider? sessionLocks = null, ISystemBrowser? browser = null,
        TimeProvider? timeProvider = null, TimeSpan? sessionLockTimeout = null,
        HttpMessageHandler? httpMessageHandler = null)
        : this(profiles, tokenStore, new AuthenticationProtocol(timeProvider, httpMessageHandler), sessionLocks,
            browser, timeProvider, sessionLockTimeout)
    {
    }

    /// <summary>Creates an authenticator from the Host's settings using local validation only, without discovery or store I/O.</summary>
    /// <param name="settings">The Host and its Profiles. They are validated first and copied, so later changes have no effect.</param>
    /// <param name="tokenStore">The explicitly selected backend, owned by the host.</param>
    /// <param name="requiredPersistence">The persistence every Profile requires; the store must provide exactly this.
    /// Defaults to <see cref="PersistenceMode.Protected"/>.</param>
    /// <param name="sessionLocks">Matching locks; omitted when the store itself implements the lock provider.</param>
    /// <param name="browser">Optional host browser launcher; defaults to the system browser.</param>
    /// <param name="timeProvider">Clock for expiry decisions; defaults to the system clock.</param>
    /// <param name="sessionLeaseTimeout">Positive bounded wait for a Session lease; defaults to 30 seconds.</param>
    /// <param name="httpMessageHandler">Optional innermost transport for discovery, login, refresh, and (once implemented) revocation,
    /// for example a <see cref="SocketsHttpHandler"/> with a proxy, custom CA validation, or client certificates.
    /// It must be thread-safe; the host owns and disposes it, and Core never disposes it. Core's per-request
    /// deadlines, response-size bounds, endpoint-origin checks, and no-redirect policy still apply, and handler
    /// exceptions map to <see cref="AuthErrorCode.NetworkFailure"/>. A handler that follows redirects itself or
    /// relaxes TLS validation is the host's responsibility. Defaults to Core's own transport.</param>
    /// <exception cref="CliAuthException"><see cref="AuthErrorCode.InvalidConfiguration"/>. For a missing or invalid
    /// option, <see cref="CliAuthException.ConfigurationPath"/> names it; the value is never repeated.</exception>
    public CliAuthenticator(CliAuthSettings settings, ITokenStore tokenStore,
        PersistenceMode requiredPersistence = PersistenceMode.Protected, ISessionLockProvider? sessionLocks = null,
        ISystemBrowser? browser = null, TimeProvider? timeProvider = null, TimeSpan? sessionLeaseTimeout = null,
        HttpMessageHandler? httpMessageHandler = null)
        : this(ProfileDefinition.Validate(settings, requiredPersistence), tokenStore,
            new AuthenticationProtocol(timeProvider, httpMessageHandler), sessionLocks, browser, timeProvider,
            sessionLeaseTimeout)
    {
    }

    internal CliAuthenticator(IEnumerable<OidcProfile> profiles, ITokenStore tokenStore,
        IAuthenticationProtocol protocol, ISessionLockProvider? sessionLocks = null,
        ISystemBrowser? browser = null, TimeProvider? timeProvider = null, TimeSpan? sessionLockTimeout = null,
        Func<string, string?>? environment = null)
    {
        _coordinator = new SessionCoordinator(profiles, tokenStore, protocol, sessionLocks,
            browser, timeProvider, sessionLockTimeout, environment);
    }

    /// <inheritdoc />
    public Task<LoginResult> LoginAsync(string profile, LoginOptions options, CancellationToken cancellationToken = default) =>
        _coordinator.LoginAsync(profile, options, cancellationToken);

    /// <inheritdoc />
    public Task<AccessToken> GetAccessTokenAsync(string profile, CancellationToken cancellationToken = default) =>
        _coordinator.GetAccessTokenAsync(profile, cancellationToken);

    /// <inheritdoc />
    public Task<AccessToken> RenewAccessTokenAsync(string profile, AccessToken rejected, CancellationToken cancellationToken = default) =>
        _coordinator.RenewAccessTokenAsync(profile, rejected, cancellationToken);

    /// <inheritdoc />
    public Task<SessionStatus> GetStatusAsync(string profile, CancellationToken cancellationToken = default) =>
        _coordinator.GetStatusAsync(profile, cancellationToken);

    /// <inheritdoc />
    public Task<IReadOnlyList<ProfileSessionStatus>> ListSessionsAsync(CancellationToken cancellationToken = default) =>
        _coordinator.ListSessionsAsync(cancellationToken);

    /// <inheritdoc />
    public Task<LogoutResult> LogoutAsync(string profile, LogoutOptions options, CancellationToken cancellationToken = default) =>
        _coordinator.LogoutAsync(profile, options, cancellationToken);
}
