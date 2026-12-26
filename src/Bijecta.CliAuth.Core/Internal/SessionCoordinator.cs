using System.Collections.Frozen;

namespace Bijecta.CliAuth.Core;

internal sealed class SessionCoordinator
{
    private readonly FrozenDictionary<string, Registration> _profiles;
    private readonly Registration[] _profileOrder;
    private readonly ITokenStore _store;
    private readonly ISessionLockProvider _locks;
    private readonly IAuthenticationProtocol _protocol;
    private readonly ISystemBrowser _browser;
    private readonly TimeProvider _time;
    private readonly TimeSpan _lockTimeout;
    private readonly Func<string, string?> _environment;

    internal SessionCoordinator(IEnumerable<OidcProfile> profiles, ITokenStore tokenStore,
        IAuthenticationProtocol protocol, ISessionLockProvider? sessionLocks, ISystemBrowser? browser,
        TimeProvider? timeProvider, TimeSpan? sessionLeaseTimeout, Func<string, string?>? environment = null)
    {
        if (profiles is null || tokenStore is null || protocol is null)
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }
        var persistenceMode = tokenStore.PersistenceMode;
        if (!Enum.IsDefined(persistenceMode))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }
        if (tokenStore is ISessionLockProvider intrinsicLocks)
        {
            if (sessionLocks is not null && !ReferenceEquals(sessionLocks, intrinsicLocks))
            {
                throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
            }
            sessionLocks = intrinsicLocks;
        }
        if (sessionLocks is null)
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        var registrations = new Dictionary<string, Registration>(StringComparer.Ordinal);
        foreach (var profile in profiles)
        {
            if (profile is null)
            {
                throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
            }
            if (profile.Persistence != persistenceMode)
            {
                throw CliAuthException.PersistenceNotProvided();
            }
            if (!registrations.TryAdd(profile.CanonicalName, new Registration(profile)))
            {
                throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
            }
        }
        if (registrations.Count == 0)
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }
        _lockTimeout = sessionLeaseTimeout ?? TimeSpan.FromSeconds(30);
        if (_lockTimeout <= TimeSpan.Zero || _lockTimeout.TotalMilliseconds > int.MaxValue)
        {
            throw CliAuthException.LeaseTimeoutOutOfRange();
        }
        _profiles = registrations.ToFrozenDictionary(StringComparer.Ordinal);
        _profileOrder = [.. registrations.Values.OrderBy(entry => entry.Profile.CanonicalName, StringComparer.Ordinal)];
        _store = tokenStore;
        _locks = sessionLocks;
        _protocol = protocol;
        _browser = browser ?? new SystemBrowser();
        _time = timeProvider ?? TimeProvider.System;
        _environment = environment ?? Environment.GetEnvironmentVariable;
    }

    internal async Task<LoginResult> LoginAsync(string? profile, LoginOptions options, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var registration = Resolve(profile);
        if (options is null)
        {
            throw new CliAuthException(AuthErrorCode.InvalidRequest);
        }
        Guid capturedEpoch;
        bool capturedCorrupt;
        await using (var lease = await AcquireAsync(registration.Key, ct).ConfigureAwait(false))
        {
            // ADR 0008: explicit login may replace a corrupt record, but only one still corrupt at commit.
            (var current, capturedCorrupt) = await ReadReplaceableAsync(registration, ct).ConfigureAwait(false);
            capturedEpoch = current?.Epoch ?? Guid.Empty;
        }

        // No session lock is held while the user completes authentication.
        ValidatedLogin candidate;
        try
        {
            candidate = await _protocol.LoginAsync(registration.Profile, options, _browser, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (CliAuthException) { throw; }
        catch (OperationCanceledException) { throw new CliAuthException(AuthErrorCode.NetworkFailure); }
        catch (Exception) { throw new CliAuthException(AuthErrorCode.ProtocolFailure); }

        ct.ThrowIfCancellationRequested();
        await using (var lease = await AcquireAsync(registration.Key, ct).ConfigureAwait(false))
        {
            var (current, corrupt) = await ReadReplaceableAsync(registration, ct).ConfigureAwait(false);
            if (corrupt != capturedCorrupt || (current?.Epoch ?? Guid.Empty) != capturedEpoch)
            {
                // A record that became corrupt mid-login is never replaced; report it rather than supersede.
                throw new CliAuthException(corrupt ? AuthErrorCode.StorageCorrupt : AuthErrorCode.OperationSuperseded);
            }
            ValidateCandidate(registration, candidate);
            var committed = new StoredSession(NextGeneration(current), Guid.NewGuid(), SessionLifecycleState.Active,
                candidate.AccessToken, candidate.RefreshToken, candidate.Issuer, candidate.ClientId, candidate.Subject,
                acr: candidate.Context.Acr, amr: candidate.Context.Amr, authTime: candidate.Context.AuthTime,
                acceptedAcrValues: candidate.Context.AcceptedAcrValues);
            await WriteAsync(registration.Key, committed, ct).ConfigureAwait(false);
            return new LoginResult(candidate.Subject, candidate.Issuer, candidate.AccessToken.StoredExpiresAtUtc,
                candidate.AccessToken.GrantedScopes, registration.Profile.Persistence, candidate.Context.Acr,
                candidate.Context.Amr, candidate.Context.AuthTime);
        }
    }

    internal async Task<SessionStatus> GetStatusAsync(string? profile, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        return await StatusAsync(Resolve(profile), ct).ConfigureAwait(false);
    }

    internal async Task<IReadOnlyList<ProfileSessionStatus>> ListSessionsAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var entries = new List<ProfileSessionStatus>(_profileOrder.Length);
        foreach (var registration in _profileOrder)
        {
            try
            {
                entries.Add(new ProfileSessionStatus(registration.Profile.ProfileName,
                    await StatusAsync(registration, ct).ConfigureAwait(false)));
            }
            catch (CliAuthException error)
            {
                // One unreadable or busy profile must not hide the others.
                entries.Add(new ProfileSessionStatus(registration.Profile.ProfileName, error.ErrorCode));
            }
        }
        return entries.AsReadOnly();
    }

    private async Task<SessionStatus> StatusAsync(Registration registration, CancellationToken ct)
    {
        // Status must agree with token acquisition: an override means acquisition succeeds, so nothing local is read.
        if (TryEnvironmentToken(registration.Profile) is not null)
        {
            return new SessionStatus(SessionStatusKind.EnvironmentOverride);
        }
        await using var lease = await AcquireAsync(registration.Key, ct).ConfigureAwait(false);
        var current = await ReadAsync(registration, ct).ConfigureAwait(false);
        return SessionStatusEvaluator.Evaluate(current, _time, registration.Profile.ExpiryMargin);
    }

    internal async Task<AccessToken> GetAccessTokenAsync(string? profile, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var registration = Resolve(profile);
        // A host-named variable overrides acquisition without storage, locks, discovery, or network.
        if (TryEnvironmentToken(registration.Profile) is { } environmentToken)
        {
            return environmentToken;
        }
        return await AcquireTokenAsync(registration, rejected: null, ct).ConfigureAwait(false);
    }

    // An API rejected `rejected` (TOK-03). Same lock, read, and RefreshAsync path as GetAccessTokenAsync, so the
    // acr check and the commit rules apply unchanged; never starts interaction.
    internal async Task<AccessToken> RenewAccessTokenAsync(string? profile, AccessToken rejected, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var registration = Resolve(profile);
        if (rejected is null)
        {
            throw new CliAuthException(AuthErrorCode.InvalidRequest);
        }
        // An environment token cannot be renewed: nothing is read, locked, or sent.
        if (TryEnvironmentToken(registration.Profile) is not null)
        {
            throw new CliAuthException(AuthErrorCode.ReauthenticationRequired);
        }
        return await AcquireTokenAsync(registration, rejected, ct).ConfigureAwait(false);
    }

    private async Task<AccessToken> AcquireTokenAsync(Registration registration, AccessToken? rejected, CancellationToken ct)
    {
        await using var lease = await AcquireAsync(registration.Key, ct).ConfigureAwait(false);
        var current = await ReadAsync(registration, ct).ConfigureAwait(false);
        if (current?.State == SessionLifecycleState.RefreshInProgress)
        {
            // The matching lock has no live refresh owner: this is an orphaned marker.
            await WriteAsync(registration.Key, new StoredSession(NextGeneration(current), current.Epoch,
                SessionLifecycleState.Uncertain), ct).ConfigureAwait(false);
            throw new CliAuthException(AuthErrorCode.ReauthenticationRequired);
        }
        var status = SessionStatusEvaluator.Evaluate(current, _time, registration.Profile.ExpiryMargin);
        if (rejected is not null && status.Kind is SessionStatusKind.Available or SessionStatusKind.RefreshRequired &&
            string.Equals(current!.AccessToken!.Value, rejected.Value, StringComparison.Ordinal))
        {
            // Still the rejected token: refresh regardless of expiry. Failures propagate; no stale fallback.
            if (current.RefreshToken is null)
            {
                throw new CliAuthException(AuthErrorCode.ReauthenticationRequired);
            }
            return await RefreshAsync(registration, current, TimeSpan.FromSeconds(20), ct).ConfigureAwait(false);
        }
        if (status.Kind == SessionStatusKind.Available)
        {
            if (!InsideEarlyRefreshMargin(registration.Profile, current!))
            {
                return current!.AccessToken!;
            }
            try
            {
                return await RefreshAsync(registration, current!, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            }
            catch (CliAuthException error) when (error.ErrorCode is AuthErrorCode.NetworkFailure or AuthErrorCode.DiscoveryFailed)
            {
                // ADR 0009: a transient early failure keeps using the still-valid token.
                return current!.AccessToken!;
            }
        }
        if (status.Kind == SessionStatusKind.RefreshRequired)
        {
            return await RefreshAsync(registration, current!, TimeSpan.FromSeconds(20), ct).ConfigureAwait(false);
        }
        throw new CliAuthException(AuthErrorCode.ReauthenticationRequired);
    }

    // The early margin applies only to the last half of a token's lifetime, so short-lived tokens are not refreshed on
    // every call. Records without ObtainedAtUtc use only the hard margin.
    private bool InsideEarlyRefreshMargin(OidcProfile profile, StoredSession current)
    {
        var token = current.AccessToken!;
        if (current.RefreshToken is null || token.ObtainedAtUtc is not { } obtained || profile.RefreshAhead <= profile.ExpiryMargin)
        {
            return false;
        }
        var window = TimeSpan.FromTicks(Math.Min(profile.RefreshAhead.Ticks, (token.StoredExpiresAtUtc - obtained).Ticks / 2));
        return token.StoredExpiresAtUtc - _time.GetUtcNow() <= window;
    }

    // Called with the session lease held; it stays held through the request and the commit (ADR 0009).
    private async Task<AccessToken> RefreshAsync(Registration registration, StoredSession current, TimeSpan budget,
        CancellationToken ct)
    {
        ValidatedRefresh result;
        using (var deadline = new CancellationTokenSource(budget, _time))
        using (var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, deadline.Token))
        {
            try
            {
                // Not abandoned with WaitAsync: once the provider has answered, the protocol returns the result
                // even after cancellation, and it must be committed because the refresh token may have rotated.
                result = await _protocol.RefreshAsync(registration.Profile, current.RefreshToken!, current.Subject!,
                    current.AccessToken!.GrantedScopes, linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (OperationCanceledException) { throw new CliAuthException(AuthErrorCode.NetworkFailure); }
            catch (CliAuthException error) when (error.ErrorCode == AuthErrorCode.ReauthenticationRequired)
            {
                // The provider rejected the refresh token: keep a credential-free marker until login or logout.
                await WriteAsync(registration.Key, new StoredSession(NextGeneration(current), current.Epoch,
                    SessionLifecycleState.ReauthenticationRequired), ct).ConfigureAwait(false);
                throw;
            }
            catch (CliAuthException) { throw; }
            catch (Exception) { throw new CliAuthException(AuthErrorCode.ProtocolFailure); }
        }

        var token = result?.AccessToken;
        if (token is null || token.StoredExpiresAtUtc <= _time.GetUtcNow() ||
            token.GrantedScopes.Any(scope => !current.AccessToken!.GrantedScopes.Contains(scope, StringComparer.Ordinal)))
        {
            throw new CliAuthException(AuthErrorCode.ProtocolFailure);
        }
        if (result!.RefreshToken is not null)
        {
            ContractValidation.Identifier(result.RefreshToken, AuthErrorCode.ProtocolFailure);
        }
        // The check uses the acr values the last login accepted, so a step-up login survives refresh. A refreshed ID
        // token without an acr, or a login that requested none, is not checked. The stored session is kept as is.
        var refreshed = result.Context;
        if (refreshed?.Acr is { } refreshedAcr && current.AcceptedAcrValues.Count > 0 &&
            !current.AcceptedAcrValues.Contains(refreshedAcr, StringComparer.Ordinal))
        {
            throw new CliAuthException(AuthErrorCode.ReauthenticationRequired);
        }
        var committed = new StoredSession(NextGeneration(current), current.Epoch, SessionLifecycleState.Active, token,
            result.RefreshToken ?? current.RefreshToken, current.Issuer, current.ClientId, current.Subject,
            acr: refreshed?.Acr ?? current.Acr, amr: refreshed?.Amr.Count > 0 ? refreshed.Amr : current.Amr,
            authTime: refreshed?.AuthTime ?? current.AuthTime, acceptedAcrValues: current.AcceptedAcrValues);
        // The provider may already have rotated the refresh token: commit even if the caller cancels meanwhile.
        await WriteAsync(registration.Key, committed, CancellationToken.None).ConfigureAwait(false);
        if (token.StoredExpiresAtUtc - _time.GetUtcNow() <= registration.Profile.ExpiryMargin)
        {
            throw new CliAuthException(AuthErrorCode.TokenLifetimeTooShort);
        }
        return token;
    }

    internal async Task<LogoutResult> LogoutAsync(string? profile, LogoutOptions options, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var registration = Resolve(profile);
        if (options is null)
        {
            throw new CliAuthException(AuthErrorCode.InvalidRequest);
        }
        string? refreshToken = null;
        var outcome = options.RevokeRefreshToken ? RevocationOutcome.Unsupported : RevocationOutcome.NotRequested;
        await using (var lease = await AcquireAsync(registration.Key, ct).ConfigureAwait(false))
        {
            if (options.RevokeRefreshToken)
            {
                try
                {
                    refreshToken = (await ReadAsync(registration, ct).ConfigureAwait(false))?.RefreshToken;
                }
                catch (CliAuthException error) when (error.ErrorCode is AuthErrorCode.StorageCorrupt or
                    AuthErrorCode.UnsupportedSchema or AuthErrorCode.StorageUnavailable or AuthErrorCode.StorageInsecure)
                {
                    // Explicit local removal must remain possible when credentials cannot be read.
                    outcome = RevocationOutcome.Failed;
                }
            }
            await DeleteAsync(registration.Key, ct).ConfigureAwait(false);
        }

        if (options.RevokeRefreshToken && refreshToken is not null)
        {
            // Local removal is committed and the lease released before remote work.
            try
            {
                ct.ThrowIfCancellationRequested();
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30), _time);
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeout.Token);
                outcome = await _protocol.RevokeRefreshTokenAsync(registration.Profile, refreshToken, linked.Token)
                    .WaitAsync(linked.Token).ConfigureAwait(false);
                if (outcome is not (RevocationOutcome.Succeeded or RevocationOutcome.Unsupported or RevocationOutcome.Failed))
                {
                    outcome = RevocationOutcome.Failed;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception) { outcome = RevocationOutcome.Failed; }
        }
        return new LogoutResult(localSessionRemoved: true, outcome);
    }

    internal AccessToken? TryEnvironmentToken(OidcProfile profile)
    {
        if (profile.AccessTokenEnvironmentVariable is not { } name)
        {
            return null;
        }
        var value = _environment(name);
        // A set-but-blank variable is ignored; surrounding whitespace is often a trailing newline from $(cat file).
        return string.IsNullOrWhiteSpace(value) ? null : AccessToken.FromEnvironment(value.Trim());
    }

    // Null means the only Profile; with several the library never chooses one.
    private Registration Resolve(string? profile)
    {
        if (profile is null)
        {
            return _profileOrder.Length == 1 ? _profileOrder[0] : throw CliAuthException.ProfileNameRequired();
        }
        ContractValidation.Identifier(profile);
        return _profiles.TryGetValue(ContractValidation.CanonicalProfileName(profile), out var registration)
            ? registration : throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
    }

    private void ValidateCandidate(Registration registration, ValidatedLogin? candidate)
    {
        if (candidate is null || candidate.AccessToken is null || candidate.Issuer is null || !candidate.Issuer.IsAbsoluteUri ||
            !string.Equals(candidate.Issuer.OriginalString, registration.Profile.Issuer.OriginalString, StringComparison.Ordinal) ||
            !string.Equals(candidate.ClientId, registration.Profile.ClientId, StringComparison.Ordinal) ||
            candidate.AccessToken.GrantedScopes.Any(scope => !registration.Scopes.Contains(scope)) ||
            candidate.AccessToken.StoredExpiresAtUtc <= _time.GetUtcNow())
        {
            throw new CliAuthException(AuthErrorCode.ProtocolFailure);
        }
        ContractValidation.Identifier(candidate.Subject, AuthErrorCode.ProtocolFailure);
        if (candidate.RefreshToken is not null)
        {
            ContractValidation.Identifier(candidate.RefreshToken, AuthErrorCode.ProtocolFailure);
        }
    }

    private async ValueTask<StoredSession?> ReadAsync(Registration registration, CancellationToken ct)
    {
        StoredSession? current;
        try { current = await _store.ReadAsync(registration.Key, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (CliAuthException) { throw; }
        catch (Exception) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
        if (current?.State is SessionLifecycleState.Active or SessionLifecycleState.RefreshInProgress)
        {
            if (!string.Equals(current.Issuer!.OriginalString, registration.Profile.Issuer.OriginalString, StringComparison.Ordinal) ||
                !string.Equals(current.ClientId, registration.Profile.ClientId, StringComparison.Ordinal) ||
                current.AccessToken!.GrantedScopes.Any(scope => !registration.Scopes.Contains(scope)))
            {
                throw new CliAuthException(AuthErrorCode.StorageCorrupt);
            }
        }
        return current;
    }

    // A corrupt record reads as (null, true); its successor starts again at generation 0.
    private async ValueTask<(StoredSession? Session, bool Corrupt)> ReadReplaceableAsync(Registration registration, CancellationToken ct)
    {
        try { return (await ReadAsync(registration, ct).ConfigureAwait(false), false); }
        catch (CliAuthException error) when (error.ErrorCode == AuthErrorCode.StorageCorrupt) { return (null, true); }
    }

    private async ValueTask WriteAsync(SessionKey key, StoredSession session, CancellationToken ct)
    {
        try { await _store.WriteAsync(key, session, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (CliAuthException) { throw; }
        catch (Exception) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
    }

    private async ValueTask DeleteAsync(SessionKey key, CancellationToken ct)
    {
        try { await _store.DeleteAsync(key, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (CliAuthException) { throw; }
        catch (Exception) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
    }

    private async ValueTask<IAsyncDisposable> AcquireAsync(SessionKey key, CancellationToken ct)
    {
        try
        {
            var lease = await _locks.AcquireAsync(key, _lockTimeout, ct).ConfigureAwait(false);
            return lease is null ? throw new CliAuthException(AuthErrorCode.StorageUnavailable) : new SafeLease(lease);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (CliAuthException) { throw; }
        catch (Exception) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
    }

    private static long NextGeneration(StoredSession? previous) => previous?.Generation == long.MaxValue
        ? throw new CliAuthException(AuthErrorCode.StorageCorrupt) : previous is null ? 0 : previous.Generation + 1;

    private sealed class Registration(OidcProfile profile)
    {
        internal OidcProfile Profile { get; } = profile;
        internal SessionKey Key { get; } = SessionKey.ForProfile(profile);
        internal FrozenSet<string> Scopes { get; } = profile.Scopes.ToFrozenSet(StringComparer.Ordinal);
    }

    private sealed class SafeLease(IAsyncDisposable lease) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            try { await lease.DisposeAsync().ConfigureAwait(false); }
            catch (CliAuthException) { throw; }
            catch (Exception) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
        }
    }
}
