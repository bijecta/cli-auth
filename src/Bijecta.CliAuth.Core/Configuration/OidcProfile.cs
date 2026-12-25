using System.Diagnostics;

namespace Bijecta.CliAuth.Core;

/// <summary>Immutable, locally validated provider and session-isolation configuration.</summary>
public sealed class OidcProfile
{
    /// <summary>Creates a profile without discovery, storage access, or other network I/O.</summary>
    public OidcProfile(string applicationId, string profileName, Uri issuer, string clientId,
        IEnumerable<string>? scopes = null, PersistenceMode persistence = PersistenceMode.Protected,
        BrowserCallbackOptions? callback = null, bool allowLoopbackHttp = false, TimeSpan? expiryMargin = null,
        IEnumerable<Uri>? allowedEndpointOrigins = null, TimeSpan? refreshAhead = null,
        string? accessTokenEnvironmentVariable = null, IEnumerable<string>? acrValues = null, TimeSpan? maxAge = null,
        string? claimsRequest = null, IEnumerable<KeyValuePair<string, string>>? additionalAuthorizationParameters = null)
    {
        ApplicationId = ContractValidation.Identifier(applicationId);
        ProfileName = ContractValidation.Identifier(profileName);
        CanonicalName = ContractValidation.CanonicalProfileName(ProfileName);
        Issuer = ContractValidation.Issuer(issuer, allowLoopbackHttp);
        ClientId = ContractValidation.Identifier(clientId);
        if (!Enum.IsDefined(persistence))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        ExpiryMargin = expiryMargin ?? TimeSpan.FromSeconds(60);
        if (ExpiryMargin < TimeSpan.Zero || ExpiryMargin > TimeSpan.FromSeconds(300))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        RefreshAhead = refreshAhead ?? TimeSpan.FromMinutes(5);
        if (RefreshAhead < ExpiryMargin || RefreshAhead > TimeSpan.FromMinutes(30))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        Scopes = ContractValidation.Scopes(scopes, includeOpenId: true);
        Persistence = persistence;
        Callback = callback ?? new BrowserCallbackOptions();
        AllowLoopbackHttp = allowLoopbackHttp;
        var origins = new SortedDictionary<string, Uri>(StringComparer.Ordinal);
        foreach (var origin in allowedEndpointOrigins ?? [])
        {
            ContractValidation.Issuer(origin, allowLoopbackHttp);
            if (origin.AbsolutePath != "/")
            {
                throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
            }
            var canonical = origin.GetLeftPart(UriPartial.Authority);
            origins[canonical] = new Uri(canonical);
        }
        AllowedEndpointOrigins = Array.AsReadOnly(origins.Values.ToArray());
        AccessTokenEnvironmentVariable = ContractValidation.EnvironmentVariableName(accessTokenEnvironmentVariable);
        AcrValues = ContractValidation.AcrValues(acrValues);
        MaxAge = ContractValidation.MaxAge(maxAge);
        ClaimsRequest = ContractValidation.ClaimsRequest(claimsRequest);
        AdditionalAuthorizationParameters = ContractValidation.AuthorizationParameters(additionalAuthorizationParameters);
    }

    /// <summary>The application's non-secret storage namespace.</summary>
    public string ApplicationId { get; }
    /// <summary>The name used by facade operations, spelled as configured; case is ignored when matching.</summary>
    public string ProfileName { get; }
    internal string CanonicalName { get; }
    /// <summary>The exact configured issuer; OriginalString preserves its identity spelling.</summary>
    public Uri Issuer { get; }
    /// <summary>The native public client's identifier; no client secret is accepted.</summary>
    public string ClientId { get; }
    /// <summary>A defensive, sorted, case-sensitive scope set including openid.</summary>
    public IReadOnlyList<string> Scopes { get; }
    /// <summary>The required persistence policy, independent of backend selection.</summary>
    public PersistenceMode Persistence { get; }
    /// <summary>Browser-only callback settings; device flow does not bind a listener.</summary>
    public BrowserCallbackOptions Callback { get; }
    /// <summary>An explicit development exception for IP-literal loopback HTTP endpoints.</summary>
    public bool AllowLoopbackHttp { get; }
    /// <summary>Explicit additional trusted origins for discovered endpoints; the issuer origin is implicit.</summary>
    public IReadOnlyList<Uri> AllowedEndpointOrigins { get; }
    /// <summary>The conservative margin used for cached-token availability.</summary>
    public TimeSpan ExpiryMargin { get; }
    /// <summary>
    /// The early-refresh margin, between <see cref="ExpiryMargin"/> and 30 minutes (default 5 minutes). Inside it, token
    /// acquisition tries a refresh and returns the still-valid token if that attempt fails transiently. It applies only
    /// to the last half of a token's lifetime; a value equal to <see cref="ExpiryMargin"/> disables early refresh.
    /// </summary>
    public TimeSpan RefreshAhead { get; }
    /// <summary>
    /// An optional host-named environment variable (non-empty, without <c>=</c> or NUL; <see langword="null"/> disables
    /// the override). When it holds a non-blank value, token acquisition returns that value, with surrounding
    /// whitespace trimmed, as an <see cref="AccessTokenSource.Environment"/> token without reading storage, taking
    /// locks, or using the network; the stored session is left untouched. A blank value is ignored. Login and logout
    /// are unaffected. The name is not part of the session key.
    /// </summary>
    public string? AccessTokenEnvironmentVariable { get; }
    /// <summary>
    /// Default <c>acr_values</c> for browser and device login, in preference order (empty when unset). Each entry is one
    /// non-empty token without whitespace. A login's own values replace these. Not part of the session key.
    /// </summary>
    public IReadOnlyList<string> AcrValues { get; }
    /// <summary>
    /// Default <c>max_age</c> for browser and device login, in whole seconds from zero to 30 days (<see langword="null"/>
    /// sends none). A login's own value replaces it. Not part of the session key.
    /// </summary>
    public TimeSpan? MaxAge { get; }
    /// <summary>
    /// A default OIDC <c>claims</c> request: one JSON object of at most 8 KiB, sent as given. A login's own value replaces
    /// it. Excluded from diagnostics and not part of the session key.
    /// </summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public string? ClaimsRequest { get; }
    /// <summary>
    /// Host-chosen name/value pairs, such as Auth0's <c>("audience", "https://api.example")</c>, sent on the authorization
    /// and device authorization requests and on the device and refresh token requests. Names are URL-safe, unique, and not
    /// one Core owns. Excluded from diagnostics and not part of the session key.
    /// </summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public IReadOnlyList<KeyValuePair<string, string>> AdditionalAuthorizationParameters { get; }
}
