using System.Diagnostics;

namespace Bijecta.CliAuth.Core;

// The immutable, validated form of one Profile that the rest of Core reads. Only ProfileDefinition creates it, so it
// holds no rules and no defaults. CliAuthProfileSettings documents what each option means.
internal sealed class OidcProfile
{
    internal required string HostId { get; init; }
    // Spelled as configured; case is ignored when matching.
    internal required string ProfileName { get; init; }
    internal string CanonicalName => ContractValidation.CanonicalProfileName(ProfileName);
    // OriginalString preserves the issuer's identity spelling.
    internal required Uri Issuer { get; init; }
    internal required string ClientId { get; init; }
    // Sorted, distinct, case-sensitive, and including openid.
    internal required IReadOnlyList<string> Scopes { get; init; }
    internal required PersistenceMode Persistence { get; init; }
    internal required BrowserCallbackOptions Callback { get; init; }
    internal required bool AllowLoopbackHttp { get; init; }
    // The additional trusted origins, sorted and distinct; the issuer origin is implicit.
    internal required IReadOnlyList<Uri> AllowedEndpointOrigins { get; init; }
    internal required TimeSpan ExpiryMargin { get; init; }
    internal required TimeSpan RefreshAhead { get; init; }
    internal required string? AccessTokenEnvironmentVariable { get; init; }
    internal required IReadOnlyList<string> AcrValues { get; init; }
    internal required TimeSpan? MaxAge { get; init; }
    // May hold sensitive text, so debuggers do not show it.
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    internal required string? ClaimsRequest { get; init; }
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    internal required IReadOnlyList<KeyValuePair<string, string>> AdditionalAuthorizationParameters { get; init; }
}
