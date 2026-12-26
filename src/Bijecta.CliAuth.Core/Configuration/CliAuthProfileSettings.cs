using System.Diagnostics;

namespace Bijecta.CliAuth.Core;

/// <summary>One Profile's provider and login options. An unset (<see langword="null"/>) option takes its default.</summary>
public sealed class CliAuthProfileSettings
{
    /// <summary>
    /// The issuer URL. Required: absolute HTTPS without user information, query, or fragment (see
    /// <see cref="AllowLoopbackHttp"/>). The exact spelling is the identity and is part of the session key.
    /// </summary>
    public string? Issuer { get; set; }

    /// <summary>
    /// The native public client's identifier; no client secret is accepted. Required: non-blank text without control
    /// characters.
    /// </summary>
    public string? ClientId { get; set; }

    /// <summary>
    /// Requested scopes: case-sensitive names without spaces, quotes, or backslashes. <c>openid</c> is always included
    /// and is the default.
    /// </summary>
    public IReadOnlyList<string>? Scopes { get; set; }

    /// <summary>
    /// The loopback port of the browser login callback on <c>127.0.0.1</c>, from 0 to 65535. The default, 0, requests an
    /// OS-assigned port. Not part of the session key.
    /// </summary>
    public int? CallbackPort { get; set; }

    /// <summary>
    /// The exact path of the browser login callback; a plain path that starts and ends with <c>/</c>. The default is
    /// <c>/callback/</c>. Not part of the session key.
    /// </summary>
    public string? CallbackPath { get; set; }

    /// <summary>A development exception that allows HTTP endpoints on literal loopback addresses. Off by default.</summary>
    public bool AllowLoopbackHttp { get; set; }

    /// <summary>
    /// Additional trusted origins for discovered endpoints: absolute HTTPS origins without a path. The issuer origin is
    /// implicit. None by default.
    /// </summary>
    public IReadOnlyList<string>? AllowedEndpointOrigins { get; set; }

    /// <summary>
    /// The conservative margin for cached-token availability, in seconds from 0 to 300 (default 60). Not part of the
    /// session key.
    /// </summary>
    public int? ExpiryMarginSeconds { get; set; }

    /// <summary>
    /// The early-refresh margin, in seconds from <see cref="ExpiryMarginSeconds"/> to 1800 (default 300). Inside it,
    /// token acquisition tries a refresh and returns the still-valid token if that attempt fails transiently. It applies
    /// only to the last half of a token's lifetime; a value equal to the expiry margin disables early refresh. Not part
    /// of the session key.
    /// </summary>
    public int? RefreshAheadSeconds { get; set; }

    /// <summary>
    /// An optional environment variable name (non-blank, without <c>=</c> or control characters; unset disables the
    /// override). When it holds a non-blank value, token acquisition returns that value, with surrounding whitespace
    /// trimmed, as an <see cref="AccessTokenSource.Environment"/> token without reading storage, taking locks, or using
    /// the network; the stored session is left untouched. A blank value is ignored. Login and logout are unaffected.
    /// Not part of the session key.
    /// </summary>
    public string? AccessTokenEnvironmentVariable { get; set; }

    /// <summary>
    /// Default <c>acr_values</c> for browser and device login, in preference order (none by default). Each entry is one
    /// non-empty token without whitespace. A login's own values replace these. Not part of the session key.
    /// </summary>
    public IReadOnlyList<string>? AcrValues { get; set; }

    /// <summary>
    /// Default <c>max_age</c> for browser and device login, in seconds from 0 to 2592000 (30 days); unset sends none. A
    /// login's own value replaces it. Not part of the session key.
    /// </summary>
    public int? MaxAgeSeconds { get; set; }

    /// <summary>
    /// A default OIDC <c>claims</c> request: one JSON object of at most 8 KiB as text, sent as given; unset sends none. A
    /// login's own value replaces it. Excluded from diagnostics and not part of the session key.
    /// </summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public string? ClaimsRequest { get; set; }

    /// <summary>
    /// Extra name/value pairs, such as Auth0's <c>audience</c>, sent on the authorization and device authorization
    /// requests and on the device and refresh token requests (none by default). Names are URL-safe and not one the
    /// library owns (case is ignored); values are non-blank. Excluded from diagnostics and not part of the session key.
    /// </summary>
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    public IDictionary<string, string> AdditionalAuthorizationParameters { get; } =
        new Dictionary<string, string>(StringComparer.Ordinal);
}
