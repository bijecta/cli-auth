using System.IdentityModel.Tokens.Jwt;
using System.Text.Json;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Bijecta.CliAuth.Core;

internal sealed class LoginTokenValidator(TimeProvider _time, ProviderDiscovery _discovery)
{
    internal async Task<ValidatedLogin> ValidateResponseAsync(OidcProfile profile, ProviderMetadata provider,
        string raw, string? nonce, DateTimeOffset started,
        (IReadOnlyList<string> AcrValues, TimeSpan? MaxAge, string? Claims) request, CancellationToken ct)
    {
        using var json = ProtocolJson.Parse(raw);
        var root = json.RootElement;
        var token = ParseAccessToken(root, profile.Scopes, profile.Scopes, started);
        var idToken = ProtocolJson.Required(root, "id_token");
        var refresh = OptionalRefreshToken(root);
        var (subject, context) = await ValidateIdTokenAsync(profile, provider, idToken, token.Value, nonce, refreshing: false, ct)
            .ConfigureAwait(false);
        context = CheckRequest(context, request.AcrValues, request.MaxAge);

        ct.ThrowIfCancellationRequested();
        if (token.StoredExpiresAtUtc - _time.GetUtcNow() <= profile.ExpiryMargin)
        {
            throw new CliAuthException(AuthErrorCode.TokenLifetimeTooShort);
        }
        return new ValidatedLogin(token, subject, profile.Issuer, profile.ClientId, refresh, context);
    }

    // Refresh responses follow the login rules, except that the ID token is optional and, when present, must name the
    // session's subject (OIDC Core 12.2). An absent scope keeps the granted scopes (RFC 6749 5.1). The lifetime check
    // against the expiry margin is the coordinator's, after the commit (ADR 0009).
    internal async Task<ValidatedRefresh> ValidateRefreshAsync(OidcProfile profile, ProviderMetadata provider,
        string raw, string subject, IReadOnlyList<string> grantedScopes, DateTimeOffset started, CancellationToken ct)
    {
        using var json = ProtocolJson.Parse(raw);
        var root = json.RootElement;
        var token = ParseAccessToken(root, grantedScopes, grantedScopes, started);
        var refresh = OptionalRefreshToken(root);
        AuthenticationContext? context = null;
        if (root.TryGetProperty("id_token", out _))
        {
            var idToken = ProtocolJson.Required(root, "id_token");
            var (refreshed, idContext) = await ValidateIdTokenAsync(profile, provider, idToken, token.Value, nonce: null, refreshing: true, ct)
                .ConfigureAwait(false);
            if (!string.Equals(refreshed, subject, StringComparison.Ordinal))
            {
                throw new CliAuthException(AuthErrorCode.ProtocolFailure);
            }
            context = idContext;
        }

        ct.ThrowIfCancellationRequested();
        return new ValidatedRefresh(token, refresh, context);
    }

    private static AccessToken ParseAccessToken(JsonElement root, IReadOnlyList<string> allowedScopes,
        IReadOnlyList<string> defaultScopes, DateTimeOffset started)
    {
        var value = ProtocolJson.Required(root, "access_token");
        var type = ProtocolJson.Required(root, "token_type");
        if (!string.Equals(type, "Bearer", StringComparison.OrdinalIgnoreCase) ||
            !root.TryGetProperty("expires_in", out var expiry) || expiry.ValueKind != JsonValueKind.Number ||
            !expiry.TryGetDouble(out var seconds) || !double.IsFinite(seconds) || seconds <= 0 ||
            seconds > TimeSpan.MaxValue.TotalSeconds)
        {
            throw new CliAuthException(AuthErrorCode.ProtocolFailure);
        }

        DateTimeOffset expiresAt;
        try
        {
            expiresAt = started.AddSeconds(seconds);
        }
        catch (ArgumentOutOfRangeException)
        {
            throw new CliAuthException(AuthErrorCode.ProtocolFailure);
        }

        var granted = defaultScopes;
        if (root.TryGetProperty("scope", out _))
        {
            var scope = ProtocolJson.Required(root, "scope");
            // A provider may grant scopes that were not requested (RFC 6749 3.3); Microsoft Entra ID lists every scope
            // the app has consent for. Those are ignored rather than rejected, so the recorded set never exceeds the
            // allowed one: the profile's scopes at login, and the session's granted scopes on refresh (RFC 6749 6).
            granted = ContractValidation.Scopes(scope.Split(' '), false, AuthErrorCode.ProtocolFailure)
                .Where(s => allowedScopes.Contains(s, StringComparer.Ordinal)).ToArray().AsReadOnly();
        }

        return new AccessToken(value, expiresAt, granted, obtainedAtUtc: started);
    }

    private static string? OptionalRefreshToken(JsonElement root) =>
        root.TryGetProperty("refresh_token", out _) ? ProtocolJson.Required(root, "refresh_token") : null;

    // The request is checked against what the ID token states, never against the claims request: a provider may
    // honour or ignore `claims`, but a missing acr or a stale auth_time means the login is not the one asked for.
    private AuthenticationContext CheckRequest(AuthenticationContext context, IReadOnlyList<string> acrValues, TimeSpan? maxAge)
    {
        if (acrValues.Count > 0 && (context.Acr is null || !acrValues.Contains(context.Acr, StringComparer.Ordinal)))
        {
            throw CliAuthException.AcrNotMet();
        }

        if (maxAge is { } age)
        {
            // The same 60-second skew allowance as the ID token lifetime.
            if (context.AuthTime is not { } authTime ||
                (_time.GetUtcNow() - authTime).TotalSeconds > age.TotalSeconds + 60)
            {
                throw CliAuthException.MaxAgeNotMet();
            }
        }

        return context with { AcceptedAcrValues = acrValues };
    }

    private static AuthenticationContext ReadContext(JwtSecurityToken jwt)
    {
        var acr = jwt.Payload.TryGetValue("acr", out var acrValue) && acrValue is string text && text.Length > 0 ? text : null;
        var amr = new List<string>();
        if (jwt.Payload.TryGetValue("amr", out var amrValue))
        {
            // A non-array amr is treated as absent.
            if (amrValue is JsonElement { ValueKind: JsonValueKind.Array } element)
            {
                amr.AddRange(element.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!));
            }
            else if (amrValue is System.Collections.IEnumerable items and not string)
            {
                amr.AddRange(items.OfType<string>());
            }
        }

        DateTimeOffset? authTime = null;
        if (jwt.Payload.TryGetValue("auth_time", out var timeValue))
        {
            double? seconds = timeValue switch
            {
                long l => l,
                int i => i,
                double d when double.IsFinite(d) => d,
                JsonElement { ValueKind: JsonValueKind.Number } n when n.TryGetDouble(out var d) && double.IsFinite(d) => d,
                _ => null
            };
            try
            {
                authTime = seconds is { } s ? DateTimeOffset.FromUnixTimeSeconds((long)Math.Floor(s)) : null;
            }
            catch (ArgumentOutOfRangeException)
            {
                authTime = null;
            }
        }

        return new AuthenticationContext(acr, amr.AsReadOnly(), authTime, []);
    }

    private async Task<(string Subject, AuthenticationContext Context)> ValidateIdTokenAsync(OidcProfile profile, ProviderMetadata provider, string idToken,
        string accessToken, string? nonce, bool refreshing, CancellationToken ct)
    {
        var handler = new JwtSecurityTokenHandler
        {
            MapInboundClaims = false,
            MaximumTokenSizeInBytes = 128 * 1024
        };
        var untrusted = handler.ReadJwtToken(idToken);
        if (untrusted.Header.Alg is not (SecurityAlgorithms.RsaSha256 or SecurityAlgorithms.EcdsaSha256))
        {
            throw new CliAuthException(AuthErrorCode.ProtocolFailure);
        }

        // Exactly one refresh for an unknown kid. No retry of the token POST or a bad known-key signature.
        if (!string.IsNullOrEmpty(untrusted.Header.Kid) && !provider.Keys.Any(k => k.KeyId == untrusted.Header.Kid))
        {
            provider = await _discovery.ReloadKeysAsync(provider, ct).ConfigureAwait(false);
        }

        var principal = handler.ValidateToken(idToken, new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = profile.Issuer.OriginalString,
            ValidateAudience = true,
            ValidAudience = profile.ClientId,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = provider.Keys,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256, SecurityAlgorithms.EcdsaSha256],
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromSeconds(60),
            LifetimeValidator = (notBefore, expires, _, _) => expires.HasValue &&
                (!notBefore.HasValue || notBefore <= expires && notBefore <= _time.GetUtcNow().UtcDateTime.AddSeconds(60)) &&
                expires > _time.GetUtcNow().UtcDateTime.AddSeconds(-60)
        }, out var validated);
        var jwt = (JwtSecurityToken)validated;
        OpenIdConnectProtocolValidator protocol = refreshing ? new RefreshProtocolValidator() : new OpenIdConnectProtocolValidator
        {
            RequireNonce = nonce is not null
        };
        protocol.RequireTimeStampInNonce = false;
        protocol.RequireSub = true;
        protocol.RequireAzp = jwt.Audiences.Count() > 1;
        protocol.ValidateTokenResponse(new OpenIdConnectProtocolValidationContext
        {
            ClientId = profile.ClientId,
            Nonce = nonce,
            ValidatedIdToken = jwt,
            ProtocolMessage = new OpenIdConnectMessage { IdToken = idToken, AccessToken = accessToken }
        });
        if (jwt.Payload.TryGetValue("azp", out var azp) && (azp is not string authorized || authorized != profile.ClientId))
        {
            throw new CliAuthException(AuthErrorCode.ProtocolFailure);
        }

        var subject = principal.FindFirst("sub")?.Value;
        return string.IsNullOrWhiteSpace(subject) ? throw new CliAuthException(AuthErrorCode.ProtocolFailure) : (subject, ReadContext(jwt));
    }

    // A refreshed ID token may repeat the original login's nonce (OIDC Core 12.2), which is not stored.
    private sealed class RefreshProtocolValidator : OpenIdConnectProtocolValidator
    {
        protected override void ValidateNonce(OpenIdConnectProtocolValidationContext validationContext) { }
    }
}
