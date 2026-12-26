using System.Net;
using System.Text;
using System.Text.Json;

namespace Bijecta.CliAuth.Core;

internal static class ContractValidation
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    internal static string Identifier(string? value, AuthErrorCode code = AuthErrorCode.InvalidConfiguration)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl))
        {
            throw new CliAuthException(code);
        }

        try
        {
            StrictUtf8.GetByteCount(value);
        }
        catch (EncoderFallbackException)
        {
            throw new CliAuthException(code);
        }

        return value;
    }

    // Profile names ignore case; lowercase once and compare ordinally everywhere.
    internal static string CanonicalProfileName(string name) => name.ToLowerInvariant();

    // A host-chosen variable name; null disables the override. '=' and control characters are never part of a name.
    internal static string? EnvironmentVariableName(string? name)
    {
        if (name is not null && (string.IsNullOrWhiteSpace(name) || name.Contains('=') || name.Any(char.IsControl)))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        return name;
    }

    internal static Uri Issuer(Uri? issuer, bool allowLoopbackHttp, AuthErrorCode code = AuthErrorCode.InvalidConfiguration)
    {
        if (issuer is null || !issuer.IsAbsoluteUri || issuer.UserInfo.Length != 0 ||
            issuer.OriginalString.IndexOfAny(['?', '#']) >= 0 || issuer.OriginalString.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) ||
            (issuer.Scheme != Uri.UriSchemeHttps &&
             !(allowLoopbackHttp && issuer.Scheme == Uri.UriSchemeHttp && IsLiteralLoopback(issuer))))
        {
            throw new CliAuthException(code);
        }

        return issuer;
    }

    // An extra trusted endpoint origin: the issuer rules, and no path.
    internal static Uri Origin(Uri? origin, bool allowLoopbackHttp)
    {
        if (Issuer(origin, allowLoopbackHttp).AbsolutePath != "/")
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        return origin!;
    }

    internal static TimeSpan ExpiryMargin(TimeSpan? value)
    {
        var margin = value ?? TimeSpan.FromSeconds(60);
        if (margin < TimeSpan.Zero || margin > TimeSpan.FromSeconds(300))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        return margin;
    }

    internal static TimeSpan RefreshAhead(TimeSpan? value, TimeSpan expiryMargin)
    {
        var refreshAhead = value ?? TimeSpan.FromMinutes(5);
        if (refreshAhead < expiryMargin || refreshAhead > TimeSpan.FromMinutes(30))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        return refreshAhead;
    }

    internal static int CallbackPort(int port)
    {
        if (port is < 0 or > 65535)
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        return port;
    }

    internal static string CallbackPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) ||
            !path.StartsWith('/') || !path.EndsWith('/') || path.Contains("//", StringComparison.Ordinal) ||
            path.Contains('\\') || path.Contains('%') || path.Contains('?') || path.Contains('#') ||
            path.Any(c => !(char.IsAsciiLetterOrDigit(c) || "/-._~!$&'()*+,;=:@".Contains(c))) ||
            path.Split('/').Any(segment => segment is "." or ".."))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        return path;
    }

    internal static bool IsLiteralLoopback(Uri uri)
    {
        try
        {
            return IPAddress.TryParse(uri.IdnHost.Trim('[', ']'), out var address) && IPAddress.IsLoopback(address);
        }
        catch (UriFormatException)
        {
            // Uri accepts some invalid international names and throws only here.
            return false;
        }
    }

    internal static IReadOnlyList<string> Scopes(IEnumerable<string>? scopes, bool includeOpenId,
        AuthErrorCode code = AuthErrorCode.InvalidConfiguration)
    {
        var values = new SortedSet<string>(StringComparer.Ordinal);
        if (includeOpenId)
        {
            values.Add("openid");
        }

        foreach (var scope in scopes ?? [])
        {
            // OAuth scope-token is printable ASCII excluding space, quote and backslash.
            if (string.IsNullOrEmpty(scope) || scope.Any(c => c < 0x21 || c > 0x7e || c is '"' or '\\'))
            {
                throw new CliAuthException(code);
            }
            values.Add(scope);
        }

        return Array.AsReadOnly(values.ToArray());
    }

    // Parameter names Core owns on the authorization, device, and token requests (milestone 5 design).
    private static readonly HashSet<string> ReservedAuthorizationParameters = new(StringComparer.OrdinalIgnoreCase)
    {
        "client_id", "redirect_uri", "response_type", "scope", "state", "nonce", "code_challenge",
        "code_challenge_method", "prompt", "login_hint", "acr_values", "max_age", "claims", "grant_type", "code",
        "code_verifier", "refresh_token", "device_code", "request", "request_uri", "client_secret", "client_assertion",
        "client_assertion_type"
    };

    internal const int MaxClaimsRequestBytes = 8192;

    internal static IReadOnlyList<string> AcrValues(IEnumerable<string>? values, AuthErrorCode code = AuthErrorCode.InvalidConfiguration)
    {
        var result = new List<string>();
        foreach (var value in values ?? [])
        {
            // An acr_values entry is one space-delimited token.
            if (string.IsNullOrEmpty(value) || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            {
                throw new CliAuthException(code);
            }
            Identifier(value, code);
            result.Add(value);
        }

        return Array.AsReadOnly(result.ToArray());
    }

    // max_age is whole seconds, from 0 (always reauthenticate) to 30 days.
    internal static TimeSpan? MaxAge(TimeSpan? value, AuthErrorCode code = AuthErrorCode.InvalidConfiguration)
    {
        if (value is { } age && (age < TimeSpan.Zero || age > TimeSpan.FromDays(30) || age.Ticks % TimeSpan.TicksPerSecond != 0))
        {
            throw new CliAuthException(code);
        }

        return value;
    }

    // A single JSON object of at most 8 KiB (UTF-8). The text is never echoed in the exception.
    internal static string? ClaimsRequest(string? value, AuthErrorCode code = AuthErrorCode.InvalidConfiguration)
    {
        if (value is null)
        {
            return null;
        }

        try
        {
            var bytes = StrictUtf8.GetBytes(value);
            if (bytes.Length <= MaxClaimsRequestBytes)
            {
                var reader = new Utf8JsonReader(bytes);
                if (reader.Read() && reader.TokenType == JsonTokenType.StartObject)
                {
                    reader.Skip();
                    // Default reader options reject a second top-level value, so only completion remains to check.
                    if (!reader.Read())
                    {
                        return value;
                    }
                }
            }
        }
        catch (Exception e) when (e is JsonException or EncoderFallbackException)
        {
        }

        throw new CliAuthException(code);
    }

    internal static IReadOnlyList<KeyValuePair<string, string>> AuthorizationParameters(
        IEnumerable<KeyValuePair<string, string>>? parameters, AuthErrorCode code = AuthErrorCode.InvalidConfiguration)
    {
        var result = new List<KeyValuePair<string, string>>();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (name, value) in parameters ?? [])
        {
            // URL-safe names only; Core-owned names and duplicates are rejected.
            if (string.IsNullOrEmpty(name) || name.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')) ||
                ReservedAuthorizationParameters.Contains(name) || !names.Add(name))
            {
                throw new CliAuthException(code);
            }
            result.Add(new(name, Identifier(value, code)));
        }

        return Array.AsReadOnly(result.ToArray());
    }
}
