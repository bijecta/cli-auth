using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace Bijecta.CliAuth.Extensions;

/// <summary>Reads Bearer challenges (RFC 6750, RFC 9470, and Entra claims challenges) from <c>WWW-Authenticate</c>.</summary>
/// <remarks>Malformed or unusable headers never throw; they simply yield no step-up. An <c>insufficient_user_authentication</c> challenge that names no requirements yields an empty challenge.</remarks>
internal static class BearerChallengeParser
{
    private const int MaxClaimsBytes = 8192;
    private const int MaxAgeSeconds = 30 * 24 * 60 * 60;

    internal static StepUpChallenge? TryParse(HttpResponseHeaders headers)
    {
        foreach (var challenge in BearerChallenges(headers))
        {
            var error = challenge.Get("error");
            if (error is not ("insufficient_user_authentication" or "insufficient_claims"))
            {
                continue;
            }

            if (TryBuild(challenge, error) is { } stepUp)
            {
                return stepUp;
            }
        }

        return null;
    }

    internal static bool IsInvalidTokenOrBare(HttpResponseHeaders headers)
    {
        foreach (var challenge in BearerChallenges(headers))
        {
            var error = challenge.Get("error");
            if (error is null or "invalid_token")
            {
                return true;
            }
        }

        return false;
    }

    private static StepUpChallenge? TryBuild(Challenge challenge, string error)
    {
        var acrValues = new List<string>();
        if (challenge.Get("acr_values") is { } acr)
        {
            foreach (var value in acr.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            {
                if (value.Any(char.IsControl))
                {
                    return null;
                }

                acrValues.Add(value);
            }
        }

        TimeSpan? maxAge = null;
        if (challenge.Get("max_age") is { } age)
        {
            if (!int.TryParse(age, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) || seconds > MaxAgeSeconds)
            {
                return null;
            }

            maxAge = TimeSpan.FromSeconds(seconds);
        }

        string? claims = null;
        if (challenge.Get("claims") is { } encoded)
        {
            claims = DecodeClaims(encoded);
            if (claims is null)
            {
                return null;
            }
        }

        // insufficient_claims is only actionable with a claims request. insufficient_user_authentication may name
        // nothing (RFC 9470), which still means "log in again"; the result is then an empty challenge.
        return error == "insufficient_claims" && claims is null
            ? null
            : new StepUpChallenge(Array.AsReadOnly(acrValues.ToArray()), maxAge, claims);
    }

    // Base64url or standard base64 of a UTF-8 JSON object of at most 8 KiB (the same rule Core applies to claims requests).
    private static string? DecodeClaims(string encoded)
    {
        var text = encoded.Trim().Replace('-', '+').Replace('_', '/');
        text = text.TrimEnd('=');
        if (text.Length == 0 || text.Length % 4 == 1 || text.Length > MaxClaimsBytes * 2)
        {
            return null;
        }

        text = text.PadRight(text.Length + ((4 - (text.Length % 4)) % 4), '=');
        var buffer = new byte[(text.Length / 4 * 3)];
        if (!Convert.TryFromBase64String(text, buffer, out var written) || written > MaxClaimsBytes)
        {
            return null;
        }

        try
        {
            var bytes = buffer.AsSpan(0, written);
            var json = new UTF8Encoding(false, true).GetString(bytes);
            var reader = new Utf8JsonReader(bytes);
            if (reader.Read() && reader.TokenType == JsonTokenType.StartObject)
            {
                reader.Skip();
                if (!reader.Read())
                {
                    return json;
                }
            }
        }
        catch (Exception e) when (e is JsonException or ArgumentException)
        {
        }

        return null;
    }

    private static IEnumerable<Challenge> BearerChallenges(HttpResponseHeaders headers)
    {
        var nonValidated = headers.NonValidated;
        if (!nonValidated.Contains("WWW-Authenticate"))
        {
            yield break;
        }

        foreach (var line in nonValidated["WWW-Authenticate"])
        {
            if (Tokenize(line) is not { } challenges)
            {
                continue;
            }

            foreach (var challenge in challenges)
            {
                if (string.Equals(challenge.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase))
                {
                    yield return challenge;
                }
            }
        }
    }

    // RFC 9110 section 11.6.1: challenge = scheme [ token68 / #auth-param ]. A token followed by "=" is a parameter of
    // the current challenge; any other token starts a new challenge. Returns null for a malformed header line.
    private static List<Challenge>? Tokenize(string line)
    {
        var result = new List<Challenge>();
        var i = 0;
        while (true)
        {
            while (i < line.Length && (line[i] is ',' or ' ' or '\t'))
            {
                i++;
            }

            if (i >= line.Length)
            {
                return result;
            }

            var start = i;
            while (i < line.Length && IsTokenChar(line[i]))
            {
                i++;
            }

            if (i == start)
            {
                return null;
            }

            var name = line[start..i];
            SkipSpaces(line, ref i);
            if (i >= line.Length || line[i] != '=')
            {
                result.Add(new Challenge(name));
                continue;
            }

            if (result.Count == 0)
            {
                return null;
            }

            i++;
            SkipSpaces(line, ref i);
            string value;
            if (i < line.Length && line[i] == '"')
            {
                var builder = new StringBuilder();
                i++;
                var closed = false;
                while (i < line.Length)
                {
                    var c = line[i++];
                    if (c == '\\' && i < line.Length)
                    {
                        builder.Append(line[i++]);
                    }
                    else if (c == '"')
                    {
                        closed = true;
                        break;
                    }
                    else
                    {
                        builder.Append(c);
                    }
                }

                if (!closed)
                {
                    return null;
                }

                value = builder.ToString();
            }
            else
            {
                var valueStart = i;
                while (i < line.Length && line[i] is not (',' or ' ' or '\t'))
                {
                    i++;
                }

                value = line[valueStart..i];
            }

            result[^1].Parameters.Add(new KeyValuePair<string, string>(name, value));
        }
    }

    private static void SkipSpaces(string line, ref int i)
    {
        while (i < line.Length && line[i] is ' ' or '\t')
        {
            i++;
        }
    }

    private static bool IsTokenChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or '^'
            or '_' or '`' or '|' or '~';

    private sealed class Challenge(string scheme)
    {
        internal string Scheme { get; } = scheme;

        internal List<KeyValuePair<string, string>> Parameters { get; } = [];

        internal string? Get(string name)
        {
            foreach (var (key, value) in Parameters)
            {
                if (string.Equals(key, name, StringComparison.OrdinalIgnoreCase))
                {
                    return value;
                }
            }

            return null;
        }
    }
}
