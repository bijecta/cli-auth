using Duende.IdentityModel.Client;

namespace Bijecta.CliAuth.Core;

// Resolves the per-login request options over the profile defaults and writes them onto protocol requests.
internal static class AuthenticationRequest
{
    // A login's non-null value replaces the profile default; an unset login keeps it.
    internal static (IReadOnlyList<string> AcrValues, TimeSpan? MaxAge, string? Claims) Effective(OidcProfile profile, LoginOptions options) =>
        (options.AcrValues ?? profile.AcrValues, options.MaxAge ?? profile.MaxAge, options.ClaimsRequest ?? profile.ClaimsRequest);

    // The authorization request and the device authorization request.
    internal static void AddLoginParameters(Parameters parameters, OidcProfile profile, LoginOptions options)
    {
        var (acrValues, maxAge, claims) = Effective(profile, options);
        if (acrValues.Count > 0)
        {
            parameters.Add("acr_values", string.Join(' ', acrValues));
        }

        if (maxAge is { } age)
        {
            parameters.Add("max_age", ((long)age.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        if (claims is not null)
        {
            parameters.Add("claims", claims);
        }

        AddAdditional(parameters, profile);
    }

    // Also used on the device and refresh token requests, which carry no other request option.
    internal static Parameters Additional(OidcProfile profile)
    {
        var parameters = new Parameters();
        AddAdditional(parameters, profile);
        return parameters;
    }

    private static void AddAdditional(Parameters parameters, OidcProfile profile)
    {
        foreach (var (name, value) in profile.AdditionalAuthorizationParameters)
        {
            parameters.Add(name, value);
        }
    }
}
