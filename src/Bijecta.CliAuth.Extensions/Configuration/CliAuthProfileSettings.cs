using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.Extensions;

/// <summary>Configuration-bound settings for one profile; the section's key is the profile name.</summary>
/// <remarks>
/// Binding uses the configuration source generator, so it is trimming and Native AOT safe. Values are validated by the
/// <see cref="OidcProfile"/> constructor; a bad value is <see cref="AuthErrorCode.InvalidConfiguration"/> and is never echoed.
/// </remarks>
public sealed class CliAuthProfileSettings
{
    /// <summary>The application's non-secret storage namespace. Required.</summary>
    public string? ApplicationId { get; set; }

    /// <summary>The issuer URL. Required.</summary>
    public string? Issuer { get; set; }

    /// <summary>The native public client's identifier. Required.</summary>
    public string? ClientId { get; set; }

    /// <summary>Requested scopes; <c>openid</c> is always included.</summary>
    public string[]? Scopes { get; set; }

    /// <summary>The required persistence policy; <see cref="PersistenceMode.Protected"/> when unset.</summary>
    public PersistenceMode? Persistence { get; set; }

    /// <summary>A fixed loopback callback port; unset or zero requests an OS-assigned port.</summary>
    public int? CallbackPort { get; set; }

    /// <summary>Allows IP-literal loopback HTTP endpoints, for development only.</summary>
    public bool AllowLoopbackHttp { get; set; }

    /// <summary>Additional trusted endpoint origins (the issuer origin is implicit).</summary>
    public string[]? AllowedEndpointOrigins { get; set; }

    /// <summary>The name of an environment variable that overrides the stored access token.</summary>
    public string? AccessTokenEnvironmentVariable { get; set; }

    /// <summary>Default <c>acr_values</c> for login, in preference order.</summary>
    public string[]? AcrValues { get; set; }

    /// <summary>Default <c>max_age</c> for login, in whole seconds.</summary>
    public int? MaxAgeSeconds { get; set; }

    /// <summary>A default OIDC <c>claims</c> request: one JSON object as text.</summary>
    public string? ClaimsRequest { get; set; }

    /// <summary>Extra authorization parameters, such as Auth0's <c>audience</c>.</summary>
    public Dictionary<string, string>? AdditionalAuthorizationParameters { get; set; }

    /// <summary>Builds the validated profile.</summary>
    /// <param name="name">The profile name.</param>
    /// <exception cref="CliAuthException"><see cref="AuthErrorCode.InvalidConfiguration"/> for a missing or invalid value; the value is not echoed.</exception>
    public OidcProfile ToProfile(string name)
    {
        if (ApplicationId is null || Issuer is null || ClientId is null ||
            !Uri.TryCreate(Issuer, UriKind.Absolute, out var issuer))
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        var origins = new List<Uri>();
        foreach (var origin in AllowedEndpointOrigins ?? [])
        {
            if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri))
            {
                throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
            }

            origins.Add(uri);
        }

        return new OidcProfile(ApplicationId, name, issuer, ClientId, Scopes,
            Persistence ?? PersistenceMode.Protected,
            CallbackPort is { } port ? new BrowserCallbackOptions(port) : null,
            AllowLoopbackHttp, allowedEndpointOrigins: origins,
            accessTokenEnvironmentVariable: AccessTokenEnvironmentVariable, acrValues: AcrValues,
            maxAge: MaxAgeSeconds is { } seconds ? TimeSpan.FromSeconds(seconds) : null,
            claimsRequest: ClaimsRequest, additionalAuthorizationParameters: AdditionalAuthorizationParameters);
    }
}
