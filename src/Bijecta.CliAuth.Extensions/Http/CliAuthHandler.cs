using System.Net;
using System.Net.Http.Headers;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.Extensions;

/// <summary>Attaches a profile's access token to requests for allowed API origins, renews it once after a plain 401, and reports step-up challenges.</summary>
/// <remarks>
/// Without a profile name the handler uses the only configured Profile. With several Profiles the first request fails with
/// <see cref="AuthErrorCode.InvalidRequest"/>; creating the handler does not.
/// Requests to other origins, and requests that already carry an <c>Authorization</c> header, fail before the token is read.
/// Responses are acted on only when they come from an allowed origin. A request is resent only when it has no body. An environment-supplied token is never renewed.
/// When the inner handler follows redirects, <see cref="SocketsHttpHandler"/> drops the <c>Authorization</c> header on every redirect, so a redirected request reaches its target without a token.
/// A 401 that answers a redirected request is therefore returned unchanged: it says nothing about the token. Point API URLs at their final location.
/// </remarks>
public sealed class CliAuthHandler : DelegatingHandler
{
    private readonly ICliAuthenticator _authenticator;
    private readonly string? _profile;
    private readonly (string Scheme, string Host, int Port)[] _origins;

    /// <summary>Creates the handler for the only Profile and the API origins it may authenticate.</summary>
    /// <param name="authenticator">The authenticator that supplies and renews tokens.</param>
    /// <param name="apiOrigins">At least one origin (scheme, host, port; path <c>/</c> only). <c>http</c> is accepted only for loopback hosts.</param>
    /// <exception cref="CliAuthException"><see cref="AuthErrorCode.InvalidConfiguration"/> when an origin is unusable or none is given.</exception>
    public CliAuthHandler(ICliAuthenticator authenticator, IEnumerable<Uri> apiOrigins)
        : this(authenticator, null, apiOrigins)
    {
    }

    /// <summary>Creates the handler for one profile and the API origins it may authenticate.</summary>
    /// <param name="authenticator">The authenticator that supplies and renews tokens.</param>
    /// <param name="profile">The profile whose token is attached; <see langword="null"/> means the only configured Profile.</param>
    /// <param name="apiOrigins">At least one origin (scheme, host, port; path <c>/</c> only). <c>http</c> is accepted only for loopback hosts.</param>
    /// <exception cref="CliAuthException"><see cref="AuthErrorCode.InvalidConfiguration"/> when an origin is unusable or none is given.</exception>
    public CliAuthHandler(ICliAuthenticator authenticator, string? profile, IEnumerable<Uri> apiOrigins)
    {
        ArgumentNullException.ThrowIfNull(authenticator);
        ArgumentNullException.ThrowIfNull(apiOrigins);
        var origins = new List<(string, string, int)>();
        foreach (var origin in apiOrigins)
        {
            if (!IsValidOrigin(origin))
            {
                throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
            }

            origins.Add((origin.Scheme, origin.Host, origin.Port));
        }

        if (origins.Count == 0)
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        _authenticator = authenticator;
        _profile = profile;
        _origins = [.. origins];
    }

    /// <inheritdoc />
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.RequestUri is not { IsAbsoluteUri: true } uri || !IsAllowed(uri))
        {
            throw new CliAuthException(AuthErrorCode.DestinationNotAllowed);
        }

        if (request.Headers.Contains("Authorization"))
        {
            throw new CliAuthException(AuthErrorCode.InvalidRequest);
        }

        // An inner redirecting handler rewrites request.RequestUri, so keep the original target.
        // It also rewrites the method and drops the body on some redirects, so decide from the request as sent.
        var original = request.RequestUri;
        var method = request.Method;
        var hadContent = request.Content is not null;
        var token = await _authenticator.GetAccessTokenAsync(_profile, cancellationToken).ConfigureAwait(false);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Value);
        HttpResponseMessage response;
        try
        {
            response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // Leave the caller's request as it was, so an outer retry can resend it and the token is not readable from it.
            request.Headers.Authorization = null;
        }

        if (response.StatusCode != HttpStatusCode.Unauthorized)
        {
            return response;
        }

        // Trust a challenge only from the original, allowed URL. A redirect (even to the same origin) is followed
        // without the token, so its 401 says nothing about the token and must not cause a renewal.
        if (!IsTrusted(response, original))
        {
            return response;
        }

        ThrowIfStepUp(response);
        if (hadContent || token.Source == AccessTokenSource.Environment ||
            !BearerChallengeParser.IsInvalidTokenOrBare(response.Headers))
        {
            return response;
        }

        response.Dispose();
        var renewed = await _authenticator.RenewAccessTokenAsync(_profile, token, cancellationToken).ConfigureAwait(false);
        using var resend = Clone(request, method, original);
        resend.Headers.Authorization = new AuthenticationHeaderValue("Bearer", renewed.Value);
        HttpResponseMessage second;
        try
        {
            second = await base.SendAsync(resend, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            resend.Headers.Authorization = null;
        }

        if (second.StatusCode == HttpStatusCode.Unauthorized && IsTrusted(second, original))
        {
            ThrowIfStepUp(second);
        }

        return second;
    }

    private bool IsTrusted(HttpResponseMessage response, Uri original)
    {
        var answeredBy = response.RequestMessage?.RequestUri ?? original;
        return answeredBy == original && IsAllowed(answeredBy);
    }

    private void ThrowIfStepUp(HttpResponseMessage response)
    {
        if (BearerChallengeParser.TryParse(response.Headers) is { } challenge)
        {
            response.Dispose();
            throw new StepUpRequiredException(_profile, challenge);
        }
    }

    private bool IsAllowed(Uri uri)
    {
        foreach (var (scheme, host, port) in _origins)
        {
            if (string.Equals(uri.Scheme, scheme, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(uri.Host, host, StringComparison.OrdinalIgnoreCase) && uri.Port == port)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsValidOrigin(Uri? origin)
    {
        if (origin is null || !origin.IsAbsoluteUri || origin.AbsolutePath != "/" || origin.Query.Length != 0 ||
            origin.Fragment.Length != 0 || origin.UserInfo.Length != 0)
        {
            return false;
        }

        if (origin.Scheme == Uri.UriSchemeHttps)
        {
            return true;
        }

        return origin.Scheme == Uri.UriSchemeHttp && IsLoopbackHost(origin);
    }

    private static bool IsLoopbackHost(Uri origin)
    {
        if (string.Equals(origin.Host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return origin.HostNameType switch
        {
            UriHostNameType.IPv4 => IPAddress.TryParse(origin.Host, out var v4) && v4.GetAddressBytes()[0] == 127,
            UriHostNameType.IPv6 => IPAddress.TryParse(origin.DnsSafeHost, out var v6) && v6.Equals(IPAddress.IPv6Loopback),
            _ => false,
        };
    }

    private static HttpRequestMessage Clone(HttpRequestMessage original, HttpMethod method, Uri? uri)
    {
        var clone = new HttpRequestMessage(method, uri)
        {
            Version = original.Version,
            VersionPolicy = original.VersionPolicy,
        };
        foreach (var header in original.Headers)
        {
            if (!string.Equals(header.Key, "Authorization", StringComparison.OrdinalIgnoreCase))
            {
                clone.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
        }

        foreach (var option in original.Options)
        {
            ((IDictionary<string, object?>)clone.Options)[option.Key] = option.Value;
        }

        return clone;
    }
}
