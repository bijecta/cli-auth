using System.Net;
using System.Text.Json;

namespace Bijecta.CliAuth.Core;

// One RFC 7009 request per call. Logout has already removed the local Session (ADR 0007).
internal sealed class RevocationProtocol
{
    private readonly HttpClient _http;
    private readonly ProviderDiscovery _discovery;

    internal RevocationProtocol(TimeProvider? time = null, HttpMessageHandler? transport = null)
    {
        var clock = time ?? TimeProvider.System;
        _http = ProtocolHttp.Create(clock, transport);
        _discovery = new ProviderDiscovery(_http, clock);
    }

    internal async Task<RevocationOutcome> RevokeAsync(OidcProfile profile, string refreshToken, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var endpoint = await _discovery.GetRevocationEndpointAsync(profile, ct).ConfigureAwait(false);
        if (endpoint is null)
        {
            return RevocationOutcome.Unsupported;
        }

        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = refreshToken,
            ["token_type_hint"] = "refresh_token",
            ["client_id"] = profile.ClientId
        });
        // Not IdentityModel's RevokeTokenAsync: it parses the body of a 200, which must be ignored.
        using var response = await _http.PostAsync(endpoint, form, ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.OK)
        {
            return RevocationOutcome.Succeeded;
        }

        return await IsUnsupportedTokenTypeAsync(response, ct).ConfigureAwait(false)
            ? RevocationOutcome.Unsupported
            : RevocationOutcome.Failed;
    }

    private static async Task<bool> IsUnsupportedTokenTypeAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            using var json = ProtocolJson.Parse(await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
            return json.RootElement.ValueKind == JsonValueKind.Object &&
                json.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.String &&
                error.GetString() == "unsupported_token_type";
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            // Not an OAuth error answer. The body is never reported.
            return false;
        }
    }
}
