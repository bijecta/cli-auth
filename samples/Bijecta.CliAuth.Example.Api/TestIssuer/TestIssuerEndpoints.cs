using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Bijecta.CliAuth.Example.Api.TestIssuer;

/// <summary>
/// A loopback OpenID provider for the example and CI only: it auto-approves every device login for one fixed user
/// and keeps all state in memory. It does not check client ids or refresh-token ownership. It is not a model for a real identity provider.
/// </summary>
public static class TestIssuerEndpoints
{
    public const string Path = "/issuer";
    public const string Subject = "example-user";
    private const string BasicAcr = "urn:example:basic";
    private static readonly TimeSpan AccessLifetime = TimeSpan.FromSeconds(120);

    // One RSA key per process start.
    private static readonly RsaSecurityKey Key = new(RSA.Create(2048)) { KeyId = "example-key" };
    private static readonly ConcurrentDictionary<string, Grant> DeviceCodes = new();
    private static readonly ConcurrentDictionary<string, Grant> RefreshTokens = new();

    private sealed record Grant(string ClientId, string Scope, string Acr, DateTimeOffset AuthTime)
    {
        public int Polls;
    }

    public static void MapTestIssuer(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup(Path);

        group.MapGet("/.well-known/openid-configuration", (HttpRequest request) =>
        {
            var issuer = Issuer(request);
            return Results.Json(new Dictionary<string, object>
            {
                ["issuer"] = issuer,
                ["jwks_uri"] = issuer + "/keys",
                ["token_endpoint"] = issuer + "/token",
                ["device_authorization_endpoint"] = issuer + "/device",
                ["revocation_endpoint"] = issuer + "/revoke",
                ["grant_types_supported"] = new[] { "urn:ietf:params:oauth:grant-type:device_code", "refresh_token" },
                ["response_types_supported"] = new[] { "code" },
                ["subject_types_supported"] = new[] { "public" },
                ["id_token_signing_alg_values_supported"] = new[] { SecurityAlgorithms.RsaSha256 },
            });
        });

        group.MapGet("/verify", () => "Requests are auto-approved; there is nothing to do here.");

        group.MapGet("/keys", () =>
        {
            var key = JsonWebKeyConverter.ConvertFromRSASecurityKey(Key);
            return Results.Json(new { keys = new[] { new { kty = "RSA", use = "sig", alg = "RS256", kid = Key.KeyId, n = key.N, e = key.E } } });
        });

        group.MapPost("/device", async (HttpRequest request) =>
        {
            var form = await request.ReadFormAsync();
            var acr = form["acr_values"].ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? BasicAcr;
            var deviceCode = Random();
            // Approval is automatic: the first poll is pending and the next one succeeds.
            DeviceCodes[deviceCode] = new Grant(form["client_id"].ToString(), form["scope"].ToString(), acr, DateTimeOffset.UtcNow);
            var verify = Issuer(request) + "/verify";
            return Results.Json(new Dictionary<string, object>
            {
                ["device_code"] = deviceCode,
                ["user_code"] = "EXAMPLE",
                ["verification_uri"] = verify,
                ["verification_uri_complete"] = verify + "?user_code=EXAMPLE",
                ["expires_in"] = 300,
                ["interval"] = 1,
            });
        });

        group.MapPost("/revoke", async (HttpRequest request) =>
        {
            var form = await request.ReadFormAsync();
            // An unknown token is also a success (RFC 7009).
            RefreshTokens.TryRemove(form["token"].ToString(), out _);
            return Results.Ok();
        });

        group.MapPost("/token", async (HttpRequest request) =>
        {
            var form = await request.ReadFormAsync();
            Grant? grant;
            switch (form["grant_type"].ToString())
            {
                case "urn:ietf:params:oauth:grant-type:device_code":
                    if (!DeviceCodes.TryGetValue(form["device_code"].ToString(), out grant))
                    {
                        return Error("invalid_grant");
                    }
                    if (Interlocked.Increment(ref grant.Polls) < 2)
                    {
                        return Error("authorization_pending");
                    }
                    DeviceCodes.TryRemove(form["device_code"].ToString(), out _);
                    break;
                case "refresh_token":
                    // Refresh tokens rotate: each one works once, and the replacement keeps the login's acr.
                    if (!RefreshTokens.TryRemove(form["refresh_token"].ToString(), out grant))
                    {
                        return Error("invalid_grant");
                    }
                    break;
                default:
                    return Error("unsupported_grant_type");
            }

            var refresh = Random();
            RefreshTokens[refresh] = grant;
            return Results.Json(new Dictionary<string, object>
            {
                ["access_token"] = Sign(Issuer(request), ExampleApi.Audience, grant, AccessLifetime),
                ["token_type"] = "Bearer",
                ["expires_in"] = (int)AccessLifetime.TotalSeconds,
                ["scope"] = grant.Scope,
                ["refresh_token"] = refresh,
                ["id_token"] = Sign(Issuer(request), grant.ClientId, grant, TimeSpan.FromMinutes(5)),
            });
        });
    }

    // The issuer is the request's own origin plus Path, so a random loopback port needs no configuration.
    private static string Issuer(HttpRequest request) => $"{request.Scheme}://{request.Host}{Path}";

    private static string Random() => Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));

    private static IResult Error(string error) => Results.Json(new { error }, statusCode: StatusCodes.Status400BadRequest);

    private static string Sign(string issuer, string audience, Grant grant, TimeSpan lifetime) =>
        new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            IssuedAt = DateTime.UtcNow,
            NotBefore = DateTime.UtcNow,
            Expires = DateTime.UtcNow + lifetime,
            Claims = new Dictionary<string, object>
            {
                ["sub"] = Subject,
                ["jti"] = Guid.NewGuid().ToString("N"),
                ["acr"] = grant.Acr,
                ["auth_time"] = grant.AuthTime.ToUnixTimeSeconds(),
            },
            SigningCredentials = new SigningCredentials(Key, SecurityAlgorithms.RsaSha256),
        });
}
