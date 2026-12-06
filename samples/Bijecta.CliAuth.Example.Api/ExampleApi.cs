using System.Security.Claims;
using Bijecta.CliAuth.Example.Api.TestIssuer;
using Microsoft.AspNetCore.Authentication.JwtBearer;

namespace Bijecta.CliAuth.Example.Api;

/// <summary>A small protected API. Its tokens come from the loopback test issuer hosted in the same process.</summary>
public static class ExampleApi
{
    public const string Audience = "bijecta-example-api";
    public const string MfaAcr = "urn:example:mfa";

    public static WebApplication Create(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        // `dotnet run -- --urls http://127.0.0.1:5099` overrides this default.
        var address = new Uri((builder.Configuration["urls"] ?? "http://127.0.0.1:5099").Split(';')[0]);
        if (!address.IsLoopback || address.Scheme != Uri.UriSchemeHttp)
        {
            // The in-process test issuer is for loopback HTTP only.
            throw new InvalidOperationException("The example API listens on loopback HTTP only.");
        }
        builder.WebHost.UseUrls(address.GetLeftPart(UriPartial.Authority));
        var issuer = address.GetLeftPart(UriPartial.Authority) + TestIssuerEndpoints.Path;

        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
        {
            // Discovery and keys come from the test issuer over HTTP, which is acceptable for loopback only.
            options.Authority = issuer;
            options.RequireHttpsMetadata = !address.IsLoopback;
            options.MapInboundClaims = false;
            options.TokenValidationParameters.ValidIssuer = issuer;
            options.TokenValidationParameters.ValidAudience = Audience;
            // A small skew keeps the 120 s access token lifetime meaningful.
            options.TokenValidationParameters.ClockSkew = TimeSpan.FromSeconds(5);
        });
        builder.Services.AddAuthorization();

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapTestIssuer();

        app.MapGet("/me", (ClaimsPrincipal user) => new { subject = user.FindFirst("sub")?.Value })
            .RequireAuthorization();

        // RFC 9470: a valid token without the required authentication context is answered with a step-up challenge.
        app.MapGet("/admin", (HttpContext context) =>
        {
            if (context.User.FindFirst("acr")?.Value != MfaAcr)
            {
                context.Response.Headers.WWWAuthenticate =
                    $"Bearer error=\"insufficient_user_authentication\", acr_values=\"{MfaAcr}\"";
                return Results.StatusCode(StatusCodes.Status401Unauthorized);
            }
            return Results.Json(new { admin = true });
        }).RequireAuthorization();
        return app;
    }
}
