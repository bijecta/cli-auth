using Bijecta.CliAuth.Core;
using Microsoft.Extensions.DependencyInjection;

namespace Bijecta.CliAuth.Extensions;

/// <summary>Attaches <see cref="CliAuthHandler"/> to a named or typed <c>HttpClient</c>.</summary>
public static class CliAuthHttpClientBuilderExtensions
{
    /// <summary>Adds a <see cref="CliAuthHandler"/> for the only Profile, limited to <paramref name="apiOrigins"/>.</summary>
    /// <param name="builder">The client builder.</param>
    /// <param name="apiOrigins">At least one API origin; requests to any other origin fail before the token is read.</param>
    /// <remarks>The <see cref="ICliAuthenticator"/> comes from the container (see <c>AddCliAuth</c>). Origins are validated when the client is first created.
    /// With several Profiles the first request fails with <see cref="AuthErrorCode.InvalidRequest"/>; registration does not.</remarks>
    public static IHttpClientBuilder AddCliAuthHandler(this IHttpClientBuilder builder, params Uri[] apiOrigins) =>
        builder.AddCliAuthHandler((string?)null, apiOrigins);

    /// <summary>Adds a <see cref="CliAuthHandler"/> for <paramref name="profile"/>, limited to <paramref name="apiOrigins"/>.</summary>
    /// <param name="builder">The client builder.</param>
    /// <param name="profile">The profile whose token is attached; <see langword="null"/> means the only configured Profile.
    /// To leave it out in code, use the overload without a name.</param>
    /// <param name="apiOrigins">At least one API origin; requests to any other origin fail before the token is read.</param>
    /// <remarks>The <see cref="ICliAuthenticator"/> comes from the container (see <c>AddCliAuth</c>). Origins are validated when the client is first created.</remarks>
    public static IHttpClientBuilder AddCliAuthHandler(this IHttpClientBuilder builder, string? profile, params Uri[] apiOrigins)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(apiOrigins);
        var origins = (Uri[])apiOrigins.Clone();
        return builder.AddHttpMessageHandler(services =>
            new CliAuthHandler(services.GetRequiredService<ICliAuthenticator>(), profile, origins));
    }
}
