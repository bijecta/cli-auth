using Bijecta.CliAuth.Core;
using Microsoft.Extensions.DependencyInjection;

namespace Bijecta.CliAuth.Extensions;

/// <summary>Dependency injection registration for CliAuth.</summary>
public static class CliAuthServiceCollectionExtensions
{
    /// <summary>Registers a singleton <see cref="ICliAuthenticator"/> composed from the public Core pieces.</summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">Selects the settings, the token store, and optional host pieces.</param>
    /// <remarks>
    /// <paramref name="configure"/> runs now; validation runs when the authenticator is first resolved and fails as
    /// <see cref="AuthErrorCode.InvalidConfiguration"/>.
    /// </remarks>
    public static IServiceCollection AddCliAuth(this IServiceCollection services, Action<CliAuthBuilder> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        var builder = new CliAuthBuilder();
        configure(builder);
        services.AddSingleton<ICliAuthenticator>(builder.Build);
        return services;
    }
}
