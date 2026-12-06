using Bijecta.CliAuth.Core;
using Microsoft.Extensions.Configuration;

namespace Bijecta.CliAuth.Extensions;

/// <summary>Collects the profiles and host-chosen pieces that <c>AddCliAuth</c> composes into an <see cref="ICliAuthenticator"/>.</summary>
/// <remarks>
/// Nothing is validated until the authenticator is first resolved; a missing store, no profiles, or a bad profile value then
/// fails as <see cref="AuthErrorCode.InvalidConfiguration"/>. Storage is always chosen explicitly: there is no default store.
/// </remarks>
public sealed class CliAuthBuilder
{
    private readonly List<Func<IEnumerable<OidcProfile>>> _profileSources = [];
    private Func<IServiceProvider, ITokenStore>? _tokenStore;
    private Func<IServiceProvider, ISessionLockProvider>? _sessionLocks;
    private ISystemBrowser? _browser;
    private Func<IServiceProvider, HttpMessageHandler>? _handler;
    private TimeProvider? _timeProvider;

    internal CliAuthBuilder()
    {
    }

    /// <summary>Adds one profile.</summary>
    public CliAuthBuilder AddProfile(OidcProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        _profileSources.Add(() => [profile]);
        return this;
    }

    /// <summary>Adds one profile per child of <paramref name="section"/>; each child's key is the profile name.</summary>
    /// <remarks>Binding is source-generated. The section is read when the authenticator is first resolved.</remarks>
    public CliAuthBuilder AddProfiles(IConfiguration section)
    {
        ArgumentNullException.ThrowIfNull(section);
        _profileSources.Add(() => BindProfiles(section));
        return this;
    }

    /// <summary>Uses a store instance the host owns.</summary>
    public CliAuthBuilder UseTokenStore(ITokenStore store)
    {
        ArgumentNullException.ThrowIfNull(store);
        _tokenStore = _ => store;
        return this;
    }

    /// <summary>Creates the store when the authenticator is first resolved. The container does not dispose what the factory returns unless it registered it.</summary>
    public CliAuthBuilder UseTokenStore(Func<IServiceProvider, ITokenStore> factory)
    {
        ArgumentNullException.ThrowIfNull(factory);
        _tokenStore = factory;
        return this;
    }

    /// <summary>Supplies session locks for a store that does not provide its own.</summary>
    public CliAuthBuilder UseSessionLocks(Func<IServiceProvider, ISessionLockProvider> factory)
    {
        ArgumentNullException.ThrowIfNull(factory);
        _sessionLocks = factory;
        return this;
    }

    /// <summary>Replaces the system browser launcher.</summary>
    public CliAuthBuilder UseBrowser(ISystemBrowser browser)
    {
        ArgumentNullException.ThrowIfNull(browser);
        _browser = browser;
        return this;
    }

    /// <summary>Supplies the innermost transport for discovery, login, and refresh.</summary>
    /// <remarks>It must be thread-safe. The host owns its lifetime: return an instance the container or host disposes, because Core never does.</remarks>
    public CliAuthBuilder UseHttpMessageHandler(Func<IServiceProvider, HttpMessageHandler> factory)
    {
        ArgumentNullException.ThrowIfNull(factory);
        _handler = factory;
        return this;
    }

    /// <summary>Supplies the clock; otherwise a registered <see cref="TimeProvider"/>, or the system clock.</summary>
    public CliAuthBuilder UseTimeProvider(TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        _timeProvider = timeProvider;
        return this;
    }

    internal IReadOnlyList<OidcProfile> ResolveProfiles() =>
        [.. _profileSources.SelectMany(source => source())];

    internal ICliAuthenticator Build(IServiceProvider services)
    {
        var profiles = ResolveProfiles();
        if (profiles.Count == 0 || _tokenStore is null)
        {
            throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
        }

        return new CliAuthenticator(profiles, _tokenStore(services), _sessionLocks?.Invoke(services), _browser,
            _timeProvider ?? (services.GetService(typeof(TimeProvider)) as TimeProvider),
            httpMessageHandler: _handler?.Invoke(services));
    }

    private static List<OidcProfile> BindProfiles(IConfiguration section)
    {
        var profiles = new List<OidcProfile>();
        foreach (var child in section.GetChildren())
        {
            CliAuthProfileSettings? settings;
            try
            {
                settings = child.Get<CliAuthProfileSettings>();
            }
            catch (Exception ex) when (ex is InvalidOperationException or FormatException or ArgumentException or OverflowException)
            {
                // The binder's messages can quote the configured value; never surface them.
                throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
            }

            profiles.Add((settings ?? throw new CliAuthException(AuthErrorCode.InvalidConfiguration)).ToProfile(child.Key));
        }

        return profiles;
    }
}
