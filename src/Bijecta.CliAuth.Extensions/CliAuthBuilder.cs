using Bijecta.CliAuth.Core;
using Microsoft.Extensions.Configuration;

namespace Bijecta.CliAuth.Extensions;

/// <summary>Collects the settings and host-chosen pieces that <c>AddCliAuth</c> composes into an <see cref="ICliAuthenticator"/>.</summary>
/// <remarks>
/// Nothing is validated until the authenticator is first resolved; invalid settings or a missing store then fail as
/// <see cref="AuthErrorCode.InvalidConfiguration"/>. For an invalid option,
/// <see cref="CliAuthException.ConfigurationPath"/> names it; the value is never repeated. Storage is always chosen
/// explicitly: there is no default store.
/// </remarks>
public sealed class CliAuthBuilder
{
    private readonly List<Func<CliAuthSettings>> _settingsSources = [];
    private Func<IServiceProvider, ITokenStore>? _tokenStore;
    private PersistenceMode _requiredPersistence = PersistenceMode.Protected;
    private Func<IServiceProvider, ISessionLockProvider>? _sessionLocks;
    private ISystemBrowser? _browser;
    private Func<IServiceProvider, HttpMessageHandler>? _handler;
    private TimeProvider? _timeProvider;
    private TimeSpan? _sessionLeaseTimeout;

    internal CliAuthBuilder()
    {
    }

    /// <summary>Adds settings written in code. They are read when the authenticator is first resolved.</summary>
    /// <remarks>
    /// Several sources are combined: <c>HostId</c> may come from only one of them, and each Profile from only one.
    /// </remarks>
    public CliAuthBuilder AddSettings(CliAuthSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        _settingsSources.Add(() => settings);
        return this;
    }

    /// <summary>
    /// Adds settings from configuration: <paramref name="section"/> holds <c>HostId</c> and <c>Profiles</c>, with the
    /// option names of <see cref="CliAuthSettings"/> and <see cref="CliAuthProfileSettings"/>.
    /// </summary>
    /// <remarks>
    /// Binding is source-generated, and an unknown option is an error. The section is read when the authenticator is
    /// first resolved. Sources are combined as for <see cref="AddSettings(CliAuthSettings)"/>. The required persistence
    /// is never read from configuration.
    /// </remarks>
    public CliAuthBuilder AddSettings(IConfiguration section)
    {
        ArgumentNullException.ThrowIfNull(section);
        _settingsSources.Add(() => SettingsBinder.Bind(section));
        return this;
    }

    /// <summary>The persistence every Profile requires, which the store must provide; <see cref="PersistenceMode.Protected"/> when not called.</summary>
    public CliAuthBuilder RequirePersistence(PersistenceMode requiredPersistence)
    {
        _requiredPersistence = requiredPersistence;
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

    /// <summary>Bounds the wait for a Session lease; positive, and 30 seconds when not called.</summary>
    public CliAuthBuilder UseSessionLeaseTimeout(TimeSpan timeout)
    {
        _sessionLeaseTimeout = timeout;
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

    internal ICliAuthenticator Build(IServiceProvider services)
    {
        var settings = Merge();
        // Checked before any factory runs, so that a factory's failure cannot hide an invalid option.
        ProfileDefinition.Validate(settings, _requiredPersistence);
        if (_tokenStore is null)
        {
            throw CliAuthException.NoTokenStore();
        }

        return new CliAuthenticator(settings, _tokenStore(services), _requiredPersistence,
            _sessionLocks?.Invoke(services), _browser,
            _timeProvider ?? (services.GetService(typeof(TimeProvider)) as TimeProvider), _sessionLeaseTimeout,
            _handler?.Invoke(services));
    }

    // Names are compared ordinally here; Core reports names that differ only in case.
    private CliAuthSettings Merge()
    {
        var merged = new CliAuthSettings();
        foreach (var source in _settingsSources)
        {
            var settings = source();
            if (settings.HostId is not null && merged.HostId is not null)
            {
                throw CliAuthException.InvalidOption(nameof(CliAuthSettings.HostId),
                    ConfigurationProblem.DuplicateHostId);
            }

            var position = 0;
            foreach (var name in settings.Profiles.Keys)
            {
                position++;
                if (merged.Profiles.ContainsKey(name))
                {
                    throw CliAuthException.InvalidOption(
                        $"{nameof(CliAuthSettings.Profiles)}:{ConfigurationProblem.Segment(name, position)}",
                        ConfigurationProblem.DuplicateProfile);
                }
            }

            merged.HostId ??= settings.HostId;
            foreach (var (name, profile) in settings.Profiles)
            {
                merged.Profiles.Add(name, profile);
            }
        }

        return merged;
    }
}
