using System.Globalization;
using Bijecta.CliAuth.Core;
using Microsoft.Extensions.Configuration;

namespace Bijecta.CliAuth.Extensions;

// Binds a section to the Host's settings. Core validates values; this checks names and shapes. The binder's own messages
// quote configured values, so they are never read, kept or forwarded.
internal static class SettingsBinder
{
    internal static readonly string[] ListOptions =
    [
        nameof(CliAuthProfileSettings.Scopes), nameof(CliAuthProfileSettings.AllowedEndpointOrigins),
        nameof(CliAuthProfileSettings.AcrValues)
    ];

    internal static readonly string[] MapOptions = [nameof(CliAuthProfileSettings.AdditionalAuthorizationParameters)];

    // A blank value would otherwise count as unset and could drop a rule, such as a new login after MaxAgeSeconds.
    internal static readonly string[] NumberAndBooleanOptions =
    [
        nameof(CliAuthProfileSettings.CallbackPort), nameof(CliAuthProfileSettings.AllowLoopbackHttp),
        nameof(CliAuthProfileSettings.ExpiryMarginSeconds), nameof(CliAuthProfileSettings.RefreshAheadSeconds),
        nameof(CliAuthProfileSettings.MaxAgeSeconds)
    ];

    internal static CliAuthSettings Bind(IConfiguration section)
    {
        // Text beside options is ignored: a shell variable named like the section must not stop every command.
        if (section is IConfigurationSection own && !string.IsNullOrWhiteSpace(own.Value) && !own.GetChildren().Any())
        {
            throw CliAuthException.SectionNotAMap();
        }

        // Before binding, which would report the options of a list's entry as unknown.
        CheckNoLists(section);
        CliAuthSettings settings;
        try
        {
            settings = Strict(section);
        }
        catch (Exception)
        {
            throw Fault(section);
        }

        CheckShapes(section);
        return settings;
    }

    private static CliAuthSettings Strict(IConfiguration section) =>
        section.Get<CliAuthSettings>(options => options.ErrorOnUnknownConfiguration = true) ?? new CliAuthSettings();

    // Binds each entry on its own to find the one at fault. A null value is bound too: an unknown name fails without one,
    // while a known section or option is then simply unset.
    private static CliAuthException Fault(IConfiguration section)
    {
        foreach (var (key, value) in section.AsEnumerable(makePathsRelative: true))
        {
            try
            {
                Strict(new ConfigurationBuilder().AddInMemoryCollection([KeyValuePair.Create(key, value)])
                    .Build());
            }
            catch (Exception error)
            {
                // Only an unknown option fails without an inner exception.
                return CliAuthException.InvalidOption(PathOf(section, key),
                    error.InnerException is null ? ConfigurationProblem.UnknownOption : ConfigurationProblem.WrongType);
            }
        }

        return new CliAuthException(AuthErrorCode.InvalidConfiguration);
    }

    // A Profile option is "Profiles:<name>:<option>"; a Host option is the first segment alone.
    private static string PathOf(IConfiguration section, string key)
    {
        var names = key.Split(ConfigurationPath.KeyDelimiter);
        var length = names[0].Equals(nameof(CliAuthSettings.Profiles), StringComparison.OrdinalIgnoreCase)
            ? Math.Min(names.Length, 3)
            : 1;
        var segments = new string[length];
        var parent = section;
        for (var i = 0; i < length; i++)
        {
            segments[i] = ConfigurationProblem.Segment(names[i], Position(parent, names[i]));
            parent = parent.GetSection(names[i]);
        }

        return string.Join(ConfigurationPath.KeyDelimiter, segments);
    }

    // 1-based among the children of the same parent.
    private static int Position(IConfiguration parent, string name) =>
        parent.GetChildren().TakeWhile(child => !child.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Count() + 1;

    // A list always has an entry "0", so a child of that name shows a map written as a list. Code is not restricted.
    private static void CheckNoLists(IConfiguration section)
    {
        var profiles = section.GetSection(nameof(CliAuthSettings.Profiles));
        RequireNoIndex(profiles, nameof(CliAuthSettings.Profiles));
        var position = 0;
        foreach (var profile in profiles.GetChildren())
        {
            var path = ProfilePath(profile.Key, ++position);
            foreach (var option in profile.GetChildren())
            {
                if (MapOptions.Contains(option.Key, StringComparer.OrdinalIgnoreCase))
                {
                    RequireNoIndex(option, $"{path}:{option.Key}");
                }
            }
        }
    }

    private static void RequireNoIndex(IConfigurationSection map, string path)
    {
        if (map.GetChildren().Any(child => child.Key == "0"))
        {
            throw CliAuthException.InvalidOption(path, ConfigurationProblem.NotAMap);
        }
    }

    private static string ProfilePath(string name, int position) => string.Create(CultureInfo.InvariantCulture,
        $"{nameof(CliAuthSettings.Profiles)}:{ConfigurationProblem.Segment(name, position)}");

    // Strict mode drops a known option in the wrong shape without an error. Every key is a known option by now.
    private static void CheckShapes(IConfiguration section)
    {
        if (section.GetSection(nameof(CliAuthSettings.HostId)).GetChildren().Any())
        {
            throw CliAuthException.InvalidOption(nameof(CliAuthSettings.HostId), ConfigurationProblem.NotASingleValue);
        }

        var profiles = section.GetSection(nameof(CliAuthSettings.Profiles));
        RequireNoText(profiles, nameof(CliAuthSettings.Profiles));
        var position = 0;
        foreach (var profile in profiles.GetChildren())
        {
            var path = ProfilePath(profile.Key, ++position);
            RequireNoText(profile, path);
            foreach (var option in profile.GetChildren())
            {
                // A known option name, so safe to print.
                CheckShape(option, $"{path}:{option.Key}");
            }
        }
    }

    private static void RequireNoText(IConfigurationSection map, string path)
    {
        if (!string.IsNullOrWhiteSpace(map.Value))
        {
            throw CliAuthException.InvalidOption(path, ConfigurationProblem.NotAMap);
        }
    }

    private static bool IsIndex(string key) => key.Length > 0 && key.All(char.IsAsciiDigit);

    private static void CheckShape(IConfigurationSection option, string path)
    {
        var isList = ListOptions.Contains(option.Key, StringComparer.OrdinalIgnoreCase);
        var problem = isList ? ConfigurationProblem.NotAList : ConfigurationProblem.NotAMap;
        if (isList || MapOptions.Contains(option.Key, StringComparer.OrdinalIgnoreCase))
        {
            // An empty JSON list is a blank value, which is fine. Each entry must be a single value. A list has only
            // indexes: the binder would take the value of any other name and drop the name.
            if (!string.IsNullOrWhiteSpace(option.Value) ||
                option.GetChildren().Any(entry => entry.GetChildren().Any() || (isList && !IsIndex(entry.Key))))
            {
                throw CliAuthException.InvalidOption(path, problem);
            }
        }
        else if (option.GetChildren().Any())
        {
            throw CliAuthException.InvalidOption(path,
                option.Key.Equals(nameof(CliAuthProfileSettings.ClaimsRequest), StringComparison.OrdinalIgnoreCase)
                    ? ConfigurationProblem.ClaimsNotText
                    : ConfigurationProblem.NotASingleValue);
        }
        else if (option.Value is { } value && string.IsNullOrWhiteSpace(value) &&
            NumberAndBooleanOptions.Contains(option.Key, StringComparer.OrdinalIgnoreCase))
        {
            throw CliAuthException.InvalidOption(path, ConfigurationProblem.WrongType);
        }
    }
}
