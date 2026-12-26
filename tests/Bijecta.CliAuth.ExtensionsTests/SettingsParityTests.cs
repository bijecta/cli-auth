using System.Reflection;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Extensions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Bijecta.CliAuth.ExtensionsTests;

public sealed class SettingsParityTests
{
    private const string Work = "Profiles:work:";

    // A change to the full definition, written once in code and once as configuration entries (null removes one).
    private sealed record Case(Action<CliAuthSettings> Code, Dictionary<string, string?> Configuration, string? Message);

    private static Case Option(Action<CliAuthProfileSettings> code, string key, string? value, string message) =>
        new(s => code(s.Profiles["work"]), new() { [Work + key] = value }, message);

    private static readonly Dictionary<string, Case> Cases = new()
    {
        ["full valid definition"] = new(_ => { }, [], null),
        ["HostId missing"] = new(s => s.HostId = null, new() { ["HostId"] = null }, "HostId is required."),
        ["Issuer missing"] = Option(p => p.Issuer = null, "Issuer", null, "Profiles:work:Issuer is required."),
        ["Issuer not a URL"] = Option(p => p.Issuer = "id", "Issuer", "id",
            "Profiles:work:Issuer must be an absolute HTTPS URL."),
        ["Issuer plain HTTP"] = Option(p => p.Issuer = "http://id.example.test", "Issuer", "http://id.example.test",
            "Profiles:work:Issuer must be an absolute HTTPS URL."),
        ["scope with a space"] = Option(p => p.Scopes = ["two words"], "Scopes:0", "two words",
            "Profiles:work:Scopes must contain only scope names without spaces, quotes or backslashes."),
        ["port 65536"] = Option(p => p.CallbackPort = 65536, "CallbackPort", "65536",
            "Profiles:work:CallbackPort must be between 0 and 65535."),
        ["margin 301"] = Option(p => p.ExpiryMarginSeconds = 301, "ExpiryMarginSeconds", "301",
            "Profiles:work:ExpiryMarginSeconds must be between 0 and 300."),
        ["refresh-ahead 59"] = Option(p => p.RefreshAheadSeconds = 59, "RefreshAheadSeconds", "59",
            "Profiles:work:RefreshAheadSeconds must be between ExpiryMarginSeconds and 1800."),
        ["max age -1"] = Option(p => p.MaxAgeSeconds = -1, "MaxAgeSeconds", "-1",
            "Profiles:work:MaxAgeSeconds must be between 0 and 2592000."),
        ["reserved parameter name"] = Option(p => p.AdditionalAuthorizationParameters!["client_id"] = "x",
            "AdditionalAuthorizationParameters:client_id", "x",
            "Profiles:work:AdditionalAuthorizationParameters must use URL-safe names that the library does not reserve, with non-blank values.")
    };

    public static TheoryData<string> CaseNames => [.. Cases.Keys];

    private static CliAuthSettings Full()
    {
        var settings = new CliAuthSettings { HostId = "example.app" };
        settings.Profiles["work"] = new()
        {
            Issuer = "https://id.example.test",
            ClientId = "client",
            Scopes = ["api.read"],
            CallbackPort = 43823,
            CallbackPath = "/done/",
            AllowLoopbackHttp = false,
            AllowedEndpointOrigins = ["https://cdn.example.test"],
            ExpiryMarginSeconds = 60,
            RefreshAheadSeconds = 600,
            AccessTokenEnvironmentVariable = "MY_TOKEN",
            AcrValues = ["mfa"],
            MaxAgeSeconds = 300,
            ClaimsRequest = "{\"id_token\":{\"acr\":null}}",
            AdditionalAuthorizationParameters = new() { ["audience"] = "api" }
        };
        return settings;
    }

    private static Dictionary<string, string?> FullConfiguration() => new()
    {
        ["HostId"] = "example.app",
        [Work + "Issuer"] = "https://id.example.test",
        [Work + "ClientId"] = "client",
        [Work + "Scopes:0"] = "api.read",
        [Work + "CallbackPort"] = "43823",
        [Work + "CallbackPath"] = "/done/",
        [Work + "AllowLoopbackHttp"] = "false",
        [Work + "AllowedEndpointOrigins:0"] = "https://cdn.example.test",
        [Work + "ExpiryMarginSeconds"] = "60",
        [Work + "RefreshAheadSeconds"] = "600",
        [Work + "AccessTokenEnvironmentVariable"] = "MY_TOKEN",
        [Work + "AcrValues:0"] = "mfa",
        [Work + "MaxAgeSeconds"] = "300",
        [Work + "ClaimsRequest"] = "{\"id_token\":{\"acr\":null}}",
        [Work + "AdditionalAuthorizationParameters:audience"] = "api"
    };

    private static string? Outcome(Action<CliAuthBuilder> configure)
    {
        using var provider = new ServiceCollection()
            .AddCliAuth(b =>
            {
                b.RequirePersistence(PersistenceMode.MemoryOnly).UseTokenStore(new MemoryTokenStore());
                configure(b);
            })
            .BuildServiceProvider();
        try
        {
            provider.GetRequiredService<ICliAuthenticator>();
            return null;
        }
        catch (CliAuthException error)
        {
            return error.Message;
        }
    }

    [Theory]
    [MemberData(nameof(CaseNames))]
    public void CodeAndConfigurationGiveTheSameResult(string name)
    {
        var (code, changes, message) = Cases[name];
        var settings = Full();
        code(settings);
        var entries = FullConfiguration();
        foreach (var (key, value) in changes)
        {
            if (value is null)
            {
                Assert.True(entries.Remove(key));
            }
            else
            {
                entries[key] = value;
            }
        }

        var section = new ConfigurationBuilder().AddInMemoryCollection(entries).Build();

        Assert.Equal(message, Outcome(b => b.AddSettings(settings)));
        Assert.Equal(message, Outcome(b => b.AddSettings(section)));
    }

    [Fact]
    public void EveryAuthenticatorOptionIsOnTheBuilder()
    {
        var builderMethods = new Dictionary<string, string>
        {
            ["settings"] = nameof(CliAuthBuilder.AddSettings),
            ["tokenStore"] = nameof(CliAuthBuilder.UseTokenStore),
            ["requiredPersistence"] = nameof(CliAuthBuilder.RequirePersistence),
            ["sessionLocks"] = nameof(CliAuthBuilder.UseSessionLocks),
            ["browser"] = nameof(CliAuthBuilder.UseBrowser),
            ["timeProvider"] = nameof(CliAuthBuilder.UseTimeProvider),
            ["sessionLeaseTimeout"] = nameof(CliAuthBuilder.UseSessionLeaseTimeout),
            ["httpMessageHandler"] = nameof(CliAuthBuilder.UseHttpMessageHandler)
        };
        var constructor = Assert.Single(typeof(CliAuthenticator).GetConstructors());
        var methods = typeof(CliAuthBuilder).GetMethods(BindingFlags.Public | BindingFlags.Instance)
            .Select(m => m.Name).ToHashSet();

        foreach (var parameter in constructor.GetParameters())
        {
            Assert.True(builderMethods.TryGetValue(parameter.Name!, out var method), parameter.Name);
            Assert.Contains(method, methods);
        }
    }

    [Fact]
    public void ListMapNumberAndBooleanOptionsAreTheOnesTheBinderChecks()
    {
        var properties = typeof(CliAuthProfileSettings).GetProperties();

        Assert.Equal(
            properties.Where(p => p.PropertyType.IsValueType).Select(p => p.Name).Order(StringComparer.Ordinal),
            SettingsBinder.NumberAndBooleanOptions.Order(StringComparer.Ordinal));

        Assert.Equal(
            properties.Where(p => p.PropertyType.IsArray).Select(p => p.Name).Order(StringComparer.Ordinal),
            SettingsBinder.ListOptions.Order(StringComparer.Ordinal));
        Assert.Equal(
            properties.Where(p => p.PropertyType.IsGenericType
                    && p.PropertyType.GetGenericTypeDefinition() == typeof(Dictionary<,>))
                .Select(p => p.Name).Order(StringComparer.Ordinal),
            SettingsBinder.MapOptions.Order(StringComparer.Ordinal));
    }
}
