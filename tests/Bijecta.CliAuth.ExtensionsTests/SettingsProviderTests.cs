using System.Text;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Extensions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Bijecta.CliAuth.ExtensionsTests;

// The other tests use in-memory entries. These read through the providers a Host uses, which shape the keys.
public sealed class SettingsProviderTests
{
    // The main sample of docs/usage/http-and-di.md.
    private const string Sample = """
        {
          "Auth": {
            "HostId": "example.my-cli",
            "Profiles": {
              "work": {
                "Issuer": "https://id.example.test",
                "ClientId": "my-cli",
                "Scopes": ["api.read", "offline_access"],
                "AdditionalAuthorizationParameters": { "audience": "https://api.example.test" }
              }
            }
          }
        }
        """;

    private static IConfiguration Section(string json, params (string Name, string Value)[] variables)
    {
        // A prefix of its own keeps tests that run in parallel apart.
        var prefix = $"CLIAUTH_{Guid.NewGuid():N}_";
        try
        {
            foreach (var (name, value) in variables)
            {
                Environment.SetEnvironmentVariable(prefix + name, value);
            }

            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
            return new ConfigurationBuilder()
                .AddJsonStream(stream)
                .AddEnvironmentVariables(prefix)
                .Build()
                .GetRequiredSection("Auth");
        }
        finally
        {
            foreach (var (name, _) in variables)
            {
                Environment.SetEnvironmentVariable(prefix + name, null);
            }
        }
    }

    private static string Work(string options) =>
        $$"""
        { "Auth": { "HostId": "example.my-cli", "Profiles": { "work": {
          "Issuer": "https://id.example.test", "ClientId": "my-cli", {{options}} } } } }
        """;

    private static void Resolve(IConfiguration section)
    {
        using var provider = new ServiceCollection()
            .AddCliAuth(b => b.RequirePersistence(PersistenceMode.MemoryOnly)
                .UseTokenStore(new MemoryTokenStore())
                .AddSettings(section))
            .BuildServiceProvider();
        provider.GetRequiredService<ICliAuthenticator>();
    }

    private static void AssertFails(string message, IConfiguration section) =>
        Assert.Equal(message, Assert.Throws<CliAuthException>(() => Resolve(section)).Message);

    [Fact]
    public void TheSampleFromTheDocsIsAccepted()
    {
        var section = Section(Sample);

        Resolve(section);
        var settings = SettingsBinder.Bind(section);
        Assert.Equal("example.my-cli", settings.HostId);
        var work = settings.Profiles["work"];
        Assert.Equal("https://id.example.test", work.Issuer);
        Assert.Equal("my-cli", work.ClientId);
        Assert.Equal(["api.read", "offline_access"], work.Scopes!);
        Assert.Equal("https://api.example.test", work.AdditionalAuthorizationParameters["audience"]);
    }

    [Fact]
    public void AMapWrittenAsAListIsReported() =>
        AssertFails("Profiles:work:AdditionalAuthorizationParameters must be a map of names to values.",
            Section(Work("""
                "AdditionalAuthorizationParameters": ["audience=x"]
                """)));

    [Fact]
    public void ProfilesWrittenAsAListAreReported() =>
        AssertFails("Profiles must be a map of names to values.", Section("""
            { "Auth": { "HostId": "example.my-cli", "Profiles": [
              { "Name": "work", "Issuer": "https://id.example.test", "ClientId": "my-cli" } ] } }
            """));

    [Theory]
    [InlineData("\"MaxAgeSeconds\": \"\"", "MaxAgeSeconds")]
    [InlineData("\"CallbackPort\": []", "CallbackPort")]
    [InlineData("\"AllowLoopbackHttp\": \" \"", "AllowLoopbackHttp")]
    public void ABlankNumberOrBooleanIsReported(string option, string name) =>
        AssertFails($"Profiles:work:{name} has a value of the wrong type.", Section(Work(option)));

    [Theory]
    [InlineData("\"MaxAgeSeconds\": null")]
    [InlineData("\"Scopes\": []")]
    [InlineData("\"AdditionalAuthorizationParameters\": {}")]
    [InlineData("\"AdditionalAuthorizationParameters\": []")]
    public void ANullValueAndABlankListOrMapAreAccepted(string option) => Resolve(Section(Work(option)));

    [Fact]
    public void AnUppercaseVariableNameOverridesAnOption()
    {
        var settings = SettingsBinder.Bind(Section(Sample, ("AUTH__PROFILES__WORK__CLIENTID", "other")));

        Assert.Equal("other", Assert.Single(settings.Profiles).Value.ClientId);
    }

    // A shell variable named like the section gives it a text value beside its options.
    [Fact]
    public void ATextValueBesideTheOptionsIsIgnored()
    {
        var section = Section(Sample, ("AUTH", "x"));

        Resolve(section);
        var settings = SettingsBinder.Bind(section);
        Assert.Equal("example.my-cli", settings.HostId);
        Assert.Equal("my-cli", settings.Profiles["work"].ClientId);
    }

    // Lists merge by index, so a later provider cannot shorten one. The docs say so.
    [Fact]
    public void ALaterProviderOverridesOnlyTheListEntriesItSets()
    {
        var settings = SettingsBinder.Bind(Section(Sample, ("Auth__Profiles__work__Scopes__0", "admin")));

        Assert.Equal(["admin", "offline_access"], settings.Profiles["work"].Scopes!);
    }

    [Fact]
    public void NamesKeepTheSpellingOfTheLastProvider()
    {
        var settings = SettingsBinder.Bind(Section(Sample,
            ("AUTH__PROFILES__WORK__ADDITIONALAUTHORIZATIONPARAMETERS__AUDIENCE", "other")));

        // The Profile name too, which is harmless there: Profile names ignore case.
        var (name, profile) = Assert.Single(settings.Profiles);
        Assert.Equal("WORK", name);
        var parameter = Assert.Single(profile.AdditionalAuthorizationParameters);
        Assert.Equal("AUDIENCE", parameter.Key);
        Assert.Equal("other", parameter.Value);
    }
}
