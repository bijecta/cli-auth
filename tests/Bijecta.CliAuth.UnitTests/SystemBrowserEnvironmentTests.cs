using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.UnitTests;

public sealed class SystemBrowserEnvironmentTests
{
    private static BrowserEnvironmentCheck Check(BrowserHostPlatform platform, Dictionary<string, string?>? variables = null,
        params string[] files)
    {
        variables ??= [];
        return SystemBrowserEnvironment.Evaluate(platform, name => variables.GetValueOrDefault(name), files.Contains);
    }

    public static TheoryData<string, string> SshVariables()
    {
        var data = new TheoryData<string, string>();
        foreach (var platform in Enum.GetValues<BrowserHostPlatform>())
        {
            foreach (var name in new[] { "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY" }) { data.Add(platform.ToString(), name); }
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(SshVariables))]
    public void SshVariablesMeanRemoteSession(string platform, string name) =>
        Assert.Equal(BrowserEnvironmentReason.RemoteSession,
            Check(Enum.Parse<BrowserHostPlatform>(platform), new() { [name] = "1 2 3 4", ["DISPLAY"] = ":0" }).Reason);

    [Theory]
    [InlineData("Windows")]
    [InlineData("MacOS")]
    public void WindowsAndMacOSWithoutSshAreAvailable(string platform) =>
        Assert.Equal(BrowserEnvironmentReason.Available, Check(Enum.Parse<BrowserHostPlatform>(platform)).Reason);

    [Fact]
    public void LinuxWithoutDisplayIsNoDisplay() =>
        Assert.Equal(BrowserEnvironmentReason.NoDisplay, Check(BrowserHostPlatform.Linux).Reason);

    [Theory]
    [InlineData("/.dockerenv", null)]
    [InlineData("/run/.containerenv", null)]
    [InlineData(null, "podman")]
    public void LinuxContainerWithoutDisplayIsContainer(string? file, string? container)
    {
        var variables = new Dictionary<string, string?> { ["container"] = container };
        var files = file is null ? [] : new[] { file };
        Assert.Equal(BrowserEnvironmentReason.Container, Check(BrowserHostPlatform.Linux, variables, files).Reason);
    }

    [Fact]
    public void ContainerWithDisplayIsAvailable() =>
        Assert.Equal(BrowserEnvironmentReason.Available,
            Check(BrowserHostPlatform.Linux, new() { ["DISPLAY"] = ":0" }, "/.dockerenv").Reason);

    [Fact]
    public void WaylandOnlyCountsAsDisplay() =>
        Assert.Equal(BrowserEnvironmentReason.Available,
            Check(BrowserHostPlatform.Linux, new() { ["WAYLAND_DISPLAY"] = "wayland-0" }).Reason);

    [Fact]
    public void OtherUnixIgnoresContainerMarkers() =>
        Assert.Equal(BrowserEnvironmentReason.NoDisplay,
            Check(BrowserHostPlatform.OtherUnix, new() { ["container"] = "podman" }, "/.dockerenv").Reason);

    [Fact]
    public void EmptyVariablesCountAsUnset()
    {
        Assert.Equal(BrowserEnvironmentReason.Available, Check(BrowserHostPlatform.MacOS, new() { ["SSH_TTY"] = "" }).Reason);
        Assert.Equal(BrowserEnvironmentReason.NoDisplay, Check(BrowserHostPlatform.Linux, new() { ["DISPLAY"] = "" }).Reason);
    }

    [Theory]
    [InlineData(BrowserEnvironmentReason.Available, true)]
    [InlineData(BrowserEnvironmentReason.RemoteSession, false)]
    [InlineData(BrowserEnvironmentReason.NoDisplay, false)]
    [InlineData(BrowserEnvironmentReason.Container, false)]
    public void IsLikelyAvailableMatchesReason(BrowserEnvironmentReason reason, bool expected)
    {
        var check = new BrowserEnvironmentCheck(reason);
        Assert.Equal(expected, check.IsLikelyAvailable);
        Assert.Equal(reason.ToString(), check.ToString());
    }

    [Fact]
    public void PublicEntryPointDoesNotThrow() =>
        Assert.True(Enum.IsDefined(SystemBrowserEnvironment.IsLikelyAvailable().Reason));
}
