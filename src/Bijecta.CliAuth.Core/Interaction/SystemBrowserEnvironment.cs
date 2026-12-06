namespace Bijecta.CliAuth.Core;

/// <summary>Why <see cref="SystemBrowserEnvironment"/> considers a system browser likely usable or not.</summary>
public enum BrowserEnvironmentReason
{
    /// <summary>Nothing suggests that a browser cannot be opened.</summary>
    Available,

    /// <summary>The process runs in an SSH session, so a local browser would not be the user's.</summary>
    RemoteSession,

    /// <summary>A Linux or Unix session without <c>DISPLAY</c> or <c>WAYLAND_DISPLAY</c>.</summary>
    NoDisplay,

    /// <summary>A Linux container without a display.</summary>
    Container
}

/// <summary>The advisory result of <see cref="SystemBrowserEnvironment.IsLikelyAvailable"/>.</summary>
public sealed class BrowserEnvironmentCheck
{
    internal BrowserEnvironmentCheck(BrowserEnvironmentReason reason) => Reason = reason;

    /// <summary>The heuristic's reason; <see cref="BrowserEnvironmentReason.Available"/> when a browser is likely usable.</summary>
    public BrowserEnvironmentReason Reason { get; }

    /// <summary>True when <see cref="Reason"/> is <see cref="BrowserEnvironmentReason.Available"/>.</summary>
    public bool IsLikelyAvailable => Reason == BrowserEnvironmentReason.Available;

    /// <summary>Returns the reason's name.</summary>
    public override string ToString() => Reason.ToString();
}

internal enum BrowserHostPlatform { Windows, MacOS, Linux, OtherUnix }

/// <summary>
/// A heuristic check that a system browser can probably be opened here. It is advisory: it never changes
/// <c>LoginAsync</c>, and the host decides which flow to use. It reads environment variables and, on Linux, checks
/// two container marker files; it performs no other I/O.
/// </summary>
public static class SystemBrowserEnvironment
{
    /// <summary>Evaluates the current process environment. The result is a hint, not a guarantee.</summary>
    public static BrowserEnvironmentCheck IsLikelyAvailable()
    {
        var platform = OperatingSystem.IsWindows() ? BrowserHostPlatform.Windows
            : OperatingSystem.IsMacOS() ? BrowserHostPlatform.MacOS
            : OperatingSystem.IsLinux() ? BrowserHostPlatform.Linux
            : BrowserHostPlatform.OtherUnix;
        return Evaluate(platform, Environment.GetEnvironmentVariable, File.Exists);
    }

    internal static BrowserEnvironmentCheck Evaluate(
        BrowserHostPlatform platform, Func<string, string?> variable, Func<string, bool> fileExists)
    {
        bool IsSet(string name) => !string.IsNullOrEmpty(variable(name));

        if (IsSet("SSH_CONNECTION") || IsSet("SSH_CLIENT") || IsSet("SSH_TTY"))
        {
            return new(BrowserEnvironmentReason.RemoteSession);
        }
        if (platform is BrowserHostPlatform.Windows or BrowserHostPlatform.MacOS)
        {
            return new(BrowserEnvironmentReason.Available);
        }
        if (!IsSet("DISPLAY") && !IsSet("WAYLAND_DISPLAY"))
        {
            var container = platform == BrowserHostPlatform.Linux
                && (fileExists("/.dockerenv") || fileExists("/run/.containerenv") || IsSet("container"));
            return new(container ? BrowserEnvironmentReason.Container : BrowserEnvironmentReason.NoDisplay);
        }
        return new(BrowserEnvironmentReason.Available);
    }
}
