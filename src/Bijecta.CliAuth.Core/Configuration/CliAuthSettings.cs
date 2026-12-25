namespace Bijecta.CliAuth.Core;

/// <summary>The Host's definition of itself and its Profiles.</summary>
/// <remarks>
/// An authenticator validates and copies the settings when it is built; later changes have no effect. A validation error
/// names the option in <see cref="CliAuthException.ConfigurationPath"/> and never repeats its value.
/// </remarks>
public sealed class CliAuthSettings
{
    /// <summary>
    /// The Host's fixed, non-secret identifier, which keeps its Sessions apart from other Hosts' Sessions in the same
    /// store. Required: non-blank text without control characters. It is part of the session key.
    /// </summary>
    public string? HostId { get; set; }

    /// <summary>
    /// The Profiles by name; at least one is required. A name is non-blank text without control characters, and case is
    /// ignored: two names that differ only in case are reported as a duplicate.
    /// </summary>
    public IDictionary<string, CliAuthProfileSettings> Profiles { get; } =
        new Dictionary<string, CliAuthProfileSettings>(StringComparer.Ordinal);
}
