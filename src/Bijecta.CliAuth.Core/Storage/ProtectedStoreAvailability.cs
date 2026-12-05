namespace Bijecta.CliAuth.Core;

/// <summary>Whether a platform's protected store can be used right now, as reported by its availability probe.</summary>
/// <remarks>The numeric values are stable: hosts may log or compare them.</remarks>
public enum ProtectedStoreAvailability
{
    /// <summary>The platform's key protection works for the current user.</summary>
    Available = 0,

    /// <summary>
    /// A required library or service, such as libsecret or a Secret Service provider, is not installed, or the store's
    /// OS is not the current one.
    /// </summary>
    ServiceMissing = 1,

    /// <summary>There is no usable session, such as no session bus or no user keychain.</summary>
    NoSession = 2,

    /// <summary>The keyring or keychain exists but is locked, and the probe never prompts to unlock it.</summary>
    Locked = 3,

    /// <summary>The platform service refused the request.</summary>
    Refused = 4,
}
