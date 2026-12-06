namespace Bijecta.CliAuth.Core;

/// <summary>Where an <see cref="AccessToken"/> came from.</summary>
public enum AccessTokenSource
{
    /// <summary>A token from a stored (or memory-only) session; its expiry is always known.</summary>
    Stored,
    /// <summary>A token supplied through the profile's environment variable; its expiry and scopes are unknown.</summary>
    Environment,
}
