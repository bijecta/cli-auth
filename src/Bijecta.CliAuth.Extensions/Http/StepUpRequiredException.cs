namespace Bijecta.CliAuth.Extensions;

/// <summary>An API rejected the access token and asked for stronger authentication than the session provides.</summary>
public sealed class StepUpRequiredException : Exception
{
    /// <summary>Creates the exception for a profile and the challenge its API returned.</summary>
    /// <param name="profile">The profile name, or <see langword="null"/> when none was given.</param>
    /// <param name="challenge">The requirements the API asked for.</param>
    public StepUpRequiredException(string? profile, StepUpChallenge challenge)
        : base("The API requires stronger authentication; log in again with the requested requirements.")
    {
        ArgumentNullException.ThrowIfNull(challenge);
        Profile = profile;
        Challenge = challenge;
    }

    /// <summary>The profile whose token the API rejected; <see langword="null"/> when the handler was given no name,
    /// which a login call accepts as the only Profile.</summary>
    public string? Profile { get; }

    /// <summary>The requirements to pass to a new login; empty when the API named none, which still calls for a fresh login.</summary>
    public StepUpChallenge Challenge { get; }
}
