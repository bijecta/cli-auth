namespace Bijecta.CliAuth.Extensions;

/// <summary>An API rejected the access token and asked for stronger authentication than the session provides.</summary>
public sealed class StepUpRequiredException : Exception
{
    /// <summary>Creates the exception for a profile and the challenge its API returned.</summary>
    public StepUpRequiredException(string profile, StepUpChallenge challenge)
        : base("The API requires stronger authentication; log in again with the requested requirements.")
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(challenge);
        Profile = profile;
        Challenge = challenge;
    }

    /// <summary>The profile whose token the API rejected.</summary>
    public string Profile { get; }

    /// <summary>The requirements to pass to a new login.</summary>
    public StepUpChallenge Challenge { get; }

    /// <summary>Formats the type and fixed message only; the claims request is never included.</summary>
    public override string ToString() => $"{nameof(StepUpRequiredException)}: {Message}";
}
