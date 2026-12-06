namespace Bijecta.CliAuth.Core;

// What the provider reported about how the user authenticated (OIDC Core 2): acr and amr as sent, auth_time as a
// timestamp, and the acr values the login was required to match (empty when it requested none).
internal sealed record AuthenticationContext(string? Acr, IReadOnlyList<string> Amr, DateTimeOffset? AuthTime,
    IReadOnlyList<string> AcceptedAcrValues)
{
    internal static AuthenticationContext Unknown { get; } = new(null, [], null, []);

    public override string ToString() => "AuthenticationContext (redacted)";
}
