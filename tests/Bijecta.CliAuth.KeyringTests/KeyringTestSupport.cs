using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.KeyringTests;

// Shared internal types exist once per platform assembly, so this project names only public types.
internal static class KeyringTestSupport
{
    internal const string RequireKeyringVariable = "CLIAUTH_REQUIRE_KEYRING";

    /// <summary>Continues when the keyring is available; otherwise fails when CI requires one, else skips.</summary>
    internal static void RequireAvailable(ProtectedStoreAvailability availability) =>
        RequireAvailable(availability, Environment.GetEnvironmentVariable(RequireKeyringVariable) == "1");

    internal static void RequireAvailable(ProtectedStoreAvailability availability, bool keyringRequired)
    {
        if (availability == ProtectedStoreAvailability.Available) { return; }
        if (keyringRequired) { Assert.Fail($"A keyring is required ({RequireKeyringVariable}=1) but the probe reported {availability}."); }
        Assert.Skip($"No usable keyring on this machine: {availability}.");
    }
}
