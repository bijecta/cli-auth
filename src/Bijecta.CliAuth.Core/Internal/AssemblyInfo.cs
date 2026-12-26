using System.Runtime.CompilerServices;

[assembly: InternalsVisibleTo("Bijecta.CliAuth.UnitTests")]

[assembly: InternalsVisibleTo("Bijecta.CliAuth.ProtocolTests")]

// Cross-process race tests drive the coordinator and store through their internal seams in a child process.
[assembly: InternalsVisibleTo("Bijecta.CliAuth.SessionProcess")]

// Extensions reports binding errors with Core's fixed messages; the two packages ship at the same version.
[assembly: InternalsVisibleTo("Bijecta.CliAuth.Extensions")]

// These tests read the Session key of the settings they use, to inspect the stored record.
[assembly: InternalsVisibleTo("Bijecta.CliAuth.ProcessTests")]

[assembly: InternalsVisibleTo("Bijecta.CliAuth.KeycloakTests")]

[assembly: InternalsVisibleTo("Bijecta.CliAuth.ProviderTests")]
