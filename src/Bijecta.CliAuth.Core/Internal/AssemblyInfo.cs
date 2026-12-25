using System.Runtime.CompilerServices;

[assembly: InternalsVisibleTo("Bijecta.CliAuth.UnitTests")]

[assembly: InternalsVisibleTo("Bijecta.CliAuth.ProtocolTests")]

// Cross-process race tests drive the coordinator and store through their internal seams in a child process.
[assembly: InternalsVisibleTo("Bijecta.CliAuth.SessionProcess")]

// Extensions reports binding errors with Core's fixed messages; the two packages ship at the same version.
[assembly: InternalsVisibleTo("Bijecta.CliAuth.Extensions")]
