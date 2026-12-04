using System.Runtime.CompilerServices;

[assembly: InternalsVisibleTo("Bijecta.CliAuth.KeyringTests")]

// Cross-process race tests drive the coordinator and store through their internal seams in a child process.
[assembly: InternalsVisibleTo("Bijecta.CliAuth.SessionProcess")]
