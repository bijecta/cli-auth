namespace Bijecta.CliAuth.Core;

// Where the browser login callback listens. ProfileDefinition validates the values and supplies the defaults.
internal sealed class BrowserCallbackOptions
{
    // The only supported listener address for the initial browser flow.
    internal string Address => "127.0.0.1";

    // Zero requests an OS-assigned port.
    internal required int Port { get; init; }

    // The exact callback path, including a trailing slash.
    internal required string Path { get; init; }
}
