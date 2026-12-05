using Microsoft.Playwright;

namespace Bijecta.CliAuth.TestSupport;

// Records what the page saw of the loopback callback, without query strings, so a failed "loopback callback" stage
// says whether the request was sent, answered, or failed in the browser. Only paths, statuses, and net:: codes.
internal sealed class CallbackTrace
{
    private readonly object _gate = new();
    private readonly List<string> _events = [];
    private readonly string _path;

    internal CallbackTrace(IPage page, string callbackPath = "/callback/")
    {
        _path = callbackPath;
        page.Request += (_, request) => Record(request.Url, "sent");
        page.Response += (_, response) => Record(response.Url, $"status {response.Status}");
        page.RequestFailed += (_, request) => Record(request.Url, $"failed {request.Failure}");
    }

    internal string Describe(IPage page, Exception error)
    {
        string location;
        try { location = Uri.TryCreate(page.Url, UriKind.Absolute, out var url) ? $"{url.Scheme}://{url.Authority}{url.AbsolutePath}" : "unknown"; }
        catch { location = "unknown"; }
        lock (_gate)
        {
            var events = _events.Count == 0 ? "no callback traffic" : string.Join(", ", _events);
            return $"{error.GetType().Name}; page at {location}; {events}";
        }
    }

    private void Record(string address, string what)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var url) || !url.IsLoopback ||
            !url.AbsolutePath.StartsWith(_path, StringComparison.Ordinal))
        {
            return;
        }

        lock (_gate)
        {
            if (_events.Count < 20)
            {
                _events.Add($"{DateTimeOffset.UtcNow:HH:mm:ss.fff} {url.AbsolutePath} {what}");
            }
        }
    }
}
