using Microsoft.Playwright;

namespace Bijecta.CliAuth.TestSupport;

// Records what the page saw of the loopback callback so a failed "loopback callback" stage says whether the request was
// never sent, sent but unanswered, answered, or failed in the browser. It reports only the callback path, HTTP statuses,
// net:: error codes, and a page category: never hosts, ports, query strings, or page content.
internal sealed class CallbackTrace
{
    // How long a test browser waits, after the provider interaction, for the loopback callback page. The pages' 15-20 s
    // defaults suit single provider steps, but this wait covers the provider's final redirect, the receiver, and
    // rendering; a single slow step on a shared runner exceeded it twice. Core itself allows 180 s for a browser login.
    // It stays below the 90 s test timeouts so a real stall still fails with this trace rather than a bare timeout.
    internal const float CallbackWaitMilliseconds = 45_000;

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
        var location = "unknown page";
        try { location = Categorize(page.Url); } catch { }
        lock (_gate)
        {
            var events = _events.Count == 0 ? "no callback traffic" : string.Join(", ", _events);
            return $"{error.GetType().Name}; {location}; {events}";
        }
    }

    private string Categorize(string address) =>
        !Uri.TryCreate(address, UriKind.Absolute, out var url) ? "unknown page"
        : url.Scheme == "chrome-error" ? "browser error page"
        : url.Scheme == "about" ? "blank page"
        : IsCallback(url) ? "callback page"
        : "provider page";

    private bool IsCallback(Uri url) => url.IsLoopback && url.AbsolutePath.StartsWith(_path, StringComparison.Ordinal);

    private void Record(string address, string what)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var url) || !IsCallback(url))
        {
            return;
        }

        lock (_gate)
        {
            if (_events.Count < 20)
            {
                _events.Add($"{DateTimeOffset.UtcNow:HH:mm:ss.fff} callback {what}");
            }
        }
    }
}
