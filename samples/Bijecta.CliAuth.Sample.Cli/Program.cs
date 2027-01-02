using System.CommandLine;
using System.Net;
using System.Net.Http;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Sample.Cli;
using Bijecta.CliAuth.Storage.File;
using Bijecta.CliAuth.Storage.Protected;

const string TokenVariable = "BIJECTA_SAMPLE_TOKEN";

var root = new RootCommand("Bijecta.CliAuth development sample. Storage is explicitly selected: process memory for demo; for the persistent commands, the OS-protected store by default or plaintext files with --storage plaintext.");
var issuer = new Option<string>("--issuer") { Required = true, Description = "Exact OIDC issuer." };
var clientId = new Option<string>("--client-id") { Required = true, Description = "Registered native public client ID." };
var scopes = new Option<string[]>("--scope") { Description = "Repeat for each requested scope; openid is always included." };
var port = new Option<int>("--callback-port") { Description = "Registered loopback port; default 0 selects a dynamic port." };
var allowHttp = new Option<bool>("--allow-loopback-http") { Description = "Allow HTTP for an IP-literal loopback development issuer only." };
var flow = new Option<string>("--flow")
{
    Description = "Login flow: browser or device. Without it, the sample opens a browser unless the environment suggests none is usable (SSH, no display), then uses device login."
};
// Any other value is a parse error before a command runs.
flow.AcceptOnlyFromAmong("browser", "device");
var storageDir = new Option<string>("--storage-dir")
{
    Required = true,
    Description = "Absolute directory for session files (encrypted with --storage protected, unencrypted with --storage plaintext)."
};
var storage = new Option<string>("--storage")
{
    DefaultValueFactory = _ => "protected",
    Description = "Session storage: protected (default; Windows DPAPI, macOS Keychain, or Linux Secret Service key) or plaintext (unencrypted files)."
};
// Any other value is a parse error before a command runs.
storage.AcceptOnlyFromAmong("protected", "plaintext");
var proxy = new Option<string>("--proxy") { Description = "Absolute http or https proxy URL for discovery, login, refresh, and revocation requests. Omit to connect directly." };
var profiles = new Option<string[]>("--profile")
{
    DefaultValueFactory = _ => ["default"],
    Description = "Profile name; repeat to list several profiles sharing the issuer and client."
};

// Every command that reads a stored session must describe the same profile: the session key covers it.
CliAuthSettings Settings(ParseResult parse, string[] names, bool environment = false)
{
    var settings = new CliAuthSettings { HostId = "bijecta-sample" };
    foreach (var name in names)
    {
        var profile = new CliAuthProfileSettings
        {
            Issuer = parse.GetValue(issuer),
            ClientId = parse.GetValue(clientId),
            Scopes = parse.GetValue(scopes),
            CallbackPort = parse.GetValue(port),
            AllowLoopbackHttp = parse.GetValue(allowHttp),
            // The library supports a different environment variable per profile; the sample uses one for all of them.
            AccessTokenEnvironmentVariable = environment ? TokenVariable : null
        };
        // A repeated --profile is a mistake, not a second definition that replaces the first.
        if (!settings.Profiles.TryAdd(name, profile)) { throw new CliAuthException(AuthErrorCode.InvalidConfiguration); }
    }
    return settings;
}

// A proxy goes in as a host-owned innermost transport; Core keeps its own deadlines, size bounds, origin checks, and
// no-redirect policy. The sample disposes the handler when the process ends.
SocketsHttpHandler? ProxyHandler(ParseResult parse)
{
    var value = parse.GetValue(proxy);
    if (value is null) { return null; }
    // Secrets are never command-line options: a proxy URL with user info is rejected. A host that needs proxy
    // authentication sets WebProxy.Credentials from a secure source.
    if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || uri.UserInfo.Length != 0)
    {
        throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
    }
    return new SocketsHttpHandler { Proxy = new WebProxy(uri), UseProxy = true, AllowAutoRedirect = false, UseCookies = false };
}

// An explicit --flow always wins. Without it the advisory check decides, and the reason is reported.
string ChooseFlow(ParseResult parse)
{
    if (parse.GetValue(flow) is { } chosen) { return chosen; }
    var check = SystemBrowserEnvironment.IsLikelyAvailable();
    if (check.IsLikelyAvailable) { return "browser"; }
    Console.Error.WriteLine($"No browser is likely usable here; using device login ({check.Reason}). Pass --flow browser to override.");
    return "device";
}

LoginOptions Options(ParseResult parse) => ChooseFlow(parse) switch
{
    "browser" => new LoginOptions(),
    "device" => new LoginOptions(LoginFlow.Device, (prompt, ct) =>
    {
        ct.ThrowIfCancellationRequested();
        Console.WriteLine($"Open {prompt.VerificationUri}");
        Console.WriteLine($"Enter code: {prompt.UserCode}");
        Console.WriteLine($"Waiting for authorization (expires {prompt.ExpiresAtUtc:u})...");
        return Task.CompletedTask;
    }),
    _ => throw new CliAuthException(AuthErrorCode.InvalidConfiguration) // Unreachable: the parser rejects others.
};

// Explicit selection on both sides: the authenticator requires the persistence mode and the store declares it. The
// sample asks for the current OS's protected store explicitly; the library never does so on its own, and nothing falls
// back to plaintext.
(CliAuthenticator Auth, string Profile, SocketsHttpHandler? Handler) Persistent(ParseResult parse, bool single = true)
{
    var names = parse.GetValue(profiles)!;
    if (single && names.Length != 1) { throw new CliAuthException(AuthErrorCode.InvalidConfiguration); }
    var directory = parse.GetValue(storageDir)!;
    var (persistence, store) = parse.GetValue(storage) switch
    {
        "protected" => (PersistenceMode.Protected, ProtectedTokenStore.ForCurrentPlatform(directory)),
        "plaintext" => (PersistenceMode.Plaintext, (ITokenStore)new FileTokenStore(directory)),
        _ => throw new CliAuthException(AuthErrorCode.InvalidConfiguration) // Unreachable: the parser rejects others.
    };
    var settings = Settings(parse, names, environment: true);
    var handler = ProxyHandler(parse);
    try
    {
        return (new CliAuthenticator(settings, store, persistence, httpMessageHandler: handler), names[0], handler);
    }
    catch
    {
        handler?.Dispose();
        throw;
    }
}

// The environment token overrides the stored session for token and status; login and logout still work on the store,
// so they warn when the override would hide the result.
void WarnIfEnvironmentToken()
{
    if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(TokenVariable)))
    {
        Console.Error.WriteLine($"Warning: {TokenVariable} is set and overrides the stored session for token and status.");
    }
}

bool Plaintext(ParseResult parse) => parse.GetValue(storage) == "plaintext";

void Add(Command command, params Option[] options)
{
    foreach (var option in options) { command.Options.Add(option); }
    root.Subcommands.Add(command);
}

var demo = new Command("demo", "Browser or device login, cached token acquisition, status, and local logout in one process.");
Add(demo, flow, issuer, clientId, scopes, port, allowHttp, proxy);
demo.SetAction((parse, cancellationToken) => Run(async () =>
{
    using var handler = ProxyHandler(parse);
    var auth = new CliAuthenticator(Settings(parse, ["demo"]), new MemoryTokenStore(), PersistenceMode.MemoryOnly,
        httpMessageHandler: handler);
    var options = Options(parse);
    Console.WriteLine("This session exists only for this process.");
    if (options.Flow == LoginFlow.Browser) { Console.WriteLine("Opening your browser."); }
    var login = await auth.LoginAsync("demo", options, cancellationToken);

    SampleOutput.Print(new(Action: "login", Persistence: login.Persistence, ExpiresAtUtc: login.ExpiresAtUtc, GrantedScopes: login.GrantedScopes));
    var token = await auth.GetAccessTokenAsync("demo", cancellationToken);
    SampleOutput.Print(new(Action: "acquire", ExpiresAtUtc: token.ExpiresAtUtc, GrantedScopes: token.GrantedScopes));
    var status = await auth.GetStatusAsync("demo", cancellationToken);
    SampleOutput.Print(new(Action: "status", Kind: status.Kind));
    var logout = await auth.LogoutAsync("demo", new LogoutOptions(), cancellationToken);
    SampleOutput.Print(new(Action: "logout", LocalSessionRemoved: logout.LocalSessionRemoved, RevocationOutcome: logout.RevocationOutcome));
    Console.WriteLine("Local session removed. Your provider's browser session may still be active.");
    return 0;
}, cancellationToken));

var login = new Command("login", "Log in and persist the session for later commands, in protected storage unless --storage plaintext is given.");
Add(login, flow, storage, storageDir, profiles, issuer, clientId, scopes, port, allowHttp, proxy);
login.SetAction((parse, cancellationToken) => Run(async () =>
{
    var (auth, profile, handler) = Persistent(parse);
    using var _ = handler;
    var options = Options(parse);
    WarnIfEnvironmentToken();
    if (Plaintext(parse)) { Console.WriteLine("Warning: tokens will be stored unencrypted in the storage directory."); }
    if (options.Flow == LoginFlow.Browser) { Console.WriteLine("Opening your browser."); }
    var result = await auth.LoginAsync(profile, options, cancellationToken);
    SampleOutput.Print(new(Action: "login", Profile: profile, Persistence: result.Persistence, Subject: result.Subject,
        ExpiresAtUtc: result.ExpiresAtUtc, GrantedScopes: result.GrantedScopes));
    return 0;
}, cancellationToken));

var status = new Command("status", "Show one profile's stored session without network access.");
Add(status, storage, storageDir, profiles, issuer, clientId, scopes, port, allowHttp, proxy);
status.SetAction((parse, cancellationToken) => Run(async () =>
{
    var (auth, profile, handler) = Persistent(parse);
    using var _ = handler;
    var result = await auth.GetStatusAsync(profile, cancellationToken);
    SampleOutput.Print(new(Action: "status", Profile: profile, Status: StatusOutput.From(result)));
    return 0;
}, cancellationToken));

var print = new Option<bool>("--print") { Description = "Write only the raw access token and a newline to stdout, for scripts; the expiry and scopes go to stderr." };
var token = new Command("token", $"Acquire an access token, refreshing it silently when near expiry; prints its expiry and scopes, never the token unless --print is given (token to stdout, details to stderr). {TokenVariable}, when set, is used instead of the stored session.");
Add(token, print, storage, storageDir, profiles, issuer, clientId, scopes, port, allowHttp, proxy);
token.SetAction((parse, cancellationToken) => Run(async () =>
{
    var (auth, profile, handler) = Persistent(parse);
    using var _ = handler;
    var result = await auth.GetAccessTokenAsync(profile, cancellationToken);
    var output = new SampleOutput(Action: "token", Profile: profile, ExpiresAtUtc: result.ExpiresAtUtc,
        GrantedScopes: result.GrantedScopes, Source: result.Source);
    if (parse.GetValue(print))
    {
        // Only the token and a newline on stdout (not WriteLine: no CRLF on Windows); everything else on stderr.
        Console.Out.Write(result.Value + "\n");
        Console.Out.Flush();
        SampleOutput.Print(output, Console.Error);
    }
    else
    {
        SampleOutput.Print(output);
    }
    return 0;
}, cancellationToken));

var list = new Command("list", "List every given profile and whether it has a stored session.");
Add(list, storage, storageDir, profiles, issuer, clientId, scopes, port, allowHttp, proxy);
list.SetAction((parse, cancellationToken) => Run(async () =>
{
    var (auth, _, handler) = Persistent(parse, single: false);
    using var _handler = handler;
    foreach (var entry in await auth.ListSessionsAsync(cancellationToken))
    {
        SampleOutput.Print(entry.Error is { } error
            ? new(Profile: entry.ProfileName, Error: error)
            : new(Profile: entry.ProfileName, Status: StatusOutput.From(entry.Status!)));
    }
    return 0;
}, cancellationToken));

var revoke = new Option<bool>("--revoke") { Description = "Also ask the provider to revoke the refresh token." };
var logout = new Command("logout", "Remove one profile's stored session, including a corrupt or newer-version one.");
Add(logout, revoke, storage, storageDir, profiles, issuer, clientId, scopes, port, allowHttp, proxy);
logout.SetAction((parse, cancellationToken) => Run(async () =>
{
    var (auth, profile, handler) = Persistent(parse);
    using var _ = handler;
    WarnIfEnvironmentToken();
    LogoutResult result;
    try
    {
        result = await auth.LogoutAsync(profile, new LogoutOptions(parse.GetValue(revoke)), cancellationToken);
    }
    catch (OperationCanceledException) when (parse.GetValue(revoke))
    {
        // Removal comes first, so a cancelled revocation usually leaves no session to log out again.
        Console.Error.WriteLine("Warning: the local session may already be removed. The refresh token may still be valid at the provider.");
        throw;
    }
    SampleOutput.Print(new(Action: "logout", Profile: profile, LocalSessionRemoved: result.LocalSessionRemoved,
        RevocationOutcome: result.RevocationOutcome));
    var warning = result.RevocationOutcome switch
    {
        RevocationOutcome.Unsupported => "Warning: nothing was revoked at the provider: there was no refresh token, or the provider does not support revocation. No local session remains, but a refresh token issued earlier may still be valid.",
        RevocationOutcome.Failed => "Warning: the local session was removed, but revoking the refresh token failed. It may still be valid at the provider.",
        _ => null
    };
    if (warning is not null) { Console.Error.WriteLine(warning); }
    return 0;
}, cancellationToken));

var probe = new Command("probe", "Report whether this OS's protected store is usable; reads and writes no session or key. Unaffected by --storage.");
Add(probe);
probe.SetAction((_, cancellationToken) => Run(async () =>
{
    var availability = await ProtectedTokenStore.ProbeAsync(cancellationToken);
    SampleOutput.Print(new(Availability: availability));
    if (availability == ProtectedStoreAvailability.Available) { return 0; }
    Console.Error.WriteLine("The protected store is not usable here. Fix the keyring, or pass --storage plaintext to store tokens unencrypted.");
    return 5;
}, cancellationToken));

return await root.Parse(args).InvokeAsync();

static async Task<int> Run(Func<Task<int>> action, CancellationToken cancellationToken)
{
    try
    {
        return await action();
    }
    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
    {
        Console.Error.WriteLine("Authentication cancelled.");
        return 130;
    }
    catch (CliAuthException error)
    {
        ErrorOutput.Print(error);
        if (error.ErrorCode is AuthErrorCode.StorageCorrupt)
        {
            Console.Error.WriteLine("The stored session cannot be used. Run login again to replace it, or logout to remove it.");
        }
        else if (error.ErrorCode is AuthErrorCode.UnsupportedSchema)
        {
            Console.Error.WriteLine("The stored session was written by a newer version. Upgrade, or run logout to remove it.");
        }
        else if (error.ErrorCode is AuthErrorCode.ReauthenticationRequired)
        {
            Console.Error.WriteLine("No usable session: run login.");
        }
        else if (error.ErrorCode is AuthErrorCode.StorageUnavailable)
        {
            Console.Error.WriteLine("The storage is unavailable. Run probe to see why, or pass --storage plaintext to store tokens unencrypted.");
        }
        else if (error.ErrorCode is AuthErrorCode.StorageInsecure)
        {
            Console.Error.WriteLine("The storage directory is not private: use a local directory writable only by you (Unix: chmod 700).");
        }
        else if (error.ErrorCode is AuthErrorCode.InvalidRequest
            && !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(TokenVariable)))
        {
            Console.Error.WriteLine($"{TokenVariable} holds whitespace or control characters inside the token; fix or unset it.");
        }
        return error.ErrorCode switch
        {
            AuthErrorCode.InvalidConfiguration or AuthErrorCode.UnsupportedCapability or
                AuthErrorCode.DestinationNotAllowed or AuthErrorCode.InvalidRequest => 2,
            AuthErrorCode.ReauthenticationRequired or AuthErrorCode.RefreshOutcomeUnknown => 3,
            AuthErrorCode.AccessDenied or AuthErrorCode.BrowserUnavailable or
                AuthErrorCode.CallbackRejected or AuthErrorCode.LoginTimedOut => 4,
            AuthErrorCode.StorageUnavailable or AuthErrorCode.StorageCorrupt or AuthErrorCode.UnsupportedSchema or
                AuthErrorCode.StorageInsecure => 5,
            AuthErrorCode.DiscoveryFailed or AuthErrorCode.NetworkFailure or AuthErrorCode.ProtocolFailure or
                AuthErrorCode.TokenLifetimeTooShort => 6,
            AuthErrorCode.SessionBusy or AuthErrorCode.OperationSuperseded => 7,
            _ => 1
        };
    }
}
