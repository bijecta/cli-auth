using System.CommandLine;
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Example.Cli;
using Bijecta.CliAuth.Example.Cli.Commands;
using Microsoft.Extensions.DependencyInjection;

var root = new RootCommand("Example CLI for the Bijecta.CliAuth example API: device login, then calls with the stored token.");
var issuer = new Option<string>("--issuer") { DefaultValueFactory = _ => "http://127.0.0.1:5099/issuer", Description = "OIDC issuer of the example API's test issuer." };
var api = new Option<string>("--api") { DefaultValueFactory = _ => "http://127.0.0.1:5099", Description = "Origin of the example API." };
var storageDir = new Option<string>("--storage-dir")
{
    DefaultValueFactory = _ => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".bijecta-example"),
    Description = "Directory for the protected session files."
};
root.Options.Add(issuer);
root.Options.Add(api);
root.Options.Add(storageDir);

// Global options apply to every command. The container is built per run; nothing is contacted until a command needs it.
ServiceProvider Services(ParseResult parse)
{
    if (!Uri.TryCreate(parse.GetValue(issuer), UriKind.Absolute, out var issuerUri) ||
        !Uri.TryCreate(parse.GetValue(api), UriKind.Absolute, out var apiUri))
    {
        throw new CliAuthException(AuthErrorCode.InvalidConfiguration);
    }
    return Setup.Build(issuerUri, apiUri, parse.GetValue(storageDir)!);
}

ICliAuthenticator Auth(ServiceProvider services) => services.GetRequiredService<ICliAuthenticator>();

Command Add(string name, string description)
{
    var command = new Command(name, description);
    root.Subcommands.Add(command);
    return command;
}

var acr = new Option<string[]>("--acr") { Description = "Requested authentication context; repeat for several (for example urn:example:mfa)." };
var maxAge = new Option<int?>("--max-age") { Description = "Maximum authentication age in seconds." };
var claims = new Option<string>("--claims") { Description = "OIDC claims request as a JSON object." };
var login = Add("login", "Log in with the device flow; the code and URL are shown on stderr.");
login.Options.Add(acr);
login.Options.Add(maxAge);
login.Options.Add(claims);
login.SetAction((parse, ct) => Run.Execute(async () =>
{
    using var services = Services(parse);
    var requested = parse.GetValue(acr) ?? [];
    // Device flow never forces reauthentication; the acr, max_age, and claims requests are what a step-up needs.
    var options = new LoginOptions(LoginFlow.Device, (prompt, token) =>
    {
        token.ThrowIfCancellationRequested();
        Console.Error.WriteLine($"Open {prompt.VerificationUri}");
        Console.Error.WriteLine($"Enter code: {prompt.UserCode}");
        Console.Error.WriteLine($"Waiting for authorization (expires {prompt.ExpiresAtUtc:u})...");
        return Task.CompletedTask;
    }, acrValues: requested.Length == 0 ? null : requested,
        maxAge: parse.GetValue(maxAge) is { } seconds ? TimeSpan.FromSeconds(seconds) : null,
        claimsRequest: parse.GetValue(claims));
    var result = await Auth(services).LoginAsync(options, ct);
    ExampleOutput.Print(new(Action: "login", Profile: Setup.ProfileName, Subject: result.Subject,
        ExpiresAtUtc: result.ExpiresAtUtc, GrantedScopes: result.GrantedScopes));
    return 0;
}, ct));

var revoke = new Option<bool>("--revoke") { Description = "Also ask the provider to revoke the refresh token." };
var logout = Add("logout", "Remove the stored session.");
logout.Options.Add(revoke);
logout.SetAction((parse, ct) => Run.Execute(async () =>
{
    using var services = Services(parse);
    LogoutResult result;
    try
    {
        result = await Auth(services).LogoutAsync(new LogoutOptions(parse.GetValue(revoke)), ct);
    }
    catch (OperationCanceledException) when (parse.GetValue(revoke))
    {
        // Removal comes first, so a cancelled revocation usually leaves no session to log out again.
        Console.Error.WriteLine("Warning: the local session may already be removed. The refresh token may still be valid at the provider.");
        throw;
    }
    ExampleOutput.Print(new(Action: "logout", Profile: Setup.ProfileName, LocalSessionRemoved: result.LocalSessionRemoved,
        RevocationOutcome: result.RevocationOutcome));
    var warning = result.RevocationOutcome switch
    {
        RevocationOutcome.Unsupported => "Warning: nothing was revoked at the provider: there was no refresh token, or the provider does not support revocation. No local session remains, but a refresh token issued earlier may still be valid.",
        RevocationOutcome.Failed => "Warning: the local session was removed, but revoking the refresh token failed. It may still be valid at the provider.",
        _ => null
    };
    if (warning is not null) { Console.Error.WriteLine(warning); }
    return 0;
}, ct));

var status = Add("status", "Show the stored session without network access.");
status.SetAction((parse, ct) => Run.Execute(async () =>
{
    using var services = Services(parse);
    var result = await Auth(services).GetStatusAsync(ct);
    ExampleOutput.Print(new(Action: "status", Profile: Setup.ProfileName, Kind: result.Kind,
        ExpiresAtUtc: result.ExpiresAtUtc, Subject: result.Subject, Acr: result.AuthenticationContext,
        Amr: result.AuthenticationMethods.Count == 0 ? null : result.AuthenticationMethods,
        AuthenticatedAtUtc: result.AuthenticatedAtUtc));
    return 0;
}, ct));

var list = Add("list", "List the configured profiles and whether each has a session.");
list.SetAction((parse, ct) => Run.Execute(async () =>
{
    using var services = Services(parse);
    foreach (var entry in await Auth(services).ListSessionsAsync(ct))
    {
        ExampleOutput.Print(entry.Error is { } error
            ? new(Profile: entry.ProfileName, Error: error)
            : new(Profile: entry.ProfileName, Kind: entry.Status!.Kind, ExpiresAtUtc: entry.Status.ExpiresAtUtc,
                Acr: entry.Status.AuthenticationContext,
                Amr: entry.Status.AuthenticationMethods.Count == 0 ? null : entry.Status.AuthenticationMethods,
                AuthenticatedAtUtc: entry.Status.AuthenticatedAtUtc));
    }
    return 0;
}, ct));

var print = new Option<bool>("--print") { Description = "Write only the raw access token and a newline to stdout; details go to stderr." };
var token = Add("token", "Acquire an access token, refreshing it silently when near expiry; prints its expiry, never the token unless --print is given.");
token.Options.Add(print);
token.SetAction((parse, ct) => Run.Execute(async () =>
{
    using var services = Services(parse);
    var result = await Auth(services).GetAccessTokenAsync(ct);
    var output = new ExampleOutput(Action: "token", Profile: Setup.ProfileName, ExpiresAtUtc: result.ExpiresAtUtc,
        GrantedScopes: result.GrantedScopes, Source: result.Source);
    if (parse.GetValue(print))
    {
        // Only the token and a newline on stdout (not WriteLine: no CRLF on Windows); everything else on stderr.
        Console.Out.Write(result.Value + "\n");
        Console.Out.Flush();
        ExampleOutput.Print(output, Console.Error);
    }
    else
    {
        ExampleOutput.Print(output);
    }
    return 0;
}, ct));

var path = new Argument<string>("path") { Description = "Path on the API, for example /me." };
var call = Add("call", "GET a path on the API with the stored token; prints the response body, exits nonzero on a non-2xx answer.");
call.Arguments.Add(path);
call.SetAction((parse, ct) => Run.Execute(async () =>
{
    var requested = parse.GetValue(path)!;
    if (!requested.StartsWith('/') || requested.StartsWith("//", StringComparison.Ordinal))
    {
        throw new CliAuthException(AuthErrorCode.InvalidRequest);
    }
    using var services = Services(parse);
    // The factory client carries CliAuthHandler: token attached for the --api origin only, renewed once on a 401.
    // A step-up challenge surfaces as StepUpRequiredException, handled in Run.Execute.
    using var http = services.GetRequiredService<IHttpClientFactory>().CreateClient(Setup.ApiClient);
    using var response = await http.GetAsync(requested, ct);
    var body = await response.Content.ReadAsStringAsync(ct);
    if (response.IsSuccessStatusCode)
    {
        Console.Out.WriteLine(body);
        return 0;
    }
    ExampleOutput.Print(new(Action: "call", HttpStatus: (int)response.StatusCode), Console.Error);
    if (body.Length != 0) { Console.Error.WriteLine(body); }
    return 1;
}, ct));

return await root.Parse(args).InvokeAsync();
