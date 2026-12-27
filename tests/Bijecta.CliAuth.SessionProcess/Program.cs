using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.File;
using Bijecta.CliAuth.Storage.Linux;
using Bijecta.CliAuth.Storage.MacOS;
using Bijecta.CliAuth.Storage.Protected;
using Bijecta.CliAuth.Storage.Windows;

// This project references all four storage assemblies, which each compile the shared internal types, so it must name only
// public types and internals declared in one assembly (a store's internal constructor and DeleteStoreKeyAsync): naming
// anything in Bijecta.CliAuth.Storage.Internal is a CS0433 ambiguity.

// One-shot mode: prints the host OS's protected-store probe result (an enum name) and exits.
if (args is ["probe"])
{
    Console.WriteLine(OperatingSystem.IsWindows() ? await DpapiTokenStore.ProbeAsync()
        : OperatingSystem.IsMacOS() ? await KeychainTokenStore.ProbeAsync()
        : OperatingSystem.IsLinux() ? await SecretServiceTokenStore.ProbeAsync()
        : ProtectedStoreAvailability.ServiceMissing);
    return;
}

// One-shot mode: creates the host OS's protected store through the selection package, prints its type, and exits.
if (args is ["create", var createDirectory])
{
    Console.WriteLine(ProtectedTokenStore.ForCurrentPlatform(createDirectory).GetType().Name);
    return;
}

// Disposable cross-process test protocol: one command per stdin line, one result line per command.
// A real CliAuthenticator and FileTokenStore run against a fake protocol issuing synthetic credentials;
// no raw paths are emitted.
using var watchdog = new CancellationTokenSource(TimeSpan.FromSeconds(30));
var ct = watchdog.Token;
// Console.In reads ignore cancellation once blocked, so the watchdog ends the process rather than relying on ct.
ct.Register(() =>
{
    Console.Error.WriteLine("Session helper watchdog expired.");
    Environment.Exit(2);
});
var stageBeforePublish = false;
async Task StageAsync(string _, CancellationToken token)
{
    if (!stageBeforePublish) { return; }
    // The staging file is written and flushed; hold the commit lease here until the parent kills this process.
    Console.WriteLine("STAGED");
    await Task.Delay(Timeout.Infinite, token);
}

// "plaintext" (the default) is the file store; "protected" is the host OS's protected store.
if (args.Length is < 1 or > 2 || (args.Length == 2 && args[1] is not ("plaintext" or "protected")))
{
    Console.Error.WriteLine("Usage: <directory> [plaintext|protected]");
    Environment.Exit(1);
}
var protectedStore = args is [_, "protected"];
Func<CancellationToken, ValueTask>? deleteStoreKey = null;
ITokenStore store;
ISessionLockProvider locks;
if (!protectedStore)
{
    var file = new FileTokenStore(args[0], StageAsync);
    (store, locks) = (file, file);
}
else if (OperatingSystem.IsWindows())
{
    var dpapi = new DpapiTokenStore(args[0], StageAsync);
    (store, locks, deleteStoreKey) = (dpapi, dpapi, dpapi.DeleteStoreKeyAsync);
}
else if (OperatingSystem.IsMacOS())
{
    var keychain = new KeychainTokenStore(args[0], StageAsync);
    (store, locks, deleteStoreKey) = (keychain, keychain, keychain.DeleteStoreKeyAsync);
}
else if (OperatingSystem.IsLinux())
{
    var secretService = new SecretServiceTokenStore(args[0], StageAsync);
    (store, locks, deleteStoreKey) = (secretService, secretService, secretService.DeleteStoreKeyAsync);
}
else
{
    throw new PlatformNotSupportedException();
}
var protocol = new FakeProtocol();
var profile = ProfileDefinition.Validate("bijecta-process-tests", "work",
    new CliAuthProfileSettings { Issuer = "https://issuer.example.test", ClientId = "process-client", Scopes = ["api.read"] },
    protectedStore ? PersistenceMode.Protected : PersistenceMode.Plaintext);
var auth = new CliAuthenticator([profile], store, protocol, locks, sessionLeaseTimeout: TimeSpan.FromSeconds(10));

Console.WriteLine("READY");
while (await Console.In.ReadLineAsync(ct) is { } line)
{
    var command = line.Split(' ', 2);
    try
    {
        switch (command[0])
        {
            case "login" or "login-pause" or "login-stage" or "login-expiring":
                protocol.Subject = command[1];
                protocol.Pause = command[0] == "login-pause";
                protocol.Expiring = command[0] == "login-expiring";
                stageBeforePublish = command[0] == "login-stage";
                var login = await auth.LoginAsync("work", new LoginOptions(), ct);
                Console.WriteLine($"LOGGED-IN {login.Subject}");
                break;
            case "status":
                var status = await auth.GetStatusAsync("work", ct);
                Console.WriteLine($"STATUS {status.Kind} {status.Subject ?? "-"}");
                break;
            case "token" or "token-pause":
                protocol.Pause = command[0] == "token-pause";
                Console.WriteLine($"TOKEN {(await auth.GetAccessTokenAsync("work", ct)).Value}");
                break;
            case "logout":
                Console.WriteLine($"LOGGED-OUT {(await auth.LogoutAsync("work", new LogoutOptions(), ct)).LocalSessionRemoved}");
                break;
            case "delete-key" when deleteStoreKey is not null:
                await deleteStoreKey(ct);
                Console.WriteLine("KEY-DELETED");
                break;
            default:
                Console.WriteLine("UNKNOWN");
                break;
        }
    }
    catch (CliAuthException error)
    {
        Console.WriteLine($"ERROR {error.ErrorCode}");
    }
}

internal sealed class FakeProtocol : IAuthenticationProtocol
{
    internal string Subject { get; set; } = "";
    internal bool Pause { get; set; }
    // Issues a token already inside the 60-second expiry margin, so the next acquisition must refresh.
    internal bool Expiring { get; set; }

    public async Task<ValidatedLogin> LoginAsync(OidcProfile profile, LoginOptions options, ISystemBrowser browser, CancellationToken ct)
    {
        // Stands in for the user signing in: no session lease is held while the parent races other processes.
        await PauseAsync(ct);
        var now = DateTimeOffset.UtcNow;
        return new ValidatedLogin(new AccessToken("synthetic-access-" + Subject, now.AddSeconds(Expiring ? 30 : 3600), profile.Scopes,
            obtainedAtUtc: now), Subject, profile.Issuer, profile.ClientId, "synthetic-refresh-" + Subject);
    }

    public async Task<ValidatedRefresh> RefreshAsync(OidcProfile profile, string refreshToken, string subject,
        IReadOnlyList<string> grantedScopes, CancellationToken ct)
    {
        // Unlike login, refresh runs with the session lease held: other processes wait for it.
        await PauseAsync(ct);
        // The process id shows which process performed the refresh; the rotated refresh token proves the commit.
        var now = DateTimeOffset.UtcNow;
        return new ValidatedRefresh(new AccessToken($"synthetic-refreshed-{Environment.ProcessId}", now.AddHours(1), grantedScopes,
            obtainedAtUtc: now), $"synthetic-rotated-{Environment.ProcessId}");
    }

    private async Task PauseAsync(CancellationToken ct)
    {
        if (!Pause) { return; }
        Console.WriteLine("ENTERED");
        if (await Console.In.ReadLineAsync(ct) != "resume") { throw new OperationCanceledException(); }
    }

    public Task<RevocationOutcome> RevokeRefreshTokenAsync(OidcProfile profile, string refreshToken, CancellationToken ct) =>
        Task.FromResult(RevocationOutcome.NotRequested);
}
