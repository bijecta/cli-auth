using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.File;

namespace Bijecta.CliAuth.Sample.Cli.Examples;

// Compiled consumer examples. Browser login, device login, and silent refresh are implemented.
internal static class CoreUsage
{
    internal static CliAuthSettings CreateSettings() => new()
    {
        HostId = "example.my-cli",
        Profiles =
        {
            ["work"] = new() { Issuer = "https://id.example.test", ClientId = "my-cli", Scopes = ["api.read", "offline_access"] }
        }
    };

    internal static MemoryTokenStore CreateDevelopmentStore() => new();

    internal static ICliAuthenticator CreateDevelopmentAuthenticator()
    {
        var store = CreateDevelopmentStore();
        return new CliAuthenticator(CreateSettings(), store, PersistenceMode.MemoryOnly, sessionLocks: store);
    }

    // Persistent plaintext storage: both the required persistence and the store select it explicitly.
    internal static ICliAuthenticator CreatePlaintextAuthenticator(string storageDirectory) => new CliAuthenticator(
        CreateSettings(), new FileTokenStore(storageDirectory), PersistenceMode.Plaintext);

    internal static Task<IReadOnlyList<ProfileSessionStatus>> ListSessionsAsync(ICliAuthenticator auth, CancellationToken ct) =>
        auth.ListSessionsAsync(ct);

    // The calls below name no Profile, which works while there is only one. With several, pass the name first.
    internal static Task<LoginResult> BrowserLoginAsync(ICliAuthenticator auth, CancellationToken ct) =>
        auth.LoginAsync(new LoginOptions(LoginFlow.Browser), ct);

    internal static Task<LoginResult> DeviceLoginAsync(ICliAuthenticator auth, CancellationToken ct) =>
        auth.LoginAsync(new LoginOptions(LoginFlow.Device,
            deviceAuthorizationHandler: (prompt, cancellationToken) =>
            {
                cancellationToken.ThrowIfCancellationRequested();
                // Intentional user presentation belongs to the CLI, not library diagnostics.
                Console.WriteLine($"Visit {prompt.VerificationUri} and enter {prompt.UserCode}.");
                return Task.CompletedTask;
            }), ct);

    internal static Task<SessionStatus> LocalStatusAsync(ICliAuthenticator auth, CancellationToken ct) =>
        auth.GetStatusAsync(ct);

    internal static Task<AccessToken> SilentTokenAsync(ICliAuthenticator auth, CancellationToken ct) =>
        auth.GetAccessTokenAsync(ct);

    internal static Task<LogoutResult> LocalLogoutAsync(ICliAuthenticator auth, CancellationToken ct) =>
        auth.LogoutAsync(new LogoutOptions(), ct);
}
