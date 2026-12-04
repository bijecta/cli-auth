using System.Text;
using System.Text.Json;
using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.ProcessTests;

// Each child process is a separate CLI run over the host OS's protected store (ADR 0011). The test host never touches the
// keyring: on macOS only the process that created a Keychain item may read it without a prompt, so keys are created and
// deleted by children only. This project names only public types (shared internal types exist once per platform assembly).
public sealed class ProtectedCrossProcessTests
{
    private const string Protected = ProtectedProbe.ProtectedStore;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ProtectedSessionsAreSharedBetweenProcesses()
    {
        await ProtectedProbe.RequireKeyringAsync();
        using var location = new ProcessTestDirectory();
        await ProtectedProbe.RunAsync(location, async () =>
        {
            await using var first = await SessionProcess.StartAsync(location.Path, Protected);
            await using var second = await SessionProcess.StartAsync(location.Path, Protected);

            Assert.Equal("LOGGED-IN alice", await first.RunAsync("login alice"));
            Assert.Equal("STATUS Available alice", await second.RunAsync("status"));
            Assert.Equal("TOKEN synthetic-access-alice", await second.RunAsync("token"));
            // Nothing readable is left on disk: the session file is encrypted and store.json names the key only.
            Assert.All(Directory.GetFiles(location.Path), file =>
                Assert.DoesNotContain("alice", Encoding.Latin1.GetString(File.ReadAllBytes(file)), StringComparison.Ordinal));
            Assert.Equal("LOGGED-OUT True", await second.RunAsync("logout"));
            Assert.Equal("STATUS None -", await first.RunAsync("status"));
            await first.ExitAsync();
            await second.ExitAsync();
        });
    }

    [Fact]
    public async Task ConcurrentFirstLoginsCreateOneStoreKey()
    {
        await ProtectedProbe.RequireKeyringAsync();
        using var location = new ProcessTestDirectory();
        await ProtectedProbe.RunAsync(location, async () =>
        {
            var children = new List<SessionProcess>();
            try
            {
                // Every login starts signed out, with no store key, before any of them commits.
                for (var index = 0; index < 4; index++)
                {
                    var child = await SessionProcess.StartAsync(location.Path, Protected);
                    children.Add(child);
                    Assert.Equal("ENTERED", await child.RunAsync($"login-pause user{index}"));
                }
                // All four are paused inside the protocol: nothing so far has created the store key, so the race is real.
                Assert.False(File.Exists(Path.Combine(location.Path, "store.json")));
                await Task.WhenAll(children.Select(child => child.SendAsync("resume")));
                var results = await Task.WhenAll(children.Select(child => child.ReadAsync()));

                var winner = Assert.Single(results, result => result.StartsWith("LOGGED-IN ", StringComparison.Ordinal));
                Assert.All(results.Where(result => result != winner), result => Assert.Equal("ERROR OperationSuperseded", result));
                var keyId = ReadKeyId(location);
                var subject = winner["LOGGED-IN ".Length..];
                // Every process finds the one key, so none replaced it and every status decrypts the winner's session.
                foreach (var child in children) { Assert.Equal($"STATUS Available {subject}", await child.RunAsync("status")); }
                Assert.Equal(keyId, ReadKeyId(location));
                // Not detectable here: a loser creating a second keyring item before it is superseded. The test host may not
                // touch the keyring and a key count needs shared internals, so cleanup deletes only the key store.json names.
                foreach (var child in children) { await child.ExitAsync(); }
            }
            finally
            {
                foreach (var child in children) { await child.DisposeAsync(); }
            }
        });
    }

    [Fact]
    public async Task ProcessKilledAfterStagingKeepsThePreviousSession()
    {
        await ProtectedProbe.RequireKeyringAsync();
        using var location = new ProcessTestDirectory();
        await ProtectedProbe.RunAsync(location, async () =>
        {
            await using (var first = await SessionProcess.StartAsync(location.Path, Protected))
            {
                Assert.Equal("LOGGED-IN alice", await first.RunAsync("login alice"));
                await first.ExitAsync();
            }

            await using (var crashing = await SessionProcess.StartAsync(location.Path, Protected))
            {
                // Killed while holding the commit lease with bob's encrypted staging file written but not published.
                Assert.Equal("STAGED", await crashing.RunAsync("login-stage bob"));
                Assert.Single(StagingFiles(location));
                await crashing.KillAsync();
            }

            await using var next = await SessionProcess.StartAsync(location.Path, Protected);
            // Acquiring the lease proves the operating system released the killed process's lock.
            Assert.Equal("STATUS Available alice", await next.RunAsync("status"));
            Assert.Equal("TOKEN synthetic-access-alice", await next.RunAsync("token"));
            Assert.Single(StagingFiles(location));
            // The next successful write of this key removes the orphaned staging file.
            Assert.Equal("LOGGED-IN carol", await next.RunAsync("login carol"));
            Assert.Empty(StagingFiles(location));
            Assert.Equal("STATUS Available carol", await next.RunAsync("status"));
            await next.ExitAsync();
        });
    }

    // Staging files are ".<name>.<guid>.tmp"; the lock files and store.json are not.
    private static string[] StagingFiles(ProcessTestDirectory location) => Directory.GetFiles(location.Path, "*.tmp");

    private static string ReadKeyId(ProcessTestDirectory location)
    {
        using var document = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(location.Path, "store.json")));
        return document.RootElement.GetProperty("keyId").GetString()!;
    }
}

// Skip/fail rule and key cleanup for the protected tests; the same rule as the keyring tests' KeyringTestSupport.
internal static class ProtectedProbe
{
    internal const string ProtectedStore = "protected";
    internal const string RequireKeyringVariable = "CLIAUTH_REQUIRE_KEYRING";

    /// <summary>Continues when a child finds the host's keyring usable; otherwise fails when CI requires one, else skips.</summary>
    internal static async Task RequireKeyringAsync()
    {
        var availability = await SessionProcess.ProbeAsync();
        if (availability == nameof(ProtectedStoreAvailability.Available)) { return; }
        if (Environment.GetEnvironmentVariable(RequireKeyringVariable) == "1")
        {
            Assert.Fail($"A keyring is required ({RequireKeyringVariable}=1) but the probe reported {availability}.");
        }
        Assert.Skip($"No usable keyring on this machine: {availability}.");
    }

    /// <summary>
    /// Runs the test body, then deletes the store key through a child. After a failed body the deletion is best effort,
    /// so the original failure is what the test reports; after a passing body a failed deletion fails the test.
    /// </summary>
    internal static async Task RunAsync(ProcessTestDirectory location, Func<Task> body)
    {
        try { await body(); }
        catch
        {
            try { await DeleteKeyAsync(location); } catch (Exception) { }
            throw;
        }
        await DeleteKeyAsync(location);
    }

    private static async Task DeleteKeyAsync(ProcessTestDirectory location)
    {
        // No store.json means no child created a key.
        if (!File.Exists(Path.Combine(location.Path, "store.json"))) { return; }
        // Independent of the test's cancellation token: a cancelled or timed-out test must still delete its keyring item.
        await using var child = await SessionProcess.StartForCleanupAsync(location.Path, ProtectedStore);
        Assert.Equal("KEY-DELETED", await child.RunAsync("delete-key"));
        await child.ExitAsync();
    }
}
