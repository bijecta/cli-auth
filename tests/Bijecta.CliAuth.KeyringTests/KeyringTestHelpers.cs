using System.Text.Json;
using Bijecta.CliAuth.Core;
using Microsoft.Extensions.Time.Testing;

namespace Bijecta.CliAuth.KeyringTests;

// Helpers shared by the three per-OS test files, imported with `using static`. Like the rest of this project they name
// only public types: shared storage internals are ambiguous here.
internal static class KeyringTestHelpers
{
    internal static CancellationToken Ct => TestContext.Current.CancellationToken;

    internal static StoredSession Session() =>
        new(1, Guid.NewGuid(), SessionLifecycleState.Active,
            new AccessToken("synthetic-access", DateTimeOffset.UtcNow.AddMinutes(10), ["openid"]),
            "synthetic-refresh", new Uri("https://issuer.example.test/realm"), "cli", "synthetic-subject");

    internal static byte[] SyntheticKey() => [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

    // A key is cleared when its native call ends, on that call's thread.
    internal static void AssertGetsCleared(byte[] key) =>
        Assert.True(SpinWait.SpinUntil(() => key.All(value => value == 0), TimeSpan.FromSeconds(10)));

    // The key id named by a store directory's store.json.
    internal static async Task<Guid> ReadKeyIdAsync(string directory)
    {
        using var storeFile = JsonDocument.Parse(await File.ReadAllBytesAsync(Path.Combine(directory, "store.json"), Ct));
        return Guid.ParseExact(storeFile.RootElement.GetProperty("keyId").GetString()!, "N");
    }
}

// Signals once a timer (the keyring call's deadline) is armed, so a test advances the clock only after that.
internal sealed class ArmedTimeProvider : FakeTimeProvider
{
    private readonly TaskCompletionSource _armed = new(TaskCreationOptions.RunContinuationsAsynchronously);

    internal Task Armed => _armed.Task;

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var timer = base.CreateTimer(callback, state, dueTime, period);
        _armed.TrySetResult();
        return timer;
    }
}

// A unique directory under the system temporary directory, not created up front, removed with its contents on disposal.
internal sealed class TemporaryDirectory(string prefix) : IDisposable
{
    internal string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(),
        prefix + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(Path)) { Directory.Delete(Path, recursive: true); }
    }
}
