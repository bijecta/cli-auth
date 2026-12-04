using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Internal;
using Microsoft.Extensions.Time.Testing;

namespace Bijecta.CliAuth.StorageTests;

public sealed class KeyringCallTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ReturnsTheCallsResult()
    {
        Assert.Equal(KeyringCall.DefaultDeadline, TimeSpan.FromSeconds(10));
        Assert.Equal(KeyringCall.InteractiveReadDeadline, TimeSpan.FromSeconds(60));
        Assert.Equal(42, await KeyringCall.RunAsync(_ => 42, KeyringCall.DefaultDeadline, new FakeTimeProvider(), Ct));
    }

    [Fact]
    public async Task DeadlineRaisesStorageUnavailableAndCancelsTheCallToken()
    {
        var time = new FakeTimeProvider();
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var running = KeyringCall.RunAsync(token => BlockUntilCancelled(token, cancelled), KeyringCall.DefaultDeadline, time, Ct);

        time.Advance(TimeSpan.FromSeconds(9));
        Assert.False(running.IsCompleted);
        time.Advance(TimeSpan.FromSeconds(2));

        var error = await Assert.ThrowsAsync<CliAuthException>(() => running.WaitAsync(Wait, Ct));
        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
        await cancelled.Task.WaitAsync(Wait, Ct);
    }

    [Fact]
    public async Task CallerCancellationRaisesOperationCanceled()
    {
        var time = new FakeTimeProvider();
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var running = KeyringCall.RunAsync(token => BlockUntilCancelled(token, cancelled), KeyringCall.DefaultDeadline, time, caller.Token);

        await caller.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running.WaitAsync(Wait, Ct));
        await cancelled.Task.WaitAsync(Wait, Ct);

        // An already-cancelled token never starts the call.
        var invoked = false;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            KeyringCall.RunAsync(_ => invoked = true, KeyringCall.DefaultDeadline, time, caller.Token));
        Assert.False(invoked);
    }

    [Fact]
    public async Task NativeLoadFailureIsStorageUnavailable()
    {
        foreach (Func<CancellationToken, int> call in new Func<CancellationToken, int>[]
        {
            _ => throw new DllNotFoundException(),
            _ => throw new EntryPointNotFoundException(),
            _ => throw new InvalidOperationException()
        })
        {
            var error = await Assert.ThrowsAsync<CliAuthException>(() =>
                KeyringCall.RunAsync(call, KeyringCall.DefaultDeadline, new FakeTimeProvider(), Ct));
            Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
            Assert.Null(error.InnerException);
        }
    }

    [Fact]
    public async Task CliAuthExceptionFromTheCallIsRethrown()
    {
        var thrown = new CliAuthException(AuthErrorCode.StorageInsecure);
        var error = await Assert.ThrowsAsync<CliAuthException>(() =>
            KeyringCall.RunAsync<int>(_ => throw thrown, KeyringCall.DefaultDeadline, new FakeTimeProvider(), Ct));
        Assert.Same(thrown, error);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public async Task NonPositiveDeadlineIsAProgrammingError(int seconds)
    {
        var invoked = false;
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            KeyringCall.RunAsync(_ => invoked = true, TimeSpan.FromSeconds(seconds), new FakeTimeProvider(), Ct));
        Assert.False(invoked);
    }

    // Blocks a pool thread like a stuck native call, but never longer than the test's own wait.
    private static int BlockUntilCancelled(CancellationToken token, TaskCompletionSource cancelled)
    {
        using var registration = token.Register(() => cancelled.TrySetResult());
        cancelled.Task.Wait(Wait);
        return 0;
    }
}
