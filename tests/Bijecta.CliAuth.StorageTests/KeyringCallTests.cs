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
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => KeyringCall.LoadKeyAsync(_ =>
        {
            invoked = true;
            return default;
        }, KeyringCall.DefaultDeadline, time, caller.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            KeyringCall.UseKeyAsync(Sevens(), (_, _) => invoked = true, KeyringCall.DefaultDeadline, time, caller.Token));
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
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => KeyringCall.LoadKeyAsync(_ =>
        {
            invoked = true;
            return default;
        }, TimeSpan.FromSeconds(seconds), new FakeTimeProvider(), Ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => KeyringCall.UseKeyAsync(Sevens(),
            (_, _) => invoked = true, TimeSpan.FromSeconds(seconds), new FakeTimeProvider(), Ct));
        Assert.False(invoked);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LateKeyIsCleared(bool cancelled)
    {
        var time = new FakeTimeProvider();
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var key = Sevens();
        try
        {
            var loading = KeyringCall.LoadKeyAsync(_ =>
            {
                release.Task.Wait(Wait);
                return new KeyLookup(KeyLookupStatus.Found, key);
            }, KeyringCall.DefaultDeadline, time, caller.Token);

            if (cancelled)
            {
                await caller.CancelAsync();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => loading.WaitAsync(Wait, Ct));
            }
            else
            {
                time.Advance(KeyringCall.DefaultDeadline + TimeSpan.FromSeconds(1));
                var error = await Assert.ThrowsAsync<CliAuthException>(() => loading.WaitAsync(Wait, Ct));
                Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
            }
            Assert.Equal(Sevens(), key);
        }
        finally
        {
            release.TrySetResult();
        }
        Assert.True(SpinWait.SpinUntil(() => IsCleared(key), Wait));
    }

    // The deadline passes while the wait is being set up, and the call has already ended when the wait throws.
    [Fact]
    public async Task KeyThatArrivesWhileTheWaitFailsIsCleared()
    {
        using var release = new ManualResetEventSlim();
        CancellationToken callToken = default;
        var key = Sevens();
        var time = new ExpiringTimeProvider(() =>
        {
            release.Set();
            // The call's token source is disposed by its continuation, so the call has ended.
            Assert.True(SpinWait.SpinUntil(() => IsDisposed(callToken), Wait));
        });

        var error = await Assert.ThrowsAsync<CliAuthException>(() => KeyringCall.LoadKeyAsync(token =>
        {
            callToken = token;
            release.Wait(Wait);
            return new KeyLookup(KeyLookupStatus.Found, key);
        }, KeyringCall.DefaultDeadline, time, Ct).WaitAsync(Wait, Ct));

        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.True(SpinWait.SpinUntil(() => IsCleared(key), Wait));
    }

    [Fact]
    public async Task DeliveredKeyIsNotCleared()
    {
        var key = Sevens();
        CancellationToken callToken = default;
        var lookup = await KeyringCall.LoadKeyAsync(token =>
        {
            callToken = token;
            return new KeyLookup(KeyLookupStatus.Found, key);
        }, KeyringCall.DefaultDeadline, new FakeTimeProvider(), Ct).WaitAsync(Wait, Ct);

        Assert.Same(key, lookup.Key);
        // The call's token source is disposed by its continuation, so this shows the continuations have run.
        Assert.True(SpinWait.SpinUntil(() => IsDisposed(callToken), Wait));
        Assert.Equal(Sevens(), key);
    }

    [Fact]
    public async Task UnusableLookupReturnsNoBytes()
    {
        foreach (var status in new[] { KeyLookupStatus.NotFound, KeyLookupStatus.Unavailable })
        {
            var bytes = Sevens();
            var lookup = await KeyringCall.LoadKeyAsync(_ => new KeyLookup(status, bytes), KeyringCall.DefaultDeadline,
                new FakeTimeProvider(), Ct).WaitAsync(Wait, Ct);
            Assert.Equal(status, lookup.Status);
            Assert.Null(lookup.Key);
            Assert.True(IsCleared(bytes));
        }

        byte[] malformed = [1, 2, 3, 4, 5];
        var found = await KeyringCall.LoadKeyAsync(_ => new KeyLookup(KeyLookupStatus.Found, malformed),
            KeyringCall.DefaultDeadline, new FakeTimeProvider(), Ct).WaitAsync(Wait, Ct);
        Assert.Same(malformed, found.Key);
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, malformed);
    }

    [Fact]
    public async Task SaveUsesItsOwnCopy()
    {
        var time = new FakeTimeProvider();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var used = new TaskCompletionSource<(byte[] Array, byte[] Seen)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var key = Sevens();
        try
        {
            var saving = KeyringCall.UseKeyAsync(key, (bytes, _) =>
            {
                release.Task.Wait(Wait);
                used.TrySetResult((bytes, bytes.ToArray()));
                return 0;
            }, KeyringCall.DefaultDeadline, time, Ct);

            time.Advance(KeyringCall.DefaultDeadline + TimeSpan.FromSeconds(1));
            await Assert.ThrowsAsync<CliAuthException>(() => saving.WaitAsync(Wait, Ct));
            Array.Clear(key);
        }
        finally
        {
            release.TrySetResult();
        }

        var (array, seen) = await used.Task.WaitAsync(Wait, Ct);
        Assert.Equal(Sevens(), seen);
        Assert.NotSame(key, array);
        Assert.True(SpinWait.SpinUntil(() => IsCleared(array), Wait));
    }

    // Repeated, because a copy made too late is only seen when the caller clears its array before the call starts.
    [Fact]
    public async Task SaveCopyIsMadeBeforeTheCallIsQueued()
    {
        for (var attempt = 0; attempt < 200; attempt++)
        {
            var key = Sevens();
            var saving = KeyringCall.UseKeyAsync(key, (bytes, _) => bytes.ToArray(), KeyringCall.DefaultDeadline,
                new FakeTimeProvider(), Ct);
            Array.Clear(key);
            Assert.Equal(Sevens(), await saving.WaitAsync(Wait, Ct));
        }
    }

    [Fact]
    public async Task SaveCopyIsClearedWhenTheCallThrows()
    {
        byte[]? used = null;
        var error = await Assert.ThrowsAsync<CliAuthException>(() => KeyringCall.UseKeyAsync<int>(Sevens(), (bytes, _) =>
        {
            used = bytes;
            throw new InvalidOperationException();
        }, KeyringCall.DefaultDeadline, new FakeTimeProvider(), Ct).WaitAsync(Wait, Ct));

        Assert.Equal(AuthErrorCode.StorageUnavailable, error.ErrorCode);
        Assert.Null(error.InnerException);
        Assert.NotNull(used);
        Assert.True(IsCleared(used));
    }

    [Fact]
    public async Task CompletedSaveLeavesTheCallersKeyAlone()
    {
        var key = Sevens();
        Assert.Equal(7, await KeyringCall.UseKeyAsync(key, (bytes, _) => (int)bytes[0], KeyringCall.DefaultDeadline,
            new FakeTimeProvider(), Ct).WaitAsync(Wait, Ct));
        Assert.Equal(Sevens(), key);
    }

    private static byte[] Sevens() => [.. Enumerable.Repeat((byte)7, 32)];

    private static bool IsCleared(byte[] bytes) => bytes.All(value => value == 0);

    private static bool IsDisposed(CancellationToken token)
    {
        try
        {
            _ = token.WaitHandle;
            return false;
        }
        catch (ObjectDisposedException)
        {
            return true;
        }
    }

    // Blocks a pool thread like a stuck native call, but never longer than the test's own wait.
    private static int BlockUntilCancelled(CancellationToken token, TaskCompletionSource cancelled)
    {
        using var registration = token.Register(() => cancelled.TrySetResult());
        cancelled.Task.Wait(Wait);
        return 0;
    }

    // A clock whose deadline passes as soon as its timer is created; afterExpiry runs before the timer is returned.
    private sealed class ExpiringTimeProvider(Action afterExpiry) : TimeProvider
    {
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            callback(state);
            afterExpiry();
            return new ExpiredTimer();
        }

        private sealed class ExpiredTimer : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;
            public void Dispose() { }
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}
