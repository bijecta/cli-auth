using Bijecta.CliAuth.Core;

namespace Bijecta.CliAuth.Storage.Internal;

/// <summary>
/// Runs a blocking native keyring call off the caller's thread with a deadline (ADR 0011, "Deadlines and threads"),
/// so a stuck keyring fails with <see cref="AuthErrorCode.StorageUnavailable"/> instead of holding a lease.
/// </summary>
internal static class KeyringCall
{
    internal static readonly TimeSpan DefaultDeadline = TimeSpan.FromSeconds(10);
    internal static readonly TimeSpan InteractiveReadDeadline = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Runs <paramref name="call"/> on the thread pool with a token cancelled at the deadline or by <paramref name="ct"/>.
    /// </summary>
    /// <remarks>
    /// <paramref name="ct"/> cancelled: <see cref="OperationCanceledException"/>. Deadline: StorageUnavailable, and the
    /// call is abandoned (its token is cancelled; its eventual outcome is observed and discarded). A
    /// <see cref="CliAuthException"/> from the call is rethrown; any other failure (DllNotFound, EntryPointNotFound, …)
    /// is StorageUnavailable without native details.
    /// </remarks>
    internal static async Task<T> RunAsync<T>(Func<CancellationToken, T> call, TimeSpan deadline, TimeProvider time,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(call);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(deadline, TimeSpan.Zero);
        ct.ThrowIfCancellationRequested();

        // Disposed only once the call has finished, because an abandoned call may still use its token.
        var callCancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var work = Task.Run(() => call(callCancel.Token), CancellationToken.None);
        _ = work.ContinueWith(static (finished, state) =>
        {
            _ = finished.Exception; // Never an unobserved task exception, including after abandonment.
            ((CancellationTokenSource)state!).Dispose();
        }, callCancel, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

        try
        {
            // The deadline timer is armed before this method first yields.
            return await work.WaitAsync(deadline, time, ct).ConfigureAwait(false);
        }
        catch (CliAuthException) { throw; }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (TimeoutException) when (!work.IsCompleted)
        {
            Abandon(callCancel);
            throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
        catch (Exception)
        {
            throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
    }

    private static void Abandon(CancellationTokenSource callCancel)
    {
        // The continuation may already have disposed it if the call finished in the meantime.
        try { callCancel.Cancel(); }
        catch (ObjectDisposedException) { }
        catch (AggregateException) { } // A callback registered by the call failed; the call is abandoned anyway.
    }
}
