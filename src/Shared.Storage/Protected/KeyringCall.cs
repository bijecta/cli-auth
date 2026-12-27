using System.Security.Cryptography;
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
    /// is StorageUnavailable without native details. A Store key must not pass through this method: nothing here clears
    /// it. Use <see cref="LoadKeyAsync"/> or <see cref="UseKeyAsync"/>.
    /// </remarks>
    internal static async Task<T> RunAsync<T>(Func<CancellationToken, T> call, TimeSpan deadline, TimeProvider time,
        CancellationToken ct)
    {
        Validate(call, deadline, time, ct);
        return await StartAsync(call, unclaimed: null, deadline, time, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// As <see cref="RunAsync"/>, for a call that returns the Store key. The caller owns a returned key. A key the caller
    /// never receives (deadline, cancellation or failure) is cleared when the call ends. A lookup that is not Found is
    /// returned without bytes, and they are cleared.
    /// </summary>
    internal static async Task<KeyLookup> LoadKeyAsync(Func<CancellationToken, KeyLookup> load, TimeSpan deadline,
        TimeProvider time, CancellationToken ct)
    {
        Validate(load, deadline, time, ct);
        return await StartAsync(token =>
        {
            var lookup = load(token);
            if (lookup.Status == KeyLookupStatus.Found || lookup.Key is null) { return lookup; }
            CryptographicOperations.ZeroMemory(lookup.Key);
            return lookup with { Key = null };
        }, static unclaimed => CryptographicOperations.ZeroMemory(unclaimed.Key), deadline, time, ct)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// As <see cref="RunAsync"/>, for a call that reads the Store key. <paramref name="use"/> gets its own copy, made
    /// before this method first yields and cleared when <paramref name="use"/> returns or throws, however late that is.
    /// So the caller may clear <paramref name="key"/> once the returned task has completed.
    /// </summary>
    internal static async Task<T> UseKeyAsync<T>(byte[] key, Func<byte[], CancellationToken, T> use, TimeSpan deadline,
        TimeProvider time, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(key);
        Validate(use, deadline, time, ct);
        var copy = key.ToArray();
        return await StartAsync(token =>
        {
            try
            {
                return use(copy, token);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(copy);
            }
        }, unclaimed: null, deadline, time, ct).ConfigureAwait(false);
    }

    private static void Validate(Delegate call, TimeSpan deadline, TimeProvider time, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(call);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(deadline, TimeSpan.Zero);
        ct.ThrowIfCancellationRequested();
    }

    // Starts a validated call. unclaimed runs on a result that the caller never received.
    private static async Task<T> StartAsync<T>(Func<CancellationToken, T> call, Action<T>? unclaimed, TimeSpan deadline,
        TimeProvider time, CancellationToken ct)
    {
        // Disposed only once the call has finished, because an abandoned call may still use its token.
        var callCancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        // Never cancelled before it runs: the call may own a key copy that only it clears.
        var work = Task.Run(() => call(callCancel.Token), CancellationToken.None);
        _ = work.ContinueWith(static (finished, state) =>
        {
            _ = finished.Exception; // Never an unobserved task exception, including after abandonment.
            ((CancellationTokenSource)state!).Dispose();
        }, callCancel, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

        try
        {
            try
            {
                // The deadline timer is armed before this method first yields.
                return await work.WaitAsync(deadline, time, ct).ConfigureAwait(false);
            }
            catch when (unclaimed is not null)
            {
                // The wait threw, so the caller never gets the result, even one that is already there.
                _ = work.ContinueWith(static (finished, state) => ((Action<T>)state!)(finished.Result), unclaimed,
                    CancellationToken.None,
                    TaskContinuationOptions.OnlyOnRanToCompletion | TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
                throw;
            }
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
