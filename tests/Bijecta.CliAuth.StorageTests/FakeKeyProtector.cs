using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Internal;

namespace Bijecta.CliAuth.StorageTests;

// Thread-safe in-memory key protector for key-lifecycle tests. Every call is logged before it acts.
internal sealed class FakeKeyProtector : IStoreKeyProtector
{
    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, byte[]> _keys = [];
    private readonly List<(string Operation, Guid KeyId)> _log = [];
    private readonly List<byte[]> _returned = [];
    private readonly List<byte[]> _saveArrays = [];
    private readonly TaskCompletionSource _slowSaveStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _slowLoadStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private volatile bool _unavailable;
    private int _failNextSave;

    /// <summary>When true, every call reports the keyring as unavailable.</summary>
    internal bool Unavailable { get => _unavailable; set => _unavailable = value; }

    /// <summary>
    /// When set, saves block like a stuck native call inside <see cref="KeyringCall"/> (as platform protectors run
    /// them) until its deadline on this clock cancels them.
    /// </summary>
    internal TimeProvider? SlowSaveClock { get; init; }

    /// <summary>Completes once a slow save is pending with its deadline armed.</summary>
    internal Task SlowSaveStarted => _slowSaveStarted.Task;

    /// <summary>As <see cref="SlowSaveClock"/>, for loads.</summary>
    internal TimeProvider? SlowLoadClock { get; init; }

    /// <summary>Completes once a slow load is pending with its deadline armed.</summary>
    internal Task SlowLoadStarted => _slowLoadStarted.Task;

    /// <summary>Runs inside every load after it is logged, before it looks up the key (to model races).</summary>
    internal Action<Guid>? OnLoad { get; set; }

    /// <summary>
    /// When true, a save zeroes the caller's array after storing a copy, and loads remember the arrays they return so
    /// <see cref="ZeroReturnedKeys"/> can zero them later, like a protector that clears native buffers.
    /// </summary>
    internal bool ZeroesBuffers { get; init; }

    /// <summary>Zeroes every array a load has returned so far (only with <see cref="ZeroesBuffers"/>).</summary>
    internal void ZeroReturnedKeys()
    {
        lock (_gate)
        {
            foreach (var key in _returned) { Array.Clear(key); }
        }
    }

    /// <summary>The arrays loads have returned so far (only with <see cref="ZeroesBuffers"/>).</summary>
    internal IReadOnlyList<byte[]> ReturnedKeys
    {
        get { lock (_gate) { return [.. _returned]; } }
    }

    /// <summary>The arrays handed to saves, including saves that failed.</summary>
    internal IReadOnlyList<byte[]> SaveArrays
    {
        get { lock (_gate) { return [.. _saveArrays]; } }
    }

    internal void FailNextSave() => Volatile.Write(ref _failNextSave, 1);

    internal IReadOnlyList<(string Operation, Guid KeyId)> Log { get { lock (_gate) { return [.. _log]; } } }

    internal IReadOnlyDictionary<Guid, byte[]> Keys { get { lock (_gate) { return new Dictionary<Guid, byte[]>(_keys); } } }

    internal void Remove(Guid keyId) { lock (_gate) { _keys.Remove(keyId); } }

    // Stores bytes as-is, including a malformed key, to model a damaged keyring entry.
    internal void Put(Guid keyId, byte[] key) { lock (_gate) { _keys[keyId] = [.. key]; } }

    public async ValueTask<KeyLookup> LoadAsync(Guid keyId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        lock (_gate) { _log.Add(("Load", keyId)); }
        if (SlowLoadClock is { } clock) { await BlockAsync(clock, _slowLoadStarted, ct).ConfigureAwait(false); }
        OnLoad?.Invoke(keyId);
        lock (_gate)
        {
            if (_unavailable) { return new KeyLookup(KeyLookupStatus.Unavailable, null); }
            if (!_keys.TryGetValue(keyId, out var key)) { return new KeyLookup(KeyLookupStatus.NotFound, null); }
            byte[] copy = [.. key];
            if (ZeroesBuffers) { _returned.Add(copy); }
            return new KeyLookup(KeyLookupStatus.Found, copy);
        }
    }

    public async ValueTask SaveAsync(Guid keyId, byte[] key, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        lock (_gate)
        {
            _log.Add(("Save", keyId));
            _saveArrays.Add(key);
        }
        if (_unavailable || Interlocked.Exchange(ref _failNextSave, 0) == 1)
        {
            throw new CliAuthException(AuthErrorCode.StorageUnavailable);
        }
        if (SlowSaveClock is { } clock) { await BlockAsync(clock, _slowSaveStarted, ct).ConfigureAwait(false); }
        lock (_gate) { _keys[keyId] = [.. key]; }
        if (ZeroesBuffers) { Array.Clear(key); }
    }

    public ValueTask DeleteAsync(Guid keyId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        lock (_gate)
        {
            _log.Add(("Delete", keyId));
            if (_unavailable) { throw new CliAuthException(AuthErrorCode.StorageUnavailable); }
            _keys.Remove(keyId);
        }
        return ValueTask.CompletedTask;
    }

    // A call stuck in the keyring until KeyringCall's deadline on this clock, or the caller, cancels it.
    private static async Task BlockAsync(TimeProvider clock, TaskCompletionSource started, CancellationToken ct)
    {
        // RunAsync arms its deadline before returning, so a test may advance the clock once this signals.
        var pending = KeyringCall.RunAsync(token =>
        {
            token.WaitHandle.WaitOne(TimeSpan.FromSeconds(30));
            token.ThrowIfCancellationRequested();
            return 0;
        }, KeyringCall.DefaultDeadline, clock, ct);
        started.TrySetResult();
        await pending.ConfigureAwait(false);
    }
}
