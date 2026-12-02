using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Internal;

namespace Bijecta.CliAuth.StorageTests;

// The shared store behaviour, against the protected store with an in-memory key protector.
public sealed class ProtectedStoreConformanceTests : TokenStoreConformance
{
    // xUnit creates one instance per test, so every store in a test shares this keyring.
    private readonly FakeKeyProtector _keyring = new();

    protected override PersistenceMode ExpectedMode => PersistenceMode.Protected;

    protected override string RecordFileName(SessionKey key) => key.Value + ".session";

    protected override ValueTask<(ITokenStore Store, ISessionLockProvider Locks)> CreateStoreAsync(string directory)
    {
        var store = new ProtectedFileStore(directory, _keyring);
        return ValueTask.FromResult<(ITokenStore, ISessionLockProvider)>((store, store));
    }
}
