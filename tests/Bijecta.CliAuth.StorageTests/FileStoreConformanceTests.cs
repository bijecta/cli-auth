using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.File;

namespace Bijecta.CliAuth.StorageTests;

public sealed class FileStoreConformanceTests : TokenStoreConformance
{
    protected override PersistenceMode ExpectedMode => PersistenceMode.Plaintext;

    protected override string RecordFileName(SessionKey key) => key.Value + ".json";

    protected override ValueTask<(ITokenStore Store, ISessionLockProvider Locks)> CreateStoreAsync(string directory)
    {
        var store = new FileTokenStore(directory);
        return ValueTask.FromResult<(ITokenStore, ISessionLockProvider)>((store, store));
    }
}
