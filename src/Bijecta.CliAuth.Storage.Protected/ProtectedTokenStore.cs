using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Linux;
using Bijecta.CliAuth.Storage.MacOS;
using Bijecta.CliAuth.Storage.Windows;

namespace Bijecta.CliAuth.Storage.Protected;

/// <summary>
/// The protected store of the current OS, for a Host that asks for it: <see cref="DpapiTokenStore"/> on Windows,
/// <see cref="KeychainTokenStore"/> on macOS and <see cref="SecretServiceTokenStore"/> on Linux.
/// </summary>
/// <remarks>
/// The Host calls it explicitly: the library never selects a store on its own, and there is no fallback to plaintext.
/// A Host that runs on macOS only can reference the macOS storage package alone and create its store directly.
/// </remarks>
public static class ProtectedTokenStore
{
    /// <summary>
    /// Creates the current OS's protected store for an explicitly supplied absolute directory, without accessing the
    /// filesystem or the key protector. The result is the platform package's own store, which also provides the session
    /// locks, so files, keys and locks are those of that store.
    /// </summary>
    /// <param name="storageDirectory">The Host-selected absolute directory for the session files.</param>
    /// <returns>A store whose persistence mode is <see cref="PersistenceMode.Protected"/>.</returns>
    /// <exception cref="CliAuthException">
    /// <see cref="AuthErrorCode.InvalidConfiguration"/> for a directory that is not absolute;
    /// <see cref="AuthErrorCode.StorageUnavailable"/> on an OS without a protected store.
    /// </exception>
    public static ITokenStore ForCurrentPlatform(string storageDirectory) => Create(storageDirectory, otherOs: false);

    /// <summary>
    /// Reports whether the current OS's protected store is usable, through that store's own probe: it reads and writes
    /// no session or key and never prompts. On an OS without a protected store it returns
    /// <see cref="ProtectedStoreAvailability.ServiceMissing"/>.
    /// </summary>
    public static ValueTask<ProtectedStoreAvailability> ProbeAsync(CancellationToken ct = default) =>
        ProbeAsync(otherOs: false, ct);

    // Internal test seam: otherOs true behaves as on an OS without a protected store. Each platform type is used
    // directly under its OS check: the platform analyzer needs that, and a Native AOT publish can drop the other two.
    internal static ITokenStore Create(string storageDirectory, bool otherOs)
    {
        if (!otherOs)
        {
            if (OperatingSystem.IsWindows()) { return new DpapiTokenStore(storageDirectory); }
            if (OperatingSystem.IsMacOS()) { return new KeychainTokenStore(storageDirectory); }
            if (OperatingSystem.IsLinux()) { return new SecretServiceTokenStore(storageDirectory); }
        }
        throw new CliAuthException(AuthErrorCode.StorageUnavailable);
    }

    internal static ValueTask<ProtectedStoreAvailability> ProbeAsync(bool otherOs, CancellationToken ct)
    {
        if (!otherOs)
        {
            if (OperatingSystem.IsWindows()) { return DpapiTokenStore.ProbeAsync(ct); }
            if (OperatingSystem.IsMacOS()) { return KeychainTokenStore.ProbeAsync(ct); }
            if (OperatingSystem.IsLinux()) { return SecretServiceTokenStore.ProbeAsync(ct); }
        }
        return ValueTask.FromResult(ProtectedStoreAvailability.ServiceMissing);
    }
}
