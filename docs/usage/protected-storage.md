# Protected storage

Protected storage keeps each session in an encrypted file. The file's key is one small random
secret per storage directory, held by the operating system. A copy of the storage directory
on another machine or user account reveals nothing, because the key does not come along.
It does not stop a program running as the same user: such a program can ask the OS for the
key, as with the plaintext store. The design and its trade-offs are in
[ADR 0011](../decisions/0011-protected-storage.md); the byte layout is in the
[file format](session-file-format.md).

## Choose a store per OS

Reference `Bijecta.CliAuth.Storage.Protected` and ask it for the current OS's store:

```csharp
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Storage.Protected;

// settings is a CliAuthSettings with the Host ID and Profiles.
var authenticator = new CliAuthenticator(settings, ProtectedTokenStore.ForCurrentPlatform(storageDirectory));
```

With the Extensions package, pass the same store to the builder:

```csharp
using Bijecta.CliAuth.Extensions;
using Bijecta.CliAuth.Storage.Protected;

services.AddCliAuth(auth => auth
    .AddSettings(settings)
    .UseTokenStore(ProtectedTokenStore.ForCurrentPlatform(storageDirectory)));
```

The host makes this call explicitly. Required persistence stays at its default,
`PersistenceMode.Protected`. The library never picks a store on its own and never falls back to
plaintext. Creating the store does no I/O, so a locked or missing keyring shows up in the probe
or on first use. On an OS without a protected store the call throws
`CliAuthException(StorageUnavailable)`.

The result is the platform package's own store, so files, keys and locks are the same: a host that
moves to this call from its own choice of store keeps its sessions when the directory stays the same.

Each platform package has one public store. A host that runs on one OS, such as macOS only, can
reference that package alone and create the store itself:

| OS | Package | Store | Where the key lives |
|---|---|---|---|
| Windows | `Bijecta.CliAuth.Storage.Windows` | `DpapiTokenStore` | `store.key` in the storage directory, encrypted with DPAPI for the current user |
| macOS | `Bijecta.CliAuth.Storage.MacOS` | `KeychainTokenStore` | a generic password in the user's default (login) keychain |
| Linux | `Bijecta.CliAuth.Storage.Linux` | `SecretServiceTokenStore` | the Secret Service's default collection, through libsecret |

Each store takes an absolute storage directory, like `FileTokenStore`. Each is marked with
`[SupportedOSPlatform]`, so the platform analyzer flags a call that is not guarded by an OS
check. Constructing one on another OS throws `CliAuthException(StorageUnavailable)`.

The [sample CLI](../../samples/Bijecta.CliAuth.Sample.Cli/Program.cs) uses the selection package.
Its persistent commands take `--storage protected` (the default) or `--storage plaintext`.

## Probe first

`ProtectedTokenStore.ProbeAsync` probes the current OS's store and returns `ServiceMissing` on an
OS without one. Each platform store has the same
`static ValueTask<ProtectedStoreAvailability> ProbeAsync(CancellationToken)`. The probe
reads and writes no session or key, never prompts, and finishes within the keyring deadline
(10 seconds). It lets a host tell the user what to do before a login fails:

| Value | Meaning |
|---|---|
| `Available` | The keyring is usable. |
| `ServiceMissing` | No libsecret library or Secret Service, or no default collection (Linux); also returned on another OS. |
| `NoSession` | No D-Bus session bus (Linux: neither `DBUS_SESSION_BUS_ADDRESS` nor a `$XDG_RUNTIME_DIR/bus` socket), or no default keychain or one that cannot report its status (macOS). |
| `Locked` | The default collection or keychain is locked. |
| `Refused` | Any other failure, or the keyring did not answer in time. |

On Windows the probe returns `Available` unless DPAPI fails a protect and unprotect round trip of
throwaway bytes. The sample's `probe` command takes no `--storage` option: it always probes the host
OS's protected store and prints `{"availability":"<value>"}`.

A suggested message when the probe is not `Available`, such as on a server or container without a
Secret Service: "No usable keyring on this machine. To store tokens unencrypted instead, run with
`--storage plaintext`." Choosing plaintext after a failed probe is the host's explicit decision;
nothing in the library does it for the user. Operations on an unusable keyring fail with
`StorageUnavailable`, which never creates or replaces a key, so a locked keyring or an SSH session
cannot invalidate a store's sessions.

## macOS: signing and the "allow access" dialog

The key's keychain item keeps the default access control: only the program that created it reads
it silently. Sign your CLI with a stable identity, so that it keeps silent access across updates.
An unsigned CLI is a different program after each update and gets the system "allow access" dialog
the first time it reads the key. In a session without a GUI (SSH, CI) the read fails at once with
`StorageUnavailable` until the user approves it at the Mac. Keychain reads wait up to 60 seconds
for that dialog; other keychain calls use the 10-second deadline. The store uses the login
keychain, not the data-protection keychain, which needs entitlements a CLI does not have.

The probe only reads the default keychain's status; it cannot see the "allow access" dialog. Over
SSH it reports `Locked` when the user has no GUI login (the login keychain stays locked), or
`Available` when the user is logged in at the Mac, and in that case reads can still fail with
`StorageUnavailable` until the user approves the dialog there. The store never prompts to unlock
a keychain: before every key read, save, or delete it checks the default keychain's status, and
a locked keychain (or one whose status cannot be read) is `StorageUnavailable` without touching
the item. "Allow access" is the only dialog the library can cause.

The trusted creator is the executable macOS sees. A framework-dependent CLI launched as
`dotnet app.dll` runs inside the `dotnet` host, so `dotnet` becomes the creator and any program it
hosts reads the key silently. Ship the CLI as its apphost executable or as a Native AOT binary,
signed with a stable identity, so that only your CLI is trusted.

## Linux: libsecret and the default collection

The store needs `libsecret-1.so.0`, a D-Bus session bus, and an unlocked default collection (for
example GNOME Keyring or KWallet's Secret Service). It never shows an unlock prompt: a locked
collection is `StorageUnavailable`. Servers and containers usually have none of these; use
`--storage plaintext` there, or provide a keyring.

Two limits follow from how the store checks the collection:

- Before any key lookup, store, or delete, the store checks only the collection behind the
  `default` alias. libsecret's lookup searches every collection. If a user re-points the default
  alias after a key was saved and the old collection is locked, a lookup can trigger the desktop
  unlock prompt. The 10-second deadline bounds the wait, after which the call fails with
  `StorageUnavailable`.
- The locked check and the call that follows are not atomic. A collection that locks between them
  makes the call fail with `StorageUnavailable` within the deadline.

## When the key is lost

The key can be lost: a keyring reset, a new machine, or a copied storage directory. Records cannot
be decrypted without it, and they read as `StorageCorrupt`. Nothing but the session is lost: the
user logs in once, and the next write creates a new key and key id (and deletes the old keyring entry
when it can). Status and token acquisition report `StorageCorrupt` until then; logout removes the
records. A key is created only when the store has no `store.json` or its key is definitively
not found, never because the keyring was unavailable.

One case needs manual recovery. A keyring entry that exists but is not a 32-byte key is also
`StorageCorrupt`, and the store never replaces it, so it blocks every write, login included. To
recover, remove the store directory and its keyring entry (service `Bijecta.CliAuth`, named by the key
id in `store.json`); see [ADR 0011](../decisions/0011-protected-storage.md). A store directory whose
`store.json` comes from a newer format reads as `StorageCorrupt` and is left alone, so a downgrade
never destroys it.

On Windows, a `store.key` that DPAPI rejects (a damaged file, or one copied from another user or
machine) counts as the key being lost, and so does a malformed `store.key` (too short to hold a
blob, or larger than 1 MiB). The store's own atomic writes never produce either; replacing the file
on the next write costs one login, where refusing it would block every write.

Logout removes records and never the key.

## Moving from plaintext

Protected and plaintext stores never read each other's records, and a profile's session key covers
its persistence mode. Moving is therefore a new store: the user logs in once with protected storage,
then logs out of the plaintext store to remove the old records. The library does not copy plaintext
tokens into protected storage ([ADR 0008](../decisions/0008-plaintext-persistence-integration.md)).
The two stores can share a directory; their file names differ (`.json` and `.session`).

## Errors

No protected store adds an `AuthErrorCode`: a missing or refused keyring is `StorageUnavailable`,
an undecryptable record or malformed key is `StorageCorrupt`, and an unsafe location is
`StorageInsecure`. Native error details are not exposed; hosts that need the reason use the probe.
