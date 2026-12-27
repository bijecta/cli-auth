# 0011: Protected storage: encrypted session files with an OS-protected key

Status: Accepted (2026-12-02; maintainer choices: encrypted files, creator-only Keychain access)

Date: 2026-12-02 (roadmap milestone 3)

## Context

ADR 0005 shipped explicitly selected plaintext files first and left protected storage open: direct
native credential stores versus encrypted envelopes, key provisioning, loss and recovery, migration, and
runtime support. The 2026-12-02 re-plan moved protected storage ahead of the HTTP layer and the first
preview: the library aims at gh/az-style login for team and ops CLIs, and a CLI that keeps refresh tokens
in plaintext files is unlikely to pass a team's security review.

What already exists and must keep working:

- `ITokenStore` and `ISessionLockProvider` in Core; `PersistenceMode.Protected` is already the
  default required persistence and part of session-key derivation.
- `FileTokenStore` (plaintext): bounded reads, staged and flushed writes with atomic replacement (native
  publication on Windows), logout by deletion, orphaned staging cleanup, private-location checks
  (ADR 0008), and cross-process leases (ADR 0006), all tested on Ubuntu, Windows, and macOS, including
  process races.
- The coordinator treats an unreadable record as `StorageCorrupt`; explicit login may replace a corrupt
  record and logout removes it (ADRs 0007, 0008).
- Package rules: platform storage packages reference Core only, never one another; Core and Extensions
  never reference a backend; shared storage internals are source (`Shared.Storage`), not a package.

Two designs were compared with the maintainer (see Alternatives). The maintainer chose encrypted files.

## Decision

### Shape

Each session stays one file in a host-selected directory, as with the plaintext store, but its contents
are encrypted. Only one small random key per store directory lives in OS-protected storage. Everything
that makes the file store correct (atomic replacement, leases, location checks, logout, orphan cleanup)
is reused unchanged.

### Packages and public API

- `Bijecta.CliAuth.Storage.MacOS`: `KeychainTokenStore`, key in the user's login keychain.
- `Bijecta.CliAuth.Storage.Windows`: `DpapiTokenStore`, key protected with DPAPI for the current user.
- `Bijecta.CliAuth.Storage.Linux`: `SecretServiceTokenStore`, key in the Secret Service (libsecret).

Each is a public sealed class implementing `ITokenStore` and `ISessionLockProvider`, declares
`PersistenceMode.Protected` without I/O, and takes an absolute storage directory like `FileTokenStore`.
Each is marked `[SupportedOSPlatform]` for its OS, so the platform analyzer flags misuse at build time;
constructing one on another OS throws `CliAuthException(StorageUnavailable)`. Selection stays explicit and
two-sided (ADR 0008): the host requires `Protected` and passes one of these stores. A backend is selected
by OS only when the host calls the selection package (below), and there is no fallback to plaintext.

Each store also has a static availability probe, `ProbeAsync(CancellationToken)`, returning Core's new
`ProtectedStoreAvailability` enum (`Available`, `ServiceMissing` for a missing library or Secret Service,
`NoSession` for no session bus or no user keychain, `Locked`, `Refused`). It takes no directory, reads and
writes no session or key, never prompts, and finishes within the keyring deadline below. On Windows it
returns `Available` unless DPAPI fails a protect/unprotect round trip of throwaway bytes. It lets a host
decide up front and tell the user what to do, such as "no keyring on this machine: pass
`--storage plaintext` to store tokens unencrypted". Choosing plaintext after a failed probe is the host's
explicit decision, not a library fallback. The enum lives in Core because it is provider- and
platform-neutral and the three packages share it.

### Platform selection package

`Bijecta.CliAuth.Storage.Protected` lets a host that ships for several OSes choose protected storage in one
line, with or without dependency injection. It has one public static class:

- `ProtectedTokenStore.ForCurrentPlatform(storageDirectory)` returns the current OS's platform store as an
  `ITokenStore`, which also provides the session locks. Files, keys, locks, deadlines and error codes are
  that store's, so a host that moves to this call keeps its sessions when the directory stays the same.
  Like the constructors it does no I/O.
- `ProtectedTokenStore.ProbeAsync(CancellationToken)` is the current OS's store probe.

On an OS without a protected store the factory throws `CliAuthException(StorageUnavailable)`, before it
looks at the directory, and the probe returns `ServiceMissing`. The package never falls back to plaintext,
and nothing in the library calls it: the host does.

It references Core and the three platform packages, and nothing else. A host that runs on one OS can still
reference that platform package alone. The OS checks stand directly around each platform type, which the
platform analyzer needs and which lets a Native AOT publish drop the other two stores.

It is a factory that returns the platform store, not a wrapping store class, which would repeat every
store member for little gain. It is not part of Extensions, where hosts that use only Core would need the
dependency injection package and every Extensions user would get all three platform packages.

### Shared code

The file machinery moves from `Bijecta.CliAuth.Storage.File/Internal` into `Shared.Storage` and is
compiled into the File package and each platform package: location checks, leases (`UnixSessionLock`,
Windows locking), Windows publication, staging and orphan cleanup, and the session JSON serializer. A
shared internal record store reads and writes opaque bytes with today's guarantees; a codec turns a
`StoredSession` into those bytes: plaintext JSON for the File store, encrypted JSON for protected stores.
The plaintext store's file names, format, and behaviour do not change; its existing tests guard the move.

### File format

- One file per session, `<session key>.session`, beside the existing `.lock` files. Plaintext stores keep
  `<session key>.json`, so the two never read each other's records.
- Contents: a fixed header (magic `BCAP`, format version byte `1`, 12-byte random nonce), then the
  AES-256-GCM ciphertext of the existing session JSON, then the 16-byte tag.
- Associated data: `Bijecta.CliAuth.Protected/v1`, the format version, the key id, and the session key.
  A record copied to another session's file name or another store fails authentication.
- Associated-data bytes: the domain string in UTF-8, the version byte, the key id as 16 bytes big-endian, then the
  session key in UTF-8, with no separators.
- A fresh random nonce for every write. One key encrypts few records, far below GCM's random-nonce limits.
- The existing 1 MiB read bound applies to the whole file, so a write's session JSON may be at most 1 MiB − 33
  bytes (header and tag); a larger session is `InvalidRequest`.
- `System.Security.Cryptography.AesGcm`. Its support on all three OSes is the first thing tested.

### Key lifecycle

- A store directory holds `store.json` (unencrypted, private file): format version and a random 128-bit
  key id. The OS keyring entry is named by service `Bijecta.CliAuth` and that key id, so names reveal no
  user, profile, or path, and moving the directory keeps working.
- The key is 32 random bytes, created on the first write under a store-wide lease (the existing lease
  provider, on a fixed lock name), so two processes never create two keys. Reads never create a key.
- The store-wide lease waits 75 seconds, longer than the 60-second macOS read deadline plus margin; contention
  beyond that is `SessionBusy`.
- Every key lookup has three outcomes: **found**, **definitively not found**, or **unavailable**.
  Not found means the OS said so (`errSecItemNotFound`; a libsecret lookup returning no secret and no
  error; on Windows no `store.key`, or DPAPI rejecting its blob as invalid or as another user's or
  machine's: `ERROR_INVALID_DATA`, `NTE_BAD_DATA`, `NTE_BAD_KEY_STATE`). Locked, refused, no session bus, a missing library, a timeout, or any
  other failure is unavailable.
- A new key and key id are created, under the store-wide lease, only when `store.json` is missing or
  unreadable, or its key is definitively not found (keyring reset, new machine, copied directory).
  Unavailable never creates a key: the operation fails with `StorageUnavailable`, so a locked keyring or
  an SSH session cannot invalidate a store's sessions.
- A `store.json` from an unknown format version (a numeric format other than 1, or properties beyond `format` and
  `keyId`) reads as `StorageCorrupt` and is never replaced, so a downgrade never destroys a newer store.
- Records encrypted under another key, or that fail authentication with the current key, read as
  `StorageCorrupt`; that never replaces the key. Existing behaviour then applies: status and token
  acquisition report `StorageCorrupt`, explicit login replaces the record under the current key, and
  logout removes it. Nothing is lost that a login does not restore.
- A keyring entry that is present but malformed (not a 32-byte key) is reported as `StorageCorrupt` and is
  never replaced, so it blocks writes, including login; recovery is manual (remove the store directory and its
  keyring entry). A later reset method may automate this.
- When a key is replaced and the old key id is known, the old keyring entry is deleted (best effort), so
  replacements leave no orphans. Logout removes records, never the key. No scheduled key rotation in this
  milestone; a later method may delete a store's key and records together.
- A keyring save abandoned at its deadline may still complete later, so a rare orphaned keyring entry is
  possible; deletion of old entries is best effort.

### Platform key storage

- **macOS:** a generic password item in the default (login) keychain through Security.framework
  (`SecItemAdd`, `SecItemCopyMatching`, `SecItemUpdate`, `SecItemDelete`) with `LibraryImport`. The
  data-protection keychain needs entitlements a CLI does not have. The item keeps the default access
  control (maintainer decision, 2026-12-02): only the creating program reads it silently. A CLI signed
  with a stable identity keeps silent access across updates. An unsigned CLI gets the system "allow
  access" dialog after each update; in a session without a GUI (SSH, CI) the read fails at once with
  `errSecInteractionNotAllowed`, which is `StorageUnavailable`, until the user approves at the Mac. The
  usage docs tell teams to sign their CLI and explain the dialog. Before every read, save, and delete the
  store checks the default keychain's status (as the probe does) and treats a locked keychain, or one
  whose status cannot be read, as `StorageUnavailable` without calling the item API, so the only
  library-initiated dialog remains "allow access"; the probe reports such a keychain as `Locked`.
- **Windows:** the key is stored in the store directory as `store.key`, encrypted with DPAPI
  (`CryptProtectData`/`CryptUnprotectData`, current user, `CRYPTPROTECT_UI_FORBIDDEN`) through
  `LibraryImport`. DPAPI works without an interactive logon session, unlike Credential Manager over SSH.
  The file gets the same private ACL checks as session files. A blob DPAPI rejects as invalid or as
  another user's or machine's (copied directory, new machine) is definitively not found, so the next
  write replaces it: one login.
- **Linux:** the key is stored through libsecret (`libsecret-1.so.0`) with its non-variadic `v`
  functions (`secret_password_storev_sync`, `secret_password_lookupv_sync`, `secret_password_clearv_sync`)
  and a fixed schema, through `LibraryImport`. A missing library, no D-Bus session bus, or a locked
  collection that cannot prompt is `StorageUnavailable`, never a fallback. Servers and containers
  without a Secret Service therefore need the explicit plaintext store, and the docs say so.

### Deadlines and threads

Native keyring calls never show library-initiated UI where the API allows forbidding it (DPAPI with
`CRYPTPROTECT_UI_FORBIDDEN`; no libsecret or keychain unlock prompt). The one exception is the macOS "allow access"
dialog described above, which is how a user re-grants access after an unsigned update. Each call runs off
the caller's thread and honours the operation's cancellation token, with a deadline of 10 seconds, or 60
seconds for a macOS keychain read that may be waiting on that dialog: libsecret calls get a `GCancellable`
that is cancelled on either; a macOS call that outlives its deadline is abandoned and reported as
unavailable. A stuck keyring therefore fails with `StorageUnavailable` instead of holding a session lease
indefinitely and leaving other processes with `SessionBusy`. The resolved key is cached per store
instance, so most operations make no keyring call.

`KeyringCall` owns the Store key's bytes. A loaded key that the caller never receives, because of a deadline,
cancellation or failure, is cleared when its call ends. A save works on its own copy, made before the call is
queued and cleared when the call ends, so the caller can clear its own array as soon as the save completes or
fails. Clearing shortens how long key bytes stay in memory and is not a guarantee: the runtime may have copied
them, and on macOS the system also holds a copy that the library releases but cannot clear.

### Errors

No new `AuthErrorCode`. A missing or refused keyring is `StorageUnavailable`; an undecryptable record is
`StorageCorrupt`; an unsafe location is `StorageInsecure`. Hosts that need the reason use the probe.
Native error details stay internal, as with Windows publication today.

### Migration

Moving from plaintext to protected storage is a new store and a new session key (ADR 0008), so users log
in once. The library does not copy plaintext tokens into protected storage. A host may remove the old
plaintext records with logout.

### Testing

- Test first: crypto and format tests (round trip, tampering, wrong key, wrong session key, truncation,
  oversize, nonce uniqueness) and key-lifecycle tests (create once under concurrency, key loss reads as
  corrupt, next write rotates the key id) against a fake key protector, on every OS.
- One store conformance suite, run against the plaintext store, each protected store with the fake key
  protector, and each protected store with its real keyring on its own OS.
- Real keyrings in hosted CI: Windows DPAPI as the runner user; a temporary unlocked keychain on macOS,
  created and set as default in a setup step; on Ubuntu, `gnome-keyring` and `libsecret-1-0` installed and
  the test step run under `dbus-run-session` with an unlocked `gnome-keyring-daemon`. Real-keyring tests
  carry a `Keyring` trait and skip when their OS's keyring is absent locally, but fail in CI
  (`CLIAUTH_REQUIRE_KEYRING=1`), like the provider tests' required list. These steps go inside the
  existing required jobs; their names do not change.
- The cross-process race tests also run against the protected store for the host OS.
- The Native AOT smoke test logs out, lists, and checks `token` against a protected store on each OS.

## Consequences

- The plaintext store and its tests stay as they are, after a source move into `Shared.Storage`.
- Three platform packages gain real code, marked by OS, with native calls through `LibraryImport` only.
- Copying a protected store directory to another machine or user exposes nothing: its key does not come
  along. A process running as the same user can still read the key, as ADR 0005's threat model already
  accepts.
- On Windows the key file sits beside the records; DPAPI, not the directory, is what protects it.
- The sample uses protected storage by default and plaintext only with an explicit flag.

## Alternatives considered

- **Tokens directly in the keyring, one item per session (the gh approach).** Rejected: file leases
  would no longer cover the data, so each OS needs a new locking design; Windows credentials hold about
  2.5 KB, smaller than some Entra token sets, so records would need chunking; session listing and logout
  would differ per OS.
- **Credential Manager for the Windows key.** Rejected for now: it needs an interactive logon session
  and fails over SSH, which ops users rely on. DPAPI covers the same user boundary.
- **Talking D-Bus directly on Linux (for example Tmds.DBus.Protocol).** Rejected for now: it would
  reimplement the Secret Service session protocol. libsecret is present wherever a Secret Service runs.
- **Deriving the key from a user passphrase.** Rejected: it prompts, which breaks silent token
  acquisition and scripts.
