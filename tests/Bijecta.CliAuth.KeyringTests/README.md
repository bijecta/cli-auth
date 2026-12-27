# Keyring tests

Tests that talk to a real OS keyring: Windows DPAPI, the macOS Keychain, and the Linux Secret Service.
They carry `[Trait("Category", "Keyring")]` and call `KeyringTestSupport.RequireAvailable`
with the store's probe result: an unavailable keyring skips the test locally, and fails it when
`CLIAUTH_REQUIRE_KEYRING=1`, which CI sets after preparing a keyring on each OS.

This project references the three platform packages and the selection package
(`Bijecta.CliAuth.Storage.Protected`) and gets `InternalsVisibleTo` from each. The shared
internal types compiled into every platform assembly are ambiguous here. Name only public
types, or internals declared in a single assembly. The conformance suite is linked from
`../Shared.Conformance`, with a subclass per store. `KeyringTestSupportTests` tests the support code itself, and `KeyringTestHelpers.cs` holds the helpers the
three per-OS files share (synthetic sessions and keys, a timer-armed fake clock, temporary directories).

- `ProtectedTokenStoreTests.cs` (every OS): the selection package returns the current OS's store without creating
  the directory and rejects an invalid directory. On another OS (through an internal seam) it throws
  `StorageUnavailable` and its probe returns `ServiceMissing`. Its probe matches the platform's and observes
  cancellation.
  `ReadsASessionThePlatformStoreWrote` needs the real keyring: the platform store writes, the selected store reads.
- `DpapiStoreTests.cs` (Windows): the conformance suite, the probe, `KeyFileHoldsNoRawKey`,
  `ForeignOrDamagedKeyFileIsNotFoundAndLoginRecovers` (a damaged blob and a foreign master-key GUID read as not
  found), and the invalid-directory check run against real DPAPI on Windows and skip elsewhere;
  `ConstructingOnAnotherOsIsStorageUnavailable` runs on macOS and Linux. The `store.key` format, malformed key file,
  error mapping, probe outcomes, and stuck-call deadline tests drive `DpapiKeyProtector` with substitute DPAPI
  operations and a `FakeTimeProvider`, so they run on every OS.
- `KeychainStoreTests.cs` (macOS): the conformance suite, the probe, `ItemIsNamedByServiceAndKeyIdOnly`, and
  `DeletedItemReadsAsCorruptAndLoginRecovers` run against the real default keychain on macOS and skip elsewhere;
  `ConstructingOnAnotherOsIsStorageUnavailable` runs on Windows and Linux. Every item a test adds (service
  `Bijecta.CliAuth`, a random key id as account) is recorded through the store's internal seam and deleted on
  disposal, even after a failure (every delete is attempted, then failures are rethrown);
  `security find-generic-password -s Bijecta.CliAuth` should then find nothing. The
  status mapping, locked keychain, duplicate-item update, probe outcomes, and stuck-call deadline tests (60 s for reads, 10 s for
  everything else) drive `KeychainKeyProtector` with substitute keychain operations, so they run on every OS.
- `SecretServiceStoreTests.cs` (Linux): the conformance suite, the probe, `ProbeWithoutSessionBusIsNoSession`,
  `SecretIsFoundByServiceAndKeyIdOnly`, `DeletedItemReadsAsCorruptAndLoginRecovers`, and the invalid-directory check
  run against the real Secret Service on Linux (CI: gnome-keyring under `dbus-run-session`) and skip elsewhere;
  `ConstructingOnAnotherOsIsStorageUnavailable` runs on Windows and macOS. `ProbeWithoutSessionBusIsNoSession` and
  `CreatingTheSelectedStoreNeedsNoKeyring` start `Bijecta.CliAuth.SessionProcess` (copied into `SessionProcess/` beside the tests) without
  `DBUS_SESSION_BUS_ADDRESS` and with `XDG_RUNTIME_DIR` set to an empty directory. Every secret a test stores is recorded and cleared on disposal, even after a failure.
  The status mapping, locked-collection, probe outcomes, Base64 secret, schema layout, and stuck-call deadline tests
  (10 s for lookup, store, clear, and the probe) drive `SecretServiceKeyProtector` with substitute operations, so they
  run on every OS.

No real credentials are used: records and keys are synthetic and live under a temporary directory or a
throwaway keyring entry.
