# Keyring tests

Tests that talk to a real OS keyring: Windows DPAPI, the macOS Keychain, and the Linux Secret Service.
They carry `[Trait("Category", "Keyring")]` (from Tasks 7–9) and call `KeyringTestSupport.RequireAvailable`
with the store's probe result: an unavailable keyring skips the test locally, and fails it when
`CLIAUTH_REQUIRE_KEYRING=1`, which CI sets after preparing a keyring on each OS.

This project references all three platform packages and gets `InternalsVisibleTo` from each, so the shared
internal types compiled into every assembly are ambiguous here. Name only public types, or internals declared
in a single platform assembly. The conformance suite is linked from `../Shared.Conformance`, with a subclass per
store. `KeyringTestSupportTests` tests the support code itself.

- `DpapiStoreTests.cs` (Windows): the conformance suite, the probe, and `KeyFileHoldsNoRawKey` run against real
  DPAPI on Windows and skip elsewhere; `ConstructingOnAnotherOsIsStorageUnavailable` runs on macOS and Linux. The
  `store.key` format, error mapping, and stuck-call deadline tests drive `DpapiKeyProtector` with substitute DPAPI
  operations and a `FakeTimeProvider`, so they run on every OS.
- `KeychainStoreTests.cs` (macOS): the conformance suite, the probe, `ItemIsNamedByServiceAndKeyIdOnly`, and
  `DeletedItemReadsAsCorruptAndLoginRecovers` run against the real default keychain on macOS and skip elsewhere;
  `ConstructingOnAnotherOsIsStorageUnavailable` runs on Windows and Linux. Every item a test adds (service
  `Bijecta.CliAuth`, a random key id as account) is recorded through the store's internal seam and deleted on
  disposal, even after a failure; `security find-generic-password -s Bijecta.CliAuth` should then find nothing. The
  status mapping, duplicate-item update, probe outcomes, and stuck-call deadline tests (60 s for reads, 10 s for
  everything else) drive `KeychainKeyProtector` with substitute keychain operations, so they run on every OS.

No real credentials are used: records and keys are synthetic and live under a temporary directory or a
throwaway keyring entry.
