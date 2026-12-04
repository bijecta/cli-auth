# Keyring tests

Tests that talk to a real OS keyring: Windows DPAPI, the macOS Keychain, and the Linux Secret Service.
They carry `[Trait("Category", "Keyring")]` (from Tasks 7–9) and call `KeyringTestSupport.RequireAvailable`
with the store's probe result: an unavailable keyring skips the test locally, and fails it when
`CLIAUTH_REQUIRE_KEYRING=1`, which CI sets after preparing a keyring on each OS.

This project references all three platform packages and gets `InternalsVisibleTo` from each, so the shared
internal types compiled into every assembly are ambiguous here. Name only public types, or internals declared
in a single platform assembly. The conformance suite is linked from `../Shared.Conformance`; Tasks 7–9 add a
subclass per store. Until then `KeyringTestSupportTests` is a placeholder that tests the support code itself.
No real credentials are used: records and keys are synthetic and live under a temporary directory or a
throwaway keyring entry.
