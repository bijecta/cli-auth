# Roadmap

This is the plain, ordered plan from here to a stable release. It says where the
project is going and what "done" means for each milestone. Detailed checklists for
an active milestone live in their own plan file (as [storage-plan.md](storage-plan.md)
did for storage); architecture choices live in [ADRs](decisions/).

Last updated: 2026-12-04.

## Direction

Bijecta.CliAuth is an open-source library for teams, including ops teams, building
.NET CLI tools that sign users in, in the spirit of `gh auth login` and `az login`.
Login has to be complete and safe before the library helps call APIs. That means
browser and device login, refresh, status, logout, tokens kept in the OS keyring,
and use in scripts and over SSH. The order below follows from that (re-planned
2026-12-02 with the maintainer): keyring storage, then login ergonomics, then the
HTTP and DI layer, then the first preview.

## Current focus

- Done: Core contracts, browser PKCE and device login, session coordination, memory
  storage, plaintext file storage with cross-process leases, logout, session listing,
  and private-location checks ([storage plan](storage-plan.md), ADRs 0004–0008).
- Done: milestone 0 (AOT guard, PR #5) and milestone 1 (silent refresh, PR #7,
  [ADR 0009](decisions/0009-silent-refresh.md)).
- Done: milestone 2 (provider compatibility) for Keycloak, Duende IdentityServer, Auth0
  (PR #10), and Microsoft Entra ID (PR #12, merged as `8f76f5b`; hosted runs 42305996399
  and 42306759178). The providers workflow runs nightly and on push to main, requiring
  `Auth0,Entra`. Okta is paused and no longer blocks later milestones. Google and GitHub
  are dropped ([ADR 0010](decisions/0010-provider-compatibility.md) section 5).
- Done: re-plan (PR #14, branch `roadmap/keyring-first`): roadmap reordered, Google and
  GitHub removed from the compatibility tables, ADR 0010 section 5, and OS-independent CI
  steps on Linux only. The unpushed Google branch `milestone-2/phase-5-google` is
  abandoned, not merged; its uncommitted test code and guide are in a local stash.
- Active: milestone 3 (protected storage). The maintainer chose encrypted session files
  with one OS-protected key per store directory, creator-only Keychain access, and
  libraries targeting `net10.0;net11.0` with C# 15. Accepted on 2026-12-02:
  [ADR 0011](decisions/0011-protected-storage.md) and the toolchain amendment to
  [ADR 0003](decisions/0003-protocol-dependency-selection.md). The task-by-task
  implementation plan is internal: it lives in the parent workspace, outside Git.
- Done: the milestone 3 toolchain step (PR #16, merged as `deb747d`; hosted run: all seven checks passed,
  Ubuntu job 922 tests across both targets): .NET SDK 11.0.100, libraries and tests on `net10.0;net11.0`,
  `LangVersion` 15, sample and helper processes on `net11.0`, CI installs the .NET 10 runtime next to the
  pinned SDK. C# 15 findings are in the ADR 0003 amendment.
- Done: PR B (protected core, Tasks 2–5) merged as PR #17 (`16eb3d0`); final hosted run on `776881c` passed all
  seven checks.
- PR C (platform stores, Tasks 6–9) in progress on branch `milestone-3/platform-stores` (PR #18). Task 6: Core's
  `ProtectedStoreAvailability` enum (unit-tested), `tests/Bijecta.CliAuth.KeyringTests` (links the conformance suite;
  `KeyringTestSupport.RequireAvailable` skips, or fails under `CLIAUTH_REQUIRE_KEYRING=1`), `InternalsVisibleTo` for
  the three platform assemblies, and CI keyrings (macOS keychain, Linux gnome-keyring under `dbus-run-session`,
  `CLIAUTH_REQUIRE_KEYRING=1` on the test steps). Hosted run 47426621143 on `4886a76`: all seven checks passed; the
  macOS keychain, Linux Secret Service, and Linux test-under-D-Bus steps ran.
  Task 7 done locally: Windows `DpapiTokenStore` (`[SupportedOSPlatform("windows")]`, throws `StorageUnavailable` on
  another OS, `[DebuggerDisplay]` without the path, `ProbeAsync` by a throwaway DPAPI round trip), `DpapiKeyProtector`
  (`store.key` = key id's 16 bytes big-endian + DPAPI blob, written through `SessionRecordFiles`; `ERROR_INVALID_DATA`
  or `NTE_BAD_DATA` is not found, other failures unavailable; every DPAPI call under `KeyringCall` with an injectable
  clock), and `Crypt32` (`LibraryImport`, `CRYPTPROTECT_UI_FORBIDDEN`, fixed entropy, native output zeroed and
  `LocalFree`d). Tests in `DpapiStoreTests.cs`: real-DPAPI conformance, probe, and `KeyFileHoldsNoRawKey` on Windows;
  `ConstructingOnAnotherOsIsStorageUnavailable` on macOS/Linux; stuck protect/unprotect deadline, lookup outcomes,
  protect failure, and key-id-checked delete on every OS through substitute DPAPI operations. Verified on macOS:
  `net11.0` solution tests (Windows tests skip), both format checks, locked restore, zero-warning Release build, and
  the Windows library's `IsAotCompatible` build clean. Hosted run 47429661872 on `aff6125`: all seven checks passed;
  the Windows job ran 24 KeyringTests on each of `net10.0` and `net11.0` (2 skipped by design).
  Task 8 done locally: macOS `KeychainTokenStore` (`[SupportedOSPlatform("macos")]`, throws `StorageUnavailable` on
  another OS before any validation, `[DebuggerDisplay]` without the path, `ProbeAsync`: `SecKeychainCopyDefault`
  failing is `NoSession`, no unlocked bit is `Locked`, a failure or the 10 s deadline is `Refused`, another OS is
  `ServiceMissing`), `KeychainKeyProtector` (generic password: service `Bijecta.CliAuth`, account the key id, label
  `Bijecta.CliAuth store key`, default access control, no authentication-UI override; `errSecItemNotFound` is not
  found, any other status unavailable; `errSecDuplicateItem` on add updates; reads under the 60 s
  `InteractiveReadDeadline`, add/update/delete and the probe under the 10 s deadline, all through an injectable
  clock and substitute keychain operations), and `SecurityFramework` (`LibraryImport` only, constants read once with
  `NativeLibrary.GetExport`, every created or copied CF object released). Directory validation now lives only in
  `ProtectedFileStore` (a protector-factory constructor); `DpapiTokenStore` uses it too, keeping its OS check first.
  Tests in `KeychainStoreTests.cs`: real-keychain conformance, probe, `ItemIsNamedByServiceAndKeyIdOnly`, and
  `DeletedItemReadsAsCorruptAndLoginRecovers` on macOS, with every added item recorded and deleted; other-OS refusal
  on Windows/Linux; stuck read (60 s), save and delete (10 s) and probe deadlines, status mapping, duplicate update,
  and probe outcomes on every OS. Verified on macOS against the real login keychain: KeyringTests `net11.0` (5
  consecutive runs, no item left behind), `net11.0` solution tests, both format checks, locked restore, zero-warning
  Release build, and both platform libraries' `IsAotCompatible` builds clean. Hosted run 47431749792 on `9c2ff82`:
  the macOS job ran 37 KeyringTests on each of `net10.0` and `net11.0` against a real CI keychain (12 skipped by
  design), and all build and AOT jobs passed; one Keycloak browser test failed on `net10.0` with a browser-launch
  error unrelated to the change and was re-run.
  Task 9 done locally: Linux `SecretServiceTokenStore` (`[SupportedOSPlatform("linux")]`, throws `StorageUnavailable`
  on another OS before any validation, `[DebuggerDisplay]` without the path, `ProbeAsync`: no `libsecret-1.so.0` is
  `ServiceMissing`, no `DBUS_SESSION_BUS_ADDRESS` is `NoSession`, a Secret Service error or no default collection is
  `ServiceMissing`, a locked default collection is `Locked`, a failure or the 10 s deadline is `Refused`, another OS
  is `ServiceMissing`), `SecretServiceKeyProtector` (schema `dev.bijecta.CliAuth.StoreKey`, string attributes
  `service` = `Bijecta.CliAuth` and `key-id`, label `Bijecta.CliAuth store key`, the key in Base64 as the secret in
  the `default` collection; a locked, missing, or unreachable default collection is unavailable before any lookup,
  store, or clear, so nothing prompts; a lookup returning no secret and no `GError` is not found, any `GError`
  unavailable; a secret that is not Base64 reads as an empty key, so `StorageCorrupt`; every call, the collection
  check included, under the 10 s deadline with a `GCancellable` cancelled by the call's token), and `LibSecret`
  (`LibraryImport` only, the non-variadic `v` functions, a 592-byte `SecretSchema` allocated once and never freed,
  attribute tables owning `g_strdup` copies, every `GObject`, `GError`, secret, and native buffer released, the Base64
  buffer cleared). `Bijecta.CliAuth.SessionProcess` gains a `probe-secret-service` mode (and a Linux package
  reference) for `ProbeWithoutSessionBusIsNoSession`; KeyringTests copies it beside the tests. The macOS test helper
  `KeychainItems` now attempts every delete before rethrowing. Tests in `SecretServiceStoreTests.cs`: real Secret
  Service conformance, probe, no-session-bus probe, `SecretIsFoundByServiceAndKeyIdOnly`, and
  `DeletedItemReadsAsCorruptAndLoginRecovers` on Linux, with every stored secret recorded and cleared; other-OS
  refusal on Windows/macOS; stuck lookup, store, clear, and probe deadlines (still pending at 9 s), status mapping,
  locked collection, probe outcomes, Base64 secret, and schema layout on every OS. Verified on macOS: KeyringTests
  `net11.0` (Linux tests skip), `net11.0` solution tests, both format checks, locked restore, zero-warning Release
  build, and the Linux and macOS libraries' `IsAotCompatible` builds clean. Hosted run 47434133687 on `8014876`: 7/7
  passed; Linux KeyringTests ran 50 tests on each of `net10.0` and `net11.0` against real gnome-keyring, the only
  SecretService skip being the other-OS test.
  Task 10 done locally: `Bijecta.CliAuth.SessionProcess` references all three platform stores; its second argument
  `protected` selects the host OS's store through the internal `beforePublish` constructor (profiles use
  `PersistenceMode.Protected`, the `STAGED` pause works for protected writes), `delete-key` calls
  `DeleteStoreKeyAsync`, and `probe-secret-service` became `probe` for every OS (the KeyringTests no-session-bus test
  uses it). The helper names only public types and single-assembly internals (shared internals would be CS0433).
  `ProtectedCrossProcessTests`: `ProtectedSessionsAreSharedBetweenProcesses`, `ConcurrentFirstLoginsCreateOneStoreKey`,
  and `ProcessKilledAfterStagingKeepsThePreviousSession`. Keys are created and deleted only by child processes
  (macOS creator-only access); cleanup runs a child `delete-key` and never replaces a test failure. A child `probe`
  skips the tests without a keyring, or fails them under `CLIAUTH_REQUIRE_KEYRING=1`, which the CI test steps set.
  Verified on macOS against the real login keychain: the three tests failed first, then passed ten consecutive runs;
  the full ProcessTests project passed (13 tests); no `Bijecta.CliAuth` keychain item was left behind. Windows and
  Linux cross-process runs await the hosted run (below).
  Hosted run 47436244034 on `2572cf2`: 7/7 passed; ProcessTests ran 13 tests with none skipped on Windows, Ubuntu,
  and macOS for both `net10.0` and `net11.0`, including the protected cross-process tests against DPAPI, libsecret,
  and the keychain.
  Task 11 done locally: the sample's persistent commands take `--storage protected` (default) or `plaintext`; the
  sample itself picks `DpapiTokenStore`, `KeychainTokenStore`, or `SecretServiceTokenStore` by `OperatingSystem`
  (any other OS with protected is `InvalidConfiguration`), and profiles use `PersistenceMode.Protected` or
  `Plaintext` to match; `probe` prints `{"availability":"<value>"}` through the source-generated JSON context, always
  for the host OS's protected store (exit 5 with a hint toward `--storage plaintext` when not `Available`), and
  `StorageUnavailable` errors point to it. The AOT smoke moved to `.github/scripts/aot-smoke.sh`: plaintext checks
  with `--storage plaintext`, then `probe` Available, `list`/`status` None, `token` exit 3, a garbage `.session`
  record read as `StorageCorrupt`, and `logout`; it fails if the protected run leaves `store.json` or `store.key`
  (it never writes a key). The `native-aot` job (names unchanged) now sets up the keychain on macOS and
  gnome-keyring under `dbus-run-session` on Linux, like the build job. Docs: new
  [protected storage guide](usage/protected-storage.md) (store per OS, probe, macOS signing and dialog, Linux
  default-alias and non-atomic locked-check limits, key loss, manual recovery from a malformed entry, moving from
  plaintext), the protected record and `store.json` layout in the
  [file format](usage/session-file-format.md), and README, ARCHITECTURE, and `Shared.Storage` README updates;
  `KeychainTokenStore.ProbeAsync`'s XML doc now says `NoSession` also covers a keychain that cannot report its status.
  Verified on macOS: the smoke script failed against the old sample (no `--storage`), then passed against the
  `osx-arm64` Native AOT publish (plaintext and protected, probe `Available`), and `security find-generic-password -s
  Bijecta.CliAuth` exited 44 afterwards (no keychain item); no lock-file changes. Windows and Linux smoke runs await
  the hosted run.
  Milestone 3 closes when PR #18's final hosted run passes; it is not ticked yet.
- **Next action:** read the hosted run of Task 11 on PR #18 (the three `native-aot` jobs must run the protected smoke
  with probe `Available`), then the whole-branch review of PR #18, then merge.

## Rules for every milestone

- **Native AOT compatible.** CI builds every library with `IsAotCompatible` (trim
  and AOT warnings are errors) and keeps an AOT-published sample working. No
  reflection-based JSON, configuration binding, or dynamic code; native calls use
  `LibraryImport`.
- **Verified on Ubuntu, Windows, and macOS** in hosted CI before a milestone is done.
- **Provider details stay out of Core**; console presentation stays out of libraries.
- **Few ADRs:** extend the ADR that covers a subject instead of adding one per step.

## Milestones

### 0. AOT guard — complete

Lock in AOT compatibility while everything is still clean.

- [x] CI job `Native AOT publish and smoke` builds every library with
  `-p:IsAotCompatible=true` on all three OSes, so new trim/AOT warnings fail CI.
  Libraries are marked trimmable. The property is not set in the projects: its
  analyzers add an implicit `Microsoft.NET.ILLink.Tasks` package whose version follows
  the installed SDK patch (10.0.12 locally, 10.0.14 on the hosted runners), which
  broke locked restore in the first CI run of this branch.
- [x] The sample writes its output with source-generated JSON (`SampleOutput.cs`)
  instead of anonymous-type reflection serialization.
- [x] The same job publishes the sample with
  `-p:PublishAot=true` on all three OSes (warnings are errors) and runs `list`,
  `status`, a corrupt-record `list`, and `logout` against a temporary directory.
- [x] Hosted CI passes on all three OSes. The jobs are required checks on main.

Evidence: `5bfbd02` and `8c302f0` (PR #5); hosted run 41233761664 (pull request)
and 41234014326 (push to main) passed all seven jobs, including the three AOT jobs.
Release build zero warnings; 394 solution tests passed on
macOS (4 Windows-only skipped); forced locked restores (`--force`, which bypasses
NuGet's up-to-date shortcut that hid the lock mismatch locally) pass for both
solutions; the library analysis step failed with IL2026/IL3050 on a probe
reflection call in Storage.File. The first hosted run passed all three AOT jobs. The osx-arm64 AOT publish produced no trim/AOT warnings, and the CI
smoke script passed against the native binary. Locally, Homebrew's source-built SDK
links NativeAOT against OpenSSL and Brotli, so it needs
`LIBRARY_PATH=/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib`; the official SDK
used in CI does not. The sample does not set `PublishAot` in its project, because
that adds runtime-specific entries to its lock file; the AOT job restores unlocked.

Done when: the AOT publish and smoke run pass in hosted CI on all three OSes.

### 1. Silent refresh — complete

Without refresh, every expired access token means a new login, so the library is not
useful yet.

- [x] Refresh expired or nearly expired access tokens with the stored refresh token,
  under the session lease, publishing a new generation with the same epoch.
- [x] Handle refresh-token rotation, revoked or expired refresh tokens
  (`invalid_grant`: credential-free ReauthenticationRequired marker), and transient
  provider failures (session kept, next call retries; no forced login after an unclear
  outcome, which changes SPECS TOK-04).
- [x] Fence stale refreshes: the lease is held through the request and commit, so logout
  or login during a refresh waits and a refresh never overwrites them.
- [x] Early-refresh margin (`OidcProfile.RefreshAhead`, default 5 minutes, last half of
  the lifetime via `AccessToken.ObtainedAtUtc`): transient failures while the current
  token is still valid return that token. Request deadlines: 20 s, 5 s early.
- [x] Sample `token` command printing expiry and scopes, never the token; the AOT smoke
  checks it fails with ReauthenticationRequired (exit 3) without a session.
- [x] Close the open question from ADR 0006/0008: no lease-enforced store mutation APIs
  (ADR 0009).
- [x] Add refresh to the cross-process race tests: one refresh for two processes, a
  process killed mid-refresh, and logout/login waiting for a refresh and still winning.
- [x] Hosted CI passes on all three OSes (run 41254185595, PR #7).

Evidence (local, macOS): Release build zero warnings; 457 solution tests, 453 passed and
4 Windows-only skipped (new: 25 coordinator refresh tests, 20 protocol refresh tests
against the fake provider, 4 process tests, serializer and configuration cases); the
process suite passed 10 consecutive runs; all 11 Keycloak tests passed, including
refresh with strict rotation and `invalid_grant` on reuse of a rotated token; forced
locked restores and format checks pass for both solutions; every library builds with
`-p:IsAotCompatible=true` without warnings; the osx-arm64 Native AOT sample passed the CI
smoke steps including `token`. Parent SPECS TOK-04 and ARCHITECTURE were updated to match.
Review fixes: OAuth errors are read from the JSON body whatever the HTTP status
(`invalid_grant` with 401/403 now ends the session; 401 `invalid_client` keeps its
code), and a response the provider already returned is validated (10 s bound) and
committed despite caller cancellation or the request deadline. Four new cases failed
before the fix and pass after; 461 solution tests, 457 passed and 4 Windows-only
skipped; all 11 Keycloak tests pass again after the fixes.

Done when: refresh works end to end against Keycloak, and the process-race tests
pass on all three OSes.

### 2. Provider compatibility — complete (Okta paused)

Prove the library works with real OAuth/OIDC providers, not only Keycloak.

- Real integration tests (browser and device flows, refresh) against the OIDC
  providers teams run: Keycloak, Duende IdentityServer, Okta, Auth0, and Microsoft
  Entra ID.
- Document each provider's quirks and fix generic issues without provider-specific
  code in Core.
- One configuration guide per provider (app registration, redirect URIs, device flow,
  scopes, refresh), so teams know how to set up their own provider, and a
  compatibility table in the README.

Done when: each listed provider has a passing hosted run and a published guide. Met
for every provider except Okta, which waits for an account and does not block later
milestones.

Plan (from the milestone brief): phase 0 shared groundwork, then one provider per PR.
Decisions extend [ADR 0010](decisions/0010-provider-compatibility.md). Changed on
2026-12-02 (ADR 0010 section 5): Google and GitHub dropped, and MFA requests moved
to milestone 5 next to step-up challenges.

- [x] Phase 0: shared groundwork (PR #8)
  - [x] `tests/Bijecta.CliAuth.ProviderTests` in the integration solution: `CLIAUTH_<KEY>_*` settings,
    skip policy (skip when unconfigured, fail when partial or listed in `CLIAUTH_REQUIRED_PROVIDERS`),
    redaction, shared Chromium, `ProviderBrowser`, the five `ProviderScenarios`, and a Keycloak
    reference provider for the developer fixture.
  - [x] `.github/workflows/providers.yml`: Linux, `providers` environment, dispatch only until the first
    hosted provider; not a required check.
  - [x] `docs/providers/`: compatibility table and legend, guide template, Keycloak guide.
  - [x] ADR 0010 section 1: verification policy.
  - [x] Hosted CI green on the phase 0 PR: run 41502186630, all seven jobs (the required integration job
    now also builds and runs the harness tests).
- [x] Phase 1: Duende IdentityServer (PR #9)
  - [x] Research against Duende's docs: any-port loopback via `AddAppAuthRedirectUriValidator()`,
    `OneTimeOnly` strict rotation (default `ReUse`), separate device client, discovery fields. No Core change.
  - [x] In-process fixture with minimal UI; five shared scenarios plus a discovery check pass locally.
  - [x] [Duende guide](providers/duende.md), table row (hosted cells pending), ADR 0010 section 2.
  - [x] Hosted CI green on the phase 1 PR (run 41518115392); table cells marked ✅.

Phase 1 evidence (local, macOS, 2026-11-02): both solutions restore locked, build with zero warnings, and pass the
format check; deterministic suite 461 tests, 457 passed, 4 Windows-only skipped; integration solution 51 tests,
46 passed (11 Keycloak, 29 harness, 6 Duende), 5 Keycloak reference scenarios skipped without variables. Of four
integration-solution runs, the first failed in the disposable Keycloak suite's fixture setup before any test (the
message was not captured; that suite alone then passed 11/11) and the next three passed. The hosted job passed.
- [ ] Phase 2: Okta (paused: the free plan needs a business email to sign up).
  Decisions recorded 2026-11-02: custom `default` authorization server, fixed port
  43823 with a one-time any-port probe, rotation with a 0 s grace period, consent
  denial through a separate app if Okta allows it.
- [x] Phase 3: Auth0 (PR #10; hosted run 41724808616)
- [x] Phase 4: Microsoft Entra ID (PR #12; hosted run 42305996399)
- Dropped: phase 5 Google (its native clients need a client secret, which Core does
  not send) and phase 6 GitHub (plain OAuth without OIDC ID tokens).
- Moved: phase 7 MFA requests, to milestone 5.
- [x] Phase 8: compatibility tables and README list only the providers in scope
  (re-plan branch).

Phase 0 evidence (local, macOS, 2026-11-01): integration solution Release build without warnings; the
provider project ran 29 harness tests passed and 5 scenarios skipped with no variables set; against the
developer Keycloak fixture (26.8.1, realm re-imported), three consecutive runs passed browser, device,
refresh, and SSO scenarios, with consent denial skipped as declared. One earlier device run hit the
3-minute test timeout before the page step handled Keycloak's device consent page; it did not recur.

### 3. Protected storage

Keep tokens in the OS keyring by default, as `gh` and `az` do. Plaintext files stay an
explicit, clearly labeled opt-in. A team's security review is unlikely to accept a CLI
that writes refresh tokens to plaintext files, so this comes before the first preview.

Decided in [ADR 0011](decisions/0011-protected-storage.md): encrypted session
files reusing the file store, with one random key per store directory in the macOS
Keychain, protected by DPAPI on Windows, or in the Linux Secret Service. It also settles:
- Headless Linux (SSH sessions, containers without a Secret Service): an availability
  probe and `StorageUnavailable`, so the host can name the explicit plaintext option;
  never a silent fallback.
- Size limits avoided (only a 32-byte key leaves the file), key naming by random key id,
  key loss (records read as corrupt; logging in again recovers), and what logout removes.
- Leases: the file store's leases and atomic writes move to `Shared.Storage` and are reused.
- Toolchain first: .NET 11 SDK, libraries on `net10.0;net11.0`, C# 15 (ADR 0003 amendment).

- Implement the platform storage packages behind the existing `ITokenStore` contract.
- Test against the real keyring on each OS in hosted CI.
- The sample uses protected storage by default; plaintext needs an explicit flag.
- Document moving from plaintext to protected storage (ADR 0008: new key, log in again).

Done when: login, refresh, and logout persist through the OS keyring on Ubuntu,
Windows, and macOS in hosted CI, including the cross-process race tests, and the
AOT-published sample works with it.

### 4. Login ergonomics

Make login behave the way people expect from `gh auth` and `az login`, for laptops, SSH
sessions, and scripts.

- Device flow when no browser can open (SSH, containers), as a mode the host
  chooses explicitly. Core keeps its rule of no implicit fallback between flows.
- An environment-variable token override for CI and scripts. The host chooses the
  variable name, and the library never stores that token.
- A token-printing API for scripts (`gh auth token` style).
- Custom `HttpClient` and proxy configuration for login and refresh (corporate proxies).
- Decide first: several accounts per profile with switching (`gh auth switch`,
  `az account set`), or keep one account per profile.

Done when: the sample CLI covers these on all three OSes, AOT-published, with
protected storage.

### 5. Integration layer

Help the CLI call APIs once login works.

- DI registration (`AddCliAuth`) in Extensions, with source-generated configuration
  binding (AOT).
- An HTTP message handler that attaches access tokens, refreshes when needed, and
  surfaces step-up challenges (RFC 9470 `insufficient_user_authentication`, Entra
  claims challenges) to the host.
- MFA requests (moved from milestone 2): optional `acr_values`, `max_age`, and
  `prompt=login` per profile or login, plus validation of the returned `acr`/`amr`
  claims so an ignored request is detected. MFA itself always happens on the
  provider's page.
- An option to send Auth0's `audience` (public API change), so Auth0 issues access
  tokens that APIs can validate.
- A System.CommandLine example CLI calling a real API, with `login`, `logout`,
  `status`, `list`, and `token` commands.

Done when: the example CLI calls a protected API with automatic refresh, AOT-published,
on all three OSes.

### 6. First preview release

Packaging on its own branch, after milestones 3–5.

- Package metadata, license, security policy, and dependency review.
- Pack and smoke-test the packages from a clean consumer project (including an AOT
  consumer).
- Publish a preview only with the maintainer's explicit approval.

### Later: toward 1.0

- The 1.0 gate: API review, stable session-file and key formats, full docs.
- Optional biometric unlock for protected storage.
- DPoP (RFC 9449) sender-constrained tokens, with the key in protected storage.

## Ideas, if users ask

Not planned; each needs a reason before it is scheduled.

- Pushed authorization requests (PAR, RFC 9126) for providers that require them.
- Resource indicators (RFC 8707): tokens for several APIs from one login.
- Logging and OpenTelemetry hooks with token redaction.

## Out of scope

- Prompting for MFA codes or passwords in the library; MFA belongs to the provider.
- Background workers, client credentials, and token exchange (RFC 8693), as
  recorded in the project guidance.
- Dynamic client registration and provider-side single logout.
- Plain OAuth 2.0 providers without OIDC ID tokens, such as GitHub.
- Native clients that must send a client secret, such as Google's: Core stays a
  public client with PKCE.
