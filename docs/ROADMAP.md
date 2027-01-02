# Roadmap

This is the plain, ordered plan from here to a stable release. It says where the
project is going and what "done" means for each milestone. Detailed checklists for
an active milestone live in their own plan file (as [storage-plan.md](storage-plan.md)
did for storage); architecture choices live in [ADRs](decisions/).

Last updated: 2027-01-02.

This file is the only place that records progress and verification; README and
ARCHITECTURE describe the project and link here. Terms follow the [glossary](../GLOSSARY.md).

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
- Done: milestones 0–4: AOT guard, silent refresh, provider compatibility (Okta
  paused), protected storage, and login ergonomics.
- Done: milestone 5 (integration layer) is merged. The restore advisory fix, the
  glossary, and a domain review followed (PR #27).
- Done: the hosted MFA request results are in the
  [compatibility table](providers/README.md) and
  [ADR 0010](decisions/0010-provider-compatibility.md).
- Still open: the Auth0 audience test is skipped until `CLIAUTH_AUTH0_AUDIENCE` is set
  in the `providers` environment.
- Done (milestone 6): Profile names ignore case, and tuning a Profile keeps its Session.
- Done (milestone 6): one settings type for code and configuration, `HostId`, one
  required persistence for the Host, and errors that name the option
  ([ADR 0004](decisions/0004-authenticator-storage-and-profile-scope.md)).
  Verified on macOS with `net11.0`: the full solution's tests pass, the build has no
  warnings, and AOT analysis is clean. CI covers `net10.0`, the other operating systems,
  and Keycloak.
- Done (milestone 6): the Profile name is optional. A Host with one Profile can leave it out
  of authenticator calls and the HTTP handler
  ([ADR 0004](decisions/0004-authenticator-storage-and-profile-scope.md)). Verified on macOS
  with `net11.0`: the full solution's tests pass, the build has no warnings, and AOT
  analysis is clean. CI covers `net10.0`, the other operating systems, and Keycloak.
- Done (milestone 6): Key protector rules. The copying and clearing of the Store key around
  native calls is written once, and the copies made for a save are cleared when it fails too
  ([ADR 0011](decisions/0011-protected-storage.md), "Deadlines and threads"). Verified on
  macOS with `net11.0`: the full solution's tests pass, the build has no warnings, and AOT
  analysis is clean. CI covers `net10.0`, the other operating systems, their real key
  protectors, and Keycloak.
- Done (milestone 6): the protected selection package. `ProtectedTokenStore` in
  `Bijecta.CliAuth.Storage.Protected` returns the current OS's protected Store and its probe,
  and both samples use it
  ([ADR 0011](decisions/0011-protected-storage.md), "Platform selection package"). Verified on
  macOS with `net11.0`: the full solution's tests pass with the real login keychain, the build
  has no warnings, AOT analysis of the new package is clean, and the sample's `probe` reports
  `Available`. CI covers `net10.0`, the other operating systems, their real key protectors,
  and Keycloak.
- Done (milestone 6): revocation on logout. When the Host asks for it, logout also revokes the
  refresh token at the provider and reports the outcome
  ([ADR 0007](decisions/0007-logout-deletes-session-records.md), "Revocation at the provider").
  Both sample CLIs take `logout --revoke`. Verified on macOS with `net11.0`: the full solution's
  tests pass, the build has no warnings, AOT analysis of the libraries is clean, the
  AOT-published sample passes its smoke test, and the Duende scenarios pass. Hosted CI
  covers `net10.0`, the other operating systems, the example CLI's smoke test, and a revoked
  refresh token being rejected by Keycloak and Duende. Auth0 and Entra ID run in the providers
  workflow after the merge; Auth0's "Revocation" cell in the
  [compatibility table](providers/README.md) waits for that run.
- **Next action:** packaging (milestone 6).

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

### 3. Protected storage — complete

Keep tokens encrypted with a key held by the OS, as `gh` and `az` keep theirs in the
keyring, and make that the recommended store. Plaintext files stay an explicit, clearly
labeled opt-in. A team's security review is unlikely to accept a CLI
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

- [x] Implement the platform storage packages behind the existing `ITokenStore` contract
  (`DpapiTokenStore`, `KeychainTokenStore`, `SecretServiceTokenStore`, each with a static
  `ProbeAsync` returning Core's `ProtectedStoreAvailability`).
- [x] Test against the real keyring on each OS in hosted CI (`CLIAUTH_REQUIRE_KEYRING=1`:
  DPAPI as the runner user, a temporary unlocked keychain, gnome-keyring under
  `dbus-run-session`).
- [x] The sample uses protected storage by default; plaintext needs `--storage plaintext`.
- [x] Document moving from plaintext to protected storage (ADR 0008: new key, log in
  again) in the [protected storage guide](usage/protected-storage.md).

Done when: login, refresh, and logout persist through the OS keyring on Ubuntu,
Windows, and macOS in hosted CI, including the cross-process race tests, and the
AOT-published sample probes the protected store and runs its read-only commands
against it. Met. Key creation, encryption, and decryption with the real keyring are
proven by the JIT keyring conformance tests and the protected cross-process tests on
all three OSes. The Native AOT smoke proves less: on each OS the AOT binary's `probe`
reports `Available` (the only native keyring call under AOT), and `list`, `status`,
`token`, a corrupt-record read, and `logout` run against a protected store directory
without ever creating, reading, or decrypting a key; the smoke fails if `store.json` or
`store.key` appears.

Evidence: hosted run 47437691729 on `121b97a` passed 7/7 with real keyrings on all
three OSes (keyring conformance, protected cross-process tests, protected AOT smoke).
Earlier PR #18 runs, one per step: 47426621143 on `4886a76` (KeyringTests project, CI
keyrings), 47429661872 on `aff6125` (Windows store), 47431749792 on `9c2ff82` (macOS
store; one unrelated Keycloak browser-launch failure, re-run), 47434133687 on `8014876`
(Linux store), and 47436244034 on `2572cf2` (protected cross-process tests: 13
ProcessTests with none skipped on each OS and target). The final whole-branch review
then changed: Windows treats `NTE_BAD_KEY_STATE` (a blob from another user or machine)
as not found, so a copied `store.key` is replaced on the next write; macOS checks the
default keychain's status before every read, save, and delete, so a locked keychain is
`StorageUnavailable` without an item call; the DPAPI probe returns `ServiceMissing` off
Windows; the Linux probe also accepts a `$XDG_RUNTIME_DIR/bus` socket; plus tests (real
DPAPI with a damaged blob and a foreign master-key GUID, locked-keychain seams, probe
outcomes, malformed `store.key`, still-pending deadline checks) and doc corrections.
Verified on macOS (`net11.0` solution tests against the real login keychain, no
`Bijecta.CliAuth` item left behind, both format checks, locked restore, zero-warning
Release build, the three platform libraries' `IsAotCompatible` builds). Hosted run
47499243588 on `4333430` passed all seven checks: on Windows the real-DPAPI test with a
damaged blob and a foreign master-key GUID ran and passed on both targets, and on Linux
the no-session-bus probe test ran and passed. PR #18's final hosted run is recorded in
the merge commit.

### 4. Login ergonomics — complete

Make login behave the way people expect from `gh auth` and `az login`, for laptops, SSH
sessions, and scripts.

- [x] Device flow when no browser can open (SSH, containers), as a mode the host
  chooses explicitly. Core keeps its rule of no implicit fallback between flows.
  `SystemBrowserEnvironment.IsLikelyAvailable()` is an advisory check (SSH variables, no
  display, Linux container markers; [ADR 0002](decisions/0002-lazy-initialization-and-flow-capabilities.md),
  "Advisory browser check"). The sample's `--flow` has no default: without it the check
  chooses and prints the reason, and an explicit flow wins. The AOT smoke checks both
  paths with `SSH_CONNECTION` set; discovery against `login.example.test` fails (exit 6)
  before any browser launch, so CI never opens one. Verified locally (UnitTests and
  ProtocolTests on `net10.0` and `net11.0`; osx-arm64 AOT smoke red before the sample
  change); hosted CI pending.
- [x] An environment-variable token override for CI and scripts. The host chooses the
  variable name, and the library never stores that token. `AccessToken` has a `Source`
  (`Stored` or `Environment`) and `ExpiresAtUtc` is `DateTimeOffset?` (`null` only for
  environment tokens, documented as unknown, never valid forever), a deliberate pre-1.0
  breaking change; `StoredSession` rejects environment tokens, and Core's stored-token paths
  read a guarded internal expiry ([core contracts](usage/core-contracts.md)). The Profile
  option `AccessTokenEnvironmentVariable` is optional (non-empty, no `=` or control
  characters; not part of the session key). When the variable holds a non-blank value,
  `GetAccessTokenAsync` returns it trimmed as an environment token before any lock, store
  read, discovery, or network call, and never refreshes or stores it; a blank value is
  ignored, a value with inner whitespace or control characters is `InvalidRequest` without
  echoing it, and login and logout are unaffected. `SessionStatusKind.EnvironmentOverride`
  (expiry, subject, and issuer null) is returned before any lock or store read, so a storage
  error cannot mask the override; a malformed value is that profile's `Error` entry in
  `list`. Recorded in [ADR 0009](decisions/0009-silent-refresh.md), "Environment-variable
  override". Verified locally (`Bijecta.CliAuth.slnx` and
  `Bijecta.CliAuth.IntegrationTests.slnx` build with 0 warnings; the full
  `Bijecta.CliAuth.slnx` suite passes on `net10.0` and `net11.0`; format clean); hosted CI
  pending.
- [x] Token printing for scripts (`gh auth token` style), in the sample: `token --print`
  writes only the raw access token and a newline to stdout; the JSON line (expiry, scopes,
  `source`) goes to stderr, and exit codes are unchanged. Without `--print` the output is
  as before plus `source`, never the token. Every persistent profile in the sample sets
  `BIJECTA_SAMPLE_TOKEN` (not `demo`, which is memory-only); `login` and `logout` warn on
  stderr when it is set, since it overrides the stored session for `token` and `status`.
  The AOT smoke (both storage modes) checks the exact `--print` stdout with a trailing
  newline in the variable, no stdout and exit 3 without a session or variable, no token
  without `--print`, `EnvironmentOverride` in `list` (also over a corrupt record), the
  logout warning, and that nothing is written to the protected store. Verified locally
  (osx-arm64 AOT smoke red before the change, then passed; sample Release build 0
  warnings; format clean); hosted CI pending. Usage docs: "Tokens for scripts" and
  "Environment-variable override" in [authenticator composition](usage/authenticator-composition.md)
  (the token is a secret: pipe it, never pass it on a command line), and the status kind in
  [core contracts](usage/core-contracts.md).
- [x] Custom `HttpClient` and proxy configuration for login and refresh (corporate proxies).
  `CliAuthenticator` takes an optional `HttpMessageHandler` as its innermost
  transport for discovery, login, and refresh (revocation, added in milestone 6, uses it too)
  ([ADR 0001](decisions/0001-protocol-ownership-and-extension-boundaries.md), "Custom
  transport"). Handler exceptions and `null` responses map to `NetworkFailure`; protocol
  tests show the deadline, size bounds, origin checks, and no-redirect policy still apply
  and that Core never disposes the handler. The sample's `--proxy <url>` option (on `demo`,
  `login`, `token`, `logout`; accepted on `status` and `list`) builds a `SocketsHttpHandler`
  with the proxy, and an invalid URL, or one with user info (credentials), is
  `InvalidConfiguration` (exit 2). The AOT smoke checks a dead proxy on `status` (no
  network I/O), `--proxy not-a-url`, and a proxy URL with credentials (exit 2, nothing
  echoed); usage docs
  in [authenticator composition](usage/authenticator-composition.md), "Custom HTTP
  transport and proxies". Verified locally (ProtocolTests 179 and UnitTests 165 on
  `net10.0` and `net11.0`; osx-arm64 AOT publish and smoke passed, red before the
  option existed); hosted CI pending.
- [x] Decide first: one account per profile (decided 2026-12-06). Hosts that want several
  accounts define several profiles; recorded in
  [ADR 0004](decisions/0004-authenticator-storage-and-profile-scope.md) and
  [authenticator composition](usage/authenticator-composition.md). Several accounts per
  profile with switching stays additive before 1.0 if users ask.

Done when: the sample CLI covers these on all three OSes, AOT-published, with
protected storage.

Evidence: merged as PR #20 (run 47654512216 on `3877c08`), PR #21 (run 47661009739), and PR #22 (run
47661460620), each 7/7 green on all three OSes; `main` is at `e35c596`. Final local pass on PR #22
(macOS, 2026-12-06): locked restore of both solutions; both build in Release with 0 warnings and 0
errors; `Bijecta.CliAuth.slnx` tests pass on `net10.0` and `net11.0` (718 tests each, 686 passed, 32
platform skips); both `dotnet format --verify-no-changes` runs clean; all six libraries build with
`-p:IsAotCompatible=true` with 0 warnings; the osx-arm64 AOT publish and `aot-smoke.sh` passed.

### 5. Integration layer

Help the CLI call APIs once login works.

- DI registration (`AddCliAuth`) in Extensions, with source-generated configuration
  binding (AOT).
- An HTTP message handler that attaches access tokens, refreshes when needed, and
  surfaces step-up challenges (RFC 9470 `insufficient_user_authentication`, Entra
  claims challenges) to the host.
- MFA requests (moved from milestone 2): optional `acr_values`, `max_age`, and `claims`
  per profile or login (`prompt=login` already exists), plus validation of the returned
  `acr` and `auth_time` so an ignored request is detected; `amr` is recorded only. MFA
  itself always happens on the provider's page.
- A provider-neutral way to send Auth0's `audience` (public API change), so Auth0 issues
  access tokens that APIs can validate.
- A System.CommandLine example CLI calling a real API, with `login`, `logout`,
  `status`, `list`, and `token` commands.

Delivery: PR A Core, PR B Extensions, PR C example CLI and API (decisions in ADRs
[0009](decisions/0009-silent-refresh.md), [0010](decisions/0010-provider-compatibility.md) section 6, and
[0001](decisions/0001-protocol-ownership-and-extension-boundaries.md) for Extensions).

PR A, Core (branch `milestone-5/core-requests`; merged as #23):

- [x] `acr_values`, `max_age`, and `claims` per profile or login, browser and device (`8f8a687`).
- [x] `additionalAuthorizationParameters` (for example Auth0's `audience`) on authorization, device, and
  refresh requests; reserved names include `client_secret` and client assertions (`8f8a687`, `66081ff`).
- [x] Login rejects an `acr` outside the request or an `auth_time` older than `max_age` with
  `AuthenticationRequirementNotMet`, with separate messages (`66081ff`, `111a549`).
- [x] `acr`, `amr`, `auth_time`, and the accepted acr values are stored and reported; a refreshed `acr`
  outside the accepted set is `ReauthenticationRequired` and keeps the session (`7b5e413`).
- [x] `RenewAccessTokenAsync` after a 401 (TOK-03; environment tokens rejected) (`d26b481`).
- [x] Usage docs, provider guide, ADR 0009 and 0010 updates.
- [x] Hosted CI green and PR A merged (#23, `f9a1a01`, run 47682747487). Local pass (macOS, 2026-12-06): both solutions build in Release with 0
  warnings; `Bijecta.CliAuth.slnx` tests pass on `net11.0` and `net10.0` (806 each, 32 platform skips, 0
  failed); both format checks clean; all six libraries build with `-p:IsAotCompatible=true`, 0 warnings.

PR B, Extensions (merged as #24):

- [x] Step-up challenge parsing: RFC 9470 and Entra claims challenges into `StepUpChallenge` and
  `StepUpRequiredException` (new `ExtensionsTests` project).
- [x] `AddCliAuth` with source-generated configuration binding, `CliAuthBuilder`, `CliAuthProfileSettings`, and
  `AddCliAuthHandler` for `IHttpClientFactory`; Microsoft.Extensions 10.0.15 packages.
- [x] Token-attaching HTTP handler: origin allow-list, one renewal after a plain 401, step-up challenges as
  `StepUpRequiredException` (`CliAuthHandler`; ADR 0001 section added).
- [x] ADR 0001 "Integration layer" section and [usage guide](usage/http-and-di.md).
- [x] Hosted CI green and PR B merged (#24, `e61bb9d`, runs 47688235644 and 47689445847). Local pass (macOS, 2026-12-06): locked restore of both solutions; Release
  builds with 0 warnings; `Bijecta.CliAuth.slnx` tests pass on `net11.0` and `net10.0` (889 each, 32 platform
  skips, 0 failed); both format checks clean; all six libraries build with `-p:IsAotCompatible=true`, 0 warnings.

PR C, example:

- [x] Example API (`samples/Bijecta.CliAuth.Example.Api`) with a loopback test issuer (device flow, `acr`, refresh),
  tested by `tests/Bijecta.CliAuth.ExampleTests`.
- [x] Example CLI (`samples/Bijecta.CliAuth.Example.Cli`): device login, `call` with step-up exit 5, AOT-published;
  CI smoke on all three OSes (`.github/scripts/example-smoke.sh`, in the Native AOT job) added.
- [x] Real-provider checks: Keycloak `acr` met (`["1"]`) and ignored (`urn:example:mfa` gives
  `AuthenticationRequirementNotMet`; the realm's clients now carry the `acr` client scope), Entra `xms_cc`
  claims request, and Auth0 `audience` (the access token's `aud`; skips until `CLIAUTH_AUTH0_AUDIENCE` is set).
- [x] Final-review fixes: a 401 after any redirect is returned unchanged (no renewal; the redirect sent no
  token), a step-up challenge on the resend throws, a bare `insufficient_user_authentication` gives an empty
  `StepUpChallenge`, and `StepUpRequiredException.ToString()` keeps the stack trace. Docs corrected to say
  `SocketsHttpHandler` drops `Authorization` on every redirect.
- [x] Required checks green for PR C and merged (#25, `0030fbd`, hosted run 47711586003).
- [x] A green providers workflow run on `main`.
- [x] Update the compatibility table's "MFA request" cells from it.

Done when: the example CLI calls a protected API with automatic refresh, AOT-published,
on all three OSes.

### 6. First preview release

Packaging on its own branch, after milestones 3–5. In this order:

- Profile definition. Done: Profile names ignore case, tuning a Profile keeps its
  Session, one settings type serves code and configuration, `HostId` names the Host,
  errors name the option, and a Host with one Profile can leave out its name.
- Key protector rules. Done: deadlines, key copies, and the clearing of late keys are
  written once, behind the key protector interface.
- Protected selection package. Done: `Bijecta.CliAuth.Storage.Protected` references the
  three platform Stores, and `ProtectedTokenStore` offers the current OS's Store and probe in
  one call. A macOS-only Host can still reference `Storage.MacOS` alone
  ([ADR 0011](decisions/0011-protected-storage.md), "Platform selection package").
- Revocation on logout. Done: when the Host asks for it, logout also revokes the refresh
  token at the provider (RFC 7009).
- Package metadata, license, security policy, and dependency review. Extensions must
  require exactly the same Core version.
- Pack and smoke-test the packages from a clean consumer project (including an AOT
  consumer).
- Publish a preview only with the maintainer's explicit approval.

### Later: toward 1.0

- The 1.0 gate: API review, stable session-file and key formats, full docs.
- Split Session access from Session policy in the coordinator, which repeats Store
  error mapping and Profile binding checks.
- One provider module per Profile, so browser login and refresh share discovery and
  signing keys.
- Decide what a 401 means in one place in the HTTP handler, and settle whether
  `localhost` counts as loopback there (Core accepts only IP addresses).
- Optional biometric unlock for protected storage.
- DPoP (RFC 9449) sender-constrained tokens, with the key in protected storage.

## Ideas, if users ask

Not planned; each needs a reason before it is scheduled.

- Pushed authorization requests (PAR, RFC 9126) for providers that require them.
- Resource indicators (RFC 8707): tokens for several APIs from one login.
- Logging and OpenTelemetry hooks with token redaction.
- An opt-in "protected, else plaintext" storage policy that the host chooses up front,
  with each session's status reporting which store it is in. Users on headless Linux
  over SSH needing the plaintext opt-in is the evidence that would justify it. It
  would amend ADR 0011; an automatic or silent fallback stays out of scope.

## Out of scope

- Prompting for MFA codes or passwords in the library; MFA belongs to the provider.
- Background workers, client credentials, and token exchange (RFC 8693), as
  recorded in the project guidance.
- Dynamic client registration and provider-side single logout.
- Plain OAuth 2.0 providers without OIDC ID tokens, such as GitHub.
- Native clients that must send a client secret, such as Google's: Core stays a
  public client with PKCE.
