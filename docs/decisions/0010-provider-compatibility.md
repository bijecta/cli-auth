# 0010: Provider compatibility

Status: Accepted (sections 1–6)

Date: 2026-11-01 (roadmap milestone 2, phase 0); section 2: 2026-11-02 (phase 1); section 5: 2026-12-02 (re-plan); section 6 and the `audience` decision: 2026-12-06 (milestone 5)

## Context

Milestone 2 has to show that the library works with real OAuth/OIDC providers, not only Keycloak: Duende
IdentityServer, Okta, Auth0, Microsoft Entra ID, and Google, with GitHub documented as unsupported. Each provider
has its own quirks, and several need decisions: Auth0's audience, Entra's multi-tenant issuer, Google's
installed-app client secret, and MFA requests. Section 5 later narrowed this list: Google and GitHub are out of
scope, and MFA requests moved to the integration-layer milestone.

ADR 0001 keeps protocol handling internal and says configuration must not bypass validation. Quirks are therefore
solved with typed, provider-neutral options or documented configuration, never with provider-specific branches in
Core or a generic dictionary of extra parameters.

This ADR records each provider-compatibility decision as a section, instead of one ADR per provider.

## 1. Verification policy (phase 0)

### What counts as tested

- A provider capability is marked ✅ in the [compatibility table](../providers/README.md) only after a passing
  **hosted** CI run. The current state is shown by the badge of the workflow that runs the provider: CI for
  Keycloak and Duende IdentityServer, the providers workflow for Auth0 and Entra ID. Run links already recorded
  stay as history. Local runs are recorded as local evidence and the cell stays "not tested".
- Every provider runs the same scenarios (`ProviderScenarios` in `tests/Bijecta.CliAuth.ProviderTests`). A
  provider declares in its definition what it cannot do, such as consent denial or session reuse, and how it
  rotates refresh tokens (*None*, *Rotates*, *Strict*). A declared absence is an explicit skip with a reason, never
  a silently missing test.
- A provider's guide follows the [template](../providers/_template.md) and records the date, plan or version,
  library commit, and the badge of the workflow that runs it.

### Configuration and skip policy

- Provider tests read `CLIAUTH_<KEY>_*` environment variables locally, and the `providers` GitHub environment's
  secrets in CI. Credentials and tenant identifiers never go into the repository, logs, test output, or docs.
- If none of a provider's variables are set, its scenarios skip, naming the variables (not their values).
- A partial or invalid configuration fails. So does a provider listed in `CLIAUTH_REQUIRED_PROVIDERS`, which the
  hosted workflow sets, when its variables are missing; an unknown name in that list fails too. A missing or
  misspelled secret therefore cannot pass as a skip.

### Hosted CI

- Hosted providers run in their own workflow (`providers.yml`): manual dispatch, and, once the first hosted
  provider exists, a nightly schedule and push to main. Never on pull requests, since fork PRs get no secrets.
- It is **not** a required check. External providers can be unavailable or rate-limited, and the workflow does not
  run on pull requests, so it could not gate them. The workflow badge shows its current state instead.
- Provider tests run on **Linux only**. Provider behaviour does not depend on the client OS, and the deterministic,
  process, and Native AOT jobs already cover Core on Ubuntu, Windows, and macOS. This is how milestone 2 meets the
  roadmap's three-OS rule.
- Self-hosted providers that need no secrets (Keycloak, and Duende IdentityServer per section 2) run on pull
  requests in the existing required integration job instead.

### Browser automation and bot challenges

- Playwright drives provider pages through a per-provider `ILoginPage` in the test project, never in Core. The
  redaction rules of the Keycloak suite apply: no traces, screenshots, page content, raw URLs, or Playwright call
  logs in output.
- Tests never try to get around a CAPTCHA, bot detection, or similar challenge. If a provider challenges headless
  logins from CI, the guide and the table record "cannot be automated" with the reason, which the milestone's
  definition of done allows. Alternatives are then decided per provider.

### Alternatives considered

- **One test project per provider:** stronger isolation, but duplicated harness code and lock files, and five
  Playwright installs in CI.
- **Skip whenever variables are missing, everywhere:** simpler, but a missing CI secret would look like a pass.
- **Run hosted providers on every pull request:** fork PRs get no secrets, and a provider outage would block
  unrelated changes.
- **Run hosted providers on all three OSes:** triples provider logins and rate-limit exposure without exercising
  any OS-specific code.

## 2. Duende IdentityServer as an in-process test host (phase 1)

### Decision

- Test Duende IdentityServer by hosting it **in the provider test process**: an ASP.NET Core host on an ephemeral
  IPv4 loopback port with in-memory clients, a generated test user and password, and a per-run RSA signing key. Duende
  has no official container image, and an in-process host needs neither Docker nor secrets, so the Duende scenarios
  run on every pull request in the existing required integration job.
- `Duende.IdentityServer` 8.0.10 and the ASP.NET Core shared framework are **test-only** dependencies of
  `Bijecta.CliAuth.ProviderTests`. Core's tested graph is unchanged (Microsoft IdentityModel 8.23.0,
  Duende.IdentityModel 8.1.0), and no package or sample references IdentityServer.
- **Licence.** Duende IdentityServer is source-available. Duende's documentation allows evaluation, development,
  test environments, and personal projects without a licence; production needs a licence or an approved Community
  Edition licence, and redistribution a separate one (checked 2026-11-02:
  [docs](https://docs.duendesoftware.com/identityserver),
  [Community Edition](https://duendesoftware.com/products/communityedition)). The host is test-only and never
  shipped, so no licence key is used. The project's own future licence does not change Duende's terms. The guide
  tells users that their production server needs its own licence. Recheck the terms on every IdentityServer upgrade.
- IdentityServer has no UI, so the tests include minimal login, consent, and device-verification pages built on its
  interaction services. Host logs are discarded because they can contain URLs, codes, and tokens.

### What the provider needed

No Core change. Each difference was configuration:

- Redirect URIs match exactly by default; the opt-in `AddAppAuthRedirectUriValidator()` with a client registered as
  `http://127.0.0.1` and PKCE required accepts any port and path, including Core's `/callback/`.
- `RefreshTokenUsage` defaults to `ReUse` (no rotation); `OneTimeOnly` is strict, and the default refresh token
  service rejects a consumed token with `invalid_grant`. The fixture uses `OneTimeOnly`.
- The default `SameSite=None` session cookie is dropped by Chromium over HTTP, so the loopback test host uses `Lax`.
- Discovery advertises the device and revocation endpoints and S256, but not `acr_values_supported`. MFA requests
  (phase 7) must therefore not depend on that discovery field; the returned `acr` claim is what counts.

### Alternatives considered

- **A separate host project or container:** keeps ASP.NET Core out of the test project, but adds a process to start
  and supervise, or an image to maintain, for no difference in what is tested.
- **IdentityServer4:** Apache-2.0, but archived and unpatched; not representative of current servers.
- **Duende's UI templates:** realistic pages, but far more test code to keep current than three minimal forms.

## 3. Auth0 (phase 3)

### Decision

- **Order.** Auth0 runs before Okta (maintainer's decision, 2026-11-03): Okta's Integrator Free Plan requires a
  business sign-up email, which the maintainer does not have yet. Okta's research and decisions stand, and its
  phase resumes once an account exists.
- Test a hosted free-plan tenant with two first-party **Native** applications (browser and device) on the default
  database connection, and a dedicated test user with MFA off. Bot Detection is off on the test tenant; the tests
  never get past a challenge (section 1).
- Auth0 has no any-port loopback redirect, so the browser application registers one fixed port (43823) and the
  tests pass it as `CLIAUTH_AUTH0_CALLBACK_PORT`. The port is not a secret and is set in the workflow; the issuer,
  client IDs, and test-user credentials are `providers` environment secrets.
- Rotation is on with a 0 s overlap period, so the tests verify *Strict* rotation (`invalid_grant` on reuse).
- Consent denial is skipped: first-party applications get no consent screen, and a third-party application needs
  tenant-wide changes for no extra library coverage.
- The test application's **ID Token Expiration** is raised to 86400 s. Without an `audience`, Auth0 issues a 24 h
  access token and a 10 h ID token; the refresh test's shifted clock would otherwise see the refreshed ID token as
  expired. Core's ID token lifetime check is correct and unchanged.

### What the provider needed

No Core change:

- The issuer ends in `/` (`https://<tenant>.<region>.auth0.com/`); Core compares the configured issuer exactly and
  trims the slash only to build the discovery URL, so configuring the slash is enough.
- Discovery advertises the device and revocation endpoints and S256 (and `plain`, which Core never sends).
- The device verification page asks the user to confirm the code before signing in; that is page automation only.

### `audience` (decided 2026-12-06, milestone 5)

Without Auth0's `audience` authorization parameter, the access token Core obtains is only for Auth0's `/userinfo`,
and a CLI that calls its own API needs a token for that API. Core sends it through the provider-neutral option in
section 6: the Profile option `AdditionalAuthorizationParameters` with `"audience": "<api identifier>"`. The
[guide](../providers/auth0.md) documents the setting. Hosted verification (the access token is a JWT whose `aud`
contains the identifier) will be added to the provider workflow with the example CLI.

## 4. Microsoft Entra ID (phase 4)

### Decision

- Test a single-tenant app in a free Entra directory (an Azure account's Default Directory). There are two
  public-client registrations (browser and device) with admin consent for `openid profile offline_access
  User.Read`, and a cloud-only member test user with no MFA registration. Security defaults, password-reset
  registration, and registration campaigns are off for that user, so sign-in never stops at "More information
  required" (section 1: the tests never get past an interactive challenge).
- **Single tenant only.** Core compares the issuer exactly, and the `common`/`organizations` discovery documents
  report a `https://login.microsoftonline.com/{tenantid}/v2.0` template, which no configured issuer equals.
  Supporting multi-tenant apps would need a per-provider issuer rule in Core, which section 1 rules out. It is
  not planned.
- Entra ignores the port of a loopback redirect URI, so one manifest entry, `http://127.0.0.1/callback/`, serves
  any port. The tests still pass 43823 (`CLIAUTH_ENTRA_CALLBACK_PORT`, set in the workflow) to match Auth0.
- Refresh tokens rotate, but the used one stays valid (*Rotates*).
- Consent denial is skipped: with admin consent the user is never asked.
- **Refresh test.** Access tokens last 60–90 minutes and the ID token 1 hour. Raising the ID token lifetime (as for
  Auth0) needs an Entra premium licence. Instead, `ProviderDefinition` gained an optional `RefreshAhead`, and for
  Entra the refresh scenario sets a 30-minute early-refresh window and moves the clock into it, rather than to
  just before access-token expiry. It still proves a silent refresh commits the next generation; Core's ID token
  lifetime check is unchanged.

### What the provider needed

One Core change, approved by the maintainer on 2026-11-06:

- **Granted scopes that were not requested are ignored instead of rejected.** Entra's token responses list every
  delegated permission the app has consent for, whatever was requested (RFC 6749 §3.3 allows a different granted
  scope). Core used to fail such logins with `ProtocolFailure`. It now records the requested scopes the provider
  granted. On refresh, it records the returned scopes the session already holds, so a refresh still never widens
  the grant (RFC 6749 §6). The stored-session checks against the profile's scopes are unchanged. ADR 0009's
  response rules are amended accordingly.

No Core change for the rest:

- The device `verification_uri` is `https://login.microsoft.com/device`, not on the issuer's host
  (`login.microsoftonline.com`). The existing `AllowedEndpointOrigins` option covers it. The sample CLI has no
  flag for that option yet.
- Discovery has no `code_challenge_methods_supported` and no `revocation_endpoint`. Core accepts the first. Without
  the second, logout with revocation reports `Unsupported` (ADR 0007).
- Sign-in pages keep inactive panels in the DOM, so the page automation identifies each page by its visible
  heading. The device confirmation page changed to "Approve sign-in on another device" (`#idBtn_Approve`), and the
  automation handles both versions.

## 5. Scope change: Google and GitHub dropped, MFA moved (2026-12-02)

The library is for teams building their own CLI tools against the OIDC provider they already run. The maintainer
re-planned the roadmap so that OS keyring storage comes before the HTTP layer and the first preview, and narrowed
the provider list:

- **Google is out of scope.** Its "Desktop app" and "limited input" clients need a `client_secret` at the token
  endpoint, even with PKCE, and its device response uses the legacy `verification_url` field. Supporting it would
  mean an opt-in installed-app secret in `OidcProfile` and a fallback field in Core. Both were implemented on an
  unpushed branch and are not merged: Core stays a native public client that sends no client secret, as the
  project context requires, and gains no field only one provider needs. Google may also block automated sign-in,
  so it could not meet section 1's hosted-run rule.
- **GitHub is out of scope.** It is plain OAuth 2.0 without OIDC discovery or ID tokens, which Core requires.
  No guide is written.
- **MFA requests move** to the integration-layer milestone (roadmap milestone 5), next to step-up challenges, which
  they answer. Their decisions are recorded in section 6.
- **Okta stays in scope**, paused until an account is available, and no longer blocks later milestones.

## 6. MFA requests and additional authorization parameters (2026-12-06)

Decided for milestone 5. The requests are OIDC Core parameters or a provider-neutral name/value list; no provider
name or branch enters Core (section 1 and ADR 0001).

### Additional authorization parameters (closes the `audience` question)

- The Profile option `AdditionalAuthorizationParameters` is a map of names to values; their order has no
  meaning. It is sent on the authorization request (browser), the device authorization request, and the token
  requests of the device and refresh grants. Auth0 requires `audience` on the first two; sending it on refresh is
  harmless and keeps the audience stable. It is the typed option section 1 asked for, not an open dictionary:
  names are validated and Core's own parameters cannot be overridden.
- A name is non-empty and URL-safe, and not reserved, ignoring case. Reserved names are the ones Core owns:
  `client_id`, `redirect_uri`, `response_type`, `scope`, `state`, `nonce`, `code_challenge`,
  `code_challenge_method`, `prompt`, `login_hint`, `acr_values`, `max_age`, `claims`, `grant_type`, `code`,
  `code_verifier`, `refresh_token`, `device_code`, `request`, `request_uri`, and the client authentication names
  `client_secret`, `client_assertion`, and `client_assertion_type`. Core is a public client and never sends a
  secret or assertion, so a host cannot add one through this map (section 5). Invalid names are
  `InvalidConfiguration`. Values are never echoed in errors, `ToString`, or debugger views.
- The map is not part of the session key: changing it does not orphan a stored session, and a stored token keeps
  the audience it was issued for until the user logs in again.
- Not chosen: RFC 8707 `resource` as a typed option (Auth0 uses `audience`, and several providers differ; this map
  carries either) and a dictionary of arbitrary extra parameters on the login call (those would bypass the
  reserved-name check).

### MFA requests

- A Profile takes `AcrValues` (ordered), `MaxAgeSeconds` (0 to 30 days), and `ClaimsRequest` (one JSON object
  of at most 8 KiB as text, sent as given). `LoginOptions` takes `acrValues`, `maxAge` (whole seconds), and
  `claimsRequest`. A login's value replaces the profile default for that login; there is no merging. They are
  sent on the authorization request and the device authorization request. `prompt=login` stays
  `LoginOptions.ForceReauthentication`. MFA itself happens on the provider's page.
- **acr is a strict ordinal match.** When acr values were requested, the ID token's `acr` must be present and equal
  one of them (maintainer decision, 2026-12-06). There is no "also accept" list and no host callback yet; a
  per-profile list of accepted values could be added later without breaking this. Provider fixtures must be
  configured to echo the requested value.
- **max_age:** the ID token's `auth_time` must be present and no older than `max_age` plus the 60 s clock skew
  the ID token lifetime check already allows.
- A failed check is `AuthErrorCode.AuthenticationRequirementNotMet` (appended last) and nothing is stored. The
  messages differ so a host can tell the cause: "The login's authentication context class did not satisfy the
  request." for acr, and "The login was not recent enough for the requested maximum age." for `max_age`. Neither
  names a claim value. When both are requested, acr is checked first.
- `amr` is recorded, not validated: its values are not standardized for matching. The `claims` request is not
  validated against the result: an essential claim has no general success test, and the protected API's next
  response is the check.
- Recorded context: `acr`, `amr`, `auth_time`, and the acr values the login accepted are stored with the session
  and reported by `LoginResult` and `SessionStatus` (`AuthenticationContext`, `AuthenticationMethods`,
  `AuthenticatedAtUtc`; null or empty when unknown, and always so for environment tokens). The refresh rule is in
  [ADR 0009](0009-silent-refresh.md), "Authentication context on refresh".
- Providers may ignore an MFA request, which the checks detect. Discovery's `acr_values_supported` is not used
  (Duende does not advertise it, section 2); the returned claim decides. Per-provider results (Keycloak with
  `acr` requested and met, requested and ignored; Entra with a claims request; Auth0 with `audience`) come with
  the example CLI and its provider workflow, and the compatibility table's "MFA request" cells change only
  after a hosted run (section 1). Hosted results: Keycloak `acr` met and ignored both behave as decided
  (`BrowserIntegrationTests`; the realm's clients carry the `acr` client scope so Keycloak emits the claim), and
  Entra accepts a claims request for `xms_cc` (`EntraScenarios`; the token's claims are not checked). Auth0 with
  `audience` (`Auth0Scenarios`) has not run: it skips until `CLIAUTH_AUTH0_AUDIENCE` is set.

### Alternatives considered

- **Accept any `acr` the provider returns when it differs:** an ignored request would pass as success, which
  milestone 5 treats as a failure.
- **Merge profile and login values:** replacement matches how a step-up challenge supplies a complete
  requirement and is easier to reason about.
- **Validate `acr` against discovery's `acr_values_supported`:** providers omit or misreport it.
