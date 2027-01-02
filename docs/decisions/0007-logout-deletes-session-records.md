# 0007: Logout deletes session records instead of writing tombstones

Status: Accepted

Date: 2026-10-30, extended 2027-01-02 (revocation at the provider)

Supersedes the durable-tombstone item of [ADR 0005](0005-plaintext-persistence-first.md)
and the corresponding tombstone requirements in the parent SPECS/ARCHITECTURE.

## Context

ADR 0005 listed "durable credential-free logout tombstones" among the first
persistence priorities, and Core's `ITokenStore.DeleteAsync` documented retained
epoch/generation metadata even for a missing key. That requirement was accepted
as part of the overall persistence direction without a detailed review of what
it protects against or what it costs.

After reflection and comparison with established CLIs, we revisited it before
implementing file logout. To our understanding of their documented behavior, GitHub CLI, Claude Code, Codex, the AWS CLI (SSO
cache), gcloud, and the Azure CLI all implement logout by removing the stored
credential (keyring item, file, or cache entry); none retains a marker to fence
work that started before logout.

The design already has the fence that matters. Every committed session receives a
fresh random epoch, and the coordinator commits login only if the epoch it
captured is still current. `SessionLifecycleState.None` and a missing record both
mean "no session". With deletion:

- A login started while signed in captures epoch E; logout removes the record;
  the login sees "missing", which differs from E, and returns OperationSuperseded.
- Future refresh work starts from an existing record and must re-check it under
  the lock before committing; a removed record fails that check.
- After logout and a new login, stale work sees the new login's different epoch.

The only race that is no longer fenced: a login started while **already signed
out**, with a logout of the already-empty profile while it runs. That login now
commits. It stores fresh credentials from a login the user completed; it cannot
resurrect removed credentials. This matches the behavior of the CLIs above.

Tombstones also had costs: a retained file per logged-out profile forever, a
generation baseline that was lost anyway when the old record was unreadable,
logout creating directories for never-used profiles, and an awkward fit for
future protected backends (a secret-store item without a secret).

## Decision

`ITokenStore.DeleteAsync` removes the session record. Afterwards `ReadAsync`
returns null. Deleting a missing record succeeds without creating anything.
Repeated logout is a successful no-op.

- `MemoryTokenStore.DeleteAsync` removes its entry.
- `FileTokenStore.DeleteAsync` deletes `<sessionKey>.json` without reading or
  parsing it, so corrupt and newer-schema records are removed too. Explicit
  logout remains the only operation that removes an unreadable record; reads,
  status, and login still fail with StorageCorrupt/UnsupportedSchema and never
  repair or replace it.
- The caller holds the matching session lease, as for writes. The `.lock` file is
  retained (ADR 0006); only the session record is removed.
- After the record is removed, FileTokenStore deletes this key's orphaned staging
  files (`.<sessionKey>.<32 hex>.tmp`), which may contain credentials from an
  interrupted write. This cleanup is best effort: logout is committed once the
  record is gone, and a failure to remove an orphan does not turn a committed
  logout into an error. Other keys' files are never touched. General orphan
  handling remains storage-plan step 5.
- A failure to remove the record itself is an error (StorageUnavailable), and the
  coordinator must not report a successful logout (SESSION-01 is unchanged).
- Removal is not secure erasure, does not synchronize the parent directory, and
  does not affect copies or remotely issued tokens.

`SessionLifecycleState.None` stays in the contract and file format. Records with
that state written by any earlier or future version read as "no session", which
keeps this decision compatible in both directions: tombstones can be reintroduced
later without a format change if a feature needs them.

## Rules for later work

- Stale-operation checks compare epoch and generation together. Generations are
  monotonic only while a record exists; they restart at 0 after logout.
- A future migration between backends must not import a session from an old
  backend that the user has logged out of in the new one (for example, remove or
  mark the source when migrating, or migrate only once).
- Raw `WriteAsync` callers can still recreate a record after logout; fencing is the
  coordinator's job. Lease- or epoch-checked mutation APIs remain the step-4
  contract question recorded in ADR 0006.

## Consequences

The Core contract documentation, `MemoryTokenStore`, and the coordinator tests
change: logout leaves no record, and the test that required a login started from
a missing session to be superseded now asserts that it commits. The internal
`StoredSession.Removed` helper is removed. The parent SPECS (STORE-02, STORE-04,
SESSION-01), ARCHITECTURE, and IMPLEMENTATION_PLAN replace tombstone wording with
record removal.

## Revocation at the provider (2027-01-02)

Removing the record does not affect copies of the refresh token. A Host can ask
logout to end the token at the provider too, with
`new LogoutOptions(revokeRefreshToken: true)` (RFC 7009).

It is off unless the Host asks. A provider may end more than this Session,
including the User's Sessions elsewhere, and each such logout needs the network.

Order: under the Session lease, read the refresh token and remove the record;
release the lease; then call the provider. A provider or network problem never
keeps the record or brings it back.

The request is one `POST` with `token`, `token_type_hint=refresh_token`, and
`client_id`. Core is a public client and sends no secret, and no
`AdditionalAuthorizationParameters`. Core reads the discovery document and checks
its issuer, but loads no signing keys: nothing is validated with them, and a key
problem must not block a revocation. `revocation_endpoint` follows the same rule
as every other endpoint (HTTPS or allowed loopback HTTP, on the issuer's origin
or an allowed one), and redirects are not followed.

| Situation | `RevocationOutcome` |
|---|---|
| Not asked for | `NotRequested` |
| Status 200, whatever the body says, within the response-size limit | `Succeeded` |
| No stored Session, or no refresh token in it | `Unsupported` |
| No `revocation_endpoint` in discovery | `Unsupported` |
| The provider answers `unsupported_token_type` | `Unsupported` |
| Any other status, including 503 and redirects | `Failed` |
| Discovery, network, or timeout failure; endpoint on an origin that is not allowed | `Failed` |
| Stored Session unreadable | `Failed` |

200 always counts as success, as RFC 7009 says, also for a token that was already
invalid. There is one attempt and no retry, within 30 seconds for the whole
remote step. The outcome carries no reason, and nothing from the provider's
response reaches a message or an exception.

Limits:

- A failed revocation cannot be retried: the local copy of the token is gone.
- Access tokens already issued may work until they expire.
- The browser session at the provider may remain, so the next login may not ask
  for a password.
- What else ends depends on the provider. It may be only this login's session, or
  every refresh token for the same User, application, and audience.
- An access token from an environment variable is never revoked.

Rejected:

- **Revocation on by default:** safer after a theft, but every logout needs the
  network and, with some provider settings, ends Sessions on other machines.
- **A setting per Profile:** more public API for something a Host can pass at
  logout.

## Alternatives considered

- Durable tombstones (ADR 0005's original direction): also fence a login started
  while signed out, and keep generations monotonic across logout, at the costs
  listed above. Reversible later because `None` records remain readable.
- Tombstone only when a record existed: retains most costs and still does not
  cover the signed-out case.
- Refuse logout for unreadable records: keeps the file intact but leaves
  credentials on disk with no supported removal path.
