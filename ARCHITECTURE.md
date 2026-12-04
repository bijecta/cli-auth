# Architecture

Bijecta.CliAuth is a library for developers adding browser and device authentication
to their own .NET CLIs. Applications configure their own OAuth 2.0/OIDC provider and
own the command framework, user interaction, and presentation.

**Current state:** immutable Core contracts, memory storage and locks, session
coordination, lazy discovery, browser PKCE, device polling, strict loopback reception,
ID-token validation, and silent refresh are implemented. The plaintext file store
(`FileTokenStore`) is complete: staged atomic writes, cross-process leases, logout by
deletion, session listing, and private-location checks, verified on Ubuntu, Windows,
and macOS. Libraries target `net10.0;net11.0` with C# 15 and stay Native AOT compatible.
Keycloak, Duende IdentityServer, Auth0, and Microsoft Entra ID have passing provider
runs (Okta is paused). Protected storage (milestone 3) is implemented: the
platform-neutral encrypted core and the public `DpapiTokenStore`, `KeychainTokenStore`,
and `SecretServiceTokenStore` are tested against the real keyring on each OS, including
cross-process races, and the sample uses protected storage by default. The milestone
closes after its final hosted run. Remote revocation, HTTP, and DI integration remain future work.
See the [browser walkthrough](docs/usage/browser-login.md) and the
[roadmap](docs/ROADMAP.md). Responsibilities below include that planned work.

## Package boundaries

Arrows show project dependencies. Each integration depends on Core; platform
storage packages do not depend on one another.

```mermaid
flowchart BT
    FileStore[Storage.File] --> Core[CliAuth.Core]
    MacOS[Storage.MacOS] --> Core
    Linux[Storage.Linux] --> Core
    Windows[Storage.Windows] --> Core
    Extensions[CliAuth.Extensions] --> Core
```

| Package | Responsibility |
|---|---|
| `Bijecta.CliAuth.Core` | Configuration, browser/device flow orchestration, internal protocol adapters, session coordination, refresh, public contracts, memory storage |
| `Bijecta.CliAuth.Storage.File` | Explicitly selected plaintext store (`FileTokenStore`): compact JSON records, staged atomic replacement, leases, logout, private-location checks |
| `Bijecta.CliAuth.Storage.MacOS` | Protected store (`KeychainTokenStore`): protected store with encrypted records and the key in the login keychain |
| `Bijecta.CliAuth.Storage.Linux` | Protected store (`SecretServiceTokenStore`): protected store with encrypted records and the key in the Secret Service through libsecret |
| `Bijecta.CliAuth.Storage.Windows` | Protected store (`DpapiTokenStore`): protected store with encrypted records and the key in `store.key`, protected with DPAPI |
| `Bijecta.CliAuth.Extensions` | Optional DI registration and authenticated HTTP integration |

The plaintext store is selected deliberately: the profile declares
`PersistenceMode.Plaintext` and the host passes a `FileTokenStore`
([ADR 0008](docs/decisions/0008-plaintext-persistence-integration.md),
[format](docs/usage/session-file-format.md)). Its leases follow
[ADR 0006](docs/decisions/0006-cross-platform-session-locks.md), and logout deletes
records ([ADR 0007](docs/decisions/0007-logout-deletes-session-records.md)).

Protected storage follows [ADR 0011](docs/decisions/0011-protected-storage.md). Each
session is one encrypted file, `<session key>.session`: magic `BCAP`, version `1`, a
random 12-byte nonce, the AES-256-GCM ciphertext of the session JSON, and a 16-byte tag.
The associated data binds the format, the key id, and the session key, so a record
copied to another session or store fails authentication. One random 32-byte key per
store directory lives in the OS keyring under a random key id named by `store.json`.
A key is created only under a store-wide lease, and only when `store.json` is missing
or unreadable or its key is definitively not found. A locked or unreachable keyring
is `StorageUnavailable` and never creates or replaces a key. Keyring calls run with
deadlines (10 s; 60 s for macOS reads), so a stuck keyring cannot hold a lease. Logout
removes records, never the key. Plaintext and protected stores can share a directory
without reading each other's records. Each store has a static availability probe
(`ProtectedStoreAvailability`) that hosts use to decide up front. See the
[protected storage guide](docs/usage/protected-storage.md) for choosing a store, platform
limits, and recovery.

The application explicitly selects a storage implementation. Core and Extensions
neither reference nor automatically select platform storage packages. A macOS-only
consumer can reference Storage.MacOS without bringing in the other backends.

`src/Shared.Storage` contains internal source compiled into each storage assembly.
It is not another public package. It holds the file machinery shared by every store
(location checks, leases, Windows publication, staged writes, orphan cleanup, and the
session serializer) and the protected core (`ProtectedRecordCodec`, `KeyringCall`,
`IStoreKeyProtector`, `StoreKeyManager`, and `ProtectedFileStore`). Each platform
package adds only a native key protector and a thin public store. Platform dependencies
belong only to their respective backend projects. Every store passes the shared
conformance suite (`tests/Shared.Conformance`); a custom implementation must meet the
same atomicity and coordination contract.

## Ownership and extension points

Maintained protocol libraries handle supported protocol operations and validation
behind internal adapters. Core owns application-facing orchestration and session
policy. Neither third-party protocol types nor a replaceable protocol engine are
part of the initial public API.

Consumers configure issuer, client ID, scopes, selected flow, and supported policy
options. They can supply storage, a browser launcher, and device-code presentation.
These extension points adapt the host application without bypassing required
protocol validation. Exact API signatures remain subject to implementation review.
The selected protocol dependencies are Duende.IdentityModel.OidcClient 7.1.1,
Duende.IdentityModel 8.1.0, and Microsoft IdentityModel components 8.23.0. These
dependencies stay internal to Core. Browser authorization preparation and code
exchange use Duende helpers; Microsoft validates the mandatory ID token. Core owns
explicit nonce, discovery policy, deadlines, bounded transport, callback checks,
conservative expiry, and scope containment. Device polling uses Duende endpoint helpers
and the shared LoginTokenValidator with device-appropriate nonce policy. The coordinator's
protocol interface and deterministic test fake stay internal.

## Authenticator composition

The authenticator supports multiple named profiles sharing one explicitly
selected token store and its matching lock provider. Profile names are ordinal and
case-sensitive; duplicate names and incompatible persistence policies fail local
configuration. Session keys isolate the profiles within that store.

Direct construction uses CliAuthenticator with profiles, a store, optional matching
locks, optional browser/clock, and a bounded lock timeout. ITokenStore.PersistenceMode
is a read-only, I/O-free declaration checked against every profile. A store exposing
its own lock provider supplies the canonical locks; a conflicting provider is rejected.
Other custom stores require an explicit matching provider. DI convenience comes later.
There is no per-profile backend routing. Instances sharing a store must share its
coordination domain. See
[ADR 0004](docs/decisions/0004-authenticator-storage-and-profile-scope.md).

## Initialization and login

Configuration is validated locally when constructed or registered. Constructors
and DI registration perform no provider requests. Discovery happens lazily when an
operation needs provider communication.

For either login flow, Core checks the selected provider capability before starting
the interactive transaction. Discovery cannot guarantee that client or user policy
will permit the request; request-time rejection remains a distinct failure. Missing
optional metadata is interpreted according to the relevant standard, rather than
treated as proof of missing support. Flows never switch automatically.

- Browser login launches the system browser and receives an authorization-code
  response on a temporary loopback listener, using PKCE.
- Device login delivers the verification URI and user code to the application's
  presentation callback, then polls according to the protocol. The device code
  remains internal; this flow needs no loopback listener or automatic browser launch.

Both flows validate the result and commit through the same session coordinator
and selected store. The implemented coordinator captures an epoch under the lock,
releases it for protocol interaction, then reloads/checks the epoch before an atomic
commit. Its fake tests verify that logout and a winning login supersede older logins.
Only explicit login initiates interactive authentication. Both flows are implemented;
missing selected-flow capabilities return UnsupportedCapability without fallback.

## Sessions, storage, and HTTP

The session coordinator owns silent cached-token acquisition, expiry decisions,
refresh, and login/logout concurrency. Refresh runs under the session lease through
the request and commit, so logout or login waits for it and a refresh never overwrites
them; `invalid_grant` leaves a credential-free ReauthenticationRequired marker
([ADR 0009](docs/decisions/0009-silent-refresh.md)). Persistent stores must support
atomic updates and coordination between cooperating local processes. Memory storage
is explicitly selected and process-local. Plaintext persistence must be deliberately
selected; it is never a fallback from a failed protected store. Restrictive
permissions do not provide at-rest encryption; protected stores encrypt each record
with a key held by the OS.

Status and ordinary local logout require no provider communication. A usable cached
token can be returned without discovery. Refresh and explicitly requested remote
revocation need the provider, but do not initiate interactive login. Logout
commits deletion before optional revocation, releases the lease for remote work,
and reports its outcome separately. The fake-tested revocation path has a 30-second
cancellable deadline; the default public adapter currently reports Unsupported.

HTTP integration acquires tokens silently and attaches them only to configured
destinations. It does not automatically follow redirects or replay requests. The
application owns command output, exit codes, and any explicit retries. Credentials
and protocol secrets must be excluded from normal diagnostics.

## Samples and verification

System.CommandLine belongs to the sample CLI, not Core. A Native AOT build of the
sample is published and smoke-tested on all three OSes in CI. The integration solution
uses test-only Testcontainers and Playwright dependencies: a disposable Keycloak suite
covers browser and device login, refresh, cached acquisition, logout, SSO reuse,
consent, cancellation, port collision, and disabled device grants, and a provider
harness runs shared scenarios against Duende IdentityServer, Auth0, and Microsoft Entra
ID ([compatibility table](docs/providers/README.md),
[ADR 0010](docs/decisions/0010-provider-compatibility.md)). The three-OS solution keeps
the deterministic tests free of container and browser prerequisites. The sample
accepts `demo --flow device`; see [device login](docs/usage/device-login.md). Workers
and token exchange are outside scope.

Current automated checks cover package boundaries, configuration, isolation,
redaction, expiry, coordinator races and faults, signed-token rejection, discovery,
PKCE, callback abuse, deadlines, bounded transport, refresh, the plaintext store,
cross-process lease and refresh races, and the protected core (codec, key lifecycle,
keyring deadlines, and key replacement by another process) against a fake keyring.
Native keyring, protected cross-process, and HTTP integration tests remain future work;
compiling a backend project does not establish OS support.

## Decision records

This file describes the current architecture and is updated as it evolves. ADRs
record the reasons and tradeoffs behind individual decisions:

- [0001: Keep protocol integration internal](docs/decisions/0001-protocol-ownership-and-extension-boundaries.md)
- [0002: Initialize provider capabilities lazily](docs/decisions/0002-lazy-initialization-and-flow-capabilities.md)
- [0003: Protocol dependency selection](docs/decisions/0003-protocol-dependency-selection.md), supported by [runnable spikes](spikes/README.md)
- [0004: Authenticator storage and profile scope](docs/decisions/0004-authenticator-storage-and-profile-scope.md)
- [0005: Plaintext persistence first](docs/decisions/0005-plaintext-persistence-first.md)
- [0006: Cross-platform session leases](docs/decisions/0006-cross-platform-session-locks.md)
- [0007: Logout deletes session records](docs/decisions/0007-logout-deletes-session-records.md)
- [0008: Plaintext persistence integration](docs/decisions/0008-plaintext-persistence-integration.md)
- [0009: Silent refresh](docs/decisions/0009-silent-refresh.md)
- [0010: Provider compatibility](docs/decisions/0010-provider-compatibility.md)
- [0011: Protected storage](docs/decisions/0011-protected-storage.md)
