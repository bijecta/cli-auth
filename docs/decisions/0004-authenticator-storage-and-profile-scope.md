# 0004: Share one storage setup across an authenticator's profiles

Status: Accepted

Date: 2026-10-27

## Context

The facade operates on named profiles, and session keys already isolate profiles
by application, issuer, client, scopes, and policy. We need to define how the
upcoming authenticator receives storage and coordinates mutations without making
the initial configuration API unnecessarily complex.

Multiple named profiles do not require multiple storage backends. Per-profile
backend selection would introduce additional registrations, routing, and validation
before a concrete consumer requirement exists.

## Decision

An authenticator supports multiple immutable named profiles and uses one explicitly
supplied token store with its matching session-lock provider for all of them.
Resolve profile names ignoring case and reject duplicate names during local
configuration (see "Session identity and Profile names" below). Session keys isolate
records within the store.

The Host requires one persistence policy for all its profiles, and the selected
storage setup must provide it. Reject an incompatible combination as
InvalidConfiguration rather than changing storage behavior or falling back.
ITokenStore.PersistenceMode declares the backend's immutable policy without I/O, and
construction checks it against the required one. This declaration is an extension
contract, not certification of a custom backend's security.

Direct construction is the foundation. Optional DI registration will compose the same
dependencies rather than becoming a Core requirement. Construction performs local
validation only; provider discovery remains lazy under ADR 0002. Protocol adapters
remain internal under ADRs 0001 and 0003. CliAuthenticator accepts the Host's
settings, a store, the required persistence, optional matching locks, optional
browser/clock, and a lease timeout. If the store implements the lock provider, use
that canonical provider and reject a conflicting one; other stores require explicit
matching locks.

Applications needing different backends can create separate authenticators. If
instances share a store, they must also share its coordination domain; separate
authenticators must not create independent locks for the same stored session.

Defer backend selection per profile until a concrete use case justifies the added
configuration and routing. Do not automatically select a backend by OS.

## Alternatives considered

- One profile per authenticator: simpler in isolation, but would unnecessarily
  restrict the already named-profile facade and duplicate composition for profiles
  that can share a store safely.
- A backend registration per profile: flexible, but adds configuration complexity
  and more opportunities to mismatch storage and coordination.
- Automatically select or fall back between backends: convenient initially, but
  conflicts with explicit dependencies and persistence policy.

## Consequences

The initial authenticator has one storage/locking setup and a profile registry.
Profile isolation does not depend on creating separate stores. Mixing protected
and memory-only policies within one instance is intentionally unsupported.

Tests for the coordinator must cover profile routing/isolation, duplicate names,
persistence mismatch, and coordinated access when multiple instances share a store.
The initial coordinator implements direct construction, local operations, and
fake-protocol-tested login commits. Real provider adapters and DI registration are
separate follow-up features.

## Accounts per profile (2026-12-06)

Decision (maintainer, 2026-12-06): a profile holds one account. Signing in again as
another user replaces that profile's session.

`SessionKey` already includes `ProfileName`. Profiles `work` and `admin` that share
an issuer and client id therefore hold separate sessions in one store, and each has its
own status, token acquisition, and logout. A host that wants several accounts defines
several profiles. It may read the list from its own configuration at startup, and with
several profiles it chooses a default profile itself (see "Leaving out the Profile name").

Rejected for now: several accounts per profile with an active pointer and a `switch`
operation (as in `gh auth switch`). It would add the subject to the session key, so
existing sessions would need a migration or a new login. It would also complicate
status and logout, which must say which account they mean. The common cases are
already covered by profiles. This stays additive before 1.0 if users ask.

Subscriptions and tenants (`az account set`) are host logic. Core never models them.

## Session identity and Profile names (2026-12-25)

A Session key says whose Session a record is and what it may trust. It covers:

- the Host ID;
- the Profile name in lowercase;
- the issuer as written;
- the client ID;
- the scopes;
- the persistence policy;
- the loopback HTTP flag;
- the allowed endpoint origins;
- two fixed validation constants: the accepted ID token algorithms and the clock skew.

The issuer's own origin is always trusted, so listing it as an allowed endpoint origin does not change the key.

The callback address, port, and path and the expiry margin were part of the key and
have left it. They tune behaviour, so changing one must not cost the User a new
Login. The refresh-ahead margin is not part of it either.

Profile names now ignore case. This changes the earlier rule of ordinal,
case-sensitive comparison. The lowercase name is used for lookup, duplicate
detection, sorting, and the Session key. Names are reported as the Host spelled
them. Two names that differ only in case, such as `work` and `Work`, fail as
`InvalidConfiguration`. `ListSessionsAsync` is sorted by name, ignoring case.

Names are compared by their invariant lowercase form. Prefer ASCII names: a few
letters outside ASCII, such as the Greek final sigma, do not match their uppercase
form.

A test pins Session keys to values computed outside the code, so that a change to
the derivation cannot go unnoticed.

The key labels are now `v2`. A Session stored by an earlier development build needs
one new Login. Its old record stays in the Store. To remove it, log out with the
old build first, or delete its file from the storage directory: `<session key>.json`
for plaintext storage, `<session key>.session` for protected storage. Old and new
files look alike, and deleting them all costs one new Login per Profile. Keep
`store.json` and, on Windows, `store.key`: protected Sessions cannot be read without
them. Nothing has been released to NuGet.

## One definition for a Host (2026-12-25)

A Host defines itself once, in code or configuration, with one set of types in Core:

- `CliAuthSettings` holds the Host ID (`HostId`) and the Profiles by name.
- `CliAuthProfileSettings` holds every option of one Profile. An unset option takes
  its default. Durations are whole seconds with the unit in the name, so that a
  configured number cannot be read as days.
- The required persistence belongs to the Host. It is given once, in code, and
  defaults to `Protected`. Configuration cannot set it, so a config file cannot move
  a Host to plaintext storage.

The authenticator validates and copies the settings when it is built. The validated
form of a Profile is internal. A configuration error names the option in
`CliAuthException.ConfigurationPath` and never repeats its value.

`HostId` replaces the application ID. The new name avoids confusion with the client
ID that some providers call an application ID. This did not change the Session key:
the Host ID takes the place the application ID had, and the persistence policy is
still part of the key.

## Leaving out the Profile name (2026-12-26)

With exactly one Profile, login, get token, renew, status, logout and the HTTP handler
can be called without a name. A null name means the only Profile.
`StepUpRequiredException.Profile` is null when the handler was given no name, so the
Host can pass it straight back to a login call.

With several Profiles, leaving the name out is `InvalidRequest`. The library never
chooses one. "Only one" counts the Profiles of all sources together. A blank or unknown
name stays an error.

Accepted consequence: when a Host adds a second Profile, in code or configuration, its
calls without a name start to fail. The handler reports this at its first request, not
at registration.

## Related subsequent decision

[ADR 0005](0005-plaintext-persistence-first.md) adds an explicitly selected plaintext
persistence policy to the implementation plan and defers protected backends. The
one-store/matching-lock-domain and persistence compatibility rules above still apply.
