# Core contracts and memory sessions

The initial Core feature implements immutable local configuration, safe contract
models, session isolation, and a process-local memory store with matching locks.
It defines `ICliAuthenticator`, now implemented by the local session coordinator
in `CliAuthenticator`. Browser PKCE, device login, and lazy discovery are implemented;
silent refresh is implemented ([ADR 0009](../decisions/0009-silent-refresh.md)). DI registration is in the
Extensions package ([HTTP and DI](http-and-di.md)). See [composition](authenticator-composition.md)
and [browser login](browser-login.md).

The [compiled consumer example](../../samples/Bijecta.CliAuth.Sample.Cli/Examples/CoreUsage.cs)
shows the settings, direct construction, and facade usage. The sample CLI
exposes `demo --flow browser|device` with explicit memory storage. The device example
uses the implemented host presentation callback; see [device login](device-login.md).

## Configuration and flow selection

```csharp
var settings = new CliAuthSettings
{
    HostId = "example.my-cli",
    Profiles =
    {
        ["work"] = new() { Issuer = "https://id.example.test", ClientId = "my-cli", Scopes = ["api.read", "offline_access"] }
    }
};

var store = new MemoryTokenStore();
ICliAuthenticator auth = new CliAuthenticator(settings, store, PersistenceMode.MemoryOnly);
```

`CliAuthSettings` holds the Host ID and the Profiles. Every option is listed in
[HTTP and DI](http-and-di.md#options). The required persistence is not a setting: the Host passes it to
the authenticator, once for all Profiles. It describes the policy and does not select an OS backend.
Memory-only mode must be intentional. The default is Protected, which needs one of the
[protected stores](protected-storage.md). The store declares its policy through the read-only
ITokenStore.PersistenceMode property, and construction fails when it differs from the required one.

`PersistenceMode.Plaintext` selects unencrypted local persistence
([ADR 0005](../decisions/0005-plaintext-persistence-first.md),
[ADR 0008](../decisions/0008-plaintext-persistence-integration.md)). `FileTokenStore`
implements ITokenStore and declares it; the Host must require it explicitly. The
default stays Protected, so an unchosen policy fails at construction instead of
writing plaintext. Plaintext never masquerades as Protected. The value is part of
session-key derivation and is never renamed. See [file storage](session-file-format.md).

`ListSessionsAsync` returns one `ProfileSessionStatus` per configured profile,
sorted by name ignoring case: the same credential-free SessionStatus as
GetStatusAsync, or the AuthErrorCode (for example StorageCorrupt or SessionBusy) that
prevented reading that profile. One profile's failure does not fail the list. It
performs no network I/O and propagates cancellation.

With exactly one profile, a call can leave its name out; with several it then fails with `InvalidRequest`
([leaving out the Profile name](http-and-di.md#leaving-out-the-profile-name)).

The agreed composition model supports multiple named profiles with one shared
storage/locking setup per authenticator. The store must match the required
persistence; duplicate names are rejected. Per-profile backend selection is deferred.
This policy is recorded in [ADR 0004](../decisions/0004-authenticator-storage-and-profile-scope.md);
direct construction and persistence compatibility checks are implemented. Provider
browser capability checks happen lazily when explicit login needs discovery.

Building the authenticator validates the settings without contacting a provider, and
copies them; later changes have no effect. A missing or wrong option is
`InvalidConfiguration`, and `CliAuthException.ConfigurationPath` names it. Scopes
include `openid`; `profile` and `offline_access` are opt-in. They are distinct,
ordinal, and case-sensitive. The configured issuer's
original spelling is retained for exact comparison and isolation. A narrowly
scoped IP-loopback HTTP development exception is off by default.

Login flow is selected per call, not part of the account identity. Browser is the
default. Device login requires an asynchronous presentation callback and rejects
browser-only account hints and reauthentication options. There is no automatic flow
fallback. A login call takes no free-form parameters: its only extra request values are the
typed, validated `acrValues`, `maxAge`, and `claimsRequest`. The Profile can also set
`AdditionalAuthorizationParameters`, a map with reserved names rejected
([composition](authenticator-composition.md), "MFA requests and authorization parameters").
The presentation data includes the user code, verification URI, optional complete URI, and
expiry, never a device code.

## Isolation and sensitive values

The Session key is a hash of a versioned, length-prefixed UTF-8 encoding of the Host
ID, profile name in lowercase, exact issuer, client, sorted scope set, and security
policy fingerprint. Scope count is explicit; this avoids ambiguous field boundaries.
Policy version 2 includes persistence, the loopback HTTP opt-in, explicitly trusted
additional endpoint origins, and the fixed validation policy. Listing the issuer's own
origin, which is always trusted, does not change the key. Changes to identity or
policy select another key. The library derives the key; a Store only receives it. The
callback address, port, and path and the expiry and refresh-ahead margins are not part
of the key. Browser and device flow share a profile's key. Sessions stored by earlier
development builds need one new login; their old records stay in the store. To remove
them, log out with the old build first, or delete their files from the storage
directory: `<session key>.json` for plaintext storage, `<session key>.session` for
protected storage. Old and new files look alike, and deleting them all costs one new
login per profile. Keep `store.json` and, on Windows, `store.key`: protected sessions
cannot be read without them ([ADR
0004](../decisions/0004-authenticator-storage-and-profile-scope.md)).

`AccessToken.Source` says where a token came from. `Stored` tokens come from a
login or refresh and always carry `ExpiresAtUtc`; the public constructor only
produces these. `Environment` tokens are supplied by the host's environment variable
and report `null` for `ExpiresAtUtc` and `ObtainedAtUtc` and no `GrantedScopes`,
because the library never decodes a token. `ExpiresAtUtc` is therefore
`DateTimeOffset?`: code that checks expiry must treat `null` as unknown, never as
valid forever. A `StoredSession` rejects an environment token (`InvalidRequest`), so
one can never reach storage. This is a deliberate pre-1.0 breaking change.

`LoginResult` and `SessionStatus` also carry the authentication context the provider
reported: `AuthenticationContext` (`acr`), `AuthenticationMethods` (`amr`, recorded, never
validated), and `AuthenticatedAtUtc` (`auth_time`), null or empty when unknown. `StoredSession`
keeps the same values and `AcceptedAcrValues`, the acr values the last login accepted; a
refreshed `acr` must be one of them. A login that misses a requested `acr` or `maxAge` fails with
`AuthErrorCode.AuthenticationRequirementNotMet` (appended last) and stores nothing. The session
schema stays version 1: the fields are optional, and older records read as having no context.

`ICliAuthenticator.RenewAccessTokenAsync(profile, rejected)` replaces a token an API rejected
(TOK-03): it refreshes only when the stored token is still the rejected one, and returns a newer
stored token without network I/O. Environment tokens fail with ReauthenticationRequired. It is a
source-breaking member for custom implementations ([ADR 0009](../decisions/0009-silent-refresh.md)).

When a profile's environment variable is set, status and listing report
`SessionStatusKind.EnvironmentOverride` with no expiry or subject. See
[authenticator composition](authenticator-composition.md), "Environment-variable override".

`AccessToken.Value` is deliberate sensitive access for HTTP or other protocols.
Ordinary formatting, debugger presentation, and default JSON serialization omit it.
`StoredSession` similarly excludes both tokens and contains no raw ID token.
Default JSON is therefore **not** a persistence representation: protected backends
must use an explicit internal envelope serializer rather than serializing these
redacted public views. Device presentation codes and URIs are also excluded from
ordinary serialization and formatting.

`CliAuthException` uses fixed messages and locally generated correlation IDs. It
accepts no raw exception/body/message. Known standard provider codes are allowlisted;
unknown strings are discarded. Cancellation remains `OperationCanceledException`.
The application owns output, retries, and exit codes.

## Memory store and lock contract

`MemoryTokenStore` implements both `ITokenStore` and `ISessionLockProvider`. Share
the same instance for storage and coordination; different instances are isolated.
Individual reads/replacements/deletions are atomic. Compound read/check/write
operations require an acquired lease (the authenticator supplies `key`):

```csharp
await using (var lease = await store.AcquireAsync(key, TimeSpan.FromSeconds(30), ct))
{
    var session = await store.ReadAsync(key, ct);
    // A coordinator checks epoch/generation and applies a transition while locked.
}
```

The store does not reacquire its own lease inside Read/Write/Delete, which would
make coordinated operations deadlock. Lease disposal is idempotent. Waiters cancel
independently; a timeout returns SessionBusy and never discards a live gate.
Gates remain stable for the instance lifetime. No cross-process coordination or
persistence is claimed by this backend.

Deleting a key removes its record; Read then returns null. Deleting a missing key,
or deleting repeatedly, succeeds without creating a record. In-flight logins detect
deletion because the epoch they captured from an existing session is gone
([ADR 0007](../decisions/0007-logout-deletes-session-records.md)). A stored record
with the credential-free None state still reads as no session. Unknown schemas are rejected before
an envelope is accepted. Credential-free lifecycle markers cannot carry tokens.

The store is an advanced extension contract, not an authenticator: it does not
validate protocol responses or enforce stale-writer checks by itself. The coordinator
holds the shared lease, reloads the envelope, compares the captured epoch, and commits
with a new epoch and advanced generation after a validated login result.
Do not hold a lease while waiting for a human to authenticate.

## Local status model

The internal evaluator takes `TimeProvider` and the profile expiry margin. A token
is Available only when its expiry is strictly beyond now plus the margin. At the
boundary, a refresh token yields RefreshRequired; otherwise explicit login is
required. Uncertain and orphaned RefreshInProgress markers report Uncertain without
exposing or using credentials. The facade's GetStatusAsync now uses this evaluator
under the matching session lock, without protocol or browser interaction.

## Validation and next feature

Behavioral tests cover configuration rejection, defensive collections, namespace
isolation, safe formatting, schema/lifecycle validation, fake-time expiry boundaries,
credential removal, lock timeout/cancellation, and 100 cooperating in-process mutations.
These tests do not establish native persistence, protocol conformance, or
real-provider compatibility; refresh is covered by its own coordinator, protocol,
process, and Keycloak tests.

Both login adapters, plaintext persistence, and silent refresh are implemented with
synthetic-provider and Keycloak coverage, preserving lazy discovery and the internal
dependency boundaries in the accepted ADRs.
