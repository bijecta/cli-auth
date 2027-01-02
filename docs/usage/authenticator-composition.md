# Authenticator composition and session coordination

The coordinator is implemented. It connects named profiles, the chosen store and
locks, the clock, and an internal protocol boundary. Public local status, cached-token
acquisition, and local logout work. Browser login now uses the real internal adapter;
see [the walkthrough](browser-login.md). Login commit/race and revocation orchestration
are also tested with an internal fake. Device login uses the same coordinator;
see [device login](device-login.md). Token acquisition refreshes silently
([ADR 0009](../decisions/0009-silent-refresh.md)). Logout can also revoke the refresh
token at the provider (see [Logout and revocation](#logout-and-revocation)).

## Direct construction

```csharp
var settings = new CliAuthSettings
{
    HostId = "example.my-cli",
    Profiles =
    {
        ["work"] = new() { Issuer = "https://id.example.test", ClientId = "my-cli", Scopes = ["api.read"] },
        ["development"] = new() { Issuer = "https://dev-id.example.test", ClientId = "my-cli-dev", Scopes = ["api.read"] }
    }
};
var store = new MemoryTokenStore();
ICliAuthenticator auth = new CliAuthenticator(settings, store, PersistenceMode.MemoryOnly, sessionLocks: store);

var status = await auth.GetStatusAsync("work", ct);
var logout = await auth.LogoutAsync("work", new LogoutOptions(), ct);
```

The options are listed in [HTTP and DI](http-and-di.md#options).

Persistent plaintext storage is selected the same way, explicitly on both sides:

```csharp
var store = new FileTokenStore(storageDirectory); // host-owned absolute directory
ICliAuthenticator auth = new CliAuthenticator(settings, store, PersistenceMode.Plaintext);

foreach (var entry in await auth.ListSessionsAsync(ct))
{
    // entry.Status (Kind, ExpiresAtUtc, Subject, Issuer) or entry.Error
}
```

Tokens are unencrypted; tell users so in your CLI. FileTokenStore is rejected when MemoryOnly
or Protected is required, and MemoryTokenStore when Plaintext or Protected (the default) is
required. Choose a per-user directory such as `$XDG_STATE_HOME/<app>` or `~/.local/state/<app>`
(Linux), `~/Library/Application Support/<app>` (macOS), or `%LOCALAPPDATA%\<app>` (Windows); no
default-location helper is provided yet. The directory must be private to the user (Unix: not
writable by group or others), or operations fail with StorageInsecure ([ADR
0008](../decisions/0008-plaintext-persistence-integration.md)).

A corrupt record never yields a token: status and acquisition return StorageCorrupt.
Explicit login replaces a record that is still corrupt when it commits; if a valid
session appeared meanwhile, login returns OperationSuperseded. A newer-version
record (UnsupportedSchema) still blocks login; explicit logout removes it.
To move off Plaintext later, first call `LogoutAsync` on each profile with an authenticator that
still uses `FileTokenStore` and Plaintext; this deletes the old record
([ADR 0008](../decisions/0008-plaintext-persistence-integration.md)).

`sessionLocks` may be omitted when the store implements ISessionLockProvider, as
MemoryTokenStore and FileTokenStore do. If that intrinsic provider exists, a conflicting explicit
provider is rejected. Other custom stores must receive an explicit matching lock
provider. Instances sharing a backend must share its coordination domain.

The settings are validated and copied into a registry that ignores the case of names, so `work`
and `Work` are duplicates. Names are compared by their invariant lowercase form. Prefer ASCII
names: a few letters outside ASCII, such as the Greek final sigma, do not match their uppercase
form. Names are reported as the host spelled them. Duplicate names, an empty registry, missing
dependencies, invalid lease timeouts, and persistence mismatches fail as InvalidConfiguration
during construction. For a missing or invalid option, `CliAuthException.ConfigurationPath`
names it, such as `Profiles:work:Issuer`. No discovery, store read/write, browser operation, or
clock read occurs in the constructor. The default lease wait is 30 seconds; the clock and
browser can be supplied by the host. The host owns the lifetime of the injected dependencies.

ITokenStore now requires a read-only PersistenceMode property. It must be immutable and perform
no I/O. It must equal the required persistence. The declaration does not certify the security
of a custom backend; extension authors own its real protection and atomicity guarantees.
Backend selection remains explicit, with no OS detection, per-profile routing, or plaintext
fallback.

For dependency injection and an `HttpClient` that attaches tokens and handles 401 and step-up
challenges, see [HTTP and dependency injection](http-and-di.md).

## Several accounts

A profile holds one account. To let users keep several, define one profile per account.
Profiles that share an issuer and client id still hold separate sessions in one store,
because the session key includes the profile name
([ADR 0004](../decisions/0004-authenticator-storage-and-profile-scope.md)).

```csharp
var settings = new CliAuthSettings
{
    HostId = "example.my-cli",
    Profiles =
    {
        ["work"] = new() { Issuer = "https://id.example.test", ClientId = "my-cli", Scopes = ["api.read"] },
        ["admin"] = new() { Issuer = "https://id.example.test", ClientId = "my-cli", Scopes = ["api.read"] }
    }
};
ICliAuthenticator auth = new CliAuthenticator(
    settings, new FileTokenStore(storageDirectory), PersistenceMode.Plaintext);

// Each profile signs in, refreshes, and signs out on its own.
await auth.LoginAsync("admin", new LoginOptions(), ct);
var work = await auth.GetStatusAsync("work", ct);
```

With several profiles the library has no default profile and no `switch`. Keep the default in your own
settings, for example in your config file, and pass that name to every call. You can
build the settings from the same file at startup. Subscriptions or tenants inside
one account are your own logic.

With exactly one profile, the calls can leave the name out:

```csharp
await auth.LoginAsync(new LoginOptions(), ct);
var token = await auth.GetAccessTokenAsync(ct);
```

Adding a second profile makes every call without a name fail with `InvalidRequest`, so name the profile in
every call first. Profiles from all sources count together
([leaving out the Profile name](http-and-di.md#leaving-out-the-profile-name)).

## Local operations

Every operation resolves its profile, by name or as the only one, and acquires the matching per-session
lease before accessing state. Reads are reloaded, not cached in the authenticator.
This lets separate instances observe committed changes in the same backend.

GetStatusAsync classifies local state with TimeProvider and the configured margin.
It does not call the protocol or browser. GetAccessTokenAsync returns an active,
correctly bound token outside the margin. Missing/unrecoverable state requires
explicit login; acquisition never opens a browser.

## Silent refresh

Inside the profile's `ExpiryMarginSeconds` (default 60), GetAccessTokenAsync refreshes
with the stored refresh token. It holds the session lease through the token request
and the commit, so simultaneous callers in one or several processes cause one request
and then reload the committed record, and login or logout waits for the refresh. A
refresh keeps the session's epoch, publishes the next generation, and keeps the stored
refresh token unless the provider returns a new one.

Inside the wider `RefreshAheadSeconds` margin (default 300, limited to the last half of
the token's lifetime, measured from `AccessToken.ObtainedAtUtc`), acquisition tries a
refresh but returns the still-valid token if that attempt fails transiently.

| Outcome | Session | Result |
|---|---|---|
| Success | Next generation committed | The new token |
| `invalid_grant` | Credential-free ReauthenticationRequired marker | ReauthenticationRequired |
| Other provider error | Kept | ProtocolFailure with the provider's error code |
| Network failure, timeout (20 s; 5 s early), 5xx, discovery failure | Kept; the next call retries | Early margin: the current token. Otherwise NetworkFailure or DiscoveryFailed |
| Caller cancellation before the provider answers | Kept | OperationCanceledException |
| Caller cancellation or timeout after the provider answered | Committed, since the refresh token may have rotated | As for the response received |
| Commit failure | Unchanged | StorageUnavailable; the new token is not returned |
| New lifetime within the expiry margin | Committed | TokenLifetimeTooShort, one refresh per call |

An unclear outcome never forces a login: the next call retries with the stored refresh
token. With a strictly rotating provider, that retry may answer `invalid_grant`, which
then asks for a login. See [ADR 0009](../decisions/0009-silent-refresh.md).

Refresh never writes RefreshInProgress or Uncertain. A record already in
RefreshInProgress is reported as Uncertain by status. Acquisition while
holding the lock converts it to a credential-free Uncertain marker, advances its
generation, and returns ReauthenticationRequired. It never reuses the previous
refresh token. Stored issuer/client/scope mismatches fail as StorageCorrupt rather
than becoming a usable token or being silently reset.

## Renewal after an API rejects a token

When an API answers 401 to a stored access token, ask for a renewal instead of
calling `GetAccessTokenAsync` again, which would return the same still-valid token:

```csharp
var token = await auth.GetAccessTokenAsync("work", ct);
var response = await SendAsync(token);                  // the API says 401
if (response.StatusCode == HttpStatusCode.Unauthorized)
{
    token = await auth.RenewAccessTokenAsync("work", token, ct);
    response = await SendAsync(token);
}
```

`RenewAccessTokenAsync(profile, rejected)` works under the session lease, like silent
refresh. If the stored access token is the rejected one (compared by value), it refreshes
whatever the token's expiry and returns the new token. If the stored token is already a
different one, because another caller or process renewed first, or the 401 belongs to an
old token, it returns the stored token and makes no network request, so a late 401 never
invalidates a newer token. It never starts a login.

- An environment token ([below](#environment-variable-override)) cannot be renewed: the
  call fails with ReauthenticationRequired before reading storage or taking the lock.
  Treat a 401 for it as the API's answer.
- A signed-out session, a session without a refresh token, or a rejected refresh token is
  ReauthenticationRequired. Other refresh failures propagate; the rejected token is never
  handed back.
- The same refresh rules apply, including the acr check in the next section.

Custom `ICliAuthenticator` implementations must add this member (source-breaking before
1.0, [ADR 0009](../decisions/0009-silent-refresh.md)).

## MFA requests and authorization parameters

A Profile and `LoginOptions` can both request MFA. The Profile's `AcrValues`, `MaxAgeSeconds`, and
`ClaimsRequest` set the default; a login's own `acrValues`, `maxAge`, and `claimsRequest` replace it for
that login (no merging). Both flows send them: the browser flow on the authorization request, the device
flow on the device authorization request. MFA itself always happens on the provider's page; Core never
prompts for a code.

```csharp
var settings = new CliAuthSettings
{
    HostId = "example.my-cli",
    Profiles =
    {
        ["work"] = new()
        {
            Issuer = "https://id.example.test",
            ClientId = "my-cli",
            Scopes = ["api.read"],
            AcrValues = ["1"]                                // default for every login
        }
    }
};
ICliAuthenticator auth = new CliAuthenticator(
    settings, new FileTokenStore(storageDirectory), PersistenceMode.Plaintext);

// A step-up login for one call: replaces the profile default.
var result = await auth.LoginAsync("work",
    new LoginOptions(acrValues: ["mfa"], maxAge: TimeSpan.FromMinutes(5)), ct);
// result.AuthenticationContext is "mfa"; result.AuthenticatedAtUtc is the provider's auth_time.
```

- ACR values: entries must contain no whitespace or control characters; they are sent
  space-separated in the given order.
- Maximum age: whole seconds, 0 to 30 days. `ForceReauthentication` (`prompt=login`) stays a separate
  browser-flow option.
- Claims request: one JSON object as text, at most 8 KiB, sent as the `claims` parameter. It
  is not echoed in errors, `ToString`, or debugger views.
- Invalid values are InvalidConfiguration at construction, without echoing them.

Core checks the result and rejects an ignored request. A login that completes but does not
satisfy a request fails with `AuthenticationRequirementNotMet` and stores nothing:

| Requested | The ID token must have | Otherwise (message) |
|---|---|---|
| `acrValues` | an `acr` equal to one of the values, compared as exact ordinal strings | "The login's authentication context class did not satisfy the request." |
| `maxAge` | an `auth_time` no older than `maxAge` plus 60 seconds of clock skew | "The login was not recent enough for the requested maximum age." |

Messages never name claim values. `amr` is recorded but not validated, and the `claims`
request is not validated either: the protected API's next response is the check. A provider
that returns a different acr for the same assurance (for example a URN for `mfa`) fails the
strict match; configure the provider to echo the requested value.

`LoginResult` and `SessionStatus` report `AuthenticationContext` (`acr`),
`AuthenticationMethods` (`amr`), and `AuthenticatedAtUtc` (`auth_time`); each is null or empty
when the provider did not say, and an environment token reports none. The session record keeps
them, plus the acr values the last login accepted, as optional fields. Older records still read.

On refresh, a refreshed ID token's values replace the recorded ones when it carries them. A
refreshed `acr` outside the set the last login accepted is ReauthenticationRequired, and the
stored session is kept. A refresh does not re-apply `maxAge`. See
[ADR 0009](../decisions/0009-silent-refresh.md).

### Additional authorization parameters

Some providers need a parameter Core does not model, most often Auth0's `audience`. The profile
takes host-chosen name/value pairs, sent on the authorization and device authorization requests
and on the device and refresh token requests:

```csharp
var profile = new CliAuthProfileSettings
{
    Issuer = "https://<tenant>.<region>.auth0.com/",
    ClientId = "my-cli",
    Scopes = ["profile", "offline_access"],
    AdditionalAuthorizationParameters = { ["audience"] = "https://api.example.test" }
};
```

Names must be URL-safe and unique, and cannot be one Core owns, ignoring case: `client_id`, `redirect_uri`,
`response_type`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `prompt`,
`login_hint`, `acr_values`, `max_age`, `claims`, `grant_type`, `code`, `code_verifier`,
`refresh_token`, `device_code`, `request`, `request_uri`, and the client authentication names
`client_secret`, `client_assertion`, and `client_assertion_type` (Core is a public client).
Violations are InvalidConfiguration, and values are never echoed. Like the MFA defaults, the map
is not part of the session key, so changing it does not orphan a session; a stored token keeps its
audience until the next login. See [ADR 0010](../decisions/0010-provider-compatibility.md) section 6.

## Login transaction coordination

The implemented sequence is:

1. Acquire the session lease, read/check the envelope, and capture its epoch. Store
   readiness failures occur before any protocol interaction.
2. Release the lease and invoke the internal protocol adapter with the selected flow
   and host interaction settings. Do not hold a session lock while the human signs in.
3. Reacquire the lease and reload the envelope. If logout or another login changed
   the epoch, reject the old operation as OperationSuperseded.
4. Check result binding, granted-scope containment, subject, and unexpired lifetime.
   The adapter is responsible for full cryptographic and flow validation; these
   coordinator checks are additional consistency checks, not substitutes for it.
5. Atomically commit a new Active envelope with a fresh epoch and advanced generation.
   Return safe login metadata only after the store confirms the write.

Two competing logins can run interactively at once; the first successful commit
wins. A generation change alone does not supersede a login when the epoch is still
the same, so a refresh committed meanwhile does not supersede an explicit login.
Cancellation before commit preserves existing state, including when an adapter
returns a result after ignoring cancellation. Unknown protocol exceptions are
converted to safe ProtocolFailure errors without response bodies or inner exceptions.

The default public adapter dispatches browser PKCE or device login with lazy discovery.
A missing selected-flow capability returns UnsupportedCapability without fallback. No public protocol
override or third-party protocol types are exposed. Coordinator tests inject a fake
through an internal constructor; applications cannot configure it as a public extension.

## Logout and revocation

Ordinary local logout removes the session record without first reading/decrypting
credentials. Explicit logout can therefore remove corrupt or unsupported-schema data;
no other operation repairs or replaces it. Every committed session has a fresh epoch,
so a login that started from an existing session and finishes after logout is
superseded. A login started while signed out is not fenced and commits its fresh
credentials ([ADR 0007](../decisions/0007-logout-deletes-session-records.md)).

Removal does not end the refresh token at the provider. A Host that wants that asks for
it, and checks what happened:

```csharp
var result = await auth.LogoutAsync("work", new LogoutOptions(revokeRefreshToken: true), cancellationToken);
if (result.RevocationOutcome != RevocationOutcome.Succeeded)
{
    Console.Error.WriteLine("Logged out here. The refresh token may still be valid at the provider.");
}
```

Core reads the refresh token under the lease, removes the record, releases the lease, and
only then sends one request to the provider's `revocation_endpoint`
([ADR 0007](../decisions/0007-logout-deletes-session-records.md), "Revocation at the
provider"). A deletion failure throws; it never reports a successful logout or starts
revocation.

| `RevocationOutcome` | Meaning |
|---|---|
| `NotRequested` | The Host did not ask. Logout made no network call |
| `Succeeded` | The provider answered 200 |
| `Unsupported` | There was no Session or refresh token to revoke, or the provider has no revocation endpoint or does not revoke refresh tokens |
| `Failed` | Any other answer, no answer, an endpoint on an origin the Profile does not allow, or a stored Session that could not be read. The local record is still removed |

The remote step has one attempt and 30 seconds in all. Timeout or provider failure
reports `Failed`. Caller cancellation remains `OperationCanceledException`; if it happens
after the record is removed, it does not restore credentials. Completion of an older
revocation never performs another deletion, so it cannot remove a newer login.

What revocation does not do:

- A failed revocation cannot be retried: the local copy of the token is gone.
- Access tokens already issued may work until they expire.
- The browser session at the provider may remain, so the next login may not ask for a
  password.
- What else ends depends on the provider; see the [provider guides](../providers/README.md).
- An access token from an environment variable is never revoked.

## Environment-variable override

CI jobs and scripts often already hold a token. A profile can take its access token from an
environment variable instead of a stored session. The host names the variable; the library
never picks one. The feature is off unless the host sets it:

```csharp
var profile = new CliAuthProfileSettings
{
    Issuer = "https://id.example.test",
    ClientId = "my-cli",
    AccessTokenEnvironmentVariable = "MYTOOL_TOKEN"
};
```

The name must be non-empty and contain no `=` or control characters. It is not part of the
session key.

- **Acquisition.** When the variable holds a value, `GetAccessTokenAsync` returns it before
  any lock, store read, discovery, or network call. It never refreshes it.
- **Trimming.** Surrounding whitespace is removed, because `$(cat file)` leaves a newline.
  An empty or whitespace-only value is ignored and the normal stored-session path runs. A
  value that still has whitespace or control characters inside is `InvalidRequest`; the
  message never echoes it.
- **The token.** `AccessToken.Source` is `Environment`, `ExpiresAtUtc` and `ObtainedAtUtc`
  are `null`, and `GrantedScopes` is empty. `null` expiry means unknown, never valid
  forever: do not treat it as "never expires" (see [core contracts](core-contracts.md)).
- **Never stored.** The value does not reach storage, logs, errors, or `ToString`.
  `StoredSession` rejects environment tokens.
- **Status and listing.** `GetStatusAsync` and `ListSessionsAsync` report
  `SessionStatusKind.EnvironmentOverride` with no expiry or subject. The stored session is
  not read for that profile, so a storage error cannot hide the override. A malformed
  value is that profile's `Error` entry in a listing.
- **Login and logout are unaffected.** Login still stores a session and logout still removes
  it, but while the variable is set it keeps overriding the stored session for tokens and
  status. Tell your users, as `gh` does. The sample warns on stderr.

The decision and the rejected alternative are in
[ADR 0009](../decisions/0009-silent-refresh.md), "Environment-variable override".

## Tokens for scripts

A script may need the access token itself. The sample CLI shows the pattern with
`token --print`: only the raw token and a newline go to stdout. The expiry, scopes, and
`source` go to stderr as one JSON line, and warnings go to stderr too. Exit codes are
unchanged: with no session and no variable, stdout is empty and the exit code is 3.

```sh
# Pipe the token into the consumer; it never touches a file or the shell history.
tool token --print | consumer --token-stdin
```

The token is a secret. Prefer piping it straight into the consumer over saving it in a
file or a shell variable, and never put it on a command line, where other users can see
it in the process list. Without `--print` the sample prints expiry and scopes only, never
the token.

`token --print` is the library-to-script direction. The environment override is the
reverse: a script hands a token to the tool.

```sh
export BIJECTA_SAMPLE_TOKEN="$(cat token.txt)"   # trailing newline is trimmed
tool status        # reports EnvironmentOverride
tool token --print # prints that value, with no refresh and no network call
```

## Custom HTTP transport and proxies

`CliAuthenticator` takes an optional trailing `httpMessageHandler` parameter: the innermost
transport for discovery, login, refresh, and revocation. Without it, Core uses its own
default transport. The contract is in the constructor's XML documentation and
[ADR 0001](../decisions/0001-protocol-ownership-and-extension-boundaries.md), "Custom
transport".

A corporate proxy (the snippet needs `using System.Net;`). The example sets
`AllowAutoRedirect = false` because Core never follows redirects itself; a handler that
follows them would send the request, including credentials, wherever the provider or a
proxy points it:

```csharp
using var handler = new SocketsHttpHandler
{
    Proxy = new WebProxy(new Uri("http://proxy.example.test:8080")),
    UseProxy = true,
    AllowAutoRedirect = false,
    UseCookies = false
};
// settings and store as in "Direct construction", with plaintext storage.
var auth = new CliAuthenticator(settings, store, PersistenceMode.Plaintext, httpMessageHandler: handler);
```

The sample CLI does this for `--proxy <url>` (an absolute `http` or `https` URL; anything
else is `InvalidConfiguration`). The sample also rejects a proxy URL that carries user info
(`http://user:pass@host`): secrets are never command-line options. A host that needs proxy
authentication sets `WebProxy.Credentials` from a secure source.

- **Lifetime.** The host owns the handler and disposes it after the authenticator is no
  longer used. Core never disposes it.
- **Thread safety.** The handler must be safe for concurrent use; one authenticator can
  run several operations at once.
- **What still applies.** Core's per-request deadlines, response-size bounds,
  endpoint-origin checks, and no-automatic-redirect policy still apply to the requests
  Core makes. The redirect policy only covers redirects Core would follow: a handler that
  follows redirects itself, or relaxes TLS validation, takes that responsibility on, and
  Core cannot see or constrain what it does. Handler exceptions surface as `NetworkFailure`.
- **Custom certificate authorities.** To trust a private CA, set
  `SslOptions.RemoteCertificateValidationCallback` on the `SocketsHttpHandler`. Validation
  policy is the host's responsibility: Core does not inspect it, and a callback that
  accepts every certificate removes TLS protection for the sign-in and the tokens.
- **Tests.** A fake `HttpMessageHandler` lets a test script provider responses without a
  network.

## Verified scope

Tests use controlled completion barriers rather than browser interaction or sleeps
for login/logout races. They cover direct composition, profile and persistence
validation, silent local operations, shared-store visibility, competing login commits,
logout supersession, cancellation, corrupt storage, commit/delete failures, and a
fake-time revocation deadline. Native persistence and cross-process locking are
not established by these in-memory tests.

See [ADR 0004](../decisions/0004-authenticator-storage-and-profile-scope.md) and the
[compiled consumer example](../../samples/Bijecta.CliAuth.Sample.Cli/Examples/CoreUsage.cs).
