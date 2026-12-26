# 0001: Keep protocol integration internal

Status: Accepted

Date: 2026-10-26

## Context

CLI developers need browser Authorization Code with PKCE and Device Authorization
Grant using their own OAuth 2.0/OIDC provider. They need to configure the provider
and adapt storage and user interaction to their application. Supporting those needs
does not require exposing a replaceable protocol engine.

We need an ownership boundary that lets us reuse maintained protocol libraries
without coupling consumers to their types or rebuilding protocol validation.

## Decision

Keep protocol integration and its adapters internal. Compose maintained libraries
for protocol operations and validation. Microsoft libraries are candidates; the
exact dependencies require evaluation for both flows before selection.

Core owns login orchestration, sessions, refresh coordination, cancellation, and
the errors exposed to consumers. Public configuration describes the issuer, client
ID, scopes, enabled flow, and supported policy options.

Expose deliberate extension points for storage, browser launching, and host-owned
device-code presentation. Do not expose a public protocol override or third-party
protocol types in the initial API. Configuration must not bypass required validation.

Provider capability checks and lazy initialization are covered in
[ADR 0002](0002-lazy-initialization-and-flow-capabilities.md).

## Alternatives considered

- Implement protocol operations and validation ourselves: more control, but a much
  larger security and maintenance responsibility.
- Expose a dependency directly: less adapter code, but consumers inherit its types,
  lifecycle, and compatibility constraints.
- Expose a public protocol interface now: supports replacement, but creates a
  complex compatibility contract without a demonstrated consumer requirement.

## Consequences

Consumers can customize application concerns without replacing authentication.
Internal adapters isolate dependencies and support deterministic tests. They add
integration code and do not remove the need to verify dependency capabilities.

Unsupported provider behavior may require a library change. Revisit public protocol
extensibility only when a concrete use case justifies the compatibility commitment.

## Custom transport (2026-12-06)

Corporate networks need proxies, private certificate authorities, and client
certificates, and tests need fakes. `CliAuthenticator` takes one optional
`HttpMessageHandler` (a trailing constructor parameter, so existing calls compile
unchanged). Core uses it as the innermost transport for discovery, browser and
device login, and refresh, under its own bounded handler; remote revocation, still
deferred, will use the same transport.

- Core's 30-second per-request deadline, response-size bounds (256 KiB for POST,
  1 MiB for GET), endpoint-origin checks, and no-automatic-redirect policy apply
  whatever the handler does. Only the status code and content type of a response
  reach the protocol code.
- Any exception the handler throws, and a `null` response, map to `NetworkFailure`;
  caller cancellation still surfaces as cancellation.
- The handler is shared by all protocol clients and must be thread-safe. The host
  owns its lifetime; Core never disposes it.
- A handler that follows redirects itself or relaxes TLS validation is the host's
  responsibility. For proxies, use `SocketsHttpHandler` with `Proxy` set and
  `AllowAutoRedirect = false`.

Rejected: an `IWebProxy` option only (too narrow: no custom CA or client
certificates), and accepting a host `HttpClient` (Core could not guarantee its own
deadlines, size bounds, and redirect policy on a client the host configured).

## Integration layer (2026-12)

Extensions holds the optional host integration: dependency injection and a token-attaching handler. It depends on
Core plus `Microsoft.Extensions.*` packages only (a unit test pins this).

It composes the authenticator through Core's public API. It also uses a few Core internals
(`InternalsVisibleTo`), so that a binding error has the same fixed messages and configuration path as a
validation error, without a public way to put text into a `CliAuthException`. Both packages ship at the same
version.

### Dependency injection

`AddCliAuth(Action<CliAuthBuilder>)` registers one singleton `ICliAuthenticator` composed from the same public
pieces as direct construction: settings, store, required persistence, optional locks, lease timeout, browser,
host `HttpMessageHandler`, and `TimeProvider` (a registered one is used when the builder names none).

A Host describes itself with `CliAuthSettings` and `CliAuthProfileSettings`, which are Core's public types and
have no dependency on `Microsoft.Extensions.*`. The validated form of a Profile and the derivation of the
Session key are internal to Core; a Store only receives a key
([ADR 0004](0004-authenticator-storage-and-profile-scope.md)).

- **Storage stays explicit.** There is no default store; a missing store, or no profile, is
  `InvalidConfiguration` when the authenticator is first resolved, not at registration. The host owns and
  disposes stores and handlers the factories return.
- **Configuration binding is strict and source-generated.** `AddSettings(IConfiguration)` binds the whole
  section to `CliAuthSettings` with the configuration binding generator
  (`EnableConfigurationBindingGenerator`), so there is no reflection and the library analysis step stays at zero
  warnings. An unknown option is an error. The binder drops a known option of the wrong shape without an error,
  such as text where a list belongs, so Extensions checks shapes too. It never forwards the binder's message,
  which can quote a configured value; it reports only the path of the option at fault. Core validates the values.
- **Sources are combined, never merged per Profile.** A Host can add settings in code and from configuration. A
  Profile name or a `HostId` given by two sources is an error.
- **The handler is a client builder extension.** `AddCliAuthHandler(profile, origins)` adds `CliAuthHandler` to an
  `HttpClientFactory` client and takes the authenticator from the container. With one Profile, the name
  can be left out ([ADR 0004](0004-authenticator-storage-and-profile-scope.md)).

Rejected: `IOptions<T>` and `IOptionsMonitor` for profiles (profiles are immutable and validated once, and
options validation would add a second error path), and a default store chosen by operating system (plaintext
fallback is excluded by design).

### Token-attaching HTTP handler

`CliAuthHandler` (Extensions) attaches a profile's access token to outgoing requests and keeps the
401 behaviour out of host code.

- **Origin allow-list.** The host names the API origins (scheme, host, port; `https`, or `http` only for
  loopback). A request to any other origin, or one that already has an `Authorization` header, fails
  before the token is read, so a token never reaches an unlisted host.
- **One renewal.** After a 401 whose Bearer challenge is `invalid_token` or bare, the handler renews once
  through `RenewAccessTokenAsync` and resends, only for requests without a body (a body cannot be replayed
  safely). A second 401 is returned to the caller. Other 401 challenges and other statuses pass through.
- **Environment tokens are never renewed.** The 401 is returned; the host owns that credential.
- **Redirects.** The handler does not follow redirects itself. When the inner `SocketsHttpHandler`
  follows one, to any origin, it drops `Authorization` on that hop; tests pin that behaviour.
  The handler trusts a 401 only when it answers the original URL (the response's final request URI equals it),
  so a redirect target can neither trigger renewal nor inject a step-up challenge, and a 401 after a
  same-origin redirect (sent without a token) is returned unchanged instead of burning a refresh. A resend
  targets the original URI. Hosts point API URLs at the final location. The handler removes the `Authorization` header it added from the caller's request, so the
  same request object can be resent.
- **Step-up is typed.** An RFC 9470 or Entra claims challenge becomes `StepUpRequiredException` carrying
  the requirements, which the host passes to a new login. The library never starts that login. The same
  applies to a step-up challenge on the resend after a renewal, and a bare `insufficient_user_authentication`
  yields an empty challenge (a forced re-login). `StepUpRequiredException` derives from `Exception`, not
  `CliAuthException`, which is sealed so its messages stay safe; a step-up is an API's request, not a library failure.
