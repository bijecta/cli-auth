# HTTP and dependency injection

The `Bijecta.CliAuth.Extensions` package registers the authenticator with
`Microsoft.Extensions.DependencyInjection` and provides an `HttpClient` handler that attaches
the access token. Both use only Core's public API ([ADR 0001](../decisions/0001-protocol-ownership-and-extension-boundaries.md),
"Integration layer"). The package is trimming and Native AOT compatible.

## Registering the authenticator

```csharp
var services = new ServiceCollection();
services.AddCliAuth(auth => auth
    .AddProfile(new OidcProfile("example.my-cli", "work", new Uri("https://id.example.test"),
        "my-cli", ["api.read"], persistence: PersistenceMode.Plaintext))
    .UseTokenStore(new FileTokenStore(storageDirectory)));

var provider = services.BuildServiceProvider();
ICliAuthenticator auth = provider.GetRequiredService<ICliAuthenticator>();
```

`AddCliAuth` registers one singleton `ICliAuthenticator`. Nothing is validated until it is first
resolved: no profile, or no store, fails as `InvalidConfiguration`. There is no default store
(storage is always an explicit choice), and the host owns and disposes the stores and handlers it supplies.

The builder offers `AddProfile`, `AddProfiles(IConfiguration)`, `UseTokenStore` (an instance or a
factory), `UseSessionLocks`, `UseBrowser`, `UseHttpMessageHandler` (a factory for the innermost transport,
see [custom transport](authenticator-composition.md#custom-http-transport-and-proxies)), and
`UseTimeProvider`. Without `UseTimeProvider`, a registered `TimeProvider` is used, else the system clock.

## Profiles from configuration

```json
{
  "Auth": {
    "work": {
      "ApplicationId": "example.my-cli",
      "Issuer": "https://id.example.test",
      "ClientId": "my-cli",
      "Scopes": ["api.read", "offline_access"],
      "Persistence": "Plaintext",
      "AcrValues": ["1"],
      "MaxAgeSeconds": 300,
      "AdditionalAuthorizationParameters": { "audience": "https://api.example.test" }
    }
  }
}
```

```csharp
services.AddCliAuth(auth => auth
    .AddProfiles(configuration.GetSection("Auth"))   // the key under "Auth" is the profile name
    .UseTokenStore(new FileTokenStore(storageDirectory)));
```

Settings: `ApplicationId`, `Issuer`, `ClientId` (required), `Scopes`, `Persistence` (default `Protected`),
`CallbackPort`, `AllowLoopbackHttp`, `AllowedEndpointOrigins`, `AccessTokenEnvironmentVariable`, `AcrValues`,
`MaxAgeSeconds`, `ClaimsRequest`, and `AdditionalAuthorizationParameters`. Binding is source-generated, so it
needs no reflection. The `OidcProfile` constructor validates every value; a missing or invalid one is
`InvalidConfiguration` when the authenticator is first resolved, and the message never contains the value.

Profile names ignore case across all sources, so `work` in code and `Work` in configuration are a duplicate.
Compare reported names ignoring case: session listing reports the configured spelling, and
`StepUpRequiredException.Profile` reports the one given to the handler.

## An HttpClient that attaches the token

```csharp
services.AddHttpClient("api", client => client.BaseAddress = new Uri("https://api.example.test"))
    .AddCliAuthHandler("work", new Uri("https://api.example.test"));
```

`CliAuthHandler` takes the `ICliAuthenticator` from the container and, for each request:

- **Origin allow-list.** The origins you list (scheme, host, port; `https`, or `http` for loopback only) are the
  only ones that ever receive the token. A request to another origin fails with `DestinationNotAllowed`, and one
  that already has an `Authorization` header fails with `InvalidRequest`, both before the token is read.
- **One renewal.** A 401 with a bare or `invalid_token` Bearer challenge renews the token once through
  `RenewAccessTokenAsync` and resends. A second 401 is returned as is, unless it carries a step-up challenge, which throws
  `StepUpRequiredException`. An environment-supplied token is never
  renewed; the 401 is returned.
- **No body replay.** Only a request without a body is resent. A request with a body gets the 401 back, because
  a body cannot be replayed safely.
- **Redirects.** The handler does not follow redirects. When the inner `SocketsHttpHandler` follows one, to
  any origin (same-origin included), it drops `Authorization`, so the redirected request reaches its target
  without a token. The handler acts on a response (renewal or step-up) only when it answers the original URL,
  so a 401 after a redirect is returned unchanged and never causes a renewal. Point API URLs at their final
  location (trailing slash, canonical path), or set `AllowAutoRedirect = false` and follow redirects in your code.
- **Not signed in.** Acquisition never starts a login; its `CliAuthException` (`ReauthenticationRequired`)
  reaches the caller.

## Step-up: catch and log in again

When the API answers 401 with an RFC 9470 `insufficient_user_authentication` challenge (or an Entra claims
challenge), the handler throws `StepUpRequiredException` instead of renewing; this includes a step-up challenge
on the resend after a renewal. It carries the requirements as `Challenge`, which is empty when the API named none
(a bare `insufficient_user_authentication` still means "log in again"; an `insufficient_claims` challenge without a
valid `claims` value is an ordinary 401); the library never opens a browser by itself. Your code decides, logs in with them, and retries:

```csharp
async Task<HttpResponseMessage> GetAsync(HttpClient http, ICliAuthenticator auth, string profile, Uri url, CancellationToken ct)
{
    try
    {
        return await http.GetAsync(url, ct);
    }
    catch (StepUpRequiredException challenge)
    {
        await auth.LoginAsync(profile, challenge.Challenge.ToLoginOptions(), ct);
        return await http.GetAsync(url, ct);   // build a fresh request if you sent a body
    }
}
```

`ToLoginOptions()` carries the requested `acr_values`, `max_age`, and `claims`; for the browser flow it also
forces reauthentication. Pass `LoginFlow.Device` and a handler for the device flow. A login that completes but
does not satisfy the request fails with `AuthenticationRequirementNotMet`.

`StepUpRequiredException` is **not** a `CliAuthException`: it is not a failure of the library, it is an API's
request. A `catch (CliAuthException)` does not handle it, so catch it explicitly, before any general handler.
