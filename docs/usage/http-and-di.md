# HTTP and dependency injection

The `Bijecta.CliAuth.Extensions` package registers the authenticator with
`Microsoft.Extensions.DependencyInjection` and provides an `HttpClient` handler that attaches
the access token ([ADR 0001](../decisions/0001-protocol-ownership-and-extension-boundaries.md),
"Integration layer"). Use the same version of this package and of Core. It is trimming and Native AOT
compatible.

## Registering the authenticator

A Host describes itself once, as `CliAuthSettings`: its Host ID and its Profiles. Write the settings
in code, read them from configuration, or both.

```csharp
var settings = new CliAuthSettings
{
    HostId = "example.my-cli",
    Profiles =
    {
        ["work"] = new() { Issuer = "https://id.example.test", ClientId = "my-cli", Scopes = ["api.read"] }
    }
};

var services = new ServiceCollection();
services.AddCliAuth(auth => auth
    .AddSettings(settings)
    .RequirePersistence(PersistenceMode.Plaintext)
    .UseTokenStore(new FileTokenStore(storageDirectory)));

var provider = services.BuildServiceProvider();
ICliAuthenticator auth = provider.GetRequiredService<ICliAuthenticator>();
```

`AddCliAuth` registers one singleton `ICliAuthenticator`. Nothing is validated until it is first
resolved: invalid settings, or no store, fail then as `InvalidConfiguration`. There is no default store
(storage is always an explicit choice), and the Host owns and disposes the stores and handlers it supplies.

The required persistence applies to every Profile. It is set once, in code, with `RequirePersistence`,
and the store must provide exactly that. Without the call it is `Protected`, so a plaintext store takes
two deliberate statements. Configuration cannot set it.

The builder offers:

- `AddSettings`, for settings written in code or an `IConfiguration` section;
- `RequirePersistence`;
- `UseTokenStore` (an instance or a factory);
- `UseSessionLocks`, for a store that has no locks of its own;
- `UseSessionLeaseTimeout`, the longest wait for a Session lease (default 30 seconds);
- `UseBrowser`;
- `UseHttpMessageHandler`, a factory for the innermost transport (see
  [custom transport](authenticator-composition.md#custom-http-transport-and-proxies));
- `UseTimeProvider`. Without it, a registered `TimeProvider` is used, else the system clock.

## Settings from configuration

The section you pass holds `HostId` and `Profiles`. Each key under `Profiles` is a Profile name, and
the option names are those of the C# types.

```json
{
  "Auth": {
    "HostId": "example.my-cli",
    "Profiles": {
      "work": {
        "Issuer": "https://id.example.test",
        "ClientId": "my-cli",
        "Scopes": ["api.read", "offline_access"],
        "AcrValues": ["1"],
        "MaxAgeSeconds": 300,
        "AdditionalAuthorizationParameters": { "audience": "https://api.example.test" }
      }
    }
  }
}
```

```csharp
services.AddCliAuth(auth => auth
    .AddSettings(configuration.GetSection("Auth"))
    .RequirePersistence(PersistenceMode.Plaintext)
    .UseTokenStore(new FileTokenStore(storageDirectory)));
```

The library loads no files. The Host builds its own `IConfiguration`. Binding is source-generated, so it
needs no reflection.

### Options

This is the complete list. The last column marks the options that are part of the Session key: changing one
selects another Session, so the User logs in again.

| Option | Meaning | Unit or range | Default | In Session key |
|---|---|---|---|---|
| `HostId` | The Host's fixed, non-secret identifier. It keeps the Host's Sessions apart from other Hosts'. | Non-blank text without control characters | Required | Yes |
| `Profiles` | The Profiles by name. A name ignores case. | At least one; a name is non-blank text without control characters | Required | Names |

The options of one Profile, under `Profiles:<name>`:

| Option | Meaning | Unit or range | Default | In Session key |
|---|---|---|---|---|
| `Issuer` | The issuer URL. The exact spelling is the identity. | Absolute HTTPS URL without user information, query or fragment (see `AllowLoopbackHttp`) | Required | Yes |
| `ClientId` | The public client's identifier. No client secret is accepted. | Non-blank text without control characters | Required | Yes |
| `Scopes` | The scopes to request. `openid` is always added. | List of names without spaces, quotes or backslashes (printable ASCII) | `openid` only | Yes |
| `CallbackPort` | The browser login callback port on `127.0.0.1`. | 0 to 65535; 0 lets the OS choose | 0 | No |
| `CallbackPath` | The exact path of the browser login callback. | A plain path that starts and ends with `/` | `/callback/` | No |
| `AllowLoopbackHttp` | Development only: allows HTTP on a literal loopback address. | `true` or `false` | `false` | Yes |
| `AllowedEndpointOrigins` | Other origins that discovered endpoints may use. The issuer's origin is always trusted. | List of absolute HTTPS origins, without a path | None | Yes |
| `ExpiryMarginSeconds` | A token this close to expiry is no longer returned. | Seconds, 0 to 300 | 60 | No |
| `RefreshAheadSeconds` | Early refresh starts this long before expiry ([silent refresh](authenticator-composition.md#silent-refresh)). | Seconds, `ExpiryMarginSeconds` to 1800 | 300 | No |
| `AccessTokenEnvironmentVariable` | The variable that can supply an access token ([override](authenticator-composition.md#environment-variable-override)). | A variable name without `=` or control characters | None (off) | No |
| `AcrValues` | Default `acr_values` for login, in preference order. | List of non-empty values without spaces | None | No |
| `MaxAgeSeconds` | Default `max_age` for login. | Seconds, 0 to 2592000 (30 days) | None sent | No |
| `ClaimsRequest` | Default `claims` request for login. | One JSON object of at most 8 KiB, written as text | None sent | No |
| `AdditionalAuthorizationParameters` | Extra request parameters, such as `audience` ([rules](authenticator-composition.md#additional-authorization-parameters)). | Map of URL-safe names, not reserved by the library, to non-blank values | None | No |

The required persistence is not an option here, but it is part of the Session key too.

### Configuration errors

Configuration is strict. An unknown option, a value of the wrong type and a wrong shape are all errors,
so these mistakes never pass silently. A misspelled option looks like this:

```json
{ "Auth": { "HostId": "example.my-cli", "Profiles": { "work": { "Isuer": "https://id.example.test" } } } }
```

The first time the authenticator is resolved, it throws `CliAuthException` (`InvalidConfiguration`) with
this message:

```text
Profiles:work:Isuer is not a known option.
```

- `ConfigurationPath` names the option (`Profiles:work:Isuer`), relative to the section you passed. The
  message is that path and a fixed sentence. It never contains the value.
- The first problem is reported, not all of them.
- A name that is unsafe to print, or longer than 64 characters, appears as its position, such as `#2`.
- The section holds nothing but settings. Keep your tool's own keys elsewhere. There is no `Persistence` key.
- `"Scopes": "api.read offline_access"` is an error (`Profiles:work:Scopes must be a list.`). The .NET
  binder would otherwise drop the text without a word, and the login would request only `openid`.
- A `ClaimsRequest` written as a JSON object is an error
  (`Profiles:work:ClaimsRequest must be a JSON object written as text.`). The binder would drop it too,
  and with it a requirement such as MFA. Write the object as an escaped string.

`ConfigurationPath` is null for every other error, including a missing store or a store that does not
provide the required persistence.

### Combining sources

You can call `AddSettings` more than once, for example for a Profile built into the tool plus a team's
own Profiles from configuration:

- A Profile comes from one source only. The same name in two sources is an error, ignoring case; the two
  are never merged.
- `HostId` comes from one source only. A second one is an error, even if it is equal.

(Keys that one `IConfiguration` merges from several providers, such as a file and environment variables,
are one source.)

Profile names ignore case, so `work` in code and `Work` in configuration are a duplicate. Compare reported
names ignoring case: session listing reports the configured spelling, and `StepUpRequiredException.Profile`
reports the one given to the handler.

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
