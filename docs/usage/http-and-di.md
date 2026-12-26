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
resolved: invalid settings, or no store, fail then as `InvalidConfiguration`. The settings are checked first,
before any store, lock or handler factory runs. There is no default store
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
        "AdditionalAuthorizationParameters": { "audience": "https://api.example.test" }
      }
    }
  }
}
```

The library loads no files. The Host builds its own `IConfiguration`. Binding is source-generated, so it
needs no reflection.

### A complete start

The Host references these packages (the `Bijecta` packages are not released yet, so reference their
projects):

- `Bijecta.CliAuth.Core` and `Bijecta.CliAuth.Extensions`;
- a store, here `Bijecta.CliAuth.Storage.File`;
- `Microsoft.Extensions.DependencyInjection`;
- `Microsoft.Extensions.Configuration.Json` and `Microsoft.Extensions.Configuration.EnvironmentVariables`.

Save the JSON above as `appsettings.json` and have the build copy it next to the tool. Its Host ID, issuer,
client ID, scopes and `audience` are examples to replace; `audience` is specific to providers such as Auth0, so remove it
for others. Your provider needs a public client with the callback `http://127.0.0.1:{port}/callback/`, where the
OS picks the port unless you set `CallbackPort` ([browser login](browser-login.md),
[provider guides](../providers/README.md)). Then, in a console project with implicit usings:

```csharp
using Bijecta.CliAuth.Core;
using Bijecta.CliAuth.Extensions;
using Bijecta.CliAuth.Storage.File;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

var configuration = new ConfigurationBuilder()
    .AddJsonFile("appsettings.json")   // looked up next to the tool
    .AddEnvironmentVariables("MYCLI_") // overrides the file
    .Build();

var storageDirectory = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.Create),
    "my-cli", "sessions");

var services = new ServiceCollection();
services.AddCliAuth(auth => auth
    .AddSettings(configuration.GetRequiredSection("Auth"))
    .RequirePersistence(PersistenceMode.Plaintext)   // chosen deliberately; see the note below
    .UseTokenStore(new FileTokenStore(storageDirectory)));

await using var provider = services.BuildServiceProvider();
var authenticator = provider.GetRequiredService<ICliAuthenticator>();

await authenticator.LoginAsync(new LoginOptions());   // opens the system browser
var token = await authenticator.GetAccessTokenAsync();
// Send token.Value to your API. Never print or log it.
```

These calls name no Profile, which works only with [one Profile](#leaving-out-the-profile-name).

This start writes Sessions unencrypted. To encrypt them, use [protected storage](protected-storage.md).

Use `GetRequiredSection`, not `GetSection`. A misspelled section name in `GetSection` gives an empty section.
Alone, that fails with `HostId is required.`, but beside another source of settings it is silent: the
Profiles from the file are missing. `GetRequiredSection` throws `InvalidOperationException` as soon as
`AddCliAuth` runs.

The prefix keeps unrelated variables, such as one named `AUTH`, out of the settings. After the prefix, a variable
names an option by its path, with `__` between the parts:

```text
MYCLI_Auth__Profiles__work__ClientId
MYCLI_Auth__Profiles__work__Scopes__0
```

The second one is the first entry of the list.

### Requiring MFA

A Profile can ask the provider for MFA or for a recent login. Add these options to the `work` Profile only when
your provider supports them: a login fails with `AuthenticationRequirementNotMet` when the provider does not
return what they ask for. The values are examples.

```json
{
  "Auth": {
    "Profiles": {
      "work": {
        "AcrValues": ["1"],
        "MaxAgeSeconds": 300
      }
    }
  }
}
```

[MFA requests](authenticator-composition.md#mfa-requests-and-authorization-parameters) explains what each
one checks.

A `claims` request is one JSON object, written as an escaped string:

```json
{
  "Auth": {
    "Profiles": {
      "work": {
        "ClaimsRequest": "{\"id_token\":{\"acr\":{\"essential\":true,\"values\":[\"1\"]}}}"
      }
    }
  }
}
```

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
| `AllowedEndpointOrigins` | Other origins that discovered endpoints may use. The issuer's origin is always trusted. | List of absolute HTTPS origins, without a path; `AllowLoopbackHttp` also allows HTTP on a literal loopback address | None | Yes |
| `ExpiryMarginSeconds` | A token this close to expiry is no longer returned. | Seconds, 0 to 300 | 60 | No |
| `RefreshAheadSeconds` | Early refresh starts this long before expiry ([silent refresh](authenticator-composition.md#silent-refresh)). | Seconds, `ExpiryMarginSeconds` to 1800 | 300 | No |
| `AccessTokenEnvironmentVariable` | The variable that can supply an access token ([override](authenticator-composition.md#environment-variable-override)). | A non-blank variable name without `=` or control characters | None (off) | No |
| `AcrValues` | Default `acr_values` for login, in preference order. | List of non-empty values without spaces | None | No |
| `MaxAgeSeconds` | Default `max_age` for login. | Seconds, 0 to 2592000 (30 days) | None sent | No |
| `ClaimsRequest` | Default `claims` request for login. | One JSON object of at most 8 KiB, written as text | None sent | No |
| `AdditionalAuthorizationParameters` | Extra request parameters, such as `audience` ([rules](authenticator-composition.md#additional-authorization-parameters)). | Map of URL-safe names, not reserved by the library (ignoring case), to non-blank values | None | No |

The required persistence is not an option here, but it is part of the Session key too.

### Blank and null values

- `null` means unset, and so does an empty object `{}`: configuration cannot tell them apart. The option takes
  its default, so `"MaxAgeSeconds": null` asks for no recent login.
- A blank value (`""`, spaces, or `[]`, which looks the same) is an error for a single value.
- A blank list or map is empty.
- A Profile or a parameter cannot be named `0` in configuration, because that is how a list looks. Code has no
  such rule.

### Configuration errors

Configuration is strict. Inside the section, an unknown option, a value of the wrong type and a wrong shape are
all errors, so these mistakes never pass silently. The check sees only what configuration holds:

- Every value is text. A number or `true` where text is expected is read as text.
- `null` and `{}` are [unset](#blank-and-null-values), wherever they are written for an option.
- Several providers are merged before the library reads them, so what a later one fails to override
  [stays](#several-configuration-providers).

A misspelled option looks like this:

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

Names in `ConfigurationPath` can keep the spelling of the source, so compare it ignoring case.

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
reports the one given to the handler, or `null` when it was given none.

### Several configuration providers

Within one `IConfiguration`, a later provider overrides an earlier one key by key:

- A list merges by index. A later provider overrides the entries it sets and keeps the others. It cannot
  shorten or clear the list, not even with `[]` or `null`, so an origin that seems removed stays trusted. Keep
  each list in one provider. A map entry cannot be removed this way either.
- A name keeps the spelling of the last provider that sets it. That matters for a parameter: a variable ending in
  `__AUDIENCE` sends `AUDIENCE`, and your identity provider can treat the name as case-sensitive. Write it as the
  provider expects. Profile names ignore case.

## Leaving out the Profile name

With exactly one Profile, you can leave its name out of login, get token, renew, status and logout, and out of
`AddCliAuthHandler` and `CliAuthHandler`:

```csharp
using Bijecta.CliAuth.Core;   // the calls without a name are extension methods

await auth.LoginAsync(new LoginOptions(), ct);
var token = await auth.GetAccessTokenAsync(ct);
```

> **Warning:** adding a second Profile makes every call without a name fail with `InvalidRequest`. Name the
> Profile in every call before you add one. The library never chooses a Profile for you.

"Only one" counts the Profiles of all sources together, so a Profile added in configuration also makes the
calls without a name fail. For the HTTP handler this shows at the first request, not at registration.

A blank name is not "left out": like an unknown name, it is `InvalidConfiguration`.

## An HttpClient that attaches the token

```csharp
services.AddHttpClient("api", client => client.BaseAddress = new Uri("https://api.example.test"))
    .AddCliAuthHandler("work", new Uri("https://api.example.test"));
```

With one Profile, you can write `.AddCliAuthHandler(new Uri("https://api.example.test"))`
([leaving out the Profile name](#leaving-out-the-profile-name)).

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
async Task<HttpResponseMessage> GetAsync(HttpClient http, ICliAuthenticator auth, Uri url, CancellationToken ct)
{
    try
    {
        return await http.GetAsync(url, ct);
    }
    catch (StepUpRequiredException challenge)
    {
        await auth.LoginAsync(challenge.Profile, challenge.Challenge.ToLoginOptions(), ct);
        return await http.GetAsync(url, ct);   // build a fresh request if you sent a body
    }
}
```

`Profile` is the name the handler was given. It is `null` when the handler was given none, and a login call
accepts that as the only Profile.

`ToLoginOptions()` carries the requested `acr_values`, `max_age`, and `claims`; for the browser flow it also
forces reauthentication. Pass `LoginFlow.Device` and a handler for the device flow. A login that completes but
does not satisfy the request fails with `AuthenticationRequirementNotMet`.

`StepUpRequiredException` is **not** a `CliAuthException`: it is not a failure of the library, it is an API's
request. A `catch (CliAuthException)` does not handle it, so catch it explicitly, before any general handler.
