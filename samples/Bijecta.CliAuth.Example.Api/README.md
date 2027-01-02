# Bijecta.CliAuth example API

A small protected API for trying the library end to end.

```text
dotnet run --project samples/Bijecta.CliAuth.Example.Api -- --urls http://127.0.0.1:5099
```

| Endpoint | Behaviour |
| --- | --- |
| `GET /me` | Returns `{"subject": ...}` for a valid access token. |
| `GET /admin` | Requires `acr` `urn:example:mfa`. Otherwise answers 401 with `WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="urn:example:mfa"` (RFC 9470). |
| `/issuer/...` | The test issuer: discovery, keys, device authorization, token, revocation. |

The test issuer is for the example and CI only; never a real identity provider. It approves every device login for the
fixed user `example-user`, keeps its state in memory, and generates a new signing key each time the process starts.

Log in with the device flow against `http://127.0.0.1:5099/issuer` (client id `bijecta-example-cli`, loopback HTTP
allowed), then call the API with the access token. Request `acr_values` `urn:example:mfa` to reach `/admin`.
