# Bijecta.CliAuth

Open-source .NET packages for teams building CLI tools that sign users in through
their own OIDC provider, in the spirit of `gh auth login` and `az login`: browser or
device login, silent refresh, status, and logout.

**Status: early development. Implemented: browser PKCE and device login, lazy
discovery, ID-token validation, silent refresh, session coordination across threads
and processes, memory storage, explicitly selected plaintext file storage, and
protected storage: encrypted session files with the key in Windows DPAPI, the macOS
login keychain, or the Linux Secret Service. Deterministic protocol tests and hosted
runs against Keycloak, Duende IdentityServer, Auth0, and Microsoft Entra ID cover both
flows and refresh; the three protected stores are tested against the real keyring of
each OS in CI. Not yet done: login ergonomics, HTTP and DI integration, and
packaging; see the [roadmap](docs/ROADMAP.md).**

## Packages

| Package | Intended responsibility |
|---|---|
| Bijecta.CliAuth.Core | Authentication, flow adapters, contracts, session coordination, memory storage |
| Bijecta.CliAuth.Storage.File | Explicitly selected plaintext `ITokenStore`: compact JSON, atomic replacement, logout, matching session leases, and private-location checks |
| Bijecta.CliAuth.Storage.MacOS | `KeychainTokenStore`: protected `ITokenStore` with encrypted records and the key in the login keychain |
| Bijecta.CliAuth.Storage.Linux | `SecretServiceTokenStore`: protected `ITokenStore` with encrypted records and the key in the Secret Service (libsecret) |
| Bijecta.CliAuth.Storage.Windows | `DpapiTokenStore`: protected `ITokenStore` with encrypted records and the key protected with DPAPI |
| Bijecta.CliAuth.Extensions | Optional HTTP and DI integration |

Each storage package references Core only; Core and Extensions do not select or
reference platform storage packages. Developers explicitly choose a backend or
provide a conforming custom store. There is no plaintext fallback. See [protected
storage](docs/usage/protected-storage.md) for choosing a store, the availability probe,
and recovery ([ADR 0011](docs/decisions/0011-protected-storage.md)). Shared storage
internals are source code, not another public package. System.CommandLine is a sample
dependency only.

See [Architecture](ARCHITECTURE.md) for responsibilities and runtime behavior, and
the [decision records](docs/decisions/) for the reasoning behind architectural choices.

## Development

Install the .NET 11 SDK pinned in `global.json` and the .NET 10 runtime (libraries and tests
target `net10.0` and `net11.0`; the sample and test helper processes target `net11.0`), then
run from this directory:

```sh
dotnet restore Bijecta.CliAuth.slnx --locked-mode
dotnet build Bijecta.CliAuth.slnx --configuration Release --no-restore
dotnet test --solution Bijecta.CliAuth.slnx --configuration Release --no-build
dotnet run --project samples/Bijecta.CliAuth.Sample.Cli -- --help
```

Use `dotnet restore Bijecta.CliAuth.slnx --force-evaluate` to update committed lock
files intentionally after changing dependencies. Test execution uses xUnit v3
with Microsoft.Testing.Platform. CI runs the build and package-boundary tests on
Windows, macOS, and Linux, including the protected stores against DPAPI, the macOS
keychain (a temporary CI keychain), and gnome-keyring under `dbus-run-session`.
The OS matrix checks library and sample behavior on each host; it does not produce
three different versions of the portable Core package. NuGet packing/release checks
will be a separate step. Keycloak/Playwright tests use a separate integration solution
and Linux CI job; see [integration prerequisites and commands](tests/Bijecta.CliAuth.KeycloakTests/README.md).
Other providers use the [provider tests](tests/Bijecta.CliAuth.ProviderTests/README.md) and their own workflow.
The fixture helper is managed .NET code, with Native AOT disabled. CI builds every
library with `-p:IsAotCompatible=true` on Linux (trim and AOT warnings are errors; the
result does not depend on the OS), and on each OS publishes the sample with Native AOT
and smoke-tests the binary against plaintext and protected storage (the protected smoke
writes no key). The format check also runs on Linux only:

```sh
dotnet publish samples/Bijecta.CliAuth.Sample.Cli -c Release -r <rid> -f net11.0 -p:PublishAot=true -o artifacts/aot
```

Those builds restore without locked mode and rewrites lock files with runtime-specific
entries; discard those changes (`git checkout -- '*.lock.json'`) rather than committing them.

See [Core contracts](docs/usage/core-contracts.md), [authenticator composition and
coordination](docs/usage/authenticator-composition.md), and the
[compiled consumer example](samples/Bijecta.CliAuth.Sample.Cli/Examples/CoreUsage.cs).
Browser/device login, local status, token acquisition with silent refresh
([ADR 0009](docs/decisions/0009-silent-refresh.md)), and logout work through the public authenticator. See the [browser walkthrough](docs/usage/browser-login.md)
and [device walkthrough](docs/usage/device-login.md), plus the
[Keycloak development fixture](samples/keycloak/README.md). Missing selected provider
capabilities fail explicitly without switching flows. The sample's `demo` command uses
memory; its `login`, `status`, `token`, `list`, and `logout` commands persist sessions
under an explicit `--storage-dir`, in protected storage by default or in plaintext
files with `--storage plaintext`, and `probe` reports whether this OS's protected store
is usable.
`ListSessionsAsync` reports every configured profile's status.

## Example

[`samples/Bijecta.CliAuth.Example.Cli`](samples/Bijecta.CliAuth.Example.Cli) is a System.CommandLine tool that signs in
and calls a protected API with automatic refresh and step-up handling; it publishes with Native AOT.
[`samples/Bijecta.CliAuth.Example.Api`](samples/Bijecta.CliAuth.Example.Api) is the API it calls, with a loopback test
issuer, so the pair runs without a hosted provider. See the [HTTP and DI guide](docs/usage/http-and-di.md).

## Provider compatibility

| Provider | Browser | Device | Refresh | Guide |
|---|---|---|---|---|
| Keycloak | ✅ | ✅ | ✅ | [Keycloak](docs/providers/keycloak.md) |
| Duende IdentityServer | ✅ | ✅ | ✅ | [Duende](docs/providers/duende.md) |
| Auth0 | ✅ | ✅ | ✅ | [Auth0](docs/providers/auth0.md) |
| Microsoft Entra ID | ✅ | ✅ | ✅ | [Entra ID](docs/providers/entra.md) |
| Okta | not tested | not tested | not tested | — |

✅ means a passing hosted CI run. Details, the legend, and the tested versions are in the
[compatibility table](docs/providers/README.md). Plain OAuth providers without OIDC (such
as GitHub) and providers whose native clients need a client secret (such as Google) are
out of scope.

## Roadmap

The [roadmap](docs/ROADMAP.md) lists the ordered milestones. Done: an AOT guard, silent
refresh, provider compatibility, protected storage, and login ergonomics. The HTTP/DI
integration layer and the example CLI are in review (milestone 5). Next: a first preview release.

The first preview is to store tokens in protected storage by default (the sample
already does); plaintext files stay an explicit opt-in. Workers, client credentials,
and token exchange are outside scope. Dependency review, final license/author and
repository metadata, security reporting setup, and release validation remain
outstanding. Scaffold packages are not release artifacts.

The development workspace may keep its detailed design documents outside this
repository. They are implementation guidance, not build inputs or package content.
