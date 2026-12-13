# 0003: Protocol dependency selection

Status: Accepted

Date: 2026-10-26

Accepted: 2026-10-27

## Context

We need browser PKCE and device login for developer-selected OAuth 2.0/OIDC
providers. We want to reduce protocol implementation work while retaining control
of our API and avoiding an expensive dependency on a vendor's future licensing or
release decisions. ADR 0001 keeps protocol integration internal; ADR 0002 requires
lazy discovery and explicit flow selection.

Current licensing alone does not settle the choice. Upstream behavior can change,
transitive dependencies can affect consumers, and replacing an abandoned dependency
costs engineering time. We evaluated runnable components before proposing a choice.

## Evidence

The retained [feasibility spikes](../../spikes/README.md) include source, locked
dependency graphs, a repeatable matrix script, observed gaps, and limitations.

- Microsoft component baseline: 15 probes pass on 8.23.0.
- Combined Duende/Microsoft candidate: the same 17 probes pass with OidcClient
  7.1.0 and 7.1.1, using IdentityModel 8.1.0 and Microsoft components 8.23.0.
- Both Duende NuGets declare Apache-2.0; source revisions and license references
  are recorded with the evidence.
- The candidate needs explicit nonce, signature-validation, and missing-ID-token
  enforcement. The Microsoft baseline also needs application-level discovery policy
  and a cancellation-aware document retriever.

Passing component probes do not establish complete flow or provider compatibility.
An explicit all-packages NuGet audit restore completed without audit warnings for
the current candidate graph after an earlier vulnerability-list command failed DNS.
This does not replace an independent security review.

## Decision

Use Duende.IdentityModel.OidcClient for browser-flow helpers and Duende.IdentityModel
for endpoint helpers behind internal adapters, with explicit Microsoft token/OIDC
validation. Keep session policy, capability checks, bounded transport, interaction,
loopback receiving, device polling, and refresh coordination under our control.

Adopt OidcClient 7.1.1, IdentityModel 8.1.0, and aligned Microsoft IdentityModel
components 8.23.0 as Core implementation dependencies. Central package versions and
lock files record the selected graph. Upstream types remain internal implementation
details; adding dependencies does not establish working authentication or provider
support.

Verify the adapter against a real Keycloak fixture for both flows before claiming
provider compatibility, without weakening the documented validation rules. Repeat
the dependency vulnerability review before release and on dependency upgrades.

## Alternatives considered

1. Microsoft IdentityModel plus .NET primitives: avoids Duende dependencies, but we
   own browser request/response and OAuth endpoint plumbing in addition to the
   lifecycle work common to both choices. The baseline demonstrates useful building
   blocks; it is not a full replacement implementation or a proof of effort parity.
2. Duende.IdentityModel helpers plus Microsoft validation, without OidcClient:
   saves endpoint boilerplate but leaves browser transaction orchestration to us.
   This reduces the high-level client dependency surface while keeping vendor risk.
3. The combined candidate: reuses more native-client behavior, but needs deliberate
   policy adapters and upgrade testing rather than trusting defaults.

## Consequences

Our initial protocol plumbing is smaller, but the dependency does not replace our
security policy or integration tests. Upstream API changes should be contained in
internal adapters; downstream dependency resolution can still cause incompatibility.

Pin and lock the tested development graph, review release and license changes, and
run adapter and packed-consumer tests before upgrading. Our lock files are not
inherited by consuming applications; do not describe them as a guarantee that every
consumer runs the tested dependency combination.

If future terms or maintenance become unacceptable, retaining the existing licensed
release may be an interim option, subject to security support and license conditions.
Replacing the adapter or maintaining a compliant fork requires explicit resources.
No dependency choice guarantees future free updates, including Microsoft dependencies.

## Acceptance and follow-up

Accepted after joint review of the feasibility evidence and explicit maintainer
approval. Retain the runnable spikes as supporting evidence and an upgrade baseline.
Core contracts, internal adapters, complete flow tests, and the real-provider fixture
remain implementation work; this ADR does not certify the package as production ready.

## Amendment: toolchain, .NET 11 and C# 15 (accepted 2026-12-02)

.NET 11 and C# 15 shipped on 2026-11-10. .NET 11 is a Standard Term Support release; .NET 10 is the
current Long Term Support release. Both are supported until November 2028. Teams building CLIs often stay
on LTS, so a package that targets only `net11.0` would exclude them.

- Build with the .NET 11 SDK (`global.json`, latest patch, no prerelease).
- Libraries target `net10.0;net11.0`. Test projects target both too, so the `net10.0` build is tested,
  not only compiled. The sample and test helper processes target `net11.0`.
- `LangVersion` 15 for every target. C# 15 features that need .NET 11 runtime or library types are used
  only where they also compile for `net10.0`, or not at all; a feature never forks behaviour by target.
- Native AOT analysis covers both targets; the AOT-published sample uses `net11.0`.
- Lock files are regenerated once for the new targets. No package dependency changes as part of this.

C# 15 features checked against `net10.0` with .NET SDK 11.0.100 (`LangVersion` 15), each in a scratch file in Core
that was deleted afterwards:

- `union` declaration: compiles for net10.0: no (CS0518 `IUnion` and CS0656 `UnionAttribute` are missing); yes for net11.0.
- `closed` class: compiles for net10.0: no (CS0656 `IsClosedTypeAttribute` is missing); yes for net11.0.
- Extension indexer (`extension(string s) { public char this[...] }`): compiles for net10.0: yes.
- Labelled `break` out of nested loops: compiles for net10.0: yes.

Unions and closed classes therefore stay out of the libraries unless the runtime types are polyfilled.

## Amendment: security pins for transitive packages (accepted 2026-12-13)

NuGet audit runs with warnings as errors, so a new advisory on a transitive package stops locked restore in
every job. When the direct dependency that brings the package in has no fixed release, the project that
needs it references the patched version directly, with the version in `Directory.Packages.props` and a
comment naming the advisory. A direct reference in Core also puts the patched minimum into Core's package
dependencies, which protects consumers, unlike a repository-only pin. Global transitive pinning is not
enabled, because it would raise unrelated transitive versions in the shipped packages.

- `Microsoft.Bcl.Cryptography` 10.0.16 in Core and in the example API, for CVE-2026-128145
  (GHSA-jhxf-6qff-p2jg, published 2026-12-10). Microsoft IdentityModel 8.23.0, and 8.25.0 too, depend on
  the affected 10.0.2. Remove the pin once IdentityModel depends on a fixed version.
- The same advisory covers the .NET runtime itself (10.0.0–10.0.15 and 11.0.0). The libraries cannot fix
  that: hosts and users need a patched runtime.
- The spikes keep their dated lock files as evidence and are not restored by CI.
