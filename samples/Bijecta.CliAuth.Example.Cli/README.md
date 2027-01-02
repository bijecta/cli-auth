# Bijecta.CliAuth example CLI

`bijecta-example` logs in to the [example API](../Bijecta.CliAuth.Example.Api/README.md) with the device flow and calls
it with the stored token. It shows `AddCliAuth`, `AddCliAuthHandler`, and the step-up exception from
`Bijecta.CliAuth.Extensions`. Sessions live in the OS-protected store, and it publishes with Native AOT.

```text
# terminal 1
dotnet run --project samples/Bijecta.CliAuth.Example.Api -- --urls http://127.0.0.1:5099

# terminal 2
dotnet publish samples/Bijecta.CliAuth.Example.Cli -c Release -r osx-arm64 -f net11.0 -p:PublishAot=true -o out   # pick your RID
out/bijecta-example login                       # device prompt on stderr; the example issuer approves it
out/bijecta-example call /me                    # {"subject":"example-user"}
out/bijecta-example call /admin                 # exit 5: Run: bijecta-example login --acr urn:example:mfa
out/bijecta-example login --acr urn:example:mfa
out/bijecta-example call /admin                 # {"admin":true}
out/bijecta-example logout --revoke             # also revokes the refresh token at the provider
```

`logout` without `--revoke` only removes the local session. With it, the exit code stays 0 and a warning on stderr says
when nothing was revoked or the revocation failed.

Other commands: `status`, `list` (both show `acr`, `amr`, and `authenticatedAtUtc` when the session records them), and `token [--print]` (`--print` writes only the token to stdout).
`--issuer`, `--api`, and `--storage-dir` default to the example API on `127.0.0.1:5099` and `~/.bijecta-example`.

Exit codes: 0 success; 1 other failure or a non-2xx API answer; 2 configuration or request; 3 login needed;
4 login denied or rejected, or the requirement not met; 5 step-up required; 6 network or protocol; 7 session busy;
8 storage; 130 cancelled.

Codes 5 (step-up) and 8 (storage) differ from `Bijecta.CliAuth.Sample.Cli`, where 5 is a storage error.
