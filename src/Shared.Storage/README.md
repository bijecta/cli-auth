# Shared storage internals

Shared internal C# source is compiled into each storage assembly (File, MacOS, Windows,
Linux) through `Shared.Storage.projitems`. This directory is not a project or NuGet package,
and each assembly has its own copy of every type here, so never name one of these types
through two packages. Keep platform-specific dependencies in the corresponding backend project.

Contents (namespace `Bijecta.CliAuth.Storage.Internal`):

- `StorageLocation`: ADR 0008 private-directory, private-file, and link checks.
- `FileSessionLockProvider`, `UnixSessionLock`: per-session cross-process leases.
- `WindowsFilePublication`: atomic replacement on Windows.
- `SessionFileSerializer`: the plaintext compact JSON record format.
- `SessionRecordFiles`: reads, staged writes, publication, deletes, and orphan cleanup of
  opaque record files, shared by plaintext and protected stores.

`Bijecta.CliAuth.StorageTests` references only the File package and is where shared code is
tested; `tests/Shared.Conformance` holds the store conformance suite every store runs.
Design: [ADR 0011](../../docs/decisions/0011-protected-storage.md) and
[ADR 0008](../../docs/decisions/0008-plaintext-persistence-integration.md).
