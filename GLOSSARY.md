# Bijecta.CliAuth

Libraries that let a .NET command-line tool log its users in through their own OIDC provider and keep that login usable, in the spirit of `gh auth login`.

## People and configuration

**Host**:
The developer's command-line tool that embeds these libraries and owns commands, output, and user interaction.
_Avoid_: Application, app, consumer

**Host ID**:
The Host's fixed, non-secret identifier, which keeps its Sessions apart from other Hosts' Sessions in the same Store.
_Avoid_: Application ID, client ID

**User**:
The person who logs in through the Host.

**Profile**:
One named provider configuration in the Host (issuer, client, scopes, login flow), holding at most one account. Its name ignores case.
_Avoid_: Account, connection

## Login

**Login**:
The explicit, interactive act by which a User obtains a Session for a Profile.
_Avoid_: Sign in, authenticate

**Browser login**:
Login completed in the system browser and returned to the Host on a temporary loopback address.

**Device login**:
Login completed on any device by entering a code the Host shows, without a browser on the Host's machine.

**Logout**:
Ending a Profile's Session by removing it from the Store.
_Avoid_: Sign out

## Sessions and storage

**Session**:
The persisted result of a Login for one Profile in one Store.
_Avoid_: Account, credentials, token cache

**Session key**:
The identifier that isolates one Profile's Session inside a Store.

**Store**:
Where Sessions are kept, selected by the Host.
_Avoid_: Backend, cache

**Protected store**:
A Store that encrypts every Session with a Store key held by a Key protector.

**Plaintext store**:
A Store that writes Sessions unencrypted to files, chosen deliberately by the Host.

**Store key**:
The one random key per Store directory that encrypts its Sessions.

**Key protector**:
The operating-system facility that holds or protects the Store key: DPAPI on Windows, the Keychain on macOS, the Secret Service on Linux.
_Avoid_: Keyring (for DPAPI)

**Keyring**:
The macOS Keychain or the Linux Secret Service; DPAPI is not a keyring.

**Session lease**:
Exclusive ownership of one Session, shared across threads and processes, held while it is changed.
_Avoid_: Lock

**Store lease**:
Exclusive ownership of a Store directory while its Store key is created or replaced.
_Avoid_: Lock

## Project artifacts

**Sample**:
The reference CLI that exercises Login, Sessions, and every Store; the Native AOT smoke target.
_Avoid_: Example (for this CLI)

**Example**:
The CLI and API pair that shows a Host calling a protected API with the integration layer.
_Avoid_: Sample (for this pair)
