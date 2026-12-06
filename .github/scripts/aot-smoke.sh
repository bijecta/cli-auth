#!/usr/bin/env bash
# Smoke test of the Native AOT sample binary, offline: native locking, private-directory creation, record reads,
# and JSON output, first against plaintext storage, then against the host OS's protected store.
# The protected checks probe, list, read status, request a token, read a garbage record, and log out. None of them
# writes a key, so they leave nothing in the OS keyring; the script fails if a key or store.json appears.
# Usage: aot-smoke.sh <path to the bijecta-auth binary>   (scratch space: $RUNNER_TEMP)
set -euo pipefail

exe=${1:?usage: aot-smoke.sh <binary>}
scratch=${RUNNER_TEMP:?RUNNER_TEMP must name a scratch directory}
# A Windows binary needs a Windows-style path (Git Bash); elsewhere cygpath does not exist.
scratch="$(cygpath -m "$scratch" 2> /dev/null || echo "$scratch")"

# smoke <storage mode> <record extension> <directory>
smoke() {
  local storage=$1 extension=$2 dir=$3
  local args=(--issuer https://login.example.test/realms/demo --client-id sample-cli --storage "$storage" --storage-dir "$dir")
  expect() { local pattern=$1; shift; local out; out=$("$exe" "$@" "${args[@]}"); echo "$out"; grep -qF "$pattern" <<< "$out"; }

  echo "== $storage storage"
  expect '"profile":"personal","status":{"kind":"None"}' list --profile work --profile personal
  expect '"kind":"None"' status --profile work
  # Status does no network I/O, so a dead proxy must not matter; an invalid proxy is a configuration error (exit 2).
  expect '"kind":"None"' status --profile work --proxy http://127.0.0.1:9
  set +e; "$exe" status --profile work --proxy not-a-url "${args[@]}" 2> "$scratch/proxy.err"; local proxycode=$?; set -e
  cat "$scratch/proxy.err"
  if [ "$proxycode" -ne 2 ]; then echo "status with an invalid proxy exited $proxycode, expected 2" >&2; exit 1; fi
  grep -qF '"errorCode":"InvalidConfiguration"' "$scratch/proxy.err"
  # Token acquisition without a session must fail with ReauthenticationRequired (exit code 3).
  set +e; "$exe" token --profile work "${args[@]}" 2> "$scratch/token.err"; local code=$?; set -e
  cat "$scratch/token.err"
  if [ "$code" -ne 3 ]; then echo "token exited $code, expected 3" >&2; exit 1; fi
  grep -qF '"errorCode":"ReauthenticationRequired"' "$scratch/token.err"
  # The first per-session lock file names a session key. The store-wide lock (all zeros) is not one.
  local key
  key=$(basename "$(ls "$dir"/*.lock | grep -v '/0\{64\}\.lock$' | head -n 1)" .lock)
  (umask 077; printf 'broken' > "$dir/$key.$extension")
  expect '"error":"StorageCorrupt"' list --profile work --profile personal
  expect '"localSessionRemoved":true' logout --profile work
  expect '"localSessionRemoved":true' logout --profile personal
  if compgen -G "$dir/*.$extension" > /dev/null; then echo "Session records remain after logout."; exit 1; fi
}

smoke plaintext json "$scratch/aot-store-plain"

# Automatic flow choice (plaintext directory; nothing is written). Discovery against the unresolvable issuer fails
# (exit 6) before any browser could open, so this never launches one. Without --flow, an SSH session picks device login
# and says why; an explicit --flow browser is honoured silently.
echo "== flow choice"
choice_args=(--issuer https://login.example.test/realms/demo --client-id sample-cli --storage plaintext --storage-dir "$scratch/aot-store-plain")
set +e
SSH_CONNECTION="1 2 3 4" "$exe" login --profile work "${choice_args[@]}" 2> "$scratch/auto.err"; autocode=$?
SSH_CONNECTION="1 2 3 4" "$exe" login --flow browser --profile work "${choice_args[@]}" 2> "$scratch/explicit.err"; explicitcode=$?
set -e
cat "$scratch/auto.err" "$scratch/explicit.err"
if [ "$autocode" -ne 6 ]; then echo "automatic login exited $autocode, expected 6" >&2; exit 1; fi
grep -qF 'using device login (RemoteSession)' "$scratch/auto.err"
if [ "$explicitcode" -ne 6 ]; then echo "explicit browser login exited $explicitcode, expected 6" >&2; exit 1; fi
if grep -qF 'using device login' "$scratch/explicit.err"; then echo "--flow browser was overridden." >&2; exit 1; fi

# The protected store must be usable here (a keyring is set up by the workflow) and must not have been written to.
echo "== probe"
probe=$("$exe" probe)
echo "$probe"
grep -qF '"availability":"Available"' <<< "$probe"
smoke protected session "$scratch/aot-store-protected"
for name in store.json store.key; do
  if [ -e "$scratch/aot-store-protected/$name" ]; then echo "The protected smoke created $name."; exit 1; fi
done
echo "Smoke test passed."
