#!/usr/bin/env bash
# Smoke test of the Native AOT sample binary, offline: native locking, private-directory creation, record reads,
# and JSON output, first against plaintext storage, then against the host OS's protected store.
# The protected checks probe, list, read status, request a token, read a garbage record, and log out. None of them
# writes a key, so they leave nothing in the OS keyring; the script fails if a key or store.json appears.
# Usage: aot-smoke.sh <path to the bijecta-auth binary>   (scratch space: $RUNNER_TEMP)
set -euo pipefail
# A token left in the caller's environment would change every result below.
unset BIJECTA_SAMPLE_TOKEN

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
  # Proxy credentials are rejected (exit 2), and the secret is never echoed.
  set +e; "$exe" status --profile work --proxy http://user:pass@127.0.0.1:9 "${args[@]}" 2> "$scratch/proxy-auth.err"; local authcode=$?; set -e
  cat "$scratch/proxy-auth.err"
  if [ "$authcode" -ne 2 ]; then echo "status with proxy credentials exited $authcode, expected 2" >&2; exit 1; fi
  grep -qF '"errorCode":"InvalidConfiguration"' "$scratch/proxy-auth.err"
  if grep -qF 'pass' "$scratch/proxy-auth.err"; then echo "The proxy credentials were echoed." >&2; exit 1; fi
  # Token acquisition without a session must fail with ReauthenticationRequired (exit code 3).
  set +e; "$exe" token --profile work "${args[@]}" 2> "$scratch/token.err"; local code=$?; set -e
  cat "$scratch/token.err"
  if [ "$code" -ne 3 ]; then echo "token exited $code, expected 3" >&2; exit 1; fi
  grep -qF '"errorCode":"ReauthenticationRequired"' "$scratch/token.err"
  # token --print without a session: exit 3 and nothing on stdout.
  set +e; out=$("$exe" token --print --profile work "${args[@]}" 2> "$scratch/print-none.err"); local printcode=$?; set -e
  cat "$scratch/print-none.err"
  if [ "$printcode" -ne 3 ]; then echo "token --print exited $printcode, expected 3" >&2; exit 1; fi
  if [ -n "$out" ]; then echo "token --print wrote to stdout without a session." >&2; exit 1; fi
  # The environment token: token --print writes the trimmed token and a newline to stdout only; the JSON goes to stderr.
  BIJECTA_SAMPLE_TOKEN=$'synthetic-env-token\n' "$exe" token --print --profile work "${args[@]}" > "$scratch/print.out" 2> "$scratch/print.err"
  cat "$scratch/print.err"
  printf 'synthetic-env-token\n' > "$scratch/print.expected"
  if ! cmp -s "$scratch/print.out" "$scratch/print.expected"; then echo "token --print wrote an unexpected stdout." >&2; exit 1; fi
  grep -qF '"source":"Environment"' "$scratch/print.err"
  # Without --print the token is never written.
  out=$(BIJECTA_SAMPLE_TOKEN=synthetic-env-token "$exe" token --profile work "${args[@]}" 2> "$scratch/noprint.err")
  echo "$out"
  grep -qF '"source":"Environment"' <<< "$out"
  if grep -qF 'synthetic-env-token' <<< "$out"; then echo "token printed the token without --print." >&2; exit 1; fi
  if grep -qF 'synthetic-env-token' "$scratch/noprint.err"; then echo "token leaked the token to stderr." >&2; exit 1; fi
  # The override is reported by list for every profile.
  env_list() { local out; out=$(BIJECTA_SAMPLE_TOKEN=x "$exe" list --profile work --profile personal "${args[@]}"); echo "$out"
    [ "$(grep -cF '"kind":"EnvironmentOverride"' <<< "$out")" -eq 2 ]; }
  env_list
  # The first per-session lock file names a session key. The store-wide lock (all zeros) is not one.
  local key
  key=$(basename "$(ls "$dir"/*.lock | grep -v '/0\{64\}\.lock$' | head -n 1)" .lock)
  (umask 077; printf 'broken' > "$dir/$key.$extension")
  expect '"error":"StorageCorrupt"' list --profile work --profile personal
  # The override wins over a corrupt record: no StorageCorrupt while the variable is set.
  env_list
  expect '"localSessionRemoved":true' logout --profile work
  expect '"localSessionRemoved":true' logout --profile personal
  if compgen -G "$dir/*.$extension" > /dev/null; then echo "Session records remain after logout."; exit 1; fi
  # With no session left there is no token to revoke: no request, and a warning that says so.
  out=$("$exe" logout --profile work --revoke "${args[@]}" 2> "$scratch/revoke.err")
  echo "$out"
  cat "$scratch/revoke.err"
  grep -qF '"revocationOutcome":"Unsupported"' <<< "$out"
  grep -qF 'nothing was revoked' "$scratch/revoke.err"
  # Logout warns that the variable still overrides token and status, and still works.
  BIJECTA_SAMPLE_TOKEN=x "$exe" logout --profile work "${args[@]}" 2> "$scratch/logout.err" > /dev/null
  cat "$scratch/logout.err"
  grep -qF 'BIJECTA_SAMPLE_TOKEN is set' "$scratch/logout.err"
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
