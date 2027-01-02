#!/usr/bin/env bash
# Smoke test of the Native AOT example CLI against the example API, with the example's own loopback test issuer:
# signed out, device login, a protected call, automatic refresh, step-up (exit 5, then the MFA login), logout with
# revocation, and the environment-token override. The CLI uses the host OS's protected store (the workflow prepares a keyring).
# Usage: example-smoke.sh <path to the bijecta-example binary> <path to the built Bijecta.CliAuth.Example.Api.dll>
#        (scratch space: $RUNNER_TEMP)
set -euo pipefail
# A token left in the caller's environment would change every result below.
unset BIJECTA_EXAMPLE_TOKEN

exe=${1:?usage: example-smoke.sh <binary> <api dll>}
apidll=${2:?usage: example-smoke.sh <binary> <api dll>}
scratch=${RUNNER_TEMP:?RUNNER_TEMP must name a scratch directory}
# A Windows binary needs a Windows-style path (Git Bash); elsewhere cygpath does not exist.
scratch="$(cygpath -m "$scratch" 2> /dev/null || echo "$scratch")"
work="$scratch/example-smoke"
rm -rf "$work"; mkdir -p "$work"
origin=http://127.0.0.1:5099
args=(--storage-dir "$work/store")

# Run the built DLL directly so that the background PID is the server itself (no `dotnet run` parent to outlive it).
# Output goes to a file so a lingering process can never keep the workflow step's pipes open.
dotnet "$apidll" --urls "$origin" > "$work/api.log" 2>&1 &
api_pid=$!
cleanup() {
  kill "$api_pid" 2> /dev/null || true
  # Git Bash: also end the native process by its Windows PID if the MSYS kill did not reach it.
  if [ -r "/proc/$api_pid/winpid" ]; then taskkill //F //T //PID "$(cat "/proc/$api_pid/winpid")" > /dev/null 2>&1 || true; fi
  # A bounded poll instead of `wait`: a server that ignores kill must not hang the step.
  for _ in 1 2 3 4 5; do kill -0 "$api_pid" 2> /dev/null || break; sleep 1; done
}
trap cleanup EXIT

echo "== wait for the example API"
ready=
for _ in $(seq 1 60); do
  # Check our own process first, so another service already on the port cannot pass as ready.
  if ! kill -0 "$api_pid" 2> /dev/null; then echo "The example API exited early:" >&2; cat "$work/api.log" >&2; exit 1; fi
  if curl -sf --max-time 2 "$origin/issuer/.well-known/openid-configuration" > /dev/null 2>&1; then ready=1; break; fi
  sleep 1
done
if [ -z "$ready" ]; then echo "The example API did not answer within 60 s:" >&2; cat "$work/api.log" >&2; exit 1; fi

# run <expected exit code> <stdout file> <stderr file> <command args...>: runs the CLI, echoes both streams, checks the code.
run() {
  local want=$1 out=$2 err=$3; shift 3
  # Git Bash would rewrite an API path such as /me into a Windows path; the CLI's arguments are already in native form.
  set +e; MSYS_NO_PATHCONV=1 "$exe" "${args[@]}" "$@" > "$out" 2> "$err"; local code=$?; set -e
  echo "\$ bijecta-example $*"
  # token --print writes a bearer token to stdout; keep it out of the log (the issuer is a throwaway, but CI logs persist).
  case " $* " in *" --print "*) echo "(stdout withheld)" ;; *) cat "$out" ;; esac
  cat "$err"
  if [ "$code" -ne "$want" ]; then echo "'$*' exited $code, expected $want" >&2; exit 1; fi
}
# The expiry as whole seconds (the fraction and offset vary in length), so a plain string comparison orders it.
expires() { sed -E 's/.*"expiresAtUtc":"([^"]*)".*/\1/; s/[.+].*//' "$1"; }

echo "== signed out"
# status never fails for a missing session: it reports kind None (exit 0). Only calls and tokens need a login (exit 3).
run 0 "$work/o" "$work/e" status
grep -qF '"kind":"None"' "$work/o"
run 3 "$work/o" "$work/e" call /me

echo "== device login"
run 0 "$work/o" "$work/e" login
grep -qF 'Enter code:' "$work/e"
grep -qF '"subject":"example-user"' "$work/o"

echo "== call /me"
run 0 "$work/o" "$work/e" call /me
grep -qF 'example-user' "$work/o"

echo "== automatic refresh"
# The access token lives 120 s and the library renews it silently in the last half of its life (the hard margin is
# 60 s), so wait just past that point; the next call renews the token and the stored expiry moves later.
run 0 "$work/o" "$work/e" token
first=$(expires "$work/o")
echo "waiting 65 s for the token to enter its refresh window"
sleep 65
run 0 "$work/o" "$work/e" call /me
grep -qF 'example-user' "$work/o"
run 0 "$work/o" "$work/e" token
second=$(expires "$work/o")
echo "expiresAtUtc: $first -> $second"
if [ -z "$first" ] || [[ ! "$second" > "$first" ]]; then echo "The token was not renewed (expiry $first, then $second)." >&2; exit 1; fi

echo "== step-up"
run 5 "$work/o" "$work/e" call /admin
grep -qF 'Run: bijecta-example login --acr urn:example:mfa' "$work/e"
run 0 "$work/o" "$work/e" login --acr urn:example:mfa
run 0 "$work/o" "$work/e" call /admin
grep -qF '"admin":true' "$work/o"
run 0 "$work/o" "$work/e" status
grep -qF '"acr":"urn:example:mfa"' "$work/o"

echo "== environment token (captured while signed in, replayed after logout)"
run 0 "$work/tok" "$work/e" token --print
envtoken=$(tr -d '\r\n' < "$work/tok")
if [ -z "$envtoken" ]; then echo "token --print wrote nothing." >&2; exit 1; fi

echo "== logout"
run 0 "$work/o" "$work/e" logout --revoke
grep -qF '"localSessionRemoved":true' "$work/o"
grep -qF '"revocationOutcome":"Succeeded"' "$work/o"
run 3 "$work/o" "$work/e" call /me
run 0 "$work/o" "$work/e" logout
grep -qF '"revocationOutcome":"NotRequested"' "$work/o"

echo "== BIJECTA_EXAMPLE_TOKEN overrides the stored session"
export BIJECTA_EXAMPLE_TOKEN=$envtoken
run 0 "$work/o" "$work/e" token --print
printf '%s\n' "$envtoken" > "$work/expected"
if ! cmp -s "$work/o" "$work/expected"; then echo "token --print did not print the environment token." >&2; exit 1; fi
grep -qF '"source":"Environment"' "$work/e"
# No session exists, so a successful call proves the CLI sent the variable's token.
run 0 "$work/o" "$work/e" call /me
grep -qF 'example-user' "$work/o"
unset BIJECTA_EXAMPLE_TOKEN
run 3 "$work/o" "$work/e" call /me
echo "Example smoke test passed."
