#!/usr/bin/env bash
# An agent with a fresh token and nothing else asks for a secret. Its request
# brings the seal key; one tap approves and registers it; the agent then uses
# the secret. No admin command for the key anywhere. Also: the home folder is
# read-only, a restart, a second key, a lost key, No, and a replaced token.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
scenario_start 29 first-request-brings-the-key
init_scenario 29
password="$(password_from_init "$RUN_DIR/init.out")"
start_server

printf '%s' synthetic-first | phoenix_admin set demo/first --value-stdin >/dev/null
printf '%s' synthetic-second | phoenix_admin set demo/second --value-stdin >/dev/null
printf '%s' synthetic-third | phoenix_admin set demo/third --value-stdin >/dev/null
printf %s synthetic-fresh-agent | phoenix_admin agent create fresh --token-stdin --acl 'none/*:list' >/dev/null
agent() { PHOENIX_TOKEN="${TOK:-synthetic-fresh-agent}" "$PHOENIX" "$@"; }
key_of() { phoenix_admin keypair show "$1" | awk '/^Seal key:/ {print $3}'; }
ask() { agent request "$1" --reason "e2e: first use" --ttl 30m | tee "$RUN_DIR/ask" | awk '/^Request:/ {print $2}'; }

dash() { curl -sS --no-location -b "$RUN_DIR/jar" -c "$RUN_DIR/jar" -o "$RUN_DIR/dash.html" -w '%{http_code}' "$@"; }
login() {
  dashboard_login "$PHOENIX_SERVER" "$password" "$RUN_DIR/jar" || die "dashboard login"
}
# tap ID CHOICE PATH: answers the card the page shows, key and all.
tap() {
  dash "$PHOENIX_SERVER/dashboard/requests" >/dev/null
  python3 - "$RUN_DIR/dash.html" "$1" >"$RUN_DIR/form" <<'PY'
import re, sys, html
card = re.search(r'<article[^>]*id="%s".*?</article>' % sys.argv[2], open(sys.argv[1]).read(), re.S).group(0)
for name in ('_csrf', 'key'):
    m = re.search(r'name="%s" value="([^"]*)"' % name, card)
    print(html.unescape(m.group(1)) if m else '')
PY
  dash -X POST --data-urlencode "_csrf=$(sed -n 1p "$RUN_DIR/form")" --data-urlencode "key=$(sed -n 2p "$RUN_DIR/form")" \
    --data-urlencode "path=$3" --data "choice=$2" -w '%{redirect_url}' "$PHOENIX_SERVER/dashboard/requests/$1/answer" >"$RUN_DIR/tap"
  assert_contains "$(cat "$RUN_DIR/tap")" "/dashboard/requests/$1" "tap $2"
  assert_not_contains "$(cat "$RUN_DIR/tap")" "error=" "tap $2"
}
login

# 1. The home folder is read-only and no key folder is set: it says what to do.
mkdir "$RUN_DIR/home"; chmod 500 "$RUN_DIR/home"
if [[ "$(id -u)" != 0 ]]; then
  if HOME="$RUN_DIR/home" PHOENIX_KEY_DIR="" agent request demo/first --reason "e2e" >"$RUN_DIR/ro" 2>&1; then die "a request without a key went through"; fi
  assert_contains "$(cat "$RUN_DIR/ro")" PHOENIX_KEY_DIR "read-only home"
  assert_contains "$(cat "$RUN_DIR/ro")" SEAL_KEY_NOT_REGISTERED "read-only home"
fi

# 2. First request, one tap, use.
r1="$(ask demo/first)"; [[ "$r1" == req_* ]] || die "no request id: $(cat "$RUN_DIR/ask")"
key="$(awk '/^Key:/ {print $6}' "$RUN_DIR/ask")"
[[ -s "$RUN_DIR/keys/fresh-seal.key" ]] || die "no key file"
assert_eq "$(stat -c %a "$RUN_DIR/keys/fresh-seal.key" "$RUN_DIR/keys" | xargs)" "600 700" "key file modes"
[[ "$(tail -n1 "$RUN_DIR/keys/fresh-seal.key" | wc -c)" -eq 45 ]] || die "kept key file has no key line"
# The pattern goes in on stdin: a private key must not show in a process list.
if tail -n1 "$RUN_DIR/keys/fresh-seal.key" | grep -qFf - "$RUN_DIR"/{acl,grants}.json "$RUN_DIR/server.log"; then die "the private half reached the server"; fi
assert_eq "$(key_of fresh)" "(none)" "no key before the answer"
agent whoami >/dev/null # and the unregistered key breaks nothing
dash "$PHOENIX_SERVER/dashboard/requests" >/dev/null
assert_contains "$(cat "$RUN_DIR/dash.html")" "Brings a new key" "card"
tap "$r1" once demo/first
assert_secret "$(key_of fresh)" "$key" "registered by the tap"
assert_secret "$(agent exec --env V=phoenix://demo/first -- sh -c 'printf %s "$V"')" synthetic-first "first use"
if agent exec --env V=phoenix://demo/first -- true >"$RUN_DIR/twice" 2>&1; then die "once was two"; fi

# 3. After a restart the key is still there, the next request brings none.
stop_server; start_server; login
assert_secret "$(key_of fresh)" "$key" "key after a restart"
r2="$(ask demo/second)"
assert_not_contains "$(cat "$RUN_DIR/ask")" "Key:" "second request"
tap "$r2" always demo/second
assert_secret "$(agent exec --env V=phoenix://demo/second -- sh -c 'printf %s "$V"')" synthetic-second "always"
assert_secret "$(agent get demo/second)" synthetic-second "get opens sealed values by itself"
printf 'x: phoenix://demo/second\n' >"$RUN_DIR/refs"
agent verify "$RUN_DIR/refs" >/dev/null || die "verify does not use the key"
code="$(curl -sS -o "$RUN_DIR/whoami" -w '%{http_code}' "$PHOENIX_SERVER/v1/whoami" -H 'Authorization: Bearer synthetic-fresh-agent')"
assert_eq "$code $(jq -r .agent "$RUN_DIR/whoami")" "200 fresh" "whoami"
assert_not_contains "$(cat "$RUN_DIR/whoami")" "$key" "a token alone is told the key"

# 4. Another key never replaces it, and the refusal says whose job that is.
rc=0; PHOENIX_KEY_DIR="$RUN_DIR/elsewhere" agent request demo/third --reason "e2e" >"$RUN_DIR/lost" 2>&1 || rc=$?
assert_eq "$rc" 0 "a machine without the key can still ask"
assert_contains "$(cat "$RUN_DIR/lost")" "not at $RUN_DIR/elsewhere" "and is told the key is not there"
code="$(curl -sS -o "$RUN_DIR/resp" -w '%{http_code}' "$PHOENIX_SERVER/v1/access-requests" -H 'Authorization: Bearer synthetic-fresh-agent' \
  --data '{"paths":["demo/first"],"reason":"x","seal_public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}')"
assert_eq "$code $(jq -r .code "$RUN_DIR/resp")" "409 SEAL_KEY_EXISTS" "another key"
assert_contains "$(jq -r .detail "$RUN_DIR/resp")" "admin" "says whose job it is"

# 5. No leaves no key; a second key on a waiting request is refused and shown.
printf %s synthetic-other-agent | phoenix_admin agent create other --token-stdin --acl 'none/*:list' >/dev/null
TOK=synthetic-other-agent
r3="$(ask demo/third)"
code="$(curl -sS -o "$RUN_DIR/resp" -w '%{http_code}' "$PHOENIX_SERVER/v1/access-requests" -H "Authorization: Bearer $TOK" \
  --data '{"paths":["demo/third"],"reason":"x","seal_public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}')"
assert_eq "$code $(jq -r .code "$RUN_DIR/resp")" "409 SEAL_KEY_CONFLICT" "second key while waiting"
dash "$PHOENIX_SERVER/dashboard/requests" >/dev/null
assert_contains "$(cat "$RUN_DIR/dash.html")" "asked with a different key" "shown on the card"
tap "$r3" no demo/third
assert_eq "$(key_of other)" "(none)" "a No leaves no key"
TOK=""

# 6. A new token takes the key with it; the next request brings it again.
printf %s synthetic-fresh-2 | phoenix_admin agent create fresh --token-stdin --acl 'none/*:list' --force >/dev/null
assert_eq "$(key_of fresh)" "(none)" "key after a new token"
TOK=synthetic-fresh-2
r4="$(ask demo/first)"
assert_contains "$(cat "$RUN_DIR/ask")" "$key" "the kept key is brought again"
tap "$r4" time demo/first
assert_secret "$(agent exec --env V=phoenix://demo/first -- sh -c 'printf %s "$V"')" synthetic-first "use with the new token"

ok "Scenario 29 PASS"
