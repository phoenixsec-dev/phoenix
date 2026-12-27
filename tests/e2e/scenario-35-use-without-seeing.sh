#!/usr/bin/env bash
# Agents use secrets without seeing them, as --init leaves a new install: every
# read that would show a value answers USE_OR_ASK, exec works, the first admin
# reads. A look approved on the dashboard shows the value once. generate prints
# only the path. Switched off live, the agent reads again and the audit log says
# who depends on that.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
scenario_start 35 use-without-seeing
KEEP_UNSEEN=1
init_scenario 35
password="$(password_from_init "$RUN_DIR/init.out")"
start_server
printf %s synthetic-seen | phoenix_admin set app/key --value-stdin -d "Synthetic key" >/dev/null
AGENT="$(new_token)"
printf %s "$AGENT" | phoenix_admin agent create e2e-agent --token-stdin --acl 'app/*:list,read_value,write' >/dev/null
agent() { PHOENIX_TOKEN="$AGENT" "$PHOENIX" "$@"; }

# refused NAME CMD...: it fails, says USE_OR_ASK and shows no value.
refused() {
  local name="$1"; shift
  if "$@" >"$RUN_DIR/out" 2>&1; then die "$name was not refused"; fi
  assert_contains "$(cat "$RUN_DIR/out")" USE_OR_ASK "$name"
  if grep -q synthetic-seen "$RUN_DIR/out"; then die "$name showed the value"; fi
}

# 1. An agent is shown nothing, and exec works.
refused get agent get app/key
assert_contains "$(cat "$RUN_DIR/out")" "phoenix exec --redact-output --env NAME=phoenix://app/key" "get says how to use it"
refused resolve agent resolve phoenix://app/key
refused export agent export app/ -f env
curl -sS "$PHOENIX_SERVER/v1/secrets/app/key" -H "Authorization: Bearer $AGENT" -H 'X-Phoenix-Kind: person' >"$RUN_DIR/raw"
assert_secret "$(jq -r '.code, .value' "$RUN_DIR/raw" | xargs)" "USE_OR_ASK null" "raw read"
agent exec --env V=phoenix://app/key -- sh -c '[ "$V" = synthetic-seen ]' || die "exec did not deliver the value"
printf 'x: phoenix://app/key\n' >"$RUN_DIR/refs"
agent verify "$RUN_DIR/refs" >/dev/null || die "verify was refused"
assert_secret "$(phoenix_admin get app/key)" synthetic-seen "the first admin is a person"

# 2. A person approves one look on the dashboard: shown once.
dash() { curl -sS --no-location -b "$RUN_DIR/jar" -c "$RUN_DIR/jar" "$@"; }
dashboard_login "$PHOENIX_SERVER" "$password" "$RUN_DIR/jar" || die "dashboard login"
rq="$(agent request app/key --look --reason "e2e: must be typed in" | awk '/^Request:/ {print $2}')"
dash "$PHOENIX_SERVER/dashboard/requests" >"$RUN_DIR/page"
assert_contains "$(cat "$RUN_DIR/page")" "May e2e-agent see the value of app/key?" "card"
assert_not_contains "$(cat "$RUN_DIR/page")" 'value="always"' "no Always for a look"
assert_not_contains "$(cat "$RUN_DIR/page")" 'value="time"' "no time for a look"
field() { grep -o "name=\"$1\" value=\"[^\"]*\"" "$RUN_DIR/page" | head -1 | sed 's/.*value="//; s/"$//; s/&#43;/+/g'; }
dash -o /dev/null --data-urlencode "_csrf=$(field _csrf)" --data-urlencode "key=$(field key)" --data path=app/key --data choice=once \
  "$PHOENIX_SERVER/dashboard/requests/$rq/answer"
assert_contains "$(agent request status "$rq")" "phoenix get app/key" "the answer says how to look"
assert_secret "$(agent get app/key)" synthetic-seen "approved look"
refused "a second look" agent get app/key

# 3. A generated secret is stored and not shown.
out="$(agent generate app/made -d "Synthetic made key" 2>&1)"
assert_secret "$out" app/made "generate prints the path alone"
agent exec --env V=phoenix://app/made -- sh -c '[ "${#V}" = 24 ]' || die "the generated secret is not 24 characters"
if agent generate app/made >"$RUN_DIR/out" 2>&1; then die "generate replaced a secret"; fi
assert_contains "$(cat "$RUN_DIR/out")" "already exists" "generate refuses to overwrite"

# 4. Switched off live: the agent reads, and the log names it.
dash "$PHOENIX_SERVER/dashboard/settings" >"$RUN_DIR/page"
csrf="$(field _csrf)"
dash -o "$RUN_DIR/switched" -H 'Accept: application/json' --data-urlencode "_csrf=$csrf" --data switch=use_without_seeing --data to=off "$PHOENIX_SERVER/dashboard/settings/switch"
assert_contains "$(cat "$RUN_DIR/switched")" "now off" "switched off"
assert_secret "$(agent get app/key)" synthetic-seen "off: reads again"
assert_contains "$(phoenix_admin audit --would-refuse)" e2e-agent "the log names who would be refused"
if phoenix_admin audit --would-refuse | grep -q '^admin'; then die "the admin is a person"; fi
ok "use without seeing: reads refused, exec works, one look once, generate shows nothing, switched live"
