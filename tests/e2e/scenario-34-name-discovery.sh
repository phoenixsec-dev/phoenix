#!/usr/bin/env bash
# Name discovery: an agent made without --acl lists every name and description
# and reads no value; one made with --acl none sees nothing. A source_ip rule
# leaves the name listed. A hidden secret, marked live, is in no list or count,
# can be requested by its exact path, and shows marked on the dashboard.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
scenario_start 34 name-discovery
init_scenario 34
password="$(password_from_init "$RUN_DIR/init.out")"
start_server

printf %s synthetic-db | phoenix_admin set app/db --value-stdin -d "Synthetic database password" >/dev/null
printf %s synthetic-private | phoenix_admin set personal/login --value-stdin -d "Synthetic private login" >/dev/null
AGENT="$(new_token)"; BLIND="$(new_token)"
assert_contains "$(printf %s "$AGENT" | phoenix_admin agent create finder --token-stdin)" "read no values" "create says what it gave"
assert_contains "$(printf %s "$BLIND" | phoenix_admin agent create blind --token-stdin --acl none)" "sees no names" "create says it gave nothing"
finder() { PHOENIX_TOKEN="$AGENT" PHOENIX_KEY_DIR="$RUN_DIR/keys" "$PHOENIX" "$@"; }
refused() { if finder "$@" >"$RUN_DIR/out" 2>&1; then die "finder could: $*"; fi; cat "$RUN_DIR/out"; }

# 1. Names and descriptions, no value.
out="$(finder list)"
assert_contains "$out" "personal/login" "every name lists"
assert_contains "$out" "Synthetic database password" "with its description"
out="$(refused get app/db)"
assert_contains "$out" "phoenix request app/db" "a refused read says what to do"
assert_not_contains "$out" "synthetic-db" "and holds no value"
assert_contains "$(refused get app)" "end the path with a slash" "a folder says how to list it"
assert_eq "$(PHOENIX_TOKEN="$BLIND" "$PHOENIX" list 2>"$RUN_DIR/note")" "" "blind sees nothing"
assert_contains "$(cat "$RUN_DIR/note")" "No secrets you can see" "and is told what that means"

# 2. An address rule guards the value, not the name.
phoenix_admin policy set app/db --source-ip 192.0.2.9 >/dev/null
assert_contains "$(finder list app)" "app/db" "listed from another address"

# 3. Hidden, live: in no list or count, for admin too.
assert_contains "$(phoenix_admin policy set 'personal/**' --hidden --reason "e2e")" "Applied:" "hidden is live"
assert_not_contains "$(finder list)" "personal" "hidden from the CLI list"
assert_not_contains "$(phoenix_admin list --names)" "personal" "hidden from admin's list"
mcp="$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"phoenix_list","arguments":{}}}' | finder mcp-server 2>/dev/null)"
assert_contains "$mcp" "app/db" "MCP lists"
assert_not_contains "$mcp" "personal" "hidden from MCP"
assert_eq "$(curl -sS "$PHOENIX_SERVER/v1/health" | jq .secrets)" 1 "hidden from the count"
missing="$(refused info personal/none)"
assert_eq "$(refused info personal/login)" "$missing" "info answers as for a missing one"

# 4. It can still be requested; people see it, marked.
assert_contains "$(finder request personal/login --reason "e2e: the user named it")" "req_" "request for the exact path"
jar="$RUN_DIR/jar"
dashboard_login "$PHOENIX_SERVER" "$password" "$jar" || die "dashboard login"
for page in secrets requests; do
  html="$(curl -sS -b "$jar" "$PHOENIX_SERVER/dashboard/$page")"
  assert_contains "$html" "personal/login" "people see it on $page"
  assert_contains "$html" "hidden from agents" "marked on $page"
done
ok "names and descriptions list by default, values do not; hidden secrets are in no list, can be requested, and show to people"
