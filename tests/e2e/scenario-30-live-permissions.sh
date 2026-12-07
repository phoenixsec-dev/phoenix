#!/usr/bin/env bash
# Permissions and rules change without a restart, on a fresh --init install:
# a live change used at once, an asked change approved on the dashboard, a
# refused self-widening (it waits for a person), an undo, a hand edit refused
# and then loaded live, and a restart that keeps all of it.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
scenario_start 30 live-permissions
init_scenario 30
password="$(password_from_init "$RUN_DIR/init.out")"
start_server
assert_contains "$(cat "$RUN_DIR/server.log")" "an agent widening its own: ask" "fresh install asks for self-widening"

printf %s synthetic-live-value | phoenix_admin set app/db --value-stdin -d "Synthetic db" >/dev/null
printf %s synthetic-infra-value | phoenix_admin set infra/key --value-stdin -d "Synthetic infra" >/dev/null
OPS_TOKEN="$(new_token)"; ASKER_TOKEN="$(new_token)"; COURIER_TOKEN="$(new_token)"
printf %s "$OPS_TOKEN" | phoenix_admin agent create ops --token-stdin --acl 'agents:admin;policy:admin' >/dev/null
printf %s "$ASKER_TOKEN" | phoenix_admin agent create asker --token-stdin --acl 'agents:ask;policy:ask' >/dev/null
printf %s "$COURIER_TOKEN" | phoenix_admin agent create courier --token-stdin --acl 'app/*:list' >/dev/null
ops()     { PHOENIX_TOKEN="$OPS_TOKEN" "$PHOENIX" "$@"; }
asker()  { PHOENIX_TOKEN="$ASKER_TOKEN" "$PHOENIX" "$@"; }
courier() { PHOENIX_TOKEN="$COURIER_TOKEN" "$PHOENIX" "$@"; }
reads() { courier get "$1" >/dev/null 2>&1; }

# 1. A live change, used at once without a restart; the token keeps working.
if reads app/db; then die "courier read before the change"; fi
out="$(ops agent permissions courier add 'app/*:read_value' --reason "e2e: live")"
assert_contains "$out" "Applied: courier: added read_value on app/*" "live change"
live_id="$(awk '/^Change:/ {print $2}' <<<"$out")"; [[ "$live_id" == chg_* ]] || die "no change id: $out"
reads app/db || die "the live change is not in force"
assert_secret "$(courier get app/db)" synthetic-live-value "value after a live change"

# 2. Undo it; undoing it again is refused and says why.
ops changes undo "$live_id" >/dev/null
if reads app/db; then die "undo did not take read_value away"; fi
assert_contains "$(ops changes undo "$live_id" 2>&1 || true)" "already undone" "second undo"

# 3. An agent with ask: the change waits, a person approves it on the dashboard.
out="$(asker agent permissions courier add 'infra/key:read_value' --reason "e2e: ask")"
assert_contains "$out" "Asked:" "ask files a request"
req="$(awk '/^Request:/ {print $2}' <<<"$out")"; [[ "$req" == chr_* ]] || die "no request id: $out"
if reads infra/key; then die "an asked change applied without a person"; fi
jar="$RUN_DIR/jar"
dashboard_login "$PHOENIX_SERVER" "$password" "$jar" || die "dashboard login"
page="$(curl -sS -b "$jar" "$PHOENIX_SERVER/dashboard/requests")"
assert_contains "$page" "Change courier&#39;s permissions?" "the card is on the Requests page"
assert_contains "$page" "e2e: ask" "the card shows the reason"
csrf="$(grep -o 'name="_csrf" value="[0-9a-f]*"' <<<"$page" | head -1 | sed 's/.*value="//; s/"//')"
code="$(curl -sS --no-location -b "$jar" -o /dev/null -w '%{http_code}' --data "_csrf=wrong&choice=yes" "$PHOENIX_SERVER/dashboard/requests/changes/$req/answer")"
[[ "$code" != 303 ]] || die "approved without the form token"
if reads infra/key; then die "a request was approved without the form token"; fi
assert_eq "$(curl -sS --no-location -b "$jar" -o /dev/null -w '%{http_code}' --data "_csrf=$csrf&choice=yes" "$PHOENIX_SERVER/dashboard/requests/changes/$req/answer")" 303 "approve on the page"
reads infra/key || die "the approved change is not in force"
assert_contains "$(asker changes status "$req")" "Status:  approved" "the asker sees the answer"

# 4. Giving yourself more waits for a person (self_widen is "ask"); taking is live.
out="$(ops agent permissions ops add 'app/*:read_value')"
assert_contains "$out" "gives you more than you have" "self-widening asks"
if ops get app/db >/dev/null 2>&1; then die "self-widening applied"; fi
if printf %s "$OPS_TOKEN" | ops agent create ops --token-stdin --acl '*:admin' --force >/dev/null 2>&1; then
  die "agent create --force widened its own permissions"
fi

# 5. A hand edit is refused, then loaded live with phoenix reload.
python3 - "$RUN_DIR/acl.json" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p))
d['agents']['courier']['permissions'].append({"path": "logs/**", "actions": ["list"]})
json.dump(d, open(p, 'w'), indent=2)
PY
out="$(ops agent permissions courier remove 'infra/key' 2>&1 || true)"
assert_contains "$out" "phoenix reload acl" "a change over a hand edit is refused"
reads infra/key || die "the refused change took effect"
assert_contains "$(ops reload acl)" "courier: added list on logs/**" "reload says what it loaded"
assert_contains "$(ops agent permissions courier)" "logs/**:list" "the hand edit is in force"
ops policy set 'app/*' --require-sealed >/dev/null
assert_contains "$(jq -c '.attestation["app/*"]' "$RUN_DIR/policy.json")" '"require_sealed":true' "rule saved to the policy file"

# 6. Every change is in the audit log with before and after, never a token.
audit="$(phoenix_admin audit -n 200)"
assert_contains "$audit" "approved_by=\"dashboard@" "the approval is logged with its approver"
assert_contains "$audit" "acl.reload" "the reload is logged"
# Tokens and their stored hashes go to the checker on stdin, never as arguments.
printf '%s\n' "$OPS_TOKEN" "$ASKER_TOKEN" "$COURIER_TOKEN" | python3 -c '
import base64, hashlib, sys
words = []
for t in sys.stdin.read().split():
    words += [t, "sha256:" + base64.b64encode(hashlib.sha256(t.encode()).digest()).decode()]
for f in sys.argv[1:]:
    data = open(f).read()
    if any(w in data for w in words):
        sys.exit(1)
' "$RUN_DIR/audit.log" "$RUN_DIR/changes.json" || die "a token or its hash is in the log or the change record"

# 7. A restart keeps all of it: permissions, the rule, waiting requests, undo.
pending="$(awk '/^Request:/ {print $2}' <<<"$(ops agent permissions ops add 'logs/**:list')")"
stop_server
start_server
reads infra/key || die "approved change lost at restart"
if reads app/db; then die "undo lost at restart"; fi
assert_contains "$(ops agent permissions courier)" "logs/**:list" "reload lost at restart"
assert_contains "$(ops policy rules)" "require_sealed: true" "rule lost at restart"
assert_contains "$(ops changes)" "$pending" "waiting request lost at restart"
rule_id="$(ops changes -n 1 | awk '/chg_/ {print $1; exit}')"
assert_contains "$(ops changes undo "$rule_id")" "Applied: undo" "undo after a restart"

# 8. A machine rule wins over a request, and the denial says plainly why.
export PHOENIX_KEY_DIR="$RUN_DIR/keys"
ops policy set 'infra/*' --source-ip 192.0.2.10 --reason "e2e: other machine only" >/dev/null
out="$(courier get infra/key 2>&1 || true)"
assert_contains "$out" "yours (127.0.0.1)" "the read denial names the caller's address"
assert_contains "$out" "rule: source address; yours is 127.0.0.1" "the client says which kind of rule"
assert_not_contains "$out" "192.0.2.10" "the denial lists an allowed address"
assert_not_contains "$out" "add-source-ip 'infra" "a caller without policy rights is told the rule"
out="$(courier request infra/other --reason "e2e: blocked machine" 2>&1 || true)"
assert_contains "$out" "ADDRESS_NOT_ALLOWED" "a request from a blocked address is refused"
# The restart above ended the dashboard sign-in: sign in again and make sure
# this really is the Requests page before looking for a card.
dashboard_login "$PHOENIX_SERVER" "$password" "$jar" || die "dashboard login after restart"
page="$(curl -sS -b "$jar" -w '\n%{http_code}' "$PHOENIX_SERVER/dashboard/requests")"
assert_eq "$(tail -n1 <<<"$page")" 200 "the Requests page answers"
assert_contains "$page" "<h1 class=\"page-title\">Requests</h1>" "it is the Requests page"
assert_not_contains "$page" "e2e: blocked machine" "a refused request made a card"
# An identity that may change rules is given the exact command.
out="$(phoenix_admin get infra/key 2>&1 || true)"
assert_contains "$out" "phoenix policy add-source-ip 'infra/*' 127.0.0.1" "the denial gives a rule-changer the command"
assert_contains "$(ops policy show infra/key)" "Pattern: infra/*" "policy show shows the live rule"
assert_contains "$(ops policy add-source-ip 'infra/*' 127.0.0.1 --reason "e2e: let this box in")" "Applied:" "add-source-ip"
assert_contains "$(jq -c '.attestation["infra/*"].source_ip' "$RUN_DIR/policy.json")" '["192.0.2.10","127.0.0.1"]' "the rule kept its old address"
reads infra/key || die "the read still fails after the rule change"

# 9. audit:list and status:list read the log and status without *:admin.
assert_contains "$(ops audit -n 5 2>&1 || true)" "audit:list" "audit refused without the right says which one"
assert_contains "$(phoenix_admin agent permissions ops add 'audit:list;status:list' --reason "e2e: read the log")" "Applied:" "grant the read right live"
assert_contains "$(ops audit -n 200)" "address_not_allowed" "ops reads the refused request in the log"
ops status >/dev/null || die "ops cannot read the status"
lister_token="$(new_token)"
printf %s "$lister_token" | phoenix_admin agent create lister --token-stdin --acl '*:list' >/dev/null
if PHOENIX_TOKEN="$lister_token" "$PHOENIX" audit -n 1 >/dev/null 2>&1; then die "*:list opened the audit log"; fi
ok "permissions and rules change live, wait for a person when they should, undo, survive a restart; machine rules win and say why; audit:list reads the log"
