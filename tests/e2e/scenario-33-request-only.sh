#!/usr/bin/env bash
# Request-only secrets: a rule makes a secret readable only through a request
# a person approves. Standing permission (*:read_value, *:admin) is refused
# with a plain reason; a request is filed although the ACL allows the read;
# approved Once it reads once and is refused after. Taking the rule off waits
# for a person even for policy:admin with live self-widening, by a rule change
# and by phoenix reload policy; request-only where deny_paths forbids asking
# is refused.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
scenario_start 33 request-only
init_scenario 33
password="$(password_from_init "$RUN_DIR/init.out")"
config_patch "d['access_requests']['deny_paths']=['blocked/**']; d.setdefault('permission_changes', {})['self_widen']='live'"
start_server

printf %s synthetic-root-token | phoenix_admin set cloud/root-token --value-stdin -d "Synthetic cloud root token" >/dev/null
printf %s synthetic-plain | phoenix_admin set cloud/plain --value-stdin -d "Synthetic plain key" >/dev/null
AGENT="$(new_token)"; APPROVER="$(new_token)"; OPS="$(new_token)"
printf %s "$AGENT" | phoenix_admin agent create e2e-agent --token-stdin --acl '*:list,read_value' >/dev/null
printf %s "$APPROVER" | phoenix_admin agent create e2e-approver --token-stdin --acl 'approver-none/*:list' >/dev/null
stop_server
config_patch "d['access_requests']['approvers']=['e2e-approver']"
start_server
printf %s "$OPS" | phoenix_admin agent create ops --token-stdin --acl 'policy:admin' >/dev/null
keyfile="$RUN_DIR/agent-seal.key"
public="$(phoenix_admin keypair generate e2e-agent -o "$keyfile" | awk '/public key:/ {print $3}')"
[[ -n "$public" ]] || die "seal public key missing"
agent_exec() { PHOENIX_TOKEN="$AGENT" PHOENIX_SEAL_KEY="$keyfile" "$PHOENIX" exec "$@"; }
ops() { PHOENIX_TOKEN="$OPS" "$PHOENIX" "$@"; }
call() {
  local tok="$1" method="$2" path="$3" body="${4:-}"
  local -a args=(-sS -o "$RUN_DIR/resp" -w '%{http_code}' -X "$method" "$PHOENIX_SERVER$path"
    -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' -H "X-Phoenix-Seal-Key: $public")
  [[ -z "$body" ]] || args+=(--data "$body")
  HTTP_CODE="$(curl "${args[@]}")"
}

# 1. Before the rule, *:read_value reads it. Adding the rule is live.
agent_exec --env V=phoenix://cloud/root-token -- true || die "standing read failed before the rule"
assert_contains "$(ops policy set cloud/root-token --request-only --reason "e2e: too powerful")" "Applied:" "adding request_only is live"
assert_contains "$(jq -c '.attestation["cloud/root-token"]' "$RUN_DIR/policy.json")" '"request_only":true' "rule saved"

# 2. Standing reads are refused with a plain reason, *:admin too; others still read.
if agent_exec --env V=phoenix://cloud/root-token -- true >"$RUN_DIR/standing" 2>&1; then die "standing read of a request-only secret"; fi
assert_contains "$(cat "$RUN_DIR/standing")" "REQUEST_ONLY" "exec names the code"
assert_contains "$(cat "$RUN_DIR/standing")" "phoenix request" "exec says to request"
code="$(curl -sS -o "$RUN_DIR/resp" -w '%{http_code}' -H "Authorization: Bearer $ADMIN_TOKEN" "$PHOENIX_SERVER/v1/secrets/cloud/root-token")"
assert_eq "$code" 403 "admin standing read"
assert_eq "$(jq -r .code "$RUN_DIR/resp")" REQUEST_ONLY "admin denial code"
call "$AGENT" GET /v1/secrets/cloud/root-token
assert_eq "$(jq -r .next_step "$RUN_DIR/resp")" request_use "next step"
agent_exec --env V=phoenix://cloud/plain -- true || die "a secret that is not request-only was refused"
call "$AGENT" GET /v1/secrets/cloud/
assert_contains "$(cat "$RUN_DIR/resp")" "cloud/root-token" "the name still lists"

# 3. Request (filed although the ACL allows read_value); the card says request-only.
call "$AGENT" POST /v1/access-requests '{"paths":["cloud/root-token"],"reason":"e2e: rotate a key","ttl":"30m"}'
assert_eq "$HTTP_CODE" 201 "request filed"
rq="$(jq -r .id "$RUN_DIR/resp")"
jar="$RUN_DIR/jar"
dashboard_login "$PHOENIX_SERVER" "$password" "$jar" || die "dashboard login"
page="$(curl -sS -b "$jar" "$PHOENIX_SERVER/dashboard/requests")"
assert_contains "$page" "Request-only: no agent reads this secret" "the card says request-only"
assert_not_contains "$page" 'value="always"' "no Always on a request-only card"

# 4. Approved once: reads once, refused after.
call "$APPROVER" POST "/v1/access-requests/$rq/approve-limited" '{"uses":1}'
assert_eq "$HTTP_CODE" 200 "approve once"
agent_exec --env V=phoenix://cloud/root-token -- env | grep -qx 'V=synthetic-root-token' || die "the approved read failed"
if agent_exec --env V=phoenix://cloud/root-token -- true >"$RUN_DIR/after" 2>&1; then die "read again after the one use"; fi
assert_contains "$(cat "$RUN_DIR/after")" GRANT_EXPIRED "spent use denial"

# 5. Taking it off waits for a person, even for policy:admin with live self-widening.
out="$(ops policy remove cloud/root-token --reason "e2e: try to open it")"
assert_contains "$out" "Asked:" "removal waits for a person"
assert_contains "$out" "request_only" "and says why"
if agent_exec --env V=phoenix://cloud/root-token -- true >/dev/null 2>&1; then die "removal applied live"; fi
python3 - "$RUN_DIR/policy.json" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p))
d['attestation'].pop('cloud/root-token')
json.dump(d, open(p, 'w'), indent=2)
PY
assert_contains "$(ops reload policy)" "Asked:" "a hand edit dropping it waits for a person"
if agent_exec --env V=phoenix://cloud/root-token -- true >/dev/null 2>&1; then die "reload dropped it live"; fi

# 6. Request-only where deny_paths forbids asking is a dead end: refused.
out="$(phoenix_admin policy set 'blocked/*' --request-only 2>&1 || true)"
assert_contains "$out" "deny_paths" "dead end refused"
ok "request-only: standing reads refused, a request reads once, removal and reload wait for a person, dead ends refused"
