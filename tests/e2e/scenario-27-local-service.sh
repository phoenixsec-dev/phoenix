#!/usr/bin/env bash
# The per-machine local service, all as this login in a temporary folder: real
# server with HTTPS, real phoenix-local, real phoenix. No root, no Docker.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
scenario_start 27 local-service
require_local
TMPDIR=/tmp
init_scenario 27
# Every log is kept, the ones a restart begins anew too. A harmless mark proves
# that the search at the end reads all of them.
keep_log() {
  [[ -s "$RUN_DIR/server.log" ]] || die "the server's log is missing"
  { cat "$RUN_DIR/server.log"; echo "kept-log-$1"; } >>"$RUN_DIR/server-all.log"
  rm "$RUN_DIR/server.log"
}
enable_https
# Not policy.json: --init made that one, empty, and the server loads it from the
# first start. This rule is meant to come in only after the restart below.
cat >"$RUN_DIR/policy-27.json" <<'JSON'
{"attestation":{"sealed/*":{"require_sealed":true}}}
JSON
start_server

DUMMY="$(new_token)" DUMMY2="$(new_token)"
READER="$(new_token)" HALF1="$(new_token)" HALF2="$(new_token)" SVC="$(new_token)" SVC2="$(new_token)" APPROVER="$(new_token)"
# agent_with NAME TOKEN ACL
agent_with() { printf '%s' "$2" | phoenix_admin agent create "$1" --token-stdin --acl "$3" >/dev/null; }
for path in svc/app svc/wide svc/asked; do printf '%s' "$DUMMY" | phoenix_admin set "$path" -d synthetic --value-stdin >/dev/null; done
for path in svc/other sealed/app; do printf '%s' "$DUMMY2" | phoenix_admin set "$path" -d synthetic --value-stdin >/dev/null; done
agent_with e2e-approver "$APPROVER" 'none/*:list'
stop_server; keep_log 1
config_patch "d['access_requests']['approvers']=['e2e-approver']"
config_patch "d['policy']={'path':'$RUN_DIR/policy-27.json'}"
start_server

# resolves SOCKET PATH [VALUE]: exec gets the right value, which is never shown.
resolves() { WANT="${3:-$DUMMY}" sock_phoenix "$1" exec --env "X=phoenix://$2" -- sh -c 'test "$X" = "$WANT"' 2>"$RUN_DIR/err"; }
# refused SOCKET PATH TEXT: exec fails with that text.
refused() {
  if resolves "$1" "$2"; then die "$1 could read $2"; fi
  assert_contains "$(cat "$RUN_DIR/err")" "$3"
}
# raw SOCKET METHOD TARGET [curl args]: sets HTTP_CODE; the answer is in resp.
raw() {
  local socket="$1" method="$2" target="$3"; shift 3
  HTTP_CODE="$(curl -sS -o "$RUN_DIR/resp" -w '%{http_code}' --unix-socket "$(socket_path "$socket")" -X "$method" "$@" "http://phoenix-local$target")"
}
raw_code() { jq -r '.code // .error // ""' "$RUN_DIR/resp"; }
REFS='{"refs":["phoenix://svc/app"]}'

# --- Enrol, allow, use (T-E-1, T-E-2) ---
start_keeper
assert_contains "$("$PHOENIX_LOCAL" status "${LOCAL_FLAGS[@]}")" "enrolled:  no" "before enrolment"
enrol_machine box
phoenix_admin agent create app --no-token --acl 'svc/app:read_value' >/dev/null
phoenix_admin agent create other --no-token --acl 'svc/other:read_value;sealed/*:read_value' >/dev/null
phoenix_admin machine allow box --socket app --as app >/dev/null
phoenix_admin machine allow box --socket other --as other >/dev/null
wait_socket app; wait_socket other
resolves app svc/app || die "exec over the socket"
assert_secret "$(sock_phoenix app resolve phoenix://svc/app)" "$DUMMY" "resolve over the socket"
printf 'a=phoenix://svc/app\n' >"$RUN_DIR/refs"
sock_phoenix app verify "$RUN_DIR/refs" >/dev/null || die "verify over the socket"
sock_phoenix app verify "$RUN_DIR/refs" --dry-run >/dev/null || die "verify --dry-run over the socket"
assert_secret "$(printf '{"protocolVersion":1,"provider":"phoenix","ids":["svc/app"]}' | sock_phoenix app openclaw-exec-provider | jq -r '.values["svc/app"]')" "$DUMMY" "the OpenClaw exec provider"
who="$(sock_phoenix app whoami)"
assert_eq "$who" "$(printf 'auth:      local service\nmachine:   box\nsocket:    app\nidentity:  app\naccess:    svc/app  read_value')" "whoami"
for cmd in "get svc/app" mcp-server; do
  rc=0; out="$(sock_phoenix app $cmd 2>&1 </dev/null)" || rc=$?
  assert_eq "$rc" 2 "phoenix $cmd over the socket"
  assert_contains "$out" "is not available through the local Phoenix service yet"
done
ok "enrolled, allowed and used"

# --- Nobody else's secrets, nothing keepable (A-ID-3, A-CR-1, A-SEAL-1) ---
refused app svc/other ACL_DENIED
audit_lines() { wc -l <"$RUN_DIR/audit.log"; }
before="$(audit_lines)"
while read -r method target; do
  raw app "$method" "$target" -H 'Content-Type: application/json' --data '{}'
  assert_eq "$HTTP_CODE $(raw_code)" "403 OPERATION_NOT_AVAILABLE" "$method $target"
done <<'LIST'
POST /v1/session/mint
POST /v1/session/renew
POST /v1/agents
POST /v1/agent-tokens/remove
POST /v1/agent-tokens/set
PATCH /v1/agents/x/identity
POST /v1/keypair
POST /v1/ssh/sign
POST /v1/access-requests/req_00000000000000000000000000000000/approve
GET /v1/secrets/a
PUT /v1/secrets/a
POST /v1/secrets/a
DELETE /v1/secrets/a
PATCH /v1/metadata/svc/app
GET /v1/policy/check?path=a&check=allow_unseal
POST /v1/machines
POST /v1/machine/enroll
GET /v1/machine/config
LIST
assert_eq "$(audit_lines)" "$before" "refused requests reached the server"
madekey() { head -c 32 /dev/urandom | base64; }
raw app POST /v1/resolve --data "$REFS" -H "X-Phoenix-Seal-Key: $(madekey)"
assert_eq "$HTTP_CODE" 400 "a seal key without one registered"
assert_contains "$(cat "$RUN_DIR/resp")" "agent has no registered seal key"
refused other sealed/app SEALED_REQUIRED
phoenix_admin keypair generate other -o "$RUN_DIR/other.key" >/dev/null 2>&1
raw other POST /v1/resolve --data '{"refs":["phoenix://sealed/app"]}' -H "X-Phoenix-Seal-Key: $(madekey)"
assert_eq "$HTTP_CODE" 400 "a seal key it just made"
assert_contains "$(cat "$RUN_DIR/resp")" "seal key does not match registered key"
PHOENIX_SEAL_KEY="$RUN_DIR/other.key" resolves other sealed/app "$DUMMY2" || die "sealed over the socket"
ok "a socket reads its own identity's secrets and nothing else"

# --- Whoever holds an open connection can use its one request (A-LIM-5) ---
WANT="$DUMMY" python3 - "$(socket_path app)" <<'PY' || die "a passed-on connection"
import json, os, socket, sys
mine, other = socket.socketpair()
pid = os.fork()
if pid == 0:
    mine.close()
    _, fds, _, _ = socket.recv_fds(other, 1, 1)
    c = socket.socket(fileno=fds[0])
    body = b'{"refs":["phoenix://svc/app"]}'
    c.sendall(b'POST /v1/resolve HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
    got = b''
    while chunk := c.recv(65536):
        got += chunk
    ok = json.loads(got.split(b'\r\n\r\n', 1)[1])['values'] == {'phoenix://svc/app': os.environ['WANT']}
    os._exit(0 if ok else 1)
c = socket.socket(socket.AF_UNIX)
c.connect(sys.argv[1])
socket.send_fds(mine, [b'x'], [c.fileno()])
c.close()
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
PY

# --- What the admin sees (T-E-5, T-E-6, T-E-9) ---
agent_with reader "$READER" 'svc/*:read_value'
PHOENIX_TOKEN="$READER" "$PHOENIX" get svc/app >/dev/null
id="$(jq -r .machine_id "$RUN_DIR/local/machine.json")"
audit="$(phoenix_admin audit -n 500)"
line="$(grep '  app  ' <<<"$audit" | grep ' svc/app ' | grep ' allowed ' | tail -1)"
assert_contains "$line" "host=\"box\"  authority=-  attested=yes  machine=\"$id\"  socket=\"app\"" "phoenix audit, a socket read"
line="$(grep '  reader  ' <<<"$audit" | grep ' svc/app ' | tail -1)"
assert_contains "$line" "host=-  authority=-  attested=no" "phoenix audit, a token read"
assert_not_contains "$line" "machine=" "phoenix audit, a token read"
list="$(phoenix_admin machine list)"
assert_contains "$list" "Machine:   box ($id)"
assert_contains "$list" "Status:    active"
assert_contains "$list" "Last seen: 20"
grep -qx 'Socket:    app -> app' <<<"$list" || die "machine list: the socket is not shown as good"
agent_with half1 "$HALF1" 'machines:admin'
agent_with half2 "$HALF2" 'agents:admin'
for tok in "$HALF1" "$HALF2"; do
  for cmd in "add y" "add box --again" "list" "confirm box e7c1-90ab-4f2a-91c3-07be" "allow box --socket z --as app" "disallow box --socket app" "addresses box any" "remove box"; do
    if PHOENIX_TOKEN=$tok "$PHOENIX" machine $cmd >"$RUN_DIR/out" 2>&1; then die "half an admin could: machine $cmd"; fi
    assert_contains "$(cat "$RUN_DIR/out")" "HTTP 403" "machine $cmd: not refused for its rights"
  done
done
ok "the audit log, the list and the rights"

# --- Moving a consumer off its token (T-E-7, A-ST-6) ---
agent_with svc "$SVC" 'svc/app:read_value;svc/*:list'
phoenix_admin machine allow box --socket svc --as svc >/dev/null
wait_socket svc
svc_token() { PHOENIX_TOKEN="$1" "$PHOENIX" get svc/app 2>&1; }
assert_secret "$(svc_token "$SVC")" "$DUMMY" "token read before"
phoenix_admin keypair generate svc -o "$RUN_DIR/svc.key" >/dev/null 2>&1
request="$(PHOENIX_TOKEN="$SVC" PHOENIX_SEAL_KEY="$RUN_DIR/svc.key" "$PHOENIX" request svc/asked --reason e2e --ttl 30m 2>&1 | grep -o 'req_[0-9a-f]*' | head -1)"
grant="$(PHOENIX_TOKEN="$APPROVER" "$PHOENIX" approve "$request" --yes 2>&1 | grep -o 'gnt_[0-9a-f]*' | head -1)"
[[ -n "$grant" ]] || die "nothing was approved"
grants() { PHOENIX_TOKEN="$APPROVER" "$PHOENIX" grants "$@"; }
assert_contains "$(grants)" "$grant"
resolves svc svc/app || die "socket read before"
phoenix_admin agent remove-token svc >/dev/null
assert_contains "$(svc_token "$SVC" || true)" "HTTP 401" "the removed token"
resolves svc svc/app || die "socket read without a token"
assert_contains "$(phoenix_admin agent list)" "svc  (no token)"
assert_not_contains "$(grants)" "$grant" "the grant is still active"
# The same identity now asks from its socket, without any bearer credentials.
assert_contains "$(sock_phoenix svc list svc/)" synthetic
assert_contains "$(sock_phoenix svc info svc/asked)" synthetic
ask="$(PHOENIX_SEAL_KEY="$RUN_DIR/svc.key" sock_phoenix svc request svc/asked --reason job | grep -o 'req_[0-9a-f]*' | head -1)"
assert_contains "$(sock_phoenix svc request status "$ask")" pending
approved="$(PHOENIX_TOKEN="$APPROVER" "$PHOENIX" approve "$ask" --yes 2>&1 | grep -o 'gnt_[0-9a-f]*' | head -1)"
assert_contains "$(sock_phoenix svc grants)" "$approved"
PHOENIX_SEAL_KEY="$RUN_DIR/svc.key" resolves svc svc/asked || die "socket grant"
sock_phoenix svc grants revoke "$approved" >/dev/null
refused svc svc/asked GRANT_REVOKED
assert_contains "$(grants --all | grep "$grant")" revoked "the grant is not shown as revoked"
printf '%s' "$SVC2" | phoenix_admin agent set-token svc --token-stdin >/dev/null
assert_secret "$(svc_token "$SVC2")" "$DUMMY" "the new token"
resolves svc svc/app || die "socket read with a token again"
# Back on its token as the guide says: the same consumer, its settings changed.
consumer() { WANT="$DUMMY" PHOENIX_SOCKET="$(socket_path svc)" env "$@" "$PHOENIX" exec --env X=phoenix://svc/app -- sh -c 'test "$X" = "$WANT"' 2>"$RUN_DIR/err"; }
consumer -u PHOENIX_SERVER PHOENIX_AUTH=socket || die "the consumer on its socket"
PHOENIX_TOKEN="$SVC2" consumer -u PHOENIX_AUTH || die "the consumer back on its token"
assert_contains "$(phoenix_admin audit -n 1 -a svc)" "attested=no" "the consumer's read with its token"
phoenix_admin machine disallow box --socket svc >/dev/null
PHOENIX_TOKEN="$SVC2" consumer -u PHOENIX_AUTH || die "the consumer on its token after the disallow"
if consumer -u PHOENIX_SERVER PHOENIX_AUTH=socket; then die "the disallowed socket still reads"; fi
phoenix_admin machine allow box --socket svc --as svc >/dev/null
ok "a consumer moved off its token and back"

# --- A new key (T-E-8) ---
cp "$RUN_DIR/local/machine.json" "$RUN_DIR/old-machine.json"
code="$(machine_code box --again)"; ENROL_CODES+=("$code")
begin_enrol box "$code"
resolves app svc/app || die "the old key before confirm"
phoenix_admin machine confirm box "$ENROL_STRING" >/dev/null
wait "$ENROL_PID" || die "enroll --again"
CHILDREN=()
wait_socket app
resolves app svc/app || die "the new key"
old="$RUN_DIR/old"; mkdir -p "$old/state"; chmod 0700 "$old/state"
cp "$RUN_DIR/old-machine.json" "$old/machine.json"
cp "$RUN_DIR/local/state/sockets.json" "$old/state/sockets.json"
"$PHOENIX_LOCAL" run --strict-paths=false --machine-file "$old/machine.json" --state-dir "$old/state" >>"$RUN_DIR/keeper.log" 2>&1 &
old_pid=$!
CHILDREN+=("$old_pid")
for _ in $(seq 1 50); do [[ ! -S "$old/state/endpoints/app/phoenix.sock" ]] || break; sleep 0.1; done
out="$(env -u PHOENIX_SERVER PHOENIX_AUTH=socket PHOENIX_SOCKET="$old/state/endpoints/app/phoenix.sock" "$PHOENIX" whoami 2>&1 || true)"
kill "$old_pid"; wait "$old_pid" || true
CHILDREN=()
assert_contains "$out" "is not set up for this" "the old key"
ok "a replaced key is dead"

# --- Service and server down and up (T-E-3, T-E-4) ---
stop_keeper
rc=0; out="$(PHOENIX_SOCKET_WAIT=1 sock_phoenix app whoami 2>&1)" || rc=$?
assert_eq "$rc" 69 "service stopped"
assert_contains "$out" "Phoenix's local service isn't answering on this machine"
(sleep 2; exec "$PHOENIX_LOCAL" run "${LOCAL_FLAGS[@]}" --poll-interval 1h >>"$RUN_DIR/keeper.log" 2>&1) &
KEEPER_PID=$!
PHOENIX_SOCKET_WAIT=20 sock_phoenix app whoami >/dev/null || die "waiting for the service"
stop_server; keep_log 2
assert_contains "$(sock_phoenix app whoami 2>&1 || true)" "The Phoenix server can't be reached from this machine. Nothing was sent."
start_server
resolves app svc/app || die "after the server came back"
ok "down and up again"

# --- A refused socket cannot starve another (A-ST-4, A-DOS-1) ---
phoenix_admin machine disallow box --socket svc >/dev/null # the service does not know yet
refused svc svc/app "doesn't recognize this caller"
python3 - "$(socket_path svc)" <<'PY' &
import socket, sys, time
start = time.time()
for i in range(200):
    c = socket.socket(socket.AF_UNIX); c.connect(sys.argv[1])
    c.sendall(b'GET /v1/whoami HTTP/1.1\r\nHost: x\r\n\r\n')
    got = b''
    while chunk := c.recv(65536): got += chunk
    if b' 403 ' not in got.split(b'\r\n')[0] or b'NOT_RECOGNIZED' not in got: sys.exit(1)
    time.sleep(max(0, start + i * 0.022 - time.time()))
sys.exit(0 if time.time() - start < 5 else 1)
PY
flood=$!
CHILDREN+=("$flood")
sleep 1
start="$(date +%s%N)"
resolves other svc/other "$DUMMY2" || die "the other socket"
(( $(date +%s%N) - start < 2000000000 )) || die "the other socket was slow"
kill -0 "$flood" 2>/dev/null || die "the refused requests were over too soon to prove anything"
wait "$flood" || die "200 refused requests in 5 s"
CHILDREN=()
if grep -q RATE_LIMITED "$RUN_DIR/keeper.log" "$RUN_DIR/audit.log"; then die "the machine was slowed down"; fi

# --- Taken away (A-ST-1, A-ST-2) ---
phoenix_admin agent delete app >/dev/null
phoenix_admin agent create app --no-token --acl 'svc/*:read_value' >/dev/null
refused app svc/wide "is not set up for this"
assert_contains "$(phoenix_admin audit -n 500)" "(IDENTITY_CHANGED)" "the audit log"
phoenix_admin machine remove box >/dev/null
refused other svc/other "is not set up for this"
ok "a swapped identity and a removed machine are refused"

# --- Nothing secret in any log (A-CR-5) ---
key="$(jq -r .key "$RUN_DIR/local/machine.json")"; oldkey="$(jq -r .key "$RUN_DIR/old-machine.json")"
stop_keeper; stop_server; keep_log 3 # whatever they say at the end counts too
cat "$RUN_DIR/enroll.log" >>"$RUN_DIR/enroll-all.log"
logs=("$RUN_DIR"/{keeper,server-all,audit,enroll-all}.log)
for log in "${logs[@]}"; do [[ -s "$log" ]] || die "$(basename "$log") is missing"; done
# in_logs TEXT: 0 found, 1 not there; a log that cannot be read ends the run.
in_logs() { local rc=0; grep -qFf <(printf '%s\n' "$1") "${logs[@]}" || rc=$?; [[ $rc -le 1 ]] || die "a log cannot be read"; return "$rc"; }
for mark in kept-log-1 kept-log-2 kept-log-3; do in_logs "$mark" || die "a log is missing from the search"; done
assert_eq "$(grep -c '^Confirmation string: ' "$RUN_DIR/enroll-all.log")" 2 "enrolment logs"
for s in "$key" "$oldkey" "$DUMMY" "$DUMMY2" "$ADMIN_TOKEN" "$READER" "$SVC" "$SVC2" "$APPROVER" "${ENROL_CODES[@]}" "${ENROL_CODES[@]//-/}"; do
  if in_logs "$s"; then die "a secret is in a log"; fi
done
ok "Scenario 27 PASS"
