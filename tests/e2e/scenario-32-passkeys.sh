#!/usr/bin/env bash
# Passkeys on the dashboard, server side, on a fresh --init install with
# passkey_origin at http://localhost: before the first passkey nothing changes;
# the first one needs the one-time code from phoenix-server --passkey-code
# (made, logged and pinged; wrong and used codes refused); then showing a value
# needs a tap tied to it; the password fallback works, is audited and pinged;
# the Settings switch turns it off; a restart keeps all of it. A software
# passkey (fixtures/softpasskey) stands in for the phone.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
scenario_start 32 passkeys
port="$(free_port)"
init_scenario 32 "$port"
password="$(password_from_init "$RUN_DIR/init.out")"
DASH="http://localhost:$port" # passkeys need a host name, never an IP address
KEY="$RUN_DIR/softpasskey.json"
(cd "$REPO_ROOT" && "$GO_BIN" build -o "$RUN_DIR/softpasskey" ./tests/e2e/fixtures/softpasskey)
soft() { "$RUN_DIR/softpasskey" "$@"; }

# A stand-in for the notification service: it writes each ping to pings.log.
notify_port="$(free_port)"
python3 - "$notify_port" "$RUN_DIR/pings.log" >/dev/null 2>&1 <<'PY' &
import http.server, sys
port, out = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0))).decode()
        with open(out, 'a') as f:
            f.write(self.headers.get('Title', '') + ' | ' + body.replace('\n', ' ') + '\n')
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()
PY
NOTIFY_PID=$!
trap 'kill "$NOTIFY_PID" 2>/dev/null || true; cleanup_scenario' EXIT INT TERM
touch "$RUN_DIR/pings.log"

ORIGIN="$DASH" NOTIFY="http://127.0.0.1:$notify_port/topic" config_patch '
import os
d["dashboard"]["passkey_origin"] = os.environ["ORIGIN"]
d["dashboard"]["reveal"] = True
d["access_requests"]["notify_url"] = os.environ["NOTIFY"]
'
start_server
printf %s synthetic-passkey-value | phoenix_admin set shop/petstore --value-stdin -d "Synthetic" >/dev/null

jar="$RUN_DIR/jar"
dashboard_login "$DASH" "$password" "$jar" || die "dashboard login"
csrf="$(curl -sS -b "$jar" "$DASH/dashboard/passkeys" | grep -o 'data-csrf="[0-9a-f]*"' | head -1 | sed 's/.*="//; s/"//')"
[[ -n "$csrf" ]] || die "no form token on the Passkeys page"
# post PATH FIELDS...: a dashboard POST; prints the body, then the status on its own line.
post() {
  local path="$1"; shift
  local -a args=()
  for f in "$@"; do args+=(--data-urlencode "$f"); done
  curl -sS --no-location -b "$jar" -w '\n%{http_code}' --data-urlencode "_csrf=$csrf" "${args[@]}" "$DASH$path"
}
status() { tail -n1 <<<"$1"; }
body() { sed '$d' <<<"$1"; }
# json_fields JSON: an object's fields as name=value lines, for post.
json_fields() { jq -r 'to_entries[] | "\(.key)=\(.value)"' <<<"$1"; }
audit_has() { jq -e -s "$1" "$RUN_DIR/audit.log" >/dev/null || die "audit log: $2"; }
show_value() { post /dashboard/secrets/value path=shop/petstore use=show "$@"; }

# 1. Before the first passkey nothing changes, and the first one needs the code.
out="$(show_value)"
assert_eq "$(status "$out")" 200 "show with the password before passkeys"
assert_secret "$(body "$out" | jq -r .value)" synthetic-passkey-value "value before passkeys"
out="$(post /dashboard/passkeys/options)"
assert_eq "$(status "$out")" 403 "a first passkey without the code"
assert_contains "$out" "one-time code" "the refusal names the code"

# 2. The one-time code: made by the server's own account, only its hash on disk.
code_out="$("$PHOENIX_SERVER_BIN" --passkey-code --config "$RUN_DIR/config.json")"
code="$(sed -n 's/^One-time code: //p' <<<"$code_out")"
[[ "$code" =~ ^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$ ]] || die "no code printed"
code_file="$RUN_DIR/dashboard-passkey-code.json"
assert_eq "$(stat -c %a "$code_file")" 600 "code file mode"
assert_not_contains "$(cat "$code_file")" "${code//-/}" "the code file holds the code"
if [[ "$(id -u)" == 0 ]] && id nobody >/dev/null 2>&1; then
  chmod 755 "$RUN_DIR" "$BIN_DIR" 2>/dev/null || true
  if runuser -u nobody -- "$PHOENIX_SERVER_BIN" --passkey-code --config "$RUN_DIR/config.json" >/dev/null 2>"$RUN_DIR/nobody.err"; then
    die "another account made a code"
  fi
  chmod 700 "$RUN_DIR"
else
  log "not root: another account's refusal is covered by the unit test (TestWhoMayMakeAPasskeyCode)"
fi
out="$(post /dashboard/passkeys/options code=AAAA-BBBB-CCCC)"
assert_eq "$(status "$out")" 403 "a wrong code"
audit_has 'any(.[]; .action=="dashboard.passkey_code" and .status=="denied" and .reason=="wrong")' "wrong code not logged"
for i in $(seq 1 40); do
  grep -q "one-time code for adding a passkey was made" "$RUN_DIR/pings.log" && break
  sleep 0.5
done
grep -q "one-time code for adding a passkey was made" "$RUN_DIR/pings.log" || die "no ping for the new code"
audit_has 'any(.[]; .action=="dashboard.passkey_code" and .path=="made")' "the new code not logged"

# 3. Add the first passkey with the code; the code is then used up.
out="$(post /dashboard/passkeys/options "code=$code")"
assert_eq "$(status "$out")" 200 "options with the code"
answer="$(soft create "$KEY" localhost "$DASH" "$(body "$out" | jq -r .challenge)")"
mapfile -t fields < <(json_fields "$answer")
out="$(post /dashboard/passkeys/add name=E2E-phone "code=$code" "${fields[@]}")"
assert_eq "$(status "$out")" 200 "add with the code"
[[ ! -e "$code_file" ]] || die "the used code is still there"
assert_contains "$(cat "$RUN_DIR/dashboard-settings.json")" passkeys_required "passkeys_required saved"
audit_has 'any(.[]; .action=="dashboard.passkey_add" and .status=="allowed" and .metadata["dashboard.auth"]=="one_time_code")' "add not logged"
audit_has 'any(.[]; .action=="dashboard.passkey_code" and .path=="used")' "code use not logged"
out="$(post /dashboard/passkeys/options "code=$code")"
assert_eq "$(status "$out")" 403 "the code twice"

# 4. Now a value needs a tap tied to it.
out="$(show_value)"
assert_eq "$(status "$out")" 401 "show without a tap"
assert_contains "$out" '"passkey":true' "the page is asked for a tap"
tap() { # tap PATH FIELDS...: answer the tap the action asks for
  local path="$1"; shift
  local o
  o="$(post "$path" "$@" pk_options=1)"
  [[ "$(status "$o")" == 200 ]] || die "tap options for $path: $o"
  json_fields "$(soft get "$KEY" "$(body "$o" | jq -r .challenge)" pk_)"
}
mapfile -t fields < <(tap /dashboard/secrets/value path=shop/petstore use=show)
out="$(show_value "${fields[@]}")"
assert_eq "$(status "$out")" 200 "show with a tap"
assert_secret "$(body "$out" | jq -r .value)" synthetic-passkey-value "value after a tap"
out="$(show_value "${fields[@]}")"
assert_eq "$(status "$out")" 403 "the same tap twice"
audit_has 'any(.[]; .action=="dashboard.passkey" and .status=="allowed" and .metadata["dashboard.action"]=="secret.show")' "tap not logged"
audit_has 'any(.[]; .action=="read_value" and .metadata["dashboard.auth"]=="passkey")' "read_value lacks dashboard.auth"

# 5. The password fallback: works, says so, pings.
out="$(show_value pk_password=1)"
assert_eq "$(status "$out")" 200 "the password instead of a passkey"
audit_has 'any(.[]; .action=="dashboard.passkey_fallback" and .status=="allowed")' "fallback not logged"
audit_has 'any(.[]; .action=="read_value" and .metadata["dashboard.auth"]=="password_fallback")' "read_value does not say fallback"
for i in $(seq 1 20); do grep -q "with the password, not a passkey" "$RUN_DIR/pings.log" && break; sleep 0.25; done
grep -q "with the password, not a passkey" "$RUN_DIR/pings.log" || die "no ping for the fallback"

# 6. The Settings switch turns the fallback off, with a tap.
mapfile -t fields < <(tap /dashboard/settings/switch switch=passkey_fallback to=off)
out="$(post /dashboard/settings/switch switch=passkey_fallback to=off "${fields[@]}")"
assert_eq "$(status "$out")" 200 "switch the fallback off"
out="$(show_value pk_password=1)"
assert_eq "$(status "$out")" 403 "the fallback while switched off"
audit_has 'any(.[]; .action=="dashboard.passkey_fallback" and .status=="denied" and .reason=="fallback_off")' "refused fallback not logged"
audit_has 'any(.[]; .action=="settings.change" and .path=="passkey_fallback" and .metadata["dashboard.auth"]=="passkey")' "switch not logged with its tap"

# 7. A restart keeps the passkey, the switch and the tap rule.
stop_server
start_server
dashboard_login "$DASH" "$password" "$jar" || die "dashboard login after restart"
csrf="$(curl -sS -b "$jar" "$DASH/dashboard/passkeys" | grep -o 'data-csrf="[0-9a-f]*"' | head -1 | sed 's/.*="//; s/"//')"
assert_eq "$(status "$(show_value)")" 401 "a tap is still needed after a restart"
assert_eq "$(status "$(show_value pk_password=1)")" 403 "the fallback is still off after a restart"
mapfile -t fields < <(tap /dashboard/secrets/value path=shop/petstore use=show)
assert_eq "$(status "$(show_value "${fields[@]}")")" 200 "the passkey works after a restart"
assert_not_contains "$(cat "$RUN_DIR/server.log" "$RUN_DIR/audit.log" "$RUN_DIR/pings.log")" synthetic-passkey-value "a value in a log"
ok "Scenario 32 passed"
