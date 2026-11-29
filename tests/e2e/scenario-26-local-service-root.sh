#!/usr/bin/env bash
# The real install of the local service: root, systemd, real folders and logins.
# Only for a machine that can be thrown away. Run it there, as root, with
#   PHOENIX_E2E_ALLOW_ROOT=1 tests/e2e/run-all.sh --scenarios 26
# The Docker parts are left out where there is no Docker.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
scenario_start 26 local-service-root
[[ "$(id -u)" == 0 && "${PHOENIX_E2E_ALLOW_ROOT:-}" == 1 ]] || skip "needs root and PHOENIX_E2E_ALLOW_ROOT=1 on a throwaway machine"
require_local
require_cmd systemctl
require_cmd runuser
require_cmd nsenter
SETTINGS=/etc/phoenix-local STATE=/var/lib/phoenix-local
for path in "$SETTINGS" "$STATE" /etc/systemd/system/phoenix-local.service /usr/local/bin/phoenix-local /usr/local/bin/phoenix; do
  [[ ! -e "$path" && ! -L "$path" ]] || die "$path is already here; this scenario needs a machine without Phoenix"
done
LOGIN_A=phx-e2e-a LOGIN_B=phx-e2e-b CONTAINER="phoenix-e2e-26-$$"
UNITS=(phx-e2e-once phx-e2e-hold1 phx-e2e-hold2)
for login in "$LOGIN_A" "$LOGIN_B" phoenix-local; do
  ! getent passwd "$login" >/dev/null || die "there is already a login $login"
  ! getent group "$login" >/dev/null || die "there is already a group $login"
done
for u in "${UNITS[@]}" phoenix-local; do
  [[ ! -e "/etc/systemd/system/$u.service" && ! -L "/etc/systemd/system/$u.service" ]] || die "there is already a unit $u"
  ! systemctl cat "$u.service" >/dev/null 2>&1 || die "there is already a unit $u"
done
IMAGE="${PHOENIX_E2E_IMAGE:-alpine:3.21}"
TMPDIR=/tmp
init_scenario 26
# Nothing of these was here when this began, so all of it is this run's.
cleanup_root() {
  local rc=$? u
  docker rm -f "$CONTAINER" "$CONTAINER-same" >/dev/null 2>&1 || true
  for u in "${UNITS[@]}"; do systemctl stop "$u.service" >/dev/null 2>&1 || true; rm -f "/etc/systemd/system/$u.service"; done
  "$REPO_ROOT/scripts/install-local.sh" --uninstall >/dev/null 2>&1 || true
  rm -rf /var/lib/phoenix-local /usr/local/bin/phoenix
  for u in "$LOGIN_A" "$LOGIN_B" phoenix-local; do userdel "$u" >/dev/null 2>&1 || true; done
  cleanup_scenario "$rc"
}
trap cleanup_root EXIT
enable_https
start_server
(cd "$REPO_ROOT" && CGO_ENABLED=0 "$GO_BIN" build -o /usr/local/bin/phoenix ./cmd/phoenix)
chmod 0755 /usr/local/bin/phoenix
useradd --system --no-create-home --shell /usr/sbin/nologin "$LOGIN_A"
useradd --system --no-create-home --shell /usr/sbin/nologin "$LOGIN_B"
DUMMY="$(new_token)"
printf 'WANT=%s\n' "$DUMMY" >"$RUN_DIR/want.env"
chmod 0600 "$RUN_DIR/want.env"
printf '%s' "$DUMMY" | phoenix_admin set svc/one -d synthetic --value-stdin >/dev/null
phoenix_admin agent create app --no-token --acl 'svc/*:read_value' >/dev/null

# --- Install and enrol (T-E-14) ---
"$REPO_ROOT/scripts/install-local.sh" "$PHOENIX_LOCAL" >/dev/null
systemctl is-active --quiet phoenix-local || die "the service is not active"
assert_eq "$(stat -c '%U %a' "$STATE")" "phoenix-local 700" "$STATE"
assert_eq "$(stat -c '%U %a' "$SETTINGS")" "root 755" "$SETTINGS"
assert_contains "$(phoenix-local status)" "enrolled:  no"
phoenix-local doctor >/dev/null || die "doctor before enrolment"
code="$(machine_code box)"
printf '%s' "$code" | phoenix-local enroll --server "$HTTPS_URL" --ca "$HTTPS_CA" --code-stdin >"$RUN_DIR/enroll.log" 2>&1 &
pid=$!; string=""
CHILDREN+=("$pid")
for _ in $(seq 1 100); do
  string="$(sed -n 's/^Confirmation string: //p' "$RUN_DIR/enroll.log")"
  [[ -z "$string" ]] || break
  sleep 0.1
done
phoenix_admin machine confirm box "$string" >/dev/null
wait "$pid" || { tail -5 "$RUN_DIR/enroll.log" >&2; die "enroll"; }
CHILDREN=()
assert_eq "$(stat -c '%U:%G %a' "$SETTINGS/machine.json")" "root:phoenix-local 640" machine.json
phoenix-local doctor >/dev/null || die "doctor after enrolment"
# allow SOCKET: allowed and answering.
allow() {
  phoenix_admin machine allow box --socket "$1" --as app >/dev/null
  systemctl reload phoenix-local
  local i
  for i in $(seq 1 50); do
    [[ "$(phoenix-local status)" != *"socket $1: ok"* ]] || return 0
    sleep 0.2
  done
  die "socket $1 is not ok"
}
ok "installed and enrolled"

# --- A unit with its own login (T-E-15) ---
unit() { # NAME SOCKET COMMAND TYPE
  cat >"/etc/systemd/system/$1.service" <<UNIT
[Service]
Type=$4
User=$LOGIN_B
Environment=PHOENIX_AUTH=socket
EnvironmentFile=$RUN_DIR/want.env
BindReadOnlyPaths=$STATE/endpoints/$2:/run/phoenix
ExecStart=$3
UNIT
  systemctl daemon-reload
}
unit phx-e2e-once app "/usr/local/bin/phoenix exec --env X=phoenix://svc/one -- /bin/sh -c 'test \"\$\$X\" = \"\$\$WANT\"'" oneshot
if systemctl start phx-e2e-once.service 2>/dev/null; then die "the unit started before its socket was allowed"; fi
assert_eq "$(systemctl show -p ExecMainStatus --value phx-e2e-once)" 226 "why the unit did not start (226 is the missing folder)"
systemctl reset-failed phx-e2e-once.service
allow app
systemctl start phx-e2e-once.service || die "the unit"
ok "a unit uses its socket"

# --- What other logins cannot do (A-ID-5, A-ID-8) ---
denied() { # LOGIN WHAT COMMAND...
  local login="$1" what="$2" out; shift 2
  if out="$(runuser -u "$login" -- env LC_ALL=C "$@" 2>&1)"; then die "$login could $what"; fi
  assert_contains "$out" "ermission denied" "$login, $what: not refused for its rights"
}
denied "$LOGIN_A" "use the socket" env PHOENIX_AUTH=socket PHOENIX_SOCKET="$STATE/endpoints/app/phoenix.sock" phoenix whoami
denied "$LOGIN_A" "list the sockets" ls "$STATE/endpoints"
denied "$LOGIN_A" "read the key" cat "$SETTINGS/machine.json"
denied "$LOGIN_A" "write the settings" touch "$SETTINGS/x"
denied phoenix-local "change its key" sh -c ': >>/etc/phoenix-local/machine.json'
denied phoenix-local "change its program" sh -c ': >>/usr/local/bin/phoenix-local'
denied phoenix-local "add a file to the settings" touch "$SETTINGS/x"
ok "other logins are kept out"

# --- Two units that share a login are not separated (A-LIM-9, probe X2) ---
allow b
unit phx-e2e-hold1 app "/bin/sleep 600" simple
unit phx-e2e-hold2 b "/bin/sleep 600" simple
systemctl start phx-e2e-hold1.service phx-e2e-hold2.service
pid1="$(systemctl show -p MainPID --value phx-e2e-hold1)"; pid2="$(systemctl show -p MainPID --value phx-e2e-hold2)"
out="$(nsenter -t "$pid1" -m -- runuser -u "$LOGIN_B" -- env PHOENIX_AUTH=socket PHOENIX_SOCKET="/proc/$pid2/root/run/phoenix/phoenix.sock" /usr/local/bin/phoenix whoami)"
assert_contains "$out" "socket:    b" "the same login through /proc"
ok "units that share a login reach each other's sockets, as the docs say"

# --- A container (T-E-16, A-LIM-8 and probe X1) ---
if docker version >/dev/null 2>&1; then
  run=(docker run -d --network none -e PHOENIX_AUTH=socket --mount "type=bind,source=$STATE/endpoints/app,target=/run/phoenix,readonly"
    --mount type=bind,source=/usr/local/bin/phoenix,target=/usr/local/bin/phoenix,readonly)
  "${run[@]}" --name "$CONTAINER" "$IMAGE" sleep 600 >/dev/null
  inode="$(stat -c %i "$STATE/endpoints/app")"
  systemctl restart phoenix-local
  assert_eq "$(stat -c %i "$STATE/endpoints/app")" "$inode" "the folder was replaced"
  docker exec "$CONTAINER" phoenix whoami >/dev/null || die "after a restart of the service"
  "${run[@]}" --name "$CONTAINER-same" --user "$(id -u "$LOGIN_A"):$(id -g "$LOGIN_A")" "$IMAGE" sleep 600 >/dev/null
  sock() { printf '/proc/%s/root/run/phoenix/phoenix.sock' "$(docker inspect -f '{{.State.Pid}}' "$1")"; }
  out="$(runuser -u "$LOGIN_A" -- env PHOENIX_AUTH=socket PHOENIX_SOCKET="$(sock "$CONTAINER-same")" phoenix whoami)"
  assert_contains "$out" "socket:    app" "the same number through /proc"
  denied "$LOGIN_A" "reach another number's container" env PHOENIX_AUTH=socket PHOENIX_SOCKET="$(sock "$CONTAINER")" phoenix whoami
  ok "containers: restart, and /proc by number"
else
  skip "everything else passed, but T-E-16 and A-LIM-8 need Docker"
fi
ok "Scenario 26 PASS"
