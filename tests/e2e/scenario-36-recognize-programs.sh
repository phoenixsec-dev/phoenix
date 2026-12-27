#!/usr/bin/env bash
# Recognizing a coding agent by its program, login and folder, with real logins.
#
# 1. In a container that is thrown away, without a network: the service and the
#    part that looks at processes, each under a login of its own, and the attacks
#    that must fail. Needs Docker and nothing else.
# 2. The real install: root and systemd, only on a machine that can be thrown away,
#      PHOENIX_E2E_ALLOW_ROOT=1 tests/e2e/run-all.sh --scenarios 36
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
scenario_start 36 recognize-programs
require_local
init_scenario 36

IMAGE="${PHOENIX_E2E_RECOGNIZE_IMAGE:-debian:12}" # needs unshare and mount
did=0
if docker version >/dev/null 2>&1; then
  (cd "$REPO_ROOT" && CGO_ENABLED=0 "$GO_BIN" test -c -o "$RUN_DIR/local.test" ./cmd/phoenix-local)
  chmod 0755 "$RUN_DIR" "$RUN_DIR/local.test"
  # SYS_PTRACE is for the looking part. Without Docker's own profiles an ordinary
  # login in there can make the private mount namespaces that two attacks need.
  # Ubuntu 23.10 and later also need sysctl kernel.apparmor_restrict_unprivileged_userns=0.
  out="$(docker run --rm --network none --cap-add SYS_PTRACE --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
    -e PHOENIX_E2E_ALLOW_ROOT=1 -v "$RUN_DIR/local.test:/local.test:ro" "$IMAGE" /local.test -test.v -test.run '^TestRecognizeAsRoot$' 2>&1)" ||
    { printf '%s\n' "$out" >&2; die "the attacks in a container"; }
  assert_contains "$out" "--- PASS: TestRecognizeAsRoot" "the attacks in a container"
  ok "real logins in a container: recognized, and every attack refused"
  did=1
fi

if [[ "$(id -u)" != 0 || "${PHOENIX_E2E_ALLOW_ROOT:-}" != 1 ]] || ! command -v systemctl >/dev/null; then
  [[ "$did" == 1 ]] || skip "needs Docker, or root and PHOENIX_E2E_ALLOW_ROOT=1 on a throwaway machine with systemd"
  warn "NOT RUN: the real install. It needs root, systemd and PHOENIX_E2E_ALLOW_ROOT=1 on a throwaway machine"
  ok "Scenario 36 PASS (container part only)"
  exit 0
fi

DEV=phx-e2e-dev EVE=phx-e2e-eve AGENT=/usr/local/bin/codex UNIT_NAME=phx-e2e-unit
DROP_IN=/etc/systemd/system/phoenix-local.service.d/e2e.conf
for path in /etc/phoenix-local /var/lib/phoenix-local /etc/systemd/system/phoenix-local.service /etc/systemd/system/phoenix-local.service.d /usr/local/bin/phoenix-local /usr/local/bin/phoenix "$AGENT" /run/phoenix "/etc/systemd/system/$UNIT_NAME.service"; do
  [[ ! -e "$path" && ! -L "$path" ]] || die "$path is already here; this scenario needs a machine without Phoenix"
done
for login in "$DEV" "$EVE" phoenix-local phoenix-local-look; do
  ! getent passwd "$login" >/dev/null || die "there is already a login $login"
done
cleanup_root() {
  local rc=$? u
  rm -f "$DROP_IN"
  rmdir "${DROP_IN%/*}" 2>/dev/null || true
  systemctl stop "$UNIT_NAME.service" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$UNIT_NAME.service"
  "$REPO_ROOT/scripts/install-local.sh" --uninstall >/dev/null 2>&1 || true
  rm -rf /var/lib/phoenix-local /usr/local/bin/phoenix "$AGENT"
  for u in "$DEV" "$EVE" phoenix-local phoenix-local-look; do userdel "$u" >/dev/null 2>&1 || true; done
  cleanup_scenario "$rc"
}
trap cleanup_root EXIT
enable_https
start_server
(cd "$REPO_ROOT" && CGO_ENABLED=0 "$GO_BIN" build -o /usr/local/bin/phoenix ./cmd/phoenix)
useradd --system --no-create-home --shell /usr/sbin/nologin "$DEV"
useradd --system --no-create-home --shell /usr/sbin/nologin "$EVE"
# The agent: a shell at a path on the list. It stays the parent of what it runs.
install -m 0755 "$(readlink -f /bin/bash)" "$AGENT"
WORK="$RUN_DIR/work"
mkdir -p "$WORK/app" "$WORK/other"
chmod 0755 "$RUN_DIR" "$WORK" "$WORK/app" "$WORK/other"
new_token | phoenix_admin set svc/one -d synthetic --value-stdin >/dev/null
phoenix_admin agent create coder --no-token --acl 'svc/*:read_value' >/dev/null
phoenix_admin agent create nightly --no-token --acl 'svc/*:read_value' >/dev/null

# Files of others in the folders it needs are neither taken over nor removed, also
# not ones that are called like its sockets.
refused() { # WHAT
  if "$REPO_ROOT/scripts/install-local.sh" "$PHOENIX_LOCAL" >/dev/null 2>&1; then die "installed in spite of $1"; fi
  [[ ! -e /etc/phoenix-local && ! -e /usr/local/bin/phoenix-local ]] && ! getent passwd phoenix-local >/dev/null && ! getent group phoenix-local >/dev/null || die "a refused install left something ($1)"
}
echo mine >"$RUN_DIR/theirs"
for file in /run/phoenix/other /run/phoenix/phoenix.sock /run/phoenix-local/other /run/phoenix-local/look.sock; do
  mkdir "${file%/*}"
  echo mine >"$file"
  refused "$file"
  "$REPO_ROOT/scripts/install-local.sh" --uninstall >/dev/null
  assert_eq "$(stat -c %u "$file") $(cat "$file")" "0 mine" "$file"
  ln -sf "$RUN_DIR/theirs" "$file"
  refused "the link $file"
  "$REPO_ROOT/scripts/install-local.sh" --uninstall >/dev/null
  [[ -L "$file" ]] || die "the uninstall removed the link $file"
  rm -r "${file%/*}"
done
# A permanent login of that name, also with a number systemd might have picked.
useradd --system --uid 62000 --no-create-home --shell /usr/sbin/nologin phoenix-local-look
refused "a login named phoenix-local-look"
userdel phoenix-local-look
"$REPO_ROOT/scripts/install-local.sh" "$PHOENIX_LOCAL" >/dev/null
code="$(machine_code box)"
printf '%s' "$code" | phoenix-local enroll --server "$HTTPS_URL" --ca "$HTTPS_CA" --code-stdin >"$RUN_DIR/enroll.log" 2>&1 &
pid=$!; string=""
CHILDREN+=("$pid")
for _ in $(seq 1 100); do
  string="$(sed -n 's/^Confirmation string: //p' "$RUN_DIR/enroll.log")"
  [[ -z "$string" ]] || break
  sleep 0.1
done
[[ -n "$string" ]] || { cat "$RUN_DIR/enroll.log" >&2; die "enroll"; }
phoenix_admin machine confirm box "$string" >/dev/null
wait "$pid" || { tail -5 "$RUN_DIR/enroll.log" >&2; die "enroll"; }
CHILDREN=()

doctor="$(phoenix-local doctor)" || die "doctor: $doctor"
[[ "$doctor" != *"off: recognizing programs"* ]] || { printf '%s\n' "$doctor" >&2; die "recognizing programs is off on this machine"; }
assert_contains "$doctor" "ok: recognizing programs: the part that looks at processes can look"
[[ ! -e /run/phoenix/phoenix.sock ]] || die "a common socket without a rule"
ok "installed; doctor says that programs can be recognized"

phoenix_admin machine recognize box --login "$DEV" --program codex --folder "$WORK/app" --as coder >"$RUN_DIR/rule.log"
assert_contains "$(cat "$RUN_DIR/rule.log")" "a name tag, not a wall" "what a rule is worth"
phoenix_admin machine recognize box --login "$EVE" --unit "$UNIT_NAME.service" --as nightly >/dev/null
systemctl reload phoenix-local
for _ in $(seq 1 100); do [[ ! -S /run/phoenix/phoenix.sock ]] || break; sleep 0.1; done
[[ -S /run/phoenix/phoenix.sock ]] || die "no common socket"

# whoami_as LOGIN FOLDER [PROGRAM]: what Phoenix says to a phoenix whoami run by it.
whoami_as() {
  runuser -u "$1" -- env -C "$2" -i PATH=/usr/bin:/bin PHOENIX_SOCKET_WAIT=0 "${3:-$AGENT}" -c '/usr/local/bin/phoenix whoami; exit $?' 2>&1 || true
}
assert_contains "$(whoami_as "$DEV" "$WORK/app")" "identity:  coder" "the agent in its folder"
assert_contains "$(whoami_as "$DEV" "$WORK/other")" "doesn't recognize" "another folder"
assert_contains "$(whoami_as "$EVE" "$WORK/app")" "doesn't recognize" "another login"
assert_contains "$(whoami_as "$DEV" "$WORK/app" /bin/bash)" "doesn't recognize" "no agent"
ok "an agent is recognized by login, program and folder, with no token"

# A hardened unit runs in a mount namespace of its own: the unit's name counts.
cat >"/etc/systemd/system/$UNIT_NAME.service" <<UNIT
[Service]
Type=oneshot
User=$EVE
ProtectSystem=strict
PrivateTmp=yes
ExecStart=/usr/local/bin/phoenix exec --env X=phoenix://svc/one -- /bin/true
UNIT
systemctl daemon-reload
systemctl start "$UNIT_NAME.service" || die "the unit is not recognized"
ok "a systemd unit is recognized by its name"

# The part with the permission: nobody but the service gets through to it.
for login in "$DEV" "$EVE"; do
  if runuser -u "$login" -- test -w /run/phoenix-local/look.sock; then die "$login can use the looking part's socket"; fi
done
look="$(systemctl show -p MainPID --value phoenix-local-look)"
[[ "$look" != 0 ]] || die "the looking part does not run"
assert_eq "$(sed -n 's/^CapEff:\t//p' "/proc/$look/status")" 0000000000080000 "its permissions"
assert_eq "$(sed -n 's/^Seccomp:\t//p' "/proc/$look/status")" 2 "its system call filter"
[[ "$(stat -c %u "/proc/$look")" != 0 ]] || die "the looking part runs as root"
assert_eq "$(sed -n 's/^CapEff:\t//p' "/proc/$(systemctl show -p MainPID --value phoenix-local)/status")" 0000000000000000 "the service's permissions"

# An update, while both parts run.
"$REPO_ROOT/scripts/install-local.sh" "$PHOENIX_LOCAL" >/dev/null || die "the installer cannot be run again"
for _ in $(seq 1 100); do [[ "$(whoami_as "$DEV" "$WORK/app")" != *"identity:  coder"* ]] || break; sleep 0.1; done
assert_contains "$(whoami_as "$DEV" "$WORK/app")" "identity:  coder" "after an update"
[[ "$(systemctl show -p MainPID --value phoenix-local-look)" != "$look" ]] || die "the update left the old looking part running"
ok "updated in place"

# doctor says what the running service finds, not what root's own view would.
agree() { # ok | off
  local doctor said
  doctor="$(phoenix-local doctor)" || die "doctor fails instead of saying what is off: $doctor"
  said="$(whoami_as "$DEV" "$WORK/app")"
  if [[ "$1" == ok ]]; then
    [[ "$doctor" != *"off: recognizing programs"* ]] || die "doctor: $doctor"
    assert_contains "$said" "identity:  coder" "$2"
  else
    assert_contains "$doctor" "off: recognizing programs: $3" "$2"
    assert_contains "$said" "can't recognize programs right now" "$2"
  fi
}
restarted() { systemctl daemon-reload; systemctl restart phoenix-local; sleep 2; }
mkdir "${DROP_IN%/*}"
printf '[Service]\nProtectProc=invisible\n' >"$DROP_IN"
restarted
agree off "processes hidden from the service" "it does not work that other logins' processes can be followed: process 1 cannot be seen; is /proc mounted with hidepid?"
rm "$DROP_IN"
rmdir "${DROP_IN%/*}"
restarted
agree ok "not hidden any more"
mv /run/phoenix /run/phoenix-away
assert_contains "$(phoenix-local doctor)" "off: recognizing programs: lstat /run/phoenix" "the common socket's folder is gone"
mv /run/phoenix-away /run/phoenix
agree ok "the folder is back"
ok "doctor and the service agree on what is off, and why"

# Without it, recognizing is off with a reason, and comes back by itself.
systemctl stop phoenix-local-look.socket phoenix-local-look.service
assert_contains "$(whoami_as "$DEV" "$WORK/app")" "can't recognize programs right now" "without the looking part"
assert_contains "$(phoenix-local doctor)" "off: recognizing programs"
systemctl start phoenix-local-look.socket
systemctl reload phoenix-local
sleep 2
assert_contains "$(whoami_as "$DEV" "$WORK/app")" "identity:  coder" "after it came back"
echo mine >/run/phoenix/other
"$REPO_ROOT/scripts/install-local.sh" --uninstall >/dev/null
assert_eq "$(ls /run/phoenix)" other "what the uninstall left of somebody else's"
rm -r /run/phoenix
[[ ! -e /run/phoenix && ! -e /run/phoenix-local && ! -e /etc/systemd/system/phoenix-local-look.socket ]] || die "the uninstall left something"
ok "Scenario 36 PASS"
