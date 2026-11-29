#!/usr/bin/env bash
# The recommended single-machine install, for real: scripts/install-server.sh
# as root with systemd. It installs the previous release from a local release
# folder (PHOENIX_BASE_URL), upgrades to this build, uninstalls and purges.
# Only for a machine that can be thrown away (a CI runner, a VM). Run it there,
# as root, with
#   PHOENIX_E2E_ALLOW_ROOT=1 tests/e2e/run-all.sh --scenarios 31
# It needs port 9090 free and no Phoenix installed. A real reboot is not part of
# it: it checks the service is enabled, and survives a restart and a crash.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
scenario_start 31 single-machine-install
[[ "$(id -u)" == 0 && "${PHOENIX_E2E_ALLOW_ROOT:-}" == 1 ]] || skip "needs root and PHOENIX_E2E_ALLOW_ROOT=1 on a throwaway machine"
[[ "$(uname -s)" == Linux ]] || skip "the installer is for Linux"
for cmd in systemctl runuser script useradd git tar sha256sum curl jq python3 cmp ss timeout flock; do require_cmd "$cmd"; done
[[ -d /run/systemd/system ]] || skip "systemd is not running"

INSTALLER="$REPO_ROOT/scripts/install-server.sh"
CONFIG=/etc/phoenix/config.json DATA=/var/lib/phoenix URL=http://127.0.0.1:9090
PLAIN=phx-e2e-plain DOCKERISH=phx-e2e-docker SUDOER=phx-e2e-sudo SUDOERS=/etc/sudoers.d/phx-e2e-31
for path in /etc/phoenix "$DATA" /etc/systemd/system/phoenix.service /usr/local/bin/phoenix /usr/local/bin/phoenix-server "$SUDOERS"; do
  [[ ! -e "$path" && ! -L "$path" ]] || die "$path is already here; this scenario needs a machine without Phoenix"
done
for login in phoenix "$PLAIN" "$DOCKERISH" "$SUDOER"; do
  ! getent passwd "$login" >/dev/null || die "there is already a login $login"
done
! getent group phoenix >/dev/null || die "there is already a group phoenix"
! curl -s -o /dev/null --max-time 2 "$URL/" || die "something already answers on 127.0.0.1:9090"

# previous_release prints the newest final release tag that is not this tree.
previous_release() {
  local current tag
  current="v$(sed -n 's/^var Version = "\(.*\)"$/\1/p' "$REPO_ROOT/internal/version/version.go")"
  for tag in $(git -C "$REPO_ROOT" tag --list 'v[0-9]*' --sort=-v:refname); do
    [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    [[ "$(printf '%s\n%s\n' "$tag" "$current" | sort -V | tail -1)" == "$current" ]] || continue
    [[ "$(git -C "$REPO_ROOT" rev-parse "$tag^{tree}")" != "$(git -C "$REPO_ROOT" rev-parse 'HEAD^{tree}')" ]] || continue
    echo "$tag"; return
  done
}
PREV="${E2E_PREV_REF:-$(previous_release)}"
[[ -n "$PREV" ]] || skip "no release tag in this clone (a shallow clone has none: git fetch --tags)"
NEW=v0.0.0-e2e

build_current
RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/phoenix-e2e-s31.XXXXXX")"
MADE_DOCKER_GROUP=""
cleanup_root() {
  local rc=$? u
  umount "$DATA/e2e-mount" >/dev/null 2>&1 || true # the purge test's, if it stopped there
  if [[ -e /etc/systemd/system/phoenix.service ]]; then systemctl disable --now phoenix.service >/dev/null 2>&1 || true; fi
  rm -rf /etc/systemd/system/phoenix.service /usr/local/bin/phoenix /usr/local/bin/phoenix-server /usr/local/bin/phoenix-server.new /usr/local/bin/phoenix.new /etc/phoenix "$DATA" "$SUDOERS"
  systemctl daemon-reload >/dev/null 2>&1 || true
  for u in "$PLAIN" "$DOCKERISH" "$SUDOER" phoenix; do userdel "$u" >/dev/null 2>&1 || true; done
  groupdel phoenix >/dev/null 2>&1 || true
  [[ -z "$MADE_DOCKER_GROUP" ]] || groupdel docker >/dev/null 2>&1 || true
  cleanup_scenario "$rc"
}
trap cleanup_root EXIT INT TERM

# --- A release folder like GitHub's: the previous release and this build ---
case "$(uname -m)" in x86_64 | amd64) ARCH=amd64 ;; aarch64 | arm64) ARCH=arm64 ;; *) skip "no build for $(uname -m)" ;; esac
mkdir -p "$RUN_DIR/release" "$RUN_DIR/old-src" "$RUN_DIR/old" "$RUN_DIR/new"
git -C "$REPO_ROOT" archive "$PREV" | tar -x -C "$RUN_DIR/old-src"
(cd "$RUN_DIR/old-src" && CGO_ENABLED=0 "$GO_BIN" build -o "$RUN_DIR/old/" ./cmd/phoenix ./cmd/phoenix-server)
(cd "$REPO_ROOT" && CGO_ENABLED=0 "$GO_BIN" build -o "$RUN_DIR/new/" ./cmd/phoenix ./cmd/phoenix-server)
# A broken release: it passes --version and --check-config, then cannot serve.
BAD=v0.0.0-e2e-bad
mkdir -p "$RUN_DIR/bad"
printf '#!/bin/sh\ncase "$*" in *--version*) echo "phoenix-server 0.0.0-bad" ;; *--check-config*) exit 0 ;; *) exit 1 ;; esac\n' >"$RUN_DIR/bad/phoenix-server"
printf '#!/bin/sh\necho "phoenix 0.0.0-bad"\n' >"$RUN_DIR/bad/phoenix" # unlike the real CLI, so a restore shows
chmod 0755 "$RUN_DIR/bad/phoenix-server" "$RUN_DIR/bad/phoenix"
for v in old new bad; do
  case "$v" in old) tag="$PREV" ;; new) tag="$NEW" ;; bad) tag="$BAD" ;; esac
  mkdir -p "$RUN_DIR/$v/scripts"; cp "$INSTALLER" "$RUN_DIR/$v/scripts/"
  tar -czf "$RUN_DIR/release/phoenix_${tag#v}_linux_$ARCH.tar.gz" -C "$RUN_DIR/$v" phoenix phoenix-server scripts
done
(cd "$RUN_DIR/release" && sha256sum ./*.tar.gz | sed 's# \./# #' >checksums.txt)
export PHOENIX_BASE_URL="file://$RUN_DIR/release"
export PHOENIX_SERVER="$URL" # never an address inherited from the caller

# installer VERSION [ARGS]: runs it as a script would, without a terminal.
installer() { local v="$1"; shift; PHOENIX_VERSION="$v" "$INSTALLER" "$@" </dev/null; }
# redact: the installer's output without the admin token and dashboard password.
# The password reaches awk through its environment, not its arguments.
redact() {
  DASH="$DASH" awk '/ADMIN TOKEN|DASHBOARD PASSWORD/ {print; getline; print "<hidden>"; next}
    {gsub(ENVIRON["DASH"], "<password>"); print}'
}
# first_install VERSION: a first install at a terminal, the person typing the
# dashboard password; sets OUT and ADMIN_TOKEN.
first_install() {
  local cmd
  cmd="$(printf 'PHOENIX_VERSION=%q PHOENIX_BASE_URL=%q %q' "$1" "$PHOENIX_BASE_URL" "$INSTALLER")"
  OUT="$(printf '%s\n%s\n\n' "$DASH" "$DASH" | script -qec "$cmd" /dev/null | tr -d '\r')" || { redact <<<"$OUT" >&2; die "install $1"; }
  ADMIN_TOKEN="$(token_from_init <(printf '%s\n' "$OUT"))"
  [[ -n "$ADMIN_TOKEN" ]] || { redact <<<"$OUT" >&2; die "no admin token on the terminal"; }
}
# health: the server answers. Quiet: loops call it while it is still starting.
health() { curl -fs --max-time 2 -o /dev/null "$URL/v1/health"; }
admin() { PHOENIX_TOKEN="$ADMIN_TOKEN" /usr/local/bin/phoenix "$@"; }
main_pid() { systemctl show -p MainPID --value phoenix; }

DASH="$(new_token)" # the dashboard password the person types, new each run

# --- A first install needs a person at a terminal ---
if out="$(installer "$PREV" 2>&1)"; then die "a first install ran without a terminal"; fi
assert_contains "$out" "run it yourself in a terminal"
[[ ! -e /etc/phoenix && ! -e "$DATA" ]] || die "the refused install left folders"
ok "a first install without a terminal is refused, and leaves nothing"

# --- Install the previous release; the person types the dashboard password ---
first_install "$PREV"; out="$OUT"
assert_contains "$out" "installed and running as the phoenix service"
assert_contains "$out" "Next, yourself"
assert_not_contains "$out" "DASHBOARD PASSWORD" "a typed password must not be shown"
systemctl is-active --quiet phoenix || die "the service is not active"
assert_eq "$(systemctl is-enabled phoenix)" enabled "starts at boot"
health || die "health"
assert_eq "$(stat -c '%U:%G %a' /etc/phoenix)" "root:phoenix 750" /etc/phoenix
assert_eq "$(stat -c '%U:%G %a' "$CONFIG")" "root:phoenix 640" "$CONFIG"
assert_eq "$(stat -c '%U:%G %a' "$DATA")" "phoenix:phoenix 700" "$DATA"
assert_eq "$(stat -c '%U %a' "$DATA/master.key")" "phoenix 600" master.key
assert_eq "$(stat -c '%U:%G %a' /usr/local/bin/phoenix-server)" "root:root 755" phoenix-server
assert_eq "$(getent passwd phoenix | cut -d: -f7)" /usr/sbin/nologin "no login shell"
[[ ! -e "$DATA/config.json" ]] || die "a second config in the data folder"
VALUE="$(new_token)"
printf '%s' "$VALUE" | admin set e2e/one -d synthetic --value-stdin >/dev/null
assert_secret "$(admin get e2e/one)" "$VALUE" "read back"
dashboard_login "$URL" "$DASH" "$RUN_DIR/jar" || die "the typed dashboard password does not sign in"
if journalctl --version >/dev/null 2>&1; then
  logs="$(journalctl -u phoenix --no-pager -o cat)"
  assert_not_contains "$logs" "$ADMIN_TOKEN" "the admin token is in the journal"
  assert_not_contains "$logs" "$DASH" "the dashboard password is in the journal"
fi
ok "installed $PREV: running, enabled, files closed, a first secret"

# --- An ordinary login is kept out ---
useradd --shell /bin/sh "$PLAIN"
denied() { # WHAT COMMAND...
  local what="$1" out; shift
  if out="$(runuser -u "$PLAIN" -- env LC_ALL=C "$@" 2>&1)"; then die "$PLAIN could $what"; fi
  assert_contains "$out" "ermission denied" "$PLAIN, $what: not refused for its rights"
}
denied "read the config" cat "$CONFIG"
denied "list the data folder" ls "$DATA"
for f in master.key store.json acl.json ca.key server.key audit.log; do denied "read $f" cat "$DATA/$f"; done
pid="$(main_pid)"
if runuser -u "$PLAIN" -- systemctl stop phoenix </dev/null >/dev/null 2>&1; then die "$PLAIN could stop the service"; fi
assert_eq "$(main_pid)" "$pid" "the service after $PLAIN tried to stop it"
ok "an ordinary login cannot read its files or stop it"

# --- Hardening, recorded ---
score="$(systemd-analyze security phoenix.service 2>&1 | sed -n 's/.*Overall exposure level for phoenix.service: \([0-9.]*\).*/\1/p')"
log "systemd-analyze security: exposure $score"
awk -v s="$score" 'BEGIN { exit !(s != "" && s + 0 <= 2.0) }' || die "the unit's exposure is '$score', want 2.0 or less"
ro=" $(systemctl show -p ReadOnlyPaths --value phoenix) "
assert_contains "$ro" " /tmp " "the service's /tmp is read-only"
assert_contains "$ro" " /var/tmp " "the service's /var/tmp is read-only"
if command -v nsenter >/dev/null; then
  # As the service sees the files: its own mounts, its own login.
  as_service() { nsenter -t "$(main_pid)" -m -S "$(id -u phoenix)" -G "$(id -g phoenix)" -- "$@"; }
  for d in /tmp /var/tmp /etc/phoenix /usr/local/bin; do
    if as_service touch "$d/e2e-write" 2>/dev/null; then die "the service can write $d"; fi
  done
  as_service touch "$DATA/e2e-write" || die "the service cannot write its data folder"
  as_service rm -f "$DATA/e2e-write"
fi

# --- Restart, crash, and HTTPS under the hardening ---
python3 - "$CONFIG" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d['https_listener']['enabled'] = True
with open(p, 'r+') as f: f.seek(0); f.truncate(); json.dump(d, f, indent=2)
PY
systemctl restart phoenix
for _ in $(seq 1 50); do health && break; sleep 0.2; done
assert_secret "$(admin get e2e/one)" "$VALUE" "after a restart"
curl -fsS --cacert "$DATA/ca.crt" -o /dev/null https://localhost:9443/v1/health || die "HTTPS"
pid="$(main_pid)"
kill -9 "$pid"
for _ in $(seq 1 50); do [[ "$(main_pid)" != "$pid" && "$(main_pid)" != 0 ]] && health && break; sleep 0.2; done
health || die "not back after a crash"
assert_secret "$(admin get e2e/one)" "$VALUE" "after a crash"
ok "survives a restart and a crash; HTTPS works under the unit's limits"

# --- An upgrade the new version cannot run is refused, and changes nothing ---
pid="$(main_pid)"; before="$(sha256sum </usr/local/bin/phoenix-server)"
cp -p "$CONFIG" "$RUN_DIR/config.good"
python3 - "$CONFIG" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d['tls'] = {'enabled': False}
with open(p, 'r+') as f: f.seek(0); f.truncate(); json.dump(d, f, indent=2)
PY
if out="$(installer "$NEW" 2>&1)"; then die "an upgrade went ahead on a config the new version refuses"; fi
assert_contains "$out" "nothing was changed"
assert_eq "$(sha256sum </usr/local/bin/phoenix-server)" "$before" "the program after a refused upgrade"
assert_eq "$(main_pid)" "$pid" "the old server after a refused upgrade"
[[ ! -e /usr/local/bin/phoenix-server.new ]] || die "the refused version was left behind"
cp -p "$RUN_DIR/config.good" "$CONFIG"
ok "a config the new version refuses stops the upgrade before the old server stops"

# --- The label check ---
useradd --shell /bin/sh "$DOCKERISH"
if ! getent group docker >/dev/null; then groupadd --system docker; MADE_DOCKER_GROUP=1; fi
usermod -aG docker "$DOCKERISH"
rc=0; out="$("$INSTALLER" --check "$PLAIN")" || rc=$?
assert_eq "$rc" 0 "--check $PLAIN"
assert_contains "$out" "Wall: $PLAIN"
assert_not_contains "$out" "LABEL" "a plain login is a wall"
rc=0; out="$("$INSTALLER" --check "$DOCKERISH")" || rc=$?
assert_eq "$rc" 3 "--check $DOCKERISH"
assert_contains "$out" "LABEL, NOT A WALL"
assert_contains "$out" "in the docker group"
assert_contains "$out" "gpasswd -d $DOCKERISH docker"
rc=0; out="$("$INSTALLER" --check phoenix)" || rc=$?
assert_eq "$rc" 3 "--check phoenix: the login that owns the files"
if command -v sudo >/dev/null && [[ -d /etc/sudoers.d ]]; then
  useradd --shell /bin/sh "$SUDOER"
  printf '%s ALL=(ALL) NOPASSWD: ALL\n' "$SUDOER" >"$SUDOERS"; chmod 0440 "$SUDOERS"
  rc=0; out="$("$INSTALLER" --check "$SUDOER")" || rc=$?
  assert_eq "$rc" 3 "--check $SUDOER"
  assert_contains "$out" "NOPASSWD"
  ok "the check calls a docker-group login and a passwordless-sudo login labels, and a plain one a wall"
else
  ok "the check calls a docker-group login a label and a plain one a wall (no sudo here to test)"
fi

# --- Upgrade to this build; the installer warns its docker-group caller ---
out="$(SUDO_USER="$DOCKERISH" installer "$NEW" 2>&1)" || { redact <<<"$out" >&2; die "upgrade"; }
assert_contains "$out" "is upgraded"
assert_contains "$out" "LABEL, NOT A WALL" "the installer must warn a docker-group caller"
cmp -s /usr/local/bin/phoenix-server "$RUN_DIR/new/phoenix-server" || die "the upgrade did not install this build"
health || die "health after the upgrade"
assert_secret "$(admin get e2e/one)" "$VALUE" "after the upgrade"
dashboard_login "$URL" "$DASH" "$RUN_DIR/jar2" || die "the dashboard password after the upgrade"
assert_eq "$(stat -c '%U:%G %a' "$CONFIG")" "root:phoenix 640" "$CONFIG after the upgrade"
ok "upgraded $PREV to this build: same secrets, token and password"

# --- A release that does not start: everything goes back ---
cp -p /usr/local/bin/phoenix "$RUN_DIR/cli.good"
printf '# e2e: the unit before the broken upgrade\n' >>/etc/systemd/system/phoenix.service # a new install writes it without this
systemctl daemon-reload
cp -p /etc/systemd/system/phoenix.service "$RUN_DIR/unit.good"
if out="$(installer "$BAD" 2>&1)"; then die "the broken release was reported as installed"; fi
assert_contains "$out" "is running again"
cmp -s /usr/local/bin/phoenix-server "$RUN_DIR/new/phoenix-server" || die "the old server was not put back"
cmp -s /usr/local/bin/phoenix "$RUN_DIR/cli.good" || die "the old CLI was not put back"
cmp -s /etc/systemd/system/phoenix.service "$RUN_DIR/unit.good" || die "the old unit was not put back"
health || die "health after the rollback"
assert_secret "$(admin get e2e/one)" "$VALUE" "after the rollback"
ok "a release that does not start is rolled back: programs, unit, service"

# --- One run at a time; install.sh leaves the managed server alone ---
flock /run/phoenix-install-server.lock sleep 3 &
CHILDREN+=("$!"); sleep 0.5
if out="$(installer "$NEW" 2>&1)"; then die "a second run went ahead during the first"; fi
assert_contains "$out" "another install-server.sh is running"
wait "${CHILDREN[0]}"; CHILDREN=()
before="$(sha256sum </usr/local/bin/phoenix-server)"
out="$(PHOENIX_VERSION="$BAD" INSTALL_DIR=/usr/local/bin sh "$REPO_ROOT/scripts/install.sh" 2>&1)" || die "install.sh: $out"
assert_contains "$out" "Left /usr/local/bin/phoenix-server alone"
assert_eq "$(sha256sum </usr/local/bin/phoenix-server)" "$before" "the server after install.sh"
cp -p "$RUN_DIR/cli.good" /usr/local/bin/phoenix
ok "a second run waits its turn, and install.sh does not replace the service's server"

# --- Another program on the same port, other address: never taken for Phoenix ---
# A bare listening socket: it serves nothing. It says whether it could bind.
python3 -c 'import errno, socket, sys, time
try:
    s = socket.socket(socket.AF_INET6); s.bind(("::1", 9090)); s.listen()
except OSError as e:
    print("no-ipv6" if e.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL) else "error: %s" % e, flush=True); sys.exit(1)
print("bound", flush=True); time.sleep(600)' >"$RUN_DIR/ipv6.out" 2>&1 &
CHILDREN+=("$!")
for _ in $(seq 1 50); do [[ -s "$RUN_DIR/ipv6.out" ]] && break; sleep 0.1; done
v6="$(cat "$RUN_DIR/ipv6.out")"
[[ "$v6" == bound || "$v6" == no-ipv6 ]] || die "the second-listener fixture: $v6"
if [[ "$v6" == bound ]]; then
  if out="$(installer "$NEW" 2>&1)"; then die "an upgrade succeeded while another program listened on [::1]:9090"; fi
  assert_contains "$out" "another program, not Phoenix, listens on port 9090"
  kill "${CHILDREN[0]}"; wait "${CHILDREN[0]}" 2>/dev/null || true; CHILDREN=()
  installer "$NEW" >/dev/null || die "the upgrade once the port is Phoenix's alone"
  assert_secret "$(admin get e2e/one)" "$VALUE" "after the port was Phoenix's again"
  ok "a second listener on Phoenix's port makes the installer fail, not report success"
else
  CHILDREN=(); log "no IPv6 loopback here: the second-listener check was left out"
fi

# --- Uninstall keeps the data; installing again picks it up ---
installer "$NEW" --uninstall >/dev/null
! systemctl is-active --quiet phoenix || die "still running after --uninstall"
for path in /etc/systemd/system/phoenix.service /usr/local/bin/phoenix-server /usr/local/bin/phoenix; do
  [[ ! -e "$path" ]] || die "$path is still there after --uninstall"
done
for path in "$CONFIG" "$DATA/master.key" "$DATA/store.json" "$DATA/acl.json"; do
  [[ -e "$path" ]] || die "--uninstall removed $path"
done
getent passwd phoenix >/dev/null || die "--uninstall removed the login"
# Only the record is left now: a unit this script did not write stops --purge.
printf '[Service]\nExecStart=/bin/true\n' >/etc/systemd/system/phoenix.service
if out="$(printf 'delete everything\n' | "$INSTALLER" --purge 2>&1)"; then die "--purge went ahead next to a foreign unit"; fi
assert_contains "$out" "is not from this script"
[[ -e "$DATA/master.key" ]] || die "a refused --purge deleted data"
rm /etc/systemd/system/phoenix.service
# Something else on Phoenix's address: no install, so nobody signs in to it.
python3 -m http.server 9090 --bind 127.0.0.1 --directory "$RUN_DIR/release" >/dev/null 2>&1 &
CHILDREN+=("$!")
for _ in $(seq 1 50); do curl -s -o /dev/null "$URL/" && break; sleep 0.1; done
if out="$(installer "$NEW" 2>&1)"; then die "installed while something else answered on 9090"; fi
assert_contains "$out" "something else already answers"
kill "${CHILDREN[0]}"; wait "${CHILDREN[0]}" 2>/dev/null || true; CHILDREN=()
installer "$NEW" >/dev/null
health || die "health after installing again"
assert_secret "$(admin get e2e/one)" "$VALUE" "after uninstalling and installing again"
ok "--uninstall keeps the data, and installing again uses it"

# --- Purge asks, then removes everything ---
mkdir "$DATA/e2e-mount"; mount -t tmpfs e2e-31 "$DATA/e2e-mount"
if out="$(printf 'delete everything\n' | "$INSTALLER" --purge 2>&1)"; then die "--purge went ahead with a mount inside"; fi
assert_contains "$out" "unmount them first"
umount "$DATA/e2e-mount"; rmdir "$DATA/e2e-mount"
[[ -e "$DATA/master.key" ]] && systemctl is-active --quiet phoenix || die "a purge refused for a mount changed something"
if printf 'no\n' | "$INSTALLER" --purge >/dev/null 2>&1; then die "--purge went ahead without the confirmation"; fi
[[ -e "$DATA/master.key" ]] || die "a refused --purge deleted data"
systemctl is-active --quiet phoenix || die "a refused --purge stopped the service"
printf 'delete everything\n' | "$INSTALLER" --purge >/dev/null
for path in /etc/phoenix "$DATA" /etc/systemd/system/phoenix.service /usr/local/bin/phoenix-server; do
  [[ ! -e "$path" ]] || die "$path is still there after --purge"
done
! getent passwd phoenix >/dev/null || die "the login is still there after --purge"
! getent group phoenix >/dev/null || die "the group is still there after --purge"
ok "--purge removes everything, only after the typed confirmation"
if printf 'delete everything\n' | "$INSTALLER" --purge >/dev/null 2>&1; then die "--purge ran with nothing installed"; fi

# --- A first install of this build ---
first_install "$NEW"
assert_contains "$OUT" "runs as the phoenix service"
assert_not_contains "$OUT" "Start the server with" "--init must not tell the person to start a second server"
health || die "health after a first install of this build"
[[ ! -e "$DATA/config.json" ]] || die "this build wrote the config into the data folder"
printf '%s' "$VALUE" | admin set e2e/one -d synthetic --value-stdin >/dev/null
assert_secret "$(admin get e2e/one)" "$VALUE" "a first install of this build"
dashboard_login "$URL" "$DASH" "$RUN_DIR/jar3" || die "the typed dashboard password, this build"
printf 'delete everything\n' | "$INSTALLER" --purge >/dev/null
ok "a first install of this build works, and says the service starts it"
ok "Scenario 31 PASS"
