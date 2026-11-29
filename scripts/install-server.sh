#!/usr/bin/env bash
# Installs the Phoenix server on one Linux machine with systemd, as a service
# under its own "phoenix" login, so the logins your agents run as cannot read
# its key or its secrets. Also upgrades, removes, and checks a login.
#
# Keep this script where only root can change it (sudo curl -o /root/...):
# whoever can edit it before you run it with sudo can become root.
#
#   sudo bash install-server.sh               install, or upgrade to a newer version
#   sudo bash install-server.sh --check LOGIN can LOGIN become phoenix without a password?
#   sudo bash install-server.sh --uninstall   remove the service and programs, keep the data
#   sudo bash install-server.sh --purge       remove everything, secrets included (asks first)
#
# Environment:
#   PHOENIX_VERSION   release to install, e.g. v0.27.0. Default: the latest release.
#   PHOENIX_BASE_URL  download folder with the archives and checksums.txt, for a
#                     mirror or a local build. Needs PHOENIX_VERSION.
#
# Every download is checked against the release's checksums.txt. A first install
# asks for the dashboard password and shows the admin token once, on this
# terminal. Phoenix writes neither to a file or log. Guide: docs/single-machine.md.
set -euo pipefail

NAME=phoenix
BIN=/usr/local/bin
CONFIG_DIR=/etc/phoenix
CONFIG=$CONFIG_DIR/config.json
DATA=/var/lib/phoenix
UNIT=/etc/systemd/system/phoenix.service
REPO=phoenixsec-dev/phoenix
GUIDE="https://github.com/$REPO/blob/main/docs/single-machine.md"
# Marks a unit this script wrote; --uninstall and --purge touch nothing else.
MARK="# Installed by Phoenix scripts/install-server.sh"
TMP=""

die() { printf 'install-server: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "$1 is needed and not installed"; }
cleanup() { if [[ -n "$TMP" ]]; then rm -rf "$TMP"; fi; }
trap cleanup EXIT

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; }

# lock makes one run at a time: two would swap each other's programs.
lock() {
  need flock
  exec 9>/run/phoenix-install-server.lock
  flock -n 9 || die "another install-server.sh is running; wait for it to finish"
}

# check_login LOGIN prints whether LOGIN can become phoenix (through root)
# without typing a password. Returns 0 when it cannot (a wall), 3 when it can
# (a label). It only reports; nothing is changed.
check_login() {
  local login="$1" g line fixes=() reasons=()
  id -- "$login" >/dev/null 2>&1 || die "there is no login named $login"
  if [[ "$(id -u -- "$login")" == 0 ]]; then
    reasons+=("$login is root")
  fi
  if id "$NAME" >/dev/null 2>&1 && [[ "$(id -u -- "$login")" == "$(id -u "$NAME")" ]]; then
    reasons+=("$login has the user number of the $NAME login: it owns Phoenix's files")
    fixes+=("run your agents as another login")
  fi
  for g in docker lxd incus-admin; do
    if [[ " $(id -Gn -- "$login") " == *" $g "* ]]; then
      reasons+=("$login is in the $g group: whoever can use the $g daemon can become root")
      fixes+=("sudo gpasswd -d $login $g, then log out and back in (rootless Docker is fine)")
    fi
  done
  if command -v sudo >/dev/null; then
    while IFS= read -r line; do
      [[ "$line" == *NOPASSWD* || "$line" == *'!authenticate'* ]] || continue
      reasons+=("sudo lets $login run commands without a password: ${line#"${line%%[![:space:]]*}"}")
      fixes+=("remove NOPASSWD and !authenticate for $login in sudoers (sudo visudo, and /etc/sudoers.d)")
    done < <(LC_ALL=C sudo -n -l -U "$login" 2>/dev/null)
  fi
  if [[ ${#reasons[@]} -eq 0 ]]; then
    printf 'Wall: %s needs a password to become root, so programs running as %s cannot read Phoenix'"'"'s files.\n' "$login" "$login"
    printf 'It stays a wall while your agents never learn that password. sudo remembers it in this\n'
    printf 'terminal for a few minutes: run sudo -k before an agent runs commands here.\n'
    return 0
  fi
  printf '\nLABEL, NOT A WALL: %s can become root, and so phoenix, without a password.\n' "$login"
  for line in "${reasons[@]}"; do printf '  - %s\n' "$line"; done
  printf 'Anything running as %s, your agents included, can read Phoenix'"'"'s key and every secret.\n' "$login"
  printf 'Phoenix still works; its rules then guide well-behaved agents but do not stop a determined one.\n'
  printf 'To make it a wall:\n'
  for line in "${fixes[@]}"; do printf '  - %s\n' "$line"; done
  printf 'A NOPASSWD rule for one command can still be a way to root (an editor, a package manager).\n'
  printf 'Then check again: sudo bash %s --check %s\n' "$0" "$login"
  return 3
}

# ours: the unit is one this script wrote.
ours() { [[ -f "$UNIT" ]] && grep -qxF "$MARK" "$UNIT"; }

# our_login: the phoenix login looks like one this script made (home in the
# data folder, no login shell), so --purge may delete it.
our_login() {
  local home shell
  id "$NAME" >/dev/null 2>&1 || return 1
  home="$(getent passwd "$NAME" | cut -d: -f6)"; shell="$(getent passwd "$NAME" | cut -d: -f7)"
  [[ "$home" == "$DATA" && ( "$shell" == */nologin || "$shell" == */false ) ]]
}

# uninstall removes the service and the programs this script installed, and
# keeps the data and login. Returns 1 when there is no such service.
uninstall() {
  ours || return 1
  systemctl disable --quiet --now "$NAME.service"
  rm -f "$UNIT" "$BIN/phoenix-server" "$BIN/phoenix" "$BIN/phoenix-server.new" "$BIN/phoenix.new"
  systemctl daemon-reload
}

# purge removes everything this script made, after a typed confirmation.
purge() {
  local answer=""
  ours || our_login || die "nothing here was installed by this script (no $UNIT from it, no $NAME login of its kind); nothing was deleted"
  for path in "$CONFIG_DIR" "$DATA"; do
    [[ ! -L "$path" ]] || die "$path is a link, not a folder; remove it yourself"
  done
  printf 'This deletes %s and %s: every secret, the master key, the audit log, and the %s login.\n' "$DATA" "$CONFIG_DIR" "$NAME"
  printf 'There is no undo. Type "delete everything" to go on: '
  read -r answer || true
  [[ "$answer" == "delete everything" ]] || die "nothing was deleted"
  uninstall || true
  rm -rf --one-file-system -- "$CONFIG_DIR" "$DATA"
  if our_login; then userdel "$NAME"; fi
  if getent group "$NAME" >/dev/null && [[ -z "$(getent group "$NAME" | cut -d: -f4)" ]]; then groupdel "$NAME"; fi
  printf 'Phoenix is gone from this machine, with its data.\n'
}

# resolve_version prints the release tag to install. It never runs a program
# lying next to this script: whoever could write there would run it as root.
resolve_version() {
  local v
  if [[ -n "${PHOENIX_VERSION:-}" ]]; then printf '%s' "$PHOENIX_VERSION"; return; fi
  [[ -z "${PHOENIX_BASE_URL:-}" ]] || die "PHOENIX_BASE_URL needs PHOENIX_VERSION too"
  v="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
  [[ -n "$v" ]] || die "cannot find the latest release; set PHOENIX_VERSION"
  printf '%s' "$v"
}

# download VERSION fetches the archive into $TMP, checks it against
# checksums.txt and unpacks it. Nothing unchecked is ever installed.
download() {
  local version="$1" arch archive base want got
  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) die "no Phoenix build for $(uname -m) (there are amd64 and arm64)" ;;
  esac
  archive="phoenix_${version#v}_linux_${arch}.tar.gz"
  base="${PHOENIX_BASE_URL:-https://github.com/$REPO/releases/download/$version}"
  printf 'Downloading %s ...\n' "$archive"
  curl -fsSL "$base/$archive" -o "$TMP/$archive"
  curl -fsSL "$base/checksums.txt" -o "$TMP/checksums.txt"
  want="$(awk -v a="$archive" '$2 == a {print $1}' "$TMP/checksums.txt")"
  [[ -n "$want" ]] || die "$archive is not in checksums.txt; nothing was installed"
  got="$(sha256sum "$TMP/$archive" | awk '{print $1}')"
  [[ "$want" == "$got" ]] || die "$archive does not match its checksum; nothing was installed"
  mkdir "$TMP/x"
  tar -xzf "$TMP/$archive" -C "$TMP/x" phoenix phoenix-server
  printf 'Checksum OK.\n'
}

# make_login creates the phoenix login and group, or checks the ones there:
# its own group with no other members, in no other group, not root, its own
# user number, no login shell.
make_login() {
  local gid shell others uid
  getent group "$NAME" >/dev/null || groupadd --system "$NAME"
  id "$NAME" >/dev/null 2>&1 || useradd --system --gid "$NAME" --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin "$NAME"
  [[ "$(id -u "$NAME")" != 0 ]] || die "the login $NAME must not be root"
  [[ "$(id -gn "$NAME")" == "$NAME" ]] || die "the primary group of the login $NAME must be $NAME"
  [[ "$(id -Gn "$NAME")" == "$NAME" ]] || die "the login $NAME must be in no other group, but is in: $(id -Gn "$NAME")"
  uid="$(id -u "$NAME")"
  others="$(getent passwd | awk -F: -v u="$uid" -v n="$NAME" '$3 == u && $1 != n {print $1}')"
  [[ -z "$others" ]] || die "these logins have the same user number as $NAME and would own its files: ${others//$'\n'/ }"
  gid="$(getent group "$NAME" | cut -d: -f3)"
  others="$(getent group "$NAME" | cut -d: -f4)"
  [[ -z "$others" ]] || die "the group $NAME must have no members, but has: $others (they could read the config)"
  others="$(getent passwd | awk -F: -v g="$gid" -v n="$NAME" '$4 == g && $1 != n {print $1}')"
  [[ -z "$others" ]] || die "these logins have $NAME as their primary group: ${others//$'\n'/ }"
  shell="$(getent passwd "$NAME" | cut -d: -f7)"
  case "$shell" in
    */nologin | */false) ;;
    *) die "the login $NAME must have no login shell, but has $shell" ;;
  esac
}

# write_unit installs the hardened unit. The server can write only its data
# folder; the config, the programs and the rest of the system are read-only.
write_unit() {
  cat >"$TMP/unit" <<UNIT_END || return 1
$MARK
[Unit]
Description=Phoenix secrets server
Documentation=$GUIDE
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
User=$NAME
Group=$NAME
ExecStart=$BIN/phoenix-server --config $CONFIG
Restart=on-failure
RestartSec=2
UMask=0077
StateDirectory=phoenix
StateDirectoryMode=0700
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadOnlyPaths=/tmp /var/tmp
PrivateDevices=yes
PrivateUsers=yes
ProtectProc=invisible
ProcSubset=pid
ProtectHostname=yes
ProtectClock=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RemoveIPC=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
UNIT_END
  install -o root -g root -m 0644 "$TMP/unit" "$UNIT" || return 1
  systemctl daemon-reload
}

# health_url prints the server's health address from the config: the listen
# address inside the "server" object (never https_listener's), with a wildcard
# host turned into loopback.
health_url() {
  local listen
  listen="$(tr -d '\n' <"$CONFIG" | grep -o '"server"[[:space:]]*:[[:space:]]*{[^}]*}' | head -n1 |
    grep -o '"listen"[[:space:]]*:[[:space:]]*"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/')" || true
  [[ -n "$listen" ]] || listen=127.0.0.1:9090
  case "$listen" in
    0.0.0.0:*) listen="127.0.0.1:${listen#0.0.0.0:}" ;;
    "[::]:"*) listen="[::1]:${listen#\[::\]:}" ;;
    :*) listen="127.0.0.1$listen" ;;
  esac
  printf 'http://%s/v1/health' "$listen"
}

# port_free fails when something already answers on the server's address: its
# answer would look like Phoenix's, and the person would sign in to it.
port_free() {
  local url
  url="$(health_url)"
  if curl -s --max-time 2 -o /dev/null "$url"; then
    printf 'install-server: something else already answers at %s; stop it first\n' "${url%/v1/health}" >&2
    return 1
  fi
}

# start_service writes the unit and starts it on a free port, then waits for
# it to answer.
start_service() {
  port_free || return 1
  write_unit || return 1
  systemctl enable --quiet "$NAME.service" || return 1
  systemctl restart "$NAME.service" || return 1
  wait_healthy
}

# rollback puts back the programs and unit saved in $TMP/old and starts them.
# Only called when there was an old unit.
rollback() {
  systemctl stop "$NAME.service" || true
  [[ ! -e "$TMP/old/phoenix-server" ]] || install -o root -g root -m 0755 "$TMP/old/phoenix-server" "$BIN/phoenix-server"
  [[ ! -e "$TMP/old/phoenix" ]] || install -o root -g root -m 0755 "$TMP/old/phoenix" "$BIN/phoenix"
  install -o root -g root -m 0644 "$TMP/old/unit" "$UNIT"
  systemctl daemon-reload
  systemctl start "$NAME.service" && wait_healthy
}

# wait_healthy waits up to 30 seconds for the service to answer.
wait_healthy() {
  local url i
  url="$(health_url)"
  for i in $(seq 1 60); do
    if systemctl is-active --quiet "$NAME.service" && curl -fsS --max-time 2 -o /dev/null "$url" 2>/dev/null; then return 0; fi
    [[ "$i" -lt 60 ]] && sleep 0.5
  done
  return 1
}

# as_phoenix runs a command as the phoenix login with a clean environment.
as_phoenix() {
  (cd / && runuser -u "$NAME" -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME="$DATA" TERM="${TERM:-dumb}" PHOENIX_INIT_SERVICE="$NAME" "$@")
}

# first_init runs --init as the phoenix login. It asks for the dashboard
# password and prints the admin token straight to this terminal: neither passes
# through this script, a file or the journal. While /etc/phoenix is the phoenix
# login's, nothing else may run as it: it could put a link where root then
# changes owners.
first_init() {
  local uid
  uid="$(id -u "$NAME")"
  if find /proc -maxdepth 1 -regex '/proc/[0-9]+' -uid "$uid" | grep -q .; then
    die "processes are running as $NAME; a new install needs a $NAME login nothing else uses"
  fi
  printf '\nSetting up Phoenix. Type the dashboard password yourself; keep it and the admin token away from agents.\n\n'
  chown "$NAME:$NAME" "$CONFIG_DIR"
  chmod 0700 "$CONFIG_DIR"
  if ! as_phoenix "$BIN/phoenix-server" --init "$DATA" --config "$CONFIG"; then
    chown root:"$NAME" "$CONFIG_DIR"; chmod 0750 "$CONFIG_DIR"
    die "setup stopped; nothing is running. Fix what it said and run this again"
  fi
  # Releases before 0.27 ignore --config with --init and write it next to the data.
  if [[ ! -e "$CONFIG" && -f "$DATA/config.json" && ! -L "$DATA/config.json" ]]; then
    install -o root -g "$NAME" -m 0640 "$DATA/config.json" "$CONFIG"
    rm -f "$DATA/config.json"
    printf '(This version wrote the config into %s; it is now %s.)\n' "$DATA" "$CONFIG"
  fi
  [[ -f "$CONFIG" && ! -L "$CONFIG" ]] || die "$CONFIG is not a plain file after setup; nothing is running"
  chown root:"$NAME" "$CONFIG_DIR" "$CONFIG"
  chmod 0750 "$CONFIG_DIR"
  chmod 0640 "$CONFIG"
}

# install_or_upgrade is the default mode.
install_or_upgrade() {
  local version first=1 old="" path new
  need curl; need tar; need sha256sum; need runuser; need useradd; need install
  [[ -d /run/systemd/system ]] || die "systemd is not running here; see $GUIDE for other setups"
  lock
  [[ ! -e "$CONFIG" && ! -L "$CONFIG" ]] || first=0
  if [[ "$first" == 1 ]]; then
    [[ -t 0 && -t 1 ]] || die "a first install asks for the dashboard password and shows the admin token once: run it yourself in a terminal, not from a script or an agent"
    [[ ! -e "$DATA/master.key" ]] || die "$DATA already holds a master key but $CONFIG is missing; put the config back, or move $DATA away to start over"
  else
    [[ -f "$CONFIG" && ! -L "$CONFIG" ]] || die "$CONFIG must be a plain file, not a link"
  fi
  for path in "$CONFIG_DIR" "$DATA"; do
    [[ ! -L "$path" ]] || die "$path is a link; it must be a real folder"
  done
  version="$(resolve_version)"
  TMP="$(mktemp -d)"
  download "$version"

  make_login
  install -d -o root -g "$NAME" -m 0750 "$CONFIG_DIR"
  install -d -o "$NAME" -g "$NAME" -m 0700 "$DATA"
  [[ "$first" == 1 ]] || { chown root:"$NAME" "$CONFIG"; chmod 0640 "$CONFIG"; }
  # Next to the old programs, so the phoenix login can run the new one's check.
  install -o root -g root -m 0755 "$TMP/x/phoenix-server" "$BIN/phoenix-server.new"
  install -o root -g root -m 0755 "$TMP/x/phoenix" "$BIN/phoenix.new"
  new="$(as_phoenix "$BIN/phoenix-server.new" --version | awk '{print $2}')"

  if [[ "$first" == 1 ]]; then
    mv -f "$BIN/phoenix-server.new" "$BIN/phoenix-server"
    mv -f "$BIN/phoenix.new" "$BIN/phoenix"
    first_init
    start_service || die "Phoenix did not start; see why: journalctl -u $NAME -n 50"
    printf '\nPhoenix %s is installed and running as the %s service.\n' "$new" "$NAME"
  else
    [[ ! -x "$BIN/phoenix-server" ]] || old="$(as_phoenix "$BIN/phoenix-server" --version | awk '{print $2}')"
    printf 'Checking %s with the new version before stopping the old one ...\n' "$CONFIG"
    if ! as_phoenix "$BIN/phoenix-server.new" --check-config --config "$CONFIG"; then
      rm -f "$BIN/phoenix-server.new" "$BIN/phoenix.new"
      die "the new version refuses this config (above); nothing was changed${old:+, and $old keeps running}"
    fi
    # Saved while the old server still runs, so any failure below can go back.
    mkdir "$TMP/old"
    [[ ! -e "$BIN/phoenix-server" ]] || cp -p "$BIN/phoenix-server" "$TMP/old/"
    [[ ! -e "$BIN/phoenix" ]] || cp -p "$BIN/phoenix" "$TMP/old/"
    [[ ! -e "$UNIT" ]] || cp -p "$UNIT" "$TMP/old/unit"
    # The old server lets go of the files before the new one opens them.
    if systemctl is-active --quiet "$NAME.service"; then systemctl stop "$NAME.service"; fi
    if ! { mv -f "$BIN/phoenix-server.new" "$BIN/phoenix-server" && mv -f "$BIN/phoenix.new" "$BIN/phoenix" && start_service; }; then
      # Nothing ran before (a move or a reinstall on kept data): keep the unit,
      # so the fix and "systemctl restart" are all that is left.
      [[ -e "$TMP/old/unit" ]] || die "Phoenix did not start; see why: journalctl -u $NAME -n 50"
      if rollback; then
        die "the new version did not start, so ${old:-the old one} is running again; see why: journalctl -u $NAME -n 50"
      fi
      die "the new version did not start, and the old one does not either; see: journalctl -u $NAME -n 50"
    fi
    printf '\nPhoenix is upgraded%s to %s and running.\n' "${old:+ from $old}" "$new"
  fi

  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
    check_login "$SUDO_USER" || true
  else
    printf '\nCheck the login your agents run as: sudo bash %s --check <login>\n' "$0"
  fi
  [[ "$first" == 1 ]] || return 0
  local url
  url="$(health_url)"; url="${url%/v1/health}"
  cat <<NEXT

Next, yourself (not through an agent):
  1. Sign in to the dashboard at $url/dashboard/ with the dashboard password.
  2. Store a first secret with the admin token, from a root shell: your agents
     run as your login and could read the token from your own processes.
       sudo -i
       export PHOENIX_SERVER=$url
       read -rs PHOENIX_TOKEN && export PHOENIX_TOKEN    # paste the admin token, then Enter
       phoenix set demo/api-key -d "first secret"        # paste a value at the hidden prompt
       phoenix exec --env KEY=phoenix://demo/api-key -- sh -c 'echo "KEY has \${#KEY} characters"'
       exit
  3. Give each agent its own token: $GUIDE#your-agents
  Keep the admin token in a password manager, not in a file an agent can read.

Status: systemctl status $NAME    Logs: journalctl -u $NAME    Config: $CONFIG (sudoedit, then: sudo systemctl restart $NAME)
NEXT
}

[[ "$(uname -s)" == Linux ]] || die "this installer is for Linux with systemd; on macOS see $GUIDE"
case "${1:-}" in
  -h | --help) usage; exit 0 ;;
esac
[[ "$(id -u)" == 0 ]] || die "run it with sudo: sudo bash $0 ${*}"
need systemctl
case "${1:-}" in
  "") install_or_upgrade ;;
  --check)
    [[ $# -le 2 ]] || die "--check takes one login"
    login="${2:-${SUDO_USER:-}}"
    [[ -n "$login" ]] || die "name the login: --check <login>"
    rc=0; check_login "$login" || rc=$?; exit "$rc" ;;
  --uninstall)
    [[ $# -eq 1 ]] || die "--uninstall takes nothing else"
    lock
    uninstall || die "there is no $UNIT from this script here; nothing was removed"
    printf 'Removed the service and the programs. Kept: %s, %s and the %s login.\n' "$CONFIG_DIR" "$DATA" "$NAME"
    printf 'Running this script again installs it on the same data. To delete everything: --purge\n' ;;
  --purge)
    [[ $# -eq 1 ]] || die "--purge takes nothing else"
    lock
    purge ;;
  *) die "unknown option $1; see --help" ;;
esac
