#!/usr/bin/env bash
# Installs the Phoenix server on one Linux machine with systemd, as a service
# under its own "phoenix" login, so the logins your agents run as cannot read
# its key or its secrets. Also upgrades, removes, and checks a login.
#
# Keep this script where only root can change it (sudo curl -o /root/...):
# whoever can edit it before you run it with sudo can become root.
#
#   sudo bash /root/install-server.sh               install, or upgrade to a newer version
#   sudo bash /root/install-server.sh --check LOGIN can LOGIN become phoenix without a password?
#   sudo bash /root/install-server.sh --uninstall   remove the service and programs, keep the data
#   sudo bash /root/install-server.sh --purge       remove everything, secrets included (asks first)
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
# What this script made, kept through --uninstall so --purge removes only that.
RECORD=$CONFIG_DIR/install-server.record
# Where the docs keep this script: only root can change it there.
SELF=/root/install-server.sh
SELF_URL="https://raw.githubusercontent.com/$REPO/main/scripts/install-server.sh"
TMP=""
# server.listen as the new server reads it (--print-listen); set before the
# service starts.
LISTEN=""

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
  printf 'Then check again: sudo bash %s --check %s\n' "$SELF" "$login"
  return 3
}

# ours: the unit is one this script wrote.
ours() { [[ -f "$UNIT" ]] && grep -qxF "$MARK" "$UNIT"; }

# record_trusted: the record is a plain file only root can have written, in a
# folder only root can change.
record_trusted() {
  [[ -d "$CONFIG_DIR" && ! -L "$CONFIG_DIR" && -f "$RECORD" && ! -L "$RECORD" ]] || return 1
  [[ "$(stat -c %u "$CONFIG_DIR")" == 0 && "$(stat -c %u "$RECORD")" == 0 ]] || return 1
  (( (8#$(stat -c %a "$CONFIG_DIR") & 8#022) == 0 && (8#$(stat -c %a "$RECORD") & 8#022) == 0 ))
}

# recorded KEY[=VALUE]: the trusted record has the line KEY=yes (or KEY=VALUE).
recorded() { record_trusted && grep -qx "$1$([[ "$1" == *=* ]] || printf '=yes')" "$RECORD"; }

# record_get KEY prints KEY's value from the trusted record, if any.
record_get() {
  if record_trusted; then sed -n "s/^$1=\([0-9][0-9]*\)\$/\1/p" "$RECORD" | head -n1; fi
}

# write_record notes that this script installed here, and whether it made the
# login and group (MADE_LOGIN, MADE_GROUP), keeping what an earlier run noted.
write_record() {
  local login=no group=no
  if recorded login_created || [[ "${MADE_LOGIN:-}" == 1 ]]; then login=yes; fi
  if recorded group_created || [[ "${MADE_GROUP:-}" == 1 ]]; then group=yes; fi
  local uid gid
  [[ ! -e "$RECORD" || -f "$RECORD" ]] || die "$RECORD is not a plain file; remove it"
  # The numbers from when this script made them: a login made again later under
  # the same name is not this script's to delete.
  uid="$(record_get login_uid)"; gid="$(record_get group_gid)"
  [[ -n "$uid" || "${MADE_LOGIN:-}" != 1 ]] || uid="$(id -u "$NAME")"
  [[ -n "$gid" || "${MADE_GROUP:-}" != 1 ]] || gid="$(getent group "$NAME" | cut -d: -f3)"
  printf 'installed=yes\nlogin_created=%s\nlogin_uid=%s\ngroup_created=%s\ngroup_gid=%s\n' "$login" "$uid" "$group" "$gid" >"$TMP/record"
  install -o root -g root -m 0600 -T "$TMP/record" "$RECORD"
}

# uninstall removes the service and the programs this script installed, and
# keeps the data and login. Returns 1 when there is no such service, 2 when a
# step failed (then nothing after it was done).
uninstall() {
  ours || return 1
  systemctl disable --quiet --now "$NAME.service" || return 2
  rm -f "$UNIT" "$BIN/phoenix-server" "$BIN/phoenix" "$BIN/phoenix-server.new" "$BIN/phoenix.new" || return 2
  systemctl daemon-reload || return 2
}

# no_mounts stops when anything is mounted at or under Phoenix's folders: it
# holds something else's files.
no_mounts() {
  local mounts
  mounts="$(awk -v a="$CONFIG_DIR" -v b="$DATA" '$5 == a || $5 == b || index($5, a "/") == 1 || index($5, b "/") == 1 {print $5}' /proc/self/mountinfo)"
  [[ -z "$mounts" ]] || die "these are mounted inside Phoenix's folders: ${mounts//$'\n'/ }; unmount them first. Nothing was deleted"
}

# unit_gone stops unless systemd itself says there is no phoenix service and
# nothing of that name runs, as --uninstall leaves it. An error asking counts
# as no.
unit_gone() {
  local state
  [[ ! -e "$UNIT" ]] || die "$UNIT is not from this script; nothing was deleted"
  state="$(systemctl show -p LoadState -p ActiveState --value "$NAME.service")" || die "systemd could not be asked about $NAME.service; nothing was deleted"
  [[ "$state" == $'not-found\ninactive' ]] || die "a $NAME service this script did not install is known to systemd (${state//$'\n'/, }); nothing was deleted"
}

# purge removes everything this script made, after a typed confirmation.
purge() {
  local answer="" rc=0
  ours || recorded installed || die "nothing here was installed by this script (no $UNIT or $RECORD from it); nothing was deleted"
  if ! ours; then
    # Only the record says this was ours: the unit must be gone, as --uninstall leaves it.
    unit_gone
  fi
  for path in "$CONFIG_DIR" "$DATA"; do
    [[ ! -L "$path" ]] || die "$path is a link, not a folder; remove it yourself"
  done
  no_mounts
  printf 'This deletes %s and %s: every secret, the master key and the audit log.\n' "$DATA" "$CONFIG_DIR"
  printf 'There is no undo. Type "delete everything" to go on: '
  read -r answer || true
  [[ "$answer" == "delete everything" ]] || die "nothing was deleted"
  no_mounts # again: the prompt may have waited a long time
  ours || unit_gone
  local login=no group=no
  local uid gid
  uid="$(record_get login_uid)"; gid="$(record_get group_gid)"
  if recorded login_created && [[ -n "$uid" ]] && id "$NAME" >/dev/null 2>&1 && [[ "$(id -u "$NAME")" == "$uid" ]]; then login=yes; fi
  if recorded group_created && [[ -n "$gid" ]] && [[ "$(getent group "$NAME" | cut -d: -f3)" == "$gid" ]]; then group=yes; fi
  # A login that stays keeps its group; a group that stays keeps the login too,
  # because userdel may take a group of the same name with it.
  if id "$NAME" >/dev/null 2>&1 && [[ "$login" != yes ]]; then group=no; fi
  if getent group "$NAME" >/dev/null && [[ "$group" != yes ]]; then login=no; fi
  uninstall || rc=$?
  [[ "$rc" != 2 ]] || die "stopping or removing the service failed (above); nothing else was deleted"
  rm -rf --one-file-system -- "$CONFIG_DIR" "$DATA"
  if [[ "$login" == yes ]] && id "$NAME" >/dev/null 2>&1; then userdel "$NAME"; fi
  if [[ "$group" == yes ]] && getent group "$NAME" >/dev/null; then
    groupdel "$NAME" || printf 'install-server: could not delete the group %s; remove it with: groupdel %s\n' "$NAME" "$NAME" >&2
  fi
  if id "$NAME" >/dev/null 2>&1; then printf 'Left the %s login: this script did not make it, or its group must stay.\n' "$NAME"; fi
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
  if ! getent group "$NAME" >/dev/null; then groupadd --system "$NAME"; MADE_GROUP=1; fi
  if ! id "$NAME" >/dev/null 2>&1; then
    useradd --system --gid "$NAME" --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin "$NAME"
    MADE_LOGIN=1
  fi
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

# read_listen PROGRAM sets LISTEN to server.listen from the config, read by
# that phoenix-server itself (--print-listen, v0.27.0 and later): a script's
# own JSON parsing misses what Go accepts, such as an escaped key, and falls
# back to the wrong port. A release without the flag gets the old pattern
# match, which reads plainly written keys.
read_listen() {
  if has_print_listen "$1"; then
    LISTEN="$(as_phoenix "$1" --print-listen --config "$CONFIG")" && [[ -n "$LISTEN" ]]
    return
  fi
  # Go reads JSON keys in any case, so this does too.
  LISTEN="$(tr -d '\n' <"$CONFIG" | grep -io '"server"[[:space:]]*:[[:space:]]*{[^}]*}' | head -n1 |
    grep -io '"listen"[[:space:]]*:[[:space:]]*"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/')" || true
  [[ -n "$LISTEN" ]] || LISTEN=127.0.0.1:9090
}

# has_print_listen PROGRAM: that phoenix-server has --print-listen.
has_print_listen() {
  local help
  # Read whole first: grep -q leaving a pipe early would fail it under pipefail.
  help="$(as_phoenix "$1" -h 2>&1)" || true
  [[ "$help" == *-print-listen* ]]
}

# health_url prints the server's health address: server.listen (never
# https_listener's), with a wildcard host turned into loopback.
health_url() {
  local listen="$LISTEN"
  [[ -n "$listen" ]] || die "internal error: the server address was not read"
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
  systemctl stop "$NAME.service" || return 1
  ! systemctl is-active --quiet "$NAME.service" || return 1
  if [[ -e "$TMP/old/phoenix-server" ]]; then install -o root -g root -m 0755 "$TMP/old/phoenix-server" "$BIN/phoenix-server" || return 1; fi
  if [[ -e "$TMP/old/phoenix" ]]; then install -o root -g root -m 0755 "$TMP/old/phoenix" "$BIN/phoenix" || return 1; fi
  install -o root -g root -m 0644 "$TMP/old/unit" "$UNIT" || return 1
  systemctl daemon-reload || return 1
  systemctl start "$NAME.service" || return 1
  # The restored server's own reading, when it has one: the failed release may
  # have read the address the old way. Only a program this script installed
  # is run; otherwise the address read so far stands.
  if ours && has_print_listen "$BIN/phoenix-server"; then
    read_listen "$BIN/phoenix-server" || return 1
  fi
  wait_healthy
}

# keep_backup moves the saved old programs and unit out of $TMP, which is
# deleted at exit, and prints where they are.
keep_backup() {
  local to
  to="/var/backups/phoenix-install-server-$(date +%Y%m%d-%H%M%S)"
  if mkdir -m 0700 "$to" && cp -p "$TMP/old/"* "$to/"; then
    printf 'install-server: the old programs and unit are kept in %s\n' "$to" >&2
  else
    printf 'install-server: the old programs and unit are still in %s\n' "$TMP/old" >&2
    TMP="" # not deleted at exit
  fi
}

# sockets_owned PID PORT: something listens on PORT, and every listening socket
# on it is one of PID's (by socket inode, not by name). Otherwise another
# program may be what answered.
sockets_owned() {
  local rows inos ino mine
  rows="$(ss -Hltne "sport = :$2")" || return 1
  [[ -n "$rows" ]] || return 1
  inos="$(grep -o ' ino:[0-9][0-9]*' <<<"$rows" | cut -d: -f2)" || return 1
  # One inode for every row: a row it can't read is a row it can't vouch for.
  [[ "$(grep -c . <<<"$rows")" == "$(grep -c . <<<"$inos")" ]] || return 1
  mine="$(find "/proc/$1/fd" -maxdepth 1 -lname 'socket:*' -printf '%l\n')"
  for ino in $inos; do
    [[ $'\n'"$mine"$'\n' == *$'\n'"socket:[$ino]"$'\n'* ]] || return 1
  done
}

# wait_healthy waits up to 30 seconds for the service to answer, then checks
# the answer was its own: a second later the same process still runs, never
# restarted. A server that could not get its address exits at once.
wait_healthy() {
  local url i pid restarts port
  url="$(health_url)"
  for i in $(seq 1 60); do
    pid="$(systemctl show -p MainPID --value "$NAME.service")"
    restarts="$(systemctl show -p NRestarts --value "$NAME.service")"
    if [[ "$pid" != 0 ]] && systemctl is-active --quiet "$NAME.service" && curl -fsS --max-time 2 -o /dev/null "$url" 2>/dev/null; then
      sleep 1
      systemctl is-active --quiet "$NAME.service" && [[ "$(systemctl show -p MainPID --value "$NAME.service")" == "$pid" ]] &&
        [[ "$(systemctl show -p NRestarts --value "$NAME.service")" == "$restarts" ]] || return 1
      port="${url##*:}"; port="${port%%/*}"
      sockets_owned "$pid" "$port" || { printf 'install-server: another program, not Phoenix, listens on port %s\n' "$port" >&2; return 1; }
      return 0
    fi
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
  if [[ ! -e "$CONFIG" && ! -L "$CONFIG" ]]; then
    publish_config "$DATA/config.json" || die "no config after setup; nothing is running"
    as_phoenix rm -f "$DATA/config.json"
    printf '(This version wrote the config into %s; it is now %s.)\n' "$DATA" "$CONFIG"
  else
    publish_config "$CONFIG" || die "cannot read $CONFIG after setup; nothing is running"
  fi
}

# publish_config SRC makes $CONFIG a new file of root's (group phoenix, 0640)
# with SRC's content. The folder is root's first, so nothing can be swapped in
# it; SRC is read as phoenix, so root never follows a path phoenix chose; and
# the new file is a new inode, so nothing still holding the old one open can
# change the config.
publish_config() {
  chown root:"$NAME" "$CONFIG_DIR" && chmod 0750 "$CONFIG_DIR" || return 1
  # A plain file of at most 1 MiB, never a link, a pipe or a device.
  # shellcheck disable=SC2016 # $1 is expanded by that sh, on purpose
  as_phoenix timeout 10 sh -c '[ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %s "$1")" -le 1048576 ] && head -c 1048576 "$1"' sh "$1" >"$TMP/config" || return 1
  install -o root -g "$NAME" -m 0640 -T "$TMP/config" "$CONFIG_DIR/.config.new" || return 1
  mv -fT "$CONFIG_DIR/.config.new" "$CONFIG"
}

# install_or_upgrade is the default mode.
install_or_upgrade() {
  local version first=1 old="" path new
  need curl; need tar; need sha256sum; need runuser; need useradd; need install; need ss; need timeout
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
  # A retry after a stopped first setup, or a moved install: root's own copy.
  [[ "$first" == 1 ]] || publish_config "$CONFIG" || die "the phoenix login cannot read $CONFIG; give it group $NAME, mode 0640"
  # Next to the old programs, so the phoenix login can run the new one's check.
  install -o root -g root -m 0755 "$TMP/x/phoenix-server" "$BIN/phoenix-server.new"
  install -o root -g root -m 0755 "$TMP/x/phoenix" "$BIN/phoenix.new"
  new="$(as_phoenix "$BIN/phoenix-server.new" --version | awk '{print $2}')"

  if [[ "$first" == 1 ]]; then
    mv -f "$BIN/phoenix-server.new" "$BIN/phoenix-server"
    mv -f "$BIN/phoenix.new" "$BIN/phoenix"
    first_init
    write_record
    read_listen "$BIN/phoenix-server" || die "the new server could not read $CONFIG; see above"
    start_service || die "Phoenix did not start; see why: journalctl -u $NAME -n 50"
    printf '\nPhoenix %s is installed and running as the %s service.\n' "$new" "$NAME"
  else
    # Only a program this script installed is run: on a moved install it may be anyone's.
    if ours && [[ -x "$BIN/phoenix-server" ]]; then old="$(as_phoenix "$BIN/phoenix-server" --version | awk '{print $2}')"; fi
    printf 'Checking %s with the new version before stopping the old one ...\n' "$CONFIG"
    if ! as_phoenix "$BIN/phoenix-server.new" --check-config --config "$CONFIG"; then
      rm -f "$BIN/phoenix-server.new" "$BIN/phoenix.new"
      die "the new version refuses this config (above); nothing was changed${old:+, and $old keeps running}"
    fi
    if ! read_listen "$BIN/phoenix-server.new"; then
      rm -f "$BIN/phoenix-server.new" "$BIN/phoenix.new"
      die "the new version could not read server.listen from $CONFIG (above); nothing was changed${old:+, and $old keeps running}"
    fi
    write_record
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
      keep_backup || true
      die "the new version did not start, and putting the old one back failed; see: journalctl -u $NAME -n 50"
    fi
    printf '\nPhoenix is upgraded%s to %s and running.\n' "${old:+ from $old}" "$new"
  fi

  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
    check_login "$SUDO_USER" || true
  else
    printf '\nCheck the login your agents run as: sudo bash %s --check <login>\n' "$SELF"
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
  4. Passkeys (fingerprint, face or phone PIN instead of the password): they
     need the dashboard at an https host name, set as "passkey_origin" in
     $CONFIG. Open the Passkeys page there and add the first one with a
     one-time code, made as root (agents can't make one):
       sudo $BIN/phoenix-server --passkey-code --config $CONFIG
  Keep the admin token in a password manager, not in a file an agent can read.

Status: systemctl status $NAME    Logs: journalctl -u $NAME    Config: $CONFIG (sudoedit, then: sudo systemctl restart $NAME)
NEXT
}

[[ "$(uname -s)" == Linux ]] || die "this installer is for Linux with systemd; on macOS see $GUIDE"
case "${1:-}" in
  -h | --help) usage; exit 0 ;;
esac
[[ "$(id -u)" == 0 ]] || die "run it as root from where only root can change it: sudo curl -fsSLo $SELF $SELF_URL, then sudo bash $SELF ${*}"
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
    rc=0; uninstall || rc=$?
    [[ "$rc" != 1 ]] || die "there is no $UNIT from this script here; nothing was removed"
    [[ "$rc" == 0 ]] || die "removing the service failed (above); the data is untouched"
    printf 'Removed the service and the programs. Kept: %s, %s and the %s login.\n' "$CONFIG_DIR" "$DATA" "$NAME"
    printf 'Running this script again installs it on the same data. To delete everything: --purge\n' ;;
  --purge)
    [[ $# -eq 1 ]] || die "--purge takes nothing else"
    lock
    purge ;;
  *) die "unknown option $1; see --help" ;;
esac
