#!/usr/bin/env bash
# Installs Phoenix's per-machine service (phoenix-local) on a Linux machine with
# systemd, or removes it.
#
#   sudo scripts/install-local.sh [path to the phoenix-local binary]
#   sudo scripts/install-local.sh --uninstall
#
# The default binary is ./phoenix-local. Safe to run again; that is also how to
# update. Every mode is set explicitly and nothing depends on the umask.
set -euo pipefail

NAME=phoenix-local
BIN=/usr/local/bin/phoenix-local
SETTINGS=/etc/phoenix-local
STATE=/var/lib/phoenix-local
UNIT=/etc/systemd/system/phoenix-local.service
# The part that sees which program a caller is, and its socket.
LOOK=phoenix-local-look
LOOK_UNIT=/etc/systemd/system/$LOOK.service
LOOK_SOCKET=/etc/systemd/system/$LOOK.socket
# The folders of the common socket and of the looking part's, and what is in them.
RUN_FOLDERS=(/run/phoenix /run/phoenix-local)
RUN_SOCKETS=(phoenix.sock look.sock)

die() { printf 'install-local: %s\n' "$*" >&2; exit 1; }

[[ "$(id -u)" == 0 ]] || die "run this as root"
[[ "$(uname -s)" == Linux ]] || die "phoenix-local runs on Linux only"
command -v systemctl >/dev/null || die "systemd is needed"

if [[ "${1:-}" == --uninstall ]]; then
  if [[ -e "$UNIT" ]]; then systemctl disable --now "$NAME.service"; fi
  for unit in "$LOOK_SOCKET" "$LOOK_UNIT"; do
    if [[ -e "$unit" ]]; then systemctl stop "${unit##*/}"; fi
  done
  rm -f "$UNIT" "$LOOK_UNIT" "$LOOK_SOCKET" "$BIN"
  # Only what is ours: the two sockets, and their folders if nothing else is in.
  for i in "${!RUN_FOLDERS[@]}"; do
    folder="${RUN_FOLDERS[$i]}"
    if [[ -d "$folder" && ! -L "$folder" ]]; then
      socket="$folder/${RUN_SOCKETS[$i]}"
      if [[ -S "$socket" && ! -L "$socket" ]]; then rm -f "$socket"; fi
      rmdir --ignore-fail-on-non-empty "$folder"
    fi
  done
  rm -rf "$SETTINGS"
  systemctl daemon-reload
  printf 'Removed the service, its program and %s (the key with it).\n' "$SETTINGS"
  printf 'Left: %s with the socket folders, and the %s login. Containers may still have a folder mounted.\n' "$STATE" "$NAME"
  printf 'On an admin machine: phoenix machine remove <name>\n'
  exit 0
fi

SRC="${1:-./phoenix-local}"
[[ -f "$SRC" && -x "$SRC" ]] || die "no phoenix-local program at $SRC"

# 1. The login and its group. The group can read the machine's key, so being in
# it is having the key: check who is, before anything else is written.
for path in "$SETTINGS" "$STATE"; do
  [[ ! -L "$path" ]] || die "$path is a link; it must be a real folder"
done
# systemd gives what is in these folders to the service, so nothing else may be.
for i in "${!RUN_FOLDERS[@]}"; do
  folder="${RUN_FOLDERS[$i]}"
  [[ -e "$folder" || -L "$folder" ]] || continue
  [[ -d "$folder" && ! -L "$folder" ]] || die "$folder must be a real folder; nothing was changed"
  strange="$(find "$folder" -mindepth 1 ! \( -type s -path "$folder/${RUN_SOCKETS[$i]}" \) -print -quit)"
  [[ -z "$strange" ]] || die "$strange is not Phoenix's; $folder is needed for Phoenix alone. Nothing was changed"
done
# systemd would run the looking part as this login instead of a throwaway one. The
# throwaway one can show up too while it runs, but not in the machine's own list,
# and systemd says that it made it.
if look_uid="$(id -u "$LOOK" 2>/dev/null)"; then
  made="$(busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager LookupDynamicUserByName s "$LOOK" 2>/dev/null || true)"
  if getent -s files passwd "$LOOK" >/dev/null || [[ "$made" != "u $look_uid" ]]; then
    die "there must be no login named $LOOK; nothing was changed"
  fi
fi
getent group "$NAME" >/dev/null || groupadd --system "$NAME"
id "$NAME" >/dev/null 2>&1 || useradd --system --gid "$NAME" --no-create-home --shell /usr/sbin/nologin "$NAME"

gid="$(getent group "$NAME" | cut -d: -f3)"
[[ "$(id -gn "$NAME")" == "$NAME" ]] || die "the primary group of the login $NAME must be $NAME; nothing else was changed"
uid="$(id -u "$NAME")"
[[ "$uid" != 0 ]] || die "the login $NAME must not be root; nothing else was changed"
twins="$(getent passwd | awk -F: -v u="$uid" -v n="$NAME" '$3 == u && $1 != n { print $1 }')"
[[ -z "$twins" ]] || die "these logins have the same number as $NAME: ${twins//$'\n'/ }; nothing else was changed"
[[ "$(id -Gn "$NAME")" == "$NAME" ]] || die "the login $NAME must be in no other group, but is in: $(id -Gn "$NAME"); nothing else was changed"
others="$(getent passwd | awk -F: -v g="$gid" -v n="$NAME" '$4 == g && $1 != n { print $1 }')"
[[ -z "$others" ]] || die "these logins have $NAME as their primary group: ${others//$'\n'/ }; nothing else was changed"
members="$(getent group | awk -F: -v g="$gid" '$3 == g && $4 != "" { print $1 ": " $4 }')"
[[ -z "$members" ]] || die "the group must have no members, but has $members; nothing else was changed"
# A directory can give a login groups that list no members.
logins="$(getent passwd | cut -d: -f1)"
while IFS= read -r login; do
  [[ "$login" != "$NAME" ]] || continue
  has="$(id -G -- "$login")" || die "the groups of the login $login cannot be read; nothing else was changed"
  [[ " $has " != *" $gid "* ]] || die "the login $login must not be in the group $NAME; nothing else was changed"
done <<<"$logins"
shell="$(getent passwd "$NAME" | cut -d: -f7)"
case "$shell" in
  /usr/sbin/nologin | /sbin/nologin | /usr/bin/nologin | /bin/nologin | /bin/false | /usr/bin/false) ;;
  *) die "the login $NAME must have no login shell, but has $shell; nothing else was changed" ;;
esac

# 2, 3. The program and the settings folder.
install -o root -g root -m 0755 "$SRC" "$BIN"
install -d -o root -g root -m 0755 "$SETTINGS"

# 4. The units.
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
cat >"$tmp" <<'UNIT_END'
[Unit]
Description=Phoenix local service
Before=docker.service podman.service containerd.service
Wants=phoenix-local-look.socket
After=phoenix-local-look.socket
[Service]
Type=notify
User=phoenix-local
Group=phoenix-local
UMask=0077
ExecStart=/usr/local/bin/phoenix-local run
ExecReload=/bin/kill -HUP $MAINPID
StateDirectory=phoenix-local
StateDirectoryMode=0700
RuntimeDirectory=phoenix
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
Restart=always
RestartSec=2
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=yes
MemoryDenyWriteExecute=yes
[Install]
WantedBy=multi-user.target
UNIT_END
install -o root -g root -m 0644 "$tmp" "$UNIT"
# CAP_SYS_PTRACE is what Linux asks for to see the program and folder of another
# login's process. It could do much more, so this part has a login, a process and
# limits of its own: no network, no files, and it takes away from itself every
# system call but the few it needs (internal/looker/lock.go).
cat >"$tmp" <<UNIT_END
[Unit]
Description=Phoenix local service: sees which program a caller is
PartOf=phoenix-local.service
Requires=$LOOK.socket
After=$LOOK.socket
[Service]
ExecStart=$BIN look --service-uid $uid
DynamicUser=yes
AmbientCapabilities=CAP_SYS_PTRACE
CapabilityBoundingSet=CAP_SYS_PTRACE
NoNewPrivileges=yes
UMask=0077
LimitCORE=0
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
UNIT_END
install -o root -g root -m 0644 "$tmp" "$LOOK_UNIT"
cat >"$tmp" <<UNIT_END
[Unit]
Description=Phoenix local service: where it asks which program a caller is
PartOf=phoenix-local.service
[Socket]
ListenSequentialPacket=/run/phoenix-local/look.sock
SocketUser=$NAME
SocketGroup=$NAME
SocketMode=0600
DirectoryMode=0755
RemoveOnStop=yes
UNIT_END
install -o root -g root -m 0644 "$tmp" "$LOOK_SOCKET"
systemctl daemon-reload
systemctl enable --now "$NAME.service"
systemctl start "$LOOK.socket" # an update: the service may be running already
systemctl try-restart "$NAME.service" # an update: run the new program

# 5. What comes next.
if [[ -e "$SETTINGS/machine.json" ]]; then
  printf 'phoenix-local is installed and running. This machine is enrolled.\n'
else
  cat <<'NEXT'
phoenix-local is installed and running. This machine is not enrolled yet.
1. On an admin machine:  phoenix machine add <name>
2. Here, as root:        phoenix-local enroll --server https://<phoenix>:9443 --ca <ca.crt|system>
   Type the code, then confirm on the admin machine what this screen shows.
NEXT
fi
