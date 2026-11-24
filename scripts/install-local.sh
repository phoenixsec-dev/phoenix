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

die() { printf 'install-local: %s\n' "$*" >&2; exit 1; }

[[ "$(id -u)" == 0 ]] || die "run this as root"
[[ "$(uname -s)" == Linux ]] || die "phoenix-local runs on Linux only"
command -v systemctl >/dev/null || die "systemd is needed"

if [[ "${1:-}" == --uninstall ]]; then
  if [[ -e "$UNIT" ]]; then systemctl disable --now "$NAME.service"; fi
  rm -f "$UNIT" "$BIN"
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

# 4. The unit.
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
cat >"$tmp" <<'UNIT_END'
[Unit]
Description=Phoenix local service
Before=docker.service podman.service containerd.service
[Service]
Type=notify
User=phoenix-local
Group=phoenix-local
UMask=0077
ExecStart=/usr/local/bin/phoenix-local run
ExecReload=/bin/kill -HUP $MAINPID
StateDirectory=phoenix-local
StateDirectoryMode=0700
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
systemctl daemon-reload
systemctl enable --now "$NAME.service"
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
