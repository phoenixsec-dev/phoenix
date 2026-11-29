#!/usr/bin/env bash
# Sockets of the local service handed to containers. Needs Docker; the service
# itself runs as this login in a temporary folder, as in scenario 27.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
scenario_start 28 local-service-docker
[[ "$(id -u)" != 0 ]] || skip "run this as a login that is not root: root owns every folder"
require_local
require_cmd docker
docker version >/dev/null 2>&1 || skip "the Docker daemon cannot be used"
IMAGE="${PHOENIX_E2E_IMAGE:-alpine:3.21}"
TMPDIR=/tmp
init_scenario 28
LABEL="phoenix-e2e-28-$$"
cleanup_docker() {
  local rc=$? ids
  ids="$(docker ps -aq --filter "label=$LABEL" 2>/dev/null)" || true
  [[ -z "$ids" ]] || docker rm -f $ids >/dev/null 2>&1 || true
  cleanup_scenario "$rc"
}
trap cleanup_docker EXIT
enable_https
start_server
(cd "$REPO_ROOT" && CGO_ENABLED=0 "$GO_BIN" build -o "$RUN_DIR/bin/phoenix" ./cmd/phoenix)
chmod 0755 "$RUN_DIR/bin/phoenix" # for the users inside; its folder stays closed
assert_eq "$(stat -c %a "$RUN_DIR")" 700 "the scenario's own folder holds an admin token"

DUMMY="$(new_token)" DUMMY2="$(new_token)" APP_TOKEN="$(new_token)"
export DUMMY DUMMY2 # containers get them by name
printf '%s' "$DUMMY" | phoenix_admin set svc/one -d synthetic --value-stdin >/dev/null
printf '%s' "$DUMMY2" | phoenix_admin set svc/two -d synthetic --value-stdin >/dev/null
start_keeper
enrol_machine box
phoenix_admin agent create app --no-token --acl 'svc/*:read_value' >/dev/null
phoenix_admin agent create other --no-token --acl 'svc/two:read_value' >/dev/null
for s in app b; do phoenix_admin machine allow box --socket "$s" --as app >/dev/null; done
wait_socket app
leaf() { printf '%s' "$RUN_DIR/local/state/endpoints/$1"; }
mount_of() { printf 'type=bind,source=%s,target=/run/phoenix,readonly' "$(leaf "$1")"; }
BIN=(--mount "type=bind,source=$RUN_DIR/bin/phoenix,target=/usr/local/bin/phoenix,readonly")
RUN=(docker run --rm --network none --label "$LABEL" "${BIN[@]}" -e PHOENIX_AUTH=socket -e DUMMY -e DUMMY2)
# start NAME SOCKET [flags]: a container that just runs.
start() { local name="$1" socket="$2"; shift 2; "${RUN[@]}" -d --name "$LABEL-$name" --mount "$(mount_of "$socket")" "$@" "$IMAGE" sleep 600 >/dev/null; }
# inside NAME [flags]: the right value over the socket, never shown.
inside() { local name="$1"; shift; docker exec "$@" "$LABEL-$name" phoenix exec --env X=phoenix://svc/one -- sh -c 'test "$X" = "$DUMMY"'; }
# reach PATH: whoami over a socket from the host.
reach() { env -u PHOENIX_SERVER PHOENIX_AUTH=socket PHOENIX_SOCKET="$1" PHOENIX_SOCKET_WAIT=0 "$PHOENIX" whoami 2>&1; }
pid_of() { docker inspect -f '{{.State.Pid}}' "$LABEL-$1"; }

# --- A container as a number no login has (T-E-10, A-ID-6, A-LIM-1, A-LIM-2, A-LIM-3) ---
"${RUN[@]}" --user 54321:54321 --mount "$(mount_of app)" "$IMAGE" phoenix exec --env X=phoenix://svc/one -- sh -c 'test "$X" = "$DUMMY"' || die "exec in a container"
"${RUN[@]}" --user 54321:54321 --mount "$(mount_of app)" "$IMAGE" \
  phoenix exec --env A=phoenix://svc/one -- phoenix exec --env B=phoenix://svc/two -- sh -c 'test "$B" = "$DUMMY2"' || die "a child reaches the same socket"
start long app --user 54321:54321
inside long || die "docker exec"
inside long -u 0 || die "docker exec as root"
start second app --user 54322:54322
inside second || die "a second container with the same folder"
rc=0; out="$(docker exec -e PHOENIX_SOCKET=/run/phoenix/../b/phoenix.sock "$LABEL-long" phoenix whoami 2>&1)" || rc=$?
assert_eq "$rc" 69 "another socket from inside"
assert_contains "$out" "there is no such socket"
ok "containers use the socket they were given"

# --- Through /proc (A-ID-7, A-LIM-8) ---
out="$(reach "/proc/$(pid_of long)/root/run/phoenix/phoenix.sock" || true)"
assert_contains "$out" "permission denied" "another number through /proc"
start same app --user "$(id -u):$(id -g)"
assert_contains "$(reach "/proc/$(pid_of same)/root/run/phoenix/phoenix.sock")" "socket:    app" "the same number through /proc"
ok "only the same user number gets in through /proc"

# --- A token wins over a socket at the default path (T-C-10) ---
out="$(PHOENIX_TOKEN="$(new_token)" docker run --rm --network none --label "$LABEL" "${BIN[@]}" --mount "$(mount_of app)" -e PHOENIX_TOKEN "$IMAGE" phoenix whoami 2>&1 || true)"
assert_contains "$out" "127.0.0.1:9090" "a token with a socket at the default path"
assert_contains "$(docker run --rm --network none --label "$LABEL" "${BIN[@]}" --mount "$(mount_of app)" "$IMAGE" phoenix whoami)" "socket:    app" "no token with a socket at the default path"

# --- The service restarts (T-E-12) ---
inode="$(stat -c %i "$(leaf app)")"
stop_keeper; start_keeper
inside long || die "after a restart of the service"
assert_eq "$(stat -c %i "$(leaf app)")" "$inode" "the folder was replaced"
ok "a running container outlives a restart of the service"

# --- A name used again opens for whoever still has the folder (A-LIM-6) ---
phoenix_admin machine disallow box --socket app >/dev/null
phoenix_admin machine allow box --socket app --as other >/dev/null
wait_socket app
assert_contains "$(docker exec "$LABEL-long" phoenix whoami)" "identity:  other" "the name's new identity"
ok "the folder is the grant"

# --- Back to a token, as the guide says: without the folder (T-E-7) ---
phoenix_admin machine allow box --socket back --as app >/dev/null
wait_socket back
start back back
inside back || die "before going back"
printf '%s' "$APP_TOKEN" | phoenix_admin agent set-token app --token-stdin >/dev/null
docker rm -f "$LABEL-back" >/dev/null # recreated: a restart would keep the old settings and the folder
PHOENIX_TOKEN="$APP_TOKEN" docker run -d --rm --network host --label "$LABEL" --name "$LABEL-back" "${BIN[@]}" -e DUMMY -e PHOENIX_TOKEN -e PHOENIX_SERVER="$PHOENIX_SERVER" "$IMAGE" sleep 600 >/dev/null
inside back || die "on its token"
assert_contains "$(phoenix_admin audit -n 1 -a app)" "attested=no" "its read with the token"
phoenix_admin machine disallow box --socket back >/dev/null
phoenix_admin machine allow box --socket back --as other >/dev/null
wait_socket back
inside back || die "on its token after the name was used again"
if docker exec "$LABEL-back" ls /run/phoenix >/dev/null 2>&1; then die "the folder is still there"; fi
ok "a container went back to its token and has no socket left"

# --- A folder that is not there yet (T-E-11, T-E-13) ---
if docker compose version >/dev/null 2>&1; then COMPOSE=(docker compose); elif command -v docker-compose >/dev/null; then COMPOSE=(docker-compose); else COMPOSE=(); fi
if [[ ${#COMPOSE[@]} -gt 0 ]]; then
  log "Compose: $("${COMPOSE[@]}" version --short 2>/dev/null || "${COMPOSE[@]}" version | head -1)"
  compose_file() { # NAME VOLUME-YAML
    cat >"$RUN_DIR/$1.yml" <<YAML
version: "3.7"
services:
  app:
    image: $IMAGE
    network_mode: none
    labels: ["$LABEL"]
    command: ["true"]
    volumes:
$2
YAML
  }
  # The documented recipe. Current Compose makes a missing folder for the long
  # form too unless create_host_path is false.
  compose_file long "      - type: bind
        source: $(leaf nope)
        target: /run/phoenix
        read_only: true
        bind:
          create_host_path: false"
  if "${COMPOSE[@]}" -p "$LABEL-l" -f "$RUN_DIR/long.yml" up >"$RUN_DIR/compose.log" 2>&1; then
    [[ -e "$(leaf nope)" ]] && die "the documented long form made the folder: the recipe must change"
    die "the documented long form started without the folder"
  fi
  [[ ! -e "$(leaf nope)" ]] || die "the documented long form made the folder: the recipe must change"
  "${COMPOSE[@]}" -p "$LABEL-l" -f "$RUN_DIR/long.yml" down >/dev/null 2>&1 || true
  compose_file short "      - $(leaf nope):/run/phoenix"
  "${COMPOSE[@]}" -p "$LABEL-s" -f "$RUN_DIR/short.yml" up >"$RUN_DIR/compose.log" 2>&1 || die "the short form"
  "${COMPOSE[@]}" -p "$LABEL-s" -f "$RUN_DIR/short.yml" down >/dev/null 2>&1 || true
  assert_eq "$(stat -c %u "$(leaf nope)")" 0 "who owns the folder the short form made"
  rmdir "$(leaf nope)"
  ok "Compose: the documented long form refuses, the short form makes a folder root owns"
else
  warn "no Compose here: T-E-11 was left out"
fi
"${RUN[@]}" -v "$(leaf early):/run/phoenix" "$IMAGE" true
phoenix_admin machine allow box --socket early --as app >/dev/null
reload_keeper
for _ in $(seq 1 50); do
  status="$("$PHOENIX_LOCAL" status "${LOCAL_FLAGS[@]}")"
  [[ "$status" != *"socket early: its folder"* ]] || break
  sleep 0.1
done
assert_contains "$status" "socket early: its folder is " "the folder root owns"
assert_contains "$status" "stop that container, remove the folder as root, then run 'systemctl reload phoenix-local'" "the remedy"
assert_contains "$(docker exec "$LABEL-long" phoenix whoami)" "identity:  other" "the other socket"
rmdir "$(leaf early)"
[[ ${#COMPOSE[@]} -gt 0 ]] || skip "everything else passed, but T-E-11 needs Compose"
ok "Scenario 28 PASS"
