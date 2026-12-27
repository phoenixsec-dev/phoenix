#!/usr/bin/env bash
set -euo pipefail

E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(git -C "$E2E_DIR" rev-parse --show-toplevel)"
# Set on purpose: the binaries in it are used as they are. Otherwise every
# scenario builds, into a folder of this checkout's own, so two checkouts never
# test each other's binaries. Under the home folder: nobody else can swap them.
BIN_DIR="${E2E_BIN_DIR:-$HOME/.cache/phoenix-e2e/$(printf %s "$REPO_ROOT" | cksum | cut -d' ' -f1)}"
GO_BIN="${GO_BIN:-$(command -v go 2>/dev/null || true)}"
PHOENIX="$BIN_DIR/phoenix"
PHOENIX_SERVER_BIN="$BIN_DIR/phoenix-server"
PHOENIX_LOCAL="$BIN_DIR/phoenix-local"
# Never a process of whoever started this.
SERVER_PID="" KEEPER_PID="" ENROL_PID="" NEED_LOCAL="" CHILDREN=() ENROL_CODES=()

# Scenarios opt into auth inputs explicitly. Never inherit a developer's live
# Phoenix role, token, certificate, seal key, or policy configuration.
unset PHOENIX_TOKEN PHOENIX_ROLE PHOENIX_CLIENT_CERT PHOENIX_CLIENT_KEY
unset PHOENIX_CA_CERT PHOENIX_SEAL_KEY PHOENIX_POLICY
unset PHOENIX_AUTH PHOENIX_SOCKET PHOENIX_SOCKET_WAIT
# Fixture servers are local; a developer's proxy must not see their traffic.
# The proxy itself stays set: builds and scenario 12 may need it.
# Each spelling keeps its own list (or the other's, if only that one is set).
no_proxy_upper="${NO_PROXY:-${no_proxy:-}}"; no_proxy_lower="${no_proxy:-${NO_PROXY:-}}"
export NO_PROXY="127.0.0.1,localhost,0.0.0.0${no_proxy_upper:+,$no_proxy_upper}"
export no_proxy="127.0.0.1,localhost,0.0.0.0${no_proxy_lower:+,$no_proxy_lower}"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[1;34m'; NC='\033[0m'
log()  { printf "${BLUE}[INFO]${NC} %s\n" "$*"; }
ok()   { printf "${GREEN}[OK]${NC} %s\n" "$*"; }
warn() { printf "${YELLOW}[WARN]${NC} %s\n" "$*"; }
fail() { printf "${RED}[FAIL]${NC} %s\n" "$*" >&2; return 1; }
die()  { fail "$*"; exit 1; }
skip() { warn "SKIP: $*"; exit 77; }
scenario_start() { log "Scenario $1: $2"; }
require_cmd() { command -v "$1" >/dev/null 2>&1 || skip "$1 is not installed"; }
assert_eq() { [[ "$1" == "$2" ]] || die "${3:-values differ}: got '$1', want '$2'"; }
# For tokens and secret values: says which check failed, never what it compared.
assert_secret() { [[ "$1" == "$2" ]] || die "${3:-wrong secret value}"; }
assert_contains() { [[ "$1" == *"$2"* ]] || die "${3:-output missing expected text}: $2"; }
# token_from_init FILE / password_from_init FILE print the admin token and the
# dashboard password that "phoenix-server --init" printed.
token_from_init() { awk '/ADMIN TOKEN/{getline; print; exit}' "$1"; }
password_from_init() { awk '/DASHBOARD PASSWORD/{getline; print; exit}' "$1"; }
# dashboard_login URL PASSWORD JAR [curl args]: signs in and proves it by opening
# a protected page. The login answer alone proves nothing: a wrong password is
# also a 303. --no-location: a ~/.curlrc that follows redirects would turn the
# refusal into the login form's 200.
dashboard_login() {
  local url="$1" password="$2" jar="$3"; shift 3
  curl -sS "$@" -c "$jar" -o /dev/null --data-urlencode "credential=$password" "$url/dashboard/login" || return 1
  [[ "$(curl -sS --no-location "$@" -b "$jar" -o /dev/null -w '%{http_code}' "$url/dashboard/requests")" == 200 ]]
}
# A new token or value, so that none that works is written down anywhere. Hand it
# on by stdin or the environment, never as an argument: others can see those.
new_token() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }
assert_not_contains() { [[ "$1" != *"$2"* ]] || die "${3:-output contains forbidden text}"; }

build_current() {
  [[ -n "$GO_BIN" && -x "$GO_BIN" ]] || die "Go is not available; set GO_BIN to the Go executable"
  mkdir -p "$BIN_DIR"
  [[ -n "${E2E_BIN_DIR:-}" || -O "$BIN_DIR" ]] || die "$BIN_DIR belongs to another user; its binaries cannot be trusted"
  if [[ -z "${E2E_BIN_DIR:-}" || ! -x "$PHOENIX" || ! -x "$PHOENIX_SERVER_BIN" || "${E2E_REBUILD:-0}" == 1 ]]; then
    log "Building current Phoenix binaries into $BIN_DIR"
    (cd "$REPO_ROOT" && "$GO_BIN" build -o "$BIN_DIR/" ./cmd/...)
  elif [[ -n "$NEED_LOCAL" && ! -x "$PHOENIX_LOCAL" ]]; then
    (cd "$REPO_ROOT" && "$GO_BIN" build -o "$PHOENIX_LOCAL" ./cmd/phoenix-local)
  fi
}

# require_local: for scenarios of the per-machine service, before init_scenario.
require_local() {
  [[ "$(uname -s)" == Linux ]] || skip "phoenix-local runs on Linux only"
  NEED_LOCAL=1
}

free_port() {
  python3 - <<'PY'
import socket
with socket.socket() as s:
    s.bind(('127.0.0.1', 0))
    print(s.getsockname()[1])
PY
}

init_scenario() {
  local id="$1" port="${2:-}"
  require_cmd python3
  require_cmd curl
  require_cmd jq
  [[ -n "$port" ]] || port="$(free_port)"
  build_current
  RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/phoenix-e2e-s${id}.XXXXXX")"
  SERVER_PID=""
  export PHOENIX_KEY_DIR="$RUN_DIR/keys" # never the developer's own keys
  "$PHOENIX_SERVER_BIN" --init "$RUN_DIR" >"$RUN_DIR/init.out" </dev/null
  ADMIN_TOKEN="$(token_from_init "$RUN_DIR/init.out")"
  [[ -n "$ADMIN_TOKEN" ]] || die "could not parse generated admin token"
  # A new install shows agents no values (scenario 35). The others read them to
  # check something else, so they start as an upgraded install does.
  [[ -n "${KEEP_UNSEEN:-}" ]] || rm "$RUN_DIR/dashboard-settings.json"
  python3 - "$RUN_DIR/config.json" "$port" <<'PY'
import json, sys
p=sys.argv[1]; d=json.load(open(p, encoding='utf-8'))
d['server']['listen']='127.0.0.1:'+sys.argv[2]
json.dump(d, open(p,'w', encoding='utf-8'), indent=2)
PY
  PHOENIX_SERVER="http://127.0.0.1:$port"
  export RUN_DIR ADMIN_TOKEN PHOENIX_SERVER
  trap cleanup_scenario EXIT INT TERM
}

config_patch() {
  local python_body="$1"
  PYTHON_BODY="$python_body" python3 - "$RUN_DIR/config.json" <<'PY'
import json, os, sys
p=sys.argv[1]; d=json.load(open(p, encoding='utf-8'))
exec(os.environ['PYTHON_BODY'], {'d': d})
json.dump(d, open(p,'w', encoding='utf-8'), indent=2)
PY
}

start_server() {
  "$PHOENIX_SERVER_BIN" --config "$RUN_DIR/config.json" >"$RUN_DIR/server.log" 2>&1 &
  SERVER_PID=$!
  local i
  local -a health_args=(-fsS)
  [[ "$PHOENIX_SERVER" != https://* ]] || health_args+=(--cacert "$RUN_DIR/ca.crt")
  for i in $(seq 1 100); do
    if curl "${health_args[@]}" "$PHOENIX_SERVER/v1/health" >/dev/null 2>&1; then
      kill -0 "$SERVER_PID" >/dev/null 2>&1 || { tail -50 "$RUN_DIR/server.log" >&2; die "health answered but scenario server exited (port collision likely)"; }
      sleep 0.05
      kill -0 "$SERVER_PID" >/dev/null 2>&1 || { tail -50 "$RUN_DIR/server.log" >&2; die "scenario server exited after health check"; }
      return 0
    fi
    kill -0 "$SERVER_PID" >/dev/null 2>&1 || { tail -50 "$RUN_DIR/server.log" >&2; die "server exited during startup"; }
    sleep 0.1
  done
  die "server did not become healthy"
}

stop_server() {
  if [[ -n "${SERVER_PID:-}" ]]; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" >/dev/null 2>&1 || true
    SERVER_PID=""
  fi
}

# enable_https turns the HTTPS listener on. Call it before start_server; sets
# HTTPS_URL and HTTPS_CA.
enable_https() {
  local port; port="$(free_port)"
  config_patch "d['https_listener'].update(enabled=True, listen='127.0.0.1:$port')"
  HTTPS_URL="https://127.0.0.1:$port"; HTTPS_CA="$RUN_DIR/ca.crt"
  export HTTPS_URL HTTPS_CA
}

# A machine's local service, run as this login in the scenario's own folder.
# Socket paths have little room: set TMPDIR=/tmp before init_scenario.
local_flags() {
  LOCAL_FLAGS=(--strict-paths=false --machine-file "$RUN_DIR/local/machine.json" --state-dir "$RUN_DIR/local/state")
  mkdir -p "$RUN_DIR/local/state"
  chmod 0700 "$RUN_DIR/local/state"
}
# start_keeper [flags]: an hour between polls, so a test says when it syncs.
start_keeper() {
  local_flags
  "$PHOENIX_LOCAL" run "${LOCAL_FLAGS[@]}" --poll-interval 1h "$@" >>"$RUN_DIR/keeper.log" 2>&1 &
  KEEPER_PID=$!
  local i
  for i in $(seq 1 50); do
    [[ ! -d "$RUN_DIR/local/state/endpoints" ]] || return 0
    kill -0 "$KEEPER_PID" 2>/dev/null || { tail -5 "$RUN_DIR/keeper.log" >&2; die "the local service exited"; }
    sleep 0.1
  done
  die "the local service did not start"
}
stop_keeper() {
  if [[ -n "${KEEPER_PID:-}" ]]; then
    kill "$KEEPER_PID" >/dev/null 2>&1 || true
    wait "$KEEPER_PID" >/dev/null 2>&1 || true
    KEEPER_PID=""
  fi
}
reload_keeper() { kill -HUP "$KEEPER_PID"; }
# begin_enrol NAME CODE: starts the enrolment; sets ENROL_PID and ENROL_STRING.
begin_enrol() {
  local_flags
  [[ ! -e "$RUN_DIR/enroll.log" ]] || cat "$RUN_DIR/enroll.log" >>"$RUN_DIR/enroll-all.log"
  printf '%s' "$2" | "$PHOENIX_LOCAL" enroll --server "$HTTPS_URL" --ca "$HTTPS_CA" --code-stdin --no-reload "${LOCAL_FLAGS[@]}" >"$RUN_DIR/enroll.log" 2>&1 &
  ENROL_PID=$!
  CHILDREN+=("$ENROL_PID")
  local i
  for i in $(seq 1 100); do
    ENROL_STRING="$(sed -n 's/^Confirmation string: //p' "$RUN_DIR/enroll.log")"
    [[ -z "$ENROL_STRING" ]] || return 0
    kill -0 "$ENROL_PID" 2>/dev/null || { tail -5 "$RUN_DIR/enroll.log" >&2; die "enroll $1 ended early"; }
    sleep 0.1
  done
  die "enroll $1 printed no confirmation string"
}
# machine_code NAME [--again]: prints a new one-time code.
machine_code() { phoenix_admin machine add "$@" | sed -n 's/^code: *\([^ ]*\).*/\1/p'; }
enrol_machine() {
  local code; code="$(machine_code "$@")"
  [[ -n "$code" ]] || die "no code for machine $1"
  ENROL_CODES+=("$code")
  begin_enrol "$1" "$code"
  phoenix_admin machine confirm "$1" "$ENROL_STRING" >/dev/null
  wait "$ENROL_PID" || { tail -5 "$RUN_DIR/enroll.log" >&2; die "enroll $1 failed"; }
  CHILDREN=()
  reload_keeper
}
socket_path() { printf '%s' "$RUN_DIR/local/state/endpoints/$1/phoenix.sock"; }
# sock_phoenix SOCKET ARGS: phoenix with that socket and nothing else.
sock_phoenix() {
  local socket="$1"; shift
  (unset PHOENIX_TOKEN PHOENIX_ROLE PHOENIX_SERVER
   PHOENIX_AUTH=socket PHOENIX_SOCKET="$(socket_path "$socket")" "$PHOENIX" "$@")
}
# wait_socket SOCKET: until the service itself answers on it, whatever it says.
wait_socket() {
  reload_keeper
  local end=$((SECONDS + 10))
  while (( SECONDS < end )); do
    # A whole answer of the service's, whatever it says.
    if curl -sS --max-time 1 --unix-socket "$(socket_path "$1")" http://phoenix-local/v1/whoami 2>/dev/null | jq -es 'length == 1 and (.[0] | type == "object")' >/dev/null 2>&1; then return 0; fi
    sleep 0.2
  done
  tail -5 "$RUN_DIR/keeper.log" >&2
  die "nothing answers on socket $1"
}

cleanup_scenario() {
  local rc="${1:-$?}" pid # CHILDREN: background processes not waited for yet
  for pid in ${CHILDREN[@]+"${CHILDREN[@]}"}; do kill "$pid" >/dev/null 2>&1 || true; done
  stop_keeper
  stop_server
  if [[ -n "${RUN_DIR:-}" && -d "$RUN_DIR" ]]; then
    find "$RUN_DIR" -depth -mindepth 1 -delete 2>/dev/null || true
    rmdir "$RUN_DIR" 2>/dev/null || true
  fi
  return "$rc"
}

phoenix_admin() { PHOENIX_TOKEN="$ADMIN_TOKEN" "$PHOENIX" "$@"; }
api_admin() {
  local method="$1" path="$2" body="${3:-}"
  local -a args=(-fsS -X "$method" "$PHOENIX_SERVER$path" -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json')
  [[ "$PHOENIX_SERVER" != https://* ]] || args+=(--cacert "$RUN_DIR/ca.crt")
  [[ -z "$body" ]] || args+=(--data "$body")
  curl "${args[@]}"
}
api_token() {
  local token="$1" method="$2" path="$3" body="${4:-}"
  local -a args=(-fsS -X "$method" "$PHOENIX_SERVER$path" -H "Authorization: Bearer $token" -H 'Content-Type: application/json')
  [[ "$PHOENIX_SERVER" != https://* ]] || args+=(--cacert "$RUN_DIR/ca.crt")
  [[ -z "$body" ]] || args+=(--data "$body")
  curl "${args[@]}"
}
