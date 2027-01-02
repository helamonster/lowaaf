#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WEB_DIR="$ROOT/test/web"
MODE=web
if [[ ${1:-} == --release-check ]]; then MODE=--release-check; shift; fi
# shellcheck source=test/web/browser-options.sh
source "$WEB_DIR/browser-options.sh"
parse_browser_options "$@" || exit 2
if [[ "$MODE" == web && ( ! -d "$WEB_DIR/node_modules/playwright" || ! -d "$WEB_DIR/node_modules/@msgpack/msgpack" ) ]]; then
  echo "Install web-test dependencies first: npm ci --prefix test/web" >&2
  exit 1
fi
for cmd in docker node openssl curl python3; do
  command -v "$cmd" >/dev/null || { echo "Missing required command: $cmd" >&2; exit 1; }
done
if [[ "$LOWAAF_WEB_MODE" == vnc ]]; then
  for cmd in Xvfb x11vnc xauth xdpyinfo; do
    command -v "$cmd" >/dev/null || { echo "VNC mode requires $cmd." >&2; exit 1; }
  done
fi
export LOWAAF_WEB_TMP
LOWAAF_WEB_TMP=$(mktemp -d "${TMPDIR:-/tmp}/lowaaf-web.XXXXXXXX")
export LOWAAF_WEB_PORT=${LOWAAF_WEB_PORT:-$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')}
export LOWAAF_WEB_HTTP_PORT=${LOWAAF_WEB_HTTP_PORT:-$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')}
if [[ "$LOWAAF_WEB_PORT" == "$LOWAAF_WEB_HTTP_PORT" ]]; then
  echo 'The HTTPS and HTTP test ports must differ.' >&2
  rm -rf "$LOWAAF_WEB_TMP"
  exit 1
fi
PROJECT="lowaaf-web-$(basename "$LOWAAF_WEB_TMP" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
if ! existing=$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT") ||
   ! existing_volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT") ||
   ! existing_networks=$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT"); then
  echo 'Cannot inspect Docker for existing test resources.' >&2
  rm -rf "$LOWAAF_WEB_TMP"
  exit 1
fi
existing+="$existing_volumes$existing_networks"
if docker volume inspect "${PROJECT}_vault-data" >/dev/null 2>&1 ||
   docker network inspect "${PROJECT}_default" >/dev/null 2>&1; then
  existing+=exact-name-match
fi
if [[ -n "$existing" ]]; then
  echo 'Refusing to reuse an existing Docker Compose project.' >&2
  rm -rf "$LOWAAF_WEB_TMP"
  exit 1
fi
export COMPOSE_PROJECT_NAME="$PROJECT"
COMPOSE=(docker compose -p "$PROJECT" -f "$WEB_DIR/compose.yml")
# shellcheck source=test/web/virtual-display.sh
source "$WEB_DIR/virtual-display.sh"
WEB_XVFB_PID=''
WEB_VNC_PID=''
cleanup() {
  local result=$?
  trap - EXIT
  if (( result != 0 )); then
    echo "Web tests failed; isolated test resources will be removed." >&2
  fi
  if [[ -n "$WEB_VNC_PID" ]] && ! kill -0 "$WEB_VNC_PID" 2>/dev/null; then
    echo 'The VNC server exited before the browser tests completed.' >&2
    if (( result == 0 )); then result=1; fi
  fi
  if [[ -n "$WEB_XVFB_PID" ]] && ! kill -0 "$WEB_XVFB_PID" 2>/dev/null; then
    echo 'The private Xvfb display exited before the browser tests completed.' >&2
    if (( result == 0 )); then result=1; fi
  fi
  stop_virtual_display
  if ! "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1; then
    echo "Failed to remove isolated Docker resources for project $PROJECT." >&2
    if (( result == 0 )); then result=1; fi
  fi
  if ! rm -rf "$LOWAAF_WEB_TMP"; then
    echo "Failed to remove isolated temporary files at $LOWAAF_WEB_TMP." >&2
    if (( result == 0 )); then result=1; fi
  fi
  exit "$result"
}
trap cleanup EXIT
trap "exit 130" INT
trap "exit 143" TERM
mkdir -p "$LOWAAF_WEB_TMP"/{mail,certs}
# The temporary directory and its synthetic messages are private to this run.
chmod 700 "$LOWAAF_WEB_TMP"
if [[ "$LOWAAF_WEB_MODE" == vnc ]]; then start_virtual_display; fi
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$LOWAAF_WEB_TMP/certs/key.pem" -out "$LOWAAF_WEB_TMP/certs/cert.pem" >/dev/null 2>&1
"${COMPOSE[@]}" up -d --quiet-pull
for ((i=0; i<120; i++)); do
  if curl -ksf -A 'Mozilla/5.0' "https://localhost:$LOWAAF_WEB_PORT/" >/dev/null; then break; fi
  if (( i == 119 )); then echo 'Vaultwarden did not start in time' >&2; exit 1; fi
  sleep 1
done
export LOWAAF_WEB_URL="https://localhost:$LOWAAF_WEB_PORT"
if [[ "$MODE" == --release-check ]]; then
  bash "$ROOT/test/vaultwarden_release_online.sh"
  exit $?
fi
BW_EMAIL=owner@example.test BW_PASSWORD='Local-Test-Password-2026!' BW_SERVER="$LOWAAF_WEB_URL" \
  node "$ROOT/docker/vaultwarden/register.js"
BW_EMAIL=other@example.test BW_PASSWORD='Local-Test-Password-2026!' BW_SERVER="$LOWAAF_WEB_URL" \
  node "$ROOT/docker/vaultwarden/register.js"
node "$WEB_DIR/vault.test.js"
node "$WEB_DIR/authentication.test.js"
node "$WEB_DIR/key-rotation.test.js"
node "$WEB_DIR/notifications.test.js"
node "$WEB_DIR/send.test.js"
