#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WEB_DIR="$ROOT/test/web"
if [[ ! -d "$WEB_DIR/node_modules/playwright" || ! -d "$WEB_DIR/node_modules/@msgpack/msgpack" ]]; then
  echo "Install web-test dependencies first: npm ci --prefix test/web" >&2
  exit 1
fi
for cmd in docker node openssl curl python3; do
  command -v "$cmd" >/dev/null || { echo "Missing required command: $cmd" >&2; exit 1; }
done
export LOWAAF_WEB_TMP
LOWAAF_WEB_TMP=$(mktemp -d "${TMPDIR:-/tmp}/lowaaf-web.XXXXXXXX")
export LOWAAF_WEB_PORT=${LOWAAF_WEB_PORT:-$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')}
PROJECT="lowaaf-web-$(basename "$LOWAAF_WEB_TMP" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
COMPOSE=(docker compose -p "$PROJECT" -f "$WEB_DIR/compose.yml")
cleanup() {
  local result=$?
  trap - EXIT
  if (( result != 0 )); then
    echo "Web tests failed; isolated test resources will be removed." >&2
  fi
  "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$LOWAAF_WEB_TMP"
  exit "$result"
}
trap cleanup EXIT
trap "exit 130" INT
trap "exit 143" TERM
mkdir -p "$LOWAAF_WEB_TMP"/{mail,certs}
# The temporary directory and its synthetic messages are private to this run.
chmod 700 "$LOWAAF_WEB_TMP"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -keyout "$LOWAAF_WEB_TMP/certs/key.pem" -out "$LOWAAF_WEB_TMP/certs/cert.pem" >/dev/null 2>&1
"${COMPOSE[@]}" up -d --quiet-pull
for ((i=0; i<120; i++)); do
  if curl -ksf -A 'Mozilla/5.0' "https://localhost:$LOWAAF_WEB_PORT/" >/dev/null; then break; fi
  if (( i == 119 )); then echo 'Vaultwarden did not start in time' >&2; exit 1; fi
  sleep 1
done
export LOWAAF_WEB_URL="https://localhost:$LOWAAF_WEB_PORT"
BW_EMAIL=owner@example.test BW_PASSWORD='Local-Test-Password-2026!' BW_SERVER="$LOWAAF_WEB_URL" \
  node "$ROOT/docker/vaultwarden/register.js"
BW_EMAIL=other@example.test BW_PASSWORD='Local-Test-Password-2026!' BW_SERVER="$LOWAAF_WEB_URL" \
  node "$ROOT/docker/vaultwarden/register.js"
node "$WEB_DIR/notifications.test.js"
node "$WEB_DIR/send.test.js"
