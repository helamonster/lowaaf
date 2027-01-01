#!/usr/bin/env bash
# Verify the main proxy starts without optional apps and resolves them later.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/lowaaf-optional.XXXXXXXX")
project="lowaaf-optional-$(basename "$tmp" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
stub="${project}-stub"
compose=(docker compose -p "$project" -f docker/docker-compose.yml -f "$tmp/override.yml")
if [[ -n $(docker ps -aq --filter "label=com.docker.compose.project=$project")$(docker volume ls -q --filter "label=com.docker.compose.project=$project")$(docker network ls -q --filter "label=com.docker.compose.project=$project") ]] ||
   docker volume inspect "${project}_vaultwarden-data" >/dev/null 2>&1 ||
   docker volume inspect "${project}_mediawiki-code" >/dev/null 2>&1 ||
   docker network inspect "${project}_waf-test" >/dev/null 2>&1; then
  echo 'Refusing to reuse an existing Docker test project.' >&2
  rm -rf "$tmp"
  exit 1
fi
cleanup() {
  local result=$?
  trap - EXIT
  docker rm -f "$stub" >/dev/null 2>&1 || true
  if ! "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1; then
    echo "Could not remove isolated test project $project" >&2
    if (( result == 0 )); then result=1; fi
  fi
  rm -rf "$tmp"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$tmp/certs"
# A nonexistent source archive proves that the MediaWiki image/source is not needed.
export MEDIAWIKI_TARBALL="$tmp/no-mediawiki-source.tar.gz"
openssl req -x509 -nodes -newkey rsa:2048 -days 1 -subj '/CN=localhost' \
  -keyout "$tmp/certs/key.pem" -out "$tmp/certs/cert.pem" >/dev/null 2>&1
read -r vw mw gt jf < <(python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(4)]
for sock in sockets:
    sock.bind(('127.0.0.1', 0))
print(*(sock.getsockname()[1] for sock in sockets))
for sock in sockets:
    sock.close()
PY
)
cat > "$tmp/override.yml" <<YAML
services:
  vaultwarden:
    environment:
      DOMAIN: "https://localhost:$vw"
      DISABLE_ICON_DOWNLOAD: "true"
  openresty:
    ports: !override
      - "127.0.0.1:$vw:443"
      - "127.0.0.1:$mw:8889"
      - "127.0.0.1:$gt:8890"
      - "127.0.0.1:$jf:8892"
    volumes:
      - "$tmp/certs:/etc/openresty/certs:ro"
YAML
"${compose[@]}" up -d vaultwarden openresty
if [[ -n $("${compose[@]}" ps -a -q mediawiki) ]]; then
  echo 'MediaWiki container was unexpectedly created' >&2
  exit 1
fi
[[ ! -e "$MEDIAWIKI_TARBALL" ]] || { echo 'MediaWiki source was unexpectedly created' >&2; exit 1; }
check_status() {
  local expected=$1 url=$2 actual
  actual=$(curl -ksS -A 'Mozilla/5.0' -o /dev/null -w '%{http_code}' --max-time 10 "$url")
  [[ "$actual" == "$expected" ]] || { echo "Expected HTTP $expected, got $actual for $url" >&2; return 1; }
}
for ((i=0; i<60; i++)); do
  if check_status 200 "https://localhost:$vw/" 2>/dev/null; then break; fi
  if (( i == 59 )); then echo 'Vaultwarden proxy did not become ready' >&2; exit 1; fi
  sleep 1
done
# Allowed optional requests reach an unavailable upstream; a disallowed request
# must still be rejected by the WAF before upstream resolution.
check_status 502 "http://localhost:$gt/api/v1/version"
check_status 502 "http://localhost:$jf/System/Info/Public"
check_status 502 "http://localhost:$mw/api.php?action=query&meta=siteinfo&format=json"
status=$(curl -sS -A 'Mozilla/5.0' -D "$tmp/headers" -o /dev/null -w '%{http_code}' --max-time 10 -X POST "http://localhost:$jf/System/Info/Public")
[[ "$status" == 403 || "$status" == 404 ]] || { echo "WAF did not reject an invalid route: $status" >&2; exit 1; }
grep -iq '^x-waf: block' "$tmp/headers" || { echo 'Invalid route was not blocked by LOWAAF' >&2; exit 1; }
check_status 200 "https://localhost:$vw/"
echo 'PASS Vaultwarden starts and its WAF runs without optional backends'

# The online runner must accept the running Vaultwarden backend and refuse an
# absent optional backend instead of counting its 502 responses as successes.
mkdir -p "$tmp/bin"
cat > "$tmp/bin/resty" <<'MOCK'
#!/usr/bin/env bash
echo 'test runner invoked'
MOCK
chmod +x "$tmp/bin/resty"
PATH="$tmp/bin:$PATH" COMPOSE_PROJECT_NAME="$project" WAF_HTTP_BASE="https://localhost:$vw" \
  bash tools.sh online-test-full vaultwarden > "$tmp/vaultwarden-runner.log" 2>&1
grep -q 'test runner invoked' "$tmp/vaultwarden-runner.log"
if COMPOSE_PROJECT_NAME="$project" bash tools.sh online-test-full mediawiki > "$tmp/mediawiki-runner.log" 2>&1; then
  echo 'Online test unexpectedly accepted a missing MediaWiki backend' >&2
  exit 1
fi
grep -Fq 'The mediawiki test backend is not running' "$tmp/mediawiki-runner.log"
cat > "$tmp/bin/docker" <<'MOCK'
#!/usr/bin/env bash
if [[ "$1" == inspect && "${*: -1}" == gitea ]]; then
  echo true
  exit 0
fi
exec "$LOWAAF_REAL_DOCKER" "$@"
MOCK
chmod +x "$tmp/bin/docker"
real_docker=$(command -v docker)
if PATH="$tmp/bin:$PATH" LOWAAF_REAL_DOCKER="$real_docker" COMPOSE_PROJECT_NAME="$project" \
  WAF_HTTP_BASE="http://localhost:$gt" bash tools.sh online-test-full gitea > "$tmp/unreachable-runner.log" 2>&1; then
  echo 'Online test unexpectedly accepted an unreachable backend' >&2
  exit 1
fi
grep -Fq 'gitea test backend is not reachable through OpenResty' "$tmp/unreachable-runner.log"
if grep -q 'test runner invoked' "$tmp/unreachable-runner.log"; then
  echo 'Online runner was invoked despite the unreachable backend' >&2
  exit 1
fi
echo 'PASS online test preflight accepts Vaultwarden and rejects missing or unreachable backends'

docker run -d --rm --name "$stub" --network "${project}_waf-test" \
  --network-alias gitea --network-alias jellyfin --network-alias mediawiki \
  -v "$ROOT/test/fixtures/optional_upstreams.py:/fixture.py:ro" \
  python:3.12-slim python3 /fixture.py >/dev/null
wait_for_body() {
  local url=$1 expected=$2 body=''
  for ((i=0; i<30; i++)); do
    body=$(curl -sS -A 'Mozilla/5.0' --max-time 5 "$url" 2>/dev/null || true)
    if [[ "$body" == "$expected" ]]; then return 0; fi
    sleep 1
  done
  echo "Optional upstream failed to resolve or forward the request: $url" >&2
  return 1
}
wait_for_body "http://localhost:$gt/api/v1/repos/search?q=lowaaf" '/api/v1/repos/search?q=lowaaf'
wait_for_body "http://localhost:$jf/System/Info/Public" '/System/Info/Public'
wait_for_body "http://localhost:$mw/api.php?action=query&meta=siteinfo&format=json" '/api.php?action=query&meta=siteinfo&format=json'
echo 'PASS optional backends resolve after startup and retain request paths and queries'

docker rm -f "$stub" >/dev/null
check_status 502 "http://localhost:$gt/api/v1/version"
check_status 502 "http://localhost:$jf/System/Info/Public"
check_status 502 "http://localhost:$mw/api.php?action=query&meta=siteinfo&format=json"
check_status 200 "https://localhost:$vw/"
echo 'PASS Vaultwarden remains available after optional backends stop'
