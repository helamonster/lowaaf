#!/usr/bin/env bash
# Called only within test/web/run.sh's isolated release stack.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
: "${LOWAAF_RELEASE_DIR:?}" "${LOWAAF_WEB_TMP:?}" "${LOWAAF_WEB_URL:?}" "${LOWAAF_WEB_PORT:?}" "${LOWAAF_WEB_HTTP_PORT:?}"
source "$ROOT/test/vaultwarden_release_lib.sh"
export VW_TEST_BASE="$LOWAAF_WEB_URL" BW_SERVER="$LOWAAF_WEB_URL"
export VW_TEST_HTTPS_PORT="$LOWAAF_WEB_PORT" VW_TEST_HTTP_PORT="$LOWAAF_WEB_HTTP_PORT"
export VW_TEST_MAIL_DIR="$LOWAAF_WEB_TMP/mail"
export BW_PASSWORD='Local-Test-Password-2026!'
export VW_TEST_PASSWORD="$BW_PASSWORD"
export VW_TEST_TOKEN_FILE="$LOWAAF_RELEASE_DIR/token"
export BW_TEST_SERVER="$LOWAAF_WEB_URL" BW_TEST_COMPOSE_FILE="$ROOT/test/web/compose.yml"
export VW_TEST_EMAIL='owner@example.test'

setup_accounts() {
  local address
  BW_EMAIL=owner@example.test BW_TOLERATE_EXISTING=1 node "$ROOT/docker/vaultwarden/register.js" > "$VW_TEST_TOKEN_FILE" || return 1
  for address in other@example.test cli@example.test; do
    BW_EMAIL="$address" BW_TOLERATE_EXISTING=0 node "$ROOT/docker/vaultwarden/register.js" || return 1
  done
  [[ -s "$VW_TEST_TOKEN_FILE" ]]
}
online_http() {
  local detail="$LOWAAF_RELEASE_DIR/online-detail.log" status=0
  # Generated positive cases may change server-side state. Give this runner
  # its own disposable account so browser workflows start with a clean vault.
  VW_TEST_EMAIL=runner@example.test WAF_HTTP_BASE="$LOWAAF_WEB_URL" resty -I rootfs/etc/openresty test/runner.lua vaultwarden > "$detail" 2>&1 || status=$?
  tail -n 5 "$detail"
  (( status == 0 )) || return "$status"
  if ! grep -Fq '[vaultwarden] Logged in as ' "$detail"; then
    echo 'Online runner did not authenticate; anonymous fallback is not a complete release check.'
    return 1
  fi
  if grep -Eq '\[vaultwarden\] [1-9][0-9]* routes .*0 failed +[1-9][0-9]* skipped' "$detail"; then
    echo 'Online runner skipped cases; the release check is incomplete.'
    return 77
  fi
  if ! grep -Eq '\[vaultwarden\] [1-9][0-9]* routes .* [1-9][0-9]* passed +0 failed +0 skipped' "$detail"; then
    echo 'Online runner reported failures or no recognizable nonempty summary.'
    return 1
  fi
}
release_run accounts setup_accounts
if ! awk -F '\t' '$1 == "accounts" && $2 == "PASS" { found=1 } END { exit !found }' "$LOWAAF_RELEASE_DIR/results"; then
  exit 0
fi
if command -v resty >/dev/null; then release_run online-http online_http; else release_skip online-http 'resty is not installed'; fi
release_run websocket-upgrades python3 test/vaultwarden_websocket.py
release_run v2-persistence python3 test/vaultwarden_v2_http.py
release_run device-trust python3 test/vaultwarden_device_keys_http.py
release_run android-aliases python3 test/vaultwarden_android_aliases_http.py
release_run organization python3 test/vaultwarden_organization_http.py
if command -v bw >/dev/null; then
  VW_TEST_EMAIL=cli@example.test release_run cli bash bw_test_live.sh --no-reset
else
  release_skip cli 'Bitwarden CLI (bw) is not installed'
fi
if [[ -d test/web/node_modules/playwright && -d test/web/node_modules/@msgpack/msgpack ]] && \
  node -e 'const fs=require("fs"); const p=process.env.CHROME_EXECUTABLE_PATH || require("./test/web/node_modules/playwright").chromium.executablePath(); fs.accessSync(p,fs.constants.X_OK)' >/dev/null 2>&1; then
  release_run web-vault node test/web/vault.test.js
  release_run web-authentication node test/web/authentication.test.js
  release_run web-key-rotation node test/web/key-rotation.test.js
  release_run web-notifications node test/web/notifications.test.js
  release_run web-sends node test/web/send.test.js
else
  release_skip web-vault 'install web dependencies and a Chromium browser (see README)'
  release_skip web-authentication 'install web dependencies and a Chromium browser (see README)'
  release_skip web-key-rotation 'install web dependencies and a Chromium browser (see README)'
  release_skip web-notifications 'install web dependencies and a Chromium browser (see README)'
  release_skip web-sends 'install web dependencies and a Chromium browser (see README)'
fi
