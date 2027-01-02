#!/usr/bin/env bash
# Release verification uses a disposable Compose project and never resets the regular stack.
set -uo pipefail
umask 077
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
# shellcheck source=test/web/browser-options.sh
source "$ROOT/test/web/browser-options.sh"
parse_browser_options "$@" || exit 2
export LOWAAF_RELEASE_DIR
LOWAAF_RELEASE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/lowaaf-release.XXXXXXXX") || exit 1
chmod 700 "$LOWAAF_RELEASE_DIR"
cleanup() { rm -rf "$LOWAAF_RELEASE_DIR"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
: > "$LOWAAF_RELEASE_DIR/results"
# shellcheck source=test/vaultwarden_release_lib.sh
source "$ROOT/test/vaultwarden_release_lib.sh"

offline_policy() {
  local detail="$LOWAAF_RELEASE_DIR/offline-detail.log" status=0
  bash tools.sh offline-test vaultwarden > "$detail" 2>&1 || status=$?
  tail -n 5 "$detail"
  (( status == 0 )) || return "$status"
  if grep -Eq '\[vaultwarden\] [1-9][0-9]* routes .*0 failed +[1-9][0-9]* skipped' "$detail"; then
    echo 'Offline runner skipped cases; the release check is incomplete.'
    return 77
  fi
  if ! grep -Eq '\[vaultwarden\] [1-9][0-9]* routes .* [1-9][0-9]* passed +0 failed +0 skipped' "$detail"; then
    echo 'Offline runner reported failures or no recognizable nonempty summary.'
    return 1
  fi
}

if command -v resty >/dev/null; then
  release_run offline offline_policy
else
  release_skip offline 'resty is not installed'
fi
if command -v openresty >/dev/null && command -v curl >/dev/null && command -v python3 >/dev/null && command -v rg >/dev/null; then
  release_run repeated-http bash test/repeated_http.sh
else
  release_skip repeated-http 'openresty, curl, python3, and rg are required'
fi
if command -v docker >/dev/null && command -v curl >/dev/null && command -v python3 >/dev/null && command -v openssl >/dev/null; then
  release_run vaultwarden-only-stack bash test/docker_vaultwarden_only.sh
else
  release_skip vaultwarden-only-stack 'docker, curl, python3, and openssl are required'
fi

printf '\nStarting isolated Vaultwarden release stack...\n'
if bash test/web/run.sh --release-check; then
  release_record isolated-stack PASS
else
  release_record isolated-stack FAIL
fi
# If stack startup or account setup fails, list every check that could not run.
for name in accounts online-http websocket-upgrades v2-persistence device-trust android-aliases organization cli web-vault web-authentication web-key-rotation web-notifications web-sends; do
  if ! awk -F '\t' -v name="$name" '$1 == name { found=1 } END { exit !found }' "$LOWAAF_RELEASE_DIR/results"; then
    release_skip "$name" 'isolated stack or a prerequisite did not complete'
  fi
done
printf '\nVaultwarden release-check summary\n'
printf '%-28s %s\n' CHECK STATUS
printf '%-28s %s\n' ---------------------------- ------
while IFS=$'\t' read -r name status; do printf '%-28s %s\n' "$name" "$status"; done < "$LOWAAF_RELEASE_DIR/results"
if awk -F '\t' '$2 != "PASS" { bad=1 } END { exit !bad }' "$LOWAAF_RELEASE_DIR/results"; then
  echo 'INCOMPLETE: resolve failures and skipped checks before treating this as a full release verification.'
  exit 1
fi
echo 'All release checks passed.'
