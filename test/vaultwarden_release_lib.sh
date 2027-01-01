#!/usr/bin/env bash
# Shared helpers for the Vaultwarden release-check process and its isolated stack.
# LOWAAF_RELEASE_DIR is a private temporary directory created by the caller.
release_record() {
  printf '%s\t%s\n' "$1" "$2" >> "$LOWAAF_RELEASE_DIR/results"
  printf '%-28s %s\n' "$1" "$2"
}
release_skip() {
  release_record "$1" SKIP
  printf '  %s\n' "$2"
}
release_run() {
  local name=$1 result=0
  shift
  printf '\nRunning %s...\n' "$name"
  "$@" > "$LOWAAF_RELEASE_DIR/$name.log" 2>&1 || result=$?
  if (( result == 0 )); then
    release_record "$name" PASS
    tail -n 3 "$LOWAAF_RELEASE_DIR/$name.log" | sed 's/^/  /'
  elif (( result == 77 )); then
    release_record "$name" SKIP
    tail -n 5 "$LOWAAF_RELEASE_DIR/$name.log" | sed 's/^/  /'
  else
    release_record "$name" FAIL
    printf '  Exit status: %s; last output lines:\n' "$result"
    tail -n 15 "$LOWAAF_RELEASE_DIR/$name.log" | sed 's/^/  /'
  fi
}
