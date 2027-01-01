#!/usr/bin/env bash
# Shared options for the web suite and release check.
parse_browser_options() {
  local selected='' port_option=0 value
  if [[ -z ${LOWAAF_WEB_MODE:-} ]]; then
    if [[ ${LOWAAF_WEB_HEADFUL:-0} == 1 ]]; then LOWAAF_WEB_MODE=display; else LOWAAF_WEB_MODE=headless; fi
  fi
  if [[ -z ${LOWAAF_WEB_VNC_PORT_EXPLICIT+x} ]]; then
    if [[ -n ${LOWAAF_WEB_VNC_PORT:-} ]]; then LOWAAF_WEB_VNC_PORT_EXPLICIT=1; else LOWAAF_WEB_VNC_PORT_EXPLICIT=0; fi
  fi
  LOWAAF_WEB_VNC_PORT=${LOWAAF_WEB_VNC_PORT:-5905}
  while (( $# )); do
    case "$1" in
      --headless|--vnc)
        value=${1#--}
        if [[ -n "$selected" && "$selected" != "$value" ]]; then
          echo 'Choose either --headless or --vnc.' >&2; return 2
        fi
        selected=$value
        LOWAAF_WEB_MODE=$value
        shift ;;
      --vnc-port|--slow-mo)
        if (( $# < 2 )); then echo "Missing value for $1." >&2; return 2; fi
        if [[ -z "$2" ]]; then echo "Missing value for $1." >&2; return 2; fi
        if [[ "$1" == --vnc-port ]]; then LOWAAF_WEB_VNC_PORT=$2; LOWAAF_WEB_VNC_PORT_EXPLICIT=1; port_option=1; else LOWAAF_WEB_SLOWMO=$2; fi
        shift 2 ;;
      *) echo "Unknown browser option: $1" >&2; return 2 ;;
    esac
  done
  case "$LOWAAF_WEB_MODE" in headless|display|vnc) ;; *) echo 'LOWAAF_WEB_MODE must be headless, display, or vnc.' >&2; return 2 ;; esac
  if (( port_option )) && [[ "$LOWAAF_WEB_MODE" != vnc ]]; then echo '--vnc-port requires --vnc.' >&2; return 2; fi
  if [[ "$LOWAAF_WEB_MODE" == vnc ]]; then
    if [[ ! "$LOWAAF_WEB_VNC_PORT" =~ ^[0-9]{1,5}$ ]] || (( 10#$LOWAAF_WEB_VNC_PORT < 1 || 10#$LOWAAF_WEB_VNC_PORT > 65535 )); then
      echo 'VNC port must be an integer from 1 to 65535.' >&2; return 2
    fi
    LOWAAF_WEB_VNC_PORT=$((10#$LOWAAF_WEB_VNC_PORT))
    LOWAAF_WEB_SLOWMO=${LOWAAF_WEB_SLOWMO:-100}
  fi
  if [[ -n ${LOWAAF_WEB_SLOWMO:-} && ! "$LOWAAF_WEB_SLOWMO" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
    echo 'Browser slowdown must be a nonnegative number of milliseconds.' >&2; return 2
  fi
  if [[ "$LOWAAF_WEB_MODE" == headless ]]; then LOWAAF_WEB_HEADFUL=0; else LOWAAF_WEB_HEADFUL=1; fi
  export LOWAAF_WEB_MODE LOWAAF_WEB_HEADFUL LOWAAF_WEB_VNC_PORT LOWAAF_WEB_VNC_PORT_EXPLICIT
  if [[ -n ${LOWAAF_WEB_SLOWMO:-} ]]; then export LOWAAF_WEB_SLOWMO; fi
}
