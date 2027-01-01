#!/usr/bin/env bash
# Private Xvfb session and loopback-only, view-only VNC for browser tests.
start_virtual_display() {
  local port=$LOWAAF_WEB_VNC_PORT display_number ready=0 cookie attempt
  while ! python3 - "$port" <<'PY'
import socket, sys
s = socket.socket()
try:
    s.bind(('127.0.0.1', int(sys.argv[1])))
except OSError:
    sys.exit(1)
finally:
    s.close()
PY
  do
    if [[ "${LOWAAF_WEB_VNC_PORT_EXPLICIT:-1}" == 1 ]] || (( port >= 5999 )); then
      echo "VNC port $port is unavailable; choose another with --vnc-port." >&2
      return 1
    fi
    port=$((port + 1))
  done
  LOWAAF_WEB_VNC_PORT=$port
  export LOWAAF_WEB_VNC_PORT
  for ((display_number=100; display_number<=999; display_number++)); do
    if [[ ! -e "/tmp/.X11-unix/X$display_number" && ! -e "/tmp/.X$display_number-lock" ]]; then break; fi
  done
  if (( display_number > 999 )); then
    echo 'No available X display found.' >&2
    return 1
  fi
  export DISPLAY=":$display_number" XAUTHORITY="$LOWAAF_WEB_TMP/Xauthority"
  : > "$XAUTHORITY"
  chmod 600 "$XAUTHORITY"
  cookie=$(openssl rand -hex 16)
  xauth -f "$XAUTHORITY" add "$DISPLAY" . "$cookie"
  unset cookie
  Xvfb "$DISPLAY" -screen 0 1440x900x24 -auth "$XAUTHORITY" -nolisten tcp > "$LOWAAF_WEB_TMP/xvfb.log" 2>&1 &
  WEB_XVFB_PID=$!
  for ((attempt=0; attempt<100; attempt++)); do
    if ! kill -0 "$WEB_XVFB_PID" 2>/dev/null; then break; fi
    if xdpyinfo -display "$DISPLAY" >/dev/null 2>&1; then ready=1; break; fi
    sleep 0.1
  done
  if (( ! ready )); then
    echo 'Could not start the private Xvfb display.' >&2
    return 1
  fi
  x11vnc -display "$DISPLAY" -auth "$XAUTHORITY" -localhost -rfbport "$port" \
    -viewonly -forever -shared -quiet -noshm > "$LOWAAF_WEB_TMP/vnc.log" 2>&1 &
  WEB_VNC_PID=$!
  ready=0
  for ((attempt=0; attempt<100; attempt++)); do
    if ! kill -0 "$WEB_VNC_PID" 2>/dev/null; then break; fi
    if grep -q "^PORT=$port$" "$LOWAAF_WEB_TMP/vnc.log"; then ready=1; break; fi
    sleep 0.1
  done
  if (( ! ready )); then
    echo "Could not start read-only VNC on localhost:$port." >&2
    return 1
  fi
  echo "Read-only VNC: localhost:$port (loopback only; use an SSH tunnel from another machine)."
}

stop_virtual_display() {
  local pid
  for pid in "${WEB_VNC_PID:-}" "${WEB_XVFB_PID:-}"; do
    if [[ -n "$pid" ]]; then
      if kill -0 "$pid" 2>/dev/null; then kill "$pid" 2>/dev/null || true; fi
      wait "$pid" 2>/dev/null || true
    fi
  done
}
