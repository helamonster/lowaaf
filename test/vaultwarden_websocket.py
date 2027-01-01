#!/usr/bin/env python3
"""Check local Vaultwarden notification upgrades through LOWAAF.

Usage: VW_TEST_TOKEN_FILE=/path/to/token python3 test/vaultwarden_websocket.py
The token file is optional; without it only the anonymous hub is checked.
This test accepts the local stack's self-signed certificate.
"""

import base64
import os
import secrets
import socket
import ssl
import urllib.parse
import uuid
from pathlib import Path


def check_upgrade(path, *, port=8443, tls=True):
    key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: localhost:{port}\r\n"
        "User-Agent: Mozilla/5.0\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    )
    with socket.create_connection(("localhost", port), timeout=10) as raw:
        conn = ssl._create_unverified_context().wrap_socket(raw, server_hostname="localhost") if tls else raw
        with conn:
            conn.sendall(request.encode("ascii"))
            response = b""
            while b"\r\n\r\n" not in response and len(response) < 16384:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                response += chunk
    status = response.split(b"\r\n", 1)[0]
    if not status.startswith(b"HTTP/1.1 101 "):
        raise RuntimeError(f"WebSocket upgrade failed: {status.decode('ascii', 'replace')}")


https_port = int(os.environ.get("VW_TEST_HTTPS_PORT", "8443"))
http_port = int(os.environ.get("VW_TEST_HTTP_PORT", "8888"))
check_upgrade("/notifications/anonymous-hub?token=" + str(uuid.uuid4()), port=https_port)
print("Anonymous notification WebSocket upgrade passed")
check_upgrade("/notifications/anonymous-hub?token=" + str(uuid.uuid4()), port=http_port, tls=False)
print("Anonymous notification WebSocket upgrade passed on HTTP test listener")

if token_file := os.environ.get("VW_TEST_TOKEN_FILE"):
    token = Path(token_file).read_text().strip()
    if not token:
        raise RuntimeError("The token file is empty")
    check_upgrade("/notifications/hub?access_token=" + urllib.parse.quote(token, safe=""), port=https_port)
    print("Authenticated notification WebSocket upgrade passed")
else:
    print("Authenticated upgrade skipped: VW_TEST_TOKEN_FILE is not set")
