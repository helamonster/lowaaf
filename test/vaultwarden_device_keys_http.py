#!/usr/bin/env python3
"""Exercise device-trust routes on the local Vaultwarden Docker test stack.

Creates a disposable local account and stores synthetic key strings on its
device. This tests request handling and persistence, not SSO or client crypto.
It attempts to clear device trust afterward; the disposable account remains.
"""

import base64
import json
import os
from pathlib import Path
import ssl
import subprocess
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parent.parent
BASE = os.environ.get("VW_TEST_BASE", "https://localhost:8443")
env = os.environ.copy()
env.update(BW_EMAIL=f"lowaaf-device-{uuid.uuid4().hex}@example.test", BW_TOLERATE_EXISTING="1", BW_SERVER=BASE)
token = subprocess.run(
    ["node", str(ROOT / "docker/vaultwarden/register.js")], env=env,
    check=True, text=True, stdout=subprocess.PIPE,
).stdout.strip()
encoded = token.split(".")[1]
claims = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
device = claims["device"]
headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
           "User-Agent": "Bitwarden_CLI/2026.5.0 (linux)"}
context = ssl._create_unverified_context()  # Local test stack uses a self-signed certificate.


def request(method, path, data=None):
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(BASE + path, method=method, headers=headers, data=body)
    try:
        with urllib.request.urlopen(req, context=context) as response:
            raw = response.read()
            return response.status, response.headers, json.loads(raw) if raw else None
    except urllib.error.HTTPError as error:
        return error.code, error.headers, None


path = "/api/devices/" + device + "/keys"
keys = {"encryptedUserKey": "2." + "a" * 80, "encryptedPublicKey": "2." + "b" * 80,
        "encryptedPrivateKey": "3.cccc"}
try:
    status, _, result = request("PUT", path, keys)
    assert status == 200 and result["isTrusted"] and result["encryptedUserKey"] == keys["encryptedUserKey"]
    status, _, result = request("GET", "/api/devices/identifier/" + device)
    assert status == 200 and result["encryptedPublicKey"] == keys["encryptedPublicKey"]
    pascal_keys = {key[0].upper() + key[1:]: value for key, value in keys.items()}
    assert request("PUT", path, pascal_keys)[0] == 200
    status, response_headers, _ = request("PUT", path, dict(keys, EncryptedUserKey=keys["encryptedUserKey"]))
    assert status == 422 and not response_headers.get("X-WAF")  # Backend rejects duplicate aliases.
    assert request("POST", "/api/devices/lost-trust")[0] in (200, 204)
    assert not request("GET", "/api/devices/identifier/" + device)[2]["isTrusted"]
    assert request("PUT", path, keys)[0] == 200
    assert request("POST", "/api/devices/untrust", {"devices": [device]})[0] in (200, 204)
    assert not request("GET", "/api/devices/identifier/" + device)[2]["isTrusted"]
    print("Device keys, readback, duplicate aliases, lost trust and untrust passed")
finally:
    request("POST", "/api/devices/lost-trust")
