#!/usr/bin/env python3
"""Check Android-style aliases against the local Vaultwarden 1.38 test stack.

Creates a disposable account, which remains in the local test database. Tests
use an initialized account and empty sharing lists, so no keys or ciphers are
changed. These checks do not replace a real Android client workflow.
"""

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
env.update(BW_EMAIL=f"lowaaf-alias-{uuid.uuid4().hex}@example.test", BW_TOLERATE_EXISTING="1", BW_SERVER=BASE)
token = subprocess.run(
    ["node", str(ROOT / "docker/vaultwarden/register.js")], env=env,
    check=True, text=True, stdout=subprocess.PIPE,
).stdout.strip()
headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
           "User-Agent": "Bitwarden_CLI/2026.5.0 (linux)"}
context = ssl._create_unverified_context()  # Local test stack's self-signed certificate.


def request(method, path, body):
    req = urllib.request.Request(BASE + path, method=method,
                                 headers=headers, data=json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req, context=context) as response:
            return response.status, response.headers, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read().decode()


for body in (
    {"encryptedPrivateKey": "test", "publicKey": "test"},
    {"EncryptedPrivateKey": "test", "PublicKey": "test"},
    {"EncryptedPrivateKey": "test", "publicKey": "test"},
):
    status, response_headers, response = request("POST", "/api/accounts/keys", body)
    assert status == 400 and not response_headers.get("X-WAF") and "existing keypair" in response

for body in (
    {"ciphers": [], "collectionIds": []},
    {"Ciphers": [], "CollectionIds": []},
    {"Ciphers": [], "collectionIds": []},
):
    status, response_headers, response = request("PUT", "/api/ciphers/share", body)
    assert status == 400 and not response_headers.get("X-WAF") and "select at least one cipher" in response

for path, method, body in (
    ("/api/accounts/keys", "POST", {"encryptedPrivateKey": "a", "EncryptedPrivateKey": "a", "publicKey": "a"}),
    ("/api/ciphers/share", "PUT", {"ciphers": [], "Ciphers": [], "collectionIds": []}),
):
    status, response_headers, _ = request(method, path, body)
    assert status == 422 and not response_headers.get("X-WAF")  # Backend rejects duplicate aliases.

print("Android aliases reached Vaultwarden; duplicate aliases were rejected by the backend")
