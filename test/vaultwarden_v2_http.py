#!/usr/bin/env python3
"""Exercise synthetic V2 blob persistence on the local disposable test stack.

Supply VW_TEST_TOKEN_FILE. The test
creates and deletes a synthetic item; do not use an account with real data.
This does not test encryption or a real client's ability to decrypt an item.
"""
import json, os, ssl, urllib.request, urllib.error

base = os.environ.get('VW_TEST_BASE', 'https://localhost:8443')
token_file = os.environ['VW_TEST_TOKEN_FILE']
with open(token_file, encoding='utf-8') as token_input:
    token = token_input.read().strip()
ctx = ssl._create_unverified_context()
headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
           'User-Agent': 'Bitwarden_CLI/2026.5.0 (linux)'}
def request(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f'{method} {path}: HTTP {e.code}: {e.read().decode()[:300]}') from e

item_id = None
try:
    first = json.dumps({'format_version': 1, 'ciphertext': 'synthetic-create'})
    second = json.dumps({'format_version': 1, 'ciphertext': 'synthetic-update'})
    _, item = request('POST', '/api/ciphers', {'type': 1, 'data': first})
    item_id = item['id']
    assert item['data'] == first
    _, item = request('GET', '/api/ciphers/' + item_id)
    assert item['data'] == first
    _, item = request('PUT', '/api/ciphers/' + item_id, {'type': 1, 'data': second})
    assert item['data'] == second
    _, result = request('GET', '/api/sync')
    found = next(i for i in result['ciphers'] if i['id'] == item_id)
    assert found['data'] == second
    print('Synthetic V2 blob create, read, update, and sync read-back passed')
finally:
    if item_id:
        request('DELETE', '/api/ciphers/' + item_id)
