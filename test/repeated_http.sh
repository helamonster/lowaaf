#!/usr/bin/env bash
# Real OpenResty regression tests; no application backend or credentials needed.
set -euo pipefail
cd "$(dirname "$0")/.."
repo_dir="$PWD"
test_dir="$(mktemp -d /tmp/lowaaf-repeated-http.XXXXXX)"
server_pid=""
cleanup() {
  if [[ -n "$server_pid" ]]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
  rm -rf "$test_dir"
}
trap cleanup EXIT
mkdir -p "$test_dir/logs"
port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
cat > "$test_dir/nginx.conf" <<NGINX
worker_processes 1;
error_log $test_dir/error.log info;
pid $test_dir/nginx.pid;
events { worker_connections 64; }
http {
  access_log off;
  lua_package_path "$repo_dir/rootfs/etc/openresty/?.lua;$repo_dir/?.lua;;";
  client_max_body_size 1m;
  client_body_buffer_size 1k;
  server {
    listen 127.0.0.1:$port;
    location / {
      access_by_lua_block {
        local core = require "waf.core"
        local app
        if ngx.var.uri == "/log-reject" then
          local T = require "waf.types"
          app = { name="repeat-log-test", mode="log", routes={{
            name="log reject", method="GET", path="^/log-reject$",
            repeated_query="reject", query=T.object({ tag=T.string() }), no_body=true,
          }} }
        elseif ngx.var.uri == "/optional-json" then
          local T = require "waf.types"
          app = { name="optional-body-test", mode="block", routes={{
            name="optional JSON", method="POST", path="^/optional-json$",
            optional_body=true, content_type="application/json",
            json=T.object({value=T.string({max=20000})}, {required={value=true}}),
          }} }
        elseif ngx.var.uri == "/api/sync" or ngx.var.uri == "/identity/connect/token" then
          app = require "waf.apps.vaultwarden"
        else
          app = require "test.repeated_http_policy"
        end
        core.run(app)
      }
      content_by_lua_block {
        if ngx.req.get_method() == "POST" then
          ngx.req.read_body()
          ngx.print("forwarded:", ngx.req.get_body_data() or "")
        else
          ngx.print("forwarded:", ngx.var.args or "")
        end
      }
    }
  }
}
NGINX
openresty -p "$test_dir/" -c "$test_dir/nginx.conf" -g 'daemon off;' > "$test_dir/launch.log" 2>&1 &
server_pid=$!
for _ in {1..50}; do
  if curl -s -o /dev/null "http://127.0.0.1:$port/legacy?tag=a"; then break; fi
  if ! kill -0 "$server_pid" 2>/dev/null; then cat "$test_dir/launch.log"; exit 1; fi
  sleep 0.1
done
base="http://127.0.0.1:$port"
count=0
check() {
  local expected="$1" label="$2"; shift 2
  local actual
  actual="$(curl -sS --path-as-is -A 'Mozilla/5.0' -o "$test_dir/response" -w '%{http_code}' "$@")"
  if [[ "$actual" != "$expected" ]]; then
    printf 'FAIL: %s: expected %s, got %s\n' "$label" "$expected" "$actual" >&2
    cat "$test_dir/error.log" >&2
    exit 1
  fi
  count=$((count + 1))
}
check 200 'optional JSON empty body' -X POST "$base/optional-json"
check 200 'optional JSON valid body' -H 'Content-Type: application/json' --data-raw '{"value":"ok"}' "$base/optional-json"
check 403 'optional JSON invalid body' -H 'Content-Type: application/json' --data-raw '{"unexpected":1}' "$base/optional-json"
check 403 'optional JSON chunked invalid body' -H 'Content-Type: application/json' -H 'Transfer-Encoding: chunked' --data-binary '{"unexpected":1}' "$base/optional-json"
python3 -c 'import json,sys; print(json.dumps({"value":"a"*16000}))' > "$test_dir/large.json"
check 200 'optional JSON file-backed body' -H 'Content-Type: application/json' --data-binary "@$test_dir/large.json" "$base/optional-json"
python3 -c 'import json,sys; print(json.dumps({"unexpected":"a"*16000}))' > "$test_dir/large-invalid.json"
check 403 'optional JSON invalid file-backed body' -H 'Content-Type: application/json' --data-binary "@$test_dir/large-invalid.json" "$base/optional-json"
check 200 'legacy first-value behavior' "$base/legacy?tag=a&tag=c"
check 403 'legacy repeated bare flag stays unchanged' "$base/legacy?tag&tag=a"
check 200 'application default observes without blocking' "$base/default-observe?tag=a&tag=b"
check 200 'observe does not block' "$base/observe?tag=a&tag=c"
rg -q '^forwarded:tag=a&tag=c$' "$test_dir/response"
check 200 'observe without schema' "$base/observe-unconstrained?tag=a&tag=c"
check 403 'reject duplicates' "$base/reject?tag=a&tag=b"
check 403 'reject identical duplicates' "$base/reject?tag=a&tag=a"
check 403 'decode duplicate names' "$base/reject?tag=a&%74ag=b"
check 200 'log mode does not block rejected duplicates' "$base/log-reject?tag=a&tag=b"
check 200 'reject mode without query schema, single value' "$base/reject-unconstrained?tag=a"
check 403 'reject mode without query schema, duplicates' "$base/reject-unconstrained?tag=a&tag=b"
check 200 'single repeated field' "$base/validate?tag=a"
check 200 'valid repeated field' "$base/validate?tag=a&tag=b"
check 403 'invalid second value' "$base/validate?tag=a&tag=c"
check 403 'invalid first value' "$base/validate?tag=c&tag=a"
check 403 'too many values' "$base/validate?tag=a&tag=b&tag=a"
check 403 'bare second value' "$base/validate?tag=a&tag"
check 403 'alias collision' "$base/validate?tag=a&TAG=b"
check 403 'encoded alias collision' "$base/validate?tag=a&%54AG=b"
check 403 'scalar rejects repetition in validate mode' "$base/validate-scalar?tag=a&tag=b"
check 403 'T.any does not implicitly allow repeats' "$base/validate-any?tag=a&tag=b"
check 403 'T.array does not implicitly allow repeats' "$base/validate-array?tag=a&tag=b"
check 200 'explicit repeat alternative accepts valid values' "$base/validate-alternatives?tag=a&tag=b"
check 403 'other schema cannot bypass repeated validation' "$base/validate-alternatives?tag=a&tag=c"
check 200 'nullable repeated validator' "$base/validate-nullable?tag=a&tag=b"
check 200 'wrapped repeated validator' "$base/validate-wrapped?tag=a&tag=b"
check 200 'repeated dictionary values' "$base/validate-dictionary?tag=a&tag=b"
check 403 'invalid repeated dictionary value' "$base/validate-dictionary?tag=a&tag=c"
check 403 'validate requires schema' "$base/missing-query-schema?tag=a&tag=b"
query='tag=a'; for _ in {1..101}; do query+='&tag=a'; done
check 403 'truncated query rejected' "$base/validate?$query"
check 200 'truncated query observed without blocking' "$base/observe-unconstrained?$query"
query=''; for i in {1..100}; do query+="k$i=a&"; done; query="${query%&}"
check 200 '100 distinct query fields accepted' "$base/reject-unconstrained?$query"
check 403 '101 distinct query fields rejected' "$base/reject-unconstrained?$query&k101=a"
check 200 'single form value' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw 'tag=a' "$base/form-reject"
check 403 'duplicate form field' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw 'tag=a&tag=b' "$base/form-reject"
check 403 'decode duplicate form names' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw 'tag=a&%74ag=b' "$base/form-reject"
check 403 'form alias collision' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw 'tag=a&TAG=b' "$base/form-reject"
check 200 'valid repeated form' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw 'tag=a&tag=b' "$base/form-validate"
rg -q '^forwarded:tag=a&tag=b$' "$test_dir/response"
check 403 'invalid second form value' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw 'tag=a&tag=c' "$base/form-validate"
check 403 'form T.any does not implicitly allow repeats' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw 'tag=a&tag=b' "$base/form-validate-any"
form='tag=a'; for _ in {1..201}; do form+='&tag=a'; done
check 403 'truncated form rejected' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw "$form" "$base/form-validate"
form=''; for i in {1..200}; do form+="k$i=a&"; done; form="${form%&}"
check 200 '200 distinct form fields accepted' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw "$form" "$base/form-limit"
check 403 '201 distinct form fields rejected' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw "$form&k201=a" "$base/form-limit"
check 200 'valid multipart repeated fields' -F tag=a -F tag=b "$base/multipart-validate"
check 403 'invalid multipart second field' -F tag=a -F tag=c "$base/multipart-validate"
multipart=$'--boundary\r\nContent-Disposition: form-data; name="tag"; name="tag"\r\n\r\na\r\n--boundary--\r\n'
check 403 'ambiguous multipart field name' -H 'Content-Type: multipart/form-data; boundary=boundary' --data-binary "$multipart" "$base/multipart-validate"
multipart=$'--boundary\r\nContent-Disposition: form-data; name=tag\r\n\r\na\r\n--boundary--\r\n'
check 403 'unquoted multipart field name' -H 'Content-Type: multipart/form-data; boundary=boundary' --data-binary "$multipart" "$base/multipart-validate"
multipart=$'--boundary\r\nContent-Disposition: form-data; filename="tag"\r\n\r\na\r\n--boundary--\r\n'
check 403 'multipart field without name' -H 'Content-Type: multipart/form-data; boundary=boundary' --data-binary "$multipart" "$base/multipart-validate"
multipart=$'--boundary\r\nContent-Disposition: form-data; name="tag"\r\n\r\na'
check 403 'missing multipart closing boundary' -H 'Content-Type: multipart/form-data; boundary=boundary' --data-binary "$multipart" "$base/multipart-validate"
multipart=''; for _ in {1..201}; do multipart+=$'--boundary\r\nContent-Disposition: form-data; name="tag"\r\n\r\na\r\n'; done; multipart+=$'--boundary--\r\n'
check 403 'truncated multipart form rejected' -H 'Content-Type: multipart/form-data; boundary=boundary' --data-binary "$multipart" "$base/multipart-validate"
check 200 'multipart observation keeps all fields' -H 'Content-Type: multipart/form-data; boundary=boundary' --data-binary "$multipart" "$base/multipart-observe"
check 403 'missing form schema' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw 'tag=a' "$base/missing-form-schema"
check 200 'Vaultwarden query duplicates observed' "$base/api/sync?excludeDomains=true&excludeDomains=false"
check 200 'Vaultwarden single login grant' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw 'grant_type=password' "$base/identity/connect/token"
check 403 'Vaultwarden login alias collision remains rejected' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw 'grant_type=password&grantType=refresh_token' "$base/identity/connect/token"
rg -q 'repeated query parameter.*\(observe\)' "$test_dir/error.log"
rg -q "route 'login': repeated form parameter.*\(observe\)" "$test_dir/error.log"
rg -q 'query parsing truncated \(observe\)' "$test_dir/error.log"
rg -q 'form parsing failed \(truncated\)' "$test_dir/error.log"
rg -q "allowed query 'tag' = 'a'" "$test_dir/error.log"
rg -q "allowed query 'tag' = 'b'" "$test_dir/error.log"
printf 'Repeated parameter and optional body HTTP checks: %s passed\n' "$count"
