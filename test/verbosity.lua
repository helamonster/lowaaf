-- Check the default verbosity and preserve opt-in value diagnostics.
-- Run: resty -I rootfs/etc/openresty test/verbosity.lua
local mock = require "test.mock_ngx"
local T = require "waf.types"
local core = require "waf.core"
local cjson = require "cjson.safe"

for _, name in ipairs({ "vaultwarden", "jellyfin", "mediawiki", "gitea" }) do
  local policy = require("waf.apps." .. name)
  assert((policy.verbose or 0) == 0, name .. " must default to verbosity 0")
end

local captured = {}
local original_log = ngx.log
ngx.log = function(level, ...)
  local parts = {}
  for i = 1, select("#", ...) do parts[i] = tostring(select(i, ...)) end
  captured[#captured + 1] = table.concat(parts)
  return original_log(level, ...)
end

local app = {
  name = "verbosity-test", mode = "log",
  defaults = {
    allowed_methods = { POST = true },
    allowed_headers = { "authorization" },
    headers = { authorization = T.string({ max = 5 }) },
  },
  routes = {
    { name = "test", method = "POST", path = [[^/test$]],
      content_type = "application/json",
      query = T.object({ token = T.string({ max = 5 }) }),
      json = T.object({ password = T.string({ max = 5 }) }) },
  },
}

local request = {
  method = "POST", uri = "/test",
  headers = { ["content-type"] = "application/json", authorization = "header-secret" },
  query = { token = "query-secret" },
  body = assert(cjson.encode({ password = "body-secret" })),
}

for _, level in ipairs({ 0, 2 }) do
  app.verbose = level
  captured = {}
  mock.set_request(request)
  core.run(app)
  local logs = table.concat(captured, "\n")
  for _, label in ipairs({ "header[authorization]", "?.token", "$.password" }) do
    assert(logs:find(label, 1, true), "missing diagnostic " .. label .. " at verbosity " .. level)
  end
  for _, secret in ipairs({ "header-secret", "query-secret", "body-secret" }) do
    local found = logs:find(secret, 1, true) ~= nil
    assert(found == (level == 2), "unexpected value logging at verbosity " .. level)
  end
end

-- At level 2, valid header and query values are also emitted at INFO level.
app.verbose = 2
captured = {}
mock.set_request({ method = "POST", uri = "/test",
  headers = { ["content-type"] = "application/json", authorization = "abc" },
  query = { token = "xyz" }, body = '{"password":"valid"}' })
core.run(app)
local logs = table.concat(captured, "\n")
assert(logs:find("allowed header 'authorization' = 'abc'", 1, true))
assert(logs:find("allowed query 'token' = 'xyz'", 1, true))

print("Verbosity regression checks passed")
