-- Password fields should allow empty strings while retaining their size caps.
-- Run: resty -I rootfs/etc/openresty test/password_fields.lua
require "test.mock_ngx"
local T = require "waf.types"

local function field(app_name, route_name, schema_name, field_name)
  local app = require("waf.apps." .. app_name)
  for _, route in ipairs(app.routes) do
    if route.name == route_name then
      local meta = T._registry[route[schema_name]]
      assert(meta and meta.type == "object", route_name .. " must have an object schema")
      return assert(meta.schema[field_name], route_name .. " is missing " .. field_name)
    end
  end
  error("route not found: " .. route_name)
end

local mediawiki = require "waf.apps.mediawiki.api_schema"
local cases = {
  { "Vaultwarden login password", field("vaultwarden", "login", "form", "password"), 2048 },
  { "Jellyfin login password", field("jellyfin", "users auth", "json", "Pw"), 512 },
  { "Gitea login password", field("gitea", "gitea web POST /user/login", "form", "Password"), 255 },
  { "MediaWiki login password", assert(mediawiki.mw_api_actions.clientlogin.password), 256 },
}

for _, case in ipairs(cases) do
  local label, validate, max = case[1], case[2], case[3]
  ngx.ctx = { waf_verbose=0, waf_log_mode=false, waf_enforce_required=true }
  assert(validate("", "$.password"), label .. " must accept an empty string")
  assert(validate(string.rep("x", max), "$.password"), label .. " must accept its maximum length")
  assert(not validate(string.rep("x", max + 1), "$.password"), label .. " must enforce its maximum length")
end
print("Password field boundary checks passed (" .. #cases .. " policies)")
