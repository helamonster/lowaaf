-- Vaultwarden 1.38.0 route compatibility checks.
-- Run: resty -I rootfs/etc/openresty test/vaultwarden_1380.lua
local mock = require "test.mock_ngx"
local core = require "waf.core"
local app = require "waf.apps.vaultwarden"
app.mode = "block"
app.on_deny = nil

local function check(method, uri, body, denied, query)
  mock.set_request({method=method, uri=uri, body=body, query=query})
  local ok, err = pcall(core.run, app)
  if not ok and err ~= mock._EXIT then error(err) end
  assert(mock.was_denied() == denied, method .. " " .. uri .. " unexpected WAF result")
end

for _, uri in ipairs({
  "/api/accounts/key-management/key-rotation-data",
  "/identity/accounts/webauthn/assertion-options",
}) do
  check("GET", uri, nil, false)
  check("GET", uri, "unexpected body", true)
  check("POST", uri, nil, true)
  check("GET", uri .. "/extra", nil, true)
end

local org = "12345678-1234-4234-8234-123456789abc"
local details = "/api/ciphers/organization-details"
check("GET", details, nil, false, {organizationId=org})
check("GET", details, nil, false, {organizationId=org, includeMemberItems="false"})
check("GET", details, nil, false, {organizationId=org, includeMemberItems="true"})
check("GET", details, nil, true, {organizationId=org, includeMemberItems="invalid"})
check("GET", details, nil, true, {includeMemberItems="false"})
check("GET", details, nil, true, {organizationId=org, unexpected="false"})

print("Vaultwarden 1.38.0 route checks passed")
