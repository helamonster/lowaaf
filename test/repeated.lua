-- Offline checks for repeated-field validation and generated cases.
-- Run: resty -I rootfs/etc/openresty test/repeated.lua
local mock = require "test.mock_ngx"
local T = require "waf.types"
local core = require "waf.core"
local gen = require "test.gen"

local repeated = T.repeated(T.string({ enum = { a=true, b=true } }), { max=2 })
for _, value in ipairs({ "a", { "a", "b" }, { "a", "a" } }) do
  assert(repeated(value, "$.tag"))
end
for _, value in ipairs({ {}, "c", { "a", "c" }, { "a", "b", "a" }, { "a", [3]="b" } }) do
  assert(not repeated(value, "$.tag"))
end
assert(not pcall(T.repeated, T.string(), {}), "a maximum is required")
assert(gen.valid_value(repeated) == "a")
local valid, invalid = gen.valid_values(repeated), gen.invalid_values(repeated)
local valid_multiple, invalid_second, too_many = false, false, false
for _, pair in ipairs(valid) do
  if type(pair.value) == "table" and #pair.value == 2 then valid_multiple = true end
end
for _, pair in ipairs(invalid) do
  if pair.label == "invalid second value" then invalid_second = true end
  if pair.label == "too many values" then too_many = true end
end
assert(valid_multiple and invalid_second and too_many, "generated cases must cover repetition")

-- An observation warning must not be mistaken for a blocked request.
local app = { name="repeat-test", mode="block", routes={{ name="test", method="GET",
  path=[[^/test$]], repeated_query="observe", query=T.object({ tag=T.string() }), no_body=true }} }
local req = { method="GET", uri="/test", query={ tag={ "a", "b" } } }
local messages, original_log = {}, ngx.log
ngx.log = function(level, ...)
  local parts = {}
  for i = 1, select("#", ...) do parts[i] = tostring(select(i, ...)) end
  messages[#messages + 1] = table.concat(parts)
  return original_log(level, ...)
end
mock.set_request(req)
core.run(app)
assert(not mock.was_denied(), "observe mode must not block")
assert(table.concat(messages):find("(observe)", 1, true), "observation must be logged")
app.routes[1].repeated_query = "reject"
mock.set_request(req)
local ok, err = pcall(core.run, app)
assert(not ok and err == mock._EXIT and mock.was_denied(), "reject mode must block")
app.mode = "log"
mock.set_request(req)
assert(pcall(core.run, app) and not mock.was_denied(), "application log mode must not block")
print("Repeated parameter validator checks passed")
