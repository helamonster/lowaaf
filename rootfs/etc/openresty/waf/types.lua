-- --------------------------------------------------------------------------------------
--
-- Lua OpenResty Web Application and API Firewall (LOWAAF)
--
-- Concept, Framework and Application Firewall Implementation by:
-- Jeremy Bryan Smith <helamonster@gmail.com>
-- <https://jeremybryansmith.com>
--
-- With assistance from: Claude Sonnet 4.6 <noreply@anthropic.com>
--
-- --------------------------------------------------------------------------------------
--
-- types.lua : Validator Factory Library : Building blocks for declaring request schemas
--
-- --------------------------------------------------------------------------------------


local ngx   = ngx
local cjson = require "cjson.safe"
local T = {}
T._registry = setmetatable({}, { __mode = "k" })  -- maps validator fn → meta table

-- base64url → standard base64, then decode (JWT uses base64url with no padding)
local function b64url_decode(s)
  s = s:gsub("%-", "+"):gsub("_", "/")
  local pad = #s % 4
  if pad == 2 then s = s .. "=="
  elseif pad == 3 then s = s .. "="
  end
  return ngx.decode_base64(s)
end

local function fail(msg)
  return false, msg
end

-- Decodes one base64url segment and JSON-parses it.
local function decode_jwt_segment(b64, path)
  local raw = b64url_decode(b64)
  if not raw then return false, path .. ": invalid base64url" end
  local obj, err = cjson.decode(raw)
  if not obj then return false, path .. ": invalid JSON (" .. tostring(err) .. ")" end
  return obj
end

-- Seconds of clock-skew tolerance when checking JWT exp.
local JWT_EXP_GRACE = 60

-- Decodes a raw JWT string, checks exp, and validates header/claims schemas.
-- Shared by T.jwt_claims() and T.bearer_jwt().
local function validate_jwt(token, path, claims_validator, header_validator)
  local dot1 = token:find(".", 1, true)
  if not dot1 then return false, path .. ": not a valid JWT" end
  local dot2 = token:find(".", dot1 + 1, true)
  if not dot2 then return false, path .. ": not a valid JWT" end
  if header_validator then
    local header, err = decode_jwt_segment(token:sub(1, dot1 - 1), path .. "[header]")
    if not header then return false, err end
    local ok, herr = header_validator(header, path .. "[header]")
    if not ok then return false, herr end
  end
  local claims, err = decode_jwt_segment(token:sub(dot1 + 1, dot2 - 1), path .. "[claims]")
  if not claims then return false, err end
  if type(claims.exp) == "number" and claims.exp < ngx.time() - JWT_EXP_GRACE then
    return false, path .. ": JWT expired (exp=" .. tostring(claims.exp) .. ")"
  end
  return claims_validator(claims, path .. "[claims]")
end

-- Compact human-readable representation of a value for deny log messages.
-- Strings are truncated at 64 chars (encrypted blobs are very long).
local function val_str(v)
  local t = type(v)
  if t == "string" then
    if #v > 64 then return "'" .. v:sub(1, 64) .. "...'" end
    return "'" .. v .. "'"
  elseif t == "number" or t == "boolean" then
    return tostring(v)
  elseif t == "table" then
    local n = #v
    return n > 0 and ("[array(" .. n .. ")]") or "[object]"
  end
  return tostring(v)
end

-- Validators read ngx.ctx.waf_verbose (set once by core.run) to decide
-- whether to include the failing value in the error message (verbose >= 2).

function T.string(opts)
  opts = opts or {}
  local fn = function(v, path)
    local verbose = ngx.ctx.waf_verbose or 0
    if type(v) ~= "string" then
      local msg = path .. " must be a string"
      if verbose >= 2 then msg = msg .. " (got: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    if opts.min and #v < opts.min then
      local msg = path .. " too short (min " .. opts.min .. ")"
      if verbose >= 2 then msg = msg .. " (value: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    if opts.max and #v > opts.max then
      local msg = path .. " too long (max " .. opts.max .. ")"
      if verbose >= 2 then msg = msg .. " (value: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    if opts.match and not ngx.re.find(v, opts.match, "jo") then
      local msg = path .. " invalid format"
      if verbose >= 2 then msg = msg .. " (value: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    if opts.not_match and ngx.re.find(v, opts.not_match, "jo") then
      local msg = path .. " contains forbidden characters"
      if verbose >= 2 then msg = msg .. " (value: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    if opts.enum and not opts.enum[v] then
      local msg = path .. " invalid value"
      if verbose >= 2 then msg = msg .. " (value: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    return true
  end
  T._registry[fn] = { type = "string", opts = opts }
  return fn
end

function T.number(opts)
  opts = opts or {}
  local fn = function(v, path)
    local verbose = ngx.ctx.waf_verbose or 0
    if type(v) ~= "number" then
      local msg = path .. " must be a number"
      if verbose >= 2 then msg = msg .. " (got: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    if opts.integer and v % 1 ~= 0 then
      local msg = path .. " must be an integer"
      if verbose >= 2 then msg = msg .. " (value: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    if opts.min and v < opts.min then
      local msg = path .. " too small (min " .. opts.min .. ")"
      if verbose >= 2 then msg = msg .. " (value: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    if opts.max and v > opts.max then
      local msg = path .. " too large (max " .. opts.max .. ")"
      if verbose >= 2 then msg = msg .. " (value: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    return true
  end
  T._registry[fn] = { type = "number", opts = opts }
  return fn
end

-- Parameterless factories below are singletons: the validator function is
-- created once at module load time and returned by every call.  This avoids
-- allocating a new closure and registry entry on every schema definition.

do
  local fn = function(v, path)
    local verbose = ngx.ctx.waf_verbose or 0
    if type(v) ~= "boolean" then
      local msg = path .. " must be a boolean"
      if verbose >= 2 then msg = msg .. " (got: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    return true
  end
  T._registry[fn] = { type = "boolean" }
  function T.boolean() return fn end
end

do
  local fn = T.string({
    match = [[^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$]]
  })
  T._registry[fn] = { type = "uuid" }
  function T.uuid() return fn end
end

do
  local fn = T.string({
    min       = 3,
    max       = 320,
    match     = [[^[^@\s]+@[^@\s]+\.[^@\s]+$]],
    not_match = "[\\x00-\\x1f\\x7f<>\"]",
  })
  T._registry[fn] = { type = "email" }
  function T.email() return fn end
end

-- passes if value is JSON null or Lua nil, otherwise delegates to inner
function T.nullable(inner)
  local fn = function(v, path)
    if v == ngx.null or v == nil then return true end
    return inner(v, path)
  end
  T._registry[fn] = { type = "nullable", inner = inner }
  return fn
end

function T.array(inner, opts)
  opts = opts or {}
  local fn = function(v, path)
    if type(v) ~= "table" then return fail(path .. " must be an array") end
    local n = #v
    if opts.min and n < opts.min then
      return fail(path .. " array too short (min " .. opts.min .. ")")
    end
    if opts.max and n > opts.max then
      return fail(path .. " array too long (max " .. opts.max .. ")")
    end
    local log_mode = ngx.ctx.waf_log_mode
    local errors = log_mode and {}
    for i = 1, n do
      local ok, err = inner(v[i], path .. "[" .. i .. "]")
      if not ok then
        if log_mode then errors[#errors + 1] = err
        else return false, err end
      end
    end
    if log_mode and errors and #errors > 0 then
      return false, table.concat(errors, "\n")
    end
    return true
  end
  T._registry[fn] = { type = "array", inner = inner, opts = opts }
  return fn
end

-- Query/form field with one or more occurrences. Unlike T.array, this also
-- accepts the scalar representation OpenResty uses for a single occurrence.
function T.repeated(inner, opts)
  opts = opts or {}
  assert(type(inner) == "function", "T.repeated requires a value validator")
  assert(type(opts.max) == "number" and opts.max >= 1 and opts.max % 1 == 0,
         "T.repeated requires a positive integer max")
  local fn = function(v, path)
    local values = type(v) == "table" and v or { v }
    local n = #values
    if n < 1 then return fail(path .. " must have at least one value") end
    if n > opts.max then return fail(path .. " has too many values (max " .. opts.max .. ")") end
    for k in pairs(values) do
      if type(k) ~= "number" or k % 1 ~= 0 or k < 1 or k > n then
        return fail(path .. " must be a list of values")
      end
    end
    local errors = ngx.ctx.waf_log_mode and {} or nil
    for i = 1, n do
      local ok, err = inner(values[i], path .. "[" .. i .. "]")
      if not ok then
        if errors then errors[#errors + 1] = err else return false, err end
      end
    end
    if errors and #errors > 0 then return false, table.concat(errors, "\n") end
    return true
  end
  T._registry[fn] = { type = "repeated", inner = inner, opts = opts }
  return fn
end

-- Validates a table with arbitrary string keys, all mapped to the same value type.
-- Use when keys are dynamic (e.g. IDs) and only the value shape is known.
function T.dict(value_validator)
  local fn = function(v, path)
    if type(v) ~= "table" then return fail(path .. " must be an object") end
    local log_mode = ngx.ctx.waf_log_mode
    local errors = log_mode and {}
    for key, val in pairs(v) do
      local ok, err = value_validator(val, path .. "." .. tostring(key))
      if not ok then
        if log_mode then errors[#errors + 1] = err
        else return false, err end
      end
    end
    if log_mode and errors and #errors > 0 then
      return false, table.concat(errors, "\n")
    end
    return true
  end
  T._registry[fn] = { type = "dict", inner = value_validator }
  return fn
end

-- schema: { key = validator, ... }
-- opts.required: { key = true, ... } for mandatory keys
-- unknown keys are always rejected
-- All violations are collected and returned as a newline-joined string so that
-- callers (check_body, check_query) can log each one separately via deny().
function T.object(schema, opts)
  opts = opts or {}
  local fn = function(v, path)
    local verbose = ngx.ctx.waf_verbose or 0
    if type(v) ~= "table" then return fail(path .. " must be an object") end
    local log_mode = ngx.ctx.waf_log_mode
    local errors = log_mode and {}
    for key, _ in pairs(v) do
      if not schema[key] then
        local msg = path .. "." .. tostring(key) .. " is not an allowed key"
        if verbose >= 2 then msg = msg .. " (value: " .. val_str(v[key]) .. ")" end
        if log_mode then errors[#errors + 1] = msg
        else return fail(msg) end
      end
    end
    for key, validator in pairs(schema) do
      local value = v[key]
      if value ~= nil then
        local ok, err = validator(value, path .. "." .. key)
        if not ok then
          if log_mode then errors[#errors + 1] = err
          else return false, err end
        end
      elseif opts.required and opts.required[key] and ngx.ctx.waf_enforce_required ~= false then
        local msg = path .. "." .. key .. " is required"
        if log_mode then errors[#errors + 1] = msg
        else return fail(msg) end
      end
    end
    if log_mode and #errors > 0 then return false, table.concat(errors, "\n") end
    return true
  end
  T._registry[fn] = { type = "object", schema = schema, opts = opts }
  return fn
end

-- ---------------------------------------------------------------------------
-- Combinators
-- ---------------------------------------------------------------------------

-- Wraps a base validator with an additional cross-field check function.
-- check_fn(v, path) → ok, err runs only when base passes.
-- invalid_hints: optional array of { value, label } — known-bad inputs that
--   pass base but fail check_fn; included in gen.invalid_values output.
-- valid_hints:   optional array of { value, label } — coordinated multi-field
--   variants that single-field substitution cannot produce (e.g. cipher type
--   bodies that require changing both `type` and its sub-object together);
--   included in gen.valid_values output.
function T.with_check(base, check_fn, invalid_hints, valid_hints)
  local fn = function(v, path)
    local ok, err = base(v, path)
    if not ok then return false, err end
    return check_fn(v, path)
  end
  T._registry[fn] = {
    type          = "with_check",
    base_meta     = T._registry[base],
    invalid_hints = invalid_hints or {},
    valid_hints   = valid_hints   or {},
  }
  return fn
end

-- ---------------------------------------------------------------------------
-- Common format validators (all parameterless — singletons)
-- ---------------------------------------------------------------------------

-- Semantic version (semver.org): MAJOR.MINOR.PATCH[-prerelease][+build]
do
  local fn = T.string({
    max   = 128,
    match = [[^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$]],
  })
  T._registry[fn] = { type = "semver" }
  function T.semver() return fn end
end

-- HTTP or HTTPS URL (RFC 3986 character set)
-- unreserved: A-Za-z0-9 - . _ ~
-- gen-delims: : / ? # [ ] @
-- sub-delims: ! $ & ' ( ) * + , ; =
-- percent-encoding: %
do
  local fn = T.string({
    max   = 2048,
    match = [[^https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+$]],
  })
  T._registry[fn] = { type = "url" }
  function T.url() return fn end
end

-- JSON Web Token (RFC 7519): three base64url segments separated by dots.
-- Use T.jwt_claims(schema) instead when you want to validate payload contents.
do
  local fn = T.string({
    max   = 8192,
    match = [[^[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*$]],
  })
  T._registry[fn] = { type = "jwt" }
  function T.jwt() return fn end
end

-- Like T.jwt() but also decodes, validates header/payload schemas, and checks exp.
-- T.jwt_claims(claims_schema)               -- validate payload only
-- T.jwt_claims(claims_schema, header_schema) -- validate both
function T.jwt_claims(claims_schema, header_schema)
  local claims_validator = T.object(claims_schema)
  local header_validator = header_schema and T.object(header_schema)
  local fn = function(v, path)
    if type(v) ~= "string" then return false, path .. " must be a string" end
    return validate_jwt(v, path, claims_validator, header_validator)
  end
  T._registry[fn] = { type = "jwt_claims", claims_validator = claims_validator, header_validator = header_validator }
  return fn
end

-- Validates an "Authorization: Bearer <jwt>" header value.
-- Strips the "Bearer " prefix, then applies the same decode + exp + schema checks
-- as T.jwt_claims().
function T.bearer_jwt(claims_schema, header_schema)
  local claims_validator = T.object(claims_schema)
  local header_validator = header_schema and T.object(header_schema)
  local fn = function(v, path)
    if type(v) ~= "string" then return false, path .. " must be a string" end
    if v:sub(1, 7) ~= "Bearer " then
      return false, path .. ": must start with 'Bearer '"
    end
    return validate_jwt(v:sub(8), path, claims_validator, header_validator)
  end
  T._registry[fn] = { type = "bearer_jwt", claims_validator = claims_validator, header_validator = header_validator }
  return fn
end

-- BCP 47 language tag: e.g. "en", "en-US", "zh-Hant", "sr-Latn-CS"
do
  local fn = T.string({
    max   = 35,
    match = [[^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$]],
  })
  T._registry[fn] = { type = "lang_tag" }
  function T.lang_tag() return fn end
end

-- Standard base64-encoded data (RFC 4648). Pass opts.max to cap length.
function T.base64(opts)
  opts = opts or {}
  local fn = T.string({
    max   = opts.max or 65536,
    match = [[^[A-Za-z0-9+/]*={0,2}$]],
  })
  T._registry[fn] = { type = "base64", opts = opts }
  return fn
end

-- ---------------------------------------------------------------------------
-- HTTP header helpers
-- ---------------------------------------------------------------------------

-- Headers that browsers and HTTP clients send on every request.
-- Use as defaults.allowed_headers in an app policy to enforce a name whitelist.
local _common_request_headers = {
  "accept",
  "accept-encoding",
  "accept-language",
  "authorization",
  "cache-control",
  "connection",
  "cookie",
  "dnt",
  "priority",
  "sec-gpc",
  "if-match",
  "if-modified-since",
  "if-none-match",
  "if-range",
  "if-unmodified-since",
  "origin",
  "pragma",
  "range",
  "referer",
  "sec-ch-ua",
  "sec-ch-ua-mobile",
  "sec-ch-ua-platform",
  "sec-ch-ua-full-version-list",
  "sec-ch-ua-arch",
  "sec-ch-ua-bitness",
  "sec-fetch-dest",
  "sec-fetch-mode",
  "sec-fetch-site",
  "sec-fetch-user",
  "sec-fetch-storage-access",
  "te",
  "upgrade",
  "upgrade-insecure-requests",
  "user-agent",
  -- WebSocket upgrade headers
  "sec-websocket-key",
  "sec-websocket-version",
  "sec-websocket-extensions",
  "sec-websocket-protocol",
  -- Service Worker spec (https://w3c.github.io/ServiceWorker/#service-worker-script-request) -
  -- browsers send this on the request that fetches/updates a site's own
  -- service worker script; confirmed live: a real Jellyfin web client's
  -- GET /web/serviceworker.js got denied for it. Not app-specific - any
  -- app serving a service worker (a growing pattern for self-hosted PWAs)
  -- would hit the same false positive.
  "service-worker",
}

function T.common_request_headers()
  return _common_request_headers
end

-- Headers added by reverse proxies (nginx, HAProxy, load balancers, CDNs).
-- Include alongside common_request_headers() when OpenResty sits behind
-- another proxy: T.merge_headers(T.common_request_headers(), T.common_proxy_headers())
local _common_proxy_headers = {
  "forwarded",              -- RFC 7239 structured forwarding
  "via",                    -- HTTP intermediary chain
  "x-forwarded-for",        -- client IP chain (de-facto standard)
  "x-forwarded-host",       -- original Host header
  "x-forwarded-port",       -- original port
  "x-forwarded-proto",      -- original scheme (http/https)
  "x-real-ip",              -- single client IP (nginx convention)
  "x-request-id",           -- request tracing
  "x-correlation-id",       -- distributed tracing
  "x-amzn-trace-id",        -- AWS ALB / X-Ray
  "x-cloud-trace-context",  -- GCP Cloud Trace
  "x-b3-traceid",           -- Zipkin/Jaeger B3 tracing
  "x-b3-spanid",
  "x-b3-parentspanid",
  "x-b3-sampled",
}

function T.common_proxy_headers()
  return _common_proxy_headers
end

-- Flatten one or more header name lists into a single array.
-- Usage: T.merge_headers(T.common_request_headers(), T.common_proxy_headers())
function T.merge_headers(...)
  local result = {}
  for i = 1, select("#", ...) do
    for _, name in ipairs(select(i, ...)) do
      result[#result + 1] = name
    end
  end
  return result
end

-- ---------------------------------------------------------------------------
-- Content-Type validators (singletons — no parameters)
-- Ordinary string validators; use them in headers = { ["Content-Type"] = ... }
-- or rely on the route-level content_type / content_types shorthand which
-- generates the same check internally.
-- ---------------------------------------------------------------------------

do
  local fn = T.string({ max = 256, match = [[^application/json]] })
  function T.content_type_json() return fn end
end

do
  local fn = T.string({ max = 256, match = [[^application/x-www-form-urlencoded]] })
  function T.content_type_form() return fn end
end

do
  local fn = T.string({ max = 512, match = [[^multipart/form-data]] })
  function T.content_type_multipart() return fn end
end

do
  local fn = T.string({ max = 256, match = [[^application/octet-stream]] })
  function T.content_type_octet_stream() return fn end
end

-- ---------------------------------------------------------------------------
-- Authorization header helpers (singletons — no parameters)
-- ---------------------------------------------------------------------------

-- ISO 8601 datetime with a UTC designator or numeric timezone offset.
do
  local fn = T.string({ max=32, match=[[^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$]] })
  T._registry[fn] = { type = "iso8601" }
  function T.iso8601() return fn end
end

do
  local fn = T.string({ max = 2048, match = [[^Bearer [A-Za-z0-9\-._~+/]+=*$]] })
  T._registry[fn] = { type = "bearer_token" }
  function T.bearer_token() return fn end
end

-- ---------------------------------------------------------------------------
-- Sec-GPC header (Global Privacy Control — https://privacycg.github.io/gpc-spec/)
-- Browsers send this only when the user has opted in; the spec mandates value "1".
-- ---------------------------------------------------------------------------
do
  local fn = T.string({ max=1, enum={ ["1"]=true } })
  T._registry[fn] = { type = "sec_gpc" }
  function T.sec_gpc() return fn end
end

--
-- Sec-Fetch-Storage-Access is a relatively new browser-generated Fetch Metadata request header related to the Storage Access API. It tells the server whether a cross-site request currently has access to unpartitioned (third-party) cookies.
--
-- The header is a token and has exactly three valid values:
--
-- Value      Meaning Cookies Available?
-- none       The context has not been granted storage access permission.     ❌ No
-- inactive   The context has storage-access permission, but it has not activated it for this request.        ❌ No
-- active     The context has activated storage access and may use unpartitioned cookies.     ✅ Yes
--
-- These are the only currently defined values. Servers are encouraged to ignore unknown values for forward compatibility rather than rejecting the request.
--
do
  local fn = T.string({ max=8, enum={
    ["none"] = true,
    ["inactive"]     = true,
    ["active"] = true,
  }})
  T._registry[fn] = { type = "sec_fetch_storage_access" }
  function T.sec_fetch_storage_access() return fn end
end

-- ---------------------------------------------------------------------------
-- HTTP Priority header (RFC 9218 Extensible Prioritization Scheme)
-- Structured Field Dictionary with two known members:
--   u=<0-7>  urgency (integer)
--   i        incremental flag; bare "i" means true, "i=?1"/"i=?0" explicit
-- Either member is optional; both orders are permitted.
-- Examples: "u=3"  "u=5, i"  "u=0, i=?1"  "i"  "i=?0, u=7"
-- ---------------------------------------------------------------------------
do
  local fn = T.string({
    max   = 32,
    match = [[^(?:u=[0-7](?:,\s*i(?:=\?[01])?)?|i(?:=\?[01])?(?:,\s*u=[0-7])?)$]],
  })
  T._registry[fn] = { type = "http_priority" }
  function T.http_priority() return fn end
end

-- ---------------------------------------------------------------------------
-- Query-parameter helpers
-- ---------------------------------------------------------------------------

-- Boolean query param: browsers send the strings "true" or "false"; a bare
-- ?param with no value arrives as an empty string. Wraps T.nullable because
-- an absent optional param arrives as nil from ngx.req.get_uri_args().
do
  local fn = T.nullable(T.string({ max=5, match=[[^(?:true|false)?$]] }))
  T._registry[fn] = { type = "bool_query" }
  function T.bool_query() return fn end
end

-- Numeric query/form param: values from ngx.req.get_uri_args() / get_post_args()
-- are always strings (e.g. "10"), never a real Lua number the way a JSON body
-- field decoded by cjson would be — T.number() requires type(v)=="number" and
-- so is the wrong validator here. This checks that the string parses as a
-- number (optionally integer) within range instead.
function T.number_query(opts)
  opts = opts or {}
  local fn = function(v, path)
    local verbose = ngx.ctx.waf_verbose or 0
    if type(v) ~= "string" then
      return fail(path .. " must be a string")
    end
    local n = tonumber(v)
    if not n then
      local msg = path .. " must be numeric"
      if verbose >= 2 then msg = msg .. " (got: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    if opts.integer and n % 1 ~= 0 then
      return fail(path .. " must be an integer")
    end
    if opts.min and n < opts.min then
      return fail(path .. " too small (min " .. opts.min .. ")")
    end
    if opts.max and n > opts.max then
      return fail(path .. " too large (max " .. opts.max .. ")")
    end
    return true
  end
  T._registry[fn] = { type = "number_query", opts = opts }
  return fn
end

-- JSON body field typed as serde's untagged NumberOrString: some servers
-- (e.g. Vaultwarden) deliberately accept either a JSON number or a numeric
-- string for a given field because real clients are inconsistent about which
-- they send. Unlike T.number_query (query/form params, always strings) this
-- is for JSON bodies where a real Lua number is also a legitimate input.
function T.number_or_string(opts)
  opts = opts or {}
  local fn = function(v, path)
    local verbose = ngx.ctx.waf_verbose or 0
    local n
    if type(v) == "number" then
      n = v
    elseif type(v) == "string" then
      n = tonumber(v)
      if not n then
        local msg = path .. " must be numeric"
        if verbose >= 2 then msg = msg .. " (got: " .. val_str(v) .. ")" end
        return fail(msg)
      end
    else
      local msg = path .. " must be a number or numeric string"
      if verbose >= 2 then msg = msg .. " (got: " .. val_str(v) .. ")" end
      return fail(msg)
    end
    if opts.integer and n % 1 ~= 0 then
      return fail(path .. " must be an integer")
    end
    if opts.min and n < opts.min then
      return fail(path .. " too small (min " .. opts.min .. ")")
    end
    if opts.max and n > opts.max then
      return fail(path .. " too large (max " .. opts.max .. ")")
    end
    return true
  end
  T._registry[fn] = { type = "number_or_string", opts = opts }
  return fn
end

-- Accepts any value; use T.nullable(T.any()) to also accept null.
do
  local fn = function(v, path) return true end
  T._registry[fn] = { type = "any" }
  function T.any() return fn end
end

-- ---------------------------------------------------------------------------
-- Path-pattern regex fragments
-- These are plain strings, not validator functions.  Concatenate them into
-- route path patterns:  "^/api/ciphers/" .. T.uuid_re .. "$"
-- ---------------------------------------------------------------------------

-- Standard UUID (8-4-4-4-12 hex, any variant/version)
T.uuid_re = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"

-- Base64url file ID up to 64 characters (used for attachment and Send file IDs)
T.fileid_re = "[a-zA-Z0-9_-]{1,64}"

return T
