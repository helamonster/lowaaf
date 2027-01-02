# openresty-waaapi-firewall

A **positive-security Web Application and API Firewall (WAAAPI)** framework for OpenResty, plus per-application policy definitions built on top of it.

The security model is **deny-by-default**: in block mode, requests passing through LOWAAF must match a declared route and pass its configured validation. Policies whitelist an intended API surface rather than blacklisting known-bad patterns; their coverage and schema strictness vary.


## Project layout

```
rootfs/etc/openresty/waf/
  core.lua          # app-agnostic engine: routing, parsing, validation dispatch, deny/log
  types.lua         # reusable type-validator factories
  apps/
    vaultwarden.lua # declarative route+schema policy for Vaultwarden
    jellyfin.lua    # declarative route+schema policy for Jellyfin
    mediawiki.lua   # declarative route+schema policy for MediaWiki
    gitea.lua       # REST API, web UI, and git smart-HTTP/LFS policy
    mediawiki/      # generated MediaWiki policy modules
    gitea/          # generated Gitea policy modules
```

The nginx config for each application loads the framework with two lines:

```nginx
access_by_lua_block {
    local core = require "waf.core"
    local app  = require "waf.apps.vaultwarden"
    core.run(app)
}
```


## Framework modules

### types.lua — validator factories

Returns a table `T` of factory functions. Each factory returns a `function(value, path) -> ok, err` validator:

| Factory | Key options |
|---|---|
| `T.string(opts)` | `min`, `max`, `match` (regex), `not_match`, `enum` |
| `T.number(opts)` | `min`, `max`, `integer` |
| `T.boolean()` | — |
| `T.uuid()` | wraps `T.string` with UUID regex |
| `T.email()` | wraps `T.string` with email constraints |
| `T.nullable(inner)` | passes if value is nil/null, else delegates to `inner` |
| `T.array(inner, opts)` | `max` (array length); validates each element with `inner` |
| `T.repeated(inner, opts)` | query/form values; required `max`; validates every occurrence |
| `T.object(schema, opts)` | rejects unknown keys; validates known keys; `opts.required` |

### core.lua — engine

`core.run(app)` checks the global method and finds the first matching route. It then checks the client IP, query parameters, headers, and body against the applicable policy. Body checks include content type, size, no-body enforcement, and configured JSON or form schemas. An unmatched route is denied with 404 in block mode.

In `mode = "log"` the engine logs what would be denied but does not block. `mode = "block"` is the project default (including the engine's own fallback when `app.mode` is unset) — a new or heavily-revised app policy should be deliberately set to `mode = "log"` first and run against real traffic until false positives stop surfacing, then switched to `block` (or have the line removed, since `block` is now the default).

`repeated_query` and `repeated_form` can be configured in app defaults or overridden on a route: `observe` logs repetitions, `reject` denies them, `validate` accepts repetitions only for explicitly declared `T.repeated` fields, and `off` retains legacy behavior. Alias groups detect equivalent names but do not add them to a schema. See the README for parser limits, multipart constraints, and rollout details. Vaultwarden currently observes repeated queries and login-form aliases; existing form validation still applies.

### apps/<name>.lua — app policy

App policies assemble declarative routes and validators; larger policies may load generated modules. Basic shape:

```lua
local T = require "waf.types"

return {
  name = "appname",
  mode = "log",   -- "log" | "block" — default is "block"; set "log" explicitly while validating a new/changed policy

  defaults = {
    max_body         = 1024 * 1024,
    allowed_methods  = { GET=true, POST=true, PUT=true, DELETE=true, OPTIONS=true },
  },

  routes = {
    {
      name          = "human-readable label",
      methods       = { "POST" },             -- or singular: method = "POST"
      paths         = { [[^/some/path$]] },   -- or singular: path = ...
      content_types = { "application/json" }, -- optional
      no_body       = false,                  -- true to reject any body
      allow_ips     = { "10.0.0.0/8" },       -- optional IP allowlist
      max_body      = 65536,                  -- optional override
      json_schemas  = { T.object({...}) },    -- or singular: json = ...
      form_schemas  = { T.object({...}) },    -- or singular: form = ...
    },
  }
}
```

Route fields all support **singular or plural aliases** (`method`/`methods`, `path`/`paths`, etc.). The engine normalizes them internally.


## Implementation phases (per app)

1. URI + method whitelist (deny everything not in the route table)
2. Admin endpoint IP lockdown
3. Content-type and body-size enforcement
4. Query/form key whitelist
5. JSON top-level key whitelist
6. Nested JSON schema validation
7. Value-level restrictions (enums, length limits, regex formats)
8. Run in `mode = "log"` against real traffic, then flip to `mode = "block"` (the project default)


## Testing and generated policies

`bash tools.sh offline-test [app]` runs the mock-based suite, and `bash tools.sh online-test-full [app]` runs against the Docker stack. See `README.md` and `bash tools.sh` for setup and command details.

`bash tools.sh vaultwarden-release-check` runs the Vaultwarden release verification workflow with a separate disposable Docker stack. Its summary treats missing or skipped checks as incomplete and returns nonzero. It invokes the CLI integration test with `--no-reset` and does not reset the regular test stack.

`bash tools.sh online-test-web` runs the isolated Vaultwarden web-client vault, authentication, key-rotation, notification, and Send workflows. The vault test registers a disposable V2 account and verifies item and attachment readback after logout and login. The authentication test exercises passkey and WebAuthn two-step login with a Chromium virtual authenticator. The key-rotation test changes a V2 account’s master password, rotates its key, and verifies item decryption after login. Both this command and `vaultwarden-release-check` accept `--vnc` for a private, localhost-only read-only viewer, `--vnc-port PORT`, `--slow-mo MS`, or `--headless`. `LOWAAF_WEB_HEADFUL=1` still uses an existing display; `LOWAAF_WEB_SLOWMO` slows all browser workflows in milliseconds.

`bash tools.sh docker-test-up vaultwarden` starts only Vaultwarden and OpenResty in the regular test stack; omit the argument to start all applications. `bash tools.sh docker-test-down vaultwarden` removes only those two containers and retains their volumes. `bash test/docker_vaultwarden_only.sh` checks startup without optional backends and their later DNS resolution in an isolated Docker project.

`bash test/repeated_http.sh` runs the repeated-parameter integration checks against a temporary local OpenResty process; it does not require the Docker stack.

`python3 test/vaultwarden_websocket.py` checks anonymous Vaultwarden notification WebSocket upgrades through the local stack. Set `VW_TEST_TOKEN_FILE` to a file containing a test access token to also check the authenticated hub. This checks upgrades only, not notification delivery.

MediaWiki and Gitea use generated route modules. Their extraction and generation tools live under `notes/apps/`; use the appropriate regeneration commands in `tools.sh` when changing generated output.

`core.ipset_deny_hook` provides an optional IP-ban hook for deployments that configure ipset.


## Deployment context

- Home lab, self-hosted services behind OpenResty
- Services are WireGuard-accessible; some are also internet-facing
- OpenResty's `lua_package_path` should include `/etc/openresty/?.lua`
- No Cloudflare or third-party WAF in the stack
