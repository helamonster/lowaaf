# LOWAAF — Lua OpenResty Web Application and API Firewall

**A Positive Security Model, Whitelist Approach application firewall framework for [OpenResty](https://openresty.org), with declarative per-application policy definitions written in Lua.**

---

## What Is It?

LOWAAF is a web application and API firewall framework that runs inside [OpenResty](https://openresty.org) (the Nginx/Lua platform). It sits in front of web applications as a reverse proxy and applies a declarative policy to requests routed through it, checking the method, URI, and configured header, query, and body rules before forwarding them to the application.

Unlike traditional WAFs, LOWAAF is built on a **Positive Security Model**: every request is **denied by default**. A request is only permitted if it explicitly matches a declared route *and* passes all configured validation checks. There is no blacklist, no signature database, and no pattern matching against known exploits. Instead, you define exactly what your application is allowed to receive — and everything else is rejected.

---

## Why This Exists

This project grew out of a personal need. I self-host a number of services — a password manager, a media server, a wiki, and others — and I wanted a meaningful security layer in front of them that I could trust and understand completely. I didn't want to route my traffic through a third-party cloud WAF. I didn't want the complexity and false-positive noise of a generic rule set that knows nothing about my specific applications. And I didn't want to rely solely on hoping that the upstream application developers had caught every vulnerability before an attacker did.

What I wanted was a firewall that **knows exactly what my application's API looks like** and blocks anything that doesn't fit — not because it resembles a known attack pattern, but because it simply isn't a request my application should ever receive.

This framework is the result of formalizing that idea into a reusable, extensible system.

---

## The Design Tradeoff

Signature-based rules can provide broad protection without a detailed application policy. LOWAAF takes an application-specific approach: it can reject requests that fall outside a policy even when no attack signature exists. The tradeoff is that policies must be maintained as applications and clients change.

A policy can reduce exposure to unexpected request shapes, but it cannot guarantee that an allowed request is safe. Legitimate traffic can also be blocked if a route or schema is incomplete, so new and substantially changed policies are exercised in log mode before enforcement.

---

## The Positive Security Model

LOWAAF takes the opposite approach. Rather than asking *"does this request look malicious?"*, it asks *"is this request something my application should ever receive?"*

This is the **Whitelist Approach**: policies declare allowed routes and methods, with configurable validation for headers, query parameters, and body fields. In block mode, requests that do not match the configured policy are denied, regardless of whether they look like an attack.

This approach aligns with **Zero Trust** principles: no request is trusted by default, and every request must prove it belongs before it is forwarded to the application. The framework doesn't trust the client, it doesn't trust that the request is well-formed, and it doesn't trust that the application will handle unexpected input safely.

The practical effect is significant:

- **Some unknown attack vectors can be blocked without attack-specific signatures.** For example, a request requiring an undeclared route or field can be denied. A vulnerability triggered through an allowed request may still reach the application.
- **The policy is readable and auditable.** Application policies use human-readable Lua declarations, including generated modules for larger applications. They can be reviewed to understand what the firewall permits.
- **False positives can be reduced through application-specific tuning.** Policies must be kept in sync with the application and its clients; legitimate requests can be blocked when routes or schemas are incomplete.
- **Protection is application-aware.** The policy can validate not just that a field is present, but its type, length, format, and allowed values — providing deep request inspection that generic WAFs cannot achieve.

---

## How It Works

LOWAAF runs as an `access_by_lua_block` handler inside an OpenResty `location` block. Before every request is proxied to the upstream application, the framework:

1. Checks the HTTP method against the application's globally allowed methods
2. Matches the request URI and method against the declared route table
3. Validates the client IP against any per-route allowlists (e.g., restricting admin endpoints to private networks)
4. Validates request headers — both the set of header names (allowlist) and their values (format validators)
5. Validates the request body — size limits, JSON schema, or form field schema

If any check fails, the request is denied. `block` is the project default — a brand new or heavily-revised policy is deliberately started in `log` mode instead, so violations are logged but requests still pass through, letting you validate the policy against real traffic before flipping it to `block`. In `block` mode, violations result in a `4xx` response and the request never reaches the application.

```nginx
location /
{
    access_by_lua_block
    {
        local core = require "waf.core"
        local app  = require "waf.apps.vaultwarden"
        core.run(app)
    }
    proxy_pass http://127.0.0.1:8989;
}
```

### Log verbosity

Each app policy can set `verbose` to control the detail included in WAF logs:

- `0` (default) omits verbosity-controlled request values from validation messages.
- `1` also includes rejected header values and query values on routes that disallow query parameters.
- `2` adds validator value details and logs allowed headers and query values at the INFO level, when INFO logging is enabled.

For troubleshooting, set the desired level in the app policy and reload OpenResty. Higher verbosity can expose credentials and other sensitive data; protect the logs and return to `0` when detailed debugging is no longer needed. Level `0` is not a guarantee that logs contain no sensitive data: some diagnostics include values regardless of verbosity, and OpenResty or proxy access logs can include request URIs and query strings.


---

## Framework Structure

```
waf/
  core.lua          # Engine — validates requests against an app policy
  types.lua         # Validator factory library — composable building blocks
  apps/
    vaultwarden.lua # Policy definition for Vaultwarden
    jellyfin.lua    # Policy definition for Jellyfin
    mediawiki.lua   # Policy definition for MediaWiki   (+ apps/mediawiki/  — generated modules)
    gitea.lua       # Policy definition for Gitea       (+ apps/gitea/     — generated module)

test/
  runner.lua        # Test suite — runs offline (mock_ngx) or online (http_client)
  gen.lua           # Test-case generator — derives invalid variants from valid schema
  mock_ngx.lua      # Stub for the OpenResty `ngx` API (offline mode)
  http_client.lua   # Cosocket HTTP client (online mode)

docker/
  docker-compose.yml  # OpenResty + Vaultwarden + MediaWiki test stack
  nginx.conf           # Nginx config with a WAF-gated listener per app
  mediawiki/            # MediaWiki test backend (Dockerfile + entrypoint)
  gitea/                 # Gitea test backend (own compose file, joined to the shared network)

notes/apps/<name>/
  # For apps whose route table is generated rather than hand-written
  # (mediawiki, gitea): the extraction/generation pipeline that produces
  # apps/<name>/*.lua from the upstream application's own source — a live
  # introspection API for MediaWiki, a checked-in Swagger spec for Gitea.
```

### types.lua — Validator Factories

`types.lua` provides composable validator factories. Each factory returns a `function(value, path) -> true | false, err` that can be used anywhere in a policy definition.

```lua
local T = require "waf.types"

-- primitives
T.string({ min=1, max=256, match=[[^[a-z]+$]] })
T.number({ integer=true, min=0, max=100 })
T.boolean()
T.uuid()
T.email()

-- composites
T.nullable(T.uuid())
T.array(T.uuid(), { max=200 })
T.object({ name = T.string({ max=256 }), active = T.boolean() })
T.repeated(T.string({ max=64 }), { max=10 }) -- repeated query/form field

-- HTTP helpers
T.common_request_headers()   -- standard browser header name list
T.common_proxy_headers()     -- reverse-proxy header name list
T.merge_headers(...)         -- flatten multiple lists
T.content_type_json()        -- Content-Type value validators
T.bearer_token()             -- Authorization: Bearer format
```

### App Policy Files — Declarative and Readable

Each application policy returns a Lua table of routes and validators. Larger policies may assemble that table from generated or shared modules. The framework handles request parsing, validation, and enforcement.

```lua
local T = require "waf.types"

return {
  name = "myapp",
  mode = "log",   -- switch to "block" after validating against real traffic

  defaults = {
    max_body        = 1024 * 1024,
    allowed_methods = { GET=true, POST=true, PUT=true, DELETE=true },
    allowed_headers = T.common_request_headers(),
    headers = {
      ["User-Agent"] = T.string({ max=512, match=[[Mozilla/5\.0]] }),
    },
  },

  routes = {
    {
      name         = "login",
      method       = "POST",
      path         = [[^/api/login$]],
      content_type = "application/json",
      json = T.object({
        username = T.email(),
        password = T.string({ max=1024 }),
      }),
    },
    {
      name    = "dashboard",
      method  = "GET",
      path    = [[^/dashboard$]],
      no_body = true,
    },
  }
}
```

For a small application, the whole policy is one hand-written file like the one above. For a large one, hand-writing hundreds of routes stops being practical — MediaWiki's and Gitea's policies are instead mostly **generated** from the upstream application's own source (a live introspection API for MediaWiki's `api.php`, a checked-in Swagger spec for Gitea's REST API), with only the genuinely app-specific parts — shared field definitions, header rules, route assembly — hand-maintained in `apps/<name>.lua`. The generated pieces still return the exact same declarative shape shown above; nothing about `core.lua` or `types.lua` changes to support this, it's purely a difference in how the `routes` table gets built.

For a route that accepts either no body or a validated body, set `optional_body = true` alongside its JSON or form schema. A nonempty body still passes the configured content-type, size, and schema checks. Do not combine this option with `no_body = true`, which rejects bodies.

### Repeated query and form parameters

Policies can opt in to duplicate handling separately for query parameters and form fields, at the app `defaults` level or on an individual route. A route setting overrides the app default:

```lua
{
  name = "search",
  method = "GET",
  path = [[^/search$]],
  repeated_query = "validate",
  query = T.object({
    tag = T.repeated(T.string({ max=64 }), { max=10 }),
  }),
  no_body = true,
}
```

The available `repeated_query` and `repeated_form` modes are:

- `"observe"` logs detected repetitions without changing the existing validation or enforcement behavior. Its warning identifies the parameter but does not add its values to the message.
- `"reject"` rejects repeated fields, including identical values. Query repetition can be rejected on a route without a query schema; form handling requires a form schema.
- `"validate"` allows repetition only for fields explicitly declared with `T.repeated`; each value must pass its validator and the required `max` limits the number of occurrences. Other fields remain single-valued. A query or form schema is required.
- `"off"` disables an inherited app default for that route and retains the legacy behavior.

For example, `repeated_query = "reject"` on the app defaults checks each matched route's query string and denies duplicate names when the app is in block mode. A route can override that setting. A policy can instead use `"validate"` on routes that intentionally accept repeated values, with `T.repeated` declaring which fields may repeat.

Without one of these settings, existing behavior is unchanged: repeated query values are flattened to the first value when a query schema is checked, and forms are handled by their existing schemas. The selected mode does not override the app's `log` or `block` mode: in log mode, violations are reported and requests continue upstream.

`T.repeated` accepts a single value or a list, as returned by OpenResty for repeated fields. A custom cross-field validator receives that original scalar-or-list shape. `T.array` and `T.any` do not implicitly permit repeated fields in `"validate"` mode. Requests are forwarded unchanged; validation does not rewrite them.

For an upstream that treats different names as the same field, set `query_repeat_aliases` or `form_repeat_aliases` on the route or in `defaults`, for example `{{ "grant_type", "granttype" }}`. Names in these explicit groups are compared case-insensitively after decoding. In `"reject"` mode a collision is rejected; `"validate"` also rejects different aliases appearing together because their upstream interpretation may be ambiguous. Alias groups detect collisions; they do not automatically add names to a schema.

When repeat handling is enabled, query parsing is limited to 100 arguments and URL-encoded form parsing to 200 fields; opt-in multipart enforcement permits up to 200 parts. `"reject"` and `"validate"` reject truncated parses. `"observe"` reports exceeded limits and preserves legacy behavior, including its existing parser limits. Legacy routes without an opt-in retain their existing parsing behavior. Opt-in multipart enforcement uses a conservative parser and rejects ambiguous or malformed multipart syntax; it validates file-part filenames, not file contents. Test actual clients before enabling it on uploads.

Vaultwarden currently observes repeated query parameters and login-form aliases without enabling new duplicate enforcement. Existing form schemas can still reject duplicates as before. Observe real traffic before changing these settings to an enforcing mode. As with other warnings, OpenResty may attach the request URI to its error log; protect logs that may contain sensitive query parameters.

Only parameters actually sent in the HTTP request are checked. In a URL such as `https://example.com/#/vault?tag=a&tag=b`, the portion after `#` is a browser fragment and is not sent to OpenResty. To test a repeated query parameter, it must appear before `#`, for example `https://example.com/?tag=a&tag=b#/vault`. Observation of duplicates does not by itself reject unknown query names: that requires a query schema or `no_query` on the matched route.

---

## Testing

The test suite covers every declared route and generates thousands of cases automatically — valid requests that must be allowed, and invalid variants that must be denied.

### Offline tests (no Docker required)

The runner uses a mock of the OpenResty `ngx` API so tests run entirely in `resty` without a live server:

```bash
bash tools.sh offline-test              # all apps
bash tools.sh offline-test vaultwarden  # one app
resty -I rootfs/etc/openresty test/vaultwarden_1375.lua  # focused Vaultwarden regressions
bash test/repeated_http.sh              # real OpenResty repeated-parameter checks
python3 test/test_gitea_password_generation.py  # generator password-bound checks
```

The Vaultwarden offline run also includes focused regression checks for recent route, request-body, and client User-Agent compatibility fixes.

For each route the suite:
1. Sends a valid baseline request and verifies it is allowed
2. Sends the wrong HTTP method and verifies it is denied
3. Sends unknown headers and verifies they are denied
4. Generates every declared header validator's invalid variants (bad format, wrong length, value not in enum, CRLF injection, ESC chars, …)
5. Tests the IP allowlist on admin-only routes
6. Tests body-size enforcement
7. Sends a body to `no_body` routes and verifies denial
8. Tests JSON schema invalids — missing required fields, extra unknown fields, wrong types, out-of-range values, invalid UUIDs, invalid emails, …
9. Tests form/query-string schema invalids
10. Tests malformed JSON and malformed form bodies

An earlier offline run covered **2,108 routes and 209,674 cases** across all four policies: 209,670 passed and four were skipped. Counts change as policies and generated tests evolve.

### Online tests (live Docker stack)

`online-test-full` sends real HTTP requests through the WAF inside OpenResty and inspects the `X-WAF: block` response header to distinguish WAF denials from application responses:

The local Vaultwarden 1.38.0 service enables WebSocket notifications and the experimental `pm-32009-new-item-types` client flag for testing bank account, driver's license, and passport items. The WAF policy accepts their request schemas; validate the complete workflows with real clients. The local proxy forwards both notification hubs to Vaultwarden's main HTTP port and passes the WebSocket upgrade headers.

```bash
bash tools.sh docker-test-up vaultwarden  # start only Vaultwarden and OpenResty
bash tools.sh online-test-full vaultwarden  # Vaultwarden over HTTPS, port 8443
bash tools.sh docker-test-down vaultwarden  # remove those containers; keep volumes
```

The Vaultwarden-only command does not build or start MediaWiki, Gitea, or Jellyfin. Their proxy listeners remain configured but return an upstream error while their backends are unavailable. Optional backends are resolved at request time, so they can be started later without restarting OpenResty. Stopping the Vaultwarden-only stack also stops the shared OpenResty proxy, but leaves the other application containers and all named volumes intact.

To run tests for all applications instead:

```bash
bash tools.sh docker-test-up          # start the full local application test stack
bash tools.sh online-test-full mediawiki  # real MediaWiki backend, port 8889
bash tools.sh online-test-full gitea      # real Gitea backend, port 8890
bash tools.sh docker-test-down
```

Online tests use `curl` to check that the selected backend is running and reachable before replaying requests; a missing backend cannot be counted as a passing WAF test. `bash test/docker_vaultwarden_only.sh` exercises the Vaultwarden-only startup and optional backend resolution using an isolated temporary stack and test stubs. This regression test requires Docker Compose 2.24.4 or newer for its temporary port overrides.

To check notification WebSocket upgrades through LOWAAF while the stack is running:

```bash
python3 test/vaultwarden_websocket.py
VW_TEST_TOKEN_FILE=/path/to/test-access-token python3 test/vaultwarden_websocket.py
```

The first command checks the anonymous hub on the HTTPS and HTTP test listeners. The second also checks the authenticated hub using a Vaultwarden access token read from a local file; use a disposable test account and protect the file as a credential. The test accepts the local stack's self-signed certificate. This script checks HTTP upgrades only. The isolated web-client suite described below separately checks authenticated SignalR notification delivery; anonymous notifications and mobile push delivery are not covered by that suite.

`python3 test/vaultwarden_device_keys_http.py` exercises trusted-device key updates and trust removal against the local stack. It creates a disposable account and uses synthetic key strings; it does not test an SSO client or cryptographic interoperability. The account remains in the test database.

`python3 test/vaultwarden_android_aliases_http.py` checks Android-style account-key and bulk-share field aliases against the local stack. It creates a disposable account and checks backend responses without changing its keys or sharing ciphers; it does not exercise the full Android workflows.

`python3 test/vaultwarden_organization_http.py` checks organization membership, shared-folder and key routes with two disposable accounts and synthetic key and item values. It deletes the test organization but leaves the accounts in the local test database; it does not test client encryption or the organization UI. For an SMTP-enabled disposable stack, set `VW_TEST_MAIL_DIR` to its captured email directory so the test can accept the member invitation. The focused HTTP tests accept `VW_TEST_BASE` to target a different local stack.

The Vaultwarden policy targets 1.38.0 and enables support for the newer cipher `data` format by default. Vaultwarden 1.37.5 does not preserve this field and can discard its contents; do not use the enabled V2 policy with that version. On 1.38.0, the bundled web vault registered a V2 account, created and updated a login item, and decrypted it after logout and sync through LOWAAF in block mode. The [Android 2026.12.0 audit notes](notes/apps/vaultwarden/android-2026.12.0-audit.md) describe the 1.37.5 findings; the [initial 1.38.0 review](notes/apps/vaultwarden/1.38.0-compatibility-review.md) lists remaining work.

Email-restricted Sends require Vaultwarden 1.38.0 or later and working SMTP configuration; Vaultwarden 1.37.5 does not enforce email restrictions. LOWAAF validates the recipient list and allows the verification and access requests. The web tests below exercise email-restricted text and file Sends through the WAF in block mode; other clients have not been verified end to end.

The runner temporarily forces block mode in the container for the duration of the test (by touching `/tmp/waf-block-mode`) and restores it on exit. A small number of offline cases are skipped in online mode where HTTP semantics differ — for example, nginx strips null bytes from headers before the WAF sees them, and URL-encoding collapses type mismatches to strings.

Running both suites together catches bug classes that neither catches alone:
- **Logic bugs** — caught offline, because every case runs with full schema coverage
- **Infrastructure bugs** — caught online, real examples found and fixed this way: large bodies spilling to nginx temp files (bodies > 8 KB caused the WAF to read an empty body and deny valid requests), nginx rejecting `TRACE` with a bare `405` before the WAF's own Lua code ever runs, and array-valued query parameters serializing incorrectly over real HTTP in ways the offline mock never exercises

### CLI integration tests

A smaller set of end-to-end tests using the `bw` CLI client exercises Vaultwarden authentication and vault operations against the Docker stack:

```bash
bash tools.sh online-test-cli --no-reset
```

The `--no-reset` option uses an existing test account and preserves the stack's volumes. Set `VW_TEST_EMAIL` and `VW_TEST_PASSWORD` to select that account; defaults are provided for the test stack. Without `--no-reset`, the script runs `docker compose down -v` and removes the Compose stack's volumes, including the test databases. The check fails if it cannot read the OpenResty log or cannot find proxied requests in it, rather than claiming that no WAF blocks occurred.

### Vaultwarden release check

Run the Vaultwarden verification workflow from the repository root:

```bash
bash tools.sh vaultwarden-release-check
```

It runs the Vaultwarden offline suite, repeated-parameter HTTP checks, and the isolated Vaultwarden-only proxy regression. It then starts a separate disposable Vaultwarden 1.38.0/OpenResty stack for authenticated online policy tests, WebSocket upgrades, V2 persistence, device trust, Android request aliases, organization operations, the Bitwarden CLI, and the web-client vault, authentication, key-rotation, Send, and notification tests. It uses synthetic data and disposable accounts, invokes the CLI test with `--no-reset`, and removes the isolated stacks and their volumes afterward. It does not reset the regular test stack. The isolated backend disables external icon downloads and raises its login and unauthenticated-request rate limits so the generated test traffic does not exhaust them; this workflow does not verify those backend limits or external icon fetching.

The workflow prints each check as it starts and summarizes its output when it finishes; the generated suites and CLI tests can take several minutes. The final summary reports each check as `PASS`, `FAIL`, or `SKIP`. A failure **or a skip** produces a nonzero exit status, so an incomplete run cannot be mistaken for a complete release check. In particular, the online policy runner must authenticate and report zero skipped cases. The generated policy checks exercise declared routes; they cannot establish that all routes and client workflows are covered.

For the complete run, install Docker with Compose 2.24.4 or newer, OpenResty (`resty` and `openresty`), Node.js 18 or newer and npm, Python 3, curl, ripgrep (`rg`), OpenSSL, the Bitwarden CLI (`bw`), and the web-test dependencies and Chromium browser described below. The stack requires locally available or pullable images. The command does not install dependencies. When Chromium is installed outside Playwright, set `CHROME_EXECUTABLE_PATH` as shown below. To select local test ports, set `LOWAAF_WEB_PORT` and `LOWAAF_WEB_HTTP_PORT`; otherwise the workflow chooses them automatically.

### Web-client integration tests

The web suite uses Playwright to exercise the Vaultwarden 1.38.0 web vault through LOWAAF. It registers a V2 account, creates and updates a login, secure note, and card, uploads and downloads an attachment, verifies decrypted values and attachment bytes after logout and login, and moves the items to trash and permanently deletes them. With a Chromium virtual authenticator, it enrolls a login passkey with PRF vault encryption, logs in and decrypts an existing item, enrolls and uses a separate WebAuthn two-step key, and removes both methods. It also changes a V2 account’s master password with account key rotation, verifies that an item key is rewrapped, and logs in with the new password to decrypt that item. It checks unrestricted and password-protected text Sends; creating, updating, and opening email-restricted text Sends; invalid credentials and unlisted recipients; and uploading and downloading an email-restricted file Send. It also opens separate authenticated web sessions, decodes SignalR notifications for item creation and update, verifies that the receiving client displays both changes without a manual reload, and checks that another account does not receive those item notifications during a short observation period. It fails if a browser request is blocked by LOWAAF.

Run these commands from the repository root. The web suite requires a running Docker daemon accessible to your user, Docker Compose, Node.js 18 or newer and npm, Python 3, OpenSSL, curl, and a compatible Chromium browser. The isolated stack uses locally available or pullable container images. Install the pinned Playwright and MessagePack Node dependencies and Playwright's Chromium once:

```bash
npm ci --prefix test/web
npx --prefix test/web playwright install chromium
bash tools.sh online-test-web
```

On Linux, Chromium also needs system libraries. If Playwright reports missing host dependencies, install them using `npx --prefix test/web playwright install-deps chromium` (this may require administrator privileges). Playwright's dependency installer supports selected Linux distributions; on other systems, install the reported libraries using your system's package manager.

If Playwright does not provide a browser for your platform, use a compatible local Chrome or Chromium executable instead:

```bash
CHROME_EXECUTABLE_PATH=/path/to/chrome bash tools.sh online-test-web
```

The command creates a separate temporary Compose project, Vaultwarden database, self-signed certificate, browser contexts, and SMTP capture service. It binds a local port selected for the run, uses disposable credentials and content, and removes the project's containers, volumes, captured emails, and temporary files when it exits. It does not reset the regular test stack. Set `LOWAAF_WEB_PORT` to choose the local HTTPS port and `LOWAAF_WEB_HTTP_PORT` to choose the HTTP port.

Browser tests are headless by default. To watch them, install the host commands `Xvfb`, `x11vnc`, `xauth`, and `xdpyinfo`, and use a VNC viewer on the machine from which you will watch. On Debian/Ubuntu, the host packages are commonly named `xvfb`, `x11vnc`, `xauth`, and `x11-utils` (which provides `xdpyinfo`). Package names may differ on other distributions. Then run either command with `--vnc`:

```bash
bash tools.sh online-test-web --vnc
bash tools.sh vaultwarden-release-check --vnc --vnc-port 5906 --slow-mo 150
```

VNC mode starts a private virtual display and a read-only VNC server bound to localhost, then stops both when the run exits. It selects the first available port starting at 5905 and prints the address; use `--vnc-port` to request a specific port. The server has no VNC password; loopback access is available to local users. From another machine, use an SSH tunnel to the printed port, for example `ssh -L 5905:127.0.0.1:5905 user@host` when port 5905 is selected. During the release check, the VNC server starts when the isolated web stack starts; browser windows appear after the earlier backend and CLI checks.

VNC mode slows browser actions by 100 milliseconds by default. Use `--slow-mo 0` to disable that delay or choose another nonnegative value. The delay applies to all browser workflows. Use `--headless` to force headless mode, including when a display mode was set in the environment. The existing `LOWAAF_WEB_HEADFUL=1` option still uses an already available display without starting VNC. `LOWAAF_WEB_MODE` (`headless`, `display`, or `vnc`), `LOWAAF_WEB_VNC_PORT`, and `LOWAAF_WEB_SLOWMO` provide environment-variable equivalents; explicit command-line options take precedence.

---

## Development Tools

`tools.sh` provides a single entry point for common development tasks:

| Command | Description |
|---|---|
| `offline-test [app]` | Run WAF unit tests via `resty` (mock, no Docker) |
| `online-test-full [app]` | Live HTTP replay of the full test suite against Docker |
| `online-test-cli [--no-reset]` | `bw` CLI integration tests against Docker |
| `online-test-web` | Isolated Vaultwarden web-client vault, authentication, key-rotation, Send, and notification tests |
| `vaultwarden-release-check` | Run the Vaultwarden verification workflow on an isolated stack |
| `docker-test-up [vaultwarden\|all]` | Start Vaultwarden and OpenResty only, or all test apps (default) |
| `docker-test-down [vaultwarden\|all]` | Remove the Vaultwarden/OpenResty containers only, or the full test stack (default); keep volumes |
| `docker-test-reload` | Reload OpenResty in-container (picks up WAF code changes without restart) |
| `docker-test-logs [service]` | Tail logs from a stack service (default: WAF deny/warn/error lines) |
| `diff` | Diff WAF sources against the deployed copy in `/etc/openresty/waf/` |
| `deploy` | rsync WAF sources to `/etc/openresty/waf/` and restart OpenResty |

Apps whose route table is generated (mediawiki, gitea) each get their own `<app>-regen-all` command (`mw-regen-all`, `gitea-regen-all`) that re-runs extraction → generation → verification → offline-test in one shot — see `bash tools.sh` for the complete list, including each generator's individual steps.

The Docker stack exposes six ports:
- `8080` — HTTP → redirects to HTTPS
- `8443` — HTTPS (used by `bw` CLI and browser)
- `8888` — plain HTTP WAF listener, Vaultwarden backend
- `8889` — plain HTTP WAF listener, real MediaWiki (PHP-FPM + SQLite) backend
- `8890` — plain HTTP WAF listener, real Gitea backend
- `8892` — plain HTTP WAF listener, real Jellyfin backend

(`8888`, `8889`, `8890`, and `8892` skip the TLS handshake so `online-test-full` runs fast — a few seconds to a couple minutes instead of tens of minutes.)

---

## Current Application Policies

| Application | Status | Notes |
|---|---|---|
| [Vaultwarden](https://github.com/dani-garcia/vaultwarden) | `block` mode | 320 routes; compatibility with Vaultwarden 1.38.0 needs review |
| [MediaWiki](https://www.mediawiki.org) | `block` mode | 204 routes; index.php / api.php / load.php, mostly generated from a live `action=paraminfo` introspection dump |
| [Jellyfin](https://github.com/jellyfin/jellyfin) | `block` mode | 366 routes; library, playback, session, admin schemas |
| [Gitea](https://gitea.com) | `log` mode | 1,249 routes covering the REST API, web UI, and git smart-HTTP/LFS; requires real-traffic validation |

---

## Roadmap

This project is actively being developed and improved. Planned work includes:

- **Gitea validation** — exercise the REST API, web UI, and git smart-HTTP/LFS policies against real traffic and refine them before switching from log mode
- **Vaultwarden compatibility** — audit changes in Vaultwarden 1.38.0
- **More application policies** — WordPress, Nextcloud, and others migrated to the framework
- **Stricter schemas** — deeper JSON validation on more endpoints as real-traffic log analysis reveals actual request shapes
- **Rate limiting integration** — per-route and per-client request rate limits
- **IPv6 CIDR support** — IP allowlists currently handle IPv4 only
- **Response filtering** — optionally inspect and sanitize upstream responses
- **More validator helpers** — additional `T.*` factories for common patterns (JWT validation, API key formats, common header value shapes)
- ~~**Testing infrastructure**~~ *(done — offline and online test suites across all four policies)*
- ~~**Jellyfin & MediaWiki policies**~~ *(done — both migrated to the declarative framework with full offline test coverage)*
- ~~**Query string validation**~~ *(done — every app validates query parameters the same way as JSON/form bodies)*
- ~~**Gitea REST API v1**~~ *(done — generated REST API routes, see Current Application Policies)*

---

## Policy Files as API Documentation

A LOWAAF policy is an **executable specification of the request surface it covers**. It can document the intended external contract, although it may not describe every endpoint or every constraint enforced by the application.

The policy declares allowed routes and methods, and can specify permitted headers, query parameters, and body fields. In `block` mode, these declarations are enforced for requests that pass through LOWAAF; the precision of that contract depends on the policy.

This has significant implications for both existing and new applications:

- **Existing applications** often have undocumented, untested, or forgotten endpoints. Writing a LOWAAF policy encourages an audit of the API surface and highlights endpoints or request fields that need further investigation.
- **New applications** should have a LOWAAF policy written alongside the API itself, as a first-class artifact of development. The policy can document what the API is intended to accept and help catch accidental exposure of unintended functionality.
- **Third-party and open-source applications** benefit from community-maintained policies in this repository: when the upstream application ships an update, the policy can be reviewed against the changelog to determine whether new routes or parameters need to be declared — a structural prompt to audit every change.

The practice of writing a policy for every web application you deploy — whether you built it yourself or installed it from upstream — is strongly recommended. It creates a verifiable record of intent. In block mode, requests passing through LOWAAF must satisfy the configured policy before reaching the application. Protection depends on the policy's coverage and strictness, and on traffic being routed through the firewall.

---

## Why Open Source?

The security of self-hosted applications shouldn't require a commercial product or a cloud dependency. A positive-security WAF is most useful when it is:

- **Auditable** — you can read every line and understand exactly what it permits and denies
- **Adaptable** — you can write a policy for any application, not just ones a vendor has chosen to support
- **Community-maintained** — application APIs change, and a shared repository of up-to-date policies benefits everyone running the same software

If you self-host any of the applications covered by this project, you benefit directly from the policies here. And if you contribute improvements — tighter schemas, new application policies, bug fixes — everyone benefits.

---

## Requirements

- [OpenResty](https://openresty.org) (any recent version with LuaJIT)
- The `lua_package_path` directive configured to include the directory containing `waf/`:

```nginx
# in the http {} block of nginx.conf
lua_package_path "/path/to/parent/?.lua;;";
```

---

## Author

**Jeremy Bryan Smith** — [jeremybryansmith.com](https://jeremybryansmith.com) — helamonster@gmail.com

Developed with assistance from [Claude](https://claude.ai) (Anthropic) and [Codex](https://openai.com/codex/) (OpenAI).
