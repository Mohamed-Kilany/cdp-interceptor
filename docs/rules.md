# Rules & scenarios — format reference

A **rule** says: *when a request matches this, do that.* A **scenario** is a named group of rules you can toggle together, export to a JSON file, and share with your team ("Empty catalogue", "Flaky backend", "Expired token").

Rules run inside CDPInterceptor's connection to your app over the Chrome DevTools Protocol (CDP `Fetch` domain): matching requests/responses are paused, the rule's action is applied, and the app continues. No proxy, no CA certificate.

> Early development: the format below started as the version-1 shape used by the examples in [`examples/scenarios/`](../examples/scenarios/). Fields may gain options before 1.0; `"version": 1` is how future versions will stay importable.

## File shape

```json
{
  "version": 1,
  "scenarios": [
    { "id": "empty-catalogue", "name": "Empty catalogue",
      "description": "Catalogue API returns an empty list", "enabled": true }
  ],
  "rules": [
    {
      "id": "empty-catalogue-list",
      "name": "Empty catalogue list",
      "enabled": true,
      "priority": 100,
      "scenario_id": "empty-catalogue",
      "delay_ms": 0,
      "match": { "methods": ["GET"], "host_contains": "api.example.com", "path_contains": "/catalogue" },
      "action": { "type": "replace_response", "status": 200,
                  "headers": { "Content-Type": "application/json" },
                  "body": "{\"items\": []}" }
    }
  ]
}
```

### Top level

| Field | Type | Meaning |
|---|---|---|
| `version` | number | Format version. Currently `2`; version `1` files still load. |
| `scenarios` | array | Scenario definitions (may be empty). |
| `rules` | array | Rules (may be empty). |

### Scenario

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Stable unique id; rules reference it via `scenario_id`. Use kebab-case. |
| `name` | string | Human-readable name shown in the GUI. |
| `description` | string | What this scenario simulates and what to look for in the app. |
| `enabled` | boolean | Master switch: a disabled scenario disables all its rules. |

### Rule

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Stable unique id (kebab-case). |
| `name` | string | Human-readable name shown in the GUI/traffic list. |
| `enabled` | boolean | Disabled rules never match. |
| `priority` | number | Lower number runs first when several enabled rules match the same request. Set explicit priorities to avoid relying on definition order. |
| `scenario_id` | string \| null | Owning scenario, or `null`/omitted for a standalone rule. If the scenario is disabled, the rule is inactive. |
| `delay_ms` | number | Extra delay (milliseconds) applied before the action completes. `0` = no delay. Use for slow-backend testing; combines with any action. |
| `match` | object | Matcher — see below. |
| `action` | object | Action — see below. Discriminated by `type`. |

## Matchers

```json
"match": { "methods": ["GET", "POST"], "host_contains": "api.example.com", "path_contains": "/catalogue" }
```

All specified conditions must hold (**AND**). Empty means "match anything" for that condition:

| Field | Meaning |
|---|---|
| `methods` | Array of HTTP methods (uppercase). Empty array = any method. |
| `host_contains` | Substring that must appear in the request host. `""` = any host. |
| `path_contains` | Substring that must appear in the request path (including query string, if present). `""` = any path. |

Matching is plain substring matching — deliberately boring and predictable. Tips:

- Be as specific as you can (`api.example.com` + `/v2/catalogue`) so a rule doesn't catch analytics/config calls by accident.
- Remember CDNs and auth hosts: a catalogue rule matching only the API host won't affect image or token requests, which is usually what you want.
- If a rule "does nothing", check the traffic list for the exact method/host/path the app really used.

## Actions

Every action object has a `type`. `delay_ms` on the rule applies in addition to any action below.

### `pass` — let it through

Continue the request/response unchanged. Useful as a high-priority exception: "pass the health check, mock everything else under `/catalogue`".

```json
"action": { "type": "pass" }
```

### `modify_request` — change the outgoing request

Rewrite parts of the request before it is sent. All fields optional; omitted fields keep their original values.

```json
"action": {
  "type": "modify_request",
  "url": "https://staging.example.com/v2/catalogue",
  "method": "GET",
  "headers": { "X-Test-Mode": "empty-catalogue" },
  "body": null
}
```

| Field | Meaning |
|---|---|
| `url` | Replacement URL, or `null`/omitted to keep. |
| `method` | Replacement HTTP method, or `null`/omitted to keep. |
| `headers` | Headers to set/override (name → value). |
| `body` | Replacement request body string, or `null`/omitted to keep. |

> Don't put real credentials in shared scenario files. Mock the *response* to an expired token instead of embedding a token.

### `redirect` — send the request elsewhere

```json
"action": { "type": "redirect", "url": "https://staging.example.com/v2/catalogue" }
```

The request is continued to the new URL (method/headers/body preserved unless the engine requires otherwise). Handy for pointing one endpoint at staging while the rest stays on production.

### `replace_response` — mock the whole response

The backend may still be contacted or short-circuited depending on pause stage; either way, the app sees exactly this response.

```json
"action": {
  "type": "replace_response",
  "status": 200,
  "headers": { "Content-Type": "application/json" },
  "body": "{\"items\": []}"
}
```

| Field | Meaning |
|---|---|
| `status` | HTTP status code, e.g. `200`, `401`, `500`. |
| `headers` | Response headers (name → value). Include `Content-Type` for JSON bodies. |
| `body` | Response body as a string. For JSON, it's a JSON string containing JSON text — mind the escaping, or build the file in the GUI and export it. |

### `patch_json` — tweak fields in the real response

Let the real backend answer, then apply small edits to its JSON body. Ideal when the real payload is large/complex and you only want one thing different (empty a list, flip a feature flag, change a price).

```json
"action": {
  "type": "patch_json",
  "ops": [
    { "op": "set", "path": "$.items", "value": [] },
    { "op": "set", "path": "$.user.premium", "value": false },
    { "op": "delete", "path": "$.banner" }
  ]
}
```

| Field | Meaning |
|---|---|
| `ops` | Ordered list of operations, applied in order. |
| `ops[].op` | `set` (create/replace the value at `path`) or `delete` (remove it). |
| `ops[].path` | JSONPath-style path rooted at `$`, dot-separated, e.g. `$.items`, `$.user.premium`, `$.items[0].title`. |
| `ops[].value` | New JSON value for `set` (any JSON: string, number, boolean, null, array, object). Omit for `delete`. |

If the real body isn't valid JSON, the patch can't apply; the GUI/traffic list should flag the rule as not applied rather than silently corrupting the response. To *simulate* malformed JSON on purpose, use `replace_response` (see examples below).

### `set_status` — change only the status code

Keep the real headers/body, change the status. Good for "same payload, but the app must treat it as an error" — or the reverse, carefully.

```json
"action": { "type": "set_status", "status": 503 }
```

### `set_headers` — set/override response headers

Keep the real status/body, set these headers (overriding same-named ones).

```json
"action": {
  "type": "set_headers",
  "headers": { "Cache-Control": "no-store", "X-Mock": "cdp-interceptor" }
}
```

### `fail` — simulate a network failure

The request fails as if the network did it — no HTTP response at all. Use for offline/error-path testing.

```json
"action": { "type": "fail", "error_reason": "Failed" }
```

`error_reason` is a CDP `Fetch` error reason string. Common values: `Failed` (generic), `Aborted`, `TimedOut`, `AccessDenied`, `ConnectionClosed`, `ConnectionReset`, `ConnectionRefused`, `NameNotResolved`, `InternetDisconnected`. Pick the one closest to the failure you want the app to experience; apps often handle them identically, but timeouts vs refusals can take different code paths.

### `sequence` — different answer each time

Apply `steps` in order, one per matching request; after the last step, the last step repeats (so a recovered backend stays recovered). Each step is itself an action object.

```json
"action": {
  "type": "sequence",
  "steps": [
    { "type": "replace_response", "status": 500,
      "headers": { "Content-Type": "application/json" },
      "body": "{\"error\": \"internal\"}" },
    { "type": "replace_response", "status": 500,
      "headers": { "Content-Type": "application/json" },
      "body": "{\"error\": \"internal\"}" },
    { "type": "pass" }
  ]
}
```

That's "500, 500, then the real backend" — the classic retry-logic test. Sequence state resets when the scenario is toggled off/on or the session restarts. Steps may be any action type except, sensibly, another nested `sequence`.

### Breakpoints (GUI)

Pausing a request/response for manual editing is a GUI interaction, not a file action: mark a rule as a breakpoint in the GUI, and matching traffic waits while you inspect/edit status, headers, and body, then continue or fail it. Exported files keep the underlying rule; the manual edit itself is a one-off.

## Scenarios

- A rule belongs to at most one scenario (`scenario_id`), or none (standalone, always governed by its own `enabled`).
- Toggling a scenario off disables all its rules at once — the fastest way to A/B "broken backend vs real backend".
- Priority still applies across scenarios: if two enabled scenarios both match, the higher-priority rule wins. Design scenarios to be mutually exclusive where possible, and use priority for deliberate overrides.
- Name scenarios by the *situation*, not the mechanism: "Expired token", not "401 on /auth".

## Examples

Ready-to-import versions live in [`examples/scenarios/`](../examples/scenarios/). The patterns:

### Empty catalogue

Replace the catalogue response with an empty list (or `patch_json` `$.items` to `[]` to keep the rest of the real payload). Check: empty-state UI, no infinite spinner, no crash on missing first item.

### 500, then success (flaky backend)

A `sequence` of two `500` `replace_response` steps, then `pass`. Check: retry count/backoff, error toast vs silent recovery, no duplicate submissions.

### Expired token

`replace_response` with `401` and your API's real error shape on an authenticated endpoint (or `set_status: 401` to keep the body). Check: token refresh flow, redirect to login, no retry loop. Mock the response — never embed a real token.

### Malformed JSON

`replace_response` with `200`, `Content-Type: application/json`, and a body that isn't valid JSON:

```json
"action": {
  "type": "replace_response",
  "status": 200,
  "headers": { "Content-Type": "application/json" },
  "body": "{\"items\": [ {\"id\": 1, "
}
```

Check: parse-error handling, fallback UI, telemetry/crash reporting. Variants worth trying: valid JSON with wrong types (`"items": "none"`), missing required fields (`patch_json` `delete`), and an empty body with `200`.

### Slow backend

Any action (even `pass`) with `"delay_ms": 5000` on the rule. Check: loading states, timeouts, skeleton screens, double-tap behaviour.

### Offline

`fail` with `"error_reason": "InternetDisconnected"` on API hosts. Check: offline banner, cached-content fallback, recovery when the scenario is toggled off.

## Import / export

- **Export** (GUI or CLI) writes the version-1 JSON shape above: scenarios + rules, pretty-printed, safe to commit to your test repo.
- **Import** validates the file first: unknown `version`, duplicate ids, rules pointing at missing scenarios, and unknown action types are reported with the offending id/field rather than silently dropped.
- **Validate without connecting** (headless/CI):

  ```bash
  ./cdp-interceptor validate examples/scenarios/flaky-backend.json
  ```

- **Share safely:** before committing/sharing a scenario, scrub real hostnames you don't want public, and never include credentials, cookies, or captured production bodies containing personal data. See [SECURITY.md](../SECURITY.md).
- **Versioning:** `"version": 1` files will remain importable; if a future format changes shape, the importer will migrate or explain. Hand-editing is supported — keep ids unique and stable so diffs stay readable.

## v0.2 power features

Rule files stay backward compatible: every v0.2 field is optional with a
sensible default, so version-1 files load unchanged. New files use
`"version": 2`. A JSON Schema lives at [`rules.schema.json`](rules.schema.json).

### Structured matching

- **Query parameters, order ignored**: `query_params` is a list of
  `{name, value, mode}` where mode is `exact`, `contains`, `regex` or `any`.
  `?limit=10&country=GB` and `?country=GB&limit=10` match the same rule.
  `query_mode: "subset"` (default) allows extra parameters;
  `query_mode: "exact"` requires the same parameter set after removing
  `query_ignore` (volatile parameters such as `_ts`, `sig`, cache-busters).
  Duplicate parameters match if any value fits.
- **Globs**: `host_glob: "*.example.com"`, `path_glob: "/api/v*/users/*"`.
- **Header matchers**: `header_matchers: [{name, value, mode}]`.
- **Body regex, content type**: `body_regex`, `content_type_contains`.
- **Response status** (response stage): `response_statuses: [401, 403]` or
  `response_status_classes: [5]` (also accepts `"5xx"`).
- **Named regex captures** from `url_regex`/`body_regex` are available in
  rewrites as `{{capture.name}}`. The GUI rule editor has a live regex tester
  and a test bench that explains, condition by condition, why a draft rule
  does or does not match a captured request.

### Interception cut-off

```json
"cutoff": { "max_hits": 3, "skip_first": 1, "every_nth": 2,
            "probability_percent": 50, "ttl_seconds": 600 }
```

All limits combine. After the budget is spent the call passes through
untouched. The GUI shows seen/intercepted counts, last hit and remaining
budget, with a reset button. `delay_jitter_ms` adds random extra delay.

### Breakpoint vs automatic rewrite

`"mode": "auto"` (default) rewrites automatically.
`"breakpoint_request"`, `"breakpoint_response"` or `"breakpoint_both"` pause
matching calls for manual edit/continue/fulfil/fail, optionally limited by
`"break_limit": 1`. From a breakpoint you can save the edited call as an
automatic rule.

### Request stage vs response stage, and pipelines

Request-stage actions: `modify_request` (method, URL, per-header rows via
`header_ops`, `remove_headers`, body, `body_file`, find-and-replace,
`set_query`/`remove_query`), `redirect`, `replace_response`, `local_file`,
`local_directory`, `remote_map`, `fail`.
Response-stage actions: `modify_response` (status, header rows, body, JSON
`patch_ops`, find-and-replace), `patch_json`, `set_status`, `set_headers`.
Combine one of each with `"action": {"type": "pipeline", "request": {...},
"response": {...}}`. Traffic shows stage badges and an original-vs-modified
diff. JSON patch paths support `$.items[*].price`, `$.items[-1]`, and ops
`set`, `remove`, `merge`, `append`, `rename`.

### Local mapping

`local_file` answers with a file's contents, re-read on every hit so edits on
disk are live; content type is inferred from the extension and can be
overridden; `"template": true` renders template variables. A missing file
answers a clear `502 local_file_missing` instead of hanging.
`local_directory` maps the URL path to a file under a folder (traversal-safe).

### Remote mapping

`remote_map` fetches another API server-side (rustls HTTPS), so the TV never
needs CORS or CA trust for the mapped target. Use `base_url` (path and query
preserved) or `url_template`. Control `forward_method`, `forward_headers`,
`forward_body`, `timeout_ms`, and `fallback`: `"fail"`, `"pass_original"` or
`"local"` (with `fallback_status`/`fallback_body`).

### API servlet

The built-in mock API server serves enabled rule/scenario responses over HTTP,
so it can be a remote-mapping target or be pointed at directly via the
machine's LAN IP. It is off by default; LAN binding (`0.0.0.0`) is an explicit
opt-in with an optional access token (`x-servlet-token` header or `?token=`).
The GUI itself always stays on `127.0.0.1` with its per-run token. The
servlet panel shows the URLs to use, the route list and a request log.

### Template variables

In bodies, URLs and header values: `{{method}}`, `{{host}}`, `{{path}}`,
`{{url}}`, `{{query.name}}`, `{{header.name}}`, `{{capture.name}}`,
`{{uuid}}`, `{{timestamp}}`, `{{counter}}`, `{{random}}`,
`{{random_string}}`, `{{repeat:x:1000}}` (payload-size testing).

### Organisation

Rules carry `tags` and a `folder`; the GUI supports search, tag/folder
filters, clone, bulk enable/disable, undo, HAR import into disabled draft
rules, replay of a captured request, and copy-as-cURL. Built-in chaos
scenarios include offline, malformed JSON, maintenance, rate-limited and
GraphQL errors; the GUI preset gallery adds DNS failure, timeout, connection
reset, empty body, huge payload and pagination generators.

OpenAPI import is a documented next step, deliberately not half-built.

## v0.3: local browser, global tools, filters, sessions, scripting

### Local browser

The wizard's **Local browser** platform detects Chrome, Chromium, Edge,
Brave and Arc (known install paths per OS), launches the chosen one with
`--remote-debugging-port` on loopback and an **isolated `--user-data-dir`
profile** (clean state, no clash with your everyday profile — recent Chrome
also refuses debugging on the default profile), and auto-attaches. Or attach
to an already-running endpoint (default `127.0.0.1:9222`) and pick a tab;
traffic is labelled per tab and you can switch tabs. Browser controls:
navigate, reload (normal / ignore-cache), screenshot, clear cache, clear
cookies, disable-cache toggle, user-agent override, and device-metrics
presets including TV 1920×1080 and 3840×2160.

### Global tools (Charles/mitmproxy style)

Applied to all traffic, independent of rules: block list (fail or answer
with a status) and allow list; focus hosts (highlight); no-caching (strip
conditional headers); anticomp (`Accept-Encoding: identity` so bodies stay
readable); block cookies; sticky auth/cookies (re-apply the last seen
`Authorization`/`Cookie` when a request lacks them); DNS/host mapping
(rewrite host/port/scheme — the CDP equivalent of DNS spoofing, since no
DNS is involved); throttling presets (GPRS/EDGE/3G/4G/Wi-Fi: latency,
jitter, reliability/failure chance, bandwidth approximated by size-based
delay — CDP cannot shape packets, so this is honest latency, not a shaper);
mirror traffic to a folder as HAR and autosave the session. When any
request tool is on, interception widens to all traffic so nothing bypasses
it silently.

### Flow filter language

mitmproxy-style expressions in the traffic view, with saved filters:
`~m POST`, `~d api.example.com`, `~u /login`, `~c 5xx` / `~c >=400`,
`~b text` (either body), `~bq`/`~bs`, `~h header`, `~marked`, `~error`,
`~websocket`, `~slow 1000`, `!` negation, `|` OR, parentheses, implicit
AND, and bare text matches the URL. Structure view groups by host/path;
timeline shows durations; flows can be marked and annotated. Sessions
(traffic + rules + tools + notes) save/load as JSON; composing brand-new
requests, edit-and-replay and repeat-N-with-interval are built in, as are
cURL/Python-requests/fetch() export, form/multipart/cookie/GraphQL/hex/
base64/image viewers, WebSocket frame and console viewers, and JSON-schema
response validation.

### Scripted transforms (sandboxed, opt-in)

A rule may carry a small Rhai script (`script`, `script_enabled`,
`script_stage`: `request`/`response`/`both`). It is **off by default**,
enabled per rule behind a trust warning, runs with operation/string/array
limits, has no filesystem or network access, and **imported rules and
sessions always arrive with scripts disabled** — a human must re-enable
each one. Variables: `method`, `url`, `host`, `path`, `status`, `body`,
`headers` (map). Script errors serve the original traffic and are reported,
never freeze the app. See `docs/comparison.md` for the full Charles/
mitmproxy feature matrix and what deliberately does not translate to CDP.
