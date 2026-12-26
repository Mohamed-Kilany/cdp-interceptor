# CDPInterceptor — build progress

Started 2026-12-26. Local build only; nothing is pushed anywhere. Kilany will restore
`Mohamed-Kilany/CDPInterceptor` access once the Linux build is verified.

## Constraints (from Kilany)

- Rust, best possible; forget the Grok JS tools.
- `impresario` is a read-only reference; copy-pasting from it is allowed, changing it is not.
- Self-contained single binary: embedded GUI, no Node / ares CLI / Tizen Studio / vendor
  binaries or other machine-state prerequisites for end users.
- GUI must be easy, intuitive, organized, extremely nice and human-friendly.
- Simulate the device on this machine for E2E testing; develop, test and verify on Linux.
- Apache-2.0. Release CI for Windows/macOS/Linux prepared locally, not pushed.

## Reference facts from impresario (read-only inspection, 2026-12-26)

- webOS: Developer Mode SSH `prisoner@<tv>:9922`; private key is plain HTTP
  `GET http://<tv>:9991/webos_rsa`, passphrase is the code shown by the TV;
  `russh::decode_secret_key` handles the legacy encrypted PEM.
- Legacy LG SSH (OpenSSH 6.1) offers only NISTP ECDH (`ecdh-sha2-nistp256/384/521`),
  AES-CTR ciphers, `hmac-sha2-256/512`, `ssh-rsa`. russh needs features `kex-ecdh`
  and `cipher-aes-ctr` plus explicit algorithm preferences.
- webOS inspector forwarding: SSH `direct-tcpip` channels to the TV's CDP port 9998.
- Tizen: native SDB wire protocol over TCP 26101 (ADB-style CNXN handshake,
  `CLIENT_VERSION 0x01000000`, `MAX_DATA 4096`), TV shell verbs `0 vd_applist`,
  `0 getduid`, debug launch and CDP port forwarding; their Tizen 9.0 TV issued no
  AUTH challenge.

## Architecture as built

Workspace crates:

- `crates/core` — rule engine (matchers, actions, scenarios, sequences), JSON patching,
  header rewriting, redaction, CDP session with Fetch-domain interception, legacy Network
  fallback, exactly-once paused-request resolution, watchdog, traffic log.
- `crates/device` — connection layer: Chromium discovery (`/json/list`), webOS
  (key fetch + russh SSH + direct-tcpip forward to 9998), Tizen (SDB protocol client:
  connect, shell, app list, debug launch, port forward).
- `crates/app` — the `cdp-interceptor` binary: localhost HTTP/WebSocket API with per-run
  token, embedded GUI assets, CLI/headless mode.
- `crates/simulator` — simulated TV: fake CDP endpoint (`/json` discovery,
  `Fetch.requestPaused` flows, response stage, legacy mode), fixture backend responses,
  used by E2E tests and available as a demo target in the GUI.

## Status

- [x] Workspace scaffold, PROGRESS.md
- [x] Core rule engine + unit tests (7 tests)
- [x] CDP session (Fetch + legacy) + traffic log, watchdog, redaction
- [x] Device layer (Chromium / webOS / Tizen) — compiles, parsers tested;
      real-TV verification pending tomorrow
- [x] Simulator + E2E tests (6 tests)
- [x] GUI (embedded, vanilla HTML/CSS/JS, no external resources) + API + CLI
- [x] Docs, Apache-2.0 licence, CI/release workflows (local only, not pushed)
- [x] cargo test / clippy -D warnings / fmt green; release binary (7.2 MB)
      run headless against simulator; GUI server smoke-tested over HTTP

## Test evidence

- `cargo test --workspace` — 18 tests passed (7 core, 5 device, 6 E2E):
  replace/patch/sequence/pass, fail+status+delay, manual breakpoint fulfill,
  legacy Network fallback, builtin scenario gating, device discovery.
- `cargo clippy --workspace --all-targets -- -D warnings` — clean.
- `cargo fmt --all` — applied.
- `cargo build --release` — `cdp-interceptor` 7.2 MB single binary.
- `./target/release/cdp-interceptor headless --simulator --duration 3` —
  connected (Fetch, simulated webOS Chrome/108), 6 scripted calls passed,
  app received all 6 responses.
- `./target/release/cdp-interceptor validate examples/scenarios/flaky-backend.json`
  — valid.
- GUI server smoke test (debug binary, HTTP): index 200, /api/state 200,
  connect simulator 200 with 6 traffic entries, scenario toggle + rerun
  produced replaced catalog response, export rules/HAR 200, unauthenticated
  /api/state 401.
- `node --check crates/app/assets/app.js` — syntax OK; no external resources
  in GUI assets. No headless Chromium on this machine, so no GUI screenshot
  or real-Chromium integration test yet.

## Remaining / blockers

- Real-TV verification pending Kilany's LG sets (2022 webOS 4.6, 2023 webOS 23,
  2024 webOS 24) and a Samsung set. webOS SSH and Tizen SDB are implemented
  from impresario's proven facts but not yet exercised on hardware.
- Tizen SDB AUTH challenge not implemented (impresario's Tizen 9.0 TV did not
  issue one); the tool reports this in plain language if a TV asks.
- In-page fetch/XHR hook fallback not built; Fetch + legacy Network only.
- GUI not yet screenshot-verified (no headless Chromium here).
- Push + release CI activation pending Kilany restoring repo access.

## v0.2 — productivity expansion (2026-12-26)

Kilany asked to invest the time in many more functionalities. Implemented,
tested against the simulated device, committed locally; nothing pushed.

Matching: structured query parameters (order ignored, subset/exact set,
ignore-list for volatile params, duplicate values, exact/contains/regex/any),
host/path globs, header matchers, body regex, content-type, multi-method,
response status/classes, named regex captures as template variables,
"why did this rule match" explanations and a rule test bench with live regex
tester in the GUI.

Cut-off & scheduling: per-rule max hits, skip-first-N, every-Nth, probability,
TTL expiry, delay jitter, live seen/intercepted counters, last hit, remaining
budget, manual reset.

Easy modification: per-header editor rows (add/edit/delete/enable, set/remove)
for request and response; JSON tree editor (typed editing, add/delete/rename,
array operations, diff preview, invalid-JSON fallback); JSON patch wildcards
`$.items[*]`, negative indexes, append/rename ops; body find-and-replace
(plain/regex); template variables (method/host/path/query/header/capture/
uuid/timestamp/counter/random/repeat); plain-language status presets.

Breakpoint vs rewrite: per-rule mode (auto / breakpoint request / response /
both), conditional on the matcher, break limit, save-as-rule from a breakpoint.

Local mapping: response body from a file (live reload, content-type inference,
clear 502 when missing), directory mapping, request body from file.
Remote mapping: base-URL or URL-template remapping fetched server-side
(rustls HTTPS), forwarding controls, timeout, fallback fail/pass-original/local.
API servlet: built-in mock API server serving rule responses over HTTP, off by
default, explicit LAN opt-in with warning, chosen port, optional token, route
list, request log, LAN URLs displayed; GUI stays loopback-only.
Request vs response: separated stages plus one-rule pipelines, stage badges,
original-vs-modified diff.

Imagination extras: replay, clone rule/scenario, search/tags/folders, bulk
enable/disable, undo, chaos presets (offline, DNS, timeout, reset, malformed
JSON, empty body, maintenance, rate limit, auth expiry, GraphQL errors, slow/
jitter, huge payload, pagination), cURL export, HAR import into draft rules,
rule-pack import/export. OpenAPI import recorded as a documented next step.

Compatibility: rule JSON backward compatible (v1 files load, v2 fields
default); docs/rules.schema.json added; examples/scenarios/v02-power-features.json.

Evidence (2026-12-26, Linux):
- cargo test --workspace: 35/35 passed (15 core unit, 5 device unit,
  6 v0.1 E2E, 9 v0.2 E2E incl. query-order+cut-off, header rows, pipeline
  JSON wildcard, response-status recovery, local file reload/missing, remote
  mapping+fallback, per-rule breakpoint limit, templating captures, servlet
  serving + remote mapping pointing at it).
- cargo clippy --workspace --all-targets -- -D warnings: clean.
- cargo fmt --all applied; node --check on the GUI script: pass.
- Release build: single 12 MB binary with embedded GUI.
- validate: v02 example and v1 example both valid.
- Headless simulator run: connected via Fetch, all six scripted calls passed.
- GUI HTTP smoke: index/state/connect, 401 unauthenticated, regex tester,
  rule test bench, HAR import, servlet enable with LAN URL + token auth
  (401 without token, 200 with), replay through the servlet, servlet log.

Remaining gaps: real-hardware verification tomorrow (webOS SSH, Tizen SDB,
Fetch support on the 2022 set); Tizen SDB AUTH challenge still unimplemented
(plain-language error); in-page fetch/XHR fallback not built; no GUI
screenshot/headless-Chromium test (none installed here); OpenAPI import next.

## v0.3 — local browser + Charles/mitmproxy feature adoption (2026-12-26)

Kilany's instruction: study mitmproxy and Charles Proxy, adopt what maximises
benefit, add a local browser option for popularity; office has TWO different
Samsung TVs to test tomorrow (2026-12-27) alongside the three LG sets.

Research: `docs/comparison.md` — full feature matrix from official Charles
and mitmproxy docs (Have / Added in v0.3 / Not applicable in CDP context +
why / Deferred + why). Headline honest calls: proxies terminate TLS and need
CA trust; CDP works inside the engine, so SSL proxying/CA, transparent and
reverse proxying, SOCKS, client certificates and raw TCP/UDP do not
translate (certificate pinning is a non-issue by construction). Throttling
is latency/jitter/reliability + size-based delay, not packet shaping.
WebSocket frames are viewable, not editable. Charles session XML /
mitmproxy dump import and server-side replay deferred (HAR + own session
JSON cover the need).

Local browser (headline): wizard platform alongside webOS/Tizen/Chromium
endpoint/simulator. Detects Chrome/Chromium/Edge/Brave/Arc per OS, launches
with loopback `--remote-debugging-port` + isolated `--user-data-dir`
profile (clean state, no clash with everyday profile) and auto-attaches;
or attach to a running endpoint (default 127.0.0.1:9222) with tab picker,
tab switching and per-tab traffic labelling. Controls: navigate, reload
(normal/ignore-cache), screenshot, clear cache/cookies, disable-cache,
user-agent override, device-metrics presets incl. TV 1920×1080 and
3840×2160. No Chromium on this machine, so no real-browser run is claimed;
attach/tab/controls E2E-tested against the simulator's Chromium flavour
(two tabs), discovery/launch-command unit-tested.

Added: flow filter language (mitmproxy-style, saved filters, help),
structure view, timeline, focus hosts, mark/star + notes, session
save/load + autosave, mirror-to-folder HAR; compose new request,
edit-and-replay, repeat N with interval, duplicate-as-rule; block/allow
lists, no-caching, anticomp, block cookies, sticky auth/cookies, host
mapping (DNS-spoofing equivalent); throttling presets GPRS→Wi-Fi;
form/multipart/cookie/GraphQL/hex/base64/image viewers; WebSocket frame
and console viewers; cURL + Python requests + fetch() export; JSON-schema
response validation; sandboxed Rhai scripted transforms — OFF by default,
per-rule opt-in with trust warning, operation limits, no file/network,
imported rules/sessions always arrive with scripts disabled. Global tools
widen interception patterns so nothing bypasses them silently. Rule JSON
backward compatible (v1/v2 examples still validate).

Evidence (2026-12-26, Linux):
- cargo test --workspace: 46/46 passed (19 core unit, 7 device unit,
  6 v0.1 E2E, 9 v0.2 E2E, 5 v0.3 E2E: local-browser attach/tabs/controls,
  block+anticache+anticomp+sticky+host-mapping, throttle latency+
  reliability, scripted response transform, websocket/console/filter/
  structure/session/mirror).
- cargo clippy --workspace --all-targets -- -D warnings: clean.
  cargo fmt --all applied; node --check GUI script: pass.
- Release build: single 15 MB binary, GUI embedded.
- Headless simulator: Fetch connected, six scripted calls passed/received.
- validate: v02 example and v1 empty-catalogue example both valid.
- GUI HTTP smoke: index 200, unauthenticated 401, /api/browsers (none
  installed here, honestly reported), targets error path, simulator
  connect/run, state with tools/websocket/console/structure, filter test,
  annotate, tools save, screenshot + device-metrics commands, compose
  repeat ×2 (results recorded; example.com unreachable from this sandbox),
  snippets, schema validation, viewers, session export/import round-trip.

Remaining gaps: real-browser verification on a machine with Chrome;
real-TV verification tomorrow on five sets (3 LG + Samsung TV 1 + Samsung
TV 2, models TBD); Tizen SDB AUTH unimplemented; response bodies of
passed (untransformed) traffic are not captured, so schema validation
needs a captured/transformed body; in-page fetch/XHR fallback not built;
CI/release unproven until push; Charles/mitmproxy session import deferred.
