# CDPInterceptor — build progress

## v0.7.0 — MCP server for AI agents (2026-12-29)
- Kilany changed his mind on the MCP wrapper ("I would need to have a
  MCP"). Same self-contained binary, new `cdp-interceptor mcp`
  subcommand: JSON-RPC 2.0 over stdio, protocol negotiation
  (2025-06-18 / 2025-03-26 / 2024-11-05), no new dependencies.
- 19 agent-ergonomic tools (health, state_summary, diagnostics,
  list_devices, connect_device, connect_package by local path or
  base64, disconnect, traffic_query/get/clear, rules_list,
  rule_upsert/delete, scenario_toggle, breakpoints_get/set,
  paused_list/resolve, export_har to path) + 4 resources
  (cdp://state, traffic/recent, rules, devices). Structured content
  + text mirror; structured tool errors.
- Thin client of the running GUI server via session.json (re-read per
  call, env overrides); `--start` runs the GUI server in-process
  quietly (stdout is JSON-RPC). Clear server_not_running error
  otherwise. Docs: docs/mcp.md with client registration JSON.

## v0.6.2 — legacy breakpoints + bench verification (2026-12-28)
- Bench on LG 2022 (v0.6.1): connect saved device, traffic, login-codes rule
  intercepted in legacy mode (seen 2, intercepted 1 after arming, malformed
  JSON delivered), scenario off restored real 200 JSON, HAR exported
  (9.3 MB, C:\MohsenWorkspace\bench-2026-12-28.har).
- Bug found: global breakpoint armed legacy "*" patterns but
  handle_legacy_intercepted never held requests — nothing paused in legacy
  mode. Fixed: global + per-rule breakpoints pause in legacy too
  (continue/fail/fulfill, watchdog auto-continue), simulator regression
  test legacy_global_breakpoint_pauses_and_continues. 112/112 tests.
- v0.6.2 deployed to Kilany's PC, breakpoint pause/edit-header/continue
  verified on LG 2022. LG 2023 (192.168.93.35) reachable but needs the
  Developer Mode passphrase first time (key not yet cached) — stopped
  there, Kilany to enter it once. LG 2024 + Samsung x2: no saved
  devices/IPs known; need IPs/models from Kilany.
- Final state: disconnected, mode none, paused 0, rule enabled, scenarios off.


## v0.6.1 — Charles Structure | Sequence switch (2026-12-28)
- Exclusive modes like Charles: Structure tree OR Sequence stream, never both; inspector takes the remaining room.
- Structure: host -> segment -> path -> request leaves with counts; selecting a leaf fills inspector.
- Resizable split (drag, persisted per mode), inspector tabs Overview/Request/Response/JSON/Raw with copy buttons, T key toggles mode, arrows navigate both modes, Timeline remains a sequence sub-view.


Started 2026-12-26. Local build only; nothing is pushed anywhere. Kilany will restore
`Mohamed-Kilany/CDPInterceptor` access once the Linux build is verified.

## v0.6.0 — enterprise UI: Charles structure + Jira density (2026-12-28)

Kilany: v0.5.1 "looks REALLY AI-made"; learn from Charles Proxy (grouping
structure view + sequence view) and Jira (compact look and feel); make it
enterprise-level. Changes: light Atlassian/Jira theme by default
(#0052CC primary, neutral grays, 3px radius, hairline borders, lozenge
badges, dense tables/forms), dark theme as Charles-like neutral gray;
gradients/glow/oversized rounded cards removed; Charles layout in Traffic
— structure tree pane (host -> path segment -> path, counts,
click-to-filter, toggleable) beside the sequence table and inspector;
bottom status bar (connection, mode, counts). Icon rail kept. All
features/IDs/API preserved; simulator still debug-only.

## v0.5.2 — rules persistence fix (2026-12-28)

Rules were saved to the OS config directory (`%APPDATA%` on Windows,
`~/.config` elsewhere), ignoring the `.cdp-interceptor` working
directory and `CDP_INTERCEPTOR_HOME`. On a PC where the server runs
under a different Windows account than the person launching it, rules
saved by one launch were invisible to the next. Rules now live in
`<working_dir>/rules.json` beside `devices.json`, with one-time
migration from the old location, atomic temp-file-plus-rename saves,
and a corrupt file kept aside (`rules.json.corrupt-<unix>`) instead of
being silently overwritten. Three new tests (round-trip, legacy
migration, corrupt preservation); 109/109 workspace tests, clippy
`-D warnings` clean.

## SignPath removed (2026-12-27)
Kilany confirmed SignPath is removed. Deleted the sign-windows job and all
signing wiring from release.yml (releases publish unsigned archives with
SHA256 checksums), removed the code-signing policy/attribution from README
(replaced with an honest unsigned-binaries note), and deleted docs/signing.md.
No dangling references; grep for the removed service is clean.

## v0.5.1 — UI density rework (2026-12-27)
Kilany reviewed v0.5.0 screenshots: too crowded, slogans/subtitles/explanations
everywhere, oversized side navigation, too much space. Reworked to a 56px
icon-only sidebar (inline SVG, hover tooltips, overlay badges, theme toggle at
the bottom), removed brand slogan, view subtitles, section descriptions, hint
paragraphs and switch explanations (help stays in Settings, warnings stay),
and compacted density throughout (slim top bar, tighter cards/forms/table rows,
smaller headings). All features/IDs/API preserved; simulator debug-only.

## v0.5.0 — UI/UX rework (2026-12-27)
Kilany commissioned a full UI/UX rework. Dark-first design system (light theme toggle,
persisted), sticky top bar with connection + interception-mode pills, Pause all/Resume,
toast notifications, live-tail toggle, arrow-key traffic navigation, prominent package
drop zone, polished cards/tables/badges, responsive narrow-window layout, reduced-motion
support, focus rings. All existing API/features preserved; simulator still debug-only.
UI smoke tests added. 105/105 workspace tests, clippy -D warnings clean, headless
simulator smoke 6/6 passed. Windows MSVC build deployed to C:\\MohsenWorkspace for
real-TV verification against LG 2022.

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
  `russh::decode_secret_key` does NOT handle the legacy encrypted PEM older TVs serve;
impresario falls back to manual legacy-PEM decryption (ported in v0.3.1).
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

## v0.3.1 — legacy webOS key fix (2026-12-27)

Real-TV testing on the LG 2022 / webOS 4.6 set failed with "The passphrase
did not unlock the TV key" despite the correct passphrase. Root cause: older
webOS serves the Developer Mode key as a legacy OpenSSL PEM
(`Proc-Type: 4,ENCRYPTED`, `DEK-Info: AES-*-CBC,...`), which russh's
`decode_secret_key` cannot read. Ported impresario's fallback into
`crates/device/src/webos.rs`: try russh, retry header-stripped, then decrypt
the legacy PEM ourselves (AES-128/192/256-CBC, EVP BytesToKey MD5, PKCS#1 DER
via `rsa` crate into an russh `PrivateKey`). Pure-Rust deps added: `aes`,
`cbc`, `md-5`, `base64`, `rsa`; russh `key-encryption` feature enabled so
modern OpenSSH-format keys decode too. Unit tests with openssl/ssh-keygen
fixtures: legacy decrypts, wrong passphrase fails, modern key works.
49/49 workspace tests, clippy `-D warnings` clean, fmt applied.
Windows x86_64 cross-build packaged for Kilany's `C:\MohsenWorkspace`.

Default GUI/service port changed 7317 -> 60000 at Kilany request (servlet default 7318/8787 -> 60001); --port override unchanged.

## v0.3.2 — webOS SSH RSA hash negotiation (2026-12-27)

With v0.3.1 the LG 2022 / webOS 4.6 key decrypted, but SSH auth was
rejected: "TV rejected the Developer Mode key". Root cause:
`crates/device/src/webos.rs` forced `PrivateKeyWithHashAlg` SHA-256,
while legacy webOS SSH servers only offer ssh-rsa (SHA-1). Ported
impresario's negotiation: `session.best_supported_rsa_hash().await?.flatten()`
passed to `PrivateKeyWithHashAlg::new`, so legacy TVs sign with SHA-1
and newer sets use negotiated rsa-sha2-256/512. Preferred algorithm
list unchanged. Unit test covers the hash-selection mapping
(Sha256/Sha512/legacy-None/no-RSA-None).

## v0.4.0 — package-first onboarding (2026-12-27)

Kilany's correction after real-TV bench: the tool must accept an .ipk/.wgt,
extract the app ID, check installed, install if needed, launch in inspect
mode, and connect — no manual ares/Tizen Studio steps. Simulator removed
from UI (debug flag/env only). Working directory ~/.cdp-interceptor
(%USERPROFILE%\.cdp-interceptor on Windows) stores saved devices
(IP/passphrase), Tizen profiles/session keys, signed-package cache.

Implemented (impresario-adapted): package inspection (ipk ar+tar.gz
appinfo.json; wgt zip config.xml), webOS luna listApps/install
(appInstallService/dev/install, SFTP upload w/ exec-cat fallback,
completion proven via listApps), launch + inspector 9998 forward with
/json/list and direct-websocket-root fallback; Tizen SDB AUTH (RSA,
persisted key), capabilities/DUID, sync push, vd_appinstall, was_kill +
debug launch; wgt re-signing (author+distributor XML-DSig SHA-512, DUID
gate on distributor cert, profile import/storage, signed cache); Home UI
(saved devices, add TV, drag-drop package, step progress, installed-apps
picker); CLI connect/devices/inspect-package; devices/profiles/package
APIs with passphrase redaction. Tizen boundary: creating a Samsung
author/distributor certificate still needs the user's Samsung account
(one-time import of .p12 pair + passwords in Settings); EC profiles not
yet supported (RSA only). 74/74 workspace tests, clippy -D warnings clean.
Real-TV verification pending Kilany (LG 2022 with ipk first).

## v0.4.1 — inspector discovery hardening (2026-12-27)

Real LG 2022 bench: package extracted, app launched, but inspector did not
answer within 30s. Fixes: (1) install decision — a provided package is
skipped only when listApps proves same version AND Developer Mode install
path (/media/developer/… via folderPath); a store build of the same
id/version is replaced. "Always reinstall the package" toggle in GUI
(default off) and --force-reinstall CLI flag (webOS + Tizen). (2) Robust
inspector probing with 1.5s per-probe timeouts: forwarded /json/list,
forwarded root listing (HTML devtools links), forwarded ws root handshake,
and the same three direct to TV IP:9998; target matched to app id when
identifiable. (3) Close-before-launch (already), inspector-port readiness
polling, one close+relaunch retry (2 attempts × 20s). (4) Save-device
checkbox persists the device before connecting, so it survives failures.
(5) Failure message lists every probe and its result
(refused/timeout/HTTP status), no secrets. 80/80 workspace tests
(install-decision, root-listing, ws-handshake, target-pick, diagnostics),
clippy -D warnings clean, fmt clean. Real-TV retest pending Kilany.
Addendum (same day, Kilany bench evidence): fresh install still timed out;
http://<tv>:9998/ and /json/list answer DIRECTLY with standard targets
(ws://<tv>:9998/devtools/page/<id>, url under /media/developer/apps/…),
so the SSH direct-tcpip forward was the broken path. Inspector discovery
now tries direct-to-TV first (root listing ws= links + /json/list + ws
handshake), forward only as fallback, diagnostics name the path, and
probe results are appended to ~/.cdp-interceptor/diagnostics.log.
Key Server is now one-time like ares: decrypted TV private key cached in
~/.cdp-interceptor/webos-keys/<host>.key (0600), reused silently, refetched
only if rejected; passphrase needed only first time/rotation.

## v0.4.2 — inspector probe read fix (2026-12-27)

Bench: direct probes to the LG 2022 inspector timed out reading after
1.5s although a browser gets http://<tv>:9998/ and /json/list instantly.
Root cause: `http_probe` used `read_to_end`, and the webOS inspector
keeps the socket open despite `Connection: close`, so the complete
response sat unread until the timeout discarded it. Fix: incremental
read returning as soon as headers + full Content-Length body, chunked
terminator, or close arrives; a complete/parseable response already
received is used even if the budget expires; probe timeout raised to
4s. `ws_handshake_probe` likewise reads incrementally to end of head.
Audit: Tizen SDB `read_to_end_bytes` waits for protocol CMD_CLSE
(correct); package/signing `read_to_end` are file/zip entries, not
network. New tests: Content-Length and chunked responses with socket
held open return promptly, close-delimited body still works. 83/83
workspace tests, clippy -D warnings clean, fmt clean. Real-TV retest
pending Kilany.

## v0.4.3 — first real-TV connection; default pass-through (2026-12-27)

Milestone: Kilany connected to the real LG 2022 TV and traffic flowed —
first successful real-TV connection. Three bugs from that bench, all fixed:
(1) every request paused by default, (2) "Demo mode." banner while
connected, (3) "A request is paused" banner while Breakpoints said nothing
was paused.

Root causes + fixes: (a) GUI CSS `.demo-banner, .paused-alert
{display:flex}` overrode the UA `[hidden]{display:none}` rule, so both
banners (and any other flex/grid element toggled via `hidden`) were always
visible; the JS toggling was correct. Added a global
`[hidden]{display:none!important}`. (b) `fetch_patterns()` fell through to
urlPattern `*` when no rules were enabled, pausing everything. Now: no
enabled candidate rules + no global breakpoints + no request tools =>
patterns empty => `Fetch.disable` (never `Fetch.enable` with empty
patterns, which CDP reads as intercept-all); legacy clears patterns via
`Network.setRequestInterception []` (legacy patterns now mirror the Fetch
ones, so host-narrowing applies there too). Capability probing in
`connect()` first enables an impossible pattern
(`https://cdp-interceptor-probe.invalid/*`) so Fetch/legacy support is
still detected when there is nothing to intercept, then applies the real
patterns; `refresh_patterns()` toggles correctly as rules/breakpoints/
tools change. (c) Traffic capture without interception: Network
requestWillBeSent/responseReceived/loadingFinished/loadingFailed are now
recorded (action "passed (not intercepted)", headers redacted, best-effort
`Network.getResponseBody`) only while interception is inactive, so entries
never duplicate the Fetch/legacy path. Simulator tracks `Network.enable`,
runs calls when the Network domain is on, emits the Network events and
answers `Network.getResponseBody`; `Fetch.requestPaused` only when Fetch
is enabled and a pattern matches. Default-rules audit: `RuleSet::default`
is empty; the app seeds `builtin_ruleset()` whose scenarios all ship
disabled (rules gated off, zero candidates — now unit-tested); enabled
rules exist only in `examples/scenarios/*.json` files, never seeded.
Tests: 3 core unit (patterns empty by default / narrow with host rule /
`*` with breakpoint or tool) + 4 E2E in `crates/app/tests/e2e_v043.rs`
(default pass-through + Network capture, legacy default, breakpoint
on/off toggling, CSS `[hidden]` guard). 90/90 workspace tests, clippy
`-D warnings` clean, fmt clean. Headless simulator run: 6/6 calls
`passed (not intercepted)`, app received all responses. Real-TV retest
pending Kilany.

## v0.4.4 — silent-Fetch root cause; legacy fallback (2026-12-27)

Real LG 2022 / webOS 4.6 bench: connected, traffic captured via Network
observation, but an enabled rule (GET `stg-micro-api.intigral-ott.net`
`/identity-v2/v2/login/codes/*` -> ReplaceResponse malformed JSON) never
fired; real 200s kept flowing, rule column empty. Root cause:
`probe_interception` treated `Fetch.enable` success (impossible pattern)
as proof of Fetch support. The webOS 4.6 engine is Chrome ~53, which
predates the Fetch domain (Chrome 59): it accepts `Fetch.enable` and
never emits `Fetch.requestPaused`, so patterns were never actually
applied and no rule could fire, while Network observation kept recording.

Fixes: (1) Real capability verification — Chrome major parsed from
`Browser.getVersion` product/userAgent, falling back to
`Runtime.evaluate navigator.userAgent`; Chrome < 59 goes straight to
legacy `Network.setRequestInterception` (Fetch not even probed).
`Fetch.enable`/refresh errors fall back to legacy with the error surfaced
in diagnostics instead of swallowed. (2) Runtime watchdog — while Fetch
is active but unverified (no `Fetch.requestPaused` seen yet), Network
traffic is also observed; a matching (enabled rule or active pattern)
request reaching response/failure without a Fetch event proves Fetch is
silent and switches to legacy immediately (`Fetch.disable` +
`setRequestInterception`), recording the fallback reason. The observed
entry is labelled with the matched rule (seen counter moves, intercepted
does not) and Fetch/legacy handlers merge into observed entries, so no
duplicate traffic. The legacy flag is shared/mutable
(`Arc<AtomicBool>`) so refresh/disconnect use the current mode.
(3) Diagnostics in Engine + `/api/state` (`interception`) + GUI Settings:
active mode (fetch/legacy/none), legacy preference, verified, active
patterns, last refresh error, Fetch/legacy event counts,
matching-observed count, fallback reason, Chrome major. Rule list always
shows `hits N — matched/not intercepted yet · seen · intercepted · last
hit/last match`. (4) Legacy response replacement verified at request
stage (`rawResponse`); PatchJson/SetStatus/SetHeaders/ModifyResponse now
run at HeadersReceived via `Network.getResponseBodyForInterception` +
raw rebuild with new status/headers/body, matched rule + action label +
stats updated once (claimed at request stage, stored for response);
body-unavailable passes the original with a clear label. (5) Simulator:
`fetch_silent` (Fetch.enable ok, never pauses; legacy works) and
`chrome_major` (old-Chrome product/UA), legacy HeadersReceived stage
with `getResponseBodyForInterception`, intigral login-codes fixture
backend (real 200). Struct-literal `SimulatorConfig` constructions moved
to `..Default::default()`.

Tests: `crates/app/tests/e2e_v044.rs` (6: host+path wildcard matcher for
the intigral URL, rule enabled after connect fires in Fetch mode,
fetch_silent first call passes observed -> watchdog fallback -> next
call replaced via legacy with malformed JSON + rule column/stats,
legacy_only rule fires, Chrome 53 straight to legacy with no Fetch
probe, legacy ModifyResponse status/headers/patch) + 3 core unit tests
(Chrome-major parsing, fetch/legacy pattern matching for the intigral
rule, legacy response transforms + raw rebuild). 99/99 workspace tests,
clippy `-D warnings` clean, fmt clean, `node --check` GUI script clean.
Real-TV retest pending Kilany (LG 2022 first; expect legacy mode in
Settings diagnostics and the rule firing on the first matching call).

## v0.4.5 (2026-12-27) — enabled rule, scenario off: nothing armed, no explanation

Bench (LG 2022, saved device, v0.4.4): traffic captured, but Settings
diagnostics showed Chrome 87 (not 53), mode "none", no active patterns,
events 0, Kilany's pre-existing enabled rule hits/seen/intercepted 0.
Root cause: the rule was enabled while its scenario ("Malformed JSON")
was off, so `candidates()` was empty and connect armed nothing; the UI
showed the rule enabled with only a scenario chip, no warning. Fixes:
connect arms unconditionally from existing rules/breakpoints/tools after
capability/mode selection; diagnostics gain `inactive_reason` naming
enabled-but-scenario-off rules (Settings "Not armed"); rule list chip
warns "scenario OFF, rule inactive"; explicitly enabling a rule (list
toggle or editor save) turns its scenario on; watchdog + observed
tracking also cover mode "none" with enabled rules (seen counter moves,
interception arms, next matching request intercepts).
Tests: `e2e_v045.rs` (3: pre-enabled rule + Chrome 87 arms at connect and
fires first request; scenario-off rule named in diagnostics then arms
when scenario switched on; fetch-silent Chrome 87 pre-enabled rule
watchdog seen=1 -> legacy -> replaced). 102/102 workspace tests,
clippy `-D warnings` clean, fmt clean. Real-TV retest pending Kilany.

## 2026-12-28 v0.6.3 Samsung SDB single-client

Kilany proved sdb connected (QA55Q60DAUXZN); direct handshake EOF was sdbd single-client behaviour while Samsung sdb server holds session. All CNXN banner variants EOF byte-wise. Fallback: ride local sdb server smart-socket transport 127.0.0.1:26099 for shell/capability/sync/tcp-forward when direct handshake closes; native direct remains primary. Banner trailing NUL removed to match impresario. 113/113 tests.

## 2026-12-28 v0.6.4 session-death reporting + body-fetch limits

Samsung QA55Q60DAUXZN (Tizen 8, Chrome 108) bench: first session captured
37 start assets, then the CDP socket died (Fetch.disable + legacy
setRequestInterception both "Trying to work with closed connection", mode
none, paused 0) yet GUI/API still said connected/live while APIs had
stopped; reconnect captured 142 incl. APIs. Durations inflated to ~15s,
state JSON 4.3 MB.

Root causes: (1) reader-task exit only failed pending calls — nothing
flagged the session closed, so state_json kept reporting "connected";
(2) observe_finished fetched Network.getResponseBody for every finished
request (images/fonts/media/file:// assets included), unbounded, and
stamped duration after the fetch, so socket saturation inflated durations
to the call timeout and binary bodies bloated state.

Fixes: shared closed flag set by the reader (close frame / socket error /
stream end, with reason) and by send failure; SessionHandle::is_closed();
diagnostics connection_closed + connection_note + last_refresh_error,
mode none, patterns cleared; state_json reports disconnected with
closed=true and the note; GUI pill "Connection closed — reconnect" plus
one toast on the connected->closed transition; refresh on a dead socket
no longer attempts Fetch-then-legacy; pending calls fail fast; manually
paused requests released exactly once on close (atomic map drain).
Body fetch: skip Image/Font/Media/WebSocket, non-http(s) (file:// etc.)
and binary content types, keep text/JSON; semaphore cap 4 with 5s queue
skip; duration stamped at loadingFinished before any fetch; base64
non-UTF-8 bodies dropped instead of lossy-stored. CdpClient::call keeps
the 15s hard timeout with a clear message and pending cleanup (extracted
await_call_response, unit-tested). Simulator gained typed calls and
drop_connection. Tests: e2e_v064 (closed reported + paused released;
binary/file skipped, JSON kept, exactly 1 getResponseBody) + 3 core unit
tests. 118/118 workspace tests, clippy -D warnings clean, fmt clean.

## v0.6.5 — agent API audit + quick wins (2026-12-28)

Kilany asked whether the API is enough for an AI agent. Audit: ~38 endpoints covered the full workflow but were GUI-shaped (monolithic /api/state, token only in stdout, no OpenAPI/health, silent no-ops). Added: GET /api/health (no auth, version/status only), GET /api/openapi.json, GET /api/traffic (since_id/limit/host/method/status/q, bodies opt-in) + /api/traffic/{id}, GET /api/rules + POST /api/rules/upsert|delete, GET /api/breakpoints, structured errors {ok,error,message} with 404s for unknown scenario/paused/rule/traffic, session.json discovery file in working dir, CDP_INTERCEPTOR_TOKEN env pin, docs/agent-api.md.
