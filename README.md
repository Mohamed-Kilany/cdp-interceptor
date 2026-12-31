# CDPInterceptor — Intercept, Mock & Modify API Responses over CDP

**Pause, edit, mock, and fail backend HTTP responses for Chromium-based web apps over the Chrome DevTools Protocol (CDP) — a Charles Proxy / mitmproxy alternative with no proxy and no CA certificate to trust, for local Chrome/Chromium debugging and smart TV testing on LG webOS and Samsung Tizen.**

Launch or attach to a local Chrome/Chromium via remote debugging, develop your API-mocking rules there at TV resolution, then run the same rules against webOS / Tizen TV apps, embedded web views, and any app you can reach over CDP — from one self-contained binary with an embedded web GUI and a CLI.

Full, honest comparison with Charles Proxy and mitmproxy — including where they are better: **[docs/comparison.md](docs/comparison.md)**.

[![CI](https://github.com/Mohamed-Kilany/cdp-interceptor/actions/workflows/ci.yml/badge.svg)](https://github.com/Mohamed-Kilany/cdp-interceptor/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-stable-orange.svg)](https://www.rust-lang.org/)
[![Release](https://img.shields.io/github/v/release/Mohamed-Kilany/cdp-interceptor)](https://github.com/Mohamed-Kilany/cdp-interceptor/releases/latest)

> **Status: v0.8.0 released, real-TV verified.** Verified end to end on an LG 2022 (webOS 4.6, Chrome 87 engine — legacy interception fallback) and a Samsung QA55Q60DAUXZN (Tizen 8.0): package-first install/launch, live traffic, rule interception, breakpoints, HAR export. Download: **[latest release](https://github.com/Mohamed-Kilany/cdp-interceptor/releases/latest)** · [v0.8.0 notes](docs/releases/v0.8.0.md). Please report what works (and what doesn't) on your TV — see [docs/compatibility.md](docs/compatibility.md).


---

## Why it exists

Start on your laptop: CDPInterceptor can **launch or attach to a local
Chrome/Chromium** (remote debugging), drive it (navigate, reload,
back/forward), emulate a **TV-resolution viewport**, and pause/edit/mock its
API traffic — with no proxy settings to change and no CA certificate to
install or trust. That is the headline everyday use case: API mocking and
request breakpoints for web development, and the fastest place to build
rules before running them on a TV.

Then take the same rules to the TV. You are testing a web-based smart TV
app. You need to answer simple questions:

- What does the home screen look like when the catalogue API returns an **empty list**?
- Does the app recover when the backend returns **500, then succeeds** on retry?
- What happens with an **expired token**, **malformed JSON**, a **slow response**, or a **network failure**?

On a laptop browser, you'd reach for Charles Proxy, mitmproxy, or DevTools request blocking. On a TV, that path usually breaks:

- **You can't install/trust a Charles Proxy CA certificate** on LG webOS or Samsung Tizen TVs, so HTTPS interception through a proxy fails.
- The usual workarounds need a pile of tooling: Node.js, the webOS `ares` CLI, Tizen Studio / `sdb`, port forwarding by hand, and scripts glued together per machine. That's fine for one developer; it's painful to hand to a tester.

CDPInterceptor takes a different route. TV web apps run on Chromium-based engines, and in Developer Mode they expose the **Chrome DevTools Protocol (CDP)** — the same protocol Chrome DevTools uses. CDP has a `Fetch` domain that can pause a request before it leaves, or pause a response before the app sees it, and let you continue, edit, replace, or fail it.

So CDPInterceptor connects over CDP and gives you **request breakpoints and response mocking with no proxy and no CA certificate** — because it never decrypts TLS in the middle; it works inside the app's own debugging channel, after the browser engine has already handled HTTPS.

And it is **one self-contained binary**: the web GUI is embedded, and the webOS and Tizen connection logic is implemented in-process (see [How it works](#how-it-works)). No Node.js. No `ares` CLI. No Tizen Studio. Download, run, connect.

## Quick start (TV package flow)

Run the binary, open the GUI (port 60000), add your TV once (IP +
Developer Mode passphrase for LG), then **drop your `.ipk` (webOS) or
`.wgt` (Tizen)** onto the Home screen. CDPInterceptor reads the app ID
from the package, checks whether it is installed, installs it if not
(Tizen: re-signs for your TV's DUID with your imported Samsung profile),
launches it in inspect/debug mode and connects — live traffic follows.
Saved TVs, cached webOS keys, Tizen profiles **and your rules/scenarios**
(persisted, migrated, atomically saved) live in
`~/.cdp-interceptor` (`%USERPROFILE%\.cdp-interceptor` on Windows),
local only. No Node, no ares CLI, no Tizen Studio.

> **Samsung single-client note:** the TV's `sdbd` accepts one client.
> CDPInterceptor's native SDB implementation connects directly first —
> no Samsung tooling needed. Only if something else (Tizen Studio, a
> running `sdb` server) already holds that session does it ride the
> existing local sdb server as a fallback, and it says so plainly.

## Features

- **Local browser debugging** — launch or attach to Chrome/Chromium over
  remote debugging, with browser controls (navigate, reload, back/forward)
  and TV-resolution viewport emulation. No proxy, no CA certificate; the
  same rules then run unchanged on webOS/Tizen.
- **Enterprise GUI, Charles-style modes** — exclusive **Structure**
  (host/path tree) | **Sequence** (stream) switch, so the inspector gets
  the room; compact Jira-like density, light and dark themes, icon rail,
  status bar. Plus timeline view, flow filter language, marks and notes.
- **Content viewers** — form, multipart, cookies, image, raw, hex, base64
  and GraphQL viewers, WebSocket frame and app-console viewers, and
  JSON-schema validation badges, alongside the JSON tree editor.
- **Compose, repeat, sessions** — compose requests, edit-and-replay and
  repeat captured flows, session save/load with autosave, mirror responses
  to a folder, and export as cURL, Python or `fetch`.
- **Proxy-tool toggles, CDP-style** — block/allow lists, no-cache,
  block-cookies, anticomp, sticky auth/cookies, host mapping, and
  throttling presets.
- **Sandboxed scripting** — optional Rhai scripts per rule: off by default,
  per-rule opt-in, no IO. A shared scenario file never becomes code
  execution on a tester's machine.
- **Pause & edit (breakpoints)** — global or per-rule breakpoints before the
  request, after the response, or both; conditional on the matcher, with an
  optional break limit. Edit, continue, fulfil, fail, or save the edited call
  as an automatic rule.
- **Precise matching** — method(s), host/path contains or globs, URL and body
  regex (named captures become template variables), structured query
  parameters with **order ignored** (subset or exact set, volatile parameters
  ignored), header matchers, body text, GraphQL operation, content type,
  resource type, and response status/classes. A rule test bench explains why
  a draft rule does or does not match a captured request.
- **Interception cut-off** — max hits, skip-first-N, every-Nth, probability
  and TTL expiry per rule, with live counters and remaining budget.
- **Easy modification** — per-header editor rows for request and response,
  a JSON tree editor with diff preview, find-and-replace (plain or regex),
  template variables (`{{query.country}}`, `{{capture.id}}`, `{{uuid}}`, …),
  plain-language status presets (401 expired session, 429 with Retry-After,
  503 maintenance, …) and chaos presets (offline, malformed JSON, GraphQL
  errors, huge payloads, pagination, …).
- **Request vs response pipelines** — modify the outgoing request and the
  real backend response in one rule, with stage badges and an
  original-vs-modified diff in the traffic view.
- **Local mapping** — answer from a local file (live reload on edit) or a
  whole folder; **remote mapping** — answer from another API fetched
  server-side, so the TV needs no CORS or CA trust for the target.
- **Built-in API servlet** — a mock API server serving your rules over HTTP,
  usable as a remote-mapping target or directly via your machine's LAN IP.
  Off by default; LAN binding is explicit opt-in with an optional token.
- **Scenarios** — named, toggleable rule groups with clone, tags/folders,
  search, bulk enable/disable, undo, HAR import into draft rules, replay and
  copy-as-cURL. See [examples/scenarios/](examples/scenarios/) and the
  [rules reference](docs/rules.md) ([JSON Schema](docs/rules.schema.json)).
- **Connection wizard** — guided setup for a local Chrome/Chromium, LG
  webOS (Developer Mode SSH + inspector forwarding) and Samsung Tizen
  (Developer Mode + `sdb` wire protocol), plus generic CDP endpoints. No
  Node.js, `ares` CLI or Tizen Studio needed at any point.
- **Embedded web GUI + CLI/headless mode** — one self-contained binary;
  GUI on loopback with a per-run token, headless mode for automation.
- **Built-in simulator (debug only)** — hidden from the UI; enabled only with `--simulator` or `CDP_INTERCEPTOR_SIMULATOR=1` for development and end-to-end tests.
- **Local-first & private** — no account, no cloud, no telemetry; secrets
  redacted in logs and exports. See [SECURITY.md](SECURITY.md).

## Quick start


1. **Download** the archive for your OS from the [GitHub Releases](https://github.com/Mohamed-Kilany/cdp-interceptor/releases) page and unzip it. You get one binary: `cdp-interceptor` (`cdp-interceptor.exe` on Windows).
2. **Run it:**

   ```bash
   ./cdp-interceptor
   ```

   It prints a local URL (loopback, with a per-run token), for example:

   ```text
   CDPInterceptor GUI: http://127.0.0.1:60000/?token=<per-run-token>
   ```

3. **Open that URL** in your browser. Keep the terminal open while you test; `Ctrl+C` stops everything.
4. **Connect a target** with the wizard: choose **Local browser** (launch/attach Chrome/Chromium — the quickest start), **LG webOS**, **Samsung Tizen**, **Generic CDP**, and follow the prompts.
   - webOS: [docs/webos-setup.md](docs/webos-setup.md)
   - Tizen: [docs/tizen-setup.md](docs/tizen-setup.md)
5. **Launch / relaunch your TV app** in debug mode as the wizard directs, pick the app target, and watch requests appear in the traffic list.
6. **Enable a scenario or add a rule** — e.g. import [`examples/scenarios/empty-catalogue.json`](examples/scenarios/empty-catalogue.json) — then reload the app screen and see how it handles the mocked response.

**Tester tip:** you do not need Node.js, the `ares` CLI, Tizen Studio, or a proxy certificate at any point. If a guide tells you to install those for CDPInterceptor, it's out of date — please file an issue.

## Simulator (debug only)

A built-in simulator exists for development and end-to-end tests. It is
hidden from the UI and enabled only with `--simulator` or
`CDP_INTERCEPTOR_SIMULATOR=1`; it is not part of the tester flow.

## How it works

```text
┌────────────────────────────┐        CDP (WebSocket)         ┌──────────────────────────────┐
│  Your laptop               │ ─────────────────────────────▶ │  Smart TV (Developer Mode)   │
│                            │                                │                              │
│  ┌──────────────────────┐  │   Fetch.requestPaused          │  Chromium-based web engine   │
│  │  cdp-interceptor     │  │ ◀───────────────────────────── │  running your TV web app     │
│  │                      │  │                                │                              │
│  │  • embedded web GUI  │  │   continue / edit / replace /  │  HTTPS to your real backend  │
│  │  • rule engine       │  │   fail / delay                 │  (handled by the TV itself)  │
│  │  • webOS SSH client  │  │ ─────────────────────────────▶ │                              │
│  │  • Tizen sdb client  │  │                                └──────────────────────────────┘
│  └──────────────────────┘  │
│         ▲                  │        webOS: SSH (Developer Mode) + inspector port forwarding
│         │ http://127.0.0.1 │        Tizen: sdb wire protocol, in-process
│  ┌──────┴───────┐          │        Generic: any reachable CDP endpoint
│  │  Your browser│          │
│  └──────────────┘          │
└────────────────────────────┘
```

In plain language:

1. CDPInterceptor connects to the TV app's debugging endpoint over CDP. For webOS it speaks Developer Mode SSH itself and forwards the inspector port; for Tizen it speaks the `sdb` wire protocol itself. That's why there are no external CLI prerequisites.
2. It enables CDP's `Fetch` domain with patterns derived from your rules (and, when you ask for it, broad capture for the traffic list).
3. When a request or response matches, CDP pauses it and asks CDPInterceptor what to do. The rule engine decides: pass, modify, replace, patch, delay, fail, sequence, or hold at a breakpoint for you to edit in the GUI.
4. CDPInterceptor answers over CDP, and the app continues — none the wiser, and with no proxy or certificate involved.

Because interception happens inside the engine's debug channel, **HTTPS just works**: the TV negotiates TLS with your real backend as usual. The trade-off is that you can only intercept apps that expose CDP in Developer Mode (a debuggable build / debug launch) — see the platform guides.

## Rules & scenarios overview

A **rule** says: *when a request matches this, do that.* A **scenario** is a named group of rules you can toggle together and share as a file.

```json
{
  "version": 1,
  "scenarios": [
    {
      "id": "empty-catalogue",
      "name": "Empty catalogue",
      "description": "Catalogue API returns an empty list",
      "enabled": true
    }
  ],
  "rules": [
    {
      "id": "empty-catalogue-list",
      "name": "Empty catalogue list",
      "enabled": true,
      "priority": 100,
      "scenario_id": "empty-catalogue",
      "delay_ms": 0,
      "match": {
        "methods": ["GET"],
        "host_contains": "api.example.com",
        "path_contains": "/catalogue"
      },
      "action": {
        "type": "replace_response",
        "status": 200,
        "headers": { "Content-Type": "application/json" },
        "body": "{\"items\": []}"
      }
    }
  ]
}
```

Action types: `pass`, `modify_request`, `redirect`, `replace_response`, `patch_json`, `set_status`, `set_headers`, `fail`, and `sequence`. Full reference, matching rules, and worked examples (empty catalogue, 500-then-success, expired token, malformed JSON): **[docs/rules.md](docs/rules.md)**. Ready-to-import files: **[examples/scenarios/](examples/scenarios/)**.

## CLI / headless usage

The GUI is the default, but everything important is scriptable. Check `--help` on your build for the full list:

```bash
# GUI + wizard (default)
./cdp-interceptor

# Simulator (debug only, hidden from UI)
./cdp-interceptor --simulator

# Headless: connect to a CDP endpoint and apply a scenario file
./cdp-interceptor --headless \
  --cdp-url ws://127.0.0.1:9222/devtools/page/<target-id> \
  --scenario examples/scenarios/flaky-backend.json

# Validate a scenario file without connecting anywhere
./cdp-interceptor validate examples/scenarios/expired-token.json
```

## MCP server for AI agents

`cdp-interceptor mcp` speaks the Model Context Protocol over stdio —
19 agent-ergonomic tools (connect, traffic, rules, scenarios,
breakpoints, HAR export) plus resources, in the same self-contained
binary. Register it with any MCP client (adjust the path to your
binary; on Windows use the `.exe` path):

```json
{
  "mcpServers": {
    "cdp-interceptor": {
      "command": "/path/to/cdp-interceptor",
      "args": ["mcp", "--start"]
    }
  }
}
```

`--start` launches the GUI server in-process, so the agent needs
nothing running beforehand. Drop `--start` to attach to a GUI server
you launched yourself (`cdp-interceptor serve`) via `session.json` —
agent and GUI then share the same session and traffic. If the MCP
client runs under a different account than the GUI server, point both
at the same working directory so `session.json` discovery matches,
e.g. `"env": { "CDP_INTERCEPTOR_HOME": "/path/to/.cdp-interceptor" }`.
Full tool table: **[docs/mcp.md](docs/mcp.md)**. Raw HTTP/OpenAPI
access for agents is documented in
[docs/agent-api.md](docs/agent-api.md).

Headless mode is for repeatable manual-test setups and automation: same rules, no clicking. It still binds any local control interface to loopback and still needs the per-run token — see [SECURITY.md](SECURITY.md).

## How it compares

Honest version: these tools overlap, but they intercept at different layers. Pick by where your app runs. The full feature-by-feature matrix against Charles Proxy and mitmproxy — including everything CDPInterceptor does *not* do, and why — is in **[docs/comparison.md](docs/comparison.md)**.

|  | CDPInterceptor | Charles Proxy | mitmproxy | Requestly | Mockoon |
|---|---|---|---|---|---|
| Interception layer | CDP `Fetch` domain, inside the app's engine | HTTP(S) proxy (MITM) | HTTP(S) proxy (MITM) | Browser extension / desktop proxy rules | Mock API server |
| Needs CA certificate trusted on device | **No** | Yes, for HTTPS | Yes, for HTTPS | For HTTPS proxy mode, yes | No (app must point at the mock) |
| Works on LG webOS / Samsung Tizen TV apps | **Designed for it** (Developer Mode) | HTTPS generally blocked by CA trust | HTTPS generally blocked by CA trust | No (browser-focused) | Only if app can be repointed |
| Pause & edit live responses (breakpoints) | Yes | Yes (breakpoints) | Yes (with scripting/UI) | Limited | No (serves canned responses) |
| Mock / modify / fail / delay rules | Yes | Yes (Map Local/Remote, Rewrite, Throttle) | Yes (scriptable) | Yes (redirect/modify rules) | Yes (routes, latency, errors) |
| Sees real backend traffic, then tweaks it | Yes | Yes | Yes | Yes | No — replaces the backend |
| Extra installs for TV work | **None** (single binary) | Proxy + cert setup per device | Python/proxy + cert setup | Browser extension | Desktop app + app config |
| Best for | Backend response testing in CDP-capable apps, esp. smart TVs | General proxy debugging where certs can be trusted | Scriptable proxy debugging / automation | Web dev rule tweaks in the browser | Designing/running a mock API from scratch |

If you can trust a CA on your target and want a general proxy, Charles/mitmproxy are mature and excellent. If you need a standalone mock server, Mockoon is great. CDPInterceptor exists for the gap: **real app, real backend, edited responses, on a TV that won't trust your certificate** — and for the same workflow against a local Chrome/Chromium with no proxy setup at all.

### Honest limits

- **CDP-capable targets only.** A local Chrome/Chromium you launch/attach
  to, an embedded Chromium web view, or a webOS/Tizen TV app in Developer
  Mode. It cannot intercept native mobile apps, other browsers' engines,
  or a production TV app that does not expose CDP. For those, use
  Charles/mitmproxy.
- **Not a proxy.** No transparent/reverse/SOCKS modes, no raw TCP/UDP/DNS
  capture, no TLS termination — by design. See
  [docs/comparison.md](docs/comparison.md) for the row-by-row account.
- **Throttling is added latency**, via delay/jitter and presets — not true
  bandwidth shaping or packet loss, because the app's engine moves the
  bytes, not us.
- **WebSocket frames are viewable**, not editable: CDP `Fetch` pauses
  HTTP requests/responses, not socket frames.
- **Pre-1.0.** Rule format may still change; real-TV coverage so far is
  LG 2022/webOS 4.6 and Samsung Tizen 8.0 (see above) — other model
  years depend on device reports, see
  [docs/compatibility.md](docs/compatibility.md). Native player/DRM
  licence traffic may bypass CDP.

## Platform setup

- **LG webOS** — Developer Mode, passphrase, wizard steps, troubleshooting: [docs/webos-setup.md](docs/webos-setup.md)
- **Samsung Tizen** — Developer Mode (`12345`), host IP, debuggable apps, troubleshooting: [docs/tizen-setup.md](docs/tizen-setup.md)
- **Compatibility matrix** — which TV model years / engine versions have been tested, and how to report yours: [docs/compatibility.md](docs/compatibility.md)
- **Local browser** — launch or attach to Chrome/Chromium via remote debugging from the wizard, with browser controls and TV-resolution emulation.
- **Generic CDP** — any Chromium-based target exposing a CDP endpoint (embedded web views, other TVs) can connect via the wizard's Generic CDP option.
- **Comparison** — feature matrix vs Charles Proxy and mitmproxy: [docs/comparison.md](docs/comparison.md)

## Building from source

You need a current **Rust stable** toolchain ([rustup](https://rustup.rs/)) — nothing else; no Node.js build step.

```bash
git clone https://github.com/Mohamed-Kilany/cdp-interceptor.git
cd cdp-interceptor
cargo build --release
./target/release/cdp-interceptor --simulator
```

Run the tests (including simulator end-to-end tests):

```bash
cargo test
```

## Contributing

Bug reports, device reports, docs fixes, and code are all welcome — especially **real-TV test reports**, which are the scarcest resource in smart TV tooling. Start with [CONTRIBUTING.md](CONTRIBUTING.md), check [docs/compatibility.md](docs/compatibility.md) for how to report a tested device, and please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

Found a security issue? Please don't open a public issue — see [SECURITY.md](SECURITY.md).

## Unsigned binaries

Release binaries are **unsigned**. Windows SmartScreen and corporate
antivirus agents may warn about a newly encountered program; that is
expected for an unsigned open-source binary. Verify the SHA256 checksum
published next to each archive, or build from source with
`cargo build --release`.

## Licence

Apache License 2.0 — see [LICENSE](LICENSE). In short: use it, modify it, ship it (including commercially), keep the licence/attribution notices, and no warranty.

---

*Keywords: CDP, Chrome DevTools Protocol, Chrome remote debugging, Chromium remote debugging, intercept HTTP responses, API mocking, mock API responses, modify backend responses, request breakpoints, Charles Proxy alternative, mitmproxy alternative, no proxy, no CA certificate, smart TV testing, LG webOS, Samsung Tizen, backend response testing, Fetch domain, response mocking, local browser debugging.*
