# CDPInterceptor vs Charles Proxy vs mitmproxy

An honest feature comparison, written for people choosing a tool — not to
claim CDPInterceptor replaces a proxy. It does not. Charles Proxy and
mitmproxy are mature, general-purpose intercepting proxies. CDPInterceptor
intercepts at a different layer: inside a Chromium-based app's own debugging
channel, via the Chrome DevTools Protocol (CDP) `Fetch` domain.

That one architectural difference explains almost every row below:

- **Proxies (Charles, mitmproxy)** sit between any client and the network.
  They see traffic from apps that can be pointed at a proxy, but reading
  HTTPS requires the client to trust the proxy's CA certificate, because the
  proxy terminates TLS and re-encrypts it.
- **CDPInterceptor** never terminates TLS. The app's engine negotiates HTTPS
  with the real backend as usual, and CDP pauses requests/responses inside
  the engine for inspection and editing. No CA to trust — but it only works
  where CDP is exposed: a local Chrome/Chromium you launch or attach to, an
  embedded web view, or a smart TV app in Developer Mode (LG webOS, Samsung
  Tizen).

> **Status key for the CDPInterceptor column**
>
> - **Have** — already in the tool (see [README](../README.md) and
>   [rules.md](rules.md)).
> - **Added in v0.3** — landing in the v0.3 release this document ships with.
> - **Not applicable in CDP context** — the feature exists to solve a proxy
>   problem CDPInterceptor does not have, or CDP cannot express it; the
>   reason is given.
> - **Deferred** — possible and possibly useful, but not in v0.3; the reason
>   is given. Deferred is not a promise or a date.
>
> Charles/mitmproxy columns summarise their official documentation (sources
> at the end). "Yes" means the documented product supports it, sometimes via
> an option, addon, or scripting rather than a dedicated UI tool — noted
> where that matters.

## The two differentiators

### 1. Local browser debugging without a proxy or CA

**Added in v0.3:** launch or attach to a local Chrome/Chromium with remote
debugging, with browser controls (navigate, reload, back/forward) and
TV-resolution viewport emulation, then pause/edit/mock its API traffic with
the same rules you use on a TV. No proxy settings to change, no CA
certificate to install or trust, no system-wide traffic capture — only the
browser instance you launched. This is the fastest way to develop and debug
rules on your laptop before running them on a TV, and a Charles/mitmproxy
alternative for everyday web API mocking when the target is a Chromium
browser you control.

Charles and mitmproxy can of course debug a local browser too — by routing
it through the proxy and trusting their CA for HTTPS. That also captures
other apps and non-Chromium clients, which CDPInterceptor cannot.

### 2. Smart TVs (LG webOS / Samsung Tizen) without a CA

**Have:** connect to webOS (Developer Mode SSH + inspector forwarding,
implemented in-process) and Tizen (Developer Mode + `sdb` wire protocol,
implemented in-process) with no Node.js, no `ares` CLI, no Tizen Studio —
and, crucially, no CA certificate to trust on the TV. On webOS/Tizen there
is generally no supported way to make the TV trust a Charles/mitmproxy CA,
so HTTPS interception through a proxy fails there; CDP sidesteps the
problem entirely because TLS is handled by the TV itself.

The trade-off: the app must be launchable in a debuggable/Developer Mode
session. CDPInterceptor cannot intercept a production TV app that does not
expose CDP, whereas a proxy (where certificates can be trusted) needs no
cooperation from the app.

## Feature matrix

### Viewing and organising traffic

| Feature | Charles Proxy | mitmproxy | CDPInterceptor |
|---|---|---|---|
| Structure view (host/path tree) | Yes — Structure view groups by host and path | Flow list (console/web); grouping via filters | **Added in v0.3** — structure view alongside the chronological list |
| Sequence view (chronological) | Yes — Sequence view | Yes — flow list in arrival order | **Have** — traffic list; **Added in v0.3:** timeline view |
| Focus (pin hosts, collapse the rest) | Yes — Focus host(s), others grouped as "Other Hosts" | Via view filter / marked flows | **Added in v0.3** — via flow filter language + structure view (no separate Focus mode) |
| Filter language | Filter field + location patterns (protocol/host/port/path, wildcards) | Yes — full filter expressions (`~u`, `~d`, `~m`, `~c`, `~h`, `~b`, `~marked`, `! & \| ()`, …) for view, intercept, save | **Added in v0.3** — flow filter language for the traffic view; rule matching itself is structured (see below) |
| Flow marking / comments | Notes on entries (e.g. tool annotations) | Yes — mark flows (with marker), add comments, filter with `~marked` / `~comment` | **Added in v0.3** — mark flows and attach notes |
| Content viewers | Overview/Contents: headers, query, JSON, image, raw, timing, etc. | Content views: auto, raw, hex, JSON, XML/HTML, JS/CSS, url-encoded, multipart form, image, query, protobuf, msgpack, … | **Have:** JSON tree editor + diff. **Added in v0.3:** form, multipart, cookies, image, raw, hex, base64 and GraphQL viewers, plus JSON-schema validation badges |
| WebSocket inspection | Yes — WebSocket frames in session | Yes — WebSocket flows/messages, filter `~websocket`, addon hooks | **Added in v0.3** — WebSocket frame viewer (viewing; frame editing is **Deferred** — CDP `Fetch` pauses HTTP, not socket frames) |
| Console / log viewer | Error log | Event log | **Added in v0.3** — app console viewer over CDP (the app's own console, which a proxy cannot see) |

### Intercepting and modifying

| Feature | Charles Proxy | mitmproxy | CDPInterceptor |
|---|---|---|---|
| Breakpoints (pause & edit request/response) | Yes — per-location breakpoints, request and/or response | Yes — intercept filter pauses matching flows for edit/resume/kill | **Have** — global/per-rule, request/response/both, conditional, break limit, save edit as rule |
| Rewrite (automatic rules) | Yes — Rewrite sets: header/URL/query/body/status rules, regex, request/response/both | Yes — `modify_headers` / `modify_body` patterns, plus addons for anything else | **Have** — request/response pipelines, header rows, JSON patch ops, find-and-replace, templates, status/chaos presets |
| Map Local | Yes — file or folder | Yes — `map_local` file/directory patterns, optional flow filter | **Have** — `local_file` (live reload) and `local_directory` (traversal-safe) |
| Map Remote | Yes — remap protocol/host/port/path/query | Yes — `map_remote` URL replacement patterns | **Have** — `remote_map` fetched server-side (TV needs no CORS/CA for target), with fallbacks; plus `redirect` |
| Block / allow lists | Yes — Block List (drop or 403) and Allow List (block everything else) | Yes — `block_list` patterns; `allow_hosts`/`ignore_hosts` for decryption scope | **Added in v0.3** — block/allow lists as first-class toggles (before v0.3: `fail` rules / pass exceptions) |
| No caching / anticache | Yes — No Caching tool strips conditional headers and rewrites cache headers, globally or per location | Yes — `anticache` strips `If-None-Match` / `If-Modified-Since` | **Added in v0.3** — no-cache toggle (header rewriting at request/response stage) |
| Block cookies | Yes — Block Cookies removes `Cookie` / `Set-Cookie`, globally or per location | Via `modify_headers`/addons (no dedicated toggle) | **Added in v0.3** — block-cookies toggle |
| Anticomp (force uncompressed) | Handled by proxy decoding; rewrite of `Accept-Encoding` possible | Yes — `anticomp` asks servers for uncompressed data | **Added in v0.3** — anticomp toggle; note CDP already gives us decoded bodies, so this mainly affects what the app receives |
| Sticky auth / sticky cookies | Via Rewrite rules (set header/cookie) | Yes — `stickyauth` / `stickycookie` replay last-seen values to matching requests | **Added in v0.3** — sticky auth/cookies |
| Throttling | Yes — bandwidth, latency, utilisation, MTU, reliability/stability, presets (56k…fibre, 3G/4G), per-host | No built-in bandwidth throttle (addons can delay) | **Have:** per-rule delay + jitter. **Added in v0.3:** throttling presets. Honest limit: CDP delay is added latency, not true bandwidth shaping or packet loss — **Deferred** beyond presets because the engine, not we, moves the bytes |
| DNS spoofing / host mapping | Yes — DNS Spoofing maps domain → IP, Host header preserved | DNS mode (scriptable DNS server); host mapping via addons/`map_remote` | **Added in v0.3** — host mapping (rewrite matched requests to another host/IP). True DNS spoofing is **Not applicable in CDP context**: we never resolve names for the app; the engine does |
| Scenarios / rule groups | Rewrite sets, tool enable/disable | Options + addon config; no scenario concept | **Have** — named toggleable scenarios with tags/folders, clone, bulk enable/disable, undo |
| Interception cut-offs | Breakpoint/tool toggles; no per-rule hit budget | Via addons | **Have** — max hits, skip-first-N, every-Nth, probability, TTL, live counters |
| Scripting / addons | No general scripting (tools + web interface control) | Yes — Python addons with full lifecycle hooks; the main extensibility story | **Added in v0.3 (sandboxed, opt-in)** — Rhai scripting, off by default, per-rule opt-in, no IO. Deliberately far weaker than mitmproxy addons: a shared scenario file must never become code execution on a tester's machine |
| API servlet (mock server) | No (Map Local/Remote instead) | Reverse proxy mode (see below) | **Have** — built-in mock API server serving rule responses over HTTP; off by default, LAN opt-in + token |

### Compose, replay, sessions

| Feature | Charles Proxy | mitmproxy | CDPInterceptor |
|---|---|---|---|
| Compose new request | Yes — Compose from scratch or from a captured request | Edit/duplicate a flow and replay it | **Added in v0.3** — compose, plus edit-and-replay of captured flows |
| Repeat / advanced repeat | Yes — Repeat; Advanced Repeat (count, concurrency, interval) | Client-side replay (below); repeat via commands/addons | **Have:** replay captured request. **Added in v0.3:** repeat (with edit). High-concurrency load-style repeat is **Deferred** — this is a debugging tool, not a load tester |
| Client-side replay (re-send recorded requests) | Repeat of individual requests | Yes — `client_replay` replays a saved conversation's requests | **Added in v0.3** — compose/edit-replay/repeat covers the single-flow case; whole-session client replay is **Deferred** |
| Server-side replay (answer from recording) | Map Local from saved responses / Mirror output | Yes — `server_replay` answers matching requests from a saved conversation | **Deferred** — HAR import into draft rules + Map Local cover much of it; faithful recorded-response replay needs session fidelity work first |
| Mirror (save responses to disk as they arrive) | Yes — Mirror tool writes response bodies in a folder tree | `save_stream_file` streams flows; body saving via addons | **Added in v0.3** — mirror responses to a folder |
| Autosave session | Yes — Auto Save at intervals, then clears | `save_stream_file` (+ filter) streams continuously | **Added in v0.3** — session autosave |
| Session save/load | Yes — native session files | Yes — native flow files | **Added in v0.3** — session save/load (rules/scenarios already save as JSON: **Have**) |
| HAR import/export | Yes — open/export HAR sessions | Yes — HAR import and export (`save.har`, `hardump`) | **Have:** HAR import into disabled draft rules. HAR export of a captured session: **Added in v0.3** with session save/load |
| Export as cURL | Copy as cURL | Yes — export command (curl/httpie/raw) | **Have** — copy-as-cURL |
| Export as Python / fetch | No built-in equivalent | Via addons/commands | **Added in v0.3** — Python and `fetch` export alongside cURL |

### Proxy modes and TLS (where CDP differs most)

| Feature | Charles Proxy | mitmproxy | CDPInterceptor |
|---|---|---|---|
| SSL proxying / CA certificate | Yes — generates per-host certificates signed by the Charles CA; client must trust it; opt-in per host | Yes — on-the-fly certificates signed by the mitmproxy CA; client must trust it | **Not applicable in CDP context** — no TLS termination, no CA, nothing to trust. This is the point of the tool; the cost is needing CDP access to the app |
| Client certificates (mTLS to server) | Supported via SSL settings / imported certificates | `client_certs` option for upstream mTLS | **Not applicable in CDP context** — the app/engine presents its own client certificate during its own TLS handshake; we are not a party to it. (For `remote_map`/servlet fetches we make ourselves, client-cert support is **Deferred** until a real target needs it) |
| Transparent proxy | Yes — transparent HTTP proxying option | Yes — transparent mode (Linux/macOS), plus WireGuard and local-capture modes | **Not applicable in CDP context** — there is no proxy to make transparent; traffic is never redirected |
| Reverse proxy | Reverse-proxy style use via mapping; primarily a forward proxy | Yes — reverse mode in front of a server (HTTP/TCP/TLS/DNS/…) | **Not applicable in CDP context** as a proxy mode; the **Have** API servlet covers "serve my mocks over HTTP", and `remote_map` covers "answer from that other server" |
| SOCKS proxy | Yes — SOCKS proxy listener (+ external SOCKS) | Yes — SOCKS5 mode | **Not applicable in CDP context** — no proxy listener of any kind |
| Upstream/external proxy chaining | Yes — External Proxy settings (HTTP/HTTPS/SOCKS, auth) | Yes — upstream mode | **Deferred** — only meaningful for requests we fetch ourselves (`remote_map`, compose/replay); add if a corporate-proxy user needs it |
| Non-HTTP protocols (raw TCP/UDP/DNS) | Limited (SOCKS tunnelling) | Yes — TCP/UDP/DNS flows, modes and hooks | **Not applicable in CDP context** — CDP `Fetch` sees the web engine's HTTP(S)/WebSocket traffic, not raw sockets. If you need packet-level capture, use a proxy |
| Certificate pinning bypass | No — pinned apps reject Charles certificates | No — pinned apps reject mitmproxy certificates (`ignore_hosts` to pass through) | **Have, by construction** — pinning is irrelevant: the app talks TLS to the real backend with the real certificate. (Only where CDP is exposed; see limits) |

### Targets

| Feature | Charles Proxy | mitmproxy | CDPInterceptor |
|---|---|---|---|
| Local browser debugging | Yes — configure browser/system proxy + trust CA | Yes — configure proxy + trust CA; also local-capture mode | **Added in v0.3** — launch/attach Chrome/Chromium via remote debugging, browser controls, TV-resolution emulation; no proxy, no CA |
| Smart TV webOS/Tizen without CA | HTTPS generally blocked: no way to trust the CA on the TV | Same CA-trust problem | **Have** — designed for it: in-process webOS SSH / Tizen `sdb`, CDP `Fetch` interception, no CA, no external CLIs |
| Mobile / native apps | Yes — device proxy settings + CA (subject to pinning/OS policy) | Yes — proxy/WireGuard/local capture + CA (subject to pinning) | **Not applicable in CDP context** unless the app exposes CDP (e.g. a debuggable Chromium web view). For native apps, use Charles/mitmproxy |
| Any app that can use a proxy | Yes | Yes | No — CDP-capable targets only. This is the honest headline limit |

## So which should you use?

- **Use Charles** if you want a polished GUI proxy for browsers, mobile
  apps, and general traffic, and you can install/trust its CA on the target.
- **Use mitmproxy** if you want a scriptable, automatable proxy — Python
  addons, many capture modes (regular, transparent, WireGuard, local,
  reverse, SOCKS, DNS), and headless operation.
- **Use CDPInterceptor** if your target is a Chromium-based web app you can
  reach over CDP — a local Chrome/Chromium, or a webOS/Tizen TV app in
  Developer Mode where a proxy CA cannot be trusted — and you want
  breakpoints, mocking, rewriting, and scenarios with no proxy and no
  certificate, from one self-contained binary.

They compose well: develop rules against a local browser in CDPInterceptor,
run them on the TV, and keep Charles/mitmproxy for everything outside the
web engine.

## Sources

Official documentation consulted for the Charles and mitmproxy columns
(accessed 2026-12-26). Feature claims above are summaries; the linked pages
are authoritative.

Charles Proxy:

- SSL Proxying — <https://www.charlesproxy.com/ssl>
- SSL Certificates — <https://www.charlesproxy.com/documentation/using-charles/ssl-certificates/>
- Rewrite Tool — <https://www.charlesproxy.com/documentation/tools/rewrite/>
- No Caching Tool — <https://www.charlesproxy.com/documentation/tools/no-caching/>
- Block Cookies Tool — <https://www.charlesproxy.com/documentation/tools/block-cookies/>
- DNS Spoofing Tool — <https://www.charlesproxy.com/documentation/tools/dns-spoofing/>
- Browser & System Configuration — <https://www.charlesproxy.com/documentation/configuration/browser-and-system-configuration/>

mitmproxy:

- Proxy Modes — <https://docs.mitmproxy.org/stable/concepts/modes/>
- Filter expressions — <https://docs.mitmproxy.org/stable/concepts/filters/>
- Options — <https://docs.mitmproxy.org/stable/concepts/options/>
- Features — <https://docs.mitmproxy.org/archive/v10/overview-features/>
- Certificates — <https://docs.mitmproxy.org/archive/v5/concepts-certificates/>
- HAR support (release notes) — <https://www.mitmproxy.org/posts/releases/mitmproxy-10.1/>

CDPInterceptor status claims are from this repository: [README](../README.md),
[rules reference](rules.md), and the v0.3 scope. If a row here and the code
disagree, the code is right and this file has a bug — please file an issue.
