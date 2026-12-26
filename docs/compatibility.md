# Compatibility matrix

Which devices CDPInterceptor has actually been tested on — and how to add yours.

Smart TVs vary a lot by model year, firmware, and web-engine version. A feature working on one TV doesn't guarantee it on another, so this matrix records **real reports**, not assumptions. "Untested" means nobody has reported yet, not "broken".

> **Status: early development.** Expect this matrix to start mostly empty and grow with device reports. Your report — even "it just worked" — genuinely helps the next tester.

## How to read this

| Result | Meaning |
|---|---|
| ✅ Works | Connect + traffic + rules verified on this device. |
| ⚠️ Partial | Connects, but something is limited/broken — see notes. |
| ❌ Broken | Could not connect or intercept — see notes / linked issue. |
| ❔ Untested | No report yet. |

## Scheduled device verification — 2026-12-27

Five TVs are scheduled for hands-on verification on **2026-12-27**: three LG
and two (different) Samsung models. Until that session runs, every row below
is ❔ Untested — this section is the checklist to fill in, not a result.
Record the exact TV model, firmware, and engine version for each device as
found on the day (Samsung models are TBD until then), then fold the outcome
into the matrices below.

> **Local-browser verification note:** the build machine has no headless
> Chromium available, so local Chrome/Chromium launch/attach (v0.3) cannot
> be verified there. Verify it on a machine with Chrome/Chromium installed,
> and record browser name/version + OS in the Generic CDP matrix. Do not
> mark local-browser support ✅ from simulator or unit tests alone.

Per-device checklist (run in order; note exact errors, redact passphrases):

### LG #1 — 2022 model, webOS 4.6

- [ ] Model / firmware recorded: ______
- [ ] Developer Mode on; wizard connects (SSH + inspector forwarding)
- [ ] App target listed and selectable
- [ ] Traffic list shows real backend requests
- [ ] `replace_response` rule changes what the app sees
- [ ] Breakpoint pauses, edits, and resumes
- [ ] `fail` / delay / `sequence` behave as expected
- [ ] Result (✅/⚠️/❌) + notes: ______

### LG #2 — 2023 model, webOS 23

- [ ] Model / firmware recorded: ______
- [ ] Developer Mode on; wizard connects (SSH + inspector forwarding)
- [ ] App target listed and selectable
- [ ] Traffic list shows real backend requests
- [ ] `replace_response` rule changes what the app sees
- [ ] Breakpoint pauses, edits, and resumes
- [ ] `fail` / delay / `sequence` behave as expected
- [ ] Result (✅/⚠️/❌) + notes: ______

### LG #3 — 2024 model, webOS 24 (33.x)

- [ ] Model / firmware recorded: ______
- [ ] Developer Mode on; wizard connects (SSH + inspector forwarding)
- [ ] App target listed and selectable
- [ ] Traffic list shows real backend requests
- [ ] `replace_response` rule changes what the app sees
- [ ] Breakpoint pauses, edits, and resumes
- [ ] `fail` / delay / `sequence` behave as expected
- [ ] Result (✅/⚠️/❌) + notes: ______

### Samsung #1 — model TBD (record on the day)

- [ ] Model / model year / firmware / Tizen version recorded: ______
- [ ] Developer Mode on (`12345`), host IP set; wizard connects (`sdb`)
- [ ] Debuggable app target listed and selectable
- [ ] Traffic list shows real backend requests
- [ ] `replace_response` rule changes what the app sees
- [ ] Breakpoint pauses, edits, and resumes
- [ ] `fail` / delay / `sequence` behave as expected
- [ ] Result (✅/⚠️/❌) + notes: ______

### Samsung #2 — model TBD, different from Samsung #1 (record on the day)

- [ ] Model / model year / firmware / Tizen version recorded: ______
- [ ] Developer Mode on (`12345`), host IP set; wizard connects (`sdb`)
- [ ] Debuggable app target listed and selectable
- [ ] Traffic list shows real backend requests
- [ ] `replace_response` rule changes what the app sees
- [ ] Breakpoint pauses, edits, and resumes
- [ ] `fail` / delay / `sequence` behave as expected
- [ ] Result (✅/⚠️/❌) + notes: ______

## LG webOS

| TV model | Model year | Firmware | webOS / engine version | CDPInterceptor version | Result | Notes / reporter |
|---|---|---|---|---|---|---|
| _Example: OLED55CX_ | _2020_ | _04.xx.xx_ | _webOS 5.x_ | _0.1.0_ | _❔_ | _Replace this row with a real report_ |
|  |  |  |  |  | ❔ |  |

Setup guide: [webos-setup.md](webos-setup.md)

## Samsung Tizen

| TV model | Model year | Firmware | Tizen / engine version | CDPInterceptor version | Result | Notes / reporter |
|---|---|---|---|---|---|---|
| _Example: QE55Q80T_ | _2020_ | _xxxx.x_ | _Tizen 5.5_ | _0.1.0_ | _❔_ | _Replace this row with a real report_ |
|  |  |  |  |  | ❔ |  |

Setup guide: [tizen-setup.md](tizen-setup.md)

## Generic CDP targets

Chromium-based targets that expose a CDP endpoint (local Chromium, embedded web views, other TVs/devices).

| Target | Version | CDPInterceptor version | Result | Notes / reporter |
|---|---|---|---|---|
| CDPInterceptor simulator | built-in | — | ✅ | Covered by automated E2E tests in CI |
| Local Chromium / Chrome (launch/attach, v0.3) |  |  | ❔ | Verify on a machine with Chrome/Chromium installed — the build machine has no headless Chromium; record browser name/version + OS |

## Host platforms (your computer)

The single `cdp-interceptor` binary is built for:

| OS | Architecture | Result | Notes |
|---|---|---|---|
| Linux | x86_64 | ❔ | CI build + tests |
| macOS | arm64 (Apple Silicon) | ❔ | CI build |
| macOS | x86_64 (Intel) | ❔ | CI build |
| Windows | x86_64 | ❔ | CI build |

## How to report a tested device

1. Test the basics, in order:
   - [ ] Wizard connects to the TV
   - [ ] App target is listed and selectable
   - [ ] Traffic list shows real backend requests
   - [ ] A `replace_response` rule changes what the app sees
   - [ ] A breakpoint pauses and resumes traffic
   - [ ] `fail` / `delay_ms` / `sequence` behave as expected (if you tried them)
2. Open a **Device report** issue (Issues → New issue → Device report) with:
   - Platform (webOS / Tizen / generic CDP)
   - TV model and model year
   - Firmware version (TV Settings → Support/About, labels vary)
   - webOS/Tizen and engine version if shown (Developer Mode app, wizard, or TV about screen)
   - CDPInterceptor version (or commit) and your computer OS
   - The checklist above: what worked, what didn't, exact error messages
   - Anything odd: slow connect, passphrase quirks, host-IP quirks, app relaunch needed, …
3. **Redact secrets**: no passphrases, tokens, or account details. IP addresses can be omitted.
4. A maintainer will fold your report into the matrix above (or you can PR the row yourself — see [CONTRIBUTING.md](../CONTRIBUTING.md)).

Reports of **broken** devices are as valuable as working ones: they tell us where the webOS SSH / Tizen `sdb` handling needs work, and they save the next owner of that model from wondering if it's just them.
