---
name: Device report
about: Report a TV/device you tested CDPInterceptor on (working or broken — both help!)
title: "[Device] "
labels: device-report
assignees: ""
---

<!--
Thank you — real-TV reports are the scarcest resource in smart TV tooling.
Results feed docs/compatibility.md.
Please redact secrets: no passphrases, tokens, or account details. IPs may be omitted.
-->

## Device

- Platform: <!-- LG webOS / Samsung Tizen / generic CDP -->
- TV model:
- Model year:
- Firmware version:
- webOS / Tizen / engine version (if shown):
- Region (optional, sometimes matters):

## Your setup

- CDPInterceptor version (or commit):
- Your computer OS (e.g. Windows 11, macOS 15 arm64, Ubuntu 24.04):
- App tested: <!-- your debuggable app / demo / other; no need to name a confidential app -->
- Network: <!-- same Wi-Fi / wired / office LAN -->

## What worked?

- [ ] Wizard connected to the TV
- [ ] App target listed and selectable
- [ ] Traffic list showed real backend requests
- [ ] `replace_response` rule changed what the app saw
- [ ] Breakpoint paused and resumed traffic
- [ ] `patch_json` / `set_status` / `set_headers` (if tried)
- [ ] `fail` / `delay_ms` / `sequence` (if tried)
- [ ] Imported an example scenario successfully

## What didn't work / quirks?

<!--
Exact error messages, steps that needed a workaround, passphrase or
host-IP quirks, relaunches needed, slowness, anything surprising.
"Everything just worked" is a perfectly good answer here.
-->

## Anything else?
