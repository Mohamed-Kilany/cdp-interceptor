# Security Policy

CDPInterceptor is a debugging tool that can pause, read, edit, and fail your app's network traffic. That power is the point — and exactly why its defaults are conservative. This document explains the design, what you should (and shouldn't) do with it, and how to report a vulnerability.

## Local-first design

- **Loopback binding by default.** The embedded web GUI and any local control interface bind to `127.0.0.1` only. They are not reachable from your LAN or the internet unless you explicitly opt into a non-loopback bind (not recommended; see below).
- **Per-run token.** Each run generates a fresh random token, printed in the local GUI URL. Requests without the token are rejected. The token is not stored in config files, and restarting the tool invalidates the old one. Treat the full URL like a password while the tool is running — don't paste it into shared chats, screenshots, or bug reports.
- **No cloud, no telemetry.** CDPInterceptor does not phone home, upload traffic, or require an account. Your requests, responses, rules, and device details stay on your machine.
- **No proxy, no CA certificate.** Interception happens over the Chrome DevTools Protocol (CDP) inside the app's debugging channel. CDPInterceptor does not install certificates, does not MITM TLS, and does not weaken TLS verification on the TV or your computer.
- **Self-contained binary.** No runtime downloads of code or assets; the GUI is embedded. What you downloaded is what runs.

## CDP control is powerful — handle it like a debugger

Anyone who can talk to a CDP endpoint can typically inspect the page, read network traffic (including tokens in headers/bodies), evaluate JavaScript in the app's context, and modify responses. In other words: **CDP access ≈ full control of the debuggable app.**

Practical consequences:

- Only enable Developer Mode / debugging on TVs and apps you own or are authorised to test.
- Keep the TV and your computer on a trusted network while debugging. Developer Mode endpoints are not designed for hostile networks.
- Turn Developer Mode off (or let it expire) when you're done testing, especially on shared/office TVs.
- Don't expose the GUI or a forwarded CDP port to the LAN/internet (port-forwarding, `0.0.0.0` binds, tunnels) unless you fully understand that you're handing out app control. If you must, use a strong, separate access control layer in front — the per-run token alone is not a substitute for network security.
- Be careful with screenshots/recordings of the traffic list: URLs, headers, and bodies often contain session tokens and personal data.

## Secrets and redaction

- **Device passphrases** (e.g. the webOS Developer Mode passphrase) are used only to connect to your TV. They should never appear in logs, scenario files, or bug reports. If you think one leaked, rotate it on the TV (toggling Developer Mode / regenerating the passphrase, per [docs/webos-setup.md](docs/webos-setup.md)).
- **Traffic may contain secrets** — `Authorization` headers, cookies, API keys, personal data. Before sharing logs, HAR-like exports, screenshots, or scenario files:
  - remove/replace tokens, cookies, and credentials;
  - replace internal hostnames with placeholders like `api.example.com`;
  - check response bodies, not just headers.
- **Scenario/rule files** are meant to be shared, so keep real credentials out of them by design. Mock an "expired token" response; don't embed a real token.
- The tool aims to redact known secret fields in its own logs and diagnostics. If you find a place where it prints a passphrase, token, or credential, that's a security bug — report it as below.

## Supported versions

CDPInterceptor is in **early development**. Security fixes land on the latest release / `main`; older builds are not maintained. Always test with the newest build before reporting.

| Version | Supported |
|---|---|
| Latest release / `main` | ✅ |
| Older releases | ❌ |

## Reporting a vulnerability

**Please do not open a public issue for security vulnerabilities.**

Instead, use GitHub's private vulnerability reporting for this repository (**Security → Report a vulnerability** on `Mohamed-Kilany/CDPInterceptor`), if available. If that isn't available to you, open a minimal public issue that says only "security report — please provide a private contact" with **no details**, and a maintainer will arrange a private channel.

A good report includes:

- CDPInterceptor version / commit and your OS
- Affected component (GUI server, token handling, webOS SSH, Tizen `sdb`, rule engine, simulator, …)
- Steps to reproduce, ideally against the simulator
- Impact: what an attacker gains, and what access they need first (e.g. LAN access, token, physical TV access)
- Any suggested fix, if you have one

Please redact real passphrases, tokens, and production traffic from reports. We aim to acknowledge reports promptly, fix confirmed issues in a new release, and credit reporters who wish to be named.

## Out of scope

- Attacks that require already having the per-run token, local code execution as your user, or physical control of an unlocked TV/computer — that's the debugger trust boundary described above. (Bypasses of the token or loopback binding *are* in scope.)
- Vulnerabilities in LG webOS / Samsung Tizen themselves — report those to LG/Samsung. We're happy to hear if CDPInterceptor's usage makes them worse, though.
- Using CDPInterceptor against apps/devices you aren't authorised to test. Don't.
