# Contributing to CDPInterceptor

Thanks for helping. CDPInterceptor is a tester-first tool for intercepting, mocking, and modifying backend HTTP responses over the Chrome DevTools Protocol (CDP), especially for LG webOS and Samsung Tizen smart TV apps. Contributions of every size are welcome: code, docs, example scenarios, and — very especially — **real-device test reports**.

Please read the [Code of Conduct](CODE_OF_CONDUCT.md) first. For security issues, don't open a public issue; see [SECURITY.md](SECURITY.md).

## Ways to contribute (no code required)

- **Report a tested TV** — model, year, firmware, engine version, what worked. Use the *Device report* issue template; see [docs/compatibility.md](docs/compatibility.md).
- **Report a bug** with clear steps, ideally reproduced against the simulator or with a scenario file attached (redact secrets first — see [SECURITY.md](SECURITY.md)).
- **Improve the tester guides** — [docs/webos-setup.md](docs/webos-setup.md), [docs/tizen-setup.md](docs/tizen-setup.md), [docs/rules.md](docs/rules.md). If a step confused you, it will confuse the next tester; fixing that sentence is a real contribution.
- **Share example scenarios** — small, generic, secret-free JSON files under `examples/scenarios/`.

## Development setup

You need:

- **Rust stable** via [rustup](https://rustup.rs/) (`rustup default stable`), including `rustfmt` and `clippy` components:
  ```bash
  rustup component add rustfmt clippy
  ```
- Git. That's it — no Node.js, no webOS `ares` CLI, no Tizen Studio. That "no prerequisites" rule applies to contributors too: if a change needs a new external tool at runtime, it needs a very good reason and a discussion first.

```bash
git clone https://github.com/Mohamed-Kilany/CDPInterceptor.git
cd CDPInterceptor
cargo build
cargo run -- --simulator
```

Open the printed loopback URL in your browser to use the embedded GUI against the simulator.

## Workspace layout

```text
CDPInterceptor/
├── crates/
│   ├── core/       # Rule/scenario model, matching, actions, CDP Fetch handling
│   ├── device/     # Device connection: webOS Developer Mode SSH + inspector
│   │               # forwarding, Tizen sdb wire protocol, generic CDP
│   ├── app/        # The cdp-interceptor binary: CLI, embedded web GUI, wizard
│   └── simulator/  # Fake device + demo app for demos and E2E tests (no TV needed)
├── docs/           # Tester guides and references
├── examples/       # Importable example scenarios
└── .github/        # CI / release workflows and issue templates
```

Guidelines:

- **`core` stays device-agnostic.** Rule matching and CDP `Fetch` behaviour must be testable without a TV or a network.
- **`device` owns the wire protocols.** webOS SSH and Tizen `sdb` details live here, behind small, well-tested interfaces. Never shell out to `ares`, `sdb`, `ssh`, or Node at runtime — implement it in-process or don't ship it.
- **`app` is glue + GUI.** Keep business logic in `core`/`device` so headless mode and the GUI behave identically.
- **`simulator` is a first-class citizen.** New interception behaviour should be demonstrable and testable against the simulator.

## Testing

```bash
# Everything (unit + integration + simulator E2E)
cargo test

# One crate while iterating
cargo test -p cdp-interceptor-core

# Simulator end-to-end tests only (filter name may vary; check `cargo test -- --list`)
cargo test simulator
```

Expectations:

- New rule actions / matchers: unit tests in `core` **and** a simulator E2E test showing the demo app receiving the modified response.
- New device-protocol code: tests against recorded/fake wire traffic where possible; real-TV verification noted in the PR (see below).
- Bug fixes: a regression test that fails before the fix, where practical.
- Tests must not require a real TV, external network, Node.js, `ares`, or Tizen Studio. CI runs on plain Ubuntu runners.

## Code style

```bash
cargo fmt --all          # format
cargo clippy --all-targets --all-features -- -D warnings
```

- CI enforces `cargo fmt --check` and clippy with warnings denied. Run both before pushing.
- Prefer clear, boring code over clever code; this tool must be maintainable by drive-by contributors.
- Error messages are UI: say what happened, what to check, and what to try next (e.g. "TV unreachable — has its IP changed?"). Tester-facing strings should use plain language before jargon.
- Never log secrets: passphrases, tokens, `Authorization` headers, cookies. See [SECURITY.md](SECURITY.md).
- Keep the binary self-contained: GUI assets embedded, no runtime downloads, no phoning home.

## Pull requests

1. **Small and focused.** One change per PR; separate refactors from behaviour changes.
2. **Explain the why.** Link the issue if there is one; describe the tester-visible effect, not just the code.
3. **Show your testing.** Paste the relevant `cargo test` result. If you tested on a real TV, say which (model/year/firmware) and what you exercised.
4. **Update docs/examples** when behaviour, flags, rule format, or setup steps change. Rule-format changes must update [docs/rules.md](docs/rules.md) and keep `examples/scenarios/*.json` valid.
5. **No secrets in commits** — no real passphrases, tokens, internal hostnames, or captured production traffic. Use `api.example.com`-style placeholders.
6. CI (fmt, clippy, tests, cross-platform build) must be green. Maintainers may ask for changes; that's normal, not a rejection of you.

Commit messages: short imperative summary (`Add sequence action to rule engine`), with a body when the reasoning isn't obvious.

## Real-device testing reports

Smart TVs vary wildly by model year, firmware, and engine version, and maintainers can't own them all. A device report — even "it just worked" — is gold.

Use the **Device report** issue template and include:

- Platform: LG webOS or Samsung Tizen
- TV model and model year, firmware version
- Engine / webOS / Tizen version as shown by the TV or wizard
- CDPInterceptor version (or commit) and your computer OS
- What you tested: connect, traffic list, breakpoint, each rule action you tried
- What worked, what didn't, and any error messages (redact IP addresses / passphrases if you prefer)

Results feed [docs/compatibility.md](docs/compatibility.md). Thank you — this is how the matrix becomes trustworthy.

## Licence

By contributing, you agree your contributions are licensed under the project's [Apache License 2.0](LICENSE).
