# Samsung Tizen setup — tester guide

How to connect CDPInterceptor to a Samsung Tizen TV so you can pause, mock, and modify your app's backend responses over CDP — with no proxy and no CA certificate.

> **You do not need** Tizen Studio, the `sdb` command-line tool, or Node.js. CDPInterceptor speaks the `sdb` wire protocol itself, in-process, from the single binary. If something in this guide seems to ask for extra installs, please file an issue.

> Menu names vary by Tizen version/model year. If a label below doesn't match your TV exactly, look for the closest equivalent and please send a [device report](compatibility.md) so we can fix the guide.

## Before you start

- A Samsung Tizen TV on the **same network** as your computer (same Wi-Fi/LAN; avoid guest networks and VPNs that isolate devices).
- Your app installed on the TV as a **debuggable** build (see [Debuggable app requirement](#debuggable-app-requirement)). Store/retail builds generally don't expose debugging.
- Your computer's **LAN IP address** (the wizard will try to detect it; Step 3 explains why the TV needs it).
- CDPInterceptor downloaded and running (see the [README quick start](../README.md#quick-start)).

## Step 1 — Turn on Developer Mode (the `12345` trick)

1. On the TV remote, open **Apps**.
2. With the Apps screen focused, type **`12345`** on the remote's number keys (use the on-screen number pad if your remote has no digits). A Developer Mode dialog should appear.
   - Timing matters: enter the digits steadily on the Apps screen. If nothing happens, back out, re-open Apps, and try again.
3. Turn **Developer mode** **ON**.
4. The TV will ask for a **Host PC IP** — continue to Step 2 before confirming, or enter it now if you know it.
5. Restart the TV when prompted (power off/on with the remote; some models need a full restart for Developer Mode to take effect).

## Step 2 — Find your computer's IP address (Host PC IP)

Tizen Developer Mode only accepts debugging connections from the **host IP you whitelist on the TV**. That must be your computer's current LAN address.

- **Windows:** `ipconfig` → IPv4 Address of your Wi-Fi/Ethernet adapter.
- **macOS:** `ipconfig getifaddr en0` (Wi-Fi; try `en1` if empty), or System Settings → Wi-Fi → Details.
- **Linux:** `hostname -I` or `ip addr` → your LAN interface address.

Use the address on the same network as the TV (often `192.168.x.x` or `10.x.x.x`), not a VPN or virtual-machine adapter address. The CDPInterceptor wizard also shows the address it detects — if they differ, trust the one on the TV's network.

> If your computer's IP changes (new DHCP lease, different network), debugging will silently stop working until you update the Host PC IP on the TV. A DHCP reservation for your computer and the TV prevents most of this pain.

## Step 3 — Enter the Host PC IP on the TV

1. In the Developer Mode dialog (Apps → `12345`), enter your computer's IP as **Host PC IP**.
2. Confirm / save, and restart the TV if prompted.
3. After restart, reopen Apps → `12345` and verify Developer mode is still ON and the Host PC IP is correct.

Also note the **TV's IP address**: **Settings → General → Network → Network Status → IP Settings** (labels vary), or from your router's client list.

## Debuggable app requirement

CDP interception needs the app's web engine to expose a debugging (CDP/inspector) endpoint. On Tizen that means:

- The app must be a **debug/development build** installed for testing (e.g. packaged with debugging enabled and signed with a development certificate), **not** the store/retail build.
- The app generally must be **launched in debug mode** so the inspector port opens. The wizard guides this launch where the TV supports it; otherwise follow your team's debug-launch process and then refresh the target list.
- If your team ships you a build, ask them: *"Is this build debuggable, and how is it normally debug-launched?"* That one question saves hours.

## Step 4 — Connect with the CDPInterceptor wizard

1. Run CDPInterceptor and open the printed loopback GUI URL in your browser.
2. Choose **Connect → Samsung Tizen**.
3. The wizard asks for:
   - **TV IP address** — from Step 3.
   - **Host PC IP confirmation** — it shows the address it detected; make sure it matches what you entered on the TV. If not, fix it on the TV first (Step 3).
   - (Sometimes) a **name for this TV**, e.g. "Office 2024 TV".
4. Click **Connect**. Behind the scenes CDPInterceptor speaks the `sdb` wire protocol itself — no Tizen Studio, no `sdb` binary, nothing to run in a terminal.
5. The wizard lists installed/debuggable apps. Pick your app; if it needs a debug launch, the wizard prompts you (or launch it on the TV and refresh).

## Step 5 — Verify traffic and try a rule

1. With the app launched and its target selected, navigate to a screen that calls the backend. Requests should appear in the **traffic list**.
2. Enable a scenario (try **Empty catalogue**) or add a rule, then reload the screen / restart the app flow and watch the app handle the mocked response.
3. Rules that affect startup calls (config, auth, catalogue) usually need an app relaunch to take effect.

## Tips for testers

- **Reserve IPs** for both TV and computer in your router if you can. Tizen's host-IP whitelist makes address changes extra painful.
- **Restart after changing Developer Mode settings.** Tizen often ignores host-IP/mode changes until a restart.
- **One debugging client at a time.** Disconnect Tizen Studio / other tools / teammates from the TV before connecting CDPInterceptor.
- Keep the TV awake during sessions; sleep/standby drops the debug connection.

## Troubleshooting

### Developer Mode dialog doesn't appear (`12345` does nothing)

- Make sure you're on the **Apps** screen (not Settings or the home row) when you type `12345`.
- Type the digits steadily, without long pauses; try the on-screen number pad if your remote lacks digits.
- Some models/regions/firmwares restrict Developer Mode. Check your model's Samsung developer documentation, and send a [device report](compatibility.md) either way.

### Connection refused / TV unreachable

- TV on, awake, same network as your computer? Re-check the TV IP in network settings — **did it change?** Update the wizard.
- **Host PC IP mismatch** is the classic Tizen failure: if your computer's IP changed, update it on the TV (Apps → `12345`) and restart the TV.
- Developer Mode still ON after the last restart/firmware update? Verify in the dialog.
- Guest Wi-Fi / client isolation / VPN can block TV↔computer traffic. Try wired or a test LAN; disconnect VPNs or allow LAN access.
- Another tool holding the debug connection? Close Tizen Studio/`sdb` sessions and retry.

### Connected, but app not listed / not debuggable

- Is the installed build actually **debuggable** (debug packaging + development certificate), not the store build? See [Debuggable app requirement](#debuggable-app-requirement).
- Launch the app (debug launch if your process requires it), then refresh the wizard's app/target list.
- Fully close and relaunch the app after connecting; the inspector may only open at launch.
- Confirm you're connected to the right TV if several are on the network.
- Still nothing with a known-debuggable build? File a bug with model/year/firmware/Tizen version — see [compatibility.md](compatibility.md).

### Connected, but no traffic / rules don't apply

- Trigger a fresh backend call: reload the screen, or relaunch the app after enabling the scenario.
- Check the rule match (method/host/path substrings) and that scenario **and** rule are enabled; watch for a higher-priority `pass` rule. See [rules.md](rules.md).
- The app may cache responses; clear app data / reinstall the debug build if your process allows.

### It worked yesterday

In order of likelihood: computer IP changed (fix Host PC IP on TV), TV IP changed (fix wizard), Developer Mode got turned off / TV updated firmware (re-enable + restart), or the app was replaced with a non-debuggable build. Check those four first.

### Still stuck?

Open a bug report with: TV model + year, firmware/Tizen version, CDPInterceptor version, your OS, the exact wizard step that failed, and the error message (redact IPs if you wish). Or try the **Simulator** target to confirm the tool itself works on your machine.
