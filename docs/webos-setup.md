# LG webOS setup — tester guide

How to connect CDPInterceptor to an LG webOS TV so you can pause, mock, and modify your app's backend responses over CDP — with no proxy and no CA certificate.

> **You do not need** Node.js, the webOS `ares` CLI, or any other LG tooling. CDPInterceptor speaks the Developer Mode SSH connection and inspector forwarding itself, from the single binary. If something in this guide seems to ask for extra installs, please file an issue.

> Menu names vary a little by webOS version/model year. If a label below doesn't match your TV exactly, look for the closest equivalent and please send a [device report](compatibility.md) so we can fix the guide.

## Before you start

- An LG webOS TV on the **same network** as your computer (same Wi-Fi/LAN; avoid guest networks and VPNs that isolate devices).
- Your app installed on the TV in a **debuggable** form (a developer-mode / debug build you are authorised to test). Retail/store builds generally don't expose debugging.
- CDPInterceptor downloaded and running (see the [README quick start](../README.md#quick-start)).
- A few minutes: the first connection involves signing in on the TV.

## Step 1 — Create / sign in with an LG developer account

Developer Mode on webOS requires an LG developer account.

1. If you don't have one, create an account on LG's developer site (`webostv.developer.lge.com`) — follow LG's current sign-up flow.
2. Keep the account email/password handy; you'll enter them **on the TV**, not into CDPInterceptor. CDPInterceptor never asks for your LG account password.

## Step 2 — Install the Developer Mode app on the TV

1. On the TV, open the **LG Content Store**.
2. Search for **Developer Mode** and install the official LG Developer Mode app.
3. Open it and sign in with your LG developer account.

## Step 3 — Turn on Developer Mode

In the Developer Mode app:

1. Turn **Dev Mode Status** (Developer Mode) **ON**.
2. The TV may restart. After it comes back, reopen the Developer Mode app and confirm Dev Mode is still ON.
3. Note the **session / remaining time** if shown. Developer Mode on webOS expires after a period (historically around 50 hours, extendable in the app) — see [Troubleshooting](#developer-mode-expired).

## Step 4 — Note the TV's IP address and passphrase

Still in the Developer Mode app (exact labels vary by version):

1. Note the TV's **IP address** shown there (e.g. `192.168.1.50`). You can cross-check in TV **Settings → Network → Wi-Fi/Ethernet connection** details.
2. Turn **Key Server** ON if your version shows that toggle — CDPInterceptor uses the Developer Mode SSH connection it enables.
3. Note the **passphrase** shown in the app. This is the SSH passphrase for Developer Mode. It is *not* your LG account password.
   - Treat it like a password: don't share it in screenshots or bug reports.
   - It can change when Developer Mode is toggled or the TV restarts — see [Troubleshooting](#passphrase-rotated--authentication-failed).

## Step 5 — Connect with the CDPInterceptor wizard

1. Run CDPInterceptor and open the printed loopback GUI URL in your browser.
2. Choose **Connect → LG webOS**.
3. The wizard asks for:
   - **TV IP address** — from Step 4.
   - **Passphrase** — from Step 4. It's used only to open the SSH connection to your TV and is not uploaded anywhere.
   - (Sometimes) a **name for this TV** so you can recognise it next time, e.g. "Office 2023 TV".
4. Click **Connect**. Behind the scenes CDPInterceptor opens the Developer Mode SSH connection itself and forwards the app inspector port — no `ares` commands, nothing to run in a terminal.
5. If the connection succeeds, the wizard lists debuggable apps/targets it can see. If your app isn't listed yet, launch it on the TV (Step 6) and refresh.

## Step 6 — Launch your app and pick the target

1. On the TV, launch your (debuggable) app. If your team's process uses a debug launch, follow that; the wizard will prompt if a relaunch is needed.
2. In CDPInterceptor, select the app target from the list.
3. Navigate in the app to a screen that calls the backend. Requests should appear in the **traffic list**.
4. Enable a scenario (try **Empty catalogue**) or add a rule, then reload the screen / restart the app flow and watch the app handle the mocked response.

If traffic doesn't appear, work through [Troubleshooting](#troubleshooting) — especially "app not debuggable".

## Tips for testers

- **Pin the TV's IP** if your router allows DHCP reservations. It prevents the most common "it worked yesterday" failure.
- **Extend Developer Mode** in the Developer Mode app before long test sessions, so it doesn't expire mid-run.
- **One debugging client at a time.** If another tool (or a teammate) is attached to the same app inspector, disconnect it first.
- **Relaunch after enabling rules** that affect startup calls (config, auth, catalogue) — the app may have already cached the real response.

## Troubleshooting

### TV unreachable / connection timed out

- Is the TV on, awake, and on the **same network** as your computer? Try opening the TV's network settings and confirm the IP.
- **IP changed?** TVs often get a new DHCP address after reboot/router restart. Re-read the IP in the Developer Mode app and update the wizard. Consider a DHCP reservation.
- Corporate/guest Wi-Fi often blocks device-to-device traffic ("client isolation"). Try a wired connection or a test LAN.
- VPN on your computer can route traffic away from the LAN. Disconnect it or enable LAN access in the VPN client.
- Confirm Developer Mode is still ON (Step 3) — after expiry the SSH/inspector ports close.

### Passphrase rotated / authentication failed

- Reopen the Developer Mode app and re-read the **current** passphrase; enter it exactly (watch for look-alike characters).
- Toggling Developer Mode, signing out/in, or some restarts rotate the passphrase. Old saved values will fail — update them in the wizard.
- Make sure **Key Server** is ON if your webOS version shows that toggle, then retry.
- Still failing? Turn Developer Mode OFF, restart the TV, turn it back ON, and use the fresh passphrase.

### Developer Mode expired

webOS Developer Mode runs on a timer and turns itself off when it expires.

- Open the Developer Mode app; if Dev Mode is OFF or the session ended, sign in again and turn it ON (the TV may restart).
- Use the app's **extend session** option (label varies) before it expires during long sessions.
- After re-enabling, the IP or passphrase may have changed — re-check both before reconnecting.

### App not debuggable / not in the target list

- Are you running a **developer/debug build** installed via Developer Mode, rather than the store/retail build? Store builds usually expose no inspector.
- Launch the app on the TV first, then refresh the target list in the wizard.
- Close other debuggers attached to the app (browser DevTools, other tools, a teammate's session).
- Fully close and relaunch the app after connecting; some apps only expose the inspector at launch.
- Check you're looking at the right TV if several are on the network.
- If a known-debuggable app still never appears, file a bug with your TV model/year/firmware and webOS version — see [compatibility.md](compatibility.md).

### Connected, but no traffic / rules don't apply

- Trigger a fresh backend call: reload the screen, or restart the app after enabling the scenario.
- Check the rule's match: method, host, and path are substring matches — a typo means no match. See [rules.md](rules.md).
- Confirm the scenario **and** the rule are both enabled, and no higher-priority `pass` rule is winning.
- Some calls may be cached by the app; clear app data / reinstall the debug build if your process allows.

### Still stuck?

Open a bug report with: TV model + year, firmware/webOS version, CDPInterceptor version, your OS, the exact wizard step that failed, and the error message (redact the passphrase and, if you wish, the IP). Or try the **Simulator** target to confirm the tool itself works on your machine.
