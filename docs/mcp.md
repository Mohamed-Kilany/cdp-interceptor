# CDPInterceptor MCP server

For AI agents that speak the [Model Context Protocol](https://modelcontextprotocol.io):
the same self-contained binary exposes a small, ergonomic tool surface
over stdio, instead of the full 44-path HTTP API ([agent-api.md](agent-api.md)).

```bash
cdp-interceptor mcp            # talks to the running GUI server
cdp-interceptor mcp --start    # also starts the GUI server in-process
```

- Transport: JSON-RPC 2.0 on stdin/stdout (newline-delimited).
  Protocol versions negotiated: `2025-06-18`, `2025-03-26`, `2024-11-05`.
- Discovery/auth: reads `session.json` in the working directory
  (`~/.cdp-interceptor/`, or `$CDP_INTERCEPTOR_HOME`) fresh on every
  call, so a restarted GUI server is picked up automatically.
  Overrides: `CDP_INTERCEPTOR_URL`, `CDP_INTERCEPTOR_TOKEN`.
  Loopback only; no account, no cloud, no telemetry.
- Without a running server and without `--start`, tools return a
  structured `server_not_running` error telling you how to start one.
- Tool results carry `structuredContent` plus a text mirror.
  Failures return `isError: true` with
  `{ok:false, error:"<stable code>", message:"..."}` — branch on `error`.

## Register with an MCP client

Generic MCP client configuration (adjust the path to your binary):

```json
{
  "mcpServers": {
    "cdp-interceptor": {
      "command": "C:\\MohsenWorkspace\\cdp-interceptor-v0.7.0\\cdp-interceptor.exe",
      "args": ["mcp", "--start"]
    }
  }
}
```

On Linux/macOS use the binary path without `.exe`. Drop `--start` if
you prefer to launch the GUI yourself (`cdp-interceptor serve`) and
watch the same session in the browser — the MCP server then attaches
to that running instance, and GUI and agent see identical state.

If the GUI server runs under a different Windows account than the MCP
client, point both at the same working directory so `session.json`
matches, e.g. `"env": { "CDP_INTERCEPTOR_HOME": "C:\\Users\\you\\.cdp-interceptor" }`.

## Tools (19)

| Tool | Purpose |
|---|---|
| `health` | Liveness, version, connection status |
| `state_summary` | Compact snapshot: connection, mode, traffic count + recent, rules, scenarios, paused count, devices |
| `diagnostics` | Interception mode/capabilities, progress, paused, per-rule counters |
| `list_devices` | Saved TVs/browsers (passphrases redacted) |
| `connect_device` | Connect by `device_id`, or `platform`+`host` (webos/tizen/chromium/local-browser/simulator) |
| `connect_package` | Package-first: `package_path` (.ipk/.wgt) or base64; install if needed, launch, attach |
| `disconnect` | Disconnect; paused requests released exactly once |
| `traffic_query` | Paginated/filtered traffic (`since_id`, `limit`, `host`, `method`, `status`, `q`, `include_bodies`) |
| `traffic_get` | One entry by id, with bodies |
| `traffic_clear` | Clear captured traffic |
| `rules_list` | Rules + scenarios + counters + inactive reasons |
| `rule_upsert` | Create/update one rule (schema: [rules.schema.json](rules.schema.json); scripts forced off) |
| `rule_delete` | Delete one rule |
| `scenario_toggle` | Enable/disable a scenario — rules in an off scenario are inactive |
| `breakpoints_get` / `breakpoints_set` | Global pause-on-request/response |
| `paused_list` / `paused_resolve` | Held requests; resolve `continue`/`fail`/`fulfill` exactly once |
| `export_har` | HAR 1.2 to a `path` (recommended) or inline when small |

Resources: `cdp://state`, `cdp://traffic/recent`, `cdp://rules`,
`cdp://devices` (JSON).

## Typical agent workflow

1. `health`, then `state_summary`.
2. `list_devices` → `connect_device {device_id}` — or
   `connect_package {package_path, device_id}` for install+launch.
3. Poll `traffic_query {since_id}`; inspect with `traffic_get`.
4. Mock: `rule_upsert`, then `scenario_toggle` if the rule belongs to
   a scenario (the upsert result says so via `inactive_reason`).
5. Breakpoints: `breakpoints_set`, watch `paused_list`,
   `paused_resolve`.
6. `export_har {path}`, then `disconnect`.

Human steps stay human: first-time webOS Developer Mode passphrase
and Tizen signing-profile import (`.p12` passwords, GUI Settings).
Agents should ask, never guess; passphrases/passwords are never
returned by any tool.
