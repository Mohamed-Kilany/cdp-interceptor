# CDPInterceptor agent API

For AI agents and automation driving CDPInterceptor without the GUI.
Loopback only (`127.0.0.1:60000` by default); no account, no cloud.

## Discovery and auth

1. Start: `cdp-interceptor serve --no-open` (add `--simulator` for the
   built-in simulated TV, debug only).
2. Read `session.json` in the working directory
   (`~/.cdp-interceptor/session.json`, or `$CDP_INTERCEPTOR_HOME`):
   `{port, url, token, pid, version}`. Alternatively parse the GUI link
   printed at startup, or pin the token with `CDP_INTERCEPTOR_TOKEN`.
3. Send the token as `X-Token: <token>` on every `/api/*` call
   (`?token=` also works; required form for the WebSocket).
   `GET /api/health` needs no auth and reveals only version/status.
4. `GET /api/openapi.json` describes every endpoint.

Errors are structured: `{"ok":false,"error":"<stable code>","message":"..."}`
with a matching HTTP status (400/401/404). Branch on `error`, not prose.
Malformed JSON bodies still return axum's plain-text 400/422.

## Typical agent workflow

```bash
TOKEN=$(jq -r .token ~/.cdp-interceptor/session.json)
B=http://127.0.0.1:60000
curl $B/api/health
curl -H "X-Token: $TOKEN" $B/api/devices            # saved TVs, redacted
curl -H "X-Token: $TOKEN" -X POST $B/api/connect \
  -d '{"device_id":"<id>"}'                          # or {platform,host,...}
curl -H "X-Token: $TOKEN" "$B/api/traffic?since_id=0&limit=50&host=api"
curl -H "X-Token: $TOKEN" $B/api/traffic/42         # one entry, with bodies
curl -H "X-Token: $TOKEN" -X POST $B/api/rules/upsert -d '{"rule":{...}}'
curl -H "X-Token: $TOKEN" -X POST $B/api/scenarios/toggle \
  -d '{"id":"empty-catalogue","enabled":true}'
curl -H "X-Token: $TOKEN" $B/api/breakpoints        # settings + paused list
curl -H "X-Token: $TOKEN" -X POST $B/api/paused/resolve \
  -d '{"id":"<paused id>","kind":"continue"}'
curl -H "X-Token: $TOKEN" $B/api/export/har -o session.har
curl -H "X-Token: $TOKEN" -X POST $B/api/disconnect -d '{}'
```

Notes:

- `/api/connect` blocks until connected/failed (package install can take
  a while); progress stages appear in `/api/state` → `progress`.
- `/api/traffic` is paginated: pass `next_since_id` back as `since_id`.
  Bodies are excluded unless `include_bodies=true`; fetch single entries
  for bodies. Captured bodies are truncated at 200k chars in storage.
- `/api/state` is the full GUI snapshot (all traffic with bodies) — fine
  occasionally, wasteful to poll. Prefer `/api/traffic` + `/api/health`,
  or the `/api/events` WebSocket (pushes full snapshots on change).
- Rule JSON schema: `docs/rules.schema.json`. Upsert validates and
  returns `inactive_reason` when the rule's scenario is off. Scripts are
  forced off on API upsert/import; a human re-enables them in the GUI.
- Package payloads are base64 (`package:{file_name,data_base64}`), up to
  512 MB. There is no server-side file-path variant yet.
- Tizen profile import needs the human's `.p12` passwords; agents should
  ask, never guess. Passphrases/passwords are never returned by the API.
- Traffic ids are monotonic per run; they reset when traffic is cleared
  or the app restarts. Rule/device ids are stable strings.
