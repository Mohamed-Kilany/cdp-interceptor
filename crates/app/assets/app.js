"use strict";
/* ==========================================================================
   CDPInterceptor — embedded GUI logic
   Vanilla JS, no build step, no external resources (works offline).

   Talks to the local Rust service:
     GET  /api/state                full snapshot
     WS   /api/events?token=...     pushed snapshots (polling fallback)
     POST /api/connect | /api/disconnect | /api/rules | /api/scenarios/toggle
          /api/breakpoints | /api/paused/resolve | /api/traffic/clear
          /api/import/rules
     GET  /api/export/rules | /api/export/har   (file downloads)

   The access token arrives in this page's URL (?token=...) and is sent back
   as an X-Token header on fetches and as ?token= on the WebSocket.
   ========================================================================== */

/* ------------------------------ Utilities ------------------------------ */

const $ = (sel, root) => (root || document).querySelector(sel);
const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

function esc(value) {
  return String(value == null ? "" : value)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function uid(prefix) {
  return (prefix || "id") + "-" + Date.now().toString(36) + "-" +
    Math.random().toString(36).slice(2, 9);
}

function isPlainObject(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }

/** IDs may arrive as strings or numbers; compare them loosely. */
function sameId(a, b) { return String(a) === String(b); }

/* Live state pushes arrive often; skip re-rendering a section whose data
   hasn't changed so keyboard focus and scroll position survive. */
const renderSignatures = {};
function unchanged(key, signature) {
  if (renderSignatures[key] === signature) return true;
  renderSignatures[key] = signature;
  return false;
}

/** Pretty-print a body if it is JSON; otherwise return it untouched. */
function prettyBody(body) {
  if (body == null || body === "") return "";
  if (typeof body !== "string") {
    try { return JSON.stringify(body, null, 2); } catch (e) { return String(body); }
  }
  const trimmed = body.trim();
  if ((trimmed.startsWith("{") && trimmed.endsWith("}")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    try { return JSON.stringify(JSON.parse(trimmed), null, 2); } catch (e) { /* not JSON */ }
  }
  return body;
}

function formatDuration(ms) {
  if (ms == null || ms === "" || isNaN(Number(ms))) return "—";
  const n = Number(ms);
  if (n < 1000) return Math.round(n) + " ms";
  return (n / 1000).toFixed(n < 10000 ? 2 : 1) + " s";
}

function formatTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

/** Headers object -> "Name: value" lines for editing in a textarea. */
function headersToText(headers) {
  if (!isPlainObject(headers)) return "";
  return Object.keys(headers).map((k) => k + ": " + headers[k]).join("\n");
}

/** "Name: value" lines -> headers object. Throws a friendly error. */
function textToHeaders(text) {
  const out = {};
  for (const rawLine of String(text || "").split("\n")) {
    const line = rawLine.trim();
    if (!line) continue;
    const idx = line.indexOf(":");
    if (idx <= 0) {
      throw new Error("Header lines need the form “Name: value”. This one doesn't: “" + line + "”");
    }
    out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return out;
}

function toast(message, kind, actionLabel, actionFn) {
  const stack = $("#toast-stack");
  const el = document.createElement("div");
  el.className = "toast" + (kind ? " toast--" + kind : "");
  el.innerHTML = "<span>" + esc(message) + "</span>" +
    (actionLabel ? '<button type="button" class="toast-action">' + esc(actionLabel) + "</button>" : "") +
    '<button type="button" aria-label="Dismiss notification">×</button>';
  const buttons = el.querySelectorAll("button");
  if (actionLabel && actionFn) {
    buttons[0].addEventListener("click", () => { el.remove(); actionFn(); });
    buttons[1].addEventListener("click", () => el.remove());
  } else {
    buttons[0].addEventListener("click", () => el.remove());
  }
  stack.appendChild(el);
  setTimeout(() => { if (el.isConnected) el.remove(); }, kind === "error" ? 9000 : actionLabel ? 10000 : 4500);
}

async function copyText(text, what) {
  try {
    await navigator.clipboard.writeText(text);
    toast((what || "Text") + " copied.", "success");
  } catch (e) {
    toast("Couldn't copy automatically — select and copy it manually: " + text, "error");
  }
}

const cloneJson = (v) => JSON.parse(JSON.stringify(v == null ? null : v));

/* ------------------------------ App state ------------------------------ */

const TOKEN = new URLSearchParams(window.location.search).get("token") || "";

const emptyState = () => ({
  connection: { status: "disconnected", platform: "", label: "", message: "" },
  capabilities: { fetch: false, legacy_network: false, browser_version: "", chrome_major: null },
  interception: { mode: "none", legacy: false, verified: false, active_patterns: [], last_refresh_error: null,
    fetch_events: 0, legacy_events: 0, matching_observed: 0, fallback_reason: null, inactive_reason: null,
    chrome_major: null, browser_version: "", user_agent: "" },
  targets: [],
  traffic: [],
  rules: [],
  scenarios: [],
  breakpoints: { request: false, response: false },
  paused: [],
  rule_stats: {},
  servlet: { running: false, lan: false, port: 60001, token_required: false, urls: [], routes: [], log: [] },
  status_presets: [],
  tools: null,
  saved_filters: [],
  websocket_frames: [],
  console_logs: [],
  devices: [],
  progress: { stage: "", message: "", active: false },
  working_dir: "",
  simulator_enabled: false
});

const defaultTools = () => ({
  block_list: [], allow_list: [], focus_hosts: [],
  no_cache: false, block_cookies: false, anticomp: false,
  sticky_auth: false, sticky_cookies: false,
  host_mappings: [],
  throttle: { preset: "", latency_ms: 0, jitter_ms: 0, bandwidth_kbps: 0, reliability_percent: 100, enabled: false },
  mirror_dir: "", autosave_session_path: "", saved_filters: []
});

let state = emptyState();
const ui = {
  view: "home",
  demoMode: false,
  apiReachable: false,
  wizardAutoOpened: false,
  selectedTrafficId: null,
  detailSignature: "",
  editingRuleId: null,      // null = editor closed, "__new" = creating
  pausedSignature: "",
  pausedFirstSeen: new Map(),
  lastFocused: null,
  editorOriginal: null,     // rule as loaded, so unknown fields survive a save
  selectedRules: new Set(),
  detailExtra: "",          // replay / why-matched output for the open traffic item
  detailExtraFor: null,
  undoStack: [],            // snapshots of {rules, scenarios} before each edit
  servletDirty: false,
  // v0.3
  trafficMode: "structure",  // Charles switch: structure | sequence (exclusive)
  trafficTimeline: false,   // timeline bars inside sequence mode
  inspectorTab: "overview", // stack (structure leaf) | overview | request | response | summary
  paneTabs: { request: "headers", response: "body" }, // stack sub-views
  stackSplit: 50, // structure stack: request pane % of the stack
  splitRatio: { structure: 33, sequence: 52 }, // structure: left-pane %; sequence: table height %
  flowExpr: "", flowMatches: null, flowMatchesFor: null, flowError: "",
  browserCatalog: null,     // {browsers, presets, throttle_presets} from /api/browsers
  browserCatalogLoading: false,
  wizardMode: "launch",     // local-browser: launch | attach
  wizardBrowserId: "", wizardTargets: [], wizardTargetId: "",
  browserTabs: [], screenshot: "",
  toolsDirty: false, toolsLoaded: false,
  contentTabs: { request: "pretty", response: "pretty" },
  schemaText: "", snippets: null, noteDraft: null, noteDraftFor: null,
  composeTitle: "",
  // v0.4 home/connect
  editingDeviceId: "", packageData: null, installedApps: [],
  tizenProfiles: null, initialViewDone: false,
  // Charles focused hosts + tree selection
  selectedNode: null,        // {type:"host"|"folder"|"group", base, prefix, label}
  selectionCleared: false,
  focusedHosts: new Set(),   // base URLs, persisted in localStorage
  focussedOnly: false,
  treeOpen: new Set(), treeClosed: new Set()
};

const VIEW_TITLES = {
  home: "Home", traffic: "Traffic", browser: "Browser", tools: "Tools",
  rules: "Rules", scenarios: "Scenarios", breakpoints: "Breakpoints",
  servlet: "Local servlet", settings: "Settings & help"
};

const PLATFORM_LABELS = {
  "local-browser": "Local browser",
  webos: "LG webOS TV",
  tizen: "Samsung Tizen TV",
  chromium: "Chromium browser"
};

/* ------------------------------ API layer ------------------------------ */

async function api(path, options) {
  const opts = options || {};
  const headers = {};
  if (TOKEN) headers["X-Token"] = TOKEN;
  let body;
  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  let response;
  try {
    response = await fetch(path, { method: opts.method || "GET", headers, body });
  } catch (networkError) {
    throw new Error("Couldn't reach the CDPInterceptor service. Is it still running?");
  }
  const text = await response.text();
  let data = null;
  if (text) { try { data = JSON.parse(text); } catch (e) { /* plain text */ } }
  if (!response.ok) {
    const message = (data && (data.message || data.error)) || text ||
      ("Request failed (" + response.status + ").");
    throw new Error(message);
  }
  return data;
}

const post = (path, body) => api(path, { method: "POST", body: body || {} });

/** Download a file from the API (needs the token header, so fetch + blob). */
async function download(path, fallbackName) {
  const headers = {};
  if (TOKEN) headers["X-Token"] = TOKEN;
  let response;
  try {
    response = await fetch(path, { headers });
  } catch (e) {
    throw new Error("Couldn't reach the CDPInterceptor service. Is it still running?");
  }
  if (!response.ok) throw new Error("Download failed (" + response.status + ").");
  const disposition = response.headers.get("Content-Disposition") || "";
  const match = disposition.match(/filename="?([^";]+)"?/);
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = match ? match[1] : fallbackName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

/** Run an async action, toast success/failure, then refresh state. */
async function act(fn, successMessage) {
  try {
    const result = await fn();
    if (successMessage) toast(successMessage, "success");
    await fetchState();
    return result;
  } catch (err) {
    toast(err.message || String(err), "error");
    for (const key of Object.keys(renderSignatures)) delete renderSignatures[key];
    await fetchState();
    throw err;
  }
}

/* --------------------------- State sync --------------------------- */

function applyState(incoming) {
  if (!isPlainObject(incoming)) return;
  const base = emptyState();
  state = {
    connection: Object.assign(base.connection, incoming.connection || {}),
    capabilities: Object.assign(base.capabilities, incoming.capabilities || {}),
    interception: Object.assign(base.interception,
      isPlainObject(incoming.interception) ? incoming.interception : {}),
    targets: Array.isArray(incoming.targets) ? incoming.targets : [],
    traffic: Array.isArray(incoming.traffic) ? incoming.traffic : [],
    rules: Array.isArray(incoming.rules) ? incoming.rules : [],
    scenarios: Array.isArray(incoming.scenarios) ? incoming.scenarios : [],
    breakpoints: Object.assign(base.breakpoints, incoming.breakpoints || {}),
    paused: Array.isArray(incoming.paused) ? incoming.paused : [],
    rule_stats: isPlainObject(incoming.rule_stats) ? incoming.rule_stats : {},
    servlet: Object.assign(base.servlet, isPlainObject(incoming.servlet) ? incoming.servlet : {}),
    status_presets: Array.isArray(incoming.status_presets) ? incoming.status_presets : [],
    tools: isPlainObject(incoming.tools) ? incoming.tools : null,
    saved_filters: Array.isArray(incoming.saved_filters) ? incoming.saved_filters
      : (isPlainObject(incoming.tools) && Array.isArray(incoming.tools.saved_filters)
        ? incoming.tools.saved_filters : []),
    websocket_frames: Array.isArray(incoming.websocket_frames) ? incoming.websocket_frames : [],
    console_logs: Array.isArray(incoming.console_logs) ? incoming.console_logs : [],
    devices: Array.isArray(incoming.devices) ? incoming.devices : [],
    progress: isPlainObject(incoming.progress) ? incoming.progress
      : { stage: "", message: "", active: false },
    working_dir: incoming.working_dir || "",
    simulator_enabled: !!incoming.simulator_enabled
  };
  if (!Array.isArray(state.servlet.urls)) state.servlet.urls = [];
  if (!Array.isArray(state.servlet.routes)) state.servlet.routes = [];
  if (!Array.isArray(state.servlet.log)) state.servlet.log = [];
  ui.apiReachable = true;
  setDemoMode(false);
  renderAll();

  // First successful load: Home is the first screen; jump straight to
  // Traffic only when we are already connected (e.g. CLI pre-connect).
  if (!ui.initialViewDone) {
    ui.initialViewDone = true;
    showView(state.connection.status === "connected" ? "traffic" : "home");
  }
}

async function fetchState() {
  try {
    const data = await api("/api/state");
    applyState(data);
  } catch (err) {
    // Opening index.html directly (no server) lands here: show the shell
    // with a friendly banner instead of a broken page.
    ui.apiReachable = false;
    setDemoMode(true);
    renderConnection();
  }
}

function setDemoMode(on) {
  if (ui.demoMode === on) return;
  ui.demoMode = on;
  $("#demo-banner").hidden = !on;
}

let wsReconnectTimer = null;
function connectEvents() {
  if (!/^https?:$/.test(window.location.protocol)) return; // file:// demo
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const url = proto + "//" + window.location.host + "/api/events" +
    (TOKEN ? "?token=" + encodeURIComponent(TOKEN) : "");
  let socket;
  try { socket = new WebSocket(url); } catch (e) { return; }
  socket.addEventListener("message", (event) => {
    try {
      const msg = JSON.parse(event.data);
      if (msg && msg.type === "state" && msg.state) applyState(msg.state);
    } catch (e) { /* ignore malformed pushes */ }
  });
  socket.addEventListener("close", () => {
    clearTimeout(wsReconnectTimer);
    wsReconnectTimer = setTimeout(connectEvents, 3000);
  });
  socket.addEventListener("error", () => { try { socket.close(); } catch (e) {} });
}

/* --------------------------- Navigation --------------------------- */

function showView(view) {
  if (!view || !VIEW_TITLES[view]) return;
  ui.view = view;
  document.body.dataset.view = view;
  $$(".nav-item").forEach((btn) => {
    const active = btn.dataset.view === view;
    btn.classList.toggle("is-active", active);
    if (active) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  });
  $$(".view").forEach((section) => {
    section.classList.toggle("is-active", section.id === "view-" + view);
  });
  $("#view-title").textContent = VIEW_TITLES[view] || VIEW_TITLES.traffic;
}

/* --------------------------- Connection UI --------------------------- */

function renderConnection() {
  const conn = state.connection;
  const pill = $("#connection-pill");
  const pillText = $("#connection-pill-text");
  const status = ui.demoMode ? "disconnected" : (conn.status || "disconnected");
  pill.className = "status-pill status-pill--" + status;

  if (ui.demoMode) {
    pillText.textContent = "Demo mode — no service";
  } else if (status === "connected") {
    // Never name the built-in simulator in the UI chrome.
    const clean = (v) => (/simulator/i.test(String(v || "")) ? "" : String(v || ""));
    const label = clean(conn.label) ||
      (conn.platform && conn.platform !== "simulator"
        ? (PLATFORM_LABELS[conn.platform] || conn.platform) : "");
    const target = clean(conn.target_label);
    pillText.textContent = "Connected" + (label ? " · " + label : "") +
      (target ? " · " + target : "");
  } else if (status === "connecting") {
    pillText.textContent = "Connecting…";
  } else if (status === "error") {
    pillText.textContent = "Connection problem";
  } else if (conn.closed) {
    pillText.textContent = "Connection closed — reconnect";
  } else {
    pillText.textContent = "Not connected";
  }
  // v0.6.4: announce a session that died under us exactly once, so a
  // silently stopped capture is never mistaken for a quiet app.
  if (ui.lastConnStatus === "connected" && status !== "connected" && conn.closed) {
    toast(conn.message || "CDP connection closed — capture stopped. Reconnect to resume.", "error");
  }
  ui.lastConnStatus = status;
  pill.title = conn.message || "";

  $("#connect-btn").hidden = status === "connected" || status === "connecting";
  $("#disconnect-btn").hidden = !(status === "connected" || status === "connecting");

  // Sidebar badges
  const setBadge = (id, count) => {
    const el = $(id);
    if (!el) return;
    el.hidden = !count;
    el.textContent = count > 999 ? "999+" : String(count);
  };
  setBadge("#badge-traffic", state.traffic.length);
  setBadge("#badge-rules", state.rules.filter((r) => r.enabled).length);
  setBadge("#badge-scenarios", state.scenarios.filter((s) => s.enabled).length);
  setBadge("#badge-paused", state.paused.length);
  const browserBadge = $("#badge-browser");
  if (browserBadge) browserBadge.hidden =
    !(status === "connected" && (conn.platform === "local-browser" || conn.platform === "chromium"));
  const toolsBadge = $("#badge-tools");
  if (toolsBadge) {
    const t = currentTools();
    const active = (t.block_list || []).filter((b) => b.enabled !== false && b.pattern).length +
      (t.allow_list || []).length + (t.host_mappings || []).filter((m) => m.enabled !== false && m.from).length +
      ["no_cache","block_cookies","anticomp","sticky_auth","sticky_cookies"].filter((k) => t[k]).length +
      (t.throttle && t.throttle.enabled ? 1 : 0);
    toolsBadge.hidden = !active;
    toolsBadge.textContent = String(active);
  }
  const servletBadge = $("#badge-servlet");
  if (servletBadge) {
    servletBadge.hidden = !state.servlet.running;
    servletBadge.textContent = state.servlet.lan ? "LAN" : "on";
  }

  const alert = $("#paused-alert");
  alert.hidden = state.paused.length === 0 || ui.view === "breakpoints";
  if (state.paused.length) {
    $("#paused-alert-text").textContent = state.paused.length === 1
      ? "A request is paused"
      : state.paused.length + " requests are paused";
  }
}

/* --------------------------- Connection wizard --------------------------- */

const WIZARD_FIELDS = {
  "local-browser": "", // rendered dynamically by localBrowserFieldsHtml()
  webos: `
    <div class="wizard-help">
      <strong>Before you start (about a minute, once)</strong>
      <ol>
        <li>On the TV, install and open the <strong>Developer Mode</strong> app, and switch developer mode <strong>on</strong>.</li>
        <li>Note the <strong>passphrase</strong> shown in that app — you'll paste it below.</li>
        <li>Find the TV's <strong>IP address</strong> in Settings → Network, and make sure your app is open on the TV.</li>
      </ol>
    </div>
    <div class="field-row">
      <div class="field">
        <label for="wz-host">TV IP address</label>
        <input type="text" id="wz-host" name="host" placeholder="192.168.1.50" autocomplete="off" inputmode="decimal">
      </div>
      <div class="field">
        <label for="wz-passphrase">Developer Mode passphrase</label>
        <input type="password" id="wz-passphrase" name="passphrase" placeholder="Shown in the Developer Mode app" autocomplete="off">
        
      </div>
    </div>`,
  tizen: `
    <div class="wizard-help">
      <strong>Before you start (about a minute, once)</strong>
      <ol>
        <li>On the TV, enable <strong>Developer Mode</strong> (Apps → press 1 2 3 4 5 on the remote), enter this computer's IP, then restart the TV.</li>
        <li>Find the TV's <strong>IP address</strong> in Settings → Network → Network Status.</li>
        <li>Open your app on the TV, then connect here.</li>
      </ol>
    </div>
    <div class="field-row">
      <div class="field">
        <label for="wz-host">TV IP address</label>
        <input type="text" id="wz-host" name="host" placeholder="192.168.1.50" autocomplete="off" inputmode="decimal">
      </div>
      <div class="field">
        <label for="wz-app-id">App ID <span class="muted">(optional)</span></label>
        <input type="text" id="wz-app-id" name="app_id" placeholder="e.g. abcdefghij.MyApp" autocomplete="off">
        
      </div>
    </div>`,
  chromium: `
    <div class="wizard-help">
      <strong>Start the browser with remote debugging first</strong>
      <p>Quit Chrome/Edge completely, then relaunch it with
      <code>--remote-debugging-port=9222</code>, open your app's page, and connect here.
      Handy for developing on your desk before trying a real TV.</p>
    </div>
    <div class="field">
      <label for="wz-cdp-url">CDP address</label>
      <input type="text" id="wz-cdp-url" name="cdp_url" placeholder="http://127.0.0.1:9222" autocomplete="off" spellcheck="false">
      
    </div>`,
};

const wizardValues = {
  host: "", passphrase: "", app_id: "", cdp_url: "http://127.0.0.1:9222",
  browser_path: "", start_url: "", attach_host: "127.0.0.1", attach_port: "9222"
};

function loadWizardPrefs() {
  try {
    const saved = JSON.parse(localStorage.getItem("cdpinterceptor-wizard") || "{}");
    // The passphrase is deliberately never persisted.
    for (const key of ["host", "app_id", "cdp_url", "browser_path", "start_url", "attach_host", "attach_port"]) {
      if (saved[key]) wizardValues[key] = saved[key];
    }
    if (saved.wizardMode) ui.wizardMode = saved.wizardMode;
    if (saved.browser_id) ui.wizardBrowserId = saved.browser_id;
    if (saved.platform && PLATFORM_LABELS[saved.platform]) {
      const radio = document.querySelector('input[name="platform"][value="' + saved.platform + '"]');
      if (radio) radio.checked = true;
    }
  } catch (e) { /* storage unavailable — fine */ }
}

function saveWizardPrefs(platform) {
  try {
    localStorage.setItem("cdpinterceptor-wizard", JSON.stringify({
      platform, host: wizardValues.host, app_id: wizardValues.app_id, cdp_url: wizardValues.cdp_url,
      browser_path: wizardValues.browser_path, start_url: wizardValues.start_url,
      attach_host: wizardValues.attach_host, attach_port: wizardValues.attach_port,
      wizardMode: ui.wizardMode, browser_id: ui.wizardBrowserId
    }));
  } catch (e) { /* ignore */ }
}

function wizardPlatform() {
  const checked = document.querySelector('input[name="platform"]:checked');
  return checked ? checked.value : "local-browser";
}

function captureWizardValues() {
  $$("#wizard-fields input").forEach((input) => {
    if (input.name && input.name in wizardValues) wizardValues[input.name] = input.value.trim();
  });
}

function renderWizardFields() {
  captureWizardValues();
  const platform = wizardPlatform();
  if (platform === "local-browser") {
    $("#wizard-fields").innerHTML = localBrowserFieldsHtml();
    bindLocalBrowserFields();
    ensureBrowserCatalog();
  } else {
    $("#wizard-fields").innerHTML = WIZARD_FIELDS[platform] || "";
    $$("#wizard-fields input").forEach((input) => {
      if (input.name && wizardValues[input.name]) input.value = wizardValues[input.name];
    });
  }
  renderWizardFieldsButtonOnly();
  hideWizardError();
}

function showWizardError(message) {
  const el = $("#wizard-error");
  el.textContent = message;
  el.hidden = false;
}
function hideWizardError() { $("#wizard-error").hidden = true; }

function openWizard() {
  ui.lastFocused = document.activeElement;
  renderWizardFields();
  $("#wizard-backdrop").hidden = false;
  const checked = document.querySelector('input[name="platform"]:checked');
  if (checked) checked.focus();
}

function closeWizard() {
  $("#wizard-backdrop").hidden = true;
  $("#wizard-status").hidden = true;
  if (ui.lastFocused && ui.lastFocused.focus) ui.lastFocused.focus();
}

async function connectWith(payload) {
  const result = await post("/api/connect", payload);
  if (result && result.ok === false) {
    throw new Error(result.message || "The device refused the connection.");
  }
  return result;
}

async function submitWizard(event) {
  event.preventDefault();
  captureWizardValues();
  hideWizardError();
  const platform = wizardPlatform();

  if (platform === "local-browser") { await submitLocalBrowser(); return; }
  if ((platform === "webos" || platform === "tizen") && !wizardValues.host) {
    showWizardError("Please enter the TV's IP address — you'll find it in the TV's network settings (something like 192.168.1.50).");
    const host = $("#wz-host"); if (host) host.focus();
    return;
  }
  if (platform === "webos" && !wizardValues.passphrase) {
    showWizardError("Please enter the passphrase from the TV's Developer Mode app. Without it the TV won't let us in.");
    const pass = $("#wz-passphrase"); if (pass) pass.focus();
    return;
  }

  const payload = {
    platform,
    host: wizardValues.host,
    passphrase: wizardValues.passphrase,
    app_id: wizardValues.app_id,
    cdp_url: wizardValues.cdp_url || "http://127.0.0.1:9222",
    save_device: false
  };
  saveWizardPrefs(platform);

  const button = $("#wizard-connect");
  const status = $("#wizard-status");
  button.disabled = true;
  button.textContent = "Connecting…";
  status.hidden = false;
  status.innerHTML = '<span class="spinner" aria-hidden="true"></span>' + esc(
    "Knocking on the " + PLATFORM_LABELS[platform] + "'s door — this can take a few seconds. If the TV asks you to allow the connection, say yes.");

  try {
    const result = await connectWith(payload);
    closeWizard();
    toast((result && result.message) ||
      ("Connected to " + PLATFORM_LABELS[platform] + ". Watch the Traffic tab!"), "success");
    showView("traffic");
    fetchState();
  } catch (err) {
    status.hidden = true;
    showWizardError(err.message + " Double-check the details above, that the TV is awake, and that both devices share the same network — then try again.");
  } finally {
    button.disabled = false;
    renderWizardFieldsButtonOnly();
  }
}

function renderWizardFieldsButtonOnly() {
  const platform = wizardPlatform();
  $("#wizard-connect").textContent =
    platform === "local-browser"
      ? (ui.wizardMode === "attach" ? "Attach to browser" : "Launch browser & connect")
      : "Connect";
}

/* --------------------------- Home / connect (v0.4) --------------------------- */

function formatLastUsed(unix) {
  if (!unix) return "never used";
  const d = new Date(Number(unix) * 1000);
  if (isNaN(d.getTime())) return "never used";
  return "last used " + d.toLocaleString([], {
    day: "numeric", month: "short", hour: "2-digit", minute: "2-digit"
  });
}

function renderHome() {
  const devices = state.devices || [];
  if (!unchanged("home-devices", JSON.stringify(devices))) {
    $("#home-devices").innerHTML = devices.length
      ? devices.map((d) =>
          '<div class="device-item">' +
            '<div class="device-item-head"><strong>' + esc(d.name || d.host) + "</strong>" +
            '<span class="platform-chip">' + esc(PLATFORM_LABELS[d.platform] || d.platform) + "</span></div>" +
            '<p class="device-item-meta">' + esc(d.host) +
              (d.app_id ? " · app " + esc(d.app_id) : "") +
              " · " + esc(formatLastUsed(d.last_used_unix)) + "</p>" +
            '<div class="device-item-actions">' +
              '<button type="button" class="btn btn--primary btn--small" data-device-connect="' + esc(d.id) + '">Connect</button>' +
              '<button type="button" class="btn btn--secondary btn--small" data-device-edit="' + esc(d.id) + '">Edit</button>' +
              '<button type="button" class="btn btn--secondary btn--small" data-device-delete="' + esc(d.id) + '">Delete</button>' +
            "</div></div>").join("")
      : '<p class="muted">No saved devices.</p>';
  }
  renderConnectProgress();
  renderTizenProfileOptions();
}

const PROGRESS_STAGES = ["checking", "signing", "installing", "launching", "connecting", "live"];

function renderConnectProgress() {
  const progress = state.progress || { stage: "", message: "", active: false };
  const list = $("#connect-progress");
  const message = $("#home-progress-message");
  if (!list || !message) return;
  const show = !!progress.stage;
  list.hidden = !show;
  message.hidden = !show || !progress.message;
  if (!show) return;
  message.textContent = progress.message || "";
  const current = PROGRESS_STAGES.indexOf(progress.stage);
  $$("#connect-progress li").forEach((li) => {
    const idx = PROGRESS_STAGES.indexOf(li.dataset.stage);
    li.classList.toggle("is-error", progress.stage === "error");
    li.classList.toggle("is-active", progress.active && idx === current);
    li.classList.toggle("is-done",
      progress.stage !== "error" && idx >= 0 && (idx < current || progress.stage === "live"));
  });
  // Mirror the live stage into the wizard if it is open.
  const wizardStatus = $("#wizard-status");
  if (wizardStatus && !$("#wizard-backdrop").hidden && progress.active && progress.message) {
    wizardStatus.hidden = false;
    wizardStatus.innerHTML = '<span class="spinner" aria-hidden="true"></span>' + esc(progress.message);
  }
}

function homeFormValues() {
  return {
    id: ui.editingDeviceId || "",
    name: $("#home-name").value.trim(),
    platform: $("#home-platform").value,
    host: $("#home-host").value.trim(),
    passphrase: $("#home-passphrase").value.trim(),
    app_id: $("#home-app-id").value.trim(),
    tizen_profile: $("#home-tizen-profile").value,
    save: $("#home-save").checked,
    force_reinstall: $("#home-force-reinstall").checked
  };
}

function syncHomePlatformFields() {
  const platform = $("#home-platform").value;
  $("#home-passphrase-field").hidden = platform !== "webos";
  $("#home-tizen-profile-field").hidden = platform !== "tizen";
  if (platform === "tizen") ensureTizenProfiles();
}

function showHomeError(message) {
  const el = $("#home-error");
  el.textContent = message || "";
  el.hidden = !message;
}

function editDevice(device) {
  ui.editingDeviceId = device.id;
  $("#home-form-title").textContent = "Edit " + (device.name || device.host);
  $("#home-name").value = device.name || "";
  $("#home-platform").value = ["webos", "tizen", "chromium"].includes(device.platform)
    ? device.platform : "webos";
  $("#home-host").value = device.host || "";
  $("#home-passphrase").value = "";
  $("#home-passphrase").placeholder = device.has_passphrase
    ? "Saved — leave blank to keep it" : "Shown in the Developer Mode app";
  $("#home-app-id").value = device.app_id || "";
  $("#home-save").checked = true;
  $("#home-reset").hidden = false;
  syncHomePlatformFields();
  if (device.tizen_profile) {
    ensureTizenProfiles().then(() => { $("#home-tizen-profile").value = device.tizen_profile; });
  }
  showHomeError("");
  $("#home-name").focus();
}

function resetHomeForm() {
  ui.editingDeviceId = "";
  $("#home-form-title").textContent = "Add a TV";
  for (const id of ["#home-name", "#home-host", "#home-passphrase", "#home-app-id"]) {
    $(id).value = "";
  }
  $("#home-passphrase").placeholder = "Shown in the Developer Mode app";
  $("#home-save").checked = true;
  $("#home-reset").hidden = true;
  showHomeError("");
}

/** Connect with a payload, showing live progress + polling as a WS fallback. */
async function connectFlow(payload) {
  showHomeError("");
  const button = $("#home-connect");
  button.disabled = true;
  button.textContent = "Connecting…";
  const poller = setInterval(fetchState, 700);
  try {
    const result = await connectWith(payload);
    toast((result && result.message) || "Connected — watch the Traffic tab!", "success");
    showView("traffic");
    await fetchState();
    return result;
  } catch (err) {
    showHomeError(err.message);
    await fetchState();
    throw err;
  } finally {
    clearInterval(poller);
    button.disabled = false;
    button.textContent = "Connect";
  }
}

function homeConnectPayload(extra) {
  const v = homeFormValues();
  const payload = Object.assign({
    device_id: v.id || undefined,
    platform: v.platform,
    host: v.host,
    passphrase: v.passphrase,
    app_id: v.app_id,
    device_name: v.name || undefined,
    save_device: v.save,
    force_reinstall: v.force_reinstall,
    tizen_profile: v.tizen_profile || undefined
  }, extra || {});
  if (ui.packageData && !payload.package) {
    payload.package = { file_name: ui.packageData.file_name, data_base64: ui.packageData.data_base64 };
  }
  return payload;
}

async function submitHome(event) {
  event.preventDefault();
  const v = homeFormValues();
  if (!v.host && !v.id) {
    showHomeError("Please enter the TV's IP address — you'll find it in the TV's network settings (something like 192.168.1.50).");
    $("#home-host").focus();
    return;
  }
  const saved = (state.devices || []).find((d) => sameId(d.id, v.id));
  if (v.platform === "webos" && !v.passphrase && !(saved && saved.has_passphrase)) {
    showHomeError("Please enter the passphrase from the TV's Developer Mode app. Without it the TV won't let us in.");
    $("#home-passphrase").focus();
    return;
  }
  await connectFlow(homeConnectPayload()).catch(() => {});
}

async function saveHomeDevice() {
  const v = homeFormValues();
  if (!v.host) { showHomeError("Enter the TV's IP address / host first."); $("#home-host").focus(); return; }
  try {
    await post("/api/devices", {
      id: v.id || undefined, name: v.name, platform: v.platform, host: v.host,
      passphrase: v.passphrase || undefined, app_id: v.app_id || undefined,
      tizen_profile: v.tizen_profile || undefined
    });
    toast("Device saved.", "success");
    resetHomeForm();
    await fetchState();
  } catch (err) {
    showHomeError(err.message);
  }
}

async function loadInstalledApps() {
  const v = homeFormValues();
  const box = $("#home-apps");
  if (!v.host && !v.id) {
    showHomeError("Enter the TV's IP address (or pick a saved device) first, then load its apps.");
    return;
  }
  box.innerHTML = '<p class="muted"><span class="spinner" aria-hidden="true"></span>Asking the TV what is installed…</p>';
  try {
    const data = await post("/api/apps/list", {
      device_id: v.id || undefined, platform: v.platform,
      host: v.host, passphrase: v.passphrase
    });
    const apps = Array.isArray(data && data.apps) ? data.apps : [];
    ui.installedApps = apps;
    box.innerHTML = apps.length
      ? '<div class="app-pick-list">' + apps.map((a) =>
          '<button type="button" class="app-pick" data-app-connect="' + esc(a.id) + '">' +
            "<span><strong>" + esc(a.title || a.id) + "</strong><small>" + esc(a.id) + "</small></span>" +
            (a.version ? '<span class="app-version">v' + esc(a.version) + "</span>" : "") +
          "</button>").join("") + "</div>" +
        ''
      : '<p class="muted">The TV reported no installed apps we can launch.</p>';
  } catch (err) {
    box.innerHTML = "";
    showHomeError(err.message);
  }
}

function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result || "");
      resolve(text.includes(",") ? text.slice(text.indexOf(",") + 1) : text);
    };
    reader.onerror = () => reject(new Error("Couldn't read " + file.name + "."));
    reader.readAsDataURL(file);
  });
}

async function handlePackageFile(file) {
  if (!file) return;
  if (!/\.(ipk|wgt)$/i.test(file.name)) {
    showHomeError("That doesn't look like a TV app package — choose a .ipk (LG webOS) or .wgt (Samsung Tizen) file.");
    return;
  }
  showHomeError("");
  const box = $("#package-info");
  box.innerHTML = '<p class="muted"><span class="spinner" aria-hidden="true"></span>Inspecting ' + esc(file.name) + "…</p>";
  try {
    const dataBase64 = await fileToBase64(file);
    const data = await post("/api/package/inspect", { file_name: file.name, data_base64: dataBase64 });
    const info = (data && data.package) || {};
    ui.packageData = { file_name: file.name, data_base64: dataBase64, info };
    if (info.platform === "webos" || info.platform === "tizen") {
      $("#home-platform").value = info.platform;
      syncHomePlatformFields();
    }
    box.innerHTML =
      '<div class="package-info-box"><div><strong>' + esc(info.title || info.app_id || file.name) + "</strong>" +
      "<small>" + esc(info.app_id || "") +
        (info.version ? " · v" + esc(info.version) : "") +
        " · " + esc(PLATFORM_LABELS[info.platform] || info.platform || "") +
        " · " + esc(file.name) + "</small></div>" +
      '<button type="button" class="btn btn--secondary btn--small" id="package-clear">Remove</button></div>' +
      '';
    $("#package-clear").addEventListener("click", clearPackage);
  } catch (err) {
    ui.packageData = null;
    box.innerHTML = "";
    showHomeError(err.message);
  }
}

function clearPackage() {
  ui.packageData = null;
  $("#package-info").innerHTML = "";
  $("#package-file").value = "";
}

/* --------------------------- Tizen signing profiles --------------------------- */

async function ensureTizenProfiles(force) {
  if (ui.tizenProfiles && !force) return ui.tizenProfiles;
  try {
    const data = await api("/api/tizen/profiles");
    ui.tizenProfiles = Array.isArray(data && data.profiles) ? data.profiles : [];
  } catch (err) {
    ui.tizenProfiles = [];
  }
  renderTizenProfileOptions();
  renderTizenProfilesList();
  return ui.tizenProfiles;
}

function renderTizenProfileOptions() {
  const select = $("#home-tizen-profile");
  if (!select || !ui.tizenProfiles) return;
  const signature = ui.tizenProfiles.join("\n");
  if (unchanged("tizen-profile-options", signature)) return;
  const current = select.value;
  select.innerHTML = '<option value="">Default / first imported</option>' +
    ui.tizenProfiles.map((name) =>
      '<option value="' + esc(name) + '">' + esc(name) + "</option>").join("");
  select.value = current;
}

function renderTizenProfilesList() {
  const box = $("#tizen-profiles-list");
  if (!box || !ui.tizenProfiles) return;
  box.innerHTML = ui.tizenProfiles.length
    ? ui.tizenProfiles.map((name) =>
        '<div class="profile-item"><strong>' + esc(name) + "</strong>" +
        '<button type="button" class="btn btn--secondary btn--small" data-profile-delete="' +
          esc(name) + '">Delete</button></div>').join("")
    : '<p class="muted">No signing profiles imported yet.</p>';
}

async function submitTizenProfile(event) {
  event.preventDefault();
  const errorBox = $("#tp-error");
  const fail = (message) => { errorBox.textContent = message; errorBox.hidden = false; };
  errorBox.hidden = true;
  const name = $("#tp-name").value.trim();
  const authorFile = $("#tp-author-file").files[0];
  const distributorFile = $("#tp-distributor-file").files[0];
  if (!name) return fail("Give the signing profile a name.");
  if (!authorFile || !distributorFile) {
    return fail("Choose both certificate files: author .p12 and distributor .p12.");
  }
  const button = $("#tp-import");
  button.disabled = true;
  try {
    const data = await post("/api/tizen/profiles/import", {
      name,
      author_p12_base64: await fileToBase64(authorFile),
      author_password: $("#tp-author-password").value,
      distributor_p12_base64: await fileToBase64(distributorFile),
      distributor_password: $("#tp-distributor-password").value
    });
    ui.tizenProfiles = Array.isArray(data && data.profiles) ? data.profiles : null;
    await ensureTizenProfiles(true);
    toast("Signing profile “" + name + "” imported.", "success");
    event.target.reset();
  } catch (err) {
    fail(err.message);
  } finally {
    button.disabled = false;
  }
}

function bindHomeEvents() {
  $("#home-form").addEventListener("submit", submitHome);
  $("#home-platform").addEventListener("change", syncHomePlatformFields);
  $("#home-save-device").addEventListener("click", saveHomeDevice);
  $("#home-apps-btn").addEventListener("click", loadInstalledApps);
  $("#home-reset").addEventListener("click", resetHomeForm);
  $("#home-devices").addEventListener("click", async (event) => {
    const connectBtn = event.target.closest("[data-device-connect]");
    const editBtn = event.target.closest("[data-device-edit]");
    const deleteBtn = event.target.closest("[data-device-delete]");
    const devices = state.devices || [];
    if (connectBtn) {
      const device = devices.find((d) => sameId(d.id, connectBtn.dataset.deviceConnect));
      if (!device) return;
      editDevice(device); // reflect it in the form, then connect from there
      const payload = homeConnectPayload();
      // A plain saved-device connect attaches to the running app unless a
      // package was dropped in; don't force-launch the saved app id.
      if (!ui.packageData) payload.app_id = "";
      await connectFlow(payload).catch(() => {});
    } else if (editBtn) {
      const device = devices.find((d) => sameId(d.id, editBtn.dataset.deviceEdit));
      if (device) editDevice(device);
    } else if (deleteBtn) {
      const device = devices.find((d) => sameId(d.id, deleteBtn.dataset.deviceDelete));
      if (!device) return;
      if (!window.confirm("Delete saved device “" + (device.name || device.host) + "”?")) return;
      try {
        await post("/api/devices/delete", { id: device.id });
        if (sameId(ui.editingDeviceId, device.id)) resetHomeForm();
        toast("Device deleted.", "success");
        await fetchState();
      } catch (err) {
        showHomeError(err.message);
      }
    }
  });
  $("#home-apps").addEventListener("click", async (event) => {
    const btn = event.target.closest("[data-app-connect]");
    if (!btn) return;
    $("#home-app-id").value = btn.dataset.appConnect;
    await connectFlow(homeConnectPayload({ app_id: btn.dataset.appConnect, package: null }))
      .catch(() => {});
  });

  const drop = $("#package-drop");
  const fileInput = $("#package-file");
  drop.addEventListener("click", () => fileInput.click());
  drop.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") { event.preventDefault(); fileInput.click(); }
  });
  fileInput.addEventListener("change", () => handlePackageFile(fileInput.files[0]));
  for (const type of ["dragenter", "dragover"]) {
    drop.addEventListener(type, (event) => {
      event.preventDefault();
      drop.classList.add("is-dragover");
    });
  }
  for (const type of ["dragleave", "drop"]) {
    drop.addEventListener(type, (event) => {
      event.preventDefault();
      drop.classList.remove("is-dragover");
    });
  }
  drop.addEventListener("drop", (event) => {
    const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
    handlePackageFile(file);
  });

  $("#tizen-profile-form").addEventListener("submit", submitTizenProfile);
  $("#tizen-profiles-list").addEventListener("click", async (event) => {
    const btn = event.target.closest("[data-profile-delete]");
    if (!btn) return;
    if (!window.confirm("Delete signing profile “" + btn.dataset.profileDelete + "”?")) return;
    try {
      const data = await post("/api/tizen/profiles/delete", { name: btn.dataset.profileDelete });
      ui.tizenProfiles = Array.isArray(data && data.profiles) ? data.profiles : null;
      await ensureTizenProfiles(true);
      toast("Signing profile deleted.", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  });
  syncHomePlatformFields();
}

/* --------------------------- Traffic view --------------------------- */

function ruleNameByRef(ref) {
  if (!ref) return "";
  const rule = state.rules.find((r) => sameId(r.id, ref));
  return rule ? rule.name : String(ref);
}

const ACTION_LABELS = {
  pass: "Passed through",
  modify_request: "Request modified",
  modify_response: "Response modified",
  redirect: "Redirected",
  replace_response: "Response replaced",
  patch_json: "JSON patched",
  set_status: "Status changed",
  set_headers: "Headers changed",
  local_file: "Served from local file",
  local_directory: "Served from local folder",
  remote_map: "Mapped to another server",
  pipeline: "Request + response pipeline",
  fail: "Failed on purpose",
  sequence: "Sequence step"
};

/* Which stage an action runs at, for badges and plain-language hints. */
const ACTION_STAGES = {
  modify_request: "request", redirect: "request", local_file: "request",
  local_directory: "request", remote_map: "request", fail: "request",
  modify_response: "response", set_status: "response", patch_json: "response",
  set_headers: "response",
  pass: "either", replace_response: "either", pipeline: "both", sequence: "either"
};
const STAGE_BADGES = {
  request: '<span class="stage-badge stage-request" title="Runs before the request reaches the server">Request stage</span>',
  response: '<span class="stage-badge stage-response" title="Runs after the real response arrives, before the app sees it">Response stage</span>',
  both: '<span class="stage-badge stage-both">Request + response</span>',
  either: '<span class="stage-badge stage-either">Either stage</span>'
};
function stageBadge(actionType) { return STAGE_BADGES[ACTION_STAGES[actionType] || "either"]; }

const MODE_LABELS = {
  auto: "Automatic",
  breakpoint_request: "Pauses request",
  breakpoint_response: "Pauses response",
  breakpoint_both: "Pauses both"
};

/* Fallback if the backend sends no status_presets (older service / demo). */
const BUILTIN_STATUS_PRESETS = [
  { status: 200, label: "200 OK", explanation: "All good — the normal success answer.", headers: { "content-type": "application/json" }, body: "{}" },
  { status: 204, label: "204 No Content", explanation: "Success, but deliberately no body. Some apps mishandle the emptiness.", headers: {}, body: "" },
  { status: 301, label: "301 Moved Permanently", explanation: "The resource moved for good. Apps may cache the new address.", headers: {}, body: "" },
  { status: 304, label: "304 Not Modified", explanation: "Use your cached copy. Tests cache handling.", headers: {}, body: "" },
  { status: 400, label: "400 Bad Request", explanation: "The server says the request itself was malformed.", headers: { "content-type": "application/json" }, body: '{"error":"bad_request","message":"The request was not understood."}' },
  { status: 401, label: "401 Unauthorized", explanation: "Login expired or missing. The app should send the user to sign in again.", headers: { "content-type": "application/json" }, body: '{"error":"unauthorized","message":"Your session has expired. Please sign in again."}' },
  { status: 403, label: "403 Forbidden", explanation: "Signed in, but not allowed — e.g. no subscription or wrong region.", headers: { "content-type": "application/json" }, body: '{"error":"forbidden","message":"This content is not available for your account."}' },
  { status: 404, label: "404 Not Found", explanation: "That thing doesn't exist (any more).", headers: { "content-type": "application/json" }, body: '{"error":"not_found","message":"We could not find that."}' },
  { status: 409, label: "409 Conflict", explanation: "The request clashes with the current state — e.g. already purchased.", headers: { "content-type": "application/json" }, body: '{"error":"conflict"}' },
  { status: 410, label: "410 Gone", explanation: "It existed once and was deliberately removed.", headers: { "content-type": "application/json" }, body: '{"error":"gone"}' },
  { status: 422, label: "422 Unprocessable Entity", explanation: "Well-formed, but the values failed validation.", headers: { "content-type": "application/json" }, body: '{"error":"validation_failed","fields":{}}' },
  { status: 429, label: "429 Too Many Requests", explanation: "Rate limited — slow down. Retry-After says how long to wait.", headers: { "content-type": "application/json", "retry-after": "30" }, body: '{"error":"rate_limited","message":"Too many requests. Please wait and try again."}' },
  { status: 500, label: "500 Internal Server Error", explanation: "The server crashed. The classic “does the app show a friendly error?” test.", headers: { "content-type": "application/json" }, body: '{"error":"internal","message":"Something went wrong on our side."}' },
  { status: 502, label: "502 Bad Gateway", explanation: "A gateway got a broken answer from upstream. Often transient.", headers: { "content-type": "application/json" }, body: '{"error":"bad_gateway"}' },
  { status: 503, label: "503 Service Unavailable", explanation: "Down for maintenance or overloaded. Retry-After hints when to come back.", headers: { "content-type": "application/json", "retry-after": "120" }, body: '{"error":"maintenance","message":"We are doing maintenance. Please try again soon."}' },
  { status: 504, label: "504 Gateway Timeout", explanation: "Upstream took too long to answer.", headers: { "content-type": "application/json" }, body: '{"error":"gateway_timeout"}' }
];
function statusPresets() {
  return state.status_presets && state.status_presets.length
    ? state.status_presets : BUILTIN_STATUS_PRESETS;
}

function flowHaystack(item) {
  return [item.method, item.url, item.host, item.path, item.resource_type,
    ruleNameByRef(item.matched_rule), item.action_taken, item.status,
    item.note, item.target_label, item.error].join(" ").toLowerCase();
}

/* Local flow-filter evaluator (~m/~d/~c/~b/~u/~t/~h/~marked, !, OR).
   The backend /api/filter/test result, when it arrives for the same
   expression, wins; this keeps typing instant and works in demo mode. */
function flowTermMatches(item, term) {
  let negated = false;
  let t = term;
  if (t.startsWith("!")) { negated = true; t = t.slice(1); }
  let result;
  const m = t.match(/^~([a-z]+)\s*(.*)$/i);
  if (m) {
    const kind = m[1].toLowerCase();
    const value = m[2].replace(/^["']|["']$/g, "").toLowerCase();
    if (kind === "marked" || kind === "star" || kind === "starred") result = !!item.marked;
    else if (!value) result = true;
    else if (kind === "m" || kind === "method") result = String(item.method || "").toLowerCase() === value;
    else if (kind === "d" || kind === "domain" || kind === "host")
      result = (item.host || hostOf(item.url)).toLowerCase().includes(value);
    else if (kind === "u" || kind === "url") result = String(item.url || "").toLowerCase().includes(value);
    else if (kind === "c" || kind === "code" || kind === "status") {
      const st = item.status == null ? "" : String(item.status);
      result = /^\dxx$/.test(value) ? st.charAt(0) === value.charAt(0)
        : /^\d$/.test(value) ? st.charAt(0) === value : st === value;
      if (value === "error" || value === "err") result = !!item.error || item.status == null;
    }
    else if (kind === "b" || kind === "body")
      result = (String(item.request_body || "") + "\n" + String(item.response_body || ""))
        .toLowerCase().includes(value);
    else if (kind === "h" || kind === "header")
      result = (headersToText(item.request_headers) + "\n" + headersToText(item.response_headers))
        .toLowerCase().includes(value);
    else if (kind === "t" || kind === "type")
      result = String(item.resource_type || "").toLowerCase().includes(value);
    else result = flowHaystack(item).includes(t.toLowerCase());
  } else {
    result = flowHaystack(item).includes(t.toLowerCase());
  }
  return negated ? !result : result;
}

function flowMatchesLocal(item, expression) {
  // Split into OR groups; inside a group, terms are ANDed. A term is
  // ~x value, ~xvalue, !term, or a plain word; quoted values keep spaces.
  return expression.split(/\s+OR\s+/).some((group) => {
    const tokens = (group.match(/!?(?:~[a-z]+)?\s*(?:"[^"]*"|'[^']*'|\S+)/gi) || [])
      .map((t) => t.trim()).filter(Boolean);
    // Merge "~m" + "POST" pairs into single terms.
    const terms = [];
    for (let i = 0; i < tokens.length; i++) {
      if (/^!?~[a-z]+$/i.test(tokens[i]) && tokens[i + 1] &&
          !/^!?~/.test(tokens[i + 1]) && tokens[i].toLowerCase().replace("!", "") !== "~marked") {
        terms.push(tokens[i] + " " + tokens[++i]);
      } else terms.push(tokens[i]);
    }
    return terms.every((term) => flowTermMatches(item, term.trim()));
  });
}

function focusHostsList() {
  const t = currentTools();
  return (Array.isArray(t.focus_hosts) ? t.focus_hosts : [])
    .map((h) => String(h).trim().toLowerCase()).filter(Boolean);
}

/* Charles Focused Hosts: base URLs (scheme://host) the user pinned.
   Persisted locally and mirrored into tools.focus_hosts so the Tools
   view and other clients see the same list. */
function baseUrlOf(item) {
  try { const u = new URL(item.url || ""); return u.protocol + "//" + u.host; }
  catch (e) { return item.host ? "https://" + item.host : "(no host)"; }
}
function hostNameOfBase(base) {
  try { return new URL(base).host.toLowerCase(); } catch (e) { return String(base).toLowerCase(); }
}
function isFocusedBase(base) {
  if (ui.focusedHosts.has(base)) return true;
  const host = hostNameOfBase(base);
  return focusHostsList().some((f) => host === f || host.endsWith("." + f));
}
function saveFocusedHosts() {
  try { localStorage.setItem("cdp-focused-hosts", JSON.stringify(Array.from(ui.focusedHosts))); } catch (e) {}
}
function toggleFocusHost(base) {
  const host = hostNameOfBase(base);
  const was = isFocusedBase(base);
  if (was) ui.focusedHosts.delete(base); else ui.focusedHosts.add(base);
  saveFocusedHosts();
  // Mirror into tools.focus_hosts (hostnames), best effort.
  const toolsHosts = new Set(focusHostsList());
  if (was) { for (const f of Array.from(toolsHosts)) if (host === f || host.endsWith("." + f)) toolsHosts.delete(f); }
  else toolsHosts.add(host);
  postTools({ focus_hosts: Array.from(toolsHosts) }, null)
    .catch(() => { /* local focus still applies offline */ });
  if (!was) {
    ui.selectedNode = { type: "host", base, prefix: "/", label: base };
    ui.selectedTrafficId = null;
    ui.selectionCleared = false;
    ui.inspectorTab = "overview";
    ui.detailSignature = "";
  }
  delete renderSignatures.traffic;
  renderTraffic();
  toast(was ? "Unfocused " + base : "Focused " + base);
}
function formatBytes(n) {
  if (n == null || isNaN(n)) return "—";
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / (1024 * 1024)).toFixed(2) + " MB";
}
function itemSize(item) {
  return bodyBytes(item.response_body).length +
    headersToText(item.response_headers).length;
}
function formatStart(startedAt) {
  if (!startedAt) return "—";
  const d = new Date(startedAt);
  if (isNaN(d.getTime())) return String(startedAt);
  const pad = (n, w) => String(n).padStart(w || 2, "0");
  return pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds()) +
    "." + pad(d.getMilliseconds(), 3);
}
function statusText(item) {
  if (item.error) return "Failed";
  if (item.status == null) return "Pending";
  return "Complete";
}

function filteredTraffic() {
  const text = $("#traffic-filter").value.trim().toLowerCase();
  const method = $("#traffic-method").value;
  const statusFilter = $("#traffic-status").value;
  const flow = ($("#flow-filter") ? $("#flow-filter").value : "").trim();
  return state.traffic.filter((item) => {
    if (method && String(item.method || "").toUpperCase() !== method) return false;
    if (statusFilter === "error") {
      if (!(item.error || item.status == null)) return false;
    } else if (statusFilter === "matched") {
      if (!item.matched_rule && !item.action_taken) return false;
    } else if (statusFilter) {
      if (String(item.status || "").charAt(0) !== statusFilter) return false;
    }
    if (ui.focussedOnly && !isFocusedBase(baseUrlOf(item))) return false;
    if (flow) {
      if (ui.flowMatches && ui.flowMatchesFor === flow) {
        if (!ui.flowMatches.has(String(item.id))) return false;
      } else if (!flowMatchesLocal(item, flow)) return false;
    }
    if (text && !flowHaystack(item).includes(text)) return false;
    return true;
  });
}

function statusBadge(item) {
  if (item.error) return '<span class="status-badge status-error" title="' + esc(item.error) + '">ERR</span>';
  if (item.status == null) return '<span class="status-badge status-pending" title="Waiting for the response">…</span>';
  const family = String(item.status).charAt(0);
  return '<span class="status-badge status-' + esc(family) + '">' + esc(item.status) + "</span>";
}

function renderTraffic() {
  const signature = state.traffic.map((t) =>
    [t.id, t.status, t.duration_ms, t.error, t.matched_rule, t.action_taken,
     t.marked ? 1 : 0, t.note || "", t.target_label || ""].join(":")).join("|") +
    "#" + $("#traffic-filter").value + "#" + $("#traffic-method").value +
    "#" + $("#traffic-status").value + "#" + ui.selectedTrafficId +
    "#" + state.connection.status + "#" + state.rules.length +
    "#" + ui.trafficMode + (ui.trafficTimeline ? "-timeline" : "") + "#" + ($("#flow-filter") ? $("#flow-filter").value : "") +
    "#" + (ui.flowMatchesFor || "") + ":" + (ui.flowMatches ? ui.flowMatches.size : -1) +
    "#" + focusHostsList().join(",") + "#" + JSON.stringify(state.saved_filters) +
    "#" + ui.inspectorTab + "#" + Array.from(ui.focusedHosts).sort().join(",") +
    "#" + (ui.focussedOnly ? 1 : 0) + "#" + JSON.stringify(ui.selectedNode) +
    "#" + Array.from(ui.treeOpen).sort().join(",") +
    "#" + Array.from(ui.treeClosed).sort().join(",");
  if (unchanged("traffic", signature)) { renderTrafficDetail(); return; }
  const items = filteredTraffic().slice().reverse(); // newest first
  const body = $("#traffic-body");
  const empty = $("#traffic-empty");

  renderSavedFilterChips();
  applyTrafficMode();
  renderStructureTree();
  const flowVal = $("#flow-filter") ? $("#flow-filter").value.trim() : "";
  $("#traffic-meta").textContent = state.traffic.length === 0 ? "" :
    "Showing " + items.length + " of " + state.traffic.length + " requests" +
    (flowVal ? " · flow filter “" + flowVal + "”" : "") +
    (ui.focussedOnly ? " · focussed only" : "");
  const flowErr = $("#flow-error");
  if (flowErr) {
    flowErr.hidden = !ui.flowError;
    flowErr.textContent = ui.flowError ? "Filter problem: " + ui.flowError : "";
  }

  const last = state.traffic[state.traffic.length - 1];
  const sbLast = $("#sb-last");
  if (sbLast) sbLast.textContent = last
    ? String(last.method || "GET").toUpperCase() + " " + (last.url || "") +
      (last.status != null ? "  " + last.status : last.error ? "  ERR" : "")
    : ($("#connection-pill-text") ? $("#connection-pill-text").textContent : "");
  if (!ui.selectedTrafficId && !ui.selectedNode && !ui.selectionCleared && items.length) {
    const bases = Array.from(new Set(items.map(baseUrlOf))).sort();
    const first = bases.find((b) => isFocusedBase(b)) || bases[0];
    if (first) ui.selectedNode = { type: "host", base: first, prefix: "/", label: first };
  }
  empty.hidden = items.length > 0;
  if (items.length === 0) {
    body.innerHTML = "";
    $("#traffic-alt").hidden = true;
    $(".traffic-table").hidden = false;
    if (state.traffic.length > 0) {
      $("#traffic-empty-title").textContent = "Nothing matches those filters";
      $("#traffic-empty-text").textContent = "Adjust filters.";
      $("#traffic-empty-connect").hidden = true;
    } else {
      $("#traffic-empty-title").textContent = "No traffic yet";
      $("#traffic-empty-text").textContent = state.connection.status === "connected"
        ? "Use the app on the TV."
        : "Connect a device.";
      $("#traffic-empty-connect").hidden = state.connection.status === "connected";
    }
    renderTrafficDetail();
    return;
  }

  body.innerHTML = items.map((item) => {
    const method = String(item.method || "GET").toUpperCase();
    const host = item.host || hostOf(item.url);
    const path = item.path || pathOf(item.url);
    const ruleName = ruleNameByRef(item.matched_rule);
    const code = item.error ? "ERR" : (item.status == null ? "…" : String(item.status));
    const family = item.error ? "error" : String(item.status || "pending").charAt(0);
    return '<tr class="traffic-row' + (sameId(item.id, ui.selectedTrafficId) ? " is-selected" : "") +
      '" tabindex="0" data-traffic-id="' + esc(item.id) + '" aria-label="' +
      esc(method + " " + (host + path) + (item.status ? ", status " + item.status : "")) + '">' +
      '<td class="col-code code-' + esc(family) + '">' + esc(code) + "</td>" +
      '<td class="col-method method-' + esc(method) + '">' + esc(method) + "</td>" +
      '<td class="col-host" title="' + esc(baseUrlOf(item)) + '">' + esc(host || "—") + "</td>" +
      '<td class="col-path" title="' + esc(item.url || "") + '">' + esc(path) +
      (item.marked ? ' <span class="row-star" title="Starred">★</span>' : "") +
      (item.note ? ' <span class="row-note">✎ ' + esc(item.note) + "</span>" : "") + "</td>" +
      '<td class="col-start">' + esc(formatStart(item.started_at)) + "</td>" +
      '<td class="col-duration">' + esc(formatDuration(item.duration_ms)) + "</td>" +
      '<td class="col-size">' + esc(formatBytes(itemSize(item))) + "</td>" +
      '<td class="col-status"' + (ruleName ? ' title="Rule: ' + esc(ruleName) + '"' : "") + ">" +
      esc(statusText(item)) + (ruleName ? ' <span class="row-rule">· ' + esc(ruleName) + "</span>" : "") +
      "</td></tr>";
  }).join("");

  renderTrafficAlt(items);
  renderTrafficDetail();
}


/* Charles Structure mode: host -> segment -> path -> requests.
   Exclusive with Sequence; selecting a leaf fills the inspector. */
function applyTrafficMode() {
  const layout = $("#traffic-layout");
  if (!layout) return;
  layout.dataset.mode = ui.trafficMode;
  layout.dataset.inspector = ui.inspectorTab;
  layout.style.setProperty("--traffic-left",
    (ui.splitRatio.structure || 33) + "%");
  layout.style.setProperty("--seq-top",
    (ui.splitRatio.sequence || 52) + "%");
  const tree = $("#structure-pane");
  const seq = $("#sequence-pane");
  if (tree) tree.hidden = ui.trafficMode !== "structure";
  if (seq) seq.hidden = ui.trafficMode !== "sequence";
  $$("[data-traffic-mode]").forEach((b) => {
    const active = b.dataset.trafficMode === ui.trafficMode;
    b.classList.toggle("is-active", active);
    b.setAttribute("aria-pressed", String(active));
    b.setAttribute("aria-selected", String(active));
  });
  const nodeSelected = !!ui.selectedNode && !ui.selectedTrafficId;
  // Structure + request leaf: Request over Response stack replaces the
  // Overview/Request/Response tab switching. Summary still swaps in.
  const stackAvailable = ui.trafficMode === "structure" && !!ui.selectedTrafficId;
  if (stackAvailable && ["overview", "request", "response"].includes(ui.inspectorTab)) {
    ui.inspectorTab = "stack";
  }
  if (!stackAvailable && ui.inspectorTab === "stack") ui.inspectorTab = "overview";
  layout.dataset.inspector = ui.inspectorTab;
  $$("[data-inspector-tab]").forEach((b) => {
    const tab = b.dataset.inspectorTab;
    b.hidden = tab === "stack" ? !stackAvailable
      : stackAvailable && tab !== "summary";
    const active = tab === ui.inspectorTab;
    b.classList.toggle("is-active", active);
    b.setAttribute("aria-selected", String(active));
    b.disabled = nodeSelected && tab !== "overview";
  });
  layout.classList.add("has-detail");
}
function setTrafficMode(mode) {
  if (mode !== "structure" && mode !== "sequence") return;
  ui.trafficMode = mode;
  try { localStorage.setItem("cdp-traffic-mode", mode); } catch (e) {}
  delete renderSignatures.traffic;
  renderTraffic();
}
/* Charles structure tree: Focused hosts expanded at the top, the rest
   under a collapsed "Other Hosts" node. Host -> path folders -> request
   leaves labelled by their last path segment (+ query). */
const GLYPH = {
  host: '<svg class="tree-glyph glyph-host" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M3 12h18M12 3c2.7 2.6 4 5.7 4 9s-1.3 6.4-4 9c-2.7-2.6-4-5.7-4-9s1.3-6.4 4-9Z" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>',
  folder: '<svg class="tree-glyph glyph-folder" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 6a1 1 0 0 1 1-1h5l2 2h9a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1Z" fill="currentColor" opacity=".85"/></svg>',
  file: '<svg class="tree-glyph glyph-file" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 2h8l4 4v16H6Z" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/><path d="M14 2v4h4" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg>'
};
function treeIsOpen(key, defaultOpen) {
  if (ui.treeClosed.has(key)) return false;
  if (ui.treeOpen.has(key)) return true;
  return defaultOpen;
}
function treeToggle(key, defaultOpen) {
  if (treeIsOpen(key, defaultOpen)) { ui.treeClosed.add(key); ui.treeOpen.delete(key); }
  else { ui.treeOpen.add(key); ui.treeClosed.delete(key); }
  delete renderSignatures.traffic;
  renderTraffic();
}
function leafLabel(item) {
  const raw = item.path || pathOf(item.url) || "/";
  const q = raw.indexOf("?");
  const path = q >= 0 ? raw.slice(0, q) : raw;
  const query = q >= 0 ? raw.slice(q) : "";
  const segs = path.split("/").filter(Boolean);
  const last = segs.length ? segs[segs.length - 1] + (path.endsWith("/") ? "/" : "") : "/";
  return last + query;
}
function renderStructureTree() {
  const pane = $("#structure-pane");
  const tree = $("#structure-tree");
  if (!pane || !tree || ui.trafficMode !== "structure") return;
  const scroll = tree.scrollTop;
  const items = filteredTraffic();
  if (items.length === 0) {
    tree.innerHTML = '<p class="structure-empty">' +
      (state.traffic.length ? "Nothing matches the filter." : "No traffic yet.") + "</p>";
    return;
  }
  // base -> nested folder tree
  const hosts = new Map();
  for (const item of items) {
    const base = baseUrlOf(item);
    if (!hosts.has(base)) hosts.set(base, { base, items: [], root: { folders: new Map(), leaves: [] } });
    const h = hosts.get(base);
    h.items.push(item);
    const path = ((item.path || pathOf(item.url) || "/").split("?")[0]) || "/";
    const segs = path.split("/").filter(Boolean);
    let node = h.root;
    for (const seg of segs.slice(0, -1)) {
      if (!node.folders.has(seg)) node.folders.set(seg, { folders: new Map(), leaves: [], count: 0 });
      node = node.folders.get(seg);
      node.count += 1;
    }
    node.leaves.push(item);
  }
  const bases = Array.from(hosts.keys()).sort();
  const focused = bases.filter((b) => isFocusedBase(b));
  const other = bases.filter((b) => !isFocusedBase(b));
  const sel = ui.selectedNode;

  const row = (opts) => {
    const open = treeIsOpen(opts.key, opts.defaultOpen);
    return '<div class="tree-row ' + opts.cls + (opts.selected ? " is-selected" : "") +
      '" role="treeitem" tabindex="0" style="padding-left:' + (4 + opts.depth * 15) + 'px"' +
      (opts.attrs || "") + ' title="' + esc(opts.title || opts.label) + '">' +
      '<button type="button" class="tree-tri" data-tree-toggle="' + esc(opts.key) +
      '" data-tree-default="' + (opts.defaultOpen ? "1" : "0") +
      '" aria-label="' + (open ? "Collapse " : "Expand ") + esc(opts.label) + '">' +
      (opts.hasChildren ? (open ? "▾" : "▸") : "") + "</button>" +
      (opts.glyph || "") +
      '<span class="tree-label">' + esc(opts.label) + "</span>" +
      (opts.extra || "") +
      (opts.count != null ? '<span class="tree-count">' + opts.count + "</span>" : "") +
      "</div>";
  };
  const leafRow = (item, depth) => {
    const method = String(item.method || "GET").toUpperCase();
    const family = item.error ? "error" : String(item.status || "pending").charAt(0);
    const code = item.error ? "ERR" : (item.status == null ? "…" : String(item.status));
    return '<div class="tree-row tree-leaf' +
      (sameId(item.id, ui.selectedTrafficId) ? " is-selected" : "") +
      '" role="treeitem" tabindex="0" data-traffic-id="' + esc(item.id) +
      '" style="padding-left:' + (4 + depth * 15 + 15) + 'px" title="' +
      esc(method + " " + (item.url || "") + (item.status ? " · " + item.status : "")) + '">' +
      GLYPH.file +
      '<span class="tree-label">' + esc(leafLabel(item)) + "</span>" +
      (item.marked ? '<span class="row-star" title="Starred">★</span>' : "") +
      '<span class="tree-leaf-meta"><span class="method-' + esc(method) + '">' + esc(method) +
      '</span> <span class="code-' + esc(family) + '">' + esc(code) + "</span></span></div>";
  };
  const folderRows = (node, base, prefix, depth) => {
    let html = "";
    for (const seg of Array.from(node.folders.keys()).sort()) {
      const child = node.folders.get(seg);
      const childPrefix = prefix + seg + "/";
      const key = "folder:" + base + childPrefix;
      const open = treeIsOpen(key, true);
      html += row({
        key, depth, cls: "tree-folder", label: seg, glyph: GLYPH.folder,
        count: child.count, hasChildren: true, defaultOpen: true,
        selected: !!(sel && sel.type === "folder" && sel.base === base && sel.prefix === childPrefix),
        attrs: ' data-node-type="folder" data-node-base="' + esc(base) +
          '" data-node-prefix="' + esc(childPrefix) + '" data-node-label="' + esc(childPrefix) + '"'
      });
      if (open) html += folderRows(child, base, childPrefix, depth + 1);
    }
    for (const item of node.leaves) html += leafRow(item, depth);
    return html;
  };
  const hostRows = (base, depth) => {
    const h = hosts.get(base);
    const isFoc = isFocusedBase(base);
    const key = "host:" + base;
    const open = treeIsOpen(key, isFoc);
    let html = row({
      key, depth, cls: "tree-host", label: base, glyph: GLYPH.host,
      count: h.items.length, hasChildren: true, defaultOpen: isFoc,
      selected: !!(sel && sel.type === "host" && sel.base === base),
      attrs: ' data-node-type="host" data-node-base="' + esc(base) +
        '" data-node-prefix="/" data-node-label="' + esc(base) + '"',
      extra: '<button type="button" class="focus-star' + (isFoc ? " is-focused" : "") +
        '" data-focus-host="' + esc(base) + '" aria-pressed="' + isFoc +
        '" title="' + (isFoc ? "Unfocus host" : "Focus host") + '" aria-label="' +
        (isFoc ? "Unfocus " : "Focus ") + esc(base) + '">' + (isFoc ? "★" : "☆") + "</button>"
    });
    if (open) html += folderRows(h.root, base, "/", depth + 1);
    return html;
  };
  const groupRows = (label, groupBases, key, defaultOpen) => {
    const count = groupBases.reduce((n, b) => n + hosts.get(b).items.length, 0);
    let html = row({
      key, depth: 0, cls: "tree-group", label, count, hasChildren: true, defaultOpen,
      selected: !!(sel && sel.type === "group" && sel.label === label),
      attrs: ' data-node-type="group" data-node-base="" data-node-prefix="/" data-node-label="' + esc(label) + '"'
    });
    if (treeIsOpen(key, defaultOpen)) {
      for (const base of groupBases) html += hostRows(base, 1);
    }
    return html;
  };

  if (focused.length && other.length) {
    tree.innerHTML =
      groupRows("Focused", focused, "group:focused", true) +
      groupRows("Other Hosts", other, "group:other", false);
  } else if (focused.length) {
    tree.innerHTML = groupRows("Focused", focused, "group:focused", true);
  } else {
    tree.innerHTML = bases.map((b) => hostRows(b, 0)).join("");
  }
  tree.scrollTop = scroll;
}

/* Structure (host > path tree) and Timeline (start + duration bars)
   alternatives to the sequence table. Rows stay clickable. */
function renderTrafficAlt(items) {
  const alt = $("#traffic-alt");
  const table = $(".traffic-table");
  if (!alt || !ui.trafficTimeline || ui.trafficMode !== "sequence" || items.length === 0) {
    if (alt) alt.hidden = true;
    if (table) table.hidden = false;
    return;
  }
  table.hidden = true;
  alt.hidden = false;
  const rowAttrs = (item) => ' tabindex="0" data-traffic-id="' + esc(item.id) + '"' +
    (sameId(item.id, ui.selectedTrafficId) ? ' class="alt-row is-selected"' : ' class="alt-row"');
  // Timeline
  const timed = items.map((item) => ({
    item,
    start: item.started_at ? new Date(item.started_at).getTime() : NaN,
    dur: Number(item.duration_ms) || 0
  }));
  const starts = timed.map((t) => t.start).filter((n) => !isNaN(n));
  const t0 = starts.length ? Math.min.apply(null, starts) : 0;
  const span = Math.max(1, Math.max.apply(null,
    timed.map((t) => (isNaN(t.start) ? 0 : t.start - t0) + Math.max(t.dur, 1))));
  alt.innerHTML = '' +
    timed.slice().reverse().map(({ item, start, dur }) => {
      const left = isNaN(start) ? 0 : ((start - t0) / span) * 100;
      const width = Math.max(0.6, (Math.max(dur, 1) / span) * 100);
      const family = item.error ? "error" : String(item.status || "pending").charAt(0);
      return "<div" + rowAttrs(item) + '><span class="timeline-label">' +
        esc(String(item.method || "GET").toUpperCase()) + " " +
        esc((item.host || hostOf(item.url)) + (item.path || pathOf(item.url))) + "</span>" +
        '<span class="timeline-track"><span class="timeline-bar timeline-' + esc(family) +
        '" style="left:' + left.toFixed(2) + "%;width:" + Math.min(width, 100 - left).toFixed(2) +
        '%" title="' + esc(formatDuration(item.duration_ms)) + '"></span></span>' +
        '<span class="timeline-dur">' + esc(formatDuration(item.duration_ms)) + "</span></div>";
    }).join("");
}

function hostOf(url) {
  try { return new URL(url).host; } catch (e) { return ""; }
}
function pathOf(url) {
  try { const u = new URL(url); return u.pathname + u.search; } catch (e) { return url || ""; }
}

function headersTable(headers) {
  if (!isPlainObject(headers) || Object.keys(headers).length === 0) {
    return '<p class="body-empty">No headers.</p>';
  }
  return '<table class="headers-table"><tbody>' +
    Object.keys(headers).sort().map((k) =>
      "<tr><th scope=\"row\">" + esc(k) + "</th><td>" + esc(headers[k]) + "</td></tr>").join("") +
    "</tbody></table>";
}

function bodyBlock(body, emptyText) {
  const pretty = prettyBody(body);
  if (!pretty) return '<p class="body-empty">' + esc(emptyText) + "</p>";
  const shown = pretty.length > 60000 ? pretty.slice(0, 60000) + "\n… (truncated for display)" : pretty;
  return '<pre class="body-block">' + esc(shown) + "</pre>";
}

function overviewTable(pairs) {
  return '<table class="overview-table"><tbody>' + pairs
    .filter(([, v]) => v !== "" && v != null)
    .map(([k, v]) => '<tr><th scope="row">' + esc(k) + "</th><td>" + esc(v) + "</td></tr>")
    .join("") + "</tbody></table>";
}
function aggregateOverview(items, headingPairs) {
  const completed = items.filter((i) => i.status != null && !i.error).length;
  const failed = items.filter((i) => i.error || (i.status != null && i.status >= 400)).length;
  const pending = items.filter((i) => i.status == null && !i.error).length;
  const durations = items.map((i) => Number(i.duration_ms)).filter((n) => !isNaN(n));
  const starts = items.map((i) => Number(i.started_at)).filter((n) => n > 0);
  const byMethod = {}, byStatus = {}, byPath = new Map();
  for (const i of items) {
    const m = String(i.method || "GET").toUpperCase();
    byMethod[m] = (byMethod[m] || 0) + 1;
    const st = i.error ? "ERR" : (i.status == null ? "pending" : String(i.status));
    byStatus[st] = (byStatus[st] || 0) + 1;
    const path = (i.path || pathOf(i.url) || "/").split("?")[0];
    if (!byPath.has(path)) byPath.set(path, { count: 0, failed: 0 });
    const e = byPath.get(path); e.count += 1;
    if (i.error || (i.status != null && i.status >= 400)) e.failed += 1;
  }
  const breakdown = (obj) => Object.keys(obj).sort()
    .map((k) => k + " × " + obj[k]).join(", ");
  const pairs = headingPairs.concat([
    ["Requests", String(items.length)],
    ["Completed", String(completed)],
    ["Failed", String(failed)],
    ["Pending", pending ? String(pending) : ""],
    ["Methods", breakdown(byMethod)],
    ["Status codes", breakdown(byStatus)],
    ["First request", starts.length ? formatStart(Math.min.apply(null, starts)) : ""],
    ["Last request", starts.length ? formatStart(Math.max.apply(null, starts)) : ""],
    ["Total duration", durations.length ? formatDuration(durations.reduce((a, b) => a + b, 0)) : ""],
    ["Average duration", durations.length ? formatDuration(durations.reduce((a, b) => a + b, 0) / durations.length) : ""],
    ["Request size", formatBytes(items.reduce((n, i) =>
      n + bodyBytes(i.request_body).length + headersToText(i.request_headers).length, 0))],
    ["Response size", formatBytes(items.reduce((n, i) => n + itemSize(i), 0))]
  ]);
  const topPaths = Array.from(byPath.entries())
    .sort((a, b) => b[1].count - a[1].count).slice(0, 30);
  return overviewTable(pairs) +
    (topPaths.length
      ? '<h3 class="insp-heading">Paths</h3><table class="overview-table paths-table"><tbody>' +
        topPaths.map(([path, e]) =>
          '<tr><th scope="row">' + esc(path) + "</th><td>" + e.count +
          (e.failed ? ' <span class="code-error">(' + e.failed + " failed)</span>" : "") +
          "</td></tr>").join("") + "</tbody></table>"
      : "");
}
function nodeItems(node) {
  const items = filteredTraffic();
  if (!node) return [];
  if (node.type === "group") {
    return items.filter((i) => isFocusedBase(baseUrlOf(i)) === (node.label === "Focused"));
  }
  return items.filter((i) => baseUrlOf(i) === node.base &&
    ((i.path || pathOf(i.url) || "/").split("?")[0]).startsWith(node.prefix || "/"));
}

/* Structure mode, request leaf: Request pane over Response pane, both
   visible at once under a compact overview strip — no tab switching
   between request and response, no white space. Summary swaps the stack. */
function rawPanelHtml(item, kind) {
  const body = kind === "request" ? item.request_body : item.response_body;
  const emptyText = kind === "request" ? "No request body." : "No response body (yet).";
  const rawText = typeof body === "string" ? body : (body == null ? "" : JSON.stringify(body));
  if (!rawText) return '<p class="body-empty">' + esc(emptyText) + "</p>";
  return "<p><strong>Raw</strong></p>" + bodyBlock(rawText, "") +
    "<p><strong>Hex</strong> <span class=\"muted\">(" + bodyBytes(body).length + " bytes)</span></p>" +
    '<pre class="body-block">' + esc(hexDump(body)) + "</pre>" +
    "<p><strong>Base64</strong></p>" +
    '<pre class="body-block">' + esc(base64Of(body).slice(0, 20000)) + "</pre>";
}
function jsonPanelHtml(item, kind) {
  const body = kind === "request" ? item.request_body : item.response_body;
  const emptyText = kind === "request" ? "No request body." : "No response body (yet).";
  if (body == null || body === "") return '<p class="body-empty">' + esc(emptyText) + "</p>";
  let obj = body;
  if (typeof body === "string") {
    try { obj = JSON.parse(body); }
    catch (e) {
      return '<p class="body-empty">Not JSON.</p>' + bodyBlock(body, emptyText);
    }
  }
  return bodyBlock(JSON.stringify(obj, null, 2), emptyText);
}
function messagePaneHtml(item, kind, summaryHtml) {
  const body = kind === "request" ? item.request_body : item.response_body;
  const emptyText = kind === "request" ? "No request body." : "No response body (yet).";
  const form = parseForm(item, kind, body);
  const multipart = parseMultipart(item, kind, body);
  const cookies = parseCookies(item, kind);
  const graphql = kind === "request" ? parseGraphQL(body) : null;
  const img = imageDataUrl(item, kind, body);
  const tabs = [["headers", "Headers"], ["body", "Body"], ["json", "JSON"]];
  if (form.length) tabs.push(["form", "Form"]);
  if (multipart) tabs.push(["multipart", "Multipart"]);
  if (cookies.length) tabs.push(["cookies", "Cookies"]);
  if (graphql) tabs.push(["graphql", "GraphQL"]);
  if (img) tabs.push(["image", "Image"]);
  tabs.push(["raw", "Raw"]);
  let active = ui.paneTabs[kind] || "headers";
  if (!tabs.some(([id]) => id === active)) active = "headers";
  const panel = (id, html) =>
    '<div class="msg-panel" data-pane-panel="' + kind + ":" + id + '"' +
    (id === active ? "" : " hidden") + ">" + html + "</div>";
  let panels = panel("headers", headersTable(
    kind === "request" ? item.request_headers : item.response_headers));
  panels += panel("body", bodyBlock(body, emptyText));
  panels += panel("json", jsonPanelHtml(item, kind));
  if (form.length) panels += panel("form", kvTableHtml(form, "No form fields."));
  if (multipart) panels += panel("multipart", kvTableHtml(multipart, "No parts."));
  if (cookies.length) panels += panel("cookies", kvTableHtml(cookies, "No cookies."));
  if (graphql) {
    panels += panel("graphql", graphql.map((op) =>
      '<p><strong>Operation:</strong> ' + esc(op.operation) + "</p>" +
      bodyBlock(op.query, "No query text.") +
      (op.variables ? "<p><strong>Variables</strong></p>" + bodyBlock(op.variables, "") : "")
    ).join(""));
  }
  if (img) {
    panels += panel("image", '<img class="content-image" alt="Image preview" src="' +
      esc(img) + '">');
  }
  panels += panel("raw", rawPanelHtml(item, kind));
  return '<section class="msg-pane msg-' + kind + '" data-msg-pane="' + kind +
    '" aria-label="' + kind + '">' +
    '<div class="msg-head"><span class="msg-label">' +
    (kind === "request" ? "Request" : "Response") + "</span>" +
    '<span class="msg-summary">' + summaryHtml + "</span>" +
    '<span class="msg-tabs" role="tablist" aria-label="' + kind + ' view">' +
    tabs.map(([id, label]) =>
      '<button type="button" role="tab" data-pane-tab="' + kind + ":" + id +
      '" aria-selected="' + (id === active ? "true" : "false") + '"' +
      (id === active ? ' class="is-active"' : "") + ">" + esc(label) + "</button>").join("") +
    "</span></div>" +
    '<div class="msg-body">' + panels + "</div></section>";
}
function stackHtml(item, method, path, ruleName) {
  const status = item.error ? "Failed"
    : item.status == null ? "Pending" : item.status + " " + statusText(item);
  const family = item.error ? "error" : String(item.status || "p").charAt(0);
  const strip = [
    ["Status", status],
    ["Duration", formatDuration(item.duration_ms)],
    ["Started", formatStart(item.started_at)],
    ["Type", item.resource_type || ""],
    ["Request", formatBytes(bodyBytes(item.request_body).length +
      headersToText(item.request_headers).length)],
    ["Response", formatBytes(itemSize(item))],
    ["Rule", ruleName
      ? ruleName + (item.action_taken ? " — " + (ACTION_LABELS[item.action_taken] || item.action_taken) : "")
      : "None matched"],
    ["Note", item.note || ""]
  ].filter(([, v]) => v !== "" && v != null)
    .map(([k, v]) => '<span class="strip-pair"><span class="strip-key">' + esc(k) +
      '</span> ' + esc(v) + "</span>").join("");
  const pct = Math.min(85, Math.max(15, ui.stackSplit || 50));
  return '<div class="insp-sec insp-stack" id="insp-stack" style="grid-template-rows:auto minmax(0,' +
    pct + 'fr) 5px minmax(0,' + (100 - pct) + 'fr)">' +
    '<div class="overview-strip">' + strip +
    '<button type="button" class="strip-star" id="detail-mark-strip" aria-pressed="' +
    (item.marked ? "true" : "false") + '" title="Star this flow">' +
    (item.marked ? "★" : "☆") + "</button></div>" +
    messagePaneHtml(item, "request",
      '<span class="method-' + esc(method) + '">' + esc(method) + "</span> " + esc(path)) +
    '<div class="stack-splitter" id="stack-splitter" role="separator" ' +
    'aria-label="Resize request and response panes" title="Drag to resize"></div>' +
    messagePaneHtml(item, "response",
      '<span class="code-' + esc(family) + '">' +
      esc(item.error ? "ERR" : item.status == null ? "…" : item.status) + "</span> " +
      esc(statusText(item)) +
      (headerValue(item.response_headers, "content-type")
        ? ' <span class="muted">' +
          esc(headerValue(item.response_headers, "content-type").split(";")[0]) + "</span>"
        : "")) +
    "</div>";
}

function renderTrafficDetail() {
  const panel = $("#traffic-detail");
  const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
  const node = !item ? ui.selectedNode : null;
  const signature = JSON.stringify(item || null) + "#" + JSON.stringify(node) +
    "#" + (node ? nodeItems(node).length + ":" +
      nodeItems(node).map((i) => i.id + "/" + i.status).join(",") : "") +
    "#" + Array.from(ui.focusedHosts).sort().join(",") + "#" + ui.inspectorTab +
    "#" + ui.paneTabs.request + "/" + ui.paneTabs.response;
  if (signature === ui.detailSignature) { applyTrafficMode(); return; }
  ui.detailSignature = signature;
  panel.hidden = false;
  $("#detail-extra").innerHTML =
    (item && ui.detailExtraFor != null && sameId(ui.detailExtraFor, item.id)) ? ui.detailExtra : "";

  if (!item && !node) {
    $("#detail-title").textContent = "No selection";
    $("#detail-url").textContent = "";
    $("#detail-content").innerHTML =
      '<div class="insp-sec insp-overview"><p class="body-empty">' +
      (state.traffic.length
        ? "Select a host or a request."
        : "No traffic captured yet. Connect a device, then use the app.") +
      "</p></div>";
    applyTrafficMode();
    return;
  }
  if (node) {
    const items = nodeItems(node);
    const isHost = node.type === "host";
    $("#detail-title").textContent = node.type === "folder"
      ? node.base + node.prefix : node.label;
    $("#detail-url").textContent = isHost ? node.base + "/" : "";
    const pairs = node.type === "group"
      ? [["Group", node.label],
         ["Hosts", String(new Set(items.map(baseUrlOf)).size)]]
      : [["Host", hostNameOfBase(node.base)],
         ["Base URL", node.base],
         ["Path", node.prefix || "/"],
         ["Focused", isFocusedBase(node.base) ? "Yes" : "No"]];
    $("#detail-content").innerHTML =
      '<div class="insp-sec insp-overview">' + aggregateOverview(items, pairs) +
      (isHost
        ? '<p class="insp-actions"><button type="button" class="btn btn--secondary btn--small" data-focus-host="' +
          esc(node.base) + '">' + (isFocusedBase(node.base) ? "★ Unfocus host" : "☆ Focus host") +
          "</button></p>"
        : "") +
      "</div>";
    applyTrafficMode();
    return;
  }

  const method = String(item.method || "GET").toUpperCase();
  const path = item.path || pathOf(item.url);
  $("#detail-title").textContent = method + " " + path +
    (item.status != null ? "  ·  " + item.status : item.error ? "  ·  ERR" : "");
  $("#detail-url").textContent = item.url || "";
  const ruleName = ruleNameByRef(item.matched_rule);
  let scheme = "", query = "";
  try { const u = new URL(item.url || ""); scheme = u.protocol.replace(":", ""); query = u.search.replace(/^\?/, ""); } catch (e) {}
  const overview = overviewTable([
    ["URL", item.url || ""],
    ["Method", method],
    ["Status", item.error ? "Failed — " + item.error
      : item.status == null ? "Pending" : item.status + " " + statusText(item)],
    ["Protocol", scheme],
    ["Host", item.host || hostOf(item.url)],
    ["Path", path.split("?")[0]],
    ["Query", query],
    ["Started", formatStart(item.started_at)],
    ["Duration", formatDuration(item.duration_ms)],
    ["Type", item.resource_type || ""],
    ["Request size", formatBytes(bodyBytes(item.request_body).length +
      headersToText(item.request_headers).length)],
    ["Response size", formatBytes(itemSize(item))],
    ["Rule", ruleName
      ? ruleName + (item.action_taken ? " — " + (ACTION_LABELS[item.action_taken] || item.action_taken) : "")
      : "None matched"],
    ["Tab / target", /simulator/i.test(item.target_label || "") ? "" : (item.target_label || "")],
    ["Note", item.note || ""]
  ]);
  const hostItems = state.traffic.filter((i) => baseUrlOf(i) === baseUrlOf(item));
  $("#detail-content").innerHTML =
    stackHtml(item, method, path, ruleName) +
    '<div class="insp-sec insp-overview">' + overview + "</div>" +
    '<div class="insp-sec insp-request"><h3 class="insp-heading">Request headers</h3>' +
      headersTable(item.request_headers) +
      '<h3 class="insp-heading">Request body</h3>' + contentViewerHtml(item, "request") + "</div>" +
    '<div class="insp-sec insp-response"><h3 class="insp-heading">Response headers</h3>' +
      headersTable(item.response_headers) +
      '<h3 class="insp-heading">Response body</h3>' + contentViewerHtml(item, "response") + "</div>" +
    '<div class="insp-sec insp-summary"><h3 class="insp-heading">Overview</h3>' +
      overview + annotateHtml(item) +
      '<h3 class="insp-heading">This host — ' +
      esc(baseUrlOf(item)) + "</h3>" +
      aggregateOverview(hostItems, [["Host", hostNameOfBase(baseUrlOf(item))],
        ["Focused", isFocusedBase(baseUrlOf(item)) ? "Yes" : "No"]]) +
      schemaValidatorHtml(item) + trafficDiffHtml(item) + "</div>";
  applyTrafficMode();
}


/* ------------------ Detail: annotate, content viewers, schema ------------------ */

function annotateHtml(item) {
  return '<details class="detail-section annotate-box insp-sec insp-overview"><summary>Star &amp; note</summary>' +
    '<div class="stack-actions stack-actions--row">' +
    '<button type="button" class="btn btn--secondary btn--small" id="detail-mark" aria-pressed="' +
    (item.marked ? "true" : "false") + '">' + (item.marked ? "★ Starred" : "☆ Star this flow") + "</button></div>" +
    '<div class="field"><label for="detail-note">Note</label>' +
    '<input type="text" id="detail-note" value="' + esc(
      ui.noteDraftFor != null && sameId(ui.noteDraftFor, item.id) && ui.noteDraft != null
        ? ui.noteDraft : (item.note || "")) +
    '" placeholder="e.g. the call that breaks after login" autocomplete="off"></div>' +
    '<button type="button" class="btn btn--secondary btn--small" id="detail-note-save">Save note</button></details>';
}

function headerValue(headers, name) {
  if (!isPlainObject(headers)) return "";
  const key = Object.keys(headers).find((k) => k.toLowerCase() === name.toLowerCase());
  return key ? String(headers[key]) : "";
}

function kvTableHtml(pairs, emptyText) {
  if (!pairs.length) return '<p class="body-empty">' + esc(emptyText) + "</p>";
  return '<table class="headers-table"><tbody>' + pairs.map(([k, v]) =>
    '<tr><th scope="row">' + esc(k) + "</th><td>" + esc(v) + "</td></tr>").join("") +
    "</tbody></table>";
}

function parseCookies(item, kind) {
  const pairs = [];
  if (kind === "request") {
    const raw = headerValue(item.request_headers, "cookie");
    for (const part of raw.split(";")) {
      const i = part.indexOf("=");
      if (i > 0) pairs.push([part.slice(0, i).trim(), part.slice(i + 1).trim()]);
    }
  } else {
    // Set-Cookie may arrive joined; split on commas that precede a name=.
    const raw = headerValue(item.response_headers, "set-cookie");
    for (const cookie of raw.split(/,(?=[^;,=]+?=)/)) {
      const bits = cookie.split(";").map((b) => b.trim()).filter(Boolean);
      if (!bits.length) continue;
      const i = bits[0].indexOf("=");
      if (i > 0) pairs.push([bits[0].slice(0, i), bits[0].slice(i + 1) +
        (bits.length > 1 ? "  (" + bits.slice(1).join("; ") + ")" : "")]);
    }
  }
  return pairs;
}

function parseForm(item, kind, body) {
  const pairs = [];
  const add = (text) => {
    try {
      for (const [k, v] of new URLSearchParams(text)) pairs.push([k, v]);
    } catch (e) { /* ignore */ }
  };
  if (kind === "request") {
    try {
      const u = new URL(item.url || "");
      if (u.search) for (const [k, v] of u.searchParams) pairs.push(["?" + k, v]);
    } catch (e) { /* ignore */ }
  }
  const ct = headerValue(kind === "request" ? item.request_headers : item.response_headers, "content-type");
  if (/x-www-form-urlencoded/i.test(ct) || /^[^=&\s]+=[^&]*(&[^=&\s]+=[^&]*)*$/.test(String(body || "").trim())) {
    add(String(body || ""));
  }
  return pairs;
}

function parseMultipart(item, kind, body) {
  const ct = headerValue(kind === "request" ? item.request_headers : item.response_headers, "content-type");
  const m = ct.match(/boundary="?([^";]+)"?/i);
  if (!m || !body) return null;
  const parts = String(body).split("--" + m[1]).slice(1)
    .filter((part) => !part.startsWith("--"));
  if (!parts.length) return null;
  return parts.map((part, idx) => {
    const splitAt = part.indexOf("\r\n\r\n") >= 0 ? part.indexOf("\r\n\r\n") : part.indexOf("\n\n");
    const head = splitAt >= 0 ? part.slice(0, splitAt) : "";
    const content = splitAt >= 0 ? part.slice(splitAt).replace(/^\r?\n\r?\n/, "").replace(/\r?\n$/, "") : part;
    const name = (head.match(/name="([^"]*)"/i) || [])[1] || ("part " + (idx + 1));
    const filename = (head.match(/filename="([^"]*)"/i) || [])[1];
    const type = (head.match(/content-type:\s*([^\r\n]+)/i) || [])[1];
    return [name + (filename ? " (file: " + filename + ")" : "") + (type ? " · " + type : ""),
      content.length > 2000 ? content.slice(0, 2000) + "… (" + content.length + " chars)" : content];
  });
}

function parseGraphQL(body) {
  if (!body) return null;
  let obj = null;
  try { obj = JSON.parse(body); } catch (e) { /* maybe raw query */ }
  const one = (o) => {
    if (isPlainObject(o) && (typeof o.query === "string" || o.operationName)) {
      return { operation: o.operationName || "(anonymous)", query: o.query || "",
        variables: o.variables != null ? JSON.stringify(o.variables, null, 2) : "" };
    }
    return null;
  };
  if (Array.isArray(obj)) {
    const ops = obj.map(one).filter(Boolean);
    return ops.length ? ops : null;
  }
  const single = one(obj);
  if (single) return [single];
  if (/^\s*(query|mutation|subscription|fragment)\b/.test(String(body))) {
    return [{ operation: "(raw document)", query: String(body), variables: "" }];
  }
  return null;
}

function bodyBytes(body) {
  const text = typeof body === "string" ? body : (body == null ? "" : JSON.stringify(body));
  return new TextEncoder().encode(text);
}

function hexDump(body) {
  const bytes = bodyBytes(body).slice(0, 4096);
  const lines = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const chunk = Array.from(bytes.slice(off, off + 16));
    const hex = chunk.map((b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
    const ascii = chunk.map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : "·")).join("");
    lines.push(off.toString(16).padStart(8, "0") + "  " + hex + "  " + ascii);
  }
  return lines.join("\n") + (bodyBytes(body).length > 4096 ? "\n… (first 4 KB shown)" : "");
}

function base64Of(body) {
  const bytes = bodyBytes(body);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    bin += String.fromCharCode.apply(null, Array.from(bytes.slice(i, i + 8192)));
  }
  try { return btoa(bin); } catch (e) { return ""; }
}

function imageDataUrl(item, kind, body) {
  const headers = kind === "request" ? item.request_headers : item.response_headers;
  const ct = headerValue(headers, "content-type").split(";")[0].trim().toLowerCase();
  const extra = kind === "response"
    ? (item.response_body_base64 || item.body_base64 || "") : (item.request_body_base64 || "");
  if (typeof body === "string" && /^data:image\//i.test(body.trim())) return body.trim();
  if (extra && ct.startsWith("image/")) return "data:" + ct + ";base64," + extra;
  if (!ct.startsWith("image/") || typeof body !== "string") return "";
  const compact = body.replace(/\s+/g, "");
  if (compact.length >= 32 && /^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
    return "data:" + ct + ";base64," + compact;
  }
  return "";
}

/* Tabbed content viewer: Pretty/JSON, Form, Multipart, Cookies, GraphQL,
   Raw/Hex/Base64, Image — only the tabs that have something to show. */
function contentViewerHtml(item, kind) {
  const body = kind === "request" ? item.request_body : item.response_body;
  const emptyText = kind === "request" ? "No request body." : "No response body (yet).";
  const form = parseForm(item, kind, body);
  const multipart = parseMultipart(item, kind, body);
  const cookies = parseCookies(item, kind);
  const graphql = kind === "request" ? parseGraphQL(body) : null;
  const img = imageDataUrl(item, kind, body);
  const tabs = [["pretty", "Pretty / JSON"]];
  if (form.length) tabs.push(["form", "Form"]);
  if (multipart) tabs.push(["multipart", "Multipart"]);
  if (cookies.length) tabs.push(["cookies", "Cookies"]);
  if (graphql) tabs.push(["graphql", "GraphQL"]);
  if (img) tabs.push(["image", "Image"]);
  tabs.push(["raw", "Raw / Hex / Base64"]);
  let active = ui.contentTabs[kind] || "pretty";
  if (!tabs.some(([id]) => id === active)) active = "pretty";

  const panel = (id, html) =>
    '<div class="content-panel" data-content-panel="' + kind + ":" + id + '"' +
    (id === active ? "" : " hidden") + ">" + html + "</div>";

  let html = '<div class="content-tabs" role="tablist" aria-label="' + kind + ' body view">' +
    tabs.map(([id, label]) =>
      '<button type="button" role="tab" data-content-tab="' + kind + ":" + id +
      '" aria-selected="' + (id === active ? "true" : "false") + '"' +
      (id === active ? ' class="is-active"' : "") + ">" + esc(label) + "</button>").join("") +
    "</div>";
  html += panel("pretty", bodyBlock(body, emptyText));
  if (form.length) html += panel("form", kvTableHtml(form, "No form fields."));
  if (multipart) html += panel("multipart", kvTableHtml(multipart, "No parts."));
  if (cookies.length) html += panel("cookies", kvTableHtml(cookies, "No cookies."));
  if (graphql) {
    html += panel("graphql", graphql.map((op) =>
      '<p><strong>Operation:</strong> ' + esc(op.operation) + "</p>" +
      bodyBlock(op.query, "No query text.") +
      (op.variables ? "<p><strong>Variables</strong></p>" + bodyBlock(op.variables, "") : "")
    ).join(""));
  }
  if (img) {
    html += panel("image", '<img class="content-image" alt="Image response preview" src="' +
      esc(img) + '">');
  }
  const rawText = typeof body === "string" ? body : (body == null ? "" : JSON.stringify(body));
  html += panel("raw", rawText
    ? "<p><strong>Raw</strong></p>" + bodyBlock(rawText, "") +
      "<p><strong>Hex</strong> <span class=\"muted\">(" + bodyBytes(body).length + " bytes)</span></p>" +
      '<pre class="body-block">' + esc(hexDump(body)) + "</pre>" +
      "<p><strong>Base64</strong></p>" +
      '<pre class="body-block">' + esc(base64Of(body).slice(0, 20000)) + "</pre>"
    : '<p class="body-empty">' + esc(emptyText) + "</p>");
  return html;
}

function schemaValidatorHtml(item) {
  return '<details class="detail-section"><summary>Validate response against a JSON Schema</summary>' +
    '<div class="field"><label for="schema-input">JSON Schema</label>' +
    '<textarea id="schema-input" rows="5" spellcheck="false" ' +
    'placeholder=\'{"type":"object","required":["id"]}\'>' + esc(ui.schemaText) + "</textarea></div>" +
    '<div class="stack-actions stack-actions--row">' +
    '<button type="button" class="btn btn--secondary btn--small" id="schema-validate">Validate response body</button>' +
    '<span id="schema-result" aria-live="polite"></span></div></details>';
}

/* Original vs modified, when the backend recorded both copies.
   Field names are checked defensively across backend versions. */
function trafficDiffHtml(item) {
  const pairs = [
    ["Request", ["original_request_body", "request_body_original", "original_body"],
      ["modified_request_body", "request_body_modified", "modified_body"]],
    ["Response", ["original_response_body", "response_body_original"],
      ["modified_response_body", "response_body_modified"]]
  ];
  let html = "";
  for (const [label, beforeKeys, afterKeys] of pairs) {
    const beforeKey = beforeKeys.find((k) => item[k] != null);
    const afterKey = afterKeys.find((k) => item[k] != null);
    if (!beforeKey || !afterKey) continue;
    const before = prettyBody(item[beforeKey]);
    const after = prettyBody(item[afterKey]);
    html += '<div class="detail-section"><h3>' + label + " — original vs modified</h3>" +
      (before === after
        ? '<p class="body-empty">Identical — the rule did not change this ' + label.toLowerCase() + ".</p>"
        : lineDiffHtml(before, after)) + "</div>";
  }
  const headerPairs = [
    ["Request headers", item.original_request_headers, item.modified_request_headers],
    ["Response headers", item.original_response_headers, item.modified_response_headers]
  ];
  for (const [label, before, after] of headerPairs) {
    if (!isPlainObject(before) || !isPlainObject(after)) continue;
    const beforeText = headersToText(before);
    const afterText = headersToText(after);
    if (beforeText === afterText) continue;
    html += '<div class="detail-section"><h3>' + label + " — original vs modified</h3>" +
      lineDiffHtml(beforeText, afterText) + "</div>";
  }
  if (!html && (item.matched_rule || item.action_taken)) {
    html = '<div class="detail-section"><h3>Original vs modified</h3>' +
      '<p class="body-empty">A rule touched this traffic, but no before/after copy was recorded for it. ' +
      "Use “Why did the rule match?” for the preview instead.</p></div>";
  }
  return html;
}

function setDetailExtra(html) {
  ui.detailExtra = html;
  ui.detailExtraFor = ui.selectedTrafficId;
  const el = $("#detail-extra");
  if (el) el.innerHTML = html;
}

function shellQuote(text) {
  return "'" + String(text == null ? "" : text).replace(/'/g, "'\\''") + "'";
}

function trafficAsCurl(item) {
  const parts = ["curl", "-X", String(item.method || "GET").toUpperCase(), shellQuote(item.url || "")];
  if (isPlainObject(item.request_headers)) {
    for (const name of Object.keys(item.request_headers)) {
      if (/^(host|content-length|connection)$/i.test(name)) continue;
      parts.push("-H", shellQuote(name + ": " + item.request_headers[name]));
    }
  }
  if (item.request_body) parts.push("--data-raw", shellQuote(item.request_body));
  return parts.join(" ");
}

async function replayTraffic() {
  const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
  if (!item) return;
  setDetailExtra('<p class="muted">Replaying the request…</p>');
  try {
    const data = await post("/api/replay", { traffic_id: item.id });
    setDetailExtra('<div class="test-result"><h4>Replay result</h4>' +
      (data && data.error
        ? '<p><span class="regex-bad">✗ ' + esc(data.error) + "</span></p>"
        : "<p>Status <strong>" + esc(data && data.status != null ? data.status : "—") + "</strong>" +
          (item.status != null ? ' <span class="muted">(originally ' + esc(item.status) + ")</span>" : "") + "</p>") +
      (data && data.body ? bodyBlock(data.body, "") : "") + "</div>");
  } catch (err) {
    setDetailExtra('<div class="form-error">Replay failed: ' + esc(err.message) + "</div>");
  }
}

async function whyRuleMatched() {
  const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
  if (!item) return;
  const rule = state.rules.find((r) =>
    sameId(r.id, item.matched_rule) || r.name === item.matched_rule);
  if (!rule) {
    setDetailExtra('<div class="test-result"><h4>Why did the rule match?</h4>' +
      "<p>No rule is recorded for this request, so there is nothing to explain. " +
      "Open a rule in the editor and use its test bench to check a draft against this request.</p></div>");
    return;
  }
  setDetailExtra('<p class="muted">Asking the matcher to explain itself…</p>');
  try {
    const data = await post("/api/rules/test", { rule, traffic_id: item.id });
    setDetailExtra(testResultHtml(data, "Why “" + (rule.name || "the rule") + "” matched"));
  } catch (err) {
    setDetailExtra('<div class="form-error">Couldn\'t get the explanation: ' + esc(err.message) + "</div>");
  }
}

function selectTraffic(id) {
  if (!sameId(id, ui.selectedTrafficId)) { ui.detailExtra = ""; ui.detailExtraFor = null; }
  ui.selectedTrafficId = id;
  ui.selectedNode = null;
  ui.selectionCleared = false;
  ui.detailSignature = "";
  renderTraffic();
}
function selectNode(node) {
  ui.selectedNode = node;
  ui.selectedTrafficId = null;
  ui.selectionCleared = false;
  ui.inspectorTab = "overview";
  ui.detailSignature = "";
  delete renderSignatures.traffic;
  renderTraffic();
}
function clearSelection() {
  ui.selectedTrafficId = null;
  ui.selectedNode = null;
  ui.selectionCleared = true;
  ui.detailSignature = "";
  delete renderSignatures.traffic;
  renderTraffic();
}

/* Charles right-click menu for hosts, tree leaves and sequence rows. */
function closeContextMenu() { const m = $("#context-menu"); if (m) m.hidden = true; }
function openContextMenu(x, y, items) {
  const menu = $("#context-menu");
  if (!menu) return;
  menu.innerHTML = items.map((it) => it === "-"
    ? '<div class="ctx-sep" role="separator"></div>'
    : '<button type="button" class="ctx-item" role="menuitem" data-ctx="' + esc(it.id) + '"' +
      (it.arg != null ? ' data-ctx-arg="' + esc(it.arg) + '"' : "") + ">" +
      esc(it.label) + "</button>").join("");
  menu.hidden = false;
  menu.style.left = Math.min(x, window.innerWidth - menu.offsetWidth - 8) + "px";
  menu.style.top = Math.min(y, window.innerHeight - menu.offsetHeight - 8) + "px";
  const first = menu.querySelector(".ctx-item");
  if (first) first.focus();
}
function hostContextItems(base) {
  return [
    { id: "focus", arg: base, label: isFocusedBase(base) ? "Unfocus Host" : "Focus Host" },
    "-",
    { id: "copy-host", arg: base, label: "Copy Base URL" },
    { id: "rule-host", arg: base, label: "Create Rule for Host…" }
  ];
}
function trafficContextItems(item) {
  const base = baseUrlOf(item);
  return [
    { id: "focus", arg: base, label: isFocusedBase(base) ? "Unfocus Host" : "Focus Host" },
    "-",
    { id: "rule", label: "Create Rule…" },
    { id: "copy-url", label: "Copy URL" },
    { id: "copy-curl", label: "Copy cURL" },
    "-",
    { id: "replay", label: "Repeat" },
    { id: "repeat", label: "Repeat…" },
    { id: "compose", label: "Compose…" },
    "-",
    { id: "star", label: item.marked ? "Unstar" : "Star" },
    { id: "snippets", label: "Export Code…" }
  ];
}
async function runContextAction(id, arg) {
  closeContextMenu();
  const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
  if (id === "focus") { toggleFocusHost(arg); return; }
  if (id === "copy-host") { copyText(arg, "Base URL"); return; }
  if (id === "rule-host") {
    const draft = blankRule();
    draft.name = "Rule for " + hostNameOfBase(arg);
    draft.match.host_contains = hostNameOfBase(arg);
    showView("rules");
    openRuleEditor(null, draft);
    return;
  }
  if (!item) return;
  if (id === "rule") createRuleFromTraffic();
  else if (id === "copy-url") copyText(item.url || "", "URL");
  else if (id === "copy-curl") copyText(trafficAsCurl(item), "cURL command");
  else if (id === "replay") replayTraffic();
  else if (id === "repeat") composeFromTraffic(true);
  else if (id === "compose") composeFromTraffic(false);
  else if (id === "star") annotateTraffic(item.id, !item.marked, item.note || "");
  else if (id === "snippets") exportSnippets();
}

/** Turn a captured response into a ready-to-edit replace_response rule. */
function createRuleFromTraffic() {
  const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
  if (!item) return;
  // Drop headers that would contradict a replaced body.
  const headers = {};
  if (isPlainObject(item.response_headers)) {
    for (const key of Object.keys(item.response_headers)) {
      if (!/^(content-length|content-encoding|transfer-encoding|connection)$/i.test(key)) {
        headers[key] = item.response_headers[key];
      }
    }
  }
  const draft = blankRule();
  draft.name = "Fake response for " + (item.path || pathOf(item.url) || item.host || "request");
  draft.match.methods = item.method ? [String(item.method).toUpperCase()] : [];
  draft.match.host_contains = item.host || hostOf(item.url);
  draft.match.path_contains = (item.path || pathOf(item.url)).split("?")[0];
  draft.action = {
    type: "replace_response",
    status: item.status || 200,
    headers,
    body: typeof item.response_body === "string" ? prettyBody(item.response_body) : ""
  };
  showView("rules");
  openRuleEditor(null, draft);
  toast("Rule drafted from that response — tweak the body, then save.");
}

/* --------------------------- Rules view --------------------------- */

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const RESOURCE_TYPES = ["Document", "Stylesheet", "Script", "Image", "Media", "Font",
  "XHR", "Fetch", "WebSocket", "Manifest", "Other"];

const ACTION_HINTS = {
  pass: "The request goes through untouched. Useful with a delay to test slow networks, or just to label traffic.",
  set_status: "Keep the real response body, but change the status code — e.g. 500 to imitate a server crash, or 401 for an expired login.",
  replace_response: "Answer with exactly this status, headers and body. The real server is never asked.",
  patch_json: "Let the real response arrive, then edit fields inside its JSON before the app sees it. Paths look like $.user.name or $.items[0].price.",
  set_headers: "Add or overwrite response headers (one “Name: value” per line), and optionally remove some by name.",
  modify_request: "Change the request on its way out — a different URL, method, headers or body. Blank fields keep the original value.",
  redirect: "Send the app somewhere else instead, e.g. a staging server or a local mock.",
  fail: "Kill the request with a network error, as if the connection dropped.",
  modify_response: "Let the real response arrive, then change any mix of status, headers, body, JSON fields and find/replace before the app sees it. Blank parts keep the real values.",
  local_file: "Answer from a file on this computer — the real server is never asked. Turn on templating to use captured values like {{id}} in the file.",
  local_directory: "Map request paths onto files in a folder on this computer, e.g. /home/feed → <folder>/home/feed.json. Great for a whole mock API.",
  remote_map: "Send matching requests to a different base address instead — staging, a colleague's machine, or the local servlet — and bring the answer back.",
  pipeline: "Do one thing to the request on its way out AND one thing to the response on its way back, in a single rule.",
  sequence: "Answer differently each time the rule matches, cycling through the steps. Great for “fails twice, then works” retry tests. Steps are JSON actions, e.g. [{\"type\":\"set_status\",\"status\":500},{\"type\":\"pass\"}]."
};

function blankRule() {
  const priorities = state.rules.map((r) => Number(r.priority) || 0);
  return {
    id: uid("rule"),
    name: "",
    enabled: true,
    priority: priorities.length ? Math.max.apply(null, priorities) + 10 : 100,
    scenario_id: null,
    delay_ms: 0,
    tags: [], folder: "", mode: "auto", break_limit: null, delay_jitter_ms: 0,
    cutoff: { max_hits: null, skip_first: 0, every_nth: 0, probability_percent: 100, ttl_seconds: null },
    match: {
      methods: [], host_contains: "", path_contains: "", url_regex: "",
      query_contains: "", header_name: "", header_value_contains: "",
      body_contains: "", graphql_operation: "", resource_types: [],
      host_glob: "", path_glob: "", query_params: [], query_mode: "subset",
      query_ignore: [], header_matchers: [], body_regex: "",
      content_type_contains: "", response_statuses: [], response_status_classes: []
    },
    action: { type: "set_status", status: 500 }
  };
}

function normaliseRule(rule) {
  const base = blankRule();
  const r = Object.assign(base, cloneJson(rule || {}));
  r.match = Object.assign(base.match, (rule && cloneJson(rule.match)) || {});
  r.cutoff = Object.assign(base.cutoff, (rule && cloneJson(rule.cutoff)) || {});
  r.action = Object.assign({ type: "pass" }, (rule && cloneJson(rule.action)) || {});
  for (const key of ["methods", "resource_types", "query_params", "query_ignore",
      "header_matchers", "response_statuses", "response_status_classes"]) {
    if (!Array.isArray(r.match[key])) r.match[key] = [];
  }
  if (!Array.isArray(r.tags)) r.tags = r.tags ? [String(r.tags)] : [];
  if (!MODE_LABELS[r.mode]) r.mode = "auto";
  if (!["subset", "exact"].includes(r.match.query_mode)) r.match.query_mode = "subset";
  // Legacy single-header matcher becomes a header-matcher row in the editor.
  if (!r.match.header_matchers.length && r.match.header_name) {
    r.match.header_matchers = [{ name: r.match.header_name,
      value: r.match.header_value_contains || "", mode: "contains" }];
  }
  return r;
}

function ruleStats(ruleId) {
  return (state.rule_stats && state.rule_stats[ruleId]) || null;
}

function ruleSummary(rule) {
  const m = rule.match || {};
  const parts = [];
  if (m.methods && m.methods.length) parts.push(m.methods.join("/"));
  if (m.host_contains) parts.push(m.host_contains);
  if (m.path_contains) parts.push(m.path_contains);
  if (m.query_contains) parts.push("?" + m.query_contains);
  if (m.graphql_operation) parts.push("GraphQL " + m.graphql_operation);
  if (m.url_regex) parts.push("regex " + m.url_regex);
  if (m.body_contains) parts.push("body contains “" + m.body_contains + "”");
  if (m.header_name) parts.push("header " + m.header_name);
  if (m.host_glob) parts.push("host ~ " + m.host_glob);
  if (m.path_glob) parts.push("path ~ " + m.path_glob);
  if (m.query_params && m.query_params.length) {
    parts.push("?" + m.query_params.map((q) => q.name + (q.mode === "any" ? "" : "=" + q.value)).join("&"));
  }
  if (m.header_matchers && m.header_matchers.length) {
    parts.push(m.header_matchers.map((h) => "header " + h.name).join(", "));
  }
  if (m.content_type_contains) parts.push("type " + m.content_type_contains);
  if (m.response_statuses && m.response_statuses.length) {
    parts.push("on status " + m.response_statuses.join("/"));
  }
  if (m.response_status_classes && m.response_status_classes.length) {
    parts.push("on " + m.response_status_classes.join("/"));
  }
  if (m.resource_types && m.resource_types.length) parts.push(m.resource_types.join(", "));
  const matchText = parts.length ? parts.join(" · ") : "every request";
  const delay = Number(rule.delay_ms) > 0
    ? " · +" + rule.delay_ms + " ms" + (Number(rule.delay_jitter_ms) > 0 ? " ±" + rule.delay_jitter_ms + " jitter" : "") + " delay" : "";
  const mode = rule.mode && rule.mode !== "auto" ? " · " + MODE_LABELS[rule.mode] : "";
  return matchText + "  →  " + (ACTION_LABELS[(rule.action || {}).type] || "Pass") + delay + mode;
}

function sortedRules() {
  return state.rules.slice().sort((a, b) =>
    (Number(a.priority) || 0) - (Number(b.priority) || 0) ||
    String(a.name).localeCompare(String(b.name)));
}

function ruleMatchesFilters(rule) {
  const text = ($("#rules-search") ? $("#rules-search").value : "").trim().toLowerCase();
  const tag = $("#rules-tag-filter") ? $("#rules-tag-filter").value : "";
  const folder = $("#rules-folder-filter") ? $("#rules-folder-filter").value : "";
  if (tag && !(rule.tags || []).includes(tag)) return false;
  if (folder && (rule.folder || "") !== folder) return false;
  if (text) {
    const haystack = [rule.name, rule.folder, (rule.tags || []).join(" "),
      ruleSummary(rule), (rule.action || {}).type].join(" ").toLowerCase();
    if (!haystack.includes(text)) return false;
  }
  return true;
}

function refreshRuleFilterOptions() {
  const tags = Array.from(new Set(state.rules.flatMap((r) => r.tags || []))).sort();
  const folders = Array.from(new Set(state.rules.map((r) => r.folder).filter(Boolean))).sort();
  const fill = (sel, values, allLabel) => {
    const el = $(sel); if (!el) return;
    const current = el.value;
    el.innerHTML = '<option value="">' + allLabel + "</option>" +
      values.map((v) => '<option value="' + esc(v) + '">' + esc(v) + "</option>").join("");
    el.value = values.includes(current) ? current : "";
  };
  fill("#rules-tag-filter", tags, "All tags");
  fill("#rules-folder-filter", folders, "All folders");
  const datalist = $("#folder-suggestions");
  if (datalist) datalist.innerHTML = folders.map((f) => '<option value="' + esc(f) + '">').join("");
}

function renderRules() {
  refreshRuleFilterOptions();
  const liveIds = new Set(state.rules.map((r) => String(r.id)));
  for (const id of Array.from(ui.selectedRules)) {
    if (!liveIds.has(id)) ui.selectedRules.delete(id);
  }
  const signature = JSON.stringify([state.rules, state.scenarios, state.rule_stats,
    ui.editingRuleId, Array.from(ui.selectedRules).sort(),
    $("#rules-search") ? $("#rules-search").value : "",
    $("#rules-tag-filter") ? $("#rules-tag-filter").value : "",
    $("#rules-folder-filter") ? $("#rules-folder-filter").value : ""]);
  if (unchanged("rules", signature)) return;
  const list = $("#rules-list");
  const all = sortedRules();
  const rules = all.filter(ruleMatchesFilters);
  $("#rules-empty").hidden = all.length > 0;
  const meta = $("#rules-meta");
  if (meta) {
    meta.textContent = all.length === 0 ? "" :
      "Showing " + rules.length + " of " + all.length + " rules" +
      (ui.selectedRules.size ? " · " + ui.selectedRules.size + " selected" : "") + ".";
  }
  const undoBtn = $("#undo-rules-btn");
  if (undoBtn) undoBtn.disabled = ui.undoStack.length === 0;
  if (all.length && !rules.length) {
    list.innerHTML = '<div class="empty-state"><h2>No rules match those filters</h2>' +
      "<p>Try a shorter search, or clear the tag/folder filters.</p></div>";
    return;
  }
  list.innerHTML = rules.map((rule) => {
    const scenario = state.scenarios.find((sc) => sameId(sc.id, rule.scenario_id));
    const stats = ruleStats(rule.id);
    const hits = stats ? (stats.intercepted || 0) : 0;
    const statsText = "hits " + hits +
      (hits > 0 ? " — matched" : " — not intercepted yet") +
      " · seen " + (stats ? (stats.seen || 0) : 0) +
      " · intercepted " + hits +
      (stats && stats.remaining != null ? " · " + stats.remaining + " left in budget" : "") +
      (stats && stats.last_hit_at ? " · last hit " + formatTime(stats.last_hit_at) : "") +
      (stats && stats.last_match_at && stats.last_match_at !== stats.last_hit_at
        ? " · last match (observed) " + formatTime(stats.last_match_at) : "");
    return '<div class="rule-item' + (rule.enabled ? "" : " is-disabled") +
      (rule.id === ui.editingRuleId ? " is-editing" : "") + '" data-rule-id="' + esc(rule.id) + '">' +
      '<input type="checkbox" class="rule-select" data-rule-select="' + esc(rule.id) + '"' +
      (ui.selectedRules.has(String(rule.id)) ? " checked" : "") +
      ' aria-label="Select rule ' + esc(rule.name) + ' for bulk actions">' +
      '<label class="switch-row rule-toggle" title="' + (rule.enabled ? "Disable" : "Enable") + ' this rule">' +
      '<input type="checkbox" data-rule-toggle="' + esc(rule.id) + '"' + (rule.enabled ? " checked" : "") +
      ' aria-label="Enable rule ' + esc(rule.name) + '"><span class="switch" aria-hidden="true"></span></label>' +
      '<div class="rule-main"><div class="rule-name">' + esc(rule.name || "(unnamed rule)") +
      ' <span class="priority-chip" title="Priority — lower runs first">#' + esc(rule.priority == null ? "—" : rule.priority) + "</span>" +
      ' <span class="action-chip">' + esc(ACTION_LABELS[(rule.action || {}).type] || "Pass") + "</span>" +
      " " + stageBadge((rule.action || {}).type) +
      (rule.mode && rule.mode !== "auto" ? ' <span class="mode-chip">' + esc(MODE_LABELS[rule.mode]) + "</span>" : "") +
      (scenario ? ' <span class="scenario-chip">' + esc(scenario.name) +
        (rule.enabled && !scenario.enabled ? " — scenario OFF, rule inactive" : "") + "</span>" : "") +
      (rule.folder ? ' <span class="folder-chip">' + esc(rule.folder) + "</span>" : "") +
      (rule.tags || []).map((t) => ' <span class="tag-chip">' + esc(t) + "</span>").join("") +
      '</div><div class="rule-summary" title="' + esc(ruleSummary(rule)) + '">' + esc(ruleSummary(rule)) + "</div>" +
      '<div class="rule-stats">' + esc(statsText) + "</div>" +
      "</div>" +
      '<div class="rule-actions">' +
      '<button type="button" class="btn btn--secondary btn--small" data-rule-edit="' + esc(rule.id) + '">Edit</button>' +
      '<button type="button" class="btn btn--secondary btn--small" data-rule-duplicate="' + esc(rule.id) + '">Clone</button>' +
      (stats ? '<button type="button" class="btn btn--secondary btn--small" data-rule-reset="' + esc(rule.id) + '" title="Reset this rule\'s hit counters and budget">Reset counters</button>' : "") +
      '<button type="button" class="btn btn--danger btn--small" data-rule-delete="' + esc(rule.id) + '">Delete</button>' +
      "</div></div>";
  }).join("");
}

/* Undo: every rule/scenario mutation snapshots the previous state first.
   Undo restores it through the same endpoints the edit used. */
function pushUndoSnapshot() {
  ui.undoStack.push({ rules: cloneJson(state.rules), scenarios: cloneJson(state.scenarios) });
  if (ui.undoStack.length > 20) ui.undoStack.shift();
  const btn = $("#undo-rules-btn");
  if (btn) btn.disabled = false;
}

async function performUndo() {
  const snapshot = ui.undoStack.pop();
  if (!snapshot) { toast("Nothing to undo."); return; }
  try {
    await post("/api/import/rules", { rules: snapshot.rules, scenarios: snapshot.scenarios });
    toast("Undone — back to how it was.", "success");
  } catch (e) {
    ui.undoStack.push(snapshot);
    toast("Undo failed: " + e.message, "error");
  }
  await fetchState();
}

async function saveAllRules(rules, successMessage, options) {
  const opts = options || {};
  if (!opts.skipUndo) pushUndoSnapshot();
  try {
    await post("/api/rules", { rules });
  } catch (err) {
    if (!opts.skipUndo) ui.undoStack.pop();
    toast(err.message || String(err), "error");
    for (const key of Object.keys(renderSignatures)) delete renderSignatures[key];
    await fetchState();
    throw err;
  }
  if (successMessage) {
    if (opts.skipUndo) toast(successMessage, "success");
    else toast(successMessage, "success", "Undo", performUndo);
  }
  await fetchState();
}

/** Replace rules+scenarios together (scenario clone, chaos presets, import). */
async function saveRulesAndScenarios(rules, scenarios, successMessage) {
  pushUndoSnapshot();
  try {
    await post("/api/import/rules", { rules, scenarios });
  } catch (err) {
    ui.undoStack.pop();
    toast(err.message || String(err), "error");
    await fetchState();
    throw err;
  }
  if (successMessage) toast(successMessage, "success", "Undo", performUndo);
  await fetchState();
}

function buildChips(containerId, values, name) {
  $(containerId).innerHTML = values.map((v) =>
    '<label class="chip-check"><input type="checkbox" name="' + name + '" value="' + esc(v) +
    '"><span>' + esc(v) + "</span></label>").join("");
}

function setChips(name, selected) {
  const wanted = new Set((selected || []).map((v) => String(v).toLowerCase()));
  $$('input[name="' + name + '"]').forEach((input) => {
    input.checked = wanted.has(input.value.toLowerCase());
  });
}

function getChips(name) {
  return $$('input[name="' + name + '"]:checked').map((input) => input.value);
}

/* ----- Rule editor ----- */

function openRuleEditor(ruleId, draft) {
  const existing = ruleId ? state.rules.find((r) => sameId(r.id, ruleId)) : null;
  const rule = draft ? normaliseRule(draft)
    : existing ? normaliseRule(existing)
    : blankRule();
  ui.editingRuleId = draft || !ruleId ? "__new" : ruleId;
  ui.editorDraftId = rule.id;
  ui.editorOriginal = existing ? cloneJson(existing) : (draft ? cloneJson(draft) : null);

  $("#rule-editor").hidden = false;
  $("#editor-title").textContent = ui.editingRuleId === "__new" ? "New rule" : "Edit rule";
  $("#rule-form-error").hidden = true;
  $("#rule-test-result").innerHTML = "";
  $("#rule-name").value = rule.name || "";
  $("#rule-tags").value = (rule.tags || []).join(", ");
  $("#rule-folder").value = rule.folder || "";
  $("#rule-priority").value = rule.priority == null ? 100 : rule.priority;
  $("#rule-enabled").checked = rule.enabled !== false;
  $("#rule-mode").value = rule.mode || "auto";
  $("#rule-break-limit").value = rule.break_limit == null ? "" : rule.break_limit;
  $("#rule-delay").value = rule.delay_ms || 0;
  $("#rule-script-enabled").checked = !!rule.script_enabled;
  $("#rule-script-stage").value = rule.script_stage || "response";
  $("#rule-script").value = rule.script || "";
  $("#rule-delay-jitter").value = rule.delay_jitter_ms || 0;
  const cutoff = rule.cutoff || {};
  $("#cutoff-max-hits").value = cutoff.max_hits == null ? "" : cutoff.max_hits;
  $("#cutoff-skip-first").value = cutoff.skip_first || 0;
  $("#cutoff-every-nth").value = cutoff.every_nth || 0;
  $("#cutoff-probability").value = cutoff.probability_percent == null ? 100 : cutoff.probability_percent;
  $("#cutoff-ttl").value = cutoff.ttl_seconds == null ? "" : cutoff.ttl_seconds;

  const scenarioSelect = $("#rule-scenario");
  scenarioSelect.innerHTML = '<option value="">None — always on its own</option>' +
    state.scenarios.map((sc) =>
      '<option value="' + esc(sc.id) + '">' + esc(sc.name) + "</option>").join("");
  scenarioSelect.value = rule.scenario_id || "";

  setChips("match-method", rule.match.methods);
  setChips("match-type", rule.match.resource_types);
  setChips("match-status-class", (rule.match.response_status_classes || [])
    .map((c) => String(c).toLowerCase().replace(/x+$/, "xx")));
  $("#match-host").value = rule.match.host_contains || "";
  $("#match-path").value = rule.match.path_contains || "";
  $("#match-host-glob").value = rule.match.host_glob || "";
  $("#match-path-glob").value = rule.match.path_glob || "";
  $("#match-query").value = rule.match.query_contains || "";
  $("#match-query-mode").value = rule.match.query_mode || "subset";
  $("#match-query-ignore").value = (rule.match.query_ignore || []).join(", ");
  $("#match-graphql").value = rule.match.graphql_operation || "";
  $("#match-body").value = rule.match.body_contains || "";
  $("#match-body-regex").value = rule.match.body_regex || "";
  $("#match-content-type").value = rule.match.content_type_contains || "";
  $("#match-regex").value = rule.match.url_regex || "";
  $("#match-response-statuses").value = (rule.match.response_statuses || []).join(", ");
  renderMatcherRows("#query-matcher-rows", "query", rule.match.query_params);
  renderMatcherRows("#header-matcher-rows", "header", rule.match.header_matchers);

  const selected = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
  const lastTraffic = state.traffic[state.traffic.length - 1];
  $("#regex-sample").value = (selected && selected.url) || (lastTraffic && lastTraffic.url) || "";
  const tbt = $("#test-bench-target"); if (tbt) tbt.textContent = selected
    ? "The request you selected in Traffic will be checked first, in detail."
    : "Tip: select a request in Traffic first to get a detailed check for that one request.";

  renderEditorStats(rule.id);
  $("#action-type").value = rule.action.type || "pass";
  renderActionFields(rule.action);
  updateMatchWarning();
  runRegexTest();
  renderRules();
  $("#rule-name").focus();
  $("#rule-editor").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function renderEditorStats(ruleId) {
  const box = $("#editor-stats");
  const stats = ruleStats(ruleId);
  if (!stats) { box.hidden = true; box.innerHTML = ""; box.dataset.html = ""; return; }
  box.hidden = false;
  const html = "<strong>Hit counters:</strong> seen " + (stats.seen || 0) +
    " · intercepted " + (stats.intercepted || 0) +
    (stats.remaining != null ? " · <strong>" + esc(stats.remaining) + " left</strong> in the hit budget" : "") +
    (stats.last_hit_at ? " · last hit " + esc(formatTime(stats.last_hit_at)) : "") +
    ' <button type="button" class="btn btn--secondary btn--small" id="editor-reset-counters">Reset counters</button>';
  if (box.dataset.html === html) return;
  box.dataset.html = html;
  box.innerHTML = html;
  $("#editor-reset-counters").addEventListener("click", () => resetRuleCounters(ruleId));
}

async function resetRuleCounters(ruleId) {
  try {
    await post("/api/rules/reset-counters", ruleId ? { rule_id: ruleId } : {});
    toast("Hit counters reset — the budget starts fresh.", "success");
    await fetchState();
    if (ruleId && !$("#rule-editor").hidden) renderEditorStats(ruleId);
  } catch (err) { toast(err.message, "error"); }
}

function closeRuleEditor() {
  ui.editingRuleId = null;
  ui.editorOriginal = null;
  $("#rule-editor").hidden = true;
  renderRules();
}

function fieldHtml(id, label, value, attrs, hint) {
  return '<div class="field"><label for="' + id + '">' + label + "</label>" +
    '<input type="text" id="' + id + '" value="' + esc(value == null ? "" : value) + '" ' +
    (attrs || "") + ">" + "" + "</div>";
}

function textareaHtml(id, label, value, rows, placeholder, hint, jsonEditor) {
  return '<div class="field"><label for="' + id + '">' + label + "</label>" +
    '<textarea id="' + id + '" rows="' + (rows || 5) + '" placeholder="' + esc(placeholder || "") +
    '" spellcheck="false"' + (jsonEditor ? ' data-json-editor="1"' : "") + ">" +
    esc(value == null ? "" : value) + "</textarea>" +
    "" + "</div>";
}

/* ---------- Reusable row editors (matchers, headers, find/replace) ---------- */

const MATCH_MODES = [
  ["exact", "is exactly"], ["contains", "contains"], ["regex", "matches regex"], ["any", "is present (any value)"]
];

function matcherRowHtml(kind, row) {
  const r = row || { name: "", value: "", mode: "exact" };
  return '<div class="row-editor matcher-row" data-kind="' + kind + '">' +
    '<input type="text" class="m-name" value="' + esc(r.name || "") + '" placeholder="' +
    (kind === "query" ? "parameter, e.g. country" : "header, e.g. x-app-version") +
    '" autocomplete="off" aria-label="Name">' +
    '<select class="m-mode" aria-label="How to compare">' +
    MATCH_MODES.map(([v, label]) =>
      '<option value="' + v + '"' + (r.mode === v ? " selected" : "") + ">" + label + "</option>").join("") +
    "</select>" +
    '<input type="text" class="m-value" value="' + esc(r.value || "") + '" placeholder="value" autocomplete="off" aria-label="Value">' +
    '<button type="button" class="btn btn--danger btn--small" data-remove-row aria-label="Remove this row">Remove</button></div>';
}

function renderMatcherRows(containerSel, kind, rows) {
  const container = $(containerSel);
  container.innerHTML = (rows && rows.length ? rows : []).map((r) => matcherRowHtml(kind, r)).join("");
  bindRowRemoveButtons(container);
}

function collectMatcherRows(containerSel, label, errors) {
  const out = [];
  $$(".matcher-row", $(containerSel)).forEach((row) => {
    const name = $(".m-name", row).value.trim();
    const value = $(".m-value", row).value;
    const mode = $(".m-mode", row).value;
    if (!name && !value.trim()) return;
    if (!name) { errors.push("A " + label + " row has a value but no name."); return; }
    if (mode !== "any" && value === "") {
      errors.push("The " + label + " “" + name + "” needs a value, or choose “is present (any value)”.");
    }
    if (mode === "regex" && value) {
      try { new RegExp(value); }
      catch (e) { errors.push("The regex for " + label + " “" + name + "” isn't valid: " + e.message); }
    }
    out.push({ name, value, mode });
  });
  return out;
}

function bindRowRemoveButtons(root) {
  $$("[data-remove-row]", root).forEach((btn) => {
    btn.onclick = () => btn.closest(".row-editor").remove();
  });
}

/* Header editor: add / edit / delete / enable rows, set or remove.
   Reads header_ops when present (preserves disabled rows), otherwise the
   plain headers object + remove list. */
function headerRowsFrom(actionLike) {
  const a = actionLike || {};
  if (Array.isArray(a.header_ops) && a.header_ops.length) {
    return a.header_ops.map((op) => ({
      name: op.name || "", value: op.value || "",
      enabled: op.enabled !== false, op: op.op === "remove" ? "remove" : "set"
    }));
  }
  const rows = [];
  if (isPlainObject(a.headers)) {
    for (const name of Object.keys(a.headers)) {
      rows.push({ name, value: a.headers[name], enabled: true, op: "set" });
    }
  }
  const removes = a.remove_headers || a.remove || [];
  if (Array.isArray(removes)) {
    for (const name of removes) rows.push({ name, value: "", enabled: true, op: "remove" });
  }
  return rows;
}

function headerRowHtml(row, allowRemoveOp) {
  const r = row || { name: "", value: "", enabled: true, op: "set" };
  return '<div class="row-editor header-row">' +
    '<label class="row-enable" title="Use this header"><input type="checkbox" class="h-enabled"' +
    (r.enabled !== false ? " checked" : "") + ' aria-label="Use this header"></label>' +
    '<input type="text" class="h-name" value="' + esc(r.name || "") + '" placeholder="header-name" autocomplete="off" spellcheck="false" aria-label="Header name">' +
    (allowRemoveOp
      ? '<select class="h-op" aria-label="Set or remove"><option value="set"' +
        (r.op !== "remove" ? " selected" : "") + '>set to</option><option value="remove"' +
        (r.op === "remove" ? " selected" : "") + ">remove</option></select>"
      : '<span class="row-op-fixed">set to</span>') +
    '<input type="text" class="h-value" value="' + esc(r.value || "") + '" placeholder="value" autocomplete="off" aria-label="Header value">' +
    '<button type="button" class="btn btn--danger btn--small" data-remove-row aria-label="Delete this header row">Delete</button></div>';
}

function headerEditorHtml(prefix, actionLike, options) {
  const opts = options || {};
  const rows = headerRowsFrom(actionLike);
  return '<div class="field"><span class="field-label">' + esc(opts.label || "Headers") + "</span>" +
    '<div class="header-editor" id="' + prefix + '-headers-editor" data-allow-remove="' +
    (opts.allowRemoveOp ? "1" : "") + '">' +
    rows.map((r) => headerRowHtml(r, opts.allowRemoveOp)).join("") + "</div>" +
    '<button type="button" class="btn btn--secondary btn--small" data-add-header="' + prefix + '">+ Add header</button>' +
    "" + "</div>";
}

function collectHeaderEditor(prefix, errors) {
  const container = $("#" + prefix + "-headers-editor");
  const headers = {};
  const headerOps = [];
  const removeHeaders = [];
  if (!container) return { headers, header_ops: headerOps, remove_headers: removeHeaders };
  $$(".header-row", container).forEach((row) => {
    const name = $(".h-name", row).value.trim();
    const value = $(".h-value", row).value;
    const enabled = $(".h-enabled", row).checked;
    const opSelect = $(".h-op", row);
    const op = opSelect ? opSelect.value : "set";
    if (!name && !value.trim()) return;
    if (!name) { errors.push("A header row has a value but no header name."); return; }
    if (/\s/.test(name)) errors.push("Header names can't contain spaces: “" + name + "”.");
    headerOps.push({ name, value: op === "remove" ? "" : value, enabled, op });
    if (!enabled) return;
    if (op === "remove") removeHeaders.push(name);
    else headers[name] = value;
  });
  return { headers, header_ops: headerOps, remove_headers: removeHeaders };
}

function findReplaceHtml(prefix, rows) {
  const list = Array.isArray(rows) ? rows : [];
  return '<div class="field"><span class="field-label">Find &amp; replace in the body</span>' +
    '<div id="' + prefix + '-find-replace">' + list.map(findReplaceRowHtml).join("") + "</div>" +
    '<button type="button" class="btn btn--secondary btn--small" data-add-find-replace="' + prefix + '">+ Add find &amp; replace</button>' +
    '</div>';
}

function findReplaceRowHtml(row) {
  const r = row || { find: "", replace: "", regex: false, enabled: true };
  return '<div class="row-editor find-replace-row">' +
    '<label class="row-enable" title="Use this replacement"><input type="checkbox" class="fr-enabled"' +
    (r.enabled !== false ? " checked" : "") + ' aria-label="Use this replacement"></label>' +
    '<input type="text" class="fr-find" value="' + esc(r.find || "") + '" placeholder="find" autocomplete="off" spellcheck="false" aria-label="Find">' +
    '<span class="row-arrow" aria-hidden="true">→</span>' +
    '<input type="text" class="fr-replace" value="' + esc(r.replace || "") + '" placeholder="replace with" autocomplete="off" spellcheck="false" aria-label="Replace with">' +
    '<label class="row-check"><input type="checkbox" class="fr-regex"' + (r.regex ? " checked" : "") + "> regex</label>" +
    '<button type="button" class="btn btn--danger btn--small" data-remove-row aria-label="Delete this row">Delete</button></div>';
}

function collectFindReplace(prefix, errors) {
  const container = $("#" + prefix + "-find-replace");
  if (!container) return [];
  const out = [];
  $$(".find-replace-row", container).forEach((row) => {
    const find = $(".fr-find", row).value;
    const replace = $(".fr-replace", row).value;
    const regex = $(".fr-regex", row).checked;
    const enabled = $(".fr-enabled", row).checked;
    if (!find && !replace) return;
    if (!find) { errors.push("A find & replace row needs something to find."); return; }
    if (regex) {
      try { new RegExp(find); }
      catch (e) { errors.push("The find & replace pattern “" + find + "” isn't a valid regex: " + e.message); }
    }
    out.push({ find, replace, regex, enabled });
  });
  return out;
}

function patchOpsHtml(prefix, ops) {
  const list = Array.isArray(ops) && ops.length ? ops : [{ op: "set", path: "$.", value: "" }];
  return '<div id="' + prefix + '-patch-ops">' + list.map(patchOpHtml).join("") + "</div>" +
    '<button type="button" class="btn btn--secondary btn--small" data-add-patch-op="' + prefix + '">+ Add another JSON edit</button>' +
    '';
}

function patchOpHtml(op) {
  const value = (op.value === undefined || op.value === "") ? "" : JSON.stringify(op.value);
  return '<div class="patch-op">' +
    '<div class="field"><label>Operation</label><select class="patch-op-kind">' +
    ["set", "remove", "merge"].map((kind) =>
      '<option value="' + kind + '"' + (op.op === kind ? " selected" : "") + ">" +
      (kind === "set" ? "Set" : kind === "remove" ? "Remove" : "Merge") + "</option>").join("") +
    "</select></div>" +
    '<div class="field"><label>JSON path</label><input type="text" class="patch-op-path" value="' +
    esc(op.path || "$.") + '" placeholder="$.user.subscribed" spellcheck="false"></div>' +
    '<div class="field"><label>Value (JSON)</label><input type="text" class="patch-op-value" value="' +
    esc(value == null ? "" : value) + '" placeholder="false" spellcheck="false"></div>' +
    '<button type="button" class="btn btn--danger btn--small patch-op-remove">Remove</button></div>';
}

function collectPatchOps(prefix, errors, required) {
  const container = $("#" + prefix + "-patch-ops");
  if (!container) return [];
  const rows = $$(".patch-op", container).filter((row) => {
    const path = $(".patch-op-path", row).value.trim();
    const value = $(".patch-op-value", row).value.trim();
    return path !== "$." && path !== "" || value !== "";
  });
  if (required && !rows.length) errors.push("Add at least one JSON edit, e.g. set $.user.subscribed to false.");
  return rows.map((row) => {
    const op = $(".patch-op-kind", row).value;
    const path = $(".patch-op-path", row).value.trim();
    const rawValue = $(".patch-op-value", row).value.trim();
    if (!path || path === "$" || path === "$.") {
      errors.push("Each JSON edit needs a path like $.user.subscribed.");
    }
    let value;
    if (op !== "remove") {
      if (rawValue === "") errors.push("The edit at " + (path || "?") + " needs a value.");
      try { value = JSON.parse(rawValue); }
      catch (e) { value = rawValue; }
    }
    return op === "remove" ? { op, path } : { op, path, value };
  });
}

/* Status field with a plain-language preset picker. */
function statusFieldHtml(prefix, value, options) {
  const opts = options || {};
  const presets = statusPresets();
  return '<div class="field status-field"><label for="' + prefix + '-status">' +
    esc(opts.label || "Status code") + "</label>" +
    '<div class="status-row">' +
    '<input type="number" id="' + prefix + '-status" min="100" max="599" value="' +
    esc(value == null ? (opts.allowBlank ? "" : 200) : value) + '"' +
    (opts.allowBlank ? ' placeholder="Keep real status"' : "") + ">" +
    '<select id="' + prefix + '-preset" data-status-preset="' + prefix + '" aria-label="Pick a status preset">' +
    '<option value="">Pick a preset…</option>' +
    presets.map((preset, i) =>
      '<option value="' + i + '">' + esc(preset.label || (preset.status + "")) + "</option>").join("") +
    "</select></div>" +
    '<p class="hint preset-note" id="' + prefix + '-preset-note">' +
    esc(opts.hint || "") +
    "</p></div>";
}

function bindStatusPresets(root) {
  $$("[data-status-preset]", root).forEach((select) => {
    select.addEventListener("change", () => {
      const prefix = select.dataset.statusPreset;
      const preset = statusPresets()[Number(select.value)];
      if (!preset) return;
      const statusInput = $("#" + prefix + "-status");
      if (statusInput) statusInput.value = preset.status;
      const note = $("#" + prefix + "-preset-note");
      if (note) note.textContent = preset.explanation || "";
      const scope = select.closest(".action-scope") || root;
      // Fill headers/body only when this action has those fields.
      if (preset.headers && Object.keys(preset.headers).length) {
        const editor = $("#" + prefix + "-headers-editor");
        if (editor) {
          for (const name of Object.keys(preset.headers)) {
            const existing = $$(".header-row", editor)
              .find((row) => $(".h-name", row).value.trim().toLowerCase() === name.toLowerCase());
            if (existing) {
              $(".h-value", existing).value = preset.headers[name];
              $(".h-enabled", existing).checked = true;
              const op = $(".h-op", existing); if (op) op.value = "set";
            } else {
              editor.insertAdjacentHTML("beforeend",
                headerRowHtml({ name, value: preset.headers[name], enabled: true, op: "set" },
                  editor.dataset.allowRemove === "1"));
              bindRowRemoveButtons(editor);
            }
          }
        }
      }
      if (preset.body != null && preset.body !== "") {
        const bodyField = $("#" + prefix + "-body");
        if (bodyField && bodyField.value.trim() &&
            bodyField.value.trim() !== String(preset.body).trim() &&
            !window.confirm("Replace the current body with the preset's example body?")) {
          return;
        }
        if (bodyField) {
          bodyField.value = prettyBody(preset.body);
          bodyField.dispatchEvent(new Event("input", { bubbles: true }));
          const enable = $("#" + prefix + "-body-enabled");
          if (enable) enable.checked = true;
        }
      }
    });
  });
}

/* ---------- Action editor (reused for pipeline sub-actions) ---------- */

const REQUEST_ACTION_TYPES = [
  ["", "Nothing — let the request go out as-is"],
  ["modify_request", "Modify the request"],
  ["redirect", "Redirect to a different URL"],
  ["replace_response", "Answer with a canned response"],
  ["local_file", "Answer from a local file"],
  ["local_directory", "Answer from a local folder"],
  ["remote_map", "Map to another server / servlet"],
  ["fail", "Fail the request"]
];
const RESPONSE_ACTION_TYPES = [
  ["", "Nothing — let the response arrive as-is"],
  ["modify_response", "Modify the response"],
  ["set_status", "Change the status code only"],
  ["patch_json", "Edit fields in the JSON response"],
  ["set_headers", "Add / change response headers only"],
  ["replace_response", "Replace the whole response"],
  ["fail", "Fail the request"]
];

function actionFieldsHtml(prefix, type, a) {
  a = a || { type };
  if (type === "set_status") {
    return '<div class="action-scope">' + statusFieldHtml(prefix, a.status == null ? 500 : a.status) + "</div>";
  }
  if (type === "replace_response") {
    return '<div class="action-scope">' +
      statusFieldHtml(prefix, a.status == null ? 200 : a.status) +
      headerEditorHtml(prefix, a, { label: "Response headers",
        hint: "Unticked rows are left out when you save." }) +
      textareaHtml(prefix + "-body", "Response body", a.body || "", 9,
        '{\n  "message": "Something went wrong"\n}',
        "Sent exactly as written. Use the JSON tree editor below the box to edit fields safely. Tip: “Create rule from this response” in Traffic starts from a real reply.", true) +
      "</div>";
  }
  if (type === "patch_json") {
    return '<div class="action-scope">' + patchOpsHtml(prefix, a.ops) + "</div>";
  }
  if (type === "set_headers") {
    return '<div class="action-scope">' +
      headerEditorHtml(prefix, a, { label: "Response headers", allowRemoveOp: true,
        hint: "“Set to” adds or overwrites; “remove” strips the header before the app sees it. Unticked rows are left out when you save." }) +
      "</div>";
  }
  if (type === "modify_request") {
    const setQuery = isPlainObject(a.set_query) ? a.set_query : {};
    return '<div class="action-scope"><div class="field-row">' +
      fieldHtml(prefix + "-method", "New method (blank = keep)", a.method || "", 'placeholder="POST" autocomplete="off"') +
      fieldHtml(prefix + "-url", "New URL (blank = keep)", a.url || "", 'placeholder="https://staging.example.com/api" autocomplete="off" spellcheck="false"') +
      "</div>" +
      headerEditorHtml(prefix, a, { label: "Request headers", allowRemoveOp: true,
        hint: "Unticked rows are kept in the rule but not applied." }) +
      '<details class="advanced"><summary>Query parameters to set / remove</summary>' +
      '<div id="' + prefix + '-set-query">' +
      Object.keys(setQuery).map((name) => kvRowHtml(name, setQuery[name])).join("") + "</div>" +
      '<button type="button" class="btn btn--secondary btn--small" data-add-kv="' + prefix + '">+ Set a query parameter</button>' +
      fieldHtml(prefix + "-remove-query", "Query parameters to remove (comma separated)",
        Array.isArray(a.remove_query) ? a.remove_query.join(", ") : "",
        'placeholder="ts, cachebuster" autocomplete="off"') +
      "</details>" +
      findReplaceHtml(prefix, a.find_replace) +
      fieldHtml(prefix + "-body-file", "…or take the body from a local file (path)",
        a.body_file || "", 'placeholder="/home/you/mocks/request.json" autocomplete="off" spellcheck="false"',
        "When set, the file's contents become the request body and the box below is ignored.") +
      textareaHtml(prefix + "-body", "New request body (blank = keep)", a.body || "", 7, "", "", true) +
      "</div>";
  }
  if (type === "modify_response") {
    return '<div class="action-scope">' +
      statusFieldHtml(prefix, a.status, { allowBlank: true, label: "New status code (blank = keep the real one)" }) +
      headerEditorHtml(prefix, a, { label: "Response headers", allowRemoveOp: true,
        hint: "Unticked rows are kept in the rule but not applied." }) +
      '<details class="advanced" open><summary>JSON field edits</summary>' +
      patchOpsHtml(prefix, a.patch_ops && a.patch_ops.length ? a.patch_ops : []) + "</details>" +
      findReplaceHtml(prefix, a.find_replace) +
      '<label class="switch-row"><input type="checkbox" id="' + prefix + '-body-enabled"' +
      (a.body != null ? " checked" : "") +
      '><span class="switch" aria-hidden="true"></span>' +
      "<span><strong>Replace the whole body</strong></span></label>" +
      textareaHtml(prefix + "-body", "Replacement body", a.body || "", 8, "", "", true) +
      "</div>";
  }
  if (type === "local_file") {
    return '<div class="action-scope">' +
      fieldHtml(prefix + "-path", "File on this computer", a.path || "",
        'placeholder="/home/you/mocks/home-feed.json" autocomplete="off" spellcheck="false"',
        "The file is read fresh for each match, so you can edit it between runs without touching the rule.") +
      '<div class="field-row">' + statusFieldHtml(prefix, a.status == null ? 200 : a.status) +
      fieldHtml(prefix + "-content-type", "Content-Type (blank = guess from file)",
        a.content_type || "", 'placeholder="application/json" autocomplete="off"') + "</div>" +
      headerEditorHtml(prefix, a, { label: "Extra response headers" }) +
      '<label class="switch-row"><input type="checkbox" id="' + prefix + '-template"' +
      (a.template ? " checked" : "") +
      '><span class="switch" aria-hidden="true"></span>' +
      "<span><strong>Treat the file as a template</strong></span></label>" +
      "</div>";
  }
  if (type === "local_directory") {
    return '<div class="action-scope">' +
      fieldHtml(prefix + "-dir", "Folder on this computer", a.dir || "",
        'placeholder="/home/you/mocks/api" autocomplete="off" spellcheck="false"',
        "Request paths map onto files in this folder: /home/feed looks for home/feed, then home/feed.json. Paths can't escape the folder.") +
      statusFieldHtml(prefix, a.status == null ? 200 : a.status) +
      headerEditorHtml(prefix, a, { label: "Extra response headers" }) +
      "</div>";
  }
  if (type === "remote_map") {
    const fallback = a.fallback || "fail";
    return '<div class="action-scope">' +
      fieldHtml(prefix + "-base-url", "Send matching requests to this base address", a.base_url || "",
        'placeholder="http://127.0.0.1:60001  or  https://staging.example.com" autocomplete="off" spellcheck="false"',
        "The request path and query are kept. Point this at the local servlet to serve your own files, or at staging to compare environments.") +
      fieldHtml(prefix + "-url-template", "…or build the exact URL from a template (optional)", a.url_template || "",
        'placeholder="https://staging.example.com{{path}}?src=tv" autocomplete="off" spellcheck="false"',
        "Use {{path}}, {{query}} and captured values like {{id}}. When set, it wins over the base address.") +
      '<div class="field-row">' +
      '<label class="switch-row"><input type="checkbox" id="' + prefix + '-forward-method"' +
      (a.forward_method !== false ? " checked" : "") + '><span class="switch" aria-hidden="true"></span><span><strong>Forward method</strong></span></label>' +
      '<label class="switch-row"><input type="checkbox" id="' + prefix + '-forward-headers"' +
      (a.forward_headers !== false ? " checked" : "") + '><span class="switch" aria-hidden="true"></span><span><strong>Forward headers</strong></span></label>' +
      '<label class="switch-row"><input type="checkbox" id="' + prefix + '-forward-body"' +
      (a.forward_body !== false ? " checked" : "") + '><span class="switch" aria-hidden="true"></span><span><strong>Forward body</strong></span></label>' +
      "</div>" +
      '<div class="field-row"><div class="field"><label for="' + prefix + '-timeout">Give up after (milliseconds)</label>' +
      '<input type="number" id="' + prefix + '-timeout" min="100" step="100" value="' +
      esc(a.timeout_ms == null ? 10000 : a.timeout_ms) + '"></div>' +
      '<div class="field"><label for="' + prefix + '-fallback">If the other server doesn\'t answer…</label>' +
      '<select id="' + prefix + '-fallback">' +
      [["fail", "Fail the request (network error)"],
       ["pass_original", "Fall back to the original server"],
       ["local", "Answer locally with the status/body below"]]
        .map(([v, label]) => '<option value="' + v + '"' + (fallback === v ? " selected" : "") + ">" + label + "</option>").join("") +
      "</select></div></div>" +
      '<details class="advanced"><summary>Local fallback answer</summary>' +
      statusFieldHtml(prefix + "-fb", a.fallback_status == null ? 502 : a.fallback_status, { label: "Fallback status code" }) +
      textareaHtml(prefix + "-fallback-body", "Fallback body", a.fallback_body || "", 4,
        '{"error":"upstream_unavailable"}', "", true) +
      "</details></div>";
  }
  if (type === "redirect") {
    return '<div class="action-scope">' + fieldHtml(prefix + "-url", "Redirect to URL", a.url || "",
      'placeholder="https://staging.example.com/api/home" autocomplete="off" spellcheck="false"',
      "The app is sent to this address instead of the original.") + "</div>";
  }
  if (type === "fail") {
    const reasons = ["Failed", "Aborted", "TimedOut", "ConnectionRefused", "ConnectionReset",
      "ConnectionClosed", "NameNotResolved", "InternetDisconnected", "AddressUnreachable", "AccessDenied"];
    const current = a.error_reason || "Failed";
    return '<div class="action-scope"><div class="field"><label for="' + prefix + '-error">How should it fail?</label>' +
      '<select id="' + prefix + '-error">' +
      reasons.map((r) => '<option value="' + r + '"' + (current === r ? " selected" : "") + ">" +
        r + " — " + esc(FAIL_REASON_HINTS[r] || "") + "</option>").join("") +
      (reasons.includes(current) ? "" : '<option value="' + esc(current) + '" selected>' + esc(current) + "</option>") +
      '</select></div></div>';
  }
  if (type === "sequence") {
    const steps = Array.isArray(a.steps) && a.steps.length ? a.steps
      : [{ type: "set_status", status: 500 }, { type: "pass" }];
    return '<div class="action-scope">' +
      textareaHtml(prefix + "-steps", "Steps (JSON list of actions)", JSON.stringify(steps, null, 2), 9,
        '[{"type":"set_status","status":500},{"type":"pass"}]',
        "Each match uses the next step, then cycles back to the start. Any action type can be a step.", true) +
      "</div>";
  }
  if (type === "pipeline") {
    const req = a.request || null;
    const res = a.response || null;
    const subSelect = (id, options, current, label) =>
      '<div class="field"><label for="' + id + '">' + label + "</label>" +
      '<select id="' + id + '">' + options.map(([v, text]) =>
        '<option value="' + v + '"' + ((current || "") === v ? " selected" : "") + ">" + esc(text) + "</option>").join("") +
      "</select></div>";
    return '<div class="action-scope pipeline-editor">' +
      '<div class="pipeline-stage"><h4>' + STAGE_BADGES.request + " On the way out</h4>" +
      subSelect(prefix + "-req-type", REQUEST_ACTION_TYPES, req && req.type, "Request action") +
      '<div id="' + prefix + '-req-fields">' +
      (req ? actionFieldsHtml(prefix + "-req", req.type, req) : "") + "</div></div>" +
      '<div class="pipeline-arrow" aria-hidden="true">↓</div>' +
      '<div class="pipeline-stage"><h4>' + STAGE_BADGES.response + " On the way back</h4>" +
      subSelect(prefix + "-res-type", RESPONSE_ACTION_TYPES, res && res.type, "Response action") +
      '<div id="' + prefix + '-res-fields">' +
      (res ? actionFieldsHtml(prefix + "-res", res.type, res) : "") + "</div></div>" +
      '</div>';
  }
  return '<div class="action-scope"></div>';
}

const FAIL_REASON_HINTS = {
  Failed: "generic network failure", Aborted: "request cancelled",
  TimedOut: "took too long, gave up", ConnectionRefused: "server refused the connection",
  ConnectionReset: "connection dropped mid-flight", ConnectionClosed: "server hung up",
  NameNotResolved: "DNS lookup failed", InternetDisconnected: "device offline",
  AddressUnreachable: "no route to the server", AccessDenied: "blocked"
};

function kvRowHtml(name, value) {
  return '<div class="row-editor kv-row">' +
    '<input type="text" class="kv-name" value="' + esc(name || "") + '" placeholder="parameter" autocomplete="off" aria-label="Parameter name">' +
    '<span class="row-arrow" aria-hidden="true">=</span>' +
    '<input type="text" class="kv-value" value="' + esc(value == null ? "" : value) + '" placeholder="value" autocomplete="off" aria-label="Parameter value">' +
    '<button type="button" class="btn btn--danger btn--small" data-remove-row>Remove</button></div>';
}

/** Wire up everything inside a freshly rendered action scope. */
function bindActionScope(root, prefix) {
  if (!root) return;
  bindRowRemoveButtons(root);
  bindStatusPresets(root);
  initJsonEditors(root);
  $$("[data-add-header]", root).forEach((btn) => {
    btn.addEventListener("click", () => {
      const editor = $("#" + btn.dataset.addHeader + "-headers-editor");
      editor.insertAdjacentHTML("beforeend",
        headerRowHtml(null, editor.dataset.allowRemove === "1"));
      bindRowRemoveButtons(editor);
      const rows = $$(".header-row", editor);
      $(".h-name", rows[rows.length - 1]).focus();
    });
  });
  $$("[data-add-find-replace]", root).forEach((btn) => {
    btn.addEventListener("click", () => {
      const box = $("#" + btn.dataset.addFindReplace + "-find-replace");
      box.insertAdjacentHTML("beforeend", findReplaceRowHtml(null));
      bindRowRemoveButtons(box);
    });
  });
  $$("[data-add-kv]", root).forEach((btn) => {
    btn.addEventListener("click", () => {
      const box = $("#" + btn.dataset.addKv + "-set-query");
      box.insertAdjacentHTML("beforeend", kvRowHtml("", ""));
      bindRowRemoveButtons(box);
    });
  });
  $$("[data-add-patch-op]", root).forEach((btn) => {
    btn.addEventListener("click", () => {
      const box = $("#" + btn.dataset.addPatchOp + "-patch-ops");
      box.insertAdjacentHTML("beforeend", patchOpHtml({ op: "set", path: "$.", value: "" }));
      bindPatchOpButtons(box);
    });
  });
  bindPatchOpButtons(root);
  // Pipeline sub-action pickers re-render their stage's fields.
  ["req", "res"].forEach((stage) => {
    const select = $("#" + prefix + "-" + stage + "-type");
    if (!select) return;
    select.addEventListener("change", () => {
      const box = $("#" + prefix + "-" + stage + "-fields");
      box.innerHTML = select.value
        ? actionFieldsHtml(prefix + "-" + stage, select.value, { type: select.value }) : "";
      bindActionScope(box, prefix + "-" + stage);
    });
  });
}

function bindPatchOpButtons(root) {
  $$(".patch-op-remove", root || document).forEach((btn) => {
    btn.onclick = () => btn.closest(".patch-op").remove();
  });
}

function renderActionFields(action) {
  const type = $("#action-type").value;
  const ah = $("#action-hint"); if (ah) ah.textContent = ACTION_HINTS[type] || "";
  $("#action-stage-badge").innerHTML = stageBadge(type);
  const a = action && action.type === type ? action : { type };
  $("#action-fields").innerHTML = actionFieldsHtml("a", type, a);
  bindActionScope($("#action-fields"), "a");
}

/* Read one action (main, or a pipeline stage) from its fields. */
function collectAction(prefix, type, errors) {
  const val = (suffix) => { const el = $("#" + prefix + suffix); return el ? el.value : ""; };
  const checked = (suffix) => { const el = $("#" + prefix + suffix); return !!(el && el.checked); };
  const readStatus = (statusPrefix, allowBlank) => {
    const el = $("#" + statusPrefix + "-status");
    const text = el ? el.value.trim() : "";
    if (allowBlank && text === "") return null;
    const status = Number(text);
    if (!Number.isInteger(status) || status < 100 || status > 599) {
      errors.push("Status code must be a whole number between 100 and 599 (like 200, 404 or 500).");
      return 200;
    }
    return status;
  };
  const action = { type };

  if (type === "set_status") {
    action.status = readStatus(prefix);
  } else if (type === "replace_response") {
    action.status = readStatus(prefix);
    action.headers = collectHeaderEditor(prefix, errors).headers;
    action.body = val("-body");
  } else if (type === "patch_json") {
    action.ops = collectPatchOps(prefix, errors, true);
  } else if (type === "set_headers") {
    const collected = collectHeaderEditor(prefix, errors);
    action.headers = collected.headers;
    action.remove = collected.remove_headers;
    if (!Object.keys(action.headers).length && !action.remove.length) {
      errors.push("Add at least one header to set, or mark one to remove.");
    }
  } else if (type === "modify_request") {
    action.method = val("-method").trim().toUpperCase();
    action.url = val("-url").trim();
    const collected = collectHeaderEditor(prefix, errors);
    action.headers = collected.headers;
    action.remove_headers = collected.remove_headers;
    action.header_ops = collected.header_ops;
    action.find_replace = collectFindReplace(prefix, errors);
    action.body_file = val("-body-file").trim() || null;
    action.body = val("-body");
    action.set_query = {};
    const queryBox = $("#" + prefix + "-set-query");
    if (queryBox) {
      $$(".kv-row", queryBox).forEach((row) => {
        const name = $(".kv-name", row).value.trim();
        if (name) action.set_query[name] = $(".kv-value", row).value;
      });
    }
    action.remove_query = val("-remove-query").split(",").map((x) => x.trim()).filter(Boolean);
    if (action.url && !/^https?:\/\//i.test(action.url)) {
      errors.push("The new URL should start with http:// or https://.");
    }
  } else if (type === "modify_response") {
    action.status = readStatus(prefix, true);
    const collected = collectHeaderEditor(prefix, errors);
    action.headers = collected.headers;
    action.remove_headers = collected.remove_headers;
    action.header_ops = collected.header_ops;
    action.patch_ops = collectPatchOps(prefix, errors, false);
    action.find_replace = collectFindReplace(prefix, errors);
    action.body = checked("-body-enabled") ? val("-body") : null;
  } else if (type === "local_file") {
    action.path = val("-path").trim();
    if (!action.path) errors.push("Choose the local file to answer from (full path on this computer).");
    action.status = readStatus(prefix);
    action.headers = collectHeaderEditor(prefix, errors).headers;
    action.content_type = val("-content-type").trim() || null;
    action.template = checked("-template");
  } else if (type === "local_directory") {
    action.dir = val("-dir").trim();
    if (!action.dir) errors.push("Choose the local folder to serve from (full path on this computer).");
    action.status = readStatus(prefix);
    action.headers = collectHeaderEditor(prefix, errors).headers;
  } else if (type === "remote_map") {
    action.base_url = val("-base-url").trim() || null;
    action.url_template = val("-url-template").trim() || null;
    if (!action.base_url && !action.url_template) {
      errors.push("Give the remote map a base address (or a URL template) to send requests to.");
    }
    if (action.base_url && !/^https?:\/\//i.test(action.base_url)) {
      errors.push("The base address should start with http:// or https://.");
    }
    action.forward_method = checked("-forward-method");
    action.forward_headers = checked("-forward-headers");
    action.forward_body = checked("-forward-body");
    const timeout = Number(val("-timeout"));
    if (isNaN(timeout) || timeout < 100) errors.push("The remote-map timeout must be at least 100 ms.");
    action.timeout_ms = isNaN(timeout) ? 10000 : timeout;
    action.fallback = val("-fallback") || "fail";
    action.fallback_status = readStatus(prefix + "-fb");
    action.fallback_body = val("-fallback-body");
  } else if (type === "redirect") {
    action.url = val("-url").trim();
    if (!/^https?:\/\//i.test(action.url)) {
      errors.push("Enter the full URL to redirect to, starting with http:// or https://.");
    }
  } else if (type === "fail") {
    action.error_reason = val("-error").trim() || "Failed";
  } else if (type === "sequence") {
    try {
      const steps = JSON.parse(val("-steps") || "[]");
      if (!Array.isArray(steps) || !steps.length) {
        errors.push("A sequence needs a JSON list with at least one step.");
      } else if (steps.some((step) => !isPlainObject(step) || !ACTION_LABELS[step.type])) {
        errors.push("Every sequence step needs a valid action type, e.g. {\"type\":\"set_status\",\"status\":500}.");
      } else {
        action.steps = steps;
      }
    } catch (e) {
      errors.push("The sequence steps aren't valid JSON: " + e.message);
    }
  } else if (type === "pipeline") {
    const reqType = val("-req-type");
    const resType = val("-res-type");
    if (!reqType && !resType) {
      errors.push("A pipeline needs at least one stage — pick a request action, a response action, or both.");
    }
    action.request = reqType ? collectAction(prefix + "-req", reqType, errors) : null;
    action.response = resType ? collectAction(prefix + "-res", resType, errors) : null;
  }
  return action;
}

function updateMatchWarning() {
  const anyMatch = getChips("match-method").length || getChips("match-type").length ||
    getChips("match-status-class").length ||
    ["#match-host", "#match-path", "#match-host-glob", "#match-path-glob", "#match-query",
     "#match-graphql", "#match-body", "#match-body-regex", "#match-content-type",
     "#match-regex", "#match-response-statuses"]
      .some((sel) => $(sel) && $(sel).value.trim()) ||
    $$(".matcher-row .m-name").some((input) => input.value.trim());
  $("#match-warning").hidden = !!anyMatch;
}

/** Read + validate the editor. Returns {rule} or {errors:[...]}.
    options.forTest skips the name requirement (test bench on a draft). */
function collectRule(options) {
  const opts = options || {};
  const errors = [];
  const name = $("#rule-name").value.trim();
  if (!name && !opts.forTest) errors.push("Give the rule a name so future-you knows what it does.");

  const priority = Number($("#rule-priority").value);
  if (isNaN(priority) || priority < 0) errors.push("Priority must be a number, 0 or higher.");
  const delay = Number($("#rule-delay").value || 0);
  if (isNaN(delay) || delay < 0) errors.push("Delay must be 0 or more milliseconds.");
  const jitter = Number($("#rule-delay-jitter").value || 0);
  if (isNaN(jitter) || jitter < 0) errors.push("Extra random delay (jitter) must be 0 or more milliseconds.");

  const optionalNumber = (sel, label, min) => {
    const raw = $(sel).value.trim();
    if (raw === "") return null;
    const n = Number(raw);
    if (isNaN(n) || n < min) { errors.push(label + " must be " + min + " or more, or left blank."); return null; }
    return n;
  };
  const breakLimit = optionalNumber("#rule-break-limit", "Pause limit", 1);
  const maxHits = optionalNumber("#cutoff-max-hits", "Hit budget", 1);
  const ttl = optionalNumber("#cutoff-ttl", "Expiry", 1);
  const skipFirst = Number($("#cutoff-skip-first").value || 0);
  const everyNth = Number($("#cutoff-every-nth").value || 0);
  const probability = Number($("#cutoff-probability").value);
  if (isNaN(skipFirst) || skipFirst < 0) errors.push("“Let the first N pass” must be 0 or more.");
  if (isNaN(everyNth) || everyNth < 0) errors.push("“Every Nth match” must be 0 or more.");
  if (isNaN(probability) || probability < 0 || probability > 100) {
    errors.push("Chance of applying must be between 0 and 100%.");
  }

  const regex = $("#match-regex").value.trim();
  if (regex) {
    try { new RegExp(regex); }
    catch (e) { errors.push("That URL regular expression isn't valid: " + e.message); }
  }
  const bodyRegex = $("#match-body-regex").value.trim();
  if (bodyRegex) {
    try { new RegExp(bodyRegex); }
    catch (e) { errors.push("That body regular expression isn't valid: " + e.message); }
  }
  const responseStatuses = $("#match-response-statuses").value
    .split(",").map((x) => x.trim()).filter(Boolean).map(Number);
  if (responseStatuses.some((n) => !Number.isInteger(n) || n < 100 || n > 599)) {
    errors.push("Response statuses must be whole numbers between 100 and 599, comma separated.");
  }

  const queryParams = collectMatcherRows("#query-matcher-rows", "query parameter", errors);
  const headerMatchers = collectMatcherRows("#header-matcher-rows", "header matcher", errors);
  const type = $("#action-type").value;
  const action = collectAction("a", type, errors);

  if (errors.length) return { errors };

  // Preserve fields this GUI doesn't know about (forward compatibility),
  // then overlay everything the editor owns.
  const original = ui.editorOriginal || {};
  const rule = Object.assign({}, cloneJson(original), {
    id: ui.editingRuleId === "__new" ? (ui.editorDraftId || uid("rule"))
      : ((state.rules.find((r) => sameId(r.id, ui.editingRuleId)) || {}).id ?? ui.editingRuleId),
    name: name || "Untitled rule",
    enabled: $("#rule-enabled").checked,
    priority,
    scenario_id: $("#rule-scenario").value || null,
    delay_ms: delay,
    delay_jitter_ms: jitter,
    tags: $("#rule-tags").value.split(",").map((t) => t.trim()).filter(Boolean),
    folder: $("#rule-folder").value.trim(),
    mode: $("#rule-mode").value || "auto",
    script_enabled: $("#rule-script-enabled").checked,
    script_stage: $("#rule-script-stage").value || "response",
    script: $("#rule-script").value,
    break_limit: breakLimit,
    cutoff: Object.assign({}, cloneJson(original.cutoff || {}), {
      max_hits: maxHits,
      skip_first: skipFirst,
      every_nth: everyNth,
      probability_percent: probability,
      ttl_seconds: ttl
    }),
    match: Object.assign({}, cloneJson(original.match || {}), {
      methods: getChips("match-method"),
      host_contains: $("#match-host").value.trim(),
      path_contains: $("#match-path").value.trim(),
      host_glob: $("#match-host-glob").value.trim(),
      path_glob: $("#match-path-glob").value.trim(),
      url_regex: regex,
      query_contains: $("#match-query").value.trim(),
      query_params: queryParams,
      query_mode: $("#match-query-mode").value || "subset",
      query_ignore: $("#match-query-ignore").value.split(",").map((x) => x.trim()).filter(Boolean),
      header_name: "",
      header_value_contains: "",
      header_matchers: headerMatchers,
      body_contains: $("#match-body").value.trim(),
      body_regex: bodyRegex,
      content_type_contains: $("#match-content-type").value.trim(),
      graphql_operation: $("#match-graphql").value.trim(),
      resource_types: getChips("match-type"),
      response_statuses: responseStatuses,
      response_status_classes: getChips("match-status-class")
    }),
    action: (original.action && original.action.type === type)
      ? Object.assign({}, cloneJson(original.action), action)
      : action
  });
  return { rule };
}

async function submitRule(event) {
  event.preventDefault();
  const { rule, errors } = collectRule();
  const errorBox = $("#rule-form-error");
  if (errors) {
    errorBox.innerHTML = "<strong>Almost there:</strong><br>" + errors.map(esc).join("<br>");
    errorBox.hidden = false;
    errorBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
    return;
  }
  errorBox.hidden = true;
  const rules = state.rules.slice();
  const index = rules.findIndex((r) => sameId(r.id, rule.id));
  if (index >= 0) rules[index] = rule; else rules.push(rule);
  const saveBtn = $("#editor-save");
  saveBtn.disabled = true;
  try {
    if (rule.enabled && rule.scenario_id) {
      const scenario = state.scenarios.find((sc) => sameId(sc.id, rule.scenario_id));
      if (scenario && !scenario.enabled) {
        await post("/api/scenarios/toggle", { id: scenario.id, enabled: true }).catch(() => {});
      }
    }
    await saveAllRules(rules, "Rule “" + rule.name + "” saved" +
      (rule.enabled ? " and active." : " (currently disabled)."));
    closeRuleEditor();
  } catch (e) { /* toast already shown */ }
  saveBtn.disabled = false;
}

async function importRulesFile(file) {
  let parsed;
  try {
    parsed = JSON.parse(await file.text());
  } catch (e) {
    toast("That file isn't valid JSON, so nothing was imported.", "error");
    return;
  }
  const rules = Array.isArray(parsed) ? parsed : parsed.rules;
  const scenarios = Array.isArray(parsed) ? [] : (parsed.scenarios || []);
  if (!Array.isArray(rules)) {
    toast("That file doesn't look like a CDPInterceptor export (no rules list found).", "error");
    return;
  }
  if (!window.confirm("Import " + rules.length + " rule(s)" +
      (scenarios.length ? " and " + scenarios.length + " scenario(s)" : "") +
      "? This replaces your current rules.")) return;
  await saveRulesAndScenarios(rules, scenarios,
    "Imported " + rules.length + " rule(s).").catch(() => {});
}

/* --------------------------- JSON tree editor ---------------------------
   Attaches to any textarea[data-json-editor]. The textarea stays the source
   of truth (raw mode); the tree is a friendly view that writes back into it.
   Invalid JSON falls back to raw editing with a clear message. */

function jsonTypeOf(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value; // object | string | number | boolean
}

function initJsonEditors(root) {
  $$("textarea[data-json-editor]", root || document).forEach((textarea) => {
    if (textarea.dataset.jsonReady) return;
    textarea.dataset.jsonReady = "1";
    const wrap = document.createElement("div");
    wrap.className = "json-editor";
    wrap.innerHTML =
      '<div class="json-editor-bar">' +
      '<button type="button" class="btn btn--secondary btn--small" data-json-toggle>Show JSON tree editor</button>' +
      '<button type="button" class="btn btn--secondary btn--small" data-json-format>Format JSON</button>' +
      '<span class="json-editor-msg" aria-live="polite"></span></div>' +
      '<div class="json-tree" hidden></div>' +
      '<details class="json-diff" hidden><summary>What changed vs the original?</summary>' +
      '<div class="json-diff-body"></div></details>';
    textarea.insertAdjacentElement("afterend", wrap);
    const original = textarea.value;
    let treeOpen = false;

    const msg = $(".json-editor-msg", wrap);
    const tree = $(".json-tree", wrap);
    const diffBox = $(".json-diff", wrap);

    function parseCurrent() {
      const text = textarea.value.trim();
      if (!text) return { ok: false, empty: true };
      try { return { ok: true, value: JSON.parse(text) }; }
      catch (e) { return { ok: false, error: e }; }
    }

    function updateDiff() {
      const before = prettyBody(original);
      const after = prettyBody(textarea.value);
      if (before === after) { diffBox.hidden = true; return; }
      diffBox.hidden = false;
      $(".json-diff-body", wrap).innerHTML = lineDiffHtml(before, after);
    }

    function writeBack(value) {
      textarea.value = JSON.stringify(value, null, 2);
      textarea.dispatchEvent(new Event("input", { bubbles: true }));
      updateDiff();
    }

    function renderTree() {
      const parsed = parseCurrent();
      if (!parsed.ok) {
        tree.innerHTML = '<p class="json-invalid">' + (parsed.empty
          ? "The body is empty. Type some JSON above, or start from a preset — then the tree editor can help."
          : "This isn't valid JSON yet (" + esc(parsed.error.message) +
            "), so the tree editor is paused. Fix it in the box above — raw editing always works.") + "</p>";
        msg.textContent = parsed.empty ? "" : "Not valid JSON";
        msg.className = "json-editor-msg is-error";
        return;
      }
      msg.textContent = "Valid JSON";
      msg.className = "json-editor-msg is-ok";
      tree.innerHTML = jsonNodeHtml(parsed.value, [], null);
    }

    $("[data-json-toggle]", wrap).addEventListener("click", (event) => {
      treeOpen = !treeOpen;
      tree.hidden = !treeOpen;
      event.currentTarget.textContent = treeOpen ? "Hide JSON tree editor" : "Show JSON tree editor";
      if (treeOpen) renderTree();
    });
    $("[data-json-format]", wrap).addEventListener("click", () => {
      const parsed = parseCurrent();
      if (!parsed.ok) {
        msg.textContent = parsed.empty ? "Nothing to format" : "Can't format: " + parsed.error.message;
        msg.className = "json-editor-msg is-error";
        return;
      }
      writeBack(parsed.value);
      if (treeOpen) renderTree();
    });
    textarea.addEventListener("input", () => {
      updateDiff();
      if (treeOpen && document.activeElement === textarea) renderTree();
    });

    /* Tree interactions via delegation. Paths are JSON-encoded arrays. */
    tree.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-json-act]");
      if (!btn) return;
      const parsed = parseCurrent();
      if (!parsed.ok) return;
      const rootValue = parsed.value;
      const path = JSON.parse(btn.dataset.path || "[]");
      const act = btn.dataset.jsonAct;
      const parent = path.length ? getAtPath(rootValue, path.slice(0, -1)) : null;
      const key = path[path.length - 1];
      if (act === "toggle") {
        const node = btn.closest(".json-node");
        const children = $(".json-children", node);
        if (children) {
          children.hidden = !children.hidden;
          btn.textContent = children.hidden ? "▸" : "▾";
        }
        return;
      }
      if (act === "add-child") {
        const target = getAtPath(rootValue, path);
        if (Array.isArray(target)) target.push("");
        else if (isPlainObject(target)) {
          let name = "newKey"; let i = 2;
          while (name in target) name = "newKey" + i++;
          target[name] = "";
        }
      } else if (act === "delete" && parent != null) {
        if (Array.isArray(parent)) parent.splice(key, 1);
        else delete parent[key];
      } else if ((act === "move-up" || act === "move-down") && Array.isArray(parent)) {
        const swap = act === "move-up" ? key - 1 : key + 1;
        if (swap < 0 || swap >= parent.length) return;
        const tmp = parent[key]; parent[key] = parent[swap]; parent[swap] = tmp;
      } else {
        return;
      }
      writeBack(rootValue);
      renderTree();
    });

    tree.addEventListener("change", (event) => {
      const parsed = parseCurrent();
      if (!parsed.ok) return;
      const rootValue = parsed.value;
      const el = event.target;
      const path = JSON.parse(el.dataset.path || "[]");
      const parent = path.length ? getAtPath(rootValue, path.slice(0, -1)) : null;
      const key = path[path.length - 1];
      const setValue = (value) => {
        if (parent == null) writeBack(value);
        else { parent[key] = value; writeBack(rootValue); }
      };
      if (el.classList.contains("json-key-input")) {
        const newKey = el.value.trim();
        if (!newKey || newKey === key || !isPlainObject(parent)) { renderTree(); return; }
        if (newKey in parent) {
          msg.textContent = "There's already a key called “" + newKey + "”.";
          msg.className = "json-editor-msg is-error";
          renderTree(); return;
        }
        // Rename in place, keeping key order.
        const rebuilt = {};
        for (const k of Object.keys(parent)) rebuilt[k === key ? newKey : k] = parent[k];
        if (path.length === 1) writeBack(rebuilt);
        else {
          const grand = getAtPath(rootValue, path.slice(0, -2));
          grand[path[path.length - 2]] = rebuilt;
          writeBack(rootValue);
        }
        renderTree();
      } else if (el.classList.contains("json-type-select")) {
        const current = getAtPath(rootValue, path);
        const defaults = { string: "", number: 0, boolean: false, null: null, object: {}, array: [] };
        let next = defaults[el.value];
        if (el.value === "string" && current != null && typeof current !== "object") next = String(current);
        if (el.value === "number" && !isNaN(Number(current))) next = Number(current);
        setValue(next);
        renderTree();
      } else if (el.classList.contains("json-value-input")) {
        const current = getAtPath(rootValue, path);
        if (typeof current === "number") {
          const n = Number(el.value);
          if (isNaN(n)) { msg.textContent = "“" + el.value + "” isn't a number."; msg.className = "json-editor-msg is-error"; return; }
          setValue(n);
        } else if (typeof current === "boolean") {
          setValue(el.value === "true");
        } else {
          setValue(el.value);
        }
        msg.textContent = "Valid JSON";
        msg.className = "json-editor-msg is-ok";
      }
    });

    updateDiff();
  });
}

function getAtPath(rootValue, path) {
  let current = rootValue;
  for (const key of path) {
    if (current == null) return undefined;
    current = current[key];
  }
  return current;
}

function jsonNodeHtml(value, path, keyLabel) {
  const type = jsonTypeOf(value);
  const pathAttr = esc(JSON.stringify(path));
  const isContainer = type === "object" || type === "array";
  const parentIsArray = keyLabel != null && typeof keyLabel === "number";
  let html = '<div class="json-node">';
  html += '<div class="json-row">';
  if (isContainer) {
    html += '<button type="button" class="json-toggle" data-json-act="toggle" data-path="' + pathAttr +
      '" aria-label="Expand or collapse">▾</button>';
  } else {
    html += '<span class="json-toggle-spacer"></span>';
  }
  if (keyLabel != null) {
    if (parentIsArray) {
      html += '<span class="json-index">[' + keyLabel + "]</span>";
    } else {
      html += '<input type="text" class="json-key-input" data-path="' + pathAttr + '" value="' +
        esc(keyLabel) + '" aria-label="Key name" spellcheck="false"><span class="json-colon">:</span>';
    }
  } else {
    html += '<span class="json-root-label">root</span>';
  }
  html += '<select class="json-type-select" data-path="' + pathAttr + '" aria-label="Value type">' +
    ["string", "number", "boolean", "null", "object", "array"].map((t) =>
      '<option value="' + t + '"' + (type === t ? " selected" : "") + ">" + t + "</option>").join("") +
    "</select>";
  if (type === "string") {
    html += '<input type="text" class="json-value-input" data-path="' + pathAttr + '" value="' +
      esc(value) + '" aria-label="String value">';
  } else if (type === "number") {
    html += '<input type="number" class="json-value-input" data-path="' + pathAttr + '" value="' +
      esc(value) + '" aria-label="Number value">';
  } else if (type === "boolean") {
    html += '<select class="json-value-input" data-path="' + pathAttr + '" aria-label="Boolean value">' +
      '<option value="true"' + (value ? " selected" : "") + '>true</option>' +
      '<option value="false"' + (!value ? " selected" : "") + ">false</option></select>";
  } else if (type === "null") {
    html += '<span class="json-null">null</span>';
  } else {
    const count = Array.isArray(value) ? value.length : Object.keys(value).length;
    html += '<span class="json-count">' + (type === "array" ? "[" + count + " items]" : "{" + count + " keys}") + "</span>" +
      '<button type="button" class="btn btn--secondary btn--small" data-json-act="add-child" data-path="' +
      pathAttr + '">+ Add ' + (type === "array" ? "item" : "key") + "</button>";
  }
  if (parentIsArray) {
    html += '<button type="button" class="json-mini" data-json-act="move-up" data-path="' + pathAttr + '" aria-label="Move up">↑</button>' +
      '<button type="button" class="json-mini" data-json-act="move-down" data-path="' + pathAttr + '" aria-label="Move down">↓</button>';
  }
  if (keyLabel != null) {
    html += '<button type="button" class="json-mini json-mini--danger" data-json-act="delete" data-path="' +
      pathAttr + '" aria-label="Delete this ' + (parentIsArray ? "item" : "key") + '">×</button>';
  }
  html += "</div>";
  if (isContainer) {
    const entries = Array.isArray(value)
      ? value.map((v, i) => [i, v])
      : Object.keys(value).map((k) => [k, value[k]]);
    html += '<div class="json-children">' +
      (entries.length
        ? entries.map(([k, v]) => jsonNodeHtml(v, path.concat([k]), k)).join("")
        : '<p class="json-empty">' + (type === "array" ? "Empty array" : "Empty object") + " — use + Add.</p>") +
      "</div>";
  }
  return html + "</div>";
}

/* Simple LCS line diff, shared by the JSON editor and traffic detail. */
function lineDiffHtml(beforeText, afterText) {
  const before = String(beforeText == null ? "" : beforeText).split("\n");
  const after = String(afterText == null ? "" : afterText).split("\n");
  if (before.length > 600 || after.length > 600) {
    return '<div class="diff-view"><div class="diff-line diff-ctx">Too large to diff line by line (' +
      before.length + " → " + after.length + ' lines). Compare the bodies directly.</div></div>';
  }
  const dp = Array.from({ length: before.length + 1 }, () => new Array(after.length + 1).fill(0));
  for (let i = before.length - 1; i >= 0; i--) {
    for (let j = after.length - 1; j >= 0; j--) {
      dp[i][j] = before[i] === after[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  let html = '<div class="diff-view">';
  let i = 0; let j = 0;
  while (i < before.length && j < after.length) {
    if (before[i] === after[j]) {
      html += '<div class="diff-line diff-ctx">  ' + esc(before[i]) + "</div>"; i++; j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      html += '<div class="diff-line diff-del">− ' + esc(before[i]) + "</div>"; i++;
    } else {
      html += '<div class="diff-line diff-add">+ ' + esc(after[j]) + "</div>"; j++;
    }
  }
  while (i < before.length) { html += '<div class="diff-line diff-del">− ' + esc(before[i]) + "</div>"; i++; }
  while (j < after.length) { html += '<div class="diff-line diff-add">+ ' + esc(after[j]) + "</div>"; j++; }
  return html + "</div>";
}

/* --------------------------- Regex tester & test bench --------------------------- */

let regexTestTimer = null;
function runRegexTest() {
  const patternEl = $("#match-regex");
  const sampleEl = $("#regex-sample");
  const resultEl = $("#regex-result");
  if (!patternEl || !sampleEl || !resultEl) return;
  const pattern = patternEl.value.trim();
  const sample = sampleEl.value;
  if (!pattern) {
    resultEl.innerHTML = '<span class="muted">Type a pattern above and the result shows here, live. ' +
      "The sample is prefilled from your selected / latest traffic.</span>";
    return;
  }
  let localError = null;
  try { new RegExp(pattern); } catch (e) { localError = e; }
  if (localError) {
    resultEl.innerHTML = '<span class="regex-bad">✗ Invalid pattern: ' + esc(localError.message) + "</span>";
    return;
  }
  resultEl.innerHTML = '<span class="muted">Testing…</span>';
  clearTimeout(regexTestTimer);
  regexTestTimer = setTimeout(async () => {
    let data = null;
    try {
      data = await post("/api/regex/test", { pattern, sample });
    } catch (e) {
      // Older backend / demo mode: fall back to a local test so the
      // feedback loop still works.
      const match = sample.match(new RegExp(pattern));
      data = { ok: true, valid: true, error: null,
        matches: match ? [match[0]] : [],
        captures: (match && match.groups) || {} };
    }
    if ($("#match-regex").value.trim() !== pattern) return; // stale
    if (data.valid === false || data.ok === false) {
      resultEl.innerHTML = '<span class="regex-bad">✗ ' +
        esc(data.error || "That pattern isn't valid.") + "</span>";
      return;
    }
    const matches = Array.isArray(data.matches) ? data.matches : [];
    const captures = isPlainObject(data.captures) ? data.captures : {};
    if (!matches.length) {
      resultEl.innerHTML = '<span class="regex-nomatch">No match</span> <span class="muted">against that sample. ' +
        "Remember the pattern is tested against the whole URL.</span>";
      return;
    }
    resultEl.innerHTML = '<span class="regex-good">✓ Matches:</span> ' +
      matches.map((m) => "<code>" + esc(typeof m === "string" ? m : JSON.stringify(m)) + "</code>").join(" ") +
      (Object.keys(captures).length
        ? '<div class="regex-captures">Captured: ' + Object.keys(captures).map((k) =>
            "<code>{{" + esc(k) + "}}</code> = <code>" + esc(captures[k]) + "</code>").join(" · ") + "</div>"
        : "");
  }, 250);
}

function testResultHtml(data, heading) {
  if (!data) return "";
  const checks = Array.isArray(data.checks) ? data.checks : [];
  const captures = isPlainObject(data.captures) ? data.captures : {};
  let html = '<div class="test-result">';
  if (heading) html += "<h4>" + esc(heading) + "</h4>";
  if (data.traffic_matches != null) {
    html += "<p>Matches <strong>" + esc(data.traffic_matches) + "</strong> of " +
      state.traffic.length + " captured request" + (state.traffic.length === 1 ? "" : "s") + ".</p>";
  }
  if (data.matched != null) {
    html += "<p>" + (data.matched
      ? '<span class="regex-good">✓ The selected request matches this rule.</span>'
      : '<span class="regex-nomatch">The selected request does not match.</span>') + "</p>";
  }
  if (checks.length) {
    html += '<ul class="check-list">' + checks.map((check) =>
      '<li class="' + (check.ok ? "check-ok" : "check-bad") + '">' +
      (check.ok ? "✓" : "✗") + " <strong>" + esc(check.name || "check") + "</strong>" +
      (check.detail ? ' <span class="muted">— ' + esc(check.detail) + "</span>" : "") + "</li>").join("") + "</ul>";
  }
  if (Object.keys(captures).length) {
    html += "<p>Captured values: " + Object.keys(captures).map((k) =>
      "<code>{{" + esc(k) + "}}</code> = <code>" + esc(captures[k]) + "</code>").join(" · ") + "</p>";
  }
  if (data.preview != null) {
    const preview = data.preview;
    const before = preview.original_body != null ? preview.original_body
      : preview.before != null ? preview.before : null;
    const after = preview.modified_body != null ? preview.modified_body
      : preview.after != null ? preview.after
      : preview.body != null ? preview.body : null;
    html += "<h5>Preview of what the app would get</h5>";
    if (before != null && after != null && String(before) !== String(after)) {
      html += lineDiffHtml(prettyBody(before), prettyBody(after));
    }
    html += '<pre class="body-block">' +
      esc(typeof preview === "string" ? preview : JSON.stringify(preview, null, 2)) + "</pre>";
  }
  return html + "</div>";
}

async function runRuleTest() {
  const resultEl = $("#rule-test-result");
  const { rule, errors } = collectRule({ forTest: true });
  if (errors) {
    resultEl.innerHTML = '<div class="form-error"><strong>Fix these first:</strong><br>' +
      errors.map(esc).join("<br>") + "</div>";
    return;
  }
  const button = $("#rule-test-btn");
  button.disabled = true;
  resultEl.innerHTML = '<p class="muted">Testing against captured traffic…</p>';
  try {
    const payload = { rule };
    if (ui.selectedTrafficId != null) payload.traffic_id = ui.selectedTrafficId;
    const data = await post("/api/rules/test", payload);
    resultEl.innerHTML = testResultHtml(data, "Test bench result");
  } catch (err) {
    resultEl.innerHTML = '<div class="form-error">The test bench couldn\'t run: ' +
      esc(err.message) + "</div>";
  }
  button.disabled = false;
}

/* --------------------------- Scenarios view --------------------------- */

function renderScenarios() {
  if (unchanged("scenarios", JSON.stringify([state.scenarios,
      state.rules.map((r) => r.scenario_id)]))) return;
  const grid = $("#scenario-grid");
  $("#scenarios-empty").hidden = state.scenarios.length > 0;
  grid.innerHTML = state.scenarios.map((scenario) => {
    const rules = state.rules.filter((r) => sameId(r.scenario_id, scenario.id));
    const initial = (scenario.name || "?").trim().charAt(0).toUpperCase() || "?";
    return '<article class="card scenario-card' + (scenario.enabled ? " is-on" : "") + '">' +
      '<div class="scenario-top"><div class="scenario-icon" aria-hidden="true">' + esc(initial) + "</div>" +
      "<div><h3>" + esc(scenario.name) + '</h3><span class="scenario-state">' +
      (scenario.enabled ? "● On now" : "Off") + "</span></div></div>" +
      '<p class="scenario-desc">' + esc(scenario.description ||
        "Switch this on to apply its rules together, then use the app on the TV.") + "</p>" +
      '<div class="scenario-foot"><span class="scenario-rules">' +
      (rules.length === 0 ? "No rules yet — assign some in the rule editor"
        : rules.length + (rules.length === 1 ? " rule" : " rules")) + "</span>" +
      '<button type="button" class="btn btn--secondary btn--small" data-scenario-clone="' +
      esc(scenario.id) + '">Clone</button>' +
      '<label class="switch-row rule-toggle"><input type="checkbox" data-scenario-toggle="' +
      esc(scenario.id) + '"' + (scenario.enabled ? " checked" : "") +
      ' aria-label="Enable scenario ' + esc(scenario.name) + '">' +
      '<span class="switch" aria-hidden="true"></span></label></div></article>';
  }).join("");
}

async function createScenario(event) {
  event.preventDefault();
  const name = $("#scenario-name").value.trim();
  const description = $("#scenario-description").value.trim();
  if (!name) {
    toast("Give your scenario a name first — e.g. “Expired subscription”.", "error");
    $("#scenario-name").focus();
    return;
  }
  if (state.scenarios.some((s) => s.name.toLowerCase() === name.toLowerCase())) {
    toast("There's already a scenario called “" + name + "”.", "error");
    return;
  }
  const scenario = {
    id: "scenario-" + name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") +
      "-" + Math.random().toString(36).slice(2, 7),
    name, description, enabled: false
  };
  // The import endpoint is the create path: send current rules + all
  // scenarios (existing ones preserved, new one appended).
  try {
    await saveRulesAndScenarios(state.rules, state.scenarios.concat([scenario]),
      "Scenario “" + name + "” created. Now assign rules to it in the rule editor.");
    $("#scenario-name").value = "";
    $("#scenario-description").value = "";
  } catch (e) { /* toast already shown */ }
}

async function cloneScenario(scenarioId) {
  const original = state.scenarios.find((sc) => sameId(sc.id, scenarioId));
  if (!original) return;
  const copy = Object.assign(cloneJson(original), {
    id: uid("scenario"),
    name: (original.name || "Scenario") + " (copy)",
    enabled: false
  });
  const clonedRules = state.rules
    .filter((r) => sameId(r.scenario_id, original.id))
    .map((r) => Object.assign(cloneJson(r), { id: uid("rule"), scenario_id: copy.id }));
  try {
    await saveRulesAndScenarios(
      state.rules.concat(clonedRules),
      state.scenarios.concat([copy]),
      "Scenario cloned with " + clonedRules.length + " rule" +
      (clonedRules.length === 1 ? "" : "s") + " (the copy is off).");
  } catch (e) { /* toast already shown */ }
}

/* --------------------------- Breakpoints view --------------------------- */

function renderBreakpoints() {
  const req = $("#bp-request");
  const res = $("#bp-response");
  if (document.activeElement !== req) req.checked = !!state.breakpoints.request;
  if (document.activeElement !== res) res.checked = !!state.breakpoints.response;

  const now = Date.now();
  const liveIds = new Set(state.paused.map((p) => String(p.id)));
  for (const id of Array.from(ui.pausedFirstSeen.keys())) {
    if (!liveIds.has(id)) ui.pausedFirstSeen.delete(id);
  }
  state.paused.forEach((p) => {
    if (!ui.pausedFirstSeen.has(String(p.id))) ui.pausedFirstSeen.set(String(p.id), now);
  });

  // Only rebuild the cards when the set of paused items changes, so edits
  // in progress are never wiped by a live state push.
  const signature = state.paused.map((p) => p.id + ":" + p.stage).join("|");
  $("#paused-empty").hidden = state.paused.length > 0;
  if (signature === ui.pausedSignature) { updateWaitingLabels(); return; }
  ui.pausedSignature = signature;

  $("#paused-list").innerHTML = state.paused.map((p, index) => {
    const isResponse = p.stage === "response";
    const method = String(p.method || "GET").toUpperCase();
    const prefix = "paused" + index;
    return '<article class="card paused-card" data-paused-id="' + esc(p.id) +
      '" data-prefix="' + prefix + '">' +
      '<div class="paused-head"><span class="stage-chip">' +
      (isResponse ? "Response paused" : "Request paused") + "</span>" +
      "<h3>" + esc(method) + " " + esc(pathOf(p.url) || p.url || "") + "</h3>" +
      '<span class="paused-waiting" data-waiting-for="' + esc(p.id) + '"></span></div>' +
      '<p class="paused-url">' + esc(p.url || "") + "</p>" +
      '<p class="muted">Auto-continues if left waiting.</p>' +
      '<div class="field-row">' +
      '<div class="field"><label for="paused-method-' + esc(p.id) + '">Method</label>' +
      '<input type="text" id="paused-method-' + esc(p.id) + '" data-paused-field="method" value="' + esc(method) + '" autocomplete="off"></div>' +
      '<div class="field" style="flex:2 1 260px"><label for="paused-url-' + esc(p.id) + '">URL</label>' +
      '<input type="text" id="paused-url-' + esc(p.id) + '" data-paused-field="url" value="' + esc(p.url || "") + '" autocomplete="off" spellcheck="false"></div>' +
      '<div class="field"><label for="paused-status-' + esc(p.id) + '">Status (for Fulfill)</label>' +
      '<input type="number" id="paused-status-' + esc(p.id) + '" data-paused-field="status" min="100" max="599" value="' +
      esc(p.status == null ? 200 : p.status) + '"></div></div>' +
      headerEditorHtml(prefix, { headers: p.headers }, { label: "Headers" }) +
      '<div class="field"><label for="paused-body-' + esc(p.id) + '">' + (isResponse ? "Response body" : "Request body") + "</label>" +
      '<textarea id="paused-body-' + esc(p.id) + '" data-paused-field="body" data-json-editor="1" rows="8" spellcheck="false" placeholder="(empty)">' +
      esc(prettyBody(p.body)) + "</textarea></div>" +
      '<div class="paused-actions">' +
      '<button type="button" class="btn btn--primary" data-paused-action="continue" data-paused-id="' + esc(p.id) + '">Continue</button>' +
      '<button type="button" class="btn btn--secondary" data-paused-action="fulfill" data-paused-id="' + esc(p.id) + '">Fulfill with these values</button>' +
      '<button type="button" class="btn btn--secondary" data-paused-save="' + esc(p.id) + '">Save as rule…</button>' +
      '<span class="spacer"></span>' +
      '<button type="button" class="btn btn--danger" data-paused-action="fail" data-paused-id="' + esc(p.id) + '">Fail request</button>' +
      "</div></article>";
  }).join("");
  $$(".paused-card").forEach((card) => bindActionScope(card, card.dataset.prefix));
  updateWaitingLabels();
}

/** Turn a paused request/response (with your edits) into a draft rule. */
function savePausedAsRule(id) {
  const pausedItem = state.paused.find((item) => sameId(item.id, id));
  if (!pausedItem) return;
  const card = document.querySelector(
    '[data-paused-id="' + CSS.escape(String(id)) + '"].paused-card');
  const field = (name) => card ? card.querySelector('[data-paused-field="' + name + '"]') : null;
  const errors = [];
  const headers = card ? collectHeaderEditor(card.dataset.prefix, errors).headers : {};
  if (errors.length) { toast(errors[0], "error"); return; }
  const url = field("url") ? field("url").value.trim() : (pausedItem.url || "");
  const method = field("method") ? field("method").value.trim().toUpperCase()
    : String(pausedItem.method || "GET").toUpperCase();
  const body = field("body") ? field("body").value : (pausedItem.body || "");
  const status = Number(field("status") ? field("status").value : 200) || 200;
  const isResponse = pausedItem.stage === "response";

  const draft = blankRule();
  draft.name = (isResponse ? "Canned response for " : "Rewrite ") +
    (pathOf(url).split("?")[0] || hostOf(url) || "request");
  draft.match.methods = method ? [method] : [];
  draft.match.host_contains = hostOf(url);
  draft.match.path_contains = pathOf(url).split("?")[0];
  draft.action = isResponse
    ? { type: "replace_response", status, headers, body }
    : { type: "modify_request", method, url, headers, body,
        remove_headers: [], header_ops: [], find_replace: [],
        body_file: null, set_query: {}, remove_query: [] };
  showView("rules");
  openRuleEditor(null, draft);
  toast("Drafted a rule from the paused " + (isResponse ? "response" : "request") +
    ". The original is still paused in Breakpoints — don't keep the TV waiting too long.");
}

function updateWaitingLabels() {
  $$("[data-waiting-for]").forEach((el) => {
    const since = ui.pausedFirstSeen.get(el.dataset.waitingFor);
    if (!since) { el.textContent = ""; return; }
    const seconds = Math.max(0, Math.floor((Date.now() - since) / 1000));
    el.textContent = "TV waiting " + seconds + "s";
  });
}

async function resolvePaused(id, action) {
  const card = document.querySelector('[data-paused-id="' + CSS.escape(String(id)) + '"].paused-card');
  const field = (name) => card ? card.querySelector('[data-paused-field="' + name + '"]') : null;
  let headers = {};
  if (action !== "fail" && card) {
    const errors = [];
    headers = collectHeaderEditor(card.dataset.prefix, errors).headers;
    if (errors.length) { toast(errors[0], "error"); return; }
  }
  const status = Number(field("status") ? field("status").value : 200);
  if (action === "fulfill" && (!Number.isInteger(status) || status < 100 || status > 599)) {
    toast("For Fulfill, the status must be between 100 and 599.", "error");
    return;
  }
  const pausedItem = state.paused.find((p) => sameId(p.id, id));
  const payload = {
    id: pausedItem ? pausedItem.id : id,
    action,
    method: field("method") ? field("method").value.trim().toUpperCase() : "",
    url: field("url") ? field("url").value.trim() : "",
    headers,
    body: field("body") ? field("body").value : "",
    status
  };
  const labels = { continue: "Continued — the TV is moving again.",
    fulfill: "Fulfilled with your values.", fail: "Request failed on purpose." };
  try {
    await act(() => post("/api/paused/resolve", payload), labels[action]);
  } catch (e) { /* toast already shown */ }
}

/* --------------------------- Chaos presets ---------------------------
   Each preset creates a scenario (off) with one match-everything rule,
   so nothing changes until the tester deliberately switches it on. */

const CHAOS_PRESETS = [
  { id: "offline", name: "Device offline", blurb: "Every request fails as if the network vanished.",
    rule: () => ({ action: { type: "fail", error_reason: "InternetDisconnected" } }) },
  { id: "dns", name: "DNS failure", blurb: "Hostnames stop resolving (NameNotResolved).",
    rule: () => ({ action: { type: "fail", error_reason: "NameNotResolved" } }) },
  { id: "timeout", name: "Requests time out", blurb: "Long delay, then a timeout error.",
    rule: () => ({ delay_ms: 8000, action: { type: "fail", error_reason: "TimedOut" } }) },
  { id: "reset", name: "Connection reset", blurb: "Connections drop mid-flight.",
    rule: () => ({ action: { type: "fail", error_reason: "ConnectionReset" } }) },
  { id: "malformed", name: "Malformed JSON", blurb: "200 OK with a body that is not JSON at all.",
    rule: () => ({ action: { type: "replace_response", status: 200,
      headers: { "content-type": "application/json" }, body: "{not json, sorry" } }) },
  { id: "empty", name: "Empty body", blurb: "200 OK, zero bytes. Empty-state UI, please.",
    rule: () => ({ action: { type: "replace_response", status: 200,
      headers: { "content-type": "application/json" }, body: "" } }) },
  { id: "maintenance", name: "Maintenance (503)", blurb: "Service unavailable with a Retry-After hint.",
    rule: () => ({ action: { type: "replace_response", status: 503,
      headers: { "content-type": "application/json", "retry-after": "120" },
      body: '{"error":"maintenance","message":"We are doing maintenance. Please try again soon."}' } }) },
  { id: "ratelimit", name: "Rate limited (429)", blurb: "Too many requests — does the app back off?",
    rule: () => ({ action: { type: "replace_response", status: 429,
      headers: { "content-type": "application/json", "retry-after": "30" },
      body: '{"error":"rate_limited","message":"Too many requests."}' } }) },
  { id: "auth", name: "Auth expired (401)", blurb: "Session gone. The app should ask for sign-in.",
    rule: () => ({ action: { type: "replace_response", status: 401,
      headers: { "content-type": "application/json" },
      body: '{"error":"unauthorized","message":"Your session has expired."}' } }) },
  { id: "graphql", name: "GraphQL errors", blurb: "200 OK carrying a GraphQL errors array, data null.",
    rule: () => ({ action: { type: "replace_response", status: 200,
      headers: { "content-type": "application/json" },
      body: '{"data":null,"errors":[{"message":"Cannot query field \\"feed\\" on type \\"Query\\".","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}' } }) },
  { id: "slow", name: "Slow + jittery network", blurb: "3s delay plus up to 2s random jitter, real answers.",
    rule: () => ({ delay_ms: 3000, delay_jitter_ms: 2000, action: { type: "pass" } }) },
  { id: "huge", name: "Huge payload", blurb: "A ~256 KB JSON body. Watch memory and parsing.",
    rule: () => ({ action: { type: "replace_response", status: 200,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ items: Array.from({ length: 4000 }, (_, i) => ({
        id: i, title: "Item number " + i, description: "Padding to make this payload properly huge." })) }) } }) },
  { id: "pagination", name: "Pagination pages", blurb: "Sequence: page 1, page 2, then an empty last page.",
    rule: () => ({ action: { type: "sequence", steps: [
      { type: "replace_response", status: 200, headers: { "content-type": "application/json" },
        body: '{"items":[{"id":1},{"id":2}],"next_cursor":"page-2","has_more":true}' },
      { type: "replace_response", status: 200, headers: { "content-type": "application/json" },
        body: '{"items":[{"id":3},{"id":4}],"next_cursor":"page-3","has_more":true}' },
      { type: "replace_response", status: 200, headers: { "content-type": "application/json" },
        body: '{"items":[],"next_cursor":null,"has_more":false}' }
    ] } }) }
];

function renderChaosGallery() {
  const grid = $("#chaos-grid");
  if (!grid || grid.dataset.ready) return;
  grid.dataset.ready = "1";
  grid.innerHTML = CHAOS_PRESETS.map((preset) =>
    '<div class="chaos-item"><strong>' + esc(preset.name) + "</strong>" +
    "<p>" + esc(preset.blurb) + "</p>" +
    '<button type="button" class="btn btn--secondary btn--small" data-chaos="' + esc(preset.id) +
    '">Create scenario</button></div>').join("");
}

async function createChaosPreset(presetId) {
  const preset = CHAOS_PRESETS.find((item) => item.id === presetId);
  if (!preset) return;
  const scenario = {
    id: uid("scenario"),
    name: "Chaos: " + preset.name,
    description: preset.blurb + " Matches every request — narrow the rule's match if needed.",
    enabled: false
  };
  const draft = Object.assign(blankRule(), preset.rule());
  draft.id = uid("rule");
  draft.name = "Chaos: " + preset.name;
  draft.tags = ["chaos"];
  draft.folder = "Chaos presets";
  draft.scenario_id = scenario.id;
  draft.enabled = true;
  try {
    await saveRulesAndScenarios(
      state.rules.concat([normaliseRule(draft)]),
      state.scenarios.concat([scenario]),
      "Scenario “" + scenario.name + "” created (off). Switch it on in Scenarios when ready.");
    showView("scenarios");
  } catch (e) { /* toast already shown */ }
}

/* --------------------------- HAR import --------------------------- */

async function importHarFile(file) {
  let parsed;
  try {
    parsed = JSON.parse(await file.text());
  } catch (e) {
    toast("That file isn't valid JSON, so no HAR was imported.", "error");
    return;
  }
  try {
    const data = await post("/api/import/har", parsed);
    const added = data && data.added != null ? data.added : null;
    toast(added != null
      ? "Imported " + added + " request" + (added === 1 ? "" : "s") + " from the HAR file."
      : "HAR file imported.", "success");
    showView("traffic");
    await fetchState();
  } catch (err) {
    toast("HAR import failed: " + err.message, "error");
  }
}

/* --------------------------- Local servlet --------------------------- */

function renderServlet() {
  const servlet = state.servlet;
  const signature = JSON.stringify(servlet);
  if (unchanged("servlet", signature)) return;

  $("#servlet-status-line").textContent = servlet.running
    ? "Running on port " + servlet.port + (servlet.lan
        ? " — reachable from other devices on your network."
        : " — this computer only (localhost).") +
      (servlet.token_required ? " A token is required." : " No token required.")
    : "The servlet is off. Nothing is listening.";

  /* Don't clobber half-typed settings on a live state push. */
  if (!ui.servletDirty) {
    $("#servlet-enabled").checked = !!servlet.running;
    $("#servlet-lan").checked = !!servlet.lan;
    if (servlet.port) $("#servlet-port").value = servlet.port;
  }
  $("#servlet-lan-warning").hidden = !($("#servlet-lan").checked || servlet.lan);
  
  $("#servlet-urls").innerHTML = servlet.urls.length
    ? servlet.urls.map((url) =>
        '<div class="servlet-url"><code>' + esc(url) + "</code>" +
        '<button type="button" class="btn btn--secondary btn--small" data-copy-url="' +
        esc(url) + '">Copy</button></div>').join("")
    : '<p class="muted">Start the servlet to see its addresses here.</p>';

  $("#servlet-routes").innerHTML = servlet.routes.length
    ? '<table class="headers-table"><thead><tr><th>Method</th><th>Path pattern</th><th>Rule</th></tr></thead><tbody>' +
      servlet.routes.map((route) =>
        "<tr><td>" + esc(route.method || "*") + "</td><td>" + esc(route.pattern || "") +
        "</td><td>" + esc(route.rule || "") + "</td></tr>").join("") + "</tbody></table>"
    : '<p class="muted">No routes yet — add a “local file” or “local folder” rule.</p>';

  const log = servlet.log.slice().reverse();
  $("#servlet-log").innerHTML = log.length
    ? '<table class="headers-table"><thead><tr><th>Time</th><th>Request</th><th>Status</th><th>Rule</th></tr></thead><tbody>' +
      log.slice(0, 100).map((entry) =>
        "<tr><td>" + esc(formatTime(entry.at)) + "</td><td>" +
        esc((entry.method || "") + " " + (entry.path || "")) + "</td><td>" +
        esc(entry.status == null ? "—" : entry.status) + "</td><td>" +
        esc(entry.rule || "—") + "</td></tr>").join("") + "</tbody></table>"
    : '<p class="muted">No requests yet. Call one of the addresses above and it will show up here.</p>';
}

async function applyServletSettings() {
  const enabled = $("#servlet-enabled").checked;
  const lan = $("#servlet-lan").checked;
  const port = Number($("#servlet-port").value);
  const token = $("#servlet-token").value;
  if (enabled && (!Number.isInteger(port) || port < 1 || port > 65535)) {
    toast("Port must be a whole number between 1 and 65535.", "error");
    return;
  }
  if (enabled && lan && !token && !state.servlet.token_required &&
      !window.confirm("LAN access without a token means anyone on your network can fetch what the servlet serves. Continue anyway?")) {
    return;
  }
  if (enabled && !token && state.servlet.token_required &&
      !window.confirm("Applying with a blank token removes the token that is currently set. Continue?")) {
    return;
  }
  try {
    const data = await post("/api/servlet", { enabled, lan, port, token });
    ui.servletDirty = false;
    $("#servlet-token").value = "";
    toast(enabled
      ? "Servlet running" + (lan ? " on your network" : " on this computer") + ", port " + port + "."
      : "Servlet stopped. Nothing is listening now.", "success");
    if (data && isPlainObject(data)) {
      state.servlet = Object.assign(state.servlet, data);
      delete renderSignatures.servlet;
    }
    await fetchState();
  } catch (err) {
    toast("Servlet settings failed: " + err.message, "error");
  }
}

/* --------------------------- Settings view --------------------------- */

function renderSettings() {
  if (unchanged("settings", JSON.stringify(
      [state.connection, state.capabilities, state.interception, state.targets, ui.demoMode, state.working_dir]))) return;
  const workingDir = $("#working-dir");
  if (workingDir) workingDir.textContent = state.working_dir || "—";
  ensureTizenProfiles();
  const conn = state.connection;
  const caps = state.capabilities;
  const cap = (ok, yesText, noText) => ok
    ? '<span class="cap-yes">Yes</span> — ' + yesText
    : '<span class="cap-no">Limited</span> — ' + noText;

  $("#connection-details").innerHTML =
    "<dt>Status</dt><dd>" + esc(ui.demoMode ? "Demo mode (no service)" :
      ({ connected: "Connected", connecting: "Connecting…", error: "Connection problem" }[conn.status] ||
        (conn.closed ? "Connection closed — reconnect" : "Not connected"))) + "</dd>" +
    "<dt>Device</dt><dd>" + esc(conn.label || PLATFORM_LABELS[conn.platform] || conn.platform || "—") + "</dd>" +
    (conn.message ? "<dt>Message</dt><dd>" + esc(conn.message) + "</dd>" : "");

  const diag = state.interception || {};
  const modeLabel = { fetch: "Fetch", legacy: "Legacy Network", none: "None (pass-through)" }[diag.mode] || diag.mode || "—";
  $("#capability-details").innerHTML =
    "<dt>Full interception</dt><dd>" + cap(!!caps.fetch,
      "requests can be paused, edited and answered locally",
      "this device may only allow observing or simpler changes") + "</dd>" +
    "<dt>Legacy network</dt><dd>" + cap(!!caps.legacy_network,
      "older network events are available as a fallback",
      "not reported by this device") + "</dd>" +
    "<dt>Browser version</dt><dd>" + esc(caps.browser_version || diag.browser_version || "—") +
      ((caps.chrome_major || diag.chrome_major) ? " (Chrome " + esc(caps.chrome_major || diag.chrome_major) + ")" : "") + "</dd>" +
    "<dt>Interception mode</dt><dd>" + esc(modeLabel) +
      (diag.mode && diag.mode !== "none"
        ? (diag.verified ? " — verified (real interception events seen)"
                          : " — not verified yet (no interception event seen)")
        : "") + "</dd>" +
    "<dt>Active patterns</dt><dd>" + esc((diag.active_patterns || []).join(", ") || "—") + "</dd>" +
    "<dt>Interception events</dt><dd>Fetch " + esc(diag.fetch_events || 0) +
      " · legacy " + esc(diag.legacy_events || 0) +
      " · matching observed passing " + esc(diag.matching_observed || 0) + "</dd>" +
    (diag.inactive_reason
      ? "<dt>Not armed</dt><dd>" + esc(diag.inactive_reason) + "</dd>" : "") +
    (diag.fallback_reason
      ? "<dt>Fallback</dt><dd>" + esc(diag.fallback_reason) + "</dd>" : "") +
    (diag.last_refresh_error
      ? "<dt>Last refresh error</dt><dd>" + esc(diag.last_refresh_error) + "</dd>" : "");

  $("#targets-list").innerHTML = state.targets.length
    ? state.targets.map((t) =>
        '<div class="target-item"><strong>' + esc(t.title || "(untitled page)") +
        "</strong><span>" + esc(t.url || "") + "</span></div>").join("")
    : '<p class="muted">Connect a device to see its open pages here.</p>';
}

/* ============================ v0.3: tools settings ============================ */

function currentTools() {
  const base = defaultTools();
  const incoming = isPlainObject(state.tools) ? state.tools : {};
  const merged = Object.assign(base, cloneJson(incoming));
  merged.throttle = Object.assign(defaultTools().throttle,
    isPlainObject(incoming.throttle) ? incoming.throttle : {});
  for (const key of ["block_list", "allow_list", "focus_hosts", "host_mappings", "saved_filters"]) {
    if (!Array.isArray(merged[key])) merged[key] = [];
  }
  // saved_filters may live at state top level instead of inside tools.
  if (!merged.saved_filters.length && Array.isArray(state.saved_filters) && state.saved_filters.length) {
    merged.saved_filters = cloneJson(state.saved_filters);
  }
  merged.allow_list = merged.allow_list.map((entry) =>
    isPlainObject(entry) ? String(entry.pattern || "") : String(entry)).filter(Boolean);
  return merged;
}

/** POST the full tools settings object (merged over current server truth). */
async function postTools(patch, successMessage) {
  const full = Object.assign(currentTools(), patch || {});
  const data = await post("/api/tools", full);
  if (data && data.ok === false) throw new Error(data.message || data.error || "Tools were not saved.");
  if (successMessage) toast(successMessage, "success");
  await fetchState();
  return data;
}

/* ============================ Browser catalog ============================ */

const FALLBACK_PRESETS = [
  { id: "tv-1080", label: "TV 1920 × 1080 (Full HD)", width: 1920, height: 1080 },
  { id: "tv-4k", label: "TV 3840 × 2160 (4K UHD)", width: 3840, height: 2160 },
  { id: "tv-720", label: "TV 1280 × 720 (HD)", width: 1280, height: 720 },
  { id: "desktop", label: "Desktop 1440 × 900", width: 1440, height: 900 },
  { id: "tablet", label: "Tablet 1024 × 768", width: 1024, height: 768 },
  { id: "phone", label: "Phone 390 × 844", width: 390, height: 844 }
];
const FALLBACK_THROTTLE = [
  { id: "slow-3g", label: "Slow 3G-ish", latency_ms: 400, jitter_ms: 100, bandwidth_kbps: 400, reliability_percent: 100 },
  { id: "fast-3g", label: "Fast 3G-ish", latency_ms: 150, jitter_ms: 50, bandwidth_kbps: 1600, reliability_percent: 100 },
  { id: "hotel-wifi", label: "Bad hotel Wi-Fi", latency_ms: 250, jitter_ms: 200, bandwidth_kbps: 2000, reliability_percent: 95 },
  { id: "edge", label: "EDGE / 2G", latency_ms: 800, jitter_ms: 200, bandwidth_kbps: 100, reliability_percent: 100 }
];

function devicePresets() {
  const fromApi = ui.browserCatalog && Array.isArray(ui.browserCatalog.presets)
    ? ui.browserCatalog.presets.filter((p) => p && p.width && p.height) : [];
  const out = fromApi.slice();
  for (const fb of FALLBACK_PRESETS) {
    if (!out.some((p) => Number(p.width) === fb.width && Number(p.height) === fb.height)) out.push(fb);
  }
  return out;
}
function throttlePresets() {
  const fromApi = ui.browserCatalog && Array.isArray(ui.browserCatalog.throttle_presets)
    ? ui.browserCatalog.throttle_presets : [];
  return fromApi.length ? fromApi : FALLBACK_THROTTLE;
}

async function ensureBrowserCatalog() {
  if (ui.browserCatalog || ui.browserCatalogLoading) return;
  ui.browserCatalogLoading = true;
  try {
    const data = await api("/api/browsers");
    ui.browserCatalog = {
      browsers: Array.isArray(data && data.browsers) ? data.browsers : [],
      presets: Array.isArray(data && data.presets) ? data.presets : [],
      throttle_presets: Array.isArray(data && data.throttle_presets) ? data.throttle_presets : []
    };
  } catch (e) {
    ui.browserCatalog = { browsers: [], presets: [], throttle_presets: [], error: e.message };
  } finally {
    ui.browserCatalogLoading = false;
    if (!$("#wizard-backdrop").hidden && wizardPlatform() === "local-browser") renderWizardFields();
    renderBrowserPanel();
    if (!ui.toolsDirty) { delete renderSignatures.tools; renderTools(); }
  }
}

/* ============================ Wizard: local browser ============================ */

function localBrowserFieldsHtml() {
  const mode = ui.wizardMode;
  let html = '<div class="segmented segmented--big" role="group" aria-label="Local browser mode">' +
    '<button type="button" data-wizard-mode="launch" aria-pressed="' + (mode === "launch") + '"' +
    (mode === "launch" ? ' class="is-active"' : "") + ">Launch a browser for me</button>" +
    '<button type="button" data-wizard-mode="attach" aria-pressed="' + (mode === "attach") + '"' +
    (mode === "attach" ? ' class="is-active"' : "") + ">Attach to a running browser</button></div>";
  if (mode === "launch") {
    html += '<div class="wizard-help"><strong>An isolated profile, your real browser</strong>' +
      "<p>We start the browser with remote debugging and a <strong>separate, throwaway profile</strong> — " +
      "your everyday tabs, logins and history are untouched, and nothing you do here leaks into them. " +
      "Close the window (or disconnect) when you're done.</p></div>";
    const cat = ui.browserCatalog;
    if (!cat) {
      html += '<p class="muted"><span class="spinner" aria-hidden="true"></span>Looking for browsers on this computer…</p>';
    } else if (cat.browsers.length) {
      html += '<fieldset class="fieldset fieldset--plain"><legend class="field-label">Browser to launch</legend>' +
        '<div class="browser-pick-list">' + cat.browsers.map((b) => {
          const installed = b.installed !== false;
          const checked = ui.wizardBrowserId === String(b.id) ||
            (!ui.wizardBrowserId && installed && cat.browsers.find((x) => x.installed !== false) === b);
          return '<label class="browser-pick' + (installed ? "" : " is-missing") + '">' +
            '<input type="radio" name="wz-browser" value="' + esc(b.id) + '"' +
            (checked ? " checked" : "") + (installed ? "" : " disabled") + ">" +
            "<span><strong>" + esc(b.name || b.id) + "</strong>" +
            (b.path ? '<small>' + esc(b.path) + "</small>" : "") + "</span>" +
            '<span class="install-badge ' + (installed ? "is-installed" : "is-missing") + '">' +
            (installed ? "Installed" : "Not found") + "</span></label>";
        }).join("") + "</div></fieldset>";
    } else {
      html += '<p class="muted">No browsers were detected automatically' +
        (cat.error ? " (" + esc(cat.error) + ")" : "") +
        " — point us at one below, or use “Attach” instead.</p>";
    }
    html += '<div class="field"><label for="wz-browser-path">Custom browser path <span class="muted">(optional — overrides the choice above)</span></label>' +
      '<input type="text" id="wz-browser-path" name="browser_path" value="' + esc(wizardValues.browser_path) +
      '" placeholder="/usr/bin/chromium or C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" autocomplete="off" spellcheck="false"></div>' +
      '<div class="field"><label for="wz-start-url">Start URL <span class="muted">(optional)</span></label>' +
      '<input type="text" id="wz-start-url" name="start_url" value="' + esc(wizardValues.start_url) +
      '" placeholder="https://example.com/app — blank opens a blank page" autocomplete="off" spellcheck="false"></div>';
  } else {
    html += '<div class="wizard-help"><strong>Attach to a browser you started</strong>' +
      "<p>Start Chrome/Edge/Chromium with <code>--remote-debugging-port=9222</code> " +
      "(quit it fully first), open your app's page, then fetch its tabs here and pick one. " +
      "We attach to that tab only.</p></div>" +
      '<div class="field-row">' +
      '<div class="field"><label for="wz-attach-host">Host</label>' +
      '<input type="text" id="wz-attach-host" name="attach_host" value="' + esc(wizardValues.attach_host) +
      '" autocomplete="off" spellcheck="false"></div>' +
      '<div class="field"><label for="wz-attach-port">Port</label>' +
      '<input type="number" id="wz-attach-port" name="attach_port" value="' + esc(wizardValues.attach_port) +
      '" min="1" max="65535" step="1"></div></div>' +
      '<div class="stack-actions stack-actions--row">' +
      '<button type="button" class="btn btn--secondary" id="wz-fetch-tabs">Fetch tabs</button>' +
      '<span class="muted" id="wz-tabs-status" aria-live="polite"></span></div>' +
      '<div id="wz-tab-picker">' + wizardTabPickerHtml() + "</div>";
  }
  return html;
}

function wizardTabPickerHtml() {
  if (!ui.wizardTargets.length) {
    return '';
  }
  return '<fieldset class="fieldset fieldset--plain"><legend class="field-label">Tab to attach to</legend>' +
    '<div class="browser-pick-list">' + ui.wizardTargets.map((t, i) =>
      '<label class="browser-pick"><input type="radio" name="wz-target" value="' + esc(t.id) + '"' +
      ((ui.wizardTargetId ? String(ui.wizardTargetId) === String(t.id) : i === 0) ? " checked" : "") + ">" +
      "<span><strong>" + esc(t.title || "(untitled tab)") + "</strong><small>" + esc(t.url || "") +
      "</small></span></label>").join("") + "</div></fieldset>";
}

function bindLocalBrowserFields() {
  $$("[data-wizard-mode]").forEach((btn) => btn.addEventListener("click", () => {
    captureWizardValues();
    ui.wizardMode = btn.dataset.wizardMode;
    renderWizardFields();
  }));
  $$('input[name="wz-browser"]').forEach((radio) => radio.addEventListener("change", () => {
    ui.wizardBrowserId = radio.value;
  }));
  const fetchBtn = $("#wz-fetch-tabs");
  if (fetchBtn) fetchBtn.addEventListener("click", fetchWizardTabs);
}

async function fetchWizardTabs() {
  captureWizardValues();
  const host = wizardValues.attach_host || "127.0.0.1";
  const port = Number(wizardValues.attach_port) || 9222;
  const status = $("#wz-tabs-status");
  if (status) status.textContent = "Asking " + host + ":" + port + " for its tabs…";
  try {
    const data = await api("/api/targets?host=" + encodeURIComponent(host) +
      "&port=" + encodeURIComponent(port));
    if (data && data.ok === false) throw new Error(data.message || data.error || "No tabs returned.");
    ui.wizardTargets = Array.isArray(data && data.targets) ? data.targets : [];
    ui.wizardTargetId = ui.wizardTargets.length ? String(ui.wizardTargets[0].id) : "";
    const picker = $("#wz-tab-picker");
    if (picker) picker.innerHTML = wizardTabPickerHtml();
    if (status) status.textContent = ui.wizardTargets.length
      ? "Found " + ui.wizardTargets.length + " tab" + (ui.wizardTargets.length === 1 ? "" : "s") + " — pick one."
      : "That browser reported no open tabs. Open a page in it, then fetch again.";
  } catch (err) {
    if (status) status.textContent = "";
    showWizardError("Couldn't fetch tabs from " + host + ":" + port + " — " + err.message +
      " Is the browser running with --remote-debugging-port=" + port + "?");
  }
}

async function submitLocalBrowser() {
  captureWizardValues();
  hideWizardError();
  let payload;
  if (ui.wizardMode === "attach") {
    const host = wizardValues.attach_host || "127.0.0.1";
    const port = Number(wizardValues.attach_port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      showWizardError("Please enter the remote-debugging port (usually 9222).");
      const el = $("#wz-attach-port"); if (el) el.focus();
      return;
    }
    const picked = document.querySelector('input[name="wz-target"]:checked');
    payload = {
      platform: "local-browser", browser_id: "", browser_path: "",
      start_url: "", host, port,
      target_id: picked ? picked.value : (ui.wizardTargetId || "")
    };
  } else {
    const picked = document.querySelector('input[name="wz-browser"]:checked');
    const browserId = picked ? picked.value : ui.wizardBrowserId;
    const customPath = wizardValues.browser_path.trim();
    if (!browserId && !customPath) {
      showWizardError("Pick an installed browser above, or enter a custom browser path. If your browser is already running with remote debugging, switch to “Attach” instead.");
      return;
    }
    payload = {
      platform: "local-browser",
      // A custom path still needs a non-empty id, or the backend would read
      // it as attach-only; "custom" + browser_path says "launch this binary".
      browser_id: customPath ? (browserId || "custom") : browserId,
      browser_path: customPath,
      start_url: wizardValues.start_url.trim(),
      host: wizardValues.attach_host || "127.0.0.1",
      port: Number(wizardValues.attach_port) || 9222,
      target_id: ""
    };
    if (browserId) ui.wizardBrowserId = browserId;
  }
  saveWizardPrefs("local-browser");
  const button = $("#wizard-connect");
  const status = $("#wizard-status");
  button.disabled = true;
  button.textContent = "Connecting…";
  status.hidden = false;
  status.innerHTML = '<span class="spinner" aria-hidden="true"></span>' + esc(
    ui.wizardMode === "attach"
      ? "Attaching to your browser tab…"
      : "Launching the browser in its isolated profile — a window should appear in a moment…");
  try {
    const result = await connectWith(payload);
    closeWizard();
    toast((result && result.message) ||
      "Local browser connected — watch the Traffic tab, drive it from the Browser tab.", "success");
    showView("traffic");
    fetchState();
  } catch (err) {
    status.hidden = true;
    showWizardError(err.message + (ui.wizardMode === "attach"
      ? " Check the browser is still running with remote debugging on that host/port, then fetch tabs again."
      : " Check the browser is installed (or fix the custom path), then try again — or attach to a running browser instead."));
  } finally {
    button.disabled = false;
    renderWizardFieldsButtonOnly();
  }
}

/* ============================ Browser controls ============================ */

function browserConnected() {
  return state.connection.status === "connected" &&
    (state.connection.platform === "local-browser" || state.connection.platform === "chromium");
}

async function browserCommand(command, extra, successMessage) {
  const data = await post("/api/browser/command", Object.assign({ command }, extra || {}));
  if (data && data.ok === false) {
    throw new Error(data.message || data.error || ("Browser command “" + command + "” failed."));
  }
  if (successMessage) toast(successMessage, "success");
  return data || {};
}
async function browserAct(command, extra, successMessage) {
  try {
    const data = await browserCommand(command, extra, successMessage);
    fetchState();
    return data;
  } catch (err) {
    toast(err.message, "error");
    return null;
  }
}

function renderBrowserPanel() {
  const panel = $("#browser-panel");
  if (!panel) return;
  const connected = browserConnected();
  const signature = JSON.stringify([state.connection, connected,
    devicePresets().map((p) => p.id || p.label), ui.browserTabs, ui.screenshot ? 1 : 0]);
  if (unchanged("browserPanel", signature)) { renderLogs(); return; }
  $("#browser-controls").hidden = !connected;
  $("#browser-connect-btn").hidden = connected;
  $("#browser-panel-status").textContent = connected
    ? "Connected to " + (state.connection.label || PLATFORM_LABELS[state.connection.platform] || "browser") +
      (state.connection.target_label ? " · tab: " + state.connection.target_label : "") +
      ". Controls below act on that tab."
    : "Not connected to a browser yet. Choose “Local browser” in the connect dialog to launch Chrome/Edge/Chromium/Brave in an isolated profile, or attach to one already running with remote debugging.";
  const presetSel = $("#browser-preset");
  if (presetSel && presetSel.options.length !== devicePresets().length) {
    const prior = presetSel.value;
    presetSel.innerHTML = devicePresets().map((p) =>
      '<option value="' + esc(p.id || (p.width + "x" + p.height)) + '" data-width="' + esc(p.width) +
      '" data-height="' + esc(p.height) + '">' +
      esc(p.label || (p.width + " × " + p.height)) + "</option>").join("");
    if (prior) presetSel.value = prior;
  }
  renderBrowserTabs();
  renderLogs();
}

function renderBrowserTabs() {
  const el = $("#browser-tabs");
  if (!el) return;
  el.innerHTML = ui.browserTabs.length
    ? ui.browserTabs.map((t) =>
        '<div class="target-item browser-tab"><span><strong>' + esc(t.title || "(untitled tab)") +
        "</strong><span>" + esc(t.url || "") + "</span></span>" +
        '<button type="button" class="btn btn--secondary btn--small" data-attach-target="' +
        esc(t.id) + '">Switch to this tab</button></div>').join("")
    : '<p class="muted">Press “List tabs” to see the browser\'s pages.</p>';
}

async function refreshBrowserTabs() {
  const data = await browserAct("list_targets", {}, null);
  if (!data) return;
  ui.browserTabs = Array.isArray(data.targets) ? data.targets : [];
  delete renderSignatures.browserPanel;
  renderBrowserPanel();
  if (!ui.browserTabs.length) toast("The browser reported no tabs.");
}

/* WebSocket frames + console (from state) */
function renderLogs() {
  const wsEl = $("#ws-list");
  const consoleEl = $("#console-list");
  if (!wsEl || !consoleEl) return;
  const wsFilter = ($("#ws-filter") ? $("#ws-filter").value : "").trim().toLowerCase();
  const consoleFilter = ($("#console-filter") ? $("#console-filter").value : "").trim().toLowerCase();
  const signature = JSON.stringify([state.websocket_frames.length, state.console_logs.length,
    wsFilter, consoleFilter,
    state.websocket_frames.slice(-1), state.console_logs.slice(-1)]);
  if (unchanged("logs", signature)) return;

  const frames = state.websocket_frames.filter((f) => !wsFilter ||
    JSON.stringify(f).toLowerCase().includes(wsFilter)).slice(-200).reverse();
  $("#ws-count").textContent = state.websocket_frames.length
    ? "(" + state.websocket_frames.length + ")" : "";
  wsEl.innerHTML = frames.length ? frames.map((f) => {
    const dir = String(f.direction || f.type || "").toLowerCase();
    const sent = /sent|out|send|client/.test(dir);
    const data = f.data != null ? f.data : (f.payload != null ? f.payload : (f.message || ""));
    return '<div class="log-row"><span class="log-dir ' + (sent ? "log-sent" : "log-recv") + '">' +
      (sent ? "▲ sent" : "▼ received") + '</span><span class="log-time">' +
      esc(formatTime(f.at || f.timestamp || f.time)) + '</span>' +
      (f.url ? '<span class="log-url">' + esc(f.url) + "</span>" : "") +
      '<pre class="log-data">' + esc(prettyBody(typeof data === "string" ? data : JSON.stringify(data))) +
      "</pre></div>";
  }).join("") : '<p class="muted">' + (state.websocket_frames.length
    ? "No frames match that filter."
    : "No WebSocket frames captured yet. They appear here live when the app opens a socket.") + "</p>";

  const logs = state.console_logs.filter((l) => !consoleFilter ||
    JSON.stringify(l).toLowerCase().includes(consoleFilter)).slice(-200).reverse();
  $("#console-count").textContent = state.console_logs.length
    ? "(" + state.console_logs.length + ")" : "";
  consoleEl.innerHTML = logs.length ? logs.map((l) => {
    const level = String(l.level || l.type || "log").toLowerCase();
    const text = l.text != null ? l.text : (l.message != null ? l.message : JSON.stringify(l));
    return '<div class="log-row"><span class="log-level log-level-' + esc(level) + '">' + esc(level) +
      '</span><span class="log-time">' + esc(formatTime(l.at || l.timestamp || l.time)) + "</span>" +
      '<span class="log-text">' + esc(typeof text === "string" ? text : JSON.stringify(text)) + "</span>" +
      (l.source || l.url ? '<span class="log-url">' + esc(l.source || l.url) + "</span>" : "") +
      "</div>";
  }).join("") : '<p class="muted">' + (state.console_logs.length
    ? "No console messages match that filter."
    : "No console messages yet. console.log, warnings and page errors will show up here.") + "</p>";
}

/* ============================ Tools view ============================ */

const TOOL_TOGGLES = [
  ["no_cache", "No caching", "Strip cache headers / force revalidation so every load is fresh."],
  ["block_cookies", "Block cookies", "Drop Cookie / Set-Cookie headers in both directions."],
  ["anticomp", "Anticomp (no compression)", "Ask servers not to gzip, so bodies stay readable and editable."],
  ["sticky_auth", "Sticky auth", "Remember Authorization headers and replay them on later requests to the same host."],
  ["sticky_cookies", "Sticky cookies", "Remember cookies the server set and keep sending them, even if the app forgets."]
];

function blockRowHtml(row) {
  const r = row || { pattern: "", status: 403, enabled: true };
  return '<div class="row-editor" data-block-row>' +
    '<label class="row-check"><input type="checkbox" class="b-enabled"' + (r.enabled !== false ? " checked" : "") +
    ' aria-label="Block pattern enabled"></label>' +
    '<input type="text" class="b-pattern" value="' + esc(r.pattern || "") +
    '" placeholder="pattern, e.g. analytics or *.ads.example.com" aria-label="Block pattern" spellcheck="false">' +
    '<label class="row-check">→ status <input type="number" class="b-status" min="100" max="599" step="1" value="' +
    esc(r.status || 403) + '" aria-label="Status to answer with" style="width:84px"></label>' +
    '<button type="button" class="btn btn--danger btn--small" data-remove-row aria-label="Remove block pattern">Remove</button></div>';
}
function mapRowHtml(row) {
  const r = row || { from: "", to: "", enabled: true };
  return '<div class="row-editor" data-map-row>' +
    '<label class="row-check"><input type="checkbox" class="m-enabled"' + (r.enabled !== false ? " checked" : "") +
    ' aria-label="Mapping enabled"></label>' +
    '<input type="text" class="m-from" value="' + esc(r.from || "") +
    '" placeholder="from host, e.g. api.example.com" aria-label="From host" spellcheck="false">' +
    '<span class="row-arrow" aria-hidden="true">→</span>' +
    '<input type="text" class="m-to" value="' + esc(r.to || "") +
    '" placeholder="to host / URL, e.g. staging.example.com" aria-label="To host" spellcheck="false">' +
    '<button type="button" class="btn btn--danger btn--small" data-remove-row aria-label="Remove host mapping">Remove</button></div>';
}

function renderTools() {
  const form = $("#tools-form");
  if (!form) return;
  const tools = currentTools();
  const signature = JSON.stringify(tools) + "#" + throttlePresets().length;
  // Keep the focus-hosts box on Traffic in sync even while Tools is dirty.
  const focusInput = $("#focus-hosts");
  if (focusInput && document.activeElement !== focusInput) {
    const joined = (tools.focus_hosts || []).join(", ");
    if (focusInput.value !== joined) focusInput.value = joined;
  }
  if (ui.toolsDirty && ui.toolsLoaded) return; // never clobber half-typed edits
  if (unchanged("tools", signature) && ui.toolsLoaded) return;
  ui.toolsLoaded = true;

  $("#tools-block-rows").innerHTML = (tools.block_list || []).map(blockRowHtml).join("") ||
    '<p class="muted" data-empty-note>Nothing blocked. Add a pattern to start.</p>';
  $("#tools-allow").value = (tools.allow_list || []).join("\n");
  $("#tools-focus").value = (tools.focus_hosts || []).join(", ");
  $("#tools-toggles").innerHTML = TOOL_TOGGLES.map(([key, label, hint]) =>
    '<label class="switch-row" title="' + esc(hint) + '"><input type="checkbox" data-tool-toggle="' + key + '"' +
    (tools[key] ? " checked" : "") + '><span class="switch" aria-hidden="true"></span>' +
    "<span><strong>" + esc(label) + "</strong></span></label>").join("");
  $("#tools-map-rows").innerHTML = (tools.host_mappings || []).map(mapRowHtml).join("") ||
    '<p class="muted" data-empty-note>No mappings. Add one to reroute a host.</p>';
  const throttle = tools.throttle || {};
  $("#throttle-enabled").checked = !!throttle.enabled;
  const presetSel = $("#throttle-preset");
  presetSel.innerHTML = '<option value="">Custom…</option>' + throttlePresets().map((p) =>
    '<option value="' + esc(p.id || p.label || "") + '">' + esc(p.label || p.id || "Preset") + "</option>").join("");
  presetSel.value = throttle.preset || "";
  $("#throttle-latency").value = throttle.latency_ms || 0;
  $("#throttle-jitter").value = throttle.jitter_ms || 0;
  $("#throttle-bandwidth").value = throttle.bandwidth_kbps || 0;
  $("#throttle-reliability").value = throttle.reliability_percent == null ? 100 : throttle.reliability_percent;
  $("#tools-mirror").value = tools.mirror_dir || "";
  $("#tools-autosave").value = tools.autosave_session_path || "";
  $("#tools-dirty-note").hidden = true;
}

function collectTools() {
  const existing = currentTools();
  const blockList = $$("[data-block-row]").map((row) => {
    const pattern = $(".b-pattern", row).value.trim();
    const prior = (existing.block_list || []).find((b) => b.pattern === pattern);
    return {
      id: prior && prior.id ? prior.id : uid("block"),
      pattern,
      status: Math.min(599, Math.max(100, Number($(".b-status", row).value) || 403)),
      enabled: $(".b-enabled", row).checked
    };
  }).filter((b) => b.pattern);
  const hostMappings = $$("[data-map-row]").map((row) => ({
    from: $(".m-from", row).value.trim(),
    to: $(".m-to", row).value.trim(),
    enabled: $(".m-enabled", row).checked
  })).filter((m) => m.from && m.to);
  const toggles = {};
  $$("[data-tool-toggle]").forEach((input) => { toggles[input.dataset.toolToggle] = input.checked; });
  return Object.assign(existing, toggles, {
    block_list: blockList,
    allow_list: $("#tools-allow").value.split("\n").map((x) => x.trim()).filter(Boolean),
    focus_hosts: $("#tools-focus").value.split(",").map((x) => x.trim()).filter(Boolean),
    host_mappings: hostMappings,
    throttle: {
      preset: $("#throttle-preset").value,
      latency_ms: Math.max(0, Number($("#throttle-latency").value) || 0),
      jitter_ms: Math.max(0, Number($("#throttle-jitter").value) || 0),
      bandwidth_kbps: Math.max(0, Number($("#throttle-bandwidth").value) || 0),
      reliability_percent: Math.min(100, Math.max(0, Number($("#throttle-reliability").value) || 0)),
      enabled: $("#throttle-enabled").checked
    },
    mirror_dir: $("#tools-mirror").value.trim(),
    autosave_session_path: $("#tools-autosave").value.trim(),
    saved_filters: existing.saved_filters || []
  });
}

async function saveTools() {
  try {
    const full = collectTools();
    const data = await post("/api/tools", full);
    if (data && data.ok === false) throw new Error(data.message || data.error || "Tools were not saved.");
    ui.toolsDirty = false;
    delete renderSignatures.tools;
    delete renderSignatures.traffic;
    toast("Tools saved — they apply to traffic from now on.", "success");
    await fetchState();
  } catch (err) {
    toast("Couldn't save tools: " + err.message, "error");
  }
}

/* ============================ Flow filter & saved filters ============================ */

let flowTestTimer = null;
function scheduleFlowTest() {
  const expr = $("#flow-filter").value.trim();
  ui.flowExpr = expr;
  ui.flowError = "";
  if (!expr) { ui.flowMatches = null; ui.flowMatchesFor = null; renderTraffic(); return; }
  renderTraffic(); // instant local evaluation
  clearTimeout(flowTestTimer);
  flowTestTimer = setTimeout(async () => {
    try {
      const data = await post("/api/filter/test", { expression: expr });
      if ($("#flow-filter").value.trim() !== expr) return; // stale
      if (data && data.error) {
        ui.flowError = String(data.error);
        ui.flowMatches = null; ui.flowMatchesFor = null;
      } else if (data && Array.isArray(data.matches)) {
        ui.flowMatches = new Set(data.matches.map(String));
        ui.flowMatchesFor = expr;
        ui.flowError = "";
      }
    } catch (e) {
      // Backend unreachable / older build: local evaluation already applied.
      // A real parse error from the backend is still worth showing.
      ui.flowMatches = null; ui.flowMatchesFor = null;
      if (e.message && !/^Couldn't reach/.test(e.message)) ui.flowError = e.message;
    }
    delete renderSignatures.traffic;
    renderTraffic();
  }, 350);
}

function renderSavedFilterChips() {
  const el = $("#saved-filters");
  if (!el) return;
  const filters = currentTools().saved_filters || [];
  const signature = JSON.stringify(filters);
  if (unchanged("savedFilters", signature)) return;
  el.innerHTML = filters.length
    ? '<span class="muted">Saved:</span> ' + filters.map((f, i) =>
        '<span class="filter-chip"><button type="button" data-saved-filter="' + i +
        '" title="' + esc(f.expression || "") + '">' + esc(f.name || f.expression || "filter") +
        '</button><button type="button" data-delete-filter="' + i +
        '" aria-label="Delete saved filter ' + esc(f.name || "") + '">×</button></span>').join("")
    : "";
}

async function saveCurrentFilter() {
  const expr = $("#flow-filter").value.trim();
  if (!expr) { toast("Type a flow filter first, then save it."); $("#flow-filter").focus(); return; }
  const name = window.prompt("Name this filter:", expr);
  if (name == null) return;
  const filters = (currentTools().saved_filters || [])
    .filter((f) => f.name !== (name.trim() || expr))
    .concat([{ name: name.trim() || expr, expression: expr }]);
  try {
    await postTools({ saved_filters: filters }, "Filter “" + (name.trim() || expr) + "” saved.");
    delete renderSignatures.savedFilters;
  } catch (err) { toast("Couldn't save filter: " + err.message, "error"); }
}

async function deleteSavedFilter(index) {
  const filters = (currentTools().saved_filters || []).slice();
  const removed = filters.splice(index, 1)[0];
  try {
    await postTools({ saved_filters: filters },
      "Saved filter “" + (removed ? removed.name : "") + "” deleted.");
    delete renderSignatures.savedFilters;
  } catch (err) { toast("Couldn't delete filter: " + err.message, "error"); }
}

/* ============================ Annotate / snippets / schema ============================ */

async function annotateTraffic(id, marked, note) {
  // Optimistic local update so the star feels instant.
  const item = state.traffic.find((t) => sameId(t.id, id));
  if (item) { item.marked = marked; if (note != null) item.note = note; }
  ui.detailSignature = "";
  delete renderSignatures.traffic;
  renderTraffic();
  try {
    const data = await post("/api/traffic/annotate", { id, marked, note: note == null ? (item ? item.note || "" : "") : note });
    if (data && data.ok === false) throw new Error(data.message || data.error || "Annotation failed.");
    fetchState();
  } catch (err) {
    toast("Couldn't save that: " + err.message, "error");
    fetchState();
  }
}

async function exportSnippets() {
  const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
  if (!item) return;
  setDetailExtra('<p class="muted">Generating code snippets…</p>');
  let snippets;
  try {
    const data = await post("/api/export/snippets", { traffic_id: item.id });
    if (data && data.ok === false) throw new Error(data.message || data.error || "Snippet export failed.");
    snippets = { curl: data.curl || trafficAsCurl(item), python: data.python || "", fetch: data.fetch || "" };
  } catch (err) {
    snippets = { curl: trafficAsCurl(item), python: "", fetch: "" };
    toast("Snippet service unavailable (" + err.message + ") — showing a locally built cURL instead.", "error");
  }
  ui.snippets = snippets;
  setDetailExtra('<div class="test-result"><h4>Export as code</h4>' +
    [["curl", "cURL"], ["python", "Python (requests)"], ["fetch", "JavaScript fetch"]]
      .filter(([key]) => snippets[key])
      .map(([key, label]) =>
        "<p><strong>" + label + '</strong> <button type="button" class="btn btn--secondary btn--small" ' +
        'data-copy-snippet="' + key + '">Copy</button></p>' +
        '<pre class="body-block">' + esc(snippets[key]) + "</pre>").join("") + "</div>");
}

async function validateSchema() {
  const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
  const input = $("#schema-input");
  const result = $("#schema-result");
  if (!item || !input || !result) return;
  ui.schemaText = input.value;
  let schema;
  try {
    schema = JSON.parse(input.value);
  } catch (e) {
    result.innerHTML = '<span class="schema-badge is-invalid">✗ Schema is not valid JSON</span>';
    return;
  }
  result.innerHTML = '<span class="muted">Validating…</span>';
  try {
    const data = await post("/api/validate-schema", { traffic_id: item.id, schema });
    if (data && data.ok === false && data.valid == null) {
      throw new Error(data.message || data.error || "Validation failed.");
    }
    if (data && data.valid) {
      result.innerHTML = '<span class="schema-badge is-valid">✓ Valid against the schema</span>';
    } else {
      const errors = (data && Array.isArray(data.errors)) ? data.errors : ["Does not match the schema."];
      result.innerHTML = '<span class="schema-badge is-invalid">✗ Invalid — ' + errors.length +
        " problem" + (errors.length === 1 ? "" : "s") + '</span><ul class="check-list">' +
        errors.map((e) => '<li class="check-bad">✗ ' + esc(typeof e === "string" ? e : JSON.stringify(e)) +
          "</li>").join("") + "</ul>";
    }
  } catch (err) {
    result.innerHTML = '<span class="schema-badge is-invalid">✗ ' + esc(err.message) + "</span>";
  }
}

/* ============================ Compose ============================ */

function openCompose(prefill, title) {
  ui.lastFocused = document.activeElement;
  const p = prefill || {};
  $("#compose-title").textContent = title || "Compose a request";
  $("#compose-method").value = String(p.method || "GET").toUpperCase();
  $("#compose-url").value = p.url || "";
  $("#compose-headers").value = typeof p.headers === "string" ? p.headers : headersToText(p.headers);
  $("#compose-body").value = p.body || "";
  $("#compose-repeat").value = p.repeat || 1;
  $("#compose-interval").value = p.interval_ms || 0;
  $("#compose-error").hidden = true;
  $("#compose-results").innerHTML = "";
  $("#compose-backdrop").hidden = false;
  (p.focusRepeat ? $("#compose-repeat") : $("#compose-url")).focus();
}
function closeCompose() {
  $("#compose-backdrop").hidden = true;
  if (ui.lastFocused && ui.lastFocused.focus) ui.lastFocused.focus();
}
function composeFromTraffic(repeat) {
  const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
  if (!item) return;
  openCompose({
    method: item.method, url: item.url, headers: item.request_headers,
    body: typeof item.request_body === "string" ? item.request_body : "",
    repeat: repeat ? 5 : 1, interval_ms: repeat ? 1000 : 0, focusRepeat: !!repeat
  }, repeat ? "Repeat this request" : "Edit & replay");
}

async function submitCompose(event) {
  event.preventDefault();
  const errorEl = $("#compose-error");
  errorEl.hidden = true;
  let headers;
  try {
    headers = textToHeaders($("#compose-headers").value);
  } catch (err) {
    errorEl.textContent = err.message;
    errorEl.hidden = false;
    return;
  }
  const url = $("#compose-url").value.trim();
  if (!url) {
    errorEl.textContent = "Please enter a URL to send to.";
    errorEl.hidden = false;
    $("#compose-url").focus();
    return;
  }
  const payload = {
    method: $("#compose-method").value,
    url, headers,
    body: $("#compose-body").value,
    repeat: Math.min(100, Math.max(1, Number($("#compose-repeat").value) || 1)),
    interval_ms: Math.max(0, Number($("#compose-interval").value) || 0)
  };
  const button = $("#compose-send");
  button.disabled = true;
  button.textContent = payload.repeat > 1 ? "Sending " + payload.repeat + " times…" : "Sending…";
  $("#compose-results").innerHTML = '<p class="muted"><span class="spinner" aria-hidden="true"></span>Waiting for the answer…</p>';
  try {
    const data = await post("/api/compose", payload);
    if (data && data.ok === false) throw new Error(data.message || data.error || "Compose failed.");
    const results = data && Array.isArray(data.results) ? data.results : [data || {}];
    $("#compose-results").innerHTML = '<div class="test-result"><h4>Result' +
      (results.length > 1 ? "s (" + results.length + ")" : "") + "</h4>" +
      results.map((r, i) =>
        "<p>" + (results.length > 1 ? "<strong>#" + (i + 1) + "</strong> " : "") +
        (r.error
          ? '<span class="regex-bad">✗ ' + esc(r.error) + "</span>"
          : "Status <strong>" + esc(r.status == null ? "—" : r.status) + "</strong>") +
        (r.duration_ms != null ? ' <span class="muted">· ' + esc(formatDuration(r.duration_ms)) + "</span>" : "") +
        "</p>" + (r.body ? bodyBlock(r.body, "") : "")).join("") + "</div>";
    fetchState();
  } catch (err) {
    $("#compose-results").innerHTML = "";
    errorEl.textContent = "Couldn't send: " + err.message;
    errorEl.hidden = false;
  } finally {
    button.disabled = false;
    button.textContent = "Send request";
  }
}

/* ============================ Session save / load ============================ */

function exportSession() {
  download("/api/session/export", "cdpinterceptor-session.json")
    .then(() => toast("Session saved — traffic, rules and tools in one file.", "success"))
    .catch((err) => toast("Couldn't save the session: " + err.message, "error"));
}
async function importSessionFile(file) {
  let parsed;
  try {
    parsed = JSON.parse(await file.text());
  } catch (e) {
    toast("That file isn't valid JSON, so no session was loaded.", "error");
    return;
  }
  if (!window.confirm("Load this session? It replaces the current traffic, rules and tools.")) return;
  try {
    const data = await post("/api/session/import", parsed);
    if (data && data.ok === false) throw new Error(data.message || data.error || "Import failed.");
    ui.selectedTrafficId = null;
    ui.toolsDirty = false;
    delete renderSignatures.tools;
    toast("Session loaded.", "success");
    showView("traffic");
    await fetchState();
  } catch (err) {
    toast("Session load failed: " + err.message, "error");
  }
}


/* --------------------------- Render everything --------------------------- */

function renderAll() {
  renderConnection();
  renderHome();
  renderTraffic();
  renderBrowserPanel();
  renderTools();
  renderRules();
  renderScenarios();
  renderBreakpoints();
  renderServlet();
  renderSettings();
  if (ui.editingRuleId && ui.editingRuleId !== "__new") renderEditorStats(ui.editingRuleId);
}

/* --------------------------- Event wiring --------------------------- */

function bindEvents() {
  $$(".nav-item[data-view]").forEach((btn) =>
    btn.addEventListener("click", () => { showView(btn.dataset.view); renderConnection(); }));

  $("#connect-btn").addEventListener("click", () => showView("home"));
  $("#traffic-empty-connect").addEventListener("click", () => showView("home"));
  bindHomeEvents();
  $("#disconnect-btn").addEventListener("click", () =>
    act(() => post("/api/disconnect", {}), "Disconnected. Your rules and scenarios are kept.")
      .catch(() => {}));

  // Wizard
  $$('input[name="platform"]').forEach((radio) =>
    radio.addEventListener("change", renderWizardFields));
  $("#wizard-form").addEventListener("submit", submitWizard);
  $("#wizard-close").addEventListener("click", closeWizard);
  $("#wizard-cancel").addEventListener("click", closeWizard);
  $("#wizard-backdrop").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) closeWizard();
  });

  // Traffic
  ["traffic-filter", "traffic-method", "traffic-status"].forEach((id) => {
    $("#" + id).addEventListener("input", renderTraffic);
    $("#" + id).addEventListener("change", renderTraffic);
  });
  $("#traffic-body").addEventListener("click", (event) => {
    const star = event.target.closest("[data-mark-id]");
    if (star) {
      event.stopPropagation();
      const item = state.traffic.find((t) => sameId(t.id, star.dataset.markId));
      if (item) annotateTraffic(item.id, !item.marked, item.note || "");
      return;
    }
    const row = event.target.closest("[data-traffic-id]");
    if (row) selectTraffic(row.dataset.trafficId);
  });
  $("#traffic-body").addEventListener("keydown", (event) => {
    const row = event.target.closest("[data-traffic-id]");
    if (row && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      selectTraffic(row.dataset.trafficId);
    }
  });
  $("#detail-close").addEventListener("click", clearSelection);
  const toolbarRepeat = $("#toolbar-repeat");
  if (toolbarRepeat) toolbarRepeat.addEventListener("click", () => {
    if (ui.selectedTrafficId) composeFromTraffic(true);
    else toast("Select a request first, then repeat it.");
  });
  const sbBp = $("#sb-breakpoints");
  if (sbBp) sbBp.addEventListener("click", () => $("#pause-all-btn").click());
  const focussedOnly = $("#focussed-only");
  if (focussedOnly) focussedOnly.addEventListener("change", () => {
    ui.focussedOnly = focussedOnly.checked;
    try { localStorage.setItem("cdp-focussed-only", ui.focussedOnly ? "1" : "0"); } catch (e) {}
    delete renderSignatures.traffic;
    renderTraffic();
  });
  // Context menu: dispatch + dismiss
  const ctxMenu = $("#context-menu");
  if (ctxMenu) ctxMenu.addEventListener("click", (event) => {
    const btn = event.target.closest("[data-ctx]");
    if (btn) runContextAction(btn.dataset.ctx, btn.dataset.ctxArg);
  });
  document.addEventListener("click", (event) => {
    if (ctxMenu && !ctxMenu.hidden && !ctxMenu.contains(event.target)) closeContextMenu();
  });
  const trafficContext = (event) => {
    const leaf = event.target.closest("[data-traffic-id]");
    const nodeRow = event.target.closest("[data-node-type]");
    if (leaf) {
      event.preventDefault();
      selectTraffic(leaf.dataset.trafficId);
      const item = state.traffic.find((t) => sameId(t.id, leaf.dataset.trafficId));
      if (item) openContextMenu(event.clientX, event.clientY, trafficContextItems(item));
    } else if (nodeRow && nodeRow.dataset.nodeBase) {
      event.preventDefault();
      selectNode({ type: nodeRow.dataset.nodeType, base: nodeRow.dataset.nodeBase,
        prefix: nodeRow.dataset.nodePrefix || "/", label: nodeRow.dataset.nodeLabel || nodeRow.dataset.nodeBase });
      openContextMenu(event.clientX, event.clientY, hostContextItems(nodeRow.dataset.nodeBase));
    }
  };
  $("#structure-tree").addEventListener("contextmenu", trafficContext);
  $("#traffic-body").addEventListener("contextmenu", trafficContext);
  $("#traffic-detail").addEventListener("contextmenu", (event) => {
    if (event.target.closest("input, textarea, select")) return;
    const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
    if (item) {
      event.preventDefault();
      openContextMenu(event.clientX, event.clientY, trafficContextItems(item));
    } else if (ui.selectedNode && ui.selectedNode.base) {
      event.preventDefault();
      openContextMenu(event.clientX, event.clientY, hostContextItems(ui.selectedNode.base));
    }
  });
  $("#detail-create-rule").addEventListener("click", createRuleFromTraffic);
  $("#detail-copy-url").addEventListener("click", async () => {
    const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
    if (!item) return;
    try {
      await navigator.clipboard.writeText(item.url || "");
      toast("URL copied.", "success");
    } catch (e) {
      toast("Couldn't copy automatically — the URL is shown at the top of the panel.", "error");
    }
  });
  $("#detail-copy-curl").addEventListener("click", () => {
    const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
    if (item) copyText(trafficAsCurl(item), "cURL command");
  });
  $("#detail-replay").addEventListener("click", replayTraffic);
  $("#detail-why").addEventListener("click", whyRuleMatched);
  const pickHar = () => $("#import-har-file").click();
  $("#import-har-btn").addEventListener("click", pickHar);
  const settingsHar = $("#settings-import-har");
  if (settingsHar) settingsHar.addEventListener("click", pickHar);
  $("#import-har-file").addEventListener("change", (event) => {
    const file = event.target.files[0];
    event.target.value = "";
    if (file) importHarFile(file);
  });
  const clearTraffic = () =>
    act(() => post("/api/traffic/clear", {}), "Traffic cleared.").catch(() => {});
  $("#clear-traffic-btn").addEventListener("click", clearTraffic);
  $("#settings-clear-traffic").addEventListener("click", clearTraffic);
  const exportHar = () =>
    download("/api/export/har", "cdpinterceptor-traffic.har")
      .then(() => toast("HAR file downloaded — it opens in browser dev tools and Charles.", "success"))
      .catch((err) => toast(err.message, "error"));
  $("#export-har-btn").addEventListener("click", exportHar);
  $("#settings-export-har").addEventListener("click", exportHar);

  // Rules
  $("#new-rule-btn").addEventListener("click", () => openRuleEditor(null));
  $("#rules-empty-new").addEventListener("click", () => openRuleEditor(null));
  $("#editor-close").addEventListener("click", closeRuleEditor);
  $("#editor-cancel").addEventListener("click", closeRuleEditor);
  $("#rule-form").addEventListener("submit", submitRule);
  $("#rule-form").addEventListener("input", updateMatchWarning);
  $("#action-type").addEventListener("change", () => renderActionFields(null));
  $("#rule-test-btn").addEventListener("click", runRuleTest);
  ["match-regex", "regex-sample"].forEach((id) =>
    $("#" + id).addEventListener("input", runRegexTest));
  $$("[data-add-matcher]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const kind = btn.dataset.addMatcher;
      const container = $(kind === "query" ? "#query-matcher-rows" : "#header-matcher-rows");
      container.insertAdjacentHTML("beforeend", matcherRowHtml(kind, null));
      bindRowRemoveButtons(container);
      const rows = $$(".matcher-row", container);
      $(".m-name", rows[rows.length - 1]).focus();
      updateMatchWarning();
    });
  });
  ["rules-search", "rules-tag-filter", "rules-folder-filter"].forEach((id) => {
    $("#" + id).addEventListener("input", renderRules);
    $("#" + id).addEventListener("change", renderRules);
  });
  $("#undo-rules-btn").addEventListener("click", performUndo);
  $("#chaos-btn").addEventListener("click", () => {
    const gallery = $("#chaos-gallery");
    gallery.hidden = !gallery.hidden;
    $("#chaos-btn").setAttribute("aria-expanded", String(!gallery.hidden));
    renderChaosGallery();
  });
  $("#chaos-grid").addEventListener("click", (event) => {
    const btn = event.target.closest("[data-chaos]");
    if (btn) createChaosPreset(btn.dataset.chaos);
  });
  const bulkSet = async (enabled, onlySelected) => {
    const targets = onlySelected
      ? state.rules.filter((r) => ui.selectedRules.has(String(r.id)))
      : state.rules;
    if (!targets.length) {
      toast(onlySelected ? "Tick at least one rule first." : "There are no rules yet.");
      return;
    }
    const ids = new Set(targets.map((r) => String(r.id)));
    const rules = state.rules.map((r) =>
      ids.has(String(r.id)) ? Object.assign({}, r, { enabled }) : r);
    await saveAllRules(rules,
      (enabled ? "Enabled " : "Disabled ") + targets.length + " rule" +
      (targets.length === 1 ? "" : "s") + ".").catch(() => {});
  };
  $("#bulk-enable-selected").addEventListener("click", () => bulkSet(true, true));
  $("#bulk-disable-selected").addEventListener("click", () => bulkSet(false, true));
  $("#bulk-enable-all").addEventListener("click", () => bulkSet(true, false));
  $("#bulk-disable-all").addEventListener("click", () => bulkSet(false, false));
  $("#reset-counters-btn").addEventListener("click", () => resetRuleCounters(null));

  $("#rules-list").addEventListener("click", async (event) => {
    const edit = event.target.closest("[data-rule-edit]");
    const duplicate = event.target.closest("[data-rule-duplicate]");
    const del = event.target.closest("[data-rule-delete]");
    const reset = event.target.closest("[data-rule-reset]");
    if (reset) { resetRuleCounters(reset.dataset.ruleReset); return; }
    if (edit) { openRuleEditor(edit.dataset.ruleEdit); return; }
    if (duplicate) {
      const original = state.rules.find((r) => sameId(r.id, duplicate.dataset.ruleDuplicate));
      if (!original) return;
      const copy = JSON.parse(JSON.stringify(original));
      copy.id = uid("rule");
      copy.name = (original.name || "Rule") + " (copy)";
      copy.priority = (Number(original.priority) || 0) + 1;
      await saveAllRules(state.rules.concat([copy]), "Rule cloned.").catch(() => {});
      return;
    }
    if (del) {
      const rule = state.rules.find((r) => sameId(r.id, del.dataset.ruleDelete));
      if (!rule) return;
      if (!window.confirm("Delete rule “" + rule.name + "”? You can undo straight afterwards.")) return;
      if (ui.editingRuleId === rule.id) closeRuleEditor();
      await saveAllRules(state.rules.filter((r) => !sameId(r.id, rule.id)), "Rule deleted.").catch(() => {});
    }
  });
  $("#rules-list").addEventListener("change", async (event) => {
    const select = event.target.closest("[data-rule-select]");
    if (select) {
      if (select.checked) ui.selectedRules.add(String(select.dataset.ruleSelect));
      else ui.selectedRules.delete(String(select.dataset.ruleSelect));
      renderRules();
      return;
    }
    const toggle = event.target.closest("[data-rule-toggle]");
    if (!toggle) return;
    const rules = state.rules.map((r) =>
      sameId(r.id, toggle.dataset.ruleToggle) ? Object.assign({}, r, { enabled: toggle.checked }) : r);
    const rule = rules.find((r) => sameId(r.id, toggle.dataset.ruleToggle));
    // Enabling a rule must make it actually fire: turn its scenario on too.
    if (toggle.checked && rule && rule.scenario_id) {
      const scenario = state.scenarios.find((sc) => sameId(sc.id, rule.scenario_id));
      if (scenario && !scenario.enabled) {
        await post("/api/scenarios/toggle", { id: scenario.id, enabled: true }).catch(() => {});
      }
    }
    await saveAllRules(rules, "Rule “" + (rule ? rule.name : "") + "” " +
      (toggle.checked ? "enabled." : "disabled.")).catch(() => {});
  });

  const exportRules = () =>
    download("/api/export/rules", "cdpinterceptor-rules.json")
      .then(() => toast("Rules exported — share the file with your team.", "success"))
      .catch((err) => toast(err.message, "error"));
  $("#export-rules-btn").addEventListener("click", exportRules);
  $("#settings-export-rules").addEventListener("click", exportRules);
  const pickImport = () => $("#import-rules-file").click();
  $("#import-rules-btn").addEventListener("click", pickImport);
  $("#settings-import-rules").addEventListener("click", pickImport);
  $("#import-rules-file").addEventListener("change", (event) => {
    const file = event.target.files[0];
    event.target.value = "";
    if (file) importRulesFile(file);
  });

  // Scenarios
  $("#scenario-form").addEventListener("submit", createScenario);
  $("#scenario-grid").addEventListener("click", (event) => {
    const clone = event.target.closest("[data-scenario-clone]");
    if (clone) cloneScenario(clone.dataset.scenarioClone);
  });
  $("#scenario-grid").addEventListener("change", async (event) => {
    const toggle = event.target.closest("[data-scenario-toggle]");
    if (!toggle) return;
    const scenario = state.scenarios.find((s) => sameId(s.id, toggle.dataset.scenarioToggle));
    await act(() => post("/api/scenarios/toggle",
      { id: scenario ? scenario.id : toggle.dataset.scenarioToggle, enabled: toggle.checked }),
      "Scenario “" + (scenario ? scenario.name : "") + "” " +
      (toggle.checked ? "is ON — use the app on the TV now." : "switched off."))
      .catch(() => {});
  });

  // Breakpoints
  const breakpointChanged = () =>
    act(() => post("/api/breakpoints", {
      request: $("#bp-request").checked,
      response: $("#bp-response").checked
    }), ($("#bp-request").checked || $("#bp-response").checked)
      ? "Breakpoint armed — the next matching traffic will pause here."
      : "Breakpoints off — traffic flows freely again.").catch(() => {});
  $("#bp-request").addEventListener("change", breakpointChanged);
  $("#bp-response").addEventListener("change", breakpointChanged);
  $("#paused-list").addEventListener("click", (event) => {
    const save = event.target.closest("[data-paused-save]");
    if (save) { savePausedAsRule(save.dataset.pausedSave); return; }
    const btn = event.target.closest("[data-paused-action]");
    if (btn) resolvePaused(btn.dataset.pausedId, btn.dataset.pausedAction);
  });

  // Servlet
  ["servlet-enabled", "servlet-lan", "servlet-port", "servlet-token"].forEach((id) => {
    $("#" + id).addEventListener("input", () => {
      ui.servletDirty = true;
      $("#servlet-lan-warning").hidden = !$("#servlet-lan").checked;
    });
    $("#" + id).addEventListener("change", () => {
      ui.servletDirty = true;
      $("#servlet-lan-warning").hidden = !$("#servlet-lan").checked;
    });
  });
  $("#servlet-apply").addEventListener("click", applyServletSettings);
  $("#servlet-clear-log").addEventListener("click", () =>
    act(() => post("/api/servlet/clear-log", {}), "Servlet log cleared.").catch(() => {}));
  $("#servlet-urls").addEventListener("click", (event) => {
    const btn = event.target.closest("[data-copy-url]");
    if (btn) copyText(btn.dataset.copyUrl, "Servlet address");
  });
  $("#paused-alert-btn").addEventListener("click", () => { showView("breakpoints"); renderConnection(); });

  // ---- v0.3: local browser shortcut, flow filter, views, session ----
  const sidebarLocal = $("#sidebar-local-browser");
  if (sidebarLocal) sidebarLocal.addEventListener("click", () => {
    const radio = document.querySelector('input[name="platform"][value="local-browser"]');
    if (radio) radio.checked = true;
    openWizard();
  });
  $("#flow-filter").addEventListener("input", scheduleFlowTest);
  $("#flow-help-btn").addEventListener("click", () => {
    const help = $("#flow-help");
    help.hidden = !help.hidden;
    $("#flow-help-btn").setAttribute("aria-expanded", String(!help.hidden));
  });
  $("#flow-help").addEventListener("click", (event) => {
    const ex = event.target.closest("[data-flow-example]");
    if (!ex) return;
    $("#flow-filter").value = ex.dataset.flowExample;
    scheduleFlowTest();
    $("#flow-filter").focus();
  });
  $("#flow-save-btn").addEventListener("click", saveCurrentFilter);
  $("#saved-filters").addEventListener("click", (event) => {
    const del = event.target.closest("[data-delete-filter]");
    if (del) { deleteSavedFilter(Number(del.dataset.deleteFilter)); return; }
    const chip = event.target.closest("[data-saved-filter]");
    if (!chip) return;
    const filter = (currentTools().saved_filters || [])[Number(chip.dataset.savedFilter)];
    if (filter) {
      $("#flow-filter").value = filter.expression || "";
      scheduleFlowTest();
    }
  });
  $$("[data-traffic-mode]").forEach((btn) =>
    btn.addEventListener("click", () => setTrafficMode(btn.dataset.trafficMode)));
  const timelineToggle = $("#timeline-toggle");
  if (timelineToggle) timelineToggle.addEventListener("click", () => {
    ui.trafficTimeline = !ui.trafficTimeline;
    timelineToggle.setAttribute("aria-pressed", String(ui.trafficTimeline));
    if (ui.trafficTimeline) ui.trafficMode = "sequence";
    delete renderSignatures.traffic;
    renderTraffic();
  });
  $$("[data-inspector-tab]").forEach((btn) =>
    btn.addEventListener("click", () => {
      ui.inspectorTab = btn.dataset.inspectorTab;
      applyTrafficMode();
    }));
  $("#traffic-detail").addEventListener("click", async (event) => {
    const copy = event.target.closest("[data-copy-body]");
    if (!copy) return;
    const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
    if (!item) return;
    const body = copy.dataset.copyBody === "request" ? item.request_body : item.response_body;
    const text = typeof body === "string" ? body : JSON.stringify(body, null, 2);
    try { await navigator.clipboard.writeText(text || ""); toast("Copied."); }
    catch (e) { toast("Copy failed: " + e.message, "error"); }
  });
  $("#traffic-detail").addEventListener("pointerdown", (event) => {
    if (!event.target.closest("#stack-splitter")) return;
    event.preventDefault();
    const stack = $("#insp-stack");
    if (!stack) return;
    const rect = stack.getBoundingClientRect();
    const strip = stack.querySelector(".overview-strip");
    const stripH = strip ? strip.offsetHeight : 0;
    const move = (ev) => {
      const pct = Math.min(85, Math.max(15,
        ((ev.clientY - rect.top - stripH) / Math.max(1, rect.height - stripH - 5)) * 100));
      ui.stackSplit = Math.round(pct);
      stack.style.gridTemplateRows =
        "auto minmax(0," + pct + "fr) 5px minmax(0," + (100 - pct) + "fr)";
    };
    const up = () => {
      document.removeEventListener("pointermove", move);
      document.removeEventListener("pointerup", up);
      try { localStorage.setItem("cdp-stack-split", String(ui.stackSplit)); } catch (e) {}
    };
    document.addEventListener("pointermove", move);
    document.addEventListener("pointerup", up);
  });
  const splitter = $("#traffic-splitter");
  if (splitter) splitter.addEventListener("pointerdown", (event) => {
    event.preventDefault();
    const layout = $("#traffic-layout");
    const rect = layout.getBoundingClientRect();
    const move = (ev) => {
      if (ui.trafficMode === "sequence") {
        const pct = Math.min(80, Math.max(15, ((ev.clientY - rect.top) / rect.height) * 100));
        ui.splitRatio.sequence = Math.round(pct);
        layout.style.setProperty("--seq-top", pct + "%");
      } else {
        const pct = Math.min(70, Math.max(15, ((ev.clientX - rect.left) / rect.width) * 100));
        ui.splitRatio.structure = Math.round(pct);
        layout.style.setProperty("--traffic-left", pct + "%");
      }
    };
    const up = () => {
      document.removeEventListener("pointermove", move);
      document.removeEventListener("pointerup", up);
      try { localStorage.setItem("cdp-split-ratio", JSON.stringify(ui.splitRatio)); } catch (e) {}
    };
    document.addEventListener("pointermove", move);
    document.addEventListener("pointerup", up);
  });
  $("#traffic-alt").addEventListener("click", (event) => {
    const row = event.target.closest("[data-traffic-id]");
    if (row) selectTraffic(row.dataset.trafficId);
  });
  $("#traffic-alt").addEventListener("keydown", (event) => {
    const row = event.target.closest("[data-traffic-id]");
    if (row && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      selectTraffic(row.dataset.trafficId);
    }
  });
  const structureTree = $("#structure-tree");
  if (structureTree) structureTree.addEventListener("click", (event) => {
    const tri = event.target.closest("[data-tree-toggle]");
    if (tri) { treeToggle(tri.dataset.treeToggle, tri.dataset.treeDefault === "1"); return; }
    const star = event.target.closest("[data-focus-host]");
    if (star) { toggleFocusHost(star.dataset.focusHost); return; }
    const leaf = event.target.closest("[data-traffic-id]");
    if (leaf) { selectTraffic(leaf.dataset.trafficId); return; }
    const nodeRow = event.target.closest("[data-node-type]");
    if (nodeRow) selectNode({ type: nodeRow.dataset.nodeType,
      base: nodeRow.dataset.nodeBase, prefix: nodeRow.dataset.nodePrefix || "/",
      label: nodeRow.dataset.nodeLabel || nodeRow.dataset.nodeBase });
  });
  if (structureTree) structureTree.addEventListener("dblclick", (event) => {
    const nodeRow = event.target.closest("[data-node-type]");
    if (!nodeRow) return;
    const tri = nodeRow.querySelector("[data-tree-toggle]");
    if (tri) treeToggle(tri.dataset.treeToggle, tri.dataset.treeDefault === "1");
  });
  if (structureTree) structureTree.addEventListener("keydown", (event) => {
    const rowEl = event.target.closest(".tree-row");
    if (!rowEl || (event.key !== "Enter" && event.key !== " ")) return;
    if (event.target.closest("button")) return;
    event.preventDefault();
    rowEl.click();
  });
  $("#traffic-detail").addEventListener("click", (event) => {
    const star = event.target.closest("[data-focus-host]");
    if (star) toggleFocusHost(star.dataset.focusHost);
  });
  const structureClear = $("#structure-clear");
  if (structureClear) structureClear.addEventListener("click", () => {
    $("#traffic-filter").value = "";
    $("#traffic-method").value = "";
    $("#traffic-status").value = "";
    ui.focussedOnly = false;
    const foc = $("#focussed-only");
    if (foc) foc.checked = false;
    try { localStorage.setItem("cdp-focussed-only", "0"); } catch (e) {}
    delete renderSignatures.traffic;
    renderTraffic();
  });
  const applyFocusHosts = async () => {
    const hosts = $("#focus-hosts").value.split(",").map((x) => x.trim()).filter(Boolean);
    ui.focusedHosts = new Set(state.traffic.map(baseUrlOf)
      .filter((b) => hosts.some((h) => hostNameOfBase(b) === h.toLowerCase())));
    saveFocusedHosts();
    try {
      await postTools({ focus_hosts: hosts },
        hosts.length ? "Focused on " + hosts.join(", ") + "." : "Focus cleared — showing all hosts.");
      delete renderSignatures.traffic;
      delete renderSignatures.tools;
      renderTraffic();
    } catch (err) { toast("Couldn't save focus hosts: " + err.message, "error"); }
  };
  $("#focus-hosts-apply").addEventListener("click", applyFocusHosts);
  $("#focus-hosts").addEventListener("keydown", (event) => {
    if (event.key === "Enter") { event.preventDefault(); applyFocusHosts(); }
  });
  const pickSession = () => $("#session-import-file").click();
  $("#session-export-btn").addEventListener("click", exportSession);
  $("#session-import-btn").addEventListener("click", pickSession);
  const settingsSessionExport = $("#settings-session-export");
  if (settingsSessionExport) settingsSessionExport.addEventListener("click", exportSession);
  const settingsSessionImport = $("#settings-session-import");
  if (settingsSessionImport) settingsSessionImport.addEventListener("click", pickSession);
  $("#session-import-file").addEventListener("change", (event) => {
    const file = event.target.files[0];
    event.target.value = "";
    if (file) importSessionFile(file);
  });

  // ---- v0.3: compose ----
  $("#compose-open-btn").addEventListener("click", () => openCompose(null));
  $("#compose-close").addEventListener("click", closeCompose);
  $("#compose-cancel").addEventListener("click", closeCompose);
  $("#compose-backdrop").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) closeCompose();
  });
  $("#compose-form").addEventListener("submit", submitCompose);
  $("#detail-edit-replay").addEventListener("click", () => composeFromTraffic(false));
  $("#detail-repeat").addEventListener("click", () => composeFromTraffic(true));
  $("#detail-snippets").addEventListener("click", exportSnippets);
  $("#detail-duplicate-rule").addEventListener("click", createRuleFromTraffic);

  // Detail panel delegation: stack pane tabs, content tabs, star/note, schema.
  $("#traffic-detail").addEventListener("click", (event) => {
    const paneTab = event.target.closest("[data-pane-tab]");
    if (paneTab) {
      const [kind, id] = paneTab.dataset.paneTab.split(":");
      ui.paneTabs[kind] = id;
      $$("[data-pane-tab]", $("#traffic-detail")).forEach((b) => {
        if (b.dataset.paneTab.startsWith(kind + ":")) {
          const active = b === paneTab;
          b.classList.toggle("is-active", active);
          b.setAttribute("aria-selected", String(active));
        }
      });
      $$("[data-pane-panel]", $("#traffic-detail")).forEach((panelEl) => {
        if (panelEl.dataset.panePanel.startsWith(kind + ":")) {
          panelEl.hidden = panelEl.dataset.panePanel !== kind + ":" + id;
        }
      });
      return;
    }
    if (event.target.closest("#detail-mark-strip")) {
      const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
      if (item) annotateTraffic(item.id, !item.marked, item.note || "");
      return;
    }
    const tab = event.target.closest("[data-content-tab]");
    if (tab) {
      const [kind, id] = tab.dataset.contentTab.split(":");
      ui.contentTabs[kind] = id;
      $$("[data-content-tab]", $("#traffic-detail")).forEach((b) => {
        if (b.dataset.contentTab.startsWith(kind + ":")) {
          const active = b === tab;
          b.classList.toggle("is-active", active);
          b.setAttribute("aria-selected", String(active));
        }
      });
      $$("[data-content-panel]", $("#traffic-detail")).forEach((panelEl) => {
        if (panelEl.dataset.contentPanel.startsWith(kind + ":")) {
          panelEl.hidden = panelEl.dataset.contentPanel !== kind + ":" + id;
        }
      });
      return;
    }
    const item = state.traffic.find((t) => sameId(t.id, ui.selectedTrafficId));
    if (event.target.closest("#detail-mark") && item) {
      annotateTraffic(item.id, !item.marked, item.note || "");
    } else if (event.target.closest("#detail-note-save") && item) {
      ui.noteDraft = null; ui.noteDraftFor = null;
      annotateTraffic(item.id, !!item.marked, $("#detail-note").value.trim())
        .then(() => toast("Note saved.", "success"));
    } else if (event.target.closest("#schema-validate")) {
      validateSchema();
    } else {
      const copyBtn = event.target.closest("[data-copy-snippet]");
      if (copyBtn && ui.snippets) {
        copyText(ui.snippets[copyBtn.dataset.copySnippet] || "",
          copyBtn.dataset.copySnippet + " snippet");
      }
    }
  });
  $("#traffic-detail").addEventListener("input", (event) => {
    if (event.target.id === "schema-input") ui.schemaText = event.target.value;
    if (event.target.id === "detail-note") {
      ui.noteDraft = event.target.value;
      ui.noteDraftFor = ui.selectedTrafficId;
    }
  });

  // ---- v0.3: browser controls ----
  $("#browser-connect-btn").addEventListener("click", () => {
    const radio = document.querySelector('input[name="platform"][value="local-browser"]');
    if (radio) radio.checked = true;
    openWizard();
  });
  const navigate = () => {
    let url = $("#browser-url").value.trim();
    if (!url) { toast("Type a URL first."); $("#browser-url").focus(); return; }
    if (!/^[a-z][a-z0-9+.-]*:/i.test(url)) {
      url = (/^(localhost|127\.|192\.168\.|10\.)/.test(url) ? "http://" : "https://") + url;
      $("#browser-url").value = url;
    }
    browserAct("navigate", { url }, "Navigating to " + url);
  };
  $("#browser-navigate").addEventListener("click", navigate);
  $("#browser-url").addEventListener("keydown", (event) => {
    if (event.key === "Enter") { event.preventDefault(); navigate(); }
  });
  $("#browser-reload").addEventListener("click", () =>
    browserAct("reload", {}, "Reloading…"));
  $("#browser-reload-hard").addEventListener("click", () =>
    browserAct("reload_ignore_cache", {}, "Reloading, ignoring cache…"));
  $("#browser-screenshot").addEventListener("click", async () => {
    const data = await browserAct("screenshot", {}, null);
    if (!data) return;
    if (data.data_url) {
      ui.screenshot = data.data_url;
      $("#browser-shot").innerHTML =
        '<img class="screenshot-img" alt="Screenshot of the connected browser tab" src="' +
        esc(data.data_url) + '">' +
        '<p class="muted"><a href="' + esc(data.data_url) +
        '" download="cdpinterceptor-screenshot.png">Download PNG</a></p>';
      toast("Screenshot captured.", "success");
    } else {
      toast("The browser didn't return a screenshot image.", "error");
    }
  });
  $("#browser-cache-disabled").addEventListener("change", (event) =>
    browserAct("set_cache_disabled", { enabled: event.target.checked },
      event.target.checked ? "Cache disabled — loads will be fresh." : "Cache re-enabled."));
  $("#browser-clear-cache").addEventListener("click", () =>
    browserAct("clear_cache", {}, "Cache cleared."));
  $("#browser-clear-cookies").addEventListener("click", () => {
    if (window.confirm("Clear all cookies in the connected browser profile? Sites will forget logins in that profile.")) {
      browserAct("clear_cookies", {}, "Cookies cleared.");
    }
  });
  $("#browser-ua-apply").addEventListener("click", () =>
    browserAct("set_user_agent", { user_agent: $("#browser-ua").value.trim() },
      $("#browser-ua").value.trim() ? "User-Agent override applied — reload to see it." : "User-Agent restored to default."));
  $("#browser-ua-clear").addEventListener("click", () => {
    $("#browser-ua").value = "";
    browserAct("set_user_agent", { user_agent: "" }, "User-Agent restored to default.");
  });
  $("#browser-preset").addEventListener("change", (event) => {
    const opt = event.target.selectedOptions[0];
    if (!opt) return;
    $("#browser-width").value = opt.dataset.width || "";
    $("#browser-height").value = opt.dataset.height || "";
  });
  $("#browser-metrics-apply").addEventListener("click", () => {
    const width = Number($("#browser-width").value);
    const height = Number($("#browser-height").value);
    if (!(width >= 200 && height >= 200)) {
      toast("Width and height need to be at least 200px.", "error");
      return;
    }
    browserAct("set_device_metrics", { width, height },
      "Screen emulated at " + width + " × " + height + ".");
  });
  $("#browser-metrics-clear").addEventListener("click", () =>
    browserAct("clear_device_metrics", {}, "Screen emulation cleared."));
  $("#browser-tabs-refresh").addEventListener("click", refreshBrowserTabs);
  $("#browser-tabs").addEventListener("click", async (event) => {
    const btn = event.target.closest("[data-attach-target]");
    if (!btn) return;
    const data = await browserAct("attach_target", { target_id: btn.dataset.attachTarget },
      "Switched to that tab — traffic now follows it.");
    if (data) refreshBrowserTabs();
  });
  ["ws-filter", "console-filter"].forEach((id) =>
    $("#" + id).addEventListener("input", () => {
      delete renderSignatures.logs;
      renderLogs();
    }));

  // ---- v0.3: tools ----
  $("#tools-form").addEventListener("input", () => {
    ui.toolsDirty = true;
    $("#tools-dirty-note").hidden = false;
  });
  $("#tools-form").addEventListener("change", () => {
    ui.toolsDirty = true;
    $("#tools-dirty-note").hidden = false;
  });
  $("#tools-form").addEventListener("submit", (event) => {
    event.preventDefault();
    saveTools();
  });
  $("#tools-save").addEventListener("click", saveTools);
  $("#tools-block-add").addEventListener("click", () => {
    const note = $("[data-empty-note]", $("#tools-block-rows"));
    if (note) note.remove();
    $("#tools-block-rows").insertAdjacentHTML("beforeend", blockRowHtml(null));
    const rows = $$("[data-block-row]");
    $(".b-pattern", rows[rows.length - 1]).focus();
    ui.toolsDirty = true; $("#tools-dirty-note").hidden = false;
  });
  $("#tools-map-add").addEventListener("click", () => {
    const note = $("[data-empty-note]", $("#tools-map-rows"));
    if (note) note.remove();
    $("#tools-map-rows").insertAdjacentHTML("beforeend", mapRowHtml(null));
    const rows = $$("[data-map-row]");
    $(".m-from", rows[rows.length - 1]).focus();
    ui.toolsDirty = true; $("#tools-dirty-note").hidden = false;
  });
  $("#tools-form").addEventListener("click", (event) => {
    const remove = event.target.closest("[data-remove-row]");
    if (!remove) return;
    remove.closest(".row-editor").remove();
    ui.toolsDirty = true; $("#tools-dirty-note").hidden = false;
  });
  $("#throttle-preset").addEventListener("change", (event) => {
    const preset = throttlePresets().find((p) =>
      String(p.id || p.label || "") === event.target.value);
    if (!preset) return;
    if (preset.latency_ms != null) $("#throttle-latency").value = preset.latency_ms;
    if (preset.jitter_ms != null) $("#throttle-jitter").value = preset.jitter_ms;
    if (preset.bandwidth_kbps != null) $("#throttle-bandwidth").value = preset.bandwidth_kbps;
    if (preset.reliability_percent != null) $("#throttle-reliability").value = preset.reliability_percent;
    $("#throttle-enabled").checked = true;
  });

  // Keyboard: "/" jumps to the traffic filter, Esc closes panels.
  document.addEventListener("keydown", (event) => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
    if (event.key === "/" && !typing) {
      event.preventDefault();
      showView("traffic");
      $("#traffic-filter").focus();
    } else if ((event.key === "t" || event.key === "T") && !typing && ui.view === "traffic") {
      event.preventDefault();
      setTrafficMode(ui.trafficMode === "structure" ? "sequence" : "structure");
    } else if (event.key === "Escape") {
      if (!$("#context-menu").hidden) closeContextMenu();
      else if (!$("#compose-backdrop").hidden) closeCompose();
      else if (!$("#wizard-backdrop").hidden) closeWizard();
      else if (ui.selectedTrafficId || ui.selectedNode) clearSelection();
    }
  });
}

/* --------------------------- Boot --------------------------- */

function init() {
  buildChips("#rule-methods", METHODS, "match-method");
  buildChips("#rule-types", RESOURCE_TYPES, "match-type");
  buildChips("#rule-status-classes", ["1xx", "2xx", "3xx", "4xx", "5xx"], "match-status-class");
  renderChaosGallery();
  loadWizardPrefs();
  try {
    const mode = localStorage.getItem("cdp-traffic-mode");
    if (mode === "structure" || mode === "sequence") ui.trafficMode = mode;
    const ratio = JSON.parse(localStorage.getItem("cdp-split-ratio") || "null");
    if (ratio && ratio.structure && ratio.sequence) ui.splitRatio = ratio;
    const stackSplit = Number(localStorage.getItem("cdp-stack-split"));
    if (stackSplit >= 15 && stackSplit <= 85) ui.stackSplit = stackSplit;
    const focused = JSON.parse(localStorage.getItem("cdp-focused-hosts") || "[]");
    if (Array.isArray(focused)) ui.focusedHosts = new Set(focused.filter((x) => typeof x === "string"));
    ui.focussedOnly = localStorage.getItem("cdp-focussed-only") === "1";
    const foc = document.querySelector("#focussed-only");
    if (foc) foc.checked = ui.focussedOnly;
  } catch (e) { /* storage unavailable */ }
  bindEvents();
  showView("home");
  renderAll();
  ensureBrowserCatalog();
  fetchState();
  connectEvents();
  setInterval(fetchState, 2000);       // polling fallback if WS drops
  setInterval(updateWaitingLabels, 1000);
}

document.addEventListener("DOMContentLoaded", init);

/* ---------------- v0.5 UX layer: theme, toasts, mode pill, pause-all, live tail, arrows ---------------- */
(function uxLayer() {
  const root = document.documentElement;
  try {
    const saved = localStorage.getItem("cdp-theme");
    if (saved === "light" || saved === "dark") root.dataset.theme = saved;
  } catch (e) { /* storage unavailable */ }
  window.cdpToast = function (message, isError) {
    const stack = document.querySelector("#toast-stack");
    if (!stack) return;
    const el = document.createElement("div");
    el.className = "toast" + (isError ? " toast--error" : "");
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(() => el.remove(), isError ? 7000 : 4200);
  };
  document.addEventListener("DOMContentLoaded", () => {
    const toggle = document.querySelector("#theme-toggle");
    if (toggle) toggle.addEventListener("click", () => {
      root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
      try { localStorage.setItem("cdp-theme", root.dataset.theme); } catch (e) {}
      window.cdpToast(root.dataset.theme === "light" ? "Light theme" : "Dark theme");
    });
    const pauseBtn = document.querySelector("#pause-all-btn");
    if (pauseBtn) pauseBtn.addEventListener("click", async () => {
      const on = pauseBtn.getAttribute("aria-pressed") !== "true";
      try {
        await api("/api/breakpoints", { method: "POST", body: { request: on, response: false } });
        pauseBtn.setAttribute("aria-pressed", String(on));
        pauseBtn.classList.toggle("is-on", on);
        pauseBtn.title = on ? "Breakpoints on — click to resume all" : "Breakpoints — pause every request";
        window.cdpToast(on ? "Pausing every request — watch Breakpoints" : "Requests flowing again");
        fetchState();
      } catch (e) { window.cdpToast("Could not change pause-all: " + e.message, true); }
    });
    const tail = document.querySelector("#live-tail-toggle");
    if (tail) tail.addEventListener("click", () => {
      const on = tail.getAttribute("aria-pressed") !== "true";
      tail.setAttribute("aria-pressed", String(on));
      tail.title = on ? "Recording — live tail on" : "Recording paused";
      window.__cdpLiveTail = on;
    });
    window.__cdpLiveTail = true;
    document.addEventListener("click", (event) => {
      $$("details.tb-menu[open]").forEach((menu) => {
        if (!menu.contains(event.target) ||
            event.target.closest(".tb-menu-item")) menu.removeAttribute("open");
      });
    });
    setInterval(() => {
      if (typeof state === "undefined") return;
      const mode = (state.interception && state.interception.mode) || "none";
      const paused = (state.paused || []).length;
      const modeText = paused ? paused + " paused" :
        mode === "fetch" ? "Intercepting · Fetch" :
        mode === "legacy" ? "Intercepting · Legacy" : "Pass-through";
      const bpOn = !!(state.breakpoints && state.breakpoints.request);
      if (pauseBtn) {
        pauseBtn.setAttribute("aria-pressed", String(bpOn));
        pauseBtn.classList.toggle("is-on", bpOn);
      }
      const sbConn = document.querySelector("#sb-connection");
      if (sbConn) {
        const connText = document.querySelector("#connection-pill-text");
        sbConn.textContent = connText ? connText.textContent : "";
        document.querySelector("#sb-mode").textContent = modeText;
        const rulesOn = (state.rules || []).filter((r) => r.enabled).length;
        document.querySelector("#sb-counts").textContent =
          (state.traffic || []).length + " requests · " + rulesOn + " rules on" +
          (paused ? " · " + paused + " paused" : "");
        const sbBp = document.querySelector("#sb-breakpoints");
        if (sbBp) {
          sbBp.setAttribute("aria-pressed", String(bpOn));
          sbBp.classList.toggle("is-on", bpOn);
          sbBp.textContent = bpOn ? "Breakpoints on" : "Breakpoints off";
        }
        const sbLive = document.querySelector("#sb-live");
        if (sbLive) {
          const live = window.__cdpLiveTail !== false;
          sbLive.classList.toggle("is-live", live);
          sbLive.innerHTML = '<span class="rec-dot" aria-hidden="true"></span>' +
            (live ? "Recording" : "Paused");
        }
      }
      if (window.__cdpLiveTail && ui && ui.view === "traffic") {
        const scroller = document.querySelector(".traffic-scroll, #traffic-table-wrap");
        if (scroller) scroller.scrollTop = scroller.scrollHeight;
      }
    }, 900);
    document.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
      if (/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) return;
      const rows = Array.from(document.querySelectorAll(ui.trafficMode === "structure" ? "#structure-tree .tree-leaf" : "#view-traffic tbody tr"));
      if (!rows.length) return;
      event.preventDefault();
      const current = rows.findIndex((r) => r.classList.contains("is-selected"));
      const next = event.key === "ArrowDown"
        ? Math.min(rows.length - 1, current + 1) : Math.max(0, current - 1);
      rows[next].click();
      rows[next].scrollIntoView({ block: "nearest" });
    });
  });
})();
