/*
 * Exposure Graph test UI: the page logic.
 *
 * A developer harness for trying the backend by hand: run scans, read the
 * exposure profile (score, top fixes, findings, attack paths, key assets,
 * graph), compare scans and manage connected accounts. It talks only to the
 * local server (src/exposure_graph/ui/server.py). Vanilla ES2020: no framework,
 * no build step, no remote resources. The drawing comes from graph.js
 * (window.ExposureGraphView), loaded before this file.
 *
 * Safety rules (docs/specs/backend.md, section 7):
 * - Profile strings (file names, extension names, addresses) can be chosen by
 *   anyone who shares a file or publishes an extension. Every element is made
 *   with createElement through h(); text goes in as text nodes and attributes
 *   through setAttribute, never as markup. Nothing here uses innerHTML,
 *   outerHTML, insertAdjacentHTML, document.write, eval or new Function, and
 *   timers only ever get functions.
 * - linkWidget() is the only place that makes a link from profile data: https:
 *   opens in a new tab with no opener and no referrer, x-apple.systempreferences:
 *   goes through POST /api/open, chrome:// is shown with a Copy button, and
 *   anything else stays plain text.
 * - The access token arrives once in the URL fragment, moves to sessionStorage
 *   ("eg-token"), leaves the address bar, and is sent only in the X-EG-Token
 *   header of same-origin API requests.
 */
(function () {
  "use strict";

  // ---- constants --------------------------------------------------------------

  const VIEWS = ["overview", "findings", "paths", "graph", "assets", "history", "scan", "accounts"];
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const LOCAL_SOURCES = ["macos", "chrome", "icloud"];
  const ACCOUNT_SOURCES = ["gmail", "gdrive", "onedrive"];
  const ALL_SOURCES = LOCAL_SOURCES.concat(ACCOUNT_SOURCES);
  const SOURCE_NAMES = {
    macos: "macOS", chrome: "Chrome", icloud: "iCloud Drive",
    gmail: "Gmail", gdrive: "Google Drive", onedrive: "OneDrive",
  };
  const SOURCE_BLURBS = {
    macos: "This Mac's security settings: updates, FileVault, firewall, sharing, apps.",
    chrome: "Chrome profiles on this Mac: password-check flags, cookie names, extensions, settings.",
    icloud: "File names in iCloud Drive on this Mac. Files are never opened.",
  };
  // Account source -> the provider and grant it needs.
  const SOURCE_GRANT = {
    gmail: ["google", "gmail"], gdrive: ["google", "drive"], onedrive: ["microsoft", "onedrive"],
  };
  const PROVIDER_NAMES = {google: "Google", microsoft: "Microsoft"};
  const GRANT_NAMES = {gmail: "Gmail", drive: "Drive", onedrive: "OneDrive"};
  const CLIENT_ENV = {google: "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET", microsoft: "MICROSOFT_CLIENT_ID"};
  const STATUS_TEXT = {
    ok: "OK", partial: "Partial", skipped: "Skipped", permission_denied: "Permission denied",
    reauth_required: "Reconnect needed", error: "Error",
  };
  const JOB_STATE_TEXT = {running: "Running", done: "Done", error: "Failed", cancelled: "Cancelled"};
  // graph/paths.py VERB: how one attack-path step leads to the next.
  const VERB = {
    recovers: "can reset the password of",
    controls: "controls",
    authenticates: "signs in to",
    reused_across: "is the same as",
    stores: "stores",
    has_session: "is signed in to",
    has_access_to: "can read",
    public_via: "opens",
    shared_with: "opens",
    receives_mail_of: "receives the mail of",
    granted: "has access on",
  };
  // report/profile.py key_assets "reach": edge type -> how to say it.
  const REACH_TEXT = {recovers: "can reset", controls: "controls", stores: "stores", has_session: "is signed in to"};
  const AUTH_MESSAGE = "Open the link printed by exposure-graph ui";
  const TOKEN_KEY = "eg-token";
  const TOKEN_RE = /^[\x21-\x7e]{1,512}$/;
  // The only System Settings links the server will open (same pattern as the server's check).
  const SETTINGS_URL_RE = /^x-apple\.systempreferences:[A-Za-z0-9._-]+(\?[A-Za-z0-9._=&-]*)?$/;
  // The most nodes the graph draws at once: above this "Show all nodes" is refused, and an attack
  // surface bigger than this is cut down to it. graph.js lays out big graphs with Barnes-Hut.
  const MAX_ALL_NODES = 3000;
  const DEFAULT_WEIGHT = 0.2; // graph weight of a node that isn't a key asset
  const POLL_MS = 500;
  const MAX_EDGE_ROWS = 100; // per list in the graph side panel
  const MAX_MESSAGES = 20000;
  const MAX_BANNER_LINES = 6;
  const MAX_LOG_ITEMS = 2000; // job log lines kept on screen; the oldest go first
  const RAN = ["ok", "partial"]; // source statuses of a source that ran
  const DOWNLOAD_WARNING = "This saves an unencrypted copy of the scan (file names, email addresses, attack "
    + "paths) to your downloads folder. Delete all scans won't remove it. Download?";
  const DOWNLOADS_STAY = "Downloaded JSON files aren't removed; delete them yourself.";

  // ---- state ------------------------------------------------------------------

  const state = {
    token: null,
    authFailed: false,
    app: null, // GET /api/state, normalized
    viewed: null, // {profile, saved, hints, index}: the scan on screen
    loadSeq: 0,
    loadingScan: false,
    job: null, // the latest job the server reported
    poll: null, // {jobId, timer}
    pollLost: false,
    watched: new Set(), // jobs seen running in this page, so their results load when they finish
    handled: new Set(), // finished jobs already acted on
    graph: {view: null, showAll: false, extras: new Set(), focus: null, selected: null, notice: ""},
    findings: {source: "", severity: "", q: "", open: new Set(), focus: null},
    history: {selected: new Set(), diff: null, scrollToDiff: false},
    diffSeq: 0, // bumped by each comparison asked for, and when the comparison is cleared
    scanForm: null, // {sources: Set, offline, maxMessages (text), save}
    accountForm: {provider: "google", email: "", grants: new Set(["gmail"])},
    accountNotice: "",
    busy: null, // what a synchronous change (removing an account) is doing, while it runs
    cancelling: null, // the id of the job a cancel request is on its way for
    newScan: null, // a scan that finished in the background while another was on screen
    focusView: false,
  };
  let cleanups = []; // run before the next render (stop timers, destroy the graph view)
  let renderedRoute = null; // the view on screen
  const jobPanels = []; // job panels on screen, updated in place while a job runs
  const banner = []; // error banner lines: {text, count, tag}
  let idCounter = 0;

  // ---- small helpers ----------------------------------------------------------

  const $ = (id) => document.getElementById(id);
  const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
  const isStr = (x) => typeof x === "string";
  const arr = (x) => (Array.isArray(x) ? x : []);
  const obj = (x) => (isObj(x) ? x : {});
  const str = (x) => (typeof x === "string" ? x : x === null || x === undefined ? "" : String(x));
  const own = (o, key) => Object.prototype.hasOwnProperty.call(o, key);
  const pick = (table, key, fallback) => (isStr(key) && own(table, key) ? table[key] : fallback);
  const cap = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s);
  const uid = (prefix) => `${prefix}-${++idCounter}`;

  function toNum(x) {
    if (typeof x === "number") return x;
    if (typeof x === "string" && x.trim() !== "") return Number(x);
    return NaN;
  }
  function num0(x) {
    const n = toNum(x);
    return Number.isFinite(n) ? n : 0;
  }
  function clamp01(x) {
    return Math.min(1, Math.max(0, num0(x)));
  }
  function pushTo(map, key, value) {
    const list = map.get(key);
    if (list) list.push(value);
    else map.set(key, [value]);
  }
  function messageOf(err) {
    if (err && typeof err.message === "string" && err.message) return err.message;
    return str(err) || "unknown error";
  }

  // ---- formatting -------------------------------------------------------------

  function dateOf(sec) {
    const n = toNum(sec);
    if (!Number.isFinite(n) || n <= 0) return null;
    const d = new Date(n * 1000);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  function fmtTime(sec) {
    const d = dateOf(sec);
    return d ? d.toLocaleString() : "unknown time";
  }
  function timeEl(sec) {
    const d = dateOf(sec);
    if (!d) return h("span", {class: "muted"}, "unknown time");
    return h("time", {datetime: d.toISOString()}, d.toLocaleString());
  }
  // Risk, sensitivity and asset value (0..1): three decimals, or two when the third is zero.
  function fmtRisk(x) {
    const n = toNum(x);
    if (!Number.isFinite(n)) return "n/a";
    const s = n.toFixed(3);
    return s.endsWith("0") ? s.slice(0, -1) : s;
  }
  function fmtScore(x) {
    const n = toNum(x);
    return Number.isFinite(n) ? n.toFixed(1) : "n/a";
  }
  function fmtShare(x) {
    const n = toNum(x);
    return Number.isFinite(n) ? `${n.toFixed(1)}%` : "n/a";
  }
  function fmtChange(x) {
    const n = toNum(x);
    if (!Number.isFinite(n)) return "n/a";
    if (n === 0) return "0.0";
    return (n > 0 ? "+" : "\u2212") + Math.abs(n).toFixed(1);
  }
  // Stats, counts and attribute values: text as is, anything structured as compact JSON.
  function fmtValue(x) {
    if (x === null || x === undefined) return "null";
    if (typeof x === "string") return x;
    if (typeof x === "number" || typeof x === "boolean") return String(x);
    try {
      return JSON.stringify(x);
    } catch (err) {
      return String(x);
    }
  }
  const typeName = (t) => str(t).replace(/_/g, " ") || "unknown type";
  const sourceName = (s) => pick(SOURCE_NAMES, s, str(s) || "unknown source");
  const nodeLabel = (n) => (n ? (isStr(n.label) && n.label ? n.label : str(n.id)) : "(unknown node)");
  const verbFor = (via) => pick(VERB, via, via ? typeName(via) : "\u2192");
  const safeFileName = (s) => str(s).replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80) || "scan";

  // ---- DOM helpers ------------------------------------------------------------

  // Attributes h() refuses: URLs must come from linkWidget(), and the CSP forbids inline styles.
  const UNSAFE_ATTRS = new Set(["href", "src", "srcdoc", "action", "formaction", "style", "xlink:href"]);
  const TEXT_ATTRS = new Set(["title", "aria-label", "placeholder", "alt"]); // shown as text
  // Control and bidirectional formatting characters show as U+FFFD instead of rearranging the
  // text around them, so a file named "invoice<U+202E>fdp.exe" can't pass for a PDF (graph.js does
  // the same in the drawing). Tabs and line breaks stay: evidence is shown as indented JSON.
  const UNSAFE_TEXT = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
  const safeText = (s) => s.replace(UNSAFE_TEXT, "\ufffd");

  // h("p", {class: "x"}, "text", child, [more children]): an element; strings become text nodes.
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === "class") {
          el.className = str(value);
        } else if (key.slice(0, 2) === "on") {
          if (typeof value !== "function") throw new TypeError(`${key} must be a function`);
          el.addEventListener(key.slice(2), guard(value));
        } else if (UNSAFE_ATTRS.has(key)) {
          throw new TypeError(`h() does not set ${key}`);
        } else {
          const text = value === true ? "" : str(value);
          el.setAttribute(key, TEXT_ATTRS.has(key) ? safeText(text) : text);
        }
      }
    }
    appendAll(el, children);
    return el;
  }
  // Append children, skipping null, undefined and booleans. (The DOM's own append() and
  // replaceChildren() would turn null into the text "null", so they only ever get nodes.)
  function appendAll(el, children) {
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false || child === true) continue;
      el.append(child instanceof Node ? child : safeText(str(child)));
    }
    return el;
  }
  // Replace an element's children.
  function fill(el, ...children) {
    el.replaceChildren();
    return appendAll(el, children);
  }
  function button(label, onClick, attrs) {
    const base = {type: "button"};
    if (onClick) base.onclick = onClick;
    return h("button", Object.assign(base, attrs || {}), label);
  }
  function fact(term, ...desc) {
    return [h("dt", null, term), h("dd", null, ...desc)];
  }
  function card(title, ...children) {
    return h("section", {class: "card"}, h("h2", null, title), ...children);
  }
  function mutedP(...text) {
    return h("p", {class: "muted"}, ...text);
  }
  function table(headers, rows, caption) {
    return h("div", {class: "table-wrap"},
      h("table", null,
        caption ? h("caption", {class: "visually-hidden"}, caption) : null,
        h("thead", null, h("tr", null, headers.map((t) => h("th", {scope: "col"}, t)))),
        h("tbody", null, rows.map((cells) => h("tr", null, cells.map((c) => h("td", null, c)))))));
  }
  function sevChip(sev) {
    const s = SEVERITIES.includes(sev) ? sev : "unknown";
    return h("span", {class: `sev sev-${s}`},
      h("span", {class: "sev-dot", "aria-hidden": "true"}), s === "unknown" ? "Unknown" : cap(s));
  }
  function statusLabel(status) {
    const known = isStr(status) && own(STATUS_TEXT, status);
    return h("span", {class: `status status-${known ? status : "other"}`},
      known ? STATUS_TEXT[status] : str(status) || "Unknown");
  }
  function codeEl(text) {
    return h("code", null, str(text));
  }

  // A remediation or help link. Only https: becomes a clickable link.
  function linkWidget(url) {
    if (!isStr(url) || !url) return h("span", {class: "muted"}, "No link");
    if (/^https:\/\//i.test(url)) {
      let parsed = null;
      try {
        parsed = new URL(url);
      } catch (err) {
        parsed = null;
      }
      if (parsed && parsed.protocol === "https:" && !parsed.username && !parsed.password) {
        const a = h("a", {class: "ext-link", target: "_blank", rel: "noopener noreferrer"}, url);
        a.href = parsed.href; // validated above: an https: URL without credentials
        return a;
      }
      return h("span", {class: "plain-url"}, url);
    }
    if (SETTINGS_URL_RE.test(url)) {
      const status = h("span", {class: "inline-status", role: "status"});
      return h("span", {class: "link-widget"},
        button("Open System Settings", async () => {
          status.textContent = "";
          await api("POST", "/api/open", {url});
          status.textContent = "Opened System Settings.";
        }, {class: "btn-small"}),
        " ", codeEl(url), " ", status);
    }
    if (/^chrome:\/\//i.test(url)) {
      const status = h("span", {class: "inline-status", role: "status"});
      return h("span", {class: "link-widget"},
        codeEl(url), " ",
        button("Copy", async () => {
          const ok = await copyText(url);
          status.textContent = ok
            ? "Copied. Paste it into Chrome's address bar."
            : "Copying didn't work. Select the address and copy it by hand.";
        }, {class: "btn-small", "aria-label": `Copy ${url}`}),
        " ", h("span", {class: "muted"}, "paste into Chrome's address bar"), " ", status);
    }
    return h("span", {class: "plain-url"}, url);
  }

  // A server message as text, with any https: addresses in it made into links by linkWidget().
  function textWithLinks(text) {
    const s = str(text);
    const parts = [];
    const re = /https:\/\/[^\s()<>\x22\x27]+/g; // \x22 and \x27 are the two quote marks
    let last = 0;
    let m;
    while ((m = re.exec(s)) !== null) {
      const url = m[0].replace(/[.,;:!?]+$/, ""); // a sentence's full stop isn't part of the address
      parts.push(s.slice(last, m.index), linkWidget(url));
      last = m.index + url.length;
      re.lastIndex = last;
    }
    parts.push(s.slice(last));
    return parts;
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (err) {
        // Permission refused: fall back to a selection copy.
      }
    }
    const area = h("textarea", {class: "offscreen", readonly: true, "aria-hidden": "true", tabindex: "-1"});
    area.value = text;
    document.body.append(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (err) {
      ok = false;
    }
    area.remove();
    return ok;
  }

  // ---- errors -----------------------------------------------------------------

  // tag: what the error is about (such as "job:scan"), so it can go once that works again.
  function showError(text, tag) {
    const msg = str(text) || "Something went wrong.";
    const t = isStr(tag) ? tag : null;
    const last = banner[banner.length - 1];
    if (last && last.text === msg && last.tag === t) last.count += 1;
    else banner.push({text: msg, count: 1, tag: t});
    while (banner.length > MAX_BANNER_LINES) banner.shift();
    drawBanner();
  }
  function clearErrors() {
    banner.length = 0;
    drawBanner();
  }
  // Drop the lines about something that has since worked (a scan or account job that succeeded).
  function clearErrorTag(tag) {
    const kept = banner.filter((m) => m.tag !== tag);
    if (kept.length === banner.length) return;
    banner.splice(0, banner.length, ...kept);
    drawBanner();
  }
  function drawBanner() {
    const el = $("error-banner");
    if (!el) return;
    el.replaceChildren();
    if (!banner.length) {
      el.hidden = true;
      return;
    }
    el.append(
      h("div", {class: "banner-body"},
        h("strong", null, banner.length > 1 ? "Errors" : "Error"),
        h("ul", null, banner.map((m) => h("li", null, m.text, m.count > 1 ? ` (${m.count} times)` : "")))),
      button("Dismiss", clearErrors, {class: "btn-small"}));
    el.hidden = false;
  }
  // For errors nobody handled. API errors are already in the banner (api() put them there).
  function reportError(err) {
    if (err && err.shown) return;
    showError(`Unexpected error in the page: ${messageOf(err)}`);
  }
  // Wrap an event handler: its errors, thrown or rejected, go to the banner.
  function guard(fn) {
    return function guarded(...args) {
      try {
        const result = fn.apply(this, args);
        if (result && typeof result.then === "function") result.then(undefined, reportError);
      } catch (err) {
        reportError(err);
      }
    };
  }

  // ---- API ----------------------------------------------------------------------

  class ApiError extends Error {
    constructor(status, message) {
      super(message);
      this.name = "ApiError";
      this.status = status;
      this.shown = true; // already in the banner
    }
  }

  // The one way this page calls the server: JSON in and out, token header, errors to the banner.
  // opts.tag: the banner tag for its errors (see showError).
  async function api(method, path, body, opts) {
    const tag = isObj(opts) && isStr(opts.tag) ? opts.tag : null;
    if (!state.token) {
      needAuth();
      throw new ApiError(401, AUTH_MESSAGE);
    }
    const headers = {"X-EG-Token": state.token, Accept: "application/json"};
    const init = {method, headers, cache: "no-store", credentials: "same-origin", redirect: "error"};
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetch(path, init);
    } catch (err) {
      const msg = `${method} ${path}: the exposure-graph server didn't answer. Is it still running?`;
      showError(msg, tag);
      throw new ApiError(0, msg);
    }
    let data = null;
    try {
      const text = await res.text();
      data = text ? JSON.parse(text) : null;
    } catch (err) {
      data = null;
    }
    if (res.status === 401) {
      needAuth();
      showError(`${AUTH_MESSAGE}: this page's access token is missing or out of date.`);
      throw new ApiError(401, AUTH_MESSAGE);
    }
    if (!res.ok) {
      const detail = isObj(data) && isStr(data.error) && data.error ? data.error : `HTTP ${res.status}`;
      showError(`${method} ${path} failed: ${detail}`, tag);
      throw new ApiError(res.status, detail);
    }
    if (!isObj(data)) {
      const msg = `${method} ${path}: the server's answer wasn't the JSON this page expects.`;
      showError(msg, tag);
      throw new ApiError(res.status, msg);
    }
    return data;
  }

  // A request that changes something. A 409 means a job (perhaps started in another tab) or another
  // change is in the way: catch up with the server, so this page shows the job and waits for it.
  async function change(method, path, body, tag) {
    try {
      return await api(method, path, body, {tag});
    } catch (err) {
      if (err && err.status === 409) await catchUp(true);
      throw err;
    }
  }

  // Start a scan or account job and follow it.
  async function startJob(path, body, tag) {
    const data = await change("POST", path, body, tag);
    adoptJob(data.job);
  }

  function needAuth() {
    state.token = null;
    try {
      sessionStorage.removeItem(TOKEN_KEY);
    } catch (err) {
      // Storage turned off: nothing to remove.
    }
    stopPolling();
    if (state.authFailed) return;
    state.authFailed = true;
    render();
  }

  // ---- token and routing --------------------------------------------------------

  // "#token=<t>&view=<name>" -> {token, view}. Values are percent-decoded; "+" stays "+".
  function parseFragment(hash) {
    const raw = hash.charAt(0) === "#" ? hash.slice(1) : hash;
    const out = {};
    for (const part of raw.split("&")) {
      const eq = part.indexOf("=");
      if (eq <= 0) continue;
      const key = part.slice(0, eq);
      if (key !== "token" && key !== "view") continue;
      try {
        out[key] = decodeURIComponent(part.slice(eq + 1));
      } catch (err) {
        out[key] = "";
      }
    }
    return out;
  }

  // On first load (or a new link pasted into this tab): keep the token, drop it from the address bar.
  function takeTokenFromUrl() {
    const frag = parseFragment(location.hash);
    if (frag.token === undefined) return false;
    const view = VIEWS.includes(frag.view) ? frag.view : "overview";
    try {
      history.replaceState(null, "", `${location.pathname}${location.search}#/${view}`);
    } catch (err) {
      location.hash = `#/${view}`;
    }
    state.token = TOKEN_RE.test(frag.token) ? frag.token : null;
    try {
      if (state.token) sessionStorage.setItem(TOKEN_KEY, state.token);
      else sessionStorage.removeItem(TOKEN_KEY);
    } catch (err) {
      // Storage turned off: the token lasts until the page reloads.
    }
    return true;
  }
  function storedToken() {
    try {
      const t = sessionStorage.getItem(TOKEN_KEY);
      return t && TOKEN_RE.test(t) ? t : null;
    } catch (err) {
      return null;
    }
  }

  function currentRoute() {
    const m = /^#\/([a-z]+)$/.exec(location.hash);
    return m && VIEWS.includes(m[1]) ? m[1] : "overview";
  }
  // Switch views. focusHeading: move keyboard focus to the new view (for in-page buttons, not tabs).
  function go(view, focusHeading) {
    const target = `#/${VIEWS.includes(view) ? view : "overview"}`;
    state.focusView = !!focusHeading;
    if (location.hash === target) render();
    else location.hash = target; // the hashchange listener renders
  }
  function updateTabs(route) {
    for (const tab of document.querySelectorAll('#tabs [role="tab"]')) {
      const on = tab.dataset.view === route;
      tab.setAttribute("aria-selected", on ? "true" : "false");
      tab.tabIndex = on ? 0 : -1;
    }
    $("view").setAttribute("aria-labelledby", `tab-${route}`);
  }
  function onTabKey(ev) {
    const tabs = Array.from(document.querySelectorAll('#tabs [role="tab"]'));
    const i = tabs.indexOf(document.activeElement);
    if (i < 0) return;
    let j = null;
    if (ev.key === "ArrowRight") j = (i + 1) % tabs.length;
    else if (ev.key === "ArrowLeft") j = (i - 1 + tabs.length) % tabs.length;
    else if (ev.key === "Home") j = 0;
    else if (ev.key === "End") j = tabs.length - 1;
    if (j === null) return;
    ev.preventDefault();
    tabs[j].focus();
    go(tabs[j].dataset.view);
  }

  // ---- loading data ---------------------------------------------------------------

  function normalizeState(d) {
    const strings = (x) => arr(x).filter(isStr);
    const sources = strings(d.sources);
    const local = strings(d.local_sources);
    const accounts = strings(d.account_sources);
    const clients = obj(d.clients);
    return {
      mode: d.mode === "demo" || d.mode === "real" ? d.mode : "unknown",
      sources: sources.length ? sources : ALL_SOURCES.slice(),
      local_sources: local.length ? local : LOCAL_SOURCES.slice(),
      account_sources: accounts.length ? accounts : ACCOUNT_SOURCES.slice(),
      clients: {google: clients.google === true, microsoft: clients.microsoft === true},
      accounts: arr(d.accounts).filter(isObj),
      scans: arr(d.scans).filter((s) => isObj(s) && isStr(s.scan_id) && s.scan_id),
      job: isObj(d.job) ? d.job : null,
    };
  }

  // quiet: leave the view alone when nothing it shows has changed (for catching up on focus, so a
  // form being filled in isn't redrawn under the reader).
  async function refreshState(quiet) {
    const data = await api("GET", "/api/state");
    const first = state.app === null;
    const before = first ? null : stateKey(state.app);
    state.app = normalizeState(data);
    const changed = first || before !== stateKey(state.app);
    // On first load the newest scan is fetched next: say so instead of "No scan loaded".
    if (first && !state.viewed && state.app.scans.length) state.loadingScan = true;
    renderHeader();
    if ((changed || quiet !== true) && (first || ["history", "scan", "accounts"].includes(currentRoute()))) {
      render();
    }
    syncJob(state.app.job);
    await reconcileViewed();
  }
  // What the views show of the server's state (the running job's events are followed by polling).
  function stateKey(app) {
    const job = app.job ? [str(app.job.id), str(app.job.state)] : null;
    return JSON.stringify([app.mode, app.clients, app.accounts, app.scans, job]);
  }

  // Back in this tab (or after a 409): another tab may have started a job or changed the scans.
  let lastCatchUp = 0;
  async function catchUp(now) {
    if (!state.token || state.authFailed || !state.app) return;
    const t = Date.now();
    if (now !== true && t - lastCatchUp < 1000) return;
    lastCatchUp = t;
    await refreshState(true);
  }

  // Keep showing a scan that still exists; otherwise show the newest one, or none.
  async function reconcileViewed() {
    const scans = state.app.scans;
    const viewedId = state.viewed ? str(state.viewed.profile.scan_id) : null;
    if (viewedId && scans.some((s) => s.scan_id === viewedId)) return;
    if (scans.length) await loadScan(scans[0].scan_id);
    else if (state.viewed) setViewed(null);
  }

  async function loadScan(scanId) {
    if (state.viewed && str(state.viewed.profile.scan_id) === scanId) return;
    const seq = ++state.loadSeq;
    state.loadingScan = true;
    let data;
    try {
      data = await api("GET", `/api/scans/${encodeURIComponent(scanId)}`);
    } catch (err) {
      if (seq === state.loadSeq) {
        state.loadingScan = false;
        render(); // replace "Loading the scan..." (the error is in the banner)
      }
      throw err;
    }
    if (seq !== state.loadSeq) return; // a newer request won
    state.loadingScan = false;
    if (!isObj(data.profile)) {
      showError("The server sent a scan without a profile.");
      render();
      return;
    }
    setViewed({profile: data.profile, saved: data.saved === true, hints: arr(data.hints).filter(isStr)});
  }

  function setViewed(v) {
    state.viewed = v ? Object.assign({}, v, {index: indexProfile(v.profile)}) : null;
    const g = state.graph;
    g.extras = new Set();
    g.focus = null;
    g.selected = null;
    g.notice = "";
    state.findings.open = new Set();
    state.findings.focus = null;
    renderHeader();
    render();
  }

  // Lookups for one profile, built once when it's loaded.
  function indexProfile(p) {
    const graph = obj(p.graph);
    const nodes = arr(graph.nodes).filter((n) => isObj(n) && isStr(n.id));
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const edges = arr(graph.edges).filter((e) => isObj(e) && byId.has(e.src) && byId.has(e.dst));
    const out = new Map();
    const inc = new Map();
    for (const e of edges) {
      pushTo(out, e.src, e);
      pushTo(inc, e.dst, e);
    }
    const findings = arr(p.findings).filter(isObj).slice()
      .sort((a, b) => num0(b.risk) - num0(a.risk) || str(a.id).localeCompare(str(b.id)));
    const findingsByAsset = new Map();
    const findingById = new Map();
    for (const f of findings) {
      pushTo(findingsByAsset, f.asset, f);
      if (isStr(f.id)) findingById.set(f.id, f);
    }
    const keyAssets = arr(p.key_assets).filter((k) => isObj(k) && isStr(k.node));
    const keyValue = new Map(keyAssets.map((k) => [k.node, clamp01(k.value)]));
    const paths = arr(p.attack_paths).filter(isObj);
    return {nodes, byId, edges, out, inc, findings, findingsByAsset, findingById, keyAssets, keyValue, paths};
  }

  // ---- jobs (scans and account connections) ------------------------------------------

  const jobRunning = () => !!(state.job && state.job.state === "running");

  function adoptJob(job) {
    if (!isObj(job) || !isStr(job.id)) {
      showError("The server didn't return a job for that request.");
      return;
    }
    state.watched.add(job.id);
    syncJob(job);
  }

  // Take the latest job the server reported: poll while it runs, act once when it ends.
  function syncJob(job) {
    const wasRunning = jobRunning();
    const prev = state.job;
    state.job = isObj(job) && isStr(job.id) ? job : null;
    // The server never takes back a cancel it accepted, so an answer from before the cancel that
    // arrives after it mustn't turn the Cancel button (and the header) back on.
    if (state.job && prev && prev.id === state.job.id && prev.cancel_requested === true) {
      state.job.cancel_requested = true;
    }
    // Keep the state snapshot's job in step with this one, so a quiet catch-up (on focus) that finds
    // nothing new doesn't redraw the view, and the Cancel button with it, under a click.
    if (state.app) state.app.job = state.job;
    const running = jobRunning();
    if (running) {
      state.watched.add(state.job.id);
      ensurePolling(state.job.id);
    } else {
      stopPolling();
    }
    renderJobIndicator();
    if (wasRunning !== running && ["scan", "accounts", "history"].includes(currentRoute())) render();
    else updateJobPanels();
    const j = state.job;
    if (j && !running && state.watched.has(j.id) && !state.handled.has(j.id)) {
      state.handled.add(j.id);
      guard(onJobFinished)(j);
    }
  }

  async function onJobFinished(job) {
    const tag = `job:${str(job.kind)}`;
    if (job.state === "error") {
      const what = job.kind === "account" ? "The account connection" : "The scan";
      showError(`${what} failed: ${str(job.message) || "no details given."}`, tag);
    } else if (job.state === "done") {
      clearErrorTag(tag); // a retry worked: earlier failures of this kind are out of date
    }
    // Was the reader looking at the newest scan, or at none, before this one arrived?
    const viewedId = state.viewed ? str(state.viewed.profile.scan_id) : null;
    const newest = () => state.app.scans.find((s) => s.scan_id !== job.scan_id);
    const wasNewest = !viewedId || (state.app && newest() && newest().scan_id === viewedId);
    await refreshState();
    if (job.kind === "scan" && job.state === "done" && isStr(job.scan_id) && job.scan_id) {
      const onScanTab = currentRoute() === "scan";
      if (onScanTab || wasNewest) {
        await loadScan(job.scan_id);
        // Show the new scan (and its setup hints) if the user is still watching the scan run.
        // The Scan tab keeps the run's event log as "Last scan".
        const viewing = state.viewed && str(state.viewed.profile.scan_id) === job.scan_id;
        if (viewing && onScanTab) go("overview", true);
      } else {
        // An older scan is on screen, chosen on purpose: offer the new one instead of replacing it.
        state.newScan = job.scan_id;
        renderNewScanNotice();
      }
    }
  }

  // The "a new scan finished" notice under the header, while the scan it names exists and isn't viewed.
  function renderNewScanNotice() {
    const el = $("new-scan-notice");
    if (!el) return;
    const id = state.newScan;
    const scan = id && state.app ? state.app.scans.find((s) => s.scan_id === id) : null;
    if (!scan || (state.viewed && str(state.viewed.profile.scan_id) === id)) {
      state.newScan = null;
      el.replaceChildren();
      el.hidden = true;
      return;
    }
    const dismiss = () => {
      state.newScan = null;
      renderNewScanNotice();
    };
    fill(el,
      h("span", null, "A scan finished in the background: ", timeEl(scan.created_at), " ", codeEl(scan.scan_id),
        ". The scan on screen stays until you switch. "),
      button("View the new scan", async () => {
        dismiss();
        await loadScan(id);
        go("overview", true);
      }, {class: "btn-small primary"}), " ",
      button("Dismiss", dismiss, {class: "btn-small"}));
    el.hidden = false;
  }

  function ensurePolling(jobId) {
    if (state.poll && state.poll.jobId === jobId) return;
    stopPolling();
    state.pollLost = false;
    state.poll = {jobId, timer: setTimeout(guard(pollOnce), POLL_MS)};
  }
  function stopPolling() {
    if (state.poll && state.poll.timer) clearTimeout(state.poll.timer);
    state.poll = null;
  }
  async function pollOnce() {
    const poll = state.poll;
    if (!poll) return;
    poll.timer = null;
    let data;
    try {
      data = await api("GET", `/api/jobs/${encodeURIComponent(poll.jobId)}`);
    } catch (err) {
      if (state.poll === poll) {
        state.poll = null;
        state.pollLost = true;
        updateJobPanels();
      }
      reportError(err);
      return;
    }
    if (state.poll !== poll) return; // stopped or replaced meanwhile
    if (!isObj(data.job)) {
      state.poll = null;
      state.pollLost = true;
      showError("The server's answer about the running job was malformed.");
      updateJobPanels();
      return;
    }
    poll.timer = setTimeout(guard(pollOnce), POLL_MS);
    syncJob(data.job); // stops the timer again if the job has ended
  }

  // A panel showing the latest job of one kind; it updates in place on every poll.
  function makeJobPanel(kind) {
    const titleId = uid("job");
    const panel = {kind, jobId: null, lastSeq: -1, stick: true};
    panel.title = h("h2", {id: titleId}, kind === "scan" ? "Scan progress" : "Account connection");
    panel.status = h("div", {class: "job-status"});
    // Built once and kept, not rebuilt with the status on every poll, so a click can't fall between two.
    panel.cancel = button(kind === "scan" ? "Cancel scan" : "Cancel sign-in", () => cancelJob(panel.kind),
      {class: "btn-small"});
    panel.actions = h("p", {class: "job-actions"}, panel.cancel);
    panel.result = h("div", {class: "job-result"});
    panel.empty = h("li", {class: "muted"}, "No events yet.");
    panel.log = h("ol", {
      class: "job-log", role: "log", tabindex: "0",
      "aria-label": kind === "scan" ? "Scan events" : "Account connection events",
    });
    panel.log.addEventListener("scroll", () => {
      const log = panel.log;
      panel.stick = log.scrollTop + log.clientHeight >= log.scrollHeight - 8;
    });
    panel.root = h("section", {class: "card job-panel", "aria-labelledby": titleId},
      panel.title, panel.status, panel.actions, panel.result, h("h3", null, "Events"), panel.log);
    jobPanels.push(panel);
    updateJobPanel(panel);
    requestAnimationFrame(() => {
      if (panel.stick) panel.log.scrollTop = panel.log.scrollHeight;
    });
    return panel.root;
  }

  function updateJobPanels() {
    for (const panel of jobPanels) updateJobPanel(panel);
  }

  // Ask the server to stop the running job of this kind. It keeps running until it has stopped (a scan
  // at its next progress report), and polling then shows it ending as "Cancelled".
  async function cancelJob(kind) {
    const job = state.job;
    if (!job || job.kind !== kind || job.state !== "running" || job.cancel_requested === true) return;
    if (state.cancelling === job.id) return;
    state.cancelling = job.id;
    updateJobPanels();
    const tag = `cancel:${kind}`;
    try {
      const data = await change("POST", `/api/jobs/${encodeURIComponent(job.id)}/cancel`, {}, tag);
      if (isObj(data.job) && state.job && data.job.id === state.job.id && state.job.state === "running") {
        syncJob(data.job);
      }
    } catch (err) {
      // 409: it finished first. The panel shows how it ended, so that isn't an error worth a banner.
      if (err && err.status === 409) clearErrorTag(tag);
      else throw err;
    } finally {
      if (state.cancelling === job.id) state.cancelling = null;
      updateJobPanels();
      renderJobIndicator();
    }
  }

  function updateJobPanel(panel) {
    const job = state.job && state.job.kind === panel.kind ? state.job : null;
    panel.root.hidden = !job;
    if (!job) return;
    const running = job.state === "running";
    if (panel.kind === "scan") panel.title.textContent = running ? "Scan running" : "Last scan";
    else panel.title.textContent = running ? "Account connection in progress" : "Last account connection";

    const started = toNum(job.started_at);
    const finished = toNum(job.finished_at);
    const end = Number.isFinite(finished) ? finished : Date.now() / 1000;
    const secs = Number.isFinite(started) ? Math.max(0, end - started) : NaN;
    const took = Number.isFinite(secs) ? `${secs.toFixed(1)} s` : "";
    const stateKnown = isStr(job.state) && own(JOB_STATE_TEXT, job.state);
    fill(panel.status,
      h("p", null,
        h("strong", {class: `job-state job-${stateKnown ? job.state : "other"}`},
          stateKnown ? JOB_STATE_TEXT[job.state] : str(job.state) || "Unknown"),
        took ? (running ? ` for ${took}` : `, took ${took}`) : "",
        ". Started ", timeEl(job.started_at),
        Number.isFinite(finished) ? [", finished ", timeEl(job.finished_at)] : null,
        ". Job ", codeEl(job.id), "."),
      running && panel.kind === "account"
        ? h("p", {class: "consent"}, "Finish consent in your browser.")
        : null,
      running && state.pollLost
        ? h("p", {class: "form-error"}, "Lost contact with the server while checking this job. ",
          button("Check again", () => {
            state.pollLost = false;
            stopPolling();
            ensurePolling(job.id);
            updateJobPanels();
          }, {class: "btn-small"}))
        : null);

    const cancelling = running && (job.cancel_requested === true || state.cancelling === job.id);
    panel.actions.hidden = !running;
    panel.cancel.disabled = cancelling;
    panel.cancel.textContent = cancelling ? "Cancelling\u2026"
      : panel.kind === "scan" ? "Cancel scan" : "Cancel sign-in";

    const result = [];
    if (job.message) {
      result.push(h("p", {class: job.state === "error" ? "form-error" : null}, textWithLinks(job.message)));
    }
    if (panel.kind === "scan" && job.state === "done" && isStr(job.scan_id) && job.scan_id) {
      const stored = job.saved === true ? " (saved, encrypted)" : job.saved === false ? " (not saved)" : "";
      result.push(h("p", null, "Result: scan ", codeEl(job.scan_id), stored, " ",
        button("View this scan", async () => {
          await loadScan(job.scan_id);
          go("overview", true);
        }, {class: "btn-small"})));
    }
    const hints = arr(job.hints).filter(isStr);
    if (hints.length) result.push(h("h3", null, "Setup hints"), h("ul", null, hints.map((t) => h("li", null, t))));
    fill(panel.result, result);

    // The log only grows, so append the new events (a screen reader then reads just those). The
    // server keeps a job's newest events only, so its list stops growing on a long scan: each event's
    // seq (its number among all the job's events) tells which are new.
    const events = arr(job.events).filter(isObj);
    const seqOf = (e, i) => (Number.isInteger(e.seq) && e.seq >= 0 ? e.seq : i);
    const lastSeq = events.length ? seqOf(events[events.length - 1], events.length - 1) : -1;
    if (panel.jobId !== job.id || lastSeq < panel.lastSeq) {
      panel.jobId = job.id;
      panel.lastSeq = -1;
      panel.log.replaceChildren();
    }
    if (events.length && panel.empty.parentNode) panel.empty.remove();
    let added = 0;
    events.forEach((e, i) => {
      const seq = seqOf(e, i);
      if (seq <= panel.lastSeq) return;
      if (seq > panel.lastSeq + 1) {
        const missed = seq - panel.lastSeq - 1;
        panel.log.append(h("li", {class: "muted"},
          `${missed} earlier event${missed === 1 ? "" : "s"} not shown (the server keeps the newest only).`));
      }
      panel.log.append(logItem(e, job));
      panel.lastSeq = seq;
      added++;
    });
    if (added) while (panel.log.childElementCount > MAX_LOG_ITEMS) panel.log.firstElementChild.remove();
    if (!events.length && !panel.empty.parentNode) panel.log.append(panel.empty);
    // Only once the panel is on the page: reading scrollHeight while render() has emptied the
    // view forces a layout of the short page, which throws away the reader's scroll position.
    // makeJobPanel scrolls the new log in the next frame instead.
    if (panel.stick && panel.log.isConnected) panel.log.scrollTop = panel.log.scrollHeight;
  }

  function logItem(ev, job) {
    const e = obj(ev);
    const t = toNum(e.t);
    const start = toNum(job.started_at);
    let when = "";
    if (Number.isFinite(t) && Number.isFinite(start)) when = `+${Math.max(0, t - start).toFixed(1)} s`;
    else if (dateOf(t)) when = dateOf(t).toLocaleTimeString();
    const counts = Object.entries(obj(e.counts)).map(([k, v]) => `${k}=${fmtValue(v)}`).join(" ");
    const source = isStr(e.source) && own(SOURCE_NAMES, e.source) ? SOURCE_NAMES[e.source] : str(e.source);
    return h("li", null,
      h("span", {class: "log-time"}, when), " ",
      h("span", {class: "log-source"}, source || "-"), " ",
      h("span", {class: "log-stage"}, str(e.stage)),
      counts ? [" ", h("span", {class: "log-counts"}, counts)] : null);
  }

  function renderJobIndicator() {
    const el = $("job-indicator");
    if (jobRunning()) {
      el.textContent = state.job.cancel_requested === true ? "Cancelling\u2026"
        : state.job.kind === "account" ? "Waiting for account consent\u2026" : "Scan running\u2026";
      el.hidden = false;
    } else if (state.busy) {
      el.textContent = state.busy;
      el.hidden = false;
    } else {
      el.textContent = "";
      el.hidden = true;
    }
  }

  // ---- header ---------------------------------------------------------------------

  function renderHeader() {
    const mode = state.app ? state.app.mode : null;
    const badge = $("mode-badge");
    document.body.classList.toggle("is-demo", mode === "demo");
    $("mode-note").hidden = mode !== "demo";
    if (mode === "demo") {
      badge.textContent = "DEMO DATA";
      badge.className = "badge badge-demo";
      badge.title = "Every scan, account and finding on this page is synthetic.";
      badge.hidden = false;
    } else if (mode === "real") {
      badge.textContent = "REAL DATA";
      badge.className = "badge badge-real";
      badge.title = "Scans here read this Mac and your connected accounts.";
      badge.hidden = false;
    } else {
      badge.textContent = "";
      badge.hidden = true;
    }

    const viewing = $("viewing");
    viewing.replaceChildren();
    const v = state.viewed;
    if (v) {
      const p = v.profile;
      viewing.append(
        h("span", {class: "label"}, "Viewing scan "), timeEl(p.created_at), " ", codeEl(p.scan_id), " ",
        h("span", {class: v.saved ? "tag tag-saved" : "tag tag-unsaved"}, v.saved ? "saved" : "unsaved"),
        " ", h("span", {class: "label"}, "score "), h("strong", null, fmtScore(obj(p.score).overall)));
    } else {
      viewing.append(h("span", {class: "muted"}, "No scan loaded"));
    }
    $("download-json").disabled = !v;
    renderJobIndicator();
    renderNewScanNotice();
  }

  function downloadProfile() {
    const v = state.viewed;
    if (!v) return;
    // The store is encrypted; the download isn't, and stays in the downloads folder (readable by
    // other apps and backups) after "Delete all scans". Synthetic demo data needs no warning.
    const demo = !!state.app && state.app.mode === "demo";
    if (!demo && !window.confirm(DOWNLOAD_WARNING)) return;
    const text = `${JSON.stringify(v.profile, null, 2)}\n`;
    const url = URL.createObjectURL(new Blob([text], {type: "application/json"}));
    const a = document.createElement("a");
    a.href = url; // a blob: URL made just above, not data from the profile
    a.download = `exposure-profile-${safeFileName(v.profile.scan_id)}.json`;
    a.hidden = true;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  // ---- rendering --------------------------------------------------------------------

  const RENDERERS = {
    overview: renderOverview,
    findings: renderFindings,
    paths: renderPaths,
    graph: renderGraph,
    assets: renderAssets,
    history: renderHistory,
    scan: renderScan,
    accounts: renderAccounts,
  };

  function render() {
    for (const fn of cleanups.splice(0)) {
      try {
        fn();
      } catch (err) {
        reportError(err);
      }
    }
    jobPanels.length = 0;
    const route = currentRoute();
    if (route !== renderedRoute) {
      // A new view starts at the top (a renderer may then scroll to what it was asked to show);
      // re-rendering the same view keeps the reader's place.
      renderedRoute = route;
      window.scrollTo(0, 0);
    }
    updateTabs(route);
    const el = $("view");
    el.replaceChildren();
    if (state.authFailed) {
      renderAuthNeeded(el);
    } else if (!state.app) {
      el.append(mutedP("Loading\u2026"));
    } else {
      RENDERERS[route](el);
    }
    if (state.focusView) {
      state.focusView = false;
      const active = document.activeElement;
      if (!active || active === document.body || !active.isConnected) {
        const head = el.querySelector("h2");
        if (head) {
          head.setAttribute("tabindex", "-1");
          head.focus();
        }
      }
    }
  }

  function renderAuthNeeded(el) {
    el.append(h("section", {class: "card auth-needed"},
      h("h2", null, AUTH_MESSAGE),
      h("p", null, "This page needs the access token that comes in that link. Start ",
        codeEl("exposure-graph ui"), " in a terminal and open the http://127.0.0.1 address it prints. ",
        "The token is kept only in this browser tab.")));
  }

  function noScanPrompt() {
    if (state.loadingScan) return mutedP("Loading the scan\u2026");
    const hasScans = state.app && state.app.scans.length > 0;
    return h("section", {class: "card prompt"},
      h("h2", null, hasScans ? "No scan loaded" : "No scans yet"),
      h("p", null, hasScans
        ? "Pick a scan in History to look at it."
        : "Run a scan to see the score, top fixes, findings, attack paths and graph."),
      hasScans
        ? button("Open History", () => go("history", true), {class: "primary"})
        : button("Run a scan", () => go("scan", true), {class: "primary"}));
  }

  function graphButton(nodeId) {
    const v = state.viewed;
    if (!v || !v.index.byId.has(nodeId)) return h("span", {class: "muted"}, "(not in the graph)");
    return button("Show on graph", () => showNodeOnGraph(nodeId), {
      class: "btn-small", "aria-label": `Show ${nodeLabel(v.index.byId.get(nodeId))} on the graph`,
    });
  }
  function nodeName(id) {
    const n = state.viewed ? state.viewed.index.byId.get(id) : null;
    return h("span", {class: "node-name"},
      n ? nodeLabel(n) : "(not in the graph)",
      n ? h("span", {class: "muted"}, ` (${typeName(n.type)})`) : null,
      " ", codeEl(id));
  }
  function showNodeOnGraph(nodeId) {
    state.graph.focus = {kind: "node", id: nodeId};
    go("graph", true);
  }
  function showPathOnGraph(ids, path) {
    state.graph.focus = {kind: "path", ids, summary: str(path.summary), severity: path.severity};
    state.graph.selected = null;
    go("graph", true);
  }
  function openFinding(findingId) {
    state.findings.focus = findingId;
    go("findings", true);
  }

  // ---- view: overview -----------------------------------------------------------------

  function renderOverview(el) {
    const v = state.viewed;
    if (!v) {
      el.append(noScanPrompt());
      return;
    }
    const p = v.profile;
    const score = obj(p.score);
    const overall = toNum(score.overall);
    const counts = obj(p.counts);
    const warnings = arr(p.warnings).filter(isStr);

    appendAll(el, [
      h("div", {class: "grid-2"},
        h("section", {class: "card score-card"},
          h("h2", null, "Exposure score"),
          h("p", {class: "score-line"},
            h("span", {class: "score-big"}, fmtScore(overall)), h("span", {class: "score-max"}, " / 100")),
          Number.isFinite(overall)
            ? h("meter", {
              min: "0", max: "100", low: "34", high: "67", optimum: "0", value: String(overall),
              "aria-label": `Exposure score ${fmtScore(overall)} out of 100`,
            }, `${fmtScore(overall)} of 100`)
            : null,
          mutedP(`${str(score.scale) || "0 = nothing found, 100 = severe exposure"}. Higher means more exposed.`),
          h("p", {class: "summary"}, str(p.summary))),
        h("section", {class: "card"},
          h("h2", null, "Findings by severity"),
          h("ul", {class: "sev-counts"}, SEVERITIES.map((s) =>
            h("li", null, sevChip(s), " ", h("span", {class: "count"}, String(Math.round(num0(counts[s]))))))),
          mutedP(`${v.index.findings.length} findings, ${v.index.paths.length} attack paths, `
            + `${v.index.keyAssets.length} key assets.`))),
      v.hints.length
        ? h("section", {class: "card hints"}, h("h2", null, "Setup hints"),
          h("ul", null, v.hints.map((t) => h("li", null, t))))
        : null,
      warnings.length
        ? card("Graph warnings", h("ul", null, warnings.map((t) => h("li", null, t))))
        : null,
      card("Sources", sourcesTable(p)),
      card("Top fixes", mutedP("Ranked by the share of total exposure each fix removes, per unit of effort."),
        topFixes(p)),
    ]);
  }

  function orderedSources(names) {
    const known = ALL_SOURCES.filter((s) => names.includes(s));
    return known.concat(names.filter((s) => !ALL_SOURCES.includes(s)).sort());
  }

  function sourcesTable(p) {
    const sources = obj(p.sources);
    const names = orderedSources(Object.keys(sources));
    if (!names.length) return mutedP("This scan has no sources.");
    return table(["Source", "Status", "Score", "Findings", "Notes"], names.map((name) => {
      const s = obj(sources[name]);
      const notes = arr(s.notes).filter(isStr);
      const stats = Object.entries(obj(s.stats));
      return [
        sourceName(name),
        statusLabel(s.status),
        fmtScore(s.score),
        String(Math.round(num0(s.findings))),
        h("div", null,
          notes.length
            ? h("ul", {class: "notes"}, notes.map((n) => h("li", null, textWithLinks(n))))
            : h("span", {class: "muted"}, "None"),
          stats.length
            ? h("p", {class: "stats muted"}, `Stats: ${stats.map(([k, val]) => `${k} ${fmtValue(val)}`).join(", ")}`)
            : null),
      ];
    }), "Per-source status");
  }

  function topFixes(p) {
    const fixes = arr(p.top_fixes).filter(isObj);
    if (!fixes.length) return mutedP("No fixes to suggest.");
    return h("ol", {class: "fixes"}, fixes.map((fx) => {
      const findings = arr(fx.finding_ids).length;
      return h("li", {class: "fix"},
        h("div", {class: "fix-head"}, h("strong", {class: "fix-action"}, str(fx.action) || "(no action)"), " ",
          sevChip(fx.severity)),
        fx.title ? mutedP(str(fx.title)) : null,
        h("dl", {class: "facts facts-inline"},
          fact("Exposure removed", h("strong", null, fmtShare(fx.share))),
          fact("Score impact", `${fmtScore(fx.impact)} points lower`),
          fact("Effort", str(fx.effort) || "unknown"),
          fact("Findings", String(findings))),
        fx.why ? h("p", null, h("span", {class: "label"}, "Why: "), str(fx.why)) : null,
        fx.detail ? h("p", null, h("span", {class: "label"}, "How: "), str(fx.detail)) : null,
        h("p", {class: "fix-link"}, h("span", {class: "label"}, "Where: "), linkWidget(fx.url)));
    }));
  }

  // ---- view: findings -------------------------------------------------------------------

  function renderFindings(el) {
    const v = state.viewed;
    if (!v) {
      el.append(noScanPrompt());
      return;
    }
    const all = v.index.findings;
    const f = state.findings;
    const focus = f.focus;
    f.focus = null;
    if (focus) {
      f.source = "";
      f.severity = "";
      f.q = "";
      f.open.add(focus);
    }
    const sources = orderedSources(Array.from(new Set(all.map((x) => str(x.source)).filter(Boolean))));
    if (!sources.includes(f.source)) f.source = "";

    const sourceId = uid("flt");
    const sevId = uid("flt");
    const qId = uid("flt");
    const sourceSel = h("select", {id: sourceId},
      h("option", {value: ""}, "All sources"), sources.map((s) => h("option", {value: s}, sourceName(s))));
    sourceSel.value = f.source;
    const sevSel = h("select", {id: sevId},
      h("option", {value: ""}, "All severities"), SEVERITIES.map((s) => h("option", {value: s}, cap(s))));
    sevSel.value = f.severity;
    const search = h("input", {type: "search", id: qId, autocomplete: "off", spellcheck: "false"});
    search.value = f.q;
    const count = h("p", {class: "muted", role: "status"});
    const list = h("div", {class: "finding-list"});
    const items = new Map();

    function update() {
      const q = f.q.trim().toLowerCase();
      const shown = all.filter((x) => (!f.source || x.source === f.source)
        && (!f.severity || x.severity === f.severity)
        && (!q || str(x.title).toLowerCase().includes(q)));
      count.textContent = `Showing ${shown.length} of ${all.length} findings, riskiest first.`;
      items.clear();
      list.replaceChildren();
      for (const x of shown) {
        const item = findingItem(x);
        items.set(str(x.id), item);
        list.append(item);
      }
      if (!shown.length) list.append(mutedP(all.length ? "No findings match these filters." : "This scan has no findings."));
    }

    sourceSel.addEventListener("change", guard(() => {
      f.source = sourceSel.value;
      update();
    }));
    sevSel.addEventListener("change", guard(() => {
      f.severity = sevSel.value;
      update();
    }));
    let timer = null;
    search.addEventListener("input", () => {
      f.q = search.value;
      clearTimeout(timer);
      timer = setTimeout(guard(update), 150);
    });
    cleanups.push(() => clearTimeout(timer));

    el.append(h("section", {class: "card"},
      h("h2", null, "Findings"),
      h("div", {class: "filters", role: "search"},
        h("div", {class: "field"}, h("label", {for: sourceId}, "Source"), sourceSel),
        h("div", {class: "field"}, h("label", {for: sevId}, "Severity"), sevSel),
        h("div", {class: "field field-grow"}, h("label", {for: qId}, "Search titles"), search)),
      count, list));
    update();

    if (focus && items.has(focus)) {
      const item = items.get(focus);
      item.scrollIntoView({block: "start"});
      const summary = item.querySelector("summary");
      if (summary) summary.focus();
    }
  }

  function findingItem(f) {
    const id = str(f.id);
    const details = h("details", {class: "finding"});
    const body = h("div", {class: "finding-body"});
    details.append(
      h("summary", null,
        sevChip(f.severity), " ",
        h("span", {class: "risk"}, `risk ${fmtRisk(f.risk)}`), " ",
        h("span", {class: "src"}, sourceName(f.source)), " ",
        h("span", {class: "title"}, str(f.title) || "(untitled finding)")),
      body);
    let filled = false;
    const fill = () => {
      if (filled) return;
      filled = true;
      appendAll(body, findingBody(f));
    };
    details.addEventListener("toggle", guard(() => {
      if (details.open) {
        fill();
        state.findings.open.add(id);
      } else {
        state.findings.open.delete(id);
      }
    }));
    if (state.findings.open.has(id)) {
      fill();
      details.open = true;
    }
    return details;
  }

  function findingBody(f) {
    const rem = obj(f.remediation);
    const asset = str(f.asset);
    return [h("dl", {class: "facts"},
      fact("Why it matters", str(f.why) || h("span", {class: "muted"}, "Not given")),
      fact("Fix",
        h("strong", null, str(rem.action) || "(no action given)"),
        rem.detail ? h("p", null, str(rem.detail)) : null,
        h("p", null, `Effort: ${str(rem.effort) || "unknown"}`),
        h("div", null, linkWidget(rem.url))),
      fact("Asset", nodeName(asset), " ", graphButton(asset)),
      fact("Entry points", entryPoints(f)),
      fact("First seen", timeEl(f.first_seen)),
      fact("Last seen", timeEl(f.last_seen)),
      fact("Risk", `${fmtRisk(f.risk)} (sensitivity ${fmtRisk(f.sensitivity)}, breadth `
        + `${str(f.breadth) || "unknown"}, exploitability ${fmtRisk(f.exploitability)})`),
      fact("Type", codeEl(f.exposure_type)),
      fact("Finding id", codeEl(f.id)),
      fact("Evidence", evidenceBlock(f.evidence)))];
  }

  function entryPoints(f) {
    if (f.entry_points === null || f.entry_points === undefined) {
      return "The asset itself (the default).";
    }
    const ids = arr(f.entry_points).filter(isStr);
    if (!ids.length) return "None: this finding isn't a way in for an outsider.";
    return h("ul", {class: "plain"}, ids.map((id) => h("li", null, nodeName(id), " ", graphButton(id))));
  }

  function evidenceBlock(e) {
    if (e === null || e === undefined || (isObj(e) && !Object.keys(e).length)) {
      return h("span", {class: "muted"}, "None recorded");
    }
    let text;
    try {
      text = JSON.stringify(e, null, 2);
    } catch (err) {
      text = str(e);
    }
    return h("pre", {class: "json"}, text);
  }

  // ---- view: attack paths -----------------------------------------------------------------

  function renderPaths(el) {
    const v = state.viewed;
    if (!v) {
      el.append(noScanPrompt());
      return;
    }
    const paths = v.index.paths;
    el.append(card("Attack paths",
      mutedP("How an outsider could chain exposures into something worse, riskiest first."),
      paths.length ? h("ol", {class: "paths"}, paths.map(pathItem)) : h("p", null, "No attack paths in this scan.")));
  }

  function pathItem(p) {
    const v = state.viewed;
    const steps = arr(p.steps).filter(isObj);
    const entry = obj(p.entry);
    const ids = steps.map((s) => str(s.node)).filter((id) => v.index.byId.has(id));
    const entryId = str(entry.finding_id);
    return h("li", {class: "path"},
      h("div", {class: "path-head"},
        sevChip(p.severity), " ", h("span", {class: "risk"}, `risk ${fmtRisk(p.risk)}`), " ",
        h("span", null, "Starts from: ", h("strong", null, str(entry.title) || "(unknown finding)"))),
      h("p", {class: "summary"}, str(p.summary)),
      h("ol", {class: "chain", "aria-label": "Steps"}, steps.map((s, i) => h("li", null,
        i > 0 ? h("span", {class: "verb"}, verbFor(s.via)) : null,
        h("span", {class: "step"}, str(s.label) || str(s.node),
          h("span", {class: "step-type"}, ` (${typeName(s.type)})`))))),
      h("div", {class: "actions"},
        button("Show on graph", () => showPathOnGraph(ids, p), {disabled: !ids.length}),
        v.index.findingById.has(entryId) ? button("Open the entry finding", () => openFinding(entryId)) : null));
  }

  // ---- view: graph ------------------------------------------------------------------------

  // Nodes on attack paths and key assets, plus their direct neighbours: in that order, which is
  // also the order they're kept in when the surface is cut down to MAX_ALL_NODES.
  function attackSurface(idx) {
    const core = new Set();
    for (const p of idx.paths) {
      for (const s of arr(p.steps)) if (isObj(s) && idx.byId.has(s.node)) core.add(s.node);
    }
    for (const k of idx.keyAssets) if (idx.byId.has(k.node)) core.add(k.node);
    const out = new Set(core);
    for (const id of core) addNeighbours(out, idx, id);
    return out;
  }
  // The first MAX_ALL_NODES of an ordered set of node ids.
  function capNodes(ids) {
    return ids.size <= MAX_ALL_NODES ? ids : new Set(Array.from(ids).slice(0, MAX_ALL_NODES));
  }
  function addNeighbours(set, idx, id) {
    for (const e of idx.out.get(id) || []) set.add(e.dst);
    for (const e of idx.inc.get(id) || []) set.add(e.src);
  }

  // The setData() argument for the nodes in `shown`, in profile order so layouts are stable.
  function graphData(idx, shown) {
    const nodes = [];
    const weights = {};
    for (const n of idx.nodes) {
      if (!shown.has(n.id)) continue;
      nodes.push({id: n.id, type: str(n.type), label: nodeLabel(n), attrs: obj(n.attrs)});
      const weight = idx.keyValue.has(n.id) ? idx.keyValue.get(n.id) : DEFAULT_WEIGHT;
      // defineProperty, so an id can never reach Object.prototype through weights[id] = ...
      Object.defineProperty(weights, n.id, {value: weight, enumerable: true, writable: true, configurable: true});
    }
    const edges = idx.edges.filter((e) => shown.has(e.src) && shown.has(e.dst))
      .map((e) => ({src: e.src, dst: e.dst, type: str(e.type), attrs: obj(e.attrs)}));
    return {nodes, edges, weights};
  }

  function renderGraph(el) {
    const v = state.viewed;
    if (!v) {
      el.append(noScanPrompt());
      return;
    }
    const g = state.graph;
    const idx = v.index;
    const total = idx.nodes.length;
    if (!total) {
      el.append(card("Graph", h("p", null, "This scan's graph is empty.")));
      return;
    }
    const surfaceSize = attackSurface(idx).size;
    if (g.showAll && total > MAX_ALL_NODES) {
      g.showAll = false;
      g.notice = tooManyNodes(total);
    } else if (!g.showAll && surfaceSize === 0) {
      if (total <= MAX_ALL_NODES) {
        g.showAll = true;
        g.notice = "This scan has no attack paths or key assets, so every node is shown.";
      } else {
        g.notice = "This scan has no attack paths or key assets, and too many nodes to draw them all.";
      }
    }

    const allId = uid("graph-all");
    const allToggle = h("input", {type: "checkbox", id: allId});
    allToggle.checked = g.showAll;
    const notice = h("p", {class: "notice", role: "status"}, g.notice);
    const counts = h("p", {class: "muted graph-counts"});
    const canvas = h("div", {class: "app-graph-canvas"}); // graph.js labels its own region
    const focusBox = h("div", {class: "graph-focus", "aria-live": "polite"});
    const side = h("aside", {class: "app-graph-side", "aria-labelledby": "graph-side-title"});
    const live = h("p", {class: "visually-hidden", "aria-live": "polite"});
    const lib = window.ExposureGraphView;
    const usable = !!(lib && typeof lib.create === "function");

    el.append(h("section", {class: "card"},
      h("h2", null, "Graph"),
      h("div", {class: "graph-toolbar"},
        h("div", {class: "check"}, allToggle, " ", h("label", {for: allId}, "Show all nodes")),
        button("Fit to view", () => callView("fit"), {disabled: !usable}),
        button("Clear highlight", clearHighlight, {disabled: !usable}),
        counts),
      notice,
      h("div", {class: "app-graph-layout"}, canvas, h("div", {class: "app-graph-sidecol"}, focusBox, side)),
      live));

    let view = null;
    let alive = true; // false once this render's view is destroyed
    let shown = new Set();

    function callView(method, ...args) {
      if (!view || typeof view[method] !== "function") return;
      try {
        view[method](...args);
      } catch (err) {
        showError(`The graph drawing failed (${method}): ${messageOf(err)}`);
      }
    }
    // The nodes to draw, and how many of the attack surface had to be left out (see capNodes).
    function displayed() {
      if (g.showAll) return {ids: new Set(idx.nodes.map((n) => n.id)), cut: 0};
      const surface = attackSurface(idx);
      const extras = [];
      for (const id of g.extras) {
        if (!idx.byId.has(id)) continue;
        extras.push(id);
        surface.delete(id);
      }
      // Nodes asked for (a selection, a node opened from another view) first, so they're never cut.
      const ids = new Set(extras.concat(Array.from(surface)));
      for (const id of extras) addNeighbours(ids, idx, id);
      const kept = capNodes(ids);
      return {ids: kept, cut: ids.size - kept.size};
    }
    function applyData() {
      const d = displayed();
      shown = d.ids;
      const data = graphData(idx, shown);
      let what = ".";
      if (!g.showAll) {
        what = d.cut
          ? `: the attack surface, cut to the first ${MAX_ALL_NODES} nodes (${d.cut} more aren't drawn; `
            + "the other tabs list every finding, path and asset)."
          : ": the attack surface (nodes on attack paths, key assets and their neighbours).";
      }
      counts.textContent = `Showing ${data.nodes.length} of ${total} nodes and ${data.edges.length} edges${what}`;
      callView("setData", data);
    }
    function applyHighlight() {
      focusBox.replaceChildren();
      const f = g.focus;
      if (!f || f.kind !== "path") return;
      callView("highlight", f.ids.filter((id) => shown.has(id)));
      focusBox.append(h("div", {class: "focus-path"},
        h("p", null, h("strong", null, "Highlighted path: "), sevChip(f.severity), " ", f.summary),
        button("Clear highlight", clearHighlight, {class: "btn-small"})));
    }
    function clearHighlight() {
      if (g.focus && g.focus.kind === "path") g.focus = null;
      focusBox.replaceChildren();
      callView("clearHighlight");
      callView("fit"); // back from the path's close-up to the whole drawing
    }
    function drawSide(id) {
      const n = id ? idx.byId.get(id) : null;
      fill(side, sidePanel(n, idx, (other) => selectNode(other, true)));
      live.textContent = n ? safeText(`Selected ${nodeLabel(n)}, ${typeName(n.type)}.`) : "";
    }
    // Select a node, adding it (and its neighbours) to the drawing first if it isn't shown.
    function selectNode(id, fromPanel) {
      if (!idx.byId.has(id)) return;
      if (!shown.has(id)) {
        g.extras.add(id);
        applyData();
        applyHighlight();
      }
      g.selected = id;
      callView("select", id);
      drawSide(id);
      if (fromPanel) {
        const head = side.querySelector("h3");
        if (head) head.focus();
      }
    }
    function onSelect(id) {
      if (!alive) return;
      g.selected = isStr(id) && idx.byId.has(id) ? id : null;
      drawSide(g.selected);
    }

    if (!usable) {
      allToggle.disabled = true;
      canvas.append(h("p", {class: "form-error canvas-message"},
        "The graph drawing (graph.js) didn't load. The other tabs still show every finding, path and asset."));
      drawSide(null);
      return;
    }
    try {
      view = lib.create(canvas, {onSelect: guard(onSelect)});
    } catch (err) {
      showError(`The graph drawing failed to start: ${messageOf(err)}`);
      drawSide(null);
      return;
    }
    if (!view || typeof view !== "object") {
      showError("The graph drawing failed to start: ExposureGraphView.create returned nothing.");
      view = null;
      drawSide(null);
      return;
    }
    g.view = view;
    cleanups.push(() => {
      alive = false;
      if (g.view === view) g.view = null;
      callView("destroy");
      view = null;
    });

    allToggle.addEventListener("change", guard(() => {
      if (allToggle.checked && total > MAX_ALL_NODES) {
        allToggle.checked = false;
        g.notice = tooManyNodes(total);
        notice.textContent = g.notice;
        return;
      }
      g.showAll = allToggle.checked;
      g.notice = "";
      notice.textContent = "";
      applyData();
      applyHighlight();
      if (g.selected) {
        selectNode(g.selected, false);
        // Keep the selection, but show the whole drawing the toggle asked for (a highlighted
        // path keeps its close-up).
        if (!(g.focus && g.focus.kind === "path")) callView("fit");
      } else {
        drawSide(null);
      }
    }));

    // A node asked for from another view, or the one selected before.
    let target = g.selected;
    if (g.focus && g.focus.kind === "node") {
      target = g.focus.id;
      g.focus = null;
    }
    if (target && !idx.byId.has(target)) target = null;
    if (target && !g.showAll && !displayed().ids.has(target)) g.extras.add(target);
    applyData();
    applyHighlight();
    if (target) selectNode(target, false);
    else drawSide(null);
  }

  function tooManyNodes(total) {
    return `This scan's graph has ${total} nodes, more than the ${MAX_ALL_NODES} this page draws at once, so `
      + "it shows the attack surface instead. The Findings, Attack paths and Key assets tabs list everything.";
  }

  // The side panel's content for one node (or a prompt when none is selected).
  function sidePanel(n, idx, onPick) {
    if (!n) {
      return [h("h3", {id: "graph-side-title", tabindex: "-1"}, "Node details"),
        mutedP("Select a node in the drawing to see its details here.")];
    }
    const findings = idx.findingsByAsset.get(n.id) || [];
    const incoming = idx.inc.get(n.id) || [];
    const outgoing = idx.out.get(n.id) || [];
    return [
      h("h3", {id: "graph-side-title", tabindex: "-1"}, nodeLabel(n)),
      h("dl", {class: "facts"},
        fact("Type", typeName(n.type)),
        fact("Id", codeEl(n.id)),
        idx.keyValue.has(n.id) ? fact("Key asset value", fmtRisk(idx.keyValue.get(n.id))) : null),
      h("h4", null, "Attributes"),
      attrsList(n.attrs),
      h("h4", null, `Findings on this node (${findings.length})`),
      findings.length
        ? h("ul", {class: "plain"}, findings.map((f) => h("li", null,
          sevChip(f.severity), " ", str(f.title), " ",
          button("Open", () => openFinding(str(f.id)), {
            class: "btn-small", "aria-label": `Open finding: ${str(f.title)}`,
          }))))
        : mutedP("None"),
      h("h4", null, `Incoming edges (${incoming.length})`),
      edgeList(incoming, "src", idx, onPick),
      h("h4", null, `Outgoing edges (${outgoing.length})`),
      edgeList(outgoing, "dst", idx, onPick),
    ];
  }

  function attrsList(attrs) {
    const entries = Object.entries(obj(attrs));
    if (!entries.length) return mutedP("None");
    return h("dl", {class: "attrs"}, entries.map(([k, val]) => fact(k, fmtValue(val))));
  }

  // Edges into (end "src": list their sources) or out of (end "dst") the selected node.
  function edgeList(edges, end, idx, onPick) {
    if (!edges.length) return mutedP("None");
    const label = (e) => nodeLabel(idx.byId.get(e[end]));
    const sorted = edges.slice()
      .sort((a, b) => str(a.type).localeCompare(str(b.type)) || label(a).localeCompare(label(b)));
    const rows = sorted.slice(0, MAX_EDGE_ROWS);
    return h("div", null,
      h("ul", {class: "plain edges"}, rows.map((e) => h("li", null,
        h("span", {class: "edge-type"}, str(e.type)), end === "src" ? " from " : " to ",
        button(label(e), () => onPick(e[end]), {class: "link-button", title: e[end]})))),
      sorted.length > rows.length ? mutedP(`and ${sorted.length - rows.length} more`) : null);
  }

  // ---- view: key assets -------------------------------------------------------------------

  function renderAssets(el) {
    const v = state.viewed;
    if (!v) {
      el.append(noScanPrompt());
      return;
    }
    const assets = v.index.keyAssets;
    el.append(card("Key assets",
      mutedP("The accounts, devices and files whose compromise would hurt most. Value runs from 0 to 1 "
        + "and includes everything the asset leads to."),
      assets.length
        ? table(["Asset", "Type", "Value", "Findings", "Reach", "Graph"], assets.map((k) => [
          h("span", null, str(k.label) || k.node, h("br"), h("code", {class: "muted"}, k.node)),
          typeName(k.type),
          fmtRisk(k.value),
          String(Math.round(num0(k.findings))),
          reachText(k.reach),
          graphButton(k.node),
        ]), "Key assets")
        : h("p", null, "No key assets in this scan.")));
  }

  function reachText(reach) {
    const parts = Object.entries(obj(reach))
      .map(([type, count]) => `${pick(REACH_TEXT, type, typeName(type))} ${Math.round(num0(count))}`);
    return parts.join(", ") || "Nothing";
  }

  // ---- view: history ------------------------------------------------------------------------

  function renderHistory(el) {
    const scans = state.app.scans;
    const hs = state.history;
    const known = new Set(scans.map((s) => s.scan_id));
    for (const id of Array.from(hs.selected)) if (!known.has(id)) hs.selected.delete(id);
    const viewedId = state.viewed ? str(state.viewed.profile.scan_id) : null;
    const scanRunning = jobRunning() && state.job.kind === "scan";
    const blocked = scanRunning || !!state.busy; // deleting waits for these

    const main = h("section", {class: "card"}, h("h2", null, "Scans"));
    if (!scans.length) {
      main.append(h("p", null, "No scans yet. "), button("Run a scan", () => go("scan", true), {class: "primary"}));
    } else {
      const compareBtn = button("Compare selected", compareSelected, {class: "primary"});
      const hint = h("span", {class: "muted", role: "status"});
      const syncCompare = () => {
        compareBtn.disabled = hs.selected.size !== 2;
        hint.textContent = hs.selected.size === 2 ? "" : "Tick two scans to compare them.";
      };
      appendAll(main, [
        scanRunning ? h("p", {class: "notice"}, "A scan is running; deleting waits until it finishes.") : null,
        !scanRunning && state.busy
          ? h("p", {class: "notice"}, `${state.busy} Deleting waits until that's done.`) : null,
        table(["Compare", "Time", "Scan id", "Stored", "Score", "Sources", "Actions"], scans.map((s) => {
          const box = h("input", {type: "checkbox", "aria-label": `Compare scan ${s.scan_id}`});
          box.checked = hs.selected.has(s.scan_id);
          box.addEventListener("change", guard(() => {
            if (box.checked) hs.selected.add(s.scan_id);
            else hs.selected.delete(s.scan_id);
            syncCompare();
          }));
          return [
            box,
            timeEl(s.created_at),
            h("span", null, codeEl(s.scan_id), s.scan_id === viewedId ? h("span", {class: "tag"}, "viewing") : null),
            s.saved === true ? "Saved (encrypted)" : "Unsaved (server memory only)",
            fmtScore(s.score),
            scanSources(s.sources),
            h("span", {class: "actions"},
              button("View", () => viewScan(s.scan_id), {"aria-label": `View scan ${s.scan_id}`}),
              button("Delete", () => deleteScan(s), {
                class: "danger", disabled: blocked, "aria-label": `Delete scan ${s.scan_id}`,
              })),
          ];
        }), "Scans, newest first"),
        h("div", {class: "actions"},
          compareBtn,
          button("Compare the latest two", compareLatest, {disabled: scans.length < 2}),
          hint),
        h("div", {class: "actions danger-zone"},
          button("Delete all scans", deleteAll, {class: "danger", disabled: blocked}),
          h("span", {class: "muted"}, "Every saved scan, the store's encryption key, and unsaved results. "
            + DOWNLOADS_STAY)),
      ]);
      syncCompare();
    }
    main.append(h("div", {class: "actions"}, button("Refresh the list", refreshState)));
    el.append(main);

    if (hs.diff) {
      const box = h("section", {class: "card diff"}, ...diffView(hs.diff));
      el.append(box);
      if (hs.scrollToDiff) {
        hs.scrollToDiff = false;
        box.scrollIntoView({block: "start"});
        const head = box.querySelector("h2");
        if (head) head.focus();
      }
    }
  }

  async function viewScan(scanId) {
    await loadScan(scanId);
    go("overview", true);
  }

  // Which sources a scan ran, from GET /api/state: "macOS, Chrome; not run: OneDrive (Skipped)".
  function scanSources(sources) {
    const all = obj(sources);
    const names = state.app.sources.filter((src) => own(all, src))
      .concat(Object.keys(all).filter((src) => !state.app.sources.includes(src)).sort());
    if (!names.length) return h("span", {class: "muted"}, "Unknown");
    const ran = names.filter((src) => RAN.includes(all[src]));
    const other = names.filter((src) => !RAN.includes(all[src]))
      .map((src) => `${sourceName(src)} (${pick(STATUS_TEXT, all[src], str(all[src]) || "unknown")})`);
    return [ran.map(sourceName).join(", ") || "None",
      other.length ? h("span", {class: "muted"}, `; not run: ${other.join(", ")}`) : null];
  }

  async function deleteScan(s) {
    const what = s.saved === true ? "saved scan" : "unsaved scan";
    if (!window.confirm(`Delete the ${what} ${s.scan_id} from ${fmtTime(s.created_at)}? This can't be undone.`)) {
      return;
    }
    await change("DELETE", `/api/scans/${encodeURIComponent(s.scan_id)}`);
    const hs = state.history;
    hs.selected.delete(s.scan_id);
    if (hs.diff && (hs.diff.from === s.scan_id || hs.diff.to === s.scan_id)) hs.diff = null;
    state.diffSeq++; // a comparison still on its way may involve the deleted scan
    await refreshState();
  }

  async function deleteAll() {
    const ok = window.confirm("Delete every saved scan and the store's encryption key, and forget unsaved "
      + `results? This can't be undone. Connected accounts stay connected. ${DOWNLOADS_STAY}`);
    if (!ok) return;
    await change("DELETE", "/api/scans");
    state.history.selected.clear();
    state.history.diff = null;
    state.diffSeq++;
    await refreshState();
  }

  async function compareSelected() {
    const byId = new Map(state.app.scans.map((s) => [s.scan_id, s]));
    const ids = Array.from(state.history.selected).filter((id) => byId.has(id));
    if (ids.length !== 2) return;
    ids.sort((a, b) => num0(byId.get(a).created_at) - num0(byId.get(b).created_at));
    await compare(`/api/diff?from=${encodeURIComponent(ids[0])}&to=${encodeURIComponent(ids[1])}`);
  }

  async function compareLatest() {
    await compare("/api/diff");
  }

  // Only the answer to the latest comparison asked for is shown: an older one arriving late is dropped.
  async function compare(path) {
    const seq = ++state.diffSeq;
    const diff = await api("GET", path);
    if (seq === state.diffSeq) showDiff(diff);
  }

  function showDiff(diff) {
    state.history.diff = diff;
    state.history.scrollToDiff = true;
    if (currentRoute() === "history") render();
  }

  function diffView(d) {
    const score = obj(d.score);
    const change = toNum(score.change);
    const timeOf = (id) => {
      const s = state.app.scans.find((x) => x.scan_id === id);
      return s ? fmtTime(s.created_at) : "time unknown";
    };
    let direction = "";
    if (Number.isFinite(change)) {
      direction = change < 0 ? " (less exposed)" : change > 0 ? " (more exposed)" : " (no change)";
    }
    const brief = (x) => [sevChip(x.severity), " ", str(x.title), " ",
      h("span", {class: "muted"}, `${sourceName(x.source)}, risk ${fmtRisk(x.risk)}`)];
    // Sources that didn't run in both scans: their findings are in neither list.
    const statusOf = (x) => (x === "absent" ? "not in the scan" : pick(STATUS_TEXT, x, str(x) || "unknown"));
    const skipped = Object.entries(obj(d.not_compared)).filter(([, v]) => isObj(v))
      .map(([src, v]) => `${sourceName(src)} (${statusOf(v.from)} \u2192 ${statusOf(v.to)})`);
    return [
      h("h2", {tabindex: "-1"}, "Comparison"),
      h("p", null, "From ", codeEl(d.from), ` (${timeOf(d.from)}) to `, codeEl(d.to), ` (${timeOf(d.to)}).`),
      skipped.length
        ? h("p", {class: "notice"}, `Not compared, because they didn't run in both scans: ${skipped.join(", ")}. `
          + "Their findings are left out of the lists below, and each score covers only its own scan's sources.")
        : null,
      h("p", {class: "diff-score"}, "Score ", h("strong", null, fmtScore(score.from)), " \u2192 ",
        h("strong", null, fmtScore(score.to)), `, change ${fmtChange(change)}`,
        skipped.length ? " (the scans covered different sources, so this isn't like for like)." : `${direction}.`),
      diffList("New findings", d.new, brief),
      diffList("Resolved findings", d.resolved, brief),
      diffList("Severity changed", d.severity_changed, (x) => [
        sevChip(x.from), " \u2192 ", sevChip(x.to), " ",
        h("strong", null, x.direction === "worse" ? "worse" : "better"), ": ", str(x.title), " ",
        h("span", {class: "muted"}, sourceName(x.source))]),
      h("p", null, `Unchanged findings: ${Math.round(num0(d.unchanged))}.`),
    ];
  }

  function diffList(title, items, line) {
    const list = arr(items).filter(isObj);
    return [
      h("h3", null, `${title} (${list.length})`),
      list.length ? h("ul", {class: "plain"}, list.map((x) => h("li", null, line(x)))) : mutedP("None"),
    ];
  }

  // ---- view: scan ---------------------------------------------------------------------------

  function renderScan(el) {
    const app = state.app;
    if (!state.scanForm) {
      state.scanForm = {sources: new Set(app.sources), offline: false, maxMessages: "2000", save: true};
    }
    const form = state.scanForm;
    const running = jobRunning();
    const busy = !running && !!state.busy;
    const err = h("p", {class: "form-error", "aria-live": "assertive"});
    const groups = [
      ["On this Mac", app.sources.filter((s) => app.local_sources.includes(s))],
      ["Connected accounts", app.sources.filter((s) => app.account_sources.includes(s))],
      ["Other sources", app.sources.filter((s) => !app.local_sources.includes(s) && !app.account_sources.includes(s))],
    ].filter((g) => g[1].length);

    const maxId = uid("max");
    const max = h("input", {
      type: "number", id: maxId, class: "num", min: "1", max: String(MAX_MESSAGES), step: "1",
      inputmode: "numeric", required: true,
    });
    max.value = form.maxMessages;
    max.addEventListener("input", () => {
      form.maxMessages = max.value;
    });

    const formEl = h("form", {class: "scan-form", novalidate: true, "aria-label": "Start a scan"},
      groups.map(([legend, list]) => h("fieldset", null, h("legend", null, legend),
        list.map((src) => sourceCheckbox(src, form)))),
      h("fieldset", null, h("legend", null, "Options"),
        checkbox("Offline: skip optional network lookups (such as Chrome's latest version)", form.offline,
          (on) => {
            form.offline = on;
          }),
        h("div", {class: "field-inline"}, h("label", {for: maxId}, "Max Gmail messages per account"), " ", max,
          h("span", {class: "muted"}, ` 1 to ${MAX_MESSAGES}`)),
        checkbox("Save the result in the encrypted store", form.save, (on) => {
          form.save = on;
        })),
      h("div", {class: "actions"},
        h("button", {type: "submit", class: "primary", disabled: running || busy},
          running ? "A job is running\u2026" : busy ? state.busy : "Start scan")),
      err);
    formEl.addEventListener("submit", guard((ev) => {
      ev.preventDefault();
      return startScan(err);
    }));

    // On a wide screen the progress sits beside the form, so the live log is in view from the start.
    el.append(h("div", {class: "scan-layout"},
      card("Run a scan",
        app.mode === "demo"
          ? h("p", {class: "notice"}, "Demo mode: scans return synthetic results. Nothing on this Mac or in any "
            + "account is read.")
          : mutedP("Scans are read-only. Checking app signatures can take a couple of minutes. A source that "
            + "can't run is reported as skipped, with a note saying why."),
        formEl),
      h("div", {class: "scan-side"},
        makeJobPanel("scan"),
        // Shown by app.css only while the panel above is hidden (no scan run yet).
        h("section", {class: "card job-placeholder"}, h("h2", null, "Scan progress"),
          mutedP("Start a scan and its progress shows here as each source runs.")))));
  }

  function checkbox(label, checked, onChange) {
    const id = uid("cb");
    const input = h("input", {type: "checkbox", id});
    input.checked = !!checked;
    input.addEventListener("change", guard(() => onChange(input.checked)));
    return h("div", {class: "check"}, input, " ", h("label", {for: id}, label));
  }

  function sourceCheckbox(src, form) {
    const id = uid("src");
    const note = sourceNote(src);
    const input = h("input", {type: "checkbox", id, "aria-describedby": note ? `${id}-note` : null});
    input.checked = form.sources.has(src);
    input.addEventListener("change", guard(() => {
      if (input.checked) form.sources.add(src);
      else form.sources.delete(src);
    }));
    return h("div", {class: "check"}, input, " ",
      h("label", {for: id}, sourceName(src), " ", codeEl(src)),
      note ? h("p", {class: "check-note muted", id: `${id}-note`}, note) : null);
  }

  // What a source reads, and for account sources which accounts and OAuth client it would use.
  function sourceNote(src) {
    const app = state.app;
    const demo = app.mode === "demo";
    if (own(SOURCE_BLURBS, src)) return demo ? `${SOURCE_BLURBS[src]} Demo: synthetic results.` : SOURCE_BLURBS[src];
    if (!own(SOURCE_GRANT, src)) return "";
    const provider = SOURCE_GRANT[src][0];
    const grant = SOURCE_GRANT[src][1];
    const name = PROVIDER_NAMES[provider];
    const emails = app.accounts
      .filter((a) => a.provider === provider && arr(a.grants).includes(grant))
      .map((a) => str(a.email));
    const parts = [emails.length
      ? `${name} accounts with ${GRANT_NAMES[grant]} access: ${emails.join(", ")}.`
      : `No connected ${name} account has ${GRANT_NAMES[grant]} access, so the scan will skip this source.`];
    if (demo) parts.push("Demo: synthetic results.");
    else if (app.clients[provider]) parts.push(`${name} OAuth client: set up.`);
    else parts.push(`${name} OAuth client: not set up (needs ${CLIENT_ENV[provider]}), so this source can't run.`);
    return parts.join(" ");
  }

  async function startScan(err) {
    const form = state.scanForm;
    err.textContent = "";
    const sources = state.app.sources.filter((s) => form.sources.has(s));
    if (!sources.length) {
      err.textContent = "Pick at least one source.";
      return;
    }
    const text = str(form.maxMessages).trim();
    const max = /^\d+$/.test(text) ? Number(text) : NaN;
    if (!Number.isInteger(max) || max < 1 || max > MAX_MESSAGES) {
      err.textContent = `Max Gmail messages must be a whole number from 1 to ${MAX_MESSAGES}.`;
      return;
    }
    if (jobRunning() || state.busy) {
      err.textContent = jobRunning() ? "A job is already running. Wait for it to finish." : busyWait();
      return;
    }
    const body = {sources, offline: !!form.offline, max_messages: max, save: !!form.save};
    await startJob("/api/scans", body, "job:scan");
    // On a narrow screen the log is below the long form: bring it into view.
    const panel = document.querySelector("#view .job-panel");
    if (panel && !panel.hidden) panel.scrollIntoView({block: "nearest"});
  }

  // ---- view: accounts -----------------------------------------------------------------------

  function renderAccounts(el) {
    const app = state.app;
    const demo = app.mode === "demo";
    const running = jobRunning() || !!state.busy; // account changes wait for both
    const notices = [];
    if (demo) {
      notices.push("Not available in demo mode: the accounts below are synthetic, and adding, granting and "
        + "removing accounts is turned off.");
    } else {
      if (!app.clients.google) {
        notices.push(`Google sign-in isn't set up: set ${CLIENT_ENV.google} (both are needed) and start `
          + "exposure-graph ui again. Until then, adding Google accounts and granting access are turned off.");
      }
      if (!app.clients.microsoft) {
        notices.push(`Microsoft sign-in isn't set up: set ${CLIENT_ENV.microsoft} and start exposure-graph ui `
          + "again. Until then, adding Microsoft accounts is turned off.");
      }
    }
    if (jobRunning()) notices.push("Account changes wait until the running job finishes.");

    const accounts = app.accounts;
    const rows = accounts.map((a) => {
      const provider = str(a.provider);
      const email = str(a.email);
      const grants = arr(a.grants).filter(isStr);
      const actions = [];
      if (provider === "google") {
        for (const g of ["drive", "gmail"]) {
          if (grants.includes(g)) continue;
          actions.push(button(`Grant ${GRANT_NAMES[g]}`, () => grantAccess(email, g), {
            disabled: demo || running || !app.clients.google,
            "aria-label": `Grant ${GRANT_NAMES[g]} access for ${email}`,
          }));
        }
      }
      actions.push(button("Remove", () => removeAccount(provider, email), {
        class: "danger", disabled: demo || running, "aria-label": `Remove ${email}`,
      }));
      return [
        pick(PROVIDER_NAMES, provider, provider || "unknown"),
        email,
        grants.map((g) => pick(GRANT_NAMES, g, g)).join(", ") || "None",
        timeEl(a.added_at),
        h("span", {class: "actions"}, actions),
      ];
    });

    el.append(
      card("Connected accounts",
        notices.map((n) => h("p", {class: "notice"}, n)),
        accounts.length
          ? table(["Provider", "Email", "Grants", "Added", "Actions"], rows, "Connected accounts")
          : mutedP("No accounts connected."),
        h("p", {class: "inline-status", role: "status"}, textWithLinks(state.accountNotice))),
      addAccountCard(demo, running),
      makeJobPanel("account"));
  }

  function addAccountCard(demo, running) {
    const app = state.app;
    const af = state.accountForm;
    const providerId = uid("acc");
    const emailId = uid("acc");
    const providerSel = h("select", {id: providerId},
      h("option", {value: "google"}, "Google (Gmail, Drive)"),
      h("option", {value: "microsoft"}, "Microsoft (OneDrive)"));
    providerSel.value = af.provider === "microsoft" ? "microsoft" : "google";
    const email = h("input", {
      type: "email", id: emailId, required: true, autocomplete: "off", spellcheck: "false",
      placeholder: "you@example.com",
    });
    email.value = af.email;
    const grantBoxes = ["gmail", "drive"].map((g) => checkbox(GRANT_NAMES[g], af.grants.has(g), (on) => {
      if (on) af.grants.add(g);
      else af.grants.delete(g);
    }));
    const grants = h("fieldset", {class: "grants"}, h("legend", null, "Google access to ask for"), grantBoxes);
    const msNote = mutedP("Microsoft accounts get read-only OneDrive access (Files.Read).");
    const submit = h("button", {type: "submit", class: "primary"}, "Connect account");
    const why = mutedP();
    const err = h("p", {class: "form-error", "aria-live": "assertive"});

    function sync() {
      const provider = providerSel.value;
      af.provider = provider;
      grants.hidden = provider !== "google";
      msNote.hidden = provider === "google";
      const configured = app.clients[provider] === true;
      submit.disabled = demo || running || !configured;
      const name = PROVIDER_NAMES[provider];
      if (demo) why.textContent = "Not available in demo mode.";
      else if (running) why.textContent = jobRunning() ? "Wait for the running job to finish." : busyWait();
      else if (!configured) why.textContent = `${name} sign-in isn't set up (needs ${CLIENT_ENV[provider]}).`;
      else why.textContent = "Your browser opens for consent. Finish there; this page follows along.";
    }
    providerSel.addEventListener("change", guard(sync));
    email.addEventListener("input", () => {
      af.email = email.value;
    });

    const form = h("form", {class: "account-form", novalidate: true, "aria-label": "Connect an account"},
      h("fieldset", {disabled: demo},
        h("legend", {class: "visually-hidden"}, "Account to connect"),
        h("div", {class: "field-inline"}, h("label", {for: providerId}, "Provider"), " ", providerSel),
        h("div", {class: "field-inline"}, h("label", {for: emailId}, "Email address"), " ", email),
        grants, msNote,
        h("div", {class: "actions"}, submit)),
      why, err);
    form.addEventListener("submit", guard((ev) => {
      ev.preventDefault();
      return addAccount(err);
    }));
    sync();
    return card("Connect an account", form);
  }

  async function addAccount(err) {
    const af = state.accountForm;
    err.textContent = "";
    const email = af.email.trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      err.textContent = "Enter the full email address of the account to connect.";
      return;
    }
    const body = {provider: af.provider === "microsoft" ? "microsoft" : "google", email};
    if (body.provider === "google") {
      body.grants = ["gmail", "drive"].filter((g) => af.grants.has(g));
      if (!body.grants.length) {
        err.textContent = "Pick Gmail, Drive or both.";
        return;
      }
    }
    if (jobRunning() || state.busy) {
      err.textContent = jobRunning() ? "A job is already running. Wait for it to finish." : busyWait();
      return;
    }
    state.accountNotice = "";
    await startJob("/api/accounts", body, "job:account");
  }

  async function grantAccess(email, grant) {
    state.accountNotice = "";
    await startJob("/api/accounts/grant", {email, grant}, "job:account");
  }

  async function removeAccount(provider, email) {
    const name = pick(PROVIDER_NAMES, provider, provider);
    const revoke = provider === "google" ? ", and asks Google to revoke its access" : "";
    if (!window.confirm(`Remove ${email} (${name})? exposure-graph forgets the account and deletes its `
      + `token${revoke}.`)) {
      return;
    }
    if (jobRunning() || state.busy) return; // the buttons are off meanwhile; this is a late click
    // Asking Google to revoke the token can take a few seconds: say so, and hold other changes.
    state.busy = `Removing ${email}\u2026`;
    state.accountNotice = state.busy;
    renderBusy();
    let data = null;
    try {
      // Tagged apart from the account jobs: removals aren't jobs, so only a removal that works clears it.
      data = await change("POST", "/api/accounts/remove", {provider, email}, "account:remove");
      state.accountNotice = str(data.message) || `Removed ${email}.`;
      clearErrorTag("account:remove"); // an earlier refused removal is out of date
      // Still busy while the list catches up, so the removed account's buttons don't come back meanwhile.
      await refreshState();
    } catch (err) {
      if (!data) state.accountNotice = "";
      throw err;
    } finally {
      state.busy = null;
      renderBusy();
    }
  }

  const busyWait = () => `${state.busy} Wait for it to finish.`;

  // Show a synchronous change starting or ending: the header, and the views with buttons it holds.
  function renderBusy() {
    renderJobIndicator();
    if (["scan", "accounts", "history"].includes(currentRoute())) render();
  }

  // ---- boot -----------------------------------------------------------------------------------

  // Load the server's state and the newest scan. Runs again if a new link is pasted into this tab.
  function start() {
    state.authFailed = !state.token;
    render();
    if (state.authFailed) return;
    guard(refreshState)();
  }

  function init() {
    window.addEventListener("error", (ev) => {
      showError(`Unexpected error in the page: ${ev.message || "unknown error"}`);
    });
    window.addEventListener("unhandledrejection", (ev) => {
      const reason = ev.reason;
      if (reason && reason.shown) {
        ev.preventDefault(); // an API error, already in the banner
        return;
      }
      showError(`Unexpected error in the page: ${messageOf(reason)}`);
    });
    window.addEventListener("hashchange", guard(() => {
      if (takeTokenFromUrl()) {
        // A new link: start over against what may be a different server.
        stopPolling();
        state.app = null;
        state.viewed = null;
        state.job = null;
        state.history = {selected: new Set(), diff: null, scrollToDiff: false};
        state.diffSeq++;
        state.accountNotice = "";
        state.newScan = null;
        clearErrors();
        renderHeader();
        start();
        return;
      }
      render();
    }));
    const tabs = $("tabs");
    tabs.addEventListener("click", guard((ev) => {
      const tab = ev.target instanceof Element ? ev.target.closest('[role="tab"]') : null;
      if (tab && tabs.contains(tab)) go(tab.dataset.view);
    }));
    tabs.addEventListener("keydown", guard(onTabKey));
    $("download-json").addEventListener("click", guard(downloadProfile));
    // Coming back to this tab: catch up with jobs and scans started or changed in another one.
    document.addEventListener("visibilitychange", guard(() => {
      if (document.visibilityState === "visible") return catchUp();
      return undefined;
    }));
    window.addEventListener("focus", guard(() => catchUp()));

    if (!takeTokenFromUrl()) state.token = storedToken();
    start();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", guard(init));
  else guard(init)();
})();
