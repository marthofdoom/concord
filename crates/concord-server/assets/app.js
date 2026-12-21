// Concord console. Every byte from the server is untrusted: it only ever
// reaches the page through textContent / createElement, never as markup.
import {
  attention, buildQuery, countBy, distinct, epochs, estateOutcome, filterGuests, fmtAgo, fmtBytes, fmtDuration,
  freshness, guestBadge, guestResult, signOutOutcome, guestHref, guestRows, hostBadge, loginOutcome, parseHash, pct, sortGuests, tfaAnswer,
  JOB_POLL_MS, adoptBody, bindsBody, confirmText, digestBadge, jobOutcome, lastUpdateText, ociActions, ociHref, ociOutcome, ociRows,
  ociStateBadge, planKey, shortDigest, unclassifiedBinds, planOptions, wantsImageDefaults, importBody, importSummary,
  ACTION_TIMEOUT_MS, importConfirmText, importFits, importTooLarge, pollDelay,
} from "/ui/logic.js";
import { createLeasePanel, leaseText } from "/ui/leases.js";
import { createOrphanPanel, createPlacementPanel } from "/ui/placement.js";
import { DEFAULT_WINDOW, pressureCard, pressureOutcome } from "/ui/pressure.js";
import { createMovePanel } from "/ui/migrate.js";
import { APPLIANCES_PATH, appliancesResult, createApplianceCard } from "/ui/appliance.js";
import { assign, listen, mount, onSettled, patch, paused, rendered, svgEl } from "/ui/dom.js";

const REFRESH_MS = 5000;
const root = document.getElementById("app");

const S = {
  user: null,          // {user, role} once signed in
  estate: null,        // last good estate
  fetchedAt: null,     // unix secs of last successful fetch
  fetchOk: true,       // did the latest fetch reach the controller
  waiting: false,      // 503: first cycle not done
  error: null,         // text for the latest failure
  notice: null,        // text that stays until acted on
  guest: null,         // {key, data, error, status}
  view: null,          // {key, update()} for the mounted route
  oci: null,           // last good /api/v1/oci answer, {data, error}
  ociGuest: null,      // {key, data, error} for the mounted updates detail
  job: null,           // {key, id, action, state, progress, error} latest job for a guest
  plan: null,          // {key, ok, refusals, steps, opts}: the last plan, valid for planKey only; opts is the body it was made with
  adopt: null,         // {key, ...adopt answer}: what the last adopt recorded, shown on that guest's page
  pressure: null,      // {host, window, data, error}: the host page's pressure section
  appliances: null,    // {data, error}: /api/v1/appliances, the node cards; data is the last good list
  pressureWindow: DEFAULT_WINDOW,
};
const sessions = epochs();
const now = () => Math.floor(Date.now() / 1000);

// ---- DOM helpers (text only) ----
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) listen(el, k.slice(2), v);
    else if (k in el && k !== "list") assign(el, k, v);
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  rendered(el);
  return el;
}
const badge = (b) => h("span", { class: "badge " + b.cls }, h("span", { "aria-hidden": "true", text: b.glyph }), " " + b.text);
const link = (href, text) => h("a", { href, text });
// Repaints in place: the nodes that did not change are kept, so a refresh does
// not take the focus, caret, open dropdown or text selection from the person
// (see dom.js). Only for regions that are rebuilt whole from state; a page
// change, which keeps nothing, uses `mount`.
function replace(el, ...kids) { patch(el, ...kids); }

// ---- API ----
const API_TIMEOUT_MS = 8000;
// A PVE host that does not answer is waited for, and its queue before that.
const LOGIN_TIMEOUT_MS = 25000;
class Unauthorized extends Error {}
async function api(path, opts = {}) {
  const method = opts.method || "GET";
  const headers = { Accept: "application/json" };
  if (method !== "GET") headers["X-Concord-Request"] = "1";
  if (opts.body) headers["Content-Type"] = "application/json";
  // Without a deadline a connection that hangs, rather than fails, would leave
  // the last picture on screen looking live.
  const current = sessions.start();
  const signal = AbortSignal.timeout(opts.timeout || API_TIMEOUT_MS);
  const r = await fetch(path, { method, headers, body: opts.body, credentials: "same-origin", cache: "no-store", signal });
  if (r.status === 401 && !opts.allow401) { if (current()) signedOut(); throw new Unauthorized(); }
  return r;
}
async function json(r) { try { return await r.json(); } catch { return null; } }

function signedOut() {
  sessions.end();
  inflight = false; S.notice = null;
  S.user = null;
  S.view = null;
  // The next login may be another user or a restarted controller: the old
  // picture must not be repainted as if it were current.
  S.estate = null; S.guest = null; S.fetchedAt = null;
  S.oci = null; S.ociGuest = null; S.job = null; S.plan = null; S.adopt = null; S.appliances = null; again = false;
  S.waiting = false; S.fetchOk = true; S.error = null;
  renderShell();
}

// ---- refresh ----
let inflight = false;
let again = false;
// Bumped when an action or job ends: a guest fetched before that (including by
// a refresh already in flight) may show a state that is gone.
let ociGen = 0;
// `force` asks for another round when one is already running, so an answer
// that started before the change cannot be the last word.
async function refresh(force) {
  if (!S.user) return;
  if (inflight) { if (force) again = true; return; }
  inflight = true;
  const current = sessions.start();
  try {
    const r = await api("/api/v1/estate");
    const body = await json(r);
    if (!current()) return;
    const o = estateOutcome(r.status, body);
    S.waiting = o.kind === "starting";
    S.fetchOk = o.kind !== "failed";
    S.error = o.error || null;
    if (o.kind === "starting") S.estate = null;
    if (o.kind === "ok") { S.estate = body; S.fetchedAt = now(); }
    await refreshGuest(current);
    await refreshOci(current);
    await refreshPressure(current);
    await refreshAppliances(current);
  } catch (e) {
    if (e instanceof Unauthorized || !current()) return;
    S.waiting = false;
    S.fetchOk = false;
    S.error = "no answer from the controller";
  } finally {
    // A later sign-in's refresh is not this one's to unmark.
    if (current()) inflight = false;
  }
  if (current()) paint();
  if (again && current()) { again = false; refresh(); }
}

// An action or job just ended: mark what is shown as old and fetch again.
function changed() {
  ociGen++;
  if (S.ociGuest) S.ociGuest = { ...S.ociGuest, stale: true };
  refresh(true);
}

async function refreshGuest(current) {
  const { path } = parseHash(location.hash);
  if (path[0] !== "guests" || path.length < 3) { S.guest = null; return; }
  const key = path[1] + "/" + path[2];
  try {
    const r = await api(`/api/v1/guests/${encodeURIComponent(path[1])}/${encodeURIComponent(path[2])}`);
    const body = await json(r);
    if (!current()) return;
    S.guest = { key, ...guestResult(r.status, body) };
  } catch (e) {
    if (e instanceof Unauthorized || !current()) throw e;
    // Drop the old detail: the view falls back to the fresh estate copy and
    // says the detail could not be loaded, rather than showing it as current.
    S.guest = { key, ...guestResult(0, null) };
  }
}

// Pressure history has its own endpoint; a failure there is shown in that
// section only. The last good answer is kept while a refresh fails, with the
// error beside it, so it never looks current.
async function refreshPressure(current) {
  const { path } = parseHash(location.hash);
  if (path[0] !== "hosts" || !path[1]) { S.pressure = null; return; }
  const host = path[1], window_ = S.pressureWindow;
  let o;
  try {
    const r = await api(`/api/v1/hosts/${encodeURIComponent(host)}/pressure?window=${window_}`);
    o = pressureOutcome(r.status, await json(r));
  } catch (e) {
    if (e instanceof Unauthorized) throw e;
    o = { kind: "failed", error: "no answer from the controller" };
  }
  if (!current()) return;
  const same = S.pressure && S.pressure.host === host && S.pressure.window === window_;
  S.pressure = { host, window: window_, data: o.kind === "ok" ? o.data : (same ? S.pressure.data : null), error: o.kind === "ok" ? null : o.error };
}

// The node cards of the appliance hosts have their own endpoint, asked for on the hosts pages
// only; a failure there is shown in the cards and never makes the estate look unreachable. The
// last good answer is kept while a refresh fails, with the error beside it, so it never looks
// current.
async function refreshAppliances(current) {
  const { path } = parseHash(location.hash);
  if (path[0] !== "hosts") { S.appliances = null; return; }
  let o;
  try {
    const r = await api(APPLIANCES_PATH);
    o = appliancesResult(r.status, await json(r));
  } catch (e) {
    if (e instanceof Unauthorized) throw e;
    o = { data: null, error: "no answer from the controller" };
  }
  if (!current()) return;
  S.appliances = { data: o.data || (S.appliances && S.appliances.data) || null, error: o.error };
}

// The updates pages have their own endpoints; a failure there is shown on
// those pages only and never makes the estate look unreachable.
async function refreshOci(current) {
  const { path } = parseHash(location.hash);
  if (path[0] !== "updates") { S.oci = null; S.ociGuest = null; return; }
  const get = async (url) => {
    try {
      const r = await api(url);
      const body = await json(r);
      return r.ok && body ? { data: body, error: null } : { data: null, error: ociOutcome(r.status, body).error };
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      return { data: null, error: "no answer from the controller" };
    }
  };
  const gen = ociGen;
  const list = await get("/api/v1/oci");
  if (!current()) return;
  S.oci = list;
  if (path.length >= 3) {
    const key = path[1] + "/" + path[2];
    const d = await get(`/api/v1/oci/${encodeURIComponent(path[1])}/${encodeURIComponent(path[2])}`);
    if (!current()) return;
    S.ociGuest = { key, ...d, stale: gen !== ociGen };
    const g = d.data;
    // An "unknown" job is not re-tracked from here: its own end fires this refresh, which would loop. trackJob schedules its retry with a backoff.
    if (g && g.job && (!S.job || S.job.key !== key || S.job.id !== String(g.job))) trackJob(key, String(g.job), "job");
  } else S.ociGuest = null;
}

// ---- shell ----
let els = {};

// The mark, drawn inline so app.css can colour it from the theme.
function logo() {
  return svgEl("svg", { class: "logo", width: 22, height: 22, viewBox: "0 0 32 32", "aria-hidden": "true" },
    svgEl("rect", { class: "ground", width: 32, height: 32, rx: 7 }),
    svgEl("path", { class: "glyph", d: "M21.5 10.5a8 8 0 1 0 0 11" }));
}

// Theme and mode, saved by theme.js. A page that never loaded it (blocked, or a test) has no picker.
// The selects follow a change made in another tab; the previous picker's subscription goes with its page.
let dropThemeWatch = () => {};
function themePicker() {
  dropThemeWatch();
  dropThemeWatch = () => {};
  const T = window.ConcordTheme;
  if (!T) return null;
  const cur = T.current();
  const field = (label, list, chosen, key) => {
    const sel = h("select", { onchange: (e) => T.set({ [key]: e.target.value }) },
      list.map((o) => h("option", { value: o.id, text: o.name, selected: o.id === chosen })));
    return { sel, el: h("label", {}, h("span", { text: label }), sel) };
  };
  const theme = field("Theme", T.THEMES, cur.theme, "theme");
  const mode = field("Mode", T.MODES, cur.mode, "mode");
  dropThemeWatch = T.subscribe((c) => { theme.sel.value = c.theme; mode.sel.value = c.mode; });
  return h("div", { class: "themepick" }, theme.el, mode.el);
}
function renderShell() {
  els = {};
  if (!S.user) { renderLogin(); return; }
  els.banner = h("div", { id: "banner", role: "status" });
  els.updated = h("span", { class: "updated" });
  els.main = h("main", { id: "main", tabindex: "-1" });
  els.nav = h("nav", { "aria-label": "Sections" },
    ["overview:Overview:#/", "hosts:Hosts:#/hosts", "guests:Guests:#/guests", "updates:Updates:#/updates"].map((s) => {
      const [id, label, href] = s.split(":");
      return h("a", { href, "data-nav": id, text: label });
    }));
  mount(root,
    h("header", { class: "top" },
      h("div", { class: "brand" }, logo(), h("span", { text: "Concord" })),
      els.nav,
      h("div", { class: "who" },
        els.updated,
        h("span", { class: "role", title: "Signed in as " + S.user.user }, S.user.user + " · " + S.user.role),
        themePicker(),
        h("button", { type: "button", class: "quiet", text: "Sign out", onclick: signOut }))),
    els.banner, els.main);
  route(true);
  refresh();
}

function renderLogin() {
  const err = h("p", { class: "err", role: "alert" });
  const user = h("input", { id: "u", name: "username", autocomplete: "username", required: true, autofocus: true });
  const pw = h("input", { id: "p", name: "password", type: "password", autocomplete: "current-password", required: true });
  const btn = h("button", { type: "submit", text: "Sign in" });
  const submit = async (e) => {
    e.preventDefault();
    btn.disabled = true; err.textContent = "";
    try {
      const o = await postSession({ username: user.value, password: pw.value });
      if (o.kind === "in") { pw.value = ""; await loadSession(); return; }
      if (o.kind === "tfa") { pw.value = ""; renderTfa(o); return; }
      err.textContent = o.error;
    } catch { err.textContent = "Cannot reach the Concord controller."; }
    pw.value = ""; btn.disabled = false;
  };
  const form = h("form", { class: "login card", onsubmit: submit },
    h("h1", { text: "Concord" }),
    h("p", { class: "muted", text: "Sign in to the estate console." }),
    h("label", { for: "u", text: "Username" }), user,
    h("label", { for: "p", text: "Password" }), pw,
    err, btn,
    h("p", { class: "muted small", text: "A Concord user, or root@host for a tracked Proxmox VE host, with that host's root password (if enabled)." }));
  mount(root, h("main", { class: "login-wrap", id: "main" }, form, themePicker()));
  user.focus();
}

async function postSession(body) {
  const r = await api("/api/v1/session", { method: "POST", allow401: true, timeout: LOGIN_TIMEOUT_MS, body: JSON.stringify(body) });
  return loginOutcome(r.status, r.status === 204 ? null : await json(r));
}

// The challenge lives here only, and is good for one answer.
function renderTfa({ challenge, kinds }) {
  const label = { totp: "Code from your authenticator", recovery: "Recovery key" };
  const err = h("p", { class: "err", role: "alert" });
  const kind = h("select", { id: "k" }, kinds.map((k) => h("option", { value: k, text: label[k] })));
  const code = h("input", { id: "c", name: "code", autocomplete: "one-time-code", required: true });
  const codeLabel = h("label", { for: "c" });
  const btn = h("button", { type: "submit", text: "Continue" });
  const again = h("button", { type: "button", class: "quiet", text: "Start over", onclick: renderLogin });
  const show = () => { codeLabel.textContent = label[kind.value]; code.inputMode = kind.value === "totp" ? "numeric" : "text"; code.value = ""; };
  kind.addEventListener("change", show);
  const submit = async (e) => {
    e.preventDefault();
    const tfa = tfaAnswer(kind.value, code.value);
    if (!tfa) { err.textContent = "That does not look like a " + (kind.value === "totp" ? "code." : "recovery key."); return; }
    btn.disabled = true; again.disabled = true; err.textContent = "";
    let why;
    try {
      const o = await postSession({ challenge, tfa });
      if (o.kind === "in") { code.value = ""; await loadSession(); return; }
      why = o.error === "Wrong username or password." || !o.error ? "Second factor refused." : o.error;
    } catch { why = "Cannot reach the Concord controller."; }
    renderLogin();
    const el = root.querySelector(".err"); if (el) el.textContent = why + " Sign in again.";
  };
  mount(root, h("main", { class: "login-wrap", id: "main" }, h("form", { class: "login card", onsubmit: submit },
    h("h1", { text: "Concord" }),
    h("p", { class: "muted", text: "This account has a second factor." }),
    kinds.length > 1 ? [h("label", { for: "k", text: "Kind" }), kind] : null,
    codeLabel, code, err, btn, again), themePicker()));
  show();
  code.focus();
}

async function loadSession() {
  try {
    const r = await api("/api/v1/session", { allow401: true });
    if (r.ok) { const b = await json(r); if (b && b.user) { S.user = { user: String(b.user), role: String(b.role) }; renderShell(); return; } }
    S.user = null; renderShell();
  } catch {
    S.user = null; renderShell();
    const e = root.querySelector(".err"); if (e) e.textContent = "Cannot reach the Concord controller.";
  }
}

async function signOut() {
  let status = 0;
  try { status = (await api("/api/v1/session", { method: "DELETE", allow401: true })).status; } catch { /* reported below */ }
  if (signOutOutcome(status) === "failed") {
    // The session cookie is still live; showing the login page would lie.
    S.notice = "You are still signed in" + (status ? " (HTTP " + status + ")" : " (no answer from the controller)") + ". Try again.";
    paint();
    return;
  }
  signedOut();
}

// ---- status strip, banner, staleness ----
function paint() {
  if (!S.user || !els.main) return;
  const t = now();
  const fr = S.estate ? freshness({ fetchOk: S.fetchOk, takenAt: S.estate.taken_at, nowSecs: t, waiting: S.waiting }) : (S.fetchOk ? "live" : "unreachable");
  const notes = [];
  if (S.notice) notes.push(h("div", { class: "banner bad" }, h("strong", { text: "✕ Sign-out failed. " }), S.notice));
  if (fr === "unreachable") {
    notes.push(h("div", { class: "banner bad" }, h("strong", { text: "✕ Controller unreachable. " }),
      S.error + ". ", S.estate ? "The data below is from " + fmtAgo(S.fetchedAt, t) + " and is not current." : "Nothing to show yet."));
  } else if (fr === "old") {
    notes.push(h("div", { class: "banner bad" }, h("strong", { text: "▲ Inventory is old. " }),
      "The controller answers, but its last cycle finished " + fmtAgo(S.estate.taken_at, t) + ". What follows may not reflect the estate."));
  }
  if (S.waiting) notes.push(h("div", { class: "banner warn" }, h("strong", { text: "○ Starting up. " }), "The controller has not finished its first inventory cycle yet."));
  replace(els.banner, notes);
  els.main.classList.toggle("is-stale", fr !== "live");
  if (S.view) S.view.update();
  // A panel whose repaint waits on a text selection shows older data than the
  // time here: say so, so it never passes for current.
  const updated = (S.fetchedAt ? "Updated " + fmtAgo(S.fetchedAt, t) : "Not updated yet") + (paused() ? " · paused while text is selected" : "");
  if (els.updated.textContent !== updated) els.updated.textContent = updated;
  els.updated.className = "updated" + (fr !== "live" ? " bad" : "");
}
setInterval(() => { if (S.user && !document.hidden) paint(); }, 1000);
setInterval(() => { if (!document.hidden) refresh(); }, REFRESH_MS);
// A repaint that skipped what the person was using is made good once they let go.
onSettled(() => { if (S.user && !document.hidden) paint(); });
document.addEventListener("visibilitychange", () => { if (!document.hidden) { refresh(); if (S.job && S.job.resume) S.job.resume(); } });

// ---- routing ----
window.addEventListener("hashchange", () => route(false));
function route(first) {
  if (!S.user || !els.main) return;
  const { path, query } = parseHash(location.hash);
  const [a, b, c] = path;
  let view;
  let nav = "overview";
  if (!a) view = overviewView();
  else if (a === "hosts" && !b) { nav = "hosts"; view = hostsView(); }
  else if (a === "hosts") { nav = "hosts"; view = hostView(b); }
  else if (a === "updates" && b && c) { nav = "updates"; view = ociGuestView(b, c); S.ociGuest = null; }
  else if (a === "updates") { nav = "updates"; view = ociView(); }
  else if (a === "guests" && b && c) { nav = "guests"; view = guestView(b, c); S.guest = null; }
  else if (a === "guests") { nav = "guests"; view = guestsView(query); }
  else view = notFoundView();
  // A job is followed only while its guest's page is open.
  if (S.job && !(a === "updates" && b && c && S.job.key === b + "/" + c)) stopJob();
  for (const l of els.nav.querySelectorAll("a")) {
    if (l.dataset.nav === nav) l.setAttribute("aria-current", "page"); else l.removeAttribute("aria-current");
  }
  S.view = view;
  mount(els.main, view.el);
  document.title = view.title + " · Concord";
  if (!first) { window.scrollTo(0, 0); els.main.focus({ preventScroll: true }); }
  paint();
  if ((a === "guests" || a === "updates") && b && c) refresh();
  else if (a === "hosts") refresh();
  else if (a === "updates") refresh();
}

function waitingView(what) {
  if (S.waiting) return h("p", { class: "empty", text: "Waiting for the first inventory cycle." });
  return h("p", { class: "empty", text: S.error ? "No data yet: " + S.error + "." : "Loading " + what + "…" });
}

// ---- overview ----
function overviewView() {
  const box = h("div");
  return { title: "Overview", el: h("div", {}, h("h1", { text: "Overview" }), box), update() {
    const e = S.estate;
    if (!e) { replace(box, waitingView("the estate")); return; }
    const t = now();
    const rows = guestRows(e);
    const hostCounts = { ok: 0, degraded: 0, unreachable: 0, pending: 0 };
    for (const x of e.hosts) hostCounts[hostBadge({ ...x, stale_guests: x.guests.filter((g) => g.stale).length }).text]++;
    const gc = countBy(rows, "status");
    const items = attention(e, t);
    replace(box,
      h("section", { class: "card attn", "aria-labelledby": "attn-h" },
        h("h2", { id: "attn-h", text: items.length ? "Needs attention (" + items.length + ")" : "Needs attention" }),
        items.length ? h("ul", { class: "attn-list" }, items.map((it) =>
          h("li", { "data-key": it.href + " " + it.text, class: it.level }, h("span", { class: "badge " + it.level }, h("span", { "aria-hidden": "true", text: it.level === "bad" ? "✕" : "▲" }), it.level === "bad" ? " problem" : " warning"),
            " ", link(it.href, it.text), h("div", { class: "why", text: it.why }))))
          : h("p", { class: "ok" }, h("span", { "aria-hidden": "true", text: "● " }), "Nothing needs attention.")),
      h("div", { class: "grid" },
        h("section", { class: "card" }, h("h2", { text: "Hosts" }),
          h("p", { class: "big", text: String(e.hosts.length) }),
          h("ul", { class: "tally" },
            ["ok", "degraded", "unreachable", "pending"].filter((k) => k === "ok" || hostCounts[k] > 0).map((k) =>
              h("li", {}, badge(hostBadge({ status: k === "degraded" ? "ok" : k, stale_guests: k === "degraded" ? 1 : 0 })), h("span", { class: "n", text: String(hostCounts[k]) })))),
          link("#/hosts", "All hosts")),
        h("section", { class: "card" }, h("h2", { text: "Guests" }),
          h("p", { class: "big", text: String(rows.length) }),
          h("ul", { class: "tally" }, Object.keys(gc).sort().map((k) =>
            h("li", {}, badge(guestBadge({ status: k })), h("span", { class: "n", text: String(gc[k]) })))),
          link("#/guests", "All guests")),
        h("section", { class: "card" }, h("h2", { text: "VMID conflicts" }),
          h("p", { class: "big", text: String(e.conflicts.length) }),
          e.conflicts.length ? h("ul", {}, e.conflicts.map((c) => h("li", {}, link("#/guests?q=" + c.vmid, "VMID " + c.vmid), " on " + c.hosts.join(", "))))
            : h("p", { class: "muted", text: "Every VMID is unique across the estate." }))),
      h("p", { class: "muted small", text: "Inventory cycle " + e.cycle + ", finished " + fmtAgo(e.taken_at, t) + "." }));
  } };
}

// ---- hosts ----
// One node card per appliance host, kept between repaints (a card keeps its own nodes, so a
// button being pressed is not rebuilt under the cursor). `name` is the host's name.
const applianceCards = new Map();
function applianceCard(name) {
  let c = applianceCards.get(name);
  if (!c) {
    c = createApplianceCard({
      h, replace, api, json, user: () => S.user, now, confirm: (t) => window.confirm(t),
      refresh: (force) => refresh(force),
    }, name);
    applianceCards.set(name, c);
  }
  return c;
}
// Gives the card its host's entry of the last answer, and why that answer is old if it is.
function paintApplianceCard(name) {
  const a = S.appliances;
  const entry = a && a.data ? a.data.find((x) => x.host === name) : null;
  applianceCard(name).update(entry, a ? a.error : null);
  return applianceCard(name);
}

function hostsView() {
  const box = h("div"), cards = h("div");
  return { title: "Hosts", el: h("div", {}, h("h1", { text: "Hosts" }), box, cards), update() {
    const e = S.estate;
    if (!e) { replace(box, waitingView("hosts")); replace(cards); return; }
    const t = now();
    replace(box, h("div", { class: "tablewrap" }, h("table", { class: "dense" },
      h("thead", {}, h("tr", {}, ["Host", "Kind", "Status", "Arch", "PVE", "Guests", "Last good poll", "Detail"].map((x) => h("th", { scope: "col", text: x })))),
      h("tbody", {}, e.hosts.map((x) => {
        const stale = x.guests.filter((g) => g.stale).length;
        const b = hostBadge({ ...x, stale_guests: stale });
        return h("tr", { "data-key": x.name },
          h("th", { scope: "row" }, link("#/hosts/" + encodeURIComponent(x.name), x.name)),
          h("td", { text: x.kind || "pve" }), h("td", {}, badge(b)), h("td", { text: x.arch || "n/a" }),
          h("td", { text: x.pve_version || "n/a" }),
          h("td", { text: x.guests.length + (stale ? " (" + stale + " stale)" : "") }),
          h("td", { text: fmtAgo(x.last_success ?? undefined, t) }),
          h("td", { class: x.error ? "err" : "muted", text: x.error || "" }));
      })))));
    // The appliances' node cards, under the table they are listed in.
    const apps = e.hosts.filter((x) => x.kind === "appliance");
    replace(cards, apps.length ? h("h2", { text: "Appliances" }) : null, apps.map((x) => paintApplianceCard(x.name).el));
  } };
}

function kv(pairs) {
  return h("dl", { class: "kv" }, pairs.flatMap(([k, v]) => [h("dt", { text: k }), h("dd", {}, v)]));
}

function hostView(name) {
  const box = h("div"), node = h("div");
  const enrol = enrolCard(name);
  return { title: "Host " + name, el: h("div", {}, h("p", { class: "crumb" }, link("#/hosts", "Hosts"), " / ", name), h("h1", { text: name }), box, node, enrol.el), update() {
    enrol.update();
    const e = S.estate;
    if (!e) { replace(box, waitingView("the host")); replace(node); return; }
    const x = e.hosts.find((y) => y.name === name);
    if (!x) { replace(box, h("p", { class: "empty", text: "No host named “" + name + "” in the inventory." })); replace(node); return; }
    // An appliance's node card; a PVE host has none.
    replace(node, x.kind === "appliance" ? paintApplianceCard(name).el : null);
    const t = now();
    const stale = x.guests.filter((g) => g.stale).length;
    replace(box,
      h("section", { class: "card" }, kv([
        ["Status", badge(hostBadge({ ...x, stale_guests: stale }))],
        ["Why", x.error ? h("span", { class: "err", text: x.error }) : "No fault reported"],
        ["Kind", x.kind || "pve"], ["Architecture", x.arch || "n/a"],
        ["PVE node", x.node || "n/a"], ["PVE version", x.pve_version || "n/a"],
        ["Last good poll", fmtAgo(x.last_success ?? undefined, t)],
        ["Guests", x.guests.length + (stale ? ", " + stale + " with stale data" : "")]])),
      x.status === "unreachable" ? h("p", { class: "banner bad" }, "This host did not answer. The guests below are the last known values, not current state.") : null,
      pressureSection(name),
      h("h2", { text: "Guests on " + name }),
      guestTable(x.guests.map((g) => ({ ...g, host: x.name })), null));
  } };
}

function pressureSection(host) {
  const p = S.pressure && S.pressure.host === host ? S.pressure : null;
  const ctx = { window: S.pressureWindow, data: p ? p.data : null, error: p ? p.error : null };
  // The data shown is for the window it was fetched with, which may lag a click.
  if (p && p.data && p.window !== S.pressureWindow) ctx.error = "Loading " + S.pressureWindow + "…";
  const card = pressureCard(h, ctx, (w) => { S.pressureWindow = w; S.pressure = null; refresh(true); paint(); }, when);
  // The last good data stays on screen with its error beside it.
  return p && p.data && p.error ? h("div", {}, h("p", { class: "banner warn" }, "Pressure history could not be refreshed: " + p.error + ". What follows is the last answer."), card) : card;
}

// ---- OCI updates enrolment of one host (GET /api/v1/enrol) ----
// Kept apart from the views above: it has its own fetch and its own state, and
// the code it shows must survive the host view's repaint.
const ENROL_REFRESH_S = 15;
function enrolCard(name) {
  const body = h("div");
  const el = h("section", { class: "card", "aria-labelledby": "enrol-h" }, h("h2", { id: "enrol-h", text: "OCI updates" }), body);
  let fetchedAt = 0, busy = false, data = null, err = null, made = null, makeErr = null;
  async function load() {
    busy = true;
    try {
      const r = await api("/api/v1/enrol");
      const b = await json(r);
      if (r.ok && b && Array.isArray(b.hosts)) { data = b; err = null; } else err = (b && b.error) || "HTTP " + r.status;
    } catch (e) { if (e instanceof Unauthorized) return; err = "no answer from the controller"; }
    finally { busy = false; fetchedAt = now(); }
    render();
  }
  async function makeCode() {
    makeErr = null; made = null; render();
    try {
      const r = await api("/api/v1/enrol/codes", { method: "POST", body: JSON.stringify({ host: name }) });
      const b = await json(r);
      if (r.status === 201 && b && typeof b.code === "string") made = b; else makeErr = (b && b.error) || "HTTP " + r.status;
    } catch (e) { if (e instanceof Unauthorized) return; makeErr = "no answer from the controller"; }
    render(); load();
  }
  function render() {
    const x = data && data.hosts.find((y) => y.host === name);
    if (!x) { replace(body, h("p", { class: err ? "err" : "muted", text: err ? "Cannot read enrolments: " + err : "Loading…" })); return; }
    const e = x.enrolment;
    const from = { config: "the configuration file", enrolled: "enrolment from the host", none: "not set up" }[x.source] || String(x.source);
    const rows = [
      ["Updates", x.updates_enabled ? badge({ cls: "ok", glyph: "●", text: "on" }) : h("span", {}, badge({ cls: "warn", glyph: "▲", text: "off" }), " ", String(x.reason || ""))],
      ["Set up by", from],
    ];
    if (e) {
      rows.push(["Node", String(e.node)], ["Pool", String(e.pool)], ["Scratch VMIDs", e.scratch_vmid_first + "–" + e.scratch_vmid_last],
        ["Storages", "templates " + e.template_storage + ", backups " + e.backup_storage],
        ["Host agent", h("span", { class: "mono", text: String(e.agent_url) + " " + String(e.agent_fingerprint) })],
        ["Enrolled", fmtAgo(e.enrolled_at, now()) + " with a code from " + e.enrolled_by]);
    }
    const admin = S.user && S.user.role === "admin";
    const parts = [kv(rows)];
    if (x.configured_in_file) parts.push(h("p", { class: "muted small", text: "Its [hosts.updates] in the configuration file sets updates up here; an enrolment would be ignored." }));
    else if (admin) {
      parts.push(h("p", {}, h("button", { type: "button", onclick: makeCode }, e ? "Make a code to enrol it again" : "Make an enrolment code")));
      if (makeErr) parts.push(h("p", { class: "err", text: "No code: " + makeErr }));
      if (made) {
        parts.push(h("div", { class: "banner warn" },
          h("p", {}, "One-time code for ", h("strong", { text: name }), ", valid until " + new Date(made.expires_at * 1000).toLocaleTimeString() + ", once:"),
          h("p", { class: "mono", text: String(made.code) }),
          h("p", {}, "On the host, as root, in the release directory (correct the address if the host reaches this server at another one), run, and give the code when asked:"),
          h("p", { class: "mono", text: String(made.command) }),
          h("p", { class: "muted small", text: "Server certificate " + String(made.server_fingerprint || "(plain HTTP: none)") + ". The code is shown here only." })));
      }
    }
    replace(body, parts);
  }
  return { el, update() { if (!busy && now() - fetchedAt >= ENROL_REFRESH_S) load(); } };
}

// ---- guests table ----
function guestTable(rows, sortState) {
  const th = (label, key) => {
    if (!sortState) return h("th", { scope: "col", text: label });
    const on = sortState.key === key;
    return h("th", { scope: "col", "aria-sort": on ? (sortState.dir === "desc" ? "descending" : "ascending") : "none" },
      h("button", { type: "button", class: "sort", onclick: () => sortState.set(key) }, label, on ? (sortState.dir === "desc" ? " ▾" : " ▴") : ""));
  };
  return h("div", { class: "tablewrap" }, h("table", { class: "dense" },
    h("thead", {}, h("tr", {}, [th("VMID", "vmid"), th("Name", "name"), th("Host", "host"), th("Kind", "kind"), th("Status", "status"), th("CPUs", "cpus"), th("Memory", "mem"), th("Uptime", "uptime")])),
    // Keyed by host and VMID (a VMID alone repeats across hosts), so a re-sort
    // moves each row's own nodes and a focused link stays with its guest.
    h("tbody", {}, rows.map((g) => h("tr", { "data-key": g.host + "/" + g.vmid, class: g.stale ? "stale-row" : "" },
      h("td", { class: "num" }, link(guestHref(g.host, g.vmid), String(g.vmid))),
      h("td", {}, g.name || h("span", { class: "muted", text: "(unnamed)" }), g.template ? h("span", { class: "tag", text: "template" }) : null),
      h("td", {}, link("#/hosts/" + encodeURIComponent(g.host), g.host)),
      h("td", { text: g.kind }),
      h("td", {}, badge(guestBadge(g)), g.stale ? h("span", { class: "badge warn" }, h("span", { "aria-hidden": "true", text: "▲" }), " stale") : null),
      h("td", { class: "num", text: g.cpus ?? "n/a" }),
      h("td", { class: "num", text: g.mem !== null && g.mem !== undefined ? fmtBytes(g.mem) : "n/a" }),
      h("td", { class: "num", text: g.status === "running" ? fmtDuration(g.uptime) : "" }))))));
}

function guestsView(initial) {
  const f = { q: initial.q || "", host: initial.host || "", kind: initial.kind || "", status: initial.status || "", sort: initial.sort || "vmid", dir: initial.dir === "desc" ? "desc" : "asc" };
  const sync = () => {
    const q = buildQuery({ q: f.q, host: f.host, kind: f.kind, status: f.status, sort: f.sort === "vmid" ? "" : f.sort, dir: f.dir === "desc" ? "desc" : "" });
    history.replaceState(null, "", "#/guests" + q);
  };
  const q = h("input", { type: "search", id: "gq", value: f.q, placeholder: "VMID, name, host, tag", "aria-label": "Search guests", oninput: (e) => { f.q = e.target.value; sync(); render(); } });
  const mk = (id, label, key) => {
    const sel = h("select", { id, "aria-label": label, onchange: (e) => { f[key] = e.target.value; sync(); render(); } });
    return sel;
  };
  const host = mk("gh", "Host", "host"), kind = mk("gk", "Kind", "kind"), status = mk("gs", "Status", "status");
  const count = h("p", { class: "muted small", "aria-live": "polite" });
  const tableBox = h("div");
  const fill = (sel, label, key, values) => {
    // Rebuilt only when the option set changes, so an open dropdown is not disturbed.
    const sig = values.join("\n") + "|" + f[key];
    if (sel.dataset.sig === sig) return;
    sel.dataset.sig = sig;
    const vals = f[key] && !values.includes(f[key]) ? [...values, f[key]] : values;
    replace(sel, h("option", { value: "", text: "All " + label }), vals.map((v) => h("option", { value: v, text: v })));
    sel.value = f[key];
  };
  const sortState = { get key() { return f.sort; }, get dir() { return f.dir; }, set(key) {
    if (f.sort === key) f.dir = f.dir === "asc" ? "desc" : "asc"; else { f.sort = key; f.dir = "asc"; }
    sync(); render();
  } };
  function render() {
    const e = S.estate;
    if (!e) { replace(tableBox, waitingView("guests")); return; }
    const all = guestRows(e);
    fill(host, "hosts", "host", distinct(all, "host"));
    fill(kind, "kinds", "kind", ["lxc", "qemu"]);
    fill(status, "statuses", "status", distinct(all, "status"));
    const rows = sortGuests(filterGuests(all, f), f.sort, f.dir);
    count.textContent = rows.length + " of " + all.length + " guests";
    replace(tableBox, rows.length ? guestTable(rows, sortState) : h("p", { class: "empty", text: all.length ? "No guest matches these filters." : "The estate has no guests." }));
  }
  const bar = h("div", { class: "filters" },
    h("label", { class: "grow" }, h("span", { text: "Search" }), q),
    h("label", {}, h("span", { text: "Host" }), host), h("label", {}, h("span", { text: "Kind" }), kind), h("label", {}, h("span", { text: "Status" }), status),
    h("button", { type: "button", class: "quiet", text: "Clear", onclick: () => { Object.assign(f, { q: "", host: "", kind: "", status: "" }); q.value = ""; sync(); render(); } }));
  // Placement rules whose guest is gone: shown here, since no guest page is left for them.
  const orphans = createOrphanPanel({ h, replace, api, json, user: () => S.user, fmtAgo: (at) => fmtAgo(at, now()), confirm: (t) => window.confirm(t) });
  return { title: "Guests", el: h("div", {}, h("h1", { text: "Guests" }), bar, count, tableBox, orphans.el), update() { render(); orphans.update(); } };
}

// ---- guest page ----
function guestView(host, vmid) {
  // The panels below keep their own nodes between repaints, so they sit in the
  // page's fixed frame; only `top` and `bottom` are rebuilt around them.
  const top = h("div"), bottom = h("div");
  const key = host + "/" + vmid;
  // Kept across refreshes, so a form being filled in is not rebuilt under the cursor.
  const placement = createPlacementPanel({
    h, replace, api, json, host, vmid,
    user: () => S.user,
    hosts: () => (S.estate ? S.estate.hosts.map((x) => x.name) : []),
  });
  // Only asks when the operator does; a preflight is dozens of reads of two hosts.
  const move = createMovePanel({
    h, replace, api, json, host, vmid,
    hosts: () => (S.estate ? S.estate.hosts.map((x) => x.name) : []),
  });
  const lease = createLeasePanel({ h, replace, api, json, host, vmid, user: () => S.user, now, confirm: (t) => window.confirm(t) });
  // Hidden until the guest is known, so a missing guest shows no Move button.
  const panels = h("div", { hidden: true }, lease.el, placement.el, move.el);
  const frame = h("div", {}, h("p", { class: "crumb" }, link("#/guests", "Guests"), " / ", link("#/hosts/" + encodeURIComponent(host), host), " / " + vmid), top, panels, bottom);
  return { title: "Guest " + vmid, el: frame, update() {
    const d = S.guest && S.guest.key === key ? S.guest : null;
    const fromEstate = S.estate && (S.estate.hosts.find((x) => x.name === host) || { guests: [] }).guests.find((g) => String(g.vmid) === vmid);
    const g = (d && d.data) || fromEstate;
    panels.hidden = !g;
    if (!g) {
      replace(top, d && d.status === 404 ? h("p", { class: "empty", text: "No guest " + vmid + " on host “" + host + "”." }) : waitingView("the guest"));
      replace(bottom);
      return;
    }
    placement.update();
    move.repaint();
    lease.update();
    const t = now();
    const hostObj = S.estate && S.estate.hosts.find((x) => x.name === host);
    const memPct = pct(g.mem, g.maxmem);
    const cfg = g.config ? Object.keys(g.config).sort() : [];
    replace(top,
      h("h1", {}, g.name || "(unnamed)", " ", h("span", { class: "muted", text: "#" + g.vmid })),
      g.stale ? h("p", { class: "banner warn" }, h("strong", { text: "▲ Stale. " }), "The host or node did not answer, so these values are from an earlier poll" + (hostObj && hostObj.status === "unreachable" && hostObj.error ? " (" + hostObj.error + ")" : "") + ".") : null,
      g.detail_error ? h("p", { class: "banner warn" }, h("strong", { text: "▲ Detail unavailable. " }), g.detail_error + ". The list data below is the latest known.") : null,
      d && d.error && !d.data ? h("p", { class: "banner warn" }, "Could not load the detail view: " + d.error + ". Showing the inventory copy.") : null,
      h("div", { class: "grid" },
        h("section", { class: "card" }, h("h2", { text: "Status" }), kv([
          ["State", [badge(guestBadge(g))]], ["Kind", g.kind], ["Host", link("#/hosts/" + encodeURIComponent(host), host)], ["PVE node", g.node],
          ["Uptime", g.status === "running" ? fmtDuration(g.uptime) : "not running"], ["Template", g.template ? "yes" : "no"],
          ["Tags", g.tags && g.tags.length ? g.tags.join(", ") : "none"]])),
        h("section", { class: "card" }, h("h2", { text: "Resources" }), kv([
          ["CPUs", g.cpus ?? "n/a"],
          ["Memory used", g.mem !== null && g.mem !== undefined ? fmtBytes(g.mem) : "n/a"],
          ["Memory limit", g.maxmem !== null && g.maxmem !== undefined ? fmtBytes(g.maxmem) : "n/a"],
          ["Memory use", memPct === null ? "n/a" : [h("meter", { min: 0, max: 100, value: memPct, "aria-label": "Memory use" }), " " + memPct + "%"]]]))));
    replace(bottom,
      h("section", { class: "card" }, h("h2", { text: "Configuration" }),
        g.config ? h("div", {}, g.config_from_agent ? h("p", { class: "muted small", text: "Read by the host agent: Proxmox refuses it to the read-only token." }) : null, h("dl", { class: "kv cfg" }, cfg.flatMap((k) => [h("dt", { class: "mono", text: k }), h("dd", { class: "mono", text: cfgValue(g.config[k]) })])))
          : g.config_restricted ? h("p", { class: "muted", text: "Configuration hidden: Proxmox refuses it to read-only tokens when the container sets environment variables." })
          : h("p", { class: "muted", text: "No configuration was captured for this guest." }),
        g.config_omitted && g.config_omitted.length ? h("div", {}, h("h3", { text: "Withheld on purpose (" + g.config_omitted.length + ")" }),
          h("p", { class: "muted small", text: "These keys can hold secrets and are never sent to the console:" }),
          h("p", { class: "mono", text: g.config_omitted.slice().sort().join(", ") })) : null));
  } };
}
function cfgValue(v) { return typeof v === "string" ? v : JSON.stringify(v); }

// ---- OCI updates ----
const isAdmin = () => !!S.user && S.user.role === "admin";
const guestKey = (g) => g.host + "/" + g.vmid;
const shortD = (d) => h("span", { class: "mono", title: d || "", text: shortDigest(d) });
const when = (secs) => (typeof secs === "number" ? new Date(secs * 1000).toLocaleString() : "never");

function ociBanner(o) {
  return o && o.error ? h("p", { class: "banner bad", role: "alert" }, h("strong", { text: "✕ Updates unavailable. " }), o.error) : null;
}

// Brings a concordctl record file into the server's store (admin only). Kept
// outside the repainted list so the chosen file and the result stay.
function importPanel() {
  if (!isAdmin()) return null;
  const file = h("input", { id: "imf", type: "file", accept: ".json,application/json", "aria-label": "concordctl image record file" });
  const out = h("div", { role: "status", "aria-live": "polite" });
  const go = h("button", { type: "button", text: "Import", onclick: async () => {
    // Disabled before the first await, so a quick second click cannot post the file twice.
    if (go.disabled) return;
    go.disabled = true; file.disabled = true;
    try {
      const f = file.files && file.files[0];
      if (!f) { replace(out, h("p", { class: "err", text: "Choose a record file first." })); return; }
      if (!importFits(f.size)) { replace(out, h("p", { class: "err", role: "alert", text: importTooLarge("That file") })); return; }
      const b = importBody(await f.text());
      if (b.error) { replace(out, h("p", { class: "err", role: "alert", text: b.error })); return; }
      const payload = JSON.stringify(b.body);
      if (!importFits(new TextEncoder().encode(payload).length)) { replace(out, h("p", { class: "err", role: "alert", text: importTooLarge("That file, as sent,") })); return; }
      if (!window.confirm(importConfirmText(f.name, b.body))) return;
      try {
        const r = await api("/api/v1/oci/import", { method: "POST", body: payload, timeout: ACTION_TIMEOUT_MS });
        const o = ociOutcome(r.status, await json(r));
        if (o.kind !== "imported") { replace(out, h("p", { class: "err", role: "alert", text: o.error || "The import was not accepted." })); }
        else {
          replace(out, h("p", {}, "Imported: " + importSummary(o.rows) + ". Existing records are never replaced."),
            h("div", { class: "tablewrap" }, h("table", { class: "dense" },
              h("thead", {}, h("tr", {}, ["Node", "VMID", "Host", "Result", "Detail"].map((x) => h("th", { scope: "col", text: x })))),
              h("tbody", {}, o.rows.map((x) => h("tr", {}, h("td", { text: x.node }), h("td", { text: String(x.vmid) }), h("td", { text: x.host || "" }),
                h("td", {}, badge(x.result === "added" || x.result === "same" ? { cls: "ok", glyph: "●", text: x.result } : { cls: "warn", glyph: "▲", text: String(x.result) })),
                h("td", { class: "why", text: x.detail || "" })))))));
        }
      } catch (e) {
        if (e instanceof Unauthorized) return;
        replace(out, h("p", { class: "err", role: "alert", text: "No answer from the controller; the import may or may not have happened. Check the list before retrying." }));
      }
      changed();
    } finally {
      go.disabled = false; file.disabled = false;
    }
  } });
  return h("section", { class: "card" }, h("h2", { text: "Import records" }),
    h("p", { class: "muted small", text: "Bring in the image records of a concordctl update record file. A guest that already has a record keeps it." }),
    h("div", { class: "filters" }, h("label", { for: "imf", text: "Record file " }), file, go), out);
}

function ociView() {
  const box = h("div");
  return { title: "Updates", el: h("div", {}, h("h1", { text: "Updates" }), box, importPanel()), update() {
    const o = S.oci;
    if (!o) { replace(box, h("p", { class: "empty", text: "Loading updates…" })); return; }
    if (!o.data) { replace(box, ociBanner(o)); return; }
    const t = now();
    const rows = ociRows(o.data);
    replace(box,
      h("h2", { text: "Hosts" }),
      h("div", { class: "tablewrap" }, h("table", { class: "dense" },
        h("thead", {}, h("tr", {}, ["Host", "Updates", "Reason"].map((x) => h("th", { scope: "col", text: x })))),
        h("tbody", {}, (o.data.hosts || []).map((x) => h("tr", { "data-key": x.host },
          h("th", { scope: "row" }, link("#/hosts/" + encodeURIComponent(x.host), x.host)),
          h("td", {}, x.updates_enabled ? badge({ cls: "ok", glyph: "●", text: "enabled" }) : badge({ cls: "warn", glyph: "▲", text: "disabled" })),
          h("td", { class: x.updates_enabled ? "muted" : "", text: x.reason || "" })))))),
      h("h2", { text: "Guests" }),
      rows.length ? h("div", { class: "tablewrap" }, h("table", { class: "dense" },
        h("thead", {}, h("tr", {}, ["Guest", "Host", "Image", "Current", "Latest", "Update", "State", "Last update", "Parked"].map((x) => h("th", { scope: "col", text: x })))),
        h("tbody", {}, rows.map((g) => h("tr", { "data-key": g.host + "/" + g.vmid },
          h("td", {}, link(ociHref(g.host, g.vmid), g.name || "(unnamed)"), " ", h("span", { class: "muted", text: "#" + g.vmid })),
          h("td", { text: g.host }),
          h("td", { class: "mono", text: g.reference || "not adopted" }),
          h("td", {}, shortD(g.platform_digest)),
          h("td", {}, g.latest && g.latest.error ? h("span", { class: "err", text: g.latest.error }) : shortD(g.latest && g.latest.platform_digest)),
          h("td", {}, badge(digestBadge(g))),
          h("td", {}, badge(ociStateBadge(g.state))),
          h("td", { text: lastUpdateText(g.last, t) }),
          h("td", { class: "mono", text: (g.parked || []).join(", ") }))))))
        : h("p", { class: "empty", text: "No guests are known to the updates subsystem." }));
  } };
}

// ---- jobs ----
// One tracked job at a time, followed only while its guest's page is open and
// the tab is visible; its progress lines are shown until the page is left.
function stopJob() { S.job = null; }
// How many times the same job has ended "unknown" in a row, so the retry delay keeps growing across re-tracks.
let unknownRuns = { key: null, id: null, n: 0 };
function trackJob(key, id, action) {
  const job = { key, id, action, state: "running", progress: [], error: null, note: null, resume: null };
  S.job = job;
  const current = sessions.start();
  let timer = null;     // a poll is scheduled
  let polling = false;  // a poll is in the air
  let failures = 0;
  if (unknownRuns.key !== key || unknownRuns.id !== id) unknownRuns = { key, id, n: 0 };
  const live = () => current() && S.job === job;
  const later = (ms) => { timer = setTimeout(step, ms); };
  async function step() {
    timer = null;
    if (!live()) return;
    // Paused while hidden; the visibilitychange handler resumes it.
    if (document.hidden) return;
    polling = true;
    let o;
    try {
      const r = await api("/api/v1/jobs/" + encodeURIComponent(id));
      o = jobOutcome(r.status, await json(r));
    } catch (e) {
      if (e instanceof Unauthorized) return;
      o = { kind: "transient", error: "no answer from the controller" };
    } finally { polling = false; }
    if (!live()) return;
    if (o.jobKind) job.action = o.jobKind;
    if (o.progress) job.progress = o.progress;
    if (o.kind === "transient") {
      // The poll failed, not the job: keep asking, slower each time.
      failures++;
      job.note = "connection trouble (" + o.error + "); still trying";
      later(pollDelay(failures));
    } else if (o.kind === "running") {
      failures = 0; job.note = null;
      later(pollDelay(0));
    } else {
      job.note = null;
      if (o.kind === "error") {
        job.state = "unknown"; job.error = o.error;
        // The guest may still name this job: ask again, but only after a growing delay (capped), and not from the refresh this end fires.
        unknownRuns.n++;
        setTimeout(() => { if (live()) { S.job = null; refresh(true); } }, pollDelay(unknownRuns.n));
      } else {
        unknownRuns = { key: null, id: null, n: 0 }; job.state = o.kind === "done" ? "done" : "failed"; job.error = o.error || null; job.result = o.result || null; }
      S.plan = null;
      changed();
    }
    paint();
  }
  job.resume = () => { if (live() && job.state === "running" && !timer && !polling) step(); };
  step();
}

function jobBox(job) {
  if (!job) return null;
  const b = job.state === "running" ? { cls: "warn", glyph: "◆", text: "running" } : job.state === "done" ? { cls: "ok", glyph: "●", text: "done" }
    : job.state === "unknown" ? { cls: "warn", glyph: "?", text: "state unknown" } : { cls: "bad", glyph: "✕", text: "failed" };
  return h("section", { class: "card", "data-key": "job", "aria-live": "polite" }, h("h2", { text: "Job: " + job.action }),
    h("p", {}, badge(b), h("span", { class: "muted small", text: "job " + job.id }), job.state === "running" && job.note ? h("span", { class: "warn small", text: " " + job.note }) : null),
    job.error ? h("p", { class: "err", role: "alert", text: job.error }) : null,
    job.result ? h("pre", { class: "mono small", text: job.result }) : null,
    job.progress.length ? h("ul", { class: "progress" }, job.progress.map((p) => h("li", {}, h("span", { class: "muted small", text: when(p.at) + " " }), p.msg))) : h("p", { class: "muted small", text: "No progress reported yet." }));
}

// What an adopt recorded, what it replaced, and what the engine warns about.
function adoptNote(a) {
  if (!a) return null;
  return h("section", { class: "card", "data-key": "adopted", "aria-live": "polite" }, h("h2", { text: "Adopted" }),
    h("p", {}, a.recorded ? "Recorded " : "Already recorded as ", h("span", { class: "mono", text: a.reference }), " at ", shortD(a.platform_digest), "."),
    a.replaces ? h("p", {}, "This replaces the earlier record at ", shortD(a.replaces), ".") : null,
    (a.warnings || []).length ? h("div", {}, h("h3", { text: "Warnings" }), h("ul", {}, a.warnings.map((w) => h("li", { class: "warn", text: w })))) : null);
}

function ociGuestView(host, vmid) {
  const box = h("div");
  const key = host + "/" + vmid;
  const chosen = {};
  let sig = "";
  // An action's POST is outstanding: every control is off until it ends.
  let pending = false;
  // What is typed in the action fields (the image reference and digest, and the
  // plan's advanced options) and the last error. Each rebuild makes the fields
  // from these, and the reconciler keeps the live ones in place, so a field
  // being typed in is never moved out of the page (which would take its focus).
  const typed = { ref: "", dig: "", to: "", hours: "", accept: false };
  let errText = "";
  const setErr = (t) => { errText = t; sig = ""; paint(); };
  const field = (key, props) => h("input", { autocomplete: "off", ...props, value: typed[key], oninput: (e) => { typed[key] = e.target.value; } });
  const refField = () => field("ref", { id: "ar", name: "reference", placeholder: "docker.io/library/nginx:1.27", "aria-label": "Image reference" });
  const digField = () => field("dig", { id: "ad", name: "digest", placeholder: "sha256:… (optional)", "aria-label": "Digest (optional)" });

  // Run one action: confirm if it needs one, post, then follow the job it starts.
  async function run(action, g, body) {
    if (pending) return;
    const ask = confirmText(action, g, body);
    if (ask && !window.confirm(ask)) { setErr(""); return; }
    errText = "";
    // Before the first await, so a second click finds the controls off.
    pending = true; sig = ""; paint();
    try {
      // Re-adopt is the adopt route; the server answers `replaces`.
      const route = action === "readopt" ? "adopt" : action;
      // A dry run reads the registry and the host agent; the server allows it up to 290 s.
      const r = await api(`/api/v1/oci/${encodeURIComponent(host)}/${encodeURIComponent(vmid)}/${route}`, { method: "POST", body: body ? JSON.stringify(body) : undefined, timeout: action === "plan" ? 300000 : ACTION_TIMEOUT_MS });
      const o = ociOutcome(r.status, await json(r));
      if (o.kind === "job") { trackJob(key, o.job, action); }
      else if (o.kind === "plan") { S.plan = { key: planKey(g), ok: o.ok, refusals: o.refusals, steps: o.steps, opts: body || null }; }
      else if (o.kind === "adopted") { S.plan = null; S.adopt = { key, ...o }; }
      else if (o.kind === "guest") {
        // binds answers with the Guest: show it now instead of waiting for the next poll.
        S.plan = null;
        if (S.ociGuest && S.ociGuest.key === key && S.ociGuest.data) S.ociGuest = { ...S.ociGuest, data: { ...o.guest, history: S.ociGuest.data.history } };
      }
      else if (o.kind === "ok") { S.plan = null; }
      else {
        errText = o.error;
        if (o.kind === "busy" && o.job && (!S.job || S.job.key !== key || S.job.id !== o.job)) trackJob(key, o.job, "job");
      }
    } catch (e) {
      if (e instanceof Unauthorized) return;
      errText = "No answer from the controller; the action may or may not have started. Check the state before retrying.";
    } finally { pending = false; }
    sig = ""; changed(); paint();
  }

  function binds(g, admin) {
    if (!(g.binds || []).length) return h("p", { class: "muted", text: "This guest has no bind mounts." });
    const pending = unclassifiedBinds(g);
    const sel = (b) => {
      // The handler runs on the live select (dom.js), not on `s`: read e.target.
      const s = h("select", { "aria-label": "Class for " + b.mp, disabled: !admin, title: admin ? "" : "Read-only users cannot change this.", onchange: (e) => { chosen[b.mp] = e.target.value; sig = ""; paint(); } },
        h("option", { value: "", text: "choose…" }), h("option", { value: "config", selected: chosen[b.mp] === "config", text: "config (backed up with the guest)" }),
        h("option", { value: "bulk", selected: chosen[b.mp] === "bulk", text: "bulk (large data, not copied)" }));
      return s;
    };
    const body = bindsBody(g, chosen);
    return h("div", {},
      pending.length ? h("p", { class: "banner warn" }, h("strong", { text: "▲ " + pending.length + " bind mount" + (pending.length === 1 ? "" : "s") + " not classified. " }),
        "Choose config or bulk for each before an update can be planned. This is asked once and remembered.") : h("p", { class: "ok" }, h("span", { "aria-hidden": "true", text: "● " }), "Every bind mount is classified."),
      h("div", { class: "tablewrap" }, h("table", { class: "dense" },
        h("thead", {}, h("tr", {}, ["Mount", "Path", "Class"].map((x) => h("th", { scope: "col", text: x })))),
        h("tbody", {}, g.binds.map((b) => h("tr", { "data-key": b.mp }, h("th", { scope: "row", class: "mono", text: b.mp }),
          h("td", { class: "mono", text: b.path + (b.read_only ? " (read-only)" : "") }),
          h("td", {}, b.class === "unclassified" ? sel(b) : badge({ cls: "muted", glyph: "●", text: b.class }))))))),
      pending.length ? h("p", {}, h("button", { type: "button", text: "Save classification", disabled: !admin || !body, title: !admin ? "Read-only users cannot change this." : body ? "" : "Choose a class for every unclassified bind.",
        onclick: () => run("binds", g, body).then(() => { for (const k of Object.keys(chosen)) delete chosen[k]; }) })) : null);
  }

  function actions(g) {
    const planOk = !!S.plan && S.plan.key === planKey(g) && S.plan.ok;
    const busy = !!S.job && S.job.key === key && S.job.state === "running";
    const p = S.plan && S.plan.key === planKey(g) ? S.plan : null;
    const acts = Object.fromEntries(ociActions(g, { admin: isAdmin(), planOk, busy, stale: !!(S.ociGuest && S.ociGuest.stale), pending }).map((a) => [a.id, a]));
    const btn = (id, label, onclick, quiet, domId) => h("button", { type: "button", id: domId, class: quiet ? "quiet" : "", text: label, disabled: !acts[id].enabled, title: acts[id].why, onclick });
    // Adopting swaps the Adopt form for the "Re-adopt as" fields. The blocks
    // here, like the page's sections (one comes and goes above this one), are
    // keyed so none is taken for another, and the fields keep their ids across
    // the swap, as Re-adopt takes the Adopt button's once that is gone, so the
    // focus passes from the form that goes to what replaces it (dom.js,
    // passFocus).
    return h("div", {},
      g.state === "unmanaged" ? h("form", { class: "filters", "data-key": "adopt", onsubmit: (e) => {
        e.preventDefault();
        const b = adoptBody(typed.ref, typed.dig);
        if (!b) { setErr("Enter an image reference with no spaces."); return; }
        run("adopt", g, b);
      } },
        h("label", { class: "grow" }, h("span", { text: "Image reference" }), refField()),
        h("label", { class: "grow" }, h("span", { text: "Digest (optional)" }), digField()),
        h("button", { type: "submit", id: "aa", text: "Adopt", disabled: !acts.adopt.enabled, title: acts.adopt.why })) : null,
      g.state !== "unmanaged" && isAdmin() ? h("div", { class: "filters", "data-key": "readopt" },
        h("label", { class: "grow" }, h("span", { text: "Re-adopt as: image reference" }), refField()),
        h("label", { class: "grow" }, h("span", { text: "Digest (optional)" }), digField())) : null,
      h("div", { class: "filters", "data-key": "bar" },
        btn("check", "Check now", () => run("check", g), true),
        btn("plan", "Plan update", () => {
          const o = planOptions({ to: typed.to, hours: typed.hours, accept: typed.accept });
          if (o.error) { setErr(o.error); return; }
          run("plan", g, o.body);
        }, true),
        btn("update", "Update…", () => run("update", g, S.plan && S.plan.opts)),
        btn("readopt", "Re-adopt…", () => {
          const b = adoptBody(typed.ref, typed.dig);
          if (!b) { setErr("Enter the image reference to re-adopt as, with no spaces."); return; }
          run("readopt", g, b);
        }, true, g.state === "unmanaged" ? null : "aa"),
        btn("commit", "Commit…", () => run("commit", g)),
        btn("rollback", "Roll back…", () => run("rollback", g), true),
        btn("recover", "Recover…", () => run("recover", g), true),
        btn("discard-parked", "Discard parked…", () => run("discard-parked", g), true)),
      h("details", {}, h("summary", { text: "Advanced options for the plan" }),
        h("p", { class: "muted small", text: "The update uses the options of the plan that passed. Changing one means planning again." }),
        h("label", { for: "ato", text: "Follow this reference instead " }),
        field("to", { id: "ato", name: "to", placeholder: "follow another reference, e.g. docker.io/library/nginx:1.28", "aria-label": "Follow this image reference instead" }),
        h("label", { for: "ahr", text: "Reuse a backup at most this many hours old " }),
        field("hours", { id: "ahr", name: "reuse_backup_hours", type: "number", min: "1", step: "1", placeholder: "hours, blank = take a new backup", "aria-label": "Reuse a backup at most this many hours old" }),
        // Offered only once a plan says the image's defaults are what stands in the way.
        h("label", { hidden: !(typed.accept || (p && wantsImageDefaults(p.refusals))) },
          h("input", { id: "aac", name: "accept_image_defaults", type: "checkbox", checked: typed.accept, onchange: (e) => { typed.accept = e.target.checked; sig = ""; paint(); } }),
          " Take the new image's entrypoint and environment as they are (the old image's config could not be fetched)")),
      isAdmin() ? null : h("p", { class: "muted small", text: "You are signed in read-only: the actions are disabled." }),
      h("p", { class: "err", role: "alert", text: errText }));
  }

  function plan(g) {
    const p = S.plan && S.plan.key === planKey(g) ? S.plan : null;
    if (!p) return h("p", { class: "muted small", text: "No current plan. Update stays disabled until a plan passes." });
    return h("div", {},
      h("p", {}, badge(p.ok ? { cls: "ok", glyph: "●", text: "plan passes" } : { cls: "bad", glyph: "✕", text: "plan refused" })),
      p.refusals.length ? h("div", {}, h("h3", { text: "Refusals" }), h("ul", {}, p.refusals.map((x) => h("li", { class: "err", text: x }))),
        wantsImageDefaults(p.refusals) ? h("p", { class: "muted small", text: "To go on anyway, tick \"Take the new image's entrypoint and environment as they are\" under Advanced options, then plan again." }) : null) : null,
      p.steps.length ? h("div", {}, h("h3", { text: "Steps" }), h("ol", {}, p.steps.map((x) => h("li", { text: x })))) : null);
  }

  return { title: "Updates " + vmid, el: h("div", {}, h("p", { class: "crumb" }, link("#/updates", "Updates"), " / " + host + " / " + vmid), box), update() {
    const d = S.ociGuest && S.ociGuest.key === key ? S.ociGuest : null;
    if (!d) { replace(box, h("p", { class: "empty", text: "Loading…" })); return; }
    if (!d.data) { replace(box, ociBanner({ error: d.error })); return; }
    const g = d.data;
    // Rebuilt only when something shown changes, so typing and open menus survive the 1 s repaint.
    const next = JSON.stringify([g, S.job && S.job.key === key ? S.job : null, S.plan, S.adopt && S.adopt.key === key ? S.adopt : null, isAdmin(), pending, !!d.stale, Math.floor(now() / 30), Object.keys(chosen).map((k) => k + chosen[k])]);
    if (next === sig) return;
    sig = next;
    const t = now();
    const hostInfo = S.oci && S.oci.data && (S.oci.data.hosts || []).find((x) => x.host === host);
    replace(box,
      h("h1", {}, g.name || "(unnamed)", " ", h("span", { class: "muted", text: "#" + g.vmid })),
      hostInfo && !hostInfo.updates_enabled ? h("p", { class: "banner warn" }, h("strong", { text: "▲ Updates are disabled on " + host + ". " }), hostInfo.reason || "") : null,
      g.lease ? h("p", { class: "banner warn" }, h("strong", { text: "◆ Busy. " }), leaseText(g.lease, t)) : null,
      adoptNote(S.adopt && S.adopt.key === key ? S.adopt : null),
      h("div", { class: "grid" },
        h("section", { class: "card" }, h("h2", { text: "Image" }), kv([
          ["State", badge(ociStateBadge(g.state))], ["Update", badge(digestBadge(g))],
          ["Reference", g.reference ? h("span", { class: "mono", text: g.reference }) : "not adopted"],
          ["Current", shortD(g.platform_digest)],
          ["Latest", g.latest ? (g.latest.error ? h("span", { class: "err", text: g.latest.error }) : [shortD(g.latest.platform_digest), " checked " + when(g.latest.checked_at)]) : "not checked"],
          ["Recorded", g.recorded_at ? when(g.recorded_at) : "n/a"]])),
        h("section", { class: "card" }, h("h2", { text: "Last update" }), kv([
          ["Result", lastUpdateText(g.last, t)], ["When", g.last ? when(g.last.at) : "never"],
          ["Backup", g.last && g.last.backup ? h("span", { class: "mono", text: g.last.backup }) : "none"],
          ["Parked volumes", (g.parked || []).length ? h("span", { class: "mono", text: g.parked.join(", ") }) : "none"]]))),
      h("section", { class: "card", "data-key": "actions" }, h("h2", { text: "Actions" }), actions(g)),
      h("section", { class: "card", "data-key": "plan" }, h("h2", { text: "Plan" }), plan(g)),
      jobBox(S.job && S.job.key === key ? S.job : null),
      h("section", { class: "card", "data-key": "binds" }, h("h2", { text: "Bind mounts" }), binds(g, isAdmin())),
      h("section", { class: "card", "data-key": "history" }, h("h2", { text: "History" }),
        (g.history || []).length ? h("div", { class: "tablewrap" }, h("table", { class: "dense" },
          h("thead", {}, h("tr", {}, ["When", "Kind", "Result", "Detail"].map((x) => h("th", { scope: "col", text: x })))),
          h("tbody", {}, g.history.map((e) => h("tr", {}, h("td", { text: when(e.at) }), h("td", { text: e.kind }),
            h("td", {}, badge(e.result === "ok" ? { cls: "ok", glyph: "●", text: "ok" } : { cls: "bad", glyph: "✕", text: String(e.result) })),
            h("td", { class: "why", text: e.detail || "" })))))) : h("p", { class: "muted", text: "No history yet." })));
  } };
}

function notFoundView() {
  return { title: "Not found", el: h("div", {}, h("h1", { text: "Not found" }), h("p", {}, "That page does not exist. ", link("#/", "Back to the overview"), ".")), update() {} };
}

loadSession();
