// Pure helpers: no DOM, no network, so `node --test` can exercise them.

// An inventory cycle older than this, while the controller still answers,
// means the poller has stalled; the view must say so instead of looking live.
export const OLD_AFTER_SECS = 90;

export function fmtBytes(n) {
  if (typeof n !== "number" || !isFinite(n)) return "n/a";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return (i === 0 ? String(n) : n.toFixed(n < 10 ? 2 : 1)) + " " + units[i];
}

export function fmtDuration(secs) {
  if (typeof secs !== "number" || !isFinite(secs) || secs < 0) return "n/a";
  secs = Math.floor(secs);
  const d = Math.floor(secs / 86400), h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60), s = secs % 60;
  if (d) return d + "d " + h + "h";
  if (h) return h + "h " + m + "m";
  if (m) return m + "m " + s + "s";
  return s + "s";
}

export function fmtAgo(unixSecs, nowSecs) {
  if (typeof unixSecs !== "number") return "never";
  return fmtDuration(Math.max(0, nowSecs - unixSecs)) + " ago";
}

export function pct(part, whole) {
  if (typeof part !== "number" || typeof whole !== "number" || whole <= 0) return null;
  return Math.min(100, Math.round((part / whole) * 100));
}

// Glyph + word so status never relies on colour alone.
export function hostBadge(host) {
  if (host.status === "unreachable") return { cls: "bad", glyph: "✕", text: "unreachable" };
  if (host.status === "pending") return { cls: "muted", glyph: "○", text: "pending" };
  if ((host.stale_guests ?? staleCount(host)) > 0) return { cls: "warn", glyph: "▲", text: "degraded" };
  return { cls: "ok", glyph: "●", text: "ok" };
}

function staleCount(host) {
  return (host.guests || []).filter((g) => g.stale).length;
}

export function guestBadge(g) {
  if (g.status === "running") return { cls: "ok", glyph: "▶", text: "running" };
  if (g.status === "stopped") return { cls: "muted", glyph: "■", text: "stopped" };
  return { cls: "warn", glyph: "◆", text: String(g.status) };
}

// Flatten the estate into the rows the guests table shows.
export function guestRows(estate) {
  const rows = [];
  for (const h of estate.hosts || []) {
    for (const g of h.guests || []) rows.push({ ...g, host: h.name, host_status: h.status });
  }
  return rows;
}

export function filterGuests(rows, f) {
  const q = (f.q || "").trim().toLowerCase();
  return rows.filter((g) => {
    if (f.host && g.host !== f.host) return false;
    if (f.kind && g.kind !== f.kind) return false;
    if (f.status && g.status !== f.status) return false;
    if (q) {
      const hay = [String(g.vmid), g.name || "", g.host, (g.tags || []).join(" ")].join("\n").toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

const SORT_KEYS = ["vmid", "name", "host", "kind", "status", "cpus", "mem", "uptime"];
export function isSortKey(k) { return SORT_KEYS.includes(k); }

export function sortGuests(rows, key, dir) {
  if (!isSortKey(key)) key = "vmid";
  const sign = dir === "desc" ? -1 : 1;
  const val = (g) => (key === "name" ? (g.name || "").toLowerCase() : g[key]);
  return rows.slice().sort((a, b) => {
    const x = val(a), y = val(b);
    // Missing values sort last in both directions: unknown is not zero.
    const xn = x === null || x === undefined, yn = y === null || y === undefined;
    if (xn || yn) return xn === yn ? a.vmid - b.vmid : xn ? 1 : -1;
    const c = typeof x === "number" ? x - y : String(x).localeCompare(String(y));
    return c !== 0 ? sign * c : a.vmid - b.vmid;
  });
}

export function distinct(rows, key) {
  return [...new Set(rows.map((r) => r[key]))].sort();
}

export function countBy(rows, key) {
  const out = {};
  for (const r of rows) out[r[key]] = (out[r[key]] || 0) + 1;
  return out;
}

// Things an operator should look at first, worst first, each with a reason.
export function attention(estate, nowSecs) {
  const items = [];
  for (const h of estate.hosts || []) {
    if (h.status === "unreachable") {
      items.push({ level: "bad", text: `Host ${h.name} is unreachable`, why: h.error || "no reason reported", href: `#/hosts/${encodeURIComponent(h.name)}` });
    } else if (h.status === "pending") {
      items.push({ level: "warn", text: `Host ${h.name} has not been polled yet`, why: "waiting for its first poll", href: `#/hosts/${encodeURIComponent(h.name)}` });
    }
    const stale = (h.guests || []).filter((g) => g.stale).length;
    if (stale > 0 && h.status !== "unreachable") {
      items.push({ level: "warn", text: `${stale} guest${stale === 1 ? "" : "s"} on ${h.name} ${stale === 1 ? "has" : "have"} stale data`, why: "the host or node did not answer; values are from an earlier poll", href: `#/guests?host=${encodeURIComponent(h.name)}` });
    }
    for (const g of h.guests || []) {
      if (g.detail_error) {
        items.push({ level: "warn", text: `Guest ${g.vmid} on ${h.name}: detail unavailable`, why: g.detail_error, href: guestHref(h.name, g.vmid) });
      }
    }
  }
  for (const c of estate.conflicts || []) {
    items.push({ level: "bad", text: `VMID ${c.vmid} exists on more than one host`, why: "on " + c.hosts.join(", ") + "; VMIDs are meant to be unique across the estate", href: `#/guests?q=${c.vmid}` });
  }
  const age = nowSecs - estate.taken_at;
  if (age > OLD_AFTER_SECS) {
    items.push({ level: "bad", text: "Inventory is old", why: `last cycle finished ${fmtDuration(age)} ago`, href: "#/" });
  }
  const rank = { bad: 0, warn: 1 };
  return items.map((it, i) => [it, i]).sort((a, b) => rank[a[0].level] - rank[b[0].level] || a[1] - b[1]).map((p) => p[0]);
}

export function guestHref(host, vmid) {
  return `#/guests/${encodeURIComponent(host)}/${vmid}`;
}

// "#/guests?q=a&sort=name" -> { path: ["guests"], query: {q:"a", sort:"name"} }
export function parseHash(hash) {
  let s = (hash || "").replace(/^#/, "");
  const qi = s.indexOf("?");
  const qs = qi >= 0 ? s.slice(qi + 1) : "";
  if (qi >= 0) s = s.slice(0, qi);
  const path = s.split("/").filter(Boolean).map((p) => { try { return decodeURIComponent(p); } catch { return p; } });
  const query = {};
  for (const [k, v] of new URLSearchParams(qs)) query[k] = v;
  return { path, query };
}

export function buildQuery(query) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) if (v) p.set(k, v);
  const s = p.toString();
  return s ? "?" + s : "";
}

// 'live' | 'old' (controller answers but the cycle is old)
// | 'unreachable' (the last fetch failed). Callers never show a frozen view as live.
export function freshness({ fetchOk, takenAt, nowSecs, waiting }) {
  if (!fetchOk) return "unreachable";
  // 503 after data was shown: that data predates a restart.
  if (waiting) return "old";
  if (typeof takenAt === "number" && nowSecs - takenAt > OLD_AFTER_SECS) return "old";
  return "live";
}

// Leave for the login page only when the server confirmed the session is gone
// (204) or never existed (401); anything else means the cookie is still live.
export function signOutOutcome(status) {
  return status === 204 || status === 401 ? "left" : "failed";
}

// Detail fetch result. A failure carries no data, so the view cannot keep
// showing an earlier copy as current.
export function guestResult(status, body) {
  if (status >= 200 && status < 300 && body) return { status, data: body, error: null };
  return { status, data: null, error: (body && body.error) || (status ? "HTTP " + status : "no answer from the controller") };
}

// What an estate answer means. Only the server's own word for it is "starting":
// other 503s are faults.
export function estateOutcome(status, body) {
  if (status === 503 && body && body.code === "starting") return { kind: "starting" };
  if (status >= 200 && status < 300) {
    return body && Array.isArray(body.hosts) ? { kind: "ok" } : { kind: "failed", error: "unexpected response from the controller" };
  }
  const why = body && typeof body.error === "string" ? ": " + body.error : "";
  return { kind: "failed", error: "controller answered HTTP " + status + why };
}

// What a sign-in answer means: 'in', 'tfa' with a challenge, or 'failed'.
export function loginOutcome(status, body) {
  const b = body || {};
  if (status === 204) return { kind: "in" };
  if (status === 401 && typeof b.challenge === "string" && Array.isArray(b.tfa)) {
    const kinds = ["totp", "recovery"].filter((k) => b.tfa.includes(k));
    if (kinds.length) return { kind: "tfa", challenge: b.challenge, kinds };
  }
  const text = {
    host_unreachable: "That host could not be reached, or its certificate is not the pinned one. The password was not checked.",
    tfa_not_supported: "This account's second factor is not supported here. Only TOTP and recovery keys are.",
    users_unusable: "The controller cannot use its users file. See its log.",
  }[b.code];
  if (text) return { kind: "failed", error: text };
  if (status === 401) return { kind: "failed", error: "Wrong username or password." };
  if (status === 429) return { kind: "failed", error: "Too many attempts. Wait a little, then try again." };
  return { kind: "failed", error: "Sign-in failed (HTTP " + status + ")." };
}

// The second factor as the controller takes it, or null if it is not one.
export function tfaAnswer(kind, input) {
  const code = String(input).replace(/\s+/g, "");
  if (kind === "totp") return /^[0-9]{6,8}$/.test(code) ? "totp:" + code : null;
  if (kind === "recovery") return /^[0-9a-zA-Z-]+$/.test(code) ? "recovery:" + code : null;
  return null;
}

// Marks work begun in one sign-in, so that what it brings back after the
// sign-in ended is dropped.
export function epochs() {
  let n = 0;
  return { start() { const mine = n; return () => mine === n; }, end() { n++; } };
}

// ---- OCI updates ----

export const JOB_POLL_MS = 2000;
export const JOB_POLL_MAX_MS = 30000;
// Mirror the server's lib.rs constants (a test reads lib.rs and fails on drift).
// MAX_BODY: the largest request body it accepts, answering 413 beyond it.
export const IMPORT_MAX_BYTES = 64 * 1024;
// REQUEST_TIMEOUT: a request it is still working on after this is answered 408.
// Actions wait a little longer, so a slow success is not reported as lost.
export const SERVER_REQUEST_TIMEOUT_MS = 30000;
export const ACTION_TIMEOUT_MS = SERVER_REQUEST_TIMEOUT_MS + 5000;

// "sha256:abcdef0123456789..." -> "abcdef012345"; the full digest stays in a tooltip.
export function shortDigest(d) {
  if (typeof d !== "string" || !d) return "n/a";
  return d.replace(/^[a-z0-9]+:/i, "").slice(0, 12);
}

// An update is only claimed when the server says so: a missing digest on
// either side is unknown, not "up to date".
export function digestBadge(g) {
  if (g.update_available) return { cls: "warn", glyph: "▲", text: "update available" };
  if (!g.platform_digest) return { cls: "muted", glyph: "○", text: "unknown" };
  // `latest` is null until a check of the followed reference has run (and
  // again after an update to another reference), and may carry no digest.
  if (!g.latest) return { cls: "muted", glyph: "○", text: "not checked" };
  if (g.latest.error) return { cls: "bad", glyph: "✕", text: "check failed" };
  if (!g.latest.platform_digest) return { cls: "muted", glyph: "○", text: "not checked" };
  return { cls: "ok", glyph: "●", text: "current" };
}

const OCI_STATES = {
  unmanaged: { cls: "muted", glyph: "○", text: "not adopted" },
  idle: { cls: "ok", glyph: "●", text: "idle" },
  "job-running": { cls: "warn", glyph: "◆", text: "job running" },
  "awaiting-commit": { cls: "warn", glyph: "▲", text: "awaiting commit" },
  "needs-recover": { cls: "bad", glyph: "✕", text: "needs recovery" },
};
export function ociStateBadge(state) {
  return OCI_STATES[state] || { cls: "warn", glyph: "◆", text: String(state) };
}

export function lastUpdateText(last, nowSecs) {
  if (!last) return "never";
  const what = last.kind || "update";
  return `${what} ${last.result === "ok" ? "succeeded" : "failed"} ${fmtAgo(last.at, nowSecs)}` + (last.backup ? `, backup ${last.backup}` : "");
}

export function unclassifiedBinds(g) {
  return (g.binds || []).filter((b) => b.class === "unclassified");
}

// The body for .../binds: only the choices made, as {"mp1":"config"}.
// Null while any pending choice is missing or not one the server accepts.
export function bindsBody(g, chosen) {
  const out = {};
  for (const b of unclassifiedBinds(g)) {
    const c = chosen[b.mp];
    if (c !== "config" && c !== "bulk") return null;
    out[b.mp] = c;
  }
  return Object.keys(out).length ? out : null;
}

// Per-action rules. `ctx`: {admin, planOk, busy}. Each action says whether it
// is enabled and, if not, why (shown as its tooltip).
export const OCI_ACTIONS = ["adopt", "readopt", "check", "plan", "update", "commit", "rollback", "recover", "discard-parked"];

export function ociActions(g, ctx) {
  const adopted = g.state !== "unmanaged";
  const running = g.state === "job-running" || !!ctx.busy;
  const need = (ok, why) => (ok ? null : why);
  const rules = {
    adopt: need(g.state === "unmanaged", "Already adopted."),
    readopt: need(g.state !== "unmanaged", "Not adopted yet: use Adopt.") || need(g.state === "idle", "Re-adopting needs the guest to be idle."),
    check: need(adopted, "Adopt the guest first."),
    plan: need(adopted && g.state === "idle", adopted ? "A plan needs the guest to be idle." : "Adopt the guest first.")
      || need(unclassifiedBinds(g).length === 0, "Classify every bind mount first."),
    update: need(g.state === "idle", "An update needs the guest to be idle.")
      || need(unclassifiedBinds(g).length === 0, "Classify every bind mount first.")
      || need(ctx.planOk, "Run a plan first; it must pass."),
    commit: need(g.state === "awaiting-commit", "Nothing is awaiting commit."),
    rollback: need(g.state === "awaiting-commit" || g.state === "needs-recover", "Nothing to roll back."),
    recover: need(g.state === "needs-recover", "The guest does not need recovery."),
    "discard-parked": need((g.parked || []).length > 0, "No parked volumes."),
  };
  return OCI_ACTIONS.map((id) => {
    let why = rules[id];
    if (!why && running) why = "A job is already running for this guest.";
    // State fetched before the last action or job ended may no longer be true.
    if (!why && ctx.stale) why = "Refreshing this guest's state…";
    if (!why && ctx.pending) why = "Another action is in progress.";
    // Readers see the same controls; the role reason wins as the one to show.
    if (!ctx.admin) why = "Read-only users cannot change anything; ask an admin.";
    return { id, enabled: !why, why: why || "" };
  });
}

const CONFIRMS = {
  update: (g, body) => `Update ${g.name || g.vmid}${body && body.to ? " to " + body.to : ""}? The guest will restart, and ` +
    (body && body.reuse_backup_hours ? `no new backup is taken: a backup of the guest up to ${body.reuse_backup_hours} h old is relied on.` : "a protected backup is taken first."),
  readopt: (g, body) => `Re-adopt ${g.name || g.vmid} as ${body && body.reference}${body && body.digest ? " at " + body.digest : ""}? ` +
    `This replaces the recorded image${g.reference ? " (" + g.reference + ")" : ""}; updates will follow the new reference from now on.`,
  commit: () => "Commit the update? This frees the old root and the bind snapshot, so rollback is no longer possible.",
  rollback: (g) => `Roll ${g.name || g.vmid} back to its state before the update? The update is undone and the guest restarts.`,
  recover: (g) => `Recover ${g.name || g.vmid}? This tries to restore the guest after an interrupted update.`,
  "discard-parked": (g) => `Permanently discard the parked volumes (${(g.parked || []).join(", ")})? They cannot be brought back.`,
};
// Text for the confirm dialog, or null for actions that need none.
export function confirmText(action, g, body) {
  return CONFIRMS[action] ? CONFIRMS[action](g, body) : null;
}

// The server's 409/503 `code`s, each in words an operator can act on. Codes
// whose server text carries the specifics (which rule, which host) append it.
const OCI_CODES = {
  not_adopted: ["This guest is not adopted yet. Adopt it with an image reference first.", false],
  no_update: ["No update of this guest is in progress or waiting for commit, so there is nothing to commit, roll back or recover.", false],
  update_in_progress: ["An update of this guest is already in progress or waiting for commit. Commit it, roll it back or recover it first.", false],
  updates_disabled: ["Updates are not enabled on this host.", true],
  refused: ["Concord refused this", true],
  config_hidden: ["Proxmox does not show Concord this guest's configuration, so its bind mounts cannot be classified.", false],
  starting: ["The controller is still starting: its first inventory cycle has not finished. Try again in a few seconds.", false],
  busy_elsewhere: ["Something else is working on this guest, so the update was not started", true],
  host_unknown: ["The host has not answered the inventory yet, so the guest's node is not known. Try again shortly.", false],
};

function codedText(code, err) {
  const c = OCI_CODES[code];
  if (!c) return null;
  return c[1] && err ? c[0].replace(/[.:]$/, "") + ": " + err : c[0];
}

// What a POST to an OCI route means. Kinds: 'job' (202), 'plan', 'adopted',
// 'guest' (binds answers with the Guest), 'imported', 'ok' (other 2xx),
// 'busy' (409 busy; `job` is the running job's id when it is a job),
// 'denied' (403) or 'failed' (with `code` when the server gave one). The
// text is always fit to show.
export function ociOutcome(status, body) {
  const b = body && typeof body === "object" ? body : {};
  const err = typeof b.error === "string" && b.error ? b.error : null;
  const code = typeof b.code === "string" ? b.code : null;
  if (status === 202 && b.job !== undefined && b.job !== null) return { kind: "job", job: String(b.job) };
  if (status === 200 && Array.isArray(b.steps) && typeof b.ok === "boolean") {
    return { kind: "plan", ok: b.ok, refusals: (b.refusals || []).map(String), steps: b.steps.map(String) };
  }
  if (status === 200 && Array.isArray(b.imported)) return { kind: "imported", rows: b.imported };
  if (status === 200 && typeof b.recorded === "boolean" && typeof b.reference === "string") {
    return { kind: "adopted", recorded: b.recorded, reference: b.reference, platform_digest: b.platform_digest || null,
      warnings: (b.warnings || []).map(String), replaces: b.replaces || null };
  }
  if (status === 200 && typeof b.vmid === "number" && typeof b.state === "string") return { kind: "guest", guest: b };
  if (status >= 200 && status < 300) return { kind: "ok" };
  if (status === 409 && code === "busy" && b.lease && typeof b.lease === "object") {
    // Another purpose or Concord holds the guest; there is no job of ours to follow.
    const who = b.lease.mine ? "this Concord" : "another Concord";
    return { kind: "busy", code, job: null, error: `This guest is held for ${String(b.lease.purpose)} by ${who} (job ${String(b.lease.job)}). Wait for it to finish, or break the lease on the guest's page if its job is gone.` };
  }
  if (status === 409 && code === "busy") {
    const job = b.job === undefined || b.job === null ? null : String(b.job);
    return { kind: "busy", code, job, error: job
      ? `Another job is already running for this guest (job ${job}); its progress is shown below.`
      : "Another change to this guest is being made right now. Try again in a moment." };
  }
  if (status === 413) return { kind: "failed", code, error: `The server refused the request as too large (its limit is ${IMPORT_MAX_BYTES / 1024} KiB).` };
  if (status === 408) return { kind: "failed", code, error: "The server gave up on the request (it took too long). It may or may not have been carried out; check the guest's state before retrying." };
  if (status === 403) return { kind: "denied", error: err || "Read-only users cannot change anything." };
  const text = codedText(code, err);
  if (text) return { kind: "failed", code, error: text };
  return { kind: "failed", code, error: err || (status ? "HTTP " + status : "no answer from the controller") };
}

// Optional body for plan and update: {to, reuse_backup_hours,
// accept_image_defaults}. Returns {body} (null when nothing is set, so no
// body is sent) or {error}.
export function planOptions({ to, hours, accept }) {
  const body = {};
  const t = String(to || "").trim();
  if (t) { if (/\s/.test(t)) return { error: "The image to follow must not contain spaces." }; body.to = t; }
  const h = String(hours === undefined || hours === null ? "" : hours).trim();
  if (h) {
    if (!/^[0-9]+$/.test(h) || Number(h) < 1) return { error: "Reuse a backup of at most this many hours old: a whole number of hours, 1 or more." };
    body.reuse_backup_hours = Number(h);
  }
  if (accept) body.accept_image_defaults = true;
  return { body: Object.keys(body).length ? body : null };
}

// The engine refuses, and says it can be overridden, when it cannot fetch
// the old image's config; only then is accept_image_defaults offered.
export function wantsImageDefaults(refusals) {
  return (refusals || []).some((r) => /image'?s? defaults/i.test(String(r)));
}

// A concordctl record file ({version: 1, guests: {"node/vmid": ...}}) as
// text, for POST /api/v1/oci/import. {body} or {error}.
export function importBody(text) {
  let v;
  try { v = JSON.parse(String(text)); } catch { return { error: "That is not JSON." }; }
  if (!v || typeof v !== "object" || v.version !== 1 || !v.guests || typeof v.guests !== "object" || Array.isArray(v.guests)) {
    return { error: "That is not a Concord image record file (it needs \"version\": 1 and \"guests\")." };
  }
  return { body: v };
}

// Import rows: result is added | same | kept | skipped.
export function importSummary(rows) {
  const n = {};
  for (const r of rows || []) n[r.result] = (n[r.result] || 0) + 1;
  const parts = ["added", "same", "kept", "skipped"].filter((k) => n[k]).map((k) => `${n[k]} ${k}`);
  return parts.length ? parts.join(", ") : "nothing in the file";
}

// 'running' keeps polling; 'done' and 'failed' are the job's own end.
// 'transient' (no answer, 408, 429, 5xx, a body that is not JSON) is the
// poll failing, not the job: the caller keeps asking, with backoff. Any other
// answer ('error': 404 and the like, or an unknown state) ends tracking
// without claiming the job failed. `jobKind` is the job's own kind.
export function jobOutcome(status, body) {
  if (!status || status === 408 || status === 429 || status >= 500) {
    return { kind: "transient", error: status ? "HTTP " + status : "no answer from the controller" };
  }
  if (status < 200 || status >= 300) return { kind: "error", error: (body && body.error) || "HTTP " + status };
  if (!body || typeof body !== "object") return { kind: "transient", error: "the answer was not understood" };
  const jobKind = typeof body.kind === "string" ? body.kind : null;
  if (body.state === "running") return { kind: "running", progress: body.progress || [], jobKind };
  if (body.state === "done") return { kind: "done", progress: body.progress || [], result: body.result ?? null, jobKind };
  if (body.state === "failed") return { kind: "failed", progress: body.progress || [], error: body.error || "the job failed", jobKind };
  return { kind: "error", error: "unexpected job state" };
}

// Delay before the next poll after `failures` polls in a row went wrong.
export function pollDelay(failures) {
  return failures <= 0 ? JOB_POLL_MS : Math.min(JOB_POLL_MS * 2 ** failures, JOB_POLL_MAX_MS);
}

// A concordctl record file is POSTed whole; the server drops anything over its body limit.
export function importFits(bytes) { return bytes <= IMPORT_MAX_BYTES; }
export function importTooLarge(what) {
  return `${what} is too large to import: the server accepts at most ${IMPORT_MAX_BYTES / 1024} KiB. Split the record file and import the parts.`;
}

// What an import will do, asked before anything is written. The row count is
// the file's; which of them are new is only known to the server.
export function importConfirmText(name, body) {
  const n = body && body.guests ? Object.keys(body.guests).length : 0;
  return `Import ${n} record${n === 1 ? "" : "s"} from ${name || "this file"}? ` +
    `Every guest in it that has no record yet (up to ${n}) will be adopted and become updatable. A guest that already has a record keeps it. This cannot be undone from the console.`;
}

// A plan is good for one guest at one image: any change since invalidates it.
export function planKey(g) {
  return [g.host, g.vmid, g.platform_digest || "", g.latest ? g.latest.platform_digest || "" : "", g.state].join("|");
}

export function ociRows(oci) {
  return (oci.guests || []).slice().sort((a, b) => String(a.host).localeCompare(String(b.host)) || a.vmid - b.vmid);
}

export function adoptBody(reference, digest) {
  const ref = String(reference || "").trim();
  if (!ref || /\s/.test(ref)) return null;
  const d = String(digest || "").trim();
  return { reference: ref, digest: d || null };
}

export function ociHref(host, vmid) {
  return `#/updates/${encodeURIComponent(host)}/${vmid}`;
}
