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
  if (!g.latest) return { cls: "muted", glyph: "○", text: "not checked" };
  if (g.latest.error) return { cls: "bad", glyph: "✕", text: "check failed" };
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
export const OCI_ACTIONS = ["adopt", "check", "plan", "update", "commit", "rollback", "recover", "discard-parked"];

export function ociActions(g, ctx) {
  const adopted = g.state !== "unmanaged";
  const running = g.state === "job-running" || !!ctx.busy;
  const need = (ok, why) => (ok ? null : why);
  const rules = {
    adopt: need(g.state === "unmanaged", "Already adopted."),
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
    // Readers see the same controls; the role reason wins as the one to show.
    if (!ctx.admin) why = "Read-only users cannot change anything; ask an admin.";
    return { id, enabled: !why, why: why || "" };
  });
}

const CONFIRMS = {
  update: (g) => `Update ${g.name || g.vmid}? The guest will restart, and a protected backup is taken first.`,
  commit: () => "Commit the update? This frees the old root and the bind snapshot, so rollback is no longer possible.",
  rollback: (g) => `Roll ${g.name || g.vmid} back to its state before the update? The update is undone and the guest restarts.`,
  recover: (g) => `Recover ${g.name || g.vmid}? This tries to restore the guest after an interrupted update.`,
  "discard-parked": (g) => `Permanently discard the parked volumes (${(g.parked || []).join(", ")})? They cannot be brought back.`,
};
// Text for the confirm dialog, or null for actions that need none.
export function confirmText(action, g) {
  return CONFIRMS[action] ? CONFIRMS[action](g) : null;
}

// What a POST to an OCI action means: 'job' (202), 'plan' (200), 'ok' (other
// 2xx), 'busy' (409), 'denied' (403) or 'failed', always with the API's text.
export function ociOutcome(status, body) {
  const b = body || {};
  const err = typeof b.error === "string" && b.error ? b.error : null;
  if (status === 202 && b.job !== undefined && b.job !== null) return { kind: "job", job: String(b.job) };
  if (status === 200 && Array.isArray(b.steps) && typeof b.ok === "boolean") {
    return { kind: "plan", ok: b.ok, refusals: (b.refusals || []).map(String), steps: b.steps.map(String) };
  }
  if (status >= 200 && status < 300) return { kind: "ok" };
  if (status === 409) return { kind: "busy", error: err || "A job is already running for this guest." };
  if (status === 403) return { kind: "denied", error: err || "Read-only users cannot change anything." };
  return { kind: "failed", error: err || (status ? "HTTP " + status : "no answer from the controller") };
}

// 'running' keeps polling; anything else stops. An unknown state is not
// treated as success.
export function jobOutcome(status, body) {
  if (status < 200 || status >= 300 || !body) {
    return { kind: "error", error: (body && body.error) || (status ? "HTTP " + status : "no answer from the controller") };
  }
  if (body.state === "running") return { kind: "running", progress: body.progress || [] };
  if (body.state === "done") return { kind: "done", progress: body.progress || [], result: body.result ?? null };
  if (body.state === "failed") return { kind: "failed", progress: body.progress || [], error: body.error || "the job failed" };
  return { kind: "error", error: "unexpected job state" };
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
