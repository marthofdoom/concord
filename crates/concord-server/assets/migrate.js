// The "Move…" section of the guest page: which other hosts the guest could be
// moved to, and for each one that it could not, every failing check with its
// reason and fix. Read-only: it asks the preflight and changes nothing. Same
// rule as app.js: every byte from the server reaches the page as text, never
// as markup.
//
// The top half is pure, so `node --test` can exercise it; the panel factory
// at the end takes the page's helpers instead of reaching for globals.

export function preflightPath(host, vmid, target) {
  return `/api/v1/guests/${encodeURIComponent(host)}/${encodeURIComponent(vmid)}/migrate/preflight?target=${encodeURIComponent(target)}`;
}

// The other hosts, in the inventory's order.
export function candidates(hosts, host) {
  return (hosts || []).filter((h) => h !== host);
}

// A failure carries no data, so an earlier answer cannot stand in for it.
export function preflightResult(status, body) {
  const ok = status >= 200 && status < 300 && body && typeof body.ok === "boolean" && Array.isArray(body.checks) && body.plan && typeof body.plan === "object";
  if (ok) return { data: body, error: null };
  const why = body && typeof body.error === "string" ? body.error : status ? "HTTP " + status : "no answer from the controller";
  return { data: null, error: why };
}

const RANK = { fail: 0, warn: 1, pass: 2 };

function count(report, status) {
  return report.checks.filter((c) => c.status === status).length;
}

// Glyph + word, never colour alone.
export function verdictView(report) {
  const fails = count(report, "fail");
  const warns = count(report, "warn");
  if (!report.ok) return { cls: "bad", glyph: "✕", text: "Cannot move (" + fails + " failed check" + (fails === 1 ? "" : "s") + ")" };
  if (warns) return { cls: "warn", glyph: "▲", text: "Can move, with " + warns + " warning" + (warns === 1 ? "" : "s") };
  return { cls: "ok", glyph: "●", text: "Can move" };
}

// What is wrong or worth knowing: failures first, then warnings. A passing
// check is not listed.
export function problems(report) {
  return report.checks
    .filter((c) => c.status === "fail" || c.status === "warn")
    .map((c) => ({
      status: c.status,
      glyph: c.status === "fail" ? "✕" : "▲",
      cls: c.status === "fail" ? "bad" : "warn",
      name: String(c.name),
      reason: String(c.reason),
      fix: typeof c.fix === "string" ? c.fix : "",
    }))
    .sort((a, b) => RANK[a.status] - RANK[b.status]);
}

// How it would run, as short label/value lines.
export function planLines(report) {
  const p = report.plan || {};
  const out = [];
  if (p.mode) out.push(["How", p.mode + (p.mode_reason ? ": " + p.mode_reason : "")]);
  if (p.storage_param) out.push(["Storage", p.storage_param]);
  if (p.bridge_param) out.push(["Bridges", p.bridge_param]);
  if (p.address && p.address.address) out.push(["Address", p.address.address + (p.address.reason ? " (" + p.address.reason + ")" : "")]);
  return out;
}

// ---- the panel ----

// deps: h, replace, api, json, host, vmid, hosts() (host names in the inventory).
export function createMovePanel(deps) {
  const { h, replace, api, json, host, vmid } = deps;
  const box = h("div");
  // target -> {loading, data, error}
  const state = { results: new Map(), busy: false, opened: false };

  async function check(target) {
    state.results.set(target, { loading: true, data: null, error: null });
    paint();
    try {
      const r = await api(preflightPath(host, vmid, target), { timeout: 120000 });
      const o = preflightResult(r.status, await json(r));
      state.results.set(target, { loading: false, data: o.data, error: o.error });
    } catch (e) {
      // Unauthorized has already signed the page out.
      state.results.set(target, { loading: false, data: null, error: "no answer from the controller" });
    }
    paint();
  }

  // One at a time: each preflight is a few dozen reads of two hosts.
  async function checkAll() {
    if (state.busy) return;
    state.busy = true;
    paint();
    for (const t of candidates(deps.hosts(), host)) await check(t);
    state.busy = false;
    paint();
  }

  function result(target) {
    const r = state.results.get(target);
    if (!r) return h("p", { class: "muted small", text: "Not checked yet." });
    if (r.loading) return h("p", { class: "muted small", text: "Checking…" });
    if (!r.data) return h("p", { class: "banner warn", text: "The check could not run: " + r.error + "." });
    const v = verdictView(r.data);
    const list = problems(r.data);
    const plan = planLines(r.data);
    return h("div", {},
      h("p", {}, h("span", { class: "badge " + v.cls }, h("span", { "aria-hidden": "true", text: v.glyph }), " " + v.text)),
      list.length ? h("ul", { class: "tally" }, list.map((p) => h("li", {},
        h("span", { class: "badge " + p.cls }, h("span", { "aria-hidden": "true", text: p.glyph }), " " + p.name),
        h("span", { text: " " + p.reason }),
        p.fix ? h("span", { class: "muted", text: " Fix: " + p.fix }) : null))) : null,
      plan.length ? h("dl", { class: "kv" }, plan.flatMap(([k, val]) => [h("dt", { text: k }), h("dd", { class: "mono", text: val })])) : null);
  }

  function paint() {
    const targets = candidates(deps.hosts(), host);
    if (!state.opened) {
      replace(box, h("button", { type: "button", text: "Move…", onclick: () => { state.opened = true; paint(); checkAll(); } }));
      return;
    }
    replace(box,
      h("h2", { text: "Move to another host" }),
      h("p", { class: "muted small", text: "A check only reads; nothing is changed. Every failed check says why, and how to fix it where that is possible." }),
      targets.length
        ? h("div", {}, targets.map((t) => h("div", { "data-key": t },
          h("h3", { text: t }),
          result(t),
          h("button", { type: "button", class: "quiet", disabled: state.busy, text: "Check again", onclick: () => check(t) }))))
        : h("p", { class: "muted", text: "There is no other host to move it to." }),
      h("p", {}, h("button", { type: "button", class: "quiet", disabled: state.busy || !targets.length, text: "Check all", onclick: checkAll })));
  }

  paint();
  return { el: h("section", { class: "card", "aria-label": "Move" }, box), repaint: paint };
}
