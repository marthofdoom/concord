// The placement panel of the guest page: where the guest may run, why, and
// (for an admin) the operator's own rules. Same rule as app.js: every byte
// from the server reaches the page as text, never as markup.
//
// The top half is pure, so `node --test` can exercise it; the panel factory
// at the end takes the page's helpers instead of reaching for globals.

export const KINDS = ["prefer", "hard", "anti"];
const MAX_REASON = 500;
// How long an answer is reused by the once-a-second repaint, and how a failed
// read backs off: 5, 10, 20 and 40 s, then every 60 s until one succeeds.
const RELOAD_MS = 5000;
const RETRY_MAX_MS = 60000;
export function reloadDelay(failures) {
  return failures > 0 ? Math.min(RELOAD_MS * 2 ** Math.min(failures - 1, 10), RETRY_MAX_MS) : RELOAD_MS;
}
const GROUP_RE = /^[A-Za-z0-9._-]{1,64}$/;

export function placementPath(host, vmid) {
  return `/api/v1/guests/${encodeURIComponent(host)}/${encodeURIComponent(vmid)}/placement`;
}

// Read-only users see the panel; only an admin edits. The server decides
// again, this only decides what is offered.
export function canEdit(user) {
  return !!user && user.role === "admin";
}

// A failure carries no data, so an earlier copy cannot stand in for it.
export function placementResult(status, body) {
  const ok = status >= 200 && status < 300 && body && Array.isArray(body.rules) && Array.isArray(body.verdicts) && body.profile;
  if (ok) return { data: body, error: null };
  const why = body && typeof body.error === "string" ? body.error : status ? "HTTP " + status : "no answer from the controller";
  return { data: null, error: why };
}

// A PUT's answer: saved, refused because the rules changed under the editor
// (409: the whole page must be re-read), or refused for another reason.
export function saveResult(status, body) {
  if (status === 409) return { data: null, conflict: true, error: "changed by someone else — reload" };
  const o = placementResult(status, body);
  return { data: o.data, conflict: false, error: o.error };
}

// Glyph + word, never colour alone.
export function profileView(view) {
  const p = view.profile || {};
  if (p.kind === "hardware_tied") {
    return {
      cls: "warn", glyph: "◆", text: "Hardware-tied",
      note: "It cannot move to another host, and waits for its host if that is lost.",
      reasons: (p.reasons || []).map((r) => ({ key: String(r.key), reason: String(r.reason) })),
    };
  }
  if (p.kind === "unknown") {
    return {
      cls: "warn", glyph: "?", text: "Unknown",
      note: "Concord cannot see everything that may tie it to its host, so it is not moved automatically; an operator's preflight reads its configuration first.",
      reasons: (p.reasons || []).map((r) => ({ key: String(r.key), reason: String(r.reason) })),
    };
  }
  return { cls: "ok", glyph: "●", text: "Floating", note: "Nothing ties it to a host.", reasons: [] };
}

export function verdictView(v) {
  // The host it runs on: whether it may stay, never "may it run there".
  if (v.current === true) {
    if (v.verdict === "deny") return { cls: "bad", glyph: "✕", text: "running here, not allowed", detail: v.reason || "" };
    const rank = v.verdict === "prefer" ? ", preferred #" + ((v.rank ?? 0) + 1) : v.not_preferred ? ", not preferred" : "";
    return { cls: "ok", glyph: "●", text: "running here" + rank, detail: "" };
  }
  if (v.verdict === "deny") return { cls: "bad", glyph: "✕", text: "no", detail: v.reason || "" };
  if (v.verdict === "prefer") return { cls: "ok", glyph: "★", text: "preferred #" + ((v.rank ?? 0) + 1), detail: "" };
  return { cls: v.not_preferred ? "muted" : "ok", glyph: v.not_preferred ? "○" : "●", text: v.not_preferred ? "allowed, not preferred" : "allowed", detail: "" };
}

export function ruleView(r) {
  const what = r.kind === "anti" ? "group " + (r.group || "?") : (r.hosts || []).join(" > ");
  let why = r.reason || "";
  if (r.source === "auto" && r.evidence) why = (why ? why + " " : "") + "(" + r.evidence + ")";
  if (r.recovery_override) why = (why ? why + " " : "") + "(may be restored elsewhere)";
  return { source: r.source === "auto" ? "detected" : "operator", kind: r.kind, what, why, removable: r.source === "user" };
}

// Why the configuration's ties could not be looked for, when the profile's own
// reasons do not already say it. The server words it, once, for every surface.
export function configNote(view) {
  return typeof view.config_note === "string" && view.config_note ? view.config_note : null;
}

// Where the configuration was read, when not from Proxmox's API.
export function configSource(view) {
  return view.config_source === "host_agent"
    ? "Its configuration was read by the host agent, because Proxmox refuses it to Concord's read-only token."
    : null;
}

export function recoveryView(view) {
  const r = view.recovery || {};
  if (r.action === "restart_elsewhere") {
    const first = (r.prefer_first || []).length ? "; " + r.prefer_first.join(", ") + " first" : "";
    return { cls: "ok", text: "Restarts on another host at once" + first + "." };
  }
  if (r.action === "wait_for_host") {
    return { cls: "warn", text: "Waits for " + (r.host || "its host") + " to return" + ((r.reasons || []).length ? " (" + r.reasons.join(", ") + ")" : "") + "." };
  }
  if (r.action === "decide_from_backup") {
    return { cls: "warn", text: "Check the backup's configuration before restoring it" + ((r.reasons || []).length ? " (not seen: " + r.reasons.map((k) => (k === "config" ? "its configuration" : k)).join(", ") + ")" : "") + ": what ties it to " + (r.host || "its host") + " is not known." };
  }
  if (r.action === "blocked") {
    return { cls: "warn", text: "Held by its pin" + (r.reason ? " (" + r.reason + ")" : "") + ": it is not restored elsewhere unless the pin allows it." };
  }
  return { cls: "muted", text: "Unknown." };
}

// The operator's rules, in the form the PUT takes them back.
export function userRules(view) {
  return (view.rules || []).filter((r) => r.source === "user").map((r) => {
    const o = { kind: r.kind, reason: r.reason || "" };
    if (r.kind === "anti") o.group = r.group;
    else o.hosts = (r.hosts || []).slice();
    if (r.recovery_override) o.recovery_override = true;
    return o;
  });
}

// A new rule replaces the one of its kind; an anti rule, the one of its group.
export function withRule(rules, rule) {
  return rules.filter((r) => r.kind !== rule.kind || (rule.kind === "anti" && r.group !== rule.group)).concat([rule]);
}

export function withoutRule(rules, index) {
  return rules.filter((_, i) => i !== index);
}

export function parseHosts(text) {
  return String(text || "").split(/[\s,>]+/).filter(Boolean);
}

// The form's draft as a rule, or the first thing wrong with it. The server
// checks all of this again; this only saves the round trip.
export function draftToRule(d, known) {
  const reason = String(d.reason || "").trim();
  if (reason.length > MAX_REASON) return { error: "The reason is longer than " + MAX_REASON + " characters." };
  if (!KINDS.includes(d.kind)) return { error: "Choose a kind of rule." };
  if (d.kind === "anti") {
    const group = String(d.group || "").trim();
    if (!GROUP_RE.test(group)) return { error: "A group name is 1 to 64 letters, digits, dots, dashes or underscores." };
    return { rule: { kind: "anti", group, reason } };
  }
  const hosts = d.kind === "hard" ? (d.host ? [d.host] : []) : parseHosts(d.hostsText);
  if (!hosts.length) return { error: d.kind === "hard" ? "Choose the host." : "List at least one host." };
  if (new Set(hosts).size !== hosts.length) return { error: "A host is listed twice." };
  if (hosts.some((h) => !known.includes(h))) return { error: "A host is not one Concord manages." };
  const rule = { kind: d.kind, hosts, reason };
  if (d.kind === "hard" && d.recoveryOverride) rule.recovery_override = true;
  return { rule };
}

// ---- the panel ----

// deps: h, replace, badge-like helpers from app.js, optional `nowMs()` (a
// clock for the reload throttle), `api(path, opts)` (a
// fetch that signs the page out on 401), `json(response)`, `user()` (the
// signed-in {user, role}), `hosts()` (host names in the inventory), host, vmid.
export function createPlacementPanel(deps) {
  const { h, replace, api, json, host, vmid } = deps;
  const clock = deps.nowMs || (() => Date.now());
  const box = h("div");
  const state = { view: null, error: null, busy: false, loading: false, failures: 0, notice: null, draft: { kind: "prefer", hostsText: "", host: "", group: "", reason: "", recoveryOverride: false } };

  async function load() {
    try {
      const r = await api(placementPath(host, vmid));
      const o = placementResult(r.status, await json(r));
      state.view = o.data;
      state.error = o.error;
    } catch (e) {
      // Unauthorized has already signed the page out.
      state.view = null;
      state.error = "no answer from the controller";
    }
    state.failures = state.error ? state.failures + 1 : 0;
  }

  // `version` is the rules_version of the view `rules` was built from, captured
  // with it when the control was painted, not read now: a click on a control
  // painted before a newer answer arrived (a repaint deferred by a selection,
  // say) then quotes the old version and is refused with 409, instead of
  // writing old rules over the new ones.
  async function save(rules, version, done) {
    state.busy = true; state.notice = null; paint();
    try {
      const r = await api(placementPath(host, vmid), { method: "PUT", body: JSON.stringify({ version, rules }) });
      const o = saveResult(r.status, await json(r));
      if (o.data) { state.view = o.data; state.error = null; state.failures = 0; state.loadedAt = clock(); state.notice = { cls: "ok", text: "Saved." }; done && done(); }
      else {
        state.notice = { cls: "bad", text: "Not saved: " + o.error + "." };
        // The rules shown are out of date: show the current ones.
        if (o.conflict) await load();
      }
    } catch (e) {
      state.notice = { cls: "bad", text: "Not saved: no answer from the controller." };
    }
    state.busy = false;
    paint();
  }

  function paint() {
    if (!state.view) {
      replace(box, h("h2", { text: "Placement" }), h("p", { class: state.error ? "banner warn" : "muted", text: state.error ? "Placement could not be loaded: " + state.error + "." : "Loading…" }));
      return;
    }
    const v = state.view;
    const p = profileView(v);
    const rec = recoveryView(v);
    const edit = canEdit(deps.user());
    const rows = v.rules.map(ruleView);
    // The PUT takes the operator's rules back in the order they are listed.
    let nextUser = 0;
    for (const r of rows) r.userIndex = r.removable ? nextUser++ : -1;
    const mine = userRules(v);
    const version = v.rules_version;
    replace(box,
      h("h2", { text: "Placement" }),
      h("p", {}, h("span", { class: "badge " + p.cls }, h("span", { "aria-hidden": "true", text: p.glyph }), " " + p.text), " " + p.note),
      p.reasons.length ? h("ul", { class: "tally" }, p.reasons.map((r) => h("li", {}, h("span", { class: "mono", text: r.key }), h("span", { class: "muted", text: r.reason })))) : null,
      configNote(v) ? h("p", { class: "banner warn", text: configNote(v) }) : null,
      configSource(v) ? h("p", { class: "muted", text: configSource(v) }) : null,
      h("p", { class: rec.cls, text: "If its host is lost: " + rec.text }),
      h("h3", { text: "Rules" }),
      rows.length ? h("div", { class: "tablewrap" }, h("table", { class: "dense" },
        h("thead", {}, h("tr", {}, ["Source", "Kind", "What", "Why", edit ? "" : null].filter((c) => c !== null).map((c) => h("th", { scope: "col", text: c })))),
        // Keyed by the rule, so a focused Remove stays with its own rule when another admin's edit reorders the list.
        h("tbody", {}, rows.map((r) => h("tr", { "data-key": [r.source, r.kind, r.what].join(" ") },
          h("td", { text: r.source }), h("td", { text: r.kind }), h("td", { class: "mono", text: r.what }), h("td", { text: r.why }),
          edit ? h("td", {}, r.removable ? h("button", { type: "button", class: "quiet", disabled: state.busy, text: "Remove", onclick: () => save(withoutRule(mine, r.userIndex), version) }) : null) : null)))))
      : h("p", { class: "muted", text: "No rules." }),
      h("h3", { text: "Each host" }),
      h("div", { class: "tablewrap" }, h("table", { class: "dense" },
        h("thead", {}, h("tr", {}, ["Host", "May it run there", "Why not"].map((c) => h("th", { scope: "col", text: c })))),
        h("tbody", {}, v.verdicts.map((x) => {
          const vv = verdictView(x);
          return h("tr", { "data-key": x.host }, h("th", { scope: "row", text: x.host }),
            h("td", {}, h("span", { class: "badge " + vv.cls }, h("span", { "aria-hidden": "true", text: vv.glyph }), " " + vv.text)),
            h("td", { text: vv.detail }));
        })))),
      state.notice ? h("p", { class: state.notice.cls, role: "status", text: state.notice.text }) : null,
      edit ? form(mine, version) : h("p", { class: "muted small", text: "Read-only: an admin changes the rules." }));
  }

  function form(mine, version) {
    const d = state.draft;
    const known = deps.hosts();
    const kind = h("select", { id: "pl-kind", onchange: (e) => { d.kind = e.target.value; paint(); } },
      KINDS.map((k) => h("option", { value: k, selected: d.kind === k, text: { prefer: "Prefer (soft, in order)", hard: "Hard (one host only)", anti: "Anti-affinity (group)" }[k] })));
    const field = d.kind === "anti"
      ? h("label", {}, h("span", { text: "Group" }), h("input", { type: "text", maxLength: 64, value: d.group, oninput: (e) => { d.group = e.target.value; } }))
      : d.kind === "hard"
        ? h("label", {}, h("span", { text: "Host" }), h("select", { onchange: (e) => { d.host = e.target.value; } },
          [h("option", { value: "", text: "choose…" })].concat(known.map((k) => h("option", { value: k, selected: d.host === k, text: k })))))
        : h("label", { class: "grow" }, h("span", { text: "Hosts, first choice first (comma separated)" }), h("input", { type: "text", value: d.hostsText, oninput: (e) => { d.hostsText = e.target.value; } }));
    const reason = h("label", { class: "grow" }, h("span", { text: "Reason (optional)" }), h("input", { type: "text", maxLength: MAX_REASON, value: d.reason, oninput: (e) => { d.reason = e.target.value; } }));
    const override = d.kind === "hard"
      ? h("label", {}, h("span", { text: "If the host is lost" }), h("span", {}, h("input", { type: "checkbox", checked: d.recoveryOverride, onchange: (e) => { d.recoveryOverride = e.target.checked; } }), " allow restoring elsewhere"))
      : null;
    return h("form", { class: "filters", onsubmit: (e) => {
      e.preventDefault();
      const o = draftToRule(d, known);
      if (o.error) { state.notice = { cls: "bad", text: o.error }; paint(); return null; }
      return save(withRule(mine, o.rule), version, () => { d.hostsText = ""; d.group = ""; d.reason = ""; d.recoveryOverride = false; });
    } },
      h("label", {}, h("span", { text: "Rule" }), kind), field, reason, override,
      h("button", { type: "submit", disabled: state.busy, text: "Set rule" }),
      mine.length ? h("button", { type: "button", class: "quiet", disabled: state.busy, text: "Clear all mine", onclick: () => save([], version) }) : null);
  }

  return {
    el: h("section", { class: "card", "aria-label": "Placement" }, box),
    // Called on every page repaint (each second); the rules are fetched at most
    // every RELOAD_MS, or after reloadDelay() while reads fail. A repaint never
    // takes the form from under the cursor: patching leaves the control that has
    // focus in place, and a panel with text selected in it as it is.
    async update() {
      if (state.busy || state.loading) return;
      if (state.loadedAt && clock() - state.loadedAt < reloadDelay(state.failures)) { paint(); return; }
      state.loading = true;
      try { await load(); } finally { state.loading = false; }
      state.loadedAt = clock();
      paint();
    },
  };
}

// ---- orphaned rules ----

export const ORPHANS_PATH = "/api/v1/placement/orphans";

export function orphansResult(status, body) {
  if (status >= 200 && status < 300 && body && Array.isArray(body.orphans)) return { data: body.orphans, error: null };
  const why = body && typeof body.error === "string" ? body.error : status ? "HTTP " + status : "no answer from the controller";
  return { data: null, error: why };
}

export function orphanPath(o) {
  return `${ORPHANS_PATH}/${encodeURIComponent(o.host)}/${encodeURIComponent(o.vmid)}/${encodeURIComponent(o.orphaned_at)}`;
}

// One row per orphaned set: rules that belong to no guest, shown so they are
// neither lost silently nor given to a new guest with the same id.
export function orphanRow(o) {
  const rules = (o.rules || []).map((r) => (r.kind === "anti" ? "anti " + (r.group || "?") : r.kind + " " + (r.hosts || []).join(" > ")) + (r.recovery_override ? " (restore elsewhere allowed)" : ""));
  return { guest: o.host + "/" + o.vmid, rules: rules.join("; "), since: o.orphaned_at };
}

// What the operator is asked before an orphaned set is deleted for good: the
// guest and every rule, with the ones that bind recovery called out.
export function discardConfirmText(o) {
  const v = orphanRow(o);
  const hard = (o.rules || []).some((r) => r.kind === "hard");
  const override = (o.rules || []).some((r) => r.recovery_override);
  return "Discard the orphaned placement rules of " + v.guest + "?\n\nRules: " + (v.rules || "none") + "."
    + (hard ? "\n\nThis includes a hard pin." : "")
    + (override ? "\n\nThis includes a restore-elsewhere override (recovery_override)." : "")
    + "\n\nNothing can bring them back.";
}

// deps: h, replace, api, json, user(), fmtAgo(epoch) -> text, confirm(text) ->
// bool. Shown only when
// there is something to show.
export function createOrphanPanel(deps) {
  const { h, replace, api, json } = deps;
  const clock = deps.nowMs || (() => Date.now());
  const box = h("div");
  const state = { rows: null, error: null, busy: false, loading: false, failures: 0, notice: null };

  async function load() {
    try {
      const r = await api(ORPHANS_PATH);
      const o = orphansResult(r.status, await json(r));
      state.rows = o.data; state.error = o.error;
    } catch (e) {
      state.rows = null; state.error = "no answer from the controller";
    }
    state.failures = state.error ? state.failures + 1 : 0;
  }

  async function discard(o) {
    if (!deps.confirm(discardConfirmText(o))) return;
    state.busy = true; state.notice = null; paint();
    try {
      const r = await api(orphanPath(o), { method: "DELETE" });
      state.notice = r.status >= 200 && r.status < 300 ? { cls: "ok", text: "Discarded." } : { cls: "bad", text: "Not discarded: HTTP " + r.status + "." };
      await load();
      state.loadedAt = clock();
    } catch (e) {
      state.notice = { cls: "bad", text: "Not discarded: no answer from the controller." };
    }
    state.busy = false;
    paint();
  }

  function paint() {
    if (state.error && !state.rows) { replace(box, h("p", { class: "banner warn", text: "Orphaned placement rules could not be loaded: " + state.error + "." })); return; }
    const rows = state.rows || [];
    if (!rows.length) { replace(box, state.notice ? h("p", { class: state.notice.cls, role: "status", text: state.notice.text }) : null); return; }
    const edit = canEdit(deps.user());
    replace(box,
      h("h2", { text: "Orphaned placement rules" }),
      h("p", { class: "muted small", text: "These rules were made for guests that are gone, or that another guest has replaced under the same host and VMID. They apply to nothing; a new guest does not inherit them." }),
      h("div", { class: "tablewrap" }, h("table", { class: "dense" },
        h("thead", {}, h("tr", {}, ["Guest", "Rules", "Orphaned", edit ? "" : null].filter((c) => c !== null).map((c) => h("th", { scope: "col", text: c })))),
        h("tbody", {}, rows.map((o) => {
          const v = orphanRow(o);
          return h("tr", { "data-key": orphanPath(o) }, h("td", { class: "mono", text: v.guest }), h("td", { text: v.rules }), h("td", { text: deps.fmtAgo(v.since) }),
            edit ? h("td", {}, h("button", { type: "button", class: "quiet", disabled: state.busy, text: "Discard", onclick: () => discard(o) })) : null);
        })))),
      state.notice ? h("p", { class: state.notice.cls, role: "status", text: state.notice.text }) : null);
  }

  return {
    el: h("section", { class: "card", "aria-label": "Orphaned placement rules" }, box),
    // Called on every page repaint (each second); fetched at most every
    // RELOAD_MS, or after reloadDelay() while reads fail.
    async update() {
      if (state.busy || state.loading) return;
      if (state.loadedAt && clock() - state.loadedAt < reloadDelay(state.failures)) { paint(); return; }
      state.loading = true;
      try { await load(); } finally { state.loading = false; }
      state.loadedAt = clock();
      paint();
    },
  };
}
