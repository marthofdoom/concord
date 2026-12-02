// The node card of an appliance host (the SG-1100 board and its kin): which image runs, what
// the board has in memory and in its pools, and the alerts its state calls for, with the Ack
// that clears the ones an admin has seen. The answers are the server's
// (`/api/v1/appliances`, `/api/v1/hosts/{host}/appliance`); `concordctl appliance` prints the
// same facts in the same words. Same rule as app.js: every byte from the server reaches the
// page as text, never as markup.
//
// The top half is pure, so `node --test` can exercise it; the card factory at the end takes the
// page's helpers instead of reaching for globals. Rows of a list carry a `data-key` (a pool's
// guid, an alert's kind and id, a slot's name), never an index, so a repaint keeps the focus on
// the row the person is in even when the list changes under it.

import { fmtAgo, fmtBytes } from "./logic.js";

export const APPLIANCES_PATH = "/api/v1/appliances";

export function ackPath(host) {
  return `/api/v1/hosts/${encodeURIComponent(host)}/appliance/ack`;
}

// A failure carries no data, so an earlier answer cannot stand in for it.
export function appliancesResult(status, body) {
  if (status >= 200 && status < 300 && body && Array.isArray(body.appliances)) return { data: body.appliances, error: null };
  const why = body && typeof body.error === "string" ? body.error : status ? "HTTP " + status : "no answer from the controller";
  return { data: null, error: why };
}

// What the Ack answered, in words: only a 2xx that says so is a success.
export function ackOutcome(status, body) {
  if (status >= 200 && status < 300 && body && body.acknowledged === true) {
    return { ok: true, text: "Acknowledged. The board clears every acknowledgeable alert together; the card shows it at the next poll." };
  }
  const why = body && typeof body.error === "string" ? body.error : status ? "HTTP " + status : "no answer from the controller";
  return { ok: false, text: "Not acknowledged: " + why + (/[.!?]$/.test(why) ? "" : ".") };
}

// The words of the card: the same on the console and in `concordctl appliance`.
export const LABELS = {
  board: "Board", image: "Image", health: "Health", memory: "Memory", arc: "ARC", zram: "zram",
  temps: "Temperatures", pools: "Pools", alerts: "Alerts",
};
export const TEMPS_TEXT = "not available through the API (the board's own status page shows them)";
export const NO_ALERTS = "No alerts.";

// Glyph and word, so a level never relies on colour alone.
export function levelBadge(level) {
  if (level === "critical") return { cls: "bad", glyph: "✕", text: "critical" };
  if (level === "alert") return { cls: "bad", glyph: "✕", text: "alert" };
  if (level === "warning") return { cls: "warn", glyph: "▲", text: "warning" };
  return { cls: "muted", glyph: "○", text: String(level) };
}

export function stateBadge(state) {
  return state === "ONLINE" ? { cls: "ok", glyph: "●", text: "ONLINE" } : { cls: "bad", glyph: "✕", text: String(state) };
}

export function fmtMbps(n) {
  return typeof n === "number" && isFinite(n) ? n + " Mbit/s" : "not known";
}

export function boardText(b) {
  return [b.model, b.soc, b.arch, b.cpus + " CPU" + (b.cpus === 1 ? "" : "s"), fmtBytes(b.ram_bytes) + " RAM"].filter(Boolean).join(", ");
}

// "A: 1.0.1, installed 2h ago (booted, confirmed)".
export function slotText(s, nowSecs) {
  const flags = [s.booted ? "booted" : null, s.active ? "confirmed" : null, s.trial ? "set to try next boot" : null].filter(Boolean);
  const when = typeof s.installed_at === "number" ? ", installed " + fmtAgo(s.installed_at, nowSecs) : "";
  return `${s.slot}: ${s.version || "version not known"}${when}${flags.length ? " (" + flags.join(", ") + ")" : ""}`;
}

// What the boot state says beyond the slots: a trial boot, a trial pending, a state to look at.
export function trialText(i) {
  const parts = [];
  if (i.booted_trial) parts.push("this boot is an unconfirmed trial");
  if (i.trial) parts.push("slot " + i.trial + " is set to be tried on the next boot" + (typeof i.trial_tries_left === "number" ? " (" + i.trial_tries_left + " tries left)" : ""));
  if (i.state && i.state !== "valid") parts.push("boot state " + i.state);
  return parts.length ? parts.join("; ") : "no trial pending";
}

export function healthText(hl) {
  if (hl.healthy && !hl.failing.length) return "healthy";
  const bad = hl.failing.map((c) => c.name + (c.detail ? " (" + c.detail + ")" : ""));
  if (!bad.length) return "not healthy";
  return (hl.healthy ? "healthy, but failing: " : "not healthy: ") + bad.join(", ");
}

export function memoryText(m) {
  return `${fmtBytes(m.os_used)} OS, ${fmtBytes(m.agent_rss)} agent, ${fmtBytes(m.guests_maxmem_sum)} guests (at their maximum), ${fmtBytes(m.unallocated)} unallocated, of ${fmtBytes(m.mem_total)}`;
}

export function arcText(m) {
  return `${fmtBytes(m.arc_size)} in use, limit ${fmtBytes(m.arc_max)}`;
}

export function poolText(p) {
  return `${fmtBytes(p.alloc)} used of ${fmtBytes(p.size)}`;
}

// ---- the card ----

// `entry` is one appliance of the API's list; `ctx` is {admin, busy, notice, now, onAck(alert)}.
export function cardBody(h, entry, ctx) {
  const out = [];
  const badge = (b) => h("span", { class: "badge " + b.cls }, h("span", { "aria-hidden": "true", text: b.glyph }), " " + b.text);
  if (entry.appliance_error) {
    out.push(h("p", { class: "banner warn" }, h("strong", { text: "▲ Not current. " }),
      "The board's card could not be read in the last poll: " + entry.appliance_error + "." + (entry.card ? " What follows is the last card read." : "")));
  } else if (entry.status !== "ok" && entry.card) {
    out.push(h("p", { class: "banner warn" }, h("strong", { text: "▲ Not current. " }), "The host did not answer the last poll. What follows is the last card read."));
  }
  const c = entry.card;
  if (!c) {
    out.push(h("p", { class: "muted", text: "No card has been read from this board yet." }));
    return out;
  }
  const kv = (pairs) => h("dl", { class: "kv" }, pairs.flatMap(([k, v]) => [h("dt", { text: k }), h("dd", {}, v)]));

  out.push(h("h3", { text: LABELS.alerts }));
  if (!c.alerts.length) out.push(h("p", { class: "ok" }, h("span", { "aria-hidden": "true", text: "● " }), NO_ALERTS));
  else {
    out.push(h("ul", { class: "attn-list" }, c.alerts.map((a) => h("li", { "data-key": a.kind + "/" + a.id },
      badge(levelBadge(a.level)), " ", a.message, " ", h("span", { class: "muted small mono", text: a.id }),
      a.ackable && ctx.admin ? h("span", {}, " ", h("button", { type: "button", class: "quiet", disabled: ctx.busy, text: "Acknowledge", onclick: () => ctx.onAck(a) })) : null,
      a.ackable && !ctx.admin ? h("span", { class: "muted small", text: " (an admin can acknowledge it)" }) : null))));
  }
  if (ctx.notice) out.push(h("p", { class: ctx.notice.ok ? "ok" : "err", role: "status", text: ctx.notice.text }));

  out.push(h("h3", { text: "Node" }));
  out.push(kv([
    [LABELS.board, boardText(c.board)],
    [LABELS.image, h("ul", { class: "slots" }, c.image.slots.map((s) => h("li", { "data-key": "slot " + s.slot, text: slotText(s, ctx.now) })),
      h("li", { "data-key": "trial", class: "muted", text: trialText(c.image) }))],
    [LABELS.health, healthText(c.health)],
    [LABELS.memory, memoryText(c.memory)],
    [LABELS.arc, arcText(c.memory)],
    [LABELS.zram, fmtBytes(c.memory.zram_bytes)],
    [LABELS.temps, TEMPS_TEXT],
  ]));
  if (c.fenced) out.push(h("p", { class: "banner warn" }, h("strong", { text: "◆ Fenced. " }), "This board is fenced: " + c.fenced.reason + "."));

  out.push(h("h3", { text: LABELS.pools }));
  if (!c.pools.length) out.push(h("p", { class: "muted", text: "No pool is imported." }));
  else {
    out.push(h("div", { class: "tablewrap" }, h("table", { class: "dense" },
      h("thead", {}, h("tr", {}, ["Pool", "State", "Used", "Link speed", "Disks"].map((t) => h("th", { scope: "col", text: t })))),
      h("tbody", {}, c.pools.map((p) => h("tr", { "data-key": p.guid },
        h("th", { scope: "row", text: p.name }),
        h("td", {}, badge(stateBadge(p.state))),
        h("td", { class: "num", text: poolText(p) }),
        h("td", { text: fmtMbps(p.link_mbps) }),
        h("td", {}, h("ul", {}, p.devices.map((d) => h("li", { "data-key": d.name, text: d.name + " " + d.state }))))))))));
  }
  return out;
}

// deps: h, replace, api, json, user() ({role}), now(), confirm(text), refresh(force).
// One card per appliance host; it keeps its own nodes between repaints, so a button being
// pressed is not rebuilt under the cursor.
export function createApplianceCard(deps, host) {
  const { h, replace, api, json } = deps;
  const body = h("div");
  const el = h("section", { class: "card", "data-key": host, "aria-label": "Appliance " + host },
    h("h2", { text: "Appliance" }), body);
  const state = { entry: null, error: null, busy: false, notice: null };

  async function onAck(a) {
    if (state.busy) return;
    if (!deps.confirm(`Acknowledge "${a.message}" on ${host}?\n\nThe board clears every acknowledgeable alert together: an update that was rolled back, and a slot switch it made by itself.`)) return;
    state.busy = true; state.notice = null; paint();
    try {
      const r = await api(ackPath(host), { method: "POST", body: JSON.stringify({ alert: a.id }) });
      state.notice = ackOutcome(r.status, await json(r));
    } catch {
      // Unauthorized has already signed the page out.
      state.notice = ackOutcome(0, null);
    }
    state.busy = false;
    paint();
    deps.refresh(true);
  }

  function paint() {
    if (!state.entry) {
      replace(body, h("p", { class: state.error ? "err" : "muted", text: state.error ? "The appliance card could not be loaded: " + state.error + "." : "Loading…" }));
      return;
    }
    const admin = !!deps.user() && deps.user().role === "admin";
    replace(body,
      state.error ? h("p", { class: "banner warn", text: "The card could not be refreshed: " + state.error + ". What follows is the last answer." }) : null,
      cardBody(h, state.entry, { admin, busy: state.busy, notice: state.notice, now: deps.now(), onAck }));
  }

  return {
    el,
    // Called on each repaint with this host's entry of the last answer (or none) and the
    // reason that answer is old, when it is.
    update(entry, error) {
      state.entry = entry || null;
      state.error = error || null;
      paint();
    },
  };
}
