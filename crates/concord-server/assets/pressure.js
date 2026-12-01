// The host page's pressure section (CON-35): what the sampler recorded about a
// host's load, as text and a small SVG, with no markup built from server
// strings. The pure helpers come first so `node --test` can exercise them
// without a DOM; `pressureCard` builds the elements through the caller's `h`.

export const WINDOWS = ["5m", "30m", "24h"];
export const DEFAULT_WINDOW = "30m";

// The levels' wording is the API's: "spike" is a short burst, which the
// balancer ignores by design, and the page says so.
export function levelBadge(level) {
  if (level === "sustained") return { cls: "bad", glyph: "✕", text: "sustained" };
  if (level === "spike") return { cls: "warn", glyph: "▲", text: "spike" };
  if (level === "quiet") return { cls: "ok", glyph: "✓", text: "quiet" };
  return { cls: "muted", glyph: "○", text: "no data" };
}

export function fmtPct(v) {
  return typeof v === "number" && isFinite(v) ? v.toFixed(1) + "%" : "–";
}

// What a fetch of the pressure endpoint means for the section.
export function pressureOutcome(status, body) {
  if (status === 200 && body && Array.isArray(body.series) && body.stats) return { kind: "ok", data: body };
  if (status === 503 && body && body.code === "pressure_unavailable") return { kind: "unavailable", error: typeof body.error === "string" ? body.error : "Pressure sampling is off." };
  if (status === 503) return { kind: "starting", error: "The controller has not finished its first inventory cycle." };
  if (status === 404) return { kind: "missing", error: "No pressure history for this host." };
  if (status === 401 || status === 403) return { kind: "denied", error: "Not allowed to read pressure history." };
  const why = body && typeof body.error === "string" ? body.error : status ? "HTTP " + status : "no answer from the controller";
  return { kind: "failed", error: why };
}

const RESOURCES = [
  ["cpu", "CPU", "cpu_some", "cpu_full"],
  ["memory", "Memory", "memory_some", "memory_full"],
  ["io", "I/O", "io_some", "io_full"],
];

// One row per resource: the window's figures for `some` and `full`, and the
// verdict, which is judged on fixed windows whatever window is shown.
export function pressureRows(data) {
  const d = (data && data.stats && data.stats.dists) || {};
  const v = (data && data.stats && data.stats.verdicts) || {};
  return RESOURCES.map(([key, label, some, full]) => ({
    key, label,
    some: d[some] || null,
    full: d[full] || null,
    verdict: v[key] || { level: null, short_p90: null, long_p90: null, long_covered: false },
  }));
}

export function commitmentText(c) {
  if (!c) return "unknown";
  const ratio = (r) => (typeof r === "number" ? Math.round(r * 100) + "%" : "unknown");
  const gib = (b) => (typeof b === "number" ? (b / 1073741824).toFixed(1) + " GiB" : "unknown");
  const mem = "memory " + ratio(c.mem_ratio) + " (" + gib(c.committed_mem) + " of " + gib(c.usable_mem) + " usable)";
  const cpu = "vCPUs " + ratio(c.vcpu_ratio) + " (" + (typeof c.vcpus === "number" ? c.vcpus : "unknown") + " on " + (c.threads ?? "unknown") + " threads)";
  return mem + "; " + cpu;
}

// Chart geometry, in viewBox units.
export const CHART = { w: 600, h: 120, left: 34, right: 6, top: 6, bottom: 16 };

// The top of the y axis: the data's peak rounded up to ten, but never under
// 30 so the 25% line is always on the chart.
export function yMax(points) {
  let peak = 0;
  for (const p of points) for (const [, , some, full] of RESOURCES) {
    for (const k of [some, full]) if (typeof p[k] === "number" && isFinite(p[k])) peak = Math.max(peak, p[k]);
  }
  return Math.min(100, Math.max(30, Math.ceil(peak / 10) * 10));
}

// Whether any point has a PSI figure to draw: samples with only memory facts,
// from a host without an agent, are not a chart.
export function hasPressure(points) {
  return points.some((p) => RESOURCES.some(([, , some, full]) => typeof p[some] === "number" || typeof p[full] === "number"));
}

// `points` in time order; a missing value breaks the line rather than being
// drawn as zero. Returns the path data, "" when there is nothing to draw.
export function linePath(points, key, now, windowSecs, top, g = CHART) {
  const pw = g.w - g.left - g.right, ph = g.h - g.top - g.bottom;
  let d = "", pen = false;
  for (const p of points) {
    const v = p[key];
    if (typeof v !== "number" || !isFinite(v) || typeof p.t !== "number") { pen = false; continue; }
    const x = g.left + Math.max(0, Math.min(1, 1 - (now - p.t) / windowSecs)) * pw;
    const y = g.top + (1 - Math.min(v, top) / top) * ph;
    d += (pen ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1) + " ";
    pen = true;
  }
  return d.trim();
}

export function lineY(pct, top, g = CHART) {
  const ph = g.h - g.top - g.bottom;
  return +(g.top + (1 - Math.min(pct, top) / top) * ph).toFixed(1);
}

const NS = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs, text) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, String(v));
  if (text !== undefined) el.textContent = text;
  return el;
}

// Pattern as well as colour: the three lines differ by dash.
const DASH = { cpu: "", memory: "6 3", io: "1.5 3" };

export function pressureChart(data) {
  const g = CHART, pts = data.series, top = yMax(pts);
  const svg = svgEl("svg", { viewBox: `0 0 ${g.w} ${g.h}`, role: "img", class: "pchart" });
  svg.append(svgEl("title", {}, "Pressure stall, percent of time, last " + data.window));
  const x0 = g.left, x1 = g.w - g.right;
  svg.append(svgEl("line", { x1: x0, x2: x1, y1: lineY(0, top), y2: lineY(0, top), class: "axis" }));
  for (const [pct, cls] of [[25, "enter"], [10, "exit"]]) {
    svg.append(svgEl("line", { x1: x0, x2: x1, y1: lineY(pct, top), y2: lineY(pct, top), class: "thr " + cls }));
    svg.append(svgEl("text", { x: x0 - 3, y: lineY(pct, top) + 3, class: "tick", "text-anchor": "end" }, pct + "%"));
  }
  svg.append(svgEl("text", { x: x0 - 3, y: g.top + 8, class: "tick", "text-anchor": "end" }, top + "%"));
  svg.append(svgEl("text", { x: x0, y: g.h - 3, class: "tick" }, "−" + data.window));
  svg.append(svgEl("text", { x: x1, y: g.h - 3, class: "tick", "text-anchor": "end" }, "now"));
  for (const [key, , some] of RESOURCES) {
    const d = linePath(pts, some, data.now, data.window_secs, top);
    if (!d) continue;
    const attrs = { d, class: "ln ln-" + key, fill: "none" };
    if (DASH[key]) attrs["stroke-dasharray"] = DASH[key];
    svg.append(svgEl("path", attrs));
  }
  return svg;
}

// The section. `ctx` is the page's state for this host: {data, error, kind,
// window}; `onWindow(w)` is called when a window button is pressed.
export function pressureCard(h, ctx, onWindow, when) {
  const head = h("div", { class: "filters" },
    h("h2", { text: "Pressure" }),
    ...WINDOWS.map((w) => h("button", {
      class: w === ctx.window ? "" : "quiet", type: "button", text: w,
      "aria-pressed": String(w === ctx.window), onclick: () => onWindow(w),
    })));
  if (!ctx.data) {
    return h("section", { class: "card pressure" }, head,
      h("p", { class: ctx.error ? "err" : "muted", text: ctx.error || "Loading pressure history…" }));
  }
  const data = ctx.data, rows = pressureRows(data);
  const body = [];
  const overall = levelBadge(data.stats.verdicts && data.stats.verdicts.level);
  body.push(h("p", {}, "Overall: ", h("span", { class: "badge " + overall.cls }, h("span", { "aria-hidden": "true", text: overall.glyph }), " " + overall.text),
    h("span", { class: "muted small", text: " judged on the last 5 and 30 minutes; a spike alone changes nothing" })));
  if (hasPressure(data.series)) {
    body.push(pressureChart(data));
    body.push(h("p", { class: "muted small", text: "Solid: CPU. Dashed: memory. Dotted: I/O. Stall “some” in percent of time; dashed rules mark 25% (enter) and 10% (exit)." }));
  } else body.push(h("p", { class: "muted", text: "No pressure samples in this window." }));
  body.push(h("div", { class: "tablewrap" }, h("table", { class: "dense" },
    h("thead", {}, h("tr", {}, ...["Resource", "State", "Some p50", "Some p90", "Some max", "Full p90", "5 min p90", "30 min p90"].map((t) => h("th", { scope: "col", text: t })))),
    h("tbody", {}, ...rows.map((r) => {
      const b = levelBadge(r.verdict.level);
      return h("tr", {},
        h("th", { scope: "row", text: r.label }),
        h("td", {}, h("span", { class: "badge " + b.cls }, h("span", { "aria-hidden": "true", text: b.glyph }), " " + b.text)),
        h("td", { class: "num", text: fmtPct(r.some && r.some.p50) }),
        h("td", { class: "num", text: fmtPct(r.some && r.some.p90) }),
        h("td", { class: "num", text: fmtPct(r.some && r.some.max) }),
        h("td", { class: "num", text: fmtPct(r.full && r.full.p90) }),
        h("td", { class: "num", text: fmtPct(r.verdict.short_p90) }),
        h("td", { class: "num", text: fmtPct(r.verdict.long_p90) + (r.verdict.long_covered ? "" : " (partial)") }));
    })))));
  body.push(h("p", {}, h("strong", { text: "Commitment: " }), commitmentText(data.commitment)));
  if (data.events && data.events.length) {
    body.push(h("h3", { text: "Events, last 24 hours" }));
    body.push(h("ul", {}, ...data.events.slice(-8).map((e) => h("li", {}, h("span", { class: "mono", text: when(e.t) }), "  ", h("strong", { text: e.kind }), "  ", e.detail))));
  }
  for (const n of data.notes || []) body.push(h("p", { class: "muted small", text: n }));
  return h("section", { class: "card pressure" }, head, ...body);
}
