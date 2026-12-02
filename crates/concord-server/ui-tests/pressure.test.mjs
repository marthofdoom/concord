// The host page's pressure section: the pure helpers, and the real app.js
// rendering the server's own answers (fixtures/pressure/, written by
// `dump_ui_fixtures` in crates/concord-server/tests/pressure.rs).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import * as P from "../assets/pressure.js";
import { all, button, byTag, installDom, makeTimers, settle, text } from "./support/dom-shim.mjs";

const assets = new URL("../assets/", import.meta.url);
const fx = (n) => JSON.parse(readFileSync(new URL(`./fixtures/pressure/${n}.json`, import.meta.url), "utf8"));

// ---- pure helpers ----

test("levels read as a word and a glyph, not only a colour", () => {
  assert.deepEqual(P.levelBadge("sustained"), { cls: "bad", glyph: "✕", text: "sustained" });
  assert.equal(P.levelBadge("spike").text, "spike");
  assert.equal(P.levelBadge("quiet").text, "quiet");
  for (const none of [null, undefined, "other"]) assert.equal(P.levelBadge(none).text, "no data");
});

test("percentages print with one decimal and a missing one as a dash", () => {
  assert.equal(P.fmtPct(12.345), "12.3%");
  assert.equal(P.fmtPct(0), "0.0%");
  for (const v of [null, undefined, NaN, Infinity, "3"]) assert.equal(P.fmtPct(v), "–");
});

test("what a fetch means for the section", () => {
  const ok = fx("host_spike");
  assert.equal(P.pressureOutcome(ok.status, ok.body).kind, "ok");
  const st = fx("starting");
  assert.equal(P.pressureOutcome(st.status, st.body).kind, "starting");
  const off = fx("unavailable");
  const un = P.pressureOutcome(off.status, off.body);
  assert.equal(un.kind, "unavailable");
  assert.match(un.error, /pressure sampling is off: .*samples\.db/);
  const nf = fx("unknown_host");
  assert.equal(P.pressureOutcome(nf.status, nf.body).kind, "missing");
  assert.equal(P.pressureOutcome(403, null).kind, "denied");
  const bad = P.pressureOutcome(500, { error: "the state store failed" });
  assert.deepEqual([bad.kind, bad.error], ["failed", "the state store failed"]);
  assert.match(P.pressureOutcome(0, null).error, /no answer/);
  // A 200 that is not the shape is a failure, not an empty section.
  assert.equal(P.pressureOutcome(200, { nope: 1 }).kind, "failed");
});

test("rows carry the window's figures and the verdicts", () => {
  const f = fx("host_sustained").body;
  const rows = P.pressureRows(f);
  assert.deepEqual(rows.map((r) => r.key), ["cpu", "memory", "io"]);
  assert.equal(rows[0].some.p90, 60);
  assert.equal(rows[0].verdict.level, "sustained");
  assert.equal(rows[1].some, null);
  assert.equal(rows[1].verdict.level, null);
  // An answer with nothing in it still has three rows.
  assert.equal(P.pressureRows({}).length, 3);
});

test("commitment reads as a sentence and tolerates unknowns", () => {
  const t = P.commitmentText({ committed_mem: 12 * 1073741824, usable_mem: 24 * 1073741824, mem_ratio: 0.5, vcpus: 6, threads: 8, vcpu_ratio: 0.75 });
  assert.equal(t, "memory 50% (12.0 GiB of 24.0 GiB usable); vCPUs 75% (6 on 8 threads)");
  const u = P.commitmentText({ committed_mem: 0, usable_mem: null, mem_ratio: null, vcpus: 0, threads: null, vcpu_ratio: null });
  assert.match(u, /memory unknown \(0\.0 GiB of unknown usable\)/);
  assert.match(u, /on unknown threads/);
  assert.equal(P.commitmentText(null), "unknown");
});

test("only samples with a PSI figure make a chart", () => {
  assert.equal(P.hasPressure([]), false);
  assert.equal(P.hasPressure([{ t: 1, cpu_some: null, mem_avail: 5 }]), false);
  assert.equal(P.hasPressure([{ t: 1, cpu_some: null }, { t: 2, io_full: 0 }]), true);
});

test("the y axis always shows the 25% line and never passes 100", () => {
  assert.equal(P.yMax([]), 30);
  assert.equal(P.yMax([{ cpu_some: 12 }]), 30);
  assert.equal(P.yMax([{ cpu_some: 41 }]), 50);
  assert.equal(P.yMax([{ io_full: 99.5 }, { cpu_some: 150 }]), 100);
});

test("a line breaks at a missing value and stays inside the plot", () => {
  const g = P.CHART;
  const pts = [{ t: 100, cpu_some: 10 }, { t: 130, cpu_some: null }, { t: 160, cpu_some: 20 }, { t: 190, cpu_some: 30 }];
  const d = P.linePath(pts, "cpu_some", 190, 90, 30);
  assert.equal(d.split("M").length - 1, 2, d);
  assert.ok(d.includes("L"));
  const nums = d.replace(/[ML]/g, " ").trim().split(/\s+/).map(Number);
  const xs = nums.filter((_, i) => i % 2 === 0), ys = nums.filter((_, i) => i % 2 === 1);
  assert.ok(xs.every((x) => x >= g.left && x <= g.w - g.right), xs.join());
  assert.ok(ys.every((y) => y >= g.top && y <= g.h - g.bottom), ys.join());
  // The newest point is at the right edge, 30 on a 30 axis at the top.
  assert.equal(xs.at(-1), g.w - g.right);
  assert.equal(ys.at(-1), g.top);
  assert.equal(P.linePath([], "cpu_some", 1, 1, 30), "");
  assert.equal(P.linePath([{ t: 1, cpu_some: null }], "cpu_some", 1, 1, 30), "");
  // A value past the axis is clamped, not drawn off the chart.
  assert.equal(P.linePath([{ t: 5, cpu_some: 500 }], "cpu_some", 5, 10, 30).split(" ")[1], String(g.top.toFixed(1)));
});

// ---- the host page ----

async function boot({ role = "readonly", routes = {}, hash = "#/hosts/h1" } = {}) {
  const timers = makeTimers();
  const calls = [];
  const table = {
    "GET /api/v1/session": { status: 200, body: { user: "someone", role } },
    "GET /api/v1/estate": { status: 200, body: { cycle: 1, taken_at: Math.floor(Date.now() / 1000), conflicts: [], hosts: [
      { name: "h1", node: "node1", status: "ok", error: null, pve_version: "9.2", last_success: Math.floor(Date.now() / 1000), guests: [] },
    ] } },
    "GET /api/v1/hosts/h1/pressure?window=30m": fx("host_spike"),
    ...routes,
  };
  const fetchImpl = async (path, opts = {}) => {
    const method = opts.method || "GET";
    calls.push({ method, path });
    let r = table[`${method} ${path}`];
    if (typeof r === "function") r = await r();
    if (!r) r = { status: 404, body: { error: "no fixture for " + method + " " + path } };
    if (r.throws) throw new Error("network");
    return { status: r.status, ok: r.status >= 200 && r.status < 300, json: async () => r.body };
  };
  const dom = installDom({ hash, fetchImpl, timers });
  const dir = mkdtempSync(join(tmpdir(), "concord-ui-"));
  const src = readFileSync(new URL("app.js", assets), "utf8")
    .replace('"/ui/logic.js"', JSON.stringify(new URL("logic.js", assets).href))
    .replace('"/ui/leases.js"', JSON.stringify(new URL("leases.js", assets).href))
    .replace('"/ui/placement.js"', JSON.stringify(new URL("placement.js", assets).href))
    .replace('"/ui/pressure.js"', JSON.stringify(new URL("pressure.js", assets).href))
    .replace('"/ui/dom.js"', JSON.stringify(new URL("dom.js", assets).href))
    .replace('"/ui/migrate.js"', JSON.stringify(new URL("migrate.js", assets).href))
    .replace('"/ui/appliance.js"', JSON.stringify(new URL("appliance.js", assets).href));
  const file = join(dir, "app.js");
  writeFileSync(file, src);
  await import(pathToFileURL(file).href + "?" + Math.random());
  rmSync(dir, { recursive: true });
  await settle();
  return { ...dom, timers, calls, main: () => dom.root.querySelector("main") };
}

test("a spike is shown as a spike, with the chart, the table and the event", async () => {
  const t = await boot();
  const m = t.main();
  const s = text(m);
  assert.match(s, /Pressure/);
  assert.match(s, /spike/);
  assert.doesNotMatch(s.replace("a spike alone changes nothing", ""), /sustained/);
  const rows = byTag(m, "tr").map(text);
  const cpu = rows.find((r) => r.startsWith("CPU"));
  assert.ok(cpu && cpu.includes("95.0%"), rows.join("|"));
  assert.ok(rows.find((r) => r.startsWith("Memory")).includes("no data"));
  assert.ok(all(m, (e) => e.tagName === "SVG").length === 1, "one chart");
  assert.ok(all(m, (e) => e.tagName === "PATH" && /ln-cpu/.test(e.attrs.class || "")).length === 1);
  assert.match(s, /reboot/);
  assert.match(s, /Commitment/);
  assert.ok(t.calls.some((c) => c.path === "/api/v1/hosts/h1/pressure?window=30m"));
});

test("sustained pressure is named as such", async () => {
  const t = await boot({ routes: { "GET /api/v1/hosts/h1/pressure?window=30m": fx("host_sustained") } });
  const s = text(t.main());
  assert.match(s, /Overall: ✕ sustained/);
});

test("a host with no agent says why instead of drawing nothing", async () => {
  const t = await boot({ routes: { "GET /api/v1/hosts/h1/pressure?window=30m": fx("host_noagent") } });
  const s = text(t.main());
  assert.match(s, /No pressure samples in this window/);
  assert.match(s, /no host pressure/);
  assert.match(s, /no host agent is configured/);
  assert.equal(all(t.main(), (e) => e.tagName === "SVG").length, 0);
});

test("the window buttons ask for that window and mark the one shown", async () => {
  const w24 = { ...fx("host_spike") };
  const t = await boot({ routes: { "GET /api/v1/hosts/h1/pressure?window=24h": w24 } });
  const b = button(t.main(), "24h");
  assert.equal(b.attrs["aria-pressed"], "false");
  assert.equal(button(t.main(), "30m").attrs["aria-pressed"], "true");
  b.click();
  await settle();
  assert.ok(t.calls.some((c) => c.path === "/api/v1/hosts/h1/pressure?window=24h"), t.calls.map((c) => c.path).join());
  assert.equal(button(t.main(), "24h").attrs["aria-pressed"], "true");
});

test("a failing endpoint is said in the section and leaves the rest of the page alone", async () => {
  const t = await boot({ routes: { "GET /api/v1/hosts/h1/pressure?window=30m": { status: 500, body: { error: "the state store failed" } } } });
  const s = text(t.main());
  assert.match(s, /the state store failed/);
  assert.match(s, /Guests on h1/);
  assert.equal(t.root.querySelector(".banner.bad"), null, "the estate is not marked unreachable");
});

test("text from the server never becomes markup", async () => {
  const body = fx("host_noagent").body;
  body.notes = ['<img src=x onerror="alert(1)">'];
  body.events[0].detail = "<script>1</script>";
  const t = await boot({ routes: { "GET /api/v1/hosts/h1/pressure?window=30m": { status: 200, body } } });
  const m = t.main();
  assert.equal(all(m, (e) => e.tagName === "IMG" || e.tagName === "SCRIPT").length, 0);
  assert.match(text(m), /<img src=x/);
});

test("a read-only user sees the section and it makes no write", async () => {
  const t = await boot({ role: "readonly" });
  assert.match(text(t.main()), /Pressure/);
  assert.ok(t.calls.every((c) => c.method === "GET"));
});

test("other pages do not ask for pressure", async () => {
  const t = await boot({ hash: "#/hosts" });
  assert.ok(!t.calls.some((c) => c.path.includes("/pressure")));
});
