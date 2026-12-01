// Run with: node --test crates/concord-server/ui-tests
import test from "node:test";
import assert from "node:assert/strict";
import * as M from "../assets/migrate.js";
import { all, button, byTag, heading, installDom, makeTimers, settle, text } from "./support/dom-shim.mjs";

const report = (over = {}) => ({
  ok: true,
  guest: { host: "h1", vmid: 101, kind: "qemu" },
  target: "h2",
  checks: [
    { name: "lock", status: "pass", reason: "no lock on the guest" },
    { name: "cpu", status: "warn", reason: "`cpu: host` and the CPUs differ", fix: "move it offline" },
    { name: "storage:local", status: "fail", reason: "needs 11 GiB, 4 GiB free", fix: "free space on the target" },
  ],
  plan: { mode: "offline", mode_reason: "the CPUs differ", storage_param: "local:local", bridge_param: "vmbr0:vmbr0", address: { address: "192.0.2.2", reason: "same subnet" } },
  ...over,
});

test("the path encodes host, vmid and target", () => {
  assert.equal(M.preflightPath("a b", 7, "h/2"), "/api/v1/guests/a%20b/7/migrate/preflight?target=h%2F2");
});

test("the candidates are every other host", () => {
  assert.deepEqual(M.candidates(["h1", "h2", "h3"], "h1"), ["h2", "h3"]);
  assert.deepEqual(M.candidates(["h1"], "h1"), []);
  assert.deepEqual(M.candidates(null, "h1"), []);
});

test("a failed answer carries no data and says why", () => {
  assert.equal(M.preflightResult(200, report()).data.target, "h2");
  assert.equal(M.preflightResult(404, { error: "no such guest" }).error, "no such guest");
  assert.equal(M.preflightResult(200, { ok: true }).data, null);
  assert.equal(M.preflightResult(200, null).data, null);
  assert.match(M.preflightResult(0, null).error, /no answer/);
  assert.equal(M.preflightResult(502, null).error, "HTTP 502");
});

test("the verdict counts failures and warnings, with a glyph as well as a colour", () => {
  const bad = M.verdictView(report({ ok: false }));
  assert.deepEqual([bad.cls, bad.text], ["bad", "Cannot move (1 failed check)"]);
  assert.ok(bad.glyph.length > 0);
  const warn = M.verdictView(report({ ok: true, checks: [{ name: "cpu", status: "warn", reason: "x" }] }));
  assert.deepEqual([warn.cls, warn.text], ["warn", "Can move, with 1 warning"]);
  const ok = M.verdictView(report({ ok: true, checks: [{ name: "lock", status: "pass", reason: "x" }] }));
  assert.deepEqual([ok.cls, ok.text], ["ok", "Can move"]);
  assert.match(M.verdictView(report({ ok: false, checks: [{ status: "fail" }, { status: "fail" }] })).text, /2 failed checks/);
});

test("problems list failures before warnings, never a pass, and carry the fix", () => {
  const p = M.problems(report());
  assert.deepEqual(p.map((x) => x.name), ["storage:local", "cpu"]);
  assert.equal(p[0].fix, "free space on the target");
  assert.equal(p[0].cls, "bad");
  assert.equal(M.problems(report({ checks: [{ name: "a", status: "fail", reason: "r" }] }))[0].fix, "");
});

test("the plan reads as labelled lines", () => {
  const l = M.planLines(report());
  assert.deepEqual(l.map((x) => x[0]), ["How", "Storage", "Bridges", "Address"]);
  assert.match(l[0][1], /offline: the CPUs differ/);
  assert.match(l[3][1], /192\.0\.2\.2 \(same subnet\)/);
  assert.deepEqual(M.planLines({ plan: {} }), []);
});

// ---- the panel, on the DOM shim ----

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k in el && k !== "list") el[k] = v;
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(typeof kid === "object" ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const replace = (el, ...kids) => el.replaceChildren(...kids.flat().filter((k) => k !== null && k !== undefined && k !== false));

function panel(routes) {
  installDom({ fetchImpl: async () => ({}), timers: makeTimers() });
  const calls = [];
  const api = async (path) => {
    calls.push(path);
    const r = routes[path] || { status: 404, body: { error: "no such guest" } };
    if (r.throws) throw new Error("network");
    return { status: r.status, json: async () => r.body };
  };
  const p = M.createMovePanel({ h, replace, api, json: (r) => r.json(), host: "h1", vmid: 101, hosts: () => ["h1", "h2", "h3"] });
  return { p, calls };
}

test("nothing is asked until the operator opens it, then each other host is checked", async () => {
  const { p, calls } = panel({
    "/api/v1/guests/h1/101/migrate/preflight?target=h2": { status: 200, body: report({ ok: false }) },
    "/api/v1/guests/h1/101/migrate/preflight?target=h3": { status: 200, body: report({ ok: true, target: "h3", checks: [{ name: "lock", status: "pass", reason: "ok" }], plan: { mode: "online", mode_reason: "live" } }) },
  });
  assert.deepEqual(calls, []);
  const open = button(p.el, "Move…");
  assert.ok(open);
  open.click();
  await settle();
  assert.equal(calls.length, 2);
  assert.ok(heading(p.el, "h2") && heading(p.el, "h3"));
  const t = text(p.el);
  assert.match(t, /Cannot move \(1 failed check\)/);
  assert.match(t, /storage:local/);
  assert.match(t, /needs 11 GiB, 4 GiB free/);
  assert.match(t, /Fix: free space on the target/);
  assert.match(t, /Can move/);
  // Text only: no element but the shim's was made from server text, and none is a script.
  assert.equal(all(p.el, (e) => e.tagName === "SCRIPT").length, 0);
});

test("a check that could not run says why, and Check again asks again", async () => {
  const { p, calls } = panel({
    "/api/v1/guests/h1/101/migrate/preflight?target=h2": { status: 503, body: { error: "inventory has not completed its first cycle" } },
    "/api/v1/guests/h1/101/migrate/preflight?target=h3": { throws: true },
  });
  button(p.el, "Move…").click();
  await settle();
  const t = text(p.el);
  assert.match(t, /The check could not run: inventory has not completed its first cycle\./);
  assert.match(t, /The check could not run: no answer from the controller\./);
  const again = all(p.el, (e) => e.tagName === "BUTTON" && e.textContent === "Check again");
  assert.equal(again.length, 2);
  again[0].click();
  await settle();
  assert.equal(calls.length, 3);
});

test("hostile text from the server stays text", async () => {
  const evil = report({ checks: [{ name: "<img src=x onerror=alert(1)>", status: "fail", reason: "<script>alert(1)</script>", fix: "<b>x</b>" }], ok: false });
  const { p } = panel({ "/api/v1/guests/h1/101/migrate/preflight?target=h2": { status: 200, body: evil } });
  button(p.el, "Move…").click();
  await settle();
  assert.equal(all(p.el, (e) => ["IMG", "SCRIPT", "B"].includes(e.tagName)).length, 0);
  assert.match(text(p.el), /<script>alert\(1\)<\/script>/);
  assert.equal(byTag(p.el, "li").length >= 1, true);
});
