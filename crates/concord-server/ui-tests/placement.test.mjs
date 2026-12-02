// Run with: node --test crates/concord-server/ui-tests
import test from "node:test";
import assert from "node:assert/strict";
import * as P from "../assets/placement.js";

const view = (over = {}) => ({
  host: "h1", vmid: 100, kind: "qemu", config_known: true,
  profile: { kind: "floating" },
  rules: [], rules_version: 3,
  verdicts: [{ host: "h1", verdict: "allow" }, { host: "h2", verdict: "allow" }],
  recovery: { action: "restart_elsewhere", prefer_first: [] },
  ...over,
});
const tied = () => view({
  profile: { kind: "hardware_tied", reasons: [{ key: "hostpci0", reason: "passes a host PCI device through" }] },
  rules: [{ kind: "hard", hosts: ["h1"], source: "auto", reason: "passes a host PCI device through", evidence: "hostpci0", recovery_override: false }],
  verdicts: [{ host: "h1", verdict: "allow" }, { host: "h2", verdict: "deny", reason: "tied to h1: passes a host PCI device through" }],
  recovery: { action: "wait_for_host", host: "h1", reasons: ["hostpci0"] },
});

test("the path encodes the host and the vmid", () => {
  assert.equal(P.placementPath("a b", 7), "/api/v1/guests/a%20b/7/placement");
  assert.equal(P.placementPath("../x", "1/2"), "/api/v1/guests/..%2Fx/1%2F2/placement");
});

test("only an admin is offered the editor", () => {
  assert.equal(P.canEdit({ user: "a", role: "admin" }), true);
  assert.equal(P.canEdit({ user: "a", role: "readonly" }), false);
  assert.equal(P.canEdit(null), false);
  assert.equal(P.canEdit(undefined), false);
});

test("a failed answer carries no data and says why", () => {
  assert.equal(P.placementResult(200, view()).data.vmid, 100);
  assert.equal(P.placementResult(404, { error: "no such guest" }).error, "no such guest");
  assert.equal(P.placementResult(200, { rules: "x" }).data, null);
  assert.equal(P.placementResult(200, null).data, null);
  assert.match(P.placementResult(0, null).error, /no answer/);
  assert.equal(P.placementResult(502, null).error, "HTTP 502");
  assert.equal(P.placementResult(503, { code: "starting", error: "inventory has not completed its first cycle" }).data, null);
});

test("the profile names its reasons, with a glyph as well as a colour", () => {
  const f = P.profileView(view());
  assert.equal(f.text, "Floating");
  assert.deepEqual(f.reasons, []);
  const t = P.profileView(tied());
  assert.equal(t.text, "Hardware-tied");
  assert.equal(t.cls, "warn");
  assert.ok(t.glyph.length > 0);
  assert.deepEqual(t.reasons, [{ key: "hostpci0", reason: "passes a host PCI device through" }]);
});

test("each host's verdict says yes, preferred, not preferred or why not", () => {
  assert.equal(P.verdictView({ host: "h", verdict: "allow" }).text, "allowed");
  assert.equal(P.verdictView({ host: "h", verdict: "allow", not_preferred: true }).text, "allowed, not preferred");
  assert.equal(P.verdictView({ host: "h", verdict: "prefer", rank: 0 }).text, "preferred #1");
  assert.equal(P.verdictView({ host: "h", verdict: "prefer", rank: 2 }).text, "preferred #3");
  const d = P.verdictView({ host: "h", verdict: "deny", reason: "pinned to h1: nas" });
  assert.deepEqual([d.cls, d.text, d.detail], ["bad", "no", "pinned to h1: nas"]);
});

test("the host it runs on is running here, not an answer to whether it may run there", () => {
  const here = (o) => P.verdictView({ host: "h", current: true, ...o });
  assert.deepEqual([here({ verdict: "allow" }).cls, here({ verdict: "allow" }).text], ["ok", "running here"]);
  assert.equal(here({ verdict: "prefer", rank: 1 }).text, "running here, preferred #2");
  assert.equal(here({ verdict: "allow", not_preferred: true }).text, "running here, not preferred");
  // Refused for a reason that is not the unknown ties (a pin that names other hosts): said so.
  const d = here({ verdict: "deny", reason: "pinned to h2: nas" });
  assert.deepEqual([d.cls, d.text, d.detail], ["bad", "running here, not allowed", "pinned to h2: nas"]);
  // Another host is still asked "may it run there".
  assert.equal(P.verdictView({ host: "g", verdict: "deny", reason: "ties unknown (config): only an operator's preflight may move it" }).text, "no");
});

test("the missing-config note is the server's one wording, shown when there is one", () => {
  assert.equal(P.configNote({ config_note: "why" }), "why");
  assert.equal(P.configNote({}), null);
  assert.equal(P.configNote({ config_note: "" }), null);
  assert.equal(P.configNote({ config_known: false, config_restricted: true }), null);
  assert.match(P.configSource({ config_source: "host_agent" }), /read by the host agent/);
  assert.equal(P.configSource({}), null);
});

test("rules show who made them and why", () => {
  const a = P.ruleView(tied().rules[0]);
  assert.deepEqual([a.source, a.kind, a.what, a.removable], ["detected", "hard", "h1", false]);
  assert.match(a.why, /hostpci0/);
  const u = P.ruleView({ kind: "prefer", hosts: ["h2", "h1"], source: "user", reason: "disks" });
  assert.deepEqual([u.source, u.what, u.why, u.removable], ["operator", "h2 > h1", "disks", true]);
  assert.equal(P.ruleView({ kind: "anti", group: "dns", source: "user", reason: "" }).what, "group dns");
  assert.match(P.ruleView({ kind: "hard", hosts: ["h1"], source: "user", reason: "", recovery_override: true }).why, /restored elsewhere/);
});

test("recovery says what happens to the guest", () => {
  assert.match(P.recoveryView(view()).text, /another host at once/);
  assert.match(P.recoveryView(view({ recovery: { action: "restart_elsewhere", prefer_first: ["h2"] } })).text, /h2 first/);
  const w = P.recoveryView(tied());
  assert.equal(w.cls, "warn");
  assert.match(w.text, /Waits for h1.*hostpci0/);
  assert.match(P.recoveryView(view({ recovery: { action: "blocked", host: "h1", reason: "nas" } })).text, /Held by its pin \(nas\)/);
  assert.equal(P.recoveryView(view({ recovery: {} })).text, "Unknown.");
  const b = P.recoveryView(view({ recovery: { action: "decide_from_backup", host: "h1", reasons: ["args"] } }));
  assert.equal(b.cls, "warn");
  assert.match(b.text, /Check the backup's configuration before restoring.*args/);
});

test("an unknown profile is shown as such, with its reasons", () => {
  const p = P.profileView(view({ profile: { kind: "unknown", reasons: [{ key: "config", reason: "PVE shows no config" }] } }));
  assert.deepEqual([p.cls, p.text], ["warn", "Unknown"]);
  assert.deepEqual(p.reasons, [{ key: "config", reason: "PVE shows no config" }]);
  assert.match(p.note, /not moved automatically/);
});

test("only the operator's rules are sent back, without the detectors'", () => {
  const v = tied();
  v.rules.push({ kind: "hard", hosts: ["h1"], source: "user", reason: "nas", recovery_override: true, created_by: "x", created_at: 1 });
  v.rules.push({ kind: "anti", hosts: [], group: "dns", source: "user", reason: "" });
  assert.deepEqual(P.userRules(v), [
    { kind: "hard", reason: "nas", hosts: ["h1"], recovery_override: true },
    { kind: "anti", reason: "", group: "dns" },
  ]);
});

test("a rule replaces its kind, an anti rule its group, and removal is by position", () => {
  const rules = [{ kind: "prefer", hosts: ["a"], reason: "" }, { kind: "anti", group: "g1", reason: "" }, { kind: "anti", group: "g2", reason: "" }];
  assert.equal(P.withRule(rules, { kind: "prefer", hosts: ["b"], reason: "" }).filter((r) => r.kind === "prefer")[0].hosts[0], "b");
  assert.equal(P.withRule(rules, { kind: "anti", group: "g1", reason: "x" }).length, 3);
  assert.equal(P.withRule(rules, { kind: "anti", group: "g3", reason: "" }).length, 4);
  assert.equal(P.withRule(rules, { kind: "hard", hosts: ["a"], reason: "" }).length, 4);
  assert.deepEqual(P.withoutRule(rules, 1).map((r) => r.group), [undefined, "g2"]);
  assert.equal(rules.length, 3);
  assert.deepEqual(P.withoutRule([], 0), []);
});

test("host lists take commas, spaces and arrows", () => {
  assert.deepEqual(P.parseHosts("h2, h1 > h3"), ["h2", "h1", "h3"]);
  assert.deepEqual(P.parseHosts("  "), []);
  assert.deepEqual(P.parseHosts(null), []);
});

test("the draft is checked as the server will check it", () => {
  const known = ["h1", "h2"];
  const d = (o) => P.draftToRule({ kind: "prefer", hostsText: "", host: "", group: "", reason: "", recoveryOverride: false, ...o }, known);
  assert.deepEqual(d({ hostsText: "h2, h1", reason: " disks " }).rule, { kind: "prefer", hosts: ["h2", "h1"], reason: "disks" });
  assert.deepEqual(d({ kind: "hard", host: "h1", recoveryOverride: true }).rule, { kind: "hard", hosts: ["h1"], reason: "", recovery_override: true });
  // The override belongs to a hard rule only.
  assert.equal(d({ hostsText: "h1", recoveryOverride: true }).rule.recovery_override, undefined);
  assert.deepEqual(d({ kind: "anti", group: " dns-1 " }).rule, { kind: "anti", group: "dns-1", reason: "" });
  for (const bad of [
    { hostsText: "" }, { hostsText: "nowhere" }, { hostsText: "h1 h1" },
    { kind: "hard", host: "" }, { kind: "hard", host: "nowhere" },
    { kind: "anti", group: "" }, { kind: "anti", group: "a b" }, { kind: "anti", group: "x".repeat(65) },
    { kind: "auto", hostsText: "h1" }, { hostsText: "h1", reason: "x".repeat(501) },
  ]) {
    const o = d(bad);
    assert.ok(o.error && !o.rule, JSON.stringify(bad));
  }
});

// The panel itself, against a stand-in for the page's helpers: enough DOM to
// walk what it builds.
function fakeDeps(role, answers) {
  const calls = [];
  const h = (tag, props, ...kids) => ({
    tag, props: props || {}, kids: kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false),
    contains() { return false; },
  });
  const replace = (el, ...kids) => { el.kids = kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false); };
  const api = async (path, opts = {}) => {
    calls.push({ path, method: opts.method || "GET", body: opts.body });
    const a = answers.shift();
    return { status: a[0], body: a[1] };
  };
  const json = async (r) => r.body;
  let ms = 1e6;
  return { calls, tick: () => { ms += 10000; }, deps: { nowMs: () => ms, h, replace, api, json, host: "h1", vmid: "100", user: () => ({ user: "u", role }), hosts: () => ["h1", "h2"] } };
}
const walk = (n, f) => { f(n); for (const k of n.kids || []) if (typeof k === "object") walk(k, f); };
const texts = (n) => {
  const o = [];
  walk(n, (x) => {
    if (x.props && x.props.text) o.push(String(x.props.text));
    for (const k of x.kids || []) if (typeof k === "string") o.push(k);
  });
  return o.join("\n");
};
const buttons = (n) => { const o = []; walk(n, (x) => { if (x.tag === "button") o.push(x); }); return o; };

test("the panel shows a tied guest to a read-only user with no way to edit", async () => {
  globalThis.document = { activeElement: null };
  const { deps, calls } = fakeDeps("readonly", [[200, tied()]]);
  const panel = P.createPlacementPanel(deps);
  await panel.update();
  assert.equal(calls[0].path, "/api/v1/guests/h1/100/placement");
  const t = texts(panel.el);
  assert.match(t, /Hardware-tied/);
  assert.match(t, /hostpci0/);
  assert.match(t, /tied to h1/);
  assert.match(t, /Read-only/);
  assert.equal(buttons(panel.el).length, 0);
});

test("an admin's form sends the whole set of the operator's rules", async () => {
  globalThis.document = { activeElement: null };
  const saved = view({ rules: [{ kind: "prefer", hosts: ["h2"], source: "user", reason: "" }] });
  const { deps, calls } = fakeDeps("admin", [[200, view()], [200, saved]]);
  const panel = P.createPlacementPanel(deps);
  await panel.update();
  let form;
  walk(panel.el, (x) => { if (x.tag === "form") form = x; });
  assert.ok(form);
  // Fill in the draft the way the inputs would.
  let input;
  walk(form, (x) => { if (x.tag === "input" && x.props.type === "text" && x.props.oninput && !x.props.maxLength) input = x; });
  input.props.oninput({ target: { value: "h2" } });
  await form.props.onsubmit({ preventDefault() {} });
  assert.equal(calls[1].method, "PUT");
  // It quotes the version it was shown.
  assert.deepEqual(JSON.parse(calls[1].body), { version: 3, rules: [{ kind: "prefer", hosts: ["h2"], reason: "" }] });
  const t = texts(panel.el);
  assert.match(t, /Saved\./);
  // The saved rule can be removed again.
  assert.ok(buttons(panel.el).some((b) => b.props.text === "Remove"));
});

test("a refused save is shown and the old picture stays", async () => {
  globalThis.document = { activeElement: null };
  const { deps } = fakeDeps("admin", [[200, view()], [400, { error: "a rule names a host that is not in the inventory" }]]);
  const panel = P.createPlacementPanel(deps);
  await panel.update();
  let form, input;
  walk(panel.el, (x) => { if (x.tag === "form") form = x; });
  walk(form, (x) => { if (x.tag === "input" && x.props.oninput && !x.props.maxLength) input = x; });
  input.props.oninput({ target: { value: "h1" } });
  await form.props.onsubmit({ preventDefault() {} });
  assert.match(texts(panel.el), /Not saved: a rule names a host that is not in the inventory/);
  assert.match(texts(panel.el), /Floating/);
});

test("a failed load says so and shows no stale picture", async () => {
  globalThis.document = { activeElement: null };
  const { deps, tick } = fakeDeps("admin", [[200, view()], [500, { error: "boom" }]]);
  const panel = P.createPlacementPanel(deps);
  await panel.update();
  assert.match(texts(panel.el), /Floating/);
  tick();
  await panel.update();
  assert.match(texts(panel.el), /could not be loaded: boom/);
  assert.doesNotMatch(texts(panel.el), /Floating/);
});

test("a conflict is told apart from another refusal", () => {
  assert.deepEqual(P.saveResult(409, { error: "x" }), { data: null, conflict: true, error: "changed by someone else — reload" });
  assert.equal(P.saveResult(400, { error: "bad" }).conflict, false);
  assert.equal(P.saveResult(400, { error: "bad" }).error, "bad");
  assert.equal(P.saveResult(200, view()).data.host, "h1");
});

test("a save that lost to another admin says so and shows what is there now", async () => {
  globalThis.document = { activeElement: null };
  const theirs = view({ rules_version: 4, rules: [{ kind: "hard", hosts: ["h1"], source: "user", reason: "nas" }] });
  const { deps, calls } = fakeDeps("admin", [[200, view()], [409, { error: "changed", code: "conflict" }], [200, theirs]]);
  const panel = P.createPlacementPanel(deps);
  await panel.update();
  let form, input;
  walk(panel.el, (x) => { if (x.tag === "form") form = x; });
  walk(form, (x) => { if (x.tag === "input" && x.props.oninput && !x.props.maxLength) input = x; });
  input.props.oninput({ target: { value: "h2" } });
  await form.props.onsubmit({ preventDefault() {} });
  assert.equal(calls.length, 3);
  assert.equal(calls[2].method, "GET");
  const t = texts(panel.el);
  assert.match(t, /Not saved: changed by someone else — reload/);
  // The other admin's pin is now on screen.
  assert.match(t, /nas/);
});

test("orphaned rules are listed with a discard for admins only", async () => {
  const o = { host: "h1", vmid: 101, orphaned_at: 50, rules: [{ kind: "hard", hosts: ["h1"], recovery_override: true }, { kind: "anti", group: "dns" }] };
  assert.deepEqual(P.orphanRow(o), { guest: "h1/101", rules: "hard h1 (restore elsewhere allowed); anti dns", since: 50 });
  assert.equal(P.orphanPath(o), "/api/v1/placement/orphans/h1/101/50");
  assert.equal(P.orphanPath({ host: "a/b", vmid: 1, orphaned_at: 2 }), "/api/v1/placement/orphans/a%2Fb/1/2");
  for (const [role, buttonsWanted] of [["admin", 1], ["readonly", 0]]) {
    const f = fakeDeps(role, [[200, { orphans: [o] }]]);
    const panel = P.createOrphanPanel({ ...f.deps, fmtAgo: (t) => "at " + t });
    await panel.update();
    const t = texts(panel.el);
    assert.match(t, /h1\/101/);
    assert.match(t, /anti dns/);
    assert.equal(buttons(panel.el).length, buttonsWanted);
  }
  // Nothing orphaned: nothing shown.
  const f = fakeDeps("admin", [[200, { orphans: [] }]]);
  const panel = P.createOrphanPanel({ ...f.deps, fmtAgo: String });
  await panel.update();
  assert.equal(texts(panel.el), "");
  // A failure is said, not hidden.
  const g = fakeDeps("admin", [[500, { error: "boom" }]]);
  const p2 = P.createOrphanPanel({ ...g.deps, fmtAgo: String });
  await p2.update();
  assert.match(texts(p2.el), /could not be loaded: boom/);
});

test("discarding an orphaned set sends a DELETE and reloads the list", async () => {
  const o = { host: "h1", vmid: 101, orphaned_at: 50, rules: [{ kind: "anti", group: "dns" }] };
  const f = fakeDeps("admin", [[200, { orphans: [o] }], [200, { discarded: true }], [200, { orphans: [] }]]);
  const asked = [];
  const panel = P.createOrphanPanel({ ...f.deps, fmtAgo: String, confirm: (t) => { asked.push(t); return true; } });
  await panel.update();
  await buttons(panel.el)[0].props.onclick();
  assert.equal(asked.length, 1);
  assert.deepEqual(f.calls.map((c) => c.method + " " + c.path), [
    "GET /api/v1/placement/orphans", "DELETE /api/v1/placement/orphans/h1/101/50", "GET /api/v1/placement/orphans"]);
  assert.match(texts(panel.el), /Discarded/);
});

test("declining the confirmation discards nothing", async () => {
  const o = { host: "h1", vmid: 101, orphaned_at: 50, rules: [{ kind: "hard", hosts: ["h1"], recovery_override: true }] };
  const f = fakeDeps("admin", [[200, { orphans: [o] }]]);
  const asked = [];
  const panel = P.createOrphanPanel({ ...f.deps, fmtAgo: String, confirm: (t) => { asked.push(t); return false; } });
  await panel.update();
  await buttons(panel.el)[0].props.onclick();
  assert.deepEqual(f.calls.map((c) => c.method + " " + c.path), ["GET /api/v1/placement/orphans"]);
  assert.match(asked[0], /h1\/101/);
  assert.match(asked[0], /hard h1/);
  assert.match(asked[0], /hard pin/);
  assert.match(asked[0], /recovery_override/);
  assert.doesNotMatch(texts(panel.el), /Discarded/);
});

test("a failing read backs off, 5 s doubling to a 60 s cap, and a success resets it", async () => {
  assert.deepEqual([0, 1, 2, 3, 4, 5, 6, 50].map(P.reloadDelay), [5000, 5000, 10000, 20000, 40000, 60000, 60000, 60000]);
  globalThis.document = { activeElement: null };
  const answers = [[500, { error: "boom" }], [500, { error: "boom" }], [500, { error: "boom" }], [500, { error: "boom" }], [500, { error: "boom" }], [500, { error: "boom" }], [200, view()], [200, view()]];
  const { deps, calls } = fakeDeps("admin", answers);
  const t0 = 1e6;
  let ms = t0;
  deps.nowMs = () => ms;
  const panel = P.createPlacementPanel(deps);
  // The gap between each read and the one before it, on the once-a-second repaint.
  const gaps = [];
  let last = t0;
  await panel.update();
  for (let s = 1; s <= 400 && calls.length < 8; s++) {
    ms = t0 + s * 1000;
    const n = calls.length;
    await panel.update();
    if (calls.length > n) { gaps.push(ms - last); last = ms; }
  }
  assert.deepEqual(gaps, [5000, 10000, 20000, 40000, 60000, 60000, 5000]);
});

test("a control painted before a newer answer quotes the version it was painted with, so the server refuses it", async () => {
  globalThis.document = { activeElement: null };
  const mine = { kind: "prefer", hosts: ["h2"], source: "user", reason: "" };
  const newer = view({ rules_version: 4, rules: [mine, { kind: "anti", group: "db", hosts: [], source: "user", reason: "" }] });
  const { deps, calls, tick } = fakeDeps("admin", [[200, view({ rules: [mine] })], [200, newer], [409, { error: "changed" }], [200, newer]]);
  const panel = P.createPlacementPanel(deps);
  await panel.update();
  // The Remove button as it was painted from version 3 (a repaint since then was deferred, say).
  const old = buttons(panel.el).find((b) => b.props.text === "Remove");
  tick();
  await panel.update();
  await old.props.onclick();
  assert.equal(calls[2].method, "PUT");
  assert.equal(JSON.parse(calls[2].body).version, 3, "the old control's write is checked against the rules it was built from");
  assert.match(texts(panel.el), /Not saved: changed by someone else/);
});
