// Run with: node --test crates/concord-server/ui-tests
import test from "node:test";
import assert from "node:assert/strict";
import * as P from "../assets/placement.js";

const view = (over = {}) => ({
  host: "h1", vmid: 100, kind: "qemu", config_known: true,
  profile: { kind: "floating" },
  rules: [],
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
  return { calls, deps: { h, replace, api, json, host: "h1", vmid: "100", user: () => ({ user: "u", role }), hosts: () => ["h1", "h2"] } };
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
  assert.deepEqual(JSON.parse(calls[1].body), { rules: [{ kind: "prefer", hosts: ["h2"], reason: "" }] });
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
  const { deps } = fakeDeps("admin", [[200, view()], [500, { error: "boom" }]]);
  const panel = P.createPlacementPanel(deps);
  await panel.update();
  assert.match(texts(panel.el), /Floating/);
  await panel.update();
  assert.match(texts(panel.el), /could not be loaded: boom/);
  assert.doesNotMatch(texts(panel.el), /Floating/);
});
