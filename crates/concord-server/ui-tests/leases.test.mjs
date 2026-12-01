// Run with: node --test crates/concord-server/ui-tests
import test from "node:test";
import assert from "node:assert/strict";
import * as P from "../assets/leases.js";
import * as L from "../assets/logic.js";

const lease = (o = {}) => ({ host: "h1", vmid: 100, purpose: "oci-update", instance: "aaaa", job: "j1", acquired: 1000, expires: 1500, term: 1, expired: false, mine: true, ...o });

function fakeDeps(role, answers, confirmAnswer = true) {
  const calls = [];
  const asked = [];
  const h = (tag, props, ...kids) => ({ tag, props: props || {}, kids: kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false) });
  const replace = (el, ...kids) => { el.kids = kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false); };
  const api = async (path, opts = {}) => {
    calls.push({ path, method: opts.method || "GET" });
    const a = answers.shift();
    return { status: a[0], body: a[1] };
  };
  const json = async (r) => r.body;
  return { calls, asked, deps: { h, replace, api, json, host: "h1", vmid: "100", user: () => ({ user: "u", role }), now: () => 1000, confirm: (t) => { asked.push(t); return confirmAnswer; } } };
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

test("only a live lease of this guest is shown", () => {
  const all = [lease(), lease({ vmid: 101 }), lease({ host: "h2" })];
  assert.equal(P.leaseFor(all, "h1", "100").job, "j1");
  assert.equal(P.leaseFor(all, "h1", "999"), null);
  assert.equal(P.leaseFor([lease({ expired: true })], "h1", "100"), null);
  assert.equal(P.leaseFor(null, "h1", "100"), null);
});

test("the text says what holds the guest and for how long", () => {
  assert.equal(P.leaseText(lease(), 1000), "Held for oci-update by this Concord (job j1), for another 8m 20s unless it is renewed.");
  assert.match(P.leaseText(lease({ mine: false, purpose: "migration" }), 1450), /migration by another Concord \(aaaa\).*50s/);
  assert.match(P.leaseText(lease({ expires: 8200 }), 1000), /2h 0m/);
  assert.match(P.breakConfirmText(lease()), /NOT stopped/);
});

test("results: a failure carries no data", () => {
  assert.deepEqual(P.leasesResult(200, { leases: [] }), { data: [], error: null });
  assert.equal(P.leasesResult(500, { error: "boom" }).error, "boom");
  assert.equal(P.leasesResult(0, null).error, "no answer from the controller");
  assert.equal(P.leasePath("h 1", 5), "/api/v1/leases/h%201/5");
});

test("a read-only user sees the lease and has no way to break it", async () => {
  const { deps, calls } = fakeDeps("readonly", [[200, { leases: [lease()] }]]);
  const panel = P.createLeasePanel(deps);
  await panel.update();
  assert.equal(calls[0].path, "/api/v1/leases");
  assert.match(texts(panel.el), /Busy\./);
  assert.match(texts(panel.el), /oci-update/);
  assert.equal(buttons(panel.el).length, 0);
});

test("an unleased guest shows nothing at all", async () => {
  const { deps } = fakeDeps("admin", [[200, { leases: [lease({ vmid: 7 })] }]]);
  const panel = P.createLeasePanel(deps);
  await panel.update();
  assert.equal(texts(panel.el), "");
});

test("an admin breaks a lease only after confirming, then the list is read again", async () => {
  const { deps, calls, asked } = fakeDeps("admin", [[200, { leases: [lease()] }], [200, { broken: lease() }], [200, { leases: [] }]]);
  const panel = P.createLeasePanel(deps);
  await panel.update();
  const b = buttons(panel.el).find((x) => x.props.text === "Break lease…");
  assert.ok(b);
  await b.props.onclick();
  assert.equal(asked.length, 1);
  assert.deepEqual(calls.map((c) => c.method + " " + c.path), ["GET /api/v1/leases", "DELETE /api/v1/leases/h1/100", "GET /api/v1/leases"]);
  assert.match(texts(panel.el), /Lease broken\./);
  assert.doesNotMatch(texts(panel.el), /Busy\./);
});

test("declining the confirmation sends nothing", async () => {
  const { deps, calls } = fakeDeps("admin", [[200, { leases: [lease()] }]], false);
  const panel = P.createLeasePanel(deps);
  await panel.update();
  await buttons(panel.el).find((x) => x.props.text === "Break lease…").props.onclick();
  assert.equal(calls.length, 1);
  assert.match(texts(panel.el), /Busy\./);
});

test("the list is not asked for again within the reload window", async () => {
  const { deps, calls } = fakeDeps("admin", [[200, { leases: [lease()] }], [500, { error: "boom" }]]);
  const panel = P.createLeasePanel(deps);
  await panel.update();
  await panel.update();
  assert.equal(calls.length, 1);
  assert.match(texts(panel.el), /Busy\./);
});

test("a failed load says so and shows no stale lease", async () => {
  const { deps } = fakeDeps("admin", [[500, { error: "boom" }]]);
  const panel = P.createLeasePanel(deps);
  await panel.update();
  assert.match(texts(panel.el), /Leases could not be loaded: boom/);
  assert.doesNotMatch(texts(panel.el), /Busy\./);
});

test("a 409 busy with a lease says who holds the guest", () => {
  const o = L.ociOutcome(409, { code: "busy", error: "x", job: null, lease: lease({ purpose: "migration", mine: false }) });
  assert.equal(o.kind, "busy");
  assert.equal(o.job, null);
  assert.match(o.error, /held for migration by another Concord \(job j1\)/);
  // Without a lease the old answers stand.
  assert.match(L.ociOutcome(409, { code: "busy", job: null }).error, /try again/i);
});

test("a lease of this Concord's own live work has a disabled break button that says why", async () => {
  const { deps, calls } = fakeDeps("admin", [[200, { leases: [lease({ live: true })] }]]);
  const panel = P.createLeasePanel(deps);
  await panel.update();
  const b = buttons(panel.el).find((x) => x.props.text === "Break lease…");
  assert.equal(b.props.disabled, true);
  assert.equal(b.props.title, P.LIVE_REASON);
  assert.match(texts(panel.el), /own work still holds the guest/);
  assert.equal(calls.length, 1);
});

test("a refused break shows the server's reason", async () => {
  const { deps } = fakeDeps("admin", [[200, { leases: [lease()] }], [409, { error: "still held", code: "busy" }], [200, { leases: [lease()] }]]);
  const panel = P.createLeasePanel(deps);
  await panel.update();
  await buttons(panel.el).find((x) => x.props.text === "Break lease…").props.onclick();
  assert.match(texts(panel.el), /Not broken: still held\./);
});
