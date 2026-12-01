// Run with: node --test crates/concord-server/ui-tests
import test from "node:test";
import assert from "node:assert/strict";
import * as L from "../assets/logic.js";

const g = (vmid, o = {}) => ({ vmid, kind: "qemu", node: "pve1", name: "g" + vmid, status: "running", cpus: 2, mem: 1024, uptime: 5, template: false, tags: [], stale: false, ...o });
const estate = (over = {}) => ({
  cycle: 3, taken_at: 1000, conflicts: [],
  hosts: [
    { name: "pve1", status: "ok", error: null, guests: [g(100), g(101, { status: "stopped", name: null, mem: null })] },
    { name: "pve2", status: "unreachable", error: "connect timeout", guests: [g(200, { stale: true, kind: "lxc" })] },
  ], ...over,
});

test("formatting", () => {
  assert.equal(L.fmtBytes(1536), "1.50 KiB");
  assert.equal(L.fmtBytes(null), "n/a");
  assert.equal(L.fmtDuration(90061), "1d 1h");
  assert.equal(L.fmtDuration(-1), "n/a");
  assert.equal(L.fmtAgo(undefined, 5), "never");
  assert.equal(L.fmtAgo(95, 100), "5s ago");
  assert.equal(L.pct(1, 0), null);
});

test("filter and sort", () => {
  const rows = L.guestRows(estate());
  assert.equal(L.filterGuests(rows, { kind: "lxc" }).length, 1);
  assert.equal(L.filterGuests(rows, { q: "PVE2" }).length, 1);
  assert.equal(L.filterGuests(rows, { host: "pve1", status: "stopped" })[0].vmid, 101);
  assert.deepEqual(L.sortGuests(rows, "vmid", "desc").map((r) => r.vmid), [200, 101, 100]);
  // unknown values sort last in both directions
  assert.equal(L.sortGuests(rows, "mem", "asc").at(-1).vmid, 101);
  assert.equal(L.sortGuests(rows, "mem", "desc").at(-1).vmid, 101);
  assert.equal(L.sortGuests(rows, "bogus", "asc")[0].vmid, 100);
});

test("a config-restricted guest is not an attention item", () => {
  const e = estate();
  e.hosts[0].guests[0].config_restricted = true;
  assert.equal(L.attention(e, 1010).some((i) => i.href.includes("100")), false);
});

test("attention lists worst first with reasons", () => {
  const items = L.attention(estate({ conflicts: [{ vmid: 7, hosts: ["pve1", "pve2"] }] }), 1010);
  assert.equal(items[0].level, "bad");
  assert.ok(items.some((i) => i.why === "connect timeout"));
  assert.ok(items.some((i) => i.text.includes("VMID 7")));
  assert.deepEqual(items.map((i) => i.level), [...items.map((i) => i.level)].sort((a, b) => (a === "bad" ? 0 : 1) - (b === "bad" ? 0 : 1)));
  // stale guests on an unreachable host are explained by the host item, not repeated
  assert.ok(!items.some((i) => i.text.includes("stale data")));
});

test("old inventory is flagged", () => {
  const items = L.attention(estate(), 1000 + L.OLD_AFTER_SECS + 1);
  assert.ok(items.some((i) => i.text === "Inventory is old"));
  assert.equal(L.freshness({ fetchOk: true, takenAt: 1000, nowSecs: 1010 }), "live");
  assert.equal(L.freshness({ fetchOk: true, takenAt: 1000, nowSecs: 5000 }), "old");
  assert.equal(L.freshness({ fetchOk: false, takenAt: 1000, nowSecs: 1001 }), "unreachable");
});

test("badges", () => {
  assert.equal(L.hostBadge({ status: "ok", stale_guests: 1 }).text, "degraded");
  assert.equal(L.hostBadge({ status: "ok", stale_guests: 0 }).text, "ok");
  assert.equal(L.hostBadge({ status: "unreachable" }).text, "unreachable");
  assert.equal(L.guestBadge({ status: "paused" }).text, "paused");
});

test("hash round trip", () => {
  const q = L.buildQuery({ q: "a b", host: "", kind: "lxc" });
  const p = L.parseHash("#/guests" + q);
  assert.deepEqual(p.path, ["guests"]);
  assert.deepEqual(p.query, { q: "a b", kind: "lxc" });
  assert.deepEqual(L.parseHash("#/guests/pve%201/100").path, ["guests", "pve 1", "100"]);
  assert.deepEqual(L.parseHash("").path, []);
});

test("sign-out leaves only on 204 or 401", () => {
  assert.equal(L.signOutOutcome(204), "left");
  assert.equal(L.signOutOutcome(401), "left");
  for (const st of [0, 403, 500, 200]) assert.equal(L.signOutOutcome(st), "failed");
});

test("guest detail failure carries no data", () => {
  assert.equal(L.guestResult(200, { vmid: 1 }).data.vmid, 1);
  const f = L.guestResult(0, null);
  assert.equal(f.data, null);
  assert.match(f.error, /no answer/);
  assert.equal(L.guestResult(404, { error: "no such guest" }).error, "no such guest");
});

test("a 503 after data is never live", () => {
  assert.equal(L.freshness({ fetchOk: true, takenAt: 1000, nowSecs: 1001, waiting: true }), "old");
});

test("only a 503 that says so is starting up", () => {
  assert.equal(L.estateOutcome(503, { code: "starting" }).kind, "starting");
  for (const b of [null, {}, { code: "users_unusable", error: "x" }]) assert.equal(L.estateOutcome(503, b).kind, "failed");
  assert.match(L.estateOutcome(503, { error: "the users file" }).error, /users file/);
  assert.equal(L.estateOutcome(200, { hosts: [] }).kind, "ok");
  assert.equal(L.estateOutcome(200, {}).kind, "failed");
});

test("sign-in outcomes", () => {
  assert.equal(L.loginOutcome(204, null).kind, "in");
  assert.deepEqual(L.loginOutcome(401, { challenge: "c", tfa: ["recovery", "totp", "x"] }), { kind: "tfa", challenge: "c", kinds: ["totp", "recovery"] });
  assert.equal(L.loginOutcome(401, { challenge: "c", tfa: ["x"] }).kind, "failed");
  assert.equal(L.loginOutcome(200, { challenge: "c", tfa: ["totp"] }).kind, "failed");
  assert.match(L.loginOutcome(503, { code: "host_unreachable" }).error, /host could not be reached/);
  assert.match(L.loginOutcome(501, { code: "tfa_not_supported" }).error, /not supported/);
  assert.match(L.loginOutcome(429, null).error, /Too many/);
});

test("second factor answers", () => {
  assert.equal(L.tfaAnswer("totp", " 123 456 "), "totp:123456");
  assert.equal(L.tfaAnswer("totp", "12345a"), null);
  assert.equal(L.tfaAnswer("recovery", "ab12-cd34"), "recovery:ab12-cd34");
  assert.equal(L.tfaAnswer("recovery", ""), null);
  assert.equal(L.tfaAnswer("u2f", "1"), null);
});

test("work from an ended sign-in is not current", () => {
  const e = L.epochs();
  const old = e.start();
  assert.ok(old());
  e.end();
  assert.ok(!old());
  assert.ok(e.start()());
});

const og = (o = {}) => ({
  host: "pve1", vmid: 100, name: "web", reference: "docker.io/library/nginx:1", platform_digest: "sha256:aaaaaaaaaaaaaaaa",
  recorded_at: 1, latest: { platform_digest: "sha256:bbbbbbbbbbbbbbbb", checked_at: 2, error: null }, update_available: true,
  state: "idle", job: null, binds: [], last: null, parked: [], ...o,
});
const byId = (acts) => Object.fromEntries(acts.map((a) => [a.id, a]));

test("digests and badges", () => {
  assert.equal(L.shortDigest("sha256:0123456789abcdef"), "0123456789ab");
  assert.equal(L.shortDigest(null), "n/a");
  assert.equal(L.digestBadge(og()).text, "update available");
  assert.equal(L.digestBadge(og({ update_available: false, latest: null })).text, "not checked");
  assert.equal(L.digestBadge(og({ update_available: false, latest: { error: "x" } })).text, "check failed");
  assert.equal(L.digestBadge(og({ update_available: false, platform_digest: null })).text, "unknown");
  assert.equal(L.ociStateBadge("needs-recover").cls, "bad");
  assert.equal(L.ociStateBadge("weird").text, "weird");
});

test("last update text", () => {
  assert.equal(L.lastUpdateText(null, 10), "never");
  assert.equal(L.lastUpdateText({ kind: "update", at: 5, result: "ok", backup: "vzdump-1" }, 10), "update succeeded 5s ago, backup vzdump-1");
  assert.match(L.lastUpdateText({ kind: "update", at: 5, result: "failed", backup: null }, 10), /failed 5s ago$/);
});

test("actions follow state and plan", () => {
  const a = byId(L.ociActions(og(), { admin: true, planOk: false }));
  assert.ok(a.check.enabled && a.plan.enabled);
  assert.ok(!a.update.enabled && /plan/.test(a.update.why));
  assert.ok(!a.commit.enabled && !a.recover.enabled && !a["discard-parked"].enabled && !a.adopt.enabled);
  assert.ok(byId(L.ociActions(og(), { admin: true, planOk: true })).update.enabled);
  const c = byId(L.ociActions(og({ state: "awaiting-commit" }), { admin: true, planOk: true }));
  assert.ok(c.commit.enabled && c.rollback.enabled && !c.update.enabled);
  assert.ok(byId(L.ociActions(og({ state: "needs-recover" }), { admin: true })).recover.enabled);
  assert.ok(byId(L.ociActions(og({ parked: ["mp1"] }), { admin: true }))["discard-parked"].enabled);
  assert.ok(byId(L.ociActions(og({ state: "unmanaged" }), { admin: true })).adopt.enabled);
  assert.ok(!byId(L.ociActions(og({ state: "unmanaged" }), { admin: true })).check.enabled);
});

test("unclassified binds block plan and update", () => {
  const g = og({ binds: [{ mp: "mp1", path: "/data", read_only: false, class: "unclassified" }] });
  const a = byId(L.ociActions(g, { admin: true, planOk: true }));
  assert.ok(!a.plan.enabled && !a.update.enabled);
  assert.match(a.update.why, /Classify/);
  assert.equal(L.bindsBody(g, {}), null);
  assert.equal(L.bindsBody(g, { mp1: "read-only" }), null);
  assert.deepEqual(L.bindsBody(g, { mp1: "bulk" }), { mp1: "bulk" });
  assert.equal(L.bindsBody(og(), {}), null);
});

test("read-only users and running jobs disable actions with a reason", () => {
  for (const a of L.ociActions(og(), { admin: false, planOk: true })) {
    assert.ok(!a.enabled);
    assert.match(a.why, /Read-only/);
  }
  const busy = byId(L.ociActions(og({ state: "job-running" }), { admin: true, planOk: true }));
  assert.ok(!busy.update.enabled && !busy.check.enabled);
  assert.match(busy.check.why, /job is already running/);
  assert.ok(!byId(L.ociActions(og(), { admin: true, busy: true })).check.enabled);
});

test("confirm texts", () => {
  assert.match(L.confirmText("update", og()), /restart.*protected backup/);
  assert.match(L.confirmText("commit", og()), /old root.*bind snapshot/);
  assert.ok(L.confirmText("rollback", og()) && L.confirmText("recover", og()));
  assert.match(L.confirmText("discard-parked", og({ parked: ["mp1"] })), /mp1/);
  assert.equal(L.confirmText("check", og()), null);
});

test("action outcomes carry the API's text", () => {
  assert.deepEqual(L.ociOutcome(202, { job: "j1" }), { kind: "job", job: "j1" });
  assert.equal(L.ociOutcome(202, {}).kind, "ok");
  const p = L.ociOutcome(200, { ok: false, refusals: ["no"], steps: ["s"] });
  assert.deepEqual([p.kind, p.ok, p.refusals], ["plan", false, ["no"]]);
  // The server always codes its 409s; an uncoded one is just a failure with its text.
  assert.equal(L.ociOutcome(409, { error: "busy now" }).error, "busy now");
  assert.equal(L.ociOutcome(409, null).kind, "failed");
  assert.equal(L.ociOutcome(409, { code: "busy", job: "j9", error: "x" }).kind, "busy");
  assert.equal(L.ociOutcome(403, { error: "read-only: this needs an admin" }).kind, "denied");
  assert.equal(L.ociOutcome(500, { error: "boom" }).error, "boom");
  assert.match(L.ociOutcome(0, null).error, /no answer/);
});

test("job polling stops on done or failed only", () => {
  assert.equal(L.jobOutcome(200, { state: "running", progress: [{ at: 1, msg: "a" }] }).kind, "running");
  assert.equal(L.jobOutcome(200, { state: "done", result: null }).kind, "done");
  assert.equal(L.jobOutcome(200, { state: "failed", error: "bad" }).error, "bad");
  assert.equal(L.jobOutcome(200, { state: "??" }).kind, "error");
  assert.equal(L.jobOutcome(404, { error: "no such job" }).error, "no such job");
  assert.equal(L.jobOutcome(404, { error: "no such job" }).kind, "error");
  assert.equal(L.jobOutcome(200, { state: "done", kind: "update" }).jobKind, "update");
});

test("a poll that fails is transient, never a failed job", () => {
  for (const status of [0, 408, 429, 500, 502, 503]) assert.equal(L.jobOutcome(status, null).kind, "transient", String(status));
  assert.equal(L.jobOutcome(200, null).kind, "transient");
  assert.equal(L.jobOutcome(403, { error: "no" }).kind, "error");
  assert.equal(L.pollDelay(0), L.JOB_POLL_MS);
  assert.ok(L.pollDelay(1) > L.pollDelay(0) && L.pollDelay(2) > L.pollDelay(1));
  assert.equal(L.pollDelay(50), L.JOB_POLL_MAX_MS);
});

test("import limits and confirm text", () => {
  assert.ok(L.importFits(L.IMPORT_MAX_BYTES) && !L.importFits(L.IMPORT_MAX_BYTES + 1));
  assert.match(L.importTooLarge("That file"), /64 KiB/);
  const c = L.importConfirmText("r.json", { guests: { a: {}, b: {} } });
  assert.match(c, /Import 2 records from r\.json/);
  assert.match(L.importConfirmText("r.json", { guests: { a: {} } }), /Import 1 record from/);
  assert.match(L.ociOutcome(413, null).error, /too large.*64 KiB/);
  assert.match(L.ociOutcome(408, null).error, /too long/);
});

test("re-adopt: idle managed guests only; busy and stale state block every action", () => {
  const g = { state: "idle", binds: [], parked: [] };
  const act = (gg, ctx) => Object.fromEntries(L.ociActions(gg, { admin: true, ...ctx }).map((a) => [a.id, a]));
  assert.ok(act(g, {}).readopt.enabled);
  assert.ok(!act({ ...g, state: "unmanaged" }, {}).readopt.enabled);
  assert.ok(!act({ ...g, state: "awaiting-commit" }, {}).readopt.enabled);
  assert.ok(!L.ociActions(g, { admin: false }).find((a) => a.id === "readopt").enabled);
  assert.ok(!act({ state: "awaiting-commit", binds: [] }, { stale: true }).commit.enabled);
  assert.ok(!act({ state: "awaiting-commit", binds: [] }, { pending: true }).rollback.enabled);
  assert.match(L.confirmText("readopt", { name: "app1", reference: "a:1" }, { reference: "a:2", digest: null }), /Re-adopt app1 as a:2.*replaces the recorded image \(a:1\)/);
});

test("adopt body, plan key, rows, hrefs", () => {
  assert.deepEqual(L.adoptBody(" nginx:1 ", ""), { reference: "nginx:1", digest: null });
  assert.deepEqual(L.adoptBody("nginx:1", "sha256:ab"), { reference: "nginx:1", digest: "sha256:ab" });
  assert.equal(L.adoptBody("", ""), null);
  assert.equal(L.adoptBody("a b", ""), null);
  assert.notEqual(L.planKey(og()), L.planKey(og({ state: "awaiting-commit" })));
  assert.notEqual(L.planKey(og()), L.planKey(og({ latest: { platform_digest: "sha256:c" } })));
  assert.deepEqual(L.ociRows({ guests: [og({ host: "b", vmid: 1 }), og({ host: "a", vmid: 9 }), og({ host: "a", vmid: 2 })] }).map((r) => r.host + r.vmid), ["a2", "a9", "b1"]);
  assert.equal(L.ociHref("pve 1", 5), "#/updates/pve%201/5");
});
