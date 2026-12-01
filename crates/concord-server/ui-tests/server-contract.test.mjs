// The UI's logic, fed with real answers of the server's OCI routes. The
// fixtures were captured at PR #35 head 5da7c03 from crates/concord-server/tests/oci.rs (its
// router over a MockPve and a fake registry), not written by hand. To
// refresh them, dump `(status, body)` pairs from that test file again.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as L from "../assets/logic.js";

const fx = (name) => JSON.parse(readFileSync(new URL(`./fixtures/oci/${name}.json`, import.meta.url), "utf8"));
const out = (name) => { const f = fx(name); return L.ociOutcome(f.status, f.body); };

test("the list: hosts, a guest not adopted, and an adopted one with a latest", () => {
  const un = fx("list_unmanaged").body;
  assert.ok(un.hosts.every((h) => typeof h.host === "string" && typeof h.updates_enabled === "boolean"));
  const g0 = L.ociRows(un)[0];
  assert.equal(g0.state, "unmanaged");
  assert.equal(L.ociStateBadge(g0.state).text, "not adopted");
  const ad = L.ociRows(fx("list_adopted").body)[0];
  assert.equal(L.digestBadge(ad).text, "update available");
  assert.equal(L.ociStateBadge(ad.state).text, "idle");
  assert.equal(L.unclassifiedBinds(ad).length, 0);
  assert.ok(!ad.binds.some((b) => b.class === "unclassified"));
});

test("latest may be null; parked is a list; read-only binds need no class", () => {
  const f = fx("detail_running").body;
  assert.equal(f.latest, null);
  assert.equal(L.digestBadge(f).text, "not checked");
  assert.deepEqual(f.parked, []);
  assert.deepEqual(L.unclassifiedBinds(f).map((b) => b.mp), ["mp0", "mp1"]);
  const a = L.ociActions(f, { admin: true, planOk: false });
  assert.ok(a.every((x) => x.id === "adopt" || !x.enabled));
  assert.equal(L.ociStateBadge(f.state).text, "job running");
  assert.equal(f.job, fx("jobs_active").body.jobs[0].id);
});

test("detail has history entries the history table can show", () => {
  const d = fx("detail").body;
  assert.ok(d.history.length > 0);
  for (const e of d.history) assert.ok(typeof e.at === "number" && typeof e.kind === "string" && typeof e.result === "string");
  assert.equal(L.lastUpdateText(d.last, 0), "never");
});

test("adopt: recorded, reference, digest, warnings and what it replaces", () => {
  const a = out("adopt");
  assert.equal(a.kind, "adopted");
  assert.equal(a.recorded, true);
  assert.equal(a.replaces, null);
  assert.equal(a.warnings.length, 1);
  const r = out("adopt_again");
  assert.equal(r.kind, "adopted");
  assert.match(r.replaces, /^sha256:/);
  assert.equal(L.shortDigest(r.platform_digest).length, 12);
});

test("binds answers with the guest, not a plan", () => {
  const o = out("binds");
  assert.equal(o.kind, "guest");
  assert.equal(o.guest.state, "idle");
  assert.equal(L.unclassifiedBinds(o.guest).length, 0);
  assert.equal(out("binds_partial").guest.binds.filter((b) => b.class === "unclassified").length, 1);
  assert.equal(L.bindsBody(out("binds_partial").guest, { mp1: "bulk" }).mp1, "bulk");
});

test("check and update start jobs; a finished job and a failed job read right", () => {
  assert.equal(out("check_accepted").kind, "job");
  assert.equal(out("update_accepted").kind, "job");
  const done = fx("job_done");
  const d = L.jobOutcome(done.status, done.body);
  assert.equal(d.kind, "done");
  assert.match(d.result, /update available/);
  const bad = fx("job_failed");
  const f = L.jobOutcome(bad.status, bad.body);
  assert.equal(f.kind, "failed");
  assert.match(f.error, /no response registered/);
  assert.equal(f.progress[0].msg, "checking everything before the first change");
  assert.equal(L.jobOutcome(fx("jobs_active").status, { state: "running", progress: [] }).kind, "running");
});

test("a plan refused by the engine comes back in the plan shape", () => {
  const p = out("plan_refused");
  assert.equal(p.kind, "plan");
  assert.equal(p.ok, false);
  assert.equal(p.refusals.length, 1);
  assert.equal(L.wantsImageDefaults(p.refusals), false);
  // The engine's own wording when the old image's config cannot be fetched.
  assert.equal(L.wantsImageDefaults(["the old image's config cannot be fetched, so your own entrypoint and environment changes cannot be told from the image's; accept the new image's defaults explicitly to go on"]), true);
});

test("every error code is shown as a clear message", () => {
  const busy = out("busy");
  assert.equal(busy.kind, "busy");
  assert.equal(busy.job, fx("jobs_active").body.jobs[0].id);
  assert.match(busy.error, new RegExp(busy.job));
  const else_ = out("busy_elsewhere");
  assert.equal(else_.code, "busy_elsewhere");
  assert.match(else_.error, /Something else is working on this guest.*locked \(backup\)/);
  assert.equal(L.ociOutcome(409, { error: "x", code: "busy", job: null }).job, null);
  assert.match(L.ociOutcome(409, { error: "x", code: "busy", job: null }).error, /try again/i);
  assert.match(out("check_not_adopted").error, /not adopted yet/);
  assert.match(out("commit_no_update").error, /nothing to commit/);
  const dis = out("update_disabled");
  assert.match(dis.error, /not enabled on this host: updates are off on h2/);
  assert.match(L.ociOutcome(409, { code: "update_in_progress", error: "e" }).error, /already in progress/);
  assert.match(L.ociOutcome(409, { code: "refused", error: "guest 120 is not in pool p" }).error, /refused this: guest 120 is not in pool p/);
  assert.match(L.ociOutcome(409, { code: "config_hidden", error: "e" }).error, /configuration/);
  assert.match(L.ociOutcome(503, { code: "starting", error: "e" }).error, /still starting/);
  assert.match(L.ociOutcome(503, { code: "host_unknown", error: "e" }).error, /node is not known/);
  assert.equal(out("post_readonly").kind, "denied");
  assert.match(out("update_bad_body").error, /not what this endpoint takes/);
});

test("import: rows and summary, and what the UI sends", () => {
  const o = out("import");
  assert.equal(o.kind, "imported");
  assert.equal(L.importSummary(o.rows), "1 added, 1 kept, 1 skipped");
  assert.equal(out("import_bad").kind, "failed");
  assert.ok(L.importBody(JSON.stringify({ version: 1, guests: { "node1/121": {} } })).body);
  assert.ok(L.importBody("{").error);
  assert.ok(L.importBody(JSON.stringify({ version: 2, guests: {} })).error);
});

test("the UI's limits mirror the server's lib.rs constants", () => {
  const lib = readFileSync(new URL("../src/lib.rs", import.meta.url), "utf8");
  const body = lib.match(/const MAX_BODY: usize = (\d+) \* 1024;/);
  assert.ok(body, "MAX_BODY not found in lib.rs");
  assert.equal(L.IMPORT_MAX_BYTES, Number(body[1]) * 1024);
  const secs = lib.match(/const REQUEST_TIMEOUT: Duration = Duration::from_secs\((\d+)\);/);
  assert.ok(secs, "REQUEST_TIMEOUT not found in lib.rs");
  assert.equal(L.SERVER_REQUEST_TIMEOUT_MS, Number(secs[1]) * 1000);
  assert.ok(L.ACTION_TIMEOUT_MS > L.SERVER_REQUEST_TIMEOUT_MS);
});

test("the session role names are the server's: admin and readonly", () => {
  assert.equal(fx("session_reader").body.role, "readonly");
  const g = fx("detail").body;
  assert.ok(L.ociActions(g, { admin: false }).every((a) => !a.enabled));
});

test("plan options: only what was set, validated", () => {
  assert.equal(L.planOptions({ to: "", hours: "", accept: false }).body, null);
  assert.deepEqual(L.planOptions({ to: " docker.io/x:2 ", hours: "24", accept: true }).body, { to: "docker.io/x:2", reuse_backup_hours: 24, accept_image_defaults: true });
  assert.ok(L.planOptions({ hours: "0" }).error);
  assert.ok(L.planOptions({ hours: "1.5" }).error);
  assert.ok(L.planOptions({ to: "a b" }).error);
  assert.match(L.confirmText("update", { vmid: 1 }, { reuse_backup_hours: 6 }), /no new backup/);
  assert.match(L.confirmText("update", { vmid: 1 }, null), /backup is taken first/);
});
