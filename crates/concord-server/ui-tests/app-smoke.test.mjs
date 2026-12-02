// Runs the real assets/app.js (view, route, form, job-polling and repaint code)
// against a DOM shim, fed with the server's captured answers
// (fixtures/oci/). What it covers: the Updates list, a guest's detail, the
// advanced options and the accept_image_defaults checkbox, the import panel
// (admin and read-only), the adopt note and re-adopt, the in-flight guard,
// job tracking (title, transient errors, hidden tab, leaving the page) and the
// import limits. What it does not: layout, CSS, real focus and form behaviour;
// browser-smoke.mjs drives a real Firefox over the same fixtures when one is installed.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { all, button, byTag, heading, installDom, makeTimers, settle, text } from "./support/dom-shim.mjs";

const assets = new URL("../assets/", import.meta.url);
const fx = (n) => JSON.parse(readFileSync(new URL(`./fixtures/oci/${n}.json`, import.meta.url), "utf8"));
const reply = (n) => { const f = fx(n); return { status: f.status, body: f.body }; };

// Loads a fresh copy of app.js (it keeps its state in module scope), with
// its absolute "/ui/logic.js" import pointed at the file.
async function boot({ role = "admin", hash = "#/updates", routes = {} }) {
  const timers = makeTimers();
  const calls = [];
  const table = {
    "GET /api/v1/session": { status: 200, body: { user: "someone", role } },
    "GET /api/v1/estate": { status: 200, body: { hosts: [], guests: [], taken_at: Math.floor(Date.now() / 1000) } },
    "GET /api/v1/oci": reply("list_adopted"),
    "GET /api/v1/oci/h1/120": reply("detail"),
    ...routes,
  };
  const fetchImpl = async (path, opts = {}) => {
    const method = opts.method || "GET";
    const call = { method, path, body: opts.body ? JSON.parse(opts.body) : undefined };
    calls.push(call);
    let r = table[`${method} ${path}`];
    if (typeof r === "function") r = await r(call);
    if (!r) r = { status: 404, body: { error: "no fixture for " + method + " " + path } };
    if (r.throws) throw new Error("network");
    return { status: r.status, ok: r.status >= 200 && r.status < 300, json: async () => { if (r.body === undefined) throw new Error("no body"); return r.body; } };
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
  await import(pathToFileURL(file).href);
  rmSync(dir, { recursive: true });
  await settle();
  return { ...dom, timers, calls, table, main: () => dom.root.querySelector("main") };
}

test("Updates list: hosts, guests, and the import panel for an admin", async () => {
  const t = await boot({});
  const m = t.main();
  assert.ok(heading(m, "Updates"));
  assert.ok(heading(m, "Hosts") && heading(m, "Guests"));
  const rows = byTag(m, "tr").map(text);
  assert.ok(rows.some((r) => r.includes("h1") && r.includes("enabled")), rows.join("|"));
  assert.ok(rows.some((r) => r.includes("h2") && r.includes("disabled") && r.includes("no [hosts.updates]")));
  const g = rows.find((r) => r.includes("app1"));
  assert.ok(g && g.includes("#120") && g.includes("update available") && g.includes("idle"), g);
  assert.ok(heading(m, "Import records"), "admin sees the import panel");
  assert.ok(all(m, (e) => e.tagName === "INPUT" && e.type === "file").length === 1);
});

test("Updates list: a read-only user gets the list but no import panel", async () => {
  const t = await boot({ role: "readonly" });
  const m = t.main();
  assert.ok(heading(m, "Guests"));
  assert.equal(heading(m, "Import records"), undefined);
  t.go("#/updates/h1/120");
  await settle();
  const acts = ["Check now", "Plan update", "Update…", "Commit…", "Roll back…", "Re-adopt…"].map((l) => button(t.main(), l));
  assert.ok(acts.every((b) => b && b.disabled), "every action is disabled for a reader");
  assert.match(text(t.main()), /signed in read-only/);
});

test("guest detail: image, last update, actions, plan, binds and history render", async () => {
  const t = await boot({ hash: "#/updates/h1/120" });
  const m = t.main();
  assert.ok(heading(m, "app1") || byTag(m, "h1").some((e) => text(e).includes("app1")));
  for (const h of ["Image", "Last update", "Actions", "Plan", "Bind mounts", "History"]) assert.ok(heading(m, h), h);
  assert.match(text(m), /No current plan/);
  assert.match(text(m), /mp0/);
  assert.ok(byTag(m, "details").length === 1 && /Advanced options/.test(text(byTag(m, "details")[0])));
  assert.ok(button(m, "Plan update") && !button(m, "Plan update").disabled);
  assert.ok(button(m, "Commit…").disabled);
});

test("accept_image_defaults is hidden until a plan refuses over the image's defaults, then offered", async () => {
  const t = await boot({
    hash: "#/updates/h1/120",
    routes: { "POST /api/v1/oci/h1/120/plan": { status: 200, body: { ok: false, refusals: ["cannot read the old image's config; accept the new image's defaults explicitly"], steps: [] } } },
  });
  const box = () => all(t.main(), (e) => e.tagName === "INPUT" && e.type === "checkbox")[0];
  const label = () => box().parentNode;
  assert.equal(label().hidden, true);
  button(t.main(), "Plan update").click();
  await settle();
  assert.equal(label().hidden, false);
  assert.match(text(t.main()), /plan refused/);
  assert.deepEqual(t.calls.filter((c) => c.method === "POST").map((c) => c.path), ["/api/v1/oci/h1/120/plan"]);
});

test("a plan that passes enables Update, and Update sends the plan's options after a confirm", async () => {
  const t = await boot({
    hash: "#/updates/h1/120",
    routes: {
      "POST /api/v1/oci/h1/120/plan": { status: 200, body: { ok: true, refusals: [], steps: ["take a backup", "swap the root"] } },
      "POST /api/v1/oci/h1/120/update": reply("update_accepted"),
      [`GET /api/v1/jobs/${fx("update_accepted").body.job}`]: { status: 200, body: { ...fx("job_failed").body, id: fx("update_accepted").body.job } },
    },
  });
  const hours = all(t.main(), (e) => e.tagName === "INPUT" && e.name === "reuse_backup_hours")[0];
  hours.value = "6";
  hours.dispatch("input");
  assert.ok(button(t.main(), "Update…").disabled);
  button(t.main(), "Plan update").click();
  await settle();
  assert.match(text(t.main()), /take a backup/);
  button(t.main(), "Update…").click();
  await settle();
  assert.match(t.win.confirms.at(-1), /Update app1/);
  const post = t.calls.find((c) => c.path.endsWith("/update"));
  assert.deepEqual(post.body, { reuse_backup_hours: 6 });
  // The job is titled by the server's kind and its failure is shown as the job's own.
  assert.ok(heading(t.main(), "Job: update"));
  assert.match(text(t.main()), /failed/);
});

test("adopt: the note shows what was recorded and the warnings; Re-adopt shows `replaces`", async () => {
  const t = await boot({
    hash: "#/updates/h1/120",
    routes: { "GET /api/v1/oci/h1/120": { status: 200, body: fx("list_unmanaged").body.guests.find((g) => g.vmid === 120) }, "POST /api/v1/oci/h1/120/adopt": reply("adopt") },
  });
  let m = t.main();
  const form = byTag(m, "form")[0];
  assert.ok(form, "unmanaged guest has the adopt form");
  const ref = all(form, (e) => e.tagName === "INPUT" && e.name === "reference")[0];
  ref.value = "docker.io/library/app1:1";
  ref.dispatch("input");
  form.dispatch("submit");
  await settle();
  assert.ok(heading(t.main(), "Adopted"));
  assert.match(text(t.main()), /Recorded docker\.io\/library\/app1:1/);
  assert.match(text(t.main()), /entrypoint differs/);

  // An adopted idle guest: Re-adopt asks first and shows what it replaces.
  const t2 = await boot({
    hash: "#/updates/h1/120",
    routes: { "POST /api/v1/oci/h1/120/adopt": reply("adopt_again") },
  });
  const re = button(t2.main(), "Re-adopt…");
  assert.ok(re && !re.disabled);
  re.click();
  await settle();
  assert.equal(t2.win.confirms.length, 0, "no reference yet: nothing is asked or sent");
  const ref2 = all(t2.main(), (e) => e.tagName === "INPUT" && e.name === "reference")[0];
  ref2.value = "docker.io/library/app1:2";
  ref2.dispatch("input");
  button(t2.main(), "Re-adopt…").click();
  await settle();
  assert.match(t2.win.confirms[0], /Re-adopt app1 as docker\.io\/library\/app1:2/);
  assert.match(text(t2.main()), /This replaces the earlier record at/);
});

test("a click while an action is in flight is ignored, and Commit is not enabled from stale state afterwards", async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const awaiting = { ...fx("detail").body, state: "awaiting-commit", reference: "docker.io/library/app1:2" };
  const t = await boot({
    hash: "#/updates/h1/120",
    routes: {
      "GET /api/v1/oci/h1/120": { status: 200, body: awaiting },
      "POST /api/v1/oci/h1/120/commit": async () => { await gate; return { status: 202, body: { job: "j1" } }; },
      "GET /api/v1/jobs/j1": { status: 200, body: { id: "j1", kind: "commit", state: "done", progress: [], result: "ok", error: null, host: "h1", vmid: 120 } },
    },
  });
  const commit = () => button(t.main(), "Commit…");
  assert.ok(!commit().disabled);
  commit().click();
  await settle();
  assert.ok(commit().disabled && button(t.main(), "Roll back…").disabled, "controls off while the POST is outstanding");
  commit().click();
  button(t.main(), "Roll back…").click();
  await settle();
  assert.equal(t.calls.filter((c) => c.method === "POST").length, 1);
  // The guest is "idle" again once the job ended; until that fetch lands, the buttons must not be enabled from the old state.
  t.table["GET /api/v1/oci/h1/120"] = { status: 200, body: { ...awaiting, state: "idle" } };
  release();
  await settle();
  assert.ok(button(t.main(), "Commit…").disabled, "Commit follows the fresh state");
  assert.match(text(t.main()), /Job: commit|done/);
});

test("Commit stays off while a refresh that started before the change lands, and follows the post-change fetch", async () => {
  const awaiting = { ...fx("detail").body, state: "awaiting-commit", reference: "docker.io/library/app1:2" };
  const t = await boot({
    hash: "#/updates/h1/120",
    routes: {
      "GET /api/v1/oci/h1/120": { status: 200, body: awaiting },
      "POST /api/v1/oci/h1/120/commit": { status: 202, body: { job: "j1" } },
      "GET /api/v1/jobs/j1": { status: 200, body: { id: "j1", kind: "commit", state: "done", progress: [], result: "ok", error: null, host: "h1", vmid: 120 } },
    },
  });
  const commit = () => button(t.main(), "Commit…");
  assert.ok(!commit().disabled, "awaiting-commit enables Commit");
  // Every guest fetch from here is held until released; both answer with the pre-change state.
  const gates = [];
  let k = 0;
  t.table["GET /api/v1/oci/h1/120"] = async () => {
    const i = k++;
    await new Promise((r) => { gates[i] = r; });
    return { status: 200, body: awaiting };
  };
  t.hide(true);
  t.hide(false); // a refresh starts now and its guest fetch is held
  await settle();
  assert.equal(k, 1, "one guest fetch is in flight");
  commit().click();
  await settle(); // the POST ends and the job ends: the state changed after that fetch began
  assert.equal(k, 1, "the follow-up round waits for the one in flight");
  assert.ok(commit().disabled && button(t.main(), "Roll back…").disabled, "Commit and Roll back are off as soon as the job ends, before any fetch lands");
  gates[0]();
  await settle();
  assert.equal(k, 2, "the follow-up round is now in flight");
  assert.ok(commit().disabled && button(t.main(), "Roll back…").disabled, "the pre-change answer must not enable Commit or Roll back");
  gates[1]();
  await settle();
  assert.ok(!commit().disabled, "the post-change fetch decides");
});

test("job poll answered 4xx or with an unknown state does not loop: a bounded number of requests per minute", async () => {
  const cases = [
    ["404", { status: 404, body: { error: "no such job" } }],
    ["403", { status: 403, body: { error: "forbidden" } }],
    ["unknown state", { status: 200, body: { id: "j9", kind: "check", state: "cancelled", progress: [] } }],
  ];
  for (const [name, answer] of cases) {
    let jobCalls = 0;
    const t = await boot({
      hash: "#/updates/h1/120",
      // Past 50 calls the job route never answers: a restored microtask-only re-track loop then stalls
      // and fails the polls() assertion instead of hanging the runner (it starves any test timeout).
      routes: { "GET /api/v1/oci/h1/120": { status: 200, body: { ...fx("detail").body, job: "j9" } }, "GET /api/v1/jobs/j9": async () => (++jobCalls > 50 ? new Promise(() => {}) : answer) },
    });
    const polls = () => t.calls.filter((c) => c.path === "/api/v1/jobs/j9").length;
    assert.match(text(t.main()), /state unknown/, name);
    assert.ok(polls() <= 2, name + ": no tight loop at the start, got " + polls());
    let elapsed = 0;
    for (let i = 0; i < 50 && elapsed < 60000; i++) {
      const due = t.timers.pending();
      if (!due.length) break;
      elapsed += Math.min(...due);
      await t.timers.fire(); await settle();
    }
    assert.ok(elapsed >= 30000, name + ": retries are spread out over time (" + elapsed + " ms)");
    assert.ok(polls() <= 8, name + ": " + polls() + " job polls in a minute");
    assert.ok(t.calls.length <= 60, name + ": " + t.calls.length + " requests in a minute");
  }
});

test("job polling: a failing poll is connection trouble, not a failed job, and recovers", async () => {
  const running = { id: "j2", kind: "check", state: "running", progress: [{ at: 1, msg: "asking the registry" }], result: null, error: null, host: "h1", vmid: 120 };
  let n = 0;
  const t = await boot({
    hash: "#/updates/h1/120",
    routes: {
      "POST /api/v1/oci/h1/120/check": { status: 202, body: { job: "j2" } },
      "GET /api/v1/jobs/j2": () => (++n === 1 ? { status: 503, body: { error: "store busy" } } : n === 2 ? { throws: true } : n === 3 ? { status: 200, body: running } : { status: 200, body: { ...running, state: "done", result: "up to date" } }),
    },
  });
  button(t.main(), "Check now").click();
  await settle();
  assert.match(text(t.main()), /connection trouble/);
  assert.doesNotMatch(text(t.main()), /✕ failed/);
  assert.ok(heading(t.main(), "Job: job") === undefined);
  const delays = [];
  for (let i = 0; i < 3; i++) { delays.push(...t.timers.pending()); await t.timers.fire(); await settle(); }
  assert.ok(delays[1] > delays[0], "backs off: " + delays);
  assert.match(text(t.main()), /done/);
  assert.ok(heading(t.main(), "Job: check"));
});

test("job polling pauses while the tab is hidden, resumes on return, and stops when the page is left", async () => {
  const running = { id: "j3", kind: "update", state: "running", progress: [], result: null, error: null, host: "h1", vmid: 120 };
  const t = await boot({
    hash: "#/updates/h1/120",
    routes: { "POST /api/v1/oci/h1/120/check": { status: 202, body: { job: "j3" } }, "GET /api/v1/jobs/j3": { status: 200, body: running } },
  });
  button(t.main(), "Check now").click();
  await settle();
  const polls = () => t.calls.filter((c) => c.path === "/api/v1/jobs/j3").length;
  assert.equal(polls(), 1);
  t.hide(true);
  await t.timers.fire(); await settle();
  assert.equal(polls(), 1, "no poll while hidden");
  t.hide(false);
  await settle();
  assert.equal(polls(), 2, "polls again on return");
  t.go("#/updates");
  await settle();
  await t.timers.fire(); await settle();
  assert.equal(polls(), 2, "no poll after leaving the guest's page");
});

test("import: a file is confirmed with its row count, posted once, and the result is shown", async () => {
  const t = await boot({ routes: { "POST /api/v1/oci/import": reply("import") } });
  const input = all(t.main(), (e) => e.tagName === "INPUT" && e.type === "file")[0];
  const body = JSON.stringify({ version: 1, guests: { "node1/120": {}, "node1/121": {}, "node9/130": {} } });
  input.files = [{ name: "records.json", size: body.length, text: async () => body }];
  const go = button(t.main(), "Import");
  go.click(); go.click();
  await settle();
  assert.equal(t.win.confirms.length, 1);
  assert.match(t.win.confirms[0], /Import 3 records from records\.json/);
  assert.equal(t.calls.filter((c) => c.path === "/api/v1/oci/import").length, 1);
  assert.match(text(t.main()), /Imported: 1 added, 1 kept, 1 skipped/);
  assert.ok(!go.disabled, "re-enabled when it ends");
});

test("import: declined confirm posts nothing; an oversized file is refused with the limit; 413 is explained", async () => {
  const t = await boot({ routes: { "POST /api/v1/oci/import": { status: 413, body: { raw: "length limit exceeded" } } } });
  const input = all(t.main(), (e) => e.tagName === "INPUT" && e.type === "file")[0];
  const body = JSON.stringify({ version: 1, guests: { "node1/120": {} } });
  input.files = [{ name: "r.json", size: body.length, text: async () => body }];
  t.win.confirmAnswer = false;
  button(t.main(), "Import").click();
  await settle();
  assert.equal(t.calls.filter((c) => c.path === "/api/v1/oci/import").length, 0);
  t.win.confirmAnswer = true;
  button(t.main(), "Import").click();
  await settle();
  assert.match(text(t.main()), /too large.*64 KiB/);
  input.files = [{ name: "big.json", size: 70 * 1024, text: async () => body }];
  button(t.main(), "Import").click();
  await settle();
  assert.match(text(t.main()), /too large to import: the server accepts at most 64 KiB/);
});

test("a guest held by another purpose says so on its Updates page", async () => {
  const d = reply("detail");
  d.body = { ...d.body, lease: { host: "h1", vmid: 120, purpose: "migration", instance: "feedfacefeedface", job: "m7", acquired: 1, expires: Math.floor(Date.now() / 1000) + 300, term: 1, expired: false, mine: false } };
  const t = await boot({ hash: "#/updates/h1/120", routes: { "GET /api/v1/oci/h1/120": d } });
  assert.match(text(t.main()), /Held for migration by another Concord/);
});
