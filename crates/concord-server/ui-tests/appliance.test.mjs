// The appliance node card: the pure helpers, and the real app.js drawing the server's own answers
// (fixtures/appliance/, kept in step by the Rust test `ui_fixtures_are_what_the_server_answers`
// in tests/appliance_card.rs) on the hosts page and a host's page. Every readout is checked
// against what the server says, so a key the page reads wrongly shows up as a blank or
// "undefined" here. `concordctl appliance` prints the same facts in the same words; the strings
// pinned here are pinned there too (crates/concordctl/src/appliance.rs).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as A from "../assets/appliance.js";
import { all, button, text } from "./support/dom-shim.mjs";
import { bootApp } from "./support/boot.mjs";

const fx = (n) => JSON.parse(readFileSync(new URL(`./fixtures/appliance/${n}.json`, import.meta.url), "utf8"));
const now = Math.floor(Date.now() / 1000);
const estate = () => ({
  cycle: 1, taken_at: now, conflicts: [],
  hosts: [
    { name: "h1", status: "ok", guests: [], last_success: now, pve_version: "9.2.21", arch: "amd64" },
    { name: "sg1100", kind: "appliance", status: "ok", guests: [], last_success: now, pve_version: "0.3.2", arch: "arm64" },
  ],
});
const noBlank = (s) => assert.doesNotMatch(s, /undefined|null|\[object|NaN/);

async function page(hash, { role = "admin", list = "list_alerts", extra = {} } = {}) {
  const f = fx(list);
  const t = await bootApp({
    role, hash,
    routes: {
      "GET /api/v1/estate": { status: 200, body: estate() },
      "GET /api/v1/appliances": { status: f.status, body: f.body },
      ...extra,
    },
  });
  await new Promise((r) => setImmediate(r));
  const card = () => all(t.root, (e) => e.tagName === "SECTION" && e.getAttribute("aria-label") === "Appliance sg1100")[0];
  return { t, card, body: () => text(card()) };
}

// ---- pure helpers ----

test("levels read as a glyph and a word", () => {
  assert.deepEqual(A.levelBadge("alert"), { cls: "bad", glyph: "✕", text: "alert" });
  assert.deepEqual(A.levelBadge("warning"), { cls: "warn", glyph: "▲", text: "warning" });
  assert.equal(A.levelBadge("critical").text, "critical");
  assert.equal(A.stateBadge("ONLINE").cls, "ok");
  assert.equal(A.stateBadge("DEGRADED").cls, "bad");
});

test("the words of the card, as concordctl says them", () => {
  assert.equal(A.fmtMbps(480), "480 Mbit/s");
  assert.equal(A.fmtMbps(null), "not known");
  assert.equal(A.boardText({ model: "Netgate 1100", soc: "Marvell Armada 3720", arch: "arm64", cpus: 2, ram_bytes: 1 << 30 }),
    "Netgate 1100, Marvell Armada 3720, arm64, 2 CPUs, 1.00 GiB RAM");
  assert.equal(A.slotText({ slot: "A", version: "1.0.1", installed_at: 100, booted: true, active: true, trial: false }, 7300),
    "A: 1.0.1, installed 2h 0m ago (booted, confirmed)");
  assert.equal(A.slotText({ slot: "B", version: null, installed_at: null, booted: false, active: false, trial: true }, 0),
    "B: version not known (set to try next boot)");
  assert.equal(A.trialText({ booted_trial: false, trial: null, state: "valid" }), "no trial pending");
  assert.equal(A.trialText({ booted_trial: true, trial: "B", trial_tries_left: 2, state: "invalid" }),
    "this boot is an unconfirmed trial; slot B is set to be tried on the next boot (2 tries left); boot state invalid");
  assert.equal(A.healthText({ healthy: true, failing: [] }), "healthy");
  assert.equal(A.healthText({ healthy: false, failing: [{ name: "state_rw", detail: "read-only" }] }), "not healthy: state_rw (read-only)");
  assert.equal(A.healthText({ healthy: false, failing: [] }), "not healthy");
  const m = { mem_total: 1 << 30, os_used: 100 << 20, agent_rss: 5 << 20, guests_maxmem_sum: 384 << 20, unallocated: 400 << 20, arc_size: 0, arc_max: 256 << 20 };
  assert.equal(A.memoryText(m), "100.0 MiB OS, 5.00 MiB agent, 384.0 MiB guests (at their maximum), 400.0 MiB unallocated, of 1.00 GiB");
  assert.equal(A.arcText(m), "0 B in use, limit 256.0 MiB");
  assert.equal(A.poolText({ alloc: 2 * 1024 ** 3, size: 6 * 1024 ** 3 }), "2.00 GiB used of 6.00 GiB");
  assert.equal(A.LABELS.temps, "Temperatures");
});

test("what a fetch and an acknowledgement mean", () => {
  const ok = fx("list_alerts");
  assert.equal(A.appliancesResult(ok.status, ok.body).data.length, 1);
  assert.equal(A.appliancesResult(200, { nope: 1 }).data, null);
  assert.match(A.appliancesResult(0, null).error, /no answer/);
  assert.equal(A.appliancesResult(503, { error: "starting" }).error, "starting");
  assert.equal(A.ackOutcome(200, fx("ack_ok").body).ok, true);
  for (const n of ["ack_not_supported", "ack_readonly", "ack_stale", "ack_not_ackable"]) {
    const f = fx(n), o = A.ackOutcome(f.status, f.body);
    assert.equal(o.ok, false, n);
    assert.ok(o.text.startsWith("Not acknowledged: "), o.text);
  }
  // A 200 that does not say it was acknowledged is not a success.
  assert.equal(A.ackOutcome(200, {}).ok, false);
  assert.equal(A.ackPath("a b"), "/api/v1/hosts/a%20b/appliance/ack");
});

// ---- the pages ----

test("the hosts page lists the kind and the architecture and draws the card under the table", async () => {
  const { t, body } = await page("#/hosts");
  const head = all(t.root, (e) => e.tagName === "TH" && e.scope === "col").map(text);
  assert.deepEqual(head.slice(0, 4), ["Host", "Kind", "Status", "Arch"]);
  const rows = all(t.root, (e) => e.tagName === "TR" && e.getAttribute("data-key") === "sg1100");
  assert.match(text(rows[0]), /sg1100appliance.*arm64/);
  assert.match(text(all(t.root, (e) => e.tagName === "TR" && e.getAttribute("data-key") === "h1")[0]), /h1pve.*amd64/);
  const b = body();
  noBlank(b);
  assert.match(b, /update to slot A rolled back/);
  assert.match(b, /pool tank is DEGRADED: usb-DISK_B/);
  assert.match(b, /Example Board 1, Example SoC, amd64, 2 CPUs/);
  assert.match(b, /Temperatures.*status page shows them/);
});

test("a host's page draws the same card: slots, trial, pools with state and link speed, alerts", async () => {
  const { body, t } = await page("#/hosts/sg1100");
  const b = body();
  noBlank(b);
  assert.match(b, /B: version not known \(booted, confirmed\)/);
  assert.match(b, /A: version not known/);
  assert.match(b, /no trial pending/);
  // The slow link, and the disk that was lost, in the pool's row.
  assert.match(b, /tank.*DEGRADED.*480 Mbit\/s.*usb-DISK_A ONLINE.*usb-DISK_B UNAVAIL/);
  assert.match(b, /scratch.*ONLINE.*480 Mbit\/s/);
  assert.match(b, /pool tank has a disk linked at 480 Mbit\/s, below the board's fastest USB port \(5000 Mbit\/s\)/);
  // The host's own facts carry the kind and arch.
  assert.match(text(t.main()), /Kindappliance/);
  assert.match(text(t.main()), /Architecturearm64/);
});

test("every row of every list is keyed by identity, never by position", async () => {
  const { card } = await page("#/hosts/sg1100");
  const c = card();
  const rows = all(c, (e) => e.tagName === "LI" || (e.tagName === "TR" && e.parentNode.tagName === "TBODY"));
  assert.ok(rows.length >= 8, rows.length);
  for (const r of rows) assert.ok(r.getAttribute("data-key"), "unkeyed row: " + text(r));
  const keys = rows.map((r) => r.getAttribute("data-key"));
  assert.ok(keys.includes("1111") && keys.includes("2222"), "pools are keyed by guid: " + keys);
  assert.ok(keys.includes("trial_failed/trial_failed:A") && keys.includes("pool_slow_link/pool_slow_link:1111"), "alerts by kind and id: " + keys);
  assert.ok(!keys.some((k) => /^\d+$/.test(k) && !["1111", "2222"].includes(k)), "no bare index: " + keys);
  assert.equal(new Set(keys).size, keys.length, "keys are unique");
});

test("an admin acknowledges: it asks first, sends the alert's id, says so and asks the server again", async () => {
  const f = fx("ack_ok");
  const { t, card } = await page("#/hosts/sg1100", { extra: { "POST /api/v1/hosts/sg1100/appliance/ack": { status: f.status, body: f.body } } });
  const btns = all(card(), (e) => e.tagName === "BUTTON" && e.textContent === "Acknowledge");
  // Only the one acknowledgeable alert has the button.
  assert.equal(btns.length, 1);
  const before = t.calls.filter((c) => c.path === "/api/v1/appliances").length;
  btns[0].click();
  await new Promise((r) => setImmediate(r));
  assert.match(t.win.confirms[0], /Acknowledge "update to slot A rolled back" on sg1100\?/);
  await new Promise((r) => setImmediate(r));
  const post = t.calls.filter((c) => c.method === "POST");
  assert.equal(post.length, 1);
  assert.equal(post[0].path, "/api/v1/hosts/sg1100/appliance/ack");
  assert.deepEqual(post[0].body, { alert: "trial_failed:A" });
  assert.match(text(card()), /Acknowledged\. The board clears every acknowledgeable alert together/);
  assert.ok(t.calls.filter((c) => c.path === "/api/v1/appliances").length > before, "the card was asked for again");
});

test("declining the confirmation sends nothing", async () => {
  const { t, card } = await page("#/hosts/sg1100");
  t.win.confirmAnswer = false;
  all(card(), (e) => e.tagName === "BUTTON" && e.textContent === "Acknowledge")[0].click();
  await new Promise((r) => setImmediate(r));
  assert.equal(t.calls.filter((c) => c.method === "POST").length, 0);
});

test("a refusal is shown as such, with the server's reason", async () => {
  for (const n of ["ack_not_supported", "ack_stale", "ack_not_ackable"]) {
    const f = fx(n);
    const { t, card } = await page("#/hosts/sg1100", { extra: { "POST /api/v1/hosts/sg1100/appliance/ack": { status: f.status, body: f.body } } });
    all(card(), (e) => e.tagName === "BUTTON" && e.textContent === "Acknowledge")[0].click();
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));
    assert.ok(text(card()).includes("Not acknowledged: " + f.body.error), n + ": " + text(card()));
  }
});

test("a read-only user sees the alert and no button", async () => {
  const { card } = await page("#/hosts/sg1100", { role: "readonly" });
  assert.equal(all(card(), (e) => e.tagName === "BUTTON").length, 0);
  assert.match(text(card()), /update to slot A rolled back.*\(an admin can acknowledge it\)/);
});

test("a card that could not be read is shown old, with the reason, and the last card is kept", async () => {
  const { body } = await page("#/hosts/sg1100", { list: "list_stale" });
  const b = body();
  noBlank(b);
  assert.match(b, /Not current\. The board's card could not be read in the last poll: request to PVE host timed out\. What follows is the last card read\./);
  assert.match(b, /update to slot A rolled back/);
});

test("a clean board says so, and a failing endpoint is the card's problem, not the page's", async () => {
  const clean = await page("#/hosts/sg1100", { list: "list_clean" });
  assert.match(clean.body(), /No alerts\./);
  assert.match(clean.body(), /No pool is imported\./);
  noBlank(clean.body());
  const down = await page("#/hosts/sg1100", { extra: { "GET /api/v1/appliances": { status: 500, body: { error: "the inventory failed" } } } });
  assert.match(down.body(), /The appliance card could not be loaded: the inventory failed\./);
  assert.match(text(down.t.main()), /Kindappliance/);
});

test("the card is repainted in place: the button keeps its node and focus while the list changes", async () => {
  const { t, card } = await page("#/hosts/sg1100");
  const btn = all(card(), (e) => e.tagName === "BUTTON" && e.textContent === "Acknowledge")[0];
  btn.focus();
  assert.equal(globalThis.document.activeElement, btn);
  // The next poll adds an alert before it and drops the pool alerts after it.
  const f = fx("list_alerts");
  const body = structuredClone(f.body);
  const c = body.appliances[0].card;
  const a = c.alerts.find((x) => x.id === "trial_failed:A");
  c.alerts = [{ id: "state_invalid", kind: "state_invalid", level: "critical", message: "no valid boot state on the board", ackable: false }, a];
  t.table["GET /api/v1/appliances"] = { status: 200, body };
  t.hide(true); t.hide(false);
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.match(text(card()), /no valid boot state on the board/);
  const now_ = all(card(), (e) => e.tagName === "BUTTON" && e.textContent === "Acknowledge")[0];
  assert.equal(now_, btn, "the same node");
  assert.equal(globalThis.document.activeElement, btn, "the focus stays");
});
