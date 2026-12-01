// The console's periodic refresh, in the real app.js: it must bring new data
// to the page without taking focus, typed text, an open dropdown or a text
// selection from the person using it.
import test from "node:test";
import assert from "node:assert/strict";
import { all, settle, text } from "./support/dom-shim.mjs";
import { bootApp, placementFx } from "./support/boot.mjs";

const guest = (vmid) => ({
  vmid, kind: "qemu", node: "h1", name: "g" + vmid, status: "running", cpus: 1, mem: 1, maxmem: 2, uptime: 5, template: false, tags: [], stale: false,
  config: { cores: 1 }, config_omitted: [], config_restricted: false,
});
const estate = (uptime) => ({
  cycle: 1, taken_at: Math.floor(Date.now() / 1000), conflicts: [],
  hosts: [{ name: "h1", status: "ok", guests: [{ ...guest(101), uptime }], last_success: 1 }, { name: "h2", status: "ok", guests: [], last_success: 1 }],
});

async function open() {
  const answers = { placement: placementFx("floating"), uptime: 5 };
  const t = await bootApp({
    hash: "#/guests/h1/101",
    routes: {
      "GET /api/v1/estate": () => ({ status: 200, body: estate(answers.uptime) }),
      "GET /api/v1/guests/h1/101/placement": () => ({ status: 200, body: answers.placement }),
      "GET /api/v1/guests/h1/101": () => ({ status: 200, body: guest(101) }),
      "GET /api/v1/placement/orphans": { status: 200, body: { orphans: [] } },
      "GET /api/v1/guests/h1/101/lease": { status: 200, body: { lease: null } },
    },
  });
  await settle();
  const form = all(t.root, (e) => e.tagName === "FORM")[0];
  assert.ok(form, "an admin has the rule form");
  const real = Date.now;
  let skew = 0;
  Date.now = () => real() + skew;
  // One refresh as the 5 s timer would run it, with the panels' reload due.
  const refresh = async () => { skew += 10000; t.hide(false); await settle(); };
  return { t, form, answers, refresh, restore: () => { Date.now = real; } };
}
const placementPanel = (t) => all(t.root, (e) => e.tagName === "SECTION" && e.getAttribute("aria-label") === "Placement")[0];

test("a refresh brings new data and leaves the field being typed in as it was", async () => {
  const { t, form, answers, refresh, restore } = await open();
  try {
    const [hosts, reason] = all(form, (e) => e.tagName === "INPUT");
    reason.focus();
    reason.value = "half a sent";
    reason.dispatch("input", { target: reason });
    const before = t.calls.length;
    answers.placement = placementFx("tied");
    answers.uptime = 99;
    await refresh();
    assert.ok(t.calls.slice(before).some((c) => c.path.endsWith("/placement")), "the placement was read again");
    assert.match(text(placementPanel(t)), /Hardware-tied/, "the new answer is shown");
    const again = all(placementPanel(t), (e) => e.tagName === "INPUT");
    assert.equal(again[0], hosts);
    assert.equal(again[1], reason);
    assert.equal(document.activeElement, reason);
    assert.equal(reason.value, "half a sent");
  } finally { restore(); }
});

test("a dropdown being used keeps its node, its choice and its options through a refresh", async () => {
  const { t, form, answers, refresh, restore } = await open();
  try {
    const sel = all(form, (e) => e.tagName === "SELECT")[0];
    sel.value = "anti";
    sel.dispatch("change", { target: sel });
    await settle();
    const kind = all(placementPanel(t), (e) => e.tagName === "SELECT")[0];
    assert.equal(kind, sel, "choosing a kind repaints the form without replacing the dropdown");
    assert.equal(kind.value, "anti");
    kind.focus();
    answers.placement = placementFx("pinned");
    await refresh();
    const now = all(placementPanel(t), (e) => e.tagName === "SELECT")[0];
    assert.equal(now, kind);
    assert.equal(now.value, "anti");
    assert.equal(document.activeElement, kind);
    assert.match(text(placementPanel(t)), /licence/, "the rest of the panel moved on");
  } finally { restore(); }
});

test("a panel with text selected in it waits, whole, until it is let go", async () => {
  const { t, answers, refresh, restore } = await open();
  try {
    const cell = all(placementPanel(t), (e) => e.tagName === "TD" || e.tagName === "TH").find((e) => /h2/.test(text(e)));
    const node = cell.children[0];
    const was = node.data;
    document.selection = { nodes: [node] };
    answers.placement = placementFx("tied");
    await refresh();
    assert.ok(t.root.contains(node), "the selected text is still on the page");
    assert.equal(node.data, was, "its text was not rewritten");
    assert.doesNotMatch(text(placementPanel(t)), /Hardware-tied/, "and no part of the new answer was shown beside it");
    document.selection = null;
    await refresh();
    assert.match(text(placementPanel(t)), /Hardware-tied/);
  } finally { restore(); }
});

test("the once-a-second repaint does not ask the server again", async () => {
  const { t, restore } = await open();
  try {
    const n = t.calls.filter((c) => c.path.endsWith("/placement")).length;
    for (let i = 0; i < 5; i++) { t.hide(false); await settle(); }
    assert.equal(t.calls.filter((c) => c.path.endsWith("/placement")).length, n);
  } finally { restore(); }
});
