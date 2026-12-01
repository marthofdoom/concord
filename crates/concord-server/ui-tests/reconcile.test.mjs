// The repaint's matching of old nodes to new ones (assets/dom.js), where it
// matters most: the node the person is in. It is never moved, replaced or
// removed (the shim, like a browser, drops the focus of a node that leaves its
// place), a node inserted or removed before it shifts nothing, a keyed row
// keeps its own nodes through a re-sort, and no handler of an earlier repaint
// can act on data the page has since replaced. Then the same in the real
// app.js: the placement form's save, the bind classification, the Updates
// page's typed fields, the guests table and the "paused" note.
import test from "node:test";
import assert from "node:assert/strict";
import { Element, all, button, installDom, makeTimers, settle, text } from "./support/dom-shim.mjs";
import { bootApp, placementFx } from "./support/boot.mjs";
import { listen, patch, paused, rendered } from "../assets/dom.js";

function h(tag, props = {}, ...kids) {
  const el = new Element(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) listen(el, k.slice(2), v);
    else if (k in el) el[k] = v;
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== false) el.append(typeof kid === "string" ? document.createTextNode(kid) : kid);
  rendered(el);
  return el;
}
const setup = () => installDom({ hash: "#/", fetchImpl: async () => ({}), timers: makeTimers() });
const tags = (root) => root.children.map((c) => c.tagName).join(" ");

test("a node inserted before the focused form shifts nothing: one form, the same one, still focused", () => {
  setup();
  const build = (extra) => [h("h2", { text: "P" }), extra ? h("ul", {}, h("li", { text: "hostpci0" })) : null, h("h3", { text: "Each host" }), h("div", { text: "table" }), h("form", {}, h("input", { type: "text" }))];
  const root = h("div");
  patch(root, build(false));
  const form = root.children[3], input = form.children[0];
  input.focus();
  patch(root, build(true));
  assert.equal(tags(root), "H2 UL H3 DIV FORM");
  assert.equal(root.children[4], form);
  assert.equal(document.activeElement, input);
  assert.equal(text(root.children[2]), "Each host");
});

test("a node removed before the focused form shifts nothing either", () => {
  setup();
  const build = (note) => [note ? h("p", { text: "Saved." }) : null, h("h3", { text: "Rules" }), h("form", {}, h("input", { type: "text" }))];
  const root = h("div");
  patch(root, build(true));
  const form = root.children[2], input = form.children[0];
  input.focus();
  patch(root, build(false));
  assert.equal(tags(root), "H3 FORM");
  assert.equal(root.children[1], form);
  assert.equal(document.activeElement, input);
});

test("the focused form takes the latest handler; one the page has dropped stays inert until left, then goes", () => {
  setup();
  const log = [];
  const build = (n, withForm = true) => [h("p", { text: "v" + n }), withForm ? h("form", { onsubmit: () => log.push("v" + n) }, h("input", { type: "text" })) : null];
  const root = h("div");
  patch(root, build(1));
  const form = root.children[1], input = form.children[0];
  input.focus();
  patch(root, [h("p", { text: "Saved." }), ...build(2)]);
  assert.equal(all(root, (e) => e.tagName === "FORM").length, 1);
  form.dispatch("submit");
  assert.deepEqual(log, ["v2"], "the kept form runs the handler built from the latest data");
  // The page drops the form while the person is still in it.
  patch(root, build(3, false));
  assert.ok(root.contains(input));
  assert.equal(document.activeElement, input);
  let stopped = false;
  form.dispatch("submit", { preventDefault() { stopped = true; } });
  assert.deepEqual(log, ["v2"], "its old handler does not run");
  assert.ok(stopped, "and the browser's own submit is stopped");
  input.blur();
  patch(root, build(3, false));
  assert.equal(tags(root), "P");
});

test("keyed rows: a re-sort moves each row's own nodes, and the focused button stays with its own row", () => {
  setup();
  const log = [];
  const rows = (order) => [h("tbody", {}, order.map((k) => h("tr", { "data-key": k }, h("td", { text: k }), h("td", {}, h("button", { type: "button", text: "Remove", onclick: () => log.push(k) })))))];
  const root = h("div");
  patch(root, rows(["a", "b", "c"]));
  const tbody = root.children[0];
  const [ra, rb, rc] = tbody.children;
  const bButton = rb.children[1].children[0];
  bButton.focus();
  // b moves to the top: the others are moved around it, it is not moved.
  patch(root, rows(["b", "c", "a"]));
  assert.deepEqual(tbody.children, [rb, rc, ra]);
  assert.equal(document.activeElement, bButton);
  assert.equal(text(bButton.parentNode.parentNode.children[0]), "b");
  bButton.click();
  assert.deepEqual(log, ["b"]);
});

test("a selection holds the repaint and says so; the repaint catches up and the note goes once it is dropped", () => {
  const { doc } = setup();
  const root = h("div");
  patch(root, h("p", { text: "old" }));
  doc.selection = { nodes: [root.children[0].children[0]] };
  patch(root, h("p", { text: "new" }));
  assert.equal(text(root), "old");
  assert.equal(paused(), true);
  doc.selection = null;
  patch(root, h("p", { text: "new" }));
  assert.equal(text(root), "new");
  assert.equal(paused(), false);
});

test("an opened <details> stays open through a repaint", () => {
  setup();
  const root = h("div");
  patch(root, h("details", {}, h("summary", { text: "More" })));
  root.children[0].setAttribute("open", "");
  patch(root, h("details", {}, h("summary", { text: "More" })));
  assert.equal(root.children[0].getAttribute("open"), "");
});

// ---- the real app ----

const guest = (vmid, extra = {}) => ({
  vmid, kind: "qemu", node: "h1", name: "g" + vmid, status: "running", cpus: 1, mem: 1, maxmem: 2, uptime: 5, template: false, tags: [], stale: false,
  config: { cores: 1 }, config_omitted: [], config_restricted: false, ...extra,
});
const estate = (guests) => ({
  cycle: 1, taken_at: Math.floor(Date.now() / 1000), conflicts: [],
  hosts: [{ name: "h1", status: "ok", guests, last_success: 1 }, { name: "h2", status: "ok", guests: [], last_success: 1 }],
});
const placementPanel = (t) => all(t.root, (e) => e.tagName === "SECTION" && e.getAttribute("aria-label") === "Placement")[0];
const type = (input, v) => { input.value = v; input.dispatch("input"); };

test("placement: Enter in Reason saves, shows Saved., keeps one form with the focus, and the next save builds on the saved rule", async () => {
  let view = placementFx("floating");
  const puts = [];
  const t = await bootApp({
    hash: "#/guests/h1/101",
    routes: {
      "GET /api/v1/estate": { status: 200, body: estate([guest(101)]) },
      "GET /api/v1/guests/h1/101": { status: 200, body: guest(101) },
      "GET /api/v1/guests/h1/101/placement": () => ({ status: 200, body: view }),
      "PUT /api/v1/guests/h1/101/placement": (call) => {
        puts.push(call.body);
        if (call.body.version !== view.rules_version) return { status: 409, body: { error: "changed" } };
        const rules = call.body.rules.map((r) => ({ created_at: 0, created_by: "someone", evidence: "", hosts: r.hosts || [], group: r.group, kind: r.kind, reason: r.reason, recovery_override: !!r.recovery_override, source: "user" }));
        view = { ...view, rules_version: view.rules_version + 1, rules };
        return { status: 200, body: view };
      },
      "GET /api/v1/placement/orphans": { status: 200, body: { orphans: [] } },
      "GET /api/v1/guests/h1/101/lease": { status: 200, body: { lease: null } },
    },
  });
  await settle();
  const panel = placementPanel(t);
  const form = all(panel, (e) => e.tagName === "FORM")[0];
  const kind = all(form, (e) => e.tagName === "SELECT")[0];
  kind.value = "anti";
  kind.dispatch("change");
  await settle();
  const [group, reason] = all(form, (e) => e.tagName === "INPUT");
  type(group, "db");
  reason.focus();
  type(reason, "split");
  form.dispatch("submit");
  await settle();
  assert.equal(puts.length, 1);
  assert.equal(all(panel, (e) => e.tagName === "FORM").length, 1, "one form, not a second one appended");
  assert.match(text(panel), /Saved\./);
  assert.match(text(panel), /anti\s*group db\s*split/);
  assert.ok(panel.contains(reason));
  assert.equal(document.activeElement, reason, "the field stays focused through the save's repaint");
  assert.equal(reason.value, "", "and the draft is cleared");
  // A second Enter: the rule just saved is part of what it sends.
  kind.value = "prefer";
  kind.dispatch("change");
  await settle();
  type(all(form, (e) => e.tagName === "INPUT")[0], "h1");
  reason.focus();
  form.dispatch("submit");
  await settle();
  assert.equal(puts.length, 2);
  assert.equal(puts[1].version, 2);
  assert.ok(puts[1].rules.some((r) => r.kind === "anti" && r.group === "db"), "the rule saved first is kept: " + JSON.stringify(puts[1].rules));
});

test("bind classification: each select records the person's choice, through repaints, and Save sends them", async () => {
  const fx = (await import("node:fs")).readFileSync(new URL("./fixtures/oci/detail.json", import.meta.url), "utf8");
  const detail = JSON.parse(fx).body;
  const g = { ...detail, binds: detail.binds.map((b, i) => (i < 2 ? { ...b, class: "unclassified" } : b)) };
  const t = await bootApp({
    hash: "#/updates/h1/120",
    routes: {
      "GET /api/v1/estate": { status: 200, body: estate([]) },
      "GET /api/v1/oci": { status: 200, body: { hosts: [], guests: [] } },
      "GET /api/v1/oci/h1/120": { status: 200, body: g },
      "POST /api/v1/oci/h1/120/binds": { status: 200, body: { guest: g } },
    },
  });
  await settle();
  const pick = async (i, v) => {
    const s = all(t.main(), (e) => e.tagName === "SELECT" && /^Class for/.test(e.getAttribute("aria-label") || ""))[i];
    s.value = v;
    s.dispatch("change");
    await settle();
  };
  await pick(0, "config");
  await pick(1, "bulk");
  const save = button(t.main(), "Save classification");
  assert.ok(save && !save.disabled, "both choices were recorded");
  save.click();
  await settle();
  const post = t.calls.find((c) => c.method === "POST" && c.path.endsWith("/binds"));
  assert.deepEqual(post.body, { mp0: "config", mp1: "bulk" });
});

test("Updates page: a field being typed in keeps its node, focus and text through a rebuild", async () => {
  const fx = (await import("node:fs")).readFileSync(new URL("./fixtures/oci/detail.json", import.meta.url), "utf8");
  const detail = JSON.parse(fx).body;
  let g = detail;
  const t = await bootApp({
    hash: "#/updates/h1/120",
    routes: {
      "GET /api/v1/estate": { status: 200, body: estate([]) },
      "GET /api/v1/oci": { status: 200, body: { hosts: [], guests: [] } },
      "GET /api/v1/oci/h1/120": () => ({ status: 200, body: g }),
    },
  });
  await settle();
  for (const name of ["reference", "reuse_backup_hours"]) {
    const input = all(t.main(), (e) => e.tagName === "INPUT" && e.name === name)[0];
    input.focus();
    type(input, name === "reference" ? "docker.io/library/app1:3" : "6");
    // New data: the page is rebuilt around the field.
    g = { ...g, recorded_at: (g.recorded_at || 0) + 60 };
    t.hide(false);
    await settle();
    assert.ok(t.main().contains(input), name + " is still on the page");
    assert.equal(document.activeElement, input, name + " kept the focus");
    assert.equal(input.value, name === "reference" ? "docker.io/library/app1:3" : "6");
  }
});

test("guests table: a re-sort keeps the focused link with its own guest (host and VMID)", async () => {
  let up = [10, 20];
  const t = await bootApp({
    hash: "#/guests?sort=uptime",
    routes: {
      "GET /api/v1/estate": () => ({ status: 200, body: estate([guest(101, { uptime: up[0] }), guest(102, { uptime: up[1] })]) }),
      "GET /api/v1/placement/orphans": { status: 200, body: { orphans: [] } },
    },
  });
  await settle();
  const link = all(t.main(), (e) => e.tagName === "A" && e.href === "#/guests/h1/101")[0];
  assert.ok(link);
  const row = link.parentNode.parentNode;
  assert.equal(row.parentNode.children[0], row, "101 sorts first");
  link.focus();
  up = [30, 20];
  t.hide(false);
  await settle();
  assert.equal(row.parentNode.children[1], row, "101 now sorts second, with its own row");
  assert.equal(document.activeElement, link);
  assert.equal(link.href, "#/guests/h1/101");
});

test("the Updated line says it is paused while text is selected in a panel, and stops once it is dropped", async () => {
  const t = await bootApp({
    hash: "#/guests/h1/101",
    routes: {
      "GET /api/v1/estate": { status: 200, body: estate([guest(101)]) },
      "GET /api/v1/guests/h1/101": { status: 200, body: guest(101) },
      "GET /api/v1/guests/h1/101/placement": { status: 200, body: placementFx("floating") },
      "GET /api/v1/placement/orphans": { status: 200, body: { orphans: [] } },
      "GET /api/v1/guests/h1/101/lease": { status: 200, body: { lease: null } },
    },
  });
  await settle();
  const updated = () => text(t.root.querySelector(".updated"));
  assert.doesNotMatch(updated(), /paused/);
  const cell = all(placementPanel(t), (e) => e.tagName === "TH").find((e) => text(e) === "h2");
  document.selection = { nodes: [cell.children[0]] };
  t.hide(false);
  await settle();
  t.hide(false);
  await settle();
  assert.match(updated(), /paused while text is selected/);
  document.selection = null;
  t.hide(false);
  await settle();
  t.hide(false);
  await settle();
  assert.doesNotMatch(updated(), /paused/);
});
