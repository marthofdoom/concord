// The repaint's matching of old nodes to new ones (assets/dom.js), where it
// matters most: the node the person is in. It is never moved or replaced, and
// removed only once a successor has the focus (the shim, like a browser, drops
// the focus of a node that leaves its place), a node inserted or removed
// before it shifts nothing, a keyed row keeps its own nodes through a re-sort,
// and no handler of an earlier repaint can act on data the page has since
// replaced. Then what is the page's and what is the person's (an option's or
// a meter's value, a select's choice, a retired node, the focus passing on),
// and the same in the real app.js: the placement form's save and host select,
// the bind classification, the Updates page's typed fields and Adopt, the
// guests table and filters, the memory meter and the "paused" note.
import test from "node:test";
import assert from "node:assert/strict";
import { Element, all, button, installDom, makeTimers, settle, text } from "./support/dom-shim.mjs";
import { bootApp, placementFx } from "./support/boot.mjs";
import { assign, listen, patch, paused, rendered } from "../assets/dom.js";

function h(tag, props = {}, ...kids) {
  const el = new Element(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) listen(el, k.slice(2), v);
    else if (k in el) assign(el, k, v);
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

// ---- what is the page's and what is the person's ----

const opt = (v, chosen) => h("option", { value: v, selected: chosen === v, text: v || "All" });
const pairsOf = (sel) => sel.children.map((o) => o.value + "=" + text(o)).join(" ");

test("options that shift under a select keep each value with its label, and the choice with its value", () => {
  setup();
  const build = (vals) => [h("select", {}, vals.map((v) => opt(v)))];
  const root = h("div");
  patch(root, build(["", "a", "c"]));
  const sel = root.children[0];
  sel.value = "c";                               // the person chose c
  patch(root, build(["", "a", "b", "c"]));
  assert.equal(pairsOf(sel), "=All a=a b=b c=c");
  assert.equal(sel.value, "c", "the choice follows the value, not the node that carried it");
  assert.equal(text(sel.children.find((o) => o.selected)), "c");
});

test("a choice the page no longer offers falls to the page's own, unchanged, choice", () => {
  setup();
  const build = (vals) => [h("select", {}, vals.map((v) => opt(v, "a")))];
  const root = h("div");
  patch(root, build(["", "a", "c"]));
  const sel = root.children[0];
  sel.value = "c";
  patch(root, build(["", "a", "b"]));
  assert.equal(pairsOf(sel), "=All a=a b=b");
  assert.equal(sel.value, "a");
});

test("the page choosing an option it has just added is applied", () => {
  setup();
  const build = (vals, chosen) => [h("select", {}, vals.map((v) => opt(v, chosen)))];
  const root = h("div");
  patch(root, build(["", "a"], "a"));
  const sel = root.children[0];
  patch(root, build(["", "a", "z"], "z"));
  assert.equal(pairsOf(sel), "=All a=a z=z");
  assert.equal(sel.value, "z");
});

test("a focused select: its options wait while it is patched as a node, and shift correctly when patched directly", () => {
  setup();
  const root = h("div");
  patch(root, [h("select", {}, ["", "a", "c"].map((v) => opt(v)))]);
  const sel = root.children[0];
  sel.value = "c";
  sel.focus();
  patch(root, [h("select", {}, ["", "a", "b", "c"].map((v) => opt(v)))]);
  assert.equal(pairsOf(sel), "=All a=a c=c", "held while in use");
  assert.equal(sel.value, "c");
  // The guests filter bar patches the options of a select it keeps (app.js `fill`), focused or not.
  patch(sel, ["", "a", "b", "c"].map((v) => opt(v)));
  assert.equal(document.activeElement, sel);
  assert.equal(pairsOf(sel), "=All a=a b=b c=c");
  assert.equal(sel.value, "c");
  assert.equal(text(sel.children.find((o) => o.selected)), "c");
  sel.blur();
  patch(root, [h("select", {}, ["", "b", "c"].map((v) => opt(v)))]);
  assert.equal(pairsOf(sel), "=All b=b c=c");
  assert.equal(sel.value, "c");
});

test("what the page sets follows the page: a meter, a link, a title that goes, a disabled that goes", () => {
  setup();
  const build = (v) => [
    h("meter", { min: 0, max: v.max, value: v.pct, "aria-label": "Memory use" }),
    h("a", { href: v.href, ...(v.title ? { title: v.title } : {}), text: "x" }),
    h("button", { type: "button", ...(v.off ? { disabled: true } : {}), text: "Go" }),
    h("li", { value: v.pct, hidden: v.off, text: "n" }),
  ];
  const root = h("div");
  patch(root, build({ pct: 10, max: 100, href: "#/a", title: "t", off: true }));
  const [meter, a, btn, li] = root.children;
  patch(root, build({ pct: 80, max: 200, href: "#/b", off: false }));
  assert.deepEqual(root.children, [meter, a, btn, li]);
  assert.equal(meter.value, 80);
  assert.equal(meter.getAttribute("max"), "200");
  assert.equal(a.href, "#/b");
  assert.equal(a.title, undefined, "a title the page no longer sets is reset");
  assert.equal(btn.disabled, false);
  assert.equal(li.value, 80);
  assert.equal(li.hidden, false);
});

test("a checkbox and a <details>: the page's change is applied, the person's stays while the page has none", () => {
  setup();
  const build = (v) => [h("input", { type: "checkbox", checked: v.on }), h("details", v.open ? { open: "" } : {}, h("summary", { text: "More" }))];
  const root = h("div");
  patch(root, build({ on: false, open: false }));
  const [box, det] = root.children;
  box.checked = true;                             // the person ticked it
  det.setAttribute("open", "");                   // and unfolded the section
  patch(root, build({ on: false, open: false }));
  assert.equal(box.checked, true);
  assert.equal(det.getAttribute("open"), "");
  patch(root, build({ on: true, open: true }));
  patch(root, build({ on: false, open: false }));
  assert.equal(box.checked, false, "the page unticked it");
  assert.equal(det.getAttribute("open"), null, "the page folded it");
  patch(root, build({ on: false, open: true }));
  assert.equal(det.getAttribute("open"), "", "the page unfolded it");
});

test("an unkeyed node in use is kept, not retired and doubled, when an earlier one of its kind goes", () => {
  setup();
  const log = [];
  const root = h("div");
  patch(root, [h("div", { text: "fields" }), h("div", {}, h("button", { type: "button", text: "B", onclick: () => log.push(1) }))]);
  const bar = root.children[1], b = bar.children[0];
  b.focus();
  patch(root, [h("form", {}), h("div", {}, h("button", { type: "button", text: "B", onclick: () => log.push(2) }))]);
  assert.equal(tags(root), "FORM DIV");
  assert.equal(root.children[1], bar);
  assert.equal(document.activeElement, b);
  assert.equal(bar.__stale, undefined);
  b.click();
  assert.deepEqual(log, [2]);
});

test("an unkeyed node in use keeps its own content when one of its kind appears before it", () => {
  setup();
  const build = (note) => [note ? h("section", {}, h("h2", { text: "Adopted" })) : null, h("section", {}, h("h2", { text: "Actions" }), h("form", {}, h("input", { type: "text" }))), h("section", {}, h("h2", { text: "Plan" }))];
  const root = h("div");
  patch(root, build(false));
  const actions = root.children[0], input = actions.children[1].children[0];
  input.focus();
  patch(root, build(true));
  assert.equal(root.children.map((c) => text(c.children[0])).join(" "), "Adopted Actions Plan");
  assert.equal(root.children[1], actions);
  assert.equal(document.activeElement, input);
  assert.equal(all(root, (e) => e.__stale).length, 0);
});

test("a retired node is visibly not live: marked, dimmed, its other controls off, no ids or label targets left", () => {
  setup();
  const build = (on) => [on ? h("form", { "data-key": "old" }, h("label", { for: "x1", text: "X" }), h("input", { id: "x1", type: "text" }), h("input", { id: "x2", type: "text" }), h("button", { type: "submit", text: "Go" })) : null,
    h("p", { text: "after" })];
  const root = h("div");
  patch(root, build(true));
  const form = root.children[0], [label, x1, x2, go] = form.children;
  x2.focus();
  patch(root, build(false));
  assert.equal(root.children[0], form);
  assert.equal(document.activeElement, x2, "the focus is not taken");
  assert.equal(form.getAttribute("aria-disabled"), "true");
  assert.ok(form.classList.contains("retired"));
  assert.equal(x1.disabled, true);
  assert.equal(go.disabled, true);
  assert.equal(x2.disabled, false, "disabling the focused control would drop the focus");
  assert.deepEqual([x1.id, x2.id, label.getAttribute("for")], ["", "", null]);
  x2.blur();
  patch(root, build(false));
  assert.equal(tags(root), "P");
});

test("when the page replaces the form in use, the focus passes to the control with the same id; nothing is retired", () => {
  setup();
  const build = (v) => [v.form
    ? h("form", { "data-key": "adopt" }, h("input", { id: "ar", type: "text", value: v.ref }), h("button", { type: "submit", id: "aa", text: "Adopt" }))
    : h("div", { "data-key": "readopt" }, h("input", { id: "ar", type: "text", value: v.ref })),
    h("div", { "data-key": "bar" }, v.form ? null : h("button", { type: "button", id: "aa", text: "Re-adopt…" }))];
  const ars = (root) => all(root, (e) => e.id === "ar");
  for (const [typed, pageAfter, want] of [["app:1", "", "app:1"], ["app:1", "app:2", "app:2"]]) {
    const root = h("div");
    patch(root, build({ form: true, ref: "" }));
    const old = ars(root)[0];
    old.focus();
    old.value = typed;                            // typed, and the page has not been told
    patch(root, build({ form: false, ref: pageAfter }));
    assert.equal(tags(root), "DIV DIV");
    assert.equal(ars(root).length, 1);
    assert.notEqual(ars(root)[0], old);
    assert.equal(document.activeElement, ars(root)[0]);
    assert.equal(ars(root)[0].value, want, "what was typed comes along unless the page has news");
    assert.equal(all(root, (e) => e.__stale).length, 0);
  }
  // From the button too: Adopt hands over to Re-adopt.
  const root = h("div");
  patch(root, build({ form: true, ref: "" }));
  all(root, (e) => e.id === "aa")[0].focus();
  patch(root, build({ form: false, ref: "" }));
  assert.equal(text(document.activeElement), "Re-adopt…");
  assert.equal(all(root, (e) => e.__stale).length, 0);
  // A successor that cannot take the focus (disabled) leaves the person where they are, in the retired form.
  const r2 = h("div");
  patch(r2, build({ form: true, ref: "" }));
  const adopt = all(r2, (e) => e.id === "aa")[0];
  adopt.focus();
  patch(r2, [h("div", { "data-key": "bar" }, h("button", { type: "button", id: "aa", disabled: true, text: "Re-adopt…" }))]);
  assert.equal(document.activeElement, adopt);
  assert.ok(r2.children[0].classList.contains("retired"));
});

// ---- the same in the real app ----

test("guests filter: a host appearing between the others leaves the chosen host chosen, and filtering by it", async () => {
  let names = ["h1", "h3"];
  const t = await bootApp({
    hash: "#/guests",
    routes: {
      "GET /api/v1/estate": () => ({ status: 200, body: { cycle: 1, taken_at: Math.floor(Date.now() / 1000), conflicts: [],
        hosts: names.map((n, i) => ({ name: n, status: "ok", last_success: 1, guests: [guest(100 + i, { name: "on-" + n })] })) } }),
      "GET /api/v1/placement/orphans": { status: 200, body: { orphans: [] } },
    },
  });
  await settle();
  globalThis.history = { replaceState() {} };
  const sel = all(t.main(), (e) => e.tagName === "SELECT" && e.id === "gh")[0];
  sel.focus();
  sel.value = "h3";
  sel.dispatch("change");
  await settle();
  names = ["h1", "h2", "h3"];
  t.hide(false);
  await settle();
  assert.equal(sel.children.map((o) => o.value + "=" + text(o)).join(" "), "=All hosts h1=h1 h2=h2 h3=h3");
  assert.equal(sel.value, "h3");
  const shown = all(t.main(), (e) => e.tagName === "A" && /^#\/guests\//.test(e.href || "")).map((a) => a.href);
  assert.deepEqual(shown, ["#/guests/h3/102"]);
});

test("guest page: the memory meter follows the guest", async () => {
  let mem = 1;
  const t = await bootApp({
    hash: "#/guests/h1/101",
    routes: {
      "GET /api/v1/estate": () => ({ status: 200, body: estate([guest(101, { mem, maxmem: 10 })]) }),
      "GET /api/v1/guests/h1/101": () => ({ status: 200, body: guest(101, { mem, maxmem: 10 }) }),
      "GET /api/v1/guests/h1/101/placement": { status: 200, body: placementFx("floating") },
      "GET /api/v1/placement/orphans": { status: 200, body: { orphans: [] } },
      "GET /api/v1/guests/h1/101/lease": { status: 200, body: { lease: null } },
    },
  });
  await settle();
  const meter = all(t.main(), (e) => e.tagName === "METER")[0];
  assert.equal(meter.value, 10);
  mem = 8;
  t.hide(false);
  await settle();
  assert.equal(all(t.main(), (e) => e.tagName === "METER")[0], meter);
  assert.equal(meter.value, 80);
});

test("placement: the Hard rule's host select sends the host that is shown, after the host list shifts", async () => {
  let hosts = ["h1", "h3"];
  const puts = [];
  const t = await bootApp({
    hash: "#/guests/h1/101",
    routes: {
      "GET /api/v1/estate": () => ({ status: 200, body: { cycle: 1, taken_at: Math.floor(Date.now() / 1000), conflicts: [],
        hosts: hosts.map((n) => ({ name: n, status: "ok", last_success: 1, guests: n === "h1" ? [guest(101)] : [] })) } }),
      "GET /api/v1/guests/h1/101": { status: 200, body: guest(101) },
      "GET /api/v1/guests/h1/101/placement": { status: 200, body: placementFx("floating") },
      "PUT /api/v1/guests/h1/101/placement": (c) => { puts.push(c.body); return { status: 200, body: placementFx("floating") }; },
      "GET /api/v1/placement/orphans": { status: 200, body: { orphans: [] } },
      "GET /api/v1/guests/h1/101/lease": { status: 200, body: { lease: null } },
    },
  });
  await settle();
  const form = () => all(placementPanel(t), (e) => e.tagName === "FORM")[0];
  const kind = form().querySelector("select");
  kind.value = "hard";
  kind.dispatch("change");
  await settle();
  const hostSel = form().querySelectorAll("select")[1];
  hostSel.value = "h3";
  hostSel.dispatch("change");
  hosts = ["h1", "h2", "h3"];
  t.hide(false);
  await settle();
  assert.equal(form().querySelectorAll("select")[1], hostSel);
  assert.equal(hostSel.children.map((o) => o.value + "=" + text(o)).join(" "), "=choose… h1=h1 h2=h2 h3=h3");
  assert.equal(hostSel.value, "h3");
  // The person now picks what the list shows as h2.
  hostSel.value = hostSel.children.find((o) => text(o) === "h2").value;
  hostSel.dispatch("change");
  form().dispatch("submit");
  await settle();
  assert.deepEqual(puts.at(-1).rules.find((r) => r.kind === "hard").hosts, ["h2"]);
});

const ociDetail = async () => JSON.parse((await import("node:fs")).readFileSync(new URL("./fixtures/oci/detail.json", import.meta.url), "utf8")).body;
const ociAdopt = async () => JSON.parse((await import("node:fs")).readFileSync(new URL("./fixtures/oci/adopt.json", import.meta.url), "utf8")).body;

test("Updates page: Adopt, by Enter in the reference field or from the button, leaves one set of fields, the focus on its successor, nothing retired", async () => {
  for (const from of ["ar", "aa"]) {
    const detail = await ociDetail();
    let g = { ...detail, state: "unmanaged", reference: null };
    const t = await bootApp({
      hash: "#/updates/h1/120",
      routes: {
        "GET /api/v1/estate": { status: 200, body: estate([]) },
        "GET /api/v1/oci": { status: 200, body: { hosts: [], guests: [] } },
        "GET /api/v1/oci/h1/120": () => ({ status: 200, body: g }),
        "POST /api/v1/oci/h1/120/adopt": async () => { g = detail; return { status: 200, body: await ociAdopt() }; },
      },
    });
    await settle();
    const byId = (id) => all(t.main(), (e) => e.id === id);
    const ref = byId("ar")[0];
    const checkNow = button(t.main(), "Check now");
    assert.equal(byId("aa").length, 1, "one control per id while the Adopt form is shown");
    ref.focus();
    type(ref, "docker.io/library/app1:1");
    byId(from)[0].focus();
    all(t.main(), (e) => e.tagName === "FORM")[0].dispatch("submit");
    await settle();
    t.hide(false);
    await settle();
    assert.ok(t.calls.some((c) => c.method === "POST" && c.path.endsWith("/adopt")), from + ": adopt was posted");
    assert.equal(all(t.main(), (e) => e.tagName === "FORM").length, 0, from + ": the Adopt form is gone");
    assert.equal(byId("ar").length, 1);
    assert.equal(byId("ad").length, 1);
    assert.equal(byId("aa").length, 1);
    assert.equal(button(t.main(), "Check now"), checkNow, from + ": the action bar is the same node, not the fields' new home");
    assert.equal(all(t.main(), (e) => e.__stale || e.classList.contains("retired")).length, 0, from + ": nothing is retired");
    if (from === "ar") {
      assert.equal(document.activeElement, byId("ar")[0]);
      assert.equal(byId("ar")[0].value, "docker.io/library/app1:1");
    } else {
      assert.equal(text(document.activeElement), "Re-adopt…");
    }
  }
});

test("Updates page: a focused action button stays the same live button when the block above it changes kind", async () => {
  const detail = await ociDetail();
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
  const check = button(t.main(), "Check now");
  check.focus();
  g = { ...detail, state: "unmanaged", reference: null };
  t.hide(false);
  await settle();
  assert.equal(all(t.main(), (e) => e.tagName === "FORM").length, 1, "the Adopt form is shown");
  assert.equal(document.activeElement, check);
  assert.equal(all(t.main(), (e) => e.tagName === "BUTTON" && text(e) === "Check now").length, 1);
  assert.equal(all(t.main(), (e) => e.__stale).length, 0);
});

test("bind classification: when a save fails, the selects show what the page holds again", async () => {
  const detail = await ociDetail();
  const g = { ...detail, binds: detail.binds.map((b, i) => (i < 1 ? { ...b, class: "unclassified" } : b)) };
  const t = await bootApp({
    hash: "#/updates/h1/120",
    routes: {
      "GET /api/v1/estate": { status: 200, body: estate([]) },
      "GET /api/v1/oci": { status: 200, body: { hosts: [], guests: [] } },
      "GET /api/v1/oci/h1/120": { status: 200, body: g },
      "POST /api/v1/oci/h1/120/binds": { status: 500, body: { error: "disk full" } },
    },
  });
  await settle();
  const s = all(t.main(), (e) => e.tagName === "SELECT" && /^Class for/.test(e.getAttribute("aria-label") || ""))[0];
  s.value = "config";
  s.dispatch("change");
  await settle();
  assert.equal(s.value, "config");
  button(t.main(), "Save classification").click();
  await settle();
  t.hide(false);
  await settle();
  // The choices are dropped after a save, failed or not; the select must not go on showing one the page no longer holds.
  assert.equal(button(t.main(), "Save classification").disabled, true);
  assert.equal(s.value, "");
});

test("Updates page: an opened Advanced options stays open when the Adopted note appears above the actions", async () => {
  const detail = await ociDetail();
  const t = await bootApp({
    hash: "#/updates/h1/120",
    routes: {
      "GET /api/v1/estate": { status: 200, body: estate([]) },
      "GET /api/v1/oci": { status: 200, body: { hosts: [], guests: [] } },
      "GET /api/v1/oci/h1/120": { status: 200, body: detail },
      "POST /api/v1/oci/h1/120/adopt": async () => ({ status: 200, body: await ociAdopt() }),
    },
  });
  await settle();
  const details = all(t.main(), (e) => e.tagName === "DETAILS")[0];
  details.setAttribute("open", "");
  type(all(t.main(), (e) => e.id === "ar")[0], "docker.io/library/app1:1");
  t.hide(false);
  await settle();
  button(t.main(), "Re-adopt…").click();
  await settle();
  t.hide(false);
  await settle();
  assert.ok(all(t.main(), (e) => e.tagName === "H2" && text(e) === "Adopted").length === 1, "the note is shown");
  assert.equal(all(t.main(), (e) => e.tagName === "DETAILS")[0], details);
  assert.equal(details.getAttribute("open"), "");
});
