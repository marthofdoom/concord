// What a repaint may and may not do to a page someone is using (assets/dom.js),
// on the DOM shim: the node they are in stays the same node, their typing and
// choice survive, and what they are looking at is not rewritten under them.
import test from "node:test";
import assert from "node:assert/strict";
import { Element, installDom, makeTimers } from "./support/dom-shim.mjs";
import { assign, inUse, listen, patch, rendered } from "../assets/dom.js";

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
const form = (v) => [
  h("p", { text: v.msg }),
  h("input", { id: "name", type: "text", value: v.name }),
  h("select", { id: "kind" }, ["a", "b", "c"].slice(0, v.kinds || 3).map((k) => h("option", { value: k, selected: v.kind === k, text: k }))),
  h("button", { type: "button", disabled: !!v.busy, text: "Go", onclick: v.onclick || (() => {}) }),
];

test("an unchanged page is not touched: the same nodes stay", () => {
  setup();
  const root = h("div");
  patch(root, form({ msg: "one", name: "x", kind: "a" }));
  const before = [...root.children];
  patch(root, form({ msg: "one", name: "x", kind: "a" }));
  assert.deepEqual(root.children.map((c, i) => c === before[i]), [true, true, true, true]);
});

test("a changed text is updated in place, not by a new node", () => {
  setup();
  const root = h("div");
  patch(root, form({ msg: "one", name: "", kind: "a" }));
  const p = root.children[0], t = p.children[0];
  patch(root, form({ msg: "two", name: "", kind: "a" }));
  assert.equal(root.children[0], p);
  assert.equal(p.children[0], t);
  assert.equal(p.textContent, "two");
});

test("focus, and what was typed, survive a repaint that has no news about the field", () => {
  const { doc } = setup();
  const root = h("div");
  patch(root, form({ msg: "one", name: "", kind: "a" }));
  const input = root.children[1];
  input.focus();
  input.value = "hel";                       // typed; the page's own value is still ""
  patch(root, form({ msg: "two", name: "", kind: "a" }));
  assert.equal(root.children[1], input);
  assert.equal(doc.activeElement, input);
  assert.equal(input.value, "hel");
  assert.equal(root.children[0].textContent, "two", "the rest of the page still updates");
});

test("the page's own change to a field is applied, typed or not", () => {
  setup();
  const root = h("div");
  patch(root, form({ msg: "m", name: "old", kind: "a" }));
  const input = root.children[1];
  input.value = "old and more";
  patch(root, form({ msg: "m", name: "", kind: "a" }));   // e.g. the form was cleared after a save
  assert.equal(input.value, "");
});

test("a chosen option survives, and an open dropdown is not rebuilt until it is closed", () => {
  const { doc } = setup();
  const root = h("div");
  patch(root, form({ msg: "m", name: "", kind: "a" }));
  const sel = root.children[2];
  sel.value = "b";                             // the person chose b
  patch(root, form({ msg: "m", name: "", kind: "a" }));
  assert.equal(sel.value, "b", "an unchanged model does not undo the choice");
  sel.focus();                                  // open
  const opts = [...sel.children];
  patch(root, form({ msg: "m", name: "", kind: "a", kinds: 2 }));
  assert.equal(root.children[2], sel);
  assert.equal(doc.activeElement, sel);
  assert.deepEqual(sel.children, opts, "its options were not touched while it was open");
  assert.equal(sel.value, "b");
  sel.blur();
  patch(root, form({ msg: "m", name: "", kind: "a", kinds: 2 }));
  assert.equal(sel.children.length, 2);
  assert.equal(root.children[2], sel);
});

test("while text is selected the repaint waits, whole, and the page catches up once it is dropped", () => {
  const { doc } = setup();
  const root = h("div");
  patch(root, form({ msg: "one", name: "", kind: "a" }));
  const text = root.children[0].children[0];
  doc.selection = { nodes: [text] };
  patch(root, form({ msg: "two", name: "", kind: "a", busy: true }));
  assert.equal(root.children[0].children[0], text);
  assert.equal(text.data, "one");
  assert.equal(root.children[3].disabled, false, "nothing of it was applied: no half-new picture");
  doc.selection = null;
  patch(root, form({ msg: "two", name: "", kind: "a", busy: true }));
  assert.equal(text.data, "two");
  assert.equal(root.children[3].disabled, true);
});

test("a selection elsewhere does not hold this repaint", () => {
  const { doc } = setup();
  const root = h("div"), other = h("p", { text: "elsewhere" });
  patch(root, form({ msg: "one", name: "", kind: "a" }));
  doc.selection = { nodes: [other.children[0]] };
  patch(root, form({ msg: "two", name: "", kind: "a" }));
  assert.equal(root.children[0].textContent, "two");
});

test("a node the person is in is not replaced by one of another kind", () => {
  const { doc } = setup();
  const root = h("div");
  patch(root, [h("div", {}, h("input", { type: "text" }))]);
  const input = root.children[0].children[0];
  input.focus();
  patch(root, [h("div", {}, h("span", { text: "gone" }))]);
  assert.equal(root.children[0].children[0], input);
  assert.equal(doc.activeElement, input);
  input.blur();
  patch(root, [h("div", {}, h("span", { text: "gone" }))]);
  assert.equal(root.children[0].children[0].tagName, "SPAN");
});

test("a button's click runs the handler of the latest repaint, once", () => {
  setup();
  const root = h("div");
  const log = [];
  patch(root, form({ msg: "m", name: "", kind: "a", onclick: () => log.push("old") }));
  const b = root.children[3];
  patch(root, form({ msg: "m", name: "", kind: "a", onclick: () => log.push("new") }));
  assert.equal(root.children[3], b);
  b.click();
  assert.deepEqual(log, ["new"]);
});

test("disabled follows the page, and extra old nodes go", () => {
  setup();
  const root = h("div");
  patch(root, form({ msg: "m", name: "", kind: "a", busy: true }));
  assert.equal(root.children[3].disabled, true);
  patch(root, form({ msg: "m", name: "", kind: "a", busy: false }).slice(0, 3));
  assert.equal(root.children.length, 3);
  patch(root, form({ msg: "m", name: "", kind: "a", busy: false }));
  assert.equal(root.children[3].disabled, false);
});

test("inUse: focus inside a node, or a selection reaching it, and nothing else", () => {
  const { doc } = setup();
  const a = h("div", {}, h("input", { type: "text" })), b = h("div", {}, h("span", { text: "s" }));
  assert.equal(inUse(a), false);
  a.children[0].focus();
  assert.equal(inUse(a), true);
  assert.equal(inUse(b), false);
  doc.activeElement = null;
  doc.selection = { nodes: [b.children[0]] };
  assert.equal(inUse(b), true);
  assert.equal(inUse(a), false);
});
