// The theme picker in the real app.js, over the real theme.js (run in a vm, as
// theme.test.mjs does): where it appears, what it offers, that a choice reaches
// the page and storage at once, and that a change made elsewhere moves the selects.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { all, text } from "./support/dom-shim.mjs";
import { bootApp } from "./support/boot.mjs";

const EMPTY = { status: 200, body: { cycle: 1, conflicts: [], hosts: [], taken_at: Math.floor(Date.now() / 1000) } };
const src = readFileSync(new URL("../assets/theme.js", import.meta.url), "utf8");

function theme() {
  const attrs = {}, data = {};
  const w = {
    document: { documentElement: { setAttribute: (k, v) => { attrs[k] = v; } } },
    localStorage: { getItem: (k) => (k in data ? data[k] : null), setItem: (k, v) => { data[k] = String(v); } },
  };
  vm.runInNewContext(src, { window: w });
  return { T: w.ConcordTheme, attrs, data };
}
const selects = (root) => all(root, (e) => e.tagName === "SELECT" && e.parentNode && e.parentNode.tagName === "LABEL" && /^(Theme|Mode)$/.test(e.parentNode.children[0].textContent));
const labelled = (sel) => sel.parentNode.children[0].textContent;
const options = (sel) => sel.children.map((o) => o.textContent);

test("the header offers Theme and Mode, set to the saved choice, and a change applies and saves at once", async () => {
  const { T, attrs, data } = theme();
  T.set({ theme: "ultramarine", mode: "system" });
  const t = await bootApp({ theme: T, routes: { "GET /api/v1/estate": EMPTY } });
  const [th, mo] = selects(t.root.querySelector("header") || t.root);
  assert.deepEqual([labelled(th), labelled(mo)], ["Theme", "Mode"]);
  assert.deepEqual(options(th), ["Sage and aubergine", "Grape header", "Graphite", "Ultramarine on paper"]);
  assert.deepEqual(options(mo), ["Dark", "Light", "Match system"]);
  assert.deepEqual([th.value, mo.value], ["ultramarine", "system"]);

  th.value = "graphite"; th.dispatch("change");
  mo.value = "light"; mo.dispatch("change");
  assert.equal(attrs["data-theme"], "graphite");
  assert.equal(attrs["data-mode"], "light");
  assert.deepEqual({ ...data }, { "concord.theme": "graphite", "concord.mode": "light" });
});

test("a change made in another tab moves the selects", async () => {
  const { T } = theme();
  const t = await bootApp({ theme: T, routes: { "GET /api/v1/estate": EMPTY } });
  const [th, mo] = selects(t.root);
  T.set({ theme: "vineyard", mode: "light" });
  assert.deepEqual([th.value, mo.value], ["vineyard", "light"]);
});

test("the sign-in page has the picker too, and a page without theme.js has none", async () => {
  const { T } = theme();
  const out = { "GET /api/v1/session": { status: 401, body: { error: "no" } } };
  const t = await bootApp({ theme: T, routes: out });
  assert.match(text(t.root), /Sign in/);
  assert.equal(selects(t.root).length, 2);
  const bare = await bootApp({ routes: out });
  assert.match(text(bare.root), /Sign in/);
  assert.equal(selects(bare.root).length, 0);
});

test("the logo is inline SVG that app.css colours, not an image", async () => {
  const { T } = theme();
  const t = await bootApp({ theme: T, routes: { "GET /api/v1/estate": EMPTY } });
  assert.equal(all(t.root, (e) => e.tagName === "IMG").length, 0);
  const [logo] = all(t.root, (e) => e.getAttribute && e.getAttribute("class") === "logo");
  assert.ok(logo.namespaceURI.endsWith("svg"));
  assert.deepEqual(logo.children.map((c) => c.getAttribute("class")), ["ground", "glyph"]);
});
