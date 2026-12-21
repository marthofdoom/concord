// theme.js is a classic script (it runs from <head> before the stylesheet), so
// the real file is run in a vm context against a fake window instead of being
// imported. What it covers: the default, saved choices, junk and removed values,
// storage that is missing or throws, "Match system" following the OS live, and
// another tab's change arriving as a storage event.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const src = readFileSync(new URL("../assets/theme.js", import.meta.url), "utf8");

function load({ saved = {}, dark = true, matchMedia = true, storage = "ok" } = {}) {
  const data = { ...saved };
  const attrs = {};
  const meta = { content: "dark", setAttribute(k, v) { if (k === "content") this.content = v; } };
  const listeners = {};
  const mq = { matches: dark, handlers: [], addEventListener(t, f) { this.handlers.push(f); } };
  const area = {
    getItem: (k) => { if (storage === "get-throws") throw new Error("denied"); return k in data ? data[k] : null; },
    setItem: (k, v) => { if (storage === "set-throws") throw new Error("full"); data[k] = String(v); },
  };
  const w = {
    document: {
      documentElement: { setAttribute: (k, v) => { attrs[k] = v; } },
      querySelector: (sel) => (sel === 'meta[name="color-scheme"]' ? meta : null),
    },
    addEventListener: (t, f) => { (listeners[t] ||= []).push(f); },
  };
  if (storage === "getter-throws") Object.defineProperty(w, "localStorage", { get() { throw new Error("SecurityError"); } });
  else if (storage !== "missing") w.localStorage = area;
  if (matchMedia) w.matchMedia = () => mq;
  vm.runInNewContext(src, { window: w });
  return {
    T: w.ConcordTheme, attrs, meta, data, mq,
    os(isDark) { mq.matches = isDark; for (const f of mq.handlers) f({ matches: isDark }); },
    storageEvent(key) { for (const f of listeners.storage || []) f({ key }); },
  };
}
const applied = (e) => `${e.attrs["data-theme"]}/${e.attrs["data-mode"]}`;

test("with nothing saved the page is Sage and aubergine, dark, whatever the OS says", () => {
  for (const dark of [true, false]) {
    const e = load({ dark });
    assert.equal(applied(e), "sage/dark");
    assert.equal(e.meta.content, "dark");
  }
});

test("a saved choice is applied before anything else runs", () => {
  const e = load({ saved: { "concord.theme": "graphite", "concord.mode": "light" } });
  assert.equal(applied(e), "graphite/light");
  assert.equal(e.meta.content, "light");
});

test("junk, wrong-case and removed values fall back to the default, each field on its own", () => {
  for (const bad of ["", "Dark", "SAGE", "mulberry", "cocoa", "__proto__", "constructor", "toString", " sage", "light dark", "1", "null"]) {
    assert.equal(applied(load({ saved: { "concord.theme": bad, "concord.mode": bad } })), "sage/dark", JSON.stringify(bad));
  }
  assert.equal(applied(load({ saved: { "concord.theme": "ultramarine", "concord.mode": "nonsense" } })), "ultramarine/dark");
  assert.equal(applied(load({ saved: { "concord.theme": "nonsense", "concord.mode": "light" } })), "sage/light");
});

test("storage that is missing or throws leaves the default, and a change still applies to the page", () => {
  for (const storage of ["missing", "getter-throws", "get-throws", "set-throws"]) {
    const e = load({ storage });
    assert.equal(applied(e), "sage/dark", storage);
    e.T.set({ theme: "vineyard", mode: "light" });
    assert.equal(applied(e), "vineyard/light", storage);
  }
});

test("set validates, saves per field and notifies", () => {
  const e = load();
  const seen = [];
  const off = e.T.subscribe((c) => seen.push({ ...c }));
  e.T.set({ theme: "graphite" });
  assert.deepEqual(e.data, { "concord.theme": "graphite", "concord.mode": "dark" });
  e.T.set({ mode: "bogus" });
  assert.equal(applied(e), "graphite/dark");
  off();
  e.T.set({ mode: "light" });
  assert.deepEqual(seen.map((c) => c.theme + "/" + c.mode), ["graphite/dark", "graphite/dark"]);
  assert.equal(applied(e), "graphite/light");
});

test("Match system follows the OS live, and only in that mode", () => {
  const e = load({ saved: { "concord.mode": "system" }, dark: false });
  assert.equal(applied(e), "sage/light");
  e.os(true);
  assert.equal(applied(e), "sage/dark");
  assert.equal(e.meta.content, "dark");
  e.os(false);
  assert.equal(applied(e), "sage/light");
  e.T.set({ mode: "dark" });
  e.os(false);
  assert.equal(applied(e), "sage/dark", "an explicit mode ignores the OS");
});

test("Match system with no matchMedia is dark, the default", () => {
  assert.equal(applied(load({ saved: { "concord.mode": "system" }, matchMedia: false })), "sage/dark");
});

test("another tab's change arrives as a storage event; other keys are ignored", () => {
  const e = load();
  let notified = 0;
  e.T.subscribe(() => notified++);
  e.data["concord.theme"] = "ultramarine";
  e.data["concord.mode"] = "light";
  e.storageEvent("something.else");
  assert.equal(applied(e), "sage/dark");
  e.storageEvent("concord.theme");
  assert.equal(applied(e), "ultramarine/light");
  assert.equal(notified, 1);
  e.data["concord.mode"] = "junk";
  e.storageEvent("concord.mode");
  assert.equal(applied(e), "ultramarine/dark");
  for (const k of Object.keys(e.data)) delete e.data[k];
  e.storageEvent(null);
  assert.equal(applied(e), "sage/dark");
});

test("effectiveMode and normalize are total", () => {
  const { T } = load();
  assert.equal(T.effectiveMode("system", true), "dark");
  assert.equal(T.effectiveMode("system", false), "light");
  assert.equal(T.effectiveMode("light", true), "light");
  assert.equal(T.effectiveMode("junk", false), "dark");
  assert.deepEqual({ ...T.normalize(null) }, { theme: "sage", mode: "dark" });
  assert.deepEqual({ ...T.normalize({ theme: {}, mode: 3 }) }, { theme: "sage", mode: "dark" });
  assert.deepEqual(Array.from(T.THEMES, (t) => t.id), ["sage", "vineyard", "graphite", "ultramarine"]);
  assert.deepEqual(Array.from(T.MODES, (m) => m.id), ["dark", "light", "system"]);
});
