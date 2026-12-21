// The console's colour theme: which of the four palettes, and light, dark or
// the system's. A classic script loaded from <head> before the stylesheet, so a
// saved choice is on the root element before the first paint (the CSP allows
// no inline script); app.js only builds the picker on top of window.ConcordTheme.
// The root's own CSS is Sage and aubergine, dark: with no saved choice, with
// storage missing or throwing, or with this script blocked, that is what shows.
(function (w) {
  "use strict";

  // Ids are what app.css selects on and what is saved; names are what the picker shows.
  const THEMES = [
    { id: "sage", name: "Sage and aubergine" },
    { id: "vineyard", name: "Grape header" },
    { id: "graphite", name: "Graphite" },
    { id: "ultramarine", name: "Ultramarine on paper" },
  ];
  const MODES = [
    { id: "dark", name: "Dark" },
    { id: "light", name: "Light" },
    { id: "system", name: "Match system" },
  ];
  const DEFAULT = { theme: "sage", mode: "dark" };
  const KEY = { theme: "concord.theme", mode: "concord.mode" };
  const QUERY = "(prefers-color-scheme: dark)";

  // Anything not in the list, whatever its type, is the fallback: a saved value
  // can be junk, or a theme a later version dropped.
  function known(list, v, fallback) {
    for (const x of list) if (x.id === v) return x.id;
    return fallback;
  }
  function normalize(c) {
    const o = c || {};
    return { theme: known(THEMES, o.theme, DEFAULT.theme), mode: known(MODES, o.mode, DEFAULT.mode) };
  }
  // "system" is the only mode that depends on the OS; everything else is itself.
  function effectiveMode(mode, systemIsDark) {
    return mode === "system" ? (systemIsDark ? "dark" : "light") : known(MODES, mode, DEFAULT.mode);
  }

  function store() {
    try { return w.localStorage || null; } catch { return null; } // reading the property itself can throw
  }
  function read() {
    const s = store();
    const get = (k) => { try { return s ? s.getItem(k) : null; } catch { return null; } };
    return normalize({ theme: get(KEY.theme), mode: get(KEY.mode) });
  }

  const media = (() => { try { return typeof w.matchMedia === "function" ? w.matchMedia(QUERY) : null; } catch { return null; } })();
  // With no answer from the browser, "system" is the default rather than a guess at light.
  const systemIsDark = () => { try { return media ? !!media.matches : true; } catch { return true; } };

  let cur = read();
  const listeners = new Set();

  function apply() {
    const doc = w.document;
    if (!doc || !doc.documentElement) return;
    const mode = effectiveMode(cur.mode, systemIsDark());
    doc.documentElement.setAttribute("data-theme", cur.theme);
    doc.documentElement.setAttribute("data-mode", mode);
    // Paints the canvas before the stylesheet arrives; app.css's color-scheme takes over after.
    const meta = doc.querySelector ? doc.querySelector('meta[name="color-scheme"]') : null;
    if (meta) meta.setAttribute("content", mode);
  }
  function changed() {
    apply();
    for (const f of Array.from(listeners)) { try { f(cur); } catch { /* one bad listener must not stop the rest */ } }
  }

  // Saved per browser; a write that fails still applies for this page.
  function set(next) {
    cur = normalize({ ...cur, ...next });
    const s = store();
    for (const k of ["theme", "mode"]) { try { if (s) s.setItem(KEY[k], cur[k]); } catch { /* full, blocked or private */ } }
    changed();
  }
  function subscribe(f) { listeners.add(f); return () => listeners.delete(f); }

  apply();
  // Another tab's change, or storage cleared (key is null).
  if (w.addEventListener) {
    w.addEventListener("storage", (e) => {
      if (e.key !== null && e.key !== KEY.theme && e.key !== KEY.mode) return;
      cur = read();
      changed();
    });
  }
  // "Match system" follows the OS live.
  if (media) {
    const onSystem = () => { if (cur.mode === "system") changed(); };
    if (media.addEventListener) media.addEventListener("change", onSystem);
    else if (media.addListener) media.addListener(onSystem);
  }

  w.ConcordTheme = { THEMES, MODES, DEFAULT, normalize, effectiveMode, current: () => cur, set, subscribe };
})(typeof window !== "undefined" ? window : globalThis);
