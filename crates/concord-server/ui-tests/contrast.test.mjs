// Holds app.css's eight palettes (four themes, light and dark) to their
// contrast ratios by parsing the stylesheet itself, so a palette edit that
// loses legibility, or drops a variable, fails here. WCAG 2.x relative
// luminance: 4.5:1 for text, 3:1 for the focus ring and the bar's line colour.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const css = readFileSync(new URL("../assets/app.css", import.meta.url), "utf8");
const themeJs = readFileSync(new URL("../assets/theme.js", import.meta.url), "utf8");

const lum = (hex) => {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
};
export const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };

const REQUIRED = ["bg", "card", "fg", "muted", "line", "accent", "on", "ok", "warn", "bad", "warn-bg", "bad-bg", "focus"];
const BAR = ["bar", "barfg", "barmut", "barline"];
const HEX = /^#[0-9a-f]{6}$/i;

// Every palette in the stylesheet: "theme/mode" -> {variable: value, "color-scheme": value}.
export function palettes(text) {
  const out = {};
  const plain = text.replace(/\/\*[\s\S]*?\*\//g, "");
  for (const m of plain.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const id = m[1].match(/:root\[data-theme="(\w+)"\]\[data-mode="(\w+)"\]/);
    if (!id) continue;
    const vars = {};
    for (const d of m[2].matchAll(/(--[\w-]+|color-scheme)\s*:\s*([^;]+);/g)) vars[d[1].replace(/^--/, "")] = d[2].trim();
    out[`${id[1]}/${id[2]}`] = { vars, selector: m[1].trim() };
  }
  return out;
}

// Every failure as a string; empty when the stylesheet holds.
export function check(text) {
  const bad = [];
  const P = palettes(text);
  const want = ["sage", "vineyard", "graphite", "ultramarine"].flatMap((t) => ["dark", "light"].map((m) => `${t}/${m}`));
  for (const k of want) if (!P[k]) bad.push(`missing palette ${k}`);
  for (const k of Object.keys(P)) if (!want.includes(k)) bad.push(`unexpected palette ${k}`);
  if (P["sage/dark"] && !/^:root\s*,/.test(P["sage/dark"].selector)) bad.push("the bare :root is not the Sage dark palette");
  for (const [k, { vars }] of Object.entries(P)) {
    const mode = k.split("/")[1];
    if (vars["color-scheme"] !== mode) bad.push(`${k}: color-scheme is ${vars["color-scheme"]}, not ${mode}`);
    let complete = true;
    for (const n of REQUIRED) if (!HEX.test(vars[n] || "")) { bad.push(`${k}: --${n} is missing or not a #rrggbb colour`); complete = false; }
    const have = BAR.filter((n) => n in vars);
    if (have.length && have.length !== BAR.length) { bad.push(`${k}: only some of the --bar* variables are set`); continue; }
    for (const n of have) if (!HEX.test(vars[n])) { bad.push(`${k}: --${n} is not a #rrggbb colour`); complete = false; }
    if (!complete) continue;
    // The same fallbacks app.css spells out: a bar with no fill of its own is the card.
    const bar = vars.bar || vars.card, barfg = vars.barfg || vars.fg, barmut = vars.barmut || vars.muted, barline = vars.barline || vars.accent;
    const need = (a, b, min, what) => { const r = ratio(a, b); if (r < min) bad.push(`${k}: ${what} is ${r.toFixed(2)}:1, needs ${min}:1`); };
    for (const n of ["fg", "muted", "accent", "ok", "warn", "bad"]) for (const on of ["card", "bg"]) need(vars[n], vars[on], 4.5, `--${n} on --${on}`);
    need(vars.on, vars.accent, 4.5, "--on on --accent");
    need(vars.warn, vars["warn-bg"], 4.5, "--warn on --warn-bg");
    need(vars.bad, vars["bad-bg"], 4.5, "--bad on --bad-bg");
    need(vars.fg, vars["warn-bg"], 4.5, "--fg on --warn-bg");
    need(vars.fg, vars["bad-bg"], 4.5, "--fg on --bad-bg");
    need(barfg, bar, 4.5, "bar text on the bar");
    need(barmut, bar, 4.5, "bar secondary text on the bar");
    need(vars.focus, vars.bg, 3, "--focus on --bg");
    need(vars.focus, vars.card, 3, "--focus on --card");
    need(barline, bar, 3, "bar line colour on the bar (focus ring, logo, current-page mark)");
  }
  return bad;
}

test("all eight palettes hold their contrast ratios", () => {
  assert.deepEqual(check(css), []);
});

test("the palettes are the ones theme.js offers", () => {
  const ids = [...themeJs.matchAll(/\{ id: "(\w+)", name:/g)].map((m) => m[1]);
  const keys = Object.keys(palettes(css));
  assert.deepEqual(keys.map((k) => k.split("/")[0]).filter((t, i, a) => a.indexOf(t) === i).sort(), ids.filter((i) => !["dark", "light", "system"].includes(i)).sort());
});

test("the check itself fails on a missing variable, low contrast and a partial bar", () => {
  assert.notDeepEqual(check(css.replace(/--warn-bg: #392f12;/, "")), []);
  assert.notDeepEqual(check(css.replace(/--on: #32102a;/, "")), []);
  assert.notDeepEqual(check(css.replace("--muted: #5b6353;", "--muted: #9ba392;")), []);
  assert.notDeepEqual(check(css.replace("--barfg: #ffffff;", "--barfg: #4a2a70;")), []);
  assert.notDeepEqual(check(css.replace("--barline: #d9b8ff;", "")), []);
  assert.notDeepEqual(check(css.replace("--focus: #1a1a1a;", "--focus: #bbbbbb;")), []);
  assert.notDeepEqual(check(css.replace("color-scheme: light;", "color-scheme: dark;")), []);
  assert.notDeepEqual(check(css.replace(':root, :root[data-theme="sage"]', ':root[data-theme="sage"]')), []);
});

test("nothing outside the palettes hard-codes a colour, and the system setting is theme.js's alone", () => {
  const plain = css.replace(/\/\*[\s\S]*?\*\//g, "");
  const rest = plain.replace(/:root[^{}]*\{[^}]*\}/g, "");
  assert.doesNotMatch(rest, /#[0-9a-f]{3,8}\b/i);
  assert.doesNotMatch(plain, /prefers-color-scheme/);
  assert.match(plain, /button \{[^}]*color: var\(--on\)/);
});
