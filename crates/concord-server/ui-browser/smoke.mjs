// Browser smoke test of the console: starts a small local server that serves
// the real assets (index.html, app.js, logic.js, app.css, under the same
// Content-Security-Policy as the controller) and answers /api/v1 with the
// captured fixtures, then drives a real headless Firefox through WebDriver
// BiDi and reads the rendered DOM. It is not part of CI (no browser there is
// guaranteed): run it with
//   node --experimental-websocket crates/concord-server/ui-browser/smoke.mjs
// Needs `firefox` on PATH (set FIREFOX to override). Exits non-zero on failure.
import http from "node:http";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { spawn } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

const here = new URL(".", import.meta.url);
const asset = (n) => readFileSync(new URL(`../assets/${n}`, here));
const fx = (n) => JSON.parse(readFileSync(new URL(`../ui-tests/fixtures/oci/${n}.json`, here), "utf8"));
const lib = readFileSync(new URL("../src/lib.rs", here), "utf8");
const CSP = lib.match(/const CSP: &str = "((?:[^"\\]|\\.|\\\n)*)";/s)[1].replace(/\\\n\s*/g, "");

let role = "admin";
const posts = [];
const API = {
  "GET /api/v1/session": () => [200, { user: "smoke", role }],
  "GET /api/v1/estate": () => [200, { cycle: 1, conflicts: [], taken_at: Math.floor(Date.now() / 1000),
    hosts: [{ name: "h1", status: "ok", last_success: 1, guests: [gst] }, { name: "h2", status: "ok", last_success: 1, guests: [] }] }],
  "GET /api/v1/guests/h1/101": () => [200, gst],
  "GET /api/v1/guests/h1/101/placement": () => [200, placement],
  "GET /api/v1/guests/h1/101/lease": () => [200, { lease: null }],
  "GET /api/v1/placement/orphans": () => [200, { orphans: [] }],
  "PUT /api/v1/guests/h1/101/placement": (body) => {
    const b = JSON.parse(body);
    if (b.version !== placement.rules_version) return [409, { error: "changed" }];
    const rules = b.rules.map((r) => ({ created_at: 0, created_by: "smoke", evidence: "", hosts: r.hosts || [], group: r.group, kind: r.kind, reason: r.reason, recovery_override: !!r.recovery_override, source: "user" }));
    placement = { ...placement, rules_version: placement.rules_version + 1, rules };
    return [200, placement];
  },
  "GET /api/v1/oci": () => [200, fx("list_adopted").body],
  "GET /api/v1/oci/h1/120": () => [200, fx("detail").body],
  "POST /api/v1/oci/h1/120/plan": () => [200, { ok: false, refusals: ["cannot read the old image's config; accept the new image's defaults explicitly"], steps: [] }],
  "POST /api/v1/oci/h1/120/adopt": () => [200, fx("adopt_again").body],
};
const plfx = (n) => JSON.parse(readFileSync(new URL(`../ui-tests/fixtures/placement/${n}.json`, here), "utf8"));
let placement = plfx("floating");
const gst = { vmid: 101, kind: "qemu", node: "n1", name: "web", status: "running", cpus: 1, mem: 1, maxmem: 2, uptime: 5, template: false, tags: [], stale: false, config: { cores: 1 }, config_omitted: [], config_restricted: false };
const types = { js: "text/javascript", css: "text/css", svg: "image/svg+xml", html: "text/html" };
const server = http.createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    const send = (code, buf, type) => { res.writeHead(code, { "content-type": type, "content-security-policy": CSP, "cache-control": "no-store" }); res.end(buf); };
    const path = req.url.split("?")[0];
    if (path === "/") return send(200, asset("index.html"), types.html);
    if (path.startsWith("/ui/")) { try { return send(200, asset(path.slice(4)), types[path.split(".").pop()]); } catch { return send(404, "", "text/plain"); } }
    if (req.method !== "GET") posts.push(`${req.method} ${path}`);
    const f = API[`${req.method} ${path}`];
    if (!f) return send(404, JSON.stringify({ error: "no fixture" }), "application/json");
    const [code, b] = f(body);
    send(code, JSON.stringify(b), "application/json");
  });
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${server.address().port}`;

// ---- minimal WebDriver BiDi client ----
const profile = mkdtempSync(join(tmpdir(), "concord-ff-"));
const port = 9000 + Math.floor(Math.random() * 900);
const ff = spawn(process.env.FIREFOX || "firefox", ["--headless", "--no-remote", "--profile", profile, `--remote-debugging-port=${port}`, "about:blank"], { stdio: "ignore" });
const cleanup = () => { ff.kill(); server.close(); try { rmSync(profile, { recursive: true, force: true }); } catch { /* best effort */ } };
let ws;
for (let i = 0; i < 100 && !ws; i++) {
  await new Promise((r) => setTimeout(r, 200));
  ws = await new Promise((resolve) => { const s = new WebSocket(`ws://127.0.0.1:${port}/session`); s.onopen = () => resolve(s); s.onerror = () => resolve(null); });
}
if (!ws) { cleanup(); console.error("could not reach Firefox's BiDi port"); process.exit(2); }
let n = 0; const waiting = new Map();
ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && waiting.has(d.id)) { waiting.get(d.id)(d); waiting.delete(d.id); } };
const bidi = (method, params = {}) => new Promise((resolve, reject) => {
  const id = ++n; waiting.set(id, (d) => (d.type === "error" ? reject(new Error(method + ": " + d.message)) : resolve(d.result)));
  ws.send(JSON.stringify({ id, method, params }));
});
await bidi("session.new", { capabilities: {} });
const { contexts } = await bidi("browsingContext.getTree", {});
const context = contexts[0].context;
const run = async (expression) => {
  const r = await bidi("script.evaluate", { expression, target: { context }, awaitPromise: true, resultOwnership: "none" });
  if (r.type === "exception") throw new Error(JSON.stringify(r.exceptionDetails.text));
  return r.result.value;
};
const open = (hash) => bidi("browsingContext.navigate", { context, url: base + "/#" + hash.replace(/^#/, ""), wait: "complete" });
const until = async (expr, what) => { for (let i = 0; i < 60; i++) { if (await run(expr)) return; await new Promise((r) => setTimeout(r, 100)); } throw new Error("timed out waiting for " + what); };
const mainText = () => run("document.getElementById('main') ? document.getElementById('main').innerText : ''");

let failed = 0;
const check = (ok, what) => { console.log((ok ? "ok   " : "FAIL ") + what); if (!ok) failed++; };
try {
  // A page error anywhere is a failure: a preload script runs in every document before the page's own scripts
  // (so it survives reloads) and keeps what it sees in sessionStorage, which a reload does not clear. A rejected
  // promise is how an exception in an async handler or in refresh code surfaces.
  await bidi("script.addPreloadScript", {
    functionDeclaration: `() => {
      const note = (m) => { try { const a = JSON.parse(sessionStorage.getItem("__errs") || "[]"); a.push(String(m)); sessionStorage.setItem("__errs", JSON.stringify(a)); } catch (e) { /* storage blocked */ } };
      window.addEventListener("error", (e) => note("error: " + e.message));
      window.addEventListener("unhandledrejection", (e) => note("unhandledrejection: " + (e.reason && e.reason.message || e.reason)));
    }`,
  });
  await open("/updates");
  await until("!!document.querySelector('table')", "the Updates list");
  let t = await mainText();
  check(/hosts/i.test(t) && /app1/.test(t) && /update available/i.test(t), "Updates list renders hosts and the guest");
  check(/import records/i.test(t), "admin sees the import panel");
  check(await run("getComputedStyle(document.querySelector('table')).display !== 'none'"), "styles are applied (CSP allows app.css)");

  await open("/updates/h1/120");
  await until("!!Array.from(document.querySelectorAll('button')).find((b) => b.textContent === 'Plan update')", "the guest detail");
  t = await mainText();
  check(/advanced options for the plan/i.test(t) && /bind mounts/i.test(t) && /history/i.test(t), "detail renders actions, advanced options, binds, history");
  check(await run("(() => { const l = document.getElementById('aac').parentElement; return l.hidden && getComputedStyle(l).display === 'none'; })()"), "accept_image_defaults is hidden before a refusing plan");
  await run("Array.from(document.querySelectorAll('button')).find((b) => b.textContent === 'Plan update').click()");
  await until("!document.getElementById('aac').parentElement.hidden", "accept_image_defaults to appear");
  check(true, "accept_image_defaults appears after a plan refuses over the image's defaults");
  check(/plan refused/.test(await mainText()), "refusal is shown");

  // Re-adopt: ask, send, and show what it replaces.
  // The plan's end marks the guest stale until a fresh fetch lands; Re-adopt is off until then.
  await until("(() => { const b = Array.from(document.querySelectorAll('button')).find((b) => b.textContent === 'Re-adopt…'); return !!b && !b.disabled; })()", "Re-adopt to be enabled");
  await run("window.confirm = () => true; const r = document.getElementById('ar'); r.value = 'docker.io/library/app1:2'; r.dispatchEvent(new Event('input', { bubbles: true }))");
  await run("Array.from(document.querySelectorAll('button')).find((b) => b.textContent === 'Re-adopt…').click()");
  await until("document.getElementById('main').innerText.includes('This replaces the earlier record')", "the adopt note");
  check(posts.includes("POST /api/v1/oci/h1/120/adopt"), "re-adopt posted to the adopt route and the note shows `replaces`");

  // Placement: every readout of the server's own answers, then a refresh while the person is typing,
  // has a dropdown chosen and has text selected. The page refreshes every 5 s; the waits below span two.
  await open("/guests/h1/101");
  const panel = "[...document.querySelectorAll('section')].find((s) => s.getAttribute('aria-label') === 'Placement')";
  await until(`(() => { const p = ${panel}; return !!p && /Floating/.test(p.innerText); })()`, "the placement panel");
  t = await run(`${panel}.innerText`);
  check(/prefer\s+h2 > h1\s+fast disks/.test(t) && /anti\s+group web\s+spread/.test(t) && /h2 first/.test(t) && !/undefined|null|NaN/.test(t), "placement readouts: rules, verdicts and recovery render from the server's answer");
  for (const [name, want] of [["tied", /Hardware-tied[\s\S]*hostpci0[\s\S]*Waits for h1 to return/], ["restricted", /refuses this container's configuration to the read-only token/], ["unreadable", /Concord has no configuration/], ["pinned", /Held by its pin \(licence\)/]]) {
    placement = plfx(name);
    await until(`/${want.source.replace(/\//g, "\\/")}/.test(${panel}.innerText)`, "the " + name + " answer");
    check(!/undefined|null|NaN/.test(await run(`${panel}.innerText`)), "placement " + name + ": shown, nothing blank");
  }
  placement = plfx("floating");
  await until(`/Floating/.test(${panel}.innerText)`, "floating again");
  await run(`(() => { const f = ${panel}.querySelector('form'); const [, reason] = f.querySelectorAll('input'); reason.focus(); reason.value = 'half a sen'; reason.setSelectionRange(3, 3); reason.dispatchEvent(new Event('input', { bubbles: true })); window.__reason = reason; })()`);
  placement = plfx("tied");
  await until(`/Hardware-tied/.test(${panel}.innerText)`, "new data while typing");
  check(await run("document.activeElement === window.__reason && window.__reason.value === 'half a sen' && window.__reason.selectionStart === 3"), "refresh while typing keeps the node, focus, text and caret");
  await run(`(() => { const sel = ${panel}.querySelector('select'); sel.value = 'anti'; sel.dispatchEvent(new Event('change', { bubbles: true })); window.__kind = ${panel}.querySelector('select'); window.__kind.focus(); })()`);
  placement = plfx("pinned");
  await until(`/licence/.test(${panel}.innerText)`, "new data with a dropdown chosen");
  check(await run("window.__kind.isConnected && document.activeElement === window.__kind && window.__kind.value === 'anti'"), "refresh keeps the chosen, focused dropdown");
  await run(`(() => { document.activeElement.blur(); const c = [...${panel}.querySelectorAll('th')].find((x) => x.textContent === 'h2'); window.getSelection().selectAllChildren(c); window.__sel = window.getSelection().toString(); })()`);
  placement = plfx("floating");
  await new Promise((r) => setTimeout(r, 7000));
  check(await run("window.getSelection().toString() === window.__sel && window.__sel === 'h2'") && /Held by its pin/.test(await run(`${panel}.innerText`)), "a refresh leaves the panel as it is while text in it is selected");
  check(/paused while text is selected/.test(await run("document.querySelector('.updated').textContent")), "and the Updated line says the page is paused");
  await run("window.getSelection().removeAllRanges()");
  await until(`/Floating/.test(${panel}.innerText)`, "the page to catch up after the selection is dropped");
  check(true, "and the page catches up once the selection is dropped");
  // Enter in Reason saves; the repaint that shows "Saved." keeps one form and the focus where it was.
  await run(`(() => { const f = ${panel}.querySelector('form'); const k = f.querySelector('select'); k.value = 'anti'; k.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await until(`${panel}.querySelector('form').querySelector('input[maxlength="64"]') !== null`, "the group field");
  await run(`(() => { const f = ${panel}.querySelector('form'); const [g, r] = f.querySelectorAll('input'); g.value = 'db'; g.dispatchEvent(new Event('input', { bubbles: true })); r.focus(); r.value = 'split'; r.dispatchEvent(new Event('input', { bubbles: true })); window.__reason = r; f.requestSubmit(); })()`);
  await until(`/Saved\./.test(${panel}.innerText)`, "the save");
  check(await run(`${panel}.querySelectorAll('form').length === 1 && document.activeElement === window.__reason && window.__reason.isConnected && window.__reason.value === ''`), "a save keeps one form, the focus in Reason, and clears the draft");
  check(/anti\s+group db\s+split/.test(await run(`${panel}.innerText`)), "the saved rule is shown");

  // dom.js against a real DOM, where an <option>'s and a <meter>'s value are attributes and focus is the
  // browser's: options that shift under a select (unfocused, and focused as the guests filter patches it),
  // a meter, a retired form, and the focus passing to a successor with its caret.
  const r = JSON.parse(await run(`(async () => {
    const { assign, listen, patch, rendered } = await import('/ui/dom.js');
    const h = (tag, props = {}, ...kids) => {
      const el = document.createElement(tag);
      for (const [k, v] of Object.entries(props)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === 'text') el.textContent = v; else if (k.startsWith('on')) listen(el, k.slice(2), v); else if (k in el) assign(el, k, v); else el.setAttribute(k, v);
      }
      for (const kid of kids.flat()) if (kid) el.append(kid);
      rendered(el);
      return el;
    };
    const root = document.createElement('div');
    document.getElementById('main').append(root);
    const out = {};
    const opts = (vals) => vals.map((v) => h('option', { value: v, text: v || 'All' }));
    const pairs = (sel) => [...sel.options].map((o) => o.value + '=' + o.textContent).join(' ') + ' chosen ' + sel.value + '=' + sel.selectedOptions[0].textContent;
    patch(root, h('select', {}, opts(['', 'a', 'c'])), h('meter', { min: 0, max: 100, value: 10 }));
    const sel = root.querySelector('select');
    sel.value = 'c';
    patch(root, h('select', {}, opts(['', 'a', 'b', 'c'])), h('meter', { min: 0, max: 100, value: 80 }));
    out.unfocused = pairs(sel);
    out.meter = root.querySelector('meter').value;
    sel.focus();
    patch(sel, opts(['', 'a', 'a2', 'b', 'c']));
    out.focused = pairs(sel) + (document.activeElement === sel ? ' focused' : ' blurred');
    const form = (on) => [on ? h('form', { 'data-key': 'old' }, h('input', { id: 'x1', type: 'text' }), h('input', { id: 'x2', type: 'text' }), h('button', { type: 'submit', text: 'Go' })) : null, h('p', { text: 'after' })];
    patch(root, form(true));
    const x2 = root.querySelector('#x2'), f = root.querySelector('form');
    x2.focus();
    patch(root, form(false));
    out.retired = [document.activeElement === x2, f.isConnected, f.querySelector('button').disabled, f.querySelectorAll('[id]').length, f.getAttribute('aria-disabled'), getComputedStyle(f).opacity].join(' ');
    x2.blur();
    patch(root, form(false));
    out.gone = !f.isConnected;
    const swap = (old) => [old ? h('form', { 'data-key': 'adopt' }, h('input', { id: 'sw', type: 'text', value: 'hello' })) : h('div', { 'data-key': 'readopt' }, h('input', { id: 'sw', type: 'text', value: 'hello' }))];
    patch(root, swap(true));
    const from = root.querySelector('#sw');
    from.focus(); from.setSelectionRange(2, 2);
    patch(root, swap(false));
    const to = root.querySelector('#sw');
    out.passed = [to !== from, document.activeElement === to, to.selectionStart, root.querySelectorAll('form').length, root.querySelectorAll('.retired').length].join(' ');
    document.activeElement.blur();
    root.remove();
    return JSON.stringify(out);
  })()`));
  check(r.unfocused === "=All a=a b=b c=c chosen c=c", "options shifting under a select keep value with label, and the choice by value: " + r.unfocused);
  check(r.focused === "=All a=a a2=a2 b=b c=c chosen c=c focused", "the same under a focused select patched directly: " + r.focused);
  check(r.meter === 80, "a meter follows the page: " + r.meter);
  check(r.retired === "true true true 0 true 0.55" && r.gone === true, "a retired form keeps the focus, is dimmed and off, has no ids, and goes on blur: " + r.retired);
  check(r.passed === "true true 2 0 0", "the focus passes to the successor with the same id, caret included, and nothing is retired: " + r.passed);

  // Themes: a fresh browser gets Sage and aubergine, dark; the picker applies at once, the choice survives a reload,
  // and the native controls follow the mode. (theme.js is a classic script from <head>: CSP stays script-src 'self'.)
  await open("/updates");
  await until("!!document.querySelector('.themepick select')", "the theme picker");
  const look = () => run("(() => { const r = document.documentElement; return [r.dataset.theme, r.dataset.mode, getComputedStyle(r).colorScheme, getComputedStyle(document.body).backgroundColor].join(' '); })()");
  check(await look() === "sage dark dark rgb(18, 21, 15)", "a fresh browser is Sage and aubergine, dark: " + await look());
  const pick = (label, value) => run(`(() => { const s = [...document.querySelectorAll('.themepick label')].find((l) => l.textContent.startsWith('${label}')).querySelector('select'); s.value = '${value}'; s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await pick("Theme", "vineyard");
  await pick("Mode", "light");
  check(await look() === "vineyard light light rgb(246, 244, 243)", "the picker applies at once: " + await look());
  check(await run("getComputedStyle(document.querySelector('.top')).backgroundColor") === "rgb(58, 29, 92)", "Grape header fills the top bar");
  await bidi("browsingContext.reload", { context, wait: "complete" });
  await until("!!document.querySelector('table')", "the list after a reload");
  check(await look() === "vineyard light light rgb(246, 244, 243)", "the choice survives a reload: " + await look());
  await run("(localStorage.setItem('concord.theme', 'mulberry'), localStorage.setItem('concord.mode', 'sepia'))");
  await bidi("browsingContext.reload", { context, wait: "complete" });
  await until("!!document.querySelector('table')", "the list after a reload");
  check(await look() === "sage dark dark rgb(18, 21, 15)", "a saved theme that no longer exists falls back to the default: " + await look());

  // Read-only: no import panel, actions off.
  role = "readonly";
  await open("/updates");
  // A real reload, awaited to completion; then wait for something only the read-only session renders (the header's role).
  await bidi("browsingContext.reload", { context, wait: "complete" });
  await until("!!document.querySelector('.role') && document.querySelector('.role').textContent.includes('readonly') && !!document.querySelector('table')", "the read-only list");
  check(!/import records/i.test(await mainText()), "read-only user has no import panel");
  await open("/updates/h1/120");
  await until("!!Array.from(document.querySelectorAll('button')).find((b) => b.textContent === 'Plan update')", "read-only detail");
  check(await run("Array.from(document.querySelectorAll('button')).filter((b) => /Plan update|Update…|Commit…|Re-adopt…/.test(b.textContent)).every((b) => b.disabled)"), "read-only: actions are disabled");
  const errs = await run("sessionStorage.getItem('__errs') || '[]'");
  check(errs === "[]", "no page errors" + (errs === "[]" ? "" : ": " + errs));
} catch (e) { console.error(e); failed++; }
cleanup();
process.exit(failed ? 1 : 0);
