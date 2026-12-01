// A just-enough DOM for assets/app.js: elements, text, events, a query by
// tag/class/id, and fake timers. It is not a browser; it exists so the view
// code runs end to end in `node --test` (and so in CI). Behaviour it does not
// model (layout, focus, CSS, real form semantics) is out of what the tests claim.

export class Node_ { }
class Text extends Node_ {
  constructor(t) { super(); this.data = String(t); this.parentNode = null; }
  get textContent() { return this.data; }
}
const PROPS = ["id", "href", "title", "value", "disabled", "hidden", "type", "name", "placeholder", "checked", "accept", "scope",
  "min", "step", "required", "autofocus", "autocomplete", "inputMode", "src", "alt", "width", "height", "tabindex", "files"];

export class Element extends Node_ {
  constructor(tag) {
    super();
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attrs = {};
    this.listeners = {};
    this.className = "";
    for (const p of PROPS) this[p] = p === "disabled" || p === "hidden" || p === "checked" || p === "required" ? false : p === "value" ? "" : undefined;
    const el = this;
    this.classList = {
      toggle(c, on) { const s = new Set(el.className.split(/\s+/).filter(Boolean)); (on === undefined ? !s.has(c) : on) ? s.add(c) : s.delete(c); el.className = [...s].join(" "); },
      contains(c) { return el.className.split(/\s+/).includes(c); },
    };
    this.dataset = new Proxy({}, { get: (_, k) => el.attrs["data-" + String(k)] });
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  append(...kids) { for (const k of kids) { k.parentNode = this; this.children.push(k); } }
  replaceChildren(...kids) { this.children = []; this.append(...kids); }
  get textContent() { return this.children.map((c) => c.textContent).join(""); }
  set textContent(t) { this.children = []; if (t !== "") this.append(new Text(t)); }
  addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
  dispatch(t, ev = {}) { for (const f of this.listeners[t] || []) f({ preventDefault() {}, target: this, ...ev }); }
  // A click does nothing on a disabled control, as in a browser.
  click() { if (!this.disabled) this.dispatch("click"); }
  focus() {}
  querySelectorAll(sel) { const out = []; walk(this, (e) => { if (e !== this && matches(e, sel)) out.push(e); }); return out; }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}
function walk(e, f) { if (!(e instanceof Element)) return; f(e); for (const c of e.children) walk(c, f); }
function matches(e, sel) {
  if (sel.startsWith(".")) return e.className.split(/\s+/).includes(sel.slice(1));
  if (sel.startsWith("#")) return e.id === sel.slice(1);
  return e.tagName === sel.toUpperCase();
}

export const all = (root, pred) => { const out = []; walk(root, (e) => { if (pred(e)) out.push(e); }); return out; };
export const byTag = (root, tag) => all(root, (e) => e.tagName === tag.toUpperCase());
export const text = (e) => e.textContent;
export const button = (root, label) => all(root, (e) => e.tagName === "BUTTON" && e.textContent === label)[0];
export const heading = (root, label) => all(root, (e) => /^H[1-3]$/.test(e.tagName) && e.textContent === label)[0];

// Fake timers: nothing runs until the test says so, and nothing keeps the process alive.
export function makeTimers() {
  const q = [];
  return {
    setTimeout: (fn, ms) => { const t = { fn, ms, id: q.length + 1 }; q.push(t); return t.id; },
    setInterval: () => 0,
    clearTimeout: (id) => { const i = q.findIndex((t) => t.id === id); if (i >= 0) q.splice(i, 1); },
    pending: () => q.map((t) => t.ms),
    async fire() { const due = q.splice(0); for (const t of due) await t.fn(); },
  };
}

export const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };

// Installs the globals app.js uses. Returns handles for the test.
export function installDom({ hash = "#/", fetchImpl, timers }) {
  const root = new Element("div");
  root.id = "app";
  const doc = {
    hidden: false, title: "", listeners: {},
    createElement: (t) => new Element(t),
    createTextNode: (t) => new Text(t),
    // SVG elements are plain elements to the shim; the namespace is not modelled.
    createElementNS: (_ns, t) => new Element(t),
    getElementById: (id) => (id === "app" ? root : null),
    addEventListener(t, f) { (this.listeners[t] ||= []).push(f); },
  };
  const win = {
    listeners: {}, confirms: [], confirmAnswer: true,
    addEventListener(t, f) { (this.listeners[t] ||= []).push(f); },
    scrollTo() {},
    confirm(msg) { this.confirms.push(msg); return this.confirmAnswer; },
  };
  const loc = { hash };
  Object.assign(globalThis, {
    document: doc, window: win, location: loc, Node: Node_, fetch: fetchImpl,
    setTimeout: timers.setTimeout, setInterval: timers.setInterval, clearTimeout: timers.clearTimeout,
  });
  return {
    root, doc, win, loc,
    go(h) { loc.hash = h; for (const f of win.listeners.hashchange || []) f(); },
    hide(on) { doc.hidden = on; for (const f of doc.listeners.visibilitychange || []) f(); },
  };
}
