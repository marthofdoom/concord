// A just-enough DOM for assets/app.js: elements, text, events, a query by
// tag/class/id, and fake timers. It is not a browser; it exists so the view
// code runs end to end in `node --test` (and so in CI). Behaviour it does not
// model (layout, focus, CSS, real form semantics) is out of what the tests claim.

export class Node_ {
  get nextSibling() { const p = this.parentNode; return p ? p.children[p.children.indexOf(this) + 1] || null : null; }
}
// A node that leaves its place takes the focus with it, as in a browser: the
// focused element (or an ancestor of it) moved or removed is blurred.
function leaves(n) {
  const a = globalThis.document && globalThis.document.activeElement;
  if (a && n instanceof Element && n.contains(a)) globalThis.document.activeElement = null;
}
class Text extends Node_ {
  constructor(t) { super(); this.data = String(t); this.parentNode = null; this.nodeType = 3; }
  get textContent() { return this.data; }
}
const PROPS = ["selected", "id", "href", "title", "value", "disabled", "hidden", "type", "name", "placeholder", "checked", "accept", "scope",
  "min", "step", "required", "autofocus", "autocomplete", "inputMode", "src", "alt", "width", "height", "tabindex", "files"];

export class Element extends Node_ {
  constructor(tag) {
    super();
    this.tagName = tag.toUpperCase();
    this.nodeType = 1;
    this.children = [];
    this.parentNode = null;
    this.attrs = {};
    this.listeners = {};
    this.className = "";
    for (const p of PROPS) {
      if (p === "value" && tag.toUpperCase() === "SELECT") continue;
      this[p] = p === "disabled" || p === "hidden" || p === "checked" || p === "required" || p === "selected" ? false : p === "value" ? "" : undefined;
    }
    const el = this;
    this.classList = {
      toggle(c, on) { const s = new Set(el.className.split(/\s+/).filter(Boolean)); (on === undefined ? !s.has(c) : on) ? s.add(c) : s.delete(c); el.className = [...s].join(" "); },
      contains(c) { return el.className.split(/\s+/).includes(c); },
    };
    if (this.tagName === "SELECT") {
      // The value of a select is its selected option's (the first, if none is).
      let own = "";
      Object.defineProperty(this, "value", {
        get() { const o = el.children.find((c) => c.selected) || el.children[0]; return o ? o.value : own; },
        set(v) { own = v; for (const c of el.children) c.selected = c.value === v; },
      });
    }
    this.dataset = new Proxy({}, { get: (_, k) => el.attrs["data-" + String(k)] });
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  // A node has one parent: appending one that is already placed moves it, as in a browser.
  append(...kids) { for (const k of kids) { if (k.parentNode) k.parentNode.removeChild(k); k.parentNode = this; this.children.push(k); } }
  appendChild(k) { this.append(k); return k; }
  removeChild(k) { leaves(k); const i = this.children.indexOf(k); if (i >= 0) this.children.splice(i, 1); k.parentNode = null; return k; }
  replaceChild(nw, old) {
    leaves(old);
    if (nw.parentNode) nw.parentNode.removeChild(nw);
    const i = this.children.indexOf(old);
    this.children[i] = nw; nw.parentNode = this; old.parentNode = null;
    return old;
  }
  insertBefore(nw, ref) {
    if (nw.parentNode) nw.parentNode.removeChild(nw);
    const i = ref ? this.children.indexOf(ref) : this.children.length;
    this.children.splice(i, 0, nw); nw.parentNode = this;
    return nw;
  }
  replaceChildren(...kids) { for (const c of this.children) { leaves(c); c.parentNode = null; } this.children = []; this.append(...kids); }
  get childNodes() { return this.children; }
  get firstChild() { return this.children[0] || null; }
  get lastChild() { return this.children[this.children.length - 1] || null; }
  get attributes() { return Object.entries(this.attrs).map(([name, value]) => ({ name, value })); }
  contains(n) { for (let x = n; x; x = x.parentNode) if (x === this) return true; return false; }
  get ownerDocument() { return globalThis.document; }
  get textContent() { return this.children.map((c) => c.textContent).join(""); }
  set textContent(t) { for (const c of this.children) leaves(c); this.children = []; if (t !== "") this.append(new Text(t)); }
  addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
  dispatch(t, ev = {}) { for (const f of this.listeners[t] || []) f({ preventDefault() {}, target: this, ...ev }); }
  // A click does nothing on a disabled control, as in a browser.
  click() { if (!this.disabled) this.dispatch("click"); }
  focus() { if (!this.disabled) globalThis.document.activeElement = this; }
  blur() { if (globalThis.document.activeElement === this) globalThis.document.activeElement = null; this.dispatch("blur"); for (const f of globalThis.document.listeners.focusout || []) f({ target: this }); }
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
    hidden: false, title: "", listeners: {}, activeElement: null, selection: null,
    // A selection is {anchor nodes}: a test sets `doc.selection = { nodes: [textNode...] }` for a non-empty one.
    getSelection() {
      const sel = this.selection;
      return { rangeCount: sel ? 1 : 0, isCollapsed: !sel, containsNode: (n) => !!sel && sel.nodes.some((x) => x === n || (n.contains && n.contains(x))) };
    },
    createElement: (t) => new Element(t),
    createTextNode: (t) => new Text(t),
    // SVG elements are plain elements to the shim; the namespace is not modelled.
    createElementNS: (ns, t) => Object.assign(new Element(t), { namespaceURI: ns }),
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
