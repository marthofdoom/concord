// How the console repaints without taking the page out from under the person
// using it. Every periodic refresh used to rebuild each panel's DOM; a node
// replaced while it had focus lost the focus, the caret, an open dropdown or a
// text selection. `patch` instead reconciles the existing nodes with the freshly
// built ones: a node that has not changed is not touched, a node that has is
// updated in place, and the node the person is in is never moved, replaced or
// removed (the page repaints again on blur or when the selection is dropped).
//
// Same rule as app.js: nothing here parses markup; text goes in as text nodes.

const TEXT = 3;
const ELEMENT = 1;

// Properties h() sets that an attribute copy would miss (the shim, and
// properties that do not reflect). `value` and `checked` are not here: they are
// the person's to change and have their own rule below.
const PROPS = ["disabled", "hidden", "id", "href", "title", "type", "name", "placeholder", "accept", "scope", "min", "step", "required", "tabindex", "inputMode", "maxLength"];
const FORM = ["INPUT", "SELECT", "TEXTAREA"];

// One listener per event type per element, calling whatever handler is
// current. A patched element takes its handlers from the freshly built one, so
// a click must not run the closure of an earlier repaint. A handler therefore
// runs on the live node, not the one it was built with: it reads the control
// through `e.target`, never through a variable holding the built element.
export function listen(el, type, fn) {
  const handlers = (el.__on ||= {});
  const wired = (el.__wired ||= {});
  handlers[type] = fn;
  if (!wired[type]) {
    wired[type] = true;
    el.addEventListener(type, (e) => (el.__on[type] ? el.__on[type](e) : undefined));
  }
}

// What the form control showed when it was built, so a later repaint can tell
// "the page's data changed" (apply it) from "the person typed" (leave it).
export function rendered(el) {
  if (FORM.includes(el.tagName)) el.__r = { value: el.value, checked: !!el.checked };
}

function sel() {
  return typeof document.getSelection === "function" ? document.getSelection() : null;
}

// A non-empty text selection reaches into `node`.
export function selectedIn(node) {
  const s = sel();
  return !!s && s.rangeCount > 0 && !s.isCollapsed && typeof s.containsNode === "function" && s.containsNode(node, true);
}

// True while the person is using `node`: it holds the focus, or a non-empty
// text selection reaches into it.
export function inUse(node) {
  const active = document.activeElement;
  if (active && active !== node.ownerDocument?.body && active.tagName !== "BODY" && typeof node.contains === "function" && node.contains(active)) return true;
  return selectedIn(node);
}

function sameKind(old, nw) {
  if (old.nodeType !== nw.nodeType) return false;
  if (old.nodeType === TEXT) return true;
  if (old.nodeType !== ELEMENT) return false;
  return old.tagName === nw.tagName && old.namespaceURI === nw.namespaceURI && old.id === nw.id && old.type === nw.type;
}

// `value` is the person's (see syncValue), and so is a <details>' `open`: the
// page never sets it, and copying its absence would fold the section shut.
function own(el, name) {
  return name === "value" || (name === "open" && el.tagName === "DETAILS");
}

function syncAttrs(old, nw) {
  const want = new Map();
  for (const a of Array.from(nw.attributes || [])) want.set(a.name, a.value);
  for (const a of Array.from(old.attributes || [])) if (!want.has(a.name) && !own(old, a.name)) old.removeAttribute(a.name);
  for (const [k, v] of want) if (!own(old, k) && old.getAttribute(k) !== v) old.setAttribute(k, v);
}

function syncProps(old, nw) {
  if (old.namespaceURI && old.namespaceURI.endsWith("svg")) return;
  for (const p of PROPS) if (nw[p] !== undefined && old[p] !== nw[p]) old[p] = nw[p];
  if (old.className !== nw.className) old.className = nw.className;
}

function syncHandlers(old, nw) {
  const next = nw.__on || {};
  for (const t of Object.keys(old.__on || {})) if (!(t in next)) delete old.__on[t];
  for (const [t, fn] of Object.entries(next)) listen(old, t, fn);
}

// The page's value for a control replaces the person's only when the page's own
// value changed since the last repaint.
function syncValue(old, nw) {
  if (!FORM.includes(old.tagName) || !nw.__r) return;
  const prev = old.__r || { value: old.value, checked: !!old.checked };
  if (nw.__r.value !== prev.value) { if (old.value !== nw.__r.value) old.value = nw.__r.value; }
  if (nw.__r.checked !== prev.checked) { if (!!old.checked !== nw.__r.checked) old.checked = nw.__r.checked; }
  old.__r = { value: nw.__r.value, checked: nw.__r.checked };
}

function syncNode(old, nw) {
  if (old.nodeType === TEXT) {
    if (old.data !== nw.data && !inUse(old)) old.data = nw.data;
    return;
  }
  syncAttrs(old, nw);
  syncProps(old, nw);
  syncHandlers(old, nw);
  // An open dropdown closes when its options change under it, and a textarea's
  // children are its default text, not its content.
  const hold = old.tagName === "TEXTAREA" || (old.tagName === "SELECT" && inUse(old));
  if (!hold) syncChildren(old, Array.from(nw.childNodes));
  if (old.tagName === "SELECT" && hold) return;
  syncValue(old, nw);
}

const keyOf = (n) => (n.nodeType === ELEMENT && typeof n.getAttribute === "function" ? n.getAttribute("data-key") : null);

// A node kept only because the person is in it, after the page has dropped it:
// its handlers now only stop the event, so a closure built from data the page
// has since replaced can never act, and the browser does not act in its place
// (a form is not submitted natively). It goes at the next repaint after they
// leave it.
const halt = (e) => { if (e && typeof e.preventDefault === "function") e.preventDefault(); };
function retire(node) {
  node.__stale = true;
  const walk = (n) => {
    if (n.__on) for (const t of Object.keys(n.__on)) n.__on[t] = halt;
    for (const c of Array.from(n.childNodes || [])) walk(c);
  };
  walk(node);
}

// The index in `list` of the new node that stands for `a`, the old child the
// person is in: the one with its `data-key`; unkeyed, the one of its kind at
// the same rank among the unkeyed nodes of that kind. -1 when there is none.
function partnerOf(a, olds, list) {
  const self = list.indexOf(a);
  if (self >= 0) return self;
  if (a.__stale) return -1;
  const k = keyOf(a);
  if (k !== null) return list.findIndex((n) => keyOf(n) === k && sameKind(a, n));
  const rank = olds.slice(0, olds.indexOf(a)).filter((o) => !o.__stale && keyOf(o) === null && sameKind(o, a)).length;
  let r = 0;
  for (let i = 0; i < list.length; i++) {
    if (keyOf(list[i]) !== null || !sameKind(a, list[i])) continue;
    if (r === rank) return i;
    r++;
  }
  return -1;
}

// Pairs each new node with an old one to update in place: a node that is
// already a child with itself, a keyed node only with an old node of the same
// key, an unkeyed one with the next unused old node of its kind (looking
// ahead, so a node of another kind inserted or removed earlier does not shift
// the rest onto the wrong partners; items of one kind that can come and go or
// reorder carry keys). Unpaired new nodes are inserted; unpaired old ones go.
function pairUp(parent, olds, news) {
  const pairs = new Map();
  const used = new Set();
  const byKey = new Map();
  const plain = [];
  for (const o of olds) {
    const k = keyOf(o);
    if (k === null) plain.push(o);
    else if (byKey.has(k)) byKey.get(k).push(o);
    else byKey.set(k, [o]);
  }
  for (const nw of news) if (nw.parentNode === parent && olds.includes(nw)) { pairs.set(nw, nw); used.add(nw); }
  let cur = 0;
  for (const nw of news) {
    if (pairs.has(nw)) continue;
    const k = keyOf(nw);
    if (k !== null) {
      const q = byKey.get(k) || [];
      while (q.length) {
        const o = q.shift();
        if (!used.has(o) && sameKind(o, nw)) { pairs.set(nw, o); used.add(o); break; }
      }
      continue;
    }
    for (let i = cur; i < plain.length; i++) {
      if (used.has(plain[i]) || !sameKind(plain[i], nw)) continue;
      pairs.set(nw, plain[i]); used.add(plain[i]); cur = i + 1;
      break;
    }
  }
  return pairs;
}

// Makes `parent`'s children the nodes `list` describes. The child the person
// is in (at most one: focus is in one place, and a selection holds the whole
// patch) is never moved, replaced or removed, since a browser takes the focus
// from a node that leaves its place; the other nodes are placed around it.
// Paired with a new node it is updated in place, handlers included, like any
// other; with none (its row is gone) it stays where it is, retired.
function syncChildren(parent, list) {
  const olds = Array.from(parent.childNodes);
  const a = olds.find((o) => inUse(o)) || null;
  const j = a ? partnerOf(a, olds, list) : -1;
  const rest = olds.filter((o) => o !== a && !o.__stale);
  const pairs = pairUp(parent, rest, list.filter((_, i) => i !== j));
  const want = list.map((nw, i) => (i === j ? a : pairs.get(nw) || nw));
  list.forEach((nw, i) => { if (want[i] !== nw) syncNode(want[i], nw); });
  let split = j;
  if (a && j < 0) {
    retire(a);
    // It stays after the last kept node that was before it.
    const at = olds.indexOf(a);
    split = 0;
    want.forEach((n, i) => { const o = olds.indexOf(n); if (o >= 0 && o < at) split = i + 1; });
    want.splice(split, 0, a);
  }
  const keep = new Set(want);
  for (const o of olds) if (o !== a && !keep.has(o)) parent.removeChild(o);
  // The nodes that go after `a` first (some may sit before it now), then the
  // ones before it; `ref` only walks forward, so `a` is never moved.
  if (a) {
    let ref = a.nextSibling;
    for (const n of want.slice(split + 1)) { if (n === ref) ref = ref.nextSibling; else parent.insertBefore(n, ref); }
  }
  let ref = parent.firstChild;
  for (const n of a ? want.slice(0, split) : want) { if (n === ref) ref = ref.nextSibling; else parent.insertBefore(n, ref); }
}

// Panels whose repaint is waiting on a text selection, so the page can say
// that what it shows is paused rather than let it look current.
const held = new Set();
export function paused() {
  for (const p of held) if (p.isConnected !== false) return true;
  return false;
}

// Makes `parent`'s children what `kids` describe, changing as little as it can.
// Kids are nodes built for this call (null, undefined and false are skipped).
// While text is selected inside `parent` the whole repaint waits, so what is
// being read or copied is never half new and half old; focus, which the
// person's own clicks and typing set, only protects the node it is in. Items
// of a list that can reorder carry a `data-key`, so the node in use stays with
// its own item (its link, its handler) and is never handed another row's.
export function patch(parent, ...kids) {
  if (selectedIn(parent)) { held.add(parent); return; }
  held.delete(parent);
  syncChildren(parent, kids.flat().filter((k) => k !== null && k !== undefined && k !== false));
}

// A page change: nothing of the old page is kept.
export function mount(parent, ...kids) {
  held.clear();
  parent.replaceChildren(...kids.flat().filter((k) => k !== null && k !== undefined && k !== false));
}

// Repaints once the person has let go: calls `again` after focus leaves a
// control or a selection is dropped. `delay` lets a click finish first.
export function onSettled(again, delay = 200) {
  let timer = null;
  const soon = () => { clearTimeout(timer); timer = setTimeout(again, delay); };
  document.addEventListener("focusout", soon);
  document.addEventListener("selectionchange", () => { const s = sel(); if (!s || s.isCollapsed) soon(); });
}
