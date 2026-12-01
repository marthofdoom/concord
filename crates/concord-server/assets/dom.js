// How the console repaints without taking the page out from under the person
// using it. Every periodic refresh used to rebuild each panel's DOM; a node
// replaced while it had focus lost the focus, the caret, an open dropdown or a
// text selection. `patch` instead reconciles the existing nodes with the freshly
// built ones: a node that has not changed is not touched, a node that has is
// updated in place, and anything the person is using is left alone until they
// are done (the page repaints again on blur or when the selection is dropped).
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
// a click must not run the closure of an earlier repaint.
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

function syncAttrs(old, nw) {
  const want = new Map();
  for (const a of Array.from(nw.attributes || [])) want.set(a.name, a.value);
  for (const a of Array.from(old.attributes || [])) if (!want.has(a.name) && a.name !== "value") old.removeAttribute(a.name);
  for (const [k, v] of want) if (k !== "value" && old.getAttribute(k) !== v) old.setAttribute(k, v);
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

function syncChildren(parent, list) {
  let i = 0;
  for (const nw of list) {
    const old = parent.childNodes[i];
    if (!old) { parent.appendChild(nw); i++; continue; }
    if (old === nw) { i++; continue; }
    if (sameKind(old, nw)) { syncNode(old, nw); i++; continue; }
    // A different node where the person is working: keep theirs for now.
    if (!inUse(old)) parent.replaceChild(nw, old);
    i++;
  }
  while (parent.childNodes.length > i) {
    const extra = parent.childNodes[parent.childNodes.length - 1];
    if (inUse(extra)) break;
    parent.removeChild(extra);
  }
}

// Makes `parent`'s children what `kids` describe, changing as little as it can.
// Kids are nodes built for this call (null, undefined and false are skipped).
// While text is selected inside `parent` the whole repaint waits, so what is
// being read or copied is never half new and half old; focus, which the
// person's own clicks and typing set, only protects the node it is in.
export function patch(parent, ...kids) {
  if (selectedIn(parent)) return;
  syncChildren(parent, kids.flat().filter((k) => k !== null && k !== undefined && k !== false));
}

// A page change: nothing of the old page is kept.
export function mount(parent, ...kids) {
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
