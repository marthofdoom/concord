// How the console repaints without taking the page out from under the person
// using it. Every periodic refresh used to rebuild each panel's DOM; a node
// replaced while it had focus lost the focus, the caret, an open dropdown or a
// text selection. `patch` instead reconciles the existing nodes with the freshly
// built ones: a node that has not changed is not touched, a node that has is
// updated in place, and the node the person is in is never moved or replaced
// (the page repaints again on blur or when the selection is dropped). It is
// removed in one case only: the page has dropped it and shows a successor to
// the focused control, which has then taken the focus (passFocus).
//
// Same rule as app.js: nothing here parses markup; text goes in as text nodes.

const TEXT = 3;
const ELEMENT = 1;

// What the person changes by using the page, and so what a repaint must not
// overwrite with the page's own idea of it: what a control holds, whether a
// box is ticked, which option is chosen, whether a section is unfolded.
// Everything else on an element is the page's, and a repaint makes it what the
// page now says: an <option>'s or a <meter>'s `value` like any other property.
const KEPT = { INPUT: ["value", "checked"], TEXTAREA: ["value"], SELECT: ["value"], OPTION: ["selected"], DETAILS: ["open"] };
const kept = (el, name) => (KEPT[el.tagName] || []).includes(name);
const CONTROLS = ["BUTTON", "INPUT", "SELECT", "TEXTAREA"];

// Sets a property the way h() does, and notes its name: a repaint copies the
// noted properties (an attribute copy alone misses the ones that do not
// reflect), so there is no list of names here to fall behind the page.
export function assign(el, name, value) {
  (el.__p ||= new Set()).add(name);
  el[name] = value;
}

// An SVG element, for drawings that take the page's colours from CSS (a
// <img> cannot). Attributes only, no markup: the same rule as h().
const SVG_NS = "http://www.w3.org/2000/svg";
export function svgEl(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, String(v));
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
  return el;
}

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

// The kept state of an element (KEPT), as it stands. A select's is its value;
// which <option> carries it is settled by the select (see `choice`). A
// <details>' is its `open` attribute, which is where a browser keeps it.
function shown(el) {
  switch (el.tagName) {
    case "INPUT": return { value: el.value, checked: !!el.checked };
    case "TEXTAREA": case "SELECT": return { value: el.value };
    case "DETAILS": return { open: el.getAttribute("open") !== null };
    default: return null;
  }
}
function show(el, name, v) {
  if (name !== "open") el[name] = v;
  else if (v) el.setAttribute("open", "");
  else el.removeAttribute("open");
}

// What the element showed when it was built, so a later repaint can tell "the
// page's data changed" (apply it) from "the person changed it" (leave it).
// Called once the element has its children and its state (a select's chosen
// option is marked `selected` on the option, not set on the select afterwards).
export function rendered(el) {
  const s = shown(el);
  if (s) el.__r = s;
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
  for (const a of Array.from(old.attributes || [])) if (!want.has(a.name) && !kept(old, a.name)) old.removeAttribute(a.name);
  for (const [k, v] of want) if (!kept(old, k) && old.getAttribute(k) !== v) old.setAttribute(k, v);
}

// Every property either build set (see `assign`). One the new build did not set
// reads as its default there, since `nw` is a fresh element, and so is reset.
function syncProps(old, nw) {
  if (old.namespaceURI && old.namespaceURI.endsWith("svg")) return;
  for (const p of new Set([...(old.__p || []), ...(nw.__p || [])])) if (!kept(old, p) && old[p] !== nw[p]) old[p] = nw[p];
  old.__p = nw.__p;
  if (old.className !== nw.className) old.className = nw.className;
}

function syncHandlers(old, nw) {
  const next = nw.__on || {};
  for (const t of Object.keys(old.__on || {})) if (!(t in next)) delete old.__on[t];
  for (const [t, fn] of Object.entries(next)) listen(old, t, fn);
}

// The page's kept state replaces the person's only when the page's own changed
// since the last repaint. `page` is what the fresh node showed while it was
// whole (a select that has given up options reads otherwise).
function syncState(old, page) {
  if (!page) return;
  const prev = old.__r || shown(old);
  for (const name of Object.keys(page)) if (page[name] !== prev[name] && shown(old)[name] !== page[name]) show(old, name, page[name]);
  old.__r = page;
}

function syncNode(old, nw) {
  if (old.nodeType === TEXT) {
    if (old.data !== nw.data && !inUse(old)) old.data = nw.data;
    return;
  }
  // Read from the fresh node before its children are taken from it.
  const page = shown(nw);
  syncAttrs(old, nw);
  syncProps(old, nw);
  syncHandlers(old, nw);
  // An open dropdown closes when its options change under it, and a textarea's
  // children are its default text, not its content.
  const hold = old.tagName === "TEXTAREA" || (old.tagName === "SELECT" && inUse(old));
  if (!hold) syncChildren(old, Array.from(nw.childNodes));
  if (old.tagName === "SELECT" && hold) return;
  syncState(old, page);
}

const keyOf = (n) => (n.nodeType === ELEMENT && typeof n.getAttribute === "function" ? n.getAttribute("data-key") : null);

// A node kept only because the person is in it, after the page has dropped it.
// Its handlers now only stop the event, so a closure built from data the page
// has since replaced can never act, and the browser does not act in its place
// (a form is not submitted natively). It is marked and dimmed (`.retired`,
// aria-disabled) and its controls are disabled, so it does not look live;
// all but the one with the focus, which a browser may take from a control
// that is disabled. Its ids and label targets go, since the page may now show
// their successors; the focused control's id is noted first, for passFocus.
// It is removed at the next repaint after they leave it.
const halt = (e) => { if (e && typeof e.preventDefault === "function") e.preventDefault(); };
let retired = null;
function retire(node) {
  const active = document.activeElement;
  const first = !node.__stale;
  node.__stale = true;
  if (node.nodeType !== ELEMENT) return;
  if (first) node.__heir = active && active.id && node.contains(active) ? { tag: active.tagName, id: active.id } : null;
  retired = node;
  node.setAttribute("aria-disabled", "true");
  node.classList.toggle("retired", true);
  const walk = (n) => {
    if (n.nodeType !== ELEMENT) return;
    if (n.__on) for (const t of Object.keys(n.__on)) n.__on[t] = halt;
    if (n.id) n.id = "";
    n.removeAttribute("id");
    n.removeAttribute("for");
    if (CONTROLS.includes(n.tagName) && n !== active) n.disabled = true;
    for (const c of Array.from(n.childNodes || [])) walk(c);
  };
  walk(node);
}

// The element under `nodes` with this tag and id, or null.
function byId(nodes, tag, id) {
  for (const n of nodes) {
    if (n.nodeType !== ELEMENT) continue;
    if (n.id === id && n.tagName === tag) return n;
    const deeper = byId(Array.from(n.childNodes || []), tag, id);
    if (deeper) return deeper;
  }
  return null;
}
function caretOf(el) {
  try { return typeof el.selectionStart === "number" ? [el.selectionStart, el.selectionEnd] : null; } catch { return null; }
}

// After a repaint of `parent` that left `node` retired: if the page now shows
// a control with the id the focused one had, that control is its successor (an
// id names one control). The focus passes to it, with the caret, and with what
// the person had changed if the page has no news of it; the retired node, no
// longer in use, is removed. A successor that cannot take the focus (it is
// disabled) leaves the person where they are.
function passFocus(parent, node) {
  const from = document.activeElement;
  if (!node.__heir || !from || !node.contains(from)) return;
  const heir = byId(Array.from(parent.childNodes), node.__heir.tag, node.__heir.id);
  if (!heir) return;
  const caret = caretOf(from);
  heir.focus();
  if (document.activeElement !== heir) return;
  const mine = shown(from), was = from.__r, page = heir.__r;
  if (mine && was && page) for (const name of Object.keys(mine)) if (mine[name] !== was[name] && page[name] === was[name]) show(heir, name, mine[name]);
  // Not every control has a caret (a checkbox, a number field).
  if (caret) try { heir.setSelectionRange(caret[0], caret[1]); } catch { /* no caret to place */ }
  node.parentNode.removeChild(node);
}

// `nw` can stand for `old`, a node the focus is in: the same kind and key,
// and so on down the line of nodes that leads to the focused control.
function fits(old, nw, active) {
  if (!sameKind(old, nw) || keyOf(old) !== keyOf(nw)) return false;
  if (old === active || old.nodeType !== ELEMENT) return true;
  const next = Array.from(old.childNodes).find((c) => c.nodeType === ELEMENT && c.contains(active));
  return !next || Array.from(nw.childNodes).some((c) => fits(next, c, active));
}

// The index in `list` of the new node that stands for `a`, the old child the
// person is in: the one with its `data-key`. Unkeyed, it is one of the unkeyed
// nodes of its kind: of those that still hold the focused control's place
// (`fits`), or of them all when none does, the one nearest the rank `a` had
// among its kind. So a node of its kind that came or went before it does not
// hand it another's content when the two can be told apart, and it is never
// left over while one of its kind remains. Nodes of one kind and shape that
// can come and go carry keys. -1 when there is none.
function partnerOf(a, olds, list) {
  const self = list.indexOf(a);
  if (self >= 0) return self;
  if (a.__stale) return -1;
  const k = keyOf(a);
  if (k !== null) return list.findIndex((n) => keyOf(n) === k && sameKind(a, n));
  const rank = olds.slice(0, olds.indexOf(a)).filter((o) => !o.__stale && keyOf(o) === null && sameKind(o, a)).length;
  const kin = [];
  list.forEach((n, i) => { if (keyOf(n) === null && sameKind(a, n)) kin.push(i); });
  const active = document.activeElement;
  const close = kin.filter((i) => fits(a, list[i], active));
  let best = -1, gap = Infinity;
  for (const i of close.length ? close : kin) {
    const d = Math.abs(kin.indexOf(i) - rank);
    if (d < gap) { best = i; gap = d; }
  }
  return best;
}

// What a select has chosen, by the option's value, before its options are
// reconciled: the option nodes are reused in order, so the node that was
// chosen may now stand for another value. `list` is the new options (direct
// children; the console has no <optgroup>).
function choice(select, list) {
  if (select.tagName !== "SELECT" || select.multiple) return null;
  const opts = list.filter((n) => n.tagName === "OPTION");
  const page = opts.find((o) => o.selected) || opts[0];
  const now = select.value;
  // A choice the page no longer offers falls to the page's.
  return opts.some((o) => o.value === now) ? now : page ? page.value : "";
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
// other; with none (its row is gone) it stays where it is, retired (`patch`
// removes it afterwards if a successor has taken the focus). A select keeps
// what it has chosen, by value.
function syncChildren(parent, list) {
  const olds = Array.from(parent.childNodes);
  const chosen = choice(parent, list);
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
  if (chosen !== null && parent.value !== chosen) parent.value = chosen;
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
  retired = null;
  syncChildren(parent, kids.flat().filter((k) => k !== null && k !== undefined && k !== false));
  if (retired) passFocus(parent, retired);
  retired = null;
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
