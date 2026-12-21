// Loads a fresh copy of the real assets/app.js against the DOM shim (it keeps
// its state in module scope), with its absolute "/ui/..." imports pointed at
// the files. `routes` maps "METHOD /path" to {status, body} or a function.
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { installDom, makeTimers, settle } from "./dom-shim.mjs";

const assets = new URL("../../assets/", import.meta.url);
export const placementFx = (n) => JSON.parse(readFileSync(new URL(`../fixtures/placement/${n}.json`, import.meta.url), "utf8"));

export async function bootApp({ role = "admin", hash = "#/", routes = {}, theme = null }) {
  const timers = makeTimers();
  const calls = [];
  const table = {
    "GET /api/v1/session": { status: 200, body: { user: "someone", role } },
    ...routes,
  };
  const fetchImpl = async (path, opts = {}) => {
    const method = opts.method || "GET";
    const call = { method, path, body: opts.body ? JSON.parse(opts.body) : undefined };
    calls.push(call);
    let r = table[`${method} ${path}`];
    if (typeof r === "function") r = await r(call);
    if (!r) r = { status: 404, body: { error: "no fixture for " + method + " " + path } };
    if (r.throws) throw new Error("network");
    return { status: r.status, ok: r.status >= 200 && r.status < 300, json: async () => { if (r.body === undefined) throw new Error("no body"); return r.body; } };
  };
  const dom = installDom({ hash, fetchImpl, timers });
  // theme.js is a classic script the page loads from <head>; a test that wants the picker hands in what it made.
  if (theme) dom.win.ConcordTheme = theme;
  const dir = mkdtempSync(join(tmpdir(), "concord-ui-"));
  let src = readFileSync(new URL("app.js", assets), "utf8");
  for (const m of ["logic", "leases", "placement", "pressure", "migrate", "appliance", "dom"]) {
    src = src.replace(`"/ui/${m}.js"`, JSON.stringify(new URL(`${m}.js`, assets).href));
  }
  const file = join(dir, "app.js");
  writeFileSync(file, src);
  await import(pathToFileURL(file).href + "?" + Math.random());
  rmSync(dir, { recursive: true });
  await settle();
  return { ...dom, timers, calls, table, main: () => dom.root.querySelector("main") };
}
