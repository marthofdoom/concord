// The guest page's placement panel, in the real app.js, fed with the server's
// own answers (fixtures/placement/, kept in step by the Rust test
// `ui_fixtures_are_what_the_server_answers`). Every readout is checked against
// what the server says, so a key the page reads wrongly shows up as a blank or
// "undefined" here.
import test from "node:test";
import assert from "node:assert/strict";
import { all, text } from "./support/dom-shim.mjs";
import { bootApp, placementFx } from "./support/boot.mjs";

const guest = (host, vmid, extra = {}) => ({
  vmid, kind: "lxc", node: host, name: "g" + vmid, status: "running", cpus: 1, mem: 1, maxmem: 2, uptime: 5, template: false, tags: [], stale: false,
  config: { cores: 1 }, config_omitted: [], config_restricted: false, ...extra,
});
const estate = (g) => ({
  cycle: 1, taken_at: Math.floor(Date.now() / 1000), conflicts: [],
  hosts: [{ name: "h1", status: "ok", guests: [g], last_success: 1 }, { name: "h2", status: "ok", guests: [], last_success: 1 }],
});

async function page(fixture, { role = "admin", g = guest("h1", 100), patch = null } = {}) {
  const fx = placementFx(fixture);
  if (patch) patch(fx);
  const t = await bootApp({
    role, hash: `#/guests/${fx.host}/${fx.vmid}`,
    routes: {
      "GET /api/v1/estate": { status: 200, body: estate(g) },
      [`GET /api/v1/guests/${fx.host}/${fx.vmid}/placement`]: { status: 200, body: fx },
      [`GET /api/v1/guests/${fx.host}/${fx.vmid}`]: { status: 200, body: g },
      "GET /api/v1/placement/orphans": { status: 200, body: { orphans: [] } },
      "GET /api/v1/guests/h1/100/lease": { status: 200, body: { lease: null } },
    },
  });
  await new Promise((r) => setImmediate(r));
  const panel = all(t.root, (e) => e.tagName === "SECTION" && e.getAttribute("aria-label") === "Placement")[0];
  assert.ok(panel, "the placement panel is on the page");
  return { t, fx, panel, body: () => text(panel) };
}

function noBlank(body) {
  assert.doesNotMatch(body, /undefined|null|\[object|NaN/);
}

test("a floating guest with a preference and an anti rule shows both, the verdicts and the recovery order", async () => {
  const { body } = await page("floating", { g: guest("h1", 101) });
  const b = body();
  noBlank(b);
  assert.match(b, /Floating/);
  assert.match(b, /prefer\s*h2 > h1\s*fast disks/);
  assert.match(b, /anti\s*group web\s*spread/);
  assert.match(b, /Restarts on another host at once; h2 first/);
  // The host it runs on says so, and keeps its place on the list.
  assert.match(b, /h1● running here, preferred #2/);
  assert.match(b, /h2★ preferred #1/);
});

test("a tied guest shows its reason, the detector's rule and that it waits for its host", async () => {
  const { body } = await page("tied");
  const b = body();
  noBlank(b);
  assert.match(b, /Hardware-tied/);
  assert.match(b, /hostpci0/);
  assert.match(b, /detected\s*hard\s*h1/);
  assert.match(b, /\(hostpci0\)/);
  assert.match(b, /Waits for h1 to return \(hostpci0\)/);
  assert.match(b, /h2[\s\S]*no[\s\S]*tied to h1/);
});

test("an operator's hard pin holds the guest and says why", async () => {
  const { body } = await page("pinned", { g: guest("h2", 103) });
  const b = body();
  noBlank(b);
  assert.match(b, /operator\s*hard\s*h2\s*licence/);
  assert.match(b, /Held by its pin \(licence\)/);
  assert.match(b, /pinned to h2: licence/);
});

test("an Unknown guest lists what is not known, and never says Floating", async () => {
  const { body } = await page("unknown_keys", { g: guest("h1", 105) });
  const b = body();
  noBlank(b);
  assert.match(b, /Unknown/);
  assert.match(b, /lxc\.net\.1\.type/);
  assert.doesNotMatch(b, /Floating/);
  assert.match(b, /Check the backup's configuration before restoring it/);
});

test("a config Concord never read and one PVE refuses are told apart, each worded once", async () => {
  const un = await page("unreadable", { g: guest("h1", 106, { config: null }) });
  assert.match(un.body(), /Concord has no configuration for this guest/);
  assert.doesNotMatch(un.body(), /read-only token/);
  assert.equal(un.body().match(/no configuration/g).length, 1);
  const re = await page("restricted", { g: guest("h1", 107, { config: null, config_restricted: true }) });
  const b = re.body();
  noBlank(b);
  assert.match(b, /refuses this container's configuration to the read-only token because it sets environment variables, and the host agent did not supply it/);
  // Once: the profile's reason, not that and a banner in other words.
  assert.equal(b.match(/environment variables/g).length, 1);
  assert.doesNotMatch(b, /shows no config|withholds|hardware ties in it could not/);
});

test("the host the guest runs on is shown as running here, never as refused", async () => {
  const { body, fx } = await page("unknown_keys", { g: guest("h1", 105) });
  const b = body();
  noBlank(b);
  const here = fx.verdicts.find((v) => v.current);
  assert.equal(here.host, "h1");
  assert.match(b, /h1● running here/);
  assert.doesNotMatch(b, /h1✕/);
  // The others stay refused, for an operator's preflight to decide.
  assert.match(b, /h2✕ no\s*ties unknown \([^)]*\): only an operator's preflight may move it/);
  // The recovery line is about losing the host: it says nothing is refused.
  assert.match(b, /If its host is lost: Check the backup's configuration before restoring it.*: what ties it to h1 is not known\./);
  assert.doesNotMatch(b.match(/If its host is lost:(.*?)Rules/)[1], /✕|refus|not allowed/);
});

test("a container read through the host agent says where its config came from, on its rules too", async () => {
  const f = await page("agent_floating", { g: guest("pve1", 301, { config_restricted: true, config_from_agent: true }) });
  const b = f.body();
  noBlank(b);
  // The guest page's own Configuration card says the same.
  assert.match(text(f.t.root), /Read by the host agent: Proxmox refuses it to the read-only token/);
  assert.match(b, /Floating/);
  assert.match(b, /Its configuration was read by the host agent, because Proxmox refuses it to Concord's read-only token/);
  assert.match(b, /pve1● running here/);
  assert.doesNotMatch(b, /refuses this container's configuration to the read-only token/);
  const t = await page("agent_tied", { g: guest("pve1", 302, { config_restricted: true, config_from_agent: true }) });
  assert.match(t.body(), /Hardware-tied/);
  assert.match(t.body(), /detected\s*hard\s*pve1\s*passes a host device through \(config read by the host agent\) \(dev0\)/);
});

test("a note about the missing config is shown once, and only where the profile does not say it", async () => {
  // A tied guest whose config is missing: the ties are listed, so the note says what could not be looked for.
  const note = "PVE refuses this container's configuration to the read-only token because it sets environment variables, and the host agent did not supply it, so what ties it to its host is not known";
  const { body } = await page("tied", { patch: (fx) => { fx.config_known = false; fx.config_restricted = true; fx.config_note = note; } });
  const b = body();
  noBlank(b);
  assert.match(b, /Hardware-tied/);
  assert.equal(b.split(note).length - 1, 1);
  // An unknown guest's own reason is the one wording: no banner beside it.
  const un = await page("restricted", { g: guest("h1", 107, { config: null, config_restricted: true }) });
  assert.equal(un.body().match(/refuses this container/g).length, 1);
});
