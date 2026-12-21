# Changelog

## 0.3.5 (2026-12-20)

The console gets four colour themes and a new default look. The migration engine ships in the
server, but nothing can start a move yet.

### Upgrading from 0.3.4

Upgrade the server's container with `deploy.sh --upgrade` and the 0.3.5 template. The console then
opens in Sage and aubergine, dark, for everyone until they choose otherwise. A PVE host's agent
needs no upgrade. An appliance's agent changes only the colours of its read-only status page.
Re-running the enrolment is optional for now: it adds the migration grant, which nothing uses until
a move can be started.

### Added

- The migration engine in the server: a journaled move of a VM or container between hosts, with
  verification, cancel, rollback and recovery after a restart. **No API route, `concordctl` command
  or console page starts a move yet**; in a running server only its start-up recovery runs, and it
  finds nothing to do.
- `deploy.sh --enroll` also makes a migration user, token and four narrow roles on the host, and
  the enrolment hands the token to the server, which refuses one that holds more or less than that
  set. A host enrolled earlier gets them by re-running the same step; one enrolled with a code must
  re-run with `--server` and a new code. `--rotate`, `--retire-old` and `--unenroll` cover the token.
  See `docs/DEPLOY.md`.

### Changed

- The console has four colour themes, each in light and dark: Sage and aubergine, Grape header,
  Graphite and Ultramarine on paper. A browser with no saved choice gets Sage and aubergine, dark,
  whatever its operating system prefers; **Match system** follows the system setting live. The
  menus are in the header and on the sign-in page; the choice is kept in the browser. The logo is
  drawn inline so it takes the theme's colours, and the tab icon is the fixed Sage mark. The
  Content-Security-Policy is unchanged: the saved theme is applied by a same-origin script,
  `/ui/theme.js`. The appliance's read-only status page is recoloured to Sage, dark, with no picker.
- The container template pins the current `busybox-openrc`; Alpine's CDN dropped the earlier one.

## 0.3.4 (2026-12-07)

The appliance's node card says which image is in each boot slot.

### Upgrading from 0.3.3

Only the agent on an appliance board changes: install the 0.3.4 `concord-agent-arm64` there. The
server and a PVE host's agent do the same as in 0.3.3, apart from the version they report.

### Added

- The appliance's node card fills `slots`: which image is in each boot slot, read from
  `/state/concord/slots/<SLOT>.json` (`{version, image_sha256, installed_at}`) for the slots the
  board profile's `bootctl.slots` lists. The board's install tooling writes the records and the
  agent only reads them; a missing, oversized or malformed record, or one with an invalid field,
  leaves that slot off the card. A refused record is logged once, when its fault appears, changes
  or goes, with a reason that holds no text from the record. See `docs/APPLIANCE-API.md`.

## 0.3.3 (2026-12-01)

The controller's side of the appliance: its client, its place in the inventory, its node card
and alerts, and the architecture guard for placement and migration.

### Upgrading from 0.3.2

Upgrade the server's container with `deploy.sh --upgrade` and the 0.3.3 template. Nothing changes
for a PVE-only estate; the host agent is unchanged, so a 0.3.2 agent needs no upgrade.

### Added

- The controller's client for an appliance (`HttpPveClient::appliance`) and host `kind`: a
  `[[hosts]]` entry may say `kind = "appliance"` (default `pve`). The appliance is read with its
  own API (`/v1`, bearer tokens) through the same `PveApi` the poller, sampler and task waiting
  already use. Its **inventory token** is the host's secret (`<host>`, or `CONCORD_TOKEN_<HOST>`)
  and its **action token** `"<host>/action"` (`CONCORD_ACTION_TOKEN_<HOST>`), optional: without
  it the board is read-only and a write is refused before it is sent. Reads carry only the
  inventory token and writes only the action token, the two must differ, the certificate pin is
  checked before any token is sent, only routes in `docs/APPLIANCE-API.md` are sent
  (`PveError::NotSupported` otherwise, which a `501 not_supported` from the board also becomes),
  and a response is capped at 4 MiB. An appliance entry takes no `token_id`, `[hosts.updates]` or
  `[hosts.migrate]` (refused by name); it is not enrolled with `deploy.sh`, is never offered a root
  password, and gets no migration clients. `concord_agent::appliance::fake::FakeServer` serves the
  daemon's real router, on fakes, over TLS for tests. See `docs/APPLIANCE.md`, "Telling the
  controller about a board".
- An appliance in the inventory. A host has a `kind` (`appliance`; omitted for a PVE host), an
  `arch` (`amd64`, `arm64`: PVE's own names, from the kernel's `machine`, or the board's card), and
  for an appliance its node card as `appliance` (all of `GET /api/v1/estate`; `kind`, `arch` and
  `appliance_error` also in `GET /api/v1/hosts`). A container has `arch` (its config's, or the
  board's own entry for it). The card is read beside the PVE-shaped reads with its own 8 s limit
  inside the host's deadline; when it cannot be read the host stays `ok`, the last card is kept and
  `appliance_error` says why. A PVE host is polled as before, plus a `GET /nodes/{node}/status`
  until it has answered once, for its `arch`; a token that may not read it does not make that
  fatal, and the read is repeated each poll. A migration preflight that names an appliance answers `501` with the reason.

- The appliance node card and its alerts, on every surface. `GET /api/v1/hosts/{host}/appliance`
  and `GET /api/v1/appliances` serve the board, image slots, health, memory, pools (with their disk
  link speed) and alerts, each alert with an `id` (`trial_failed:A`, `pool_unhealthy:<guid>`);
  `POST /api/v1/hosts/{host}/appliance/ack` (admin) asks the board to clear its acknowledgeable
  alerts, and answers `501 not_supported` with the board's reason from a daemon without that route.
  The console draws the card on the Hosts page and a host's page (Kind and Arch columns too), and
  `concordctl appliance status|pools|ack|probe` print the same facts in the same words. A new alert,
  `pool_slow_link`, warns when a disk of a pool is linked slower than the board's fastest USB port.
  Temperatures are not on the card the API serves; the surfaces say so. See `docs/APPLIANCE.md`.
- A guest is never offered a host of another architecture: the placement view denies it and a
  migration preflight fails an `architecture` check with both named, and an appliance is only
  offered a guest known to match. A guest's architecture on an appliance comes from the board's
  last card read, never a default; `amd64` is assumed only for a PVE container whose config was
  read and has no `arch` line. OCI routes that name an appliance answer `501 not_supported` with
  the reason (as does a migration preflight, now with the code). The pressure sampler reads an
  appliance's host report through its own client. The node-status read for a host's architecture
  has its own 3-second limit.

## 0.3.2 (2026-12-01)

The appliance's agent role and board status page, the arm64 build of the host agent, and
placement that reads OCI containers' configurations through the host agent, so
those guests are no longer Unknown. The pressure sampler now finds an enrolled
host's agent too.

### Upgrading from 0.3.1

Upgrade the server's container with `deploy.sh --upgrade` and the 0.3.2 template,
and re-run `concord-agent-install.sh` from this release on each host, checked
against `SHA256SUMS`. The agent keeps its token, certificate and config. A host
left on a 0.3.1 agent works as before, but its OCI containers stay Unknown in
placement.

### Added

- The appliance's board-local status page (`status_listen`, on by default for `role = "appliance"`
  at `0.0.0.0:8018`; the PVE role has none and refuses an address): plain HTTP GET, no password, no
  cookie, no form, no action. `GET /` is one static page that polls `GET /status.json`, which carries
  board health only (switch and CPU temperature, load and per-core use, memory, ARC, zram, pressure,
  uptime, image slot, version and trial state, each pool's state and link speed, alerts, when the
  controller last called) and never a guest, pool or dataset name, path, token, hostid or certificate
  detail. The JSON is a fixed allow-list pinned by a test. It has a per-client rate limit with a bounded
  table, request and connection timeouts, and a bounded response. The board's nftables ruleset is its
  only gate (the listener binds the wildcard address), so a board must not run it without that ruleset. See `docs/APPLIANCE-API.md`, "The status
  page", and `deploy/agent/agent.appliance.example.toml`.
- arm64 build for the appliance boards: `concord-agent` cross-built for `aarch64-unknown-linux-gnu`
  (glibc 2.41, Debian trixie), compiled for the Cortex-A53 with `aes`, `sha2` and `crc`, which both
  boards' CPUs have. The flags apply to that target only. CI cross-builds and lints it on every pull
  request, checks the binary's glibc ceiling (`scripts/check-glibc.sh`) and starts it under qemu.
- Releases attach `concord-agent-arm64`, listed in `SHA256SUMS`. `release.sh assemble` takes
  `--agent-arm64 FILE` and refuses a file that is not an arm64 ELF.
- The appliance's `GET /v1/version` now carries `repoid`: the first 12 hex digits of the git commit
  the binary was built from, empty when the build had no git checkout. It applies to every build of
  `concord-agent`, x86_64 included.
- Placement reads the configuration of containers PVE refuses to the read-only
  token (those that set environment variables, so every OCI container) from the
  host's own agent, which reads it on the host: new agent route
  `GET /v1/config/{vmid}`. Such a guest is no longer Unknown for that reason alone:
  Floating, or tied by what its config shows. The agent merges pending changes in as
  PVE's own `GET .../config` does for every other container (a bind mount or device
  changed on a running container counts before the restart), and a pending section it
  cannot read exactly leaves the guest Unknown. The route serves only the keys the
  inventory already shows every API user; **`env`, `lxc.environment*` values,
  `hookscript`, `entrypoint`, the description and every unlisted key are never sent**,
  and the server filters the answer again. A guest read this way has
  `config_from_agent` in the API, the console and `concordctl guest` say so, and
  placement's automatic rules read "(config read by the host agent)". A host with no
  agent, or one that does not answer, leaves the guest Unknown as before.
  **The host agents must be upgraded to use this**: an agent from 0.3.1 or earlier
  has no such route, and its guests stay Unknown. The server needs no configuration.

### Fixed

- `concord-agent` no longer fails to lint on arm64, where `c_char` is unsigned: the `uname` and hostname
  reads now convert the bytes in a way that is correct on both signednesses.
- The pressure sampler and the migration preflight found a host's agent only in
  `[hosts.updates]`, so a host enrolled with `deploy.sh --enroll --server` had no host
  PSI and its preflight skipped the agent's path checks. They now share one lookup
  with the config reads, which also finds the enrolled agent, at each use, so an
  enrolment made while the server runs is used from then on.
- The placement panel, `concordctl pin show` and the API worded a missing
  configuration twice, differently (the reason of the Unknown profile and a banner
  under it). It is said once, in one wording, from the server
  (`profile.reasons`; `config_note` only where the profile does not already say it).
- The host a guest runs on read "no" in the placement table when the guest's ties are
  unknown. It is now marked `current` and reads "running here" (the console and
  `concordctl pin show`); the other hosts still read "only an operator's preflight may
  move it".

## 0.3.1 (2026-12-01)

Two fixes to the web console (its periodic refresh, and the placement panel's
reason for an unknown configuration), and the types and documentation for the
appliance API. No change to how the server or the host agent behave
otherwise, and nothing to do when upgrading from 0.3.0 beyond `deploy.sh
--upgrade` with the 0.3.1 template.

### Added

- Appliance API contract (`docs/APPLIANCE-API.md`) and `concord_core::appliance`: serde types for the
  appliance node card and importable pools, a strict `concord-bootctl` output parser, and the typed alerts
  derived from a card. Types and docs only; no server or agent behaviour changes.
- `concord-agent` gains an appliance role, read side (`role = "appliance"` in `agent.toml`; a PVE
  host's `agent.toml` needs no change and is written as before). It serves the PVE-shaped reads of
  `docs/APPLIANCE-API.md` (version, nodes, node status, the LXC list, status and config, storage,
  network, host report), the node card `GET /v1/appliance` and `GET /v1/appliance/script-check`, behind
  two tokens: the inventory token reads, and only the action token may write. No action route exists
  yet, so every write answers `501 not_supported` (`403 forbidden` to the inventory token);
  `GET /v1/appliance/pools/importable` answers `501` too, until the pool scan is verified on a board.
  An appliance's `allow` list admits only the listed addresses and the board itself; an empty one
  admits no other caller.
- `concord-agent init --role appliance --inventory-hash HEX --action-hash HEX [--allow ADDR]...` enrols
  a board: it makes the certificate and the ZFS hostid and stores the two token hashes the controller
  made. No token is made or shown on the board. `--rotate inventory|action --hash HEX` replaces one.
- The appliance health gate: the daemon writes `/run/concord/healthy` only after the state
  filesystem, its configuration and token hashes, a loopback TLS request to its own API, cgroups, the
  LXC tools and the `zfs` and `tun` modules all check out, and never removes it afterwards.
- `deploy/agent/agent.appliance.example.toml` and `deploy/agent/board.example.toml`: every setting of
  the appliance role, and the board profile a slot image ships.

### Changed

- The agent's `GET /v1/health` also says which role it runs (`"role": "pve"` or `"appliance"`); the
  existing fields are unchanged. A PVE host's agent answers `501` with the reason for `/v1/appliance`
  paths instead of `404`.
- A token hash file that stays unreadable is logged once, not at every request.

### Fixed

- The periodic refresh no longer takes the page from under you. A repaint now
  updates the nodes that changed in place instead of rebuilding the panel. The
  control that has the focus is never moved or replaced, so its focus, caret,
  typed text and open dropdown stay as they were; the Updates page's
  reference, digest and advanced-option fields now take part in this too. Rows
  of lists that can reorder (guests, hosts, attention items, placement rules
  and verdicts, orphaned rules, move targets, bind mounts) are matched by their
  identity (host and VMID for guests), so a focused link or button stays with
  its own row. An opened
  "Advanced options" section stays open, also when a section appears above it.
  Only what you change yourself is kept from a repaint (what a field holds, a
  ticked box, the chosen option, an unfolded section); everything else follows
  the page, and a dropdown whose options change keeps your choice by its
  value. If the page drops the form you are in, the focus passes to the field
  or button that replaces it (after Adopt, to the same field under "Re-adopt
  as"); where nothing replaces it, the old form stays until you leave it,
  dimmed and switched off. A panel with text selected in it waits
  until the selection is dropped, and meanwhile the "Updated" line says the page
  is paused. The placement and orphaned-rule panels reread the server at most
  every 5 seconds instead of on every one-second repaint, backing off to once a
  minute while reads fail. A placement change made from a control painted
  before newer rules arrived quotes the rules version it was painted with, so
  the server refuses it as a conflict instead of it writing the older rules
  over the newer ones.
- The placement panel says why a guest's configuration is unknown. PVE
  (pve-container 6.1.14) refuses the whole configuration of a container that sets
  environment variables to a read-only token, which makes the guest Unknown; the
  panel, `concordctl pin show` and the API (`config_restricted`) now say that,
  instead of "PVE shows no config" for every case. A configuration Concord simply
  has not read says "Concord has no configuration for this guest".

## 0.3.0 (2026-12-01)

OCI updates run from the Concord server, through its API and the web console,
so the console and `concordctl` take the same path (CON-9, and the part of
CON-14 updates need). Around it, the groundwork for migration and balancing:
pinning, pressure history, a migration preflight, guest leases, and new host
agent facts. Nothing here moves a guest yet: the preflight only reads.

### Upgrading from 0.2.3

- Upgrade the server's container with `deploy.sh --upgrade` and the 0.3.0
  template; re-run `concord-agent-install.sh` from this release on each host,
  checked against `SHA256SUMS`. The agent keeps its token, certificate and
  config. An agent left on 0.2.3 still serves updates, but has no host report:
  no host PSI in the pressure history for that host, and a migration preflight
  involving it cannot compare CPU flags (a `cpu: host` VM gets a warning and an
  offline plan) or use its memory and NIC facts. Enrolment (`deploy.sh
  --enroll --server`) checks the agent with `GET /v1/host/report`, so it needs
  the 0.3.0 agent.
- `concord.db` (the server's store: images, placement rules, enrolments,
  leases) and `samples.db` (the pressure history) are new files in the state
  directory. 0.2.3 had neither; 0.3.0 creates `concord.db` at schema 4 at the
  first start, and `samples.db` when the sampler first runs. A store from a
  newer Concord is refused.
- Rolling back to 0.2.3 needs care, and copying the state directory does not
  cover it. 0.2.3's server refuses a config with the new keys (`[hosts.updates]`,
  `[hosts.migrate]`, `sampler_interval_secs`, `oci_check_interval_secs`,
  `samples_*`). 0.2.3's agent refuses an `agent.toml` with `allow` or
  `required_modules`, and a token hash file with more than one hash (from
  `--add-token`, or `--rotate` with `--server`). Updates run by the 0.3.0 server
  live in `concord.db` and `oci-journal/`, which neither a 0.2.3 server nor a
  local `concordctl --record/--journal-dir` reads, so an update left awaiting
  commit or needing recovery is invisible after the rollback. Finish, commit or
  recover every server-run update first, and roll the server back from the
  snapshot `deploy.sh --upgrade` takes of the container (`pre-upgrade-...`, which
  holds its config and state; the upgrade only warns if the storage cannot
  snapshot).
- In 0.2.3 updates ran only from `concordctl --target`, with a local record file
  and journal directory, which the 0.3.0 server does not read (`--target` still
  works). To move a guest's updates to the server, finish, commit or recover any
  update in flight locally, run `oci import --record`, classify the binds again,
  and copy the `parked-*` and `protected-*` lists into the server's
  `oci-journal/`; skipping the copy loses parked-volume cleanup and leaves the
  last protected backup protected. docs/DEPLOY.md, "Moving from `concordctl
  --target` to the server", has the steps.
- The agent's token hash file may now hold several hashes, one per line, and is
  read again when it changes. Existing single-token files work as they are.
- To bring a host under the server in one step, run `deploy.sh --enroll
  --server https://ADDR:8010` on it with a one-time code from `concordctl
  enrol code --host NAME`, the host page in the console, or `POST
  /api/v1/enrol/codes`. Alternatively, a `[hosts.updates]` section by hand
  (docs/DEPLOY.md; new in 0.3.0) works and wins over an enrolment.
- Migration preflight needs a `[hosts.migrate] token_id` and its secret per
  host. Without it the preflight still runs every other check, but always
  reports that the guest cannot move: the `token:source` and `token:target`
  checks fail and name the section, so `concordctl migrate check` exits
  non-zero. See docs/DEPLOY.md for the role the token needs.

### Added

- Web console: an Updates view with per-host enablement, a guest table (image,
  current and latest digest, update badge, state, last update, parked volumes)
  and a guest page with bind classification, history, adopt, check, plan,
  update, commit, rollback, recover and discard-parked, each with a
  confirmation, and job progress polled every 2 seconds. A read-only user sees
  everything with the actions disabled and the reason.
- Migration preflight (CON-11), read-only: `GET
  /api/v1/guests/{host}/{vmid}/migrate/preflight?target=HOST` (admin and
  read-only users), `concordctl migrate check --guest HOST/VMID --target HOST
  [--json]` (non-zero exit when the guest cannot move) and a "Move..." section
  on the guest page, run on demand. It reports named checks, each with a
  status, a reason and a fix, and a plan (live, offline or restart). Among
  others, the checks cover storages and sizes against the target's free space,
  bridges, CPU and QEMU versions and the PVE version floor (9.2, no move
  across majors), bind and device mounts, keys only root@pam may set, cicustom
  snippets, tags, the token's privileges on both hosts, memory headroom, locks,
  HA, replication, snapshots, linked clones, VMID availability, and the guest's
  pins. It never fails as a whole: a read that fails is a failed check with
  its reason. Containers with bind or device mount points fail until the
  agent re-bind path exists (not built yet). The checks read from the
  server's inventory token and, for privileges (and to re-read a withheld
  config or cicustom, and the tags check), from a per-host `[hosts.migrate]`
  token (`token_id`; secret under `"<host>/migrate"` or
  `CONCORD_MIGRATE_TOKEN_<HOST>`); without it every guest reports as unable to
  move. Nothing is stored and nothing moves.
- Host agent: `GET /v1/host/report` (PSI, memory, KSM, ZFS ARC, CPU model and
  flags, per-disk scheduler, per-NIC speed and state, uptime, boot id, and
  whether the modules named by the new `required_modules` key in `agent.toml`
  are loaded; unreadable facts are null, never an error) and `GET
  /v1/paths/{vmid}/{mpN}` (whether a guest's bind source exists on the host;
  the path comes from the guest's config, never from the caller).
- Typed PVE reads for migration planning in `concord-pve` (node status, node
  storages, bridges, QEMU and container status with pressure, task log,
  token permissions, stop task), checked against captured PVE 9.2.28
  responses; and `concord-core`'s address ranking (CON-10) that picks the best
  address of a host from its candidates and the local networks: same subnet
  first, then private LAN, public, overlay and IPv6. Library code, used by the
  preflight; no new endpoint of its own.
- Guest leases (CON-16): one lease per guest in `concord.db` (table
  `lease`: holder, purpose, expiry, term), so OCI updates and the later
  migration, balancing and backup jobs of one Concord keep out of each other's
  way across its restarts. Each Concord has its own `concord.db`, so two
  instances do not see each other's leases (that is CON-17). Taken in one
  transaction, renewed by the job's guard every third of the 10-minute TTL. A
  guest stays held for as long as its OCI update journal exists (from the
  update's start through commit, rollback or recover), not only while a job
  runs. A Concord that dies leaves leases that run out by themselves; the same
  instance (its id is kept in `instance-id` in the state directory) takes
  over the lease of each guest that has a journal at the next start (retrying
  for as long as a journal's host has not reported) and releases the rest,
  logging each. OCI jobs that change a guest take an
  `oci-update` lease; one held for another purpose is refused with 409 `busy`
  naming its purpose, holder and expiry, and the OCI guest views carry the
  `lease`. `GET /api/v1/leases` (read-only users included), admin-only `DELETE
  /api/v1/leases/{host}/{vmid}` (audited) for a stale lease; one held by this
  Concord's own running job or pending journal is refused with 409 (a hold
  whose journal was removed by hand is released by the break). Also
  `concordctl lease list`, and a line with a confirmed break button on the
  guest page. The `term` is stored for the future election (CON-17), and
  survives release and break, so a grant never moves a guest's term backwards;
  nothing else uses it yet.
- Placement and pinning: per-guest `prefer`, `hard` and `anti` rules, and
  automatic rules derived from what ties a guest to its host (passthrough,
  host paths and devices, HA, replication). One evaluator decides whether a
  host is allowed and what happens to the guest when its host is lost: floating
  guests restart elsewhere at once, hardware-tied ones wait for their host, and
  guests whose ties cannot be seen (config withheld, raw LXC network or hooks,
  QEMU `args`) are `unknown`: never moved automatically, restored only after the
  backup's config is read. HA and replication block migration but not recovery.
  Rules follow a guest that moves, are kept apart as orphans when it is gone
  or replaced, and are edited with a version (409 on a lost update).
  `GET`/`PUT /api/v1/guests/{host}/{vmid}/placement`, `concordctl pin
  prefer|hard|anti|clear|show|orphans|discard`, and a placement panel on the guest page.
  The inventory now also records `ha`, `replicated` and the names of a
  container's raw `lxc.*` settings.
- Pressure history (CON-35, with CON-15's persistence): a sampler reads each
  host every 15 seconds (`sampler_interval_secs`, 5 to 60) and keeps host and
  guest samples, with reboot and agent-outage events, in `samples.db`, its own
  SQLite file beside `concord.db`, so it can never fail OCI update records.
  Raw samples are kept 7 days, then one-hour rollups (p50, p90, max) for 30
  days; the file is held to `samples_max_mb` (default 128, oldest rollups then
  oldest raw go first) and sampling pauses, with an event and a log line, when
  the state filesystem has under `samples_min_free_mb` (default 100) free. Host
  PSI, ARC and boot id come from the host agent, guest figures from PVE (QEMU
  guests have no disk counters in PVE's list; they are absent, not zero); a host
  without an agent has no host PSI and says why. Pressure is called sustained
  only when it lasted the whole 30-minute window: every 5-minute sub-window has
  its median over 25% (a majority of the slice; the shortest burst is about 25
  minutes, and a periodic load needs over half duty at 5 to 30 s sampling,
  about 40% at 60 s when in step with the ticks), with the window observed
  end to end (90% covered, no gap over 2 minutes), until the 30-minute p90 is back under 10%; a burst is a spike and
  counts for nothing. Verdicts are always judged over the same six hours,
  whatever window was asked for. `GET /api/v1/hosts/{host}/pressure` and
  `GET /api/v1/guests/{host}/{vmid}/pressure` (`?window=5m|30m|24h`),
  `concordctl pressure host|guest`, and a pressure section on the console's host
  page, all read-only. The host agent's report gains `ksm_saved_bytes`
  (`pages_sharing` times the page size; older agents omit it).
- State store: `concord.db` (SQLite, compiled in) in the server's state
  directory holds image records, bind classes, the last registry check, every
  guest's update history, and jobs with their progress. Schema migrations are
  numbered and transactional; a store from a newer Concord is refused. Update
  journals stay files, in `oci-journal/` beside it.
- `[hosts.updates]` per host in the server's configuration (pool, scratch
  VMIDs, storages, platform, host agent), with the update token's secret and
  the agent's in the secrets file as `"<host>/update"` and `"<host>/agent"`
  (or `CONCORD_UPDATE_TOKEN_<NAME>`, `CONCORD_AGENT_TOKEN_<NAME>`). A host
  without it reports `updates_enabled: false` and why. `oci_check_interval_secs`
  sets how often adopted guests are checked against their registry (default
  6 h).
- API: `GET /api/v1/oci`, `GET /api/v1/oci/{host}/{vmid}`, and `POST` adopt,
  binds, check, plan (the dry run), update, commit, rollback, recover and
  discard-parked; `GET /api/v1/jobs/{id}` and `/api/v1/jobs?active=1`; `POST
  /api/v1/oci/import` for a `concordctl` record file. Every write needs an
  admin and is audited. Long steps are background jobs: one per guest (409
  otherwise), two at once, and they outlive the request. An update is refused
  (409 `busy_elsewhere`) while PVE shows the guest locked or a scratch
  container made for it that this instance has no journal of: a host's
  updates belong in one Concord instance until instances elect an active one
  (docs/DEPLOY.md). A journal found when
  the server starts shows the guest as `needs-recover`; nothing acts on it but
  an operator's `recover`.
- `concordctl oci adopt|update|commit|rollback|recover|discard-parked --host
  NAME` goes through the server and follows the job; `oci status` without
  `--record` asks the server; `oci import --record FILE` and `oci job ID`.
  `--target` and `--harness` work as before.
- One-step enrolment into the server: `deploy.sh --enroll --server
  https://ADDR:8010` on the host does what `--enroll` does, moves the host
  agent onto the address of the host's route to the server (accepting only the
  server and the host), and sends the server, pinned by its certificate, what
  `[hosts.updates]` and the secrets file would hold. It is authorised by a
  one-time code an admin makes for that host (`concordctl enrol code`, the host
  page in the console, or `POST /api/v1/enrol/codes`): 15 minutes, used once,
  read from stdin, never an argument. The server checks that the token is
  `--enroll`'s update token and holds exactly the update roles' privileges
  (`GET /access/permissions`), and reaches the agent, before it keeps anything;
  it keeps both secrets in its state store, and turns the host's updates on
  without a restart, while no job can start on the host. `--rotate` with
  `--server` makes the new tokens beside the old ones and retires the old ones
  only after the server has the new: a refusal leaves everything working. Any
  `--rotate` keeps the old ones working while an update shows on the host (a
  lock, Concord's scratch container or an `unusedN` volume on a pool guest, the
  agent's bind snapshots, an update journal, a running `concordctl`);
  `deploy.sh --retire-old` retires them once none does. `[hosts.updates]` in the configuration file wins. `--unenroll
  --updates` removes the server's record first, with a key only the host has.
  `concordctl enrol status|code|remove`, `GET /api/v1/enrol`, `DELETE
  /api/v1/enrol/hosts/{host}`.
- Host agent: `allow` in `agent.toml` lists the only addresses it accepts
  connections from (others are closed before the TLS handshake). The installer's
  `--listen` and new `--allow` now also change an installed agent.
- Host agent: more than one token can be valid at once (`concord-agent init
  --add-token`, `--keep-token SHA256`, `--drop-token SHA256`; installer
  `--add-token`), and the agent reads its token hashes again when they change,
  so a new token takes effect without a restart.

### Changed

- The update engine reports every step it reaches as progress, so
  `concordctl oci update` prints them to stderr, not only the backup's.
- `concord-oci`: image records are read and written through the
  `ImageRecords` trait; `concordctl`'s JSON file is one implementation, the
  server's store another.
- `GET /api/v1/oci` says for each host where its updates were set up
  (`source`: `config`, `enrolled` or `none`).

## 0.2.3 (2026-11-30)

Host agent fix for binds on bcachefs, so an update stuck at `rollback-failed`
can be recovered.

### Upgrading from 0.2.2

Re-run `concord-agent-install.sh` from the 0.2.3 release, checked against
`SHA256SUMS`, to upgrade the host agent. It keeps the token, certificate and
config, and restarts the agent on the new binary.

### Fixed

- Host agent: a configuration bind on bcachefs, under a directory with
  bcachefs options (compression and the like), could not be restored: the
  restored copy reported the inherited options as `bcachefs_effective.*`
  xattrs, which the snapshot did not have, and the rollback stopped with "the
  restored copy of mpN does not match the snapshot". The same xattrs made `cp`
  fail to snapshot such a bind into a store on another filesystem. The agent
  now copies xattrs itself, leaves out the synthesized `bcachefs_effective.*`
  when copying and comparing (including in manifests stored by 0.2.x), and
  removes what a restored entry inherits that the snapshot lacks, such as a
  parent's default ACL. A mismatch now names the first entry that differs.
- Host agent, bcachefs: a file under a directory with its own options
  (`data_replicas`, `compression`) kept, in the copy, the options of wherever
  the copy was made, because the directory's options were set after its
  contents were copied. The agent now creates each directory with its options
  before filling it, checks that every copied entry carries the options its
  directory passes down, and refuses a restore that would lower
  `data_replicas`, drop `data_checksum` to `none`, turn `nocow` on or turn
  `erasure_code` on because the bind's parent has other options than when the
  snapshot was taken; the refusal says what to set on that parent.
  An option the source left at the filesystem's default is compared with the
  filesystem's own value, read from sysfs. A restore now checks every bind
  before putting back any.
- Host agent: a bind with an explicit `bcachefs.casefold` or
  `bcachefs.inodes_32bit` anywhere in it is refused up front; bcachefs accepts
  them only on an empty directory.
- An update stuck at `rollback-failed` resumes with `concordctl oci recover`
  (or `oci rollback`) once the agent is upgraded; a guest started again in
  the meantime is shut down for the restore, as before.

## 0.2.2 (2026-11-30)

Every OCI update now takes its own protected backup, `deploy.sh --enroll` sets
a host up in one step, `oci adopt` checks exact pool membership, and the agent
installer accepts a binary without the executable bit.

### Upgrading from 0.2.1

On a host you enrolled by hand (0.2.x `--update-token` and the agent
installer), run `sudo bash ./deploy.sh --enroll` once, in the checked 0.2.2
release directory. It adds `Pool.Audit` to the `ConcordUpdate` role, so that
`oci adopt` can read the pool's members, and upgrades the agent. It rotates
nothing: no token or secret is replaced. It does not edit your existing target
config either, because it keeps a hand-made one as it is. Add to that file
yourself:

- `backup_storage = "S"`, one of the update token's `--storage` values that
  holds backups (see **Action needed** below);
- optionally `agent_url`, `agent_fingerprint` and `agent_token_file`, so that
  update commands need no `--agent-*` options.

A host enrolled by hand with no host agent installed stops with a request for
`--rotate`; install the agent first, or rotate to have `--enroll` write the
whole config. A host enrolled by `--enroll` (from this release) needs nothing.

**OCI updates are enabled with one command.** Run `sudo bash ./deploy.sh
--enroll` once on the host, in the checked release directory. It checks the
release files against `SHA256SUMS`, makes the update token and its pool, and
installs the host agent and `concordctl` from checked copies. It then writes a
complete `concordctl` target config with its secret files (0600, owned by the
user who ran `sudo`, in `~/.config/concord`), and prints the undo command. It
replaces the five hand-run steps of 0.2.x, which stay documented as a
reference.

- `deploy.sh --enroll` finds the storages for root volumes, backups and
  templates itself, and refuses to guess where there are several. A rerun
  reports `already enrolled` and changes nothing; with a newer release it
  upgrades the agent and keeps the tokens. A host enrolled by hand is
  recognised and kept as it is when its target config is found. If none is
  found, the run stops: secrets are replaced only with `--rotate`, the host
  agent's token included. A failed run undoes what it made.
- The update role gains `Pool.Audit` on its pool, and `concordctl oci adopt`
  requires the guest to be one of the pool's members as PVE lists them. On a
  host enrolled before, `deploy.sh --enroll` adds that one privilege to the
  role and replaces nothing; `oci adopt` prints that command until it has.
- `deploy.sh --enroll --add-guest N` puts a container in the update pool. The
  update token cannot do that itself: PVE needs `Pool.Allocate` on the pool and
  `VM.Allocate` on the guest's `/vms` path, and granting that would cover every
  guest. `concordctl oci adopt` refuses a guest outside the pool and prints
  this command.
- `deploy.sh --unenroll --updates` removes it all: the pool's guests (only
  those it added, from a pool it did not make), the token, its user, roles and
  pool, the agent, and the `concordctl` and target config it installed and
  wrote. Image records and journals are kept. It refuses while an update is
  in progress or awaits commit, as seen in PVE (a scratch VMID recorded at
  enrolment, the scratch container's marker, a lock) and in the user's update
  journals, whichever way the host was enrolled. On a host with only this
  enrolment, plain `--unenroll` does the same. On a host a Concord container
  also watches, plain `--unenroll` asks which enrolment to undo.
- The config `--enroll` writes sets `backup_storage` (below): the update
  token's one storage that holds backups, or `--backup-storage S`.
- The target config may name the host agent (`agent_url`, `agent_fingerprint`,
  `agent_token_file`), so update commands need no `--agent-*` options.
- The agent installer accepts a downloaded binary without the executable bit:
  it checks the hash, then installs a 0755 copy. No more `chmod +x`.
- **`oci update` takes its own backup.** Before it changes anything, the update
  runs `vzdump` of the guest (snapshot mode) to the target config's new
  `backup_storage`, or to `--backup-storage S`. It waits for the backup to
  finish and checks that it is listed on that storage. If the backup fails,
  nothing is changed. The output shows the progress and the backup's volume
  id, and `--dry-run` says "would back up to S". In 0.2.x the update only
  looked for a backup newer than 24 hours and refused otherwise, so a guest
  that is backed up weekly was refused on most days.
- The update's backup never prunes older backups. It is sent with `remove=0`,
  because a manual vzdump otherwise applies the storage's `prune-backups`
  retention. `prune-backups=keep-all=1` would need `Datastore.Allocate`, which
  the update token does not hold. Rollback, recover and commit never delete the
  backup.
- **The update's backup is protected** (`protected=1`). With `remove=0` alone,
  PVE refuses a backup of a guest that is already at the storage's retention
  limit, which every guest on a storage with retention and a regular job is.
  A protected backup skips that limit and is never pruned. When the next
  update's backup has been taken, Concord unprotects the previous one, so the
  retention applies to it again. It unprotects only backups on its own list
  (`protected-NODE-VMID.json` in the journal directory), never one you
  protected. The update token needs no new privilege.
- PVE caps protected backups per guest (`max-protected-backups`, 5 for the
  update token unless the storage sets it). The preflight refuses, naming the
  backups and the setting, only when your own protected backups fill the cap.
  If Concord's own protected backup fills it, that backup is unprotected just
  before the new one is taken.
- When Concord's own protected backup fills the cap and the new backup then
  fails, times out without an archive, or is interrupted, undo and `oci
  recover` protect the earlier backup again and put it back on the list. The
  backups unprotected to make room are journaled just before the unprotect,
  once each is found still protected and matching; one that you unprotected
  meanwhile is left as you left it. The one exception is a crash between the
  journal write and the unprotect: if you unprotect it before `recover`, that
  protects it again, which errs on the safe side.
- Concord's list records each backup's ctime, size and notes as the storage
  listed them. A backup unprotects only while the storage still lists the same
  and its notes name the guest as it is now; otherwise (notes edited, guest
  renamed, or the VMID reused by a guest with another hostname) it stays
  protected and the output says so. A VMID reused by a guest with the same
  hostname cannot be told apart from the original guest: its updates unprotect
  the old guest's backup as they would their own. Lists written before this still load and are checked by their notes and
  their time. A backup on another node's list that this storage lists too (a
  moved guest) is reported and left protected. The update also refuses to
  release anything when its new backup is not listed as protected.
- `oci recover` after an interruption during the backup: while a vzdump of the
  guest still runs (found by its task, or among the token's vzdump tasks of
  that guest that PVE has not archived, each confirmed running by its own
  status, when the task id was never written), it keeps the journal and says
  so.
  Once the vzdump has ended, the protected backup it left is added to Concord's
  list. A backup task stopped at the timeout can still finish its archive, and
  that archive is handled the same way.
- `--reuse-backup-hours N` skips the new backup when the guest already has one
  newer than N hours. Otherwise the update takes one anyway and does not refuse.
  `--backup-max-age-hours` is kept as a deprecated, hidden alias with that
  meaning. It no longer refuses, and without it there is no 24-hour default:
  every update takes a backup.
- **Action needed:** add `backup_storage = "S"` to the target file, where S is
  one of the update token's `--storage` values. Those storages already have the
  grants vzdump needs. Without a backup storage, the preflight refuses unless
  `--reuse-backup-hours` finds a recent backup.
- The update journal records the backup (new `backup` field and steps
  `backing-up` and `backed-up`). Journals written by 0.2.x still load.
- Test harness: a confined `vzdump` must pass `remove=0` and may carry a
  `notes-template` and `protected`. It may also set `protected` (only that) on
  a scratch guest's backup.

## 0.2.1

**Upgrade the host agent together with `concordctl`.** A 0.2.1 `concordctl`
against a 0.2.0 agent fails closed on a configuration bind whose source the
guest's config writes with a trailing slash: the preflight refuses with "the
host agent refuses mpN: ...: not a plain path", and nothing is changed.
Upgrade the agent on each host by running `concord-agent-install.sh` from the
0.2.1 release, as root, in the checked release directory, after `chmod +x
concord-agent` (downloads lose the executable bit and the installer refuses a
binary it cannot execute). The rerun replaces the binary and restarts the
agent; it keeps the token (not printed again, so the stored token file stays
valid), the certificate and fingerprint, `agent.toml` and the store with any
bind snapshots.

- A bind source written with a trailing slash (`/srv/app/conf/`, as PVE keeps
  it when typed that way) is the same bind as `/srv/app/conf`: on the command
  line, in the guest's config, in the host agent's checks and in its snapshot
  records. In 0.2.0 the agent refused such a bind, so the update did not start.
- `oci update` refuses at preflight a bind source named with two different
  classes (for example both `--bulk-bind` and `--config-bind`, also when the
  two spellings differ only by a trailing slash). 0.2.0 silently treated it as
  bulk, so a configuration bind named that way was not copied.

## 0.2.0

- OCI image tracking: `concordctl oci resolve` shows what a reference means now
  (digests and image config), `oci check` and `oci status` say whether a guest's
  recorded image is behind its tag. `oci adopt` records which image a guest runs,
  since PVE does not keep it: pass `--digest` with the exact running digest when
  you know it; without it, adopt records what the tag resolves to today and
  writes only with `--yes`.
- In-place OCI container update (`concordctl oci update`, `commit`, `rollback`,
  `recover`, `discard-parked`): pulls the new image through PVE, swaps the root
  volume using a scratch container, keeps the guest's config and data volumes,
  and verifies it. It starts only from a restore point (a recent backup, every
  mount point backed up, the old root kept until `commit`); a failed
  verification rolls back, and `recover` finishes or undoes an interrupted
  update from its journal. `--dry-run` prints the plan and changes nothing.
  Proven on `dir` and `lvmthin` storage.
- Configuration bind mounts are copied and restored by the host agent
  (`--config-bind` with `--agent-*`); the guest is stopped during the copy, and a
  rollback restores the binds and keeps the bind snapshot until `concordctl
  agent delete-snapshot`; commit deletes it. Read-only binds and `--bulk-bind` paths are left
  alone. A guest is refused while any guest on the host has a hookscript, or
  while anything else that cannot be read (an unknown virtiofsd, a config that is
  not understood) might share its binds.
- `deploy.sh --update-token` creates a token for updates and nothing else (no
  `Sys.Audit`, nothing on `/` or `/vms`); `--remove-update-token` removes it.
- Host agent: `concord-agent`, a static binary, and its installer
  `concord-agent-install.sh`, now in the release. The installer is run by hand,
  per host, as root; it checks the binary against `SHA256SUMS`, prints the
  certificate fingerprint and the token once, and `--remove` takes out only
  what it made. `concordctl agent binds` and `agent delete-snapshot`.
- `--node` on `oci adopt` is optional, as on every update command: the target
  config names the node, and a `--node` that disagrees is refused.
- The PVE client reuses connections, closing idle ones before pveproxy does, and
  retries a GET once on a stale connection.
- For developers: an integration harness that confines every write to scratch
  VMIDs, storages and a pool, for destructive tests on a scratch estate.

Limits:

- Updates run from `concordctl` directly against one PVE host, not from the
  web UI or through the Concord server.
- Not proven: storages other than `dir` and `lvmthin`. On ZFS and RBD, which
  report no volume creation time, a new root volume left parked by a rollback
  is never freed by `oci discard-parked`; it prints the command to do it by
  hand. `oci commit` still frees the old root.
- The image record and journals are files given on the command line, until the
  state store exists.

## 0.1.1

- A container whose config sets environment variables no longer shows a
  permanent "detail unavailable" warning to a read-only token. Proxmox refuses
  that config to such tokens (a bug in its permission check); the guest page now
  says the configuration is hidden, and the rest of the guest still shows.

## 0.1.0

First release.

- Read-only inventory of several standalone Proxmox VE hosts: every host and
  guest in one view, polled through each host's own API. A host that stops
  answering keeps its last-known guests, marked stale, and a VMID used on two
  hosts is reported.
- Web console served over HTTPS.
- Login with local users, API tokens, or a tracked host's root login
  (`root@HOST`, with TOTP or recovery codes; `pve_root_login = false` turns it
  off).
- LXC template for a Proxmox host, with `deploy.sh` to create a container and to
  upgrade it, rolling back to the previous binaries if the new ones are unhealthy.
- `deploy.sh` creates the read-only PVE user and token it needs, checks them, and
  writes the configuration. `--enroll` with `--add-host` adds another host,
  `--remove-host` and `--unenroll` take one out, and `--rotate-token` replaces a
  token. Whatever a failed run created is removed again.
- `concordctl`, the command-line client, shipped as a static binary.

Limits:

- One Concord instance; there is no high availability for Concord itself.
- Read-only: Concord does not change anything on your hosts yet.
- No persistence of inventory history; state is rebuilt from the hosts on start.
- Not tested: addressing the container by DHCP, and taking a snapshot during an
  upgrade.
- Hosts are pinned by certificate fingerprint, so a renewed certificate must be
  updated in the configuration.
- The host agent is not part of this release.
