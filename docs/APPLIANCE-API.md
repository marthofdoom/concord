# Appliance API, v1

The contract between the Concord controller and an [island appliance](APPLIANCE.md). The daemon on
the appliance is `concord-agent` with `role = "appliance"`; the controller reaches it through a thin
client that speaks the same `{"data": ...}` envelope as the PVE client, so the inventory poller, the
pressure sampler and task waiting work on an appliance unchanged. The serde types for the read side
are in `concord_core::appliance`.

Within v1 changes are additive only (see [Versioning](#versioning)). Where this document and APPLIANCE.md
disagree about the interface, this one is the contract.

## Transport and identity

- `https://<appliance-address>:8017/v1`, HTTP/1.1 only.
- The daemon accepts only callers whose address is in its `allow` list (the Concord addresses of the
  full hosts, so a failover still works). Any other connection is closed before TLS. An empty list
  admits nobody: unlike the agent on a PVE host, where an empty list admits any address, an appliance
  with no `allow` entry is reachable only by itself. The one caller that needs no entry is the board:
  a connection whose source address is the address it arrived on was made on the board, and that is how
  the [health gate](#health-gate) reaches the API.
- **TLS:** an ECDSA P-256 self-signed certificate generated **on the board** at enrolment
  (`concord-agent init --role appliance`), stored in `/state/concord/agent/` (`tls.pem`, `tls.key`).
  The controller pins the SHA-256 of the DER certificate, in the same fingerprint format it uses for PVE.
  Renewing the certificate changes the pin, so the certificate is long-lived.
- **A board is identified by its pin and the base MAC in `identity`, never by its address.** The address
  in the controller's configuration is only a locator.

## Authentication

Two bearer tokens, `Authorization: Bearer <64 hex>`:

| Token | May |
|---|---|
| inventory | every read (`GET`) |
| action | everything the inventory token may, plus every write |

- The role is the stored hash that matches; both comparisons are constant time. A read (`GET`, `HEAD`)
  needs either token; anything else needs the action token and answers `403 forbidden` to the inventory
  token before any route is looked at.
- The **controller generates both tokens and sends only their SHA-256 hashes**, with
  `concord-agent init --role appliance --inventory-hash HEX --action-hash HEX`. No secret therefore
  crosses the serial relay or an SSH log. Hashes are stored in `/state/concord/agent/tokens/`
  (`inventory.sha256` and `action.sha256`, mode 0600). The two hashes must differ: `init` refuses one
  hash for both roles, and a hash that is nevertheless in both files is only ever the inventory token.
- Rotation: `concord-agent init --rotate inventory|action --hash HEX`. A plain `init` never replaces a
  hash the board already has; the daemon reads a changed file at its next request, without a restart.
- Failed tokens are throttled per address.
- `GET /v1/health` needs no token and returns `{ok, version, role, api}`.
- A token that is empty, unreadable or absent opens nothing: an appliance with no token hash configured
  answers 401 to everything but `/v1/health`.

## Errors

A failure is an HTTP 4xx/5xx with the envelope `concord_pve::http::parse_envelope` already decodes:

```json
{"data": null, "message": "<text>", "code": "<word>", "errors": {"param": "msg"}, "retry_after": 30}
```

`errors` and `retry_after` appear only when they apply.

| Code | HTTP | When |
|---|---|---|
| `bad_request` | 400 | bad parameters |
| `unauthorized` | 401 | missing or wrong token |
| `forbidden` | 403 | the inventory token on a write |
| `not_found` | 404 | no such resource |
| `conflict` | 409 | wrong state, or the config `digest` changed, or another task for that guest is running |
| `refused` | 422 | the action is refused; `message` is the reason |
| `locked` | 423 | the boot-control writer lock is busy; carries `retry_after` |
| `throttled` | 429 | too many failed tokens |
| `internal` | 500 | internal error |
| `not_supported` | 501 | the appliance cannot do this |
| `no_space` | 507 | not enough space |

The client maps 501 `not_supported` to `concord_core::Error::NotSupported(reason)`. Every PVE path the
appliance does not implement answers 501 with the reason, for example `GET /v1/access/permissions`:
"appliance tokens are role-based, not ACL-based".

## PVE-mirror reads (inventory token)

All answer `{"data": ...}`, with PVE's field names. `{node}` is the appliance's hostname.

- `GET /v1/version`: `{"version","release":"appliance","repoid","api":1,"role":"appliance"}`. `repoid` is
  the first 12 hex digits of the git commit the binary was built from (`build.rs`), or an empty string
  when the build had no git checkout or no `git`, for example from a source tarball. It is a build
  label, not a PVE repository id.
- `GET /v1/nodes`: `[{"node","status":"online","uptime","ssl_fingerprint":"AA:..."}]`.
- `GET /v1/nodes/{node}/status`: the PVE node-status shape. `cpu` (0..1), `cpuinfo{cores,cpus,model,sockets}`,
  `current-kernel{machine,release,sysname,version}`, `loadavg` (strings), `memory{total,used,free,available}`,
  `swap`, `rootfs` (the booted slot), `uptime`, and `pveversion: "concord-appliance/<version>"`. That value
  is deliberately not a PVE version, so a PVE version gate refuses it; it is opaque for appliances. There is
  no `boot-info` and no `ksm`.
- `GET /v1/nodes/{node}/lxc`: items carry `vmid`, `name`, `type:"lxc"`, `status` (`running|stopped`),
  `template:0`, `tags` (`;`-separated), `lock`?, `cpus`, `cpu` (fraction of `cpus`), `maxmem`, `mem`,
  `maxswap`, `swap`, `maxdisk`, `disk`, `diskread`, `diskwrite`, `netin`, `netout`, `uptime`, `pid`, and the
  pressure fields `pressurecpusome|full`, `pressurememorysome|full`, `pressureiosome|full` **as strings**,
  as PVE sends them for LXC; they are omitted when the kernel has no PSI.
- `GET /v1/nodes/{node}/qemu`: `[]` in v1. An empty list, not an error, because the poller needs both lists.
- `GET /v1/nodes/{node}/lxc/{vmid}/status/current`: the LXC status shape. `ha` is never present.
- `GET /v1/nodes/{node}/lxc/{vmid}/config`: **PVE LXC keys only**, plus `digest`: `arch`, `hostname`,
  `ostype`, `unprivileged`, `cores`, `cpulimit`, `memory`, `swap`, `onboot`, `startup`, `tags`,
  `features`, `protection`, `lock`, `netN`, `rootfs`, `mpN`, `devN`. Integer settings are JSON numbers,
  as PVE sends them. `digest` is the SHA-256 of the guest's definition file: an opaque string that
  changes whenever the definition does (it is not PVE's SHA-1). A key in the definition that is not on
  this list is not served. Anything appliance-specific is served from `/v1/appliance`, never from here:
  placement reads this config through an allowlist and an unknown key makes a guest's profile unknown.
  Datasets bind-mounted without `shared=1` are hardware ties for placement, as on PVE. A raw `lxc` key list
  appears only when a raw `lxc.*` setting is really applied; `/dev/net/tun` uses `devN`.
- `GET /v1/nodes/{node}/storage`: one entry per imported pool that has a `<pool>/concord` parent:
  `{storage, type:"zfspool", content:"rootdir", active, enabled:1, shared:0, avail, total, used, used_fraction}`.
  `/state` is never offered for guest data.
- `GET /v1/nodes/{node}/network`: the guest bridge (`type:"bridge"`, `bridge_ports` the uplink port) and the ports.
- `GET /v1/nodes/{node}/tasks/{upid}/status` and `.../log`: PVE's shapes, `{status:"running|stopped", exitstatus}`
  and `[{n,t}]`. UPIDs use PVE's format, so `concord_pve::Upid` and `wait_for_task` work; the task types are
  `vzstart|vzstop|vzshutdown|vzcreate|vzdestroy|zpoolimport|zpoolexport|zpoolscrub|osupdate|appfence`, and the user is
  `concord@appliance`. Ordinary task logs are kept in memory-backed storage, capped at 50; the `osupdate`
  task persists across the reboot it causes.
- `GET /v1/cluster/replication`: `[]`.
- `GET /v1/host/report`: the agent's host facts (PSI, ZFS ARC, NICs, block devices, modules): the same
  object the agent on a PVE host serves, here inside `{"data": ...}` like every other read.

Guest figures follow PVE's own arithmetic: `maxmem` is `memory` (512 when unset) and `maxswap` is `swap`,
in bytes; `cpus` is `cores`, else `cpulimit`, else the board's CPU count; `mem` is the cgroup's
`memory.current` less its file cache; `cpu` is the CPU time used between two reads at least a second
apart, as a fraction of `cpus` (0 at the first read); the pressure fields are the cgroup's `avg10`. A
stopped guest reads 0 for every usage figure and has no `pid` and no pressure fields. While the guest
runs and its pool can be read, `disk` is what the rootfs dataset uses and `maxdisk` that plus what is
available to it; otherwise `disk` is 0 and `maxdisk` the configured `size` (4 GiB when unset). A `{node}` that is not the board's hostname is `404 not_found`, as is a vmid the
board has no guest for; a vmid that is not a number from 100 to 999999999 is `400 bad_request`.

## The node card: `GET /v1/appliance` (inventory token)

One call returns everything about the board. All fields not marked required below may be absent, and a
reader ignores fields it does not know. Types: `concord_core::appliance::ApplianceView`.

```json
{
 "api": 1, "version": "1.0.0", "node": "<hostname>", "role": "appliance",
 "identity": {"cert_fingerprint": "AA:..", "base_mac": "..", "machine_id": ".."},
 "board": {
   "profile": "<board profile>", "model": "..", "soc": "..", "arch": "arm64",
   "isa": {"level": "armv8.0-a", "features": ["fp", "asimd", "aes"]},
   "cpus": 2, "ram_bytes": 0, "kvm": true,
   "storage": [{"name": "..", "role": "system|data", "transport": "mmc|usb|sata", "bytes": 0, "by_id": "..",
                "partitions": [{"label": "..", "mount": "/state", "fs": "ext4", "total": 0, "avail": 0}],
                "pool": "<pool>", "usb": {"vendor_id": "..", "product_id": "..", "speed_mbps": 5000, "port": ".."},
                "smart": {"ok": true}}],
   "ports": [{"label": "<as printed on the case>", "ifname": "..", "kind": "..", "mac": "..",
              "link": "up", "speed_mbps": 1000, "uplink": true}],
   "usb_ports": [{"label": "USB", "bus": "usb1", "max_mbps": 5000}],
   "radios": [{"ifname": "..", "bands": ["2.4", "5"], "mode": "client|ap|mesh", "calibration_backed_up": true}],
   "watchdog": {"driver": "..", "timeout_s": 180},
   "bootctl": {"kind": "concord-bootctl", "version": "..", "slots": ["A", "B"], "trial_deadline_s": 600,
               "commands": ["install", "set-trial", "cancel-trial", "ack", "script-check"]}
 },
 "bootctl_status": {"keys": {"booted_slot": "A", "booted_trial": "0", "booted_why": "normal",
   "booted_script": "main", "booted_src": "main", "state": "valid", "active": "A", "trial": "-",
   "trial_tries_left": "0", "unconfirmed_boots": "0", "last_trial_failed": "-", "auto_switched": "no",
   "script_candidate": "-"}, "read_at": 0, "boot_confirm_done": true},
 "script_check": {"ok": true, "boot_scr": "ok", "boot_scr_bak": "ok", "raw": "ok", "boot_partition": null, "checked_at": 0},
 "slots": {"A": {"version": "..", "image_sha256": "..", "installed_at": 0}, "B": {}},
 "health": {"healthy": true, "healthy_file": true, "since": 0, "checks": [{"name": "state_rw", "ok": true, "detail": ".."}]},
 "resources": {"mem_total": 0, "os_used": 0, "agent_rss": 0, "arc_max": 0, "arc_size": 0, "zram_bytes": 0,
               "guests_maxmem_sum": 0, "unallocated": 0},
 "pools": [{"name": "..", "guid": "..", "state": "ONLINE", "size": 0, "alloc": 0, "free": 0, "frag": 0,
            "scan": {"func": "scrub", "state": "finished", "end": 0, "errors": 0},
            "vdevs": [{"name": "raidz2-0", "state": "ONLINE", "children":
                        [{"by_id": "usb-..", "state": "ONLINE", "read": 0, "write": 0, "cksum": 0}]}],
            "zfs_version": "2.4.4", "upgrade_available": true}],
 "guests": [{"vmid": 0, "arch": "arm64", "critical_hint": true,
             "hardware": [{"key": "mp0", "kind": "zfs_dataset", "pool": "..", "dataset": "..", "devices": ["usb-.."]}]}],
 "tasks_running": [],
 "update": null,
 "fenced": null
}
```

- **`bootctl_status`** keeps the key=value pairs of `concord-bootctl status` verbatim in its own `keys`
  object, so a key a newer bootctl adds survives. Values are strings today, but a reader treats `keys` as
  an object of arbitrary JSON values and ignores a key or a type it does not know, so a later additive
  field (a number, a flag) cannot break an older controller. The controller parses the text with
  `concord_core::appliance::BootctlStatus`, whose parser is strict: a line that is not `key=value`, a bad
  or repeated key is an error naming the line. A key an older bootctl does not print (`booted_src`,
  `booted_script`, `script_candidate`) is absent, which is not an error. `read_at` and
  `boot_confirm_done` are added by the daemon beside `keys`. `booted_slot` is `usb` when the board booted
  from removable media and `?` when the kernel command line has no `concord.slot`; neither is a slot.
  `-` means none for `trial`, `last_trial_failed` and `script_candidate`.
- **`script_check`** is the result of `concord-bootctl script-check`: the three copies of the confirmed
  boot script (`boot.scr`, `boot.scr.bak`, the raw copy), each `ok` or `bad`. `boot_partition` is
  `unreadable` (partition 1 needs repair) or `busy` (mounted elsewhere; ask again) and is set only when the
  partition could not be checked. Then `boot.scr` and `boot.scr.bak` read `bad (absent)` only because
  bootctl never looked at them: they are unchecked, not damaged, and only the raw copy on boot1 is judged. The check runs only after `boot_confirm_done`, because it can
  false-alarm right after boot; the result is cached and refreshed every 15 minutes or on request.
- **`pools[].upgrade_available`** is information only. There is no upgrade endpoint.
- **`board`** joins the image's board profile (`/usr/share/concord/board.toml`: `profile`, `model`, `soc`,
  the ISA level, the port labels, USB ports, radios, the boot control's slots and commands) with what
  the kernel reports (CPU features and count, RAM, disks and their partitions, link state, the
  watchdog). `identity.base_mac` is the MAC of the interface the profile names as the board's own; a
  board on which it cannot be read answers `500` for the card instead of a card that names no board.
  `bootctl.version` is the first 8 hex digits of the SHA-256 of the boot-control script.
  `storage[].role` is `system` for the disk that carries `/` or `/state` and `data` otherwise;
  `storage[].usb.speed_mbps` is the link speed the disk negotiated.
- **`resources`**, in bytes: `os_used` is memory in use that is neither the ARC nor a guest
  (`MemTotal` − `MemAvailable` − `arc_size` − the running guests' `mem`); `unallocated` is `mem_total` −
  `os_used` − `arc_max` − `guests_maxmem_sum`, never below 0; `zram_bytes` is the configured size of the
  zram devices; `agent_rss` is the daemon's own resident memory.
- **`guests[].hardware`** names what ties a guest to the board, by config key: `kind` is `zfs_dataset`
  for the rootfs and for a bind (`mpN` with a host path) that is on ZFS, with the pool, the dataset and
  the pool's disks; `path` for a bind that is not on ZFS; `device` for `devN`.
- **`health.checks`** holds the checks of the [health gate](#health-gate) (`state_rw`, `config`,
  `api_loopback`, `cgroups`, `lxc_tools`, `mod_zfs`, `mod_tun`) followed by three that are reported and do
  not gate: `bootctl_read`, `pools_read` and `guests_read`. One of those failing means the board could
  not be asked (a tool did not answer, or printed something the strict parser refuses); the part of the
  card it feeds is then empty, and the failing check is what raises the alert. `health.healthy` is the
  gate alone; `since` is when it last became true.
- **`import_reports`** are the board's unacknowledged import reports, oldest first (see
  [Pools](#pools-action-token), "Import reports"). They are reports for the controller, which owns the
  ownership record; nothing on the board acts on them.
- **`fenced`** is `null` or `{since, reason, by}` (`since` in unix seconds, `by` the id of the controller that
  fenced the board): the fence record of the [emergency x86 fallback](APPLIANCE.md#emergency-x86-fallback),
  kept in `/state/concord/fenced`. While it is set the daemon imports no pool and starts no guest, and
  still serves every read. See [Fence](#fence-action-token).
- The emergency fallback host and the x86 twins are **not** on this card. The twins live on the designated
  fallback host and the host is controller configuration, so the controller's own appliance record carries
  them (`concord_core::appliance::Fallback`, a controller-side view); the board has no source for them.
- A board of another kind fills the same object with its own `profile`, `ports` and `radios`; nothing
  else changes.
- `GET /v1/appliance/script-check?fresh=1` forces a fresh check; it answers 409 while `boot_confirm_done` is false.
  A forced check within 10 seconds of the last one is answered with that one. Without `fresh` it answers
  the cached result (running the check when there is none or it is older than 15 minutes).

### Pools: `GET /v1/appliance/pools/importable` (inventory token)

A read-only by-id scan (`zpool import -d /dev/disk/by-id`). Each entry
(`concord_core::appliance::ImportablePool`):

```json
{"name": "..", "guid": "..", "state": "ONLINE", "last_hostname": "..", "last_hostid": "..",
 "cleanly_exported": true, "import_state": "exported", "single_attach": true,
 "vdevs": [{"by_id": "usb-..", "serial": "..", "present": true}],
 "features_unsupported": [], "ddt_entries": 0}
```

`import_state` says what an import needs: `exported` (cleanly exported: a plain import), `own_unexported`
(not exported but this board imported it last, for instance after a power cut: imports normally) or
`foreign_unexported` (not exported and last imported by another host, named by `last_hostname` and
`last_hostid`: never imported unattended, takeover only). A clean export is preferred but never a
precondition: a failed host cannot export. An unknown value reads as `unknown`. `single_attach` is true
when every member is USB-attached (udev `ID_BUS=usb`, `usb-*` by-id): such a pool cannot be connected to
two hosts at once. A daemon that cannot produce this listing answers `501 not_supported` with the reason,
never an empty list.

## Alerts

The controller derives alerts from the node card with `concord_core::appliance::alerts`. The table is the
contract:

| Condition | Level | Meaning |
|---|---|---|
| `booted_src` is not `main` | warning | `bak`: U-Boot could not run `boot.scr`. `raw`: as `bak`, and every `update-script` candidate will fail |
| `script_check.ok` is false | warning | names the damaged copy; `boot_partition` `unreadable` means repair partition 1, `busy` means ask again |
| `last_trial_failed` is not `-` | alert | "update to slot X rolled back"; cleared by `POST /v1/appliance/ack` |
| `auto_switched` is `yes` | alert | the board switched slots by itself; cleared by the same ack |
| `unconfirmed_boots` > 0 | warning | |
| `state` is `invalid` | critical | |
| a pool is in any state other than ONLINE (DEGRADED, FAULTED, UNAVAIL, SUSPENDED, REMOVED, OFFLINE) | alert | names the disks that are not online; on this hardware the likeliest cause is the USB link |
| a health check is failing | alert | names the check |
| a disk of an imported pool is linked slower than the board's fastest USB port (`board.usb_ports[].max_mbps`; a disk whose speed is not reported, or a board with no USB port listed, raises nothing) | warning | names the pool and both speeds: a cable in the wrong port. The speed is `board.storage[].usb.speed_mbps` of the disks whose `pool` is the pool |

Alerts are listed most severe first. A fenced board is shown by `fenced` on the card, not as an alert.

## Guest actions (action token)

Each returns `{"data": "<UPID>"}`. They mirror PVE's paths and parameters.

- `POST /v1/nodes/{n}/lxc/{vmid}/status/start|stop|shutdown|reboot`. `shutdown` takes `timeout` (default
  60) and `forceStop` (0|1), as PVE names them; `stop` is a hard stop.
- 409 `conflict` when another task for that guest is running.
- **The appliance does not know about dependents.** The controller applies the critical-service rule before
  it calls; the appliance enforces only local rules.
- `POST /v1/nodes/{n}/storage/{storage}/upload?content=vztmpl&filename=..&sha256=..`: a raw streamed body
  (`application/octet-stream`), **not** multipart; this differs from PVE and the response says so. The
  template is staged in `/state/concord/staging/`, which is refused when `/state` has less than twice the
  template's size free, and is deleted after the create.
- `POST /v1/nodes/{n}/lxc`: as `pct create`: `vmid`, `ostemplate`, `hostname`, `arch` (must equal the
  board's, otherwise 422 with the reason), `cores`, `memory`, `swap`, `net0`, `rootfs=<storage>:<GiB>`,
  `mpN`, `devN`, `features`, `unprivileged`, `onboot`, `startup`, `tags`. The rootfs is a dataset
  `<pool>/concord/subvol-<vmid>-disk-0`. Refused (422) when the RAM budget would be exceeded, with the
  shortfall in the message.
- `PUT /v1/nodes/{n}/lxc/{vmid}/config`: requires `digest`. Allowed keys: `memory`, `swap`, `cores`,
  `cpulimit`, `onboot`, `startup`, `tags`, `mpN`, `devN`, `net0`, `delete`. Memory and CPU changes apply
  to the live cgroup; others take effect at the next start.
- `DELETE /v1/nodes/{n}/lxc/{vmid}?purge=1`: refused while the guest is running or has `protection: 1`.
  It removes the rootfs dataset only, never a bind source.
- `DELETE /v1/nodes/{n}/tasks/{upid}`: stops a task, with PVE's meaning.
- OCI (`.../lxc/{vmid}/oci/staging|swap|commit|rollback`) is reserved in v1 and answers 501 until built.
  The "recent backup" leg of a restore point answers `not_supported` until appliance guest backups exist
  (through PBS; see [APPLIANCE.md](APPLIANCE.md#backups)).

### Pools (action token)

| Endpoint | Notes |
|---|---|
| `POST /v1/appliance/pools/import` | Body `{name, guid, readonly, mount}`. Always `-d /dev/disk/by-id -R /pool -o cachefile=none`, plus `-N` when `mount` is false. Returns a UPID (`zpoolimport`). |
| `POST /v1/appliance/pools/{name}/takeover` | Tier A. Body `{guid, last_hostid, confirmed, evidence, readonly, mount}` (`concord_core::appliance::TakeoverRequest`). `confirmed` must be true. `evidence` is one of `{"kind":"fence_record","id":".."}`, `{"kind":"owner_confirmation","token":".."}` or `{"kind":"old_host_not_imported"}`, and is required unless the pool is `single_attach`. Runs `zpool import -f` with the same `-d /dev/disk/by-id -R /pool -o cachefile=none`. UPID `zpoolimport`. Applies every import refusal below, and is refused with 422 besides when `confirmed` is false, when evidence is required and absent, or when `last_hostid` is not the pool's current one (`concord_core::appliance::import_refusals`). |
| `POST /v1/appliance/pools/{name}/release` | Tier A. Body `{guid}`. The stale-host guard, below: `zpool export -f` (valid on a suspended pool) when the pool is imported here. Records nothing on the board. UPID `zpoolexport`, or `null` when the pool is not imported (which the controller reads as the previous host confirming). |
| `POST /v1/appliance/pools/{name}/export` | Refused while any guest whose bind or rootfs is on the pool is running. UPID `zpoolexport`. |
| `POST /v1/appliance/pools/{name}/scrub` | Body `{action: "start" or "pause"}`. UPID `zpoolscrub`. |

Import is refused with 422 and the reason when (the first four also apply to **every import the
daemon makes by itself at boot**, normal or forced: a refused pool is reported, not imported, and
`boot_import_allowed` / `boot_auto_takeover` carry the list):

- an expected vdev is missing;
- `features_unsupported` is not empty;
- a dedup table exists (`ddt_entries > 0`), or any dataset has `dedup` other than `off`: a dedup table on
  under 1 GiB of RAM would be fatal;
- the board is fenced;
- on the plain import only: the pool is `foreign_unexported`, single-attach or not (use the takeover route).
  The plain import never adds `-f`; only the takeover route and the boot rule below force.

The takeover route applies every refusal in this list except the last one.

A pool whose `last_hostid` is this board's own hostid (kept in `/state/concord/hostid`) imports normally
even when it was not cleanly exported, for instance after a power cut: that is ZFS's own rule without `-f`,
and it is what lets a file server come back with the controller down. The agent exports every pool it
imported when it stops (the agent's `ExecStop`, ordered before shutdown, after the guests are shut down), so
a clean stop leaves the pools exported. A clean export is preferred but never a precondition: migration and
the emergency fallback do not wait for one, because a failed host or appliance cannot export.

**Takeover.** A foreign pool that was not exported is brought in by `POST
/v1/appliance/pools/{name}/takeover` (action token, tier A), which runs `zpool import -f`; the plain import
route never does. For a **`single_attach`** pool (every member USB) it needs only the operator's one "take over
pool" confirmation, because the disks cannot be cabled to two hosts at once. A pool reachable by more than one
host (shared SAS, iSCSI) needs evidence that its last importer is not using it: a confirmed fence record for
that host, the owner's explicit "that host is off or unplugged" confirmation, or the old host answering that
it does not have the pool imported (the clean export path is then used instead where it can be). The
controller keeps a hostid to host map to name the last importer. The same route serves migration day (the old
host alive or dead) and the emergency fallback in reverse. After a forced import this board's hostid is
stamped on the pool, so a later power cut falls under the own-hostid rule above.

**Unattended boot.** The daemon force-imports by itself only a pool that is listed as expected in
`/state/concord/appliance.toml` **and** `single_attach` **and** `foreign_unexported`, and never on a fenced
board, and only when none of the refusals above (missing vdev, unsupported features, dedup table or
property, fenced) applies, since a pool that gains a dedup table while it is away would otherwise run the
board out of memory on every boot (`boot_auto_takeover`, which includes `boot_import_allowed`). Migration day is moving the cable: the pool is expected, so the board imports
it. Every other foreign pool, an unexpected USB pool plugged in included, is reported `foreign_unexported`
and never imported; a pool reachable by more than one host is never forced unattended. Every boot import, forced
or normal, writes an import report (below).

**Import reports.** Every pool import on any host (boot normal or forced, API import, takeover) writes a
persisted `ImportReport` `{guid, hostid, host, kind: normal|forced, seq, at, txg}` (`concord_core::appliance`):
on an appliance in `/state/concord/import-reports/`, on a PVE host in its agent's store. `seq` is monotonic
per host across pools and is for ingest and acknowledgement only; it is persisted beside the hostid (in
`/state/concord/`, and in the agent's store on a PVE host), so a host loses it only together with its hostid
and never restarts at 1 under the same one. `at` is unix seconds on the host's own clock and is information
only: a board has no reliable clock before NTP. A report is kept until the controller acknowledges it through
`seq`, so a daemon restart or a controller that was down loses nothing. At most the newest report per pool
guid is kept (an older one for the same guid is superseded, never lost to the controller's ordering), so
the store is bounded by the number of pools. The board serves its pending reports on the node card
(`import_reports`); the acknowledgement call, the PVE-host equivalent and their authentication are open for
C3/C8, like the other boot queries.

**Ordering by txg.** Ownership is ordered by the pool's transaction group (`txg`), read right after the
import, never by wall-clock time and never by the order the controller receives reports. Every import starts
from the newest uberblock on the disks and a suspended pool writes nothing, so the host that imported later
always reports the higher txg, with no clock and no controller needed at import time. The controller applies
a report with `PoolOwnership::apply(report) -> ApplyOutcome`, for every report, the same host's included.
The record keeps each host's newest ingested report as that host's claim (`claims: {hostid: {seq, txg}}`,
one entry per host that ever reported the pool) and the highest txg any report carried (`high_txg`).

A report whose `seq` is at or below its host's claim is a resend, or an older import by that host: `Ignored`.
A resend leaves the record exactly as it was; an older report can only raise `high_txg`, since the disks did
reach its txg. This is the only use of `seq`: it never orders one host against another.
(One exception, as a safety net for a host that lost its `seq` store: against a claim that has a txg, a
report with a txg above `high_txg` is taken as a later import whatever its `seq`, because a host's txg never
goes down. Against a claim without a txg nothing proves which import is newer, so the contract stands that a
`seq` is never reused under one hostid.) Any other report becomes its host's claim and is ordered.

From the owner on record:
- a higher txg than its last, or its first: `Applied`;
- the same or a lower txg: `Ignored`;
- a newer import without a `txg`: `Applied`, and `owner_txg` becomes absent. The owner's position is unknown
  from then on. It may have imported after a host whose report has not arrived yet, so that report must not
  be ordered against the owner's older txg.

From any other host, in this order:
- no `txg` (a host that could not read it, such as an older agent): `Unordered`;
- a txg at or below the floor of the last decision (below): `Ignored`;
- the owner has no txg: `Unordered`, with the contest reason `no_txg_record`;
- the owner's txg: `SplitBrain`. Both imported the same on-disk state, which only a pool reachable by more
  than one host allows;
- below a txg already ingested from any host, the owner included: `Ignored`. Some host imported after this
  one, so a late report from a host that was cut off changes nothing;
- above the owner's txg and level with the highest txg ingested: `SplitBrain`, unless that txg was this
  host's own earlier report (`Ignored`);
- above every txg ingested so far: `Applied`. This host imported last and is the owner; the old owner
  becomes the previous one, unconfirmed.

`Unordered` and `SplitBrain` never change the owner and mark the record **contested**, because the owner may
be wrong. A pool with no record yet takes the first report as it comes.

**Contested pools.** `PoolOwnership.contested` is `{since, reason: unordered|split_brain|no_txg_record, hosts}`
(`hosts` are the hostids: the owner on record, every host that reported against it, and a host that became
owner by a higher txg while contested; each has a claim in `claims`, which is where the alert reads its txg).
While it is set,
`should_force_export` is false for every host: no agent force-exports the pool, the asking host's included and
the recorded owner's. The controller's alert for the pool stays open
and names every host in `hosts`; the agents do nothing. A later higher-txg report still orders the owner but
never clears the contest. Only an explicit decision does, through `PoolOwnership::resolve(decision)`: an
operator's call (`keep_hostid`, `by`) or fence evidence (a confirmed fence record `id` for `fenced_hostid`, with
`keep_hostid` keeping the pool). The kept host must be one of the contested hosts. The decision is recorded on
the record (`resolved: {contest, decision, at, floor}`) and the previous owner is ineligible until it confirms,
as for any owner change.

A decision rules on everything ingested up to then. `floor` is `high_txg` at the decision, and it stays in
force. When the owner changes, `owner_txg` becomes the txg of the kept host's own newest import (absent if
that had none), never the loser's and never the floor. From then on:
- a report the decision had seen is a resend and is `Ignored`, so fetching a loser's report again neither
  takes the pool back nor reopens the contest;
- a report from a host other than the owner with a txg at or below the floor is `Ignored`, even when it is
  above the kept host's own txg: it is not later than the states the decision ruled on;
- only a report the decision had not seen can change anything. One with a txg above the floor is ordered by
  the rules above (above every txg ingested, it is a later import and takes the pool); a newer one without a
  txg contests the pool again;
- the kept host's own reports are ordered like any owner's.

The floor covers what had been reported. A report above it that a host wrote before the decision and the
controller fetched only afterwards counts as a later import. The kept host does not lose a live pool to it:
if it imported after that host, its own newest report carries a higher txg (or none, which contests the
pool), and until the controller has ingested that report `should_force_export` is false for it.

Force-export stays possible only for an uncontested record that names another owner. The route that carries
a decision is open for C3/C8.

*What the record guarantees.* For every order and repetition of reports and decisions
(`concord_core::appliance`, checked over every interleaving of small sets of reports by the tests in
`appliance/ownership_proof.rs`), given that a host never reuses a `seq` and its synced txg never goes down:
- an agent is told to force-export only by an uncontested record that names another owner and has ingested
  the agent's newest report; the owner is the first host that reported the pool, or got there by a decision
  or by a txg above every txg ingested before it, and a report that cannot be ordered against the owner
  never moves it;
- a decision stands against every report it had seen and every report at or below its floor; nothing but a
  decision clears a contest;
- no outcome reads a clock, and when every report has a txg and no two hosts share one, the owner is the host
  with the highest in whatever order the reports arrive;
- a resend changes nothing;
- the host that imported last is never told to export, unless a decision taken after its newest report was
  ingested kept another host.

The owner is never derived from which host lists the pool as imported: in the stale-host case both do.

*Where the txg comes from.* The pool's last **synced** txg, read after the import's own writes have synced:
`zpool sync <pool>` (zpool-sync(8): "forces all in-core dirty data to be written to the primary pool storage"),
then `zdb -e -p /dev/disk/by-id -u <pool>` (zdb(8) `-u` "Display the current uberblock"; `-e` "Operate on an
exported pool, not present in /etc/zfs/zpool.cache", `-p` the device search path). Pools are imported with
`cachefile=none`, so they are not in `zpool.cache` and plain `zdb -u <pool>` cannot find them; `-e -p` makes it
read the uberblock from the devices. The uberblock's `txg` field is the value. All man pages as installed on
the reference PVE host (OpenZFS 2.4.4). It is **not** the kstat TXGs table (`/proc/spl/kstat/zfs/<pool>/TXGs`,
zfs(4) `zfs_txg_history`: statistics for the latest TXGs), which also lists txgs that are still open and may
never reach disk. [verify on the nested estate before C3 and C8 depend on it: no pool exists on the machine this
contract was written on, so none of this was run. Still to confirm: that `zdb -e -p ... -u` works on a pool
that is imported and live, the exact output line to parse (`txg = N` in the uberblock dump), that a read-write
import advances the txg, and that `zpool sync` leaves the uberblock at the import's own txg.] The ordering
relies on the synced txg never going backwards across imports. A synced txg read slightly after the import can
only be higher than the import's own, which does not change who imported later.

**Stale-host guard.** The real USB hazard is disks returning to a host that still has the pool imported or
SUSPENDED after a cable pull while another host wrote to it. Ownership is a **controller-side record**,
`concord_core::appliance::PoolOwnership`, in the controller's state store keyed by pool guid:
`{owner_hostid, owner_host, previous_hostid, previous_host, at, previous_confirmed, owner_txg, claims, high_txg, contested, resolved}` (`at` is information only; `owner_txg` is the txg of the owner's newest import, absent when that import had none; `claims`, `high_txg`, `contested` and `resolved` are described above). The board keeps no
marker and serves none. "Taken over elsewhere" means the record's `owner_hostid` differs from the asking
host's hostid. Every import, normal or forced (on a board or on a PVE host's agent), reaches the record as an
import report applied with `PoolOwnership::apply`, so a reverse migration (the board imports the exported pool
normally) makes the old board the owner again. On every owner change the controller
writes the record and, when the previous host is reachable, calls `POST /v1/appliance/pools/{name}/release`
there (an agent on a PVE host does the equivalent) to drop the pool with `zpool export -f` (or the host
reboots). `previous_confirmed` is set when the previous host reports the pool is not imported; until then the
controller treats it as ineligible for the pool (`PoolOwnership::previous_ineligible`), and that host's agent
refuses `zpool clear` and onlining of the pool's vdevs while the controller says another host owns it.
Before it answers any ownership query the controller fetches and applies every pending import report
it can reach from the asking host, and the answer carries the highest `seq` of that host's reports it has
ingested (`OwnerAnswer`). An agent force-exports an imported pool (at start-up and on hotplug) **only after
asking the controller and being told the owner is another host by an uncontested answer that has ingested
the agent's own newest report** (`should_force_export`), never from a cached marker; if no controller answers, or the
answer has not yet ingested its reports, it does nothing. So a board that re-imported a pool normally
after a takeover is the owner once the controller has read its report, and its USB hotplug never exports it. The agent-to-controller query route and its authentication are open for
C3/C8. Open: whether ZED's device-add handling can resume a SUSPENDED pool when its USB disks reappear is
not verified; if it can, the agent must also guard ZED's auto-online for single-attach pools on hosts that
may lose the cable. There is **no upgrade endpoint**, and no import ever changes a pool or dataset property,
so a pool exported on the appliance imports cleanly back on its old host.

Pools mount under the `/pool` altroot (`/pool/<their own mountpoint>`); binds name datasets by identity
(pool guid plus dataset name), never by path. Pools listed as expected in `/state/concord/appliance.toml`
are imported read-write by the daemon at boot, before `onboot` guests start in `startup` order, and only
after the fence check (see [Fence](#fence-action-token)).

### Fence (action token)

The record of the emergency fallback: it keeps a board whose twin is running elsewhere from importing the
pool and starting the same guests, which would run two copies of one identity and address. Fencing a
reachable board is an **action**, not a flag: a record alone would leave its guests running.

| Endpoint | Notes |
|---|---|
| `POST /v1/appliance/fence` | Body `{reason, by}`. Shuts down every guest (shutdown, then stop after the timeout), exports every imported pool, and only then writes `/state/concord/fenced` with the time. Returns a task (`{"data": "<UPID>"}`, task type `appfence`). |
| `POST /v1/appliance/unfence` | No body. Clears the record. The controller asks for an admin confirmation first, after the reverse migration; the daemon needs only the action token. |

If the fence task fails part-way (a guest will not
stop, a pool will not export) the record is not written and the board is not fenced. **The emergency
fallback preflight accepts a fence only when this task completed** (guests stopped, pools exported), checked
against the card (no guest running, no pool imported) as well as the record; for an unreachable board the
accepted evidence is the owner's explicit off or unplugged confirmation instead.

**Boot order:** fence check, then pool import, then `onboot` guests. At every boot, before it imports a pool
or starts a guest, the daemon asks the controllers in its `allow` list whether this board is fenced (a read
of the controller's appliance record, with a short timeout). A "fenced" answer is persisted. A controller
answering "not fenced" never clears a local record: only `unfence` does (`boot_fenced`). If no controller
answers, the local record decides: absent means the normal auto-import and start, so a power cut with the
controller down still brings the services back. While fenced the daemon imports no pool and starts no
guest (an explicit import call is refused with 422), still serves reads, and reports `fenced` on the node
card. The controller route for this boot query and the board's authentication to it are open for C3/C8.

## OS update (action token; one at a time)

The record lives in `/state/concord/update.json` and is served as `update` on the node card
(`concord_core::appliance::UpdateRecord`; `state` is one of `open`, `installed`, `rebooting`, `succeeded`,
`rolled_back`, `cancelled`, `auto_switched`, `failed`; the last five are terminal).

- `open` -> `installed` when the image is written and verified; `installed` -> `rebooting` when the trial is
  requested.
- `cancel` closes `open` and `installed` as `cancelled`.
- A failed install (the image does not match its `sha256`, a write error) or a trial that cannot be requested
  ends the record as `failed`, with the reason in `message`; so does a settled boot that matches no other
  outcome.
- After the reboot, once the boot is settled, a `rebooting` record is resolved from the boot state, never
  left open: `succeeded`, `auto_switched`, `rolled_back` or `failed` (below).
- **A terminal record never blocks a later update.** Only `open`, `installed` and `rebooting` do ("another
  update record is open" below). A controller that reads a state it does not know (`unknown`) infers no
  refusal from it; the appliance's own answer to the request decides.

0. The controller first runs `POST /v1/appliance/ack` (step 5) so that a stale `last_trial_failed` or
   `auto_switched` from an earlier update cannot mislabel this update's result.
1. `POST /v1/appliance/update` with `{version, image_sha256, image_bytes, manifest_sha256}`. Local
   pre-checks; refused with 422 or 423 and the reason when:
   - the running slot is not the confirmed active one, a trial is pending, or this is a fallback boot;
   - any guest task is running;
   - any pool is resilvering or scrubbing (pause the scrub first);
   - the boot-control writer lock is held (423 `locked`, `retry_after: 30`);
   - another update record is open (`open`, `installed` or `rebooting`; a terminal record is replaced).

   Answers `{id, target_slot, upload: "/v1/appliance/update/{id}/image"}` and writes the record.
2. `PUT /v1/appliance/update/{id}/image`: streamed `application/octet-stream`, raw or gzip, piped to the
   boot control's `install - <sha256>` through a bounded pipe; nothing is buffered whole. The body limit
   is `image_bytes` and the timeout 10 minutes. It answers `{slot, bytes, sha256}` once the written slot
   is read back and verified.
3. `POST /v1/appliance/update/{id}/trial` with `{reboot: true}`: sets the trial, shuts guests down
   (shutdown, then stop after the timeout), exports the pools (the agent exports them when it stops; see
   [Pools](#pools-action-token)), and reboots. It answers an `osupdate` UPID. After boot the outcome is
   reconciled from `update.json` and the boot state (`concord_core::appliance::reconcile_update`), but
   **only once the boot is settled**: `concord-boot-confirm` has finished (`boot_confirm_done`), or the trial
   deadline plus 300 s of grace (`RECONCILE_GRACE_S`, above the second independent forced-reboot unit's
   120 s, so a board about to be rebooted into a rollback is not marked failed first) has passed. A `rebooting` record is never resolved during an unconfirmed
   trial (`booted_trial=1` with the old slot still active is normal until boot-confirm runs). Then the first
   rule that matches wins, in this order: the target slot booted and is the confirmed active slot with no
   trial pending is `succeeded`; `auto_switched=yes` is `auto_switched`; `last_trial_failed` naming the target
   is `rolled_back`; anything else is `failed` with a `message`. A real auto-switch (booted A,
   `last_trial_failed=B`, `auto_switched=yes`) matches the second and third rule and is `auto_switched`.
4. `POST /v1/appliance/update/{id}/cancel`: before the reboot only, from `open` or `installed`; cancels the
   trial and the record.
5. `POST /v1/appliance/ack`: clears `last_trial_failed` and `auto_switched`. The controller runs it as the
   first step of every new update (step 0), after showing them to the operator.
6. `POST /v1/appliance/revert`: sets the other slot as the trial and reboots. For an update that confirmed
   but then broke something the health gate does not watch. Like `install`, it is refused unless the
   running slot is the confirmed active one.

The controller adds its own refusals before step 1 (the vote, a critical guest with live dependents, a
held lease) and, after an update confirms, runs a post-check within 10 minutes (expected pools imported,
critical guests running) and raises an alert and offers `revert` when it fails. A boot-script update
(`update-script`) is not part of v1 and is never combined with a slot trial.

## The status page

Besides the API, the daemon serves a board-local, read-only status page, so a board can be checked
without the controller, or while the controller is down. It is a second listener, `status_listen` in
`agent.toml`, **on by default for `role = "appliance"`** at `0.0.0.0:8018` (`status_listen = false`
turns it off; the PVE role has no such page and refuses an address). It is plain HTTP, not HTTPS, and
asks for nothing: no token, no cookie, no form, no action. The only gate is the board's nftables
ruleset (8018 open on br0 and tailscale0, nothing else), and the agent binds the wildcard address, so a
board must not run this listener without that ruleset. The API admits a connection from the board's own
address as the board itself, so a relay on the board (a `tailscale serve` or an `ssh -L` in front of 8017
or 8018) would make remote callers look local; the supported setup is `tailscaled` in kernel TUN mode
with nothing fronting either port.

- `GET /` is one static HTML page: inline style and script, nothing loaded from anywhere else, readable
  on a phone. It fetches `/status.json` every 5 seconds and draws the whole page again; it has no input.
- `GET /status.json` is the data below.
- Any other method is `405` (`Allow: GET`); any other path is `404`; a GET that claims a body is `400`.
  A query string is ignored. Every answer is `Cache-Control: no-store`, and none sets a cookie.
- **Limits.** Each client (an address; an IPv6 address by its /64) may make 20 requests in 10 seconds,
  and the table of clients is capped at 256, so a flood of addresses cannot grow it: while it is full of
  live entries a new client is refused (`429`, `Retry-After`) until a window ends. A connection carries
  one request, its head must arrive within 5 seconds, it is closed after 15 seconds whatever it is
  doing, and at most 16 are served at once. The JSON is built at most every 2 seconds, by one request at
  a time: a viewer who arrives during a build gets the last body if it is under a minute old, else `503`
  with `Retry-After`, so a host tool that hangs ties up one thread, not one per viewer. It is bounded by
  construction (at most 64 cores, 16 pools, one entry per alert kind) and is refused if it ever exceeds
  16 KiB.

`/status.json` is a fixed allow-list: a struct written for the page, never a serialization of the node
card or of any other internal type, and a test pins its exact set of keys. Every key is always present;
a reading the board cannot give is `null`.

| Key | Meaning |
|---|---|
| `generated_at` | Unix seconds on the board. The page measures every age against it, so the viewer's clock does not matter. |
| `complete` | `false` when the node card could not be read; `pools`, `alerts` and `image` are then empty. |
| `healthy` | Whether the health gate's last evaluation passed. |
| `uptime_s` | Seconds since boot. |
| `image.slot`, `image.version`, `image.trial`, `image.pending_trial` | The slot this boot runs from (`A`/`B`), the Concord version of the running image (the agent's own; per-slot image versions are not recorded yet), whether this boot is an unconfirmed trial, and the slot an update is waiting to try. |
| `temps.switch_c` | The hottest of the hwmon sensors whose `name` contains `switch`, found by name and never by `hwmonN`. |
| `temps.cpu_c`, `temps.cpu_note` | The hottest sensor named `coretemp`, `k10temp`, `cpu_thermal`, `soc_thermal` or `armada_thermal`. A board with none (the SG-1100 has no SoC thermal) has `cpu_c: null` and `cpu_note: "not available on this board"`; the page shows that text, not a blank. |
| `fan_rpm` | The fastest `fan*_input` of any hwmon, or `null`: the page shows a fan only if there is one. |
| `load` | The 1, 5 and 15 minute load averages. |
| `cpu.use_pct`, `cpu.cores_pct` | Percent busy between the two latest builds, in total and per core; `null` until two builds exist. |
| `memory.*` | RAM total and available, swap total and used, ZFS ARC size and limit (`null` without ZFS), and `zram_size_bytes`, the size the zram devices are set to (`disksize`), not what they hold. |
| `pressure.{cpu,memory,io}` | PSI `some` and `full` `avg10` in percent; `null` where the kernel has none (`cpu` has no `full` before Linux 5.13). |
| `pools[]` | One entry per imported pool, **by position and without its name**: `state` (ONLINE, DEGRADED, SUSPENDED, ...) and `link_mbps`, the slowest known link among the pool's USB members (`null` if none is known). A member below 5000 reads at a glance. |
| `alerts[]` | One entry per alert **kind** that is active, `kind`, one of `boot_script_fallback`, `script_check`, `trial_failed`, `auto_switched`, `unconfirmed_boots`, `state_invalid`, `pool_unhealthy`, `health_check`, `pool_slow_link` (the conditions of [Alerts](#alerts), in that order; never the pool, device or check each names), listed alphabetically by kind, and `since`, the unix time this agent first saw it. The agent looks every 30 seconds whether or not anyone has the page open, so `since` is when it began on this boot, not before a restart. That look builds the same card the API serves, through the same shared reads of the host tools. |
| `controller_last_contact` | When a request carrying a valid token last reached the API, or `null` if none has since the agent started. The health gate's own loopback request carries no token and does not count. |

Never on the page, by construction: guest names, addresses or configuration, pool and dataset names or
paths, device ids, tokens or their hashes, the hostid, the machine id, any certificate detail, MAC
addresses, the controller's address. The tests build a board whose guests, pools, paths and secrets are
all distinctive and check that none of them is in the JSON or the page.

The page reads through the same readers as the node card: the sensors, `/proc` and `/sys` come through
the daemon's host-file root (the one the fixture trees of the other tests use), and the alerts are the
ones `concord_core::appliance::alerts` derives from the card.

## Health gate

The daemon creates `/run/concord/healthy` only after **all** of these pass, and the boot-confirm unit
reads it to end a trial:

1. `/state` is mounted read-write with more than 50 MiB free.
2. The configuration, the certificate and key, and both token hashes load.
3. The listener is bound, and a loopback HTTPS `GET /v1/health` through the daemon's own pinned
   certificate succeeds, which proves the API is serving.
4. cgroup2 is mounted with the memory and cpu controllers, and the LXC tools are present.
5. `modprobe zfs` and `modprobe tun` succeed. These are faults of the image, never of the disks.

"Mounted" in check 1 means `/state` has its own line in the mount table, so a board whose state partition
did not mount does not pass on the strength of the directory in the read-only root. Check 2 includes
the board profile, and that no hash is both tokens. Check 4 wants `lxc-start`, `lxc-info` and
`lxc-stop`. A module that already has its directory in `/sys/module` passes check 5 without `modprobe`
being run.
An evaluation that produced no result is not a pass.

**The gate never depends on a pool or on guests.** A failed disk, hub or enclosure must never roll back the
OS or cause a boot loop: a slot change cannot fix a disk. Whether each expected pool imported, whether
`onboot` guests are running and SMART results are reported in `health.checks` and raise alerts, but do not
gate. The file is rechecked every 30 s and, once written, is not removed by a later failure; later failures
show in `health.checks`. The daemon never marks a slot good itself; the boot-confirm unit does.

## What the daemon serves today

`concord-agent` with `role = "appliance"` serves the read side of this contract: every route under
[PVE-mirror reads](#pve-mirror-reads-inventory-token), the node card, `GET /v1/appliance/script-check`,
the health gate, and the [status page](#the-status-page). The rest of this document is the contract for
what is still to be built, and until it is, the daemon answers as follows.

- **Every write** (`POST`, `PUT`, `DELETE`) is `501 not_supported` for the action token and `403 forbidden`
  for the inventory token: no guest action, pool action, fence or OS update route exists yet.
- **`GET /v1/appliance/pools/importable`** is `501 not_supported`: the pool scan's output has not been
  verified on a board, and it is not approximated.
- **Tasks.** No route starts one, so `tasks/{upid}/status` and `.../log` are `404 not_found` for every
  UPID and `tasks_running` is empty.
- **On the node card:** `slots` is read from `/state/concord/slots/<SLOT>.json`, one file per slot the
  board profile's `bootctl.slots` lists (no other file is read), each the JSON of
  `{version, image_sha256, installed_at}`, every field optional. The board's install tooling writes these
  records; the daemon only reads them. A slot is left out of `slots` when its record is missing, is not a
  regular file, is over 256 KiB, is not UTF-8 JSON of that shape, or has a `version` that is not 1 to 64
  of `[A-Za-z0-9._+-]` or an `image_sha256` that is not 64 lower-case hex digits; a record with one bad
  field is dropped whole, so the card never pairs a version with a hash the record did not vouch for.
  A record that is there and refused is logged by the daemon when its fault appears, changes or goes,
  not for each read, and the reason logged holds no text from the record.
  `update` is `null`, `import_reports` is empty (the daemon imports no pool), `guests[].critical_hint` is
  false, `board.storage[].smart` and `pools[].scan` are absent, and `pools[].upgrade_available` is false.
  `fenced` is read from `/state/concord/fenced`, the JSON of `{since, reason, by}`; a record that exists
  and cannot be read is served as fenced (`by: "unknown"`), never as not fenced.
- **Guests** are read from `/state/concord/guests/<vmid>.conf` (pct format), at most 128 of them. The
  daemon starts none: a guest reads `running` only when its LXC command socket exists.
- **Not yet verified on a board**, and marked so in the code: that a container's cgroup is
  `/sys/fs/cgroup/lxc.payload.<vmid>` and that the host side of its veth is named `veth<vmid>i<n>` (where
  either does not hold, the usage figures read 0 and the state is unaffected); the `config:` table of
  `zpool status` for anything but a single-disk pool; how `zpool list -p` prints `fragmentation`; that a
  running container's command socket is `@/state/lxc/<vmid>/command`; and the boot-confirm unit's states
  as `systemctl show` reports them on the board.

Reads of the host tools (`zpool`, `zfs`, `lxc-info`, `concord-bootctl`, `systemctl`) are shared for five
seconds, each tool runs with a 20-second deadline and a bound on its output, and a tool that does not
die when killed (a `zpool` command on a pool whose disks are gone) stops further tools from being started
once four of them are outstanding. A poll therefore cannot pile up processes on a board with a hung pool;
it gets the failing `pools_read` check instead.

## Versioning

- `api: 1` appears in `/v1/version` and `/v1/appliance`.
- Within v1 changes are additive: new optional fields and new endpoints. A reader tolerates unknown fields
  and unknown enum values (an unknown update state is `unknown`, an unknown boot-script source is kept as
  its text), and a value of an unexpected JSON type inside `bootctl_status.keys`.
- A breaking change means `/v2`. The daemon serves the old version for at least one controller release,
  because appliances are updated less often than the controller.
