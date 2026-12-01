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
  full hosts, so a failover still works).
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

- The role is the stored hash that matches; both comparisons are constant time.
- The **controller generates both tokens and sends only their SHA-256 hashes**, with
  `concord-agent init --role appliance --inventory-hash HEX --action-hash HEX`. No secret therefore
  crosses the serial relay or an SSH log. Hashes are stored in `/state/concord/agent/tokens/`.
- Rotation: `concord-agent init --rotate inventory|action --hash HEX`.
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

- `GET /v1/version`: `{"version","release":"appliance","repoid","api":1,"role":"appliance"}`.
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
  `ostype`, `unprivileged`, `cores`, `memory`, `swap`, `onboot`, `startup`, `tags`, `features`, `netN`,
  `rootfs`, `mpN`, `devN`. Anything appliance-specific is served from `/v1/appliance`, never from here:
  placement reads this config through an allowlist and an unknown key makes a guest's profile unknown.
  Datasets bind-mounted without `shared=1` are hardware ties for placement, as on PVE. A raw `lxc` key list
  appears only when a raw `lxc.*` setting is really applied; `/dev/net/tun` uses `devN`.
- `GET /v1/nodes/{node}/storage`: one entry per imported pool that has a `<pool>/concord` parent:
  `{storage, type:"zfspool", content:"rootdir", active, enabled:1, shared:0, avail, total, used, used_fraction}`.
  `/state` is never offered for guest data.
- `GET /v1/nodes/{node}/network`: the guest bridge (`type:"bridge"`, `bridge_ports` the uplink port) and the ports.
- `GET /v1/nodes/{node}/tasks/{upid}/status` and `.../log`: PVE's shapes, `{status:"running|stopped", exitstatus}`
  and `[{n,t}]`. UPIDs use PVE's format, so `concord_pve::Upid` and `wait_for_task` work; the task types are
  `vzstart|vzstop|vzshutdown|vzcreate|vzdestroy|zpoolimport|zpoolexport|zpoolscrub|osupdate`, and the user is
  `concord@appliance`. Ordinary task logs are kept in memory-backed storage, capped at 50; the `osupdate`
  task persists across the reboot it causes.
- `GET /v1/cluster/replication`: `[]`.
- `GET /v1/host/report`: the agent's host facts, unchanged (PSI, ZFS ARC, NICs, block devices, modules).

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
 "bootctl_status": {"booted_slot": "A", "booted_trial": "0", "booted_why": "normal", "booted_script": "main",
   "booted_src": "main", "state": "valid", "active": "A", "trial": "-", "trial_tries_left": "0",
   "unconfirmed_boots": "0", "last_trial_failed": "-", "auto_switched": "no", "script_candidate": "-",
   "read_at": 0, "boot_confirm_done": true},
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
 "fallback": {"host": "<x86 host>", "twins": [{"vmid": 0, "present": true, "last_config_sync": 0, "age_s": 0}]}
}
```

- **`bootctl_status`** keeps the key=value strings of `concord-bootctl status` verbatim, so a key a newer
  bootctl adds survives. The controller parses them with `concord_core::appliance::BootctlStatus`, whose
  parser is strict: a line that is not `key=value`, a bad or repeated key is an error naming the line.
  `read_at` and `boot_confirm_done` are added by the daemon. `booted_slot` is `usb` when the board booted
  from removable media. `-` means none for `trial`, `last_trial_failed` and `script_candidate`.
- **`script_check`** is the result of `concord-bootctl script-check`: the three copies of the confirmed
  boot script (`boot.scr`, `boot.scr.bak`, the raw copy), each `ok` or `bad`. `boot_partition` is
  `unreadable` (partition 1 needs repair) or `busy` (mounted elsewhere; ask again) and is set only when the
  partition could not be checked. The check runs only after `boot_confirm_done`, because it can
  false-alarm right after boot; the result is cached and refreshed every 15 minutes or on request.
- **`pools[].upgrade_available`** is information only. There is no upgrade endpoint.
- **`fallback`** describes the [emergency x86 fallback](APPLIANCE.md#emergency-x86-fallback): the designated
  host, and for each appliance guest whether its stopped x86 twin exists and how old its config-set sync is.
  It is absent until a fallback host is designated. Reading it changes nothing.
- A board of another kind fills the same object with its own `profile`, `ports` and `radios`; nothing
  else changes.
- `GET /v1/appliance/script-check?fresh=1` forces a fresh check; it answers 409 while `boot_confirm_done` is false.

### Pools: `GET /v1/appliance/pools/importable` (inventory token)

A read-only by-id scan (`zpool import -d /dev/disk/by-id`). Each entry
(`concord_core::appliance::ImportablePool`):

```json
{"name": "..", "guid": "..", "state": "ONLINE", "last_hostname": "..", "last_hostid": "..",
 "cleanly_exported": true,
 "vdevs": [{"by_id": "usb-..", "serial": "..", "present": true}],
 "features_unsupported": [], "ddt_entries": 0}
```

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
| a pool is DEGRADED or FAULTED | alert | names the disks that are not online |
| a health check is failing | alert | names the check |

Alerts are listed most severe first. Only the DEGRADED and FAULTED pool states alert; the table is the
whole set.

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
| `POST /v1/appliance/pools/{name}/export` | Refused while any guest whose bind or rootfs is on the pool is running. UPID `zpoolexport`. |
| `POST /v1/appliance/pools/{name}/scrub` | Body `{action: "start" or "pause"}`. UPID `zpoolscrub`. |

Import is refused with 422 and the reason when:

- an expected vdev is missing;
- `features_unsupported` is not empty;
- a dedup table exists (`ddt_entries > 0`), or any dataset has `dedup` other than `off`: a dedup table on
  under 1 GiB of RAM would be fatal;
- the pool was not cleanly exported.

The last refusal can be overridden only by a second call carrying `force_hostid` equal to the `last_hostid`
the refusal showed. That needs the action token and exists for the crash-rollback case only. There is no
`-f` anywhere else, **no upgrade endpoint**, and no import ever changes a pool or dataset property, so a
pool exported on the appliance imports cleanly back on its old host.

Pools mount under the `/pool` altroot (`/pool/<their own mountpoint>`); binds name datasets by identity
(pool guid plus dataset name), never by path. Pools listed as expected in `/state/concord/appliance.toml`
are imported read-write by the daemon at boot, before `onboot` guests start in `startup` order.

## OS update (action token; one at a time)

The record lives in `/state/concord/update.json` and is served as `update` on the node card
(`concord_core::appliance::UpdateRecord`; `state` is one of `open`, `installed`, `rebooting`, `succeeded`,
`rolled_back`, `cancelled`).

1. `POST /v1/appliance/update` with `{version, image_sha256, image_bytes, manifest_sha256}`. Local
   pre-checks; refused with 422 or 423 and the reason when:
   - the running slot is not the confirmed active one, a trial is pending, or this is a fallback boot;
   - any guest task is running;
   - any pool is resilvering or scrubbing (pause the scrub first);
   - the boot-control writer lock is held (423 `locked`, `retry_after: 30`);
   - another update record is open.

   Answers `{id, target_slot, upload: "/v1/appliance/update/{id}/image"}` and writes the record.
2. `PUT /v1/appliance/update/{id}/image`: streamed `application/octet-stream`, raw or gzip, piped to the
   boot control's `install - <sha256>` through a bounded pipe; nothing is buffered whole. The body limit
   is `image_bytes` and the timeout 10 minutes. It answers `{slot, bytes, sha256}` once the written slot
   is read back and verified.
3. `POST /v1/appliance/update/{id}/trial` with `{reboot: true}`: sets the trial, shuts guests down
   (shutdown, then stop after the timeout), exports pools through the normal shutdown, and reboots. It
   answers an `osupdate` UPID. After boot the outcome is reconciled from `update.json` and the boot
   state: the target slot booted and confirmed is `succeeded`; the old slot booted with `last_trial_failed`
   naming the target is `rolled_back`; `auto_switched=yes` is reported as such.
4. `POST /v1/appliance/update/{id}/cancel`: before the reboot only; cancels the trial.
5. `POST /v1/appliance/ack`: clears `last_trial_failed` and `auto_switched` once an operator has seen them.
6. `POST /v1/appliance/revert`: sets the other slot as the trial and reboots. For an update that confirmed
   but then broke something the health gate does not watch. Like `install`, it is refused unless the
   running slot is the confirmed active one.

The controller adds its own refusals before step 1 (the vote, a critical guest with live dependents, a
held lease) and, after an update confirms, runs a post-check within 10 minutes (expected pools imported,
critical guests running) and raises an alert and offers `revert` when it fails. A boot-script update
(`update-script`) is not part of v1 and is never combined with a slot trial.

## Health gate

The daemon creates `/run/concord/healthy` only after **all** of these pass, and the boot-confirm unit
reads it to end a trial:

1. `/state` is mounted read-write with more than 50 MiB free.
2. The configuration, the certificate and key, and both token hashes load.
3. The listener is bound, and a loopback HTTPS `GET /v1/health` through the daemon's own pinned
   certificate succeeds, which proves the API is serving.
4. cgroup2 is mounted with the memory and cpu controllers, and the LXC tools are present.
5. `modprobe zfs` and `modprobe tun` succeed. These are faults of the image, never of the disks.

**The gate never depends on a pool or on guests.** A failed disk, hub or enclosure must never roll back the
OS or cause a boot loop: a slot change cannot fix a disk. Whether each expected pool imported, whether
`onboot` guests are running and SMART results are reported in `health.checks` and raise alerts, but do not
gate. The file is rechecked every 30 s and, once written, is not removed by a later failure; later failures
show in `health.checks`. The daemon never marks a slot good itself; the boot-confirm unit does.

## Versioning

- `api: 1` appears in `/v1/version` and `/v1/appliance`.
- Within v1 changes are additive: new optional fields and new endpoints. A reader tolerates unknown fields
  and unknown enum values (an unknown update state is `unknown`, an unknown boot-script source is kept as
  its text).
- A breaking change means `/v2`. The daemon serves the old version for at least one controller release,
  because appliances are updated less often than the controller.
