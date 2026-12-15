# Concord — architecture

This document is the mechanism. Choices that depart from the obvious first
design, and why, are listed under [Design review](#design-review).

## Shape

Concord runs on **every** host, not on one, at any estate size from a single
machine upward. Each host carries an agent on the hypervisor and a small,
low-resource Concord container beside its guests; the containers form a peer set
that elects a leader, and the leader is the only instance permitted to act on
the estate. Nothing it needs runs off the PVE machines, and the failover rules
below are arithmetic rather than configuration. The one optional addition is an
[island appliance](APPLIANCE.md): a small machine for services tied to its
locally connected hardware, which also gives a two-host estate a third vote. It
never leads. Running without it is a required, complete mode, not a degraded
one: everything below holds without it.

```
        PVE host A                    PVE host B                    PVE host C
 ┌────────────────────────┐    ┌────────────────────────┐    ┌────────────────────────┐
 │ concord-agent (systemd)│    │ concord-agent (systemd)│    │ concord-agent (systemd)│
 │   watchdog only        │    │   watchdog only        │    │   watchdog only        │
 │ ┌────────────────────┐ │    │ ┌────────────────────┐ │    │ ┌────────────────────┐ │
 │ │ concord (LXC)      │──┼────┼▶│ concord (LXC)      │──┼────┼▶│ concord (LXC)      │ │
 │ │  ACTIVE            │ │    │ │  dormant           │ │    │ │  dormant           │ │
 │ │  API + UI :8010    │ │    │ │  live-synced state │ │    │ │  live-synced state │ │
 │ └────────┬───────────┘ │    │ └────────────────────┘ │    │ └────────────────────┘ │
 └──────────┼─────────────┘    └────────────────────────┘    └────────────────────────┘
            │  live sync: full host + guest inventory · expected state · leases
            └──▶ pveproxy :8006 on every host, by API token
```

One instance is **active**; the rest sit **dormant** on their hosts, doing no
work but holding a live-synced copy of the whole picture — every host, every
guest, every expected state. A dormant instance costs almost nothing, which is
what lets one sit on every host. It exists to be promoted: when the active
instance goes away, a dormant one already has the state it needs to take over
immediately, with nothing to rebuild and nothing to rediscover.

Dormant instances serve the UI read-only and forward writes to the active one,
so any host's address is a working entry point. A guest is never touched by an
instance that is not active and holding that guest's lease.

### Who may ask

Every `/api/v1` route needs an identity: a login session (cookie) or a bearer
token, each an admin or read-only. The gate is one layer over the whole API, and
the public routes (health, the UI's static assets, logging in) are the exceptions
outside it, so a new endpoint is refused by default. Users and token hashes live
in one 0600 file that the server re-checks on every request; sessions are bound
to the password hash they were opened with, so removing a user, or removing and
re-adding one, ends them at once. A file that cannot be trusted refuses everyone.
Sessions are held in memory and end with the process.

Root on a tracked host may also sign in, as `root@<name in the configuration>`.
Concord asks that host and no other, over its pinned certificate, and keeps
neither the password nor the ticket; a second factor (TOTP or a recovery key) is
answered through a single-use, two-minute handle that is no login by itself. The
session is an admin's and lasts at most two hours, PVE's own ticket lifetime. So
root on any one host is an admin of all of them, which is why `pve_root_login`
can turn it off. New local names may not start with `root@`; one already there
takes precedence, and its password goes to no host. An unreachable host answers
differently from a refusal, so a host that is down can be told from an unknown
one; otherwise a refusal takes the same least time, counted from when its check
starts, for both. A check once started runs to its end and its audit line whether
or not the client stays; a client that left gets no session. Because it checks passwords at the
host, changing root's password there does not end a session already open here;
restarting Concord does.

The authenticated identity travels with the request as a typed value. Carrying it
from a dormant instance to the active one, so that a forwarded write is authorised
and audited as the person who made it, is **not built**: it needs the peer
channel and the election (CON-17, CON-18) and waits for them. Until then each
instance authenticates only its own clients.

### Why the agent is nearly empty

Anything the orchestrator can do over the API, it does over the API. The agent
exists for what the orchestrator structurally cannot do: start the container
the orchestrator is inside, and report facts about the host that the API does
not expose (see [Storage detection](#storage-detection)). Keeping its scope
that small means the component running on the hypervisor with root is small
enough to audit in one sitting.

**Update (CON-44): the agent's first capability is copying configuration bind
mounts** for the OCI update's restore point ([section 7](#7-oci-guest-updates)),
because host paths cannot be read through the API. Its shape:

- One binary, `concord-agent`, under a systemd unit on the PVE host, as root
  (bind sources must be read and written with their ownership). Never inside a
  guest. Nothing installs it: the operator runs `deploy/agent/install.sh`, which
  is idempotent and has `--remove` and `--dry-run`.
- HTTPS on a configurable address (default port 8017) with a self-signed
  certificate made at install; callers pin its SHA-256 as they pin PVE's. A
  bearer token, printed once at install; the agent keeps only its SHA-256 and
  compares in constant time. Five failures from one address within a minute
  and that address is refused for the rest of the minute.
- A versioned, minimal API: `GET /v1/health` (the only route without the token),
  `GET /v1/binds/{vmid}`, `POST /v1/binds/{vmid}/snapshot`,
  `POST /v1/binds/{vmid}/restore/{id}`, `DELETE /v1/binds/{vmid}/snapshot/{id}`, and two read-only routes:
  `GET /v1/host/report` (pressure, memory, CPU flags, block and network
  devices, `io.cost` support and per-device state, and whether every module in
  the agent's `required_modules` config key, default empty, is loaded) and
  `GET /v1/paths/{vmid}/{mpN}` (whether that bind's source exists on this host,
  and on what filesystem; a symlinked source, or a missing one under a
  symlinked parent, is a 422). The path route takes the guest and the index
  only, never a path: the config stays the source. A third read-only route,
  `GET /v1/config/{vmid}` (a container's config, for the guests PVE refuses to
  the read-only token), takes only a guest id (100 to 999999999); see
  "Configs PVE refuses" under §1.
- **It never takes a path from the caller**, with one exception that is named
  below (the shared mounts a migration target adds). The caller names binds by `mpN`
  index and the source it expects; the agent reads `/etc/pve/lxc/{vmid}.conf`
  itself (current section only), and refuses a mismatch, a volume or device
  mount, a path that is not absolute and canonical, reached through any symlink,
  not a directory, a system tree (`/proc`, `/etc/pve`, ...) or overlapping its
  store, a tree with another filesystem mounted inside, a running guest (asked of
  `pct status`, before and after the copy), and a store without room for a full
  copy plus a margin (1 GiB by default).
- The copy is GNU `cp -dR --preserve=mode,ownership,timestamps,links
  --sparse=auto --reflink=auto`: on every PVE host, it keeps hardlinks, holes,
  symlinks as symlinks, POSIX ACLs, and reflinks where it can. The attributes
  are named, not `-a`, because `--preserve=all` does not fail when one is lost.
  The agent then sets every other stored xattr itself, and removes any the new
  entry inherited that the source lacks (a parent's default ACL). Xattrs a
  filesystem synthesizes rather than stores are not copied or compared: today
  that is bcachefs's `bcachefs_effective.*`, the options an inode inherits,
  which bcachefs lists on whatever is created under a directory with options
  and which `cp --preserve=xattr` failed to set on any other filesystem.
  bcachefs's `bcachefs.*` (options set on that inode itself) are compared: only
  an explicit set adds them, never creation, so a tree that has them can be
  copied only to a bcachefs store. A new bcachefs inode takes its options from
  its directory when it is created, and an option set on a directory later
  does not reach what is already in it, so the agent creates every directory
  of the copy itself, with its own options, before `cp` fills it. Then both
  trees are walked into a manifest (type, mode including setuid/sticky, owner,
  size, file mtime, link target, device number, every stored xattr, hardlink
  groups, SHA-256 of every file) and must be equal; the manifest is stored with
  the copy, and synthesized names in a manifest stored by 0.2.x are ignored
  when it is compared. On bcachefs, every entry of the copy must also carry
  the options its directory passes down (apart from its own), and the top
  those of the directory it was made in. The effective values are not compared
  with the source's: an entry keeps the values it was created with, so a
  source older than its parent's options differs from any fresh copy of it.
- A tree with an explicit `bcachefs.casefold` or `bcachefs.inodes_32bit` is
  refused when it is sized (`list` with `size`) or snapshotted: bcachefs accepts them only on an
  empty directory, and setting them can turn on an incompatible feature of the
  store's filesystem.
- A restore copies every bind of the snapshot to a sibling of the bind on its
  own filesystem and checks each against the stored manifest before the first
  is swapped in, each with one `renameat2(RENAME_EXCHANGE)`, so a refusal
  leaves every bind as it was and the bind path never stops existing. The
  restored copy takes its bcachefs options from the bind's parent as it is
  now. The manifest records the source's effective options, and a restore that
  would lower `data_replicas`, turn `data_checksum` to `none`, or turn
  `nocow` or `erasure_code` on is refused, so a parent given fewer replicas
  since the snapshot cannot silently weaken the bind. An option an entry does
  not list follows the filesystem's own value, which the agent reads from
  sysfs (the name `FS_IOC_GETFSSYSFSPATH` gives, then `options/<name>`), so a
  bind left at the default under a parent raised since restores. Only what
  the parent passes down is judged: an entry under a directory of the
  snapshot that sets the option gets that directory's value (a hardlinked
  file, created under whichever of its names `cp` reached first, counts as
  that only if its value is what such a directory sets). The refusal
  names the entry and the option and tells the owner to raise that option on
  the bind's parent to a value that passes (the restored copy takes it from
  there when it is created), one value per option that passes every refused
  entry, or none if no value does; it never asks for a lower one. A changed
  compression or target, a raise, another checksum type, or erasure coding
  turned off (bcachefs sizes its parity from `data_replicas`, so as many
  failures are survived) is logged. What it
  replaced stays beside the bind (`.<name>.concord-replaced-<id>-<n>`) until the
  snapshot is deleted. A bind that is itself a mount point is refused, since its
  parent is another filesystem. Snapshot ids are chosen by the caller and
  recorded before the request, so a crashed caller can find what it asked for.
- One operation at a time, each logged with vmid, id, mount, source and size.

**Update (CON-12): what only root can do for a migration.** Proxmox leaves a
moved guest on its source stopped and locked `migrate`, leaves an unfinished
copy on the target when a migration task is stopped, and lets only `root@pam`
set a bind mount point; no API token can undo, remove or set any of the three
(`skiplock` is root's: `API2/Qemu.pm` 2875-2877; `pct destroy` has no
`skiplock` at all, `API2/LXC.pm` 815-935; `check_ct_modify_config_perm`,
`PVE/LXC.pm` 1633-1638: a mount point that is not a volume "is only allowed
for root@pam"; qemu-server 9.2.15, pve-container 6.1.20). On a PVE host the agent
therefore has eight more routes, all behind the token:

- `PUT /v1/migrations/{id}` **announces a move, before anything is sent to
  Proxmox**, with the guest, its kind, whether this host is its source or
  target, the other host's name, a container's shared mounts, for a target the
  storages the move will write to, and for a source the `proof_hash` the
  target's agent answered its own announcement with (the target is announced
  first). The agent looks at its own host and keeps a record under the id
  (`<store>/migrations/{id}.json`). As a source: the guest must be there and
  not locked, and the shared bind mounts the agent reads in the container's
  config itself must be the ones the caller named, or the move is refused. As
  a target: the VMID must be free in both guest kinds, none of the named
  storages may hold a volume of it, and every mount line must be one the agent
  would add (below); the agent makes a random proof, keeps it, and answers
  with its SHA-256. A repeated announcement with the same body answers the
  record; any other use of an id is refused. A newer announcement for the same
  guest ends an older record that was never ended. **A record ends by itself**
  `move_record_ttl_secs` after its announcement (72 h unless `agent.toml` says
  otherwise; an hour to 30 days) and permits nothing afterwards, so a record
  nobody ended does not keep its claims. At most 1024 records; ended ones are
  dropped after 30 days.
- `POST /v1/migrations/{id}/retire` (source) destroys the copy a completed
  move left: only if the agent reads `lock: migrate` in the config now, the
  guest is stopped, no task of it runs on the node, and the config's digest
  (PVE's own: SHA-1 of the file) is the one the caller presents, so nothing
  that changed since the caller verified the move is removed. A VM is
  destroyed with `qm destroy --skiplock`; a container is unlocked (only if the
  lock is still `migrate`) and destroyed, and locked again if the destroy
  fails. Neither purges the guest from backup jobs or frees volumes its config
  does not name: that is what PVE's own `delete` does after a migration
  (`LXC/Migrate.pm` 543-551).
- `POST /v1/migrations/{id}/release` (target) answers with the proof, once
  the agent itself finds that no copy of the guest can run on its host: there
  is none; or there is an unfinished arrival, locked as Proxmox leaves one,
  with no guest running in it (only root starts a locked guest); or the guest
  that arrived is stopped, and the agent then locks it `migrate` itself, so
  that no token can start it again (`qm unlock`/`pct unlock` is root's).
  Proxmox sets a lock without asking whether the guest runs, so the agent
  looks again once the lock is on: a start that got in between shows then as
  a running guest or a task, the agent takes its lock off again and gives no
  proof. A
  running guest, a guest with a task, one of the other kind, one locked by
  anything else, and an arrived guest whose config is no longer the one the
  agent saw arrive are refused. Nothing is attached to a copy that was given
  up this way.
- `POST /v1/migrations/{id}/restore` (source) makes the copy the guest again:
  clears `lock: migrate`, puts back the mounts `detach` took off, and starts
  it when asked. **Only with the proof** whose hash the source was announced
  with: two running copies of a guest are two writers on its shared mounts,
  and only the target's host knows whether a copy runs there. A source
  announced without a hash (the target has no agent) is not restored by the
  agent at all. A guest locked by anything else, or one that is locked and
  has a running process, is not touched. A restore that is done ends the
  record, so the same proof restores nothing a second time.
- `POST /v1/migrations/{id}/remove-arrival` (target) removes what a stopped
  migration left: a config locked `migrate` (a VM) or `create` (a container),
  stopped or, for a VM, with only the QEMU process that waits for the guest
  (`qmpstatus: inmigrate`), which is ended first; then the volumes of that
  VMID still on the announced storages, which a container's unfinished config
  does not name. A running guest, an unlocked one, a guest of the other kind,
  and a guest with a task running are refused (the last with 409, so the
  caller may ask again). **A guest that has arrived is never removed as
  unfinished**: once the agent has seen the VMID's guest unlocked with no task
  of it running (it looks on every call for the move and every 20 s on its
  own) the record says so, and
  neither a lock the guest carries later nor volumes of its VMID are the
  move's any more. Proxmox's own later migration of that guest to a third host
  leaves it stopped and locked `migrate`, exactly as an unfinished arrival
  looks, and a repeated `remove-arrival` must not destroy that copy. The one
  exception is the copy the agent locked itself in `release`, and only while
  its config is still the one that arrived (compared without the lock, the
  comments and the move's own mount lines).
- `POST /v1/migrations/{id}/detach` (source) and `.../attach` (target) carry a
  container's shared bind mounts across: off the stopped, unlocked container
  before the move (exactly the `mpN` lines the record holds; a config that
  shows any other bind is refused), and onto the arrived container, stopped
  and unlocked, before it starts. Both read the config back afterwards.
  `attach` adds nothing to a privileged container, or to one with an
  `lxc.idmap` of its own: root in such a container is root on the directory.
  (`unprivileged` cannot be changed after creation: `LXC/Config.pm`, "unable
  to modify read-only option".)
- `DELETE /v1/migrations/{id}` ends the record; nothing more is done under it.
- `POST /v1/mounts/check` is read-only: whether this agent would add the given
  mount lines to a container (the preflight asks the target's agent).

**How the agent knows a call is Concord's own move** is that record: its own
observation of the host, made before the move, which no later call can supply.
A source copy is retired or restored only for a guest the agent saw unlocked
when the move was announced and reads locked `migrate` now; a copy is removed
from a target only where the agent saw the VMID free and the storages empty of
it, so whatever holds the VMID now arrived since. A signature from the server
was considered and adds nothing: the bearer token already says the caller is
the server, and the agent holds no other key to check one against. What the
record does not defend against is a caller that holds the token and announces
a move it then does not make; such a caller could, for example, announce a
move of a stopped guest to a host where its VMID is free, take the proof
from that host's agent, and have the guest started through `restore`. The
token is the trust boundary, as it is for the bind snapshots. What the proof
and the arrival mark do defend against is the server's own repetition or
mistake: a `restore` or `remove-arrival` sent again later, when the world is
no longer as the move left it. Two gaps remain and are bounded by the
record's lifetime: an arrival the agent never saw unlocked (Proxmox would
have to move the guest on within the 20 s between two looks), and a restore
that failed half way, whose record stays open for the retry.

**The one path a caller supplies.** The mount lines a target adds come from
the caller, because they are in the config of a guest on another host and
there is no channel between two hosts that root on one vouches for (Proxmox
applies the migrated config as the migration token, which may not set a bind
mount; any config key that token may set, anyone holding its privileges may
set too). The caller's text is therefore not what makes a directory one the
agent hands to a container; **the agent's own look at its host is.** A line
is taken, when the move is announced and again before it is added, only if:

- its source passes every check a bind source passes above (absolute,
  canonical, no symlink on the way, an existing directory, outside the system
  trees and the agent's store), never a device; and
- the agent finds that directory **on a network filesystem**: the mount that
  covers it in `/proc/self/mountinfo` is `nfs`, `nfs4`, `cifs`, `smb3`,
  `ceph`, or one of the FUSE network clients `fuse.sshfs`, `fuse.glusterfs`,
  `fuse.ceph-fuse`, `fuse.rclone`, `fuse.s3fs`, and `statfs` on the directory
  agrees (so a mount hidden under a later one does not answer). Other FUSE
  filesystems are local (`fuse.lxcfs`, Proxmox's own `/etc/pve`) and do not
  count. **Or** the directory is under a root named in `shared_roots` in the
  agent's own `agent.toml`, which is empty by default and which the agent
  reads only from a file that root owns and nobody else may write; and
- the directory is **no part of a Proxmox storage**, which holds other
  guests' disks and backups wherever it is mounted (a `dir` storage on a
  CIFS mount at `/mnt/nasdump` is as much one as `/mnt/pve/nas`). The agent
  reads `/etc/pve/storage.cfg` itself and takes every section's `path`,
  `mountpoint` (a ZFS pool's; `/<pool>` without one) and `is_mountpoint`
  path, whatever the section's type, plus `/var/lib/vz` and all of
  `/mnt/pve`, where Proxmox mounts a network storage that names no path.
  Each is compared as written and as it resolves through symlinks, and a
  mount source that is one of them, under one, or above one is refused. A
  file the agent cannot read, or a line of it that it does not understand,
  refuses every mount, and so does a storage path that does not resolve
  within 10 s (a network mount whose server is gone). The one opening is a `shared_roots` entry that
  itself lies inside a storage: it opens what is under that entry, and an
  entry above a storage opens nothing of it; and
- it is an `mpN` line with a host path, a mount path inside the container,
  `shared=1` (which Proxmox wants and which proves nothing here), and beyond
  those only `ro`, `acl`, `backup`, `replicate` (booleans) and `mountoptions`
  from Proxmox's own list (`discard`, `lazytime`, `noatime`, `nodev`,
  `noexec`, `nosuid`): properties that narrow what the container gets or mean
  nothing for a bind. `quota` and `size` belong to volumes and are refused, as
  is any other key; `lxc.*` and `devN` lines are not mount points and are
  never set.

And the line is added only to an unprivileged container (above). What
remains: whoever holds the agent's token and a Proxmox token that may create
containers on the host can have a directory of a network share the host
mounts, or of a `shared_roots` tree, bound into an unprivileged container of
their own, and read there what the share gives a user it does not know
(for CIFS, whatever `file_mode` and `uid` the mount sets for everyone). A
local directory such as `/root/.ssh`, another container's data or a Proxmox
storage's backups is not reachable this way. Storages are told apart by
path: a share that is a storage and is also mounted a second time at a path
`storage.cfg` does not name is, at that second path, a network share like
any other.

Its original job, starting the container Concord runs in (CON-23), is still to
come.

## Recovery

Recovery comes in two tiers. They are not the same problem, they do not need
the same guarantees, and conflating them is what made an earlier draft of this
document claim a single-host estate could do nothing useful.

### Tier 1 — a guest is down and should not be (any estate, including one host)

The active instance holds the full inventory and each guest's *expected* state.
When a guest's observed state disagrees with its expected state and no job holds
its lease, Concord starts it. That is the whole mechanism, and it needs no
agreement with anybody: the host is right there, observably alive, and answering
its own API. Nothing about this requires a second machine.

This is the tier that repairs the failed-backup case. `vzdump` in stop mode
powers a guest off, a job that dies mid-run never powers it back on, and Concord
notices and does. **A single-host estate gets this in full.**

### Tier 2 — a whole host goes dark (two hosts and up)

The host stops answering entirely. Its guests are restored on a surviving host
from a backup held by a PBS instance that was *not* on the dark host (see
[Backup and replication](#4-backup-and-replication-through-pbs)). This needs
somewhere to go, so it starts at two hosts.

The danger is the one every HA system has: a host that has gone *quiet* is not
necessarily a host that has *stopped*. Restarting a guest whose original is
still running puts two kernels on one disk. With two machines and nothing off
the hypervisors, there is no third vote to settle it — so Concord does not
settle it by voting. An [island appliance](APPLIANCE.md), where there is one,
adds that vote; it changes who may act, not the fencing below.

### Self-fencing is what makes tier 2 safe

Safety comes from the isolated host taking itself out, not from the survivors
out-voting it. This is the technique Proxmox's own HA stack uses, and it works
at any estate size:

- Every host's agent holds a **fence deadline**. If it cannot reach any peer for
  longer than that deadline, it stops the Concord-managed guests on its own host
  — regardless of what it believes about the rest of the estate.
- A survivor waits **longer than that deadline** before restoring anything.

By the time a restore begins, the dark host is in one of two states: genuinely
dead, or alive-but-isolated and therefore already stopped. Both are safe. The
invariant is a timing one and it is pinned in code —
`concord_core::restore_delay` is always greater than the fence deadline.

**A software timer cannot fence a wedged kernel.** A host whose kernel has hung
still has its guests on the disk and is running no timers. The completion is the
hardware watchdog: the agent pets `/dev/watchdog`
only while it can see a peer, so an isolated *or* hung host is reset by hardware
on the same deadline. This is exactly what `watchdog-mux` does for PVE HA, and
it is the difference between a fence that holds and one that holds most of the
time.

### What more hosts add

Three or more hosts do not unlock tier 2 — the fence deadline already did that.
What they add is choice and margin: more candidate targets for a restore, the
ability to lose a host and still have several places to put its guests, and a
majority that can settle disagreements the timer alone would resolve more
slowly. Two hosts is a working HA estate here, not a degraded one.

### Restore-anywhere is bounded by the last cross-host backup

A guest can only be restored from a backup that survived the host that ran it.
The data lost when a host dies is everything written since that guest's last
backup **to a PBS on a different host** — a backup that lived only on the dark
host died with it and does not count. Concord shows the current RPO per guest on
exactly that definition, rather than implying a guest is protected because a
backup of it exists somewhere.

Restoring from a backup is slower than booting a warm replica, and the
difference is honest to state. QEMU guests use PBS **live restore**: the guest
boots immediately and its data streams in behind it, so recovery time is close
to a cold boot. LXC guests have no live restore; they come back once the full
restore completes, so their recovery time scales with their size. Concord
reports expected recovery time per guest alongside RPO.

### Membership changes

Hosts get added, and the dormant set has to grow without an operator rebuilding
anything. A new host's agent registers, its container comes up dormant, and it
begins receiving the live state sync; it becomes a restore candidate once its
storage capability probe passes and it can reach a PBS holding the backups
it would restore from. Removing a host is the
reverse, and is explicit — a host that is merely dark is a failure, not a
departure.

## Storage detection

What backs guest storage is a **per-host probed capability**, not a configured
one. The agent probes and reports; the active instance plans against what is
actually there.

Since backup and restore moved onto PBS (§4), the filesystem no longer decides
*how* data crosses hosts — PBS reads through QEMU dirty bitmaps for VMs and at
file level for containers, independent of the filesystem underneath. The probe
still matters for two things: whether a host's storage is healthy enough to be a
restore target, and where a PBS datastore may safely live.

### bcachefs has no send/recv, and that no longer matters

bcachefs snapshots are cheap and consistent but it has no `send`/`receive`.
When replication was going to be built on the filesystem, that was the central
constraint. With PBS doing the transfer above the filesystem, it is not a
constraint at all — which is one of the stronger arguments for PBS on an estate
that uses bcachefs.

### An out-of-tree storage module is a health check

Where guest storage needs a module that is not in the kernel (the `bcachefs` DKMS
module, for example, since bcachefs was dropped from mainline), a kernel update
whose DKMS build fails leaves a host that boots fine and has no storage.

Concord treats "the storage module resolves for the *running* kernel" as a
first-class host health signal, checked by the agent, because two decisions
depend on it:

- A host failing that check is **excluded as a migration or restore target**
  before it can be chosen, rather than being discovered mid-migration.
- A host failing it while holding guests is a **degraded host**, reported as
  such — this is exactly the "restore on any available machine" trigger, and
  "available" has to mean storage works, not just that the host answers.

Such a check belongs before staging a boot too; Concord makes it continuously.

## Subsystems

### 1. Inventory

Polls each host's `/api2/json/nodes/{node}/qemu` and `/lxc`, plus per-guest
config, status, and the agent's host capability report. The result is one full
picture of the estate — every host and every guest — held by the active instance
and streamed live to the dormant ones, so a promotion is instant and loses
nothing.

Everything else reads inventory, never the API directly, so a decision is always
made against one coherent snapshot rather than a half-refreshed estate.

**Configs PVE refuses.** pve-container 6.1.14 refuses the whole `/config` of a
container that sets `env` to a token without `VM.Config.Options`, which is a write
privilege Concord's read-only token will not be given (`delete_read_restricted_options`,
`PVE/LXC.pm:1655-1676`). Every OCI container is one. For these the poller asks the
host's own agent, once per guest per cycle, after the host has been read, at most four
at a time and six seconds in all, out of what is left of the host's poll deadline (what
is not read in time stays unknown until the next cycle; a host that answered is never
reported dead for it).
The agent reads `/etc/pve/lxc/{vmid}.conf` on the host (`PVE::AbstractConfig::config_file`,
`AbstractConfig.pm:43-47`, with `LXC/Config.pm:64`), as PVE parses it (`parse_pct_config`,
`LXC/Config.pm:1128-1224`; `lxc.environment.runtime` lines are what the API calls
`env`, `:1184-1189`) and merges it as PVE's own `GET .../config` does for every other
container (`load_current_config` without `current`, `AbstractConfig.pm:230-253`,
from `API2/LXC/Config.pm:94`): each value of the `[pve:pending]` section replaces the
main one, then each key of its `delete:` line (`,` `;` or blanks between keys, a
leading `!` dropped, `AbstractConfig.pm:75-92`) is removed unless its value reads as
false, and snapshot sections are left out. A change waiting on a running container, a
bind mount or a device among them (`LXC/Config.pm:1748-1758`), therefore counts before the restart that applies
it, as it does for every other container. Two points depart from the GET, both toward
more ties: pending raw `lxc.*` settings, which the GET leaves out but the next start
installs (`LXC/Config.pm:1885`), are named; and a pending section PVE's parser would
not take line by line (a line it skips, a delete entry that is not a key, a second
pending header) makes the guest Unknown, with `(unrecognised)`. It then answers
with exactly what the
inventory already shows every API user for any container: the keys on the allowlist
(`concord_core::guest_config`, shared with the inventory), the names of the keys it
withheld, and the names of the raw `lxc.*` settings. **`env`, `lxc.environment*`
values, `hookscript`, `entrypoint`, the description and every key off the allowlist
are never sent, by value or in an error or a log.** The server runs the answer
through the same filter again, so an agent can neither widen what is shown nor
hide a tie behind an unknown name. The guest then has `config`, and
`config_from_agent` says where it came from (`config_restricted` stays true: PVE did
refuse it); placement's reasons and rules say so too ("config read by the host
agent"). With no agent for the host, an agent that does not answer within three
seconds, or one that predates the route, the guest stays Unknown, as it was.

A failed read (no answer, a 5xx) does not drop what the last good one said, for up to
five minutes; an answer that the host has no such guest does, and so does a host's
guest list on which the vmid is gone or names another guest: another kind, another
name, or an uptime lower than before (PVE's list has no creation time, `PVE::LXC::vmstatus`,
`LXC.pm:261-415`, so a stopped or restarted guest is treated as new too; a guest
destroyed and recreated stopped under the same name between two polls is not told
apart). A failure keeps the agent from being asked again for a minute (the whole host's
agent for an error that is not about the guest, the one guest otherwise), so a dark
agent costs one timeout a minute and a hiccup does not flap a guest's ties. At most
512 configs are held.

**Where each host's agent is.** One lookup (`AgentDirectory`, `crates/concord-server/src/agents.rs`)
serves the pressure sampler, the migration preflight and the config reads above: the
agent in `[hosts.updates]`, or else the one the host enrolled with (read from the
state store at each lookup, so an enrolment made or removed while the server runs is
used at once). The file wins over an enrolment, as it does for OCI updates. OCI
updates themselves keep their own updater (it carries the same agent, with a timeout
long enough for a bind copy) and do not go through the lookup.

### 2. Expected state and reconciliation

Each guest carries an *expected* power state, separate from its observed one.
The reconciler acts on the difference. This is what repairs the failed-backup
case: `vzdump` in stop mode powers a guest off, and a job that dies mid-run
never powers it back on. Concord sees `expected=running, observed=stopped, no
job holds a lease` and starts it.

A guest an operator stopped deliberately must not be restarted, so a manual
stop through Concord's own UI *changes* the expected state. A stop performed
outside Concord is ambiguous, and the reconciler treats an unexplained
transition as a report, not an action, until an operator resolves it.

### 3. Migration

`qm remote-migrate` and `pct remote-migrate` are PVE's supported path for
moving a guest between *unrelated* installations, over an API token and a
fingerprint. Concord orchestrates that call; it does not implement migration.

Preconditions checked before a migration is offered: the target's storage
capability probe passes, the target storage exists and has room, bridges named
in the guest's netdevs exist there, no passthrough PCI/USB device is attached,
and the guest is not already held by a lease. Failing any of these raises
`NotSupported` with the reason.

#### The migration engine (CON-12)

`concord-migrate`'s `Engine` runs one move from start to settled. This
release has the engine and its restart recovery; the API, `concordctl` and
console that start and cancel moves come next, and until they do nothing in a
running Concord starts one.

**The journal.** Two tables in `concord.db`: `migration` (one row per move:
guest, source, target, mode, whether it was running, state, the source task's
UPID, the address used, the storage and bridge maps, outcome, reason, what
became of the source copy, a cancel flag, who asked) and `migration_step` (its
history, capped at 500 rows a move; the newest 2000 moves are kept). A guest
has at most one move in flight (a unique index, not a check). **Every state is
journaled before the PVE call it describes**, so after a crash the journal
says what may have been sent, never less. The target token's secret is in no
row: the journaled parameters leave `target-endpoint` out and record its host,
port and fingerprint instead.

**The flow.**

1. `created`: the row, then the guest's lease (purpose `migration`, job id =
   the move's id, so a restart renews it instead of contending with itself).
   A guest held by anything else refuses the move.
2. `preflight`: the same report the operator sees (CON-11), run again now. Any
   failing check ends the move `refused` with that check's text. A running
   guest that could only move offline is refused ("shut it down first"); the
   engine never stops a guest to move it, except a container, whose only mode
   is restart.
3. `preparing`: journaled with the mode, whether the guest ran, the maps and
   the shared mounts, so a restart knows what to undo. The move is announced
   to the target's host agent and then the source's (see "what only root can
   do for a migration" above): the target's answer carries the hash of its
   proof, which the source's agent is given and will later demand the proof
   for, and the source's agent is told the shared mounts so that it can hold
   them against the container's config as it reads it. An agent that looked and refuses (the VMID is
   taken, the storage holds stray volumes of it, the guest is locked) ends the
   move `refused`; a host with no agent, or one that cannot be reached, does
   not stop a move that needs nothing from it, and the journal says so.

   **A container with shared bind mounts** needs both agents, and is moved
   differently, because Proxmox's target would refuse the mounts and its
   restart mode would start the container before they are back
   (`LXC/Migrate.pm` final_cleanup, 519-560). The source agent's reading of the
   mounts must equal the preflight's. Then, if it runs, the container is shut
   down with the source's migration token (`POST .../status/shutdown`,
   `VM.PowerMgmt`; Proxmox's default 60 s, no forced stop), and the source's
   agent takes the mounts off. A failure of either ends the move with the
   container put back as it was (mounts, and started again) by the agent; so
   does a cancel or a lost lease at this point.
4. `starting`: the address (CON-10's ranking, restricted to IPv4 or a DNS
   name, because PVE builds the URL without bracketing an IPv6 literal), the
   maps and the parameters are journaled; then `remote_migrate` is sent once,
   always with the target's certificate fingerprint and never with `delete`
   (and, for a container with shared mounts, without `restart`: it is stopped
   by then). A lease that was broken or taken while the move was prepared
   refuses it here, before anything is sent.

   Only a definite no ends the move at this point: a 4xx from Proxmox (a
   parameter, a permission). A timeout, a dropped connection or a 5xx says
   nothing, because **Proxmox forks the migration task only after the target
   has answered its `/cluster/status`**, and it waits for that through a
   client that gives up after 60 s without a byte, on the connect and again
   on the answer (`API2/Qemu.pm` 5920 and 5941, `API2/LXC.pm` 1470 and 1491,
   `APIClient/LWP.pm` 426); `pveproxy` itself stops waiting for the daemon
   after 30 s and answers 596 (`APIServer/AnyEvent.pm` 860). A request that
   Concord gave up on can therefore become a task a minute or two later. So
   after any such answer the engine keeps the lease and reads the source's
   task list every 2 s for 150 s (`Tuning::start_wait`, set in code, longer
   than Proxmox's two waits together) before it concludes that nothing was
   started; a task that shows is adopted and followed. The request is never
   sent again. A cancel asked for during that wait, with no task ever found,
   ends the move `cancelled`.
5. `transferring`: the UPID is journaled and the source task followed: polled
   every 2 s, its log read for progress, a stall (no new log line for 2
   minutes) journaled once. PVE being unreachable is waited out; the task does
   not need Concord. A lease that is lost while the task runs (broken by the
   operator, or taken by another holder) stops the task exactly as a cancel
   does, and the reason says so.
6. `attaching`, only for a container with shared mounts: the target's agent
   adds the mounts to the arrived, stopped container (asked again for up to
   60 s while it answers that the container is still locked or busy), the
   engine reads the config back through the API, and only then starts the
   container if it ran (`POST .../status/start` with the target's token). A
   mount that cannot be added, or a container that will not start with it, is
   rolled back.
7. `verifying`: on the target, through the migration token: the guest exists,
   is not locked, is in the run state it was moved in (`running` for a live
   move and a container, `stopped` for an offline one), every disk is on the
   storage the map sent it to, is listed there and is no smaller, every NIC
   is present; and the source's copy is not running. Config keys that differ
   are recorded as notes, not failures: PVE rewrites several on arrival.
8. Outcome, then the lease is released. The agents are told the move is over
   (`DELETE`), except the source's after `completed`, whose record is what
   later permits retiring or restoring the copy, and both after
   `needs_attention`.

**Outcomes.** `completed`; `refused` (nothing was sent); `failed` (PVE's task
failed and both sides were checked: the guest is on the source as before and
nothing of it is on the target); `cancelled`; `rolled_back`;
`needs_attention` (the engine could not show that both sides are as they
should be, and says exactly what it found). The lease is released with every
outcome, `needs_attention` too: what holds a guest whose two copies are in
doubt is the next preflight, which refuses a locked guest and a target VMID
that is taken.

**The source copy.** PVE leaves the moved guest on the source, stopped, with
`lock: migrate`, and only `root@pam` can remove a locked guest. The engine
records `source_copy = locked-migrate` on a completed move. **Retiring it**
(`Engine::retire`, `Moves::retire`) is a separate, later act and looks again
first: the journal says `completed` with the copy still recorded; the source's
copy is stopped and locked `migrate`; the guest exists on the target, is not
locked, and is shown to be the same guest (a VM's `smbios1` UUID, a
container's hostname); the guest's lease is taken. The digest of the source
copy's config is read through the API and handed to the source's agent, which
destroys the copy only if the config it reads has that digest. The VMID must
then be free on the source before the journal says `source_copy = retired`.
**A copy on a host the operator pinned the guest to, or prefers for it, is
never retired** (owner ruling 2026-11-30): it is what lets the guest return.
Without an agent on the source nothing is removed and the answer says that
only root there can. Nothing retires a copy by itself yet: the grace period
and the call that starts it come with the API and `concordctl` for moves.

**Cancel** sets the journal's flag; the follower sees it, journals
`cancelling` and stops the source task (`DELETE /nodes/{node}/tasks/{upid}`,
which PVE allows the token that started the task). The task is looked at
before the stop is sent, and a task that had already failed by itself, or
that failed without a stop ever being accepted, is settled as a failure, not
as a cancel. PVE's own cleanup then
runs: it unlocks the source and, for a container in restart mode, starts it
on the source again. The engine waits for the task to end and then checks
both sides exactly as for a failure (see below for what a stop can leave on
the target). A cancel
that arrives after the handover does not undo a move: the task has ended, and
the move is verified and completed. A cancel before anything was sent ends the
move `cancelled` without a PVE call (a container already prepared for the
move is put back first).

**After a failed or cancelled task** the engine reads both sides, for up to
two minutes, and settles: guest on the source, unlocked, in its former run
state, and no guest of that VMID on the target → `failed`/`cancelled`. A
guest that had in fact gone over before the task failed is verified like any
arrival. Anything else is `needs_attention`. Two things Proxmox does not put
right are the host agents':

- **A task that is stopped takes its tunnel down with it**, so Proxmox
  restores the source but cannot tell the target to clean up (seen on PVE 9.2
  for both kinds; the target's task ends `mtunnel exited unexpectedly`). The
  target keeps the unfinished copy, locked: for a container a bare config
  locked `create` and part of a volume, for a VM moved live its config locked
  `migrate` and the QEMU process that was waiting for the guest. Once the
  source is seen unlocked (the guest did not go over) and the target's copy
  locked, the engine asks the target's agent to remove it (`remove-arrival`),
  again every 2 s while the agent answers that a task of the guest still
  runs, and reads both sides again afterwards. **A cancel mid-transfer then
  ends `cancelled`, with nothing left on the target** (owner ruling
  2026-12-14); a failed task that left such a copy ends `failed`. Without an
  agent on the target, or when it refuses, the move ends `needs_attention`
  with the agent's reason and the root command that removes the copy. Nothing
  is asked of the target's agent while the source is still locked.
- **A guest that should be running and is not, or a container whose shared
  mounts are off**, on a source that is otherwise as it was: the source's
  agent puts the mounts back and starts it (`restore`), and the engine checks
  the result through the API before it calls the move `failed` or
  `cancelled`. Like every restore it is done only with the target agent's
  proof that no copy can run there (`release`, asked first), so it takes both
  agents. If that cannot be done the move ends `needs_attention` and names
  the mount lines.

**Rollback** is for a move whose task succeeded and whose arrival is
*positively and finally* wrong: a disk missing, on the wrong storage, smaller
or not listed by its storage, a NIC missing, no guest on the target at all,
the source's copy running as well, or a container's shared mounts that could
not be added. Two things are not reasons to roll
back, and end `needs_attention` with everything left as it is: a target that
cannot be read, and an arrival that is still locked or not yet in its run
state when the 60 s wait is over, because that may be a move about to come
right and undoing it would take a working guest down.

The order is fixed: stop the copy on the target; have the target's agent
give it up (`release`: the agent sees it stopped, locks it `migrate` and
hands out its proof); restore the source copy with that proof (the source's
agent: unlock, mounts back, start if it ran; the engine then reads the source
through the API and believes only that); and only then have the target's
agent destroy the copy it locked, and only if its config shows it to be this
guest. **Nothing is stopped unless the source's copy can be made the guest
again**, and that takes both agents: where Concord reaches no agent on the
source or none on the target, a failed verification of a guest whose source
copy is locked (every completed transfer) changes nothing on either host and
ends `needs_attention`, with the copy that arrived left running and the
reason naming what failed and how to go back by hand. If the target's agent
does not give the copy up, that copy is started again, unless the source's
copy turns out to be running after all (two running copies would be worse).
If it did give it up and the restore then fails, **both copies stay stopped
and locked**: the engine does not unlock either by itself, because a restore
that failed half way may yet have started the source, and the reason says
which root command brings back which copy and never to run both. The move
ends `needs_attention` in each of these cases and says which copy runs. The
engine never destroys the copy that arrived while the source's is still
locked.

**Restart.** A Concord that dies mid-move takes nothing with it: the PVE task
runs on. At start, before any new move is accepted, every move still in flight
is resumed from its journal state:

- `created`, `preflight`: nothing was sent; the move ends `failed`
  ("interrupted before it started").
- `preparing`: nothing was sent either, but a container with shared mounts may
  be shut down with its mounts off: the source's agent restores it (an agent
  that holds no record of the move changed nothing for it), the engine checks
  that the container is as it was, and the move ends `failed`.
- `starting`: the call may or may not have reached PVE. The source's task list
  is searched for a migration task of that guest, started by this token since
  the journal entry (less 2 minutes of clock skew) and not the UPID of any
  other journaled move. Found: it is adopted and followed. Not found: the
  list is read again every 2 s for 150 s after the restart, as after a lost
  answer (step 3: the request may have gone out just before the crash and the
  task not been forked yet), with the lease held; then both sides are
  checked, and an untouched guest ends the move `failed`. **The call is never
  sent a second time.**
- `transferring`, `cancelling`: the journaled UPID is followed again (a cancel
  asked before the crash is still honoured: the flag is in the journal).
- `attaching`, `verifying`, `rolling_back`: that step is run again; each looks
  before it acts (a mount that is already there is not added twice, a
  container that already runs is not started).

The previous run's `migration` lease is taken over by the resumed move, and a
`migration` lease with no move in flight is released. Recovery waits for the
inventory to name both hosts (retrying every 10 s for a day) before it gives a
move up as `needs_attention`.

#### Guest leases (CON-16)

A lease says "this guest is held, by this job, for this purpose, until then".
One row per guest in `concord.db` (`lease`: host, VMID, holder, purpose,
acquired, expires, term). The purposes are `oci-update`, `migration`,
`balance` and `backup`; the column is free text, so another needs no migration.

**Scope: one Concord instance.** Each instance keeps its own `concord.db`, so
two instances never see each other's leases; they protect a guest from the
other subsystems and from the restarts of the one instance that holds them.
Interlocking instances is CON-17's (shared state); until then two Concords
managing one host are not kept apart by this.

- **Holder** is the Concord instance's id (kept in `instance-id` in the state
  directory) and the job id. **Acquiring** is one transaction: a live lease of
  another holder refuses the ask and says who, for what and until when; an
  expired one is taken over. Asking again as the holder renews.
- **Keeping it:** the job's `LeaseGuard` renews every third of the TTL (10
  minutes by default) and releases when dropped. A renewal that finds the lease
  gone (broken, or taken after an outage) makes `is_held()` false and logs an
  error; the work is not stopped, and nothing reads `is_held()` yet.
- **Across an update's whole life:** an OCI update leaves a journal (verified
  and awaiting commit or rollback, or interrupted and needing recover) that can
  stay for hours. The guest keeps its `oci-update` lease for as long as the
  journal exists, not just while a job runs: the job hands the guard to the
  server at its end if the journal is still there, and the next job on the
  guest (commit, rollback, recover) takes it over. A journal removed by hand
  outside Concord leaves the hold until an operator breaks the lease (which
  releases it once the journal is gone), the next job on the guest, or the
  next restart.
- **Restart:** a Concord that crashes releases nothing, and its leases run out.
  At the next start the instance does not release what its previous run left
  blindly: once the inventory has named the host of each journal (a journal
  is named by its PVE node, a lease by its host), it takes over the lease of
  every guest with a journal (a guest with a journal and no lease gets one) and
  releases the others, logging each. A journal's host is the one whose node, or
  whose guest's node, it names, as when the journal was written. A journal
  whose host has not reported (it is down at the restart, say) is retried with
  each snapshot, without end, and the previous run's lease of that VMID is kept
  renewed meanwhile; so is a guest whose lease could not be written.
- **Fast path:** the OCI runner's in-memory per-guest map stays, and answers
  first. The lease adds what memory cannot: other subsystems in this instance
  and restarts. Jobs that only read (`check`) take no lease.
- **Term** is a counter for fencing once instances elect an active one
  (CON-17). It is stored with every grant and a grant never moves a guest's
  term backwards. Releasing or breaking a lease keeps the guest's row with no
  holder (it is not listed), so the highest term outlives the lease; the table
  holds at most one row per guest ever leased. Nothing else reads the term yet.
- **Surfaces:** `GET /api/v1/leases` (all, read-only users too), `DELETE
  /api/v1/leases/{host}/{vmid}` (admin, audited) for a lease whose job is
  gone, `concordctl lease list`, `lease` in the OCI guest view, and a line on
  the console's guest page. A lease this instance's own work still holds (a
  running job, or an update whose journal still exists) is refused with 409
  `busy`, because breaking it would only unprotect that work; the console
  disables the button and says why. Breaking any other lease does not stop a
  job that is somehow still running; the console says so when it asks to
  confirm.
- **Balancing** (not built yet) is to do nothing with a guest that holds a live
  lease, whatever its purpose.

### 4. Backup and replication through PBS

Proxmox Backup Server is the backbone for every guest's data: incremental backup
driven by QEMU dirty bitmaps, chunk-level deduplication, verification, pruning,
and chunk-incremental sync between PBS instances. Concord orchestrates PBS; it
does not reimplement any of it.

#### No extra bare metal

PBS runs **as a guest on the PVE hosts Concord manages** — never on a dedicated
machine. That creates the one hazard this section exists to handle: a PBS
running on a host it protects can die with that host and take the backups with
it. So Concord enforces a single placement rule:

> **A guest's backups never exist only on the host that runs it.**

Every guest backs up to a PBS on a *different* host, and PBS instances sync to
each other, so every backup exists on at least two hosts. What that means at each
estate size:

| Hosts | PBS instances | Host-loss coverage |
| --- | --- | --- |
| 1 | 1 | none possible — backups protect against bad updates and corruption, not host loss |
| 2+ | 1 | every host is covered **except the PBS host's own guests**, reported as unprotected |
| 2+ | 2+ | every guest covered; backups cross hosts and are synced between PBS instances |

Two PBS instances is the recommended shape from two hosts up. One is a
supported, honestly reported partial state, not a silent gap.

#### Running PBS as a guest correctly

- **Datastore on host storage, not inside a guest disk.** The datastore is bind-
  mounted from host storage into the PBS guest, so chunks are not written
  through a second copy-on-write layer on top of a copy-on-write filesystem.
- **PBS is infrastructure, not a workload.** A PBS guest is never backed up into
  itself, is started before the guests that depend on it, and is excluded from
  placement moves that would break the cross-host rule.
- **Losing a PBS host is its own recovery case.** Because every backup was synced
  to another PBS, nothing is lost; Concord re-establishes a second PBS on a
  surviving host so coverage returns to two copies. It fences first — a PBS
  host that has only gone quiet must not be duplicated while it may still write.

#### Arbitrary data

Archives outside PBS, templates, ISOs, and arbitrary operator data go through
**Syncthing**, driven by its REST API. That is what Syncthing is correct for, and
it keeps that job. Guest disks never go through it.

#### Cadence adapts to the guest, not to a schedule

One hour is the **maximum** interval, not the interval. Every guest is backed
up at least hourly; a guest that can afford to go more often, does.

Affordability is measured, not guessed. A PBS backup of a running VM reads
through its dirty bitmap, and every backup reports how much data actually
changed — so the cost of the *next* backup is known from the last one, for free.
Concord uses that number to place each guest on its own cadence:

- A **heavy-IO guest** produces a large delta each cycle. Backing it up more
  often would cost real bandwidth and IO for a modest RPO gain, so it stays at
  the hourly ceiling.
- A **quiet guest** produces almost nothing. Ten minutes of its delta is cheaper
  than one minute of the busy one's, so its interval is shortened and its RPO
  improves at no meaningful cost.

The estate holds a single backup budget, and cadence is allocated out of it
— so tightening a quiet guest never starves a busy one, and adding guests
degrades intervals gracefully instead of oversubscribing the link. A floor on
the interval stops a nearly-idle guest from backing up continuously, and the
resulting per-guest RPO is displayed, because a number the operator can see is
worth more than a policy they have to infer.

#### The budget is two controls, not one

Network and disk want different kinds of limit, and giving both the same
treatment is a common way to build something that either crawls or starves the
guests.

- **Network — a hard rate cap.** Predictable, easy to reason about, and the
  thing an operator actually wants to bound. The default is a fraction of the
  narrowest link on the backup and sync path, applied to PVE backup jobs and
  PBS sync jobs alike: **half of a 1GbE link (~50 MB/s)**,
  and **a quarter of 10GbE (~300 MB/s)**, floored at 30 MB/s. The fraction
  shrinks as the link grows because on a fast link the disks, not the wire,
  become the constraint — and because a 10GbE link is usually carrying guest
  traffic worth protecting.
- **Disk — a priority, not a cap.** Backup and PBS IO run at a low cgroup v2
  `io.weight`, so it consumes whatever the guests are not using and yields the
  instant they want it back. A fixed IO ceiling is the wrong instrument here:
  the correct number changes minute to minute with guest load, so any constant
  is either too low when the estate is idle or too high when it is not. A weight
  is self-correcting by construction.

#### Self-tuning is deferred, but its inputs are not

The intent is that Concord sets these itself — it can see the storage type from
the capability probe, the negotiated link speed from the agent, and the real
throughput it achieved on every cycle it has ever run. A heuristic is the right
end state and a poor thing to guess at early, so **the auto-tuner is deferred
until there is a fully functional beta** to measure against.

What is *not* deferred is the measurement. Link speed, device throughput,
achieved transfer rate, and per-backup delta size are recorded from the first
backup onward, so that when the heuristic is written it starts with a
history of the estate rather than with a blank slate and a fresh guess. Until
then the defaults above stand, and they are adjustable.

### 5. Placement

Sustained pressure on a host (CPU, memory, or IO, over a window, not an
instant) selects the guest whose migration relieves the most pressure for the
least transfer, and proposes it. Policy decides whether a proposal executes
automatically or waits for a human. A host failing its capability probe is
never a candidate.

#### Pinning and guest profiles

Where a guest may run is a small set of rules per guest, read by one
evaluator (the `concord-placement` crate), so preflight, proposals, drains and
recovery cannot disagree.

Rules are of three kinds, each from the operator (`user`) or from a detector
(`auto`): `prefer` (an ordered host list; soft, it ranks hosts and forbids
none), `hard` (exactly one host) and `anti` (a group name; members are kept on
different hosts). A user's `hard` rule may carry `recovery_override`. Rules
are kept in the state store (`placement_rule`), keyed by the host the guest
is on and its VMID. A `PUT` replaces the operator's rules for a guest as a
set; the detectors' rules are never taken from a request.

**Editing is optimistic.** `GET` returns `rules_version`; the `PUT` must quote
it and is answered 409 if the rules changed since (a write, a move, or an
orphaning each bump it, and it never goes back). `concordctl` re-reads and
retries once; the console reloads and says the rules were changed by someone
else. A rule that a `PUT` leaves unchanged (same kind, hosts, group, reason and
override) keeps its `created_by` / `created_at`; only new and changed rules take
the editor's stamp.

**Rules follow the guest.** The (host, VMID) a rule is filed under is where
the guest runs, so when a migration moves it the rules must move too:
**the migration engine calls `Store::move_placement(from_host, vmid, to_host,
to_vmid)` once the arrival is verified, before it journals the move
`completed`** (a move that fails, is cancelled or is rolled back moves no
rule; if the call fails the move is completed all the same and its reason
says the rules are still filed under the source). It re-keys the operator's rules in one transaction with an audit
event (refusing a target that has rules of its own); the detectors' rules stay
and are derived again from the target's own config. Anything that asks about
the guest afterwards asks at its new key and still finds its pins, its
anti-affinity group and the §7.1 guard: a guest pinned to A and forced to B
reads `may_remove_copy(rules at B, A) == false`, so the stopped copy on A is
kept. Anti-affinity members are (host, VMID) pairs, never a bare VMID: standalone
hosts number their guests from the same start.

**Orphans.** Who a guest is: its creation time where PVE shows one (QEMU's
`meta: ctime=`, verified in `PVE::QemuServer::MetaInfo`; containers have none),
else when Concord first saw it. Rules are filed with that identity. When a host
that answered stops listing the guest, or another guest appears under the same
key, its rules become *orphaned*: kept apart, applying to nothing, listed by
`GET /api/v1/placement/orphans` (and `concordctl pin orphans`, and the Guests
page of the console) and removed only when an admin discards them. A new guest
that reuses a VMID never inherits them. Only a QEMU guest with a matching
creation time that comes back takes its rules back; a container that vanished
and returned is a new guest. A host that is down says nothing about its guests.
A QEMU guest whose config is visible and has no `meta` is a different guest
from one stored under a creation time: PVE writes `meta` when it creates a VM
(`API2/Qemu.pm`, `new_meta_info_string`) and only root can delete it
(`qm set <vmid> --delete meta`), after which Concord treats the VM as a
different guest, like a restore of a backup made before `meta` existed, so its
rules are orphaned and the guest is known by when it was first seen. A guest
first seen without a creation time that later shows one is the same guest
only if the creation time is not later than the first sight (plus 120 s for
differing clocks); a later one is a new guest and orphans the rules. A
withheld config shows no creation time and proves nothing, so it changes no
identity.

Limits, each of which hands the old guest's rules to its replacement: (1) a
container deleted and recreated under the same VMID while Concord is not
observing it, that is between two inventory cycles and for as long as Concord
is not running (a restart, an upgrade, an outage), is indistinguishable from
the original, because a container has no creation time; (2) the same holds
for a QEMU guest identified by when it was first seen (one made before PVE
wrote `meta`, or restored from a backup that has none); (3) a replacement VM
that carries the same `meta: ctime` is the same guest as far as Concord can
tell, which a remote migration preserves on purpose.

**Profile.** A guest is `Floating` (nothing ties it to a host),
`HardwareTied { reasons }` or `Unknown { reasons }`. The detectors read the guest's config as the
inventory holds it, and each tie also becomes an automatic `hard` rule for the
guest's host. Auto rules are recomputed after every inventory cycle and on
every read, and are removed in the same step that stops finding their cause;
a guest that has gone loses them, and a stale guest keeps them (no answer is
not evidence the cause is gone). The keys are PVE 9.2's own:

- QEMU: `hostpciN` (host= or mapping=), `usbN` (any but `host=spice`, which
  is a redirection device), `serialN` unless it is `socket`, `parallelN`,
  `virtiofsN` (a host directory), `rngN` whose source is `/dev/hwrng` (the
  other sources, `/dev/urandom` and `/dev/random`, are not ties), `amd-sev`
  and `intel-tdx` (a host CPU feature; present means on), and a disk (`ideN`, `sataN`, `scsiN`,
  `virtioN`, `efidisk0`, `tpmstate0`) whose backing volume is an absolute path.
- LXC: `devN`; `rootfs` or `mpN` whose volume begins with `/` (a host path or
  device, PVE's `classify_mountpoint`) without `shared=1`; raw settings
  `lxc.mount.entry`, `lxc.mount.fstab` (and the deprecated `lxc.mount`), and
  `lxc.cgroup2.devices.*` (and the deprecated `lxc.cgroup.devices.*`). The
  inventory records only the *names* of a container's raw `lxc.*` keys; their
  values are never published.
- QEMU: a drive whose `file` is the bare word `cdrom` (the host's physical
  drive, `PVE::QemuServer::Drive::get_iso_path`).

**HA and replication** (`status/current` `ha.managed`; `/cluster/replication`)
are not hardware ties: PVE refuses to migrate such a guest remotely, but a
restore from backup onto another host is not a migration. They add an automatic
`hard` rule that blocks migration (preflight and proposals deny the other
hosts) and that recovery ignores, so the guest stays `Floating` and restarts
elsewhere. The inventory keeps the last known `ha` when `status/current`
fails, so the rule does not flap.

**Unknown.** Where Concord cannot tell what ties a guest, it must not say
"floating": PVE withholds the config (the `env` 403, §7, unless the host's agent
supplies it, §1; or a first-cycle failure), or the guest carries settings whose values are unseen and that may
hide a host device: raw `lxc.net.*`, `lxc.include` and `lxc.hook.*`, and a
QEMU `args` or `hookscript` (either kind's `hookscript`). A config key that
this Concord version does not know (the inventory names it only as
`(unrecognised)`) makes the guest unknown too, because a new passthrough
family would first show up that way. So does a QEMU guest suspended to disk
(`qm suspend --todisk`): PVE writes `vmstate` (and `runningmachine`,
`runningcpu`, `running-nets-host-mtu`) into its config until it resumes, the
guest can resume only from that saved state, which may sit on this host's
storage alone, and restarting it elsewhere would be a cold boot that discards
its memory. A known hardware tie wins over an unknown. `Unknown` is **denied for automatic placement**
(proposals, balancing, drain: `allowed`, `allowed_with`); it is allowed only by
an operator-initiated preflight (`allowed_preflight`), and **the preflight must
first re-read the guest's config with the migration token** (which has the
privilege), rebuild the facts and re-run `profile`; only a guest still unknown
after that is the operator's call. On host loss `recovery` returns
`DecideFromBackup`: CON-22 must read the config out of the guest's backup, run
`profile` on it and ask again (floating then restarts at once, tied waits).
An operator's `hard` pin without `recovery_override` still blocks first.

`Unknown` stops a guest being *moved*; it says nothing against the host it already
runs on. The placement answer therefore marks that host `current` and judges it with
`allowed_here` (the rules alone, as a preflight would), so the console and
`concordctl pin show` read "running here" and not "no". The other hosts stay denied
("ties unknown (...): only an operator's preflight may move it").

**Evaluator.** `allowed(rules, profile, host)` is `Allow`, `Prefer(rank)` or
`Deny(reason)`. Any hard rule denies every other host; a tied guest with no
hard rule at all is denied everywhere (a wrong yes would start it without its
hardware); an anti rule denies a host that holds another member
(`allowed_with` takes where the other members run); a prefer list ranks the
hosts it names and a denial always wins. Proposals place only on
`preferred_hosts` in order; preflight refuses on `Deny` and warns on a host a
prefer list does not name.

**Host loss** (`recovery`). A floating guest restarts elsewhere as soon as
the loss is certain, whatever it prefers (prefer only orders the targets). A
hardware-tied guest waits for its host, and what depends on it stays down; an
override never lifts hardware. A floating guest under a user's `hard` pin on
the lost host is blocked unless `recovery_override` is set; `recovery_target`
is the evaluator for the restore's candidates, which ignores such an override,
the HA/replication rules and prefer lists but keeps hardware and anti-affinity.
A user's hard pin on another host leads `prefer_first`, so a guest that was
forced off its pinned host is restored there first.

**Source copies.** The stopped copy a migration leaves on a host the guest is
pinned to or prefers is never removed (`may_remove_copy`), so a guest forced
off its pinned host can return.

Surfaces: `GET`/`PUT /api/v1/guests/{host}/{vmid}/placement` (writes need an
admin and are audited, and recorded on the guest's history),
`GET /api/v1/placement/orphans` and `DELETE /api/v1/placement/orphans/{host}/{vmid}/{orphaned_at}`,
`concordctl pin` (`show`, `prefer`, `hard`, `anti`, `clear`, `orphans`,
`discard`), and the placement panel on the guest page.

### 5a. Pressure history (CON-35, with CON-15's persistence)

Placement (§5) needs to tell a spike from sustained pressure, so Concord keeps
what it saw. A sampler task in the server reads every host every 15 seconds
(`sampler_interval_secs`, 5 to 60) and writes to **its own database file**,
`samples.db` in the state directory, never to `concord.db`: a history that
grows, or a disk that fills under it, must not be able to fail the OCI update
journal and records. If `samples.db` cannot be opened Concord starts anyway,
without pressure history.

- `host_sample`: the host's PSI (`some`/`full`, `avg10` and `avg60`, for CPU,
  memory and I/O), memory total and available, KSM, ZFS ARC size and ceiling,
  thread count, uptime and boot id. PVE's node status has no PSI, so these come
  from the host agent's `/v1/host/report`; PVE's node status fills in memory,
  KSM and uptime when the agent cannot be asked. A host with no agent has no host
  PSI, and the reason is recorded once as an event.
- `guest_sample`: each running guest's CPU, memory, PSI and, for containers,
  disk read and write byte deltas, from PVE's own guest lists. **QEMU's list
  has no disk counters** (`diskread`/`diskwrite` exist only with `full=1`, which
  asks every running VM's QEMU for block stats over QMP: too slow to do every
  few seconds), so a VM's are absent, never zero.
- `host_event`: a `reboot` (the boot id changed, or uptime went backwards by
  more than the monotonic time since the last reading allows; one reboot is one
  event, whichever source sees it first), `agent_down` and `agent_up` on the
  edges only (never on a host with no agent), `no_agent`, and
  `samples_paused`/`samples_resumed`.

**Retention and size.** Raw samples are kept 7 days. Older ones are folded
into **one-hour** rollups (p50, p90 and max per metric) kept 30 days; events are
kept 90 days. Five-minute rollups would take several hundred MB for 30 days at
60 guests, and nothing needs that resolution once a week of raw rows is there.
The file is held to `samples_max_mb` (default 128): when it is over, the oldest
rollups go, then the oldest raw rows, and freed pages go back to the filesystem.
Retention runs every 10 minutes on its own task (never inside a sampling tick),
rolls up before it deletes, takes the store lock per three-hour slice only, and
a rerun is a no-op. A rollup bucket is written once, from all of its raw rows;
rows that turn up for it later (the clock stepped back, a restored database) are
ignored with the bucket kept, because merging fragments' percentiles would be
wrong. **The sampler stops** when the state filesystem has less than
`samples_min_free_mb` (default 100) available, records `samples_paused` on every
host and logs it, and resumes (`samples_resumed`) at a quarter above the floor.
Sizing is in DEPLOY.

**What counts as pressure.** The rules live in `concord_core::pressure` as pure
functions. Windows are fixed: 5 minutes (quick, reversible reactions) and 30
minutes (anything that moves a guest). The statistic is the p90 of PSI `some`
per resource, by nearest rank (no interpolation).

- **Sustained** is entered only when pressure lasted the whole long window:
  every one of the six 5-minute sub-windows of the last 30 minutes has its
  median (p50) above 25%, that is a majority of the slice is hot, **and**
  the window was observed (samples span at least 90% of it, and no gap,
  including at the window's edges, is longer than 2 minutes; the interval is
  therefore capped at 60 seconds). A periodic load therefore needs more than
  half duty at 5 to 30 s sampling (about 40% at 60 s, when in step with the
  ticks), and one hot sample per slice (a spike a
  tick happened to land on) counts for nothing at any interval. The shortest
  burst that can fill all six is about 25 minutes (four whole slices and half
  of each end slice); anything shorter is never sustained, however hard it hits.
- It is **left** when the 30-minute p90 is at or under 10%; between the lines
  the state holds, so a reading at the line does not flap.
- A p90 over 25% in the short window alone is a **spike**, which changes
  nothing. The short window needs 4 samples, which the 60-second cap always
  provides.
- Because "sustained" has memory, the verdict is replayed minute by minute over
  the **last six hours** of history, always, so it is the same whatever
  `?window=` was asked for.

Commitment is the sum of running guests' `maxmem` over usable RAM (RAM less the
ARC ceiling) and the sum of their vCPUs over host threads, computed from the
inventory and the latest sample when asked.

Surfaces: `GET /api/v1/hosts/{host}/pressure?window=5m|30m|24h` and
`GET /api/v1/guests/{host}/{vmid}/pressure` (series, figures for the window,
verdicts, commitment, the newest 50 events with the count of all, and notes
saying why anything is missing), `concordctl pressure host|guest`, and a
pressure section on the console's host page. All are read-only and open to
read-only users.
If `samples.db` cannot be opened, Concord runs without history and these routes
answer 503 with code `pressure_unavailable` and the reason, which `concordctl`
and the console show.

**Assumptions and limits.**
- PVE cost: three calls per host per tick (the qemu list, the lxc list, node
  status) plus the agent's. PVE forwards the QEMU list to `pvedaemon`, which
  loads every VM's config, so this is on top of the inventory poller's own two
  list calls every 10 seconds. The poller keeps neither CPU nor pressure fields,
  so its lists cannot be reused; the interval is the lever.
- PVE sends `0` for a running VM's pressure figures when it cannot read the
  cgroup. PVE reads `memhost` (`memory.current`) and the pressure figures
  (`{cpu,io,memory}.pressure`) from different files, and both are zero when the
  whole cgroup scope is missing, so a running VM with `memhost` 0 is stored with
  no pressure (absent), not zero. A host with PSI disabled (kernel `psi=0`, or
  `cgroup.pressure` off) has no `.pressure` files but a readable `memory.current`:
  its VMs report true zeros and read as quiet. Concord cannot tell that from a
  quiet VM; the host's own PSI, from the agent, is the check.
- KSM is stored as bytes saved: the agent sends `pages_sharing` times the
  kernel's page size (`sysconf`), the counter PVE's node status reports (PVE
  itself assumes 4096-byte pages). Agents older than this send only
  `pages_shared`, which is not stored: the column stays empty until PVE's node
  status fills it.
- A host's reboot with no agent is detected from PVE's uptime and the monotonic
  clock, so a step of the system clock is no reboot. Only the first reading
  after a restart of Concord falls back to wall time.

### 6. Backups

Concord owns every guest's backup schedule, driving PVE backup jobs into PBS,
and records each job's outcome — including a job that died — so the reconciler
(§2) can repair the guests a failed job left powered off. Verification and
pruning run as PBS jobs that Concord schedules and reads back; the one rule
Concord adds on top is that the last verified backup of a guest is never pruned,
whatever the policy says.

### 7. OCI guest updates

Every update starts from a point it can return to. That is a snapshot in
function, not PVE's snapshot feature, which is unavailable to any container with
a bind mount and lost when a container is destroyed. It has three parts, all
required: the **previous root volume and settings are kept**, attached to the
guest as an unused volume until the update is committed; the **update takes a
fresh backup** of the guest itself; and its **configuration bind mounts are
copied**. A guest for which any of these cannot be had is not auto-updated.

The backup comes first: it is finished, and found on its storage under the
guest's VMID, before anything is changed, and a failed backup stops the update
with nothing changed. It runs in snapshot mode, so the guest keeps running (PVE
falls back to a brief suspend where the storage cannot snapshot). The parked
root volume is the exact point the update returns to; the backup covers the loss
of that volume or its storage. It never prunes the owner's other backups, and it
is the owner's from then on: rollback, recovery and commit never delete it. It
is taken protected, so the storage's retention cannot prune it while it is the
guest's latest restore point, and so a guest already at its retention limit can
still be backed up without pruning anything. Concord keeps one such protection
per guest: once the next update's backup is found, the previous one is
unprotected and falls back under retention. Concord unprotects only backups its
own record says it protected, and only while the storage still lists it as
recorded (time, size, and notes naming the guest), never one the owner
protected. Where its own protection fills the cap, it unprotects that one just
before the new backup and protects it again if no new backup comes of the run;
and it refuses,
naming them, when the owner's protections alone fill the storage's cap on
protected backups per guest. An operator who would rather
rely on their own schedule can let a backup newer than a given age stand in for
it; without one that recent, the update still takes its own.

The guest is never destroyed. The new image is created as a scratch container,
its root volume is reassigned to the guest, and one configuration change swaps
the two volumes; the guest reboots, is health-checked, and is swapped back on
failure. Identity, mounts and raw settings therefore stay in place. An image
whose user, working directory or stop signal differs from the guest's is
refused, because PVE's API cannot change those.

Bind mounts are the normal case, not an exception: they are where OCI guests
usually keep their configuration, and a new version may migrate it in a way the
old one cannot read. PVE backups skip them, so the restore point covers them
itself. Each bind is either *configuration*, copied while the guest is stopped
and put back with the old root volume on rollback, or *bulk data* (a media
library, say), which Concord leaves alone. A read-only bind needs no copy. Where
it is not clear which a bind is, it is asked once and remembered, never guessed.

Host paths cannot be read through PVE's API, so copying them is the job of the
agent on the host (see [Why the agent is nearly empty](#why-the-agent-is-nearly-empty)).
Nothing is ever installed inside a guest. With a configuration bind, the
preflight needs an agent configured for the guest's node and asks it whether it
would copy each bind and has the room. The sequence is then: stop the guest,
have the agent snapshot the binds (its id journaled first), read the config
again and check it did not drift, swap, start, verify. A rollback stops the
guest and has the agent restore the binds before the old root volume goes back;
the snapshot is kept, holding what the new image wrote, like the parked volume.
Commit deletes it. Each agent call is journaled before it is sent, so recovery
after a crash at any point deletes the copy and starts the guest again (before
the swap) or finishes the rollback (after). **The guest is down for the whole
copy**, so the downtime of such an update grows with the size of its
configuration binds. A bind mounted `ro=1` needs no copy and no class.
Volumes attached to the guest are covered by the backup, not by the swap; one
that the backup leaves out counts as not protected.

**Where an update runs (CON-9).** The same engine runs in two places: in
`concordctl --target`, against one host with local files, and in the server,
behind its API, which the web UI and `concordctl --host` use. In the server,
each host's `[hosts.updates]` names the update token, pool, scratch range,
storages and agent; the token is used for updates only, and the inventory keeps
its read-only one. What Concord must remember lives in a SQLite state store in
the state directory (CON-14, the part updates need): image records, bind
classes (keyed by the bind's host path, so a bind is asked about once and a
changed source is asked about again), the last registry check, every guest's
history, and jobs with their progress. A host can instead be enrolled from the
host itself (`deploy.sh --enroll --server`): an admin makes a one-time code for
that host in Concord, and the host sends what `[hosts.updates]` and the secrets
file would hold to the server, pinned by its certificate. A code, not an admin's
password typed on the host: it can do one thing, for one host, once, for
minutes. The server checks the update token (that it is the one `--enroll`
makes, with exactly the update roles' privileges) and reaches the host agent
from its own network before it keeps them, keeps them in the store, and
switches the host's updates on while it runs, with new jobs on the host held
off until the switch is made; a rotation hands the new tokens over before the
old ones are retired, so the server never holds dead credentials, and the old ones stay while an update
shows on the host (`deploy.sh --retire-old` retires them then). An update run from elsewhere shows only through
PVE: a lock on the guest, the scratch container, and an `unusedN` volume on the guest from the move of the new
root volume until commit (or, after a rollback, until discard-parked); its checks and template download before
the scratch container do not show, and a token retired then stops it before the guest changes. The configuration file wins over an
enrolment. The agent then listens on the host's address on its route to the
server and accepts connections from the server and the host only. The same enrolment carries the host's
migration token (CON-12): `--enroll` makes it with roles of its own (guests on `/vms`, the two system
privileges on `/` without propagation, allocation on the storages guests may land on, `SDN.Use` on the zone
of plain bridges), the server checks it with itself for exactly that set before it keeps it beside the
enrolment, and a host without `[hosts.migrate]` in the file is moved to and from with it, looked up at each
request. Schema changes are numbered migrations,
each applied in one transaction with the version it reaches; a store newer
than the binary is refused. The journals stay files in a journal directory
beside it, because the crash safety above is built on them: each is fsynced
before the step it records, under a per-guest lock, and a database transaction
would add nothing to that. Every long step is a background job: one per guest,
a bounded number at once, outliving the request that started it. A job the
server was running when it stopped is marked failed when it starts again, and a
journal it finds makes the guest `needs-recover`, which only an operator's
`recover` acts on. Adopting is an explicit request (a tag records what it
resolves to then), and the guest must be in the update pool, read from PVE.

Jobs, journals and the per-guest lock all belong to one instance's state
directory, so two instances (or an instance and `concordctl --target`) do not
see each other's runs. Until one instance is active and the rest dormant (CON-16 to CON-18),
a host's `[hosts.updates]` belongs in exactly one Concord instance, and its
guests are updated only through it, not also through `concordctl --target`
while the server has the host. As a partial guard, an update is refused
(`busy_elsewhere`) when PVE shows the guest locked or a scratch container
carrying this guest's marker; neither trace exists during the swap, the
restart or an update awaiting commit elsewhere, so the rule is what keeps
those apart.

## Design review

Findings about the original design intent, in order of how much they change the
build. That intent was an earlier private note, not published here; "the design"
below means that note.

**1. Syncthing cannot back guest-disk replication.** The design names Syncthing
as the replication layer. Syncthing converges eventually and has no notion of a
consistent point in time across a file set, so a running guest's disk image
synced through it is not reliably bootable. Guest data goes through PBS (§4);
Syncthing keeps its place in the design for the arbitrary data it is correct
for.

**2. Live migration already exists and does not need a cluster.**
`remote-migrate` (PVE 7.3+) does cross-installation live migration over an API
token. This is much better than the alternative — orchestrating QMP and NBD
drive-mirror by hand — and it is Proxmox's own supported code path, which also
disposes of most of the licence question.

**3. Replication should not be built; Proxmox already ships it.** An earlier
draft planned bespoke block-level replication over dirty bitmaps, forced by
bcachefs having no send/recv. That would have been a large, risky rebuild of
Proxmox Backup Server. PBS does dirty-bitmap incrementals, deduplication,
verification, and incremental sync between instances, sits above the filesystem
so bcachefs stops mattering, and is Proxmox's own AGPL component. It runs as a
guest on the managed hosts — no extra bare metal — under a cross-host placement
rule so it cannot take the backups down with the host it lives on (§4). The
cost is recovery time: restoring is slower than booting a warm replica, which
live restore largely closes for VMs but not for containers.

**4. The design does not say what makes a restore safe.** Restarting a lost
host's guests elsewhere is only safe if the original is definitely not running.
Resolved by self-fencing on a deadline, backed by the hardware watchdog, rather
than by voting — which means it works on two hosts, with everything on the
hypervisors and no witness. See [Recovery](#recovery).

**5. "Automatically fixing file layouts and binds" is the riskiest sentence in
the design.** Automated remediation that moves an operator's data is how data
is lost. Constrained to a restore point first, roll-back-on-failure, and never
destructive without every part of it (§7).

**6. Licence posture is clean, but trademark is separate.** Driving the public
HTTP API creates no derivative work; AGPL-3.0-or-later matches PVE's own
licence and covers the network-served UI. Proxmox's *marks* are a separate
question from its licence — the UI must not present itself as Proxmox.

**7. "All the abilities of the PVE web UI at 8006" is unbounded.** Console,
storage management, firewall, users and permissions, the task log, and the
shell are each a project. Concord listens on 8010 beside pveproxy rather than
replacing it, and grows its UI by need instead of by parity.

## Open questions

- What fence deadline? It is the floor on how long a restore takes, so it
  trades recovery speed against tolerance for a brief network blip.
- Is `/dev/watchdog` available and free? PVE HA claims it when enabled, and two
  things cannot pet the same watchdog; a host may also have only `softdog`,
  which is software and cannot fence a wedged kernel.
- Which interface carries replication? The rate cap is a fraction of the
  narrowest link on that path, so it needs to know the path.
- Where do credentials live? An API token per host, stored — but stored where,
  and unlocked how, given every instance must come up unattended?
  *Settled for now, with a known cost (CON-2):* token secrets live in a TOML
  file separate from the configuration, refused unless it is a regular file with
  no group or other permissions, or in per-host environment variables. Nothing
  is encrypted at rest. An instance that restarts with nobody present needs the
  unlocking key to hand, and a key readable by the same container protects the
  secret from nothing that can read that container. So whoever controls a
  container that holds a secret, its backups, or the host under it has the
  token; what limits the damage is the token's own privileges, and giving each
  container only the secrets it uses. How secrets reach containers on other
  hosts is still open.
- Is the agent allowed to act on anything other than Concord's own container?
- Does a Concord container get restarted on a surviving host too, or is one
  per surviving host already enough?
