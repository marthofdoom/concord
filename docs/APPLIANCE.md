# Island appliance

A specification, not a description: parts of it are built on the first board and the rest is not. It is
written for whoever builds it, who should read [ARCHITECTURE.md](ARCHITECTURE.md) first. The wire contract
between the controller and an appliance is [APPLIANCE-API.md](APPLIANCE-API.md).

## Why it exists

Some guests cannot move, because they depend on hardware plugged into one
machine: a disk enclosure on USB, a radio dongle, a serial device. In this
document that is the definition of a **critical service**: a service that
depends on locally connected hardware that cannot be transferred. Everything
else can be moved, and Concord's job is to keep it movable.

On a full PVE host, a critical service pins the host. The host cannot be drained,
rebooted for an update, or lost without taking the service with it, and every
guest that depends on the service (a media server reading a file share, for
example) is pinned with it.

The island appliance is a small, low-power machine that takes those services
off the full installs. Its only purpose is to make the full installs more
flexible. It is not a cheaper PVE host and does not grow into one.

## What it is

- A Debian-based operating system image for extremely light hardware: 1 GB of
  RAM and a small flash disk are the target, not the floor of a range.
- It runs **guests: LXC containers, and VMs where the hardware supports them**.
  There is no Proxmox on it.
- It runs a **Concord member** that votes in the peer set and reports its
  guests, but never leads (see [Membership](#membership-and-the-vote)).
- It is built from a script in this repository, reproducibly, for each
  supported board.

## What it is not

- Not a place for guests that need more than the board has. It also hosts
  **free-floating guests** (network mounts only, no local hardware) that are
  very light, or that an operator targets there explicitly, within the board's
  RAM, CPU and virtualization limits; guests tied to the appliance's hardware
  keep priority for its resources. A guest must match the board's CPU
  architecture, so a free-floating arm64 guest can only move or be restored to
  another arm64 target. With a single arm64 appliance it is pinned in practice,
  and Concord shows its availability that way instead of implying it can move.
- Not highly available. Its guests are, by definition, tied to it; when it is
  down they are down, and Concord reports that instead of trying to restore
  them elsewhere.
- Not a backup target. Its guests' backups go to a full host, under the usual
  rule that backups never live only where the guest runs (see [Backups](#backups)).
- Not a Concord controller. It holds no lease and acts on no host.

## Membership and the vote

[Recovery](ARCHITECTURE.md#recovery) explains why two hosts cannot settle a
partition by voting: there is no third vote, so Concord relies on timing alone.
The appliance is that third vote.

- With the appliance, an estate of two full hosts has three members. A side that
  can see two of the three has a majority, and only a majority side may promote
  or restore.
- **The vote decides who may act, not when.** An isolated host still has to stop
  its own guests before they are restarted elsewhere. What the majority changes
  is that the isolated side knows at once that it has lost (it cannot see a
  majority), so the fence deadline can be short without the two sides ever
  disagreeing about who leads.
- The appliance never becomes active, so the controller's state and the leases
  stay on full hosts. It keeps only what its vote needs: membership, terms and
  its own guests' expected state.
- **Running with no third vote is a required mode, not a degraded one.** Every
  two-host estate without an appliance, or whose appliance is down, runs on the
  two-host rules in ARCHITECTURE: self-fencing on a deadline, no voting. That
  mode is complete on its own, is tested on its own, and is shown in the GUI as
  the mode in use, not as a fault. No feature may require the appliance.
- The appliance can be flagged unreliable like any member. An unreliable member
  that votes does more harm than one that is absent, so a flagged appliance's
  vote is withdrawn until the flag clears.

The fencing invariant does not change: `restore_delay` stays strictly greater
than the fence deadline, whatever the vote says.

## Guests

- **LXC** through the standard LXC tools. Unprivileged by default.
- **VMs** through QEMU with KVM when the board's firmware starts the kernel with
  virtualization available. Where it does not, VMs are not offered:
  `NotSupported` with that reason, not slow emulation pretending to be support.
- Guests must match the appliance's CPU architecture. A guest image built for
  another architecture is refused at creation (the create call answers 422 with
  the reason); moving a service onto the appliance therefore means rebuilding it
  for that architecture, and carrying over its configuration and data, not its
  disk. Placement denies a target whose architecture differs from the guest's.
- Hardware is passed to a guest explicitly (a USB device, a block device, a
  dataset path), and that passthrough is what marks the guest as critical.
- Concord's normal features apply where they make sense: inventory, expected
  state and restart (tier 1), OCI updates with their restore point, and the
  resource controls from placement. Migration and host-loss restore do not.

## The control interface

Concord drives full hosts through Proxmox's API. The appliance has none, so its
daemon (`concord-agent` with `role = "appliance"`, the same binary as on a PVE
host) serves a small HTTPS API on port 8017, specified in
[APPLIANCE-API.md](APPLIANCE-API.md): authenticated with two bearer tokens (a
read-only one for inventory, a separate one for actions) and pinned by the
certificate fingerprint recorded at enrolment.

- It mirrors the PVE read paths the inventory, the sampler and task waiting
  already use, with PVE's field names and `{"data": ...}` envelope, so the
  controller treats the appliance as one more kind of host through a thin
  client. Anything that is not PVE's goes to separate `/v1/appliance` endpoints,
  never into the PVE-shaped config.
- It adds the appliance-only surface: the node card (board, ports, storage,
  A/B slots, health, memory budget, pools, hardware per guest), pool import,
  export and scrub, and the OS update flow.
- Where it cannot match PVE it says so with `501 not_supported` and the reason,
  instead of approximating.
- It is versioned from the first release (`api: 1`, additive within v1),
  because appliances are updated less often than the controller.
- The appliance does not know about dependents. The controller refuses or
  drains before it acts.

Each appliance also serves its own **status page** (`status_listen`, port
8018, on by default): a read-only page of board health with no password, so a
board can be checked from a phone without the controller. It shows temperatures
(the switch's, and the CPU's only where the board has a sensor), load, memory,
ARC and zram, pressure, uptime, the image slot and trial state, each pool's state
and link speed, alerts, and when the controller last called. It never shows
guest names or addresses, pool or dataset names, paths, tokens, the hostid or
certificate details. It is gated by the board's firewall (br0 and tailscale0
only), not by a password; [APPLIANCE-API.md](APPLIANCE-API.md#the-status-page)
has the contract.

The read side is built: the PVE-shaped reads, the node card, the health
gate and the status page, and the controller's client for them
([Telling the controller about a board](#telling-the-controller-about-a-board)). Actions (guest power and lifecycle, pools, fence, OS update) are
specified and not built; the daemon answers them `501 not_supported`.
[APPLIANCE-API.md](APPLIANCE-API.md#what-the-daemon-serves-today) keeps the
list.

## Storage

- The appliance's own flash holds the OS and nothing that matters. Data lives
  on the attached hardware.
- **OpenZFS** is supported, so an existing pool can be imported unchanged and a
  file server can move by exporting the pool on its old host and importing it
  here. The ARC is capped by default to suit the RAM, and a monthly scrub runs
  from a timer (the controller pauses a running scrub before any OS update).
- **The daemon imports pools itself**, at boot for the pools listed as expected
  and on request through the API, always by `/dev/disk/by-id` with the altroot
  `/pool` and no cache file. Nothing is upgraded or changed: no
  pool or dataset property is touched, so a pool exported from the appliance
  imports back on its old host unchanged. An import is refused when a disk is
  missing, the pool uses a feature the appliance's ZFS lacks, or it carries a
  deduplication table (fatal on this little RAM); the plain import also refuses
  a pool that was not cleanly exported and was last imported by a different host,
  and never uses `-f`. A pool this board
  imported last comes back normally after a power cut, as ZFS itself allows
  without `-f`; the agent exports every pool it imported when it stops. A clean
  export is preferred, never a precondition, since a failed host cannot export:
  a foreign pool left imported is brought in by the tier-A takeover route
  (`zpool import -f`), which applies every import refusal too. A pool whose
  every disk is USB cannot be cabled to two hosts at once, so its takeover needs
  one confirmation and no fence evidence; at boot the daemon forces such a pool
  itself only when it is listed as expected and the board is not fenced, so
  moving the cable is the migration, only when no import refusal applies (a
  boot import never ignores a missing disk, an unsupported feature or a dedup
  table), and every import is written as a persisted import report that the
  controller reads and acknowledges. Any other foreign pool is reported,
  never imported. A pool more than one host can reach needs fence evidence and
  is never forced unattended. Pool ownership is the controller's record, and a
  host that still holds a pool another host took over is told to drop it
  (APPLIANCE-API.md).
- Datasets therefore mount under `/pool/<their own mountpoint>`. `/pool` is a
  small memory-backed mount in the image, so ZFS can create the mountpoints on
  the read-only root. A guest's binds name a dataset by identity, never by path.
- A guest's root filesystem is a dataset in the pool, not on the board's flash:
  the flash holds the board's identity and must neither fill nor wear.
- Scrubs and pool health are reported to Concord like any other health check,
  and a degraded pool is a GUI warning with the device named.
- Other filesystems on attached disks are allowed. Storage is detected, not
  configured, as on full hosts.

## The operating system

- Debian stable, minimal, for the board's architecture.
- **Image-based, with two slots and rollback**: an update writes the inactive
  slot and boots it once; if the Concord member does not report healthy, the
  board boots the previous slot. This is the same promise as Concord's own
  container upgrade, made at the OS level because nobody may be near a serial
  console when it fails.
- **Updates are driven through the API** (stage, stream the image, trial,
  cancel, acknowledge, revert; see [APPLIANCE-API.md](APPLIANCE-API.md#os-update-action-token-one-at-a-time)).
  The appliance refuses an update while a guest task or a scrub runs or a
  trial is pending; the controller adds its own refusals (the vote, a critical
  guest with live dependents).
- **The health gate that ends a trial never depends on a pool or on a guest.**
  It checks only the image's own parts: `/state`, the configuration and
  tokens, the API answering through its own certificate, the cgroups and LXC
  tools, and the `zfs` and `tun` modules. A failed disk, hub or enclosure must
  never roll back the OS or loop the boot, since another slot cannot fix a
  disk. Pool state and guest start are reported and alerted instead, and a
  manual **revert** to the previous slot covers an image that confirmed and
  then broke something the gate ignores.
- Read-only root where the board allows it, so a power cut cannot corrupt the
  system.
- Serial console on by default, since these boards often have no display.
- Network: every port is a DHCP client (the owner's ruling), with a reservation
  for the host. Guests attach to a bridge built over the board's designated
  uplink port, which keeps that port's MAC so its lease does not change; a guest
  that serves others (a file server) also sets its own address statically, so
  it never waits on DHCP.
- SSH by key only. No password login over the network.

## Enrolment

A new board is enrolled from its serial console or SSH with
`concord-agent init --role appliance`. The board generates its own TLS key and
certificate; the **controller** generates both API tokens and gives the board
only their hashes, so no secret crosses the serial relay or an SSH log. The
controller records the certificate fingerprint and the board's base MAC, which
together are its identity (never its address). Secrets are stored in the
owner's secret store, never in chat. The wire details are in
[APPLIANCE-API.md](APPLIANCE-API.md#authentication). Enrolment over a serial
link alone, when no network exists yet, is a later addition.

The command, with the daemon's files kept on the persistent partition:

```
concord-agent --config /state/concord/agent/agent.toml init --role appliance \
    --inventory-hash <sha256 of the inventory token> \
    --action-hash <sha256 of the action token> \
    --allow <controller address> [--allow <second controller address>]
```

It writes `agent.toml`, the key and certificate, the two hash files, and the
board's ZFS hostid (`/state/concord/hostid`, made with `zgenhostid`, because
every board runs the same image and a pool remembers the hostid that imported
it). It prints the certificate fingerprint and, when the image's board profile
is readable, the base MAC. It makes and prints no token. Run again with the
same arguments it changes nothing; a token hash is replaced only with
`--rotate inventory|action --hash <sha256>`. Without `--allow` the board
admits no caller but itself. The machine id is not persisted: PID 1 reads it before
`/state` is mounted, and nothing identifies a board by it.
`deploy/agent/agent.appliance.example.toml` lists every setting, and
`deploy/agent/board.example.toml` the board profile the image ships.

### Telling the controller about a board

The controller reaches an appliance with the same client it uses for a PVE host, given a
bearer token instead of a PVE token and the `/v1` base instead of `/api2/json`. A board is one
more `[[hosts]]` entry, of `kind = "appliance"` (the default kind is `pve`):

```toml
[[hosts]]
name = "sg1100"
kind = "appliance"
api_url = "https://192.0.2.25:8017"     # a locator: the pin below is the identity
fingerprint = "AA:BB:..."                  # printed by `init` on the board
```

- **No `token_id`.** An appliance has no PVE token, so `token_id`, `[hosts.updates]` and
  `[hosts.migrate]` are refused for it by name rather than ignored. OCI updates and migration
  are not supported on an appliance.
- **Two secrets, in the same secrets file or environment as every host's.** The **inventory**
  token is the host's own secret, `sg1100 = "<64 hex>"` (override: `CONCORD_TOKEN_SG1100`). The
  **action** token is `"sg1100/action" = "<64 hex>"` (override: `CONCORD_ACTION_TOKEN_SG1100`).
  Make each with `openssl rand -hex 32` and give the board `printf %s "$TOKEN" | sha256sum`
  (the hash only) as `--inventory-hash` / `--action-hash`. The two must differ.
- **Closed when a secret is missing.** Without the inventory secret Concord does not start (as for
  any host), and a secrets file that others can read is refused. Without the action token the board
  is read and never written: a write is refused inside the controller and not sent. A variable
  that is set and empty is an error, not a missing token. The client sends the inventory token on
  every read and the action token on every write, never the other way round, and sends only the
  routes the controller uses (a path outside `docs/APPLIANCE-API.md` is refused before the
  network); the certificate must match the pin or no request is made, so no token goes to
  another machine. A response over 4 MiB is refused.
- **Not enrolled with `deploy.sh`.** The server's host-enrolment codes are refused for an
  appliance, and the root-password sign-in (`pve_root_login`) is never offered to one.

What the controller then shows. The board is polled with the same poller as a PVE host, through
the mirror, and its node card (`GET /v1/appliance`) is read beside that, with its own 8-second limit
inside the host's deadline.

- `GET /api/v1/hosts` lists it with `kind: "appliance"` (a PVE host has no `kind` key), the
  `arch` PVE names (`arm64`; for a PVE host `amd64`, from the kernel it reports, read once), its
  daemon version in `pve_version`, and its guest count. `GET /api/v1/estate` also carries the whole
  card as `appliance`.
- Its containers are in the guest list and `GET /api/v1/guests/{host}/{vmid}` like any other, with
  `arch` as the board gives it for that guest (a container's `arch` from its config on a PVE host).
- **A card that cannot be read is not a host that cannot be read.** The host stays `ok`, the last
  card stays in place, and `appliance_error` says why (also in `/api/v1/hosts`). A card is replaced only
  by a newer one. If the mirror reads fail the host is `unreachable` as any host is, with its last
  guests marked stale.
- A migration preflight naming an appliance as source or target answers `501`, with the code
  `not_supported` and the reason. So does every OCI route that names an appliance host
  (`/api/v1/oci/{host}/...`): OCI updates are not supported on one.
- **The node card.** `GET /api/v1/hosts/{host}/appliance` (`404` for a host that is not an
  appliance) and `GET /api/v1/appliances` (every appliance) serve it from the inventory's last poll:
  the board, the image slots (which one runs, which is confirmed, a trial), health, memory with the
  ARC and zram, the pools (state, how full, the slowest disk link, each disk's state) and the alerts
  of [APPLIANCE-API.md](APPLIANCE-API.md#alerts), most severe first. Each alert has an `id` that
  names it for as long as it lasts (`trial_failed:A`, `pool_unhealthy:<pool guid>`,
  `health_check:<name>`), a `kind`, a `level`, a `message` and whether it is `ackable`. A card the
  poll could not read is `stale` with `appliance_error` beside it, and is the last card read.
  Temperatures are not on the card the API serves (they are on the board's own status page), so the
  console and `concordctl` say that instead of showing a blank.
- **Ack.** `POST /api/v1/hosts/{host}/appliance/ack` with `{"alert": "<id>"}` (admin only) asks the
  board to clear its acknowledgeable alerts (`POST /v1/appliance/ack`, with the action token). It
  names an alert that is on the card now and can be acknowledged (`404` otherwise, `409
  not_ackable`), is refused while the card is stale (`409 card_stale`) or the board has no action
  token (`409 read_only`), and answers `501 not_supported` with the board's own reason from a daemon
  that has no such route yet. The board clears every acknowledgeable alert together (an update that
  was rolled back and a slot switch), so the answer says so; the card shows it at the next poll.
- **A slow disk link.** A disk of an imported pool linked slower than the board's fastest USB port
  raises `pool_slow_link` (a warning), because on the SG-1100 that is a cable in the wrong port.
- **The console** draws the node card on the Hosts page, under the table, and on the host's page;
  `concordctl appliance status|pools|ack --host H` and `concordctl appliance probe` print the same
  facts in the same words (`probe` asks a board directly, read-only, with `--appliance-url`,
  `--appliance-fingerprint` and `--appliance-token-file`, before the server is configured to).
- **Architecture.** A guest is never offered a host of another architecture. An appliance is only
  offered a guest known to match: the placement view denies an x86 guest the arm board, and a
  migration preflight fails its `architecture` check, with both architectures named. A guest's
  architecture on an appliance is the board's own entry for it, from the last card read even when
  the latest read failed; on a PVE host it is its config's `arch`, and `amd64` only for a container
  whose config was read and has no such line (PVE's default for the key). Anything else is not
  known, and an appliance is not offered a guest whose architecture is not known.
- **Pressure.** The sampler reads an appliance's host report through its own client
  (`GET /v1/host/report`, inventory token), so the board's PSI is recorded like any host's.

## Backups

The appliance has no `vzdump`. Its guests are backed up through PBS once PBS
exists: a local copy plus a network copy on another host, which keeps the rule
that backups never live only where the guest runs. Until then the recovery
points are the dataset snapshots taken before each step of a change, and an
off-pool copy of each guest's configuration set. A capability that needs a
backup (the OCI restore point's "recent backup" leg) answers `not_supported`
with that reason until then.

## Emergency x86 fallback

Every appliance has a one-button emergency x86 fallback: if the appliance's
hardware fails, Concord can deploy its guests on a designated full host, as a
container or a VM.

- Each appliance has a **designated fallback host**, an x86 PVE host the
  operator sets.
- For each appliance guest Concord keeps an **x86 twin**: an x86_64 build of the
  same guest (built by the same conversion tooling in reverse, or the original
  of a guest that was migrated, which is kept for a long time) stored
  **stopped** on the fallback host and never started while the appliance copy
  exists.
- Concord keeps each twin's configuration set current (service configuration
  and databases, VPN state, hostname, MAC and address), on a schedule and after
  every change, so the twin comes up as the same service.
- **Deploy emergency fallback** is one confirmed, admin-only action in the
  appliance card and in `concordctl appliance fallback --host H`. It is fenced:
  the appliance must be fenced or confirmed off before a twin starts, because
  two copies of one identity and address must never run. For hardware the guest
  needs (a USB disk enclosure) it stops at the same **owner hand-off
  checkpoint** as a migration ("move the disks to the fallback host, then
  confirm"); then it imports the pool, re-binds, starts the twin, re-points
  dependents and verifies. When the appliance returns, the normal migration
  moves the guest back.
- Placement shows an appliance guest as tied, with its emergency fallback host,
  not as plainly tied. The node card reports the designated host and each
  twin's presence and config-sync age; that is the controller's own record of
  the appliance (the board cannot know where its twins are), not part of the
  node card the appliance serves. The orchestration itself is a later piece of
  work.
- **The fence record lives on the board.** Before any twin starts, the
  controller fences the board through the action API (`POST
  /v1/appliance/fence`, reason, controller id) whenever it is reachable. That
  is an action, not a flag: the board shuts its guests down and exports its
  pools, then writes `/state/concord/fenced` with the time, and the fallback
  preflight accepts the fence only when that task completed (an unreachable
  board needs the owner's explicit off or unplugged confirmation). At every boot, before it imports a pool or starts a guest, the
  daemon asks the controllers in its allow list whether it is fenced and keeps
  a "fenced" answer, never clearing a local record on "not fenced"; if none answers, the local record decides. While fenced it
  imports nothing and starts nothing but still serves reads and reports
  `fenced` on the node card. Only an admin unfence (`POST
  /v1/appliance/unfence`, after the reverse migration) clears it. The boot
  order is fence check, then pool import, then `onboot` guests; see
  [APPLIANCE-API.md](APPLIANCE-API.md#fence-action-token).

## Building and flashing

- The daemon is the `concord-agent` crate cross-built for `aarch64-unknown-linux-gnu`, dynamically
  linked against glibc and run on Debian trixie (glibc 2.41). One binary serves both boards: it is
  compiled for the Cortex-A53 with `aes`, `sha2` and `crc`, which the SG-1100's A53s and the UDM's A57s
  all have (an A57 runs A53-tuned code). These flags live in `.cargo/config.toml` and apply to the
  arm64 target only, never to the x86_64 builds. The cross gcc is needed because `ring` (TLS)
  compiles C and assembly; `ring` still picks its crypto routines at run time from what the CPU reports.
  To build it on a Debian or Ubuntu machine:

      apt-get install gcc-aarch64-linux-gnu libc6-dev-arm64-cross binutils-aarch64-linux-gnu
      rustup target add aarch64-unknown-linux-gnu
      env -u RUSTFLAGS cargo build --release --locked --target aarch64-unknown-linux-gnu -p concord-agent
      scripts/check-glibc.sh target/aarch64-unknown-linux-gnu/release/concord-agent

  `env -u RUSTFLAGS` because an exported `RUSTFLAGS` replaces the target's flags from the config file.
  `check-glibc.sh` refuses a binary whose highest imported glibc symbol version is newer than 2.41, so
  build on a machine whose glibc is not newer than the boards': CI and the release build use
  Ubuntu 24.04 (glibc 2.39).
- CI cross-builds and lints this target on every pull request, checks the glibc ceiling and that the
  build stamped its commit (`repoid`), and starts the binary under `qemu-aarch64` set to a Cortex-A53.
  Only start-up runs there: the tests run natively, so nothing yet runs the appliance's own code on arm64
  hardware, and the first run on a board remains the real check.
- A release attaches the binary as `concord-agent-arm64`, listed in `SHA256SUMS` like the other files;
  the image build (P1) takes it from there. It is not installed by `concord-agent-install.sh`, which
  is the x86_64 PVE host installer.
- One build script per supported board, run on an ordinary Linux machine.
- The first boot of a new image is always **from removable media or the
  network, never by overwriting the board's built-in storage**, so a failed
  image leaves the board as it was. Writing the built-in storage is a separate,
  explicit step.
- Every supported board documents its recovery path before its first image is
  written: how to get back to a bootable state from the serial console.

## First board and first service

The first target is a Netgate SG-1100 (Marvell Armada 3720, dual-core Cortex-A53,
about 1 GB of RAM and 8 GB of eMMC, reached over its serial console), hosting a
Samba file server whose ZFS pool is in a USB disk enclosure. Everything about the
board in that sentence is to be verified against the hardware before it is
relied on.

To verify first, before any image is written:

1. Whether mainline Linux has a device tree for this board, or a close relative
   that works on it.
2. Whether its bootloader can boot from USB or the network, and whether it is
   locked.
3. Whether the firmware starts the kernel with virtualization available (EL2),
   which decides if VMs are possible.
4. How to recover the board from its serial console.
5. That an OpenZFS build for the architecture imports a pool created on x86 with
   the same feature flags, tested on a copy of the pool's metadata and never on
   the real disks.
6. Real Samba throughput over the USB link, measured on the board.

## Acceptance

- An image built from the repository boots on the board from removable media,
  leaves its built-in storage untouched, and recovers from a bad update by
  booting the previous slot.
- An LXC guest with a passed-through device runs and is reported in Concord's
  inventory as critical, with the device named; a movable guest is refused
  there with a reason.
- With the appliance in the peer set, severing either full host on the nested
  test estate never yields two actives, and the majority side takes control
  faster than the two-host timing allows.
- With the appliance off, or never installed, every test of the two-host mode
  passes unchanged, and no feature reports itself unavailable.
- A pool exported elsewhere imports on the appliance, and its health appears in
  Concord.
- Everything the board cannot do returns `NotSupported` with a reason.
