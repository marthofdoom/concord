# Island appliance

A specification, not a description: nothing here is built. It is written for
whoever builds it, who should read [ARCHITECTURE.md](ARCHITECTURE.md) first.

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

- Not a place for movable guests. A guest that does not depend on the
  appliance's own hardware is refused there with a reason, because putting it
  there pins it for nothing.
- Not highly available. Its guests are, by definition, tied to it; when it is
  down they are down, and Concord reports that instead of trying to restore
  them elsewhere.
- Not a backup target. Its guests' backups go to a full host, under the usual
  rule that backups never live only where the guest runs.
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
  estate without an appliance, and every estate whose appliance is down, runs on
  the two-host rules in ARCHITECTURE: self-fencing on a deadline, no voting. That
  mode is complete on its own, is tested on its own, and is shown in the GUI as
  the mode in use, not as a fault. No feature may require the appliance.
- The appliance can be flagged unreliable like any member. An unreliable member
  that votes does more harm than one that is absent, so a flagged appliance's
  vote is withdrawn until the flag clears.

The fencing invariant does not change: `restore_delay` stays strictly greater
than the fence deadline, whatever the vote says.

## Guests

- **LXC** through the standard LXC tools. Unprivileged by default.
- **VMs** through QEMU: with KVM when the board's firmware starts the kernel
  with virtualization available, and otherwise emulated.
- **Guests of another CPU architecture run emulated**: a container through
  user-mode emulation of its binaries, a VM through full system emulation. A
  critical service can therefore move onto the appliance as it is, disk
  included, and be rebuilt for the native architecture later or never.
- Emulation is a supported mode, not a fallback that is hidden. Every guest
  shows how it runs (native, KVM, emulated), and the cost is measured on the
  board and shown with it, so the operator can see what a rebuild would gain.
  Where even emulation is impossible for a guest, the answer is `NotSupported`
  with the reason.
- Hardware is passed to a guest explicitly (a USB device, a block device, a
  dataset path), and that passthrough is what marks the guest as critical.
- Concord's normal features apply where they make sense: inventory, expected
  state and restart (tier 1), OCI updates with their restore point, and the
  resource controls from placement. Migration and host-loss restore do not.

## The control interface

Concord drives full hosts through Proxmox's API. The appliance has none, so it
exposes its own small HTTPS API, authenticated and pinned the same way as a PVE
host: a read-only token for inventory, a separate one for actions, and a
certificate fingerprint pinned at enrolment.

- It covers only what the appliance can do: list guests and their status, read a
  guest's config, start, stop, and the steps the OCI update needs.
- Where it mirrors a PVE operation, it uses the same meaning, so Concord's
  inventory and expected-state code treat it as one more kind of host rather
  than a special case. Where it cannot match PVE, it says so in the response
  instead of approximating.
- It is versioned from the first release, because appliances will be updated
  less often than the controller.

## Storage

- The appliance's own flash holds the OS and nothing that matters. Data lives
  on the attached hardware.
- **OpenZFS** is supported, so an existing pool can be imported unchanged and a
  file server can move by exporting the pool on its old host and importing it
  here. The ARC is capped by default to suit the RAM.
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
- Read-only root where the board allows it, so a power cut cannot corrupt the
  system.
- Serial console on by default, since these boards often have no display.
- Network: static address by default. A file server must not depend on another
  machine to get its address at boot.
- SSH by key only. No password login over the network.

## Building and flashing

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
