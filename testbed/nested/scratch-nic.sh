#!/usr/bin/env bash
# Gives ONE stopped scratch VM on a nested node a network device on one of the node's bridges, so
# that the migration engine's live suite (crates/concord-server/tests/migrate_live.rs) can move a
# guest with a NIC.
#
#   scratch-nic.sh [--execute] NODE_VMID BRIDGE GUEST_VMID
#
#   NODE_VMID   the nested node's VMID on the outer host (VMID_MIN..VMID_MAX in lib.sh)
#   BRIDGE      a bridge of that node, e.g. vmbr0
#   GUEST_VMID  the scratch VM, as the last argument so a test can append it
#
# The harness's token cannot do this, by design: its guard refuses every netN key, and on the source
# node the token holds no SDN.Use, which PVE wants for setting one (qemu-server PVE/API2/Qemu.pm
# `$update_vm_api` -> PVE/QemuServer.pm check_bridge_access). This sets it as root over SSH:
#
#   net0: virtio,bridge=BRIDGE,link_down=1
#
# `link_down=1`: the device exists and is plugged into the bridge, which is what a migration has to
# carry over and what the target checks SDN.Use for, but its link is down, so the guest (an empty
# disk that would otherwise try to boot from the network) puts no frame on the nodes' network.
#
# It touches a guest only if all of these hold: it is a VM, a member of the harness's pool (so the
# harness created it), stopped, not locked, and has no net0 yet; and BRIDGE is a bridge on the node.
# Dry run by default: prints what it would do.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=site.sh
. "$HERE/site.sh"
# shellcheck source=lib.sh
. "$HERE/lib.sh"

S_POOL=concord-scratch

usage() { echo "usage: scratch-nic.sh [--execute] NODE_VMID BRIDGE GUEST_VMID" >&2; exit 2; }
exe=0
while [[ ${1:-} == --* ]]; do
    case $1 in --execute) exe=1 ;; *) usage ;; esac
    shift
done
[[ $# -eq 3 ]] || usage
vmid=$1 bridge=$2 guest=$3
in_range "$vmid" || { echo "ABORT: $vmid is not a nested node VMID ($VMID_MIN-$VMID_MAX)" >&2; exit 1; }
[[ $bridge =~ ^[A-Za-z][A-Za-z0-9_.]{0,14}$ ]] || usage
[[ $guest =~ ^[1-9][0-9]{2,8}$ ]] || usage
site_load_estate
ip=$(vm_ip "$vmid") node=$(vm_name "$vmid")

read -r -d '' REMOTE <<'EOS' || true
set -euo pipefail
exe=$1 node=$2 pool=$3 bridge=$4 id=$5
say() { echo "$*" >&2; }
act() { if ((exe)); then say "+ $*"; "$@" >&2; else say "would: $*"; fi; }
[[ $(hostname) == "$node" ]] || { say "ABORT: host is $(hostname), expected $node"; exit 1; }
[[ -d /sys/class/net/$bridge/bridge ]] || { say "ABORT: $bridge is not a bridge on $node"; exit 1; }
pvesh get "/pools/$pool" --output-format json | perl -MJSON::PP -0777 -ne \
    'BEGIN { $id = shift @ARGV } $d=decode_json($_); exit((grep { $_->{type} eq "qemu" && $_->{vmid} == $id } @{$d->{members} // []}) ? 0 : 1)' "$id" \
    || { say "ABORT: VM $id is not a member of pool $pool on $node"; exit 1; }
conf=/etc/pve/nodes/$node/qemu-server/$id.conf
[[ -e $conf ]] || { say "ABORT: no config for VM $id on $node"; exit 1; }
# The config proper, not a snapshot section.
head=$(awk '/^\[/ {exit} {print}' "$conf")
! grep -q '^lock:' <<<"$head" || { say "ABORT: VM $id is locked"; exit 1; }
! grep -q '^net0:' <<<"$head" || { say "ABORT: VM $id already has a net0"; exit 1; }
state=$(pvesh get "/nodes/$node/qemu/$id/status/current" --output-format json | perl -MJSON::PP -0777 -ne \
    '$d=decode_json($_); print $d->{status} // ""')
[[ $state == stopped ]] || { say "ABORT: VM $id is $state, not stopped"; exit 1; }
act qm set "$id" --net0 "virtio,bridge=$bridge,link_down=1" </dev/null
EOS

timeout 120 ssh -i "$SSH_KEY" -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes \
    -o BatchMode=yes "$CI_USER@$ip" sudo bash -s -- "$exe" "$node" "$S_POOL" "$bridge" "$guest" <<<"$REMOTE"
((exe)) || echo "dry run: nothing changed. Re-run with --execute." >&2
