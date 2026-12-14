#!/usr/bin/env bash
# Removes the source copies a harness remote_migrate leaves behind, on ONE nested node.
#
#   scratch-retire.sh [--execute] [--arrivals FIRST-LAST] NODE_VMID
#
#   NODE_VMID  the nested node's VMID on the outer host (VMID_MIN..VMID_MAX in lib.sh)
#
# The harness never passes `delete` to remote_migrate, so PVE keeps the migrated guest on the source,
# stopped and locked `migrate` (it clears the lock on the target only: QemuMigrate.pm phase3_cleanup,
# LXC/Migrate.pm final_cleanup). Destroying a locked guest needs `skiplock`, which PVE allows only
# root@pam (PVE/API2/Qemu.pm and LXC.pm, "Only root may use this option"), so the harness token cannot
# clean up after itself and the scratch VMID stays taken. This does it as root over SSH.
#
# It touches a guest only if all of these hold: it is a member of the harness's pool (so the harness
# created it), its config is locked `migrate`, it is stopped, and no task for it is still running on
# the node (a migration in flight holds the same lock). Such a guest is unlocked and destroyed with
# purge. Everything else is listed and left alone. Dry run by default: prints what it would do.
#
# --arrivals FIRST-LAST (the harness's scratch VMID range) also removes, on a migration TARGET, what
# a stopped migration leaves there. Stopping the source's task kills its tunnel, so PVE cannot tell
# the target to clean up, and the target's mtunnel task ends "mtunnel exited unexpectedly". What
# stays is, for a container, a config that holds nothing but `lock: create` and beside it the volume
# it had begun to receive; for a VM, the whole config locked `migrate`, its disks, and (for a live
# migration) the QEMU process still waiting for the incoming guest. The pool cannot identify these
# (an arrival is not put in a pool), so the rule is: a VMID in the given range that is NOT a member
# of the pool, locked `create` or `migrate`, with no task for it running and no volume outside the
# scratch storage. It is stopped if it runs, unlocked and destroyed (the commands Concord's engine
# names to the operator for such a copy), and volumes of that VMID still on the scratch storage,
# which a container's bare config does not name, are freed. Use it on a node only when no guest in the range lives there
# for any other reason. Nothing else is touched.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=site.sh
. "$HERE/site.sh"
# shellcheck source=lib.sh
. "$HERE/lib.sh"

S_POOL=concord-scratch
S_STORAGE=concord-scratch

usage() { echo "usage: scratch-retire.sh [--execute] [--arrivals FIRST-LAST] NODE_VMID" >&2; exit 2; }
exe=0 afirst=0 alast=0
while [[ ${1:-} == --* ]]; do
    case $1 in
        --execute) exe=1 ;;
        --arrivals)
            # The same bounds scratch-acl.sh puts on --migrate-target.
            [[ ${2:-} =~ ^([1-9][0-9]{2,8})-([1-9][0-9]{2,8})$ ]] || usage
            afirst=${BASH_REMATCH[1]} alast=${BASH_REMATCH[2]}
            ((afirst <= alast && alast - afirst < 64)) || { echo "ABORT: --arrivals must span 1 to 64 VMIDs" >&2; exit 1; }
            shift ;;
        *) usage ;;
    esac
    shift
done
[[ $# -eq 1 ]] || usage
vmid=$1
in_range "$vmid" || { echo "ABORT: $vmid is not a nested node VMID ($VMID_MIN-$VMID_MAX)" >&2; exit 1; }
site_load_estate
ip=$(vm_ip "$vmid") node=$(vm_name "$vmid")

read -r -d '' REMOTE <<'EOS' || true
set -euo pipefail
exe=$1 node=$2 pool=$3 afirst=$4 alast=$5 storage=$6
say() { echo "$*" >&2; }
act() { if ((exe)); then say "+ $*"; "$@" >&2; else say "would: $*"; fi; }
[[ $(hostname) == "$node" ]] || { say "ABORT: host is $(hostname), expected $node"; exit 1; }
pvesh get "/pools/$pool" --output-format json >/dev/null 2>&1 || { say "ABORT: no pool $pool on $node"; exit 1; }
# One "type vmid" line per guest in the pool.
members=$(pvesh get "/pools/$pool" --output-format json | perl -MJSON::PP -0777 -ne \
    '$d=decode_json($_); for (@{$d->{members} // []}) { print "$_->{type} $_->{vmid}\n" if $_->{type} =~ /^(qemu|lxc)$/ && $_->{vmid} =~ /^\d+$/ }')
active=$(pvesh get "/nodes/$node/tasks" --source active --output-format json | perl -MJSON::PP -0777 -ne \
    '$d=decode_json($_); print join(" ", "", (map { $_->{id} // "" } @$d), "")')
n=0
while read -r type id; do
    [[ -n $type ]] || continue
    case $type in qemu) tool=qm ;; lxc) tool=pct ;; esac
    lock=$(pvesh get "/nodes/$node/$type/$id/config" --output-format json | perl -MJSON::PP -0777 -ne \
        '$d=decode_json($_); print $d->{lock} // ""')
    state=$(pvesh get "/nodes/$node/$type/$id/status/current" --output-format json | perl -MJSON::PP -0777 -ne \
        '$d=decode_json($_); print $d->{status} // ""')
    if [[ $lock != migrate || $state != stopped ]]; then
        say "left: $type $id (lock '${lock:-none}', $state)"
    elif [[ $active == *" $id "* ]]; then
        say "left: $type $id (a task for it is still running)"
    else
        act "$tool" unlock "$id" </dev/null
        act "$tool" destroy "$id" --purge 1 </dev/null
        n=$((n + 1))
    fi
done <<<"$members"
say "$n migrated source cop$( ((n == 1)) && echo y || echo ies) $( ((exe)) && echo removed || echo "would be removed")"
if ((afirst)); then
    a=0
    for ((id = afirst; id <= alast; id++)); do
        for type in lxc qemu; do
            case $type in qemu) tool=qm dir=qemu-server ;; lxc) tool=pct dir=lxc ;; esac
            conf=/etc/pve/nodes/$node/$dir/$id.conf
            [[ -e $conf ]] || continue
            if grep -qx "$type $id" <<<"$members"; then say "left: $type $id (in pool $pool: not an arrival)"; continue; fi
            # The lock of the config proper, not of a snapshot section.
            lock=$(awk '/^\[/ {exit} $1 == "lock:" {print $2}' "$conf")
            if [[ $lock != create && $lock != migrate ]]; then say "left: $type $id (lock '${lock:-none}': not an unfinished arrival)"; continue; fi
            if [[ $active == *" $id "* ]]; then say "left: $type $id (a task for it is still running)"; continue; fi
            foreign=$(awk -v s="$storage:" '/^(scsi|virtio|ide|sata|efidisk|tpmstate|rootfs|mp|unused)[0-9]*: / && index($2, s) != 1 {print $1}' "$conf" | tr '\n' ' ')
            if [[ -n $foreign ]]; then say "left: $type $id (volumes outside $storage: $foreign)"; continue; fi
            state=$(pvesh get "/nodes/$node/$type/$id/status/current" --output-format json | perl -MJSON::PP -0777 -ne \
                '$d=decode_json($_); print $d->{status} // ""')
            [[ $state == stopped ]] || act "$tool" stop "$id" --skiplock 1 </dev/null
            act "$tool" unlock "$id" </dev/null
            act "$tool" destroy "$id" --purge 1 </dev/null
            # What the config did not name; the volume must carry PVE's own name for that VMID.
            while read -r volid; do
                [[ -n $volid ]] || continue
                [[ $volid =~ ^$storage:$id/(vm|subvol)-$id-disk-[0-9]+(\.raw|\.qcow2)?$ ]] || { say "left: volume $volid (not a disk name of $id)"; continue; }
                act pvesm free "$volid" </dev/null
            done < <(pvesm list "$storage" --vmid "$id" | awk 'NR>1 {print $1}')
            a=$((a + 1))
        done
    done
    say "$a unfinished arrival$( ((a == 1)) || echo s) $( ((exe)) && echo removed || echo "would be removed")"
fi
EOS

timeout 300 ssh -i "$SSH_KEY" -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes \
    -o BatchMode=yes "$CI_USER@$ip" sudo bash -s -- "$exe" "$node" "$S_POOL" "$afirst" "$alast" "$S_STORAGE" <<<"$REMOTE"
((exe)) || echo "dry run: nothing changed. Re-run with --execute." >&2
