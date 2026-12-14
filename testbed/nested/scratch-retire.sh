#!/usr/bin/env bash
# Removes the source copies a harness remote_migrate leaves behind, on ONE nested node.
#
#   scratch-retire.sh [--execute] NODE_VMID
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
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=site.sh
. "$HERE/site.sh"
# shellcheck source=lib.sh
. "$HERE/lib.sh"

S_POOL=concord-scratch

usage() { echo "usage: scratch-retire.sh [--execute] NODE_VMID" >&2; exit 2; }
exe=0
while [[ ${1:-} == --* ]]; do
    case $1 in --execute) exe=1 ;; *) usage ;; esac
    shift
done
[[ $# -eq 1 ]] || usage
vmid=$1
in_range "$vmid" || { echo "ABORT: $vmid is not a nested node VMID ($VMID_MIN-$VMID_MAX)" >&2; exit 1; }
site_load_estate
ip=$(vm_ip "$vmid") node=$(vm_name "$vmid")

read -r -d '' REMOTE <<'EOS' || true
set -euo pipefail
exe=$1 node=$2 pool=$3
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
EOS

timeout 300 ssh -i "$SSH_KEY" -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes \
    -o BatchMode=yes "$CI_USER@$ip" sudo bash -s -- "$exe" "$node" "$S_POOL" <<<"$REMOTE"
((exe)) || echo "dry run: nothing changed. Re-run with --execute." >&2
