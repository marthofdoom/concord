#!/usr/bin/env bash
# Makes ONE nested node deaf, for a few seconds, to API connections from ONE other nested node, so
# that a remote_migrate sent to the other node finds its target slow to answer (the migration
# engine's slow-target case, crates/concord-server/tests/migrate_live.rs).
#
#   scratch-slow.sh [--execute] NODE_VMID FROM_NODE_VMID SECONDS
#   scratch-slow.sh [--execute] --remove NODE_VMID
#
#   NODE_VMID       the nested node to make slow (the migration's target)
#   FROM_NODE_VMID  the nested node whose connections are dropped (the migration's source)
#   SECONDS         how long, 1 to 45
#
# Before PVE forks a remote migration's task, the source asks the target for its /cluster/status
# (qemu-server PVE/API2/Qemu.pm remote_migrate_vm, pve-container PVE/API2/LXC.pm remote_migrate)
# and waits for the answer for up to 60 s per silence (libpve-apiclient-perl PVE/APIClient/LWP.pm),
# longer than a Concord waits for its own request. To put a real migration into that window, this
# adds, as root over SSH, an nftables table of its own, `inet concord_slow`, with one rule that
# drops TCP to port 8006 from the other node's address, and starts a detached timer on the node
# that deletes the table after SECONDS. The source's connection attempt is then repeated by its
# kernel at growing intervals and gets through on the first repeat after the table is gone, so the
# answer comes later than SECONDS: with 24, later than the 30 s the suite's clients wait.
# The script returns as soon as the rule is in place.
#
# Nothing else is touched: the node's own tables stay as they are, connections from anywhere else
# (the outer host, a Concord under test) are not matched, and the table removes itself even if this
# script or its SSH session dies. --remove deletes the table at once. It refuses to add the table
# while one is there. Dry run by default: prints what it would do.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=site.sh
. "$HERE/site.sh"
# shellcheck source=lib.sh
. "$HERE/lib.sh"

usage() { echo "usage: scratch-slow.sh [--execute] NODE_VMID FROM_NODE_VMID SECONDS | [--execute] --remove NODE_VMID" >&2; exit 2; }
exe=0 remove=0
while [[ ${1:-} == --* ]]; do
    case $1 in --execute) exe=1 ;; --remove) remove=1 ;; *) usage ;; esac
    shift
done
if ((remove)); then
    [[ $# -eq 1 ]] || usage
    set -- "$1" "$1" 1
fi
[[ $# -eq 3 ]] || usage
vmid=$1 from=$2 secs=$3
in_range "$vmid" || { echo "ABORT: $vmid is not a nested node VMID ($VMID_MIN-$VMID_MAX)" >&2; exit 1; }
in_range "$from" || { echo "ABORT: $from is not a nested node VMID ($VMID_MIN-$VMID_MAX)" >&2; exit 1; }
((remove)) || [[ $from != "$vmid" ]] || { echo "ABORT: the two nodes are the same" >&2; exit 1; }
[[ $secs =~ ^[1-9][0-9]?$ ]] && ((secs <= 45)) || { echo "ABORT: SECONDS must be 1 to 45" >&2; exit 1; }
site_load_estate
ip=$(vm_ip "$vmid") node=$(vm_name "$vmid") from_ip=$(vm_ip "$from")

read -r -d '' REMOTE <<'EOS' || true
set -euo pipefail
exe=$1 node=$2 from=$3 secs=$4 remove=$5
say() { echo "$*" >&2; }
act() { if ((exe)); then say "+ $*"; "$@" >&2; else say "would: $*"; fi; }
[[ $(hostname) == "$node" ]] || { say "ABORT: host is $(hostname), expected $node"; exit 1; }
table=concord_slow
have() { nft list table inet "$table" >/dev/null 2>&1; }
if ((remove)); then
    if have; then act nft delete table inet "$table"; else say "no $table table on $node"; fi
    exit 0
fi
! have || { say "ABORT: table inet $table exists on $node; --remove it first"; exit 1; }
if ((exe)); then
    # The timer first, detached from this session: the table goes even if nothing below runs.
    say "+ (detached) sleep $secs; nft delete table inet $table"
    setsid sh -c "sleep $secs; nft delete table inet $table" >/dev/null 2>&1 </dev/null &
    say "+ nft: table inet $table, input: ip saddr $from tcp dport 8006 drop"
    nft -f - <<NFT
table inet $table {
    chain input {
        type filter hook input priority -10; policy accept;
        ip saddr $from tcp dport 8006 drop
    }
}
NFT
    say "$node drops API connections from $from for $secs s"
else
    say "would: add table inet $table (input: ip saddr $from tcp dport 8006 drop) and delete it after $secs s"
fi
EOS

timeout 60 ssh -i "$SSH_KEY" -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes \
    -o BatchMode=yes "$CI_USER@$ip" sudo bash -s -- "$exe" "$node" "$from_ip" "$secs" "$remove" <<<"$REMOTE"
((exe)) || echo "dry run: nothing changed. Re-run with --execute." >&2
