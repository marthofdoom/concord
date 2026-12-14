#!/usr/bin/env bash
# Fills, or frees again, the harness's scratch storage on ONE nested node, so that a migration into
# it runs out of space part way (the engine's forced-failure case, crates/concord-server/tests/
# migrate_live.rs).
#
#   scratch-fill.sh [--execute] [--remove] NODE_VMID
#
#   NODE_VMID  the nested node's VMID on the outer host (VMID_MIN..VMID_MAX in lib.sh)
#
# The harness's token cannot do this: on a directory storage PVE allocates a raw image sparse, so an
# API-made volume takes no room. This writes one file, concord-fill.bin, into the storage's own
# mount as root over SSH, sized to every free block (root may use the filesystem's reserved ones,
# and PVE writes as root). The storage is an image file of fixed size loop-mounted at
# /mnt/concord-scratch (scratch-acl.sh), so the fill cannot reach the node's own disk: the script
# refuses unless that path is a mount point of its own. --remove deletes the file. Dry run by
# default: prints what it would do.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=site.sh
. "$HERE/site.sh"
# shellcheck source=lib.sh
. "$HERE/lib.sh"

S_STORAGE=concord-scratch

usage() { echo "usage: scratch-fill.sh [--execute] [--remove] NODE_VMID" >&2; exit 2; }
exe=0 remove=0
while [[ ${1:-} == --* ]]; do
    case $1 in --execute) exe=1 ;; --remove) remove=1 ;; *) usage ;; esac
    shift
done
[[ $# -eq 1 ]] || usage
vmid=$1
in_range "$vmid" || { echo "ABORT: $vmid is not a nested node VMID ($VMID_MIN-$VMID_MAX)" >&2; exit 1; }
site_load_estate
ip=$(vm_ip "$vmid") node=$(vm_name "$vmid")

read -r -d '' REMOTE <<'EOS' || true
set -euo pipefail
exe=$1 node=$2 storage=$3 remove=$4
say() { echo "$*" >&2; }
act() { if ((exe)); then say "+ $*"; "$@" >&2; else say "would: $*"; fi; }
[[ $(hostname) == "$node" ]] || { say "ABORT: host is $(hostname), expected $node"; exit 1; }
mnt=/mnt/$storage file=/mnt/$storage/concord-fill.bin
mountpoint -q "$mnt" || { say "ABORT: $mnt is not a mount point; refusing to write into the node's own disk"; exit 1; }
[[ $(stat -c %d "$mnt") != $(stat -c %d /) ]] || { say "ABORT: $mnt is on the root filesystem"; exit 1; }
if ((remove)); then
    if [[ -e $file || -e $file.probe ]]; then act rm -f "$file" "$file.probe"; else say "no fill file on $node"; fi
    exit 0
fi
[[ ! -e $file ]] || { say "ABORT: $file exists; --remove it first"; exit 1; }
free=$(( $(stat -f -c '%f * %S' "$mnt") ))
say "$mnt has $free bytes free"
# Most of it at once, short of the end (the filesystem needs blocks of its own for a file this
# size, so asking for every free byte fails part way); then dd writes until there is no room.
bulk=$(( free > (256 << 20) ? free - (256 << 20) : 0 ))
((bulk == 0)) || act fallocate -l "$bulk" "$file"
if ((exe)); then
    say "+ dd if=/dev/zero of=$file (append, until full)"
    dd if=/dev/zero of="$file" bs=1M oflag=append conv=notrunc >/dev/null 2>&1 || true
    say "$mnt now has $(( $(stat -f -c '%f * %S' "$mnt") )) bytes free"
    # The count of free blocks never reaches zero on ext4; what matters is that a write fails.
    if dd if=/dev/zero of="$file.probe" bs=1M count=1 conv=fsync >/dev/null 2>&1; then
        rm -f "$file.probe" "$file"; say "ABORT: $mnt still takes writes; the fill file was removed"; exit 1
    fi
    rm -f "$file.probe"
else
    say "would: dd if=/dev/zero of=$file (append, until full)"
fi
EOS

timeout 300 ssh -i "$SSH_KEY" -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes \
    -o BatchMode=yes "$CI_USER@$ip" sudo bash -s -- "$exe" "$node" "$S_STORAGE" "$remove" <<<"$REMOTE"
((exe)) || echo "dry run: nothing changed. Re-run with --execute." >&2
