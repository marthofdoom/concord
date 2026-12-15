#!/usr/bin/env bash
# Gives the nested nodes ONE network share, mounted at the same path on each, so that the migration
# engine's live suite (crates/concord-server/tests/migrate_live.rs) can move a container whose bind
# mount is on a network filesystem: the only kind of directory a target's host agent adds by itself.
#
#   scratch-share.sh [--execute] --serve NODE_VMID CLIENT_NODE_VMID...   export the share (NFS)
#   scratch-share.sh [--execute] --mount NODE_VMID SERVER_NODE_VMID      mount it on a node
#   scratch-share.sh [--execute] --remove NODE_VMID                      undo either, on that node
#
#   NODE_VMID  a nested node's VMID on the outer host (VMID_MIN..VMID_MAX in lib.sh)
#
# `--serve` installs Debian's nfs-kernel-server on the node if it is not there (and notes that it
# did), makes /srv/concord-it-export with a marker file and a `data` directory in it, and exports it
# to the named nodes' addresses only. `--mount` mounts that export at /mnt/concord-it-share (NFS 4),
# also on the serving node itself. A container then binds /mnt/concord-it-share/data
# (`scratch-bind.sh --share`). Nothing is written to /etc/fstab: a reboot of a node drops the mount.
#
# `--remove` unmounts the share if no container on the node still binds it, and on the serving node
# removes the export and its directory (only while it holds nothing but what this script put there)
# and purges nfs-kernel-server if this script installed it. Dry run by default.
set -euo pipefail
# Nothing here may ask for a password or a host key: the key and the known hosts are the estate's.
export SSH_ASKPASS_REQUIRE=never

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=site.sh
. "$HERE/site.sh"
# shellcheck source=lib.sh
. "$HERE/lib.sh"

S_EXPORT=/srv/concord-it-export
S_MOUNT=/mnt/concord-it-share
S_MARK=.concord-it-share
S_EXPORTS_FILE=/etc/exports.d/concord-it.exports

usage() { echo "usage: scratch-share.sh [--execute] --serve NODE_VMID CLIENT_NODE_VMID... | --mount NODE_VMID SERVER_NODE_VMID | --remove NODE_VMID" >&2; exit 2; }
exe=0 mode=
while [[ ${1:-} == --* ]]; do
    case $1 in
        --execute) exe=1 ;;
        --serve | --mount | --remove) [[ -z $mode ]] || usage; mode=${1#--} ;;
        *) usage ;;
    esac
    shift
done
case $mode in
    serve) [[ $# -ge 2 ]] || usage ;;
    mount) [[ $# -eq 2 ]] || usage ;;
    remove) [[ $# -eq 1 ]] || usage ;;
    *) usage ;;
esac
for v in "$@"; do
    in_range "$v" || { echo "ABORT: $v is not a nested node VMID ($VMID_MIN-$VMID_MAX)" >&2; exit 1; }
done
vmid=$1
shift
site_load_estate
ip=$(vm_ip "$vmid") node=$(vm_name "$vmid")
# For --serve the clients' addresses, for --mount the server's.
others=""
for v in "$@"; do others+="${others:+ }$(vm_ip "$v")"; done

read -r -d '' REMOTE <<'EOS' || true
set -euo pipefail
exe=$1 node=$2 mode=$3 export=$4 mount=$5 mark=$6 exports_file=$7 others=$8
say() { echo "$*" >&2; }
act() { if ((exe)); then say "+ $*"; "$@" >&2; else say "would: $*"; fi; }
[[ $(hostname) == "$node" ]] || { say "ABORT: host is $(hostname), expected $node"; exit 1; }
mounted() { findmnt -n -o FSTYPE --mountpoint "$mount" 2>/dev/null; }
case $mode in
serve)
    if ! dpkg -s nfs-kernel-server >/dev/null 2>&1; then
        act env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nfs-kernel-server
        act install -d -m 0755 "$export"
        act touch "$export/$mark.installed-nfs-server"
    fi
    if [[ ! -e $export ]]; then
        act install -d -m 0755 "$export"
    elif [[ ! -d $export || -L $export ]]; then
        say "ABORT: $export exists and is not a directory"; exit 1
    elif [[ -n $(ls -A "$export" | grep -v -x -e "$mark" -e "$mark.installed-nfs-server" -e data || true) ]]; then
        say "ABORT: $export holds more than this script put there"; exit 1
    fi
    act touch "$export/$mark"
    # World-writable, as a share for containers of any id mapping is.
    act install -d -m 1777 "$export/data"
    line="$export"
    for c in $others; do line+=" $c(rw,sync,no_subtree_check)"; done
    if ((exe)); then
        say "+ write $exports_file: $line"
        install -d -m 0755 "$(dirname "$exports_file")"
        printf '%s\n' "$line" >"$exports_file"
    else
        say "would: write $exports_file: $line"
    fi
    act systemctl enable --now nfs-server
    act exportfs -ra
    ;;
mount)
    case $(mounted) in
    nfs4) say "$mount is already mounted (nfs4)"; exit 0 ;;
    "") ;;
    *) say "ABORT: $mount is a mount point of something else"; exit 1 ;;
    esac
    if [[ -e $mount ]] && [[ ! -d $mount || -L $mount || -n $(ls -A "$mount") ]]; then
        say "ABORT: $mount exists and is not an empty directory"; exit 1
    fi
    act install -d -m 0755 "$mount"
    act mount -t nfs4 -o rw,hard,timeo=50,retrans=2 "$others:$export" "$mount"
    if ((exe)); then
        [[ -f $mount/$mark && -d $mount/data ]] || { say "ABORT: $mount does not show the share's marker"; exit 1; }
    fi
    ;;
remove)
    if grep -qs "^mp[0-9]*: $mount[/,]" /etc/pve/lxc/*.conf; then
        say "ABORT: a container on $node still mounts $mount"; exit 1
    fi
    case $(mounted) in
    nfs4) act umount "$mount"; act rmdir -- "$mount" ;;
    "") [[ ! -d $mount ]] || act rmdir -- "$mount" ;;
    *) say "ABORT: $mount is a mount point of something else"; exit 1 ;;
    esac
    [[ -e $export ]] || exit 0
    [[ -f $export/$mark ]] || { say "ABORT: $export has no $mark: not a directory this script made"; exit 1; }
    if [[ -n $(ls -A "$export" | grep -v -x -e "$mark" -e "$mark.installed-nfs-server" -e data || true) || -n $(ls -A "$export/data" 2>/dev/null) ]]; then
        say "ABORT: $export holds more than this script put there; left in place"; exit 1
    fi
    act rm -f -- "$exports_file"
    ! command -v exportfs >/dev/null || act exportfs -ra
    if [[ -f $export/$mark.installed-nfs-server ]]; then
        act env DEBIAN_FRONTEND=noninteractive apt-get purge -y nfs-kernel-server
    fi
    act rm -f -- "$export/$mark" "$export/$mark.installed-nfs-server"
    [[ ! -d $export/data ]] || act rmdir -- "$export/data"
    act rmdir -- "$export"
    ;;
esac
EOS

timeout 600 ssh -i "$SSH_KEY" -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes \
    -o BatchMode=yes "$CI_USER@$ip" sudo bash -s -- "$exe" "$node" "$mode" "$S_EXPORT" "$S_MOUNT" "$S_MARK" \
    "$S_EXPORTS_FILE" "'$others'" <<<"$REMOTE"
((exe)) || echo "dry run: nothing changed. Re-run with --execute." >&2
