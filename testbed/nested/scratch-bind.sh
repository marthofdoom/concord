#!/usr/bin/env bash
# Gives ONE stopped scratch container on a nested node a bind mount of a directory of the node, so
# that the migration engine's live suite (crates/concord-server/tests/migrate_live.rs) can move a
# container with a shared bind mount, and be refused one whose bind is not shared.
#
#   scratch-bind.sh [--execute] [--unshared] [--share] NODE_VMID GUEST_VMID
#   scratch-bind.sh [--execute] --dir NODE_VMID          make the directory only (the target node)
#   scratch-bind.sh [--execute] --remove-dir NODE_VMID
#   scratch-bind.sh [--execute] --privileged NODE_VMID GUEST_VMID
#
#   NODE_VMID   the nested node's VMID on the outer host (VMID_MIN..VMID_MAX in lib.sh)
#   GUEST_VMID  the scratch container, as the last argument so a test can append it
#
# The harness's token cannot do this, by design and by Proxmox's own rule: a mount point that is not
# a storage volume "is only allowed for root@pam" (pve-container PVE/LXC.pm
# check_ct_modify_config_perm). This sets it as root over SSH:
#
#   mp0: /srv/concord-it-shared,mp=/mnt/shared,shared=1      (without shared=1 under --unshared)
#
# The directory is made on the node if it is not there, with a marker file. It is a LOCAL directory
# with the same path on every node: `shared=1` declares it a share, and nothing makes it one, which
# is the case a target's host agent refuses. It holds nothing else, and `--remove-dir` deletes it
# only while that is so. With `--share` the mount is of the network share scratch-share.sh mounts on
# every node instead, which the agent takes:
#
#   mp0: /mnt/concord-it-share/data,mp=/mnt/shared,shared=1
#
# `--privileged` takes `unprivileged: 1` out of the container's config, which no API call can
# (the option is read-only after creation), so that the suite can show a target's agent refusing to
# add a host directory to a privileged container. The container is never started.
#
# It touches a guest only if all of these hold: it is a container, a member of the harness's pool (so
# the harness created it), stopped, not locked, and (for a mount) has no mp0 yet. Dry run by default.
set -euo pipefail
# Nothing here may ask for a password or a host key: the key and the known hosts are the estate's.
export SSH_ASKPASS_REQUIRE=never

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=site.sh
. "$HERE/site.sh"
# shellcheck source=lib.sh
. "$HERE/lib.sh"

S_POOL=concord-scratch
S_DIR=/srv/concord-it-shared
S_MARK=.concord-it-shared
# What scratch-share.sh mounts on every node.
S_SHARE=/mnt/concord-it-share/data

usage() { echo "usage: scratch-bind.sh [--execute] [--unshared] [--share] NODE_VMID GUEST_VMID | [--execute] --dir|--remove-dir NODE_VMID | [--execute] --privileged NODE_VMID GUEST_VMID" >&2; exit 2; }
exe=0 mode=mount shared=1 share=0
while [[ ${1:-} == --* ]]; do
    case $1 in
        --execute) exe=1 ;;
        --unshared) shared=0 ;;
        --share) share=1 ;;
        --dir) mode=dir ;;
        --remove-dir) mode=rmdir ;;
        --privileged) mode=privileged ;;
        *) usage ;;
    esac
    shift
done
if [[ $mode == mount || $mode == privileged ]]; then [[ $# -eq 2 ]] || usage; else [[ $# -eq 1 ]] || usage; fi
[[ $share -eq 0 || $mode == mount ]] || usage
vmid=$1 guest=${2:-0}
in_range "$vmid" || { echo "ABORT: $vmid is not a nested node VMID ($VMID_MIN-$VMID_MAX)" >&2; exit 1; }
[[ $# -eq 1 || $guest =~ ^[1-9][0-9]{2,8}$ ]] || usage
((!share)) || S_DIR=$S_SHARE
site_load_estate
ip=$(vm_ip "$vmid") node=$(vm_name "$vmid")

read -r -d '' REMOTE <<'EOS' || true
set -euo pipefail
exe=$1 node=$2 pool=$3 dir=$4 mark=$5 mode=$6 shared=$7 id=$8 share=$9
say() { echo "$*" >&2; }
act() { if ((exe)); then say "+ $*"; "$@" >&2; else say "would: $*"; fi; }
[[ $(hostname) == "$node" ]] || { say "ABORT: host is $(hostname), expected $node"; exit 1; }
if [[ $mode == rmdir ]]; then
    [[ -d $dir ]] || { say "$dir is not on $node"; exit 0; }
    [[ -f $dir/$mark ]] || { say "ABORT: $dir has no $mark: not a directory this script made"; exit 1; }
    [[ $(ls -A "$dir") == "$mark" ]] || { say "ABORT: $dir holds more than its marker; left in place"; exit 1; }
    ! grep -qs "^mp[0-9]*: $dir," /etc/pve/lxc/*.conf || { say "ABORT: a container on $node still mounts $dir"; exit 1; }
    act rm -f -- "$dir/$mark"
    act rmdir -- "$dir"
    exit 0
fi
if [[ $mode == privileged ]]; then
    :
elif ((share)); then
    [[ -d $dir && $(findmnt -n -o FSTYPE --target "$dir") == nfs4 ]] \
        || { say "ABORT: $dir is not on the share scratch-share.sh mounts"; exit 1; }
elif [[ ! -e $dir ]]; then
    act install -d -m 0755 "$dir"
    act touch "$dir/$mark"
elif [[ ! -d $dir || -L $dir || ! -f $dir/$mark ]]; then
    say "ABORT: $dir exists and is not a directory this script made"; exit 1
fi
[[ $mode == mount || $mode == privileged ]] || exit 0
pvesh get "/pools/$pool" --output-format json | perl -MJSON::PP -0777 -ne \
    'BEGIN { $id = shift @ARGV } $d=decode_json($_); exit((grep { $_->{type} eq "lxc" && $_->{vmid} == $id } @{$d->{members} // []}) ? 0 : 1)' "$id" \
    || { say "ABORT: container $id is not a member of pool $pool on $node"; exit 1; }
conf=/etc/pve/nodes/$node/lxc/$id.conf
[[ -e $conf ]] || { say "ABORT: no config for container $id on $node"; exit 1; }
# The config proper, not a snapshot section.
head=$(awk '/^\[/ {exit} {print}' "$conf")
! grep -q '^lock:' <<<"$head" || { say "ABORT: container $id is locked"; exit 1; }
[[ $mode == privileged ]] || ! grep -q '^mp0:' <<<"$head" || { say "ABORT: container $id already has an mp0"; exit 1; }
state=$(pvesh get "/nodes/$node/lxc/$id/status/current" --output-format json | perl -MJSON::PP -0777 -ne \
    '$d=decode_json($_); print $d->{status} // ""')
[[ $state == stopped ]] || { say "ABORT: container $id is $state, not stopped"; exit 1; }
if [[ $mode == privileged ]]; then
    # The config proper only; a snapshot's section keeps what it recorded.
    if ((exe)); then
        say "+ remove \`unprivileged\` from $conf"
        new=$(awk 'BEGIN { h = 1 } /^\[/ { h = 0 } !(h && /^unprivileged:/)' "$conf")
        printf '%s\n' "$new" >"$conf"
    else
        say "would: remove \`unprivileged\` from $conf"
    fi
    exit 0
fi
value="$dir,mp=/mnt/shared"
((!shared)) || value+=",shared=1"
act pct set "$id" --mp0 "$value" </dev/null
EOS

timeout 120 ssh -i "$SSH_KEY" -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes \
    -o BatchMode=yes "$CI_USER@$ip" sudo bash -s -- "$exe" "$node" "$S_POOL" "$S_DIR" "$S_MARK" "$mode" "$shared" "$guest" "$share" <<<"$REMOTE"
((exe)) || echo "dry run: nothing changed. Re-run with --execute." >&2
