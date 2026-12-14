#!/usr/bin/env bash
# PVE-side confinement for the CON-49 harness, on ONE nested node: a pool, a role, and a user+token
# whose rights are granted on that pool, one scratch storage and (read-only) the node itself.
# Nothing on /, /vms or any other storage (--migrate-target, below, is the one exception). The
# harness's own guard is the first line; this is the second, so a bug in the guard still cannot reach
# a guest outside the pool.
#
#   scratch-acl.sh [--execute] [--rotate] [--migrate-target FIRST-LAST [--bridge-acl ACLPATH [--bridge-use]]] [--migrate-source] NODE_VMID TOKEN_OUT
#   scratch-acl.sh [--execute] --remove NODE_VMID
#
#   NODE_VMID  the nested node's VMID on the outer host (VMID_MIN..VMID_MAX in lib.sh)
#   TOKEN_OUT  file to write USER@REALM!TOKENID=SECRET to (mode 0600); must not exist unless --rotate
#
# Dry run by default: prints what it would do. --execute applies it; it is idempotent, and an
# existing token is kept (no secret is written) unless --rotate replaces it. Reaches the node over
# SSH with the estate key from testbed/site.env; the secret travels on the SSH channel's stdout
# straight into TOKEN_OUT and is never printed.
#
# --migrate-target FIRST-LAST makes the node one a scratch guest may be remote-migrated TO, with
# FIRST-LAST the harness's scratch VMID range. PVE's mtunnel wants VM.Allocate on /vms/{vmid} and
# Sys.Incoming on / (qemu-server PVE/API2/Qemu.pm and pve-container PVE/API2/LXC.pm, `mtunnel`), for
# a VMID that does not exist yet and arrives outside any pool, so the pool ACL cannot supply it: a
# target role is granted on each /vms/{vmid} of the range, which also lets the harness stop and
# destroy what arrived. It is the pool role plus VM.Config.HWType: the target applies the guest's
# config as this token, and every VM carries `smbios1`, a hardware-type key (`$hwtypeoptions` in
# Qemu.pm; without it the migration aborts with 403 on /vms/{vmid}). remote_migrate first reads the
# target's /cluster/status (Sys.Audit on /, pve-manager PVE/API2/Cluster.pm). Both / privileges go
# in their own role, granted on / WITHOUT propagation, so they hold on / itself and nowhere below it.
# --bridge-acl ACLPATH (with --migrate-target) makes one bridge of the node visible to the token,
# read-only, in a role of its own (SDN.Audit on ACLPATH, the bridge's own ACL path under /sdn/zones;
# docs/TESTBED.md gives it for a plain bridge). PVE lists a bridge only to a caller with SDN.Audit or
# SDN.Use on it (pve-manager PVE/API2/Network.pm), PVE requires `target-bridge` even for a guest with
# no NIC, and Concord's engine then names a bridge it can see on the target. SDN.Use is not granted,
# so a guest with a NIC still cannot arrive.
# --bridge-use (with --bridge-acl) adds SDN.Use to that role, so a scratch guest with a NIC on that
# bridge can arrive: the target applies the guest's config as the token, and for every netN PVE
# checks SDN.Use on the bridge's ACL path (qemu-server PVE/API2/Qemu.pm `$update_vm_api` ->
# PVE/QemuServer.pm check_bridge_access -> PVE/GuestHelpers.pm check_vnet_access). The role holds
# exactly what the last run asked for: a later run with --bridge-acl and without --bridge-use takes
# SDN.Use away again.
# PVE drops a guest's /vms/{vmid} ACL when the guest is destroyed (`remove_vm_access` in the destroy
# calls of Qemu.pm and LXC.pm), so a VMID's grant lasts for one arrival: run this again to put the
# grants back. They stay otherwise until --remove; a later run without the option does not take
# them away.
#
# --migrate-source makes the node one Concord's migration engine may move a scratch guest FROM.
# Concord reads the source with its read-only inventory token, which holds Sys.Audit on / on a real
# host; the migration preflight uses it for the HA resource list (GET /cluster/ha/resources,
# pve-manager PVE/API2/HA/Resources.pm, Sys.Audit on /). The harness has one token per node, so that
# token gets Sys.Audit on / in a role of its own, WITHOUT propagation. It stays until --remove.
#
# --remove undoes exactly what this script creates: the ACLs, the token, the user, the
# roles, the pool, the storage definition, its mount, fstab line, image file and mount directory.
# It refuses (and changes nothing) while the pool still has members or the storage still holds any
# volume, so it never destroys a guest or data it did not create; empty them first.
#
# The storage is the harness's own: a directory storage `concord-scratch` on an ext4 filesystem in a
# fixed-size image file, loop-mounted with is_mountpoint set. The image is fully allocated
# (fallocate), not sparse, so the cap is real: the script refuses when the node's filesystem has less
# free space than the part of the image not yet allocated, and a fill of the scratch storage can never
# exhaust the node's own disk. Datastore.AllocateSpace lets
# POST /nodes/{n}/storage/{s}/content allocate an image for ANY vmid (pve-storage
# PVE/API2/Storage/Content.pm `create` checks only that privilege on /storage/{s}), so on a shared
# storage such as `local` it could fill the node's disk or plant an image named for another guest.
# On its own storage both stay inside that image: the fill is capped at its size, and a planted image
# sits where no other guest's config points. Any harness grant on another /storage path (an earlier
# version of this script used `local`) is removed.
#
# Why VM.Allocate on the pool is enough (pve-container, PVE/API2/LXC.pm create_vm): the create is
# allowed when the caller has VM.Allocate on /vms/{vmid}, OR passes pool=X with VM.Allocate on
# /pool/X and no container with that VMID exists. Once the guest is in the pool, PVE maps the pool's
# roles onto /vms/{vmid} (PVE/RPCEnvironment.pm, poolroles), so power, config and destroy work too.
# rootfs/mpN need Datastore.AllocateSpace on /storage/{sid}; the template needs AllocateSpace or
# Audit there (both granted by a storage-only role on the scratch storage, never on the pool) (PVE/Storage.pm check_volume_access). Setting hostname needs VM.Config.Network
# (PVE/LXC.pm check_ct_modify_config_perm); a NIC would also need SDN.Use on a bridge, which is not granted. The harness's startup check reads
# /nodes/{node}/status, hence Sys.Audit (read-only) on the node.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=site.sh
. "$HERE/site.sh"
# shellcheck source=lib.sh
. "$HERE/lib.sh"

S_POOL=concord-scratch
S_USER=concord-it@pve
S_TOKEN=harness
S_ROLE=ConcordScratch
S_AUDIT_ROLE=ConcordScratchAudit
S_STORE_ROLE=ConcordScratchStore
S_STORAGE=concord-scratch
S_INCOMING_ROLE=ConcordScratchIncoming
S_INCOMING_PRIVS=Sys.Incoming,Sys.Audit
S_TARGET_ROLE=ConcordScratchTarget
S_SOURCE_ROLE=ConcordScratchSource
S_BRIDGE_ROLE=ConcordScratchBridge
S_BRIDGE_PRIVS=SDN.Audit
S_SOURCE_PRIVS=Sys.Audit
S_STORE_GB=16
# VM.Backup: vzdump of a scratch guest, and seeing and deleting its backups (Content.pm
# check_volume_access wants it on the backup's owner). VM.Migrate: the source side of remote_migrate
# (with VM.Audit and VM.Config.Disk, the `remote_migrate_vm` check in Qemu.pm and LXC.pm).
S_PRIVS=VM.Allocate,VM.Audit,VM.PowerMgmt,VM.Config.Disk,VM.Config.CPU,VM.Config.Memory,VM.Config.Network,VM.Config.Options,VM.Backup,VM.Migrate
# AllocateTemplate: oci-registry-pull writes a template (Storage/Status.pm). Allocate: deleting a
# template (Content.pm DELETE). Residual: Allocate also lets the bare token change or remove the
# concord-scratch storage definition itself (PUT/DELETE /storage/concord-scratch); the harness has no
# route for either, and the storage holds only scratch data.
S_STORE_PRIVS=Datastore.AllocateSpace,Datastore.Audit,Datastore.AllocateTemplate,Datastore.Allocate
S_TARGET_PRIVS=$S_PRIVS,VM.Config.HWType
# Sys.AccessNetwork on the node: oci-registry-pull fetches from a registry.
S_AUDIT_PRIVS=Sys.Audit,Sys.AccessNetwork

usage() { echo "usage: scratch-acl.sh [--execute] [--rotate] [--migrate-target FIRST-LAST [--bridge-acl ACLPATH [--bridge-use]]] [--migrate-source] NODE_VMID TOKEN_OUT | [--execute] --remove NODE_VMID" >&2; exit 2; }
exe=0 rotate=0 remove=0 mfirst=0 mlast=0 msource=0 bacl=- buse=0
while [[ ${1:-} == --* ]]; do
    case $1 in
        --execute) exe=1 ;; --rotate) rotate=1 ;; --remove) remove=1 ;; --migrate-source) msource=1 ;;
        --bridge-use) buse=1 ;;
        --migrate-target)
            # The same bounds the harness puts on its own range (MAX_RANGE in concord-harness).
            [[ ${2:-} =~ ^([1-9][0-9]{2,8})-([1-9][0-9]{2,8})$ ]] || usage
            mfirst=${BASH_REMATCH[1]} mlast=${BASH_REMATCH[2]}
            ((mfirst <= mlast && mlast - mfirst < 64)) || { echo "ABORT: --migrate-target must span 1 to 64 VMIDs" >&2; exit 1; }
            shift ;;
        --bridge-acl)
            # One bridge in one zone, nothing wider: /sdn/zones/ZONE/BRIDGE.
            [[ ${2:-} =~ ^/sdn/zones/[a-z][a-z0-9]{0,31}/[A-Za-z][A-Za-z0-9_.]{0,14}$ ]] || usage
            bacl=$2
            shift ;;
        *) usage ;;
    esac
    shift
done
if ((remove)); then
    [[ $# -eq 1 && $bacl == - ]] && ((!rotate && !mfirst && !msource && !buse)) || usage
    set -- "$1" /nonexistent/unused
fi
[[ $# -eq 2 ]] || usage
[[ $bacl == - ]] || ((mfirst)) || usage
((!buse)) || [[ $bacl != - ]] || usage
((!buse)) || S_BRIDGE_PRIVS=$S_BRIDGE_PRIVS,SDN.Use
vmid=$1 out=$2
in_range "$vmid" || { echo "ABORT: $vmid is not a nested node VMID ($VMID_MIN-$VMID_MAX)" >&2; exit 1; }
((remove)) || [[ $out == /* && -d $(dirname "$out") ]] || { echo "ABORT: TOKEN_OUT must be an absolute path in an existing directory" >&2; exit 1; }
if ((exe)) && ((!remove)) && [[ -e $out ]] && ((!rotate)); then
    echo "ABORT: $out exists; pass --rotate to replace the token and the file" >&2; exit 1
fi
site_load_estate
ip=$(vm_ip "$vmid") node=$(vm_name "$vmid")

remote() {
    timeout 120 ssh -i "$SSH_KEY" -o UserKnownHostsFile="$KNOWN_HOSTS" -o StrictHostKeyChecking=yes \
        -o BatchMode=yes "$CI_USER@$ip" sudo bash -s -- "$@"
}

# The remote half: stdout carries the secret line and nothing else; everything human goes to stderr.
read -r -d '' REMOTE <<'EOS' || true
set -euo pipefail
exe=$1 rotate=$2 remove=${14} aprivs=${15} mfirst=${16} mlast=${17} irole=${18} iprivs=${19} trole=${20} tprivs=${21} msource=${22} xrole=${23} xprivs=${24} brole=${25} bprivs=${26} bacl=${27} node=$3 storage=$4 pool=$5 user=$6 tok=$7 role=$8 arole=$9 privs=${10} srole=${11} sprivs=${12} gb=${13}
say() { echo "$*" >&2; }
act() { if ((exe)); then say "+ $*"; "$@" >&2; else say "would: $*"; fi; }
[[ $(hostname) == "$node" ]] || { say "ABORT: host is $(hostname), expected $node"; exit 1; }
have() { pvesh get "$1" --output-format json >/dev/null 2>&1; }
img=/var/lib/$storage.img mnt=/mnt/$storage
ours() {
    pvesh get "/storage/$storage" --output-format json | perl -MJSON::PP -0777 -ne \
        'BEGIN { @x = @ARGV; @ARGV = () } $d=decode_json($_); exit !($d->{type} eq "dir" && $d->{path} eq $x[0])' "$mnt"
}
if ((remove)); then
    # Refuse first, change nothing, if anything still lives in the pool or on the storage.
    if have "/pools/$pool"; then
        members=$(pvesh get "/pools/$pool" --output-format json | perl -MJSON::PP -0777 -ne \
            '$d=decode_json($_); print join(" ", map { $_->{id} } @{$d->{members} // []})')
        [[ -z $members ]] || { say "ABORT: pool $pool still has members: $members"; exit 1; }
    fi
    if have "/storage/$storage"; then
        ours || { say "ABORT: storage $storage exists but is not the dir storage at $mnt"; exit 1; }
        vols=$(pvesm list "$storage" 2>/dev/null | awk 'NR>1 {print $1}' | tr '\n' ' ')
        [[ -z $vols ]] || { say "ABORT: storage $storage still holds: $vols"; exit 1; }
    fi
    for a in "/pool/$pool $role" "/storage/$storage $srole" "/nodes/$node $arole"; do
        set -- $a
        if pveum acl list --output-format json | perl -MJSON::PP -0777 -ne \
            'BEGIN { @x = @ARGV; @ARGV = () } $d=decode_json($_); exit !grep { $_->{path} eq $x[0] && $_->{roleid} eq $x[1] && ($_->{ugid} eq $x[2] || $_->{ugid} eq "$x[2]!$x[3]") } @$d' \
            "$1" "$2" "$user" "$tok"; then
            act pveum acl delete "$1" --roles "$2" --users "$user" --tokens "$user!$tok"
        fi
    done
    # The --migrate-target grants: the incoming role on /, the target role on each /vms/{vmid}.
    # The --migrate-source grant: the source role on /. The --bridge-acl grant: the bridge role,
    # which nothing else uses, wherever under /sdn/zones it was put.
    pveum acl list --output-format json | perl -MJSON::PP -0777 -ne '
        BEGIN { @x = @ARGV; @ARGV = () }
        $d=decode_json($_);
        for (@$d) {
            next unless $_->{ugid} eq $x[0] || $_->{ugid} eq "$x[0]!$x[1]";
            next unless ($_->{path} eq "/" && ($_->{roleid} eq $x[2] || $_->{roleid} eq $x[4])) || ($_->{path} =~ m{^/vms/\d+$} && $_->{roleid} eq $x[3]) || ($_->{path} =~ m{^/sdn/zones/} && $_->{roleid} eq $x[5]);
            print "$_->{path} $_->{roleid} $_->{type} $_->{ugid}\n";
        }' "$user" "$tok" "$irole" "$trole" "$xrole" "$brole" |
    while read -r path r type ugid; do
        act pveum acl delete "$path" --roles "$r" "--${type}s" "$ugid" </dev/null
    done
    have "/access/users/$user/token/$tok" && act pveum user token remove "$user" "$tok"
    have "/access/users/$user" && act pveum user delete "$user"
    for r in "$role" "$arole" "$srole" "$irole" "$trole" "$xrole" "$brole"; do have "/access/roles/$r" && act pveum role delete "$r"; done
    have "/pools/$pool" && act pveum pool delete "$pool"
    have "/storage/$storage" && act pvesm remove "$storage"
    mountpoint -q "$mnt" && act umount "$mnt"
    if grep -qsx "$img $mnt ext4 loop,nofail 0 0" /etc/fstab; then
        if ((exe)); then say "+ fstab: remove $img line"; sed -i "\\#^$img $mnt ext4 loop,nofail 0 0\$#d" /etc/fstab
        else say "would: remove the $img line from fstab"; fi
    fi
    [[ -e $img ]] && act rm -f "$img"
    [[ -d $mnt ]] && act rmdir "$mnt"
    say "removed"
    exit 0
fi
if have "/storage/$storage"; then
    # Ours only if it is the directory storage on our mount; anything else of that name is not touched.
    ours || { say "ABORT: storage $storage exists but is not the dir storage at $mnt"; exit 1; }
else
    # mkfs only ever runs on a new image or one with no filesystem, so an existing scratch
    # filesystem is never wiped.
    if [[ ! -e $img ]]; then
        need=$((gb << 30)) free=$(( $(stat -f -c '%a * %S' /var/lib) ))
        ((free > need)) || { say "ABORT: /var/lib has $free bytes free, the ${gb}G image needs $need"; exit 1; }
        act fallocate -l "${gb}G" "$img"
        act mkfs.ext4 -q -L "$storage" "$img"
    elif ! blkid "$img" >/dev/null 2>&1; then
        act mkfs.ext4 -q -L "$storage" "$img"
    fi
    [[ -d $mnt ]] || act mkdir -p "$mnt"
    if ! grep -qs "^$img " /etc/fstab; then
        if ((exe)); then say "+ fstab: $img $mnt ext4 loop,nofail"; echo "$img $mnt ext4 loop,nofail 0 0" >>/etc/fstab
        else say "would: add to fstab: $img $mnt ext4 loop,nofail"; fi
    fi
    mountpoint -q "$mnt" || act mount "$mnt"
    act pvesm add dir "$storage" --path "$mnt" --content rootdir,images,vztmpl,backup --is_mountpoint yes --nodes "$node"
fi
# Backups of scratch guests land here too (the OCI update requires a recent one); older runs
# created the storage without that content type.
awk -v s="dir: $storage" '$0 == s {f=1; next} /^[a-z]+: / {f=0} f && /^[[:space:]]+content / && /backup/ {ok=1} END {exit !ok}' /etc/pve/storage.cfg || act pvesm set "$storage" --content rootdir,images,vztmpl,backup
# Reserve the whole image. A no-op once allocated; an image left sparse by an older version of this
# script is completed here, refusing first if the node cannot hold it.
if [[ -e $img ]]; then
    need=$(( (gb << 30) - $(stat -c '%b * %B' "$img") )) free=$(( $(stat -f -c '%a * %S' /var/lib) ))
    if ((need > 0)); then
        ((free > need)) || { say "ABORT: /var/lib has $free bytes free, completing the ${gb}G image needs $need"; exit 1; }
        act fallocate -l "${gb}G" "$img"
    fi
fi
have "/pools/$pool" || act pveum pool add "$pool" --comment "Concord CON-49 harness scratch pool"
if have "/access/roles/$role"; then act pveum role modify "$role" --privs "$privs"; else act pveum role add "$role" --privs "$privs"; fi
if have "/access/roles/$arole"; then act pveum role modify "$arole" --privs "$aprivs"; else act pveum role add "$arole" --privs "$aprivs"; fi
if have "/access/roles/$srole"; then act pveum role modify "$srole" --privs "$sprivs"; else act pveum role add "$srole" --privs "$sprivs"; fi
have "/access/users/$user" || act pveum user add "$user" --comment "Concord CON-49 harness (scratch pool only)"
if have "/access/users/$user/token/$tok"; then
    if ((rotate)); then act pveum user token remove "$user" "$tok"; else say "token $user!$tok exists; kept (no secret written)"; fi
fi
if ((exe)) && ! have "/access/users/$user/token/$tok"; then
    say "+ pveum user token add $user $tok --privsep 1"
    pveum user token add "$user" "$tok" --privsep 1 --comment "Concord CON-49 harness" --output-format json \
        | perl -MJSON::PP -0777 -ne '$d=decode_json($_); print "$d->{\"full-tokenid\"}=$d->{value}\n"'
elif ((!exe)) && { ((rotate)) || ! have "/access/users/$user/token/$tok"; }; then
    say "would: pveum user token add $user $tok --privsep 1 (secret to TOKEN_OUT)"
fi
act pveum acl modify "/pool/$pool" --users "$user" --tokens "$user!$tok" --roles "$role"
act pveum acl modify "/storage/$storage" --users "$user" --tokens "$user!$tok" --roles "$srole"
act pveum acl modify "/nodes/$node" --users "$user" --tokens "$user!$tok" --roles "$arole"
if ((mfirst)); then
    if have "/access/roles/$irole"; then act pveum role modify "$irole" --privs "$iprivs"; else act pveum role add "$irole" --privs "$iprivs"; fi
    act pveum acl modify / --users "$user" --tokens "$user!$tok" --roles "$irole" --propagate 0
    if have "/access/roles/$trole"; then act pveum role modify "$trole" --privs "$tprivs"; else act pveum role add "$trole" --privs "$tprivs"; fi
    for ((id = mfirst; id <= mlast; id++)); do
        act pveum acl modify "/vms/$id" --users "$user" --tokens "$user!$tok" --roles "$trole"
    done
    if [[ $bacl != - ]]; then
        if have "/access/roles/$brole"; then act pveum role modify "$brole" --privs "$bprivs"; else act pveum role add "$brole" --privs "$bprivs"; fi
        act pveum acl modify "$bacl" --users "$user" --tokens "$user!$tok" --roles "$brole"
    fi
fi
if ((msource)); then
    if have "/access/roles/$xrole"; then act pveum role modify "$xrole" --privs "$xprivs"; else act pveum role add "$xrole" --privs "$xprivs"; fi
    act pveum acl modify / --users "$user" --tokens "$user!$tok" --roles "$xrole" --propagate 0
fi
# Harness grants anywhere else under /storage, or the pool role left on the scratch storage, go.
pveum acl list --output-format json | perl -MJSON::PP -0777 -ne '
    BEGIN { @x = @ARGV; @ARGV = () }
    $d=decode_json($_);
    for (@$d) {
        next unless $_->{path} =~ m{^/storage/} && ($_->{ugid} eq $x[0] || $_->{ugid} eq "$x[0]!$x[1]");
        next if $_->{path} eq "/storage/$x[2]" && $_->{roleid} eq $x[3];
        print "$_->{path} $_->{roleid} $_->{type} $_->{ugid}\n";
    }' "$user" "$tok" "$storage" "$srole" |
while read -r path r type ugid; do
    act pveum acl delete "$path" --roles "$r" "--${type}s" "$ugid" </dev/null
done
EOS

# One argument list for every call: the remote half reads all of them under `set -u`.
args=("$node" "$S_STORAGE" "$S_POOL" "$S_USER" "$S_TOKEN" "$S_ROLE" "$S_AUDIT_ROLE" "$S_PRIVS" "$S_STORE_ROLE" "$S_STORE_PRIVS" "$S_STORE_GB" "$remove" "$S_AUDIT_PRIVS" "$mfirst" "$mlast" "$S_INCOMING_ROLE" "$S_INCOMING_PRIVS" "$S_TARGET_ROLE" "$S_TARGET_PRIVS" "$msource" "$S_SOURCE_ROLE" "$S_SOURCE_PRIVS" "$S_BRIDGE_ROLE" "$S_BRIDGE_PRIVS" "$bacl")
if ((!exe)); then
    remote 0 0 "${args[@]}" <<<"$REMOTE" >/dev/null
    echo "dry run: nothing changed. Re-run with --execute." >&2
    exit 0
fi
if ((remove)); then
    remote 1 0 "${args[@]}" <<<"$REMOTE" >/dev/null
    exit 0
fi
tmp=$(umask 077 && mktemp "$out.XXXXXX")
trap 'rm -f "$tmp"' EXIT
remote 1 "$rotate" "${args[@]}" <<<"$REMOTE" >"$tmp"
if [[ -s $tmp ]]; then
    grep -Eqx "${S_USER//./\\.}!${S_TOKEN}=[0-9a-f-]{36}" "$tmp" || { echo "ABORT: unexpected token output (not written)" >&2; exit 1; }
    chmod 600 "$tmp" && mv -f "$tmp" "$out"
    echo "token written to $out (mode 600)" >&2
fi
