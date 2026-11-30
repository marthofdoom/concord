#!/usr/bin/env bash
# PVE-side confinement for the CON-49 harness, on ONE nested node: a pool, a role, and a user+token
# whose rights are granted on that pool, one scratch storage and (read-only) the node itself.
# Nothing on /, /vms or any other storage. The harness's own guard is the first line; this is the
# second, so a bug in the guard still cannot reach a guest outside the pool.
#
#   scratch-acl.sh [--execute] [--rotate] NODE_VMID TOKEN_OUT
#
#   NODE_VMID  the nested node's VMID on the outer host (VMID_MIN..VMID_MAX in lib.sh)
#   TOKEN_OUT  file to write USER@REALM!TOKENID=SECRET to (mode 0600); must not exist unless --rotate
#
# Dry run by default: prints what it would do. --execute applies it; it is idempotent, and an
# existing token is kept (no secret is written) unless --rotate replaces it. Reaches the node over
# SSH with the estate key from testbed/site.env; the secret travels on the SSH channel's stdout
# straight into TOKEN_OUT and is never printed.
#
# The storage is the harness's own: a directory storage `concord-scratch` on an ext4 filesystem in a
# fixed-size image file, loop-mounted with is_mountpoint set. Datastore.AllocateSpace lets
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
S_STORE_GB=16
S_PRIVS=VM.Allocate,VM.Audit,VM.PowerMgmt,VM.Config.Disk,VM.Config.CPU,VM.Config.Memory,VM.Config.Network,VM.Config.Options
S_STORE_PRIVS=Datastore.AllocateSpace,Datastore.Audit

usage() { echo "usage: scratch-acl.sh [--execute] [--rotate] NODE_VMID TOKEN_OUT" >&2; exit 2; }
exe=0 rotate=0
while [[ ${1:-} == --* ]]; do
    case $1 in --execute) exe=1 ;; --rotate) rotate=1 ;; *) usage ;; esac
    shift
done
[[ $# -eq 2 ]] || usage
vmid=$1 out=$2
in_range "$vmid" || { echo "ABORT: $vmid is not a nested node VMID ($VMID_MIN-$VMID_MAX)" >&2; exit 1; }
[[ $out == /* && -d $(dirname "$out") ]] || { echo "ABORT: TOKEN_OUT must be an absolute path in an existing directory" >&2; exit 1; }
if ((exe)) && [[ -e $out ]] && ((!rotate)); then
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
exe=$1 rotate=$2 node=$3 storage=$4 pool=$5 user=$6 tok=$7 role=$8 arole=$9 privs=${10} srole=${11} sprivs=${12} gb=${13}
say() { echo "$*" >&2; }
act() { if ((exe)); then say "+ $*"; "$@" >&2; else say "would: $*"; fi; }
[[ $(hostname) == "$node" ]] || { say "ABORT: host is $(hostname), expected $node"; exit 1; }
have() { pvesh get "$1" --output-format json >/dev/null 2>&1; }
img=/var/lib/$storage.img mnt=/mnt/$storage
if have "/storage/$storage"; then
    # Ours only if it is the directory storage on our mount; anything else of that name is not touched.
    pvesh get "/storage/$storage" --output-format json | perl -MJSON::PP -0777 -ne \
        'BEGIN { @x = @ARGV; @ARGV = () } $d=decode_json($_); exit !($d->{type} eq "dir" && $d->{path} eq $x[0])' "$mnt" \
        || { say "ABORT: storage $storage exists but is not the dir storage at $mnt"; exit 1; }
else
    # A sparse image: the cap is its size, not space taken up front. mkfs only ever runs on a new
    # image or one with no filesystem, so an existing scratch filesystem is never wiped.
    if [[ ! -e $img ]]; then
        act truncate -s "${gb}G" "$img"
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
    act pvesm add dir "$storage" --path "$mnt" --content rootdir,images,vztmpl --is_mountpoint yes --nodes "$node"
fi
have "/pools/$pool" || act pveum pool add "$pool" --comment "Concord CON-49 harness scratch pool"
if have "/access/roles/$role"; then act pveum role modify "$role" --privs "$privs"; else act pveum role add "$role" --privs "$privs"; fi
if have "/access/roles/$arole"; then act pveum role modify "$arole" --privs Sys.Audit; else act pveum role add "$arole" --privs Sys.Audit; fi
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

if ((!exe)); then
    remote 0 0 "$node" "$S_STORAGE" "$S_POOL" "$S_USER" "$S_TOKEN" "$S_ROLE" "$S_AUDIT_ROLE" "$S_PRIVS" "$S_STORE_ROLE" "$S_STORE_PRIVS" "$S_STORE_GB" <<<"$REMOTE" >/dev/null
    echo "dry run: nothing changed. Re-run with --execute." >&2
    exit 0
fi
tmp=$(umask 077 && mktemp "$out.XXXXXX")
trap 'rm -f "$tmp"' EXIT
remote 1 "$rotate" "$node" "$S_STORAGE" "$S_POOL" "$S_USER" "$S_TOKEN" "$S_ROLE" "$S_AUDIT_ROLE" "$S_PRIVS" "$S_STORE_ROLE" "$S_STORE_PRIVS" "$S_STORE_GB" <<<"$REMOTE" >"$tmp"
if [[ -s $tmp ]]; then
    grep -Eqx "${S_USER//./\\.}!${S_TOKEN}=[0-9a-f-]{36}" "$tmp" || { echo "ABORT: unexpected token output (not written)" >&2; exit 1; }
    chmod 600 "$tmp" && mv -f "$tmp" "$out"
    echo "token written to $out (mode 600)" >&2
fi
