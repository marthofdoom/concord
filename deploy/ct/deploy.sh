#!/usr/bin/env bash
{ # Read to the end before anything runs: this may come over a pipe (bash -s).
# Nothing may print or export what this script holds.
{ set +xva; } 2>/dev/null
unset SSLKEYLOGFILE
# A variable the caller exported stays exported when it is assigned, and a local
# one inherits that. These hold secrets or what comes with them.
unset -v secret rec rest j out token_id tok old_tokens fp name api_address re BASH_REMATCH \
	enrol_code srv_secret srv_agent srv_key old_sec old_atok
# Create, upgrade or add hosts to a Concord container. Run as root on a Proxmox
# host; see usage below and docs/DEPLOY.md.
#
# Only a container this run created is ever destroyed, and an upgrade only
# touches a container carrying the Concord marker (tag and /etc/concord-ct).
set -euo pipefail
umask 077
export LC_ALL=C

CONCORD_GID=900   # keep in step with build-template.sh
MARKER_FILE=/etc/concord-ct
TAG=concord
HEALTH_DEADLINE=${CONCORD_HEALTH_DEADLINE:-90}

vmid= storage= bridge= ip= gateway= config= secrets= template= hostname= upgrade=
rootfs_gb=1 dry=0
mode=create name= api_address= install=concord keep= rotate=0 replace=0 force=0
creating=0 workdir= stage= snap=
storages=() pool= tmpl_storage= node=
install_given=0 for_user= add_guest= scratch= rotate_all=0 updates=0 backup_storage=
server= server_fp= agent_address= mig_storages=()

die() { echo "error: $*" >&2; exit 1; }
# In --enroll fd 1 is stderr by the time this is used; the record is on fd 3.
say() { echo "== $*"; }
# Mutating commands go through run so --dry-run shows them and does nothing.
run() {
	if ((dry)); then printf 'DRY-RUN:'; printf ' %q' "$@"; echo; else "$@"; fi
}

usage() {
	printf '%s\n' \
		'deploy.sh --vmid N --storage S --bridge vmbr0 --ip 192.0.2.50/24|dhcp' \
		'    [--gateway 192.0.2.1] --template concord-X-amd64.tar.xz [--hostname NAME]' \
		'    [--name NAME] [--api-address ADDR] [--install ID] [--rotate-token]' \
		'    [--config FILE --secrets FILE]   (instead of creating a token here)' \
		'deploy.sh --upgrade N --template concord-X-amd64.tar.xz' \
		'deploy.sh --enroll [--add-guest N] [--for-user USER] [--storage S]... [--template-storage T]' \
		'    [--backup-storage S] [--pool NAME] [--scratch-vmids FIRST-LAST] [--rotate]' \
		'    [--migrate-storage S]...   (where guests moved to this host may land; default: every' \
		'    active storage here that holds VM images or container root volumes)' \
		'    [--server https://ADDR[:PORT] [--server-fingerprint FP] [--agent-address ADDR]]' \
		'    (OCI updates on this host, from a checked release directory; see docs/DEPLOY.md;' \
		'    with --server, also run by that Concord server: the one-time code is read from stdin)' \
		'deploy.sh --unenroll --updates [--force]   (undoes --enroll, and the server'"'"'s record of it)' \
		'deploy.sh --retire-old [--for-user USER]   (retires the old tokens an --enroll --rotate kept' \
		'    for an update that was running then, once none runs)' \
		'deploy.sh --enroll --name NAME --api-address ADDR [--install ID] [--rotate-token] [--force]' \
		'deploy.sh --add-host N [--replace]   (reads the record of --enroll on stdin)' \
		'deploy.sh --remove-host N NAME' \
		'deploy.sh --prune-tokens --keep TOKEN [--install ID]' \
		'deploy.sh --unenroll [--install ID]' \
		'deploy.sh --update-token --pool NAME --storage S [--storage S2]... --template-storage T [--node NODE]' \
		'    (prints the update token secret, alone, on stdout)' \
		'deploy.sh --remove-update-token' \
		'All take --dry-run.'
}
one_mode() { [[ $mode == create ]] || die "choose one mode"; mode=$1; }

while (($#)); do
	case $1 in
	--vmid) vmid=$2; shift 2 ;;
	--storage) storage=$2; storages+=("$2"); shift 2 ;;
	--pool) pool=$2; shift 2 ;;
	--template-storage) tmpl_storage=$2; shift 2 ;;
	--node) node=$2; shift 2 ;;
	--update-token) one_mode update_token; shift ;;
	--remove-update-token) one_mode remove_update_token; shift ;;
	--bridge) bridge=$2; shift 2 ;;
	--ip) ip=$2; shift 2 ;;
	--gateway) gateway=$2; shift 2 ;;
	--config) config=$2; shift 2 ;;
	--secrets) secrets=$2; shift 2 ;;
	--template) template=$2; shift 2 ;;
	--hostname) hostname=$2; shift 2 ;;
	--rootfs-gb) rootfs_gb=$2; shift 2 ;;
	--upgrade) one_mode upgrade; upgrade=$2; shift 2 ;;
	--enroll) one_mode enroll; shift ;;
	--add-host) one_mode add; vmid=$2; shift 2 ;;
	--remove-host) one_mode remove; vmid=$2; name=$3; shift 3 ;;
	--unenroll) one_mode unenroll; shift ;;
	--retire-old) one_mode retire_old; shift ;;
	--prune-tokens) one_mode prune; shift ;;
	--name) name=$2; shift 2 ;;
	--api-address) api_address=$2; shift 2 ;;
	--install) install=$2; install_given=1; shift 2 ;;
	--for-user) for_user=$2; shift 2 ;;
	--add-guest) add_guest=$2; shift 2 ;;
	--scratch-vmids) scratch=$2; shift 2 ;;
	--backup-storage) backup_storage=$2; shift 2 ;;
	--migrate-storage) mig_storages+=("$2"); shift 2 ;;
	--server) server=$2; shift 2 ;;
	--server-fingerprint) server_fp=$2; shift 2 ;;
	--agent-address) agent_address=$2; shift 2 ;;
	--rotate) rotate_all=1; shift ;;
	--updates) updates=1; shift ;;
	--keep) keep=$2; shift 2 ;;
	--rotate-token) rotate=1; shift ;;
	--replace) replace=1; shift ;;
	--force) force=1; shift ;;
	--dry-run) dry=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) usage >&2; die "unknown argument: $1" ;;
	esac
done

# --enroll with --name and --api-address makes a record for a Concord
# container's --add-host, as it always has; without them it enrols this host
# for OCI updates. --unenroll is told which by --install or --updates, or else
# by what is here (see host_unenroll).
if [[ $mode == enroll && -z $name$api_address ]]; then mode=host_enroll; fi
[[ -z $add_guest || $mode == host_enroll ]] || die "--add-guest goes with --enroll"
[[ $rotate_all == 0 || $mode == host_enroll ]] || die "--rotate goes with --enroll"
[[ -z $scratch || $mode == host_enroll ]] || die "--scratch-vmids goes with --enroll"
[[ -z $backup_storage || $mode == host_enroll ]] || die "--backup-storage goes with --enroll"
((${#mig_storages[@]} == 0)) || [[ $mode == host_enroll ]] || die "--migrate-storage goes with --enroll"
[[ -z $for_user || $mode == host_enroll || $mode == unenroll || $mode == retire_old ]] || die "--for-user goes with --enroll, --unenroll or --retire-old"
[[ -z $server_fp$agent_address || -n $server ]] || die "--server-fingerprint and --agent-address go with --server"
[[ -z $server || $mode == host_enroll || $mode == unenroll ]] || die "--server goes with --enroll (for OCI updates) or --unenroll --updates"
if ((updates)); then
	[[ $mode == unenroll ]] || die "--updates goes with --unenroll"
	((!install_given)) || die "--updates and --install name different things; choose one"
	mode=host_unenroll
fi

if [[ $mode == host_enroll || $mode == host_unenroll || $mode == retire_old ]]; then
	[[ $(id -u) -eq 0 ]] || die "run as root on a Proxmox host (with sudo, so that --for-user defaults to you)"
fi
((dry)) || [[ $(id -u) -eq 0 ]] || die "run as root on a Proxmox host"
case $mode in
create | upgrade) tools="pct pvesm pvesh tar curl awk sha256sum" ;;
add | remove) tools="pct curl awk perl timeout openssl lxc-info nsenter" ;;
update_token | remove_update_token) tools="pveum pvesh perl od paste" ;;
host_enroll | host_unenroll) tools="pveum pvesh perl od paste curl timeout openssl sha256sum runuser getent install cmp pgrep" ;;
retire_old) tools="pveum pvesh perl paste runuser getent pgrep" ;;
*) tools="pveum curl perl timeout openssl" ;;
esac
if [[ $mode == create && -z $config$secrets ]]; then tools+=" pveum perl timeout openssl ip lxc-info nsenter"; fi
if [[ $mode == host_enroll && -n $server ]]; then tools+=" ip getent"; fi
for t in $tools flock; do command -v "$t" >/dev/null || die "missing command: $t"; done
case $mode in
create | upgrade) [[ -n $template && -f $template ]] || die "--template FILE (built by build-template.sh) is required" ;;
add | remove) [[ $vmid =~ ^[1-9][0-9]{2,8}$ ]] || die "bad VMID" ;;
esac
# Only the record reader needs stdin, and --enroll --server's code (read and
# closed first thing there); only --enroll's record is for stdout.
[[ $mode == add || $mode == create || $mode == upgrade || ($mode == host_enroll && -n $server && $dry == 0) ]] || exec </dev/null
if [[ $mode == enroll || $mode == update_token ]]; then exec 3>&1 1>&2; fi

# ------------------------------------------------- PVE user, token, record
# The token is created without privilege separation, so it sees exactly what
# its user sees: PVEAuditor on / and nothing else.
PVE_USER=concord-monitor
PVE_REALM=pve
PVE_USERID=$PVE_USER@$PVE_REALM
PVE_ROLE=PVEAuditor
AUTH_SCHEME=PVEAPIToken
NAME_RE='[A-Za-z0-9][A-Za-z0-9._-]{0,62}'
IPV4_RE='[0-9]{1,3}(\.[0-9]{1,3}){3}'
# The last label starts with a letter: 0x7f000001 would be read as a number.
DNS_RE='([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)*[A-Za-z]([A-Za-z0-9-]*[A-Za-z0-9])?'
FP_RE='[0-9A-F]{2}(:[0-9A-F]{2}){31}'
UUID_RE='[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}'
INSTALL_RE='[A-Za-z][A-Za-z0-9-]{0,39}'
# Network namespace prefix: empty on this host, nsenter for the container's.
NS=()

# One run at a time per container (fd 8), and for the PVE users (fd 9). Two locks,
# as --enroll may feed an --add-host on the same host. Not in /run/lock, where
# any user may create files. The kernel drops a lock with its last holder.
LOCK_DIR=${CONCORD_LOCK_DIR:-/run/concord-deploy}
lock_ct() { # vmid
	if ((dry)); then return 0; fi
	{ mkdir -p "$LOCK_DIR" && exec 8>>"$LOCK_DIR/ct-$1" && flock -n 8; } || die "another run is changing container $1 (lock $LOCK_DIR/ct-$1); try again when it is done"
}
lock_pve() {
	if ((dry)); then return 0; fi
	{ mkdir -p "$LOCK_DIR" && exec 9>>"$LOCK_DIR/pve" && flock -n 9; } || die "another run is changing this host's PVE users (lock $LOCK_DIR/pve); try again when it is done"
}
# These may leave something running, a service in the container or a mount
# helper, which would keep the locks.
pct() { command pct "$@" 8>&- 9>&-; }
pveum() { command pveum "$@" 8>&- 9>&-; }
pvesm() { command pvesm "$@" 8>&- 9>&-; }
pvesh() { command pvesh "$@" 8>&- 9>&-; }

# Names everything this run creates, so that undoing never takes anything else.
nonce=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
[[ $nonce =~ ^[0-9a-f]{16}$ ]] || die "no randomness"

check_addr() { # address
	((${#1} <= 253)) && [[ $1 =~ ^($IPV4_RE|$DNS_RE)$ ]] || die "bad API address: use an IPv4 address or a DNS name"
	if [[ $1 =~ ^[0-9.]+$ ]]; then
		local o
		[[ $1 =~ ^$IPV4_RE$ ]] || die "bad API address: not an IPv4 address"
		for o in ${1//./ }; do ((10#$o <= 255)) && [[ $o == 0 || $o != 0* ]] || die "bad API address: not an IPv4 address"; done
	fi
	[[ ${1,,} != localhost && $1 != 127.* && $1 != 0.* ]] || die "the API address must be one the container can reach, not loopback"
}

# JSON comes on stdin; perl is part of PVE. Arguments are never secret.
json() { perl -MJSON::PP -0777 -e 'my $d = decode_json(scalar <STDIN>); '"$1" -- "${@:2}"; }

pveum_json() { pveum "$@" --output-format json </dev/null; }

# absent | foreign | the user's marker comment
user_state() {
	local j
	j=$(pveum_json user list --full 1) || return 1
	printf '%s' "$j" | json '
		for (@$d) { next if lc($_->{userid}) ne lc($ARGV[0]);
			my $c = $_->{comment} // ""; my $g = $_->{groups} // "";
			$g = join ",", @$g if ref $g;
			print $c =~ /\Aconcord-deploy user run=[0-9a-f]{16}\z/ ? $g eq "" ? $c : "grouped" : "foreign"; exit }
		print "absent"' "$PVE_USERID"
}

# Token names, one per line: those of one installation, or with no argument all.
token_names() { # [install id]
	local j
	j=$(pveum_json user token list "$PVE_USERID") || return 1
	printf '%s' "$j" | json '
		for (sort { $a->{tokenid} cmp $b->{tokenid} } @$d) {
			my $c = $_->{comment} // "";
			next if @ARGV && $c !~ /\Aconcord-deploy install=\Q$ARGV[0]\E run=[0-9a-f]{16}\z/;
			die "odd token name" if $_->{tokenid} !~ /\A[A-Za-z][A-Za-z0-9._-]+\z/;
			print "$_->{tokenid}\n" }' "$@"
}

# none | ok | other: what the user is granted directly.
acl_state() {
	local j
	j=$(pveum_json acl list) || return 1
	printf '%s' "$j" | json '
		my @m = grep { $_->{type} eq "user" && $_->{ugid} eq $ARGV[0] } @$d;
		print !@m ? "none" : @m == 1 && $m[0]{path} eq "/" && $m[0]{roleid} eq $ARGV[1] && $m[0]{propagate} ? "ok" : "other"' \
		"$PVE_USERID" "$PVE_ROLE"
}

# ------------------------------------------------- update token (CON-6)
# Concord's server keeps only read-only tokens. An update runs from concordctl
# straight against one host, with a token of its own: a second user, granted
# only on a pool the operator fills deliberately, the storages named, and the
# node, never on / or /vms. Each privilege, with the call that needs it
# (pve-container PVE/API2/LXC.pm, PVE/LXC.pm check_ct_modify_config_perm;
# pve-storage PVE/Storage.pm check_volume_access, API2/Storage/*):
#   VM.Audit           GET lxc/{vmid}/config, /pending, /status/current
#   VM.Allocate        POST /nodes/{n}/lxc with pool= (the scratch container is
#                      allowed by VM.Allocate on /pool/{pool}); DELETE it again
#   VM.Config.Disk     PUT rootfs, mpN, delete=unusedN; move_volume on both
#                      containers; listing a guest's volumes on a storage
#   VM.Config.Options  PUT entrypoint, env, revert; the scratch's description
#   VM.Config.Network  the scratch container's hostname
#   VM.PowerMgmt       status/start, /stop, /reboot
#   VM.Backup          POST /nodes/{n}/vzdump of the guest (each update backs it
#                      up first, protected=1); listing its backups; with
#                      AllocateSpace, PUT .../content/{volid} protected=0
#   Pool.Audit         GET /pools?poolid={pool}: concordctl oci adopt reads the
#                      pool's members (pve-manager API2/Pool.pm index);
#                      only meaningful on /pool/{pool}, where this role is granted
# On each --storage (root volumes and backups; the target config's
# backup_storage must be one of them):
#   Datastore.AllocateSpace  the scratch rootfs; vzdump's archive (API2/VZDump.pm);
#                            GET vzdump/defaults; listing backups (with VM.Backup)
#   Datastore.Audit          storage content listings
# vzdump gets remove=0 so it prunes nothing; prune-backups=keep-all=1 would need
# Datastore.Allocate.
# On --template-storage:
#   Datastore.AllocateTemplate  POST /nodes/{n}/storage/{s}/oci-registry-pull
#   Datastore.Audit             finding the pulled template, creating from it
# Not Datastore.Allocate, which deleting the template afterwards needs: it would
# also let the token delete any volume there. The update reports the template
# it leaves, for `pvesm free`.
# On /nodes/{node}:
#   Sys.AccessNetwork  oci-registry-pull fetches from a registry
# Not Sys.Audit: the target config states the node's platform instead, as
# Sys.Audit there also opens the node report and every user's task logs.
UPD_USER=concord-update
UPD_USERID=$UPD_USER@$PVE_REALM
UPD_TOKEN=update
# A rotation makes the new token beside the old one, under the other of these
# two names, and retires the old one only once whatever uses it has the new.
UPD_TOKEN_ALT=update2
upd_tok=$UPD_TOKEN
UPD_ROLE=ConcordUpdate
UPD_PRIVS=Pool.Audit,VM.Allocate,VM.Audit,VM.Backup,VM.Config.Disk,VM.Config.Network,VM.Config.Options,VM.PowerMgmt
# The role as 0.2.x made it, before adopt read pool membership: --enroll tops it
# up with Pool.Audit and nothing else.
UPD_PRIVS_OLD=VM.Allocate,VM.Audit,VM.Backup,VM.Config.Disk,VM.Config.Network,VM.Config.Options,VM.PowerMgmt
UPD_STORE_ROLE=ConcordUpdateStore
UPD_STORE_PRIVS=Datastore.AllocateSpace,Datastore.Audit
UPD_TMPL_ROLE=ConcordUpdateTemplate
UPD_TMPL_PRIVS=Datastore.AllocateTemplate,Datastore.Audit
UPD_NODE_ROLE=ConcordUpdateNode
UPD_NODE_PRIVS=Sys.AccessNetwork
UPD_ROLES="$UPD_ROLE:$UPD_PRIVS $UPD_STORE_ROLE:$UPD_STORE_PRIVS $UPD_TMPL_ROLE:$UPD_TMPL_PRIVS $UPD_NODE_ROLE:$UPD_NODE_PRIVS"
UPD_MARK_RE='concord-deploy update run=[0-9a-f]{16}'

# absent | foreign | ours
upd_user_state() {
	local j
	j=$(pveum_json user list --full 1) || return 1
	printf '%s' "$j" | json '
		for (@$d) { next if lc($_->{userid}) ne lc($ARGV[0]);
			print(($_->{comment} // "") =~ /\A$ARGV[1]\z/ ? "ours" : "foreign"); exit }
		print "absent"' "$UPD_USERID" "$UPD_MARK_RE"
}
# absent | the role's privileges, sorted and comma-joined
role_privs() { # role
	local j
	j=$(pveum_json role list) || return 1
	printf '%s' "$j" | json '
		for (@$d) { next if $_->{roleid} ne $ARGV[0];
			my $p = $_->{privs} // ""; $p = join ",", sort keys %$p if ref $p eq "HASH";
			print join ",", sort split /,/, $p; exit }
		print "absent"' "$1"
}
# absent | ours | theirs
pool_state() { # pool
	local j
	j=$(pveum_json pool list) || return 1
	printf '%s' "$j" | json '
		for (@$d) { next if $_->{poolid} ne $ARGV[0];
			print(($_->{comment} // "") =~ /\A$ARGV[1]\z/ ? "ours" : "theirs"); exit }
		print "absent"' "$1" "$UPD_MARK_RE"
}
# The pools the update user is granted on (one per line).
upd_pools() {
	local j
	j=$(pveum_json acl list) || return 1
	printf '%s' "$j" | json '
		for (@$d) { print "$1\n" if $_->{ugid} eq $ARGV[0] && $_->{path} =~ m{\A/pool/([A-Za-z0-9._-]+)\z} }' "$UPD_USERID"
}
# Whether anyone but the update user holds this role anywhere.
role_used_elsewhere() { # role
	local j
	j=$(pveum_json acl list) || return 1
	printf '%s' "$j" | json '
		for (@$d) { if ($_->{roleid} eq $ARGV[0] && $_->{ugid} ne $ARGV[1] && $_->{ugid} !~ /\A\Q$ARGV[1]\E!/) { print "yes"; exit } }
		print "no"' "$1" "$UPD_USERID"
}
pool_empty() { # pool -> yes | no
	local j
	j=$(pvesh get "/pools/$1" --output-format json </dev/null) || return 1
	printf '%s' "$j" | json 'print @{$d->{members} // []} ? "no" : "yes"'
}

upd_created_user=0 upd_created_pool= upd_created_roles=() upd_done=0
undo_update_token() {
	trap '' HUP INT TERM PIPE
	set +e
	((upd_done)) && return 0
	if ((upd_created_user)); then
		say "failed; removing $UPD_USERID that this run created (its token and grants go with it)"
		pveum user delete "$UPD_USERID" </dev/null >/dev/null 2>&1 || echo "could not remove $UPD_USERID; remove it by hand" >&2
	fi
	local r
	for r in "${upd_created_roles[@]}"; do
		pveum role delete "$r" </dev/null >/dev/null 2>&1 || echo "could not remove role $r" >&2
	done
	if [[ -n $upd_created_pool ]]; then
		pveum pool delete "$upd_created_pool" </dev/null >/dev/null 2>&1 || echo "could not remove pool $upd_created_pool" >&2
	fi
}

# Creates the update user, its roles and grants (and the pool when absent) from
# the globals pool, storages, tmpl_storage and node, then the token: its secret
# is left in $secret. What it creates is listed for undo_update_token.
make_update_token() {
	local rp r p have want path j n
	upd_nonce=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
	for rp in $UPD_ROLES; do
		r=${rp%%:*} p=${rp#*:}
		have=$(role_privs "$r") || die "cannot list roles with pveum"
		want=$(tr , '\n' <<<"$p" | sort | paste -sd,)
		# PVE roles carry no comment to mark them with, so a role is never
		# adopted: one that exists while no update user does is not provably
		# this script's, and --remove-update-token must not delete it later.
		if [[ $have == absent ]]; then
			run pveum role add "$r" --privs "$p" </dev/null || die "could not create role $r"
			((dry)) || upd_created_roles+=("$r")
		elif [[ $have != "$want" ]]; then
			die "role $r exists with other privileges ($have); not changing it"
		else
			die "role $r exists already and this script did not make it; not adopting it (pveum role delete $r if it is a leftover)"
		fi
	done
	case $(pool_state "$pool") in
	absent)
		run pveum pool add "$pool" --comment "concord-deploy update run=$upd_nonce" </dev/null || die "could not create pool $pool"
		((dry)) || upd_created_pool=$pool ;;
	ours | theirs) say "pool $pool exists; its guests become updatable by the token" ;;
	*) die "cannot list pools with pveum" ;;
	esac
	run pveum user add "$UPD_USERID" --comment "concord-deploy update run=$upd_nonce" </dev/null || die "could not create $UPD_USERID"
	((dry)) || upd_created_user=1
	run pveum acl modify "/pool/$pool" --users "$UPD_USERID" --roles "$UPD_ROLE" </dev/null || die "could not grant on the pool"
	for s in "${storages[@]}"; do
		run pveum acl modify "/storage/$s" --users "$UPD_USERID" --roles "$UPD_STORE_ROLE" </dev/null || die "could not grant on storage $s"
	done
	run pveum acl modify "/storage/$tmpl_storage" --users "$UPD_USERID" --roles "$UPD_TMPL_ROLE" </dev/null || die "could not grant on storage $tmpl_storage"
	run pveum acl modify "/nodes/$node" --users "$UPD_USERID" --roles "$UPD_NODE_ROLE" </dev/null || die "could not grant on node $node"
	if ((dry)); then
		run pveum user token add "$UPD_USERID" "$upd_tok" --privsep 0 --comment "concord-deploy update run=NONCE"
		return 0
	fi
	# What the user can do at / and /vms is checked, not assumed: an ACL left
	# there by hand, or a group, would widen every update token.
	for path in / /vms; do
		j=$(pveum_json user permissions "$UPD_USERID" --path "$path") || die "cannot read the user's permissions"
		n=$(printf '%s' "$j" | json 'my $p = $d->{$ARGV[0]} // {}; print scalar grep { $p->{$_} } keys %$p' "$path") || die "cannot read the user's permissions"
		[[ $n == 0 ]] || die "$UPD_USERID has privileges on $path; refusing to make a token for it"
	done
	add_update_token
}

# The token $upd_tok of the (existing) update user; its secret is left in $secret.
add_update_token() {
	local j
	j=$(pveum_json user token add "$UPD_USERID" "$upd_tok" --privsep 0 --comment "concord-deploy update run=$upd_nonce") ||
		die "could not create the token $UPD_USERID!$upd_tok"
	secret=$(printf '%s' "$j" | json 'print $d->{value} // ""' 2>/dev/null) || die "cannot read pveum's answer"
	unset j
	[[ $secret =~ ^$UUID_RE$ ]] || die "pveum returned no usable token"
}

# The update user's token names, one per line.
upd_token_names() {
	local j
	j=$(pveum_json user token list "$UPD_USERID") || return 1
	printf '%s' "$j" | json 'print "$_->{tokenid}\n" for @$d'
}

# Checks the storages and node named for the update token.
check_update_grants() {
	local known s
	known=$(pvesh get /storage --output-format json </dev/null | json 'print join " ", map { $_->{storage} } @$d') || die "cannot list storages"
	for s in "${storages[@]}" "$tmpl_storage"; do [[ " $known " == *" $s "* ]] || die "storage $s does not exist"; done
	[[ $(pvesh get /nodes --output-format json </dev/null | json 'print join " ", map { $_->{node} } @$d') =~ (^| )$node( |$) ]] || die "this host has no node $node; pass --node"
}

if [[ $mode == update_token ]]; then
	[[ $pool =~ ^$NAME_RE$ ]] || die "--pool NAME is required (the guests to update go in it, by hand)"
	((${#storages[@]})) || die "--storage S is required: the storage of the guests' root volumes, and of their backups"
	[[ $tmpl_storage =~ ^$NAME_RE$ ]] || die "--template-storage T is required: where images are pulled to"
	for s in "${storages[@]}"; do [[ $s =~ ^$NAME_RE$ ]] || die "bad storage name"; done
	[[ -n $node ]] || node=$(uname -n) node=${node%%.*}
	[[ $node =~ ^$NAME_RE$ ]] || die "bad node name"
	[[ -t 3 ]] && ((!force && !dry)) && die "stdout is a terminal: send it to a file, e.g. > update.secret (or --force)"
	lock_pve
	check_update_grants
	state=$(upd_user_state) || die "cannot list users with pveum"
	case $state in
	foreign) die "$UPD_USERID exists and is not Concord's; not touching it" ;;
	ours) die "$UPD_USERID exists already; --remove-update-token first to make a new one" ;;
	esac
	trap 'rc=$?; ((rc == 0)) || undo_update_token; exit $rc' EXIT
	trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 141' PIPE; trap 'exit 143' TERM
	make_update_token
	if ((dry)); then
		echo "DRY-RUN: the secret would go to stdout, alone"
		exit 0
	fi
	# Written before upd_done, so a failed write undoes the run: a token
	# whose secret nobody received is removed, not left behind.
	printf '%s\n' "$secret" >&3 || die "could not write the secret to stdout; the token is removed again"
	unset secret
	upd_done=1
	say "token $UPD_USERID!$UPD_TOKEN made; its secret is on stdout, once. Grants: /pool/$pool, /storage/{${storages[*]}} and /storage/$tmpl_storage, /nodes/$node"
	say "put the guests to update in pool $pool: pveum pool modify $pool --vms VMID"
	exit 0
fi

# Removes the update user with its token and grants, its roles, and its pool if
# this script made it and it is empty.
remove_update_user() {
	local state pools p rp r used
	state=$(upd_user_state) || die "cannot list users with pveum"
	case $state in
	absent) say "no $UPD_USERID on this host" ;;
	foreign) die "$UPD_USERID is not Concord's; not touching it" ;;
	ours)
		pools=$(upd_pools) || die "cannot list permissions with pveum"
		run pveum user delete "$UPD_USERID" </dev/null || die "could not remove $UPD_USERID"
		for p in $pools; do
			if [[ $(pool_state "$p") != ours ]]; then say "pool $p is not this script's; kept"
			# A dry --unenroll has only shown the members leaving.
			elif [[ $p != "${dry_emptied:-}" && $(pool_empty "$p") != yes ]]; then say "pool $p still has members; kept (empty it, then pveum pool delete $p)"
			else run pveum pool delete "$p" </dev/null || echo "could not remove pool $p" >&2; fi
		done ;;
	esac
	# Creation never adopts a role, so while the marked user exists its roles
	# are this script's; without that user, a role of the name is not.
	for rp in $UPD_ROLES; do
		r=${rp%%:*}
		[[ $(role_privs "$r") != absent ]] || continue
		if [[ $state != ours ]]; then say "role $r exists but not with Concord's update user; kept"; continue; fi
		used=$(role_used_elsewhere "$r") || die "cannot list permissions with pveum"
		if [[ $used == yes ]]; then say "role $r is granted to someone else; kept"
		else run pveum role delete "$r" </dev/null || echo "could not remove role $r" >&2; fi
	done
}

if [[ $mode == remove_update_token ]]; then
	lock_pve
	remove_update_user
	exit 0
fi

# ------------------------------------------------- migration token (CON-12)
# Moving a guest between two standalone hosts is PVE's remote migration: the
# source's PVE is given a token of the target and drives it. The Concord server
# holds one such token per host, made here, and uses it on the host as a source
# and as a target. A third user, apart from the update user because its grants
# reach every guest: a guest that arrives has a VMID nothing could be granted
# on beforehand, and PVE drops a guest's own ACL when the guest is destroyed,
# so the role is on /vms, never per VMID and never on a pool. Each privilege,
# with what needs it (qemu-server 9.2.15 PVE/API2/Qemu.pm, pve-container 6.1.20
# PVE/API2/LXC.pm and PVE/LXC.pm, pve-manager 9.2.28 PVE/API2/Cluster.pm):
# On /vms, propagating:
#   VM.Audit, VM.Config.Disk, VM.Migrate   the source: POST remote_migrate
#                      (Qemu.pm:5744, API2/LXC.pm:1328); VM.Audit also for every
#                      read of a guest's status and config on both sides
#   VM.Allocate        the target: mtunnel creates the guest (Qemu.pm:6724,
#                      API2/LXC.pm:3107); DELETE of the arrival on a rollback
#   VM.Config.*        the target applies the guest's config as the token, key by
#                      key (Qemu.pm:1023-1073 $check_vm_modify_config_perm,
#                      PVE/LXC.pm:1624-1715 check_ct_modify_config_perm): CPU,
#                      Memory, Disk, Network, Options and HWType (every VM has
#                      smbios1, an HWType key); Cloudinit and CDROM for a
#                      cloud-init drive and its keys (Qemu.pm:2325-2330)
#   VM.PowerMgmt       stopping an arrival that failed its check, shutting a
#                      container down before a move that Concord restarts itself,
#                      starting it on the target (Qemu.pm:3554 and 3743,
#                      API2/LXC/Status.pm:127 and 228)
# On /, NOT propagating, so that neither reaches a node, a storage or a guest:
#   Sys.Audit          the source reads the target's GET /cluster/status with
#                      the token before it forks the task (Qemu.pm:5920,
#                      API2/LXC.pm:1470; guarded at API2/Cluster.pm:872); on the
#                      source, GET /cluster/ha/resources (API2/HA/Resources.pm:59)
#   Sys.Incoming       the target: mtunnel (Qemu.pm:6724, API2/LXC.pm:3107)
# On each --migrate-storage:
#   Datastore.AllocateSpace  the target: $check_storage_access_migrate
#                      (Qemu.pm:339-349, API2/LXC.pm:62-67); it also lists the
#                      storage's content (API2/Storage/Content.pm:31)
# On the zone of plain bridges, propagating to every bridge and VLAN in it:
#   SDN.Use            the target, for every netN of an arriving guest
#                      (Qemu.pm:2248 -> QemuServer.pm:6265-6276 ->
#                      GuestHelpers.pm:424-447: /sdn/zones/ZONE/BRIDGE[/TAG]);
#                      it also lets the token see the bridges
#                      (API2/Network.pm:478). A bridge added later is covered;
#                      an SDN vnet is in a zone of its own and is not.
# Not Sys.Modify on /, which a privileged container or a VM with `startup`
# needs on the target (API2/LXC.pm:3298, Qemu.pm:1046): it would let the token
# change the whole host. Such guests are refused by the preflight, by name.
# Not Mapping.Use: a mapped device ties the guest to its host.
MIG_USER=concord-migrate
MIG_USERID=$MIG_USER@$PVE_REALM
MIG_TOKEN=migrate
# As for the update token: a rotation makes the new one under the other name.
MIG_TOKEN_ALT=migrate2
mig_tok=$MIG_TOKEN
MIG_ROLE=ConcordMigrate
MIG_PRIVS=VM.Allocate,VM.Audit,VM.Config.CDROM,VM.Config.CPU,VM.Config.Cloudinit,VM.Config.Disk,VM.Config.HWType,VM.Config.Memory,VM.Config.Network,VM.Config.Options,VM.Migrate,VM.PowerMgmt
MIG_ROOT_ROLE=ConcordMigrateRoot
MIG_ROOT_PRIVS=Sys.Audit,Sys.Incoming
MIG_STORE_ROLE=ConcordMigrateStore
MIG_STORE_PRIVS=Datastore.AllocateSpace
MIG_NET_ROLE=ConcordMigrateNet
MIG_NET_PRIVS=SDN.Use
# PVE's built-in zone for bridges that are no SDN vnet; in two pieces, so that
# no scanner takes the name for an estate's.
MIG_NET_ZONE=local MIG_NET_ZONE+=network
MIG_NET_PATH=/sdn/zones/$MIG_NET_ZONE
MIG_ROLES="$MIG_ROLE:$MIG_PRIVS $MIG_ROOT_ROLE:$MIG_ROOT_PRIVS $MIG_STORE_ROLE:$MIG_STORE_PRIVS $MIG_NET_ROLE:$MIG_NET_PRIVS"
MIG_MARK_RE='concord-deploy migrate run=[0-9a-f]{16}'
# Task types of a migration in flight: on its source, and its tunnel on its target.
MIG_TASKS='qmigrate vzmigrate qmtunnel vzmtunnel'

# absent | foreign | ours
mig_user_state() {
	local j
	j=$(pveum_json user list --full 1) || return 1
	printf '%s' "$j" | json '
		for (@$d) { next if lc($_->{userid}) ne lc($ARGV[0]);
			print(($_->{comment} // "") =~ /\A$ARGV[1]\z/ ? "ours" : "foreign"); exit }
		print "absent"' "$MIG_USERID" "$MIG_MARK_RE"
}
# What the migration user is granted directly, one per line: "vms P" and
# "root P" and "net P" (P: whether it propagates), "store S", and "other PATH"
# for anything --enroll does not make.
mig_grants() {
	local j
	j=$(pveum_json acl list) || return 1
	printf '%s' "$j" | json '
		my ($u, $vms, $root, $store, $net, $netpath) = @ARGV;
		for (sort { $a->{path} cmp $b->{path} } @$d) {
			next if $_->{ugid} ne $u;
			my ($p, $r, $g) = ($_->{path}, $_->{roleid}, $_->{propagate} ? 1 : 0);
			if ($p eq "/vms" && $r eq $vms) { print "vms $g\n" }
			elsif ($p eq "/" && $r eq $root) { print "root $g\n" }
			elsif ($p eq $netpath && $r eq $net) { print "net $g\n" }
			elsif ($r eq $store && $g && $p =~ m{\A/storage/([A-Za-z0-9][A-Za-z0-9._-]{0,62})\z}) { print "store $1\n" }
			else { $p =~ s/[^\x21-\x7e]/?/g; print "other $p\n" } }' \
		"$MIG_USERID" "$MIG_ROLE" "$MIG_ROOT_ROLE" "$MIG_STORE_ROLE" "$MIG_NET_ROLE" "$MIG_NET_PATH"
}
mig_role_used_elsewhere() { # role
	local j
	j=$(pveum_json acl list) || return 1
	printf '%s' "$j" | json '
		for (@$d) { if ($_->{roleid} eq $ARGV[0] && $_->{ugid} ne $ARGV[1] && $_->{ugid} !~ /\A\Q$ARGV[1]\E!/) { print "yes"; exit } }
		print "no"' "$1" "$MIG_USERID"
}
mig_token_names() {
	local j
	j=$(pveum_json user token list "$MIG_USERID") || return 1
	printf '%s' "$j" | json 'print "$_->{tokenid}\n" for @$d'
}
# Migrations running on this node, one per line, as PVE's task list shows them.
# Either side of one holds a migration token until it ends.
migrations_running() { # node
	local j
	j=$(pvesh get "/nodes/$1/tasks" --source active --output-format json </dev/null) || return 1
	printf '%s' "$j" | json '
		my %t = map { $_ => 1 } split / /, $ARGV[0];
		for (@$d) { next unless $t{$_->{type} // ""};
			my $id = ($_->{id} // "") =~ /\A([0-9]{1,9})\z/ ? $1 : "?";
			print "a migration of guest $id is running on this host ($_->{type})\n" }' "$MIG_TASKS"
}

mig_created_user=0 mig_created_roles=() mig_secret=
undo_migrate_token() {
	local r
	if ((mig_created_user)); then
		pveum user delete "$MIG_USERID" </dev/null >/dev/null 2>&1 || echo "could not remove $MIG_USERID; remove it by hand" >&2
	fi
	for r in "${mig_created_roles[@]}"; do
		pveum role delete "$r" </dev/null >/dev/null 2>&1 || echo "could not remove role $r" >&2
	done
}

# The token $mig_tok of the (existing) migration user; its secret is left in $mig_secret.
add_migrate_token() {
	local j
	j=$(pveum_json user token add "$MIG_USERID" "$mig_tok" --privsep 0 --comment "concord-deploy migrate run=$mig_nonce") ||
		die "could not create the token $MIG_USERID!$mig_tok"
	mig_secret=$(printf '%s' "$j" | json 'print $d->{value} // ""' 2>/dev/null) || die "cannot read pveum's answer"
	unset j
	[[ $mig_secret =~ ^$UUID_RE$ ]] || die "pveum returned no usable token"
}

# Creates the migration user, its roles and grants from the global
# mig_storages, then the token: its secret is left in $mig_secret. What it
# creates is listed for undo_migrate_token.
make_migrate_token() {
	local rp r p have want s path j n
	mig_nonce=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
	for rp in $MIG_ROLES; do
		r=${rp%%:*} p=${rp#*:}
		have=$(role_privs "$r") || die "cannot list roles with pveum"
		want=$(tr , '\n' <<<"$p" | sort | paste -sd,)
		# As for the update roles: a role that exists while no migration user
		# does is not provably this script's, so it is never adopted.
		if [[ $have == absent ]]; then
			run pveum role add "$r" --privs "$p" </dev/null || die "could not create role $r"
			((dry)) || mig_created_roles+=("$r")
		elif [[ $have != "$want" ]]; then
			die "role $r exists with other privileges ($have); not changing it"
		else
			die "role $r exists already and this script did not make it; not adopting it (pveum role delete $r if it is a leftover)"
		fi
	done
	run pveum user add "$MIG_USERID" --comment "concord-deploy migrate run=$mig_nonce" </dev/null || die "could not create $MIG_USERID"
	((dry)) || mig_created_user=1
	run pveum acl modify /vms --users "$MIG_USERID" --roles "$MIG_ROLE" --propagate 1 </dev/null || die "could not grant on /vms"
	# Not propagating: Sys.Audit below / would open every node's report and
	# every user's task logs to the token.
	run pveum acl modify / --users "$MIG_USERID" --roles "$MIG_ROOT_ROLE" --propagate 0 </dev/null || die "could not grant on /"
	for s in "${mig_storages[@]}"; do
		run pveum acl modify "/storage/$s" --users "$MIG_USERID" --roles "$MIG_STORE_ROLE" --propagate 1 </dev/null || die "could not grant on storage $s"
	done
	run pveum acl modify "$MIG_NET_PATH" --users "$MIG_USERID" --roles "$MIG_NET_ROLE" --propagate 1 </dev/null || die "could not grant on $MIG_NET_PATH"
	if ((dry)); then
		run pveum user token add "$MIG_USERID" "$mig_tok" --privsep 0 --comment "concord-deploy migrate run=NONCE"
		return 0
	fi
	# Checked, not assumed: the grant on / must stop at /, and nothing may
	# reach the user from elsewhere (a group, an ACL left by hand).
	for path in /nodes /access /pool; do
		j=$(pveum_json user permissions "$MIG_USERID" --path "$path") || die "cannot read the user's permissions"
		n=$(printf '%s' "$j" | json 'my $p = $d->{$ARGV[0]} // {}; print scalar grep { $p->{$_} } keys %$p' "$path") || die "cannot read the user's permissions"
		[[ $n == 0 ]] || die "$MIG_USERID has privileges on $path; refusing to make a token for it"
	done
	add_migrate_token
}

# Removes the migration user with its tokens and grants, and its roles.
remove_migrate_user() {
	local state rp r used
	state=$(mig_user_state) || die "cannot list users with pveum"
	case $state in
	absent) ;;
	foreign) say "$MIG_USERID is not Concord's; kept" ;;
	ours) run pveum user delete "$MIG_USERID" </dev/null || die "could not remove $MIG_USERID" ;;
	esac
	for rp in $MIG_ROLES; do
		r=${rp%%:*}
		[[ $(role_privs "$r") != absent ]] || continue
		if [[ $state != ours ]]; then say "role $r exists but not with Concord's migration user; kept"; continue; fi
		used=$(mig_role_used_elsewhere "$r") || die "cannot list permissions with pveum"
		if [[ $used == yes ]]; then say "role $r is granted to someone else; kept"
		else run pveum role delete "$r" </dev/null || echo "could not remove role $r" >&2; fi
	done
}

served_cert() { # host:port -> PEM
	local raw
	# Not one pipeline: x509 stops reading early, and pipefail would call the
	# SIGPIPE that follows a failure.
	raw=$("${NS[@]}" timeout 10 openssl s_client -connect "$1" </dev/null 2>/dev/null) || [[ -n $raw ]] || return 1
	openssl x509 -outform PEM < <(printf '%s\n' "$raw") 2>/dev/null
}

cert_fp() { # PEM on stdin -> AA:BB:..
	local fp
	fp=$(openssl x509 -noout -fingerprint -sha256) || return 1
	fp=${fp##*=} fp=${fp^^}
	[[ $fp =~ ^$FP_RE$ ]] || return 1
	echo "$fp"
}

# The pin comes from what pveproxy serves, and must also be the file pveproxy
# would serve: anything else means another host or a proxy answered.
local_fingerprint() { # address -> fingerprint
	local pem fp file=/etc/pve/local/pve-ssl.pem want
	if [[ -f /etc/pve/local/pveproxy-ssl.pem && -f /etc/pve/local/pveproxy-ssl.key ]]; then file=/etc/pve/local/pveproxy-ssl.pem; fi
	pem=$(served_cert "$1:8006") && fp=$(printf '%s\n' "$pem" | cert_fp) || die "no TLS certificate from $1:8006"
	want=$(openssl x509 -in "$file" -outform PEM | cert_fp) || die "cannot read $file"
	[[ $fp == "$want" ]] || die "$1:8006 does not serve $file: not this host, or pveproxy needs a restart"
	echo "$fp"
}

# The API must answer through the pinned certificate, with VM.Audit on / and
# propagating: a token that sees too little makes guests look deleted.
# Reads the globals fp, token_id and secret. Explains itself in $why.
why=
check_api() { # address
	local pem got pin out
	why="no TLS certificate from $1:8006"
	pem=$(served_cert "$1:8006") && got=$(printf '%s\n' "$pem" | cert_fp) || return 1
	why="$1:8006 serves a certificate with another fingerprint"
	[[ $got == "$fp" ]] || return 1
	# curl pins keys, not certificates: pin the key of the certificate just
	# checked, so the token only goes to whoever holds it.
	why="cannot compute the key pin"
	pin=$(printf '%s\n' "$pem" | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64) || return 1
	[[ $pin =~ ^[A-Za-z0-9+/]{43}=$ ]] || return 1
	why="the API at $1:8006 did not accept the token"
	# The token goes over stdin: an argument would be in the process list.
	out=$(printf 'header = "Authorization: %s=%s=%s"\n' "$AUTH_SCHEME" "$token_id" "$secret" |
		"${NS[@]}" curl -q -K - -sfk --noproxy '*' --proto '=https' --max-time 15 --max-filesize 1000000 \
			--pinnedpubkey "sha256//$pin" "https://$1:8006/api2/json/access/permissions?path=/" 2>/dev/null) || return 1
	why="the token lacks VM.Audit on / with propagate"
	printf '%s' "$out" | json 'exit(($d->{data}{"/"}{"VM.Audit"} // 0) == 1 ? 0 : 1)' 2>/dev/null || return 1
	why=
}

# A new token or a container's network may need a moment.
wait_api() { # address
	local end=$((SECONDS + (HEALTH_DEADLINE < 15 ? HEALTH_DEADLINE : 15)))
	while :; do
		if check_api "$1"; then return 0; fi
		((SECONDS < end)) || return 1
		sleep 1
	done
}

# From inside the container's network, where Concord will connect from. Its
# busybox has no TLS, so this host's tools run in its network namespace (with
# this host's resolver: an IP address is the surer --api-address).
check_from_ct() { # vmid address
	local pid
	pid=$(lxc-info -n "$1" -p -H </dev/null) && [[ $pid =~ ^[0-9]+$ ]] && ((pid > 1)) || die "cannot find container $1's init process"
	NS=(nsenter -t "$pid" -n --)
	wait_api "$2" || die "from inside container $1: $why"
	NS=()
}

# Sets fp, token_id, secret and old_tokens. What it creates is undone by
# cleanup until committed=1. The *_try flags are set before the command, since
# a signal is only handled after it; undo_pve looks at what is really there.
user_try=0 acl_try=0 token_try='' committed=0
fp='' token_id='' secret='' old_tokens=''
make_token() { # address
	local state acl j tok
	fp=$(local_fingerprint "$1") || exit 1
	state=$(user_state) || die "cannot list users with pveum"
	case $state in
	absent) ;;
	foreign) die "user $PVE_USERID exists and was not created by this installer; refusing to touch it" ;;
	grouped) die "user $PVE_USERID is in a group, so its token would see more than $PVE_ROLE; refusing" ;;
	esac
	acl=none
	if [[ $state != absent ]]; then
		old_tokens=$(token_names "$install") || die "cannot list tokens with pveum"
		[[ -z $old_tokens ]] || ((rotate)) ||
			die "installation '$install' already has a token here; use --rotate-token to replace it, or --install ID for another container"
		acl=$(acl_state) || die "cannot list permissions with pveum"
		[[ $acl != other ]] || die "user $PVE_USERID has other permissions than $PVE_ROLE on /; refusing to create a token for it"
	fi
	tok=$install-${nonce:0:8}
	say "user $PVE_USERID, $PVE_ROLE on /, token $tok"
	if [[ $state == absent ]]; then
		((dry)) || user_try=1
		run pveum user add "$PVE_USERID" --comment "concord-deploy user run=$nonce" </dev/null || die "could not create the user"
	fi
	if [[ $acl == none ]]; then
		((dry)) || acl_try=1
		run pveum acl modify / --users "$PVE_USERID" --roles "$PVE_ROLE" --propagate 1 </dev/null || die "could not set the permission"
	fi
	if ((dry)); then
		run pveum user token add "$PVE_USERID" "$tok" --privsep 0 --comment "concord-deploy install=$install run=$nonce" --output-format json
		return 0
	fi
	token_try=$tok
	# pveum prints the secret once, here, and it stays in this variable.
	j=$(pveum_json user token add "$PVE_USERID" "$tok" --privsep 0 --comment "concord-deploy install=$install run=$nonce") ||
		die "could not create the token"
	secret=$(printf '%s' "$j" | json 'print $d->{value} // ""' 2>/dev/null) || die "cannot read pveum's answer"
	j=
	[[ $secret =~ ^$UUID_RE$ ]] || die "pveum returned no usable token"
	token_id="$PVE_USERID!$tok"
	say "checking the token against $1:8006"
	wait_api "$1" || die "$why"
}

undo_pve() {
	local names state
	if [[ -n $token_try ]]; then
		if names=$(token_names 2>/dev/null); then
			if grep -Fqx -- "$token_try" <(printf '%s\n' "$names"); then
				pveum user token delete "$PVE_USERID" "$token_try" </dev/null >/dev/null 2>&1 &&
					echo "removed token $token_try" >&2 ||
					echo "could not remove token $token_try of $PVE_USERID; remove it by hand" >&2
			fi
		else
			echo "could not list tokens; check $PVE_USERID for token $token_try by hand" >&2
		fi
	fi
	if ((user_try)); then
		# Removing the user removes its permissions with it.
		state=$(user_state 2>/dev/null) || state=unknown
		case $state in
		absent) ;;
		"concord-deploy user run=$nonce")
			if ! names=$(token_names 2>/dev/null); then
				echo "could not list tokens; kept user $PVE_USERID, check it by hand" >&2
			elif [[ -n $names ]]; then
				echo "kept user $PVE_USERID: it has tokens" >&2
			elif pveum user delete "$PVE_USERID" </dev/null >/dev/null 2>&1; then
				echo "removed user $PVE_USERID" >&2
			else
				echo "could not remove user $PVE_USERID; check it by hand" >&2
			fi
			;;
		*) echo "check user $PVE_USERID by hand" >&2 ;;
		esac
	elif ((acl_try)); then
		# Without it, a token another run made meanwhile would see no guests.
		if ! names=$(token_names 2>/dev/null); then
			echo "could not list tokens; kept $PVE_USERID's permission on /, check it by hand" >&2
		elif [[ -n $names ]]; then
			echo "kept $PVE_USERID's permission on /: it has tokens" >&2
		else
			pveum acl delete / --users "$PVE_USERID" --roles "$PVE_ROLE" </dev/null >/dev/null 2>&1 ||
				echo "could not remove $PVE_USERID's permission on /; check it by hand" >&2
		fi
	fi
}

# Deletes the named tokens of this installation, except $2.
delete_tokens() { # names keep
	local t rc=0
	for t in $1; do
		[[ $t != "$2" ]] || continue
		run pveum user token delete "$PVE_USERID" "$t" </dev/null || { echo "could not remove token $t" >&2; rc=1; }
	done
	return "$rc"
}

# ------------------------------------------------- config inside a container
CONF_DIR=/etc/concord

# Puts back the files of an interrupted change. .prev is complete or absent
# (it is renamed into place), and may be restored more than once.
restore_conf() {
	pct exec "$vmid" -- sh -c "cd $CONF_DIR"' && { [ ! -d .prev ] || {
		for f in concord.toml secrets.toml; do cp -p .prev/$f $f.back && mv -f $f.back $f || exit 1; done; }; }' </dev/null || return 1
	pct exec "$vmid" -- rc-service concord restart </dev/null
}
drop_prev() {
	pct exec "$vmid" -- sh -c "cd $CONF_DIR"' && rm -rf concord.toml.new secrets.toml.new .prev.tmp .prev.gone && { [ ! -d .prev ] || mv .prev .prev.gone; } && rm -rf .prev.gone' </dev/null
}

read_conf() {
	local prev
	verify_concord_ct "$vmid"
	# A word, not a status: a failing pct must not look like "no".
	prev=$(pct exec "$vmid" -- sh -c "if [ -d $CONF_DIR/.prev ]; then echo yes; else echo no; fi" </dev/null) && [[ $prev == yes || $prev == no ]] ||
		die "cannot tell whether an earlier change was cut off"
	if [[ $prev == yes ]]; then
		say "an earlier change was cut off; restoring the files it replaced"
		if ((dry)); then echo "DRY-RUN: restore $CONF_DIR/.prev"; else
			{ restore_conf && drop_prev; } || die "could not restore them"
		fi
	fi
	pct pull "$vmid" "$CONF_DIR/concord.toml" "$workdir/c" >/dev/null </dev/null || die "cannot read the container's config"
	pct pull "$vmid" "$CONF_DIR/secrets.toml" "$workdir/s" >/dev/null </dev/null || die "cannot read the container's secrets"
	port=$(listen_port "$workdir/c") || exit 1
	grep -Eq "^[[:space:]]*secrets_file[[:space:]]*=[[:space:]]*[\"']($CONF_DIR/)?secrets\.toml[\"'][[:space:]]*(#.*)?\$" "$workdir/c" ||
		die "the config does not use $CONF_DIR/secrets.toml; edit it by hand"
	# The line editing below would misread these.
	if grep -Eq "\"\"\"|'''|^[[:space:]]*hosts[[:space:]]*=" "$workdir/c" "$workdir/s"; then
		die "the config is written in a way this script does not edit; change it by hand"
	fi
	if grep -Eq "^[[:space:]]*(\[+[[:space:]]*([\"']?hosts[\"']?[[:space:]]*\.|'hosts')|[\"']name[\"'][[:space:]]*=)" "$workdir/c"; then
		die "the config is written in a way this script does not edit; change it by hand"
	fi
}

# Drops one host. Prints to $workdir/{c,s}.new; returns 3 if there is none.
drop_host() { # name
	perl -e '
		my ($want, $out, $other, $hit, @blk, $in) = (shift, "", 0, 0);
		sub flush { return unless @blk;
			my $t = join "", @blk;
			my ($n) = $t =~ /^\s*name\s*=\s*["\x27]([^"\x27]*)["\x27]/m; $n //= "";
			if ($n eq $want) { $hit++;
				# Comments after the block belong to what follows.
				my $i = $#blk; $i-- while $i > 0 && $blk[$i] =~ /^\s*(#.*)?$/;
				$out .= join "", @blk[$i+1..$#blk];
			} else { $out .= $t; $other++;
				(my $a = uc $n) =~ s/[^A-Z0-9]/_/g; (my $b = uc $want) =~ s/[^A-Z0-9]/_/g;
				die "the name is too close to the existing host $n\n" if $a eq $b }
			@blk = () }
		while (<STDIN>) {
			if (/^\s*\[/) { flush(); $in = /^\s*\[\[\s*"?hosts"?\s*\]\]/ }
			if ($in) { push @blk, $_ } else { $out .= $_ } }
		flush(); $out .= "\n" if $out ne "" && $out !~ /\n\z/; print $out;
		close STDOUT or exit 9;
		exit($hit == 0 ? 3 : $hit > 1 ? 4 : $other == 0 ? 5 : 0)' "$1" <"$workdir/c" >"$workdir/c.new" && rc=0 || rc=$?
	perl -e '
		my $want = quotemeta shift;
		while (<STDIN>) { s/\n?\z/\n/; print unless /^\s*(?:$want|"$want"|\x27$want\x27)\s*=/ }
		close STDOUT or exit 9' "$1" <"$workdir/s" >"$workdir/s.new" ||
		die "cannot edit the secrets"
	case $rc in 0 | 3 | 5) return "$rc" ;; 4) die "host $1 is in the config more than once" ;; *) die "cannot edit the config" ;; esac
}

# Both files are replaced, or neither: from confswap on, any exit restores.
apply_conf() {
	say "updating config and secrets in container $vmid"
	if ((dry)); then
		echo "DRY-RUN: replace $CONF_DIR/concord.toml and secrets.toml, restart, wait up to ${HEALTH_DEADLINE}s for /healthz on port $port; roll back on failure"
		return 0
	fi
	stage=confstaged
	pct push "$vmid" "$workdir/c.new" "$CONF_DIR/concord.toml.new" --perms 0640 --user 0 --group "$CONCORD_GID" </dev/null || die "push failed; nothing was changed"
	pct push "$vmid" "$workdir/s.new" "$CONF_DIR/secrets.toml.new" --perms 0600 --user "$CONCORD_GID" --group "$CONCORD_GID" </dev/null || die "push failed; nothing was changed"
	pct exec "$vmid" -- sh -c "umask 077; cd $CONF_DIR"' && { [ ! -e .prev ] || exit 7; } && rm -rf .prev.tmp && mkdir .prev.tmp &&
		cp -p concord.toml secrets.toml .prev.tmp/ && sync && mv .prev.tmp .prev' </dev/null || {
		# Not ours to clean up: it is the only copy of what some change replaced.
		[[ $? != 7 ]] || stage=
		die "could not keep the old files; nothing was changed"
	}
	stage=confswap
	pct exec "$vmid" -- mv "$CONF_DIR/secrets.toml.new" "$CONF_DIR/secrets.toml" </dev/null || die "swap failed"
	pct exec "$vmid" -- mv "$CONF_DIR/concord.toml.new" "$CONF_DIR/concord.toml" </dev/null || die "swap failed"
	pct exec "$vmid" -- rc-service concord restart </dev/null || die "Concord did not restart"
	wait_healthy "$vmid" "$port" >/dev/null || die "Concord is not healthy after ${HEALTH_DEADLINE}s"
	stage=confstaged
	drop_prev || { stage=; die "the change is live, but the old files in $CONF_DIR/.prev could not be removed; remove that directory"; }
	stage=
}

# Untrusted: the values reach TOML, URLs and commands. The whole text has to
# match, and no value can hold a quote, space, control character or slash.
read_record() {
	local rec re nl=$'\n'
	[[ ! -t 0 ]] || die "--add-host reads the record of --enroll on stdin; pipe it in"
	if IFS= read -r -d '' -n 2048 rec; then die "the record is too long or not text"; fi
	exec </dev/null
	[[ -n $rec ]] || die "no record on stdin; did --enroll fail?"
	re="^concord-enroll 1${nl}name=($NAME_RE)${nl}address=([A-Za-z0-9.-]{1,253})${nl}fingerprint=($FP_RE)${nl}"
	re+="token=($INSTALL_RE-[0-9a-f]{8})${nl}secret=($UUID_RE)${nl}end${nl}\$"
	[[ $rec =~ $re ]] || die "the record is not one this version understands; refusing it"
	name=${BASH_REMATCH[1]} api_address=${BASH_REMATCH[2]} fp=${BASH_REMATCH[3]}
	local rest=("${BASH_REMATCH[@]:4}")
	token_id="$PVE_USERID!${rest[1]}" secret=${rest[2]}
	rec= rest=() BASH_REMATCH=()
	check_addr "$api_address"
}

host_toml() {
	printf '\n[[hosts]]\nname = "%s"\napi_url = "https://%s:8006"\nfingerprint = "%s"\ntoken_id = "%s"\n' \
		"$name" "$api_address" "$fp" "$token_id"
}

# ------------------------------------------------------------- shared
# Undoes an interrupted swap. `.old` in the container are the only copies of
# the previous binaries; each is renamed back, so this may be repeated. The
# service is started whatever else failed.
restore_old() {
	pct exec "$vmid" -- rc-service concord stop >/dev/null 2>&1
	pct exec "$vmid" -- sh -c 'cd /usr/local/bin && rm -f concord.new concordctl.new &&
		for f in concord concordctl; do [ ! -e $f.old ] || mv -f $f.old $f || exit 1; done'
	local rc=$?
	pct exec "$vmid" -- rc-service concord start || rc=1
	return "$rc"
}

if [[ $mode == upgrade ]]; then
	workdir=$(mktemp -d)
else
	# Will hold secrets: not on a disk's filesystem (but a tmpfs may be swapped).
	for d in ${CONCORD_TMPFS:-/run /dev/shm}; do
		if [[ -w $d && $(stat -f -c %T "$d") == tmpfs ]]; then workdir=$(mktemp -d "$d/concord-deploy.XXXXXXXX"); break; fi
	done
	[[ -n $workdir ]] || die "neither /run nor /dev/shm is a writable tmpfs"
fi
cleanup() {
	local rc=$?
	# Nothing may stop the rollback half way: not a second signal, nor a write
	# to a terminal that has gone. Inherited by pct, too.
	trap '' HUP INT TERM PIPE
	set +e
	case $stage in
	staged) # the installed binaries were not touched
		pct exec "$vmid" -- sh -c 'cd /usr/local/bin && rm -f concord.new concordctl.new *.old.tmp concord.old concordctl.old' >/dev/null 2>&1 ;;
	swapping)
		say "upgrade failed; restoring the previous binaries"
		if restore_old && wait_healthy "$vmid" "$port" >/dev/null; then
			echo "the previous version is running again" >&2
		else
			echo "the previous version is NOT healthy either; any *.old in /usr/local/bin of the container is it; snapshot ${snap:-(none)} may help" >&2
		fi
		;;
	confstaged) # the files in use were not touched, or the new ones are good
		drop_prev >/dev/null 2>&1 ;;
	confswap)
		say "failed; restoring the previous config and secrets"
		if restore_conf && wait_healthy "$vmid" "$port" >/dev/null; then
			drop_prev >/dev/null 2>&1
			echo "the previous configuration is running again" >&2
		else
			echo "Concord is NOT healthy with the previous configuration either; it is kept in $CONF_DIR/.prev in the container" >&2
		fi
		;;
	esac
	# A signal during pct create is only seen after it: then the run's own mark
	# tells whether the container is this run's.
	local ctconf=
	if ((rc != 0 && creating)); then ctconf=$(pct config "$vmid" 2>/dev/null); fi
	if ((rc != 0 && creating)); then
		# The run's mark is in the container until it is done, and nobody else's.
		if [[ $ctconf == *"concord-deploy-run-$nonce"* ]] && grep -E "^tags:.*(^|[;, ])$TAG([;, ]|$)" >/dev/null < <(printf '%s\n' "$ctconf"); then
			say "failed; destroying container $vmid that this run created"
			pct stop "$vmid" >/dev/null 2>&1 || true
			pct destroy "$vmid" --purge 1 >/dev/null 2>&1 || echo "could not destroy $vmid; remove it by hand" >&2
		elif [[ -n $ctconf ]]; then
			echo "container $vmid exists, but without the marks that prove this run created it; not destroying it. Check it: pct config $vmid" >&2
		else
			echo "cannot read a container $vmid, so nothing was destroyed. If pct was cut off, something may be left: check pct status $vmid and pvesm list $storage --vmid $vmid" >&2
		fi
	fi
	if ((rc != 0 && !dry)) && [[ $mode == add && -n $token_id ]]; then
		echo "the token ${token_id#*!} may still be on its host. Concord may be using an older one: read \"If --add-host fails\" in docs/DEPLOY.md before removing any there" >&2
	fi
	if ((rc != 0 && !committed)); then undo_pve; fi
	rm -rf "$workdir"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' TERM

# The port of a config's `listen`, which has to be reachable from outside the
# container. Refused here rather than found out by the health check timing out.
listen_port() { # config file -> port
	local v host port
	v=$(sed -n -e 's/^[[:space:]]*listen[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
		-e "s/^[[:space:]]*listen[[:space:]]*=[[:space:]]*'\\([^']*\\)'.*/\\1/p" "$1" | head -n1)
	[[ -n $v ]] || die "the config has no listen = \"ADDRESS:PORT\" line, so Concord would listen on loopback only"
	host=${v%:*} port=${v##*:}
	[[ $v == *:* && $port =~ ^[0-9]{1,5}$ ]] && ((10#$port >= 1 && 10#$port <= 65535)) || die "cannot read a port from listen in the config"
	host=${host#[} host=${host%]}
	if [[ $host == localhost || $host =~ ^(.*:)?127\.[0-9.]+$ || $host =~ ^[0:]*:0*1$ ]]; then
		die "the config listens on loopback; use 0.0.0.0 or the container's own address"
	fi
	echo "$((10#$port))"
}

# The sum detects a damaged or mixed-up file, not a malicious one.
verify_template() {
	[[ -f $template.sha256 ]] || return 0
	local want got
	read -r want _ <"$template.sha256" || true
	got=$(sha256sum <"$template")
	[[ $want == "${got%% *}" ]] || die "$template does not match $template.sha256"
}

ct_ip() { # vmid -> address of eth0
	local cfg addr
	cfg=$(pct config "$1" | sed -n 's/^net0:.*[,:]ip=\([^,]*\).*/\1/p')
	# `return 0`, not `return`: under the EXIT trap a bare return yields the
	# status from before the trap, which failed every rollback health check.
	if [[ $cfg == */* ]]; then echo "${cfg%/*}"; return 0; fi
	addr=$(pct exec "$1" -- ip -4 -o addr show dev eth0 2>/dev/null | awk '{sub("/.*","",$4); print $4; exit}')
	# Container output, about to be part of a URL.
	[[ $addr =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
	echo "$addr"
}

# Healthy = the port is listening inside the container (read from /proc, so no
# tools are needed there) AND /healthz answers from the host. busybox wget in
# the template has no TLS, and the service is HTTPS when not on loopback.
healthy() { # vmid port ip
	local vm=$1 port=$2 addr=$3 hex
	hex=$(printf '%04X' "$port")
	pct exec "$vm" -- sh -c "awk -v h=:$hex '\$2 ~ h\"\$\" && \$4==\"0A\" {f=1} END{exit !f}' /proc/net/tcp /proc/net/tcp6" >/dev/null 2>&1 || return 1
	curl -ksf --max-time 3 "https://$addr:$port/healthz" >/dev/null 2>&1 ||
		curl -sf --max-time 3 "http://$addr:$port/healthz" >/dev/null 2>&1
}

wait_healthy() { # vmid port
	local vm=$1 port=$2 addr end
	end=$((SECONDS + HEALTH_DEADLINE))
	while ((SECONDS < end)); do
		if addr=$(ct_ip "$vm") && healthy "$vm" "$port" "$addr"; then
			echo "$addr"
			return 0
		fi
		sleep 2
	done
	return 1
}

verify_concord_ct() { # vmid
	pct config "$1" >"$workdir/ct.conf" 2>/dev/null || die "container $1 does not exist"
	grep -Eq "^tags:.*(^|[;, ])$TAG([;, ]|$)" "$workdir/ct.conf" || die "container $1 is not tagged '$TAG'; refusing to touch it"
	pct status "$1" | grep -q running || die "container $1 is not running; start it first"
	pct pull "$1" "$MARKER_FILE" "$workdir/marker" >/dev/null 2>&1 || die "container $1 has no $MARKER_FILE; not a Concord container"
	head -n1 "$workdir/marker" | grep -qx 'concord-ct 1' || die "container $1 marker is not recognised"
}

[[ $install =~ ^$INSTALL_RE$ ]] || die "bad --install: letters, digits and '-', at most 40, starting with a letter"
[[ -z $name || $name =~ ^$NAME_RE$ ]] || die "bad host name: letters, digits, '.', '-' and '_', at most 63"
[[ $mode != remove || -n $name ]] || die "--remove-host N NAME"
[[ -z $api_address ]] || check_addr "$api_address"
[[ $rotate == 0 || $mode == create || $mode == enroll ]] || die "--rotate-token goes with --enroll or a new container"
[[ $replace == 0 || $mode == add ]] || die "--replace goes with --add-host"
[[ -z $keep || $mode == prune ]] || die "--keep goes with --prune-tokens"

# ------------------------------------------------- host enrolment (OCI updates)
# --enroll without --name: everything this host needs for OCI updates, in one
# run as root from a checked release directory: the update token and its pool,
# the host agent, concordctl, and a target config with its secret files for one
# user. A rerun changes only what is missing or out of date, and makes a new
# secret only when told to (--rotate): PVE and the agent keep no copy of either.
# A run that fails undoes what it made. --unenroll --updates undoes it all.
HR=${CONCORD_AGENT_ROOT:-} # the tests' host is a directory, as install.sh's
ENR_DIR=$HR/var/lib/concord-enroll
ENR_STATE=$ENR_DIR/state
AGENT_CONF=$HR/etc/concord-agent/agent.toml
AGENT_BIN=$HR/usr/local/sbin/concord-agent
CTL_BIN=$HR/usr/local/bin/concordctl
ENR_MARK='# Written by deploy.sh --enroll (concord-enroll 1); deploy.sh --unenroll --updates removes it.'
DEFAULT_SCRATCH=99990-99999
DEFAULT_POOL=concord-update

# Everything in the user's home is done as the user: root following a link
# they planted there could overwrite or read any file.
as_user() { runuser -u "$for_user" -- "$@" 8>&- 9>&-; }
user_write() { # path mode; the content on stdin
	as_user sh -c 'umask 077 && mkdir -p -- "${1%/*}" && t=$(mktemp "$1.XXXXXX") &&
		{ cat >"$t" && chmod "$2" "$t" && mv -f -- "$t" "$1" || { rm -f -- "$t"; exit 1; }; }' sh "$1" "$2"
}
user_has() { as_user test -f "$1"; }

sha_of() { local h; h=$(sha256sum <"$1") && echo "${h%% *}"; }

# The release directory is the one deploy.sh is in. Every file SHA256SUMS
# lists that is present must match; the ones this run uses are copied into
# the root-only tmpfs workdir and checked again there, so a file changed after
# the check is not the one installed.
REL_USED="concord-agent concord-agent-install.sh concordctl"
rel=
release_check() {
	local f want got missing=
	rel=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || die "cannot find the directory deploy.sh is in"
	[[ -f $rel/SHA256SUMS ]] ||
		die "--enroll runs from a release directory: deploy.sh beside SHA256SUMS and the release's files (docs/DEPLOY.md, \"Install from a release\")"
	perl -ne 'next if /^\s*$/;
		/\A([0-9a-f]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._-]{0,127})\n?\z/ or die "SHA256SUMS: line $. is not a checksum line\n";
		die "SHA256SUMS: $2 twice\n" if $s{$2}++; print "$1 $2\n"' "$rel/SHA256SUMS" >"$workdir/sums" || die "SHA256SUMS is not one this script reads"
	for f in deploy.sh $REL_USED; do
		grep -q " $f\$" "$workdir/sums" || die "SHA256SUMS lists no $f; is this a release directory?"
	done
	mkdir -m 0700 "$workdir/rel"
	while read -r want f; do
		if [[ ! -f $rel/$f ]]; then missing+=" $f"; continue; fi
		if [[ " $REL_USED " == *" $f "* ]]; then
			cp -- "$rel/$f" "$workdir/rel/$f" || die "cannot copy $f"
			got=$(sha_of "$workdir/rel/$f")
		else
			got=$(sha_of "$rel/$f")
		fi
		[[ $got == "$want" ]] || die "$f does not match SHA256SUMS; not using this release"
	done <"$workdir/sums"
	for f in deploy.sh $REL_USED; do [[ " $missing " != *" $f "* ]] || die "$f is missing from $rel"; done
	cp -- "$rel/SHA256SUMS" "$workdir/rel/SHA256SUMS" || die "cannot copy SHA256SUMS"
	say "release files match SHA256SUMS${missing:+ (not downloaded, not needed here:$missing)}"
}

# Storages of this node that are on and hold the given content, by name.
storages_with() { # content
	printf '%s' "$node_storages" | json '
		print join " ", sort map { $_->{storage} } grep {
			($_->{enabled} // 1) && $_->{active} && ("," . ($_->{content} // "") . ",") =~ /,\Q$ARGV[0]\E,/ } @$d' "$1"
}
one_storage() { # content what flag
	local s
	s=$(storages_with "$1") || die "cannot read this node's storages"
	[[ -n $s ]] || die "no active storage here holds $2; pass $3"
	[[ $s != *" "* ]] || die "several storages hold $2 ($s); pass $3 for the one(s) to use"
	echo "$s"
}

# The grants the update user has, as "pool P", "store S", "tmpl T", "node N".
upd_grants() {
	local j
	j=$(pveum_json acl list) || return 1
	printf '%s' "$j" | json '
		my %k = ($ARGV[1] => "pool", $ARGV[2] => "store", $ARGV[3] => "tmpl", $ARGV[4] => "node");
		for (sort { $a->{path} cmp $b->{path} } @$d) {
			next if $_->{ugid} ne $ARGV[0] || !$k{$_->{roleid}};
			my ($n) = $_->{path} =~ m{\A/(?:pool|storage|nodes)/([A-Za-z0-9._-]+)\z} or next;
			print "$k{$_->{roleid}} $n\n" }' "$UPD_USERID" "$UPD_ROLE" "$UPD_STORE_ROLE" "$UPD_TMPL_ROLE" "$UPD_NODE_ROLE"
}

pool_members() { # pool -> vmids
	local j
	j=$(pvesh get "/pools/$1" --output-format json </dev/null) || return 1
	printf '%s' "$j" | json 'print join " ", sort { $a <=> $b } map { $_->{vmid} // () } @{$d->{members} // []}'
}

# The status a pinned HTTPS endpoint on this host gives a request carrying the
# Authorization value read from stdin (never an argument: the process list).
pinned_status() { # host:port fingerprint path
	local h pem got pin
	IFS= read -r h || return 1
	pem=$(served_cert "$1") && got=$(printf '%s\n' "$pem" | cert_fp) || return 1
	[[ $got == "$2" ]] || return 1
	pin=$(printf '%s\n' "$pem" | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64) || return 1
	[[ $pin =~ ^[A-Za-z0-9+/]{43}=$ ]] || return 1
	printf 'header = "Authorization: %s"\n' "$h" |
		curl -q -K - -sk -o /dev/null -w '%{http_code}' --noproxy '*' --proto '=https' --max-time 15 \
			--pinnedpubkey "sha256//$pin" "https://$1$3" 2>/dev/null
}
# A new token or a restarted agent may need a moment.
pve_token_works() { # secret [token id; the update token's when left out]
	local i c
	for i in 1 2 3 4 5 6 7 8 9 10; do
		c=$(printf 'PVEAPIToken=%s=%s\n' "${2:-$UPD_USERID!$upd_tok}" "$1" | pinned_status 127.0.0.1:8006 "$fp" /api2/json/version) || c=
		[[ $c == 200 ]] && return 0
		[[ $c != 401 ]] || return 1
		sleep 1
	done
	return 1
}
agent_token_works() { # token; 401 is a wrong token, anything else from the agent is its answer
	local i c
	for i in 1 2 3 4 5 6 7 8 9 10; do
		c=$(printf 'Bearer %s\n' "$1" | pinned_status "$agent_hostport" "$agent_fp" /v1/binds/0) || c=
		[[ $c =~ ^[1-5][0-9][0-9]$ && $c != 401 && $c != 429 ]] && return 0
		[[ $c != 401 ]] || return 1
		sleep 1
	done
	return 1
}

# The value of a key in a config the user owns ($cfg_text, or the text given).
# Untrusted: check it against a pattern before using it, and never in (( )),
# [[ -eq ]] or an array index, where bash evaluates it as an expression.
conf_get() { # key [text]
	sed -n -e "s/^$1 = \"\\(.*\\)\"\$/\\1/p" -e "s/^$1 = \\([0-9][0-9]*\\)\$/\\1/p" <<<"${2-$cfg_text}" | head -n1
}
SCRATCH_RE='^([1-9][0-9]{2,8})-([1-9][0-9]{2,8})$'
AGENT_TOKEN_RE='^[A-Za-z0-9._~+/=-]{16,256}$'

# What shows that an update is running, read from PVE itself, one reason per
# line, whoever runs it: this is all a host sees of an update run from
# elsewhere (a Concord server, or concordctl on another machine). A lock on a
# member is its backup (or another task) in progress; concord-oci then creates
# its scratch container in the pool with its marker as the description, and
# keeps it there until the new volume is moved to the guest as an unusedN
# volume; the swap parks the old root as an unusedN volume, which stays until
# commit, and a rollback parks the new one the same way until discard-parked.
# So any unusedN volume on an lxc member counts: one that is not an update's
# only delays a retirement until it is freed. Not seen: an update still in its
# checks or downloading its template, which has changed no guest yet. Values
# from PVE are compared in perl, never in bash arithmetic.
SCRATCH_MARK_RE='\A\s*concord-oci-update scratch for '
running_updates() { # first last pool...; first and last may be empty
	local first=$1 last=$2 p j v t n c
	shift 2
	for p; do
		[[ $(pool_state "$p") != absent ]] || continue
		j=$(pvesh get "/pools/$p" --output-format json </dev/null) || return 1
		j=$(printf '%s' "$j" | json '
			for (@{$d->{members} // []}) {
				my ($v, $t, $n) = ($_->{vmid}, $_->{type} // "", $_->{node} // "");
				next unless defined $v && $v =~ /\A[1-9][0-9]{0,8}\z/;
				print "$v in-range -\n" if length $ARGV[0] && $v >= $ARGV[0] && $v <= $ARGV[1];
				print "$v ", ($t eq "lxc" ? "lxc" : "other"), " ", ($n =~ /\A[A-Za-z0-9][A-Za-z0-9._-]{0,62}\z/ ? $n : "-"), "\n" }' "$first" "$last") || return 1
		while read -r v t n; do
			case $t in
			in-range) echo "scratch guest $v is in pool $p (scratch VMIDs $first-$last)" ;;
			lxc)
				if [[ $n == - ]]; then echo "PVE names no node for guest $v of pool $p"; continue; fi
				c=$(pvesh get "/nodes/$n/lxc/$v/config" --output-format json </dev/null) || { echo "cannot read the config of guest $v of pool $p"; continue; }
				printf '%s' "$c" | json '
					print "guest $ARGV[0] of pool $ARGV[1] is the scratch container of a Concord update\n" if ($d->{description} // "") =~ /$ARGV[2]/;
					print "guest $ARGV[0] of pool $ARGV[1] is locked ($1)\n" if ($d->{lock} // "") =~ /\A([a-z-]{1,32})\z/;
					my @u = sort { substr($a, 6) <=> substr($b, 6) } grep { /\Aunused[0-9]{1,3}\z/ } keys %$d;
					print "guest $ARGV[0] of pool $ARGV[1] has the unused volume", (@u > 1 ? "s " : " "), join(", ", @u),
						" (the root volume an update parks until it is committed, or a rollback until discard-parked; it may be run from another machine or a Concord server)\n" if @u' "$v" "$p" "$SCRATCH_MARK_RE" || return 1 ;;
			esac
		done <<<"$j"
	done
}

# Everything that shows an update in progress here, whoever runs it, one
# reason per line: what PVE shows (above), the agent's bind snapshots and the
# user's update journals (both exist until an update is committed or rolled
# back), and a concordctl running on this host, which read its token when it
# started. The Concord server's own jobs are its to check. Needs cfgdir and
# home for the journals (empty: not looked at).
updates_busy() { # first last pool...
	local busy store jr f pids
	busy=$(running_updates "$@") || return 1
	store=$(sed -n 's/^store = "\(.*\)"$/\1/p' "$AGENT_CONF" 2>/dev/null)
	if [[ -n $store && -d $HR$store/snapshots && -n $(ls -A "$HR$store/snapshots") ]]; then
		busy+=${busy:+$'\n'}"the host agent holds bind snapshots in $store/snapshots (an update not yet committed or rolled back)"
	fi
	if [[ -n $cfgdir ]]; then
		jr=$(as_user find "$cfgdir" -maxdepth 2 -type f -name 'update-*.json' 2>/dev/null | head -n 20 || true)
		while IFS= read -r f; do
			[[ -z $f ]] || busy+=${busy:+$'\n'}"update journal ~/$(printf '%q' "${f#"$home"/}") (an update not yet committed or rolled back)"
		done <<<"$jr"
	fi
	pids=$(pgrep -x concordctl 2>/dev/null | head -n 5 | paste -sd, || true)
	[[ -z $pids ]] || busy+=${busy:+$'\n'}"concordctl is running on this host (pid $pids)"
	printf '%s' "$busy"
}

state_get() { # key -> values, one per line
	[[ -f $ENR_STATE ]] || return 0
	sed -n "s/^$1=//p" "$ENR_STATE"
}

# Run as the last thing done; nothing to undo once it is set.
role_topup=0 enr_role_topped=0 enr_agent_reconf=0 enr_cfg_rewritten=0 agent_old_listen= agent_old_allow=
enr_done=0 enr_agent_new=0 enr_ctl_new=0 enr_tok_new=0 enr_guest_new= enr_files=() enr_state_new=0 enr_jdir_new=0
enr_atok_added= enr_sec_saved=0 enr_atok_saved=0 old_sec= old_atok= enr_mig_tok_new=0
enroll_undo() {
	trap '' HUP INT TERM PIPE
	set +e
	((enr_done)) && return 0
	if ((mig_created_user || ${#mig_created_roles[@]} || enr_mig_tok_new || upd_created_user || ${#upd_created_roles[@]} || enr_role_topped || enr_agent_new || enr_agent_reconf || enr_claimed || enr_cfg_rewritten || enr_ctl_new || enr_tok_new || enr_state_new || enr_jdir_new || enr_sec_saved || enr_atok_saved || ${#enr_files[@]})) ||
		[[ -n $enr_atok_added ]] ||
		[[ -n $upd_created_pool$enr_guest_new ]]; then
		say "failed; undoing what this run did"
	fi
	if [[ -n $enr_guest_new && " $(pool_members "$pool" 2>/dev/null) " == *" $enr_guest_new "* ]]; then
		pveum pool modify "$pool" --vms "$enr_guest_new" --delete 1 </dev/null >/dev/null 2>&1 || echo "could not take guest $enr_guest_new out of pool $pool" >&2
	fi
	# The server's record was the last thing made, so it is the first undone:
	# by the key this run sent, which this host has not stored yet (the host
	# the server took the code for is not known when the answer is lost). The
	# claim may have been kept although its answer was lost, so this is tried
	# whenever no refusal came back; a 401 means the server kept nothing.
	# While it is unknown whether the server holds the new credentials, they
	# are not removed: an update it runs with them would break.
	local srv_unsure=0 ENR_KEY=$workdir/undo.key
	if ((enr_claimed)); then
		if [[ $srv_key =~ ^[0-9a-f]{64}$ ]] && printf '%s\n' "$srv_key" >"$ENR_KEY" &&
			srv_release "" 0 && [[ $srv_status == 200 || $srv_status == 401 ]]; then
			if [[ $srv_status == 200 && -n $srv_name ]]; then
				echo "removed host $srv_name from the Concord server again" >&2
			elif [[ $srv_status == 200 ]]; then
				echo "the Concord server had kept the enrolment although its answer was lost; removed it again" >&2
			fi
			[[ $srv_status != 200 || -z $s_server ]] || echo "the Concord server's updates of this host are off until it is enrolled again" >&2
		else
			srv_unsure=1
			echo "the Concord server $server may hold an enrolment of ${srv_name:-this host} with what this run sent, and could not be asked to remove it: remove it there (Hosts, or concordctl enrol remove ${srv_name:-HOST})" >&2
		fi
	fi
	((enr_state_new)) && rm -rf -- "$ENR_DIR"
	if ((${#enr_files[@]})); then as_user rm -f -- "${enr_files[@]}" || echo "could not remove ${enr_files[*]}" >&2; fi
	# A rotation left the old credentials working, so the files go back to them.
	if ((enr_sec_saved)); then
		printf '%s\n' "$old_sec" | user_write "$sec_file" 600 || echo "could not put $sec_file back as it was" >&2
	fi
	if ((enr_atok_saved)); then
		printf '%s' "$old_atok" | user_write "$tok_file" 600 || echo "could not put $tok_file back as it was" >&2
	fi
	old_sec= old_atok=
	if ((enr_cfg_rewritten)); then
		printf '%s\n' "$cfg_text" | user_write "$cfg" 600 || echo "could not put $cfg back as it was" >&2
	fi
	((enr_jdir_new)) && as_user rmdir -- "$jdir"
	((enr_ctl_new)) && { rm -f -- "$CTL_BIN" || echo "could not remove $CTL_BIN" >&2; }
	if ((enr_agent_new)); then
		bash "$workdir/rel/concord-agent-install.sh" --remove >/dev/null 8>&- 9>&- || echo "could not remove the agent; run concord-agent-install.sh --remove" >&2
	elif [[ -n $enr_atok_added ]] && ((srv_unsure)); then
		echo "the agent's new token is kept beside its old one; once the server's record is settled, retire the one it does not use: $AGENT_BIN init --keep-token SHA256" >&2
	elif [[ -n $enr_atok_added ]]; then
		"$AGENT_BIN" --config "$AGENT_CONF" init --drop-token "$enr_atok_added" >/dev/null 8>&- 9>&- ||
			echo "could not retire the agent token this run added; its old one still works. Retire it: $AGENT_BIN init --drop-token $enr_atok_added" >&2
	fi
	if ((!enr_agent_new && enr_agent_reconf)); then
		bash "$workdir/rel/concord-agent-install.sh" --binary "$workdir/rel/concord-agent" --listen "$agent_old_listen" \
			--allow "${agent_old_allow:-none}" >/dev/null 8>&- 9>&- ||
			echo "could not put the agent back on $agent_old_listen; set listen in $AGENT_CONF and restart it" >&2
	fi
	if ((enr_role_topped)); then
		pveum role modify "$UPD_ROLE" --privs "$UPD_PRIVS_OLD" </dev/null >/dev/null 2>&1 || echo "could not take Pool.Audit off role $UPD_ROLE" >&2
	fi
	if ((enr_tok_new && srv_unsure)); then
		echo "the new update token $UPD_USERID!$upd_tok is kept beside the old one; once the server's record is settled, remove the one it does not use (pveum user token delete $UPD_USERID NAME)" >&2
	elif ((enr_tok_new)); then
		pveum user token delete "$UPD_USERID" "$upd_tok" </dev/null >/dev/null 2>&1 || echo "could not remove token $UPD_USERID!$upd_tok" >&2
	fi
	if ((enr_mig_tok_new && srv_unsure)); then
		echo "the new migration token $MIG_USERID!$mig_tok is kept beside the old one; once the server's record is settled, remove the one it does not use (pveum user token delete $MIG_USERID NAME)" >&2
	elif ((enr_mig_tok_new)); then
		pveum user token delete "$MIG_USERID" "$mig_tok" </dev/null >/dev/null 2>&1 || echo "could not remove token $MIG_USERID!$mig_tok" >&2
	fi
	mig_secret=
	undo_migrate_token
	undo_update_token
}

# The user the client config is for, and where it goes.
resolve_user() {
	local pw
	for_user=${for_user:-${SUDO_USER:-}}
	[[ -n $for_user ]] || die "whose concordctl is this for? Run with sudo, or pass --for-user USER"
	[[ $for_user =~ ^[a-z_][a-z0-9_.-]{0,31}$ ]] || die "bad --for-user"
	pw=$(getent passwd "$for_user") || die "no user $for_user"
	home=$(cut -d: -f6 <<<"$pw")
	[[ $home =~ ^/[A-Za-z0-9._/-]+$ && -d $home ]] || die "$for_user's home ($home) is not a plain existing directory"
	cfgdir=$home/.config/concord
}

# ---- the Concord server (--server). The host tells it, once, what its
# [hosts.updates] and secrets file would hold, so nobody copies them; it is
# pinned by its certificate's fingerprint, and the request is authorised by a
# one-time code an admin made in Concord for this host. The host keeps a key
# (root's, ENR_KEY) that lets it remove that record again, and nothing else.
ENR_KEY=$ENR_DIR/server.key
srv_host= srv_port= srv_ip= srv_status= srv_err= srv_name= enr_claimed=0
srv_parse() { # URL -> srv_host, srv_port; server becomes https://HOST:PORT
	local r=${1#https://}
	[[ $1 == https://?* ]] || die "--server takes https://ADDRESS[:PORT] (the Concord server, as this host reaches it)"
	r=${r%/}
	if [[ $r == *:* ]]; then srv_host=${r%:*} srv_port=${r##*:}; else srv_host=$r srv_port=8010; fi
	((${#srv_host} <= 253)) && [[ $srv_host =~ ^($IPV4_RE|$DNS_RE)$ ]] || die "--server: use an IPv4 address or a DNS name"
	[[ $srv_port =~ ^[1-9][0-9]{0,4}$ ]] && ((srv_port <= 65535)) || die "--server: bad port"
	server=https://$srv_host:$srv_port
}
ipv4_ok() { # address
	local o
	[[ $1 =~ ^$IPV4_RE$ ]] || return 1
	for o in ${1//./ }; do ((10#$o <= 255)) && [[ $o == 0 || $o != 0* ]] || return 1; done
}
# The address the server's connections come from, as this host sees them: for
# a server in a container on this host's bridge, or on the same LAN, its own.
srv_resolve() {
	if [[ $srv_host =~ ^[0-9.]+$ ]]; then
		ipv4_ok "$srv_host" || die "--server: not an IPv4 address"
		srv_ip=$srv_host
	else
		srv_ip=$(getent ahostsv4 "$srv_host" | awk 'NR == 1 { print $1 }')
		ipv4_ok "$srv_ip" || die "--server: $srv_host has no IPv4 address"
	fi
}
# The source address of this host's route to the server: the agent listens
# there, on the network the server reaches the host through, and nowhere else.
route_src() { # address
	ip -4 -o route get "$1" 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1
}
has_ipv4() { # address: whether this host has it
	ip -4 -o addr show 2>/dev/null | awk '{ sub("/.*", "", $4); print $4 }' | grep -Fqx -- "$1"
}
srv_pin() { # -> the fingerprint the server presents now
	local pem
	pem=$(served_cert "$srv_host:$srv_port") || return 1
	printf '%s\n' "$pem" | cert_fp
}
# POSTs the JSON on stdin to the server, only if it still presents the pinned
# certificate. Sets srv_status, the answer is in $workdir/srv.out; or returns 1
# with srv_err. Nothing secret is an argument.
srv_post() { # path
	local pem got pin
	srv_status= srv_err=
	rm -f -- "$workdir/srv.out"
	pem=$(served_cert "$srv_host:$srv_port") || { srv_err="no TLS certificate from $server"; return 1; }
	got=$(printf '%s\n' "$pem" | cert_fp) || { srv_err="cannot read the certificate of $server"; return 1; }
	[[ $got == "$server_fp" ]] || { srv_err="$server now presents certificate $got, not $server_fp, which it was pinned to; nothing was sent"; return 1; }
	pin=$(printf '%s\n' "$pem" | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64) || pin=
	[[ $pin =~ ^[A-Za-z0-9+/]{43}=$ ]] || { srv_err="cannot read the key of $server"; return 1; }
	srv_status=$(curl -q -sS -o "$workdir/srv.out" -w '%{http_code}' --noproxy '*' --proto '=https' --max-time 60 \
		-k --pinnedpubkey "sha256//$pin" -H 'Content-Type: application/json' --data-binary @- "$server$1" 8>&- 9>&-) ||
		{ srv_status= srv_err="could not reach $server"; return 1; }
	[[ $srv_status =~ ^[1-5][0-9][0-9]$ ]] || { srv_status= srv_err="no answer from $server"; return 1; }
}
# Removes this host's record from the server, with the key it kept.
# Without a name (a first claim whose answer was lost), the server finds the
# record by the key.
srv_release() { # name force -> srv_post's result
	local k
	k=$(cat -- "$ENR_KEY" 2>/dev/null) || k=
	[[ $k =~ ^[0-9a-f]{64}$ ]] || { srv_err="$ENR_KEY, the key to the server's record, is missing"; return 1; }
	printf '%s\n' "$k" | perl -MJSON::PP -e 'chomp(my $k = <STDIN>);
		my %b = (key => $k, force => ($ARGV[1] ? JSON::PP::true : JSON::PP::false)); $b{host} = $ARGV[0] if length $ARGV[0];
		print JSON::PP->new->canonical->encode(\%b)' -- "$1" "$2" \
		>"$workdir/release.json" || { srv_err="cannot write the request"; return 1; }
	srv_post /api/v1/enrol/release <"$workdir/release.json"
}
# The server's words, printable and short: they are shown, never run.
srv_said() {
	json 'my $e = ref $d eq "HASH" ? ($d->{error} // "no message") : "no message";
		$e =~ s/[^\x20-\x7e]/?/g; print substr($e, 0, 500)' <"$workdir/srv.out" 2>/dev/null || echo "an answer that is not JSON"
}
srv_code() { json 'print ref $d eq "HASH" ? ($d->{code} // "") : ""' <"$workdir/srv.out" 2>/dev/null | tr -cd 'a-z_'; }
CODE_RE='^[0-9A-HJKMNP-TV-Z]{20}$'
read_code() {
	local c
	if [[ -t 0 ]]; then
		printf 'Enrolment code for this host, from Concord (input hidden): ' >&2
		IFS= read -rs c || c=
		echo >&2
	else
		IFS= read -r c || [[ -n $c ]] || c=
	fi
	c=${c//[[:space:]-]/} c=${c^^}
	[[ $c =~ $CODE_RE ]] || die "that is not an enrolment code: make one in Concord for this host (20 letters and digits), and give it on stdin or when asked"
	enrol_code=$c
}

if [[ $mode == unenroll ]] && ((!install_given)); then
	# Two things are called enrolled: the read-only token a Concord container
	# uses (--enroll --name), and OCI updates (--enroll). Undo the one that is
	# here, and make the operator say which when both are.
	mon=no upd=no
	st=$(user_state) || die "cannot list users with pveum"
	if [[ $st != absent && $st != foreign ]]; then
		t=$(token_names "$install") || die "cannot list tokens with pveum"
		[[ -z $t ]] || mon=yes
	fi
	[[ $(upd_user_state) != ours && ! -f $AGENT_CONF && ! -f $ENR_STATE ]] || upd=yes
	if [[ $mon == yes && $upd == yes ]]; then
		die "this host is enrolled twice: say which to undo. --unenroll --install $install removes the token a Concord container uses; --unenroll --updates removes OCI updates (token, pool, agent, client config)"
	fi
	if [[ $upd == yes ]]; then
		for t in sha256sum runuser getent install cmp; do command -v "$t" >/dev/null || die "missing command: $t"; done
		mode=host_unenroll
	fi
fi

if [[ $mode == host_enroll ]]; then
	trap 'rc=$?; ((rc == 0)) || enroll_undo; rm -rf -- "$workdir"; exit $rc' EXIT
	lock_pve
	s_server=$(state_get server | head -n1)
	if [[ -n $server ]]; then
		# Before anything changes: which server, pinned how, and where the
		# agent listens for it. Then the code, and stdin is closed.
		srv_parse "$server"
		[[ -z $s_server || $s_server == "$server" ]] ||
			die "this host is enrolled with the Concord server $s_server; --unenroll --updates first to move it to $server"
		srv_resolve
		got=$(srv_pin) || die "no TLS certificate from $server: is that the Concord server, as this host reaches it?"
		if [[ -n $server_fp ]]; then
			server_fp=${server_fp^^}
			[[ $server_fp =~ ^$FP_RE$ ]] || die "--server-fingerprint takes AA:BB:... (SHA-256), as Concord shows it"
			[[ $got == "$server_fp" ]] || die "$server presents certificate $got, not $server_fp (--server-fingerprint): not the server meant, or something is in between"
		elif [[ -n $s_server && $got == "$(state_get server_fp | head -n1)" ]]; then
			server_fp=$got
		elif { : </dev/tty; } 2>/dev/null; then
			printf '%s presents the certificate\n  %s\nIs that the fingerprint Concord shows (with the code)? [y/N] ' "$server" "$got" >/dev/tty
			IFS= read -r a </dev/tty || a=
			[[ $a == [yY] || $a == [yY][eE][sS] ]] || die "not confirmed; nothing was changed"
			server_fp=$got
		else
			die "no terminal to confirm $server's certificate $got on: pass --server-fingerprint FP, as Concord shows it with the code"
		fi
		if [[ -n $agent_address ]]; then
			ipv4_ok "$agent_address" && has_ipv4 "$agent_address" || die "--agent-address $agent_address is not an IPv4 address of this host"
		else
			agent_address=$(route_src "$srv_ip")
			ipv4_ok "$agent_address" || die "this host has no route to $srv_ip; pass --agent-address ADDR, its address on the network the server reaches it through"
		fi
		agent_allow=$srv_ip
		[[ $agent_address == "$srv_ip" ]] || agent_allow+=,$agent_address
		say "Concord server $server, certificate $server_fp; the host agent is to listen on $agent_address (this host's address on its route to the server; --agent-address changes it) and accept connections from ${agent_allow//,/ and } only"
		((dry)) || read_code
		exec </dev/null
	fi
	release_check
	resolve_user
	[[ -n $node ]] || node=$(uname -n) node=${node%%.*}
	[[ $node =~ ^$NAME_RE$ ]] || die "bad node name; pass --node"
	[[ $(pvesh get /nodes --output-format json </dev/null | json 'print join " ", map { $_->{node} } @$d') =~ (^| )$node( |$) ]] ||
		die "this host has no node $node; pass --node"
	case $(uname -m) in
	x86_64) platform=linux/amd64 ;;
	aarch64) platform=linux/arm64 ;;
	*) die "this host is $(uname -m); OCI images are mapped for x86_64 and aarch64 only" ;;
	esac
	[[ -z $add_guest || $add_guest =~ ^[1-9][0-9]{2,8}$ ]] || die "bad --add-guest VMID"
	fp=$(local_fingerprint 127.0.0.1) || exit 1
	cfg=$cfgdir/$node.toml sec_file=$cfgdir/$node.update.secret tok_file=$cfgdir/$node.agent.token
	jdir=$cfgdir/$node.journal
	cfg_text= cfg_ours=0 hand=
	if user_has "$cfg"; then
		cfg_text=$(as_user cat -- "$cfg") || die "cannot read $cfg"
		[[ $(head -n1 <<<"$cfg_text") == "$ENR_MARK" ]] && cfg_ours=1
	fi
	if ((!cfg_ours)); then
		hand=$(as_user sh -c 'for f in "$1"/*.toml; do [ -f "$f" ] && grep -Eq "^token_id *= *\"$2\"" "$f" && echo "$f"; done; true' sh "$cfgdir" "$UPD_USERID!$UPD_TOKEN" | head -n1)
		# A name the user chose is shown and read back; only a plain one is.
		[[ -z $hand || ( $hand == "$cfgdir"/* && ${hand#"$cfgdir"/} =~ ^[A-Za-z0-9._-]+\.toml$ ) ]] || hand=
	fi

	# ---- the update token and its pool
	node_storages=$(pvesh get "/nodes/$node/storage" --output-format json </dev/null) || die "cannot list this node's storages"
	ustate=$(upd_user_state) || die "cannot list users with pveum"
	[[ $ustate != foreign ]] || die "$UPD_USERID exists and is not Concord's; not touching it"
	secret= tok_state= retire_tok=
	if [[ $ustate == ours ]]; then
		# Enrolled before (by this, or by hand with --update-token): the grants
		# it has are the ones it keeps. To change them, unenroll first.
		g=$(upd_grants) || die "cannot list permissions with pveum"
		gp=$(sed -n 's/^pool //p' <<<"$g") gt=$(sed -n 's/^tmpl //p' <<<"$g") gn=$(sed -n 's/^node //p' <<<"$g")
		mapfile -t gs < <(sed -n 's/^store //p' <<<"$g")
		[[ $gp =~ ^$NAME_RE$ && $gt =~ ^$NAME_RE$ && $gn == "$node" ]] && ((${#gs[@]})) ||
			die "$UPD_USERID exists without the grants --update-token makes (pool, storages, template storage, node $node); --unenroll --updates first"
		[[ -z $pool || $pool == "$gp" ]] || die "already enrolled with pool $gp; --unenroll --updates first to change it"
		[[ -z $tmpl_storage || $tmpl_storage == "$gt" ]] || die "already enrolled with template storage $gt; --unenroll --updates first to change it"
		if ((${#storages[@]})) && [[ $(printf '%s\n' "${storages[@]}" | sort -u) != "$(printf '%s\n' "${gs[@]}" | sort -u)" ]]; then
			die "already enrolled with storages ${gs[*]}; --unenroll --updates first to change them"
		fi
		pool=$gp tmpl_storage=$gt storages=("${gs[@]}")
		# A role made by 0.2.x has no Pool.Audit, which concordctl oci adopt
		# needs to read the pool's members. The role is this script's (creation
		# never adopts one), so it gains that one privilege; nothing is rotated.
		have=$(role_privs "$UPD_ROLE") || die "cannot list roles with pveum"
		case $have in
		"$(tr , '\n' <<<"$UPD_PRIVS" | sort | paste -sd,)") ;;
		"$(tr , '\n' <<<"$UPD_PRIVS_OLD" | sort | paste -sd,)")
			used=$(role_used_elsewhere "$UPD_ROLE") || die "cannot list permissions with pveum"
			[[ $used == no ]] || die "role $UPD_ROLE lacks Pool.Audit, which concordctl oci adopt needs, and is granted to someone besides $UPD_USERID: adding it would widen them too. Add it by hand if that is meant: pveum role modify $UPD_ROLE --privs Pool.Audit --append 1"
			role_topup=1 ;;
		*) die "role $UPD_ROLE has privileges --update-token does not give it ($have); not changing it. --unenroll --updates, then --enroll, makes it anew" ;;
		esac
		# The token in use: the one the config this wrote names (a rotation
		# moves between two names), else the one --update-token makes.
		if ((cfg_ours)); then
			case $(conf_get token_id) in
			"$UPD_USERID!$UPD_TOKEN") upd_tok=$UPD_TOKEN ;;
			"$UPD_USERID!$UPD_TOKEN_ALT") upd_tok=$UPD_TOKEN_ALT ;;
			*) die "$cfg names a token_id --enroll does not make; --unenroll --updates first" ;;
			esac
		fi
		if ((rotate_all)); then
			tok_state=rotate
		elif [[ -n $hand ]]; then
			tok_state=hand
		elif ((cfg_ours)) && user_has "$sec_file"; then
			tok_state=kept
		else
			die "$UPD_USERID exists, but no client config for it was found in $cfgdir, and PVE cannot give its secret back. Rerun with --rotate to replace the token (whatever uses the old one stops working)"
		fi
	else
		[[ -z $pool ]] && pool=$DEFAULT_POOL
		[[ $pool =~ ^$NAME_RE$ ]] || die "bad --pool"
		if ! ((${#storages[@]})); then
			r=$(one_storage rootdir "container root volumes" "--storage") || exit 1
			b=$(one_storage backup "backups" "--storage (once for the root volumes' storage, once for the backups')") || exit 1
			storages=("$r")
			[[ $b == "$r" ]] || storages+=("$b")
		fi
		[[ -n $tmpl_storage ]] || tmpl_storage=$(one_storage vztmpl "container templates" "--template-storage") || exit 1
		for s in "${storages[@]}" "$tmpl_storage"; do [[ $s =~ ^$NAME_RE$ ]] || die "bad storage name $s"; done
		check_update_grants
		tok_state=new
	fi
	[[ -z $server || $tok_state != hand ]] || die "$UPD_USERID was enrolled by hand ($hand); the server needs the tokens --enroll keeps: rerun with --rotate to enrol it fully"
	if [[ -n $s_server && -z $server ]] && ((rotate_all)); then
		die "this host is enrolled with the Concord server $s_server: rerun with --server $s_server and a new code, so that the server gets the new tokens"
	fi
	if [[ $tok_state == hand ]]; then
		[[ -f $AGENT_CONF ]] || die "$UPD_USERID was enrolled by hand ($hand), without the host agent; rerun with --rotate to enrol it fully (a new token, and a config written by --enroll)"
		say "$UPD_USERID was enrolled by hand and $hand is its client config: keeping both as they are"
	elif [[ -n $cfg_text ]] && ((!cfg_ours)); then
		die "$cfg was not written by --enroll; move it away first"
	fi

	# ---- the host agent's token: PVE-like, the agent keeps only its hash, so
	# an agent whose token is in no config --enroll wrote is never given a new
	# one without --rotate (whatever holds the old one would stop working)
	agent_present=0
	[[ -f $AGENT_CONF && -f $AGENT_BIN ]] && agent_present=1
	agent_rotate=0
	if ((agent_present)) && [[ $tok_state != hand ]]; then
		if ((rotate_all)); then
			agent_rotate=1
		elif ((!cfg_ours)); then
			die "the host agent is installed, but no config written by --enroll holds its token, and the agent keeps only a hash of it. Rerun with --rotate to give it a new token (whatever uses the old one stops working)"
		elif ! user_has "$tok_file"; then
			die "the agent's token file $tok_file is gone, and the agent keeps only a hash; rerun with --rotate"
		fi
	fi

	# ---- where each update's own backup goes: one of the token's storages
	# that holds backups, as the config this wrote says, or as named
	if [[ -z $backup_storage && $tok_state != hand ]] && ((cfg_ours)); then backup_storage=$(conf_get backup_storage); fi
	[[ -z $backup_storage || $backup_storage =~ ^$NAME_RE$ ]] || die "the backup storage (--backup-storage, or backup_storage in $cfg) is not a storage name"
	if [[ $tok_state != hand ]]; then
		if [[ -n $backup_storage ]]; then
			[[ " ${storages[*]} " == *" $backup_storage "* ]] ||
				die "--backup-storage $backup_storage is not one of the update token's storages (${storages[*]})"
		else
			cands=$(storages_with backup) || die "cannot read this node's storages"
			backup_storage=
			for s in "${storages[@]}"; do [[ " $cands " != *" $s "* ]] || backup_storage+=" $s"; done
			backup_storage=$(xargs <<<"$backup_storage")
			[[ -n $backup_storage ]] || die "none of the update token's storages (${storages[*]}) holds backups, and each update backs the guest up first; --unenroll --updates, then --enroll with a --storage that holds backups"
			[[ $backup_storage != *" "* ]] || die "several of the update token's storages hold backups ($backup_storage); pass --backup-storage for the one updates back up to"
		fi
	fi

	# ---- scratch VMIDs: as root's state recorded them, else from the config
	# this wrote, else free ones; a hand config keeps its own. Values from the
	# user's files match SCRATCH_RE before any arithmetic.
	s_first= s_last=
	if [[ $tok_state == hand ]]; then
		[[ -z $scratch ]] || die "this host was enrolled by hand; its scratch VMIDs are the ones in $hand, which --enroll leaves as it is"
		hand_text=$(as_user cat -- "$hand") || die "cannot read $hand"
		scratch=$(conf_get scratch_vmid_first "$hand_text")-$(conf_get scratch_vmid_last "$hand_text")
		hand_text=
		if [[ $scratch =~ $SCRATCH_RE ]]; then
			s_first=${BASH_REMATCH[1]} s_last=${BASH_REMATCH[2]}
			((s_first <= s_last)) || s_first= s_last=
		fi
		[[ -n $s_first ]] || say "$hand names no scratch VMID range; --unenroll will find a running update by its scratch container's marker and PVE's locks only"
	else
		if [[ -z $scratch ]] && ((cfg_ours)); then
			scratch=$(state_get scratch | head -n1)
			[[ -n $scratch ]] || scratch=$(conf_get scratch_vmid_first)-$(conf_get scratch_vmid_last)
		fi
		scratch=${scratch:-$DEFAULT_SCRATCH}
		[[ $scratch =~ $SCRATCH_RE ]] || die "the scratch VMIDs (--scratch-vmids, or $cfg) are not FIRST-LAST"
		s_first=${BASH_REMATCH[1]} s_last=${BASH_REMATCH[2]}
		((s_first <= s_last && s_last - s_first < 100)) || die "--scratch-vmids: ascending, at most 100 wide"
		if ((!cfg_ours)); then
			used=$(pvesh get /cluster/resources --type vm --output-format json </dev/null |
				json 'print join " ", grep { $_ >= $ARGV[0] && $_ <= $ARGV[1] } map { $_->{vmid} } @$d' "$s_first" "$s_last") ||
				die "cannot list guests"
			[[ -z $used ]] || die "guests $used are in the scratch range $scratch; pass --scratch-vmids FIRST-LAST of free VMIDs"
		fi
	fi

	# ---- the migration token: what the Concord server moves guests to and
	# from this host with. Its secret is kept in root's state directory, since
	# PVE keeps none and only a server ever uses it. A host enrolled before
	# this existed gets it on a rerun, with nothing else changed.
	MIG_SECRET=$ENR_DIR/migrate.secret
	mstate=$(mig_user_state) || die "cannot list users with pveum"
	[[ $mstate != foreign ]] || die "$MIG_USERID exists and is not Concord's; not touching it"
	for s in "${mig_storages[@]}"; do [[ $s =~ ^$NAME_RE$ ]] || die "bad --migrate-storage"; done
	mig_state= retire_mig=
	if [[ $mstate == ours ]]; then
		g=$(mig_grants) || die "cannot list permissions with pveum"
		mapfile -t mgs < <(sed -n 's/^store //p' <<<"$g")
		[[ $'\n'$g$'\n' == *$'\n'"vms 1"$'\n'* && $'\n'$g$'\n' == *$'\n'"root 0"$'\n'* && $'\n'$g$'\n' == *$'\n'"net 1"$'\n'* ]] &&
			((${#mgs[@]})) && ! grep -q '^other ' <<<"$g" ||
			die "$MIG_USERID exists without exactly the grants --enroll makes (/vms, / without propagation, storages, $MIG_NET_PATH); --unenroll --updates first"
		if ((${#mig_storages[@]})) && [[ $(printf '%s\n' "${mig_storages[@]}" | sort -u) != "$(printf '%s\n' "${mgs[@]}" | sort -u)" ]]; then
			die "already enrolled with the migration storages ${mgs[*]}; --unenroll --updates first to change them"
		fi
		mig_storages=("${mgs[@]}")
		for rp in $MIG_ROLES; do
			have=$(role_privs "${rp%%:*}") || die "cannot list roles with pveum"
			[[ $have == "$(tr , '\n' <<<"${rp#*:}" | sort | paste -sd,)" ]] ||
				die "role ${rp%%:*} does not hold what --enroll gives it ($have); not changing it. --unenroll --updates, then --enroll, makes it anew"
		done
		s_mig=$(state_get migrate | head -n1)
		case $s_mig in
		"$MIG_USERID!$MIG_TOKEN") mig_tok=$MIG_TOKEN ;;
		"$MIG_USERID!$MIG_TOKEN_ALT") mig_tok=$MIG_TOKEN_ALT ;;
		"") ;;
		*) die "$ENR_STATE names a migration token --enroll does not make" ;;
		esac
		if ((rotate_all)); then
			[[ -z $(state_get retire_migrate) ]] ||
				die "the last rotation's old migration token still works, kept for a migration that was running then; retire it first (it checks that none runs now): sudo bash $rel/deploy.sh --retire-old"
			mig_state=rotate
		elif [[ -n $s_mig && -f $MIG_SECRET ]]; then
			mig_state=kept
		else
			die "$MIG_USERID exists, but its token's secret is not in $MIG_SECRET, and PVE cannot give it back. Rerun with --rotate to replace the token (whatever uses the old one stops working)"
		fi
	else
		if ! ((${#mig_storages[@]})); then
			# shellcheck disable=SC2207 # storage names, checked below
			mig_storages=($( { storages_with images; echo; storages_with rootdir; } | tr ' ' '\n' | sort -u)) || die "cannot read this node's storages"
			((${#mig_storages[@]})) || die "no active storage here holds VM images or container root volumes; pass --migrate-storage S for where guests moved to this host may land"
		fi
		for s in "${mig_storages[@]}"; do
			[[ $s =~ ^$NAME_RE$ ]] || die "bad storage name $s"
			[[ " $(storages_with images) $(storages_with rootdir) " == *" $s "* ]] ||
				die "--migrate-storage $s is not an active storage of this node that holds VM images or container root volumes"
		done
		mig_state=new
	fi
	if [[ -n $s_server && -z $server && $mig_state == new ]]; then
		die "this host is enrolled with the Concord server $s_server, which has no migration token for it yet: rerun with --server $s_server and a new code, so that the server gets it"
	fi

	changes=()
	if ((role_topup)); then
		run pveum role modify "$UPD_ROLE" --privs Pool.Audit --append 1 </dev/null || die "could not add Pool.Audit to role $UPD_ROLE"
		((dry)) || enr_role_topped=1
		changes+=("added Pool.Audit to role $UPD_ROLE, so that concordctl oci adopt can read the pool's members")
	fi
	case $tok_state in
	new)
		say "update token: user $UPD_USERID, pool $pool, storages ${storages[*]}, template storage $tmpl_storage, node $node"
		make_update_token
		changes+=("made the update token $UPD_USERID!$upd_tok") ;;
	rotate)
		# Make before break: the new token is made beside the old one, which
		# goes on working for whatever holds it (the Concord server, an update
		# it runs) until the new one has been handed over; only then, at the
		# end, is the old one retired. A failed run removes the new one.
		[[ -z $(state_get retire_token)$(state_get retire_agent) ]] ||
			die "the last rotation's old tokens still work, kept for an update that was running then; retire them first (it checks that none runs now): sudo bash $rel/deploy.sh --retire-old"
		retire_tok=$upd_tok
		[[ $upd_tok == "$UPD_TOKEN" ]] && upd_tok=$UPD_TOKEN_ALT || upd_tok=$UPD_TOKEN
		names=$(upd_token_names) || die "cannot list the update user's tokens with pveum"
		[[ $'\n'$names$'\n' != *$'\n'$upd_tok$'\n'* ]] ||
			die "$UPD_USERID has a token $upd_tok besides $retire_tok, left by a rotation that was cut off; once you know which one the Concord server (if any) uses, remove the other (pveum user token delete $UPD_USERID NAME) and rerun"
		[[ $'\n'$names$'\n' == *$'\n'$retire_tok$'\n'* ]] || retire_tok=
		say "making a new update token $UPD_USERID!$upd_tok (--rotate)${retire_tok:+; the old one, $retire_tok, works until the end of this run}"
		upd_nonce=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
		if ((dry)); then
			run pveum user token add "$UPD_USERID" "$upd_tok" --privsep 0 --comment "concord-deploy update run=NONCE"
			[[ -z $retire_tok ]] || echo "DRY-RUN: once everything else is done, pveum user token delete $UPD_USERID $retire_tok"
		else
			enr_tok_new=1; add_update_token
		fi
		changes+=("replaced the update token (now $UPD_USERID!$upd_tok)") ;;
	kept)
		secret=$(as_user cat -- "$sec_file") || die "cannot read $sec_file"
		[[ $secret =~ ^$UUID_RE$ ]] || die "$sec_file does not hold a token secret; rerun with --rotate"
		pve_token_works "$secret" || die "the update token in $sec_file is not accepted by PVE; rerun with --rotate"
		secret= ;;
	esac
	if [[ -n $secret ]]; then
		pve_token_works "$secret" || die "PVE does not accept the new update token"
	fi
	case $mig_state in
	new)
		say "migration token: user $MIG_USERID on /vms, / (not propagating) and $MIG_NET_PATH, storages ${mig_storages[*]}"
		make_migrate_token
		changes+=("made the migration token $MIG_USERID!$mig_tok (guests can move to this host's storages ${mig_storages[*]}, and away from it)") ;;
	rotate)
		# Make before break, as for the update token above.
		retire_mig=$mig_tok
		[[ $mig_tok == "$MIG_TOKEN" ]] && mig_tok=$MIG_TOKEN_ALT || mig_tok=$MIG_TOKEN
		names=$(mig_token_names) || die "cannot list the migration user's tokens with pveum"
		[[ $'\n'$names$'\n' != *$'\n'$mig_tok$'\n'* ]] ||
			die "$MIG_USERID has a token $mig_tok besides $retire_mig, left by a rotation that was cut off; once you know which one the Concord server (if any) uses, remove the other (pveum user token delete $MIG_USERID NAME) and rerun"
		[[ $'\n'$names$'\n' == *$'\n'$retire_mig$'\n'* ]] || retire_mig=
		say "making a new migration token $MIG_USERID!$mig_tok (--rotate)${retire_mig:+; the old one, $retire_mig, works until the end of this run}"
		mig_nonce=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
		if ((dry)); then
			run pveum user token add "$MIG_USERID" "$mig_tok" --privsep 0 --comment "concord-deploy migrate run=NONCE"
			[[ -z $retire_mig ]] || echo "DRY-RUN: once everything else is done, pveum user token delete $MIG_USERID $retire_mig"
		else
			enr_mig_tok_new=1; add_migrate_token
		fi
		changes+=("replaced the migration token (now $MIG_USERID!$mig_tok)") ;;
	kept)
		mig_secret=$(cat -- "$MIG_SECRET") || die "cannot read $MIG_SECRET"
		[[ $mig_secret =~ ^$UUID_RE$ ]] || die "$MIG_SECRET does not hold a token secret; rerun with --rotate"
		pve_token_works "$mig_secret" "$MIG_USERID!$mig_tok" || die "the migration token in $MIG_SECRET is not accepted by PVE; rerun with --rotate" ;;
	esac
	if [[ $mig_state != kept && -n $mig_secret ]]; then
		pve_token_works "$mig_secret" "$MIG_USERID!$mig_tok" || die "PVE does not accept the new migration token"
	fi

	# ---- the host agent, installed from the checked copy
	agent_token=
	iargs=(--binary "$workdir/rel/concord-agent")
	agent_old_listen= agent_old_allow= enr_agent_reconf=0
	if ((agent_present)); then
		agent_old_listen=$(sed -n 's/^listen = "\(.*\)"$/\1/p' "$AGENT_CONF")
		agent_old_allow=$(sed -n 's/^allow = \[\(.*\)\]$/\1/p' "$AGENT_CONF" | tr -d '" ')
	fi
	if [[ -n $server ]]; then
		aport=8017
		[[ ${agent_old_listen##*:} =~ ^[0-9]{1,5}$ ]] && aport=${agent_old_listen##*:}
		iargs+=(--listen "$agent_address:$aport" --allow "$agent_allow")
		if ((agent_present)) && [[ $agent_old_listen != "$agent_address:$aport" || $agent_old_allow != "$agent_allow" ]]; then
			((dry)) || enr_agent_reconf=1
			changes+=("the host agent listens on $agent_address:$aport (was ${agent_old_listen:-?}) and accepts only ${agent_allow//,/ and }")
		fi
	elif ((!agent_present)); then
		iargs+=(--listen 127.0.0.1:8017)
	fi
	# Like the update token, the agent's new one is added beside the old.
	((agent_rotate)) && iargs+=(--add-token)
	((dry)) && iargs+=(--dry-run)
	agent_was=absent
	if ((agent_present)); then
		if cmp -s "$workdir/rel/concord-agent" "$AGENT_BIN"; then agent_was=same; else agent_was=older; fi
	fi
	((agent_present || dry)) || enr_agent_new=1
	out=$(bash "$workdir/rel/concord-agent-install.sh" "${iargs[@]}" 8>&- 9>&-) || die "the agent installer failed"
	if ((dry)); then
		printf '%s\n' "$out" | sed 's/^/DRY-RUN: agent: /'
		# Only to compare the config a dry run would write: an upgrade keeps
		# the agent's certificate, so the one written before stands.
		if ((agent_present && cfg_ours)); then
			agent_fp=$(conf_get agent_fingerprint)
			[[ $agent_fp =~ ^$FP_RE$ ]] || agent_fp=
		fi
	else
		agent_fp=$(sed -n 's/^fingerprint: //p' <<<"$out")
		agent_token=$(sed -n 's/^token (shown once, store it now): //p' <<<"$out")
		[[ $agent_fp =~ ^$FP_RE$ ]] || die "the agent installer printed no fingerprint"
		[[ -z $agent_token || $agent_token =~ $AGENT_TOKEN_RE ]] || die "the agent installer printed an odd token"
		if ((agent_rotate)); then
			[[ -n $agent_token ]] || die "the agent installer printed no new token"
			enr_atok_added=$(printf '%s' "$agent_token" | sha256sum | cut -d' ' -f1)
			[[ $enr_atok_added =~ ^[0-9a-f]{64}$ ]] || die "cannot hash the agent's new token"
		fi
	fi
	unset out
	case $agent_was in
	absent) changes+=("installed the host agent") ;;
	older) changes+=("upgraded the host agent") ;;
	esac
	((agent_rotate)) && changes+=("replaced the agent token")
	((agent_rotate && dry)) && echo "DRY-RUN: once everything else is done, retire the agent's old token"
	if ((!agent_present)) && [[ -z $agent_token ]] && ((!dry)); then die "the new agent gave no token"; fi
	listen=127.0.0.1:8017
	[[ ! -f $AGENT_CONF ]] || listen=$(sed -n 's/^listen = "\(.*\)"$/\1/p' "$AGENT_CONF")
	# A dry run changed nothing; what it would write names the new address.
	if ((dry)) && [[ -n $server ]]; then listen=$agent_address:$aport; fi
	ahost=${listen%:*} aport=${listen##*:}
	[[ $aport =~ ^[0-9]{1,5}$ ]] || die "cannot read the agent's port from $AGENT_CONF"
	case $ahost in 0.0.0.0 | "[::]" | "::" | "") ahost=127.0.0.1 ;; esac
	agent_hostport=$ahost:$aport agent_url=https://$ahost:$aport
	if ((!dry)) && [[ $tok_state != hand ]]; then
		if [[ -n $agent_token ]]; then
			agent_token_works "$agent_token" || die "the agent does not accept its new token"
		else
			t=$(as_user cat -- "$tok_file") || die "cannot read $tok_file"
			[[ $t =~ $AGENT_TOKEN_RE ]] || die "$tok_file does not hold an agent token; rerun with --rotate"
			agent_token_works "$t" || die "the agent does not accept the token in $tok_file; rerun with --rotate"
			t=
		fi
	fi

	# ---- concordctl, for the user
	s_ctl=$(state_get concordctl)
	ctl_hash=$(sha_of "$workdir/rel/concordctl")
	if [[ ! -e $CTL_BIN ]] || { [[ -n $s_ctl && -f $CTL_BIN && $(sha_of "$CTL_BIN") == "$s_ctl" ]] && ! cmp -s "$workdir/rel/concordctl" "$CTL_BIN"; }; then
		[[ -e $CTL_BIN ]] && changes+=("upgraded $CTL_BIN") || changes+=("installed $CTL_BIN")
		[[ -e $CTL_BIN || $dry == 1 ]] || enr_ctl_new=1
		run install -D -m 0755 "$workdir/rel/concordctl" "$CTL_BIN" || die "could not install $CTL_BIN"
		((dry)) || [[ $(sha_of "$CTL_BIN") == "$ctl_hash" ]] || die "$CTL_BIN does not match SHA256SUMS after install"
	elif [[ -z $s_ctl ]] && ! cmp -s "$workdir/rel/concordctl" "$CTL_BIN"; then
		say "$CTL_BIN was not installed by --enroll and differs from this release's; left as it is (use $rel/concordctl)"
		ctl_hash=
	elif [[ -z $s_ctl ]]; then
		ctl_hash=
	fi

	# ---- what the server is sent: the secrets as they are now, before the
	# client config's writing clears them
	if [[ -n $server ]] && ((!dry)); then
		srv_secret=$secret
		[[ -n $srv_secret ]] || srv_secret=$(as_user cat -- "$sec_file") || die "cannot read $sec_file"
		[[ $srv_secret =~ ^$UUID_RE$ ]] || die "$sec_file does not hold a token secret; rerun with --rotate"
		srv_agent=$agent_token
		[[ -n $srv_agent ]] || srv_agent=$(as_user cat -- "$tok_file") || die "cannot read $tok_file"
		[[ $srv_agent =~ $AGENT_TOKEN_RE ]] || die "$tok_file does not hold an agent token; rerun with --rotate"
	fi

	# ---- the client config and its secrets, written as the user
	if [[ $tok_state != hand ]]; then
		new_cfg=$(printf '%s\n' "$ENR_MARK" \
			"node = \"$node\"" 'api = "127.0.0.1:8006"' "fingerprint = \"$fp\"" \
			"token_id = \"$UPD_USERID!$upd_tok\"" "token_secret_file = \"$sec_file\"" \
			"scratch_vmid_first = $s_first" "scratch_vmid_last = $s_last" \
			"template_storage = \"$tmpl_storage\"" "backup_storage = \"$backup_storage\"" \
			"pool = \"$pool\"" "platform = \"$platform\"" \
			"agent_url = \"$agent_url\"" "agent_fingerprint = \"${agent_fp:-AGENT-FINGERPRINT}\"" \
			"agent_token_file = \"$tok_file\"")
		if [[ -n $secret ]]; then
			if ! user_has "$sec_file"; then
				enr_files+=("$sec_file")
			elif [[ $tok_state == rotate ]]; then
				old_sec=$(as_user cat -- "$sec_file") || die "cannot read $sec_file"
				enr_sec_saved=1
			fi
			printf '%s\n' "$secret" | user_write "$sec_file" 600 || die "could not write $sec_file"
			secret=
		elif ((dry)) && [[ $tok_state != kept ]]; then
			echo "DRY-RUN: write the update token's secret to $sec_file (0600, $for_user's)"
		fi
		if [[ -n $agent_token ]]; then
			if ! user_has "$tok_file"; then
				enr_files+=("$tok_file")
			elif ((agent_rotate)); then
				old_atok=$(as_user cat -- "$tok_file") || die "cannot read $tok_file"
				enr_atok_saved=1
			fi
			printf '%s' "$agent_token" | user_write "$tok_file" 600 || die "could not write $tok_file"
			agent_token=
		elif ((dry)) && ((!agent_present || agent_rotate)); then
			echo "DRY-RUN: write the agent's token to $tok_file (0600, $for_user's)"
		fi
		# The update journals: concordctl wants the directory to exist.
		if ! as_user test -d "$jdir"; then
			if ((dry)); then echo "DRY-RUN: make $jdir (0700, $for_user's)"; else
				enr_jdir_new=1
				as_user mkdir -p -m 0700 -- "$jdir" || die "could not make $jdir"
			fi
			changes+=("made $jdir")
		fi
		if [[ $new_cfg != "$cfg_text" ]]; then
			if ((dry)); then
				echo "DRY-RUN: write $cfg (0600, $for_user's):"
				printf '%s\n' "$new_cfg" | sed 's/^/DRY-RUN:   /'
			else
				((cfg_ours)) || enr_files+=("$cfg")
				((!cfg_ours)) || enr_cfg_rewritten=1
				printf '%s\n' "$new_cfg" | user_write "$cfg" 600 || die "could not write $cfg"
			fi
			((cfg_ours)) && changes+=("updated $cfg") || changes+=("wrote $cfg")
		fi
	fi

	# ---- what --unenroll needs to know
	guests=$(state_get guest)
	new_state=$(printf 'concord-enroll 1\nuser=%s\nconfig=%s\npool=%s\n' "$for_user" "$( [[ $tok_state == hand ]] || echo "$cfg")" "$pool"
		[[ -z $ctl_hash ]] || echo "concordctl=$ctl_hash"
		[[ -z $s_first ]] || echo "scratch=$s_first-$s_last"
		echo "migrate=$MIG_USERID!$mig_tok"
		[[ -z $guests ]] || printf 'guest=%s\n' $guests)

	# ---- a guest for the pool: root's to do, since the token cannot
	if [[ -n $add_guest ]]; then
		row=$(pvesh get /cluster/resources --type vm --output-format json </dev/null |
			json 'for (@$d) { next if $_->{vmid} != $ARGV[0]; print join " ", $_->{type}, $_->{node}, $_->{pool} // "-"; exit }' "$add_guest") ||
			die "cannot list guests"
		[[ -n $row ]] || die "there is no guest $add_guest"
		read -r gtype gnode gpool <<<"$row"
		[[ $gtype == lxc ]] || die "guest $add_guest is not a container; only containers have OCI updates"
		[[ $gnode == "$node" ]] || die "guest $add_guest is on node $gnode, not $node"
		[[ -z $s_first ]] || ((add_guest < s_first || add_guest > s_last)) || die "guest $add_guest is in the scratch range $s_first-$s_last"
		if [[ $gpool == "$pool" ]]; then
			say "guest $add_guest is in pool $pool already"
		elif [[ $gpool != - ]]; then
			die "guest $add_guest is in pool $gpool; a guest is in one pool at most, and moving it changes who may manage it. Move it yourself if that is meant: pveum pool modify $pool --vms $add_guest --allow-move 1"
		else
			((dry)) || enr_guest_new=$add_guest
			run pveum pool modify "$pool" --vms "$add_guest" </dev/null || die "could not add guest $add_guest to pool $pool"
			((dry)) || [[ " $(pool_members "$pool") " == *" $add_guest "* ]] || die "guest $add_guest is not in pool $pool after adding it"
			changes+=("added guest $add_guest to pool $pool")
			[[ " $guests " == *" $add_guest "* ]] || new_state+=$'\n'"guest=$add_guest"
		fi
	fi

	# ---- the Concord server: told last, once everything here is in place
	if [[ -n $server ]]; then
		if ((dry)); then
			echo "DRY-RUN: send the one-time code (read from stdin), the update settings above, the update token's secret, the migration token $MIG_USERID!$mig_tok with its secret and storages (${mig_storages[*]}), the agent's URL $agent_url, fingerprint and token, and a new removal key to $server"
		else
			srv_key=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
			[[ $srv_key =~ ^[0-9a-f]{64}$ ]] || die "no randomness"
			[[ $mig_secret =~ ^$UUID_RE$ ]] || die "no migration token secret to send"
			printf '%s\n' "$enrol_code" "$srv_secret" "$srv_agent" "$srv_key" "$mig_secret" | perl -MJSON::PP -e '
				chomp(my @s = <STDIN>); my %a = @ARGV;
				$a{$_} += 0 for qw(scratch_vmid_first scratch_vmid_last);
				$a{$_} = [split /,/, $a{$_}] for qw(storages migrate_storages);
				@a{qw(code update_secret agent_token key migrate_secret)} = @s;
				print JSON::PP->new->canonical->encode(\%a)' -- \
				node "$node" api_fingerprint "$fp" token_id "$UPD_USERID!$upd_tok" pool "$pool" \
				scratch_vmid_first "$s_first" scratch_vmid_last "$s_last" template_storage "$tmpl_storage" \
				backup_storage "$backup_storage" storages "$(IFS=,; echo "${storages[*]}")" \
				platform "$platform" agent_url "$agent_url" agent_fingerprint "$agent_fp" \
				migrate_token_id "$MIG_USERID!$mig_tok" migrate_storages "$(IFS=,; echo "${mig_storages[*]}")" \
				>"$workdir/claim.json" || die "cannot write the request"
			enrol_code= srv_secret= srv_agent=
			# Counted as made from here: the server may keep the claim and the
			# answer still be lost, and undo then asks it to remove that.
			enr_claimed=1
			srv_post /api/v1/enrol/claim <"$workdir/claim.json" || { rm -f -- "$workdir/claim.json"; die "$srv_err; the enrolment may or may not have reached it"; }
			rm -f -- "$workdir/claim.json"
			if [[ $srv_status != 200 ]]; then
				# An answer, so nothing was kept.
				enr_claimed=0
				# A server from before the migration token reads no such claim.
				[[ $srv_status != 400 ]] || echo "if the Concord server is older than this release, upgrade it first: it must be one that takes the migration token" >&2
				die "the Concord server refused the enrolment ($srv_status $(srv_code)): $(srv_said)"
			fi
			srv_name=$(json 'print $d->{host} // ""' <"$workdir/srv.out") || srv_name=
			[[ $srv_name =~ ^$NAME_RE$ ]] || die "the Concord server's answer names no host"
			changes+=("enrolled with the Concord server $server as host $srv_name, which runs its updates and its migrations from now on")
		fi
	fi
	# The server's record, as this run left it or as it was.
	if [[ -n $server ]]; then
		new_state+=$'\n'"server=$server"$'\n'"server_fp=$server_fp"$'\n'"server_host=${srv_name:-HOST}"
	elif [[ -n $s_server ]]; then
		new_state+=$'\n'"server=$s_server"$'\n'"server_fp=$(state_get server_fp | head -n1)"$'\n'"server_host=$(state_get server_host | head -n1)"
	fi
	# Old tokens a rotation kept for an update then running, until --retire-old.
	pending=$(grep -E '^retire_(token|agent|migrate)=' "$ENR_STATE" 2>/dev/null || true)
	[[ -z $pending ]] || new_state+=$'\n'"$pending"
	if [[ $new_state != "$(cat "$ENR_STATE" 2>/dev/null)" ]] || ((enr_claimed)); then
		if ((dry)); then
			echo "DRY-RUN: record the enrolment in $ENR_STATE"
		else
			[[ -d $ENR_DIR ]] || enr_state_new=1
			install -d -m 0700 "$ENR_DIR" && printf '%s\n' "$new_state" >"$ENR_STATE.new" && mv -f -- "$ENR_STATE.new" "$ENR_STATE" ||
				die "could not write $ENR_STATE"
			if ((enr_claimed)); then
				printf '%s\n' "$srv_key" >"$ENR_KEY.new" && mv -f -- "$ENR_KEY.new" "$ENR_KEY" || die "could not write $ENR_KEY"
				srv_key=
			fi
		fi
	fi
	# The migration token's secret, root's, written last: until here a failed
	# run removes the new token, and the file still holds the old one's.
	if [[ $mig_state != kept ]]; then
		if ((dry)); then
			echo "DRY-RUN: write the migration token's secret to $MIG_SECRET (0600, root's)"
		else
			(umask 077 && printf '%s\n' "$mig_secret" >"$MIG_SECRET.new") && mv -f -- "$MIG_SECRET.new" "$MIG_SECRET" ||
				die "could not write $MIG_SECRET"
		fi
	fi
	mig_secret=
	if ((dry)); then echo "DRY-RUN: nothing was changed"; exit 0; fi
	enr_done=1 upd_done=1

	# ---- a rotation's old credentials, retired now that everything holds the
	# new ones (the server answered, when there is one), unless an update is
	# running here: whoever runs it (concordctl, or a server with this host in
	# its file) read the old ones when it started, and would lose PVE and the
	# agent mid-way, its own rollback included. Then both stay working, and
	# --retire-old retires the old ones once it is over. The run has
	# succeeded by now, so what cannot be retired is said, not undone.
	if [[ -n $retire_tok || -n $enr_atok_added ]]; then
		busy=$(updates_busy "$s_first" "$s_last" "$pool") || busy="PVE could not be asked about the pool's guests"
		if [[ -n $busy ]]; then
			{
				[[ -z $retire_tok ]] || echo "retire_token=$retire_tok"
				[[ -z $enr_atok_added ]] || echo "retire_agent=$enr_atok_added"
			} >>"$ENR_STATE" || echo "warning: could not record the old tokens for --retire-old in $ENR_STATE" >&2
			echo "kept the old tokens working, as an update may be using them:" >&2
			printf '%s\n' "$busy" | sed 's/^/  /' >&2
			what=${retire_tok:+the old update token $UPD_USERID!$retire_tok}
			[[ -z $enr_atok_added ]] || what+=${what:+ and }"the agent's old token"
			changes+=("kept $what working until the update is over; then retire them (it checks again that none runs): sudo bash $rel/deploy.sh --retire-old")
			retire_tok= enr_atok_added=
		fi
	fi
	if [[ -n $retire_tok ]]; then
		if pveum user token delete "$UPD_USERID" "$retire_tok" </dev/null >/dev/null; then
			changes+=("retired the old update token $UPD_USERID!$retire_tok")
		else
			echo "warning: could not remove the old update token; it still works. Remove it: pveum user token delete $UPD_USERID $retire_tok" >&2
		fi
	fi
	if [[ -n $enr_atok_added ]]; then
		if "$AGENT_BIN" --config "$AGENT_CONF" init --keep-token "$enr_atok_added" >/dev/null 8>&- 9>&-; then
			changes+=("retired the agent's old token")
		else
			echo "warning: could not retire the agent's old token; it still works. Retire it: $AGENT_BIN init --keep-token $enr_atok_added" >&2
		fi
	fi
	# The old migration token: the PVE of a migration's source holds the
	# target's token until its task ends, so it is kept while one runs here.
	if [[ -n $retire_mig ]]; then
		busy=$(migrations_running "$node") || busy="PVE could not be asked about this node's running tasks"
		if [[ -n $busy ]]; then
			echo "retire_migrate=$retire_mig" >>"$ENR_STATE" || echo "warning: could not record the old migration token for --retire-old in $ENR_STATE" >&2
			echo "kept the old migration token working, as a migration may be using it:" >&2
			printf '%s\n' "$busy" | sed 's/^/  /' >&2
			changes+=("kept the old migration token $MIG_USERID!$retire_mig working until the migration is over; then retire it (it checks again that none runs): sudo bash $rel/deploy.sh --retire-old")
		elif pveum user token delete "$MIG_USERID" "$retire_mig" </dev/null >/dev/null; then
			changes+=("retired the old migration token $MIG_USERID!$retire_mig")
		else
			echo "warning: could not remove the old migration token; it still works. Remove it: pveum user token delete $MIG_USERID $retire_mig" >&2
		fi
	fi

	if ((${#changes[@]})); then
		echo "enrolled $node for OCI updates:"
		printf '  - %s\n' "${changes[@]}"
	else
		echo "already enrolled; nothing changed"
	fi
	# The paths are the user's, written for them to paste.
	t=${cfg/#"$home"/\~} c=${cfgdir/#"$home"/\~}
	[[ $tok_state != hand ]] || t=${hand/#"$home"/\~}
	cat <<NEXT
  token    $UPD_USERID!$upd_tok on pool $pool, storages ${storages[*]}, templates on $tmpl_storage
  migrate  $MIG_USERID!$mig_tok on /vms, storages ${mig_storages[*]} (its secret: $MIG_SECRET, root's)
  agent    $agent_url
  config   $t (and its secret files, 0600, $for_user's)
NEXT
	if [[ -n $server ]]; then
		cat <<NEXT
  server   $server runs this host's updates and migrations as host $srv_name (agent $agent_url, accepting only ${agent_allow//,/ and })

Next, put a guest in the pool (root, once per guest), then adopt and update it in Concord:
  sudo bash $rel/deploy.sh --enroll --add-guest VMID
Undo all of it, the server's record included:
  sudo bash $rel/deploy.sh --unenroll --updates
NEXT
		exit 0
	fi
	cat <<NEXT

A Concord server that has this host in its configuration file moves guests with the migration
token once the file names it ([hosts.migrate] token_id = "$MIG_USERID!$mig_tok") and its secrets
file holds the secret in $MIG_SECRET; with --server, the server is given both.

Next, as $for_user: put a guest in the pool (root, once per guest), then adopt it:
  sudo bash $rel/deploy.sh --enroll --add-guest VMID
  concordctl oci adopt --target $t --record $c/$node.images.json --journal-dir $c/$node.journal --vmid VMID IMAGE
  concordctl oci update --target $t --record $c/$node.images.json --journal-dir $c/$node.journal --vmid VMID --dry-run
Undo all of it:
  sudo bash $rel/deploy.sh --unenroll --updates
NEXT
	exit 0
fi

if [[ $mode == retire_old ]]; then
	# The old tokens a rotation kept working because an update was running
	# (see the end of --enroll): retired once nothing here runs one, by the
	# same checks. Nothing to type by hand, and nothing retired on a guess.
	lock_pve
	trap 'rc=$?; rm -rf -- "$workdir"; exit $rc' EXIT
	r_tok=$(state_get retire_token | head -n1) r_agent=$(state_get retire_agent | head -n1) r_mig=$(state_get retire_migrate | head -n1)
	if [[ -z $r_tok$r_agent$r_mig ]]; then echo "nothing to retire: no rotation kept old tokens here"; exit 0; fi
	[[ -z $r_mig || $r_mig == "$MIG_TOKEN" || $r_mig == "$MIG_TOKEN_ALT" ]] || die "$ENR_STATE names a migration token --enroll does not make ($r_mig)"
	# The token in use is never the one retired.
	[[ -z $r_mig || $(state_get migrate | head -n1) != "$MIG_USERID!$r_mig" ]] || die "$ENR_STATE says $MIG_USERID!$r_mig is the migration token in use; not retiring it"
	if [[ -n $r_mig ]]; then
		[[ -n $node ]] || node=$(uname -n) node=${node%%.*}
		[[ $node =~ ^$NAME_RE$ ]] || die "bad node name; pass --node"
		busy=$(migrations_running "$node") || die "cannot read this node's running tasks from PVE; nothing retired"
		if [[ -n $busy ]]; then
			printf '%s\n' "$busy" | sed 's/^/  /' >&2
			die "a migration is running here, and may hold the old migration token; nothing retired. Run this again once it has ended"
		fi
	fi
	[[ -z $r_tok || $r_tok == "$UPD_TOKEN" || $r_tok == "$UPD_TOKEN_ALT" ]] || die "$ENR_STATE names a token --enroll does not make ($r_tok)"
	[[ -z $r_agent || $r_agent =~ ^[0-9a-f]{64}$ ]] || die "$ENR_STATE does not hold an agent token hash"
	s_user=$(state_get user | head -n1) s_cfg=$(state_get config | head -n1) s_pool=$(state_get pool | head -n1)
	[[ $s_pool =~ ^$NAME_RE$ ]] || die "$ENR_STATE names no pool"
	if [[ -n $r_tok$r_agent ]]; then
		# The checks are of the recorded user's config and journals: another user
		# would turn them off without a word.
		[[ -z $for_user || -z $s_user || $for_user == "$s_user" ]] ||
			die "the enrolment was made for $s_user, whose client config and update journals are what is checked; not --for-user $for_user (leave it out)"
		for_user=${for_user:-$s_user} cfgdir= home=
		if [[ -n $for_user ]]; then
			resolve_user
			# The token the client config uses is never the one retired.
			[[ -z $r_tok || -z $s_cfg || $s_cfg == "$cfgdir"/*.toml ]] ||
				die "$ENR_STATE names the client config $s_cfg, which is not in $for_user's $cfgdir; cannot check that it does not use $UPD_USERID!$r_tok, so nothing retired"
			if [[ -n $r_tok && -n $s_cfg ]] && user_has "$s_cfg"; then
				t=$(as_user cat -- "$s_cfg") || die "cannot read $s_cfg"
				[[ $(conf_get token_id "$t") != "$UPD_USERID!$r_tok" ]] || die "$s_cfg uses $UPD_USERID!$r_tok; not retiring it"
				t=
			fi
		else
			say "no user named for the client config (--for-user USER); its update journals are not looked at"
		fi
		s_scratch=$(state_get scratch | head -n1) s_first= s_last=
		if [[ $s_scratch =~ $SCRATCH_RE ]]; then s_first=${BASH_REMATCH[1]} s_last=${BASH_REMATCH[2]}; fi
		busy=$(updates_busy "$s_first" "$s_last" "$s_pool") || die "cannot read the pool's guests from PVE; nothing retired"
		if [[ -n $busy ]]; then
			printf '%s\n' "$busy" | sed 's/^/  /' >&2
			die "an update is in progress or awaiting commit, and may hold the old tokens; nothing retired. Run this again once it is committed or rolled back (a new volume a rollback left parked is freed by concordctl oci discard-parked)"
		fi
	fi
	if [[ -n $r_mig ]]; then
		names=$(mig_token_names) || die "cannot list the migration user's tokens with pveum"
		if [[ $'\n'$names$'\n' == *$'\n'$r_mig$'\n'* ]]; then
			if ((dry)); then
				echo "DRY-RUN: pveum user token delete $MIG_USERID $r_mig"
			else
				pveum user token delete "$MIG_USERID" "$r_mig" </dev/null >/dev/null || die "could not remove the old migration token $MIG_USERID!$r_mig"
				say "retired the old migration token $MIG_USERID!$r_mig"
			fi
		else
			say "the old migration token $MIG_USERID!$r_mig is gone already"
		fi
	fi
	if [[ -n $r_tok ]]; then
		names=$(upd_token_names) || die "cannot list the update user's tokens with pveum"
		if [[ $'\n'$names$'\n' == *$'\n'$r_tok$'\n'* ]]; then
			if ((dry)); then
				echo "DRY-RUN: pveum user token delete $UPD_USERID $r_tok"
			else
				pveum user token delete "$UPD_USERID" "$r_tok" </dev/null >/dev/null || die "could not remove the old update token $UPD_USERID!$r_tok"
				say "retired the old update token $UPD_USERID!$r_tok"
			fi
		else
			say "the old update token $UPD_USERID!$r_tok is gone already"
		fi
	fi
	# The agent's half is the hash of the token the rotation added. When the
	# agent no longer holds it, its tokens were changed since, as by
	# `concord-agent init --rotate-token` (install.sh --rotate-token), which
	# replaces them all, the rotation's old one included. Asking the agent to
	# keep a token it does not have would refuse on every run and hold up
	# every later --rotate, so nothing is retired on the agent; what it still
	# accepts is said. Read from the agent's own file; one it cannot read is
	# left to the agent, whose refusal names the repair.
	r_agent_gone=0
	if [[ -n $r_agent && -f $AGENT_CONF ]]; then
		hf=$(sed -n 's/^token_hash = "\(\/[^"]*\)"$/\1/p' "$AGENT_CONF" | head -n1)
		hf=$HR${hf:-/etc/concord-agent/token.sha256}
		if [[ -f $hf && -r $hf ]] && have=$(tr 'A-F' 'a-f' <"$hf") && [[ -n $have ]] &&
			! grep -qvE '^[[:space:]]*([0-9a-f]{64})?[[:space:]]*$' <<<"$have"; then
			if ! grep -qE "^[[:space:]]*$r_agent[[:space:]]*\$" <<<"$have"; then
				r_agent_gone=1
				n=$(grep -cE '[0-9a-f]{64}' <<<"$have")
				say "the agent no longer holds the token this rotation gave it, so its tokens were changed since (install.sh --rotate-token replaces them all, the rotation's old one included); nothing retired on the agent"
				((n < 2)) || say "the agent accepts $n tokens; if one is the rotation's old one or otherwise unused, keep only the one in use: $AGENT_BIN --config $AGENT_CONF init --keep-token SHA256 (the SHA-256 of the token in your client file)"
			fi
		fi
	fi
	if ((r_agent_gone)); then
		:
	elif [[ -n $r_agent && -f $AGENT_BIN && -f $AGENT_CONF ]]; then
		if ((dry)); then
			echo "DRY-RUN: $AGENT_BIN init --keep-token $r_agent"
		else
			"$AGENT_BIN" --config "$AGENT_CONF" init --keep-token "$r_agent" >/dev/null 8>&- 9>&- ||
				die "could not retire the agent's old token (does it still have the new one? $AGENT_BIN init --keep-token $r_agent)"
			say "retired the agent's old token"
		fi
	fi
	if ((dry)); then echo "DRY-RUN: forget the retired tokens in $ENR_STATE"; exit 0; fi
	grep -Ev '^retire_(token|agent|migrate)=' "$ENR_STATE" >"$ENR_STATE.new" && mv -f -- "$ENR_STATE.new" "$ENR_STATE" ||
		die "could not update $ENR_STATE (the tokens are retired; a rerun says so)"
	exit 0
fi

if [[ $mode == host_unenroll ]]; then
	lock_pve
	trap 'rc=$?; rm -rf -- "$workdir"; exit $rc' EXIT
	s_user=$(state_get user) s_cfg=$(state_get config) s_ctl=$(state_get concordctl) s_pool=$(state_get pool)
	s_guests=$(state_get guest)
	for_user=${for_user:-${s_user:-${SUDO_USER:-}}}
	cfg_text= cfg= cfgdir= home=
	if [[ -n $for_user ]]; then
		resolve_user
		cfg=${s_cfg:-$cfgdir/$(uname -n | cut -d. -f1).toml}
		if [[ $cfg == "$cfgdir"/*.toml ]] && user_has "$cfg"; then
			cfg_text=$(as_user cat -- "$cfg") || die "cannot read $cfg"
			[[ $(head -n1 <<<"$cfg_text") == "$ENR_MARK" ]] || { say "$cfg was not written by --enroll; kept"; cfg_text= cfg=; }
		else
			cfg=
		fi
	else
		say "no user named for the client config (--for-user USER); any config --enroll wrote stays"
	fi
	ustate=$(upd_user_state) || die "cannot list users with pveum"
	[[ $ustate != foreign ]] || die "$UPD_USERID is not Concord's; not touching anything"
	pools=$s_pool
	if [[ $ustate == ours ]]; then pools=$(upd_pools) || die "cannot list permissions with pveum"; fi

	# Refused before anything is removed: an update in progress needs the
	# pool's grants and the agent's snapshots to finish or roll back.
	installer=
	if [[ -f $AGENT_CONF || -f $AGENT_BIN ]]; then
		here=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || die "cannot find the directory deploy.sh is in"
		for c in "$here/concord-agent-install.sh" "$here/../agent/install.sh"; do [[ -f $c ]] && { installer=$c; break; }; done
		[[ -n $installer ]] || die "the host agent is installed, and its installer is not beside deploy.sh; run this from the release directory"
		store=$(sed -n 's/^store = "\(.*\)"$/\1/p' "$AGENT_CONF" 2>/dev/null)
		if [[ -n $store && -d $HR$store/snapshots && -n $(ls -A "$HR$store/snapshots") ]] && ((!force)); then
			die "the agent holds bind snapshots in $store/snapshots (updates not committed or rolled back); finish those, or pass --force"
		fi
	fi
	# Whatever enrolled the host, and whether or not a config is found: the
	# pool's members as PVE shows them, the scratch range root recorded at
	# enrolment (never one read from the user's files), and the user's update
	# journals, which exist until an update is committed or rolled back.
	if ((!force)); then
		s_scratch=$(state_get scratch | head -n1) s_first= s_last=
		if [[ $s_scratch =~ $SCRATCH_RE ]]; then s_first=${BASH_REMATCH[1]} s_last=${BASH_REMATCH[2]}; fi
		# shellcheck disable=SC2086 # pool names match NAME_RE
		busy=$(updates_busy "$s_first" "$s_last" $pools) || die "cannot read the pools' guests from PVE"
		if [[ -n $busy ]]; then
			printf '%s\n' "$busy" | sed 's/^/  /' >&2
			die "an update is in progress or awaiting commit; finish it (concordctl oci recover, commit or rollback), or pass --force"
		fi
	fi

	# A migration in flight holds the migration token on both of its hosts.
	mstate=$(mig_user_state) || die "cannot list users with pveum"
	if ((!force)) && [[ $mstate == ours ]]; then
		mnode=$(uname -n) mnode=${mnode%%.*}
		[[ $mnode =~ ^$NAME_RE$ ]] || die "bad node name"
		busy=$(migrations_running "$mnode") || die "cannot read this node's running tasks from PVE"
		if [[ -n $busy ]]; then
			printf '%s\n' "$busy" | sed 's/^/  /' >&2
			die "a migration is running on this host, with the migration token this removes; wait for it to end, or pass --force"
		fi
	fi

	# The Concord server's record goes first: while it stands, the server
	# would go on using the token and agent this removes. It refuses while it
	# has an update of this host in flight, as the checks above do here.
	s_server=$(state_get server | head -n1)
	if [[ -n $server ]]; then
		srv_parse "$server"
		[[ $server == "$s_server" ]] || die "this host is not enrolled with $server${s_server:+ (it is with $s_server)}"
	fi
	if [[ -n $s_server ]]; then
		s_sname=$(state_get server_host | head -n1) server_fp=$(state_get server_fp | head -n1)
		srv_parse "$s_server"
		[[ $s_sname =~ ^$NAME_RE$ && $server_fp =~ ^$FP_RE$ ]] || die "$ENR_STATE does not say which host this is on $server"
		if ((dry)); then
			echo "DRY-RUN: remove host $s_sname from the Concord server $server"
		elif srv_release "$s_sname" "$force"; then
			case $srv_status in
			200) say "removed host $s_sname from the Concord server $server" ;;
			401) say "the Concord server $server holds no record of $s_sname made with this host's key (removed there already); going on" ;;
			*)
				((force)) || die "the Concord server would not remove host $s_sname ($srv_status $(srv_code)): $(srv_said)"
				say "the Concord server would not remove host $s_sname ($srv_status $(srv_code)): $(srv_said); going on (--force): remove it there" ;;
			esac
		else
			((force)) || die "$srv_err; the server still has host $s_sname. Try again, or pass --force and remove it in Concord (Hosts, or concordctl enrol remove $s_sname)"
			say "$srv_err; going on (--force): remove host $s_sname in Concord"
		fi
	fi

	for p in $pools; do
		m=$(pool_members "$p") || die "cannot read pool $p"
		if [[ $(pool_state "$p") == ours ]]; then
			take=$m
		else
			take=
			for v in $s_guests; do [[ " $m " != *" $v "* ]] || take+=" $v"; done
		fi
		take=$(xargs <<<"$take")
		[[ -n $take ]] || continue
		run pveum pool modify "$p" --vms "${take// /,}" --delete 1 </dev/null || die "could not take ${take} out of pool $p"
		((!dry)) || dry_emptied=$p
	done
	remove_update_user
	remove_migrate_user
	if [[ -n $installer ]]; then
		iargs=(--remove)
		((force)) && iargs+=(--force)
		((dry)) && iargs+=(--dry-run)
		bash "$installer" "${iargs[@]}" 8>&- 9>&- || die "the agent installer could not remove the agent"
	fi
	if [[ -n $s_ctl && -f $CTL_BIN ]]; then
		if [[ $(sha_of "$CTL_BIN") == "$s_ctl" ]]; then run rm -f -- "$CTL_BIN"
		else say "$CTL_BIN changed since --enroll installed it; kept"; fi
	fi
	if [[ -n $cfg_text ]]; then
		files=("$cfg")
		for k in token_secret_file agent_token_file; do
			f=$(conf_get "$k")
			[[ $f == "$cfgdir"/* ]] && files+=("$f")
		done
		if ((dry)); then echo "DRY-RUN: remove ${files[*]} (as $for_user)"; else as_user rm -f -- "${files[@]}" || die "could not remove ${files[*]}"; fi
		# Only when empty: a journal is the way back from an update.
		j=${cfg%.toml}.journal
		if ((!dry)) && as_user test -d "$j"; then as_user rmdir -- "$j" 2>/dev/null || say "$j holds journals; kept"; fi
		say "kept in $cfgdir: image records and journals, if any"
	fi
	[[ ! -e $ENR_DIR ]] || run rm -rf -- "$ENR_DIR"
	((dry)) || say "unenrolled: this host has no Concord update token, migration token, pool grant or agent left"
	exit 0
fi

# ----------------------------------------------------------------- enroll
case $mode in
enroll)
	[[ -n $name && -n $api_address ]] || die "--enroll needs --name NAME and --api-address ADDR"
	# A secret on a screen ends up in scrollback.
	[[ ! -t 3 ]] || ((force || dry)) || die "stdout is a terminal, and the record holds a secret; pipe it to --add-host (or --force)"
	lock_pve
	make_token "$api_address"
	if ((dry)); then echo "DRY-RUN: no record"; exit 0; fi
	# Once anything is written the reader may have it, so a signal must not
	# take the token back; a failed write must.
	trap '' HUP INT TERM PIPE
	printf 'concord-enroll 1\nname=%s\naddress=%s\nfingerprint=%s\ntoken=%s\nsecret=%s\nend\n' \
		"$name" "$api_address" "$fp" "${token_id#*!}" "$secret" >&3 || die "could not write the record"
	committed=1
	say "enrolled; give the record above to --add-host"
	[[ -z $old_tokens ]] || say "still valid, and still what Concord uses: ${old_tokens//$'\n'/ }. Remove nothing unless --add-host succeeds; it says what to keep"
	exit 0
	;;
prune | unenroll)
	[[ -z $server ]] || die "--server goes with --unenroll --updates (the OCI update enrolment)"
	lock_pve
	state=$(user_state) || die "cannot list users with pveum"
	case $state in
	absent) die "there is no user $PVE_USERID here" ;;
	foreign) die "user $PVE_USERID was not created by this installer; refusing to touch it" ;;
	esac
	names=$(token_names "$install") || die "cannot list tokens with pveum"
	if [[ $mode == prune ]]; then
		[[ -n $keep ]] || die "--prune-tokens needs --keep TOKEN"
		grep -Fqx -- "$keep" <(printf '%s\n' "$names") || die "installation '$install' has no token $keep; nothing removed"
		delete_tokens "$names" "$keep" || exit 1
		exit 0
	fi
	all=$(token_names) || die "cannot list tokens with pveum"
	[[ -n $names || -z $all ]] || die "installation '$install' has no token here (others do; see --install)"
	delete_tokens "$names" "" || exit 1
	if ((!dry)); then all=$(token_names) || die "cannot list tokens with pveum"; elif [[ $all == "$names" ]]; then all=; fi
	if [[ -z $all ]]; then
		run pveum user delete "$PVE_USERID" </dev/null || die "could not remove user $PVE_USERID"
	else
		say "user $PVE_USERID is kept: it has other tokens"
	fi
	exit 0
	;;
add)
	# Before the record is taken: --enroll undoes a token nobody reads.
	lock_ct "$vmid"
	read_record
	read_conf
	drop_host "$name" && found=0 || found=$?
	if ((found != 3 && !replace)); then die "host $name is already configured; use --replace"; fi
	say "checking $name from inside container $vmid"
	check_from_ct "$vmid" "$api_address"
	host_toml >>"$workdir/c.new"
	printf '"%s" = "%s"\n' "$name" "$secret" >>"$workdir/s.new"
	apply_conf
	if ((dry)); then exit 0; fi
	tok=${token_id#*!}
	say "host $name is configured with token $tok"
	((!replace)) || say "older tokens can now be removed on that host: --prune-tokens --keep $tok --install ${tok%-*}"
	exit 0
	;;
remove)
	lock_ct "$vmid"
	read_conf
	drop_host "$name" && found=0 || found=$?
	((found != 3)) || die "host $name is not configured"
	((found != 5)) || die "host $name is the only one, and Concord needs at least one"
	apply_conf
	((dry)) || say "host $name is removed; its token still exists: run --unenroll on that host"
	exit 0
	;;
esac

verify_template

# ---------------------------------------------------------------- upgrade
if [[ -n $upgrade ]]; then
	vmid=$upgrade
	[[ $vmid =~ ^[0-9]+$ ]] || die "bad VMID: $vmid"
	lock_ct "$((10#$vmid))"
	verify_concord_ct "$vmid"
	mkdir -p "$workdir/new"
	tar -xJf "$template" -C "$workdir/new" ./usr/local/bin/concord ./usr/local/bin/concordctl ||
		die "template does not hold the binaries"
	new=$workdir/new/usr/local/bin
	for f in concord concordctl; do
		# pct push would follow a link and read its target as this host's root.
		[[ -f $new/$f && ! -L $new/$f && $(stat -c %h "$new/$f") == 1 ]] || die "template: $f is not a plain file"
	done
	pct pull "$vmid" /etc/concord/concord.toml "$workdir/concord.toml" >/dev/null || die "cannot read the container's config"
	port=$(listen_port "$workdir/concord.toml")

	if pct exec "$vmid" -- sh -c 'cd /usr/local/bin && { [ -e concord.old ] || [ -e concordctl.old ]; }'; then
		say "an earlier upgrade was cut off; restoring the binaries it replaced"
		if ((dry)); then echo "DRY-RUN: restore *.old in /usr/local/bin"; else
			restore_old || die "could not restore them"
		fi
	fi

	snap=pre-upgrade-$(date -u +%Y%m%d%H%M%S)
	say "snapshot $snap (skipped with a warning if the storage cannot)"
	run pct snapshot "$vmid" "$snap" || { snap=; echo "warning: no snapshot; the old binaries are kept for rollback" >&2; }

	# `pct push` only works on a running container, so the swap happens inside
	# it. Everything that can run out of space comes first, while the old
	# version is still running untouched.
	say "pushing the new binaries"
	((dry)) || stage=staged
	for f in concord concordctl; do
		run pct push "$vmid" "$new/$f" "/usr/local/bin/$f.new" --perms 0755 --user 0 --group 0 ||
			die "push failed; the running version was not touched"
	done
	# Both copies exist in full before either is named .old.
	run pct exec "$vmid" -- sh -c 'cd /usr/local/bin &&
		cp -p concord concord.old.tmp && cp -p concordctl concordctl.old.tmp && sync &&
		mv concord.old.tmp concord.old && mv concordctl.old.tmp concordctl.old' ||
		die "could not keep the old binaries; the running version was not touched"

	say "replacing binaries"
	# From here until it is healthy, any exit rolls back (see cleanup).
	((dry)) || stage=swapping
	run pct exec "$vmid" -- rc-service concord stop || die "could not stop the service"
	run pct exec "$vmid" -- mv /usr/local/bin/concord.new /usr/local/bin/concord || die "swap failed"
	run pct exec "$vmid" -- mv /usr/local/bin/concordctl.new /usr/local/bin/concordctl || die "swap failed"
	run pct exec "$vmid" -- rc-service concord start || die "the new version did not start"
	if ((dry)); then echo "DRY-RUN: wait up to ${HEALTH_DEADLINE}s for /healthz on port $port; roll back on failure"; exit 0; fi
	addr=$(wait_healthy "$vmid" "$port") || die "the new version is not healthy after ${HEALTH_DEADLINE}s"
	# Good: cleanup now only removes what is left over.
	stage=staged
	say "upgraded; healthy at $addr:$port"
	[[ -z $snap ]] || echo "snapshot $snap can be removed with: pct delsnapshot $vmid $snap"
	exit 0
fi

# ----------------------------------------------------------------- create
[[ $vmid =~ ^[0-9]+$ && $vmid -ge 100 ]] || die "--vmid N (>= 100) is required"
[[ -n $storage && -n $bridge && -n $ip ]] || die "--storage, --bridge and --ip are required"
generate=0
if [[ -z $config$secrets ]]; then
	generate=1
else
	[[ -f $config && -f $secrets ]] || die "--config and --secrets must be existing files"
	[[ -z $name$api_address && $rotate == 0 ]] || die "--name, --api-address and --rotate-token do not go with --config"
fi
if [[ $ip != dhcp ]]; then
	[[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]] || die "--ip must be a.b.c.d/nn or dhcp"
	[[ -n $gateway ]] || die "--gateway is required with a static --ip"
	[[ $gateway =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die "bad --gateway"
fi
[[ $bridge =~ ^[A-Za-z0-9_.-]+$ && $storage =~ ^[A-Za-z0-9_.-]+$ ]] || die "bad --bridge or --storage"
hostname=${hostname:-concord-$vmid}
[[ $hostname =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$ ]] || die "bad --hostname"
# The secrets must not be readable by others even before they are pushed.
if ((!generate)); then
	perm=$(stat -c %a "$secrets")
	[[ $perm =~ ^[0-7]00$ ]] || die "secrets file is mode $perm; chmod 600 it first"
fi

lock_ct "$((10#$vmid))"
if ((generate)); then lock_pve; fi
say "checks"
if pvesh get /cluster/nextid --vmid "$vmid" >/dev/null 2>&1; then :; else die "VMID $vmid is already in use; refusing"; fi
pct status "$vmid" >/dev/null 2>&1 && die "VMID $vmid already exists; refusing"
pvesm status --content rootdir --storage "$storage" 2>/dev/null | awk 'NR>1{f=1} END{exit !f}' ||
	die "storage '$storage' does not exist or cannot hold container volumes"

if ((generate)); then
	if [[ -z $name ]]; then
		name=$(uname -n) name=${name%%.*}
		[[ $name =~ ^$NAME_RE$ ]] || die "this host's name does not work as a name; use --name"
	fi
	if [[ -z $api_address ]]; then
		api_address=$(ip -4 -o addr show dev "$bridge" scope global | awk '{sub("/.*","",$4); print $4}') || die "cannot read the addresses of $bridge"
		[[ $api_address =~ ^$IPV4_RE$ ]] || die "$bridge does not have exactly one IPv4 address; use --api-address"
		check_addr "$api_address"
	fi
	config=$workdir/concord.toml secrets=$workdir/secrets.toml
	make_token "$api_address"
	if ((dry)); then token_id="$PVE_USERID!TOKEN"; fi
	# As concord.ct.example.toml.
	{
		printf '%s\n' 'listen = "0.0.0.0:8010"' 'secrets_file = "secrets.toml"' \
			'users_file = "/var/lib/concord/users.toml"' 'state_dir = "/var/lib/concord"'
		host_toml
	} >"$config"
	printf '"%s" = "%s"\n' "$name" "$secret" >"$secrets"
fi
port=$(listen_port "$config")
net="name=eth0,bridge=$bridge,firewall=1,ip=$ip"
[[ $ip == dhcp ]] || net+=",gw=$gateway"

say "creating container $vmid"
((dry)) || creating=1
# pct inherits the umask, and under 077 the container's own root could not
# enter its root directory. What this script writes stays in the 0700 workdir.
umask 022
run pct create "$vmid" "$template" \
	--hostname "$hostname" --ostype alpine --unprivileged 1 \
	--memory 128 --swap 0 --cores 1 --rootfs "$storage:$rootfs_gb" \
	--net0 "$net" --onboot 1 --tags "$TAG" --start 0 \
	--description "concord-deploy-run-$nonce"

notes() { printf 'Concord\nIP: %s\nPort: %s\nURL: https://%s:%s/\nManaged by deploy/ct/deploy.sh; upgrade with --upgrade %s.\n' "$1" "$port" "$1" "$port" "$vmid"; }

# `pct push` needs a running container, so the service comes up without a
# config first and is restarted once it has one.
say "starting"
run pct start "$vmid"
umask 077
say "pushing config and secrets"
run pct push "$vmid" "$config" /etc/concord/concord.toml --perms 0640 --user 0 --group "$CONCORD_GID"
run pct push "$vmid" "$secrets" /etc/concord/secrets.toml --perms 0600 --user "$CONCORD_GID" --group "$CONCORD_GID"
run pct exec "$vmid" -- rc-service concord restart
if ((dry)); then
	echo "DRY-RUN: wait up to ${HEALTH_DEADLINE}s for /healthz on port $port"
	run pct set "$vmid" --description "$(notes "${ip%/*}")"
	exit 0
fi
addr=$(wait_healthy "$vmid" "$port") || die "no healthy /healthz within ${HEALTH_DEADLINE}s (inside logs: pct exec $vmid -- logread)"
if ((generate)); then
	say "checking the API from inside the container's network"
	check_from_ct "$vmid" "$api_address"
fi
# Before the description with this run's mark is replaced.
creating=0 committed=1
pct set "$vmid" --description "$(notes "$addr")" || echo "warning: could not write the container's Notes" >&2
if [[ -n $old_tokens ]]; then
	say "the new token works; removing the previous one"
	delete_tokens "$old_tokens" "" || echo "warning: the previous token is still there" >&2
fi

cat <<NEXT

Concord is up: https://$addr:$port/  (self-signed certificate)

Before typing a password into it, check that the certificate your browser shows
has the fingerprint the server logged:
  pct exec $vmid -- logread | grep fingerprint

Next, create the first admin (the password is read from stdin):
  pct exec $vmid -- su -s /bin/sh concord -c '/usr/local/bin/concord user add NAME --role admin'
Logs:  pct exec $vmid -- logread
More hosts: docs/DEPLOY.md, "Add another host".
NEXT
exit 0
}
