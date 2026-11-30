#!/usr/bin/env bash
# Installs Concord's host agent on this Proxmox VE host, explicitly: nothing
# installs it for you, and it never goes inside a guest.
#
#   install.sh [--dry-run] [--binary PATH] [--listen ADDR:PORT] [--store DIR]
#              [--rotate-token]
#   install.sh --remove [--dry-run] [--force]
#
# Idempotent: a rerun replaces only what changed and restarts only then. The
# first run (or --rotate-token) prints the bearer token once; it is stored only
# as a hash. Every run prints the certificate fingerprint callers pin.
# --remove refuses while the store holds bind snapshots (they are restore
# points of updates in progress) unless --force. It removes only what this
# script made: the store is marked at install and must still carry the mark.
set -euo pipefail

R=${CONCORD_AGENT_ROOT:-}
BIN=$R/usr/local/sbin/concord-agent
UNIT=$R/etc/systemd/system/concord-agent.service
ETC=$R/etc/concord-agent
CONF=$ETC/agent.toml
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

MARK=.concord-agent-store
dry=0 remove=0 force=0 rotate=0 store_given=0
binary="" listen="0.0.0.0:8017" store=/var/lib/concord-agent
while (($#)); do
	case $1 in
	--dry-run) dry=1 ;;
	--remove) remove=1 ;;
	--force) force=1 ;;
	--rotate-token) rotate=1 ;;
	--binary) binary=${2:?}; shift ;;
	--listen) listen=${2:?}; shift ;;
	--store) store=${2:?}; store_given=1; shift ;;
	-h | --help) sed -n '2,15p' "$0"; exit 0 ;;
	*) echo "unknown option: $1" >&2; exit 2 ;;
	esac
	shift
done

die() { echo "install.sh: $*" >&2; exit 1; }
say() { echo "$*"; }
# Runs a change, or in a dry run says it would.
act() { if ((dry)); then say "would: $*"; else "$@"; fi; }

[[ $(id -u) == 0 ]] || die "run as root"
# The agent belongs on the hypervisor; a container has no /etc/pve of its own
# and cannot see the host paths of other guests' binds.
if virt=$(systemd-detect-virt --container 2>/dev/null) && [[ $virt != none ]]; then
	die "this is a container ($virt); the agent runs on the PVE host itself"
fi
[[ -d $R/etc/pve ]] && command -v pct >/dev/null || die "not a Proxmox VE host (no /etc/pve or pct)"
# The store is created here and deleted by --remove, so it must be a
# directory of its own: plain, absolute, and not a system or PVE tree.
store_ok() {
	local s=$1
	[[ $s == /?* && $s != */ && $s != *//* && $s/ != */./* && $s/ != */../* ]] || return 1
	case $s in
	/etc | /etc/* | /usr | /usr/* | /bin | /bin/* | /sbin | /sbin/* | /lib | /lib/* | /lib64 | /lib64/* | \
		/boot | /boot/* | /proc | /proc/* | /sys | /sys/* | /dev | /dev/* | /run | /run/* | \
		/var | /var/lib | /var/lib/pve* | /var/lib/vz | /var/lib/vz/* | /var/log | /var/log/* | \
		/root | /home | /tmp | /var/tmp | /srv | /mnt | /opt | /media)
		return 1 ;;
	esac
}
# The store the installed agent uses, when there is one, wins over --store.
if [[ -f $CONF ]]; then
	s=$(sed -n 's/^store = "\(.*\)"$/\1/p' "$CONF")
	if [[ -n $s ]]; then
		((store_given)) && [[ $s != "$store" ]] && say "keeping the store in $CONF ($s), not --store $store"
		store=$s
	fi
fi

if ((remove)); then
	snaps=$R$store/snapshots
	if [[ -d $snaps ]] && [[ -n $(ls -A "$snaps") ]]; then
		((force)) || die "$snaps holds bind snapshots (restore points of updates not yet committed); commit or roll those back, delete them with concordctl agent delete-snapshot, or pass --force"
		say "removing bind snapshots in $snaps (--force)"
		# What restores set aside lives beside the binds, outside the store,
		# and may be in use by a guest: it is listed, never deleted here.
		for m in "$snaps"/*/*/meta.json; do
			[[ -f $m ]] || continue
			perl -MJSON::PP -0777 -ne 'print "$_\n" for @{ decode_json($_)->{replaced} // [] }' "$m" |
				while IFS= read -r r; do
					[[ -e $R$r ]] && say "left in place (set aside by a restore; delete it once no guest uses it): $r"
				done
		done
	fi
	if [[ -f $UNIT ]]; then
		act systemctl disable --now concord-agent.service
		act rm -f -- "$UNIT"
		act systemctl daemon-reload
	fi
	for p in "$BIN" "$ETC"; do
		[[ -e $p ]] && act rm -rf -- "$p"
	done
	if [[ -d $R$store ]]; then
		if ! store_ok "$store" || [[ ! -f $R$store/$MARK ]]; then
			say "$store is not a store this script made (no $MARK, or not a path it manages); left in place"
		else
			[[ -e $R$store/snapshots ]] && act rm -rf -- "$R$store/snapshots"
			act rm -f -- "$R$store/$MARK"
			if ((!dry)) && ! rmdir -- "$R$store" 2>/dev/null; then
				say "$store holds files the agent did not make; left in place"
			fi
		fi
	fi
	say "concord-agent removed"
	exit 0
fi

store_ok "$store" || die "--store $store: give a plain absolute directory of its own, not a system or PVE path"
if [[ ! -f $R$store/$MARK ]]; then
	[[ -d $R$store && -n $(ls -A "$R$store") ]] && die "--store $store exists and is not empty; give a new or empty directory"
	act install -d -m 0700 "$R$store"
	act touch "$R$store/$MARK"
fi

if [[ -z $binary ]]; then
	for c in "$here/concord-agent" "$here/../../target/release/concord-agent"; do
		[[ -x $c ]] && { binary=$c; break; }
	done
fi
[[ -n $binary && -x $binary ]] || die "no agent binary; pass --binary PATH"

changed=0
if ! cmp -s "$binary" "$BIN"; then
	act install -D -m 0755 "$binary" "$BIN"
	changed=1
fi
if ! cmp -s "$here/concord-agent.service" "$UNIT"; then
	act install -D -m 0644 "$here/concord-agent.service" "$UNIT"
	act systemctl daemon-reload
	changed=1
fi
if [[ ! -f $CONF ]]; then
	if ((dry)); then
		say "would: write $CONF (listen $listen, store $store)"
	else
		install -d -m 0700 "$ETC"
		umask 077
		cat >"$CONF" <<C
listen = "$listen"
cert = "/etc/concord-agent/tls.pem"
key = "/etc/concord-agent/tls.key"
token_hash = "/etc/concord-agent/token.sha256"
store = "$store"
C
	fi
	changed=1
fi
if ((dry)); then
	say "would: concord-agent init$( ((rotate)) && echo ' --rotate-token')"
	say "would: systemctl enable concord-agent.service and (re)start it"
	exit 0
fi
args=(--config "$CONF" init --name "$(hostname -f 2>/dev/null || hostname)")
((rotate)) && args+=(--rotate-token)
out=$("$BIN" "${args[@]}")
grep -q '^token ' <<<"$out" && changed=1
systemctl enable --quiet concord-agent.service
if ((changed)); then
	systemctl restart concord-agent.service
else
	systemctl start concord-agent.service
fi
systemctl is-active --quiet concord-agent.service || die "concord-agent did not start; see journalctl -u concord-agent"
printf '%s\n' "$out" | sed -n 's/^fingerprint /fingerprint: /p'
if grep -q '^token ' <<<"$out"; then
	printf '%s\n' "$out" | sed -n 's/^token /token (shown once, store it now): /p'
fi
say "concord-agent installed, listening on $(sed -n 's/^listen = "\(.*\)"$/\1/p' "$CONF")"
