#!/usr/bin/env bash
# Installs Concord's host agent on this Proxmox VE host, explicitly: nothing
# installs it for you, and it never goes inside a guest.
#
#   install.sh [--dry-run] [--binary PATH] [--sums FILE] [--listen ADDR:PORT]
#              [--allow ADDR[,ADDR...]|none] [--store DIR] [--rotate-token|--add-token]
#   install.sh --remove [--dry-run] [--force]
#
# --listen and --allow also change an installed agent: --allow names the only
# addresses it accepts connections from (none: any).
# Idempotent: a rerun replaces only what changed and restarts only then. The
# first run (or --rotate-token) prints the bearer token once; it is stored only
# as a hash. --add-token prints a new token and keeps the old ones working, for
# a caller to be handed the new one before the old is retired (concord-agent
# init --keep-token). The agent reads its token hashes again when they change,
# so neither restarts it. Every run prints the certificate fingerprint callers pin.
# --remove refuses while the store holds bind snapshots (they are restore
# points of updates in progress) unless --force. It removes only what this
# script made: the store is marked at install and must still carry the mark.
#
# From a release (this file shipped as concord-agent-install.sh) the binary
# must match the `concord-agent` line of SHA256SUMS: --sums, or the one beside
# this script. From a checkout a SHA256SUMS is checked when given.
set -euo pipefail

R=${CONCORD_AGENT_ROOT:-}
BIN=$R/usr/local/sbin/concord-agent
UNIT=$R/etc/systemd/system/concord-agent.service
ETC=$R/etc/concord-agent
CONF=$ETC/agent.toml
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

MARK=.concord-agent-store
dry=0 remove=0 force=0 rotate=0 add=0 store_given=0 listen_given=0 allow_given=0
binary="" sums="" listen="0.0.0.0:8017" store=/var/lib/concord-agent allow=""
while (($#)); do
	case $1 in
	--dry-run) dry=1 ;;
	--remove) remove=1 ;;
	--force) force=1 ;;
	--rotate-token) rotate=1 ;;
	--add-token) add=1 ;;
	--binary) binary=${2:?}; shift ;;
	--sums) sums=${2:?}; shift ;;
	--listen) listen=${2:?}; listen_given=1; shift ;;
	--allow) allow=${2:?}; allow_given=1; shift ;;
	--store) store=${2:?}; store_given=1; shift ;;
	-h | --help) sed -n '2,24p' "$0"; exit 0 ;;
	*) echo "unknown option: $1" >&2; exit 2 ;;
	esac
	shift
done

die() { echo "install.sh: $*" >&2; exit 1; }
((rotate + add < 2)) || die "--rotate-token and --add-token do not go together"
# Both go into agent.toml as they are, so only plain addresses pass.
V4='[0-9]{1,3}(\.[0-9]{1,3}){3}'
V6='[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*'
[[ $listen =~ ^($V4|\[$V6\]):[0-9]{1,5}$ ]] || die "--listen takes IPV4:PORT or [IPV6]:PORT"
allow_line=
if ((allow_given)) && [[ $allow != none ]]; then
	[[ $allow != ,* && $allow != *, && $allow != *,,* ]] || die "--allow takes addresses, comma-separated, or none"
	IFS=, read -ra a <<<"$allow"
	((${#a[@]})) || die "--allow takes addresses, comma-separated, or none"
	for x in "${a[@]}"; do [[ $x =~ ^($V4|$V6)$ ]] || die "--allow: $x is not an IP address"; done
	allow_line="allow = [$(printf '"%s", ' "${a[@]}" | sed 's/, $//')]"
fi
# The unit lives here, not in a file beside the script, so the one installer
# a release ships is complete on its own.
unit_text() {
	cat <<'UNIT'
[Unit]
Description=Concord host agent
Documentation=https://github.com/marthofdoom/concord/blob/main/docs/DEPLOY.md
# It reads guest configs from /etc/pve.
Requires=pve-cluster.service
After=pve-cluster.service network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/sbin/concord-agent --config /etc/concord-agent/agent.toml serve
Restart=on-failure
RestartSec=5
UMask=0077
# Root is needed to read and restore bind sources with their ownership, and
# those may be anywhere on the host, so the filesystem is not narrowed (no
# ProtectSystem, no PrivateTmp: a bind under /var/tmp must be the real one).
NoNewPrivileges=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes

[Install]
WantedBy=multi-user.target
UNIT
}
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
			# What the agent recorded of migrations announced to it. Without a
			# record no agent retires or restores a copy a move left behind:
			# that is then root's (qm/pct unlock, then start or destroy).
			[[ -e $R$store/migrations ]] && act rm -rf -- "$R$store/migrations"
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

# A downloaded binary has lost its executable bit. That is fine: it is never
# run from where it is, only hashed and copied, and the copy is made 0755.
if [[ -z $binary ]]; then
	for c in "$here/concord-agent" "$here/../../target/release/concord-agent"; do
		[[ -f $c ]] && { binary=$c; break; }
	done
fi
[[ -n $binary && -f $binary ]] || die "no agent binary; pass --binary PATH"
[[ -z $sums && -f $here/SHA256SUMS ]] && sums=$here/SHA256SUMS
if [[ -z $sums && ${BASH_SOURCE[0]##*/} == concord-agent-install.sh ]]; then
	die "no SHA256SUMS beside this script; keep the release files together or pass --sums FILE"
fi
want=
if [[ -n $sums ]]; then
	want=$(awk '$2 == "concord-agent" || $2 == "*concord-agent" { print $1 }' "$sums")
	[[ $want =~ ^[0-9a-f]{64}$ ]] || die "$sums has no single concord-agent line"
	[[ $(sha256sum <"$binary" | cut -d' ' -f1) == "$want" ]] ||
		die "$binary does not match the concord-agent checksum in $sums; not installing it"
	say "checked $binary against $sums"
fi

changed=0
if ! cmp -s "$binary" "$BIN"; then
	act install -D -m 0755 "$binary" "$BIN"
	# Checked again where it landed: the source could change after the check.
	if ((!dry)) && [[ -n $want && $(sha256sum <"$BIN" | cut -d' ' -f1) != "$want" ]]; then
		rm -f -- "$BIN"
		die "the installed binary no longer matches $sums; removed it"
	fi
	changed=1
fi
if ! cmp -s <(unit_text) "$UNIT"; then
	if ((dry)); then
		say "would: install $UNIT"
	else
		install -d "${UNIT%/*}"
		unit_text >"$UNIT.new" && chmod 0644 "$UNIT.new" && mv -f -- "$UNIT.new" "$UNIT"
	fi
	act systemctl daemon-reload
	changed=1
fi
if [[ ! -f $CONF ]]; then
	if ((dry)); then
		say "would: write $CONF (listen $listen${allow_line:+, $allow_line}, store $store)"
	else
		install -d -m 0700 "$ETC"
		umask 077
		cat >"$CONF" <<C
listen = "$listen"
${allow_line}
cert = "/etc/concord-agent/tls.pem"
key = "/etc/concord-agent/tls.key"
token_hash = "/etc/concord-agent/token.sha256"
store = "$store"
C
	fi
	changed=1
elif ((listen_given || allow_given)); then
	# The installed agent's address or allow list, changed in place: the
	# listen line replaced, the allow line replaced, added or dropped.
	cur_listen=$(sed -n 's/^listen = "\(.*\)"$/\1/p' "$CONF")
	cur_allow=$(grep '^allow = ' "$CONF" || true)
	want_listen=$cur_listen want_allow=$cur_allow
	((listen_given)) && want_listen=$listen
	((allow_given)) && want_allow=$allow_line
	if [[ $want_listen != "$cur_listen" || $want_allow != "$cur_allow" ]]; then
		if ((dry)); then
			say "would: set listen $want_listen${want_allow:+, $want_allow} in $CONF"
		else
			{
				printf 'listen = "%s"\n' "$want_listen"
				[[ -z $want_allow ]] || printf '%s\n' "$want_allow"
				grep -v -e '^listen = ' -e '^allow = ' "$CONF"
			} >"$CONF.new" || die "could not write $CONF.new"
			chmod 0600 "$CONF.new" && mv -f -- "$CONF.new" "$CONF" || die "could not replace $CONF"
		fi
		changed=1
	fi
fi
if ((dry)); then
	say "would: concord-agent init$( ((rotate)) && echo ' --rotate-token')$( ((add)) && echo ' --add-token')"
	say "would: systemctl enable concord-agent.service and (re)start it"
	exit 0
fi
args=(--config "$CONF" init --name "$(hostname -f 2>/dev/null || hostname)")
((rotate)) && args+=(--rotate-token)
((add)) && args+=(--add-token)
out=$("$BIN" "${args[@]}")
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
