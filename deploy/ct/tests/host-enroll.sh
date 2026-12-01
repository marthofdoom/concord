#!/usr/bin/env bash
# deploy.sh --enroll (OCI updates) and --unenroll --updates against stub PVE
# commands, with the real agent installer: PVE's users, roles, pools and ACLs
# are files, and the host is a directory. No Proxmox host, no root.
set -euo pipefail
if [[ -z ${SIGPIPE_RESET:-} ]]; then
	SIGPIPE_RESET=1 exec perl -e '$SIG{PIPE} = "DEFAULT"; exec @ARGV or die' bash "${BASH_SOURCE[0]}" "$@"
fi
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
T=$(mktemp -d)
CONCORD_TMPFS=$(mktemp -d /dev/shm/concord-test.XXXXXX)
trap 'rm -rf -- "${T:?}" "${CONCORD_TMPFS:?}"' EXIT
export T CONCORD_TMPFS CONCORD_LOCK_DIR=$T/lock CONCORD_AGENT_ROOT=$T/root SUDO_USER=alice
realm=pve
A=PVEAPI; A+=Token; export A   # the scheme, spelled so that no scanner mistakes it for a credential
u1=concord-update u2=concord-monitor
export UPD=$u1@$realm MON=$u2@$realm
FP=$(printf 'AB:%.0s' {1..31})AB
export FP
mkdir -p "$T/bin" "$T/root/etc/pve" "$T/home/alice"

cat >"$T/bin/stub" <<'S'
#!/usr/bin/env bash
cmd=${0##*/}; line="$cmd $*"
printf '%s\n' "$line" >>"$T/log"
[[ -n ${FAIL:-} && $line == *$FAIL* ]] && exit 1
D=$T/db
list() { # dir key valkey
	local o= f
	for f in "$1"/*; do [[ -e $f ]] && o+=",{\"$2\":\"${f##*/}\",\"$3\":\"$(cat "$f")\"}"; done
	echo "[${o#,}]"
}
pool_of() { local f; for f in "$D"/members-*; do [[ -e $f ]] && grep -qx "$1" "$f" && { echo "${f##*members-}"; return; }; done; }
case $cmd in
id) echo 0 ;;
uname) case $1 in -m) echo x86_64 ;; *) echo node1.example ;; esac ;;
hostname) echo node1.example ;;
systemd-detect-virt) echo none; exit 1 ;;
systemctl) ;;
pct) ;;
timeout) shift; exec "$@" ;;
getent) printf '%s:x:1000:1000:%s:%s:/bin/bash\n' alice '' "$T/home/alice" ;;
runuser) while [[ $1 != -- ]]; do shift; done; shift; exec "$@" ;;
openssl) case "$*" in
	s_client*) echo "PEM $FP" ;;
	*-fingerprint*) read -r _ f; echo "sha256 Fingerprint=$f" ;;
	*'-in /etc/pve'*) echo "PEM $FP" ;;
	base64) cat >/dev/null; printf 'A%.0s' {1..43}; echo = ;;
	*) cat ;;
	esac ;;
ip) case "$*" in
	*'route get'*) [[ -n ${NOROUTE:-} ]] || echo "${*: -1} dev vmbr0 src 192.0.2.11 uid 0" ;;
	*'addr show'*) printf '1: lo    inet 127.0.0.1/8 scope host lo\n2: vmbr0    inet 192.0.2.11/24 scope global vmbr0\n' ;;
	esac ;;
curl) url=${*: -1}
	# The Concord server: the request is kept for the test to read, and the
	# answer is what SRV says.
	if [[ $url == https://192.0.2.20:8010/api/v1/enrol/* ]]; then
		o=; prev=; for a in "$@"; do [[ $prev == -o ]] && o=$a; prev=$a; done
		cat >"$T/srv-${url##*/}.json"
		case ${SRV:-ok} in
		ok) if [[ $url == */claim ]]; then echo '{"host":"pve1","updates_enabled":true,"source":"enrolled","replaced":false}'; else echo '{"host":"pve1","removed":true}'; fi >"$o"; printf 200 ;;
		refuse) echo '{"error":"the server could not reach the host agent","code":"agent_unreachable"}' >"$o"; printf 422 ;;
		busy) echo '{"error":"the update of guest 120 is in progress","code":"update_in_progress"}' >"$o"; printf 409 ;;
		gone) echo '{"error":"no enrolment with this key","code":"bad_key"}' >"$o"; printf 401 ;;
		down) exit 7 ;;
		# The claim is kept and its answer lost; the release then works, or
		# cannot reach the server either.
		lost) [[ $url == */claim ]] && exit 28; echo '{"host":"pve1","removed":true}' >"$o"; printf 200 ;;
		lostdown) exit 28 ;;
		esac
		exit 0
	fi
	read -r hdr
	case $url in
	*:8006/api2/json/version) x=${hdr#"header = \"Authorization: $A=$UPD!"}; x=${x%\"}; n=${x%%=*}
		[[ $x != "$hdr" && $n =~ ^[a-z0-9]+$ && -f $D/secret.$n && ${x#*=} == "$(cat "$D/secret.$n")" ]] && printf 200 || printf 401 ;;
	*:8017/v1/binds/0) x=${hdr#'header = "Authorization: Bearer '}; x=${x%\"}
		[[ $x != "$hdr" && -n $x ]] && grep -qxF -- "$x" "$T/agenttoks" 2>/dev/null && printf 404 || printf 401 ;;
	*) exit 7 ;;
	esac ;;
pvesh) case "$2" in
	/storage) echo '[{"storage":"local"},{"storage":"local-lvm"},{"storage":"tank"}]' ;;
	/nodes) echo '[{"node":"node1"}]' ;;
	/nodes/node1/storage) def='[{"storage":"local","content":"iso,vztmpl,backup","active":1,"enabled":1},{"storage":"local-lvm","content":"rootdir,images","active":1,"enabled":1},{"storage":"tank","content":"rootdir","active":0,"enabled":1}]'
		echo "${STORAGES:-$def}" ;;
	/cluster/resources) o=; while read -r v t n; do p=$(pool_of "$v"); o+=",{\"vmid\":$v,\"type\":\"$t\",\"node\":\"$n\"${p:+,\"pool\":\"$p\"}}"; done <"$D/guests"; echo "[${o#,}]" ;;
	/pools/*) p=${2#/pools/}; o=; while read -r v; do [[ -n $v ]] && o+=",{\"vmid\":$v,\"type\":\"$(awk -v v="$v" '$1 == v { print $2 }' "$D/guests")\",\"node\":\"node1\"}"; done < <(cat "$D/members-$p" 2>/dev/null); echo "{\"members\":[${o#,}]}" ;;
	/nodes/node1/lxc/*/config) v=${2#/nodes/node1/lxc/}; v=${v%/config}
		printf '{"hostname":"ct%s","description":"%s","lock":"%s"%s}\n' "$v" "$(cat "$D/desc-$v" 2>/dev/null)" "$(cat "$D/lock-$v" 2>/dev/null)" "$(cat "$D/unused-$v" 2>/dev/null)" ;;
	esac ;;
pveum) case "$*" in
	'user list'*) list "$D/users" userid comment ;;
	'user add'*) [[ ! -e $D/users/$3 ]] || exit 1; echo "$5" >"$D/users/$3" ;;
	'user delete'*) rm "$D/users/$3"; rm -f "$D"/secret.*; grep -v " $3 " "$D/acl" >"$D/acl.n" || true; mv "$D/acl.n" "$D/acl" ;;
	'role list'*) list "$D/roles" roleid privs ;;
	'role add'*) [[ ! -e $D/roles/$3 ]] || exit 1; echo "$5" >"$D/roles/$3" ;;
	'role delete'*) rm "$D/roles/$3" ;;
	'role modify'*) [[ -e $D/roles/$3 ]] || exit 1
		if [[ "$*" == *'--append 1'* ]]; then echo "$(cat "$D/roles/$3"),$5" >"$D/roles/$3"; else echo "$5" >"$D/roles/$3"; fi ;;
	'pool list'*) list "$D/pools" poolid comment ;;
	'pool add'*) [[ ! -e $D/pools/$3 ]] || exit 1; echo "$5" >"$D/pools/$3" ;;
	'pool delete'*) [[ ! -s $D/members-$3 ]] || exit 1; rm "$D/pools/$3" ;;
	'pool modify'*) p=$3 vms=$5
		if [[ "$*" == *'--delete 1'* ]]; then for v in ${vms//,/ }; do grep -vx "$v" "$D/members-$p" >"$D/m.n" || true; mv "$D/m.n" "$D/members-$p"; done
		else echo "$vms" >>"$D/members-$p"; fi ;;
	'acl modify'*) echo "$3 $5 $7" >>"$D/acl" ;;
	'acl list'*) o=; while read -r p u r; do ty=user # real PVE: a group is type group with no "@", a token type token
			[[ $u != @* ]] || { ty=group; u=${u#@}; }; [[ $u != *'!'* ]] || ty=token
			o+=",{\"path\":\"$p\",\"ugid\":\"$u\",\"roleid\":\"$r\",\"type\":\"$ty\"}"; done <"$D/acl"; echo "[${o#,}]" ;;
	'user permissions'*) printf '{"%s":{}}' "$5" ;;
	'user token add'*) [[ ! -e $D/secret.$5 ]] || exit 1; h=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
		s=${h:0:8}-${h:8:4}-${h:12:4}-${h:16:4}-${h:20}; echo "$s" >"$D/secret.$5"; echo "$s" >>"$T/secrets"
		echo "{\"full-tokenid\":\"$4!$5\",\"value\":\"$s\"}" ;;
	'user token delete'*) [[ -e $D/secret.$5 ]] || exit 1; rm -f "$D/secret.$5" ;;
	'user token list'*) if [[ $4 == "$UPD" ]]; then o=; for f in "$D"/secret.*; do [[ -e $f ]] && o+=",{\"tokenid\":\"${f##*/secret.}\"}"; done; echo "[${o#,}]"
		elif [[ -e $D/montok ]]; then echo '[{"tokenid":"concord-0123abcd","comment":"concord-deploy install=concord run=0123456789abcdef"}]'; else echo '[]'; fi ;;
	*) exit 1 ;;
	esac ;;
esac
S
chmod +x "$T/bin/stub"
for c in id uname hostname systemd-detect-virt systemctl pct timeout getent runuser openssl curl pvesh pveum ip; do ln -s stub "$T/bin/$c"; done
export PATH="$T/bin:$PATH"

# The agent: prints its fingerprint, and a token when it has none, rotates or
# adds one; keeps or drops tokens by hash. The tokens it accepts are in
# $T/agenttoks, the newest in $T/agenttok.
cat >"$T/agent" <<'S'
#!/usr/bin/env bash
h=$CONCORD_AGENT_ROOT/etc/concord-agent/token.sha256 k=$T/agenttoks
printf 'agent %s\n' "$*" >>"$T/log"
echo "fingerprint $FP"
new() { t=tok$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n'); echo "$t" >"$T/agenttok"; echo "$t" >>"$T/secrets"; echo "token $t"; }
sha() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }
arg() { local f=$1 p= x; shift; for x; do [[ $p != "$f" ]] || { echo "$x"; return; }; p=$x; done; }
case " $* " in
*" --rotate-token "*) new; echo "$t" >"$k" ;;
*" --add-token "*) new; echo "$t" >>"$k" ;;
*" --keep-token "*) w=$(arg --keep-token "$@"); o=$(while read -r x; do [[ $(sha "$x") != "$w" ]] || echo "$x"; done <"$k")
	[[ -n $o ]] || exit 1; echo "$o" >"$k" ;;
*" --drop-token "*) w=$(arg --drop-token "$@"); o=$(while read -r x; do [[ $(sha "$x") == "$w" ]] || echo "$x"; done <"$k")
	[[ -n $o ]] || exit 1; echo "$o" >"$k" ;;
*) [[ -e $h ]] || { new; echo "$t" >"$k"; } ;;
esac
while read -r x; do sha "$x"; done <"$k" >"$h"
S
REL=$T/rel
sums() { (cd "$REL" && sha256sum -- deploy.sh concord-agent concord-agent-install.sh concordctl concord-0.0.0-amd64.tar.xz >SHA256SUMS); }
release() { # a release directory as downloaded: no executable bits
	rm -rf -- "${REL:?}"; mkdir "$REL"
	cp "$here/../deploy.sh" "$REL/deploy.sh"; cp "$here/../../agent/install.sh" "$REL/concord-agent-install.sh"
	cp "$T/agent" "$REL/concord-agent"; printf '#!/bin/sh\necho ctl\n' >"$REL/concordctl"
	echo template >"$REL/concord-0.0.0-amd64.tar.xz"
	chmod 0644 "$REL"/*
	sums
}
reset() {
	rm -rf -- "${T:?}/db" "${T:?}/log" "${T:?}/root" "${T:?}/home/alice" "${T:?}/secrets" "${T:?}/agenttok" "${T:?}"/srv-*.json
	mkdir -p "$T/db/users" "$T/db/roles" "$T/db/pools" "$T/root/etc/pve" "$T/home/alice"
	: >"$T/db/acl"; printf '120 lxc node1\n121 lxc node1\n122 qemu node1\n123 lxc node1\n' >"$T/db/guests"
	echo 'Sys.Audit,VM.Audit' >"$T/db/roles/PVEAuditor"
	release
}
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }
D() { : >"$T/log"; bash "$REL/deploy.sh" "$@" >"$T/out" 2>"$T/err"; }
U=$UPD
C=$T/home/alice/.config/concord
R=$T/root
nothing() { # what a failed, dry or undone run must leave
	[[ ! -e $T/db/users/$U ]] || fail "user left"
	[[ $(ls "$T/db/roles") == PVEAuditor ]] || fail "roles left: $(ls "$T/db/roles")"
	[[ ! -s $T/db/acl ]] || fail "acl left: $(cat "$T/db/acl")"
	[[ -z $(ls "$T/db/pools") ]] || fail "pool left"
	for p in usr/local/sbin/concord-agent etc/concord-agent usr/local/bin/concordctl var/lib/concord-enroll; do
		[[ ! -e $R/$p ]] || fail "$p left"
	done
	[[ -z $(ls -A "$C" 2>/dev/null) ]] || fail "client files left: $(ls "$C")"
}
no_secret_shown() {
	local s
	[[ -s $T/secrets ]] || return 0
	while read -r s; do ! grep -qF -- "$s" "$T/out" "$T/err" || fail "a secret was printed"; done <"$T/secrets"
}

reset
D --enroll --dry-run || fail "dry run: $(cat "$T/err")"
nothing
grep -q 'DRY-RUN: pveum acl modify /pool/concord-update' "$T/out" || fail "dry run shows no grant"
grep -q "DRY-RUN: write $C/node1.toml" "$T/out" || fail "dry run shows no config"
grep -q "DRY-RUN: agent: would: install" "$T/out" || fail "dry run shows no agent install"
ok "dry run shows every step and changes nothing"

reset
STORAGES='[{"storage":"a","content":"rootdir,backup,vztmpl","active":1},{"storage":"b","content":"rootdir","active":1}]' D --enroll && fail "guessed between two root storages"
grep -q 'several storages hold container root volumes (a b)' "$T/err" || fail "ambiguity message: $(cat "$T/err")"
nothing; ok "refuses to guess between storages"

reset; echo x >>"$REL/concord-agent"
D --enroll && fail "used a release file that fails SHA256SUMS"
grep -q 'concord-agent does not match SHA256SUMS' "$T/err" || fail "checksum message: $(cat "$T/err")"
nothing; reset; rm "$REL/concordctl"
D --enroll && fail "enrolled without concordctl"
nothing; ok "every release file is checked; nothing happens on a mismatch"

reset
D --enroll || fail "enroll: $(cat "$T/err")"
no_secret_shown
want="/pool/concord-update $U ConcordUpdate
/storage/local-lvm $U ConcordUpdateStore
/storage/local $U ConcordUpdateStore
/storage/local $U ConcordUpdateTemplate
/nodes/node1 $U ConcordUpdateNode"
[[ $(cat "$T/db/acl") == "$want" ]] || fail "grants: $(cat "$T/db/acl")"
[[ $(stat -c %a "$R/usr/local/sbin/concord-agent") == 755 && $(stat -c %a "$R/usr/local/bin/concordctl") == 755 ]] || fail "binaries not 0755"
grep -q '^listen = "127.0.0.1:8017"$' "$R/etc/concord-agent/agent.toml" || fail "agent not on loopback"
for f in node1.toml node1.update.secret node1.agent.token; do [[ $(stat -c %a "$C/$f") == 600 ]] || fail "$f not 0600"; done
[[ $(cat "$C/node1.update.secret") == "$(cat "$T/db/secret.update")" && $(cat "$C/node1.agent.token") == "$(cat "$T/agenttok")" ]] || fail "secrets not stored"
for l in 'node = "node1"' 'api = "127.0.0.1:8006"' "fingerprint = \"$FP\"" "token_id = \"$U!update\"" \
	"token_secret_file = \"$C/node1.update.secret\"" 'scratch_vmid_first = 99990' 'template_storage = "local"' \
	'backup_storage = "local"' 'pool = "concord-update"' 'platform = "linux/amd64"' 'agent_url = "https://127.0.0.1:8017"' \
	"agent_fingerprint = \"$FP\"" "agent_token_file = \"$C/node1.agent.token\""; do
	grep -qxF -- "$l" "$C/node1.toml" || fail "config lacks: $l"
done
[[ $(stat -c %a "$C/node1.journal") == 700 ]] || fail "no 0700 journal directory"
grep -q 'deploy.sh --unenroll --updates' "$T/out" || fail "no undo command shown"
ok "enrol: token, grants, agent and concordctl 0755 from downloads, complete 0600 config; no secret printed"

cp -a "$C" "$T/c.before"
D --enroll || fail "rerun: $(cat "$T/err")"
grep -q '^already enrolled; nothing changed$' "$T/out" || fail "rerun changed something: $(cat "$T/out")"
! grep -Eq 'token add|token delete|acl modify|role add' "$T/log" || fail "rerun touched PVE"
diff -r "$C" "$T/c.before" >/dev/null || fail "rerun changed the client files"
D --enroll --dry-run || fail "dry rerun: $(cat "$T/err")"
! grep -q "DRY-RUN: write $C/node1.toml" "$T/out" || fail "a dry rerun shows the config rewritten: $(cat "$T/out")"
no_secret_shown; ok "a rerun reports already enrolled and changes nothing"

D --enroll --pool other && fail "changed the pool of an enrolled host"
grep -q 'already enrolled with pool concord-update' "$T/err" || fail "pool change message"
echo '# v2' >>"$REL/concord-agent"; sums
D --enroll || fail "upgrade: $(cat "$T/err")"
grep -q 'upgraded the host agent' "$T/out" || fail "agent not upgraded: $(cat "$T/out")"
cmp -s "$REL/concord-agent" "$R/usr/local/sbin/concord-agent" || fail "new agent not installed"
! grep -q 'token add' "$T/log" && diff -r "$C" "$T/c.before" >/dev/null || fail "an upgrade changed tokens"
ok "a newer release upgrades the agent and keeps tokens and config"

D --enroll --add-guest 120 || fail "add guest: $(cat "$T/err")"
grep -qx 120 "$T/db/members-concord-update" || fail "guest not in pool"
grep -qx 'guest=120' "$R/var/lib/concord-enroll/state" || fail "guest not recorded"
D --enroll --add-guest 120 && grep -q 'in pool concord-update already' "$T/out" || fail "second add"
D --enroll --add-guest 122 && fail "added a VM"
echo 121 >"$T/db/members-other"
D --enroll --add-guest 121 && fail "moved a guest out of another pool"
grep -q 'is in pool other' "$T/err" || fail "other-pool message"
D --enroll --add-guest 99995 && fail "added a guest that does not exist"
ok "--add-guest puts a container in the pool as root; refuses VMs and guests of other pools"

echo '{}' >"$C/node1.images.json"; echo '{}' >"$C/node1.journal/update-node1-120.json"
D --unenroll --dry-run && fail "unenrolled with an update journal open"
grep -q 'update journal ~/.config/concord/node1.journal/update-node1-120.json' "$T/err" || fail "journal refusal: $(cat "$T/err")"
D --unenroll --dry-run --force || fail "unenroll dry run: $(cat "$T/err")"
[[ -e $T/db/users/$U && -e $C/node1.toml ]] || fail "dry unenroll removed something"
grep -q 'pool delete concord-update' "$T/out" || fail "dry unenroll does not show the pool going: $(cat "$T/out")"
D --unenroll --force || fail "unenroll: $(cat "$T/err")"
[[ -z $(cat "$T/db/members-concord-update") ]] || fail "guest left in the pool"
[[ -e $C/node1.images.json && -e $C/node1.journal/update-node1-120.json ]] || fail "image records or journals removed"
rm -r "$C/node1.images.json" "$C/node1.journal" "$T/db/members-concord-update"
nothing
grep -qx 121 "$T/db/members-other" || fail "another pool's member touched"
ok "--unenroll (only updates here) takes pool members, token, roles, agent, concordctl and the config it wrote"

for f in "pool modify" "agent.token 600" "acl modify /nodes" "node1.toml 600"; do
	reset
	FAIL=$f D --enroll --add-guest 120 && fail "succeeded with $f failing"
	grep -q 'failed; undoing' "$T/out" || fail "no undo after $f: $(cat "$T/err")"
	nothing; [[ ! -s $T/db/members-concord-update ]] || fail "guest left in pool after $f"
done
ok "a failure part-way undoes everything the run made"

# A host enrolled by hand, with 0.2.x's steps.
reset
bash "$REL/deploy.sh" --update-token --pool concord-update --storage local-lvm --storage local --template-storage local >"$T/hand.secret" 2>/dev/null || fail "hand token"
bash "$REL/concord-agent-install.sh" --binary "$REL/concord-agent" --listen 127.0.0.1:8017 >/dev/null || fail "hand agent"
D --enroll && fail "enrolled over a token whose secret it cannot have"
grep -q 'Rerun with --rotate' "$T/err" || fail "no --rotate hint: $(cat "$T/err")"
[[ -e $T/db/secret.update && -e $T/db/users/$U ]] || fail "touched the hand-made token"
mkdir -p "$C"; printf 'token_id = "%s!update"\n' "$U" >"$C/mine.toml"
D --enroll || fail "hand enrolled: $(cat "$T/err")"
grep -q 'enrolled by hand' "$T/out" && [[ ! -e $C/node1.toml ]] || fail "hand config not kept"
! grep -Eq 'token (add|delete)' "$T/log" || fail "hand token replaced"
rm "$C/mine.toml"
D --enroll --rotate || fail "rotate: $(cat "$T/err")"
grep -q 'replaced the update token' "$T/out" && grep -q 'replaced the agent token' "$T/out" || fail "rotate output: $(cat "$T/out")"
[[ $(cat "$C/node1.update.secret") == "$(cat "$T/db/secret.update2")" && $(cat "$C/node1.agent.token") == "$(cat "$T/agenttok")" ]] || fail "rotated secrets not stored"
[[ ! -e $T/db/secret.update && $(cat "$T/agenttoks") == "$(cat "$T/agenttok")" ]] || fail "the old tokens were not retired"
grep -qxF "token_id = \"$U!update2\"" "$C/node1.toml" || fail "config does not name the new token"
no_secret_shown
D --unenroll --updates || fail "unenroll after rotate: $(cat "$T/err")"
nothing
ok "a hand enrolment is kept with its config, refused without one, replaced only with --rotate"

# Root never evaluates what the user's config says: a crafted scratch range,
# backup storage or agent token is refused, and nothing in it runs.
reset
D --enroll --add-guest 120 || fail "enroll: $(cat "$T/err")"
grep -qx 'scratch=99990-99999' "$R/var/lib/concord-enroll/state" || fail "scratch range not in root's state"
cp "$C/node1.toml" "$T/good.toml"
x='dry[$(touch '"$T"'/pwned)]'
sed -i -e "s|^scratch_vmid_first = .*|scratch_vmid_first = \"$x\"|" -e "s|^scratch_vmid_last = .*|scratch_vmid_last = \"$x\"|" "$C/node1.toml"
D --unenroll --dry-run || fail "crafted config: dry unenroll: $(cat "$T/err")"
D --enroll || fail "crafted range: the rerun takes root's record: $(cat "$T/err")"
sed -i '/^scratch=/d' "$R/var/lib/concord-enroll/state"
cp "$T/good.toml" "$C/node1.toml"
sed -i -e "s|^scratch_vmid_first = .*|scratch_vmid_first = \"$x\"|" "$C/node1.toml"
D --enroll && fail "took a crafted scratch range"
grep -q 'are not FIRST-LAST' "$T/err" || fail "crafted range message: $(cat "$T/err")"
cp "$T/good.toml" "$C/node1.toml"; sed -i "s|^backup_storage = .*|backup_storage = \"$x\"|" "$C/node1.toml"
D --enroll && fail "took a crafted backup storage"
grep -q 'is not a storage name' "$T/err" || fail "crafted backup storage message: $(cat "$T/err")"
cp "$T/good.toml" "$C/node1.toml"; cp "$C/node1.agent.token" "$T/good.tok"
printf '%s"\nurl = "file:///etc/shadow' "$(cat "$T/good.tok")" >"$C/node1.agent.token"
D --enroll && fail "sent a crafted agent token"
grep -q 'does not hold an agent token' "$T/err" || fail "crafted token message: $(cat "$T/err")"
cp "$T/good.tok" "$C/node1.agent.token"
[[ ! -e $T/pwned ]] || fail "a value from the user's config was run as root"
D --enroll || fail "rerun after the crafted configs: $(cat "$T/err")"
grep -qx 'scratch=99990-99999' "$R/var/lib/concord-enroll/state" || fail "scratch range not recorded again"
D --unenroll --updates || fail "unenroll: $(cat "$T/err")"
nothing
ok "a crafted scratch range, backup storage or agent token in the user's config is refused and never run"

# An update in progress is seen in PVE, whatever the config says.
reset
D --enroll --add-guest 120 || fail "enroll: $(cat "$T/err")"
echo '99991 lxc node1' >>"$T/db/guests"; echo 99991 >>"$T/db/members-concord-update"
rm "$C/node1.toml"
D --unenroll --updates && fail "unenrolled with a scratch guest in the pool"
grep -q 'scratch guest 99991 is in pool concord-update' "$T/err" || fail "scratch refusal: $(cat "$T/err")"
grep -vx 99991 "$T/db/members-concord-update" >"$T/m" && mv "$T/m" "$T/db/members-concord-update"
echo backup >"$T/db/lock-120"
D --unenroll --updates && fail "unenrolled while a member is locked"
grep -q 'guest 120 of pool concord-update is locked (backup)' "$T/err" || fail "lock refusal: $(cat "$T/err")"
rm "$T/db/lock-120"
[[ -e $T/db/users/$U ]] || fail "removed the token while refusing"
D --unenroll --updates || fail "unenroll: $(cat "$T/err")"
[[ ! -e $T/db/users/$U ]] || fail "token left"
ok "--unenroll refuses while PVE shows a scratch guest or a lock in the pool, with or without a config"

# Enrolled by hand as on a 0.2 host: the hand config is NODE.toml itself, and
# the role has no Pool.Audit. --enroll tops it up and rotates nothing.
reset
bash "$REL/deploy.sh" --update-token --pool concord-update --storage local-lvm --storage local --template-storage local >"$T/hand.secret" 2>/dev/null || fail "hand token"
bash "$REL/concord-agent-install.sh" --binary "$REL/concord-agent" --listen 127.0.0.1:8017 >/dev/null || fail "hand agent"
echo 'VM.Allocate,VM.Audit,VM.Backup,VM.Config.Disk,VM.Config.Network,VM.Config.Options,VM.PowerMgmt' >"$T/db/roles/ConcordUpdate"
mkdir -p "$C"; printf 'node = "node1"\ntoken_id = "%s!update"\nscratch_vmid_first = 9180\nscratch_vmid_last = 9189\n' "$U" >"$C/node1.toml"
cp "$C/node1.toml" "$T/hand.toml"; cp "$T/db/secret.update" "$T/hand.dbsecret"; cp "$T/agenttok" "$T/hand.agenttok"
D --enroll --dry-run || fail "hand dry run: $(cat "$T/err")"
grep -q 'DRY-RUN: pveum role modify ConcordUpdate --privs Pool.Audit --append 1' "$T/out" || fail "dry run shows no top-up: $(cat "$T/out")"
grep -q '^VM.Allocate' "$T/db/roles/ConcordUpdate" || fail "dry run changed the role"
FAIL="pool modify" D --enroll --add-guest 120 && fail "add-guest failure"
[[ $(cat "$T/db/roles/ConcordUpdate") == VM.Allocate,VM.Audit,VM.Backup,VM.Config.Disk,VM.Config.Network,VM.Config.Options,VM.PowerMgmt ]] || fail "a failed run left the top-up: $(cat "$T/db/roles/ConcordUpdate")"
D --enroll || fail "hand top-up: $(cat "$T/err")"
grep -q 'added Pool.Audit to role ConcordUpdate' "$T/out" || fail "top-up not reported: $(cat "$T/out")"
[[ $(cat "$T/db/roles/ConcordUpdate") == *,Pool.Audit ]] || fail "role not topped up"
cmp -s "$C/node1.toml" "$T/hand.toml" && cmp -s "$T/db/secret.update" "$T/hand.dbsecret" && cmp -s "$T/agenttok" "$T/hand.agenttok" || fail "the top-up rotated or rewrote something"
grep -qx 'scratch=9180-9189' "$R/var/lib/concord-enroll/state" || fail "the hand config's scratch range not recorded"
D --enroll && grep -q '^already enrolled; nothing changed$' "$T/out" || fail "second run: $(cat "$T/out") $(cat "$T/err")"
echo '9185 lxc node1' >>"$T/db/guests"; echo 9185 >>"$T/db/members-concord-update"
D --unenroll --updates && fail "hand host: unenrolled with a scratch guest in the pool"
grep -q 'scratch guest 9185 is in pool concord-update' "$T/err" || fail "hand scratch refusal: $(cat "$T/err")"
rm -r "$R/var/lib/concord-enroll"   # never run through --enroll: no range known
echo 'concord-oci-update scratch for node1/120' >"$T/db/desc-9185"
D --unenroll --updates && fail "hand host without state: unenrolled with a scratch container in the pool"
grep -q 'guest 9185 of pool concord-update is the scratch container of a Concord update' "$T/err" || fail "marker refusal: $(cat "$T/err")"
[[ -e $T/db/users/$U ]] || fail "removed the token while refusing"
: >"$T/db/members-concord-update"
D --unenroll --updates || fail "hand unenroll: $(cat "$T/err")"
cmp -s "$C/node1.toml" "$T/hand.toml" || fail "the hand config was touched"
[[ -e $R/usr/local/bin/concordctl ]] || fail "removed a concordctl it has no record of"
rm "$C/node1.toml" "$R/usr/local/bin/concordctl"; nothing
ok "a hand enrolment: Pool.Audit topped up without rotating; its scratch range and the scratch marker guard --unenroll"

# The top-up widens the role, so it is refused when anyone else holds the role:
# another user, a group (stored here as @name, listed as type group), or
# another user's token.
for other in "bob@$realm" "@ops" "bob@$realm!x"; do
	reset
	bash "$REL/deploy.sh" --update-token --pool concord-update --storage local-lvm --storage local --template-storage local >"$T/hand.secret" 2>/dev/null || fail "hand token"
	bash "$REL/concord-agent-install.sh" --binary "$REL/concord-agent" --listen 127.0.0.1:8017 >/dev/null || fail "hand agent"
	old=VM.Allocate,VM.Audit,VM.Backup,VM.Config.Disk,VM.Config.Network,VM.Config.Options,VM.PowerMgmt
	echo "$old" >"$T/db/roles/ConcordUpdate"
	mkdir -p "$C"; printf 'node = "node1"\ntoken_id = "%s!update"\nscratch_vmid_first = 9180\nscratch_vmid_last = 9189\n' "$U" >"$C/node1.toml"
	echo "/pool/concord-update $other ConcordUpdate" >>"$T/db/acl"
	cp "$T/db/acl" "$T/shared.acl"; cp "$C/node1.toml" "$T/hand.toml"; cp "$T/db/secret.update" "$T/hand.dbsecret"; cp "$T/agenttok" "$T/hand.agenttok"
	D --enroll && fail "topped up a role that $other also holds"
	grep -q "granted to someone besides $U" "$T/err" || fail "no refusal for $other: $(cat "$T/err")"
	[[ $(cat "$T/db/roles/ConcordUpdate") == "$old" ]] || fail "the role changed although $other holds it"
	! grep -q 'role modify' "$T/log" || fail "role modify was run although $other holds the role"
	cmp -s "$T/db/acl" "$T/shared.acl" && cmp -s "$C/node1.toml" "$T/hand.toml" && cmp -s "$T/db/secret.update" "$T/hand.dbsecret" && cmp -s "$T/agenttok" "$T/hand.agenttok" || fail "changed something while refusing for $other"
	[[ ! -e $R/var/lib/concord-enroll/state ]] || fail "recorded state while refusing for $other"
done
ok "the Pool.Audit top-up is refused, and nothing changes, when another user, a group or another user's token holds the role"

# The hand config is only a file whose name is plain; a name with a space or a
# newline is not taken as one (it would be shown and read back by root).
for name in 'my cfg.toml' $'two\nlines.toml'; do
	reset
	bash "$REL/deploy.sh" --update-token --pool concord-update --storage local-lvm --storage local --template-storage local >"$T/hand.secret" 2>/dev/null || fail "hand token"
	bash "$REL/concord-agent-install.sh" --binary "$REL/concord-agent" --listen 127.0.0.1:8017 >/dev/null || fail "hand agent"
	mkdir -p "$C"; printf 'token_id = "%s!update"\n' "$U" >"$C/$name"
	D --enroll && fail "took a hand config named ${name@Q}"
	grep -q 'Rerun with --rotate' "$T/err" || fail "no --rotate refusal for ${name@Q}: $(cat "$T/err")"
	! grep -q 'enrolled by hand' "$T/out" || fail "treated ${name@Q} as the hand config"
	! grep -Eq 'token (add|delete)' "$T/log" || fail "touched the token for ${name@Q}"
	[[ -e $T/db/secret.update ]] || fail "removed the hand token for ${name@Q}"
done
ok "a hand config whose file name is not plain is not taken as the hand config"

# An agent whose token no --enroll config holds is not given a new one unasked.
reset
bash "$REL/concord-agent-install.sh" --binary "$REL/concord-agent" --listen 127.0.0.1:8017 >/dev/null || fail "hand agent"
cp "$T/agenttok" "$T/hand.agenttok"
D --enroll && fail "replaced the agent token without --rotate"
grep -q 'no config written by --enroll holds its token' "$T/err" || fail "agent refusal: $(cat "$T/err")"
cmp -s "$T/agenttok" "$T/hand.agenttok" && [[ ! -e $T/db/users/$U ]] || fail "changed something while refusing"
D --enroll --rotate || fail "agent --rotate: $(cat "$T/err")"
grep -q 'replaced the agent token' "$T/out" || fail "rotate output: $(cat "$T/out")"
D --unenroll --updates || fail "unenroll: $(cat "$T/err")"
nothing
ok "an installed agent without an --enroll config keeps its token unless --rotate"

# A host that is also watched by a Concord container: --unenroll must be told which.
reset
D --enroll || fail "enroll: $(cat "$T/err")"
echo 'concord-deploy user run=0123456789abcdef' >"$T/db/users/$MON"; touch "$T/db/montok"
D --unenroll && fail "guessed which enrolment to undo"
grep -q 'enrolled twice: say which' "$T/err" || fail "no choice offered: $(cat "$T/err")"
[[ -e $T/db/users/$U && -e $C/node1.toml ]] || fail "removed something while refusing"
D --unenroll --updates || fail "unenroll --updates: $(cat "$T/err")"
[[ -e $T/db/users/$MON ]] || fail "the container's user was touched"
rm "$T/db/users/$MON"; nothing
ok "with a Concord container's token here too, --unenroll asks which, and --updates leaves that token alone"

# --enroll --server: the same enrolment, then the Concord server is told, once.
S=https://192.0.2.20:8010
CODE=abcde-fghjk-mnpqr-stvwx
SV=(--server "$S" --server-fingerprint "$FP")
reset
D --enroll "${SV[@]}" --dry-run </dev/null || fail "server dry run: $(cat "$T/err")"
nothing; [[ ! -e $T/srv-claim.json ]] || fail "a dry run sent something"
grep -q 'listen on 192.0.2.11' "$T/out" && grep -q 'DRY-RUN: send the one-time code' "$T/out" || fail "dry run does not show the agent address and the send: $(cat "$T/out")"
grep -q 'listen 192.0.2.11:8017, allow = \["192.0.2.20", "192.0.2.11"\]' "$T/out" || fail "dry run does not show the agent's new config: $(cat "$T/out")"
D --enroll --server "$S" --server-fingerprint "$(printf 'CD:%.0s' {1..31})CD" <<<"$CODE" && fail "enrolled with a server that is not the one pinned"
grep -q 'not the server meant' "$T/err" || fail "pin refusal: $(cat "$T/err")"
nothing
D --enroll "${SV[@]}" <<<"not a code" && fail "took a malformed code"
grep -q 'not an enrolment code' "$T/err" || fail "code refusal: $(cat "$T/err")"
nothing
NOROUTE=1 D --enroll "${SV[@]}" <<<"$CODE" && fail "enrolled with no route to the server"
grep -q 'no route to 192.0.2.20; pass --agent-address' "$T/err" || fail "route refusal: $(cat "$T/err")"
D --enroll "${SV[@]}" --agent-address 198.51.100.7 <<<"$CODE" && fail "took an --agent-address this host does not have"
nothing
SRV=refuse D --enroll "${SV[@]}" --add-guest 120 <<<"$CODE" && fail "went on after the server refused"
grep -q 'refused the enrolment (422 agent_unreachable): the server could not reach the host agent' "$T/err" || fail "server refusal not shown: $(cat "$T/err")"
nothing; [[ ! -s $T/db/members-concord-update ]] || fail "guest left in the pool after the server refused"
no_secret_shown
ok "--server: a dry run sends nothing; a wrong pin, a bad code, no route or a refusal by the server changes nothing"

reset
D --enroll "${SV[@]}" --add-guest 120 <<<"$CODE" || fail "server enroll: $(cat "$T/err")"
no_secret_shown
j=$T/srv-claim.json
v() { perl -MJSON::PP -e 'open my $f, "<", $ARGV[1] or die; local $/; my $d = decode_json(<$f>); print $d->{$ARGV[0]} // ""' "$1" "$j"; }
[[ $(v code) == ABCDEFGHJKMNPQRSTVWX ]] || fail "code not normalised: $(v code)"
[[ $(v update_secret) == "$(cat "$T/db/secret.update")" && $(v agent_token) == "$(cat "$T/agenttok")" ]] || fail "the secrets sent are not the host's"
[[ $(v agent_url) == https://192.0.2.11:8017 && $(v agent_fingerprint) == "$FP" && $(v api_fingerprint) == "$FP" ]] || fail "agent or API identity: $(cat "$j" | tr -d '\n' | sed 's/"[a-z_]*\(secret\|token\|key\|code\)":"[^"]*"//g')"
[[ $(v node) == node1 && $(v pool) == concord-update && $(v scratch_vmid_first) == 99990 && $(v backup_storage) == local && $(v token_id) == "$U!update" ]] || fail "update settings sent"
grep -q '"scratch_vmid_first":99990' "$j" || fail "scratch range not sent as a number"
[[ $(v key) =~ ^[0-9a-f]{64}$ && $(cat "$R/var/lib/concord-enroll/server.key") == "$(v key)" ]] || fail "removal key not kept"
[[ $(stat -c %a "$R/var/lib/concord-enroll/server.key") == 600 ]] || fail "removal key not 0600"
for l in "server=$S" "server_fp=$FP" 'server_host=pve1' 'guest=120'; do grep -qx -- "$l" "$R/var/lib/concord-enroll/state" || fail "state lacks $l"; done
grep -q '^listen = "192.0.2.11:8017"$' "$R/etc/concord-agent/agent.toml" && grep -q '^allow = \["192.0.2.20", "192.0.2.11"\]$' "$R/etc/concord-agent/agent.toml" || fail "agent not on the server's route: $(cat "$R/etc/concord-agent/agent.toml")"
grep -qxF 'agent_url = "https://192.0.2.11:8017"' "$C/node1.toml" || fail "client config not on the agent's new address"
grep -q 'as host pve1' "$T/out" || fail "output does not name the host: $(cat "$T/out")"
ok "--server: the code, secrets, settings and agent identity go to the pinned server once; the agent listens on the route to it and accepts only it and this host"

rm "$T/srv-claim.json"
D --enroll --add-guest 121 </dev/null || fail "add a guest to a server-enrolled host: $(cat "$T/err")"
[[ ! -e $T/srv-claim.json ]] || fail "a plain rerun sent to the server"
grep -qx "server=$S" "$R/var/lib/concord-enroll/state" || fail "a plain rerun dropped the server's record"
D --enroll --rotate </dev/null && fail "rotated tokens the server would not get"
grep -q "rerun with --server $S" "$T/err" || fail "rotate refusal: $(cat "$T/err")"
D --enroll --server https://192.0.2.21:8010 --server-fingerprint "$FP" <<<"$CODE" && fail "moved to another server"
grep -q 'enrolled with the Concord server https://192.0.2.20:8010' "$T/err" || fail "second server refusal: $(cat "$T/err")"
D --enroll --server "$S" <<<"$CODE" || fail "re-enrol with the recorded pin: $(cat "$T/err")"
[[ -e $T/srv-claim.json ]] || fail "re-enrol sent nothing"
ok "--server: reruns keep the server's record; a rotation needs --server; another server needs --unenroll first"

SRV=down D --unenroll --updates && fail "unenrolled while the server could not be told"
grep -q 'could not reach https://192.0.2.20:8010' "$T/err" || fail "down refusal: $(cat "$T/err")"
[[ -e $T/db/users/$U ]] || fail "removed the token although the server was not told"
SRV=busy D --unenroll --updates && fail "unenrolled while the server has an update in flight"
grep -q 'would not remove host pve1 (409 update_in_progress)' "$T/err" || fail "busy refusal: $(cat "$T/err")"
D --unenroll --updates --dry-run || fail "dry unenroll: $(cat "$T/err")"
grep -q 'DRY-RUN: remove host pve1 from the Concord server' "$T/out" || fail "dry unenroll does not show the server step"
k=$(cat "$R/var/lib/concord-enroll/server.key")
D --unenroll --updates || fail "server unenroll: $(cat "$T/err")"
grep -q "\"key\":\"$k\"" "$T/srv-release.json" && grep -q '"host":"pve1"' "$T/srv-release.json" || fail "release did not send the kept key"
grep -q '"force":false' "$T/srv-release.json" || fail "release asked for force"
: >"$T/db/members-concord-update"; nothing
no_secret_shown
reset
D --enroll "${SV[@]}" <<<"$CODE" || fail "enroll again: $(cat "$T/err")"
SRV=gone D --unenroll --updates || fail "unenroll when the server holds nothing: $(cat "$T/err")"
grep -q 'removed there already' "$T/out" || fail "gone message: $(cat "$T/out")"
nothing
reset
D --enroll "${SV[@]}" <<<"$CODE" || fail "enroll again: $(cat "$T/err")"
SRV=down D --unenroll --updates --force || fail "forced unenroll with the server down: $(cat "$T/err")"
grep -q 'remove host pve1 in Concord' "$T/out" || fail "forced unenroll does not say what is left: $(cat "$T/out")"
nothing
ok "--unenroll --updates removes the server's record first, with the kept key; refuses while it cannot, unless --force"

reset
FAIL="node1.toml 600" D --enroll "${SV[@]}" <<<"$CODE" && fail "succeeded with the client config unwritable"
[[ ! -e $T/srv-claim.json ]] || fail "told the server before the host was ready"
nothing
reset
# A failure after the server has the host: the record is taken back.
mkdir -p "$R/var/lib/concord-enroll/state.new"
D --enroll "${SV[@]}" <<<"$CODE" && fail "succeeded with the state unwritable"
[[ -e $T/srv-claim.json && -e $T/srv-release.json ]] || fail "the server's new record was not taken back"
grep -q 'removed host pve1 from the Concord server again' "$T/err" || fail "the take-back is not reported: $(cat "$T/err")"
k=$(perl -MJSON::PP -e 'open my $f, "<", $ARGV[0]; local $/; print decode_json(<$f>)->{key}' "$T/srv-claim.json")
grep -q "\"key\":\"$k\"" "$T/srv-release.json" || fail "took it back with another key"
rm -r "$R/var/lib/concord-enroll"
nothing
reset
D --enroll </dev/null || fail "local enroll: $(cat "$T/err")"
cp "$R/etc/concord-agent/agent.toml" "$T/agent.before"; rm -rf "$T/c.local"; cp -a "$C" "$T/c.local"
SRV=refuse D --enroll "${SV[@]}" <<<"$CODE" && fail "went on after the server refused"
cmp -s "$R/etc/concord-agent/agent.toml" "$T/agent.before" || fail "the agent was not put back on loopback: $(cat "$R/etc/concord-agent/agent.toml")"
diff -r "$C" "$T/c.local" >/dev/null || fail "the client config was not put back: $(cat "$T/out" "$T/err")"
[[ -e $T/db/users/$U ]] || fail "a refusal removed the earlier enrolment's token"
D --enroll "${SV[@]}" <<<"$CODE" || fail "server enroll of a local enrolment: $(cat "$T/err")"
grep -q 'the host agent listens on 192.0.2.11:8017 (was 127.0.0.1:8017)' "$T/out" || fail "move not reported: $(cat "$T/out")"
[[ $(perl -MJSON::PP -e 'open my $f, "<", $ARGV[0]; local $/; print decode_json(<$f>)->{update_secret}' "$T/srv-claim.json") == "$(cat "$T/db/secret.update")" ]] || fail "the kept secret was not sent"
ok "--server: a local enrolment moves its agent to the server's route; a refusal puts it back"

# --rotate with --server: make before break. The new token and agent token are
# made beside the old ones and sent; the old ones are retired only after the
# server took the new; a refusal leaves the old ones working, as they were.
reset
D --enroll "${SV[@]}" <<<"$CODE" || fail "enroll: $(cat "$T/err")"
old_sec=$(cat "$T/db/secret.update") old_tok=$(cat "$T/agenttok")
rm -rf "$T/c.before" "$T/state.before"; cp -a "$C" "$T/c.before"; cp -a "$R/var/lib/concord-enroll" "$T/state.before"
for mode in refuse busy; do
	SRV=$mode D --enroll "${SV[@]}" --rotate <<<"$CODE" && fail "rotated although the server refused ($mode)"
	[[ $(cat "$T/db/secret.update") == "$old_sec" && ! -e $T/db/secret.update2 ]] || fail "$mode: the old update token was not left alone, or the new one not removed: $(ls "$T/db")"
	[[ $(cat "$T/agenttoks") == "$old_tok" ]] || fail "$mode: the agent does not accept exactly its old token again"
	diff -r "$C" "$T/c.before" >/dev/null || fail "$mode: the client files were not put back"
	diff -r "$R/var/lib/concord-enroll" "$T/state.before" >/dev/null || fail "$mode: the host's record of the server changed"
	[[ $(perl -MJSON::PP -e 'open my $f, "<", $ARGV[0]; local $/; print decode_json(<$f>)->{token_id}' "$T/srv-claim.json") == "$U!update2" ]] || fail "$mode: the new token was not what was sent"
	! grep -q 'token delete .* update$' "$T/log" || fail "$mode: the old token was deleted"
	[[ ! -e $T/srv-release.json ]] || fail "$mode: asked the server to release after a refusal"
	no_secret_shown
done
ok "--server --rotate: a refusal (or an update in flight on the server) leaves the old token and agent token working and the files as they were"

D --enroll "${SV[@]}" --rotate <<<"$CODE" || fail "rotate with the server: $(cat "$T/err")"
j=$T/srv-claim.json
[[ $(v token_id) == "$U!update2" && $(v update_secret) == "$(cat "$T/db/secret.update2")" ]] || fail "the new update token was not sent"
[[ $(v agent_token) == "$(cat "$T/agenttok")" && $(v agent_token) != "$old_tok" ]] || fail "the new agent token was not sent"
[[ ! -e $T/db/secret.update && $(cat "$T/agenttoks") == "$(cat "$T/agenttok")" ]] || fail "the old tokens were not retired after the server took the new"
[[ $(cat "$C/node1.update.secret") == "$(cat "$T/db/secret.update2")" && $(cat "$C/node1.agent.token") == "$(cat "$T/agenttok")" ]] || fail "client files not on the new tokens"
grep -qxF "token_id = \"$U!update2\"" "$C/node1.toml" || fail "config does not name the new token"
grep -q 'retired the old update token' "$T/out" && grep -q "retired the agent's old token" "$T/out" || fail "retirement not reported: $(cat "$T/out")"
# The retire comes after the claim.
[[ $(grep -n 'token delete' "$T/log" | cut -d: -f1) -gt $(grep -n 'enrol/claim' "$T/log" | cut -d: -f1) ]] || fail "retired before the claim"
no_secret_shown
D --enroll "${SV[@]}" --rotate <<<"$CODE" || fail "second rotate: $(cat "$T/err")"
[[ $(v token_id) == "$U!update" && -e $T/db/secret.update && ! -e $T/db/secret.update2 ]] || fail "a second rotation does not move back to the first name"
D --enroll </dev/null && grep -q '^already enrolled; nothing changed$' "$T/out" || fail "rerun after rotations: $(cat "$T/out" "$T/err")"
ok "--server --rotate: the new tokens go to the server, then the old ones are retired; rotations alternate token names"

# A claim the server kept but whose answer was lost: undo asks it, by the key
# sent, to remove the record.
reset
SRV=lost D --enroll "${SV[@]}" <<<"$CODE" && fail "succeeded without the server's answer"
[[ -e $T/srv-release.json ]] || fail "no release after a lost answer"
k=$(perl -MJSON::PP -e 'open my $f, "<", $ARGV[0]; local $/; print decode_json(<$f>)->{key}' "$T/srv-claim.json")
grep -q "\"key\":\"$k\"" "$T/srv-release.json" && ! grep -q '"host"' "$T/srv-release.json" || fail "the release is not by the claim's key alone: $(cat "$T/srv-release.json" | sed 's/"key":"[^"]*"//')"
grep -q 'had kept the enrolment although its answer was lost; removed it again' "$T/err" || fail "lost answer not reported: $(cat "$T/err")"
nothing
reset
SRV=lostdown D --enroll "${SV[@]}" <<<"$CODE" && fail "succeeded without the server's answer"
grep -q 'may hold an enrolment of this host .*concordctl enrol remove' "$T/err" || fail "an unknown outcome is not said plainly: $(cat "$T/err")"
nothing
# The same during a rotation: what the server may now use is kept working.
reset
D --enroll "${SV[@]}" <<<"$CODE" || fail "enroll: $(cat "$T/err")"
old_sec=$(cat "$T/db/secret.update") old_tok=$(cat "$T/agenttok")
rm -rf "$T/c.before"; cp -a "$C" "$T/c.before"
SRV=lostdown D --enroll "${SV[@]}" --rotate <<<"$CODE" && fail "rotated without the server's answer"
[[ $(cat "$T/db/secret.update") == "$old_sec" && -e $T/db/secret.update2 ]] || fail "lost rotate: both tokens must be kept: $(ls "$T/db")"
grep -qxF "$old_tok" "$T/agenttoks" && [[ $(wc -l <"$T/agenttoks") == 2 ]] || fail "lost rotate: the agent must accept both tokens"
diff -r "$C" "$T/c.before" >/dev/null || fail "lost rotate: the client files were not put back on the old tokens"
grep -q 'is kept beside the old one' "$T/err" || fail "lost rotate: kept tokens not explained: $(cat "$T/err")"
no_secret_shown
ok "--server: a claim whose answer is lost is taken back by its key; when that fails too, it is said, and a rotation keeps both tokens working"
ok "--server: a failure undoes the run, the server's record included"

# A rotation while an update runs here, whoever runs it (a local concordctl,
# or a server with this host in its file, which the claim's 200 says nothing
# about): the old tokens stay working, and --retire-old retires them once the
# update is over. The same with and without --server.
for how in local server; do
	reset
	args=(); [[ $how == local ]] || args=("${SV[@]}")
	D --enroll "${args[@]}" --add-guest 120 <<<"$CODE" || fail "$how: enroll: $(cat "$T/err")"
	old_sec=$(cat "$T/db/secret.update") old_tok=$(cat "$T/agenttok")
	echo backup >"$T/db/lock-120"
	D --enroll "${args[@]}" --rotate <<<"$CODE" || fail "$how: rotate during an update: $(cat "$T/err")"
	new_tok=$(cat "$T/agenttok")
	[[ $(cat "$T/db/secret.update") == "$old_sec" && -e $T/db/secret.update2 ]] || fail "$how: both update tokens must be kept: $(ls "$T/db")"
	grep -qxF "$old_tok" "$T/agenttoks" && grep -qxF "$new_tok" "$T/agenttoks" && [[ $(wc -l <"$T/agenttoks") == 2 ]] ||
		fail "$how: the agent must accept both tokens"
	[[ $(cat "$C/node1.update.secret") == "$(cat "$T/db/secret.update2")" && $(cat "$C/node1.agent.token") == "$new_tok" ]] || fail "$how: client files not on the new tokens"
	grep -q 'guest 120 of pool concord-update is locked (backup)' "$T/err" || fail "$how: the running update is not named: $(cat "$T/err")"
	grep -q 'deploy.sh --retire-old' "$T/out" || fail "$how: no --retire-old step shown: $(cat "$T/out")"
	! grep -q 'token delete' "$T/log" && ! grep -q -- '--keep-token' "$T/log" || fail "$how: retired something while an update ran"
	grep -qx 'retire_token=update' "$R/var/lib/concord-enroll/state" &&
		grep -qx "retire_agent=$(printf '%s' "$new_tok" | sha256sum | cut -d' ' -f1)" "$R/var/lib/concord-enroll/state" || fail "$how: the pending retirement is not recorded"
	no_secret_shown
	# A rerun keeps the record; another rotation waits for the retirement.
	D --enroll </dev/null && grep -q '^already enrolled; nothing changed$' "$T/out" || fail "$how: rerun: $(cat "$T/out" "$T/err")"
	grep -qx 'retire_token=update' "$R/var/lib/concord-enroll/state" || fail "$how: a rerun dropped the pending retirement"
	D --enroll "${args[@]}" --rotate <<<"$CODE" && fail "$how: rotated again before retiring"
	grep -q 'retire them first .*--retire-old' "$T/err" || fail "$how: second rotate refusal: $(cat "$T/err")"
	[[ -e $T/db/secret.update && -e $T/db/secret.update2 ]] || fail "$how: the refused rotation changed the tokens"
	# --retire-old refuses while the update runs or awaits commit.
	D --retire-old && fail "$how: retired while the update runs"
	grep -q 'nothing retired' "$T/err" || fail "$how: retire refusal: $(cat "$T/err")"
	rm "$T/db/lock-120"; echo '{}' >"$C/node1.journal/update-120.json"
	D --retire-old && fail "$how: retired while an update awaits commit"
	grep -q 'update journal' "$T/err" || fail "$how: the journal is not named: $(cat "$T/err")"
	rm "$C/node1.journal/update-120.json"
	D --retire-old --dry-run || fail "$how: dry retire: $(cat "$T/err")"
	grep -q 'DRY-RUN: pveum user token delete' "$T/out" && [[ -e $T/db/secret.update ]] || fail "$how: dry retire: $(cat "$T/out")"
	D --retire-old || fail "$how: retire once idle: $(cat "$T/err")"
	[[ ! -e $T/db/secret.update && -e $T/db/secret.update2 ]] || fail "$how: the old update token was not retired, or the new one was: $(ls "$T/db")"
	[[ $(cat "$T/agenttoks") == "$new_tok" ]] || fail "$how: the agent does not accept exactly its new token"
	! grep -q '^retire_' "$R/var/lib/concord-enroll/state" || fail "$how: the retirement is still recorded"
	[[ $how == local ]] || grep -qx "server=$S" "$R/var/lib/concord-enroll/state" || fail "$how: retiring dropped the server's record"
	D --retire-old && grep -q 'nothing to retire' "$T/out" || fail "$how: a second --retire-old: $(cat "$T/out" "$T/err")"
	D --enroll "${args[@]}" --rotate <<<"$CODE" || fail "$how: rotate after the retirement: $(cat "$T/err")"
	[[ -e $T/db/secret.update && ! -e $T/db/secret.update2 ]] || fail "$how: an idle rotation did not retire at once"
	no_secret_shown
done
ok "--rotate during an update keeps the old tokens working, with or without --server; --retire-old retires them only once no update runs"

# An update run from elsewhere (a server, or concordctl on another machine)
# leaves nothing on this host after its swap but the old root parked as an
# unusedN volume until commit: that counts as running.
reset
D --enroll --add-guest 120 </dev/null || fail "enroll: $(cat "$T/err")"
printf ',"unused1":"local-lvm:vm-120-disk-1","unused0":"local-lvm:vm-120-disk-0"' >"$T/db/unused-120"
D --enroll --rotate </dev/null || fail "rotate while awaiting commit elsewhere: $(cat "$T/err")"
grep -q 'guest 120 of pool concord-update has the unused volumes unused0, unused1 (the root volume an update parks' "$T/err" || fail "the parked volume is not named: $(cat "$T/err")"
[[ -e $T/db/secret.update && -e $T/db/secret.update2 ]] || fail "retired while an update elsewhere awaits commit: $(ls "$T/db")"
D --retire-old && fail "retired while a parked volume is there"
grep -q 'discard-parked' "$T/err" || fail "retire refusal names no way out: $(cat "$T/err")"
rm "$T/db/unused-120"
D --retire-old || fail "retire once the volume is gone: $(cat "$T/err")"
[[ ! -e $T/db/secret.update && -e $T/db/secret.update2 ]] || fail "not retired once idle: $(ls "$T/db")"
ok "an unusedN volume on a pool guest (an update awaiting commit, run from elsewhere) keeps the old tokens"

# The retirement is the recorded user's: another --for-user is refused, as its
# config and journals are not the ones to check.
reset
D --enroll --add-guest 120 </dev/null || fail "enroll: $(cat "$T/err")"
echo backup >"$T/db/lock-120"
D --enroll --rotate </dev/null || fail "rotate during an update: $(cat "$T/err")"
rm "$T/db/lock-120"
D --retire-old --for-user bob && fail "retired for another user"
grep -q 'made for alice' "$T/err" || fail "--for-user refusal: $(cat "$T/err")"
[[ -e $T/db/secret.update ]] || fail "--for-user bob retired something"
D --retire-old --for-user alice --dry-run || fail "--for-user alice: $(cat "$T/err")"
# A recorded config outside the user's ~/.config/concord cannot be checked:
# refused, never skipped.
cp "$R/var/lib/concord-enroll/state" "$T/state.keep"
sed -i 's|^config=.*|config=/elsewhere/node1.toml|' "$R/var/lib/concord-enroll/state"
D --retire-old && fail "retired without checking the recorded config"
grep -q 'cannot check that it does not use' "$T/err" || fail "unchecked config refusal: $(cat "$T/err")"
cp "$T/state.keep" "$R/var/lib/concord-enroll/state"

# The agent's tokens replaced since (install.sh --rotate-token): the token the
# rotation added is gone, the old one with it. --retire-old says so, retires
# the PVE token and forgets the lines, instead of failing on every run.
new_tok=$(cat "$T/agenttok")
bash "$T/agent" init --rotate-token >/dev/null
! grep -qxF "$new_tok" "$T/agenttoks" || fail "the stub did not rotate"
D --retire-old || fail "retire after the agent was rotated: $(cat "$T/err")"
grep -q 'no longer holds the token this rotation gave it, so its tokens were changed since' "$T/out" || fail "not said: $(cat "$T/out")"
! grep -q -- '--keep-token' "$T/log" || fail "asked the agent to keep a token it does not have"
[[ ! -e $T/db/secret.update && -e $T/db/secret.update2 ]] || fail "the PVE half was not retired: $(ls "$T/db")"
! grep -q '^retire_' "$R/var/lib/concord-enroll/state" || fail "the retirement is still recorded"
D --enroll --rotate </dev/null || fail "rotate after that: $(cat "$T/err")"
ok "--retire-old: refuses another --for-user; an agent rotated since does not block it"

# The pool's storages are sent too: the server allows the storage role there only.
reset
D --enroll "${SV[@]}" <<<"$CODE" || fail "enroll: $(cat "$T/err")"
[[ $(perl -MJSON::PP -e 'open my $f, "<", $ARGV[0]; local $/; print join ",", @{decode_json(<$f>)->{storages}}' "$T/srv-claim.json") == local-lvm,local ]] ||
	fail "storages not sent as a list: $(perl -MJSON::PP -e 'open my $f, "<", $ARGV[0]; local $/; print encode_json(decode_json(<$f>)->{storages})' "$T/srv-claim.json")"
ok "--server: every storage the token is granted on is sent, as a list"

echo "all host-enroll tests passed"
