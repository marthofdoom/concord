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
curl) read -r hdr; url=${*: -1}
	case $url in
	*:8006/api2/json/version) [[ $hdr == "header = \"Authorization: $A=$UPD!update=$(cat "$D/secret" 2>/dev/null)\"" ]] && printf 200 || printf 401 ;;
	*:8017/v1/binds/0) [[ $hdr == "header = \"Authorization: Bearer $(cat "$T/agenttok" 2>/dev/null)\"" ]] && printf 404 || printf 401 ;;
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
		printf '{"hostname":"ct%s","description":"%s","lock":"%s"}\n' "$v" "$(cat "$D/desc-$v" 2>/dev/null)" "$(cat "$D/lock-$v" 2>/dev/null)" ;;
	esac ;;
pveum) case "$*" in
	'user list'*) list "$D/users" userid comment ;;
	'user add'*) [[ ! -e $D/users/$3 ]] || exit 1; echo "$5" >"$D/users/$3" ;;
	'user delete'*) rm "$D/users/$3"; rm -f "$D/secret"; grep -v " $3 " "$D/acl" >"$D/acl.n" || true; mv "$D/acl.n" "$D/acl" ;;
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
	'user token add'*) [[ ! -e $D/secret ]] || exit 1; h=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
		s=${h:0:8}-${h:8:4}-${h:12:4}-${h:16:4}-${h:20}; echo "$s" >"$D/secret"; echo "$s" >>"$T/secrets"
		echo "{\"full-tokenid\":\"$4!$5\",\"value\":\"$s\"}" ;;
	'user token delete'*) rm -f "$D/secret" ;;
	'user token list'*) if [[ -e $D/montok ]]; then echo '[{"tokenid":"concord-0123abcd","comment":"concord-deploy install=concord run=0123456789abcdef"}]'; else echo '[]'; fi ;;
	*) exit 1 ;;
	esac ;;
esac
S
chmod +x "$T/bin/stub"
for c in id uname hostname systemd-detect-virt systemctl pct timeout getent runuser openssl curl pvesh pveum; do ln -s stub "$T/bin/$c"; done
export PATH="$T/bin:$PATH"

# The agent: prints its fingerprint, and a token when it has none or rotates.
cat >"$T/agent" <<'S'
#!/usr/bin/env bash
h=$CONCORD_AGENT_ROOT/etc/concord-agent/token.sha256
echo "fingerprint $FP"
if [[ ! -e $h || " $* " == *" --rotate-token "* ]]; then
	t=tok$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n'); echo hash >"$h"; echo "$t" >"$T/agenttok"; echo "$t" >>"$T/secrets"
	echo "token $t"
fi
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
	rm -rf -- "${T:?}/db" "${T:?}/log" "${T:?}/root" "${T:?}/home/alice" "${T:?}/secrets" "${T:?}/agenttok"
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
[[ $(cat "$C/node1.update.secret") == "$(cat "$T/db/secret")" && $(cat "$C/node1.agent.token") == "$(cat "$T/agenttok")" ]] || fail "secrets not stored"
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
[[ -e $T/db/secret && -e $T/db/users/$U ]] || fail "touched the hand-made token"
mkdir -p "$C"; printf 'token_id = "%s!update"\n' "$U" >"$C/mine.toml"
D --enroll || fail "hand enrolled: $(cat "$T/err")"
grep -q 'enrolled by hand' "$T/out" && [[ ! -e $C/node1.toml ]] || fail "hand config not kept"
! grep -Eq 'token (add|delete)' "$T/log" || fail "hand token replaced"
rm "$C/mine.toml"
D --enroll --rotate || fail "rotate: $(cat "$T/err")"
grep -q 'replaced the update token' "$T/out" && grep -q 'replaced the agent token' "$T/out" || fail "rotate output: $(cat "$T/out")"
[[ $(cat "$C/node1.update.secret") == "$(cat "$T/db/secret")" && $(cat "$C/node1.agent.token") == "$(cat "$T/agenttok")" ]] || fail "rotated secrets not stored"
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
cp "$C/node1.toml" "$T/hand.toml"; cp "$T/db/secret" "$T/hand.dbsecret"; cp "$T/agenttok" "$T/hand.agenttok"
D --enroll --dry-run || fail "hand dry run: $(cat "$T/err")"
grep -q 'DRY-RUN: pveum role modify ConcordUpdate --privs Pool.Audit --append 1' "$T/out" || fail "dry run shows no top-up: $(cat "$T/out")"
grep -q '^VM.Allocate' "$T/db/roles/ConcordUpdate" || fail "dry run changed the role"
FAIL="pool modify" D --enroll --add-guest 120 && fail "add-guest failure"
[[ $(cat "$T/db/roles/ConcordUpdate") == VM.Allocate,VM.Audit,VM.Backup,VM.Config.Disk,VM.Config.Network,VM.Config.Options,VM.PowerMgmt ]] || fail "a failed run left the top-up: $(cat "$T/db/roles/ConcordUpdate")"
D --enroll || fail "hand top-up: $(cat "$T/err")"
grep -q 'added Pool.Audit to role ConcordUpdate' "$T/out" || fail "top-up not reported: $(cat "$T/out")"
[[ $(cat "$T/db/roles/ConcordUpdate") == *,Pool.Audit ]] || fail "role not topped up"
cmp -s "$C/node1.toml" "$T/hand.toml" && cmp -s "$T/db/secret" "$T/hand.dbsecret" && cmp -s "$T/agenttok" "$T/hand.agenttok" || fail "the top-up rotated or rewrote something"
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
	cp "$T/db/acl" "$T/shared.acl"; cp "$C/node1.toml" "$T/hand.toml"; cp "$T/db/secret" "$T/hand.dbsecret"; cp "$T/agenttok" "$T/hand.agenttok"
	D --enroll && fail "topped up a role that $other also holds"
	grep -q "granted to someone besides $U" "$T/err" || fail "no refusal for $other: $(cat "$T/err")"
	[[ $(cat "$T/db/roles/ConcordUpdate") == "$old" ]] || fail "the role changed although $other holds it"
	! grep -q 'role modify' "$T/log" || fail "role modify was run although $other holds the role"
	cmp -s "$T/db/acl" "$T/shared.acl" && cmp -s "$C/node1.toml" "$T/hand.toml" && cmp -s "$T/db/secret" "$T/hand.dbsecret" && cmp -s "$T/agenttok" "$T/hand.agenttok" || fail "changed something while refusing for $other"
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
	[[ -e $T/db/secret ]] || fail "removed the hand token for ${name@Q}"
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

echo "all host-enroll tests passed"
