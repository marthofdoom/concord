#!/usr/bin/env bash
# deploy.sh --update-token and --remove-update-token against stub pveum and
# pvesh: PVE's users, roles, pools and ACLs are files. No Proxmox host, no root.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
export T CONCORD_LOCK_DIR=$T/lock
mkdir -p "$T/bin"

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
case $cmd in
id) echo 0 ;;
uname) echo node1.example ;;
pvesh) case "$2" in
	/storage) echo '[{"storage":"local"},{"storage":"tank"}]' ;;
	/nodes) echo '[{"node":"node1"}]' ;;
	/pools/*) p=${2#/pools/}; [[ -s $D/members-$p ]] && echo '{"members":[{"vmid":100}]}' || echo '{"members":[]}' ;;
	esac ;;
pveum) case "$*" in
	'user list'*) list "$D/users" userid comment ;;
	'user add'*) [[ ! -e $D/users/$3 ]] || exit 1; echo "$5" >"$D/users/$3" ;;
	'user delete'*) rm "$D/users/$3"; rm -f "$D/tok-$3"; grep -v " $3 " "$D/acl" >"$D/acl.n" || true; mv "$D/acl.n" "$D/acl" ;;
	'role list'*) list "$D/roles" roleid privs ;;
	'role add'*) [[ ! -e $D/roles/$3 ]] || exit 1; echo "$5" >"$D/roles/$3" ;;
	'role delete'*) rm "$D/roles/$3" ;;
	'pool list'*) list "$D/pools" poolid comment ;;
	'pool add'*) [[ ! -e $D/pools/$3 ]] || exit 1; echo "$5" >"$D/pools/$3" ;;
	'pool delete'*) [[ ! -s $D/members-$3 ]] || exit 1; rm "$D/pools/$3" ;;
	'acl modify'*) echo "$3 $5 $7" >>"$D/acl" ;;
	'acl list'*) o=; while read -r p u r; do o+=",{\"path\":\"$p\",\"ugid\":\"$u\",\"roleid\":\"$r\",\"type\":\"user\"}"; done <"$D/acl"; echo "[${o#,}]" ;;
	'user permissions'*) if [[ -e $D/wide && $5 == / ]]; then echo '{"/":{"Sys.Audit":1}}'; else printf '{"%s":{}}' "$5"; fi ;;
	'user token add'*) [[ ! -e $D/tok-$4 ]] || exit 1; echo x >"$D/tok-$4"
		echo "{\"full-tokenid\":\"$4!$5\",\"value\":\"00000000-0000-4000-8000-0123456789ab\"}" ;;
	*) exit 1 ;;
	esac ;;
esac
S
chmod +x "$T/bin/stub"
for c in id uname pvesh pveum; do ln -s stub "$T/bin/$c"; done
export PATH="$T/bin:$PATH"

reset() {
	rm -rf "$T/db" "$T/log"; mkdir -p "$T/db/users" "$T/db/roles" "$T/db/pools"; : >"$T/db/acl"
	echo 'Sys.Audit,VM.Audit' >"$T/db/roles/PVEAuditor"
}
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }
D() { "$here/../deploy.sh" "$@"; }
R=pve
U=concord-update@$R
ARGS=(--update-token --pool upd --storage tank --template-storage local)
clean() { # what a failed or removed run must leave: nothing of its own
	[[ ! -e $T/db/users/$U ]] || fail "user left"
	[[ $(ls "$T/db/roles") == PVEAuditor ]] || fail "roles left: $(ls "$T/db/roles")"
	[[ ! -s $T/db/acl ]] || fail "acl left"
}

reset
out=$(D "${ARGS[@]}" --dry-run 2>"$T/err") || fail "dry run: $(cat "$T/err")"
clean; [[ -z $(ls "$T/db/pools") ]] || fail "dry run made a pool"
grep -q 'DRY-RUN: pveum acl modify /pool/upd' <<<"$out$(cat "$T/err")" || fail "dry run shows no grant"
ok "dry run changes nothing"

reset
for bad in "--pool upd --storage tank" "--pool upd --template-storage local" "--storage tank --template-storage local" "--pool upd --storage nope --template-storage local"; do
	# shellcheck disable=SC2086
	if D --update-token $bad >/dev/null 2>&1; then fail "accepted: $bad"; fi
done
clean; ok "refuses missing or unknown pool and storages"

reset
out=$(D "${ARGS[@]}" 2>"$T/err") || fail "create: $(cat "$T/err")"
[[ $out == 00000000-0000-4000-8000-0123456789ab ]] || fail "stdout is not the secret alone: $out"
! grep -q 0123abcd "$T/err" || fail "secret on stderr"
[[ $(cat "$T/db/roles/ConcordUpdate") == Pool.Audit,VM.Allocate,VM.Audit,VM.Backup,VM.Config.Disk,VM.Config.Network,VM.Config.Options,VM.PowerMgmt ]] || fail "pool role privs"
[[ $(cat "$T/db/roles/ConcordUpdateStore") == Datastore.AllocateSpace,Datastore.Audit ]] || fail "store role"
[[ $(cat "$T/db/roles/ConcordUpdateTemplate") == Datastore.AllocateTemplate,Datastore.Audit ]] || fail "template role"
[[ $(cat "$T/db/roles/ConcordUpdateNode") == Sys.AccessNetwork ]] || fail "node role (no Sys.Audit)"
want="/pool/upd $U ConcordUpdate
/storage/tank $U ConcordUpdateStore
/storage/local $U ConcordUpdateTemplate
/nodes/node1 $U ConcordUpdateNode"
[[ $(cat "$T/db/acl") == "$want" ]] || fail "grants: $(cat "$T/db/acl")"
grep -Eq '^concord-deploy update run=[0-9a-f]{16}$' "$T/db/pools/upd" || fail "pool unmarked"
grep -q 'Datastore.Allocate\b[^S]' "$T/db/roles/"* && fail "Datastore.Allocate granted"
ok "token: secret alone on stdout, exact roles, grants only on pool, storages and node"

if D "${ARGS[@]}" >/dev/null 2>&1; then fail "second create accepted"; fi
ok "refuses while the update user exists"

D --remove-update-token >/dev/null 2>"$T/err" || fail "remove: $(cat "$T/err")"
clean; [[ -z $(ls "$T/db/pools") ]] || fail "own empty pool kept"
D --remove-update-token >/dev/null 2>&1 || fail "second remove"
ok "remove takes user, grants, roles and its own empty pool"

for f in "acl modify /nodes" "user token add" "pool add" "role add ConcordUpdateNode"; do
	reset
	if FAIL=$f D "${ARGS[@]}" >/dev/null 2>&1; then fail "succeeded with $f failing"; fi
	clean; [[ -z $(ls "$T/db/pools") ]] || fail "pool left after $f"
done
reset; touch "$T/db/wide"
if D "${ARGS[@]}" >"$T/out" 2>/dev/null; then fail "made a token for a user with rights on /"; fi
[[ ! -s $T/out ]] || fail "printed a secret"
clean; ok "a failed run removes what it created; rights on / refuse"

reset; echo 'theirs' >"$T/db/pools/upd"; echo 100 >"$T/db/members-upd"
FAIL="acl modify /nodes" D "${ARGS[@]}" >/dev/null 2>&1 && fail "should fail"
[[ -e $T/db/pools/upd ]] || fail "operator's pool removed by rollback"
D "${ARGS[@]}" >/dev/null 2>&1 || fail "create on existing pool"
D --remove-update-token >/dev/null 2>&1 || fail "remove"
[[ -e $T/db/pools/upd ]] || fail "operator's pool removed"
clean; ok "an operator's pool is used and kept"

reset; echo 'someone' >"$T/db/users/$U"
if D "${ARGS[@]}" >/dev/null 2>&1; then fail "took over a foreign user"; fi
if D --remove-update-token >/dev/null 2>&1; then fail "removed a foreign user"; fi
[[ -e $T/db/users/$U ]] || fail "foreign user gone"
reset; echo 'VM.Audit' >"$T/db/roles/ConcordUpdate"
if D "${ARGS[@]}" >/dev/null 2>&1; then fail "reused a role with other privileges"; fi
[[ $(cat "$T/db/roles/ConcordUpdate") == VM.Audit ]] || fail "role changed"
[[ ! -e $T/db/users/$U ]] || fail "user made"
ok "foreign user and differing role are refused"

reset; echo 'VM.Allocate,VM.Audit,VM.Backup,VM.Config.Disk,VM.Config.Network,VM.Config.Options,VM.PowerMgmt' >"$T/db/roles/ConcordUpdate"
if D "${ARGS[@]}" >/dev/null 2>&1; then fail "adopted a role it did not make"; fi
[[ ! -e $T/db/users/$U ]] || fail "user made"
D --remove-update-token >/dev/null 2>&1 || fail "remove without a user"
[[ -e $T/db/roles/ConcordUpdate ]] || fail "removed a role this script did not make"
ok "a same-named role with the same privileges is not adopted, nor removed"

reset
if D "${ARGS[@]}" >/dev/full 2>"$T/err"; then fail "succeeded without delivering the secret"; fi
grep -q 'removed again' "$T/err" || fail "no hint: $(cat "$T/err")"
clean; [[ ! -e $T/db/tok-$U ]] || fail "token left"
ok "a secret that cannot be written takes the token back"
