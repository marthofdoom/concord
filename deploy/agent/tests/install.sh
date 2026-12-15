#!/usr/bin/env bash
# install.sh against stub commands: the "host" is a directory. Needs no
# Proxmox host and no root.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
export T CONCORD_AGENT_ROOT=$T/root
mkdir -p "$T/bin" "$T/root/etc/pve"
FP=$(printf 'AB:%.0s' {1..31})AB
export FP

cat >"$T/bin/stub" <<'S'
#!/usr/bin/env bash
cmd=${0##*/}
printf '%s %s\n' "$cmd" "$*" >>"$T/log"
case $cmd in
id) echo "${UID_STUB:-0}" ;;
systemd-detect-virt) echo "${VIRT:-none}"; [[ ${VIRT:-none} != none ]] ;;
hostname) echo node1.example ;;
systemctl) case $1 in is-active) [[ -z ${DEAD:-} ]] ;; esac ;;
pct) ;;
esac
S
chmod 755 "$T/bin/stub"
for c in id systemd-detect-virt hostname systemctl pct; do ln -s stub "$T/bin/$c"; done
# The agent binary: `init` makes the token hash once (or on rotation) and
# prints the token only then, as the real one does.
cat >"$T/agent" <<'S'
#!/usr/bin/env bash
printf 'agent %s\n' "$*" >>"$T/log"
h=$CONCORD_AGENT_ROOT/etc/concord-agent/token.sha256
echo "fingerprint $FP"
if [[ ! -e $h || " $* " == *" --rotate-token "* || " $* " == *" --add-token "* ]]; then
	n=$(( $(cat "$T/n" 2>/dev/null || echo 0) + 1 )); echo $n >"$T/n"
	echo hash >"$h"; echo "token tok$n"
fi
S
chmod 755 "$T/agent"
export PATH=$T/bin:$PATH
I=$here/../install.sh

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
run() { : >"$T/log"; "$I" "$@" >"$T/out" 2>"$T/err"; }
R=$T/root

run --dry-run --binary "$T/agent" || fail "dry run: $(cat "$T/err")"
[[ ! -e $R/usr/local/sbin/concord-agent && ! -e $R/etc/concord-agent ]] || fail "dry run changed something"
! grep -q '^systemctl' "$T/log" || fail "dry run called systemctl"
grep -q 'would: install' "$T/out" || fail "dry run said nothing"
ok "dry run changes nothing"

run --binary "$T/agent" --listen 192.0.2.10:8017 || fail "install: $(cat "$T/err")"
[[ -x $R/usr/local/sbin/concord-agent ]] || fail "binary not installed"
[[ -f $R/etc/systemd/system/concord-agent.service ]] || fail "unit not installed"
[[ $(stat -c %a "$R/etc/concord-agent/agent.toml") == 600 ]] || fail "config not 0600"
grep -q '^listen = "192.0.2.10:8017"$' "$R/etc/concord-agent/agent.toml" || fail "listen not written"
grep -q "^fingerprint: $FP$" "$T/out" || fail "no fingerprint"
grep -q '^token (shown once, store it now): tok1$' "$T/out" || fail "no token"
grep -q '^systemctl restart concord-agent.service' "$T/log" || fail "not started"
ok "install writes binary, unit, 0600 config, prints fingerprint and token"

run --binary "$T/agent" || fail "rerun"
! grep -q '^token' "$T/out" || fail "token shown again"
grep -q "^fingerprint: $FP$" "$T/out" || fail "no fingerprint on rerun"
! grep -q 'restart' "$T/log" || fail "rerun restarted with nothing changed"
grep -q '^listen = "192.0.2.10:8017"$' "$R/etc/concord-agent/agent.toml" || fail "rerun rewrote the config"
ok "rerun is idempotent: no token, no restart, config kept"

C=$R/etc/concord-agent/agent.toml
run --binary "$T/agent" --listen 192.0.2.11:8017 --allow 192.0.2.20,192.0.2.11 --dry-run || fail "listen dry run"
grep -q '^listen = "192.0.2.10:8017"$' "$C" && ! grep -q '^allow' "$C" || fail "dry run changed the config"
run --binary "$T/agent" --listen 192.0.2.11:8017 --allow 192.0.2.20,192.0.2.11 || fail "listen change: $(cat "$T/err")"
grep -q '^listen = "192.0.2.11:8017"$' "$C" && grep -q '^allow = \["192.0.2.20", "192.0.2.11"\]$' "$C" || fail "listen and allow not set: $(cat "$C")"
grep -q '^store = ' "$C" && [[ $(grep -c '^listen' "$C") == 1 && $(stat -c %a "$C") == 600 ]] || fail "rewrite lost or doubled lines"
grep -q 'restart' "$T/log" && ! grep -q '^token' "$T/out" || fail "a listen change must restart and keep the token"
run --binary "$T/agent" --listen 192.0.2.11:8017 --allow 192.0.2.20,192.0.2.11 || fail "listen rerun"
! grep -q 'restart' "$T/log" || fail "the same listen and allow restarted"
run --binary "$T/agent" --allow none || fail "allow none"
! grep -q '^allow' "$C" && grep -q '^listen = "192.0.2.11:8017"$' "$C" || fail "--allow none"
for bad in '192.0.2.1"x' 'host1' '192.0.2.1,'; do
	run --binary "$T/agent" --allow "$bad" && fail "--allow $bad accepted"
done
run --binary "$T/agent" --listen 'x" ; y = "' && fail "a quoted --listen accepted"
run --binary "$T/agent" --listen 192.0.2.10:8017 || fail "listen back"
ok "--listen and --allow change an installed agent in place, plain addresses only"

run --binary "$T/agent" --rotate-token || fail "rotate"
grep -q 'tok2$' "$T/out" || fail "rotation did not print a new token"
! grep -q 'restart' "$T/log" || fail "a new token restarted the agent, which reads its hashes again by itself"
run --binary "$T/agent" --add-token || fail "add token"
grep -q 'tok3$' "$T/out" && grep -q -- 'init .*--add-token' "$T/log" && ! grep -q 'restart' "$T/log" || fail "--add-token: $(cat "$T/out" "$T/log")"
run --binary "$T/agent" --add-token --rotate-token && fail "took --add-token with --rotate-token"
ok "--rotate-token and --add-token print a new token once, without a restart"

echo "# v2" >>"$T/agent"
run --binary "$T/agent" || fail "upgrade"
grep -q 'restart' "$T/log" && cmp -s "$T/agent" "$R/usr/local/sbin/concord-agent" || fail "changed binary not replaced and restarted"
ok "a changed binary is replaced and restarted"

UID_STUB=1000 run --binary "$T/agent" && fail "ran as non-root"
grep -q 'run as root' "$T/err" || fail "non-root message"
VIRT=lxc run --binary "$T/agent" && fail "ran in a container"
grep -q 'runs on the PVE host' "$T/err" || fail "container message"
mv "$R/etc/pve" "$R/etc/pve.x"
run --binary "$T/agent" && fail "ran without /etc/pve"
mv "$R/etc/pve.x" "$R/etc/pve"
DEAD=1 run --binary "$T/agent" --rotate-token && fail "a dead service passed"
grep -q 'did not start' "$T/err" || fail "dead service message"
ok "refuses non-root, containers, non-PVE hosts; reports a service that does not start"

mkdir -p "$R/var/lib/concord-agent/snapshots/181/upd-1" "$R/var/lib/concord-agent/migrations"
echo '{}' >"$R/var/lib/concord-agent/migrations/m1.json"
run --remove && fail "removed with snapshots"
grep -q 'holds bind snapshots' "$T/err" || fail "snapshot refusal message"
[[ -x $R/usr/local/sbin/concord-agent ]] || fail "refused remove still removed"
run --remove --dry-run --force || fail "remove dry run"
[[ -e $R/etc/systemd/system/concord-agent.service ]] || fail "remove dry run removed"
run --remove --force || fail "remove: $(cat "$T/err")"
for p in usr/local/sbin/concord-agent etc/systemd/system/concord-agent.service etc/concord-agent var/lib/concord-agent; do
	[[ ! -e $R/$p ]] || fail "$p left behind"
done
grep -q '^systemctl disable --now concord-agent.service' "$T/log" || fail "not disabled"
run --remove || fail "second remove"
ok "--remove refuses over snapshots, honours --force and --dry-run, is idempotent"
run --binary "$T/agent" --store /etc/concord && fail "a system store was accepted"
run --binary "$T/agent" --store /var/lib/pve-cluster/x && fail "a PVE store was accepted"
mkdir -p "$R/srv/data"; echo keep >"$R/srv/data/other"
run --binary "$T/agent" --store /srv/data && fail "a non-empty store was accepted"
grep -q 'not empty' "$T/err" || fail "non-empty store message"
run --binary "$T/agent" --store /srv/data/agent || fail "install with a store: $(cat "$T/err")"
[[ -f $R/srv/data/agent/.concord-agent-store ]] || fail "store not marked"
kept=/srv/app/.conf.concord-replaced-upd-1-1
snap=$R/srv/data/agent/snapshots/181/upd-1
mkdir -p "$snap" "$R$kept"
printf '{"id": "upd-1", "replaced": ["%s"]}' "$kept" >"$snap/meta.json"
echo stray >"$R/srv/data/agent/notes"
run --remove --force || fail "remove with a store: $(cat "$T/err")"
grep -qx "left in place (set aside by a restore; delete it once no guest uses it): $kept" "$T/out" || fail "set-aside copy not reported"
[[ -d $R$kept ]] || fail "set-aside copy removed"
[[ ! -e $R/srv/data/agent/snapshots && -f $R/srv/data/agent/notes && -f $R/srv/data/other ]] || fail "store removal took too much or too little"
grep -q 'holds files the agent did not make' "$T/out" || fail "leftover store not reported"
run --binary "$T/agent" --store /srv/data/agent2 || fail "reinstall: $(cat "$T/err")"
sed -i 's|^store = .*|store = "/srv/data"|' "$R/etc/concord-agent/agent.toml"
run --remove || fail "remove with an edited store: $(cat "$T/err")"
[[ -f $R/srv/data/other ]] || fail "followed an edited store path"
grep -q 'not a store this script made' "$T/out" || fail "edited store not reported"
ok "the store is a marked directory of its own; --remove takes only what it made and lists set-aside copies"

# As a release ships it: one directory with the installer, the binary and
# SHA256SUMS, and no unit file beside it.
rm -rf "$R/usr/local/sbin/concord-agent" "$R/etc/concord-agent" "$R/etc/systemd" "$R/var/lib/concord-agent"
D=$T/rel; mkdir "$D"
cp "$I" "$D/concord-agent-install.sh"; cp "$T/agent" "$D/concord-agent"
(cd "$D" && sha256sum concord-agent concord-agent-install.sh >SHA256SUMS)
I=$D/concord-agent-install.sh
echo "# tampered" >>"$D/concord-agent"
run --binary "$D/concord-agent" && fail "a binary that fails SHA256SUMS was installed"
grep -q 'does not match the concord-agent checksum' "$T/err" || fail "checksum refusal message"
[[ ! -e $R/usr/local/sbin/concord-agent ]] || fail "refused binary installed anyway"
cp "$T/agent" "$D/concord-agent"
run --binary "$D/concord-agent" || fail "release install: $(cat "$T/err")"
grep -q "checked $D/concord-agent against $D/SHA256SUMS" "$T/out" || fail "check not reported"
cmp -s "$T/agent" "$R/usr/local/sbin/concord-agent" || fail "release binary not installed"
[[ -f $R/etc/systemd/system/concord-agent.service ]] || fail "embedded unit not installed"
grep -q '^ExecStart=/usr/local/sbin/concord-agent --config /etc/concord-agent/agent.toml serve$' \
	"$R/etc/systemd/system/concord-agent.service" || fail "unit content"
mv "$D/SHA256SUMS" "$D/sums.x"
run --binary "$D/concord-agent" && fail "a release install without SHA256SUMS passed"
grep -q 'no SHA256SUMS beside this script' "$T/err" || fail "missing sums message"
run --binary "$D/concord-agent" --sums "$D/sums.x" || fail "--sums: $(cat "$T/err")"
ok "a release install checks the binary against SHA256SUMS and ships its own unit"
# A download has no executable bit: installed anyway, as a 0755 copy, but only
# when it matches.
mv "$D/sums.x" "$D/SHA256SUMS"
rm -rf "$R/usr/local/sbin/concord-agent" "$R/etc/concord-agent" "$R/etc/systemd" "$R/var/lib/concord-agent"
chmod 0644 "$D/concord-agent"
echo "# tampered" >>"$D/concord-agent"
run && fail "a non-executable binary that fails SHA256SUMS was installed"
[[ ! -e $R/usr/local/sbin/concord-agent ]] || fail "refused binary installed anyway"
cp "$T/agent" "$D/concord-agent"; chmod 0644 "$D/concord-agent"
run || fail "install of a non-executable download: $(cat "$T/err")"
[[ $(stat -c %a "$R/usr/local/sbin/concord-agent") == 755 ]] || fail "installed copy is not 0755"
[[ $(stat -c %a "$D/concord-agent") == 644 ]] || fail "the download was changed"
ok "a download without the executable bit is checked and installed as a 0755 copy"
echo "all install.sh tests passed"
