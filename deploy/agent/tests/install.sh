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
if [[ ! -e $h || " $* " == *" --rotate-token "* ]]; then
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

run --binary "$T/agent" --rotate-token || fail "rotate"
grep -q 'tok2$' "$T/out" && grep -q 'restart' "$T/log" || fail "rotation did not print a new token and restart"
ok "--rotate-token prints a new token once and restarts"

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

mkdir -p "$R/var/lib/concord-agent/snapshots/181/upd-1"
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
echo "all install.sh tests passed"
