#!/usr/bin/env bash
# scripts/check-glibc.sh against a stub objdump; builds and runs nothing.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; fails=$((fails + 1)); }
expect() {
	local name=$1 want=$2 rc
	shift 2
	"$@" >"$T/out" 2>&1
	rc=$?
	if [[ $want == 0 && $rc == 0 ]] || [[ $want == fail && $rc != 0 ]]; then ok "$name"; else bad "$name (rc $rc)"; sed 's/^/    /' "$T/out" >&2; fi
}

# The stub prints what $T/syms holds, in objdump -T's layout.
cat >"$T/objdump" <<'S'
#!/usr/bin/env bash
echo "DYNAMIC SYMBOL TABLE:"
while read -r v; do echo "0000000000000000      DF *UND*  0000000000000000 (GLIBC_$v) sym_$v"; done <"$T/syms"
S
chmod +x "$T/objdump"
export T OBJDUMP=$T/objdump
echo bin >"$T/bin"
S=$here/scripts/check-glibc.sh
syms() { printf '%s\n' "$@" >"$T/syms"; }

syms 2.17 2.34 2.39
expect "below the board's glibc" 0 "$S" "$T/bin"
syms 2.41
expect "exactly the board's glibc" 0 "$S" "$T/bin"
syms 2.17 2.42
expect "newer than the board's glibc" fail "$S" "$T/bin"
# 2.9 sorts after 2.41 as text, and 2.100 before 2.41; only a version sort gets both right.
syms 2.9
expect "2.9 is older than 2.41" 0 "$S" "$T/bin"
syms 2.100
expect "2.100 is newer than 2.41" fail "$S" "$T/bin"
syms 2.30
expect "a lower explicit maximum" fail "$S" "$T/bin" 2.28
expect "no symbols at all" fail env "T=$T" "OBJDUMP=$T/objdump" bash -c ': >"$T/syms"; exec "$0" "$@"' "$S" "$T/bin"
expect "missing binary" fail "$S" "$T/none"
expect "a malformed maximum" fail "$S" "$T/bin" 2.x
expect "an unreadable binary" fail env OBJDUMP=false "$S" "$T/bin"

((fails == 0)) || { echo "$fails failed" >&2; exit 1; }
