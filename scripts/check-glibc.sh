#!/usr/bin/env bash
# Refuses a binary that needs a newer glibc than the board has.
#
#   check-glibc.sh BINARY [MAX]     MAX defaults to 2.41, Debian trixie's (the appliance boards)
#
# A binary links against the glibc of the machine that built it, and then fails on a board
# with an older one at start-up, with "version `GLIBC_2.xx' not found". The highest symbol
# version it imports is the ceiling this checks. OBJDUMP names an objdump that reads the
# binary's architecture (aarch64-linux-gnu-objdump for the arm64 build).
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

bin=${1:-} max=${2:-2.41}
[[ -f $bin ]] || die "usage: check-glibc.sh BINARY [MAX]; no such file: ${bin:-}"
[[ $max =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || die "MAX must be a glibc version like 2.41, not '$max'"

dump=$("${OBJDUMP:-aarch64-linux-gnu-objdump}" -T -- "$bin") || die "cannot read the dynamic symbols of $bin"
# A static or musl binary has none, and the wrong binary must not pass for a good one.
mapfile -t versions < <(grep -o 'GLIBC_[0-9][0-9.]*' <<<"$dump" | sort -uV || true)
((${#versions[@]})) || die "$bin imports no GLIBC_ symbol versions; is it the dynamic glibc build?"
top=${versions[-1]#GLIBC_}
[[ $(printf '%s\n' "$max" "$top" | sort -V | tail -n1) == "$max" ]] ||
	die "$bin needs GLIBC_$top, newer than the board's $max"
echo "ok: $bin needs at most GLIBC_$top (board: $max)"
