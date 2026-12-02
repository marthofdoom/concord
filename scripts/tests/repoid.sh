#!/usr/bin/env bash
# crates/concord-agent/build.rs against scratch git repositories: after a commit, a plain
# `cargo build` must stamp the new commit, whatever form the refs are in, and a build with
# nothing changed must not re-run the build script. Builds a dependency-free stub crate that
# uses the real build.rs, so it needs cargo and git but nothing of the workspace.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
T=$(mktemp -d)
trap 'rm -rf -- "$T"' EXIT
fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; fails=$((fails + 1)); }
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_CEILING_DIRECTORIES=$T
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
unset GIT_DIR GIT_WORK_TREE RUSTFLAGS

# The stub sits two levels down, as concord-agent does, so --git-path answers are relative.
stub() {
	mkdir -p "$1/crates/stub/src"
	cp "$here/crates/concord-agent/build.rs" "$1/crates/stub/build.rs"
	printf '[package]\nname = "stub"\nversion = "0.0.0"\nedition = "2021"\n\n[workspace]\n' >"$1/crates/stub/Cargo.toml"
	echo 'fn main() { print!("{}", env!("CONCORD_REPOID")); }' >"$1/crates/stub/src/main.rs"
}
# Builds the stub in $1 (each repository its own target dir) and prints its stamp.
build() { (cd "$1/crates/stub" && CARGO_TARGET_DIR=$1.target cargo build -q && "$1.target/debug/stub"); }
want() { git -C "$1" rev-parse HEAD | cut -c1-12; }
# Runs the setup, builds, commits and builds again: that build must carry the new commit, and the
# one after it must not re-run build.rs.
check() {
	local name=$1 w=$2 got
	shift 2
	"$@" >/dev/null 2>&1 || { bad "$name: setup"; return; }
	got=$(build "$w") || { bad "$name: first build"; return; }
	[[ $got == "$(want "$w")" ]] || { bad "$name: first stamp $got"; return; }
	git -C "$w" commit -q --allow-empty -m next || { bad "$name: commit"; return; }
	got=$(build "$w") || { bad "$name: rebuild"; return; }
	if [[ $got == "$(want "$w")" ]]; then ok "$name: new commit stamped"; else bad "$name: stale stamp $got, HEAD $(want "$w")"; fi
	# Reading the repository must not count as a change (it may refresh the index).
	git -C "$w" status >/dev/null
	# Captured first: grep -q quitting early would fail the pipeline under pipefail.
	got=$(cd "$w/crates/stub" && CARGO_TARGET_DIR=$w.target cargo build -v 2>&1) || { bad "$name: third build"; return; }
	if grep -q 'Running `.*build-script-build`' <<<"$got"; then
		bad "$name: build script re-ran with nothing changed"
	else
		ok "$name: no re-run with nothing changed"
	fi
}
repo() {
	git init -q "$@"
	stub "${!#}"
	git -C "${!#}" add -A
	git -C "${!#}" commit -q -m first
}

repo -b main "$T/loose"
check "loose ref" "$T/loose" true

repo -b main "$T/packed"
check "packed ref" "$T/packed" git -C "$T/packed" pack-refs --all

repo -b main "$T/detached"
check "detached HEAD" "$T/detached" git -C "$T/detached" checkout -q --detach

repo -b main "$T/main"
git -C "$T/main" worktree add -q -b wt "$T/wt"
check "worktree, packed refs" "$T/wt" git -C "$T/wt" pack-refs --all

if git init -q --ref-format=reftable "$T/probe" 2>/dev/null; then
	repo -b main --ref-format=reftable "$T/rt"
	check "reftable" "$T/rt" true
	# A worktree's HEAD is in its own stack, its branch in the common one.
	git -C "$T/rt" worktree add -q -b rtwt "$T/rtwt"
	check "reftable worktree" "$T/rtwt" true
	git -C "$T/rt" worktree add -q --detach "$T/rtdet"
	check "reftable worktree, detached HEAD" "$T/rtdet" true
else
	echo "skip: this git has no reftable"
fi

# Outside any repository the stamp is empty and the build still succeeds.
stub "$T/nogit"
if got=$(build "$T/nogit"); then
	if [[ -z $got ]]; then ok "no git: empty stamp"; else bad "no git: stamp $got"; fi
else
	bad "no git: build failed"
fi

((fails == 0)) || {
	echo "$fails failed" >&2
	exit 1
}
