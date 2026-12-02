//! Stamps the build's git commit into the binary as `CONCORD_REPOID`, which the appliance's
//! `/v1/version` serves as `repoid`. The same for every target; nothing here depends on one.
//!
//! A build outside a git checkout (a source tarball) or without `git` must still succeed, so every
//! failure below ends in an empty stamp, never in an error.

use std::path::Path;
use std::process::Command;

/// Length of the stamp: long enough to name a commit, short enough to read. Fixed, so it does not
/// grow with the repository the way `git rev-parse --short` does.
const LEN: usize = 12;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8(out.stdout).ok()?.trim().to_string())
}

/// Only a commit id, so that whatever `git` printed is never put in an API answer as it is.
fn stamp(s: &str) -> Option<String> {
    let ok = s.len() >= LEN && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    ok.then(|| s[..LEN].to_string())
}

fn main() {
    // Cargo re-runs this only when a named path changes, so every place where a commit can move
    // what HEAD resolves to is named. HEAD itself: checkouts, and commits on a detached HEAD.
    // `refs/heads`, which cargo scans recursively: a commit writes the branch's loose ref there even
    // when the branch was packed, so naming only that ref's file would miss it. `packed-refs`, which
    // a gc rewrites. A reftable repository's stacks: a worktree's own (its HEAD) and the common one
    // (its branches). `--git-path` gives a worktree's HEAD and stack and the common dir's refs.
    // A named path that does not exist makes cargo re-run this on every build, so only existing
    // ones are named; a later commit also changes one that is. The whole git dir is
    // not named: its index changes on most git commands, which would re-run this needlessly.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut watch: Vec<_> = ["HEAD", "refs/heads", "packed-refs", "reftable"]
        .iter()
        .filter_map(|w| git(&["rev-parse", "--git-path", w]))
        .map(|p| dir.join(p))
        .collect();
    if let Some(c) = git(&["rev-parse", "--git-common-dir"]) {
        watch.push(dir.join(c).join("reftable"));
    }
    let mut seen = Vec::new();
    for p in watch {
        if p.exists() && !seen.contains(&p) {
            println!("cargo:rerun-if-changed={}", p.display());
            seen.push(p);
        }
    }

    let id = git(&["rev-parse", "HEAD"])
        .and_then(|s| stamp(&s))
        .unwrap_or_default();
    println!("cargo:rustc-env=CONCORD_REPOID={id}");
}
