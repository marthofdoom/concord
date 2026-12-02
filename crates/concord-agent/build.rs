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
    // HEAD changes on checkout; the branch's ref changes on commit. A path that does not exist
    // would make cargo re-run this on every build, so only existing ones are named.
    let mut watch = vec!["HEAD".to_string()];
    if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"]) {
        watch.push(r);
    }
    for w in watch {
        if let Some(p) = git(&["rev-parse", "--git-path", &w]) {
            let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(p);
            if p.exists() {
                println!("cargo:rerun-if-changed={}", p.display());
            }
        }
    }

    let id = git(&["rev-parse", "HEAD"])
        .and_then(|s| stamp(&s))
        .unwrap_or_default();
    println!("cargo:rustc-env=CONCORD_REPOID={id}");
}
