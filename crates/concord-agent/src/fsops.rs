//! The file work: which host paths may be touched, copying a tree with all
//! its metadata, proving the copy, and putting one back.
//!
//! The copy is GNU `cp -dR --preserve=mode,ownership,timestamps,links,xattr`
//! (coreutils 9 on PVE 9). Every PVE host has it, it copies hardlinks as
//! hardlinks within the tree, keeps holes (`--sparse=auto`), copies symlinks
//! as symlinks without following them, carries POSIX ACLs with `mode` and
//! other xattrs with `xattr`, and reflinks where the filesystem can. The
//! attributes are named rather than `-a`'s `--preserve=all`, because `all`
//! does not fail when an xattr cannot be kept. Whatever `cp` does is then
//! checked independently: both trees are walked into a manifest and must be
//! equal, so a silent loss is a refusal, not a corrupt restore point.

use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::hex;

/// Host paths no bind may be or sit under: the agent will not copy from or
/// rename over them, whatever a guest config says.
// Bind sources are root-only in PVE, so this is defence in depth: nothing
// under the system trees, PVE's own state or its default storage is copied
// or replaced.
const FORBIDDEN_TREES: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/boot",
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/var/lib/pve",
    "/var/lib/vz",
    "/var/lib/ceph",
    "/var/log",
];
const FORBIDDEN_EXACT: &[&str] = &[
    "/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/var/lib", "/root", "/home",
    "/tmp", "/srv", "/mnt", "/opt",
];

/// Checks a bind source taken from a guest config and returns it as a path.
/// It must be absolute and already canonical (no `.`, `..`, `//`, or
/// symlink anywhere along it) apart from trailing slashes, a directory
/// itself, outside the system trees and unrelated to the agent's own store.
pub fn check_bind_dir(typed: &str, store: &Path) -> Result<PathBuf, String> {
    // PVE keeps an mp source as typed, and `/srv/conf/` is a common way to
    // type a directory; it is the same bind as `/srv/conf`. Everything else
    // below is checked on the path without them, so `/` stays `/`.
    let src = concord_core::agent::bind_source(typed);
    let p = Path::new(src);
    if !p.is_absolute() {
        return Err(format!("{typed}: not an absolute path"));
    }
    if p.components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || src.contains("//")
        || src.contains("/./")
    {
        return Err(format!("{src}: not a plain path"));
    }
    if FORBIDDEN_EXACT.contains(&src)
        || FORBIDDEN_TREES
            .iter()
            .any(|t| p == Path::new(t) || p.starts_with(t))
        // pve-cluster, pve-firewall, pve-manager, ...: a name prefix, which
        // `Path::starts_with` does not match.
        || src.starts_with("/var/lib/pve")
    {
        return Err(format!("{src}: a system path; the agent does not copy it"));
    }
    let meta = fs::symlink_metadata(p).map_err(|e| format!("{src}: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{src}: a symlink"));
    }
    if !meta.is_dir() {
        return Err(format!("{src}: not a directory"));
    }
    let canon = fs::canonicalize(p).map_err(|e| format!("{src}: {e}"))?;
    // Compared as bytes: `Path` equality would treat `a/./b` as `a/b`.
    if canon.as_os_str() != p.as_os_str() {
        return Err(format!(
            "{src}: reached through a symlink (it resolves to {})",
            canon.display()
        ));
    }
    let store = fs::canonicalize(store).unwrap_or_else(|_| store.to_path_buf());
    if canon.starts_with(&store) || store.starts_with(&canon) {
        return Err(format!("{src}: overlaps the agent's store"));
    }
    Ok(canon)
}

/// One entry of a tree, everything a faithful copy must reproduce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Relative to the tree root, raw bytes as hex (names need not be UTF-8).
    pub path: String,
    /// `d`, `f`, `l`, `c`, `b`, `p` or `s`.
    pub kind: char,
    /// Permission bits including setuid, setgid and sticky.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    /// Regular files only: directory times change as a copy fills them and
    /// symlink times are not reliably settable everywhere.
    pub mtime: Option<(i64, i64)>,
    pub target: Option<String>,
    pub rdev: Option<u64>,
    /// Name and SHA-256 of the value; this includes POSIX ACLs.
    pub xattrs: Vec<(String, String)>,
    pub sha256: Option<String>,
    /// For the second and later names of one inode: the first name's path.
    pub link: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub entries: Vec<Entry>,
}

impl Manifest {
    pub fn bytes(&self) -> u64 {
        self.entries
            .iter()
            .filter(|e| e.kind == 'f' && e.link.is_none())
            .map(|e| e.size)
            .sum()
    }

    pub fn digest(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        hex(&Sha256::digest(json))
    }
}

fn cstr(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::other("NUL in path"))
}

/// Every xattr of `p`, not following a symlink, in name order.
fn xattrs(p: &Path) -> io::Result<Vec<(String, String)>> {
    let c = cstr(p)?;
    // SAFETY: a NULL buffer of size 0 asks only for the needed length.
    let n = unsafe { libc::llistxattr(c.as_ptr(), std::ptr::null_mut(), 0) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOTSUP) => Ok(Vec::new()),
            _ => Err(e),
        };
    }
    let mut names = vec![0u8; n as usize];
    if n > 0 {
        // SAFETY: the buffer holds `names.len()` bytes.
        let m = unsafe { libc::llistxattr(c.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
        if m < 0 {
            return Err(io::Error::last_os_error());
        }
        names.truncate(m as usize);
    }
    let mut out = Vec::new();
    for name in names.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let cn = CString::new(name).map_err(|_| io::Error::other("bad xattr name"))?;
        // SAFETY: as above, length query first.
        let len = unsafe { libc::lgetxattr(c.as_ptr(), cn.as_ptr(), std::ptr::null_mut(), 0) };
        if len < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut v = vec![0u8; len as usize];
        // SAFETY: the buffer holds `v.len()` bytes.
        let got =
            unsafe { libc::lgetxattr(c.as_ptr(), cn.as_ptr(), v.as_mut_ptr().cast(), v.len()) };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        v.truncate(got as usize);
        out.push((
            String::from_utf8_lossy(name).into_owned(),
            hex(&Sha256::digest(&v)),
        ));
    }
    out.sort();
    Ok(out)
}

fn file_sha256(p: &Path) -> io::Result<String> {
    // O_NOFOLLOW: the walker saw a regular file here; never read through a
    // symlink that replaced it.
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

/// Walks `root` without following symlinks. A directory on another
/// filesystem inside the tree is refused: a copy would either cross into it
/// or silently leave it out.
pub fn manifest(root: &Path) -> Result<Manifest, String> {
    let rm = fs::symlink_metadata(root).map_err(|e| format!("{}: {e}", root.display()))?;
    if !rm.is_dir() {
        return Err(format!("{}: not a directory", root.display()));
    }
    let dev = rm.dev();
    let mut entries = Vec::new();
    let mut inodes: HashMap<(u64, u64), String> = HashMap::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let full = root.join(&rel);
        let m = fs::symlink_metadata(&full).map_err(|e| format!("{}: {e}", full.display()))?;
        if m.dev() != dev {
            return Err(format!(
                "{}: another filesystem is mounted inside the bind",
                full.display()
            ));
        }
        let ft = m.file_type();
        let kind = if ft.is_dir() {
            'd'
        } else if ft.is_file() {
            'f'
        } else if ft.is_symlink() {
            'l'
        } else if ft.is_char_device() {
            'c'
        } else if ft.is_block_device() {
            'b'
        } else if ft.is_fifo() {
            'p'
        } else {
            's'
        };
        let path = hex(rel.as_os_str().as_bytes());
        let link = if kind != 'd' && m.nlink() > 1 {
            match inodes.get(&(m.dev(), m.ino())) {
                Some(first) => Some(first.clone()),
                None => {
                    inodes.insert((m.dev(), m.ino()), path.clone());
                    None
                }
            }
        } else {
            None
        };
        let err = |e: io::Error| format!("{}: {e}", full.display());
        entries.push(Entry {
            kind,
            mode: m.mode() & 0o7777,
            uid: m.uid(),
            gid: m.gid(),
            size: if kind == 'f' { m.size() } else { 0 },
            mtime: (kind == 'f').then(|| (m.mtime(), m.mtime_nsec())),
            target: if kind == 'l' {
                Some(hex(fs::read_link(&full)
                    .map_err(err)?
                    .as_os_str()
                    .as_bytes()))
            } else {
                None
            },
            rdev: matches!(kind, 'c' | 'b').then(|| m.rdev()),
            xattrs: xattrs(&full).map_err(err)?,
            sha256: if kind == 'f' && link.is_none() {
                Some(file_sha256(&full).map_err(err)?)
            } else {
                None
            },
            link,
            path,
        });
        if kind == 'd' {
            let mut names: Vec<_> = fs::read_dir(&full)
                .map_err(err)?
                .map(|d| d.map(|d| d.file_name()))
                .collect::<Result<_, _>>()
                .map_err(err)?;
            names.sort();
            for n in names.into_iter().rev() {
                stack.push(rel.join(n));
            }
        }
    }
    Ok(Manifest { entries })
}

/// Copies directory `src` to `dst`, which must not exist, with `cp` as the
/// module comment describes, and returns the manifest both trees share.
pub fn copy_verified(cp: &Path, src: &Path, dst: &Path) -> Result<Manifest, String> {
    let before = manifest(src)?;
    copy_tree(cp, src, dst)?;
    let after = manifest(dst)?;
    if before != after {
        let diff = before
            .entries
            .iter()
            .zip(after.entries.iter())
            .find(|(a, b)| a != b)
            .map(|(a, b)| format!("{a:?} became {b:?}"))
            .unwrap_or_else(|| {
                format!(
                    "{} entries became {}",
                    before.entries.len(),
                    after.entries.len()
                )
            });
        return Err(format!(
            "the copy of {} does not match it: {diff}",
            src.display()
        ));
    }
    Ok(before)
}

pub fn copy_tree(cp: &Path, src: &Path, dst: &Path) -> Result<(), String> {
    if fs::symlink_metadata(dst).is_ok() {
        return Err(format!("{}: already exists", dst.display()));
    }
    let out = Command::new(cp)
        .args([
            "-dR",
            "--preserve=mode,ownership,timestamps,links,xattr",
            "--sparse=auto",
            "--reflink=auto",
            "--no-target-directory",
            "--",
        ])
        .arg(src)
        .arg(dst)
        .output()
        .map_err(|e| format!("{}: {e}", cp.display()))?;
    if !out.status.success() {
        return Err(format!(
            "cp {} failed: {}",
            src.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Swaps two directory entries in one step (`renameat2(RENAME_EXCHANGE)`),
/// so the bind path never stops existing. Called through `syscall` because
/// libc's wrapper is not in every libc the binary may be built against.
pub fn exchange(a: &Path, b: &Path) -> io::Result<()> {
    let (ca, cb) = (cstr(a)?, cstr(b)?);
    // SAFETY: both are valid NUL-terminated paths; AT_FDCWD resolves them
    // as given (both absolute here).
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            ca.as_ptr(),
            libc::AT_FDCWD,
            cb.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Bytes an unprivileged writer could still use on the filesystem of `p`.
/// The agent runs as root, but filling the reserve would starve the host.
pub fn free_bytes(p: &Path) -> io::Result<u64> {
    let c = cstr(p)?;
    // SAFETY: statvfs writes into the zeroed struct it is given.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((s.f_bavail as u64).saturating_mul(s.f_frsize as u64))
}

pub fn same_filesystem(a: &Path, b: &Path) -> io::Result<bool> {
    Ok(fs::symlink_metadata(a)?.dev() == fs::symlink_metadata(b)?.dev())
}

/// A sibling name in the bind's parent: `.<name>.concord-<what>-<id>`.
pub fn sibling(src: &Path, what: &str, id: &str) -> Option<PathBuf> {
    let name: &OsStr = src.file_name()?;
    let mut n = std::ffi::OsString::from(".");
    n.push(name);
    n.push(format!(".concord-{what}-{id}"));
    Some(src.parent()?.join(n))
}

#[cfg(test)]
mod tests;
