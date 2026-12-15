//! The file work: which host paths may be touched, copying a tree with all
//! its metadata, proving the copy, and putting one back.
//!
//! The copy is GNU `cp -dR --preserve=mode,ownership,timestamps,links`
//! (coreutils 9 on PVE 9). Every PVE host has it, it copies hardlinks as
//! hardlinks within the tree, keeps holes (`--sparse=auto`), copies symlinks
//! as symlinks without following them, carries POSIX ACLs with `mode`, and
//! reflinks where the filesystem can. The attributes are named rather than
//! `-a`'s `--preserve=all`, because `all` does not fail when one cannot be
//! kept. The other xattrs are copied by the agent itself, because `cp
//! --preserve=xattr` also copies ones a filesystem only reports (see
//! `synthesized`), and fails on a target that has no such namespace. The
//! agent also creates the directories itself, before `cp` fills them, so a
//! bcachefs option set on a directory is there before anything inherits
//! from it. What the copy did is then checked independently: both trees are
//! walked into a manifest and must be equal, and on bcachefs every entry must
//! carry the options its directory passes down, so a silent loss is a
//! refusal, not a corrupt restore point.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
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

/// The path-shape rules every bind source passes before it is touched:
/// absolute, plain and outside the system trees. Returns the source without
/// trailing slashes.
pub fn vet_source(typed: &str) -> Result<&str, String> {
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
    Ok(src)
}

/// Checks a bind source taken from a guest config and returns it as a path.
/// It must be absolute and already canonical (no `.`, `..`, `//`, or
/// symlink anywhere along it) apart from trailing slashes, a directory
/// itself, outside the system trees and unrelated to the agent's own store.
pub fn check_bind_dir(typed: &str, store: &Path) -> Result<PathBuf, String> {
    let src = vet_source(typed)?;
    let p = Path::new(src);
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

/// A filesystem's name from its `statfs` magic, as `stat -f` prints it for
/// the ones a bind source is likely on; anything else as `0x` and the magic.
fn fs_name(magic: i64) -> String {
    match magic as u32 {
        0xEF53 => "ext4",
        0x5846_5342 => "xfs",
        0x9123_683E => "btrfs",
        0x2FC1_2FC1 => "zfs",
        0xCA45_1A4E => "bcachefs",
        0x6969 => "nfs",
        0x0102_1994 => "tmpfs",
        0x794c_7630 => "overlayfs",
        0x6573_5546 => "fuse",
        0xFF53_4D42 => "cifs",
        0xFE53_4D42 => "smb2",
        0xF2F5_2010 => "f2fs",
        0x5346_544E => "ntfs",
        0x00C3_6400 => "ceph",
        m => return format!("{m:#x}"),
    }
    .to_string()
}

/// The filesystem `p` is on. `ext4` covers ext2 and ext3 too: the kernel
/// reports one magic for all three.
pub fn fs_type(p: &Path) -> Result<String, String> {
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes())
        .map_err(|_| format!("{}: not a usable path", p.display()))?;
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a NUL-terminated path and `st` a valid statfs buffer.
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return Err(format!(
            "{}: {}",
            p.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(fs_name(st.f_type as i64))
}

/// A mount point of `/proc/self/mountinfo` as the path it is: the kernel
/// writes space, tab, newline and backslash as `\NNN` (octal).
fn unescape_mount(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let oct = (b[i] == b'\\' && i + 4 <= b.len())
            .then(|| std::str::from_utf8(&b[i + 1..i + 4]).ok())
            .flatten()
            .and_then(|d| u8::from_str_radix(d, 8).ok());
        match oct {
            Some(c) => {
                out.push(c);
                i += 4;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    out
}

/// The type of the filesystem mounted where `p` is, as `mountinfo` (the text
/// of `/proc/self/mountinfo`) names it: `nfs4`, `cifs`, `fuse.sshfs`. That is
/// the mount with the longest mount point `p` is under, and of several on
/// one mount point the last, which is the one on top. `p` must be absolute
/// and canonical. `None` when no line covers it.
pub fn mount_type(mountinfo: &str, p: &Path) -> Option<String> {
    let mut best: Option<(usize, &str)> = None;
    for line in mountinfo.lines() {
        // `ID PARENT MAJ:MIN ROOT MOUNTPOINT OPTS [TAGS...] - FSTYPE SOURCE SUPER`
        let Some((head, tail)) = line.split_once(" - ") else {
            continue;
        };
        let (Some(at), Some(fstype)) = (head.split(' ').nth(4), tail.split(' ').next()) else {
            continue;
        };
        let at = unescape_mount(at);
        if p.starts_with(Path::new(OsStr::from_bytes(&at)))
            && best.is_none_or(|(len, _)| at.len() >= len)
        {
            best = Some((at.len(), fstype));
        }
    }
    best.map(|(_, t)| t.to_string())
}

/// The filesystem types whose data is not this host's own: what is mounted
/// from a file server, with the name `statfs` must give for the same place
/// (see `fs_name`). FUSE has one magic for every filesystem built on it, so
/// only the ones that are network clients are named; `fuse.lxcfs`, a local
/// `fuse.mergerfs` and Proxmox's own `/etc/pve` (plain `fuse`) are not.
const NETWORK_FS: &[(&str, &[&str])] = &[
    ("nfs", &["nfs"]),
    ("nfs4", &["nfs"]),
    ("cifs", &["cifs", "smb2"]),
    ("smb3", &["cifs", "smb2"]),
    ("ceph", &["ceph"]),
    ("fuse.sshfs", &["fuse"]),
    ("fuse.glusterfs", &["fuse"]),
    ("fuse.ceph-fuse", &["fuse"]),
    ("fuse.rclone", &["fuse"]),
    ("fuse.s3fs", &["fuse"]),
];

/// Whether a directory whose mount is of type `mounted` (from `mount_type`)
/// and whose `statfs` type is `statfs` (from `fs_type`) is on a network
/// filesystem. Both must say so: the mount table is matched by path, and a
/// mount hidden under a later one would otherwise answer for the wrong
/// filesystem.
pub fn is_network_fs(mounted: &str, statfs: &str) -> bool {
    NETWORK_FS
        .iter()
        .any(|(m, s)| *m == mounted && s.contains(&statfs))
}

/// The network filesystem `dir` is on, or why it is not on one. `dir` must
/// be absolute and canonical.
pub fn network_fs_of(dir: &Path) -> Result<String, String> {
    // An automount is mounted by the first look inside it; before that the
    // directory is on `autofs`.
    drop(fs::read_dir(dir));
    let info = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("/proc/self/mountinfo: {e}"))?;
    let mounted =
        mount_type(&info, dir).ok_or_else(|| format!("{}: no mount covers it", dir.display()))?;
    let statfs = fs_type(dir)?;
    if is_network_fs(&mounted, &statfs) {
        Ok(mounted)
    } else {
        Err(format!(
            "{}: on a local filesystem ({mounted})",
            dir.display()
        ))
    }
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
    /// bcachefs only: the value of every inode option in effect (the
    /// `bcachefs_effective.*` xattrs, by option name). Not part of what a
    /// copy must equal (see `synthesized`); kept so a restore can tell
    /// whether the options its new parent passes down weaken what the
    /// snapshot's source had.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effective: Vec<(String, String)>,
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

    /// How `copy` differs from this tree, synthesized xattrs aside on
    /// either side: a manifest stored by 0.2.x may still list them, and
    /// must still verify. `None` when it is a faithful copy.
    pub fn difference(&self, copy: &Manifest) -> Option<String> {
        fn stored(e: &Entry) -> Entry {
            let mut e = e.clone();
            e.xattrs.retain(|(n, _)| !synthesized(n.as_bytes()));
            e.effective.clear();
            e
        }
        let diff = self
            .entries
            .iter()
            .zip(&copy.entries)
            .map(|(a, b)| (stored(a), stored(b)))
            .find(|(a, b)| a != b);
        match diff {
            Some((a, b)) => Some(format!("{a:?} became {b:?}")),
            None if self.entries.len() != copy.entries.len() => Some(format!(
                "{} entries became {}",
                self.entries.len(),
                copy.entries.len()
            )),
            None => None,
        }
    }

    pub fn digest(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        hex(&Sha256::digest(json))
    }
}

fn cstr(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::other("NUL in path"))
}

/// Xattr names a filesystem reports for an entry without storing them on
/// it, so no copy can carry them and a restored tree may gain or lose them
/// by where it is created. They are left out of copies and manifests.
//
// bcachefs (checked against its 1.39.7 source, fs/xattr.c and fs/inode.c):
// `bcachefs_effective.<opt>` is listed for every inode option whose value is
// non-zero, and a new inode copies every option value from its parent
// (`bch2_inode_init_late`), so anything created under a directory with
// options gains them; setting one is a no-op ("xattrs in the
// bcachefs_effective namespace are inherited"). `bcachefs.<opt>` is listed
// only when the option's bit in `bi_fields_set` is on, which only an
// explicit set turns on (the xattr, casefold or project-id calls); creation
// and rename (`bch2_reinherit_attrs`) copy values, never that bit. So
// `bcachefs.` is per-inode state a copy must keep, and it stays compared: a
// tree that has it can only be copied to bcachefs, and anywhere else the
// copy fails loudly. 1.39.7 has no `bcachefs_reflink.` handler.
//
// Inherited but stored, so still compared: POSIX ACLs from a parent's
// default ACL are real permissions, and `copy_xattrs` removes those the
// source lacks. `security.selinux`, applied on create where SELinux runs,
// is a real label too; PVE hosts do not set it.
fn synthesized(name: &[u8]) -> bool {
    name.starts_with(EFFECTIVE)
}

const EFFECTIVE: &[u8] = b"bcachefs_effective.";
const EXPLICIT: &str = "bcachefs.";

/// Names the xattr pass of `copy_tree` leaves alone: what libattr's shipped
/// `/etc/xattr.conf` lists, which `cp --preserve=xattr` skipped too. The
/// ACLs among them travel with `--preserve=mode`; the rest are never copied,
/// so a tree that has them fails its manifest check, as it did before.
fn left_to_cp(name: &[u8]) -> bool {
    const EXACT: &[&[u8]] = &[
        b"system.nfs4_acl",
        b"system.nfs4acl",
        b"system.posix_acl_access",
        b"system.posix_acl_default",
        b"trusted.SGI_ACL_DEFAULT",
        b"trusted.SGI_ACL_FILE",
        b"trusted.SGI_CAP_FILE",
        b"trusted.SGI_MAC_FILE",
        b"security.evm",
    ];
    const PREFIX: &[&[u8]] = &[b"trusted.SGI_DMI_", b"xfsroot.", b"user.Beagle.", b"afs."];
    EXACT.contains(&name) || PREFIX.iter().any(|p| name.starts_with(p))
}

/// The xattr names of `c`, not following a symlink, unsorted.
fn xattr_names(c: &CString) -> io::Result<Vec<Vec<u8>>> {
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
    Ok(names
        .split(|b| *b == 0)
        .filter(|n| !n.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

fn xattr_value(c: &CString, name: &[u8]) -> io::Result<Vec<u8>> {
    let cn = CString::new(name).map_err(|_| io::Error::other("bad xattr name"))?;
    // SAFETY: as above, length query first.
    let len = unsafe { libc::lgetxattr(c.as_ptr(), cn.as_ptr(), std::ptr::null_mut(), 0) };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut v = vec![0u8; len as usize];
    // SAFETY: the buffer holds `v.len()` bytes.
    let got = unsafe { libc::lgetxattr(c.as_ptr(), cn.as_ptr(), v.as_mut_ptr().cast(), v.len()) };
    if got < 0 {
        return Err(io::Error::last_os_error());
    }
    v.truncate(got as usize);
    Ok(v)
}

/// Names with a value (or its hash), as `Entry` keeps them.
pub type Pairs = Vec<(String, String)>;

/// Reads an entry's stored xattrs and bcachefs options in effect, as
/// `xattrs` does; tests substitute one.
pub type XattrReader = fn(&Path) -> io::Result<(Pairs, Pairs)>;

/// Every stored xattr of `p`, not following a symlink, in name order, and
/// its bcachefs options in effect (see `Entry::effective`).
pub fn xattrs(p: &Path) -> io::Result<(Pairs, Pairs)> {
    let c = cstr(p)?;
    let (mut out, mut effective) = (Vec::new(), Vec::new());
    for name in xattr_names(&c)? {
        let v = xattr_value(&c, &name)?;
        match name.strip_prefix(EFFECTIVE) {
            Some(opt) => effective.push((
                String::from_utf8_lossy(opt).into_owned(),
                String::from_utf8_lossy(&v).into_owned(),
            )),
            None => out.push((
                String::from_utf8_lossy(&name).into_owned(),
                hex(&Sha256::digest(&v)),
            )),
        }
    }
    out.sort();
    effective.sort();
    Ok((out, effective))
}

/// Why a tree whose entry has the stored xattr `name` cannot be copied.
//
// bcachefs takes these two options only on an empty directory
// (`bch2_inode_set_casefold`, and `inode_opt_set_fn` for inodes_32bit,
// both through `bch2_empty_dir_trans`), and setting either can turn on an
// incompatible feature of the filesystem the copy lands on. The agent
// refuses the tree up front rather than fail halfway or change a store's
// filesystem.
fn not_copyable(name: &[u8]) -> Option<&'static str> {
    match name {
        b"bcachefs.casefold" | b"bcachefs.inodes_32bit" => Some(
            "it has the bcachefs option set on it, which bcachefs accepts only on an \
             empty directory and which can turn on an incompatible filesystem feature; \
             the agent does not copy such a tree",
        ),
        _ => None,
    }
}

/// Gives every entry of `dst` the stored xattrs of the same entry of `src`:
/// it sets those `cp` does not, and removes any the new entry got that the
/// source lacks. Anything it cannot set or remove is an error, since the
/// copy would not be faithful.
//
// The removal is for inheritance: an entry created under a directory with
// a default ACL gets that ACL, and `cp --preserve=mode` does not take it
// away when the source has none.
fn copy_xattrs(src: &Path, dst: &Path) -> Result<(), String> {
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let (from, to) = (src.join(&rel), dst.join(&rel));
        let err = |p: &Path, e: io::Error| format!("{}: {e}", p.display());
        let cf = cstr(&from).map_err(|e| err(&from, e))?;
        let ct = cstr(&to).map_err(|e| err(&to, e))?;
        let want = xattr_names(&cf).map_err(|e| err(&from, e))?;
        let have = xattr_names(&ct).map_err(|e| err(&to, e))?;
        for name in have.iter().filter(|n| !synthesized(n) && !want.contains(n)) {
            let cn = xattr_cname(&to, name)?;
            // SAFETY: valid NUL-terminated path and name.
            if unsafe { libc::lremovexattr(ct.as_ptr(), cn.as_ptr()) } != 0 {
                return Err(xattr_err(&to, name, "removed"));
            }
        }
        for name in want.iter().filter(|n| !synthesized(n) && !left_to_cp(n)) {
            if let Some(why) = not_copyable(name) {
                return Err(format!(
                    "{}: {}: {why}",
                    from.display(),
                    String::from_utf8_lossy(name)
                ));
            }
            let v = xattr_value(&cf, name).map_err(|e| err(&from, e))?;
            // A directory's bcachefs options were set by `make_dirs`; setting
            // one again would only queue another reconcile scan.
            if xattr_value(&ct, name).is_ok_and(|have| have == v) {
                continue;
            }
            let cn = xattr_cname(&from, name)?;
            // SAFETY: valid NUL-terminated path and name, and a value buffer
            // of `v.len()` bytes.
            let r =
                unsafe { libc::lsetxattr(ct.as_ptr(), cn.as_ptr(), v.as_ptr().cast(), v.len(), 0) };
            if r != 0 {
                return Err(xattr_err(&to, name, "kept"));
            }
        }
        if fs::symlink_metadata(&from)
            .map_err(|e| err(&from, e))?
            .is_dir()
        {
            for d in fs::read_dir(&from).map_err(|e| err(&from, e))? {
                stack.push(rel.join(d.map_err(|e| err(&from, e))?.file_name()));
            }
        }
    }
    Ok(())
}

/// Creates every directory of `src` under `dst` (which becomes the copy of
/// `src`), top down, each with the bcachefs options set on its source, so
/// that everything created in it afterwards inherits them.
//
// bcachefs gives a new inode its parent's option values when it is created
// (`bch2_inode_init_late`), and an option set on a directory later reaches
// only that directory (`inode_opt_set_fn`); only rename reinherits. Were
// `cp` to create the tree and the options be set afterwards, everything
// below a directory with its own `data_replicas` or `compression` would keep
// the values of wherever the copy was made. Removing the option from each
// descendant would reinherit it too, but only after `cp` had written the
// data with the wrong ones, leaving it to a background reconcile to fix.
fn make_dirs(src: &Path, dst: &Path) -> Result<(), String> {
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let (from, to) = (src.join(&rel), dst.join(&rel));
        let err = |p: &Path, e: io::Error| format!("{}: {e}", p.display());
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&to)
            .map_err(|e| err(&to, e))?;
        let cf = cstr(&from).map_err(|e| err(&from, e))?;
        let ct = cstr(&to).map_err(|e| err(&to, e))?;
        for name in xattr_names(&cf).map_err(|e| err(&from, e))? {
            if !name.starts_with(EXPLICIT.as_bytes()) {
                continue;
            }
            if let Some(why) = not_copyable(&name) {
                return Err(format!(
                    "{}: {}: {why}",
                    from.display(),
                    String::from_utf8_lossy(&name)
                ));
            }
            let v = xattr_value(&cf, &name).map_err(|e| err(&from, e))?;
            let cn = xattr_cname(&from, &name)?;
            // SAFETY: valid NUL-terminated path and name, and a value buffer
            // of `v.len()` bytes.
            let r =
                unsafe { libc::lsetxattr(ct.as_ptr(), cn.as_ptr(), v.as_ptr().cast(), v.len(), 0) };
            if r != 0 {
                return Err(xattr_err(&to, &name, "kept"));
            }
        }
        for d in fs::read_dir(&from).map_err(|e| err(&from, e))? {
            let d = d.map_err(|e| err(&from, e))?;
            if d.file_type().map_err(|e| err(&from, e))?.is_dir() {
                stack.push(rel.join(d.file_name()));
            }
        }
    }
    Ok(())
}

/// The bcachefs options in effect on `p` (an empty list off bcachefs).
fn effective_of(p: &Path) -> Result<Pairs, String> {
    xattrs(p)
        .map(|(_, e)| e)
        .map_err(|e| format!("{}: {e}", p.display()))
}

fn opt<'a>(list: &'a [(String, String)], name: &str) -> Option<&'a str> {
    list.iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn shown(v: Option<&str>) -> String {
    v.map_or_else(|| "the filesystem default".into(), |v| format!("{v:?}"))
}

/// Checks that every entry of the tree at `root`, walked into `m`, has the
/// bcachefs options its directory passes down, except those set on the
/// entry itself; the top of the tree gets them from the directory it was
/// created in. Nothing to check off bcachefs, where no entry lists any.
//
// This is what the effective values can be checked against. They cannot be
// compared with the source's: an entry keeps the values it was created
// with, so a source directory that got an option after its contents did
// differs from any fresh copy of it, and a restore made under a parent
// whose options changed since differs at its top. A hardlinked file got its
// values under whichever of its directories it was first created in, so it
// is left out.
pub fn check_inherited(root: &Path, m: &Manifest) -> Result<(), String> {
    let above = match root.parent() {
        Some(p) => effective_of(p)?,
        None => Vec::new(),
    };
    let index: HashMap<&str, usize> = m
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.path.as_str(), i))
        .collect();
    let linked: HashSet<&str> = m.entries.iter().filter_map(|e| e.link.as_deref()).collect();
    for e in &m.entries {
        if e.link.is_some() || linked.contains(e.path.as_str()) {
            continue;
        }
        let rel = unhex(&e.path).ok_or_else(|| format!("bad manifest path {}", e.path))?;
        let rel = Path::new(OsStr::from_bytes(&rel));
        let from: &[(String, String)] = match rel.parent() {
            None => &above,
            Some(p) => {
                let i = index
                    .get(hex(p.as_os_str().as_bytes()).as_str())
                    .ok_or_else(|| {
                        format!("{}: its directory is not in the manifest", rel.display())
                    })?;
                &m.entries[*i].effective
            }
        };
        let names: BTreeSet<&str> = e
            .effective
            .iter()
            .chain(from)
            .map(|(n, _)| n.as_str())
            .collect();
        for name in names {
            let own = format!("{EXPLICIT}{name}");
            if e.xattrs.iter().any(|(n, _)| *n == own) {
                continue;
            }
            let (got, want) = (opt(&e.effective, name), opt(from, name));
            if got != want {
                return Err(format!(
                    "{}: bcachefs {name} is {}, but its directory passes down {}",
                    root.join(rel).display(),
                    shown(got),
                    shown(want)
                ));
            }
        }
    }
    Ok(())
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// bcachefs options that decide how many copies of the data exist and
/// whether damage is detected: a restore may not lower them.
const DURABILITY: &[&str] = &["data_replicas", "data_checksum", "erasure_code", "nocow"];

/// The value of the filesystem-wide bcachefs option `name` on the
/// filesystem `dir` is on: what an inode that does not list the option uses.
//
// bcachefs (1.39.7, fs/inode_opts.h `inode_opt_get`) stores inode options
// with a +1 bias, 0 meaning unset, and an unset one follows the
// filesystem's option (`c->opts`) live; `bcachefs_effective.*` lists only
// the set ones. The filesystem's options are in sysfs under the name
// `FS_IOC_GETFSSYSFSPATH` returns (`super_set_sysfs_name_uuid` for a
// multi-device filesystem, the device name otherwise), choices printed as
// `none [crc32c] crc64 xxhash` with the current one bracketed.
pub fn fs_option(dir: &Path, name: &str) -> Result<String, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    #[repr(C)]
    struct FsSysfsPath {
        len: u8,
        name: [u8; 128],
    }
    // _IOR(0x15, 1, struct fs_sysfs_path), linux/fs.h.
    const FS_IOC_GETFSSYSFSPATH: u64 = (2 << 30) | (129 << 16) | (0x15 << 8) | 1;
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut out = FsSysfsPath {
        len: 0,
        name: [0; 128],
    };
    // SAFETY: the kernel writes at most size_of::<FsSysfsPath>() bytes, the
    // size encoded in the request.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_GETFSSYSFSPATH as _, &mut out) };
    if r != 0 {
        return Err(format!(
            "{}: its filesystem's sysfs name cannot be read: {}",
            dir.display(),
            io::Error::last_os_error()
        ));
    }
    let rel = &out.name[..usize::from(out.len).min(out.name.len())];
    // `bcachefs/<name>`, one plain component after the filesystem's.
    let plain = rel
        .strip_prefix(b"bcachefs/")
        .is_some_and(|n| !n.is_empty() && !n.contains(&b'/') && n != b"." && n != b"..");
    if !plain {
        return Err(format!(
            "{}: not on bcachefs (sysfs name {:?})",
            dir.display(),
            String::from_utf8_lossy(rel)
        ));
    }
    let p = Path::new("/sys/fs")
        .join(OsStr::from_bytes(rel))
        .join("options")
        .join(name);
    let text = fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(current_choice(&text))
}

/// The value in a sysfs option file: the bracketed choice of a list, or the
/// whole value.
fn current_choice(text: &str) -> String {
    text.split_whitespace()
        .find_map(|w| w.strip_prefix('[').and_then(|w| w.strip_suffix(']')))
        .unwrap_or(text.trim())
        .to_string()
}

/// Every value a durability option can print as, to read back a 0.2.x
/// manifest that recorded only the SHA-256 of each effective value.
fn durability_values(name: &str) -> Vec<String> {
    match name {
        // OPT_UINT(1, BCH_REPLICAS_MAX); a wider range costs nothing.
        "data_replicas" => (0..=16).map(|n| n.to_string()).collect(),
        // BCH_CSUM_OPTS.
        "data_checksum" => ["none", "crc32c", "crc64", "xxhash"]
            .map(String::from)
            .to_vec(),
        // erasure_code and nocow are OPT_BOOL, printed as a number.
        _ => vec!["0".into(), "1".into()],
    }
}

/// How a restore changes a durability option.
#[derive(Debug, PartialEq, Eq)]
enum Change {
    Same,
    /// More copies, checksums where there were none, or copy-on-write back.
    Stronger,
    /// Another checksum type: damage is still detected. Or erasure coding
    /// off: as many device failures are survived.
    Lateral,
    /// Weaker, erasure coding turned on, or a value that does not parse: the
    /// owner has to choose it.
    Refused,
}

fn durability_change(name: &str, was: &str, now: &str) -> Change {
    if was == now {
        return Change::Same;
    }
    match name {
        "data_replicas" => match (was.parse::<u64>(), now.parse::<u64>()) {
            (Ok(a), Ok(b)) if b > a => Change::Stronger,
            _ => Change::Refused,
        },
        "data_checksum" if now == "none" => Change::Refused,
        "data_checksum" if was == "none" => Change::Stronger,
        "data_checksum" => Change::Lateral,
        "nocow" if (was, now) == ("1", "0") => Change::Stronger,
        // bcachefs (1.39.7) sizes a stripe's parity from data_replicas
        // (data/ec/create.c `redundancy = req->ec_replicas - 1`, with
        // ec_replicas the write's data_replicas), so the same data_replicas
        // without erasure coding is that many full copies: the same failures
        // survived. Turning it on moves the data into stripes, which need
        // more devices than copies do, so that is the owner's choice.
        "erasure_code" if (was, now) == ("1", "0") => Change::Lateral,
        _ => Change::Refused,
    }
}

/// Where the snapshot itself decides `name` for the entry at `path`: the
/// index of the entry or the nearest directory above it inside the tree
/// that has the option set on it, so the restored copy takes it from there,
/// not from the bind's parent.
fn set_in_tree(
    want: &Manifest,
    index: &HashMap<&str, usize>,
    path: &str,
    name: &str,
) -> Option<usize> {
    let own = format!("{EXPLICIT}{name}");
    let rel = unhex(path)?;
    let mut p = Some(Path::new(OsStr::from_bytes(&rel)));
    while let Some(q) = p {
        let i = index.get(hex(q.as_os_str().as_bytes()).as_str()).copied();
        if i.is_some_and(|i| want.entries[i].xattrs.iter().any(|(n, _)| *n == own)) {
            return i;
        }
        p = q.parent();
    }
    None
}

/// Compares the bcachefs options in effect on each entry of a restored
/// tree, `got`, with what the snapshot's source had, `want` (entries
/// aligned: `want.difference(got)` is `None`). `parent` is the directory
/// the restored copy was made in, and `fs_default` reads the filesystem's
/// own value of an option (see `fs_option`). Returns how they changed, or
/// an error if the parent's options would weaken a durability option.
//
// A restored tree takes the options of the directory it is created in, so
// they change when the bind's parent got other options since the snapshot,
// or when the source was older than its parent's options. Compression and
// targets moving with the parent is what the parent asks for; fewer
// replicas or no checksums is a loss the owner has to choose. An option an
// entry does not list follows the filesystem's value, which is read, so a
// bind left at the default under a parent raised since is judged by
// numbers. An entry whose option a directory inside the snapshot sets gets
// exactly what the snapshot asks for, whatever stale value its source had,
// so only what the parent passes down can be refused, and the remedy the
// error gives, raising the parent's option, always reaches it. A hardlinked
// file is one inode with several names, created under whichever of its
// directories `cp` came to first, so which one decided its options is not
// known: it counts as set inside the snapshot only if its value now is what
// a directory inside the snapshot sets at one of its names. Otherwise its
// value came from the parent, and raising the parent reaches it too. A
// manifest
// stored by 0.2.x recorded only a hash of each effective value, as a
// `bcachefs_effective.*` xattr; a durability value is read back by hashing
// what the option can be.
pub fn option_changes(
    want: &Manifest,
    got: &Manifest,
    parent: &Path,
    fs_default: &dyn Fn(&str) -> Result<String, String>,
) -> Result<Vec<String>, String> {
    let index: HashMap<&str, usize> = want
        .entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.path.as_str(), i))
        .collect();
    // The names of each hardlinked inode, by the path of its first name.
    let mut names_of: HashMap<&str, Vec<&str>> = HashMap::new();
    for e in &want.entries {
        if let Some(first) = &e.link {
            names_of
                .entry(first.as_str())
                .or_insert_with(|| vec![first.as_str()])
                .push(e.path.as_str());
        }
    }
    let mut defaults: HashMap<&str, Result<String, String>> = HashMap::new();
    let mut changes = Vec::new();
    // (path, option, value it had, as shown, as it would be shown) of each
    // refused entry, in manifest order.
    let mut refused: Vec<(String, &str, String, String, String)> = Vec::new();
    for (s, r) in want.entries.iter().zip(&got.entries) {
        let legacy = |name: &str| {
            let n = format!("bcachefs_effective.{name}");
            s.xattrs
                .iter()
                .find(|(x, _)| *x == n)
                .map(|(_, h)| h.as_str())
        };
        let names: BTreeSet<&str> = s
            .effective
            .iter()
            .chain(&r.effective)
            .map(|(n, _)| n.as_str())
            .chain(
                s.xattrs
                    .iter()
                    .filter_map(|(n, _)| n.strip_prefix("bcachefs_effective.")),
            )
            .collect();
        let path = unhex(&s.path).unwrap_or_default();
        let path = String::from_utf8_lossy(&path);
        let path = if path.is_empty() { "." } else { &path };
        for name in names {
            let now = opt(&r.effective, name);
            let Some(name) = DURABILITY.iter().copied().find(|d| *d == name) else {
                let (was, same) = match (opt(&s.effective, name), legacy(name)) {
                    (Some(v), _) => (shown(Some(v)), Some(v) == now),
                    (None, Some(h)) => (
                        "a value recorded only as a hash".into(),
                        now.is_some_and(|v| hex(&Sha256::digest(v.as_bytes())) == h),
                    ),
                    (None, None) => (shown(None), now.is_none()),
                };
                if !same {
                    changes.push(format!("{path}: {name} {was} -> {}", shown(now)));
                }
                continue;
            };
            // Each side as a value: listed, read back from a 0.2.x hash, or
            // the filesystem's.
            let was = match (opt(&s.effective, name), legacy(name)) {
                (Some(v), _) => Ok(Some(v.to_string())),
                (None, Some(h)) => durability_values(name)
                    .into_iter()
                    .find(|v| hex(&Sha256::digest(v.as_bytes())) == h)
                    .map(Some)
                    .ok_or_else(|| {
                        format!(
                            "the snapshot recorded {name} only as a hash that matches no value \
                             of the option, so the agent cannot tell what it was and does not \
                             restore this snapshot"
                        )
                    }),
                (None, None) => Ok(None),
            };
            let was = was.map_err(|e| format!("{path}: {e}"))?;
            if was.as_deref() == now {
                continue;
            }
            let mut value = |v: Option<String>| match v {
                Some(v) => Ok((v.clone(), format!("{v:?}"))),
                None => defaults
                    .entry(name)
                    .or_insert_with(|| fs_default(name))
                    .clone()
                    .map(|d| (d.clone(), format!("{d:?} (the filesystem's)"))),
            };
            let both = value(was).and_then(|w| Ok((w, value(now.map(str::to_string))?)));
            let ((was, was_shown), (now, now_shown)) = both.map_err(|e| {
                format!(
                    "{path}: bcachefs {name} is not listed on one side, so there it is the \
                     filesystem's own value, which the agent could not read ({e}); without it \
                     the agent cannot tell whether the restore weakens {name}, and it does not \
                     guess. It reads the value through FS_IOC_GETFSSYSFSPATH (Linux 6.9 or \
                     later) from options/{name} of the filesystem's directory under /sys/fs; the restore can \
                     go ahead once that can be read"
                )
            })?;
            let change = format!("{path}: {name} {was_shown} -> {now_shown}");
            let inside = || match names_of.get(s.link.as_deref().unwrap_or(s.path.as_str())) {
                None => set_in_tree(want, &index, &s.path, name).is_some(),
                Some(names) => names.iter().any(|p| {
                    set_in_tree(want, &index, p, name)
                        .is_some_and(|i| opt(&got.entries[i].effective, name) == Some(now.as_str()))
                }),
            };
            match durability_change(name, &was, &now) {
                Change::Same => {}
                Change::Stronger | Change::Lateral => changes.push(change),
                Change::Refused if inside() => {
                    changes.push(format!("{change} (set inside the snapshot)"))
                }
                Change::Refused => {
                    refused.push((path.to_string(), name, was, was_shown, now_shown))
                }
            }
        }
    }
    let Some((path, name, _, was, now)) = refused.first() else {
        return Ok(changes);
    };
    // One value per refused option that every refused entry accepts: the
    // most replicas any had; any checksum, since only "none" is refused; for
    // nocow and erasure_code, 0. A value is offered only if it passes every
    // refused entry, so following the remedy cannot just move the refusal
    // to other entries.
    let mut fix: Vec<String> = Vec::new();
    for d in DURABILITY {
        let had: Vec<&str> = refused
            .iter()
            .filter(|r| r.1 == *d)
            .map(|r| r.2.as_str())
            .collect();
        let Some(first) = had.first() else {
            continue;
        };
        let value = match *d {
            "data_replicas" => had
                .iter()
                .filter_map(|v| v.parse::<u64>().ok())
                .max()
                .map(|n| n.to_string()),
            "data_checksum" => Some(first.to_string()),
            _ => Some("0".to_string()),
        };
        match value.filter(|v| {
            had.iter()
                .all(|w| durability_change(d, w, v) != Change::Refused)
        }) {
            Some(v) if *d == "data_replicas" => fix.push(format!("bcachefs.{d} to {v} or more")),
            Some(v) => fix.push(format!("bcachefs.{d} to {v}")),
            None => {
                fix.clear();
                break;
            }
        }
    }
    let more = match refused.len() - 1 {
        0 => String::new(),
        n => format!(" ({n} more refused likewise)"),
    };
    if fix.is_empty() {
        return Err(format!(
            "{path}: bcachefs {name} was {was} when the snapshot was taken and would be {now} \
             after the restore, passed down by the directory the bind is in, {parent}{more}. \
             No value of the option set on {parent} keeps what every refused entry had, so \
             the agent does not restore this snapshot",
            parent = parent.display(),
        ));
    }
    Err(format!(
        "{path}: bcachefs {name} was {was} when the snapshot was taken and would be {now} \
         after the restore, passed down by the directory the bind is in, {parent}{more}. \
         The restored copy takes its options from that directory when it is created: set \
         {fix} on {parent} (setfattr -n bcachefs.<option> -v <value> {parent}) and retry",
        fix = fix.join(" and "),
        parent = parent.display(),
    ))
}

fn xattr_cname(p: &Path, name: &[u8]) -> Result<CString, String> {
    CString::new(name).map_err(|_| format!("{}: bad xattr name", p.display()))
}

/// Called right after the failed call, so errno is still its.
fn xattr_err(p: &Path, name: &[u8], what: &str) -> String {
    let e = io::Error::last_os_error();
    format!(
        "{}: xattr {} cannot be {what}: {e}",
        p.display(),
        String::from_utf8_lossy(name)
    )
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
/// or silently leave it out, and so is an entry with an option bcachefs
/// takes only on an empty directory (see `not_copyable`).
pub fn manifest(root: &Path) -> Result<Manifest, String> {
    manifest_with(root, xattrs)
}

/// `manifest`, reading xattrs with `read_xattrs`.
pub fn manifest_with(root: &Path, read_xattrs: XattrReader) -> Result<Manifest, String> {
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
        let (xattrs, effective) = read_xattrs(&full).map_err(err)?;
        let refused = xattrs
            .iter()
            .find_map(|(n, _)| not_copyable(n.as_bytes()).map(|why| (n, why)));
        if let Some((n, why)) = refused {
            return Err(format!("{}: {n}: {why}", full.display()));
        }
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
            xattrs,
            effective,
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
    if let Some(diff) = before.difference(&after) {
        return Err(format!(
            "the copy of {} does not match it: {diff}",
            src.display()
        ));
    }
    check_inherited(dst, &after)?;
    Ok(before)
}

pub fn copy_tree(cp: &Path, src: &Path, dst: &Path) -> Result<(), String> {
    if fs::symlink_metadata(dst).is_ok() {
        return Err(format!("{}: already exists", dst.display()));
    }
    make_dirs(src, dst)?;
    // `--no-target-directory` copies into the existing `dst`; `cp` gives
    // the directories it finds their mode, owner and times as it would
    // new ones.
    let out = Command::new(cp)
        .args([
            "-dR",
            "--preserve=mode,ownership,timestamps,links",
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
    copy_xattrs(src, dst)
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
