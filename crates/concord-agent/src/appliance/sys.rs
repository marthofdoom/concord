//! Reads of the host itself: `/proc`, `/sys`, `/dev`, `/etc`. The roots are fields, so tests
//! point them at a fixture tree.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The most a single host file may hold and still be read. Every file read here is a few lines.
pub const FILE_MAX: u64 = 256 * 1024;

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A file's text, refused past [`FILE_MAX`] so a wrong path cannot fill the daemon's memory.
pub fn read_capped(path: &Path) -> std::io::Result<String> {
    let mut buf = String::new();
    std::fs::File::open(path)?
        .take(FILE_MAX + 1)
        .read_to_string(&mut buf)?;
    if buf.len() as u64 > FILE_MAX {
        return Err(std::io::Error::other(format!(
            "{}: larger than {FILE_MAX} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

#[derive(Clone, Debug)]
pub struct SysRoot {
    pub proc: PathBuf,
    pub sys: PathBuf,
    pub dev: PathBuf,
    pub etc: PathBuf,
}

impl SysRoot {
    pub fn host() -> Self {
        Self::under(Path::new("/"))
    }

    /// `<root>/proc`, `<root>/sys`, `<root>/dev` and `<root>/etc`.
    pub fn under(root: &Path) -> Self {
        SysRoot {
            proc: root.join("proc"),
            sys: root.join("sys"),
            dev: root.join("dev"),
            etc: root.join("etc"),
        }
    }

    pub fn proc(&self, rel: &str) -> Option<String> {
        read_capped(&self.proc.join(rel)).ok()
    }

    pub fn sys(&self, rel: &str) -> Option<String> {
        read_capped(&self.sys.join(rel)).ok()
    }

    /// A one-line `/sys` file, trimmed; `None` when it is absent or empty.
    pub fn sys_line(&self, rel: &str) -> Option<String> {
        let t = self.sys(rel)?;
        let t = t.trim();
        (!t.is_empty()).then(|| t.to_string())
    }
}

/// A name that is safe as one path component under `/sys`: an interface, a block device.
pub fn safe_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

/// One line of `/proc/self/mounts` (proc_pid_mounts(5): source, target, type, options).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub source: String,
    pub target: String,
    pub fstype: String,
}

/// The kernel writes a space, tab, newline and backslash in a mount path as `\040`, `\011`,
/// `\012` and `\134`.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let n = (b[i + 1] - b'0') as u32 * 64
                + (b[i + 2] - b'0') as u32 * 8
                + (b[i + 3] - b'0') as u32;
            if let Ok(byte) = u8::try_from(n) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_mounts(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split(' ');
            Some(Mount {
                source: unescape(it.next()?),
                target: unescape(it.next()?),
                fstype: it.next()?.to_string(),
            })
        })
        .collect()
}

/// The mount a path is on: the one with the longest target that is the path or a parent of it.
/// When several are stacked on one target the last line is the one on top.
pub fn mount_of<'a>(mounts: &'a [Mount], path: &str) -> Option<&'a Mount> {
    let under =
        |t: &str| t == "/" || path == t || path.strip_prefix(t).is_some_and(|r| r.starts_with('/'));
    mounts
        .iter()
        .filter(|m| under(&m.target))
        .max_by_key(|m| m.target.len())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsStat {
    pub total: u64,
    pub free: u64,
    /// What an unprivileged writer may still use.
    pub avail: u64,
    pub read_only: bool,
}

pub fn statvfs(p: &Path) -> std::io::Result<FsStat> {
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes())
        .map_err(|_| std::io::Error::other("path contains a NUL"))?;
    // SAFETY: statvfs writes into the zeroed struct it is given; `c` is NUL-terminated.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fr = s.f_frsize as u64;
    Ok(FsStat {
        total: (s.f_blocks as u64).saturating_mul(fr),
        free: (s.f_bfree as u64).saturating_mul(fr),
        avail: (s.f_bavail as u64).saturating_mul(fr),
        read_only: s.f_flag & libc::ST_RDONLY != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_are_read_with_their_escapes_and_the_deepest_one_wins() {
        // Real lines from a PVE host, with a made-up dataset and one escaped path.
        let m = parse_mounts(
            "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n\
             /dev/mmcblk1p4 /state ext4 rw,relatime 0 0\n\
             tank /pool/tank zfs rw,xattr,noacl 0 0\n\
             tank/video /pool/mnt/video zfs rw,xattr,noacl 0 0\n\
             tank/my\\040files /pool/mnt/my\\040files zfs rw 0 0\n\
             short\n",
        );
        assert_eq!(m.len(), 5);
        assert_eq!(m[4].target, "/pool/mnt/my files");
        let of = |p: &str| mount_of(&m, p).map(|m| m.source.as_str());
        assert_eq!(of("/pool/mnt/video"), Some("tank/video"));
        assert_eq!(of("/pool/mnt/video/films/a"), Some("tank/video"));
        // A sibling whose name only starts the same is not under it.
        assert_eq!(of("/pool/mnt/video2"), None);
        assert_eq!(of("/state/concord"), Some("/dev/mmcblk1p4"));
        assert_eq!(of("/nowhere"), None);
    }

    #[test]
    fn names_and_bounded_reads() {
        for ok in [
            "lan0",
            "end0",
            "mmcblk1p4",
            "usb-QEMU_HARDDISK_1-0:0",
            "br0.10",
        ] {
            assert!(safe_name(ok), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "../x", "a b", "é"] {
            assert!(!safe_name(bad), "{bad}");
        }
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        std::fs::write(&p, vec![b'x'; FILE_MAX as usize]).unwrap();
        assert_eq!(read_capped(&p).unwrap().len() as u64, FILE_MAX);
        std::fs::write(&p, vec![b'x'; FILE_MAX as usize + 1]).unwrap();
        assert!(read_capped(&p).is_err());
        let s = statvfs(d.path()).unwrap();
        assert!(s.total > 0 && !s.read_only);
    }
}
