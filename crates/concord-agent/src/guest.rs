//! What the agent reads about a guest, from the host itself.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A bind mount line of the guest's config (`mpN: /host/path,mp=...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bind {
    pub index: u16,
    pub source: String,
    pub read_only: bool,
}

/// The guest facts the agent acts on; a trait so tests need no PVE.
pub trait Host: Send + Sync {
    /// The guest's config file as PVE stores it.
    fn config(&self, vmid: u32) -> Result<String, String>;
    /// `running`, `stopped`, ... as `pct status` prints it.
    fn status(&self, vmid: u32) -> Result<String, String>;
    /// Every guest config of this node (containers and VMs), by vmid.
    fn all_configs(&self) -> Result<Vec<(u32, String)>, String>;
    /// The cluster's directory mappings (`mapping/directory.cfg`), empty
    /// when there are none.
    fn dir_mappings(&self) -> Result<String, String>;
    /// Sets the container's config `lock`, as PVE does; fails when it
    /// already carries one.
    fn set_lock(&self, vmid: u32, lock: &str) -> Result<(), String>;
    /// Clears the config `lock` when it is `lock`; succeeds when there is
    /// none and fails when it is another.
    fn remove_lock(&self, vmid: u32, lock: &str) -> Result<(), String>;
    /// A value that changes whenever the guest's config is written: its
    /// content digest and modification time. A lock line alone cannot tell
    /// the agent's `backup` lock from vzdump's, so recovery compares this.
    fn config_stamp(&self, vmid: u32) -> Result<String, String>;
    /// The directories running virtiofsd processes share. A hookscript can
    /// start one for a guest whose config names only its socket.
    fn virtiofsd_dirs(&self) -> Result<Vec<String>, String>;
}

pub struct PveHost {
    pub lxc_config_dir: PathBuf,
    pub qemu_config_dir: PathBuf,
    pub dir_mapping_file: PathBuf,
    pub pct: PathBuf,
    pub perl: PathBuf,
    pub proc_dir: PathBuf,
}

impl PveHost {
    /// The paths PVE keeps beside `/etc/pve/lxc`.
    pub fn new(lxc_config_dir: PathBuf, pct: PathBuf) -> Self {
        let pve = lxc_config_dir
            .parent()
            .map_or_else(|| PathBuf::from("/etc/pve"), Path::to_path_buf);
        PveHost {
            qemu_config_dir: pve.join("qemu-server"),
            dir_mapping_file: pve.join("mapping/directory.cfg"),
            lxc_config_dir,
            pct,
            perl: "/usr/bin/perl".into(),
            proc_dir: "/proc".into(),
        }
    }

    fn configs_in(d: &Path, out: &mut Vec<(u32, String)>) -> Result<(), String> {
        for e in std::fs::read_dir(d).map_err(|e| format!("{}: {e}", d.display()))? {
            let e = e.map_err(|e| e.to_string())?;
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(vmid) = name.strip_suffix(".conf").and_then(|v| v.parse().ok()) {
                let p = d.join(&name);
                let c = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
                out.push((vmid, c));
            }
        }
        Ok(())
    }

    /// Runs PVE's own config-lock code, so the lock is taken under PVE's
    /// config file lock exactly as `pct` and the API take it.
    fn perl_lock(&self, script: &str, vmid: u32, lock: &str) -> Result<(), String> {
        let out = Command::new(&self.perl)
            .arg("-e")
            .arg(script)
            .arg(vmid.to_string())
            .arg(lock)
            .output()
            .map_err(|e| format!("{}: {e}", self.perl.display()))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

const SET_LOCK: &str = "use strict; use PVE::LXC::Config; \
    PVE::LXC::Config->set_lock($ARGV[0], $ARGV[1]);";
// PVE::AbstractConfig::remove_lock, except that no lock at all is success:
// recovery after a crash cannot tell whether the lock was ever written.
const REMOVE_LOCK: &str = "use strict; use PVE::LXC::Config; my ($v, $l) = @ARGV; \
    PVE::LXC::Config->lock_config($v, sub { my $c = PVE::LXC::Config->load_config($v); \
    return if !$c->{lock}; die \"locked ($c->{lock}), not by concord-agent\\n\" if $c->{lock} ne $l; \
    delete $c->{lock}; PVE::LXC::Config->write_config($v, $c); });";

impl Host for PveHost {
    fn config(&self, vmid: u32) -> Result<String, String> {
        // /etc/pve/lxc is this node's own directory in pmxcfs, so a guest of
        // another node is simply not found.
        let p = self.lxc_config_dir.join(format!("{vmid}.conf"));
        std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))
    }

    fn all_configs(&self) -> Result<Vec<(u32, String)>, String> {
        let mut out = Vec::new();
        Self::configs_in(&self.lxc_config_dir, &mut out)?;
        // A host without VMs may lack the directory; any other error is not
        // "no VMs".
        match std::fs::metadata(&self.qemu_config_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => Self::configs_in(&self.qemu_config_dir, &mut out)?,
        }
        Ok(out)
    }

    fn dir_mappings(&self) -> Result<String, String> {
        let p = &self.dir_mapping_file;
        match std::fs::read_to_string(p) {
            Ok(s) => Ok(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }

    fn set_lock(&self, vmid: u32, lock: &str) -> Result<(), String> {
        self.perl_lock(SET_LOCK, vmid, lock)
    }

    fn remove_lock(&self, vmid: u32, lock: &str) -> Result<(), String> {
        self.perl_lock(REMOVE_LOCK, vmid, lock)
    }

    fn config_stamp(&self, vmid: u32) -> Result<String, String> {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::MetadataExt;
        let p = self.lxc_config_dir.join(format!("{vmid}.conf"));
        let err = |e: std::io::Error| format!("{}: {e}", p.display());
        let text = std::fs::read(&p).map_err(err)?;
        let m = std::fs::metadata(&p).map_err(err)?;
        Ok(format!(
            "{:x}:{}.{:09}",
            Sha256::digest(&text),
            m.mtime(),
            m.mtime_nsec()
        ))
    }

    fn virtiofsd_dirs(&self) -> Result<Vec<String>, String> {
        let d = &self.proc_dir;
        let mut out = Vec::new();
        for e in std::fs::read_dir(d).map_err(|e| format!("{}: {e}", d.display()))? {
            let e = e.map_err(|e| e.to_string())?;
            if !e
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_digit())
            {
                continue;
            }
            // A process that exits while it is read shares nothing any more.
            let Ok(raw) = std::fs::read(e.path().join("cmdline")) else {
                continue;
            };
            let argv: Vec<String> = raw
                .split(|b| *b == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect();
            let is_vfs = argv
                .first()
                .and_then(|a| a.rsplit('/').next())
                .is_some_and(|n| n.contains("virtiofsd"));
            if is_vfs {
                out.extend(virtiofsd_shared_dirs(&argv)?);
            }
        }
        Ok(out)
    }

    fn status(&self, vmid: u32) -> Result<String, String> {
        let out = Command::new(&self.pct)
            .arg("status")
            .arg(vmid.to_string())
            .output()
            .map_err(|e| format!("{}: {e}", self.pct.display()))?;
        let text = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() {
            return Err(format!(
                "pct status {vmid} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        // PVE::CLI::pct prints exactly "status: <state>".
        text.lines()
            .find_map(|l| l.strip_prefix("status: "))
            .map(|s| s.trim().to_string())
            .ok_or_else(|| format!("pct status {vmid}: unexpected output"))
    }
}

/// `mpN` (and `rootfs`) values: PVE's mp format has `volume` as its
/// default key, the first bare value or `volume=` spelled out.
fn mp_volume(value: &str) -> (Option<&str>, bool) {
    let mut volume = None;
    let mut read_only = false;
    for part in value.trim().split(',') {
        match part.split_once('=') {
            Some(("volume", v)) => volume = Some(v),
            Some(("ro", v)) => read_only = v == "1",
            Some(_) => {}
            None if volume.is_none() => volume = Some(part),
            None => {}
        }
    }
    (volume, read_only)
}

fn mp_index(key: &str) -> Option<u16> {
    key.strip_prefix("mp")
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse::<u16>().ok())
}

/// The bind mounts of the current config. Snapshot sections (`[name]`) and
/// pending changes (`[pve:pending]`) follow the first bracketed line and
/// are not what the guest runs with, so parsing stops there.
pub fn binds(conf: &str) -> Vec<Bind> {
    let mut out = Vec::new();
    for line in conf.lines() {
        if line.starts_with('[') {
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let Some(index) = mp_index(key) else {
            continue;
        };
        let (volume, read_only) = mp_volume(value);
        // A bind mount's volume is an absolute host path; /dev/ ones are
        // device mounts, which are not directories to copy.
        if let Some(src) = volume.filter(|v| v.starts_with('/') && !v.starts_with("/dev/")) {
            out.push(Bind {
                index,
                source: src.to_string(),
                read_only,
            });
        }
    }
    out
}

/// A host path that a guest config makes visible inside the guest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    /// `Some(N)` for `mpN` of the current config; snapshot and pending
    /// sections and every other kind of line give `None`.
    pub current_mp: Option<u16>,
    pub path: String,
    /// The config key it came from, for messages.
    pub key: String,
}

/// Every host path the config can put inside the guest, in every section:
/// a snapshot rollback or a pending change brings those back. Anything that
/// may name a host path in a form not read here is an error, because the
/// caller must then assume the guest shares whatever it asks about.
pub fn host_sources(conf: &str) -> Result<Vec<Source>, String> {
    let mut out = Vec::new();
    let mut current = true;
    for line in conf.lines() {
        if line.starts_with('[') {
            current = false;
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let mut push = |mp: Option<u16>, p: &str| {
            out.push(Source {
                current_mp: mp,
                path: p.to_string(),
                key: key.to_string(),
            })
        };
        if let Some(n) = mp_index(key) {
            match mp_volume(value).0 {
                Some(v) if v.starts_with('/') => push(current.then_some(n), v),
                Some(v) if !v.is_empty() => {}
                _ => return Err(format!("{key}: no volume in {value:?}")),
            }
        } else if key == "rootfs" {
            if let Some(v) = mp_volume(value).0.filter(|v| v.starts_with('/')) {
                push(None, v);
            }
        } else if key == "lxc.mount.entry" {
            // fstab format: the source is the first field. fstab escapes
            // (`\040`) are not decoded, so they are refused.
            let src = value
                .split_whitespace()
                .next()
                .ok_or_else(|| format!("{key}: empty"))?;
            if src.contains('\\') {
                return Err(format!("{key}: escaped source {src:?}"));
            }
            if src.starts_with('/') {
                push(None, src);
            } else {
                // LXC resolves a relative bind source against a directory
                // the agent does not know, so it may be any host path.
                let opts = value.split_whitespace().nth(3).unwrap_or("");
                if opts.split(',').any(|o| o == "bind" || o == "rbind") {
                    return Err(format!("{key}: relative bind source {src:?}"));
                }
            }
        } else if key == "lxc.mount.auto" {
            // proc/sys/cgroup only: it mounts no host directory.
        } else if key == "hookscript" {
            // A hookscript can mount or share any host directory (for VMs,
            // the virtiofsd of a vhost-user-fs device) out of sight.
            return Err(format!("{key}: {value} may share host directories"));
        } else if key.starts_with("lxc.mount") || key == "lxc.rootfs.path" {
            return Err(format!("{key}: not read by the agent"));
        } else if key == "args" {
            // QEMU's raw arguments can share a host directory over 9p
            // (`-virtfs`, `-fsdev ...,path=`). A vhost-user device's path= is
            // only its socket; the directory is on the daemon's command line.
            if value.contains("vhost-user") {
                return Err(format!(
                    "{key}: a vhost-user device, whose shared directory is not in the config"
                ));
            }
            let mut found = false;
            for tok in value.split(|c: char| c == ',' || c.is_whitespace()) {
                if let Some(p) = tok.strip_prefix("path=") {
                    if !p.starts_with('/') {
                        return Err(format!("{key}: path {p:?} is not absolute"));
                    }
                    found = true;
                    push(None, p);
                }
            }
            if !found && (value.contains("virtfs") || value.contains("fsdev")) {
                return Err(format!(
                    "{key}: a shared directory without a path= the agent can read"
                ));
            }
        }
    }
    Ok(out)
}

/// The directories a virtiofsd command line shares: `--shared-dir X`
/// (or `=X`, the Rust daemon) and `-o source=X` (the C one). A virtiofsd
/// without either shares something not read here, which is an error.
pub fn virtiofsd_shared_dirs(argv: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut it = argv.iter().skip(1);
    while let Some(a) = it.next() {
        let opts = if let Some(v) = a.strip_prefix("--shared-dir=") {
            out.push(v.to_string());
            continue;
        } else if a == "--shared-dir" {
            out.push(
                it.next()
                    .ok_or("virtiofsd: --shared-dir without a value")?
                    .clone(),
            );
            continue;
        } else if a == "-o" {
            it.next().map(String::as_str).unwrap_or("")
        } else if let Some(o) = a.strip_prefix("-o") {
            o
        } else {
            continue;
        };
        for o in opts.split(',') {
            if let Some(v) = o.strip_prefix("source=") {
                out.push(v.to_string());
            }
        }
    }
    if out.is_empty() {
        return Err(format!(
            "virtiofsd without a shared directory read here: {argv:?}"
        ));
    }
    // A relative directory is relative to that daemon's cwd, which the agent
    // cannot see; treat it as an unknown sharer so the caller refuses.
    if let Some(d) = out.iter().find(|d| !d.starts_with('/')) {
        return Err(format!("virtiofsd shares a relative directory ({d})"));
    }
    Ok(out)
}

/// The host paths of `mapping/directory.cfg`, for every node: VMs share
/// them over virtiofs (`virtiofsN: dirid=<id>`), and a path mapped for any
/// node is treated as shared here. Section config format: `dir: <id>`, then
/// indented `map node=<node>,path=<path>` and `description` lines.
pub fn mapping_paths(cfg: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for line in cfg.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || !line.starts_with([' ', '\t']) {
            continue;
        }
        let (key, value) = t.split_once([' ', '\t']).unwrap_or((t, ""));
        match key {
            "description" => {}
            "map" => {
                let p = value
                    .trim()
                    .split(',')
                    .find_map(|kv| kv.strip_prefix("path="))
                    .filter(|p| p.starts_with('/'))
                    .ok_or_else(|| format!("directory mapping without an absolute path: {t:?}"))?;
                out.push(p.to_string());
            }
            _ => return Err(format!("directory mapping line not understood: {t:?}")),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_binds_of_the_current_config_only() {
        let conf = "arch: amd64\nrootfs: local-lvm:vm-181-disk-0,size=4G\n\
            mp0: /srv/conf,mp=/etc/app\n\
            mp1: local-lvm:vm-181-disk-1,mp=/data,size=1G\n\
            mp2: volume=/srv/ro,mp=/ro,ro=1\n\
            mp3: /dev/sdb1,mp=/dev-mount\n\
            mpx: /nope,mp=/x\n\
            lxc.mount.entry: /a b none bind 0 0\n\
            [pve:pending]\nmp4: /pending,mp=/p\n";
        assert_eq!(
            binds(conf),
            vec![
                Bind {
                    index: 0,
                    source: "/srv/conf".into(),
                    read_only: false
                },
                Bind {
                    index: 2,
                    source: "/srv/ro".into(),
                    read_only: true
                },
            ]
        );
    }

    #[test]
    fn host_sources_cover_every_section_and_raw_mounts() {
        let conf = "rootfs: local-lvm:vm-181-disk-0,size=4G\n\
            mp0: /srv/conf,mp=/etc/app\n\
            mp1: local-lvm:vm-181-disk-1,mp=/data\n\
            lxc.mount.entry: /srv/raw srv/raw none bind,create=dir 0 0\n\
            lxc.mount.entry: tmpfs tmp tmpfs defaults 0 0\n\
            [pve:pending]\nmp2: volume=/srv/pending,mp=/p\n\
            [snap1]\nmp0: /srv/old,mp=/etc/app\n";
        let got: Vec<_> = host_sources(conf)
            .unwrap()
            .into_iter()
            .map(|s| (s.current_mp, s.path))
            .collect();
        assert_eq!(
            got,
            vec![
                (Some(0), "/srv/conf".to_string()),
                (None, "/srv/raw".to_string()),
                (None, "/srv/pending".to_string()),
                (None, "/srv/old".to_string()),
            ]
        );
        let vm = "args: -virtfs local,path=/srv/9p,mount_tag=x,security_model=none\n";
        assert_eq!(host_sources(vm).unwrap()[0].path, "/srv/9p");
        for bad in [
            "lxc.mount.entry: /a\\040b x none bind 0 0\n",
            "lxc.mount.fstab: /etc/fstab.ct\n",
            "mp0: ,mp=/x\n",
            "args: -fsdev local,id=f,security_model=none\n",
        ] {
            assert!(host_sources(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn mapping_paths_read_every_node_and_refuse_the_unknown() {
        let cfg = "dir: share\n\tmap node=a,path=/srv/share\n\tmap node=b,path=/mnt/x\n\
            \tdescription shared\n\ndir: two\n\tmap path=/srv/two,node=a\n";
        assert_eq!(
            mapping_paths(cfg).unwrap(),
            vec!["/srv/share", "/mnt/x", "/srv/two"]
        );
        assert!(mapping_paths("dir: x\n\tsomething new\n").is_err());
        assert!(mapping_paths("dir: x\n\tmap node=a\n").is_err());
    }

    #[test]
    fn round2_unread_sharers_are_refused_and_lxc_mount_auto_is_not() {
        for bad in [
            "args: -chardev socket,id=c,path=/run/vfs.sock -device vhost-user-fs-pci,chardev=c,tag=x\n",
            "args: -device vhost-user-blk-pci,chardev=c\n",
            "hookscript: local:snippets/vfs.pl\n",
            "lxc.mount.entry: srv/data srv/data none bind,create=dir 0 0\n",
            "lxc.mount.entry: data mnt none rbind 0 0\n",
        ] {
            assert!(host_sources(bad).is_err(), "{bad}");
        }
        let ok = "lxc.mount.auto: cgroup:rw\nlxc.mount.auto: proc:rw sys:rw\n\
            lxc.mount.entry: tmpfs tmp tmpfs defaults 0 0\n";
        assert_eq!(host_sources(ok).unwrap(), vec![]);
    }

    #[test]
    fn virtiofsd_command_lines_name_their_directories() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            virtiofsd_shared_dirs(&v(&[
                "/usr/libexec/virtiofsd",
                "--socket-path=/run/s",
                "--shared-dir",
                "/srv/a"
            ]))
            .unwrap(),
            ["/srv/a"]
        );
        assert_eq!(
            virtiofsd_shared_dirs(&v(&["virtiofsd", "--shared-dir=/srv/b"])).unwrap(),
            ["/srv/b"]
        );
        assert_eq!(
            virtiofsd_shared_dirs(&v(&[
                "virtiofsd",
                "-o",
                "cache=auto,source=/srv/c",
                "-osource=/srv/d"
            ]))
            .unwrap(),
            ["/srv/c", "/srv/d"]
        );
        assert!(virtiofsd_shared_dirs(&v(&["virtiofsd", "--fd=3"])).is_err());
        assert!(virtiofsd_shared_dirs(&v(&["virtiofsd", "--shared-dir", "srv/a"])).is_err());
        assert!(virtiofsd_shared_dirs(&v(&["virtiofsd", "-o", "source=./b"])).is_err());
    }
}
