//! What the agent reads about a guest, from the host itself.

use std::path::PathBuf;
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
    /// Every container config of this node, by vmid.
    fn all_configs(&self) -> Result<Vec<(u32, String)>, String>;
}

pub struct PveHost {
    pub lxc_config_dir: PathBuf,
    pub pct: PathBuf,
}

impl Host for PveHost {
    fn config(&self, vmid: u32) -> Result<String, String> {
        // /etc/pve/lxc is this node's own directory in pmxcfs, so a guest of
        // another node is simply not found.
        let p = self.lxc_config_dir.join(format!("{vmid}.conf"));
        std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))
    }

    fn all_configs(&self) -> Result<Vec<(u32, String)>, String> {
        let d = &self.lxc_config_dir;
        let mut out = Vec::new();
        for e in std::fs::read_dir(d).map_err(|e| format!("{}: {e}", d.display()))? {
            let e = e.map_err(|e| e.to_string())?;
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(vmid) = name.strip_suffix(".conf").and_then(|v| v.parse().ok()) {
                out.push((vmid, self.config(vmid)?));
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
        let Some(index) = key
            .strip_prefix("mp")
            .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|n| n.parse::<u16>().ok())
        else {
            continue;
        };
        let mut volume = None;
        let mut read_only = false;
        // PVE's mp format has `volume` as its default key: the first bare
        // value, or `volume=` spelled out.
        for part in value.trim().split(',') {
            match part.split_once('=') {
                Some(("volume", v)) => volume = Some(v),
                Some(("ro", v)) => read_only = v == "1",
                Some(_) => {}
                None if volume.is_none() => volume = Some(part),
                None => {}
            }
        }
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
}
