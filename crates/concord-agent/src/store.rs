//! Snapshots of configuration bind mounts, kept under
//! `<store>/snapshots/<vmid>/<id>/`: `meta.json`, and per bind `mpN/` (the
//! copy) and `mpN.manifest.json` (what the copy must equal).
//!
//! One operation runs at a time. They are rare and long, and serialising
//! them means a restore can never race the snapshot it reads.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use concord_core::agent::{
    valid_snapshot_id, BindInfo, GuestBinds, MountCopy, SnapshotInfo, SnapshotRequest,
};

use crate::fsops::{self, Manifest};
use crate::guest::{binds, Bind, Host};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AgentError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    NotFound(String),
    /// The guest or the snapshot is in a state that forbids this now.
    #[error("{0}")]
    Conflict(String),
    /// Unsafe or unsupported: refused, and asking again will not help.
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    NoSpace(String),
    #[error("{0}")]
    Internal(String),
}

use AgentError::*;

pub struct Store {
    pub root: PathBuf,
    pub cp: PathBuf,
    pub margin: u64,
    pub host: Box<dyn Host>,
    lock: Mutex<()>,
}

fn valid_vmid(vmid: u32) -> Result<(), AgentError> {
    // PVE's own range for guest ids.
    if (100..=999_999_999).contains(&vmid) {
        Ok(())
    } else {
        Err(BadRequest(format!("{vmid}: not a guest id")))
    }
}

fn valid_id(id: &str) -> Result<(), AgentError> {
    if valid_snapshot_id(id) {
        Ok(())
    } else {
        Err(BadRequest(
            "snapshot ids are 1-64 letters, digits and dashes".into(),
        ))
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Written to a sibling, fsynced and renamed over, so a crash leaves the old
/// file or the new one.
fn write_atomic(p: &Path, data: &[u8]) -> Result<(), AgentError> {
    let tmp = p.with_extension("tmp");
    let err = |e: std::io::Error| Internal(format!("{}: {e}", p.display()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(err)?;
    f.write_all(data).map_err(err)?;
    f.sync_all().map_err(err)?;
    fs::rename(&tmp, p).map_err(err)?;
    if let Some(d) = p.parent() {
        fs::File::open(d).and_then(|d| d.sync_all()).map_err(err)?;
    }
    Ok(())
}

impl Store {
    pub fn new(root: PathBuf, cp: PathBuf, margin: u64, host: Box<dyn Host>) -> Self {
        Store {
            root,
            cp,
            margin,
            host,
            lock: Mutex::new(()),
        }
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn vm_dir(&self, vmid: u32) -> PathBuf {
        self.root.join("snapshots").join(vmid.to_string())
    }

    fn snap_dir(&self, vmid: u32, id: &str) -> PathBuf {
        self.vm_dir(vmid).join(id)
    }

    fn read_meta(&self, vmid: u32, id: &str) -> Result<Option<SnapshotInfo>, AgentError> {
        let p = self.snap_dir(vmid, id).join("meta.json");
        match fs::read(&p) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| Internal(format!("{}: {e}", p.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Internal(format!("{}: {e}", p.display()))),
        }
    }

    fn write_meta(&self, m: &SnapshotInfo) -> Result<(), AgentError> {
        let json = serde_json::to_vec_pretty(m).map_err(|e| Internal(e.to_string()))?;
        write_atomic(&self.snap_dir(m.vmid, &m.id).join("meta.json"), &json)
    }

    fn require_stopped(&self, vmid: u32) -> Result<(), AgentError> {
        match self.host.status(vmid).map_err(NotFound)?.as_str() {
            "stopped" => Ok(()),
            s => Err(Conflict(format!(
                "guest {vmid} is {s}; bind mounts are only copied or restored while it is stopped"
            ))),
        }
    }

    fn guest_binds(&self, vmid: u32) -> Result<Vec<Bind>, AgentError> {
        Ok(binds(&self.host.config(vmid).map_err(NotFound)?))
    }

    /// The bind at `index`, if it still has the source the caller expects,
    /// checked as a safe directory.
    fn bind_dir(
        &self,
        all: &[Bind],
        vmid: u32,
        index: u16,
        source: &str,
    ) -> Result<PathBuf, AgentError> {
        let b = all
            .iter()
            .find(|b| b.index == index)
            .ok_or_else(|| Refused(format!("guest {vmid} has no bind mount at mp{index}")))?;
        if b.source != source {
            return Err(Conflict(format!(
                "mp{index} of guest {vmid} is {}, not {source}",
                b.source
            )));
        }
        let dir = fsops::check_bind_dir(&b.source, &self.root).map_err(Refused)?;
        // A directory another guest also binds would be copied while that
        // guest may write it, and a restore's rename would leave that guest
        // on the replaced copy.
        for (other, conf) in self.host.all_configs().map_err(Internal)? {
            for ob in binds(&conf).into_iter().filter(|_| other != vmid) {
                let p = Path::new(&ob.source);
                if p.starts_with(&dir) || dir.starts_with(p) {
                    return Err(Refused(format!(
                        "{} is also bound by guest {other} ({}); shared binds are not copied",
                        dir.display(),
                        ob.source
                    )));
                }
            }
        }
        Ok(dir)
    }

    fn snapshots(&self, vmid: u32) -> Result<Vec<SnapshotInfo>, AgentError> {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir(self.vm_dir(vmid)) else {
            return Ok(out);
        };
        for d in rd.flatten() {
            let name = d.file_name().to_string_lossy().into_owned();
            if valid_snapshot_id(&name) {
                if let Some(m) = self.read_meta(vmid, &name)? {
                    out.push(m);
                }
            }
        }
        out.sort_by(|a, b| a.created.cmp(&b.created).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    /// The guest's binds as the agent sees them; content sizes only for the
    /// indices in `size`, because a bulk bind can be enormous to walk.
    pub fn list(&self, vmid: u32, size: &[u16]) -> Result<GuestBinds, AgentError> {
        valid_vmid(vmid)?;
        let _g = self.guard();
        let status = self.host.status(vmid).map_err(NotFound)?;
        let mut out = Vec::new();
        for b in self.guest_binds(vmid)? {
            let checked = fsops::check_bind_dir(&b.source, &self.root);
            let (refusal, bytes) = match checked {
                Err(e) => (Some(e), None),
                Ok(p) if size.contains(&b.index) => match fsops::manifest(&p) {
                    Ok(m) => (None, Some(m.bytes())),
                    Err(e) => (Some(e), None),
                },
                Ok(_) => (None, None),
            };
            out.push(BindInfo {
                index: b.index,
                source: b.source,
                read_only: b.read_only,
                refusal,
                bytes,
            });
        }
        fs::create_dir_all(&self.root).map_err(|e| Internal(e.to_string()))?;
        Ok(GuestBinds {
            vmid,
            status,
            binds: out,
            store_free: fsops::free_bytes(&self.root).map_err(|e| Internal(e.to_string()))?,
            margin: self.margin,
            snapshots: self.snapshots(vmid)?,
        })
    }

    pub fn snapshot(&self, vmid: u32, req: &SnapshotRequest) -> Result<SnapshotInfo, AgentError> {
        valid_vmid(vmid)?;
        valid_id(&req.id)?;
        if req.mounts.is_empty() {
            return Err(BadRequest("no bind mounts named".into()));
        }
        let _g = self.guard();
        let dir = self.snap_dir(vmid, &req.id);
        if let Some(m) = self.read_meta(vmid, &req.id)? {
            // Asked again (a caller retrying after a lost answer): the same
            // request gets the same snapshot, anything else is refused.
            let same = m.mounts.len() == req.mounts.len()
                && m.mounts
                    .iter()
                    .zip(&req.mounts)
                    .all(|(a, b)| a.index == b.index && a.source == b.source);
            return if same {
                Ok(m)
            } else {
                Err(Conflict(format!(
                    "snapshot {} exists with other binds",
                    req.id
                )))
            };
        }
        if dir.exists() {
            // Never completed (no meta): the agent stopped mid-copy.
            fs::remove_dir_all(&dir).map_err(|e| Internal(format!("{}: {e}", dir.display())))?;
        }
        self.require_stopped(vmid)?;
        let all = self.guest_binds(vmid)?;
        let mut srcs = Vec::new();
        let mut need = 0u64;
        for m in &req.mounts {
            let p = self.bind_dir(&all, vmid, m.index, &m.source)?;
            let man = fsops::manifest(&p).map_err(Refused)?;
            need = need.saturating_add(man.bytes());
            srcs.push((m, p));
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| Internal(format!("{}: {e}", dir.display())))?;
        let free = fsops::free_bytes(&dir).map_err(|e| Internal(e.to_string()))?;
        if free < need.saturating_add(self.margin) {
            let _ = fs::remove_dir_all(&dir);
            return Err(NoSpace(format!(
                "the store has {free} bytes free; the copy needs {need} plus a margin of {}",
                self.margin
            )));
        }
        let r = self.copy_all(vmid, &req.id, &dir, &srcs);
        if r.is_err() {
            let _ = fs::remove_dir_all(&dir);
        }
        r
    }

    fn copy_all(
        &self,
        vmid: u32,
        id: &str,
        dir: &Path,
        srcs: &[(&concord_core::agent::MountRef, PathBuf)],
    ) -> Result<SnapshotInfo, AgentError> {
        let mut mounts = Vec::new();
        for (m, src) in srcs {
            let dst = dir.join(format!("mp{}", m.index));
            let man = fsops::copy_verified(&self.cp, src, &dst).map_err(Internal)?;
            let json = serde_json::to_vec(&man).map_err(|e| Internal(e.to_string()))?;
            write_atomic(&dir.join(format!("mp{}.manifest.json", m.index)), &json)?;
            tracing::info!(
                vmid,
                id,
                mount = m.index,
                source = %src.display(),
                entries = man.entries.len(),
                bytes = man.bytes(),
                "bind copied"
            );
            mounts.push(MountCopy {
                index: m.index,
                source: m.source.clone(),
                entries: man.entries.len() as u64,
                bytes: man.bytes(),
                manifest_sha256: man.digest(),
            });
        }
        // Started during the copy: the copy may be torn.
        self.require_stopped(vmid)?;
        let meta = SnapshotInfo {
            id: id.into(),
            vmid,
            created: now(),
            mounts,
            replaced: Vec::new(),
            restores: 0,
        };
        self.write_meta(&meta)?;
        tracing::info!(vmid, id, "snapshot complete");
        Ok(meta)
    }

    fn stored_manifest(&self, vmid: u32, id: &str, index: u16) -> Result<Manifest, AgentError> {
        let p = self
            .snap_dir(vmid, id)
            .join(format!("mp{index}.manifest.json"));
        let b = fs::read(&p).map_err(|e| Internal(format!("{}: {e}", p.display())))?;
        serde_json::from_slice(&b).map_err(|e| Internal(format!("{}: {e}", p.display())))
    }

    /// Moves `p` aside as the next free `replaced` sibling and records it.
    fn set_aside(
        &self,
        meta: &mut SnapshotInfo,
        src: &Path,
        p: &Path,
    ) -> Result<PathBuf, AgentError> {
        let mut n = meta.replaced.len() + 1;
        let dst = loop {
            let d = fsops::sibling(src, "replaced", &format!("{}-{n}", meta.id))
                .ok_or_else(|| Internal("bind has no parent".into()))?;
            if fs::symlink_metadata(&d).is_err() {
                break d;
            }
            n += 1;
        };
        fs::rename(p, &dst).map_err(|e| Internal(format!("{}: {e}", p.display())))?;
        meta.replaced.push(dst.display().to_string());
        self.write_meta(meta)?;
        Ok(dst)
    }

    /// Puts every bind of the snapshot back. Each is copied to a sibling of
    /// the bind on its own filesystem, checked against the stored manifest,
    /// and exchanged with the bind in one rename; what it replaced is kept
    /// beside it until the snapshot is deleted.
    pub fn restore(&self, vmid: u32, id: &str) -> Result<SnapshotInfo, AgentError> {
        valid_vmid(vmid)?;
        valid_id(id)?;
        let _g = self.guard();
        let mut meta = self
            .read_meta(vmid, id)?
            .ok_or_else(|| NotFound(format!("no snapshot {id} of guest {vmid}")))?;
        self.require_stopped(vmid)?;
        let all = self.guest_binds(vmid)?;
        let mut targets = Vec::new();
        for m in &meta.mounts {
            let src = self.bind_dir(&all, vmid, m.index, &m.source)?;
            let parent = src
                .parent()
                .ok_or_else(|| Refused(format!("{}: no parent", src.display())))?;
            if !fsops::same_filesystem(parent, &src).map_err(|e| Internal(e.to_string()))? {
                return Err(Refused(format!(
                    "{} is a mount point; it is restored by a rename in its parent, which is another filesystem",
                    src.display()
                )));
            }
            let free = fsops::free_bytes(parent).map_err(|e| Internal(e.to_string()))?;
            if free < m.bytes.saturating_add(self.margin) {
                return Err(NoSpace(format!(
                    "{} has {free} bytes free; restoring needs {} plus a margin of {}",
                    parent.display(),
                    m.bytes,
                    self.margin
                )));
            }
            targets.push((m.index, src));
        }
        for (index, src) in targets {
            let tmp = fsops::sibling(&src, "restore", id)
                .ok_or_else(|| Internal("bind has no parent".into()))?;
            if fs::symlink_metadata(&tmp).is_ok() {
                // Left by a restore cut short; after an exchange it holds
                // the bind's previous content, so it is kept, not deleted.
                self.set_aside(&mut meta, &src, &tmp)?;
            }
            let copy = self.snap_dir(vmid, id).join(format!("mp{index}"));
            let want = self.stored_manifest(vmid, id, index)?;
            fsops::copy_tree(&self.cp, &copy, &tmp).map_err(Internal)?;
            match fsops::manifest(&tmp) {
                Ok(got) if got == want => {}
                other => {
                    let _ = fs::remove_dir_all(&tmp);
                    return Err(Internal(format!(
                        "the restored copy of mp{index} does not match the snapshot ({})",
                        other.err().unwrap_or_else(|| "content differs".into())
                    )));
                }
            }
            fsops::exchange(&tmp, &src)
                .map_err(|e| Internal(format!("exchanging {}: {e}", src.display())))?;
            let kept = self.set_aside(&mut meta, &src, &tmp)?;
            tracing::info!(
                vmid,
                id,
                mount = index,
                source = %src.display(),
                bytes = want.bytes(),
                replaced = %kept.display(),
                "bind restored"
            );
        }
        meta.restores += 1;
        self.write_meta(&meta)?;
        Ok(meta)
    }

    /// Removes the snapshot and what its restores set aside.
    pub fn delete(&self, vmid: u32, id: &str) -> Result<(), AgentError> {
        valid_vmid(vmid)?;
        valid_id(id)?;
        let _g = self.guard();
        let dir = self.snap_dir(vmid, id);
        let meta = self.read_meta(vmid, id)?;
        if meta.is_none() && !dir.exists() {
            return Err(NotFound(format!("no snapshot {id} of guest {vmid}")));
        }
        if let Some(m) = &meta {
            let marker = format!(".concord-replaced-{id}-");
            for r in &m.replaced {
                let p = Path::new(r);
                // Only what this snapshot itself recorded, by its own name.
                let ours = p.is_absolute()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with('.') && n.contains(&marker));
                if !ours {
                    return Err(Internal(format!("{r}: not a path this agent set aside")));
                }
                match fs::symlink_metadata(p) {
                    Ok(_) => fs::remove_dir_all(p).map_err(|e| Internal(format!("{r}: {e}")))?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(Internal(format!("{r}: {e}"))),
                }
            }
        }
        fs::remove_dir_all(&dir).map_err(|e| Internal(format!("{}: {e}", dir.display())))?;
        let _ = fs::remove_dir(self.vm_dir(vmid));
        tracing::info!(vmid, id, "snapshot deleted");
        Ok(())
    }
}
