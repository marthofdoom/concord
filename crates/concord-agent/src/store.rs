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
    bind_source, valid_snapshot_id, BindInfo, GuestBinds, GuestConfigView, MountCopy, PathCheck,
    SnapshotInfo, SnapshotRequest,
};

use crate::fsops::{self, Manifest};
use crate::guest::{binds, host_sources, mapping_paths, Bind, Host};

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
    /// How a bind's xattrs are read when it is listed or snapshotted.
    pub(crate) read_xattrs: fsops::XattrReader,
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
pub(crate) fn write_atomic(p: &Path, data: &[u8]) -> Result<(), AgentError> {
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

/// `p` with symlinks resolved as far as it exists; the rest, which a mount
/// may still create, is appended as written.
fn resolve(p: &str) -> Result<PathBuf, String> {
    let path = Path::new(p);
    if !path.is_absolute() {
        return Err(format!("{p}: not an absolute path"));
    }
    let mut base = path;
    let mut rest = Vec::new();
    loop {
        match fs::canonicalize(base) {
            Ok(c) => {
                let mut out = c;
                for r in rest.iter().rev() {
                    out.push(r);
                }
                return Ok(out);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let name = base
                    .file_name()
                    .ok_or_else(|| format!("{p}: cannot be resolved"))?;
                rest.push(name.to_os_string());
                base = base
                    .parent()
                    .ok_or_else(|| format!("{p}: cannot be resolved"))?;
            }
            Err(e) => return Err(format!("{p}: {e}")),
        }
    }
}

// Component-wise, on resolved paths: guest configs keep paths as typed, and
// `/x/` must reach `/x` here, so these are never compared as strings.
fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// The name of the PVE lock Concord sets while it copies or restores, and
/// the record of it kept so a restarted agent can clear what it left.
const LOCK_RECORD: &str = ".pve-lock";

/// Holds the guest's PVE config lock: PVE refuses to start a locked guest.
/// Dropped on every path out of the operation, including a panic.
struct PveLock<'a> {
    store: &'a Store,
    vmid: u32,
    lock: &'static str,
}

impl Drop for PveLock<'_> {
    fn drop(&mut self) {
        match self.store.host.remove_lock(self.vmid, self.lock) {
            Ok(()) => {
                let _ = fs::remove_file(self.store.vm_dir(self.vmid).join(LOCK_RECORD));
                let _ = fs::remove_dir(self.store.vm_dir(self.vmid));
            }
            // The record stays, so the next operation or start clears it.
            Err(e) => {
                tracing::error!(vmid = self.vmid, lock = self.lock, error = %e, "PVE lock not removed")
            }
        }
    }
}

impl Store {
    pub fn new(root: PathBuf, cp: PathBuf, margin: u64, host: Box<dyn Host>) -> Self {
        Store {
            root,
            cp,
            margin,
            host,
            read_xattrs: fsops::xattrs,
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

    /// The first guest config line or directory mapping that reaches `dir`
    /// (equal, inside or around it), skipping what `skip` accepts. A config
    /// the agent cannot read fully counts as reaching it.
    fn sharer(
        &self,
        dir: &Path,
        skip: impl Fn(u32, &crate::guest::Source, &Path) -> bool,
    ) -> Result<Option<String>, AgentError> {
        for (vmid, conf) in self.host.all_configs().map_err(Internal)? {
            let srcs = match host_sources(&conf) {
                Ok(s) => s,
                Err(e) => {
                    return Ok(Some(format!(
                        "guest {vmid} (its config is not understood: {e})"
                    )))
                }
            };
            for src in srcs {
                let r = match resolve(&src.path) {
                    Ok(r) => r,
                    Err(e) => return Ok(Some(format!("guest {vmid} ({}: {e})", src.key))),
                };
                if overlaps(&r, dir) && !skip(vmid, &src, &r) {
                    return Ok(Some(format!("guest {vmid} ({}: {})", src.key, src.path)));
                }
            }
        }
        // A hookscript can start a virtiofsd that no config line names.
        let vfs = match self.host.virtiofsd_dirs() {
            Ok(v) => v,
            Err(e) => return Ok(Some(format!("a running virtiofsd ({e})"))),
        };
        for d in vfs {
            match resolve(&d) {
                Ok(r) if !overlaps(&r, dir) => {}
                Ok(_) => return Ok(Some(format!("a running virtiofsd (--shared-dir {d})"))),
                Err(e) => return Ok(Some(format!("a running virtiofsd ({d}: {e})"))),
            }
        }
        let maps = match mapping_paths(&self.host.dir_mappings().map_err(Internal)?) {
            Ok(m) => m,
            Err(e) => return Ok(Some(format!("the directory mappings ({e})"))),
        };
        for m in maps {
            match resolve(&m) {
                Ok(r) if !overlaps(&r, dir) => {}
                Ok(_) => return Ok(Some(format!("directory mapping {m} (virtiofs)"))),
                Err(e) => return Ok(Some(format!("directory mapping {m} ({e})"))),
            }
        }
        Ok(None)
    }

    /// Takes the guest's PVE lock for one copy or restore. A record left by
    /// an agent that stopped while holding it is cleared first.
    fn pve_lock(&self, vmid: u32, lock: &'static str) -> Result<PveLock<'_>, AgentError> {
        self.host.config(vmid).map_err(NotFound)?;
        self.clear_stale_lock(vmid)?;
        let dir = self.vm_dir(vmid);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| Internal(format!("{}: {e}", dir.display())))?;
        // Recorded with the config's stamp before the set and again after
        // it: recovery clears the lock only while the config is still the
        // one this set wrote, never one someone else set or re-set since.
        let rec = dir.join(LOCK_RECORD);
        let before = self.host.config_stamp(vmid).map_err(NotFound)?;
        write_atomic(&rec, format!("{lock}\npre {before}\n").as_bytes())?;
        if let Err(e) = self.host.set_lock(vmid, lock) {
            let _ = fs::remove_file(&rec);
            let _ = fs::remove_dir(&dir);
            return Err(Conflict(format!("guest {vmid} cannot be locked: {e}")));
        }
        // From here the guard releases the lock if the record cannot follow.
        let guard = PveLock {
            store: self,
            vmid,
            lock,
        };
        let after = self.host.config_stamp(vmid).map_err(Internal)?;
        write_atomic(&rec, format!("{lock}\nset {after}\n").as_bytes())?;
        Ok(guard)
    }

    fn clear_stale_lock(&self, vmid: u32) -> Result<(), AgentError> {
        let rec = self.vm_dir(vmid).join(LOCK_RECORD);
        let text = match fs::read_to_string(&rec) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(Internal(format!("{}: {e}", rec.display()))),
        };
        let mut lines = text.lines();
        let lock = lines.next().unwrap_or("").trim();
        let stamp = lines.next().and_then(|l| l.split_once(' '));
        // A guest destroyed since has no lock left to clear.
        if self.host.config(vmid).is_ok() {
            let now = self.host.config_stamp(vmid).map_err(Internal)?;
            match stamp {
                Some(("set", s)) if s == now => {
                    self.host.remove_lock(vmid, lock).map_err(|e| {
                        Conflict(format!(
                            "guest {vmid}: clearing the agent's earlier lock: {e}"
                        ))
                    })?;
                    tracing::warn!(vmid, lock, "cleared a PVE lock left by an earlier run");
                }
                // Stopped before the set changed the config: no lock was taken.
                Some(("pre", s)) if s == now => {}
                // The config was written since, so a lock there now may be
                // someone else's (`pct unlock`, then vzdump's `backup`).
                // The record goes; a lock left in place makes the next set
                // fail, which is the safe side.
                _ => tracing::error!(
                    vmid,
                    lock,
                    "guest config changed since the agent's lock; any lock on it is left in place"
                ),
            }
        }
        fs::remove_file(&rec).map_err(|e| Internal(format!("{}: {e}", rec.display())))?;
        let _ = fs::remove_dir(self.vm_dir(vmid));
        Ok(())
    }

    /// At start: an agent that stopped mid-operation left its PVE locks.
    pub fn recover_locks(&self) {
        let Ok(rd) = fs::read_dir(self.root.join("snapshots")) else {
            return;
        };
        for d in rd.flatten() {
            if let Some(vmid) = d.file_name().to_str().and_then(|v| v.parse().ok()) {
                if let Err(e) = self.clear_stale_lock(vmid) {
                    tracing::error!(vmid, error = %e, "stale PVE lock not cleared");
                }
            }
        }
    }

    /// The bind at `index`, if it still has the source the caller expects,
    /// checked as a safe directory that no other guest, and no other bind of
    /// this guest, reaches.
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
        // Either side may carry the trailing slashes PVE keeps as typed: a
        // caller that read `/x/` and a config edited to `/x` since (or the
        // other way) still mean the same directory.
        if bind_source(&b.source) != bind_source(source) {
            return Err(Conflict(format!(
                "mp{index} of guest {vmid} is {}, not {source}",
                b.source
            )));
        }
        let dir = fsops::check_bind_dir(&b.source, &self.root).map_err(Refused)?;
        // A directory another guest also reaches would be copied while that
        // guest may write it, and a restore's rename would leave that guest
        // on the replaced copy, which delete-snapshot later removes. Within
        // this guest, a nested bind's replaced copy would land inside the
        // other bind's live tree. Other sections of this guest's own config
        // may name the same directory: it is still only this guest's.
        let skip = |g: u32, s: &crate::guest::Source, r: &Path| {
            g == vmid && (s.current_mp == Some(index) || (s.current_mp.is_none() && r == dir))
        };
        if let Some(who) = self.sharer(&dir, skip)? {
            return Err(Refused(format!(
                "{} is also reached by {who}; shared or nested binds are not copied",
                dir.display()
            )));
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
                Ok(p) if size.contains(&b.index) => {
                    match fsops::manifest_with(&p, self.read_xattrs) {
                        Ok(m) => (None, Some(m.bytes())),
                        Err(e) => (Some(e), None),
                    }
                }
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

    /// The guest's config as the controller may be told of it: allowlisted keys
    /// only, never `env` (see `config_view`). The caller names the guest by its id;
    /// the file is the host's own. The refusal names the guest, never what is in
    /// its config.
    pub fn config_view(&self, vmid: u32) -> Result<GuestConfigView, AgentError> {
        valid_vmid(vmid)?;
        let text = self.host.config(vmid).map_err(NotFound)?;
        Ok(crate::config_view::view(&text))
    }

    /// Whether the guest's bind `mpN` has its source on this host. The
    /// caller names the guest and the index only; the path is the config's.
    pub fn path_check(&self, vmid: u32, index: u16) -> Result<PathCheck, AgentError> {
        valid_vmid(vmid)?;
        let b = self
            .guest_binds(vmid)?
            .into_iter()
            .find(|b| b.index == index)
            .ok_or_else(|| NotFound(format!("guest {vmid} has no bind mount mp{index}")))?;
        let src = fsops::vet_source(&b.source).map_err(Refused)?;
        let p = Path::new(src);
        let meta = match fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
                // symlink_metadata follows the parents, so a missing leaf under
                // a symlinked directory must be refused here too; otherwise the
                // answer flips to 422 the moment the leaf is created.
                if let Some(anc) = p
                    .ancestors()
                    .skip(1)
                    .find(|a| fs::symlink_metadata(a).is_ok())
                {
                    // A dangling symlink cannot be canonicalized (that would be
                    // a 500), and it is a symlink all the same.
                    if fs::symlink_metadata(anc).is_ok_and(|m| m.file_type().is_symlink()) {
                        return Err(Refused(format!(
                            "{src}: reached through a symlink ({})",
                            anc.display()
                        )));
                    }
                    let canon =
                        fs::canonicalize(anc).map_err(|e| Internal(format!("{src}: {e}")))?;
                    if canon.as_os_str() != anc.as_os_str() {
                        return Err(Refused(format!(
                            "{src}: reached through a symlink ({} resolves to {})",
                            anc.display(),
                            canon.display()
                        )));
                    }
                }
                return Ok(PathCheck {
                    exists: false,
                    path: src.to_string(),
                    is_dir: false,
                    fs_type: None,
                });
            }
            Err(e) => return Err(Internal(format!("{src}: {e}"))),
        };
        if meta.file_type().is_symlink() {
            return Err(Refused(format!("{src}: a symlink")));
        }
        let canon = fs::canonicalize(p).map_err(|e| Internal(format!("{src}: {e}")))?;
        if canon.as_os_str() != p.as_os_str() {
            return Err(Refused(format!(
                "{src}: reached through a symlink (it resolves to {})",
                canon.display()
            )));
        }
        Ok(PathCheck {
            exists: true,
            path: src.to_string(),
            is_dir: meta.is_dir(),
            fs_type: fsops::fs_type(p).ok(),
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
                && m.mounts.iter().zip(&req.mounts).all(|(a, b)| {
                    a.index == b.index && bind_source(&a.source) == bind_source(&b.source)
                });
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
        let _lock = self.pve_lock(vmid, "backup")?;
        self.require_stopped(vmid)?;
        let all = self.guest_binds(vmid)?;
        let mut srcs = Vec::new();
        let mut need = 0u64;
        for m in &req.mounts {
            let p = self.bind_dir(&all, vmid, m.index, &m.source)?;
            let man = fsops::manifest_with(&p, self.read_xattrs).map_err(Refused)?;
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
                // One spelling on disk, whichever the caller sent.
                source: bind_source(&m.source).to_string(),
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
        let _lock = self.pve_lock(vmid, "rollback")?;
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
        // Every copy is made and checked before the first exchange, so a
        // refusal leaves all the binds as they were.
        let mut made: Vec<(u16, PathBuf, PathBuf, u64)> = Vec::new();
        let drop_made = |made: &[(u16, PathBuf, PathBuf, u64)]| {
            for (_, _, tmp, _) in made {
                let _ = fs::remove_dir_all(tmp);
            }
        };
        for (index, src) in targets {
            let tmp = fsops::sibling(&src, "restore", id)
                .ok_or_else(|| Internal("bind has no parent".into()))?;
            if fs::symlink_metadata(&tmp).is_ok() {
                // Left by a restore cut short; after an exchange it holds
                // the bind's previous content, so it is kept, not deleted.
                if let Err(e) = self.set_aside(&mut meta, &src, &tmp) {
                    drop_made(&made);
                    return Err(e);
                }
            }
            let checked = self.restored_copy(vmid, id, index, &src, &tmp);
            match checked {
                Ok(bytes) => made.push((index, src, tmp, bytes)),
                Err(e) => {
                    let _ = fs::remove_dir_all(&tmp);
                    drop_made(&made);
                    return Err(e);
                }
            }
        }
        for (index, src, tmp, bytes) in made {
            fsops::exchange(&tmp, &src)
                .map_err(|e| Internal(format!("exchanging {}: {e}", src.display())))?;
            let kept = self.set_aside(&mut meta, &src, &tmp)?;
            tracing::info!(
                vmid,
                id,
                mount = index,
                source = %src.display(),
                bytes,
                replaced = %kept.display(),
                "bind restored"
            );
        }
        meta.restores += 1;
        self.write_meta(&meta)?;
        // The lock forbids a start; this catches one it could not, such as
        // a start forced past it with skiplock.
        if let Err(e) = self.require_stopped(vmid) {
            return Err(Conflict(format!(
                "{e}; it was started during the restore and may be using the replaced copies {}",
                meta.replaced.join(", ")
            )));
        }
        Ok(meta)
    }

    /// Copies the snapshot of mp`index` to `tmp`, beside the bind `src`, and
    /// checks it: equal to the stored manifest, every entry with the
    /// bcachefs options its directory passes down, and none weaker than the
    /// source had. Returns the bytes copied.
    fn restored_copy(
        &self,
        vmid: u32,
        id: &str,
        index: u16,
        src: &Path,
        tmp: &Path,
    ) -> Result<u64, AgentError> {
        let copy = self.snap_dir(vmid, id).join(format!("mp{index}"));
        let want = self.stored_manifest(vmid, id, index)?;
        fsops::copy_tree(&self.cp, &copy, tmp).map_err(Internal)?;
        let got = fsops::manifest(tmp).and_then(|got| match want.difference(&got) {
            Some(why) => Err(why),
            None => Ok(got),
        });
        let got = got.map_err(|why| {
            Internal(format!(
                "the restored copy of mp{index} does not match the snapshot ({why})"
            ))
        })?;
        fsops::check_inherited(tmp, &got)
            .map_err(|e| Internal(format!("the restored copy of mp{index}: {e}")))?;
        let parent = tmp
            .parent()
            .ok_or_else(|| Internal("bind has no parent".into()))?;
        let fs_default = |name: &str| fsops::fs_option(parent, name);
        let changes = fsops::option_changes(&want, &got, parent, &fs_default)
            .map_err(|e| Refused(format!("mp{index} ({}): {e}", src.display())))?;
        if !changes.is_empty() {
            tracing::warn!(
                vmid,
                id,
                mount = index,
                source = %src.display(),
                changed = changes.len(),
                first = %changes[..changes.len().min(5)].join("; "),
                "the restored bind takes other bcachefs options from the directory it is in"
            );
        }
        Ok(want.bytes())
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
                // A guest started on the replaced inode, or one that binds
                // it since, would lose live data.
                if fs::symlink_metadata(p).is_ok() {
                    let rp = resolve(r).map_err(Internal)?;
                    if let Some(who) = self.sharer(&rp, |_, _, _| false)? {
                        return Err(Conflict(format!(
                            "{r} is reached by {who}; it is not deleted while a guest may use it"
                        )));
                    }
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
