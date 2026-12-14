//! What only root on a host can do for a migration (CON-12): retire or
//! restore the copy Proxmox leaves locked on the source, remove an unfinished
//! copy a stopped migration left on the target, and take a container's shared
//! bind mounts off before a move and put them back after it.
//!
//! **How the agent knows a call is about Concord's move.** Before anything is
//! sent to Proxmox, Concord announces the move to both agents
//! (`PUT /v1/migrations/{id}`). Each agent looks at its own host then and
//! keeps a record under the move's id: the source that the guest is there and
//! not locked, with the shared bind mounts it reads in the guest's config;
//! the target that the VMID is free, in both guest kinds, and that the
//! storages the move will use hold no volume of that VMID. Every later call
//! names the id and is judged against that record and against what the agent
//! reads on the host now:
//!
//! - a source copy is retired or restored only for a guest that was unlocked
//!   when its move was announced and is locked `migrate` now, so the lock is
//!   that move's (or a later one's, which the config digest the caller must
//!   present for a retire tells apart);
//! - a copy is removed from the target only where the VMID was free when the
//!   move was announced, so whatever holds it now arrived since, and only
//!   while it still carries the lock an unfinished arrival carries.
//!
//! A signature from the server would add nothing: the bearer token already
//! says the caller is the server, and the agent has no other key to check
//! one against. What the record adds is the agent's own observation, made
//! before the move, which no later call can supply.
//!
//! **The one place a caller's path is used.** The bind mounts a target adds
//! to an arrived container come from the caller: the lines are in the config
//! of a guest on another host, and there is no channel between two hosts
//! that root on one of them vouches for (Proxmox applies a migrated config as
//! the migration token, which may not set a bind mount, and any key the token
//! may set, anyone with that privilege may set). So the target's agent takes
//! the lines when the move is announced, fixes them in its record, and holds
//! each to its own rules, then and again before it adds them: `shared=1`,
//! only the keys a mount point has, and a source that passes every check a
//! bind source passes elsewhere in the agent (absolute, plain, no symlink on
//! the way, a directory, outside the system trees and the agent's store).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use concord_core::agent::{
    bind_source, valid_snapshot_id, MountLine, MountVerdict, MoveDone, MoveExpect, MoveRecord,
    MoveRole,
};
use serde::{Deserialize, Serialize};

use crate::fsops;
use crate::runner::{CommandRunner, SystemRunner};
use crate::store::AgentError;

use AgentError::*;

/// Records kept at once. Each is a few hundred bytes; the bound only stops a
/// caller that never forgets its moves.
pub const MAX_RECORDS: usize = 1024;
/// A closed record is kept this long, so a repeated call still finds what
/// was done.
const KEEP_CLOSED_SECS: u64 = 30 * 24 * 3600;
const MAX_MOUNTS: usize = 32;
const MAX_STORAGES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Qemu,
    Lxc,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Qemu => "qemu",
            Kind::Lxc => "lxc",
        }
    }

    fn parse(s: &str) -> Option<Kind> {
        match s {
            "qemu" => Some(Kind::Qemu),
            "lxc" => Some(Kind::Lxc),
            _ => None,
        }
    }

    fn cli(self) -> &'static str {
        match self {
            Kind::Qemu => "qm",
            Kind::Lxc => "pct",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    Stopped,
    Running,
    /// A VM's QEMU process that waits for a migration to come in and has not
    /// run the guest (`qmpstatus: inmigrate`).
    Incoming,
}

/// The host as the migration calls use it; a trait so tests need no PVE.
pub trait MoveHost: Send + Sync {
    /// The guest's config file, `None` when this node has no such guest of
    /// that kind.
    fn config(&self, kind: Kind, vmid: u32) -> Result<Option<String>, String>;
    /// The config's digest as Proxmox computes it.
    fn digest(&self, kind: Kind, vmid: u32) -> Result<String, String>;
    fn run_state(&self, kind: Kind, vmid: u32) -> Result<Run, String>;
    /// The UPIDs of this node's running tasks for the guest.
    fn active_tasks(&self, vmid: u32) -> Result<Vec<String>, String>;
    fn set_lock(&self, kind: Kind, vmid: u32, lock: &str) -> Result<(), String>;
    /// Clears the config lock when it is `lock`; fails when it is another.
    fn remove_lock(&self, kind: Kind, vmid: u32, lock: &str) -> Result<(), String>;
    /// Destroys the guest with its volumes. `skiplock` is a VM's only.
    fn destroy(&self, kind: Kind, vmid: u32, skiplock: bool) -> Result<(), String>;
    /// Ends a VM's incoming QEMU process, whatever the config lock.
    fn stop_incoming(&self, vmid: u32) -> Result<(), String>;
    fn start(&self, kind: Kind, vmid: u32) -> Result<(), String>;
    fn set_mounts(&self, vmid: u32, mounts: &[MountLine]) -> Result<(), String>;
    fn delete_mounts(&self, vmid: u32, keys: &[String]) -> Result<(), String>;
    /// The volumes `storage` holds for the guest.
    fn volumes(&self, storage: &str, vmid: u32) -> Result<Vec<String>, String>;
    fn free_volume(&self, volid: &str) -> Result<(), String>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Rec {
    id: String,
    vmid: u32,
    kind: Kind,
    role: MoveRole,
    peer: String,
    created: u64,
    #[serde(default)]
    storages: Vec<String>,
    #[serde(default)]
    mounts: Vec<MountLine>,
    /// Source: the mounts were, or were about to be, taken off the config.
    #[serde(default)]
    detached: bool,
    /// Written before the destroy, so a repeated call after a lost answer
    /// can tell "already gone" from "never there".
    #[serde(default)]
    removing: bool,
    /// What ended the record, and when; a closed record permits nothing.
    #[serde(default)]
    closed: Option<String>,
    #[serde(default)]
    closed_at: Option<u64>,
}

impl Rec {
    fn public(&self) -> MoveRecord {
        MoveRecord {
            id: self.id.clone(),
            vmid: self.vmid,
            kind: self.kind.as_str().into(),
            role: self.role,
            peer: self.peer.clone(),
            created: self.created,
            storages: self.storages.clone(),
            mounts: self.mounts.clone(),
        }
    }
}

pub struct Migrations {
    dir: PathBuf,
    /// The agent's store, which no mount may overlap.
    store_root: PathBuf,
    host: Box<dyn MoveHost>,
    /// One call at a time: they are rare, and each reads before it writes.
    lock: Mutex<()>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn valid_vmid(vmid: u32) -> Result<(), AgentError> {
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
            "migration ids are 1-64 letters, digits and dashes".into(),
        ))
    }
}

/// A PVE storage id (`pve-storage-id`: a letter, then letters, digits, `-`,
/// `_`, `.`, ending in a letter or digit).
fn valid_storage(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=100).contains(&b.len())
        && b[0].is_ascii_alphabetic()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

fn valid_peer(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

/// `mpN` as PVE spells a mount point key: 0 to 255, no leading zero.
fn mp_key(key: &str) -> bool {
    key.strip_prefix("mp").is_some_and(|n| {
        !n.is_empty()
            && n.len() <= 3
            && n.bytes().all(|b| b.is_ascii_digit())
            && !(n.len() > 1 && n.starts_with('0'))
            && n.parse::<u16>().is_ok_and(|i| i <= 255)
    })
}

/// The keys of a mount point's property string (`PVE::LXC::Config`,
/// `$rootfs_desc` and `$mp_desc`).
const MP_KEYS: &[&str] = &[
    "volume",
    "mp",
    "acl",
    "backup",
    "mountoptions",
    "quota",
    "replicate",
    "ro",
    "shared",
    "size",
];

/// A mount point value as its properties, the bare first item being
/// `volume`. `None` when it is not a property string of a mount point.
fn mp_props(value: &str) -> Option<BTreeMap<&str, &str>> {
    let mut out = BTreeMap::new();
    for (i, part) in value.split(',').enumerate() {
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None if i == 0 => ("volume", part),
            None => return None,
        };
        if !MP_KEYS.contains(&k) || out.insert(k, v).is_some() {
            return None;
        }
    }
    Some(out)
}

/// PVE's boolean (`PVE::JSONSchema::parse_boolean`).
fn on(v: Option<&&str>) -> bool {
    v.is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "on" | "yes" | "true"))
}

/// Whether two values of one mount point say the same thing: the same
/// properties, the source compared without trailing slashes.
fn same_mount(a: &str, b: &str) -> bool {
    match (mp_props(a), mp_props(b)) {
        (Some(mut x), Some(mut y)) => {
            let (vx, vy) = (x.remove("volume"), y.remove("volume"));
            vx.map(bind_source) == vy.map(bind_source) && x == y
        }
        _ => false,
    }
}

/// A bind mount line of a config's current section whose source is a host
/// directory (not a volume, not a device), with whether it says `shared=1`.
fn bind_lines(conf: &str) -> Vec<(MountLine, bool)> {
    let mut out = Vec::new();
    for line in conf.lines() {
        if line.starts_with('[') {
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if !mp_key(key) {
            continue;
        }
        let Some(p) = mp_props(value) else {
            // Not readable as a mount point: reported as an unshared bind, so
            // nothing is done to a config the agent does not understand.
            out.push((
                MountLine {
                    key: key.into(),
                    value: value.into(),
                },
                false,
            ));
            continue;
        };
        if p.get("volume").is_some_and(|v| v.starts_with('/')) {
            let shared = on(p.get("shared")) && !p["volume"].starts_with("/dev/");
            out.push((
                MountLine {
                    key: key.into(),
                    value: value.into(),
                },
                shared,
            ));
        }
    }
    out
}

fn conf_lock(conf: &str) -> Option<&str> {
    conf.lines()
        .take_while(|l| !l.starts_with('['))
        .find_map(|l| l.strip_prefix("lock:"))
        .map(str::trim)
}

impl Migrations {
    pub fn new(store_root: PathBuf, host: Box<dyn MoveHost>) -> Self {
        Migrations {
            dir: store_root.join("migrations"),
            store_root,
            host,
            lock: Mutex::new(()),
        }
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn load(&self, id: &str) -> Result<Option<Rec>, AgentError> {
        let p = self.path(id);
        match fs::read(&p) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| Internal(format!("{}: {e}", p.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Internal(format!("{}: {e}", p.display()))),
        }
    }

    fn save(&self, r: &Rec) -> Result<(), AgentError> {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .map_err(|e| Internal(format!("{}: {e}", self.dir.display())))?;
        let data = serde_json::to_vec_pretty(r).map_err(|e| Internal(e.to_string()))?;
        crate::store::write_atomic(&self.path(&r.id), &data)
    }

    fn close(&self, r: &mut Rec, how: &str) -> Result<(), AgentError> {
        r.closed = Some(how.to_string());
        r.closed_at = Some(now());
        self.save(r)
    }

    /// Every record on disk. One that cannot be read is an error: the agent
    /// does not announce a move over a record it cannot judge.
    fn all(&self) -> Result<Vec<Rec>, AgentError> {
        let rd = match fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Internal(format!("{}: {e}", self.dir.display()))),
        };
        let mut out = Vec::new();
        for e in rd {
            let e = e.map_err(|e| Internal(e.to_string()))?;
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(id) = name.strip_suffix(".json") {
                if let Some(r) = self.load(id)? {
                    out.push(r);
                }
            }
        }
        Ok(out)
    }

    /// The open record `id` in `role`, or why there is none.
    fn open(&self, id: &str, role: MoveRole) -> Result<Rec, AgentError> {
        valid_id(id)?;
        let r = self
            .load(id)?
            .ok_or_else(|| NotFound(format!("no move {id} was announced to this agent")))?;
        if r.role != role {
            return Err(Conflict(format!(
                "this host is not the {} of move {id}",
                match role {
                    MoveRole::Source => "source",
                    MoveRole::Target => "target",
                }
            )));
        }
        Ok(r)
    }

    fn conf(&self, kind: Kind, vmid: u32) -> Result<Option<String>, AgentError> {
        self.host.config(kind, vmid).map_err(Internal)
    }

    fn idle(&self, vmid: u32) -> Result<(), AgentError> {
        let t = self.host.active_tasks(vmid).map_err(Internal)?;
        if t.is_empty() {
            Ok(())
        } else {
            Err(Conflict(format!(
                "guest {vmid} has a task running on this host ({})",
                t.join(", ")
            )))
        }
    }

    fn run(&self, kind: Kind, vmid: u32) -> Result<Run, AgentError> {
        self.host.run_state(kind, vmid).map_err(Internal)
    }

    /// The rules a bind mount passes before this agent adds it to a guest.
    fn vet_mount(&self, m: &MountLine) -> Result<PathBuf, String> {
        if !mp_key(&m.key) {
            return Err(format!("{}: not a mount point key", m.key));
        }
        if m.value.len() > 1024 || m.value.chars().any(char::is_control) {
            return Err(format!("{}: not a mount point value", m.key));
        }
        let p = mp_props(&m.value)
            .ok_or_else(|| format!("{}: not a mount point's property string", m.key))?;
        let src = p
            .get("volume")
            .ok_or_else(|| format!("{}: no source", m.key))?;
        if !src.starts_with('/') {
            return Err(format!("{}: {src} is a volume, not a host path", m.key));
        }
        if src.starts_with("/dev/") || *src == "/dev" {
            return Err(format!("{}: {src} is a device", m.key));
        }
        if !on(p.get("shared")) {
            return Err(format!("{}: not marked shared=1", m.key));
        }
        if !p.get("mp").is_some_and(|t| t.starts_with('/')) {
            return Err(format!("{}: no mount path (mp=)", m.key));
        }
        fsops::check_bind_dir(src, &self.store_root)
    }

    /// `POST /v1/mounts/check`: read-only.
    pub fn check_mounts(&self, mounts: &[MountLine]) -> Result<Vec<MountVerdict>, AgentError> {
        if mounts.len() > MAX_MOUNTS {
            return Err(BadRequest(format!("more than {MAX_MOUNTS} mounts")));
        }
        Ok(mounts
            .iter()
            .map(|m| match self.vet_mount(m) {
                Ok(p) => MountVerdict {
                    key: m.key.clone(),
                    refusal: None,
                    fs_type: fsops::fs_type(&p).ok(),
                },
                Err(e) => MountVerdict {
                    key: m.key.clone(),
                    refusal: Some(e),
                    fs_type: None,
                },
            })
            .collect())
    }

    /// Drops closed records past their keep time, then the oldest closed
    /// ones while there are too many.
    fn prune(&self, all: &mut Vec<Rec>) {
        let t = now();
        all.sort_by_key(|r| r.closed_at.unwrap_or(u64::MAX));
        let mut kept = Vec::new();
        let mut over = all.len().saturating_sub(MAX_RECORDS - 1);
        for r in all.drain(..) {
            let old = r
                .closed_at
                .is_some_and(|c| t.saturating_sub(c) > KEEP_CLOSED_SECS);
            if r.closed.is_some() && (old || over > 0) {
                over = over.saturating_sub(1);
                let _ = fs::remove_file(self.path(&r.id));
            } else {
                kept.push(r);
            }
        }
        *all = kept;
    }

    /// `PUT /v1/migrations/{id}`.
    pub fn expect(&self, id: &str, e: &MoveExpect) -> Result<MoveRecord, AgentError> {
        valid_id(id)?;
        valid_vmid(e.vmid)?;
        let kind = Kind::parse(&e.kind).ok_or_else(|| BadRequest("kind is qemu or lxc".into()))?;
        if !valid_peer(&e.peer) {
            return Err(BadRequest("peer is not a host name".into()));
        }
        if e.storages.len() > MAX_STORAGES || !e.storages.iter().all(|s| valid_storage(s)) {
            return Err(BadRequest("storages are PVE storage ids".into()));
        }
        if e.mounts.len() > MAX_MOUNTS {
            return Err(BadRequest(format!("more than {MAX_MOUNTS} mounts")));
        }
        if e.role == MoveRole::Source && !(e.mounts.is_empty() && e.storages.is_empty()) {
            return Err(BadRequest(
                "a source reads its mounts itself and has no storages to name".into(),
            ));
        }
        if !e.mounts.is_empty() && kind != Kind::Lxc {
            return Err(BadRequest("only a container has mount points".into()));
        }
        let _g = self.guard();
        if let Some(r) = self.load(id)? {
            let same = r.closed.is_none()
                && r.vmid == e.vmid
                && r.kind == kind
                && r.role == e.role
                && r.peer == e.peer
                && r.storages == e.storages
                && (e.role == MoveRole::Source || r.mounts == e.mounts);
            return if same {
                Ok(r.public())
            } else {
                Err(Conflict(format!(
                    "move {id} was announced before, as something else or already ended"
                )))
            };
        }
        let mut all = self.all()?;
        self.prune(&mut all);
        if all.len() >= MAX_RECORDS {
            return Err(Refused(format!(
                "{MAX_RECORDS} moves are open on this agent; forget the ones that ended"
            )));
        }
        let mut mounts = e.mounts.clone();
        match e.role {
            MoveRole::Source => {
                let conf = self.conf(kind, e.vmid)?.ok_or_else(|| {
                    NotFound(format!("this host has no {} guest {}", e.kind, e.vmid))
                })?;
                if let Some(l) = conf_lock(&conf) {
                    return Err(Conflict(format!("guest {} is locked ({l})", e.vmid)));
                }
                if kind == Kind::Lxc {
                    mounts = bind_lines(&conf)
                        .into_iter()
                        .filter(|(_, shared)| *shared)
                        .map(|(m, _)| m)
                        .collect();
                }
            }
            MoveRole::Target => {
                for k in [Kind::Qemu, Kind::Lxc] {
                    if self.conf(k, e.vmid)?.is_some() {
                        return Err(Conflict(format!(
                            "VMID {} is taken on this host ({})",
                            e.vmid,
                            k.as_str()
                        )));
                    }
                }
                for s in &e.storages {
                    let v = self.host.volumes(s, e.vmid).map_err(Internal)?;
                    if !v.is_empty() {
                        return Err(Conflict(format!(
                            "storage {s} already holds volumes of VMID {} ({}), which no guest here owns; remove them first",
                            e.vmid,
                            v.join(", ")
                        )));
                    }
                }
                for m in &mounts {
                    self.vet_mount(m).map_err(Refused)?;
                }
                let mut keys: Vec<&str> = mounts.iter().map(|m| m.key.as_str()).collect();
                keys.sort_unstable();
                keys.dedup();
                if keys.len() != mounts.len() {
                    return Err(BadRequest("a mount point key is named twice".into()));
                }
            }
        }
        // A move announced earlier for this guest and never ended has lost
        // its claim: the checks above passed, so the guest is as a new move
        // needs it (unlocked here, or absent here), not as that one left it.
        for mut old in all {
            if old.vmid == e.vmid && old.closed.is_none() {
                self.close(&mut old, &format!("superseded by {id}"))?;
            }
        }
        let r = Rec {
            id: id.to_string(),
            vmid: e.vmid,
            kind,
            role: e.role,
            peer: e.peer.clone(),
            created: now(),
            storages: e.storages.clone(),
            mounts,
            detached: false,
            removing: false,
            closed: None,
            closed_at: None,
        };
        self.save(&r)?;
        tracing::info!(id, vmid = e.vmid, kind = %e.kind, role = ?e.role, peer = %e.peer, mounts = r.mounts.len(), "move announced");
        Ok(r.public())
    }

    fn not_closed(r: &Rec) -> Result<(), AgentError> {
        match &r.closed {
            None => Ok(()),
            Some(how) => Err(Conflict(format!("move {} has ended here ({how})", r.id))),
        }
    }

    /// `POST /v1/migrations/{id}/detach`: takes the shared bind mounts off
    /// the stopped container, so that the config Proxmox sends is one the
    /// target's token may apply.
    pub fn detach(&self, id: &str) -> Result<MoveDone, AgentError> {
        let _g = self.guard();
        let mut r = self.open(id, MoveRole::Source)?;
        Self::not_closed(&r)?;
        if r.kind != Kind::Lxc {
            return Err(BadRequest("only a container has mount points".into()));
        }
        let vmid = r.vmid;
        let conf = self
            .conf(Kind::Lxc, vmid)?
            .ok_or_else(|| NotFound(format!("this host has no container {vmid}")))?;
        if let Some(l) = conf_lock(&conf) {
            return Err(Conflict(format!("container {vmid} is locked ({l})")));
        }
        if self.run(Kind::Lxc, vmid)? != Run::Stopped {
            return Err(Conflict(format!("container {vmid} is not stopped")));
        }
        self.idle(vmid)?;
        let now_there = bind_lines(&conf);
        let mut keys = Vec::new();
        for (m, shared) in &now_there {
            match r.mounts.iter().find(|x| x.key == m.key) {
                Some(x) if *shared && x.value == m.value => keys.push(m.key.clone()),
                _ => {
                    return Err(Conflict(format!(
                        "{} of container {vmid} is not a shared bind mount this move was announced with; the config changed, or the mount is not shared",
                        m.key
                    )))
                }
            }
        }
        if keys.is_empty() {
            return Ok(MoveDone {
                done: if r.detached {
                    "the mounts were already off".into()
                } else {
                    "the container has no bind mount".into()
                },
            });
        }
        // The record first: a crash after the config changed must find it.
        r.detached = true;
        self.save(&r)?;
        self.host
            .delete_mounts(vmid, &keys)
            .map_err(|e| Internal(format!("pct set {vmid} --delete: {e}")))?;
        let after = self
            .conf(Kind::Lxc, vmid)?
            .ok_or_else(|| Internal(format!("container {vmid} is gone")))?;
        if !bind_lines(&after).is_empty() {
            return Err(Internal(format!(
                "container {vmid} still has a bind mount after its removal"
            )));
        }
        tracing::info!(id, vmid, ?keys, "shared mounts detached");
        Ok(MoveDone {
            done: format!("took {} off the config", keys.join(", ")),
        })
    }

    /// Adds every mount of `want` that `conf` lacks; one that is there with
    /// another value is a conflict. Returns the keys it added.
    fn add_mounts(&self, vmid: u32, want: &[MountLine]) -> Result<Vec<String>, AgentError> {
        let conf = self
            .conf(Kind::Lxc, vmid)?
            .ok_or_else(|| NotFound(format!("this host has no container {vmid}")))?;
        let have = |conf: &str, key: &str| -> Option<String> {
            conf.lines()
                .take_while(|l| !l.starts_with('['))
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.trim() == key)
                .map(|(_, v)| v.trim().to_string())
        };
        let mut add = Vec::new();
        for m in want {
            match have(&conf, &m.key) {
                None => add.push(m.clone()),
                Some(v) if same_mount(&v, &m.value) => {}
                Some(_) => {
                    return Err(Conflict(format!(
                        "{} of container {vmid} is set to something else than this move's mount",
                        m.key
                    )))
                }
            }
        }
        if add.is_empty() {
            return Ok(Vec::new());
        }
        self.host
            .set_mounts(vmid, &add)
            .map_err(|e| Internal(format!("pct set {vmid}: {e}")))?;
        let after = self
            .conf(Kind::Lxc, vmid)?
            .ok_or_else(|| Internal(format!("container {vmid} is gone")))?;
        for m in want {
            if !have(&after, &m.key).is_some_and(|v| same_mount(&v, &m.value)) {
                return Err(Internal(format!(
                    "{} of container {vmid} is not what was set",
                    m.key
                )));
            }
        }
        Ok(add.into_iter().map(|m| m.key).collect())
    }

    /// `POST /v1/migrations/{id}/attach`: adds the move's shared bind mounts
    /// to the container that arrived, before it is started.
    pub fn attach(&self, id: &str) -> Result<MoveDone, AgentError> {
        let _g = self.guard();
        let r = self.open(id, MoveRole::Target)?;
        Self::not_closed(&r)?;
        if r.mounts.is_empty() {
            return Ok(MoveDone {
                done: "the move has no mounts to add".into(),
            });
        }
        let vmid = r.vmid;
        let conf = self
            .conf(Kind::Lxc, vmid)?
            .ok_or_else(|| NotFound(format!("container {vmid} has not arrived on this host")))?;
        if let Some(l) = conf_lock(&conf) {
            return Err(Conflict(format!("container {vmid} is locked ({l})")));
        }
        if self.run(Kind::Lxc, vmid)? != Run::Stopped {
            return Err(Conflict(format!(
                "container {vmid} is not stopped; its mounts are added before it starts"
            )));
        }
        self.idle(vmid)?;
        // Again, now: the directory may have gone since the move was announced.
        for m in &r.mounts {
            self.vet_mount(m).map_err(Refused)?;
        }
        let added = self.add_mounts(vmid, &r.mounts)?;
        tracing::info!(id, vmid, ?added, "shared mounts attached");
        Ok(MoveDone {
            done: if added.is_empty() {
                "the mounts were already there".into()
            } else {
                format!("added {}", added.join(", "))
            },
        })
    }

    /// `POST /v1/migrations/{id}/restore`: makes the source's copy the guest
    /// again: unlocks it if the move left it locked `migrate`, puts back the
    /// mounts the move took off, and starts it when asked.
    pub fn restore(&self, id: &str, start: bool) -> Result<MoveDone, AgentError> {
        let _g = self.guard();
        let r = self.open(id, MoveRole::Source)?;
        Self::not_closed(&r)?;
        let (kind, vmid) = (r.kind, r.vmid);
        let conf = self
            .conf(kind, vmid)?
            .ok_or_else(|| NotFound(format!("this host has no {} guest {vmid}", kind.as_str())))?;
        let lock = conf_lock(&conf).map(str::to_string);
        if !matches!(lock.as_deref(), None | Some("migrate")) {
            return Err(Conflict(format!(
                "guest {vmid} is locked ({}), not by a migration",
                lock.unwrap_or_default()
            )));
        }
        let mut did = Vec::new();
        match self.run(kind, vmid)? {
            Run::Stopped => {}
            // Running and unlocked is what a restore ends in; anything else
            // that runs is not a copy a move left behind.
            Run::Running if lock.is_none() => {
                let missing = r.mounts.iter().any(|m| {
                    !bind_lines(&conf)
                        .iter()
                        .any(|(have, _)| have.key == m.key && same_mount(&have.value, &m.value))
                });
                return if missing {
                    Err(Conflict(format!(
                        "guest {vmid} runs without the mounts this move took off"
                    )))
                } else {
                    Ok(MoveDone {
                        done: "the guest is already unlocked and running".into(),
                    })
                };
            }
            _ => {
                return Err(Conflict(format!(
                    "guest {vmid} is locked `migrate` and has a running process; not touched"
                )))
            }
        }
        self.idle(vmid)?;
        if lock.is_some() {
            self.host
                .remove_lock(kind, vmid, "migrate")
                .map_err(|e| Internal(format!("unlocking guest {vmid}: {e}")))?;
            did.push("unlocked it".to_string());
        }
        if kind == Kind::Lxc && !r.mounts.is_empty() {
            let added = self.add_mounts(vmid, &r.mounts)?;
            if !added.is_empty() {
                did.push(format!("put back {}", added.join(", ")));
            }
        }
        if start {
            self.host
                .start(kind, vmid)
                .map_err(|e| Internal(format!("starting guest {vmid}: {e}")))?;
            if self.run(kind, vmid)? != Run::Running {
                return Err(Internal(format!(
                    "guest {vmid} was started and is not running"
                )));
            }
            did.push("started it".to_string());
        }
        tracing::info!(
            id,
            vmid,
            kind = kind.as_str(),
            start,
            ?did,
            "source copy restored"
        );
        Ok(MoveDone {
            done: if did.is_empty() {
                "the copy needed nothing".into()
            } else {
                did.join(", ")
            },
        })
    }

    /// Destroys a stopped guest whose config carries `lock`, and puts the
    /// lock back if a container's destroy fails after its unlock: a copy
    /// that is not the guest any more must not be left startable.
    fn destroy_locked(&self, kind: Kind, vmid: u32, lock: &str) -> Result<(), AgentError> {
        let c = kind.cli();
        match kind {
            // `qm destroy --skiplock`: root's own option (`API2/Qemu.pm`
            // destroy_vm).
            Kind::Qemu => self
                .host
                .destroy(kind, vmid, true)
                .map_err(|e| Internal(format!("{c} destroy {vmid}: {e}"))),
            // `pct destroy` has no skiplock, so the lock is cleared first,
            // only if it is still the one that was read.
            Kind::Lxc => {
                self.host
                    .remove_lock(kind, vmid, lock)
                    .map_err(|e| Internal(format!("unlocking container {vmid}: {e}")))?;
                self.host.destroy(kind, vmid, false).map_err(|e| {
                    let relock = match self.host.set_lock(kind, vmid, lock) {
                        Ok(()) => format!("it was locked `{lock}` again"),
                        Err(e2) => {
                            format!("and it could NOT be locked again ({e2}): it is unlocked")
                        }
                    };
                    Internal(format!("{c} destroy {vmid}: {e}; {relock}"))
                })
            }
        }
    }

    /// `POST /v1/migrations/{id}/retire`: destroys the copy a completed move
    /// left on the source, stopped and locked `migrate`.
    pub fn retire(&self, id: &str, digest: &str) -> Result<MoveDone, AgentError> {
        let _g = self.guard();
        let mut r = self.open(id, MoveRole::Source)?;
        let (kind, vmid) = (r.kind, r.vmid);
        let conf = self.conf(kind, vmid)?;
        if r.closed.as_deref() == Some("retired") && conf.is_none() {
            return Ok(MoveDone {
                done: "the copy was already retired".into(),
            });
        }
        Self::not_closed(&r)?;
        let Some(conf) = conf else {
            // The destroy went through and its answer, or the record of it,
            // was lost.
            if r.removing {
                self.close(&mut r, "retired")?;
                return Ok(MoveDone {
                    done: "the copy was already retired".into(),
                });
            }
            return Err(NotFound(format!(
                "this host has no {} guest {vmid}",
                kind.as_str()
            )));
        };
        if conf_lock(&conf) != Some("migrate") {
            return Err(Conflict(format!(
                "guest {vmid} is not locked `migrate`: it is not a copy a migration left behind"
            )));
        }
        if self.run(kind, vmid)? != Run::Stopped {
            return Err(Conflict(format!("guest {vmid} is not stopped")));
        }
        self.idle(vmid)?;
        let have = self.host.digest(kind, vmid).map_err(Internal)?;
        if digest.is_empty() || !have.eq_ignore_ascii_case(digest) {
            return Err(Conflict(format!(
                "guest {vmid}'s config is not the one the caller read (its digest differs); nothing was removed"
            )));
        }
        r.removing = true;
        self.save(&r)?;
        self.destroy_locked(kind, vmid, "migrate")?;
        if self.conf(kind, vmid)?.is_some() {
            return Err(Internal(format!(
                "guest {vmid} is still there after its destroy"
            )));
        }
        self.close(&mut r, "retired")?;
        tracing::info!(id, vmid, kind = kind.as_str(), "source copy retired");
        Ok(MoveDone {
            done: format!("destroyed the stopped copy of guest {vmid}"),
        })
    }

    /// `POST /v1/migrations/{id}/remove-arrival`: removes what a migration
    /// that was stopped left on this host, the target: the unfinished copy
    /// and the volumes that had arrived for it.
    pub fn remove_arrival(&self, id: &str) -> Result<MoveDone, AgentError> {
        let _g = self.guard();
        let mut r = self.open(id, MoveRole::Target)?;
        let (kind, vmid) = (r.kind, r.vmid);
        if r.closed.as_deref() == Some("removed") {
            return Ok(MoveDone {
                done: "the unfinished copy was already removed".into(),
            });
        }
        Self::not_closed(&r)?;
        let other = match kind {
            Kind::Qemu => Kind::Lxc,
            Kind::Lxc => Kind::Qemu,
        };
        if self.conf(other, vmid)?.is_some() {
            return Err(Conflict(format!(
                "VMID {vmid} is a {} guest here, which this move did not bring",
                other.as_str()
            )));
        }
        self.idle(vmid)?;
        let mut did = Vec::new();
        if let Some(conf) = self.conf(kind, vmid)? {
            // What Proxmox leaves when a migration is stopped: a VM's config
            // locked `migrate`, a container's locked `create`
            // (`API2/Qemu.pm` and `API2/LXC.pm`, `mtunnel`). An arrival that
            // finished is unlocked, and is not this call's to remove.
            let lock = match conf_lock(&conf) {
                Some(l @ ("migrate" | "create")) => l.to_string(),
                other => {
                    return Err(Conflict(format!(
                        "guest {vmid} is {}: it is not an unfinished arrival",
                        other.map_or("not locked".to_string(), |l| format!("locked `{l}`"))
                    )))
                }
            };
            match self.run(kind, vmid)? {
                Run::Stopped => {}
                Run::Incoming => {
                    r.removing = true;
                    self.save(&r)?;
                    self.host
                        .stop_incoming(vmid)
                        .map_err(|e| Internal(format!("qm stop {vmid}: {e}")))?;
                    if self.run(kind, vmid)? != Run::Stopped {
                        return Err(Internal(format!(
                            "VM {vmid}'s incoming process did not stop"
                        )));
                    }
                    did.push("ended its waiting QEMU process".to_string());
                }
                Run::Running => {
                    return Err(Conflict(format!(
                        "guest {vmid} is running here; an unfinished arrival does not run"
                    )))
                }
            }
            r.removing = true;
            self.save(&r)?;
            self.destroy_locked(kind, vmid, &lock)?;
            if self.conf(kind, vmid)?.is_some() {
                return Err(Internal(format!(
                    "guest {vmid} is still there after its destroy"
                )));
            }
            did.push(format!(
                "destroyed the unfinished copy (it was locked `{lock}`)"
            ));
        }
        // An unfinished container names no volume in its config, so what had
        // arrived of them is still on the storage. The storages held none of
        // this VMID when the move was announced, so these are the move's.
        for s in &r.storages {
            for v in self.host.volumes(s, vmid).map_err(Internal)? {
                r.removing = true;
                self.save(&r)?;
                self.host
                    .free_volume(&v)
                    .map_err(|e| Internal(format!("pvesm free {v}: {e}")))?;
                did.push(format!("freed {v}"));
            }
            let left = self.host.volumes(s, vmid).map_err(Internal)?;
            if !left.is_empty() {
                return Err(Internal(format!(
                    "storage {s} still holds {}",
                    left.join(", ")
                )));
            }
        }
        self.close(&mut r, "removed")?;
        tracing::info!(
            id,
            vmid,
            kind = kind.as_str(),
            ?did,
            "unfinished arrival removed"
        );
        Ok(MoveDone {
            done: if did.is_empty() {
                "nothing of the move was left here".into()
            } else {
                did.join(", ")
            },
        })
    }

    /// `DELETE /v1/migrations/{id}`: the move is over; nothing more may be
    /// done under its id. Changes nothing on the host.
    pub fn forget(&self, id: &str) -> Result<(), AgentError> {
        valid_id(id)?;
        let _g = self.guard();
        if let Some(mut r) = self.load(id)? {
            if r.closed.is_none() {
                self.close(&mut r, "forgotten")?;
            }
        }
        Ok(())
    }
}

/// The real host: PVE's own tools, each with a deadline and bounded output.
pub struct PveTools {
    pub lxc_config_dir: PathBuf,
    pub qemu_config_dir: PathBuf,
    pub pct: PathBuf,
    pub qm: PathBuf,
    pub pvesm: PathBuf,
    pub pvesh: PathBuf,
    pub perl: PathBuf,
}

/// For a read, or a config change.
const QUICK: Duration = Duration::from_secs(60);
/// For a start, stop or destroy, which wait on the guest or its storage.
const SLOW: Duration = Duration::from_secs(600);
const MAX_OUT: usize = 256 * 1024;

const DIGEST: &str = "use strict; my ($c, $v) = @ARGV; eval \"require $c\" or die $@; \
    print $c->load_config($v)->{digest};";
const SET_LOCK: &str = "use strict; my ($c, $v, $l) = @ARGV; eval \"require $c\" or die $@; \
    $c->set_lock($v, $l);";
// PVE::AbstractConfig::remove_lock, except that no lock at all is success: a
// repeated call after a lost answer finds it cleared.
const REMOVE_LOCK: &str = "use strict; my ($c, $v, $l) = @ARGV; eval \"require $c\" or die $@; \
    $c->lock_config($v, sub { my $conf = $c->load_config($v); return if !$conf->{lock}; \
    die \"locked ($conf->{lock}), not $l\\n\" if $conf->{lock} ne $l; \
    delete $conf->{lock}; $c->write_config($v, $conf); });";

impl PveTools {
    /// The tools PVE installs beside `pct`.
    pub fn new(lxc_config_dir: PathBuf, pct: PathBuf) -> Self {
        let pve = lxc_config_dir
            .parent()
            .map_or_else(|| PathBuf::from("/etc/pve"), Path::to_path_buf);
        let sbin = pct
            .parent()
            .map_or_else(|| PathBuf::from("/usr/sbin"), Path::to_path_buf);
        PveTools {
            qemu_config_dir: pve.join("qemu-server"),
            lxc_config_dir,
            qm: sbin.join("qm"),
            pvesm: sbin.join("pvesm"),
            pct,
            pvesh: "/usr/bin/pvesh".into(),
            perl: "/usr/bin/perl".into(),
        }
    }

    fn tool(&self, program: &Path, args: &[&str], timeout: Duration) -> Result<String, String> {
        let o = SystemRunner
            .run(program, args, timeout, MAX_OUT)
            .map_err(|e| e.to_string())?;
        if o.ok() {
            Ok(o.stdout)
        } else {
            let msg = o.stderr.trim();
            Err(if msg.is_empty() {
                format!("exit {:?}", o.code)
            } else {
                msg.to_string()
            })
        }
    }

    fn cli(&self, kind: Kind) -> &Path {
        match kind {
            Kind::Qemu => &self.qm,
            Kind::Lxc => &self.pct,
        }
    }

    fn class(kind: Kind) -> &'static str {
        match kind {
            Kind::Qemu => "PVE::QemuConfig",
            Kind::Lxc => "PVE::LXC::Config",
        }
    }

    fn perl(&self, script: &str, kind: Kind, args: &[&str]) -> Result<String, String> {
        let mut a = vec!["-e", script, Self::class(kind)];
        a.extend_from_slice(args);
        self.tool(&self.perl, &a, QUICK)
    }
}

/// `status:` and `qmpstatus:` of `qm status --verbose` / `pct status`.
pub fn parse_run(kind: Kind, text: &str) -> Result<Run, String> {
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .map(str::trim)
    };
    match (field("status: "), kind) {
        (Some("stopped"), _) => Ok(Run::Stopped),
        (Some("running"), Kind::Lxc) => Ok(Run::Running),
        (Some("running"), Kind::Qemu) => Ok(match field("qmpstatus: ") {
            Some("inmigrate") => Run::Incoming,
            _ => Run::Running,
        }),
        (other, _) => Err(format!("unexpected status {other:?}")),
    }
}

/// The guest's disks in a storage's content listing (`pvesh get
/// /nodes/{node}/storage/{id}/content --vmid N`): its images and container
/// volumes. A backup or a template is not a volume a move brings, and an
/// entry that names another owner, or none, is not taken on trust.
pub fn parse_volumes(listing: &str, vmid: u32) -> Result<Vec<String>, String> {
    #[derive(Deserialize)]
    struct Vol {
        volid: String,
        vmid: Option<serde_json::Value>,
        content: Option<String>,
    }
    let all: Vec<Vol> = serde_json::from_str(listing.trim()).map_err(|e| e.to_string())?;
    let want = vmid.to_string();
    Ok(all
        .into_iter()
        .filter(|v| matches!(v.content.as_deref(), Some("images" | "rootdir")))
        .filter(|v| {
            v.vmid.as_ref().is_some_and(|o| match o {
                serde_json::Value::String(s) => *s == want,
                other => other.as_u64() == Some(u64::from(vmid)),
            })
        })
        .map(|v| v.volid)
        .collect())
}

impl MoveHost for PveTools {
    fn config(&self, kind: Kind, vmid: u32) -> Result<Option<String>, String> {
        let dir = match kind {
            Kind::Qemu => &self.qemu_config_dir,
            Kind::Lxc => &self.lxc_config_dir,
        };
        let p = dir.join(format!("{vmid}.conf"));
        match fs::read_to_string(&p) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }

    fn digest(&self, kind: Kind, vmid: u32) -> Result<String, String> {
        let d = self.perl(DIGEST, kind, &[&vmid.to_string()])?;
        let d = d.trim();
        if d.len() == 40 && d.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(d.to_string())
        } else {
            Err("PVE gave no config digest".into())
        }
    }

    fn run_state(&self, kind: Kind, vmid: u32) -> Result<Run, String> {
        let v = vmid.to_string();
        let out = match kind {
            Kind::Qemu => self.tool(&self.qm, &["status", &v, "--verbose", "1"], QUICK),
            Kind::Lxc => self.tool(&self.pct, &["status", &v], QUICK),
        }?;
        parse_run(kind, &out)
    }

    fn active_tasks(&self, vmid: u32) -> Result<Vec<String>, String> {
        let v = vmid.to_string();
        let out = self.tool(
            &self.pvesh,
            &[
                "get",
                "/nodes/localhost/tasks",
                "--source",
                "active",
                "--vmid",
                &v,
                "--output-format",
                "json",
            ],
            QUICK,
        )?;
        #[derive(Deserialize)]
        struct Task {
            upid: String,
            endtime: Option<serde_json::Value>,
        }
        let all: Vec<Task> = serde_json::from_str(out.trim()).map_err(|e| e.to_string())?;
        Ok(all
            .into_iter()
            .filter(|t| t.endtime.is_none())
            .map(|t| t.upid)
            .collect())
    }

    fn set_lock(&self, kind: Kind, vmid: u32, lock: &str) -> Result<(), String> {
        self.perl(SET_LOCK, kind, &[&vmid.to_string(), lock])
            .map(drop)
    }

    fn remove_lock(&self, kind: Kind, vmid: u32, lock: &str) -> Result<(), String> {
        self.perl(REMOVE_LOCK, kind, &[&vmid.to_string(), lock])
            .map(drop)
    }

    fn destroy(&self, kind: Kind, vmid: u32, skiplock: bool) -> Result<(), String> {
        let v = vmid.to_string();
        let mut a = vec!["destroy", v.as_str()];
        if skiplock && kind == Kind::Qemu {
            a.extend(["--skiplock", "1"]);
        }
        self.tool(self.cli(kind), &a, SLOW).map(drop)
    }

    fn stop_incoming(&self, vmid: u32) -> Result<(), String> {
        self.tool(
            &self.qm,
            &["stop", &vmid.to_string(), "--skiplock", "1"],
            SLOW,
        )
        .map(drop)
    }

    fn start(&self, kind: Kind, vmid: u32) -> Result<(), String> {
        self.tool(self.cli(kind), &["start", &vmid.to_string()], SLOW)
            .map(drop)
    }

    fn set_mounts(&self, vmid: u32, mounts: &[MountLine]) -> Result<(), String> {
        let v = vmid.to_string();
        let flags: Vec<String> = mounts.iter().map(|m| format!("--{}", m.key)).collect();
        let mut a = vec!["set", v.as_str()];
        for (f, m) in flags.iter().zip(mounts) {
            a.push(f);
            a.push(&m.value);
        }
        self.tool(&self.pct, &a, QUICK).map(drop)
    }

    fn delete_mounts(&self, vmid: u32, keys: &[String]) -> Result<(), String> {
        self.tool(
            &self.pct,
            &["set", &vmid.to_string(), "--delete", &keys.join(",")],
            QUICK,
        )
        .map(drop)
    }

    fn volumes(&self, storage: &str, vmid: u32) -> Result<Vec<String>, String> {
        let out = self.tool(
            &self.pvesh,
            &[
                "get",
                &format!("/nodes/localhost/storage/{storage}/content"),
                "--vmid",
                &vmid.to_string(),
                "--output-format",
                "json",
            ],
            QUICK,
        )?;
        parse_volumes(&out, vmid)
    }

    fn free_volume(&self, volid: &str) -> Result<(), String> {
        self.tool(&self.pvesm, &["free", volid], SLOW).map(drop)
    }
}

#[cfg(test)]
mod tests;
