//! Replacing a container's OCI image in place (CON-6, CON-7).
//!
//! PVE cannot rebuild a container from a new image while keeping the old
//! one's config, and refuses to move a volume to or from `rootfs`. So the new
//! root filesystem is made the way PVE makes any OCI container, in a scratch
//! container, and then handed over:
//!
//! back up the guest → pull template → create scratch CT → mount its rootfs a second time as
//! `mp200` → `move_volume` that to the guest as an unused volume → delete the
//! scratch CT → one config PUT swapping `rootfs` and parking the old volume →
//! restart → verify.
//!
//! Until the swap nothing of the guest changes but one unused volume, so a
//! failure there is undone by removing what was created. From the swap on the
//! old root volume is parked, never destroyed, and a failure swaps back.
//! Only [`commit`] frees the old volume, and only after a verified update.
//! A journal is on disk before the first change and after every step, so
//! [`recover`] can finish or undo from any point.

mod agent;
mod backup;
mod binds;
mod journal;
mod merge;
#[cfg(test)]
mod tests;

pub use agent::{AgentCallError, BindAgent, HttpAgent};
pub use backup::{BackupJournal, BACKUP_MODE};
pub use binds::{BindJournal, BindPoint};
pub use journal::{
    journal_path, parked_path, peek_journal, protected_path, read_parked, Journal, JournalError,
    Parked, ProtectedBackup, Step,
};

use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use concord_core::agent::{bind_source, MountRef};
use concord_pve::{api_path, wait_for_task, Method, PveApi, PveError};
use serde_json::Value;

use journal::{lock_guest, new_journal_version, write_parked, JournalFile, VolumeStamp};

use crate::layout::{ConfigSource, EnvVisibility, Layout, MountSlot, MountSource};
use crate::pull::{
    platform_or_node, pull_template_named_for, template_name, PullError, PullOptions,
};
use crate::record::{
    update_available, DeployedImage, FileRecords, ImageRecords, RecordError, RecordStore,
    UpdateStatus,
};
use crate::reference::{ImageRef, Platform};
use crate::registry::{ImageResolver, Resolved};

const OPERATION: &str = "oci update";
/// The raw lines PVE derives from the image (`User`, `WorkingDir`,
/// `StopSignal`). The API cannot set raw `lxc.*` lines, so the new image must
/// produce exactly the guest's.
const INIT_KEYS: &[&str] = &[
    "lxc.init.uid",
    "lxc.init.gid",
    "lxc.init.groups",
    "lxc.init.cwd",
    "lxc.signal.halt",
];
/// The scratch container's second view of its own rootfs, which
/// `move_volume` accepts where it refuses `rootfs`.
const SCRATCH_MP: &str = "mp200";
const GIB: u64 = 1 << 30;

/// What an operator said a bind mount holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindClass {
    /// Bulk data that stays where it is on the host.
    Bulk,
    /// Configuration, copied by the host agent while the guest is stopped
    /// and put back on rollback.
    Configuration,
    /// Mounted read-only (`ro=1`), so the guest cannot change it; checked.
    ReadOnly,
}

/// Deliberate failures, for tests and the live forced rollback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Faults {
    /// Stop dead right after the journal records this step, as a crash would.
    pub crash_after: Option<Step>,
    /// Report the new image as failing verification, forcing a rollback.
    pub fail_verify: bool,
    /// Act as an operator would between the preflight and the swap: add a
    /// variable to the guest's env, which the swap must then refuse over.
    pub edit_env_before_swap: bool,
    /// Stop dead at this point of the bind copy or restore.
    pub crash_bind: Option<BindPoint>,
    /// Stop dead just before vzdump is sent, after any room was made under
    /// the protected-backup cap.
    pub crash_before_backup: bool,
    /// Stop dead right after room-making sends an unprotect, before it is
    /// checked or anything else is journaled.
    pub crash_after_unprotect: bool,
}

/// Where the update reports what it is doing while a step takes long.
#[derive(Clone)]
pub struct Progress(pub Arc<dyn Fn(&str) + Send + Sync>);

impl std::fmt::Debug for Progress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Progress")
    }
}

#[derive(Clone, Debug)]
pub struct UpdateOptions {
    pub node: String,
    pub vmid: u32,
    /// The reference to update to; `None` follows the recorded one.
    pub reference: Option<ImageRef>,
    pub journal_dir: PathBuf,
    /// The record file, used when `records` is `None`.
    pub record_path: PathBuf,
    /// Where image records live instead of `record_path` (the server's store).
    pub records: Option<Arc<dyn ImageRecords>>,
    pub template_storage: String,
    /// Templates are named `<prefix><image>-<digest>-<ms>`.
    pub template_prefix: String,
    /// VMIDs the scratch container may take.
    pub scratch_vmids: RangeInclusive<u32>,
    pub scratch_pool: Option<String>,
    /// The storage the update's own backup goes to.
    pub backup_storage: Option<String>,
    /// Rely on an existing backup of the guest no older than this instead
    /// of taking one; without one that recent, a backup is taken anyway.
    pub reuse_backup: Option<Duration>,
    /// How long the backup may run before the update gives up on it.
    pub backup_timeout: Duration,
    /// Bind mount sources by class; an unlisted bind refuses the update.
    pub binds: Vec<(String, BindClass)>,
    /// The host agent of `node`, needed when the guest has configuration
    /// binds.
    pub agent: Option<Arc<dyn BindAgent>>,
    /// Without the old image's config the user's own entrypoint and env
    /// changes cannot be told from the image's; this takes the new image's as
    /// they are.
    pub accept_image_defaults: bool,
    pub poll_interval: Duration,
    pub task_timeout: Duration,
    /// Gap between the two uptime reads that show the guest stays up.
    pub settle: Duration,
    pub faults: Faults,
    pub progress: Option<Progress>,
    /// The node's OCI platform. None reads it from the node's status, which
    /// needs Sys.Audit there; the update token has no such right.
    pub platform: Option<Platform>,
}

impl UpdateOptions {
    pub fn new(node: &str, vmid: u32, journal_dir: PathBuf, record_path: PathBuf) -> Self {
        UpdateOptions {
            node: node.into(),
            vmid,
            reference: None,
            journal_dir,
            record_path,
            records: None,
            template_storage: "local".into(),
            template_prefix: "concord-".into(),
            scratch_vmids: 0..=0,
            scratch_pool: None,
            backup_storage: None,
            reuse_backup: None,
            backup_timeout: Duration::from_secs(6 * 3600),
            binds: Vec::new(),
            agent: None,
            accept_image_defaults: false,
            poll_interval: Duration::from_secs(1),
            task_timeout: Duration::from_secs(30 * 60),
            settle: Duration::from_secs(3),
            faults: Faults::default(),
            progress: None,
            platform: None,
        }
    }

    fn journal_path(&self) -> PathBuf {
        journal_path(&self.journal_dir, &self.node, self.vmid)
    }

    fn records(&self) -> Arc<dyn ImageRecords> {
        match &self.records {
            Some(r) => r.clone(),
            None => FileRecords::shared(&self.record_path),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("refused: {}", .0.join("; "))]
    Refused(Vec<String>),
    #[error("PVE: {0}")]
    Pve(#[from] PveError),
    #[error("{0}")]
    Pull(#[from] PullError),
    #[error("journal: {0}")]
    Journal(#[from] JournalError),
    #[error("image record: {0}")]
    Record(#[from] RecordError),
    #[error("{cause}; undone, the guest is as it was: {}", .undo.join("; "))]
    Undone { cause: String, undo: Vec<String> },
    #[error("{cause}; undoing failed ({undo_error}); the journal is kept, run recover")]
    UndoFailed { cause: String, undo_error: String },
    #[error("{cause}; rolled back to the old image: {}", .notes.join("; "))]
    RolledBack { cause: String, notes: Vec<String> },
    #[error("{cause}; the rollback failed as well, the guest was stopped: {state}")]
    RollbackFailed { cause: String, state: String },
    #[error("stopped deliberately after step {0:?}; the journal is kept")]
    Crashed(Step),
    /// A removal Concord cannot prove is of its own volume; reported, and
    /// the volume left alone.
    #[error("not proven to be Concord's: {0}")]
    Unproven(String),
    #[error("{0}")]
    State(String),
}

impl UpdateError {
    /// A refusal as the error every capability returns for "cannot".
    pub fn not_supported(&self) -> Option<concord_core::Error> {
        match self {
            UpdateError::Refused(r) => Some(concord_core::Error::NotSupported {
                operation: OPERATION,
                reason: r.join("; "),
            }),
            _ => None,
        }
    }
}

fn state(s: impl Into<String>) -> UpdateError {
    UpdateError::State(s.into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The guest runs the new image; the old root volume is parked.
    Verified {
        park_key: String,
        old_volid: String,
        new_volid: String,
        /// The backup the update stands on; never deleted by Concord.
        backup: Option<String>,
        notes: Vec<String>,
    },
    Undone(Vec<String>),
    RolledBack(Vec<String>),
    Committed {
        freed: String,
        backup: Option<String>,
    },
    /// A verified update waits for commit or rollback.
    AwaitingCommit {
        park_key: String,
        old_volid: String,
    },
}

/// What the update would do. Built only when nothing refuses it.
#[derive(Clone, Debug)]
pub struct Plan {
    pub journal: Journal,
    pub notes: Vec<String>,
}

impl Plan {
    pub fn summary(&self) -> Vec<String> {
        let j = &self.journal;
        let mut out = vec![format!("guest {}/{} on {}", j.node, j.vmid, j.reference)];
        match &j.backup {
            Some(b) if b.reused => out.push(format!(
                "reuses backup {} on {}; no new backup",
                b.volid.as_deref().unwrap_or_default(),
                b.storage
            )),
            Some(b) => out.push(format!(
                "would back up to {} first (vzdump, {BACKUP_MODE} mode, protected until the next update's backup, older backups not pruned); nothing changes before it is done",
                b.storage
            )),
            None => {}
        }
        out.extend([
            format!(
                "image {} -> {}",
                j.old_image.platform_digest, j.new_image.platform_digest
            ),
            format!(
                "template {}, scratch CT {} on {}",
                j.new_image.template_volid, j.scratch_vmid, j.storage
            ),
            format!(
                "old root volume parked as {}; the guest is {}",
                j.park_key,
                if j.was_running {
                    "running and will be restarted"
                } else {
                    "stopped and stays stopped"
                }
            ),
        ]);
        if let Some(b) = &j.binds {
            out.push(format!(
                "configuration binds {} copied by the host agent as snapshot {}; the guest is stopped for the copy",
                b.keys(),
                b.snapshot_id
            ));
        }
        out.extend(self.notes.iter().cloned());
        out
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The volume of a mount line: its first item, `volume=` optional.
fn volid_of(line: &str) -> &str {
    let first = line.split(',').next().unwrap_or_default();
    first.strip_prefix("volume=").unwrap_or(first)
}

/// The option `name` of a mount line.
fn line_opt<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split(',')
        .skip(1)
        .find_map(|o| o.strip_prefix(name)?.strip_prefix('='))
}

/// The old rootfs line with the new volume and size; every other option kept.
fn rootfs_line(old: &str, volid: &str, size: &str) -> String {
    let mut out = vec![volid.to_string()];
    out.extend(
        old.split(',')
            .skip(1)
            .filter(|o| !o.starts_with("size=") && !o.starts_with("volume="))
            .map(str::to_string),
    );
    out.push(format!("size={size}"));
    out.join(",")
}

/// PVE's disk size: a number with an optional K/M/G/T suffix, bytes without.
fn parse_size(s: &str) -> Option<u64> {
    let (num, mul) = match s.char_indices().last()? {
        (i, 'K') => (&s[..i], 1u64 << 10),
        (i, 'M') => (&s[..i], 1 << 20),
        (i, 'G') => (&s[..i], 1 << 30),
        (i, 'T') => (&s[..i], 1 << 40),
        _ => (s, 1),
    };
    let n: f64 = num
        .parse()
        .ok()
        .filter(|n: &f64| n.is_finite() && *n >= 0.0)?;
    Some((n * mul as f64).ceil() as u64)
}

/// Whether a volume's name says it belongs to `vmid` (`vm-`, `subvol-`).
fn owned_by(volid: &str, vmid: u32) -> bool {
    let leaf = volid
        .split_once(':')
        .map_or("", |(_, n)| n)
        .rsplit('/')
        .next()
        .unwrap_or_default();
    ["vm-", "subvol-"]
        .iter()
        .any(|p| leaf.starts_with(&format!("{p}{vmid}-")))
}

/// Why the guest cannot run on the configured platform, if it cannot. skopeo
/// pulls the node's own platform whatever is configured, so a wrong setting
/// would record a digest the template does not hold. PVE's `arch` defaults
/// to amd64 and uses the OCI names for amd64 and arm64.
fn arch_mismatch(cfg: &Value, configured: Option<&Platform>) -> Option<String> {
    let p = configured?;
    let arch = text(cfg, "arch").unwrap_or_else(|| "amd64".into());
    (arch != p.architecture).then(|| {
        format!(
            "the guest's arch is {arch} but the target config names the platform {p}; fix the config"
        )
    })
}

/// Why `now` does not prove the volume is the one stamped as `want`, if it
/// does not. A volume Concord cannot prove it created is never removed.
fn unproven(volid: &str, want: Option<&VolumeStamp>, now: Option<&VolumeStamp>) -> Option<String> {
    match (want, now) {
        // Residual: a hand delete and PVE re-creating the same name at the
        // same size within the same second of ctime match here. Stamps have
        // one-second resolution on every storage that reports one.
        (Some(w), Some(n)) if w == n => None,
        (None, _) => Some(format!(
            "no storage stamp was recorded for {volid} (its storage reports no creation time, or the listing failed)"
        )),
        (Some(_), None) => Some(format!(
            "the storage no longer lists {volid} with a creation time"
        )),
        (Some(w), Some(n)) => Some(format!(
            "{volid} now has ctime {} and size {:?}, not the recorded {} and {:?}: a different volume under the same name",
            n.ctime, n.size, w.ctime, w.size
        )),
    }
}

/// Whether PVE can rename (reassign) this volume, from `volume_has_feature`
/// in pve-storage 9: the base plugin (dir, NFS, CIFS, GlusterFS) and BTRFS do
/// raw/qcow2/vmdk but not subvol; LVM raw; LVM-thin, ZFS and RBD all. Proven
/// live: dir raw and LVM-thin. The rest is from source only.
fn rename_supported(storage_type: &str, volid: &str) -> Result<(), String> {
    let leaf = volid.rsplit('/').next().unwrap_or_default();
    let leaf = leaf.split_once(':').map_or(leaf, |(_, n)| n);
    let format = if leaf.starts_with("subvol-") {
        "subvol"
    } else if leaf.ends_with(".qcow2") {
        "qcow2"
    } else if leaf.ends_with(".vmdk") {
        "vmdk"
    } else {
        "raw"
    };
    let ok = match storage_type {
        "dir" | "nfs" | "cifs" | "glusterfs" | "btrfs" => format != "subvol",
        "lvm" => format == "raw",
        "lvmthin" | "zfspool" | "rbd" => true,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "the root volume is {format} on a {storage_type:?} storage, which PVE cannot reassign to another guest"
        ))
    }
}

/// Raw `lxc` lines of a config as PVE's API returns them: `[[key, value]..]`.
fn lxc_lines(cfg: &Value, keys: &[&str]) -> Vec<(String, String)> {
    cfg["lxc"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| Some((p[0].as_str()?.to_string(), p[1].as_str()?.to_string())))
        .filter(|(k, _)| keys.contains(&k.as_str()))
        .collect()
}

fn text(cfg: &Value, key: &str) -> Option<String> {
    match &cfg[key] {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn is_volume_key(k: &str) -> bool {
    let num = |r: &str| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit());
    k == "rootfs"
        || k.strip_prefix("mp").is_some_and(num)
        || k.strip_prefix("unused").is_some_and(num)
}

/// Every `rootfs`, `mpN` and `unusedN` line of a config, sorted by key.
fn vol_lines(cfg: &Value) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = cfg
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| is_volume_key(k))
        .filter_map(|(k, l)| Some((k.clone(), l.as_str()?.to_string())))
        .collect();
    v.sort();
    v
}

/// Keys with a pending change in `GET .../pending`.
fn pending_keys(pending: &Value) -> Vec<String> {
    pending
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e.get("pending").is_some() || e.get("delete").is_some())
        .filter_map(|e| e["key"].as_str().map(str::to_string))
        .collect()
}

fn pending_value<'a>(pending: &'a Value, key: &str) -> Option<&'a str> {
    pending
        .as_array()?
        .iter()
        .find(|e| e["key"].as_str() == Some(key))?
        .get("pending")?
        .as_str()
}

struct Pve<'a> {
    api: &'a dyn PveApi,
    node: &'a str,
    poll: Duration,
    timeout: Duration,
}

impl Pve<'_> {
    fn path(&self, rest: &[&str]) -> Result<String, PveError> {
        let mut s = vec!["nodes", self.node];
        s.extend_from_slice(rest);
        api_path(&s)
    }

    async fn get(&self, rest: &[&str], q: &[(&str, String)]) -> Result<Value, PveError> {
        self.api.request(Method::Get, &self.path(rest)?, q).await
    }

    /// Sends a write and waits for its task, if it started one.
    async fn send(&self, m: Method, rest: &[&str], p: &[(&str, String)]) -> Result<(), PveError> {
        let done = self.api.request(m, &self.path(rest)?, p).await?;
        let Some(upid) = done.as_str().filter(|s| s.starts_with("UPID:")) else {
            return Ok(());
        };
        wait_for_task(self.api, self.node, upid, self.poll, self.timeout)
            .await?
            .into_result(upid, self.timeout)
    }

    /// The config without pending values merged in.
    async fn config(&self, vmid: u32) -> Result<Value, PveError> {
        let v = vmid.to_string();
        self.get(&["lxc", &v, "config"], &[("current", "1".into())])
            .await
    }

    async fn pending(&self, vmid: u32) -> Result<Value, PveError> {
        self.get(&["lxc", &vmid.to_string(), "pending"], &[]).await
    }

    async fn status(&self, vmid: u32) -> Result<(String, u64), PveError> {
        let s = self
            .get(&["lxc", &vmid.to_string(), "status", "current"], &[])
            .await?;
        Ok((
            s["status"].as_str().unwrap_or_default().to_string(),
            s["uptime"].as_u64().unwrap_or(0),
        ))
    }

    async fn put(&self, vmid: u32, p: &[(&str, String)]) -> Result<(), PveError> {
        self.send(Method::Put, &["lxc", &vmid.to_string(), "config"], p)
            .await
    }

    async fn guest_post(
        &self,
        vmid: u32,
        sub: &[&str],
        p: &[(&str, String)],
    ) -> Result<(), PveError> {
        let v = vmid.to_string();
        let mut rest = vec!["lxc", v.as_str()];
        rest.extend_from_slice(sub);
        self.send(Method::Post, &rest, p).await
    }

    /// `GET /cluster/nextid?vmid=` answers only for an unused VMID.
    async fn vmid_free(&self, vmid: u32) -> Result<bool, PveError> {
        let path = api_path(&["cluster", "nextid"])?;
        match self
            .api
            .request(Method::Get, &path, &[("vmid", vmid.to_string())])
            .await
        {
            Ok(_) => Ok(true),
            Err(PveError::Http { status: 400, .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn template_present(&self, storage: &str, volid: &str) -> Result<bool, PveError> {
        let list = self
            .get(
                &["storage", storage, "content"],
                &[("content", "vztmpl".into())],
            )
            .await?;
        Ok(list
            .as_array()
            .is_some_and(|a| a.iter().any(|e| e["volid"].as_str() == Some(volid))))
    }

    /// The storage's stamp for `volid`, owned by `vmid`; None when the
    /// listing fails, leaves it out or gives no ctime.
    async fn stamp(&self, vmid: u32, volid: &str) -> Option<VolumeStamp> {
        let (storage, _) = volid.split_once(':')?;
        let listed = self
            .get(
                &["storage", storage, "content"],
                &[("vmid", vmid.to_string())],
            )
            .await
            .ok()?;
        let e = listed
            .as_array()?
            .iter()
            .find(|e| e["volid"].as_str() == Some(volid))?;
        Some(VolumeStamp {
            ctime: e["ctime"].as_u64()?,
            size: e["size"].as_u64(),
        })
    }
}

/// The description every update's scratch container is created with, and
/// what deleting one checks first. Public so a caller can tell a scratch
/// container made for a guest by a run it holds no journal of.
pub fn scratch_marker(node: &str, vmid: u32) -> String {
    format!("concord-oci-update scratch for {node}/{vmid}")
}

fn pve<'a>(api: &'a dyn PveApi, o: &'a UpdateOptions) -> Pve<'a> {
    Pve {
        api,
        node: &o.node,
        poll: o.poll_interval,
        timeout: o.task_timeout,
    }
}

/// Whether the token that reads the config also holds `VM.Config.Options`:
/// without it PVE leaves `env` out, which looks like there being none.
async fn env_visibility(p: &Pve<'_>, vmid: u32) -> Result<EnvVisibility, PveError> {
    let path = api_path(&["access", "permissions"])?;
    let perms = p
        .api
        .request(Method::Get, &path, &[("path", format!("/vms/{vmid}"))])
        .await?;
    let has = perms
        .as_object()
        .is_some_and(|m| m.values().any(|v| v.get("VM.Config.Options").is_some()));
    Ok(if has {
        EnvVisibility::Established
    } else {
        EnvVisibility::Unknown
    })
}

/// Everything that stops the update, all at once, or the plan. Changes nothing.
pub async fn preflight(
    api: &dyn PveApi,
    resolver: &dyn ImageResolver,
    o: &UpdateOptions,
) -> Result<Plan, UpdateError> {
    let p = pve(api, o);
    let mut why: Vec<String> = Vec::new();
    let mut notes = Vec::new();
    let jpath = o.journal_path();
    if jpath.exists() {
        why.push(format!(
            "an update journal exists ({}); recover, commit or roll it back first",
            jpath.display()
        ));
    }
    let record = o.records().get(&o.node, o.vmid)?;

    let cfg = p.config(o.vmid).await?;
    why.extend(arch_mismatch(&cfg, o.platform.as_ref()));
    let pending = p.pending(o.vmid).await?;
    let env = env_visibility(&p, o.vmid).await?;
    let layout = match Layout::parse(ConfigSource {
        config: &cfg,
        pending: Some(&pending),
        env,
    }) {
        Ok(l) => Some(l),
        Err(r) => {
            why.push(format!("the config cannot be carried over: {r}"));
            None
        }
    };

    let mut rootfs: Option<(String, String, u64)> = None;
    let mut backup_plan = None;
    let mut park_key = None;
    let mut config_binds: Vec<MountRef> = Vec::new();
    let mut bind_plan = None;
    // A source given two classes would otherwise take whichever came first,
    // so a bind named both bulk and configuration would go uncopied.
    let mut contradicted: Vec<&str> = Vec::new();
    for (i, (s, c)) in o.binds.iter().enumerate() {
        let s = bind_source(s);
        if contradicted.contains(&s) {
            continue;
        }
        if o.binds[..i]
            .iter()
            .any(|(t, d)| bind_source(t) == s && d != c)
        {
            contradicted.push(s);
            why.push(format!(
                "bind source {s} is given two different classes; name it once, as bulk, read-only or configuration"
            ));
        }
    }
    if let Some(l) = &layout {
        if l.flag("protection") == Some(true) {
            why.push("the guest is protected; PVE refuses to change its volumes".into());
        }
        if l.raw_lxc().iter().any(|r| r.key == "lxc.idmap") {
            why.push("the guest has an lxc.idmap line; a new rootfs would need its ownership shifted, which the API cannot do".into());
        }
        for m in l.mounts() {
            let key = m.slot.key();
            match (&m.slot, &m.source) {
                (MountSlot::Rootfs, MountSource::Volume(v)) => {
                    let volid = format!("{}:{}", v.storage.expose(), v.volume.expose());
                    match m.size().and_then(parse_size).filter(|s| *s > 0) {
                        Some(size) => {
                            rootfs = Some((volid, m.property.raw().expose().to_string(), size))
                        }
                        None => why.push(
                            "the root volume has no size; PVE cannot make a new one to match"
                                .into(),
                        ),
                    }
                }
                (MountSlot::Rootfs, _) => why.push("the root filesystem is not a volume".into()),
                (MountSlot::Mp(_), MountSource::Volume(_)) => {
                    if m.backup() != Some(true) {
                        why.push(format!("{key} is left out of backups (backup=1 is not set), so the update's backup would not protect it"));
                    }
                }
                (MountSlot::Mp(i), MountSource::Bind(src) | MountSource::Device(src)) => {
                    let ro = m.property.flag("ro") == Some(true);
                    // PVE keeps the source as typed, so `/x/` in the config and
                    // `/x` on the command line (or the other way) are one bind.
                    let src = bind_source(src.expose());
                    if contradicted.contains(&src) {
                        continue;
                    }
                    match o.binds.iter().find(|(s, _)| bind_source(s) == src).map(|(_, c)| *c) {
                        Some(BindClass::Bulk) => {}
                        Some(BindClass::ReadOnly) if ro => {}
                        Some(BindClass::ReadOnly) => why.push(format!(
                            "{key} was classified read-only but is not mounted with ro=1"
                        )),
                        Some(BindClass::Configuration) if matches!(m.source, MountSource::Device(_)) => why.push(format!(
                            "{key} is a device mount; the host agent copies directories only"
                        )),
                        Some(BindClass::Configuration) => config_binds.push(MountRef {
                            index: *i,
                            source: src.to_string(),
                        }),
                        // Nothing the guest can write needs a copy.
                        None if ro => {}
                        None => why.push(format!(
                            "{key} is a bind mount nobody classified; classify its source as bulk or configuration"
                        )),
                    }
                }
            }
        }
        let used: Vec<u16> = l.unused().map(|(n, _)| n).collect();
        park_key = (0..=255u16)
            .find(|n| !used.contains(n))
            .map(|n| format!("unused{n}"));
        if park_key.is_none() {
            why.push("every unusedN slot is taken".into());
        }
        bind_plan = binds::plan(o, std::mem::take(&mut config_binds), &mut why).await;
    }

    let (status, _) = p.status(o.vmid).await?;
    let was_running = status == "running";

    if let Some((volid, _, size)) = &rootfs {
        let storage = volid.split(':').next().unwrap_or_default();
        let list = p.get(&["storage"], &[]).await?;
        match list
            .as_array()
            .into_iter()
            .flatten()
            .find(|s| s["storage"].as_str() == Some(storage))
        {
            None => why.push(format!(
                "the root storage {storage:?} is not visible to this token"
            )),
            Some(s) => {
                if let Err(e) = rename_supported(s["type"].as_str().unwrap_or_default(), volid) {
                    why.push(e);
                }
                let avail = s["avail"].as_u64().unwrap_or(0);
                if avail < *size {
                    why.push(format!(
                        "the root storage has {avail} bytes free; the new root volume needs {size}"
                    ));
                }
            }
        }
        let guest = backup::guest_name(&cfg, o.vmid);
        backup_plan = backup::plan(&p, o, &list, &guest, &mut why, &mut notes).await;
    }

    let mut new: Option<Resolved> = None;
    let mut old_known = false;
    match &record {
        None => {
            why.push("the guest is not adopted: Concord has no record of the image it runs".into())
        }
        Some(rec) => {
            let follow: Option<ImageRef> = match &o.reference {
                Some(r) => Some(r.clone()),
                None => rec.reference.parse().ok(),
            };
            let platform = platform_or_node(api, &o.node, o.platform.as_ref()).await?;
            match follow {
                None => why.push("the recorded reference does not parse".into()),
                Some(image) => {
                    let r = resolver
                        .resolve(&image, &platform)
                        .await
                        .map_err(PullError::from)?;
                    match update_available(Some(rec), &r) {
                        UpdateStatus::Available { .. } => {}
                        UpdateStatus::DifferentReference
                            if r.platform_digest != rec.platform_digest =>
                        {
                            notes.push(format!("switching from {} to {}", rec.reference, image));
                        }
                        UpdateStatus::UpToDate | UpdateStatus::DifferentReference => why.push(
                            "no update: the reference resolves to the image the guest runs".into(),
                        ),
                        UpdateStatus::NotAdopted => why.push("the guest is not adopted".into()),
                    }
                    let mut old_ref: ImageRef = rec.reference.parse().unwrap_or(image.clone());
                    old_ref.digest = Some(rec.platform_digest.clone());
                    let old = resolver
                        .resolve(&old_ref, &platform)
                        .await
                        .ok()
                        .filter(|o| o.config_digest == rec.config_digest);
                    match &old {
                        Some(old) => {
                            old_known = true;
                            for (what, a, b) in [
                                ("User", &old.config.user, &r.config.user),
                                ("WorkingDir", &old.config.working_dir, &r.config.working_dir),
                                ("StopSignal", &old.config.stop_signal, &r.config.stop_signal),
                            ] {
                                if a != b {
                                    why.push(format!("the new image changes {what} ({a:?} -> {b:?}); PVE writes it as a raw lxc line, which the API cannot change"));
                                }
                            }
                        }
                        None if o.accept_image_defaults => notes.push(
                            "the old image's config is unknown: the guest takes the new image's entrypoint and environment as they are".into(),
                        ),
                        None => why.push("the old image's config cannot be fetched, so your own entrypoint and environment changes cannot be told from the image's; accept the new image's defaults explicitly to go on".into()),
                    }
                    if let Some(l) = &layout {
                        for v in &r.config.volumes {
                            let covered = l.mounts().iter().any(|m| {
                                m.slot != MountSlot::Rootfs && {
                                    let t = m.target().trim_end_matches('/');
                                    v.trim_end_matches('/') == t || v.starts_with(&format!("{t}/"))
                                }
                            });
                            if !covered {
                                why.push(format!("the image declares the volume {v:?} and no mount point covers it; its data lives in the root filesystem and would be lost"));
                            }
                        }
                    }
                    new = Some(r);
                }
            }
        }
    }

    let mut scratch = None;
    for id in o.scratch_vmids.clone() {
        if id != o.vmid && p.vmid_free(id).await? {
            scratch = Some(id);
            break;
        }
    }
    if scratch.is_none() {
        why.push("no VMID is free in the scratch range".into());
    }

    if !why.is_empty() {
        return Err(UpdateError::Refused(why));
    }
    let (Some((old_volid, old_rootfs, size)), Some(new), Some(rec), Some(park_key), Some(scratch)) =
        (rootfs, new, record, park_key, scratch)
    else {
        return Err(state("preflight lost track of a checked value"));
    };
    let _ = size;
    let storage = old_volid.split(':').next().unwrap_or_default().to_string();
    let name = template_name(&o.template_prefix, &new.reference, &new.platform_digest);
    let template_volid = format!("{}:vztmpl/{name}.tar", o.template_storage);
    let unused_before = layout
        .iter()
        .flat_map(|l| l.unused())
        .map(|(n, v)| {
            (
                format!("unused{n}"),
                format!("{}:{}", v.storage.expose(), v.volume.expose()),
            )
        })
        .collect();
    for e in read_parked(&parked_path(&o.journal_dir, &o.node, o.vmid))? {
        notes.push(format!(
            "{} ({}) is still parked from an earlier rollback; `oci discard-parked` frees it",
            e.volid, e.key
        ));
    }
    let mut wanted = new.reference.clone();
    wanted.digest = None;
    if !old_known {
        notes.push("the old image config was not available".into());
    }
    Ok(Plan {
        journal: Journal {
            version: new_journal_version(),
            node: o.node.clone(),
            vmid: o.vmid,
            reference: wanted.to_string(),
            old_image: rec,
            new_image: DeployedImage::from_resolved(&new, &template_volid, now_secs()),
            scratch_vmid: scratch,
            storage,
            template_storage: o.template_storage.clone(),
            marker: scratch_marker(&o.node, o.vmid),
            new_size: None,
            old_rootfs,
            old_volid,
            old_entrypoint: text(&cfg, "entrypoint"),
            old_env: text(&cfg, "env"),
            unused_before,
            plan_volumes: vol_lines(&cfg),
            was_running,
            new_entrypoint: None,
            new_env: None,
            park_key,
            new_volid: None,
            new_rootfs: None,
            new_stamp: None,
            step: Step::Planned,
            error: None,
            binds: bind_plan,
            backup: backup_plan,
        },
        notes,
    })
}

/// Whether PVE has taken the swap: applied, pending a restart, or not at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Swap {
    NotTaken,
    Pending,
    Applied,
}

struct Ctx<'a> {
    p: Pve<'a>,
    api: &'a dyn PveApi,
    resolver: &'a dyn ImageResolver,
    o: &'a UpdateOptions,
    file: Option<JournalFile>,
    j: Journal,
}

impl Ctx<'_> {
    fn save(&mut self, step: Step) -> Result<(), UpdateError> {
        let moved = self.j.step != step;
        self.j.step = step;
        if let Some(f) = &self.file {
            f.write(&self.j)?;
        }
        if moved {
            self.progress(step.describe());
        }
        if self.o.faults.crash_after == Some(step) {
            return Err(UpdateError::Crashed(step));
        }
        Ok(())
    }

    fn backup_volid(&self) -> Option<String> {
        self.j.backup.as_ref().and_then(|b| b.volid.clone())
    }

    fn finish(&mut self) -> Result<(), UpdateError> {
        if let Some(f) = self.file.take() {
            f.finish()?;
        }
        Ok(())
    }

    fn put_record(&self, image: &DeployedImage) -> Result<(), UpdateError> {
        self.o.records().put(&self.j.node, self.j.vmid, image)?;
        Ok(())
    }

    fn pull_opts(&self) -> PullOptions {
        PullOptions {
            poll_interval: self.o.poll_interval,
            timeout: self.o.task_timeout,
        }
    }

    async fn swap_state(&self) -> Result<Swap, UpdateError> {
        let Some(new) = &self.j.new_volid else {
            return Ok(Swap::NotTaken);
        };
        let cfg = self.p.config(self.j.vmid).await?;
        if text(&cfg, "rootfs").as_deref().map(volid_of) == Some(new.as_str()) {
            return Ok(Swap::Applied);
        }
        let pending = self.p.pending(self.j.vmid).await?;
        if pending_value(&pending, "rootfs").map(volid_of) == Some(new.as_str()) {
            return Ok(Swap::Pending);
        }
        Ok(Swap::NotTaken)
    }

    /// Everything up to the swap. Any failure here is undone by the caller.
    async fn prepare(&mut self) -> Result<(), UpdateError> {
        self.take_backup().await?;
        let image: ImageRef = self
            .j
            .reference
            .parse()
            .map_err(|_| state("the journal's reference does not parse"))?;
        let name = self
            .j
            .new_image
            .template_volid
            .rsplit('/')
            .next()
            .and_then(|n| n.strip_suffix(".tar"))
            .unwrap_or_default()
            .to_string();
        let pulled = pull_template_named_for(
            self.api,
            self.resolver,
            &self.j.node,
            &self.j.template_storage,
            &image,
            self.o.platform.as_ref(),
            &name,
            self.pull_opts(),
        )
        .await?;
        if pulled.resolved.platform_digest != self.j.new_image.platform_digest
            || pulled.volid != self.j.new_image.template_volid
        {
            return Err(state("the tag moved between the preflight and the pull"));
        }
        self.save(Step::Pulled)?;

        let t_cfg = self.p.config(self.j.vmid).await?;
        let s = self.j.scratch_vmid;
        let gib = parse_size(line_opt(&self.j.old_rootfs, "size").unwrap_or("0"))
            .unwrap_or(0)
            .div_ceil(GIB)
            .max(1);
        let mut create = vec![
            ("vmid", s.to_string()),
            ("ostemplate", self.j.new_image.template_volid.clone()),
            ("rootfs", format!("{}:{gib}", self.j.storage)),
            (
                "unprivileged",
                text(&t_cfg, "unprivileged").unwrap_or_else(|| "0".into()),
            ),
            (
                "hostname",
                text(&t_cfg, "hostname").unwrap_or_else(|| "concord-scratch".into()),
            ),
            ("description", self.j.marker.clone()),
        ];
        if let Some(pool) = &self.o.scratch_pool {
            create.push(("pool", pool.clone()));
        }
        self.save(Step::ScratchCreating)?;
        self.p.send(Method::Post, &["lxc"], &create).await?;
        self.save(Step::ScratchCreated)?;

        let s_cfg = self.p.config(s).await?;
        if text(&s_cfg, "description").as_deref().map(str::trim) != Some(self.j.marker.as_str()) {
            return Err(state(
                "the scratch container does not carry Concord's marker",
            ));
        }
        let t_init = lxc_lines(&t_cfg, INIT_KEYS);
        let s_init = lxc_lines(&s_cfg, INIT_KEYS);
        if t_init != s_init {
            return Err(UpdateError::Refused(vec![format!(
                "the new image gives different user, working directory or stop signal lines ({:?} -> {:?}); the API cannot change raw lxc lines",
                t_init.iter().map(|(k, _)| k).collect::<Vec<_>>(),
                s_init.iter().map(|(k, _)| k).collect::<Vec<_>>()
            )]));
        }
        if text(&t_cfg, "cmode") != text(&s_cfg, "cmode") {
            return Err(UpdateError::Refused(vec![
                "the new image changes the console mode (a system container became an application one, or back)".into(),
            ]));
        }
        let s_ep = text(&s_cfg, "entrypoint");
        let s_env = text(&s_cfg, "env");
        let platform = platform_or_node(self.api, &self.j.node, self.o.platform.as_ref()).await?;
        let mut new_ref = image.clone();
        new_ref.digest = Some(self.j.new_image.platform_digest.clone());
        let new_cfg = self
            .resolver
            .resolve(&new_ref, &platform)
            .await
            .map_err(PullError::from)?;
        if merge::render_entrypoint(&new_cfg.config) != s_ep
            || merge::render_env(&new_cfg.config) != s_env
        {
            return Err(UpdateError::Refused(vec![
                "PVE rendered the new image's entrypoint or environment differently from Concord; the merge would be wrong".into(),
            ]));
        }
        let old_image = match self.old_image_config(&image, &platform).await {
            Some(c) => (merge::render_entrypoint(&c), merge::render_env(&c)),
            None if self.o.accept_image_defaults => (self.j.old_entrypoint.clone(), self.j.old_env.clone()),
            None => {
                return Err(UpdateError::Refused(vec![
                    "the old image's config is no longer available; accept the new image's defaults explicitly to go on".into(),
                ]))
            }
        };
        let merged = merge::merge(
            (old_image.0.as_deref(), old_image.1.as_deref()),
            (self.j.old_entrypoint.as_deref(), self.j.old_env.as_deref()),
            (s_ep.as_deref(), s_env.as_deref()),
        );
        self.j.new_entrypoint = merged.entrypoint;
        self.j.new_env = merged.env;
        let s_rootfs =
            text(&s_cfg, "rootfs").ok_or_else(|| state("the scratch container has no rootfs"))?;
        self.j.new_size = line_opt(&s_rootfs, "size").map(str::to_string);
        let s_vol = volid_of(&s_rootfs).to_string();
        if !owned_by(&s_vol, s) {
            return Err(state(
                "the scratch rootfs is not named for the scratch container",
            ));
        }
        self.save(Step::ScratchCreated)?;

        self.p
            .put(s, &[(SCRATCH_MP, format!("{s_vol},mp=/concord-move"))])
            .await?;
        self.save(Step::ScratchMounted)?;

        // Both digests: PVE then refuses the move if either config changed
        // since these reads, instead of moving onto a key an operator just
        // filled.
        let s_cfg = self.p.config(s).await?;
        let t_cfg = self.p.config(self.j.vmid).await?;
        if t_cfg.get(&self.j.park_key).is_some() {
            return Err(UpdateError::Refused(vec![format!(
                "{} of the guest was taken since the preflight",
                self.j.park_key
            )]));
        }
        self.save(Step::Moving)?;
        let sent = self
            .p
            .guest_post(
                s,
                &["move_volume"],
                &[
                    ("volume", SCRATCH_MP.into()),
                    ("target-vmid", self.j.vmid.to_string()),
                    ("target-volume", self.j.park_key.clone()),
                    ("digest", text(&s_cfg, "digest").unwrap_or_default()),
                    ("target-digest", text(&t_cfg, "digest").unwrap_or_default()),
                ],
            )
            .await;
        // Read back whether or not the answer came: when PVE moved the volume
        // and only the answer was lost, this read, seconds after the move, is
        // the proof undo needs. A crash before it leaves undo without one.
        let t_cfg = self.p.config(self.j.vmid).await?;
        let got = text(&t_cfg, &self.j.park_key)
            .map(|l| volid_of(&l).to_string())
            .filter(|v| owned_by(v, self.j.vmid) && !self.protected(v));
        let done = match &sent {
            Ok(()) => true,
            Err(_) => {
                let sc = self.p.config(s).await.ok();
                t_cfg.get("lock").is_none()
                    && sc.is_some_and(|c| c.get("lock").is_none() && c.get(SCRATCH_MP).is_none())
            }
        };
        if let (Some(v), true) = (&got, done) {
            self.j.new_stamp = self.p.stamp(self.j.vmid, v).await;
            self.j.new_volid = Some(v.clone());
            self.save(Step::Moving)?;
        }
        sent?;
        let new_volid =
            got.ok_or_else(|| state("after the move the guest does not hold the new volume"))?;
        let size = self
            .j
            .new_size
            .clone()
            .ok_or_else(|| state("the new volume has no size"))?;
        self.j.new_rootfs = Some(rootfs_line(&self.j.old_rootfs, &new_volid, &size));
        // Nothing writes the volume until the swap, so the stamp stays valid
        // for undo; a rollback stamps it again once the guest is off it.
        self.save(Step::Moved)?;

        self.delete_scratch().await?;
        self.save(Step::ScratchDeleted)?;
        Ok(())
    }

    async fn old_image_config(
        &self,
        image: &ImageRef,
        platform: &crate::reference::Platform,
    ) -> Option<crate::registry::ImageConfig> {
        let mut r: ImageRef = self.j.old_image.reference.parse().unwrap_or(image.clone());
        r.digest = Some(self.j.old_image.platform_digest.clone());
        self.resolver
            .resolve(&r, platform)
            .await
            .ok()
            .filter(|o| o.config_digest == self.j.old_image.config_digest)
            .map(|o| o.config)
    }

    /// Deletes the scratch container, only if it is ours and every volume it
    /// names is its own. After the move its rootfs line names a volume that
    /// no longer exists, which PVE skips.
    async fn delete_scratch(&self) -> Result<Option<String>, UpdateError> {
        let s = self.j.scratch_vmid;
        if self.p.vmid_free(s).await? {
            return Ok(None);
        }
        let cfg = self.p.config(s).await?;
        if text(&cfg, "description").as_deref().map(str::trim) != Some(self.j.marker.as_str()) {
            return Ok(Some(format!(
                "VMID {s} is not Concord's scratch container; left alone"
            )));
        }
        if cfg.get("lock").is_some() {
            return Err(state(format!(
                "the scratch container {s} is locked; a task may still run, recover later"
            )));
        }
        if let Some(obj) = cfg.as_object() {
            for (k, v) in obj {
                let volume_key = k == "rootfs" || k.starts_with("mp") || k.starts_with("unused");
                if let (true, Some(line)) = (volume_key, v.as_str()) {
                    if !owned_by(volid_of(line), s) {
                        return Err(state(format!("the scratch container's {k} names a volume it does not own; not deleting it")));
                    }
                }
            }
        }
        self.p
            .send(Method::Delete, &["lxc", &s.to_string()], &[])
            .await?;
        Ok(Some(format!("scratch container {s} deleted")))
    }

    async fn delete_template(&self) -> Result<Option<String>, UpdateError> {
        let v = &self.j.new_image.template_volid;
        if !self.p.template_present(&self.j.template_storage, v).await? {
            return Ok(None);
        }
        // A leftover template is only a file. The update token is not given
        // Datastore.Allocate (it would also let it delete any volume on the
        // storage), so a refusal here is expected and only reported.
        match self
            .p
            .send(
                Method::Delete,
                &["storage", &self.j.template_storage, "content", v],
                &[],
            )
            .await
        {
            Ok(()) => Ok(Some(format!("template {v} deleted"))),
            Err(e) => Ok(Some(format!(
                "template {v} left in place ({e}); remove it on the node with `pvesm free {v}`"
            ))),
        }
    }

    /// Reverts a swap PVE holds as pending; true if there was one.
    async fn revert_pending(&self) -> Result<bool, UpdateError> {
        let pending = self.p.pending(self.j.vmid).await?;
        let keys: Vec<String> = pending_keys(&pending)
            .into_iter()
            .filter(|k| {
                ["rootfs", "env", "entrypoint", self.j.park_key.as_str()].contains(&k.as_str())
            })
            .collect();
        if keys.is_empty() {
            return Ok(false);
        }
        self.p
            .put(self.j.vmid, &[("revert", keys.join(","))])
            .await?;
        Ok(true)
    }

    /// Whether a volume was the guest's when the update was planned. None of
    /// those is ever removed, whatever the journal's step says.
    fn protected(&self, volid: &str) -> bool {
        volid == self.j.old_volid
            || self
                .j
                .plan_volumes
                .iter()
                .any(|(_, l)| volid_of(l) == volid)
            || self.j.unused_before.iter().any(|(_, v)| v == volid)
    }

    /// The only way an update removes a volume of the guest (commit's freeing
    /// of the old root aside): `key` must be unused, hold exactly `volid`,
    /// and `volid` must be one the update itself created, shown by the
    /// storage stamp journaled right after the move.
    async fn drop_unused(&self, cfg: &Value, key: &str, volid: &str) -> Result<(), UpdateError> {
        let held = text(cfg, key).map(|l| volid_of(&l).to_string());
        if !key.starts_with("unused")
            || held.as_deref() != Some(volid)
            || self.protected(volid)
            || !owned_by(volid, self.j.vmid)
        {
            return Err(state(format!(
                "refusing to remove {key} ({held:?}): not a volume this update created"
            )));
        }
        let now = self.p.stamp(self.j.vmid, volid).await;
        if let Some(why) = unproven(volid, self.j.new_stamp.as_ref(), now.as_ref()) {
            return Err(UpdateError::Unproven(why));
        }
        let digest = text(cfg, "digest").unwrap_or_default();
        self.p
            .put(
                self.j.vmid,
                &[("delete", key.to_string()), ("digest", digest)],
            )
            .await?;
        Ok(())
    }

    /// Volumes named for the guest that no config references and that were
    /// not the guest's at plan time: what a move cut short between PVE's
    /// rename and its config writes leaves. Reported, never deleted.
    async fn orphans(&self) -> Vec<String> {
        let vmid = self.j.vmid;
        let listed = self
            .p
            .get(
                &["storage", &self.j.storage, "content"],
                &[("vmid", vmid.to_string())],
            )
            .await;
        let cfg = self.p.config(vmid).await;
        let pending = self.p.pending(vmid).await;
        let (Ok(listed), Ok(cfg), Ok(pending)) = (listed, cfg, pending) else {
            return vec![format!(
                "could not list storage {} to look for a volume a cut-short move left behind",
                self.j.storage
            )];
        };
        let mut referenced: Vec<String> = vol_lines(&cfg)
            .iter()
            .map(|(_, l)| volid_of(l).to_string())
            .collect();
        referenced.extend(
            pending
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|e| e["pending"].as_str())
                .map(|l| volid_of(l).to_string()),
        );
        let mut used: Vec<String> = vol_lines(&cfg).into_iter().map(|(k, _)| k).collect();
        let mut out = Vec::new();
        for v in listed
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| e["volid"].as_str())
        {
            if !owned_by(v, vmid) || referenced.iter().any(|r| r == v) || self.protected(v) {
                continue;
            }
            let Some(key) = (0..=255u16)
                .map(|n| format!("unused{n}"))
                .find(|k| !used.contains(k))
            else {
                break;
            };
            out.push(format!(
                "{v} is named for guest {vmid} but no config references it (a move may have been cut short); nothing deleted it. Re-attach it with PUT /nodes/{}/lxc/{vmid}/config {key}={v}",
                self.j.node
            ));
            used.push(key);
        }
        out
    }

    /// Removes what the update created. The guest's own config and volumes
    /// are not touched: the only volume of the guest removed is the one the
    /// move added, and only when the facts on PVE show the move happened.
    async fn undo_volumes(&mut self) -> Result<Vec<String>, UpdateError> {
        let mut notes = Vec::new();
        if self.j.step >= Step::SwapRequested {
            match self.swap_state().await? {
                Swap::Applied => {
                    return Err(state("the swap is applied; roll back instead of undoing"))
                }
                Swap::Pending => {
                    self.revert_pending().await?;
                    notes.push("pending swap reverted".into());
                }
                Swap::NotTaken => {}
            }
        }
        // Before the scratch container goes: whether it still holds mp200 is
        // the proof that the move did not happen.
        if self.j.step >= Step::Moving {
            let cfg = self.p.config(self.j.vmid).await?;
            if cfg.get("lock").is_some() {
                return Err(state(
                    "the guest is locked; a move may still run, recover later",
                ));
            }
            let s = self.j.scratch_vmid;
            let scratch_holds_mp = if self.p.vmid_free(s).await? {
                None
            } else {
                let sc = self.p.config(s).await?;
                let ours = text(&sc, "description").as_deref().map(str::trim)
                    == Some(self.j.marker.as_str());
                ours.then(|| sc.get(SCRATCH_MP).is_some())
            };
            let key = self.j.park_key.clone();
            let held = text(&cfg, &key).map(|l| volid_of(&l).to_string());
            // Only a volid read back from the guest right after the move, with
            // its storage stamp, is proof. A scratch without mp200 shows a
            // move happened, not that what the key holds now came from it.
            let probably = self.j.new_volid.is_none() && scratch_holds_mp == Some(false);
            let manual = |v: &str, why: String| {
                format!(
                    "{key} holds {v}, which Concord cannot prove this update created ({why}); left alone. If it is the new volume, free it with PUT /nodes/{}/lxc/{}/config delete={key}",
                    self.j.node, self.j.vmid
                )
            };
            match (&held, &self.j.new_volid) {
                (Some(v), Some(m)) if v == m && !self.protected(v) => {
                    match self.drop_unused(&cfg, &key, v).await {
                        Ok(()) => notes.push(format!("new volume {v} removed from {key}")),
                        Err(UpdateError::Unproven(why)) => notes.push(manual(v, why)),
                        Err(e) => return Err(e),
                    }
                }
                (Some(v), _) if !self.protected(v) => notes.push(manual(
                    v,
                    if probably {
                        "the move ran but its result was not journaled".into()
                    } else {
                        "it is not the volume the move gave".into()
                    },
                )),
                _ => {}
            }
        }
        if self.j.step >= Step::ScratchCreating {
            notes.extend(self.delete_scratch().await?);
        }
        notes.extend(self.delete_template().await?);
        if self.j.step >= Step::Moving {
            notes.extend(self.orphans().await);
        }
        Ok(notes)
    }

    /// What changed on the guest since the plan, in the keys the swap
    /// rewrites or relies on.
    async fn drift(&self, cfg: &Value) -> Result<Vec<String>, UpdateError> {
        let mut why = Vec::new();
        for (k, want) in [
            ("rootfs", Some(&self.j.old_rootfs)),
            ("env", self.j.old_env.as_ref()),
            ("entrypoint", self.j.old_entrypoint.as_ref()),
        ] {
            if text(cfg, k).as_ref() != want {
                why.push(format!("{k} changed"));
            }
        }
        let others = |v: &[(String, String)]| -> Vec<(String, String)> {
            v.iter()
                .filter(|(k, _)| k != "rootfs" && *k != self.j.park_key)
                .cloned()
                .collect()
        };
        if others(&vol_lines(cfg)) != others(&self.j.plan_volumes) {
            why.push("mount points or unused volumes changed".into());
        }
        if text(cfg, &self.j.park_key).as_deref().map(volid_of) != self.j.new_volid.as_deref() {
            why.push(format!(
                "{} no longer holds the new volume",
                self.j.park_key
            ));
        }
        let pending = pending_keys(&self.p.pending(self.j.vmid).await?);
        if !pending.is_empty() {
            why.push(format!("changes are pending: {pending:?}"));
        }
        Ok(why)
    }

    /// Restarts the guest if it was running so PVE applies pending changes,
    /// then checks it carries `volid` as rootfs and stays up.
    async fn restart_and_verify(
        &self,
        volid: &str,
        forced_failure: bool,
    ) -> Result<(), UpdateError> {
        let vmid = self.j.vmid;
        let (status, _) = self.p.status(vmid).await?;
        if self.j.was_running {
            if status == "running" {
                if !pending_keys(&self.p.pending(vmid).await?).is_empty() {
                    self.p.guest_post(vmid, &["status", "reboot"], &[]).await?;
                }
            } else {
                self.p.guest_post(vmid, &["status", "start"], &[]).await?;
            }
        }
        let pending = pending_keys(&self.p.pending(vmid).await?);
        if !pending.is_empty() {
            return Err(state(format!(
                "changes still pending after the restart: {pending:?}"
            )));
        }
        let cfg = self.p.config(vmid).await?;
        if text(&cfg, "rootfs").as_deref().map(volid_of) != Some(volid) {
            return Err(state("the rootfs is not the expected volume"));
        }
        if self.j.was_running {
            let (s1, u1) = self.p.status(vmid).await?;
            tokio::time::sleep(self.o.settle).await;
            let (s2, u2) = self.p.status(vmid).await?;
            if s1 != "running" || s2 != "running" || u2 <= u1 {
                return Err(state(format!(
                    "the guest does not stay up ({s1} {u1}s, then {s2} {u2}s)"
                )));
            }
        }
        if forced_failure {
            return Err(state("verification failed by request (forced rollback)"));
        }
        Ok(())
    }

    /// From a requested swap to a verified update; any failure rolls back.
    async fn complete(&mut self) -> Result<Outcome, UpdateError> {
        let r = self.swap_and_verify().await;
        match r {
            Ok(o) => Ok(o),
            Err(e @ UpdateError::Crashed(_)) => Err(e),
            Err(e) => {
                let cause = e.to_string();
                if self.swap_state().await? == Swap::NotTaken && self.j.step <= Step::SwapRequested
                {
                    return self.undo_and_report(cause).await;
                }
                match self.rollback().await {
                    Ok(notes) => Err(UpdateError::RolledBack { cause, notes }),
                    Err(UpdateError::RollbackFailed { state, .. }) => {
                        Err(UpdateError::RollbackFailed { cause, state })
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    async fn swap_and_verify(&mut self) -> Result<Outcome, UpdateError> {
        let new_volid = self
            .j
            .new_volid
            .clone()
            .ok_or_else(|| state("no new volume recorded"))?;
        if self.j.step <= Step::SwapRequested && self.swap_state().await? == Swap::NotTaken {
            if self.o.faults.edit_env_before_swap {
                let cfg = self.p.config(self.j.vmid).await?;
                let env = text(&cfg, "env").map_or_else(String::new, |e| format!("{e}\0"));
                self.p
                    .put(self.j.vmid, &[("env", format!("{env}CONCORD_EDIT=1"))])
                    .await?;
            }
            // The copy stops the guest; the config is read after it, so the
            // drift check also covers the time the copy took.
            self.snapshot_binds().await?;
            let cfg = self.p.config(self.j.vmid).await?;
            let drift = self.drift(&cfg).await?;
            if !drift.is_empty() {
                return Err(UpdateError::Refused(vec![format!(
                    "the guest changed since the preflight ({}); its config was left as it is",
                    drift.join(", ")
                )]));
            }
            self.save(Step::SwapRequested)?;
            let new_rootfs = self
                .j
                .new_rootfs
                .clone()
                .ok_or_else(|| state("no new rootfs recorded"))?;
            let mut params = vec![
                ("digest", text(&cfg, "digest").unwrap_or_default()),
                ("rootfs", new_rootfs),
                (self.j.park_key.as_str(), self.j.old_volid.clone()),
            ];
            let mut delete = Vec::new();
            for (k, v) in [
                ("entrypoint", &self.j.new_entrypoint),
                ("env", &self.j.new_env),
            ] {
                match v {
                    Some(v) => params.push((k, v.clone())),
                    None if text(&cfg, k).is_some() => delete.push(k),
                    None => {}
                }
            }
            if !delete.is_empty() {
                params.push(("delete", delete.join(",")));
            }
            self.p.put(self.j.vmid, &params).await?;
        }
        self.save(Step::Swapped)?;
        self.restart_and_verify(&new_volid, false).await?;
        self.save(Step::Restarted)?;
        if self.o.faults.fail_verify {
            return Err(state("verification failed by request (forced rollback)"));
        }
        self.save(Step::Verified)?;
        self.put_record(&self.j.new_image.clone())?;
        let mut notes: Vec<String> = self
            .j
            .backup
            .iter()
            .flat_map(BackupJournal::notes)
            .collect();
        if let Ok(Some(n)) = self.delete_template().await {
            notes.push(n);
        }
        Ok(Outcome::Verified {
            park_key: self.j.park_key.clone(),
            old_volid: self.j.old_volid.clone(),
            new_volid,
            backup: self.backup_volid(),
            notes,
        })
    }

    async fn undo_and_report(&mut self, cause: String) -> Result<Outcome, UpdateError> {
        match self.undo().await {
            Ok(undo) => {
                self.finish()?;
                Err(UpdateError::Undone { cause, undo })
            }
            Err(e) => {
                self.j.error = Some(cause.clone());
                if let Some(f) = &self.file {
                    let _ = f.write(&self.j);
                }
                Err(UpdateError::UndoFailed {
                    cause,
                    undo_error: e.to_string(),
                })
            }
        }
    }

    /// Back to the old root volume, env and entrypoint; the new volume stays
    /// parked (it may hold writes from the soak). On failure the guest is
    /// stopped, so it cannot start half-swapped, and the state is reported.
    async fn rollback(&mut self) -> Result<Vec<String>, UpdateError> {
        self.save(Step::RollingBack)?;
        match self.rollback_steps().await {
            Ok(mut notes) => {
                notes.extend(self.j.backup.iter().flat_map(BackupJournal::notes));
                self.record_parked().await?;
                self.put_record(&self.j.old_image.clone())?;
                if let Ok(Some(n)) = self.delete_template().await {
                    notes.push(n);
                }
                self.finish()?;
                Ok(notes)
            }
            Err(e @ UpdateError::Crashed(_)) => Err(e),
            Err(e) => {
                let vmid = self.j.vmid;
                let stop = match self.p.guest_post(vmid, &["status", "stop"], &[]).await {
                    Ok(()) => "stopped".to_string(),
                    Err(s) => format!("stopping it failed too ({s})"),
                };
                let cfg = self.p.config(vmid).await.ok();
                let pending = self.p.pending(vmid).await.ok();
                let state = format!(
                    "{e}; guest {stop}; rootfs {:?}, {} {:?}, pending {:?}; old volume {}, new volume {:?}",
                    cfg.as_ref().and_then(|c| text(c, "rootfs")),
                    self.j.park_key,
                    cfg.as_ref().and_then(|c| text(c, &self.j.park_key)),
                    pending.as_ref().map(pending_keys),
                    self.j.old_volid,
                    self.j.new_volid
                );
                self.j.error = Some(state.clone());
                self.j.step = Step::RollbackFailed;
                if let Some(f) = &self.file {
                    let _ = f.write(&self.j);
                }
                Err(UpdateError::RollbackFailed {
                    cause: e.to_string(),
                    state,
                })
            }
        }
    }

    /// Lists the new volume as parked if the guest still holds it.
    async fn record_parked(&self) -> Result<(), UpdateError> {
        let Some(n) = &self.j.new_volid else {
            return Ok(());
        };
        let cfg = self.p.config(self.j.vmid).await?;
        if text(&cfg, &self.j.park_key).as_deref() != Some(n.as_str()) || self.protected(n) {
            return Ok(());
        }
        let path = parked_path(&self.o.journal_dir, &self.j.node, self.j.vmid);
        let mut list = read_parked(&path)?;
        if !list.iter().any(|e| e.volid == *n) {
            list.push(Parked {
                key: self.j.park_key.clone(),
                volid: n.clone(),
                image: self.j.new_image.platform_digest.to_string(),
                since: now_secs(),
                plan_volids: self
                    .j
                    .plan_volumes
                    .iter()
                    .map(|(_, l)| volid_of(l).to_string())
                    .collect(),
                // Stamped now, with the guest back on its old root: on dir
                // storage the soak's writes moved the file's ctime.
                stamp: self.p.stamp(self.j.vmid, n).await,
            });
            write_parked(&path, &list)?;
        }
        Ok(())
    }

    async fn rollback_volumes(&mut self) -> Result<Vec<String>, UpdateError> {
        let mut notes = Vec::new();
        match self.swap_state().await? {
            Swap::NotTaken => {}
            Swap::Pending => {
                self.revert_pending().await?;
                notes.push("the pending swap was reverted".into());
            }
            Swap::Applied => {
                let cfg = self.p.config(self.j.vmid).await?;
                let new = self.j.new_volid.clone().unwrap_or_default();
                // Writing the new volume into the park key replaces what it
                // holds; that must be the old root, which goes back to rootfs.
                if text(&cfg, &self.j.park_key).as_deref().map(volid_of)
                    != Some(self.j.old_volid.as_str())
                {
                    return Err(state(format!(
                        "{} no longer holds the old root volume; not swapping back over it",
                        self.j.park_key
                    )));
                }
                let mut params = vec![
                    ("digest", text(&cfg, "digest").unwrap_or_default()),
                    ("rootfs", self.j.old_rootfs.clone()),
                    (self.j.park_key.as_str(), new),
                ];
                let mut delete = Vec::new();
                for (k, v) in [
                    ("entrypoint", &self.j.old_entrypoint),
                    ("env", &self.j.old_env),
                ] {
                    match v {
                        Some(v) => params.push((k, v.clone())),
                        None if text(&cfg, k).is_some() => delete.push(k),
                        None => {}
                    }
                }
                if !delete.is_empty() {
                    params.push(("delete", delete.join(",")));
                }
                self.p.put(self.j.vmid, &params).await?;
                notes.push("old rootfs, entrypoint and environment restored".into());
            }
        }
        let old = self.j.old_volid.clone();
        self.restart_and_verify(&old, false).await?;
        if let Some(n) = &self.j.new_volid {
            notes.push(format!(
                "the new volume {n} stays parked as {}; `oci discard-parked --yes` frees it",
                self.j.park_key
            ));
        }
        Ok(notes)
    }
}

async fn open_ctx<'a>(
    api: &'a dyn PveApi,
    resolver: &'a dyn ImageResolver,
    o: &'a UpdateOptions,
) -> Result<Ctx<'a>, UpdateError> {
    let (file, j) = JournalFile::open(&o.journal_path())?;
    if j.node != o.node || j.vmid != o.vmid {
        return Err(state("the journal is for another guest"));
    }
    Ok(Ctx {
        p: pve(api, o),
        api,
        resolver,
        o,
        file: Some(file),
        j,
    })
}

/// Preflight, then the whole update up to a verified guest awaiting commit.
pub async fn run(
    api: &dyn PveApi,
    resolver: &dyn ImageResolver,
    o: &UpdateOptions,
) -> Result<Outcome, UpdateError> {
    let plan = preflight(api, resolver, o).await?;
    let file = JournalFile::create(&o.journal_path(), &plan.journal)?;
    let mut c = Ctx {
        p: pve(api, o),
        api,
        resolver,
        o,
        file: Some(file),
        j: plan.journal,
    };
    c.save(Step::Planned)?;
    match c.prepare().await {
        Ok(()) => c.complete().await,
        Err(e @ UpdateError::Crashed(_)) => Err(e),
        Err(e) => c.undo_and_report(e.to_string()).await,
    }
}

/// Finishes or undoes an interrupted update from its journal. Before the
/// swap it undoes; once PVE holds the swap it completes; a verified update
/// is left awaiting commit. Safe to repeat.
pub async fn recover(
    api: &dyn PveApi,
    resolver: &dyn ImageResolver,
    o: &UpdateOptions,
) -> Result<Outcome, UpdateError> {
    let mut c = open_ctx(api, resolver, o).await?;
    match c.j.step {
        Step::Verified => Ok(Outcome::AwaitingCommit {
            park_key: c.j.park_key.clone(),
            old_volid: c.j.old_volid.clone(),
        }),
        Step::Committing => commit_ctx(&mut c).await,
        Step::RollingBack | Step::RollbackFailed => Ok(Outcome::RolledBack(c.rollback().await?)),
        Step::SwapRequested | Step::Swapped | Step::Restarted
            if c.swap_state().await? != Swap::NotTaken =>
        {
            c.complete().await
        }
        _ => {
            let undo = c.undo().await?;
            c.finish()?;
            Ok(Outcome::Undone(undo))
        }
    }
}

/// Swaps a verified (or interrupted) update back to the old image.
pub async fn rollback(
    api: &dyn PveApi,
    resolver: &dyn ImageResolver,
    o: &UpdateOptions,
) -> Result<Outcome, UpdateError> {
    let mut c = open_ctx(api, resolver, o).await?;
    if c.j.step < Step::SwapRequested || c.j.step == Step::Committing {
        return Err(state(format!(
            "the update is at {:?}; recover it instead",
            c.j.step
        )));
    }
    Ok(Outcome::RolledBack(c.rollback().await?))
}

/// Frees the old root volume of a verified update. The only destructive step
/// of an update, and it removes exactly the volume the journal parked.
pub async fn commit(
    api: &dyn PveApi,
    resolver: &dyn ImageResolver,
    o: &UpdateOptions,
) -> Result<Outcome, UpdateError> {
    let mut c = open_ctx(api, resolver, o).await?;
    if !matches!(c.j.step, Step::Verified | Step::Committing) {
        return Err(state(format!(
            "the update is at {:?}, not verified; nothing to commit",
            c.j.step
        )));
    }
    commit_ctx(&mut c).await
}

async fn commit_ctx(c: &mut Ctx<'_>) -> Result<Outcome, UpdateError> {
    c.save(Step::Committing)?;
    let vmid = c.j.vmid;
    let cfg = c.p.config(vmid).await?;
    let new = c.j.new_volid.clone().unwrap_or_default();
    if text(&cfg, "rootfs").as_deref().map(volid_of) != Some(new.as_str()) {
        return Err(state(
            "the guest's rootfs is not the new volume; refusing to free the old one",
        ));
    }
    if !pending_keys(&c.p.pending(vmid).await?).is_empty() {
        return Err(state("the guest has pending changes; refusing to commit"));
    }
    let key = c.j.park_key.clone();
    match text(&cfg, &key).map(|l| volid_of(&l).to_string()) {
        Some(v) if v == c.j.old_volid => {
            let digest = text(&cfg, "digest").unwrap_or_default();
            c.p.put(vmid, &[("delete", key), ("digest", digest)])
                .await?;
        }
        None => {}
        Some(_) => {
            return Err(state(format!(
                "{key} holds another volume than the parked one; not deleting it"
            )))
        }
    }
    c.drop_bind_snapshot().await?;
    c.finish()?;
    Ok(Outcome::Committed {
        freed: c.j.old_volid.clone(),
        backup: c.backup_volid(),
    })
}

/// Frees the new root volumes earlier rollbacks left parked. Only volumes on
/// Concord's parked list, still attached as unusedN holding exactly that
/// volume, and never one the guest had when that update was planned. Without
/// `confirm` it only says what it would free.
pub async fn discard_parked(
    api: &dyn PveApi,
    o: &UpdateOptions,
    confirm: bool,
) -> Result<Vec<String>, UpdateError> {
    let jpath = o.journal_path();
    let _lock = lock_guest(&jpath)?;
    if jpath.exists() {
        return Err(state(
            "an update of this guest is in progress; finish it first",
        ));
    }
    let path = parked_path(&o.journal_dir, &o.node, o.vmid);
    let list = read_parked(&path)?;
    if list.is_empty() {
        return Ok(vec!["nothing is parked".into()]);
    }
    let p = pve(api, o);
    let mut notes = Vec::new();
    let mut keep = Vec::new();
    for e in list {
        let cfg = p.config(o.vmid).await?;
        let at: Vec<String> = vol_lines(&cfg)
            .into_iter()
            .filter(|(_, l)| volid_of(l) == e.volid)
            .map(|(k, _)| k)
            .collect();
        let freeable = owned_by(&e.volid, o.vmid) && !e.plan_volids.contains(&e.volid);
        match at.as_slice() {
            [] => notes.push(format!(
                "{} is no longer attached to the guest; taken off the list, nothing deleted",
                e.volid
            )),
            [k] if freeable
                && k.starts_with("unused")
                && text(&cfg, k).as_deref() == Some(e.volid.as_str()) =>
            {
                let now = p.stamp(o.vmid, &e.volid).await;
                if let Some(why) = unproven(&e.volid, e.stamp.as_ref(), now.as_ref()) {
                    notes.push(format!(
                        "{} ({k}) left alone: {why}. If it is the parked volume, free it with PUT /nodes/{}/lxc/{}/config delete={k}",
                        e.volid, o.node, o.vmid
                    ));
                    keep.push(e);
                } else if confirm {
                    let digest = text(&cfg, "digest").unwrap_or_default();
                    p.put(o.vmid, &[("delete", k.clone()), ("digest", digest)])
                        .await?;
                    notes.push(format!("{} ({k}) freed", e.volid));
                } else {
                    notes.push(format!("would free {} ({k})", e.volid));
                    keep.push(e);
                }
            }
            keys => {
                notes.push(format!(
                    "{} is attached as {keys:?} or not Concord's to free; left alone",
                    e.volid
                ));
                keep.push(e);
            }
        }
    }
    write_parked(&path, &keep)?;
    if !confirm && !keep.is_empty() {
        notes.push("run again with --yes to free them".into());
    }
    Ok(notes)
}

/// What `adopt` records, or would record without confirmation.
#[derive(Clone, Debug)]
pub struct Adoption {
    pub image: DeployedImage,
    /// Doubts about the guest or the image, shown before anything is written.
    pub warnings: Vec<String>,
    /// The record this replaces, if the guest had one.
    pub replaces: Option<DeployedImage>,
    pub recorded: bool,
}

/// Records which image a guest runs now, so updates have something to
/// compare against. PVE does not keep the digest a container was created
/// from, so without one given this records what the reference resolves to
/// today and needs `confirm`: if the tag moved since the guest was created,
/// the record is wrong and the first update compares against the wrong image.
pub async fn adopt(
    api: &dyn PveApi,
    resolver: &dyn ImageResolver,
    o: &UpdateOptions,
    reference: &ImageRef,
    confirm: bool,
) -> Result<Adoption, UpdateError> {
    let jpath = o.journal_path();
    let _lock = lock_guest(&jpath)?;
    if jpath.exists() {
        return Err(state(
            "an update of this guest is in progress; finish it first",
        ));
    }
    let p = pve(api, o);
    let cfg = match p.config(o.vmid).await {
        Ok(c) => c,
        Err(e) => {
            return Err(UpdateError::Refused(vec![format!(
                "guest {} is not a container on node {} ({e})",
                o.vmid, o.node
            )]))
        }
    };
    if text(&cfg, "template").as_deref() == Some("1") {
        return Err(UpdateError::Refused(vec!["the guest is a template".into()]));
    }
    if let Some(why) = arch_mismatch(&cfg, o.platform.as_ref()) {
        return Err(UpdateError::Refused(vec![why]));
    }
    let mut warnings = Vec::new();
    // PVE writes entrypoint (application images) or lxc.init.* lines (a
    // User or WorkingDir) for a container made from an OCI image; a system
    // image with neither leaves nothing to tell it by.
    let has_ep = text(&cfg, "entrypoint").is_some();
    let has_init = !lxc_lines(&cfg, &["lxc.init.uid", "lxc.init.gid", "lxc.init.cwd"]).is_empty();
    if !has_ep && !has_init {
        warnings.push(
            "the config shows no sign of an OCI image (no entrypoint, no lxc.init lines); adopt it only if it was created from this image".into(),
        );
    }
    let platform = platform_or_node(api, &o.node, o.platform.as_ref()).await?;
    let resolved = resolver
        .resolve(reference, &platform)
        .await
        .map_err(PullError::from)?;
    if has_ep && merge::render_entrypoint(&resolved.config) != text(&cfg, "entrypoint") {
        warnings.push(
            "the guest's entrypoint differs from what this image gives; it may run another image, or the entrypoint was changed by hand".into(),
        );
    }
    let store = o.records();
    let replaces = store.get(&o.node, o.vmid)?;
    let image = DeployedImage::from_resolved(&resolved, "", now_secs());
    // A digest names exactly one image; a tag only says what it means now.
    // A warning means the guest may not run this image at all, digest or not.
    let needs_confirm = reference.digest.is_none() || replaces.is_some() || !warnings.is_empty();
    if needs_confirm && !confirm {
        return Ok(Adoption {
            image,
            warnings,
            replaces,
            recorded: false,
        });
    }
    store.put(&o.node, o.vmid, &image)?;
    if store.get(&o.node, o.vmid)?.as_ref() != Some(&image) {
        return Err(state("the record did not read back as written"));
    }
    Ok(Adoption {
        image,
        warnings,
        replaces,
        recorded: true,
    })
}

/// One recorded guest and whether its reference has moved on.
#[derive(Clone, Debug)]
pub struct GuestStatus {
    pub node: String,
    pub vmid: u32,
    pub image: DeployedImage,
    /// The registry's answer, or why there is none.
    pub status: Result<UpdateStatus, String>,
}

/// Every adopted guest, compared with what its reference resolves to now.
/// Reads the record and the registry only.
pub async fn status_all(
    store: &RecordStore,
    resolver: &dyn ImageResolver,
    platform: &crate::reference::Platform,
) -> Vec<GuestStatus> {
    let mut out = Vec::new();
    for (node, vmid, image) in store.entries() {
        let status = match image.reference.parse::<ImageRef>() {
            Err(e) => Err(e.to_string()),
            Ok(r) => match resolver.resolve(&r, platform).await {
                Ok(res) => Ok(update_available(Some(image), &res)),
                Err(e) => Err(e.to_string()),
            },
        };
        out.push(GuestStatus {
            node,
            vmid,
            image: image.clone(),
            status,
        });
    }
    out
}
