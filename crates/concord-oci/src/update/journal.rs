//! The update journal: one file per guest, written before the first change and
//! after every step, so any crash leaves enough on disk to finish or undo.
//!
//! Same discipline as the image record: a sibling lock held for the whole
//! operation (so two runs cannot interleave on one guest), and every write is
//! a uniquely named sibling, fsynced, renamed over, then the directory fsynced.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use super::backup::BackupJournal;
use super::binds::BindJournal;
use crate::record::DeployedImage;

const FORMAT_VERSION: u32 = 1;
const MAX_JOURNAL: u64 = 1 << 20;

/// How far an update got. Order matters: everything before `SwapRequested`
/// is undone by removing what was created; from `Swapped` on, by swapping back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Step {
    /// Journal written; nothing changed on PVE.
    Planned,
    /// The update's backup was asked for (the vzdump task may still run).
    BackingUp,
    /// The backup is finished and listed on its storage.
    BackedUp,
    /// The template is pulled (or the pull was sent).
    Pulled,
    /// The scratch container create was sent.
    ScratchCreating,
    ScratchCreated,
    /// The scratch rootfs is also attached as `mp200`.
    ScratchMounted,
    /// The new volume was sent to the guest as an unused volume.
    Moving,
    Moved,
    ScratchDeleted,
    /// The swap PUT was sent; whether PVE took it is read back on recovery.
    SwapRequested,
    Swapped,
    Restarted,
    /// The guest runs the new image; the old root volume is parked. Awaits
    /// commit or rollback.
    Verified,
    RollingBack,
    /// A rollback did not finish; the guest was stopped (or that failed too).
    RollbackFailed,
    Committing,
}

impl Step {
    /// What reaching this step means, for progress output.
    pub fn describe(self) -> &'static str {
        match self {
            Step::Planned => "planned; nothing changed yet",
            Step::BackingUp => "backing the guest up",
            Step::BackedUp => "backup taken and found on its storage",
            Step::Pulled => "template pulled",
            Step::ScratchCreating => "creating the scratch container",
            Step::ScratchCreated => "scratch container created",
            Step::ScratchMounted => "scratch root volume mounted for the move",
            Step::Moving => "moving the new root volume to the guest",
            Step::Moved => "new root volume attached to the guest, unused",
            Step::ScratchDeleted => "scratch container deleted",
            Step::SwapRequested => "swapping the root volumes",
            Step::Swapped => "root volumes swapped; the old one is parked",
            Step::Restarted => "guest restarted on the new image",
            Step::Verified => "verified; awaiting commit or rollback",
            Step::RollingBack => "rolling back to the old root volume",
            Step::RollbackFailed => "the rollback did not finish",
            Step::Committing => "committing: freeing the old root volume",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Journal {
    pub version: u32,
    pub node: String,
    pub vmid: u32,
    /// The reference followed, tag form.
    pub reference: String,
    pub old_image: DeployedImage,
    /// The new image; `template_volid` is the name chosen before the pull.
    pub new_image: DeployedImage,
    pub scratch_vmid: u32,
    /// The guest's rootfs storage; the scratch container is made on it.
    pub storage: String,
    /// Where the template is pulled to.
    pub template_storage: String,
    /// The scratch container's description: undo deletes it only if it matches.
    pub marker: String,
    /// The `size=` of the new root volume, as PVE wrote it for the scratch CT.
    pub new_size: Option<String>,
    /// The guest's rootfs line and volume before the update.
    pub old_rootfs: String,
    pub old_volid: String,
    pub old_entrypoint: Option<String>,
    pub old_env: Option<String>,
    /// The guest's unused volumes before the move, so a volume PVE attached
    /// can be told from one that was there.
    pub unused_before: Vec<(String, String)>,
    /// Every `rootfs`, `mpN` and `unusedN` line of the guest at plan time.
    /// No volume named here is ever deleted or detached by an update, except
    /// that commit frees `old_volid`; the swap refuses if these lines changed.
    #[serde(default)]
    pub plan_volumes: Vec<(String, String)>,
    pub was_running: bool,
    pub new_entrypoint: Option<String>,
    pub new_env: Option<String>,
    /// The unused key the new volume is moved to, chosen at preflight; the
    /// swap parks the old volume under the same key.
    pub park_key: String,
    pub new_volid: Option<String>,
    pub new_rootfs: Option<String>,
    /// What the storage reported for `new_volid` right after the move. A
    /// removal needs the volume to still match it: the name alone could be
    /// one PVE reused for a disk created later.
    #[serde(default)]
    pub new_stamp: Option<VolumeStamp>,
    pub step: Step,
    /// What went wrong last, in words.
    pub error: Option<String>,
    /// The configuration bind copy, when the guest has any.
    #[serde(default)]
    pub binds: Option<BindJournal>,
    /// The backup the update takes (or reuses) before its first change.
    #[serde(default)]
    pub backup: Option<BackupJournal>,
}

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("{path}: {reason}")]
    Io { path: PathBuf, reason: String },
    #[error("{0}: not a Concord update journal")]
    Format(PathBuf),
    #[error("an update of this guest is already in progress or awaiting commit ({0}); recover, commit or roll it back first")]
    Exists(PathBuf),
    #[error("{0}: no update journal for this guest")]
    Missing(PathBuf),
}

/// The open journal of one guest, holding its lock until dropped.
pub struct JournalFile {
    path: PathBuf,
    _lock: File,
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn io(path: &Path) -> impl Fn(std::io::Error) -> JournalError + '_ {
    move |e| JournalError::Io {
        path: path.to_path_buf(),
        reason: e.to_string(),
    }
}

/// The journal file of a guest in `dir`.
pub fn journal_path(dir: &Path, node: &str, vmid: u32) -> PathBuf {
    dir.join(format!("update-{node}-{vmid}.json"))
}

impl JournalFile {
    fn lock(path: &Path) -> Result<File, JournalError> {
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(PathBuf::from(lock_path))
            .map_err(io(path))?;
        // SAFETY: the descriptor stays open for the life of `lock`.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(JournalError::Exists(path.to_path_buf()));
        }
        Ok(lock)
    }

    /// Starts a new journal; refuses if one exists (an update in flight or
    /// awaiting commit) or another process holds the lock.
    pub fn create(path: &Path, j: &Journal) -> Result<Self, JournalError> {
        if path.file_name().is_none() {
            return Err(JournalError::Format(path.to_path_buf()));
        }
        let lock = Self::lock(path)?;
        if path.exists() {
            return Err(JournalError::Exists(path.to_path_buf()));
        }
        let f = JournalFile {
            path: path.to_path_buf(),
            _lock: lock,
        };
        f.write(j)?;
        Ok(f)
    }

    /// Opens an existing journal under its lock.
    pub fn open(path: &Path) -> Result<(Self, Journal), JournalError> {
        let lock = Self::lock(path)?;
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(JournalError::Missing(path.to_path_buf()))
            }
            Err(e) => return Err(io(path)(e)),
        };
        let mut buf = Vec::new();
        file.take(MAX_JOURNAL + 1)
            .read_to_end(&mut buf)
            .map_err(io(path))?;
        let j: Journal = serde_json::from_slice(&buf)
            .ok()
            .filter(|j: &Journal| j.version == FORMAT_VERSION && buf.len() as u64 <= MAX_JOURNAL)
            .ok_or_else(|| JournalError::Format(path.to_path_buf()))?;
        Ok((
            JournalFile {
                path: path.to_path_buf(),
                _lock: lock,
            },
            j,
        ))
    }

    /// Makes `j` durable before returning.
    pub fn write(&self, j: &Journal) -> Result<(), JournalError> {
        let bytes = serde_json::to_vec_pretty(j)
            .map_err(|e| io(&self.path)(std::io::Error::other(e.to_string())))?;
        write_atomic(&self.path, &bytes)
    }

    /// The update is over (undone, rolled back or committed): the journal goes.
    pub fn finish(self) -> Result<(), JournalError> {
        fs::remove_file(&self.path).map_err(io(&self.path))?;
        File::open(parent(&self.path))
            .and_then(|d| d.sync_all())
            .map_err(io(&self.path))
    }
}

/// A guest's journal as it stands, without its lock, so it can be read while
/// an update holds it. Every write is a rename, so this sees one whole
/// version or the other. `None` when there is no journal.
pub fn peek_journal(path: &Path) -> Result<Option<Journal>, JournalError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(path)(e)),
    };
    let mut buf = Vec::new();
    file.take(MAX_JOURNAL + 1)
        .read_to_end(&mut buf)
        .map_err(io(path))?;
    serde_json::from_slice(&buf)
        .ok()
        .filter(|j: &Journal| j.version == FORMAT_VERSION && buf.len() as u64 <= MAX_JOURNAL)
        .map(Some)
        .ok_or_else(|| JournalError::Format(path.to_path_buf()))
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// A uniquely named sibling, fsynced, renamed over `path`, directory fsynced.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), JournalError> {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(
        ".tmp.{}.{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let tmp = PathBuf::from(tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        // The journal holds the guest's environment, which may hold secrets.
        .mode(0o600)
        .open(&tmp)
        .map_err(io(path))?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(io(path)(e));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(io(path)(e));
    }
    File::open(parent(path))
        .and_then(|d| d.sync_all())
        .map_err(io(path))
}

/// The guest's update lock without a journal, for work that must not run
/// alongside an update (freeing parked volumes).
pub struct GuestLock(#[allow(dead_code)] File);

pub fn lock_guest(journal: &Path) -> Result<GuestLock, JournalError> {
    JournalFile::lock(journal).map(GuestLock)
}

/// A new root volume a rollback left parked on the guest. It outlives the
/// update's journal, so it is listed in a file of its own next to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Parked {
    pub key: String,
    pub volid: String,
    /// The image it holds, by platform digest.
    pub image: String,
    pub since: u64,
    /// The volumes the guest had when that update was planned; never freed
    /// as parked, whatever the list says.
    pub plan_volids: Vec<String>,
    /// What the storage reported for the volume when it was parked; see
    /// [`VolumeStamp`]. Missing means it cannot be freed by Concord.
    #[serde(default)]
    pub stamp: Option<VolumeStamp>,
}

/// The storage's own record of a volume (content listing `ctime` and
/// `size`). PVE picks free names, so a hand-deleted volume's name comes back
/// on the next disk it creates; that disk has a later ctime. Dir and btrfs
/// report the file's ctime and LVM the LV's creation time; ZFS and RBD
/// report none, and their volumes are then never removed by Concord.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeStamp {
    pub ctime: u64,
    pub size: Option<u64>,
}

pub fn parked_path(dir: &Path, node: &str, vmid: u32) -> PathBuf {
    dir.join(format!("parked-{node}-{vmid}.json"))
}

pub fn read_parked(path: &Path) -> Result<Vec<Parked>, JournalError> {
    read_list(path)
}

/// Call with the guest's lock held. An empty list removes the file.
pub fn write_parked(path: &Path, list: &[Parked]) -> Result<(), JournalError> {
    write_list(path, list)
}

/// A backup an update took with `protected=1`. Concord unprotects only the
/// backups on this list, so one the user protected is never touched. It
/// outlives the update's journal, so it is a file of its own next to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedBackup {
    pub volid: String,
    /// The reference the update that took it followed.
    pub reference: String,
    pub since: u64,
    /// What the storage listed for the backup when it went on the list.
    /// Before anything is unprotected the listing must still match, so a
    /// name PVE reused, notes edited to keep the backup, or another guest
    /// given the same VMID is left protected. Lists from before 0.3 lack
    /// it, and are checked against `since` and the notes alone.
    #[serde(default)]
    pub stamp: Option<BackupStamp>,
}

/// A backup as its storage listed it: `ctime` and `size` from the content
/// listing, and the notes PVE rendered from the update's template (which
/// name the guest and the reference).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupStamp {
    pub ctime: Option<u64>,
    pub size: Option<u64>,
    pub notes: String,
}

pub fn protected_path(dir: &Path, node: &str, vmid: u32) -> PathBuf {
    dir.join(format!("protected-{node}-{vmid}.json"))
}

pub fn read_protected(path: &Path) -> Result<Vec<ProtectedBackup>, JournalError> {
    read_list(path)
}

/// Call with the guest's lock held. An empty list removes the file.
pub fn write_protected(path: &Path, list: &[ProtectedBackup]) -> Result<(), JournalError> {
    write_list(path, list)
}

fn read_list<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>, JournalError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(path)(e)),
    };
    let mut buf = Vec::new();
    file.take(MAX_JOURNAL + 1)
        .read_to_end(&mut buf)
        .map_err(io(path))?;
    serde_json::from_slice(&buf).map_err(|_| JournalError::Format(path.to_path_buf()))
}

fn write_list<T: Serialize>(path: &Path, list: &[T]) -> Result<(), JournalError> {
    if list.is_empty() {
        return match fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io(path)(e)),
            _ => Ok(()),
        };
    }
    let bytes = serde_json::to_vec_pretty(list)
        .map_err(|e| io(path)(std::io::Error::other(e.to_string())))?;
    write_atomic(path, &bytes)
}

pub(crate) const fn new_journal_version() -> u32 {
    FORMAT_VERSION
}
