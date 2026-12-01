//! Which image a guest was made from, as far as Concord knows.
//!
//! PVE records nothing about a container's image, so Concord keeps its own
//! record. Where it is kept is behind [`ImageRecords`]: `concordctl` keeps a
//! JSON file ([`RecordStore`], [`FileRecords`]), the server its state store.
//! Adoption (stating the image of an existing guest) is an explicit operator
//! act; nothing here guesses one.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::reference::Digest;
use crate::registry::Resolved;

const MAX_RECORD_FILE: u64 = 4 << 20;
const FORMAT_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployedImage {
    /// The normalised reference the guest follows, tag form.
    pub reference: String,
    pub index_digest: Option<Digest>,
    pub platform_digest: Digest,
    pub config_digest: Digest,
    /// The template volume the guest was created from.
    pub template_volid: String,
    /// Seconds since the Unix epoch.
    pub recorded_at: u64,
}

impl DeployedImage {
    pub fn from_resolved(r: &Resolved, template_volid: &str, recorded_at: u64) -> Self {
        let mut reference = r.reference.clone();
        reference.digest = None;
        DeployedImage {
            reference: reference.to_string(),
            index_digest: r.index_digest.clone(),
            platform_digest: r.platform_digest.clone(),
            config_digest: r.config_digest.clone(),
            template_volid: template_volid.to_string(),
            recorded_at,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("{path}: {reason}")]
    Io { path: PathBuf, reason: String },
    #[error("{0}: not a Concord image record file")]
    Format(PathBuf),
    /// From a store other than the file.
    #[error("{0}")]
    Store(String),
}

/// Where image records live. Each call reads or writes the record as it is
/// now: a write is durable when it returns, and nothing is cached between
/// calls, so two writers never work from a stale copy.
pub trait ImageRecords: Send + Sync + std::fmt::Debug {
    fn get(&self, node: &str, vmid: u32) -> Result<Option<DeployedImage>, RecordError>;
    fn put(&self, node: &str, vmid: u32, image: &DeployedImage) -> Result<(), RecordError>;
}

/// The JSON record file as [`ImageRecords`], re-read on every call.
#[derive(Clone, Debug)]
pub struct FileRecords(pub PathBuf);

impl FileRecords {
    pub fn shared(path: &Path) -> Arc<dyn ImageRecords> {
        Arc::new(FileRecords(path.to_path_buf()))
    }
}

impl ImageRecords for FileRecords {
    fn get(&self, node: &str, vmid: u32) -> Result<Option<DeployedImage>, RecordError> {
        Ok(RecordStore::open(&self.0)?.get(node, vmid).cloned())
    }

    fn put(&self, node: &str, vmid: u32, image: &DeployedImage) -> Result<(), RecordError> {
        RecordStore::open(&self.0)?.put(node, vmid, image.clone())
    }
}

#[derive(Default, Serialize, Deserialize)]
struct FileDoc {
    version: u32,
    /// Keyed `node/vmid`; node names cannot contain `/`.
    guests: BTreeMap<String, DeployedImage>,
}

pub struct RecordStore {
    path: PathBuf,
    doc: FileDoc,
}

fn key(node: &str, vmid: u32) -> String {
    format!("{node}/{vmid}")
}

fn read_doc(path: &Path) -> Result<FileDoc, RecordError> {
    let io = |e: std::io::Error| RecordError::Io {
        path: path.to_path_buf(),
        reason: e.to_string(),
    };
    let doc = match File::open(path) {
        Ok(f) => {
            let mut buf = Vec::new();
            f.take(MAX_RECORD_FILE + 1)
                .read_to_end(&mut buf)
                .map_err(io)?;
            if buf.len() as u64 > MAX_RECORD_FILE {
                return Err(RecordError::Format(path.to_path_buf()));
            }
            let d: FileDoc = serde_json::from_slice(&buf)
                .map_err(|_| RecordError::Format(path.to_path_buf()))?;
            if d.version != FORMAT_VERSION {
                return Err(RecordError::Format(path.to_path_buf()));
            }
            d
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileDoc {
            version: FORMAT_VERSION,
            guests: BTreeMap::new(),
        },
        Err(e) => return Err(io(e)),
    };
    Ok(doc)
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

impl RecordStore {
    /// A missing file is an empty store; a file that is not ours is an error,
    /// so a typo in the path cannot start overwriting something else.
    pub fn open(path: &Path) -> Result<Self, RecordError> {
        Ok(RecordStore {
            path: path.to_path_buf(),
            doc: read_doc(path)?,
        })
    }

    /// Every recorded guest as (node, vmid, image); keys that do not parse
    /// are skipped, as `put` never writes one.
    pub fn entries(&self) -> Vec<(String, u32, &DeployedImage)> {
        self.doc
            .guests
            .iter()
            .filter_map(|(k, v)| {
                let (node, vmid) = k.rsplit_once('/')?;
                Some((node.to_string(), vmid.parse().ok()?, v))
            })
            .collect()
    }

    pub fn get(&self, node: &str, vmid: u32) -> Option<&DeployedImage> {
        self.doc.guests.get(&key(node, vmid))
    }

    /// Records (or replaces) a guest's image and makes it durable before
    /// returning: lock a sibling lock file, re-read the file (another writer
    /// may have added guests since this store was opened), write a uniquely
    /// named sibling, fsync it, rename over, fsync the directory.
    pub fn put(&mut self, node: &str, vmid: u32, image: DeployedImage) -> Result<(), RecordError> {
        let io = |e: std::io::Error| RecordError::Io {
            path: self.path.clone(),
            reason: e.to_string(),
        };
        if node.is_empty() || node.contains('/') {
            return Err(RecordError::Format(self.path.clone()));
        }
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = self
            .path
            .file_name()
            .ok_or_else(|| RecordError::Format(self.path.clone()))?;
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        // Held until the end of the function; the lock goes with the handle.
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(lock_name))
            .map_err(io)?;
        {
            use std::os::fd::AsRawFd;
            // SAFETY: the descriptor is open for the whole call.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(io(std::io::Error::last_os_error()));
            }
        }
        let mut next = read_doc(&self.path)?;
        next.guests.insert(key(node, vmid), image);
        let bytes = serde_json::to_vec_pretty(&next)
            .map_err(|e| io(std::io::Error::other(e.to_string())))?;
        let mut tmp_name = name.to_os_string();
        tmp_name.push(format!(
            ".tmp.{}.{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp = dir.join(tmp_name);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(io)?;
        let written = f.write_all(&bytes).and_then(|()| f.sync_all());
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(io(e));
        }
        if let Err(e) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(io(e));
        }
        File::open(dir).and_then(|d| d.sync_all()).map_err(io)?;
        self.doc = next;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateStatus {
    /// No record: Concord does not know what the guest runs, and will not say.
    NotAdopted,
    UpToDate,
    Available {
        from: Digest,
        to: Digest,
    },
    /// The record follows another reference than the one resolved; comparing
    /// their digests would say nothing.
    DifferentReference,
}

/// Compares digests and nothing else, and changes nothing. The platform
/// manifest digest decides: the index digest also changes when only another
/// architecture was rebuilt, which is no update for this guest.
pub fn update_available(record: Option<&DeployedImage>, resolved: &Resolved) -> UpdateStatus {
    let Some(rec) = record else {
        return UpdateStatus::NotAdopted;
    };
    let mut wanted = resolved.reference.clone();
    wanted.digest = None;
    if rec.reference != wanted.to_string() {
        return UpdateStatus::DifferentReference;
    }
    if rec.platform_digest == resolved.platform_digest {
        UpdateStatus::UpToDate
    } else {
        UpdateStatus::Available {
            from: rec.platform_digest.clone(),
            to: resolved.platform_digest.clone(),
        }
    }
}
