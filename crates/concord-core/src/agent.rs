//! The host agent's wire format, shared by the agent and its callers so the
//! two cannot drift apart.
//!
//! A caller never hands the agent a path. It names bind mounts by their
//! `mpN` index and says which source it expects there; the agent reads the
//! guest's config itself and refuses when the two disagree.

use serde::{Deserialize, Serialize};

/// The path prefix of every route; a breaking change gets a new one.
pub const API_PREFIX: &str = "/v1";
pub const DEFAULT_PORT: u16 = 8017;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    pub ok: bool,
    pub version: String,
}

/// One bind mount the caller asks about, by index and the source it expects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountRef {
    pub index: u16,
    pub source: String,
}

impl MountRef {
    pub fn key(&self) -> String {
        format!("mp{}", self.index)
    }
}

/// A bind mount source in the one form Concord compares, sends and records.
/// PVE keeps an `mpN` source exactly as it was typed, so `/srv/conf/` and
/// `/srv/conf` name the same directory there; only trailing slashes are
/// dropped, because anything else odd in a path (`//`, `.`, `..`) is for the
/// agent to refuse, not for a caller to tidy into something else.
pub fn bind_source(src: &str) -> &str {
    match src.trim_end_matches('/') {
        "" if src.starts_with('/') => "/",
        t => t,
    }
}

/// `POST /v1/binds/{vmid}/snapshot`. The id is the caller's, chosen and
/// recorded before the request, so a caller that crashed mid-request can
/// still find and delete what the agent made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRequest {
    pub id: String,
    pub mounts: Vec<MountRef>,
}

/// One bind mount as copied: counts and the digest of its manifest (every
/// entry's type, mode, owner, size, mtime, link target, xattrs, hardlink
/// group and content hash).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountCopy {
    pub index: u16,
    pub source: String,
    pub entries: u64,
    pub bytes: u64,
    pub manifest_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotInfo {
    pub id: String,
    pub vmid: u32,
    /// Seconds since the epoch.
    pub created: u64,
    pub mounts: Vec<MountCopy>,
    /// What each restore moved out of the way, kept beside the bind until
    /// the snapshot is deleted.
    #[serde(default)]
    pub replaced: Vec<String>,
    #[serde(default)]
    pub restores: u32,
}

/// One bind mount of the guest as the agent reads it from the guest's config.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindInfo {
    pub index: u16,
    pub source: String,
    pub read_only: bool,
    /// Why the agent would refuse to copy it; `None` when it would not.
    pub refusal: Option<String>,
    /// Bytes of file content, when asked for and the bind is usable.
    pub bytes: Option<u64>,
}

/// `GET /v1/binds/{vmid}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBinds {
    pub vmid: u32,
    /// As `pct status` reports it.
    pub status: String,
    pub binds: Vec<BindInfo>,
    /// Free bytes on the agent's store.
    pub store_free: u64,
    /// Bytes the agent keeps free beyond a copy.
    pub margin: u64,
    pub snapshots: Vec<SnapshotInfo>,
}

/// The body of every error answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
}

/// Snapshot ids are file names on the host, so they are kept to a small,
/// unambiguous alphabet.
pub fn valid_snapshot_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !id.starts_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_ids() {
        for ok in ["a", "upd-181-1700000000000", &"x".repeat(64)] {
            assert!(valid_snapshot_id(ok), "{ok}");
        }
        for bad in ["", "-a", "a/b", "..", "a.b", "a b", &"x".repeat(65), "é"] {
            assert!(!valid_snapshot_id(bad), "{bad}");
        }
    }

    #[test]
    fn bind_sources_lose_only_their_trailing_slashes() {
        for (typed, want) in [
            ("/srv/conf", "/srv/conf"),
            ("/srv/conf/", "/srv/conf"),
            ("/srv/conf///", "/srv/conf"),
            ("/", "/"),
            ("//", "/"),
            // Left for the agent to refuse.
            ("/srv//conf/", "/srv//conf"),
            ("/srv/./conf", "/srv/./conf"),
            ("srv/conf/", "srv/conf"),
        ] {
            assert_eq!(bind_source(typed), want, "{typed}");
        }
    }
}
