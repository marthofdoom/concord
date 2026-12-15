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
/// The appliance's board-local status page (`docs/APPLIANCE-API.md`, "The status page").
pub const STATUS_PORT: u16 = 8018;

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

/// One `some` or `full` line of a pressure file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PsiLine {
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
    /// Microseconds stalled since boot.
    pub total: u64,
}

/// One `/proc/pressure/*` file. Older kernels give cpu no `full` line.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Psi {
    pub some: PsiLine,
    pub full: Option<PsiLine>,
}

/// A resource a pressure file is missing for (PSI off, or unreadable) is `None`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Pressure {
    pub cpu: Option<Psi>,
    pub memory: Option<Psi>,
    pub io: Option<Psi>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZfsArc {
    pub c_max: u64,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuFacts {
    pub model: Option<String>,
    /// The first processor's flags; migration needs the target to have them.
    pub flags: Vec<String>,
    pub threads: u32,
}

/// A physical block device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockFacts {
    pub name: String,
    /// The active scheduler, e.g. `none` or `mq-deadline`.
    pub scheduler: Option<String>,
    /// Whether `io.cost` is switched on for this device (`enable=1` in the
    /// root cgroup's `io.cost.qos`); `None` when the file or the device's
    /// `MAJ:MIN` cannot be read.
    pub io_cost_enabled: Option<bool>,
}

/// A physical network interface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicFacts {
    pub name: String,
    /// `None` when the link is down or the driver reports no speed.
    pub speed_mbps: Option<u32>,
    pub operstate: Option<String>,
}

/// `GET /v1/host/report`: what the host itself can tell, read-only. Every
/// fact that cannot be read is `None` or empty, never an error.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HostFacts {
    pub pressure: Pressure,
    pub mem_total_bytes: Option<u64>,
    pub mem_available_bytes: Option<u64>,
    /// `pages_shared`: deduplicated pages in use. Kept for older readers; the
    /// figure PVE shows, and Concord stores, is `ksm_saved_bytes`.
    pub ksm_pages_shared: Option<u64>,
    /// Memory KSM saves: `pages_sharing` (the sites that share a page) times
    /// the kernel's page size, the same counter PVE's node status reports.
    /// Absent from agents that predate it.
    #[serde(default)]
    pub ksm_saved_bytes: Option<u64>,
    /// `None` when the host has no ZFS.
    pub zfs_arc: Option<ZfsArc>,
    pub cpu: CpuFacts,
    /// The kernel offers `io.cost` (the root cgroup has `io.cost.qos`); whether
    /// it is enabled is per device, in `block_devices`.
    pub io_cost_supported: bool,
    pub block_devices: Vec<BlockFacts>,
    pub nics: Vec<NicFacts>,
    pub uptime_secs: Option<f64>,
    pub boot_id: Option<String>,
    /// Every module the agent's `required_modules` names is loaded (true
    /// when none are configured).
    pub storage_module_ok: bool,
    pub missing_modules: Vec<String>,
}

/// `GET /v1/paths/{vmid}/{mpN}`: whether the guest's bind source exists here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathCheck {
    pub exists: bool,
    /// The source as the guest's config has it, trailing slashes dropped.
    pub path: String,
    pub is_dir: bool,
    /// The filesystem it is on (`ext4`, `zfs`, ...), or `0x...` for one the
    /// agent has no name for; `None` when the path does not exist.
    pub fs_type: Option<String>,
}

/// `GET /v1/config/{vmid}`: a container's config as the agent reads it from the
/// host, for the guests PVE refuses to a read-only token.
///
/// Only keys on the inventory's allowlist (`guest_config`) carry a value. `env`
/// (a container's `lxc.environment.runtime` lines), `hookscript`, `entrypoint`,
/// the description and every other key that can hold a secret are named in
/// `omitted` and never sent; so are the values of the raw `lxc.*` settings, of
/// which only the names are in `lxc_keys`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestConfigView {
    /// Allowlisted keys and their values, in the shape of PVE's own `/config`
    /// answer (every value a string).
    pub config: serde_json::Map<String, serde_json::Value>,
    /// Names of the keys left out, sorted; `(unrecognised)` stands for any
    /// key the allowlist does not know.
    pub omitted: Vec<String>,
    /// Names of the raw `lxc.*` settings, sorted.
    pub lxc_keys: Vec<String>,
}

/// One mount point line of a container's config: `mp0` and its value as
/// PVE stores it (`/mnt/share,mp=/data,shared=1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountLine {
    pub key: String,
    pub value: String,
}

/// Which end of a move an agent is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MoveRole {
    Source,
    Target,
}

/// `PUT /v1/migrations/{id}`: tells an agent, before anything is sent to
/// Proxmox, that the move `id` is about to take the guest from this host
/// (`Source`) or bring it here (`Target`). The agent records what it sees of
/// the guest at that moment, and every later call for the move is judged
/// against that record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveExpect {
    pub vmid: u32,
    /// `qemu` or `lxc`.
    pub kind: String,
    pub role: MoveRole,
    /// Concord's name for the other host, kept for the record.
    pub peer: String,
    /// Target only: the storages the move's volumes land on.
    #[serde(default)]
    pub storages: Vec<String>,
    /// The container's shared bind mounts. The target keeps them to add
    /// once the container has arrived. The source reads its own in the
    /// guest's config and refuses the move if these are not the same.
    #[serde(default)]
    pub mounts: Vec<MountLine>,
    /// Source only: the `proof_hash` of the target agent's record of this
    /// move. The source's agent restores its copy only for the proof that
    /// hashes to it, which the target's agent gives out once no copy of the
    /// guest can run there (`release`). Without it the source's agent
    /// restores nothing for the move.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_hash: Option<String>,
}

/// An agent's record of a move, as it answers `PUT /v1/migrations/{id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveRecord {
    pub id: String,
    pub vmid: u32,
    pub kind: String,
    pub role: MoveRole,
    pub peer: String,
    /// Seconds since the epoch.
    pub created: u64,
    pub storages: Vec<String>,
    /// Source: the shared bind mounts the agent read in the guest's config
    /// when the move was announced. Target: the ones it was given.
    pub mounts: Vec<MountLine>,
    /// Hex SHA-256 of the proof the target's agent gives out with `release`.
    /// Target: of its own proof. Source: the one it was announced with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_hash: Option<String>,
}

/// `POST /v1/migrations/{id}/restore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreSource {
    /// Start the guest once it is unlocked and has its mounts back.
    pub start: bool,
    /// What the target's agent answered to `release`: its word that no copy
    /// of the guest can run on the target.
    pub proof: String,
}

/// `POST /v1/migrations/{id}/retire`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetireSource {
    /// The `digest` of the source copy's config as the caller read it from
    /// Proxmox when it decided to retire the copy.
    pub digest: String,
}

/// What an agent did for a move, in a sentence for the journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveDone {
    pub done: String,
}

/// The answer to `POST /v1/migrations/{id}/release`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveReleased {
    pub done: String,
    /// What the source's agent wants before it restores its copy. Not for a
    /// log or a journal.
    pub proof: String,
}

/// `POST /v1/mounts/check`: whether these shared bind mounts could be added
/// to a container on this host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountsCheck {
    pub mounts: Vec<MountLine>,
}

/// One line of the answer to `POST /v1/mounts/check`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountVerdict {
    pub key: String,
    /// Why the agent would not add it; `None` when it would.
    pub refusal: Option<String>,
    /// The filesystem the source is on here, when it exists.
    pub fs_type: Option<String>,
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
