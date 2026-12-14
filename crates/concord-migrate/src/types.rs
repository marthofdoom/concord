//! The answer a preflight gives: a list of named checks and the plan that
//! would run if none failed. Plain data, so the API, `concordctl` and the
//! console all show the same thing.

use concord_core::agent::MountLine;
use concord_core::GuestKind;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    /// The move can run, but the operator should know this first.
    Warn,
    /// The move cannot run as asked; `reason` says why.
    Fail,
}

/// One thing looked at. Every `Fail` has a reason; a failure the operator can
/// resolve also has a `fix`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// A short stable key (`storage:local-lvm`, `bridge:vmbr0`, `cpu`), so a
    /// client can tell which check it is looking at.
    pub name: String,
    pub status: Status,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

impl Check {
    pub fn pass(name: impl Into<String>, reason: impl Into<String>) -> Self {
        Check {
            name: name.into(),
            status: Status::Pass,
            reason: reason.into(),
            fix: None,
        }
    }

    pub fn warn(name: impl Into<String>, reason: impl Into<String>) -> Self {
        Check {
            name: name.into(),
            status: Status::Warn,
            reason: reason.into(),
            fix: None,
        }
    }

    pub fn fail(name: impl Into<String>, reason: impl Into<String>) -> Self {
        Check {
            name: name.into(),
            status: Status::Fail,
            reason: reason.into(),
            fix: None,
        }
    }

    pub fn with_fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = Some(fix.into());
        self
    }
}

/// How the guest would travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// A running VM moves live (`online=1`).
    Online,
    /// A running container is stopped, moved and started (`restart=1`): PVE
    /// has no live container migration.
    Restart,
    /// The guest is stopped (or has to be) for the move.
    Offline,
}

/// What the preflight settled on for one source storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoragePair {
    pub source: String,
    /// `None` when no target storage would do.
    pub target: Option<String>,
    /// The volumes that go through it, as config keys (`scsi0`, `unused1`).
    pub volumes: Vec<String>,
    /// Their provisioned size; thin pools count this, not what is in use.
    pub bytes: u64,
}

/// One volume of the guest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumePlan {
    /// The config key: `scsi0`, `efidisk0`, `rootfs`, `mp1`, `unused2`.
    pub key: String,
    pub volume: String,
    pub source_storage: String,
    pub bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgePair {
    pub source: String,
    /// `None` when the target has no such bridge.
    pub target: Option<String>,
    /// The NICs (`net0`) that sit on it.
    pub nics: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressPlan {
    pub address: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub volumes: Vec<VolumePlan>,
    pub storage_map: Vec<StoragePair>,
    /// The `target-storage` parameter as PVE takes it (`src:dst,...`), when
    /// every storage has a target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_param: Option<String>,
    pub bridge_map: Vec<BridgePair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_param: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<AddressPlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// Why that mode.
    pub mode_reason: String,
    /// A container's shared bind mounts (`mpN` and its value). Proxmox's
    /// target would refuse them, so the host agents take them off before the
    /// move and add them on the target before the container starts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_mounts: Vec<MountLine>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestRef {
    pub host: String,
    pub vmid: u32,
    pub kind: GuestKind,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub guest: GuestRef,
    pub target: String,
    /// No check failed. Warnings do not stop a move.
    pub ok: bool,
    pub checks: Vec<Check>,
    pub plan: Plan,
}

impl Report {
    pub fn failures(&self) -> impl Iterator<Item = &Check> {
        self.checks.iter().filter(|c| c.status == Status::Fail)
    }

    /// The refusal as the rest of Concord reports one, or `None` when the
    /// move may go ahead.
    pub fn refusal(&self) -> Option<concord_core::Error> {
        let why: Vec<String> = self
            .failures()
            .map(|c| format!("{}: {}", c.name, c.reason))
            .collect();
        if why.is_empty() {
            None
        } else {
            Some(concord_core::Error::NotSupported {
                operation: "migrate",
                reason: why.join("; "),
            })
        }
    }
}

/// Binary-unit size for a sentence: `34.0 GiB`.
pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}
