//! The published shape of the inventory. These types are the API's JSON, so a
//! field is `Option` wherever PVE omits it (stopped guests have no `pid`,
//! offline nodes no `uptime`) rather than defaulted to a made-up zero.

use concord_core::appliance::ApplianceView;
use concord_core::{GuestKind, HostKind};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// One coherent picture of the estate. Built whole by one cycle and swapped in
/// whole, so a reader never sees half of cycle N and half of N+1.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EstateSnapshot {
    /// 1 for the first published cycle.
    pub cycle: u64,
    /// Unix seconds when the cycle finished.
    pub taken_at: u64,
    pub hosts: Vec<Host>,
    /// VMIDs present on more than one host. VMIDs are meant to be
    /// estate-unique; a clash is reported, never merged, because merging would
    /// hide which host a later action should touch.
    pub conflicts: Vec<Conflict>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostStatus {
    /// Configured but not yet polled.
    Pending,
    Ok,
    Unreachable,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Host {
    /// The operator's name for the host (not necessarily its PVE node name).
    pub name: String,
    /// The PVE node name, once known.
    pub node: Option<String>,
    pub status: HostStatus,
    /// A PVE node or an island appliance. Not serialised for a PVE host, so its JSON is
    /// what it was before appliances.
    #[serde(default, skip_serializing_if = "HostKind::is_pve")]
    pub kind: HostKind,
    /// Why the host is unreachable; already free of credentials.
    pub error: Option<String>,
    /// The version the host reports: PVE's, or the appliance daemon's own.
    pub pve_version: Option<String>,
    /// The host's CPU architecture as PVE names it in a guest's `arch` (`amd64`, `arm64`),
    /// from the kernel it reports (`current-kernel.machine`), or the board's own card. A
    /// machine this does not know is kept as the host spelled it. Absent until a read of it
    /// has succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Unix seconds of the last fully successful poll.
    pub last_success: Option<u64>,
    /// An appliance's node card (`GET /v1/appliance`), as of the last poll that read it. When
    /// `appliance_error` is set this is the card from before it, and is stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appliance: Option<ApplianceView>,
    /// Why the card could not be read this poll. The host itself can still be `ok`: the card
    /// is context, not inventory, so its failure never takes the host out of the estate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appliance_error: Option<String>,
    pub guests: Vec<Guest>,
}

/// A host without its guests, for the host overview.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HostSummary {
    pub name: String,
    pub node: Option<String>,
    pub status: HostStatus,
    #[serde(default, skip_serializing_if = "HostKind::is_pve")]
    pub kind: HostKind,
    pub error: Option<String>,
    pub pve_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    pub last_success: Option<u64>,
    /// The card, stale: see [`Host::appliance_error`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appliance_error: Option<String>,
    pub guest_count: usize,
    pub stale_guests: usize,
}

impl Host {
    /// The architecture a guest of this host runs as, in PVE's names, or `None` when it cannot be
    /// said. Never guessed: the guest's own (its config's `arch`, or for a guest on an appliance
    /// the board's own entry for it), else `amd64` for a container on a PVE host whose config was
    /// read and has no `arch` line, which is PVE's default for the key (`PVE::LXC::Config`,
    /// `arch`). A container whose config was not read, a VM, and anything on an appliance the
    /// board did not name are unknown.
    pub fn guest_arch<'a>(&self, g: &'a Guest) -> Option<&'a str> {
        if let Some(a) = &g.arch {
            return Some(a);
        }
        (self.kind == HostKind::Pve && g.kind == GuestKind::Lxc && g.config.is_some())
            .then_some("amd64")
    }

    pub fn summary(&self) -> HostSummary {
        HostSummary {
            name: self.name.clone(),
            node: self.node.clone(),
            status: self.status,
            kind: self.kind,
            error: self.error.clone(),
            pve_version: self.pve_version.clone(),
            arch: self.arch.clone(),
            last_success: self.last_success,
            appliance_error: self.appliance_error.clone(),
            guest_count: self.guests.len(),
            stale_guests: self.guests.iter().filter(|g| g.stale).count(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Guest {
    pub vmid: u32,
    pub kind: GuestKind,
    /// The PVE node the guest was listed under (differs from the host's `node`
    /// only when the host is really a cluster).
    pub node: String,
    /// Absent in PVE's list for guests with no name set.
    pub name: Option<String>,
    /// A container's architecture as its config spells it (`amd64`, `arm64`); for a guest on an
    /// appliance, the board's own entry for it. Absent for a VM (QEMU's `arch` names machines
    /// differently) and while no config has been read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// PVE's status string verbatim (`running`, `stopped`, `paused`, ...): an
    /// unknown value must survive rather than fail the poll.
    pub status: String,
    pub cpus: Option<f64>,
    pub maxmem: Option<u64>,
    pub mem: Option<u64>,
    pub uptime: Option<u64>,
    pub template: bool,
    pub tags: Vec<String>,
    /// The data is from an earlier poll: the host or node did not answer.
    pub stale: bool,
    /// The keys of `/config` known to be safe to show. Omitted from list views.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Map<String, Value>>,
    /// Names of the `/config` keys left out of `config`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_omitted: Vec<String>,
    /// Proxmox refused the config to this read-only token (a container that
    /// sets `env`). `config` is then absent for that reason, not by accident,
    /// unless the host agent supplied it (`config_from_agent`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub config_restricted: bool,
    /// `config`, `config_omitted` and `lxc_keys` were read by the host's agent
    /// from the config file on the host, because Proxmox refused them to the
    /// read-only token. Only keys the allowlist shows are in it, as in PVE's own.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub config_from_agent: bool,
    /// Names of the container's raw `lxc.*` settings; their values stay out
    /// of the inventory. The placement detectors judge by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lxc_keys: Vec<String>,
    /// PVE's HA manager manages the guest (`status/current` `ha.managed`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ha: bool,
    /// A replication job covers the guest.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replicated: bool,
    /// Why the per-guest detail calls failed; the list data above is still
    /// the latest known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub vmid: u32,
    pub hosts: Vec<String>,
}
