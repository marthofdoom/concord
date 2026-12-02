//! The appliance node card and everything read from it (`docs/APPLIANCE-API.md`):
//! the serde types of `GET /v1/appliance` and `GET /v1/appliance/pools/importable`, a strict parser
//! for `concord-bootctl` output, and the typed alerts the controller derives from a card.
//!
//! Both sides of the wire use these types. They are tolerant on read (an unknown field is ignored,
//! so a newer appliance still parses within `api: 1`) and strict only where the contract says so:
//! the bootctl parser. Nothing here does I/O.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::Vmid;

/// The API version these types describe.
pub const API_VERSION: u32 = 1;

fn yes() -> bool {
    true
}

// ---------------------------------------------------------------------------------------------
// The node card
// ---------------------------------------------------------------------------------------------

/// `GET /v1/appliance`: the whole node card in one call.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ApplianceView {
    pub api: u32,
    pub version: String,
    pub node: String,
    #[serde(default)]
    pub role: String,
    pub identity: Identity,
    pub board: Board,
    pub bootctl_status: BootctlStatus,
    #[serde(default)]
    pub script_check: Option<ScriptCheck>,
    /// Keyed by slot name (`A`, `B`).
    #[serde(default)]
    pub slots: BTreeMap<String, SlotInfo>,
    pub health: Health,
    #[serde(default)]
    pub resources: Resources,
    #[serde(default)]
    pub pools: Vec<Pool>,
    #[serde(default)]
    pub guests: Vec<GuestEntry>,
    /// Task ids (UPIDs) running now; opaque to the controller.
    #[serde(default)]
    pub tasks_running: Vec<String>,
    /// The running or last OS update; `null` when there has never been one.
    #[serde(default)]
    pub update: Option<UpdateRecord>,
    /// The §12 fence record; `null` when the board is not fenced. While fenced the daemon never
    /// imports pools or starts guests, and still serves every read.
    #[serde(default)]
    pub fenced: Option<Fenced>,
    /// Import reports the controller has not acknowledged yet, oldest first; see [`ImportReport`].
    #[serde(default)]
    pub import_reports: Vec<ImportReport>,
}

/// `/state/concord/fenced`: written by a controller through `POST /v1/appliance/fence` before an
/// emergency fallback twin may start, cleared only by `POST /v1/appliance/unfence`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Fenced {
    /// Unix seconds when the board recorded the fence.
    pub since: u64,
    pub reason: String,
    /// The id of the controller that wrote it.
    pub by: String,
}

/// Who a board is. The pin plus `base_mac` identify it, never its address.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    pub cert_fingerprint: String,
    pub base_mac: String,
    #[serde(default)]
    pub machine_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Board {
    pub profile: String,
    pub model: String,
    #[serde(default)]
    pub soc: Option<String>,
    pub arch: String,
    #[serde(default)]
    pub isa: Option<Isa>,
    pub cpus: u32,
    pub ram_bytes: u64,
    #[serde(default)]
    pub kvm: bool,
    #[serde(default)]
    pub storage: Vec<StorageDevice>,
    #[serde(default)]
    pub ports: Vec<Port>,
    #[serde(default)]
    pub usb_ports: Vec<UsbPort>,
    #[serde(default)]
    pub radios: Vec<Radio>,
    #[serde(default)]
    pub watchdog: Option<Watchdog>,
    #[serde(default)]
    pub bootctl: Option<BootctlCapability>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Isa {
    pub level: String,
    #[serde(default)]
    pub features: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StorageDevice {
    pub name: String,
    /// `system` or `data`.
    pub role: String,
    pub transport: String,
    pub bytes: u64,
    #[serde(default)]
    pub by_id: Option<String>,
    #[serde(default)]
    pub partitions: Vec<Partition>,
    /// The pool this disk belongs to, when it is a member of an imported one.
    #[serde(default)]
    pub pool: Option<String>,
    #[serde(default)]
    pub usb: Option<UsbInfo>,
    #[serde(default)]
    pub smart: Option<Smart>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Partition {
    pub label: String,
    #[serde(default)]
    pub mount: Option<String>,
    #[serde(default)]
    pub fs: Option<String>,
    #[serde(default)]
    pub total: Option<u64>,
    #[serde(default)]
    pub avail: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UsbInfo {
    pub vendor_id: String,
    pub product_id: String,
    #[serde(default)]
    pub speed_mbps: Option<u32>,
    #[serde(default)]
    pub port: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Smart {
    pub ok: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Port {
    /// The label on the case.
    pub label: String,
    pub ifname: String,
    pub kind: String,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub link: Option<String>,
    #[serde(default)]
    pub speed_mbps: Option<u32>,
    /// The port guests' bridge is built over.
    #[serde(default)]
    pub uplink: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UsbPort {
    pub label: String,
    pub bus: String,
    pub max_mbps: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Radio {
    pub ifname: String,
    #[serde(default)]
    pub bands: Vec<String>,
    /// `client`, `ap` or `mesh`.
    pub mode: String,
    #[serde(default)]
    pub calibration_backed_up: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Watchdog {
    pub driver: String,
    pub timeout_s: u32,
}

/// What the board's boot control can do: lets the controller offer only what exists.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BootctlCapability {
    pub kind: String,
    pub version: String,
    #[serde(default)]
    pub slots: Vec<String>,
    pub trial_deadline_s: u32,
    #[serde(default)]
    pub commands: Vec<String>,
}

/// `concord-bootctl status` and the two fields the daemon adds. The bootctl keys are kept in their
/// own object, so a key a newer bootctl adds survives a round trip; their values are JSON values
/// because a future daemon may add a number or a flag, and an older controller must still read the
/// card. The typed accessors read the keys they know as strings and ignore anything else.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BootctlStatus {
    /// Unix seconds when the daemon read the status.
    #[serde(default)]
    pub read_at: Option<u64>,
    /// `concord-boot-confirm.service` has finished; `script-check` is only trusted after that.
    #[serde(default)]
    pub boot_confirm_done: bool,
    /// The `key=value` lines of `concord-bootctl status`: strings today.
    #[serde(default)]
    pub keys: BTreeMap<String, serde_json::Value>,
}

/// An A/B slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SlotId {
    A,
    B,
}

impl SlotId {
    fn parse(s: &str) -> Option<SlotId> {
        match s {
            "A" => Some(SlotId::A),
            "B" => Some(SlotId::B),
            _ => None,
        }
    }
}

impl fmt::Display for SlotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SlotId::A => "A",
            SlotId::B => "B",
        })
    }
}

/// Which copy of the boot script the bootloader ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootSrc {
    /// `boot.scr`: normal.
    Main,
    /// `boot.scr.bak`: U-Boot could not run `boot.scr`.
    Bak,
    /// The raw copy on boot1: as `Bak`, and every `update-script` candidate fails.
    Raw,
    /// A value a newer bootctl reports.
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootState {
    Valid,
    /// No valid state sector on the state device.
    Invalid,
    Other(String),
}

impl BootctlStatus {
    pub fn from_text(text: &str) -> Result<Self, BootctlParseError> {
        Ok(BootctlStatus {
            read_at: None,
            boot_confirm_done: false,
            keys: parse_bootctl(text)?
                .into_iter()
                .map(|(k, v)| (k, serde_json::Value::String(v)))
                .collect(),
        })
    }

    /// The value of a key, when it is a string. A key of another JSON type reads as absent here;
    /// see [`BootctlStatus::get_value`].
    pub fn get(&self, key: &str) -> Option<&str> {
        self.keys.get(key)?.as_str()
    }

    pub fn get_value(&self, key: &str) -> Option<&serde_json::Value> {
        self.keys.get(key)
    }

    /// `None` when the board booted from removable media (`usb`), when the kernel command line has
    /// no `concord.slot` (bootctl prints `?`), or when the key is absent.
    pub fn booted_slot(&self) -> Option<SlotId> {
        SlotId::parse(self.get("booted_slot")?)
    }

    /// The slot the running system was booted as a trial.
    pub fn booted_trial(&self) -> bool {
        self.get("booted_trial") == Some("1")
    }

    pub fn booted_src(&self) -> Option<BootSrc> {
        Some(match self.get("booted_src")? {
            "main" => BootSrc::Main,
            "bak" => BootSrc::Bak,
            "raw" => BootSrc::Raw,
            o => BootSrc::Other(o.to_string()),
        })
    }

    pub fn state(&self) -> Option<BootState> {
        Some(match self.get("state")? {
            "valid" => BootState::Valid,
            "invalid" => BootState::Invalid,
            o => BootState::Other(o.to_string()),
        })
    }

    /// The confirmed active slot. `None` when the state is invalid.
    pub fn active(&self) -> Option<SlotId> {
        SlotId::parse(self.get("active")?)
    }

    /// The slot set to be tried on the next boot (`-` means none).
    pub fn trial(&self) -> Option<SlotId> {
        SlotId::parse(self.get("trial")?)
    }

    pub fn trial_tries_left(&self) -> Option<u32> {
        self.get("trial_tries_left")?.parse().ok()
    }

    pub fn unconfirmed_boots(&self) -> Option<u32> {
        self.get("unconfirmed_boots")?.parse().ok()
    }

    /// The slot whose last trial failed and has not been acknowledged.
    pub fn last_trial_failed(&self) -> Option<SlotId> {
        SlotId::parse(self.get("last_trial_failed")?)
    }

    pub fn auto_switched(&self) -> bool {
        self.get("auto_switched") == Some("yes")
    }

    /// `pending`, `running` or `failed` while a boot-script candidate exists.
    pub fn script_candidate(&self) -> Option<&str> {
        self.get("script_candidate").filter(|v| *v != "-")
    }
}

/// The result of `concord-bootctl script-check`: the three copies of the confirmed boot script.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScriptCheck {
    pub ok: bool,
    /// `ok` or `bad`.
    pub boot_scr: String,
    pub boot_scr_bak: String,
    pub raw: String,
    /// `unreadable` (partition 1 needs repair) or `busy` (mounted elsewhere; ask again). Only set
    /// when the partition could not be checked.
    #[serde(default)]
    pub boot_partition: Option<String>,
    #[serde(default)]
    pub checked_at: Option<u64>,
}

impl ScriptCheck {
    /// Parse `script-check` stdout: one `<copy>=<ok|bad>` line per copy, each followed by
    /// ` sha256=<16 hex>` or ` (absent)`, and a `boot_partition=<why>` line when the partition
    /// could not be read. `ok` is derived the way bootctl derives its exit status.
    pub fn from_text(text: &str) -> Result<Self, BootctlParseError> {
        let (mut m, mut k, mut r, mut part) = (None, None, None, None);
        for (n, line) in lines(text) {
            let (key, val) = split_kv(n, line)?;
            let word = val.split(' ').next().unwrap_or("");
            let rest = val[word.len()..].trim_start();
            let copy = |slot: &mut Option<String>| -> Result<(), BootctlParseError> {
                if !matches!(word, "ok" | "bad") {
                    return Err(BootctlParseError::new(
                        n,
                        format!("{key}: expected ok or bad"),
                    ));
                }
                let tail_ok = rest.is_empty()
                    || rest == "(absent)"
                    || rest
                        .strip_prefix("sha256=")
                        .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()));
                if !tail_ok {
                    return Err(BootctlParseError::new(
                        n,
                        format!("{key}: unexpected {rest:?}"),
                    ));
                }
                if slot.replace(word.to_string()).is_some() {
                    return Err(BootctlParseError::new(n, format!("duplicate key {key}")));
                }
                Ok(())
            };
            match key {
                "boot.scr" => copy(&mut m)?,
                "boot.scr.bak" => copy(&mut k)?,
                "raw" => copy(&mut r)?,
                "boot_partition" => {
                    if !matches!(val, "unreadable" | "busy") {
                        return Err(BootctlParseError::new(
                            n,
                            format!("boot_partition: unknown reason {val:?}"),
                        ));
                    }
                    if part.replace(val.to_string()).is_some() {
                        return Err(BootctlParseError::new(n, "duplicate key boot_partition"));
                    }
                }
                _ => return Err(BootctlParseError::new(n, format!("unknown key {key:?}"))),
            }
        }
        let missing = |k: &str| BootctlParseError::new(0, format!("missing {k} line"));
        let boot_scr = m.ok_or_else(|| missing("boot.scr"))?;
        let boot_scr_bak = k.ok_or_else(|| missing("boot.scr.bak"))?;
        let raw = r.ok_or_else(|| missing("raw"))?;
        let ok = boot_scr == "ok" && boot_scr_bak == "ok" && raw == "ok" && part.is_none();
        Ok(ScriptCheck {
            ok,
            boot_scr,
            boot_scr_bak,
            raw,
            boot_partition: part,
            checked_at: None,
        })
    }

    /// Names of the copies that are damaged or missing. When partition 1 could not be read
    /// bootctl never looked at the two FAT copies (it prints them `bad (absent)`), so they are
    /// unchecked, not damaged, and only the raw copy on boot1 is judged.
    pub fn bad_copies(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.boot_partition.is_none() {
            if self.boot_scr != "ok" {
                v.push("boot.scr");
            }
            if self.boot_scr_bak != "ok" {
                v.push("boot.scr.bak");
            }
        }
        if self.raw != "ok" {
            v.push("raw");
        }
        v
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SlotInfo {
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub image_sha256: Option<String>,
    #[serde(default)]
    pub installed_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Health {
    pub healthy: bool,
    /// `/run/concord/healthy` exists.
    #[serde(default)]
    pub healthy_file: bool,
    #[serde(default)]
    pub since: Option<u64>,
    #[serde(default)]
    pub checks: Vec<HealthCheck>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HealthCheck {
    pub name: String,
    pub ok: bool,
    #[serde(default)]
    pub detail: String,
}

/// The memory budget, in bytes.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Resources {
    #[serde(default)]
    pub mem_total: u64,
    #[serde(default)]
    pub os_used: u64,
    #[serde(default)]
    pub agent_rss: u64,
    #[serde(default)]
    pub arc_max: u64,
    #[serde(default)]
    pub arc_size: u64,
    #[serde(default)]
    pub zram_bytes: u64,
    #[serde(default)]
    pub guests_maxmem_sum: u64,
    #[serde(default)]
    pub unallocated: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Pool {
    pub name: String,
    pub guid: String,
    /// ONLINE, DEGRADED, FAULTED, UNAVAIL, ...
    pub state: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub alloc: u64,
    #[serde(default)]
    pub free: u64,
    #[serde(default)]
    pub frag: Option<u32>,
    #[serde(default)]
    pub scan: Option<Scan>,
    #[serde(default)]
    pub vdevs: Vec<Vdev>,
    #[serde(default)]
    pub zfs_version: Option<String>,
    /// Information only: there is no upgrade endpoint.
    #[serde(default)]
    pub upgrade_available: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Scan {
    /// `scrub` or `resilver`.
    pub func: String,
    /// `scanning`, `finished`, `canceled`, ...
    pub state: String,
    #[serde(default)]
    pub end: Option<u64>,
    #[serde(default)]
    pub errors: u64,
}

/// A vdev group (`name`, with `children`) or a disk (`by_id`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Vdev {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub by_id: Option<String>,
    pub state: String,
    #[serde(default)]
    pub read: u64,
    #[serde(default)]
    pub write: u64,
    #[serde(default)]
    pub cksum: u64,
    #[serde(default)]
    pub children: Vec<Vdev>,
}

impl Vdev {
    fn label(&self) -> &str {
        self.by_id
            .as_deref()
            .or(self.name.as_deref())
            .unwrap_or("?")
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GuestEntry {
    pub vmid: Vmid,
    pub arch: String,
    #[serde(default)]
    pub critical_hint: bool,
    #[serde(default)]
    pub hardware: Vec<HardwareItem>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HardwareItem {
    /// The guest config key: `mp0`, `dev0`, ...
    pub key: String,
    /// `zfs_dataset`, `device`, ...
    pub kind: String,
    #[serde(default)]
    pub pool: Option<String>,
    #[serde(default)]
    pub dataset: Option<String>,
    /// `/dev/disk/by-id` names of the disks behind it.
    #[serde(default)]
    pub devices: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    /// Accepted; the image has not been installed.
    Open,
    /// The image is written and verified in the target slot.
    Installed,
    /// The trial boot has been requested and the board is rebooting.
    Rebooting,
    /// Booted the target slot and confirmed.
    Succeeded,
    /// The target slot failed its trial and the old slot is running.
    RolledBack,
    /// Cancelled before the reboot.
    Cancelled,
    /// The board switched slots by itself during or after the trial (`auto_switched=yes`).
    AutoSwitched,
    /// The update did not complete: the image failed its sha256, the trial could not be
    /// requested, or, once the boot was settled, the board's state matched none of
    /// `succeeded`, `auto_switched` or `rolled_back` ([`reconcile_update`]). `message` says why.
    Failed,
    /// A newer appliance reports a state this controller does not know.
    #[serde(other)]
    Unknown,
}

impl UpdateState {
    /// The record is terminal. A terminal record never blocks a later update.
    pub fn is_final(self) -> bool {
        matches!(
            self,
            UpdateState::Succeeded
                | UpdateState::RolledBack
                | UpdateState::Cancelled
                | UpdateState::AutoSwitched
                | UpdateState::Failed
        )
    }

    /// The record is in flight and the appliance refuses a new update ("another update record is
    /// open"). `Unknown` does not block: a state this controller cannot read is not a reason to
    /// infer a refusal; the appliance's own answer to the request is authoritative.
    pub fn blocks_update(self) -> bool {
        matches!(
            self,
            UpdateState::Open | UpdateState::Installed | UpdateState::Rebooting
        )
    }
}

/// A running or last OS update (`/state/concord/update.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UpdateRecord {
    pub id: String,
    pub version: String,
    pub target_slot: SlotId,
    pub state: UpdateState,
    #[serde(default)]
    pub image_sha256: Option<String>,
    /// The `osupdate` task, once the trial has been requested.
    #[serde(default)]
    pub upid: Option<String>,
    #[serde(default)]
    pub started_at: Option<u64>,
    #[serde(default)]
    pub finished_at: Option<u64>,
    #[serde(default)]
    pub message: Option<String>,
}

/// Seconds past the trial deadline after which a boot counts as settled even if boot-confirm
/// never finished.
/// 300 s, above the second independent forced-reboot unit's 120 s: a board that is about to be
/// rebooted into a rollback must not be marked `Failed` first.
pub const RECONCILE_GRACE_S: u64 = 300;

/// Resolve a `rebooting` update record from the boot state, or `None` while it must stay open.
///
/// A record is never resolved during an unconfirmed trial: on the target's trial boot the board
/// reads `booted_trial=1` with the old slot still `active` until boot-confirm runs, so resolving
/// at start-up would call a good update failed (and that state is terminal). It resolves only once
/// the boot is settled: `boot_confirm_done`, or the trial deadline plus [`RECONCILE_GRACE_S`]
/// passed (`deadline_grace_passed`). Then, in this order, the first rule that matches wins:
/// the target booted and is the confirmed active slot (`Succeeded`); `auto_switched=yes`
/// (`AutoSwitched`); `last_trial_failed` names the target (`RolledBack`); otherwise `Failed`.
/// The order matters: a real auto-switch (booted A, `last_trial_failed=B`, `auto_switched=yes`)
/// matches both of the middle rules and is `AutoSwitched`.
pub fn reconcile_update(
    record: &UpdateRecord,
    status: &BootctlStatus,
    boot_confirm_done: bool,
    deadline_grace_passed: bool,
) -> Option<UpdateState> {
    if record.state != UpdateState::Rebooting || !(boot_confirm_done || deadline_grace_passed) {
        return None;
    }
    let target = record.target_slot;
    if status.booted_slot() == Some(target)
        && status.active() == Some(target)
        && status.trial().is_none()
    {
        Some(UpdateState::Succeeded)
    } else if status.auto_switched() {
        Some(UpdateState::AutoSwitched)
    } else if status.last_trial_failed() == Some(target) {
        Some(UpdateState::RolledBack)
    } else {
        Some(UpdateState::Failed)
    }
}

/// The emergency x86 fallback of one appliance: the controller's own view, never served by the
/// appliance. The twins live on the fallback host and the designated host is controller
/// configuration, so the board has no source for any of it. It is not a field of
/// [`ApplianceView`]; the controller keeps it in its appliance record and uses it to say a guest
/// is "tied, with emergency fallback to <host>".
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Fallback {
    /// The designated x86 PVE host, as the controller names it.
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub twins: Vec<Twin>,
}

/// The stopped x86 twin of one appliance guest on the fallback host.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Twin {
    pub vmid: Vmid,
    pub present: bool,
    /// Unix seconds of the last config-set sync.
    #[serde(default)]
    pub last_config_sync: Option<u64>,
    /// Seconds since that sync, when it was computed.
    #[serde(default)]
    pub age_s: Option<u64>,
}

// ---------------------------------------------------------------------------------------------
// GET /v1/appliance/pools/importable
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ImportablePool {
    pub name: String,
    pub guid: String,
    pub state: String,
    #[serde(default)]
    pub last_hostname: Option<String>,
    #[serde(default)]
    pub last_hostid: Option<String>,
    pub cleanly_exported: bool,
    /// What an import of this pool needs; see [`ImportState`].
    #[serde(default)]
    pub import_state: ImportState,
    /// Every member is USB-attached, so the pool cannot be connected to two hosts at once.
    /// Takeover then needs one confirmation and no fence evidence.
    #[serde(default)]
    pub single_attach: bool,
    #[serde(default)]
    pub vdevs: Vec<ImportableVdev>,
    #[serde(default)]
    pub features_unsupported: Vec<String>,
    #[serde(default)]
    pub ddt_entries: u64,
}

/// Why a board refuses to import a pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportRefusal {
    /// An expected vdev is not attached.
    MissingVdev(String),
    /// The pool uses features this ZFS lacks.
    FeaturesUnsupported(Vec<String>),
    /// A dedup table exists: fatal on under 1 GiB of RAM.
    DedupTable,
    /// The board is fenced: it imports nothing.
    Fenced,
    /// Not exported and last imported by another host: the plain import never forces; use takeover.
    UseTakeover,
    /// Takeover only: `confirmed` is false.
    NotConfirmed,
    /// Takeover only: the pool is reachable by more than one host and no evidence was given.
    NoEvidence,
    /// Takeover only: `last_hostid` is not the pool's current one (an old listing).
    StaleLastHostid,
}

/// Which route asks for the import.
#[derive(Clone, Copy, Debug)]
pub enum ImportRoute<'a> {
    /// The daemon's own import at boot, normal or forced: every refusal of the plain import
    /// except `UseTakeover`, because [`boot_auto_takeover`] decides separately whether a foreign
    /// pool may be forced.
    Boot,
    Plain,
    Takeover(&'a TakeoverRequest),
}

/// Every reason the board refuses `pool` on `route`; empty means allowed. The takeover applies
/// every import refusal (the plain ones) plus its own; the plain import additionally refuses a
/// foreign unexported pool, because `-f` is used only by the takeover route and the boot rule.
/// The dataset `dedup` property is checked by the board once the pool is readable and is not
/// part of the listing.
pub fn import_refusals(
    pool: &ImportablePool,
    route: ImportRoute<'_>,
    fenced: bool,
) -> Vec<ImportRefusal> {
    let mut out = Vec::new();
    if fenced {
        out.push(ImportRefusal::Fenced);
    }
    for v in pool.vdevs.iter().filter(|v| !v.present) {
        out.push(ImportRefusal::MissingVdev(v.by_id.clone()));
    }
    if !pool.features_unsupported.is_empty() {
        out.push(ImportRefusal::FeaturesUnsupported(
            pool.features_unsupported.clone(),
        ));
    }
    if pool.ddt_entries > 0 {
        out.push(ImportRefusal::DedupTable);
    }
    match route {
        ImportRoute::Boot => {}
        ImportRoute::Plain => {
            if pool.import_state == ImportState::ForeignUnexported {
                out.push(ImportRefusal::UseTakeover);
            }
        }
        ImportRoute::Takeover(req) => {
            if !req.confirmed {
                out.push(ImportRefusal::NotConfirmed);
            }
            if !pool.single_attach && req.evidence.is_none() {
                out.push(ImportRefusal::NoEvidence);
            }
            if pool.last_hostid.as_deref() != Some(req.last_hostid.as_str()) {
                out.push(ImportRefusal::StaleLastHostid);
            }
        }
    }
    out
}

/// Whether the daemon imports `pool` at all at boot, normal or forced: no refusal of
/// [`import_refusals`] with [`ImportRoute::Boot`] applies. A refused pool is reported, not imported.
pub fn boot_import_allowed(pool: &ImportablePool, fenced: bool) -> bool {
    import_refusals(pool, ImportRoute::Boot, fenced).is_empty()
}

/// Whether the daemon force-imports `pool` by itself at boot: only a pool listed as expected in
/// `/state/concord/appliance.toml` that is single-attach and foreign-unexported, never on a
/// fenced board, and only when [`boot_import_allowed`] holds, so a missing vdev, unsupported
/// features or a dedup table stop it (a dedup table would otherwise loop the board out of memory
/// on every boot). Any other foreign pool is reported, not imported.
pub fn boot_auto_takeover(pool: &ImportablePool, expected: bool, fenced: bool) -> bool {
    expected
        && pool.single_attach
        && pool.import_state == ImportState::ForeignUnexported
        && boot_import_allowed(pool, fenced)
}

/// The board's fence state at boot. A controller's "not fenced" answer (or no answer) never
/// clears a local record: only `unfence` does, so the result is fenced if either says so.
pub fn boot_fenced(local_record: bool, controller_says_fenced: Option<bool>) -> bool {
    local_record || controller_says_fenced == Some(true)
}

/// How a pool was brought in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportKind {
    Normal,
    /// `zpool import -f`: a takeover, or the unattended boot rule.
    Forced,
}

/// Written by a host for every pool import it performs (boot normal or forced, API import,
/// takeover), persisted (appliances in `/state/concord/import-reports/`, PVE hosts in their
/// agent's store) and kept until the controller acknowledges it, so a daemon restart or a
/// controller that was down loses nothing. `seq` is monotonic per host (across pools) and is for
/// ingest and acknowledgement only, so a controller can tell what it has ingested; it is stored
/// beside the hostid and lost only together with it, so a host never restarts at 1 under the
/// same hostid. `at` is unix seconds on the host's own clock and is information only: a board
/// has no reliable clock before NTP. Ownership is ordered by `txg`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub guid: String,
    pub hostid: String,
    pub host: String,
    pub kind: ImportKind,
    pub seq: u64,
    pub at: u64,
    /// The pool's transaction group read right after the import (`zpool sync` then
    /// `zdb -e -p /dev/disk/by-id -u <pool>`: the last synced txg; see APPLIANCE-API.md "Import
    /// reports"). Every import starts
    /// from the newest uberblock on the disks and a suspended pool writes nothing, so the
    /// host that imported later always reports the higher one. Absent from a host that could
    /// not read it (an older agent, a failed read): such a report never changes the owner
    /// across hosts, and from the owner it makes the owner's position unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txg: Option<u64>,
}

/// What [`PoolOwnership::apply`] did with a report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// The record changed: a new owner, or a newer import by the same owner.
    Applied,
    /// A resend, a report older than one already ingested from its host, a stale txg, or a report
    /// a decision already ruled on. Nothing needs attention.
    Ignored,
    /// A report from another host that cannot be ordered: it, or the owner's newest import, has
    /// no txg. The record's owner is unchanged but it is marked contested, and the controller
    /// alerts.
    Unordered,
    /// Two different hosts report the same txg: both imported the same on-disk state, which only
    /// a pool reachable by more than one host allows. The owner is unchanged, the record is marked
    /// contested and the controller alerts (fence evidence decides which host keeps the pool).
    SplitBrain,
}

/// One host's newest import of a pool, as far as the controller has ingested its reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Claim {
    /// The `seq` of the newest report ingested from this host for this pool. It is what makes a
    /// resend recognisable; it never orders one host against another.
    pub seq: u64,
    /// The txg of that import, `None` when the host could not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txg: Option<u64>,
}

/// Who owns a pool, as the CONTROLLER records it, keyed by pool guid in its state store. The
/// board keeps no such marker and never serves one: "taken over elsewhere" means this record's
/// `owner_hostid` differs from the asking host's hostid. The owner changes only through
/// [`PoolOwnership::apply`] on an [`ImportReport`] or through [`PoolOwnership::resolve`], never
/// from which host lists the pool imported (in the stale-host case both do).
/// `previous_confirmed` is set when the previous host reports the pool not imported.
///
/// What this record decides is whether a host is told to `zpool export -f` a pool, so it keeps
/// these invariants for every order and repetition of reports and decisions. They rest on what a
/// host guarantees about its own reports: `seq` grows with every import and is never reused under
/// the same hostid, and the synced txg a host reads never goes down. `ownership_proof.rs` checks
/// them over every interleaving of small sets of reports.
/// - **I1, an export needs evidence.** [`should_force_export`] is true for a host only when the
///   record is uncontested, names another owner and has ingested that host's newest report. The
///   owner is the first host that reported the pool, or got there by a decision, or by a report
///   whose txg is above every txg ingested before it. A report that cannot be ordered against
///   the owner's newest import never moves the owner: it contests the pool.
/// - **I2, a decision stands.** After [`PoolOwnership::resolve`], every report the decision had
///   seen, and every report from another host with a txg at or below the highest txg it had seen
///   ([`Resolved::floor`]), is `Ignored`. Only a report it had not seen can reopen the question:
///   one with a txg above the floor, or a newer one without a txg. Nothing but `resolve` clears
///   a contest.
/// - **I3, no clocks and no arrival order.** `at` and `since` are information: no outcome reads
///   them. When every report has a txg and no two hosts share one, the owner is the host with
///   the highest, in whatever order the reports arrive.
/// - **I4, a resend changes nothing.** A report that was already ingested is `Ignored` and
///   leaves the record exactly as it was. One older than its host's newest ingested report is
///   `Ignored` too; all it can add is how far the disks had got (`high_txg`).
/// - **I5, the live pool stays.** The host that imported last is never told to export, unless a
///   decision taken after its newest report was ingested kept another host.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PoolOwnership {
    pub owner_hostid: String,
    pub owner_host: String,
    pub previous_hostid: Option<String>,
    pub previous_host: Option<String>,
    /// Unix seconds (the owner's clock) of the owner's newest import; information only.
    pub at: u64,
    /// The previous host reported the pool is not imported there.
    pub previous_confirmed: bool,
    /// The txg of the owner's newest import (its [`Claim`]). `None` when that import had none:
    /// the owner's position is then unknown, and another host's report is `Unordered` until the
    /// owner reports a txg again.
    pub owner_txg: Option<u64>,
    /// Each host's newest ingested import of this pool, by hostid. One entry per host that ever
    /// reported the pool, so it is bounded by the number of hosts.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub claims: BTreeMap<String, Claim>,
    /// The highest txg any ingested report carried. Only a txg above it can be a later import.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_txg: Option<u64>,
    /// Set when ownership cannot be told from the reports; see [`Contest`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contested: Option<Contest>,
    /// The decision that last cleared a contest, kept on the record as the audit trail; its
    /// `floor` stays in force.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<Resolved>,
}

/// Why a pool's ownership is contested.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContestReason {
    /// Another host's report has no txg (an older agent, or a failed read) against an owner whose
    /// newest import has one.
    Unordered,
    /// Two hosts reported the same txg.
    SplitBrain,
    /// The owner's newest import has no txg and another host reported against it: the owner may
    /// be wrong.
    NoTxgRecord,
}

/// An open question about who owns a pool. While it is set nothing force-exports the pool
/// ([`should_force_export`] is false for every host) and the controller's alert stays open and
/// names `hosts`. A later higher-txg report still orders the owner, but never clears this: only
/// [`PoolOwnership::resolve`] does.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Contest {
    /// The `at` of the report that opened it; information only.
    pub since: u64,
    pub reason: ContestReason,
    /// Hostids involved: the owner on record, every host that reported against it, and any host
    /// that became owner by a higher txg while contested. Each has a [`Claim`] on the record.
    pub hosts: Vec<String>,
}

/// What ends a contest: an operator's call, or fence evidence for the host that loses the pool.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContestDecision {
    /// The operator says `keep_hostid` owns the pool; `by` is the operator's name.
    Operator {
        keep_hostid: String,
        keep_host: String,
        by: String,
    },
    /// A confirmed fence record (the controller's id) for `fenced_hostid`, a contested host;
    /// `keep_hostid`, another contested host, keeps the pool.
    Fence {
        id: String,
        fenced_hostid: String,
        keep_hostid: String,
        keep_host: String,
    },
}

/// A cleared contest, kept on the record.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Resolved {
    pub contest: Contest,
    pub decision: ContestDecision,
    /// Unix seconds on the controller's clock; information only.
    pub at: u64,
    /// The highest txg any report had carried when the decision was taken. The decision ruled on
    /// every on-disk state up to it, so a report from a host other than the owner at or below it
    /// is `Ignored`: it can neither take the pool nor contest it again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor: Option<u64>,
}

impl PoolOwnership {
    /// The record for a pool with no record yet (there is no owner to change, so a report
    /// without a txg may start one).
    pub fn from_report(report: &ImportReport) -> Self {
        let claim = Claim {
            seq: report.seq,
            txg: report.txg,
        };
        PoolOwnership {
            owner_hostid: report.hostid.clone(),
            owner_host: report.host.clone(),
            previous_hostid: None,
            previous_host: None,
            at: report.at,
            previous_confirmed: false,
            owner_txg: report.txg,
            claims: BTreeMap::from([(report.hostid.clone(), claim)]),
            high_txg: report.txg,
            contested: None,
            resolved: None,
        }
    }

    /// Until the previous host confirms, it is ineligible for the pool.
    pub fn previous_ineligible(&self, hostid: &str) -> bool {
        !self.previous_confirmed && self.previous_hostid.as_deref() == Some(hostid)
    }

    /// Ingest `report`. Reports can arrive in any order and more than once.
    ///
    /// A report at or below the `seq` already ingested from its host is a resend, or older than
    /// that host's newest import: [`ApplyOutcome::Ignored`]. A resend leaves the record
    /// untouched; an older report can only raise `high_txg`. Any other report becomes its host's
    /// [`Claim`] and is then ordered by txg, never by `seq` across hosts and never by `at`.
    ///
    /// From the owner: a higher txg, or the first one, is recorded (`Applied`). A newer import
    /// without a txg is also `Applied` and clears `owner_txg`, because the owner's position is
    /// now unknown: it may have imported after a host whose report is still on its way.
    ///
    /// From another host, in this order:
    /// - no txg: [`ApplyOutcome::Unordered`];
    /// - a txg at or below the last decision's floor: `Ignored` (the decision ruled on it);
    /// - the owner's newest import has no txg: `Unordered`;
    /// - the owner's txg: [`ApplyOutcome::SplitBrain`];
    /// - below a txg already ingested from any host, the owner included: `Ignored`. Some host
    ///   imported after this one: a late report from a host that was cut off;
    /// - level with the highest txg ingested, above the owner's: `SplitBrain`, unless that txg
    ///   was this host's own earlier report (`Ignored`);
    /// - above every txg ingested so far: `Applied`. That host imported last and is the owner;
    ///   the old owner becomes the previous one, unconfirmed.
    ///
    /// `Unordered` and `SplitBrain` leave the owner alone and set [`PoolOwnership::contested`]
    /// (reason `NoTxgRecord` when the owner has no txg), because the asking host's agent must not
    /// read the unchanged record as "another host owns it" and export a live pool.
    pub fn apply(&mut self, report: &ImportReport) -> ApplyOutcome {
        let seen = self.high_txg;
        let own = self.claims.get(&report.hostid).and_then(|c| c.txg);
        if !self.claim(report) {
            return ApplyOutcome::Ignored;
        }
        let outcome = if report.hostid == self.owner_hostid {
            self.own_import(report)
        } else {
            self.other_import(report, seen, own)
        };
        let reason = match outcome {
            ApplyOutcome::Unordered if self.owner_txg.is_none() => Some(ContestReason::NoTxgRecord),
            ApplyOutcome::Unordered => Some(ContestReason::Unordered),
            ApplyOutcome::SplitBrain => Some(ContestReason::SplitBrain),
            ApplyOutcome::Applied | ApplyOutcome::Ignored => None,
        };
        if let Some(reason) = reason {
            let c = self.contested.get_or_insert_with(|| Contest {
                since: report.at,
                reason,
                hosts: Vec::new(),
            });
            for host in [&self.owner_hostid, &report.hostid] {
                if !c.hosts.contains(host) {
                    c.hosts.push(host.clone());
                }
            }
        }
        // A higher txg orders the owner during a contest: name the new owner, so the alert shows
        // it and `resolve` can keep it.
        if let Some(c) = &mut self.contested {
            if !c.hosts.contains(&self.owner_hostid) {
                c.hosts.push(self.owner_hostid.clone());
            }
        }
        outcome
    }

    /// Make `report` its host's claim, unless it is a resend or older than the claim on record
    /// (false). The one exception is a txg above every txg ingested, against a claim that has a
    /// txg: a host's txg never goes down, so that report is a later import whatever its `seq`
    /// says (a host that lost its `seq` store). Against a claim without a txg nothing proves
    /// which import is the newer one, and the report is dropped.
    fn claim(&mut self, report: &ImportReport) -> bool {
        let seen = self.high_txg;
        // Even a report that is dropped below shows the disks reached its txg.
        self.high_txg = seen.max(report.txg);
        let known = self.claims.get(&report.hostid).copied();
        if let Some(known) = known {
            let later_by_txg = known.txg.is_some() && report.txg > seen;
            if report.seq <= known.seq && !later_by_txg {
                return false;
            }
        }
        let txg = match (known.and_then(|c| c.txg), report.txg) {
            (Some(old), Some(new)) => Some(old.max(new)),
            (_, new) => new,
        };
        let claim = Claim {
            seq: report.seq,
            txg,
        };
        self.claims.insert(report.hostid.clone(), claim);
        true
    }

    fn own_import(&mut self, report: &ImportReport) -> ApplyOutcome {
        if let (Some(new), Some(cur)) = (report.txg, self.owner_txg) {
            if new <= cur {
                return ApplyOutcome::Ignored;
            }
        }
        self.at = report.at;
        self.owner_txg = report.txg;
        ApplyOutcome::Applied
    }

    /// `seen` is the highest txg ingested before this report, `own` the txg of this host's
    /// claim before it.
    fn other_import(
        &mut self,
        report: &ImportReport,
        seen: Option<u64>,
        own: Option<u64>,
    ) -> ApplyOutcome {
        let Some(new) = report.txg else {
            return ApplyOutcome::Unordered;
        };
        if self.resolved.as_ref().is_some_and(|r| r.floor >= Some(new)) {
            return ApplyOutcome::Ignored;
        }
        let Some(cur) = self.owner_txg else {
            return ApplyOutcome::Unordered;
        };
        if new == cur {
            return ApplyOutcome::SplitBrain;
        }
        // `seen` is never below the owner's txg, so this covers a txg below the owner's too.
        if seen > Some(new) {
            return ApplyOutcome::Ignored;
        }
        if seen == Some(new) {
            // Above the owner, level with the highest txg seen. Unless that was this host's own
            // earlier report, a third host imported the same on-disk state.
            return if own == Some(new) {
                ApplyOutcome::Ignored
            } else {
                ApplyOutcome::SplitBrain
            };
        }
        self.previous_hostid = Some(std::mem::replace(
            &mut self.owner_hostid,
            report.hostid.clone(),
        ));
        self.previous_host = Some(std::mem::replace(&mut self.owner_host, report.host.clone()));
        self.previous_confirmed = false;
        self.at = report.at;
        self.owner_txg = Some(new);
        ApplyOutcome::Applied
    }

    /// End a contest by an explicit decision, recording it. The kept host must be one of the
    /// contested hosts (for `Fence`, not the fenced one). Returns false and changes nothing when
    /// the pool is not contested or the decision names a stranger.
    ///
    /// The decision rules on everything ingested so far: the highest txg seen becomes its
    /// `floor`. When the owner changes, `owner_txg` becomes the txg of the kept host's own newest
    /// import (`None` if that had none), never the loser's and never the floor.
    pub fn resolve(&mut self, decision: ContestDecision, at: u64) -> bool {
        let Some(c) = &self.contested else {
            return false;
        };
        let (keep, keep_host) = match &decision {
            ContestDecision::Operator {
                keep_hostid,
                keep_host,
                ..
            } => (keep_hostid.clone(), keep_host.clone()),
            ContestDecision::Fence {
                fenced_hostid,
                keep_hostid,
                keep_host,
                ..
            } => {
                if !c.hosts.contains(fenced_hostid) || fenced_hostid == keep_hostid {
                    return false;
                }
                (keep_hostid.clone(), keep_host.clone())
            }
        };
        if !c.hosts.contains(&keep) {
            return false;
        }
        if keep != self.owner_hostid {
            self.owner_txg = self.claims.get(&keep).and_then(|c| c.txg);
            self.previous_hostid = Some(std::mem::replace(&mut self.owner_hostid, keep));
            self.previous_host = Some(std::mem::replace(&mut self.owner_host, keep_host));
            self.previous_confirmed = false;
        }
        let contest = self.contested.take().expect("checked above");
        self.resolved = Some(Resolved {
            contest,
            decision,
            at,
            floor: self.high_txg,
        });
        true
    }
}

/// The controller's answer to an agent's ownership query for one pool: its record (if any) and
/// the highest `seq` of the asking host's reports it has ingested. The controller must fetch and
/// apply every pending report it can reach from the asking host before it answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerAnswer {
    pub record: Option<PoolOwnership>,
    pub ingested_seq: u64,
}

/// What an agent may do about an imported pool after asking the controller: force-export only
/// when the answer names another owner **and** has ingested the agent's own newest report
/// (`own_latest_seq`, 0 when it has written none). An answer that has not yet seen this host's
/// reports may predate its own import (a normal reimport after a takeover), so it is treated as
/// "do nothing". No answer, no record, or this host as owner also mean do nothing, and a marker
/// cached locally is never a reason. A contested record ([`Contest`]) never authorises it, for
/// any host: the order is unknown, so a human or fence evidence decides.
pub fn should_force_export(
    answer: Option<&OwnerAnswer>,
    own_hostid: &str,
    own_latest_seq: u64,
) -> bool {
    answer.is_some_and(|a| {
        a.ingested_seq >= own_latest_seq
            && a.record
                .as_ref()
                .is_some_and(|o| o.contested.is_none() && o.owner_hostid != own_hostid)
    })
}

/// How a pool in the importable listing may be brought in. A clean export is the preferred path
/// and never a precondition: a failed host cannot export.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportState {
    /// Cleanly exported: a plain import.
    Exported,
    /// Not exported, but this board imported it last (a power cut): imports normally, as ZFS
    /// allows without `-f`.
    OwnUnexported,
    /// Not exported and last imported by another host. The plain import refuses it; only the
    /// takeover route forces it, and the daemon's unattended boot forces it only for an
    /// expected `single_attach` pool ([`boot_auto_takeover`]). A pool reachable by more than one
    /// host needs a takeover with fence evidence ([`TakeoverRequest`]) and is never forced
    /// unattended.
    ForeignUnexported,
    /// A state a newer appliance reports.
    #[default]
    #[serde(other)]
    Unknown,
}

/// Why it is safe to force the import of a pool another host last imported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TakeoverEvidence {
    /// A confirmed fence record (the controller's id for it) for the pool's last importer.
    FenceRecord { id: String },
    /// The owner's explicit "that host is off or unplugged", as the controller's confirmation token.
    OwnerConfirmation { token: String },
    /// The old host answered that it does not have the pool imported.
    OldHostNotImported,
}

/// Body of `POST /v1/appliance/pools/{name}/takeover`: `zpool import -f` of a foreign pool.
/// `evidence` is required unless the pool is `single_attach`; `confirmed` always is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverRequest {
    pub guid: String,
    /// The `last_hostid` the listing showed; refused when the pool's differs now.
    pub last_hostid: String,
    /// The operator's "take over pool" confirmation.
    pub confirmed: bool,
    #[serde(default)]
    pub evidence: Option<TakeoverEvidence>,
    #[serde(default)]
    pub readonly: bool,
    #[serde(default = "yes")]
    pub mount: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ImportableVdev {
    pub by_id: String,
    #[serde(default)]
    pub serial: Option<String>,
    /// The disk is attached now.
    #[serde(default = "yes")]
    pub present: bool,
}

// ---------------------------------------------------------------------------------------------
// The strict bootctl parser
// ---------------------------------------------------------------------------------------------

/// A line the parser refused. `line` is 1-based; 0 means the text as a whole (a line is missing).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("bootctl output line {line}: {msg}")]
pub struct BootctlParseError {
    pub line: usize,
    pub msg: String,
}

impl BootctlParseError {
    fn new(line: usize, msg: impl Into<String>) -> Self {
        BootctlParseError {
            line,
            msg: msg.into(),
        }
    }
}

/// Non-blank lines with their 1-based numbers. Trailing `\r` is not tolerated: bootctl never
/// writes one, so one means the text was mangled on the way.
fn lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.split('\n')
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .filter(|(_, l)| !l.is_empty())
}

fn split_kv(n: usize, line: &str) -> Result<(&str, &str), BootctlParseError> {
    let Some((k, v)) = line.split_once('=') else {
        return Err(BootctlParseError::new(
            n,
            format!("not key=value: {line:?}"),
        ));
    };
    let key_ok = !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.');
    if !key_ok {
        return Err(BootctlParseError::new(n, format!("bad key {k:?}")));
    }
    if v.contains('\r') || v.contains('\0') {
        return Err(BootctlParseError::new(n, "control character in value"));
    }
    Ok((k, v))
}

/// Parse `concord-bootctl status` output: one `key=value` per line, keys lowercase letters,
/// digits and `_`, the value everything after the first `=` (it may be empty). Blank lines are
/// skipped. Unknown keys are kept. A line that is not `key=value`, an invalid key or a repeated
/// key is an error naming the line: the board's state is never guessed at.
pub fn parse_bootctl(text: &str) -> Result<BTreeMap<String, String>, BootctlParseError> {
    let mut out = BTreeMap::new();
    for (n, line) in lines(text) {
        let (k, v) = split_kv(n, line)?;
        if k.contains('.') {
            return Err(BootctlParseError::new(n, format!("bad key {k:?}")));
        }
        if out.insert(k.to_string(), v.to_string()).is_some() {
            return Err(BootctlParseError::new(n, format!("duplicate key {k}")));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Alerts (the F7 table)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertLevel {
    Warning,
    Alert,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AlertKind {
    /// The bootloader ran `bak` or `raw` instead of `boot.scr`.
    BootScriptFallback { src: String },
    /// A copy of the boot script is damaged, or partition 1 could not be checked.
    ScriptCheck {
        bad: Vec<String>,
        partition: Option<String>,
    },
    /// The last OS update trial failed and was rolled back; acknowledge to clear.
    TrialFailed { slot: SlotId },
    /// The board switched slots by itself; acknowledge to clear.
    AutoSwitched,
    /// The board booted without confirming, this many times in a row.
    UnconfirmedBoots { count: u32 },
    /// No valid boot state on the board.
    StateInvalid,
    /// A pool is in any state other than ONLINE (DEGRADED, FAULTED, UNAVAIL, SUSPENDED, REMOVED,
    /// OFFLINE; on this hardware most likely the USB link); `devices` names the disks that are not
    /// online.
    PoolUnhealthy {
        pool: String,
        state: String,
        devices: Vec<String>,
    },
    /// A health check is failing.
    HealthCheck { name: String },
    /// A member of an imported pool is linked slower than the board's fastest USB port, which on
    /// this hardware is a disk in the wrong port (design 24); `link_mbps` is the slowest member.
    PoolSlowLink {
        pool: String,
        link_mbps: u32,
        fastest_mbps: u32,
    },
}

impl AlertKind {
    /// The word every surface names the kind by (the API, the console and `concordctl`). An
    /// exhaustive match: a kind added above does not compile until it has a word.
    pub fn word(&self) -> &'static str {
        match self {
            AlertKind::BootScriptFallback { .. } => "boot_script_fallback",
            AlertKind::ScriptCheck { .. } => "script_check",
            AlertKind::TrialFailed { .. } => "trial_failed",
            AlertKind::AutoSwitched => "auto_switched",
            AlertKind::UnconfirmedBoots { .. } => "unconfirmed_boots",
            AlertKind::StateInvalid => "state_invalid",
            AlertKind::PoolUnhealthy { .. } => "pool_unhealthy",
            AlertKind::HealthCheck { .. } => "health_check",
            AlertKind::PoolSlowLink { .. } => "pool_slow_link",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub level: AlertLevel,
    pub kind: AlertKind,
    /// A sentence for the operator.
    pub message: String,
    /// The alert can be cleared with the Ack action.
    pub ackable: bool,
}

fn offline_devices(v: &Vdev, out: &mut Vec<String>) {
    if v.children.is_empty() {
        if v.state != "ONLINE" {
            out.push(v.label().to_string());
        }
    } else {
        for c in &v.children {
            offline_devices(c, out);
        }
    }
}

/// Derive the alerts a node card calls for (APPLIANCE-API.md, "Alerts"), most severe first. Pure:
/// the same card always yields the same list, so the controller can compare lists to see change.
pub fn alerts(view: &ApplianceView) -> Vec<Alert> {
    let mut out = Vec::new();
    let b = &view.bootctl_status;

    match b.booted_src() {
        None | Some(BootSrc::Main) => {}
        Some(src) => {
            let (name, why) = match &src {
                BootSrc::Bak => (
                    "bak".to_string(),
                    "U-Boot could not run boot.scr and ran its backup copy",
                ),
                BootSrc::Raw => (
                    "raw".to_string(),
                    "U-Boot could not run boot.scr or its backup and ran the raw copy; every update-script candidate will fail",
                ),
                BootSrc::Other(o) => (o.clone(), "the boot script came from an unknown copy"),
                BootSrc::Main => unreachable!(),
            };
            out.push(Alert {
                level: AlertLevel::Warning,
                kind: AlertKind::BootScriptFallback { src: name },
                message: why.to_string(),
                ackable: false,
            });
        }
    }

    if let Some(sc) = &view.script_check {
        if !sc.ok {
            let bad: Vec<String> = sc.bad_copies().iter().map(|s| s.to_string()).collect();
            let mut message = match sc.boot_partition.as_deref() {
                Some("unreadable") => {
                    "boot partition 1 could not be read and needs repair".to_string()
                }
                Some("busy") => "boot partition 1 could not be read (busy), ask again".to_string(),
                Some(o) => format!("boot partition 1 could not be read ({o})"),
                None if bad.is_empty() => "the boot script check failed".to_string(),
                None => String::new(),
            };
            if !bad.is_empty() {
                if !message.is_empty() {
                    message.push_str("; ");
                }
                message.push_str(&format!("damaged boot script copy: {}", bad.join(", ")));
            }
            out.push(Alert {
                level: AlertLevel::Warning,
                kind: AlertKind::ScriptCheck {
                    bad,
                    partition: sc.boot_partition.clone(),
                },
                message,
                ackable: false,
            });
        }
    }

    if let Some(slot) = b.last_trial_failed() {
        out.push(Alert {
            level: AlertLevel::Alert,
            kind: AlertKind::TrialFailed { slot },
            message: format!("update to slot {slot} rolled back"),
            ackable: true,
        });
    }
    if b.auto_switched() {
        out.push(Alert {
            level: AlertLevel::Alert,
            kind: AlertKind::AutoSwitched,
            message: "the board switched slots by itself".to_string(),
            ackable: true,
        });
    }
    if let Some(count) = b.unconfirmed_boots().filter(|c| *c > 0) {
        out.push(Alert {
            level: AlertLevel::Warning,
            kind: AlertKind::UnconfirmedBoots { count },
            message: format!("{count} boot(s) not confirmed"),
            ackable: false,
        });
    }
    if b.state() == Some(BootState::Invalid) {
        out.push(Alert {
            level: AlertLevel::Critical,
            kind: AlertKind::StateInvalid,
            message: "no valid boot state on the board".to_string(),
            ackable: false,
        });
    }

    for p in &view.pools {
        if p.state != "ONLINE" {
            let mut devices = Vec::new();
            for v in &p.vdevs {
                offline_devices(v, &mut devices);
            }
            let named = if devices.is_empty() {
                String::new()
            } else {
                format!(": {}", devices.join(", "))
            };
            out.push(Alert {
                level: AlertLevel::Alert,
                kind: AlertKind::PoolUnhealthy {
                    pool: p.name.clone(),
                    state: p.state.clone(),
                    devices,
                },
                message: format!("pool {} is {}{named}", p.name, p.state),
                ackable: false,
            });
        }
    }

    for c in view.health.checks.iter().filter(|c| !c.ok) {
        out.push(Alert {
            level: AlertLevel::Alert,
            kind: AlertKind::HealthCheck {
                name: c.name.clone(),
            },
            message: format!("health check {} failing: {}", c.name, c.detail),
            ackable: false,
        });
    }

    // The fastest the board's USB ports go: a disk below it is in the wrong port or behind a slow
    // hub. A board that lists no USB port has nothing to compare against, so says nothing.
    if let Some(fastest) = view.board.usb_ports.iter().map(|p| p.max_mbps).max() {
        for p in &view.pools {
            if let Some(link) = pool_link_mbps(view, &p.name).filter(|l| *l < fastest) {
                out.push(Alert {
                    level: AlertLevel::Warning,
                    kind: AlertKind::PoolSlowLink {
                        pool: p.name.clone(),
                        link_mbps: link,
                        fastest_mbps: fastest,
                    },
                    message: format!(
                        "pool {} has a disk linked at {link} Mbit/s, below the board's fastest USB port ({fastest} Mbit/s): move it to the faster port",
                        p.name
                    ),
                    ackable: false,
                });
            }
        }
    }

    out.sort_by_key(|a| std::cmp::Reverse(a.level));
    out
}

/// The slowest known link among the USB disks that belong to the pool `name` (`None` when none is
/// a member or no member's speed is known), as the card gives each disk its pool.
pub fn pool_link_mbps(view: &ApplianceView, name: &str) -> Option<u32> {
    view.board
        .storage
        .iter()
        .filter(|d| d.pool.as_deref() == Some(name))
        .filter_map(|d| d.usb.as_ref()?.speed_mbps)
        .min()
}

pub mod node_card;

#[cfg(test)]
mod ownership_proof;
#[cfg(test)]
mod tests;
