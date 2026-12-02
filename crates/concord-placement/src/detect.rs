//! What ties a guest to its host, read from its config.
//!
//! Every key below is one of PVE 9.2's own (`PVE::QemuServer`,
//! `PVE::QemuServer::{USB,PCI,Virtiofs,Drive}`, `PVE::LXC::Config`); nothing
//! is matched that PVE does not define. A tie is a reason the guest cannot
//! simply be started elsewhere, so each one is also an automatic hard rule.

use concord_core::GuestKind;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::rules::{Rule, RuleKind, Source, MIGRATION_ONLY};

/// What the detectors read. The server fills it from the inventory.
#[derive(Clone, Copy, Debug)]
pub struct GuestFacts<'a> {
    pub kind: GuestKind,
    /// The `/config` keys the inventory shows; `None` when Concord has none
    /// (PVE refused it or the read failed): nothing is then known of the
    /// config's ties.
    pub config: Option<&'a Map<String, Value>>,
    /// Names of the container's raw `lxc.*` settings. Their values stay out
    /// of the inventory, so the names are all there is to judge by.
    pub lxc_keys: &'a [String],
    /// Names of the config keys the inventory leaves out (`args`,
    /// `hookscript`, ...): their values are unseen, so the names are what
    /// there is to judge by.
    pub omitted: &'a [String],
    /// PVE's HA manager manages the guest (`status/current` `ha.managed`).
    pub ha: bool,
    /// A replication job covers the guest.
    pub replicated: bool,
    /// Why `config` is `None`, when PVE refused it to the read-only token (a
    /// container that sets `env`) and the host agent did not supply it, rather
    /// than the poll failing. Only changes the wording of the reason.
    pub config_restricted: bool,
}

/// Why a guest's ties are unknown when its configuration is missing, in the one
/// wording every surface shows (the API's reasons, `concordctl pin show`, the
/// console). `restricted`: PVE refused the container's configuration to the
/// read-only token and the host agent did not supply it either.
pub fn config_unknown_reason(restricted: bool) -> &'static str {
    if restricted {
        "PVE refuses this container's configuration to the read-only token because it sets environment variables, and the host agent did not supply it, so what ties it to its host is not known"
    } else {
        "Concord has no configuration for this guest, so what ties it to its host is not known"
    }
}

/// One reason a guest is tied to its host, or why its ties are unknown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Tie {
    /// The config key (`hostpci0`), or `config` when PVE shows none.
    pub key: String,
    pub reason: String,
}

/// §7.3 of the design: a guest is `Floating` unless something forces it to
/// one host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Profile {
    /// No hardware ties: on host loss it restarts elsewhere at once.
    Floating,
    /// It cannot move; on host loss it waits for the host.
    HardwareTied { reasons: Vec<Tie> },
    /// Concord cannot tell: PVE withholds the config, or the guest carries
    /// settings whose values it cannot see (raw LXC network, hooks and
    /// includes; QEMU `args` and `hookscript`) and which may hide a host
    /// device, a config key this Concord version does not know (where a new
    /// passthrough family would turn up), or a VM suspended to disk (`vmstate`:
    /// it resumes only from a saved state that may be on this host's storage
    /// alone). Never moved automatically and never restarted blind: recovery
    /// reads the backup's config first.
    Unknown { reasons: Vec<Tie> },
}

impl Profile {
    pub fn is_tied(&self) -> bool {
        matches!(self, Profile::HardwareTied { .. })
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, Profile::Unknown { .. })
    }
}

/// The index of `key` in `family` (`hostpci3` in `hostpci`), as PVE spells
/// it: one to three digits.
fn is_indexed(key: &str, family: &str) -> bool {
    key.strip_prefix(family)
        .is_some_and(|d| (1..=3).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

/// The value of `name=` in a property string, or, for `name` being its
/// default key, the leading item that has no `=`.
fn prop<'a>(value: &'a str, name: &str, default_key: bool) -> Option<&'a str> {
    for (n, item) in value.split(',').enumerate() {
        match item.split_once('=') {
            Some((k, v)) if k == name => return Some(v),
            None if default_key && n == 0 => return Some(item),
            _ => {}
        }
    }
    None
}

fn flag(value: &str, name: &str) -> bool {
    prop(value, name, false).is_some_and(|v| matches!(v, "1" | "yes" | "true" | "on"))
}

fn tie(key: &str, reason: &str) -> Tie {
    Tie {
        key: key.to_string(),
        reason: reason.to_string(),
    }
}

const QEMU_DRIVES: &[&str] = &["ide", "sata", "scsi", "virtio", "efidisk", "tpmstate"];

fn qemu_ties(cfg: &Map<String, Value>, out: &mut Vec<Tie>) {
    for (k, v) in cfg {
        let Some(v) = v.as_str() else { continue };
        if is_indexed(k, "hostpci") {
            out.push(tie(k, "passes a host PCI device through"));
        } else if is_indexed(k, "usb") {
            // `host=spice` is a redirection device, not a host device.
            if !prop(v, "host", true).is_some_and(|d| d.eq_ignore_ascii_case("spice")) {
                out.push(tie(k, "passes a host USB device or port through"));
            }
        } else if is_indexed(k, "serial") {
            // `socket` is a unix socket Concord's host serves; a path is the
            // host's own device.
            if v != "socket" {
                out.push(tie(k, "passes a host serial device through"));
            }
        } else if is_indexed(k, "parallel") {
            out.push(tie(k, "passes a host parallel device through"));
        } else if is_indexed(k, "virtiofs") {
            out.push(tie(k, "shares a directory of the host"));
        } else if is_indexed(k, "rng") {
            // `PVE::QemuServer::RNG`: only `/dev/hwrng` is the host's own
            // device; the start is refused on a host without one.
            if prop(v, "source", true) == Some("/dev/hwrng") {
                out.push(tie(
                    k,
                    "passes the hardware random number generator of the host through",
                ));
            }
        } else if QEMU_DRIVES.iter().any(|f| is_indexed(k, f))
            && prop(v, "file", true).is_some_and(|f| f.starts_with('/'))
        {
            out.push(tie(k, "uses a path or block device of the host as a disk"));
        } else if QEMU_DRIVES.iter().any(|f| is_indexed(k, f))
            && prop(v, "file", true) == Some("cdrom")
        {
            // `PVE::QemuServer::Drive::get_iso_path`: the bare word `cdrom` is
            // the host's own `/dev/cdrom`.
            out.push(tie(k, "uses the physical CD-ROM drive of the host"));
        }
    }
}

/// `amd-sev` and `intel-tdx` are kept out of the inventory (only their names
/// are listed), but their presence is what matters: they start only on a host
/// with that CPU feature.
fn qemu_cpu_feature_ties(omitted: &[String], out: &mut Vec<Tie>) {
    for k in omitted
        .iter()
        .filter(|k| matches!(k.as_str(), "amd-sev" | "intel-tdx"))
    {
        out.push(tie(k, "requires a host CPU feature"));
    }
}

fn lxc_ties(cfg: &Map<String, Value>, keys: &[String], out: &mut Vec<Tie>) {
    for (k, v) in cfg {
        let Some(v) = v.as_str() else { continue };
        if is_indexed(k, "dev") {
            out.push(tie(k, "passes a host device through"));
        } else if k == "rootfs" || is_indexed(k, "mp") {
            // PVE's own rule (`PVE::LXC::Config::classify_mountpoint`): a
            // volume id has no leading slash; with one it is a host path
            // (bind) or device, which only `shared=1` declares to be on every
            // host. Remote migration refuses the others.
            let Some(vol) = prop(v, "volume", true).filter(|p| p.starts_with('/')) else {
                continue;
            };
            if flag(v, "shared") {
                continue;
            }
            out.push(tie(
                k,
                if vol.starts_with("/dev/") {
                    "mounts a device of the host"
                } else {
                    "bind-mounts a path of the host that is not marked shared"
                },
            ));
        }
    }
    for k in keys {
        if is_hardware_lxc_key(k) {
            out.push(tie(k, "a raw LXC setting that maps a mount or a device"));
        }
    }
}

/// Raw `lxc.*` settings that bring a device or a mount of the host into the
/// container. `lxc.mount` is the deprecated spelling of `lxc.mount.fstab`
/// that PVE still accepts. Other `lxc.cgroup2.*` settings (memory, cpu) tie
/// to nothing.
fn is_hardware_lxc_key(k: &str) -> bool {
    matches!(k, "lxc.mount" | "lxc.mount.entry" | "lxc.mount.fstab")
        || k.starts_with("lxc.cgroup2.devices.")
        || k.starts_with("lxc.cgroup.devices.")
}

/// Settings whose effect cannot be judged from the inventory: a raw LXC
/// network (`lxc.net.N.type = phys` hands a host NIC in), a host-side
/// include, and the host-local scripts of both kinds. A missing hook script
/// fails the start elsewhere, and QEMU `args` is where raw `vfio-pci`
/// passthrough lives.
fn is_opaque_lxc_key(k: &str) -> bool {
    k.starts_with("lxc.net.") || k == "lxc.include" || k.starts_with("lxc.hook.")
}

fn opaque(f: &GuestFacts<'_>, out: &mut Vec<Tie>) {
    for k in f.lxc_keys.iter().filter(|k| is_opaque_lxc_key(k)) {
        out.push(tie(
            k,
            "a raw LXC setting whose effect on the host cannot be seen",
        ));
    }
    if f.omitted.iter().any(|k| k == "(unrecognised)") {
        // A key newer than this Concord knows: where a new passthrough family
        // would turn up, so it must not read as movable.
        out.push(tie(
            "(unrecognised)",
            "a setting this Concord version does not know",
        ));
    }
    for k in f.omitted.iter().filter(|k| match f.kind {
        GuestKind::Qemu => matches!(k.as_str(), "args" | "hookscript"),
        GuestKind::Lxc => k.as_str() == "hookscript",
    }) {
        out.push(tie(
            k,
            "a setting whose value Concord does not see and that may use the host",
        ));
    }
}

/// The guest's profile. Ties are sorted by key, so the answer does not
/// depend on the order PVE listed the config in. Known ties win over
/// unknowns: a guest that is certainly tied waits, whatever else is hidden.
///
/// HA and replication are not ties (see [`auto_rules`]).
pub fn profile(f: &GuestFacts<'_>) -> Profile {
    let mut ties = Vec::new();
    let mut unknown = Vec::new();
    if let Some(cfg) = f.config {
        match f.kind {
            GuestKind::Qemu => qemu_ties(cfg, &mut ties),
            GuestKind::Lxc => lxc_ties(cfg, f.lxc_keys, &mut ties),
        }
        if f.kind == GuestKind::Qemu {
            qemu_cpu_feature_ties(f.omitted, &mut ties);
        }
        opaque(f, &mut unknown);
        if f.kind == GuestKind::Qemu && cfg.contains_key("vmstate") {
            // `qm suspend --todisk` leaves `vmstate` in the main config until
            // the resume. Restarting elsewhere would be a cold boot that
            // throws the saved memory away, and the state volume may or may
            // not be on shared storage: Concord cannot tell which.
            unknown.push(tie(
                "vmstate",
                "suspended to disk: it resumes only from its saved state, which may be on storage of this host only",
            ));
        }
    } else {
        if f.kind == GuestKind::Lxc {
            // The raw keys are read apart from the config.
            lxc_ties(&Map::new(), f.lxc_keys, &mut ties);
        }
        opaque(f, &mut unknown);
        unknown.push(tie("config", config_unknown_reason(f.config_restricted)));
    }
    let sort = |v: &mut Vec<Tie>| {
        v.sort_by(|a, b| a.key.cmp(&b.key));
        v.dedup_by(|a, b| a.key == b.key);
    };
    sort(&mut ties);
    sort(&mut unknown);
    if !ties.is_empty() {
        Profile::HardwareTied { reasons: ties }
    } else if !unknown.is_empty() {
        Profile::Unknown { reasons: unknown }
    } else {
        Profile::Floating
    }
}

/// The automatic rules of a guest on `host`: one hard pin per hardware tie,
/// and one per HA / replication, which PVE does not migrate remotely.
///
/// The last two are migration blockers only (`Rule::migration_only`): there
/// is no hardware behind them, so recovery elsewhere ignores them.
pub fn auto_rules(host: &str, p: &Profile, f: &GuestFacts<'_>) -> Vec<Rule> {
    let mut found: Vec<(String, String)> = match p {
        Profile::HardwareTied { reasons } => reasons
            .iter()
            .map(|t| (t.key.clone(), t.reason.clone()))
            .collect(),
        _ => Vec::new(),
    };
    if f.ha {
        found.push((
            MIGRATION_ONLY[0].into(),
            "managed by PVE's HA manager, which PVE does not migrate remotely".into(),
        ));
    }
    if f.replicated {
        found.push((
            MIGRATION_ONLY[1].into(),
            "covered by a replication job, which PVE does not migrate remotely".into(),
        ));
    }
    found
        .into_iter()
        .map(|(evidence, reason)| Rule {
            kind: RuleKind::Hard,
            hosts: vec![host.to_string()],
            group: None,
            source: Source::Auto,
            reason,
            evidence,
            recovery_override: false,
            created_by: String::new(),
            created_at: 0,
        })
        .collect()
}
