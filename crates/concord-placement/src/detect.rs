//! What ties a guest to its host, read from its config.
//!
//! Every key below is one of PVE 9.2's own (`PVE::QemuServer`,
//! `PVE::QemuServer::{USB,PCI,Virtiofs,Drive}`, `PVE::LXC::Config`); nothing
//! is matched that PVE does not define. A tie is a reason the guest cannot
//! simply be started elsewhere, so each one is also an automatic hard rule.

use concord_core::GuestKind;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::rules::{Rule, RuleKind, Source};

/// What the detectors read. The server fills it from the inventory.
#[derive(Clone, Copy, Debug)]
pub struct GuestFacts<'a> {
    pub kind: GuestKind,
    /// The `/config` keys the inventory shows; `None` when PVE would not
    /// show them (nothing is then known of the config's ties).
    pub config: Option<&'a Map<String, Value>>,
    /// Names of the container's raw `lxc.*` settings. Their values stay out
    /// of the inventory, so the names are all there is to judge by.
    pub lxc_keys: &'a [String],
    /// PVE's HA manager manages the guest (`status/current` `ha.managed`).
    pub ha: bool,
    /// A replication job covers the guest.
    pub replicated: bool,
}

/// One reason a guest is tied to its host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Tie {
    /// The config key (`hostpci0`), or `ha` / `replication`.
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
}

impl Profile {
    pub fn is_tied(&self) -> bool {
        matches!(self, Profile::HardwareTied { .. })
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
        } else if QEMU_DRIVES.iter().any(|f| is_indexed(k, f))
            && prop(v, "file", true).is_some_and(|f| f.starts_with('/'))
        {
            out.push(tie(k, "uses a path or block device of the host as a disk"));
        }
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

/// The guest's profile. Ties are sorted by key, so the answer does not
/// depend on the order PVE listed the config in.
pub fn profile(f: &GuestFacts<'_>) -> Profile {
    let mut ties = Vec::new();
    if let Some(cfg) = f.config {
        match f.kind {
            GuestKind::Qemu => qemu_ties(cfg, &mut ties),
            GuestKind::Lxc => lxc_ties(cfg, f.lxc_keys, &mut ties),
        }
    } else if f.kind == GuestKind::Lxc {
        // The raw keys are read apart from the config.
        lxc_ties(&Map::new(), f.lxc_keys, &mut ties);
    }
    if f.ha {
        ties.push(tie(
            "ha",
            "managed by PVE's HA manager, which PVE does not migrate remotely",
        ));
    }
    if f.replicated {
        ties.push(tie(
            "replication",
            "covered by a replication job, which PVE does not migrate remotely",
        ));
    }
    ties.sort_by(|a, b| a.key.cmp(&b.key));
    ties.dedup_by(|a, b| a.key == b.key);
    if ties.is_empty() {
        Profile::Floating
    } else {
        Profile::HardwareTied { reasons: ties }
    }
}

/// The automatic rules of a guest on `host`: one hard pin per tie.
pub fn auto_rules(host: &str, p: &Profile) -> Vec<Rule> {
    let Profile::HardwareTied { reasons } = p else {
        return Vec::new();
    };
    reasons
        .iter()
        .map(|t| Rule {
            kind: RuleKind::Hard,
            hosts: vec![host.to_string()],
            group: None,
            source: Source::Auto,
            reason: t.reason.clone(),
            evidence: t.key.clone(),
            recovery_override: false,
            created_by: String::new(),
            created_at: 0,
        })
        .collect()
}
