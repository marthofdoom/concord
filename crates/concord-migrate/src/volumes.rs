//! What a guest's config says it owns: volumes that must travel, NICs, and
//! bind mounts that PVE will not copy. The key names are PVE 9.2's own
//! (`PVE::QemuServer::Drive`, `PVE::LXC::Config`).

use concord_core::GuestKind;
use serde_json::{Map, Value};

/// A volume of the guest, with the key that holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    pub key: String,
    /// `storage:volname`.
    pub volid: String,
    pub storage: String,
    /// Provisioned bytes from the config's `size=`, when it has one.
    pub size: Option<u64>,
    /// A cloud-init drive: small, regenerated, but it still needs a place.
    pub cloudinit: bool,
}

/// Something in the config that PVE refuses to move.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub key: String,
    pub reason: String,
    pub fix: String,
}

/// A container mount of a host path (`mpN: /host/path,mp=/x`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bind {
    pub key: String,
    /// `mpN`'s index, the agent's route is keyed on it.
    pub index: u16,
    pub source: String,
    pub shared: bool,
    /// The whole value, as the agent that re-adds the mount is given it.
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nic {
    pub key: String,
    pub bridge: String,
    pub tag: Option<u32>,
    /// The raw `trunks=` value (`10;20-30`), for the per-VLAN SDN.Use paths.
    pub trunks: Option<String>,
    pub firewall: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    pub volumes: Vec<Volume>,
    pub refused: Vec<Refused>,
    pub binds: Vec<Bind>,
    pub nics: Vec<Nic>,
}

/// `n` in `family` + digits (`scsi12`), the way PVE spells an indexed key.
pub(crate) fn index(key: &str, family: &str) -> Option<u16> {
    let d = key.strip_prefix(family)?;
    if (1..=3).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()) {
        d.parse().ok()
    } else {
        None
    }
}

/// The value of `name=` in a property string.
pub(crate) fn prop<'a>(value: &'a str, name: &str) -> Option<&'a str> {
    value
        .split(',')
        .find_map(|i| i.split_once('=').filter(|(k, _)| *k == name).map(|x| x.1))
}

fn on(v: Option<&str>) -> bool {
    matches!(v, Some("1" | "yes" | "true" | "on"))
}

/// PVE's size notation: a number with an optional `K`/`M`/`G`/`T` (binary).
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last()? {
        'K' | 'k' => (&s[..s.len() - 1], 1u64 << 10),
        'M' | 'm' => (&s[..s.len() - 1], 1 << 20),
        'G' | 'g' => (&s[..s.len() - 1], 1 << 30),
        'T' | 't' => (&s[..s.len() - 1], 1 << 40),
        c if c.is_ascii_digit() => (s, 1),
        _ => return None,
    };
    if let Ok(n) = num.parse::<u64>() {
        return n.checked_mul(mult);
    }
    // `1.5G` is accepted by PVE's size format.
    let f: f64 = num.parse().ok()?;
    if f.is_finite() && f >= 0.0 {
        Some((f * mult as f64) as u64)
    } else {
        None
    }
}

const QEMU_DRIVES: &[&str] = &["ide", "sata", "scsi", "virtio"];

/// Reads the config for a `kind` guest. Never fails: a key it cannot place is
/// a [`Refused`] entry, so the preflight says so rather than skipping it.
pub fn layout(kind: GuestKind, cfg: &Map<String, Value>) -> Layout {
    let mut out = Layout::default();
    for (key, v) in cfg {
        let Some(v) = v.as_str() else { continue };
        if index(key, "net").is_some() {
            nic(key, v, &mut out);
            continue;
        }
        match kind {
            GuestKind::Qemu => qemu_key(key, v, &mut out),
            GuestKind::Lxc => lxc_key(key, v, &mut out),
        }
    }
    if kind == GuestKind::Qemu && cfg.contains_key("vmstate") {
        out.refused.push(Refused {
            key: "vmstate".into(),
            reason: "the VM is suspended to disk and carries `lock: suspended`; PVE refuses to move a locked guest".into(),
            fix: "resume it and shut it down, then move it".into(),
        });
    }
    out.volumes.sort_by(|a, b| a.key.cmp(&b.key));
    out.binds.sort_by_key(|b| b.index);
    out.nics.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

fn nic(key: &str, v: &str, out: &mut Layout) {
    let Some(bridge) = prop(v, "bridge") else {
        // A NIC with no bridge (a `link_down` placeholder, or an SDN-less
        // user-mode NIC) attaches to nothing on the target.
        return;
    };
    out.nics.push(Nic {
        key: key.into(),
        bridge: bridge.into(),
        tag: prop(v, "tag").and_then(|t| t.parse().ok()),
        trunks: prop(v, "trunks").map(str::to_string),
        firewall: on(prop(v, "firewall")),
    });
}

/// `storage:volname`, or the reason it is not that.
fn storage_of(volid: &str) -> Option<&str> {
    let (s, name) = volid.split_once(':')?;
    if s.is_empty() || name.is_empty() || s.starts_with('/') {
        None
    } else {
        Some(s)
    }
}

/// A template's base volume (`base-100-disk-0`, no `/`): what linked clones
/// are made from, and PVE refuses to move one that clones still use.
pub fn is_base(volid: &str) -> bool {
    let Some((_, n)) = volid.split_once(':') else {
        return false;
    };
    // A directory storage keeps a base as `100/base-100-disk-0.qcow2`.
    let leaf = n
        .split_once('/')
        .filter(|(d, _)| d.bytes().all(|b| b.is_ascii_digit()))
        .map_or(n, |x| x.1);
    (leaf.starts_with("base-") || leaf.starts_with("basevol-")) && !leaf.contains('/')
}

/// The VMID a volume name says it belongs to: `vm-200-disk-0`,
/// `base-200-disk-0`, `subvol-200-disk-0`, `200/vm-200-disk-0.qcow2`.
pub fn owner_of(volname: &str) -> Option<u32> {
    let digits = |s: &str| -> Option<u32> {
        let d: String = s.chars().take_while(char::is_ascii_digit).collect();
        if d.is_empty() || !s[d.len()..].starts_with(['-', '/']) {
            None
        } else {
            d.parse().ok()
        }
    };
    // The file's own name, after any directory part (`100/vm-100-disk-0.raw`).
    let leaf = volname.rsplit('/').next().unwrap_or(volname);
    for pre in ["vm-", "base-", "subvol-", "basevol-"] {
        if let Some(rest) = leaf.strip_prefix(pre) {
            return digits(rest);
        }
    }
    // A directory storage keeps the owner as the first path part.
    volname
        .split_once('/')
        .and_then(|(d, _)| digits(&format!("{d}/")))
}

/// Moves the volumes whose name says another guest owns them into `refused`,
/// as PVE does (`owned by other VM`).
pub fn refuse_foreign(layout: &mut Layout, vmid: u32) {
    let mut keep = Vec::new();
    for v in std::mem::take(&mut layout.volumes) {
        let name = v.volid.split_once(':').map_or("", |(_, n)| n);
        match owner_of(name) {
            Some(o) if o != vmid => layout.refused.push(Refused {
                key: v.key.clone(),
                reason: format!(
                    "{} belongs to guest {o}, not {vmid}; PVE refuses to move a volume another guest owns",
                    v.volid
                ),
                fix: format!(
                    "give the guest a volume of its own (copy the disk, then reassign {})",
                    v.key
                ),
            }),
            _ => keep.push(v),
        }
    }
    layout.volumes = keep;
}

/// A volume that is a linked clone of a base image. Block storages name one
/// `base-100-disk-0/vm-101-disk-0`; a directory storage keeps it as
/// `100/base-100-disk-0.qcow2/101/vm-101-disk-0.qcow2`
/// (`Plugin::parse_volname`, Storage/Plugin.pm:814-819). A directory *base*
/// (`100/base-100-disk-0.qcow2`, no second part) is not a clone.
fn linked_clone(volid: &str) -> bool {
    volid.split_once(':').is_some_and(|(_, n)| {
        if (n.starts_with("base-") || n.starts_with("basevol-")) && n.contains('/') {
            return true;
        }
        let mut parts = n.split('/');
        let digits = |p: Option<&str>| {
            p.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        };
        digits(parts.next())
            && parts
                .next()
                .is_some_and(|b| b.starts_with("base-") || b.starts_with("basevol-"))
            && digits(parts.next())
            && parts.next().is_some()
    })
}

fn qemu_key(key: &str, v: &str, out: &mut Layout) {
    let is_drive = QEMU_DRIVES.iter().any(|f| index(key, f).is_some())
        || index(key, "efidisk").is_some()
        || index(key, "tpmstate").is_some()
        || index(key, "unused").is_some();
    if !is_drive {
        return;
    }
    let volid = v.split(',').next().unwrap_or_default();
    let cdrom = prop(v, "media") == Some("cdrom");
    if volid == "none" {
        return;
    }
    if volid == "cdrom" {
        out.refused.push(Refused {
            key: key.into(),
            reason: "it is attached to the host's own CD drive".into(),
            fix: format!("detach it: qm set VMID --{key} none,media=cdrom"),
        });
        return;
    }
    if volid.starts_with('/') {
        out.refused.push(Refused {
            key: key.into(),
            reason: format!("{volid} is a file or device of this host; PVE does not move those"),
            fix: format!("detach it, or move its data onto a storage: qm set VMID --delete {key}"),
        });
        return;
    }
    let Some(storage) = storage_of(volid) else {
        out.refused.push(Refused {
            key: key.into(),
            reason: "its volume is not in storage:name form".into(),
            fix: "correct the config by hand".into(),
        });
        return;
    };
    let cloudinit = volid
        .split_once(':')
        .is_some_and(|(_, n)| n.contains("-cloudinit"));
    if cdrom && !cloudinit {
        out.refused.push(Refused {
            key: key.into(),
            reason: format!(
                "{volid} is an attached disc image; PVE refuses to move a guest with one attached, whatever storage it is on"
            ),
            fix: format!("eject it: qm set VMID --{key} none,media=cdrom"),
        });
        return;
    }
    if linked_clone(volid) {
        out.refused.push(Refused {
            key: key.into(),
            reason: format!("{volid} is a linked clone of a template; PVE will not move it"),
            fix: "make it a full copy first (clone to a new guest, or move the disk)".into(),
        });
        return;
    }
    out.volumes.push(Volume {
        key: key.into(),
        volid: volid.into(),
        storage: storage.into(),
        size: prop(v, "size").and_then(parse_size),
        cloudinit,
    });
}

fn lxc_key(key: &str, v: &str, out: &mut Layout) {
    let mount = index(key, "mp");
    if key != "rootfs" && mount.is_none() && index(key, "unused").is_none() {
        return;
    }
    let first = v.split(',').next().unwrap_or_default();
    // The volume is the first item, or `volume=` (`mp` accepts both).
    let volid = prop(v, "volume").unwrap_or(if first.contains('=') { "" } else { first });
    if volid.starts_with('/') {
        // A host path or a device: PVE moves it only when it says `shared=1`,
        // meaning the same path is on the target.
        if let Some(index) = mount {
            out.binds.push(Bind {
                key: key.into(),
                index,
                source: volid.trim_end_matches('/').to_string(),
                shared: on(prop(v, "shared")),
                value: v.to_string(),
            });
        } else {
            out.refused.push(Refused {
                key: key.into(),
                reason: "it is not a volume".into(),
                fix: "correct the config by hand".into(),
            });
        }
        return;
    }
    let Some(storage) = storage_of(volid) else {
        out.refused.push(Refused {
            key: key.into(),
            reason: "its volume is not in storage:name form".into(),
            fix: "correct the config by hand".into(),
        });
        return;
    };
    if linked_clone(volid) {
        out.refused.push(Refused {
            key: key.into(),
            reason: format!("{volid} is a linked clone of a template; PVE will not move it"),
            fix: "make it a full copy first (clone to a new guest)".into(),
        });
        return;
    }
    out.volumes.push(Volume {
        key: key.into(),
        volid: volid.into(),
        storage: storage.into(),
        size: prop(v, "size").and_then(parse_size),
        cloudinit: false,
    });
}
