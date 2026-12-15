//! What PVE asks of the migration token on the target, read off the guest's
//! config. The `mtunnel` `config` step applies the incoming config there as
//! the token (QEMU: `PVE::API2::Qemu` `$update_vm_api`, which runs
//! `$check_vm_modify_config_perm` over every key; LXC:
//! `PVE::LXC::check_ct_modify_config_perm`), so each key costs the privilege
//! that setting it by hand would, and a few keys are `root@pam`'s alone, which
//! no API token ever is.

use concord_core::GuestKind;
use serde_json::{Map, Value};

use crate::checks::cpu_type;
use crate::volumes::{index, prop};

/// A privilege the token must hold at `path`; `privilege` holds several,
/// `|`-separated, when PVE accepts any one of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Want {
    pub path: String,
    pub privilege: String,
    /// The config keys that need it.
    pub keys: Vec<String>,
}

/// A key only `root@pam` may set, so that no token can move the guest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootOnly {
    pub key: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Required {
    pub wants: Vec<Want>,
    pub root_only: Vec<RootOnly>,
}

impl Required {
    pub(crate) fn want(&mut self, path: &str, privilege: &str, key: &str) {
        match self
            .wants
            .iter_mut()
            .find(|w| w.path == path && w.privilege == privilege)
        {
            Some(w) => {
                if !w.keys.iter().any(|k| k == key) {
                    w.keys.push(key.to_string());
                }
            }
            None => self.wants.push(Want {
                path: path.into(),
                privilege: privilege.into(),
                keys: vec![key.to_string()],
            }),
        }
    }

    fn root(&mut self, key: &str, reason: impl Into<String>) {
        self.root_only.push(RootOnly {
            key: key.into(),
            reason: reason.into(),
        });
    }
}

/// `key` of a property string; `default` names the key a bare first item
/// stands for (`hostpci0: 0000:01:00.0` is `host=`).
fn field<'a>(v: &'a str, key: &str, default: Option<&str>) -> Option<&'a str> {
    for (i, it) in v.split(',').enumerate() {
        match it.split_once('=') {
            Some((k, val)) if k == key => return Some(val),
            None if i == 0 && default == Some(key) => return Some(it),
            _ => {}
        }
    }
    None
}

/// The key list of a guest of `kind`: what the target applies. The filtered
/// config's keys, then the names of what the inventory's filter left out
/// (`args`, `hookscript`, ...), which cost privileges too.
pub fn required(
    kind: GuestKind,
    vmid: u32,
    cfg: &Map<String, Value>,
    omitted: &[String],
) -> Required {
    let mut r = Required::default();
    let vm = format!("/vms/{vmid}");
    let mut seen: Vec<(&str, Option<&str>)> =
        cfg.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    for k in omitted {
        if !cfg.contains_key(k) {
            seen.push((k.as_str(), None));
        }
    }
    match kind {
        GuestKind::Qemu => {
            for (k, v) in seen {
                qemu_key(&mut r, &vm, k, v);
            }
            if let Some(t) = cpu_type(cfg).filter(|t| t.starts_with("custom-")) {
                r.want(
                    &format!("/mapping/cpu/{}", t.trim_start_matches("custom-")),
                    "Mapping.Use",
                    "cpu",
                );
            }
        }
        GuestKind::Lxc => {
            let unpriv = unprivileged(cfg);
            if !unpriv {
                // API2/LXC.pm: `$rpcenv->check($authuser, '/', ['Sys.Modify']) if !$unprivileged`.
                r.want("/", "Sys.Modify", "a privileged container");
            }
            for (k, v) in seen {
                lxc_key(&mut r, &vm, unpriv, k, v);
            }
        }
    }
    r
}

const CPU: &[&str] = &[
    "cores",
    "cpu",
    "runningcpu",
    "cpulimit",
    "cpuunits",
    "numa",
    "smp",
    "sockets",
    "vcpus",
];
const MEMORY: &[&str] = &["memory", "balloon", "shares", "allow-ksm"];
const HWTYPE: &[&str] = &[
    "acpi",
    "hotplug",
    "kvm",
    "machine",
    "runningmachine",
    "scsihw",
    "smbios1",
    "tablet",
    "vga",
    "watchdog",
    "audio0",
    "rng0",
];
const GENERAL: &[&str] = &[
    "agent",
    "autostart",
    "bios",
    "description",
    "keyboard",
    "localtime",
    "migrate_downtime",
    "migrate_speed",
    "name",
    "onboot",
    "ostype",
    "protection",
    "reboot",
    "startdate",
    "startup",
    "tdf",
    "template",
];
const DISKOPT: &[&str] = &["boot", "bootdisk", "vmstatestorage"];
const CLOUDINIT: &[&str] = &[
    "cicustom",
    "cipassword",
    "citype",
    "ciuser",
    "ciupgrade",
    "sshkeys",
];

const ROOT_WHY: &str =
    "only root@pam may set it on the target and an API token is never root@pam, so no token can move this guest";

fn qemu_key(r: &mut Required, vm: &str, k: &str, v: Option<&str>) {
    // The target's `config` step drops these before the permission check.
    if [
        "lock",
        "digest",
        "snapshots",
        "parent",
        "pending",
        "vmgenid",
        "meta",
    ]
    .contains(&k)
    {
        return;
    }
    let vmp = |r: &mut Required, p: &str| r.want(vm, p, k);
    let is_drive = ["ide", "sata", "scsi", "virtio"]
        .iter()
        .any(|f| index(k, f).is_some())
        || index(k, "efidisk").is_some()
        || index(k, "tpmstate").is_some();
    if is_drive {
        // `$check_drive_perms`: cloud-init needs both, a disc drive CDROM.
        let file = v.and_then(|v| v.split(',').next()).unwrap_or_default();
        if file.contains("cloudinit") {
            vmp(r, "VM.Config.Cloudinit");
            vmp(r, "VM.Config.CDROM");
        } else if v.is_some_and(|v| prop(v, "media") == Some("cdrom")) {
            vmp(r, "VM.Config.CDROM");
        } else {
            vmp(r, "VM.Config.Disk");
        }
    } else if k == "cdrom" {
        vmp(r, "VM.Config.CDROM");
    } else if index(k, "unused").is_some() {
        // Skipped by the key check and by the drive checks.
    } else if index(k, "serial").is_some() {
        if v == Some("socket") {
            vmp(r, "VM.Config.HWType");
        } else {
            r.root(k, format!("a real serial device: {ROOT_WHY}"));
        }
    } else if index(k, "usb").is_some() {
        vmp(r, "VM.Config.HWType");
        let value = v.unwrap_or_default();
        match (
            field(value, "mapping", None),
            field(value, "host", Some("host")),
        ) {
            (Some(m), _) => r.want(&format!("/mapping/usb/{m}"), "Mapping.Use", k),
            (None, Some(h)) if h.eq_ignore_ascii_case("spice") => {}
            _ => r.root(k, format!("a USB device of the host: {ROOT_WHY}")),
        }
    } else if index(k, "hostpci").is_some() {
        let value = v.unwrap_or_default();
        match field(value, "mapping", None) {
            Some(m) if field(value, "romfile", None).is_none() => {
                r.want(&format!("/mapping/pci/{m}"), "Mapping.Use", k);
                vmp(r, "VM.Config.HWType");
            }
            Some(_) => r.root(k, format!("a `romfile` option: {ROOT_WHY}")),
            None => r.root(
                k,
                format!("a PCI device that is not a resource mapping: {ROOT_WHY}"),
            ),
        }
    } else if index(k, "virtiofs").is_some() {
        vmp(r, "VM.Config.Disk");
        if let Some(d) = field(v.unwrap_or_default(), "dirid", Some("dirid")) {
            r.want(&format!("/mapping/dir/{d}"), "Mapping.Use", k);
        }
    } else if k == "tags" {
        vmp(r, "VM.Config.Options");
    } else if CPU.contains(&k) || index(k, "numa").is_some() {
        vmp(r, "VM.Config.CPU");
    } else if MEMORY.contains(&k) {
        vmp(r, "VM.Config.Memory");
    } else if HWTYPE.contains(&k) {
        vmp(r, "VM.Config.HWType");
        // `source` is the default key of `pve-qm-rng`, so a bare
        // `rng0: /dev/hwrng` is the same as `source=/dev/hwrng`
        // (QemuServer/RNG.pm:20-24, check_rng_perm in API2/Qemu.pm).
        if k == "rng0" && v.and_then(|v| field(v, "source", Some("source"))) == Some("/dev/hwrng") {
            r.want("/mapping/hwrng", "Mapping.Use", k);
        }
    } else if GENERAL.contains(&k) {
        vmp(r, "VM.Config.Options");
        if k == "startup" {
            // It changes the host's behaviour.
            r.want("/", "Sys.Modify", k);
        }
    } else if k == "freeze" {
        vmp(r, "VM.PowerMgmt");
    } else if DISKOPT.contains(&k) {
        vmp(r, "VM.Config.Disk");
        if k == "vmstatestorage" {
            // `$check_storage_access` (API2/Qemu.pm:274-278); the migration does
            // not map this key, so it is the source's storage ID on the target.
            if let Some(s) = v.filter(|s| !s.is_empty()) {
                r.want(&format!("/storage/{s}"), "Datastore.AllocateSpace", k);
            }
        }
    } else if index(k, "net").is_some() || k == "running-nets-host-mtu" {
        vmp(r, "VM.Config.Network");
    } else if CLOUDINIT.contains(&k) || index(k, "ipconfig").is_some() {
        vmp(r, "VM.Config.Cloudinit");
    } else if k == "nameserver" || k == "searchdomain" {
        vmp(r, "VM.Config.Cloudinit|VM.Config.Network");
    } else if k == "vmstate" {
        vmp(r, "VM.Config.Disk");
        vmp(r, "VM.PowerMgmt");
    } else {
        // `die "only root can set '$opt' config"`: args, hookscript,
        // affinity, hugepages, and every key PVE adds later.
        r.root(
            k,
            if k == "(unrecognised)" {
                // The inventory's filter withholds the name of a key outside
                // its allowlist, so it cannot be named here.
                "the config has a key that Concord's config allowlist does not know yet, so the privilege PVE asks for it cannot be determined; if PVE has no group for it, only root@pam can set it".to_string()
            } else {
                format!("`{k}`: {ROOT_WHY}")
            },
        );
    }
}

fn lxc_key(r: &mut Required, vm: &str, unpriv: bool, k: &str, v: Option<&str>) {
    if [
        "lock",
        "digest",
        "unprivileged",
        "arch",
        "snapshots",
        "parent",
        "pending",
        "lxc",
    ]
    .contains(&k)
    {
        return;
    }
    let vmp = |r: &mut Required, p: &str| r.want(vm, p, k);
    if ["cores", "cpuunits", "cpulimit"].contains(&k) {
        vmp(r, "VM.Config.CPU");
    } else if k == "rootfs" || index(k, "mp").is_some() || index(k, "unused").is_some() {
        vmp(r, "VM.Config.Disk");
        let value = v.unwrap_or_default();
        let first = value.split(',').next().unwrap_or_default();
        let volid = prop(value, "volume").unwrap_or(if first.contains('=') { "" } else { first });
        if volid.starts_with('/') {
            r.root(
                k,
                format!("a bind or device mount point, `shared=1` or not: {ROOT_WHY}"),
            );
        }
    } else if k == "memory" || k == "swap" {
        vmp(r, "VM.Config.Memory");
    } else if index(k, "net").is_some() || ["nameserver", "searchdomain", "hostname"].contains(&k) {
        vmp(r, "VM.Config.Network");
    } else if index(k, "dev").is_some() {
        r.root(k, format!("device passthrough: {ROOT_WHY}"));
    } else if k == "features" {
        let keys: Vec<&str> = v
            .unwrap_or_default()
            .split(',')
            .filter(|i| !i.is_empty())
            .map(|i| i.split_once('=').map_or(i, |x| x.0))
            .collect();
        if !keys.is_empty() {
            if !unpriv {
                r.root(
                    k,
                    format!("feature flags of a privileged container: {ROOT_WHY}"),
                );
            } else if keys == ["nesting"] {
                vmp(r, "VM.Allocate");
            } else {
                r.root(k, format!("feature flags other than `nesting`: {ROOT_WHY}"));
            }
        }
    } else if k == "hookscript" {
        r.root(k, format!("a hookscript: {ROOT_WHY}"));
    } else {
        // `tags` (plus tag rules), and everything else: VM.Config.Options.
        vmp(r, "VM.Config.Options");
    }
}

/// Whether a container's config says `unprivileged: 1`, however the API
/// renders the boolean.
pub(crate) fn unprivileged(cfg: &serde_json::Map<String, Value>) -> bool {
    match cfg.get("unprivileged") {
        Some(Value::String(s)) => s == "1",
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        Some(Value::Bool(b)) => *b,
        _ => false,
    }
}

/// The volids of a `cicustom` value (`user=local:snippets/u.yaml,meta=...`):
/// `get_custom_cloudinit_volids` takes every value of the property string.
pub fn cicustom_volids(v: &str) -> Vec<String> {
    v.split(',')
        .filter_map(|i| i.split_once('=').map(|x| x.1.to_string()))
        .collect()
}
