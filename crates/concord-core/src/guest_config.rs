//! Which of a guest's `/config` keys enter the inventory, and which a host agent
//! may serve from the config file it reads host-side.
//!
//! Shared by the inventory (PVE's `/config` answer) and the host agent (the same
//! keys out of `/etc/pve/lxc/<vmid>.conf`), so the two cannot disagree about what is
//! shown, withheld, or unknown.
//!
//! The snapshot is served to every API user, read-only ones too, so this is an
//! allowlist: a key PVE adds later stays out until someone has looked at it.
//! The names are those of the PVE 9.2 schema (`PVE::QemuServer`,
//! `PVE::LXC::Config`), plus the few its GET adds (`digest`, `meta`, `parent`).
//! `vmstate`, `runningmachine`, `runningcpu` and `running-nets-host-mtu` are
//! schema keys that `json_config_properties` hides, yet PVE writes them into the
//! main config of a VM suspended to disk, and its GET returns them.

use serde_json::{Map, Value};

const PLAIN: &[&str] = &[
    "acpi",
    "affinity",
    "agent",
    "allow-ksm",
    "arch",
    "autostart",
    "balloon",
    "bios",
    "boot",
    "bootdisk",
    "cdrom",
    "citype",
    "ciupgrade",
    "cmode",
    "console",
    "cores",
    "cpu",
    "cpulimit",
    "cpuunits",
    "debug",
    "digest",
    "features",
    "freeze",
    "hostname",
    "hotplug",
    "hugepages",
    "ivshmem",
    "keephugepages",
    "keyboard",
    "kvm",
    "localtime",
    "lock",
    "machine",
    "memory",
    "meta",
    "migrate_downtime",
    "migrate_speed",
    "name",
    "nameserver",
    "numa",
    "onboot",
    "ostype",
    "parent",
    "protection",
    "reboot",
    "rootfs",
    "running-nets-host-mtu",
    "runningcpu",
    "runningmachine",
    "scsihw",
    "searchdomain",
    "shares",
    "smp",
    "sockets",
    "startdate",
    "startup",
    "swap",
    "tablet",
    "tags",
    "tdf",
    "template",
    "timezone",
    "tty",
    "unprivileged",
    "vcpus",
    "vga",
    "vmgenid",
    "vmstate",
    "vmstatestorage",
    "watchdog",
];

/// Families followed by an index: `net0`, `scsi3`.
const INDEXED: &[&str] = &[
    "audio", "dev", "efidisk", "hostpci", "ide", "ipconfig", "mp", "net", "numa", "parallel",
    "rng", "sata", "scsi", "serial", "tpmstate", "unused", "usb", "virtio", "virtiofs",
];

/// Known keys kept out. Credentials (`cipassword`, which PVE masks already;
/// `ciuser`, `sshkeys`), what can contain them (environments, command lines,
/// raw lxc.conf, user-supplied snippets) and free text (`description`,
/// `smbios1`'s strings); the rest is of no use to the inventory. Named here only
/// so the omission can be reported by name.
const OMITTED: &[&str] = &[
    "amd-sev",
    "args",
    "cicustom",
    "cipassword",
    "ciuser",
    "description",
    "entrypoint",
    "env",
    "hookscript",
    "intel-tdx",
    "lxc",
    "smbios1",
    "spice_enhancements",
    "sshkeys",
];

/// Stands in for a key whose name is not one of PVE's. Its name is as much
/// guest data as its value, so it is not repeated.
const UNRECOGNISED: &str = "(unrecognised)";

/// Splits a `/config` body into what may be shown and the names of what was
/// left out, sorted.
pub fn filter(raw: Map<String, Value>) -> (Map<String, Value>, Vec<String>) {
    let mut omitted = Vec::new();
    let mut kept = Map::new();
    for (k, v) in raw {
        // Every schema value is a scalar. A structure under an allowed name is
        // not what was reviewed, as `lxc` (an array of pairs) shows.
        let scalar = matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_));
        let allowed = is_allowed(&k);
        if allowed && scalar {
            kept.insert(k, v);
        } else if allowed || OMITTED.contains(&k.as_str()) {
            omitted.push(k);
        } else {
            omitted.push(UNRECOGNISED.to_string());
        }
    }
    omitted.sort();
    omitted.dedup();
    (kept, omitted)
}

/// The names of a container's raw `lxc.*` settings (`lxc` is an array of
/// `[key, value]` pairs in PVE's GET). Only names come out, and only ones
/// shaped like LXC's own, so neither a value nor a stray string reaches the
/// snapshot.
pub fn lxc_keys(raw: &Map<String, Value>) -> Vec<String> {
    let mut keys: Vec<String> = raw
        .get("lxc")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|pair| pair.as_array()?.first()?.as_str())
        .filter(|k| {
            k.len() <= 64
                && k.starts_with("lxc.")
                && k.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        })
        .map(str::to_string)
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// What a host agent says of a guest's config, after [`clean_view`]: the
/// allowlisted keys with their values, the names of the keys withheld, and the
/// names of the raw `lxc.*` settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CleanView {
    pub config: Map<String, Value>,
    pub omitted: Vec<String>,
    pub lxc_keys: Vec<String>,
}

/// `config` through [`filter`] once more, and `omitted` / `lxc` reduced to
/// names of the shape PVE's own would have. The controller trusts an agent no
/// further than PVE's answer: a name it does not know stands for
/// `(unrecognised)`, as in [`filter`], so a newer or hostile agent can neither
/// smuggle a value in nor make a tie look absent.
pub fn clean_view(config: Map<String, Value>, omitted: &[String], lxc: &[String]) -> CleanView {
    let (config, mut left_out) = filter(config);
    for k in omitted {
        left_out.push(if OMITTED.contains(&k.as_str()) || is_allowed(k) {
            k.clone()
        } else {
            UNRECOGNISED.to_string()
        });
    }
    left_out.sort();
    left_out.dedup();
    let pairs: Vec<Value> = lxc
        .iter()
        .map(|k| Value::Array(vec![Value::String(k.clone()), Value::String(String::new())]))
        .collect();
    let mut raw = Map::new();
    raw.insert("lxc".into(), Value::Array(pairs));
    CleanView {
        config,
        omitted: left_out,
        lxc_keys: lxc_keys(&raw),
    }
}

/// Whether a key's value may be shown.
pub fn is_served(key: &str) -> bool {
    is_allowed(key)
}

fn is_allowed(key: &str) -> bool {
    if PLAIN.contains(&key) {
        return true;
    }
    let family = key.trim_end_matches(|c: char| c.is_ascii_digit());
    // PVE's indexes stop at 255; digits without limit could be a number that
    // means something.
    (1..=3).contains(&(key.len() - family.len())) && INDEXED.contains(&family)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(v: Value) -> (Map<String, Value>, Vec<String>) {
        match v {
            Value::Object(m) => filter(m),
            _ => unreachable!(),
        }
    }

    #[test]
    fn useful_keys_pass_unchanged() {
        let v = json!({
            "net0": "virtio=02:00:00:00:00:01,bridge=vmbr0", "scsi30": "s:vm-1-disk-0",
            "virtio1": "a", "sata0": "a", "ide2": "a", "mp255": "a", "rootfs": "a",
            "unused0": "a", "cores": 2, "memory": "2048", "hostname": "ct1", "name": "vm1",
            "onboot": 1, "ostype": "debian", "features": "nesting=1", "tags": "a;b",
            "unprivileged": true, "digest": "0",
        });
        let (kept, omitted) = run(v.clone());
        assert_eq!(Value::Object(kept), v);
        assert!(omitted.is_empty());
    }

    #[test]
    fn each_sensitive_key_is_named_but_not_shown() {
        for k in OMITTED {
            let (kept, omitted) = run(json!({ (*k): "hunter2", "cores": 1 }));
            assert_eq!(kept.keys().collect::<Vec<_>>(), ["cores"], "{k}");
            assert_eq!(omitted, [*k]);
        }
        let raw = json!({"lxc": [["lxc.environment", "API_KEY=hunter2"]]});
        assert_eq!(run(raw), (Map::new(), vec!["lxc".to_string()]));
    }

    #[test]
    fn unknown_names_and_odd_shapes_reveal_nothing() {
        let (kept, omitted) = run(json!({
            "hunter2": 1, "API_KEY=hunter2": "x", "net": "x", "net1234567": "x",
            "net0x": "x", "Cores": 1, "": 1, "env0": "x",
            "cores": {"hunter2": 1}, "net1": ["hunter2"], "memory": null,
        }));
        assert!(kept.is_empty(), "{kept:?}");
        assert_eq!(omitted, [UNRECOGNISED, "cores", "memory", "net1"]);
    }

    #[test]
    fn raw_lxc_key_names_are_kept_and_values_never() {
        let raw = match json!({"lxc": [
            ["lxc.mount.entry", "/srv hunter2 none bind 0 0"], ["lxc.environment", "K=hunter2"],
            ["lxc.mount.entry", "/b b none bind 0 0"], ["not.lxc", "x"], ["lxc.Bad Name", "x"],
            ["lxc.cgroup2.devices.allow", "c 189:* rwm"], [1, 2], "x"]})
        {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        assert_eq!(
            lxc_keys(&raw),
            [
                "lxc.cgroup2.devices.allow",
                "lxc.environment",
                "lxc.mount.entry"
            ]
        );
        assert!(lxc_keys(&Map::new()).is_empty());
        assert!(lxc_keys(&run_raw(json!({"lxc": "x"}))).is_empty());
    }

    fn run_raw(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => unreachable!(),
        }
    }

    #[test]
    fn the_keys_of_a_vm_suspended_to_disk_are_known() {
        let (kept, omitted) = run(json!({
            "vmstate": "local:100/vm-100-state-suspend-2026.raw", "lock": "suspended",
            "runningmachine": "pc-i440fx-9.2+pve1", "runningcpu": "kvm64,+lahf_lm",
            "running-nets-host-mtu": "net0=1500",
        }));
        assert_eq!(kept.len(), 5);
        assert!(omitted.is_empty(), "{omitted:?}");
    }

    #[test]
    fn the_lists_do_not_overlap() {
        assert!(OMITTED.iter().all(|k| !is_allowed(k)));
    }
}
