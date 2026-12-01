//! The `board` and `identity` objects of the node card: what the image says about the board it
//! was built for (the board profile, a TOML file in the slot image) joined with what the running
//! kernel reports. Nothing board-specific is compiled in, so a second kind of board is a second
//! profile file.
//!
//! Kernel interfaces read here: `/sys/class/net/<if>/{address,operstate,speed}`,
//! `/sys/block/<dev>/size` (512-byte sectors) and its partitions, `/sys/class/watchdog/watchdog0/
//! {identity,timeout}` (ABI: sysfs-class-watchdog), the `idVendor`/`idProduct`/`speed` of a
//! USB device (ABI: sysfs-bus-usb), `/proc/cpuinfo`, `/proc/meminfo`, `/proc/self/mounts`,
//! and the udev links in `/dev/disk/by-id` and `/dev/disk/by-partlabel`.

use std::path::{Path, PathBuf};

use concord_core::appliance::{
    Board, BootctlCapability, Identity, Isa, Partition, Port, Radio, StorageDevice, UsbInfo,
    UsbPort, Watchdog,
};
use serde::Deserialize;

use super::sys::{parse_mounts, read_capped, safe_name, statvfs, Mount, SysRoot};
use super::zfs::{leaf_ids, ZfsSnapshot};
use crate::hostfacts::{meminfo_bytes, parse_cpuinfo, parse_speed};

/// Entries of one list a profile or a board may have. Real boards have a handful.
const MAX_ITEMS: usize = 64;

/// The board profile: the facts no kernel interface gives, most of all which interface is behind
/// which label on the case.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoardProfile {
    /// The profile's name, e.g. the board family the image was built for.
    pub profile: String,
    pub model: String,
    #[serde(default)]
    pub soc: Option<String>,
    /// The instruction-set level the SoC implements, e.g. `armv8.0-a`.
    #[serde(default)]
    pub isa_level: Option<String>,
    /// The interface whose MAC address is unique to the board: with the certificate pin it is
    /// the board's identity.
    pub base_mac_ifname: String,
    /// The bridge guests attach to, when the image builds one.
    #[serde(default)]
    pub bridge: Option<String>,
    #[serde(default)]
    pub ports: Vec<ProfilePort>,
    #[serde(default)]
    pub usb_ports: Vec<UsbPort>,
    #[serde(default)]
    pub radios: Vec<Radio>,
    #[serde(default)]
    pub bootctl: Option<ProfileBootctl>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfilePort {
    /// As printed on the case.
    pub label: String,
    pub ifname: String,
    pub kind: String,
    /// The port the guest bridge is built over.
    #[serde(default)]
    pub uplink: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileBootctl {
    pub kind: String,
    pub slots: Vec<String>,
    pub trial_deadline_s: u32,
    pub commands: Vec<String>,
}

impl BoardProfile {
    pub fn parse(text: &str) -> Result<Self, String> {
        let p: BoardProfile = toml::from_str(text).map_err(|e| e.to_string())?;
        // Interface names become path components under /sys.
        let mut names = vec![("base_mac_ifname", p.base_mac_ifname.as_str())];
        names.extend(p.bridge.as_deref().map(|b| ("bridge", b)));
        names.extend(p.ports.iter().map(|x| ("ports.ifname", x.ifname.as_str())));
        names.extend(
            p.radios
                .iter()
                .map(|x| ("radios.ifname", x.ifname.as_str())),
        );
        if let Some((what, bad)) = names.into_iter().find(|(_, n)| !safe_name(n)) {
            return Err(format!("{what}: {bad:?} is not an interface name"));
        }
        if p.ports.len() > MAX_ITEMS || p.usb_ports.len() > MAX_ITEMS || p.radios.len() > MAX_ITEMS
        {
            return Err(format!("more than {MAX_ITEMS} entries in one list"));
        }
        if p.ports.iter().filter(|x| x.uplink).count() > 1 {
            return Err("more than one port is marked uplink".into());
        }
        if p.profile.is_empty() || p.model.is_empty() {
            return Err("profile and model must not be empty".into());
        }
        Ok(p)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = read_capped(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn uplink(&self) -> Option<&ProfilePort> {
        self.ports.iter().find(|p| p.uplink)
    }
}

/// The architecture as PVE names it in a guest's `arch`.
pub fn pve_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        "arm" => "armhf",
        "riscv64" => "riscv64",
        other => other,
    }
}

fn mac_ok(s: &str) -> bool {
    s.len() == 17
        && s.split(':').count() == 6
        && s.split(':')
            .all(|o| o.len() == 2 && o.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The board's identity. The base MAC is required: a card without it would name no board, so a
/// board whose identifying interface cannot be read answers with an error instead.
pub fn identity(
    profile: &BoardProfile,
    sys: &SysRoot,
    cert_fingerprint: &str,
) -> Result<Identity, String> {
    let ifname = &profile.base_mac_ifname;
    let base_mac = sys
        .sys_line(&format!("class/net/{ifname}/address"))
        .filter(|m| mac_ok(m))
        .ok_or_else(|| format!("the base MAC of {ifname} cannot be read"))?;
    let machine_id = read_capped(&sys.etc.join("machine-id"))
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit()));
    Ok(Identity {
        cert_fingerprint: cert_fingerprint.to_string(),
        base_mac,
        machine_id,
    })
}

fn ports(profile: &BoardProfile, sys: &SysRoot) -> Vec<Port> {
    profile
        .ports
        .iter()
        .map(|p| {
            let f = |leaf: &str| sys.sys_line(&format!("class/net/{}/{leaf}", p.ifname));
            Port {
                label: p.label.clone(),
                ifname: p.ifname.clone(),
                kind: p.kind.clone(),
                mac: f("address").filter(|m| mac_ok(m)),
                link: f("operstate"),
                speed_mbps: f("speed").and_then(|t| parse_speed(&t)),
                uplink: p.uplink,
            }
        })
        .collect()
}

/// udev's links in one `/dev/disk/by-*` directory, as (link name, the device it points at).
fn dev_links(dir: &Path) -> Vec<(String, String)> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<(String, String)> = rd
        .filter_map(Result::ok)
        .take(4096)
        .filter_map(|e| {
            let target = std::fs::read_link(e.path()).ok()?;
            Some((
                e.file_name().to_str()?.to_string(),
                target.file_name()?.to_str()?.to_string(),
            ))
        })
        .collect();
    v.sort();
    v
}

/// The name a disk goes by in `/dev/disk/by-id`: the one that says how it is attached when
/// there is one (`usb-`, then `ata-`), else the first that is not a bare `wwn-`.
fn best_by_id(links: &[(String, String)], dev: &str) -> Option<String> {
    let mine: Vec<&str> = links
        .iter()
        .filter(|(_, t)| t == dev)
        .map(|(n, _)| n.as_str())
        .collect();
    ["usb-", "ata-", "nvme-", "mmc-"]
        .iter()
        .find_map(|p| mine.iter().find(|n| n.starts_with(p)))
        .or_else(|| mine.iter().find(|n| !n.starts_with("wwn-")))
        .or(mine.first())
        .map(|n| n.to_string())
}

/// The USB device a block device hangs off: the nearest directory above it that has `idVendor`.
fn usb_info(real: &Path, sys_root: &Path) -> Option<UsbInfo> {
    let line = |p: PathBuf| read_capped(&p).ok().map(|t| t.trim().to_string());
    real.ancestors()
        .take_while(|a| a.starts_with(sys_root))
        .find(|a| a.join("idVendor").is_file())
        .and_then(|a| {
            Some(UsbInfo {
                vendor_id: line(a.join("idVendor"))?,
                product_id: line(a.join("idProduct"))?,
                speed_mbps: line(a.join("speed")).and_then(|s| s.parse().ok()),
                port: a.file_name().and_then(|n| n.to_str()).map(String::from),
            })
        })
}

fn storage(
    sys: &SysRoot,
    mounts: &[Mount],
    state_mount: &Path,
    zfs: Option<&ZfsSnapshot>,
) -> Vec<StorageDevice> {
    let Ok(rd) = std::fs::read_dir(sys.sys.join("block")) else {
        return Vec::new();
    };
    // A `device` link marks a physical disk: loop, zram and dm devices have none.
    let mut names: Vec<String> = rd
        .filter_map(Result::ok)
        .filter(|e| e.path().join("device").exists())
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .filter(|n| safe_name(n))
        .collect();
    names.sort();
    names.truncate(MAX_ITEMS);
    let by_id = dev_links(&sys.dev.join("disk/by-id"));
    let by_label = dev_links(&sys.dev.join("disk/by-partlabel"));
    let sys_real = std::fs::canonicalize(&sys.sys).unwrap_or_else(|_| sys.sys.clone());
    let state = state_mount.to_string_lossy();
    names
        .into_iter()
        .map(|name| {
            let dir = sys.sys.join("block").join(&name);
            let real = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            let on = |bus: &str| {
                real.components().any(|c| {
                    c.as_os_str().to_str().is_some_and(|s| {
                        s.strip_prefix(bus)
                            .is_some_and(|r| r.bytes().next().is_some_and(|b| b.is_ascii_digit()))
                    })
                })
            };
            let transport = if name.starts_with("mmcblk") {
                "mmc"
            } else if name.starts_with("nvme") {
                "nvme"
            } else if on("usb") {
                "usb"
            } else if on("ata") {
                "sata"
            } else {
                "unknown"
            };
            let mut parts: Vec<String> = std::fs::read_dir(&dir)
                .map(|rd| {
                    rd.filter_map(Result::ok)
                        .filter(|e| e.path().join("partition").exists())
                        .filter_map(|e| e.file_name().to_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            parts.sort();
            parts.truncate(MAX_ITEMS);
            let mut system = false;
            let partitions = parts
                .iter()
                .map(|part| {
                    let dev = format!("/dev/{part}");
                    // The last line is the mount on top when one device is mounted twice.
                    let m = mounts.iter().rev().find(|m| m.source == dev);
                    system |= m.is_some_and(|m| m.target == "/" || m.target == state);
                    let fs = m.and_then(|m| statvfs(Path::new(&m.target)).ok());
                    Partition {
                        label: by_label
                            .iter()
                            .find(|(_, t)| t == part)
                            .map_or_else(|| part.clone(), |(l, _)| l.clone()),
                        mount: m.map(|m| m.target.clone()),
                        fs: m.map(|m| m.fstype.clone()),
                        total: fs.map(|f| f.total),
                        avail: fs.map(|f| f.avail),
                    }
                })
                .collect();
            // ZFS names a whole disk it was given without the `-part1` it made on it.
            let ids: Vec<&str> = by_id
                .iter()
                .filter(|(_, t)| *t == name || parts.contains(t))
                .map(|(n, _)| n.as_str())
                .collect();
            let pool = zfs.and_then(|z| {
                z.pools
                    .iter()
                    .find(|p| leaf_ids(&p.vdevs).iter().any(|l| ids.contains(&l.as_str())))
                    .map(|p| p.name.clone())
            });
            StorageDevice {
                role: if system { "system" } else { "data" }.into(),
                transport: transport.into(),
                bytes: sys
                    .sys_line(&format!("block/{name}/size"))
                    .and_then(|s| s.parse::<u64>().ok())
                    .map_or(0, |s| s.saturating_mul(512)),
                by_id: best_by_id(&by_id, &name),
                partitions,
                pool,
                usb: (transport == "usb")
                    .then(|| usb_info(&real, &sys_real))
                    .flatten(),
                // SMART is read on a timer the image does not have yet; nothing is claimed.
                smart: None,
                name,
            }
        })
        .collect()
}

/// What a read of the board needs besides the profile.
pub struct BoardInputs<'a> {
    pub sys: &'a SysRoot,
    pub state_mount: &'a Path,
    pub zfs: Option<&'a ZfsSnapshot>,
    pub bootctl_version: Option<String>,
}

pub fn board(profile: &BoardProfile, i: &BoardInputs<'_>) -> Board {
    let sys = i.sys;
    let cpu = parse_cpuinfo(&sys.proc("cpuinfo").unwrap_or_default());
    let mounts = parse_mounts(&sys.proc("self/mounts").unwrap_or_default());
    let watchdog = sys
        .sys_line("class/watchdog/watchdog0/identity")
        .zip(
            sys.sys_line("class/watchdog/watchdog0/timeout")
                .and_then(|t| t.parse().ok()),
        )
        .map(|(driver, timeout_s)| Watchdog { driver, timeout_s });
    Board {
        profile: profile.profile.clone(),
        model: profile.model.clone(),
        soc: profile.soc.clone(),
        arch: pve_arch().into(),
        isa: profile.isa_level.clone().map(|level| Isa {
            level,
            features: cpu.flags.clone(),
        }),
        cpus: cpu.threads,
        ram_bytes: sys
            .proc("meminfo")
            .and_then(|t| meminfo_bytes(&t, "MemTotal"))
            .unwrap_or(0),
        kvm: sys.dev.join("kvm").exists(),
        storage: storage(sys, &mounts, i.state_mount, i.zfs),
        ports: ports(profile, sys),
        usb_ports: profile.usb_ports.clone(),
        radios: profile.radios.clone(),
        watchdog,
        // The version is the build of the script on this board; without it the capability is
        // not claimed.
        bootctl: profile
            .bootctl
            .as_ref()
            .zip(i.bootctl_version.clone())
            .map(|(b, version)| BootctlCapability {
                kind: b.kind.clone(),
                version,
                slots: b.slots.clone(),
                trial_deadline_s: b.trial_deadline_s,
                commands: b.commands.clone(),
            }),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    pub const PROFILE: &str = r#"
profile = "example-board"
model = "Example Board 1"
soc = "Example SoC"
isa_level = "armv8.0-a"
base_mac_ifname = "end0"
bridge = "br0"

[[ports]]
label = "WAN"
ifname = "lan1"
kind = "switch_port"
uplink = true

[[ports]]
label = "LAN"
ifname = "lan0"
kind = "switch_port"

[[usb_ports]]
label = "USB"
bus = "usb1"
max_mbps = 5000

[bootctl]
kind = "concord-bootctl"
slots = ["A", "B"]
trial_deadline_s = 600
commands = ["install", "set-trial", "cancel-trial", "ack", "script-check"]
"#;

    /// A fixture tree with one eMMC (the state partition on it) and one USB disk.
    pub fn tree(root: &Path) {
        let w = |rel: &str, text: &str| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        w("sys/class/net/end0/address", "02:00:00:aa:bb:01\n");
        w("sys/class/net/lan1/address", "02:00:00:aa:bb:02\n");
        w("sys/class/net/lan1/operstate", "up\n");
        w("sys/class/net/lan1/speed", "1000\n");
        w("sys/class/net/lan0/address", "02:00:00:aa:bb:03\n");
        w("sys/class/net/lan0/operstate", "down\n");
        w("sys/class/net/lan0/speed", "-1\n");
        w("sys/class/net/br0/operstate", "up\n");
        w(
            "sys/class/watchdog/watchdog0/identity",
            "Example Watchdog\n",
        );
        w("sys/class/watchdog/watchdog0/timeout", "180\n");
        w("etc/machine-id", "0123456789abcdef0123456789abcdef\n");
        w("proc/cpuinfo", "processor\t: 0\nFeatures\t: fp asimd aes\n\nprocessor\t: 1\nFeatures\t: fp asimd aes\n");
        w("proc/meminfo", "MemTotal:         973824 kB\nMemFree:          500000 kB\nMemAvailable:     800000 kB\nSwapTotal:        262140 kB\nSwapFree:         262140 kB\n");
        w(
            "proc/self/mounts",
            "/dev/mmcblk1p4 /state ext4 rw,relatime 0 0\ntank/video /pool/mnt/video zfs rw 0 0\n",
        );
        // The eMMC and its partitions.
        w(
            "sys/devices/platform/soc/mmc0/block/mmcblk1/size",
            "15269888\n",
        );
        w("sys/devices/platform/soc/mmc0/block/mmcblk1/device/x", "");
        w(
            "sys/devices/platform/soc/mmc0/block/mmcblk1/mmcblk1p4/partition",
            "4\n",
        );
        w(
            "sys/devices/platform/soc/mmc0/block/mmcblk1/mmcblk1p2/partition",
            "2\n",
        );
        // A USB disk, one level below the USB device that carries the ids.
        w("sys/devices/platform/soc/usb1/1-1/idVendor", "152d\n");
        w("sys/devices/platform/soc/usb1/1-1/idProduct", "0578\n");
        w("sys/devices/platform/soc/usb1/1-1/speed", "5000\n");
        w(
            "sys/devices/platform/soc/usb1/1-1/1-1:1.0/host0/block/sda/size",
            "2000\n",
        );
        w(
            "sys/devices/platform/soc/usb1/1-1/1-1:1.0/host0/block/sda/device/x",
            "",
        );
        w(
            "sys/devices/platform/soc/usb1/1-1/1-1:1.0/host0/block/sda/sda1/partition",
            "1\n",
        );
        // Not physical: no device link.
        w("sys/devices/virtual/block/zram0/size", "524288\n");
        std::fs::create_dir_all(root.join("sys/block")).unwrap();
        for (name, target) in [
            ("mmcblk1", "../devices/platform/soc/mmc0/block/mmcblk1"),
            (
                "sda",
                "../devices/platform/soc/usb1/1-1/1-1:1.0/host0/block/sda",
            ),
            ("zram0", "../devices/virtual/block/zram0"),
        ] {
            symlink(target, root.join("sys/block").join(name)).unwrap();
        }
        std::fs::create_dir_all(root.join("dev/disk/by-id")).unwrap();
        std::fs::create_dir_all(root.join("dev/disk/by-partlabel")).unwrap();
        for (dir, name, target) in [
            ("by-id", "wwn-0x5000000000000001", "../../sda"),
            ("by-id", "usb-Example_Disk_0001-0:0", "../../sda"),
            ("by-id", "usb-Example_Disk_0001-0:0-part1", "../../sda1"),
            ("by-id", "mmc-EXAMPLE_0x1234", "../../mmcblk1"),
            ("by-partlabel", "state", "../../mmcblk1p4"),
            ("by-partlabel", "slot-a", "../../mmcblk1p2"),
        ] {
            symlink(target, root.join("dev/disk").join(dir).join(name)).unwrap();
        }
    }

    #[test]
    fn the_example_profile_parses() {
        let p = BoardProfile::parse(include_str!("../../../../deploy/agent/board.example.toml"))
            .unwrap();
        assert_eq!(p, BoardProfile::parse(PROFILE).unwrap());
    }

    #[test]
    fn the_profile_is_strict_about_names_and_keys() {
        let p = BoardProfile::parse(PROFILE).unwrap();
        assert_eq!(p.uplink().unwrap().ifname, "lan1");
        assert_eq!(p.bootctl.as_ref().unwrap().trial_deadline_s, 600);
        for bad in [
            PROFILE.replace("end0", "../end0"),
            PROFILE.replace("ifname = \"lan0\"", "ifname = \"a/b\""),
            PROFILE.replace("bridge = \"br0\"", "bridge = \"\""),
            PROFILE.replace(
                "kind = \"switch_port\"\n\n[[usb",
                "kind = \"switch_port\"\nuplink = true\n\n[[usb",
            ),
            PROFILE.replace("model = \"Example Board 1\"", "model = \"\""),
            format!("surprise = 1\n{PROFILE}"),
            PROFILE.replace("base_mac_ifname = \"end0\"\n", ""),
        ] {
            assert_ne!(bad, PROFILE);
            assert!(BoardProfile::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_board_is_the_profile_joined_with_what_the_kernel_reports() {
        let d = tempfile::tempdir().unwrap();
        tree(d.path());
        let sys = SysRoot::under(d.path());
        let p = BoardProfile::parse(PROFILE).unwrap();
        let id = identity(&p, &sys, "AA:BB").unwrap();
        assert_eq!(id.base_mac, "02:00:00:aa:bb:01");
        assert_eq!(
            id.machine_id.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(id.cert_fingerprint, "AA:BB");

        let zfs = ZfsSnapshot {
            pools: vec![concord_core::appliance::Pool {
                name: "tank".into(),
                guid: "1".into(),
                state: "ONLINE".into(),
                size: 0,
                alloc: 0,
                free: 0,
                frag: None,
                scan: None,
                vdevs: vec![concord_core::appliance::Vdev {
                    name: None,
                    by_id: Some("usb-Example_Disk_0001-0:0".into()),
                    state: "ONLINE".into(),
                    read: 0,
                    write: 0,
                    cksum: 0,
                    children: Vec::new(),
                }],
                zfs_version: None,
                upgrade_available: false,
            }],
            datasets: Vec::new(),
        };
        let b = board(
            &p,
            &BoardInputs {
                sys: &sys,
                state_mount: Path::new("/state"),
                zfs: Some(&zfs),
                bootctl_version: Some("022061b9".into()),
            },
        );
        assert_eq!(
            (b.profile.as_str(), b.model.as_str()),
            ("example-board", "Example Board 1")
        );
        assert_eq!(b.arch, pve_arch());
        assert_eq!((b.cpus, b.ram_bytes), (2, 973824 * 1024));
        assert_eq!(b.isa.unwrap().features, ["fp", "asimd", "aes"]);
        assert!(!b.kvm);
        assert_eq!(
            b.watchdog,
            Some(Watchdog {
                driver: "Example Watchdog".into(),
                timeout_s: 180
            })
        );
        let cap = b.bootctl.unwrap();
        assert_eq!((cap.version.as_str(), cap.slots.len()), ("022061b9", 2));
        // Ports: the label map is the profile's, the state the kernel's.
        assert_eq!(b.ports.len(), 2);
        let wan = &b.ports[0];
        assert_eq!(
            (wan.label.as_str(), wan.ifname.as_str(), wan.uplink),
            ("WAN", "lan1", true)
        );
        assert_eq!(
            (wan.link.as_deref(), wan.speed_mbps),
            (Some("up"), Some(1000))
        );
        assert_eq!(
            (b.ports[1].link.as_deref(), b.ports[1].speed_mbps),
            (Some("down"), None)
        );
        // Storage: the eMMC carries /state, the USB disk is a member of the pool.
        assert_eq!(
            b.storage
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            ["mmcblk1", "sda"]
        );
        let emmc = &b.storage[0];
        assert_eq!(
            (emmc.role.as_str(), emmc.transport.as_str()),
            ("system", "mmc")
        );
        assert_eq!(emmc.bytes, 15269888 * 512);
        assert_eq!(emmc.by_id.as_deref(), Some("mmc-EXAMPLE_0x1234"));
        let labels: Vec<_> = emmc
            .partitions
            .iter()
            .map(|p| (p.label.as_str(), p.mount.as_deref(), p.fs.as_deref()))
            .collect();
        assert_eq!(
            labels,
            [
                ("slot-a", None, None),
                ("state", Some("/state"), Some("ext4"))
            ]
        );
        let usb = &b.storage[1];
        assert_eq!((usb.role.as_str(), usb.transport.as_str()), ("data", "usb"));
        assert_eq!(usb.by_id.as_deref(), Some("usb-Example_Disk_0001-0:0"));
        assert_eq!(usb.pool.as_deref(), Some("tank"));
        assert_eq!(usb.smart, None);
        let u = usb.usb.as_ref().unwrap();
        assert_eq!(
            (
                u.vendor_id.as_str(),
                u.product_id.as_str(),
                u.speed_mbps,
                u.port.as_deref()
            ),
            ("152d", "0578", Some(5000), Some("1-1"))
        );

        // No bootctl build to name: the capability is not claimed. No base MAC: no identity.
        let b = board(
            &p,
            &BoardInputs {
                sys: &sys,
                state_mount: Path::new("/state"),
                zfs: None,
                bootctl_version: None,
            },
        );
        assert_eq!(b.bootctl, None);
        assert_eq!(b.storage[1].pool, None);
        std::fs::write(d.path().join("sys/class/net/end0/address"), "not a mac\n").unwrap();
        assert!(identity(&p, &sys, "AA:BB").unwrap_err().contains("end0"));
    }
}
