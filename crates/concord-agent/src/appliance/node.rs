//! The node-level PVE-mirror reads: `/version`, `/nodes`, `/nodes/{node}/status`, `.../storage`
//! and `.../network`, in PVE's shapes (the captured answers under
//! `crates/concord-pve/tests/fixtures`), filled from `/proc`, `/sys` and the pool snapshot.

use std::path::Path;
use std::sync::Mutex;

use concord_core::appliance::API_VERSION;
use serde_json::{json, Value};

use super::board::BoardProfile;
use super::sys::{statvfs, SysRoot};
use super::zfs::ZfsSnapshot;
use crate::hostfacts::{meminfo_bytes, parse_cpuinfo, parse_uptime};

/// `pveversion` of the node status. Deliberately not a PVE version, so a PVE version gate
/// refuses it; the field is opaque for appliances.
pub fn pveversion() -> String {
    format!("concord-appliance/{}", concord_core::VERSION)
}

/// The commit this binary was built from (build.rs), or empty when the build had no git checkout.
const REPOID: &str = env!("CONCORD_REPOID");

pub fn version() -> Value {
    json!({
        "version": concord_core::VERSION,
        "release": "appliance",
        "repoid": REPOID,
        "api": API_VERSION,
        "role": "appliance",
    })
}

pub fn uptime(sys: &SysRoot) -> Option<u64> {
    sys.proc("uptime")
        .and_then(|t| parse_uptime(&t))
        .map(|u| u as u64)
}

pub fn nodes(node: &str, sys: &SysRoot, fingerprint: &str) -> Value {
    let mut n = json!({"node": node, "status": "online", "ssl_fingerprint": fingerprint});
    if let Some(u) = uptime(sys) {
        n["uptime"] = json!(u);
    }
    json!([n])
}

/// The first line of `/proc/stat` (proc_stat(5)): the busy and total jiffies of all CPUs. Idle
/// and iowait are the time not busy.
fn cpu_jiffies(stat: &str) -> Option<(u64, u64)> {
    line_jiffies(stat.lines().find(|l| l.starts_with("cpu "))?)
}

/// The busy and total jiffies of one `cpu`/`cpuN` line of `/proc/stat`.
pub(super) fn line_jiffies(l: &str) -> Option<(u64, u64)> {
    let f: Vec<u64> = l
        .split_whitespace()
        .skip(1)
        .map(|v| v.parse().ok())
        .collect::<Option<_>>()?;
    if f.len() < 5 {
        return None;
    }
    // guest and guest_nice (fields 9 and 10) are already inside user and nice.
    let total: u64 = f.iter().take(8).sum();
    Some((total.saturating_sub(f[3] + f[4]), total))
}

/// The node's CPU use between two reads of `/proc/stat`; 0 for the first.
#[derive(Default)]
pub struct CpuUse(Mutex<Option<(u64, u64, f64)>>);

impl CpuUse {
    pub fn sample(&self, stat: &str) -> f64 {
        let Some((busy, total)) = cpu_jiffies(stat) else {
            return 0.0;
        };
        let mut last = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cpu = match *last {
            // Two reads within the same tick: keep the last figure rather than divide by zero.
            Some((_, t, c)) if total <= t => return c,
            Some((b, t, _)) => (busy.saturating_sub(b) as f64 / (total - t) as f64).clamp(0.0, 1.0),
            None => 0.0,
        };
        *last = Some((busy, total, cpu));
        cpu
    }
}

pub fn uname() -> (String, String, String, String) {
    // SAFETY: uname fills the zeroed struct it is given with NUL-terminated strings.
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut u) } != 0 {
        return Default::default();
    }
    // c_char is i8 on x86_64 and u8 on aarch64: `to_ne_bytes` reads the byte on both, where a
    // plain `as u8` is a no-op cast clippy refuses on arm64.
    let s = |f: &[libc::c_char]| {
        let b: Vec<u8> = f
            .iter()
            .take_while(|c| **c != 0)
            .map(|c| c.to_ne_bytes()[0])
            .collect();
        String::from_utf8_lossy(&b).into_owned()
    };
    (s(&u.sysname), s(&u.release), s(&u.version), s(&u.machine))
}

/// The board's own name: what `{node}` in a path must equal.
pub fn hostname() -> String {
    // SAFETY: as in `uname`.
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut u) } != 0 {
        return String::new();
    }
    let b: Vec<u8> = u
        .nodename
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| c.to_ne_bytes()[0])
        .collect();
    String::from_utf8_lossy(&b).into_owned()
}

/// `GET /nodes/{node}/status`, PVE's shape less `boot-info` and `ksm`.
pub fn status(sys: &SysRoot, profile: &BoardProfile, cpu: &CpuUse, rootfs: &Path) -> Value {
    let meminfo = sys.proc("meminfo").unwrap_or_default();
    let mem = |k: &str| meminfo_bytes(&meminfo, k).unwrap_or(0);
    let (total, free, avail) = (mem("MemTotal"), mem("MemFree"), mem("MemAvailable"));
    let (stotal, sfree) = (mem("SwapTotal"), mem("SwapFree"));
    let facts = parse_cpuinfo(&sys.proc("cpuinfo").unwrap_or_default());
    let (sysname, release, version, machine) = uname();
    let mut v = json!({
        "cpu": cpu.sample(&sys.proc("stat").unwrap_or_default()),
        "cpuinfo": {
            "cores": facts.threads,
            "cpus": facts.threads,
            "model": facts.model.or_else(|| profile.soc.clone()).unwrap_or_else(|| "unknown".into()),
            "sockets": 1,
        },
        "current-kernel": {"machine": machine, "release": release, "sysname": sysname, "version": version},
        "memory": {"total": total, "used": total.saturating_sub(avail), "free": free, "available": avail},
        "swap": {"total": stotal, "used": stotal.saturating_sub(sfree), "free": sfree},
        "pveversion": pveversion(),
    });
    if let Some(l) = sys.proc("loadavg") {
        let avg: Vec<&str> = l.split_whitespace().take(3).collect();
        if avg.len() == 3 {
            v["loadavg"] = json!(avg);
        }
    }
    if let Some(u) = uptime(sys) {
        v["uptime"] = json!(u);
    }
    if let Ok(fs) = statvfs(rootfs) {
        v["rootfs"] = json!({
            "total": fs.total,
            "used": fs.total.saturating_sub(fs.free),
            "free": fs.free,
            "avail": fs.avail,
        });
    }
    v
}

/// `GET /nodes/{node}/storage`: one `zfspool` entry per imported pool that has a
/// `<pool>/concord` dataset, sized by that dataset. `/state` is never offered for guest data.
pub fn storage(zfs: &ZfsSnapshot) -> Value {
    let items: Vec<Value> = zfs
        .pools
        .iter()
        .filter_map(|p| {
            let d = zfs.dataset(&format!("{}/concord", p.name))?;
            let total = d.used.saturating_add(d.avail);
            Some(json!({
                "storage": p.name,
                "type": "zfspool",
                "content": "rootdir",
                "active": 1,
                "enabled": 1,
                "shared": 0,
                "avail": d.avail,
                "total": total,
                "used": d.used,
                "used_fraction": if total == 0 { 0.0 } else { d.used as f64 / total as f64 },
            }))
        })
        .collect();
    Value::Array(items)
}

/// `GET /nodes/{node}/network`: the guest bridge over its uplink port, and the ports.
pub fn network(profile: &BoardProfile, sys: &SysRoot) -> Value {
    let up = |ifname: &str| {
        let state = sys.sys_line(&format!("class/net/{ifname}/operstate"));
        u8::from(state.as_deref() == Some("up"))
    };
    let exists = |ifname: &str| sys.sys.join("class/net").join(ifname).exists();
    let mut items = Vec::new();
    if let Some(br) = profile.bridge.as_deref().filter(|b| exists(b)) {
        let mut b = json!({"iface": br, "type": "bridge", "active": up(br), "autostart": 1});
        if let Some(p) = profile.uplink() {
            b["bridge_ports"] = json!(p.ifname);
        }
        items.push(b);
    }
    for p in profile.ports.iter().filter(|p| exists(&p.ifname)) {
        items.push(
            json!({"iface": p.ifname, "type": "eth", "active": up(&p.ifname), "comments": p.label}),
        );
    }
    Value::Array(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appliance::board::tests::{tree, PROFILE};
    use crate::appliance::zfs::Dataset;

    #[test]
    fn node_reads_decode_with_the_controllers_own_types() {
        let d = tempfile::tempdir().unwrap();
        tree(d.path());
        std::fs::write(d.path().join("proc/uptime"), "3600.25 100.00\n").unwrap();
        std::fs::write(d.path().join("proc/loadavg"), "0.10 0.20 0.30 1/100 4242\n").unwrap();
        std::fs::write(
            d.path().join("proc/stat"),
            "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 1 1 1 1 1 1 1 1 1\n",
        )
        .unwrap();
        let sys = SysRoot::under(d.path());
        let profile = BoardProfile::parse(PROFILE).unwrap();
        let cpu = CpuUse::default();

        let s = status(&sys, &profile, &cpu, d.path());
        let n: concord_pve::NodeStatusInfo = serde_json::from_value(s.clone()).unwrap();
        assert_eq!(n.cpu, 0.0);
        assert_eq!(
            n.pveversion,
            format!("concord-appliance/{}", concord_core::VERSION)
        );
        assert_eq!(n.memory.total, 973824 * 1024);
        assert_eq!(n.memory.used, (973824 - 800000) * 1024);
        assert_eq!(n.memory.available, Some(800000 * 1024));
        assert_eq!(n.swap.as_ref().unwrap().used, 0);
        assert_eq!(n.uptime, Some(3600));
        assert_eq!(n.loadavg.unwrap(), ["0.10", "0.20", "0.30"]);
        let ci = n.cpuinfo.unwrap();
        assert_eq!((ci.cpus, ci.model.as_str()), (2, "Example SoC"));
        assert!(n.rootfs.unwrap().total > 0);
        assert!(n.boot_info.is_none() && n.ksm.is_none());
        assert!(s.get("boot-info").is_none() && s.get("ksm").is_none());
        // 100 more jiffies, 50 of them idle: half busy.
        std::fs::write(
            d.path().join("proc/stat"),
            "cpu  130 0 120 740 110 0 0 0 0 0\n",
        )
        .unwrap();
        assert_eq!(status(&sys, &profile, &cpu, d.path())["cpu"], json!(0.5));
        // Read again with no tick between: the same figure, not a division by zero.
        assert_eq!(status(&sys, &profile, &cpu, d.path())["cpu"], json!(0.5));

        let v: concord_pve::VersionInfo = serde_json::from_value(version()).unwrap();
        assert_eq!(
            (v.version.as_str(), v.release.as_str()),
            (concord_core::VERSION, "appliance")
        );
        assert_eq!(version()["api"], json!(1));
        // The stamp is the build's commit; empty only where git could not name one.
        let head = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        match head {
            Some(h) => assert_eq!(v.repoid, h[..12], "repoid is the build's commit"),
            None => assert!(v.repoid.is_empty() || v.repoid.len() == 12, "{}", v.repoid),
        }
        let ns: Vec<concord_pve::NodeInfo> =
            serde_json::from_value(nodes("board1", &sys, "AA:BB")).unwrap();
        assert_eq!(ns.len(), 1);
        assert_eq!((ns[0].node.as_str(), ns[0].uptime), ("board1", Some(3600)));
        assert_eq!(ns[0].status, concord_pve::NodeStatus::Online);
        assert_eq!(ns[0].ssl_fingerprint.as_deref(), Some("AA:BB"));

        let net: Vec<concord_pve::NetworkIface> =
            serde_json::from_value(network(&profile, &sys)).unwrap();
        let got: Vec<_> = net
            .iter()
            .map(|i| {
                (
                    i.iface.as_str(),
                    i.kind.as_str(),
                    i.active,
                    i.bridge_ports.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("br0", "bridge", Some(true), Some("lan1")),
                ("lan1", "eth", Some(true), None),
                ("lan0", "eth", Some(false), None),
            ]
        );
    }

    #[test]
    fn only_a_pool_with_a_concord_parent_is_a_storage() {
        use concord_core::appliance::Pool;
        let pool = |name: &str| Pool {
            name: name.into(),
            guid: "1".into(),
            state: "ONLINE".into(),
            size: 0,
            alloc: 0,
            free: 0,
            frag: None,
            scan: None,
            vdevs: Vec::new(),
            zfs_version: None,
            upgrade_available: false,
        };
        let ds = |name: &str, used, avail| Dataset {
            name: name.into(),
            used,
            avail,
        };
        let z = ZfsSnapshot {
            pools: vec![pool("tank"), pool("scratch")],
            datasets: vec![
                ds("tank", 500, 500),
                ds("tank/concord", 250, 750),
                ds("scratch", 1, 9),
                ds("scratch/concordx", 1, 9),
            ],
        };
        let s: Vec<concord_pve::StorageInfo> = serde_json::from_value(storage(&z)).unwrap();
        assert_eq!(s.len(), 1);
        let t = &s[0];
        assert_eq!(
            (t.storage.as_str(), t.kind.as_str(), t.content.as_str()),
            ("tank", "zfspool", "rootdir")
        );
        assert_eq!(
            (t.active, t.enabled, t.shared),
            (Some(true), Some(true), Some(false))
        );
        assert_eq!(
            (t.used, t.avail, t.total, t.used_fraction),
            (Some(250), Some(750), Some(1000), Some(0.25))
        );
        assert_eq!(storage(&ZfsSnapshot::default()), json!([]));
    }
}
