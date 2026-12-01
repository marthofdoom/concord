//! The board's guests, read side: definitions in pct format under `<state_dir>/guests`, and what
//! a running container's cgroup says about it. The answers have PVE's shapes and PVE's
//! arithmetic, so the inventory and the sampler read an appliance guest like any other:
//!
//! - running or not: the LXC command socket `@<lxcpath>/<vmid>/command` in `/proc/net/unix`,
//!   the test `PVE::LXC::list_active_containers` uses (LXC.pm:83-105);
//! - the init pid: `lxc-info -n <vmid> -p`, read as `PID:\s+(\d+)` (`find_lxc_pid`, LXC.pm:447-460);
//! - `maxmem`, `maxswap`, `cpus`, `name`, `maxdisk` of a stopped guest, `uptime`, `cpu`
//!   (`vmstatus`, LXC.pm:261-412);
//! - `mem` = `memory.current` − `file` of `memory.stat`, `swap` = `memory.swap.current`
//!   (PVE/CGroup.pm:347-354); `diskread`/`diskwrite` = the sums of `rbytes`/`wbytes` in `io.stat`
//!   (CGroup.pm:262-272); CPU time = `user_usec` + `system_usec` of `cpu.stat` (CGroup.pm:316-317);
//! - the six pressure fields: `avg10` of `{cpu,memory,io}.pressure`, sent as the text the kernel
//!   printed (`vmstatus`, LXC.pm:361-367; `parse_pressure`, ProcFSTools.pm:208-224);
//! - `netin`/`netout`: the host interfaces named `veth<vmid>i<n>` in `/proc/net/dev`, receive
//!   and transmit swapped, as PVE does (LXC.pm:399-409).
//!
//! \[verify on the board\] two things PVE cannot vouch for, because plain LXC is not PVE's LXC:
//! the payload cgroup is taken to be `<cgroup_root>/lxc.payload.<vmid>` (the name the appliance design gives it), and
//! the host side of a guest's veth is taken to be named PVE's way. Where either does not hold,
//! the statistics read as absent or zero; the guest's state does not depend on them.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use concord_core::appliance::{GuestEntry, HardwareItem};
use concord_core::Vmid;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::sys::{mount_of, read_capped, Mount, SysRoot};
use super::zfs::{leaf_ids, ZfsSnapshot};
use super::{TOOL_OUTPUT_MAX, TOOL_TIMEOUT};
use crate::runner::CommandRunner;

/// Guests one board is asked about at most. A board with 1 GiB of RAM holds a handful; the
/// bound keeps a directory of junk from becoming a response.
pub const MAX_GUESTS: usize = 128;

/// The vmids PVE allows (`pve-vmid`: 100 to 999999999).
pub fn vmid_ok(v: u32) -> bool {
    (100..=999_999_999).contains(&v)
}

/// What a running guest's cgroup and interfaces say, already in PVE's terms. A figure that
/// cannot be read is `None` (or zero for the counters PVE also zeroes).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GuestStats {
    pub mem: Option<u64>,
    pub swap: Option<u64>,
    /// CPU time used since the guest started, in microseconds.
    pub cpu_usec: Option<u64>,
    pub diskread: u64,
    pub diskwrite: u64,
    pub netin: u64,
    pub netout: u64,
    pub uptime: Option<u64>,
    /// `avg10` as the kernel printed it; `None` when the kernel has no PSI.
    pub pressure: Option<GuestPressure>,
}

/// Each field is a decimal number as text. The controller's decoder parses them, so none may
/// be empty: the default is the kernel's zero, `0.00`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestPressure {
    pub cpu_some: String,
    pub cpu_full: String,
    pub memory_some: String,
    pub memory_full: String,
    pub io_some: String,
    pub io_full: String,
}

impl Default for GuestPressure {
    fn default() -> Self {
        let z = || "0.00".to_string();
        GuestPressure {
            cpu_some: z(),
            cpu_full: z(),
            memory_some: z(),
            memory_full: z(),
            io_some: z(),
            io_full: z(),
        }
    }
}

pub trait GuestBackend: Send + Sync {
    /// Every guest defined on the board with its config text, by vmid, at most [`MAX_GUESTS`].
    fn configs(&self) -> Result<Vec<(u32, String)>, String>;
    /// One guest's config text; `None` when the board has no such guest.
    fn config(&self, vmid: u32) -> Result<Option<String>, String>;
    /// The running guests, each with its init pid when that could be read.
    fn running(&self) -> Result<BTreeMap<u32, Option<u32>>, String>;
    fn stats(&self, vmid: u32, pid: Option<u32>) -> GuestStats;
}

// ---------------------------------------------------------------------------------------------
// The definition file
// ---------------------------------------------------------------------------------------------

/// The settings of a pct-format config that are in force: the lines before the first `[section]`
/// (snapshots and pending changes follow one). A later line for the same key replaces an earlier.
pub fn parse_conf(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.starts_with('[') {
            break;
        }
        if line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if k.is_empty() {
            continue;
        }
        match out.iter_mut().find(|(have, _)| have == k) {
            // Raw lxc keys repeat by design (two `lxc.mount.entry` lines are two mounts).
            Some(e) if !k.starts_with("lxc.") => e.1 = v.to_string(),
            _ => out.push((k.to_string(), v.to_string())),
        }
    }
    out
}

fn get<'a>(conf: &'a [(String, String)], key: &str) -> Option<&'a str> {
    conf.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// `netN`, `mpN`, `devN` with the index PVE allows: no sign, no leading zero.
fn indexed(key: &str, prefix: &str, max: u32) -> bool {
    key.strip_prefix(prefix).is_some_and(|n| {
        !n.is_empty()
            && n.len() <= 3
            && n.bytes().all(|b| b.is_ascii_digit())
            && (n.len() == 1 || !n.starts_with('0'))
            && n.parse::<u32>().is_ok_and(|i| i <= max)
    })
}

/// The PVE LXC keys the config route serves (APPLIANCE-API.md). Placement reads this config
/// through an allowlist, where an unknown key makes the guest's profile unknown, so a key that is
/// not PVE's is never served.
fn served_key(key: &str) -> bool {
    matches!(
        key,
        "arch"
            | "hostname"
            | "ostype"
            | "unprivileged"
            | "cores"
            | "cpulimit"
            | "memory"
            | "swap"
            | "onboot"
            | "startup"
            | "tags"
            | "features"
            | "protection"
            | "lock"
            | "rootfs"
    ) || indexed(key, "net", 31)
        || indexed(key, "mp", 255)
        || indexed(key, "dev", 255)
}

/// Keys PVE sends as JSON numbers (the captured `/config` answers: `"cores": 2`, `"onboot": 1`).
const INT_KEYS: [&str; 6] = [
    "cores",
    "memory",
    "swap",
    "onboot",
    "unprivileged",
    "protection",
];

/// `GET /nodes/{node}/lxc/{vmid}/config`: PVE keys only, raw `lxc.*` lines as PVE's `lxc` list of
/// pairs, and `digest`. The digest is the SHA-256 of the file: opaque, and it changes whenever
/// the file does.
pub fn config_json(text: &str) -> Value {
    let mut m = Map::new();
    let mut raw = Vec::new();
    for (k, v) in parse_conf(text) {
        if k.starts_with("lxc.") {
            raw.push(json!([k, v]));
        } else if served_key(&k) {
            let val = match v.parse::<u64>() {
                Ok(n) if INT_KEYS.contains(&k.as_str()) => json!(n),
                _ => json!(v),
            };
            m.insert(k, val);
        } else {
            // At debug: the config is read at every poll, and one stray key must not fill the
            // board's small volatile journal.
            tracing::debug!(key = %k, "guest config key is not a PVE LXC key the API serves; left out");
        }
    }
    if !raw.is_empty() {
        m.insert("lxc".into(), Value::Array(raw));
    }
    let digest: String = Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    m.insert("digest".into(), json!(digest));
    Value::Object(m)
}

/// The first bare value of an `mpN`/`rootfs`/`devN` line, or its `volume=`/`path=` spelled out.
fn first_value<'a>(value: &'a str, named: &str) -> Option<&'a str> {
    let mut found = None;
    for part in value.split(',') {
        match part.split_once('=') {
            Some((k, v)) if k == named => return Some(v),
            Some(_) => {}
            None if found.is_none() => found = Some(part),
            None => {}
        }
    }
    found
}

/// `size=8G` of a rootfs line, in bytes. PVE's disk sizes are a number and an optional binary
/// unit (`K`, `M`, `G`, `T`).
fn rootfs_size(value: &str) -> Option<u64> {
    let s = value.split(',').find_map(|p| p.strip_prefix("size="))?;
    let (num, shift) = match s.as_bytes().last()? {
        b'K' => (&s[..s.len() - 1], 10),
        b'M' => (&s[..s.len() - 1], 20),
        b'G' => (&s[..s.len() - 1], 30),
        b'T' => (&s[..s.len() - 1], 40),
        _ => (s, 0),
    };
    num.parse::<u64>().ok()?.checked_shl(shift)
}

/// The dataset behind a `rootfs: <storage>:<volume>` line: `<pool>/concord/<volume>`, the pool
/// being the storage of that name.
fn rootfs_dataset(value: &str) -> Option<(String, String)> {
    let vol = first_value(value, "volume")?;
    let (storage, name) = vol.split_once(':')?;
    if storage.is_empty() || name.is_empty() || name.contains('/') || storage.contains('/') {
        return None;
    }
    Some((storage.to_string(), format!("{storage}/concord/{name}")))
}

// ---------------------------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------------------------

/// The CPU fraction needs two readings; this keeps the last one per guest, as PVE's
/// `$last_proc_vmid_stat` does. Bounded by the guests that exist: `retain` drops the rest.
#[derive(Default)]
pub struct CpuRates(Mutex<BTreeMap<u32, (Instant, u64, f64)>>);

impl CpuRates {
    /// The fraction of `cpus` used since the last reading at least a second old; the previous
    /// figure until then, 0 for the first reading.
    pub fn rate(&self, vmid: u32, used_usec: u64, cpus: f64, now: Instant) -> f64 {
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((at, used, last)) = m.get(&vmid).copied() else {
            // Reads of single guests never prune (`retain` runs on the list route), so the
            // table is also bounded here: past the bound every rate simply starts again.
            if m.len() >= MAX_GUESTS * 4 {
                m.clear();
            }
            m.insert(vmid, (now, used_usec, 0.0));
            return 0.0;
        };
        let wall = now.saturating_duration_since(at).as_secs_f64();
        if wall <= 1.0 || cpus <= 0.0 {
            return last;
        }
        // A counter that went down is a new container under the same vmid.
        let delta = used_usec.saturating_sub(used) as f64 / 1e6;
        let cpu = delta / (wall * cpus);
        m.insert(vmid, (now, used_usec, cpu));
        cpu
    }

    pub fn retain(&self, keep: impl Fn(u32) -> bool) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|v, _| keep(*v));
    }

    pub fn forget(&self, vmid: u32) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&vmid);
    }
}

/// What the status of one guest is built from.
pub struct StatusInput<'a> {
    pub vmid: u32,
    pub conf: &'a str,
    /// `Some` when the guest is running; the inner value is its init pid when known.
    pub running: Option<Option<u32>>,
    pub stats: &'a GuestStats,
    pub host_cpus: u32,
    pub zfs: Option<&'a ZfsSnapshot>,
}

/// One guest in PVE's `vmstatus` shape: an item of `GET /nodes/{node}/lxc`, and the answer of
/// `.../status/current` (which on PVE adds only `ha`, never present here).
pub fn status_json(i: &StatusInput<'_>, rates: &CpuRates, now: Instant) -> Value {
    let conf = parse_conf(i.conf);
    let num = |k: &str| get(&conf, k).and_then(|v| v.parse::<f64>().ok());
    let mut m = Map::new();
    m.insert("vmid".into(), json!(i.vmid));
    m.insert("type".into(), json!("lxc"));
    m.insert("template".into(), json!(0));
    let name: String = get(&conf, "hostname")
        .filter(|h| !h.is_empty())
        .map_or_else(|| format!("CT{}", i.vmid), str::to_string)
        .split_whitespace()
        .collect();
    m.insert("name".into(), json!(name));
    if let Some(t) = get(&conf, "tags") {
        m.insert("tags".into(), json!(t));
    }
    if let Some(l) = get(&conf, "lock").filter(|l| !l.is_empty()) {
        m.insert("lock".into(), json!(l));
    }
    let cpus = num("cores")
        .filter(|c| *c > 0.0)
        .or_else(|| num("cpulimit").filter(|c| *c > 0.0))
        .unwrap_or(f64::from(i.host_cpus.max(1)));
    m.insert("cpus".into(), json!(cpus));
    let mib = |v: f64| (v * 1048576.0) as u64;
    m.insert(
        "maxmem".into(),
        json!(mib(num("memory").filter(|v| *v > 0.0).unwrap_or(512.0))),
    );
    m.insert("maxswap".into(), json!(mib(num("swap").unwrap_or(0.0))));
    let rootfs = get(&conf, "rootfs");
    let configured_disk = rootfs.and_then(rootfs_size).unwrap_or(4 << 30);

    let s = i.stats;
    let Some(pid) = i.running else {
        rates.forget(i.vmid);
        m.insert("status".into(), json!("stopped"));
        for k in [
            "cpu",
            "mem",
            "swap",
            "disk",
            "diskread",
            "diskwrite",
            "netin",
            "netout",
            "uptime",
        ] {
            m.insert(k.into(), json!(0));
        }
        m.insert("maxdisk".into(), json!(configured_disk));
        return Value::Object(m);
    };
    m.insert("status".into(), json!("running"));
    if let Some(pid) = pid {
        m.insert("pid".into(), json!(pid));
    }
    let cpu = s.cpu_usec.map_or(0.0, |u| rates.rate(i.vmid, u, cpus, now));
    m.insert("cpu".into(), json!(cpu));
    m.insert("mem".into(), json!(s.mem.unwrap_or(0)));
    m.insert("swap".into(), json!(s.swap.unwrap_or(0)));
    let ds = rootfs
        .and_then(rootfs_dataset)
        .and_then(|(_, name)| i.zfs?.dataset(&name));
    match ds {
        Some(d) => {
            m.insert("disk".into(), json!(d.used));
            m.insert("maxdisk".into(), json!(d.used.saturating_add(d.avail)));
        }
        None => {
            m.insert("disk".into(), json!(0));
            m.insert("maxdisk".into(), json!(configured_disk));
        }
    }
    m.insert("diskread".into(), json!(s.diskread));
    m.insert("diskwrite".into(), json!(s.diskwrite));
    m.insert("netin".into(), json!(s.netin));
    m.insert("netout".into(), json!(s.netout));
    m.insert("uptime".into(), json!(s.uptime.unwrap_or(0)));
    if let Some(p) = &s.pressure {
        for (k, v) in [
            ("pressurecpusome", &p.cpu_some),
            ("pressurecpufull", &p.cpu_full),
            ("pressurememorysome", &p.memory_some),
            ("pressurememoryfull", &p.memory_full),
            ("pressureiosome", &p.io_some),
            ("pressureiofull", &p.io_full),
        ] {
            m.insert(k.into(), json!(v));
        }
    }
    Value::Object(m)
}

/// The configured memory limit of a guest in bytes, as `maxmem` gives it.
pub fn maxmem_bytes(conf: &str) -> u64 {
    let c = parse_conf(conf);
    get(&c, "memory")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(512)
        .saturating_mul(1 << 20)
}

// ---------------------------------------------------------------------------------------------
// The node card's guest entry
// ---------------------------------------------------------------------------------------------

/// What ties one guest to this board: its rootfs dataset, every bind (`mpN` with a host path)
/// and every passed-through device (`devN`). A bind is a `zfs_dataset` when the mount it is on
/// is ZFS, named by pool and dataset with the pool's disks; otherwise a `path`.
pub fn guest_entry(
    vmid: u32,
    conf: &str,
    board_arch: &str,
    mounts: &[Mount],
    zfs: Option<&ZfsSnapshot>,
) -> GuestEntry {
    let c = parse_conf(conf);
    let disks = |pool: &str| {
        zfs.and_then(|z| z.pools.iter().find(|p| p.name == pool))
            .map(|p| leaf_ids(&p.vdevs))
            .unwrap_or_default()
    };
    let dataset_item = |key: &str, dataset: &str| {
        let pool = dataset.split('/').next().unwrap_or(dataset).to_string();
        HardwareItem {
            key: key.to_string(),
            kind: "zfs_dataset".into(),
            devices: disks(&pool),
            pool: Some(pool),
            dataset: Some(dataset.to_string()),
        }
    };
    let mut hardware = Vec::new();
    for (k, v) in &c {
        if k == "rootfs" {
            if let Some((_, ds)) = rootfs_dataset(v) {
                hardware.push(dataset_item(k, &ds));
            }
        } else if indexed(k, "mp", 255) {
            let Some(src) = first_value(v, "volume").filter(|s| s.starts_with('/')) else {
                continue;
            };
            let src = concord_core::agent::bind_source(src);
            match mount_of(mounts, src).filter(|m| m.fstype == "zfs") {
                Some(m) => hardware.push(dataset_item(k, &m.source)),
                None => hardware.push(HardwareItem {
                    key: k.clone(),
                    kind: "path".into(),
                    pool: None,
                    dataset: None,
                    devices: Vec::new(),
                }),
            }
        } else if indexed(k, "dev", 255) {
            hardware.push(HardwareItem {
                key: k.clone(),
                kind: "device".into(),
                pool: None,
                dataset: None,
                devices: Vec::new(),
            });
        }
    }
    GuestEntry {
        vmid: Vmid(vmid),
        arch: get(&c, "arch").unwrap_or(board_arch).to_string(),
        // Which guests are critical is the controller's record (dependents live there); the
        // board has no source for a hint yet.
        critical_hint: false,
        hardware,
    }
}

// ---------------------------------------------------------------------------------------------
// The real backend
// ---------------------------------------------------------------------------------------------

/// The vmids with an LXC command socket under `lxc_path`, from `/proc/net/unix`. The path is the
/// last field of a line; an abstract socket's starts with `@`.
pub fn active_containers(proc_net_unix: &str, lxc_path: &str) -> Vec<u32> {
    let prefix = format!("@{}/", lxc_path.trim_end_matches('/'));
    let mut out: Vec<u32> = proc_net_unix
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() != 8 {
                return None;
            }
            let v = f[7].strip_prefix(&prefix)?.strip_suffix("/command")?;
            canonical_vmid(v)
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// A vmid as it is written: digits, no leading zero, in PVE's range.
pub fn canonical_vmid(s: &str) -> Option<u32> {
    if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|v| vmid_ok(*v))
}

/// `PID:\s+(\d+)` of `lxc-info -p`.
pub fn parse_lxc_pid(text: &str) -> Option<u32> {
    text.lines().find_map(|l| {
        let rest = l.strip_prefix("PID:")?;
        if !rest.starts_with(char::is_whitespace) {
            return None;
        }
        let n = rest.trim_start();
        (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then(|| n.parse().ok())?
    })
}

/// A value of a flat keyed cgroup file (`memory.stat`, `cpu.stat`): `key value` per line.
fn flat_key(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(' ')?;
        (k == key).then(|| v.trim().parse().ok())?
    })
}

/// The sum over devices of one key of a nested keyed file (`io.stat`: `8:0 rbytes=1 wbytes=2 ...`).
fn nested_sum(text: &str, key: &str) -> u64 {
    text.lines()
        .flat_map(|l| l.split_whitespace().skip(1))
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| *k == key)
        .filter_map(|(_, v)| v.parse::<u64>().ok())
        .fold(0, u64::saturating_add)
}

/// `avg10` of the `some` and `full` lines of a pressure file, as text. The kernel prints two
/// decimals; an older one gives cpu no `full` line, which PVE then leaves undefined and this
/// sends as `0.00`.
fn avg10(text: &str, which: &str) -> Option<String> {
    let line = text.lines().find(|l| l.split(' ').next() == Some(which))?;
    let v = line.split(' ').find_map(|kv| kv.strip_prefix("avg10="))?;
    let ok = v.split_once('.').is_some_and(|(a, b)| {
        !a.is_empty()
            && !b.is_empty()
            && a.bytes().all(|c| c.is_ascii_digit())
            && b.bytes().all(|c| c.is_ascii_digit())
    });
    ok.then(|| v.to_string())
}

/// Receive and transmit bytes of every `veth<vmid>i<n>` in `/proc/net/dev` (fields 1 and 9 after
/// the name), summed.
fn veth_bytes(proc_net_dev: &str, vmid: u32) -> (u64, u64) {
    let prefix = format!("veth{vmid}i");
    let (mut rx, mut tx) = (0u64, 0u64);
    for l in proc_net_dev.lines() {
        let Some((name, rest)) = l.split_once(':') else {
            continue;
        };
        let Some(n) = name.trim().strip_prefix(&prefix) else {
            continue;
        };
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() >= 9 {
            rx = rx.saturating_add(f[0].parse().unwrap_or(0));
            tx = tx.saturating_add(f[8].parse().unwrap_or(0));
        }
    }
    (rx, tx)
}

/// Seconds since `pid` started: field 22 of `/proc/<pid>/stat` (clock ticks after boot) against
/// `/proc/uptime`. The command name (field 2) may hold spaces and parentheses, so the fields
/// are counted from its last `)`.
fn uptime_of(stat: &str, uptime_secs: f64, clk_tck: u64) -> Option<u64> {
    let after = &stat[stat.rfind(')')? + 1..];
    let start: u64 = after.split_whitespace().nth(19)?.parse().ok()?;
    let started = start as f64 / clk_tck.max(1) as f64;
    Some((uptime_secs - started).max(0.0) as u64)
}

pub struct LxcBackend {
    pub runner: Arc<dyn CommandRunner>,
    /// `<state_dir>/guests`.
    pub guests_dir: PathBuf,
    pub lxc_path: PathBuf,
    pub cgroup_root: PathBuf,
    pub lxc_info: PathBuf,
    pub sys: SysRoot,
    pub clk_tck: u64,
}

pub fn clk_tck() -> u64 {
    // SAFETY: sysconf takes an integer constant and has no side effects.
    let n = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    u64::try_from(n).ok().filter(|n| *n > 0).unwrap_or(100)
}

impl GuestBackend for LxcBackend {
    fn configs(&self) -> Result<Vec<(u32, String)>, String> {
        let rd = match std::fs::read_dir(&self.guests_dir) {
            Ok(rd) => rd,
            // No guest was ever defined here.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("{}: {e}", self.guests_dir.display())),
        };
        let mut ids: Vec<u32> = rd
            .filter_map(Result::ok)
            .filter_map(|e| {
                let n = e.file_name();
                canonical_vmid(n.to_str()?.strip_suffix(".conf")?)
            })
            .collect();
        ids.sort_unstable();
        if ids.len() > MAX_GUESTS {
            tracing::warn!(found = ids.len(), "more guest definitions than the API serves; the lowest {MAX_GUESTS} vmids are served");
            ids.truncate(MAX_GUESTS);
        }
        let mut out = Vec::with_capacity(ids.len());
        for v in ids {
            // A file removed between the listing and the read is a guest that is gone.
            if let Some(text) = self.config(v)? {
                out.push((v, text));
            }
        }
        Ok(out)
    }

    fn config(&self, vmid: u32) -> Result<Option<String>, String> {
        if !vmid_ok(vmid) {
            return Ok(None);
        }
        let p = self.guests_dir.join(format!("{vmid}.conf"));
        match read_capped(&p) {
            Ok(t) => Ok(Some(t)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }

    fn running(&self) -> Result<BTreeMap<u32, Option<u32>>, String> {
        let text = read_capped(&self.sys.proc.join("net/unix"))
            .map_err(|e| format!("/proc/net/unix: {e}"))?;
        let lxc_path = self.lxc_path.to_string_lossy();
        let mut out = BTreeMap::new();
        for vmid in active_containers(&text, &lxc_path)
            .into_iter()
            .take(MAX_GUESTS)
        {
            let pid = self
                .runner
                .run(
                    &self.lxc_info,
                    &["-P", &lxc_path, "-n", &vmid.to_string(), "-p"],
                    TOOL_TIMEOUT,
                    TOOL_OUTPUT_MAX,
                )
                .ok()
                .and_then(|o| parse_lxc_pid(&o.stdout));
            out.insert(vmid, pid);
        }
        Ok(out)
    }

    fn stats(&self, vmid: u32, pid: Option<u32>) -> GuestStats {
        let cg = self.cgroup_root.join(format!("lxc.payload.{vmid}"));
        let file = |n: &str| read_capped(&cg.join(n)).ok();
        let one = |n: &str| file(n).and_then(|t| t.trim().parse::<u64>().ok());
        let mem = one("memory.current").map(|cur| {
            let cache = file("memory.stat")
                .and_then(|t| flat_key(&t, "file"))
                .unwrap_or(0);
            cur.saturating_sub(cache)
        });
        let cpu_usec = file("cpu.stat").and_then(|t| {
            Some(flat_key(&t, "user_usec")?.saturating_add(flat_key(&t, "system_usec")?))
        });
        let io = file("io.stat").unwrap_or_default();
        let psi = |res: &str, which: &str| {
            file(&format!("{res}.pressure")).and_then(|t| avg10(&t, which))
        };
        // PSI is on or off for the whole kernel: memory's `some` line stands for all of it.
        let pressure = psi("memory", "some").map(|memory_some| {
            let zero = GuestPressure::default();
            GuestPressure {
                cpu_some: psi("cpu", "some").unwrap_or(zero.cpu_some),
                cpu_full: psi("cpu", "full").unwrap_or(zero.cpu_full),
                memory_some,
                memory_full: psi("memory", "full").unwrap_or(zero.memory_full),
                io_some: psi("io", "some").unwrap_or(zero.io_some),
                io_full: psi("io", "full").unwrap_or(zero.io_full),
            }
        });
        let (rx, tx) = self
            .sys
            .proc("net/dev")
            .map_or((0, 0), |t| veth_bytes(&t, vmid));
        let uptime = pid.and_then(|pid| {
            let stat = self.sys.proc(&format!("{pid}/stat"))?;
            let up: f64 = self
                .sys
                .proc("uptime")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()?;
            uptime_of(&stat, up, self.clk_tck)
        });
        GuestStats {
            mem,
            swap: one("memory.swap.current"),
            cpu_usec,
            diskread: nested_sum(&io, "rbytes"),
            diskwrite: nested_sum(&io, "wbytes"),
            // The host's receive counter is what the guest sent.
            netin: tx,
            netout: rx,
            uptime,
            pressure,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const CONF: &str = "# a note\narch: arm64\nhostname: files\nostype: debian\nunprivileged: 1\n\
        cores: 2\nmemory: 384\nswap: 192\nonboot: 1\nstartup: order=1\ntags: appliance;nas\n\
        features: nesting=1\nnet0: name=eth0,bridge=br0,hwaddr=02:00:00:00:00:61,ip=dhcp,type=veth\n\
        rootfs: tank:subvol-200-disk-0,size=4G\nmp0: /pool/mnt/video,mp=/mnt/video\n\
        mp1: /state/share/,mp=/mnt/share,ro=1\ndev0: /dev/net/tun\n\
        board_note: not a pve key\nmp01: /x,mp=/y\n\
        [snap1]\nmemory: 9999\nmp5: /old,mp=/old\n";

    fn snapshot() -> ZfsSnapshot {
        use concord_core::appliance::{Pool, Vdev};
        let disk = |id: &str| Vdev {
            name: None,
            by_id: Some(id.into()),
            state: "ONLINE".into(),
            read: 0,
            write: 0,
            cksum: 0,
            children: Vec::new(),
        };
        ZfsSnapshot {
            pools: vec![Pool {
                name: "tank".into(),
                guid: "1".into(),
                state: "ONLINE".into(),
                size: 100,
                alloc: 40,
                free: 60,
                frag: None,
                scan: None,
                vdevs: vec![Vdev {
                    name: Some("raidz2-0".into()),
                    by_id: None,
                    children: vec![disk("usb-A"), disk("usb-B")],
                    ..disk("x")
                }],
                zfs_version: None,
                upgrade_available: false,
            }],
            datasets: vec![
                super::super::zfs::Dataset {
                    name: "tank".into(),
                    used: 40,
                    avail: 60,
                },
                super::super::zfs::Dataset {
                    name: "tank/concord".into(),
                    used: 5,
                    avail: 60,
                },
                super::super::zfs::Dataset {
                    name: "tank/concord/subvol-200-disk-0".into(),
                    used: 1_000_000,
                    avail: 3_000_000,
                },
            ],
        }
    }

    #[test]
    fn the_config_serves_only_pve_keys_with_pve_types() {
        let v = config_json(CONF);
        let o = v.as_object().unwrap();
        assert_eq!(o["cores"], json!(2));
        assert_eq!(o["memory"], json!(384));
        assert_eq!(o["onboot"], json!(1));
        assert_eq!(o["unprivileged"], json!(1));
        assert_eq!(o["arch"], json!("arm64"));
        assert_eq!(o["mp0"], json!("/pool/mnt/video,mp=/mnt/video"));
        assert_eq!(o["dev0"], json!("/dev/net/tun"));
        assert_eq!(o["digest"].as_str().unwrap().len(), 64);
        // Not PVE keys, and nothing from a snapshot section.
        for absent in ["board_note", "mp01", "mp5", "lxc", "description"] {
            assert!(!o.contains_key(absent), "{absent}");
        }
        // The digest follows the file, and raw lxc lines come out as PVE's list of pairs.
        let raw =
            format!("lxc.mount.entry: /a a none bind\nlxc.mount.entry: /b b none bind\n{CONF}");
        let w = config_json(&raw);
        assert_ne!(w["digest"], v["digest"]);
        assert_eq!(
            w["lxc"],
            json!([
                ["lxc.mount.entry", "/a a none bind"],
                ["lxc.mount.entry", "/b b none bind"]
            ])
        );
        // The controller's own filter recognises every key that is served: nothing comes out
        // as "(unrecognised)", which would make the guest's placement profile unknown.
        let (kept, omitted) = concord_inventory::filter_config(v.as_object().unwrap().clone());
        assert_eq!(omitted, Vec::<String>::new());
        assert_eq!(kept.len(), o.len());
        let (_, omitted) = concord_inventory::filter_config(w.as_object().unwrap().clone());
        assert_eq!(omitted, ["lxc"]);
    }

    #[test]
    fn a_stopped_guest_reads_as_pve_reports_one() {
        let rates = CpuRates::default();
        let v = status_json(
            &StatusInput {
                vmid: 200,
                conf: CONF,
                running: None,
                stats: &GuestStats::default(),
                host_cpus: 2,
                zfs: Some(&snapshot()),
            },
            &rates,
            Instant::now(),
        );
        assert_eq!(v["status"], "stopped");
        assert_eq!(v["name"], "files");
        assert_eq!(v["maxmem"], json!(384u64 << 20));
        assert_eq!(v["maxswap"], json!(192u64 << 20));
        assert_eq!(v["maxdisk"], json!(4u64 << 30));
        assert_eq!(v["cpus"], json!(2.0));
        assert_eq!(v["tags"], "appliance;nas");
        for zero in ["cpu", "mem", "swap", "disk", "uptime", "netin", "diskwrite"] {
            assert_eq!(v[zero], json!(0), "{zero}");
        }
        assert!(v.get("pid").is_none() && v.get("pressurecpusome").is_none());
        assert!(v.get("ha").is_none() && v.get("lock").is_none());
        // PVE's defaults: 512 MiB, no swap, 4 GiB, the host's CPUs, CT<vmid>.
        let bare = status_json(
            &StatusInput {
                vmid: 201,
                conf: "lock: backup\nhostname: a b\n",
                running: None,
                stats: &GuestStats::default(),
                host_cpus: 4,
                zfs: None,
            },
            &rates,
            Instant::now(),
        );
        assert_eq!(bare["maxmem"], json!(512u64 << 20));
        assert_eq!(bare["maxswap"], json!(0));
        assert_eq!(bare["maxdisk"], json!(4u64 << 30));
        assert_eq!(bare["cpus"], json!(4.0));
        assert_eq!(bare["lock"], "backup");
        assert_eq!(bare["name"], "ab");
    }

    #[test]
    fn a_running_guest_carries_its_cgroup_figures_and_decodes_as_pve_lxc_status() {
        let rates = CpuRates::default();
        let stats = GuestStats {
            mem: Some(100 << 20),
            swap: Some(5 << 20),
            cpu_usec: Some(1_000_000),
            diskread: 10,
            diskwrite: 20,
            netin: 30,
            netout: 40,
            uptime: Some(77),
            pressure: Some(GuestPressure {
                cpu_some: "1.50".into(),
                memory_full: "0.25".into(),
                ..GuestPressure::default()
            }),
        };
        let zfs = snapshot();
        let input = |stats| StatusInput {
            vmid: 200,
            conf: CONF,
            running: Some(Some(4321)),
            stats,
            host_cpus: 2,
            zfs: Some(&zfs),
        };
        let t0 = Instant::now();
        let v = status_json(&input(&stats), &rates, t0);
        assert_eq!(v["status"], "running");
        assert_eq!(v["pid"], json!(4321));
        assert_eq!(v["cpu"], json!(0.0));
        assert_eq!(v["mem"], json!(100u64 << 20));
        assert_eq!(v["disk"], json!(1_000_000));
        assert_eq!(v["maxdisk"], json!(4_000_000));
        assert_eq!(v["pressurecpusome"], "1.50");
        assert_eq!(v["pressurememoryfull"], "0.25");
        // Two seconds later it had used one more CPU second of its two cores: a quarter.
        let later = GuestStats {
            cpu_usec: Some(2_000_000),
            ..stats.clone()
        };
        let v2 = status_json(&input(&later), &rates, t0 + Duration::from_secs(2));
        assert_eq!(v2["cpu"], json!(0.25));
        // The controller's own decoder reads it, pressure strings included.
        let d: concord_pve::LxcStatus = serde_json::from_value(v2).unwrap();
        assert_eq!(d.vmid, 200);
        assert_eq!(d.cpu, Some(0.25));
        assert_eq!(d.pressure.cpu_some, Some(1.5));
        assert_eq!(d.pressure.memory_full, Some(0.25));
        assert_eq!(d.maxmem, Some(384 << 20));
        // The table of readings is bounded even if guests come and go and nobody lists them.
        let many = CpuRates::default();
        for v in 0..(MAX_GUESTS as u32 * 4 + 10) {
            many.rate(1000 + v, 1, 1.0, t0);
        }
        assert!(many.0.lock().unwrap().len() <= MAX_GUESTS * 4);
        many.retain(|v| v == 1000 + MAX_GUESTS as u32 * 4 + 9);
        assert_eq!(many.0.lock().unwrap().len(), 1);
        // Stopping forgets the reading, so a restart does not start from a stale counter.
        let stopped = StatusInput {
            running: None,
            ..input(&stats)
        };
        status_json(&stopped, &rates, t0);
        assert_eq!(
            status_json(&input(&later), &rates, t0 + Duration::from_secs(9))["cpu"],
            json!(0.0)
        );
    }

    #[test]
    fn the_card_entry_names_what_ties_a_guest_to_the_board() {
        let mounts = super::super::sys::parse_mounts(
            "/dev/mmcblk1p4 /state ext4 rw 0 0\ntank/video /pool/mnt/video zfs rw 0 0\n",
        );
        let zfs = snapshot();
        let e = guest_entry(200, CONF, "arm64", &mounts, Some(&zfs));
        assert_eq!(e.vmid, Vmid(200));
        assert_eq!(e.arch, "arm64");
        assert!(!e.critical_hint);
        let by_key: BTreeMap<_, _> = e.hardware.iter().map(|h| (h.key.as_str(), h)).collect();
        assert_eq!(
            by_key.keys().copied().collect::<Vec<_>>(),
            ["dev0", "mp0", "mp1", "rootfs"]
        );
        let mp0 = by_key["mp0"];
        assert_eq!(mp0.kind, "zfs_dataset");
        assert_eq!(mp0.pool.as_deref(), Some("tank"));
        assert_eq!(mp0.dataset.as_deref(), Some("tank/video"));
        assert_eq!(mp0.devices, ["usb-A", "usb-B"]);
        assert_eq!(by_key["mp1"].kind, "path");
        assert_eq!(by_key["dev0"].kind, "device");
        assert_eq!(
            by_key["rootfs"].dataset.as_deref(),
            Some("tank/concord/subvol-200-disk-0")
        );
        // Without a pool read the tie is still named; only the disks are unknown.
        let e = guest_entry(200, CONF, "arm64", &mounts, None);
        assert_eq!(
            e.hardware.iter().find(|h| h.key == "mp0").unwrap().devices,
            Vec::<String>::new()
        );
        assert_eq!(
            guest_entry(7, "cores: 1\n", "arm64", &[], None).arch,
            "arm64"
        );
    }

    #[test]
    fn running_containers_and_pids_are_read_the_way_pve_reads_them() {
        // Lines of /proc/net/unix from a PVE host, with the path under another lxcpath.
        let unix = "Num       RefCount Protocol Flags    Type St Inode Path\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 30143 @/state/lxc/200/command\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 30144 @/var/lib/lxc/300/command\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 30145 @/state/lxc/0200/command\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 30146 @/state/lxc/201/command/x\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 30147 @/state/lxc/99/command\n\
            0000000000000000: 00000003 00000000 00000000 0001 03 20001 /run/systemd/journal/stdout\n\
            0000000000000000: 00000003 00000000 00000000 0001 03 20002\n";
        assert_eq!(active_containers(unix, "/state/lxc"), [200]);
        assert_eq!(active_containers(unix, "/var/lib/lxc/"), [300]);
        assert_eq!(parse_lxc_pid("PID:            4321\n"), Some(4321));
        for none in [
            "",
            "PID:\n",
            "PID: x\n",
            "State: RUNNING\n",
            "PID:4321\n",
            "XPID: 1\n",
        ] {
            assert_eq!(parse_lxc_pid(none), None, "{none:?}");
        }
        for (s, want) in [
            ("100", Some(100)),
            ("99", None),
            ("0100", None),
            ("1e3", None),
            ("", None),
            ("1000000000", None),
        ] {
            assert_eq!(canonical_vmid(s), want, "{s}");
        }
    }

    #[test]
    fn the_real_backend_reads_definitions_and_cgroup_files() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let w = |rel: &str, text: &str| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        w("guests/200.conf", CONF);
        w("guests/0300.conf", "x: 1\n");
        w("guests/notes.txt", "x");
        w("guests/50.conf", "x: 1\n");
        // Kernel formats: cgroup-v2.rst (memory.stat, cpu.stat, io.stat), psi.rst, proc(5).
        w("cg/lxc.payload.200/memory.current", "104857600\n");
        w(
            "cg/lxc.payload.200/memory.stat",
            "anon 1\nfile 4857600\nkernel 3\n",
        );
        w("cg/lxc.payload.200/memory.swap.current", "4096\n");
        w(
            "cg/lxc.payload.200/cpu.stat",
            "usage_usec 30\nuser_usec 10\nsystem_usec 20\n",
        );
        w(
            "cg/lxc.payload.200/io.stat",
            "8:0 rbytes=100 wbytes=200 rios=1 wios=2\n8:16 rbytes=1 wbytes=2\n",
        );
        w("cg/lxc.payload.200/memory.pressure", "some avg10=1.25 avg60=0.00 avg300=0.00 total=5\nfull avg10=0.50 avg60=0.00 avg300=0.00 total=1\n");
        w(
            "cg/lxc.payload.200/cpu.pressure",
            "some avg10=3.00 avg60=0.00 avg300=0.00 total=5\n",
        );
        w("proc/net/dev", "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:     100       1    0    0    0     0          0         0      100       1    0    0    0     0       0          0\nveth200i0:    1111      10    0    0    0     0          0         0     2222      20    0    0    0     0       0          0\nveth2000i0:   9       1    0    0    0     0          0         0        9       1    0    0    0     0       0          0\n");
        w("proc/uptime", "1000.50 900.00\n");
        w(
            "proc/4321/stat",
            "4321 (init) x) S 1 4321 4321 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 90000 1 1\n",
        );
        w(
            "proc/net/unix",
            "0000000000000000: 00000002 00000000 00010000 0001 01 30143 @/state/lxc/200/command\n",
        );
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = calls.clone();
        let b = LxcBackend {
            runner: Arc::new(crate::appliance::fake::FnRunner(
                move |p: &std::path::Path, a: &[&str]| {
                    seen.lock()
                        .unwrap()
                        .push(format!("{} {}", p.display(), a.join(" ")));
                    Ok(crate::runner::Output {
                        code: Some(0),
                        stdout: "PID:  4321\n".into(),
                        stderr: String::new(),
                    })
                },
            )),
            guests_dir: root.join("guests"),
            lxc_path: "/state/lxc".into(),
            cgroup_root: root.join("cg"),
            lxc_info: "/usr/bin/lxc-info".into(),
            sys: SysRoot::under(root),
            clk_tck: 100,
        };
        let c = b.configs().unwrap();
        assert_eq!(c.iter().map(|(v, _)| *v).collect::<Vec<_>>(), [200]);
        assert_eq!(b.config(200).unwrap().as_deref(), Some(CONF));
        assert_eq!(b.config(201).unwrap(), None);
        assert_eq!(b.config(50).unwrap(), None);
        assert_eq!(b.running().unwrap(), BTreeMap::from([(200, Some(4321))]));
        assert_eq!(
            *calls.lock().unwrap(),
            ["/usr/bin/lxc-info -P /state/lxc -n 200 -p"]
        );
        let s = b.stats(200, Some(4321));
        assert_eq!(s.mem, Some(100_000_000));
        assert_eq!(s.swap, Some(4096));
        assert_eq!(s.cpu_usec, Some(30));
        assert_eq!((s.diskread, s.diskwrite), (101, 202));
        assert_eq!((s.netin, s.netout), (2222, 1111));
        assert_eq!(s.uptime, Some(100));
        let p = s.pressure.unwrap();
        assert_eq!(
            (p.memory_some.as_str(), p.memory_full.as_str()),
            ("1.25", "0.50")
        );
        assert_eq!(
            (p.cpu_some.as_str(), p.cpu_full.as_str(), p.io_some.as_str()),
            ("3.00", "0.00", "0.00")
        );
        // A guest with no cgroup (the naming did not hold, or it just stopped): nothing invented.
        let none = b.stats(201, None);
        assert_eq!(
            (none.mem, none.cpu_usec, none.uptime, none.pressure),
            (None, None, None, None)
        );
        // No definitions directory at all is a board with no guests.
        let empty = LxcBackend {
            guests_dir: root.join("absent"),
            ..b
        };
        assert_eq!(empty.configs().unwrap(), []);
    }
}
