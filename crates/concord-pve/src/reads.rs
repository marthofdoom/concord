//! Typed answers for the read calls migration planning needs: node status,
//! storage, bridges, guest status, task logs and permissions.
//!
//! Every field here was checked against Proxmox's API schema (`apidoc.js`,
//! pve-manager 9.2) and against a response captured from a real node (the
//! fixture sets). Where the two disagree the type follows the response: PVE
//! documents LXC pressure fields as numbers and returns them as strings. A
//! field the schema marks optional is an `Option` here, and the pressure
//! (PSI) fields are all optional because 9.2 introduced them.
//!
//! Booleans arrive as `0`/`1` from some endpoints and `true`/`false` from
//! others, and some numbers as strings, so those fields use the lenient
//! deserialisers below instead of trusting one spelling.

use std::collections::BTreeMap;

use serde::de::{self, Deserializer};
use serde::Deserialize;
use serde_json::Value;

// ---- lenient scalar deserialisers ----

fn flex_bool<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    match Option::<Value>::deserialize(d)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(b)),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(0) => Ok(Some(false)),
            Some(1) => Ok(Some(true)),
            _ => Err(de::Error::custom(format!("{n} is not a boolean"))),
        },
        Some(Value::String(s)) => match s.as_str() {
            "0" | "false" => Ok(Some(false)),
            "1" | "true" => Ok(Some(true)),
            _ => Err(de::Error::custom(format!("{s:?} is not a boolean"))),
        },
        Some(other) => Err(de::Error::custom(format!("{other} is not a boolean"))),
    }
}

fn flex_f64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<f64>, D::Error> {
    match Option::<Value>::deserialize(d)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_f64()
            .map(Some)
            .ok_or_else(|| de::Error::custom(format!("{n} is not a float"))),
        Some(Value::String(s)) => s
            .parse::<f64>()
            .map(Some)
            .map_err(|_| de::Error::custom(format!("{s:?} is not a number"))),
        Some(other) => Err(de::Error::custom(format!("{other} is not a number"))),
    }
}

/// `flex_f64` for a required field (CPU load on a node).
fn flex_f64_req<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    flex_f64(d)?.ok_or_else(|| de::Error::custom("missing number"))
}

// ---- node status ----

/// Decodes `T` if the value has that shape, else `None`: for informational
/// fields whose absence or reshaping must not fail the read.
fn lenient<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let v = Option::<Value>::deserialize(d)?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok()))
}

/// `GET /nodes/{node}/status`, decoded leniently. Migration planning needs
/// only `memory`, `cpu` and `pveversion`, so those are required; every
/// informational sub-object (`boot-info`, `cpuinfo`, `current-kernel`,
/// `loadavg`, `rootfs`) is `Option` and decoded leniently, so one
/// that a PVE release lacks (`current-kernel` is missing on older releases),
/// sets to null or reshapes (a missing inner field, another type) becomes
/// `None` and cannot fail the whole read and with it the preflight of that
/// host. `uptime`, `swap` and `ksm` are also `Option`, but a present value of
/// the wrong shape in those still fails the read. `uptime`, `swap` and
/// `ksm` are not in the schema but captured responses have them; `Option`
/// here also covers schema-required fields that the types treat leniently.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct NodeStatusInfo {
    #[serde(rename = "boot-info")]
    #[serde(default, deserialize_with = "lenient")]
    pub boot_info: Option<BootInfo>,
    #[serde(deserialize_with = "flex_f64_req")]
    pub cpu: f64,
    #[serde(default, deserialize_with = "lenient")]
    pub cpuinfo: Option<CpuInfo>,
    #[serde(rename = "current-kernel")]
    #[serde(default, deserialize_with = "lenient")]
    pub current_kernel: Option<KernelInfo>,
    /// Load averages, as PVE's strings (`"0.00"`).
    #[serde(default, deserialize_with = "lenient")]
    pub loadavg: Option<Vec<String>>,
    pub memory: MemoryUsage,
    pub pveversion: String,
    #[serde(default, deserialize_with = "lenient")]
    pub rootfs: Option<DiskUsage>,
    pub uptime: Option<u64>,
    pub swap: Option<MemoryUsage>,
    pub ksm: Option<Ksm>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct BootInfo {
    /// `efi` or `legacy-bios`.
    pub mode: String,
    #[serde(default, deserialize_with = "flex_bool")]
    pub secureboot: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct CpuInfo {
    pub cores: u32,
    pub cpus: u32,
    pub model: String,
    pub sockets: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct KernelInfo {
    pub machine: String,
    pub release: String,
    pub sysname: String,
    pub version: String,
}

/// Memory (or swap), in bytes. Swap has no `available`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct MemoryUsage {
    pub available: Option<u64>,
    pub free: u64,
    pub total: u64,
    pub used: u64,
}

/// The root filesystem, in bytes.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct DiskUsage {
    pub avail: u64,
    pub free: u64,
    pub total: u64,
    pub used: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Ksm {
    pub shared: u64,
}

// ---- node storage ----

/// One item of `GET /nodes/{node}/storage`. A storage that is inactive or
/// disabled has no usage figures.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct StorageInfo {
    pub storage: String,
    /// The plugin: `dir`, `lvmthin`, `zfspool`, `pbs`, ...
    #[serde(rename = "type")]
    pub kind: String,
    /// Comma-separated content kinds (`images,rootdir,...`).
    pub content: String,
    #[serde(default, deserialize_with = "flex_bool")]
    pub active: Option<bool>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub enabled: Option<bool>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub shared: Option<bool>,
    pub avail: Option<u64>,
    pub total: Option<u64>,
    pub used: Option<u64>,
    #[serde(default, deserialize_with = "flex_f64")]
    pub used_fraction: Option<f64>,
}

impl StorageInfo {
    /// True when the storage lists `kind` (e.g. `images`) among its content.
    pub fn has_content(&self, kind: &str) -> bool {
        self.content.split(',').any(|c| c.trim() == kind)
    }
}

// ---- node network ----

/// One item of `GET /nodes/{node}/network`. Only `iface` and `type` are
/// always present. `type` stays a string: the schema's enum has grown between
/// releases and an unknown kind must not fail a whole listing.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct NetworkIface {
    pub iface: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, deserialize_with = "flex_bool")]
    pub active: Option<bool>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub autostart: Option<bool>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub exists: Option<bool>,
    pub method: Option<String>,
    pub address: Option<String>,
    pub netmask: Option<String>,
    pub cidr: Option<String>,
    pub gateway: Option<String>,
    pub address6: Option<String>,
    pub netmask6: Option<u8>,
    pub cidr6: Option<String>,
    pub gateway6: Option<String>,
    pub bridge_ports: Option<String>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub bridge_vlan_aware: Option<bool>,
    pub bridge_vids: Option<String>,
    #[serde(rename = "vlan-id")]
    pub vlan_id: Option<u16>,
    #[serde(rename = "vlan-raw-device")]
    pub vlan_raw_device: Option<String>,
    pub mtu: Option<u32>,
    pub priority: Option<i64>,
    pub comments: Option<String>,
}

// ---- guest status ----

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuestRunState {
    Running,
    Stopped,
}

/// HA state as `status/current` reports it. Only `managed` was observed.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct HaInfo {
    #[serde(default, deserialize_with = "flex_bool")]
    pub managed: Option<bool>,
}

/// Pressure stall (PSI) averages, as percentages. New in 9.2, so each is an
/// `Option`; an LXC guest reports them as strings and a QEMU guest as numbers.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct Pressure {
    #[serde(rename = "pressurecpusome", default, deserialize_with = "flex_f64")]
    pub cpu_some: Option<f64>,
    #[serde(rename = "pressurecpufull", default, deserialize_with = "flex_f64")]
    pub cpu_full: Option<f64>,
    #[serde(rename = "pressureiosome", default, deserialize_with = "flex_f64")]
    pub io_some: Option<f64>,
    #[serde(rename = "pressureiofull", default, deserialize_with = "flex_f64")]
    pub io_full: Option<f64>,
    #[serde(rename = "pressurememorysome", default, deserialize_with = "flex_f64")]
    pub memory_some: Option<f64>,
    #[serde(rename = "pressurememoryfull", default, deserialize_with = "flex_f64")]
    pub memory_full: Option<f64>,
}

/// `GET /nodes/{node}/qemu/{vmid}/status/current`.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct QemuStatus {
    pub vmid: u32,
    pub status: GuestRunState,
    pub ha: Option<HaInfo>,
    pub name: Option<String>,
    /// The `lock` config key while one is held (`migrate`, `backup`, ...).
    pub lock: Option<String>,
    pub tags: Option<String>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub template: Option<bool>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub agent: Option<bool>,
    #[serde(default, deserialize_with = "flex_f64")]
    pub cpu: Option<f64>,
    #[serde(default, deserialize_with = "flex_f64")]
    pub cpus: Option<f64>,
    pub mem: Option<u64>,
    pub maxmem: Option<u64>,
    pub memhost: Option<u64>,
    pub maxdisk: Option<u64>,
    pub diskread: Option<u64>,
    pub diskwrite: Option<u64>,
    pub netin: Option<u64>,
    pub netout: Option<u64>,
    pub uptime: Option<u64>,
    pub pid: Option<u32>,
    /// QEMU's own state (`running`, `paused`, `prelaunch`, ...).
    pub qmpstatus: Option<String>,
    /// Machine type of the running process, e.g. `pc-i440fx-11.1+pve0`. Absent
    /// while stopped. A migration target must support at least this version.
    #[serde(rename = "running-machine")]
    pub running_machine: Option<String>,
    /// QEMU version of the running process; absent while stopped.
    #[serde(rename = "running-qemu")]
    pub running_qemu: Option<String>,
    #[serde(flatten)]
    pub pressure: Pressure,
}

/// `GET /nodes/{node}/lxc/{vmid}/status/current`. A container has no
/// `running-machine`; its PSI fields are strings on the wire.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct LxcStatus {
    pub vmid: u32,
    pub status: GuestRunState,
    pub ha: Option<HaInfo>,
    pub name: Option<String>,
    pub lock: Option<String>,
    pub tags: Option<String>,
    #[serde(default, deserialize_with = "flex_bool")]
    pub template: Option<bool>,
    #[serde(default, deserialize_with = "flex_f64")]
    pub cpu: Option<f64>,
    #[serde(default, deserialize_with = "flex_f64")]
    pub cpus: Option<f64>,
    pub mem: Option<u64>,
    pub maxmem: Option<u64>,
    pub maxswap: Option<u64>,
    pub disk: Option<u64>,
    pub maxdisk: Option<u64>,
    pub diskread: Option<u64>,
    pub diskwrite: Option<u64>,
    pub netin: Option<u64>,
    pub netout: Option<u64>,
    pub uptime: Option<u64>,
    #[serde(flatten)]
    pub pressure: Pressure,
}

// ---- task log ----

/// One line of `GET /nodes/{node}/tasks/{upid}/log`. `n` is the 1-based line
/// number, so a caller pages by asking for `start = last n`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct TaskLogLine {
    pub n: u64,
    pub t: String,
}

impl TaskLogLine {
    /// Whether this is text PVE made up because the log is empty or
    /// unreadable, not something the task wrote. `PVE::Tools::dump_logfile`
    /// answers an empty log with the single line `no content`, and a log it
    /// cannot open with `unable to open file - ...`, both with HTTP 200. A
    /// task that writes one of these lines itself is told apart only by the
    /// log having more lines: pass the whole page to [`real_log_lines`].
    pub fn is_synthesised(&self) -> bool {
        self.n == 1 && (self.t == "no content" || self.t.starts_with("unable to open file - "))
    }
}

/// The lines of a task-log page that the task really wrote: empty when the
/// page is PVE's single synthesised `no content` / `unable to open file`
/// line. Use this before turning log text into progress or a failure reason.
pub fn real_log_lines(page: &[TaskLogLine]) -> &[TaskLogLine] {
    match page {
        [only] if only.is_synthesised() => &[],
        _ => page,
    }
}

// ---- permissions ----

/// `GET /access/permissions`: ACL path to the privileges the caller holds
/// there. The privilege value is a propagate flag (`1` or `0`); a privilege
/// listed with `0` is held without propagating, so presence is what counts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Permissions(pub BTreeMap<String, BTreeMap<String, Value>>);

impl Permissions {
    /// Whether the caller holds `privilege` at exactly `path` (PVE has already
    /// folded in inherited and role-propagated grants when it builds the map).
    pub fn has(&self, path: &str, privilege: &str) -> bool {
        self.0
            .get(path)
            .is_some_and(|privs| privs.contains_key(privilege))
    }
}
