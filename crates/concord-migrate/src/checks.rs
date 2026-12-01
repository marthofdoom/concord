//! The checks that are a pure function of what was read: bridges, CPU,
//! QEMU version, memory, PVE versions, privileges and state.

use std::collections::{BTreeMap, BTreeSet};

use concord_core::agent::HostFacts;
use concord_core::GuestKind;
use concord_pve::{NetworkIface, NodeStatusInfo};
use serde_json::{Map, Value};

use crate::gather::{Machine, Read, Side};
use crate::types::{human, BridgePair, Check, Status};
use crate::volumes::{prop, Nic};

/// The oldest PVE release these paths were tested on (9.2.x).
pub const MIN_PVE: (u32, u32) = (9, 2);

/// Memory kept free on the target on top of the guest's maximum: a flat
/// amount, or this share of the target's total if that is more. This is a
/// headroom test only; the full capacity model (ARC, ballooning, PBS) belongs
/// to balancing and is not applied here.
const RAM_RESERVE: u64 = 2 << 30;
const RAM_RESERVE_PERCENT: u64 = 5;

// ---- versions ----

pub fn pve_version(s: &str) -> Option<(u32, u32, u32)> {
    // `pve-manager/9.2.28/310cfbc506c4490f`
    let v = s.split('/').nth(1)?;
    let mut it = v.split(['.', '-']).map(|p| p.parse::<u32>().ok());
    Some((it.next()??, it.next()??, it.next().flatten().unwrap_or(0)))
}

pub fn versions(src: &Read<NodeStatusInfo>, tgt: &Read<NodeStatusInfo>) -> Check {
    let name = "versions";
    let get = |r: &Read<NodeStatusInfo>, who: &str| -> Result<(u32, u32, u32), String> {
        let n = r
            .as_ref()
            .map_err(|e| format!("the {who}'s version could not be read: {e}"))?;
        pve_version(&n.pveversion)
            .ok_or_else(|| format!("the {who}'s version `{}` is not understood", n.pveversion))
    };
    let (s, t) = match (get(src, "source"), get(tgt, "target")) {
        (Ok(s), Ok(t)) => (s, t),
        (a, b) => {
            let why: Vec<String> = [a.err(), b.err()].into_iter().flatten().collect();
            return Check::fail(name, why.join("; "));
        }
    };
    let show = |v: (u32, u32, u32)| format!("{}.{}.{}", v.0, v.1, v.2);
    if s.0 != t.0 {
        return Check::fail(
            name,
            format!(
                "PVE {} on the source and {} on the target: a move across major versions is refused",
                show(s),
                show(t)
            ),
        )
        .with_fix("bring both hosts to the same PVE major version");
    }
    for (who, v) in [("source", s), ("target", t)] {
        if (v.0, v.1) < MIN_PVE {
            return Check::fail(
                name,
                format!(
                    "the {who} runs PVE {}; remote migration is tested from {}.{} up",
                    show(v),
                    MIN_PVE.0,
                    MIN_PVE.1
                ),
            )
            .with_fix(format!(
                "upgrade the {who} to PVE {}.{} or later",
                MIN_PVE.0, MIN_PVE.1
            ));
        }
    }
    if (t.0, t.1) < (s.0, s.1) {
        return Check::warn(
            name,
            format!(
                "the target (PVE {}) is older than the source ({}); moves to an older release are not tested",
                show(t),
                show(s)
            ),
        );
    }
    Check::pass(
        name,
        format!("source PVE {}, target PVE {}", show(s), show(t)),
    )
}

// ---- memory ----

pub fn memory(
    maxmem: Option<u64>,
    running: bool,
    tgt: &Read<NodeStatusInfo>,
    report: &Read<HostFacts>,
) -> Check {
    let name = "memory";
    let Some(need) = maxmem else {
        return Check::warn(
            name,
            "the guest's memory size is not known, so the target's room was not checked",
        );
    };
    let Ok(node) = tgt else {
        return Check::fail(
            name,
            format!(
                "the target's memory could not be read: {}",
                tgt.as_ref().err().map_or("", String::as_str)
            ),
        );
    };
    // The agent reads MemAvailable itself; the node status is PVE's view of
    // the same number.
    let (avail, from) = match report {
        Ok(r) if r.mem_available_bytes.is_some() => (r.mem_available_bytes, "MemAvailable"),
        _ => (
            node.memory.available.or(Some(node.memory.free)),
            "available memory",
        ),
    };
    let avail = avail.unwrap_or(0);
    let margin = RAM_RESERVE.max(node.memory.total / 100 * RAM_RESERVE_PERCENT);
    let basis = format!(
        "{} {from} on the target, less {} kept in reserve, against the guest's {} maximum (headroom only: the capacity model that counts every guest belongs to balancing)",
        human(avail),
        human(margin),
        human(need)
    );
    if avail.saturating_sub(margin) >= need {
        Check::pass(name, basis)
    } else if running {
        Check::fail(name, format!("not enough: {basis}")).with_fix(
            "free memory on the target (move or stop a guest there), or choose another target",
        )
    } else {
        Check::warn(name, format!("it would not fit if started now: {basis}"))
    }
}

// ---- CPU ----

/// What `cpu` says of the model: the type, and whether it is `host`.
pub(crate) fn cpu_type(cfg: &Map<String, Value>) -> Option<String> {
    let v = cfg.get("cpu")?.as_str()?;
    let first = v.split(',').next()?;
    let t = if first.contains('=') {
        prop(v, "cputype")?
    } else {
        first
    };
    Some(t.to_string())
}

pub struct CpuResult {
    pub check: Check,
    /// Why the guest can only move offline, when it can.
    pub offline: Option<String>,
}

pub fn cpu(kind: GuestKind, cfg: &Map<String, Value>, src: &Side, tgt: &Side) -> CpuResult {
    let name = "cpu";
    // Architecture first: a guest cannot run on a different one at all.
    if let (Ok(s), Ok(t)) = (&src.node, &tgt.node) {
        let arch = |n: &NodeStatusInfo| n.current_kernel.as_ref().map(|k| k.machine.clone());
        if let (Some(a), Some(b)) = (arch(s), arch(t)) {
            if a != b {
                return CpuResult {
                    check: Check::fail(
                        name,
                        format!("the source is {a} and the target is {b}: a guest cannot move between architectures"),
                    )
                    .with_fix("choose a target with the same architecture"),
                    offline: None,
                };
            }
        }
    }
    if kind == GuestKind::Lxc {
        return CpuResult {
            check: Check::pass(
                name,
                "a container uses the host's CPU; the architectures match",
            ),
            offline: None,
        };
    }
    let Some(t) = cpu_type(cfg) else {
        return CpuResult {
            check: Check::pass(name, "the default CPU model, which any host provides"),
            offline: None,
        };
    };
    if t.starts_with("custom-") {
        return CpuResult {
            check: Check::warn(
                name,
                format!("custom CPU model {t}: PVE compares it with the target's own definition when the move starts"),
            ),
            offline: None,
        };
    }
    if t != "host" {
        return CpuResult {
            check: Check::pass(
                name,
                format!("CPU model {t} is a named model, not the host's"),
            ),
            offline: None,
        };
    }
    // `cpu: host` passes the source's CPU through: the target must be alike.
    let model = |n: &Read<NodeStatusInfo>| {
        n.as_ref()
            .ok()
            .and_then(|n| n.cpuinfo.as_ref())
            .map(|c| c.model.clone())
    };
    let mut diffs: Vec<String> = Vec::new();
    let (sm, tm) = (model(&src.node), model(&tgt.node));
    match (&sm, &tm) {
        (Some(a), Some(b)) if a != b => diffs.push(format!("model `{a}` against `{b}`")),
        (Some(_), Some(_)) => {}
        _ => {
            return CpuResult {
                check: Check::warn(
                    name,
                    "the guest uses `cpu: host` and a host's CPU model could not be read, so they were not compared; PVE may refuse a live move",
                ),
                offline: Some("`cpu: host` could not be compared".into()),
            };
        }
    }
    // The flags decide whether a live move is safe (the guest sees the source's
    // flags; a missing one on the target is a crash, not a refusal), so a live
    // move needs both hosts' flags: without them the plan is an offline move.
    fn flags(r: &Read<concord_core::agent::HostFacts>) -> Option<BTreeSet<&str>> {
        r.as_ref()
            .ok()
            .map(|h| {
                h.cpu
                    .flags
                    .iter()
                    .map(String::as_str)
                    .collect::<BTreeSet<&str>>()
            })
            .filter(|f| !f.is_empty())
    }
    let (fa, fb) = (flags(&src.host_report), flags(&tgt.host_report));
    if let (Some(fa), Some(fb)) = (&fa, &fb) {
        let missing: Vec<&str> = fa.difference(fb).copied().take(6).collect();
        let extra = fb.difference(fa).count();
        if !missing.is_empty() {
            diffs.push(format!("the target lacks flags {}", missing.join(", ")));
        } else if extra > 0 {
            diffs.push(format!("the target has {extra} flags the source does not"));
        }
    } else if diffs.is_empty() {
        let mut unread = Vec::new();
        for (who, f, r) in [
            ("source", &fa, &src.host_report),
            ("target", &fb, &tgt.host_report),
        ] {
            if f.is_none() {
                unread.push(format!(
                    "{who}: {}",
                    r.as_ref()
                        .err()
                        .map_or("the agent reported no CPU flags", String::as_str)
                ));
            }
        }
        let why = format!(
            "`cpu: host` and the hosts' CPU flags could not both be read ({})",
            unread.join("; ")
        );
        return CpuResult {
            check: Check::warn(
                name,
                format!("{why}: a live move could crash the guest on a missing flag, so the plan is an offline move"),
            )
            .with_fix("configure the host agent on both hosts so the flags can be compared"),
            offline: Some(why),
        };
    }
    if diffs.is_empty() {
        return CpuResult {
            check: Check::pass(
                name,
                "`cpu: host` and the hosts' CPU models and flags match",
            ),
            offline: None,
        };
    }
    let why = format!("`cpu: host` and the CPUs differ ({})", diffs.join("; "));
    CpuResult {
        check: Check::warn(
            name,
            format!("{why}: a live move is unsafe, so the plan is an offline move"),
        ),
        offline: Some(why),
    }
}

// ---- QEMU version ----

/// `pc-q35-9.2+pve1` as (`q35`, [9, 2]).
pub fn parse_machine(s: &str) -> Option<(String, Vec<u32>)> {
    let s = s.split('+').next()?;
    let rest = s.strip_prefix("pc-")?;
    let (kind, ver) = rest.rsplit_once('-')?;
    let nums: Option<Vec<u32>> = ver.split('.').map(|p| p.parse().ok()).collect();
    Some((kind.to_string(), nums?))
}

pub struct MachineResult {
    pub check: Check,
    pub offline: Option<String>,
}

pub fn qemu(
    cfg: &Map<String, Value>,
    running: bool,
    running_machine: Option<&str>,
    running_qemu: Option<&str>,
    tgt: &Read<Vec<Machine>>,
) -> MachineResult {
    let name = "qemu";
    let machines = match tgt {
        Ok(m) => m,
        Err(e) => {
            // Whether the target can run the guest's machine version is a
            // live-safety fact: without it a running VM moves offline.
            let why = format!("the target's QEMU machine types could not be read ({e})");
            return MachineResult {
                check: Check::warn(
                    name,
                    format!(
                        "{why}; the version floor was not checked, so a running VM moves offline"
                    ),
                ),
                offline: running.then_some(why),
            };
        }
    };
    let newest = |kind: &str| -> Option<Vec<u32>> {
        machines
            .iter()
            .filter(|m| m.kind == kind)
            .filter_map(|m| {
                // `11.0+pve2` is a Proxmox revision of 11.0.
                m.version
                    .split('+')
                    .next()
                    .unwrap_or_default()
                    .split('.')
                    .map(|p| p.parse().ok())
                    .collect::<Option<Vec<u32>>>()
            })
            .max()
    };
    let show = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(".");
    // A machine pinned in the config must exist on the target, whatever the mode.
    let pin = cfg
        .get("machine")
        .and_then(Value::as_str)
        .and_then(|m| parse_machine(m.split(',').next().unwrap_or_default()));
    if let Some((kind, ver)) = &pin {
        if newest(kind).is_some_and(|n| n < *ver) {
            let n = newest(kind).unwrap_or_default();
            return MachineResult {
                check: Check::fail(
                    name,
                    format!(
                        "the guest is pinned to machine {kind}-{} and the target's QEMU offers {kind} up to {}",
                        show(ver),
                        show(&n)
                    ),
                )
                .with_fix("upgrade the target's pve-qemu-kvm, or unpin the machine version"),
                offline: None,
            };
        }
    }
    if !running {
        return MachineResult {
            check: Check::pass(
                name,
                "the guest is stopped; no running machine version to match",
            ),
            offline: None,
        };
    }
    let Some((kind, ver)) = running_machine.and_then(parse_machine) else {
        let why = "PVE reports no running machine version for this guest".to_string();
        return MachineResult {
            check: Check::warn(
                name,
                format!(
                    "{why}, so the target's floor was not checked and a running VM moves offline"
                ),
            ),
            offline: Some(why),
        };
    };
    let mut reasons = Vec::new();
    match newest(&kind) {
        Some(n) if n >= ver => {}
        Some(n) => reasons.push(format!(
            "it runs machine {kind}-{} and the target's QEMU offers {kind} up to {}",
            show(&ver),
            show(&n)
        )),
        None => reasons.push(format!("the target offers no {kind} machine type")),
    }
    // QEMU `X.Y.Z` runs machine X.Y, and a target's newest machine is its
    // own QEMU's X.Y: the nearest the API gives to the target's QEMU version.
    let qemu_floor: Option<Vec<u32>> = running_qemu.and_then(|q| {
        q.split('.')
            .take(2)
            .map(|p| p.parse().ok())
            .collect::<Option<Vec<u32>>>()
    });
    if let (Some(q), Some(n)) = (&qemu_floor, newest(&kind)) {
        if n < *q && reasons.is_empty() {
            reasons.push(format!(
                "it runs QEMU {} and the target's newest {kind} machine is {}",
                running_qemu.unwrap_or_default(),
                show(&n)
            ));
        }
    }
    if reasons.is_empty() {
        MachineResult {
            check: Check::pass(
                name,
                format!(
                    "the target's QEMU offers {kind} machine {} or newer (guest runs {})",
                    show(&ver),
                    running_machine.unwrap_or_default()
                ),
            ),
            offline: None,
        }
    } else {
        let why = reasons.join("; ");
        MachineResult {
            check: Check::warn(
                name,
                format!("{why}: a live move would fail, so the plan is an offline move"),
            ),
            offline: Some(why),
        }
    }
}

// ---- bridges ----

pub struct BridgeOutcome {
    pub checks: Vec<Check>,
    pub pairs: Vec<BridgePair>,
}

fn is_vnet(i: &NetworkIface) -> bool {
    i.kind == "vnet"
}

pub fn bridges(
    nics: &[Nic],
    src: &Side,
    tgt: &Side,
    firewall_src: Option<bool>,
    firewall_tgt: Option<bool>,
) -> BridgeOutcome {
    let mut out = BridgeOutcome {
        checks: Vec::new(),
        pairs: Vec::new(),
    };
    if nics.is_empty() {
        out.checks.push(Check::pass(
            "bridge",
            "the guest has no network interface on a bridge",
        ));
        return out;
    }
    let mut by: BTreeMap<&str, Vec<&Nic>> = BTreeMap::new();
    for n in nics {
        by.entry(&n.bridge).or_default().push(n);
    }
    for (bridge, group) in by {
        let name = format!("bridge:{bridge}");
        let keys: Vec<String> = group.iter().map(|n| n.key.clone()).collect();
        let list = keys.join(", ");
        let found = match &tgt.bridges {
            Err(e) => {
                out.checks.push(Check::fail(
                    name,
                    format!("{list}: the target's bridges could not be read: {e}"),
                ));
                out.pairs.push(BridgePair {
                    source: bridge.into(),
                    target: None,
                    nics: keys,
                });
                continue;
            }
            // PVE hides a bridge the token holds neither SDN.Audit nor
            // SDN.Use on, so an empty list is not "no bridge".
            Ok(l) if l.is_empty() => {
                out.checks.push(
                    Check::fail(
                        name,
                        format!("{list}: the target lists no bridges at all; PVE leaves out those the token has no SDN.Audit or SDN.Use on"),
                    )
                    .with_fix("grant the read-only token SDN.Audit on /sdn, or check the target's network configuration"),
                );
                out.pairs.push(BridgePair {
                    source: bridge.into(),
                    target: None,
                    nics: keys,
                });
                continue;
            }
            Ok(l) => l.iter().find(|i| i.iface == bridge),
        };
        let Some(t) = found else {
            let have: Vec<&str> = tgt
                .bridges
                .as_ref()
                .map(|l| l.iter().map(|i| i.iface.as_str()).collect())
                .unwrap_or_default();
            out.checks.push(
                Check::fail(
                    name,
                    format!(
                        "{list}: the target has no bridge {bridge} (it has {})",
                        have.join(", ")
                    ),
                )
                .with_fix(format!(
                    "create bridge {bridge} on the target, or move the interface to one it has"
                )),
            );
            out.pairs.push(BridgePair {
                source: bridge.into(),
                target: None,
                nics: keys,
            });
            continue;
        };
        out.pairs.push(BridgePair {
            source: bridge.into(),
            target: Some(t.iface.clone()),
            nics: keys,
        });
        let mut notes: Vec<String> = Vec::new();
        let tagged = group.iter().any(|n| n.tag.is_some() || n.trunks.is_some());
        if tagged && !is_vnet(t) {
            let src_aware = src
                .bridges
                .as_ref()
                .ok()
                .and_then(|l| l.iter().find(|i| i.iface == bridge))
                .and_then(|i| i.bridge_vlan_aware);
            let tgt_aware = t.bridge_vlan_aware.unwrap_or(false);
            if src_aware == Some(true) && !tgt_aware {
                notes.push(format!(
                    "{bridge} is VLAN-aware on the source and not on the target, so PVE would build a per-VLAN bridge there for the tagged interface"
                ));
            }
        }
        let mtu = |l: &Read<Vec<NetworkIface>>| {
            l.as_ref()
                .ok()
                .and_then(|l| l.iter().find(|i| i.iface == bridge))
                .and_then(|i| i.mtu)
        };
        if let (Some(a), Some(b)) = (mtu(&src.bridges), t.mtu) {
            if a != b {
                notes.push(format!(
                    "MTU is {a} on the source's {bridge} and {b} on the target's"
                ));
            }
        }
        if group.iter().any(|n| n.firewall)
            && firewall_src == Some(true)
            && firewall_tgt == Some(false)
        {
            notes.push(
                "the guest's NIC has the firewall on and the target's cluster firewall is off"
                    .into(),
            );
        }
        if notes.is_empty() {
            out.checks.push(Check::pass(
                name,
                format!("{list} map to {} on the target", t.iface),
            ));
        } else {
            out.checks.push(Check::warn(
                name,
                format!("{list} map to {}, but {}", t.iface, notes.join("; ")),
            ));
        }
    }
    out
}

// ---- state ----

pub struct StateReads<'a> {
    pub src_state: &'a Read<crate::gather::GuestState>,
    pub config_lock: Option<&'a str>,
    pub inventory_ha: bool,
    /// Whether HA's resource list has an entry for the guest, in any state.
    pub ha_configured: &'a Read<bool>,
    pub replicated: bool,
    pub snapshots: &'a Read<Vec<String>>,
    pub vmid_free: &'a Read<bool>,
    pub vmid: u32,
    pub target_flag: Option<&'a str>,
}

pub fn state(r: &StateReads<'_>) -> Vec<Check> {
    let mut out = Vec::new();
    let lock = r
        .src_state
        .as_ref()
        .ok()
        .and_then(|s| s.lock.as_deref())
        .or(r.config_lock);
    out.push(match lock {
        Some(l) => Check::fail("lock", format!("the guest is locked ({l}): PVE refuses to move a locked guest"))
            .with_fix(if l == "migrate" {
                "a failed or finished migration left the lock; unlock it from the host once nothing is moving it"
            } else {
                "wait for the operation holding the lock to end, then run the check again"
            }),
        None => Check::pass("lock", "no lock on the guest"),
    });
    // PVE refuses a guest with any HA resource entry, `ignored` included, and
    // the status field `ha.managed` is 0 for `ignored`: the resource list is
    // the authority.
    let ha = r.src_state.as_ref().is_ok_and(|s| s.ha) || r.inventory_ha;
    out.push(match (ha, r.ha_configured) {
        (true, _) | (_, Ok(true)) => Check::fail(
            "ha",
            "the guest is configured in PVE's HA manager (in any state, `ignored` too), and PVE does not move such a guest to another cluster",
        )
        .with_fix("remove it from HA (`ha-manager remove`), then move it"),
        (false, Ok(false)) => Check::pass("ha", "no HA resource entry for the guest"),
        (false, Err(e)) => Check::fail(
            "ha",
            format!("whether the guest is configured for HA could not be read: {e}"),
        )
        .with_fix("give the inventory token Sys.Audit on /, which GET /cluster/ha/resources needs"),
    });
    out.push(if r.replicated {
        Check::fail(
            "replication",
            "a replication job covers the guest; PVE refuses to move a replicated guest remotely",
        )
        .with_fix("remove the replication job (`pvesr delete`), then move it")
    } else {
        Check::pass("replication", "no replication job")
    });
    out.push(match r.snapshots {
        Ok(s) if s.is_empty() => Check::pass("snapshots", "the guest has no snapshots"),
        Ok(s) => Check::fail(
            "snapshots",
            format!(
                "the guest has {} snapshot(s) ({}); PVE does not move snapshots to another cluster",
                s.len(),
                s.join(", ")
            ),
        )
        .with_fix("delete the snapshots (or restore them to a clone you keep), then move it"),
        Err(e) => Check::fail(
            "snapshots",
            format!("the snapshots could not be listed: {e}"),
        ),
    });
    out.push(match r.vmid_free {
        Ok(true) => Check::pass("vmid", format!("VMID {} is free on the target", r.vmid)),
        Ok(false) => Check::fail(
            "vmid",
            format!("VMID {} is already in use on the target", r.vmid),
        )
        .with_fix("choose another target, or free the VMID there"),
        Err(e) => Check::fail(
            "vmid",
            format!(
                "whether VMID {} is free on the target could not be checked: {e}",
                r.vmid
            ),
        ),
    });
    out.push(match r.target_flag {
        Some(why) => Check::fail(
            "target-reliable",
            format!("the target is flagged unreliable: {why}"),
        )
        .with_fix("wait for the flag to clear, or acknowledge it"),
        // The unreliable-host flag (design section 3) is not built yet; the
        // server passes its reason here once it exists.
        None => Check::pass("target-reliable", "the target carries no unreliable flag"),
    });
    out
}

// ---- privileges ----

/// One privilege the migration needs, and whether the token holds it.
pub struct Need {
    pub path: String,
    /// One privilege, or several of which PVE wants any one (`a|b`).
    pub privilege: String,
    /// Which part of the move needs it, for the reason.
    pub what: String,
    pub held: Read<bool>,
}

/// The tags rule of the `config` step (`assert_tag_permissions`,
/// GuestHelpers.pm:314-347, with `get_allowed_tags` 271-308): for a token
/// without Sys.Modify on `/`, a tag passes unless it is in `registered-tags`
/// or `user-tag-access` does not allow it. `opts` is the target's
/// `GET /cluster/options`, read with the token that will set the tags.
pub fn tags(tags: &[String], opts: &Read<Value>) -> Check {
    let fix = "remove the tag from the guest, or give the target's migration token Sys.Modify on /, or change the target's datacenter tag options";
    let opts = match opts {
        Ok(o) => o,
        Err(e) => {
            return Check::warn(
                "tags",
                format!(
                    "the guest has tags ({}) and the target's tag rules could not be read, so whether the token may set them is unknown: {e}",
                    tags.join(", ")
                ),
            )
        }
    };
    let list = |v: Option<&Value>| -> Vec<String> {
        match v {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            Some(Value::String(s)) => s
                .split(';')
                .filter(|t| !t.is_empty())
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        }
    };
    let registered = list(opts.get("registered-tags"));
    if let Some(t) = tags.iter().find(|t| registered.contains(t)) {
        return Check::fail(
            "tags",
            format!("the tag `{t}` is registered on the target, and setting it needs Sys.Modify on / (`registered-tags`)"),
        )
        .with_fix(fix);
    }
    // The object form, or the property string it is stored as.
    let (allow, allow_list): (Option<String>, Vec<String>) = match opts.get("user-tag-access") {
        Some(Value::Object(o)) => (
            o.get("user-allow")
                .and_then(Value::as_str)
                .map(str::to_string),
            list(o.get("user-allow-list")),
        ),
        Some(Value::String(s)) => (
            crate::volumes::prop(s, "user-allow").map(str::to_string),
            list(
                crate::volumes::prop(s, "user-allow-list")
                    .map(|l| Value::String(l.to_string()))
                    .as_ref(),
            ),
        ),
        _ => (None, Vec::new()),
    };
    let missing: Vec<&String> = tags.iter().filter(|t| !allow_list.contains(t)).collect();
    let names = |m: &[&String]| m.iter().map(|t| t.as_str()).collect::<Vec<_>>().join(", ");
    match allow.as_deref() {
        None | Some("free") => Check::pass("tags", "the target allows any tag that is not registered"),
        Some("list" | "existing") if missing.is_empty() => {
            Check::pass("tags", "every tag is in the target's allowed list")
        }
        Some("list") => Check::fail(
            "tags",
            format!("the target allows only the tags of its allow list, and these are not in it: {}", names(&missing)),
        )
        .with_fix(fix),
        // `allowed-tags` is `get_allowed_tags` for the token that made the
        // call (Cluster.pm:821-822), PVE's own set: the list plus the tags of
        // the guests that token can see, minus the registered ones.
        Some("existing") if opts.get("allowed-tags").is_some() => {
            let allowed = list(opts.get("allowed-tags"));
            let not_allowed: Vec<&String> = tags.iter().filter(|t| !allowed.contains(t)).collect();
            if not_allowed.is_empty() {
                Check::pass("tags", "every tag is one the target's token may set (`allowed-tags`)")
            } else {
                Check::fail(
                    "tags",
                    format!("the target allows only tags that its guests already use or its list names, and these are neither: {}", names(&not_allowed)),
                )
                .with_fix(fix)
            }
        }
        Some("existing") => Check::warn(
            "tags",
            format!("the target allows only tags that its guests already use or its list names; whether {} is one of them cannot be told from here", names(&missing)),
        ),
        Some("none") => Check::fail("tags", "the target does not let users set tags (`user-allow` is none)").with_fix(fix),
        Some(other) => Check::warn("tags", format!("the target's tag rule `{other}` is not one Concord knows")),
    }
}

pub fn privileges(name: &str, side: &str, needs: &[Need], token: &Result<(), String>) -> Check {
    if let Err(why) = token {
        return Check::fail(name, why.clone()).with_fix(
            "create the migration token as docs/DEPLOY.md describes and add its secret to the secrets file",
        );
    }
    let mut missing = Vec::new();
    let mut unread = Vec::new();
    for n in needs {
        match &n.held {
            Ok(true) => {}
            Ok(false) => missing.push(format!(
                "{} on {} ({})",
                n.privilege.replace('|', " or "),
                n.path,
                n.what
            )),
            Err(e) => unread.push(format!(
                "{} on {}: {e}",
                n.privilege.replace('|', " or "),
                n.path
            )),
        }
    }
    if !unread.is_empty() {
        return Check::fail(
            name,
            format!(
                "the {side}'s migration token's permissions could not be read ({})",
                unread.join("; ")
            ),
        );
    }
    if missing.is_empty() {
        let list: Vec<String> = needs
            .iter()
            .map(|n| format!("{} on {}", n.privilege.replace('|', " or "), n.path))
            .collect();
        return Check::pass(
            name,
            format!("the {side}'s migration token holds {}", list.join(", ")),
        );
    }
    Check::fail(
        name,
        format!("the {side}'s migration token lacks {}", missing.join(", ")),
    )
    .with_fix(format!(
        "grant the missing privilege(s) to the {side}'s migration token on those paths (`pveum acl modify PATH --tokens TOKENID --roles ROLE`)"
    ))
}

pub fn overall(checks: &[Check]) -> bool {
    !checks.iter().any(|c| c.status == Status::Fail)
}
