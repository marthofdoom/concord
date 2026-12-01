//! One host's reading, taken and then turned into samples and events. The
//! taking is I/O and the turning is not, so the rules (what counts as a
//! reboot, when an agent outage is news, how a disk counter becomes a delta)
//! are tested without a network.

use std::collections::HashMap;
use std::time::Duration;

use concord_core::agent::{HostFacts, Psi};
use concord_core::pressure::{
    event, GuestPsi, GuestSample, HostEvent, HostPsi, HostSample, PsiAvg,
};
use concord_pve::{api_path, Method, NodeStatusInfo, PveApi};
use serde_json::Value;

use super::SamplerHost;

/// Longest error text kept in an event.
const MAX_WHY: usize = 200;
/// Uptime may be this much short of what elapsed time predicts before it is
/// called a reset: the agent and PVE read different clocks to the second.
const UPTIME_SLACK: f64 = 30.0;
/// Bytes in a KSM page, for hosts whose only source is the agent.
const PAGE: u64 = 4096;

/// Where host facts come from; the host agent in production.
#[async_trait::async_trait]
pub trait ReportSource: Send + Sync {
    async fn report(&self) -> Result<HostFacts, String>;
}

pub enum AgentOutcome {
    NotConfigured(String),
    Ok(Box<HostFacts>),
    Failed(String),
}

/// One guest as PVE's list shows it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RawGuest {
    pub vmid: u32,
    pub running: bool,
    pub cpu: Option<f64>,
    pub mem: Option<u64>,
    pub maxmem: Option<u64>,
    pub disk_read: Option<u64>,
    pub disk_write: Option<u64>,
    pub psi: GuestPsi,
}

/// What one host answered this tick.
pub struct Collected {
    pub agent: AgentOutcome,
    pub node: Result<Box<NodeStatusInfo>, String>,
    pub guests: Result<Vec<RawGuest>, String>,
}

impl Collected {
    pub fn timed_out(d: Duration) -> Self {
        let why = format!("no answer within {}s", d.as_secs());
        Collected {
            agent: AgentOutcome::Failed(why.clone()),
            node: Err(why.clone()),
            guests: Err(why),
        }
    }
}

fn clean(e: impl std::fmt::Display) -> String {
    e.to_string()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_WHY)
        .collect()
}

fn num(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
    .filter(|f| f.is_finite())
}

fn count(v: Option<&Value>) -> Option<u64> {
    num(v).filter(|f| *f >= 0.0).map(|f| f as u64)
}

/// The guests of `kind` (`qemu` or `lxc`) under `node`. PVE documents LXC's
/// pressure fields as numbers and sends strings; both are read.
async fn list(pve: &dyn PveApi, node: &str, kind: &str) -> Result<Vec<RawGuest>, String> {
    let path = api_path(&["nodes", node, kind]).map_err(clean)?;
    let v = pve.request(Method::Get, &path, &[]).await.map_err(clean)?;
    let Value::Array(items) = v else {
        return Err(format!("{kind} list is not a list"));
    };
    let mut out = Vec::new();
    for it in &items {
        let Some(vmid) = count(it.get("vmid")).and_then(|v| u32::try_from(v).ok()) else {
            continue;
        };
        let template = match it.get("template") {
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
            Some(Value::String(s)) => s == "1",
            _ => false,
        };
        let g = |k: &str| num(it.get(k));
        out.push(RawGuest {
            vmid,
            running: !template && it.get("status").and_then(Value::as_str) == Some("running"),
            cpu: g("cpu"),
            mem: count(it.get("mem")),
            maxmem: count(it.get("maxmem")),
            disk_read: count(it.get("diskread")),
            disk_write: count(it.get("diskwrite")),
            psi: GuestPsi {
                cpu_some: g("pressurecpusome"),
                cpu_full: g("pressurecpufull"),
                memory_some: g("pressurememorysome"),
                memory_full: g("pressurememoryfull"),
                io_some: g("pressureiosome"),
                io_full: g("pressureiofull"),
            },
        });
    }
    Ok(out)
}

/// Reads one host. The calls run together; each fails on its own.
pub async fn collect(h: &SamplerHost, node: Option<&str>) -> Collected {
    let agent = async {
        match &h.agent {
            Err(why) => AgentOutcome::NotConfigured(why.clone()),
            Ok(a) => match a.report().await {
                Ok(f) => AgentOutcome::Ok(Box::new(f)),
                Err(e) => AgentOutcome::Failed(clean(e)),
            },
        }
    };
    let Some(node) = node else {
        let no = "the inventory has not found this host's node yet".to_string();
        return Collected {
            agent: agent.await,
            node: Err(no.clone()),
            guests: Err(no),
        };
    };
    let status = async { h.pve.node_status(node).await.map(Box::new).map_err(clean) };
    // Both lists or neither: one without the other would make half the
    // guests look stopped.
    let guests = async {
        let (q, l) = tokio::join!(list(&*h.pve, node, "qemu"), list(&*h.pve, node, "lxc"));
        let mut all = q?;
        all.extend(l?);
        Ok(all)
    };
    let (agent, node, guests) = tokio::join!(agent, status, guests);
    Collected {
        agent,
        node,
        guests,
    }
}

/// Per-host memory between ticks.
#[derive(Debug, Default)]
pub struct HostState {
    pub boot_id: Option<String>,
    /// The last uptime read and when.
    pub uptime: Option<(f64, u64)>,
    /// `None` until the agent has been seen either way.
    pub agent_ok: Option<bool>,
    pub no_agent_recorded: bool,
    /// Disk counters per guest at the last tick, for deltas.
    pub(super) disks: HashMap<u32, (u64, u64)>,
}

/// What a tick produced.
#[derive(Debug, Default)]
pub struct Tick {
    pub sample: Option<HostSample>,
    pub guests: Vec<GuestSample>,
    pub events: Vec<HostEvent>,
    pub warnings: Vec<String>,
}

fn psi_avg(p: Option<&Psi>) -> PsiAvg {
    let Some(p) = p else {
        return PsiAvg::default();
    };
    PsiAvg {
        some_avg10: Some(p.some.avg10),
        some_avg60: Some(p.some.avg60),
        full_avg10: p.full.as_ref().map(|f| f.avg10),
        full_avg60: p.full.as_ref().map(|f| f.avg60),
    }
}

/// Why `uptime` after `prev` is a reboot, if it is.
fn rebooted(st: &HostState, boot_id: Option<&str>, uptime: Option<f64>, at: u64) -> Option<String> {
    if let (Some(a), Some(b)) = (st.boot_id.as_deref(), boot_id) {
        if a != b {
            return Some("the kernel's boot id changed".into());
        }
        // The same boot id is the same boot, whatever uptime says.
        return None;
    }
    let ((prev, prev_at), now) = (st.uptime?, uptime?);
    let expected = prev + at.saturating_sub(prev_at) as f64;
    (now + UPTIME_SLACK < expected).then(|| {
        format!(
            "uptime went from {} s to {} s",
            prev.round() as u64,
            now.round() as u64
        )
    })
}

/// Turns one host's answers into what to record, updating `st`.
pub fn build(st: &mut HostState, got: Collected, at: u64) -> Tick {
    let mut out = Tick::default();

    // The agent's own news.
    match &got.agent {
        AgentOutcome::NotConfigured(why) => {
            if !st.no_agent_recorded {
                st.no_agent_recorded = true;
                out.events.push(HostEvent {
                    t: at,
                    kind: event::NO_AGENT.into(),
                    detail: format!("host pressure is not available: {why}"),
                });
            }
        }
        AgentOutcome::Ok(_) => {
            if st.agent_ok == Some(false) {
                out.events.push(HostEvent {
                    t: at,
                    kind: event::AGENT_UP.into(),
                    detail: "the host agent answers again".into(),
                });
            }
            st.agent_ok = Some(true);
        }
        AgentOutcome::Failed(why) => {
            if st.agent_ok != Some(false) {
                out.events.push(HostEvent {
                    t: at,
                    kind: event::AGENT_DOWN.into(),
                    detail: format!("the host agent did not answer: {why}"),
                });
            }
            st.agent_ok = Some(false);
        }
    }

    // The host's own reading, from whichever sources answered.
    let facts = match &got.agent {
        AgentOutcome::Ok(f) => Some(f.as_ref()),
        _ => None,
    };
    let node = got.node.as_ref().ok();
    if facts.is_some() || node.is_some() {
        let mut s = HostSample {
            t: at,
            ..HostSample::default()
        };
        if let Some(f) = facts {
            s.psi = HostPsi {
                cpu: psi_avg(f.pressure.cpu.as_ref()),
                memory: psi_avg(f.pressure.memory.as_ref()),
                io: psi_avg(f.pressure.io.as_ref()),
            };
            s.mem_total = f.mem_total_bytes;
            s.mem_avail = f.mem_available_bytes;
            s.ksm_shared = f.ksm_pages_shared.map(|p| p.saturating_mul(PAGE));
            s.arc_size = f.zfs_arc.as_ref().map(|a| a.size);
            s.arc_max = f.zfs_arc.as_ref().map(|a| a.c_max);
            s.threads = Some(f.cpu.threads).filter(|t| *t > 0);
            s.uptime_secs = f.uptime_secs;
            s.boot_id = f.boot_id.clone();
        }
        if let Some(n) = node {
            s.mem_total = s.mem_total.or(Some(n.memory.total));
            s.mem_avail = s.mem_avail.or(n.memory.available);
            // PVE's figure is bytes already.
            s.ksm_shared = n.ksm.as_ref().map(|k| k.shared).or(s.ksm_shared);
            s.threads = s.threads.or_else(|| n.cpuinfo.as_ref().map(|c| c.cpus));
            s.uptime_secs = s.uptime_secs.or(n.uptime.map(|u| u as f64));
        }
        if let Some(why) = rebooted(st, s.boot_id.as_deref(), s.uptime_secs, at) {
            out.events.push(HostEvent {
                t: at,
                kind: event::REBOOT.into(),
                detail: why,
            });
        }
        if s.boot_id.is_some() {
            st.boot_id = s.boot_id.clone();
        }
        if let Some(u) = s.uptime_secs {
            st.uptime = Some((u, at));
        }
        out.sample = Some(s);
    }
    if let Err(e) = &got.node {
        out.warnings.push(format!("node status: {e}"));
    }

    // Guests: running ones only, with disk counters turned into deltas.
    match got.guests {
        Ok(list) => {
            let mut seen = HashMap::new();
            for g in list.iter().filter(|g| g.running) {
                let delta = |now: Option<u64>, prev: Option<u64>| match (now, prev) {
                    // A counter that went down was reset (the guest restarted):
                    // no delta is better than a wrong one.
                    (Some(n), Some(p)) if n >= p => Some(n - p),
                    _ => None,
                };
                let prev = st.disks.get(&g.vmid).copied();
                if let (Some(r), Some(w)) = (g.disk_read, g.disk_write) {
                    seen.insert(g.vmid, (r, w));
                }
                out.guests.push(GuestSample {
                    t: at,
                    vmid: g.vmid,
                    cpu: g.cpu,
                    mem: g.mem,
                    maxmem: g.maxmem,
                    psi: g.psi,
                    disk_read: delta(g.disk_read, prev.map(|p| p.0)),
                    disk_write: delta(g.disk_write, prev.map(|p| p.1)),
                });
            }
            st.disks = seen;
        }
        Err(e) => {
            // A delta across a gap would claim the gap's traffic for one sample.
            st.disks.clear();
            out.warnings.push(format!("guest lists: {e}"));
        }
    }
    out
}
