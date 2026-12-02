//! One host's reading, taken and then turned into samples and events. The
//! taking is I/O and the turning is not, so the rules (what counts as a
//! reboot, when an agent outage is news, how a disk counter becomes a delta)
//! are tested without a network.

use std::collections::HashMap;
use std::time::{Duration, Instant};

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
    /// What a host that ran out of time answered. `agent` is the host's agent
    /// as configured: one that was never set up did not "fail" to answer.
    pub fn timed_out<T>(d: Duration, agent: &Result<T, String>) -> Self {
        let why = format!("no answer within {}s", d.as_secs());
        Collected {
            agent: match agent {
                Err(not_configured) => AgentOutcome::NotConfigured(not_configured.clone()),
                Ok(_) => AgentOutcome::Failed(why.clone()),
            },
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
    parse_list(kind, &v)
}

/// The guests in one of PVE's lists. Facts that depend on the kind:
/// - QEMU's list has no disk counters (`diskread`/`diskwrite` come only from
///   `?full=1`, which asks every running QEMU for its block stats over QMP and
///   is far too slow to do every few seconds), so a VM's are absent here. LXC
///   has them.
/// - For a running VM PVE sends `0` for each pressure figure when it could not
///   read the cgroup, which is no different from a true zero. The same failure
///   also zeroes `memhost` (a live VM always has memory), so a running VM with
///   `memhost` 0 has no pressure figures rather than all-zero ones.
pub(super) fn parse_list(kind: &str, v: &Value) -> Result<Vec<RawGuest>, String> {
    let Value::Array(items) = v else {
        return Err(format!("{kind} list is not a list"));
    };
    let mut out = Vec::new();
    for it in items {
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
        let running = !template && it.get("status").and_then(Value::as_str) == Some("running");
        let unreadable = kind == "qemu" && running && count(it.get("memhost")) == Some(0);
        let p = |k: &str| g(k).filter(|_| !unreadable);
        out.push(RawGuest {
            vmid,
            running,
            cpu: g("cpu"),
            mem: count(it.get("mem")),
            maxmem: count(it.get("maxmem")),
            disk_read: count(it.get("diskread")),
            disk_write: count(it.get("diskwrite")),
            psi: GuestPsi {
                cpu_some: p("pressurecpusome"),
                cpu_full: p("pressurecpufull"),
                memory_some: p("pressurememorysome"),
                memory_full: p("pressurememoryfull"),
                io_some: p("pressureiosome"),
                io_full: p("pressureiofull"),
            },
        });
    }
    Ok(out)
}

/// Reads one host. The calls run together; each fails on its own.
pub async fn collect(h: &SamplerHost, node: Option<&str>) -> Collected {
    let agent = async {
        match (h.agent)() {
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

/// When an uptime was read. Within one run of Concord that is a monotonic
/// instant, which a step of the system clock (NTP, a resume) cannot move; only
/// the reading seeded from the history after a restart has no instant to give
/// and falls back to wall time.
#[derive(Clone, Copy, Debug)]
pub enum Mark {
    Wall(u64),
    Mono(Instant),
}

/// Per-host memory between ticks.
#[derive(Debug, Default)]
pub struct HostState {
    pub boot_id: Option<String>,
    /// The last uptime read and when.
    pub uptime: Option<(f64, Mark)>,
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
fn rebooted(
    st: &HostState,
    boot_id: Option<&str>,
    uptime: Option<f64>,
    at: u64,
    mono: Instant,
) -> Option<String> {
    if let (Some(a), Some(b)) = (st.boot_id.as_deref(), boot_id) {
        if a != b {
            return Some("the kernel's boot id changed".into());
        }
        // The same boot id is the same boot, whatever uptime says.
        return None;
    }
    let ((prev, mark), now) = (st.uptime?, uptime?);
    let elapsed = match mark {
        Mark::Wall(w) => at.saturating_sub(w) as f64,
        Mark::Mono(i) => mono.saturating_duration_since(i).as_secs_f64(),
    };
    (now + UPTIME_SLACK < prev + elapsed).then(|| {
        format!(
            "uptime went from {} s to {} s",
            prev.round() as u64,
            now.round() as u64
        )
    })
}

/// Turns one host's answers into what to record, updating `st`. `at` is the
/// wall time of the tick (what is stored), `mono` the same moment on the
/// monotonic clock (what elapsed time is measured with).
pub fn build(st: &mut HostState, got: Collected, at: u64, mono: Instant) -> Tick {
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
            // The saved bytes (`pages_sharing`), the counter PVE reports too.
            s.ksm_shared = f.ksm_saved_bytes;
            s.arc_size = f.zfs_arc.as_ref().map(|a| a.size);
            s.arc_max = f.zfs_arc.as_ref().map(|a| a.c_max);
            s.threads = Some(f.cpu.threads).filter(|t| *t > 0);
            s.uptime_secs = f.uptime_secs;
            s.boot_id = f.boot_id.clone();
        }
        if let Some(n) = node {
            s.mem_total = s.mem_total.or(Some(n.memory.total));
            s.mem_avail = s.mem_avail.or(n.memory.available);
            // Bytes already, and the same counter as the agent's.
            s.ksm_shared = n.ksm.as_ref().map(|k| k.shared).or(s.ksm_shared);
            s.threads = s.threads.or_else(|| n.cpuinfo.as_ref().map(|c| c.cpus));
            s.uptime_secs = s.uptime_secs.or(n.uptime.map(|u| u as f64));
        }
        if let Some(why) = rebooted(st, s.boot_id.as_deref(), s.uptime_secs, at, mono) {
            out.events.push(HostEvent {
                t: at,
                kind: event::REBOOT.into(),
                detail: why,
            });
            // This boot is now recorded. Forget the old boot id, or the agent
            // coming back with the new one would record the same reboot again.
            st.boot_id = None;
        }
        if s.boot_id.is_some() {
            st.boot_id = s.boot_id.clone();
        }
        if let Some(u) = s.uptime_secs {
            st.uptime = Some((u, Mark::Mono(mono)));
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
