//! The pressure sampler (CON-35): every few seconds it reads each host's
//! pressure (PSI), memory and ARC, and each running guest's CPU, memory, PSI
//! and disk traffic, and keeps them in the state store for the balancer and
//! the console to read.
//!
//! Where the numbers come from, and why:
//! - Guests: PVE's own guest lists (`/nodes/{n}/{qemu,lxc}`), which carry CPU,
//!   memory and, from 9.2, PSI, for every guest in one call; LXC's also carry
//!   disk counters, QEMU's do not (see `collect::parse_list`). The inventory
//!   poller does not keep those fields, and asking it to would put this work
//!   inside its all-or-nothing cycle, so the sampler makes the list calls
//!   itself. That is three PVE calls per host per tick (the two lists and the
//!   node status), on top of the inventory poller's own lists; PVE forwards
//!   the QEMU list to pvedaemon, which loads every VM's config, so at 15
//!   seconds it is a few percent of one core on a busy host, which is why the
//!   interval is configurable. Reusing the poller's lists would not remove
//!   them: it keeps neither the pressure nor the CPU fields.
//! - Hosts: the host agent's `/v1/host/report` for PSI, ARC and boot id (PVE's
//!   node status has none of them), and PVE's node status for what the agent
//!   cannot be asked when it is down (memory, KSM, uptime). A host with no
//!   agent has no host PSI, and the reason is recorded once, as an event.
//!
//! The history is its own database file with a size budget, and sampling
//! pauses when the state filesystem runs low, so it can never be what fills
//! the disk the OCI update records live on.

mod api;
mod collect;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use concord_config::Config;
use concord_core::pressure::{event, GuestSample, HostEvent, HostSample};
use concord_core::HostKind;
use concord_inventory::InventoryHandle;
use concord_oci::update::HttpAgent;
use concord_pve::PveApi;
use concord_store::{free_space, SampleStore};
use futures_util::future::join_all;
use tokio::task::JoinHandle;

pub use api::{routes, unavailable_routes};
pub use collect::{Collected, ReportSource};

use collect::{build, HostState};

use crate::agents::AgentDirectory;

/// Per agent call; a dark host must not hold the tick.
const AGENT_TIMEOUT: Duration = Duration::from_secs(5);
/// Everything one host's tick may take.
const HOST_DEADLINE: Duration = Duration::from_secs(10);
/// How often retention and the size budget are applied (on their own task).
const PRUNE_EVERY: Duration = Duration::from_secs(600);

/// The host's agent, looked up at each tick: an agent enrolled while the server
/// runs is used from the next one.
pub type AgentLookup = Arc<dyn Fn() -> Result<Arc<dyn ReportSource>, String> + Send + Sync>;

/// A lookup that always gives `agent`.
pub fn fixed_agent(agent: Result<Arc<dyn ReportSource>, String>) -> AgentLookup {
    Arc::new(move || agent.clone())
}

/// One host the sampler reads.
pub struct SamplerHost {
    pub name: String,
    pub pve: Arc<dyn PveApi>,
    /// Why there is no agent to ask, when there is none.
    pub agent: AgentLookup,
}

struct HttpReport(Arc<HttpAgent>);

#[async_trait::async_trait]
impl ReportSource for HttpReport {
    async fn report(&self) -> Result<concord_core::agent::HostFacts, String> {
        self.0.host_report().await.map_err(|e| e.to_string())
    }
}

/// An appliance's host facts, through the client it is inventoried with: the board serves them
/// under `/v1/host/report` inside the `{"data": ...}` envelope its client unwraps (design 29.6),
/// the same facts the host agent of a PVE host serves bare. So the board gets its PSI sampled
/// like any host, with the inventory token and the pinned certificate, and no host agent.
struct BoardReport(Arc<dyn PveApi>);

#[async_trait::async_trait]
impl ReportSource for BoardReport {
    async fn report(&self) -> Result<concord_core::agent::HostFacts, String> {
        let read = self
            .0
            .request(concord_pve::Method::Get, "/host/report", &[]);
        let v = tokio::time::timeout(AGENT_TIMEOUT, read)
            .await
            .map_err(|_| format!("no answer within {}s", AGENT_TIMEOUT.as_secs()))?
            .map_err(|e| e.to_string())?;
        serde_json::from_value(v).map_err(|e| format!("host report: {e}"))
    }
}

/// The sampler's view of every configured host. `clients` is what the
/// inventory polls with, in config order. Agents are the directory's, so an
/// enrolled host has one as a configured one does.
pub fn hosts(
    config: &Config,
    agents: &Arc<AgentDirectory>,
    clients: &[(String, Arc<dyn PveApi>)],
) -> Vec<SamplerHost> {
    config
        .hosts
        .iter()
        .filter_map(|h| {
            let (_, pve) = clients.iter().find(|(n, _)| *n == h.name)?;
            if h.kind == HostKind::Appliance {
                let board = Arc::new(BoardReport(pve.clone())) as Arc<dyn ReportSource>;
                return Some(SamplerHost {
                    name: h.name.clone(),
                    pve: pve.clone(),
                    agent: fixed_agent(Ok(board)),
                });
            }
            let (name, agents) = (h.name.clone(), agents.clone());
            Some(SamplerHost {
                name: h.name.clone(),
                pve: pve.clone(),
                agent: Arc::new(move || {
                    agents
                        .agent(&name, AGENT_TIMEOUT)
                        .map(|a| Arc::new(HttpReport(a)) as Arc<dyn ReportSource>)
                }),
            })
        })
        .collect()
}

/// Where the sampler looks for free disk: the bytes available to it.
pub type SpaceProbe = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// Sampling stops under `min_free` bytes available and resumes at a quarter
/// more, so a disk hovering at the line does not flap.
struct Floor {
    min_free: u64,
    probe: SpaceProbe,
}

pub struct Sampler {
    hosts: Vec<SamplerHost>,
    inventory: InventoryHandle,
    store: Arc<SampleStore>,
    interval: Duration,
    /// One host's whole turn, never longer than the interval: a dark host must
    /// not make the others' samples late.
    deadline: Duration,
    state: HashMap<String, HostState>,
    floor: Option<Floor>,
    paused: bool,
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Sampler {
    pub fn new(
        hosts: Vec<SamplerHost>,
        inventory: InventoryHandle,
        store: Arc<SampleStore>,
        interval: Duration,
    ) -> Self {
        let deadline = HOST_DEADLINE
            .min(interval.saturating_sub(Duration::from_secs(1)))
            .max(Duration::from_secs(1));
        Sampler {
            hosts,
            inventory,
            store,
            interval,
            deadline,
            state: HashMap::new(),
            floor: None,
            paused: false,
        }
    }

    /// Pauses sampling while `probe` reports fewer than `min_free` bytes.
    pub fn with_floor(mut self, min_free: u64, probe: SpaceProbe) -> Self {
        self.floor = Some(Floor { min_free, probe });
        self
    }

    /// The probe for the filesystem holding `dir`.
    pub fn probe_of(dir: PathBuf) -> SpaceProbe {
        Arc::new(move || free_space(&dir).map(|f| f.avail))
    }

    /// Samples forever, one tick per interval, with retention on its own task
    /// so a long prune can never delay a tick. A tick that overruns delays the
    /// next rather than overlapping it.
    pub fn spawn(mut self) -> (JoinHandle<()>, JoinHandle<()>) {
        let store = self.store.clone();
        let prune = tokio::spawn(async move {
            let mut every = tokio::time::interval(PRUNE_EVERY);
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                every.tick().await;
                retention(store.clone(), now()).await;
            }
        });
        let ticks = tokio::spawn(async move {
            let mut every = tokio::time::interval(self.interval);
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                every.tick().await;
                self.tick(now()).await;
            }
        });
        (ticks, prune)
    }

    /// Whether the disk lets the sampler write, recording the change of
    /// answer as an event on every host (and in the log) when there is one.
    /// Returns the events to record when the answer changed.
    fn check_space(&mut self, at: u64) -> Vec<(String, HostEvent)> {
        let Some(f) = &self.floor else {
            return Vec::new();
        };
        // An unreadable filesystem is not a reason to stop.
        let Some(avail) = (f.probe)() else {
            return Vec::new();
        };
        let mb = |b: u64| b / (1 << 20);
        let (kind, detail) = if !self.paused && avail < f.min_free {
            self.paused = true;
            tracing::warn!(
                avail_mb = mb(avail),
                floor_mb = mb(f.min_free),
                "sampler: the state filesystem is low on space, pressure sampling is paused"
            );
            (
                event::SAMPLES_PAUSED,
                format!(
                    "pressure sampling paused: {} MB free on the state filesystem, under the {} MB floor (samples_min_free_mb)",
                    mb(avail),
                    mb(f.min_free)
                ),
            )
        } else if self.paused && avail >= f.min_free.saturating_add(f.min_free / 4) {
            self.paused = false;
            tracing::info!(
                avail_mb = mb(avail),
                "sampler: free space is back, resuming"
            );
            (
                event::SAMPLES_RESUMED,
                format!("pressure sampling resumed: {} MB free", mb(avail)),
            )
        } else {
            return Vec::new();
        };
        self.hosts
            .iter()
            .map(|h| {
                (
                    h.name.clone(),
                    HostEvent {
                        t: at,
                        kind: kind.into(),
                        detail: detail.clone(),
                    },
                )
            })
            .collect()
    }

    /// One pass over every host at time `at`.
    pub async fn tick(&mut self, at: u64) {
        // Node names come from the inventory: it is what knows them, and
        // until its first cycle there is nothing to sample against.
        let Some(snap) = self.inventory.current() else {
            return;
        };
        let nodes: HashMap<&str, Option<&str>> = snap
            .hosts
            .iter()
            .map(|h| (h.name.as_str(), h.node.as_deref()))
            .collect();
        for (host, e) in self.check_space(at) {
            if let Err(e) = self.write(&host, None, Vec::new(), vec![e]).await {
                tracing::warn!(%host, error = %e, "sampler: cannot record the pause");
            }
        }
        if self.paused {
            return;
        }
        let mono = Instant::now();
        let deadline = self.deadline;
        let jobs = self.hosts.iter().map(|h| {
            let node = nodes.get(h.name.as_str()).copied().flatten();
            async move {
                let got = tokio::time::timeout(deadline, collect::collect(h, node))
                    .await
                    .unwrap_or_else(|_| Collected::timed_out(deadline, &(h.agent)()));
                (h.name.clone(), got)
            }
        });
        let collected = join_all(jobs).await;

        for (name, got) in collected {
            if !self.state.contains_key(&name) {
                let seeded = self.seed(&name);
                self.state.insert(name.clone(), seeded);
            }
            let Some(st) = self.state.get_mut(&name) else {
                continue;
            };
            let tick = build(st, got, at, mono);
            for w in &tick.warnings {
                tracing::warn!(host = %name, "sampler: {w}");
            }
            if let Err(e) = self
                .write(&name, tick.sample, tick.guests, tick.events)
                .await
            {
                tracing::warn!(host = %name, error = %e, "sampler: cannot record samples");
            }
        }
    }

    /// What a host's state is after a restart of Concord: from the history, so
    /// a reboot or an agent outage that happened while Concord was down is
    /// still seen as one.
    fn seed(&self, host: &str) -> HostState {
        let mut st = HostState::default();
        if let Ok(Some(s)) = self.store.latest_host_sample(host) {
            st.boot_id = s.boot_id;
            st.uptime = s.uptime_secs.map(|u| (u, collect::Mark::Wall(s.t)));
        }
        if let Ok(Some(e)) = self
            .store
            .last_host_event(host, &[event::AGENT_DOWN, event::AGENT_UP])
        {
            st.agent_ok = Some(e.kind == event::AGENT_UP);
        }
        if let Ok(Some(_)) = self.store.last_host_event(host, &[event::NO_AGENT]) {
            st.no_agent_recorded = true;
        }
        st
    }

    async fn write(
        &self,
        host: &str,
        sample: Option<HostSample>,
        guests: Vec<GuestSample>,
        events: Vec<HostEvent>,
    ) -> Result<(), String> {
        if sample.is_none() && guests.is_empty() && events.is_empty() {
            return Ok(());
        }
        let store = self.store.clone();
        let host = host.to_string();
        tokio::task::spawn_blocking(move || {
            store.record_tick(&host, sample.as_ref(), &guests, &events)
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
    }
}

/// Applies the retention and the size budget, off the sampling task.
pub(crate) async fn retention(store: Arc<SampleStore>, at: u64) {
    match tokio::task::spawn_blocking(move || store.prune_samples(at)).await {
        Ok(Ok(p)) => {
            let worked = p.raw_host + p.raw_guest + p.budget_rollups + p.budget_raw > 0;
            if worked {
                tracing::info!(
                    raw_host = p.raw_host,
                    raw_guest = p.raw_guest,
                    rollups = p.rollups_written,
                    budget_rollups = p.budget_rollups,
                    budget_raw = p.budget_raw,
                    "sampler: retention applied"
                );
            }
            if p.budget_rollups + p.budget_raw > 0 {
                tracing::warn!("sampler: the pressure history hit its size budget (samples_max_mb) and dropped its oldest data");
            }
        }
        Ok(Err(e)) => tracing::warn!(error = %e, "sampler: retention failed"),
        Err(e) => tracing::warn!(error = %e, "sampler: retention task failed"),
    }
}

#[cfg(test)]
mod tests;
