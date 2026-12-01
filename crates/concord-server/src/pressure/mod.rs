//! The pressure sampler (CON-35): every few seconds it reads each host's
//! pressure (PSI), memory and ARC, and each running guest's CPU, memory, PSI
//! and disk traffic, and keeps them in the state store for the balancer and
//! the console to read.
//!
//! Where the numbers come from, and why:
//! - Guests: PVE's own guest lists (`/nodes/{n}/{qemu,lxc}`), which carry CPU,
//!   memory, disk counters and, from 9.2, PSI, for every guest in one call.
//!   The inventory poller does not keep those fields, and asking it to would
//!   put this work inside its all-or-nothing cycle, so the sampler makes the
//!   two list calls itself: cheap, read-only, and one failing leaves the
//!   other host's samples alone.
//! - Hosts: the host agent's `/v1/host/report` for PSI, ARC and boot id (PVE's
//!   node status has none of them), and PVE's node status for what the agent
//!   cannot be asked when it is down (memory, KSM, uptime). A host with no
//!   agent has no host PSI, and the reason is recorded once, as an event.

mod api;
mod collect;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use concord_config::{Config, Secrets};
use concord_core::pressure::{event, GuestSample, HostEvent, HostSample};
use concord_inventory::InventoryHandle;
use concord_oci::update::HttpAgent;
use concord_pve::PveApi;
use concord_store::Store;
use futures_util::future::join_all;
use tokio::task::JoinHandle;

pub use api::routes;
pub use collect::{Collected, ReportSource};

use collect::{build, HostState};

/// Per agent call; a dark host must not hold the tick.
const AGENT_TIMEOUT: Duration = Duration::from_secs(5);
/// Everything one host's tick may take.
const HOST_DEADLINE: Duration = Duration::from_secs(10);
/// How often retention is applied.
const PRUNE_EVERY: u64 = 3600;

/// One host the sampler reads.
pub struct SamplerHost {
    pub name: String,
    pub pve: Arc<dyn PveApi>,
    /// Why there is no agent to ask, when there is none.
    pub agent: Result<Arc<dyn ReportSource>, String>,
}

struct HttpReport(HttpAgent);

#[async_trait::async_trait]
impl ReportSource for HttpReport {
    async fn report(&self) -> Result<concord_core::agent::HostFacts, String> {
        self.0.host_report().await.map_err(|e| e.to_string())
    }
}

/// The agent of a host with one configured, as OCI updates already reach it.
fn agent_of(
    cfg: &concord_config::HostConfig,
    secrets: &Secrets,
) -> Result<Arc<dyn ReportSource>, String> {
    let Some((url, fp)) = cfg
        .updates
        .as_ref()
        .and_then(|u| u.agent_url.as_ref().zip(u.agent_fingerprint.as_ref()))
    else {
        return Err(
            "no host agent is configured for this host (agent_url in [hosts.updates])".into(),
        );
    };
    let Some(t) = secrets.agent(&cfg.name) else {
        return Err(format!(
            "no host agent token: add \"{}/agent\" to the secrets file or set {}",
            cfg.name,
            concord_config::agent_env_var(&cfg.name)
        ));
    };
    HttpAgent::new(url.as_str(), *fp, t.expose().to_string(), AGENT_TIMEOUT)
        .map(|a| Arc::new(HttpReport(a)) as Arc<dyn ReportSource>)
        .map_err(|e| e.to_string())
}

/// The sampler's view of every configured host. `clients` is what the
/// inventory polls with, in config order.
pub fn hosts(
    config: &Config,
    secrets: &Secrets,
    clients: &[(String, Arc<dyn PveApi>)],
) -> Vec<SamplerHost> {
    config
        .hosts
        .iter()
        .filter_map(|h| {
            let (_, pve) = clients.iter().find(|(n, _)| *n == h.name)?;
            Some(SamplerHost {
                name: h.name.clone(),
                pve: pve.clone(),
                agent: agent_of(h, secrets),
            })
        })
        .collect()
}

pub struct Sampler {
    hosts: Vec<SamplerHost>,
    inventory: InventoryHandle,
    store: Arc<Store>,
    interval: Duration,
    state: HashMap<String, HostState>,
    last_prune: u64,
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
        store: Arc<Store>,
        interval: Duration,
    ) -> Self {
        Sampler {
            hosts,
            inventory,
            store,
            interval,
            state: HashMap::new(),
            last_prune: 0,
        }
    }

    /// Samples forever, one tick per interval. A tick that overruns delays the
    /// next rather than overlapping it.
    pub fn spawn(mut self) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut every = tokio::time::interval(self.interval);
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                every.tick().await;
                self.tick(now()).await;
            }
        })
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
        let jobs = self.hosts.iter().map(|h| {
            let node = nodes.get(h.name.as_str()).copied().flatten();
            async move {
                let got = tokio::time::timeout(HOST_DEADLINE, collect::collect(h, node))
                    .await
                    .unwrap_or_else(|_| Collected::timed_out(HOST_DEADLINE));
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
            let tick = build(st, got, at);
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

        if at.saturating_sub(self.last_prune) >= PRUNE_EVERY {
            self.last_prune = at;
            let store = self.store.clone();
            match tokio::task::spawn_blocking(move || store.prune_samples(at)).await {
                Ok(Ok(p)) => {
                    tracing::info!(
                        raw_host = p.raw_host,
                        raw_guest = p.raw_guest,
                        rollups = p.rollups_written,
                        "sampler: retention applied"
                    )
                }
                Ok(Err(e)) => tracing::warn!(error = %e, "sampler: retention failed"),
                Err(e) => tracing::warn!(error = %e, "sampler: retention task failed"),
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
            st.uptime = s.uptime_secs.map(|u| (u, s.t));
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

#[cfg(test)]
mod tests;
