use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Display;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use concord_core::agent::GuestConfigView;
use concord_core::appliance::ApplianceView;
use concord_core::guest_config::clean_view;
use concord_core::{GuestKind, HostKind};
use concord_pve::{api_path, Method, NodeStatus, PveApi, PveError};
use futures_util::future::join_all;
use futures_util::stream::{self, StreamExt};
use serde::Deserialize;
use serde_json::{Map, Value};
use tokio::sync::watch;

use crate::config_filter;
use crate::types::{Conflict, EstateSnapshot, Guest, Host, HostStatus};

/// Longest error text kept in the snapshot.
const MAX_ERROR_CHARS: usize = 300;

#[derive(Clone, Copy, Debug)]
pub struct InventoryConfig {
    /// Pause between the end of one cycle and the start of the next.
    pub interval: Duration,
    /// Upper bound on polling one host. Without it one hung host would hold
    /// the whole cycle, and so every other host's fresh data, hostage.
    pub host_deadline: Duration,
    /// Concurrent per-guest detail calls per host: a host with hundreds of
    /// guests must not be hit with hundreds of requests at once.
    pub detail_concurrency: usize,
}

impl Default for InventoryConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(15),
            host_deadline: Duration::from_secs(30),
            detail_concurrency: 8,
        }
    }
}

/// Longest the node-card read of an appliance may take. It runs beside the PVE-shaped reads,
/// inside the same host deadline, and ends on its own clock so a slow card costs the card and
/// never the host's poll.
const CARD_TIMEOUT: Duration = Duration::from_secs(8);

/// Longest the read of a node's kernel (for its architecture) may take. It is repeated each poll
/// until it has answered once, so a node that is slow to answer it costs this much a poll, not
/// more.
const ARCH_TIMEOUT: Duration = Duration::from_secs(3);

/// Longest the fallback reads of one host's restricted containers may take
/// together in one cycle. What is not read by then stays unknown until the next
/// cycle; it never holds the host's poll.
const FALLBACK_PHASE: Duration = Duration::from_secs(6);
/// Fallback reads in flight at once on one host.
const FALLBACK_CONCURRENCY: usize = 4;

/// Where the config of a container PVE refuses to the read-only token can be had
/// from instead: the host's own agent, which reads it host-side. The poller asks
/// once per restricted guest per cycle and runs what comes back through the same
/// allowlist as PVE's own answer, so an implementation cannot widen what is
/// shown.
#[async_trait]
pub trait ConfigFallback: Send + Sync {
    /// The config of `vmid` on `host` (the operator's name for it). An `Err` leaves
    /// the guest as PVE left it: restricted, its ties unknown.
    async fn restricted_config(&self, host: &str, vmid: u32) -> Result<GuestConfigView, String>;

    /// Every guest `host`'s read just listed, before any of them is asked about, so
    /// what is held for a guest that has gone, or whose id another guest now has,
    /// can be dropped. Called only for a host that answered.
    fn listed(&self, host: &str, guests: &[Guest]);
}

/// Read side of the inventory. Cheap to clone.
#[derive(Clone)]
pub struct InventoryHandle {
    rx: watch::Receiver<Option<Arc<EstateSnapshot>>>,
}

impl InventoryHandle {
    /// The latest snapshot, or `None` until the first cycle has finished.
    pub fn current(&self) -> Option<Arc<EstateSnapshot>> {
        self.rx.borrow().clone()
    }
}

struct HostEntry {
    name: String,
    client: Arc<dyn PveApi>,
    /// Last-known state; what a failed poll falls back to.
    last: Host,
}

pub struct Poller {
    hosts: Vec<HostEntry>,
    fallback: Option<Arc<dyn ConfigFallback>>,
    cfg: InventoryConfig,
    cycle: u64,
    tx: watch::Sender<Option<Arc<EstateSnapshot>>>,
}

impl Poller {
    /// `hosts` is (operator's host name, client).
    pub fn new(
        hosts: Vec<(String, Arc<dyn PveApi>)>,
        cfg: InventoryConfig,
    ) -> (Self, InventoryHandle) {
        let (tx, rx) = watch::channel(None);
        let hosts = hosts
            .into_iter()
            .map(|(name, client)| HostEntry {
                last: Host {
                    name: name.clone(),
                    node: None,
                    status: HostStatus::Pending,
                    kind: HostKind::Pve,
                    error: None,
                    pve_version: None,
                    arch: None,
                    last_success: None,
                    appliance: None,
                    appliance_error: None,
                    guests: Vec::new(),
                },
                name,
                client,
            })
            .collect();
        (
            Self {
                hosts,
                fallback: None,
                cfg,
                cycle: 0,
                tx,
            },
            InventoryHandle { rx },
        )
    }

    /// Says which hosts are appliances, by the operator's name for them; every other host is
    /// polled as a PVE node. An appliance is read through the same `PveApi` and its node card
    /// is read beside it; a name that is not a host is ignored.
    pub fn with_kinds(mut self, kinds: impl IntoIterator<Item = (String, HostKind)>) -> Self {
        for (name, kind) in kinds {
            if let Some(h) = self.hosts.iter_mut().find(|h| h.name == name) {
                h.last.kind = kind;
            }
        }
        self
    }

    /// Reads the configs PVE refuses to the read-only token through `f`.
    pub fn with_config_fallback(mut self, f: Arc<dyn ConfigFallback>) -> Self {
        self.fallback = Some(f);
        self
    }

    /// Polls forever. Spawn it; it ends with the runtime.
    pub async fn run(mut self) {
        loop {
            self.run_cycle().await;
            tokio::time::sleep(self.cfg.interval).await;
        }
    }

    /// One cycle: poll every host concurrently, then publish the whole result
    /// in one swap.
    pub async fn run_cycle(&mut self) {
        let deadline = self.cfg.host_deadline;
        let conc = self.cfg.detail_concurrency.max(1);
        let futs = self.hosts.iter().map(|h| {
            let client = h.client.clone();
            let prev = h.last.clone();
            let fallback = self.fallback.clone();
            async move {
                let started = tokio::time::Instant::now();
                match tokio::time::timeout(deadline, poll_host(client, &prev, conc)).await {
                    Ok(mut host) => {
                        // After the host is read, and out of what is left of its
                        // deadline: the fallback can make a config known, never make a
                        // host that answered look dead.
                        if let (Some(f), HostStatus::Ok) = (&fallback, host.status) {
                            f.listed(&host.name, &host.guests);
                            let left = deadline.saturating_sub(started.elapsed());
                            read_restricted(
                                f.as_ref(),
                                &host.name,
                                &mut host.guests,
                                left.min(FALLBACK_PHASE),
                            )
                            .await;
                        }
                        host
                    }
                    Err(_) => failed(
                        &prev,
                        format!("poll did not finish within {}s", deadline.as_secs()),
                    ),
                }
            }
        });
        let polled = join_all(futs).await;
        for (entry, host) in self.hosts.iter_mut().zip(polled) {
            if host.status == HostStatus::Unreachable {
                tracing::warn!(host = %entry.name, error = host.error.as_deref().unwrap_or(""), "host poll failed");
            }
            entry.last = host;
        }
        self.cycle += 1;
        let hosts: Vec<Host> = self.hosts.iter().map(|h| h.last.clone()).collect();
        let snap = EstateSnapshot {
            cycle: self.cycle,
            taken_at: now_secs(),
            conflicts: conflicts(&hosts),
            hosts,
        };
        self.tx.send_replace(Some(Arc::new(snap)));
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Error text for the snapshot: bounded, and with control characters removed
/// because it is rendered by terminals and UIs.
fn clean(e: impl Display) -> String {
    e.to_string()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_ERROR_CHARS)
        .collect()
}

/// The previous state, marked stale. Guests are kept: a host that stopped
/// answering has not lost its guests, and dropping them would look to every
/// consumer like a mass deletion.
fn failed(prev: &Host, error: String) -> Host {
    let mut h = prev.clone();
    h.status = HostStatus::Unreachable;
    h.error = Some(error);
    for g in &mut h.guests {
        g.stale = true;
    }
    h
}

fn conflicts(hosts: &[Host]) -> Vec<Conflict> {
    let mut by_vmid: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for h in hosts {
        for g in &h.guests {
            let v = by_vmid.entry(g.vmid).or_default();
            if !v.contains(&h.name) {
                v.push(h.name.clone());
            }
        }
    }
    by_vmid
        .into_iter()
        .filter(|(_, v)| v.len() > 1)
        .map(|(vmid, hosts)| Conflict { vmid, hosts })
        .collect()
}

async fn poll_host(client: Arc<dyn PveApi>, prev: &Host, conc: usize) -> Host {
    // The card is read beside the PVE-shaped reads, not after them, so it takes none of the
    // host's deadline from them; its own timeout bounds it.
    let card = async {
        match prev.kind {
            HostKind::Appliance => Some(read_card(&client).await),
            HostKind::Pve => None,
        }
    };
    let (polled, card) = tokio::join!(poll_host_inner(&client, prev, conc), card);
    match polled {
        Ok(mut h) => {
            if let Some(card) = card {
                apply_card(&mut h, prev, card);
            }
            h
        }
        Err(e) => failed(prev, clean(e)),
    }
}

/// `GET /appliance`, decoded, within [`CARD_TIMEOUT`].
async fn read_card(client: &Arc<dyn PveApi>) -> Result<ApplianceView, String> {
    let read = async {
        let v = client
            .request(Method::Get, "/appliance", &[])
            .await
            .map_err(clean)?;
        serde_json::from_value::<ApplianceView>(v).map_err(|e| format!("card: {}", clean(e)))
    };
    tokio::time::timeout(CARD_TIMEOUT, read)
        .await
        .unwrap_or_else(|_| {
            Err(format!(
                "card: no answer within {}s",
                CARD_TIMEOUT.as_secs()
            ))
        })
}

/// A card that was read replaces the last one; one that was not leaves the last in place with
/// the reason beside it, because a card that did not answer is not evidence the board changed
/// (the same rule as a guest's config). The board's own architecture and its own list of what
/// each guest is win over what was inferred.
fn apply_card(h: &mut Host, prev: &Host, card: Result<ApplianceView, String>) {
    match card {
        Ok(view) => {
            take_arch_from(h, &view);
            h.appliance = Some(view);
            h.appliance_error = None;
        }
        Err(why) => {
            // The kept card still names the board's and its guests' architecture: a read that
            // failed is no reason to fall back to what the kernel or a config line implies.
            if let Some(kept) = &prev.appliance {
                take_arch_from(h, kept);
            }
            h.appliance = prev.appliance.clone();
            h.appliance_error = Some(why);
        }
    }
}

/// The board's own architecture and its own entry for each container, over what was inferred.
fn take_arch_from(h: &mut Host, view: &ApplianceView) {
    h.arch = Some(view.board.arch.clone());
    for g in h.guests.iter_mut().filter(|g| g.kind == GuestKind::Lxc) {
        if let Some(e) = view.guests.iter().find(|e| e.vmid.0 == g.vmid) {
            g.arch = Some(e.arch.clone());
        }
    }
}

/// A kernel's `machine` as PVE names an architecture in a guest's `arch`. One this does not
/// know is kept as reported, lower-cased: it must survive, not fail the poll.
pub(crate) fn pve_arch(machine: &str) -> String {
    match machine.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => "amd64".into(),
        "aarch64" | "arm64" => "arm64".into(),
        "i386" | "i486" | "i586" | "i686" => "i386".into(),
        "armv7l" | "armv8l" | "armhf" => "armhf".into(),
        "riscv64" => "riscv64".into(),
        "riscv32" => "riscv32".into(),
        other => other.to_string(),
    }
}

/// The host's architecture. Read once per node: it cannot change under a running Concord (a
/// reinstalled host is a new certificate, which is a new configuration and a restart), so a
/// known one is kept and only an unknown one, or another node's, is asked for. A failed read
/// is not fatal and not repeated beyond the next poll.
async fn host_arch(client: &Arc<dyn PveApi>, node: &str, prev: &Host) -> Option<String> {
    let same_node = prev.node.as_deref() == Some(node);
    if same_node && prev.arch.is_some() {
        return prev.arch.clone();
    }
    // Its own short clock: this read only names the architecture, and a node that is slow to
    // answer it must not take the host's deadline from the reads that fill the inventory.
    match tokio::time::timeout(ARCH_TIMEOUT, client.node_status(node)).await {
        Ok(Ok(s)) => s.current_kernel.map(|k| pve_arch(&k.machine)),
        // Nothing known for this node (a known one returned above), and nothing to keep.
        Ok(Err(_)) | Err(_) => None,
    }
}

async fn poll_host_inner(
    client: &Arc<dyn PveApi>,
    prev: &Host,
    conc: usize,
) -> Result<Host, PveError> {
    let nodes = client.nodes().await?;
    if nodes.is_empty() {
        return Err(PveError::Decode("PVE reported no nodes".into()));
    }
    // A standalone host answers for exactly one node, whatever its status
    // field says. Only a real cluster has nodes we know to skip.
    let single = nodes.len() == 1;
    let (live, down): (Vec<_>, Vec<_>) = nodes
        .iter()
        .partition(|n| single || n.status == NodeStatus::Online);

    // Not fatal: the version is context, not inventory.
    let pve_version = match client.version().await {
        Ok(v) => Some(v.version),
        Err(_) => prev.pve_version.clone(),
    };

    let mut listed: Vec<(String, GuestKind, Item)> = Vec::new();
    // (node, kind) lists that had an entry with no usable vmid.
    let mut incomplete: Vec<(String, GuestKind)> = Vec::new();
    for n in &live {
        // Both lists or neither: qemu without lxc would make every container
        // look deleted.
        let (q, l) = tokio::join!(
            list(client, &n.node, GuestKind::Qemu),
            list(client, &n.node, GuestKind::Lxc)
        );
        for (kind, res) in [(GuestKind::Qemu, q), (GuestKind::Lxc, l)] {
            let (items, bad) = res?;
            if bad > 0 {
                incomplete.push((n.node.clone(), kind));
            }
            for item in items {
                listed.push((n.node.clone(), kind, item));
            }
        }
    }

    // Config survives a failed config call: absence of an answer is not
    // evidence the config is gone.
    let prev_cfg: HashMap<(String, &'static str, u32), FilteredConfig> = prev
        .guests
        .iter()
        .filter_map(|g| {
            g.config
                .clone()
                .map(|c| (c, g.config_omitted.clone(), g.lxc_keys.clone()))
                .map(|c| ((g.node.clone(), kind_segment(g.kind), g.vmid), c))
        })
        .collect();

    let results: Vec<Result<Guest, PveError>> = stream::iter(listed)
        .map(|(node, kind, item)| {
            let old = item.vmid.and_then(|v| {
                prev_cfg
                    .get(&(node.clone(), kind_segment(kind), v))
                    .cloned()
            });
            detail(client.clone(), node, kind, item, old)
        })
        .buffer_unordered(conc)
        .collect()
        .await;
    let mut guests = results.into_iter().collect::<Result<Vec<_>, _>>()?;

    // Replication is the one fact read per host, not per guest. A host that
    // does not answer keeps what the last cycle knew.
    let replicated = replicated_guests(client).await;
    for g in &mut guests {
        g.replicated = match &replicated {
            Some(set) => set.contains(&g.vmid),
            None => prev
                .guests
                .iter()
                .any(|p| p.node == g.node && p.kind == g.kind && p.vmid == g.vmid && p.replicated),
        };
    }

    // HA comes from status/current; when that call failed the guest is not
    // known to have left HA, so the last answer stands (else the HA rule
    // would be dropped and re-added around every hiccup).
    for g in &mut guests {
        if g.detail_error
            .as_deref()
            .is_some_and(|e| e.contains("status:"))
        {
            g.ha = prev
                .guests
                .iter()
                .any(|p| p.node == g.node && p.kind == g.kind && p.vmid == g.vmid && p.ha);
        }
    }

    // A list entry with no usable vmid might have been any guest, so the
    // guests we did not see on that list are kept stale rather than dropped.
    let mut note = None;
    for (node, kind) in &incomplete {
        let fresh: Vec<u32> = guests
            .iter()
            .filter(|g| g.node == *node && g.kind == *kind)
            .map(|g| g.vmid)
            .collect();
        guests.extend(
            prev.guests
                .iter()
                .filter(|g| g.node == *node && g.kind == *kind && !fresh.contains(&g.vmid))
                .map(|g| {
                    let mut g = g.clone();
                    g.stale = true;
                    g
                }),
        );
        note =
            Some("a guest list entry had no usable vmid; unlisted guests kept stale".to_string());
    }

    // An offline cluster node's guests are kept as last seen, stale.
    for n in &down {
        guests.extend(prev.guests.iter().filter(|g| g.node == n.node).map(|g| {
            let mut g = g.clone();
            g.stale = true;
            g
        }));
    }
    guests.sort_by_key(|g| (g.vmid, g.node.clone()));

    let node = live.first().map(|n| n.node.clone());
    let arch = match &node {
        Some(n) => host_arch(client, n, prev).await,
        None => prev.arch.clone(),
    };
    Ok(Host {
        name: prev.name.clone(),
        node,
        status: HostStatus::Ok,
        kind: prev.kind,
        error: note,
        pve_version,
        arch,
        last_success: Some(now_secs()),
        appliance: prev.appliance.clone(),
        appliance_error: prev.appliance_error.clone(),
        guests,
    })
}

/// Fills in the configs PVE refused, from `f`. Bounded: a few reads at a time and
/// `phase` in all, with what finished kept; the poll goes on whatever the answers
/// are.
async fn read_restricted(
    f: &dyn ConfigFallback,
    host: &str,
    guests: &mut [Guest],
    phase: Duration,
) {
    let want: Vec<(usize, u32)> = guests
        .iter()
        .enumerate()
        .filter(|(_, g)| {
            g.config_restricted && g.config.is_none() && !g.stale && g.kind == GuestKind::Lxc
        })
        .map(|(i, g)| (i, g.vmid))
        .collect();
    if want.is_empty() {
        return;
    }
    let mut reads = stream::iter(want)
        .map(|(i, vmid)| async move { (i, vmid, f.restricted_config(host, vmid).await) })
        .buffer_unordered(FALLBACK_CONCURRENCY);
    let until = tokio::time::Instant::now() + phase;
    while let Ok(Some((i, vmid, read))) = tokio::time::timeout_at(until, reads.next()).await {
        match read {
            Ok(v) => {
                // Through the allowlist again: this is not PVE's answer.
                let c = clean_view(v.config, &v.omitted, &v.lxc_keys);
                let g = &mut guests[i];
                g.config = Some(c.config);
                g.config_omitted = c.omitted;
                g.lxc_keys = c.lxc_keys;
                g.config_from_agent = true;
            }
            Err(why) => {
                tracing::debug!(%host, vmid, reason = %clean(why), "no config from the host agent");
            }
        }
    }
}

/// A number, or a numeric string: PVE's `check_type` hands numbers back as
/// the raw config string for some fields (LXC `cpus` is `"2"` when it comes
/// from `cores`). Anything else is "not known", never an error: one odd field
/// must not take a host out of the inventory.
fn as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
    .filter(|f| f.is_finite())
}

fn as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64().or_else(|| {
            n.as_f64()
                .filter(|f| f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f < 1.8e19)
                .map(|f| f as u64)
        }),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn lenient_f64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<f64>, D::Error> {
    Ok(as_f64(&Value::deserialize(d)?))
}

fn lenient_u64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    Ok(as_u64(&Value::deserialize(d)?))
}

fn lenient_vmid<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    Ok(as_u64(&Value::deserialize(d)?).and_then(|v| u32::try_from(v).ok()))
}

fn lenient_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::String(s) => Some(s),
        _ => None,
    })
}

/// A list or `status/current` entry. Everything PVE may omit is optional, and
/// every field decodes leniently (see [`as_f64`]).
#[derive(Clone, Debug, Default, Deserialize)]
struct Item {
    #[serde(default, deserialize_with = "lenient_vmid")]
    vmid: Option<u32>,
    #[serde(default, deserialize_with = "lenient_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "lenient_string")]
    status: Option<String>,
    #[serde(default, deserialize_with = "lenient_f64")]
    cpus: Option<f64>,
    #[serde(default, deserialize_with = "lenient_u64")]
    maxmem: Option<u64>,
    #[serde(default, deserialize_with = "lenient_u64")]
    mem: Option<u64>,
    #[serde(default, deserialize_with = "lenient_u64")]
    uptime: Option<u64>,
    template: Option<Value>,
    #[serde(default, deserialize_with = "lenient_string")]
    tags: Option<String>,
    /// `status/current` only: `{"managed": 1}` when the HA manager has the guest.
    ha: Option<Value>,
}

fn kind_segment(kind: GuestKind) -> &'static str {
    match kind {
        GuestKind::Qemu => "qemu",
        GuestKind::Lxc => "lxc",
    }
}

/// The usable entries, and how many had no usable vmid.
async fn list(
    client: &Arc<dyn PveApi>,
    node: &str,
    kind: GuestKind,
) -> Result<(Vec<Item>, usize), PveError> {
    let path = api_path(&["nodes", node, kind_segment(kind)])?;
    let v = client.request(Method::Get, &path, &[]).await?;
    let raw: Vec<Value> = serde_json::from_value(v).map_err(|e| PveError::Decode(e.to_string()))?;
    let total = raw.len();
    let items: Vec<Item> = raw
        .into_iter()
        .map(|v| serde_json::from_value::<Item>(v).unwrap_or_default())
        .filter(|i| i.vmid.is_some())
        .collect();
    let bad = total - items.len();
    Ok((items, bad))
}

fn truthy(v: &Option<Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => s == "1",
        _ => false,
    }
}

fn ha_managed(ha: Option<&Value>) -> bool {
    let managed = ha.and_then(|h| h.get("managed")).cloned();
    truthy(&managed)
}

/// The guests a replication job covers, from the one cluster-wide list
/// (VM.Audit filtered). `None` when it cannot be read: replication is then
/// unknown, not absent.
async fn replicated_guests(client: &Arc<dyn PveApi>) -> Option<HashSet<u32>> {
    let v = client
        .request(Method::Get, "/cluster/replication", &[])
        .await
        .ok()?;
    let jobs = v.as_array()?;
    Some(
        jobs.iter()
            .filter_map(|j| as_u64(j.get("guest")?))
            .filter_map(|g| u32::try_from(g).ok())
            .collect(),
    )
}

fn parse_tags(t: &Option<String>) -> Vec<String> {
    t.as_deref()
        .unwrap_or("")
        .split([';', ',', ' '])
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// What may be shown of a config, and the names of the keys left out.
/// plus the names of its raw `lxc.*` settings.
type FilteredConfig = (Map<String, Value>, Vec<String>, Vec<String>);

async fn fetch_config(
    client: &Arc<dyn PveApi>,
    node: &str,
    kind: GuestKind,
    vmid: &str,
) -> Result<FilteredConfig, PveError> {
    let path = api_path(&["nodes", node, kind_segment(kind), vmid, "config"])?;
    match client.request(Method::Get, &path, &[]).await? {
        Value::Object(m) => {
            let lxc_keys = config_filter::lxc_keys(&m);
            let (kept, omitted) = config_filter::filter(m);
            Ok((kept, omitted, lxc_keys))
        }
        _ => Err(PveError::Decode("config is not an object".into())),
    }
}

async fn fetch_status(
    client: &Arc<dyn PveApi>,
    node: &str,
    kind: GuestKind,
    vmid: &str,
) -> Result<Item, PveError> {
    let path = api_path(&["nodes", node, kind_segment(kind), vmid, "status", "current"])?;
    let v = client.request(Method::Get, &path, &[]).await?;
    serde_json::from_value(v).map_err(|e| PveError::Decode(e.to_string()))
}

/// True for the 403 PVE's own container code raises for a read-only token on
/// any container whose config sets `env`. In pve-container 6.1.14 (corrected by 6.1.27),
/// `delete_read_restricted_options` calls `check_vm_perm($user, $vmid, $pool,
/// [priv], 1)`, but the signature is `(..., $privs, $any, $noerr)`: the 1 lands
/// in `$any`, so the check dies instead of stripping `env`. `/pending` shares
/// the function, so there is no read-only way round it, and granting
/// VM.Config.Options (a write privilege) is not acceptable. Matched narrowly:
/// this guest's own id and this privilege only; any other 403 stays an error.
fn is_env_config_403(kind: GuestKind, vmid: &str, e: &PveError) -> bool {
    matches!(kind, GuestKind::Lxc)
        && matches!(e, PveError::Http { status: 403, message, .. }
            if names_vmid(message, vmid) && message.contains("VM.Config.Options"))
}

/// `/vms/7` must not match `/vms/70`: the id has to end at a non-digit.
fn names_vmid(message: &str, vmid: &str) -> bool {
    let needle = format!("/vms/{vmid}");
    message.match_indices(&needle).any(|(i, _)| {
        !message[i + needle.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
    })
}

/// Builds one guest from its list entry plus the two detail calls. A failed
/// detail call leaves the list data in place and records why; it never fails
/// the host.
async fn detail(
    client: Arc<dyn PveApi>,
    node: String,
    kind: GuestKind,
    item: Item,
    old_config: Option<FilteredConfig>,
) -> Result<Guest, PveError> {
    // `list` already rejected a missing vmid; this keeps the type honest.
    let vmid = item
        .vmid
        .ok_or_else(|| PveError::Decode("guest without vmid".into()))?;
    let vmid_s = vmid.to_string();
    let (cfg, st) = tokio::join!(
        fetch_config(&client, &node, kind, &vmid_s),
        fetch_status(&client, &node, kind, &vmid_s)
    );
    let mut errs = Vec::new();
    let mut config_restricted = false;
    let filtered = match cfg {
        Ok(m) => Some(m),
        // Not a failure and not worth a warning: the config is known to be
        // unreadable, so an earlier copy must not stand in as current.
        Err(e) if is_env_config_403(kind, &vmid_s, &e) => {
            config_restricted = true;
            None
        }
        Err(e) => {
            errs.push(format!("config: {}", clean(e)));
            old_config
        }
    };
    let (config, config_omitted, lxc_keys) = match filtered {
        Some((kept, omitted, keys)) => (Some(kept), omitted, keys),
        None => (None, Vec::new(), Vec::new()),
    };
    // status/current is fresher than the list, so it wins where it has a value.
    let cur = match st {
        Ok(s) => s,
        Err(e) => {
            errs.push(format!("status: {}", clean(e)));
            Item::default()
        }
    };
    let arch = match (&config, kind) {
        (Some(c), GuestKind::Lxc) => c.get("arch").and_then(Value::as_str).map(str::to_owned),
        _ => None,
    };
    Ok(Guest {
        vmid,
        kind,
        node,
        name: cur.name.or(item.name),
        arch,
        status: cur
            .status
            .or(item.status)
            .unwrap_or_else(|| "unknown".to_string()),
        cpus: cur.cpus.or(item.cpus),
        maxmem: cur.maxmem.or(item.maxmem),
        mem: cur.mem.or(item.mem),
        uptime: cur.uptime.or(item.uptime),
        template: truthy(&item.template) || truthy(&cur.template),
        tags: parse_tags(&cur.tags.or(item.tags)),
        stale: false,
        config,
        config_omitted,
        config_restricted,
        config_from_agent: false,
        lxc_keys,
        ha: ha_managed(cur.ha.as_ref()),
        replicated: false,
        detail_error: if errs.is_empty() {
            None
        } else {
            Some(errs.join("; "))
        },
    })
}
