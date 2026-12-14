//! OCI guest updates through the server (CON-9): the same engine `concordctl
//! --target` drives, run as background jobs, with image records, bind classes
//! and history in the state store.
//!
//! What is shown per guest is put together on each request from the
//! inventory (which guests look like OCI containers, their bind mounts), the
//! store (record, classes, last check, history), the journal directory (an
//! update in flight or awaiting commit, parked volumes) and the running jobs.
//! A journal found with no job running is `needs-recover`: the server never
//! acts on one by itself.

mod api;
mod enrol;
mod jobs;

use std::collections::{BTreeMap, HashMap};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::leases::{AcquireError, LeaseGuard, LeaseView, Leases, Purpose, DEFAULT_TTL};
use concord_config::{Config, HostConfig, Secrets};
use concord_core::agent::bind_source;
use concord_inventory::{EstateSnapshot, InventoryHandle};
use concord_oci::update::{
    journal_path, parked_path, peek_journal, read_parked, BindAgent, HttpAgent, Step, UpdateOptions,
};
use concord_oci::{ImageResolver, Platform};
use concord_pve::{api_path, ApiToken, HttpPveClient, Method, PveApi};
use concord_store::{BindClass, HostRecords, Store};
use serde::Serialize;
use serde_json::{Map, Value};
use tokio::sync::Semaphore;

pub use api::routes;
pub(crate) use enrol::ENROLLING;
pub use enrol::{public_routes, within_harness, EnrolSetup, CODE_LIFE};

/// Per PVE request of an update. Longer than the inventory's: a config PUT
/// waits for PVE's own lock.
const UPDATE_PVE_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounds one host agent call, a full bind copy included.
const AGENT_TIMEOUT: Duration = Duration::from_secs(3600);
/// Event kinds that are an update's own steps, as `last` reports them.
const UPDATE_KINDS: &[&str] = &["update", "commit", "rollback", "recover", "discard-parked"];
/// How long a guest's binds read through the update token are reused.
const FACTS_TTL: Duration = Duration::from_secs(30);
const FACTS_TIMEOUT: Duration = Duration::from_secs(3);

/// What updates on one host act with.
pub struct Updater {
    pub api: Arc<dyn PveApi>,
    pub agent: Option<Arc<dyn BindAgent>>,
    pub pool: String,
    pub scratch: RangeInclusive<u32>,
    pub template_storage: String,
    pub backup_storage: String,
    pub platform: Platform,
    /// Templates are named with it; the harness has its own.
    pub template_prefix: String,
    /// Whether adopt reads the pool's members to see the guest is one. Off
    /// only under the test harness, whose token cannot read them and which
    /// confines every write to its pool itself.
    pub check_pool: bool,
}

pub struct OciHost {
    pub name: String,
    /// Why updates are off here, when they are.
    pub updates: Result<Updater, String>,
}

/// Where a host's updates were set up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum UpdatesFrom {
    /// `[hosts.updates]` in the configuration file, which wins.
    Config,
    /// `deploy.sh --enroll --server`, kept in the state store.
    Enrolled,
    None,
}

/// One configured host. Its updates change while the server runs, when the
/// host is enrolled or its enrolment removed; a job keeps the updater it
/// started with.
struct HostSlot {
    name: String,
    state: Mutex<Slot>,
}

#[derive(Clone)]
struct Slot {
    updates: Result<Arc<Updater>, String>,
    from: UpdatesFrom,
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub journal_dir: PathBuf,
    pub check_interval: Duration,
    /// The first periodic check, after start.
    pub first_check: Duration,
    /// Jobs that run at once; more wait for a slot.
    pub max_jobs: usize,
    /// Passed to the engine; tests shorten them.
    pub poll_interval: Duration,
    pub settle: Duration,
    /// What enrolling a host needs: the configured hosts, the test harness
    /// when updates go through it, and the server's own fingerprint.
    pub enrol: EnrolSetup,
    /// This Concord's id in lease holders; `main` sets the persistent one.
    pub instance_id: String,
}

impl Settings {
    pub fn new(journal_dir: PathBuf, check_interval: Duration) -> Self {
        Settings {
            journal_dir,
            check_interval,
            first_check: Duration::from_secs(60),
            max_jobs: 2,
            poll_interval: Duration::from_secs(1),
            settle: Duration::from_secs(3),
            enrol: EnrolSetup::default(),
            instance_id: crate::leases::new_instance_id()
                .unwrap_or_else(|_| format!("{:016x}", now())),
        }
    }
}

pub struct Oci {
    store: Arc<Store>,
    inventory: InventoryHandle,
    resolver: Arc<dyn ImageResolver>,
    hosts: Vec<HostSlot>,
    settings: Settings,
    /// The guest's running job (or a synchronous write such as adopt).
    active: Mutex<HashMap<(String, u32), String>>,
    slots: Arc<Semaphore>,
    facts: Mutex<Facts>,
    enrol: enrol::Codes,
    /// Guest leases: what keeps another Concord job, or a later restart, out
    /// of a guest this one is working on. `active` stays the fast path.
    leases: Arc<Leases>,
    /// Guards of guests that have an update journal and no job running: the
    /// guest is held from the update's start until its commit, rollback or
    /// recovery has removed the journal, not just while a job runs. A job on
    /// the guest takes its guard out, and puts it back at its end if the
    /// journal is still there. Every move in or out is made under the
    /// `active` lock, so a guard is never in `held` and in a job at once.
    held: Mutex<HashMap<(String, u32), LeaseGuard>>,
    /// What the previous run of this instance left, until every journal has a
    /// host. `None`: all judged.
    stale: Mutex<Option<Stale>>,
}

/// The previous run's leases, not yet judged.
#[derive(Default)]
struct Stale {
    /// Not yet decided: held, kept, or released.
    rows: Vec<concord_store::Lease>,
    /// Leases of guests with a journal whose host no snapshot has named yet,
    /// kept renewed meanwhile so they cannot run out.
    bridge: HashMap<(String, u32), LeaseGuard>,
}

/// Mounts read with the update token, by guest, with when.
type Facts = HashMap<(String, u32), (Instant, Vec<Mount>)>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How often the previous run's leases try again for the inventory to name
/// the hosts of their journals, and when to say so once: about the lifetime
/// of a lease.
const RECONCILE_EVERY: Duration = Duration::from_secs(5);
const RECONCILE_WARN_AFTER: u32 = 120;

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// One mount point with a host path, as the guest's config has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mount {
    pub mp: String,
    pub source: String,
    pub read_only: bool,
}

/// The `mpN` lines of a config that mount a host path. The source is the
/// first item, or `volume=`; anything not absolute is a volume.
pub(crate) fn mounts(config: &Map<String, Value>) -> Vec<Mount> {
    let mut out: Vec<Mount> = config
        .iter()
        .filter(|(k, _)| {
            k.strip_prefix("mp")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter_map(|(k, v)| {
            let line = v.as_str()?;
            let mut items = line.split(',');
            let first = items.next()?;
            let source = match first.split_once('=') {
                None => first,
                Some(("volume", v)) => v,
                Some(_) => line.split(',').find_map(|i| i.strip_prefix("volume="))?,
            };
            if !source.starts_with('/') {
                return None;
            }
            let read_only = line.split(',').any(|i| i == "ro=1" || i == "ro=true");
            Some(Mount {
                mp: k.clone(),
                source: source.to_string(),
                read_only,
            })
        })
        .collect();
    out.sort_by_key(|m| {
        m.mp.trim_start_matches("mp")
            .parse::<u32>()
            .unwrap_or(u32::MAX)
    });
    out
}

#[derive(Serialize)]
pub(crate) struct HostView {
    host: String,
    updates_enabled: bool,
    reason: Option<String>,
    /// Where the host's updates were set up.
    source: UpdatesFrom,
}

#[derive(Serialize)]
pub(crate) struct LatestView {
    platform_digest: Option<String>,
    checked_at: Option<u64>,
    error: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct BindView {
    mp: String,
    path: String,
    read_only: bool,
    class: &'static str,
}

#[derive(Serialize)]
pub(crate) struct LastView {
    kind: String,
    at: u64,
    result: String,
    backup: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct GuestView {
    host: String,
    vmid: u32,
    name: Option<String>,
    reference: Option<String>,
    platform_digest: Option<String>,
    recorded_at: Option<u64>,
    latest: Option<LatestView>,
    update_available: bool,
    state: &'static str,
    job: Option<String>,
    /// Who holds the guest, when someone does.
    lease: Option<LeaseView>,
    binds: Vec<BindView>,
    last: Option<LastView>,
    parked: Vec<String>,
}

/// A guest the OCI view covers, as the inventory and store know it.
struct Candidate {
    name: Option<String>,
    node: Option<String>,
    config: Option<Map<String, Value>>,
}

/// The ids [`Oci::claim`] holds a guest under for a write done in the
/// request; they are not jobs.
pub(crate) const CLAIMS: [&str; 2] = ["adopt", "binds"];

pub(crate) fn is_claim(id: &str) -> bool {
    CLAIMS.contains(&id)
}

/// Releases a guest claimed for a synchronous write.
pub(crate) struct Claim<'a> {
    oci: &'a Oci,
    key: (String, u32),
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        lock(&self.oci.active).remove(&self.key);
    }
}

impl Oci {
    /// Starts the service: jobs a previous run left running are failed into
    /// history, and journals found are logged. Neither is acted on.
    pub fn new(
        store: Arc<Store>,
        inventory: InventoryHandle,
        resolver: Arc<dyn ImageResolver>,
        hosts: Vec<OciHost>,
        settings: Settings,
    ) -> anyhow::Result<Arc<Oci>> {
        create_private_dir(&settings.journal_dir)?;
        for j in store.fail_interrupted(now())? {
            tracing::warn!(job = %j.id, kind = %j.kind, host = %j.host, vmid = j.vmid,
                "the server stopped while this job ran; marked failed");
        }
        let leases = Leases::new(store.clone(), settings.instance_id.clone());
        // Not released here: a guest with a journal must stay held across the
        // restart, and only the inventory says which host a journal's node is.
        let stale = Mutex::new(Some(Stale {
            // Only its own: a migration's lease is settled with its journal
            // (`moves`), and releasing it here would unprotect a move that
            // is still under way on the hosts.
            rows: leases
                .previous_run()?
                .into_iter()
                .filter(|l| l.purpose == Purpose::OciUpdate.as_str())
                .collect(),
            bridge: HashMap::new(),
        }));
        for (node, vmid, step) in journals(&settings.journal_dir) {
            match step {
                Some(Step::Verified) => {
                    tracing::info!(%node, vmid, "an update awaits commit or rollback")
                }
                _ => tracing::warn!(%node, vmid, ?step,
                    "an interrupted update was found; the guest needs recover, which is never started by itself"),
            }
        }
        let hosts = hosts
            .into_iter()
            .map(|h| {
                let in_file = settings
                    .enrol
                    .hosts
                    .iter()
                    .find(|c| c.name == h.name)
                    .map(|c| c.updates.is_some());
                // Given at start: from the file, or the harness for a host
                // the file sets up.
                let from = match (in_file, &h.updates) {
                    (Some(true), _) | (_, Ok(_)) => UpdatesFrom::Config,
                    _ => UpdatesFrom::None,
                };
                HostSlot {
                    name: h.name,
                    state: Mutex::new(Slot {
                        updates: h.updates.map(Arc::new),
                        from,
                    }),
                }
            })
            .collect();
        let oci = Arc::new(Oci {
            store,
            inventory,
            resolver,
            slots: Arc::new(Semaphore::new(settings.max_jobs.max(1))),
            hosts,
            settings,
            active: Mutex::default(),
            facts: Mutex::default(),
            enrol: enrol::Codes::default(),
            leases,
            held: Mutex::default(),
            stale,
        });
        // A weak link: the leases outlive no Oci that its break would ask.
        let weak = Arc::downgrade(&oci);
        oci.leases.set_orphan_check(Arc::new(move |host, vmid| {
            weak.upgrade()
                .is_some_and(|o| o.release_orphaned_hold(host, vmid))
        }));
        if let Some(snap) = oci.inventory.current() {
            oci.reconcile_leases(&snap);
        }
        Ok(oci)
    }

    /// Settles the leases of the previous run against the journals on disk:
    /// a guest with a journal keeps (or gets) an `oci-update` lease held for
    /// as long as the journal exists, and the previous run's leases of other
    /// guests are released. Needs the inventory, because a journal is named
    /// by its PVE node and a lease by its host. Returns whether everything
    /// is settled. A journal whose node no host has reported, or a guest
    /// whose lease could not be written, is tried again with the next
    /// snapshot, without end; meanwhile the previous run's lease of such a
    /// guest is kept renewed, so it cannot run out before the journal's host
    /// is known; that applies only to a guest of a host that has not reported
    /// or that reports the journal's node, never to a same-numbered guest of
    /// another reporting host.
    pub fn reconcile_leases(&self, snap: &EstateSnapshot) -> bool {
        let mut stale = lock(&self.stale);
        let Some(mut st) = stale.take() else {
            return true;
        };
        let mut wanted: Vec<(String, u32)> = Vec::new();
        let mut unresolved = Vec::new();
        for (node, vmid, _) in journals(&self.settings.journal_dir) {
            let mut found = false;
            for h in &self.hosts {
                // The rule that names a journal: the guest's node, else the
                // host's first one.
                if Self::node_of(snap, &h.name, vmid).as_deref() == Some(node.as_str()) {
                    found = true;
                    wanted.push((h.name.clone(), vmid));
                }
            }
            if !found {
                unresolved.push((node, vmid));
            }
        }
        // Set when a write failed: not settled, the next snapshot tries again.
        let mut retry = false;
        // Rows whose takeover hit a store error: they stay as they are and
        // skip the release below, or the same pass would free the very lease
        // the retry is meant to carry over.
        let mut keep = Vec::new();
        for (host, vmid) in wanted {
            let key = (host.clone(), vmid);
            let active = lock(&self.active);
            if active.contains_key(&key) || lock(&self.held).contains_key(&key) {
                continue;
            }
            // A lease kept renewed while the journal's host was unknown is
            // already this guest's.
            if let Some(g) = st.bridge.remove(&key) {
                lock(&self.held).insert(key, g);
                tracing::info!(%host, vmid, "holding a guest with an update journal");
                continue;
            }
            // The same job id renews the earlier run's own lease; a guest
            // with none gets a new one.
            let at = st
                .rows
                .iter()
                .position(|l| l.host == host && l.vmid == vmid);
            let job = at
                .and_then(|i| {
                    st.rows[i]
                        .holder
                        .split_once('/')
                        .map(|(_, j)| j.to_string())
                })
                .unwrap_or_else(|| "journal".into());
            match self
                .leases
                .acquire(&host, vmid, Purpose::OciUpdate, &job, DEFAULT_TTL)
            {
                Ok(g) => {
                    if let Some(i) = at {
                        st.rows.remove(i);
                    }
                    lock(&self.held).insert(key, g);
                    tracing::info!(%host, vmid, "holding a guest with an update journal");
                }
                // Someone else holds it: nothing to take over.
                Err(e @ AcquireError::Held(_)) => {
                    if let Some(i) = at {
                        st.rows.remove(i);
                    }
                    tracing::warn!(%host, vmid, error = %e,
                        "cannot hold a guest that has an update journal");
                }
                // The row stays, and the guest is tried again.
                Err(e @ AcquireError::Store(_)) => {
                    retry = true;
                    if let Some(i) = at {
                        keep.push(st.rows.remove(i));
                    }
                    tracing::warn!(%host, vmid, error = %e,
                        "cannot hold a guest that has an update journal; trying again");
                }
            }
            drop(active);
        }
        // A guest can only carry an unresolved journal if its host has not
        // reported, or reports that journal's node for it. The standalone
        // hosts reuse VMIDs, so a reporting host's guest of the same number is
        // another guest and its lease is released.
        let bridgeable = |host: &str, v: u32| {
            unresolved
                .iter()
                .any(|(node, u)| *u == v && Self::node_of(snap, host, v).is_none_or(|n| n == *node))
        };
        for l in std::mem::take(&mut st.rows) {
            if bridgeable(&l.host, l.vmid) {
                let job = l.holder.split_once('/').map_or("journal", |(_, j)| j);
                match self
                    .leases
                    .acquire(&l.host, l.vmid, Purpose::OciUpdate, job, DEFAULT_TTL)
                {
                    Ok(g) => {
                        st.bridge.insert((l.host.clone(), l.vmid), g);
                    }
                    Err(AcquireError::Held(_)) => {}
                    Err(AcquireError::Store(e)) => {
                        retry = true;
                        tracing::warn!(host = %l.host, vmid = l.vmid, error = %e, "cannot renew a lease; trying again");
                        st.rows.push(l);
                    }
                }
            } else if let Err(e) = self.leases.release(&l) {
                retry = true;
                tracing::warn!(host = %l.host, vmid = l.vmid, error = %e, "cannot release a lease; trying again");
                st.rows.push(l);
            }
        }
        st.rows.extend(keep);
        // A journal that is gone, or found on another host, ends the bridge.
        st.bridge.retain(|(h, v), _| bridgeable(h, *v));
        for (node, vmid) in &unresolved {
            tracing::debug!(%node, vmid, "no host has reported this journal's node yet");
        }
        if unresolved.is_empty() && !retry && st.rows.is_empty() {
            return true;
        }
        *stale = Some(st);
        false
    }

    /// Settles the previous run's leases as soon as the inventory has a
    /// snapshot that names every journal's host, trying again every few
    /// seconds for as long as it takes: a host that is down at the restart
    /// may come back much later.
    pub fn spawn_lease_reconcile(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let oci = self.clone();
        tokio::spawn(async move {
            let mut tries = 0u32;
            loop {
                if let Some(snap) = oci.inventory.current() {
                    if oci.reconcile_leases(&snap) {
                        return;
                    }
                }
                tries += 1;
                if tries == RECONCILE_WARN_AFTER {
                    tracing::warn!("some update journals still name a node no host has reported (or their guests cannot be held); trying on");
                }
                tokio::time::sleep(RECONCILE_EVERY).await;
            }
        })
    }

    /// Lets an operator's break release the hold of a guest whose update
    /// journal is gone (removed by hand): nothing then needs the hold. `true`
    /// when it was dropped. A guest with a running job or a journal is not
    /// touched.
    pub(crate) fn release_orphaned_hold(&self, host: &str, vmid: u32) -> bool {
        let key = (host.to_string(), vmid);
        // Under `active`, as every other move in or out of `held`.
        let active = lock(&self.active);
        if active.contains_key(&key) {
            return false;
        }
        let mut held = lock(&self.held);
        if !held.contains_key(&key) {
            return false;
        }
        let Some(snap) = self.inventory.current() else {
            return false;
        };
        let Some(node) = Self::node_of(&snap, host, vmid) else {
            return false;
        };
        if journal_path(&self.settings.journal_dir, &node, vmid).exists() {
            return false;
        }
        let g = held.remove(&key);
        drop(held);
        drop(g);
        drop(active);
        true
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub fn leases(&self) -> &Arc<Leases> {
        &self.leases
    }

    fn slot(&self, name: &str) -> Option<&HostSlot> {
        self.hosts.iter().find(|h| h.name == name)
    }

    fn knows(&self, name: &str) -> bool {
        self.slot(name).is_some()
    }

    /// The configuration says `name` is an appliance, which OCI updates do not support: it has
    /// no PVE token to update with and no host agent (design 3.4).
    fn is_appliance(&self, name: &str) -> bool {
        self.settings
            .enrol
            .hosts
            .iter()
            .any(|h| h.name == name && h.kind == concord_core::HostKind::Appliance)
    }

    /// The host's updater as it is now, or why there is none; `None` for a
    /// host that is not configured.
    fn updates(&self, name: &str) -> Option<Result<Arc<Updater>, String>> {
        self.slot(name).map(|h| lock(&h.state).updates.clone())
    }

    /// Takes the guest for a write that runs in the request. `Err` names the
    /// job already holding it.
    pub(crate) fn claim(&self, host: &str, vmid: u32, id: &str) -> Result<Claim<'_>, String> {
        let key = (host.to_string(), vmid);
        let mut active = lock(&self.active);
        if let Some(j) = active.get(&key) {
            return Err(j.clone());
        }
        if lock(&self.enrol.changing).contains(host) {
            return Err(enrol::ENROLLING.into());
        }
        active.insert(key.clone(), id.to_string());
        Ok(Claim { oci: self, key })
    }

    fn running(&self, host: &str, vmid: u32) -> Option<String> {
        lock(&self.active).get(&(host.to_string(), vmid)).cloned()
    }

    /// The node a guest lives on: the inventory's, or else its host's.
    fn node_of(snap: &EstateSnapshot, host: &str, vmid: u32) -> Option<String> {
        let h = snap.hosts.iter().find(|h| h.name == host)?;
        h.guests
            .iter()
            .find(|g| g.vmid == vmid)
            .map(|g| g.node.clone())
            .or_else(|| h.node.clone())
    }

    /// What the engine needs for one guest of an enabled host.
    pub(crate) fn options(
        &self,
        host: &str,
        u: &Updater,
        node: &str,
        vmid: u32,
    ) -> Result<UpdateOptions, String> {
        if u.scratch.contains(&vmid) {
            return Err(format!("guest {vmid} is inside the scratch VMID range"));
        }
        let mut o = UpdateOptions::new(
            node,
            vmid,
            self.settings.journal_dir.clone(),
            PathBuf::new(),
        );
        o.records = Some(Arc::new(HostRecords {
            store: self.store.clone(),
            host: host.to_string(),
            node: node.to_string(),
        }));
        o.template_storage = u.template_storage.clone();
        o.template_prefix = u.template_prefix.clone();
        o.scratch_vmids = u.scratch.clone();
        o.scratch_pool = Some(u.pool.clone());
        o.backup_storage = Some(u.backup_storage.clone());
        o.platform = Some(u.platform.clone());
        o.agent = u.agent.clone();
        o.poll_interval = self.settings.poll_interval;
        o.settle = self.settings.settle;
        o.binds = self
            .store
            .bind_classes(host, vmid)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| {
                let c = match r.class {
                    BindClass::Config => concord_oci::update::BindClass::Configuration,
                    BindClass::Bulk => concord_oci::update::BindClass::Bulk,
                };
                (r.source, c)
            })
            .collect();
        Ok(o)
    }

    fn host_views(&self) -> Vec<HostView> {
        self.hosts
            .iter()
            .map(|h| {
                let s = lock(&h.state);
                HostView {
                    host: h.name.clone(),
                    updates_enabled: s.updates.is_ok(),
                    reason: s.updates.as_ref().err().cloned(),
                    source: s.from,
                }
            })
            .collect()
    }

    /// The guests the view covers: OCI-looking containers in the inventory,
    /// and every adopted guest whether or not it still looks like one.
    fn candidates(
        &self,
        snap: &EstateSnapshot,
    ) -> anyhow::Result<BTreeMap<(usize, u32), Candidate>> {
        let mut out = BTreeMap::new();
        for (i, h) in self.hosts.iter().enumerate() {
            let Some(inv) = snap.hosts.iter().find(|x| x.name == h.name) else {
                continue;
            };
            for g in &inv.guests {
                if g.kind != concord_core::GuestKind::Lxc || g.template {
                    continue;
                }
                // PVE writes `entrypoint` or `lxc.init.*` lines for an OCI
                // container; the inventory names both as withheld. A config
                // PVE refused to a read-only token sets `env`, which OCI
                // containers nearly always do, so it is shown too.
                let looks = g
                    .config_omitted
                    .iter()
                    .any(|k| k == "entrypoint" || k == "lxc")
                    || g.config_restricted;
                if looks {
                    out.insert(
                        (i, g.vmid),
                        Candidate {
                            name: g.name.clone(),
                            node: Some(g.node.clone()),
                            config: g.config.clone(),
                        },
                    );
                }
            }
        }
        for (host, vmid, _) in self.store.images()? {
            let Some(i) = self.hosts.iter().position(|h| h.name == host) else {
                continue;
            };
            out.entry((i, vmid)).or_insert_with(|| {
                let g = snap
                    .hosts
                    .iter()
                    .find(|x| x.name == host)
                    .and_then(|h| h.guests.iter().find(|g| g.vmid == vmid));
                Candidate {
                    name: g.and_then(|g| g.name.clone()),
                    node: Self::node_of(snap, &host, vmid),
                    config: g.and_then(|g| g.config.clone()),
                }
            });
        }
        Ok(out)
    }

    /// The guest's host-path mounts: from the inventory's config, or else
    /// read with the update token (which sees the configs PVE withholds
    /// from the read-only one) and kept briefly.
    async fn mounts_of(
        &self,
        host: &str,
        node: Option<&str>,
        vmid: u32,
        config: Option<&Map<String, Value>>,
    ) -> Vec<Mount> {
        if let Some(c) = config {
            return mounts(c);
        }
        let key = (host.to_string(), vmid);
        if let Some((at, m)) = lock(&self.facts).get(&key) {
            if at.elapsed() < FACTS_TTL {
                return m.clone();
            }
        }
        let (Some(node), Some(Ok(u))) = (node, self.updates(host)) else {
            return Vec::new();
        };
        let found = tokio::time::timeout(FACTS_TIMEOUT, read_config(u.api.as_ref(), node, vmid))
            .await
            .ok()
            .and_then(Result::ok)
            .map(|c| mounts(&c))
            .unwrap_or_default();
        lock(&self.facts).insert(key, (Instant::now(), found.clone()));
        found
    }

    async fn view(&self, host: &str, vmid: u32, c: &Candidate) -> anyhow::Result<GuestView> {
        let record = self.store.image(host, vmid)?;
        let latest = self.store.latest(host, vmid)?;
        let classes = self.store.bind_classes(host, vmid)?;
        let mounts = self
            .mounts_of(host, c.node.as_deref(), vmid, c.config.as_ref())
            .await;
        let binds = mounts
            .into_iter()
            .map(|m| {
                let class = if m.read_only {
                    "read-only"
                } else {
                    classes
                        .iter()
                        .find(|r| bind_source(&r.source) == bind_source(&m.source))
                        .map_or("unclassified", |r| r.class.as_str())
                };
                BindView {
                    mp: m.mp,
                    path: m.source,
                    read_only: m.read_only,
                    class,
                }
            })
            .collect();
        let (state, job) = self.state(host, c.node.as_deref(), vmid, record.is_some());
        let parked = match &c.node {
            Some(n) => read_parked(&parked_path(&self.settings.journal_dir, n, vmid))
                .map(|l| l.into_iter().map(|p| p.volid).collect())
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let last = self
            .store
            .last_event(host, vmid, UPDATE_KINDS)?
            .map(|e| LastView {
                kind: e.kind,
                at: e.at,
                result: e.result,
                backup: e.backup,
            });
        let update_available = match (&record, &latest) {
            (Some(r), Some(l)) => {
                l.reference == r.reference
                    && l.platform_digest
                        .as_deref()
                        .is_some_and(|d| d != r.platform_digest.to_string())
            }
            _ => false,
        };
        Ok(GuestView {
            host: host.to_string(),
            vmid,
            name: c.name.clone(),
            reference: record.as_ref().map(|r| r.reference.clone()),
            platform_digest: record.as_ref().map(|r| r.platform_digest.to_string()),
            recorded_at: record.as_ref().map(|r| r.recorded_at),
            // A check of the reference the guest followed before an update
            // says nothing about the one it follows now.
            latest: latest
                .filter(|l| record.as_ref().is_none_or(|r| r.reference == l.reference))
                .map(|l| LatestView {
                    platform_digest: l.platform_digest,
                    checked_at: Some(l.checked_at),
                    error: l.error,
                }),
            update_available,
            state,
            job,
            lease: self.leases.get(host, vmid)?,
            binds,
            last,
            parked,
        })
    }

    fn state(
        &self,
        host: &str,
        node: Option<&str>,
        vmid: u32,
        adopted: bool,
    ) -> (&'static str, Option<String>) {
        // An adopt or a bind change holds the guest for a moment only, and
        // has no job to show.
        if let Some(j) = self.running(host, vmid).filter(|j| !is_claim(j)) {
            return ("job-running", Some(j));
        }
        let journal =
            node.map(|n| peek_journal(&journal_path(&self.settings.journal_dir, n, vmid)));
        match journal {
            Some(Ok(Some(j))) if j.step == Step::Verified => ("awaiting-commit", None),
            // A journal that cannot be read is no less an update in flight.
            Some(Ok(Some(_)) | Err(_)) => ("needs-recover", None),
            _ if adopted => ("idle", None),
            _ => ("unmanaged", None),
        }
    }

    /// Every guest the view covers, in configuration order.
    pub(crate) async fn guests(&self, snap: &EstateSnapshot) -> anyhow::Result<Vec<GuestView>> {
        let mut out = Vec::new();
        for ((i, vmid), c) in self.candidates(snap)? {
            out.push(self.view(&self.hosts[i].name, vmid, &c).await?);
        }
        Ok(out)
    }

    /// One guest: covered by the view, or any container the inventory has.
    pub(crate) async fn guest(
        &self,
        snap: &EstateSnapshot,
        host: &str,
        vmid: u32,
    ) -> anyhow::Result<Option<GuestView>> {
        let i = match self.hosts.iter().position(|h| h.name == host) {
            Some(i) => i,
            None => return Ok(None),
        };
        let mut all = self.candidates(snap)?;
        let c = match all.remove(&(i, vmid)) {
            Some(c) => c,
            None => {
                let g = snap
                    .hosts
                    .iter()
                    .find(|h| h.name == host)
                    .and_then(|h| h.guests.iter().find(|g| g.vmid == vmid))
                    .filter(|g| g.kind == concord_core::GuestKind::Lxc);
                match g {
                    Some(g) => Candidate {
                        name: g.name.clone(),
                        node: Some(g.node.clone()),
                        config: g.config.clone(),
                    },
                    None => return Ok(None),
                }
            }
        };
        Ok(Some(self.view(host, vmid, &c).await?))
    }

    /// Re-resolves every adopted guest's reference, forever. Changes nothing
    /// but what `latest` shows.
    pub fn spawn_checks(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let oci = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(oci.settings.first_check).await;
            loop {
                match oci.store.images() {
                    Ok(all) => {
                        for (host, vmid, _) in all {
                            if let Err(e) = jobs::check(&oci, &host, vmid).await {
                                tracing::debug!(%host, vmid, error = %e, "periodic check failed");
                            }
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "periodic check cannot read the store"),
                }
                tokio::time::sleep(oci.settings.check_interval).await;
            }
        })
    }

    fn platform(&self, host: &str) -> Platform {
        match self.updates(host) {
            Some(Ok(u)) => u.platform.clone(),
            _ => Platform::linux_amd64(),
        }
    }
}

async fn read_config(
    api: &dyn PveApi,
    node: &str,
    vmid: u32,
) -> Result<Map<String, Value>, concord_pve::PveError> {
    let path = api_path(&["nodes", node, "lxc", &vmid.to_string(), "config"])?;
    match api.request(Method::Get, &path, &[]).await? {
        Value::Object(m) => Ok(m),
        _ => Err(concord_pve::PveError::InvalidRequest(
            "the config is not an object".into(),
        )),
    }
}

/// `dir` and its parents, new ones 0700.
pub fn create_private_dir(dir: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| anyhow::anyhow!("creating {}: {e}", dir.display()))
}

/// The update journals in `dir`, as (node, vmid, step); the step is `None`
/// for a journal that cannot be read.
fn journals(dir: &Path) -> Vec<(String, u32, Option<Step>)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(rest) = name
            .to_str()
            .and_then(|n| n.strip_prefix("update-"))
            .and_then(|n| n.strip_suffix(".json"))
        else {
            continue;
        };
        let Some((node, vmid)) = rest.rsplit_once('-') else {
            continue;
        };
        let Ok(vmid) = vmid.parse() else { continue };
        let step = peek_journal(&e.path()).ok().flatten().map(|j| j.step);
        out.push((node.to_string(), vmid, step));
    }
    out
}

/// One host's updater from its configuration, or why there is none. The
/// update token is used for nothing else; the inventory keeps its own.
pub fn updater(h: &HostConfig, secrets: &Secrets) -> Result<Updater, String> {
    if h.kind == concord_core::HostKind::Appliance {
        return Err("appliance: OCI updates are not supported in v1".into());
    }
    let Some(u) = &h.updates else {
        return Err("no [hosts.updates] in the configuration for this host".into());
    };
    let Some(secret) = secrets.update(&h.name) else {
        return Err(format!(
            "no update token secret: add \"{}/update\" to the secrets file or set {}",
            h.name,
            concord_config::update_env_var(&h.name)
        ));
    };
    let (user, id) = ApiToken::parse_full_id(&u.token_id).map_err(|e| e.to_string())?;
    let token = ApiToken::new(user, id, secret.clone());
    let api = HttpPveClient::new(h.api_url.clone(), token, h.fingerprint, UPDATE_PVE_TIMEOUT)
        .map_err(|e| format!("update client: {e}"))?;
    let agent = agent(h, secrets)?;
    Ok(Updater {
        api: Arc::new(api),
        agent,
        pool: u.pool.clone(),
        scratch: u.scratch_vmid_first..=u.scratch_vmid_last,
        template_storage: u.template_storage.clone(),
        backup_storage: u.backup_storage.clone(),
        platform: u
            .platform
            .parse()
            .map_err(|e: concord_oci::ReferenceError| e.to_string())?,
        template_prefix: "concord-".into(),
        check_pool: true,
    })
}

/// The host agent of a host with updates, if its configuration names one.
pub fn agent(h: &HostConfig, secrets: &Secrets) -> Result<Option<Arc<dyn BindAgent>>, String> {
    let Some(u) = &h.updates else {
        return Ok(None);
    };
    let (Some(url), Some(fp)) = (&u.agent_url, &u.agent_fingerprint) else {
        return Ok(None);
    };
    let Some(t) = secrets.agent(&h.name) else {
        return Err(format!(
            "no host agent token: add \"{}/agent\" to the secrets file or set {}",
            h.name,
            concord_config::agent_env_var(&h.name)
        ));
    };
    let a = HttpAgent::new(url.as_str(), *fp, t.expose().to_string(), AGENT_TIMEOUT)
        .map_err(|e| e.to_string())?;
    Ok(Some(Arc::new(a)))
}

/// Every configured host, with updates where they are configured and can be
/// set up.
pub fn hosts(config: &Config, secrets: &Secrets) -> Vec<OciHost> {
    config
        .hosts
        .iter()
        .map(|h| OciHost {
            name: h.name.clone(),
            updates: updater(h, secrets),
        })
        .collect()
}

/// The hosts whose configuration asks for updates that are off, with why.
/// Read once the test harness has put its client in (which needs no update
/// secret), so a harness run is not told that the host it updates is off.
pub fn updates_off<'a>(config: &Config, hosts: &'a [OciHost]) -> Vec<(&'a str, &'a str)> {
    config
        .hosts
        .iter()
        .zip(hosts)
        .filter(|(c, _)| c.updates.is_some())
        .filter_map(|(_, h)| match &h.updates {
            Err(why) => Some((h.name.as_str(), why.as_str())),
            Ok(_) => None,
        })
        .collect()
}
