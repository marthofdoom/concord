//! Guest leases (CON-16): the one place job runners say "this guest is mine
//! for now", across jobs, restarts and, later, instances.
//!
//! A lease is a row in the state store with an expiry. [`Leases::acquire`]
//! returns a [`LeaseGuard`] that renews it in the background while the work
//! runs and gives it up when dropped. A Concord that dies without dropping
//! anything leaves a lease that runs out by itself, and the next start of the
//! same instance reconciles what it left (see [`Leases::previous_run`]).
//!
//! Leases protect within one Concord instance. Each instance has its own
//! `concord.db`, so two instances never see each other's leases; sharing them
//! is CON-17's job.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Extension, Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use concord_store::{Acquired, Lease, Store, StoreError};
use serde::Serialize;
use serde_json::json;

use crate::users::Role;
use crate::{error, Identity};

/// How long a lease lasts without a renewal.
pub const DEFAULT_TTL: Duration = Duration::from_secs(600);
/// The term every grant carries until an election (CON-17) gives out others.
pub const INITIAL_TERM: u64 = 1;
const INSTANCE_FILE: &str = "instance-id";

/// Why a guest is held. The store keeps the word, so a purpose added here
/// needs no migration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    OciUpdate,
    Migration,
    Balance,
    Backup,
}

impl Purpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Purpose::OciUpdate => "oci-update",
            Purpose::Migration => "migration",
            Purpose::Balance => "balance",
            Purpose::Backup => "backup",
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A lease as the API and the guest views show it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LeaseView {
    pub host: String,
    pub vmid: u32,
    pub purpose: String,
    /// The Concord instance and the job that took it.
    pub instance: String,
    pub job: String,
    pub acquired: u64,
    /// Unix seconds; past it the lease holds nothing.
    pub expires: u64,
    pub term: u64,
    pub expired: bool,
    /// Held by this instance.
    pub mine: bool,
    /// Held by this instance, with its work (a running job, or an update
    /// awaiting commit or rollback) still alive in this process: not
    /// breakable, because breaking it would only unprotect that work.
    pub live: bool,
}

/// What holds a guest, when it asked.
#[derive(Debug)]
pub enum AcquireError {
    Held(Box<LeaseView>),
    Store(String),
}

impl std::fmt::Display for AcquireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AcquireError::Held(l) => write!(
                f,
                "guest {}/{} is held by {} ({}/{}) until {}",
                l.host, l.vmid, l.purpose, l.instance, l.job, l.expires
            ),
            AcquireError::Store(e) => write!(f, "{e}"),
        }
    }
}

pub struct Leases {
    store: Arc<Store>,
    instance: String,
    term: u64,
    /// The guests whose guard is alive in this process, with its holder.
    /// Locked across the store write of an acquire, a release and a break,
    /// so a break cannot slip between a grant and its registration.
    live: Mutex<HashMap<(String, u32), String>>,
    /// Asked before a break: drops the hold of a guest nothing needs any
    /// more. Set once by the OCI service, which owns the holds of journaled
    /// guests.
    orphan: Mutex<Option<OrphanCheck>>,
}

/// Whether the hold of `(host, vmid)` was dropped because its journal is gone.
pub type OrphanCheck = Arc<dyn Fn(&str, u32) -> bool + Send + Sync>;

/// What breaking a guest's lease came to.
#[derive(Debug)]
pub enum Broke {
    Broken(Box<LeaseView>),
    /// The guest holds no lease.
    Nothing,
    /// This instance's own work still holds it; nothing was changed.
    Live(Box<LeaseView>),
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Leases {
    pub fn new(store: Arc<Store>, instance: String) -> Arc<Leases> {
        Arc::new(Leases {
            store,
            instance,
            term: INITIAL_TERM,
            live: Mutex::default(),
            orphan: Mutex::default(),
        })
    }

    pub fn set_orphan_check(&self, check: OrphanCheck) {
        *lock(&self.orphan) = Some(check);
    }

    /// This Concord's id: the first half of every holder it writes.
    pub fn instance(&self) -> &str {
        &self.instance
    }

    fn view(&self, l: &Lease, at: u64) -> LeaseView {
        let live = lock(&self.live);
        self.view_with(&live, l, at)
    }

    fn view_with(&self, live: &HashMap<(String, u32), String>, l: &Lease, at: u64) -> LeaseView {
        let (instance, job) = l.holder.split_once('/').unwrap_or((&l.holder, ""));
        LeaseView {
            host: l.host.clone(),
            vmid: l.vmid,
            purpose: l.purpose.clone(),
            instance: instance.to_string(),
            job: job.to_string(),
            acquired: l.acquired,
            expires: l.expires,
            term: l.term,
            expired: !l.live(at),
            mine: instance == self.instance,
            live: instance == self.instance
                && live.get(&(l.host.clone(), l.vmid)) == Some(&l.holder),
        }
    }

    /// Takes the guest for `purpose` on behalf of `job`. The guard keeps the
    /// lease alive until it is dropped: renewed every `ttl / 3`, which needs a
    /// running tokio runtime (without one the lease is not renewed and simply
    /// runs out after `ttl`).
    pub fn acquire(
        self: &Arc<Self>,
        host: &str,
        vmid: u32,
        purpose: Purpose,
        job: &str,
        ttl: Duration,
    ) -> Result<LeaseGuard, AcquireError> {
        let holder = format!("{}/{job}", self.instance);
        let at = now();
        let ttl_secs = ttl.as_secs().max(1);
        let mut live = lock(&self.live);
        match self
            .store
            .lease_acquire(
                host,
                vmid,
                &holder,
                purpose.as_str(),
                at,
                ttl_secs,
                self.term,
            )
            .map_err(|e| AcquireError::Store(e.to_string()))?
        {
            Acquired::Held(l) => Err(AcquireError::Held(Box::new(self.view_with(&live, &l, at)))),
            Acquired::Granted(_) => {
                live.insert((host.to_string(), vmid), holder.clone());
                drop(live);
                let held = Arc::new(AtomicBool::new(true));
                let renewer = tokio::runtime::Handle::try_current().ok().map(|rt| {
                    let (leases, held, host, holder) = (
                        self.clone(),
                        held.clone(),
                        host.to_string(),
                        holder.clone(),
                    );
                    rt.spawn(async move {
                        let every = (ttl / 3).max(Duration::from_millis(10));
                        loop {
                            tokio::time::sleep(every).await;
                            match leases
                                .store
                                .lease_renew(&host, vmid, &holder, now(), ttl_secs)
                            {
                                Ok(true) => {}
                                Ok(false) => {
                                    held.store(false, Ordering::SeqCst);
                                    tracing::error!(%host, vmid, %holder,
                                        "the lease was taken or broken while its work ran; the guest is no longer protected");
                                    return;
                                }
                                // A failed write is retried on the next beat; the
                                // lease runs out only if it keeps failing.
                                Err(e) => tracing::warn!(%host, vmid, error = %e, "cannot renew a lease"),
                            }
                        }
                    })
                });
                Ok(LeaseGuard {
                    leases: self.clone(),
                    host: host.to_string(),
                    vmid,
                    holder,
                    held,
                    renewer,
                })
            }
        }
    }

    /// Every lease, expired ones marked as such.
    pub fn list(&self) -> Result<Vec<LeaseView>, StoreError> {
        let at = now();
        Ok(self
            .store
            .leases()?
            .iter()
            .map(|l| self.view(l, at))
            .collect())
    }

    /// The guest's live lease, if it has one.
    pub fn get(&self, host: &str, vmid: u32) -> Result<Option<LeaseView>, StoreError> {
        let at = now();
        Ok(self
            .store
            .lease(host, vmid)?
            .filter(|l| l.live(at))
            .map(|l| self.view(&l, at)))
    }

    /// The leases an earlier run of this instance left behind. Call it
    /// before any job of this run starts: nothing of an earlier run is still
    /// working, whatever its lease says. The caller decides each one: give it
    /// up with [`Leases::release`], or take it over with [`Leases::acquire`]
    /// under the same job id (a holder asking again renews its own lease).
    pub fn previous_run(&self) -> Result<Vec<Lease>, StoreError> {
        let prefix = format!("{}/", self.instance);
        Ok(self
            .store
            .leases()?
            .into_iter()
            .filter(|l| l.holder.starts_with(&prefix))
            .collect())
    }

    /// Gives up a lease [`Leases::previous_run`] returned, logging it. `false`:
    /// it was no longer that holder's.
    pub fn release(&self, l: &Lease) -> Result<bool, StoreError> {
        let gone = self.store.lease_release(&l.host, l.vmid, &l.holder)?;
        if gone {
            tracing::warn!(host = %l.host, vmid = l.vmid, purpose = %l.purpose, holder = %l.holder,
                "released a lease left by a previous run of this Concord");
        }
        Ok(gone)
    }

    /// An operator's removal of a lease, whoever holds it, unless this
    /// instance's own work still holds it.
    pub fn break_lease(&self, host: &str, vmid: u32) -> Result<Broke, StoreError> {
        let at = now();
        let check = lock(&self.orphan).clone();
        // Outside the `live` lock: dropping a guard takes it.
        if let (Some(check), Some(l)) = (check, self.store.lease(host, vmid)?) {
            if check(host, vmid) {
                return Ok(Broke::Broken(Box::new(self.view(&l, at))));
            }
        }
        let live = lock(&self.live);
        let Some(l) = self.store.lease(host, vmid)? else {
            return Ok(Broke::Nothing);
        };
        let v = self.view_with(&live, &l, at);
        if v.live {
            return Ok(Broke::Live(Box::new(v)));
        }
        Ok(match self.store.lease_break(host, vmid)? {
            Some(l) => Broke::Broken(Box::new(self.view_with(&live, &l, at))),
            None => Broke::Nothing,
        })
    }
}

/// A held lease. Dropping it releases the guest.
pub struct LeaseGuard {
    leases: Arc<Leases>,
    host: String,
    vmid: u32,
    holder: String,
    held: Arc<AtomicBool>,
    renewer: Option<tokio::task::JoinHandle<()>>,
}

impl LeaseGuard {
    /// Whether the lease is still this guard's: false once a renewal found it
    /// broken or taken.
    pub fn is_held(&self) -> bool {
        self.held.load(Ordering::SeqCst)
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if let Some(r) = self.renewer.take() {
            r.abort();
        }
        let mut live = lock(&self.leases.live);
        let key = (self.host.clone(), self.vmid);
        if live.get(&key) == Some(&self.holder) {
            live.remove(&key);
        }
        match self
            .leases
            .store
            .lease_release(&self.host, self.vmid, &self.holder)
        {
            Ok(_) => {}
            // It then runs out by itself.
            Err(e) => tracing::warn!(host = %self.host, vmid = self.vmid, error = %e,
                "cannot release a lease; it will expire"),
        }
    }
}

/// This Concord's persistent id, made on first use. A new id would orphan the
/// leases of the old one until they expire.
pub fn instance_id(state_dir: &Path) -> anyhow::Result<String> {
    let path = state_dir.join(INSTANCE_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let id = text.trim();
            if valid_id(id) {
                return Ok(id.to_string());
            }
            // A new id orphans the leases of the old one, so this is said.
            tracing::warn!(path = %path.display(),
                "the instance id file is malformed; replacing it with a new id");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        // Not replaced: a new id would hide the previous run's leases behind
        // "another Concord" until they expire.
        Err(e) => anyhow::bail!("reading {}: {e}", path.display()),
    }
    let id = new_instance_id()?;
    concord_config::write_private(&path, &format!("{id}\n"))
        .map_err(|e| anyhow::anyhow!("writing {}: {e}", path.display()))?;
    Ok(id)
}

/// A fresh id; ids are not secrets.
pub fn new_instance_id() -> anyhow::Result<String> {
    let b = crate::users::random::<8>().map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(crate::users::hex(&b[..]))
}

fn valid_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn routes(leases: Arc<Leases>) -> Router {
    Router::new()
        .route("/api/v1/leases", get(list))
        .route(
            "/api/v1/leases/{host}/{vmid}",
            axum::routing::delete(break_one),
        )
        .with_state(leases)
}

async fn list(State(l): State<Arc<Leases>>) -> Response {
    match l.list() {
        Ok(all) => Json(json!({ "instance": l.instance(), "leases": all })).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "cannot read leases");
            error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        }
    }
}

async fn break_one(
    State(l): State<Arc<Leases>>,
    Extension(who): Extension<Identity>,
    UrlPath((host, vmid)): UrlPath<(String, String)>,
) -> Response {
    // The gate already refuses writes from anyone else; asked again so a
    // route merged some other way cannot write for a read-only caller.
    if who.role != Role::Admin {
        return error(StatusCode::FORBIDDEN, "read-only: this needs an admin");
    }
    let Ok(vmid) = vmid.parse::<u32>() else {
        return error(StatusCode::BAD_REQUEST, "the VMID must be a number");
    };
    match l.break_lease(&host, vmid) {
        Ok(Broke::Live(held)) => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "this Concord's own work still holds the guest: a running job (wait for it to end) or an update whose journal still exists (finish it with commit, rollback or recover). Breaking the lease would only unprotect it. Once the journal is gone, breaking it releases the guest",
                "code": "busy",
                "job": held.job,
                "lease": held,
            })),
        )
            .into_response(),
        Ok(Broke::Broken(was)) => {
            tracing::warn!(target: "audit", user = %who.user, action = "lease-break", %host, vmid,
                purpose = %was.purpose, holder = %was.instance, job = %was.job, expired = was.expired, "lease");
            Json(json!({ "broken": was })).into_response()
        }
        Ok(Broke::Nothing) => error(StatusCode::NOT_FOUND, "that guest holds no lease"),
        Err(e) => {
            tracing::error!(error = %e, "cannot break a lease");
            error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leases() -> Arc<Leases> {
        Leases::new(Arc::new(Store::in_memory().unwrap()), "aaaa".into())
    }

    #[tokio::test]
    async fn two_acquirers_one_wins_and_the_loser_is_told_who_has_it() {
        let l = leases();
        let first = l
            .acquire("h1", 120, Purpose::Migration, "m1", DEFAULT_TTL)
            .unwrap();
        let AcquireError::Held(v) = l
            .acquire("h1", 120, Purpose::OciUpdate, "j2", DEFAULT_TTL)
            .err()
            .unwrap()
        else {
            panic!("not refused as held")
        };
        assert_eq!((v.purpose.as_str(), v.job.as_str()), ("migration", "m1"));
        assert!(v.mine && !v.expired);
        assert!(first.is_held());
        // Another guest is not affected.
        l.acquire("h1", 121, Purpose::OciUpdate, "j2", DEFAULT_TTL)
            .unwrap();
    }

    #[tokio::test]
    async fn dropping_the_guard_releases_the_guest() {
        let l = leases();
        let g = l
            .acquire("h1", 120, Purpose::Backup, "b1", DEFAULT_TTL)
            .unwrap();
        assert_eq!(l.get("h1", 120).unwrap().unwrap().purpose, "backup");
        drop(g);
        assert!(l.get("h1", 120).unwrap().is_none());
        assert!(l.list().unwrap().is_empty());
        l.acquire("h1", 120, Purpose::Balance, "x", DEFAULT_TTL)
            .unwrap();
    }

    #[tokio::test]
    async fn a_guard_renews_while_held_and_an_unrenewed_lease_runs_out() {
        let l = leases();
        let g = l
            .acquire("h1", 120, Purpose::OciUpdate, "j1", Duration::from_secs(2))
            .unwrap();
        // Past two lifetimes of the first expiry, renewed every ttl / 3.
        tokio::time::sleep(Duration::from_millis(3300)).await;
        assert!(g.is_held());
        assert!(l.get("h1", 120).unwrap().is_some(), "renewal kept it live");
        // The same lease without a renewer (no one to renew it) is
        // reclaimable once its second is up.
        let store = l.store.clone();
        store
            .lease_acquire("h1", 121, "aaaa/dead", "oci-update", now() - 10, 1, 1)
            .unwrap();
        assert!(l.get("h1", 121).unwrap().is_none());
        assert!(l.list().unwrap().iter().any(|v| v.vmid == 121 && v.expired));
        l.acquire("h1", 121, Purpose::Migration, "m", DEFAULT_TTL)
            .unwrap();
    }

    #[tokio::test]
    async fn a_broken_lease_is_noticed_by_its_guard() {
        let l = leases();
        let g = l
            .acquire("h1", 120, Purpose::OciUpdate, "j1", Duration::from_secs(1))
            .unwrap();
        // Its guard is alive here, so this is refused; take it away under
        // the guard's feet through the store, as a stale lease would be.
        assert!(matches!(l.break_lease("h1", 120).unwrap(), Broke::Live(_)));
        assert!(l.store.lease_break("h1", 120).unwrap().is_some());
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(!g.is_held());
        // Dropping a guard that lost its lease takes nothing from the new holder.
        let other = l
            .acquire("h1", 120, Purpose::Migration, "m1", DEFAULT_TTL)
            .unwrap();
        drop(g);
        assert!(l.get("h1", 120).unwrap().is_some());
        assert!(other.is_held());
    }

    #[test]
    fn previous_run_lists_and_releases_only_this_instances_leases() {
        let store = Arc::new(Store::in_memory().unwrap());
        store
            .lease_acquire("h1", 1, "aaaa/old", "oci-update", now(), 600, 1)
            .unwrap();
        store
            .lease_acquire("h1", 2, "bbbb/other", "migration", now(), 600, 1)
            .unwrap();
        let l = Leases::new(store, "aaaa".into());
        let old = l.previous_run().unwrap();
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].vmid, 1);
        assert!(l.release(&old[0]).unwrap());
        let left = l.list().unwrap();
        assert_eq!(left.len(), 1);
        assert!(!left[0].mine && !left[0].live);
    }

    #[tokio::test]
    async fn a_lease_of_this_instances_live_work_cannot_be_broken_and_a_stale_one_can() {
        let l = leases();
        let g = l
            .acquire("h1", 120, Purpose::OciUpdate, "j1", DEFAULT_TTL)
            .unwrap();
        let Broke::Live(v) = l.break_lease("h1", 120).unwrap() else {
            panic!("broken under live work")
        };
        assert_eq!((v.job.as_str(), v.live), ("j1", true));
        // Untouched: still held, still the guard's.
        assert!(g.is_held());
        assert!(l.get("h1", 120).unwrap().unwrap().live);
        // A lease of an earlier run (no guard) and of another instance break.
        l.store
            .lease_acquire("h1", 121, "aaaa/dead", "oci-update", now(), 600, 1)
            .unwrap();
        l.store
            .lease_acquire("h1", 122, "bbbb/x", "migration", now(), 600, 1)
            .unwrap();
        for vmid in [121, 122] {
            let Broke::Broken(v) = l.break_lease("h1", vmid).unwrap() else {
                panic!("not broken")
            };
            assert!(!v.live);
        }
        assert!(matches!(l.break_lease("h1", 123).unwrap(), Broke::Nothing));
        // Once the guard is dropped the guest is free and nothing is live.
        drop(g);
        assert!(matches!(l.break_lease("h1", 120).unwrap(), Broke::Nothing));
    }

    #[test]
    fn the_instance_id_is_made_once_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let a = instance_id(dir.path()).unwrap();
        assert!(valid_id(&a));
        assert_eq!(instance_id(dir.path()).unwrap(), a);
        // Malformed content is replaced (and logged).
        std::fs::write(dir.path().join(INSTANCE_FILE), "junk\n").unwrap();
        let b = instance_id(dir.path()).unwrap();
        assert!(valid_id(&b));
        assert_eq!(instance_id(dir.path()).unwrap(), b);
    }

    #[test]
    fn an_unreadable_instance_id_is_an_error_not_a_new_id() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file belongs: reading it fails with something
        // other than NotFound.
        std::fs::create_dir(dir.path().join(INSTANCE_FILE)).unwrap();
        let e = instance_id(dir.path()).unwrap_err().to_string();
        assert!(e.contains(INSTANCE_FILE), "{e}");
        assert!(dir.path().join(INSTANCE_FILE).is_dir());
        // Non-UTF-8 content is unreadable text, not an empty file.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(INSTANCE_FILE), [0xff, 0xfe]).unwrap();
        assert!(instance_id(dir.path()).is_err());
    }
}
