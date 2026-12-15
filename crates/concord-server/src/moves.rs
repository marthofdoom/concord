//! Running migrations (CON-12): the engine with this server's leases, hosts
//! and inventory, and the reconciliation of the moves a previous run left in
//! flight.
//!
//! There is no API or `concordctl` route to this yet; those come with
//! CON-13. What runs in every server already is [`Moves::spawn_recover`]: a
//! Concord that died mid-move picks the move up from its journal at the next
//! start, without sending anything to Proxmox a second time.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::response::Response;
use concord_migrate::{
    Endpoint, Engine, EngineError, GuestLeases, Held, Move, Progress, Remote, Tuning,
};
use concord_placement::{RuleKind, Source};
use concord_store::{Migration, MigrationStep, Store};

use crate::leases::{LeaseGuard, Leases, Purpose, DEFAULT_TTL};
use crate::migrate::{endpoint, prepare, MigrateState};
use crate::users::{hex, random};

/// Between two tries at a move whose hosts the inventory has not named yet.
const RECOVER_EVERY: Duration = Duration::from_secs(10);
/// A move whose hosts stay unknown this long after a restart is handed to the
/// operator instead of being waited on for ever.
const RECOVER_FOR: Duration = Duration::from_secs(24 * 3600);

impl Held for LeaseGuard {
    fn is_held(&self) -> bool {
        LeaseGuard::is_held(self)
    }
}

/// Why the copy a move left on its source is kept, when the operator pinned
/// the guest to that host or prefers it there: the stopped copy is what lets
/// the guest return (owner ruling 2026-11-30). Only the operator's rules
/// count; a detector's rule naming the old host describes where the guest
/// was. The rules are kept under the host the guest is on and follow it when
/// it moves, so both hosts are read; rules that cannot be read keep the copy.
fn keeps_copy(store: &Store, m: &Migration) -> Result<Option<String>, EngineError> {
    for host in [&m.host, &m.dst] {
        let rules = store.placement_rules(host, m.vmid).map_err(|e| {
            EngineError::NotRetired(format!(
                "the guest's placement rules could not be read ({e}), so its copy on {} is kept",
                m.host
            ))
        })?;
        if let Some(r) = rules.iter().find(|r| {
            r.source == Source::User
                && matches!(r.kind, RuleKind::Prefer | RuleKind::Hard)
                && r.hosts.contains(&m.host)
        }) {
            return Ok(Some(format!(
                "the guest is pinned to {} (a {} rule of {}): its stopped copy there is kept so that it can return. Remove the rule to retire the copy",
                m.host,
                r.kind.as_str(),
                if r.created_by.is_empty() { "the operator" } else { &r.created_by }
            )));
        }
    }
    Ok(None)
}

/// The server's leases as the engine takes them: purpose `migration`, the
/// migration's id as the job.
struct MigrationLeases(Arc<Leases>);

impl GuestLeases for MigrationLeases {
    fn acquire(&self, host: &str, vmid: u32, job: &str) -> Result<Box<dyn Held>, String> {
        self.0
            .acquire(host, vmid, Purpose::Migration, job, DEFAULT_TTL)
            .map(|g| Box::new(g) as Box<dyn Held>)
            .map_err(|e| e.to_string())
    }
}

/// Why a move was not started.
pub enum StartError {
    /// The guest, a host or the placement rules: the answer the preflight
    /// route gives for the same thing.
    Request(Box<Response>),
    /// The target has no migration token to give the source.
    NoToken(String),
    Engine(EngineError),
}

pub struct Moves {
    engine: Arc<Engine>,
    state: MigrateState,
    leases: Arc<Leases>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Moves {
    /// What needs root on a host (restoring or retiring a source copy,
    /// removing an unfinished arrival, carrying shared mounts) goes through
    /// that host's agent, looked up for each move with its endpoint; a host
    /// without one still moves guests, and what would need its agent is
    /// reported, not done.
    pub fn new(state: MigrateState, leases: Arc<Leases>, tuning: Tuning) -> Arc<Moves> {
        let engine = Engine::new(
            state.store.clone(),
            Arc::new(MigrationLeases(leases.clone())),
            tuning,
        );
        Arc::new(Moves {
            engine: Arc::new(engine),
            state,
            leases,
        })
    }

    fn store(&self) -> &Arc<Store> {
        &self.state.store
    }

    /// Starts moving `host`/`vmid` to `target` and returns the migration's
    /// id at once; the move runs on in the background and its journal says
    /// how it went. Everything that can refuse it before then (no such
    /// guest, a held lease, a failing preflight) is the journal's outcome,
    /// not an error here, except what keeps the journal from being opened.
    pub fn start(
        self: &Arc<Self>,
        host: &str,
        vmid: u32,
        target: &str,
        bwlimit: Option<u32>,
        user: &str,
    ) -> Result<String, StartError> {
        let p = prepare(&self.state, host, vmid, target).map_err(StartError::Request)?;
        let remote = self
            .state
            .hosts
            .iter()
            .find(|h| h.name == target)
            .map(|h| h.remote_now())
            .unwrap_or_else(|| Err(format!("no such host: {target}")))
            .map_err(StartError::NoToken)?;
        let id = random::<8>()
            .map(|b| hex(&b[..]))
            .map_err(|e| StartError::Engine(EngineError::Store(e.to_string())))?;
        let (moves, job, user) = (self.clone(), id.clone(), user.to_string());
        // The journal is opened by the engine, in the task: a guest that
        // already has a move in flight ends this one as `Busy`, logged here.
        tokio::spawn(async move {
            let mv = Move {
                id: job.clone(),
                request: p.request(),
                remote: &remote,
                bwlimit,
                user: &user,
            };
            if let Err(e) = moves.engine.run(mv).await {
                tracing::error!(migration = %job, error = %e, "the migration could not be journaled");
            }
        });
        Ok(id)
    }

    /// Asks a move to stop. `false`: it has ended, or there is none.
    pub fn cancel(&self, id: &str) -> Result<bool, EngineError> {
        self.engine.cancel(id)
    }

    /// Destroys the copy a completed move left on its source. Refused, with
    /// nothing removed, while the guest is pinned to or prefers that host:
    /// the stopped copy is what lets it return (owner ruling 2026-11-30).
    pub async fn retire(&self, id: &str) -> Result<Migration, EngineError> {
        let m = self
            .store()
            .migration(id)?
            .ok_or_else(|| EngineError::Unknown(id.to_string()))?;
        if let Some(why) = keeps_copy(self.store(), &m)? {
            return Err(EngineError::NotRetired(why));
        }
        let (source, target, _) = self
            .ends(&m)
            .map_err(|(_, why)| EngineError::NotRetired(why))?;
        self.engine.retire(id, &source, &target).await
    }

    /// A move, its journal, and where its transfer is if this run follows it.
    #[allow(clippy::type_complexity)]
    pub fn get(
        &self,
        id: &str,
    ) -> Result<Option<(Migration, Vec<MigrationStep>, Option<Progress>)>, EngineError> {
        let Some(m) = self.store().migration(id)? else {
            return Ok(None);
        };
        let steps = self.store().migration_steps(id)?;
        Ok(Some((m, steps, self.engine.progress(id))))
    }

    /// Settles what the previous run left: every move still in flight is
    /// resumed from its journal, and a `migration` lease with no such move
    /// is given up. Call it once, before any new move is started.
    pub fn spawn_recover(self: &Arc<Self>) -> anyhow::Result<Vec<tokio::task::JoinHandle<()>>> {
        let left = self.store().migrations_in_flight()?;
        for l in self.leases.previous_run()? {
            let job = l.holder.split_once('/').map_or("", |(_, j)| j);
            if l.purpose == Purpose::Migration.as_str() && !left.iter().any(|m| m.id == job) {
                self.leases.release(&l)?;
            }
        }
        Ok(left
            .into_iter()
            .map(|m| {
                let moves = self.clone();
                tokio::spawn(async move { moves.recover(m).await })
            })
            .collect())
    }

    async fn recover(&self, m: Migration) {
        tracing::warn!(migration = %m.id, host = %m.host, vmid = m.vmid, target = %m.dst, state = %m.state,
            "a migration was in flight when Concord stopped; reconciling it");
        let begun = Instant::now();
        // The lease is kept alive while the hosts are waited for, as the
        // engine will take it over under the same job.
        let _hold = MigrationLeases(self.leases.clone())
            .acquire(&m.host, m.vmid, &m.id)
            .map_err(|e| tracing::warn!(migration = %m.id, error = %e, "cannot hold the guest of a migration in flight"))
            .ok();
        loop {
            match self.ends(&m) {
                Ok((source, target, remote)) => {
                    match self
                        .engine
                        .resume(&m.id, &source, &target, &remote.token)
                        .await
                    {
                        Ok(done) => {
                            tracing::warn!(migration = %m.id, outcome = ?done.outcome, reason = ?done.reason,
                            "the migration left in flight was reconciled")
                        }
                        Err(e) => {
                            tracing::error!(migration = %m.id, error = %e, "the migration left in flight could not be reconciled")
                        }
                    }
                    return;
                }
                Err((wait, why)) if !wait || begun.elapsed() > RECOVER_FOR => {
                    let reason = format!("Concord restarted while this move was in flight (state `{}`) and could not reconcile it: {why}. Nothing was changed; check the guest on {} and on {}", m.state, m.host, m.dst);
                    if let Err(e) = self.store().migration_finish(
                        &m.id,
                        now(),
                        "needs_attention",
                        &reason,
                        None,
                    ) {
                        tracing::error!(migration = %m.id, error = %e, "cannot close the journal of an unreconciled migration");
                    }
                    return;
                }
                Err((_, why)) => {
                    tracing::info!(migration = %m.id, %why, "waiting for the hosts of a migration in flight");
                    tokio::time::sleep(RECOVER_EVERY).await;
                }
            }
        }
    }

    /// Both ends of a journaled move, once the inventory has named their
    /// nodes. The error says whether waiting can help: a host that has not
    /// answered yet may, one that now answers as another node than the move
    /// ran on, or that has no migration token any more, will not.
    #[allow(clippy::type_complexity)]
    fn ends(&self, m: &Migration) -> Result<(Endpoint, Endpoint, Arc<Remote>), (bool, String)> {
        let snap = self.state.inventory.current().ok_or((
            true,
            "inventory has not completed its first cycle".to_string(),
        ))?;
        let one = |name: &str, node: &str| {
            let e = endpoint(&snap, &self.state.hosts, name).map_err(|_| {
                (
                    true,
                    format!("host {name} is not known or has not answered yet"),
                )
            })?;
            if e.node != node {
                return Err((
                    false,
                    format!(
                        "host {name} now reports node {}, and the move ran on node {node}",
                        e.node
                    ),
                ));
            }
            Ok(e)
        };
        let source = one(&m.host, &m.src_node)?;
        let target = one(&m.dst, &m.dst_node)?;
        let remote = self
            .state
            .hosts
            .iter()
            .find(|h| h.name == m.dst)
            .map(|h| h.remote_now())
            .unwrap_or_else(|| Err(format!("no such host: {}", m.dst)))
            .map_err(|e| (false, e))?;
        Ok((source, target, remote))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use concord_placement::Rule;
    use concord_store::Event;

    fn moved() -> Migration {
        Migration {
            id: "m1".into(),
            host: "h1".into(),
            vmid: 120,
            kind: "qemu".into(),
            src_node: "n1".into(),
            dst: "h2".into(),
            dst_node: "n2".into(),
            mode: "online".into(),
            was_running: true,
            state: "completed".into(),
            upid: None,
            path: None,
            mapping_json: "{}".into(),
            started: 1,
            ended: Some(2),
            outcome: Some("completed".into()),
            reason: None,
            source_copy: Some("locked-migrate".into()),
            cancel: false,
            user: "admin".into(),
        }
    }

    fn rule(kind: RuleKind, hosts: &[&str]) -> Rule {
        Rule {
            kind,
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
            group: None,
            source: Source::User,
            reason: "because".into(),
            evidence: String::new(),
            recovery_override: false,
            created_by: "admin".into(),
            created_at: 1,
        }
    }

    fn set(store: &Store, host: &str, rules: &[Rule]) {
        let event = Event {
            host: host.into(),
            vmid: 120,
            at: 1,
            kind: "pin".into(),
            result: "ok".into(),
            detail: String::new(),
            backup: None,
            parked: None,
            error: None,
            job: None,
            user: None,
        };
        let v = store.placement_version(host, 120).unwrap();
        store
            .set_user_placement(host, 120, rules, &event, v)
            .unwrap();
    }

    #[test]
    fn a_copy_on_a_host_the_guest_is_pinned_to_or_prefers_is_kept() {
        let m = moved();
        // No rule, or rules that do not name the source: retired.
        let s = Store::in_memory().unwrap();
        assert_eq!(keeps_copy(&s, &m).unwrap(), None);
        set(&s, "h1", &[rule(RuleKind::Prefer, &["h2", "h3"])]);
        assert_eq!(keeps_copy(&s, &m).unwrap(), None);
        set(&s, "h1", &[rule(RuleKind::Hard, &["h2"])]);
        assert_eq!(keeps_copy(&s, &m).unwrap(), None);

        // Pinned to the source, or preferring it at any rank; wherever the
        // rules are kept by now.
        for at in ["h1", "h2"] {
            for r in [
                rule(RuleKind::Hard, &["h1"]),
                rule(RuleKind::Prefer, &["h1"]),
                rule(RuleKind::Prefer, &["h3", "h1"]),
            ] {
                let s = Store::in_memory().unwrap();
                set(&s, at, std::slice::from_ref(&r));
                let why = keeps_copy(&s, &m).unwrap().expect("kept");
                assert!(
                    why.contains("pinned to h1") && why.contains(r.kind.as_str()),
                    "{why}"
                );
            }
        }
    }
}
