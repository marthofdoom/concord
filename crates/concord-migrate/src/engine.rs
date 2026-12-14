//! The migration engine (CON-12): moves one guest to another standalone host
//! with PVE's `remote_migrate`, and leaves a journal that says, at any moment
//! and after any crash, what was asked of Proxmox and what came of it.
//!
//! One move: take the guest's lease, run the preflight and refuse on any
//! failing check, send `remote_migrate` to the source with the target's token
//! and pinned certificate, follow the source's task to its end, then check the
//! target (the guest is there, unlocked, in the state it was in, with its
//! disks) before calling the move done. The source's copy stays behind,
//! stopped and locked `migrate`; retiring it is the root agent's.
//!
//! Three rules hold everywhere below:
//!
//! - **The journal is written before the call.** A step that cannot be
//!   journaled is not taken.
//! - **Nothing is sent twice.** A crash, or an answer that was lost, is
//!   settled by asking Proxmox what happened (its task list and the two
//!   guests), never by sending the request again.
//! - **The engine destroys only what this move made**, and only when the
//!   source can run again; it does not even stop the copy that arrived
//!   unless it can make the source's the guest again. Everything it cannot
//!   prove is left as found and reported as `needs_attention` with what was
//!   seen on each side.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use concord_core::GuestKind;
use concord_pve::{
    api_path, real_log_lines, wait_for_task, ApiToken, Fingerprint, Method, PveApi, PveError,
    TaskOutcome, Upid,
};
use concord_store::{Migration, MigrationPatch, Store, StoreError};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::gather::{self, Endpoint, GuestState, Read};
use crate::preflight::{preflight, Request};
use crate::types::Mode;
use crate::verify::{self, Maps, Verdict};

/// What the source's copy is after a move: stopped, locked `migrate`, kept.
pub const SOURCE_LOCKED: &str = "locked-migrate";

/// How long Concord's clock and a host's may differ when a task is looked for
/// by its start time.
const CLOCK_SKEW: u64 = 120;

/// A held guest lease. Dropping it gives the guest up.
pub trait Held: Send + Sync {
    /// False once the lease was broken or taken by another holder.
    fn is_held(&self) -> bool;
}

/// Where the engine takes its leases (CON-16). `job` is the migration's id:
/// asking again under the same id renews, which is how a restart keeps the
/// lease of a move it resumes.
pub trait GuestLeases: Send + Sync {
    fn acquire(&self, host: &str, vmid: u32, job: &str) -> Result<Box<dyn Held>, String>;
}

/// Makes the source's copy (stopped, locked `migrate`) the guest again:
/// unlock it and, with `start`, start it. Only root on the source can, so
/// this is the host agent's; an engine without one rolls nothing back: it
/// leaves the copy that arrived as it is and says what is left to do.
#[async_trait]
pub trait SourceCopy: Send + Sync {
    async fn restore(
        &self,
        host: &str,
        kind: GuestKind,
        vmid: u32,
        start: bool,
    ) -> Result<(), String>;
}

/// The target as the source's PVE reaches it: the target's migration token,
/// its API port and the certificate to pin.
pub struct Remote {
    pub token: ApiToken,
    pub fingerprint: Fingerprint,
    pub port: u16,
}

/// One move to run.
pub struct Move<'a> {
    /// The journal's key and the lease's job id.
    pub id: String,
    pub request: Request<'a>,
    pub remote: &'a Remote,
    /// KiB/s, as PVE's `bwlimit`; `None` leaves PVE's own default.
    pub bwlimit: Option<u32>,
    pub user: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The guest is on the target, verified; the source's copy is kept locked.
    Completed,
    /// Nothing was sent: the lease or a preflight check said no.
    Refused,
    /// The move did not happen and both hosts are as they were.
    Failed,
    /// Stopped on request, or because the guest's lease was lost; both hosts
    /// are as they were.
    Cancelled,
    /// The guest arrived but failed verification; it runs on the source again
    /// and the target's copy is gone.
    RolledBack,
    /// The engine could not bring the hosts to a state it can vouch for. The
    /// reason says what is on each side and what to do.
    NeedsAttention,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Completed => "completed",
            Outcome::Refused => "refused",
            Outcome::Failed => "failed",
            Outcome::Cancelled => "cancelled",
            Outcome::RolledBack => "rolled_back",
            Outcome::NeedsAttention => "needs_attention",
        }
    }
}

/// Waits and limits. Every loop in the engine ends by one of these.
#[derive(Clone, Debug)]
pub struct Tuning {
    /// Between two looks at the task.
    pub poll: Duration,
    /// For a task to show in the source's task list after a request to
    /// start the move that got no definite answer. Proxmox asks the target
    /// for its `/cluster/status` before it forks the task
    /// (`remote_migrate_vm`, `remote_migrate`), through a client that gives
    /// up only after 60 s without a byte, on the connect and again on the
    /// answer; a request Concord stopped waiting for can therefore still
    /// become a task that much later. Must stay longer than that.
    pub start_wait: Duration,
    /// For Proxmox's own cleanup to show on both hosts after a task that
    /// failed or was stopped, and for a stopped task to end.
    pub settle: Duration,
    /// For the arrived guest to be unlocked and in its state. One that is
    /// not by then is reported, not rolled back.
    pub verify_wait: Duration,
    /// For a stop or destroy of the target's copy during a rollback.
    pub task_wait: Duration,
    /// No new line in the task's log for this long is recorded as a stall.
    pub stall_after: Duration,
    /// A task still running after this long is given up on (not stopped).
    pub max_duration: Duration,
}

impl Default for Tuning {
    fn default() -> Self {
        Tuning {
            poll: Duration::from_secs(2),
            start_wait: Duration::from_secs(150),
            settle: Duration::from_secs(120),
            verify_wait: Duration::from_secs(60),
            task_wait: Duration::from_secs(300),
            stall_after: Duration::from_secs(120),
            max_duration: Duration::from_secs(24 * 3600),
        }
    }
}

/// Where a running move is, from its task's log. Kept in memory only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Lines the task has written.
    pub lines: u64,
    /// The newest of them.
    pub last: String,
    /// Seconds since the log last grew.
    pub quiet_secs: u64,
    pub stalled: bool,
}

#[derive(Debug)]
pub enum EngineError {
    /// The guest already has a move in flight.
    Busy,
    /// No such migration.
    Unknown(String),
    Store(String),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::Busy => f.write_str("the guest already has a migration in flight"),
            EngineError::Unknown(id) => write!(f, "no such migration: {id}"),
            EngineError::Store(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<StoreError> for EngineError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Conflict => EngineError::Busy,
            other => EngineError::Store(other.to_string()),
        }
    }
}

struct Seen {
    lines: u64,
    last: String,
    at: Instant,
    stalled: bool,
}

pub struct Engine {
    store: Arc<Store>,
    leases: Arc<dyn GuestLeases>,
    restorer: Option<Arc<dyn SourceCopy>>,
    tuning: Tuning,
    progress: Mutex<HashMap<String, Seen>>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn segment(kind: GuestKind) -> &'static str {
    match kind {
        GuestKind::Qemu => "qemu",
        GuestKind::Lxc => "lxc",
    }
}

fn kind_of(s: &str) -> Option<GuestKind> {
    match s {
        "qemu" => Some(GuestKind::Qemu),
        "lxc" => Some(GuestKind::Lxc),
        _ => None,
    }
}

fn mode_str(m: Mode) -> &'static str {
    match m {
        Mode::Online => "online",
        Mode::Restart => "restart",
        Mode::Offline => "offline",
    }
}

/// One move's fixed facts, for the steps after the request was built.
struct Ctx<'a> {
    id: &'a str,
    kind: GuestKind,
    vmid: u32,
    from: &'a Endpoint,
    to: &'a Endpoint,
    token: &'a ApiToken,
    was_running: bool,
    maps: Maps,
    /// When the journal was opened: no task of this move is older.
    started: u64,
    /// The guest's lease, when this run holds it (a resumed move may not).
    lease: Option<&'a dyn Held>,
}

/// Whether, and why, the engine stopped the source's task.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stopped {
    No,
    /// A cancel was asked for.
    Asked,
    /// The guest's lease was broken or taken while the move ran.
    LeaseLost,
}

/// How the source's task ended, as far as the engine could follow it.
enum TaskEnd {
    Done,
    Failed(String),
    /// Still running, or unreachable, when the engine stopped waiting.
    GaveUp(String),
}

/// Both guests as Proxmox reports them.
struct Sides {
    src: Read<GuestState>,
    /// `Ok(None)`: the target has no guest of that VMID.
    tgt: Read<Option<GuestState>>,
}

impl Sides {
    fn describe(&self) -> String {
        let one = |s: &GuestState| {
            format!(
                "{}, {}",
                if s.running { "running" } else { "stopped" },
                match &s.lock {
                    Some(l) => format!("locked `{l}`"),
                    None => "not locked".into(),
                }
            )
        };
        let src = match &self.src {
            Ok(s) => one(s),
            Err(e) => format!("could not be read ({e})"),
        };
        let tgt = match &self.tgt {
            Ok(Some(s)) => one(s),
            Ok(None) => "absent".into(),
            Err(e) => format!("could not be read ({e})"),
        };
        format!("source copy: {src}; target copy: {tgt}")
    }
}

impl Engine {
    pub fn new(
        store: Arc<Store>,
        leases: Arc<dyn GuestLeases>,
        restorer: Option<Arc<dyn SourceCopy>>,
        tuning: Tuning,
    ) -> Engine {
        Engine {
            store,
            leases,
            restorer,
            tuning,
            progress: Mutex::default(),
        }
    }

    fn seen(&self) -> MutexGuard<'_, HashMap<String, Seen>> {
        self.progress.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Where a move this engine is following is, if its task has written
    /// anything yet.
    pub fn progress(&self, id: &str) -> Option<Progress> {
        self.seen().get(id).map(|s| Progress {
            lines: s.lines,
            last: s.last.clone(),
            quiet_secs: s.at.elapsed().as_secs(),
            stalled: s.stalled,
        })
    }

    /// Asks a move in flight to stop. Before anything was sent it ends there;
    /// during the transfer the source's task is stopped and both hosts are
    /// checked; once the guest has arrived it is too late and the move
    /// completes. `false`: the move has ended, or there is none.
    pub fn cancel(&self, id: &str) -> Result<bool, EngineError> {
        Ok(self.store.migration_request_cancel(id)?)
    }

    fn cancel_asked(&self, id: &str) -> bool {
        // A journal that cannot be read does not cancel anything.
        matches!(self.store.migration(id), Ok(Some(m)) if m.cancel)
    }

    fn step(&self, id: &str, state: &str, detail: &str) -> Result<(), StoreError> {
        self.step_with(id, state, detail, &MigrationPatch::default())
    }

    fn step_with(
        &self,
        id: &str,
        state: &str,
        detail: &str,
        patch: &MigrationPatch,
    ) -> Result<(), StoreError> {
        tracing::info!(migration = id, state, detail, "migration step");
        self.store.migration_step(id, now(), state, detail, patch)
    }

    fn finish(
        &self,
        id: &str,
        outcome: Outcome,
        reason: &str,
        source_copy: Option<&str>,
    ) -> Result<Migration, EngineError> {
        self.seen().remove(id);
        tracing::info!(
            migration = id,
            outcome = outcome.as_str(),
            reason,
            "migration ended"
        );
        self.store
            .migration_finish(id, now(), outcome.as_str(), reason, source_copy)?;
        self.store
            .migration(id)?
            .ok_or_else(|| EngineError::Unknown(id.to_string()))
    }

    /// Runs one move to its outcome. `Err` only when the journal itself could
    /// not be written or read; everything that happens to the move is in the
    /// returned row.
    pub async fn run(&self, mv: Move<'_>) -> Result<Migration, EngineError> {
        let r = &mv.request;
        let (from, to, g) = (r.source, r.target, r.guest);
        let id = mv.id.as_str();
        let started = now();
        self.store.migration_create(&Migration {
            id: mv.id.clone(),
            host: from.host.clone(),
            vmid: g.vmid,
            kind: segment(g.kind).into(),
            src_node: from.node.clone(),
            dst: to.host.clone(),
            dst_node: to.node.clone(),
            mode: String::new(),
            was_running: false,
            state: "created".into(),
            upid: None,
            path: None,
            mapping_json: "{}".into(),
            started,
            ended: None,
            outcome: None,
            reason: None,
            source_copy: None,
            cancel: false,
            user: mv.user.to_string(),
        })?;

        let lease = match self.leases.acquire(&from.host, g.vmid, id) {
            Ok(l) => l,
            Err(why) => return self.finish(id, Outcome::Refused, &why, None),
        };
        self.step(id, "preflight", "")?;
        let report = preflight(r).await;
        if let Some(e) = report.refusal() {
            return self.finish(id, Outcome::Refused, &e.to_string(), None);
        }
        let refuse = |why: String| self.finish(id, Outcome::Refused, &why, None);
        let plan = &report.plan;
        let (Some(mode), Some(storage), Some(addr)) =
            (plan.mode, plan.storage_param.clone(), plan.address.as_ref())
        else {
            return refuse("the preflight passed without a mode, a storage map or an address; nothing was sent".into());
        };
        // The preflight's own status read is not in its answer; the guest is
        // read once more, and a state that no longer fits the mode refuses.
        let state = match gather::guest_state(from.api.as_ref(), &from.node, g.kind, g.vmid).await {
            Ok(s) => s,
            Err(e) => return refuse(format!("the guest's status could not be read: {e}")),
        };
        if state.running != (mode != Mode::Offline) {
            return refuse(if state.running {
                format!(
                    "the guest is running and cannot move as it is ({}): shut it down first",
                    plan.mode_reason
                )
            } else {
                "the guest stopped while the move was being prepared; ask again".into()
            });
        }
        let bridge = match &plan.bridge_param {
            Some(b) => b.clone(),
            // PVE requires the parameter even for a guest with no NIC, where
            // nothing reads it: name a bridge the target has.
            None if plan.bridge_map.is_empty() => {
                match to.api.node_bridges(&to.node).await.ok().and_then(|mut b| {
                    b.sort_by(|x, y| x.iface.cmp(&y.iface));
                    b.into_iter().next()
                }) {
                    Some(b) => b.iface,
                    None => return refuse("the guest has no NIC, and PVE still requires a target bridge: none could be read on the target".into()),
                }
            }
            None => {
                return refuse("the preflight passed without a bridge map; nothing was sent".into())
            }
        };
        let endpoint = match mv.remote.token.target_endpoint(
            &addr.address,
            mv.remote.port,
            &mv.remote.fingerprint,
        ) {
            Ok(e) => e,
            Err(e) => return refuse(format!("the target cannot be named to Proxmox: {e}")),
        };

        let mut shown = vec![
            ("target-storage", storage.clone()),
            ("target-bridge", bridge.clone()),
            ("target-vmid", g.vmid.to_string()),
        ];
        match (g.kind, mode) {
            (GuestKind::Qemu, Mode::Online) => shown.push(("online", "1".into())),
            (GuestKind::Lxc, Mode::Restart) => shown.push(("restart", "1".into())),
            _ => {}
        }
        if let Some(b) = mv.bwlimit {
            shown.push(("bwlimit", b.to_string()));
        }
        let maps = Maps::new(&storage, &bridge);
        let ctx = Ctx {
            id,
            kind: g.kind,
            vmid: g.vmid,
            from,
            to,
            token: &mv.remote.token,
            was_running: state.running,
            maps,
            started,
            lease: Some(lease.as_ref()),
        };
        if self.cancel_asked(id) {
            return self.finish(
                id,
                Outcome::Cancelled,
                "cancelled before anything was sent to Proxmox",
                None,
            );
        }
        // The lease is what keeps every other job off the guest; without it
        // the move has no claim to start.
        if !lease.is_held() {
            return refuse("the guest's lease was lost while the move was prepared (broken, or taken by another holder); nothing was sent".into());
        }
        let api = match &from.migrate {
            Ok(a) => a.clone(),
            Err(e) => return refuse(format!("the source has no migration token: {e}")),
        };
        // The journal first: from here a crash finds `starting` and looks
        // for the task instead of sending again.
        let sent: serde_json::Map<String, Value> = shown
            .iter()
            .map(|(k, v)| ((*k).to_string(), Value::String(v.clone())))
            .collect();
        let detail = json!({
            "params": sent,
            "endpoint": {"host": addr.address, "port": mv.remote.port, "fingerprint": mv.remote.fingerprint.to_string(), "why": addr.reason},
        })
        .to_string();
        self.step_with(
            id,
            "starting",
            &detail,
            &MigrationPatch {
                mode: Some(mode_str(mode).into()),
                was_running: Some(state.running),
                path: Some(addr.address.clone()),
                mapping_json: Some(ctx.maps.to_json()),
                ..MigrationPatch::default()
            },
        )?;
        let mut params = vec![("target-endpoint", endpoint.param())];
        params.extend(shown);
        let path = match api_path(&[
            "nodes",
            &from.node,
            segment(g.kind),
            &g.vmid.to_string(),
            "remote_migrate",
        ]) {
            Ok(p) => p,
            Err(e) => return self.finish(id, Outcome::Failed, &e.to_string(), None),
        };
        let answer = api.request(Method::Post, &path, &params).await;
        drop(params);
        drop(endpoint);
        let upid = match answer {
            Ok(Value::String(u)) if u.parse::<Upid>().is_ok() => Some(u),
            // A definite no: the request never left (the guard, a malformed
            // request), or Proxmox itself rejected it (4xx: a parameter, a
            // permission). Nothing runs.
            Err(
                e @ (PveError::Http {
                    status: 400..=499, ..
                }
                | PveError::Refused(_)
                | PveError::InvalidRequest(_)),
            ) => {
                let why = format!(
                    "Proxmox refused the migration: {}",
                    ctx.token.scrub(&e.to_string())
                );
                return self.settle_failure(&ctx, &why, false).await;
            }
            // Anything else leaves it open whether a task exists, or will:
            // a timeout or a dropped connection says nothing, and a 5xx can
            // be the proxy in front of the daemon giving up on it (596)
            // while the daemon still waits for the target and then forks.
            other => {
                let why = match other {
                    Err(e) => ctx.token.scrub(&e.to_string()),
                    Ok(_) => "the answer was not a task id".into(),
                };
                let what =
                    format!("the request to start the migration got no definite answer ({why})");
                match self.await_task(&ctx, api.as_ref(), &what).await {
                    Ok(Some(u)) => Some(u),
                    Ok(None) => {
                        let why = format!(
                            "{what}, and after {} s Proxmox lists no task for it",
                            self.tuning.start_wait.as_secs()
                        );
                        return self.settle_failure(&ctx, &why, false).await;
                    }
                    Err(e) => {
                        return self.attention(&ctx, &format!("{what} and the source's task list could not be read ({e}), so it is not known whether a migration runs")).await;
                    }
                }
            }
        };
        let Some(upid) = upid else {
            return self.attention(&ctx, "no task id").await;
        };
        self.transfer(&ctx, api.as_ref(), &upid).await
    }

    /// Records the task and follows it to the move's outcome.
    async fn transfer(
        &self,
        ctx: &Ctx<'_>,
        api: &dyn PveApi,
        upid: &str,
    ) -> Result<Migration, EngineError> {
        let patch = MigrationPatch {
            upid: Some(upid.to_string()),
            ..MigrationPatch::default()
        };
        // The task runs whether or not this is written. Tried again briefly;
        // if it stays unwritten the move is still followed, and a restart
        // would find the task from `starting`.
        for attempt in 0..3u32 {
            match self.step_with(ctx.id, "transferring", "", &patch) {
                Ok(()) => break,
                Err(e) => {
                    tracing::error!(migration = ctx.id, error = %e, attempt, "cannot journal the migration task");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
        self.after_task(ctx, api, upid).await
    }

    async fn after_task(
        &self,
        ctx: &Ctx<'_>,
        api: &dyn PveApi,
        upid: &str,
    ) -> Result<Migration, EngineError> {
        let (end, stopped) = self.follow(ctx, api, upid).await;
        match end {
            TaskEnd::Done => self.verify(ctx, None).await,
            TaskEnd::Failed(exit) => {
                let tail = self.failure_lines(ctx, api, upid).await;
                let mut why = format!("the migration task ended with `{exit}`{tail}");
                if stopped == Stopped::LeaseLost {
                    why = format!("the guest's lease was lost while the move ran (broken, or taken by another holder), so the migration task was stopped; {why}");
                }
                self.settle_failure(ctx, &why, stopped != Stopped::No).await
            }
            TaskEnd::GaveUp(why) => self.attention(ctx, &why).await,
        }
    }

    /// The last error lines of the task's log, for a failure's reason.
    async fn failure_lines(&self, ctx: &Ctx<'_>, api: &dyn PveApi, upid: &str) -> String {
        let Ok(page) = api.task_log(&ctx.from.node, upid, 0, 5000).await else {
            return String::new();
        };
        let errs: Vec<String> = real_log_lines(&page)
            .iter()
            .filter(|l| l.t.contains("ERROR") || l.t.contains("error"))
            .map(|l| ctx.token.scrub(l.t.trim()))
            .collect();
        let last: Vec<&str> = errs
            .iter()
            .rev()
            .take(4)
            .rev()
            .map(String::as_str)
            .collect();
        if last.is_empty() {
            String::new()
        } else {
            format!(": {}", last.join(" | "))
        }
    }

    /// Follows the source's task until it ends, stopping it when a cancel is
    /// asked for or the guest's lease is lost. Returns how it ended and, if
    /// a stop of this engine's was accepted while it ran, why that was sent:
    /// a task that had already failed by itself is not called stopped.
    async fn follow(&self, ctx: &Ctx<'_>, api: &dyn PveApi, upid: &str) -> (TaskEnd, Stopped) {
        let t = &self.tuning;
        let begun = Instant::now();
        let node = &ctx.from.node;
        let mut failures = 0u32;
        let mut next_line = 0u64;
        let mut stop: Option<(Instant, Stopped)> = None;
        let mut accepted = Stopped::No;
        loop {
            // The task is looked at before a stop is sent: one that ended
            // meanwhile ended by itself.
            match wait_for_task(api, node, upid, t.poll, Duration::ZERO).await {
                Ok(TaskOutcome::Ok | TaskOutcome::Warnings(_)) => {
                    return (TaskEnd::Done, Stopped::No);
                }
                Ok(TaskOutcome::Failed(exit)) => {
                    return (TaskEnd::Failed(ctx.token.scrub(&exit)), accepted);
                }
                Ok(TaskOutcome::TimedOut) => {
                    failures = 0;
                    self.read_progress(ctx, api, upid, &mut next_line).await;
                }
                Err(e) => {
                    failures = failures.saturating_add(1);
                    tracing::warn!(migration = ctx.id, error = %e, failures, "cannot read the migration task; trying again");
                }
            }
            if stop.is_none() {
                let why = if self.cancel_asked(ctx.id) {
                    Some((Stopped::Asked, "stopping the source's migration task"))
                } else if ctx.lease.is_some_and(|l| !l.is_held()) {
                    // Another job may act on the guest now; the move gives
                    // way the only way it can, as for a cancel.
                    Some((
                        Stopped::LeaseLost,
                        "the guest's lease was lost: stopping the source's migration task",
                    ))
                } else {
                    None
                };
                if let Some((why, detail)) = why {
                    // Journaled first; the stop is sent again on every pass
                    // until the task is gone, which is all a stop can ask for.
                    if let Err(e) = self.step(ctx.id, "cancelling", detail) {
                        tracing::error!(migration = ctx.id, error = %e, "cannot journal the stop; the task is not stopped");
                    } else {
                        stop = Some((Instant::now(), why));
                    }
                }
            }
            if let Some((at, why)) = stop {
                match api.stop_task(node, upid).await {
                    Ok(()) => accepted = why,
                    Err(e) => {
                        tracing::warn!(migration = ctx.id, error = %e, "the stop was not accepted; asking again");
                    }
                }
                if at.elapsed() > t.settle {
                    return (
                        TaskEnd::GaveUp(format!(
                            "the source's migration task {upid} was asked to stop and still runs after {} s",
                            t.settle.as_secs()
                        )),
                        why,
                    );
                }
            }
            if begun.elapsed() > t.max_duration {
                return (
                    TaskEnd::GaveUp(format!(
                        "the source's migration task {upid} did not end within {} s and is no longer followed; it was not stopped",
                        t.max_duration.as_secs()
                    )),
                    Stopped::No,
                );
            }
            // An unreachable source is asked less and less often, never
            // faster than the poll and never slower than a minute.
            let wait = t
                .poll
                .saturating_mul(1 << failures.min(5))
                .min(Duration::from_secs(60).max(t.poll));
            tokio::time::sleep(wait).await;
        }
    }

    async fn read_progress(&self, ctx: &Ctx<'_>, api: &dyn PveApi, upid: &str, next: &mut u64) {
        let page = api
            .task_log(&ctx.from.node, upid, *next, 500)
            .await
            .unwrap_or_default();
        let lines = real_log_lines(&page);
        let newest = lines.iter().rev().find(|l| !l.t.trim().is_empty());
        let grew = lines.iter().map(|l| l.n).max().filter(|n| *n > *next);
        let mut seen = self.seen();
        let s = seen.entry(ctx.id.to_string()).or_insert_with(|| Seen {
            lines: 0,
            last: String::new(),
            at: Instant::now(),
            stalled: false,
        });
        let mut note = None;
        if let Some(n) = grew {
            *next = n;
            s.lines = n;
            s.at = Instant::now();
            if let Some(l) = newest {
                s.last = ctx.token.scrub(l.t.trim());
            }
            if std::mem::take(&mut s.stalled) {
                note = Some("the transfer moves again".to_string());
            }
        } else if !s.stalled && s.at.elapsed() > self.tuning.stall_after {
            s.stalled = true;
            note = Some(format!(
                "stalled: the task has written nothing for {} s",
                s.at.elapsed().as_secs()
            ));
        }
        drop(seen);
        if let Some(n) = note {
            if let Err(e) = self.step(ctx.id, "transferring", &n) {
                tracing::warn!(migration = ctx.id, error = %e, "cannot journal a stall");
            }
        }
    }

    /// Looks for this move's task until one shows or `start_wait` is over,
    /// after a request to start that may or may not have reached Proxmox.
    /// One look is not enough: Proxmox forks the task only after the target
    /// answered its `/cluster/status`, which can be long after Concord
    /// stopped waiting for the request. `Ok(None)`: the last look, past the
    /// wait, listed no such task. The caller keeps the guest's lease
    /// throughout. `what` says, for the journal, why the task is looked for.
    async fn await_task(
        &self,
        ctx: &Ctx<'_>,
        api: &dyn PveApi,
        what: &str,
    ) -> Result<Option<String>, String> {
        let wait = self.tuning.start_wait;
        if let Err(e) = self.step(
            ctx.id,
            "starting",
            &format!("{what}; watching the source's task list for up to {} s before concluding that nothing was started", wait.as_secs()),
        ) {
            tracing::warn!(migration = ctx.id, error = %e, "cannot journal the wait for the migration task");
        }
        let deadline = Instant::now() + wait;
        loop {
            let found = self.find_task(ctx, api).await;
            if matches!(found, Ok(Some(_))) || Instant::now() >= deadline {
                return found;
            }
            tokio::time::sleep(self.tuning.poll).await;
        }
    }

    /// The task of this move on the source, when the engine never got (or
    /// never kept) its id: the newest migration task for the guest that
    /// started after the journal was opened and that no journal knows.
    async fn find_task(&self, ctx: &Ctx<'_>, api: &dyn PveApi) -> Result<Option<String>, String> {
        #[derive(Deserialize)]
        struct Task {
            upid: String,
        }
        let known = self
            .store
            .migration_upids(&ctx.from.host, ctx.vmid)
            .map_err(|e| e.to_string())?;
        let kind = match ctx.kind {
            GuestKind::Qemu => "qmigrate",
            GuestKind::Lxc => "vzmigrate",
        };
        let path = api_path(&["nodes", &ctx.from.node, "tasks"]).map_err(|e| e.to_string())?;
        let params = [
            ("vmid", ctx.vmid.to_string()),
            ("typefilter", kind.to_string()),
            ("source", "all".to_string()),
            ("since", ctx.started.saturating_sub(CLOCK_SKEW).to_string()),
            ("limit", "200".to_string()),
        ];
        let v = api
            .request(Method::Get, &path, &params)
            .await
            .map_err(|e| e.to_string())?;
        let all: Vec<Task> = serde_json::from_value(v).map_err(|e| e.to_string())?;
        let floor = ctx.started.saturating_sub(CLOCK_SKEW);
        Ok(all
            .into_iter()
            .filter(|t| !known.contains(&t.upid))
            .filter_map(|t| Some((t.upid.parse::<Upid>().ok()?, t.upid)))
            .filter(|(u, _)| {
                u.node == ctx.from.node
                    && u.task_type == kind
                    && u.id == ctx.vmid.to_string()
                    && u64::from(u.starttime) >= floor
            })
            .max_by_key(|(u, _)| u.starttime)
            .map(|(_, raw)| raw))
    }

    async fn sides(&self, ctx: &Ctx<'_>) -> Sides {
        let src =
            gather::guest_state(ctx.from.api.as_ref(), &ctx.from.node, ctx.kind, ctx.vmid).await;
        let tgt = match gather::vmid_free(ctx.to.api.as_ref(), ctx.vmid).await {
            Ok(true) => Ok(None),
            Ok(false) => gather::guest_state(ctx.to.api.as_ref(), &ctx.to.node, ctx.kind, ctx.vmid)
                .await
                .map(Some),
            Err(e) => Err(e),
        };
        Sides { src, tgt }
    }

    /// After a task that failed or was stopped: waits for Proxmox's own
    /// cleanup to show, then names what is left. Proxmox unlocks the source
    /// and removes what it made on the target when a move aborts
    /// (`QemuMigrate::phase1_cleanup`/`phase2_cleanup`,
    /// `LXC::Migrate::phase1_cleanup`/`final_cleanup`); the engine checks
    /// that it did and does not do it in its place.
    async fn settle_failure(
        &self,
        ctx: &Ctx<'_>,
        why: &str,
        cancelled: bool,
    ) -> Result<Migration, EngineError> {
        let deadline = Instant::now() + self.tuning.settle;
        loop {
            let s = self.sides(ctx).await;
            if let (Ok(src), Ok(tgt)) = (&s.src, &s.tgt) {
                match tgt {
                    None if src.lock.is_none() => {
                        if src.running != ctx.was_running {
                            return self.finish(
                                ctx.id,
                                Outcome::NeedsAttention,
                                &format!("{why}. The move did not happen and nothing is left on the target, but the guest on the source is {} and was {} before: start it on the source", run_word(src.running), run_word(ctx.was_running)),
                                None,
                            );
                        }
                        let (outcome, what) = if cancelled {
                            (Outcome::Cancelled, "cancelled")
                        } else {
                            (Outcome::Failed, "failed")
                        };
                        return self.finish(
                            ctx.id,
                            outcome,
                            &format!("{what}: {why}. The source is unlocked and {} as before; nothing is left on the target", run_word(src.running)),
                            None,
                        );
                    }
                    // The guest went over before the task failed: it is the
                    // target's now, and is judged like any arrival.
                    Some(t)
                        if t.lock.is_none()
                            && !src.running
                            && src.lock.as_deref() == Some("migrate") =>
                    {
                        return self.verify(ctx, Some(why)).await;
                    }
                    _ => {}
                }
            }
            if Instant::now() >= deadline {
                // What a stopped task leaves (seen live): its tunnel died
                // with it, so Proxmox could not tell the target to clean up,
                // and the unfinished copy stays there locked: for a
                // container a bare config, for a VM moved live the QEMU
                // process still waiting for the guest. The guest itself is
                // where it was, which the source's state shows: unlocked, and
                // running or not as before.
                if let (Ok(src), Ok(Some(t))) = (&s.src, &s.tgt) {
                    if let (None, Some(lock)) = (&src.lock, &t.lock) {
                        if src.running == ctx.was_running {
                            let what = if cancelled { "cancelled" } else { "failed" };
                            let (c, vmid, host) = (cli(ctx.kind), ctx.vmid, &ctx.to.host);
                            let fix = if t.running {
                                format!("`{c} stop {vmid} --skiplock 1 && {c} unlock {vmid} && {c} destroy {vmid}`")
                            } else {
                                format!("`{c} unlock {vmid} && {c} destroy {vmid}`")
                            };
                            // A container's unfinished config names no
                            // volume, so destroying it frees none.
                            let rest = match ctx.kind {
                                GuestKind::Lxc => format!(". What had arrived of its volumes stays on the storage there: `pvesm list STORAGE --vmid {vmid}` shows it and `pvesm free` removes it"),
                                GuestKind::Qemu => String::new(),
                            };
                            return self.finish(
                                ctx.id,
                                Outcome::NeedsAttention,
                                &format!("{what}: {why}. The guest is on the source, unlocked and {} as before; it did not move. Proxmox left the unfinished copy on {host} ({}, locked `{lock}`), which holds VMID {vmid} there and which only root can remove: run {fix} on {host}{rest}", run_word(src.running), run_word(t.running)),
                                None,
                            );
                        }
                    }
                }
                return self
                    .attention(ctx, &format!("{why}. Proxmox's cleanup did not leave the two hosts in a state Concord can vouch for"))
                    .await;
            }
            tokio::time::sleep(self.tuning.poll).await;
        }
    }

    /// Ends the move with what is on each side and what to do about it.
    async fn attention(&self, ctx: &Ctx<'_>, why: &str) -> Result<Migration, EngineError> {
        let s = self.sides(ctx).await;
        let locked_src = matches!(&s.src, Ok(g) if g.lock.as_deref() == Some("migrate"));
        let advice = "Nothing was removed. A copy locked by Proxmox can only be unlocked or removed by root on its host (`qm unlock`/`pct unlock`, then start or destroy it); check which copy holds the guest's current data before removing the other";
        self.finish(
            ctx.id,
            Outcome::NeedsAttention,
            &format!("{why}. {}. {advice}", s.describe()),
            locked_src.then_some(SOURCE_LOCKED),
        )
    }

    /// Checks the arrival. `after` is the failure of a task that still
    /// delivered the guest.
    async fn verify(&self, ctx: &Ctx<'_>, after: Option<&str>) -> Result<Migration, EngineError> {
        self.step(ctx.id, "verifying", after.unwrap_or(""))?;
        let deadline = Instant::now() + self.tuning.verify_wait;
        let verdict = loop {
            let v = verify::check(
                ctx.kind,
                ctx.vmid,
                ctx.from,
                ctx.to,
                ctx.was_running,
                &ctx.maps,
            )
            .await;
            // What may still change (a lock about to clear, a start under
            // way, a read that failed) is asked again until the wait is up.
            let settled = match &v {
                Verdict::Pass(_) => true,
                Verdict::Fail { final_, .. } => *final_,
                Verdict::Unknown(_) => false,
            };
            if settled || Instant::now() >= deadline {
                break v;
            }
            tokio::time::sleep(self.tuning.poll).await;
        };
        match verdict {
            Verdict::Pass(notes) => {
                let mut why = format!(
                    "the guest is on {} and {}; the source's copy is stopped and locked `migrate`, kept until it is retired",
                    ctx.to.host,
                    run_word(ctx.was_running)
                );
                if let Some(a) = after {
                    why.push_str(&format!(". The task reported a problem after the guest had gone over: {a}"));
                }
                for n in &notes {
                    why.push_str(&format!(". Note: {n}"));
                }
                self.finish(ctx.id, Outcome::Completed, &why, Some(SOURCE_LOCKED))
            }
            Verdict::Unknown(why) => {
                self.attention(ctx, &format!("the migration task ended well, but the arrival could not be verified: {why}"))
                    .await
            }
            Verdict::Fail {
                reasons,
                final_: true,
            } => self.rollback(ctx, &reasons.join("; ")).await,
            // Wrong still, but of the kind that time changes (a lock Proxmox
            // has yet to clear, a start under way): the guest is on the
            // target, and undoing a move that may be about to come right
            // would take a working guest down. Left as it is, and said.
            Verdict::Fail { reasons, .. } => {
                self.attention(ctx, &format!("the migration task ended well and the guest is on the target, but {} s later {}. That may still change, so the move was not undone and nothing was stopped", self.tuning.verify_wait.as_secs(), reasons.join("; ")))
                    .await
            }
        }
    }

    /// Undoes an arrival that failed verification: stop the target's copy,
    /// make the source's copy the guest again, then remove the target's.
    /// Nothing is stopped unless the source's copy can be made the guest
    /// again: a rollback that could not finish must not leave the guest
    /// down on both hosts. Every part looks before it acts, so running it
    /// again after a crash repeats nothing that is already done.
    async fn rollback(&self, ctx: &Ctx<'_>, why: &str) -> Result<Migration, EngineError> {
        let why = format!("verification failed ({why})");
        let api = match &ctx.to.migrate {
            Ok(a) => a.clone(),
            Err(e) => {
                return self
                    .attention(
                        ctx,
                        &format!(
                            "{why}, and the target has no migration token to roll back with: {e}"
                        ),
                    )
                    .await
            }
        };
        let s = self.sides(ctx).await;
        let (Ok(src), Ok(tgt)) = (&s.src, &s.tgt) else {
            return self
                .attention(
                    ctx,
                    &format!("{why}, and the hosts could not be read to roll back"),
                )
                .await;
        };
        let base = ["nodes", &ctx.to.node, segment(ctx.kind)];
        let vmid = ctx.vmid.to_string();
        // Whether the source's copy must be made the guest again, and who
        // does it. With no one to do it, nothing below runs.
        let restorer = match (
            src.lock.is_some() || src.running != ctx.was_running,
            &self.restorer,
        ) {
            (false, _) => None,
            (true, Some(r)) => Some(r),
            (true, None) => {
                let c = cli(ctx.kind);
                let (left, back) = match tgt {
                    Some(t) => (
                        format!("the target's copy was left as it is ({})", run_word(t.running)),
                        format!("stop the target's copy, run `{c} unlock {vmid}` on the source and start the guest there, then remove the target's copy; to keep the move, leave the target's copy as it is"),
                    ),
                    None => (
                        "the target has no copy".to_string(),
                        format!("run `{c} unlock {vmid}` on the source and start the guest there"),
                    ),
                };
                return self.attention(ctx, &format!("{why}. Nothing was stopped or removed: {left}. The source's copy is intact, and making it the guest again needs root on the source, which this Concord has no agent call for yet. To go back: {back}")).await;
            }
        };
        if tgt.as_ref().is_some_and(|t| t.running) {
            self.step(
                ctx.id,
                "rolling_back",
                &format!("{why}: stopping the target's copy"),
            )?;
            let path = api_path(&[base[0], base[1], base[2], &vmid, "status", "stop"]);
            if let Err(e) = self
                .target_task(ctx, api.as_ref(), Method::Post, path)
                .await
            {
                return self
                    .attention(
                        ctx,
                        &format!("{why}, and the target's copy could not be stopped: {e}"),
                    )
                    .await;
            }
        } else {
            self.step(ctx.id, "rolling_back", &why)?;
        }
        // The source's copy must be the guest again before anything of the
        // target's is removed.
        if let Some(restorer) = restorer {
            self.step(ctx.id, "rolling_back", "restoring the source's copy")?;
            if let Err(e) = restorer
                .restore(&ctx.from.host, ctx.kind, ctx.vmid, ctx.was_running)
                .await
            {
                return self.attention(ctx, &format!("{why}. The target's copy was stopped and kept, and the source's copy could not be restored: {e}")).await;
            }
            let after =
                gather::guest_state(ctx.from.api.as_ref(), &ctx.from.node, ctx.kind, ctx.vmid)
                    .await;
            if !matches!(&after, Ok(g) if g.lock.is_none() && g.running == ctx.was_running) {
                return self.attention(ctx, &format!("{why}. The target's copy was stopped and kept; the source's copy was restored but is not unlocked and {}", run_word(ctx.was_running))).await;
            }
        }
        if tgt.is_some() {
            // Only this move's own arrival is removed: the same guest, by
            // what its config carries over.
            if let Err(e) = verify::same_guest(ctx.kind, ctx.vmid, ctx.from, ctx.to).await {
                return self.attention(ctx, &format!("{why}. The source runs the guest again. The target's copy was stopped and kept, because it could not be shown to be this move's: {e}")).await;
            }
            self.step(ctx.id, "rolling_back", "removing the target's copy")?;
            let path = api_path(&[base[0], base[1], base[2], &vmid]);
            if let Err(e) = self
                .target_task(ctx, api.as_ref(), Method::Delete, path)
                .await
            {
                return self.attention(ctx, &format!("{why}. The source runs the guest again; the target's copy could not be removed: {e}")).await;
            }
            match gather::vmid_free(ctx.to.api.as_ref(), ctx.vmid).await {
                Ok(true) => {}
                other => {
                    return self.attention(ctx, &format!("{why}. The source runs the guest again; the target's copy was removed but its VMID is not free ({other:?})")).await;
                }
            }
        }
        self.finish(
            ctx.id,
            Outcome::RolledBack,
            &format!(
                "{why}. The guest is on {} again, {}; the target's copy was removed",
                ctx.from.host,
                run_word(ctx.was_running)
            ),
            None,
        )
    }

    /// One write to the target's copy and the wait for its task.
    async fn target_task(
        &self,
        ctx: &Ctx<'_>,
        api: &dyn PveApi,
        method: Method,
        path: Result<String, PveError>,
    ) -> Result<(), String> {
        let path = path.map_err(|e| e.to_string())?;
        let v = api
            .request(method, &path, &[])
            .await
            .map_err(|e| e.to_string())?;
        let upid = v.as_str().ok_or("Proxmox did not answer with a task")?;
        wait_for_task(
            api,
            &ctx.to.node,
            upid,
            self.tuning.poll,
            self.tuning.task_wait,
        )
        .await
        .and_then(|o| o.into_result(upid, self.tuning.task_wait))
        .map_err(|e| e.to_string())
    }

    /// Picks up a move a previous run of Concord left in flight, from its
    /// journal and what Proxmox says. Sends nothing a second time: a move
    /// that had not been sent is ended, one that may have been is looked up
    /// in the source's task list, one with a task is followed from where the
    /// task is now.
    pub async fn resume(
        &self,
        id: &str,
        source: &Endpoint,
        target: &Endpoint,
        token: &ApiToken,
    ) -> Result<Migration, EngineError> {
        let m = self
            .store
            .migration(id)?
            .ok_or_else(|| EngineError::Unknown(id.to_string()))?;
        if m.ended.is_some() {
            return Ok(m);
        }
        let Some(kind) = kind_of(&m.kind) else {
            return self.finish(
                id,
                Outcome::NeedsAttention,
                "the journal names an unknown guest kind",
                None,
            );
        };
        // Under the same job id this renews the previous run's lease. A
        // guest someone else took meanwhile is still followed: the move is
        // under way whatever the lease says.
        let lease = match self.leases.acquire(&m.host, m.vmid, id) {
            Ok(l) => Some(l),
            Err(why) => {
                tracing::warn!(migration = id, %why, "resuming a migration without its lease");
                None
            }
        };
        let ctx = Ctx {
            id,
            kind,
            vmid: m.vmid,
            from: source,
            to: target,
            token,
            was_running: m.was_running,
            maps: Maps::from_json(&m.mapping_json),
            started: m.started,
            lease: lease.as_deref(),
        };
        tracing::warn!(migration = id, state = %m.state, "resuming a migration a previous run left in flight");
        match m.state.as_str() {
            "created" | "preflight" => self.finish(
                id,
                Outcome::Failed,
                "Concord stopped before the move was sent to Proxmox; nothing was started",
                None,
            ),
            "starting" | "transferring" | "cancelling" => {
                let api = match &source.migrate {
                    Ok(a) => a.clone(),
                    Err(e) => return self.attention(&ctx, &format!("the move cannot be followed, the source has no migration token: {e}")).await,
                };
                match &m.upid {
                    Some(upid) => self.after_task(&ctx, api.as_ref(), upid).await,
                    // The request may have gone out the moment before the
                    // crash, and Proxmox may not have forked its task yet.
                    None => match self.await_task(&ctx, api.as_ref(), "Concord stopped while the move was being sent").await {
                        Ok(Some(upid)) => self.transfer(&ctx, api.as_ref(), &upid).await,
                        Ok(None) => {
                            self.settle_failure(&ctx, &format!("Concord stopped while the move was being sent, and {} s after its restart Proxmox lists no task for it", self.tuning.start_wait.as_secs()), false)
                                .await
                        }
                        Err(e) => self.attention(&ctx, &format!("Concord stopped while the move was being sent, and the source's task list could not be read ({e}), so it is not known whether a migration runs")).await,
                    },
                }
            }
            "verifying" => self.verify(&ctx, None).await,
            "rolling_back" => self.rollback(&ctx, "resumed after a restart").await,
            other => {
                self.attention(
                    &ctx,
                    &format!("the journal is in a state this Concord does not know ({other})"),
                )
                .await
            }
        }
    }
}

fn run_word(running: bool) -> &'static str {
    if running {
        "running"
    } else {
        "stopped"
    }
}

fn cli(kind: GuestKind) -> &'static str {
    match kind {
        GuestKind::Qemu => "qm",
        GuestKind::Lxc => "pct",
    }
}
