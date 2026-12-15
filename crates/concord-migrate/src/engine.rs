//! The migration engine (CON-12): moves one guest to another standalone host
//! with PVE's `remote_migrate`, and leaves a journal that says, at any moment
//! and after any crash, what was asked of Proxmox and what came of it.
//!
//! One move: take the guest's lease, run the preflight and refuse on any
//! failing check, send `remote_migrate` to the source with the target's token
//! and pinned certificate, follow the source's task to its end, then check the
//! target (the guest is there, unlocked, in the state it was in, with its
//! disks) before calling the move done. The source's copy stays behind,
//! stopped and locked `migrate`, until [`Engine::retire`] has the source's
//! host agent destroy it.
//!
//! What only root on a host can do is the host agent's
//! ([`HostAgent`](crate::HostAgent)): unlocking, restoring or destroying the
//! source's locked copy, removing the unfinished copy a stopped migration
//! leaves on the target, and carrying a container's shared bind mounts
//! across (Proxmox's target refuses them to a token). The move is announced
//! to both agents before anything is sent. A host without an agent still
//! moves guests; what would need its agent is then reported, not done.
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

use concord_core::agent::{MountLine, MoveExpect, MoveRole};
use concord_core::GuestKind;
use concord_pve::{
    api_path, real_log_lines, wait_for_task, ApiToken, Fingerprint, Method, PveApi, PveError,
    TaskOutcome, Upid,
};
use concord_store::{Migration, MigrationPatch, Store, StoreError};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::gather::{self, AgentFault, Endpoint, GuestState, HostAgent, Read};
use crate::preflight::{preflight, Request};
use crate::types::Mode;
use crate::verify::{self, Maps, Verdict};

/// What the source's copy is after a move: stopped, locked `migrate`, kept.
pub const SOURCE_LOCKED: &str = "locked-migrate";
/// The source's copy after [`Engine::retire`]: destroyed.
pub const SOURCE_RETIRED: &str = "retired";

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
    /// For a stop, start or destroy of a copy, and for a container to shut
    /// down before its shared mounts are taken off.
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
    /// The source's copy was not retired; nothing was removed.
    NotRetired(String),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::Busy => f.write_str("the guest already has a migration in flight"),
            EngineError::Unknown(id) => write!(f, "no such migration: {id}"),
            EngineError::Store(e) | EngineError::NotRetired(e) => f.write_str(e),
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
    /// A container's shared bind mounts. Not empty: the host agents carry
    /// them, and Concord stops and starts the container itself.
    mounts: Vec<MountLine>,
}

impl Ctx<'_> {
    fn src_agent(&self) -> Option<&dyn HostAgent> {
        self.from.agent.as_deref()
    }

    fn tgt_agent(&self) -> Option<&dyn HostAgent> {
        self.to.agent.as_deref()
    }
}

/// The journal's `mapping_json`: the two maps and the mounts.
fn journal_maps(maps: &Maps, mounts: &[MountLine]) -> String {
    let mut v: Value = serde_json::from_str(&maps.to_json()).unwrap_or_else(|_| json!({}));
    if !mounts.is_empty() {
        v["mounts"] = json!(mounts);
    }
    v.to_string()
}

/// The same mounts, in whatever order each side lists them.
fn same_lines(a: &[MountLine], b: &[MountLine]) -> bool {
    let sorted = |m: &[MountLine]| {
        let mut m = m.to_vec();
        m.sort_by(|x, y| x.key.cmp(&y.key));
        m
    };
    sorted(a) == sorted(b)
}

fn journal_mounts(mapping_json: &str) -> Vec<MountLine> {
    serde_json::from_str::<Value>(mapping_json)
        .ok()
        .and_then(|v| serde_json::from_value(v.get("mounts")?.clone()).ok())
        .unwrap_or_default()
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
    pub fn new(store: Arc<Store>, leases: Arc<dyn GuestLeases>, tuning: Tuning) -> Engine {
        Engine {
            store,
            leases,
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
        let mounts = plan.shared_mounts.clone();
        match (g.kind, mode) {
            (GuestKind::Qemu, Mode::Online) => shown.push(("online", "1".into())),
            // With shared mounts the container is stopped by then, and must
            // not be started on the target before its mounts are back.
            (GuestKind::Lxc, Mode::Restart) if mounts.is_empty() => {
                shown.push(("restart", "1".into()))
            }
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
            mounts,
        };
        if self.cancel_asked(id) {
            return self.finish(
                id,
                Outcome::Cancelled,
                "cancelled before anything was sent to Proxmox",
                None,
            );
        }
        let api = match &from.migrate {
            Ok(a) => a.clone(),
            Err(e) => return refuse(format!("the source has no migration token: {e}")),
        };
        let patch = MigrationPatch {
            mode: Some(mode_str(mode).into()),
            was_running: Some(state.running),
            path: Some(addr.address.clone()),
            mapping_json: Some(journal_maps(&ctx.maps, &ctx.mounts)),
            ..MigrationPatch::default()
        };
        // Journaled with what a restart needs to undo it: whether the guest
        // ran, and the mounts the source's agent is about to take off.
        self.step_with(id, "preparing", "", &patch)?;
        let mut storages: Vec<String> = plan
            .storage_map
            .iter()
            .filter_map(|p| p.target.clone())
            .collect();
        storages.sort();
        storages.dedup();
        if let Some(ended) = self.prepare(&ctx, api.as_ref(), storages).await? {
            return Ok(ended);
        }
        if self.cancel_asked(id) {
            return self
                .back_out(
                    &ctx,
                    Outcome::Cancelled,
                    "cancelled before anything was sent to Proxmox",
                )
                .await;
        }
        // The lease is what keeps every other job off the guest; without it
        // the move has no claim to start.
        if !lease.is_held() {
            return self.back_out(&ctx, Outcome::Refused, "the guest's lease was lost while the move was prepared (broken, or taken by another holder); nothing was sent").await;
        }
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
        self.step_with(id, "starting", &detail, &patch)?;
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
            Err(e) => return self.back_out(&ctx, Outcome::Failed, &e.to_string()).await,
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
                        // A cancel asked for during the wait had no task to
                        // stop; with none started, it is what ended the move.
                        let cancelled = self.cancel_asked(id);
                        return self.settle_failure(&ctx, &why, cancelled).await;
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

    /// Announces the move to both hosts' agents, so that each records what
    /// it sees of the guest before anything changes, and, for a container
    /// with shared mounts, shuts it down and has the source's agent take the
    /// mounts off. `Some`: the move ended here.
    async fn prepare(
        &self,
        ctx: &Ctx<'_>,
        api: &dyn PveApi,
        storages: Vec<String>,
    ) -> Result<Option<Migration>, EngineError> {
        let carried = !ctx.mounts.is_empty();
        // The target first: its agent answers with the hash of the proof
        // the source's agent will want before it restores its copy, and the
        // source is announced with that hash.
        let mut proof_hash = None;
        let asks = [
            ("target", ctx.tgt_agent(), MoveRole::Target, &ctx.from.host),
            ("source", ctx.src_agent(), MoveRole::Source, &ctx.to.host),
        ];
        for (side, agent, role, peer) in asks {
            let e = MoveExpect {
                vmid: ctx.vmid,
                kind: segment(ctx.kind).into(),
                role,
                peer: peer.clone(),
                storages: match role {
                    MoveRole::Target => storages.clone(),
                    MoveRole::Source => Vec::new(),
                },
                // Both are told the mounts: the target keeps them to add, the
                // source refuses unless they are the ones it reads itself.
                mounts: ctx.mounts.clone(),
                proof_hash: match role {
                    MoveRole::Target => None,
                    MoveRole::Source => proof_hash.clone(),
                },
            };
            let refusal = match agent {
                Some(a) => match a.announce(ctx.id, &e).await {
                    // The source's agent reads the mounts itself: they must
                    // be the ones the preflight planned with.
                    Ok(r) if side == "source" && carried && !same_lines(&r.mounts, &ctx.mounts) => {
                        Some("the source's host agent reads other shared mounts in the container's config than the preflight did; ask again".to_string())
                    }
                    Ok(r) => {
                        if role == MoveRole::Target {
                            proof_hash = r.proof_hash;
                        }
                        None
                    }
                    // The agent looked and said no: the VMID is taken, the
                    // storage holds stray volumes, the guest is locked.
                    Err(AgentFault::Conflict(why) | AgentFault::NotUsable(why)) => {
                        Some(format!("the {side}'s host agent does not take the move: {why}"))
                    }
                    Err(e) if carried => Some(format!(
                        "the {side}'s host agent could not be told of the move ({e}), and the container's shared mounts cannot move without it"
                    )),
                    Err(e) => {
                        self.step(ctx.id, "preparing", &format!("the {side}'s host agent could not be told of the move ({e}); what would need it will be reported, not done"))?;
                        None
                    }
                },
                None if carried => Some(format!(
                    "the {side} has no host agent, and the container's shared mounts cannot move without it"
                )),
                None => None,
            };
            if let Some(why) = refusal {
                return self
                    .back_out_as(ctx, Outcome::Refused, &why, false)
                    .await
                    .map(Some);
            }
        }
        if !carried {
            return Ok(None);
        }
        if ctx.was_running {
            self.step(
                ctx.id,
                "preparing",
                "shutting the container down: its shared mounts are taken off while it is stopped",
            )?;
            let path = api_path(&[
                "nodes",
                &ctx.from.node,
                "lxc",
                &ctx.vmid.to_string(),
                "status",
                "shutdown",
            ]);
            if let Err(e) = self
                .task(api, &ctx.from.node, Method::Post, path, &[])
                .await
            {
                let why = format!("the container could not be shut down for the move: {e}");
                return self.back_out(ctx, Outcome::Failed, &why).await.map(Some);
            }
        }
        self.step(
            ctx.id,
            "preparing",
            "the source's host agent takes the shared mounts off",
        )?;
        let detached = match ctx.src_agent() {
            Some(a) => a.detach(ctx.id).await.map_err(|e| e.to_string()),
            None => Err("the source has no host agent".into()),
        };
        if let Err(e) = detached {
            let why = format!("the container's shared mounts could not be taken off: {e}");
            return self.back_out(ctx, Outcome::Failed, &why).await.map(Some);
        }
        Ok(None)
    }

    /// Makes the source's copy the guest again through its host agent
    /// (unlock, mounts back, started if it ran), and checks that it is.
    ///
    /// The source's agent does that only for the proof the target's agent
    /// gives out once no copy of the guest can run on the target (`release`:
    /// none is there, or an unfinished one, or the arrived one stopped, which
    /// that agent then locks). So the target's agent is asked first, every
    /// time, and a target without an agent, or one whose copy runs, means no
    /// restore. The proof goes from one agent to the other and nowhere else.
    async fn restore_source(&self, ctx: &Ctx<'_>) -> Result<(), String> {
        let answer = match (ctx.src_agent(), ctx.tgt_agent()) {
            (Some(src), Some(tgt)) => match tgt.release(ctx.id).await {
                Ok(proof) => src.restore(ctx.id, ctx.was_running, &proof).await,
                Err(AgentFault::Unknown(e)) => Err(AgentFault::Unknown(e)),
                Err(e) => Err(AgentFault::Failed(format!(
                    "the target's host agent does not vouch that no copy of the guest can run on {} ({e}), and the source's agent restores its copy only with that",
                    ctx.to.host
                ))),
            },
            (None, _) => Err(AgentFault::Failed(
                "Concord reaches no host agent on the source".into(),
            )),
            (_, None) => Err(AgentFault::Failed(format!(
                "Concord reaches no host agent on {}, and the source's agent restores its copy only when the target's vouches that no copy can run there",
                ctx.to.host
            ))),
        };
        // What the agent says is checked on the host: unlocked, running or
        // not as before, and every mount the move took off in its config.
        let state =
            gather::guest_state(ctx.from.api.as_ref(), &ctx.from.node, ctx.kind, ctx.vmid).await;
        let mut as_before =
            matches!(&state, Ok(g) if g.lock.is_none() && g.running == ctx.was_running);
        if as_before && !ctx.mounts.is_empty() {
            let cfg =
                gather::raw_config(ctx.from.api.as_ref(), &ctx.from.node, ctx.kind, ctx.vmid).await;
            as_before = matches!(&cfg, Ok(c) if ctx.mounts.iter().all(|m| c.contains_key(&m.key)));
        }
        match answer {
            Ok(_) if as_before => Ok(()),
            Ok(_) => Err(format!(
                "the host agent restored it, but it is not unlocked and {}{}",
                run_word(ctx.was_running),
                if ctx.mounts.is_empty() {
                    ""
                } else {
                    " with its mounts"
                }
            )),
            // The agent holds no record of the move, so it changed nothing
            // for it: what the host shows decides.
            Err(AgentFault::Unknown(_)) if as_before => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Ends a move before anything was sent to Proxmox, after putting back
    /// what its preparation changed on the source.
    async fn back_out(
        &self,
        ctx: &Ctx<'_>,
        outcome: Outcome,
        why: &str,
    ) -> Result<Migration, EngineError> {
        self.back_out_as(ctx, outcome, why, !ctx.mounts.is_empty())
            .await
    }

    async fn back_out_as(
        &self,
        ctx: &Ctx<'_>,
        outcome: Outcome,
        why: &str,
        changed: bool,
    ) -> Result<Migration, EngineError> {
        if !changed {
            return self.end(ctx, outcome, why, None).await;
        }
        match self.restore_source(ctx).await {
            Ok(()) => {
                self.end(
                    ctx,
                    outcome,
                    &format!(
                        "{why}. The container is on the source as before, {} and with its mounts",
                        run_word(ctx.was_running)
                    ),
                    None,
                )
                .await
            }
            Err(e) => {
                self.attention(ctx, &format!("{why}. Nothing was sent to Proxmox, but the container had been prepared for the move (shut down, its shared mounts taken off) and could not be put back as it was: {e}"))
                    .await
            }
        }
    }

    /// Ends a move, and tells the agents that have nothing more to do for
    /// it. One that needs attention keeps both records: what is left may
    /// still need them.
    async fn end(
        &self,
        ctx: &Ctx<'_>,
        outcome: Outcome,
        reason: &str,
        source_copy: Option<&str>,
    ) -> Result<Migration, EngineError> {
        let (src, tgt) = match outcome {
            Outcome::NeedsAttention => (false, false),
            // The source's agent still has the copy to retire or restore.
            Outcome::Completed => (false, true),
            _ => (true, true),
        };
        for (go, side, agent) in [
            (src, "source", ctx.src_agent()),
            (tgt, "target", ctx.tgt_agent()),
        ] {
            if let (true, Some(a)) = (go, agent) {
                if let Err(e) = a.forget(ctx.id).await {
                    tracing::warn!(migration = ctx.id, side, error = %e, "the host agent was not told that the move ended");
                }
            }
        }
        self.finish(ctx.id, outcome, reason, source_copy)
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
    /// that it did. Two things it has the host agents do, because Proxmox
    /// does not: remove the unfinished copy a *stopped* task leaves on the
    /// target, and put back what the engine itself changed on the source
    /// before the move (a container shut down, its shared mounts off).
    async fn settle_failure(
        &self,
        ctx: &Ctx<'_>,
        why: &str,
        cancelled: bool,
    ) -> Result<Migration, EngineError> {
        let deadline = Instant::now() + self.tuning.settle;
        let what = if cancelled { "cancelled" } else { "failed" };
        // What the target's agent answered to removing the unfinished copy:
        // what it did, or why it will not.
        let mut removed: Option<String> = None;
        let mut not_removed: Option<String> = None;
        let mut asked = false;
        loop {
            let s = self.sides(ctx).await;
            if let (Ok(src), Ok(tgt)) = (&s.src, &s.tgt) {
                match tgt {
                    None if src.lock.is_none() => {
                        let target = match &removed {
                            Some(did) => format!("the unfinished copy Proxmox left on {} was removed by its host agent ({did})", ctx.to.host),
                            None => "nothing is left on the target".to_string(),
                        };
                        if src.running != ctx.was_running || !ctx.mounts.is_empty() {
                            if let Err(e) = self.restore_source(ctx).await {
                                let fix = if ctx.mounts.is_empty() {
                                    "start it on the source".to_string()
                                } else {
                                    format!("on the source, put its shared mounts back ({}) and start it if it ran", ctx.mounts.iter().map(|m| format!("{}: {}", m.key, m.value)).collect::<Vec<_>>().join("; "))
                                };
                                return self.finish(
                                    ctx.id,
                                    Outcome::NeedsAttention,
                                    &format!("{why}. The move did not happen and {target}, but the guest on the source is {} and was {} before, and it could not be put back as it was ({e}): {fix}", run_word(src.running), run_word(ctx.was_running)),
                                    None,
                                );
                            }
                        }
                        let outcome = if cancelled {
                            Outcome::Cancelled
                        } else {
                            Outcome::Failed
                        };
                        return self
                            .end(
                                ctx,
                                outcome,
                                &format!("{what}: {why}. The source is unlocked and {} as before; {target}", run_word(ctx.was_running)),
                                None,
                            )
                            .await;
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
                    // What a stopped task leaves (seen live): its tunnel died
                    // with it, so Proxmox could not tell the target to clean
                    // up, and the unfinished copy stays there locked: for a
                    // container a bare config, for a VM moved live the QEMU
                    // process still waiting for the guest. The source being
                    // unlocked is what says the guest did not go over; the
                    // target's agent removes the copy if it is one the move
                    // it was told of could have made, and its own task ended.
                    Some(t)
                        if src.lock.is_none()
                            && t.lock.is_some()
                            && removed.is_none()
                            && not_removed.is_none() =>
                    {
                        if let Some(a) = ctx.tgt_agent() {
                            if !asked {
                                asked = true;
                                let state = if cancelled {
                                    "cancelling"
                                } else {
                                    "transferring"
                                };
                                if let Err(e) = self.step(ctx.id, state, "the target's host agent removes the unfinished copy Proxmox left there") {
                                    tracing::warn!(migration = ctx.id, error = %e, "cannot journal the removal of the unfinished copy");
                                }
                            }
                            match a.remove_arrival(ctx.id).await {
                                // Read again on the next pass, which finds
                                // the target without the guest.
                                Ok(did) => removed = Some(did),
                                // Not yet: asked again on the next pass.
                                Err(AgentFault::Conflict(e)) => {
                                    tracing::info!(migration = ctx.id, error = %e, "the unfinished copy is not removable yet");
                                    if Instant::now() >= deadline {
                                        not_removed = Some(e);
                                    }
                                }
                                Err(e) => not_removed = Some(e.to_string()),
                            }
                        }
                    }
                    _ => {}
                }
            }
            if Instant::now() >= deadline {
                if let (Ok(src), Ok(Some(t))) = (&s.src, &s.tgt) {
                    if let (None, Some(lock)) = (&src.lock, &t.lock) {
                        let back = if src.running != ctx.was_running || !ctx.mounts.is_empty() {
                            self.restore_source(ctx).await
                        } else {
                            Ok(())
                        };
                        if back.is_ok() {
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
                            let agent = match &not_removed {
                                Some(e) => format!("its host agent did not remove it ({e})"),
                                None => "Concord reaches no host agent there".to_string(),
                            };
                            return self.finish(
                                ctx.id,
                                Outcome::NeedsAttention,
                                &format!("{what}: {why}. The guest is on the source, unlocked and {} as before; it did not move. Proxmox left the unfinished copy on {host} ({}, locked `{lock}`), which holds VMID {vmid} there and which only root can remove; {agent}: run {fix} on {host}{rest}", run_word(ctx.was_running), run_word(t.running)),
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
        if !ctx.mounts.is_empty() {
            if let Some(ended) = self.attach(ctx).await? {
                return Ok(ended);
            }
        }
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
                if !ctx.mounts.is_empty() {
                    why.push_str(&format!(
                        ". Its shared mounts ({}) were added on the target before it started",
                        ctx.mounts
                            .iter()
                            .map(|m| m.key.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                // The operator's rules are filed under the host the guest
                // runs on, so they follow it now: its pins, its anti-affinity
                // group, and the rule that keeps the copy on a host it is
                // pinned to. Run again after a restart, nothing is left to move.
                match self
                    .store
                    .move_placement(&ctx.from.host, ctx.vmid, &ctx.to.host, ctx.vmid)
                {
                    Ok(0) => {}
                    Ok(n) => why.push_str(&format!(
                        ". Its placement rules ({n}) are now filed under {}",
                        ctx.to.host
                    )),
                    Err(e) => why.push_str(&format!(
                        ". Its placement rules could not be moved to {} ({e}) and are still filed under {}: set them again for the guest where it runs now",
                        ctx.to.host, ctx.from.host
                    )),
                }
                self.end(ctx, Outcome::Completed, &why, Some(SOURCE_LOCKED))
                    .await
            }
            Verdict::Unknown(why) => {
                self.attention(ctx, &format!("the migration task ended well, but the arrival could not be verified: {why}"))
                    .await
            }
            Verdict::Fail {
                reasons,
                final_: true,
            } => {
                self.rollback(ctx, &format!("verification failed ({})", reasons.join("; ")))
                    .await
            }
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

    /// A container that arrived without its shared mounts: the target's
    /// agent adds them, and only then is the container started. Runs again
    /// after a restart without repeating what is done. `Some`: the move
    /// ended here (it was rolled back, or needs attention).
    async fn attach(&self, ctx: &Ctx<'_>) -> Result<Option<Migration>, EngineError> {
        self.step(
            ctx.id,
            "attaching",
            "the target's host agent adds the shared mounts",
        )?;
        // The target's copy may still be settling (locked, its task not yet
        // gone) right after the source's task ended: the agent says so with
        // a conflict, and is asked again for as long as a verification waits.
        let deadline = Instant::now() + self.tuning.verify_wait;
        loop {
            let added = match ctx.tgt_agent() {
                Some(a) => a.attach(ctx.id).await,
                None => Err(AgentFault::Failed(
                    "Concord reaches no host agent on the target".into(),
                )),
            };
            match added {
                Ok(_) => break,
                Err(AgentFault::Conflict(e)) if Instant::now() < deadline => {
                    tracing::info!(migration = ctx.id, error = %e, "the arrived container is not ready for its mounts yet");
                    tokio::time::sleep(self.tuning.poll).await;
                }
                Err(AgentFault::Conflict(e)) => {
                    return self
                        .attention(ctx, &format!("the container arrived, but after {} s its shared mounts still could not be added on the target ({e}). That may still change, so the move was not undone; the container was not started", self.tuning.verify_wait.as_secs()))
                        .await
                        .map(Some)
                }
                Err(e) => {
                    return self
                        .rollback(ctx, &format!("the container arrived, but its shared mounts could not be added on the target ({e})"))
                        .await
                        .map(Some)
                }
            }
        }
        // What the agent says it wrote is read back through Proxmox.
        let cfg = match &ctx.to.migrate {
            Ok(api) => gather::raw_config(api.as_ref(), &ctx.to.node, ctx.kind, ctx.vmid).await,
            Err(e) => Err(e.clone()),
        };
        let cfg = match cfg {
            Ok(c) => c,
            Err(e) => {
                return self
                    .attention(ctx, &format!("the container arrived and the target's host agent added its shared mounts, but its config could not be read to confirm them ({e}); it was not started"))
                    .await
                    .map(Some)
            }
        };
        // The host path leads the value however Proxmox orders the rest.
        let path = |v: &str| v.split(',').next().unwrap_or_default().to_string();
        if let Some(m) = ctx
            .mounts
            .iter()
            .find(|m| cfg.get(&m.key).and_then(Value::as_str).map(path) != Some(path(&m.value)))
        {
            return self
                .rollback(ctx, &format!("the container arrived, but {} is not in its config on the target after the host agent added it", m.key))
                .await
                .map(Some);
        }
        if !ctx.was_running {
            return Ok(None);
        }
        let state =
            gather::guest_state(ctx.to.api.as_ref(), &ctx.to.node, ctx.kind, ctx.vmid).await;
        if matches!(&state, Ok(g) if g.running) {
            return Ok(None);
        }
        self.step(ctx.id, "attaching", "starting the container on the target")?;
        let started = match &ctx.to.migrate {
            Ok(api) => {
                let path = api_path(&[
                    "nodes",
                    &ctx.to.node,
                    segment(ctx.kind),
                    &ctx.vmid.to_string(),
                    "status",
                    "start",
                ]);
                self.task(api.as_ref(), &ctx.to.node, Method::Post, path, &[])
                    .await
            }
            Err(e) => Err(e.clone()),
        };
        match started {
            Ok(()) => Ok(None),
            Err(e) => self
                .rollback(ctx, &format!("the container arrived with its shared mounts, but could not be started on the target ({e})"))
                .await
                .map(Some),
        }
    }

    /// Undoes an arrival that is positively wrong: stop the target's copy,
    /// make the source's copy the guest again, then remove the target's.
    /// Nothing is stopped unless the source's copy can be made the guest
    /// again: a rollback that could not finish must not leave the guest
    /// down on both hosts. Every part looks before it acts, so running it
    /// again after a crash repeats nothing that is already done.
    async fn rollback(&self, ctx: &Ctx<'_>, why: &str) -> Result<Migration, EngineError> {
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
        // Whether the source's copy must be made the guest again (unlocked,
        // its mounts back, started), which only its host agent can do, and
        // does only when the target's agent vouches that no copy can run
        // there. Without both agents, nothing below runs.
        let restore =
            src.lock.is_some() || src.running != ctx.was_running || !ctx.mounts.is_empty();
        if restore && (ctx.src_agent().is_none() || ctx.tgt_agent().is_none()) {
            let missing = if ctx.src_agent().is_none() {
                "needs root on the source, where Concord reaches no host agent".to_string()
            } else {
                format!("is done by the source's host agent only when the agent on {} vouches that no copy can run there, and Concord reaches none there", ctx.to.host)
            };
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
            return self.attention(ctx, &format!("{why}. Nothing was stopped or removed: {left}. The source's copy is intact, and making it the guest again {missing}. To go back: {back}")).await;
        }
        let stopped = tgt.as_ref().is_some_and(|t| t.running);
        if stopped {
            self.step(
                ctx.id,
                "rolling_back",
                &format!("{why}: stopping the target's copy"),
            )?;
            let path = api_path(&[base[0], base[1], base[2], &vmid, "status", "stop"]);
            if let Err(e) = self
                .task(api.as_ref(), &ctx.to.node, Method::Post, path, &[])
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
            self.step(ctx.id, "rolling_back", why)?;
        }
        // The source's copy must be the guest again before anything of the
        // target's is removed.
        if restore {
            self.step(ctx.id, "rolling_back", "restoring the source's copy")?;
            if let Err(e) = self.restore_source(ctx).await {
                // The guest must not stay down on both hosts: the copy that
                // was stopped here is started again, unless the source's did
                // come up after all (two running copies would be worse).
                let src_now =
                    gather::guest_state(ctx.from.api.as_ref(), &ctx.from.node, ctx.kind, ctx.vmid)
                        .await;
                let target = if !stopped {
                    "The target's copy is stopped and was kept".to_string()
                } else if !matches!(&src_now, Ok(g) if !g.running) {
                    "The target's copy was stopped and kept".to_string()
                } else if let Some(lock) =
                    gather::guest_state(ctx.to.api.as_ref(), &ctx.to.node, ctx.kind, ctx.vmid)
                        .await
                        .ok()
                        .and_then(|t| t.lock)
                {
                    // Its agent gave the copy up for the restore and locked
                    // it, so that it cannot run beside the source's; Concord
                    // cannot take that back, and must not.
                    let c = cli(ctx.kind);
                    format!("The target's copy was stopped for the rollback and its host agent then locked it `{lock}`, so that it cannot run beside the source's: the guest is down on both hosts. Run `{c} unlock {vmid}` and start it on one of them, never both: on {} to go back, on {} to keep the move", ctx.from.host, ctx.to.host)
                } else {
                    let path = api_path(&[base[0], base[1], base[2], &vmid, "status", "start"]);
                    match self
                        .task(api.as_ref(), &ctx.to.node, Method::Post, path, &[])
                        .await
                    {
                        Ok(()) => "The target's copy, which had been stopped for the rollback, was started again and is the guest".to_string(),
                        Err(e2) => format!("The target's copy was stopped for the rollback and could not be started again ({e2}): the guest is down on both hosts"),
                    }
                };
                return self
                    .attention(
                        ctx,
                        &format!("{why}. The source's copy could not be restored: {e}. {target}"),
                    )
                    .await;
            }
        }
        if tgt.is_some() {
            // Only this move's own arrival is removed: the same guest, by
            // what its config carries over.
            if let Err(e) = verify::same_guest(ctx.kind, ctx.vmid, ctx.from, ctx.to).await {
                return self.attention(ctx, &format!("{why}. The source runs the guest again. The target's copy was stopped and kept, because it could not be shown to be this move's: {e}")).await;
            }
            self.step(ctx.id, "rolling_back", "removing the target's copy")?;
            let removed = if restore {
                // Its agent locked it before the source's copy was restored
                // (`release`), so only that agent removes it now.
                match ctx.tgt_agent() {
                    Some(a) => a
                        .remove_arrival(ctx.id)
                        .await
                        .map(drop)
                        .map_err(|e| format!("its host agent, which locked it for the restore, did not remove it ({e})")),
                    None => Err("Concord reaches no host agent there".to_string()),
                }
            } else {
                let path = api_path(&[base[0], base[1], base[2], &vmid]);
                self.task(api.as_ref(), &ctx.to.node, Method::Delete, path, &[])
                    .await
            };
            if let Err(e) = removed {
                return self.attention(ctx, &format!("{why}. The source runs the guest again; the target's copy could not be removed: {e}")).await;
            }
            match gather::vmid_free(ctx.to.api.as_ref(), ctx.vmid).await {
                Ok(true) => {}
                other => {
                    return self.attention(ctx, &format!("{why}. The source runs the guest again; the target's copy was removed but its VMID is not free ({other:?})")).await;
                }
            }
        }
        self.end(
            ctx,
            Outcome::RolledBack,
            &format!(
                "{why}. The guest is on {} again, {}; the target's copy was removed",
                ctx.from.host,
                run_word(ctx.was_running)
            ),
            None,
        )
        .await
    }

    /// One write to a guest and the wait for its task.
    async fn task(
        &self,
        api: &dyn PveApi,
        node: &str,
        method: Method,
        path: Result<String, PveError>,
        params: &[(&str, String)],
    ) -> Result<(), String> {
        let path = path.map_err(|e| e.to_string())?;
        let v = api
            .request(method, &path, params)
            .await
            .map_err(|e| e.to_string())?;
        let upid = v.as_str().ok_or("Proxmox did not answer with a task")?;
        wait_for_task(api, node, upid, self.tuning.poll, self.tuning.task_wait)
            .await
            .and_then(|o| o.into_result(upid, self.tuning.task_wait))
            .map_err(|e| e.to_string())
    }

    /// Destroys the copy a completed move left on its source, stopped and
    /// locked `migrate`, through the source's host agent. Looks first: the
    /// guest must be on the target, unlocked and shown to be the same guest,
    /// and the source's copy must still be exactly what the move left. The
    /// agent is given the digest of the config read here and removes nothing
    /// if the config it reads has another.
    pub async fn retire(
        &self,
        id: &str,
        source: &Endpoint,
        target: &Endpoint,
    ) -> Result<Migration, EngineError> {
        let no = |why: String| Err(EngineError::NotRetired(why));
        let m = self
            .store
            .migration(id)?
            .ok_or_else(|| EngineError::Unknown(id.to_string()))?;
        if m.source_copy.as_deref() == Some(SOURCE_RETIRED) {
            return Ok(m);
        }
        if m.outcome.as_deref() != Some(Outcome::Completed.as_str())
            || m.source_copy.as_deref() != Some(SOURCE_LOCKED)
        {
            return no(format!(
                "move {id} did not complete with a locked copy left on its source (outcome {}, source copy {})",
                m.outcome.as_deref().unwrap_or("none yet"),
                m.source_copy.as_deref().unwrap_or("none")
            ));
        }
        let Some(kind) = kind_of(&m.kind) else {
            return no("the journal names an unknown guest kind".into());
        };
        if source.host != m.host
            || source.node != m.src_node
            || target.host != m.dst
            || target.node != m.dst_node
        {
            return no("the hosts are not the ones the move ran between".into());
        }
        let Some(agent) = source.agent.as_deref() else {
            return no(format!(
                "Concord reaches no host agent on {}, and only root there can remove the locked copy",
                m.host
            ));
        };
        // Nothing else may act on the guest's source copy meanwhile.
        let _lease = match self.leases.acquire(&m.host, m.vmid, id) {
            Ok(l) => l,
            Err(why) => return no(why),
        };
        let src = match gather::guest_state(source.api.as_ref(), &source.node, kind, m.vmid).await {
            Ok(s) => s,
            Err(e) => return no(format!("the source's copy could not be read: {e}")),
        };
        if src.running || src.lock.as_deref() != Some("migrate") {
            return no(format!(
                "the source's copy is {} and {}, not stopped and locked `migrate` as the move left it",
                run_word(src.running),
                src.lock.as_ref().map_or("not locked".to_string(), |l| format!("locked `{l}`"))
            ));
        }
        match gather::vmid_free(target.api.as_ref(), m.vmid).await {
            Ok(false) => {}
            Ok(true) => {
                return no(format!(
                    "{} has no guest {}: the source's copy is the only one",
                    m.dst, m.vmid
                ))
            }
            Err(e) => return no(format!("the target could not be read: {e}")),
        }
        match gather::guest_state(target.api.as_ref(), &target.node, kind, m.vmid).await {
            Ok(t) if t.lock.is_none() => {}
            Ok(t) => {
                return no(format!(
                    "the guest on {} is locked `{}`",
                    m.dst,
                    t.lock.unwrap_or_default()
                ))
            }
            Err(e) => return no(format!("the guest on the target could not be read: {e}")),
        }
        if let Err(e) = verify::same_guest(kind, m.vmid, source, target).await {
            return no(format!(
                "the guest on {} could not be shown to be the one that moved: {e}",
                m.dst
            ));
        }
        let digest = match gather::raw_config(source.api.as_ref(), &source.node, kind, m.vmid).await
        {
            Ok(c) => c.get("digest").and_then(Value::as_str).map(str::to_string),
            Err(e) => return no(format!("the source copy's config could not be read: {e}")),
        };
        let Some(digest) = digest else {
            return no("Proxmox gave no digest for the source copy's config".into());
        };
        let did = match agent.retire(id, &digest).await {
            Ok(d) => d,
            Err(e) => {
                return no(format!(
                    "the source's host agent did not retire the copy: {e}"
                ))
            }
        };
        match gather::vmid_free(source.api.as_ref(), m.vmid).await {
            Ok(true) => {}
            other => return no(format!("the host agent answered that it retired the copy ({did}), but VMID {} is not free on {} ({other:?})", m.vmid, m.host)),
        }
        tracing::info!(migration = id, host = %m.host, vmid = m.vmid, "source copy retired");
        self.store.migration_source_copy(
            id,
            now(),
            SOURCE_LOCKED,
            SOURCE_RETIRED,
            &format!("the source's host agent {did}"),
        )?;
        self.store
            .migration(id)?
            .ok_or_else(|| EngineError::Unknown(id.to_string()))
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
            mounts: journal_mounts(&m.mapping_json),
        };
        tracing::warn!(migration = id, state = %m.state, "resuming a migration a previous run left in flight");
        match m.state.as_str() {
            "created" | "preflight" => self.finish(
                id,
                Outcome::Failed,
                "Concord stopped before the move was sent to Proxmox; nothing was started",
                None,
            ),
            // The agents may have been told, and a container with shared
            // mounts may be shut down with its mounts off.
            "preparing" => {
                self.back_out(
                    &ctx,
                    Outcome::Failed,
                    "Concord stopped while the move was being prepared; nothing was sent to Proxmox",
                )
                .await
            }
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
                            let cancelled = self.cancel_asked(id);
                            self.settle_failure(&ctx, &format!("Concord stopped while the move was being sent, and {} s after its restart Proxmox lists no task for it", self.tuning.start_wait.as_secs()), cancelled)
                                .await
                        }
                        Err(e) => self.attention(&ctx, &format!("Concord stopped while the move was being sent, and the source's task list could not be read ({e}), so it is not known whether a migration runs")).await,
                    },
                }
            }
            "attaching" | "verifying" => self.verify(&ctx, None).await,
            "rolling_back" => {
                self.rollback(&ctx, "the rollback was resumed after a restart")
                    .await
            }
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
