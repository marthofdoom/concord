//! The appliance role's routes (`docs/APPLIANCE-API.md`), read side.
//!
//! One gate stands in front of everything but `GET /v1/health`: a token is needed, and which
//! token decides what it may do. The inventory token reads; only the action token may send
//! anything that is not a read. This version mounts no action route, so the action token finds
//! nothing to do yet, but the gate already tells the two apart: a write with the inventory token
//! is `403 forbidden` before any route is looked at.
//!
//! Every answer is PVE's envelope, `{"data": ...}` or `{"data": null, "message", "code"}`, so
//! the controller's PVE client decodes both. A path this daemon does not serve answers
//! `501 not_supported` with the reason, never a silent 404.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use concord_core::appliance::{BootctlStatus, ScriptCheck, API_VERSION};
use serde::Deserialize;
use serde_json::{json, Value};

use super::board::BoardProfile;
use super::bootctl::Bootctl;
use super::guests::{
    canonical_vmid, config_json, status_json, CpuRates, GuestBackend, StatusInput,
};
use super::health::HealthWriter;
use super::node::{self, CpuUse};
use super::sys::{now_unix, SysRoot};
use super::zfs::{Shared, Zfs, ZfsError, ZfsSnapshot, SNAPSHOT_TTL};
use super::{card, guests::GuestStats};
use crate::auth::{RoleAuth, RoleVerdict, TokenRole};
use crate::hostfacts::{parse_cpuinfo, HostFactsSource};
use crate::http::Peer;

/// How long a script check is served before it is run again.
pub const SCRIPT_CHECK_TTL: Duration = Duration::from_secs(15 * 60);
/// A forced check within this of the last one gets that one: `fresh=1` cannot be used to keep
/// the boot partition mounted.
pub const SCRIPT_CHECK_MIN: Duration = Duration::from_secs(10);

/// An error answer: the HTTP status, the contract's code word and the reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiErr {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiErr {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        ApiErr {
            status,
            code,
            message: message.into(),
        }
    }
    pub fn bad_request(m: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", m)
    }
    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "a valid bearer token is required",
        )
    }
    pub fn forbidden(m: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", m)
    }
    pub fn not_found(m: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", m)
    }
    pub fn conflict(m: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", m)
    }
    pub fn throttled() -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "throttled",
            "too many failed attempts",
        )
    }
    pub fn internal(m: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", m)
    }
    pub fn not_supported(m: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_IMPLEMENTED, "not_supported", m)
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({"data": null, "message": self.message, "code": self.code})),
        )
            .into_response()
    }
}

fn data(v: Value) -> Response {
    Json(json!({ "data": v })).into_response()
}

/// What an appliance is made of. The backends are traits; `fake::fake_app` fills them with fakes.
pub struct Parts {
    pub auth: Arc<RoleAuth>,
    /// The board's hostname: the `{node}` of every node path.
    pub node: String,
    /// The certificate's SHA-256, as callers pin it.
    pub fingerprint: String,
    pub profile: Arc<BoardProfile>,
    pub facts: Arc<HostFactsSource>,
    pub sys: SysRoot,
    pub state_mount: PathBuf,
    pub state_dir: PathBuf,
    /// The booted slot's root, for the node status.
    pub rootfs: PathBuf,
    pub guests: Arc<dyn GuestBackend>,
    pub zfs: Arc<dyn Zfs>,
    pub bootctl: Arc<dyn Bootctl>,
    pub health: Arc<HealthWriter>,
}

struct Caches {
    zfs: Shared<Result<ZfsSnapshot, ZfsError>>,
    boot: Shared<Result<BootctlStatus, String>>,
    running: Shared<Result<BTreeMap<u32, Option<u32>>, String>>,
    script: Mutex<Option<(Instant, ScriptCheck)>>,
    cpu: CpuUse,
    rates: CpuRates,
    /// Unix seconds of the last request that carried a valid token; 0 for none since start. The
    /// status page shows it as the controller's last contact.
    last_contact: AtomicU64,
    slot_faults: card::SlotFaults,
}

#[derive(Clone)]
pub struct ApplianceApp {
    parts: Arc<Parts>,
    caches: Arc<Caches>,
}

impl ApplianceApp {
    /// Reads of the host tools are shared for [`SNAPSHOT_TTL`].
    pub fn new(parts: Parts) -> Self {
        Self::with_ttl(parts, SNAPSHOT_TTL)
    }

    /// As [`ApplianceApp::new`] with another sharing time; zero reads the backends every time.
    pub fn with_ttl(parts: Parts, ttl: Duration) -> Self {
        ApplianceApp {
            parts: Arc::new(parts),
            caches: Arc::new(Caches {
                zfs: Shared::new(ttl),
                boot: Shared::new(ttl),
                running: Shared::new(ttl),
                script: Mutex::new(None),
                cpu: CpuUse::default(),
                rates: CpuRates::default(),
                last_contact: AtomicU64::new(0),
                slot_faults: card::SlotFaults::default(),
            }),
        }
    }

    pub fn parts(&self) -> &Parts {
        &self.parts
    }

    /// When a caller with a valid token last reached the API. A connection relayed from the board
    /// itself counts too (the API cannot tell it from a controller's), so this is "a token holder",
    /// which is the controller in the supported setup.
    pub fn last_contact(&self) -> Option<u64> {
        Some(self.caches.last_contact.load(Ordering::Relaxed)).filter(|t| *t != 0)
    }

    pub(super) fn slot_faults(&self) -> &card::SlotFaults {
        &self.caches.slot_faults
    }

    pub fn zfs_snapshot(&self) -> Result<ZfsSnapshot, ZfsError> {
        self.caches.zfs.get(|| self.parts.zfs.snapshot())
    }

    pub fn running(&self) -> Result<BTreeMap<u32, Option<u32>>, String> {
        self.caches.running.get(|| self.parts.guests.running())
    }

    /// `concord-bootctl status` with the two fields the daemon adds. A unit state that cannot be
    /// read counts as "boot-confirm not finished": the script check is then not trusted.
    pub fn boot_status(&self) -> Result<BootctlStatus, String> {
        self.caches.boot.get(|| {
            let mut s = self.parts.bootctl.status()?;
            s.read_at = Some(now_unix());
            s.boot_confirm_done = self.parts.bootctl.boot_confirm_done().unwrap_or_else(|e| {
                tracing::warn!(error = %e, "boot-confirm state not read; treated as not finished");
                false
            });
            Ok(s)
        })
    }

    /// The script check, `None` until boot-confirm has finished (it can false-alarm before).
    /// It is run when there is none yet or the last is older than [`SCRIPT_CHECK_TTL`], or than
    /// [`SCRIPT_CHECK_MIN`] when `fresh` is asked for.
    pub fn script_check(&self, fresh: bool) -> Result<Option<ScriptCheck>, String> {
        if !self.boot_status()?.boot_confirm_done {
            return Ok(None);
        }
        // Held across the run, so two callers never run two checks at once.
        let mut slot = self
            .caches
            .script
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let max_age = if fresh {
            SCRIPT_CHECK_MIN
        } else {
            SCRIPT_CHECK_TTL
        };
        if let Some((at, c)) = slot.as_ref() {
            if at.elapsed() < max_age {
                return Ok(Some(c.clone()));
            }
        }
        let mut c = self.parts.bootctl.script_check()?;
        c.checked_at = Some(now_unix());
        *slot = Some((Instant::now(), c.clone()));
        Ok(Some(c))
    }
}

// ---------------------------------------------------------------------------------------------
// The gate
// ---------------------------------------------------------------------------------------------

/// What a request needs: a read needs any token, anything else the action token.
fn needs(method: &Method) -> TokenRole {
    if method == Method::GET || method == Method::HEAD {
        TokenRole::Inventory
    } else {
        TokenRole::Action
    }
}

async fn gate(State(app): State<ApplianceApp>, req: Request, next: Next) -> Response {
    // The one public route. It says nothing the TLS handshake and the port do not.
    if req.uri().path() == "/v1/health" && needs(req.method()) == TokenRole::Inventory {
        return next.run(req).await;
    }
    let Some(ip) = req.extensions().get::<Peer>().map(|p| p.0.ip()) else {
        return ApiErr::internal("no peer address").into_response();
    };
    let header = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok());
    match app.parts.auth.check(ip, header) {
        RoleVerdict::Allowed(role) => {
            app.caches.last_contact.store(now_unix(), Ordering::Relaxed);
            if needs(req.method()) == TokenRole::Action && role != TokenRole::Action {
                tracing::warn!(%ip, method = %req.method(), path = %req.uri().path(), "refused: the inventory token cannot write");
                return ApiErr::forbidden(
                    "the inventory token may only read; this needs the action token",
                )
                .into_response();
            }
            next.run(req).await
        }
        RoleVerdict::Denied => {
            tracing::warn!(%ip, path = %req.uri().path(), "refused: bad or missing token");
            ApiErr::unauthorized().into_response()
        }
        RoleVerdict::Throttled => ApiErr::throttled().into_response(),
    }
}

// ---------------------------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------------------------

/// Runs a read off the async threads: it reads files and may wait on a host tool.
async fn read(
    app: ApplianceApp,
    f: impl FnOnce(&ApplianceApp) -> Result<Value, ApiErr> + Send + 'static,
) -> Response {
    match tokio::task::spawn_blocking(move || f(&app)).await {
        Ok(Ok(v)) => data(v),
        Ok(Err(e)) => e.into_response(),
        Err(e) => ApiErr::internal(e.to_string()).into_response(),
    }
}

fn node_ok(app: &ApplianceApp, node: &str) -> Result<(), ApiErr> {
    if node == app.parts.node {
        Ok(())
    } else {
        Err(ApiErr::not_found("no such node"))
    }
}

fn vmid_of(s: &str) -> Result<u32, ApiErr> {
    canonical_vmid(s).ok_or_else(|| ApiErr::bad_request("vmid: a number from 100 to 999999999"))
}

async fn health() -> Json<Value> {
    Json(json!({
        "ok": true,
        "version": concord_core::VERSION,
        "role": "appliance",
        "api": API_VERSION,
    }))
}

async fn version(State(app): State<ApplianceApp>) -> Response {
    read(app, |_| Ok(node::version())).await
}

async fn nodes(State(app): State<ApplianceApp>) -> Response {
    read(app, |a| {
        let p = a.parts();
        Ok(node::nodes(&p.node, &p.sys, &p.fingerprint))
    })
    .await
}

async fn node_status(State(app): State<ApplianceApp>, Path(n): Path<String>) -> Response {
    read(app, move |a| {
        node_ok(a, &n)?;
        let p = a.parts();
        Ok(node::status(&p.sys, &p.profile, &a.caches.cpu, &p.rootfs))
    })
    .await
}

/// The status of every guest, or of one. `only` not being defined on the board is 404.
fn lxc_status(a: &ApplianceApp, only: Option<u32>) -> Result<Vec<Value>, ApiErr> {
    let p = a.parts();
    let configs = match only {
        None => p.guests.configs().map_err(ApiErr::internal)?,
        Some(v) => vec![(
            v,
            p.guests
                .config(v)
                .map_err(ApiErr::internal)?
                .ok_or_else(|| ApiErr::not_found(format!("no guest {v}")))?,
        )],
    };
    let running = a.running().map_err(ApiErr::internal)?;
    // Disk figures are a nicety on top of the status; a pool that does not answer costs only them.
    let zfs = if configs.is_empty() {
        None
    } else {
        a.zfs_snapshot().ok()
    };
    let host_cpus = parse_cpuinfo(&p.sys.proc("cpuinfo").unwrap_or_default()).threads;
    if only.is_none() {
        a.caches
            .rates
            .retain(|v| configs.iter().any(|(have, _)| *have == v));
    }
    let now = Instant::now();
    Ok(configs
        .iter()
        .map(|(vmid, conf)| {
            let state = running.get(vmid).copied();
            let stats = match state {
                Some(pid) => p.guests.stats(*vmid, pid),
                None => GuestStats::default(),
            };
            status_json(
                &StatusInput {
                    vmid: *vmid,
                    conf,
                    running: state,
                    stats: &stats,
                    host_cpus,
                    zfs: zfs.as_ref(),
                },
                &a.caches.rates,
                now,
            )
        })
        .collect())
}

async fn lxc_list(State(app): State<ApplianceApp>, Path(n): Path<String>) -> Response {
    read(app, move |a| {
        node_ok(a, &n)?;
        Ok(Value::Array(lxc_status(a, None)?))
    })
    .await
}

async fn qemu_list(State(app): State<ApplianceApp>, Path(n): Path<String>) -> Response {
    // Empty, not an error: the poller needs both lists, and v1 runs no VMs.
    read(app, move |a| node_ok(a, &n).map(|()| json!([]))).await
}

async fn lxc_current(
    State(app): State<ApplianceApp>,
    Path((n, vmid)): Path<(String, String)>,
) -> Response {
    read(app, move |a| {
        node_ok(a, &n)?;
        let mut one = lxc_status(a, Some(vmid_of(&vmid)?))?;
        one.pop().ok_or_else(|| ApiErr::internal("no status"))
    })
    .await
}

async fn lxc_config(
    State(app): State<ApplianceApp>,
    Path((n, vmid)): Path<(String, String)>,
) -> Response {
    read(app, move |a| {
        node_ok(a, &n)?;
        let v = vmid_of(&vmid)?;
        let text = a
            .parts()
            .guests
            .config(v)
            .map_err(ApiErr::internal)?
            .ok_or_else(|| ApiErr::not_found(format!("no guest {v}")))?;
        Ok(config_json(&text))
    })
    .await
}

async fn storage(State(app): State<ApplianceApp>, Path(n): Path<String>) -> Response {
    read(app, move |a| {
        node_ok(a, &n)?;
        let z = a
            .zfs_snapshot()
            .map_err(|e| ApiErr::internal(e.to_string()))?;
        Ok(node::storage(&z))
    })
    .await
}

async fn network(State(app): State<ApplianceApp>, Path(n): Path<String>) -> Response {
    read(app, move |a| {
        node_ok(a, &n)?;
        Ok(node::network(&a.parts().profile, &a.parts().sys))
    })
    .await
}

/// Task status and log. This version starts no task, so no UPID names one.
async fn no_task(
    State(app): State<ApplianceApp>,
    Path((n, _upid)): Path<(String, String)>,
) -> Response {
    read(app, move |a| {
        node_ok(a, &n)?;
        Err(ApiErr::not_found("no such task"))
    })
    .await
}

async fn replication(State(app): State<ApplianceApp>) -> Response {
    read(app, |_| Ok(json!([]))).await
}

async fn host_report(State(app): State<ApplianceApp>) -> Response {
    read(app, |a| {
        serde_json::to_value(a.parts().facts.report()).map_err(|e| ApiErr::internal(e.to_string()))
    })
    .await
}

async fn appliance(State(app): State<ApplianceApp>) -> Response {
    read(app, |a| {
        let view = card::build(a).map_err(ApiErr::internal)?;
        serde_json::to_value(view).map_err(|e| ApiErr::internal(e.to_string()))
    })
    .await
}

#[derive(Deserialize)]
struct FreshQuery {
    fresh: Option<String>,
}

async fn script_check(State(app): State<ApplianceApp>, Query(q): Query<FreshQuery>) -> Response {
    read(app, move |a| {
        let fresh = match q.fresh.as_deref() {
            None | Some("0") => false,
            Some("1") => true,
            Some(_) => return Err(ApiErr::bad_request("fresh: 0 or 1")),
        };
        let c = a
            .script_check(fresh)
            .map_err(ApiErr::internal)?
            .ok_or_else(|| {
                ApiErr::conflict(
                    "the boot is not confirmed yet; the script check is not reliable until it is",
                )
            })?;
        serde_json::to_value(c).map_err(|e| ApiErr::internal(e.to_string()))
    })
    .await
}

async fn importable(State(app): State<ApplianceApp>) -> Response {
    read(app, |a| match a.parts().zfs.importable() {
        Ok(v) => serde_json::to_value(v).map_err(|e| ApiErr::internal(e.to_string())),
        Err(ZfsError::NotSupported(why)) => Err(ApiErr::not_supported(why)),
        Err(ZfsError::Failed(why)) => Err(ApiErr::internal(why)),
    })
    .await
}

/// Why a path that is not served is not served.
fn unserved(method: &Method, path: &str) -> String {
    if needs(method) == TokenRole::Action {
        return "this agent version serves the appliance API's read side only; no action route exists yet".into();
    }
    if path == "/v1/access/permissions" {
        return "appliance tokens are role-based, not ACL-based".into();
    }
    if path.starts_with("/v1/binds/") || path.starts_with("/v1/paths/") {
        return "bind snapshots are served by the agent's pve role, not by the appliance role"
            .into();
    }
    "the appliance does not serve this path".into()
}

async fn not_served(req: Request) -> Response {
    ApiErr::not_supported(unserved(req.method(), req.uri().path())).into_response()
}

pub fn router(app: ApplianceApp) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/version", get(version))
        .route("/v1/nodes", get(nodes))
        .route("/v1/nodes/{node}/status", get(node_status))
        .route("/v1/nodes/{node}/lxc", get(lxc_list))
        .route("/v1/nodes/{node}/qemu", get(qemu_list))
        .route(
            "/v1/nodes/{node}/lxc/{vmid}/status/current",
            get(lxc_current),
        )
        .route("/v1/nodes/{node}/lxc/{vmid}/config", get(lxc_config))
        .route("/v1/nodes/{node}/storage", get(storage))
        .route("/v1/nodes/{node}/network", get(network))
        .route("/v1/nodes/{node}/tasks/{upid}/status", get(no_task))
        .route("/v1/nodes/{node}/tasks/{upid}/log", get(no_task))
        .route("/v1/cluster/replication", get(replication))
        .route("/v1/host/report", get(host_report))
        .route("/v1/appliance", get(appliance))
        .route("/v1/appliance/script-check", get(script_check))
        .route("/v1/appliance/pools/importable", get(importable))
        .fallback(not_served)
        .method_not_allowed_fallback(not_served)
        // `layer`, not `route_layer`: the gate must also stand in front of the fallback, so an
        // unauthenticated caller learns nothing from probing paths.
        .layer(middleware::from_fn_with_state(app.clone(), gate))
        .with_state(app)
}
