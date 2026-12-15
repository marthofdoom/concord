//! The agent's HTTPS API. Every route but health needs the bearer token.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use concord_core::agent::{
    ApiError, Health, HostFacts, MountsCheck, MoveExpect, RestoreSource, RetireSource,
    SnapshotRequest,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::auth::{Auth, Verdict};
use crate::hostfacts::HostFactsSource;
use crate::migration::Migrations;
use crate::store::{AgentError, Store};

#[derive(Clone)]
pub struct App {
    pub store: Arc<Store>,
    pub auth: Arc<Auth>,
    pub facts: Arc<HostFactsSource>,
    /// The migration calls; `None` leaves them unserved (501).
    pub moves: Option<Arc<Migrations>>,
}

/// The address a request came from, put on it by [`serve`].
#[derive(Clone, Copy)]
pub(crate) struct Peer(pub(crate) SocketAddr);

fn fail(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ApiError { error: msg.into() })).into_response()
}

impl IntoResponse for AgentError {
    fn into_response(self) -> Response {
        let status = match &self {
            AgentError::BadRequest(_) => StatusCode::BAD_REQUEST,
            AgentError::NotFound(_) => StatusCode::NOT_FOUND,
            AgentError::Conflict(_) => StatusCode::CONFLICT,
            AgentError::Refused(_) => StatusCode::UNPROCESSABLE_ENTITY,
            AgentError::NoSpace(_) => StatusCode::INSUFFICIENT_STORAGE,
            AgentError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        fail(status, self.to_string())
    }
}

async fn gate(State(app): State<App>, req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<Peer>().map(|p| p.0.ip());
    let header = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok());
    let Some(ip) = peer else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "no peer address");
    };
    match app.auth.check(ip, header) {
        Verdict::Allowed => next.run(req).await,
        Verdict::Denied => {
            tracing::warn!(%ip, path = %req.uri().path(), "refused: bad or missing token");
            fail(StatusCode::UNAUTHORIZED, "a valid bearer token is required")
        }
        Verdict::Throttled => fail(StatusCode::TOO_MANY_REQUESTS, "too many failed attempts"),
    }
}

/// Runs a store operation off the async threads: copies take as long as
/// the data does.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, AgentError> + Send + 'static,
) -> Result<T, AgentError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| AgentError::Internal(e.to_string()))?
}

#[derive(Deserialize)]
struct SizeQuery {
    /// Comma-separated mount indices to size.
    size: Option<String>,
}

async fn list(
    State(app): State<App>,
    Path(vmid): Path<u32>,
    Query(q): Query<SizeQuery>,
) -> Response {
    let size: Result<Vec<u16>, _> = q
        .size
        .as_deref()
        .unwrap_or("")
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::parse)
        .collect();
    let Ok(size) = size else {
        return AgentError::BadRequest("size takes mount indices".into()).into_response();
    };
    let s = app.store.clone();
    match blocking(move || s.list(vmid, &size)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn snapshot(
    State(app): State<App>,
    Path(vmid): Path<u32>,
    Json(req): Json<SnapshotRequest>,
) -> Response {
    tracing::info!(vmid, id = %req.id, mounts = ?req.mounts, "snapshot requested");
    let s = app.store.clone();
    match blocking(move || s.snapshot(vmid, &req)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            tracing::warn!(vmid, error = %e, "snapshot refused");
            e.into_response()
        }
    }
}

async fn restore(State(app): State<App>, Path((vmid, id)): Path<(u32, String)>) -> Response {
    tracing::info!(vmid, %id, "restore requested");
    let s = app.store.clone();
    match blocking(move || s.restore(vmid, &id)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            tracing::warn!(vmid, error = %e, "restore refused");
            e.into_response()
        }
    }
}

async fn remove(State(app): State<App>, Path((vmid, id)): Path<(u32, String)>) -> Response {
    let s = app.store.clone();
    match blocking(move || s.delete(vmid, &id)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => e.into_response(),
    }
}

/// `mpN` as PVE spells a mount point key: no sign, no leading zero, 0-255.
fn parse_mp(s: &str) -> Option<u16> {
    let n = s.strip_prefix("mp")?;
    if n.is_empty() || n.len() > 3 || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if n.len() > 1 && n.starts_with('0') {
        return None;
    }
    n.parse().ok().filter(|i| *i <= 255)
}

async fn host_report(State(app): State<App>) -> Response {
    let f = app.facts.clone();
    match tokio::task::spawn_blocking(move || f.report()).await {
        Ok(r) => Json::<HostFacts>(r).into_response(),
        Err(e) => AgentError::Internal(e.to_string()).into_response(),
    }
}

async fn path_check(State(app): State<App>, Path((vmid, mp)): Path<(u32, String)>) -> Response {
    let Some(index) = parse_mp(&mp) else {
        return AgentError::BadRequest("the mount is mp0 to mp255".into()).into_response();
    };
    let s = app.store.clone();
    match blocking(move || s.path_check(vmid, index)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn guest_config(State(app): State<App>, Path(vmid): Path<u32>) -> Response {
    let s = app.store.clone();
    match blocking(move || s.config_view(vmid)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Runs one migration call off the async threads: a destroy or a start
/// takes as long as the guest and its storage do.
async fn moved<T: serde::Serialize + Send + 'static>(
    app: &App,
    what: &'static str,
    id: &str,
    f: impl FnOnce(&Migrations) -> Result<T, AgentError> + Send + 'static,
) -> Response {
    let Some(m) = app.moves.clone() else {
        return fail(
            StatusCode::NOT_IMPLEMENTED,
            "this agent does not serve the migration calls",
        );
    };
    tracing::info!(id, what, "migration call");
    match blocking(move || f(&m)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            tracing::warn!(id, what, error = %e, "migration call refused");
            e.into_response()
        }
    }
}

async fn move_expect(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(req): Json<MoveExpect>,
) -> Response {
    let i = id.clone();
    moved(&app, "announce", &id, move |m| m.expect(&i, &req)).await
}

async fn move_forget(State(app): State<App>, Path(id): Path<String>) -> Response {
    let i = id.clone();
    moved(&app, "forget", &id, move |m| m.forget(&i)).await
}

async fn move_detach(State(app): State<App>, Path(id): Path<String>) -> Response {
    let i = id.clone();
    moved(&app, "detach", &id, move |m| m.detach(&i)).await
}

async fn move_attach(State(app): State<App>, Path(id): Path<String>) -> Response {
    let i = id.clone();
    moved(&app, "attach", &id, move |m| m.attach(&i)).await
}

async fn move_restore(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(req): Json<RestoreSource>,
) -> Response {
    let i = id.clone();
    moved(&app, "restore", &id, move |m| {
        m.restore(&i, req.start, &req.proof)
    })
    .await
}

async fn move_retire(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(req): Json<RetireSource>,
) -> Response {
    let i = id.clone();
    moved(&app, "retire", &id, move |m| m.retire(&i, &req.digest)).await
}

async fn move_release(State(app): State<App>, Path(id): Path<String>) -> Response {
    let i = id.clone();
    moved(&app, "release", &id, move |m| m.release(&i)).await
}

async fn move_remove_arrival(State(app): State<App>, Path(id): Path<String>) -> Response {
    let i = id.clone();
    moved(&app, "remove-arrival", &id, move |m| m.remove_arrival(&i)).await
}

async fn mounts_check(State(app): State<App>, Json(req): Json<MountsCheck>) -> Response {
    moved(&app, "mounts-check", "-", move |m| {
        m.check_mounts(&req.mounts)
    })
    .await
}

async fn health() -> Json<serde_json::Value> {
    let h = Health {
        ok: true,
        version: concord_core::VERSION.into(),
    };
    // `role` lets a caller tell which API is behind the port before it sends a token.
    Json(serde_json::json!({"ok": h.ok, "version": h.version, "role": "pve"}))
}

/// The appliance API on a PVE host: not mounted, and said so, instead of a bare 404.
async fn not_this_role() -> Response {
    fail(
        StatusCode::NOT_IMPLEMENTED,
        "this agent runs the pve role; the appliance API is served only with role = \"appliance\"",
    )
}

pub fn router(app: App) -> Router {
    let gated = Router::new()
        .route("/v1/binds/{vmid}", get(list))
        .route("/v1/binds/{vmid}/snapshot", post(snapshot))
        .route("/v1/binds/{vmid}/restore/{id}", post(restore))
        .route("/v1/binds/{vmid}/snapshot/{id}", delete(remove))
        .route("/v1/host/report", get(host_report))
        .route("/v1/paths/{vmid}/{mp}", get(path_check))
        .route("/v1/config/{vmid}", get(guest_config))
        .route("/v1/mounts/check", post(mounts_check))
        .route("/v1/migrations/{id}", put(move_expect).delete(move_forget))
        .route("/v1/migrations/{id}/detach", post(move_detach))
        .route("/v1/migrations/{id}/attach", post(move_attach))
        .route("/v1/migrations/{id}/restore", post(move_restore))
        .route("/v1/migrations/{id}/retire", post(move_retire))
        .route("/v1/migrations/{id}/release", post(move_release))
        .route(
            "/v1/migrations/{id}/remove-arrival",
            post(move_remove_arrival),
        )
        .route("/v1/appliance", axum::routing::any(not_this_role))
        .route("/v1/appliance/{*rest}", axum::routing::any(not_this_role))
        .route_layer(middleware::from_fn_with_state(app.clone(), gate));
    Router::new()
        .route("/v1/health", get(health))
        .merge(gated)
        .with_state(app)
}

/// Whether a connection from `peer` is let in; an empty list lets in any.
pub fn allowed(allow: &[std::net::IpAddr], peer: std::net::IpAddr) -> bool {
    allow.is_empty() || listed(allow, peer)
}

fn listed(allow: &[std::net::IpAddr], peer: std::net::IpAddr) -> bool {
    allow
        .iter()
        .any(|a| a.to_canonical() == peer.to_canonical())
}

/// Who may connect at all, before TLS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admit {
    /// The PVE role: the listed addresses, and anyone when the list is empty.
    AnyIfEmpty(Vec<std::net::IpAddr>),
    /// The appliance role: the listed addresses and the board itself, and nobody else. An
    /// empty list is not an open door.
    ListedOnly(Vec<std::net::IpAddr>),
}

impl Admit {
    /// `local` is the address the connection arrived on. A connection whose source is that same
    /// address was made on this machine: that is how the appliance's health gate reaches its
    /// own listener, and nothing off the board can complete a handshake from the board's own
    /// address.
    pub fn admits(&self, peer: std::net::IpAddr, local: std::net::IpAddr) -> bool {
        match self {
            Admit::AnyIfEmpty(allow) => allowed(allow, peer),
            Admit::ListedOnly(allow) => {
                listed(allow, peer) || peer.to_canonical() == local.to_canonical()
            }
        }
    }
}

/// Accepts TLS connections until the process is told to stop. A connection
/// from an address `allow` does not list is closed before the handshake.
pub async fn serve(
    listener: TcpListener,
    tls: TlsAcceptor,
    app: Router,
    admit: Admit,
) -> anyhow::Result<()> {
    // Callers are a handful of Concord instances; this only bounds a flood.
    let slots = Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        let (tcp, peer) = listener.accept().await?;
        // A connection whose own address cannot be read is not shown to be anyone's.
        let admitted = tcp
            .local_addr()
            .is_ok_and(|local| admit.admits(peer.ip(), local.ip()));
        if !admitted {
            tracing::info!(peer = %peer.ip(), "connection refused: not an allowed address");
            drop(tcp);
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let tls = tls.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(10), tls.accept(tcp)).await
            else {
                return;
            };
            let svc = app.map_request(move |mut r: Request<hyper::body::Incoming>| {
                r.extensions_mut().insert(Peer(peer));
                r.map(axum::body::Body::new)
            });
            let mut b = auto::Builder::new(TokioExecutor::new());
            b.http1()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10));
            let _ = b
                .http1_only()
                .serve_connection(TokioIo::new(stream), TowerToHyperService::new(svc))
                .await;
        });
    }
}

/// Marks a request as coming from `peer`, as [`serve`] does: for driving a router without a
/// listener.
pub fn set_peer(r: &mut Request, peer: SocketAddr) {
    r.extensions_mut().insert(Peer(peer));
}

#[cfg(test)]
pub fn test_peer(r: &mut Request, ip: &str) {
    r.extensions_mut()
        .insert(Peer(SocketAddr::new(ip.parse().unwrap(), 1)));
}

#[cfg(test)]
mod allow_tests {
    use super::allowed;

    #[test]
    fn only_listed_addresses_get_in_and_an_empty_list_lets_in_any() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let list = [ip("192.0.2.20"), ip("192.0.2.11")];
        assert!(allowed(&list, ip("192.0.2.20")));
        let mapped = std::net::Ipv4Addr::new(192, 0, 2, 11).to_ipv6_mapped();
        assert!(allowed(&list, std::net::IpAddr::V6(mapped)));
        assert!(!allowed(&list, ip("192.0.2.21")));
        assert!(!allowed(&list, ip("127.0.0.1")));
        assert!(allowed(&[], ip("198.51.100.1")));
    }

    #[test]
    fn the_appliance_admits_only_listed_addresses_and_itself() {
        use super::Admit;
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let here = ip("192.0.2.50");
        let pve = Admit::AnyIfEmpty(Vec::new());
        let closed = Admit::ListedOnly(Vec::new());
        let some = Admit::ListedOnly(vec![ip("192.0.2.20")]);
        // The same empty list: open for the PVE role, shut for the appliance.
        assert!(pve.admits(ip("198.51.100.1"), here));
        assert!(!closed.admits(ip("198.51.100.1"), here));
        assert!(!closed.admits(ip("192.0.2.20"), here));
        assert!(some.admits(ip("192.0.2.20"), here));
        assert!(!some.admits(ip("192.0.2.21"), here));
        // The board itself, on loopback or on its own address, with or without a list.
        for policy in [&closed, &some] {
            assert!(policy.admits(ip("127.0.0.1"), ip("127.0.0.1")));
            let v6 = std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
            assert!(policy.admits(v6, v6));
            assert!(policy.admits(here, here));
            let mapped =
                std::net::IpAddr::V6(std::net::Ipv4Addr::new(192, 0, 2, 50).to_ipv6_mapped());
            assert!(policy.admits(mapped, here));
            // Loopback as a source is not a pass by itself: it must match where it arrived.
            assert!(!policy.admits(ip("127.0.0.1"), here));
        }
        // The PVE role never took the local address into account.
        let listed = Admit::AnyIfEmpty(vec![ip("192.0.2.20")]);
        assert!(!listed.admits(here, here));
    }
}
