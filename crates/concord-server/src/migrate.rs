//! `GET /api/v1/guests/{host}/{vmid}/migrate/preflight?target=H`: whether a
//! guest could be moved to another host, how, and what stops it (CON-11).
//!
//! Read-only, so admins and read-only users may both run it. Nothing is kept:
//! the answer is built from live reads each time, because a stored one would
//! be stale by the time anyone acted on it.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use concord_config::{migrate_env_var, Config, ConfigError, Secrets};
use concord_core::agent::{HostFacts, PathCheck};
use concord_core::HostKind;
use concord_inventory::{EstateSnapshot, Guest, InventoryHandle};
use concord_migrate::{AgentFault, Endpoint, HostAgent, Remote, Request};
use concord_oci::update::HttpAgent;
use concord_placement::{ArchFit, Occupancy, Rule, Source};
use concord_pve::{ApiToken, HttpPveClient, PveApi};
use concord_store::Store;
use serde::Deserialize;

use crate::agents::AgentDirectory;
use crate::{error, not_supported, placement};

/// Per PVE read. Longer than the inventory's: a permission or content listing
/// can wait on the host's own storage.
const PVE_TIMEOUT: Duration = Duration::from_secs(15);
const AGENT_TIMEOUT: Duration = Duration::from_secs(10);

/// What a preflight needs of one host; the node name comes from the inventory
/// at request time.
pub struct MigHost {
    pub name: String,
    /// The inventory's read-only token.
    pub api: Arc<dyn PveApi>,
    /// The migration token, or why there is none.
    pub migrate: Result<Arc<dyn PveApi>, String>,
    /// An agent fixed in advance (tests); `None` asks `agents` at each request.
    pub agent: Option<Arc<dyn HostAgent>>,
    /// Where the host's agent is, configured or enrolled, looked up per request so
    /// an enrolment made while the server runs is used.
    pub agents: Option<Arc<AgentDirectory>>,
    pub api_ip: Option<IpAddr>,
    /// The host as the target of a move: its migration token, API port and
    /// certificate, which the source's PVE is given; or why there is none.
    pub remote: Result<Arc<Remote>, String>,
}

/// The agent as a preflight asks it: only the two read-only routes.
struct HttpHostAgent(Arc<HttpAgent>);

#[async_trait]
impl HostAgent for HttpHostAgent {
    async fn host_report(&self) -> Result<HostFacts, String> {
        self.0.host_report().await.map_err(|e| e.to_string())
    }

    async fn path_check(&self, vmid: u32, index: u16) -> Result<PathCheck, AgentFault> {
        self.0
            .path_check(vmid, index)
            .await
            .map_err(|e| match e.status {
                Some(422) => AgentFault::NotUsable(e.message),
                Some(404) => AgentFault::Unknown(e.message),
                _ => AgentFault::Failed(e.message),
            })
    }
}

/// Every configured host's clients. A host with no migration token (or no
/// secret for it) still takes part: its privilege check fails with the reason.
pub fn hosts(
    config: &Config,
    secrets: &Secrets,
    agents: &Arc<AgentDirectory>,
) -> Result<Vec<MigHost>, ConfigError> {
    let mut out = Vec::new();
    for h in &config.hosts {
        // An appliance is neither source nor target of a migration, so it has no clients here.
        if h.kind == HostKind::Appliance {
            continue;
        }
        let client_err = |source| ConfigError::Client {
            host: h.name.clone(),
            source,
        };
        let client = |token_id: &str, secret: &concord_pve::Secret| {
            let (user, id) = ApiToken::parse_full_id(token_id).map_err(client_err)?;
            let token = ApiToken::new(user, id, secret.clone());
            HttpPveClient::new(h.api_url.clone(), token, h.fingerprint, PVE_TIMEOUT)
                .map(|c| Arc::new(c) as Arc<dyn PveApi>)
                .map_err(client_err)
        };
        let read = secrets
            .get(&h.name)
            .ok_or_else(|| ConfigError::MissingSecret {
                host: h.name.clone(),
                env: concord_config::token_env_var(&h.name),
            })?;
        let token_id = h.token_id.as_deref().ok_or_else(|| {
            client_err(concord_pve::PveError::InvalidRequest("no token_id".into()))
        })?;
        let api = client(token_id, read)?;
        let (migrate, remote) = match (&h.migrate, secrets.migrate(&h.name)) {
            (Some(m), Some(s)) => {
                let (user, id) = ApiToken::parse_full_id(&m.token_id).map_err(client_err)?;
                let remote = Remote {
                    token: ApiToken::new(user, id, s.clone()),
                    fingerprint: h.fingerprint,
                    // The port the server itself reaches the host's API on.
                    port: h.api_url.port_or_known_default().unwrap_or(8006),
                };
                (Ok(client(&m.token_id, s)?), Ok(Arc::new(remote)))
            }
            (Some(_), None) => {
                let why = format!(
                    "no migration token secret for host {0}: add \"{0}/migrate\" to the secrets file or set {1}",
                    h.name,
                    migrate_env_var(&h.name)
                );
                (Err(why.clone()), Err(why))
            }
            (None, _) => {
                let why = format!(
                    "no migration token is configured for host {}: add a [hosts.migrate] section (docs/DEPLOY.md)",
                    h.name
                );
                (Err(why.clone()), Err(why))
            }
        };
        let api_ip = match h.api_url.host() {
            Some(url::Host::Ipv4(a)) => Some(IpAddr::V4(a)),
            Some(url::Host::Ipv6(a)) => Some(IpAddr::V6(a)),
            _ => None,
        };
        out.push(MigHost {
            name: h.name.clone(),
            api,
            migrate,
            agent: None,
            agents: Some(agents.clone()),
            api_ip,
            remote,
        });
    }
    Ok(out)
}

#[derive(Clone)]
pub struct MigrateState {
    pub store: Arc<Store>,
    pub inventory: InventoryHandle,
    pub hosts: Arc<Vec<MigHost>>,
}

pub fn routes(state: MigrateState) -> Router {
    Router::new()
        .route(
            "/api/v1/guests/{host}/{vmid}/migrate/preflight",
            get(preflight),
        )
        .with_state(state)
}

#[derive(Deserialize)]
struct TargetQuery {
    target: Option<String>,
}

pub(crate) fn endpoint(
    snap: &EstateSnapshot,
    hosts: &[MigHost],
    name: &str,
) -> Result<Endpoint, Box<Response>> {
    let h = snap.hosts.iter().find(|h| h.name == name).ok_or_else(|| {
        Box::new(error(
            StatusCode::NOT_FOUND,
            format!("no such host: {name}"),
        ))
    })?;
    // Before anything else about the host: it has no migration clients (`hosts`), and the
    // reason is the answer, not "no such host".
    if h.kind == HostKind::Appliance {
        return Err(Box::new(not_supported(format!(
            "{name} is an appliance: migration is not supported on it"
        ))));
    }
    let node = h.node.clone().ok_or_else(|| {
        Box::new(error(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("host {name} has not answered yet, so its node name is not known"),
        ))
    })?;
    let m = hosts.iter().find(|m| m.name == name).ok_or_else(|| {
        Box::new(error(
            StatusCode::NOT_FOUND,
            format!("no such host: {name}"),
        ))
    })?;
    // The agent is the one OCI updates use, configured or enrolled; a host without
    // one is checked without it.
    let agent = m.agent.clone().or_else(|| {
        let a = m.agents.as_ref()?.agent(name, AGENT_TIMEOUT).ok()?;
        Some(Arc::new(HttpHostAgent(a)) as Arc<dyn HostAgent>)
    });
    Ok(Endpoint {
        host: name.to_string(),
        node,
        api: m.api.clone(),
        migrate: m.migrate.clone(),
        agent,
        api_ip: m.api_ip,
    })
}

/// Everything a preflight, or a move, is asked about, read from the
/// inventory and the store at one moment and owned, so a move can outlive
/// the request that started it.
pub struct Prepared {
    pub source: Endpoint,
    pub target: Endpoint,
    pub guest: Guest,
    user_rules: Vec<Rule>,
    occupancy: Occupancy,
    guest_arch: Option<String>,
    host_arch: Option<String>,
    appliance: bool,
}

impl Prepared {
    pub fn request(&self) -> Request<'_> {
        Request {
            source: &self.source,
            target: &self.target,
            guest: &self.guest,
            user_rules: &self.user_rules,
            occupancy: &self.occupancy,
            // The unreliable-host flag does not exist yet (design section 3);
            // this is where its reason for the target goes.
            target_flag: None,
            arch: ArchFit {
                guest: self.guest_arch.as_deref(),
                host: self.host_arch.as_deref(),
                appliance: self.appliance,
            },
        }
    }
}

/// Finds the guest and both hosts, with the guest's own placement rules.
pub fn prepare(
    s: &MigrateState,
    host: &str,
    vmid: u32,
    target: &str,
) -> Result<Prepared, Box<Response>> {
    let fail = |r: Response| Box::new(r);
    let Some(snap) = s.inventory.current() else {
        return Err(fail(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "inventory has not completed its first cycle",
        )));
    };
    let Some(guest) = snap
        .hosts
        .iter()
        .find(|h| h.name == host)
        .and_then(|h| h.guests.iter().find(|g| g.vmid == vmid))
    else {
        return Err(fail(error(StatusCode::NOT_FOUND, "no such guest")));
    };
    let (source, target) = match (
        endpoint(&snap, &s.hosts, host),
        endpoint(&snap, &s.hosts, target),
    ) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(r), _) | (_, Err(r)) => return Err(r),
    };
    let unreadable = |e: &dyn std::fmt::Display, what: &str| {
        tracing::error!(error = %e, "migrate preflight: {what} unreadable");
        fail(error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the placement rules could not be read",
        ))
    };
    let rules = match s.store.placement_rules_versioned(host, vmid) {
        Ok((r, _)) => r,
        Err(e) => return Err(unreadable(&e, "placement rules")),
    };
    let user_rules: Vec<Rule> = rules
        .into_iter()
        .filter(|r| r.source == Source::User)
        .collect();
    let groups: Vec<String> = user_rules.iter().filter_map(|r| r.group.clone()).collect();
    let occupancy = match placement::occupancy(&s.store, (host, vmid), &groups) {
        Ok(o) => o,
        Err(e) => return Err(unreadable(&e, "anti-affinity members")),
    };
    // Both hosts are in the snapshot: `endpoint` found them there.
    let (from, to) = (
        snap.hosts.iter().find(|h| h.name == host),
        snap.hosts.iter().find(|h| h.name == target.host),
    );
    Ok(Prepared {
        guest_arch: from.and_then(|h| h.guest_arch(guest)).map(str::to_string),
        host_arch: to.and_then(|h| h.arch.clone()),
        appliance: to.is_some_and(|h| h.kind == HostKind::Appliance),
        guest: guest.clone(),
        source,
        target,
        user_rules,
        occupancy,
    })
}

async fn preflight(
    State(s): State<MigrateState>,
    Path((host, vmid)): Path<(String, String)>,
    Query(q): Query<TargetQuery>,
) -> Response {
    let Some(vmid) = vmid.parse::<u32>().ok().filter(|v| *v > 0) else {
        return error(StatusCode::BAD_REQUEST, "the VMID must be a number");
    };
    let Some(target) = q.target.filter(|t| !t.is_empty()) else {
        return error(
            StatusCode::BAD_REQUEST,
            "name the target host: ?target=HOST",
        );
    };
    let p = match prepare(&s, &host, vmid, &target) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let report = concord_migrate::preflight(&p.request()).await;
    Json(report).into_response()
}
