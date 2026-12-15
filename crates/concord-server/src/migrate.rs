//! `GET /api/v1/guests/{host}/{vmid}/migrate/preflight?target=H`: whether a
//! guest could be moved to another host, how, and what stops it (CON-11).
//!
//! Read-only, so admins and read-only users may both run it. Nothing is kept:
//! the answer is built from live reads each time, because a stored one would
//! be stale by the time anyone acted on it.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use concord_config::{migrate_env_var, Config, ConfigError, Secrets};
use concord_core::agent::{
    HostFacts, MountLine, MountVerdict, MoveExpect, MoveRecord, PathCheck, RestoreSource,
    RetireSource,
};
use concord_core::HostKind;
use concord_inventory::{EstateSnapshot, Guest, InventoryHandle};
use concord_migrate::{AgentFault, Endpoint, HostAgent, Remote, Request};
use concord_oci::update::{AgentCallError, HttpAgent};
use concord_placement::{ArchFit, Occupancy, Rule, Source};
use concord_pve::{ApiToken, Fingerprint, HttpPveClient, PveApi, Secret};
use concord_store::Store;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::agents::AgentDirectory;
use crate::{error, not_supported, placement};

/// Per PVE read. Longer than the inventory's: a permission or content listing
/// can wait on the host's own storage.
const PVE_TIMEOUT: Duration = Duration::from_secs(15);
const AGENT_TIMEOUT: Duration = Duration::from_secs(10);
/// Per step of a move: the agent gives each of its own tools ten minutes.
const AGENT_STEP_TIMEOUT: Duration = Duration::from_secs(660);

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
    /// For a host whose file entry has no `[hosts.migrate]`: where the
    /// migration token it enrolled with (`deploy.sh --enroll --server`) is
    /// looked up, at each request, so an enrolment made or removed while the
    /// server runs is seen. `None` when the file names a token (the file
    /// wins) and in tests.
    pub enrolled: Option<Arc<EnrolledMigrate>>,
}

impl MigHost {
    /// The migration token's client now: the file's, or else the one the
    /// host enrolled with; or why there is none.
    pub fn migrate_now(&self) -> Result<Arc<dyn PveApi>, String> {
        match (&self.migrate, &self.enrolled) {
            (Err(_), Some(e)) => e.now().map(|(api, _)| api),
            (m, _) => m.clone(),
        }
    }

    /// The host as the target of a move now, by the same rule.
    pub fn remote_now(&self) -> Result<Arc<Remote>, String> {
        match (&self.remote, &self.enrolled) {
            (Err(_), Some(e)) => e.now().map(|(_, remote)| remote),
            (r, _) => r.clone(),
        }
    }
}

type MigrateClients = (Arc<dyn PveApi>, Arc<Remote>);

/// The migration token of an enrolled host, read from the store when asked.
pub struct EnrolledMigrate {
    host: String,
    store: Arc<Store>,
    api_url: url::Url,
    fingerprint: Fingerprint,
    /// The clients built for the token in force, kept while the store holds
    /// that token id with that secret.
    built: Mutex<Option<(String, Zeroizing<String>, MigrateClients)>>,
}

impl EnrolledMigrate {
    pub fn new(host: &str, store: Arc<Store>, api_url: url::Url, fingerprint: Fingerprint) -> Self {
        Self {
            host: host.to_string(),
            store,
            api_url,
            fingerprint,
            built: Mutex::new(None),
        }
    }

    fn now(&self) -> Result<MigrateClients, String> {
        let none = || {
            format!(
                "no migration token for host {0}: rerun deploy.sh --enroll --server on it, or add a [hosts.migrate] section (docs/DEPLOY.md)",
                self.host
            )
        };
        let t = self
            .store
            .migrate_token(&self.host)
            .map_err(|e| format!("cannot read host {}'s migration token: {e}", self.host))?
            .ok_or_else(none)?;
        let mut built = self.built.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((id, secret, clients)) = built.as_ref() {
            if *id == t.token_id && *secret == t.secret {
                return Ok(clients.clone());
            }
        }
        let bad = |e: concord_pve::PveError| {
            format!("host {}'s enrolled migration token: {e}", self.host)
        };
        let token = || -> Result<ApiToken, String> {
            let (user, id) = ApiToken::parse_full_id(&t.token_id).map_err(bad)?;
            Ok(ApiToken::new(user, id, Secret::new(t.secret.to_string())))
        };
        let api = HttpPveClient::new(
            self.api_url.clone(),
            token()?,
            self.fingerprint,
            PVE_TIMEOUT,
        )
        .map_err(bad)?;
        let remote = Remote {
            token: token()?,
            fingerprint: self.fingerprint,
            port: self.api_url.port_or_known_default().unwrap_or(8006),
        };
        let clients: MigrateClients = (Arc::new(api), Arc::new(remote));
        *built = Some((t.token_id.clone(), t.secret.clone(), clients.clone()));
        Ok(clients)
    }
}

/// The agent as a preflight and a move ask it.
struct HttpHostAgent {
    /// For the reads: a preflight does not wait long for an agent.
    quick: Arc<HttpAgent>,
    /// For a move's steps, which wait on a guest's stop, start or destroy.
    slow: Arc<HttpAgent>,
}

fn fault(e: AgentCallError) -> AgentFault {
    match e.status {
        Some(422) => AgentFault::NotUsable(e.message),
        Some(404) => AgentFault::Unknown(e.message),
        Some(409) => AgentFault::Conflict(e.message),
        _ => AgentFault::Failed(e.message),
    }
}

impl HttpHostAgent {
    async fn step<B: serde::Serialize>(
        &self,
        id: &str,
        step: &str,
        body: Option<&B>,
    ) -> Result<String, AgentFault> {
        let body = match body {
            Some(b) => Some(serde_json::to_vec(b).map_err(|e| AgentFault::Failed(e.to_string()))?),
            None => None,
        };
        self.slow
            .move_step(id, step, body)
            .await
            .map(|d| d.done)
            .map_err(fault)
    }
}

/// A host's agent as a move uses it, for a caller that holds the agent's
/// address itself (the live suite); the server looks its own up per request.
pub fn host_agent(
    url: &str,
    fingerprint: concord_pve::Fingerprint,
    token: &str,
) -> Result<Arc<dyn HostAgent>, String> {
    let one = |timeout| {
        HttpAgent::new(url, fingerprint, token.to_string(), timeout)
            .map(Arc::new)
            .map_err(|e| e.to_string())
    };
    Ok(Arc::new(HttpHostAgent {
        quick: one(AGENT_TIMEOUT)?,
        slow: one(AGENT_STEP_TIMEOUT)?,
    }))
}

#[async_trait]
impl HostAgent for HttpHostAgent {
    async fn host_report(&self) -> Result<HostFacts, String> {
        self.quick.host_report().await.map_err(|e| e.to_string())
    }

    async fn path_check(&self, vmid: u32, index: u16) -> Result<PathCheck, AgentFault> {
        self.quick.path_check(vmid, index).await.map_err(fault)
    }

    async fn mounts_check(&self, mounts: &[MountLine]) -> Result<Vec<MountVerdict>, AgentFault> {
        self.quick.mounts_check(mounts).await.map_err(fault)
    }

    async fn announce(&self, id: &str, e: &MoveExpect) -> Result<MoveRecord, AgentFault> {
        self.quick.move_announce(id, e).await.map_err(fault)
    }

    async fn detach(&self, id: &str) -> Result<String, AgentFault> {
        self.step::<()>(id, "detach", None).await
    }

    async fn attach(&self, id: &str) -> Result<String, AgentFault> {
        self.step::<()>(id, "attach", None).await
    }

    async fn release(&self, id: &str) -> Result<String, AgentFault> {
        self.slow
            .move_release(id)
            .await
            .map(|r| r.proof)
            .map_err(fault)
    }

    async fn restore(&self, id: &str, start: bool, proof: &str) -> Result<String, AgentFault> {
        let body = RestoreSource {
            start,
            proof: proof.to_string(),
        };
        self.step(id, "restore", Some(&body)).await
    }

    async fn retire(&self, id: &str, digest: &str) -> Result<String, AgentFault> {
        let body = RetireSource {
            digest: digest.to_string(),
        };
        self.step(id, "retire", Some(&body)).await
    }

    async fn remove_arrival(&self, id: &str) -> Result<String, AgentFault> {
        self.step::<()>(id, "remove-arrival", None).await
    }

    async fn forget(&self, id: &str) -> Result<(), AgentFault> {
        self.quick.move_forget(id).await.map_err(fault)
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
        // Only without `[hosts.migrate]`: a file that names a token and lacks
        // its secret is a mistake to report, not one to paper over.
        let enrolled = h.migrate.is_none().then(|| {
            Arc::new(EnrolledMigrate::new(
                &h.name,
                agents.store().clone(),
                h.api_url.clone(),
                h.fingerprint,
            ))
        });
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
            enrolled,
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
        let agents = m.agents.as_ref()?;
        let quick = agents.agent(name, AGENT_TIMEOUT).ok()?;
        let slow = agents.agent(name, AGENT_STEP_TIMEOUT).ok()?;
        Some(Arc::new(HttpHostAgent { quick, slow }) as Arc<dyn HostAgent>)
    });
    Ok(Endpoint {
        host: name.to_string(),
        node,
        api: m.api.clone(),
        migrate: m.migrate_now(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use concord_pve::MockPve;
    use concord_store::{Enrolment, MigrateToken};

    const FP: &str = "10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F";

    fn enrolment(host: &str) -> Enrolment {
        Enrolment {
            host: host.into(),
            node: "node1".into(),
            token_id: "user2@pve!token-2".into(),
            update_secret: "u".to_string().into(),
            pool: "pool1".into(),
            scratch_vmid_first: 9180,
            scratch_vmid_last: 9183,
            template_storage: "local".into(),
            backup_storage: "local".into(),
            platform: "linux/amd64".into(),
            agent_url: "https://192.0.2.11:8017".into(),
            agent_fingerprint: FP.into(),
            agent_token: "t".to_string().into(),
            key_sha256: "00".repeat(32),
            enrolled_at: 1,
            enrolled_by: "admin".into(),
        }
    }

    /// Shaped as PVE makes them; in pieces, so no scanner takes it for a real one.
    fn secret(n: u8) -> String {
        format!("{n}d1e2f30{}{}", "-4a5b-6c7d-8e9f-", "a0b1c2d3e4f5")
    }

    fn token(n: u8, at: u64) -> MigrateToken {
        MigrateToken {
            host: "h1".into(),
            token_id: format!("user3{}pve!token-{n}", '@'),
            secret: secret(n).into(),
            storages: vec!["local".into()],
            enrolled_at: at,
        }
    }

    fn host(store: &Arc<Store>, file: bool) -> MigHost {
        let api: Arc<dyn PveApi> = Arc::new(MockPve::new());
        let fingerprint: Fingerprint = FP.parse().expect("fingerprint");
        let none = || Err::<Arc<Remote>, String>("no migration token is configured".into());
        let filed = Arc::new(Remote {
            token: ApiToken::new("user1@pve", "token-0", Secret::new(secret(0))),
            fingerprint,
            port: 8006,
        });
        MigHost {
            name: "h1".into(),
            api: api.clone(),
            migrate: if file {
                Ok(api.clone())
            } else {
                Err("no migration token is configured".into())
            },
            agent: None,
            agents: None,
            api_ip: None,
            remote: if file { Ok(filed) } else { none() },
            enrolled: Some(Arc::new(EnrolledMigrate::new(
                "h1",
                store.clone(),
                "https://192.0.2.11:8443".parse().expect("url"),
                fingerprint,
            ))),
        }
    }

    /// The token a `Remote` would hand the source's PVE, as `ID=SECRET`.
    fn sent(r: &Remote) -> String {
        let p = r
            .token
            .target_endpoint("192.0.2.11", r.port, &r.fingerprint)
            .expect("endpoint")
            .param();
        let (_, t) = p.split_once("apitoken=").expect("apitoken");
        let (_, t) = t.split_once('=').expect("scheme");
        format!("{t} port {}", r.port)
    }

    #[test]
    fn a_host_without_a_token_in_the_file_uses_the_one_it_enrolled_with_as_the_store_holds_it_now()
    {
        let store = Arc::new(Store::in_memory().expect("store"));
        let h = host(&store, false);
        // Not enrolled: the reason says how to get one.
        let why = h.remote_now().err().expect("no token");
        assert!(why.contains("deploy.sh --enroll --server"), "{why}");
        assert!(h.migrate_now().is_err());

        // Enrolled while the server runs: used at the next request, with the
        // port the server reaches the host's API on.
        store
            .put_enrolment_with_migrate(&enrolment("h1"), Some(&token(1, 10)))
            .expect("put");
        assert_eq!(
            sent(&h.remote_now().expect("remote")),
            format!("user3@pve!token-1={} port 8443", secret(1))
        );
        let first = h.migrate_now().expect("client");
        // The same enrolment again: the client built for it is kept.
        assert!(Arc::ptr_eq(&first, &h.migrate_now().expect("client")));

        // Another host's token is not this one's.
        let other = host(&store, false);
        let other = MigHost {
            enrolled: Some(Arc::new(EnrolledMigrate::new(
                "h2",
                store.clone(),
                "https://192.0.2.12:8006".parse().expect("url"),
                FP.parse().expect("fingerprint"),
            ))),
            ..other
        };
        assert!(other.remote_now().is_err());

        // Rotated on the host and enrolled again: the new token, at once.
        let mut same_name = token(1, 10);
        same_name.secret = secret(3).into();
        store
            .put_enrolment_with_migrate(&enrolment("h1"), Some(&same_name))
            .expect("put");
        assert_eq!(
            sent(&h.remote_now().expect("remote")),
            format!("user3@pve!token-1={} port 8443", secret(3)),
            "a token of the same name with another secret is another token"
        );
        store
            .put_enrolment_with_migrate(&enrolment("h1"), Some(&token(2, 20)))
            .expect("put");
        assert_eq!(
            sent(&h.remote_now().expect("remote")),
            format!("user3@pve!token-2={} port 8443", secret(2))
        );
        assert!(!Arc::ptr_eq(&first, &h.migrate_now().expect("client")));

        // Unenrolled: gone at once, and no client built earlier is handed out.
        assert!(store.remove_enrolment("h1").expect("remove"));
        assert!(h.remote_now().is_err());
        assert!(h.migrate_now().is_err());
    }

    /// `hosts()` over the example configuration: pve1 as the file has it,
    /// pve2 with a `[hosts.migrate]` section whose secret is missing.
    #[test]
    fn only_a_host_whose_file_entry_names_no_migration_token_falls_back_to_its_enrolment() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tmp");
        let secrets = dir.path().join("secrets.toml");
        let text = format!("pve1 = {:?}\npve2 = {:?}\n", secret(8), secret(9));
        std::fs::write(&secrets, text).expect("write");
        std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let example = include_str!("../../../concord.example.toml").replace(
            "secrets_file = \"concord-secrets.toml\"",
            &format!("secrets_file = {:?}", secrets.display().to_string()),
        );
        let config = Config::parse(&format!(
            "{example}\n[hosts.migrate]\ntoken_id = \"user3@pve!token-3\"\n"
        ))
        .expect("config");
        let secrets = Secrets::load(&config).expect("secrets");
        let store = Arc::new(Store::in_memory().expect("store"));
        let agents = Arc::new(AgentDirectory::new(&config, &secrets, store.clone()));
        for name in ["pve1", "pve2"] {
            let mut t = token(1, 10);
            t.host = name.into();
            store
                .put_enrolment_with_migrate(&enrolment(name), Some(&t))
                .expect("put");
        }
        let hosts = hosts(&config, &secrets, &agents).expect("hosts");
        let by = |n: &str| hosts.iter().find(|h| h.name == n).expect("host");
        assert_eq!(
            sent(&by("pve1").remote_now().expect("the enrolled token")),
            format!("user3@pve!token-1={} port 8006", secret(1))
        );
        assert!(by("pve1").migrate_now().is_ok());
        // The file names a token and has no secret for it: that is reported,
        // not papered over with the enrolled one.
        let why = by("pve2").remote_now().err().expect("no secret");
        assert!(why.contains("pve2/migrate"), "{why}");
        assert!(by("pve2").migrate_now().is_err());
    }

    #[test]
    fn the_files_migration_token_wins_over_an_enrolled_one() {
        let store = Arc::new(Store::in_memory().expect("store"));
        store
            .put_enrolment_with_migrate(&enrolment("h1"), Some(&token(1, 10)))
            .expect("put");
        let h = host(&store, true);
        assert_eq!(
            sent(&h.remote_now().expect("remote")),
            format!("user1@pve!token-0={} port 8006", secret(0))
        );
        assert!(Arc::ptr_eq(
            &h.migrate_now().expect("client"),
            h.migrate.as_ref().expect("file")
        ));
    }
}
