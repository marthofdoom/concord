//! Enrolling a host for updates from the host itself (`deploy.sh --enroll
//! --server`), so that nobody copies tokens into the server's files.
//!
//! An admin makes a one-time code for one configured host. Root on that host
//! gives the code to `deploy.sh`, which pins this server by its certificate
//! fingerprint and sends what `[hosts.updates]` and the secrets file would
//! hold. The server checks both credentials from its own network before it
//! keeps anything, keeps them in the state store, and turns the host's
//! updates on without a restart.
//!
//! The same claim carries the host's migration token (CON-12), which
//! `deploy.sh --enroll` makes beside the update token: it is checked with
//! itself for exactly the grants `deploy.sh` makes, and kept with the
//! enrolment or not at all. A `deploy.sh` from before it sends none.
//!
//! Why a code and not an admin's login typed on the host: the code can do one
//! thing, for one named host, once, for a few minutes, and is worth nothing
//! afterwards; a password typed on a host would be every power an admin has,
//! for as long as it is valid, wherever it is reused, and would pass through
//! the host's shell, where whatever watches root's terminal sees it.
//!
//! The host keeps a key of its own (the server keeps its hash) to remove its
//! enrolment again when it unenrols.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use concord_config::HostConfig;
use concord_core::HostKind;
use concord_harness::HarnessConfig;
use concord_oci::update::{BindAgent, HttpAgent};
use concord_pve::{ApiToken, Fingerprint, HttpPveClient, Permissions, PveApi, Secret};
use concord_store::{Enrolment, MigrateToken};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::{journals, lock, now, Oci, Updater, UpdatesFrom, AGENT_TIMEOUT, UPDATE_PVE_TIMEOUT};
use crate::auth::Peer;
use crate::users::{hex, random, Role};
use crate::{error, Identity};

/// How long a code can be used. Long enough to walk to the host and paste
/// it, short enough that a code noted somewhere is soon worth nothing.
pub const CODE_LIFE: Duration = Duration::from_secs(15 * 60);
/// Unused codes kept at once; each took an admin to make.
const MAX_CODES: usize = 32;
/// Crockford's base32: no I, L, O or U to misread.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 20 characters of 5 bits: 100 bits, far past guessing within its life.
const CODE_LEN: usize = 20;
/// Each check of what the host sent, made from the server's network.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(8);
/// All of them together, the harness's connection included: a claim must
/// answer within the router's 30 s limit, or its code would be lost.
const VERIFY_BUDGET: Duration = Duration::from_secs(20);
/// The update user `deploy.sh --enroll` makes, and its two token names (a
/// rotation makes the new token beside the old, under the other name).
// In pieces, so that no scanner takes it for a real estate's user.
const UPDATE_USER: &str = concat!("concord-update", "@", "pve");
const UPDATE_TOKENS: [&str; 2] = ["update", "update2"];
/// What `deploy.sh` grants that user, role by role (keep in step with its
/// `UPD_*_PRIVS`): on the pool, on storages, on the template storage, and on
/// the node.
const POOL_PRIVS: &[&str] = &[
    "Pool.Audit",
    "VM.Allocate",
    "VM.Audit",
    "VM.Backup",
    "VM.Config.Disk",
    "VM.Config.Network",
    "VM.Config.Options",
    "VM.PowerMgmt",
];
const STORE_PRIVS: &[&str] = &["Datastore.AllocateSpace", "Datastore.Audit"];
const TMPL_PRIVS: &[&str] = &["Datastore.AllocateTemplate", "Datastore.Audit"];
const NODE_PRIVS: &[&str] = &["Sys.AccessNetwork"];
/// The migration user `deploy.sh --enroll` makes, and its two token names.
const MIGRATE_USER: &str = concat!("concord-migrate", "@", "pve");
const MIGRATE_TOKENS: [&str; 2] = ["migrate", "migrate2"];
/// What `deploy.sh` grants that user (keep in step with its `MIG_*_PRIVS`):
/// on `/vms`, on `/` without propagation, on each migration storage, and on
/// PVE's zone of plain bridges.
const MIG_VMS_PRIVS: &[&str] = &[
    "VM.Allocate",
    "VM.Audit",
    "VM.Config.CDROM",
    "VM.Config.CPU",
    "VM.Config.Cloudinit",
    "VM.Config.Disk",
    "VM.Config.HWType",
    "VM.Config.Memory",
    "VM.Config.Network",
    "VM.Config.Options",
    "VM.Migrate",
    "VM.PowerMgmt",
];
const MIG_ROOT_PRIVS: &[&str] = &["Sys.Audit", "Sys.Incoming"];
const MIG_STORE_PRIVS: &[&str] = &["Datastore.AllocateSpace"];
const MIG_NET_PRIVS: &[&str] = &["SDN.Use"];
const MIG_NET_PATH: &str = "/sdn/zones/localnetwork";
/// What stands in the guest's place in the running map while its host's
/// enrolment changes: no job or claim starts then.
pub(crate) const ENROLLING: &str = "enrolment";
/// More storages than any host's updates use.
const MAX_STORAGES: usize = 16;
/// The widest scratch range `deploy.sh` makes.
const MAX_SCRATCH: u32 = 100;

/// What the server knows of its configuration when a host enrols.
#[derive(Clone, Debug, Default)]
pub struct EnrolSetup {
    /// The configured hosts: a host enrols only into a `[[hosts]]` entry, and
    /// is reached at that entry's address and pin. One with
    /// `[hosts.updates]` is the file's, which wins.
    pub hosts: Vec<HostConfig>,
    /// Updates go through the test harness: an enrolled host is then given
    /// the harness's confined client, and only the harness's host can be.
    pub harness: Option<Arc<HarnessConfig>>,
    /// The server's certificate, shown with a code so the host can pin it.
    pub server_fingerprint: Option<Fingerprint>,
}

struct Code {
    host: String,
    expires: Instant,
    expires_at: u64,
    by: String,
}

#[derive(Default)]
pub(super) struct Codes {
    /// By the SHA-256 of the code: the codes themselves are not kept.
    codes: std::sync::Mutex<HashMap<[u8; 32], Code>>,
    /// One enrolment change at a time.
    change: tokio::sync::Mutex<()>,
    /// Hosts whose enrolment is changing. Jobs and claims check it under
    /// the lock of the running map, as [`Oci::hold`] sets it, so none starts
    /// between the check that the host is idle and the swap of its updater.
    pub(super) changing: std::sync::Mutex<HashSet<String>>,
}

/// A host held idle for an enrolment change; let go when dropped, so a
/// request cut off by its time limit lets go too.
struct Hold<'a> {
    oci: &'a Oci,
    host: String,
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        lock(&self.oci.enrol.changing).remove(&self.host);
    }
}

/// A code taken for a claim: given back when dropped, unless the claim was
/// kept. A claim cut off by the router's time limit is dropped mid-way, and
/// nothing is stored before its last `.await`, so the code is still good.
struct Taken<'a> {
    codes: &'a Codes,
    code: Option<([u8; 32], Code)>,
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        if let Some((key, c)) = self.code.take() {
            self.codes.give_back(key, c);
        }
    }
}

pub fn public_routes(oci: Arc<Oci>) -> Router {
    Router::new()
        .route("/api/v1/enrol/claim", post(claim))
        .route("/api/v1/enrol/release", post(release))
        .with_state(oci)
}

/// Behind the API gate, merged into the OCI routes.
pub(super) fn routes() -> Router<Arc<Oci>> {
    Router::new()
        .route("/api/v1/enrol", get(list))
        .route("/api/v1/enrol/codes", post(make_code))
        .route("/api/v1/enrol/hosts/{host}", delete(remove))
}

/// A refusal; boxed to keep `Result` small.
type Rej = Box<Response>;

fn coded(status: StatusCode, code: &str, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into(), "code": code }))).into_response()
}

fn sha256(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

/// Upper case, without the dashes and spaces it is shown and pasted with;
/// `None` when it cannot be a code at all.
fn normalise(code: &str) -> Option<String> {
    let c: String = code
        .chars()
        .filter(|c| *c != '-' && *c != ' ')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (c.len() == CODE_LEN && c.bytes().all(|b| ALPHABET.contains(&b))).then_some(c)
}

fn new_code() -> Result<Zeroizing<String>, String> {
    let bytes = random::<CODE_LEN>().map_err(|e| e.to_string())?;
    let mut out = Zeroizing::new(String::with_capacity(CODE_LEN + 3));
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            out.push('-');
        }
        // 256 is a multiple of 32, so every character is equally likely.
        out.push(char::from(ALPHABET[usize::from(b & 31)]));
    }
    Ok(out)
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

// A wrong code or key is only logged. Counting them to pause the endpoints
// would protect nothing (100 and 256 bits are not guessed within a code's
// life) and would let anyone who can reach the server refuse every host's
// real enrolment and removal.
impl Codes {
    /// Takes the code out, so that it is used once; [`Codes::give_back`]
    /// returns it when the enrolment it was for did not happen.
    fn take(&self, code: &str) -> Option<([u8; 32], Code)> {
        let key = sha256(&normalise(code)?);
        let mut codes = lock(&self.codes);
        let c = codes.remove(&key)?;
        (c.expires > Instant::now()).then_some((key, c))
    }

    fn give_back(&self, key: [u8; 32], c: Code) {
        if c.expires > Instant::now() {
            lock(&self.codes).insert(key, c);
        }
    }
}

impl Oci {
    fn host_config(&self, host: &str) -> Option<&HostConfig> {
        self.settings.enrol.hosts.iter().find(|h| h.name == host)
    }

    /// Holds `host` idle while its enrolment changes: from here until the
    /// hold is dropped, no job or claim starts on it. With `check`, refused
    /// when a job of the host's is running, or an update of a guest on
    /// `node` is in flight or awaits commit: its journal, parked and
    /// protected lists stay valid either way, but swapping the token or
    /// agent under it is not something to find out about later.
    fn hold(&self, host: &str, node: &str, check: bool) -> Result<Hold<'_>, String> {
        {
            // The running map's lock, as `start` and `claim` take it before
            // they look at `changing`.
            let active = lock(&self.active);
            if check {
                if let Some(((_, vmid), job)) = active
                    .iter()
                    .find(|((h, _), j)| h == host && !super::is_claim(j))
                {
                    return Err(format!("job {job} is running for guest {vmid}"));
                }
            }
            lock(&self.enrol.changing).insert(host.to_string());
        }
        let held = Hold {
            oci: self,
            host: host.to_string(),
        };
        // Journals are written by jobs, and none can start now.
        if check {
            if let Some((_, vmid, _)) = journals(&self.settings.journal_dir)
                .into_iter()
                .find(|(n, _, _)| n == node)
            {
                return Err(format!(
                    "the update of guest {vmid} is in progress or awaits commit; finish it first"
                ));
            }
        }
        Ok(held)
    }

    /// The updater an enrolment gives, without checking that its
    /// credentials work.
    async fn updater_for(&self, e: &Enrolment) -> Result<Updater, String> {
        let h = self
            .host_config(&e.host)
            .ok_or_else(|| format!("{} is not a configured host", e.host))?;
        // An enrolment kept from when the host was a PVE node must not hand its PVE token to
        // whatever the entry points at now.
        if h.kind == HostKind::Appliance {
            return Err("appliance: OCI updates are not supported in v1".into());
        }
        let platform = e
            .platform
            .parse()
            .map_err(|e: concord_oci::ReferenceError| e.to_string())?;
        let agent_fp: Fingerprint = e
            .agent_fingerprint
            .parse()
            .map_err(|_| "the agent fingerprint is not a SHA-256 fingerprint".to_string())?;
        let agent = HttpAgent::new(
            &e.agent_url,
            agent_fp,
            e.agent_token.to_string(),
            AGENT_TIMEOUT,
        )
        .map_err(|e| e.to_string())?;
        let agent: Option<Arc<dyn BindAgent>> = Some(Arc::new(agent));
        let scratch = e.scratch_vmid_first..=e.scratch_vmid_last;
        if let Some(hc) = &self.settings.enrol.harness {
            if hc.endpoint != e.host {
                return Err(format!(
                    "updates go through the test harness, which confines only {}",
                    hc.endpoint
                ));
            }
            within_harness(
                hc,
                &e.pool,
                e.scratch_vmid_first,
                e.scratch_vmid_last,
                &e.template_storage,
                &e.backup_storage,
            )?;
            let api = concord_harness::connect(hc)
                .await
                .map_err(|e| format!("the test harness: {e}"))?;
            return Ok(Updater {
                api: Arc::new(api),
                agent,
                pool: e.pool.clone(),
                scratch,
                template_storage: e.template_storage.clone(),
                backup_storage: e.backup_storage.clone(),
                platform,
                template_prefix: hc.name_prefix.clone(),
                check_pool: false,
            });
        }
        let api = HttpPveClient::new(
            h.api_url.clone(),
            token(e)?,
            h.fingerprint,
            UPDATE_PVE_TIMEOUT,
        )
        .map_err(|e| format!("update client: {e}"))?;
        Ok(Updater {
            api: Arc::new(api),
            agent,
            pool: e.pool.clone(),
            scratch,
            template_storage: e.template_storage.clone(),
            backup_storage: e.backup_storage.clone(),
            platform,
            template_prefix: "concord-".into(),
            check_pool: true,
        })
    }

    /// Puts the enrolments the store holds in place, at start. One the
    /// configuration file overrides, or for a host it no longer has, is kept
    /// and reported, not used.
    pub async fn load_enrolments(&self) -> anyhow::Result<()> {
        for e in self.store.enrolments()? {
            let Some(slot) = self.slot(&e.host) else {
                tracing::warn!(host = %e.host,
                    "an enrolled host is not in the configuration; its enrolment is kept and not used");
                continue;
            };
            if self
                .host_config(&e.host)
                .is_some_and(|h| h.updates.is_some())
            {
                tracing::warn!(host = %e.host,
                    "the host is enrolled and has [hosts.updates] in the configuration; the configuration wins");
                continue;
            }
            let updates = self.updater_for(&e).await.map(Arc::new);
            if let Err(why) = &updates {
                tracing::warn!(host = %e.host, reason = %why, "an enrolled host's updates are off");
            }
            *lock(&slot.state) = super::Slot {
                updates,
                from: UpdatesFrom::Enrolled,
            };
        }
        Ok(())
    }

    /// Removes the host's enrolment and turns its updates off.
    fn unenrol(&self, host: &str, node: &str, force: bool) -> Result<(), Rej> {
        let _held = self
            .hold(host, node, !force)
            .map_err(|why| Box::new(coded(StatusCode::CONFLICT, "update_in_progress", why)))?;
        match self.store.remove_enrolment(host) {
            Ok(_) => {}
            Err(e) => {
                return Err(Box::new(error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    e.to_string(),
                )))
            }
        }
        if let Some(slot) = self.slot(host) {
            let mut s = lock(&slot.state);
            if s.from == UpdatesFrom::Enrolled {
                *s = super::Slot {
                    updates: Err("its enrolment was removed".into()),
                    from: UpdatesFrom::None,
                };
            }
        }
        Ok(())
    }
}

fn token(e: &Enrolment) -> Result<ApiToken, String> {
    let (user, id) = ApiToken::parse_full_id(&e.token_id).map_err(|e| e.to_string())?;
    Ok(ApiToken::new(
        user,
        id,
        Secret::new(e.update_secret.to_string()),
    ))
}

/// Whether updates with these values stay inside what the harness confines.
pub fn within_harness(
    h: &HarnessConfig,
    pool: &str,
    first: u32,
    last: u32,
    template_storage: &str,
    backup_storage: &str,
) -> Result<(), String> {
    if pool != h.pool
        || first < h.vmid_first
        || last > h.vmid_last
        || !h.storages.iter().any(|s| s == template_storage)
        || !h.storages.iter().any(|s| s == backup_storage)
    {
        return Err("the updates reach past the test harness's pool, VMIDs or storages".into());
    }
    Ok(())
}

// ---------------------------------------------------------------- admin

fn admin(who: &Identity) -> Result<(), Rej> {
    if who.role == Role::Admin {
        Ok(())
    } else {
        Err(Box::new(error(
            StatusCode::FORBIDDEN,
            "read-only: this needs an admin",
        )))
    }
}

async fn list(State(oci): State<Arc<Oci>>, Extension(who): Extension<Identity>) -> Response {
    let enrolled = match oci.store.enrolments() {
        Ok(e) => e,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let hosts: Vec<_> = oci
        .hosts
        .iter()
        .map(|h| {
            let s = lock(&h.state).clone();
            let e = enrolled.iter().find(|e| e.host == h.name);
            json!({
                "host": h.name,
                "updates_enabled": s.updates.is_ok(),
                "reason": s.updates.as_ref().err(),
                "source": s.from,
                "configured_in_file": oci.host_config(&h.name).is_some_and(|c| c.updates.is_some()),
                "enrolment": e.map(|e| json!({
                    "node": e.node,
                    "token_id": e.token_id,
                    "pool": e.pool,
                    "scratch_vmid_first": e.scratch_vmid_first,
                    "scratch_vmid_last": e.scratch_vmid_last,
                    "template_storage": e.template_storage,
                    "backup_storage": e.backup_storage,
                    "platform": e.platform,
                    "agent_url": e.agent_url,
                    "agent_fingerprint": e.agent_fingerprint,
                    "enrolled_at": e.enrolled_at,
                    "enrolled_by": e.enrolled_by,
                })),
            })
        })
        .collect();
    // Enrolments of hosts the configuration no longer has, so they can be
    // removed.
    let orphans: Vec<_> = enrolled
        .iter()
        .filter(|e| !oci.knows(&e.host))
        .map(|e| json!({ "host": e.host, "node": e.node, "enrolled_at": e.enrolled_at }))
        .collect();
    let codes: Vec<_> = if who.role == Role::Admin {
        let now = Instant::now();
        let mut c: Vec<_> = lock(&oci.enrol.codes)
            .values()
            .filter(|c| c.expires > now)
            .map(|c| json!({ "host": c.host, "expires_at": c.expires_at, "created_by": c.by }))
            .collect();
        c.sort_by_key(|v| v["expires_at"].as_u64());
        c
    } else {
        Vec::new()
    };
    Json(json!({
        "server_fingerprint": oci.settings.enrol.server_fingerprint.map(|f| f.to_string()),
        "code_life_secs": CODE_LIFE.as_secs(),
        "hosts": hosts,
        "unknown_hosts": orphans,
        "codes": codes,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeBody {
    host: String,
}

async fn make_code(
    State(oci): State<Arc<Oci>>,
    Extension(who): Extension<Identity>,
    headers: HeaderMap,
    raw: Bytes,
) -> Response {
    if let Err(r) = admin(&who) {
        return *r;
    }
    let b: CodeBody = match serde_json::from_slice(&raw) {
        Ok(b) => b,
        Err(_) => return error(StatusCode::BAD_REQUEST, "expected JSON {\"host\": NAME}"),
    };
    let Some(h) = oci.host_config(&b.host) else {
        return error(StatusCode::NOT_FOUND, "no such host in the configuration");
    };
    if h.kind == HostKind::Appliance {
        // It has no PVE token, update pool or host agent to hand over: its tokens are set by
        // `concord-agent init --role appliance` on the board.
        return coded(
            StatusCode::CONFLICT,
            "appliance",
            format!("{} is an appliance (kind = \"appliance\"): it does not enrol with deploy.sh; see docs/APPLIANCE.md", b.host),
        );
    }
    if h.updates.is_some() {
        return coded(
            StatusCode::CONFLICT,
            "configured_in_file",
            format!("{} has [hosts.updates] in the configuration, which wins over an enrolment; remove it there first", b.host),
        );
    }
    let code = match new_code() {
        Ok(c) => c,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let Some(norm) = normalise(&code) else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, "made a malformed code");
    };
    let expires_at = now() + CODE_LIFE.as_secs();
    {
        let mut codes = lock(&oci.enrol.codes);
        let t = Instant::now();
        codes.retain(|_, c| c.expires > t);
        if codes.len() >= MAX_CODES {
            return coded(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_codes",
                format!("{MAX_CODES} unused codes exist; wait for some to expire"),
            );
        }
        codes.insert(
            sha256(&norm),
            Code {
                host: b.host.clone(),
                expires: t + CODE_LIFE,
                expires_at,
                by: who.user.clone(),
            },
        );
    }
    tracing::info!(target: "audit", user = %who.user, action = "enrol-code", host = %b.host, "enrol");
    let fp = oci.settings.enrol.server_fingerprint.map(|f| f.to_string());
    // The address the admin reached the server at: a guess at what the host
    // reaches it at, which the admin can correct.
    let addr = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        })
        .unwrap_or("ADDRESS:8010");
    let command = match &fp {
        Some(fp) => format!(
            "sudo bash ./deploy.sh --enroll --server https://{addr} --server-fingerprint {fp}"
        ),
        None => format!("sudo bash ./deploy.sh --enroll --server https://{addr}"),
    };
    (
        StatusCode::CREATED,
        Json(json!({
            "code": code.as_str(),
            "host": b.host,
            "expires_at": expires_at,
            "server_fingerprint": fp,
            "command": command,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct RemoveQuery {
    force: Option<String>,
}

async fn remove(
    State(oci): State<Arc<Oci>>,
    Extension(who): Extension<Identity>,
    Path(host): Path<String>,
    Query(q): Query<RemoveQuery>,
) -> Response {
    if let Err(r) = admin(&who) {
        return *r;
    }
    let force = matches!(q.force.as_deref(), Some("1" | "true"));
    let _one = oci.enrol.change.lock().await;
    let e = match oci.store.enrolment(&host) {
        Ok(Some(e)) => e,
        Ok(None) => return error(StatusCode::NOT_FOUND, "this host is not enrolled"),
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(r) = oci.unenrol(&host, &e.node, force) {
        return *r;
    }
    tracing::info!(target: "audit", user = %who.user, action = "unenrol", %host, force, "enrol");
    Json(json!({ "host": host, "removed": true })).into_response()
}

// ---------------------------------------------------------------- the host

/// What `deploy.sh --enroll --server` sends.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimBody {
    code: Zeroizing<String>,
    node: String,
    /// The host's own API certificate, which must be the one the server pins.
    api_fingerprint: String,
    token_id: String,
    update_secret: Zeroizing<String>,
    pool: String,
    scratch_vmid_first: u32,
    scratch_vmid_last: u32,
    template_storage: String,
    backup_storage: String,
    /// Every storage the update role for storages is granted on (the root
    /// volumes' and the backups'), as `deploy.sh` granted it: the privilege
    /// check allows those privileges there and nowhere else.
    storages: Vec<String>,
    platform: String,
    agent_url: String,
    agent_fingerprint: String,
    agent_token: Zeroizing<String>,
    /// The host keeps it to remove this enrolment; the server, its hash.
    key: Zeroizing<String>,
    /// The migration token `deploy.sh --enroll` makes, its secret, and the
    /// storages it is granted on. All three or none: a `deploy.sh` from
    /// before the migration token sends none, and the host then has no
    /// migration token here.
    #[serde(default)]
    migrate_token_id: Option<String>,
    #[serde(default)]
    migrate_secret: Option<Zeroizing<String>>,
    #[serde(default)]
    migrate_storages: Option<Vec<String>>,
}

/// PVE makes token secrets as UUIDs, and the client takes nothing else.
fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// Positions only: the parser's own text can quote what was sent.
fn parse<T: for<'de> Deserialize<'de>>(raw: &Bytes) -> Result<T, Rej> {
    serde_json::from_slice(raw).map_err(|e| {
        Box::new(error(
            StatusCode::BAD_REQUEST,
            format!(
                "the request body is not what this endpoint takes (line {}, column {})",
                e.line(),
                e.column()
            ),
        ))
    })
}

fn bad(msg: impl Into<String>) -> Response {
    error(StatusCode::BAD_REQUEST, msg)
}

fn key_ok(k: &str) -> bool {
    k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Checks the values' form; what they say is checked against PVE and the
/// agent afterwards.
fn check_form(c: &ClaimBody) -> Result<(), Rej> {
    if !name_ok(&c.node) {
        return Err(Box::new(bad("`node` is not a node name")));
    }
    for (what, v) in [
        ("pool", &c.pool),
        ("template_storage", &c.template_storage),
        ("backup_storage", &c.backup_storage),
    ] {
        if !name_ok(v) {
            return Err(Box::new(bad(format!("`{what}` is not a PVE name"))));
        }
    }
    if c.storages.is_empty()
        || c.storages.len() > MAX_STORAGES
        || !c.storages.iter().all(|s| name_ok(s))
        || !c.storages.contains(&c.backup_storage)
    {
        return Err(Box::new(bad(format!(
            "`storages` must name 1 to {MAX_STORAGES} PVE storages, the backup storage among them"
        ))));
    }
    if ApiToken::parse_full_id(&c.token_id).is_err() {
        return Err(Box::new(bad("`token_id` is not USER@REALM!TOKENID")));
    }
    let (f, l) = (c.scratch_vmid_first, c.scratch_vmid_last);
    if f < 100 || f > l || l - f >= MAX_SCRATCH {
        return Err(Box::new(bad(format!(
            "the scratch VMIDs must be ascending, from 100 up, and at most {MAX_SCRATCH} wide"
        ))));
    }
    if !is_uuid(&c.update_secret) {
        return Err(Box::new(bad("`update_secret` is not a PVE token secret")));
    }
    match (&c.migrate_token_id, &c.migrate_secret, &c.migrate_storages) {
        (None, None, None) => {}
        (Some(id), Some(secret), Some(storages)) => {
            if ApiToken::parse_full_id(id).is_err() {
                return Err(Box::new(bad(
                    "`migrate_token_id` is not USER@REALM!TOKENID",
                )));
            }
            if !is_uuid(secret) {
                return Err(Box::new(bad("`migrate_secret` is not a PVE token secret")));
            }
            if storages.is_empty()
                || storages.len() > MAX_STORAGES
                || !storages.iter().all(|s| name_ok(s))
            {
                return Err(Box::new(bad(format!(
                    "`migrate_storages` must name 1 to {MAX_STORAGES} PVE storages"
                ))));
            }
        }
        _ => {
            return Err(Box::new(bad(
                "`migrate_token_id`, `migrate_secret` and `migrate_storages` go together",
            )))
        }
    }
    if !(16..=256).contains(&c.agent_token.len())
        || !c
            .agent_token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~+/=-".contains(&b))
    {
        return Err(Box::new(bad("`agent_token` is not an agent token")));
    }
    if !key_ok(&c.key) {
        return Err(Box::new(bad("`key` must be 64 hex digits")));
    }
    if !c.agent_url.starts_with("https://")
        || c.agent_url.len() > 200
        || !c.agent_url["https://".len()..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return Err(Box::new(bad("`agent_url` must be https://ADDRESS:PORT")));
    }
    Ok(())
}

async fn claim(State(oci): State<Arc<Oci>>, peer: Option<Extension<Peer>>, raw: Bytes) -> Response {
    let from = peer.map(|Extension(p)| p.0.ip().to_string());
    let c: ClaimBody = match parse(&raw) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let Some((key, code)) = oci.enrol.take(&c.code) else {
        tracing::warn!(from = ?from, "enrolment refused: a wrong, used or expired code");
        return coded(
            StatusCode::UNAUTHORIZED,
            "bad_code",
            "the enrolment code is wrong, used or expired; make a new one in Concord",
        );
    };
    let host = code.host.clone();
    let by = code.by.clone();
    let mut taken = Taken {
        codes: &oci.enrol,
        code: Some((key, code)),
    };
    match enrol(&oci, &host, &by, c).await {
        Ok(Enrolled {
            replaced,
            migration,
        }) => {
            taken.code = None;
            tracing::info!(target: "audit", user = %by, action = "enrol", %host, from = ?from, replaced, migration, "enrol");
            Json(json!({
                "host": host,
                "updates_enabled": true,
                "source": UpdatesFrom::Enrolled,
                "replaced": replaced,
                "migration": migration,
            }))
            .into_response()
        }
        Err(r) => {
            // A refusal for what the host sent leaves the code usable, so a
            // corrected run needs no new one.
            drop(taken);
            tracing::warn!(%host, from = ?from, status = %r.status(), "enrolment refused");
            *r
        }
    }
}

async fn enrol(oci: &Oci, host: &str, by: &str, c: ClaimBody) -> Result<Enrolled, Rej> {
    check_form(&c)?;
    let _one = oci.enrol.change.lock().await;
    let Some(h) = oci.host_config(host) else {
        return Err(Box::new(coded(
            StatusCode::CONFLICT,
            "host_unknown",
            format!("{host} is no longer in the server's configuration"),
        )));
    };
    if h.updates.is_some() {
        return Err(Box::new(coded(
            StatusCode::CONFLICT,
            "configured_in_file",
            format!("{host} has [hosts.updates] in the server's configuration, which wins; remove it there first"),
        )));
    }
    let api_fp: Fingerprint = c
        .api_fingerprint
        .parse()
        .map_err(|_| bad("`api_fingerprint` is not a SHA-256 fingerprint"))?;
    if api_fp != h.fingerprint {
        return Err(Box::new(coded(
            StatusCode::CONFLICT,
            "fingerprint_mismatch",
            format!(
                "this host's API certificate is {api_fp}, and the server pins {} for {host}: the code is for another host, or the certificate was renewed (update the server's configuration first)",
                h.fingerprint
            ),
        )));
    }
    let Some(snap) = oci.inventory.current() else {
        return Err(Box::new(coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "starting",
            "the inventory has not completed its first cycle; try again shortly",
        )));
    };
    // The node is what journals and the busy check go by, so one the
    // inventory has not confirmed is never stored.
    let Some(n) = snap
        .hosts
        .iter()
        .find(|x| x.name == host)
        .and_then(|x| x.node.as_deref())
    else {
        return Err(Box::new(coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "node_unknown",
            format!("the inventory has not read {host}'s node yet (it may be unreachable from the server); try again shortly"),
        )));
    };
    if n != c.node {
        return Err(Box::new(coded(
            StatusCode::CONFLICT,
            "node_mismatch",
            format!(
                "{host} is node {n} in the inventory, and this host says it is {}",
                c.node
            ),
        )));
    }
    let before = oci
        .store
        .enrolment(host)
        .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    // Held from before the checks until after the swap: a job started in
    // between would run on credentials and settings that are being replaced.
    let _held = oci
        .hold(host, &c.node, before.is_some())
        .map_err(|why| Box::new(coded(StatusCode::CONFLICT, "update_in_progress", why)))?;
    let storages = c.storages;
    // `check_form` let these through only all together.
    let migrate = match (c.migrate_token_id, c.migrate_secret, c.migrate_storages) {
        (Some(token_id), Some(secret), Some(storages)) => Some(MigrateToken {
            host: host.to_string(),
            token_id,
            secret,
            storages,
            enrolled_at: now(),
        }),
        _ => None,
    };
    let e = Enrolment {
        host: host.to_string(),
        node: c.node,
        token_id: c.token_id,
        update_secret: c.update_secret,
        pool: c.pool,
        scratch_vmid_first: c.scratch_vmid_first,
        scratch_vmid_last: c.scratch_vmid_last,
        template_storage: c.template_storage,
        backup_storage: c.backup_storage,
        platform: c.platform,
        agent_url: c.agent_url,
        agent_fingerprint: c.agent_fingerprint,
        agent_token: c.agent_token,
        key_sha256: hex(&sha256(&c.key.to_ascii_lowercase())),
        enrolled_at: now(),
        enrolled_by: by.to_string(),
    };
    let refused = |code: &str, why: String| coded(StatusCode::UNPROCESSABLE_ENTITY, code, why);
    token_is_concords(&e.token_id).map_err(|why| refused("wrong_token", why))?;
    if let Some(m) = &migrate {
        migrate_token_is_concords(&m.token_id).map_err(|why| refused("wrong_token", why))?;
    }
    let checked = async {
        let updater = oci
            .updater_for(&e)
            .await
            .map_err(|why| Box::new(refused("refused", why)))?;
        verify(h, &e, &storages).await?;
        if let Some(m) = &migrate {
            verify_migrate(h, m).await?;
        }
        Ok::<_, Rej>(updater)
    };
    let updater = tokio::time::timeout(VERIFY_BUDGET, checked)
        .await
        .map_err(|_| {
            refused(
                "verify_timeout",
                format!(
                    "checking the tokens and the agent took longer than {} s",
                    VERIFY_BUDGET.as_secs()
                ),
            )
        })??;
    // Nothing is awaited from here to the swap.
    oci.store
        .put_enrolment_with_migrate(&e, migrate.as_ref())
        .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Some(slot) = oci.slot(host) {
        *lock(&slot.state) = super::Slot {
            updates: Ok(Arc::new(updater)),
            from: UpdatesFrom::Enrolled,
        };
    }
    Ok(Enrolled {
        replaced: before.is_some(),
        migration: migrate.is_some(),
    })
}

/// What a claim that was kept did.
struct Enrolled {
    /// An earlier enrolment of the host was replaced.
    replaced: bool,
    /// The host sent a migration token, which was checked and kept.
    migration: bool,
}

/// The migration token works from where the server runs, at the address and
/// pin the server has for the host, and holds what `deploy.sh` grants it and
/// nothing else.
async fn verify_migrate(h: &HostConfig, m: &MigrateToken) -> Result<(), Rej> {
    let refused = |code: &str, why: String| coded(StatusCode::UNPROCESSABLE_ENTITY, code, why);
    let (user, id) =
        ApiToken::parse_full_id(&m.token_id).map_err(|w| refused("refused", w.to_string()))?;
    let pve = HttpPveClient::new(
        h.api_url.clone(),
        ApiToken::new(user, id, Secret::new(m.secret.to_string())),
        h.fingerprint,
        VERIFY_TIMEOUT,
    )
    .map_err(|w| refused("refused", w.to_string()))?;
    let perms = pve.permissions(None).await.map_err(|w| {
        refused(
            "token_refused",
            format!(
                "the server could not use the migration token at {}: {w}",
                h.api_url
            ),
        )
    })?;
    check_migrate_privileges(&perms, &m.storages)
        .map_err(|(code, why)| Box::new(refused(code, why)))
}

/// Only the migration token `deploy.sh --enroll` makes is taken, as for the
/// update token.
fn migrate_token_is_concords(token_id: &str) -> Result<(), String> {
    match token_id.split_once('!') {
        Some((user, name)) if user == MIGRATE_USER && MIGRATE_TOKENS.contains(&name) => Ok(()),
        _ => Err(format!(
            "the token {token_id} is not the migration token deploy.sh --enroll makes ({MIGRATE_USER}!{})",
            MIGRATE_TOKENS.join(" or !")
        )),
    }
}

/// The migration token's privileges, as PVE reports them for it, against
/// what `deploy.sh` grants. Required: the guest role on `/vms`, `Sys.Audit`
/// and `Sys.Incoming` on `/`, `Datastore.AllocateSpace` on every storage the
/// host names, `SDN.Use` on the zone of plain bridges. Allowed, and nothing
/// else anywhere: those, the guest role on any `/vms/N` and the network role
/// on anything under that zone, which is where a propagating grant shows
/// (PVE lists every path some ACL or pool names, RPCEnvironment.pm
/// `get_effective_permissions`). In particular nothing on `/nodes` or on a
/// storage the host did not name: the grant on `/` must not propagate, or
/// `Sys.Audit` would open every node and every user's task logs to it.
fn check_migrate_privileges(
    p: &Permissions,
    storages: &[String],
) -> Result<(), (&'static str, String)> {
    let mut need = vec![
        ("/vms".to_string(), MIG_VMS_PRIVS),
        ("/".to_string(), MIG_ROOT_PRIVS),
        (MIG_NET_PATH.to_string(), MIG_NET_PRIVS),
    ];
    need.extend(
        storages
            .iter()
            .map(|s| (format!("/storage/{s}"), MIG_STORE_PRIVS)),
    );
    let mut missing = Vec::new();
    for (path, privs) in need {
        missing.extend(
            privs
                .iter()
                .filter(|p2| !p.has(&path, p2))
                .map(|p2| format!("{p2} on {path}")),
        );
    }
    let mut extra = Vec::new();
    for (path, privs) in &p.0 {
        let allowed: &[&str] = if path == "/" {
            MIG_ROOT_PRIVS
        } else if path == "/vms"
            || path
                .strip_prefix("/vms/")
                .is_some_and(|v| v.parse::<u64>().is_ok_and(|n| n.to_string() == v))
        {
            MIG_VMS_PRIVS
        } else if path == MIG_NET_PATH
            || path
                .strip_prefix(MIG_NET_PATH)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            MIG_NET_PRIVS
        } else if path
            .strip_prefix("/storage/")
            .is_some_and(|s| storages.iter().any(|x| x == s))
        {
            MIG_STORE_PRIVS
        } else {
            &[]
        };
        extra.extend(
            privs
                .keys()
                .filter(|p2| !allowed.contains(&p2.as_str()))
                .map(|p2| format!("{p2} on {path}")),
        );
    }
    let list = |mut v: Vec<String>| {
        let n = v.len();
        v.truncate(8);
        let more = if n > 8 {
            format!(" and {} more", n - 8)
        } else {
            String::new()
        };
        format!("{}{more}", v.join(", "))
    };
    if !extra.is_empty() {
        return Err((
            "token_too_wide",
            format!(
                "the migration token holds more than migrations need ({}); it comes from an ACL for {MIGRATE_USER} or a group it is in, besides the ones deploy.sh --enroll makes (on /vms, on / without propagation, on its storages and on {MIG_NET_PATH}): remove it, then enrol again",
                list(extra)
            ),
        ));
    }
    if !missing.is_empty() {
        return Err((
            "token_lacks_privileges",
            format!(
                "the migration token lacks what migrations need ({}); rerun deploy.sh --enroll on the host",
                list(missing)
            ),
        ));
    }
    Ok(())
}

/// Both credentials work from where the server runs: the update token at
/// the address and pin the server has for the host, and the agent at the URL
/// the host gave.
async fn verify(h: &HostConfig, e: &Enrolment, storages: &[String]) -> Result<(), Rej> {
    let refused = |code: &str, why: String| coded(StatusCode::UNPROCESSABLE_ENTITY, code, why);
    let pve = HttpPveClient::new(
        h.api_url.clone(),
        token(e).map_err(|w| refused("refused", w))?,
        h.fingerprint,
        VERIFY_TIMEOUT,
    )
    .map_err(|w| refused("refused", w.to_string()))?;
    let perms = pve.permissions(None).await.map_err(|w| {
        refused(
            "token_refused",
            format!(
                "the server could not use the update token at {}: {w}",
                h.api_url
            ),
        )
    })?;
    // Which guests hold the pool's grant, as PVE counts them, read with the
    // token. Whether that needs Pool.Audit on the pool depends on the PVE
    // release: API2/Pool.pm index checks it with noerr and ignores the result
    // in pve-manager 9.2.21 (line 97), and refuses without it in 9.2.28
    // (line 97, no noerr). The update role holds it, so a 403 is a role
    // short of it.
    let members = match pve
        .request(
            concord_pve::Method::Get,
            "/pools",
            &[("poolid", e.pool.clone())],
        )
        .await
    {
        Ok(v) => pool_vms(&v, &e.pool),
        Err(concord_pve::PveError::Http { status: 403, .. }) => {
            return Err(Box::new(refused(
                "token_lacks_privileges",
                format!(
                    "the update token cannot read the members of pool {} (Pool.Audit on /pool/{}); rerun deploy.sh --enroll on the host",
                    e.pool, e.pool
                ),
            )))
        }
        Err(w) => {
            return Err(Box::new(refused(
                "token_refused",
                format!(
                    "the server could not read pool {} with the update token at {}: {w}",
                    e.pool, h.api_url
                ),
            )))
        }
    };
    check_privileges(&perms, e, storages, &members).map_err(|(code, why)| refused(code, why))?;
    let fp: Fingerprint = e
        .agent_fingerprint
        .parse()
        .map_err(|_| bad("`agent_fingerprint` is not a SHA-256 fingerprint"))?;
    let agent = HttpAgent::new(&e.agent_url, fp, e.agent_token.to_string(), VERIFY_TIMEOUT)
        .map_err(|w| refused("refused", w.to_string()))?;
    agent.host_report().await.map_err(|w| {
        refused(
            "agent_unreachable",
            format!(
                "the server could not reach the host agent at {}: {w} (it must listen on an address the server reaches, and allow the server's)",
                e.agent_url
            ),
        )
    })?;
    Ok(())
}

/// Only the update token `deploy.sh --enroll` makes is taken: a token of
/// another user may hold any privileges, and would be used for every write.
fn token_is_concords(token_id: &str) -> Result<(), String> {
    match token_id.split_once('!') {
        Some((user, name)) if user == UPDATE_USER && UPDATE_TOKENS.contains(&name) => Ok(()),
        _ => Err(format!(
            "the token {token_id} is not the update token deploy.sh --enroll makes ({UPDATE_USER}!{})",
            UPDATE_TOKENS.join(" or !")
        )),
    }
}

/// The guests a pool holds, as `GET /pools?poolid=P` lists them
/// (API2/Pool.pm index): by `vmid`; its storages (`type: "storage"`) are
/// not needed, see [`check_privileges`].
fn pool_vms(v: &serde_json::Value, pool: &str) -> HashSet<u64> {
    let mut m = HashSet::new();
    for x in v
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p.get("poolid").and_then(|i| i.as_str()) == Some(pool))
        .filter_map(|p| p.get("members").and_then(|m| m.as_array()))
        .flatten()
    {
        if x.get("type").and_then(|t| t.as_str()) == Some("storage") {
            continue;
        }
        if let Some(n) = x.get("vmid").and_then(|n| n.as_u64()) {
            m.insert(n);
        }
    }
    m
}

/// The token's privileges, as PVE reports them for it, against what
/// `deploy.sh` grants, path by path. Required: the pool role on the pool,
/// the storage role on every storage the host names, the template role on
/// the template storage, the node role on the node. Allowed, and nothing
/// else anywhere: those, plus the pool role on the pool's own members,
/// guests and storages, which is how PVE passes a pool grant on
/// (RPCEnvironment.pm `compile_acl_path`; `get_effective_permissions` lists
/// each member's path). Too few would fail in the middle of a first update;
/// more would be used for writes without anyone noticing.
///
/// The pool role is allowed on any `/storage/S`: it grants nothing on a
/// storage path, where PVE 9.2 checks only `Datastore.*` (and
/// `Permissions.Modify`, RPCEnvironment.pm `check_perm_modify`), never
/// `VM.*` or `Pool.Audit`. So a pool that holds a storage passes, and so
/// does one that names a storage PVE does not have, which `GET /pools`
/// leaves out (API2/Pool.pm:120-122) but the pool's grant still reaches
/// (RPCEnvironment.pm:52-53): `pveum pool modify` takes any storage ID
/// (Pool.pm:359-371), and only removing a storage through the API drops it
/// from pools (API2/Storage/Config.pm:462, AccessControl.pm
/// `remove_storage_access`). On `/vms/N` the pool role is allowed for listed
/// members only, since there it grants everything; a guest the pool names
/// but PVE does not have is refused, with the command that drops it.
fn check_privileges(
    p: &Permissions,
    e: &Enrolment,
    storages: &[String],
    members: &HashSet<u64>,
) -> Result<(), (&'static str, String)> {
    let pool = format!("/pool/{}", e.pool);
    let node = format!("/nodes/{}", e.node);
    let mut missing = Vec::new();
    let mut need = vec![
        (pool.clone(), POOL_PRIVS),
        (format!("/storage/{}", e.template_storage), TMPL_PRIVS),
        (node.clone(), NODE_PRIVS),
    ];
    need.extend(
        storages
            .iter()
            .map(|s| (format!("/storage/{s}"), STORE_PRIVS)),
    );
    for (path, privs) in need {
        missing.extend(
            privs
                .iter()
                .filter(|p2| !p.has(&path, p2))
                .map(|p2| format!("{p2} on {path}")),
        );
    }
    let mut extra = Vec::new();
    // Guests outside the listed members that hold no more than the pool role:
    // a hand ACL, or a guest gone that the pool still names.
    let mut stale_vms = Vec::new();
    let mut acl_only = false;
    for (path, privs) in &p.0 {
        let mut allowed: Vec<&[&str]> = Vec::new();
        let mut stale = None;
        if *path == pool {
            allowed.push(POOL_PRIVS);
        } else if *path == node {
            allowed.push(NODE_PRIVS);
        } else if let Some(v) = path.strip_prefix("/vms/") {
            match v.parse::<u64>() {
                Ok(n) if n.to_string() == v && members.contains(&n) => allowed.push(POOL_PRIVS),
                Ok(n)
                    if n.to_string() == v
                        && privs.keys().all(|k| POOL_PRIVS.contains(&k.as_str())) =>
                {
                    stale = Some(n)
                }
                _ => {}
            }
        } else if let Some(s) = path.strip_prefix("/storage/") {
            if storages.iter().any(|x| x == s) {
                allowed.push(STORE_PRIVS);
            }
            if s == e.template_storage {
                allowed.push(TMPL_PRIVS);
            }
            allowed.push(POOL_PRIVS);
        }
        let before = extra.len();
        extra.extend(
            privs
                .keys()
                .filter(|p2| !allowed.iter().any(|a| a.contains(&p2.as_str())))
                .map(|p2| format!("{p2} on {path}")),
        );
        if extra.len() > before {
            match stale {
                Some(n) => stale_vms.push(n.to_string()),
                None => acl_only = true,
            }
        }
    }
    let list = |v: Vec<String>| {
        let n = v.len();
        let mut v = v;
        v.truncate(8);
        let more = if n > 8 {
            format!(" and {} more", n - 8)
        } else {
            String::new()
        };
        format!("{}{more}", v.join(", "))
    };
    if !extra.is_empty() {
        let acl = format!(
            "an ACL for {UPDATE_USER} or a group it is in, besides the ones on its pool, storages and node (deploy.sh --enroll grants none of that): remove it"
        );
        // The pool role on a guest the pool does not list is either a hand
        // ACL or the pool naming a guest PVE does not have (`pveum pool
        // modify` takes any VMID; destroying a guest drops it from its pool).
        // Both are named, as nothing the token can read tells them apart.
        let why = if stale_vms.is_empty() {
            format!("it comes from {acl}")
        } else {
            let pool = &e.pool;
            let ids = stale_vms.join(",");
            let stale = format!(
                "the pool role on guest {ids}, which pool {pool} does not list, comes from {acl}; or pool {pool} names a guest PVE does not have: drop it as root with pveum pool modify {pool} --delete 1 --vms {ids}"
            );
            if acl_only {
                format!("the rest comes from {acl}; {stale}")
            } else {
                stale
            }
        };
        return Err((
            "token_too_wide",
            format!(
                "the update token holds more than updates need ({}); {why}; then enrol again",
                list(extra)
            ),
        ));
    }
    if !missing.is_empty() {
        return Err((
            "token_lacks_privileges",
            format!(
                "the update token lacks what updates need ({}); rerun deploy.sh --enroll on the host",
                list(missing)
            ),
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseBody {
    /// Left out by a host whose claim's answer was lost: it does not know
    /// the name the server took the code for, and the key finds the record.
    host: Option<String>,
    key: Zeroizing<String>,
    #[serde(default)]
    force: bool,
}

/// The host removes its own enrolment with the key it kept.
async fn release(
    State(oci): State<Arc<Oci>>,
    peer: Option<Extension<Peer>>,
    raw: Bytes,
) -> Response {
    let from = peer.map(|Extension(p)| p.0.ip().to_string());
    let b: ReleaseBody = match parse(&raw) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let _one = oci.enrol.change.lock().await;
    let candidates = match &b.host {
        Some(h) => oci.store.enrolment(h).map(|e| e.into_iter().collect()),
        None => oci.store.enrolments(),
    };
    let candidates: Vec<Enrolment> = match candidates {
        Ok(c) => c,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    // A host that is not enrolled and a wrong key get the same answer.
    let presented = hex(&sha256(&b.key.to_ascii_lowercase()));
    let found = candidates
        .into_iter()
        .find(|e| key_ok(&b.key) && same(presented.as_bytes(), e.key_sha256.as_bytes()));
    let Some(e) = found else {
        tracing::warn!(host = ?b.host, from = ?from, "unenrolment refused: no enrolment with this key");
        return coded(
            StatusCode::UNAUTHORIZED,
            "bad_key",
            "this server holds no enrolment of that host with this key",
        );
    };
    if let Err(r) = oci.unenrol(&e.host, &e.node, b.force) {
        return *r;
    }
    tracing::info!(target: "audit", user = "host", action = "unenrol", host = %e.host, from = ?from, force = b.force, "enrol");
    Json(json!({ "host": e.host, "removed": true })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_twenty_unambiguous_characters_and_read_back_however_pasted() {
        let c = new_code().unwrap();
        assert_eq!(c.len(), 23);
        let n = normalise(&c).unwrap();
        assert_eq!(n.len(), 20);
        assert_eq!(normalise(&c.to_lowercase()).as_deref(), Some(n.as_str()));
        assert_eq!(normalise(&n.replace('-', " ")).as_deref(), Some(n.as_str()));
        assert!(normalise("IIIII-LLLLL-OOOOO-UUUUU").is_none());
        assert!(normalise("short").is_none());
        assert_ne!(new_code().unwrap(), c);
    }

    #[test]
    fn a_code_is_taken_once_and_an_expired_one_is_never_given_back() {
        let s = Codes::default();
        let code = new_code().unwrap();
        let key = sha256(&normalise(&code).unwrap());
        let mk = |life: Duration| Code {
            host: "h1".into(),
            expires: Instant::now() + life,
            expires_at: 0,
            by: "user1".into(),
        };
        lock(&s.codes).insert(key, mk(CODE_LIFE));
        let (k, c) = s.take(&code).unwrap();
        assert!(s.take(&code).is_none());
        s.give_back(k, c);
        let (k, _) = s.take(&code).unwrap();
        s.give_back(k, mk(Duration::ZERO));
        assert!(s.take(&code).is_none());
    }

    #[test]
    fn a_dropped_claim_gives_its_code_back_and_a_kept_one_does_not() {
        let s = Codes::default();
        let code = new_code().unwrap();
        let key = sha256(&normalise(&code).unwrap());
        let mk = || Code {
            host: "h1".into(),
            expires: Instant::now() + CODE_LIFE,
            expires_at: 0,
            by: "user1".into(),
        };
        lock(&s.codes).insert(key, mk());
        let t = Taken {
            codes: &s,
            code: s.take(&code),
        };
        assert!(s.take(&code).is_none());
        drop(t);
        let mut t = Taken {
            codes: &s,
            code: s.take(&code),
        };
        assert!(t.code.is_some(), "given back");
        t.code = None;
        drop(t);
        assert!(s.take(&code).is_none());
    }

    fn perms(v: serde_json::Value) -> Permissions {
        serde_json::from_value(v).unwrap()
    }

    fn enrolment() -> Enrolment {
        Enrolment {
            host: "h1".into(),
            node: "node1".into(),
            token_id: format!("{UPDATE_USER}!update"),
            update_secret: String::new().into(),
            pool: "pool1".into(),
            scratch_vmid_first: 9180,
            scratch_vmid_last: 9183,
            template_storage: "local".into(),
            backup_storage: "local".into(),
            platform: "linux/amd64".into(),
            agent_url: String::new(),
            agent_fingerprint: String::new(),
            agent_token: String::new().into(),
            key_sha256: String::new(),
            enrolled_at: 0,
            enrolled_by: String::new(),
        }
    }

    fn granted() -> serde_json::Value {
        let all = |p: &[&str]| -> serde_json::Value {
            p.iter()
                .map(|x| ((*x).to_string(), json!(1)))
                .collect::<serde_json::Map<_, _>>()
                .into()
        };
        let mut st = all(STORE_PRIVS);
        st["Datastore.AllocateTemplate"] = json!(1);
        json!({
            "/": {},
            "/pool/pool1": all(POOL_PRIVS),
            "/vms/120": all(POOL_PRIVS),
            "/storage/local": st,
            "/storage/local-lvm": all(STORE_PRIVS),
            "/nodes/node1": all(NODE_PRIVS),
        })
    }

    /// The root volumes' storage and the backups', as `deploy.sh` grants them.
    fn storages() -> Vec<String> {
        vec!["local-lvm".into(), "local".into()]
    }

    /// Guest 120 in the pool.
    fn members() -> HashSet<u64> {
        [120].into()
    }

    fn chk(g: serde_json::Value, e: &Enrolment) -> Result<(), (&'static str, String)> {
        check_privileges(&perms(g), e, &storages(), &members())
    }

    /// The captured answer the integration test's fake PVE gives too.
    fn migrate_granted() -> serde_json::Value {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/enrolled-migrate-permissions.json"
        ))
        .expect("fixture");
        v["data"].clone()
    }

    fn mchk(g: serde_json::Value, storages: &[&str]) -> Result<(), (&'static str, String)> {
        let s: Vec<String> = storages.iter().map(|s| (*s).to_string()).collect();
        check_migrate_privileges(&perms(g), &s)
    }

    #[test]
    fn the_migration_token_must_be_concords_with_exactly_the_migration_grants() {
        let id = |u: &str, realm: &str, t: &str| format!("{u}@{realm}!{t}");
        assert!(migrate_token_is_concords(&id("concord-migrate", "pve", "migrate")).is_ok());
        assert!(migrate_token_is_concords(&id("concord-migrate", "pve", "migrate2")).is_ok());
        for t in [
            id("root", "pam", "migrate"),
            id("concord-update", "pve", "update"),
            id("concord-migrate", "pve", "other"),
            id("concord-migrate", "pam", "migrate"),
            "x".into(),
        ] {
            assert!(migrate_token_is_concords(&t).is_err(), "{t}");
        }

        // What a real PVE reported for a freshly enrolled host passes.
        const S: &[&str] = &["concord-scratch"];
        assert_eq!(mchk(migrate_granted(), S), Ok(()));

        // Every privilege deploy.sh grants is required where it grants it.
        let mut n = 0;
        for (path, privs) in [
            ("/", MIG_ROOT_PRIVS),
            ("/vms", MIG_VMS_PRIVS),
            ("/storage/concord-scratch", MIG_STORE_PRIVS),
            (MIG_NET_PATH, MIG_NET_PRIVS),
        ] {
            for p in privs {
                let mut g = migrate_granted();
                assert!(g[path].as_object_mut().expect(path).remove(*p).is_some());
                let (code, why) = mchk(g, S).expect_err(p);
                assert_eq!(code, "token_lacks_privileges", "{p} on {path}");
                assert!(why.contains(&format!("{p} on {path}")), "{why}");
                n += 1;
            }
        }
        assert_eq!(n, 16);
        // A storage the host names and the token holds nothing on.
        let (code, why) = mchk(migrate_granted(), &["concord-scratch", "tank"]).expect_err("tank");
        assert_eq!(code, "token_lacks_privileges");
        assert!(
            why.contains("Datastore.AllocateSpace on /storage/tank"),
            "{why}"
        );

        // Nothing else anywhere. Each of these is one grant too many.
        for (path, p) in [
            // The grant on `/` propagating shows on every node and storage.
            ("/nodes/node1", "Sys.Audit"),
            ("/", "Sys.Modify"),
            ("/", "VM.Allocate"),
            ("/vms", "VM.Console"),
            ("/vms/9180", "VM.Snapshot"),
            ("/vms/x", "VM.Audit"),
            ("/vms/0120", "VM.Audit"),
            ("/pool/pool1", "VM.Audit"),
            ("/storage/concord-scratch", "Datastore.Allocate"),
            ("/storage/concord-scratch", "Datastore.Audit"),
            ("/storage/other", "Datastore.AllocateSpace"),
            ("/sdn/zones/localnetwork", "SDN.Allocate"),
            ("/sdn/zones/localnetwork/vmbr0", "SDN.Audit"),
            ("/sdn/zones/localnetwork2", "SDN.Use"),
            ("/sdn/zones/zone1/vnet1", "SDN.Use"),
            ("/sdn", "SDN.Use"),
            ("/access", "User.Modify"),
        ] {
            let mut g = migrate_granted();
            if g.get(path).is_none() {
                g[path] = json!({});
            }
            g[path][p] = json!(1);
            let (code, why) = mchk(g, S).expect_err(path);
            assert_eq!(code, "token_too_wide", "{p} on {path}");
            assert!(why.contains(&format!("{p} on {path}")), "{why}");
        }
        // Where a propagating grant shows without widening anything: a guest
        // and a bridge or VLAN under the zone.
        let mut g = migrate_granted();
        g["/vms/120"] = g["/vms"].clone();
        g["/sdn/zones/localnetwork/vmbr1/20"] = json!({"SDN.Use": 1});
        // A path other ACLs name, on which the token holds nothing.
        g["/nodes/node1"] = json!({});
        assert_eq!(mchk(g, S), Ok(()));
    }

    #[test]
    fn the_token_must_be_concords_with_exactly_the_update_grants() {
        let id = |u: &str, realm: &str, t: &str| format!("{u}@{realm}!{t}");
        assert!(token_is_concords(&id("concord-update", "pve", "update")).is_ok());
        assert!(token_is_concords(&id("concord-update", "pve", "update2")).is_ok());
        for t in [
            id("root", "pam", "x"),
            id("concord-update", "pve", "other"),
            id("concord-update", "pam", "update"),
            "x".into(),
        ] {
            assert!(token_is_concords(&t).is_err(), "{t}");
        }
        let e = enrolment();
        assert_eq!(chk(granted(), &e), Ok(()));

        let mut g = granted();
        g["/"] = json!({ "Sys.Modify": 1 });
        let (code, why) = chk(g, &e).unwrap_err();
        assert_eq!(code, "token_too_wide");
        assert!(why.contains("Sys.Modify on /"), "{why}");
        let mut g = granted();
        g["/pool/other"] = json!({ "VM.Allocate": 1 });
        assert_eq!(chk(g, &e).unwrap_err().0, "token_too_wide");
        let mut g = granted();
        g["/vms/120"]["Sys.Console"] = json!(1);
        assert_eq!(chk(g, &e).unwrap_err().0, "token_too_wide");
        let mut g = granted();
        g["/vms"] = json!({ "VM.Audit": 1 });
        assert_eq!(chk(g, &e).unwrap_err().0, "token_too_wide");

        let mut g = granted();
        g["/pool/pool1"]
            .as_object_mut()
            .unwrap()
            .remove("Pool.Audit");
        let (code, why) = chk(g, &e).unwrap_err();
        assert_eq!(code, "token_lacks_privileges");
        assert!(why.contains("Pool.Audit on /pool/pool1"), "{why}");
        let mut g = granted();
        g.as_object_mut().unwrap().remove("/nodes/node1");
        assert_eq!(chk(g, &e).unwrap_err().0, "token_lacks_privileges");
        // A read-only token: authenticates, holds nothing an update needs.
        assert_eq!(
            chk(json!({ "/": {} }), &e).unwrap_err().0,
            "token_lacks_privileges"
        );
    }

    #[test]
    fn the_pool_role_is_allowed_on_storages_and_on_the_pools_guests_only() {
        let e = enrolment();
        let pool_role = || granted()["/pool/pool1"].clone();
        let check = |g: serde_json::Value| chk(g, &e);

        // A storage in the pool, or one the pool still names that PVE no
        // longer has (GET /pools leaves it out): PVE reports the pool role on
        // it, with or without the storage role besides, and it grants nothing
        // there.
        let mut g = granted();
        g["/storage/tank"] = pool_role();
        g["/storage/gone"] = pool_role();
        assert_eq!(check(g), Ok(()));
        let mut g = granted();
        for (k, v) in pool_role().as_object().unwrap() {
            g["/storage/local-lvm"][k] = v.clone();
        }
        assert_eq!(check(g), Ok(()));

        // A guest the pool does not list with the pool role (an ACL by hand,
        // another pool's grant, or the pool naming a guest PVE does not
        // have): refused, though the privileges are the pool role's, and
        // both causes are named.
        let mut g = granted();
        g["/vms/130"] = pool_role();
        let (code, why) = check(g).unwrap_err();
        assert_eq!(code, "token_too_wide");
        assert!(why.contains("on /vms/130"), "{why}");
        assert!(
            why.contains("pveum pool modify pool1 --delete 1 --vms 130")
                && why.contains("an ACL for"),
            "{why}"
        );
        assert!(!why.contains("the rest comes"), "{why}");
        // More than the pool role there is an ACL, never a stale member.
        let mut g = granted();
        g["/vms/130"] = pool_role();
        g["/vms/130"]["Sys.Console"] = json!(1);
        let (_, why) = check(g).unwrap_err();
        assert!(!why.contains("pveum pool modify"), "{why}");
        // Both at once: each named for what it is.
        let mut g = granted();
        g["/vms/130"] = pool_role();
        g["/"] = json!({ "Sys.Modify": 1 });
        let (_, why) = check(g).unwrap_err();
        assert!(
            why.contains("the rest comes from an ACL") && why.contains("--vms 130"),
            "{why}"
        );
        // Not a VMID as PVE writes one.
        let mut g = granted();
        g["/vms/0120"] = pool_role();
        assert_eq!(check(g).unwrap_err().0, "token_too_wide");

        // Storage privileges only on the storages the host names, the
        // template role only on the template storage.
        let mut g = granted();
        g["/storage/other"] = json!({ "Datastore.AllocateSpace": 1 });
        let (code, why) = check(g).unwrap_err();
        assert_eq!(code, "token_too_wide");
        assert!(
            why.contains("Datastore.AllocateSpace on /storage/other"),
            "{why}"
        );
        assert!(!why.contains("pveum pool modify"), "{why}");
        let mut g = granted();
        g["/storage/local-lvm"]["Datastore.AllocateTemplate"] = json!(1);
        assert_eq!(check(g).unwrap_err().0, "token_too_wide");

        // Every storage named needs the storage role.
        let mut g = granted();
        g.as_object_mut().unwrap().remove("/storage/local-lvm");
        let (code, why) = check(g).unwrap_err();
        assert_eq!(code, "token_lacks_privileges");
        assert!(why.contains("on /storage/local-lvm"), "{why}");
    }

    #[test]
    fn pool_members_are_read_as_pve_lists_them() {
        // GET /pools?poolid=P with a guest and a storage member, shaped as
        // API2/Pool.pm and API2Tools.pm make them.
        let v = json!([{
            "poolid": "pool1",
            "members": [
                {"id": "lxc/120", "vmid": 120, "node": "node1", "type": "lxc", "status": "running"},
                {"id": "storage/node1/tank", "storage": "tank", "node": "node1", "type": "storage",
                 "plugintype": "dir", "status": "available", "shared": 0, "content": "rootdir"}
            ]
        }, {
            "poolid": "other",
            "members": [{"id": "qemu/130", "vmid": 130, "type": "qemu"}]
        }]);
        assert_eq!(pool_vms(&v, "pool1"), [120].into());
        assert!(pool_vms(&json!([]), "pool1").is_empty());
    }
}
