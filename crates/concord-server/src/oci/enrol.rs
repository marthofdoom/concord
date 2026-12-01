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
//! Why a code and not an admin's login typed on the host: the code can do one
//! thing, for one named host, once, for a few minutes, and is worth nothing
//! afterwards; a password typed on a host would be every power an admin has,
//! for as long as it is valid, wherever it is reused, and would pass through
//! the host's shell, where whatever watches root's terminal sees it.
//!
//! The host keeps a key of its own (the server keeps its hash) to remove its
//! enrolment again when it unenrols.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use concord_config::HostConfig;
use concord_harness::HarnessConfig;
use concord_oci::update::{BindAgent, HttpAgent};
use concord_pve::{ApiToken, Fingerprint, HttpPveClient, Method, PveApi, Secret};
use concord_store::Enrolment;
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
/// Wrong codes or keys, from anywhere, before the endpoint pauses.
const MAX_FAILURES: u32 = 20;
const FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// Each check of what the host sent, made from the server's network.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(10);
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
    failures: std::sync::Mutex<Option<(Instant, u32)>>,
    /// One enrolment change at a time.
    change: tokio::sync::Mutex<()>,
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

impl Codes {
    /// `None` while the endpoint pauses after too many wrong codes or keys.
    fn open(&self) -> bool {
        match *lock(&self.failures) {
            Some((since, n)) => since.elapsed() >= FAILURE_WINDOW || n < MAX_FAILURES,
            None => true,
        }
    }

    fn failed(&self) {
        let mut f = lock(&self.failures);
        *f = match *f {
            Some((since, n)) if since.elapsed() < FAILURE_WINDOW => Some((since, n + 1)),
            _ => Some((Instant::now(), 1)),
        };
    }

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

    /// Why an enrolment of `host` must not change now: a job of the host's
    /// is running, or an update of a guest on `node` is in flight or awaits
    /// commit. Its journal, parked and protected lists stay valid either
    /// way, but swapping the token or agent under it is not something to
    /// find out about later.
    fn busy(&self, host: &str, node: &str) -> Option<String> {
        if let Some(((_, vmid), job)) = lock(&self.active)
            .iter()
            .find(|((h, _), j)| h == host && !super::is_claim(j))
        {
            return Some(format!("job {job} is running for guest {vmid}"));
        }
        journals(&self.settings.journal_dir)
            .into_iter()
            .find(|(n, _, _)| n == node)
            .map(|(_, vmid, _)| {
                format!(
                    "the update of guest {vmid} is in progress or awaits commit; finish it first"
                )
            })
    }

    /// The updater an enrolment gives, without checking that its
    /// credentials work.
    async fn updater_for(&self, e: &Enrolment) -> Result<Updater, String> {
        let h = self
            .host_config(&e.host)
            .ok_or_else(|| format!("{} is not a configured host", e.host))?;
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
        if !force {
            if let Some(why) = self.busy(host, node) {
                return Err(Box::new(coded(
                    StatusCode::CONFLICT,
                    "update_in_progress",
                    why,
                )));
            }
        }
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
    platform: String,
    agent_url: String,
    agent_fingerprint: String,
    agent_token: Zeroizing<String>,
    /// The host keeps it to remove this enrolment; the server, its hash.
    key: Zeroizing<String>,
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
    if ApiToken::parse_full_id(&c.token_id).is_err() {
        return Err(Box::new(bad("`token_id` is not USER@REALM!TOKENID")));
    }
    let (f, l) = (c.scratch_vmid_first, c.scratch_vmid_last);
    if f < 100 || f > l || l - f >= MAX_SCRATCH {
        return Err(Box::new(bad(format!(
            "the scratch VMIDs must be ascending, from 100 up, and at most {MAX_SCRATCH} wide"
        ))));
    }
    // PVE makes token secrets as UUIDs, and the client takes nothing else.
    let uuid = c.update_secret.len() == 36
        && c.update_secret.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    if !uuid {
        return Err(Box::new(bad("`update_secret` is not a PVE token secret")));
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
    if !oci.enrol.open() {
        return coded(
            StatusCode::TOO_MANY_REQUESTS,
            "throttled",
            "too many wrong codes or keys; try again in a minute",
        );
    }
    let c: ClaimBody = match parse(&raw) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let Some((key, code)) = oci.enrol.take(&c.code) else {
        oci.enrol.failed();
        tracing::warn!(from = ?from, "enrolment refused: a wrong, used or expired code");
        return coded(
            StatusCode::UNAUTHORIZED,
            "bad_code",
            "the enrolment code is wrong, used or expired; make a new one in Concord",
        );
    };
    let host = code.host.clone();
    let by = code.by.clone();
    match enrol(&oci, &host, &by, c).await {
        Ok(replaced) => {
            tracing::info!(target: "audit", user = %by, action = "enrol", %host, from = ?from, replaced, "enrol");
            Json(json!({
                "host": host,
                "updates_enabled": true,
                "source": UpdatesFrom::Enrolled,
                "replaced": replaced,
            }))
            .into_response()
        }
        Err(r) => {
            // A refusal for what the host sent leaves the code usable, so a
            // corrected run needs no new one.
            oci.enrol.give_back(key, code);
            tracing::warn!(%host, from = ?from, status = %r.status(), "enrolment refused");
            *r
        }
    }
}

/// `Ok(true)` when an earlier enrolment of the host was replaced.
async fn enrol(oci: &Oci, host: &str, by: &str, c: ClaimBody) -> Result<bool, Rej> {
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
    if let Some(n) = snap
        .hosts
        .iter()
        .find(|x| x.name == host)
        .and_then(|x| x.node.as_deref())
    {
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
    }
    let before = oci
        .store
        .enrolment(host)
        .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if before.is_some() {
        if let Some(why) = oci.busy(host, &c.node) {
            return Err(Box::new(coded(
                StatusCode::CONFLICT,
                "update_in_progress",
                why,
            )));
        }
    }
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
    let updater = oci
        .updater_for(&e)
        .await
        .map_err(|why| refused("refused", why))?;
    verify(h, &e).await?;
    oci.store
        .put_enrolment(&e)
        .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Some(slot) = oci.slot(host) {
        *lock(&slot.state) = super::Slot {
            updates: Ok(Arc::new(updater)),
            from: UpdatesFrom::Enrolled,
        };
    }
    Ok(before.is_some())
}

/// Both credentials work from where the server runs: the update token at
/// the address and pin the server has for the host, and the agent at the URL
/// the host gave.
async fn verify(h: &HostConfig, e: &Enrolment) -> Result<(), Rej> {
    let refused = |code: &str, why: String| coded(StatusCode::UNPROCESSABLE_ENTITY, code, why);
    let pve = HttpPveClient::new(
        h.api_url.clone(),
        token(e).map_err(|w| refused("refused", w))?,
        h.fingerprint,
        VERIFY_TIMEOUT,
    )
    .map_err(|w| refused("refused", w.to_string()))?;
    pve.request(Method::Get, "/version", &[])
        .await
        .map_err(|w| {
            refused(
                "token_refused",
                format!(
                    "the server could not use the update token at {}: {w}",
                    h.api_url
                ),
            )
        })?;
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseBody {
    host: String,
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
    if !oci.enrol.open() {
        return coded(
            StatusCode::TOO_MANY_REQUESTS,
            "throttled",
            "too many wrong codes or keys; try again in a minute",
        );
    }
    let b: ReleaseBody = match parse(&raw) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let _one = oci.enrol.change.lock().await;
    let e = match oci.store.enrolment(&b.host) {
        Ok(e) => e,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    // A host that is not enrolled and a wrong key get the same answer.
    let matches = key_ok(&b.key)
        && e.as_ref().is_some_and(|e| {
            same(
                hex(&sha256(&b.key.to_ascii_lowercase())).as_bytes(),
                e.key_sha256.as_bytes(),
            )
        });
    let Some(e) = e.filter(|_| matches) else {
        oci.enrol.failed();
        tracing::warn!(host = %b.host, from = ?from, "unenrolment refused: no enrolment with this key");
        return coded(
            StatusCode::UNAUTHORIZED,
            "bad_key",
            "this server holds no enrolment of that host with this key",
        );
    };
    if let Err(r) = oci.unenrol(&b.host, &e.node, b.force) {
        return *r;
    }
    tracing::info!(target: "audit", user = "host", action = "unenrol", host = %b.host, from = ?from, force = b.force, "enrol");
    Json(json!({ "host": b.host, "removed": true })).into_response()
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
    fn too_many_failures_pause_the_endpoint() {
        let s = Codes::default();
        for _ in 0..MAX_FAILURES {
            assert!(s.open());
            s.failed();
        }
        assert!(!s.open());
    }
}
