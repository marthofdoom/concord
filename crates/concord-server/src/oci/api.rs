//! The OCI and jobs routes. They are merged behind the API gate, which has
//! already refused every write that is not an admin's (and every session
//! write without the CSRF header); each write here is also audited.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use concord_core::agent::bind_source;
use concord_inventory::EstateSnapshot;
use concord_oci::update::{self, journal_path, UpdateError};
use concord_oci::{DeployedImage, Digest, ImageRef};
use concord_store::{BindClass, Event, Imported, Job};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::jobs::{Kind, StartError, UpdateRequest};
use super::{mounts, now, read_config, GuestView, Oci, Updater};
use crate::users::Role;
use crate::{error, not_supported, Identity};

/// A dry run reads the guest, its storages, the registry and the host
/// agent, which may size the configuration binds. The request layer allows
/// it [`crate::PLAN_REQUEST_TIMEOUT`]; this ends it a little sooner, with an
/// answer.
const PLAN_LIMIT: Duration = Duration::from_secs(280);
/// The most recent jobs listed without `active=1`.
const RECENT_JOBS: usize = 50;
const HISTORY: usize = 200;

pub fn routes(oci: Arc<Oci>) -> Router {
    Router::new()
        .route("/api/v1/oci", get(list))
        .route("/api/v1/oci/import", post(import))
        .route("/api/v1/oci/{host}/{vmid}", get(detail))
        .route("/api/v1/oci/{host}/{vmid}/adopt", post(adopt))
        .route("/api/v1/oci/{host}/{vmid}/binds", post(binds))
        .route("/api/v1/oci/{host}/{vmid}/plan", post(plan))
        .route("/api/v1/oci/{host}/{vmid}/{action}", post(action))
        .route("/api/v1/jobs", get(jobs))
        .route("/api/v1/jobs/{id}", get(job))
        .merge(super::enrol::routes())
        .with_state(oci)
}

fn coded(status: StatusCode, code: &str, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into(), "code": code }))).into_response()
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "OCI request failed");
    error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

fn snapshot(oci: &Oci) -> Result<Arc<EstateSnapshot>, Rej> {
    oci.inventory.current().ok_or_else(|| {
        Box::new(coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "starting",
            "inventory has not completed its first cycle",
        ))
    })
}

/// The body as `T`; an empty body (or `null`) is `T`'s default. Positions
/// only: the parser's text can quote what was sent.
fn body<T: DeserializeOwned + Default>(b: &Bytes) -> Result<T, Rej> {
    let text = b.trim_ascii();
    if text.is_empty() || text == b"null" {
        return Ok(T::default());
    }
    serde_json::from_slice(b).map_err(|e| {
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

fn guest_path(oci: &Oci, host: &str, vmid: &str) -> Result<u32, Rej> {
    if !oci.knows(host) {
        return Err(Box::new(error(StatusCode::NOT_FOUND, "no such host")));
    }
    // Before anything else about the guest: the reason is the answer, not "no such guest".
    if oci.is_appliance(host) {
        return Err(Box::new(not_supported(format!(
            "{host} is an appliance: OCI updates are not supported on it"
        ))));
    }
    vmid.parse::<u32>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| Box::new(error(StatusCode::BAD_REQUEST, "the VMID must be a number")))
}

fn updater(oci: &Oci, host: &str) -> Result<Arc<Updater>, Rej> {
    match oci.updates(host) {
        Some(Ok(u)) => Ok(u),
        Some(Err(why)) => Err(Box::new(coded(
            StatusCode::CONFLICT,
            "updates_disabled",
            format!("updates are off on {host}: {why}"),
        ))),
        None => Err(Box::new(error(StatusCode::NOT_FOUND, "no such host"))),
    }
}

fn node(oci: &Oci, host: &str, vmid: u32) -> Result<String, Rej> {
    let snap = snapshot(oci)?;
    Oci::node_of(&snap, host, vmid).ok_or_else(|| {
        Box::new(coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "host_unknown",
            "the host has not answered the inventory yet, so its node is not known",
        ))
    })
}

fn busy(job: &str) -> Response {
    let (error, job) = if job == super::ENROLLING {
        (
            "the host's enrolment is being changed; try again shortly",
            None,
        )
    } else if super::is_claim(job) {
        (
            "another change to this guest is being made; try again",
            None,
        )
    } else {
        ("a job is already running for this guest", Some(job))
    };
    (
        StatusCode::CONFLICT,
        Json(json!({ "error": error, "code": "busy", "job": job })),
    )
        .into_response()
}

/// Another purpose or instance holds the guest's lease.
fn leased(l: &crate::leases::LeaseView) -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({
            "error": format!("this guest is held for {} by {}", l.purpose, l.instance),
            "code": "busy",
            "job": null,
            "lease": l,
        })),
    )
        .into_response()
}

/// The gate already allows writes to admins only; asked again here so a
/// route merged some other way cannot write for a read-only caller.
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

fn audit(who: &Identity, action: &str, host: &str, vmid: u32, detail: &str) {
    tracing::info!(target: "audit", user = %who.user, action, %host, vmid, detail, "oci");
}

/// A refusal made before a handler's work; boxed to keep `Result` small.
type Rej = Box<Response>;

macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
}

async fn list(State(oci): State<Arc<Oci>>) -> Response {
    let snap = tri!(snapshot(&oci));
    match oci.guests(&snap).await {
        Ok(g) => Json(json!({ "hosts": oci.host_views(), "guests": g })).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Serialize)]
struct HistoryView {
    at: u64,
    kind: String,
    result: String,
    detail: String,
}

#[derive(Serialize)]
struct DetailView {
    #[serde(flatten)]
    guest: GuestView,
    history: Vec<HistoryView>,
}

async fn detail(
    State(oci): State<Arc<Oci>>,
    Path((host, vmid)): Path<(String, String)>,
) -> Response {
    let vmid = tri!(guest_path(&oci, &host, &vmid));
    let snap = tri!(snapshot(&oci));
    let guest = match oci.guest(&snap, &host, vmid).await {
        Ok(Some(g)) => g,
        Ok(None) => return error(StatusCode::NOT_FOUND, "no such guest"),
        Err(e) => return internal(e),
    };
    let history = match oci.store.events(&host, vmid, HISTORY) {
        Ok(h) => h
            .into_iter()
            .map(|e| HistoryView {
                at: e.at,
                kind: e.kind,
                result: e.result,
                detail: e.detail,
            })
            .collect(),
        Err(e) => return internal(e),
    };
    Json(DetailView { guest, history }).into_response()
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AdoptBody {
    reference: String,
    digest: Option<String>,
}

fn parse_ref(reference: &str, digest: Option<&str>) -> Result<ImageRef, Rej> {
    let bad = |m: String| Box::new(error(StatusCode::BAD_REQUEST, m));
    let mut r: ImageRef = reference
        .parse()
        .map_err(|e: concord_oci::ReferenceError| bad(format!("reference: {e}")))?;
    if let Some(d) = digest {
        let d: Digest = d
            .parse()
            .map_err(|e: concord_oci::ReferenceError| bad(format!("digest: {e}")))?;
        if r.digest.as_ref().is_some_and(|x| *x != d) {
            return Err(bad(
                "the reference carries another digest than `digest`".into()
            ));
        }
        r.digest = Some(d);
    }
    Ok(r)
}

/// The update token sees a guest only through its pool and cannot put one
/// there (that needs root, once: `deploy.sh --enroll --add-guest`), so the
/// pool's members are read from PVE rather than inferred from what the token
/// can see.
async fn require_in_pool(u: &Updater, vmid: u32) -> Result<(), String> {
    let pools = match u
        .api
        .request(
            concord_pve::Method::Get,
            "/pools",
            &[("poolid", u.pool.clone())],
        )
        .await
    {
        Ok(v) => v,
        Err(concord_pve::PveError::Http { status: 403, .. }) => {
            return Err(format!(
                "the update token cannot read the members of pool {} (no Pool.Audit there); on the host, as root, run `bash ./deploy.sh --enroll` from the release directory, which adds it",
                u.pool
            ))
        }
        Err(e) => return Err(format!("reading pool {}: {e}", u.pool)),
    };
    let found = pools
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p.get("poolid").and_then(Value::as_str) == Some(u.pool.as_str()))
        .filter_map(|p| p.get("members").and_then(Value::as_array))
        .flatten()
        .any(|m| m.get("vmid").and_then(Value::as_u64) == Some(u64::from(vmid)));
    if found {
        Ok(())
    } else {
        Err(format!(
            "guest {vmid} is not in pool {}, so the update token cannot update it; on the host, as root, run `bash ./deploy.sh --enroll --add-guest {vmid}`",
            u.pool
        ))
    }
}

async fn adopt(
    State(oci): State<Arc<Oci>>,
    Extension(who): Extension<Identity>,
    Path((host, vmid)): Path<(String, String)>,
    raw: Bytes,
) -> Response {
    tri!(admin(&who));
    let vmid = tri!(guest_path(&oci, &host, &vmid));
    let b: AdoptBody = tri!(body(&raw));
    if b.reference.is_empty() {
        return error(StatusCode::BAD_REQUEST, "`reference` is required");
    }
    let r = tri!(parse_ref(&b.reference, b.digest.as_deref()));
    let u = tri!(updater(&oci, &host));
    let node = tri!(node(&oci, &host, vmid));
    let _claim = match oci.claim(&host, vmid, super::CLAIMS[0]) {
        Ok(c) => c,
        Err(j) => return busy(&j),
    };
    if u.check_pool {
        if let Err(why) = require_in_pool(&u, vmid).await {
            return coded(StatusCode::CONFLICT, "refused", why);
        }
    }
    let o = match oci.options(&host, &u, &node, vmid) {
        Ok(o) => o,
        Err(why) => return coded(StatusCode::CONFLICT, "refused", why),
    };
    // This request is the confirmation that a tag alone needs.
    let a = match update::adopt(u.api.as_ref(), oci.resolver.as_ref(), &o, &r, true).await {
        Ok(a) => a,
        Err(UpdateError::Refused(why)) => {
            return coded(StatusCode::CONFLICT, "refused", why.join("; "))
        }
        Err(e) => return error(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    let by = if r.digest.is_some() {
        "by digest"
    } else {
        "by what the tag resolves to now"
    };
    let mut detail = format!(
        "adopted {} at {} ({by})",
        a.image.reference, a.image.platform_digest
    );
    if let Some(old) = &a.replaces {
        detail.push_str(&format!("; replaces {}", old.platform_digest));
    }
    for w in &a.warnings {
        detail.push_str(&format!("; warning: {w}"));
    }
    let ev = event(&host, vmid, "adopt", true, &detail, &who);
    if let Err(e) = oci.store.add_event(&ev) {
        return internal(e);
    }
    audit(&who, "adopt", &host, vmid, &detail);
    Json(json!({
        "recorded": a.recorded,
        "reference": a.image.reference,
        "platform_digest": a.image.platform_digest.to_string(),
        "warnings": a.warnings,
        "replaces": a.replaces.as_ref().map(|i| i.platform_digest.to_string()),
    }))
    .into_response()
}

fn event(host: &str, vmid: u32, kind: &str, ok: bool, detail: &str, who: &Identity) -> Event {
    Event {
        host: host.into(),
        vmid,
        at: now(),
        kind: kind.into(),
        result: if ok { "ok" } else { "failed" }.into(),
        detail: detail.into(),
        backup: None,
        parked: None,
        error: None,
        job: None,
        user: Some(who.user.clone()),
    }
}

async fn binds(
    State(oci): State<Arc<Oci>>,
    Extension(who): Extension<Identity>,
    Path((host, vmid)): Path<(String, String)>,
    raw: Bytes,
) -> Response {
    tri!(admin(&who));
    let vmid = tri!(guest_path(&oci, &host, &vmid));
    let b: BTreeMap<String, String> = tri!(body(&raw));
    if b.is_empty() {
        return error(
            StatusCode::BAD_REQUEST,
            "name at least one bind: {\"mpN\": \"config\"|\"bulk\"}",
        );
    }
    let snap = tri!(snapshot(&oci));
    let node = tri!(node(&oci, &host, vmid));
    let _claim = match oci.claim(&host, vmid, super::CLAIMS[1]) {
        Ok(c) => c,
        Err(j) => return busy(&j),
    };
    // What the guest mounts now, read with the update token where there is
    // one: the inventory's copy may be a poll old, or withheld.
    let config = match oci.updates(&host) {
        Some(Ok(u)) => match read_config(u.api.as_ref(), &node, vmid).await {
            Ok(c) => Some(c),
            Err(e) => {
                return error(
                    StatusCode::BAD_GATEWAY,
                    format!("reading the guest's config: {e}"),
                )
            }
        },
        _ => snap
            .hosts
            .iter()
            .find(|h| h.name == host)
            .and_then(|h| h.guests.iter().find(|g| g.vmid == vmid))
            .and_then(|g| g.config.clone()),
    };
    let Some(config) = config else {
        return coded(
            StatusCode::CONFLICT,
            "config_hidden",
            "the guest's config is not visible to Concord, so its binds cannot be named",
        );
    };
    let current = mounts(&config);
    let mut set = Vec::new();
    for (mp, class) in &b {
        let Some(m) = current.iter().find(|m| m.mp == *mp) else {
            return error(
                StatusCode::BAD_REQUEST,
                format!("{mp} is not a bind mount of the guest"),
            );
        };
        if m.read_only {
            return error(
                StatusCode::BAD_REQUEST,
                format!("{mp} is mounted read-only and needs no class"),
            );
        }
        let Some(c) = BindClass::parse(class) else {
            return error(
                StatusCode::BAD_REQUEST,
                format!("{mp}: the class is `config` or `bulk`"),
            );
        };
        set.push((mp.clone(), bind_source(&m.source).to_string(), c));
    }
    let detail = set
        .iter()
        .map(|(mp, src, c)| format!("{mp} ({src}) {}", c.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    let ev = event(&host, vmid, "binds", true, &detail, &who);
    if let Err(e) = oci.store.set_bind_classes(&host, vmid, &set, &ev) {
        return internal(e);
    }
    super::lock(&oci.facts).remove(&(host.clone(), vmid));
    audit(&who, "binds", &host, vmid, &detail);
    drop(_claim);
    match oci.guest(&snap, &host, vmid).await {
        Ok(Some(g)) => Json(g).into_response(),
        Ok(None) => error(StatusCode::NOT_FOUND, "no such guest"),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct UpdateBody {
    /// Follow this reference instead of the recorded one.
    to: Option<String>,
    /// Rely on a backup of the guest this recent instead of taking one.
    reuse_backup_hours: Option<u64>,
    /// Take the new image's entrypoint and environment as they are when the
    /// old image's config cannot be fetched.
    #[serde(default)]
    accept_image_defaults: bool,
}

impl UpdateBody {
    fn request(&self) -> Result<UpdateRequest, Rej> {
        let to = match &self.to {
            Some(t) => Some(parse_ref(t, None)?),
            None => None,
        };
        Ok(UpdateRequest {
            to,
            reuse_backup_hours: self.reuse_backup_hours,
            accept_image_defaults: self.accept_image_defaults,
        })
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct NoBody {}

async fn plan(
    State(oci): State<Arc<Oci>>,
    Extension(who): Extension<Identity>,
    Path((host, vmid)): Path<(String, String)>,
    raw: Bytes,
) -> Response {
    tri!(admin(&who));
    let vmid = tri!(guest_path(&oci, &host, &vmid));
    let b: UpdateBody = tri!(body(&raw));
    let req = tri!(b.request());
    let u = tri!(updater(&oci, &host));
    let node = tri!(node(&oci, &host, vmid));
    let refused = |r: Vec<String>| Json(json!({ "ok": false, "refusals": r, "steps": [] }));
    let mut o = match oci.options(&host, &u, &node, vmid) {
        Ok(o) => o,
        Err(why) => return refused(vec![why]).into_response(),
    };
    o.reference = req.to;
    o.reuse_backup = req
        .reuse_backup_hours
        .map(|h| Duration::from_secs(h.saturating_mul(3600)));
    o.accept_image_defaults = req.accept_image_defaults;
    audit(&who, "plan", &host, vmid, "dry run");
    let run = update::preflight(u.api.as_ref(), oci.resolver.as_ref(), &o);
    match tokio::time::timeout(PLAN_LIMIT, run).await {
        Ok(Ok(p)) => {
            Json(json!({ "ok": true, "refusals": [], "steps": p.summary() })).into_response()
        }
        Ok(Err(UpdateError::Refused(r))) => refused(r).into_response(),
        // Not a refusal of the update, but no plan either; said in the same
        // shape so a client has one thing to show.
        Ok(Err(e)) => refused(vec![e.to_string()]).into_response(),
        Err(_) => refused(vec![format!(
            "the dry run took longer than {} s; try again, or see the server log",
            PLAN_LIMIT.as_secs()
        )])
        .into_response(),
    }
}

/// What PVE shows of a change to the guest that this instance is not
/// making. The job map, the journal and the engine's lock all live in this
/// instance's state directory, so another Concord instance with this host's
/// `[hosts.updates]`, or `concordctl --target` with its own journal, is
/// invisible to them until one instance is active and the rest dormant
/// (CON-16 to CON-18).
/// Two traces of such a run are in PVE: the guest's `lock` (its backup, a
/// move) and a scratch container carrying the marker for this guest. Neither
/// covers the swap, the restart or an update awaiting commit elsewhere, so
/// this narrows the overlap and the rule in DEPLOY ("one instance per host's
/// updates") still holds. A scratch container left by an abandoned run counts
/// too: the update would otherwise start beside it.
async fn elsewhere(
    u: &Updater,
    node: &str,
    vmid: u32,
) -> Result<Option<String>, concord_pve::PveError> {
    use concord_pve::Method;
    let lxc = |rest: &[&str]| {
        let mut p = format!("/nodes/{node}/lxc");
        for r in rest {
            p.push('/');
            p.push_str(r);
        }
        p
    };
    let id = vmid.to_string();
    let cfg = u
        .api
        .request(Method::Get, &lxc(&[&id, "config"]), &[])
        .await?;
    if let Some(lock) = cfg.get("lock").and_then(Value::as_str) {
        return Ok(Some(format!(
            "guest {vmid} is locked ({lock}) by a task this Concord is not running: a backup, or an update from another Concord instance or concordctl; try again once it ends"
        )));
    }
    let marker = update::scratch_marker(node, vmid);
    let list = u.api.request(Method::Get, &lxc(&[]), &[]).await?;
    let scratch = list
        .as_array()
        .into_iter()
        .flatten()
        // As the inventory reads it: PVE has sent the VMID as a number and as
        // a string.
        .filter_map(|c| match c.get("vmid")? {
            Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
            Value::String(t) => t.parse().ok(),
            _ => None,
        })
        .filter(|v| u.scratch.contains(v));
    for s in scratch {
        let c = u
            .api
            .request(Method::Get, &lxc(&[&s.to_string(), "config"]), &[])
            .await?;
        if c.get("description").and_then(Value::as_str).map(str::trim) == Some(marker.as_str()) {
            return Ok(Some(format!(
                "scratch container {s} was made for an update of guest {vmid} that this Concord holds no journal of: another Concord instance or concordctl is updating it, or a run was abandoned (recover it where it ran, or delete {s} if that run is gone)"
            )));
        }
    }
    Ok(None)
}

async fn action(
    State(oci): State<Arc<Oci>>,
    Extension(who): Extension<Identity>,
    Path((host, vmid, action)): Path<(String, String, String)>,
    raw: Bytes,
) -> Response {
    tri!(admin(&who));
    let Some(kind) = Kind::parse(&action) else {
        return error(StatusCode::NOT_FOUND, "no such endpoint");
    };
    let vmid = tri!(guest_path(&oci, &host, &vmid));
    let req = if kind == Kind::Update {
        let b: UpdateBody = tri!(body(&raw));
        tri!(b.request())
    } else {
        let _: NoBody = tri!(body(&raw));
        UpdateRequest::default()
    };
    let node = if kind == Kind::Check {
        match oci.store.image(&host, vmid) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return coded(
                    StatusCode::CONFLICT,
                    "not_adopted",
                    "the guest is not adopted; adopt it first",
                )
            }
            Err(e) => return internal(e),
        }
        String::new()
    } else {
        let u = tri!(updater(&oci, &host));
        let node = tri!(node(&oci, &host, vmid));
        let journal = journal_path(&oci.settings.journal_dir, &node, vmid).exists();
        if let Some(j) = oci.running(&host, vmid) {
            return busy(&j);
        }
        let needs_journal = matches!(kind, Kind::Commit | Kind::Rollback | Kind::Recover);
        if needs_journal && !journal {
            return coded(
                StatusCode::CONFLICT,
                "no_update",
                "no update of this guest is in progress or awaiting commit",
            );
        }
        if kind == Kind::Update && journal {
            return coded(
                StatusCode::CONFLICT,
                "update_in_progress",
                "an update of this guest is in progress or awaiting commit; recover, commit or roll it back first",
            );
        }
        // A guest inside the scratch range is refused by the job itself.
        if kind == Kind::Update && !u.scratch.contains(&vmid) {
            match elsewhere(&u, &node, vmid).await {
                Ok(None) => {}
                Ok(Some(why)) => return coded(StatusCode::CONFLICT, "busy_elsewhere", why),
                Err(e) => {
                    return error(
                        StatusCode::BAD_GATEWAY,
                        format!("reading guest {vmid} and the scratch range from PVE: {e}"),
                    )
                }
            }
        }
        node
    };
    match oci.start(kind, &host, &node, vmid, &who.user, req) {
        Ok(id) => {
            audit(&who, kind.as_str(), &host, vmid, &format!("job {id}"));
            (StatusCode::ACCEPTED, Json(json!({ "job": id }))).into_response()
        }
        Err(StartError::Busy(j)) => busy(&j),
        Err(StartError::Leased(l)) => leased(&l),
        Err(StartError::Store(e)) => internal(e),
    }
}

#[derive(Serialize)]
struct JobView<'a> {
    id: &'a str,
    kind: &'a str,
    host: &'a str,
    vmid: u32,
    state: concord_store::JobState,
    progress: &'a [concord_store::Progress],
    result: Option<&'a str>,
    error: Option<&'a str>,
}

fn job_view(j: &Job) -> JobView<'_> {
    JobView {
        id: &j.id,
        kind: &j.kind,
        host: &j.host,
        vmid: j.vmid,
        state: j.state,
        progress: &j.progress,
        result: j.result.as_deref(),
        error: j.error.as_deref(),
    }
}

async fn job(State(oci): State<Arc<Oci>>, Path(id): Path<String>) -> Response {
    match oci.store.job(&id) {
        Ok(Some(j)) => Json(job_view(&j)).into_response(),
        Ok(None) => error(StatusCode::NOT_FOUND, "no such job"),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct JobsQuery {
    active: Option<String>,
}

async fn jobs(State(oci): State<Arc<Oci>>, Query(q): Query<JobsQuery>) -> Response {
    let active = match q.active.as_deref() {
        None | Some("0") | Some("false") => false,
        Some("1") | Some("true") => true,
        Some(_) => return error(StatusCode::BAD_REQUEST, "active is 1 or 0"),
    };
    match oci.store.jobs(active, RECENT_JOBS) {
        Ok(all) => {
            Json(json!({ "jobs": all.iter().map(job_view).collect::<Vec<_>>() })).into_response()
        }
        Err(e) => internal(e),
    }
}

/// `concordctl`'s image record file, as it is on disk.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RecordFile {
    version: u32,
    guests: BTreeMap<String, DeployedImage>,
}

#[derive(Serialize)]
struct ImportRow {
    host: Option<String>,
    node: String,
    vmid: u32,
    /// `added`, `same`, `kept` or `skipped`.
    result: &'static str,
    detail: String,
}

/// Brings a `concordctl` record file into the store. A record is added only
/// where the guest has none: one already here is kept, and reported.
async fn import(
    State(oci): State<Arc<Oci>>,
    Extension(who): Extension<Identity>,
    raw: Bytes,
) -> Response {
    tri!(admin(&who));
    let f: RecordFile = tri!(body(&raw));
    if f.version != 1 {
        return error(
            StatusCode::BAD_REQUEST,
            "not a Concord image record file (version 1)",
        );
    }
    let snap = tri!(snapshot(&oci));
    let mut rows = Vec::new();
    for (key, image) in f.guests {
        let Some((node, vmid)) = key
            .rsplit_once('/')
            .and_then(|(n, v)| Some((n.to_string(), v.parse::<u32>().ok()?)))
        else {
            return error(StatusCode::BAD_REQUEST, "a record's key is not NODE/VMID");
        };
        // The file names PVE nodes; the store, Concord's hosts.
        let hosts: Vec<&str> = snap
            .hosts
            .iter()
            .filter(|h| h.node.as_deref() == Some(node.as_str()))
            .map(|h| h.name.as_str())
            .collect();
        let host = match hosts.as_slice() {
            [h] => h.to_string(),
            [] => {
                rows.push(ImportRow {
                    host: None,
                    node,
                    vmid,
                    result: "skipped",
                    detail: "no configured host reports this node (yet)".into(),
                });
                continue;
            }
            _ => {
                rows.push(ImportRow {
                    host: None,
                    node,
                    vmid,
                    result: "skipped",
                    detail: "several configured hosts report this node".into(),
                });
                continue;
            }
        };
        let detail = format!(
            "imported {} at {} from a concordctl record file",
            image.reference, image.platform_digest
        );
        let ev = event(&host, vmid, "import", true, &detail, &who);
        let (result, detail) = match oci.store.import_image(&host, vmid, &image, &ev) {
            Ok(Imported::Added) => {
                audit(&who, "import", &host, vmid, &detail);
                ("added", detail)
            }
            Ok(Imported::Same) => ("same", "the store already holds this record".into()),
            Ok(Imported::Kept(had)) => (
                "kept",
                format!(
                    "the store holds another record ({} at {}); it is kept",
                    had.reference, had.platform_digest
                ),
            ),
            Err(e) => return internal(e),
        };
        rows.push(ImportRow {
            host: Some(host),
            node,
            vmid,
            result,
            detail,
        });
    }
    Json(json!({ "imported": rows })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip() {
        for k in [
            "check",
            "update",
            "commit",
            "rollback",
            "recover",
            "discard-parked",
        ] {
            assert_eq!(Kind::parse(k).map(Kind::as_str), Some(k));
        }
        assert!(Kind::parse("adopt").is_none());
    }
}
