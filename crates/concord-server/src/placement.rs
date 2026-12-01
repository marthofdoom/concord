//! `GET`/`PUT /api/v1/guests/{host}/{vmid}/placement`: a guest's pin rules,
//! its profile, and what the one evaluator says of every host.
//!
//! The detectors' rules are kept in step with the inventory by [`spawn_sync`]
//! (and re-checked on every read, so an answer never lags the snapshot it is
//! given with). They are never taken from a request: a `PUT` sets the
//! operator's rules only.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use concord_core::GuestKind;
use concord_inventory::{EstateSnapshot, Guest, InventoryHandle};
use concord_placement::{
    allowed_with, auto_rules, profile, recovery, validate_user_rules, GuestFacts, Occupancy,
    Profile, Recovery, Rule, RuleInput, Source, Verdict,
};
use concord_store::{Event, Store, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::users::Role;
use crate::{error, Identity};

/// How often the inventory is checked for a new cycle to derive rules from.
const SYNC_POLL: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct PlacementState {
    pub store: Arc<Store>,
    pub inventory: InventoryHandle,
}

pub fn routes(state: PlacementState) -> Router {
    Router::new()
        .route("/api/v1/guests/{host}/{vmid}/placement", get(show).put(set))
        .with_state(state)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn facts(g: &Guest) -> GuestFacts<'_> {
    GuestFacts {
        kind: g.kind,
        config: g.config.as_ref(),
        lxc_keys: &g.lxc_keys,
        ha: g.ha,
        replicated: g.replicated,
    }
}

/// The guest's profile and the automatic rules it implies.
pub fn derive(host: &str, g: &Guest) -> (Profile, Vec<Rule>) {
    let p = profile(&facts(g));
    let rules = auto_rules(host, &p);
    (p, rules)
}

/// Brings every guest's automatic rules in line with `snap`. A guest that is
/// stale keeps the rules it had: no answer is not evidence the cause is gone.
/// Returns how many guests' rules changed.
pub fn sync_all(store: &Store, snap: &EstateSnapshot) -> Result<usize, StoreError> {
    let mut changed = 0;
    let mut live = Vec::new();
    for h in &snap.hosts {
        for g in &h.guests {
            live.push((h.name.clone(), g.vmid));
            if g.stale {
                continue;
            }
            let (_, rules) = derive(&h.name, g);
            if store.sync_auto_placement(&h.name, g.vmid, &rules, snap.taken_at)? {
                changed += 1;
            }
        }
    }
    // A host that has not answered yet lists no guests; its rules wait.
    let silent: Vec<&str> = snap
        .hosts
        .iter()
        .filter(|h| h.last_success.is_none())
        .map(|h| h.name.as_str())
        .collect();
    if silent.is_empty() {
        store.prune_auto_placement(&live)?;
    }
    Ok(changed)
}

/// Follows the inventory: after each new cycle, re-derives the automatic
/// rules. Ends with the runtime.
pub fn spawn_sync(store: Arc<Store>, inventory: InventoryHandle) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut seen = 0;
        loop {
            if let Some(snap) = inventory.current() {
                if snap.cycle != seen {
                    seen = snap.cycle;
                    match sync_all(&store, &snap) {
                        Ok(0) => {}
                        Ok(n) => tracing::info!(guests = n, "placement: automatic rules updated"),
                        Err(e) => {
                            tracing::warn!(error = %e, "placement: automatic rules not updated")
                        }
                    }
                }
            }
            tokio::time::sleep(SYNC_POLL).await;
        }
    })
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "placement request failed");
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "the placement rules could not be read or kept",
    )
}

fn snapshot(s: &PlacementState) -> Result<Arc<EstateSnapshot>, Box<Response>> {
    s.inventory.current().ok_or_else(|| {
        Box::new(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "error": "inventory has not completed its first cycle",
                    "code": "starting",
                })),
            )
                .into_response(),
        )
    })
}

fn find<'a>(snap: &'a EstateSnapshot, host: &str, vmid: u32) -> Option<&'a Guest> {
    snap.hosts
        .iter()
        .find(|h| h.name == host)
        .and_then(|h| h.guests.iter().find(|g| g.vmid == vmid))
}

#[derive(Serialize)]
struct HostVerdict {
    host: String,
    #[serde(flatten)]
    verdict: Verdict,
    /// The guest prefers some hosts and this is not one of them: allowed,
    /// but a preflight may warn.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    not_preferred: bool,
}

#[derive(Serialize)]
struct View {
    host: String,
    vmid: u32,
    kind: GuestKind,
    profile: Profile,
    /// False when PVE withholds the guest's config, so the config-derived
    /// ties could not be looked for.
    config_known: bool,
    rules: Vec<Rule>,
    verdicts: Vec<HostVerdict>,
    /// What happens to the guest if its host is lost.
    recovery: Recovery,
}

/// Where the other members of each of `groups` run now.
fn occupancy(
    store: &Store,
    snap: &EstateSnapshot,
    me: (&str, u32),
    groups: &[String],
) -> Result<Occupancy, StoreError> {
    let mut occ = Occupancy::new();
    if groups.is_empty() {
        return Ok(occ);
    }
    for (host, vmid, group) in store.anti_members(groups)? {
        if (host.as_str(), vmid) == me {
            continue;
        }
        // The rule is filed under the host the guest had then; the guest may
        // have moved since, and the inventory knows where it is.
        let at = snap
            .hosts
            .iter()
            .find(|h| h.guests.iter().any(|g| g.vmid == vmid && !g.stale))
            .map_or(host, |h| h.name.clone());
        occ.entry(group).or_default().insert(at);
    }
    Ok(occ)
}

fn view(store: &Store, snap: &EstateSnapshot, host: &str, g: &Guest) -> Result<View, StoreError> {
    let (p, auto) = derive(host, g);
    store.sync_auto_placement(host, g.vmid, &auto, snap.taken_at)?;
    let rules = store.placement_rules(host, g.vmid)?;
    let groups: Vec<String> = rules.iter().filter_map(|r| r.group.clone()).collect();
    let occ = occupancy(store, snap, (host, g.vmid), &groups)?;
    let prefers = rules
        .iter()
        .any(|r| r.kind == concord_placement::RuleKind::Prefer);
    let verdicts = snap
        .hosts
        .iter()
        .map(|h| {
            let verdict = allowed_with(&rules, &p, &h.name, &occ);
            HostVerdict {
                host: h.name.clone(),
                not_preferred: prefers && verdict == Verdict::Allow,
                verdict,
            }
        })
        .collect();
    let recovery = recovery(&p, &rules, host);
    Ok(View {
        host: host.to_string(),
        vmid: g.vmid,
        kind: g.kind,
        profile: p,
        config_known: g.config.is_some(),
        rules,
        verdicts,
        recovery,
    })
}

fn guest_vmid(vmid: &str) -> Result<u32, Box<Response>> {
    vmid.parse::<u32>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| Box::new(error(StatusCode::BAD_REQUEST, "the VMID must be a number")))
}

async fn show(
    State(s): State<PlacementState>,
    Path((host, vmid)): Path<(String, String)>,
) -> Response {
    let vmid = match guest_vmid(&vmid) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let snap = match snapshot(&s) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(g) = find(&snap, &host, vmid) else {
        return error(StatusCode::NOT_FOUND, "no such guest");
    };
    match view(&s.store, &snap, &host, g) {
        Ok(v) => Json(v).into_response(),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SetBody {
    rules: Vec<RuleInput>,
}

async fn set(
    State(s): State<PlacementState>,
    Extension(who): Extension<Identity>,
    Path((host, vmid)): Path<(String, String)>,
    raw: Bytes,
) -> Response {
    // The gate already refuses writes from anyone else; asked again so a
    // route merged some other way cannot write for a read-only caller.
    if who.role != Role::Admin {
        return error(StatusCode::FORBIDDEN, "read-only: this needs an admin");
    }
    let vmid = match guest_vmid(&vmid) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let body: SetBody = match serde_json::from_slice(&raw) {
        Ok(b) => b,
        Err(e) => {
            // Positions only: the parser's text can quote what was sent.
            return error(
                StatusCode::BAD_REQUEST,
                format!(
                    "the body is {{\"rules\": [...]}} (line {}, column {})",
                    e.line(),
                    e.column()
                ),
            );
        }
    };
    let snap = match snapshot(&s) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(g) = find(&snap, &host, vmid) else {
        return error(StatusCode::NOT_FOUND, "no such guest");
    };
    let known: Vec<String> = snap.hosts.iter().map(|h| h.name.clone()).collect();
    let at = now();
    let rules = match validate_user_rules(&body.rules, &known, &who.user, at) {
        Ok(r) => r,
        Err(why) => return error(StatusCode::BAD_REQUEST, why),
    };
    let event = Event {
        host: host.clone(),
        vmid,
        at,
        kind: "pin".into(),
        result: "ok".into(),
        detail: summary(&rules),
        backup: None,
        parked: None,
        error: None,
        job: None,
        user: Some(who.user.clone()),
    };
    if let Err(e) = s.store.set_user_placement(&host, vmid, &rules, &event) {
        return internal(e);
    }
    tracing::info!(target: "audit", user = %who.user, action = "pin", %host, vmid, detail = %event.detail, "placement");
    match view(&s.store, &snap, &host, g) {
        Ok(v) => Json(v).into_response(),
        Err(e) => internal(e),
    }
}

/// The history line: what the rules say, without the operator's free text.
fn summary(rules: &[Rule]) -> String {
    if rules.is_empty() {
        return "placement rules cleared".into();
    }
    let parts: Vec<String> = rules
        .iter()
        .filter(|r| r.source == Source::User)
        .map(|r| match &r.group {
            Some(g) => format!("anti {g}"),
            None => format!("{} {}", r.kind.as_str(), r.hosts.join(",")),
        })
        .collect();
    format!("placement rules set: {}", parts.join("; "))
}
