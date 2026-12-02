//! `GET`/`PUT /api/v1/guests/{host}/{vmid}/placement`: a guest's pin rules,
//! its profile, and what the one evaluator says of every host. `GET`
//! returns `rules_version`; the `PUT` quotes it and is answered 409 if the
//! rules changed since. `GET /api/v1/placement/orphans` lists the operator's
//! rules whose guest is gone or was replaced by another one of the same
//! (host, VMID); `DELETE` of one set discards it.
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
use axum::routing::{delete, get};
use axum::{Json, Router};
use concord_core::{GuestKind, HostKind};
use concord_inventory::{EstateSnapshot, Guest, HostStatus, InventoryHandle};
use concord_placement::{
    allowed_here, allowed_with, arch_refusal, auto_rules, config_unknown_reason, profile, recovery,
    validate_user_rules, ArchFit, GuestFacts, Occupancy, Profile, Recovery, Rule, RuleInput,
    Source, Verdict,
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
        .route("/api/v1/placement/orphans", get(orphans))
        .route(
            "/api/v1/placement/orphans/{host}/{vmid}/{at}",
            delete(discard),
        )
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
        omitted: &g.config_omitted,
        ha: g.ha,
        replicated: g.replicated,
        config_restricted: g.config_restricted,
    }
}

/// The guest's profile and the automatic rules it implies.
pub fn derive(host: &str, g: &Guest) -> (Profile, Vec<Rule>) {
    let f = facts(g);
    let p = profile(&f);
    let mut rules = auto_rules(host, &p, &f);
    if g.config_from_agent {
        // Said where the evidence was read, so an operator looking at a tie knows it
        // came from the file on the host and not from PVE's API. The rules of HA and
        // replication are not read from the config.
        for r in rules.iter_mut().filter(|r| !r.migration_only()) {
            r.reason = format!("{} ({})", r.reason, CONFIG_FROM_AGENT);
        }
    }
    (p, rules)
}

/// How the config of a container PVE refuses to the read-only token is described
/// when the host agent supplied it.
const CONFIG_FROM_AGENT: &str = "config read by the host agent";

/// When PVE says the guest was created (QEMU's `meta: ctime=`; containers
/// have no such key). With it a vanished guest that returns, or a different
/// one created under the same VMID, can be told apart; without it the guest
/// is known only by when Concord first saw it.
fn ctime(g: &Guest) -> Option<u64> {
    g.config
        .as_ref()?
        .get("meta")?
        .as_str()?
        .split(',')
        .find_map(|kv| kv.strip_prefix("ctime="))?
        .parse()
        .ok()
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
            // A different guest under a known key must not inherit its
            // predecessor's pins: see `Store::observe_guest`.
            if store.observe_guest(&h.name, g.vmid, ctime(g), g.config.is_some(), snap.taken_at)?
                > 0
            {
                changed += 1;
            }
            let (_, rules) = derive(&h.name, g);
            if store.sync_auto_placement(&h.name, g.vmid, &rules, snap.taken_at)? {
                changed += 1;
            }
        }
    }
    // Rules of guests that a host which answered no longer lists are
    // orphaned: kept apart, shown, and never given to a later guest that
    // reuses the VMID. A host that is down or has not answered says nothing.
    let answered: Vec<String> = snap
        .hosts
        .iter()
        .filter(|h| h.last_success.is_some() && h.status != HostStatus::Unreachable)
        .map(|h| h.name.clone())
        .collect();
    changed += store.orphan_absent(&live, &answered, snap.taken_at)?;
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
    /// The guest runs here now. Whether it may run elsewhere is a question of
    /// moving it; this host's verdict is whether it may stay.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    current: bool,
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
    /// Why it is false: PVE refuses a container's config to a read-only
    /// token when the container sets `env`.
    config_restricted: bool,
    /// Where the config the profile was judged from was read, when not from PVE's
    /// API: `host_agent`.
    #[serde(skip_serializing_if = "Option::is_none")]
    config_source: Option<&'static str>,
    /// Why the config's ties could not be looked for, when they could not and the
    /// profile does not already say so (a guest certainly tied by something else
    /// shows only its ties). The one wording of every surface.
    #[serde(skip_serializing_if = "Option::is_none")]
    config_note: Option<&'static str>,
    rules: Vec<Rule>,
    /// What a `PUT` must quote; 409 if the rules changed since.
    rules_version: u64,
    verdicts: Vec<HostVerdict>,
    /// What happens to the guest if its host is lost.
    recovery: Recovery,
}

/// Where the other members of each of `groups` run now. A member is a
/// (host, VMID) pair, never a VMID alone: standalone hosts number their
/// guests from the same start, so the same VMID on two hosts is two guests.
/// The rules follow a guest that moves (`Store::move_placement`), so the host
/// a member's rule is filed under is where it runs.
pub(crate) fn occupancy(
    store: &Store,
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
        occ.entry(group).or_default().insert(host);
    }
    Ok(occ)
}

fn view(store: &Store, snap: &EstateSnapshot, host: &str, g: &Guest) -> Result<View, StoreError> {
    let (p, auto) = derive(host, g);
    store.observe_guest(host, g.vmid, ctime(g), g.config.is_some(), snap.taken_at)?;
    store.sync_auto_placement(host, g.vmid, &auto, snap.taken_at)?;
    let (rules, rules_version) = store.placement_rules_versioned(host, g.vmid)?;
    let groups: Vec<String> = rules.iter().filter_map(|r| r.group.clone()).collect();
    let occ = occupancy(store, (host, g.vmid), &groups)?;
    let prefers = rules
        .iter()
        .any(|r| r.kind == concord_placement::RuleKind::Prefer);
    let source = snap.hosts.iter().find(|h| h.name == host);
    let verdicts = snap
        .hosts
        .iter()
        .map(|h| {
            let current = h.name == host;
            let verdict = if current {
                allowed_here(&rules, &p, &h.name, &occ)
            } else {
                // No pin or preference makes a guest run on another architecture, so that
                // comes first; and an x86 guest is never proposed for the arm board.
                let fit = ArchFit {
                    guest: source.and_then(|s| s.guest_arch(g)),
                    host: h.arch.as_deref(),
                    appliance: h.kind == HostKind::Appliance,
                };
                match arch_refusal(&h.name, fit) {
                    Some(reason) => Verdict::Deny { reason },
                    None => allowed_with(&rules, &p, &h.name, &occ),
                }
            };
            HostVerdict {
                host: h.name.clone(),
                current,
                not_preferred: prefers && verdict == Verdict::Allow,
                verdict,
            }
        })
        .collect();
    let recovery = recovery(&p, &rules, host);
    let said =
        matches!(&p, Profile::Unknown { reasons } if reasons.iter().any(|t| t.key == "config"));
    let config_note =
        (g.config.is_none() && !said).then(|| config_unknown_reason(g.config_restricted));
    Ok(View {
        host: host.to_string(),
        vmid: g.vmid,
        kind: g.kind,
        profile: p,
        config_known: g.config.is_some(),
        config_restricted: g.config_restricted,
        config_source: g.config_from_agent.then_some("host_agent"),
        config_note,
        rules,
        rules_version,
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
    /// The `rules_version` the rules were read at.
    version: u64,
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
                    "the body is {{\"version\": N, \"rules\": [...]}} (line {}, column {})",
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
    // The guest is known to the store before its rules are written, so the
    // rules are filed under who it is.
    if let Err(e) = s
        .store
        .observe_guest(&host, vmid, ctime(g), g.config.is_some(), snap.taken_at)
    {
        return internal(e);
    }
    match s
        .store
        .set_user_placement(&host, vmid, &rules, &event, body.version)
    {
        Ok(_) => {}
        Err(StoreError::Conflict) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "the rules were changed by someone else; reload and try again",
                    "code": "conflict",
                })),
            )
                .into_response();
        }
        Err(e) => return internal(e),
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

/// Operator rules that apply to no guest.
async fn orphans(State(s): State<PlacementState>) -> Response {
    match s.store.placement_orphans() {
        Ok(o) => Json(json!({ "orphans": o })).into_response(),
        Err(e) => internal(e),
    }
}

async fn discard(
    State(s): State<PlacementState>,
    Extension(who): Extension<Identity>,
    Path((host, vmid, at)): Path<(String, String, String)>,
) -> Response {
    if who.role != Role::Admin {
        return error(StatusCode::FORBIDDEN, "read-only: this needs an admin");
    }
    let vmid = match guest_vmid(&vmid) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Ok(at) = at.parse::<u64>() else {
        return error(StatusCode::BAD_REQUEST, "the time must be a number");
    };
    let event = Event {
        host: host.clone(),
        vmid,
        at: now(),
        kind: "pin".into(),
        result: "ok".into(),
        detail: "orphaned placement rules discarded".into(),
        backup: None,
        parked: None,
        error: None,
        job: None,
        user: Some(who.user.clone()),
    };
    match s.store.discard_orphan(&host, vmid, at, &event) {
        Ok(true) => {
            tracing::info!(target: "audit", user = %who.user, action = "pin-discard", %host, vmid, "placement");
            Json(json!({ "discarded": true })).into_response()
        }
        Ok(false) => error(StatusCode::NOT_FOUND, "no such orphaned rule set"),
        Err(e) => internal(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use concord_inventory::{EstateSnapshot, Host};
    use serde_json::Map;

    fn guest(
        config: Option<Map<String, serde_json::Value>>,
        keys: &[&str],
        restricted: bool,
    ) -> Guest {
        Guest {
            vmid: 7,
            kind: GuestKind::Lxc,
            node: "n1".into(),
            name: None,
            arch: None,
            status: "running".into(),
            cpus: None,
            maxmem: None,
            mem: None,
            uptime: None,
            template: false,
            tags: vec![],
            stale: false,
            config,
            config_omitted: vec![],
            config_restricted: restricted,
            config_from_agent: false,
            lxc_keys: keys.iter().map(|s| s.to_string()).collect(),
            ha: false,
            replicated: false,
            detail_error: None,
        }
    }

    fn snap(g: &Guest) -> EstateSnapshot {
        let host = |name: &str, guests: Vec<Guest>| Host {
            name: name.into(),
            node: Some("n1".into()),
            status: HostStatus::Ok,
            kind: Default::default(),
            error: None,
            pve_version: None,
            arch: None,
            last_success: Some(1),
            appliance: None,
            appliance_error: None,
            guests,
        };
        EstateSnapshot {
            cycle: 1,
            taken_at: 1,
            hosts: vec![host("h1", vec![g.clone()]), host("h2", vec![])],
            conflicts: vec![],
        }
    }

    fn viewed(g: &Guest) -> serde_json::Value {
        let store = Store::in_memory().expect("store");
        serde_json::to_value(view(&store, &snap(g), "h1", g).expect("view")).expect("json")
    }

    #[test]
    fn a_missing_config_is_worded_once_in_the_profile_or_in_the_note_never_both() {
        // Unknown: the profile's own reason says it, and there is no second note.
        let v = viewed(&guest(None, &[], true));
        assert_eq!(v["profile"]["kind"], "unknown");
        assert!(v["profile"]["reasons"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("host agent did not supply it"));
        assert!(v.get("config_note").is_none(), "{v}");
        // Tied by what is known without it: the ties are shown, and the note says what
        // could not be looked for, in the same words.
        let v = viewed(&guest(None, &["lxc.mount.entry"], true));
        assert_eq!(v["profile"]["kind"], "hardware_tied");
        assert_eq!(v["config_note"], config_unknown_reason(true));
        let v = viewed(&guest(None, &["lxc.mount.entry"], false));
        assert_eq!(v["config_note"], config_unknown_reason(false));
        // A known config needs none.
        let v = viewed(&guest(Some(Map::new()), &[], false));
        assert!(v.get("config_note").is_none());
    }

    #[test]
    fn the_current_host_is_not_refused_for_what_is_unknown() {
        let v = viewed(&guest(None, &[], true));
        let verdicts = v["verdicts"].as_array().unwrap();
        let (here, there) = (&verdicts[0], &verdicts[1]);
        assert_eq!(
            (here["host"].as_str(), here["current"].as_bool()),
            (Some("h1"), Some(true))
        );
        assert_eq!(here["verdict"], "allow");
        assert_eq!(there["verdict"], "deny");
        assert!(there.get("current").is_none());
    }
}
