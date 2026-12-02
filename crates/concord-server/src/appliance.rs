//! The node card of an appliance host, and its alerts, as the API serves them
//! (`docs/APPLIANCE-API.md`, "Alerts"; the console and `concordctl appliance` read these).
//!
//! The card is the inventory's, from the last poll: nothing here asks the board for it, so a
//! board that stops answering shows its last card with the reason beside it (`stale`), never a
//! card passed off as current. The one write is the Ack, which asks the board to clear the
//! alerts an operator has seen; it needs an admin, the board's action token and a card that
//! was read this poll.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use concord_config::Config;
use concord_core::appliance::node_card::NodeCard;
use concord_core::HostKind;
use concord_inventory::{EstateSnapshot, Host, HostStatus, InventoryHandle};
use concord_pve::{Method, PveApi, PveError};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::users::Role;
use crate::{error, not_supported, Identity};

#[derive(Clone)]
pub struct ApplianceState {
    pub inventory: InventoryHandle,
    /// The client each appliance is inventoried with, by the operator's name for it. It sends
    /// the action token on a write and never on a read.
    pub clients: Arc<HashMap<String, Arc<dyn PveApi>>>,
}

/// The appliances' clients, out of the ones every host is polled with.
pub fn clients(
    config: &Config,
    all: &[(String, Arc<dyn PveApi>)],
) -> HashMap<String, Arc<dyn PveApi>> {
    config
        .hosts
        .iter()
        .filter(|h| h.kind == HostKind::Appliance)
        .filter_map(|h| {
            let (_, c) = all.iter().find(|(n, _)| *n == h.name)?;
            Some((h.name.clone(), c.clone()))
        })
        .collect()
}

pub fn routes(state: ApplianceState) -> Router {
    Router::new()
        .route("/api/v1/appliances", get(list))
        .route("/api/v1/hosts/{host}/appliance", get(one))
        .route("/api/v1/hosts/{host}/appliance/ack", post(ack))
        .with_state(state)
}

/// One appliance host as the card shows it.
#[derive(Serialize)]
struct HostCard {
    host: String,
    status: HostStatus,
    arch: Option<String>,
    last_success: Option<u64>,
    /// What `card` shows is not from this poll: the board (or the controller's read of it)
    /// failed, so it is the last one read, if any.
    stale: bool,
    /// Why the card could not be read this poll.
    #[serde(skip_serializing_if = "Option::is_none")]
    appliance_error: Option<String>,
    /// Why the host itself could not be polled.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// Absent until a card has been read.
    card: Option<NodeCard>,
}

impl HostCard {
    fn of(h: &Host) -> HostCard {
        HostCard {
            host: h.name.clone(),
            status: h.status,
            arch: h.arch.clone(),
            last_success: h.last_success,
            stale: h.appliance_error.is_some() || h.status != HostStatus::Ok,
            appliance_error: h.appliance_error.clone(),
            error: h.error.clone(),
            card: h.appliance.as_ref().map(NodeCard::from_view),
        }
    }
}

fn snapshot(s: &ApplianceState) -> Result<Arc<EstateSnapshot>, Box<Response>> {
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

/// The appliance host `name`, or the reason there is none.
fn appliance_host<'a>(snap: &'a EstateSnapshot, name: &str) -> Result<&'a Host, Box<Response>> {
    match snap.hosts.iter().find(|h| h.name == name) {
        None => Err(Box::new(error(StatusCode::NOT_FOUND, "no such host"))),
        Some(h) if h.kind != HostKind::Appliance => Err(Box::new(error(
            StatusCode::NOT_FOUND,
            format!("{name} is not an appliance"),
        ))),
        Some(h) => Ok(h),
    }
}

async fn list(State(s): State<ApplianceState>) -> Response {
    let snap = match snapshot(&s) {
        Ok(x) => x,
        Err(r) => return *r,
    };
    Json(json!({
        "cycle": snap.cycle,
        "taken_at": snap.taken_at,
        "appliances": snap.hosts.iter()
            .filter(|h| h.kind == HostKind::Appliance)
            .map(HostCard::of)
            .collect::<Vec<_>>(),
    }))
    .into_response()
}

async fn one(State(s): State<ApplianceState>, Path(host): Path<String>) -> Response {
    let snap = match snapshot(&s) {
        Ok(x) => x,
        Err(r) => return *r,
    };
    match appliance_host(&snap, &host) {
        Ok(h) => Json(json!({
            "cycle": snap.cycle,
            "taken_at": snap.taken_at,
            "appliance": HostCard::of(h),
        }))
        .into_response(),
        Err(r) => *r,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckBody {
    /// An alert's `id` from the card.
    alert: String,
}

fn coded(status: StatusCode, code: &str, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into(), "code": code }))).into_response()
}

/// The board's answer to the acknowledgement, in the API's words.
fn board_refused(e: PveError) -> Response {
    match e {
        // `concord_core::Error::NotSupported` is the one answer to "this cannot be done here",
        // with the board's own reason (a daemon that has not built the route says so).
        e @ PveError::NotSupported(_) => match concord_core::Error::from(e) {
            concord_core::Error::NotSupported { reason, .. } => not_supported(reason),
            other => error(StatusCode::BAD_GATEWAY, other.to_string()),
        },
        PveError::InvalidRequest(why) => coded(StatusCode::CONFLICT, "read_only", why),
        e => error(
            StatusCode::BAD_GATEWAY,
            format!("the board did not take the acknowledgement: {e}"),
        ),
    }
}

/// `POST /api/v1/hosts/{host}/appliance/ack` with `{"alert": "<id>"}` (admin).
///
/// The board clears every acknowledgeable alert at once (`last_trial_failed` and
/// `auto_switched`), so naming one is how the operator says which they have seen; the answer
/// says what the board will clear.
async fn ack(
    State(s): State<ApplianceState>,
    Extension(who): Extension<Identity>,
    Path(host): Path<String>,
    raw: Bytes,
) -> Response {
    // The gate already refuses writes from anyone else; asked again so a route merged some other
    // way cannot write for a read-only caller.
    if who.role != Role::Admin {
        return error(StatusCode::FORBIDDEN, "read-only: this needs an admin");
    }
    let body: AckBody = match serde_json::from_slice(&raw) {
        Ok(b) => b,
        // Positions only: the parser's text can quote what was sent.
        Err(e) => {
            return error(
                StatusCode::BAD_REQUEST,
                format!(
                    "the request body is not {{\"alert\": \"<id>\"}} (line {}, column {})",
                    e.line(),
                    e.column()
                ),
            )
        }
    };
    let snap = match snapshot(&s) {
        Ok(x) => x,
        Err(r) => return *r,
    };
    let h = match appliance_host(&snap, &host) {
        Ok(h) => h,
        Err(r) => return *r,
    };
    // An acknowledgement of what the operator saw an old card say, with the board not answering
    // now, would clear a state they have not seen.
    let (Some(view), None, HostStatus::Ok) = (&h.appliance, &h.appliance_error, h.status) else {
        return coded(
            StatusCode::CONFLICT,
            "card_stale",
            format!("{host}'s card was not read in the last poll, so what it shows is not current"),
        );
    };
    let card = NodeCard::from_view(view);
    let Some(alert) = card.alert(&body.alert) else {
        return error(
            StatusCode::NOT_FOUND,
            format!(
                "{host} has no alert {:?}",
                body.alert.chars().take(80).collect::<String>()
            ),
        );
    };
    if !alert.ackable {
        return coded(
            StatusCode::CONFLICT,
            "not_ackable",
            format!("{} cannot be acknowledged: {}", alert.id, alert.message),
        );
    }
    let Some(client) = s.clients.get(&host) else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "no client for this appliance",
        );
    };
    tracing::info!(target: "audit", user = %who.user, action = "appliance_ack", %host, alert = %alert.id, "appliance");
    match client.request(Method::Post, "/appliance/ack", &[]).await {
        Ok(_) => Json(json!({
            "host": host,
            "alert": alert.id,
            "acknowledged": true,
            "note": "the board clears every acknowledgeable alert together; the card shows it at the next poll",
        }))
        .into_response(),
        Err(e) => board_refused(e),
    }
}
