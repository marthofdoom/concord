//! `GET /api/v1/hosts/{host}/pressure` and `GET /api/v1/guests/{host}/{vmid}/pressure`.
//!
//! Read-only, so the API gate lets read-only users through. The series is
//! what was sampled; the verdicts are always judged on the fixed short and
//! long windows, over the same fixed six hours of history whatever window was
//! asked for, because "sustained" has memory (see
//! `concord_core::pressure::classify`).

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use concord_core::pressure::{
    self, commitment, event as ev, thin_guest, thin_host, window_secs, GuestPoint, GuestPressure,
    HostPoint, HostPressure, Psi6,
};
use concord_inventory::InventoryHandle;
use concord_store::SampleStore;
use serde::Deserialize;

use super::now;
use crate::{coded, error};

/// Events looked at, whatever window was asked for.
const EVENT_HISTORY: u64 = 86_400;
/// Most events an answer carries (the newest); the answer counts the rest.
pub const EVENTS_SHOWN: usize = 50;

#[derive(Clone)]
struct St {
    store: Arc<SampleStore>,
    inventory: InventoryHandle,
    interval: u64,
}

pub fn routes(store: Arc<SampleStore>, inventory: InventoryHandle, interval_secs: u64) -> Router {
    Router::new()
        .route("/api/v1/hosts/{host}/pressure", get(host))
        .route("/api/v1/guests/{host}/{vmid}/pressure", get(guest))
        .with_state(St {
            store,
            inventory,
            interval: interval_secs.max(1),
        })
}

/// The pressure paths when the history could not be opened: a 503 that says
/// why, instead of the "no such endpoint" the fallback would give.
pub fn unavailable_routes(reason: String) -> Router {
    let reason = Arc::new(reason);
    let answer = move || {
        let reason = reason.clone();
        async move {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": format!("pressure sampling is off: {reason}"),
                    "code": "pressure_unavailable",
                })),
            )
                .into_response()
        }
    };
    Router::new()
        .route("/api/v1/hosts/{host}/pressure", get(answer.clone()))
        .route("/api/v1/guests/{host}/{vmid}/pressure", get(answer))
}

#[derive(Deserialize)]
struct Q {
    window: Option<String>,
}

#[allow(clippy::result_large_err)]
fn window(q: &Q) -> Result<(String, u64), Response> {
    let name = q.window.as_deref().unwrap_or("30m");
    match window_secs(name) {
        Some(s) => Ok((name.to_string(), s)),
        None => Err(error(
            StatusCode::BAD_REQUEST,
            "window must be `5m`, `30m` or `24h`",
        )),
    }
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "pressure request failed");
    error(StatusCode::INTERNAL_SERVER_ERROR, "the state store failed")
}

async fn host(State(s): State<St>, Path(host): Path<String>, Query(q): Query<Q>) -> Response {
    let (wname, wsecs) = match window(&q) {
        Ok(w) => w,
        Err(r) => return r,
    };
    let Some(snap) = s.inventory.current() else {
        return coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "starting",
            "inventory has not completed its first cycle",
        );
    };
    let Some(h) = snap.hosts.iter().find(|h| h.name == host) else {
        return error(StatusCode::NOT_FOUND, "no such host");
    };
    let at = now();
    let from = at.saturating_sub(pressure::VERDICT_HISTORY_SECS.max(wsecs));
    let store = s.store.clone();
    let name = host.clone();
    let loaded = tokio::task::spawn_blocking(move || {
        Ok::<_, concord_store::StoreError>((
            store.host_samples(&name, from, at)?,
            store.host_events(&name, at.saturating_sub(EVENT_HISTORY), EVENTS_SHOWN)?,
            store.last_host_event(&name, &[ev::NO_AGENT, ev::AGENT_DOWN, ev::AGENT_UP])?,
        ))
    })
    .await;
    let (samples, (events, events_total), last_agent) = match loaded {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return internal(e),
        Err(e) => return internal(e),
    };

    let timed: Vec<(u64, Psi6)> = samples.iter().map(|x| (x.t, Psi6::from(&x.psi))).collect();
    let lo = at.saturating_sub(wsecs);
    let series: Vec<HostPoint> = samples
        .iter()
        .filter(|x| x.t > lo)
        .map(|x| HostPoint {
            t: x.t,
            psi: Psi6::from(&x.psi),
            mem_avail: x.mem_avail,
            arc_size: x.arc_size,
        })
        .collect();
    let stats = pressure::stats(&timed, at, wsecs);

    let mut notes = Vec::new();
    let has_psi = samples.iter().any(|x| !x.psi.is_empty());
    if !has_psi {
        match &last_agent {
            Some(e) if e.kind != ev::AGENT_UP => {
                notes.push(format!("no host pressure: {}", e.detail))
            }
            _ => notes.push("no host pressure has been recorded yet".into()),
        }
    } else if samples.last().is_some_and(|x| x.psi.is_empty()) {
        if let Some(e) = last_agent.as_ref().filter(|e| e.kind == ev::AGENT_DOWN) {
            notes.push(format!(
                "the latest samples have no host pressure: {}",
                e.detail
            ));
        }
    }
    if stats.verdicts.cpu.level.is_some() && !stats.verdicts.cpu.long_covered {
        notes.push(
            "the 30-minute window has not been observed end to end (at least 90% of it, with no gap over two minutes), so nothing can be called sustained yet"
                .into(),
        );
    }

    let latest = samples.last();
    let running = h
        .guests
        .iter()
        .filter(|g| g.status == "running" && !g.template)
        .map(|g| (g.maxmem, g.cpus));
    let commit = commitment(
        running,
        latest.and_then(|x| x.mem_total),
        latest.and_then(|x| x.arc_max),
        latest.and_then(|x| x.threads),
    );

    Json(HostPressure {
        host,
        window: wname,
        window_secs: wsecs,
        now: at,
        interval_secs: s.interval,
        series: thin_host(&series),
        stats,
        commitment: Some(commit),
        events,
        events_total,
        notes,
    })
    .into_response()
}

async fn guest(
    State(s): State<St>,
    Path((host, vmid)): Path<(String, u32)>,
    Query(q): Query<Q>,
) -> Response {
    let (wname, wsecs) = match window(&q) {
        Ok(w) => w,
        Err(r) => return r,
    };
    let Some(snap) = s.inventory.current() else {
        return coded(
            StatusCode::SERVICE_UNAVAILABLE,
            "starting",
            "inventory has not completed its first cycle",
        );
    };
    let Some(h) = snap.hosts.iter().find(|h| h.name == host) else {
        return error(StatusCode::NOT_FOUND, "no such host");
    };
    let known = h.guests.iter().find(|g| g.vmid == vmid);
    let at = now();
    let from = at.saturating_sub(pressure::VERDICT_HISTORY_SECS.max(wsecs));
    let store = s.store.clone();
    let name = host.clone();
    let samples =
        match tokio::task::spawn_blocking(move || store.guest_samples(&name, vmid, from, at)).await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return internal(e),
            Err(e) => return internal(e),
        };
    // A guest that is neither in the inventory nor in the history is a typo,
    // not a guest with no pressure.
    if known.is_none() && samples.is_empty() {
        return error(StatusCode::NOT_FOUND, "no such guest");
    }

    let timed: Vec<(u64, Psi6)> = samples.iter().map(|x| (x.t, Psi6::from(x.psi))).collect();
    let lo = at.saturating_sub(wsecs);
    let series: Vec<GuestPoint> = samples
        .iter()
        .filter(|x| x.t > lo)
        .map(|x| GuestPoint {
            t: x.t,
            psi: Psi6::from(x.psi),
            cpu: x.cpu,
            mem: x.mem,
        })
        .collect();
    let stats = pressure::stats(&timed, at, wsecs);
    let mut notes = Vec::new();
    if samples.is_empty() {
        notes.push("no samples of this guest: it is stopped, or not sampled yet".into());
    } else if !samples
        .iter()
        .any(|x| x.psi != concord_core::pressure::GuestPsi::default())
    {
        notes
            .push("PVE reported no pressure figures for this guest (PSI is new in PVE 9.2)".into());
    }
    Json(GuestPressure {
        host,
        vmid,
        window: wname,
        window_secs: wsecs,
        now: at,
        interval_secs: s.interval,
        series: thin_guest(&series),
        stats,
        notes,
    })
    .into_response()
}
