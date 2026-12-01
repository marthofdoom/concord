//! The pressure routes over a real store and a captured inventory. The
//! samples are written the way the sampler writes them, at times counted back
//! from now, because the routes judge "the last 30 minutes" by the clock.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use concord_core::pressure::{
    event, GuestPressure, GuestPsi, GuestSample, HostEvent, HostPressure, HostPsi, HostSample,
    Level, PsiAvg,
};
use concord_inventory::{InventoryConfig, Poller};
use concord_pve::{FixtureSet, PveApi};
use concord_server::pressure;
use concord_server::users::{Role, Users};
use concord_server::{router_with, AppState, Auth, AuthConfig};
use concord_store::SampleStore;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

struct App {
    router: axum::Router,
    token: String,
    store: Arc<SampleStore>,
    _dir: tempfile::TempDir,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn app(cycles: usize) -> App {
    let dir = tempfile::tempdir().unwrap();
    let users = dir.path().join("users.toml");
    let token = Users::add_token(&users, "t", Role::ReadOnly).unwrap();
    let auth = Auth::new(AuthConfig::new(users, false)).unwrap();
    let set = FixtureSet::committed("9.2.21").unwrap();
    let client: Arc<dyn PveApi> = Arc::new(set.mock());
    let (mut poller, inventory) =
        Poller::new(vec![("h1".into(), client)], InventoryConfig::default());
    for _ in 0..cycles {
        poller.run_cycle().await;
    }
    let store = Arc::new(SampleStore::open(&dir.path().join("samples.db"), u64::MAX).unwrap());
    let extra = pressure::routes(store.clone(), inventory.clone(), 15);
    App {
        router: router_with(AppState { inventory }, auth, extra),
        token: token.to_string(),
        store,
        _dir: dir,
    }
}

/// The app as main.rs builds it when samples.db could not be opened.
async fn app_unavailable() -> App {
    let a = app(1).await;
    let dir = tempfile::tempdir().unwrap();
    let users = dir.path().join("users.toml");
    let token = Users::add_token(&users, "t", Role::ReadOnly).unwrap();
    let auth = Auth::new(AuthConfig::new(users, false)).unwrap();
    let set = FixtureSet::committed("9.2.21").unwrap();
    let client: Arc<dyn PveApi> = Arc::new(set.mock());
    let (mut poller, inventory) =
        Poller::new(vec![("h1".into(), client)], InventoryConfig::default());
    poller.run_cycle().await;
    let extra = pressure::unavailable_routes("cannot open samples.db: disk I/O error".into());
    App {
        router: router_with(AppState { inventory }, auth, extra),
        token: token.to_string(),
        store: a.store.clone(),
        _dir: dir,
    }
}

async fn get(a: &App, uri: &str) -> (StatusCode, Value) {
    let req = Request::get(uri)
        .header("authorization", format!("Bearer {}", a.token))
        .body(Body::empty())
        .unwrap();
    let resp = a.router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    // axum's own path rejection is plain text.
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// `minutes` of samples ending now, 15 s apart, `f(age_in_samples)` of CPU
/// PSI `some` where age 0 is the newest.
fn feed(a: &App, minutes: u64, f: impl Fn(u64) -> f64) {
    let at = now();
    let n = minutes * 4;
    for age in (0..n).rev() {
        let t = at - age * 15;
        let v = f(age);
        let s = HostSample {
            t,
            psi: HostPsi {
                cpu: PsiAvg {
                    some_avg10: Some(v),
                    some_avg60: Some(v),
                    full_avg10: Some(v / 10.0),
                    full_avg60: None,
                },
                ..HostPsi::default()
            },
            mem_total: Some(8 << 30),
            mem_avail: Some(4 << 30),
            arc_max: Some(1 << 30),
            threads: Some(2),
            ..HostSample::default()
        };
        let g = GuestSample {
            t,
            vmid: 9001,
            psi: GuestPsi {
                cpu_some: Some(v),
                ..GuestPsi::default()
            },
            cpu: Some(0.5),
            ..GuestSample::default()
        };
        a.store.record_tick("h1", Some(&s), &[g], &[]).unwrap();
    }
}

#[tokio::test]
async fn a_read_only_token_reads_a_hosts_pressure() {
    let a = app(1).await;
    feed(&a, 45, |_| 2.0);
    let (s, v) = get(&a, "/api/v1/hosts/h1/pressure?window=5m").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let p: HostPressure = serde_json::from_value(v).unwrap();
    assert_eq!(
        (p.host.as_str(), p.window.as_str(), p.window_secs),
        ("h1", "5m", 300)
    );
    assert_eq!(p.series.len(), 20);
    assert_eq!(p.stats.samples, 20);
    assert_eq!(p.stats.dists.cpu_some.unwrap().p90, 2.0);
    assert_eq!(p.stats.verdicts.level, Some(Level::Quiet));
    assert!(p.stats.verdicts.cpu.long_covered);
    assert!(p.series[0].t < p.series[19].t);
}

#[tokio::test]
async fn the_window_defaults_to_30m_and_24h_is_thinned() {
    let a = app(1).await;
    feed(&a, 120, |_| 1.0);
    let (_, v) = get(&a, "/api/v1/hosts/h1/pressure").await;
    let p: HostPressure = serde_json::from_value(v).unwrap();
    assert_eq!((p.window.as_str(), p.series.len()), ("30m", 120));
    let (_, v) = get(&a, "/api/v1/hosts/h1/pressure?window=24h").await;
    let p: HostPressure = serde_json::from_value(v).unwrap();
    assert_eq!(p.stats.samples, 480);
    assert!(p.series.len() <= 720);
}

#[tokio::test]
async fn a_synthetic_spike_is_not_sustained_through_the_api() {
    let a = app(1).await;
    // Forty minutes at 2%, with three minutes at 95% that ended a minute ago.
    feed(
        &a,
        40,
        |age| if (4..16).contains(&age) { 95.0 } else { 2.0 },
    );
    let (_, v) = get(&a, "/api/v1/hosts/h1/pressure?window=30m").await;
    let p: HostPressure = serde_json::from_value(v).unwrap();
    assert_eq!(p.stats.dists.cpu_some.unwrap().max, 95.0);
    assert!(p.stats.verdicts.cpu.long_p90.unwrap() < 25.0);
    assert_ne!(p.stats.verdicts.cpu.level, Some(Level::Sustained));
    // It shows up as a spike while the short window still holds it.
    assert_eq!(p.stats.verdicts.cpu.level, Some(Level::Spike));
}

#[tokio::test]
async fn pressure_that_holds_is_sustained() {
    let a = app(1).await;
    feed(&a, 45, |_| 60.0);
    let (_, v) = get(&a, "/api/v1/hosts/h1/pressure?window=5m").await;
    let p: HostPressure = serde_json::from_value(v).unwrap();
    assert_eq!(p.stats.verdicts.level, Some(Level::Sustained));
    assert_eq!(p.stats.verdicts.cpu.level, Some(Level::Sustained));
    assert_eq!(p.stats.verdicts.memory.level, None);
}

#[tokio::test]
async fn a_young_history_cannot_be_sustained_and_says_so() {
    let a = app(1).await;
    feed(&a, 10, |_| 99.0);
    let (_, v) = get(&a, "/api/v1/hosts/h1/pressure").await;
    let p: HostPressure = serde_json::from_value(v).unwrap();
    assert_eq!(p.stats.verdicts.cpu.level, Some(Level::Spike));
    assert!(
        p.notes.iter().any(|n| n.contains("30-minute")),
        "{:?}",
        p.notes
    );
}

#[tokio::test]
async fn commitment_comes_from_the_inventory_and_the_latest_sample() {
    let a = app(1).await;
    feed(&a, 5, |_| 1.0);
    let (_, v) = get(&a, "/api/v1/hosts/h1/pressure?window=5m").await;
    let p: HostPressure = serde_json::from_value(v).unwrap();
    let c = p.commitment.unwrap();
    // Fixtures: two running guests of 3 GiB and 2 vCPUs each; 8 GiB RAM less
    // a 1 GiB ARC ceiling; 2 threads.
    assert_eq!(c.committed_mem, 6 << 30);
    assert_eq!(c.usable_mem, Some(7 << 30));
    assert_eq!(c.vcpus, 4.0);
    assert_eq!(c.vcpu_ratio, Some(2.0));
}

#[tokio::test]
async fn a_host_with_no_pressure_says_why() {
    let a = app(1).await;
    a.store
        .record_tick(
            "h1",
            Some(&HostSample {
                t: now() - 5,
                mem_total: Some(1 << 30),
                ..HostSample::default()
            }),
            &[],
            &[HostEvent {
                t: now() - 5,
                kind: event::NO_AGENT.into(),
                detail: "no host agent is configured".into(),
            }],
        )
        .unwrap();
    let (_, v) = get(&a, "/api/v1/hosts/h1/pressure").await;
    let p: HostPressure = serde_json::from_value(v).unwrap();
    assert!(
        p.notes
            .iter()
            .any(|n| n.contains("no host agent is configured")),
        "{:?}",
        p.notes
    );
    assert!(p.stats.dists.cpu_some.is_none());
    assert_eq!(p.stats.verdicts.level, None);
    assert_eq!(p.events.len(), 1);
}

#[tokio::test]
async fn a_guests_pressure() {
    let a = app(1).await;
    feed(&a, 45, |_| 70.0);
    let (s, v) = get(&a, "/api/v1/guests/h1/9001/pressure?window=5m").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let p: GuestPressure = serde_json::from_value(v).unwrap();
    assert_eq!((p.host.as_str(), p.vmid), ("h1", 9001));
    assert_eq!(p.series.len(), 20);
    assert_eq!(p.series[0].cpu, Some(0.5));
    assert_eq!(p.stats.verdicts.cpu.level, Some(Level::Sustained));
    // A guest in the inventory with no samples is not an error.
    let (s, v) = get(&a, "/api/v1/guests/h1/101/pressure").await;
    assert_eq!(s, StatusCode::OK);
    let p: GuestPressure = serde_json::from_value(v).unwrap();
    assert!(p.series.is_empty() && !p.notes.is_empty());
}

#[tokio::test]
async fn refusals() {
    let a = app(1).await;
    for (uri, want) in [
        (
            "/api/v1/hosts/h1/pressure?window=1h",
            StatusCode::BAD_REQUEST,
        ),
        ("/api/v1/hosts/h1/pressure?window=", StatusCode::BAD_REQUEST),
        ("/api/v1/hosts/nope/pressure", StatusCode::NOT_FOUND),
        ("/api/v1/guests/nope/9001/pressure", StatusCode::NOT_FOUND),
        ("/api/v1/guests/h1/4242/pressure", StatusCode::NOT_FOUND),
        (
            "/api/v1/guests/h1/notanumber/pressure",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (s, v) = get(&a, uri).await;
        assert_eq!(s, want, "{uri}: {v}");
    }
    let cold = app(0).await;
    for uri in [
        "/api/v1/hosts/h1/pressure",
        "/api/v1/guests/h1/9001/pressure",
    ] {
        let (s, v) = get(&cold, uri).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        assert_eq!(v["code"], "starting");
    }
}

#[tokio::test]
async fn an_unopenable_history_says_why() {
    let a = app_unavailable().await;
    for uri in [
        "/api/v1/hosts/h1/pressure",
        "/api/v1/hosts/h1/pressure?window=5m",
        "/api/v1/guests/h1/9001/pressure",
    ] {
        let (s, v) = get(&a, uri).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        assert_eq!(v["code"], "pressure_unavailable");
        assert_eq!(
            v["error"],
            "pressure sampling is off: cannot open samples.db: disk I/O error"
        );
    }
    // Still behind the login.
    let req = Request::get("/api/v1/hosts/h1/pressure")
        .body(Body::empty())
        .unwrap();
    let resp = a.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_routes_need_a_login() {
    let a = app(1).await;
    let req = Request::get("/api/v1/hosts/h1/pressure")
        .body(Body::empty())
        .unwrap();
    let resp = a.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// Writes the answers the console's tests are fed, from this router, so they
/// are the server's and not hand-made. Run on purpose:
/// `CONCORD_DUMP_UI_FIXTURES=1 cargo test -p concord-server --test pressure dump -- --ignored`
#[tokio::test]
#[ignore = "writes files"]
async fn dump_ui_fixtures() {
    if std::env::var_os("CONCORD_DUMP_UI_FIXTURES").is_none() {
        return;
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui-tests/fixtures/pressure");
    std::fs::create_dir_all(&dir).unwrap();
    let save = |name: &str, status: StatusCode, body: &Value| {
        let f = serde_json::json!({ "status": status.as_u16(), "body": body });
        std::fs::write(
            dir.join(format!("{name}.json")),
            serde_json::to_string(&f).unwrap() + "\n",
        )
        .unwrap();
    };
    let a = app(1).await;
    feed(
        &a,
        45,
        |age| if (4..16).contains(&age) { 95.0 } else { 2.0 },
    );
    a.store
        .record_tick(
            "h1",
            None,
            &[],
            &[HostEvent {
                t: now() - 600,
                kind: event::REBOOT.into(),
                detail: "the kernel's boot id changed".into(),
            }],
        )
        .unwrap();
    let (s, v) = get(&a, "/api/v1/hosts/h1/pressure?window=30m").await;
    save("host_spike", s, &v);
    let (s, v) = get(&a, "/api/v1/guests/h1/9001/pressure?window=30m").await;
    save("guest", s, &v);
    let b = app(1).await;
    feed(&b, 45, |_| 60.0);
    let (s, v) = get(&b, "/api/v1/hosts/h1/pressure?window=30m").await;
    save("host_sustained", s, &v);
    let c = app(1).await;
    c.store
        .record_tick(
            "h1",
            Some(&HostSample {
                t: now() - 5,
                mem_total: Some(1 << 30),
                ..HostSample::default()
            }),
            &[],
            &[HostEvent {
                t: now() - 5,
                kind: event::NO_AGENT.into(),
                detail: "host pressure is not available: no host agent is configured for this host"
                    .into(),
            }],
        )
        .unwrap();
    let (s, v) = get(&c, "/api/v1/hosts/h1/pressure?window=30m").await;
    save("host_noagent", s, &v);
    let cold = app(0).await;
    let (s, v) = get(&cold, "/api/v1/hosts/h1/pressure").await;
    save("starting", s, &v);
    let (s, v) = get(&a, "/api/v1/hosts/nope/pressure").await;
    save("unknown_host", s, &v);
    let off = app_unavailable().await;
    let (s, v) = get(&off, "/api/v1/hosts/h1/pressure").await;
    save("unavailable", s, &v);
}

#[tokio::test]
async fn a_ten_minute_burst_is_never_sustained_through_the_api() {
    let a = app(1).await;
    // Fifty minutes with ten pinned at 95% ending five minutes ago.
    feed(
        &a,
        50,
        |age| if (20..60).contains(&age) { 95.0 } else { 2.0 },
    );
    let (_, v) = get(&a, "/api/v1/hosts/h1/pressure?window=30m").await;
    let p: HostPressure = serde_json::from_value(v).unwrap();
    assert_ne!(p.stats.verdicts.cpu.level, Some(Level::Sustained));
}

#[tokio::test]
async fn the_verdict_does_not_depend_on_the_window_asked_for() {
    let a = app(1).await;
    // Two hours at 60% (sustained), then seven hours at 15%, between the
    // lines: the six hours the verdict replays never saw the first part, so
    // it is quiet whatever window the figures cover.
    feed(&a, 9 * 60, |age| if age >= 7 * 240 { 60.0 } else { 15.0 });
    let mut levels = Vec::new();
    for w in ["5m", "30m", "24h"] {
        let (s, v) = get(&a, &format!("/api/v1/hosts/h1/pressure?window={w}")).await;
        assert_eq!(s, StatusCode::OK);
        let p: HostPressure = serde_json::from_value(v).unwrap();
        levels.push((p.stats.verdicts.cpu.level, p.stats.verdicts.level));
    }
    assert_eq!(levels[0], levels[1]);
    assert_eq!(levels[1], levels[2]);
    assert_eq!(levels[0].0, Some(Level::Quiet));
}

#[tokio::test]
async fn events_are_capped_and_counted() {
    let a = app(1).await;
    let at = now();
    let events: Vec<concord_core::pressure::HostEvent> = (0..120)
        .map(|i| concord_core::pressure::HostEvent {
            t: at - 3000 + i,
            kind: "agent_down".into(),
            detail: format!("flap {i}"),
        })
        .collect();
    a.store.record_tick("h1", None, &[], &events).unwrap();
    feed(&a, 5, |_| 1.0);
    let (_, v) = get(&a, "/api/v1/hosts/h1/pressure?window=5m").await;
    let p: HostPressure = serde_json::from_value(v).unwrap();
    assert_eq!(p.events.len(), 50);
    assert_eq!(p.events_total, 120);
    assert_eq!(p.events.last().unwrap().detail, "flap 119");
}
