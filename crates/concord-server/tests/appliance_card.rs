//! The node card and its alerts on the API, the Ack, and what the other subsystems say about an
//! appliance: the daemon's real router (the agent's fakes behind TLS) read by the controller's own
//! client and poller, served by the real router, next to a PVE host read as before.
//!
//! The answers the console's tests read (`ui-tests/fixtures/appliance/`) are the router's own,
//! kept in step by `ui_fixtures_are_what_the_server_answers`:
//! `CONCORD_WRITE_FIXTURES=1 cargo test -p concord-server --test appliance_card ui_fixtures`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use concord_agent::appliance::fake::{FakeServer, FAKE_ACTION_TOKEN, FAKE_INVENTORY_TOKEN};
use concord_config::{Config, Secrets};
use concord_inventory::{InventoryConfig, Poller};
use concord_pve::{FixtureSet, Method, PveApi, PveError};
use concord_server::agents::AgentDirectory;
use concord_server::appliance::{self, ApplianceState};
use concord_server::auth::Via;
use concord_server::placement::{self, PlacementState};
use concord_server::pressure::{self, ReportSource};
use concord_server::users::{Role, Users};
use concord_server::{router_with, AppState, Auth, AuthConfig, Identity, Source};
use concord_store::Store;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const NODE: &str = "board1";

/// `concord-bootctl status` of a board whose last update to slot A was rolled back.
const TRIAL_FAILED_A: &str = "booted_slot=B\nbooted_trial=0\nbooted_why=trialfailed\nbooted_script=main\nbooted_src=main\nstate=valid\nactive=B\ntrial=-\ntrial_tries_left=0\nunconfirmed_boots=0\nlast_trial_failed=A\nauto_switched=no\nscript_candidate=-\n";
/// A board that has booted twice without confirming: an alert nobody can acknowledge.
const UNCONFIRMED: &str = "booted_slot=A\nbooted_trial=0\nbooted_why=normal\nbooted_script=main\nbooted_src=main\nstate=valid\nactive=A\ntrial=-\ntrial_tries_left=0\nunconfirmed_boots=2\nlast_trial_failed=-\nauto_switched=no\nscript_candidate=-\n";

/// What stands between the controller and the board: it can make the card unreadable, change the
/// card as the daemon serves it (the fake board has no pool), and answer the acknowledgement
/// itself, recording each one.
struct Between {
    inner: Arc<dyn PveApi>,
    card_down: AtomicBool,
    /// Answer `POST /appliance/ack` here instead of asking the board (which has no such route yet).
    accept_acks: bool,
    acks: Mutex<Vec<String>>,
    pools: bool,
}

impl Between {
    fn new(inner: Arc<dyn PveApi>, accept_acks: bool, pools: bool) -> Arc<Between> {
        Arc::new(Between {
            inner,
            card_down: AtomicBool::new(false),
            accept_acks,
            acks: Mutex::new(Vec::new()),
            pools,
        })
    }
    fn acks(&self) -> Vec<String> {
        self.acks.lock().unwrap().clone()
    }
}

#[async_trait]
impl PveApi for Between {
    async fn request(&self, m: Method, p: &str, q: &[(&str, String)]) -> Result<Value, PveError> {
        if m == Method::Post && p == "/appliance/ack" {
            self.acks.lock().unwrap().push(format!("{m:?} {p}"));
            if self.accept_acks {
                return Ok(Value::Null);
            }
        }
        if p == "/appliance" && self.card_down.load(Ordering::SeqCst) {
            return Err(PveError::Timeout);
        }
        let mut v = self.inner.request(m, p, q).await?;
        if p == "/appliance" && self.pools {
            // One pool with a disk in the slow port, one that lost a disk: the fake board has none.
            v["board"]["storage"] = json!([
                {"name": "sda", "role": "data", "transport": "usb", "bytes": 1, "pool": "tank",
                 "usb": {"vendor_id": "152d", "product_id": "0578", "speed_mbps": 480}},
                {"name": "sdb", "role": "data", "transport": "usb", "bytes": 1, "pool": "tank",
                 "usb": {"vendor_id": "152d", "product_id": "0578", "speed_mbps": 5000}},
                {"name": "sdc", "role": "data", "transport": "usb", "bytes": 1, "pool": "scratch",
                 "usb": {"vendor_id": "0781", "product_id": "5530", "speed_mbps": 480}}]);
            v["pools"] = json!([
                {"name": "tank", "guid": "1111", "state": "DEGRADED", "size": 6000, "alloc": 2000, "free": 4000,
                 "vdevs": [{"name": "mirror-0", "state": "DEGRADED", "children": [
                     {"by_id": "usb-DISK_A", "state": "ONLINE"},
                     {"by_id": "usb-DISK_B", "state": "UNAVAIL"}]}]},
                {"name": "scratch", "guid": "2222", "state": "ONLINE", "size": 100, "alloc": 1, "free": 99,
                 "vdevs": [{"by_id": "usb-STICK", "state": "ONLINE"}]}]);
        }
        Ok(v)
    }
}

struct Env {
    router: axum::Router,
    admin: String,
    reader: String,
    board: FakeServer,
    between: Arc<Between>,
    poller: Poller,
    state: ApplianceState,
    secrets: Secrets,
    config: Config,
    clients: Vec<(String, Arc<dyn PveApi>)>,
    dir: tempfile::TempDir,
    _root: tempfile::TempDir,
}

struct Opts {
    accept_acks: bool,
    action_token: bool,
    pools: bool,
}

fn opts() -> Opts {
    Opts {
        accept_acks: true,
        action_token: true,
        pools: false,
    }
}

async fn env(o: Opts) -> Env {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let board = FakeServer::start(NODE, root.path()).await.unwrap();
    board.fakes.guests.configs.lock().unwrap().insert(
        200,
        "arch: arm64\nhostname: files\ncores: 2\nmemory: 384\n".into(),
    );
    board
        .fakes
        .guests
        .running
        .lock()
        .unwrap()
        .insert(200, Some(4321));
    let secrets_file = dir.path().join("secrets.toml");
    let action = if o.action_token {
        format!("\"sg1100/action\" = \"{FAKE_ACTION_TOKEN}\"\n")
    } else {
        String::new()
    };
    std::fs::write(
        &secrets_file,
        format!("sg1100 = \"{FAKE_INVENTORY_TOKEN}\"\n{action}"),
    )
    .unwrap();
    std::fs::set_permissions(&secrets_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = Config::parse(&format!(
        "secrets_file = {:?}\n[[hosts]]\nname = \"sg1100\"\nkind = \"appliance\"\napi_url = \"{}\"\nfingerprint = \"{}\"\n",
        secrets_file.display().to_string(),
        board.url(),
        board.fingerprint
    ))
    .unwrap();
    let secrets = Secrets::load(&config).unwrap();
    let mut real = config
        .build_clients(&secrets, Duration::from_secs(5))
        .unwrap();
    let between = Between::new(real.remove(0).1, o.accept_acks, o.pools);
    let api: Arc<dyn PveApi> = between.clone();

    let users = dir.path().join("users.toml");
    let admin = Users::add_token(&users, "admin1", Role::Admin).unwrap();
    let reader = Users::add_token(&users, "reader1", Role::ReadOnly).unwrap();
    let auth = Auth::new(AuthConfig::new(users, false)).unwrap();
    let pve: Arc<dyn PveApi> = Arc::new(FixtureSet::committed("9.2.21").unwrap().mock());
    let clients: Vec<(String, Arc<dyn PveApi>)> = vec![("h1".into(), pve), ("sg1100".into(), api)];
    let (poller, inventory) = Poller::new(clients.clone(), InventoryConfig::default());
    let mut poller = poller.with_kinds([
        ("h1".to_string(), concord_core::HostKind::Pve),
        ("sg1100".to_string(), concord_core::HostKind::Appliance),
    ]);
    poller.run_cycle().await;
    let state = ApplianceState {
        inventory: inventory.clone(),
        clients: Arc::new(appliance::clients(&config, &clients)),
    };
    let router = router_with(
        AppState {
            inventory: inventory.clone(),
        },
        auth.clone(),
        appliance::routes(state.clone()),
    );
    Env {
        router,
        admin: admin.to_string(),
        reader: reader.to_string(),
        board,
        between,
        poller,
        state,
        secrets,
        config,
        clients,
        dir,
        _root: root,
    }
}

async fn call(
    router: &axum::Router,
    token: Option<&str>,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    // A write through a token needs no CSRF header; a session would.
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    let resp = router
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get(e: &Env, uri: &str) -> (StatusCode, Value) {
    call(&e.router, Some(&e.admin), "GET", uri, None).await
}

async fn ack(e: &Env, token: &str, alert: &str) -> (StatusCode, Value) {
    call(
        &e.router,
        Some(token),
        "POST",
        "/api/v1/hosts/sg1100/appliance/ack",
        Some(json!({ "alert": alert })),
    )
    .await
}

fn trial_failed(e: &Env, status: &str) {
    *e.board.fakes.bootctl.status.lock().unwrap() = Ok(status.into());
}

const ONE: &str = "/api/v1/hosts/sg1100/appliance";

#[tokio::test]
async fn the_card_is_served_with_its_alerts_named_by_kind_and_id() {
    let mut e = env(opts()).await;
    trial_failed(&e, TRIAL_FAILED_A);
    e.poller.run_cycle().await;
    let (s, v) = get(&e, ONE).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let a = &v["appliance"];
    assert_eq!(
        (a["host"].as_str(), a["stale"].as_bool()),
        (Some("sg1100"), Some(false))
    );
    assert_eq!(a["card"]["node"], NODE);
    assert_eq!(a["card"]["image"]["booted_slot"], "B");
    assert_eq!(a["card"]["image"]["last_trial_failed"], "A");
    let slots = a["card"]["image"]["slots"].as_array().unwrap();
    assert!(
        slots
            .iter()
            .any(|s| s["slot"] == "B" && s["booted"] == true),
        "{slots:?}"
    );
    let alerts = a["card"]["alerts"].as_array().unwrap();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(
        (
            alerts[0]["id"].as_str(),
            alerts[0]["kind"].as_str(),
            alerts[0]["ackable"].as_bool()
        ),
        (Some("trial_failed:A"), Some("trial_failed"), Some(true))
    );
    assert_eq!(alerts[0]["message"], "update to slot A rolled back");
    // A PVE host has no card, and a host that is not there is not an appliance either.
    assert_eq!(
        get(&e, "/api/v1/hosts/h1/appliance").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&e, "/api/v1/hosts/nope/appliance").await.0,
        StatusCode::NOT_FOUND
    );
    // Signed in only.
    let (s, _) = call(&e.router, None, "GET", ONE, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_list_holds_the_appliances_and_not_the_pve_hosts() {
    let e = env(opts()).await;
    let (s, v) = get(&e, "/api/v1/appliances").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let names: Vec<&str> = v["appliances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["host"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["sg1100"]);
    assert!(v["cycle"].is_u64() && v["taken_at"].is_u64());
}

#[tokio::test]
async fn pools_carry_state_link_speed_and_their_alerts() {
    let e = env(Opts {
        pools: true,
        ..opts()
    })
    .await;
    let (_, v) = get(&e, ONE).await;
    let c = &v["appliance"]["card"];
    let pools = c["pools"].as_array().unwrap();
    let tank = pools.iter().find(|p| p["guid"] == "1111").unwrap();
    assert_eq!(
        (tank["state"].as_str(), tank["link_mbps"].as_u64()),
        (Some("DEGRADED"), Some(480))
    );
    assert_eq!(
        tank["devices"][1],
        json!({"name": "usb-DISK_B", "state": "UNAVAIL"})
    );
    let ids: Vec<&str> = c["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    // By guid, so a pool that is renamed or replaced under a name is not the same alert.
    for want in [
        "pool_unhealthy:1111",
        "pool_slow_link:1111",
        "pool_slow_link:2222",
    ] {
        assert!(ids.contains(&want), "{want} in {ids:?}");
    }
    assert!(!ids.contains(&"pool_unhealthy:2222"), "{ids:?}");
}

#[tokio::test]
async fn an_admin_acknowledges_and_the_board_is_asked_once() {
    let mut e = env(opts()).await;
    trial_failed(&e, TRIAL_FAILED_A);
    e.poller.run_cycle().await;
    let (s, v) = ack(&e, &e.admin.clone(), "trial_failed:A").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["acknowledged"], true);
    assert_eq!(v["alert"], "trial_failed:A");
    assert_eq!(e.between.acks(), ["Post /appliance/ack"]);
}

#[tokio::test]
async fn a_read_only_user_cannot_acknowledge_at_the_gate_or_in_the_handler() {
    let mut e = env(opts()).await;
    trial_failed(&e, TRIAL_FAILED_A);
    e.poller.run_cycle().await;
    // The gate refuses the write.
    let (s, _) = ack(&e, &e.reader.clone(), "trial_failed:A").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(e.between.acks().is_empty());
    // And a route merged some other way, without the gate, still refuses: the handler asks again.
    let ungated = appliance::routes(e.state.clone()).layer(axum::Extension(Identity {
        user: "reader1".into(),
        role: Role::ReadOnly,
        via: Via::Token,
        source: Source::Local,
    }));
    let (s, v) = call(
        &ungated,
        None,
        "POST",
        "/api/v1/hosts/sg1100/appliance/ack",
        Some(json!({"alert": "trial_failed:A"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(e.between.acks().is_empty(), "the board was asked");
    // The same route for an admin goes through, so the refusal above was the role's.
    let admin = appliance::routes(e.state.clone()).layer(axum::Extension(Identity {
        user: "admin1".into(),
        role: Role::Admin,
        via: Via::Token,
        source: Source::Local,
    }));
    let (s, v) = call(
        &admin,
        None,
        "POST",
        "/api/v1/hosts/sg1100/appliance/ack",
        Some(json!({"alert": "trial_failed:A"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(e.between.acks().len(), 1);
}

#[tokio::test]
async fn an_ack_names_a_current_acknowledgeable_alert_or_is_refused() {
    let mut e = env(opts()).await;
    let admin = e.admin.clone();
    // Nothing is wrong: there is nothing to acknowledge.
    let (s, v) = ack(&e, &admin, "trial_failed:A").await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    // An alert that exists and that nobody can acknowledge.
    trial_failed(&e, UNCONFIRMED);
    e.poller.run_cycle().await;
    let (s, v) = ack(&e, &admin, "unconfirmed_boots").await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("not_ackable")),
        "{v}"
    );
    // Another slot's alert is not this one.
    trial_failed(&e, TRIAL_FAILED_A);
    e.poller.run_cycle().await;
    assert_eq!(
        ack(&e, &admin, "trial_failed:B").await.0,
        StatusCode::NOT_FOUND
    );
    // The body is `{"alert": id}` and nothing else.
    for body in [
        json!({}),
        json!({"alert": "trial_failed:A", "all": true}),
        json!("x"),
    ] {
        let (s, _) = call(
            &e.router,
            Some(&admin),
            "POST",
            &format!("{ONE}/ack"),
            Some(body),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    let (s, _) = call(
        &e.router,
        Some(&admin),
        "POST",
        "/api/v1/hosts/h1/appliance/ack",
        Some(json!({"alert": "x"})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(
        e.between.acks().is_empty(),
        "none of these reached the board"
    );
}

#[tokio::test]
async fn a_board_that_has_no_ack_route_is_not_supported_with_its_own_reason() {
    // The daemon of this build has no `POST /v1/appliance/ack` (it is built with the OS update);
    // the controller says so and does not pretend the alert was cleared.
    let mut e = env(Opts {
        accept_acks: false,
        ..opts()
    })
    .await;
    trial_failed(&e, TRIAL_FAILED_A);
    e.poller.run_cycle().await;
    let (s, v) = ack(&e, &e.admin.clone(), "trial_failed:A").await;
    assert_eq!(s, StatusCode::NOT_IMPLEMENTED, "{v}");
    assert_eq!(v["code"], "not_supported");
    assert!(v["error"].as_str().is_some_and(|r| !r.is_empty()), "{v}");
    assert_eq!(
        e.between.acks().len(),
        1,
        "the board was asked, and said no"
    );
}

#[tokio::test]
async fn without_an_action_token_the_board_is_read_only_and_ack_says_so() {
    let mut e = env(Opts {
        accept_acks: false,
        action_token: false,
        ..opts()
    })
    .await;
    trial_failed(&e, TRIAL_FAILED_A);
    e.poller.run_cycle().await;
    let (s, v) = ack(&e, &e.admin.clone(), "trial_failed:A").await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("read_only")),
        "{v}"
    );
    assert!(v["error"].as_str().unwrap().contains("action token"), "{v}");
}

#[tokio::test]
async fn a_card_that_was_not_read_is_shown_old_and_cannot_be_acknowledged() {
    let mut e = env(opts()).await;
    trial_failed(&e, TRIAL_FAILED_A);
    e.poller.run_cycle().await;
    e.between.card_down.store(true, Ordering::SeqCst);
    e.poller.run_cycle().await;
    let (_, v) = get(&e, ONE).await;
    let a = &v["appliance"];
    assert_eq!(a["stale"], true);
    assert!(
        a["appliance_error"].as_str().is_some_and(|w| !w.is_empty()),
        "{a}"
    );
    // The last card is still there to read, marked old.
    assert_eq!(a["card"]["alerts"][0]["id"], "trial_failed:A");
    let (s, v) = ack(&e, &e.admin.clone(), "trial_failed:A").await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("card_stale")),
        "{v}"
    );
    assert!(e.between.acks().is_empty());
}

#[tokio::test]
async fn the_sampler_reads_the_board_through_its_own_client() {
    let e = env(opts()).await;
    let store = Arc::new(Store::open(&e.dir.path().join("concord.db")).unwrap());
    let agents = Arc::new(AgentDirectory::new(&e.config, &e.secrets, store));
    let hosts = pressure::hosts(&e.config, &agents, &e.clients);
    let board = hosts.iter().find(|h| h.name == "sg1100").unwrap();
    // No host agent is looked up: the answer is the board's `GET /v1/host/report`, unwrapped.
    let source: Arc<dyn ReportSource> = (board.agent)().expect("a source for the board");
    let facts = source.report().await.expect("the board's host report");
    assert!(facts.uptime_secs.is_some());
}

#[tokio::test]
async fn an_x86_guest_is_never_offered_the_arm_board_and_an_arm_guest_is_refused_an_x86_host() {
    let e = env(opts()).await;
    // The fake daemon answers as the machine the test runs on; this board is the arm one.
    let arm = Arm(e.clients[1].1.clone());
    let clients: Vec<(String, Arc<dyn PveApi>)> =
        vec![e.clients[0].clone(), ("sg1100".into(), Arc::new(arm))];
    let (poller, inventory) = Poller::new(clients, InventoryConfig::default());
    let mut poller = poller.with_kinds([
        ("h1".to_string(), concord_core::HostKind::Pve),
        ("sg1100".to_string(), concord_core::HostKind::Appliance),
    ]);
    poller.run_cycle().await;
    let store = Arc::new(Store::open(&e.dir.path().join("placement.db")).unwrap());
    let router = router_with(
        AppState {
            inventory: inventory.clone(),
        },
        Auth::new(AuthConfig::new(e.dir.path().join("users.toml"), false)).unwrap(),
        placement::routes(PlacementState {
            store,
            inventory: inventory.clone(),
        }),
    );
    let snap = inventory.current().unwrap();
    let h1 = snap.hosts.iter().find(|h| h.name == "h1").unwrap();
    assert_eq!(h1.arch.as_deref(), Some("amd64"));
    // A container of h1 whose config was read: amd64, by its own `arch` line or PVE's default.
    let ct = h1
        .guests
        .iter()
        .find(|g| g.kind == concord_core::GuestKind::Lxc && g.config.is_some())
        .expect("a container of the fixture estate");
    assert_eq!(h1.guest_arch(ct), Some("amd64"));
    let (s, v) = call(
        &router,
        Some(&e.admin),
        "GET",
        &format!("/api/v1/guests/h1/{}/placement", ct.vmid),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let verdict = |v: &Value, host: &str| {
        v["verdicts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["host"] == host)
            .unwrap()
            .clone()
    };
    let board = verdict(&v, "sg1100");
    assert_eq!(board["verdict"], "deny", "{v}");
    let why = board["reason"].as_str().unwrap();
    assert!(
        why.contains("amd64") && why.contains("arm64") && why.contains("sg1100"),
        "{why}"
    );
    // Where it runs it may stay.
    assert_ne!(verdict(&v, "h1")["verdict"], "deny", "{v}");
    // The board's own container is arm64 by the board's word, and does not go to the x86 host.
    let (s, v) = call(
        &router,
        Some(&e.admin),
        "GET",
        "/api/v1/guests/sg1100/200/placement",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let to_h1 = verdict(&v, "h1");
    assert_eq!(to_h1["verdict"], "deny", "{v}");
    let why = to_h1["reason"].as_str().unwrap();
    assert!(why.contains("arm64") && why.contains("amd64"), "{why}");
}

/// The board as the arm one it is: the fake daemon reports the machine the test runs on.
struct Arm(Arc<dyn PveApi>);

#[async_trait]
impl PveApi for Arm {
    async fn request(&self, m: Method, p: &str, q: &[(&str, String)]) -> Result<Value, PveError> {
        let mut v = self.0.request(m, p, q).await?;
        if p == format!("/nodes/{NODE}/status") {
            v["current-kernel"]["machine"] = json!("aarch64");
        }
        if p == "/appliance" {
            v["board"]["arch"] = json!("arm64");
            if let Some(g) = v["guests"].as_array_mut() {
                for e in g {
                    e["arch"] = json!("arm64");
                }
            }
        }
        Ok(v)
    }
}

#[tokio::test]
async fn ui_fixtures_are_what_the_server_answers() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui-tests/fixtures/appliance");
    let check = |name: &str, status: StatusCode, mut body: Value| {
        // The clock and what varies from run to run are not what is being kept.
        for k in ["cycle", "taken_at"] {
            if body.get(k).is_some() {
                body[k] = json!(1);
            }
        }
        if let Some(list) = body.get_mut("appliances").and_then(Value::as_array_mut) {
            list.iter_mut().for_each(steady);
        }
        if let Some(a) = body.get_mut("appliance") {
            steady(a);
        }
        let want = serde_json::to_string_pretty(&json!({"status": status.as_u16(), "body": body}))
            .unwrap()
            + "\n";
        let file = dir.join(format!("{name}.json"));
        if std::env::var_os("CONCORD_WRITE_FIXTURES").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&file, &want).unwrap();
        }
        let have = std::fs::read_to_string(&file).unwrap_or_default();
        assert_eq!(have, want, "{name}: rerun with CONCORD_WRITE_FIXTURES=1");
    };
    fn steady(a: &mut Value) {
        a["last_success"] = json!(1);
        if let Some(c) = a.get_mut("card") {
            for k in ["agent_rss", "os_used", "unallocated"] {
                if c["memory"].get(k).is_some() {
                    c["memory"][k] = json!(1000);
                }
            }
            if let Some(slots) = c["image"]["slots"].as_array_mut() {
                for s in slots {
                    if s["installed_at"].is_number() {
                        s["installed_at"] = json!(1);
                    }
                }
            }
        }
    }

    // A board with nothing wrong.
    let clean = env(opts()).await;
    let (s, v) = get(&clean, "/api/v1/appliances").await;
    check("list_clean", s, v);

    // A rolled-back update, a pool that lost a disk and a disk in the slow port, and a PVE host.
    let mut bad = env(Opts {
        pools: true,
        ..opts()
    })
    .await;
    trial_failed(&bad, TRIAL_FAILED_A);
    bad.poller.run_cycle().await;
    let (s, v) = get(&bad, "/api/v1/appliances").await;
    check("list_alerts", s, v);
    let (s, v) = get(&bad, ONE).await;
    check("host_alerts", s, v);
    let admin = bad.admin.clone();
    let (s, v) = ack(&bad, &admin, "trial_failed:A").await;
    check("ack_ok", s, v);
    let reader = bad.reader.clone();
    let (s, v) = ack(&bad, &reader, "trial_failed:A").await;
    check("ack_readonly", s, v);
    let (s, v) = ack(&bad, &admin, "pool_unhealthy:1111").await;
    check("ack_not_ackable", s, v);

    // The card cannot be read this poll.
    bad.between.card_down.store(true, Ordering::SeqCst);
    bad.poller.run_cycle().await;
    let (s, v) = get(&bad, "/api/v1/appliances").await;
    check("list_stale", s, v);
    let (s, v) = ack(&bad, &admin, "trial_failed:A").await;
    check("ack_stale", s, v);

    // A daemon without the ack route.
    let mut old = env(Opts {
        accept_acks: false,
        ..opts()
    })
    .await;
    trial_failed(&old, TRIAL_FAILED_A);
    old.poller.run_cycle().await;
    let admin = old.admin.clone();
    let (s, v) = ack(&old, &admin, "trial_failed:A").await;
    check("ack_not_supported", s, v);
}
