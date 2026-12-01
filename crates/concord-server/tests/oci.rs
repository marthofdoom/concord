//! The OCI update API over the real router: roles, jobs, restarts and the
//! store. PVE is a `MockPve`: `/version`, `/nodes` and `/pools` answer with
//! captured responses (CON-47); the guest list and configs are written here,
//! shaped as PVE 9.2 returns them, so each test controls what the guests
//! mount.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use concord_inventory::{InventoryConfig, Poller};
use concord_oci::{Digest, ImageConfig, ImageRef, ImageResolver, OciError, Platform, Resolved};
use concord_pve::{Method, MockPve, PveApi};
use concord_server::leases;
use concord_server::oci::{self, Oci, OciHost, Settings, Updater};
use concord_server::users::{Role, Users};
use concord_server::{router_with, AppState, Auth, AuthConfig};
use concord_store::Store;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const D_OLD: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const D_NEW: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const D_CFG: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
const INSTANCE: &str = "0123456789abcdef";
const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../concord-pve/tests/fixtures/pve-9.2.28"
);

fn fixture(name: &str) -> Value {
    let p = Path::new(FIXTURES).join(name);
    serde_json::from_slice(&std::fs::read(p).expect("fixture")).expect("json")
}

/// A registry whose answer the test sets, and can hold back.
struct FakeRegistry {
    digest: Mutex<String>,
    gate: tokio::sync::Semaphore,
    /// Resolves asked for so far, held at the gate or not.
    asked: std::sync::atomic::AtomicUsize,
}

impl FakeRegistry {
    fn new(open: bool) -> Arc<Self> {
        Arc::new(FakeRegistry {
            digest: Mutex::new(D_OLD.into()),
            asked: std::sync::atomic::AtomicUsize::new(0),
            gate: tokio::sync::Semaphore::new(if open {
                tokio::sync::Semaphore::MAX_PERMITS
            } else {
                0
            }),
        })
    }
}

#[async_trait]
impl ImageResolver for FakeRegistry {
    async fn resolve(&self, image: &ImageRef, platform: &Platform) -> Result<Resolved, OciError> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _p = self.gate.acquire().await.expect("gate");
        let d: Digest = self.digest.lock().unwrap().parse().expect("digest");
        Ok(Resolved {
            reference: image.clone(),
            index_digest: None,
            platform_digest: d,
            config_digest: D_CFG.parse().expect("digest"),
            platform: platform.clone(),
            config: ImageConfig::default(),
        })
    }
}

/// The inventory's view: node1 with an OCI container (120), a system
/// container (121) and one whose config PVE withholds (122).
fn inventory_pve() -> MockPve {
    let status = json!({"status": "running", "vmid": 120, "uptime": 50});
    MockPve::new()
        .on(Method::Get, "/version", fixture("version.json"))
        .on(Method::Get, "/nodes", fixture("nodes.json"))
        .on(Method::Get, "/nodes/node1/qemu", json!([]))
        .on(
            Method::Get,
            "/nodes/node1/lxc",
            json!([
                {"vmid": 120, "name": "app1", "status": "running", "type": "lxc"},
                {"vmid": 121, "name": "sys1", "status": "running", "type": "lxc"},
            ]),
        )
        .on(Method::Get, "/nodes/node1/lxc/120/config", app_config())
        .on(
            Method::Get,
            "/nodes/node1/lxc/121/config",
            json!({"hostname": "sys1", "rootfs": "local:121/vm-121-disk-0.raw,size=1G", "digest": "0"}),
        )
        .on(Method::Get, "/nodes/node1/lxc/120/status/current", status.clone())
        .on(Method::Get, "/nodes/node1/lxc/121/status/current", status)
}

/// Another node, with no guests: the captured `/nodes` with its name changed.
fn second_host() -> MockPve {
    let nodes = fixture("nodes.json").to_string().replace("node1", "node2");
    MockPve::new()
        .on(Method::Get, "/version", fixture("version.json"))
        .on(
            Method::Get,
            "/nodes",
            serde_json::from_str(&nodes).expect("json"),
        )
        .on(Method::Get, "/nodes/node2/qemu", json!([]))
        .on(Method::Get, "/nodes/node2/lxc", json!([]))
}

fn app_config() -> Value {
    json!({
        "hostname": "app1",
        "arch": "amd64",
        "entrypoint": "/init",
        "rootfs": "local:120/vm-120-disk-0.raw,size=1G",
        "mp0": "/srv/app1/conf/,mp=/config",
        "mp1": "/srv/media,mp=/media",
        "mp2": "/srv/shared,mp=/shared,ro=1",
        "mp3": "local:120/vm-120-disk-1.raw,mp=/data,backup=1,size=1G",
        "digest": "0",
    })
}

/// What the update token sees.
fn update_pve() -> Arc<MockPve> {
    Arc::new(update_routes())
}

fn update_routes() -> MockPve {
    MockPve::new()
        .on(Method::Get, "/nodes/node1/lxc/120/config", app_config())
        .on(
            Method::Get,
            "/nodes/node1/lxc",
            json!([{"vmid": 120, "name": "app1", "status": "running", "type": "lxc"}]),
        )
        .on(
            Method::Get,
            "/pools",
            serde_json::from_str(include_str!(
                "../../concordctl/src/fixtures/pools_member.json"
            ))
            .expect("pools"),
        )
}

struct App {
    router: axum::Router,
    admin: String,
    reader: String,
    oci: Arc<Oci>,
    update: Arc<MockPve>,
    registry: Arc<FakeRegistry>,
}

struct Env {
    dir: tempfile::TempDir,
    admin: String,
    reader: String,
}

impl Env {
    fn new() -> Env {
        let dir = tempfile::tempdir().expect("tmp");
        let users = dir.path().join("users.toml");
        let admin = Users::add_token(&users, "admin1", Role::Admin)
            .expect("token")
            .to_string();
        let reader = Users::add_token(&users, "reader1", Role::ReadOnly)
            .expect("token")
            .to_string();
        Env { dir, admin, reader }
    }

    fn journal_dir(&self) -> std::path::PathBuf {
        self.dir.path().join("journal")
    }

    /// The server as it starts, over the store and journals in this env.
    async fn start(&self, registry: Arc<FakeRegistry>) -> App {
        self.start_with(registry, 4, update_pve()).await
    }

    async fn start_with(
        &self,
        registry: Arc<FakeRegistry>,
        max_jobs: usize,
        update: Arc<MockPve>,
    ) -> App {
        self.build(registry, max_jobs, update, true).await
    }

    /// The server as it starts while no host has answered yet: no snapshot,
    /// so nothing is settled until a test hands `reconcile_leases` one.
    async fn start_blind(&self, registry: Arc<FakeRegistry>) -> App {
        self.build(registry, 4, update_pve(), false).await
    }

    async fn build(
        &self,
        registry: Arc<FakeRegistry>,
        max_jobs: usize,
        update: Arc<MockPve>,
        poll: bool,
    ) -> App {
        let users = self.dir.path().join("users.toml");
        let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
        let inv: Arc<dyn PveApi> = Arc::new(inventory_pve());
        let (mut poller, inventory) = Poller::new(
            vec![("h1".into(), inv), ("h2".into(), Arc::new(second_host()))],
            InventoryConfig::default(),
        );
        if poll {
            poller.run_cycle().await;
        }
        let store = Arc::new(Store::open(&self.dir.path().join("concord.db")).expect("store"));
        let hosts = vec![
            OciHost {
                name: "h1".into(),
                updates: Ok(Updater {
                    api: update.clone(),
                    agent: None,
                    pool: "concord-update".into(),
                    scratch: 9180..=9189,
                    template_storage: "local".into(),
                    backup_storage: "bk1".into(),
                    platform: Platform::linux_amd64(),
                    template_prefix: "concord-".into(),
                    check_pool: true,
                }),
            },
            OciHost {
                name: "h2".into(),
                updates: Err("no [hosts.updates] in the configuration for this host".into()),
            },
        ];
        let mut settings = Settings::new(self.journal_dir(), Duration::from_secs(3600));
        settings.max_jobs = max_jobs;
        // As in production, the id outlives a restart.
        settings.instance_id = INSTANCE.into();
        let oci =
            Oci::new(store, inventory.clone(), registry.clone(), hosts, settings).expect("oci");
        App {
            router: router_with(
                AppState { inventory },
                auth,
                leases::routes(oci.leases().clone()).merge(oci::routes(oci.clone())),
            ),
            admin: self.admin.clone(),
            reader: self.reader.clone(),
            oci,
            update,
            registry,
        }
    }
}

async fn call(
    app: &App,
    token: &str,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(match body {
            Some(b) => Body::from(b.to_string()),
            None => Body::empty(),
        })
        .expect("req");
    let resp = app.router.clone().oneshot(req).await.expect("resp");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let v = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}))
    };
    (status, v)
}

async fn get(app: &App, uri: &str) -> Value {
    let (s, v) = call(app, &app.reader, "GET", uri, None).await;
    assert_eq!(s, StatusCode::OK, "{uri}: {v}");
    v
}

async fn post(app: &App, uri: &str, body: Value) -> (StatusCode, Value) {
    call(app, &app.admin, "POST", uri, Some(body)).await
}

async fn wait_job(app: &App, id: &str) -> Value {
    for _ in 0..500 {
        let v = get(app, &format!("/api/v1/jobs/{id}")).await;
        if v["state"] != "running" {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("job {id} did not end");
}

fn guest(list: &Value, vmid: u64) -> &Value {
    list["guests"]
        .as_array()
        .expect("guests")
        .iter()
        .find(|g| g["vmid"] == vmid && g["host"] == "h1")
        .unwrap_or_else(|| panic!("no guest {vmid} in {list}"))
}

const POSTS: &[&str] = &[
    "/api/v1/oci/h1/120/adopt",
    "/api/v1/oci/h1/120/binds",
    "/api/v1/oci/h1/120/check",
    "/api/v1/oci/h1/120/plan",
    "/api/v1/oci/h1/120/update",
    "/api/v1/oci/h1/120/commit",
    "/api/v1/oci/h1/120/rollback",
    "/api/v1/oci/h1/120/recover",
    "/api/v1/oci/h1/120/discard-parked",
    "/api/v1/oci/import",
];

#[tokio::test]
async fn a_read_only_caller_gets_403_on_every_post_and_nothing_happens() {
    let env = Env::new();
    let app = env.start(FakeRegistry::new(true)).await;
    for uri in POSTS {
        let (s, v) = call(&app, &app.reader, "POST", uri, Some(json!({}))).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{uri}: {v}");
        assert!(v["error"].is_string(), "{uri}");
    }
    // And nobody at all gets in.
    let (s, _) = call(&app, "nonsense", "GET", "/api/v1/oci", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(app.update.calls().is_empty());
    assert!(get(&app, "/api/v1/jobs").await["jobs"]
        .as_array()
        .expect("jobs")
        .is_empty());
}

#[tokio::test]
async fn the_list_covers_oci_containers_and_says_why_a_host_has_no_updates() {
    let env = Env::new();
    let app = env.start(FakeRegistry::new(true)).await;
    let v = get(&app, "/api/v1/oci").await;
    assert_eq!(
        v["hosts"],
        json!([
            {"host": "h1", "updates_enabled": true, "reason": null, "source": "config"},
            {"host": "h2", "updates_enabled": false, "reason": "no [hosts.updates] in the configuration for this host", "source": "none"},
        ])
    );
    let g = guest(&v, 120);
    assert_eq!(g["state"], "unmanaged");
    assert_eq!(g["name"], "app1");
    assert_eq!(g["reference"], Value::Null);
    assert_eq!(g["update_available"], false);
    assert_eq!(g["parked"], json!([]));
    assert_eq!(
        g["binds"],
        json!([
            {"mp": "mp0", "path": "/srv/app1/conf/", "read_only": false, "class": "unclassified"},
            {"mp": "mp1", "path": "/srv/media", "read_only": false, "class": "unclassified"},
            {"mp": "mp2", "path": "/srv/shared", "read_only": true, "class": "read-only"},
        ])
    );
    // A system container is not listed; asked for by name it is still shown.
    assert!(v["guests"]
        .as_array()
        .expect("guests")
        .iter()
        .all(|g| g["vmid"] != 121));
    let d = get(&app, "/api/v1/oci/h1/121").await;
    assert_eq!(
        (d["state"].clone(), d["history"].clone()),
        (json!("unmanaged"), json!([]))
    );
    let (s, _) = call(&app, &app.reader, "GET", "/api/v1/oci/h1/999", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, &app.reader, "GET", "/api/v1/oci/nohost/120", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = call(&app, &app.reader, "GET", "/api/v1/oci/h1/x", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

#[tokio::test]
async fn adopt_classify_and_check_run_through_to_history() {
    let env = Env::new();
    let app = env.start(FakeRegistry::new(true)).await;

    let (s, v) = post(
        &app,
        "/api/v1/oci/h1/120/adopt",
        json!({"reference": "docker.io/library/app1:1", "digest": null}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["recorded"].clone(), v["platform_digest"].clone()),
        (json!(true), json!(D_OLD))
    );
    // Only reads reached PVE.
    assert!(app.update.calls().iter().all(|c| c.method == Method::Get));

    let (s, v) = post(
        &app,
        "/api/v1/oci/h1/120/binds",
        json!({"mp0": "config", "mp1": "bulk"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let classes: Vec<&str> = v["binds"]
        .as_array()
        .expect("binds")
        .iter()
        .map(|b| b["class"].as_str().expect("class"))
        .collect();
    assert_eq!(classes, ["config", "bulk", "read-only"]);
    for (body, why) in [
        (json!({"mp2": "config"}), "read-only"),
        (json!({"mp3": "config"}), "not a bind"),
        (json!({"mp0": "data"}), "config"),
        (json!({}), "at least one"),
    ] {
        let (s, v) = post(&app, "/api/v1/oci/h1/120/binds", body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{why}: {v}");
    }

    *app.registry.digest.lock().unwrap() = D_NEW.into();
    let (s, v) = post(&app, "/api/v1/oci/h1/120/check", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let job = wait_job(&app, v["job"].as_str().expect("id")).await;
    assert_eq!(job["state"], "done", "{job}");
    assert_eq!(job["kind"], "check");
    assert!(job["result"]
        .as_str()
        .expect("result")
        .contains("update available"));

    let g = get(&app, "/api/v1/oci/h1/120").await;
    assert_eq!(g["state"], "idle");
    assert_eq!(g["reference"], "docker.io/library/app1:1");
    assert_eq!(g["platform_digest"], D_OLD);
    assert_eq!(g["latest"]["platform_digest"], D_NEW);
    assert_eq!(g["update_available"], true);
    assert_eq!(g["last"], Value::Null);
    let kinds: Vec<&str> = g["history"]
        .as_array()
        .expect("history")
        .iter()
        .map(|h| h["kind"].as_str().expect("kind"))
        .collect();
    assert_eq!(kinds, ["check", "binds", "adopt"]);
    assert!(get(&app, "/api/v1/jobs?active=1").await["jobs"]
        .as_array()
        .expect("jobs")
        .is_empty());
    assert_eq!(
        get(&app, "/api/v1/jobs").await["jobs"]
            .as_array()
            .expect("jobs")
            .len(),
        1
    );
}

#[tokio::test]
async fn a_second_job_on_a_guest_is_409_and_the_first_finishes_without_its_client() {
    let env = Env::new();
    let app = env.start(FakeRegistry::new(false)).await;
    app.oci.store().put_image("h1", 120, &image()).expect("put");
    let (s, v) = post(&app, "/api/v1/oci/h1/120/check", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let id = v["job"].as_str().expect("id").to_string();
    // The client is gone; the job is held at the registry.
    for uri in [
        "/api/v1/oci/h1/120/check",
        "/api/v1/oci/h1/120/update",
        "/api/v1/oci/h1/120/discard-parked",
    ] {
        let (s, v) = post(&app, uri, json!({})).await;
        assert_eq!(s, StatusCode::CONFLICT, "{uri}: {v}");
        assert_eq!(
            (v["code"].clone(), v["job"].clone()),
            (json!("busy"), json!(id))
        );
    }
    let (s, v) = post(
        &app,
        "/api/v1/oci/h1/120/adopt",
        json!({"reference": "docker.io/library/app1:1"}),
    )
    .await;
    assert_eq!(
        (s, v["code"].clone()),
        (StatusCode::CONFLICT, json!("busy"))
    );
    let listed = get(&app, "/api/v1/oci").await;
    assert_eq!(
        (
            guest(&listed, 120)["state"].clone(),
            guest(&listed, 120)["job"].clone()
        ),
        (json!("job-running"), json!(id))
    );
    let active = get(&app, "/api/v1/jobs?active=1").await;
    assert_eq!(active["jobs"][0]["id"], id);
    assert_eq!(active["jobs"][0]["state"], "running");

    app.registry
        .gate
        .add_permits(tokio::sync::Semaphore::MAX_PERMITS / 2);
    let job = wait_job(&app, &id).await;
    assert_eq!(job["state"], "done", "{job}");
    let (s, v) = post(&app, "/api/v1/oci/h1/120/check", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_job(&app, v["job"].as_str().expect("id")).await;
}

#[tokio::test]
async fn failed_jobs_say_why_and_steps_without_an_update_are_refused() {
    let env = Env::new();
    let app = env.start(FakeRegistry::new(true)).await;
    // Not adopted: a check has nothing to resolve.
    let (s, v) = post(&app, "/api/v1/oci/h1/120/check", json!({})).await;
    assert_eq!(
        (s, v["code"].clone()),
        (StatusCode::CONFLICT, json!("not_adopted"))
    );
    for step in ["commit", "rollback", "recover"] {
        let (s, v) = post(&app, &format!("/api/v1/oci/h1/120/{step}"), json!({})).await;
        assert_eq!(
            (s, v["code"].clone()),
            (StatusCode::CONFLICT, json!("no_update")),
            "{step}"
        );
    }
    let (s, v) = post(&app, "/api/v1/oci/h2/120/update", json!({})).await;
    assert_eq!(
        (s, v["code"].clone()),
        (StatusCode::CONFLICT, json!("updates_disabled"))
    );
    let (s, _) = post(&app, "/api/v1/oci/h1/120/update", json!({"bogus": 1})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = post(&app, "/api/v1/oci/h1/120/frobnicate", json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = post(&app, "/api/v1/oci/h1/9185/update", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED);

    // The engine's preflight cannot read what it needs from this PVE: the
    // job fails, says why, and the guest's history has it.
    app.oci.store().put_image("h1", 120, &image()).expect("put");
    let (s, v) = post(
        &app,
        "/api/v1/oci/h1/120/update",
        json!({"accept_image_defaults": true}),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let job = wait_job(&app, v["job"].as_str().expect("id")).await;
    assert_eq!(job["state"], "failed", "{job}");
    assert!(job["error"].is_string());
    assert!(!job["progress"].as_array().expect("progress").is_empty());
    let g = get(&app, "/api/v1/oci/h1/120").await;
    assert_eq!(
        (g["last"]["kind"].clone(), g["last"]["result"].clone()),
        (json!("update"), json!("failed"))
    );
    assert!(
        app.update.calls().iter().all(|c| c.method == Method::Get),
        "{:?}",
        app.update.calls()
    );

    // The dry run answers in its own shape whatever stops it.
    let (s, v) = post(&app, "/api/v1/oci/h1/120/plan", Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["ok"].clone(), v["steps"].clone()),
        (json!(false), json!([]))
    );
    assert!(!v["refusals"].as_array().expect("refusals").is_empty());
}

#[tokio::test]
async fn an_interrupted_update_found_at_start_is_reported_never_acted_on() {
    let env = Env::new();
    std::fs::create_dir_all(env.journal_dir()).expect("dir");
    let journal = json!({
        "version": 1, "node": "node1", "vmid": 120,
        "reference": "docker.io/library/app1:1",
        "old_image": image(), "new_image": image(),
        "scratch_vmid": 9180, "storage": "local", "template_storage": "local",
        "marker": "concord-oci-update scratch for node1/120",
        "old_rootfs": "local:120/vm-120-disk-0.raw,size=1G",
        "old_volid": "local:120/vm-120-disk-0.raw",
        "unused_before": [], "was_running": true, "park_key": "unused0",
        "step": "moved",
    });
    let path = env.journal_dir().join("update-node1-120.json");
    std::fs::write(&path, journal.to_string()).expect("journal");
    assert!(concord_oci::update::peek_journal(&path)
        .expect("peek")
        .is_some());

    let app = env.start(FakeRegistry::new(true)).await;
    let v = get(&app, "/api/v1/oci").await;
    assert_eq!(guest(&v, 120)["state"], "needs-recover");
    // A new update waits until this one is recovered.
    let (s, v) = post(&app, "/api/v1/oci/h1/120/update", json!({})).await;
    assert_eq!(
        (s, v["code"].clone()),
        (StatusCode::CONFLICT, json!("update_in_progress"))
    );
    // Nothing was started and nothing was sent to PVE.
    assert!(app.update.calls().is_empty());
    assert!(get(&app, "/api/v1/jobs").await["jobs"]
        .as_array()
        .expect("jobs")
        .is_empty());

    // Verified is awaiting commit, not a recovery.
    let mut j = journal.clone();
    j["step"] = json!("verified");
    std::fs::write(&path, j.to_string()).expect("journal");
    assert_eq!(
        guest(&get(&app, "/api/v1/oci").await, 120)["state"],
        "awaiting-commit"
    );
}

#[tokio::test]
async fn a_restart_keeps_records_classes_and_history_and_fails_orphaned_jobs() {
    let env = Env::new();
    {
        let app = env.start(FakeRegistry::new(true)).await;
        let (s, _) = post(
            &app,
            "/api/v1/oci/h1/120/adopt",
            json!({"reference": "docker.io/library/app1:1"}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = post(&app, "/api/v1/oci/h1/120/binds", json!({"mp0": "config"})).await;
        assert_eq!(s, StatusCode::OK);
        // A job the stopped server never finished.
        app.oci
            .store()
            .create_job(&concord_store::Job {
                id: "orphan1".into(),
                kind: "update".into(),
                host: "h1".into(),
                vmid: 120,
                state: concord_store::JobState::Running,
                user: "admin1".into(),
                started_at: 1,
                ended_at: None,
                progress: Vec::new(),
                result: None,
                error: None,
            })
            .expect("job");
    }
    let app = env.start(FakeRegistry::new(true)).await;
    let g = get(&app, "/api/v1/oci/h1/120").await;
    assert_eq!(g["state"], "idle");
    assert_eq!(g["binds"][0]["class"], "config");
    let kinds: Vec<&str> = g["history"]
        .as_array()
        .expect("history")
        .iter()
        .map(|h| h["kind"].as_str().expect("kind"))
        .collect();
    assert_eq!(kinds, ["update", "binds", "adopt"]);
    assert_eq!(g["last"]["result"], "failed");
    let j = get(&app, "/api/v1/jobs/orphan1").await;
    assert_eq!(j["state"], "failed");
    assert!(j["error"]
        .as_str()
        .expect("error")
        .contains("server stopped"));
    let (s, _) = call(&app, &app.reader, "GET", "/api/v1/jobs/nope", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_concordctl_record_file_is_imported_without_replacing_anything() {
    let env = Env::new();
    let app = env.start(FakeRegistry::new(true)).await;
    let mut other = image();
    other.platform_digest = D_NEW.parse().expect("digest");
    app.oci.store().put_image("h1", 121, &other).expect("put");
    let file = json!({
        "version": 1,
        "guests": {
            "node1/120": image(),
            "node1/121": image(),
            "node9/130": image(),
        }
    });
    let (s, v) = post(&app, "/api/v1/oci/import", file.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let results = |v: &Value| -> Vec<(Value, Value, Value)> {
        v["imported"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|r| (r["host"].clone(), r["vmid"].clone(), r["result"].clone()))
            .collect()
    };
    assert_eq!(
        results(&v),
        [
            (json!("h1"), json!(120), json!("added")),
            (json!("h1"), json!(121), json!("kept")),
            (Value::Null, json!(130), json!("skipped")),
        ]
    );
    assert_eq!(app.oci.store().image("h1", 121).expect("get"), Some(other));
    let g = get(&app, "/api/v1/oci/h1/120").await;
    assert_eq!(
        (g["state"].clone(), g["history"][0]["kind"].clone()),
        (json!("idle"), json!("import"))
    );
    let (_, v) = post(&app, "/api/v1/oci/import", file).await;
    assert_eq!(results(&v)[0], (json!("h1"), json!(120), json!("same")));
    let (s, _) = post(
        &app,
        "/api/v1/oci/import",
        json!({"version": 2, "guests": {}}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

fn image() -> concord_oci::DeployedImage {
    concord_oci::DeployedImage {
        reference: "docker.io/library/app1:1".into(),
        index_digest: None,
        platform_digest: D_OLD.parse().expect("digest"),
        config_digest: D_CFG.parse().expect("digest"),
        template_volid: String::new(),
        recorded_at: 1,
    }
}

#[tokio::test]
async fn no_more_than_max_jobs_run_at_once_and_the_rest_wait() {
    let env = Env::new();
    let app = env
        .start_with(FakeRegistry::new(false), 2, update_pve())
        .await;
    let mut ids = Vec::new();
    // A check needs only a record, so three guests can each hold one.
    for vmid in [120, 121, 122] {
        app.oci
            .store()
            .put_image("h1", vmid, &image())
            .expect("put");
        let (s, v) = post(&app, &format!("/api/v1/oci/h1/{vmid}/check"), json!({})).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{v}");
        ids.push(v["job"].as_str().expect("id").to_string());
    }
    let asked = || app.registry.asked.load(std::sync::atomic::Ordering::SeqCst);
    for _ in 0..500 {
        if asked() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Long enough for a third to reach the registry if it were let through.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(asked(), 2);
    let active = get(&app, "/api/v1/jobs?active=1").await;
    assert_eq!(
        active["jobs"].as_array().expect("jobs").len(),
        3,
        "{active}"
    );
    let waiting: Vec<&Value> = active["jobs"]
        .as_array()
        .expect("jobs")
        .iter()
        .filter(|j| {
            j["progress"]
                .as_array()
                .expect("progress")
                .iter()
                .any(|p| p.to_string().contains("waiting for a free job slot"))
        })
        .collect();
    assert_eq!(waiting.len(), 1, "{active}");

    app.registry
        .gate
        .add_permits(tokio::sync::Semaphore::MAX_PERMITS / 2);
    for id in &ids {
        assert_eq!(wait_job(&app, id).await["state"], "done");
    }
    assert_eq!(asked(), 3);
}

#[tokio::test]
async fn an_update_another_instance_is_making_is_refused_before_a_job() {
    let mut locked = app_config();
    locked["lock"] = json!("backup");
    let scratch = |marker: &str| {
        json!({"hostname": "s", "rootfs": "local:9183/vm-9183-disk-0.raw,size=1G",
               "description": format!("{marker}\n"), "digest": "0"})
    };
    let cases = [
        (
            // Its backup, say, holds the guest's lock.
            MockPve::new().on(Method::Get, "/nodes/node1/lxc/120/config", locked),
            "locked (backup)",
        ),
        (
            // A scratch container made for this guest, with no journal here;
            // one made for another guest does not count.
            MockPve::new()
                .on(Method::Get, "/nodes/node1/lxc/120/config", app_config())
                .on(
                    Method::Get,
                    "/nodes/node1/lxc",
                    json!([
                        {"vmid": 120, "status": "running", "type": "lxc"},
                        {"vmid": 9182, "status": "stopped", "type": "lxc"},
                        {"vmid": "9183", "status": "stopped", "type": "lxc"},
                    ]),
                )
                .on(
                    Method::Get,
                    "/nodes/node1/lxc/9182/config",
                    scratch("concord-oci-update scratch for node1/121"),
                )
                .on(
                    Method::Get,
                    "/nodes/node1/lxc/9183/config",
                    scratch(&concord_oci::update::scratch_marker("node1", 120)),
                ),
            "scratch container 9183",
        ),
    ];
    for (pve, why) in cases {
        let env = Env::new();
        let app = env
            .start_with(FakeRegistry::new(true), 4, Arc::new(pve))
            .await;
        app.oci.store().put_image("h1", 120, &image()).expect("put");
        let (s, v) = post(&app, "/api/v1/oci/h1/120/update", json!({})).await;
        assert_eq!(
            (s, v["code"].clone()),
            (StatusCode::CONFLICT, json!("busy_elsewhere")),
            "{v}"
        );
        assert!(v["error"].as_str().expect("error").contains(why), "{v}");
        let jobs = get(&app, "/api/v1/jobs").await;
        assert!(jobs["jobs"].as_array().expect("jobs").is_empty(), "{jobs}");
        assert!(app.update.calls().iter().all(|c| c.method == Method::Get));
    }
}

#[tokio::test]
async fn a_guest_held_for_another_purpose_refuses_an_update_job_with_who_and_what() {
    let env = Env::new();
    let app = env.start(FakeRegistry::new(true)).await;
    app.oci.store().put_image("h1", 120, &image()).expect("put");
    // A migration of another instance holds the guest.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    app.oci
        .store()
        .lease_acquire("h1", 120, "feedfacefeedface/m7", "migration", now, 600, 1)
        .expect("lease");
    let (s, v) = post(&app, "/api/v1/oci/h1/120/discard-parked", json!({})).await;
    assert_eq!(
        (s, v["code"].clone()),
        (StatusCode::CONFLICT, json!("busy")),
        "{v}"
    );
    assert_eq!(v["lease"]["purpose"], "migration");
    assert_eq!(v["lease"]["instance"], "feedfacefeedface");
    assert_eq!(v["lease"]["job"], "m7");
    assert_eq!(v["lease"]["mine"], false);
    assert!(v["lease"]["expires"].as_u64().expect("until") > now);
    // No job was made and the other holder's lease is as it was.
    assert!(get(&app, "/api/v1/jobs").await["jobs"]
        .as_array()
        .expect("jobs")
        .is_empty());
    let l = get(&app, "/api/v1/leases").await;
    assert_eq!(l["leases"][0]["purpose"], "migration");
    // The guest views say why it is busy.
    let g = get(&app, "/api/v1/oci/h1/120").await;
    assert_eq!(g["lease"]["purpose"], "migration");
    // A check changes nothing, so it is not held back.
    let (s, v) = post(&app, "/api/v1/oci/h1/120/check", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_job(&app, v["job"].as_str().expect("id")).await;
    // Once the lease is gone the job starts.
    let (s, _) = call(&app, &app.admin, "DELETE", "/api/v1/leases/h1/120", None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = post(&app, "/api/v1/oci/h1/120/discard-parked", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_job(&app, v["job"].as_str().expect("id")).await;
    assert!(get(&app, "/api/v1/oci/h1/120").await["lease"].is_null());
}

#[tokio::test]
async fn a_running_job_holds_its_guests_lease_until_it_ends() {
    let env = Env::new();
    // One slot, held by a check that waits at the registry: the second job
    // has its lease and waits for the slot.
    let app = env
        .start_with(FakeRegistry::new(false), 1, update_pve())
        .await;
    app.oci.store().put_image("h1", 120, &image()).expect("put");
    let (s, v) = post(&app, "/api/v1/oci/h1/120/check", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let first = v["job"].as_str().expect("id").to_string();
    assert!(get(&app, "/api/v1/leases").await["leases"]
        .as_array()
        .expect("leases")
        .is_empty());
    let (s, v) = post(&app, "/api/v1/oci/h1/121/discard-parked", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let second = v["job"].as_str().expect("id").to_string();
    let l = get(&app, "/api/v1/leases").await;
    assert_eq!(l["instance"], INSTANCE);
    assert_eq!(l["leases"][0]["purpose"], "oci-update");
    assert_eq!(l["leases"][0]["job"], second);
    assert_eq!(l["leases"][0]["mine"], true);
    assert_eq!(l["leases"][0]["term"], 1);
    assert_eq!(
        get(&app, "/api/v1/oci/h1/121").await["lease"]["job"],
        second
    );
    // Breaking it is refused while its job lives here: it would only unprotect it.
    let (s, v) = call(&app, &app.admin, "DELETE", "/api/v1/leases/h1/121", None).await;
    assert_eq!(
        (s, v["code"].clone()),
        (StatusCode::CONFLICT, json!("busy"))
    );
    assert_eq!(v["job"], second);
    assert_eq!(v["lease"]["live"], true);
    assert_eq!(
        get(&app, "/api/v1/leases").await["leases"][0]["job"],
        second
    );
    // The same guest again is refused by the in-memory map, as before.
    let (s, v) = post(&app, "/api/v1/oci/h1/121/discard-parked", json!({})).await;
    assert_eq!((s, v["job"].clone()), (StatusCode::CONFLICT, json!(second)));

    app.registry
        .gate
        .add_permits(tokio::sync::Semaphore::MAX_PERMITS / 2);
    wait_job(&app, &first).await;
    wait_job(&app, &second).await;
    for _ in 0..200 {
        if get(&app, "/api/v1/leases").await["leases"]
            .as_array()
            .expect("leases")
            .is_empty()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the lease outlived its job");
}

#[tokio::test]
async fn a_restart_releases_the_leases_its_previous_run_left_and_no_one_elses() {
    let env = Env::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    {
        let app = env.start(FakeRegistry::new(true)).await;
        let store = app.oci.store();
        store
            .lease_acquire(
                "h1",
                120,
                &format!("{INSTANCE}/crashed"),
                "oci-update",
                now,
                600,
                1,
            )
            .expect("lease");
        store
            .lease_acquire("h1", 121, "feedfacefeedface/m7", "migration", now, 600, 1)
            .expect("lease");
        assert_eq!(
            get(&app, "/api/v1/leases").await["leases"]
                .as_array()
                .expect("l")
                .len(),
            2
        );
    }
    let app = env.start(FakeRegistry::new(true)).await;
    let l = get(&app, "/api/v1/leases").await;
    let all = l["leases"].as_array().expect("leases");
    assert_eq!(all.len(), 1, "{l}");
    assert_eq!(all[0]["vmid"], 121);
    // The released guest takes a job at once.
    let (s, v) = post(&app, "/api/v1/oci/h1/120/discard-parked", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_job(&app, v["job"].as_str().expect("id")).await;
}

fn write_journal(env: &Env, node: &str, vmid: u64, step: &str) {
    std::fs::create_dir_all(env.journal_dir()).expect("dir");
    let journal = json!({
        "version": 1, "node": node, "vmid": vmid,
        "reference": "docker.io/library/app1:1",
        "old_image": image(), "new_image": image(),
        "scratch_vmid": 9180, "storage": "local", "template_storage": "local",
        "marker": format!("concord-oci-update scratch for {node}/{vmid}"),
        "old_rootfs": format!("local:{vmid}/vm-{vmid}-disk-0.raw,size=1G"),
        "old_volid": format!("local:{vmid}/vm-{vmid}-disk-0.raw"),
        "unused_before": [], "was_running": true, "park_key": "unused0",
        "step": step,
    });
    let path = env.journal_dir().join(format!("update-{node}-{vmid}.json"));
    std::fs::write(&path, journal.to_string()).expect("journal");
    assert!(concord_oci::update::peek_journal(&path)
        .expect("peek")
        .is_some());
}

fn lease_of(list: &Value, vmid: u64) -> Option<&Value> {
    list["leases"]
        .as_array()
        .expect("leases")
        .iter()
        .find(|l| l["vmid"] == vmid)
}

#[tokio::test]
async fn a_restart_keeps_guests_with_an_update_journal_held() {
    let env = Env::new();
    write_journal(&env, "node1", 120, "swap-requested");
    write_journal(&env, "node1", 121, "verified");
    // A journal of a node no host has reported.
    write_journal(&env, "ghost", 130, "verified");
    {
        let store = Store::open(&env.dir.path().join("concord.db")).expect("store");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        // 130 is on a host the snapshot does not name, so it could be the
        // unknown journal's guest.
        for (host, vmid, job) in [
            ("h1", 120, "old1"),
            ("h1", 122, "old2"),
            ("h3", 130, "old3"),
        ] {
            store
                .lease_acquire(
                    host,
                    vmid,
                    &format!("{INSTANCE}/{job}"),
                    "oci-update",
                    now,
                    600,
                    1,
                )
                .expect("lease");
        }
    }
    let app = env.start(FakeRegistry::new(true)).await;
    let l = get(&app, "/api/v1/leases").await;
    // Interrupted mid-swap, with its earlier lease taken over (not released).
    let a = lease_of(&l, 120).expect("120 held");
    assert_eq!(
        (a["purpose"].clone(), a["job"].clone()),
        (json!("oci-update"), json!("old1"))
    );
    assert_eq!(a["live"], true);
    // Verified, awaiting commit, with no lease before: held all the same.
    let b = lease_of(&l, 121).expect("121 held");
    assert_eq!(
        (b["purpose"].clone(), b["live"].clone()),
        (json!("oci-update"), json!(true))
    );
    // No journal: the previous run's lease is released.
    assert!(lease_of(&l, 122).is_none(), "{l}");
    // A journal whose host is not known yet keeps its earlier lease, renewed.
    let c = lease_of(&l, 130).expect("130 kept");
    assert_eq!(c["live"], true);
    // A purpose such as migration is refused on both, and neither can be broken.
    for vmid in [120, 121] {
        let e = app
            .oci
            .leases()
            .acquire(
                "h1",
                vmid,
                leases::Purpose::Migration,
                "m1",
                leases::DEFAULT_TTL,
            )
            .err()
            .expect("refused");
        assert!(matches!(e, leases::AcquireError::Held(_)), "{e}");
        let (s, v) = call(
            &app,
            &app.admin,
            "DELETE",
            &format!("/api/v1/leases/h1/{vmid}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
    }
    // The one kept for a journal of an unknown host is protected too.
    let (s, v) = call(&app, &app.admin, "DELETE", "/api/v1/leases/h3/130", None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
}

#[tokio::test]
async fn a_job_that_leaves_a_journal_leaves_the_guest_held() {
    let env = Env::new();
    write_journal(&env, "node1", 121, "verified");
    let app = env.start(FakeRegistry::new(true)).await;
    let before = lease_of(&get(&app, "/api/v1/leases").await, 121)
        .expect("held")
        .clone();
    // A job on the guest takes over the hold and, with the journal still
    // there at its end, hands it back.
    let (s, v) = post(&app, "/api/v1/oci/h1/121/rollback", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_job(&app, v["job"].as_str().expect("id")).await;
    let j = std::path::Path::new(&env.journal_dir()).join("update-node1-121.json");
    assert!(j.exists(), "the mock PVE let the rollback finish");
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let l = get(&app, "/api/v1/leases").await;
        let now = lease_of(&l, 121).expect("still held after its job ended");
        assert_eq!(
            (now["job"].clone(), now["live"].clone()),
            (before["job"].clone(), json!(true))
        );
    }
    // Once the journal is gone, the next job on the guest releases it.
    std::fs::remove_file(&j).expect("rm");
    let (s, v) = post(&app, "/api/v1/oci/h1/121/discard-parked", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_job(&app, v["job"].as_str().expect("id")).await;
    for _ in 0..200 {
        if lease_of(&get(&app, "/api/v1/leases").await, 121).is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the lease outlived the journal and the job");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_job_started_as_the_last_one_ends_is_never_refused_by_its_leftover_lease() {
    let env = Env::new();
    let app = Arc::new(env.start(FakeRegistry::new(true)).await);
    let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // Several callers hammer one guest while its jobs come and go: a refusal
    // may name the job that is still ending, never a lease it has not yet let
    // go. Until 25 jobs have run, or a deadline.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let tasks: Vec<_> = (0..4)
        .map(|_| {
            let (app, started) = (app.clone(), started.clone());
            tokio::spawn(async move {
                while started.load(std::sync::atomic::Ordering::SeqCst) < 25
                    && std::time::Instant::now() < deadline
                {
                    let (s, v) = post(&app, "/api/v1/oci/h1/121/discard-parked", json!({})).await;
                    if s == StatusCode::ACCEPTED {
                        started.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    } else {
                        assert_eq!(v["code"], "busy", "{v}");
                        assert!(v["lease"].is_null(), "{v}");
                        // The in-memory router never waits, so without this
                        // the callers would keep the job's own task off the
                        // workers.
                        tokio::task::yield_now().await;
                    }
                }
            })
        })
        .collect();
    for t in tasks {
        t.await.expect("task");
    }
    assert!(started.load(std::sync::atomic::Ordering::SeqCst) >= 25);
    // Let the last job end before the directory goes.
    tokio::time::sleep(Duration::from_millis(300)).await;
}

#[tokio::test]
async fn the_lease_routes_list_for_anyone_and_break_only_for_an_admin() {
    let env = Env::new();
    let app = env.start(FakeRegistry::new(true)).await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    app.oci
        .store()
        .lease_acquire("h1", 120, "feedfacefeedface/b1", "backup", now, 600, 1)
        .expect("lease");
    let (s, _) = call(&app, "nonsense", "GET", "/api/v1/leases", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&app, "nonsense", "DELETE", "/api/v1/leases/h1/120", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Read-only users see leases and cannot break one.
    assert_eq!(
        get(&app, "/api/v1/leases").await["leases"][0]["purpose"],
        "backup"
    );
    let (s, _) = call(&app, &app.reader, "DELETE", "/api/v1/leases/h1/120", None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(
        get(&app, "/api/v1/leases").await["leases"]
            .as_array()
            .expect("l")
            .len(),
        1
    );
    let (s, _) = call(&app, &app.admin, "DELETE", "/api/v1/leases/h1/abc", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(&app, &app.admin, "DELETE", "/api/v1/leases/h1/120", None).await;
    assert_eq!(
        (s, v["broken"]["purpose"].clone()),
        (StatusCode::OK, json!("backup"))
    );
    let (s, _) = call(&app, &app.admin, "DELETE", "/api/v1/leases/h1/120", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(get(&app, "/api/v1/leases").await["leases"]
        .as_array()
        .expect("l")
        .is_empty());
}

#[test]
fn a_host_the_harness_takes_over_is_not_reported_as_off() {
    use concord_config::{Config, Secrets};
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tmp");
    let secrets = dir.path().join("secrets.toml");
    // No "pve2/update": the harness supplies its own client instead.
    std::fs::write(&secrets, "pve1 = \"a\"\npve2 = \"b\"\n").expect("write");
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o600)).expect("mode");
    let example = include_str!("../../../concord.example.toml")
        .replace(
            "secrets_file = \"concord-secrets.toml\"",
            &format!("secrets_file = {:?}", secrets.display().to_string()),
        )
        .replace(
            "# Backup and sync traffic",
            "[hosts.updates]\ntoken_id = \"user2@pve!token-2\"\npool = \"pool1\"\nscratch_vmid_first = 9180\nscratch_vmid_last = 9189\ntemplate_storage = \"local\"\nbackup_storage = \"bk1\"\nplatform = \"linux/amd64\"\n\n# Backup and sync traffic",
        );
    let config = Config::parse(&example).expect("config");
    let secrets = Secrets::load(&config).expect("secrets");
    let mut hosts = oci::hosts(&config, &secrets);
    let off = oci::updates_off(&config, &hosts);
    // pve1 has no [hosts.updates], so it was never asked for.
    assert_eq!(off.len(), 1, "{off:?}");
    assert_eq!(off[0].0, "pve2");
    assert!(off[0].1.contains("no update token secret"), "{}", off[0].1);

    // What `--update-harness` does before the warning is logged.
    hosts[1].updates = Ok(Updater {
        api: update_pve(),
        agent: None,
        pool: "pool1".into(),
        scratch: 9180..=9189,
        template_storage: "local".into(),
        backup_storage: "bk1".into(),
        platform: Platform::linux_amd64(),
        template_prefix: "concord-it-".into(),
        check_pool: false,
    });
    assert!(oci::updates_off(&config, &hosts).is_empty());
}

/// What the poller makes of the estate once both hosts have answered.
async fn good_snapshot() -> concord_inventory::EstateSnapshot {
    let inv: Arc<dyn PveApi> = Arc::new(inventory_pve());
    let (mut poller, handle) = Poller::new(
        vec![("h1".into(), inv), ("h2".into(), Arc::new(second_host()))],
        InventoryConfig::default(),
    );
    poller.run_cycle().await;
    (*handle.current().expect("snapshot")).clone()
}

fn seed_lease(env: &Env, vmid: u32, job: &str) {
    seed_lease_on(env, "h1", vmid, job);
}

fn seed_lease_on(env: &Env, host: &str, vmid: u32, job: &str) {
    let store = Store::open(&env.dir.path().join("concord.db")).expect("store");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    store
        .lease_acquire(
            host,
            vmid,
            &format!("{INSTANCE}/{job}"),
            "oci-update",
            now,
            600,
            1,
        )
        .expect("lease");
}

fn migration_refused(app: &App, vmid: u64) {
    let e = app
        .oci
        .leases()
        .acquire(
            "h1",
            vmid as u32,
            leases::Purpose::Migration,
            "m1",
            leases::DEFAULT_TTL,
        )
        .err()
        .expect("refused");
    assert!(matches!(e, leases::AcquireError::Held(_)), "{e}");
}

#[tokio::test]
async fn a_host_down_at_restart_that_comes_back_later_gets_its_journals_guests_held() {
    let env = Env::new();
    write_journal(&env, "node1", 120, "swap-requested");
    write_journal(&env, "node1", 121, "verified");
    seed_lease(&env, 120, "old1");
    let app = env.start_blind(FakeRegistry::new(true)).await;
    let good = good_snapshot().await;
    let mut down = good.clone();
    for h in &mut down.hosts {
        if h.name == "h1" {
            h.node = None;
            h.guests.clear();
        }
    }
    // However many snapshots pass without the host, nothing gives up, and the
    // earlier lease stays this instance's own and renewed.
    for _ in 0..200 {
        assert!(!app.oci.reconcile_leases(&down));
    }
    let l = get(&app, "/api/v1/leases").await;
    let a = lease_of(&l, 120).expect("120 still held");
    assert_eq!(
        (a["job"].clone(), a["live"].clone()),
        (json!("old1"), json!(true)),
        "{l}"
    );
    migration_refused(&app, 120);
    // It has no earlier lease, and no host to put one on yet.
    assert!(lease_of(&l, 121).is_none(), "{l}");
    // The host reports.
    assert!(app.oci.reconcile_leases(&good));
    let l = get(&app, "/api/v1/leases").await;
    assert_eq!(l["leases"].as_array().expect("l").len(), 2, "{l}");
    for vmid in [120, 121] {
        assert_eq!(lease_of(&l, vmid).expect("held")["live"], true, "{l}");
        migration_refused(&app, vmid);
    }
    assert_eq!(lease_of(&l, 120).expect("held")["job"], "old1");
    // Settled: a later snapshot changes nothing.
    assert!(app.oci.reconcile_leases(&down));
}

#[tokio::test]
async fn an_earlier_lease_of_a_journal_that_is_gone_before_its_host_reports_is_released() {
    let env = Env::new();
    write_journal(&env, "node1", 120, "verified");
    seed_lease(&env, 120, "old1");
    let app = env.start_blind(FakeRegistry::new(true)).await;
    let good = good_snapshot().await;
    let mut down = good.clone();
    for h in &mut down.hosts {
        if h.name == "h1" {
            h.node = None;
            h.guests.clear();
        }
    }
    assert!(!app.oci.reconcile_leases(&down));
    std::fs::remove_file(env.journal_dir().join("update-node1-120.json")).expect("rm");
    assert!(app.oci.reconcile_leases(&down));
    let l = get(&app, "/api/v1/leases").await;
    assert!(lease_of(&l, 120).is_none(), "{l}");
}

#[tokio::test]
async fn a_journal_on_a_guests_node_other_than_the_hosts_first_is_resolved() {
    let env = Env::new();
    write_journal(&env, "node1", 121, "verified");
    let app = env.start_blind(FakeRegistry::new(true)).await;
    let mut snap = good_snapshot().await;
    for h in &mut snap.hosts {
        if h.name == "h1" {
            // The first live node is another one; guest 121 lives on node1.
            h.node = Some("node0".into());
            assert!(h.guests.iter().any(|g| g.vmid == 121 && g.node == "node1"));
        }
    }
    assert!(app.oci.reconcile_leases(&snap));
    let l = get(&app, "/api/v1/leases").await;
    assert_eq!(l["leases"].as_array().expect("l").len(), 1, "{l}");
    let a = lease_of(&l, 121).expect("held");
    assert_eq!(
        (a["host"].clone(), a["live"].clone()),
        (json!("h1"), json!(true))
    );
}

#[tokio::test]
async fn a_store_error_while_taking_over_a_journaled_guest_is_tried_again() {
    let env = Env::new();
    write_journal(&env, "node1", 120, "swap-requested");
    seed_lease(&env, 120, "old1");
    let app = env.start_blind(FakeRegistry::new(true)).await;
    let good = good_snapshot().await;
    // A trigger makes every write of a lease fail, as a busy database would.
    let db = rusqlite::Connection::open(env.dir.path().join("concord.db")).expect("db");
    db.execute_batch(
        "CREATE TRIGGER boom_u BEFORE UPDATE ON lease BEGIN SELECT RAISE(ABORT, 'boom'); END;
         CREATE TRIGGER boom_i BEFORE INSERT ON lease BEGIN SELECT RAISE(ABORT, 'boom'); END;",
    )
    .expect("trigger");
    assert!(!app.oci.reconcile_leases(&good));
    assert!(!app.oci.reconcile_leases(&good));
    db.execute_batch("DROP TRIGGER boom_u; DROP TRIGGER boom_i;")
        .expect("untrigger");
    assert!(app.oci.reconcile_leases(&good));
    let l = get(&app, "/api/v1/leases").await;
    let a = lease_of(&l, 120).expect("held after the retry");
    assert_eq!(
        (a["job"].clone(), a["live"].clone()),
        (json!("old1"), json!(true)),
        "{l}"
    );
}

#[tokio::test]
async fn a_lease_of_a_reporting_hosts_same_numbered_guest_is_not_bridged_for_a_down_hosts_journal()
{
    let env = Env::new();
    // h1 is down with a journal for its own guest 120; h2 reports and its
    // guest 120 had a lease from the previous run, with no journal.
    write_journal(&env, "node1", 120, "swap-requested");
    seed_lease(&env, 120, "old1");
    seed_lease_on(&env, "h2", 120, "old2");
    let app = env.start_blind(FakeRegistry::new(true)).await;
    let mut down = good_snapshot().await;
    for h in &mut down.hosts {
        if h.name == "h1" {
            h.node = None;
            h.guests.clear();
        }
    }
    assert!(!app.oci.reconcile_leases(&down));
    let l = get(&app, "/api/v1/leases").await;
    // The journal's own host: bridged, live, unbreakable.
    let a = lease_of(&l, 120).expect("h1/120 held");
    assert_eq!(
        (a["host"].clone(), a["job"].clone(), a["live"].clone()),
        (json!("h1"), json!("old1"), json!(true)),
        "{l}"
    );
    migration_refused(&app, 120);
    // The reporting host's guest is another guest: released, free to use.
    assert_eq!(l["leases"].as_array().expect("l").len(), 1, "{l}");
    app.oci
        .leases()
        .acquire(
            "h2",
            120,
            leases::Purpose::Migration,
            "m1",
            leases::DEFAULT_TTL,
        )
        .expect("h2/120 is free");
    // Another pass changes neither.
    assert!(!app.oci.reconcile_leases(&down));
    migration_refused(&app, 120);
}

/// The good snapshot with every host not named in `up` down (no node, no guests).
async fn only_up(up: &[&str]) -> concord_inventory::EstateSnapshot {
    let mut s = good_snapshot().await;
    for h in &mut s.hosts {
        if !up.contains(&h.name.as_str()) {
            h.node = None;
            h.guests.clear();
        }
    }
    s
}

#[tokio::test]
async fn a_bridge_ends_for_a_host_that_comes_back_while_the_journals_host_stays_down() {
    let env = Env::new();
    // h1 and h2 are both down at restart, so either could own the journal and
    // both previous-run rows are bridged.
    write_journal(&env, "node1", 120, "swap-requested");
    seed_lease(&env, 120, "old1");
    seed_lease_on(&env, "h2", 120, "old2");
    let app = env.start_blind(FakeRegistry::new(true)).await;
    assert!(!app.oci.reconcile_leases(&only_up(&[]).await));
    let l = get(&app, "/api/v1/leases").await;
    assert_eq!(l["leases"].as_array().expect("l").len(), 2, "{l}");
    // h2 reports (and is not the journal's node); h1 is still down. The h2 row
    // already left the row list, so only the bridge's retain can end it.
    assert!(!app.oci.reconcile_leases(&only_up(&["h2"]).await));
    app.oci
        .leases()
        .acquire(
            "h2",
            120,
            leases::Purpose::Migration,
            "m1",
            leases::DEFAULT_TTL,
        )
        .expect("h2/120 is free");
    let l = get(&app, "/api/v1/leases").await;
    let a = l["leases"]
        .as_array()
        .expect("l")
        .iter()
        .find(|a| a["host"] == json!("h1"))
        .expect("h1/120 still held");
    assert_eq!(
        (a["job"].clone(), a["live"].clone()),
        (json!("old1"), json!(true)),
        "{l}"
    );
}

#[tokio::test]
async fn a_store_error_on_a_takeover_does_not_release_the_row_in_the_same_pass() {
    let env = Env::new();
    write_journal(&env, "node1", 120, "swap-requested");
    seed_lease(&env, 120, "old1");
    let app = env.start_blind(FakeRegistry::new(true)).await;
    let good = good_snapshot().await;
    // Only the acquire (an INSERT OR REPLACE) fails; the release is an UPDATE
    // and would succeed.
    let db = rusqlite::Connection::open(env.dir.path().join("concord.db")).expect("db");
    db.execute_batch(
        "CREATE TRIGGER boom_acq BEFORE INSERT ON lease
         BEGIN SELECT RAISE(ABORT, 'boom'); END;",
    )
    .expect("trigger");
    assert!(!app.oci.reconcile_leases(&good));
    // Still the earlier run's holder, not freed in that pass.
    let store = Store::open(&env.dir.path().join("concord.db")).expect("store");
    let row = store.lease("h1", 120).expect("read").expect("row");
    assert_eq!(row.holder, format!("{INSTANCE}/old1"));
    db.execute_batch("DROP TRIGGER boom_acq;")
        .expect("untrigger");
    assert!(app.oci.reconcile_leases(&good));
    let l = get(&app, "/api/v1/leases").await;
    let a = lease_of(&l, 120).expect("held after the retry");
    assert_eq!(
        (a["job"].clone(), a["live"].clone()),
        (json!("old1"), json!(true)),
        "{l}"
    );
}

#[tokio::test]
async fn breaking_a_hold_whose_journal_is_gone_releases_it() {
    let env = Env::new();
    write_journal(&env, "node1", 121, "verified");
    let app = env.start(FakeRegistry::new(true)).await;
    assert!(lease_of(&get(&app, "/api/v1/leases").await, 121).is_some());
    // While the journal exists the break is refused, and says what clears it.
    let (s, v) = call(&app, &app.admin, "DELETE", "/api/v1/leases/h1/121", None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let why = v["error"].as_str().expect("text");
    assert!(why.contains("journal") && why.contains("commit, rollback or recover"));
    // The journal removed by hand: nothing needs the hold, and break frees it.
    std::fs::remove_file(env.journal_dir().join("update-node1-121.json")).expect("rm");
    let (s, v) = call(&app, &app.admin, "DELETE", "/api/v1/leases/h1/121", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["broken"]["vmid"], 121);
    assert!(lease_of(&get(&app, "/api/v1/leases").await, 121).is_none());
    // The guest takes a job at once.
    let (s, v) = post(&app, "/api/v1/oci/h1/121/discard-parked", json!({})).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    wait_job(&app, v["job"].as_str().expect("id")).await;
}
