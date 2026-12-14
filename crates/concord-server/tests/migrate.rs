//! `/api/v1/guests/{host}/{vmid}/migrate/preflight` against the real router:
//! an inventory over a mock PVE, and the preflight's own reads served from the
//! captured fixtures.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use concord_inventory::{InventoryConfig, Poller};
use concord_pve::{FixtureSet, Method, MockPve, PveApi};
use concord_server::migrate::{self, MigHost, MigrateState};
use concord_server::users::{Role, Users};
use concord_server::{router_with, AppState, Auth, AuthConfig};
use concord_store::Store;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const GIB: u64 = 1 << 30;

struct App {
    router: axum::Router,
    admin: String,
    reader: String,
    src_mock: Arc<MockPve>,
    _dir: tempfile::TempDir,
}

fn qemu_cfg() -> Value {
    json!({
        "name": "guest-101", "memory": "3072", "cores": 2,
        "scsi0": "local:101/vm-101-disk-0.qcow2,size=32G",
        "net0": "virtio=02:00:00:00:00:01,bridge=vmbr0",
    })
}

fn inventory_host(node: &str, guests: bool, machine: &str) -> MockPve {
    let mut m = MockPve::new()
        .on(
            Method::Get,
            &format!("/nodes/{node}/status"),
            json!({
                "cpu": 0.1,
                "memory": {"total": 1000, "used": 400, "free": 600, "available": 600},
                "pveversion": "pve-manager/9.2.28/x",
                "current-kernel": {"machine": machine, "release": "6.12", "sysname": "Linux", "version": "#1"},
            }),
        )
        .on(
            Method::Get,
            "/version",
            json!({"version": "9.2.28", "release": "9.2", "repoid": "x"}),
        )
        .on(
            Method::Get,
            "/nodes",
            json!([{"node": node, "status": "online"}]),
        )
        .on(
            Method::Get,
            &format!("/nodes/{node}/qemu"),
            if guests {
                json!([{"vmid": 101, "status": "running"}])
            } else {
                json!([])
            },
        )
        .on(
            Method::Get,
            &format!("/nodes/{node}/lxc"),
            if guests {
                json!([{"vmid": 102, "status": "running"}])
            } else {
                json!([])
            },
        );
    if guests {
        m = m
            .on(
                Method::Get,
                &format!("/nodes/{node}/qemu/101/config"),
                qemu_cfg(),
            )
            .on(
                Method::Get,
                &format!("/nodes/{node}/qemu/101/status/current"),
                json!({"status": "running"}),
            )
            // A container whose config has no `arch` line: amd64, PVE's default.
            .on(
                Method::Get,
                &format!("/nodes/{node}/lxc/102/config"),
                json!({"hostname": "ct102", "memory": 512}),
            )
            .on(
                Method::Get,
                &format!("/nodes/{node}/lxc/102/status/current"),
                json!({"status": "running"}),
            );
    }
    m
}

fn world(version: &str, addr: &str, with_guest: bool) -> BTreeMap<String, Value> {
    let set = FixtureSet::committed(version).expect("fixtures");
    let mut p: BTreeMap<String, Value> = set
        .endpoints
        .into_iter()
        .filter(|(_, s, _)| (200..300).contains(s))
        .map(|(p, _, v)| (p, v))
        .collect();
    let store = json!({"storage": "local", "type": "dir", "content": "images,rootdir", "active": 1,
                       "enabled": 1, "shared": 0, "avail": 500 * GIB, "total": 900 * GIB, "used": 1});
    p.insert("/nodes/node1/storage".into(), json!([store]));
    p.insert(
        "/nodes/node1/network".into(),
        json!([{"iface": "vmbr0", "type": "bridge", "bridge_ports": "nic0", "cidr": format!("{addr}/24"), "address": addr, "netmask": "24"}]),
    );
    p.insert(
        "/nodes/node1/capabilities/qemu/machines".into(),
        json!([{"id": "pc-i440fx-11.1", "type": "i440fx", "version": "11.1"}]),
    );
    p.insert("/cluster/nextid".into(), json!(101));
    p.insert(
        "/access/permissions".into(),
        json!({"/": {"Sys.Incoming": 1, "Sys.Audit": 1},
               "/vms/101": {"VM.Migrate": 1, "VM.Allocate": 1, "VM.Config.CPU": 1,
                            "VM.Config.Memory": 1, "VM.Config.Disk": 1,
                            "VM.Config.Network": 1, "VM.Config.Options": 1},
               "/storage/local": {"Datastore.AllocateSpace": 1},
               "/sdn/zones/localnetwork/vmbr0": {"SDN.Use": 1}}),
    );
    p.insert("/cluster/ha/resources".into(), json!([]));
    if with_guest {
        p.insert("/nodes/node1/qemu/101/config".into(), qemu_cfg());
    }
    p
}

fn mock(p: &BTreeMap<String, Value>) -> Arc<MockPve> {
    let mut m = MockPve::new();
    for (path, v) in p {
        m = m.on(Method::Get, path, v.clone());
    }
    Arc::new(m)
}

async fn app(token_on_target: bool) -> App {
    let dir = tempfile::tempdir().expect("tmp");
    let users = dir.path().join("users.toml");
    let admin = Users::add_token(&users, "admin1", Role::Admin).expect("token");
    let reader = Users::add_token(&users, "reader1", Role::ReadOnly).expect("token");
    let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
    let inv: Vec<(String, Arc<dyn PveApi>)> = vec![
        (
            "h1".into(),
            Arc::new(inventory_host("node1", true, "x86_64")),
        ),
        // Another architecture than h1: a container of h1 is amd64.
        (
            "h2".into(),
            Arc::new(inventory_host("node1", false, "aarch64")),
        ),
        // An appliance: it has a guest 101 as h1 does, and no MigHost.
        (
            "h3".into(),
            Arc::new(inventory_host("board", true, "aarch64")),
        ),
    ];
    let (poller, inventory) = Poller::new(inv, InventoryConfig::default());
    let mut poller = poller.with_kinds([("h3".to_string(), concord_core::HostKind::Appliance)]);
    poller.run_cycle().await;
    let src_mock = mock(&world("9.2.28", "192.0.2.1", true));
    let tgt_mock = mock(&world("9.2.21", "192.0.2.2", false));
    let s: Arc<dyn PveApi> = src_mock.clone();
    let t: Arc<dyn PveApi> = tgt_mock;
    let hosts = vec![
        MigHost {
            name: "h1".into(),
            api: s.clone(),
            migrate: Ok(s),
            agent: None,
            agents: None,
            api_ip: None,
            remote: Err("no migration token in this test".into()),
            enrolled: None,
        },
        MigHost {
            name: "h2".into(),
            api: t.clone(),
            migrate: if token_on_target {
                Ok(t)
            } else {
                Err("no migration token is configured for host h2: add a [hosts.migrate] section (docs/DEPLOY.md)".into())
            },
            agent: None,
            agents: None,
            api_ip: None,
            remote: Err("no migration token in this test".into()),
            enrolled: None,
        },
    ];
    let state = MigrateState {
        store: Arc::new(Store::in_memory().expect("store")),
        inventory: inventory.clone(),
        hosts: Arc::new(hosts),
    };
    App {
        router: router_with(AppState { inventory }, auth, migrate::routes(state)),
        admin: admin.to_string(),
        reader: reader.to_string(),
        src_mock,
        _dir: dir,
    }
}

async fn call(a: &App, method: &str, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let resp = a
        .router
        .clone()
        .oneshot(req.body(Body::empty()).expect("req"))
        .await
        .expect("resp");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

const URI: &str = "/api/v1/guests/h1/101/migrate/preflight?target=h2";

#[tokio::test]
async fn an_admin_and_a_read_only_user_both_get_the_report() {
    let a = app(true).await;
    for t in [&a.admin, &a.reader] {
        let (s, v) = call(&a, "GET", URI, Some(t)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["target"], "h2");
        assert_eq!(v["guest"]["host"], "h1");
        assert_eq!(v["plan"]["mode"], "online");
        assert_eq!(v["plan"]["storage_param"], "local:local");
        assert_eq!(v["plan"]["address"]["address"], "192.0.2.2");
        assert!(v["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .all(|c| c["reason"] != ""));
    }
    // Read-only means only GET reached the source.
    assert!(a.src_mock.calls().iter().all(|c| c.method == Method::Get));
}

#[tokio::test]
async fn a_missing_migration_token_is_a_failed_check_with_the_reason() {
    let a = app(false).await;
    let (s, v) = call(&a, "GET", URI, Some(&a.reader)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["ok"], false);
    let c = v["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["name"] == "token:target")
        .expect("token check");
    assert_eq!(c["status"], "fail");
    assert!(c["reason"]
        .as_str()
        .expect("reason")
        .contains("[hosts.migrate]"));
    assert!(c["fix"].is_string());
}

#[tokio::test]
async fn bad_requests_are_told_apart() {
    let a = app(true).await;
    let r = Some(a.reader.as_str());
    let cases = [
        (
            "/api/v1/guests/h1/101/migrate/preflight",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/v1/guests/h1/abc/migrate/preflight?target=h2",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/v1/guests/h1/101/migrate/preflight?target=nowhere",
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/v1/guests/nowhere/101/migrate/preflight?target=h2",
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/v1/guests/h1/999/migrate/preflight?target=h2",
            StatusCode::NOT_FOUND,
        ),
    ];
    for (uri, want) in cases {
        let (s, v) = call(&a, "GET", uri, r).await;
        assert_eq!(s, want, "{uri}: {v}");
        assert!(v["error"].is_string());
    }
    // The same host is a report, not an error: it names why.
    let (s, v) = call(
        &a,
        "GET",
        "/api/v1/guests/h1/101/migrate/preflight?target=h1",
        r,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["ok"], false);
}

#[tokio::test]
async fn it_needs_a_login_and_cannot_be_posted() {
    let a = app(true).await;
    let (s, _) = call(&a, "GET", URI, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&a, "POST", URI, Some(&a.admin)).await;
    assert!(
        s == StatusCode::METHOD_NOT_ALLOWED || s == StatusCode::NOT_FOUND,
        "{s}"
    );
}

#[tokio::test]
async fn an_appliance_is_refused_as_source_or_target_with_the_reason() {
    let a = app(true).await;
    for uri in [
        "/api/v1/guests/h3/101/migrate/preflight?target=h2",
        "/api/v1/guests/h1/101/migrate/preflight?target=h3",
    ] {
        let (s, v) = call(&a, "GET", uri, Some(&a.reader)).await;
        assert_eq!(s, StatusCode::NOT_IMPLEMENTED, "{uri}: {v}");
        assert_eq!(v["code"], "not_supported", "{v}");
        let why = v["error"].as_str().expect("error");
        assert!(why.contains("h3") && why.contains("appliance"), "{why}");
    }
    // The PVE pair is as before.
    assert_eq!(
        call(&a, "GET", URI, Some(&a.reader)).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_guest_is_refused_a_host_of_another_architecture_with_both_named() {
    let a = app(true).await;
    // h1 is amd64 and h2 arm64; the container's config has no `arch`, which is amd64.
    let (s, v) = call(
        &a,
        "GET",
        "/api/v1/guests/h1/102/migrate/preflight?target=h2",
        Some(&a.reader),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], false, "{v}");
    let c = v["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["name"] == "architecture")
        .unwrap_or_else(|| panic!("no architecture check in {v}"));
    assert_eq!(c["status"], "fail");
    let why = c["reason"].as_str().expect("reason");
    assert!(
        why.contains("amd64") && why.contains("arm64") && why.contains("h2"),
        "{why}"
    );
    // The VM's architecture is not read, so nothing is claimed about it on a PVE target.
    let (_, v) = call(&a, "GET", URI, Some(&a.reader)).await;
    assert!(
        v["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .all(|c| c["name"] != "architecture"),
        "{v}"
    );
}
