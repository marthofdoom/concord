//! `/api/v1/guests/{host}/{vmid}/placement` against the real router, over a
//! mock PVE with two hosts whose guests carry the ties the detectors look for.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use concord_inventory::{InventoryConfig, InventoryHandle, Poller};
use concord_pve::{Method, MockPve, PveApi, PveError};
use concord_server::placement::{self, PlacementState};
use concord_server::users::{Role, Users};
use concord_server::{router_with, AppState, Auth, AuthConfig};
use concord_store::Store;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

struct App {
    router: axum::Router,
    admin: String,
    admin2: String,
    reader: String,
    store: Arc<Store>,
    inventory: InventoryHandle,
    _dir: tempfile::TempDir,
}

fn host(node: &str, qemu: Value, lxc: Value, configs: &[(&str, u32, Value, Value)]) -> MockPve {
    let mut m = MockPve::new()
        .on(
            Method::Get,
            "/version",
            json!({"version": "9.2.21", "release": "9.2", "repoid": "x"}),
        )
        .on(
            Method::Get,
            "/nodes",
            json!([{"node": node, "status": "online"}]),
        )
        .on(Method::Get, &format!("/nodes/{node}/qemu"), qemu)
        .on(Method::Get, &format!("/nodes/{node}/lxc"), lxc);
    for (kind, vmid, config, status) in configs {
        m = m
            .on(
                Method::Get,
                &format!("/nodes/{node}/{kind}/{vmid}/config"),
                config.clone(),
            )
            .on(
                Method::Get,
                &format!("/nodes/{node}/{kind}/{vmid}/status/current"),
                status.clone(),
            );
    }
    m
}

fn running() -> Value {
    json!({"status": "running"})
}

async fn app(cycles: usize) -> App {
    let dir = tempfile::tempdir().expect("tmp");
    let users = dir.path().join("users.toml");
    let admin = Users::add_token(&users, "admin1", Role::Admin).expect("token");
    let admin2 = Users::add_token(&users, "admin2", Role::Admin).expect("token");
    let reader = Users::add_token(&users, "reader1", Role::ReadOnly).expect("token");
    let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
    let h1 = host(
        "n1",
        json!([{"vmid": 100, "status": "running"}, {"vmid": 101, "status": "running"}]),
        json!([{"vmid": 102, "status": "running"}, {"vmid": 104, "status": "running"},
               {"vmid": 105, "status": "running"}, {"vmid": 106, "status": "running"},
               {"vmid": 107, "status": "running"}]),
        &[
            (
                "qemu",
                100,
                json!({"hostpci0": "0000:01:00.0", "cores": 2}),
                running(),
            ),
            (
                "qemu",
                101,
                json!({"cores": 1, "net0": "virtio=02:00:00:00:00:01,bridge=vmbr0"}),
                running(),
            ),
            (
                "lxc",
                102,
                json!({"hostname": "c", "mp0": "/srv/data,mp=/data",
                       "lxc": [["lxc.mount.entry", "/x y none bind 0 0"]]}),
                running(),
            ),
            (
                "lxc",
                104,
                json!({"hostname": "d", "rootfs": "local:104/vm-104-disk-0.raw,size=1G"}),
                json!({"status": "running", "ha": {"managed": 1}}),
            ),
            (
                "lxc",
                105,
                json!({"hostname": "e", "lxc": [["lxc.net.1.type", "phys"]]}),
                running(),
            ),
        ],
    )
    // 106's config cannot be read and was never read before.
    .on_err(Method::Get, "/nodes/n1/lxc/106/config", PveError::Timeout)
    .on(Method::Get, "/nodes/n1/lxc/106/status/current", running())
    // 107 sets `env`: pve-container 6.1.14 refuses its whole config to a
    // read-only token (poller.rs, `is_env_config_403`).
    .on_err(
        Method::Get,
        "/nodes/n1/lxc/107/config",
        PveError::Http {
            status: 403,
            message: "Permission check failed (/vms/107, VM.Config.Options)".into(),
            errors: None,
        },
    )
    .on(Method::Get, "/nodes/n1/lxc/107/status/current", running());
    // The same VMIDs as on h1: standalone hosts number from the same start.
    let h2 = host(
        "n2",
        json!([{"vmid": 100, "status": "running"}, {"vmid": 101, "status": "running"},
               {"vmid": 103, "status": "running"}]),
        json!([]),
        &[
            ("qemu", 100, json!({"cores": 1}), running()),
            ("qemu", 101, json!({"cores": 1}), running()),
            ("qemu", 103, json!({"cores": 1}), running()),
        ],
    );
    let inv: Vec<(String, Arc<dyn PveApi>)> =
        vec![("h1".into(), Arc::new(h1)), ("h2".into(), Arc::new(h2))];
    let (mut poller, inventory) = Poller::new(inv, InventoryConfig::default());
    for _ in 0..cycles {
        poller.run_cycle().await;
    }
    let store = Arc::new(Store::in_memory().expect("store"));
    let pins = PlacementState {
        store: store.clone(),
        inventory: inventory.clone(),
    };
    App {
        router: router_with(
            AppState {
                inventory: inventory.clone(),
            },
            auth,
            placement::routes(pins),
        ),
        admin: admin.to_string(),
        admin2: admin2.to_string(),
        reader: reader.to_string(),
        store,
        inventory,
        _dir: dir,
    }
}

async fn call(
    app: &App,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    let body = match body {
        Some(b) => {
            req = req.header("content-type", "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let resp = app
        .router
        .clone()
        .oneshot(req.body(body).expect("req"))
        .await
        .expect("resp");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get(a: &App, uri: &str) -> (StatusCode, Value) {
    call(a, "GET", uri, &a.reader, None).await
}

/// A PUT that quotes the version the guest has now, unless the body names one.
async fn put(a: &App, uri: &str, body: Value) -> (StatusCode, Value) {
    put_as(a, &a.admin, uri, body).await
}

async fn put_as(a: &App, token: &str, uri: &str, mut body: Value) -> (StatusCode, Value) {
    if body.is_object() && body.get("version").is_none() {
        let (s, v) = call(a, "GET", uri, token, None).await;
        if s == StatusCode::OK {
            body["version"] = v["rules_version"].clone();
        }
    }
    call(a, "PUT", uri, token, Some(body)).await
}

fn verdict<'a>(v: &'a Value, host: &str) -> &'a Value {
    v["verdicts"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["host"] == host))
        .expect("verdict")
}

const P100: &str = "/api/v1/guests/h1/100/placement";
const P101: &str = "/api/v1/guests/h1/101/placement";
const P102: &str = "/api/v1/guests/h1/102/placement";
const P103: &str = "/api/v1/guests/h2/103/placement";
const P104: &str = "/api/v1/guests/h1/104/placement";

#[tokio::test]
async fn nothing_is_answered_before_the_first_cycle() {
    let a = app(0).await;
    let (s, v) = get(&a, P100).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["code"], "starting");
}

#[tokio::test]
async fn a_guest_with_no_hardware_is_floating_and_may_go_anywhere() {
    let a = app(1).await;
    let (s, v) = get(&a, P101).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["profile"]["kind"], "floating");
    assert_eq!(v["config_known"], true);
    assert_eq!(v["rules"], json!([]));
    for h in ["h1", "h2"] {
        assert_eq!(verdict(&v, h)["verdict"], "allow");
    }
    assert_eq!(v["recovery"]["action"], "restart_elsewhere");
}

#[tokio::test]
async fn a_passthrough_guest_is_tied_by_an_automatic_rule_with_its_reason() {
    let a = app(1).await;
    let (_, v) = get(&a, P100).await;
    assert_eq!(v["profile"]["kind"], "hardware_tied");
    assert_eq!(v["profile"]["reasons"][0]["key"], "hostpci0");
    assert_eq!(v["rules"][0]["source"], "auto");
    assert_eq!(v["rules"][0]["kind"], "hard");
    assert_eq!(v["rules"][0]["hosts"], json!(["h1"]));
    assert_eq!(v["rules"][0]["evidence"], "hostpci0");
    assert_eq!(verdict(&v, "h1")["verdict"], "allow");
    let h2 = verdict(&v, "h2");
    assert_eq!(h2["verdict"], "deny");
    assert!(h2["reason"].as_str().unwrap().contains("tied to h1"));
    assert_eq!(v["recovery"]["action"], "wait_for_host");
    assert_eq!(v["recovery"]["host"], "h1");
}

#[tokio::test]
async fn container_binds_and_raw_settings_tie_by_name_alone() {
    let a = app(1).await;
    let (_, v) = get(&a, P102).await;
    let keys: Vec<&str> = v["profile"]["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, ["lxc.mount.entry", "mp0"]);
    // HA ties nothing to hardware: it blocks migration, not recovery.
    let (_, v) = get(&a, P104).await;
    assert_eq!(v["profile"]["kind"], "floating");
    assert_eq!(v["rules"][0]["evidence"], "ha");
    assert_eq!(verdict(&v, "h2")["verdict"], "deny");
    assert_eq!(v["recovery"]["action"], "restart_elsewhere");
    // The raw value never leaves PVE.
    assert!(!v.to_string().contains("none bind"));
}

#[tokio::test]
async fn an_admin_sets_rules_and_the_verdicts_follow() {
    let a = app(1).await;
    let (s, v) = put(
        &a,
        P101,
        json!({"rules": [
            {"kind": "prefer", "hosts": ["h2", "h1"], "reason": "faster disks"},
            {"kind": "anti", "group": "dns"},
        ]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["rules"].as_array().unwrap().len(), 2);
    assert_eq!(v["rules"][0]["created_by"], "admin1");
    assert_eq!(v["rules"][0]["source"], "user");
    assert_eq!(verdict(&v, "h2")["verdict"], "prefer");
    assert_eq!(verdict(&v, "h2")["rank"], 0);
    assert_eq!(verdict(&v, "h1")["rank"], 1);
    // The same, read by a read-only user.
    let (s, v2) = get(&a, P101).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v2["rules"], v["rules"]);
    // The lost host is not a place to restart on.
    assert_eq!(v2["recovery"]["prefer_first"], json!(["h2"]));
    // It is on the guest's history.
    let events = a.store.events("h1", 101, 10).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "pin");
    assert!(!events[0].detail.contains("faster"));
    assert_eq!(events[0].user.as_deref(), Some("admin1"));
}

#[tokio::test]
async fn a_hard_pin_denies_the_other_hosts_and_blocks_recovery_until_overridden() {
    let a = app(1).await;
    let (s, v) = put(
        &a,
        P101,
        json!({"rules": [{"kind": "hard", "hosts": ["h1"], "reason": "nas"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(verdict(&v, "h2")["verdict"], "deny");
    assert!(verdict(&v, "h2")["reason"]
        .as_str()
        .unwrap()
        .contains("pinned to h1: nas"));
    assert_eq!(v["recovery"]["action"], "blocked");
    let (_, v) = put(
        &a,
        P101,
        json!({"rules": [{"kind": "hard", "hosts": ["h1"], "recovery_override": true}]}),
    )
    .await;
    assert_eq!(v["recovery"]["action"], "restart_elsewhere");
}

#[tokio::test]
async fn anti_affinity_keeps_group_members_on_different_hosts() {
    let a = app(1).await;
    put(
        &a,
        P101,
        json!({"rules": [{"kind": "anti", "group": "db"}]}),
    )
    .await;
    let (_, v) = put(
        &a,
        P103,
        json!({"rules": [{"kind": "anti", "group": "db"}]}),
    )
    .await;
    // 101 lives on h1, so 103 may not join it there.
    assert_eq!(verdict(&v, "h1")["verdict"], "deny");
    assert!(verdict(&v, "h1")["reason"]
        .as_str()
        .unwrap()
        .contains("group db"));
    assert_eq!(verdict(&v, "h2")["verdict"], "allow");
    let (_, v) = get(&a, P101).await;
    assert_eq!(verdict(&v, "h2")["verdict"], "deny");
    assert_eq!(verdict(&v, "h1")["verdict"], "allow");
}

#[tokio::test]
async fn an_empty_set_clears_the_users_rules_and_leaves_the_detectors() {
    let a = app(1).await;
    put(
        &a,
        P100,
        json!({"rules": [{"kind": "prefer", "hosts": ["h1"]}]}),
    )
    .await;
    let (s, v) = put(&a, P100, json!({"rules": []})).await;
    assert_eq!(s, StatusCode::OK);
    let rules = v["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["source"], "auto");
}

#[tokio::test]
async fn only_admins_write_and_nothing_hand_made_is_an_automatic_rule() {
    let a = app(1).await;
    let body = json!({"version": 0, "rules": [{"kind": "prefer", "hosts": ["h1"]}]});
    let (s, _) = call(&a, "PUT", P101, &a.reader, Some(body.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&a, "PUT", P101, "not-a-token", Some(body)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(a.store.placement_rules("h1", 101).unwrap().is_empty());
    for bad in [
        json!({"rules": [{"kind": "auto", "hosts": ["h1"]}]}),
        json!({"rules": [{"kind": "hard", "hosts": ["h1"], "source": "auto"}]}),
    ] {
        let (s, _) = put(&a, P101, bad).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    assert!(a.store.placement_rules("h1", 101).unwrap().is_empty());
}

#[tokio::test]
async fn bad_requests_are_refused_and_change_nothing() {
    let a = app(1).await;
    put(
        &a,
        P101,
        json!({"rules": [{"kind": "prefer", "hosts": ["h2"]}]}),
    )
    .await;
    let bad = [
        json!({"rules": [{"kind": "hard", "hosts": ["nowhere"]}]}),
        json!({"rules": [{"kind": "prefer", "hosts": []}]}),
        json!({"rules": [{"kind": "prefer", "hosts": ["h1", "h1"]}]}),
        json!({"rules": [{"kind": "hard", "hosts": ["h1", "h2"]}]}),
        json!({"rules": [{"kind": "hard", "hosts": ["h1"]}, {"kind": "hard", "hosts": ["h2"]}]}),
        json!({"rules": [{"kind": "anti"}]}),
        json!({"rules": [{"kind": "anti", "group": "bad name"}]}),
        json!({"rules": "x"}),
        json!({"nope": []}),
        Value::Null,
    ];
    for b in bad {
        let (s, v) = put(&a, P101, b.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
        assert!(v["error"].is_string());
    }
    let kept = a.store.placement_rules("h1", 101).unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].hosts, ["h2"]);
}

#[tokio::test]
async fn unknown_guests_and_ids_are_refused() {
    let a = app(1).await;
    for (m, uri) in [
        ("GET", "/api/v1/guests/h1/999/placement"),
        ("GET", "/api/v1/guests/nope/100/placement"),
        ("PUT", "/api/v1/guests/h2/102/placement"),
    ] {
        let (s, _) = call(
            &a,
            m,
            uri,
            &a.admin,
            Some(json!({"version": 0, "rules": []})),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{uri}");
    }
    let (s, _) = get(&a, "/api/v1/guests/h1/abc/placement").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn automatic_rules_go_when_their_cause_does_and_when_the_guest_does() {
    let a = app(1).await;
    get(&a, P100).await;
    assert_eq!(a.store.placement_rules("h1", 100).unwrap().len(), 1);
    let snap = a.inventory.current().unwrap();
    // The passthrough is removed from the config.
    let mut edited = (*snap).clone();
    for h in &mut edited.hosts {
        for g in &mut h.guests {
            if g.vmid == 100 {
                g.config.as_mut().unwrap().remove("hostpci0");
            }
        }
    }
    assert!(placement::sync_all(&a.store, &edited).unwrap() >= 1);
    assert!(a.store.placement_rules("h1", 100).unwrap().is_empty());
    // The sync alone made the rules for the others.
    assert_eq!(a.store.placement_rules("h1", 102).unwrap().len(), 2);
    // Guest 102 is deleted.
    let mut gone = edited.clone();
    gone.hosts[0].guests.retain(|g| g.vmid != 102);
    placement::sync_all(&a.store, &gone).unwrap();
    assert!(a.store.placement_rules("h1", 102).unwrap().is_empty());
    // A stale guest keeps its rules: no answer is not an absence of cause.
    let mut stale = gone.clone();
    for g in &mut stale.hosts[0].guests {
        g.stale = true;
        g.config = None;
    }
    placement::sync_all(&a.store, &stale).unwrap();
    assert_eq!(a.store.placement_rules("h1", 104).unwrap().len(), 1);
}

const P105: &str = "/api/v1/guests/h1/105/placement";
const P106: &str = "/api/v1/guests/h1/106/placement";
const ORPHANS: &str = "/api/v1/placement/orphans";

#[tokio::test]
async fn guests_pve_hides_things_about_are_unknown_never_free_to_move() {
    let a = app(1).await;
    for uri in [P105, P106] {
        let (s, v) = get(&a, uri).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["profile"]["kind"], "unknown", "{uri}");
        // Moving it elsewhere is for an operator's preflight; where it runs, it may stay.
        assert_eq!(verdict(&v, "h1")["current"], true, "{uri}");
        assert_eq!(verdict(&v, "h1")["verdict"], "allow", "{uri}");
        assert!(verdict(&v, "h2").get("current").is_none());
        assert_eq!(verdict(&v, "h2")["verdict"], "deny", "{uri}");
        assert!(verdict(&v, "h2")["reason"]
            .as_str()
            .unwrap()
            .contains("unknown"));
        assert_eq!(v["recovery"]["action"], "decide_from_backup", "{uri}");
        assert_eq!(v["recovery"]["host"], "h1");
    }
    let (_, v) = get(&a, P105).await;
    assert_eq!(v["profile"]["reasons"][0]["key"], "lxc.net.1.type");
    let (_, v) = get(&a, P106).await;
    assert_eq!(v["config_known"], false);
    assert_eq!(v["profile"]["reasons"][0]["key"], "config");
    // The reason is in the profile, so there is no second note beside it.
    assert!(v.get("config_note").is_none(), "{v}");
}

#[tokio::test]
async fn a_config_pve_refuses_to_the_token_is_named_as_such() {
    let a = app(1).await;
    let (s, v) = get(&a, "/api/v1/guests/h1/107/placement").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["config_known"], false);
    assert_eq!(v["config_restricted"], true);
    assert_eq!(v["profile"]["kind"], "unknown");
    let why = v["profile"]["reasons"][0]["reason"].as_str().unwrap();
    assert!(
        why.contains("refuses") && why.contains("environment variables"),
        "{why}"
    );
    // A config that was merely not read is not blamed on PVE.
    let (_, v) = get(&a, P106).await;
    assert_eq!(v["config_restricted"], false);
    let why = v["profile"]["reasons"][0]["reason"].as_str().unwrap();
    assert!(why.contains("Concord has no configuration"), "{why}");
}

/// The answers the console's tests read (`ui-tests/fixtures/placement/`) are
/// the router's own, kept in step here: `CONCORD_WRITE_FIXTURES=1 cargo test
/// -p concord-server --test placement ui_fixtures` rewrites them.
#[tokio::test]
async fn ui_fixtures_are_what_the_server_answers() {
    let a = app(1).await;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui-tests/fixtures/placement");
    // Rules of every kind, so the table, the verdicts and the recovery line all have something to show.
    let (s, _) = put(
        &a,
        P101,
        json!({"rules": [
            {"kind": "prefer", "hosts": ["h2", "h1"], "reason": "fast disks"},
            {"kind": "anti", "group": "web", "reason": "spread"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = put(
        &a,
        "/api/v1/guests/h2/103/placement",
        json!({"rules": [{"kind": "hard", "hosts": ["h2"], "reason": "licence"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    for (name, uri) in [
        ("floating", P101),
        ("tied", P100),
        ("pinned", "/api/v1/guests/h2/103/placement"),
        ("unknown_keys", P105),
        ("unreadable", P106),
        ("restricted", "/api/v1/guests/h1/107/placement"),
    ] {
        let (s, mut v) = get(&a, uri).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        // The clock and the user are not what is being kept.
        if let Some(rules) = v["rules"].as_array_mut() {
            for r in rules {
                r["created_at"] = json!(0);
            }
        }
        let want = serde_json::to_string_pretty(&v).expect("json") + "\n";
        let file = dir.join(format!("{name}.json"));
        if std::env::var_os("CONCORD_WRITE_FIXTURES").is_some() {
            std::fs::create_dir_all(&dir).expect("dir");
            std::fs::write(&file, &want).expect("write");
        }
        let have = std::fs::read_to_string(&file).unwrap_or_default();
        assert_eq!(have, want, "{name}: rerun with CONCORD_WRITE_FIXTURES=1");
    }
}

#[tokio::test]
async fn anti_affinity_does_not_confuse_the_same_vmid_on_two_hosts() {
    let a = app(1).await;
    // dns1 = h2/100 and dns2 = h2/101 live together on h2. h1, listed first,
    // has unrelated guests 100 and 101.
    let p200 = "/api/v1/guests/h2/100/placement";
    let p201 = "/api/v1/guests/h2/101/placement";
    let anti = json!({"rules": [{"kind": "anti", "group": "dns"}]});
    put(&a, p200, anti.clone()).await;
    let (s, v) = put(&a, p201, anti).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The other member runs on h2, so h2 is out and h1 is not.
    assert_eq!(verdict(&v, "h2")["verdict"], "deny");
    assert_eq!(verdict(&v, "h1")["verdict"], "allow");
    // h1's own guest 100 has no group and is not a member.
    let (_, v) = get(&a, P100).await;
    assert_eq!(v["rules"].as_array().unwrap().len(), 1);
    let (_, v) = get(&a, p200).await;
    assert_eq!(verdict(&v, "h2")["verdict"], "deny");
    assert_eq!(verdict(&v, "h1")["verdict"], "allow");
}

#[tokio::test]
async fn a_write_needs_the_version_it_read_and_a_stale_one_is_a_conflict() {
    let a = app(1).await;
    let (_, v) = get(&a, P101).await;
    let v0 = v["rules_version"].clone();
    // No version: not a request this API takes.
    let (s, _) = call(&a, "PUT", P101, &a.admin, Some(json!({"rules": []}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let rules = json!([{"kind": "hard", "hosts": ["h1"], "recovery_override": true}]);
    let (s, v) = call(
        &a,
        "PUT",
        P101,
        &a.admin,
        Some(json!({"version": v0, "rules": rules})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_ne!(v["rules_version"], v0);
    // A second admin who read the same version loses, and nothing changes.
    let (s, e) = call(
        &a,
        "PUT",
        P101,
        &a.admin2,
        Some(json!({"version": v0, "rules": []})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(e["code"], "conflict");
    assert_eq!(a.store.placement_rules("h1", 101).unwrap().len(), 1);
    assert_eq!(a.store.events("h1", 101, 10).unwrap().len(), 1);
}

#[tokio::test]
async fn editing_one_rule_keeps_who_made_the_others() {
    let a = app(1).await;
    let (s, v) = put_as(
        &a,
        &a.admin,
        P101,
        json!({"rules": [{"kind": "hard", "hosts": ["h1"], "reason": "nas", "recovery_override": true}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let at = v["rules"][0]["created_at"].clone();
    // The second admin sends the whole set back with one rule added.
    let (s, v) = put_as(
        &a,
        &a.admin2,
        P101,
        json!({"rules": [
            {"kind": "hard", "hosts": ["h1"], "reason": "nas", "recovery_override": true},
            {"kind": "anti", "group": "web"},
        ]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["rules"][0]["created_by"], "admin1");
    assert_eq!(v["rules"][0]["created_at"], at);
    assert_eq!(v["rules"][1]["created_by"], "admin2");
}

#[tokio::test]
async fn rules_follow_a_guest_that_moves_and_the_old_copy_stays_protected() {
    let a = app(1).await;
    // h1/101 is pinned to h1 and in a group.
    put(
        &a,
        P101,
        json!({"rules": [{"kind": "hard", "hosts": ["h1"], "recovery_override": true},
                          {"kind": "anti", "group": "web"}]}),
    )
    .await;
    // Resource pressure moves it to h2, where it is guest 103.
    a.store.move_placement("h1", 101, "h2", 103).unwrap();
    let (_, v) = get(&a, P103).await;
    assert_eq!(v["rules"].as_array().unwrap().len(), 2);
    // The pin still names h1, so the copy left there is kept (§7.1) ...
    let rules = a.store.placement_rules("h2", 103).unwrap();
    assert!(!concord_placement::may_remove_copy(&rules, "h1"));
    assert!(concord_placement::may_remove_copy(&rules, "h2"));
    // ... and the old key has none: a guest that is now 101 on h1 is nobody's.
    assert!(a.store.placement_rules("h1", 101).unwrap().is_empty());
    // The group follows: another member must now avoid h2, not h1.
    let (_, w) = put(
        &a,
        "/api/v1/guests/h2/100/placement",
        json!({"rules": [{"kind": "anti", "group": "web"}]}),
    )
    .await;
    assert_eq!(verdict(&w, "h2")["verdict"], "deny");
}

#[tokio::test]
async fn rules_of_a_deleted_guest_are_orphaned_and_not_given_to_a_new_guest_with_its_id() {
    let a = app(1).await;
    put(
        &a,
        P101,
        json!({"rules": [{"kind": "hard", "hosts": ["h1"], "reason": "nas", "recovery_override": true}]}),
    )
    .await;
    let (_, none) = get(&a, ORPHANS).await;
    assert_eq!(none["orphans"], json!([]));

    // The guest is deleted: h1 answers without it.
    let mut gone = (*a.inventory.current().unwrap()).clone();
    gone.hosts[0].guests.retain(|g| g.vmid != 101);
    placement::sync_all(&a.store, &gone).unwrap();
    let (s, o) = get(&a, ORPHANS).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(o["orphans"].as_array().unwrap().len(), 1);
    assert_eq!(o["orphans"][0]["host"], "h1");
    assert_eq!(o["orphans"][0]["vmid"], 101);
    assert_eq!(o["orphans"][0]["rules"][0]["reason"], "nas");

    // A different guest is created as 101 on h1 (the inventory has one).
    let (_, v) = get(&a, P101).await;
    assert_eq!(v["rules"], json!([]));
    assert_eq!(verdict(&v, "h2")["verdict"], "allow");
    assert_eq!(v["recovery"]["action"], "restart_elsewhere");
    let (_, o) = get(&a, ORPHANS).await;
    assert_eq!(o["orphans"].as_array().unwrap().len(), 1);

    // Only an admin discards them, and it is on record.
    let at = o["orphans"][0]["orphaned_at"].as_u64().unwrap();
    let uri = format!("{ORPHANS}/h1/101/{at}");
    let (s, _) = call(&a, "DELETE", &uri, &a.reader, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&a, "DELETE", &uri, &a.admin, None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&a, "DELETE", &uri, &a.admin, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, o) = get(&a, ORPHANS).await;
    assert_eq!(o["orphans"], json!([]));
}

#[tokio::test]
async fn a_host_that_is_down_orphans_nothing() {
    let a = app(1).await;
    put(&a, P101, json!({"rules": [{"kind": "anti", "group": "g"}]})).await;
    let mut down = (*a.inventory.current().unwrap()).clone();
    down.hosts[0].guests.clear();
    down.hosts[0].status = concord_inventory::HostStatus::Unreachable;
    placement::sync_all(&a.store, &down).unwrap();
    assert_eq!(a.store.placement_rules("h1", 101).unwrap().len(), 1);
    assert!(a.store.placement_orphans().unwrap().is_empty());
}
