//! The appliance routes end to end, on fakes: the gate, the PVE-shaped reads as the controller's
//! own decoders see them, the node card, and the health gate's loopback check over real TLS.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use concord_core::appliance::{
    alerts, AlertKind, ApplianceView, ImportablePool, Pool, ScriptCheck, Vdev,
};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::board::tests::{tree, PROFILE};
use super::board::BoardProfile;
use super::fake::{fake_app, FakeProbe, Fakes, FAKE_ACTION_TOKEN, FAKE_INVENTORY_TOKEN};
use super::guests::{GuestPressure, GuestStats};
use super::health::{evaluate, loopback_health};
use super::http::{router, ApplianceApp};
use super::zfs::{Dataset, ZfsError, ZfsSnapshot};
use crate::auth::MAX_FAILURES;
use crate::http::{serve, set_peer, Admit};

const CONF_200: &str =
    "arch: arm64\nhostname: files\ncores: 2\nmemory: 384\nswap: 192\nonboot: 1\n\
    unprivileged: 1\nrootfs: tank:subvol-200-disk-0,size=4G\nmp0: /pool/mnt/video,mp=/mnt/video\n\
    dev0: /dev/net/tun\nnet0: name=eth0,bridge=br0,type=veth\n";
const CONF_201: &str = "arch: arm64\nhostname: spare\nmemory: 128\n";

struct Board {
    app: Router,
    state: ApplianceApp,
    fakes: Fakes,
    _dir: tempfile::TempDir,
}

fn pool() -> ZfsSnapshot {
    let ds = |name: &str, used, avail| Dataset {
        name: name.into(),
        used,
        avail,
    };
    ZfsSnapshot {
        pools: vec![Pool {
            name: "tank".into(),
            guid: "4242".into(),
            state: "ONLINE".into(),
            size: 1000,
            alloc: 400,
            free: 600,
            frag: Some(3),
            scan: None,
            vdevs: vec![Vdev {
                name: None,
                by_id: Some("usb-Example_Disk_0001-0:0".into()),
                state: "ONLINE".into(),
                read: 0,
                write: 0,
                cksum: 0,
                children: Vec::new(),
            }],
            zfs_version: Some("2.4.4".into()),
            upgrade_available: false,
        }],
        datasets: vec![
            ds("tank", 400, 600),
            ds("tank/concord", 100, 600),
            ds("tank/concord/subvol-200-disk-0", 50, 600),
        ],
    }
}

/// A board with one pool, a running guest (200) and a stopped one (201).
fn board() -> Board {
    let dir = tempfile::tempdir().unwrap();
    tree(dir.path());
    std::fs::write(dir.path().join("proc/uptime"), "3600.25 100.00\n").unwrap();
    let (state, fakes) = fake_app("board1", BoardProfile::parse(PROFILE).unwrap(), dir.path());
    *fakes.zfs.snapshot.lock().unwrap() = Ok(pool());
    fakes
        .guests
        .configs
        .lock()
        .unwrap()
        .extend([(200, CONF_200.to_string()), (201, CONF_201.to_string())]);
    fakes.guests.running.lock().unwrap().insert(200, Some(4321));
    fakes.guests.stats.lock().unwrap().insert(
        200,
        GuestStats {
            mem: Some(100 << 20),
            swap: Some(0),
            cpu_usec: Some(5),
            uptime: Some(60),
            pressure: Some(GuestPressure {
                memory_some: "0.75".into(),
                ..GuestPressure::default()
            }),
            ..GuestStats::default()
        },
    );
    Board {
        app: router(state.clone()),
        state,
        fakes,
        _dir: dir,
    }
}

async fn call_from(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    ip: &str,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let mut r = b.body(Body::empty()).unwrap();
    set_peer(&mut r, SocketAddr::new(ip.parse().unwrap(), 40000));
    let resp = app.clone().oneshot(r).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, v)
}

async fn get(b: &Board, path: &str) -> (StatusCode, Value) {
    call_from(
        &b.app,
        Method::GET,
        path,
        Some(FAKE_INVENTORY_TOKEN),
        "192.0.2.20",
    )
    .await
}

/// The `data` of a read that must succeed.
async fn data(b: &Board, path: &str) -> Value {
    let (s, v) = get(b, path).await;
    assert_eq!(s, StatusCode::OK, "{path}: {v}");
    assert_eq!(
        v.as_object().unwrap().len(),
        1,
        "{path}: only `data` in a success"
    );
    v["data"].clone()
}

fn is_error(v: &Value, code: &str) {
    assert_eq!(v["data"], Value::Null, "{v}");
    assert_eq!(v["code"], code, "{v}");
    assert!(v["message"].as_str().is_some_and(|m| !m.is_empty()), "{v}");
}

const READS: [&str; 16] = [
    "/v1/version",
    "/v1/nodes",
    "/v1/nodes/board1/status",
    "/v1/nodes/board1/lxc",
    "/v1/nodes/board1/qemu",
    "/v1/nodes/board1/lxc/200/status/current",
    "/v1/nodes/board1/lxc/200/config",
    "/v1/nodes/board1/storage",
    "/v1/nodes/board1/network",
    "/v1/nodes/board1/tasks/UPID:board1:0:0:0:vzstart:200:concord@appliance:/status",
    "/v1/nodes/board1/tasks/UPID:board1:0:0:0:vzstart:200:concord@appliance:/log",
    "/v1/cluster/replication",
    "/v1/host/report",
    "/v1/appliance",
    "/v1/appliance/script-check",
    "/v1/appliance/pools/importable",
];

#[tokio::test]
async fn nothing_but_health_answers_without_a_token() {
    let b = board();
    let (s, v) = call_from(&b.app, Method::GET, "/v1/health", None, "192.0.2.9").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        v,
        json!({"ok": true, "version": concord_core::VERSION, "role": "appliance", "api": 1})
    );

    // Every read, a path that does not exist, and a write: 401, each from its own address so
    // the throttle is not what refuses.
    let mut n = 0u8;
    let mut next_ip = || {
        n += 1;
        format!("198.51.100.{n}")
    };
    let probes = READS.iter().copied().chain([
        "/v1/nope",
        "/",
        "/v1/access/permissions",
        "/v1/healthz",
        "/v1/health/",
    ]);
    for path in probes {
        for token in [None, Some("wrong"), Some("")] {
            let (s, v) = call_from(&b.app, Method::GET, path, token, &next_ip()).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{path} {token:?}");
            is_error(&v, "unauthorized");
        }
    }
    for method in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
        for path in [
            "/v1/health",
            "/v1/appliance",
            "/v1/appliance/pools/import",
            "/v1/nodes/board1/lxc/200/status/start",
        ] {
            let (s, _) = call_from(&b.app, method.clone(), path, None, &next_ip()).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{method} {path}");
        }
    }
}

#[tokio::test]
async fn the_inventory_token_reads_and_only_the_action_token_may_write() {
    let b = board();
    for path in READS {
        // Both tokens read. (Some reads answer 404 or 501 here; none is refused by the gate.)
        for token in [FAKE_INVENTORY_TOKEN, FAKE_ACTION_TOKEN] {
            let (s, _) = call_from(&b.app, Method::GET, path, Some(token), "192.0.2.20").await;
            assert!(
                !matches!(
                    s,
                    StatusCode::UNAUTHORIZED
                        | StatusCode::FORBIDDEN
                        | StatusCode::TOO_MANY_REQUESTS
                ),
                "{path}: {s}"
            );
        }
    }
    let writes = [
        "/v1/appliance",
        "/v1/appliance/pools/import",
        "/v1/appliance/update",
        "/v1/appliance/fence",
        "/v1/nodes/board1/lxc",
        "/v1/nodes/board1/lxc/200/status/start",
        "/v1/nodes/board1/lxc/200/config",
        "/v1/not/a/route",
    ];
    for method in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
        for path in writes {
            // The inventory token is refused before any route is looked at.
            let (s, v) = call_from(
                &b.app,
                method.clone(),
                path,
                Some(FAKE_INVENTORY_TOKEN),
                "192.0.2.20",
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{method} {path}");
            is_error(&v, "forbidden");
            // The action token passes the gate; this version has nothing behind it yet.
            let (s, v) = call_from(
                &b.app,
                method.clone(),
                path,
                Some(FAKE_ACTION_TOKEN),
                "192.0.2.20",
            )
            .await;
            assert_eq!(s, StatusCode::NOT_IMPLEMENTED, "{method} {path}");
            is_error(&v, "not_supported");
        }
    }
}

#[tokio::test]
async fn failed_tokens_are_throttled_per_address() {
    let b = board();
    for _ in 0..MAX_FAILURES {
        let (s, _) = call_from(
            &b.app,
            Method::GET,
            "/v1/version",
            Some("guess"),
            "198.51.100.7",
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    // Now even the right token is not looked at from there, and health stays open.
    let (s, v) = call_from(
        &b.app,
        Method::GET,
        "/v1/version",
        Some(FAKE_ACTION_TOKEN),
        "198.51.100.7",
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    is_error(&v, "throttled");
    let (s, _) = call_from(&b.app, Method::GET, "/v1/health", None, "198.51.100.7").await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call_from(
        &b.app,
        Method::GET,
        "/v1/version",
        Some(FAKE_INVENTORY_TOKEN),
        "192.0.2.20",
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn the_pve_mirror_reads_decode_with_the_controllers_types() {
    let b = board();
    let v: concord_pve::VersionInfo =
        serde_json::from_value(data(&b, "/v1/version").await).unwrap();
    assert_eq!(v.release, "appliance");
    let n: Vec<concord_pve::NodeInfo> =
        serde_json::from_value(data(&b, "/v1/nodes").await).unwrap();
    assert_eq!(
        (n.len(), n[0].node.as_str(), n[0].ssl_fingerprint.as_deref()),
        (1, "board1", Some("AA:BB:CC"))
    );
    let s: concord_pve::NodeStatusInfo =
        serde_json::from_value(data(&b, "/v1/nodes/board1/status").await).unwrap();
    assert!(s.pveversion.starts_with("concord-appliance/"));
    assert_eq!(s.memory.total, 973824 * 1024);

    let list: Vec<concord_pve::LxcStatus> =
        serde_json::from_value(data(&b, "/v1/nodes/board1/lxc").await).unwrap();
    assert_eq!(list.iter().map(|g| g.vmid).collect::<Vec<_>>(), [200, 201]);
    assert_eq!(list[0].status, concord_pve::GuestRunState::Running);
    assert_eq!(list[1].status, concord_pve::GuestRunState::Stopped);
    assert_eq!(
        (list[0].mem, list[0].maxmem, list[0].uptime),
        (Some(100 << 20), Some(384 << 20), Some(60))
    );
    assert_eq!((list[0].disk, list[0].maxdisk), (Some(50), Some(650)));
    assert_eq!(list[0].pressure.memory_some, Some(0.75));
    assert_eq!(
        (list[1].mem, list[1].maxmem, list[1].pressure.memory_some),
        (Some(0), Some(128 << 20), None)
    );
    assert!(list.iter().all(|g| g.ha.is_none()));
    // The raw items: pressure as strings, PVE's `type` and `template`.
    let raw = data(&b, "/v1/nodes/board1/lxc").await;
    assert_eq!(raw[0]["pressurememorysome"], "0.75");
    assert_eq!(
        (
            raw[0]["type"].clone(),
            raw[0]["template"].clone(),
            raw[0]["pid"].clone()
        ),
        (json!("lxc"), json!(0), json!(4321))
    );

    let one: concord_pve::LxcStatus =
        serde_json::from_value(data(&b, "/v1/nodes/board1/lxc/200/status/current").await).unwrap();
    assert_eq!(one, list[0]);
    assert_eq!(data(&b, "/v1/nodes/board1/qemu").await, json!([]));
    assert_eq!(data(&b, "/v1/cluster/replication").await, json!([]));

    let c = data(&b, "/v1/nodes/board1/lxc/200/config").await;
    assert_eq!(
        (c["memory"].clone(), c["arch"].clone(), c["dev0"].clone()),
        (json!(384), json!("arm64"), json!("/dev/net/tun"))
    );
    let (_, omitted) = concord_inventory::filter_config(c.as_object().unwrap().clone());
    assert_eq!(omitted, Vec::<String>::new());

    let st: Vec<concord_pve::StorageInfo> =
        serde_json::from_value(data(&b, "/v1/nodes/board1/storage").await).unwrap();
    assert_eq!(
        (st.len(), st[0].storage.as_str(), st[0].kind.as_str()),
        (1, "tank", "zfspool")
    );
    let net: Vec<concord_pve::NetworkIface> =
        serde_json::from_value(data(&b, "/v1/nodes/board1/network").await).unwrap();
    assert_eq!(net[0].bridge_ports.as_deref(), Some("lan1"));
    let facts: concord_core::agent::HostFacts =
        serde_json::from_value(data(&b, "/v1/host/report").await).unwrap();
    assert_eq!(facts.mem_total_bytes, Some(973824 * 1024));
}

#[tokio::test]
async fn what_is_not_there_says_so_in_the_envelope() {
    let b = board();
    for (path, status, code) in [
        ("/v1/nodes/other/status", StatusCode::NOT_FOUND, "not_found"),
        ("/v1/nodes/other/lxc", StatusCode::NOT_FOUND, "not_found"),
        ("/v1/nodes/other/qemu", StatusCode::NOT_FOUND, "not_found"),
        (
            "/v1/nodes/other/lxc/200/config",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            "/v1/nodes/board1/lxc/999/config",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            "/v1/nodes/board1/lxc/999/status/current",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            "/v1/nodes/board1/lxc/abc/config",
            StatusCode::BAD_REQUEST,
            "bad_request",
        ),
        (
            "/v1/nodes/board1/lxc/0200/config",
            StatusCode::BAD_REQUEST,
            "bad_request",
        ),
        (
            "/v1/nodes/board1/lxc/..%2F200/config",
            StatusCode::BAD_REQUEST,
            "bad_request",
        ),
        (
            "/v1/nodes/board1/lxc/99/status/current",
            StatusCode::BAD_REQUEST,
            "bad_request",
        ),
        (
            "/v1/nodes/board1/tasks/UPID:x/status",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            "/v1/nodes/board1/tasks/UPID:x/log",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            "/v1/appliance/script-check?fresh=yes",
            StatusCode::BAD_REQUEST,
            "bad_request",
        ),
        (
            "/v1/access/permissions",
            StatusCode::NOT_IMPLEMENTED,
            "not_supported",
        ),
        (
            "/v1/binds/200",
            StatusCode::NOT_IMPLEMENTED,
            "not_supported",
        ),
        (
            "/v1/nodes/board1/lxc/200/snapshot",
            StatusCode::NOT_IMPLEMENTED,
            "not_supported",
        ),
        (
            "/v2/appliance",
            StatusCode::NOT_IMPLEMENTED,
            "not_supported",
        ),
    ] {
        let (s, v) = get(&b, path).await;
        assert_eq!(s, status, "{path}: {v}");
        is_error(&v, code);
    }
    let (_, v) = get(&b, "/v1/access/permissions").await;
    assert_eq!(
        v["message"],
        "appliance tokens are role-based, not ACL-based"
    );

    // A backend that fails is a 500 with the reason, not an empty list.
    *b.fakes.guests.broken.lock().unwrap() = Some("guests directory unreadable".into());
    for path in [
        "/v1/nodes/board1/lxc",
        "/v1/nodes/board1/lxc/200/config",
        "/v1/nodes/board1/lxc/200/status/current",
    ] {
        let (s, v) = get(&b, path).await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{path}");
        is_error(&v, "internal");
    }
    *b.fakes.zfs.snapshot.lock().unwrap() = Err(ZfsError::Failed(
        "zpool list: no answer within 20 s; killed".into(),
    ));
    let (s, v) = get(&b, "/v1/nodes/board1/storage").await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    is_error(&v, "internal");
}

async fn card(b: &Board) -> ApplianceView {
    serde_json::from_value(data(b, "/v1/appliance").await).unwrap()
}

#[tokio::test]
async fn the_node_card_carries_the_board_and_raises_no_alert_when_all_is_well() {
    let b = board();
    b.fakes
        .health
        .record(evaluate(&FakeProbe::healthy(), Ok(())));
    let c = card(&b).await;
    assert_eq!(
        (c.api, c.node.as_str(), c.role.as_str()),
        (1, "board1", "appliance")
    );
    assert_eq!(c.version, concord_core::VERSION);
    assert_eq!(c.identity.cert_fingerprint, "AA:BB:CC");
    assert_eq!(c.identity.base_mac, "02:00:00:aa:bb:01");
    assert_eq!(c.board.profile, "example-board");
    assert_eq!(c.board.ports.len(), 2);
    assert_eq!(
        c.board
            .storage
            .iter()
            .find(|s| s.name == "sda")
            .unwrap()
            .pool
            .as_deref(),
        Some("tank")
    );
    assert_eq!(c.board.bootctl.as_ref().unwrap().version, "00000000");
    // bootctl's keys verbatim, and the two fields the daemon adds.
    assert_eq!(c.bootctl_status.get("booted_slot"), Some("A"));
    assert_eq!(c.bootctl_status.keys.len(), 13);
    assert!(c.bootctl_status.boot_confirm_done && c.bootctl_status.read_at.is_some());
    let sc = c.script_check.as_ref().unwrap();
    assert!(sc.ok && sc.checked_at.is_some());
    assert!(c.health.healthy && c.health.healthy_file && c.health.since.is_some());
    let names: Vec<&str> = c.health.checks.iter().map(|k| k.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "state_rw",
            "config",
            "api_loopback",
            "cgroups",
            "lxc_tools",
            "mod_zfs",
            "mod_tun",
            "bootctl_read",
            "pools_read",
            "guests_read"
        ]
    );
    assert!(c.health.checks.iter().all(|k| k.ok));
    assert_eq!((c.pools.len(), c.pools[0].guid.as_str()), (1, "4242"));
    assert_eq!(
        c.guests.iter().map(|g| g.vmid.0).collect::<Vec<_>>(),
        [200, 201]
    );
    let mp0 = c.guests[0]
        .hardware
        .iter()
        .find(|h| h.key == "mp0")
        .unwrap();
    assert_eq!(
        (mp0.kind.as_str(), mp0.dataset.as_deref()),
        ("zfs_dataset", Some("tank/video"))
    );
    assert_eq!(mp0.devices, ["usb-Example_Disk_0001-0:0"]);
    assert_eq!(c.resources.mem_total, 973824 * 1024);
    assert_eq!(c.resources.guests_maxmem_sum, (384 + 128) << 20);
    // What this version has no source for is empty, not invented; no slot record was written.
    assert!(c.slots.is_empty() && c.tasks_running.is_empty() && c.import_reports.is_empty());
    assert_eq!((&c.update, &c.fenced), (&None, &None));
    assert_eq!(alerts(&c), Vec::new());

    // A fence record on the board shows on the card.
    let state = b.state.parts().state_dir.clone();
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(
        state.join("fenced"),
        r#"{"since": 5, "reason": "fallback", "by": "ctl"}"#,
    )
    .unwrap();
    assert_eq!(card(&b).await.fenced.unwrap().reason, "fallback");

    // A slot record written by the install tooling shows on the card.
    std::fs::create_dir_all(state.join("slots")).unwrap();
    std::fs::write(
        state.join("slots/A.json"),
        r#"{"version": "r11", "installed_at": 1765141234}"#,
    )
    .unwrap();
    let s = card(&b).await.slots;
    assert_eq!(s.keys().collect::<Vec<_>>(), ["A"]);
    assert_eq!(
        (s["A"].version.as_deref(), s["A"].installed_at),
        (Some("r11"), Some(1765141234))
    );
}

#[tokio::test]
async fn a_backend_that_cannot_be_read_becomes_an_alert_not_an_empty_card() {
    let b = board();
    b.fakes
        .health
        .record(evaluate(&FakeProbe::healthy(), Ok(())));
    *b.fakes.zfs.snapshot.lock().unwrap() = Err(ZfsError::Failed("zpool list: no answer".into()));
    *b.fakes.bootctl.status.lock().unwrap() = Err("concord-bootctl status: exit 1".into());
    *b.fakes.guests.broken.lock().unwrap() = Some("unreadable".into());
    let c = card(&b).await;
    assert!(c.pools.is_empty() && c.guests.is_empty() && c.bootctl_status.keys.is_empty());
    assert_eq!(c.script_check, None);
    let failing: Vec<&str> = c
        .health
        .checks
        .iter()
        .filter(|k| !k.ok)
        .map(|k| k.name.as_str())
        .collect();
    assert_eq!(failing, ["bootctl_read", "pools_read", "guests_read"]);
    // The gate itself is unaffected: these are reported, not gating.
    assert!(c.health.healthy);
    let raised = alerts(&c);
    assert_eq!(raised.len(), 3, "{raised:?}");
    let named: Vec<&str> = raised
        .iter()
        .map(|a| match &a.kind {
            AlertKind::HealthCheck { name } => name.as_str(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(named, ["bootctl_read", "pools_read", "guests_read"]);

    // bootctl printing something that is not key=value is the same failure, not a guess.
    *b.fakes.bootctl.status.lock().unwrap() = Ok("state valid\n".into());
    let c = card(&b).await;
    assert!(c
        .health
        .checks
        .iter()
        .any(|k| k.name == "bootctl_read" && !k.ok));
    // A pool that is not ONLINE is served as it is and alerts by its state.
    *b.fakes.bootctl.status.lock().unwrap() = Ok(super::fake::STATUS_NORMAL.into());
    let mut z = pool();
    z.pools[0].state = "SUSPENDED".into();
    *b.fakes.zfs.snapshot.lock().unwrap() = Ok(z);
    *b.fakes.guests.broken.lock().unwrap() = None;
    let c = card(&b).await;
    assert_eq!(c.pools[0].state, "SUSPENDED");
    assert!(alerts(&c).iter().any(
        |a| matches!(&a.kind, AlertKind::PoolUnhealthy { pool, state, .. } if pool == "tank" && state == "SUSPENDED")
    ));
}

#[tokio::test]
async fn the_script_check_waits_for_boot_confirm_and_is_not_rerun_on_every_call() {
    let b = board();
    let runs = || b.fakes.bootctl.script_checks.load(Ordering::SeqCst);
    *b.fakes.bootctl.confirm_done.lock().unwrap() = Ok(false);
    for path in [
        "/v1/appliance/script-check",
        "/v1/appliance/script-check?fresh=1",
    ] {
        let (s, v) = get(&b, path).await;
        assert_eq!(s, StatusCode::CONFLICT, "{path}");
        is_error(&v, "conflict");
    }
    let c = card(&b).await;
    assert_eq!(c.script_check, None);
    assert!(!c.bootctl_status.boot_confirm_done);
    assert_eq!(runs(), 0);
    // A unit state that cannot be read is "not finished", never "finished".
    *b.fakes.bootctl.confirm_done.lock().unwrap() = Err("systemctl: timeout".into());
    assert_eq!(
        get(&b, "/v1/appliance/script-check").await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(runs(), 0);

    *b.fakes.bootctl.confirm_done.lock().unwrap() = Ok(true);
    let first: ScriptCheck =
        serde_json::from_value(data(&b, "/v1/appliance/script-check").await).unwrap();
    assert!(first.ok);
    assert_eq!(runs(), 1);
    // Served from the last run: by the card, by a plain read, and by a forced one right after.
    card(&b).await;
    data(&b, "/v1/appliance/script-check").await;
    data(&b, "/v1/appliance/script-check?fresh=0").await;
    data(&b, "/v1/appliance/script-check?fresh=1").await;
    assert_eq!(runs(), 1);

    // A damaged copy is an answer (and an alert on the card), not an error.
    let other = board();
    *other.fakes.bootctl.script_check.lock().unwrap() =
        Ok("boot.scr=ok sha256=aa\nboot.scr.bak=bad (absent)\nraw=ok sha256=aa\n".into());
    let c = card(&other).await;
    assert!(!c.script_check.as_ref().unwrap().ok);
    assert!(alerts(&c).iter().any(
        |a| matches!(&a.kind, AlertKind::ScriptCheck { bad, .. } if bad == &["boot.scr.bak"])
    ));
    // The check failing to run at all is an error on its route and a failing check on the card.
    let broken = board();
    *broken.fakes.bootctl.script_check.lock().unwrap() = Err("timeout".into());
    assert_eq!(
        get(&broken, "/v1/appliance/script-check").await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(card(&broken)
        .await
        .health
        .checks
        .iter()
        .any(|k| k.name == "bootctl_read" && !k.ok));
}

#[tokio::test]
async fn importable_pools_come_from_the_backend_or_are_refused_with_the_reason() {
    let b = board();
    assert_eq!(data(&b, "/v1/appliance/pools/importable").await, json!([]));
    let p: ImportablePool = serde_json::from_value(json!({
        "name": "tank", "guid": "4242", "state": "ONLINE", "cleanly_exported": true,
        "import_state": "exported", "single_attach": true,
        "vdevs": [{"by_id": "usb-Example_Disk_0001-0:0", "present": true}]
    }))
    .unwrap();
    *b.fakes.zfs.importable.lock().unwrap() = Ok(vec![p.clone()]);
    let got: Vec<ImportablePool> =
        serde_json::from_value(data(&b, "/v1/appliance/pools/importable").await).unwrap();
    assert_eq!(got, [p]);
    // The real backend cannot do this yet, and says so instead of answering an empty list.
    let real = super::zfs::ZfsCli {
        runner: Arc::new(super::fake::FnRunner(|_: &std::path::Path, _: &[&str]| {
            panic!("no tool is run")
        })),
        zpool: "/usr/sbin/zpool".into(),
        zfs: "/usr/sbin/zfs".into(),
        sys: super::sys::SysRoot::host(),
    };
    let why = match super::zfs::Zfs::importable(&real) {
        Err(ZfsError::NotSupported(why)) => why,
        other => panic!("{other:?}"),
    };
    *b.fakes.zfs.importable.lock().unwrap() = Err(ZfsError::NotSupported(why.clone()));
    let (s, v) = get(&b, "/v1/appliance/pools/importable").await;
    assert_eq!(s, StatusCode::NOT_IMPLEMENTED);
    is_error(&v, "not_supported");
    assert_eq!(v["message"], json!(why));
}

#[tokio::test]
async fn reads_of_the_host_tools_are_shared_for_a_while() {
    let dir = tempfile::tempdir().unwrap();
    tree(dir.path());
    let (state, fakes) = fake_app("board1", BoardProfile::parse(PROFILE).unwrap(), dir.path());
    // The same parts, with the sharing a real board uses.
    let parts = super::http::Parts {
        auth: state.parts().auth.clone(),
        node: "board1".into(),
        fingerprint: "AA".into(),
        profile: state.parts().profile.clone(),
        facts: state.parts().facts.clone(),
        sys: state.parts().sys.clone(),
        state_mount: state.parts().state_mount.clone(),
        state_dir: state.parts().state_dir.clone(),
        rootfs: state.parts().rootfs.clone(),
        guests: fakes.guests.clone(),
        zfs: fakes.zfs.clone(),
        bootctl: fakes.bootctl.clone(),
        health: fakes.health.clone(),
    };
    let app = router(ApplianceApp::with_ttl(parts, Duration::from_secs(60)));
    for path in ["/v1/appliance", "/v1/appliance", "/v1/nodes/board1/storage"] {
        let (s, _) = call_from(
            &app,
            Method::GET,
            path,
            Some(FAKE_INVENTORY_TOKEN),
            "192.0.2.20",
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    assert_eq!(fakes.zfs.reads.load(Ordering::SeqCst), 1);
}

/// A listener on loopback serving `app` under a new certificate; returns its address and the
/// certificate's SHA-256.
async fn listen(app: Router, admit: Admit) -> (SocketAddr, [u8; 32]) {
    use sha2::Digest;
    let made = rcgen::generate_simple_self_signed(vec!["concord-agent".to_string()]).unwrap();
    let der = made.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::try_from(made.key_pair.serialize_der()).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![der.clone()], key)
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(
        listener,
        tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
        app,
        admit,
    ));
    (addr, sha2::Sha256::digest(der.as_ref()).into())
}

#[tokio::test]
async fn the_health_gate_reaches_its_own_listener_only_with_its_own_certificate() {
    let b = board();
    // No address is allowed: the board itself still gets through, and nothing is open.
    let (addr, pin) = listen(b.app.clone(), Admit::ListedOnly(Vec::new())).await;
    assert_eq!(loopback_health(addr, pin).await, Ok(()));

    // Another certificate's pin: the check fails, so a listener that is not this daemon's
    // cannot confirm a boot.
    let mut wrong = pin;
    wrong[0] ^= 1;
    let e = loopback_health(addr, wrong).await.unwrap_err();
    assert!(e.contains("TLS"), "{e}");
    // Nothing listening.
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    assert!(loopback_health(closed, pin)
        .await
        .unwrap_err()
        .contains("connect"));
    // A listener that is not the appliance API (here the pve role's router) does not pass.
    let store = tempfile::tempdir().unwrap();
    let pve = crate::http::router(crate::http::App {
        store: Arc::new(crate::store::Store::new(
            store.path().to_path_buf(),
            "/usr/bin/cp".into(),
            0,
            Box::new(crate::guest::PveHost::new(
                "/nonexistent/lxc".into(),
                "/nonexistent/pct".into(),
            )),
        )),
        auth: Arc::new(crate::auth::Auth::new(crate::auth::hash_token("t"))),
        facts: Arc::new(crate::hostfacts::HostFactsSource::new(Vec::new())),
        moves: None,
    });
    let (pve_addr, pve_pin) = listen(pve, Admit::AnyIfEmpty(Vec::new())).await;
    let e = loopback_health(pve_addr, pve_pin).await.unwrap_err();
    assert!(e.contains("appliance role"), "{e}");

    // The whole gate: the loopback result decides with the rest whether the file appears.
    let file = b.state.parts().state_dir.join("healthy");
    let w = super::health::HealthWriter::new(file.clone());
    w.record(evaluate(
        &FakeProbe::healthy(),
        loopback_health(addr, wrong).await,
    ));
    assert!(!file.exists());
    w.record(evaluate(
        &FakeProbe::healthy(),
        loopback_health(addr, pin).await,
    ));
    assert!(file.exists());
}

#[tokio::test]
async fn a_pve_agent_does_not_serve_the_appliance_api() {
    let store = tempfile::tempdir().unwrap();
    let app = crate::http::router(crate::http::App {
        store: Arc::new(crate::store::Store::new(
            store.path().to_path_buf(),
            "/usr/bin/cp".into(),
            0,
            Box::new(crate::guest::PveHost::new(
                "/nonexistent/lxc".into(),
                "/nonexistent/pct".into(),
            )),
        )),
        auth: Arc::new(crate::auth::Auth::new(crate::auth::hash_token("t"))),
        facts: Arc::new(crate::hostfacts::HostFactsSource::new(Vec::new())),
        moves: None,
    });
    let (s, v) = call_from(&app, Method::GET, "/v1/health", None, "192.0.2.9").await;
    assert_eq!(
        (s, v["role"].clone(), v["ok"].clone()),
        (StatusCode::OK, json!("pve"), json!(true))
    );
    // The old shape still decodes.
    let h: concord_core::agent::Health = serde_json::from_value(v).unwrap();
    assert!(h.ok);
    for (method, path) in [
        (Method::GET, "/v1/appliance"),
        (Method::GET, "/v1/appliance/pools/importable"),
        (Method::POST, "/v1/appliance/update"),
    ] {
        let (s, _) = call_from(&app, method.clone(), path, None, "192.0.2.9").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{path}");
        let (s, v) = call_from(&app, method, path, Some("t"), "192.0.2.10").await;
        assert_eq!(s, StatusCode::NOT_IMPLEMENTED, "{path}");
        assert!(v["error"].as_str().unwrap().contains("pve role"));
    }
}
