//! `concordctl appliance` against the real server and its appliance routes, and `probe` against
//! the daemon's own router (the agent's fakes behind TLS).

use std::sync::Arc;

use clap::Parser;
use concord_agent::appliance::fake::{FakeServer, FAKE_INVENTORY_TOKEN};
use concord_inventory::{InventoryConfig, Poller};
use concord_pve::{Method, MockPve, PveApi};
use concord_server::appliance::{self, ApplianceState};
use concord_server::serve::{serve, Limits};
use concord_server::users::{Role, Users};
use concord_server::{router_with, AppState, Auth, AuthConfig};
use concordctl::{run, Cli, CtlError};
use serde_json::json;

async fn ctl(url: &str, token: &std::path::Path, args: &[&str]) -> (Result<(), CtlError>, String) {
    let mut argv = vec![
        "concordctl",
        "--server",
        url,
        "--token-file",
        token.to_str().expect("utf8"),
    ];
    argv.extend_from_slice(args);
    let cli = Cli::parse_from(argv);
    let mut out = Vec::new();
    let r = run(&cli, &mut out).await;
    (r, String::from_utf8_lossy(&out).into_owned())
}

/// A board whose card says the last update to slot A was rolled back, with a pool that lost a disk.
fn board() -> MockPve {
    let card = json!({
        "api": 1, "version": "1.0.0", "node": "board", "role": "appliance",
        "identity": {"cert_fingerprint": "AA:BB", "base_mac": "02:00:00:00:00:01"},
        "board": {"profile": "p", "model": "Netgate 1100", "soc": "Marvell Armada 3720", "arch": "arm64",
                  "cpus": 2, "ram_bytes": 1073741824u64,
                  "usb_ports": [{"label": "USB3", "bus": "usb3", "max_mbps": 5000}],
                  "storage": [{"name": "sda", "role": "data", "transport": "usb", "bytes": 1, "pool": "tank",
                               "usb": {"vendor_id": "152d", "product_id": "0578", "speed_mbps": 480}}]},
        "bootctl_status": {"keys": {"booted_slot": "B", "active": "B", "state": "valid", "last_trial_failed": "A",
                                    "trial": "-", "trial_tries_left": "0", "booted_trial": "0"}},
        "health": {"healthy": true},
        "pools": [{"name": "tank", "guid": "1111", "state": "DEGRADED", "size": 6, "alloc": 2, "free": 4,
                   "vdevs": [{"name": "mirror-0", "state": "DEGRADED", "children": [
                       {"by_id": "usb-A", "state": "ONLINE"}, {"by_id": "usb-B", "state": "UNAVAIL"}]}]}],
    });
    MockPve::new()
        .on(
            Method::Get,
            "/nodes",
            json!([{"node": "board", "status": "online"}]),
        )
        .on(
            Method::Get,
            "/version",
            json!({"version": "1.0.0", "release": "appliance", "repoid": "x"}),
        )
        .on(Method::Get, "/nodes/board/qemu", json!([]))
        .on(Method::Get, "/nodes/board/lxc", json!([]))
        .on(Method::Get, "/cluster/replication", json!([]))
        .on(Method::Get, "/appliance", card)
        .on(Method::Post, "/appliance/ack", json!(null))
}

#[tokio::test]
async fn status_pools_and_ack_through_the_server() {
    let dir = tempfile::tempdir().expect("tmp");
    let users = dir.path().join("users.toml");
    let admin = Users::add_token(&users, "admin1", Role::Admin).expect("token");
    let reader = Users::add_token(&users, "reader1", Role::ReadOnly).expect("token");
    let tok = |name: &str, secret: &str| {
        let p = dir.path().join(name);
        concord_config::write_private(&p, &format!("{secret}\n")).expect("write");
        p
    };
    let (admin, reader) = (tok("admin", &admin), tok("reader", &reader));
    let mock = Arc::new(board());
    let client: Arc<dyn PveApi> = mock.clone();
    let clients = vec![("sg1100".to_string(), client)];
    let (poller, inventory) = Poller::new(clients.clone(), InventoryConfig::default());
    let mut poller = poller.with_kinds([("sg1100".to_string(), concord_core::HostKind::Appliance)]);
    poller.run_cycle().await;
    let state = ApplianceState {
        inventory: inventory.clone(),
        clients: Arc::new(clients.into_iter().collect()),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
    let (_stop, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let app = router_with(AppState { inventory }, auth, appliance::routes(state));
        let _ = serve(listener, app, None, Limits::default(), rx).await;
    });
    let url = format!("http://{addr}");

    let (r, out) = ctl(&url, &admin, &["appliance", "status", "--host", "sg1100"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.starts_with("sg1100: ok, appliance, arm64"), "{out}");
    assert!(
        out.contains("alert    trial_failed:A  update to slot A rolled back  (acknowledge: concordctl appliance ack --host sg1100 trial_failed:A)"),
        "{out}"
    );
    assert!(out.contains("pool_unhealthy:1111"), "{out}");
    assert!(out.contains("pool_slow_link:1111"), "{out}");
    assert!(
        out.contains("Board: Netgate 1100, Marvell Armada 3720, arm64, 2 CPUs, 1.00 GiB RAM"),
        "{out}"
    );

    let (r, out) = ctl(&url, &admin, &["appliance", "pools", "--host", "sg1100"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.contains("tank  1111  DEGRADED")
            && out.contains("480 Mbit/s")
            && out.contains("usb-B UNAVAIL"),
        "{out}"
    );

    let (r, out) = ctl(
        &url,
        &admin,
        &["--json", "appliance", "status", "--host", "sg1100"],
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.contains("\"id\": \"trial_failed:A\""), "{out}");

    // The host table says what each host is.
    let (r, out) = ctl(&url, &admin, &["hosts"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.lines()
            .next()
            .is_some_and(|l| l.contains("KIND") && l.contains("ARCH")),
        "{out}"
    );
    assert!(out.contains("appliance") && out.contains("arm64"), "{out}");

    // Ack: the alert's id, and the board is asked once. A read-only user is refused, an alert that
    // is not there is not acknowledged, and neither reaches the board.
    let (r, _) = ctl(
        &url,
        &reader,
        &["appliance", "ack", "--host", "sg1100", "trial_failed:A"],
    )
    .await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 403, .. })),
        "{r:?}"
    );
    let (r, _) = ctl(
        &url,
        &admin,
        &["appliance", "ack", "--host", "sg1100", "trial_failed:B"],
    )
    .await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 404, .. })),
        "{r:?}"
    );
    let (r, _) = ctl(
        &url,
        &admin,
        &[
            "appliance",
            "ack",
            "--host",
            "sg1100",
            "pool_unhealthy:1111",
        ],
    )
    .await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 409, .. })),
        "{r:?}"
    );
    let asked = |m: &MockPve| {
        m.calls()
            .iter()
            .filter(|c| c.path == "/appliance/ack")
            .count()
    };
    assert_eq!(asked(&mock), 0);
    let (r, out) = ctl(
        &url,
        &admin,
        &["appliance", "ack", "--host", "sg1100", "trial_failed:A"],
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(
        out.trim(),
        "Acknowledged. The board clears every acknowledgeable alert together; the card shows it at the next poll."
    );
    assert_eq!(asked(&mock), 1);
}

#[tokio::test]
async fn probe_reads_a_board_directly_pinned_and_with_its_inventory_token() {
    let root = tempfile::tempdir().expect("tmp");
    let board = FakeServer::start("board1", root.path())
        .await
        .expect("board");
    let dir = tempfile::tempdir().expect("tmp");
    let token = dir.path().join("inventory");
    concord_config::write_private(&token, &format!("{FAKE_INVENTORY_TOKEN}\n")).expect("write");
    let probe = |url: &str, pin: &str, token: &std::path::Path| {
        let argv = [
            "concordctl",
            "appliance",
            "probe",
            "--appliance-url",
            url,
            "--appliance-fingerprint",
            pin,
            "--appliance-token-file",
            token.to_str().expect("utf8"),
            "--appliance-timeout-secs",
            "5",
        ]
        .map(str::to_string);
        async move {
            let cli = Cli::parse_from(argv);
            let mut out = Vec::new();
            let r = run(&cli, &mut out).await;
            (r, String::from_utf8_lossy(&out).into_owned())
        }
    };
    let (r, out) = probe(&board.url(), &board.fingerprint, &token).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.starts_with("board1: ok, appliance,"), "{out}");
    assert!(out.contains("Board: Example Board 1, Example SoC"), "{out}");
    assert!(out.contains("Alerts:") && out.contains("Pools:"), "{out}");
    // The wrong pin: the call fails before any token is sent.
    let other = "00:".repeat(31) + "00";
    let (r, _) = probe(&board.url(), &other, &token).await;
    assert!(r.is_err(), "a wrong pin must fail");
    // The wrong token is the board's refusal, not a card.
    let bad = dir.path().join("bad");
    concord_config::write_private(&bad, "not-the-token\n").expect("write");
    let (r, out) = probe(&board.url(), &board.fingerprint, &bad).await;
    assert!(r.is_err() && out.is_empty(), "{r:?} {out}");
}
