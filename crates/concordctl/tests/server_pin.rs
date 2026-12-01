//! `concordctl pin ...` against the real server and its placement API, over
//! a mock PVE with a guest tied to its host and one that is not.

use std::sync::Arc;

use clap::Parser;
use concord_inventory::{InventoryConfig, Poller};
use concord_pve::{Method, MockPve, PveApi};
use concord_server::placement::{self, PlacementState};
use concord_server::serve::{serve, Limits};
use concord_server::users::{Role, Users};
use concord_server::{router_with, AppState, Auth, AuthConfig};
use concordctl::{run, Cli, CtlError};
use serde_json::{json, Value};

struct Server {
    url: String,
    dir: tempfile::TempDir,
    _stop: tokio::sync::watch::Sender<bool>,
}

fn host(node: &str, qemu: Value, configs: &[(u32, Value)]) -> MockPve {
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
        .on(Method::Get, &format!("/nodes/{node}/lxc"), json!([]));
    for (vmid, config) in configs {
        m = m
            .on(
                Method::Get,
                &format!("/nodes/{node}/qemu/{vmid}/config"),
                config.clone(),
            )
            .on(
                Method::Get,
                &format!("/nodes/{node}/qemu/{vmid}/status/current"),
                json!({"status": "running"}),
            );
    }
    m
}

async fn start(role: Role) -> Server {
    let dir = tempfile::tempdir().expect("tmp");
    let users = dir.path().join("users.toml");
    let secret = Users::add_token(&users, "ctl", role).expect("token");
    concord_config::write_private(&dir.path().join("token"), &format!("{}\n", *secret))
        .expect("write");
    let h1 = host(
        "n1",
        json!([{"vmid": 100, "status": "running"}, {"vmid": 101, "status": "running"},
               {"vmid": 102, "status": "running"}]),
        &[
            (100, json!({"hostpci0": "0000:01:00.0"})),
            (101, json!({"cores": 1})),
            (102, json!({"cores": 1, "args": "-device vfio-pci"})),
        ],
    );
    let h2 = host("n2", json!([]), &[]);
    let hosts: Vec<(String, Arc<dyn PveApi>)> =
        vec![("h1".into(), Arc::new(h1)), ("h2".into(), Arc::new(h2))];
    let (mut poller, inventory) = Poller::new(hosts, InventoryConfig::default());
    poller.run_cycle().await;
    let store =
        Arc::new(concord_store::Store::open(&dir.path().join("concord.db")).expect("store"));
    let pins = PlacementState {
        store,
        inventory: inventory.clone(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
    let (stop, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let app = router_with(AppState { inventory }, auth, placement::routes(pins));
        let _ = serve(listener, app, None, Limits::default(), rx).await;
    });
    Server {
        url: format!("http://{addr}"),
        dir,
        _stop: stop,
    }
}

async fn ctl(s: &Server, args: &[&str]) -> (Result<(), CtlError>, String) {
    let token = s.dir.path().join("token");
    let mut argv = vec![
        "concordctl",
        "--server",
        &s.url,
        "--token-file",
        token.to_str().expect("utf8"),
    ];
    argv.extend_from_slice(args);
    let cli = Cli::parse_from(argv);
    let mut out = Vec::new();
    let r = run(&cli, &mut out).await;
    (r, String::from_utf8_lossy(&out).into_owned())
}

#[tokio::test]
async fn show_names_the_profile_the_rules_and_every_hosts_answer() {
    let s = start(Role::Admin).await;
    let (r, out) = ctl(&s, &["pin", "show", "h1", "100"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.contains("hardware-tied") && out.contains("hostpci0"),
        "{out}"
    );
    assert!(out.contains("wait for the host"), "{out}");
    assert!(out.contains("auto") && out.contains("hard"), "{out}");
    assert!(
        out.contains("h2") && out.contains("deny") && out.contains("tied to h1"),
        "{out}"
    );
    let (r, out) = ctl(&s, &["pin", "show", "h1", "101"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.contains("floating") && out.contains("no rules"),
        "{out}"
    );
}

#[tokio::test]
async fn prefer_hard_anti_and_clear_edit_the_operators_rules() {
    let s = start(Role::Admin).await;
    let (r, out) = ctl(
        &s,
        &[
            "pin", "prefer", "h1", "101", "h2", "h1", "--reason", "disks",
        ],
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.contains("h2 > h1") && out.contains("disks") && out.contains("prefer #1"),
        "{out}"
    );

    // Another kind is added; the first stays.
    let (r, out) = ctl(&s, &["pin", "anti", "h1", "101", "dns"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.contains("h2 > h1") && out.contains("group dns"),
        "{out}"
    );

    // A hard pin that accepts a restore elsewhere.
    let (r, out) = ctl(
        &s,
        &["pin", "hard", "h1", "101", "h1", "--recovery-override"],
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.contains("restore elsewhere allowed") && out.contains("restart elsewhere"),
        "{out}"
    );
    assert!(out.contains("deny"), "{out}");

    // The same kind again replaces it.
    let (r, out) = ctl(&s, &["pin", "prefer", "h1", "101", "h1"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(!out.contains("h2 > h1"), "{out}");

    let (r, out) = ctl(&s, &["pin", "clear", "h1", "101", "--kind", "anti"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(!out.contains("group dns") && out.contains("hard"), "{out}");
    let (r, out) = ctl(&s, &["pin", "clear", "h1", "101"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.contains("no rules"), "{out}");

    // The tie of a passthrough guest is not the operator's to clear.
    let (r, out) = ctl(&s, &["pin", "clear", "h1", "100"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.contains("hostpci0") && out.contains("auto"), "{out}");
}

#[tokio::test]
async fn json_prints_the_apis_answer_and_refusals_are_the_servers() {
    let s = start(Role::Admin).await;
    let token = s.dir.path().join("token");
    let cli = Cli::parse_from([
        "concordctl",
        "--server",
        &s.url,
        "--token-file",
        token.to_str().expect("utf8"),
        "--json",
        "pin",
        "show",
        "h1",
        "100",
    ]);
    let mut out = Vec::new();
    run(&cli, &mut out).await.expect("run");
    let v: Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(v["profile"]["kind"], "hardware_tied");

    let (r, _) = ctl(&s, &["pin", "hard", "h1", "101", "nowhere"]).await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 400, ref message }) if message.contains("inventory")),
        "{r:?}"
    );
    let (r, _) = ctl(&s, &["pin", "show", "h1", "999"]).await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 404, .. })),
        "{r:?}"
    );
}

#[tokio::test]
async fn a_read_only_user_can_show_but_not_pin() {
    let s = start(Role::ReadOnly).await;
    let (r, _) = ctl(&s, &["pin", "show", "h1", "101"]).await;
    assert!(r.is_ok(), "{r:?}");
    let (r, _) = ctl(&s, &["pin", "prefer", "h1", "101", "h2"]).await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 403, .. })),
        "{r:?}"
    );
}

#[tokio::test]
async fn an_unknown_guest_says_so_and_what_recovery_will_do() {
    let s = start(Role::Admin).await;
    let (r, out) = ctl(&s, &["pin", "show", "h1", "102"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.contains("unknown") && out.contains("args") && out.contains("backup's config"),
        "{out}"
    );
}

#[tokio::test]
async fn orphans_are_listed_and_discarded() {
    let s = start(Role::Admin).await;
    let (r, out) = ctl(&s, &["pin", "orphans"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.contains("no orphaned rules"), "{out}");
    let (r, _) = ctl(&s, &["pin", "discard", "h1", "101", "5"]).await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 404, .. })),
        "{r:?}"
    );
}
