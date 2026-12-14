//! `concordctl migrate check` against the real server and its preflight
//! route, over mock hosts.

use std::collections::BTreeMap;
use std::sync::Arc;

use clap::Parser;
use concord_inventory::{InventoryConfig, Poller};
use concord_pve::{FixtureSet, Method, MockPve, PveApi};
use concord_server::migrate::{self, MigHost, MigrateState};
use concord_server::serve::{serve, Limits};
use concord_server::users::{Role, Users};
use concord_server::{router_with, AppState, Auth, AuthConfig};
use concordctl::{run, Cli, CtlError};
use serde_json::{json, Value};

const GIB: u64 = 1 << 30;

struct Server {
    url: String,
    dir: tempfile::TempDir,
    _stop: tokio::sync::watch::Sender<bool>,
}

fn qemu_cfg() -> Value {
    json!({"name": "g", "memory": "3072", "scsi0": "local:101/vm-101-disk-0.qcow2,size=32G",
           "net0": "virtio=02:00:00:00:00:01,bridge=vmbr0"})
}

fn inv(node: &str, guest: bool) -> MockPve {
    let mut m = MockPve::new()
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
            if guest {
                json!([{"vmid": 101, "status": "running"}])
            } else {
                json!([])
            },
        )
        .on(Method::Get, &format!("/nodes/{node}/lxc"), json!([]));
    if guest {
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
            );
    }
    m
}

fn world(version: &str, addr: &str, free: u64, guest: bool) -> Arc<MockPve> {
    let mut p: BTreeMap<String, Value> = FixtureSet::committed(version)
        .expect("fixtures")
        .endpoints
        .into_iter()
        .filter(|(_, s, _)| (200..300).contains(s))
        .map(|(p, _, v)| (p, v))
        .collect();
    p.insert(
        "/nodes/node1/storage".into(),
        json!([{"storage": "local", "type": "dir", "content": "images,rootdir", "active": 1, "enabled": 1, "shared": 0, "avail": free}]),
    );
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
    if guest {
        p.insert("/nodes/node1/qemu/101/config".into(), qemu_cfg());
    }
    let mut m = MockPve::new();
    for (path, v) in p {
        m = m.on(Method::Get, &path, v);
    }
    Arc::new(m)
}

async fn start(target_free: u64) -> Server {
    let dir = tempfile::tempdir().expect("tmp");
    let users = dir.path().join("users.toml");
    let secret = Users::add_token(&users, "ctl", Role::ReadOnly).expect("token");
    concord_config::write_private(&dir.path().join("token"), &format!("{}\n", *secret))
        .expect("write");
    let hosts: Vec<(String, Arc<dyn PveApi>)> = vec![
        ("h1".into(), Arc::new(inv("node1", true))),
        ("h2".into(), Arc::new(inv("node1", false))),
    ];
    let (mut poller, inventory) = Poller::new(hosts, InventoryConfig::default());
    poller.run_cycle().await;
    let s: Arc<dyn PveApi> = world("9.2.28", "192.0.2.1", 500 * GIB, true);
    let t: Arc<dyn PveApi> = world("9.2.21", "192.0.2.2", target_free, false);
    let mig = vec![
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
            migrate: Ok(t),
            agent: None,
            agents: None,
            api_ip: None,
            remote: Err("no migration token in this test".into()),
            enrolled: None,
        },
    ];
    let state = MigrateState {
        store: Arc::new(concord_store::Store::in_memory().expect("store")),
        inventory: inventory.clone(),
        hosts: Arc::new(mig),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
    let (stop, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let app = router_with(AppState { inventory }, auth, migrate::routes(state));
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
async fn a_movable_guest_prints_the_plan_and_exits_clean() {
    let s = start(500 * GIB).await;
    let (r, out) = ctl(
        &s,
        &["migrate", "check", "--guest", "h1/101", "--target", "h2"],
    )
    .await;
    assert!(r.is_ok(), "{r:?}\n{out}");
    assert!(out.starts_with("h1/101 (qemu) -> h2: can move"), "{out}");
    assert!(
        out.contains("mode      online") && out.contains("storage   local:local"),
        "{out}"
    );
    assert!(out.contains("192.0.2.2") && out.contains("PASS"), "{out}");
}

#[tokio::test]
async fn a_guest_that_cannot_move_names_the_failed_check_and_the_fix() {
    // 32 GiB of disk needs 35.2 GiB free; the target has 10.
    let s = start(10 * GIB).await;
    let (r, out) = ctl(
        &s,
        &["migrate", "check", "--guest", "h1/101", "--target", "h2"],
    )
    .await;
    assert!(matches!(r, Err(CtlError::Refused(..))), "{r:?}");
    assert!(
        out.contains("cannot move") && out.contains("FAIL") && out.contains("storage:local"),
        "{out}"
    );
    assert!(out.contains("fix storage:local"), "{out}");
}

#[tokio::test]
async fn json_prints_the_report_and_a_bad_guest_is_an_error() {
    let s = start(500 * GIB).await;
    let (r, out) = ctl(
        &s,
        &[
            "--json", "migrate", "check", "--guest", "h1/101", "--target", "h2",
        ],
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    let v: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["ok"], true);
    assert_eq!(v["plan"]["mode"], "online");
    let (r, _) = ctl(&s, &["migrate", "check", "--guest", "h1", "--target", "h2"]).await;
    assert!(matches!(r, Err(CtlError::Config(_))), "{r:?}");
    let (r, _) = ctl(
        &s,
        &["migrate", "check", "--guest", "h1/999", "--target", "h2"],
    )
    .await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 404, .. })),
        "{r:?}"
    );
}
