//! The controller's client for an appliance, from configuration to wire: a `[[hosts]]` entry of
//! kind `appliance` and its two secrets build a client that talks to the daemon's real router
//! (the agent's fakes behind a TLS listener) with the pinned certificate and the right token for
//! each request. The wire rules (which token, what is refused unsent) are in
//! `concord-pve/src/appliance_tests.rs`; this is the contract seen from the controller.

use std::sync::Arc;
use std::time::Duration;

use concord_agent::appliance::fake::{FakeServer, FAKE_ACTION_TOKEN, FAKE_INVENTORY_TOKEN};
use concord_config::{Config, Secrets};
use concord_core::agent::HostFacts;
use concord_core::appliance::{alerts, ApplianceView};
use concord_pve::{Method, PveApi, PveError};
use serde_json::Value;

const NODE: &str = "board1";

struct Board {
    server: FakeServer,
    _dir: tempfile::TempDir,
}

async fn board() -> Board {
    let dir = tempfile::tempdir().unwrap();
    let server = FakeServer::start(NODE, dir.path()).await.unwrap();
    Board { server, _dir: dir }
}

/// The configuration an operator writes for the board, and the secrets file beside it.
fn config_for(b: &Board, fingerprint: &str, secrets: &str) -> (Config, Secrets, tempfile::TempDir) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secrets.toml");
    std::fs::write(&path, secrets).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let text = format!(
        "secrets_file = {path:?}\n[[hosts]]\nname = \"sg1100\"\nkind = \"appliance\"\napi_url = \"{}\"\nfingerprint = \"{fingerprint}\"\n",
        b.server.url()
    );
    let config = Config::parse(&text).unwrap();
    let secrets = Secrets::load(&config).unwrap();
    (config, secrets, dir)
}

fn client(b: &Board, secrets: &str) -> (Arc<dyn PveApi>, tempfile::TempDir) {
    let (config, secrets, dir) = config_for(b, &b.server.fingerprint, secrets);
    let mut clients = config
        .build_clients(&secrets, Duration::from_secs(5))
        .unwrap();
    (clients.remove(0).1, dir)
}

fn both() -> String {
    format!("sg1100 = \"{FAKE_INVENTORY_TOKEN}\"\n\"sg1100/action\" = \"{FAKE_ACTION_TOKEN}\"\n")
}

#[tokio::test]
async fn the_configured_client_reads_the_board_through_the_pve_shaped_mirror() {
    let b = board().await;
    let (api, _d) = client(&b, &both());
    let v = api.version().await.unwrap();
    assert_eq!(v.release, "appliance");
    let nodes = api.nodes().await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].node, NODE);
    let st = api.node_status(NODE).await.unwrap();
    assert!(
        st.pveversion.starts_with("concord-appliance/"),
        "{}",
        st.pveversion
    );
    // The fake board answers as the machine the test runs on (uname), not as a Marvell board.
    assert_eq!(
        st.current_kernel.as_ref().map(|k| k.machine.as_str()),
        Some(std::env::consts::ARCH)
    );
    // Both lists exist, as the poller needs; the board has no guests yet.
    for kind in ["lxc", "qemu"] {
        let list = api
            .request(Method::Get, &format!("/nodes/{NODE}/{kind}"), &[])
            .await
            .unwrap();
        assert_eq!(list, Value::Array(Vec::new()));
    }
}

#[tokio::test]
async fn the_node_card_and_the_host_report_decode_with_the_shared_types() {
    let b = board().await;
    let (api, _d) = client(&b, &both());
    let card: ApplianceView =
        serde_json::from_value(api.request(Method::Get, "/appliance", &[]).await.unwrap()).unwrap();
    assert_eq!((card.api, card.node.as_str()), (1, NODE));
    assert_eq!(card.board.arch, concord_agent::appliance::board::pve_arch());
    // The card names the certificate the controller pinned: the pin and the identity agree.
    assert_eq!(card.identity.cert_fingerprint, b.server.fingerprint);
    assert!(alerts(&card).is_empty(), "{:?}", alerts(&card));
    // An appliance serves its host report inside `data`, unlike the PVE agent (design 29.6):
    // through the client it arrives unwrapped, in the agent's own HostFacts shape.
    let report: HostFacts =
        serde_json::from_value(api.request(Method::Get, "/host/report", &[]).await.unwrap())
            .unwrap();
    assert!(report.uptime_secs.is_some());
}

#[tokio::test]
async fn a_write_is_the_action_tokens_and_the_daemon_has_no_write_route_yet() {
    let b = board().await;
    let (api, _d) = client(&b, &both());
    let e = api
        .request(
            Method::Post,
            &format!("/nodes/{NODE}/lxc/200/status/start"),
            &[],
        )
        .await
        .unwrap_err();
    // The action token was accepted (a 403 would be the inventory token on a write) and the
    // daemon says it cannot: the client maps that to NotSupported with its reason.
    match &e {
        PveError::NotSupported(why) => assert!(!why.is_empty()),
        other => panic!("expected NotSupported, got {other:?}"),
    }
    assert!(matches!(
        concord_core::Error::from(e),
        concord_core::Error::NotSupported { .. }
    ));
}

#[tokio::test]
async fn with_no_action_token_a_write_is_refused_before_it_is_sent() {
    let b = board().await;
    let (api, _d) = client(&b, &format!("sg1100 = \"{FAKE_INVENTORY_TOKEN}\"\n"));
    api.nodes().await.unwrap();
    let e = api
        .request(
            Method::Post,
            &format!("/nodes/{NODE}/lxc/200/status/start"),
            &[],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(e, PveError::InvalidRequest(ref w) if w.contains("action token")),
        "{e:?}"
    );
}

#[tokio::test]
async fn the_two_tokens_swapped_do_not_widen_anything() {
    let b = board().await;
    // The action token in the inventory slot reads fine; the inventory token in the action
    // slot is refused by the daemon on a write (403), not accepted.
    let swapped = format!(
        "sg1100 = \"{FAKE_ACTION_TOKEN}\"\n\"sg1100/action\" = \"{FAKE_INVENTORY_TOKEN}\"\n"
    );
    let (api, _d) = client(&b, &swapped);
    api.nodes().await.unwrap();
    let e = api
        .request(
            Method::Post,
            &format!("/nodes/{NODE}/lxc/200/status/start"),
            &[],
        )
        .await
        .unwrap_err();
    assert!(matches!(e, PveError::Http { status: 403, .. }), "{e:?}");
}

#[tokio::test]
async fn a_wrong_token_is_refused_by_the_board() {
    let b = board().await;
    let (api, _d) = client(&b, "sg1100 = \"not-the-inventory-token\"\n");
    let e = api.nodes().await.unwrap_err();
    assert!(matches!(e, PveError::Http { status: 401, .. }), "{e:?}");
    assert!(!e.to_string().contains("not-the-inventory-token"));
}

#[tokio::test]
async fn another_certificate_is_refused_and_no_token_is_sent_to_it() {
    let b = board().await;
    let other = board().await;
    // The pin of another board's certificate: the handshake fails before any request.
    let (config, secrets, _d) = config_for(&b, &other.server.fingerprint, &both());
    let clients = config
        .build_clients(&secrets, Duration::from_secs(5))
        .unwrap();
    for (m, p) in [
        (Method::Get, "/nodes".to_string()),
        (Method::Post, format!("/nodes/{NODE}/lxc/200/status/start")),
    ] {
        match clients[0].1.request(m, &p, &[]).await {
            Err(PveError::FingerprintMismatch { .. }) => {}
            other => panic!("{m:?} {p}: expected a mismatch, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_path_the_contract_does_not_have_never_reaches_the_board() {
    let b = board().await;
    let (api, _d) = client(&b, &both());
    let e = api
        .request(Method::Get, "/access/permissions", &[])
        .await
        .unwrap_err();
    assert!(matches!(e, PveError::NotSupported(_)), "{e:?}");
    // The daemon's own 501 for a PVE path it lacks is the same error, read the same way.
    let e = api
        .request(
            Method::Get,
            &format!("/nodes/{NODE}/lxc/200/status/current"),
            &[],
        )
        .await
        .unwrap_err();
    assert!(matches!(e, PveError::Http { status: 404, .. }), "{e:?}");
}
