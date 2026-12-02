//! An appliance in the estate: the daemon's real router (the agent's fakes behind TLS) read by
//! the controller's own client and poller, and served on `/api/v1/hosts`, `/estate` and the
//! guest list next to a PVE host that is read exactly as before.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use concord_agent::appliance::fake::{FakeServer, FAKE_ACTION_TOKEN, FAKE_INVENTORY_TOKEN};
use concord_config::{Config, Secrets};
use concord_inventory::{InventoryConfig, Poller};
use concord_pve::{FixtureSet, Method, PveApi, PveError};
use concord_server::users::{Role, Users};
use concord_server::{router, AppState, Auth, AuthConfig};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const NODE: &str = "board1";
/// A container on the board: `arch` as the pct file spells it.
const CONF_200: &str = "arch: arm64\nhostname: files\ncores: 2\nmemory: 384\nonboot: 1\n\
    unprivileged: 1\nrootfs: tank:subvol-200-disk-0,size=4G\nmp0: /pool/mnt/video,mp=/mnt/video\n\
    net0: name=eth0,bridge=br0,type=veth\n";

struct Estate {
    router: axum::Router,
    token: String,
    board: FakeServer,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

/// The appliance's client, built from configuration text the way the server builds it.
fn appliance_client(board: &FakeServer, dir: &std::path::Path) -> (Config, Arc<dyn PveApi>) {
    use std::os::unix::fs::PermissionsExt;
    let secrets = dir.join("secrets.toml");
    std::fs::write(
        &secrets,
        format!(
            "sg1100 = \"{FAKE_INVENTORY_TOKEN}\"\n\"sg1100/action\" = \"{FAKE_ACTION_TOKEN}\"\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = Config::parse(&format!(
        "secrets_file = {:?}\n[[hosts]]\nname = \"sg1100\"\nkind = \"appliance\"\napi_url = \"{}\"\nfingerprint = \"{}\"\n",
        secrets.display().to_string(),
        board.url(),
        board.fingerprint
    ))
    .unwrap();
    let secrets = Secrets::load(&config).unwrap();
    let mut clients = config
        .build_clients(&secrets, Duration::from_secs(5))
        .unwrap();
    (config, clients.remove(0).1)
}

/// A board with one running container, 200, beside the PVE host `h1` (the captured 9.2.21
/// estate). `wrap` can stand between the poller and the board's client.
async fn estate(wrap: impl FnOnce(Arc<dyn PveApi>) -> Arc<dyn PveApi>) -> Estate {
    let root = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let board = FakeServer::start(NODE, root.path()).await.unwrap();
    board
        .fakes
        .guests
        .configs
        .lock()
        .unwrap()
        .insert(200, CONF_200.into());
    board
        .fakes
        .guests
        .running
        .lock()
        .unwrap()
        .insert(200, Some(4321));
    let (config, api) = appliance_client(&board, work.path());

    let users = work.path().join("users.toml");
    let token = Users::add_token(&users, "t", Role::ReadOnly).unwrap();
    let auth = Auth::new(AuthConfig::new(users, false)).unwrap();
    let pve: Arc<dyn PveApi> = Arc::new(FixtureSet::committed("9.2.21").unwrap().mock());
    let (poller, inventory) = Poller::new(
        vec![("h1".into(), pve), ("sg1100".into(), wrap(api))],
        InventoryConfig::default(),
    );
    let mut poller = poller.with_kinds(config.hosts.iter().map(|h| (h.name.clone(), h.kind)));
    poller.run_cycle().await;
    Estate {
        router: router(AppState { inventory }, auth),
        token: token.to_string(),
        board,
        _dirs: (root, work),
    }
}

async fn get(e: &Estate, uri: &str) -> (StatusCode, Value) {
    let req = Request::get(uri)
        .header("authorization", format!("Bearer {}", e.token))
        .body(Body::empty())
        .unwrap();
    let resp = e.router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn host<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["name"] == name)
        .unwrap_or_else(|| panic!("no host {name} in {v}"))
}

/// What a kernel of this machine is called in a guest's `arch`.
fn native_arch() -> &'static str {
    concord_agent::appliance::board::pve_arch()
}

#[tokio::test]
async fn the_board_is_a_host_and_its_guests_are_in_the_guest_list() {
    let e = estate(|c| c).await;
    let (s, v) = get(&e, "/api/v1/hosts").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let b = host(&v, "sg1100");
    assert_eq!(b["kind"], "appliance");
    assert_eq!(b["status"], "ok", "{b}");
    assert_eq!(b["node"], NODE);
    assert_eq!(b["guest_count"], 1);
    // The fake board answers as the machine the tests run on; the arm64 board is below.
    assert_eq!(b["arch"], native_arch());
    assert!(b.get("appliance_error").is_none(), "{b}");
    // The version column is the daemon's, not a PVE version.
    assert!(b["pve_version"].is_string());

    let (s, v) = get(&e, "/api/v1/guests?host=sg1100").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let g = &v["guests"][0];
    assert_eq!(
        (g["host"].as_str(), g["vmid"].as_u64()),
        (Some("sg1100"), Some(200))
    );
    assert_eq!(
        (g["kind"].as_str(), g["status"].as_str()),
        (Some("lxc"), Some("running"))
    );
    assert_eq!(g["arch"], "arm64");
    // And the whole estate has both kinds of host.
    let (_, v) = get(&e, "/api/v1/guests").await;
    assert!(v["guests"].as_array().unwrap().len() > 1);
}

#[tokio::test]
async fn the_estate_carries_the_node_card_and_the_pin_is_the_boards_identity() {
    let e = estate(|c| c).await;
    let (_, v) = get(&e, "/api/v1/estate").await;
    let b = host(&v, "sg1100");
    assert_eq!(b["appliance"]["board"]["arch"], native_arch());
    assert_eq!(b["appliance"]["node"], NODE);
    assert_eq!(
        b["appliance"]["identity"]["cert_fingerprint"],
        e.board.fingerprint.as_str()
    );
    // The guest's own detail has what the board's mirror gave: PVE keys only.
    let (_, g) = get(&e, "/api/v1/guests/sg1100/200").await;
    assert_eq!(g["config"]["hostname"], "files");
    assert_eq!(g["config"]["mp0"], "/pool/mnt/video,mp=/mnt/video");
}

#[tokio::test]
async fn a_pve_host_beside_it_is_as_it_was() {
    let e = estate(|c| c).await;
    let (_, v) = get(&e, "/api/v1/hosts").await;
    let h = host(&v, "h1");
    assert_eq!(h["status"], "ok");
    assert_eq!(h["guest_count"], 5);
    for key in ["kind", "appliance_error"] {
        assert!(h.get(key).is_none(), "{key} on a PVE host: {h}");
    }
    let (_, v) = get(&e, "/api/v1/estate").await;
    assert!(host(&v, "h1").get("appliance").is_none());
    // Seen from the captured kernel (an x86 host).
    assert_eq!(host(&v, "h1")["arch"], "amd64");
}

/// Stands in for the Marvell board's kernel and card, which the fake cannot be: the daemon
/// reports the machine it runs on, and CI is x86. Everything else is the real answer.
struct ArmBoard(Arc<dyn PveApi>);

#[async_trait]
impl PveApi for ArmBoard {
    async fn request(&self, m: Method, p: &str, q: &[(&str, String)]) -> Result<Value, PveError> {
        let mut v = self.0.request(m, p, q).await?;
        if p == format!("/nodes/{NODE}/status") {
            v["current-kernel"]["machine"] = json!("aarch64");
        }
        if p == "/appliance" {
            v["board"]["arch"] = json!("arm64");
        }
        Ok(v)
    }
}

#[tokio::test]
async fn an_arm64_board_shows_as_arm64() {
    let e = estate(|c| Arc::new(ArmBoard(c))).await;
    let (_, v) = get(&e, "/api/v1/hosts").await;
    assert_eq!(host(&v, "sg1100")["arch"], "arm64");
    assert_eq!(host(&v, "h1")["arch"], "amd64");
}

#[tokio::test]
async fn the_kernel_names_the_arch_when_the_card_cannot_be_read() {
    // The card route fails; the host is still ok and says why, its arch from the kernel.
    struct NoCard(Arc<dyn PveApi>);
    #[async_trait]
    impl PveApi for NoCard {
        async fn request(
            &self,
            m: Method,
            p: &str,
            q: &[(&str, String)],
        ) -> Result<Value, PveError> {
            if p == "/appliance" {
                return Err(PveError::NotSupported("no card".into()));
            }
            let mut v = self.0.request(m, p, q).await?;
            if p == format!("/nodes/{NODE}/status") {
                v["current-kernel"]["machine"] = json!("aarch64");
            }
            Ok(v)
        }
    }
    let e = estate(|c| Arc::new(NoCard(c))).await;
    let (_, v) = get(&e, "/api/v1/hosts").await;
    let b = host(&v, "sg1100");
    assert_eq!(
        (b["status"].as_str(), b["arch"].as_str()),
        (Some("ok"), Some("arm64"))
    );
    assert!(
        b["appliance_error"].as_str().unwrap().contains("no card"),
        "{b}"
    );
    let (_, v) = get(&e, "/api/v1/estate").await;
    assert!(host(&v, "sg1100").get("appliance").is_none());
}
