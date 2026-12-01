//! `concordctl oci ... --host` against the real server, which runs the
//! update API over a mock PVE and a registry that answers one digest.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use clap::Parser;
use concord_inventory::{InventoryConfig, Poller};
use concord_oci::{ImageConfig, ImageRef, ImageResolver, OciError, Platform, Resolved};
use concord_pve::{FixtureSet, Method, MockPve, PveApi};
use concord_server::oci::{self, Oci, OciHost, Settings, Updater};
use concord_server::serve::{serve, Limits};
use concord_server::users::{Role, Users};
use concord_server::{router_with, AppState, Auth, AuthConfig};
use concordctl::{run, Cli, CtlError};
use serde_json::json;

const D1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const D2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

struct Registry;

#[async_trait]
impl ImageResolver for Registry {
    async fn resolve(&self, image: &ImageRef, platform: &Platform) -> Result<Resolved, OciError> {
        Ok(Resolved {
            reference: image.clone(),
            index_digest: None,
            platform_digest: D1.parse().expect("digest"),
            config_digest: D2.parse().expect("digest"),
            platform: platform.clone(),
            config: ImageConfig::default(),
        })
    }
}

struct Server {
    url: String,
    dir: tempfile::TempDir,
    _stop: tokio::sync::watch::Sender<bool>,
}

async fn start() -> Server {
    let dir = tempfile::tempdir().expect("tmp");
    let users = dir.path().join("users.toml");
    let secret = Users::add_token(&users, "ctl", Role::Admin).expect("token");
    concord_config::write_private(&dir.path().join("token"), &format!("{}\n", *secret))
        .expect("write");
    let set = FixtureSet::committed("9.2.21").expect("fixture");
    let client: Arc<dyn PveApi> = Arc::new(set.mock());
    let (mut poller, inventory) =
        Poller::new(vec![("h1".into(), client)], InventoryConfig::default());
    poller.run_cycle().await;
    let update = MockPve::new()
        // Read before an update starts, for a run another instance is making.
        .on(
            Method::Get,
            "/nodes/node1/lxc",
            json!([{"vmid": 120, "status": "running", "type": "lxc"}]),
        )
        .on(
            Method::Get,
            "/nodes/node1/lxc/120/config",
            json!({"hostname": "app1", "arch": "amd64", "entrypoint": "/init",
                   "rootfs": "local:120/vm-120-disk-0.raw,size=1G",
                   "mp0": "/srv/app1/conf,mp=/config", "digest": "0"}),
        )
        .on(
            Method::Get,
            "/pools",
            serde_json::from_str(include_str!("../src/fixtures/pools_member.json")).expect("pools"),
        );
    let store =
        Arc::new(concord_store::Store::open(&dir.path().join("concord.db")).expect("store"));
    let oci = Oci::new(
        store,
        inventory.clone(),
        Arc::new(Registry),
        vec![OciHost {
            name: "h1".into(),
            updates: Ok(Updater {
                api: Arc::new(update),
                agent: None,
                pool: "concord-update".into(),
                scratch: 9180..=9189,
                template_storage: "local".into(),
                backup_storage: "bk1".into(),
                platform: Platform::linux_amd64(),
                template_prefix: "concord-".into(),
                check_pool: true,
            }),
        }],
        {
            let mut s = Settings::new(dir.path().join("journal"), Duration::from_secs(3600));
            // h1 can be enrolled from its host.
            s.enrol.hosts = concord_config::Config::parse(&format!(
                "[[hosts]]\nname = \"h1\"\napi_url = \"https://127.0.0.1:1\"\nfingerprint = \"{}\"\ntoken_id = \"user1@pve!token-1\"\n",
                ["AB"; 32].join(":")
            ))
            .expect("config")
            .hosts;
            s
        },
    )
    .expect("oci");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
    let (stop, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let app = router_with(AppState { inventory }, auth, oci::routes(oci));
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
async fn oci_commands_go_through_the_server_with_host() {
    let s = start().await;
    let (r, out) = ctl(&s, &["oci", "status"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.contains("GUEST") && !out.contains("h1/120"), "{out}");

    // By tag, adopt needs --yes here as it does locally.
    let adopt = [
        "oci",
        "adopt",
        "--host",
        "h1",
        "--vmid",
        "120",
        "docker.io/library/app1:1",
    ];
    let (r, _) = ctl(&s, &adopt).await;
    assert!(
        matches!(r, Err(CtlError::Config(ref m)) if m.contains("--yes")),
        "{r:?}"
    );
    let (r, out) = ctl(&s, &[&adopt[..], &["--yes"]].concat()).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.contains("recorded") && out.contains(D1), "{out}");

    let (r, out) = ctl(&s, &["oci", "status"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.contains("h1/120") && out.contains("idle"), "{out}");

    // The guest's bind is named by path, as with --target.
    let (r, _) = ctl(
        &s,
        &[
            "oci",
            "update",
            "--host",
            "h1",
            "--vmid",
            "120",
            "--config-bind",
            "/srv/app1/conf/",
            "--detach",
        ],
    )
    .await;
    // The update starts as a job (it then fails against this mock PVE).
    assert!(r.is_ok(), "{r:?}");
    let (r, _) = ctl(
        &s,
        &[
            "oci",
            "update",
            "--host",
            "h1",
            "--vmid",
            "120",
            "--config-bind",
            "/srv/other",
        ],
    )
    .await;
    assert!(
        matches!(r, Err(CtlError::Config(ref m)) if m.contains("not a bind mount")),
        "{r:?}"
    );
    let (r, _) = ctl(
        &s,
        &[
            "oci",
            "update",
            "--host",
            "h1",
            "--vmid",
            "120",
            "--backup-storage",
            "x",
        ],
    )
    .await;
    assert!(matches!(r, Err(CtlError::Config(_))), "{r:?}");

    // Nothing to commit: the server says so.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (r, _) = ctl(&s, &["oci", "commit", "--host", "h1", "--vmid", "120"]).await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 409, .. })),
        "{r:?}"
    );
    let (r, _) = ctl(&s, &["oci", "job", "nope"]).await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 404, .. })),
        "{r:?}"
    );

    // A local record file comes over; the guest already there keeps its own.
    let rec = s.dir.path().join("images.json");
    let image = json!({"reference": "docker.io/library/app1:1", "index_digest": null,
        "platform_digest": D2, "config_digest": D2, "template_volid": "", "recorded_at": 1});
    std::fs::write(
        &rec,
        json!({"version": 1, "guests": {"node1/120": image, "node1/121": image}}).to_string(),
    )
    .expect("write");
    let (r, out) = ctl(
        &s,
        &["oci", "import", "--record", rec.to_str().expect("utf8")],
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.contains("kept") && out.contains("added"), "{out}");
}

#[test]
fn host_mode_and_local_mode_take_different_options() {
    let p = |a: &[&str]| Cli::try_parse_from([&["concordctl", "oci"], a].concat());
    assert!(p(&["update", "--host", "h1", "--vmid", "1"]).is_ok());
    assert!(p(&["update", "--host", "h1", "--vmid", "1", "--record", "r"]).is_err());
    assert!(p(&["update", "--host", "h1", "--vmid", "1", "--target", "t"]).is_err());
    assert!(p(&["update", "--target", "t", "--vmid", "1"]).is_err());
    assert!(p(&[
        "update",
        "--target",
        "t",
        "--vmid",
        "1",
        "--record",
        "r",
        "--journal-dir",
        "j",
        "--detach"
    ])
    .is_err());
    assert!(p(&["status"]).is_ok());
    assert!(p(&["status", "--record", "r"]).is_ok());
    assert!(p(&["import", "--record", "r"]).is_ok());
}

#[tokio::test]
async fn enrol_commands_make_a_code_show_the_hosts_and_remove_an_enrolment() {
    let s = start().await;
    let (r, out) = ctl(&s, &["enrol", "code", "--host", "h1"]).await;
    assert!(r.is_ok(), "{r:?}");
    let code = out
        .lines()
        .find_map(|l| l.strip_prefix("code      "))
        .expect("a code line");
    assert_eq!(code.len(), 23, "{out}");
    assert!(
        out.contains("deploy.sh --enroll --server https://"),
        "{out}"
    );
    let (r, out) = ctl(&s, &["enrol", "status"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.contains("HOST") && out.contains("h1") && out.contains("config"),
        "{out}"
    );
    assert!(
        out.contains("unused code for h1") && !out.contains(code),
        "{out}"
    );
    let (r, out) = ctl(&s, &["--json", "enrol", "status"]).await;
    assert!(r.is_ok() && out.contains("\"codes\""), "{out}");
    let (r, _) = ctl(&s, &["enrol", "code", "--host", "h9"]).await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 404, .. })),
        "{r:?}"
    );
    let (r, _) = ctl(&s, &["enrol", "remove", "--host", "h1"]).await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 404, ref message }) if message.contains("not enrolled")),
        "{r:?}"
    );
}
