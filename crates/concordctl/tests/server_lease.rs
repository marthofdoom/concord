//! `concordctl lease list` against the real server and its lease routes.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use concord_inventory::{InventoryConfig, Poller};
use concord_server::leases::{self, Leases};
use concord_server::serve::{serve, Limits};
use concord_server::users::{Role, Users};
use concord_server::{router_with, AppState, Auth, AuthConfig};
use concordctl::{run, Cli, CtlError};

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

#[tokio::test]
async fn lease_list_shows_who_holds_what() {
    let dir = tempfile::tempdir().expect("tmp");
    let users = dir.path().join("users.toml");
    let secret = Users::add_token(&users, "ctl", Role::ReadOnly).expect("token");
    let token = dir.path().join("token");
    concord_config::write_private(&token, &format!("{}\n", *secret)).expect("write");

    let store = Arc::new(concord_store::Store::in_memory().expect("store"));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let l = Leases::new(store.clone(), "aaaaaaaaaaaaaaaa".into());
    let (_poller, inventory) = Poller::new(Vec::new(), InventoryConfig::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
    let (_stop, rx) = tokio::sync::watch::channel(false);
    let extra = leases::routes(l);
    tokio::spawn(async move {
        let app = router_with(AppState { inventory }, auth, extra);
        let _ = serve(listener, app, None, Limits::default(), rx).await;
    });
    let url = format!("http://{addr}");

    let (r, out) = ctl(&url, &token, &["lease", "list"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.contains("no guest is held"), "{out}");

    store
        .lease_acquire("h1", 120, "aaaaaaaaaaaaaaaa/j1", "oci-update", now, 600, 1)
        .expect("lease");
    store
        .lease_acquire("h2", 7, "bbbbbbbbbbbbbbbb/m9", "migration", now, 600, 1)
        .expect("lease");
    let (r, out) = ctl(&url, &token, &["lease", "list"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.contains("oci-update") && out.contains("this Concord/j1"),
        "{out}"
    );
    assert!(
        out.contains("migration") && out.contains("bbbbbbbbbbbbbbbb/m9"),
        "{out}"
    );
    let (r, out) = ctl(&url, &token, &["--json", "lease", "list"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.contains("\"purpose\": \"migration\""), "{out}");
}
