//! `concordctl pressure` against the real server: a sampler tick over
//! captured PVE answers fills the store, the API serves it, the command shows
//! it. The token is a read-only one, which is all this needs.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use concord_inventory::{InventoryConfig, Poller};
use concord_pve::{FixtureSet, PveApi};
use concord_server::pressure::{self, Sampler, SamplerHost};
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
async fn pressure_commands_show_what_the_sampler_recorded() {
    let dir = tempfile::tempdir().expect("tmp");
    let users = dir.path().join("users.toml");
    let secret = Users::add_token(&users, "ctl", Role::ReadOnly).expect("token");
    let token = dir.path().join("token");
    concord_config::write_private(&token, &format!("{}\n", *secret)).expect("write");

    let set = FixtureSet::committed("9.2.21").expect("fixture");
    let client: Arc<dyn PveApi> = Arc::new(set.mock());
    let (mut poller, inventory) = Poller::new(
        vec![("h1".into(), client.clone())],
        InventoryConfig::default(),
    );
    poller.run_cycle().await;
    let store = Arc::new(
        concord_store::SampleStore::open(&dir.path().join("samples.db"), u64::MAX).expect("store"),
    );
    let mut sampler = Sampler::new(
        vec![SamplerHost {
            name: "h1".into(),
            pve: client,
            agent: pressure::fixed_agent(Err("no host agent is configured for this host".into())),
        }],
        inventory.clone(),
        store.clone(),
        Duration::from_secs(15),
    );
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    for i in 0..3 {
        sampler.tick(at - 30 + i * 15).await;
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
    let (_stop, rx) = tokio::sync::watch::channel(false);
    let extra = pressure::routes(store, inventory.clone(), 15);
    tokio::spawn(async move {
        let app = router_with(AppState { inventory }, auth, extra);
        let _ = serve(listener, app, None, Limits::default(), rx).await;
    });
    let url = format!("http://{addr}");

    let (r, out) = ctl(&url, &token, &["pressure", "host", "h1", "--window", "5m"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.starts_with("h1: pressure over the last 5m (3 samples)"),
        "{out}"
    );
    // No agent here, so the host's own pressure is absent and says why.
    assert!(out.contains("no host agent is configured"), "{out}");
    assert!(out.contains("commitment:"), "{out}");

    let (r, out) = ctl(&url, &token, &["pressure", "guest", "h1", "9001"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.starts_with("h1/9001: pressure over the last 30m (3 samples)"),
        "{out}"
    );

    let (r, out) = ctl(&url, &token, &["--json", "pressure", "host", "h1"]).await;
    assert!(r.is_ok(), "{r:?}");
    assert!(out.contains("\"window\": \"30m\""), "{out}");

    let (r, _) = ctl(&url, &token, &["pressure", "host", "nope"]).await;
    assert!(r.is_err());
    let (r, _) = ctl(&url, &token, &["pressure", "host", "h1", "--window", "1h"]).await;
    assert!(r.is_err());
}

#[tokio::test]
async fn an_unopenable_history_shows_its_reason() {
    let dir = tempfile::tempdir().expect("tmp");
    let users = dir.path().join("users.toml");
    let secret = Users::add_token(&users, "ctl", Role::ReadOnly).expect("token");
    let token = dir.path().join("token");
    concord_config::write_private(&token, &format!("{}\n", *secret)).expect("write");
    let set = FixtureSet::committed("9.2.21").expect("fixture");
    let client: Arc<dyn PveApi> = Arc::new(set.mock());
    let (mut poller, inventory) =
        Poller::new(vec![("h1".into(), client)], InventoryConfig::default());
    poller.run_cycle().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
    let (_stop, rx) = tokio::sync::watch::channel(false);
    let extra = pressure::unavailable_routes("cannot open samples.db: disk I/O error".into());
    tokio::spawn(async move {
        let app = router_with(AppState { inventory }, auth, extra);
        let _ = serve(listener, app, None, Limits::default(), rx).await;
    });
    let url = format!("http://{addr}");
    let (r, _) = ctl(&url, &token, &["pressure", "host", "h1"]).await;
    assert!(
        matches!(r, Err(CtlError::Server { status: 503, ref message })
            if message.contains("pressure sampling is off: cannot open samples.db")),
        "{r:?}"
    );
}
