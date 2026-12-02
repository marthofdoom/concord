//! A container PVE refuses to the read-only token (it sets `env`) is read through its
//! host's agent: the inventory asks, placement judges what comes back. The agent here
//! is a real HTTPS endpoint with a pinned certificate, answering with the real agent's
//! own config reader, and the host is *enrolled only*: nothing in the configuration
//! file names an agent.

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use concord_config::{Config, Secrets};
use concord_inventory::{InventoryConfig, InventoryHandle, Poller};
use concord_pve::{Fingerprint, Method, MockPve, PveApi, PveError};
use concord_server::agents::{AgentConfigs, AgentDirectory, Lifetimes};
use concord_server::placement::{self, PlacementState};
use concord_server::users::{Role, Users};
use concord_server::{pressure, router_with, AppState, Auth, AuthConfig};
use concord_store::Store;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

const AGENT_TOKEN: &str = "a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8";
const SECRET: &str = "hunter2-the-app-claim";

/// What the files on the host say, as PVE writes them (Config.pm:1271-1276: the
/// environment is `lxc.environment.runtime` lines).
fn conf(vmid: u32) -> Option<String> {
    let env = format!("lxc.environment.runtime: APP_CLAIM={SECRET}\n");
    Some(match vmid {
        // Nothing ties it to the host.
        301 => format!("arch: amd64\nhostname: free\nmemory: 512\nrootfs: local-zfs:subvol-301-disk-0,size=8G\n{env}"),
        // A host device.
        302 => format!("dev0: /dev/dri/card0,gid=44\nhostname: gpu\nrootfs: local-zfs:subvol-302-disk-0,size=8G\n{env}"),
        // A hook script, whose effect Concord cannot see.
        303 => format!("hookscript: local:snippets/hook.pl\nhostname: hooked\nrootfs: local-zfs:subvol-303-disk-0,size=8G\n{env}"),
        // Secrets in every key that can hold one.
        305 => format!("hostname: leaky\nentrypoint: /init --token={SECRET}\n#{SECRET}\n{env}lxc.environment: A={SECRET}\n"),
        _ => return None,
    })
}

type Answer = Arc<dyn Fn(&str) -> (u16, String) + Send + Sync>;

/// An HTTPS endpoint with its own self-signed certificate.
async fn https(answer: Answer) -> (SocketAddr, Fingerprint) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let der = ck.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key.into())
        .expect("cert");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, answer) = (acceptor.clone(), answer.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                let head = loop {
                    let Ok(n @ 1..) = tls.read(&mut buf).await else {
                        return;
                    };
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got).to_string();
                    if let Some((h, _)) = text.split_once("\r\n\r\n") {
                        break h.to_string();
                    }
                };
                let (status, body) = answer(&head);
                let resp = format!(
                    "HTTP/1.1 {status} x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (addr, Fingerprint::of_der(der.as_ref()))
}

#[derive(Default)]
struct Agent {
    /// Requests for a config, by anyone.
    asked: AtomicUsize,
    /// Answers 500 to every config request.
    broken: AtomicBool,
    /// Answers 404 with no body, as an agent that predates the route does.
    old: AtomicBool,
}

fn agent_answers(state: Arc<Agent>) -> Answer {
    Arc::new(move |head: &str| {
        let line = head.lines().next().unwrap_or("");
        let auth_ok = head.contains(&format!("Bearer {AGENT_TOKEN}"));
        if !auth_ok {
            return (
                401,
                r#"{"error":"a valid bearer token is required"}"#.into(),
            );
        }
        if line.starts_with("GET /v1/host/report ") {
            let f = concord_agent::hostfacts::HostFactsSource::new(Vec::new()).report();
            return (200, serde_json::to_string(&f).expect("json"));
        }
        let Some(vmid) = line
            .strip_prefix("GET /v1/config/")
            .and_then(|r| r.split(' ').next())
            .and_then(|v| v.parse::<u32>().ok())
        else {
            return (404, String::new());
        };
        state.asked.fetch_add(1, Ordering::SeqCst);
        if state.old.load(Ordering::SeqCst) {
            return (404, String::new());
        }
        if state.broken.load(Ordering::SeqCst) {
            return (500, r#"{"error":"boom"}"#.into());
        }
        match conf(vmid) {
            Some(text) => (
                200,
                serde_json::to_string(&concord_agent::config_view::view(&text)).expect("json"),
            ),
            None => (404, r#"{"error":"no such guest on this host"}"#.into()),
        }
    })
}

fn lxc_host(node: &str, guests: &[u32], refused: &[u32]) -> MockPve {
    let list: Vec<Value> = guests
        .iter()
        .map(|v| json!({"vmid": v, "status": "running"}))
        .collect();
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
        .on(Method::Get, &format!("/nodes/{node}/qemu"), json!([]))
        .on(
            Method::Get,
            &format!("/nodes/{node}/lxc"),
            Value::Array(list),
        );
    for v in guests {
        let cfg = format!("/nodes/{node}/lxc/{v}/config");
        m = if refused.contains(v) {
            m.on_err(
                Method::Get,
                &cfg,
                PveError::Http {
                    status: 403,
                    message: format!("Permission check failed (/vms/{v}, VM.Config.Options)"),
                    errors: None,
                },
            )
        } else {
            m.on(Method::Get, &cfg, json!({"hostname": "plain"}))
        };
        m = m.on(
            Method::Get,
            &format!("/nodes/{node}/lxc/{v}/status/current"),
            json!({"status": "running"}),
        );
    }
    m
}

struct Rig {
    router: axum::Router,
    reader: String,
    inventory: InventoryHandle,
    agents: Arc<AgentDirectory>,
    config: Config,
    store: Arc<Store>,
    state: Arc<Agent>,
    fallback: Arc<AgentConfigs>,
    pve: Vec<(String, Arc<dyn PveApi>)>,
    _dir: tempfile::TempDir,
}

/// pve1 (container guests 301 to 305, all but 304... see below, refused by PVE) and
/// pve2 (306, refused, and no agent of any kind). `enrol` puts pve1's agent where
/// `deploy.sh --enroll --server` does; only the store knows it.
async fn rig(enrol: bool, life: Lifetimes) -> Rig {
    let dir = tempfile::tempdir().expect("tmp");
    let secrets_path = dir.path().join("secrets.toml");
    std::fs::write(&secrets_path, "pve1 = \"a\"\npve2 = \"b\"\n").expect("write");
    std::fs::set_permissions(&secrets_path, std::fs::Permissions::from_mode(0o600)).expect("mode");
    let example = include_str!("../../../concord.example.toml").replace(
        "secrets_file = \"concord-secrets.toml\"",
        &format!("secrets_file = {:?}", secrets_path.display().to_string()),
    );
    let config = Config::parse(&example).expect("config");
    let secrets = Secrets::load(&config).expect("secrets");
    let store = Arc::new(Store::in_memory().expect("store"));
    let state = Arc::new(Agent::default());
    let (addr, fp) = https(agent_answers(state.clone())).await;
    if enrol {
        store
            .put_enrolment(&concord_store::Enrolment {
                host: "pve1".into(),
                node: "n1".into(),
                token_id: "user2@pve!token-2".into(),
                update_secret: "u".to_string().into(),
                pool: "pool1".into(),
                scratch_vmid_first: 9180,
                scratch_vmid_last: 9183,
                template_storage: "local".into(),
                backup_storage: "local".into(),
                platform: "linux/amd64".into(),
                agent_url: format!("https://{addr}"),
                agent_fingerprint: fp.to_string(),
                agent_token: AGENT_TOKEN.to_string().into(),
                key_sha256: "00".repeat(32),
                enrolled_at: 1,
                enrolled_by: "admin".into(),
            })
            .expect("put");
    }
    let agents = Arc::new(AgentDirectory::new(&config, &secrets, store.clone()));
    let fallback = Arc::new(AgentConfigs::with_lifetimes(agents.clone(), life));
    // 304 is refused by PVE and unknown to the agent (404); 305 holds secrets.
    let pve: Vec<(String, Arc<dyn PveApi>)> = vec![
        (
            "pve1".into(),
            Arc::new(lxc_host(
                "n1",
                &[301, 302, 303, 304, 305],
                &[301, 302, 303, 304, 305],
            )),
        ),
        ("pve2".into(), Arc::new(lxc_host("n2", &[306], &[306]))),
    ];
    let users = dir.path().join("users.toml");
    let reader = Users::add_token(&users, "reader1", Role::ReadOnly).expect("token");
    let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
    let (poller, inventory) = Poller::new(pve.clone(), InventoryConfig::default());
    drop(poller);
    let router = router_with(
        AppState {
            inventory: inventory.clone(),
        },
        auth,
        placement::routes(PlacementState {
            store: store.clone(),
            inventory: inventory.clone(),
        }),
    );
    Rig {
        router,
        reader: reader.to_string(),
        inventory,
        agents,
        config,
        store,
        state,
        fallback,
        pve,
        _dir: dir,
    }
}

impl Rig {
    /// One poll, with the agent fallback; the router sees the new snapshot.
    async fn poll(&mut self) {
        let (p, h) = Poller::new(self.pve.clone(), InventoryConfig::default());
        let mut p = p.with_config_fallback(self.fallback.clone());
        p.run_cycle().await;
        self.inventory = h.clone();
        // A router per snapshot: the handle is what the routes read.
        let users = self._dir.path().join("users.toml");
        let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
        self.router = router_with(
            AppState {
                inventory: h.clone(),
            },
            auth,
            placement::routes(PlacementState {
                store: self.store.clone(),
                inventory: h,
            }),
        );
    }

    async fn get(&self, uri: &str) -> (StatusCode, Value) {
        let req = Request::builder()
            .uri(uri)
            .header("authorization", format!("Bearer {}", self.reader))
            .body(Body::empty())
            .expect("req");
        let resp = self.router.clone().oneshot(req).await.expect("resp");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

fn verdict<'a>(v: &'a Value, host: &str) -> &'a Value {
    v["verdicts"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["host"] == host))
        .expect("verdict")
}

fn default_life() -> Lifetimes {
    Lifetimes::default()
}

const P301: &str = "/api/v1/guests/pve1/301/placement";
const P302: &str = "/api/v1/guests/pve1/302/placement";
const P303: &str = "/api/v1/guests/pve1/303/placement";
const P304: &str = "/api/v1/guests/pve1/304/placement";
const P306: &str = "/api/v1/guests/pve2/306/placement";

#[tokio::test]
async fn a_refused_config_is_judged_from_what_the_enrolled_agent_reads() {
    let mut r = rig(true, default_life()).await;
    r.poll().await;

    // Nothing ties it: Floating, where PVE alone left it Unknown.
    let (s, v) = r.get(P301).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["profile"]["kind"], "floating", "{v}");
    assert_eq!(v["config_known"], true);
    assert_eq!(v["config_restricted"], true);
    assert_eq!(v["config_source"], "host_agent");
    assert!(v.get("config_note").is_none());
    assert_eq!(v["recovery"]["action"], "restart_elsewhere");
    // It runs on pve1 and may stay; pve2 is open to it.
    assert_eq!(verdict(&v, "pve1")["current"], true);
    assert_eq!(verdict(&v, "pve1")["verdict"], "allow");
    assert_eq!(verdict(&v, "pve2")["verdict"], "allow");
    assert!(verdict(&v, "pve2").get("current").is_none());

    // A host device: tied, and its automatic rule says where it was read.
    let (_, v) = r.get(P302).await;
    assert_eq!(v["profile"]["kind"], "hardware_tied", "{v}");
    assert_eq!(v["profile"]["reasons"][0]["key"], "dev0");
    assert_eq!(v["rules"][0]["evidence"], "dev0");
    let why = v["rules"][0]["reason"].as_str().unwrap();
    assert!(why.contains("config read by the host agent"), "{why}");
    assert_eq!(verdict(&v, "pve2")["verdict"], "deny");
    assert_eq!(verdict(&v, "pve1")["verdict"], "allow");
    assert_eq!(v["recovery"]["action"], "wait_for_host");

    // A hook script is withheld by name and makes the guest Unknown, as it would
    // from PVE's own answer.
    let (_, v) = r.get(P303).await;
    assert_eq!(v["profile"]["kind"], "unknown");
    assert_eq!(v["profile"]["reasons"][0]["key"], "hookscript");
    assert_eq!(v["config_known"], true);
}

#[tokio::test]
async fn the_host_it_runs_on_is_never_refused_for_unknown_ties() {
    let mut r = rig(true, default_life()).await;
    r.poll().await;
    let (_, v) = r.get(P303).await;
    assert_eq!(v["profile"]["kind"], "unknown");
    let here = verdict(&v, "pve1");
    assert_eq!(here["current"], true);
    assert_eq!(here["verdict"], "allow", "{here}");
    // The others keep being refused: moving it is an operator's decision.
    let there = verdict(&v, "pve2");
    assert_eq!(there["verdict"], "deny");
    assert!(there["reason"]
        .as_str()
        .unwrap()
        .contains("only an operator's preflight may move it"));
    // The recovery line is about the lost host, not a refusal.
    assert_eq!(v["recovery"]["action"], "decide_from_backup");
    assert_eq!(v["recovery"]["host"], "pve1");
}

#[tokio::test]
async fn no_secret_reaches_any_answer_whatever_the_agent_was_asked() {
    let mut r = rig(true, default_life()).await;
    r.poll().await;
    for uri in [
        "/api/v1/guests/pve1/305".to_string(),
        "/api/v1/guests/pve1/305/placement".to_string(),
        "/api/v1/estate".to_string(),
        "/api/v1/guests".to_string(),
    ] {
        let (_, v) = r.get(&uri).await;
        let all = v.to_string();
        assert!(
            !all.contains(SECRET) && !all.contains("APP_CLAIM"),
            "{uri}: {all}"
        );
    }
    let (_, v) = r.get("/api/v1/guests/pve1/305").await;
    let omitted = v["config_omitted"].as_array().expect("omitted");
    assert!(omitted.iter().any(|k| k == "env"), "{v}");
    assert!(v["config"].get("env").is_none());
    assert_eq!(v["config"]["hostname"], "leaky");
}

#[tokio::test]
async fn a_host_with_no_agent_stays_unknown_as_before() {
    let mut r = rig(true, default_life()).await;
    r.poll().await;
    // pve2 has no agent in the configuration and no enrolment.
    let (_, v) = r.get(P306).await;
    assert_eq!(v["profile"]["kind"], "unknown");
    assert_eq!(v["config_known"], false);
    assert_eq!(v["config_restricted"], true);
    assert!(v.get("config_source").is_none());
    assert_eq!(v["profile"]["reasons"][0]["key"], "config");
    assert!(v["profile"]["reasons"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("host agent did not supply it"));
    // Said once: the profile's reason is there, so there is no second note.
    assert!(v.get("config_note").is_none(), "{v}");
}

#[tokio::test]
async fn a_guest_the_agent_does_not_know_stays_unknown() {
    let mut r = rig(true, default_life()).await;
    r.poll().await;
    let (_, v) = r.get(P304).await;
    assert_eq!(v["profile"]["kind"], "unknown");
    assert_eq!(v["config_known"], false);
    assert_eq!(v["recovery"]["action"], "decide_from_backup");
}

#[tokio::test]
async fn an_agent_that_is_down_costs_one_failure_not_one_per_cycle() {
    let mut r = rig(
        true,
        Lifetimes {
            fresh: Duration::ZERO,
            failure: Duration::from_secs(3600),
            stale: Duration::from_secs(3600),
        },
    )
    .await;
    r.state.broken.store(true, Ordering::SeqCst);
    r.poll().await;
    let after_first = r.state.asked.load(Ordering::SeqCst);
    assert!(after_first >= 1);
    // Every cycle after that leaves the agent alone for the failure's lifetime.
    for _ in 0..3 {
        r.poll().await;
    }
    assert_eq!(r.state.asked.load(Ordering::SeqCst), after_first);
    let (_, v) = r.get(P301).await;
    assert_eq!(v["profile"]["kind"], "unknown");
    assert_eq!(v["config_restricted"], true);
}

#[tokio::test]
async fn the_last_good_config_stands_in_for_a_failed_read() {
    let mut r = rig(
        true,
        Lifetimes {
            fresh: Duration::ZERO,
            failure: Duration::ZERO,
            stale: Duration::from_secs(3600),
        },
    )
    .await;
    r.poll().await;
    let (_, v) = r.get(P302).await;
    assert_eq!(v["profile"]["kind"], "hardware_tied");
    // The agent then fails: a hiccup does not flap the guest's ties.
    r.state.broken.store(true, Ordering::SeqCst);
    r.poll().await;
    let (_, v) = r.get(P302).await;
    assert_eq!(v["profile"]["kind"], "hardware_tied", "{v}");
    assert_eq!(v["config_source"], "host_agent");
}

#[tokio::test]
async fn a_fresh_read_is_reused_within_its_lifetime() {
    let mut r = rig(true, default_life()).await;
    r.poll().await;
    let first = r.state.asked.load(Ordering::SeqCst);
    r.poll().await;
    assert_eq!(r.state.asked.load(Ordering::SeqCst), first);
}

#[tokio::test]
async fn an_agent_that_predates_the_route_leaves_the_guests_unknown() {
    let mut r = rig(true, default_life()).await;
    r.state.old.store(true, Ordering::SeqCst);
    r.poll().await;
    let (_, v) = r.get(P301).await;
    assert_eq!(v["profile"]["kind"], "unknown");
    assert_eq!(v["config_known"], false);
}

#[tokio::test]
async fn an_unenrolled_host_gets_no_agent_calls() {
    let mut r = rig(false, default_life()).await;
    r.poll().await;
    assert_eq!(r.state.asked.load(Ordering::SeqCst), 0);
    let (_, v) = r.get(P301).await;
    assert_eq!(v["profile"]["kind"], "unknown");
}

/// The sampler and the preflight look agents up the same way: a host that is only
/// enrolled has one.
#[tokio::test]
async fn the_sampler_reaches_a_host_that_is_only_enrolled() {
    let r = rig(true, default_life()).await;
    let hosts = pressure::hosts(&r.config, &r.agents, &r.pve);
    let pve1 = hosts.iter().find(|h| h.name == "pve1").expect("pve1");
    let agent = (pve1.agent)().expect("an enrolled host has an agent");
    let facts = agent.report().await.expect("the agent answers");
    assert!(facts.storage_module_ok);
    // pve2 has none, and says so.
    let pve2 = hosts.iter().find(|h| h.name == "pve2").expect("pve2");
    let Err(why) = (pve2.agent)() else {
        panic!("pve2 has no agent");
    };
    assert!(why.contains("no host agent is configured"), "{why}");
    // An enrolment made later is used from the next lookup.
    r.store.remove_enrolment("pve1").expect("remove");
    assert!((pve1.agent)().is_err());
}

/// The answers the console's tests read for a container read through the agent
/// (`ui-tests/fixtures/placement/agent_*.json`) are the router's own:
/// `CONCORD_WRITE_FIXTURES=1 cargo test -p concord-server --test agent_config
/// ui_fixtures` rewrites them.
#[tokio::test]
async fn ui_fixtures_are_what_the_server_answers() {
    let mut r = rig(true, default_life()).await;
    r.poll().await;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui-tests/fixtures/placement");
    for (name, uri) in [("agent_floating", P301), ("agent_tied", P302)] {
        let (s, mut v) = r.get(uri).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        if let Some(rules) = v["rules"].as_array_mut() {
            for rule in rules {
                rule["created_at"] = json!(0);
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
async fn an_agent_that_says_there_is_no_such_guest_is_not_overruled_by_an_old_config() {
    let mut r = rig(
        true,
        Lifetimes {
            fresh: Duration::ZERO,
            failure: Duration::ZERO,
            stale: Duration::from_secs(3600),
        },
    )
    .await;
    r.poll().await;
    let (_, v) = r.get(P302).await;
    assert_eq!(v["profile"]["kind"], "hardware_tied");
    // The agent now answers 404 for every guest: an answer, where a 500 is a hiccup.
    r.state.old.store(true, Ordering::SeqCst);
    r.poll().await;
    let (_, v) = r.get(P302).await;
    assert_eq!(v["profile"]["kind"], "unknown", "{v}");
    assert_eq!(v["config_known"], false);
}
