//! Enrolling a host from the host itself: codes, the claim the host sends,
//! the checks the server makes against a fake PVE API and a fake host agent
//! (both over real TLS, pinned), the hot switch of the host's updates, and
//! removal by the host's key or by an admin.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use concord_config::Config;
use concord_core::agent::{CpuFacts, HostFacts, Pressure};
use concord_inventory::{InventoryConfig, Poller};
use concord_oci::{ImageConfig, ImageRef, ImageResolver, OciError, Platform, Resolved};
use concord_pve::{Fingerprint, FixtureSet, PveApi};
use concord_server::oci::{self, EnrolSetup, Oci, OciHost, Settings};
use concord_server::users::{Role, Users};
use concord_server::{router_full, AppState, Auth, AuthConfig};
use concord_store::Store;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

// Shaped as PVE makes them; in pieces, so no scanner takes it for a real one.
const UPDATE_SECRET: &str = concat!("0d1e2f30", "-4a5b-6c7d-8e9f-", "a0b1c2d3e4f5");
/// Secrets the fake PVE accepts for a token with more privileges than an
/// update needs, and for one with none of them.
const WIDE_SECRET: &str = concat!("1d1e2f30", "-4a5b-6c7d-8e9f-", "a0b1c2d3e4f5");
const BARE_SECRET: &str = concat!("2d1e2f30", "-4a5b-6c7d-8e9f-", "a0b1c2d3e4f5");
/// A token whose pool also holds a storage (PVE then reports the pool role
/// on that storage), and one with the pool role on a guest outside its pool.
const POOL_STORE_SECRET: &str = concat!("3d1e2f30", "-4a5b-6c7d-8e9f-", "a0b1c2d3e4f5");
const STRAY_SECRET: &str = concat!("4d1e2f30", "-4a5b-6c7d-8e9f-", "a0b1c2d3e4f5");
const AGENT_TOKEN: &str = "a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8";
/// Agent tokens the fake agent accepts after a pause: a short one, and one
/// longer than any claim waits.
const SLOW_AGENT_TOKEN: &str = "b9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8";
const HUNG_AGENT_TOKEN: &str = "c9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8";
// In pieces, so that no scanner takes it for a real estate's token.
const UPDATE_TOKEN_ID: &str = concat!("concord-update", "@", "pve", "!update");
const MIGRATE_TOKEN_ID: &str = concat!("concord-migrate", "@", "pve", "!migrate");
const MIGRATE_SECRET: &str = concat!("5d1e2f30", "-4a5b-6c7d-8e9f-", "a0b1c2d3e4f5");
/// Migration tokens the fake PVE reports with a grant too many (`Sys.Audit`
/// on a node, which is what the grant on `/` gives when it propagates) and
/// with one too few (no `Sys.Incoming`).
const MIG_WIDE_SECRET: &str = concat!("6d1e2f30", "-4a5b-6c7d-8e9f-", "a0b1c2d3e4f5");
const MIG_SHORT_SECRET: &str = concat!("7d1e2f30", "-4a5b-6c7d-8e9f-", "a0b1c2d3e4f5");
/// `GET /access/permissions` as a nested PVE 9.2.28 answered the migration
/// token of a host `deploy.sh --enroll` had just enrolled, with
/// `--migrate-storage concord-scratch` (captured 2026-12-14; the node also
/// had per-guest ACLs of another user, which is why `/vms/N` paths show).
const MIGRATE_GRANTED: &str = include_str!("fixtures/enrolled-migrate-permissions.json");
const KEY: &str = "5f4e3d2c1b0a99887766554433221100ffeeddccbbaa00112233445566778899";
const D1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

struct Registry;

#[async_trait::async_trait]
impl ImageResolver for Registry {
    async fn resolve(&self, image: &ImageRef, platform: &Platform) -> Result<Resolved, OciError> {
        Ok(Resolved {
            reference: image.clone(),
            index_digest: None,
            platform_digest: D1.parse().expect("digest"),
            config_digest: D1.parse().expect("digest"),
            platform: platform.clone(),
            config: ImageConfig::default(),
        })
    }
}

/// An HTTPS endpoint with its own self-signed certificate, answering each
/// request with what `answer` makes of its head.
async fn fake(answer: fn(&str) -> (u16, String)) -> (SocketAddr, Fingerprint) {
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
            let acceptor = acceptor.clone();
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
                if head.contains(SLOW_AGENT_TOKEN) {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                }
                if head.contains(HUNG_AGENT_TOKEN) {
                    tokio::time::sleep(Duration::from_secs(120)).await;
                }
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

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|l| l.split_once(": "))
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

/// What `deploy.sh` grants the update user, as `GET /access/permissions`
/// reports it to the token (shaped as the captured `/access/permissions`).
const GRANTED: &str = r#"{
    "/": {},
    "/pool/pool1": {"Pool.Audit":1,"VM.Allocate":1,"VM.Audit":1,"VM.Backup":1,"VM.Config.Disk":1,
        "VM.Config.Network":1,"VM.Config.Options":1,"VM.PowerMgmt":1},
    "/vms/120": {"Pool.Audit":1,"VM.Allocate":1,"VM.Audit":1,"VM.Backup":1,"VM.Config.Disk":1,
        "VM.Config.Network":1,"VM.Config.Options":1,"VM.PowerMgmt":1},
    "/storage/local": {"Datastore.AllocateSpace":1,"Datastore.Audit":1,"Datastore.AllocateTemplate":1},
    "/nodes/node1": {"Sys.AccessNetwork":1}
}"#;

fn pve(head: &str) -> (u16, String) {
    // The scheme is spelled in two parts so no scanner takes it for a credential.
    let auth = |secret: &str| format!("{}={UPDATE_TOKEN_ID}={secret}", concat!("PVEAPI", "Token"));
    let got = header(head, "authorization").unwrap_or("");
    let mig = |secret: &str| format!("{}={MIGRATE_TOKEN_ID}={secret}", concat!("PVEAPI", "Token"));
    if head.starts_with("GET /api2/json/access/permissions ") {
        let root = r#""/": {"#;
        assert!(MIGRATE_GRANTED.contains(root));
        if got == mig(MIGRATE_SECRET) {
            return (200, MIGRATE_GRANTED.into());
        } else if got == mig(MIG_WIDE_SECRET) {
            let wide = format!(r#""/nodes/node1": {{"Sys.Audit": 1}}, {root}"#);
            return (200, MIGRATE_GRANTED.replace(root, &wide));
        } else if got == mig(MIG_SHORT_SECRET) {
            let mut v: Value = serde_json::from_str(MIGRATE_GRANTED).expect("fixture");
            let had = v["data"]["/"]
                .as_object_mut()
                .expect("root")
                .remove("Sys.Incoming");
            assert!(had.is_some());
            return (200, v.to_string());
        }
    }
    let pool_role = r#"{"Pool.Audit":1,"VM.Allocate":1,"VM.Audit":1,"VM.Backup":1,"VM.Config.Disk":1,
        "VM.Config.Network":1,"VM.Config.Options":1,"VM.PowerMgmt":1}"#;
    let with = |paths: &[&str]| {
        let more: String = paths
            .iter()
            .map(|p| format!(r#", "{p}": {pool_role}"#))
            .collect();
        GRANTED.replace(r#""/": {}"#, &format!(r#""/": {{}}{more}"#))
    };
    let (perms, store_member) = if got == auth(UPDATE_SECRET) {
        (GRANTED.to_string(), false)
    } else if got == auth(WIDE_SECRET) {
        (
            GRANTED.replace(r#""/": {}"#, r#""/": {"Sys.Modify":1}"#),
            false,
        )
    } else if got == auth(BARE_SECRET) {
        (r#"{"/": {}}"#.into(), false)
    } else if got == auth(POOL_STORE_SECRET) {
        // A storage in the pool, and one the pool still names that PVE no
        // longer has: the pool role reaches both, GET /pools lists only tank.
        (with(&["/storage/tank", "/storage/gone"]), true)
    } else if got == auth(STRAY_SECRET) {
        (with(&["/vms/130"]), false)
    } else {
        return (401, "{}".into());
    };
    if head.starts_with("GET /api2/json/access/permissions ") {
        return (200, format!(r#"{{"data":{perms}}}"#));
    }
    // GET /pools?poolid=pool1 as API2/Pool.pm of pve-manager 9.2.28 answers
    // it: 403 without Pool.Audit on the pool (line 97; 9.2.21 checks it with
    // noerr and answers anyway), and a storage PVE no longer has left out
    // (lines 120-122).
    if head.starts_with("GET /api2/json/pools?poolid=pool1 ") {
        if got == auth(BARE_SECRET) {
            return (403, r#"{"data":null}"#.into());
        }
        let store = if store_member {
            r#",{"id":"storage/node1/tank","storage":"tank","node":"node1","type":"storage","plugintype":"dir","status":"available","shared":0,"content":"rootdir"}"#
        } else {
            ""
        };
        return (
            200,
            format!(
                r#"{{"data":[{{"poolid":"pool1","members":[{{"id":"lxc/120","vmid":120,"node":"node1","type":"lxc","status":"running"}}{store}]}}]}}"#
            ),
        );
    }
    (401, "{}".into())
}

fn agent(head: &str) -> (u16, String) {
    let ok = [AGENT_TOKEN, SLOW_AGENT_TOKEN, HUNG_AGENT_TOKEN]
        .iter()
        .any(|t| header(head, "authorization") == Some(&format!("Bearer {t}")));
    if !head.starts_with("GET /v1/host/report ") || !ok {
        return (
            401,
            r#"{"error":"a valid bearer token is required"}"#.into(),
        );
    }
    let facts = HostFacts {
        pressure: Pressure {
            cpu: None,
            memory: None,
            io: None,
        },
        mem_total_bytes: None,
        mem_available_bytes: None,
        ksm_pages_shared: None,
        ksm_saved_bytes: None,
        zfs_arc: None,
        cpu: CpuFacts {
            model: None,
            flags: Vec::new(),
            threads: 1,
        },
        io_cost_supported: false,
        block_devices: Vec::new(),
        nics: Vec::new(),
        uptime_secs: None,
        boot_id: None,
        storage_module_ok: true,
        missing_modules: Vec::new(),
    };
    (200, serde_json::to_string(&facts).expect("json"))
}

struct App {
    router: axum::Router,
    oci: Arc<Oci>,
    admin: String,
    reader: String,
    agent_url: String,
    agent_fp: Fingerprint,
    pve_fp: Fingerprint,
}

struct Env {
    dir: tempfile::TempDir,
    admin: String,
    reader: String,
    pve: (SocketAddr, Fingerprint),
    agent: (SocketAddr, Fingerprint),
}

impl Env {
    async fn new() -> Env {
        let dir = tempfile::tempdir().expect("tmp");
        let users = dir.path().join("users.toml");
        let admin = Users::add_token(&users, "admin1", Role::Admin)
            .expect("token")
            .to_string();
        let reader = Users::add_token(&users, "reader1", Role::ReadOnly)
            .expect("token")
            .to_string();
        Env {
            dir,
            admin,
            reader,
            pve: fake(pve).await,
            agent: fake(agent).await,
        }
    }

    fn journal_dir(&self) -> std::path::PathBuf {
        self.dir.path().join("journal")
    }

    /// The server as it starts over this env's store: h1 can be enrolled,
    /// h2 has `[hosts.updates]` in its file, h3 has never answered the
    /// inventory and h4 is an appliance.
    async fn start(&self) -> App {
        let config = Config::parse(&format!(
            r#"
            [[hosts]]
            name = "h1"
            api_url = "https://{}"
            fingerprint = "{}"
            token_id = "user1@pve!token-1"

            [[hosts]]
            name = "h2"
            api_url = "https://127.0.0.1:1"
            fingerprint = "{}"
            token_id = "user1@pve!token-1"
            [hosts.updates]
            token_id = "user2@pve!token-2"
            pool = "pool1"
            scratch_vmid_first = 9180
            scratch_vmid_last = 9189
            template_storage = "local"
            backup_storage = "local"
            platform = "linux/amd64"

            [[hosts]]
            name = "h3"
            api_url = "https://{}"
            fingerprint = "{}"
            token_id = "user1@pve!token-1"

            [[hosts]]
            name = "h4"
            kind = "appliance"
            api_url = "https://127.0.0.1:2"
            fingerprint = "{}"
            "#,
            self.pve.0, self.pve.1, self.pve.1, self.pve.0, self.pve.1, self.pve.1
        ))
        .expect("config");
        let users = self.dir.path().join("users.toml");
        let auth = Auth::new(AuthConfig::new(users, false)).expect("auth");
        let set = FixtureSet::committed("9.2.28").expect("fixture");
        let client: Arc<dyn PveApi> = Arc::new(set.mock());
        let (mut poller, inventory) =
            Poller::new(vec![("h1".into(), client)], InventoryConfig::default());
        poller.run_cycle().await;
        let store = Arc::new(Store::open(&self.dir.path().join("concord.db")).expect("store"));
        let hosts = vec![
            OciHost {
                name: "h1".into(),
                updates: Err("no [hosts.updates] in the configuration for this host".into()),
            },
            OciHost {
                name: "h2".into(),
                updates: Err("no update token secret".into()),
            },
            OciHost {
                name: "h3".into(),
                updates: Err("no [hosts.updates] in the configuration for this host".into()),
            },
            OciHost {
                name: "h4".into(),
                updates: Err("appliance: OCI updates are not supported in v1".into()),
            },
        ];
        let mut settings = Settings::new(self.journal_dir(), Duration::from_secs(3600));
        settings.enrol = EnrolSetup {
            hosts: config.hosts.clone(),
            harness: None,
            server_fingerprint: Some(self.pve.1),
        };
        let oci = Oci::new(
            store,
            inventory.clone(),
            Arc::new(Registry),
            hosts,
            settings,
        )
        .expect("oci");
        oci.load_enrolments().await.expect("enrolments");
        App {
            router: router_full(
                AppState { inventory },
                auth,
                oci::routes(oci.clone()),
                oci::public_routes(oci.clone()),
            ),
            oci,
            admin: self.admin.clone(),
            reader: self.reader.clone(),
            agent_url: format!("https://{}", self.agent.0),
            agent_fp: self.agent.1,
            pve_fp: self.pve.1,
        }
    }
}

async fn call(
    app: &App,
    token: Option<&str>,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value, String) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "192.0.2.20:8010")
        .header("content-type", "application/json");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let req = req
        .body(match body {
            Some(b) => Body::from(b.to_string()),
            None => Body::empty(),
        })
        .expect("req");
    let resp = app.router.clone().oneshot(req).await.expect("resp");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, v, text)
}

async fn code(app: &App, host: &str) -> String {
    let (s, v, _) = call(
        app,
        Some(&app.admin),
        "POST",
        "/api/v1/enrol/codes",
        Some(json!({ "host": host })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["code"].as_str().expect("code").to_string()
}

fn claim(app: &App, code: &str) -> Value {
    json!({
        "code": code,
        "node": "node1",
        "api_fingerprint": app.pve_fp.to_string(),
        "token_id": UPDATE_TOKEN_ID,
        "update_secret": UPDATE_SECRET,
        "pool": "pool1",
        "scratch_vmid_first": 9180,
        "scratch_vmid_last": 9183,
        "template_storage": "local",
        "backup_storage": "local",
        "storages": ["local"],
        "platform": "linux/amd64",
        "agent_url": app.agent_url,
        "agent_fingerprint": app.agent_fp.to_string(),
        "agent_token": AGENT_TOKEN,
        "key": KEY,
    })
}

async fn send(app: &App, path: &str, body: Value) -> (StatusCode, Value, String) {
    call(app, None, "POST", path, Some(body)).await
}

async fn host_view(app: &App, host: &str) -> Value {
    let (s, v, _) = call(app, Some(&app.reader), "GET", "/api/v1/oci", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["hosts"]
        .as_array()
        .expect("hosts")
        .iter()
        .find(|h| h["host"] == host)
        .cloned()
        .expect("host")
}

/// A claim as `deploy.sh` sends it since the migration token: with the
/// token, its secret and the storages it is granted on.
fn claim_with_migrate(app: &App, code: &str, secret: &str) -> Value {
    let mut b = claim(app, code);
    b["migrate_token_id"] = json!(MIGRATE_TOKEN_ID);
    b["migrate_secret"] = json!(secret);
    b["migrate_storages"] = json!(["concord-scratch"]);
    b
}

#[tokio::test]
async fn a_claims_migration_token_is_checked_kept_with_the_enrolment_and_removed_with_it() {
    let env = Env::new().await;
    let app = env.start().await;
    let c = code(&app, "h1").await;
    let kept = |app: &App| app.oci.store().migrate_token("h1").expect("store");

    // Malformed: the three fields go together, and each is checked.
    for (field, value) in [
        ("migrate_secret", Value::Null),
        ("migrate_token_id", Value::Null),
        ("migrate_storages", Value::Null),
        ("migrate_secret", json!("not-a-secret")),
        ("migrate_token_id", json!("no-token-here")),
        ("migrate_storages", json!([])),
        ("migrate_storages", json!(["bad/name"])),
    ] {
        let mut b = claim_with_migrate(&app, &c, MIGRATE_SECRET);
        if value.is_null() {
            b.as_object_mut().expect("object").remove(field);
        } else {
            b[field] = value.clone();
        }
        let (s, v, text) = send(&app, "/api/v1/enrol/claim", b).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{field} {value}: {v}");
        assert!(!text.contains(MIGRATE_SECRET), "{text}");
    }

    // Not the token deploy.sh makes; one PVE does not know; one with a grant
    // too many; one with a grant too few. Nothing is kept for any of them,
    // the update token's enrolment included.
    let other = |id: &str| {
        let mut b = claim_with_migrate(&app, &c, MIGRATE_SECRET);
        b["migrate_token_id"] = json!(id);
        b
    };
    let unknown = concat!("8d1e2f30", "-4a5b-6c7d-8e9f-", "a0b1c2d3e4f5");
    for (b, code) in [
        (other(UPDATE_TOKEN_ID), "wrong_token"),
        (
            other(&MIGRATE_TOKEN_ID.replace("!migrate", "!other")),
            "wrong_token",
        ),
        (
            other(&MIGRATE_TOKEN_ID.replace("@pve", "@pam")),
            "wrong_token",
        ),
        (claim_with_migrate(&app, &c, unknown), "token_refused"),
        (
            claim_with_migrate(&app, &c, MIG_WIDE_SECRET),
            "token_too_wide",
        ),
        (
            claim_with_migrate(&app, &c, MIG_SHORT_SECRET),
            "token_lacks_privileges",
        ),
    ] {
        let (s, v, text) = send(&app, "/api/v1/enrol/claim", b).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::UNPROCESSABLE_ENTITY, Some(code)),
            "{v}"
        );
        for secret in [MIGRATE_SECRET, MIG_WIDE_SECRET, MIG_SHORT_SECRET, unknown] {
            assert!(!text.contains(secret), "{text}");
        }
        assert!(app.oci.store().enrolments().expect("store").is_empty());
        assert_eq!(kept(&app), None);
    }
    // The storages are part of what is checked: one the token holds nothing
    // on is a grant missing.
    let mut b = claim_with_migrate(&app, &c, MIGRATE_SECRET);
    b["migrate_storages"] = json!(["concord-scratch", "tank"]);
    let (s, v, _) = send(&app, "/api/v1/enrol/claim", b).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("token_lacks_privileges")
        ),
        "{v}"
    );
    assert!(
        v["error"]
            .as_str()
            .expect("error")
            .contains("/storage/tank"),
        "{v}"
    );
    assert_eq!(kept(&app), None);

    let (s, v, text) = send(
        &app,
        "/api/v1/enrol/claim",
        claim_with_migrate(&app, &c, MIGRATE_SECRET),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["migration"], true);
    assert!(!text.contains(MIGRATE_SECRET), "{text}");
    let t = kept(&app).expect("the migration token");
    assert_eq!(
        (
            t.token_id.as_str(),
            t.secret.as_str(),
            t.storages.as_slice()
        ),
        (
            MIGRATE_TOKEN_ID,
            MIGRATE_SECRET,
            &["concord-scratch".to_string()][..]
        )
    );
    assert!(!format!("{t:?}").contains(MIGRATE_SECRET));

    // A claim from a deploy.sh that sends none replaces the enrolment, and
    // the token of the one before does not outlive it.
    let c = code(&app, "h1").await;
    let (s, v, _) = send(&app, "/api/v1/enrol/claim", claim(&app, &c)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["replaced"].clone(), v["migration"].clone()),
        (json!(true), json!(false))
    );
    assert_eq!(kept(&app), None);

    // Removing the enrolment removes the token.
    let c = code(&app, "h1").await;
    let (s, _, _) = send(
        &app,
        "/api/v1/enrol/claim",
        claim_with_migrate(&app, &c, MIGRATE_SECRET),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(kept(&app).is_some());
    let (s, v, _) = send(
        &app,
        "/api/v1/enrol/release",
        json!({ "host": "h1", "key": KEY }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(kept(&app), None);
}

fn no_secret(text: &str) {
    for s in [UPDATE_SECRET, AGENT_TOKEN, KEY] {
        assert!(!text.contains(s), "a secret in {text}");
    }
}

#[tokio::test]
async fn codes_are_admin_only_for_configured_hosts_the_file_does_not_already_set_up() {
    let env = Env::new().await;
    let app = env.start().await;
    let body = Some(json!({ "host": "h1" }));
    let (s, _, _) = call(
        &app,
        Some(&app.reader),
        "POST",
        "/api/v1/enrol/codes",
        body.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = call(&app, None, "POST", "/api/v1/enrol/codes", body).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = call(
        &app,
        Some(&app.admin),
        "POST",
        "/api/v1/enrol/codes",
        Some(json!({ "host": "h9" })),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v, _) = call(
        &app,
        Some(&app.admin),
        "POST",
        "/api/v1/enrol/codes",
        Some(json!({ "host": "h2" })),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("configured_in_file"))
    );
    let (s, v, _) = call(
        &app,
        Some(&app.admin),
        "POST",
        "/api/v1/enrol/codes",
        Some(json!({ "host": "h1" })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let c = v["code"].as_str().expect("code");
    assert_eq!(c.len(), 23, "{c}");
    let fp = app.pve_fp.to_string();
    assert_eq!(v["server_fingerprint"], fp.as_str());
    assert_eq!(
        v["command"],
        format!("sudo bash ./deploy.sh --enroll --server https://192.0.2.20:8010 --server-fingerprint {fp}")
    );
    // Listed for admins, without the code; not for readers.
    let (_, v, text) = call(&app, Some(&app.admin), "GET", "/api/v1/enrol", None).await;
    assert_eq!(v["codes"][0]["host"], "h1");
    assert!(!text.contains(&c.replace('-', "")) && !text.contains(c));
    let (_, v, _) = call(&app, Some(&app.reader), "GET", "/api/v1/enrol", None).await;
    assert_eq!(v["codes"], json!([]));
}

#[tokio::test]
async fn a_claim_is_checked_against_pve_and_the_agent_before_anything_is_kept() {
    let env = Env::new().await;
    let app = env.start().await;
    let c = code(&app, "h1").await;

    let (s, v, _) = send(
        &app,
        "/api/v1/enrol/claim",
        claim(&app, "00000-00000-00000-00000"),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("bad_code"))
    );

    let mut b = claim(&app, &c);
    b["api_fingerprint"] = json!(app.agent_fp.to_string());
    let (s, v, _) = send(&app, "/api/v1/enrol/claim", b).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("fingerprint_mismatch")),
        "{v}"
    );

    let mut b = claim(&app, &c);
    b["node"] = json!("node9");
    let (s, v, _) = send(&app, "/api/v1/enrol/claim", b).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("node_mismatch")),
        "{v}"
    );

    let mut b = claim(&app, &c);
    b["update_secret"] = json!(concat!("11111111", "-2222-3333-4444-", "555555555555"));
    let (s, v, text) = send(&app, "/api/v1/enrol/claim", b).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("token_refused")),
        "{v}"
    );
    assert!(!text.contains("11111111-2222"), "{text}");

    // Only Concord's update token, with exactly the update grants.
    let mut b = claim(&app, &c);
    b["token_id"] = json!(concat!("root", "@", "pam", "!monitor"));
    let (s, v, _) = send(&app, "/api/v1/enrol/claim", b).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("wrong_token")),
        "{v}"
    );
    for (secret, why) in [
        (WIDE_SECRET, "token_too_wide"),
        (STRAY_SECRET, "token_too_wide"),
        (BARE_SECRET, "token_lacks_privileges"),
    ] {
        let mut b = claim(&app, &c);
        b["update_secret"] = json!(secret);
        let (s, v, _) = send(&app, "/api/v1/enrol/claim", b).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::UNPROCESSABLE_ENTITY, Some(why)),
            "{v}"
        );
    }
    let (_, v, _) = {
        let mut b = claim(&app, &c);
        b["update_secret"] = json!(WIDE_SECRET);
        send(&app, "/api/v1/enrol/claim", b).await
    };
    assert!(
        v["error"]
            .as_str()
            .is_some_and(|e| e.contains("Sys.Modify on /")),
        "{v}"
    );
    // The pool role on a guest the pool does not list: a hand ACL, or the
    // pool naming a guest PVE does not have; the command for the second.
    let (_, v, _) = {
        let mut b = claim(&app, &c);
        b["update_secret"] = json!(STRAY_SECRET);
        send(&app, "/api/v1/enrol/claim", b).await
    };
    assert!(
        v["error"]
            .as_str()
            .is_some_and(|e| e.contains("pveum pool modify pool1 --delete 1 --vms 130")),
        "{v}"
    );

    let mut b = claim(&app, &c);
    b["agent_token"] = json!("f".repeat(64));
    let (s, v, _) = send(&app, "/api/v1/enrol/claim", b).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("agent_unreachable")),
        "{v}"
    );

    for (k, bad) in [
        ("pool", json!("a b")),
        ("update_secret", json!("not-a-uuid")),
        ("scratch_vmid_last", json!(9500)),
        ("key", json!("short")),
        ("agent_url", json!("http://127.0.0.1:8017")),
        ("token_id", json!("nobang")),
    ] {
        let mut b = claim(&app, &c);
        b[k] = bad;
        let (s, v, _) = send(&app, "/api/v1/enrol/claim", b).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{k}: {v}");
    }
    assert!(app.oci.store().enrolments().expect("store").is_empty());
    assert_eq!(host_view(&app, "h1").await["updates_enabled"], false);

    // Every refusal above left the code usable, for a corrected run.
    let (s, v, text) = send(&app, "/api/v1/enrol/claim", claim(&app, &c.to_lowercase())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    no_secret(&text);
    assert_eq!(v["host"], "h1");
    let h = host_view(&app, "h1").await;
    assert_eq!(
        (h["updates_enabled"].as_bool(), h["source"].as_str()),
        (Some(true), Some("enrolled")),
        "{h}"
    );
    // Used once.
    let (s, _, _) = send(&app, "/api/v1/enrol/claim", claim(&app, &c)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (_, v, text) = call(&app, Some(&app.reader), "GET", "/api/v1/enrol", None).await;
    no_secret(&text);
    let h1 = &v["hosts"][0];
    assert_eq!(h1["enrolment"]["pool"], "pool1");
    assert_eq!(h1["enrolment"]["enrolled_by"], "admin1");
    assert_eq!(v["hosts"][1]["configured_in_file"], true);

    // Kept: a restarted server has the host's updates on again.
    drop(app);
    let app = env.start().await;
    assert_eq!(host_view(&app, "h1").await["updates_enabled"], true);
}

#[tokio::test]
async fn the_host_removes_its_enrolment_with_its_key_and_an_admin_without() {
    let env = Env::new().await;
    let app = env.start().await;
    let c = code(&app, "h1").await;
    let (s, _, _) = send(&app, "/api/v1/enrol/claim", claim(&app, &c)).await;
    assert_eq!(s, StatusCode::OK);

    let (s, v, _) = send(
        &app,
        "/api/v1/enrol/release",
        json!({ "host": "h1", "key": "0".repeat(64) }),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("bad_key"))
    );
    let (s, _, _) = send(
        &app,
        "/api/v1/enrol/release",
        json!({ "host": "h2", "key": KEY }),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(host_view(&app, "h1").await["updates_enabled"], true);

    // An update in flight on the host's node holds the enrolment in place.
    std::fs::create_dir_all(env.journal_dir()).expect("dir");
    let journal = env.journal_dir().join("update-node1-120.json");
    std::fs::write(&journal, "{}").expect("journal");
    let (s, v, _) = send(
        &app,
        "/api/v1/enrol/release",
        json!({ "host": "h1", "key": KEY }),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("update_in_progress")),
        "{v}"
    );
    let c2 = code(&app, "h1").await;
    let (s, v, _) = send(&app, "/api/v1/enrol/claim", claim(&app, &c2)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("update_in_progress")),
        "{v}"
    );
    std::fs::remove_file(&journal).expect("rm");

    let (s, v, _) = send(
        &app,
        "/api/v1/enrol/release",
        json!({ "host": "h1", "key": KEY }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let h = host_view(&app, "h1").await;
    assert_eq!(
        (h["updates_enabled"].as_bool(), h["source"].as_str()),
        (Some(false), Some("none"))
    );
    assert!(app.oci.store().enrolments().expect("store").is_empty());

    // Enrolled again with the code the refusal gave back, then removed by an
    // admin; a reader cannot.
    let (s, _, _) = send(&app, "/api/v1/enrol/claim", claim(&app, &c2)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = call(
        &app,
        Some(&app.reader),
        "DELETE",
        "/api/v1/enrol/hosts/h1",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    std::fs::write(&journal, "{}").expect("journal");
    let (s, _, _) = call(
        &app,
        Some(&app.admin),
        "DELETE",
        "/api/v1/enrol/hosts/h1",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _, _) = call(
        &app,
        Some(&app.admin),
        "DELETE",
        "/api/v1/enrol/hosts/h1?force=1",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(host_view(&app, "h1").await["updates_enabled"], false);
    let (s, _, _) = call(
        &app,
        Some(&app.admin),
        "DELETE",
        "/api/v1/enrol/hosts/h1",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_flood_of_wrong_codes_and_keys_never_refuses_a_right_one() {
    let env = Env::new().await;
    let app = env.start().await;
    for _ in 0..50 {
        let (s, _, _) = send(
            &app,
            "/api/v1/enrol/claim",
            claim(&app, "00000-00000-00000-00000"),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, _, _) = send(
            &app,
            "/api/v1/enrol/release",
            json!({ "host": "h1", "key": "0".repeat(64) }),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let c = code(&app, "h1").await;
    let (s, v, _) = send(&app, "/api/v1/enrol/claim", claim(&app, &c)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for _ in 0..50 {
        let (s, _, _) = send(
            &app,
            "/api/v1/enrol/release",
            json!({ "host": "h1", "key": "0".repeat(64) }),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, v, _) = send(
        &app,
        "/api/v1/enrol/release",
        json!({ "host": "h1", "key": KEY }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn a_host_the_inventory_has_no_node_for_is_not_enrolled() {
    let env = Env::new().await;
    let app = env.start().await;
    let c = code(&app, "h3").await;
    let (s, v, _) = send(&app, "/api/v1/enrol/claim", claim(&app, &c)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("node_unknown")),
        "{v}"
    );
    assert!(app.oci.store().enrolments().expect("store").is_empty());
}

/// `deploy.sh` takes a pool that exists already, which may hold a storage, or
/// still name one PVE no longer has: PVE then reports the pool role on that
/// storage, which grants nothing there and is allowed. (On a guest the pool
/// does not list it is refused: the STRAY case above.)
#[tokio::test]
async fn a_pool_that_holds_a_storage_passes_the_privilege_check() {
    let env = Env::new().await;
    let app = env.start().await;
    let c = code(&app, "h1").await;
    let mut b = claim(&app, &c);
    b["update_secret"] = json!(POOL_STORE_SECRET);
    let (s, v, _) = send(&app, "/api/v1/enrol/claim", b).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(app.oci.store().enrolments().expect("store").len(), 1);
}

/// The storages named must hold the storage role, and be well formed.
#[tokio::test]
async fn every_storage_named_is_checked() {
    let env = Env::new().await;
    let app = env.start().await;
    let c = code(&app, "h1").await;
    for (storages, want) in [
        (json!(["local", "local-lvm"]), "token_lacks_privileges"),
        (json!([]), ""),
        (json!(["local-lvm"]), ""),
        (json!(["local", "../x"]), ""),
    ] {
        let mut b = claim(&app, &c);
        b["storages"] = storages;
        let (s, v, _) = send(&app, "/api/v1/enrol/claim", b).await;
        if want.is_empty() {
            assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        } else {
            assert_eq!(
                (s, v["code"].as_str()),
                (StatusCode::UNPROCESSABLE_ENTITY, Some(want)),
                "{v}"
            );
            assert!(
                v["error"]
                    .as_str()
                    .is_some_and(|e| e.contains("on /storage/local-lvm")),
                "{v}"
            );
        }
    }
    assert!(app.oci.store().enrolments().expect("store").is_empty());
}

#[tokio::test]
async fn a_claim_whose_answer_was_lost_is_released_by_its_key_alone() {
    let env = Env::new().await;
    let app = env.start().await;
    let c = code(&app, "h1").await;
    let (s, _, _) = send(&app, "/api/v1/enrol/claim", claim(&app, &c)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        "/api/v1/enrol/release",
        json!({ "key": "0".repeat(64) }),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, v, _) = send(&app, "/api/v1/enrol/release", json!({ "key": KEY })).await;
    assert_eq!((s, v["host"].as_str()), (StatusCode::OK, Some("h1")), "{v}");
    assert!(app.oci.store().enrolments().expect("store").is_empty());
}

/// A job asked for while the host's enrolment is being changed is refused
/// until the change is done; the change itself goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_job_starts_on_a_host_while_its_enrolment_changes() {
    let env = Env::new().await;
    let app = env.start().await;
    let c = code(&app, "h1").await;
    let (s, _, _) = send(&app, "/api/v1/enrol/claim", claim(&app, &c)).await;
    assert_eq!(s, StatusCode::OK);
    let vmid = first_guest(&app).await;

    // Re-enrolled with an agent that takes a moment to answer the check.
    let c = code(&app, "h1").await;
    let mut b = claim(&app, &c);
    b["agent_token"] = json!(SLOW_AGENT_TOKEN);
    let router = app.router.clone();
    let slow = tokio::spawn(async move {
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/enrol/claim")
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .expect("req");
        router.oneshot(req).await.expect("resp").status()
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let path = format!("/api/v1/oci/h1/{vmid}/adopt");
    let (s, v, _) = call(
        &app,
        Some(&app.admin),
        "POST",
        &path,
        Some(json!({ "reference": "docker.io/library/nginx:1.27" })),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("busy")),
        "{v}"
    );
    assert!(
        v["error"].as_str().is_some_and(|e| e.contains("enrolment")),
        "{v}"
    );
    assert_eq!(slow.await.expect("claim"), StatusCode::OK);
    // Afterwards the host takes jobs again: the adopt gets past the hold
    // (and on to the fake PVE, which this test does not set up for it).
    let (s, v, _) = call(
        &app,
        Some(&app.admin),
        "POST",
        &path,
        Some(json!({ "reference": "docker.io/library/nginx:1.27" })),
    )
    .await;
    assert_ne!(v["code"].as_str(), Some("busy"), "{s} {v}");
}

/// A guest of h1 the inventory knows.
async fn first_guest(app: &App) -> u64 {
    let (s, v, _) = call(app, Some(&app.reader), "GET", "/api/v1/guests", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v.as_array()
        .or_else(|| v["guests"].as_array())
        .and_then(|g| {
            g.iter()
                .find(|g| g["host"] == "h1")
                .and_then(|g| g["vmid"].as_u64())
        })
        .unwrap_or_else(|| panic!("no guest of h1 in {v}"))
}

/// A claim cut off mid-way (here dropped, as the router's time limit drops
/// it) gives its code back: nothing was kept, and the code still works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_cut_off_mid_way_gives_its_code_back() {
    let env = Env::new().await;
    let app = env.start().await;
    let c = code(&app, "h1").await;
    let mut b = claim(&app, &c);
    b["agent_token"] = json!(HUNG_AGENT_TOKEN);
    let router = app.router.clone();
    let hung = tokio::spawn(async move {
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/enrol/claim")
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .expect("req");
        let _ = router.oneshot(req).await;
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Taken by the claim in flight.
    let (s, _, _) = send(&app, "/api/v1/enrol/claim", claim(&app, &c)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    hung.abort();
    let _ = hung.await;
    assert!(app.oci.store().enrolments().expect("store").is_empty());
    let (s, v, _) = send(&app, "/api/v1/enrol/claim", claim(&app, &c)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn the_file_wins_over_a_stored_enrolment() {
    let env = Env::new().await;
    // An enrolment of h2 kept from before its [hosts.updates] was written.
    let store = Store::open(&env.dir.path().join("concord.db")).expect("store");
    store
        .put_enrolment(&concord_store::Enrolment {
            host: "h2".into(),
            node: "node2".into(),
            token_id: "user2@pve!token-2".into(),
            update_secret: UPDATE_SECRET.to_string().into(),
            pool: "pool1".into(),
            scratch_vmid_first: 9180,
            scratch_vmid_last: 9183,
            template_storage: "local".into(),
            backup_storage: "local".into(),
            platform: "linux/amd64".into(),
            agent_url: "https://127.0.0.1:8017".into(),
            agent_fingerprint: env.agent.1.to_string(),
            agent_token: AGENT_TOKEN.to_string().into(),
            key_sha256: "00".repeat(32),
            enrolled_at: 1,
            enrolled_by: "admin1".into(),
        })
        .expect("put");
    drop(store);
    let app = env.start().await;
    let h = host_view(&app, "h2").await;
    assert_eq!(
        (h["updates_enabled"].as_bool(), h["source"].as_str()),
        (Some(false), Some("config")),
        "{h}"
    );
    assert_eq!(h["reason"], "no update token secret");
}

#[tokio::test]
async fn an_appliance_is_never_enrolled_and_a_kept_enrolment_of_it_is_not_used() {
    let env = Env::new().await;
    // An enrolment made while h4 was a PVE node, still in the store.
    {
        let store = Store::open(&env.dir.path().join("concord.db")).expect("store");
        store
            .put_enrolment(&concord_store::Enrolment {
                host: "h4".into(),
                node: "node1".into(),
                token_id: "user2@pve!token-2".into(),
                update_secret: UPDATE_SECRET.to_string().into(),
                pool: "pool1".into(),
                scratch_vmid_first: 9180,
                scratch_vmid_last: 9183,
                template_storage: "local".into(),
                backup_storage: "local".into(),
                platform: "linux/arm64".into(),
                agent_url: format!("https://{}", env.agent.0),
                agent_fingerprint: env.agent.1.to_string(),
                agent_token: AGENT_TOKEN.to_string().into(),
                key_sha256: "00".repeat(32),
                enrolled_at: 1,
                enrolled_by: "admin".into(),
            })
            .expect("put");
    }
    let app = env.start().await;
    let (s, v, _) = call(
        &app,
        Some(&app.admin),
        "POST",
        "/api/v1/enrol/codes",
        Some(json!({ "host": "h4" })),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("appliance")),
        "{v}"
    );
    let (_, v, _) = call(&app, Some(&app.admin), "GET", "/api/v1/enrol", None).await;
    let h4 = v["hosts"]
        .as_array()
        .expect("hosts")
        .iter()
        .find(|h| h["host"] == "h4")
        .expect("h4");
    assert_eq!(h4["updates_enabled"], false, "{h4}");
    assert!(
        h4["reason"]
            .as_str()
            .is_some_and(|r| r.contains("appliance")),
        "{h4}"
    );
}

#[tokio::test]
async fn oci_routes_say_not_supported_for_an_appliance_and_not_for_a_pve_host() {
    let env = Env::new().await;
    let app = env.start().await;
    for (m, uri) in [
        ("POST", "/api/v1/oci/h4/120/update"),
        ("POST", "/api/v1/oci/h4/120/plan"),
        ("POST", "/api/v1/oci/h4/120/adopt"),
        ("GET", "/api/v1/oci/h4/120"),
    ] {
        let (s, v, _) = call(&app, Some(&app.admin), m, uri, Some(json!({}))).await;
        assert_eq!(s, StatusCode::NOT_IMPLEMENTED, "{uri}: {v}");
        assert_eq!(v["code"], "not_supported", "{uri}: {v}");
        let why = v["error"].as_str().expect("reason");
        assert!(why.contains("h4") && why.contains("appliance"), "{why}");
    }
    // A PVE host with updates off is still the 409 it was.
    let (s, v, _) = call(
        &app,
        Some(&app.admin),
        "POST",
        "/api/v1/oci/h1/120/update",
        Some(json!({})),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("updates_disabled")),
        "{v}"
    );
}
