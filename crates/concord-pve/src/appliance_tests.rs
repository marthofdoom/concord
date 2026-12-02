//! The appliance client against a recording TLS server: which token goes with which request,
//! what is refused before it is sent, and how an answer is read. The appliance's own routes
//! are exercised against the real daemon router in `concord-server/tests/appliance.rs`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::appliance::check_route;
use crate::*;

const INVENTORY: &str = "1nventory0000000000000000000000000000000000000000000000000000cafe";
const ACTION: &str = "act10n000000000000000000000000000000000000000000000000000000000cafe";

struct Server {
    port: u16,
    fp: Fingerprint,
    /// The head of every request the server received, in order.
    heads: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }
}

/// Answers every request with `status` and `body` (no `Content-Length` when `chunked`, so
/// the client cannot learn the size up front), then closes.
async fn spawn(status: u16, body: Vec<u8>, announce_length: bool) -> Server {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = ck.cert.der().clone();
    let fp = Fingerprint::of_der(der.as_ref());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let seen = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, seen, body) = (acceptor.clone(), seen.clone(), body.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&got).to_string();
                seen.lock().unwrap().push(head);
                let length = if announce_length {
                    format!("Content-Length: {}\r\n", body.len())
                } else {
                    String::new()
                };
                let mut resp = format!(
                    "HTTP/1.1 {status} x\r\nContent-Type: application/json\r\n{length}Connection: close\r\n\r\n"
                )
                .into_bytes();
                resp.extend_from_slice(&body);
                let _ = tls.write_all(&resp).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Server { port, fp, heads }
}

fn url(s: &Server) -> reqwest::Url {
    format!("https://127.0.0.1:{}", s.port).parse().unwrap()
}

fn client(s: &Server, action: Option<&str>) -> HttpPveClient {
    HttpPveClient::appliance(
        url(s),
        Secret::new(INVENTORY),
        action.map(Secret::new),
        s.fp,
        Duration::from_secs(5),
    )
    .unwrap()
}

fn ok(data: &str) -> Vec<u8> {
    format!("{{\"data\":{data}}}").into_bytes()
}

fn auth_of(head: &str) -> Option<&str> {
    head.lines().find_map(|l| {
        l.strip_prefix("authorization: ")
            .or_else(|| l.strip_prefix("Authorization: "))
    })
}

#[tokio::test]
async fn a_read_carries_the_inventory_token_and_a_write_the_action_token() {
    let s = spawn(200, ok("\"UPID:x\""), true).await;
    let c = client(&s, Some(ACTION));
    c.request(Method::Get, "/nodes", &[]).await.unwrap();
    c.request(Method::Post, "/nodes/b1/lxc/200/status/start", &[])
        .await
        .unwrap();
    let heads = s.heads();
    assert_eq!(heads.len(), 2);
    assert!(heads[0].starts_with("GET /v1/nodes "), "{}", heads[0]);
    assert_eq!(auth_of(&heads[0]), Some(&*format!("Bearer {INVENTORY}")));
    assert!(
        heads[1].starts_with("POST /v1/nodes/b1/lxc/200/status/start "),
        "{}",
        heads[1]
    );
    assert_eq!(auth_of(&heads[1]), Some(&*format!("Bearer {ACTION}")));
}

#[tokio::test]
async fn a_read_never_carries_the_action_token_even_when_one_is_configured() {
    let s = spawn(200, ok("[]"), true).await;
    let c = client(&s, Some(ACTION));
    c.request(Method::Get, "/cluster/replication", &[])
        .await
        .unwrap();
    let heads = s.heads();
    assert!(!heads[0].contains(ACTION));
}

#[tokio::test]
async fn a_write_with_no_action_token_is_refused_and_never_sent() {
    let s = spawn(200, ok("null"), true).await;
    let c = client(&s, None);
    let r = c
        .request(Method::Post, "/nodes/b1/lxc/200/status/stop", &[])
        .await;
    match r {
        Err(PveError::InvalidRequest(why)) => assert!(why.contains("action token"), "{why}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(s.heads().is_empty(), "the write reached the appliance");
    // The inventory token was not tried instead.
    c.request(Method::Get, "/nodes", &[]).await.unwrap();
    assert!(!s.heads().iter().any(|h| h.starts_with("POST")));
}

#[tokio::test]
async fn a_route_the_contract_does_not_have_is_refused_and_never_sent() {
    let s = spawn(200, ok("null"), true).await;
    let c = client(&s, Some(ACTION));
    for (m, p) in [
        (Method::Get, "/access/permissions"),
        (Method::Get, "/nodes/b1/lxc/200/status/start"),
        (Method::Get, "/nodes/b1/qemu/200/config"),
        (Method::Post, "/nodes/b1/lxc"),
        (Method::Post, "/appliance/update"),
        (Method::Put, "/nodes/b1/lxc/200/config"),
        (Method::Delete, "/nodes/b1/lxc/200"),
    ] {
        match c.request(m, p, &[]).await {
            Err(PveError::NotSupported(why)) => assert!(why.contains(p), "{why}"),
            other => panic!("{m:?} {p}: expected NotSupported, got {other:?}"),
        }
    }
    assert!(s.heads().is_empty());
}

#[test]
fn the_allowlist_matches_whole_paths_only() {
    for p in [
        "/version",
        "/nodes",
        "/nodes/b1/status",
        "/nodes/b1/lxc",
        "/nodes/b1/qemu",
        "/nodes/b1/lxc/200/status/current",
        "/nodes/b1/lxc/200/config",
        "/nodes/b1/storage",
        "/nodes/b1/network",
        "/nodes/b1/tasks/UPID%3Ab1/status",
        "/nodes/b1/tasks/UPID%3Ab1/log",
        "/cluster/replication",
        "/host/report",
        "/appliance",
        "/appliance/script-check",
        "/appliance/pools/importable",
    ] {
        check_route(Method::Get, p).unwrap_or_else(|e| panic!("{p}: {e}"));
    }
    for p in [
        "/nodes/b1",
        "/nodes/b1/lxc/200",
        "/nodes/b1/lxc/200/status",
        "/nodes/b1/lxc/200/status/current/x",
        "/nodes/b1/lxc/200/rrddata",
        "/appliance/pools",
        "/appliance/update",
        "/host",
        "/versions",
        "/",
    ] {
        assert!(check_route(Method::Get, p).is_err(), "{p} was allowed");
    }
    for a in ["start", "stop", "shutdown", "reboot"] {
        check_route(Method::Post, &format!("/nodes/b1/lxc/200/status/{a}")).unwrap();
        assert!(check_route(Method::Put, &format!("/nodes/b1/lxc/200/status/{a}")).is_err());
        assert!(check_route(Method::Delete, &format!("/nodes/b1/lxc/200/status/{a}")).is_err());
    }
    // The acknowledgement of an alert is the one board-level write, and only as a POST of that
    // exact path.
    check_route(Method::Post, "/appliance/ack").unwrap();
    for (m, p) in [
        (Method::Get, "/appliance/ack"),
        (Method::Put, "/appliance/ack"),
        (Method::Delete, "/appliance/ack"),
        (Method::Post, "/appliance/ack/x"),
        (Method::Post, "/appliance"),
        (Method::Post, "/appliance/unfence"),
    ] {
        assert!(check_route(m, p).is_err(), "{m:?} {p} was allowed");
    }
    assert!(check_route(Method::Post, "/nodes/b1/lxc/200/status/suspend").is_err());
    assert!(check_route(Method::Post, "/nodes/b1/lxc/200/status/start/x").is_err());
}

#[tokio::test]
async fn a_501_is_not_supported_with_the_reason_and_maps_to_the_core_error() {
    let body = br#"{"data":null,"message":"appliance tokens are role-based, not ACL-based","code":"not_supported"}"#;
    let s = spawn(501, body.to_vec(), true).await;
    let c = client(&s, None);
    let e = c.request(Method::Get, "/nodes", &[]).await.unwrap_err();
    match &e {
        PveError::NotSupported(why) => {
            assert_eq!(why, "appliance tokens are role-based, not ACL-based")
        }
        other => panic!("expected NotSupported, got {other:?}"),
    }
    match concord_core::Error::from(e) {
        concord_core::Error::NotSupported { reason, .. } => {
            assert!(reason.contains("role-based"))
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn other_errors_keep_their_status_and_message() {
    let body = br#"{"data":null,"message":"a valid token is required","code":"unauthorized"}"#;
    let s = spawn(401, body.to_vec(), true).await;
    match client(&s, None).request(Method::Get, "/nodes", &[]).await {
        Err(PveError::Http {
            status: 401,
            message,
            ..
        }) => assert_eq!(message, "a valid token is required"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_envelope_is_unwrapped_for_every_read_including_the_host_report() {
    // The PVE agent serves its host report bare; an appliance serves it inside `data`.
    let s = spawn(200, ok(r#"{"psi":null,"nics":[]}"#), true).await;
    let v = client(&s, None)
        .request(Method::Get, "/host/report", &[])
        .await
        .unwrap();
    assert_eq!(v, serde_json::json!({"psi": null, "nics": []}));
}

#[tokio::test]
async fn a_response_past_the_cap_is_refused_whether_or_not_it_announces_its_size() {
    let big = vec![b' '; (4 << 20) + 1];
    for announce in [true, false] {
        let s = spawn(200, big.clone(), announce).await;
        match client(&s, None).request(Method::Get, "/nodes", &[]).await {
            Err(PveError::Decode(why)) => assert!(why.contains("larger"), "{why}"),
            other => panic!("announce={announce}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_wrong_pin_fails_before_any_token_is_sent() {
    let s = spawn(200, ok("[]"), true).await;
    let wrong: Fingerprint = "AB".repeat(32).parse().unwrap();
    let c = HttpPveClient::appliance(
        url(&s),
        Secret::new(INVENTORY),
        Some(Secret::new(ACTION)),
        wrong,
        Duration::from_secs(5),
    )
    .unwrap();
    for (m, p) in [
        (Method::Get, "/nodes"),
        (Method::Post, "/nodes/b1/lxc/200/status/start"),
    ] {
        match c.request(m, p, &[]).await {
            Err(PveError::FingerprintMismatch { .. }) => {}
            other => panic!("expected a fingerprint mismatch, got {other:?}"),
        }
    }
    // The handshake failed, so no request, and so no token, reached the server.
    assert!(s.heads().is_empty());
}

#[test]
fn tokens_are_checked_without_being_repeated() {
    let s = Server {
        port: 8017,
        fp: "AB".repeat(32).parse().unwrap(),
        heads: Arc::default(),
    };
    let build = |inv: &str, act: Option<&str>| {
        HttpPveClient::appliance(
            url(&s),
            Secret::new(inv),
            act.map(Secret::new),
            s.fp,
            Duration::from_secs(1),
        )
    };
    let leaky = "has space-and-secret";
    for (inv, act) in [
        ("", None),
        (leaky, None),
        ("tab\there", None),
        ("non-ascii-é", None),
        (INVENTORY, Some("")),
        (INVENTORY, Some(leaky)),
        // One token for both roles.
        (INVENTORY, Some(INVENTORY)),
    ] {
        let e = build(inv, act).expect_err("refused");
        let text = e.to_string();
        assert!(matches!(e, PveError::InvalidRequest(_)), "{text}");
        assert!(!text.contains(leaky) && !text.contains(INVENTORY), "{text}");
    }
    build(INVENTORY, Some(ACTION)).unwrap();
    let long = "a".repeat(257);
    assert!(build(&long, None).is_err());
}

#[test]
fn nothing_secret_is_printed() {
    let s = Server {
        port: 8017,
        fp: "AB".repeat(32).parse().unwrap(),
        heads: Arc::default(),
    };
    let c = HttpPveClient::appliance(
        url(&s),
        Secret::new(INVENTORY),
        Some(Secret::new(ACTION)),
        s.fp,
        Duration::from_secs(1),
    )
    .unwrap();
    let shown = format!("{c:?}");
    assert!(
        !shown.contains(INVENTORY) && !shown.contains(ACTION),
        "{shown}"
    );
}

#[tokio::test]
async fn a_plain_http_or_pathful_base_is_refused() {
    let s = spawn(200, ok("[]"), true).await;
    for u in ["http://127.0.0.1:8017", "https://127.0.0.1:8017/v1"] {
        let r = HttpPveClient::appliance(
            u.parse().unwrap(),
            Secret::new(INVENTORY),
            None,
            s.fp,
            Duration::from_secs(1),
        );
        assert!(matches!(r, Err(PveError::InvalidRequest(_))), "{u}");
    }
}
