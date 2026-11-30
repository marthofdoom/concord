//! Connection reuse against a local keep-alive TLS server that counts the
//! connections it accepts. The server in `tests.rs` closes after every
//! response, so it cannot show reuse.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::*;

const BODY: &str = "{\"data\":{\"version\":\"9.1\",\"release\":\"9.1\",\"repoid\":\"deadbeef\"}}";

#[derive(Clone, Copy)]
enum Behaviour {
    /// Answer every request and keep the connection open.
    KeepAlive,
    /// Answer the first request on a connection, then close without a reply to
    /// the second: a pooled connection pveproxy closed under us.
    DropSecondRequest,
}

struct Server {
    port: u16,
    fp: Fingerprint,
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
}

async fn spawn(behaviour: Behaviour) -> Server {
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
    let connections = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let (c, r) = (connections.clone(), requests.clone());
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            c.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let r = r.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut served = 0;
                loop {
                    let mut got = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    // Bodies in these tests are tiny and arrive with the head;
                    // counting requests is all that is needed.
                    r.fetch_add(1, Ordering::SeqCst);
                    served += 1;
                    if matches!(behaviour, Behaviour::DropSecondRequest) && served == 2 {
                        return;
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{BODY}",
                        BODY.len()
                    );
                    if tls.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Server {
        port,
        fp,
        connections,
        requests,
    }
}

fn client(port: u16, pin: Fingerprint) -> HttpPveClient {
    let url: reqwest::Url = format!("https://127.0.0.1:{port}").parse().unwrap();
    let token = ApiToken::new("root@pam", "concord", Secret::new("placeholder-secret"));
    HttpPveClient::new(url, token, pin, Duration::from_secs(5)).unwrap()
}

#[tokio::test]
async fn sequential_gets_share_one_connection() {
    let s = spawn(Behaviour::KeepAlive).await;
    let c = client(s.port, s.fp);
    for _ in 0..10 {
        c.version().await.unwrap();
    }
    assert_eq!(s.requests.load(Ordering::SeqCst), 10);
    assert_eq!(s.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_new_pin_gets_a_new_verified_connection() {
    let s = spawn(Behaviour::KeepAlive).await;
    let first = client(s.port, s.fp);
    first.version().await.unwrap();
    assert_eq!(s.connections.load(Ordering::SeqCst), 1);

    // The same host reconfigured with a different pin must not ride the old
    // connection: it handshakes again and fails the check.
    let wrong: Fingerprint = "AB".repeat(32).parse().unwrap();
    match client(s.port, wrong).version().await {
        Err(PveError::FingerprintMismatch { .. }) => {}
        other => panic!("expected fingerprint mismatch, got {other:?}"),
    }
    assert_eq!(s.connections.load(Ordering::SeqCst), 2);

    // And a client with the right pin opens its own, verified, connection.
    client(s.port, s.fp).version().await.unwrap();
    assert_eq!(s.connections.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn get_recovers_when_the_pooled_connection_was_closed() {
    let s = spawn(Behaviour::DropSecondRequest).await;
    let c = client(s.port, s.fp);
    c.version().await.unwrap();
    // The second request lands on the pooled connection, which the server
    // drops unanswered; the GET is resent once on a new connection.
    c.version().await.unwrap();
    assert_eq!(s.connections.load(Ordering::SeqCst), 2);
    assert_eq!(s.requests.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn non_get_is_not_retried_on_a_closed_connection() {
    let s = spawn(Behaviour::DropSecondRequest).await;
    let c = client(s.port, s.fp);
    c.version().await.unwrap();
    let r = c
        .request(
            Method::Post,
            "/nodes/pve1/status",
            &[("command", "reboot".into())],
        )
        .await;
    assert!(r.is_err(), "{r:?}");
    // The POST reached the server once and was never resent.
    assert_eq!(s.requests.load(Ordering::SeqCst), 2);
    assert_eq!(s.connections.load(Ordering::SeqCst), 1);
}
