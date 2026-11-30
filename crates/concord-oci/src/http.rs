//! The one thing the registry client needs from the network: a bounded GET.

use std::time::Duration;

use async_trait::async_trait;

use crate::registry::OciError;

/// A response whose body has already been read within a size limit.
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    /// Names lower-cased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Behind a trait so tests replay recorded exchanges (see `fixtures`) and the
/// token flow above it is exercised for real.
#[async_trait]
pub trait HttpFetch: Send + Sync {
    /// GET `url` (https only), following redirects itself. A body over
    /// `max_body` is an error, not a truncation: a cut-off manifest would hash
    /// to nothing anyone asked for.
    async fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max_body: usize,
    ) -> Result<HttpResponse, OciError>;
}

const MAX_REDIRECTS: usize = 5;

/// The real client: webpki roots, https only, no PVE pinning.
pub struct ReqwestFetch {
    client: reqwest::Client,
}

impl ReqwestFetch {
    pub fn new() -> Result<Self, OciError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .https_only(true)
            // Followed by hand below: a blob redirect goes to another host,
            // and the bearer token must not follow it there.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .user_agent(concat!("concord/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| OciError::Transport(e.without_url().to_string()))?;
        Ok(ReqwestFetch { client })
    }
}

#[async_trait]
impl HttpFetch for ReqwestFetch {
    async fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max_body: usize,
    ) -> Result<HttpResponse, OciError> {
        let transport = |e: reqwest::Error| OciError::Transport(chain(&e.without_url()));
        let mut url = reqwest::Url::parse(url).map_err(|_| OciError::Malformed("bad URL"))?;
        let mut send_auth = true;
        for _ in 0..=MAX_REDIRECTS {
            let mut req = self.client.get(url.clone());
            for (k, v) in headers {
                if !send_auth && k.eq_ignore_ascii_case("authorization") {
                    continue;
                }
                req = req.header(*k, *v);
            }
            let mut resp = req.send().await.map_err(transport)?;
            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let next = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|l| url.join(l).ok())
                    .ok_or(OciError::Malformed("redirect without a usable Location"))?;
                if next.scheme() != "https" {
                    return Err(OciError::Malformed("redirect to a non-https URL"));
                }
                if next.host_str() != url.host_str() {
                    send_auth = false;
                }
                url = next;
                continue;
            }
            let hdrs = resp
                .headers()
                .iter()
                .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
                .collect();
            if resp.content_length().is_some_and(|n| n > max_body as u64) {
                return Err(OciError::TooLarge { limit: max_body });
            }
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(transport)? {
                if body.len() + chunk.len() > max_body {
                    return Err(OciError::TooLarge { limit: max_body });
                }
                body.extend_from_slice(&chunk);
            }
            return Ok(HttpResponse {
                status,
                headers: hdrs,
                body,
            });
        }
        Err(OciError::Malformed("too many redirects"))
    }
}

fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}
