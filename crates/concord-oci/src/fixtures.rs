//! Recorded registry exchanges, and their replay.
//!
//! Layout of a fixture directory: `exchanges.json` (the requests and the
//! status and chosen headers of their responses) and `bodies/<sha256>` (the
//! response bytes, unmodified, so the digests in them still verify). Bearer
//! tokens are replaced on the way in; replay accepts any.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::http::{HttpFetch, HttpResponse};
use crate::reference::Digest;
use crate::registry::OciError;

/// Headers worth keeping: the rest is CDN and rate-limit noise.
const KEPT_HEADERS: [&str; 3] = ["content-type", "docker-content-digest", "www-authenticate"];
pub const PLACEHOLDER_TOKEN: &str = "fixture-token";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Exchange {
    pub url: String,
    pub accept: Option<String>,
    pub authorized: bool,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// File name under `bodies/`.
    pub body: String,
}

#[derive(Clone, Default)]
pub struct FixtureSet {
    pub exchanges: Vec<Exchange>,
    pub bodies: HashMap<String, Vec<u8>>,
}

impl FixtureSet {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let list = fs::read(dir.join("exchanges.json")).map_err(|e| e.to_string())?;
        let exchanges: Vec<Exchange> = serde_json::from_slice(&list).map_err(|e| e.to_string())?;
        let mut bodies = HashMap::new();
        for e in &exchanges {
            if !bodies.contains_key(&e.body) {
                let b = fs::read(dir.join("bodies").join(&e.body)).map_err(|e| e.to_string())?;
                bodies.insert(e.body.clone(), b);
            }
        }
        Ok(FixtureSet { exchanges, bodies })
    }

    pub fn write(&self, dir: &Path) -> Result<(), String> {
        fs::create_dir_all(dir.join("bodies")).map_err(|e| e.to_string())?;
        for (name, b) in &self.bodies {
            fs::write(dir.join("bodies").join(name), b).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_vec_pretty(&self.exchanges).map_err(|e| e.to_string())?;
        fs::write(dir.join("exchanges.json"), json).map_err(|e| e.to_string())
    }
}

fn header<'a>(headers: &'a [(&str, &str)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| *v)
}

pub struct ReplayFetch(pub FixtureSet);

#[async_trait]
impl HttpFetch for ReplayFetch {
    async fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max_body: usize,
    ) -> Result<HttpResponse, OciError> {
        let accept = header(headers, "accept");
        let authorized = header(headers, "authorization").is_some();
        let ex = self
            .0
            .exchanges
            .iter()
            .find(|e| e.url == url && e.accept.as_deref() == accept && e.authorized == authorized)
            .ok_or(OciError::NoFixture)?;
        let body = self.0.bodies.get(&ex.body).cloned().unwrap_or_default();
        if body.len() > max_body {
            return Err(OciError::TooLarge { limit: max_body });
        }
        Ok(HttpResponse {
            status: ex.status,
            headers: ex.headers.clone(),
            body,
        })
    }
}

/// Wraps a real fetcher and keeps what it saw.
pub struct RecordingFetch<F> {
    inner: F,
    seen: Mutex<FixtureSet>,
}

impl<F: HttpFetch> RecordingFetch<F> {
    pub fn new(inner: F) -> Self {
        RecordingFetch {
            inner,
            seen: Mutex::new(FixtureSet::default()),
        }
    }

    pub fn snapshot(&self) -> FixtureSet {
        self.seen.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

#[async_trait]
impl<F: HttpFetch> HttpFetch for std::sync::Arc<F> {
    async fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max_body: usize,
    ) -> Result<HttpResponse, OciError> {
        (**self).get(url, headers, max_body).await
    }
}

/// A token response with its token replaced; any other body is returned as is.
fn scrub(body: Vec<u8>) -> Vec<u8> {
    let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return body;
    };
    let mut changed = false;
    if let Some(o) = v.as_object_mut() {
        for k in ["token", "access_token", "refresh_token"] {
            if o.contains_key(k) {
                o.insert(k.into(), PLACEHOLDER_TOKEN.into());
                changed = true;
            }
        }
    }
    if changed {
        serde_json::to_vec(&v).unwrap_or(body)
    } else {
        body
    }
}

#[async_trait]
impl<F: HttpFetch> HttpFetch for RecordingFetch<F> {
    async fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max_body: usize,
    ) -> Result<HttpResponse, OciError> {
        let resp = self.inner.get(url, headers, max_body).await?;
        let stored = scrub(resp.body.clone());
        let name = Digest::of(&stored).hex().to_string();
        let ex = Exchange {
            url: url.to_string(),
            accept: header(headers, "accept").map(str::to_string),
            authorized: header(headers, "authorization").is_some(),
            status: resp.status,
            headers: resp
                .headers
                .iter()
                .filter(|(k, _)| KEPT_HEADERS.contains(&k.as_str()))
                .cloned()
                .collect(),
            body: name.clone(),
        };
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        seen.bodies.insert(name, stored);
        if !seen
            .exchanges
            .iter()
            .any(|e| e.url == ex.url && e.accept == ex.accept && e.authorized == ex.authorized)
        {
            seen.exchanges.push(ex);
        }
        Ok(resp)
    }
}
