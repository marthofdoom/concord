//! Resolving an image reference against a registry (OCI distribution spec).
//!
//! Registry responses are untrusted. Every digest this module reports was
//! obtained by hashing the bytes it came from; the registry's own
//! `Docker-Content-Digest` header is only cross-checked, never believed.
//! Error values carry no registry-supplied text, so they are safe to print.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::http::{HttpFetch, HttpResponse};
use crate::reference::{Digest, ImageRef, Platform};

/// A manifest or index. Real ones are a few KiB; an index with many
/// attestations is tens of KiB.
pub const MAX_MANIFEST: usize = 4 << 20;
/// An image config blob.
pub const MAX_CONFIG: usize = 4 << 20;
const MAX_TOKEN_BODY: usize = 64 << 10;
const MAX_ERROR_BODY: usize = 64 << 10;

const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OciError {
    #[error("registry unreachable: {0}")]
    Transport(String),
    #[error("registry answered HTTP {status} for {what}")]
    Status { status: u16, what: &'static str },
    #[error("registry requires credentials, and Concord pulls anonymously")]
    Unauthorized,
    #[error("a registry response is over the {limit} byte limit")]
    TooLarge { limit: usize },
    #[error("{what} does not hash to its digest: expected {expected}, got {actual}")]
    DigestMismatch {
        what: &'static str,
        expected: Digest,
        actual: Digest,
    },
    #[error("malformed registry response: {0}")]
    Malformed(&'static str),
    #[error("unsupported registry response: {0}")]
    Unsupported(&'static str),
    #[error("the image has no {0} build")]
    NoPlatform(Platform),
    #[error("several variants match {0}; name one, e.g. linux/arm64/v8")]
    AmbiguousPlatform(Platform),
    #[error("the image's config says it is for another platform than {0}")]
    PlatformMismatch(Platform),
    /// Replay of a fixture that was never recorded.
    #[error("no recorded exchange for this request")]
    NoFixture,
}

/// The fields of an image config that decide how a container made from it
/// behaves. All are untrusted text from the registry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct ImageConfig {
    pub user: String,
    pub working_dir: String,
    pub stop_signal: String,
    pub env: Option<Vec<String>>,
    pub entrypoint: Option<Vec<String>>,
    pub cmd: Option<Vec<String>>,
    /// The paths of `Volumes`: data the image expects to outlive its root
    /// filesystem.
    #[serde(deserialize_with = "volume_paths")]
    pub volumes: Vec<String>,
}

fn volume_paths<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let m: Option<std::collections::BTreeMap<String, serde::de::IgnoredAny>> =
        serde::Deserialize::deserialize(d)?;
    Ok(m.map(|m| m.into_keys().collect()).unwrap_or_default())
}

/// An image reference pinned to the digests it meant when it was resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub reference: ImageRef,
    /// The index (manifest list) digest; `None` for a single-platform image.
    pub index_digest: Option<Digest>,
    pub platform_digest: Digest,
    pub config_digest: Digest,
    pub platform: Platform,
    pub config: ImageConfig,
}

#[async_trait]
pub trait ImageResolver: Send + Sync {
    async fn resolve(&self, image: &ImageRef, platform: &Platform) -> Result<Resolved, OciError>;
}

pub struct RegistryClient {
    fetch: Box<dyn HttpFetch>,
    /// Anonymous pull tokens by (registry, repository). A token is scoped to
    /// one repository, so it is never offered for another.
    tokens: Mutex<HashMap<(String, String), Zeroizing<String>>>,
}

#[derive(Deserialize)]
struct Doc {
    #[serde(rename = "mediaType")]
    media_type: Option<String>,
    manifests: Option<Vec<IndexEntry>>,
    config: Option<Descriptor>,
}

#[derive(Deserialize)]
struct IndexEntry {
    digest: String,
    platform: Option<PlatformDoc>,
}

#[derive(Deserialize)]
struct PlatformDoc {
    os: String,
    architecture: String,
    variant: Option<String>,
}

#[derive(Deserialize)]
struct Descriptor {
    digest: String,
}

#[derive(Deserialize)]
struct ConfigDoc {
    os: Option<String>,
    architecture: Option<String>,
    variant: Option<String>,
    config: Option<ImageConfig>,
}

#[derive(Deserialize)]
struct TokenDoc {
    token: Option<String>,
    access_token: Option<String>,
}

enum Kind {
    Index,
    Manifest,
}

impl RegistryClient {
    pub fn new(fetch: Box<dyn HttpFetch>) -> Self {
        RegistryClient {
            fetch,
            tokens: Mutex::new(HashMap::new()),
        }
    }

    /// GET `/v2/{repository}/{path}` with the anonymous token flow.
    async fn get(
        &self,
        image: &ImageRef,
        path: &str,
        accept: Option<&str>,
        max: usize,
        what: &'static str,
    ) -> Result<HttpResponse, OciError> {
        let url = format!(
            "https://{}/v2/{}/{path}",
            image.api_host(),
            image.repository
        );
        let key = (image.registry.clone(), image.repository.clone());
        let mut retried = false;
        loop {
            let token = self
                .tokens
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&key)
                .cloned();
            let auth = token.as_ref().map(|t| format!("Bearer {}", t.as_str()));
            let mut headers: Vec<(&str, &str)> = Vec::new();
            if let Some(a) = accept {
                headers.push(("accept", a));
            }
            if let Some(a) = &auth {
                headers.push(("authorization", a));
            }
            let resp = self
                .fetch
                .get(&url, &headers, max.max(MAX_ERROR_BODY))
                .await?;
            if resp.status == 401 && !retried {
                retried = true;
                let challenge = resp
                    .header("www-authenticate")
                    .ok_or(OciError::Malformed("401 without a challenge"))?;
                let token = self.fetch_token(image, challenge).await?;
                self.tokens
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(key.clone(), token);
                continue;
            }
            if resp.status == 401 {
                return Err(OciError::Unauthorized);
            }
            if resp.status != 200 {
                return Err(OciError::Status {
                    status: resp.status,
                    what,
                });
            }
            if resp.body.len() > max {
                return Err(OciError::TooLarge { limit: max });
            }
            return Ok(resp);
        }
    }

    async fn fetch_token(
        &self,
        image: &ImageRef,
        challenge: &str,
    ) -> Result<Zeroizing<String>, OciError> {
        let params = parse_challenge(challenge).ok_or(OciError::Unauthorized)?;
        let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        let realm = get("realm").ok_or(OciError::Malformed("challenge without a realm"))?;
        let mut url =
            reqwest::Url::parse(realm).map_err(|_| OciError::Malformed("bad token realm"))?;
        // The realm is registry-chosen; it may be another host, but never
        // plain http and never one that smuggles credentials.
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err(OciError::Malformed("token realm is not a plain https URL"));
        }
        // Refuse realms that name a machine on the local network: IP literals,
        // localhost, .local and single-label names. Residual: a public DNS name
        // that resolves to a private address is not caught without resolving it
        // ourselves; the request is a credential-free GET and the reply is only
        // parsed as a token, which bounds the harm.
        if !realm_host_is_public_name(&url) {
            return Err(OciError::Malformed("token realm is not a public host name"));
        }
        let default_scope = format!("repository:{}:pull", image.repository);
        {
            let mut q = url.query_pairs_mut();
            if let Some(s) = get("service") {
                q.append_pair("service", s);
            }
            q.append_pair("scope", get("scope").unwrap_or(&default_scope));
        }
        let resp = self.fetch.get(url.as_str(), &[], MAX_TOKEN_BODY).await?;
        if resp.status != 200 {
            return Err(OciError::Status {
                status: resp.status,
                what: "token",
            });
        }
        let doc: TokenDoc = serde_json::from_slice(&resp.body)
            .map_err(|_| OciError::Malformed("token response is not JSON"))?;
        let t = doc
            .token
            .or(doc.access_token)
            .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or(OciError::Malformed("token response without a usable token"))?;
        Ok(Zeroizing::new(t))
    }

    /// Fetches the manifest at `reference` (a tag or a digest) and returns its
    /// verified digest, kind and document.
    async fn manifest(
        &self,
        image: &ImageRef,
        reference: &str,
        expected: Option<&Digest>,
        what: &'static str,
    ) -> Result<(Digest, Kind, Doc), OciError> {
        let accept = [OCI_INDEX, DOCKER_LIST, OCI_MANIFEST, DOCKER_MANIFEST].join(", ");
        let resp = self
            .get(
                image,
                &format!("manifests/{reference}"),
                Some(&accept),
                MAX_MANIFEST,
                what,
            )
            .await?;
        let digest = Digest::of(&resp.body);
        if let Some(want) = expected {
            if *want != digest {
                return Err(OciError::DigestMismatch {
                    what,
                    expected: want.clone(),
                    actual: digest,
                });
            }
        }
        // Advisory: if the registry names a different digest than the bytes
        // have, something is wrong with it or with the path to it.
        if let Some(h) = resp.header("docker-content-digest") {
            if h.parse::<Digest>().ok().as_ref() != Some(&digest) {
                return Err(OciError::DigestMismatch {
                    what,
                    expected: h.parse().unwrap_or_else(|_| digest.clone()),
                    actual: digest,
                });
            }
        }
        let doc: Doc = serde_json::from_slice(&resp.body)
            .map_err(|_| OciError::Malformed("manifest is not JSON"))?;
        let header_type = resp
            .header("content-type")
            .map(|c| c.split(';').next().unwrap_or("").trim().to_string());
        let media = doc.media_type.clone().or(header_type);
        let kind = match media.as_deref() {
            Some(OCI_INDEX) | Some(DOCKER_LIST) => Kind::Index,
            Some(OCI_MANIFEST) | Some(DOCKER_MANIFEST) => Kind::Manifest,
            _ => return Err(OciError::Unsupported("manifest media type")),
        };
        Ok((digest, kind, doc))
    }
}

/// `Bearer realm="...",service="...",scope="..."`.
fn parse_challenge(h: &str) -> Option<Vec<(String, String)>> {
    let rest = h
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| h.trim().strip_prefix("bearer "))?;
    let mut out = Vec::new();
    let mut chars = rest.chars().peekable();
    loop {
        while matches!(chars.peek(), Some(',' | ' ')) {
            chars.next();
        }
        let mut name = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' {
                break;
            }
            name.push(c);
            chars.next();
        }
        if chars.next().is_none() {
            break;
        }
        let mut value = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            for c in chars.by_ref() {
                if c == '"' {
                    break;
                }
                value.push(c);
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c == ',' {
                    break;
                }
                value.push(c);
                chars.next();
            }
        }
        out.push((name.trim().to_ascii_lowercase(), value));
    }
    Some(out)
}

/// A requested variant matches the config's, or a config that omits it only
/// where the spec's default applies (arm64 is v8); anything else is a mismatch.
pub(crate) fn variant_ok(want: &Platform, have: Option<&str>) -> bool {
    match (want.variant.as_deref(), have) {
        (None, _) => true,
        (Some(w), Some(h)) => w == h,
        (Some(w), None) => want.architecture == "arm64" && w == "v8",
    }
}

/// `Url::domain` is None for IP literals; the rest must be a dotted name that
/// is not localhost or mDNS.
pub(crate) fn realm_host_is_public_name(url: &reqwest::Url) -> bool {
    let Some(d) = url.domain() else { return false };
    let d = d.trim_end_matches('.').to_ascii_lowercase();
    d.contains('.') && d != "localhost" && !d.ends_with(".localhost") && !d.ends_with(".local")
}

fn pick_platform(entries: &[IndexEntry], want: &Platform) -> Result<Digest, OciError> {
    let matches: Vec<&IndexEntry> = entries
        .iter()
        .filter(|e| {
            e.platform.as_ref().is_some_and(|p| {
                p.os == want.os
                    && p.architecture == want.architecture
                    && (want.variant.is_none() || p.variant == want.variant)
            })
        })
        .collect();
    // With no variant asked for, an entry without one is the exact match;
    // several variants and none exact is a choice only the operator can make.
    let chosen = match matches.as_slice() {
        [] => return Err(OciError::NoPlatform(want.clone())),
        [one] => *one,
        many => {
            let bare: Vec<_> = many
                .iter()
                .filter(|e| e.platform.as_ref().is_some_and(|p| p.variant.is_none()))
                .collect();
            match bare.as_slice() {
                [one] => **one,
                _ => return Err(OciError::AmbiguousPlatform(want.clone())),
            }
        }
    };
    chosen
        .digest
        .parse()
        .map_err(|_| OciError::Malformed("index entry digest"))
}

#[async_trait]
impl ImageResolver for RegistryClient {
    async fn resolve(&self, image: &ImageRef, want: &Platform) -> Result<Resolved, OciError> {
        let reference = match (&image.digest, &image.tag) {
            (Some(d), _) => d.to_string(),
            (None, Some(t)) => t.clone(),
            (None, None) => return Err(OciError::Malformed("reference has no tag or digest")),
        };
        let (top, kind, doc) = self
            .manifest(image, &reference, image.digest.as_ref(), "manifest")
            .await?;
        let (index_digest, platform_digest, platform_doc) = match kind {
            Kind::Manifest => (None, top, doc),
            Kind::Index => {
                let entries = doc
                    .manifests
                    .as_deref()
                    .ok_or(OciError::Malformed("index without manifests"))?;
                let pd = pick_platform(entries, want)?;
                let (d, k, pdoc) = self
                    .manifest(image, &pd.to_string(), Some(&pd), "platform manifest")
                    .await?;
                if !matches!(k, Kind::Manifest) {
                    return Err(OciError::Unsupported("nested index"));
                }
                (Some(top), d, pdoc)
            }
        };
        let config_digest: Digest = platform_doc
            .config
            .ok_or(OciError::Malformed("manifest without a config"))?
            .digest
            .parse()
            .map_err(|_| OciError::Malformed("config digest"))?;
        let blob = self
            .get(
                image,
                &format!("blobs/{config_digest}"),
                None,
                MAX_CONFIG,
                "config blob",
            )
            .await?;
        let actual = Digest::of(&blob.body);
        if actual != config_digest {
            return Err(OciError::DigestMismatch {
                what: "config blob",
                expected: config_digest,
                actual,
            });
        }
        let cfg: ConfigDoc = serde_json::from_slice(&blob.body)
            .map_err(|_| OciError::Malformed("config is not JSON"))?;
        // An index can lie about a platform; the config is what the image is.
        let same = cfg.os.as_deref() == Some(&want.os)
            && cfg.architecture.as_deref() == Some(&want.architecture)
            && variant_ok(want, cfg.variant.as_deref());
        if !same {
            return Err(OciError::PlatformMismatch(want.clone()));
        }
        Ok(Resolved {
            reference: image.clone(),
            index_digest,
            platform_digest,
            config_digest,
            platform: Platform {
                os: want.os.clone(),
                architecture: want.architecture.clone(),
                variant: cfg.variant.or_else(|| want.variant.clone()),
            },
            config: cfg.config.unwrap_or_default(),
        })
    }
}
