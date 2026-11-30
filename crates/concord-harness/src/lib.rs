//! Integration-test harness for the nested PVE test estate (CON-49).
//!
//! Confinement is the feature. [`Confined`] wraps a real [`PveApi`] and lets a
//! request through only if [`Scope::check`] allows it: reads pass, every write
//! must name a scratch node, a VMID in the scratch range and scratch storages
//! only. A refusal is returned as [`PveError::Refused`], logged, and never
//! reaches the network.
//!
//! The suite itself (`tests/nested.rs`) runs only with `CONCORD_IT=1` and
//! `CONCORD_IT_CONFIG` pointing at a config file; see `docs/TESTBED.md`.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod policy;

use std::collections::{BTreeSet, HashSet};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use concord_pve::{
    api_path, ApiToken, Fingerprint, HttpPveClient, Method, PveApi, PveError, Secret,
};
use serde::Deserialize;
use serde_json::Value;

pub use policy::{parse_vmid, segments, Refusal, Scope};

/// The most VMIDs a scratch range may span. A typo that widens the range
/// (9180-91890) is caught here rather than trusted.
pub const MAX_RANGE: u32 = 64;

#[derive(Debug, thiserror::Error)]
pub enum HarnessError {
    #[error("harness config: {0}")]
    Config(String),
    #[error("refusing to start: {0}")]
    NotScratch(String),
    #[error(transparent)]
    Pve(#[from] PveError),
}

fn cfg_err(s: impl Into<String>) -> HarnessError {
    HarnessError::Config(s.into())
}

/// One nested node the harness may talk to.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeEntry {
    pub name: String,
    /// `host:port` of its API.
    pub api: String,
    pub fingerprint: String,
}

/// The harness config file (TOML). Every field is required: there is no
/// default host, range or storage.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessConfig {
    /// Which of `nodes` to connect to.
    pub endpoint: String,
    pub nodes: Vec<NodeEntry>,
    /// One line, `USER@REALM!TOKENID=SECRET`; must be yours and mode 0600.
    pub token_file: PathBuf,
    pub vmid_first: u32,
    pub vmid_last: u32,
    pub storages: Vec<String>,
    pub pool: String,
    /// Names the harness owns (templates) start with this.
    pub name_prefix: String,
    /// An LXC template volume id on a scratch storage, for the lifecycle test.
    pub template: String,
}

fn ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !s.starts_with('-')
}

impl HarnessConfig {
    pub fn load(path: &Path) -> Result<Self, HarnessError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| cfg_err(format!("cannot read {}: {e}", path.display())))?;
        let cfg: HarnessConfig = toml::from_str(&text).map_err(|e| cfg_err(e.to_string()))?;
        cfg.scope()?;
        Ok(cfg)
    }

    /// The confinement, validated. Refuses ranges that are empty, wider than
    /// [`MAX_RANGE`] or below 100, and storages, pool or prefix that are not
    /// plain identifiers.
    pub fn scope(&self) -> Result<Scope, HarnessError> {
        if self.nodes.is_empty() {
            return Err(cfg_err("no nodes configured"));
        }
        let mut nodes = BTreeSet::new();
        for n in &self.nodes {
            if !ident(&n.name) || !nodes.insert(n.name.clone()) {
                return Err(cfg_err(format!("bad or repeated node name {:?}", n.name)));
            }
        }
        if !nodes.contains(&self.endpoint) {
            return Err(cfg_err("endpoint is not one of the configured nodes"));
        }
        let (a, b) = (self.vmid_first, self.vmid_last);
        if a < 100 || a > b || b - a >= MAX_RANGE {
            return Err(cfg_err(format!(
                "VMID range {a}-{b} must be at least 100 and span 1 to {MAX_RANGE}"
            )));
        }
        if self.storages.is_empty() || !self.storages.iter().all(|s| ident(s)) {
            return Err(cfg_err("storages must be a non-empty list of storage ids"));
        }
        if !ident(&self.pool) || !ident(&self.name_prefix) {
            return Err(cfg_err("pool and name_prefix must be plain identifiers"));
        }
        let scope = Scope {
            nodes,
            vmids: a..=b,
            storages: self.storages.iter().cloned().collect(),
            pool: self.pool.clone(),
            prefix: self.name_prefix.clone(),
        };
        // The template must itself pass the guard as an ostemplate.
        scope
            .check(
                Method::Post,
                &format!("/nodes/{}/lxc", self.endpoint),
                &[
                    ("vmid", a.to_string()),
                    ("ostemplate", self.template.clone()),
                ],
                &HashSet::new(),
            )
            .map_err(|e| cfg_err(format!("template: {e}")))?;
        Ok(scope)
    }

    fn endpoint_entry(&self) -> Result<&NodeEntry, HarnessError> {
        self.nodes
            .iter()
            .find(|n| n.name == self.endpoint)
            .ok_or_else(|| cfg_err("endpoint is not one of the configured nodes"))
    }
}

fn read_token(path: &Path) -> Result<ApiToken, HarnessError> {
    let meta = std::fs::metadata(path)
        .map_err(|e| cfg_err(format!("token file {}: {e}", path.display())))?;
    // /proc/self is owned by this process's effective uid: the owner check
    // without a libc dependency for geteuid.
    let me = std::fs::metadata("/proc/self").map(|m| m.uid()).ok();
    if !meta.is_file() || Some(meta.uid()) != me || meta.permissions().mode() & 0o077 != 0 {
        return Err(cfg_err(
            "token file must be a regular file you own with mode 0600",
        ));
    }
    let line = std::fs::read_to_string(path).map_err(|e| cfg_err(format!("token file: {e}")))?;
    let (id, secret) = line
        .trim_end()
        .split_once('=')
        .ok_or_else(|| cfg_err("token file must hold USER@REALM!TOKENID=SECRET"))?;
    let (user, token_id) = ApiToken::parse_full_id(id)?;
    Ok(ApiToken::new(user, token_id, Secret::new(secret)))
}

/// A [`PveApi`] that sends only what its [`Scope`] allows.
///
/// There is deliberately no way to reach the wrapped client: no accessor, no
/// public field, no public constructor. [`connect`] is the only public way to
/// get one, so code holding a `Confined` can only send through the guard.
/// (Code that reads the token file and builds its own client is outside what
/// an in-process guard can stop; the PVE ACLs are the line there.)
///
/// ```
/// fn sent<A: concord_pve::PveApi>(h: &concord_harness::Confined<A>) -> usize {
///     h.forwarded()
/// }
/// ```
///
/// None of these compile: the wrapped client cannot be borrowed...
///
/// ```compile_fail,E0599
/// fn raw<A: concord_pve::PveApi>(h: &concord_harness::Confined<A>) -> &A {
///     h.inner()
/// }
/// ```
///
/// ```compile_fail,E0616
/// fn raw<A: concord_pve::PveApi>(h: &concord_harness::Confined<A>) -> &A {
///     &h.inner
/// }
/// ```
///
/// ...and a guard cannot be built around a client outside this crate.
///
/// ```compile_fail,E0624
/// fn wrap<A: concord_pve::PveApi>(
///     a: A,
///     s: concord_harness::Scope,
/// ) -> concord_harness::Confined<A> {
///     concord_harness::Confined::new(a, s)
/// }
/// ```
pub struct Confined<A> {
    inner: A,
    /// Requests handed to `inner`: what tests use to show a refusal never
    /// reached the network.
    forwarded: AtomicUsize,
    scope: Scope,
    /// UPIDs returned by writes this wrapper let through: the only tasks it
    /// may stop.
    started: Mutex<HashSet<String>>,
    refusals: Mutex<Vec<Refusal>>,
}

impl<A: PveApi> Confined<A> {
    pub(crate) fn new(inner: A, scope: Scope) -> Self {
        Confined {
            inner,
            forwarded: AtomicUsize::new(0),
            scope,
            started: Mutex::default(),
            refusals: Mutex::default(),
        }
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// How many requests passed the check and were handed to the client.
    pub fn forwarded(&self) -> usize {
        self.forwarded.load(Ordering::SeqCst)
    }

    /// Every refusal so far, oldest first.
    pub fn refusals(&self) -> Vec<Refusal> {
        lock(&self.refusals).clone()
    }

    /// The check alone, without sending.
    pub fn check(
        &self,
        method: Method,
        path: &str,
        params: &[(&str, String)],
    ) -> Result<(), Refusal> {
        let started = lock(&self.started).clone();
        self.scope.check(method, path, params, &started)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

#[async_trait]
impl<A: PveApi> PveApi for Confined<A> {
    async fn request(
        &self,
        method: Method,
        path: &str,
        params: &[(&str, String)],
    ) -> Result<Value, PveError> {
        if let Err(r) = self.check(method, path, params) {
            tracing::warn!(method = method.as_str(), path, refusal = %r, "harness refused request");
            lock(&self.refusals).push(r.clone());
            return Err(PveError::Refused(r.to_string()));
        }
        self.forwarded.fetch_add(1, Ordering::SeqCst);
        let out = self.inner.request(method, path, params).await?;
        if method != Method::Get {
            if let Value::String(s) = &out {
                if s.starts_with("UPID:") {
                    lock(&self.started).insert(s.clone());
                }
            }
        }
        Ok(out)
    }
}

/// Connects to the configured endpoint and proves it is a scratch node
/// before handing out the guarded client: the host must call itself by the
/// configured name, every node it reports must be configured, and its CPU
/// must report the `hypervisor` flag (it is a VM, so not a bare-metal host).
pub async fn connect(cfg: &HarnessConfig) -> Result<Confined<HttpPveClient>, HarnessError> {
    let scope = cfg.scope()?;
    let entry = cfg.endpoint_entry()?;
    let fp: Fingerprint = entry.fingerprint.parse()?;
    let url = url::Url::parse(&format!("https://{}", entry.api))
        .map_err(|e| cfg_err(format!("node {} api: {e}", entry.name)))?;
    if url.path() != "/" || url.host_str().is_none() {
        return Err(cfg_err("node api must be host:port"));
    }
    let token = read_token(&cfg.token_file)?;
    let client = HttpPveClient::new(url, token, fp, Duration::from_secs(30))?;
    let h = Confined::new(client, scope);

    let nodes = h.nodes().await?;
    if !nodes.iter().any(|n| n.node == cfg.endpoint) {
        return Err(HarnessError::NotScratch(format!(
            "the host at the endpoint does not report a node named {:?}",
            cfg.endpoint
        )));
    }
    if let Some(n) = nodes.iter().find(|n| !h.scope.nodes.contains(&n.node)) {
        return Err(HarnessError::NotScratch(format!(
            "the host reports node {:?}, which is not configured",
            n.node
        )));
    }
    let status = h
        .request(
            Method::Get,
            &api_path(&["nodes", &cfg.endpoint, "status"])?,
            &[],
        )
        .await?;
    let flags = status
        .pointer("/cpuinfo/flags")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !flags.split_whitespace().any(|f| f == "hypervisor") {
        return Err(HarnessError::NotScratch(
            "the endpoint's CPU does not report the hypervisor flag; it is not a nested node"
                .into(),
        ));
    }
    Ok(h)
}

#[cfg(test)]
mod tests;
