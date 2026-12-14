//! Integration-test harness for the nested PVE test estate (CON-49).
//!
//! Confinement is the feature. [`Confined`] wraps a real [`PveApi`] and lets a
//! request through only if [`Scope::check`] allows it: reads pass, every write
//! must name a scratch node, a VMID in the scratch range and scratch storages
//! only. A refusal is returned as [`PveError::Refused`], logged, and never
//! reaches the network.
//!
//! One write leaves the node: `remote_migrate`, allowed only towards the
//! configured `[migrate_target]` (see [`MigrateTarget`]). Its
//! `target-endpoint` parameter carries the target token's secret, so that
//! route refuses with fixed text and never repeats a parameter value.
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

pub use policy::{parse_vmid, segments, Refusal, RemoteTarget, Scope};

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

/// The harness config file (TOML). Every field but `migrate_target` is
/// required: there is no default host, range or storage.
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
    /// Where `remote_migrate` may send a scratch guest. Without it every
    /// `remote_migrate` is refused.
    #[serde(default)]
    pub migrate_target: Option<MigrateTarget>,
}

/// The one node a `remote_migrate` may target, and the scratch token it is
/// reached with. [`connect`] proves this node a scratch node as well.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrateTarget {
    /// One of `nodes`, and not the endpoint.
    pub node: String,
    /// That node's scratch token, one line `USER@REALM!TOKENID=SECRET`; must
    /// be yours and mode 0600.
    pub token_file: PathBuf,
    /// The `USER@REALM!TOKENID` the token file must hold. The guard compares
    /// it without reading the file.
    pub token_id: String,
    /// The bridge on the target that every source bridge is mapped to.
    pub bridge: String,
    /// The node's scratch token for the harness's own calls there (making,
    /// checking and cleaning up scratch guests), when `token_file` holds
    /// another token: the migration token `deploy.sh --enroll` makes, which
    /// is what a real target is reached with and is no scratch token. Same
    /// shape and rules as `token_file`; without it `token_file` is both.
    #[serde(default)]
    pub side_token_file: Option<PathBuf>,
}

/// A `target-endpoint` value for the configured migrate target. It holds the
/// target token's secret, so it prints as `<redacted>` and gives the string
/// up only through [`RemoteEndpoint::param`].
pub struct RemoteEndpoint {
    param: String,
    secret: String,
}

impl RemoteEndpoint {
    /// The value for `remote_migrate`'s `target-endpoint` parameter. Pass it
    /// to the request and nowhere else.
    pub fn param(&self) -> String {
        self.param.clone()
    }

    /// Whether `text` repeats the token secret: how a caller checks what PVE
    /// wrote (a task log, an exit status) before printing it.
    pub fn secret_in(&self, text: &str) -> bool {
        text.contains(&self.secret)
    }
}

impl std::fmt::Debug for RemoteEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RemoteEndpoint(<redacted>)")
    }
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
            remote: self.remote_target()?,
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

    fn entry(&self, node: &str) -> Result<&NodeEntry, HarnessError> {
        self.nodes
            .iter()
            .find(|n| n.name == node)
            .ok_or_else(|| cfg_err(format!("{node:?} is not one of the configured nodes")))
    }

    /// `[migrate_target]` as the guard needs it: the target node's address
    /// and certificate from `nodes`, the token id and the bridge.
    fn remote_target(&self) -> Result<Option<RemoteTarget>, HarnessError> {
        let Some(t) = &self.migrate_target else {
            return Ok(None);
        };
        if t.node == self.endpoint {
            return Err(cfg_err("migrate_target.node must not be the endpoint"));
        }
        let entry = self.entry(&t.node)?;
        // `HOST:PORT` with a plain name or IPv4 address: the guard compares
        // the host as text, so there must be one way to write it.
        let (host, port) = entry
            .api
            .rsplit_once(':')
            .and_then(|(h, p)| Some((h, parse_vmid(p).and_then(|p| u16::try_from(p).ok())?)))
            .filter(|(h, _)| {
                !h.is_empty()
                    && h.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            })
            .ok_or_else(|| {
                cfg_err("migrate_target: the node's api must be HOST:PORT (a name or IPv4 address)")
            })?;
        let fingerprint: Fingerprint = entry.fingerprint.parse()?;
        ApiToken::parse_full_id(&t.token_id)?;
        if !ident(&t.bridge) {
            return Err(cfg_err("migrate_target.bridge must be a plain identifier"));
        }
        Ok(Some(RemoteTarget {
            host: host.to_string(),
            port,
            fingerprint: fingerprint.to_string(),
            token_id: t.token_id.clone(),
            bridge: t.bridge.clone(),
        }))
    }

    /// The `target-endpoint` for the configured migrate target, built from
    /// its token file. The file must hold the configured `token_id`.
    pub fn remote_endpoint(&self) -> Result<RemoteEndpoint, HarnessError> {
        let (t, target) = match (&self.migrate_target, self.remote_target()?) {
            (Some(t), Some(target)) => (t, target),
            _ => return Err(cfg_err("no [migrate_target] is configured")),
        };
        let (id, secret) = read_token_line(&t.token_file)?;
        if id != target.token_id {
            return Err(cfg_err(
                "migrate_target.token_file does not hold the token named by migrate_target.token_id",
            ));
        }
        Ok(RemoteEndpoint {
            param: format!(
                "host={},port={},fingerprint={},apitoken=PVEAPIToken={id}={secret}",
                target.host, target.port, target.fingerprint
            ),
            secret,
        })
    }

    /// This config as seen from the migrate target: the same scope, with the
    /// target node as the endpoint and its token, and no migrate target of
    /// its own. [`connect`] it to check on, and clean up, what a
    /// `remote_migrate` delivered.
    pub fn migrate_target_side(&self) -> Result<HarnessConfig, HarnessError> {
        let t = self
            .migrate_target
            .as_ref()
            .ok_or_else(|| cfg_err("no [migrate_target] is configured"))?;
        let side = HarnessConfig {
            endpoint: t.node.clone(),
            token_file: t
                .side_token_file
                .clone()
                .unwrap_or_else(|| t.token_file.clone()),
            migrate_target: None,
            ..self.clone()
        };
        side.scope()?;
        Ok(side)
    }
}

/// `(USER@REALM!TOKENID, SECRET)` from a token file that is a regular file
/// owned by this user with mode 0600.
fn read_token_line(path: &Path) -> Result<(String, String), HarnessError> {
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
    ApiToken::parse_full_id(id)?;
    // PVE generates UUID secrets. Anything else is refused here, without
    // being repeated, before it can become part of a property string.
    if secret.is_empty() || !secret.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(cfg_err("token file: the secret is not a PVE token secret"));
    }
    Ok((id.to_string(), secret.to_string()))
}

fn read_token(path: &Path) -> Result<ApiToken, HarnessError> {
    let (id, secret) = read_token_line(path)?;
    let (user, token_id) = ApiToken::parse_full_id(&id)?;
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

/// An error for a request that carried a `target-endpoint`, safe to print:
/// if PVE or the transport repeated the token secret anywhere in it, the
/// whole error is replaced. Nothing PVE 9.2 sends was seen to do this; the
/// check is there because the caller will log whatever comes back.
fn withhold_secret(e: PveError, params: &[(&str, String)]) -> PveError {
    let secret = params
        .iter()
        .find(|(k, _)| *k == "target-endpoint")
        .and_then(|(_, v)| policy::endpoint_secret(v));
    match secret {
        // The guard let only hex digits and dashes through as a secret, so
        // neither rendering can have escaped it out of sight.
        Some(s) if format!("{e} {e:?}").contains(s) => PveError::Transport(
            "the error repeated the target token's secret and is withheld".into(),
        ),
        _ => e,
    }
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
        let out = match self.inner.request(method, path, params).await {
            Ok(out) => out,
            Err(e) => return Err(withhold_secret(e, params)),
        };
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
///
/// With a `[migrate_target]`, that node goes through the same proof with its
/// own token first: a guest is never allowed to leave for a host that has
/// not shown itself to be a nested node.
pub async fn connect(cfg: &HarnessConfig) -> Result<Confined<HttpPveClient>, HarnessError> {
    if cfg.migrate_target.is_some() {
        // Also checks that the token file holds the configured token id.
        cfg.remote_endpoint()?;
        connect_one(&cfg.migrate_target_side()?).await?;
    }
    connect_one(cfg).await
}

async fn connect_one(cfg: &HarnessConfig) -> Result<Confined<HttpPveClient>, HarnessError> {
    let scope = cfg.scope()?;
    let entry = cfg.entry(&cfg.endpoint)?;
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
