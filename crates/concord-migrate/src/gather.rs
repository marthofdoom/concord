//! The reads a preflight makes, all of them GET. Each answer is kept as a
//! `Result` so that a read that failed becomes a failed *check* with the
//! reason, not a failed preflight: the operator sees every problem at once.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use concord_core::agent::{HostFacts, PathCheck};
use concord_core::GuestKind;
use concord_pve::{
    api_path, GuestRunState, Method, NetworkIface, NodeStatusInfo, Permissions, PveApi, PveError,
    StorageInfo,
};
use serde::Deserialize;
use serde_json::{Map, Value};

/// What a host agent answered to a path check, apart from the path itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentFault {
    /// 422: the agent refuses the path (a symlink, outside what it serves).
    NotUsable(String),
    /// 404: the agent has no such guest or mount. The route reads the
    /// guest's config on the agent's own host, so the target's agent cannot
    /// answer for a guest that is not there yet.
    Unknown(String),
    /// Anything else: unreachable, a 5xx, an unreadable answer.
    Failed(String),
}

/// The two host-agent routes a preflight uses, behind a trait so tests need
/// no agent and the server can wrap its HTTP client.
#[async_trait]
pub trait HostAgent: Send + Sync {
    async fn host_report(&self) -> Result<HostFacts, String>;
    async fn path_check(&self, vmid: u32, index: u16) -> Result<PathCheck, AgentFault>;
}

/// One host as a preflight sees it.
#[derive(Clone)]
pub struct Endpoint {
    /// Concord's name for the host.
    pub host: String,
    /// The PVE node name.
    pub node: String,
    /// The inventory's read-only client: every read except permissions.
    pub api: Arc<dyn PveApi>,
    /// The migration token's client, for permission checks and for re-reading
    /// a config the read-only token cannot see; `Err` says why there is none.
    pub migrate: Result<Arc<dyn PveApi>, String>,
    pub agent: Option<Arc<dyn HostAgent>>,
    /// The host's API address when the configuration gives it as a literal IP.
    pub api_ip: Option<IpAddr>,
}

pub type Read<T> = Result<T, String>;

fn text(e: PveError) -> String {
    e.to_string()
}

/// A guest's status, whichever kind it is.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GuestState {
    pub running: bool,
    pub lock: Option<String>,
    pub ha: bool,
    pub maxmem: Option<u64>,
    pub running_machine: Option<String>,
    pub running_qemu: Option<String>,
}

pub async fn guest_state(
    api: &dyn PveApi,
    node: &str,
    kind: GuestKind,
    vmid: u32,
) -> Read<GuestState> {
    match kind {
        GuestKind::Qemu => {
            let s = api.qemu_status(node, vmid).await.map_err(text)?;
            Ok(GuestState {
                running: s.status == GuestRunState::Running,
                lock: s.lock,
                ha: s.ha.and_then(|h| h.managed).unwrap_or(false),
                maxmem: s.maxmem,
                running_machine: s.running_machine,
                running_qemu: s.running_qemu,
            })
        }
        GuestKind::Lxc => {
            let s = api.lxc_status(node, vmid).await.map_err(text)?;
            Ok(GuestState {
                running: s.status == GuestRunState::Running,
                lock: s.lock,
                ha: s.ha.and_then(|h| h.managed).unwrap_or(false),
                maxmem: s.maxmem,
                running_machine: None,
                running_qemu: None,
            })
        }
    }
}

fn segment(kind: GuestKind) -> &'static str {
    match kind {
        GuestKind::Qemu => "qemu",
        GuestKind::Lxc => "lxc",
    }
}

/// `GET /nodes/{n}/{qemu,lxc}/{vmid}/config`: the whole object, unfiltered.
pub async fn raw_config(
    api: &dyn PveApi,
    node: &str,
    kind: GuestKind,
    vmid: u32,
) -> Read<Map<String, Value>> {
    let path =
        api_path(&["nodes", node, segment(kind), &vmid.to_string(), "config"]).map_err(text)?;
    match api.request(Method::Get, &path, &[]).await.map_err(text)? {
        Value::Object(m) => Ok(m),
        _ => Err("the config is not an object".into()),
    }
}

/// The names of the guest's snapshots, `current` left out.
pub async fn snapshots(
    api: &dyn PveApi,
    node: &str,
    kind: GuestKind,
    vmid: u32,
) -> Read<Vec<String>> {
    let path =
        api_path(&["nodes", node, segment(kind), &vmid.to_string(), "snapshot"]).map_err(text)?;
    let v = api.request(Method::Get, &path, &[]).await.map_err(text)?;
    #[derive(Deserialize)]
    struct S {
        name: String,
    }
    let all: Vec<S> = serde_json::from_value(v).map_err(|e| e.to_string())?;
    Ok(all
        .into_iter()
        .map(|s| s.name)
        .filter(|n| n != "current")
        .collect())
}

/// One item of `GET /nodes/{n}/storage/{s}/content`.
#[derive(Clone, Debug, Deserialize)]
pub struct Content {
    pub volid: String,
    pub size: Option<u64>,
}

pub async fn storage_content(
    api: &dyn PveApi,
    node: &str,
    storage: &str,
    vmid: u32,
) -> Read<Vec<Content>> {
    let path = api_path(&["nodes", node, "storage", storage, "content"]).map_err(text)?;
    let params = [("vmid", vmid.to_string())];
    let v = api
        .request(Method::Get, &path, &params)
        .await
        .map_err(text)?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// `GET /nodes/{n}/network`: every interface, for addresses.
pub async fn interfaces(api: &dyn PveApi, node: &str) -> Read<Vec<NetworkIface>> {
    let path = api_path(&["nodes", node, "network"]).map_err(text)?;
    let v = api.request(Method::Get, &path, &[]).await.map_err(text)?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// One machine type the node's QEMU can run.
#[derive(Clone, Debug, Deserialize)]
pub struct Machine {
    #[serde(rename = "type")]
    pub kind: String,
    pub version: String,
}

pub async fn machines(api: &dyn PveApi, node: &str) -> Read<Vec<Machine>> {
    let path = api_path(&["nodes", node, "capabilities", "qemu", "machines"]).map_err(text)?;
    let v = api.request(Method::Get, &path, &[]).await.map_err(text)?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// `GET /cluster/firewall/options` `enable`. `None` when it cannot be read
/// (it needs Sys.Audit on `/`); a preflight then makes no claim about it.
pub async fn cluster_firewall(api: &dyn PveApi) -> Option<bool> {
    let v = api
        .request(Method::Get, "/cluster/firewall/options", &[])
        .await
        .ok()?;
    // Absent means the default, which is off.
    let on = match v.get("enable") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        Some(Value::String(s)) => s == "1",
        Some(_) => return None,
    };
    Some(on)
}

/// Whether `vmid` is free on the host: `GET /cluster/nextid?vmid=`. PVE
/// answers 400 when it is taken, in both guest kinds at once.
pub async fn vmid_free(api: &dyn PveApi, vmid: u32) -> Read<bool> {
    let params = [("vmid", vmid.to_string())];
    match api.request(Method::Get, "/cluster/nextid", &params).await {
        Ok(_) => Ok(true),
        Err(PveError::Http {
            status: 400,
            message,
            ..
        }) if message.contains("already exists") || message.contains("in use") => Ok(false),
        // The 400 carries the reason in `errors` as well.
        Err(PveError::Http {
            status: 400,
            errors: Some(e),
            ..
        }) if e.to_string().contains("already exists") => Ok(false),
        Err(e) => Err(text(e)),
    }
}

/// `GET /access/permissions?path=` as the migration token sees it.
pub async fn permissions(api: &dyn PveApi, path: &str) -> Read<Permissions> {
    api.permissions(Some(path)).await.map_err(text)
}

/// The SDN zone a vnet belongs to, for its ACL path. `None` when it cannot be
/// read.
pub async fn vnet_zone(api: &dyn PveApi, vnet: &str) -> Option<String> {
    let path = api_path(&["cluster", "sdn", "vnets", vnet]).ok()?;
    let v = api.request(Method::Get, &path, &[]).await.ok()?;
    v.get("zone")?.as_str().map(str::to_string)
}

/// Everything read from one side of the move.
pub struct Side {
    pub node: Read<NodeStatusInfo>,
    pub storages: Read<Vec<StorageInfo>>,
    pub bridges: Read<Vec<NetworkIface>>,
    pub interfaces: Read<Vec<NetworkIface>>,
    pub firewall: Option<bool>,
    pub host_report: Read<HostFacts>,
}

pub async fn side(e: &Endpoint) -> Side {
    let api = e.api.as_ref();
    let (node, storages, bridges, interfaces, firewall) = tokio::join!(
        async { api.node_status(&e.node).await.map_err(text) },
        async { api.node_storages(&e.node).await.map_err(text) },
        async { api.node_bridges(&e.node).await.map_err(text) },
        interfaces(api, &e.node),
        cluster_firewall(api),
    );
    let host_report = match &e.agent {
        Some(a) => a.host_report().await,
        None => Err("no host agent is configured".into()),
    };
    Side {
        node,
        storages,
        bridges,
        interfaces,
        firewall,
        host_report,
    }
}

/// Content listings of the source storages the guest uses, by storage.
pub async fn contents(
    api: &dyn PveApi,
    node: &str,
    storages: &[String],
    vmid: u32,
) -> BTreeMap<String, Read<Vec<Content>>> {
    let mut out = BTreeMap::new();
    for s in storages {
        out.insert(s.clone(), storage_content(api, node, s, vmid).await);
    }
    out
}
