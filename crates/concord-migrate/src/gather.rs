//! The reads a preflight makes, all of them GET. Each answer is kept as a
//! `Result` so that a read that failed becomes a failed *check* with the
//! reason, not a failed preflight: the operator sees every problem at once.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use concord_core::agent::{HostFacts, MountLine, MountVerdict, MoveExpect, MoveRecord, PathCheck};
use concord_core::GuestKind;
use concord_pve::{
    api_path, GuestRunState, Method, NetworkIface, NodeStatusInfo, Permissions, PveApi, PveError,
    StorageInfo,
};
use serde::Deserialize;
use serde_json::{Map, Value};

/// What a host agent answered, when it was not what was asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentFault {
    /// 422: the agent refuses (a symlinked path, a mount it would not add).
    NotUsable(String),
    /// 404: the agent has no such guest, mount or move; or it is older than
    /// the route. The path route reads the guest's config on the agent's own
    /// host, so the target's agent cannot answer it for a guest that is not
    /// there yet.
    Unknown(String),
    /// 409: the guest is not in the state the call needs (locked, running, a
    /// task under way). Asking again later may be answered differently.
    Conflict(String),
    /// Anything else: unreachable, a 5xx, an unreadable answer.
    Failed(String),
}

impl std::fmt::Display for AgentFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentFault::NotUsable(m)
            | AgentFault::Unknown(m)
            | AgentFault::Conflict(m)
            | AgentFault::Failed(m) => f.write_str(m),
        }
    }
}

/// The host agent as a preflight and a move use it, behind a trait so tests
/// need no agent and the server can wrap its HTTP client. The move calls are
/// the agent's `/v1/migrations/{id}` routes; each answers with what it did.
#[async_trait]
pub trait HostAgent: Send + Sync {
    async fn host_report(&self) -> Result<HostFacts, String>;
    /// Whether the guest's bind `mpN` has its source on the agent's host;
    /// only a guest that is on that host can be asked about.
    async fn path_check(&self, vmid: u32, index: u16) -> Result<PathCheck, AgentFault>;
    /// Whether the agent would add these shared bind mounts to a container.
    async fn mounts_check(&self, mounts: &[MountLine]) -> Result<Vec<MountVerdict>, AgentFault>;
    /// Announces a move before anything is sent to Proxmox.
    async fn announce(&self, id: &str, e: &MoveExpect) -> Result<MoveRecord, AgentFault>;
    /// Source: takes the announced shared mounts off the stopped container.
    async fn detach(&self, id: &str) -> Result<String, AgentFault>;
    /// Target: adds the announced shared mounts to the arrived container.
    async fn attach(&self, id: &str) -> Result<String, AgentFault>;
    /// Target: answers with the proof a restore of the source wants, once
    /// no copy of the guest can run on its host; an arrived copy that is
    /// stopped is locked first. The proof is for the source's agent only.
    async fn release(&self, id: &str) -> Result<String, AgentFault>;
    /// Source: unlocks the copy, puts its mounts back and, with `start`,
    /// starts it, given the target agent's proof.
    async fn restore(&self, id: &str, start: bool, proof: &str) -> Result<String, AgentFault>;
    /// Source: destroys the copy a completed move left locked `migrate`,
    /// if its config has this digest.
    async fn retire(&self, id: &str, digest: &str) -> Result<String, AgentFault>;
    /// Target: removes the unfinished copy a stopped migration left.
    async fn remove_arrival(&self, id: &str) -> Result<String, AgentFault>;
    /// The move is over; the agent does nothing more under its id.
    async fn forget(&self, id: &str) -> Result<(), AgentFault>;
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

/// The SDN zone whose ACL path `SDN.Use` is checked on for `bridge`: a vnet's
/// own zone, or PVE's built-in `localnetwork` for a plain bridge
/// (`PVE::GuestHelpers::check_vnet_access`). `Err` when the bridge is a vnet
/// whose zone cannot be read: the path is then not known.
pub async fn bridge_zone(
    api: &dyn PveApi,
    bridges: &Read<Vec<NetworkIface>>,
    bridge: &str,
) -> Read<String> {
    let is_vnet = bridges
        .as_ref()
        .map_err(Clone::clone)?
        .iter()
        .any(|i| i.iface == bridge && i.kind == "vnet");
    if !is_vnet {
        return Ok("localnetwork".into());
    }
    let path = api_path(&["cluster", "sdn", "vnets", bridge]).map_err(text)?;
    let v = api.request(Method::Get, &path, &[]).await.map_err(text)?;
    v.get("zone")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("the zone of vnet {bridge} is not in PVE's answer"))
}

/// Whether PVE's HA configuration has any entry for the guest, whatever its
/// state (`PVE::HA::Config::service_is_configured`, which refuses a remote
/// move even for `ignored`): `GET /cluster/ha/resources`.
pub async fn ha_configured(api: &dyn PveApi, kind: GuestKind, vmid: u32) -> Read<bool> {
    let v = api
        .request(Method::Get, "/cluster/ha/resources", &[])
        .await
        .map_err(text)?;
    #[derive(Deserialize)]
    struct R {
        sid: String,
    }
    let all: Vec<R> = serde_json::from_value(v).map_err(|e| e.to_string())?;
    let sid = match kind {
        GuestKind::Qemu => format!("vm:{vmid}"),
        GuestKind::Lxc => format!("ct:{vmid}"),
    };
    Ok(all.iter().any(|r| r.sid == sid))
}

/// The parts of one `GET /storage` entry that say which pool or filesystem a
/// storage sits on.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct StorageConf {
    pub storage: String,
    pub path: Option<String>,
    pub pool: Option<String>,
    pub vgname: Option<String>,
    pub thinpool: Option<String>,
    pub server: Option<String>,
    pub export: Option<String>,
    pub share: Option<String>,
    pub monhost: Option<String>,
}

pub async fn storage_configs(api: &dyn PveApi) -> Read<Vec<StorageConf>> {
    let v = api
        .request(Method::Get, "/storage", &[])
        .await
        .map_err(text)?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// `GET /cluster/options` (Sys.Audit on `/`): the datacenter options, for the
/// allowed-tags rules.
pub async fn cluster_options(api: &dyn PveApi) -> Read<Value> {
    api.request(Method::Get, "/cluster/options", &[])
        .await
        .map_err(text)
}

/// Every volume `storage` lists, not only the guest's own: the volumes a
/// template's base is cloned into belong to other guests.
pub async fn storage_listing(api: &dyn PveApi, node: &str, storage: &str) -> Read<Vec<Content>> {
    let path = api_path(&["nodes", node, "storage", storage, "content"]).map_err(text)?;
    let v = api.request(Method::Get, &path, &[]).await.map_err(text)?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// `GET /nodes/{n}/storage/{s}/content?content=snippets`: the snippet files a
/// storage holds, volids as `storage:snippets/name` (`Plugin.pm` list_volumes).
/// The call is allowed with Datastore.Audit or AllocateSpace, but PVE then
/// drops every snippet unless the caller holds Datastore.Allocate on the
/// storage (Content.pm:170-177, Storage.pm:630, 647-653): an empty answer is
/// not evidence that a file is absent.
pub async fn snippet_listing(api: &dyn PveApi, node: &str, storage: &str) -> Read<Vec<Content>> {
    let path = api_path(&["nodes", node, "storage", storage, "content"]).map_err(text)?;
    let params = [("content", "snippets".to_string())];
    let v = api
        .request(Method::Get, &path, &params)
        .await
        .map_err(text)?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

/// Everything read from one side of the move.
pub struct Side {
    pub node: Read<NodeStatusInfo>,
    pub storages: Read<Vec<StorageInfo>>,
    /// The storage configuration, for which storages share a pool.
    pub storage_conf: Read<Vec<StorageConf>>,
    pub bridges: Read<Vec<NetworkIface>>,
    pub interfaces: Read<Vec<NetworkIface>>,
    pub firewall: Option<bool>,
    pub host_report: Read<HostFacts>,
}

pub async fn side(e: &Endpoint) -> Side {
    let api = e.api.as_ref();
    let (node, storages, storage_conf, bridges, interfaces, firewall) = tokio::join!(
        async { api.node_status(&e.node).await.map_err(text) },
        async { api.node_storages(&e.node).await.map_err(text) },
        storage_configs(api),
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
        storage_conf,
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
