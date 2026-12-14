//! What the harness may touch, and the check every request goes through.
//!
//! The rule is positive permission: a write is sent only if its path matches
//! one of the routes below **and** every parameter it carries is one that
//! route allows, with a value inside the scope. Anything the table does not
//! name is refused, so a PVE endpoint or parameter added later is refused
//! until someone decides it is safe here.

use std::collections::{BTreeSet, HashSet};
use std::ops::RangeInclusive;

use concord_pve::{Method, Upid};
use percent_encoding::percent_decode_str;

/// Why a request was refused. Never carries a parameter *value* that could be
/// a secret: only names, ids and the reason.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("malformed path: {0}")]
    MalformedPath(&'static str),
    #[error("{method} {path} is not a write the harness allows")]
    UnknownWrite { method: &'static str, path: String },
    #[error("node {0:?} is not a configured scratch node")]
    NodeNotInScope(String),
    #[error("{what} {value:?} is outside the scratch VMID range")]
    VmidOutOfRange { what: String, value: String },
    #[error("parameter {param}: storage {storage:?} is not a scratch storage")]
    StorageNotInScope { param: String, storage: String },
    #[error("parameter {param}: host paths (bind mounts, raw devices) are refused")]
    HostPath { param: String },
    #[error("parameter {0} is not allowed on this route")]
    UnknownParam(String),
    #[error("parameter {0} is given more than once")]
    DuplicateParam(String),
    #[error("parameter {param}: {why}")]
    BadParam { param: String, why: &'static str },
    #[error("missing required parameter {0}")]
    MissingParam(&'static str),
    #[error("pool {0:?} is not the scratch pool")]
    PoolNotInScope(String),
    #[error("task {0:?} was not started through this harness")]
    TaskNotOurs(String),
    #[error("volume {0:?} is not a harness template on a scratch storage")]
    NotHarnessTemplate(String),
    /// A `remote_migrate` the scope does not allow. The reason is a fixed
    /// string: `target-endpoint` carries a token secret, so nothing on this
    /// route is ever built from a parameter value.
    #[error("remote_migrate: {0}")]
    RemoteMigrate(&'static str),
}

/// The one place a `remote_migrate` may send a guest: a configured scratch
/// node, reached at exactly this address, certificate and token identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteTarget {
    pub host: String,
    pub port: u16,
    /// SHA-256 of the target's API certificate, uppercase with colons.
    pub fingerprint: String,
    /// `USER@REALM!TOKENID` of the scratch token on the target.
    pub token_id: String,
    /// The bridge on the target that every source bridge is mapped to.
    pub bridge: String,
}

/// The confinement: scratch nodes, VMIDs, storages, pool and the name prefix
/// that marks templates the harness owns.
#[derive(Clone, Debug)]
pub struct Scope {
    pub nodes: BTreeSet<String>,
    pub vmids: RangeInclusive<u32>,
    pub storages: BTreeSet<String>,
    pub pool: String,
    pub prefix: String,
    /// `None` refuses every `remote_migrate`.
    pub remote: Option<RemoteTarget>,
}

/// A path split into percent-decoded segments.
///
/// Decoding happens once, here, and the decoded form is what the routes
/// compare. Anything that could make PVE (or the URL parser in front of it)
/// see a different path than this function did is refused instead: double
/// encoding, dot segments, empty segments, backslashes, query or fragment
/// markers, control characters and invalid UTF-8.
pub fn segments(path: &str) -> Result<Vec<String>, Refusal> {
    let rest = path
        .strip_prefix('/')
        .ok_or(Refusal::MalformedPath("must start with '/'"))?;
    if rest.is_empty() {
        return Err(Refusal::MalformedPath("empty"));
    }
    rest.split('/')
        .map(|raw| {
            let d = percent_decode_str(raw)
                .decode_utf8()
                .map_err(|_| Refusal::MalformedPath("segment is not UTF-8"))?;
            if d.is_empty() || d == "." || d == ".." {
                return Err(Refusal::MalformedPath("empty or dot segment"));
            }
            // An encoded `/` is legitimate only inside a volume id; one that
            // smuggles a dot or empty component never is.
            if d.split('/').any(|p| p.is_empty() || p == "." || p == "..") {
                return Err(Refusal::MalformedPath(
                    "dot or empty component in an encoded '/'",
                ));
            }
            if d.contains('%') {
                return Err(Refusal::MalformedPath("double percent-encoding"));
            }
            if d.chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '?' | '#'))
            {
                return Err(Refusal::MalformedPath("forbidden character"));
            }
            Ok(d.into_owned())
        })
        .collect()
}

/// A segment that is a name, not a path: the decoded value has no `/`.
fn plain(s: &str) -> Result<&str, Refusal> {
    if s.contains('/') {
        Err(Refusal::MalformedPath("encoded '/' inside a segment"))
    } else {
        Ok(s)
    }
}

/// Canonical decimal only: `09180`, `+9180` and `9180 ` are not VMIDs here,
/// whatever PVE's own parser would make of them.
pub fn parse_vmid(s: &str) -> Option<u32> {
    let ok = !s.is_empty()
        && s.len() <= 9
        && s.bytes().all(|b| b.is_ascii_digit())
        && !s.starts_with('0');
    if ok {
        s.parse().ok()
    } else {
        None
    }
}

/// The shape of a bridge or vnet name on the source side of a bridge map.
/// What it names is the source's own, which a migration does not change.
fn bridge_id(s: &str) -> bool {
    let mut b = s.bytes();
    b.next().is_some_and(|c| c.is_ascii_alphabetic())
        && s.len() <= 15
        && b.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Lxc,
    Qemu,
}

/// Disk-ish config keys: `rootfs`, `mpN`, `unusedN` for containers;
/// `scsiN`, `virtioN`, `sataN`, `ideN`, `efidisk0`, `tpmstate0`, `unusedN`
/// for VMs.
fn is_volume_key(kind: Kind, key: &str) -> bool {
    let indexed = |prefix: &str, max: u32| {
        key.strip_prefix(prefix)
            .and_then(|n| if n == "0" { Some(0) } else { parse_vmid(n) })
            .is_some_and(|n| n <= max)
    };
    match kind {
        Kind::Lxc => key == "rootfs" || indexed("mp", 255) || indexed("unused", 255),
        Kind::Qemu => {
            indexed("scsi", 30)
                || indexed("virtio", 15)
                || indexed("sata", 5)
                || indexed("ide", 3)
                || indexed("unused", 255)
                || key == "efidisk0"
                || key == "tpmstate0"
        }
    }
}

/// Plain config keys either guest type may set: sizing and labels, nothing
/// that reaches the host (no `hookscript`, `lxc.*`, `devN`, `hostpci`,
/// `usb`, `args`, `netN`, `features`).
const CONFIG_KEYS: &[&str] = &[
    "memory",
    "swap",
    "cores",
    "cpulimit",
    "cpuunits",
    "sockets",
    "hostname",
    "name",
    "description",
    "onboot",
    "tags",
    "ostype",
    "digest",
    // An OCI update carries the image's entrypoint and environment over.
    "entrypoint",
    "env",
];

impl Scope {
    /// Checks one request. `Ok` means it may be sent.
    pub fn check(
        &self,
        method: Method,
        path: &str,
        params: &[(&str, String)],
        started: &HashSet<String>,
    ) -> Result<(), Refusal> {
        // Parsed even for reads, so a malformed path never reaches the wire.
        let seg = segments(path)?;
        if method == Method::Get {
            return Ok(());
        }
        let mut seen = HashSet::new();
        for (k, _) in params {
            if !seen.insert(*k) {
                return Err(Refusal::DuplicateParam((*k).to_string()));
            }
        }
        let unknown = || Refusal::UnknownWrite {
            method: method.as_str(),
            path: path.to_string(),
        };
        let s: Vec<&str> = seg.iter().map(String::as_str).collect();
        let ["nodes", node, rest @ ..] = s.as_slice() else {
            return Err(unknown());
        };
        self.node(plain(node)?)?;
        match (method, rest) {
            (Method::Post, [kind @ ("lxc" | "qemu")]) => self.create(kind_of(kind), params),
            (_, [kind @ ("lxc" | "qemu"), vmid, sub @ ..]) => {
                self.vmid("guest", plain(vmid)?)?;
                self.guest(method, kind_of(kind), sub, params)
                    .unwrap_or_else(|| Err(unknown()))
            }
            (Method::Delete, ["tasks", upid]) => {
                // Only a task this harness started, on the node it ran on.
                let ours =
                    started.contains(*upid) && upid.parse::<Upid>().is_ok_and(|u| u.node == *node);
                if !ours {
                    return Err(Refusal::TaskNotOurs((*upid).to_string()));
                }
                only(params, &[])
            }
            (Method::Post, ["storage", sid, "oci-registry-pull"]) => {
                self.storage("storage", plain(sid)?)?;
                only(params, &["reference", "filename"])?;
                let name = get(params, "filename").ok_or(Refusal::MissingParam("filename"))?;
                if !self.harness_name(name) {
                    return Err(Refusal::NotHarnessTemplate(name.to_string()));
                }
                Ok(())
            }
            (Method::Post, ["vzdump"]) => {
                only(
                    params,
                    &[
                        "vmid",
                        "storage",
                        "mode",
                        "compress",
                        "remove",
                        "notes-template",
                        "protected",
                    ],
                )?;
                let vmid = get(params, "vmid").ok_or(Refusal::MissingParam("vmid"))?;
                self.vmid("vmid", vmid)?;
                self.storage(
                    "storage",
                    get(params, "storage").ok_or(Refusal::MissingParam("storage"))?,
                )?;
                let bad = |param: &str, why| Refusal::BadParam {
                    param: param.into(),
                    why,
                };
                if !matches!(
                    get(params, "mode"),
                    None | Some("snapshot" | "suspend" | "stop")
                ) {
                    return Err(bad("mode", "must be snapshot, suspend or stop"));
                }
                if !matches!(
                    get(params, "compress"),
                    None | Some("0" | "gzip" | "lzo" | "zstd")
                ) {
                    return Err(bad("compress", "must be 0, gzip, lzo or zstd"));
                }
                // A harness backup never prunes: with remove=1, PVE's default
                // when it is left out, vzdump applies the storage's retention
                // to the guest's older backups.
                if get(params, "remove") != Some("0") {
                    return Err(bad("remove", "must be 0"));
                }
                if !matches!(get(params, "protected"), None | Some("0" | "1")) {
                    return Err(bad("protected", "must be 0 or 1"));
                }
                if get(params, "notes-template").is_some_and(|n| n.contains(['\n', '\\'])) {
                    return Err(bad(
                        "notes-template",
                        "must be one line without backslashes",
                    ));
                }
                Ok(())
            }
            (Method::Delete, ["storage", sid, "content", volid]) => {
                let sid = plain(sid)?;
                self.storage("storage", sid)?;
                only(params, &["delay"])?;
                let name = volid
                    .split_once(':')
                    .filter(|(vs, _)| vs == &sid)
                    .map(|(_, n)| n);
                let template = name
                    .and_then(|n| n.strip_prefix("vztmpl/"))
                    .is_some_and(|n| !n.contains('/') && self.harness_name(n));
                if template || self.harness_backup(sid, volid) {
                    Ok(())
                } else {
                    Err(Refusal::NotHarnessTemplate((*volid).to_string()))
                }
            }
            // Protecting or unprotecting a scratch guest's backup; notes and
            // anything else stay untouched.
            (Method::Put, ["storage", sid, "content", volid]) => {
                let sid = plain(sid)?;
                self.storage("storage", sid)?;
                only(params, &["protected"])?;
                if !matches!(get(params, "protected"), Some("0" | "1")) {
                    return Err(Refusal::BadParam {
                        param: "protected".into(),
                        why: "must be 0 or 1",
                    });
                }
                if self.harness_backup(sid, volid) {
                    Ok(())
                } else {
                    Err(Refusal::NotHarnessTemplate((*volid).to_string()))
                }
            }
            _ => Err(unknown()),
        }
    }

    /// A backup of a scratch guest on `sid`: vzdump-lxc-<vmid>-<time>.<ext>.
    fn harness_backup(&self, sid: &str, volid: &str) -> bool {
        volid
            .split_once(':')
            .filter(|(vs, _)| *vs == sid)
            .and_then(|(_, n)| n.strip_prefix("backup/vzdump-"))
            .filter(|n| !n.contains('/') && !n.contains(".."))
            .and_then(|n| n.strip_prefix("lxc-").or_else(|| n.strip_prefix("qemu-")))
            .and_then(|n| n.split_once('-'))
            .is_some_and(|(id, _)| parse_vmid(id).is_some_and(|id| self.vmids.contains(&id)))
    }

    fn harness_name(&self, n: &str) -> bool {
        n.len() > self.prefix.len()
            && n.starts_with(&self.prefix)
            && n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    }

    fn node(&self, n: &str) -> Result<(), Refusal> {
        if self.nodes.contains(n) {
            Ok(())
        } else {
            Err(Refusal::NodeNotInScope(n.to_string()))
        }
    }

    fn vmid(&self, what: &str, v: &str) -> Result<(), Refusal> {
        match parse_vmid(v) {
            Some(id) if self.vmids.contains(&id) => Ok(()),
            _ => Err(Refusal::VmidOutOfRange {
                what: what.to_string(),
                value: v.to_string(),
            }),
        }
    }

    fn storage(&self, param: &str, sid: &str) -> Result<(), Refusal> {
        if self.storages.contains(sid) {
            Ok(())
        } else {
            Err(Refusal::StorageNotInScope {
                param: param.to_string(),
                storage: sid.to_string(),
            })
        }
    }

    /// `POST /nodes/{n}/lxc|qemu`.
    fn create(&self, kind: Kind, params: &[(&str, String)]) -> Result<(), Refusal> {
        let vmid = get(params, "vmid").ok_or(Refusal::MissingParam("vmid"))?;
        self.vmid("vmid", vmid)?;
        let extra: &[&str] = match kind {
            Kind::Lxc => &[
                "vmid",
                "ostemplate",
                "storage",
                "unprivileged",
                "pool",
                "start",
            ],
            Kind::Qemu => &["vmid", "pool", "start", "scsihw", "boot"],
        };
        if kind == Kind::Lxc && get(params, "ostemplate").is_none() {
            return Err(Refusal::MissingParam("ostemplate"));
        }
        self.params(kind, params, |k| {
            extra.contains(&k) || CONFIG_KEYS.contains(&k) || is_volume_key(kind, k)
        })
    }

    /// Writes under `/nodes/{n}/{kind}/{vmid}`, VMID already checked. `None`
    /// is an unknown route.
    fn guest(
        &self,
        method: Method,
        kind: Kind,
        sub: &[&str],
        params: &[(&str, String)],
    ) -> Option<Result<(), Refusal>> {
        use Method::*;
        let keys: &[&str] = match (method, sub) {
            (Delete, []) => &["purge", "force", "destroy-unreferenced-disks"],
            (Post, ["status", "start" | "stop" | "shutdown" | "reboot" | "suspend" | "resume"]) => {
                &["timeout", "forceStop", "overrule-shutdown"]
            }
            (Put | Post, ["config"]) => {
                return Some(self.params(kind, params, |k| {
                    k == "delete"
                        || k == "revert"
                        || CONFIG_KEYS.contains(&k)
                        || is_volume_key(kind, k)
                }))
            }
            (Put, ["resize"]) => &["disk", "size", "digest"],
            (Post, ["move_volume"]) if kind == Kind::Lxc => &[
                "volume",
                "storage",
                "target-vmid",
                "target-volume",
                "delete",
                "digest",
                "target-digest",
                "bwlimit",
            ],
            (Post, ["move_disk"]) if kind == Kind::Qemu => &[
                "disk",
                "storage",
                "target-vmid",
                "target-disk",
                "delete",
                "digest",
                "bwlimit",
            ],
            (Post, ["clone"]) => &[
                "newid",
                "target",
                "storage",
                "pool",
                "full",
                "hostname",
                "name",
                "description",
                "snapname",
                "bwlimit",
            ],
            (Post, ["migrate"]) => &[
                "target",
                "online",
                "restart",
                "timeout",
                "target-storage",
                "with-local-disks",
                "bwlimit",
            ],
            (Post, ["remote_migrate"]) => return Some(self.remote_migrate(kind, params)),
            (Post, ["snapshot"]) => &["snapname", "description", "vmstate"],
            (Delete, ["snapshot", _]) => &["force"],
            (Post, ["snapshot", _, "rollback"]) => &["start"],
            (Post, ["template"]) => &[],
            _ => return None,
        };
        if let ["snapshot", name, ..] = sub {
            if let Err(e) = plain(name) {
                return Some(Err(e));
            }
        }
        Some(self.params(kind, params, |k| keys.contains(&k)))
    }

    /// Every parameter must be allowed by `allowed` and have an in-scope
    /// value. The value rules are by name, so they apply wherever the name
    /// appears.
    fn params(
        &self,
        kind: Kind,
        params: &[(&str, String)],
        allowed: impl Fn(&str) -> bool,
    ) -> Result<(), Refusal> {
        for (k, v) in params {
            let k = *k;
            if !allowed(k) {
                return Err(Refusal::UnknownParam(k.to_string()));
            }
            let bad = |why| Refusal::BadParam {
                param: k.to_string(),
                why,
            };
            match k {
                "vmid" | "newid" | "target-vmid" => self.vmid(k, v)?,
                "storage" => self.storage(k, v)?,
                "target-storage" => self.target_storage(v)?,
                "target" => self.node(v)?,
                "pool" if v != &self.pool => return Err(Refusal::PoolNotInScope(v.clone())),
                "ostemplate" => self.volid(k, v, Some("vztmpl/"))?,
                "purge"
                | "force"
                | "destroy-unreferenced-disks"
                | "full"
                | "online"
                | "restart"
                | "with-local-disks"
                    if !matches!(v.as_str(), "0" | "1") =>
                {
                    return Err(bad("must be 0 or 1"))
                }
                // move_volume/move_disk take a boolean; config takes a list of
                // keys to remove, each of which must be one we could set.
                "delete" if matches!(v.as_str(), "0" | "1") => {}
                // `revert` drops pending changes: the same keys `delete` may name.
                "delete" | "revert" => {
                    for d in v.split([',', ';', ' ']).filter(|d| !d.is_empty()) {
                        if d == "digest" || !(CONFIG_KEYS.contains(&d) || is_volume_key(kind, d)) {
                            return Err(Refusal::UnknownParam(format!("{k}={d}")));
                        }
                    }
                }
                "disk" | "volume" | "target-volume" | "target-disk" if !is_volume_key(kind, v) => {
                    return Err(bad("not a disk key"))
                }
                _ if is_volume_key(kind, k) => self.volume_spec(k, v)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// `POST /nodes/{n}/{kind}/{vmid}/remote_migrate`, source VMID already
    /// checked. The guest leaves this node for another PVE installation, so
    /// every part of where it goes is pinned: the target's address,
    /// certificate and token identity, scratch storages on both sides of the
    /// map, the configured bridge, an in-range target VMID, and the source
    /// copy kept (`delete` absent or `0`).
    fn remote_migrate(&self, kind: Kind, params: &[(&str, String)]) -> Result<(), Refusal> {
        use Refusal::RemoteMigrate as No;
        let target = self
            .remote
            .as_ref()
            .ok_or(No("no migrate target is configured"))?;
        let mut keys = vec![
            "target-endpoint",
            "target-storage",
            "target-bridge",
            "target-vmid",
            "delete",
            "online",
            "bwlimit",
        ];
        if kind == Kind::Lxc {
            keys.extend(["restart", "timeout"]);
        }
        only(params, &keys)?;

        let ep = get(params, "target-endpoint").ok_or(Refusal::MissingParam("target-endpoint"))?;
        let ep = Endpoint::parse(ep).map_err(No)?;
        if ep.host != target.host {
            return Err(No(
                "the target endpoint's host is not the configured migrate target",
            ));
        }
        // PVE connects to 8006 when the port is left out. A given port must
        // be canonical decimal, like a VMID.
        let port = match ep.port {
            None => Some(8006),
            Some(p) => parse_vmid(p).and_then(|p| u16::try_from(p).ok()),
        };
        if port != Some(target.port) {
            return Err(No(
                "the target endpoint's port is not the configured migrate target's",
            ));
        }
        // Without a fingerprint PVE falls back to the system trust store;
        // here the certificate must be the configured one. PVE upper-cases
        // what it is given before comparing.
        let pinned = ep
            .fingerprint
            .is_some_and(|f| f.eq_ignore_ascii_case(&target.fingerprint));
        if !pinned {
            return Err(No(
                "the target endpoint must pin the configured migrate target's certificate fingerprint",
            ));
        }
        // PVE takes everything before the token's last `=` as its id; a
        // secret in PVE's own form (a UUID) has none, so the id read here is
        // the id PVE reads.
        let own_token = ep.token().is_some_and(|(id, _)| id == target.token_id);
        if !own_token {
            return Err(No(
                "the target endpoint's token is not the configured scratch target token",
            ));
        }

        let storage =
            get(params, "target-storage").ok_or(Refusal::MissingParam("target-storage"))?;
        if self.target_storage(storage).is_err() {
            return Err(No(
                "target-storage names a storage that is not a scratch storage",
            ));
        }
        // The bridge itself (everything goes to it), or a map whose every
        // entry ends on it: `SRC:DST[,SRC:DST...]`, which is what a guest
        // with a NIC is sent with.
        let bridge = get(params, "target-bridge").ok_or(Refusal::MissingParam("target-bridge"))?;
        let on_target = |part: &str| match part.split_once(':') {
            Some((from, to)) => bridge_id(from) && to == target.bridge,
            None => part == target.bridge,
        };
        if bridge.is_empty() || !bridge.split(',').all(on_target) {
            return Err(No(
                "target-bridge is not the configured migrate target bridge",
            ));
        }
        if get(params, "target-vmid").is_some_and(|v| self.vmid("target-vmid", v).is_err()) {
            return Err(No("target-vmid is outside the scratch VMID range"));
        }
        // PVE reads on/yes/true as 1 too; only an explicit 0 (its default)
        // is known to keep the source.
        if !matches!(get(params, "delete"), None | Some("0")) {
            return Err(No(
                "deleting the source is refused: delete must be absent or 0",
            ));
        }
        for flag in ["online", "restart"] {
            if !matches!(get(params, flag), None | Some("0" | "1")) {
                return Err(No("online and restart must be 0 or 1"));
            }
        }
        for number in ["bwlimit", "timeout"] {
            if get(params, number).is_some_and(|v| {
                v.is_empty() || v.len() > 9 || !v.bytes().all(|b| b.is_ascii_digit())
            }) {
                return Err(No("bwlimit and timeout must be whole numbers"));
            }
        }
        Ok(())
    }

    /// `target-storage`: `ID`, `SRC:DST`, comma-separated. Every id on
    /// either side must be a scratch storage; the shorthand `1` ("same as
    /// source") is refused because the source is not visible here.
    fn target_storage(&self, v: &str) -> Result<(), Refusal> {
        for pair in v.split(',') {
            for sid in pair.split(':') {
                self.storage("target-storage", sid)?;
            }
        }
        Ok(())
    }

    /// A volume id `STORAGE:NAME`. With `content`, the name must start with
    /// it (templates); otherwise it must belong to an in-range guest.
    fn volid(&self, param: &str, v: &str, content: Option<&str>) -> Result<(), Refusal> {
        if v.starts_with('/') {
            return Err(Refusal::HostPath {
                param: param.to_string(),
            });
        }
        let (sid, name) = v.split_once(':').ok_or(Refusal::BadParam {
            param: param.to_string(),
            why: "not STORAGE:VOLUME",
        })?;
        self.storage(param, sid)?;
        if name.is_empty()
            || name
                .split('/')
                .any(|p| p.is_empty() || p == "." || p == "..")
        {
            return Err(Refusal::BadParam {
                param: param.to_string(),
                why: "malformed volume name",
            });
        }
        match content {
            Some(c) if name.starts_with(c) => Ok(()),
            Some(_) => Err(Refusal::BadParam {
                param: param.to_string(),
                why: "wrong content type",
            }),
            None => self.owned_volume(param, name),
        }
    }

    /// An existing volume may be attached only if every guest its name
    /// mentions (`9180/vm-9180-disk-0.raw`, `base-9181-disk-0/vm-9180-…`,
    /// `subvol-9180-disk-0`) is in range, so a scratch guest can never pick
    /// up another guest's disk.
    fn owned_volume(&self, param: &str, name: &str) -> Result<(), Refusal> {
        let mut owners = Vec::new();
        for part in name.split('/') {
            if let Some(id) = parse_vmid(part) {
                owners.push(id);
                continue;
            }
            for pre in ["vm-", "subvol-", "base-"] {
                if let Some(rest) = part.strip_prefix(pre) {
                    if let Some(id) = rest.split('-').next().and_then(parse_vmid) {
                        owners.push(id);
                    }
                }
            }
        }
        if !owners.is_empty() && owners.iter().all(|id| self.vmids.contains(id)) {
            Ok(())
        } else {
            Err(Refusal::VmidOutOfRange {
                what: format!("owner of {param}"),
                value: name.to_string(),
            })
        }
    }

    /// `rootfs`/`mpN`/`scsiN`/…: `VOLUME[,opt=val…]` or `volume=VOLUME,…`
    /// (`file=` for VMs). The volume is `STORAGE:SIZE` (allocate), an
    /// existing in-range volume, or `none` for an empty VM drive. A volume
    /// starting with `/` is a bind mount or raw device and is refused, as is
    /// any option that names another volume (`import-from`).
    fn volume_spec(&self, param: &str, v: &str) -> Result<(), Refusal> {
        let mut volume = None;
        for (i, item) in v.split(',').enumerate() {
            match item.split_once('=') {
                Some(("volume" | "file", val)) => {
                    if volume.replace(val).is_some() {
                        return Err(Refusal::BadParam {
                            param: param.to_string(),
                            why: "volume given twice",
                        });
                    }
                }
                Some(("import-from", _)) => {
                    return Err(Refusal::BadParam {
                        param: param.to_string(),
                        why: "import-from is refused",
                    })
                }
                Some(_) => {}
                None if i == 0 => volume = Some(item),
                None => {
                    return Err(Refusal::BadParam {
                        param: param.to_string(),
                        why: "bare option",
                    })
                }
            }
        }
        let vol = volume.ok_or(Refusal::BadParam {
            param: param.to_string(),
            why: "no volume",
        })?;
        if vol == "none" {
            return Ok(());
        }
        if vol.starts_with('/') || !vol.contains(':') {
            return Err(Refusal::HostPath {
                param: param.to_string(),
            });
        }
        let (sid, rest) = vol.split_once(':').unwrap_or_default();
        let is_size = !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && rest.bytes().filter(|b| *b == b'.').count() <= 1;
        if is_size {
            self.storage(param, sid)
        } else {
            self.volid(param, vol, None)
        }
    }
}

/// A `target-endpoint` property string, split the way PVE's
/// `parse_property_string` splits it: parts at `,`, key and value at the
/// first `=` (so the value of `apitoken` keeps its own `=`). Stricter than
/// PVE where PVE is lenient: an empty part, whitespace anywhere, an unknown
/// or repeated key are all refused, so PVE cannot read a different host out
/// of a string this accepted.
struct Endpoint<'a> {
    host: &'a str,
    port: Option<&'a str>,
    apitoken: &'a str,
    fingerprint: Option<&'a str>,
}

impl<'a> Endpoint<'a> {
    fn parse(v: &'a str) -> Result<Self, &'static str> {
        const MALFORMED: &str = "target-endpoint is malformed";
        if v.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(MALFORMED);
        }
        let (mut host, mut port, mut apitoken, mut fingerprint) = (None, None, None, None);
        for part in v.split(',') {
            let (key, value) = part.split_once('=').ok_or(MALFORMED)?;
            let slot = match key {
                "host" => &mut host,
                "port" => &mut port,
                "apitoken" => &mut apitoken,
                "fingerprint" => &mut fingerprint,
                _ => return Err(MALFORMED),
            };
            if value.is_empty() || slot.replace(value).is_some() {
                return Err(MALFORMED);
            }
        }
        Ok(Endpoint {
            host: host.ok_or(MALFORMED)?,
            port,
            apitoken: apitoken.ok_or(MALFORMED)?,
            fingerprint,
        })
    }
}

impl<'a> Endpoint<'a> {
    /// `(USER@REALM!TOKENID, SECRET)` from `PVEAPIToken=ID=SECRET`, with the
    /// secret in the form PVE generates: hex digits and dashes.
    fn token(&self) -> Option<(&'a str, &'a str)> {
        self.apitoken
            .strip_prefix("PVEAPIToken=")?
            .split_once('=')
            .filter(|(_, secret)| {
                !secret.is_empty() && secret.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
            })
    }
}

/// The token secret inside a `target-endpoint` value the guard would accept:
/// what must never show up in an error.
pub(crate) fn endpoint_secret(v: &str) -> Option<&str> {
    Some(Endpoint::parse(v).ok()?.token()?.1)
}

fn kind_of(s: &str) -> Kind {
    if s == "lxc" {
        Kind::Lxc
    } else {
        Kind::Qemu
    }
}

fn get<'a>(params: &'a [(&str, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.as_str())
}

fn only(params: &[(&str, String)], keys: &[&str]) -> Result<(), Refusal> {
    match params.iter().find(|(k, _)| !keys.contains(k)) {
        Some((k, _)) => Err(Refusal::UnknownParam((*k).to_string())),
        None => Ok(()),
    }
}
