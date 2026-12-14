//! What the engine checks once Proxmox says a guest has moved: that it is on
//! the target, unlocked and in the state it was in, with every disk where the
//! storage map put it, and that the source's copy is stopped.
//!
//! Only reads. A verdict of `Fail` makes the engine roll the move back, so it
//! is kept for what is positively wrong; what merely differs (a config key
//! Proxmox rewrote) is a note on a move that passed, and what could not be
//! read is `Unknown`, which rolls nothing back.

use std::collections::BTreeMap;

use concord_core::GuestKind;
use serde_json::{json, Map, Value};

use crate::gather::{self, Endpoint};
use crate::volumes::{self, Volume};

/// The storage and bridge maps as they were sent (`src:dst,...`, or one id
/// for everything).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Maps {
    storage: String,
    bridge: String,
}

fn mapped(map: &str, id: &str) -> Option<String> {
    let mut default = None;
    for part in map.split([',', ';', ' ']).filter(|p| !p.is_empty()) {
        match part.split_once(':') {
            Some((from, to)) if from == id => return Some(to.to_string()),
            Some(_) => {}
            None => default = Some(part.to_string()),
        }
    }
    default
}

impl Maps {
    pub fn new(storage: &str, bridge: &str) -> Maps {
        Maps {
            storage: storage.to_string(),
            bridge: bridge.to_string(),
        }
    }

    pub fn to_json(&self) -> String {
        json!({"storage": self.storage, "bridge": self.bridge}).to_string()
    }

    /// From a journal. A journal with no map gives empty ones, under which
    /// no disk passes: a resumed verification then fails closed.
    pub fn from_json(s: &str) -> Maps {
        let v: Value = serde_json::from_str(s).unwrap_or(Value::Null);
        let get = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        Maps {
            storage: get("storage"),
            bridge: get("bridge"),
        }
    }

    fn storage(&self, source: &str) -> Option<String> {
        mapped(&self.storage, source)
    }

    fn bridge(&self, source: &str) -> Option<String> {
        mapped(&self.bridge, source)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The guest arrived; the notes are differences that do not undo a move.
    Pass(Vec<String>),
    /// Positively wrong. `final_`: waiting cannot change it.
    Fail { reasons: Vec<String>, final_: bool },
    /// A read failed, so nothing is claimed either way.
    Unknown(String),
}

/// Keys Proxmox sets per host or strips from an incoming config
/// (`mtunnel`'s `config` command), which therefore never compare.
const VOLATILE: &[&str] = &[
    "digest",
    "lock",
    "vmgenid",
    "meta",
    "parent",
    "pending",
    "snapshots",
];

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// A NIC's value with its bridge replaced by `bridge`.
fn rebridged(value: &str, bridge: &str) -> String {
    value
        .split(',')
        .map(|p| match p.split_once('=') {
            Some(("bridge", _)) => format!("bridge={bridge}"),
            _ => p.to_string(),
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub async fn check(
    kind: GuestKind,
    vmid: u32,
    from: &Endpoint,
    to: &Endpoint,
    was_running: bool,
    maps: &Maps,
) -> Verdict {
    let fail = |why: String, final_: bool| Verdict::Fail {
        reasons: vec![why],
        final_,
    };
    match gather::vmid_free(to.api.as_ref(), vmid).await {
        Ok(false) => {}
        Ok(true) => return fail(format!("the target has no guest {vmid}"), true),
        Err(e) => return Verdict::Unknown(format!("the target's VMIDs could not be read: {e}")),
    }
    let src = match gather::guest_state(from.api.as_ref(), &from.node, kind, vmid).await {
        Ok(s) => s,
        Err(e) => return Verdict::Unknown(format!("the source's copy could not be read: {e}")),
    };
    // Two running copies of one guest is the one state that must not last.
    if src.running {
        return fail("the source's copy is running as well".into(), true);
    }
    let tgt = match gather::guest_state(to.api.as_ref(), &to.node, kind, vmid).await {
        Ok(s) => s,
        Err(e) => return Verdict::Unknown(format!("the target's copy could not be read: {e}")),
    };
    if let Some(l) = &tgt.lock {
        return fail(format!("the target's copy is still locked `{l}`"), false);
    }
    if tgt.running != was_running {
        let word = |r| if r { "running" } else { "stopped" };
        return fail(
            format!(
                "the target's copy is {} and the guest was {}",
                word(tgt.running),
                word(was_running)
            ),
            false,
        );
    }
    let (a, b) = tokio::join!(
        gather::raw_config(from.api.as_ref(), &from.node, kind, vmid),
        gather::raw_config(to.api.as_ref(), &to.node, kind, vmid),
    );
    let (a, b) = match (a, b) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) => {
            return Verdict::Unknown(format!("the source's config could not be read: {e}"))
        }
        (_, Err(e)) => {
            return Verdict::Unknown(format!("the target's config could not be read: {e}"))
        }
    };
    let mut notes = Vec::new();
    if src.lock.as_deref() != Some("migrate") {
        notes.push(format!(
            "the source's copy is stopped but {}, not locked `migrate`: nothing keeps it from being started beside the target's",
            src.lock.as_ref().map_or("not locked".to_string(), |l| format!("locked `{l}`"))
        ));
    }
    let mut reasons = disks(kind, vmid, to, maps, &a, &b, &mut notes).await;
    let mut differ = Vec::new();
    let nics: Vec<String> = volumes::layout(kind, &a)
        .nics
        .into_iter()
        .map(|n| n.key)
        .collect();
    let vols: Vec<String> = volumes::layout(kind, &a)
        .volumes
        .into_iter()
        .map(|v| v.key)
        .collect();
    for (k, v) in &a {
        if VOLATILE.contains(&k.as_str()) || vols.contains(k) {
            continue;
        }
        let want = if nics.contains(k) {
            let nic = volumes::layout(kind, &a)
                .nics
                .into_iter()
                .find(|n| &n.key == k);
            match nic.and_then(|n| maps.bridge(&n.bridge)) {
                Some(br) => rebridged(&text(v), &br),
                None => text(v),
            }
        } else {
            text(v)
        };
        match b.get(k) {
            None if nics.contains(k) => reasons.push(format!("{k} is missing on the target")),
            None => differ.push(format!("{k} is missing")),
            Some(got) if text(got) != want => differ.push(k.clone()),
            Some(_) => {}
        }
    }
    if !differ.is_empty() {
        differ.truncate(12);
        notes.push(format!(
            "the target's config differs from the source's in: {}",
            differ.join(", ")
        ));
    }
    if reasons.is_empty() {
        Verdict::Pass(notes)
    } else {
        Verdict::Fail {
            reasons,
            final_: true,
        }
    }
}

/// Every disk of the source's config is in the target's, on the storage the
/// map names, no smaller, and listed by that storage.
async fn disks(
    kind: GuestKind,
    vmid: u32,
    to: &Endpoint,
    maps: &Maps,
    a: &Map<String, Value>,
    b: &Map<String, Value>,
    notes: &mut Vec<String>,
) -> Vec<String> {
    let mut reasons = Vec::new();
    let there: BTreeMap<String, Volume> = volumes::layout(kind, b)
        .volumes
        .into_iter()
        .map(|v| (v.key.clone(), v))
        .collect();
    let mut listings: BTreeMap<String, Result<Vec<String>, String>> = BTreeMap::new();
    for v in volumes::layout(kind, a).volumes {
        // Proxmox renumbers unused volumes and regenerates the cloud-init
        // disk on arrival, so neither is held to its key.
        let loose = v.cloudinit || v.key.starts_with("unused");
        let Some(got) = there.get(&v.key) else {
            if loose {
                notes.push(format!(
                    "{} is not in the target's config under that key",
                    v.key
                ));
            } else {
                reasons.push(format!("disk {} is missing on the target", v.key));
            }
            continue;
        };
        match maps.storage(&v.storage) {
            Some(want) if want == got.storage => {}
            want => {
                reasons.push(format!(
                    "disk {} is on storage {} on the target, and the map sent it to {}",
                    v.key,
                    got.storage,
                    want.as_deref().unwrap_or("no storage")
                ));
                continue;
            }
        }
        if let (Some(was), Some(is)) = (v.size, got.size) {
            if is < was {
                reasons.push(format!(
                    "disk {} is {is} bytes on the target and {was} on the source",
                    v.key
                ));
            } else if is > was {
                notes.push(format!("disk {} grew from {was} to {is} bytes", v.key));
            }
        }
        if !listings.contains_key(&got.storage) {
            let l = gather::storage_content(to.api.as_ref(), &to.node, &got.storage, vmid)
                .await
                .map(|c| c.into_iter().map(|c| c.volid).collect());
            listings.insert(got.storage.clone(), l);
        }
        match listings.get(&got.storage) {
            Some(Ok(l)) if l.contains(&got.volid) => {}
            Some(Ok(_)) => reasons.push(format!(
                "disk {} ({}) is in the target's config but its storage does not list it",
                v.key, got.volid
            )),
            Some(Err(e)) => notes.push(format!(
                "disk {} could not be confirmed in the listing of storage {}: {e}",
                v.key, got.storage
            )),
            None => {}
        }
    }
    reasons
}

/// Whether the target's guest of this VMID is the source's guest, by what a
/// migrated config carries over unchanged: a VM's `smbios1` (its UUID), a
/// container's `hostname`. `Err` says why that could not be shown; the engine
/// then removes nothing.
pub async fn same_guest(
    kind: GuestKind,
    vmid: u32,
    from: &Endpoint,
    to: &Endpoint,
) -> Result<(), String> {
    let a = gather::raw_config(from.api.as_ref(), &from.node, kind, vmid)
        .await
        .map_err(|e| format!("the source's config could not be read: {e}"))?;
    let b = gather::raw_config(to.api.as_ref(), &to.node, kind, vmid)
        .await
        .map_err(|e| format!("the target's config could not be read: {e}"))?;
    let key = match kind {
        GuestKind::Qemu => "smbios1",
        GuestKind::Lxc => "hostname",
    };
    match (a.get(key), b.get(key)) {
        (Some(x), Some(y)) if text(x) == text(y) => Ok(()),
        (Some(_), Some(_)) => Err(format!("the two configs differ in {key}")),
        _ => Err(format!("{key} is not set on both copies")),
    }
}
