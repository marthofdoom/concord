//! The storage map: every volume of the guest needs a storage on the target
//! that is enabled, takes the right kind of content and has room.

use std::collections::BTreeMap;

use concord_core::GuestKind;
use concord_pve::StorageInfo;

use crate::gather::{Content, Read, StorageConf};
use crate::types::{human, Check, StoragePair, VolumePlan};
use crate::volumes::Layout;

/// Free space a copy needs beyond the volumes' own size, as a tenth.
const HEADROOM_DIVISOR: u64 = 10;
/// A cloud-init drive is a few MiB and PVE does not report one here.
const CLOUDINIT_BYTES: u64 = 4 << 20;

/// Storage types PVE 9.2 will move a container from, to a remote cluster
/// (`PVE::LXC::Migrate`, `$migratable_storages` plus the `remote` additions).
const LXC_STORAGE_TYPES: &[&str] = &[
    "dir", "zfspool", "lvmthin", "lvm", "btrfs", "cifs", "nfs", "rbd",
];

/// Pools that allocate on write: the provisioned size is what a guest may
/// grow to, and is what a move must find room for.
const THIN: &[&str] = &["lvmthin", "zfspool"];

/// Two storages (at least one with no config-named backing store) whose free
/// space differs by no more than this are taken to share a pool: a write
/// between the two reads moves the free figure a little.
const SAME_FS_SLACK: u64 = 16 << 20;

/// Which pool or filesystem a target storage draws its free space from, so
/// that storage IDs on one pool are not each offered all of it. Identity comes
/// from the storage's config where the plugin names its backing store (ZFS pool,
/// LVM volume group and thin pool, a mount's server and export, an RBD pool);
/// a directory (or any type not listed) is judged by its free space, the same
/// pool when the figures agree, whatever the totals say (datasets of one zpool
/// report different totals but one free figure). When the config could not be
/// read, every storage is judged that way. Two different disks with the same
/// free space are therefore treated as one pool: that errs towards refusing.
/// The unsafe direction: a ZFS quota, refquota or reservation on one dataset
/// makes its free figure differ from its siblings on the same zpool, so the pool
/// is counted twice and a move can pass that then runs out of space. Mapping a
/// directory to its dataset needs the host agent; a pool lookup through it is
/// the follow-up.
fn pools(tgt: &[StorageInfo], conf: &Read<Vec<StorageConf>>) -> BTreeMap<String, usize> {
    let conf: &[StorageConf] = conf.as_deref().unwrap_or(&[]);
    let mut keys: Vec<(String, Option<String>)> = Vec::new();
    for t in tgt {
        let c = conf.iter().find(|c| c.storage == t.storage);
        let by_config = c.and_then(|c| match t.kind.as_str() {
            // A dataset `rpool/data` draws on the zpool `rpool`.
            "zfspool" => c
                .pool
                .as_deref()
                .map(|p| format!("zfs:{}", p.split('/').next().unwrap_or(p))),
            "lvmthin" => match (&c.vgname, &c.thinpool) {
                (Some(v), Some(p)) => Some(format!("lvmthin:{v}/{p}")),
                _ => None,
            },
            "lvm" => c.vgname.as_ref().map(|v| format!("lvm:{v}")),
            "nfs" => match (&c.server, &c.export) {
                (Some(s), Some(e)) => Some(format!("nfs:{s}:{e}")),
                _ => None,
            },
            "cifs" => match (&c.server, &c.share) {
                (Some(s), Some(e)) => Some(format!("cifs:{s}:{e}")),
                _ => None,
            },
            "rbd" => match (&c.pool, &c.monhost) {
                (Some(p), m) => Some(format!("rbd:{}:{p}", m.as_deref().unwrap_or(""))),
                _ => None,
            },
            _ => None,
        });
        // The same path is the same filesystem whatever the numbers say.
        let by_path = c
            .and_then(|c| c.path.as_deref())
            .filter(|_| by_config.is_none())
            .map(|p| format!("path:{}", p.trim_end_matches('/')));
        keys.push((t.storage.clone(), by_config.or(by_path)));
    }
    let named = |k: &Option<String>| k.as_deref().is_some_and(|k| !k.starts_with("path:"));
    let same = |i: usize, j: usize| -> bool {
        let (ka, kb) = (&keys[i].1, &keys[j].1);
        if ka.is_some() && ka == kb {
            return true;
        }
        if named(ka) && named(kb) {
            return false;
        }
        // A directory has no config field naming the dataset or disk under
        // it (the default ZFS install puts `local` on a dataset of the same
        // zpool as `local-zfs`). Such datasets share the pool's free space but
        // each reports its own total, so only the free space is compared.
        match (tgt[i].avail, tgt[j].avail) {
            (Some(p), Some(q)) => p.abs_diff(q) <= SAME_FS_SLACK,
            _ => false,
        }
    };
    // Union-find over the pairwise test, so a chain A~B, C~B is one pool.
    let mut parent: Vec<usize> = (0..tgt.len()).collect();
    fn root(parent: &[usize], mut i: usize) -> usize {
        while parent[i] != i {
            i = parent[i];
        }
        i
    }
    for i in 0..tgt.len() {
        for j in 0..i {
            if same(i, j) {
                let (a, b) = (root(&parent, i), root(&parent, j));
                if a != b {
                    parent[a.max(b)] = a.min(b);
                }
            }
        }
    }
    (0..tgt.len())
        .map(|i| (tgt[i].storage.clone(), root(&parent, i)))
        .collect()
}

pub struct Outcome {
    pub checks: Vec<Check>,
    pub pairs: Vec<StoragePair>,
    pub volumes: Vec<VolumePlan>,
}

struct Group<'a> {
    source: &'a str,
    keys: Vec<String>,
    bytes: u64,
}

pub fn plan(
    kind: GuestKind,
    layout: &Layout,
    source: &Read<Vec<StorageInfo>>,
    target: &Read<Vec<StorageInfo>>,
    target_conf: &Read<Vec<StorageConf>>,
    contents: &BTreeMap<String, Read<Vec<Content>>>,
) -> Outcome {
    let mut out = Outcome {
        checks: Vec::new(),
        pairs: Vec::new(),
        volumes: Vec::new(),
    };
    if layout.volumes.is_empty() {
        out.checks
            .push(Check::pass("storage", "the guest has no volumes to move"));
        return out;
    }
    let (src, tgt) = match (source, target) {
        (Ok(s), Ok(t)) => (s, t),
        (s, t) => {
            if let Err(e) = s {
                out.checks.push(Check::fail(
                    "storage",
                    format!("the source's storages could not be read: {e}"),
                ));
            }
            if let Err(e) = t {
                out.checks.push(Check::fail(
                    "storage",
                    format!("the target's storages could not be read: {e}"),
                ));
            }
            return out;
        }
    };

    // Sizes: the config's `size=`, else what the storage lists for the volume.
    let mut sized: Vec<(usize, Option<u64>)> = Vec::new();
    for (i, v) in layout.volumes.iter().enumerate() {
        let size = v
            .size
            .or_else(|| {
                contents
                    .get(&v.storage)
                    .and_then(|r| r.as_ref().ok())
                    .and_then(|l| l.iter().find(|c| c.volid == v.volid))
                    .and_then(|c| c.size)
            })
            .or(v.cloudinit.then_some(CLOUDINIT_BYTES));
        if size.is_none() {
            out.checks.push(
                Check::fail(
                    format!("volume:{}", v.key),
                    format!(
                        "the size of {} is not known, so room for it cannot be checked",
                        v.volid
                    ),
                )
                .with_fix("check that the volume exists on its storage (`pvesm list`)"),
            );
        }
        out.volumes.push(VolumePlan {
            key: v.key.clone(),
            volume: v.volid.clone(),
            source_storage: v.storage.clone(),
            bytes: size,
        });
        sized.push((i, size));
    }

    let mut groups: BTreeMap<&str, Group> = BTreeMap::new();
    for (i, size) in &sized {
        let v = &layout.volumes[*i];
        let g = groups.entry(&v.storage).or_insert_with(|| Group {
            source: &v.storage,
            keys: Vec::new(),
            bytes: 0,
        });
        g.keys.push(v.key.clone());
        g.bytes += size.unwrap_or(0);
    }
    // Largest first, so a big group is not left with what the small ones
    // did not take; the name breaks ties, so the answer is stable.
    let mut order: Vec<&Group> = groups.values().collect();
    order.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.source.cmp(b.source)));

    let need_content = match kind {
        GuestKind::Qemu => "images",
        GuestKind::Lxc => "rootdir",
    };
    // Free space is per pool, not per storage ID: two IDs on one pool are
    // not each offered all of it.
    let pool = pools(tgt, target_conf);
    let pool_of = |t: &StorageInfo| pool.get(&t.storage).copied().unwrap_or(usize::MAX);
    let guessed = if target_conf.is_err() {
        "; which storages share a pool was judged by free space only, as the storage config could not be read"
    } else {
        ""
    };
    let mut taken: BTreeMap<usize, u64> = BTreeMap::new();
    for g in order {
        let name = format!("storage:{}", g.source);
        let list = g.keys.join(", ");
        let Some(s) = src.iter().find(|s| s.storage == g.source) else {
            out.checks.push(
                Check::fail(
                    name,
                    format!("{list}: the source does not list storage {}", g.source),
                )
                .with_fix("enable and activate the storage on the source, or move the disk to one that is"),
            );
            out.pairs.push(pair(g, None));
            continue;
        };
        if kind == GuestKind::Lxc && !LXC_STORAGE_TYPES.contains(&s.kind.as_str()) {
            out.checks.push(
                Check::fail(
                    name,
                    format!(
                        "{list}: PVE cannot move a container's volumes off a `{}` storage",
                        s.kind
                    ),
                )
                .with_fix("move the volume to a dir, ZFS, LVM, LVM-thin, btrfs, NFS, CIFS or RBD storage first"),
            );
            out.pairs.push(pair(g, None));
            continue;
        }
        let shared_source = s.shared == Some(true);
        let need = g.bytes + g.bytes.div_ceil(HEADROOM_DIVISOR);
        let usable: Vec<&StorageInfo> = tgt
            .iter()
            .filter(|t| t.enabled != Some(false) && t.active == Some(true))
            .filter(|t| t.has_content(need_content))
            .filter(|t| !(shared_source && t.shared == Some(true)))
            .collect();
        let room = |t: &StorageInfo| {
            t.avail
                .unwrap_or(0)
                .saturating_sub(taken.get(&pool_of(t)).copied().unwrap_or(0))
        };
        let fitting = |t: &&&StorageInfo| room(t) >= need;
        let same = usable
            .iter()
            .filter(|t| t.storage == g.source)
            .find(fitting);
        let best = same.copied().or_else(|| {
            usable
                .iter()
                .filter(fitting)
                .max_by(|a, b| room(a).cmp(&room(b)).then(b.storage.cmp(&a.storage)))
                .copied()
        });
        match best {
            Some(t) => {
                let free = room(t);
                *taken.entry(pool_of(t)).or_default() += need;
                let thin = if THIN.contains(&t.kind.as_str()) {
                    "; a thin pool, counted by provisioned size"
                } else {
                    ""
                };
                let shared = if shared_source {
                    format!(
                        " (source storage is shared: PVE copies the disks, here to the local `{}`)",
                        t.storage
                    )
                } else {
                    String::new()
                };
                out.checks.push(Check::pass(
                    name,
                    format!(
                        "{list} ({}) go to {} ({}, {} free, {} needed with 10% headroom{thin}{guessed}){shared}",
                        human(g.bytes),
                        t.storage,
                        t.kind,
                        human(free),
                        human(need),
                    ),
                ));
                out.pairs.push(pair(g, Some(t.storage.clone())));
            }
            None => {
                let (why, fix) = refuse(shared_source, need_content, &usable, tgt, need, g);
                out.checks
                    .push(Check::fail(name, format!("{list}: {why}")).with_fix(fix));
                out.pairs.push(pair(g, None));
            }
        }
    }
    out.pairs.sort_by(|a, b| a.source.cmp(&b.source));
    out
}

fn pair(g: &Group, target: Option<String>) -> StoragePair {
    StoragePair {
        source: g.source.to_string(),
        target,
        volumes: g.keys.clone(),
        bytes: g.bytes,
    }
}

fn refuse(
    shared_source: bool,
    content: &str,
    usable: &[&StorageInfo],
    tgt: &[StorageInfo],
    need: u64,
    g: &Group,
) -> (String, String) {
    if usable.is_empty() {
        let any_content = tgt
            .iter()
            .any(|t| t.enabled != Some(false) && t.active == Some(true) && t.has_content(content));
        if shared_source && any_content {
            return (
                format!(
                    "{} is on shared storage, and PVE copies it to the target; the target has only shared storage that takes `{content}`, and a copy must land on a local one",
                    g.source
                ),
                "add a local storage on the target that takes this content, or move the disk to local storage on the source".into(),
            );
        }
        return (
            format!("no enabled, active storage on the target takes `{content}` content"),
            format!("enable `{content}` content on a storage of the target, or add one"),
        );
    }
    let best = usable
        .iter()
        .map(|t| (t.storage.as_str(), t.avail.unwrap_or(0)))
        .max_by_key(|x| x.1)
        .unwrap_or(("", 0));
    (
        format!(
            "needs {} on the target ({} of volumes plus 10% headroom) and the roomiest storage, {}, has {} free",
            human(need),
            human(g.bytes),
            best.0,
            human(best.1)
        ),
        "free space on the target storage, or add a larger one".into(),
    )
}
