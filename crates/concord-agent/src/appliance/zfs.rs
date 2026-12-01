//! What the daemon reads about ZFS, behind a trait so the routes can be tested without a pool.
//!
//! Where each format comes from (nothing here is guessed; what could not be checked is not read):
//! - `zpool list -H -p -o ...`: zpool-list(8), `-H` "Scripted mode. Do not display headers, and
//!   separate fields by a single tab", `-p` "Display numbers in parsable (exact) values"; the
//!   property names are zpoolprops(7). With no pool imported it prints nothing and exits 0
//!   (checked on OpenZFS 2.4.4).
//! - `zfs list -H -p -d 2 -o name,used,available`: zfs-list(8), the same two flags, `-d depth`.
//! - `zpool status -p <pool>`: the `config:` table as OpenZFS 2.4.4 printed it for a single-disk
//!   USB pool, ONLINE and SUSPENDED (the captures in `fixtures/`). \[verify\] a pool with a
//!   `raidz`/`mirror` group or with `logs`/`cache`/`spares` sections was not captured: the parser
//!   reads a group by the same two-space indentation and stops at the first section it does not
//!   know, and that is to be confirmed on a real multi-disk pool before anything relies on it.
//! - The module version is `/sys/module/zfs/version`, as the kernel exposes it.
//!
//! Not read, because no output was captured to write a parser against (each is \[verify\]):
//! the `scan:` line (`Pool::scan` is absent), whether an upgrade is available
//! (`Pool::upgrade_available` is always false), and the `zpool import` listing
//! ([`Zfs::importable`] answers [`ZfsError::NotSupported`] from the real backend).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use concord_core::appliance::{ImportablePool, Pool, Vdev};

use super::sys::SysRoot;
use super::{TOOL_OUTPUT_MAX, TOOL_TIMEOUT};
use crate::runner::CommandRunner;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ZfsError {
    #[error("{0}")]
    Failed(String),
    #[error("{0}")]
    NotSupported(String),
}

/// A filesystem dataset's space, in bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dataset {
    pub name: String,
    pub used: u64,
    pub avail: u64,
}

/// One consistent read of the imported pools.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ZfsSnapshot {
    pub pools: Vec<Pool>,
    /// Every dataset down to two levels below its pool (`<pool>/concord/<rootfs>`).
    pub datasets: Vec<Dataset>,
}

impl ZfsSnapshot {
    pub fn dataset(&self, name: &str) -> Option<&Dataset> {
        self.datasets.iter().find(|d| d.name == name)
    }
}

pub trait Zfs: Send + Sync {
    fn snapshot(&self) -> Result<ZfsSnapshot, ZfsError>;
    /// Pools on the attached disks that are not imported (`GET /v1/appliance/pools/importable`).
    fn importable(&self) -> Result<Vec<ImportablePool>, ZfsError>;
}

/// A pool name as zpool-create(8) allows one, less the space: it "must begin with a letter, and
/// can only contain alphanumeric characters as well as the underscore, dash, colon, space and
/// period". A name is read from `zpool list` and passed back as an argument, so one that could
/// be taken for an option, or that the status table cannot hold (a space), is not used.
pub fn pool_name_ok(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'))
}

/// One row of `zpool list -H -p -o name,guid,health,size,allocated,free,fragmentation`.
fn parse_list_row(line: &str) -> Result<Pool, String> {
    let f: Vec<&str> = line.split('\t').collect();
    let [name, guid, health, size, alloc, free, frag] = f.as_slice() else {
        return Err(format!("zpool list: expected 7 fields, got {}", f.len()));
    };
    let num = |what: &str, v: &str| {
        v.parse::<u64>()
            .map_err(|_| format!("zpool list: {what} {v:?} is not a number"))
    };
    if guid.is_empty() || !guid.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("zpool list: guid {guid:?} is not a number"));
    }
    if health.is_empty() {
        return Err("zpool list: empty health".into());
    }
    Ok(Pool {
        name: name.to_string(),
        guid: guid.to_string(),
        state: health.to_string(),
        size: num("size", size)?,
        alloc: num("allocated", alloc)?,
        free: num("free", free)?,
        // [verify] how -p prints fragmentation was not captured: a bare number, a number with
        // `%`, and `-` (none) are all read; anything else leaves it absent.
        frag: frag.trim_end_matches('%').parse().ok(),
        scan: None,
        vdevs: Vec::new(),
        zfs_version: None,
        upgrade_available: false,
    })
}

pub fn parse_pool_list(text: &str) -> Result<Vec<Pool>, String> {
    text.lines()
        .filter(|l| !l.is_empty())
        .map(parse_list_row)
        .collect()
}

/// Rows of `zfs list -H -p -o name,used,available`.
pub fn parse_dataset_list(text: &str) -> Result<Vec<Dataset>, String> {
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            let [name, used, avail] = f.as_slice() else {
                return Err(format!("zfs list: expected 3 fields, got {}", f.len()));
            };
            let num = |v: &str| {
                v.parse::<u64>()
                    .map_err(|_| format!("zfs list: {v:?} is not a number"))
            };
            Ok(Dataset {
                name: name.to_string(),
                used: num(used)?,
                avail: num(avail)?,
            })
        })
        .collect()
}

/// The vdev tree of the `config:` table of `zpool status -p <pool>`: the rows below the pool's
/// own. A leaf is a disk (`by_id`, the name the pool was imported under), anything with
/// children a group (`name`).
pub fn parse_status_vdevs(text: &str) -> Result<Vec<Vdev>, String> {
    let mut lines = text.lines().skip_while(|l| *l != "config:").skip(1);
    let header = lines
        .find(|l| !l.is_empty())
        .ok_or("zpool status: no config table")?;
    if header.split_whitespace().collect::<Vec<_>>() != ["NAME", "STATE", "READ", "WRITE", "CKSUM"]
        || !header.starts_with('\t')
    {
        return Err(format!("zpool status: unexpected table header {header:?}"));
    }
    // (depth, vdev) in table order; depth 1 is a top-level vdev.
    let mut rows: Vec<(usize, Vdev)> = Vec::new();
    let mut seen_pool = false;
    for l in lines {
        let Some(row) = l.strip_prefix('\t') else {
            break;
        };
        let indent = row.len() - row.trim_start_matches(' ').len();
        if indent % 2 != 0 {
            return Err(format!("zpool status: odd indentation in {row:?}"));
        }
        let depth = indent / 2;
        if depth == 0 {
            if seen_pool {
                // A section this parser was not written against (logs, cache, spares).
                break;
            }
            seen_pool = true;
            continue;
        }
        let f: Vec<&str> = row.split_whitespace().collect();
        let [name, state, read, write, cksum, ..] = f.as_slice() else {
            return Err(format!("zpool status: short row {row:?}"));
        };
        let num = |v: &str| {
            v.parse::<u64>()
                .map_err(|_| format!("zpool status: {v:?} is not a count in {row:?}"))
        };
        if depth > rows.last().map_or(0, |(d, _)| *d) + 1 {
            return Err(format!("zpool status: {row:?} is indented past its parent"));
        }
        rows.push((
            depth,
            Vdev {
                name: Some(name.to_string()),
                by_id: None,
                state: state.to_string(),
                read: num(read)?,
                write: num(write)?,
                cksum: num(cksum)?,
                children: Vec::new(),
            },
        ));
    }
    if !seen_pool {
        return Err("zpool status: the config table has no pool row".into());
    }
    // Fold the deepest rows into their parents, last first, so each child lands in order.
    fn build(rows: &[(usize, Vdev)], depth: usize) -> Vec<Vdev> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < rows.len() {
            let mut end = i + 1;
            while end < rows.len() && rows[end].0 > depth {
                end += 1;
            }
            let mut v = rows[i].1.clone();
            v.children = build(&rows[i + 1..end], depth + 1);
            if v.children.is_empty() {
                v.by_id = v.name.take();
            }
            out.push(v);
            i = end;
        }
        out
    }
    Ok(build(&rows, 1))
}

/// The disks of a vdev tree, by the name they were imported under.
pub fn leaf_ids(vdevs: &[Vdev]) -> Vec<String> {
    let mut out = Vec::new();
    for v in vdevs {
        match &v.by_id {
            Some(id) => out.push(id.clone()),
            None => out.extend(leaf_ids(&v.children)),
        }
    }
    out
}

/// The real backend: `zpool` and `zfs`, through the runner.
pub struct ZfsCli {
    pub runner: Arc<dyn CommandRunner>,
    pub zpool: PathBuf,
    pub zfs: PathBuf,
    pub sys: SysRoot,
}

impl ZfsCli {
    fn run(&self, program: &std::path::Path, args: &[&str]) -> Result<String, ZfsError> {
        let o = self
            .runner
            .run(program, args, TOOL_TIMEOUT, TOOL_OUTPUT_MAX)
            .map_err(|e| ZfsError::Failed(e.to_string()))?;
        if !o.ok() {
            let why = o.stderr.lines().next().unwrap_or("").trim().to_string();
            return Err(ZfsError::Failed(format!(
                "{} {}: exit {}: {why}",
                program.display(),
                args.first().copied().unwrap_or(""),
                o.code.map_or("signal".to_string(), |c| c.to_string()),
            )));
        }
        Ok(o.stdout)
    }
}

impl Zfs for ZfsCli {
    fn snapshot(&self) -> Result<ZfsSnapshot, ZfsError> {
        let list = self.run(
            &self.zpool,
            &[
                "list",
                "-H",
                "-p",
                "-o",
                "name,guid,health,size,allocated,free,fragmentation",
            ],
        )?;
        let mut pools = parse_pool_list(&list).map_err(ZfsError::Failed)?;
        let version = self.sys.sys_line("module/zfs/version");
        let mut datasets = Vec::new();
        for p in &mut pools {
            p.zfs_version = version.clone();
            if !pool_name_ok(&p.name) {
                tracing::warn!(pool = %p.name, "pool name is not usable as an argument; its vdevs and datasets are not read");
                continue;
            }
            // A pool whose disks are gone still lists; its status or datasets may not answer.
            // The pool is served either way, so its state reaches the controller.
            match self
                .run(&self.zpool, &["status", "-p", &p.name])
                .and_then(|t| parse_status_vdevs(&t).map_err(ZfsError::Failed))
            {
                Ok(v) => p.vdevs = v,
                Err(e) => tracing::warn!(pool = %p.name, error = %e, "vdevs not read"),
            }
            match self
                .run(
                    &self.zfs,
                    &[
                        "list",
                        "-H",
                        "-p",
                        "-d",
                        "2",
                        "-o",
                        "name,used,available",
                        &p.name,
                    ],
                )
                .and_then(|t| parse_dataset_list(&t).map_err(ZfsError::Failed))
            {
                Ok(d) => datasets.extend(d),
                Err(e) => tracing::warn!(pool = %p.name, error = %e, "datasets not read"),
            }
        }
        Ok(ZfsSnapshot { pools, datasets })
    }

    fn importable(&self) -> Result<Vec<ImportablePool>, ZfsError> {
        // [verify] `zpool import -d /dev/disk/by-id` prints free text, and nothing was captured
        // for the fields the contract needs (last host and hostid, clean export, unsupported
        // features, dedup table). Until that is captured on a real board this is refused, not
        // approximated.
        Err(ZfsError::NotSupported(
            "this agent version cannot list importable pools: the scan's output has not been verified on a board".into(),
        ))
    }
}

/// How long one read of the pools is served again. A `zpool` command on a pool whose disks are
/// gone runs into its deadline, and every poll would start another: with this, callers share
/// one read (and one failure) instead.
pub const SNAPSHOT_TTL: Duration = Duration::from_secs(5);

/// Serves a value for `ttl` and computes it once however many callers ask at the same moment.
pub struct Shared<T> {
    ttl: Duration,
    slot: Mutex<Option<(Instant, T)>>,
}

impl<T: Clone> Shared<T> {
    pub fn new(ttl: Duration) -> Self {
        Shared {
            ttl,
            slot: Mutex::new(None),
        }
    }

    /// The lock is held while `compute` runs: that is what makes the read single.
    pub fn get(&self, compute: impl FnOnce() -> T) -> T {
        let mut s = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, v)) = s.as_ref() {
            if at.elapsed() < self.ttl {
                return v.clone();
            }
        }
        let v = compute();
        *s = Some((Instant::now(), v.clone()));
        v
    }

    pub fn clear(&self) {
        *self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

/// The used and available bytes of the datasets a route asks for, by name.
pub fn dataset_map(s: &ZfsSnapshot) -> BTreeMap<&str, &Dataset> {
    s.datasets.iter().map(|d| (d.name.as_str(), d)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // `zpool status tp` on OpenZFS 2.4.4 (arm64, a single USB disk): as created, suspended after
    // the disk was unplugged under a writer, and after `zpool clear`.
    const ONLINE: &str = include_str!("fixtures/zpool_status_online.txt");
    const SUSPENDED: &str = include_str!("fixtures/zpool_status_suspended.txt");
    const CLEARED: &str = include_str!("fixtures/zpool_status_cleared.txt");

    #[test]
    fn the_captured_status_tables_give_the_disk_and_its_error_counts() {
        let disk = |text: &str| {
            let v = parse_status_vdevs(text).unwrap();
            assert_eq!(v.len(), 1, "{v:?}");
            assert_eq!(v[0].name, None);
            assert!(v[0].children.is_empty());
            (
                v[0].by_id.clone().unwrap(),
                v[0].state.clone(),
                (v[0].read, v[0].write, v[0].cksum),
            )
        };
        let id = "usb-QEMU_QEMU_HARDDISK_ZEDTEST0001-0:0".to_string();
        assert_eq!(disk(ONLINE), (id.clone(), "ONLINE".into(), (0, 0, 0)));
        assert_eq!(disk(SUSPENDED), (id.clone(), "ONLINE".into(), (3, 2, 0)));
        assert_eq!(disk(CLEARED), (id, "ONLINE".into(), (0, 0, 0)));
    }

    #[test]
    fn a_group_nests_by_indentation_and_an_unknown_table_is_refused() {
        // Built from the captured layout, not captured itself (see the module comment).
        let text = "  pool: tank\n state: DEGRADED\nconfig:\n\n\
            \tNAME        STATE     READ WRITE CKSUM\n\
            \ttank        DEGRADED     0     0     0\n\
            \t  raidz2-0  DEGRADED     0     0     0\n\
            \t    usb-A   ONLINE       0     0     0\n\
            \t    usb-B   UNAVAIL      4     5     6  cannot open\n\
            \t  usb-C     ONLINE       0     0     0\n\
            \tlogs\n\
            \t  usb-L     ONLINE       0     0     0\n\n\
            errors: No known data errors\n";
        let v = parse_status_vdevs(text).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].name.as_deref(), Some("raidz2-0"));
        assert_eq!(v[0].by_id, None);
        assert_eq!(v[0].children.len(), 2);
        assert_eq!(v[0].children[1].by_id.as_deref(), Some("usb-B"));
        assert_eq!(v[0].children[1].state, "UNAVAIL");
        assert_eq!(
            (
                v[0].children[1].read,
                v[0].children[1].write,
                v[0].children[1].cksum
            ),
            (4, 5, 6)
        );
        assert_eq!(v[1].by_id.as_deref(), Some("usb-C"));
        assert_eq!(leaf_ids(&v), ["usb-A", "usb-B", "usb-C"]);

        for bad in [
            "no table at all\n".to_string(),
            ONLINE.replace("READ WRITE CKSUM", "READ WRITE"),
            ONLINE.replace(
                "       0     0     0\n\nerrors",
                "       0     x     0\n\nerrors",
            ),
            text.replace("\t    usb-A", "\t      usb-A"),
            text.replace("\t    usb-A", "\t   usb-A"),
            text.replace(
                "usb-B   UNAVAIL      4     5     6  cannot open",
                "usb-B   UNAVAIL",
            ),
        ] {
            assert!(parse_status_vdevs(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn scripted_lists_parse_strictly() {
        assert_eq!(parse_pool_list("").unwrap(), []);
        let p = parse_pool_list(
            "tank\t1234567890123456789\tONLINE\t24000000000000\t18300000000000\t5700000000000\t32\n\
             cold\t42\tSUSPENDED\t10\t4\t6\t-\n",
        )
        .unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(
            (p[0].name.as_str(), p[0].guid.as_str()),
            ("tank", "1234567890123456789")
        );
        assert_eq!(
            (p[0].size, p[0].alloc, p[0].free, p[0].frag),
            (24000000000000, 18300000000000, 5700000000000, Some(32))
        );
        assert_eq!((p[1].state.as_str(), p[1].frag), ("SUSPENDED", None));
        assert_eq!(
            parse_pool_list("t\t1\tONLINE\t1\t1\t1\t7%\n").unwrap()[0].frag,
            Some(7)
        );
        for bad in [
            "no pools available\n",
            "tank\t1\tONLINE\t1\t1\t1\n",
            "tank\tguid\tONLINE\t1\t1\t1\t0\n",
            "tank\t1\tONLINE\t1K\t1\t1\t0\n",
            "tank\t1\t\t1\t1\t1\t0\n",
        ] {
            assert!(parse_pool_list(bad).is_err(), "{bad}");
        }
        let d = parse_dataset_list("tank\t10\t90\ntank/concord\t4\t90\n").unwrap();
        assert_eq!(
            d[1],
            Dataset {
                name: "tank/concord".into(),
                used: 4,
                avail: 90
            }
        );
        assert!(parse_dataset_list("tank\t10\n").is_err());
        assert!(parse_dataset_list("tank\t-\t1\n").is_err());
    }

    #[test]
    fn pool_names_that_could_be_options_are_not_passed_on() {
        for ok in ["tank", "storage", "a1_b-c:d.e"] {
            assert!(pool_name_ok(ok), "{ok}");
        }
        for bad in ["", "-f", "1tank", "my pool", "a/b", "t\tx", "é"] {
            assert!(!pool_name_ok(bad), "{bad}");
        }
    }

    #[test]
    fn concurrent_and_repeated_reads_share_one_computation() {
        let s = Shared::new(Duration::from_secs(60));
        let mut n = 0;
        assert_eq!(
            s.get(|| {
                n += 1;
                n
            }),
            1
        );
        assert_eq!(
            s.get(|| {
                n += 1;
                n
            }),
            1
        );
        s.clear();
        assert_eq!(
            s.get(|| {
                n += 1;
                n
            }),
            2
        );
        let now = Shared::new(Duration::ZERO);
        assert_eq!(now.get(|| 1), 1);
        assert_eq!(now.get(|| 2), 2);
    }
}
