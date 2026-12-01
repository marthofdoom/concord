//! Pressure history (CON-15, CON-35): what the sampler read from each host and
//! guest, the events worth reading it next to, and how long it is kept.
//!
//! Raw samples are kept [`RAW_SECS`], then folded into five-minute rollups
//! (p50, p90, max per metric) kept [`ROLLUP_KEEP_SECS`]. Rollups are written
//! before the raw rows they summarise are deleted, in one transaction per
//! slice of time, so a crash in between loses nothing and a rerun is a no-op.

use std::collections::BTreeMap;

use concord_core::pressure::{
    dist, GuestPsi, GuestSample, HostEvent, HostPsi, HostSample, PsiAvg, ROLLUP_SECS,
};
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::{int, limit, secs, Store, StoreError};

/// How long raw samples are kept.
pub const RAW_SECS: u64 = 7 * 86_400;
/// How long five-minute rollups are kept.
pub const ROLLUP_KEEP_SECS: u64 = 30 * 86_400;
/// Events are sparse and explain the history around them, so they outlast it.
pub const EVENT_KEEP_SECS: u64 = 90 * 86_400;
/// One rollup transaction covers at most this much time.
const SLICE_SECS: u64 = 6 * 3600;

const HOST_COLUMNS: &str = "t, psi_cpu_some10, psi_cpu_some60, psi_cpu_full10, psi_cpu_full60,
    psi_memory_some10, psi_memory_some60, psi_memory_full10, psi_memory_full60,
    psi_io_some10, psi_io_some60, psi_io_full10, psi_io_full60,
    mem_total, mem_avail, ksm_shared, arc_size, arc_max, threads, uptime_secs, boot_id";
const GUEST_COLUMNS: &str = "t, vmid, cpu, mem, maxmem,
    psi_cpu_some, psi_cpu_full, psi_memory_some, psi_memory_full, psi_io_some, psi_io_full,
    disk_read, disk_write";

/// Appended to the store's migration list.
pub(crate) const MIGRATION: &str = "CREATE TABLE host_sample (
        host TEXT NOT NULL,
        t INTEGER NOT NULL,
        psi_cpu_some10 REAL, psi_cpu_some60 REAL, psi_cpu_full10 REAL, psi_cpu_full60 REAL,
        psi_memory_some10 REAL, psi_memory_some60 REAL, psi_memory_full10 REAL, psi_memory_full60 REAL,
        psi_io_some10 REAL, psi_io_some60 REAL, psi_io_full10 REAL, psi_io_full60 REAL,
        mem_total INTEGER, mem_avail INTEGER, ksm_shared INTEGER,
        arc_size INTEGER, arc_max INTEGER,
        threads INTEGER, uptime_secs REAL, boot_id TEXT,
        PRIMARY KEY (host, t)
    ) WITHOUT ROWID;
    CREATE TABLE guest_sample (
        host TEXT NOT NULL,
        vmid INTEGER NOT NULL,
        t INTEGER NOT NULL,
        cpu REAL, mem INTEGER, maxmem INTEGER,
        psi_cpu_some REAL, psi_cpu_full REAL,
        psi_memory_some REAL, psi_memory_full REAL,
        psi_io_some REAL, psi_io_full REAL,
        disk_read INTEGER, disk_write INTEGER,
        PRIMARY KEY (host, vmid, t)
    ) WITHOUT ROWID;
    CREATE INDEX guest_sample_t ON guest_sample (t);
    CREATE TABLE host_event (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        host TEXT NOT NULL,
        t INTEGER NOT NULL,
        kind TEXT NOT NULL,
        detail TEXT NOT NULL
    );
    CREATE INDEX host_event_host ON host_event (host, t);
    CREATE TABLE sample_rollup (
        scope TEXT NOT NULL CHECK (scope IN ('host', 'guest')),
        host TEXT NOT NULL,
        vmid INTEGER NOT NULL,
        metric TEXT NOT NULL,
        t INTEGER NOT NULL,
        n INTEGER NOT NULL,
        p50 REAL NOT NULL,
        p90 REAL NOT NULL,
        max REAL NOT NULL,
        PRIMARY KEY (scope, host, vmid, metric, t)
    ) WITHOUT ROWID;";

/// One metric over one five-minute bucket.
#[derive(Clone, Debug, PartialEq)]
pub struct Rollup {
    pub metric: String,
    /// Start of the bucket.
    pub t: u64,
    pub n: usize,
    pub p50: f64,
    pub p90: f64,
    pub max: f64,
}

/// What a prune did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    pub raw_host: usize,
    pub raw_guest: usize,
    pub rollups_written: usize,
    pub rollups_dropped: usize,
    pub events_dropped: usize,
}

fn opt_u64(v: Option<i64>) -> Option<u64> {
    v.map(secs)
}

fn host_row(r: &Row<'_>) -> rusqlite::Result<HostSample> {
    let psi = |i: usize| -> rusqlite::Result<PsiAvg> {
        Ok(PsiAvg {
            some_avg10: r.get(i)?,
            some_avg60: r.get(i + 1)?,
            full_avg10: r.get(i + 2)?,
            full_avg60: r.get(i + 3)?,
        })
    };
    Ok(HostSample {
        t: secs(r.get(0)?),
        psi: HostPsi {
            cpu: psi(1)?,
            memory: psi(5)?,
            io: psi(9)?,
        },
        mem_total: opt_u64(r.get(13)?),
        mem_avail: opt_u64(r.get(14)?),
        ksm_shared: opt_u64(r.get(15)?),
        arc_size: opt_u64(r.get(16)?),
        arc_max: opt_u64(r.get(17)?),
        threads: r
            .get::<_, Option<i64>>(18)?
            .and_then(|v| u32::try_from(v).ok()),
        uptime_secs: r.get(19)?,
        boot_id: r.get(20)?,
    })
}

fn guest_row(r: &Row<'_>) -> rusqlite::Result<GuestSample> {
    Ok(GuestSample {
        t: secs(r.get(0)?),
        vmid: crate::vmid_of(r.get(1)?),
        cpu: r.get(2)?,
        mem: opt_u64(r.get(3)?),
        maxmem: opt_u64(r.get(4)?),
        psi: GuestPsi {
            cpu_some: r.get(5)?,
            cpu_full: r.get(6)?,
            memory_some: r.get(7)?,
            memory_full: r.get(8)?,
            io_some: r.get(9)?,
            io_full: r.get(10)?,
        },
        disk_read: opt_u64(r.get(11)?),
        disk_write: opt_u64(r.get(12)?),
    })
}

fn put_host(conn: &Connection, host: &str, s: &HostSample) -> rusqlite::Result<()> {
    let p = &s.psi;
    conn.execute(
        &format!(
            "INSERT OR REPLACE INTO host_sample (host, {HOST_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                     ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)"
        ),
        params![
            host,
            int(s.t),
            p.cpu.some_avg10,
            p.cpu.some_avg60,
            p.cpu.full_avg10,
            p.cpu.full_avg60,
            p.memory.some_avg10,
            p.memory.some_avg60,
            p.memory.full_avg10,
            p.memory.full_avg60,
            p.io.some_avg10,
            p.io.some_avg60,
            p.io.full_avg10,
            p.io.full_avg60,
            s.mem_total.map(int),
            s.mem_avail.map(int),
            s.ksm_shared.map(int),
            s.arc_size.map(int),
            s.arc_max.map(int),
            s.threads,
            s.uptime_secs,
            s.boot_id,
        ],
    )?;
    Ok(())
}

fn put_guest(conn: &Connection, host: &str, g: &GuestSample) -> rusqlite::Result<()> {
    let p = &g.psi;
    conn.execute(
        &format!(
            "INSERT OR REPLACE INTO guest_sample (host, {GUEST_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)"
        ),
        params![
            host,
            int(g.t),
            g.vmid,
            g.cpu,
            g.mem.map(int),
            g.maxmem.map(int),
            p.cpu_some,
            p.cpu_full,
            p.memory_some,
            p.memory_full,
            p.io_some,
            p.io_full,
            g.disk_read.map(int),
            g.disk_write.map(int),
        ],
    )?;
    Ok(())
}

/// The numbers a host sample is rolled up by.
fn host_metrics(s: &HostSample) -> Vec<(&'static str, Option<f64>)> {
    vec![
        ("psi_cpu_some", s.psi.cpu.some_avg10),
        ("psi_cpu_full", s.psi.cpu.full_avg10),
        ("psi_memory_some", s.psi.memory.some_avg10),
        ("psi_memory_full", s.psi.memory.full_avg10),
        ("psi_io_some", s.psi.io.some_avg10),
        ("psi_io_full", s.psi.io.full_avg10),
        ("mem_avail", s.mem_avail.map(|v| v as f64)),
        ("arc_size", s.arc_size.map(|v| v as f64)),
    ]
}

fn guest_metrics(g: &GuestSample) -> Vec<(&'static str, Option<f64>)> {
    vec![
        ("cpu", g.cpu),
        ("mem", g.mem.map(|v| v as f64)),
        ("psi_cpu_some", g.psi.cpu_some),
        ("psi_cpu_full", g.psi.cpu_full),
        ("psi_memory_some", g.psi.memory_some),
        ("psi_memory_full", g.psi.memory_full),
        ("psi_io_some", g.psi.io_some),
        ("psi_io_full", g.psi.io_full),
        ("disk_read", g.disk_read.map(|v| v as f64)),
        ("disk_write", g.disk_write.map(|v| v as f64)),
    ]
}

fn bucket(t: u64) -> u64 {
    t - t % ROLLUP_SECS
}

/// Folds `rows` (time, metrics) into rollups keyed by (vmid, metric, bucket).
fn fold(
    rows: impl Iterator<Item = (u32, u64, Vec<(&'static str, Option<f64>)>)>,
) -> BTreeMap<(u32, &'static str, u64), Vec<f64>> {
    let mut out: BTreeMap<(u32, &'static str, u64), Vec<f64>> = BTreeMap::new();
    for (vmid, t, metrics) in rows {
        for (name, v) in metrics {
            if let Some(v) = v.filter(|v| v.is_finite()) {
                out.entry((vmid, name, bucket(t))).or_default().push(v);
            }
        }
    }
    out
}

fn write_rollups(
    conn: &Connection,
    scope: &str,
    host: &str,
    folded: BTreeMap<(u32, &'static str, u64), Vec<f64>>,
) -> rusqlite::Result<usize> {
    let mut n = 0;
    for ((vmid, metric, t), values) in folded {
        let Some(d) = dist(&values) else { continue };
        conn.execute(
            "INSERT OR REPLACE INTO sample_rollup (scope, host, vmid, metric, t, n, p50, p90, max)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                scope,
                host,
                vmid,
                metric,
                int(t),
                limit(d.n),
                d.p50,
                d.p90,
                d.max
            ],
        )?;
        n += 1;
    }
    Ok(n)
}

impl Store {
    /// One tick of one host in a single transaction: its own reading (if it
    /// could be taken), its guests', and any events. A tick is all there or
    /// not there, so history never has a host reading without its guests.
    pub fn record_tick(
        &self,
        host: &str,
        sample: Option<&HostSample>,
        guests: &[GuestSample],
        events: &[HostEvent],
    ) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        if let Some(s) = sample {
            put_host(&tx, host, s)?;
        }
        for g in guests {
            put_guest(&tx, host, g)?;
        }
        for e in events {
            tx.execute(
                "INSERT INTO host_event (host, t, kind, detail) VALUES (?1, ?2, ?3, ?4)",
                params![host, int(e.t), e.kind, crate::cut(&e.detail)],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Host samples with `from < t <= to`, oldest first.
    pub fn host_samples(
        &self,
        host: &str,
        from: u64,
        to: u64,
    ) -> Result<Vec<HostSample>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {HOST_COLUMNS} FROM host_sample WHERE host = ?1 AND t > ?2 AND t <= ?3
             ORDER BY t"
        ))?;
        let rows = st.query_map(params![host, int(from), int(to)], host_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The newest host sample, however old.
    pub fn latest_host_sample(&self, host: &str) -> Result<Option<HostSample>, StoreError> {
        let conn = self.conn();
        Ok(conn
            .query_row(
                &format!(
                    "SELECT {HOST_COLUMNS} FROM host_sample WHERE host = ?1
                     ORDER BY t DESC LIMIT 1"
                ),
                params![host],
                host_row,
            )
            .optional()?)
    }

    /// A guest's samples with `from < t <= to`, oldest first.
    pub fn guest_samples(
        &self,
        host: &str,
        vmid: u32,
        from: u64,
        to: u64,
    ) -> Result<Vec<GuestSample>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {GUEST_COLUMNS} FROM guest_sample
             WHERE host = ?1 AND vmid = ?2 AND t > ?3 AND t <= ?4 ORDER BY t"
        ))?;
        let rows = st.query_map(params![host, vmid, int(from), int(to)], guest_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Events of a host since `from`, oldest first.
    pub fn host_events(&self, host: &str, from: u64) -> Result<Vec<HostEvent>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT t, kind, detail FROM host_event WHERE host = ?1 AND t > ?2 ORDER BY id",
        )?;
        let rows = st.query_map(params![host, int(from)], |r| {
            Ok(HostEvent {
                t: secs(r.get(0)?),
                kind: r.get(1)?,
                detail: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The newest event of one of `kinds`.
    pub fn last_host_event(
        &self,
        host: &str,
        kinds: &[&str],
    ) -> Result<Option<HostEvent>, StoreError> {
        let conn = self.conn();
        let marks = vec!["?"; kinds.len()].join(", ");
        let sql = format!(
            "SELECT t, kind, detail FROM host_event WHERE host = ? AND kind IN ({marks})
             ORDER BY id DESC LIMIT 1"
        );
        let mut args: Vec<&dyn rusqlite::ToSql> = vec![&host];
        for k in kinds {
            args.push(k);
        }
        Ok(conn
            .query_row(&sql, args.as_slice(), |r| {
                Ok(HostEvent {
                    t: secs(r.get(0)?),
                    kind: r.get(1)?,
                    detail: r.get(2)?,
                })
            })
            .optional()?)
    }

    /// Rollups of a host (`vmid` 0) or guest, oldest first.
    pub fn rollups(
        &self,
        scope_guest: bool,
        host: &str,
        vmid: u32,
        from: u64,
    ) -> Result<Vec<Rollup>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT metric, t, n, p50, p90, max FROM sample_rollup
             WHERE scope = ?1 AND host = ?2 AND vmid = ?3 AND t >= ?4 ORDER BY t, metric",
        )?;
        let rows = st.query_map(
            params![
                if scope_guest { "guest" } else { "host" },
                host,
                vmid,
                int(from)
            ],
            |r| {
                Ok(Rollup {
                    metric: r.get(0)?,
                    t: secs(r.get(1)?),
                    n: usize::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                    p50: r.get(3)?,
                    p90: r.get(4)?,
                    max: r.get(5)?,
                })
            },
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Applies the retention at `now`: rolls raw samples older than
    /// [`RAW_SECS`] up into five-minute buckets, deletes them, and drops
    /// rollups and events past their own age. The cut is aligned down to a
    /// bucket, so every bucket is rolled up from all of its samples or none.
    pub fn prune_samples(&self, now: u64) -> Result<Pruned, StoreError> {
        let cut = bucket(now.saturating_sub(RAW_SECS));
        let mut conn = self.conn();
        let mut out = Pruned::default();
        loop {
            let tx = conn.transaction()?;
            let first: Option<i64> = tx.query_row(
                "SELECT MIN(t) FROM (SELECT MIN(t) AS t FROM host_sample
                                     UNION ALL SELECT MIN(t) FROM guest_sample)",
                [],
                |r| r.get(0),
            )?;
            let Some(first) = first.map(secs).filter(|f| *f < cut) else {
                break;
            };
            let end = (bucket(first) + SLICE_SECS).min(cut);

            let mut hosts: BTreeMap<String, Vec<HostSample>> = BTreeMap::new();
            let host_names: Vec<String> = {
                let mut st = tx.prepare("SELECT DISTINCT host FROM host_sample WHERE t < ?1")?;
                let rows = st.query_map(params![int(end)], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            };
            for h in host_names {
                let mut st = tx.prepare(&format!(
                    "SELECT {HOST_COLUMNS} FROM host_sample WHERE host = ?1 AND t < ?2"
                ))?;
                let rows = st.query_map(params![h, int(end)], host_row)?;
                hosts.insert(h, rows.collect::<Result<_, _>>()?);
            }
            for (h, samples) in &hosts {
                let folded = fold(samples.iter().map(|s| (0, s.t, host_metrics(s))));
                out.rollups_written += write_rollups(&tx, "host", h, folded)?;
            }
            out.raw_host +=
                tx.execute("DELETE FROM host_sample WHERE t < ?1", params![int(end)])?;

            let guest_hosts: Vec<String> = {
                let mut st = tx.prepare("SELECT DISTINCT host FROM guest_sample WHERE t < ?1")?;
                let rows = st.query_map(params![int(end)], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            };
            for h in guest_hosts {
                let mut st = tx.prepare(&format!(
                    "SELECT {GUEST_COLUMNS} FROM guest_sample WHERE host = ?1 AND t < ?2"
                ))?;
                let rows = st.query_map(params![h, int(end)], guest_row)?;
                let samples: Vec<GuestSample> = rows.collect::<Result<_, _>>()?;
                drop(st);
                let folded = fold(samples.iter().map(|g| (g.vmid, g.t, guest_metrics(g))));
                out.rollups_written += write_rollups(&tx, "guest", &h, folded)?;
            }
            out.raw_guest +=
                tx.execute("DELETE FROM guest_sample WHERE t < ?1", params![int(end)])?;
            tx.commit()?;
        }
        out.rollups_dropped = conn.execute(
            "DELETE FROM sample_rollup WHERE t < ?1",
            params![int(now.saturating_sub(ROLLUP_KEEP_SECS))],
        )?;
        out.events_dropped = conn.execute(
            "DELETE FROM host_event WHERE t < ?1",
            params![int(now.saturating_sub(EVENT_KEEP_SECS))],
        )?;
        Ok(out)
    }
}

#[cfg(test)]
#[path = "samples_tests.rs"]
mod tests;
