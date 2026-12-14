//! Concord's persistent state, in one SQLite file in the server's state
//! directory: the image each adopted guest runs, how its bind mounts were
//! classified, what the registry last said, the history of every update, and
//! background jobs with their progress.
//!
//! Update journals are not here. The update's crash safety is built on its
//! journal files (fsynced before every change, under a per-guest lock), and
//! they stay files in a journal directory beside this database.
//!
//! One connection behind a mutex: the server's writes are few and small, and
//! one writer at a time is what SQLite does anyway. Every write that touches
//! more than one row is one transaction.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod lease;
mod migration;
mod samples;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use concord_oci::{DeployedImage, Digest, ImageRecords, RecordError};
use concord_placement::{Rule, RuleKind, Source};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use lease::{Acquired, Lease};
pub use migration::{
    Migration, MigrationPatch, MigrationStep, MAX_MIGRATIONS, MAX_MIGRATION_STEPS,
};
pub use samples::{
    free_space, FsSpace, Pruned, Rollup, SampleStore, EVENT_KEEP_SECS, RAW_SECS, ROLLUP_KEEP_SECS,
};

/// Each entry moves the schema one version on, in order, and is never
/// changed once released: a database records how far it got.
const MIGRATIONS: &[&str] = &[
    // 1: image records, bind classes, registry checks, history, jobs.
    "CREATE TABLE images (
        host TEXT NOT NULL,
        vmid INTEGER NOT NULL,
        reference TEXT NOT NULL,
        index_digest TEXT,
        platform_digest TEXT NOT NULL,
        config_digest TEXT NOT NULL,
        template_volid TEXT NOT NULL,
        recorded_at INTEGER NOT NULL,
        PRIMARY KEY (host, vmid)
    );
    CREATE TABLE bind_classes (
        host TEXT NOT NULL,
        vmid INTEGER NOT NULL,
        mp TEXT NOT NULL,
        source TEXT NOT NULL,
        class TEXT NOT NULL CHECK (class IN ('config', 'bulk')),
        set_at INTEGER NOT NULL,
        set_by TEXT NOT NULL,
        PRIMARY KEY (host, vmid, mp)
    );
    CREATE TABLE latest (
        host TEXT NOT NULL,
        vmid INTEGER NOT NULL,
        reference TEXT NOT NULL,
        platform_digest TEXT,
        checked_at INTEGER NOT NULL,
        error TEXT,
        PRIMARY KEY (host, vmid)
    );
    CREATE TABLE events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        host TEXT NOT NULL,
        vmid INTEGER NOT NULL,
        at INTEGER NOT NULL,
        kind TEXT NOT NULL,
        result TEXT NOT NULL CHECK (result IN ('ok', 'failed')),
        detail TEXT NOT NULL,
        backup TEXT,
        parked TEXT,
        error TEXT,
        job TEXT,
        user TEXT
    );
    CREATE INDEX events_guest ON events (host, vmid, id);
    CREATE TABLE jobs (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        host TEXT NOT NULL,
        vmid INTEGER NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('running', 'done', 'failed')),
        user TEXT NOT NULL,
        started_at INTEGER NOT NULL,
        ended_at INTEGER,
        result TEXT,
        error TEXT
    );
    CREATE INDEX jobs_state ON jobs (state);
    CREATE TABLE job_progress (
        job TEXT NOT NULL REFERENCES jobs (id),
        seq INTEGER NOT NULL,
        at INTEGER NOT NULL,
        msg TEXT NOT NULL,
        PRIMARY KEY (job, seq)
    );",
    // 2: placement rules (pins), the operator's and the detectors'.
    "CREATE TABLE placement_rule (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        host TEXT NOT NULL,
        vmid INTEGER NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('prefer', 'hard', 'anti')),
        hosts_json TEXT NOT NULL,
        anti_group TEXT,
        source TEXT NOT NULL CHECK (source IN ('user', 'auto')),
        reason TEXT NOT NULL,
        evidence TEXT NOT NULL,
        recovery_override INTEGER NOT NULL CHECK (recovery_override IN (0, 1)),
        created_by TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        -- Which guest the rule was made for (placement_guest.ident); empty
        -- until the guest is next seen (a rule moved to a guest not yet
        -- observed there). A rule whose guest is gone or replaced keeps its
        -- row with orphaned_at set and applies to nobody.
        guest_ident TEXT NOT NULL DEFAULT '',
        orphaned_at INTEGER
    );
    CREATE INDEX placement_rule_guest ON placement_rule (host, vmid, id);
    CREATE INDEX placement_rule_group ON placement_rule (anti_group);
    -- Who the guest at (host, vmid) is: its creation time where PVE shows
    -- one, else when Concord first saw it. rules_version is the optimistic
    -- lock of the operator's rules.
    CREATE TABLE placement_guest (
        host TEXT NOT NULL,
        vmid INTEGER NOT NULL,
        ident TEXT NOT NULL,
        first_seen INTEGER NOT NULL,
        rules_version INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (host, vmid)
    );",
    // 3: hosts enrolled for updates by `deploy.sh --enroll --server`. The
    // update token's secret and the agent's token are kept here, in this
    // 0600 file; the enrolment key only as its SHA-256.
    "CREATE TABLE enrolments (
        host TEXT PRIMARY KEY,
        node TEXT NOT NULL,
        token_id TEXT NOT NULL,
        update_secret TEXT NOT NULL,
        pool TEXT NOT NULL,
        scratch_vmid_first INTEGER NOT NULL,
        scratch_vmid_last INTEGER NOT NULL,
        template_storage TEXT NOT NULL,
        backup_storage TEXT NOT NULL,
        platform TEXT NOT NULL,
        agent_url TEXT NOT NULL,
        agent_fingerprint TEXT NOT NULL,
        agent_token TEXT NOT NULL,
        key_sha256 TEXT NOT NULL,
        enrolled_at INTEGER NOT NULL,
        enrolled_by TEXT NOT NULL
    );",
    // 4: leases (CON-16).
    lease::MIGRATION,
    // 5: the migration journal (CON-12).
    migration::MIGRATION,
    // 6: the migration token an enrolled host handed over with its
    // enrolment (`deploy.sh --enroll --server`), secret included, in this
    // 0600 file like the update token's. A table of its own: a host
    // enrolled by an older `deploy.sh` has an enrolment and no such token.
    "CREATE TABLE migrate_tokens (
        host TEXT PRIMARY KEY,
        token_id TEXT NOT NULL,
        secret TEXT NOT NULL,
        storages TEXT NOT NULL,
        enrolled_at INTEGER NOT NULL
    );",
];

/// A job's progress stops being recorded past this many lines; the last one
/// says so.
pub const MAX_PROGRESS: usize = 2000;
/// Longer messages are cut: they come from PVE, registries and the agent.
const MAX_TEXT: usize = 4000;

/// Seconds a VM's creation time may lie after the moment Concord first saw it
/// and still be taken as that same VM: PVE's clock and Concord's differ.
const SKEW: u64 = 120;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("state store {path}: {reason}")]
    Open { path: PathBuf, reason: String },
    #[error("state store {path}: schema version {found} is newer than this Concord knows ({known}); upgrade Concord")]
    TooNew {
        path: PathBuf,
        found: u32,
        known: u32,
    },
    #[error("state store: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("state store: {0}")]
    Invalid(String),
    /// A compare-and-set found the data changed since it was read.
    #[error("state store: changed since it was read")]
    Conflict,
}

/// What an operator said a bind holds. Read-only binds need no class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BindClass {
    Config,
    Bulk,
}

impl BindClass {
    pub fn as_str(self) -> &'static str {
        match self {
            BindClass::Config => "config",
            BindClass::Bulk => "bulk",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "config" => Some(BindClass::Config),
            "bulk" => Some(BindClass::Bulk),
            _ => None,
        }
    }
}

/// A class as it was given: for the bind at `mp` while it had `source`. A
/// bind whose source has changed since is not classified any more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindRecord {
    pub mp: String,
    pub source: String,
    pub class: BindClass,
    pub set_at: u64,
    pub set_by: String,
}

/// What the registry said when the guest's reference was last resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Latest {
    pub reference: String,
    pub platform_digest: Option<String>,
    pub checked_at: u64,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Event {
    pub host: String,
    pub vmid: u32,
    pub at: u64,
    pub kind: String,
    /// `ok` or `failed`.
    pub result: String,
    pub detail: String,
    pub backup: Option<String>,
    pub parked: Option<String>,
    pub error: Option<String>,
    pub job: Option<String>,
    pub user: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum JobState {
    Running,
    Done,
    Failed,
}

impl JobState {
    fn as_str(self) -> &'static str {
        match self {
            JobState::Running => "running",
            JobState::Done => "done",
            JobState::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "running" => JobState::Running,
            "done" => JobState::Done,
            _ => JobState::Failed,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Progress {
    pub at: u64,
    pub msg: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub id: String,
    pub kind: String,
    pub host: String,
    pub vmid: u32,
    pub state: JobState,
    pub user: String,
    pub started_at: u64,
    pub ended_at: Option<u64>,
    pub progress: Vec<Progress>,
    pub result: Option<String>,
    pub error: Option<String>,
}

/// A host enrolled for updates: what `[hosts.updates]` would say, with the
/// two secrets the secrets file would hold. Printing it shows no secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Enrolment {
    pub host: String,
    pub node: String,
    pub token_id: String,
    pub update_secret: Zeroizing<String>,
    pub pool: String,
    pub scratch_vmid_first: u32,
    pub scratch_vmid_last: u32,
    pub template_storage: String,
    pub backup_storage: String,
    pub platform: String,
    pub agent_url: String,
    pub agent_fingerprint: String,
    pub agent_token: Zeroizing<String>,
    /// Hex SHA-256 of the key the host keeps to remove its own enrolment.
    pub key_sha256: String,
    pub enrolled_at: u64,
    /// Who made the code it was enrolled with.
    pub enrolled_by: String,
}

impl std::fmt::Debug for Enrolment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Enrolment")
            .field("host", &self.host)
            .field("node", &self.node)
            .field("token_id", &self.token_id)
            .field("pool", &self.pool)
            .field("agent_url", &self.agent_url)
            .finish_non_exhaustive()
    }
}

/// The migration token of an enrolled host: what `[hosts.migrate]` and the
/// secrets file would hold. Printing it shows no secret.
#[derive(Clone, PartialEq, Eq)]
pub struct MigrateToken {
    pub host: String,
    pub token_id: String,
    pub secret: Zeroizing<String>,
    /// The storages the host granted it on: where a guest moved there may land.
    pub storages: Vec<String>,
    pub enrolled_at: u64,
}

impl std::fmt::Debug for MigrateToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MigrateToken")
            .field("host", &self.host)
            .field("token_id", &self.token_id)
            .field("storages", &self.storages)
            .finish_non_exhaustive()
    }
}

/// What importing one record did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Imported {
    Added,
    /// The store already holds exactly this record.
    Same,
    /// The store holds another record for the guest; it is kept.
    Kept(DeployedImage),
}

pub struct Store {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").field("path", &self.path).finish()
    }
}

fn cut(s: &str) -> String {
    if s.len() <= MAX_TEXT {
        return s.to_string();
    }
    let mut end = MAX_TEXT;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

fn digest(s: &str) -> Result<Digest, rusqlite::Error> {
    s.parse().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            "not a digest".into(),
        )
    })
}

fn vmid_of(v: i64) -> u32 {
    u32::try_from(v).unwrap_or(0)
}

fn secs(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn int(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn limit(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

const JOB_COLUMNS: &str = "id, kind, host, vmid, state, user, started_at, ended_at, result, error";
const EVENT_COLUMNS: &str =
    "host, vmid, at, kind, result, detail, backup, parked, error, job, user";
const ENROLMENT_COLUMNS: &str = "host, node, token_id, update_secret, pool, scratch_vmid_first, \
    scratch_vmid_last, template_storage, backup_storage, platform, agent_url, agent_fingerprint, \
    agent_token, key_sha256, enrolled_at, enrolled_by";
const IMAGE_COLUMNS: &str =
    "reference, index_digest, platform_digest, config_digest, template_volid, recorded_at";

impl Store {
    /// Opens (creating, mode 0600) and migrates the database at `path`. A
    /// database from a newer Concord is refused rather than written to.
    pub fn open(path: &Path) -> Result<Store, StoreError> {
        let open_err = |reason: String| StoreError::Open {
            path: path.to_path_buf(),
            reason,
        };
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Created here so it is never, even briefly, readable by others:
            // the history names guests, images and backups.
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .map_err(|e| open_err(e.to_string()))?;
        }
        let conn = Connection::open(path).map_err(|e| open_err(e.to_string()))?;
        Self::init(path, conn)
    }

    /// For tests.
    pub fn in_memory() -> Result<Store, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init(Path::new(":memory:"), conn)
    }

    fn init(path: &Path, mut conn: Connection) -> Result<Store, StoreError> {
        // FULL: a write the API answered for survives a power cut.
        // secure_delete: a removed enrolment's secrets are overwritten, not
        // left in a free page of the file.
        conn.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;
             PRAGMA secure_delete = ON;",
        )?;
        migrate(path, &mut conn, MIGRATIONS)?;
        Ok(Store {
            path: path.to_path_buf(),
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn schema_version(&self) -> Result<u32, StoreError> {
        version(&self.conn())
    }

    // Image records.

    pub fn image(&self, host: &str, vmid: u32) -> Result<Option<DeployedImage>, StoreError> {
        Ok(get_image(&self.conn(), host, vmid)?)
    }

    pub fn put_image(&self, host: &str, vmid: u32, i: &DeployedImage) -> Result<(), StoreError> {
        put_image(&self.conn(), host, vmid, i)?;
        Ok(())
    }

    /// Records a guest's image with its event, together.
    pub fn adopt(
        &self,
        host: &str,
        vmid: u32,
        i: &DeployedImage,
        event: &Event,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        put_image(&tx, host, vmid, i)?;
        add_event(&tx, event)?;
        tx.commit()?;
        Ok(())
    }

    /// Every record, as (host, vmid, image).
    pub fn images(&self) -> Result<Vec<(String, u32, DeployedImage)>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT host, vmid, {IMAGE_COLUMNS} FROM images ORDER BY host, vmid"
        ))?;
        let rows = st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, vmid_of(r.get(1)?), image_at(r, 2)?))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Adds a record unless the guest has one; never replaces one.
    pub fn import_image(
        &self,
        host: &str,
        vmid: u32,
        i: &DeployedImage,
        event: &Event,
    ) -> Result<Imported, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let out = match get_image(&tx, host, vmid)? {
            Some(h) if h == *i => Imported::Same,
            Some(h) => Imported::Kept(h),
            None => {
                put_image(&tx, host, vmid, i)?;
                add_event(&tx, event)?;
                Imported::Added
            }
        };
        tx.commit()?;
        Ok(out)
    }

    // Bind classes.

    pub fn bind_classes(&self, host: &str, vmid: u32) -> Result<Vec<BindRecord>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT mp, source, class, set_at, set_by FROM bind_classes
             WHERE host = ?1 AND vmid = ?2 ORDER BY mp",
        )?;
        let rows = st.query_map(params![host, vmid], |r| {
            let class: String = r.get(2)?;
            Ok(BindRecord {
                mp: r.get(0)?,
                source: r.get(1)?,
                class: BindClass::parse(&class).unwrap_or(BindClass::Bulk),
                set_at: secs(r.get(3)?),
                set_by: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Sets (or replaces) the classes given, as (mp, source, class), all or
    /// none, with their event.
    pub fn set_bind_classes(
        &self,
        host: &str,
        vmid: u32,
        classes: &[(String, String, BindClass)],
        event: &Event,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        for (mp, source, class) in classes {
            // A source names one bind. Left under its old mp as well, it could
            // hold two classes, and the update refuses a bind given two.
            tx.execute(
                "DELETE FROM bind_classes WHERE host = ?1 AND vmid = ?2 AND source = ?3 AND mp <> ?4",
                params![host, vmid, source, mp],
            )?;
            tx.execute(
                "INSERT INTO bind_classes (host, vmid, mp, source, class, set_at, set_by)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (host, vmid, mp) DO UPDATE SET
                   source = excluded.source, class = excluded.class,
                   set_at = excluded.set_at, set_by = excluded.set_by",
                params![
                    host,
                    vmid,
                    mp,
                    source,
                    class.as_str(),
                    int(event.at),
                    event.user.as_deref().unwrap_or("")
                ],
            )?;
        }
        add_event(&tx, event)?;
        tx.commit()?;
        Ok(())
    }

    // Registry checks.

    pub fn latest(&self, host: &str, vmid: u32) -> Result<Option<Latest>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT reference, platform_digest, checked_at, error FROM latest
                 WHERE host = ?1 AND vmid = ?2",
                params![host, vmid],
                |r| {
                    Ok(Latest {
                        reference: r.get(0)?,
                        platform_digest: r.get(1)?,
                        checked_at: secs(r.get(2)?),
                        error: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn set_latest(&self, host: &str, vmid: u32, l: &Latest) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO latest (host, vmid, reference, platform_digest, checked_at, error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (host, vmid) DO UPDATE SET reference = excluded.reference,
               platform_digest = excluded.platform_digest, checked_at = excluded.checked_at,
               error = excluded.error",
            params![
                host,
                vmid,
                l.reference,
                l.platform_digest,
                int(l.checked_at),
                l.error.as_deref().map(cut)
            ],
        )?;
        Ok(())
    }

    // Placement rules.

    /// A guest's rules, the operator's and the detectors', in the order they
    /// were made. Orphaned rules (their guest is gone or was replaced) are not
    /// the guest's.
    pub fn placement_rules(&self, host: &str, vmid: u32) -> Result<Vec<Rule>, StoreError> {
        let conn = self.conn();
        rules_of(&conn, host, vmid)
    }

    /// The rules and their version, read under one hold of the store: the
    /// version is exactly that of the rules returned, so a `PUT` quoting it
    /// cannot overwrite a write that landed between two reads.
    pub fn placement_rules_versioned(
        &self,
        host: &str,
        vmid: u32,
    ) -> Result<(Vec<Rule>, u64), StoreError> {
        let conn = self.conn();
        Ok((rules_of(&conn, host, vmid)?, version_of(&conn, host, vmid)?))
    }

    /// The version of the operator's rules of a guest: what a `PUT` must
    /// quote. It changes with every write, including a move or an orphaning.
    pub fn placement_version(&self, host: &str, vmid: u32) -> Result<u64, StoreError> {
        let conn = self.conn();
        version_of(&conn, host, vmid)
    }

    /// The members of an anti-affinity group: every guest with an active anti
    /// rule naming one of `groups`, as (host, vmid, group). The (host, vmid)
    /// is where the guest runs: rules follow it (`move_placement`).
    pub fn anti_members(
        &self,
        groups: &[String],
    ) -> Result<Vec<(String, u32, String)>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT host, vmid, anti_group FROM placement_rule
             WHERE kind = 'anti' AND anti_group IS NOT NULL AND orphaned_at IS NULL ORDER BY id",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                vmid_of(r.get(1)?),
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let row = row?;
            if groups.contains(&row.2) {
                out.push(row);
            }
        }
        Ok(out)
    }

    /// Replaces all of a guest's user rules with `rules`, with the event that
    /// says so, all or none, if the rules are still at `expected` (what
    /// `placement_version` said when they were read); otherwise `Conflict`.
    /// Returns the new version. A rule that is unchanged (same kind, hosts,
    /// group, reason and override) keeps who made it and when; only new and
    /// changed rules carry the stamp they came in with. The detectors' rules
    /// are not touched: nobody edits those.
    pub fn set_user_placement(
        &self,
        host: &str,
        vmid: u32,
        rules: &[Rule],
        event: &Event,
        expected: u64,
    ) -> Result<u64, StoreError> {
        if rules.iter().any(|r| r.source != Source::User) {
            return Err(StoreError::Invalid(
                "only user rules are set by hand".into(),
            ));
        }
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        if version_of(&tx, host, vmid)? != expected {
            return Err(StoreError::Conflict);
        }
        let mut old: Vec<Rule> = {
            let mut st = tx.prepare(&format!(
                "SELECT {RULE_COLUMNS} FROM placement_rule
                 WHERE host = ?1 AND vmid = ?2 AND source = 'user' AND orphaned_at IS NULL
                 ORDER BY id"
            ))?;
            let rows = st.query_map(params![host, vmid], rule_at)?;
            rows.collect::<Result<_, _>>()?
        };
        let ident = ident_of(&tx, host, vmid)?;
        tx.execute(
            "DELETE FROM placement_rule
             WHERE host = ?1 AND vmid = ?2 AND source = 'user' AND orphaned_at IS NULL",
            params![host, vmid],
        )?;
        for r in rules {
            let r = match old.iter().position(|o| same_user_rule(o, r)) {
                Some(i) => {
                    let o = old.swap_remove(i);
                    Rule {
                        created_by: o.created_by,
                        created_at: o.created_at,
                        ..r.clone()
                    }
                }
                None => r.clone(),
            };
            put_rule(&tx, host, vmid, &r, &ident, None)?;
        }
        let v = bump_version(&tx, host, vmid)?;
        add_event(&tx, event)?;
        tx.commit()?;
        Ok(v)
    }

    /// The guest at (`from_host`, `vmid`) now runs as (`to_host`, `to_vmid`):
    /// its operator's rules move with it, in one step with an audit event, so
    /// that pins, anti-affinity membership and the §7.1 guard on the copy left
    /// behind keep describing the guest. **The migration engine calls this at
    /// the handover, in the same journal step that switches the guest over.**
    /// The detectors' rules stay (the target's are derived from its own
    /// config). Refuses when the target already has rules of its own.
    pub fn move_placement(
        &self,
        from_host: &str,
        vmid: u32,
        to_host: &str,
        to_vmid: u32,
    ) -> Result<usize, StoreError> {
        if (from_host, vmid) == (to_host, to_vmid) {
            return Err(StoreError::Invalid("the guest does not move".into()));
        }
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let busy: i64 = tx.query_row(
            "SELECT COUNT(*) FROM placement_rule
             WHERE host = ?1 AND vmid = ?2 AND source = 'user' AND orphaned_at IS NULL",
            params![to_host, to_vmid],
            |r| r.get(0),
        )?;
        if busy > 0 {
            return Err(StoreError::Invalid(
                "the target already has placement rules of its own".into(),
            ));
        }
        // The target's identity if it was already seen; else the rules wait,
        // unattached, for `observe_guest` to claim them.
        let ident = ident_of(&tx, to_host, to_vmid)?;
        let moved = tx.execute(
            "UPDATE placement_rule SET host = ?3, vmid = ?4, guest_ident = ?5
             WHERE host = ?1 AND vmid = ?2 AND source = 'user' AND orphaned_at IS NULL",
            params![from_host, vmid, to_host, to_vmid, ident],
        )?;
        if moved > 0 {
            bump_version(&tx, from_host, vmid)?;
            bump_version(&tx, to_host, to_vmid)?;
            add_event(
                &tx,
                &Event {
                    host: to_host.to_string(),
                    vmid: to_vmid,
                    at: now_secs(),
                    kind: "pin".into(),
                    result: "ok".into(),
                    detail: format!("placement rules moved with the guest from {from_host}/{vmid}"),
                    backup: None,
                    parked: None,
                    error: None,
                    job: None,
                    user: None,
                },
            )?;
        }
        tx.commit()?;
        Ok(moved)
    }

    /// Notes that the guest at (`host`, `vmid`) was seen at `now`. `ctime` is
    /// its creation time where PVE shows one (QEMU `meta: ctime=`; containers
    /// have none, so those are known by when Concord first saw them).
    /// `config_known` says whether PVE showed the config at all: a withheld
    /// config has no `ctime` either, which proves nothing. Returns how many
    /// rules were orphaned.
    ///
    /// A guest that is not the one the rules were made for leaves them
    /// orphaned rather than inheriting a pin it never had:
    /// - its creation time differs;
    /// - the stored identity is a creation time and the config is visible
    ///   without one (PVE sets `meta` when it creates a VM, and root can
    ///   delete it (`qm set <vmid> --delete meta`), and Concord then treats
    ///   the VM as a different guest, like a restore of a backup made before
    ///   `meta` existed, so its rules go to `pin orphans`);
    /// - the stored identity is "first seen at T" and a creation time later
    ///   than T shows up (the same guest had its `meta` from the start, so
    ///   its creation predates T; `SKEW` allows for the clocks of PVE and
    ///   Concord differing).
    ///
    /// The same guest coming back (a creation time that matches) takes its
    /// rules back.
    pub fn observe_guest(
        &self,
        host: &str,
        vmid: u32,
        ctime: Option<u64>,
        config_known: bool,
        now: u64,
    ) -> Result<usize, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let row: Option<String> = tx
            .query_row(
                "SELECT ident FROM placement_guest WHERE host = ?1 AND vmid = ?2",
                params![host, vmid],
                |r| r.get(0),
            )
            .optional()?;
        let seen_at = row
            .as_deref()
            .and_then(|e| e.strip_prefix("seen:"))
            .and_then(|t| t.parse::<u64>().ok());
        let was_seen = row.as_deref().is_some_and(|e| e.starts_with("seen:"));
        let ident = match (ctime, row.as_deref()) {
            (Some(c), _) => format!("ctime:{c}"),
            (None, Some(e)) if e.starts_with("ctime:") && config_known => format!("seen:{now}"),
            (None, Some(e)) if !e.is_empty() => e.to_string(),
            (None, _) => format!("seen:{now}"),
        };
        // `seen:` gaining a creation time: the same guest, unless it was
        // created after Concord first saw the old one.
        let rekey = was_seen && ctime.is_none_or(|c| seen_at.is_none_or(|t| c <= t + SKEW));
        let mut orphaned = 0;
        match row.as_deref() {
            Some(e) if e == ident => {}
            // First sight, a rule-less row made by a write, or a guest whose
            // creation time has become visible (see `rekey`): the same guest.
            None | Some("") => {}
            Some(old) if rekey => {
                tx.execute(
                    "UPDATE placement_rule SET guest_ident = ?3
                     WHERE host = ?1 AND vmid = ?2 AND guest_ident = ?4",
                    params![host, vmid, ident, old],
                )?;
            }
            Some(_) => {
                orphaned = tx.execute(
                    "UPDATE placement_rule SET orphaned_at = ?3
                     WHERE host = ?1 AND vmid = ?2 AND source = 'user' AND orphaned_at IS NULL
                       AND guest_ident <> '' AND guest_ident <> ?4",
                    params![host, vmid, int(now), ident],
                )?;
            }
        }
        tx.execute(
            "INSERT INTO placement_guest (host, vmid, ident, first_seen) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (host, vmid) DO UPDATE SET ident = excluded.ident",
            params![host, vmid, ident, int(now)],
        )?;
        // Rules waiting for a guest to be seen are this one's; rules this very
        // guest left behind when it vanished are its own again.
        let claimed = tx.execute(
            "UPDATE placement_rule SET guest_ident = ?3
             WHERE host = ?1 AND vmid = ?2 AND guest_ident = '' AND orphaned_at IS NULL",
            params![host, vmid, ident],
        )?;
        // Only a creation time proves it is the same guest: "first seen" would
        // also match a replacement seen within the same second.
        let back = tx.execute(
            "UPDATE placement_rule SET orphaned_at = NULL
             WHERE host = ?1 AND vmid = ?2 AND orphaned_at IS NOT NULL AND guest_ident = ?3
               AND ?3 LIKE 'ctime:%'
               AND NOT EXISTS (SELECT 1 FROM placement_rule x
                               WHERE x.host = ?1 AND x.vmid = ?2 AND x.orphaned_at IS NULL
                                 AND x.source = 'user')",
            params![host, vmid, ident],
        )?;
        if orphaned + claimed + back > 0 {
            bump_version(&tx, host, vmid)?;
        }
        tx.commit()?;
        Ok(orphaned)
    }

    /// Orphans the operator's rules of guests that are not in `live` as
    /// (host, vmid), on `answered` hosts only: a host that did not answer
    /// says nothing about its guests. The rules stay, apart, until the
    /// operator discards them or the same guest returns. Returns how many
    /// rules were orphaned.
    pub fn orphan_absent(
        &self,
        live: &[(String, u32)],
        answered: &[String],
        now: u64,
    ) -> Result<usize, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let keys: Vec<(String, u32)> = {
            let mut st = tx.prepare(
                "SELECT DISTINCT host, vmid FROM placement_rule
                 WHERE source = 'user' AND orphaned_at IS NULL AND guest_ident <> ''",
            )?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, vmid_of(r.get(1)?))))?;
            rows.collect::<Result<_, _>>()?
        };
        let mut n = 0;
        for (host, vmid) in keys {
            if !answered.contains(&host) || live.iter().any(|(h, v)| *h == host && *v == vmid) {
                continue;
            }
            n += tx.execute(
                "UPDATE placement_rule SET orphaned_at = ?3
                 WHERE host = ?1 AND vmid = ?2 AND source = 'user' AND orphaned_at IS NULL",
                params![host, vmid, int(now)],
            )?;
            // Forgotten, but the row stays: the version only ever goes up.
            tx.execute(
                "UPDATE placement_guest SET ident = '' WHERE host = ?1 AND vmid = ?2",
                params![host, vmid],
            )?;
            bump_version(&tx, &host, vmid)?;
        }
        tx.commit()?;
        Ok(n)
    }

    /// Operator rules that apply to no guest: the guest is gone, or another
    /// guest took its place. Oldest first.
    pub fn placement_orphans(&self) -> Result<Vec<Orphan>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT host, vmid, orphaned_at, {RULE_COLUMNS} FROM placement_rule
             WHERE orphaned_at IS NOT NULL ORDER BY orphaned_at, id"
        ))?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                vmid_of(r.get(1)?),
                secs(r.get(2)?),
                rule_at_from(r, 3)?,
            ))
        })?;
        let mut out: Vec<Orphan> = Vec::new();
        for row in rows {
            let (host, vmid, at, rule) = row?;
            match out
                .iter_mut()
                .find(|o| o.host == host && o.vmid == vmid && o.orphaned_at == at)
            {
                Some(o) => o.rules.push(rule),
                None => out.push(Orphan {
                    host,
                    vmid,
                    orphaned_at: at,
                    rules: vec![rule],
                }),
            }
        }
        Ok(out)
    }

    /// Deletes one orphaned set, with the event that says so. False when
    /// there was no such set.
    pub fn discard_orphan(
        &self,
        host: &str,
        vmid: u32,
        orphaned_at: u64,
        event: &Event,
    ) -> Result<bool, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let n = tx.execute(
            "DELETE FROM placement_rule WHERE host = ?1 AND vmid = ?2 AND orphaned_at = ?3",
            params![host, vmid, int(orphaned_at)],
        )?;
        if n > 0 {
            add_event(&tx, event)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Makes a guest's automatic rules `rules` and no others, stamped `now`;
    /// rules that stay keep their stamp. True when anything changed. A cause
    /// that went away takes its rule with it here, in the same step that
    /// notices it.
    pub fn sync_auto_placement(
        &self,
        host: &str,
        vmid: u32,
        rules: &[Rule],
        now: u64,
    ) -> Result<bool, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let mut stale: Vec<(i64, Rule)> = {
            let mut st = tx.prepare(&format!(
                "SELECT id, {RULE_COLUMNS} FROM placement_rule
                 WHERE host = ?1 AND vmid = ?2 AND source = 'auto' ORDER BY id"
            ))?;
            let rows = st.query_map(params![host, vmid], |r| {
                Ok((r.get(0)?, rule_at_from(r, 1)?))
            })?;
            rows.collect::<Result<_, _>>()?
        };
        let same = |a: &Rule, b: &Rule| {
            a.kind == b.kind
                && a.hosts == b.hosts
                && a.reason == b.reason
                && a.evidence == b.evidence
        };
        let mut changed = false;
        for r in rules {
            if r.source != Source::Auto {
                return Err(StoreError::Invalid("not an automatic rule".into()));
            }
            match stale.iter().position(|(_, old)| same(old, r)) {
                Some(i) => {
                    stale.swap_remove(i);
                }
                None => {
                    let r = Rule {
                        created_at: now,
                        ..r.clone()
                    };
                    put_rule(&tx, host, vmid, &r, "", None)?;
                    changed = true;
                }
            }
        }
        for (id, _) in stale {
            tx.execute("DELETE FROM placement_rule WHERE id = ?1", params![id])?;
            changed = true;
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Drops the automatic rules of guests that are not in `live`, as
    /// (host, vmid): a guest that is gone has no hardware to be tied to.
    /// The operator's rules for it are kept, since a guest can come back.
    pub fn prune_auto_placement(&self, live: &[(String, u32)]) -> Result<usize, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let all: Vec<(i64, String, u32)> = {
            let mut st =
                tx.prepare("SELECT id, host, vmid FROM placement_rule WHERE source = 'auto'")?;
            let rows = st.query_map([], |r| {
                Ok((r.get(0)?, r.get::<_, String>(1)?, vmid_of(r.get(2)?)))
            })?;
            rows.collect::<Result<_, _>>()?
        };
        let mut n = 0;
        for (id, host, vmid) in all {
            if !live.iter().any(|(h, v)| *h == host && *v == vmid) {
                tx.execute("DELETE FROM placement_rule WHERE id = ?1", params![id])?;
                n += 1;
            }
        }
        tx.commit()?;
        Ok(n)
    }

    // History.

    pub fn add_event(&self, e: &Event) -> Result<(), StoreError> {
        add_event(&self.conn(), e)?;
        Ok(())
    }

    /// The guest's history, newest first, at most `max`.
    pub fn events(&self, host: &str, vmid: u32, max: usize) -> Result<Vec<Event>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {EVENT_COLUMNS} FROM events WHERE host = ?1 AND vmid = ?2
             ORDER BY id DESC LIMIT ?3"
        ))?;
        let rows = st.query_map(params![host, vmid, limit(max)], event_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The newest event of one of `kinds`.
    pub fn last_event(
        &self,
        host: &str,
        vmid: u32,
        kinds: &[&str],
    ) -> Result<Option<Event>, StoreError> {
        let conn = self.conn();
        let marks = vec!["?"; kinds.len()].join(", ");
        let sql = format!(
            "SELECT {EVENT_COLUMNS} FROM events WHERE host = ? AND vmid = ? AND kind IN ({marks})
             ORDER BY id DESC LIMIT 1"
        );
        let mut args: Vec<&dyn rusqlite::ToSql> = vec![&host, &vmid];
        for k in kinds {
            args.push(k);
        }
        Ok(conn
            .query_row(&sql, args.as_slice(), event_row)
            .optional()?)
    }

    // Jobs.

    pub fn create_job(&self, j: &Job) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO jobs (id, kind, host, vmid, state, user, started_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                j.id,
                j.kind,
                j.host,
                j.vmid,
                j.state.as_str(),
                j.user,
                int(j.started_at)
            ],
        )?;
        Ok(())
    }

    /// Appends a progress line, unless the job already has [`MAX_PROGRESS`].
    pub fn add_progress(&self, job: &str, at: u64, msg: &str) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM job_progress WHERE job = ?1",
            params![job],
            |r| r.get(0),
        )?;
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        if n < MAX_PROGRESS {
            let msg = if n + 1 == MAX_PROGRESS {
                "(further progress is not recorded)".to_string()
            } else {
                cut(msg)
            };
            tx.execute(
                "INSERT INTO job_progress (job, seq, at, msg) VALUES (?1, ?2, ?3, ?4)",
                params![job, limit(n), int(at), msg],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Ends a job and records what it did in the guest's history, together.
    pub fn finish_job(
        &self,
        id: &str,
        state: JobState,
        at: u64,
        result: Option<&str>,
        error: Option<&str>,
        event: Option<&Event>,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE jobs SET state = ?2, ended_at = ?3, result = ?4, error = ?5 WHERE id = ?1",
            params![id, state.as_str(), int(at), result.map(cut), error.map(cut)],
        )?;
        if let Some(e) = event {
            add_event(&tx, e)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn job(&self, id: &str) -> Result<Option<Job>, StoreError> {
        let conn = self.conn();
        let Some(mut job) = conn
            .query_row(
                &format!("SELECT {JOB_COLUMNS} FROM jobs WHERE id = ?1"),
                params![id],
                job_row,
            )
            .optional()?
        else {
            return Ok(None);
        };
        job.progress = progress(&conn, id)?;
        Ok(Some(job))
    }

    /// Running jobs, or the most recent `max` of all, newest first.
    pub fn jobs(&self, active_only: bool, max: usize) -> Result<Vec<Job>, StoreError> {
        let conn = self.conn();
        let filter = if active_only {
            "WHERE state = 'running'"
        } else {
            ""
        };
        let mut st = conn.prepare(&format!(
            "SELECT {JOB_COLUMNS} FROM jobs {filter} ORDER BY started_at DESC, rowid DESC LIMIT ?1"
        ))?;
        let jobs: Vec<Job> = st
            .query_map(params![limit(max)], job_row)?
            .collect::<Result<_, _>>()?;
        jobs.into_iter()
            .map(|mut j| {
                j.progress = progress(&conn, &j.id)?;
                Ok(j)
            })
            .collect()
    }

    // Enrolments.

    /// Adds the host's enrolment, or replaces the one it has.
    pub fn put_enrolment(&self, e: &Enrolment) -> Result<(), StoreError> {
        self.conn().execute(
            &format!(
                "INSERT OR REPLACE INTO enrolments ({ENROLMENT_COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"
            ),
            params![
                e.host,
                e.node,
                e.token_id,
                e.update_secret.as_str(),
                e.pool,
                e.scratch_vmid_first,
                e.scratch_vmid_last,
                e.template_storage,
                e.backup_storage,
                e.platform,
                e.agent_url,
                e.agent_fingerprint,
                e.agent_token.as_str(),
                e.key_sha256,
                int(e.enrolled_at),
                e.enrolled_by
            ],
        )?;
        Ok(())
    }

    /// Adds or replaces the host's enrolment together with its migration
    /// token, in one step: the token the host had before goes, and `migrate`
    /// (when the host sent one) takes its place, so the two are never of
    /// different enrolments.
    pub fn put_enrolment_with_migrate(
        &self,
        e: &Enrolment,
        migrate: Option<&MigrateToken>,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            &format!(
                "INSERT OR REPLACE INTO enrolments ({ENROLMENT_COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"
            ),
            params![
                e.host,
                e.node,
                e.token_id,
                e.update_secret.as_str(),
                e.pool,
                e.scratch_vmid_first,
                e.scratch_vmid_last,
                e.template_storage,
                e.backup_storage,
                e.platform,
                e.agent_url,
                e.agent_fingerprint,
                e.agent_token.as_str(),
                e.key_sha256,
                int(e.enrolled_at),
                e.enrolled_by
            ],
        )?;
        tx.execute(
            "DELETE FROM migrate_tokens WHERE host = ?1",
            params![e.host],
        )?;
        if let Some(m) = migrate {
            // Stored under the enrolment's host whatever the token says.
            tx.execute(
                "INSERT INTO migrate_tokens (host, token_id, secret, storages, enrolled_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    e.host,
                    m.token_id,
                    m.secret.as_str(),
                    m.storages.join(","),
                    int(m.enrolled_at)
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The migration token the host enrolled with, if it sent one.
    pub fn migrate_token(&self, host: &str) -> Result<Option<MigrateToken>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT host, token_id, secret, storages, enrolled_at
                 FROM migrate_tokens WHERE host = ?1",
                params![host],
                |r| {
                    let storages: String = r.get(3)?;
                    Ok(MigrateToken {
                        host: r.get(0)?,
                        token_id: r.get(1)?,
                        secret: Zeroizing::new(r.get(2)?),
                        storages: storages
                            .split(',')
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect(),
                        enrolled_at: secs(r.get(4)?),
                    })
                },
            )
            .optional()?)
    }

    pub fn enrolment(&self, host: &str) -> Result<Option<Enrolment>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {ENROLMENT_COLUMNS} FROM enrolments WHERE host = ?1"),
                params![host],
                enrolment_row,
            )
            .optional()?)
    }

    pub fn enrolments(&self) -> Result<Vec<Enrolment>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {ENROLMENT_COLUMNS} FROM enrolments ORDER BY host"
        ))?;
        let rows = st.query_map([], enrolment_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Whether there was one to remove. The host's migration token goes
    /// with it.
    pub fn remove_enrolment(&self, host: &str) -> Result<bool, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let n = tx.execute("DELETE FROM enrolments WHERE host = ?1", params![host])?;
        tx.execute("DELETE FROM migrate_tokens WHERE host = ?1", params![host])?;
        tx.commit()?;
        Ok(n > 0)
    }

    /// Jobs a previous run of the server left running: it stopped while they
    /// ran. Each is marked failed, with an event in its guest's history.
    pub fn fail_interrupted(&self, at: u64) -> Result<Vec<Job>, StoreError> {
        const WHY: &str = "the server stopped while this job ran";
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let stale: Vec<Job> = {
            let mut st = tx.prepare(&format!(
                "SELECT {JOB_COLUMNS} FROM jobs WHERE state = 'running'"
            ))?;
            let rows = st.query_map([], job_row)?;
            rows.collect::<Result<_, _>>()?
        };
        for j in &stale {
            tx.execute(
                "UPDATE jobs SET state = 'failed', ended_at = ?2, error = ?3 WHERE id = ?1",
                params![j.id, int(at), WHY],
            )?;
            add_event(
                &tx,
                &Event {
                    host: j.host.clone(),
                    vmid: j.vmid,
                    at,
                    kind: j.kind.clone(),
                    result: "failed".into(),
                    detail: WHY.into(),
                    backup: None,
                    parked: None,
                    error: Some(WHY.into()),
                    job: Some(j.id.clone()),
                    user: Some(j.user.clone()),
                },
            )?;
        }
        tx.commit()?;
        Ok(stale)
    }
}

fn version(conn: &Connection) -> Result<u32, StoreError> {
    let has: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_version'",
        [],
        |r| r.get(0),
    )?;
    if has == 0 {
        return Ok(0);
    }
    let v: i64 = conn.query_row("SELECT version FROM schema_version", [], |r| r.get(0))?;
    u32::try_from(v).map_err(|_| StoreError::Invalid("schema version out of range".into()))
}

/// Applies the migrations past the database's version, each in one
/// transaction with the version it reaches.
fn migrate(path: &Path, conn: &mut Connection, migrations: &[&str]) -> Result<(), StoreError> {
    let known = u32::try_from(migrations.len()).unwrap_or(u32::MAX);
    let found = version(conn)?;
    if found > known {
        return Err(StoreError::TooNew {
            path: path.to_path_buf(),
            found,
            known,
        });
    }
    for (i, sql) in migrations.iter().enumerate().skip(found as usize) {
        let tx = conn.transaction()?;
        if i == 0 {
            tx.execute_batch(
                "CREATE TABLE schema_version (version INTEGER NOT NULL);
                 INSERT INTO schema_version (version) VALUES (0);",
            )?;
        }
        tx.execute_batch(sql)?;
        tx.execute(
            "UPDATE schema_version SET version = ?1",
            params![limit(i + 1)],
        )?;
        tx.commit()?;
    }
    Ok(())
}

const RULE_COLUMNS: &str = "kind, hosts_json, anti_group, source, reason, evidence,
    recovery_override, created_by, created_at";

fn rule_at(r: &rusqlite::Row<'_>) -> rusqlite::Result<Rule> {
    rule_at_from(r, 0)
}

fn rule_at_from(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<Rule> {
    let bad = |what: &str| {
        rusqlite::Error::FromSqlConversionFailure(at, rusqlite::types::Type::Text, what.into())
    };
    let kind: String = r.get(at)?;
    let hosts: String = r.get(at + 1)?;
    let source: String = r.get(at + 3)?;
    Ok(Rule {
        kind: RuleKind::parse(&kind).ok_or_else(|| bad("not a rule kind"))?,
        hosts: serde_json::from_str(&hosts).map_err(|_| bad("not a host list"))?,
        group: r.get(at + 2)?,
        source: Source::parse(&source).ok_or_else(|| bad("not a rule source"))?,
        reason: r.get(at + 4)?,
        evidence: r.get(at + 5)?,
        recovery_override: r.get::<_, i64>(at + 6)? != 0,
        created_by: r.get(at + 7)?,
        created_at: secs(r.get(at + 8)?),
    })
}

/// Operator rules that apply to no guest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Orphan {
    pub host: String,
    pub vmid: u32,
    pub orphaned_at: u64,
    pub rules: Vec<Rule>,
}

fn same_user_rule(a: &Rule, b: &Rule) -> bool {
    a.kind == b.kind
        && a.hosts == b.hosts
        && a.group == b.group
        && a.reason == b.reason
        && a.recovery_override == b.recovery_override
}

fn rules_of(conn: &Connection, host: &str, vmid: u32) -> Result<Vec<Rule>, StoreError> {
    let mut st = conn.prepare(&format!(
        "SELECT {RULE_COLUMNS} FROM placement_rule
         WHERE host = ?1 AND vmid = ?2 AND orphaned_at IS NULL ORDER BY id"
    ))?;
    let rows = st.query_map(params![host, vmid], rule_at)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn version_of(conn: &Connection, host: &str, vmid: u32) -> Result<u64, StoreError> {
    let v: Option<i64> = conn
        .query_row(
            "SELECT rules_version FROM placement_guest WHERE host = ?1 AND vmid = ?2",
            params![host, vmid],
            |r| r.get(0),
        )
        .optional()?;
    Ok(v.map_or(0, secs))
}

/// The identity of the guest at the key, empty when it has not been seen.
fn ident_of(conn: &Connection, host: &str, vmid: u32) -> Result<String, StoreError> {
    Ok(conn
        .query_row(
            "SELECT ident FROM placement_guest WHERE host = ?1 AND vmid = ?2",
            params![host, vmid],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_default())
}

fn bump_version(conn: &Connection, host: &str, vmid: u32) -> Result<u64, StoreError> {
    conn.execute(
        "INSERT INTO placement_guest (host, vmid, ident, first_seen, rules_version)
         VALUES (?1, ?2, '', ?3, 1)
         ON CONFLICT (host, vmid) DO UPDATE SET rules_version = rules_version + 1",
        params![host, vmid, int(now_secs())],
    )?;
    version_of(conn, host, vmid)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn put_rule(
    conn: &Connection,
    host: &str,
    vmid: u32,
    r: &Rule,
    ident: &str,
    orphaned_at: Option<u64>,
) -> Result<(), StoreError> {
    let hosts = serde_json::to_string(&r.hosts)
        .map_err(|_| StoreError::Invalid("a host list is not JSON".into()))?;
    conn.execute(
        "INSERT INTO placement_rule (host, vmid, kind, hosts_json, anti_group, source, reason,
           evidence, recovery_override, created_by, created_at, guest_ident, orphaned_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            host,
            vmid,
            r.kind.as_str(),
            hosts,
            r.group,
            r.source.as_str(),
            cut(&r.reason),
            cut(&r.evidence),
            i64::from(r.recovery_override),
            r.created_by,
            int(r.created_at),
            ident,
            orphaned_at.map(int)
        ],
    )?;
    Ok(())
}

fn image_at(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<DeployedImage> {
    Ok(DeployedImage {
        reference: r.get(at)?,
        index_digest: r
            .get::<_, Option<String>>(at + 1)?
            .map(|d| digest(&d))
            .transpose()?,
        platform_digest: digest(&r.get::<_, String>(at + 2)?)?,
        config_digest: digest(&r.get::<_, String>(at + 3)?)?,
        template_volid: r.get(at + 4)?,
        recorded_at: secs(r.get(at + 5)?),
    })
}

fn get_image(conn: &Connection, host: &str, vmid: u32) -> rusqlite::Result<Option<DeployedImage>> {
    conn.query_row(
        &format!("SELECT {IMAGE_COLUMNS} FROM images WHERE host = ?1 AND vmid = ?2"),
        params![host, vmid],
        |r| image_at(r, 0),
    )
    .optional()
}

fn put_image(conn: &Connection, host: &str, vmid: u32, i: &DeployedImage) -> rusqlite::Result<()> {
    conn.execute(
        &format!(
            "INSERT INTO images (host, vmid, {IMAGE_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (host, vmid) DO UPDATE SET reference = excluded.reference,
               index_digest = excluded.index_digest, platform_digest = excluded.platform_digest,
               config_digest = excluded.config_digest, template_volid = excluded.template_volid,
               recorded_at = excluded.recorded_at"
        ),
        params![
            host,
            vmid,
            i.reference,
            i.index_digest.as_ref().map(ToString::to_string),
            i.platform_digest.to_string(),
            i.config_digest.to_string(),
            i.template_volid,
            int(i.recorded_at)
        ],
    )?;
    Ok(())
}

fn add_event(conn: &Connection, e: &Event) -> rusqlite::Result<()> {
    conn.execute(
        &format!(
            "INSERT INTO events ({EVENT_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
        ),
        params![
            e.host,
            e.vmid,
            int(e.at),
            e.kind,
            e.result,
            cut(&e.detail),
            e.backup,
            e.parked,
            e.error.as_deref().map(cut),
            e.job,
            e.user
        ],
    )?;
    Ok(())
}

fn event_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Event> {
    Ok(Event {
        host: r.get(0)?,
        vmid: vmid_of(r.get(1)?),
        at: secs(r.get(2)?),
        kind: r.get(3)?,
        result: r.get(4)?,
        detail: r.get(5)?,
        backup: r.get(6)?,
        parked: r.get(7)?,
        error: r.get(8)?,
        job: r.get(9)?,
        user: r.get(10)?,
    })
}

fn job_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Job> {
    Ok(Job {
        id: r.get(0)?,
        kind: r.get(1)?,
        host: r.get(2)?,
        vmid: vmid_of(r.get(3)?),
        state: JobState::parse(&r.get::<_, String>(4)?),
        user: r.get(5)?,
        started_at: secs(r.get(6)?),
        ended_at: r.get::<_, Option<i64>>(7)?.map(secs),
        progress: Vec::new(),
        result: r.get(8)?,
        error: r.get(9)?,
    })
}

fn enrolment_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Enrolment> {
    Ok(Enrolment {
        host: r.get(0)?,
        node: r.get(1)?,
        token_id: r.get(2)?,
        update_secret: Zeroizing::new(r.get(3)?),
        pool: r.get(4)?,
        scratch_vmid_first: vmid_of(r.get(5)?),
        scratch_vmid_last: vmid_of(r.get(6)?),
        template_storage: r.get(7)?,
        backup_storage: r.get(8)?,
        platform: r.get(9)?,
        agent_url: r.get(10)?,
        agent_fingerprint: r.get(11)?,
        agent_token: Zeroizing::new(r.get(12)?),
        key_sha256: r.get(13)?,
        enrolled_at: secs(r.get(14)?),
        enrolled_by: r.get(15)?,
    })
}

fn progress(conn: &Connection, job: &str) -> rusqlite::Result<Vec<Progress>> {
    let mut st = conn.prepare("SELECT at, msg FROM job_progress WHERE job = ?1 ORDER BY seq")?;
    let rows = st.query_map(params![job], |r| {
        Ok(Progress {
            at: secs(r.get(0)?),
            msg: r.get(1)?,
        })
    })?;
    rows.collect()
}

/// One host's records as the update engine asks for them. The engine names
/// the guest's PVE node; the store keys by Concord's host name, and a node
/// other than the host's is refused rather than mapped.
#[derive(Debug)]
pub struct HostRecords {
    pub store: Arc<Store>,
    pub host: String,
    pub node: String,
}

impl HostRecords {
    fn check(&self, node: &str) -> Result<(), RecordError> {
        if node == self.node {
            Ok(())
        } else {
            Err(RecordError::Store(format!(
                "a record for node {node} was asked of host {} (node {})",
                self.host, self.node
            )))
        }
    }
}

impl ImageRecords for HostRecords {
    fn get(&self, node: &str, vmid: u32) -> Result<Option<DeployedImage>, RecordError> {
        self.check(node)?;
        self.store
            .image(&self.host, vmid)
            .map_err(|e| RecordError::Store(e.to_string()))
    }

    fn put(&self, node: &str, vmid: u32, image: &DeployedImage) -> Result<(), RecordError> {
        self.check(node)?;
        self.store
            .put_image(&self.host, vmid, image)
            .map_err(|e| RecordError::Store(e.to_string()))
    }
}

#[cfg(test)]
mod tests;
