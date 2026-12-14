//! The migration journal (CON-12): one row per move of a guest between
//! hosts, and the steps it went through.
//!
//! The engine writes a step **before** each call to Proxmox, so a Concord
//! that dies mid-move finds, at its next start, what it was about to do and
//! reconciles that with what Proxmox says happened. A row with no `ended` is
//! a move still in flight; the database allows one per guest.
//!
//! A guest is `(host, vmid)`: standalone hosts reuse VMIDs, so the number
//! alone names nothing. Nothing here holds a token secret; the engine never
//! hands this module the `target-endpoint` value.

use rusqlite::{params, OptionalExtension, TransactionBehavior};

use crate::{cut, int, limit, secs, vmid_of, Store, StoreError};

/// The migration that creates the tables; listed in the store's migrations.
pub(crate) const MIGRATION: &str = "CREATE TABLE migration (
        id TEXT PRIMARY KEY,
        host TEXT NOT NULL,
        vmid INTEGER NOT NULL,
        kind TEXT NOT NULL,
        src_node TEXT NOT NULL,
        dst TEXT NOT NULL,
        dst_node TEXT NOT NULL,
        mode TEXT NOT NULL,
        was_running INTEGER NOT NULL,
        state TEXT NOT NULL,
        upid TEXT,
        path TEXT,
        mapping_json TEXT NOT NULL,
        started INTEGER NOT NULL,
        ended INTEGER,
        outcome TEXT,
        reason TEXT,
        source_copy TEXT,
        cancel INTEGER NOT NULL DEFAULT 0,
        user TEXT NOT NULL
    );
    CREATE INDEX migration_guest ON migration (host, vmid);
    CREATE UNIQUE INDEX migration_in_flight ON migration (host, vmid) WHERE ended IS NULL;
    CREATE TABLE migration_step (
        id TEXT NOT NULL REFERENCES migration (id) ON DELETE CASCADE,
        seq INTEGER NOT NULL,
        t INTEGER NOT NULL,
        state TEXT NOT NULL,
        detail TEXT NOT NULL,
        PRIMARY KEY (id, seq)
    );";

/// Steps kept per migration; the last one says the journal was cut. A move
/// writes a dozen; only one that stalls and recovers over and over gets near.
pub const MAX_MIGRATION_STEPS: usize = 500;
/// Finished migrations kept; older ones go when a new one is created.
pub const MAX_MIGRATIONS: usize = 2000;

/// One move, as the journal holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Migration {
    pub id: String,
    /// The source: Concord's name for the host, and the guest's VMID there.
    pub host: String,
    pub vmid: u32,
    /// `qemu` or `lxc`.
    pub kind: String,
    pub src_node: String,
    /// The target host, and its PVE node.
    pub dst: String,
    pub dst_node: String,
    /// `online`, `restart` or `offline`; empty until the preflight chose.
    pub mode: String,
    /// Whether the guest ran when the move began: what it must do afterwards.
    pub was_running: bool,
    /// The last step's state while in flight; the outcome once ended.
    pub state: String,
    /// The source's migration task, once Proxmox returned it.
    pub upid: Option<String>,
    /// The target address the stream was sent to.
    pub path: Option<String>,
    /// The storage and bridge maps as sent, as JSON.
    pub mapping_json: String,
    pub started: u64,
    pub ended: Option<u64>,
    pub outcome: Option<String>,
    pub reason: Option<String>,
    /// What became of the source's copy (`locked-migrate`: stopped, locked
    /// and kept, for the agent to retire or restore).
    pub source_copy: Option<String>,
    /// A cancel was asked for.
    pub cancel: bool,
    pub user: String,
}

/// One journal line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationStep {
    pub seq: u32,
    pub t: u64,
    pub state: String,
    pub detail: String,
}

/// What a step also records on the migration itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigrationPatch {
    pub mode: Option<String>,
    pub was_running: Option<bool>,
    pub upid: Option<String>,
    pub path: Option<String>,
    pub mapping_json: Option<String>,
}

const COLUMNS: &str = "id, host, vmid, kind, src_node, dst, dst_node, mode, was_running, state, \
    upid, path, mapping_json, started, ended, outcome, reason, source_copy, cancel, user";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Migration> {
    Ok(Migration {
        id: r.get(0)?,
        host: r.get(1)?,
        vmid: vmid_of(r.get(2)?),
        kind: r.get(3)?,
        src_node: r.get(4)?,
        dst: r.get(5)?,
        dst_node: r.get(6)?,
        mode: r.get(7)?,
        was_running: r.get::<_, i64>(8)? != 0,
        state: r.get(9)?,
        upid: r.get(10)?,
        path: r.get(11)?,
        mapping_json: r.get(12)?,
        started: secs(r.get(13)?),
        ended: r.get::<_, Option<i64>>(14)?.map(secs),
        outcome: r.get(15)?,
        reason: r.get(16)?,
        source_copy: r.get(17)?,
        cancel: r.get::<_, i64>(18)? != 0,
        user: r.get(19)?,
    })
}

impl Store {
    /// Opens the journal of a new move. `Conflict` when the guest already has
    /// a move in flight: there is never a second one to reconcile.
    pub fn migration_create(&self, m: &Migration) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let busy: i64 = tx.query_row(
            "SELECT COUNT(*) FROM migration WHERE host = ?1 AND vmid = ?2 AND ended IS NULL",
            params![m.host, m.vmid],
            |r| r.get(0),
        )?;
        if busy != 0 {
            return Err(StoreError::Conflict);
        }
        tx.execute(
            "DELETE FROM migration WHERE ended IS NOT NULL AND id NOT IN
                (SELECT id FROM migration WHERE ended IS NOT NULL
                 ORDER BY started DESC, id DESC LIMIT ?1)",
            params![limit(MAX_MIGRATIONS - 1)],
        )?;
        tx.execute(
            &format!(
                "INSERT INTO migration ({COLUMNS}) VALUES
                 (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, NULL, ?11, ?12, NULL, NULL, NULL, NULL, 0, ?13)"
            ),
            params![
                m.id,
                m.host,
                m.vmid,
                m.kind,
                m.src_node,
                m.dst,
                m.dst_node,
                m.mode,
                i64::from(m.was_running),
                m.state,
                m.mapping_json,
                int(m.started),
                m.user
            ],
        )?;
        tx.execute(
            "INSERT INTO migration_step (id, seq, t, state, detail) VALUES (?1, 1, ?2, ?3, '')",
            params![m.id, int(m.started), m.state],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Writes one journal line and moves the migration to `state`, with what
    /// `patch` records, in one transaction. `Invalid` for a migration that
    /// has ended or does not exist: an ended journal is never reopened.
    pub fn migration_step(
        &self,
        id: &str,
        t: u64,
        state: &str,
        detail: &str,
        patch: &MigrationPatch,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "UPDATE migration SET state = ?2,
                mode = COALESCE(?3, mode), was_running = COALESCE(?4, was_running),
                upid = COALESCE(?5, upid), path = COALESCE(?6, path),
                mapping_json = COALESCE(?7, mapping_json)
             WHERE id = ?1 AND ended IS NULL",
            params![
                id,
                state,
                patch.mode,
                patch.was_running.map(i64::from),
                patch.upid,
                patch.path,
                patch.mapping_json
            ],
        )?;
        if n != 1 {
            return Err(StoreError::Invalid(format!(
                "migration {id} is not in flight"
            )));
        }
        add_step(&tx, id, t, state, detail)?;
        tx.commit()?;
        Ok(())
    }

    /// Closes the journal: the outcome, why, and what became of the source's
    /// copy. `false` when it had already ended (the first outcome stands).
    pub fn migration_finish(
        &self,
        id: &str,
        t: u64,
        outcome: &str,
        reason: &str,
        source_copy: Option<&str>,
    ) -> Result<bool, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "UPDATE migration SET state = ?2, outcome = ?2, reason = ?3, source_copy = ?4, ended = ?5
             WHERE id = ?1 AND ended IS NULL",
            params![id, outcome, cut(reason), source_copy, int(t)],
        )?;
        if n == 1 {
            add_step(&tx, id, t, outcome, reason)?;
        }
        tx.commit()?;
        Ok(n == 1)
    }

    /// Records what became of the copy an ended move left on its source
    /// (`from` → `to`), with a journal line. `false` when the move has not
    /// ended or its copy is not recorded as `from`.
    pub fn migration_source_copy(
        &self,
        id: &str,
        t: u64,
        from: &str,
        to: &str,
        detail: &str,
    ) -> Result<bool, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "UPDATE migration SET source_copy = ?3
             WHERE id = ?1 AND ended IS NOT NULL AND source_copy = ?2",
            params![id, from, to],
        )?;
        if n == 1 {
            add_step(&tx, id, t, to, detail)?;
        }
        tx.commit()?;
        Ok(n == 1)
    }

    /// Notes that a cancel was asked for. `false`: the move has ended, or
    /// there is none.
    pub fn migration_request_cancel(&self, id: &str) -> Result<bool, StoreError> {
        let n = self.conn().execute(
            "UPDATE migration SET cancel = 1 WHERE id = ?1 AND ended IS NULL",
            params![id],
        )?;
        Ok(n == 1)
    }

    pub fn migration(&self, id: &str) -> Result<Option<Migration>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {COLUMNS} FROM migration WHERE id = ?1"),
                params![id],
                row,
            )
            .optional()?)
    }

    pub fn migration_steps(&self, id: &str) -> Result<Vec<MigrationStep>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT seq, t, state, detail FROM migration_step WHERE id = ?1 ORDER BY seq",
        )?;
        let rows = st.query_map(params![id], |r| {
            Ok(MigrationStep {
                seq: vmid_of(r.get(0)?),
                t: secs(r.get(1)?),
                state: r.get(2)?,
                detail: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The moves with no outcome, oldest first: what a restart reconciles.
    pub fn migrations_in_flight(&self) -> Result<Vec<Migration>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM migration WHERE ended IS NULL ORDER BY started, id"
        ))?;
        let rows = st.query_map([], row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The newest `max` moves, newest first.
    pub fn migrations(&self, max: usize) -> Result<Vec<Migration>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM migration ORDER BY started DESC, id DESC LIMIT ?1"
        ))?;
        let rows = st.query_map(params![limit(max)], row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Every task a journal has recorded for the guest: the tasks a
    /// reconciliation must not mistake for the one it is looking for.
    pub fn migration_upids(&self, host: &str, vmid: u32) -> Result<Vec<String>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT upid FROM migration WHERE host = ?1 AND vmid = ?2 AND upid IS NOT NULL",
        )?;
        let rows = st.query_map(params![host, vmid], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

fn add_step(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    t: u64,
    state: &str,
    detail: &str,
) -> Result<(), StoreError> {
    let last: i64 = tx.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM migration_step WHERE id = ?1",
        params![id],
        |r| r.get(0),
    )?;
    let max = limit(MAX_MIGRATION_STEPS);
    if last >= max {
        // The newest line replaces the last slot, so the outcome is always
        // the journal's end however long the middle ran.
        tx.execute(
            "UPDATE migration_step SET t = ?2, state = ?3, detail = ?4 WHERE id = ?1 AND seq = ?5",
            params![
                id,
                int(t),
                state,
                cut(&format!(
                    "(earlier steps were dropped: the journal is full) {detail}"
                )),
                max
            ],
        )?;
        return Ok(());
    }
    tx.execute(
        "INSERT INTO migration_step (id, seq, t, state, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, last + 1, int(t), state, cut(detail)],
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "migration_tests.rs"]
mod tests;
