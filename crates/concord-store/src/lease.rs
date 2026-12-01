//! Leases: which holder has a guest for what purpose, and until when. The
//! table is how OCI updates, migration, balancing and backups keep out of
//! each other's way across restarts of one Concord (each has its own
//! database; sharing leases is CON-17); each holds a guest for a bounded time
//! and renews while it works, so a Concord that dies leaves a lease that
//! simply runs out.
//!
//! One lease per guest. Acquiring is one transaction, so two acquirers cannot
//! both win. `term` is stored, never interpreted here, except that a grant
//! never moves a guest's term backwards: that is the fence a future election
//! (CON-17) relies on. Releasing or breaking a lease therefore keeps the
//! guest's row with no holder (the "free" row) instead of deleting it, so the
//! highest term outlives the lease. The table has at most one row per guest
//! that was ever leased.

use rusqlite::{params, OptionalExtension, TransactionBehavior};

use crate::{int, secs, vmid_of, Store, StoreError};

/// The migration that creates the table; kept beside its code, listed in
/// the store's migration list.
pub(crate) const MIGRATION: &str = "CREATE TABLE lease (
        host TEXT NOT NULL,
        vmid INTEGER NOT NULL,
        holder TEXT NOT NULL,
        purpose TEXT NOT NULL,
        acquired INTEGER NOT NULL,
        expires INTEGER NOT NULL,
        term INTEGER NOT NULL,
        PRIMARY KEY (host, vmid)
    );";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub host: String,
    pub vmid: u32,
    pub holder: String,
    pub purpose: String,
    pub acquired: u64,
    pub expires: u64,
    pub term: u64,
}

/// The holder of a released or broken lease's row, which keeps the term.
/// No real holder is empty (they are `<instance>/<job>`).
const FREE: &str = "";

impl Lease {
    /// A lease past its expiry holds nothing: whoever asks next may take it.
    pub fn live(&self, now: u64) -> bool {
        self.expires > now
    }
}

/// What asking for a guest came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Acquired {
    Granted(Lease),
    /// A live lease of another holder; it is untouched.
    Held(Lease),
}

const COLUMNS: &str = "host, vmid, holder, purpose, acquired, expires, term";

fn lease_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Lease> {
    Ok(Lease {
        host: r.get(0)?,
        vmid: vmid_of(r.get(1)?),
        holder: r.get(2)?,
        purpose: r.get(3)?,
        acquired: secs(r.get(4)?),
        expires: secs(r.get(5)?),
        term: secs(r.get(6)?),
    })
}

impl Store {
    /// Takes the guest for `holder` for `ttl` seconds from `now`, if no other
    /// holder has a live lease on it. A holder asking again for its own lease
    /// gets it renewed. A grant under a `term` older than the one recorded for
    /// the guest is refused, expired lease or not.
    #[allow(clippy::too_many_arguments)]
    pub fn lease_acquire(
        &self,
        host: &str,
        vmid: u32,
        holder: &str,
        purpose: &str,
        now: u64,
        ttl: u64,
        term: u64,
    ) -> Result<Acquired, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let held = tx
            .query_row(
                &format!("SELECT {COLUMNS} FROM lease WHERE host = ?1 AND vmid = ?2"),
                params![host, vmid],
                lease_row,
            )
            .optional()?;
        if let Some(l) = &held {
            if l.live(now) && l.holder != holder {
                return Ok(Acquired::Held(l.clone()));
            }
            if term < l.term {
                return Err(StoreError::Invalid(format!(
                    "term {term} is older than the guest's term {}",
                    l.term
                )));
            }
        }
        let lease = Lease {
            host: host.into(),
            vmid,
            holder: holder.into(),
            purpose: purpose.into(),
            acquired: now,
            expires: now.saturating_add(ttl),
            term,
        };
        tx.execute(
            &format!(
                "INSERT OR REPLACE INTO lease ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
            ),
            params![
                lease.host,
                lease.vmid,
                lease.holder,
                lease.purpose,
                int(lease.acquired),
                int(lease.expires),
                int(lease.term)
            ],
        )?;
        tx.commit()?;
        Ok(Acquired::Granted(lease))
    }

    /// Pushes the holder's lease out to `ttl` seconds from `now`. `false`: the
    /// lease is no longer this holder's (broken, or taken after it expired),
    /// and the work it guarded is no longer protected.
    pub fn lease_renew(
        &self,
        host: &str,
        vmid: u32,
        holder: &str,
        now: u64,
        ttl: u64,
    ) -> Result<bool, StoreError> {
        let n = self.conn().execute(
            "UPDATE lease SET expires = ?4 WHERE host = ?1 AND vmid = ?2 AND holder = ?3",
            params![host, vmid, holder, int(now.saturating_add(ttl))],
        )?;
        Ok(n == 1)
    }

    /// Gives the guest up. `false`: it was not this holder's to give.
    pub fn lease_release(&self, host: &str, vmid: u32, holder: &str) -> Result<bool, StoreError> {
        if holder == FREE {
            return Ok(false);
        }
        let n = self.conn().execute(
            "UPDATE lease SET holder = ?4, expires = 0 WHERE host = ?1 AND vmid = ?2 AND holder = ?3",
            params![host, vmid, holder, FREE],
        )?;
        Ok(n == 1)
    }

    /// Removes the guest's lease whoever holds it, returning it: an
    /// operator's way out of a lease that will not run out soon enough.
    pub fn lease_break(&self, host: &str, vmid: u32) -> Result<Option<Lease>, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let held = tx
            .query_row(
                &format!("SELECT {COLUMNS} FROM lease WHERE host = ?1 AND vmid = ?2"),
                params![host, vmid],
                lease_row,
            )
            .optional()?;
        tx.execute(
            "UPDATE lease SET holder = ?3, expires = 0 WHERE host = ?1 AND vmid = ?2",
            params![host, vmid, FREE],
        )?;
        tx.commit()?;
        Ok(held.filter(|l| l.holder != FREE))
    }

    /// The guest's lease, expired or not; none once it was released.
    pub fn lease(&self, host: &str, vmid: u32) -> Result<Option<Lease>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM lease WHERE host = ?1 AND vmid = ?2 AND holder <> ?3"
                ),
                params![host, vmid, FREE],
                lease_row,
            )
            .optional()?)
    }

    /// The highest term any grant on the guest has carried, if it was ever
    /// leased: it survives release and break.
    pub fn lease_term(&self, host: &str, vmid: u32) -> Result<Option<u64>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT term FROM lease WHERE host = ?1 AND vmid = ?2",
                params![host, vmid],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(secs))
    }

    /// Every lease, expired ones included, by host and VMID.
    pub fn leases(&self) -> Result<Vec<Lease>, StoreError> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM lease WHERE holder <> ?1 ORDER BY host, vmid"
        ))?;
        let rows = st.query_map(params![FREE], lease_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
#[path = "lease_tests.rs"]
mod tests;
