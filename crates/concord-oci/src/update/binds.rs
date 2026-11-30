//! Configuration bind mounts in the update (ARCHITECTURE section 7): the
//! host agent copies them while the guest is stopped, before the swap, and
//! puts them back on rollback; commit deletes the copy.
//!
//! Every agent call is journaled before it is sent, and the snapshot id is
//! Concord's own, chosen at plan time, so whatever a crash cut short can be
//! found again and finished or removed.

use concord_core::agent::{bind_source, MountRef, SnapshotRequest};
use serde::{Deserialize, Serialize};

use super::{now_secs, state, Ctx, UpdateError, UpdateOptions};

/// Points between the bind steps where a test can stop the update dead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindPoint {
    /// Journaled that the guest is being stopped for the copy.
    Stopping,
    /// Journaled that the snapshot request is being sent.
    Requested,
    Taken,
    RestoreRequested,
    Restored,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindJournal {
    /// The configuration binds, by index and the source seen at preflight.
    pub mounts: Vec<MountRef>,
    pub snapshot_id: String,
    /// The update stopped the guest for the copy (it was running).
    pub stopped: bool,
    pub requested: bool,
    pub taken: bool,
    pub restore_requested: bool,
    pub restored: bool,
}

impl BindJournal {
    pub fn keys(&self) -> String {
        self.mounts
            .iter()
            .map(MountRef::key)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Checks the agent can copy `mounts` now: it answers, reads the same
/// sources from the guest's config, would not refuse them, and has room.
/// Reasons it cannot go to `why`.
pub(super) async fn plan(
    o: &UpdateOptions,
    mounts: Vec<MountRef>,
    why: &mut Vec<String>,
) -> Option<BindJournal> {
    if mounts.is_empty() {
        return None;
    }
    let keys: Vec<String> = mounts.iter().map(MountRef::key).collect();
    let Some(agent) = &o.agent else {
        why.push(format!(
            "{} {} configuration bind mounts; copying them needs the host agent, and none is configured for {}",
            keys.join(", "),
            if keys.len() == 1 { "is a" } else { "are" },
            o.node
        ));
        return None;
    };
    let idx: Vec<u16> = mounts.iter().map(|m| m.index).collect();
    let seen = match agent.binds(o.vmid, &idx).await {
        Ok(s) => s,
        Err(e) => {
            why.push(format!("the host agent on {} cannot be used: {e}", o.node));
            return None;
        }
    };
    let mut need = 0u64;
    for m in &mounts {
        match seen.binds.iter().find(|b| b.index == m.index) {
            None => why.push(format!("the host agent sees no bind mount at {}", m.key())),
            Some(b) if bind_source(&b.source) != bind_source(&m.source) => why.push(format!(
                "the host agent reads another source for {} than PVE reports",
                m.key()
            )),
            Some(b) => match (&b.refusal, b.bytes) {
                (Some(r), _) => why.push(format!("the host agent refuses {}: {r}", m.key())),
                (None, Some(n)) => need = need.saturating_add(n),
                (None, None) => why.push(format!("the host agent did not size {}", m.key())),
            },
        }
    }
    if seen.store_free < need.saturating_add(seen.margin) {
        why.push(format!(
            "the host agent's store has {} bytes free; copying the configuration binds needs {need} plus {} spare",
            seen.store_free, seen.margin
        ));
    }
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(now_secs() * 1000, |d| d.as_millis() as u64);
    Some(BindJournal {
        mounts,
        snapshot_id: format!("upd-{}-{ms}", o.vmid),
        ..BindJournal::default()
    })
}

impl Ctx<'_> {
    fn bind_save(&mut self, point: BindPoint) -> Result<(), UpdateError> {
        if let Some(f) = &self.file {
            f.write(&self.j)?;
        }
        if self.o.faults.crash_bind == Some(point) {
            return Err(UpdateError::Crashed(self.j.step));
        }
        Ok(())
    }

    fn bj(&mut self) -> &mut BindJournal {
        self.j.binds.get_or_insert_with(BindJournal::default)
    }

    fn agent(&self) -> Result<&dyn super::BindAgent, UpdateError> {
        self.o.agent.as_deref().ok_or_else(|| {
            state("the update copied bind mounts but no host agent is configured now")
        })
    }

    async fn stop_guest(&self) -> Result<bool, UpdateError> {
        let vmid = self.j.vmid;
        if self.p.status(vmid).await?.0 == "stopped" {
            return Ok(false);
        }
        // PVE's own clean shutdown, forced after the timeout like `pct
        // shutdown --forceStop`; the copy needs the guest down either way.
        self.p
            .guest_post(
                vmid,
                &["status", "shutdown"],
                &[("timeout", "60".into()), ("forceStop", "1".into())],
            )
            .await?;
        let (s, _) = self.p.status(vmid).await?;
        if s != "stopped" {
            return Err(state(format!("the guest is {s} after the shutdown")));
        }
        Ok(true)
    }

    /// Before the swap: stop the guest and copy its configuration binds.
    /// The guest stays stopped; the swap then applies at once and the
    /// restart starts the new image.
    pub(super) async fn snapshot_binds(&mut self) -> Result<(), UpdateError> {
        let Some(b) = self.j.binds.clone() else {
            return Ok(());
        };
        if b.taken {
            return Ok(());
        }
        if !b.stopped && self.j.was_running {
            self.bj().stopped = true;
            self.bind_save(BindPoint::Stopping)?;
        }
        self.stop_guest().await?;
        self.bj().requested = true;
        self.bind_save(BindPoint::Requested)?;
        let req = SnapshotRequest {
            id: b.snapshot_id.clone(),
            mounts: b.mounts.clone(),
        };
        self.agent()?
            .snapshot(self.j.vmid, &req)
            .await
            .map_err(|e| state(e.to_string()))?;
        self.bj().taken = true;
        self.bind_save(BindPoint::Taken)
    }

    /// Undoing an update that never swapped: remove the copy, start the
    /// guest again if the update stopped it.
    pub(super) async fn undo(&mut self) -> Result<Vec<String>, UpdateError> {
        let mut notes = self.undo_volumes().await?;
        match &self.j.backup {
            Some(b) if b.volid.is_some() => notes.extend(b.kept_note()),
            Some(b) => notes.extend(b.upid.as_ref().map(|u| {
                format!("the backup task {u} was sent; if it still runs, its archive is yours and Concord leaves it alone")
            })),
            None => {}
        }
        let Some(b) = self.j.binds.clone() else {
            return Ok(notes);
        };
        // The guest first: an agent that cannot be reached must not keep it
        // down. The copy can be removed later; the guest runs the old root.
        if b.stopped && self.p.status(self.j.vmid).await?.0 == "stopped" {
            self.p
                .guest_post(self.j.vmid, &["status", "start"], &[])
                .await?;
            notes.push("the guest, stopped for the bind copy, was started again".into());
        }
        if b.requested {
            let had = self
                .agent()?
                .delete(self.j.vmid, &b.snapshot_id)
                .await
                .map_err(|e| state(e.to_string()))?;
            if had {
                notes.push(format!("bind snapshot {} deleted", b.snapshot_id));
            }
        }
        Ok(notes)
    }

    /// Rolling back: with the guest stopped, put the binds back before the
    /// old root volume is, so the old image never sees what the new one
    /// wrote.
    pub(super) async fn rollback_steps(&mut self) -> Result<Vec<String>, UpdateError> {
        let mut notes = Vec::new();
        if let Some(b) = self.j.binds.clone().filter(|b| b.requested && !b.restored) {
            self.stop_guest().await?;
            self.bj().restore_requested = true;
            self.bind_save(BindPoint::RestoreRequested)?;
            self.agent()?
                .restore(self.j.vmid, &b.snapshot_id)
                .await
                .map_err(|e| state(e.to_string()))?;
            self.bj().restored = true;
            self.bind_save(BindPoint::Restored)?;
            notes.push(format!(
                "{} restored from bind snapshot {}; it keeps what the new image left beside each bind until `concordctl agent delete-snapshot` removes it, which the agent refuses while any guest config or directory mapping still reaches a kept copy",
                b.keys(),
                b.snapshot_id
            ));
        }
        notes.extend(self.rollback_volumes().await?);
        Ok(notes)
    }

    /// At commit: the copy is no longer needed.
    pub(super) async fn drop_bind_snapshot(&mut self) -> Result<(), UpdateError> {
        let Some(b) = self.j.binds.clone().filter(|b| b.requested) else {
            return Ok(());
        };
        self.agent()?
            .delete(self.j.vmid, &b.snapshot_id)
            .await
            .map_err(|e| state(e.to_string()))?;
        Ok(())
    }
}
