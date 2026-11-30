//! The update's own backup (ARCHITECTURE section 7): a fresh vzdump of the
//! guest, finished and found on its storage before anything is changed.
//!
//! Proxmox's vzdump applies the storage's `prune-backups` retention after a
//! run unless told not to, so a manual run can delete older backups. Passing
//! `prune-backups=keep-all=1` would stop that but needs Datastore.Allocate on
//! the storage (pve-manager API2/VZDump.pm), which also lets a token delete
//! any volume there. `remove=0` skips the prune with the AllocateSpace the
//! update token already has. On its own it would make vzdump refuse a new
//! backup once the guest has as many as the retention keeps ("max backup
//! limit"), which a storage with a regular job always has. So the backup is
//! also sent with `protected=1`: vzdump then checks the protected-backup cap
//! instead of that limit (VZDump.pm, the `if` before the limit's `elsif`),
//! which needs no further privilege, and retention never prunes it.
//!
//! The cap is the storage's `max-protected-backups`, by default 5 per guest
//! for a token without Datastore.Allocate there (Storage.pm
//! get_max_protected_backups). Concord keeps one protected backup per guest:
//! once an update's backup is found, the backups earlier updates protected
//! are unprotected (`PUT .../content/{volid} protected=0`, VM.Backup and
//! AllocateSpace via Storage.pm check_volume_access), and retention applies
//! to them again. Only backups on Concord's own list are ever unprotected; one
//! the user protected is never touched. The list records what the storage
//! listed for each (ctime, size, notes naming the guest), and a backup that no
//! longer matches stays protected: its name reused, its notes edited, or its
//! VMID now a guest's with another hostname. A guest that reuses both the
//! VMID and the hostname looks like the old one; nothing PVE lists for a
//! container tells them apart.
//!
//! When Concord's own backups fill the cap, room is made just before vzdump,
//! so for that run the guest has no protected Concord backup. Each one is
//! journaled once it is found still protected and matching, just before it
//! is unprotected; if no new backup comes of the run, undo (and recover after
//! a crash) protects them again and puts them back on the list, so the guest
//! is never left with fewer than before. One found already unprotected, or no
//! longer matching, is never journaled: undo protects again only what
//! Concord itself unprotected, not a backup the owner unprotected. The one
//! exception is a crash between the journal write and the unprotect: if the
//! owner unprotects it before recover, recover protects it again, since
//! Concord cannot tell its own unprotect from theirs. That errs on the safe side.
//!
//! The backup is the user's from the moment it exists: rollback, recover and
//! commit never delete it.

use std::time::{Duration, Instant};

use concord_pve::{api_path, wait_for_task, Method, TaskOutcome};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::journal::{
    protected_path, read_protected, write_protected, BackupStamp, ProtectedBackup,
};
use super::{now_secs, state, Ctx, Pve, Step, UpdateError, UpdateOptions};

/// vzdump's snapshot mode: the guest keeps running. A storage that cannot
/// snapshot the guest's volumes makes vzdump fall back to suspend mode on its
/// own (VZDump.pm "trying 'suspend' mode instead"): two rsync passes with the
/// guest frozen only for the second. Stop mode would add a full shutdown and
/// restart before the update's own restart.
pub const BACKUP_MODE: &str = "snapshot";
/// How often a running backup reports that it still runs.
const PROGRESS_EVERY: Duration = Duration::from_secs(30);
/// How long a stopped backup task may take to end. Stopping it does not
/// always abort it: a SIGTERM that lands in a step vzdump retries is
/// survived, and the archive is still written.
const STOP_WAIT: Duration = Duration::from_secs(60);
/// The start of every update backup's notes. After an interruption, an
/// archive that appeared, is protected and carries these notes is taken as
/// the update's own.
const NOTES_PREFIX: &str = "Concord: taken before updating";
/// PVE's `max-protected-backups` when the storage sets none and the token
/// lacks Datastore.Allocate there (Storage.pm get_max_protected_backups).
const PVE_DEFAULT_PROTECTED: u64 = 5;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupJournal {
    /// The storage the backup goes to, or holds the reused one.
    pub storage: String,
    /// A recent backup the operator chose to rely on instead of a new one.
    #[serde(default)]
    pub reused: bool,
    /// The guest's backups on `storage` just before vzdump was sent; the new
    /// one is the one not among them.
    #[serde(default)]
    pub before: Vec<String>,
    #[serde(default)]
    pub upid: Option<String>,
    /// The backup this update stands on. Concord never deletes it.
    #[serde(default)]
    pub volid: Option<String>,
    /// The backup is taken with `protected=1` and put on Concord's list.
    /// False in journals from before 0.3, whose backups were not protected.
    #[serde(default)]
    pub protected: bool,
    /// Backups earlier updates protected, unprotected just before vzdump so
    /// the guest stays within the storage's protected-backup cap.
    #[serde(default)]
    pub release_first: Vec<String>,
    /// The list entries of `release_first` that Concord unprotects,
    /// journaled just before each unprotect. Undo protects them again
    /// unless the run left a new backup. Emptied in the same journal write
    /// that records the new backup, and one by one as undo protects them
    /// again, so a non-empty list always means "not settled yet".
    #[serde(default)]
    pub unprotected_first: Vec<ProtectedBackup>,
    /// What became of the earlier updates' protected backups, in words.
    #[serde(default)]
    pub released: Vec<String>,
}

impl BackupJournal {
    /// What the output says about the backup once it exists, and about the
    /// earlier ones this update unprotected.
    pub fn notes(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(v) = &self.volid {
            out.push(if self.reused {
                format!("backup {v} (an earlier one, reused) is untouched")
            } else if self.protected {
                format!(
                    "backup {v}, taken for this update, is kept and protected from pruning until the next update's backup replaces it"
                )
            } else {
                format!(
                    "backup {v}, taken for this update, is kept; only the storage's own retention prunes it"
                )
            });
        }
        out.extend(self.released.iter().cloned());
        out
    }
}

/// One of the guest's backups as the storage lists it.
struct Listed {
    volid: String,
    ctime: Option<u64>,
    size: Option<u64>,
    protected: bool,
    /// A container backup, or one of no stated type: what vzdump counts
    /// against the guest's caps.
    own_type: bool,
    notes: String,
}

/// What became of a backup Concord tried to unprotect.
#[derive(Debug)]
pub(super) enum Released {
    Unprotected(String),
    /// Not protected any more (or gone): it is off the list.
    Gone(String),
    /// It no longer matches its entry, so it stays protected and listed.
    Kept(String),
}

impl Released {
    pub(super) fn note(self) -> String {
        match self {
            Released::Unprotected(n) | Released::Gone(n) | Released::Kept(n) => n,
        }
    }
}

fn truthy(v: &Value) -> bool {
    v.as_u64() == Some(1) || v.as_bool() == Some(true)
}

/// The guest's backups on `storage`.
async fn listed(p: &Pve<'_>, storage: &str, vmid: u32) -> Result<Vec<Listed>, String> {
    let c = p
        .get(
            &["storage", storage, "content"],
            &[("content", "backup".into()), ("vmid", vmid.to_string())],
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(c.as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["vmid"].as_u64() == Some(u64::from(vmid)))
        .filter_map(|e| {
            Some(Listed {
                volid: e["volid"].as_str()?.to_string(),
                ctime: e["ctime"].as_u64(),
                size: e["size"].as_u64(),
                protected: truthy(&e["protected"]),
                own_type: e["subtype"].as_str().is_none_or(|s| s == "lxc"),
                notes: e["notes"].as_str().unwrap_or_default().to_string(),
            })
        })
        .collect())
}

/// The name vzdump puts in `{{guestname}}` for a container (VZDump/LXC.pm:
/// its hostname, or `CT<vmid>` when it has none).
pub(super) fn guest_name(cfg: &Value, vmid: u32) -> String {
    cfg["hostname"]
        .as_str()
        .filter(|h| !h.is_empty())
        .map_or_else(|| format!("CT{vmid}"), str::to_string)
}

/// The notes an update's backup of `guest` following `reference` carries.
fn notes_for(guest: &str, reference: &str) -> String {
    format!(
        "{NOTES_PREFIX} {guest} to {}",
        reference.replace(['\n', '\\'], " ")
    )
}

/// Why the listed backup `b` may not be the one `e` put on Concord's list,
/// for the guest now named `guest`; None when everything still matches.
fn mismatch(e: &ProtectedBackup, b: &Listed, guest: &str) -> Option<String> {
    let want = notes_for(guest, &e.reference);
    if b.notes != want {
        return Some(format!(
            "its notes read {:?}, not {want:?} (edited, or the VMID is another guest's now)",
            b.notes
        ));
    }
    match &e.stamp {
        Some(st) if st.notes != b.notes => Some(format!(
            "its notes changed from {:?} to {:?}",
            st.notes, b.notes
        )),
        Some(st) if (st.ctime, st.size) != (b.ctime, b.size) => Some(format!(
            "the storage lists ctime {:?} and size {:?}, not the {:?} and {:?} Concord recorded",
            b.ctime, b.size, st.ctime, st.size
        )),
        Some(_) => None,
        // A list from before the stamp: the backup must at least be older
        // than its place on the list.
        None if b.ctime.is_none_or(|c| c > e.since) => Some(format!(
            "its ctime {:?} is not before it went on Concord's list ({})",
            b.ctime, e.since
        )),
        None => None,
    }
}

/// Backups of this VMID that Concord protected for a guest on another node
/// and that this storage lists: the same guest moved here, or another host's
/// guest with the same VMID on a shared storage. Which, Concord cannot tell,
/// so they are reported and left protected.
fn elsewhere(o: &UpdateOptions, l: &[Listed], notes: &mut Vec<String>) {
    let suffix = format!("-{}.json", o.vmid);
    let Ok(dir) = std::fs::read_dir(&o.journal_dir) else {
        return;
    };
    for f in dir.flatten() {
        let name = f.file_name();
        let Some(node) = name
            .to_str()
            .and_then(|n| n.strip_prefix("protected-")?.strip_suffix(&suffix))
            .filter(|n| *n != o.node)
        else {
            continue;
        };
        for e in read_protected(&f.path()).unwrap_or_default() {
            if l.iter().any(|b| b.volid == e.volid) {
                notes.push(format!(
                    "{} was protected by an update of guest {} on node {node}; Concord leaves it protected here. If this is that guest, moved, unprotect it by hand once it is not needed",
                    e.volid, o.vmid
                ));
            }
        }
    }
}

fn takes_backups(s: &Value) -> bool {
    s["content"]
        .as_str()
        .unwrap_or_default()
        .split(',')
        .any(|c| c == "backup")
}

/// How many protected backups of one guest `sid` allows (None: no cap), and
/// where that number comes from. The storage's own setting is in its config,
/// which AllocateSpace lists; without one PVE's default depends on whether
/// the token holds Datastore.Allocate there.
pub(super) async fn protected_cap(p: &Pve<'_>, sid: &str) -> Result<(Option<u64>, String), String> {
    let index = p
        .api
        .request(
            Method::Get,
            &api_path(&["storage"]).map_err(|e| e.to_string())?,
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    let set = index
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s["storage"].as_str() == Some(sid))
        .map(|s| &s["max-protected-backups"])
        .filter(|v| !v.is_null());
    if let Some(v) = set {
        let n = v
            .as_i64()
            .or_else(|| v.as_str()?.parse().ok())
            .ok_or_else(|| format!("max-protected-backups of {sid:?} reads {v}"))?;
        let whence = format!("max-protected-backups={n} on {sid:?}");
        return Ok((u64::try_from(n).ok(), whence));
    }
    let path = format!("/storage/{sid}");
    let perms = p
        .api
        .request(
            Method::Get,
            &api_path(&["access", "permissions"]).map_err(|e| e.to_string())?,
            &[("path", path.clone())],
        )
        .await
        .map_err(|e| e.to_string())?;
    if perms[&path].get("Datastore.Allocate").is_some_and(truthy) {
        return Ok((None, String::new()));
    }
    Ok((
        Some(PVE_DEFAULT_PROTECTED),
        format!(
            "PVE's default of {PVE_DEFAULT_PROTECTED} for a token without Datastore.Allocate on {sid:?} (its max-protected-backups is not set)"
        ),
    ))
}

/// Where the update's backup comes from, or the reasons it cannot be had.
/// `storages` is the node's storage list; `guest` the name vzdump gives the
/// guest. Changes nothing.
pub(super) async fn plan(
    p: &Pve<'_>,
    o: &UpdateOptions,
    storages: &Value,
    guest: &str,
    why: &mut Vec<String>,
    notes: &mut Vec<String>,
) -> Option<BackupJournal> {
    if let Some(max) = o.reuse_backup {
        let mut newest: Option<(u64, String, String)> = None;
        for s in storages.as_array().into_iter().flatten() {
            let Some(sid) = s["storage"].as_str().filter(|_| takes_backups(s)) else {
                continue;
            };
            for b in listed(p, sid, o.vmid).await.unwrap_or_default() {
                let t = b.ctime.unwrap_or(0);
                if newest.as_ref().is_none_or(|(n, _, _)| t > *n) {
                    newest = Some((t, b.volid, sid.to_string()));
                }
            }
        }
        match newest {
            Some((t, v, sid)) if now_secs().saturating_sub(t) <= max.as_secs() => {
                return Some(BackupJournal {
                    storage: sid,
                    reused: true,
                    volid: Some(v),
                    ..BackupJournal::default()
                });
            }
            _ => notes.push(format!(
                "no backup of the guest newer than {} h is visible, so the update takes one",
                max.as_secs() / 3600
            )),
        }
    }
    let Some(sid) = o.backup_storage.as_deref() else {
        why.push("no backup storage is named: the update takes a fresh backup before it changes anything; set backup_storage in the target config or pass --backup-storage".into());
        return None;
    };
    let Some(s) = storages
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s["storage"].as_str() == Some(sid))
    else {
        why.push(format!(
            "the backup storage {sid:?} is not visible to this token; it needs Datastore.AllocateSpace there (deploy.sh grants it on each --storage)"
        ));
        return None;
    };
    if !takes_backups(s) {
        why.push(format!(
            "the backup storage {sid:?} does not hold backups (its content types lack `backup`)"
        ));
    }
    if s["active"].as_u64() == Some(0) || s["enabled"].as_u64() == Some(0) {
        why.push(format!("the backup storage {sid:?} is not active"));
    }
    let mut release_first = Vec::new();
    let ours = match read_protected(&protected_path(&o.journal_dir, &o.node, o.vmid)) {
        Ok(l) => l,
        Err(e) => {
            why.push(format!("Concord's list of protected backups: {e}"));
            Vec::new()
        }
    };
    let listing = listed(p, sid, o.vmid).await;
    if let Ok(l) = &listing {
        elsewhere(o, l, notes);
    }
    match (protected_cap(p, sid).await, listing) {
        (Err(e), _) | (_, Err(e)) => why.push(format!(
            "the protected backups of the guest on {sid:?} cannot be counted ({e})"
        )),
        (Ok((None, _)), _) => {}
        (Ok((Some(cap), whence)), Ok(l)) => {
            // vzdump counts the guest's protected backups of its own type.
            let mut held: Vec<&Listed> = l.iter().filter(|b| b.protected && b.own_type).collect();
            held.sort_by_key(|b| b.ctime);
            // Only a backup that still matches its list entry is Concord's
            // to unprotect; any other counts as the user's.
            let (mine, theirs): (Vec<&Listed>, Vec<&Listed>) = held.iter().partition(|b| {
                ours.iter()
                    .any(|r| r.volid == b.volid && mismatch(r, b, guest).is_none())
            });
            let have = held.len() as u64;
            if cap == 0 {
                why.push(format!(
                    "the update protects its backup so retention cannot prune it, and {whence} allows no protected backup; raise it or name another backup storage"
                ));
            } else if theirs.len() as u64 >= cap {
                why.push(format!(
                    "the update protects its backup so retention cannot prune it, and {whence} allows {cap} protected backups per guest; this guest already has {} that Concord did not protect ({}). Unprotect one, raise max-protected-backups, or name another backup storage",
                    theirs.len(),
                    theirs.iter().map(|b| b.volid.as_str()).collect::<Vec<_>>().join(", ")
                ));
            } else if have >= cap {
                // Room is made from Concord's own, oldest first; there are
                // enough, as fewer than `cap` are the user's.
                let n = usize::try_from(have - cap + 1).unwrap_or(usize::MAX);
                release_first = mine.iter().take(n).map(|b| b.volid.clone()).collect();
                notes.push(format!(
                    "{whence} is reached, so {} (protected by an earlier update) is unprotected just before the new backup",
                    release_first.join(", ")
                ));
            }
        }
    }
    Some(BackupJournal {
        storage: sid.to_string(),
        protected: true,
        release_first,
        ..BackupJournal::default()
    })
}

impl Ctx<'_> {
    fn bk(&mut self) -> &mut BackupJournal {
        self.j.backup.get_or_insert_with(BackupJournal::default)
    }

    pub(super) fn progress(&self, msg: &str) {
        if let Some(p) = &self.o.progress {
            (p.0)(msg);
        }
    }

    fn protected_list(&self) -> std::path::PathBuf {
        protected_path(&self.o.journal_dir, &self.j.node, self.j.vmid)
    }

    /// The list entry for a backup of this update, as the storage lists it.
    fn entry(&self, b: &Listed) -> ProtectedBackup {
        ProtectedBackup {
            volid: b.volid.clone(),
            reference: self.j.reference.clone(),
            since: now_secs(),
            stamp: Some(BackupStamp {
                ctime: b.ctime,
                size: b.size,
                notes: b.notes.clone(),
            }),
        }
    }

    /// Puts a backup on Concord's list of the backups it protected.
    pub(super) fn remember(&self, e: ProtectedBackup) -> Result<(), UpdateError> {
        let path = self.protected_list();
        let mut list = read_protected(&path)?;
        if !list.iter().any(|x| x.volid == e.volid) {
            list.push(e);
            write_protected(&path, &list)?;
        }
        Ok(())
    }

    fn forget(&self, volid: &str) -> Result<(), UpdateError> {
        let path = self.protected_list();
        let mut list = read_protected(&path)?;
        list.retain(|e| e.volid != volid);
        write_protected(&path, &list)?;
        Ok(())
    }

    /// Whether a backup on Concord's list may be unprotected: Ok with its
    /// entry and storage when it is still protected and matches the entry;
    /// otherwise what became of it. Refuses one that is not on the list: a
    /// backup the user protected is never touched. Changes nothing.
    async fn release_check(
        &self,
        volid: &str,
    ) -> Result<Result<(ProtectedBackup, String), Released>, UpdateError> {
        let Some(entry) = read_protected(&self.protected_list())?
            .into_iter()
            .find(|e| e.volid == volid)
        else {
            return Err(state(format!(
                "{volid} is not on Concord's list of protected backups; leaving it alone"
            )));
        };
        let vmid = self.j.vmid;
        let storage = volid.split_once(':').map_or(volid, |(s, _)| s);
        let now = listed(&self.p, storage, vmid)
            .await
            .map_err(state)?
            .into_iter()
            .find(|b| b.volid == volid);
        Ok(match now {
            None => Err(Released::Gone(format!(
                "{volid}, protected by an earlier update, is no longer on its storage"
            ))),
            Some(b) if !b.protected => Err(Released::Gone(format!(
                "{volid}, protected by an earlier update, was already unprotected"
            ))),
            Some(b) => {
                let guest = guest_name(&self.p.config(vmid).await?, vmid);
                match mismatch(&entry, &b, &guest) {
                    Some(why) => Err(Released::Kept(format!(
                        "{volid} is on Concord's list but no longer matches what Concord recorded: {why}. It stays protected; unprotect it by hand if it is not needed"
                    ))),
                    None => Ok((entry, storage.to_string())),
                }
            }
        })
    }

    /// Sends the unprotect for a backup `release_check` passed.
    async fn send_unprotect(&self, volid: &str, storage: &str) -> Result<(), UpdateError> {
        self.p
            .send(
                Method::Put,
                &["storage", storage, "content", volid],
                &[("protected", "0".into())],
            )
            .await?;
        Ok(())
    }

    /// After the unprotect: the storage must list it unprotected; then it
    /// is off Concord's list.
    async fn confirm_unprotected(
        &self,
        volid: &str,
        storage: &str,
    ) -> Result<Released, UpdateError> {
        let after = listed(&self.p, storage, self.j.vmid)
            .await
            .map_err(state)?
            .into_iter()
            .find(|b| b.volid == volid);
        if after.is_some_and(|b| b.protected) {
            return Err(state(format!(
                "{volid} is still protected after unprotecting it"
            )));
        }
        self.forget(volid)?;
        Ok(Released::Unprotected(format!(
            "{volid}, protected by an earlier update, is unprotected; the storage's retention applies to it again"
        )))
    }

    /// Unprotects a backup an earlier update protected, so the storage's
    /// retention applies to it again. Refuses one that is not on Concord's
    /// list: a backup the user protected is never touched. One that no
    /// longer matches its entry is kept protected and on the list; one gone
    /// or already unprotected comes off the list.
    pub(super) async fn release(&self, volid: &str) -> Result<Released, UpdateError> {
        match self.release_check(volid).await? {
            Ok((_, storage)) => {
                self.send_unprotect(volid, &storage).await?;
                self.confirm_unprotected(volid, &storage).await
            }
            Err(r @ Released::Kept(_)) => Ok(r),
            Err(r) => {
                self.forget(volid)?;
                Ok(r)
            }
        }
    }

    /// Protects again a backup unprotected to make room for a backup that
    /// did not come, and puts its entry back on the list. Errors keep the
    /// journal, so recover tries again.
    async fn reprotect(&self, e: &ProtectedBackup) -> Result<String, UpdateError> {
        let vmid = self.j.vmid;
        let volid = e.volid.as_str();
        let storage = volid.split_once(':').map_or(volid, |(s, _)| s);
        let find = |l: Vec<Listed>| l.into_iter().find(|b| b.volid == volid);
        let Some(b) = find(listed(&self.p, storage, vmid).await.map_err(state)?) else {
            return Ok(format!(
                "{volid}, unprotected to make room for this update's backup, is no longer on its storage"
            ));
        };
        if let Some(st) = e.stamp.as_ref() {
            if (st.ctime, st.size) != (b.ctime, b.size) {
                return Ok(format!(
                    "{volid} was unprotected to make room for this update's backup, but the storage now lists another backup under that name; it is left as it is"
                ));
            }
        }
        let was = b.protected;
        if !was {
            let fail = |why: String| {
                state(format!(
                    "{volid} was unprotected to make room for this update's backup, which did not come, and protecting it again failed ({why}). Protect it by hand (or free room under the storage's max-protected-backups) and run recover again"
                ))
            };
            self.p
                .send(
                    Method::Put,
                    &["storage", storage, "content", volid],
                    &[("protected", "1".into())],
                )
                .await
                .map_err(|x| fail(x.to_string()))?;
            let after = find(listed(&self.p, storage, vmid).await.map_err(state)?);
            if !after.is_some_and(|b| b.protected) {
                return Err(fail("the storage does not list it as protected".into()));
            }
        }
        self.remember(e.clone())?;
        Ok(if was {
            format!(
                "{volid}, which room-making tried to unprotect for this update's backup, which did not come, is protected and on Concord's list"
            )
        } else {
            format!(
                "{volid}, unprotected to make room for this update's backup, which did not come, is protected again and back on Concord's list"
            )
        })
    }

    /// The first ERROR line of a task's log, for the failure message.
    async fn task_error(&self, upid: &str) -> Option<String> {
        let log = self
            .p
            .get(&["tasks", upid, "log"], &[("limit", "200".into())])
            .await
            .ok()?;
        log.as_array()?
            .iter()
            .filter_map(|l| l["t"].as_str())
            .find(|t| t.starts_with("ERROR: "))
            .map(str::to_string)
    }

    /// Before the first change: back the guest up and find the archive on
    /// its storage. Any failure leaves the guest as it was.
    pub(super) async fn take_backup(&mut self) -> Result<(), UpdateError> {
        let Some(b) = self.j.backup.clone() else {
            return Err(state("the journal has no backup plan"));
        };
        if b.reused || b.volid.is_some() {
            return Ok(());
        }
        let vmid = self.j.vmid;
        let storage = b.storage.clone();
        let before: Vec<String> = listed(&self.p, &storage, vmid)
            .await
            .map_err(state)?
            .into_iter()
            .map(|b| b.volid)
            .collect();
        self.bk().before = before.clone();
        self.save(Step::BackingUp)?;
        let room = |e: String| {
            state(format!(
                "making room under the protected-backup cap failed: {e}"
            ))
        };
        for v in &b.release_first {
            let note = match self
                .release_check(v)
                .await
                .map_err(|e| room(e.to_string()))?
            {
                // Preflight counted it as Concord's; without it there is no
                // room, and vzdump would only fail at the cap.
                Err(Released::Kept(n)) => return Err(room(n)),
                // Gone or unprotected by someone else: Concord did not
                // unprotect it, so undo must not protect it again. It is
                // never journaled.
                Err(r) => {
                    self.forget(v)?;
                    r.note()
                }
                Ok((e, storage)) => {
                    // Journaled before the unprotect: whatever happens
                    // next, undo knows what to protect again.
                    if !self.bk().unprotected_first.iter().any(|x| &x.volid == v) {
                        self.bk().unprotected_first.push(e);
                    }
                    if let Some(f) = &self.file {
                        f.write(&self.j)?;
                    }
                    self.send_unprotect(v, &storage)
                        .await
                        .map_err(|e| room(e.to_string()))?;
                    if self.o.faults.crash_after_unprotect {
                        return Err(UpdateError::Crashed(Step::BackingUp));
                    }
                    self.confirm_unprotected(v, &storage)
                        .await
                        .map_err(|e| room(e.to_string()))?
                        .note()
                }
            };
            self.progress(&note);
            self.bk().released.push(note);
            if let Some(f) = &self.file {
                f.write(&self.j)?;
            }
        }
        if self.o.faults.crash_before_backup {
            return Err(UpdateError::Crashed(Step::BackingUp));
        }
        self.progress(&format!(
            "backing up guest {vmid} to {storage} (vzdump, {BACKUP_MODE} mode, protected; older backups are not pruned)"
        ));
        let started = Instant::now();
        let notes = format!("{NOTES_PREFIX} {{{{guestname}}}} to {}", self.j.reference)
            .replace(['\n', '\\'], " ");
        let path = self.p.path(&["vzdump"])?;
        let mut params = vec![
            ("vmid", vmid.to_string()),
            ("storage", storage.clone()),
            ("mode", BACKUP_MODE.into()),
            ("compress", "zstd".into()),
            ("remove", "0".into()),
            ("notes-template", notes),
        ];
        if b.protected {
            params.push(("protected", "1".into()));
        }
        let answer = self.api.request(Method::Post, &path, &params).await?;
        let upid = answer
            .as_str()
            .filter(|u| u.starts_with("UPID:"))
            .ok_or_else(|| state("vzdump did not start a task"))?
            .to_string();
        self.bk().upid = Some(upid.clone());
        if let Some(f) = &self.file {
            f.write(&self.j)?;
        }
        let deadline = started + self.o.backup_timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let chunk = left.min(PROGRESS_EVERY);
            let out =
                wait_for_task(self.api, &self.j.node, &upid, self.o.poll_interval, chunk).await?;
            match out {
                TaskOutcome::Ok => break,
                TaskOutcome::Warnings(n) => {
                    self.progress(&format!(
                        "the backup finished with {n} warning(s); task {upid}"
                    ));
                    break;
                }
                TaskOutcome::Failed(e) => {
                    let detail = self.task_error(&upid).await.unwrap_or(e);
                    return Err(state(format!("the backup failed: {detail} (task {upid})")));
                }
                TaskOutcome::TimedOut if left > chunk => self.progress(&format!(
                    "backup still running after {} s",
                    started.elapsed().as_secs()
                )),
                TaskOutcome::TimedOut => {
                    let stop = match self.p.send(Method::Delete, &["tasks", &upid], &[]).await {
                        Ok(()) => "its task was stopped".to_string(),
                        Err(e) => format!("stopping its task failed ({e})"),
                    };
                    // Undo then finds whatever the task still wrote.
                    let _ = wait_for_task(
                        self.api,
                        &self.j.node,
                        &upid,
                        self.o.poll_interval,
                        STOP_WAIT.min(self.o.backup_timeout),
                    )
                    .await;
                    return Err(state(format!(
                        "the backup did not finish within {} s; {stop} (task {upid})",
                        self.o.backup_timeout.as_secs()
                    )));
                }
            }
        }
        let new: Vec<Listed> = listed(&self.p, &storage, vmid)
            .await
            .map_err(state)?
            .into_iter()
            .filter(|b| !before.contains(&b.volid))
            .collect();
        let found = match new.as_slice() {
            [v] => v,
            [] => {
                return Err(state(format!(
                    "vzdump reported success but {storage} lists no new backup of guest {vmid}"
                )))
            }
            more => {
                return Err(state(format!(
                    "{storage} lists {} new backups of guest {vmid} ({}); which is this update's cannot be told",
                    more.len(),
                    more.iter().map(|b| b.volid.as_str()).collect::<Vec<_>>().join(", ")
                )))
            }
        };
        let volid = found.volid.clone();
        // The previous backup is released only for one that is protected.
        if b.protected && !found.protected {
            return Err(state(format!(
                "vzdump was asked to protect {volid} but {storage} lists it unprotected; it is yours, and Concord releases nothing for it"
            )));
        }
        // On the list before the journal says done, so a crash in between
        // cannot leave a protected backup Concord forgets.
        if b.protected {
            self.remember(self.entry(found))?;
        }
        // The backups unprotected to make room are released for good: the
        // new one stands in for them. Cleared in the write that records it,
        // so no crash leaves a journal that has both.
        self.bk().volid = Some(volid.clone());
        self.bk().unprotected_first.clear();
        self.save(Step::BackedUp)?;
        self.progress(&format!(
            "backup done in {} s: {volid}",
            started.elapsed().as_secs()
        ));
        if b.protected {
            self.release_earlier(&volid).await?;
        }
        Ok(())
    }

    /// Once this update's backup is safe, the ones earlier updates protected
    /// go back under the storage's retention. A failure is reported and left
    /// for the next update; it does not stop this one.
    async fn release_earlier(&mut self, keep: &str) -> Result<(), UpdateError> {
        let earlier: Vec<String> = read_protected(&self.protected_list())?
            .into_iter()
            .map(|e| e.volid)
            .filter(|v| v != keep)
            .collect();
        for v in earlier {
            let note = match self.release(&v).await {
                Ok(r) => r.note(),
                Err(e) => format!(
                    "{v}, protected by an earlier update, could not be unprotected ({e}); the next update tries again"
                ),
            };
            self.progress(&note);
            self.bk().released.push(note);
        }
        if let Some(f) = &self.file {
            f.write(&self.j)?;
        }
        Ok(())
    }

    /// For undo and recover, when the backup was asked for but not found:
    /// a vzdump of the guest that still runs keeps the journal (its archive
    /// is not known yet); one that ended may still have written a protected
    /// archive, which goes on Concord's list so the next update unprotects
    /// it. Changes nothing on PVE.
    pub(super) async fn settle_backup(&mut self) -> Result<Vec<String>, UpdateError> {
        let Some(b) = self.j.backup.clone() else {
            return Ok(Vec::new());
        };
        if b.reused || b.volid.is_some() || self.j.step < Step::BackingUp {
            return Ok(Vec::new());
        }
        let vmid = self.j.vmid;
        // Without the task's id (a crash right after sending vzdump), the
        // token's own vzdump tasks for the guest that PVE has not archived
        // stand in for it. That list also holds tasks that ended moments
        // ago (Tasks.pm gives them their exit status), so each one's own
        // status says whether it still runs.
        let candidates: Vec<String> = match &b.upid {
            Some(u) => vec![u.clone()],
            None => self
                .p
                .get(
                    &["tasks"],
                    &[
                        ("typefilter", "vzdump".into()),
                        ("vmid", vmid.to_string()),
                        ("source", "active".into()),
                    ],
                )
                .await?
                .as_array()
                .into_iter()
                .flatten()
                .filter(|t| {
                    t["type"].as_str() == Some("vzdump")
                        && t["id"].as_str() == Some(vmid.to_string().as_str())
                })
                .filter_map(|t| t["upid"].as_str().map(str::to_string))
                .collect(),
        };
        let mut running = Vec::new();
        for u in candidates {
            let st = self.p.get(&["tasks", &u, "status"], &[]).await?;
            if st["status"].as_str() == Some("running") {
                running.push(u);
            }
        }
        if !running.is_empty() {
            return Err(state(format!(
                "the update's backup of guest {vmid} may still be running (task {}); nothing else was changed. Run recover again once it has ended, or stop the task first",
                running.join(", ")
            )));
        }
        if !b.protected {
            return Ok(b.upid.iter().map(|u| {
                format!("the backup task {u} was sent; its archive, if any, is yours and Concord leaves it alone")
            }).collect());
        }
        let new: Vec<Listed> = listed(&self.p, &b.storage, vmid)
            .await
            .map_err(state)?
            .into_iter()
            .filter(|l| !b.before.contains(&l.volid))
            .collect();
        let (mine, other): (Vec<&Listed>, Vec<&Listed>) = new
            .iter()
            .partition(|l| l.protected && l.notes.starts_with(NOTES_PREFIX));
        let mut notes = Vec::new();
        match mine.as_slice() {
            [one] => {
                self.remember(self.entry(one))?;
                self.bk().volid = Some(one.volid.clone());
                self.bk().unprotected_first.clear();
                if let Some(f) = &self.file {
                    f.write(&self.j)?;
                }
            }
            [] => notes.push(match &b.upid {
                Some(u) => format!("the backup task {u} ended without leaving this update's backup"),
                None => "no backup task of this update is running and none left a backup".into(),
            }),
            more => notes.push(format!(
                "{} protected backups with Concord's notes appeared ({}); which is this update's cannot be told, so Concord leaves them to you",
                more.len(),
                more.iter().map(|l| l.volid.as_str()).collect::<Vec<_>>().join(", ")
            )),
        }
        for l in other {
            notes.push(format!(
                "backup {} appeared meanwhile; it is not this update's and is left alone",
                l.volid
            ));
        }
        // No new backup stands in for the ones unprotected to make room.
        if self.backup_volid().is_none() {
            for e in b.unprotected_first {
                notes.push(self.reprotect(&e).await?);
                self.bk().unprotected_first.retain(|x| x.volid != e.volid);
                if let Some(f) = &self.file {
                    f.write(&self.j)?;
                }
            }
        }
        Ok(notes)
    }
}
