//! The update's own backup (ARCHITECTURE section 7): a fresh vzdump of the
//! guest, finished and found on its storage before anything is changed.
//!
//! Proxmox's vzdump applies the storage's `prune-backups` retention after a
//! run unless told not to, so a manual run can delete older backups. Passing
//! `prune-backups=keep-all=1` would stop that but needs Datastore.Allocate on
//! the storage (pve-manager API2/VZDump.pm), which also lets a token delete
//! any volume there. `remove=0` skips the prune with the AllocateSpace the
//! update token already has. Its one cost: with a retention limit, vzdump
//! refuses to add a backup once the guest has as many as the limit allows
//! (VZDump.pm, "max backup limit"), so the preflight checks that first.
//!
//! The backup is the user's from the moment it exists: rollback, recover and
//! commit never delete it, and only the storage's own retention prunes it later.

use std::time::{Duration, Instant};

use concord_pve::{wait_for_task, Method, TaskOutcome};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{now_secs, state, Ctx, Pve, Step, UpdateError, UpdateOptions};

/// vzdump's snapshot mode: the guest keeps running. A storage that cannot
/// snapshot the guest's volumes makes vzdump fall back to suspend mode on its
/// own (VZDump.pm "trying 'suspend' mode instead"): two rsync passes with the
/// guest frozen only for the second. Stop mode would add a full shutdown and
/// restart before the update's own restart.
pub const BACKUP_MODE: &str = "snapshot";
/// How often a running backup reports that it still runs.
const PROGRESS_EVERY: Duration = Duration::from_secs(30);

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
}

impl BackupJournal {
    /// What the output says about the backup once it exists.
    pub fn kept_note(&self) -> Option<String> {
        let v = self.volid.as_ref()?;
        Some(if self.reused {
            format!("backup {v} (an earlier one, reused) is untouched")
        } else {
            format!(
                "backup {v}, taken for this update, is kept; only the storage's own retention prunes it"
            )
        })
    }
}

/// The most backups of one guest a `prune-backups` value lets vzdump add to
/// without pruning, as vzdump counts it: the sum of the keep options, unless
/// `keep-all` is set. None means no limit.
pub fn retention_limit(prune: &str) -> Option<u64> {
    let mut sum = 0u64;
    for (k, v) in prune.split(',').filter_map(|o| o.split_once('=')) {
        match (k.trim(), v.trim()) {
            ("keep-all", "1") => return None,
            (k, v) if k.starts_with("keep-") => sum = sum.saturating_add(v.parse().unwrap_or(0)),
            _ => {}
        }
    }
    (sum > 0).then_some(sum)
}

fn truthy(v: &Value) -> bool {
    v.as_u64() == Some(1) || v.as_bool() == Some(true)
}

/// The guest's backups on `storage`: (volid, ctime, counts toward the limit).
/// vzdump's limit counts the guest's unprotected backups of its own type.
async fn listed(p: &Pve<'_>, storage: &str, vmid: u32) -> Result<Vec<(String, u64, bool)>, String> {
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
            let counts =
                !truthy(&e["protected"]) && e["subtype"].as_str().is_none_or(|s| s == "lxc");
            Some((
                e["volid"].as_str()?.to_string(),
                e["ctime"].as_u64().unwrap_or(0),
                counts,
            ))
        })
        .collect())
}

fn takes_backups(s: &Value) -> bool {
    s["content"]
        .as_str()
        .unwrap_or_default()
        .split(',')
        .any(|c| c == "backup")
}

/// Where the update's backup comes from, or the reasons it cannot be had.
/// `storages` is the node's storage list. Changes nothing.
pub(super) async fn plan(
    p: &Pve<'_>,
    o: &UpdateOptions,
    storages: &Value,
    why: &mut Vec<String>,
    notes: &mut Vec<String>,
) -> Option<BackupJournal> {
    if let Some(max) = o.reuse_backup {
        let mut newest: Option<(u64, String, String)> = None;
        for s in storages.as_array().into_iter().flatten() {
            let Some(sid) = s["storage"].as_str().filter(|_| takes_backups(s)) else {
                continue;
            };
            for (v, t, _) in listed(p, sid, o.vmid).await.unwrap_or_default() {
                if newest.as_ref().is_none_or(|(n, _, _)| t > *n) {
                    newest = Some((t, v, sid.to_string()));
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
    match p
        .get(&["vzdump", "defaults"], &[("storage", sid.into())])
        .await
    {
        Err(e) => why.push(format!(
            "the backup defaults for {sid:?} cannot be read ({e})"
        )),
        Ok(d) => {
            let prune = d["prune-backups"].as_str().unwrap_or("keep-all=1");
            if let Some(limit) = retention_limit(prune) {
                match listed(p, sid, o.vmid).await {
                    Err(e) => why.push(format!(
                        "the guest's backups on {sid:?} cannot be listed ({e})"
                    )),
                    Ok(l) => {
                        let have = l.iter().filter(|(_, _, c)| *c).count() as u64;
                        if have >= limit {
                            why.push(format!(
                                "the backup storage {sid:?} keeps at most {limit} backups of a guest ({prune}) and this guest has {have}; the update never prunes your backups, so PVE would refuse a new one. Prune or remove one, raise the limit, or name another backup storage"
                            ));
                        }
                    }
                }
            }
        }
    }
    Some(BackupJournal {
        storage: sid.to_string(),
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
            .map(|(v, _, _)| v)
            .collect();
        self.bk().before = before.clone();
        self.save(Step::BackingUp)?;
        self.progress(&format!(
            "backing up guest {vmid} to {storage} (vzdump, {BACKUP_MODE} mode; older backups are not pruned)"
        ));
        let started = Instant::now();
        let notes = format!(
            "Concord: taken before updating {{{{guestname}}}} to {}",
            self.j.reference
        )
        .replace(['\n', '\\'], " ");
        let path = self.p.path(&["vzdump"])?;
        let answer = self
            .api
            .request(
                Method::Post,
                &path,
                &[
                    ("vmid", vmid.to_string()),
                    ("storage", storage.clone()),
                    ("mode", BACKUP_MODE.into()),
                    ("compress", "zstd".into()),
                    ("remove", "0".into()),
                    ("notes-template", notes),
                ],
            )
            .await?;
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
                    return Err(state(format!(
                        "the backup did not finish within {} s; {stop} (task {upid})",
                        self.o.backup_timeout.as_secs()
                    )));
                }
            }
        }
        let new: Vec<String> = listed(&self.p, &storage, vmid)
            .await
            .map_err(state)?
            .into_iter()
            .map(|(v, _, _)| v)
            .filter(|v| !before.contains(v))
            .collect();
        let volid = match new.as_slice() {
            [v] => v.clone(),
            [] => {
                return Err(state(format!(
                    "vzdump reported success but {storage} lists no new backup of guest {vmid}"
                )))
            }
            more => {
                return Err(state(format!(
                    "{storage} lists {} new backups of guest {vmid} ({}); which is this update's cannot be told",
                    more.len(),
                    more.join(", ")
                )))
            }
        };
        self.bk().volid = Some(volid.clone());
        self.save(Step::BackedUp)?;
        self.progress(&format!(
            "backup done in {} s: {volid}",
            started.elapsed().as_secs()
        ));
        Ok(())
    }
}
