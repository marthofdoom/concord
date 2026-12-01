//! Background jobs: one per guest at a time, a bounded number at once, each
//! with its progress in the store. A job is a spawned task, so it runs to its
//! end whether or not the client that started it is still there.

use std::sync::Arc;

use concord_oci::update::{self, Outcome, Progress, UpdateError};
use concord_oci::ImageRef;
use concord_store::{Event, Job, JobState, Latest};

use super::{lock, now, Oci, Updater};
use crate::leases::{AcquireError, LeaseView, Purpose, DEFAULT_TTL};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Check,
    Update,
    Commit,
    Rollback,
    Recover,
    DiscardParked,
}

impl Kind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Kind::Check => "check",
            Kind::Update => "update",
            Kind::Commit => "commit",
            Kind::Rollback => "rollback",
            Kind::Recover => "recover",
            Kind::DiscardParked => "discard-parked",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Kind> {
        [
            Kind::Check,
            Kind::Update,
            Kind::Commit,
            Kind::Rollback,
            Kind::Recover,
            Kind::DiscardParked,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }
}

/// What an update job was asked for beyond the guest.
#[derive(Clone, Debug, Default)]
pub(crate) struct UpdateRequest {
    pub to: Option<ImageRef>,
    pub reuse_backup_hours: Option<u64>,
    pub accept_image_defaults: bool,
}

/// How a job ended.
#[derive(Debug, Default)]
pub(crate) struct End {
    pub ok: bool,
    pub result: Option<String>,
    pub error: Option<String>,
    pub backup: Option<String>,
    pub parked: Option<String>,
}

impl End {
    fn done(result: String) -> End {
        End {
            ok: true,
            result: Some(result),
            ..End::default()
        }
    }

    fn failed(error: String) -> End {
        End {
            error: Some(error),
            ..End::default()
        }
    }
}

pub(crate) enum StartError {
    /// The guest's job, already running.
    Busy(String),
    /// Another purpose or instance holds the guest's lease.
    Leased(Box<LeaseView>),
    Store(String),
}

fn job_id() -> String {
    match crate::users::random::<12>() {
        Ok(b) => crate::users::hex(&b[..]),
        // Unique enough without randomness: ids are not secrets.
        Err(_) => format!(
            "{:x}{:x}",
            now(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos())
        ),
    }
}

impl Oci {
    /// Starts `kind` on the guest and returns its id at once.
    pub(crate) fn start(
        self: &Arc<Self>,
        kind: Kind,
        host: &str,
        node: &str,
        vmid: u32,
        user: &str,
        req: UpdateRequest,
    ) -> Result<String, StartError> {
        let id = job_id();
        let key = (host.to_string(), vmid);
        let mut lease = None;
        let mut from_held = false;
        {
            let mut active = lock(&self.active);
            if let Some(j) = active.get(&key) {
                return Err(StartError::Busy(j.clone()));
            }
            // Under the running map's lock, as the enrolment's hold is set.
            if lock(&self.enrol.changing).contains(host) {
                return Err(StartError::Busy(super::ENROLLING.into()));
            }
            // Mutating jobs hold the guest in the store too, so that other
            // subsystems and a restart see it. A check changes nothing. A
            // guest already held for its update journal hands that lease to
            // the job (commit, rollback, recover) instead of taking another.
            if kind != Kind::Check {
                let held = lock(&self.held).remove(&key);
                if let Some(g) = held {
                    lease = Some(g);
                    from_held = true;
                } else {
                    match self
                        .leases
                        .acquire(host, vmid, Purpose::OciUpdate, &id, DEFAULT_TTL)
                    {
                        Ok(g) => lease = Some(g),
                        Err(AcquireError::Held(l)) => return Err(StartError::Leased(l)),
                        Err(AcquireError::Store(e)) => return Err(StartError::Store(e)),
                    }
                }
            }
            let job = Job {
                id: id.clone(),
                kind: kind.as_str().into(),
                host: host.into(),
                vmid,
                state: JobState::Running,
                user: user.into(),
                started_at: now(),
                ended_at: None,
                progress: Vec::new(),
                result: None,
                error: None,
            };
            if let Err(e) = self.store.create_job(&job) {
                // The journal still needs its hold; a lease taken for this
                // job alone is released by dropping it.
                if let Some(g) = lease.take().filter(|_| from_held) {
                    lock(&self.held).insert(key.clone(), g);
                }
                return Err(StartError::Store(e.to_string()));
            }
            active.insert(key.clone(), id.clone());
        }
        let oci = self.clone();
        let (host, node, user, jid) = (
            host.to_string(),
            node.to_string(),
            user.to_string(),
            id.clone(),
        );
        tokio::spawn(async move {
            // The work runs in a task of its own, so a panic in it still
            // ends the job and frees the guest.
            let work = {
                let oci = oci.clone();
                let (host, node, jid) = (host.clone(), node.clone(), jid.clone());
                tokio::spawn(async move {
                    let slot = match oci.slots.clone().try_acquire_owned() {
                        Ok(s) => s,
                        Err(_) => {
                            oci.progress(&jid, "waiting for a free job slot");
                            match oci.slots.clone().acquire_owned().await {
                                Ok(s) => s,
                                Err(_) => return End::failed("the job runner is closed".into()),
                            }
                        }
                    };
                    let end = oci.work(kind, &host, &node, vmid, &jid, req).await;
                    drop(slot);
                    end
                })
            };
            let end = work
                .await
                .unwrap_or_else(|e| End::failed(format!("the job ended abnormally: {e}")));
            let at = now();
            let event = Event {
                host: host.clone(),
                vmid,
                at,
                kind: kind.as_str().into(),
                result: if end.ok { "ok" } else { "failed" }.into(),
                detail: end
                    .result
                    .clone()
                    .or_else(|| end.error.clone())
                    .unwrap_or_default(),
                backup: end.backup.clone(),
                parked: end.parked.clone(),
                error: end.error.clone(),
                job: Some(jid.clone()),
                user: Some(user.clone()),
            };
            let state = if end.ok {
                JobState::Done
            } else {
                JobState::Failed
            };
            if let Err(e) = oci.store.finish_job(
                &jid,
                state,
                at,
                end.result.as_deref(),
                end.error.as_deref(),
                Some(&event),
            ) {
                tracing::error!(job = %jid, error = %e, "cannot record the end of a job");
            }
            tracing::info!(target: "audit", user = %user, job = %jid, kind = kind.as_str(),
                %host, vmid, ok = end.ok, "job ended");
            // The lease goes first, with the guest still `active` (and the
            // lock held across the hand-back): no OCI job can start in the
            // gap and find its own predecessor's lease. While an update
            // journal is left (verified and awaiting commit, or interrupted
            // and needing recover) the guest stays held.
            let mut active = lock(&oci.active);
            if let Some(g) = lease {
                if !node.is_empty()
                    && concord_oci::update::journal_path(&oci.settings.journal_dir, &node, vmid)
                        .exists()
                {
                    lock(&oci.held).insert((host.clone(), vmid), g);
                } else {
                    drop(g);
                }
            }
            active.remove(&(host, vmid));
        });
        Ok(id)
    }

    pub(crate) fn progress(&self, job: &str, msg: &str) {
        if let Err(e) = self.store.add_progress(job, now(), msg) {
            tracing::warn!(%job, error = %e, "cannot record progress");
        }
    }

    fn progress_sink(self: &Arc<Self>, job: &str) -> Progress {
        let oci = self.clone();
        let job = job.to_string();
        Progress(Arc::new(move |m: &str| oci.progress(&job, m)))
    }

    async fn work(
        self: &Arc<Self>,
        kind: Kind,
        host: &str,
        node: &str,
        vmid: u32,
        job: &str,
        req: UpdateRequest,
    ) -> End {
        if kind == Kind::Check {
            return match check(self, host, vmid).await {
                Ok(text) => End::done(text),
                Err(e) => End::failed(e),
            };
        }
        let u: Arc<Updater> = match self.updates(host) {
            Some(Ok(u)) => u,
            Some(Err(why)) => return End::failed(format!("updates are off on {host}: {why}")),
            None => return End::failed(format!("no host {host}")),
        };
        let mut o = match self.options(host, &u, node, vmid) {
            Ok(o) => o,
            Err(e) => return End::failed(e),
        };
        o.progress = Some(self.progress_sink(job));
        let api = u.api.as_ref();
        let resolver = self.resolver.as_ref();
        let out = match kind {
            Kind::Update => {
                o.reference = req.to;
                o.reuse_backup = req
                    .reuse_backup_hours
                    .map(|h| std::time::Duration::from_secs(h.saturating_mul(3600)));
                o.accept_image_defaults = req.accept_image_defaults;
                self.progress(job, "checking everything before the first change");
                update::run(api, resolver, &o).await
            }
            Kind::Commit => update::commit(api, resolver, &o).await,
            Kind::Rollback => update::rollback(api, resolver, &o).await,
            Kind::Recover => update::recover(api, resolver, &o).await,
            Kind::DiscardParked => {
                return match update::discard_parked(api, &o, true).await {
                    Ok(notes) => End::done(notes.join("\n")),
                    Err(e) => End::failed(error_text(&e)),
                }
            }
            // Answered above, before an updater is needed.
            Kind::Check => return End::failed("a check is not an update step".into()),
        };
        match out {
            Ok(o) => outcome(&o),
            Err(e) => End::failed(error_text(&e)),
        }
    }
}

fn error_text(e: &UpdateError) -> String {
    match e.not_supported() {
        Some(ns) => ns.to_string(),
        None => e.to_string(),
    }
}

/// What an outcome says, as `concordctl` says it.
fn outcome(o: &Outcome) -> End {
    match o {
        Outcome::Verified {
            park_key,
            old_volid,
            new_volid,
            backup,
            notes,
        } => {
            let mut l = vec![
                format!("updated: rootfs is now {new_volid}"),
                match backup {
                    Some(b) => format!("backup {b} kept (Concord never deletes it)"),
                    None => "no backup recorded for this update".into(),
                },
                format!("old root volume {old_volid} parked as {park_key}; commit frees it, rollback goes back to it"),
            ];
            l.extend(notes.iter().cloned());
            End {
                ok: true,
                result: Some(l.join("\n")),
                backup: backup.clone(),
                parked: Some(old_volid.clone()),
                error: None,
            }
        }
        Outcome::Undone(n) => {
            End::done([vec!["undone".to_string()], n.clone()].concat().join("\n"))
        }
        Outcome::RolledBack(n) => End::done(
            [vec!["rolled back".to_string()], n.clone()]
                .concat()
                .join("\n"),
        ),
        Outcome::Committed { freed, backup } => {
            let mut l = vec![format!("committed: {freed} freed")];
            l.extend(
                backup
                    .iter()
                    .map(|b| format!("backup {b} kept; Concord never deletes it")),
            );
            End {
                ok: true,
                result: Some(l.join("\n")),
                backup: backup.clone(),
                ..End::default()
            }
        }
        Outcome::AwaitingCommit {
            park_key,
            old_volid,
        } => End::done(format!(
            "verified, awaiting commit: old root volume {old_volid} is parked as {park_key}"
        )),
    }
}

/// Resolves the guest's recorded reference and keeps the answer as its
/// `latest`; a registry error is kept too, so the view can say why.
pub(crate) async fn check(oci: &Oci, host: &str, vmid: u32) -> Result<String, String> {
    let rec = oci
        .store
        .image(host, vmid)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "the guest is not adopted".to_string())?;
    let r: ImageRef = rec
        .reference
        .parse()
        .map_err(|e: concord_oci::ReferenceError| e.to_string())?;
    let platform = oci.platform(host);
    let (latest, out) = match oci.resolver.resolve(&r, &platform).await {
        Ok(res) => {
            let d = res.platform_digest.to_string();
            let text = if d == rec.platform_digest.to_string() {
                format!("up to date ({d})")
            } else {
                format!("update available: {} -> {d}", rec.platform_digest)
            };
            (
                Latest {
                    reference: rec.reference.clone(),
                    platform_digest: Some(d),
                    checked_at: now(),
                    error: None,
                },
                Ok(text),
            )
        }
        Err(e) => {
            let e = e.to_string();
            (
                Latest {
                    reference: rec.reference.clone(),
                    platform_digest: None,
                    checked_at: now(),
                    error: Some(e.clone()),
                },
                Err(e),
            )
        }
    };
    oci.store
        .set_latest(host, vmid, &latest)
        .map_err(|e| e.to_string())?;
    out
}
