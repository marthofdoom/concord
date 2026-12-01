//! The update with a configuration bind: the agent copies it only while the
//! guest is stopped, rollback puts it back before the old root returns,
//! commit deletes the copy, and every crash point recovers.

use std::sync::Arc;

use concord_core::agent::{BindInfo, GuestBinds, MountCopy, SnapshotInfo, SnapshotRequest};

use super::*;

const BIND: &str = "/srv/app-conf";

#[derive(Debug, Default)]
struct AgentState {
    /// What the bind directory holds.
    content: String,
    snapshots: BTreeMap<String, String>,
    source: String,
    free: u64,
    /// Take the snapshot, then lose the answer.
    lose_snapshot_answer: bool,
    fail_restore: bool,
}

/// The agent, refusing like the real one whenever the guest runs.
#[derive(Debug)]
struct FakeAgent {
    st: Mutex<AgentState>,
    running: Arc<Mutex<bool>>,
    log: Arc<Mutex<Vec<String>>>,
}

fn agent_err(status: u16, m: &str) -> AgentCallError {
    AgentCallError {
        status: Some(status),
        message: m.into(),
    }
}

impl FakeAgent {
    fn stopped(&self, what: &str) -> Result<(), AgentCallError> {
        self.log.lock().unwrap().push(format!("agent {what}"));
        if *self.running.lock().unwrap() {
            return Err(agent_err(409, "guest is running"));
        }
        Ok(())
    }
    fn s(&self) -> MutexGuard<'_, AgentState> {
        self.st.lock().unwrap()
    }
}

fn info(id: &str) -> SnapshotInfo {
    SnapshotInfo {
        id: id.into(),
        vmid: T,
        created: 0,
        mounts: vec![MountCopy {
            index: 1,
            source: BIND.into(),
            entries: 1,
            bytes: 2,
            manifest_sha256: String::new(),
        }],
        replaced: Vec::new(),
        restores: 0,
    }
}

#[async_trait]
impl BindAgent for FakeAgent {
    async fn binds(&self, vmid: u32, size: &[u16]) -> Result<GuestBinds, AgentCallError> {
        let s = self.s();
        Ok(GuestBinds {
            vmid,
            status: "running".into(),
            binds: vec![BindInfo {
                index: 1,
                source: s.source.clone(),
                read_only: false,
                refusal: None,
                bytes: size.contains(&1).then_some(2),
            }],
            store_free: s.free,
            margin: 1,
            snapshots: Vec::new(),
        })
    }
    async fn snapshot(
        &self,
        _: u32,
        req: &SnapshotRequest,
    ) -> Result<SnapshotInfo, AgentCallError> {
        self.stopped("snapshot")?;
        let mut s = self.s();
        let c = s.content.clone();
        s.snapshots.entry(req.id.clone()).or_insert(c);
        if s.lose_snapshot_answer {
            return Err(AgentCallError {
                status: None,
                message: "connection reset".into(),
            });
        }
        Ok(info(&req.id))
    }
    async fn restore(&self, _: u32, id: &str) -> Result<SnapshotInfo, AgentCallError> {
        self.stopped("restore")?;
        let mut s = self.s();
        if s.fail_restore {
            return Err(agent_err(500, "disk full"));
        }
        let c = s
            .snapshots
            .get(id)
            .cloned()
            .ok_or_else(|| agent_err(404, "no snapshot"))?;
        s.content = c;
        Ok(info(id))
    }
    async fn delete(&self, _: u32, id: &str) -> Result<bool, AgentCallError> {
        self.log.lock().unwrap().push("agent delete".into());
        Ok(self.s().snapshots.remove(id).is_some())
    }
}

/// The fake PVE, noting when the guest starts and stops so the agent can
/// refuse, and logging those in one order with the agent's calls.
struct Tap<'a> {
    inner: &'a Fake,
    running: Arc<Mutex<bool>>,
    log: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl PveApi for Tap<'_> {
    async fn request(
        &self,
        m: Method,
        path: &str,
        params: &[(&str, String)],
    ) -> Result<Value, PveError> {
        let r = self.inner.request(m, path, params).await;
        let ours = format!("/lxc/{T}/status/");
        if let (Ok(_), Method::Post, Some(i)) = (&r, m, path.find(&ours)) {
            let op = &path[i + ours.len()..];
            self.log.lock().unwrap().push(format!("pve {op}"));
            *self.running.lock().unwrap() = matches!(op, "start" | "reboot");
        }
        r
    }
}

struct BWorld {
    w: World,
    agent: Arc<FakeAgent>,
    running: Arc<Mutex<bool>>,
    log: Arc<Mutex<Vec<String>>>,
}

impl BWorld {
    fn tap(&self) -> Tap<'_> {
        Tap {
            inner: &self.w.fake,
            running: self.running.clone(),
            log: self.log.clone(),
        }
    }
    async fn run(&self) -> Result<Outcome, UpdateError> {
        run(&self.tap(), &self.w.images, &self.w.opts).await
    }
    async fn recover(&self) -> Result<Outcome, UpdateError> {
        recover(&self.tap(), &self.w.images, &self.w.opts).await
    }
    async fn rollback(&self) -> Result<Outcome, UpdateError> {
        rollback(&self.tap(), &self.w.images, &self.w.opts).await
    }
    async fn commit(&self) -> Result<Outcome, UpdateError> {
        commit(&self.tap(), &self.w.images, &self.w.opts).await
    }
    fn content(&self) -> String {
        self.agent.s().content.clone()
    }
    /// The new image writes to its configuration while it runs.
    fn new_image_writes(&self) {
        assert!(*self.running.lock().unwrap());
        self.agent.s().content = "migrated by v2".into();
    }
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
    fn guest_running(&self) -> bool {
        self.w.s().guests[&T].running
    }
}

fn bworld() -> BWorld {
    let mut w = world();
    w.s()
        .guests
        .get_mut(&T)
        .unwrap()
        .conf
        .insert("mp1".into(), json!(format!("{BIND},mp=/etc/app")));
    let running = Arc::new(Mutex::new(true));
    let log = Arc::new(Mutex::new(Vec::new()));
    let agent = Arc::new(FakeAgent {
        st: Mutex::new(AgentState {
            content: "v1".into(),
            source: BIND.into(),
            free: 1 << 30,
            ..AgentState::default()
        }),
        running: running.clone(),
        log: log.clone(),
    });
    w.opts.binds = vec![(BIND.into(), BindClass::Configuration)];
    w.opts.agent = Some(agent.clone());
    BWorld {
        w,
        agent,
        running,
        log,
    }
}

fn pos(log: &[String], what: &str) -> usize {
    log.iter()
        .position(|l| l == what)
        .unwrap_or_else(|| panic!("{what} not in {log:?}"))
}

#[tokio::test]
async fn copied_while_stopped_then_committed() {
    let b = bworld();
    let plan = preflight(&b.tap(), &b.w.images, &b.w.opts).await.unwrap();
    assert!(
        plan.summary()
            .iter()
            .any(|l| l.contains("configuration binds mp1")),
        "{:?}",
        plan.summary()
    );
    let out = b.run().await.unwrap();
    assert!(matches!(out, Outcome::Verified { .. }), "{out:?}");
    let log = b.log();
    assert!(pos(&log, "pve shutdown") < pos(&log, "agent snapshot"));
    assert!(
        pos(&log, "agent snapshot") < pos(&log, "pve start"),
        "{log:?}"
    );
    assert!(!log.iter().any(|l| l == "pve reboot"), "{log:?}");
    assert_updated(&b.w, "unused0", OLD_ROOT);
    assert_eq!(b.agent.s().snapshots.len(), 1);
    let out = b.commit().await.unwrap();
    assert!(matches!(out, Outcome::Committed { .. }));
    assert!(b.agent.s().snapshots.is_empty(), "commit deletes the copy");
    assert!(!b.w.journal());
}

#[tokio::test]
async fn rollback_puts_the_binds_back_before_the_old_root() {
    let b = bworld();
    b.run().await.unwrap();
    b.new_image_writes();
    let out = b.rollback().await.unwrap();
    let Outcome::RolledBack(notes) = out else {
        panic!("{out:?}")
    };
    assert!(
        notes.iter().any(|n| n.contains("mp1 restored")),
        "{notes:?}"
    );
    assert_eq!(b.content(), "v1");
    assert_eq!(b.w.t()["rootfs"], json!(format!("{OLD_ROOT},size=4G")));
    assert!(b.guest_running());
    let log = b.log();
    let restore = pos(&log, "agent restore");
    assert!(
        log[..restore].last().is_some_and(|l| l == "pve shutdown"),
        "{log:?}"
    );
    assert!(log[restore..].iter().any(|l| l == "pve start"), "{log:?}");
    // Kept: it holds what the new image left, like the parked volume.
    assert_eq!(b.agent.s().snapshots.len(), 1);
    b.w.assert_safe(false);
}

#[tokio::test]
async fn a_failed_new_image_rolls_back_its_binds() {
    let mut b = bworld();
    b.w.opts.faults.fail_verify = true;
    let e = b.run().await.unwrap_err();
    assert!(matches!(e, UpdateError::RolledBack { .. }), "{e}");
    assert_eq!(b.content(), "v1");
    assert!(b.guest_running());
}

#[tokio::test]
async fn refusals_name_the_binds() {
    async fn why(b: &BWorld) -> String {
        preflight(&b.tap(), &b.w.images, &b.w.opts)
            .await
            .unwrap_err()
            .to_string()
    }
    let mut b = bworld();
    b.w.opts.agent = None;
    assert!(why(&b).await.contains("mp1 is a configuration bind mount"));
    b.w.opts.binds.clear();
    assert!(why(&b)
        .await
        .contains("mp1 is a bind mount nobody classified"));
    b.w.opts.binds = vec![(BIND.into(), BindClass::ReadOnly)];
    assert!(why(&b).await.contains("not mounted with ro=1"));

    let b = bworld();
    b.agent.s().free = 2;
    assert!(why(&b).await.contains("bytes free"));
    let b = bworld();
    b.agent.s().source = "/elsewhere".into();
    assert!(why(&b).await.contains("another source"));

    // ro=1 needs no class and no agent.
    let mut b = bworld();
    b.w.opts.binds.clear();
    b.w.opts.agent = None;
    b.w.s()
        .guests
        .get_mut(&T)
        .unwrap()
        .conf
        .insert("mp1".into(), json!(format!("{BIND},mp=/etc/app,ro=1")));
    let plan = preflight(&b.tap(), &b.w.images, &b.w.opts).await.unwrap();
    assert!(plan.journal.binds.is_none());
}

#[tokio::test]
async fn a_crash_before_the_swap_undoes_the_copy_and_restarts_the_guest() {
    for point in [BindPoint::Stopping, BindPoint::Requested, BindPoint::Taken] {
        let mut b = bworld();
        b.w.opts.faults.crash_bind = Some(point);
        let e = b.run().await.unwrap_err();
        assert!(matches!(e, UpdateError::Crashed(_)), "{point:?}: {e}");
        b.w.opts.faults = Faults::default();
        let out = b.recover().await.unwrap();
        assert!(matches!(out, Outcome::Undone(_)), "{point:?}: {out:?}");
        b.w.assert_untouched();
        assert!(b.agent.s().snapshots.is_empty(), "{point:?}");
        assert!(b.guest_running(), "{point:?}: guest left stopped");
        assert!(!b.w.journal());
    }
}

#[tokio::test]
async fn a_lost_snapshot_answer_is_undone_by_its_journaled_id() {
    let b = bworld();
    b.agent.s().lose_snapshot_answer = true;
    let e = b.run().await.unwrap_err();
    assert!(matches!(e, UpdateError::Undone { .. }), "{e}");
    assert!(b.agent.s().snapshots.is_empty());
    assert!(b.guest_running());
    b.w.assert_untouched();
}

#[tokio::test]
async fn a_crash_after_the_swap_completes_and_keeps_the_copy() {
    let mut b = bworld();
    b.w.opts.faults.crash_after = Some(Step::Swapped);
    b.run().await.unwrap_err();
    b.w.opts.faults = Faults::default();
    let out = b.recover().await.unwrap();
    assert!(matches!(out, Outcome::Verified { .. }), "{out:?}");
    assert_eq!(b.agent.s().snapshots.len(), 1);
    b.commit().await.unwrap();
    assert!(b.agent.s().snapshots.is_empty());
}

#[tokio::test]
async fn a_crash_during_the_bind_restore_recovers() {
    for point in [BindPoint::RestoreRequested, BindPoint::Restored] {
        let mut b = bworld();
        b.run().await.unwrap();
        b.new_image_writes();
        b.w.opts.faults.crash_bind = Some(point);
        let e = b.rollback().await.unwrap_err();
        assert!(matches!(e, UpdateError::Crashed(_)), "{point:?}: {e}");
        b.w.opts.faults = Faults::default();
        let out = b.recover().await.unwrap();
        assert!(matches!(out, Outcome::RolledBack(_)), "{point:?}: {out:?}");
        assert_eq!(b.content(), "v1", "{point:?}");
        assert_eq!(b.w.t()["rootfs"], json!(format!("{OLD_ROOT},size=4G")));
        assert!(b.guest_running(), "{point:?}");
    }
}

#[tokio::test]
async fn a_failed_bind_restore_stops_the_guest_and_can_be_finished() {
    let b = bworld();
    b.run().await.unwrap();
    b.new_image_writes();
    b.agent.s().fail_restore = true;
    let e = b.rollback().await.unwrap_err();
    assert!(matches!(e, UpdateError::RollbackFailed { .. }), "{e}");
    assert!(!b.guest_running(), "never left running half rolled back");
    assert!(b.w.journal());
    b.agent.s().fail_restore = false;
    let out = b.recover().await.unwrap();
    assert!(matches!(out, Outcome::RolledBack(_)), "{out:?}");
    assert_eq!(b.content(), "v1");
    assert!(b.guest_running());
}

/// After a refused bind restore someone started the guest again on the new
/// image; once the agent is fixed, recover and rollback both shut it down
/// before the restore, as a first rollback does.
#[tokio::test]
async fn a_failed_bind_restore_resumes_after_the_guest_was_started_again() {
    for again in ["recover", "rollback"] {
        let b = bworld();
        b.run().await.unwrap();
        b.new_image_writes();
        b.agent.s().fail_restore = true;
        let e = b.rollback().await.unwrap_err();
        assert!(matches!(e, UpdateError::RollbackFailed { .. }), "{e}");
        // As the owner's `pct start` would: PVE and the agent both see it.
        b.w.s().guests.get_mut(&T).unwrap().running = true;
        *b.running.lock().unwrap() = true;
        b.agent.s().fail_restore = false;
        let out = if again == "recover" {
            b.recover().await
        } else {
            b.rollback().await
        }
        .unwrap();
        assert!(matches!(out, Outcome::RolledBack(_)), "{again}: {out:?}");
        assert_eq!(b.content(), "v1", "{again}");
        assert_eq!(b.w.t()["rootfs"], json!(format!("{OLD_ROOT},size=4G")));
        assert!(b.guest_running(), "{again}");
        assert!(!b.w.journal(), "{again}: finished");
    }
}

/// PVE keeps a bind source as typed, so the config may say `/x/` where the
/// operator says `/x`, or the other way round; both are the same bind, and
/// the journal and the agent get one spelling.
#[tokio::test]
async fn a_trailing_slash_on_either_side_is_the_same_bind() {
    for (conf, named) in [
        (format!("{BIND}/"), BIND.to_string()),
        (BIND.to_string(), format!("{BIND}/")),
        (format!("{BIND}/"), format!("{BIND}//")),
    ] {
        let mut b = bworld();
        b.w.s()
            .guests
            .get_mut(&T)
            .unwrap()
            .conf
            .insert("mp1".into(), json!(format!("{conf},mp=/etc/app")));
        b.agent.s().source = conf.clone();
        b.w.opts.binds = vec![(named.clone(), BindClass::Configuration)];
        let plan = preflight(&b.tap(), &b.w.images, &b.w.opts)
            .await
            .unwrap_or_else(|e| panic!("config {conf}, named {named}: {e}"));
        let j = plan.journal.binds.as_ref().unwrap();
        assert_eq!(j.mounts[0].source, BIND, "config {conf}, named {named}");
        let mut bulk = b.w.opts.clone();
        bulk.binds = vec![(named.clone(), BindClass::Bulk)];
        let plan = preflight(&b.tap(), &b.w.images, &bulk)
            .await
            .unwrap_or_else(|e| panic!("bulk: config {conf}, named {named}: {e}"));
        assert!(plan.journal.binds.is_none());
        b.run().await.unwrap();
        b.new_image_writes();
        b.rollback().await.unwrap();
        assert_eq!(b.content(), "v1");
        b.run().await.unwrap();
        b.commit().await.unwrap();
        assert_eq!(
            b.agent.s().snapshots.len(),
            1,
            "the rollback's copy is kept"
        );
    }
    // A name that only starts the same is not that bind.
    let mut b = bworld();
    b.w.opts.binds = vec![(format!("{BIND}x/"), BindClass::Configuration)];
    assert!(preflight(&b.tap(), &b.w.images, &b.w.opts)
        .await
        .unwrap_err()
        .to_string()
        .contains("nobody classified"));
}
