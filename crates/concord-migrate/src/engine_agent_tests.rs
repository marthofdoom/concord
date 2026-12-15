//! What the host agents do for a move: the announcement, removing a stopped
//! task's leftover, retiring the source's copy, and carrying a container's
//! shared mounts.

use super::*;
use crate::engine::SOURCE_RETIRED;
use concord_core::agent::MountLine;

/// Agents on both hosts that do what they are asked.
fn with_agents(mut w: World) -> (World, Arc<Fake>, Arc<Fake>) {
    let (sa, ta) = (Arc::new(Fake::new()), Arc::new(Fake::new()));
    w.a.agent = Some(sa.clone());
    w.b.agent = Some(ta.clone());
    (w, sa, ta)
}

/// What a stopped task leaves on the target: the VMID taken by a locked copy.
fn leftover(tgt: &Sim, running: bool, lock: &str) {
    tgt.set(Method::Get, NEXTID, taken());
    tgt.get(STATUS, status(running, Some(lock)));
}

#[tokio::test]
async fn both_agents_are_told_of_a_move_before_it_is_sent_and_when_it_ends() {
    let (w, sa, ta) = with_agents(world());
    let (sa2, ta2, told) = (sa.clone(), ta.clone(), Arc::new(AtomicBool::new(false)));
    let t = told.clone();
    w.src.hook(Method::Post, MIGRATE, move |_| {
        t.store(
            sa2.called("announce") == 1 && ta2.called("announce") == 1,
            Ordering::SeqCst,
        )
    });
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| arrive(s, &tgt));
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert!(told.load(Ordering::SeqCst));
    // The source's agent keeps its record: the locked copy is still its to
    // retire or restore.
    assert_eq!(sa.calls(), ["announce m1 Source hash-of-m1"]);
    assert_eq!(ta.calls(), ["announce m1 Target", "forget m1"]);
}

#[tokio::test]
async fn a_completed_move_takes_the_guests_placement_rules_to_its_new_host() {
    use concord_placement::{Rule, RuleKind, Source};
    let rule = |kind, hosts: &[&str], group: Option<&str>| Rule {
        kind,
        hosts: hosts.iter().map(|h| h.to_string()).collect(),
        group: group.map(str::to_string),
        source: Source::User,
        reason: "r".into(),
        evidence: String::new(),
        recovery_override: false,
        created_by: "alice".into(),
        created_at: 1,
    };
    let event = concord_store::Event {
        host: "a".into(),
        vmid: 101,
        at: 1,
        kind: "pin".into(),
        result: "ok".into(),
        detail: "set".into(),
        backup: None,
        parked: None,
        error: None,
        job: None,
        user: None,
    };
    let rules = [
        rule(RuleKind::Prefer, &["a", "b"], None),
        rule(RuleKind::Anti, &[], Some("dns")),
    ];
    let w = world();
    w.store
        .set_user_placement("a", 101, &rules, &event, 0)
        .unwrap();
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| arrive(s, &tgt));
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    // Filed under where the guest runs now, pins and group alike; the rule
    // that prefers `a` is what keeps the copy there from being retired.
    assert!(w.store.placement_rules("a", 101).unwrap().is_empty());
    assert_eq!(w.store.placement_rules("b", 101).unwrap(), rules);
    assert!(
        reason(&m).contains("Its placement rules (2) are now filed under b"),
        "{}",
        reason(&m)
    );

    // A move that does not complete moves no rule.
    let w = world();
    w.store
        .set_user_placement("a", 101, &rules, &event, 0)
        .unwrap();
    w.task_ends("migration aborted", |_| {});
    let m = w.run(&w.engine(), "m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"), "{}", reason(&m));
    assert_eq!(w.store.placement_rules("a", 101).unwrap(), rules);
    assert!(w.store.placement_rules("b", 101).unwrap().is_empty());

    // The target's VMID still has rules of a guest that was there before:
    // the move is done all the same, and says what is left to do.
    let w = world();
    w.store
        .set_user_placement("a", 101, &rules, &event, 0)
        .unwrap();
    w.store
        .set_user_placement("b", 101, &rules[1..], &event, 0)
        .unwrap();
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| arrive(s, &tgt));
    let m = w.run(&w.engine(), "m3").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert!(
        reason(&m).contains("Its placement rules could not be moved to b")
            && reason(&m).contains("still filed under a"),
        "{}",
        reason(&m)
    );
    assert_eq!(w.store.placement_rules("a", 101).unwrap(), rules);
}

#[tokio::test]
async fn an_agent_that_does_not_take_the_move_refuses_it_and_one_that_cannot_be_asked_does_not() {
    // The target's agent looked and found the VMID's volumes there.
    let (w, sa, ta) = with_agents(world());
    ta.fail(
        "announce",
        AgentFault::Conflict("storage local holds volumes of VMID 101".into()),
    );
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("refused"));
    assert!(
        reason(&m).contains(
            "the target's host agent does not take the move: storage local holds volumes of VMID 101"
        ),
        "{}",
        reason(&m)
    );
    assert!(w.src.writes().is_empty() && w.tgt.writes().is_empty());
    // Nothing was changed, so nothing is restored.
    assert_eq!(sa.called("restore"), 0);
    assert_eq!(sa.called("announce"), 0);

    // The source's agent refuses.
    let (w, sa, _) = with_agents(world());
    sa.fail(
        "announce",
        AgentFault::Conflict("guest 101 is locked".into()),
    );
    let m = w.run(&w.engine(), "m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("refused"));
    assert!(reason(&m).contains("the source's host agent does not take the move"));
    assert!(w.src.writes().is_empty());

    // An agent that cannot be reached, or is older than the route, does not
    // stop a move that needs nothing from it; the journal says so.
    for f in [
        AgentFault::Failed("connection refused".into()),
        AgentFault::Unknown("no such route".into()),
    ] {
        let (w, sa, ta) = with_agents(world());
        sa.fail("announce", f.clone());
        ta.fail("announce", f);
        let tgt = w.tgt.clone();
        w.task_ends("OK", move |s| arrive(s, &tgt));
        let m = w.run(&w.engine(), "m3").await.unwrap();
        assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
        assert!(
            w.journal("m3")
                .contains("the target's host agent could not be told of the move"),
            "{}",
            w.journal("m3")
        );
    }
}

/// A move whose task is stopped by a cancel, leaving what `left` shows.
async fn cancelled_with(
    w: World,
    left: impl Fn(&Sim, &Sim) + Send + Sync + 'static,
) -> (Arc<World>, concord_store::Migration) {
    let w = Arc::new(w);
    let engine = Arc::new(w.engine());
    let (st, _, task) = task_paths(&w.upid);
    w.src.set(Method::Delete, &task, Ok(Value::Null));
    let tgt = w.tgt.clone();
    w.src.hook(Method::Delete, &task, move |s| {
        s.get(&st, ended("migration aborted"));
        left(s, &tgt);
    });
    let (e, w2) = (engine.clone(), w.clone());
    let run = tokio::spawn(async move { w2.run(&e, "m1").await });
    w.until("m1", "transferring").await;
    assert!(engine.cancel("m1").unwrap());
    let m = run.await.unwrap().unwrap();
    (w, m)
}

#[tokio::test]
async fn a_cancelled_moves_leftover_is_removed_by_the_targets_agent() {
    let (w, sa, ta) = with_agents(world());
    let tgt = w.tgt.clone();
    ta.on("remove_arrival", move || tgt.get(NEXTID, json!(101)));
    let (w, m) = cancelled_with(w, |_, t| leftover(t, true, "migrate")).await;
    assert_eq!(m.outcome.as_deref(), Some("cancelled"), "{}", reason(&m));
    assert!(
        reason(&m).contains(
            "the unfinished copy Proxmox left on b was removed by its host agent (did remove_arrival)"
        ) && reason(&m).contains("The source is unlocked and running as before"),
        "{}",
        reason(&m)
    );
    assert_eq!(ta.called("remove_arrival"), 1);
    // The engine itself wrote nothing to the target.
    assert!(w.tgt.writes().is_empty());
    assert_eq!(m.source_copy, None);
    // Both agents are done with the move.
    assert_eq!(sa.calls().last().unwrap(), "forget m1");
    assert_eq!(ta.calls().last().unwrap(), "forget m1");
}

#[tokio::test]
async fn a_leftover_whose_task_still_runs_is_asked_for_again() {
    let (w, _, ta) = with_agents(world());
    let tgt = w.tgt.clone();
    ta.on("remove_arrival", move || tgt.get(NEXTID, json!(101)));
    ta.fail_times(
        "remove_arrival",
        AgentFault::Conflict("a task of guest 101 is running".into()),
        3,
    );
    let (_, m) = cancelled_with(w, |_, t| leftover(t, false, "create")).await;
    assert_eq!(m.outcome.as_deref(), Some("cancelled"), "{}", reason(&m));
    assert_eq!(ta.called("remove_arrival"), 4);
}

#[tokio::test]
async fn a_leftover_the_agent_will_not_remove_needs_attention_and_says_why() {
    // It never becomes removable: asked until the wait is over, no longer.
    let (w, _, ta) = with_agents(world());
    ta.fail(
        "remove_arrival",
        AgentFault::Conflict("a task of guest 101 is running".into()),
    );
    let (_, m) = cancelled_with(w, |_, t| leftover(t, true, "migrate")).await;
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    let why = reason(&m);
    assert!(
        why.starts_with("cancelled: ")
            && why.contains("its host agent did not remove it (a task of guest 101 is running)")
            && why.contains("`qm stop 101 --skiplock 1 && qm unlock 101 && qm destroy 101` on b"),
        "{why}"
    );
    assert!(ta.called("remove_arrival") > 1);

    // It refuses outright (not a copy the move it was told of could have
    // made): asked once.
    let (w, _, ta) = with_agents(world());
    ta.fail(
        "remove_arrival",
        AgentFault::NotUsable("VMID 101 was in use here before the move".into()),
    );
    let (_, m) = cancelled_with(w, |_, t| leftover(t, false, "migrate")).await;
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(
        reason(&m).contains(
            "its host agent did not remove it (VMID 101 was in use here before the move)"
        ),
        "{}",
        reason(&m)
    );
    assert_eq!(ta.called("remove_arrival"), 1);

    // It says it removed the copy, and the copy is still there.
    let (w, _, ta) = with_agents(world());
    let (_, m) = cancelled_with(w, |_, t| leftover(t, false, "migrate")).await;
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert_eq!(ta.called("remove_arrival"), 1);
}

#[tokio::test]
async fn nothing_is_removed_from_the_target_while_the_source_is_not_the_guest() {
    // The source is still locked: which copy holds the guest is not known.
    let (w, _, ta) = with_agents(world());
    let (w, m) = cancelled_with(w, |s, t| {
        s.get(STATUS, status(true, Some("migrate")));
        leftover(t, false, "create");
    })
    .await;
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert_eq!(ta.called("remove_arrival"), 0);
    assert!(w.tgt.writes().is_empty());

    // An unlocked copy on the target is no leftover.
    let (w, _, ta) = with_agents(world());
    let (_, m) = cancelled_with(w, |_, t| {
        t.set(Method::Get, NEXTID, taken());
        t.get(STATUS, status(false, None));
    })
    .await;
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert_eq!(ta.called("remove_arrival"), 0);
}

#[tokio::test]
async fn a_failed_tasks_leftover_is_removed_too_and_the_move_ends_failed() {
    let (w, _, ta) = with_agents(world());
    let tgt = w.tgt.clone();
    ta.on("remove_arrival", move || tgt.get(NEXTID, json!(101)));
    let tgt = w.tgt.clone();
    w.task_ends("migration aborted", move |_| {
        leftover(&tgt, false, "migrate")
    });
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"), "{}", reason(&m));
    assert!(reason(&m).contains("was removed by its host agent"));
}

#[tokio::test]
async fn a_guest_proxmox_left_stopped_is_started_again_by_the_sources_agent() {
    let (w, sa, _) = with_agents(world());
    let src = w.src.clone();
    sa.on("restore", move || src.get(STATUS, status(true, None)));
    w.task_ends("migration aborted", |s| s.get(STATUS, status(false, None)));
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"), "{}", reason(&m));
    assert!(sa
        .calls()
        .contains(&"restore m1 start=true proof-of-m1".to_string()));

    // The agent says it did, and the guest is still down: not vouched for.
    let (w, _, _) = with_agents(world());
    w.task_ends("migration aborted", |s| s.get(STATUS, status(false, None)));
    let m = w.run(&w.engine(), "m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(
        reason(&m).contains("is stopped and was running before")
            && reason(&m)
                .contains("the host agent restored it, but it is not unlocked and running"),
        "{}",
        reason(&m)
    );
}

#[tokio::test]
async fn a_cancel_while_no_task_was_ever_found_ends_cancelled() {
    // The answer to the send was lost and Proxmox never lists a task: with
    // a cancel asked meanwhile, that is what ended the move.
    let w = world();
    w.src.set(Method::Post, MIGRATE, Err(PveError::Timeout));
    let store = w.store.clone();
    w.src.hook(Method::Get, TASKS, move |_| {
        store.migration_request_cancel("m1").unwrap();
    });
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("cancelled"), "{}", reason(&m));
    assert!(reason(&m).starts_with("cancelled: "), "{}", reason(&m));

    // Without the cancel it is a failure.
    let w = world();
    w.src.set(Method::Post, MIGRATE, Err(PveError::Timeout));
    let m = w.run(&w.engine(), "m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"));
}

// ---- retiring the source's copy ----

const DIGEST: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f001234567";

/// A completed move with agents: the source's copy locked, its config
/// carrying a digest, its VMID in use on the source until the agent retires
/// it.
async fn completed() -> (World, Arc<Fake>, Arc<Fake>) {
    let (w, sa, ta) = with_agents(world());
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| arrive(s, &tgt));
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    let mut c = cfg();
    c["digest"] = json!(DIGEST);
    w.src.get(CONFIG, c);
    w.src.set(Method::Get, NEXTID, taken());
    let src = w.src.clone();
    sa.on("retire", move || src.get(NEXTID, json!(101)));
    (w, sa, ta)
}

fn not_retired(r: Result<concord_store::Migration, EngineError>) -> String {
    match r {
        Err(EngineError::NotRetired(why)) => why,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_completed_moves_source_copy_is_retired_by_its_agent_with_the_digest_read() {
    let (w, sa, _) = completed().await;
    let before = w.src.writes().len();
    let m = w.engine().retire("m1", &w.a, &w.b).await.unwrap();
    assert_eq!(m.source_copy.as_deref(), Some(SOURCE_RETIRED));
    assert_eq!(m.outcome.as_deref(), Some("completed"));
    assert_eq!(sa.calls().last().unwrap(), &format!("retire m1 {DIGEST}"));
    assert_eq!(w.states("m1").last().unwrap(), "retired");
    // The engine's own tokens removed nothing.
    assert_eq!(w.src.writes().len(), before);
    assert!(w.tgt.writes().is_empty());
    // The guest was leased for it and released.
    let log = w.leases.lock().unwrap().clone();
    assert_eq!(
        log[log.len() - 2..],
        ["acquire a/101 m1".to_string(), "release a/101".to_string()]
    );

    // Asked again: already done, and the agent is not asked.
    let m = w.engine().retire("m1", &w.a, &w.b).await.unwrap();
    assert_eq!(m.source_copy.as_deref(), Some(SOURCE_RETIRED));
    assert_eq!(sa.called("retire"), 1);
}

#[tokio::test]
async fn a_source_copy_is_not_retired_unless_the_guest_is_shown_to_be_on_the_target() {
    type Break = Box<dyn Fn(&World, &Fake)>;
    let cases: Vec<(Break, &str)> = vec![
        (
            Box::new(|w, _| w.src.get(STATUS, status(false, None))),
            "not stopped and locked `migrate`",
        ),
        (
            Box::new(|w, _| w.src.get(STATUS, status(true, Some("migrate")))),
            "the source's copy is running",
        ),
        (
            Box::new(|w, _| w.src.get(STATUS, status(false, Some("backup")))),
            "locked `backup`",
        ),
        (
            Box::new(|w, _| w.tgt.get(NEXTID, json!(101))),
            "b has no guest 101: the source's copy is the only one",
        ),
        (
            Box::new(|w, _| w.tgt.set(Method::Get, NEXTID, Err(PveError::Timeout))),
            "the target could not be read",
        ),
        (
            Box::new(|w, _| w.tgt.get(STATUS, status(true, Some("migrate")))),
            "the guest on b is locked `migrate`",
        ),
        (
            Box::new(|w, _| {
                let mut other = cfg();
                other["smbios1"] = json!("uuid=00000000-0000-4000-8000-000000000002");
                w.tgt.get(CONFIG, other);
            }),
            "could not be shown to be the one that moved",
        ),
        (
            Box::new(|w, _| w.src.get(CONFIG, cfg())),
            "Proxmox gave no digest",
        ),
        (
            Box::new(|_, sa| {
                sa.fail(
                    "retire",
                    AgentFault::Conflict("the config changed since it was read".into()),
                )
            }),
            "did not retire the copy: the config changed since it was read",
        ),
    ];
    for (breaks, says) in cases {
        let (w, sa, _) = completed().await;
        breaks(&w, &sa);
        let refused = sa.fails.lock().unwrap().contains_key("retire");
        let why = not_retired(w.engine().retire("m1", &w.a, &w.b).await);
        assert!(why.contains(says), "{says}: {why}");
        // Only the agent's own refusal got as far as the agent.
        assert_eq!(sa.called("retire"), usize::from(refused), "{says}");
        let m = w.store.migration("m1").unwrap().unwrap();
        assert_eq!(m.source_copy.as_deref(), Some(SOURCE_LOCKED), "{says}");
    }

    // The agent says done and the VMID is still in use: not recorded.
    let (w, sa, _) = completed().await;
    sa.on("retire", || {});
    let why = not_retired(w.engine().retire("m1", &w.a, &w.b).await);
    assert!(why.contains("VMID 101 is not free on a"), "{why}");
    let m = w.store.migration("m1").unwrap().unwrap();
    assert_eq!(m.source_copy.as_deref(), Some(SOURCE_LOCKED));

    // No agent on the source.
    let (mut w, _, _) = completed().await;
    w.a.agent = None;
    let why = not_retired(w.engine().retire("m1", &w.a, &w.b).await);
    assert!(why.contains("Concord reaches no host agent on a"), "{why}");

    // Other hosts than the move's.
    let (w, sa, _) = completed().await;
    let why = not_retired(w.engine().retire("m1", &w.b, &w.a).await);
    assert!(why.contains("not the ones the move ran between"), "{why}");
    assert_eq!(sa.called("retire"), 0);

    // A move that did not complete has no copy to retire.
    let (w, sa, _) = with_agents(world());
    w.task_ends("migration aborted", |_| {});
    let m = w.run(&w.engine(), "m9").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"));
    let why = not_retired(w.engine().retire("m9", &w.a, &w.b).await);
    assert!(why.contains("did not complete with a locked copy"), "{why}");
    assert_eq!(sa.called("retire"), 0);
    assert!(matches!(
        w.engine().retire("nope", &w.a, &w.b).await,
        Err(EngineError::Unknown(_))
    ));
}

// ---- a container's shared mounts ----

const CT_STATUS: &str = "/nodes/node1/lxc/103/status/current";
const CT_CONFIG: &str = "/nodes/node1/lxc/103/config";
const CT_MIGRATE: &str = "/nodes/node1/lxc/103/remote_migrate";
const CT_SHUTDOWN: &str = "/nodes/node1/lxc/103/status/shutdown";
const CT_START: &str = "/nodes/node1/lxc/103/status/start";
const CT_STOP: &str = "/nodes/node1/lxc/103/status/stop";
const CT: &str = "/nodes/node1/lxc/103";
const MP0: &str = "/srv/shared,mp=/shared,shared=1";

fn ct_status(running: bool, lock: Option<&str>) -> Value {
    let mut v = super::super::fixture("9.2.28")[CT_STATUS].clone();
    v["status"] = json!(if running { "running" } else { "stopped" });
    match lock {
        Some(l) => v["lock"] = json!(l),
        None => {
            if let Some(o) = v.as_object_mut() {
                o.remove("lock");
            }
        }
    }
    v
}

fn ct_cfg(mounted: bool) -> Value {
    let mut c = json!({
        "hostname": "guest-103", "memory": 3072, "arch": "amd64", "unprivileged": 1,
        "rootfs": "local:103/vm-103-disk-0.raw,size=48G",
        "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
    });
    if mounted {
        c["mp0"] = json!(MP0);
    }
    c
}

fn mp0() -> MountLine {
    MountLine {
        key: "mp0".into(),
        value: MP0.into(),
    }
}

struct Ct {
    w: World,
    sa: Arc<Fake>,
    ta: Arc<Fake>,
}

/// A running container 103 on `a` with one shared bind mount, agents on
/// both hosts, and hosts that do what a real move shows: the shutdown stops
/// it, the source's agent takes the mount off, the migration leaves it on
/// the target stopped and without the mount, the target's agent adds the
/// mount, the start starts it.
fn ct_world(running: bool) -> Ct {
    let mut w = world();
    let (sa, ta) = (
        Arc::new(Fake {
            reads: vec![mp0()],
            ..Fake::new()
        }),
        Arc::new(Fake::new()),
    );
    w.a.agent = Some(sa.clone());
    w.b.agent = Some(ta.clone());
    for h in [&w.src, &w.tgt] {
        h.get("/access/permissions", super::super::powered_permissions());
    }
    w.src.get(CT_STATUS, ct_status(running, None));
    w.src.get(CT_CONFIG, ct_cfg(true));
    w.upid = upid("vzmigrate", now());
    w.src.set(Method::Post, CT_MIGRATE, Ok(json!(w.upid)));
    let (st, log, _) = task_paths(&w.upid);
    w.src.get(&st, json!({"status": "running"}));
    w.src.get(&log, json!([{"n": 1, "t": "no content"}]));

    let down = upid("vzshutdown", now() + 1);
    w.src.set(Method::Post, CT_SHUTDOWN, Ok(json!(down)));
    w.src.get(&task_paths(&down).0, ended("OK"));
    w.src.hook(Method::Post, CT_SHUTDOWN, |s| {
        s.get(CT_STATUS, ct_status(false, None))
    });
    let src = w.src.clone();
    sa.on("detach", move || src.get(CT_CONFIG, ct_cfg(false)));
    let src = w.src.clone();
    sa.on("restore", move || {
        src.get(CT_CONFIG, ct_cfg(true));
        src.get(CT_STATUS, ct_status(running, None));
    });

    let tgt = w.tgt.clone();
    ta.on("attach", move || tgt.get(CT_CONFIG, ct_cfg(true)));
    let up = upid("vzstart", now() + 2);
    w.tgt.set(Method::Post, CT_START, Ok(json!(up)));
    w.tgt.get(&task_paths(&up).0, ended("OK"));
    w.tgt.hook(Method::Post, CT_START, |t| {
        t.get(CT_STATUS, ct_status(true, None))
    });
    Ct { w, sa, ta }
}

impl Ct {
    /// The migration task ends OK and the container is on the target as an
    /// offline move leaves it.
    fn arrives(&self) {
        let tgt = self.w.tgt.clone();
        self.w.task_ends("OK", move |s| {
            s.get(CT_STATUS, ct_status(false, Some("migrate")));
            tgt.set(Method::Get, NEXTID, taken());
            tgt.get(CT_STATUS, ct_status(false, None));
            tgt.get(CT_CONFIG, ct_cfg(false));
            tgt.get(
                CONTENT,
                json!([{"volid": "local:103/vm-103-disk-0.raw", "size": 48u64 << 30}]),
            );
        });
    }

    /// The target answers a stop and a destroy of the container.
    fn target_obeys(&self) {
        let (stop, del) = (upid("vzstop", now() + 3), upid("vzdestroy", now() + 4));
        self.w.tgt.set(Method::Post, CT_STOP, Ok(json!(stop)));
        self.w.tgt.set(Method::Delete, CT, Ok(json!(del)));
        for u in [&stop, &del] {
            self.w.tgt.get(&task_paths(u).0, ended("OK"));
        }
        self.w.tgt.hook(Method::Post, CT_STOP, |t| {
            t.get(CT_STATUS, ct_status(false, None))
        });
        self.w
            .tgt
            .hook(Method::Delete, CT, |t| t.get(NEXTID, json!(103)));
        // A copy the target's agent gave up for a restore is removed by it.
        let tgt = self.w.tgt.clone();
        self.ta
            .on("remove_arrival", move || tgt.get(NEXTID, json!(103)));
    }

    async fn run(&self, id: &str) -> concord_store::Migration {
        let g = guest(GuestKind::Lxc, 103, ct_cfg(true));
        self.w
            .engine()
            .run(Move {
                id: id.into(),
                request: Request {
                    source: &self.w.a,
                    target: &self.w.b,
                    guest: &g,
                    user_rules: &[],
                    occupancy: &Occupancy::new(),
                    target_flag: None,
                    arch: ArchFit::default(),
                },
                remote: &self.w.remote,
                bwlimit: None,
                user: "admin",
            })
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn a_container_moves_with_its_shared_mounts_taken_off_and_added_before_it_starts() {
    let c = ct_world(true);
    c.arrives();
    // The order that matters: stopped before the mount goes, the mount gone
    // before the send, the mount back before the start.
    let (sa, order) = (c.sa.clone(), Arc::new(Mutex::new(Vec::<String>::new())));
    let o = order.clone();
    c.w.src.hook(Method::Post, CT_MIGRATE, move |s| {
        let stopped = s.over.lock().unwrap()[&(Method::Get, CT_STATUS.to_string())]
            .as_ref()
            .unwrap()["status"]
            == "stopped";
        o.lock().unwrap().push(format!(
            "send stopped={stopped} detached={}",
            sa.called("detach")
        ));
    });
    let (ta, o) = (c.ta.clone(), order.clone());
    c.w.tgt.hook(Method::Post, CT_START, move |_| {
        o.lock()
            .unwrap()
            .push(format!("start attached={}", ta.called("attach")))
    });
    let m = c.run("m1").await;
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert_eq!(
        *order.lock().unwrap(),
        ["send stopped=true detached=1", "start attached=1"]
    );
    // Both agents were told the mounts: the target to add them, the source
    // to hold them against the ones it reads in the config itself.
    for agent in [&c.sa, &c.ta] {
        assert_eq!(*agent.told.lock().unwrap(), [vec![mp0()]]);
    }
    assert!(
        reason(&m).contains("Its shared mounts (mp0) were added on the target before it started"),
        "{}",
        reason(&m)
    );
    assert_eq!(m.source_copy.as_deref(), Some(SOURCE_LOCKED));
    assert!(m.was_running);
    // Proxmox is not asked to restart it: it would start without the mount.
    let sent = c.w.src.params(Method::Post, CT_MIGRATE);
    assert!(!sent.iter().any(|(k, _)| k == "restart"), "{sent:?}");
    assert_eq!(
        c.w.states("m1"),
        [
            "created",
            "preflight",
            "preparing",
            "preparing",
            "preparing",
            "starting",
            "transferring",
            "attaching",
            "attaching",
            "verifying",
            "completed"
        ]
    );
    // The journal carries the mounts for a restart to find.
    assert!(m.mapping_json.contains("/srv/shared"), "{}", m.mapping_json);
    assert_eq!(c.sa.calls(), ["announce m1 Source hash-of-m1", "detach m1"]);
    assert_eq!(
        c.ta.calls(),
        ["announce m1 Target", "attach m1", "forget m1"]
    );

    // A stopped one is neither shut down nor started.
    let c = ct_world(false);
    c.arrives();
    let m = c.run("m2").await;
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert_eq!(c.w.src.count(Method::Post, CT_SHUTDOWN), 0);
    assert_eq!(c.w.tgt.count(Method::Post, CT_START), 0);
    assert_eq!(c.ta.called("attach"), 1);
}

#[tokio::test]
async fn shared_mounts_do_not_move_without_both_agents_taking_the_move() {
    // The source's agent reads other mounts than the preflight planned with.
    let mut c = ct_world(true);
    let other = Arc::new(Fake {
        reads: vec![MountLine {
            key: "mp0".into(),
            value: "/srv/other,mp=/shared,shared=1".into(),
        }],
        ..Fake::new()
    });
    c.w.a.agent = Some(other.clone());
    let m = c.run("m1").await;
    assert_eq!(m.outcome.as_deref(), Some("refused"));
    assert!(
        reason(&m).contains("reads other shared mounts"),
        "{}",
        reason(&m)
    );
    // Nothing was touched: not shut down, nothing taken off or sent.
    assert!(c.w.src.writes().is_empty());
    assert_eq!(other.called("detach") + other.called("restore"), 0);

    // An agent that cannot be told: for these moves that is a refusal.
    for side in ["source", "target"] {
        let c = ct_world(true);
        let a = if side == "source" { &c.sa } else { &c.ta };
        a.fail("announce", AgentFault::Failed("connection refused".into()));
        let m = c.run("m2").await;
        assert_eq!(m.outcome.as_deref(), Some("refused"));
        assert!(
            reason(&m).contains(&format!(
                "the {side}'s host agent could not be told of the move"
            )),
            "{}",
            reason(&m)
        );
        assert!(c.w.src.writes().is_empty());
        assert_eq!(c.sa.called("detach"), 0);
    }
}

#[tokio::test]
async fn a_container_prepared_for_a_move_that_does_not_start_is_put_back() {
    // The mounts cannot be taken off: started again, with its mounts.
    let c = ct_world(true);
    c.sa.fail("detach", AgentFault::Failed("pct set failed".into()));
    let m = c.run("m1").await;
    assert_eq!(m.outcome.as_deref(), Some("failed"), "{}", reason(&m));
    assert!(
        reason(&m).contains("shared mounts could not be taken off: pct set failed")
            && reason(&m).contains("on the source as before, running and with its mounts"),
        "{}",
        reason(&m)
    );
    assert!(c
        .sa
        .calls()
        .contains(&"restore m1 start=true proof-of-m1".to_string()));
    assert_eq!(c.w.src.count(Method::Post, CT_MIGRATE), 0);

    // It will not shut down: nothing is taken off.
    let c = ct_world(true);
    c.w.src
        .set(Method::Post, CT_SHUTDOWN, Err(PveError::Timeout));
    let m = c.run("m2").await;
    assert_eq!(m.outcome.as_deref(), Some("failed"), "{}", reason(&m));
    assert_eq!(c.sa.called("detach"), 0);
    assert_eq!(c.w.src.count(Method::Post, CT_MIGRATE), 0);

    // Proxmox refuses the move after the mounts were taken off.
    let c = ct_world(true);
    c.w.src.set(
        Method::Post,
        CT_MIGRATE,
        Err(PveError::Http {
            status: 500,
            message: "no".into(),
            errors: None,
        }),
    );
    let m = c.run("m3").await;
    assert_eq!(m.outcome.as_deref(), Some("failed"), "{}", reason(&m));
    assert!(c
        .sa
        .calls()
        .contains(&"restore m3 start=true proof-of-m3".to_string()));

    // The task fails: Proxmox unlocks the source, the agent puts it back.
    let c = ct_world(true);
    c.w.task_ends("migration aborted", |_| {});
    let m = c.run("m4").await;
    assert_eq!(m.outcome.as_deref(), Some("failed"), "{}", reason(&m));
    assert!(c
        .sa
        .calls()
        .contains(&"restore m4 start=true proof-of-m4".to_string()));

    // And when it cannot be put back, the move says what is missing.
    let c = ct_world(true);
    c.sa.fail("restore", AgentFault::Failed("pct start failed".into()));
    c.w.task_ends("migration aborted", |_| {});
    let m = c.run("m5").await;
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(
        reason(&m).contains("pct start failed")
            && reason(&m)
                .contains("put its shared mounts back (mp0: /srv/shared,mp=/shared,shared=1)"),
        "{}",
        reason(&m)
    );
}

#[tokio::test]
async fn a_container_whose_mounts_cannot_be_added_is_rolled_back_not_started() {
    let c = ct_world(true);
    c.arrives();
    c.target_obeys();
    c.ta.fail(
        "attach",
        AgentFault::NotUsable("/srv/shared is gone".into()),
    );
    let m = c.run("m1").await;
    assert_eq!(m.outcome.as_deref(), Some("rolled_back"), "{}", reason(&m));
    assert!(
        reason(&m).contains("shared mounts could not be added on the target (/srv/shared is gone)"),
        "{}",
        reason(&m)
    );
    // Never started there; the source's copy restored before the removal.
    assert_eq!(c.w.tgt.count(Method::Post, CT_START), 0);
    assert!(c.w.tgt.writes().is_empty());
    let did = c.ta.calls();
    let at = |call: &str| did.iter().position(|c| c == call);
    assert!(at("release m1") < at("remove_arrival m1") && at("release m1").is_some());
    assert!(c
        .sa
        .calls()
        .contains(&"restore m1 start=true proof-of-m1".to_string()));

    // The agent says it added them and the config does not show them.
    let c = ct_world(true);
    c.arrives();
    c.target_obeys();
    c.ta.on("attach", || {});
    let m = c.run("m2").await;
    assert_eq!(m.outcome.as_deref(), Some("rolled_back"), "{}", reason(&m));
    assert!(reason(&m).contains("mp0 is not in its config on the target"));
    assert_eq!(c.w.tgt.count(Method::Post, CT_START), 0);

    // It will not start with them: rolled back as well.
    let c = ct_world(true);
    c.arrives();
    c.target_obeys();
    c.w.tgt.set(Method::Post, CT_START, Err(PveError::Timeout));
    let m = c.run("m3").await;
    assert_eq!(m.outcome.as_deref(), Some("rolled_back"), "{}", reason(&m));
    assert!(reason(&m).contains("could not be started on the target"));
}

fn ct_left(c: &Ct, id: &str, state: &str, upid: Option<&str>) {
    let mut maps: Value =
        serde_json::from_str(&Maps::new("local:local", "vmbr0:vmbr0").to_json()).unwrap();
    maps["mounts"] = json!([mp0()]);
    c.w.store
        .migration_create(&concord_store::Migration {
            id: id.into(),
            host: "a".into(),
            vmid: 103,
            kind: "lxc".into(),
            src_node: "node1".into(),
            dst: "b".into(),
            dst_node: "node1".into(),
            mode: String::new(),
            was_running: false,
            state: "created".into(),
            upid: None,
            path: None,
            mapping_json: "{}".into(),
            started: now(),
            ended: None,
            outcome: None,
            reason: None,
            source_copy: None,
            cancel: false,
            user: "admin".into(),
        })
        .unwrap();
    c.w.store
        .migration_step(
            id,
            now(),
            state,
            "",
            &concord_store::MigrationPatch {
                mode: Some("restart".into()),
                was_running: Some(true),
                path: Some("192.0.2.2".into()),
                mapping_json: Some(maps.to_string()),
                upid: upid.map(str::to_string),
            },
        )
        .unwrap();
}

#[tokio::test]
async fn a_restart_puts_a_prepared_container_back_and_finishes_an_arrival() {
    // Concord stopped after the container was shut down and its mounts
    // taken off, before anything was sent.
    let c = ct_world(true);
    c.w.src.get(CT_STATUS, ct_status(false, None));
    c.w.src.get(CT_CONFIG, ct_cfg(false));
    ct_left(&c, "m1", "preparing", None);
    let m = c.w.resume("m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"), "{}", reason(&m));
    assert!(reason(&m).contains("on the source as before, running and with its mounts"));
    assert_eq!(c.sa.calls()[0], "restore m1 start=true proof-of-m1");
    assert_eq!(c.w.src.count(Method::Post, CT_MIGRATE), 0);

    // It stopped after the arrival, before the mounts were added: they are
    // added and the container started before it is called done.
    let c = ct_world(true);
    let u = c.w.upid.clone();
    ct_left(&c, "m2", "attaching", Some(&u));
    c.w.src.get(CT_STATUS, ct_status(false, Some("migrate")));
    c.w.src.get(CT_CONFIG, ct_cfg(false));
    c.w.tgt.set(Method::Get, NEXTID, taken());
    c.w.tgt.get(CT_STATUS, ct_status(false, None));
    c.w.tgt.get(CT_CONFIG, ct_cfg(false));
    c.w.tgt.get(
        CONTENT,
        json!([{"volid": "local:103/vm-103-disk-0.raw", "size": 48u64 << 30}]),
    );
    let m = c.w.resume("m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert_eq!(c.ta.called("attach"), 1);
    assert_eq!(c.w.tgt.count(Method::Post, CT_START), 1);
}

#[tokio::test]
async fn an_arrival_not_ready_for_its_mounts_is_waited_for_not_rolled_back() {
    // Still settling when first asked: asked again, then done.
    let c = ct_world(true);
    c.arrives();
    c.ta.fail_times(
        "attach",
        AgentFault::Conflict("container 103 is locked (migrate)".into()),
        3,
    );
    let m = c.run("m1").await;
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert_eq!(c.ta.called("attach"), 4);

    // It never is: left as it is and said, nothing undone or started.
    let c = ct_world(true);
    c.arrives();
    c.target_obeys();
    c.ta.fail(
        "attach",
        AgentFault::Conflict("container 103 is locked (migrate)".into()),
    );
    let m = c.run("m2").await;
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(
        reason(&m).contains("still could not be added")
            && reason(&m).contains("the move was not undone"),
        "{}",
        reason(&m)
    );
    assert!(c.w.tgt.writes().is_empty(), "{:?}", c.w.tgt.writes());
    assert_eq!(c.sa.called("restore"), 0);
}

#[tokio::test]
async fn a_restore_is_believed_only_when_the_host_shows_it() {
    // The agent says it put the container back; its config has no mount.
    let c = ct_world(true);
    let src = c.w.src.clone();
    c.sa.on("restore", move || src.get(CT_STATUS, ct_status(true, None)));
    c.w.task_ends("migration aborted", |_| {});
    let m = c.run("m1").await;
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(
        reason(&m).contains("it is not unlocked and running with its mounts"),
        "{}",
        reason(&m)
    );

    // An agent that holds no record of the move changed nothing for it: a
    // restart that finds the container as it was ends the move cleanly.
    let c = ct_world(true);
    c.sa.fail("restore", AgentFault::Unknown("no move m2".into()));
    ct_left(&c, "m2", "preparing", None);
    let m = c.w.resume("m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"), "{}", reason(&m));
    // The same answer with the container down is not taken for done.
    let c = ct_world(true);
    c.sa.fail("restore", AgentFault::Unknown("no move m3".into()));
    c.w.src.get(CT_STATUS, ct_status(false, None));
    ct_left(&c, "m3", "preparing", None);
    let m = c.w.resume("m3").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
}
