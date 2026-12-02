use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use concord_core::agent::{CpuFacts, HostFacts, Pressure, Psi, PsiLine, ZfsArc};
use concord_core::pressure::{event, GuestPsi};
use concord_inventory::{InventoryConfig, Poller};
use concord_pve::{FixtureSet, NodeStatusInfo, PveApi};

use super::collect::{AgentOutcome, Collected, HostState, Mark, RawGuest};
use super::*;

/// A fixed origin for the monotonic clock, so a test's ticks are as far apart
/// on it as it says.
fn origin() -> Instant {
    static O: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *O.get_or_init(Instant::now)
}

/// `build` with the monotonic clock following the wall clock `at`.
fn build(st: &mut HostState, got: Collected, at: u64) -> collect::Tick {
    collect::build(st, got, at, origin() + Duration::from_secs(at))
}

fn line(avg10: f64) -> PsiLine {
    PsiLine {
        avg10,
        avg60: avg10 / 2.0,
        avg300: 0.0,
        total: 0,
    }
}

fn facts(boot: Option<&str>, uptime: f64, cpu_some: f64) -> HostFacts {
    HostFacts {
        pressure: Pressure {
            cpu: Some(Psi {
                some: line(cpu_some),
                full: None,
            }),
            memory: Some(Psi {
                some: line(1.0),
                full: Some(line(0.5)),
            }),
            io: None,
        },
        mem_total_bytes: Some(64 << 30),
        mem_available_bytes: Some(32 << 30),
        ksm_pages_shared: Some(3),
        ksm_saved_bytes: Some(10 * 4096),
        zfs_arc: Some(ZfsArc {
            c_max: 8 << 30,
            size: 4 << 30,
        }),
        cpu: CpuFacts {
            model: None,
            flags: vec![],
            threads: 16,
        },
        io_cost_supported: false,
        block_devices: vec![],
        nics: vec![],
        uptime_secs: Some(uptime),
        boot_id: boot.map(str::to_string),
        storage_module_ok: true,
        missing_modules: vec![],
    }
}

fn ok(f: HostFacts) -> Collected {
    Collected {
        agent: AgentOutcome::Ok(Box::new(f)),
        node: Err("not read".into()),
        guests: Ok(vec![]),
    }
}

fn down(why: &str) -> Collected {
    Collected {
        agent: AgentOutcome::Failed(why.into()),
        node: Err("not read".into()),
        guests: Ok(vec![]),
    }
}

fn none(why: &str) -> Collected {
    Collected {
        agent: AgentOutcome::NotConfigured(why.into()),
        node: Err("not read".into()),
        guests: Ok(vec![]),
    }
}

fn kinds(t: &collect::Tick) -> Vec<&str> {
    t.events.iter().map(|e| e.kind.as_str()).collect()
}

#[test]
fn a_host_sample_carries_the_agents_facts_in_bytes() {
    let mut st = HostState::default();
    let t = build(&mut st, ok(facts(Some("b1"), 100.0, 12.0)), 1000);
    let s = t.sample.unwrap();
    assert_eq!(s.psi.cpu.some_avg10, Some(12.0));
    assert_eq!(s.psi.cpu.some_avg60, Some(6.0));
    assert_eq!(s.psi.cpu.full_avg10, None);
    assert_eq!(s.psi.memory.full_avg10, Some(0.5));
    assert!(s.psi.io.some_avg10.is_none());
    assert_eq!((s.mem_total, s.mem_avail), (Some(64 << 30), Some(32 << 30)));
    assert_eq!(s.ksm_shared, Some(40960));
    assert_eq!((s.arc_size, s.arc_max), (Some(4 << 30), Some(8 << 30)));
    assert_eq!(s.threads, Some(16));
    assert_eq!(s.boot_id.as_deref(), Some("b1"));
    assert!(t.events.is_empty());
}

#[test]
fn no_agent_is_recorded_once_with_its_reason() {
    let mut st = HostState::default();
    let first = build(&mut st, none("no agent_url"), 1000);
    assert_eq!(kinds(&first), [event::NO_AGENT]);
    assert!(first.events[0].detail.contains("no agent_url"));
    // Nothing to sample but the node status, which was unreadable here.
    assert!(first.sample.is_none());
    for t in [1015, 1030] {
        assert!(build(&mut st, none("no agent_url"), t).events.is_empty());
    }
    // A restarted Concord that read the old event does not say it again.
    let mut seeded = HostState {
        no_agent_recorded: true,
        ..HostState::default()
    };
    assert!(build(&mut seeded, none("x"), 5).events.is_empty());
}

#[test]
fn agent_outages_are_events_on_the_edges_only() {
    let mut st = HostState::default();
    // First sight healthy: nothing to report.
    assert!(build(&mut st, ok(facts(Some("b"), 1.0, 0.0)), 15)
        .events
        .is_empty());
    assert_eq!(
        kinds(&build(&mut st, down("timeout"), 30)),
        [event::AGENT_DOWN]
    );
    assert!(build(&mut st, down("timeout"), 45).events.is_empty());
    assert!(build(&mut st, down("refused"), 60).events.is_empty());
    assert_eq!(
        kinds(&build(&mut st, ok(facts(Some("b"), 70.0, 0.0)), 75)),
        [event::AGENT_UP]
    );
    assert!(build(&mut st, ok(facts(Some("b"), 85.0, 0.0)), 90)
        .events
        .is_empty());
    // First sight dead is news.
    let mut cold = HostState::default();
    assert_eq!(kinds(&build(&mut cold, down("x"), 1)), [event::AGENT_DOWN]);
    // A seeded "down" that comes back says so.
    let mut seeded = HostState {
        agent_ok: Some(false),
        ..HostState::default()
    };
    assert_eq!(
        kinds(&build(&mut seeded, ok(facts(None, 1.0, 0.0)), 1)),
        [event::AGENT_UP]
    );
}

#[test]
fn a_changed_boot_id_is_a_reboot() {
    let mut st = HostState::default();
    build(&mut st, ok(facts(Some("b1"), 1000.0, 0.0)), 1000);
    assert!(build(&mut st, ok(facts(Some("b1"), 1015.0, 0.0)), 1015)
        .events
        .is_empty());
    let t = build(&mut st, ok(facts(Some("b2"), 1015.0, 0.0)), 1030);
    assert_eq!(kinds(&t), [event::REBOOT]);
    // Said once.
    assert!(build(&mut st, ok(facts(Some("b2"), 1030.0, 0.0)), 1045)
        .events
        .is_empty());
}

#[test]
fn the_same_boot_id_is_never_a_reboot_whatever_uptime_says() {
    let mut st = HostState::default();
    build(&mut st, ok(facts(Some("b1"), 5000.0, 0.0)), 1000);
    assert!(build(&mut st, ok(facts(Some("b1"), 1.0, 0.0)), 1015)
        .events
        .is_empty());
}

#[test]
fn without_a_boot_id_an_uptime_reset_is_a_reboot() {
    let mut st = HostState::default();
    build(&mut st, ok(facts(None, 5000.0, 0.0)), 1000);
    // Ordinary growth, with a little clock jitter, is not.
    assert!(build(&mut st, ok(facts(None, 5014.0, 0.0)), 1015)
        .events
        .is_empty());
    assert!(build(&mut st, ok(facts(None, 5046.0, 0.0)), 1045)
        .events
        .is_empty());
    // Back to 20 s: the host rebooted between ticks.
    let t = build(&mut st, ok(facts(None, 20.0, 0.0)), 1060);
    assert_eq!(kinds(&t), [event::REBOOT]);
    assert!(t.events[0].detail.contains("uptime"));
    // A long outage with a reboot in it: uptime is small, elapsed large.
    let mut st = HostState::default();
    build(&mut st, ok(facts(None, 7200.0, 0.0)), 1000);
    let t = build(&mut st, ok(facts(None, 600.0, 0.0)), 4000);
    assert_eq!(kinds(&t), [event::REBOOT]);
}

#[test]
fn a_reboot_is_seen_through_an_agent_that_went_down() {
    // The agent is up with a boot id, then the host reboots and the agent is
    // not back yet: PVE's uptime alone says so.
    let status: NodeStatusInfo = serde_json::from_value(
        FixtureSet::committed("9.2.21")
            .unwrap()
            .data("/nodes/node1/status")
            .unwrap()
            .clone(),
    )
    .unwrap();
    let mut st = HostState::default();
    build(&mut st, ok(facts(Some("b1"), 90_000.0, 0.0)), 1000);
    let mut got = down("refused");
    let mut n = status;
    n.uptime = Some(30);
    got.node = Ok(Box::new(n));
    let t = build(&mut st, got, 1015);
    assert_eq!(kinds(&t), [event::AGENT_DOWN, event::REBOOT]);
    // The sample is still taken, from PVE: memory yes, host pressure no.
    let s = t.sample.unwrap();
    assert!(s.psi.is_empty() && s.mem_total.is_some() && s.boot_id.is_none());
    assert_eq!(s.uptime_secs, Some(30.0));
}

fn guest(vmid: u32, running: bool, read: u64, write: u64) -> RawGuest {
    RawGuest {
        vmid,
        running,
        cpu: Some(0.25),
        mem: Some(1 << 30),
        maxmem: Some(2 << 30),
        disk_read: Some(read),
        disk_write: Some(write),
        psi: GuestPsi {
            cpu_some: Some(4.0),
            ..GuestPsi::default()
        },
    }
}

fn with_guests(g: Vec<RawGuest>) -> Collected {
    Collected {
        guests: Ok(g),
        ..none("x")
    }
}

#[test]
fn only_running_guests_are_sampled_and_disk_counters_become_deltas() {
    let mut st = HostState {
        no_agent_recorded: true,
        ..HostState::default()
    };
    let t = build(
        &mut st,
        with_guests(vec![guest(101, true, 1000, 500), guest(102, false, 9, 9)]),
        100,
    );
    assert_eq!(t.guests.len(), 1);
    // First sight has no delta, and says so rather than 0.
    assert_eq!(
        (t.guests[0].disk_read, t.guests[0].disk_write),
        (None, None)
    );
    assert_eq!(t.guests[0].psi.cpu_some, Some(4.0));
    let t = build(&mut st, with_guests(vec![guest(101, true, 1600, 500)]), 115);
    assert_eq!(
        (t.guests[0].disk_read, t.guests[0].disk_write),
        (Some(600), Some(0))
    );
    // The counters went down: the guest restarted. No delta, not a negative.
    let t = build(&mut st, with_guests(vec![guest(101, true, 50, 10)]), 130);
    assert_eq!(
        (t.guests[0].disk_read, t.guests[0].disk_write),
        (None, None)
    );
    let t = build(&mut st, with_guests(vec![guest(101, true, 80, 10)]), 145);
    assert_eq!(
        (t.guests[0].disk_read, t.guests[0].disk_write),
        (Some(30), Some(0))
    );
}

#[test]
fn a_failed_guest_list_keeps_no_stale_baseline() {
    let mut st = HostState {
        no_agent_recorded: true,
        ..HostState::default()
    };
    build(
        &mut st,
        with_guests(vec![guest(101, true, 1000, 1000)]),
        100,
    );
    let mut bad = none("x");
    bad.guests = Err("boom".into());
    let t = build(&mut st, bad, 115);
    assert!(t.guests.is_empty() && t.warnings.iter().any(|w| w.contains("boom")));
    // After the gap the next sample has no delta rather than the gap's traffic.
    let t = build(
        &mut st,
        with_guests(vec![guest(101, true, 9000, 9000)]),
        130,
    );
    assert_eq!(t.guests[0].disk_read, None);
}

// ---- a whole tick over captured PVE answers ----

struct Fake(Mutex<VecDeque<Result<HostFacts, String>>>);

#[async_trait::async_trait]
impl ReportSource for Fake {
    async fn report(&self) -> Result<HostFacts, String> {
        let mut q = self.0.lock().unwrap();
        if q.len() > 1 {
            q.pop_front().unwrap()
        } else {
            q.front().cloned().unwrap()
        }
    }
}

async fn rig(agent: Result<Arc<dyn ReportSource>, String>) -> (Sampler, Arc<SampleStore>) {
    let set = FixtureSet::committed("9.2.21").unwrap();
    let pve: Arc<dyn PveApi> = Arc::new(set.mock());
    let (mut poller, inventory) =
        Poller::new(vec![("h1".into(), pve.clone())], InventoryConfig::default());
    poller.run_cycle().await;
    let store = Arc::new(SampleStore::in_memory(u64::MAX).unwrap());
    let host = SamplerHost {
        name: "h1".into(),
        pve,
        agent: fixed_agent(agent),
    };
    (
        Sampler::new(
            vec![host],
            inventory,
            store.clone(),
            Duration::from_secs(15),
        ),
        store,
    )
}

#[tokio::test]
async fn a_tick_without_an_agent_records_guests_memory_and_the_reason() {
    let (mut s, store) = rig(Err("no agent configured".into())).await;
    let t0 = 10_000_000;
    s.tick(t0).await;
    s.tick(t0 + 15).await;
    // Memory and KSM come from PVE; host pressure is absent, on purpose.
    let h = store.host_samples("h1", 0, u64::MAX / 2).unwrap();
    assert_eq!(h.len(), 2);
    assert!(h[0].psi.is_empty());
    assert!(h[0].mem_total.is_some() && h[0].ksm_shared == Some(1_000_000));
    assert_eq!(h[0].threads, Some(2));
    // Running guests only: the fixtures have 9001 (qemu) and 101 (lxc).
    let mut vmids: Vec<u32> = store
        .guest_samples("h1", 9001, 0, u64::MAX / 2)
        .unwrap()
        .iter()
        .chain(
            store
                .guest_samples("h1", 101, 0, u64::MAX / 2)
                .unwrap()
                .iter(),
        )
        .map(|g| g.vmid)
        .collect();
    vmids.sort_unstable();
    assert_eq!(vmids, [101, 101, 9001, 9001]);
    assert!(store
        .guest_samples("h1", 102, 0, u64::MAX / 2)
        .unwrap()
        .is_empty());
    let g = &store.guest_samples("h1", 9001, 0, u64::MAX / 2).unwrap()[0];
    assert_eq!(g.psi.cpu_some, Some(0.0));
    assert_eq!(g.cpu, Some(0.01));
    // LXC pressure arrives as strings and is read.
    let l = &store.guest_samples("h1", 101, 0, u64::MAX / 2).unwrap()[0];
    assert_eq!(l.psi.cpu_some, Some(0.01));
    // One no_agent event, however many ticks.
    let ev = store.host_events("h1", 0, 50).unwrap().0;
    assert_eq!(ev.iter().filter(|e| e.kind == event::NO_AGENT).count(), 1);
    assert!(ev[0].detail.contains("no agent configured"));
}

#[tokio::test]
async fn a_restarted_sampler_still_sees_the_reboot_that_happened_meanwhile() {
    let q = |boot: &str| -> Arc<dyn ReportSource> {
        Arc::new(Fake(Mutex::new(VecDeque::from([Ok(facts(
            Some(boot),
            100.0,
            3.0,
        ))]))))
    };
    let (mut s, store) = rig(Ok(q("b1"))).await;
    s.tick(10_000_000).await;
    assert!(store
        .host_events("h1", 0, 50)
        .unwrap()
        .0
        .iter()
        .all(|e| e.kind != event::REBOOT));
    // Concord restarts (a new Sampler over the same store) after the host did.
    let set = FixtureSet::committed("9.2.21").unwrap();
    let pve: Arc<dyn PveApi> = Arc::new(set.mock());
    let (mut poller, inventory) =
        Poller::new(vec![("h1".into(), pve.clone())], InventoryConfig::default());
    poller.run_cycle().await;
    let mut s2 = Sampler::new(
        vec![SamplerHost {
            name: "h1".into(),
            pve,
            agent: fixed_agent(Ok(q("b2"))),
        }],
        inventory,
        store.clone(),
        Duration::from_secs(15),
    );
    s2.tick(10_000_600).await;
    let ev = store.host_events("h1", 0, 50).unwrap().0;
    assert_eq!(ev.iter().filter(|e| e.kind == event::REBOOT).count(), 1);
    // The agent's pressure is in the history.
    let last = store.latest_host_sample("h1").unwrap().unwrap();
    assert_eq!(last.psi.cpu.some_avg10, Some(3.0));
}

#[tokio::test]
async fn an_agent_going_dark_and_coming_back_is_two_events() {
    let q: VecDeque<Result<HostFacts, String>> = VecDeque::from([
        Ok(facts(Some("b"), 100.0, 1.0)),
        Err("connection refused".into()),
        Err("connection refused".into()),
        Ok(facts(Some("b"), 160.0, 1.0)),
    ]);
    let (mut s, store) = rig(Ok(Arc::new(Fake(Mutex::new(q))))).await;
    for i in 0..4 {
        s.tick(10_000_000 + i * 15).await;
    }
    let kinds: Vec<String> = store
        .host_events("h1", 0, 50)
        .unwrap()
        .0
        .into_iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(kinds, [event::AGENT_DOWN, event::AGENT_UP]);
    // The dark ticks still have a sample (memory from PVE), with no pressure.
    let h = store.host_samples("h1", 0, u64::MAX / 2).unwrap();
    assert_eq!(h.len(), 4);
    assert!(h[1].psi.is_empty() && !h[0].psi.is_empty() && !h[3].psi.is_empty());
}

#[tokio::test]
async fn nothing_is_sampled_before_the_inventory_has_a_cycle() {
    let set = FixtureSet::committed("9.2.21").unwrap();
    let pve: Arc<dyn PveApi> = Arc::new(set.mock());
    let (_poller, inventory) =
        Poller::new(vec![("h1".into(), pve.clone())], InventoryConfig::default());
    let store = Arc::new(SampleStore::in_memory(u64::MAX).unwrap());
    let mut s = Sampler::new(
        vec![SamplerHost {
            name: "h1".into(),
            pve,
            agent: fixed_agent(Err("x".into())),
        }],
        inventory,
        store.clone(),
        Duration::from_secs(15),
    );
    s.tick(5).await;
    assert!(store.host_samples("h1", 0, 100).unwrap().is_empty());
    assert!(store.host_events("h1", 0, 50).unwrap().0.is_empty());
}

#[tokio::test]
async fn retention_runs_on_its_own_not_in_the_tick() {
    let (mut s, store) = rig(Err("none".into())).await;
    let now = 100 * 86_400;
    // A sample older than the raw window.
    store
        .record_tick(
            "h1",
            Some(&HostSample {
                t: now - 8 * 86_400,
                mem_avail: Some(5),
                ..HostSample::default()
            }),
            &[],
            &[],
        )
        .unwrap();
    s.tick(now).await;
    // A tick prunes nothing: the old sample is still raw.
    assert!(!store
        .host_samples("h1", 0, now - 86_400)
        .unwrap()
        .is_empty());
    retention(store.clone(), now).await;
    assert!(store
        .host_samples("h1", 0, now - 86_400)
        .unwrap()
        .is_empty());
    assert!(!store.rollups(false, "h1", 0, 0).unwrap().is_empty());
}

// ---- the rules the review found missing ----

#[test]
fn a_clock_step_is_not_a_reboot_but_a_real_reset_still_is() {
    let mut st = HostState::default();
    // Uptime 5000 s at wall 1000 / monotonic +1000.
    collect::build(
        &mut st,
        ok(facts(None, 5000.0, 0.0)),
        1000,
        origin() + Duration::from_secs(1000),
    );
    // The system clock jumps forward an hour while 15 s pass: uptime 5015.
    let t = collect::build(
        &mut st,
        ok(facts(None, 5015.0, 0.0)),
        1000 + 3600 + 15,
        origin() + Duration::from_secs(1015),
    );
    assert!(t.events.is_empty(), "{:?}", t.events);
    // And a backward step does not hide a real reset.
    let t = collect::build(
        &mut st,
        ok(facts(None, 20.0, 0.0)),
        500,
        origin() + Duration::from_secs(1030),
    );
    assert_eq!(kinds(&t), [event::REBOOT]);
}

#[test]
fn a_seeded_uptime_falls_back_to_wall_time() {
    // After a Concord restart only the stored wall time is known.
    let mut st = HostState {
        uptime: Some((5000.0, Mark::Wall(1000))),
        no_agent_recorded: true,
        ..HostState::default()
    };
    assert!(build(&mut st, ok(facts(None, 5615.0, 0.0)), 1600)
        .events
        .is_empty());
    let mut st = HostState {
        uptime: Some((5000.0, Mark::Wall(1000))),
        ..HostState::default()
    };
    let t = build(&mut st, ok(facts(None, 100.0, 0.0)), 1600);
    assert!(kinds(&t).contains(&event::REBOOT));
}

#[test]
fn one_reboot_seen_by_uptime_then_the_agent_is_one_event() {
    let status: NodeStatusInfo = serde_json::from_value(
        FixtureSet::committed("9.2.21")
            .unwrap()
            .data("/nodes/node1/status")
            .unwrap()
            .clone(),
    )
    .unwrap();
    let mut st = HostState::default();
    build(&mut st, ok(facts(Some("b1"), 90_000.0, 0.0)), 1000);
    // PVE is back, the agent is not: uptime says the host rebooted.
    let mut got = down("refused");
    let mut n = status;
    n.uptime = Some(30);
    got.node = Ok(Box::new(n));
    assert!(kinds(&build(&mut st, got, 1015)).contains(&event::REBOOT));
    // The agent returns with the new boot id: the same reboot, not a second.
    let t = build(&mut st, ok(facts(Some("b2"), 45.0, 0.0)), 1030);
    assert_eq!(kinds(&t), [event::AGENT_UP]);
    // And the new boot id is the one remembered.
    let t = build(&mut st, ok(facts(Some("b2"), 60.0, 0.0)), 1045);
    assert!(t.events.is_empty());
    let t = build(&mut st, ok(facts(Some("b3"), 5.0, 0.0)), 1060);
    assert_eq!(kinds(&t), [event::REBOOT]);
}

#[test]
fn a_host_that_times_out_has_an_agent_down_only_if_it_has_an_agent() {
    let agentless: Result<(), String> = Err("no agent_url".into());
    let mut st = HostState::default();
    let t = build(
        &mut st,
        Collected::timed_out(Duration::from_secs(10), &agentless),
        1000,
    );
    assert_eq!(kinds(&t), [event::NO_AGENT]);
    assert_eq!(st.agent_ok, None);
    // The agent's own state is left alone by a later timeout too.
    assert!(build(
        &mut st,
        Collected::timed_out(Duration::from_secs(10), &agentless),
        1015
    )
    .events
    .is_empty());
    assert_eq!(st.agent_ok, None);
    // A host with an agent that does not answer in time does get one.
    let with: Result<(), String> = Ok(());
    let mut st = HostState::default();
    let t = build(
        &mut st,
        Collected::timed_out(Duration::from_secs(10), &with),
        1000,
    );
    assert_eq!(kinds(&t), [event::AGENT_DOWN]);
}

#[test]
fn the_host_deadline_never_outlasts_the_interval() {
    let inv = |secs| {
        let set = FixtureSet::committed("9.2.21").unwrap();
        let pve: Arc<dyn PveApi> = Arc::new(set.mock());
        let (_p, inventory) = Poller::new(vec![("h1".into(), pve)], InventoryConfig::default());
        Sampler::new(
            vec![],
            inventory,
            Arc::new(SampleStore::in_memory(u64::MAX).unwrap()),
            Duration::from_secs(secs),
        )
        .deadline
    };
    assert_eq!(inv(5), Duration::from_secs(4));
    assert_eq!(inv(15), Duration::from_secs(10));
    assert_eq!(inv(60), HOST_DEADLINE);
}

#[test]
fn the_ksm_figure_is_the_saved_bytes_from_either_source() {
    let mut st = HostState::default();
    let t = build(&mut st, ok(facts(Some("b"), 1.0, 0.0)), 1000);
    // The agent's pages_sharing times its page size, not pages_shared.
    assert_eq!(t.sample.unwrap().ksm_shared, Some(10 * 4096));
    // An older agent that does not send it leaves the column empty rather
    // than mixing in the other counter.
    let mut old = facts(Some("b"), 2.0, 0.0);
    old.ksm_saved_bytes = None;
    let t = build(&mut st, ok(old), 1015);
    assert_eq!(t.sample.unwrap().ksm_shared, None);
}

// ---- PVE's lists as captured ----

#[test]
fn the_captured_qemu_list_has_no_disk_counters_and_the_lxc_one_has() {
    let set = FixtureSet::committed("9.2.21").unwrap();
    let q = collect::parse_list("qemu", set.data("/nodes/node1/qemu").unwrap()).unwrap();
    let vm = q.iter().find(|g| g.vmid == 9001).unwrap();
    assert!(vm.running);
    assert_eq!((vm.disk_read, vm.disk_write), (None, None));
    // The VM's zero pressure is real here: its cgroup memory is not zero.
    assert_eq!(vm.psi.cpu_some, Some(0.0));
    let l = collect::parse_list("lxc", set.data("/nodes/node1/lxc").unwrap()).unwrap();
    let ct = l.iter().find(|g| g.vmid == 101).unwrap();
    assert_eq!(ct.disk_read, Some(1_000_000));
    assert_eq!(ct.psi.cpu_some, Some(0.01));
}

#[test]
fn a_running_vm_whose_cgroup_pve_could_not_read_has_no_pressure_not_zero() {
    let list = serde_json::json!([
        {"vmid": 1, "status": "running", "memhost": 0, "mem": 0,
         "pressurecpusome": 0, "pressurecpufull": 0, "pressureiosome": 0,
         "pressureiofull": 0, "pressurememorysome": 0, "pressurememoryfull": 0},
        {"vmid": 2, "status": "running", "memhost": 1073741824,
         "pressurecpusome": 0, "pressurecpufull": 0, "pressureiosome": 0,
         "pressureiofull": 0, "pressurememorysome": 0, "pressurememoryfull": 0},
    ]);
    let g = collect::parse_list("qemu", &list).unwrap();
    assert_eq!(g[0].psi, GuestPsi::default());
    assert_eq!(g[1].psi.cpu_some, Some(0.0));
    // LXC sends null for what it cannot read, and a zero memhost means nothing.
    let l = collect::parse_list("lxc", &list).unwrap();
    assert_eq!(l[0].psi.cpu_some, Some(0.0));
}

// ---- free space ----

fn probe(v: Arc<Mutex<Option<u64>>>) -> SpaceProbe {
    Arc::new(move || *v.lock().unwrap())
}

#[tokio::test]
async fn sampling_stops_under_the_floor_and_resumes_above_it() {
    let (s, store) = rig(Err("none".into())).await;
    let avail = Arc::new(Mutex::new(Some(500u64 << 20)));
    let mut s = s.with_floor(100 << 20, probe(avail.clone()));
    let t0 = 10_000_000;
    s.tick(t0).await;
    let n = |store: &SampleStore| store.host_samples("h1", 0, u64::MAX / 2).unwrap().len();
    assert_eq!(n(&store), 1);

    // The disk fills: nothing is sampled, and the pause is an event once.
    *avail.lock().unwrap() = Some(50 << 20);
    s.tick(t0 + 15).await;
    s.tick(t0 + 30).await;
    assert_eq!(n(&store), 1);
    let ev = store.host_events("h1", 0, 50).unwrap().0;
    let paused: Vec<_> = ev
        .iter()
        .filter(|e| e.kind == event::SAMPLES_PAUSED)
        .collect();
    assert_eq!(paused.len(), 1);
    assert!(paused[0].detail.contains("50 MB") && paused[0].detail.contains("100 MB"));

    // Just over the floor is not enough (it would flap); a quarter over is.
    *avail.lock().unwrap() = Some(110 << 20);
    s.tick(t0 + 45).await;
    assert_eq!(n(&store), 1);
    *avail.lock().unwrap() = Some(125 << 20);
    s.tick(t0 + 60).await;
    assert_eq!(n(&store), 2);
    let ev = store.host_events("h1", 0, 50).unwrap().0;
    assert_eq!(
        ev.iter()
            .filter(|e| e.kind == event::SAMPLES_RESUMED)
            .count(),
        1
    );

    // A filesystem that cannot be read is not a reason to stop.
    *avail.lock().unwrap() = None;
    s.tick(t0 + 75).await;
    assert_eq!(n(&store), 3);
}
