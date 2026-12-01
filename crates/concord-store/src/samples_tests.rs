use super::*;
use crate::migrate;
use concord_core::pressure::event;

const DAY: u64 = 86_400;

fn host_at(t: u64, some: f64) -> HostSample {
    HostSample {
        t,
        psi: HostPsi {
            cpu: PsiAvg {
                some_avg10: Some(some),
                some_avg60: Some(some / 2.0),
                full_avg10: None,
                full_avg60: None,
            },
            ..HostPsi::default()
        },
        mem_total: Some(64 << 30),
        mem_avail: Some(40 << 30),
        ksm_shared: Some(12),
        arc_size: Some(4 << 30),
        arc_max: Some(8 << 30),
        threads: Some(16),
        uptime_secs: Some(1234.5),
        boot_id: Some("boot-a".into()),
    }
}

fn guest_at(t: u64, vmid: u32, cpu_some: f64) -> GuestSample {
    GuestSample {
        t,
        vmid,
        cpu: Some(0.5),
        mem: Some(1 << 30),
        maxmem: Some(2 << 30),
        psi: GuestPsi {
            cpu_some: Some(cpu_some),
            ..GuestPsi::default()
        },
        disk_read: Some(100),
        disk_write: None,
    }
}

fn ev(t: u64, kind: &str) -> HostEvent {
    HostEvent {
        t,
        kind: kind.into(),
        detail: format!("{kind} detail"),
    }
}

#[test]
fn a_tick_round_trips_with_its_nulls() {
    let s = Store::in_memory().unwrap();
    let h = host_at(1000, 12.5);
    let mut bare = host_at(1015, 0.0);
    bare.psi = HostPsi::default();
    bare.boot_id = None;
    bare.arc_size = None;
    s.record_tick(
        "h1",
        Some(&h),
        &[guest_at(1000, 101, 3.0)],
        &[ev(1000, event::REBOOT)],
    )
    .unwrap();
    s.record_tick("h1", Some(&bare), &[], &[]).unwrap();
    let got = s.host_samples("h1", 0, 2000).unwrap();
    assert_eq!(got, vec![h.clone(), bare]);
    assert_eq!(s.latest_host_sample("h1").unwrap().unwrap().t, 1015);
    assert_eq!(
        s.guest_samples("h1", 101, 0, 2000).unwrap(),
        vec![guest_at(1000, 101, 3.0)]
    );
    assert!(s.guest_samples("h1", 102, 0, 2000).unwrap().is_empty());
    assert!(s.host_samples("h2", 0, 2000).unwrap().is_empty());
    assert_eq!(s.host_events("h1", 0).unwrap(), vec![ev(1000, "reboot")]);
}

#[test]
fn ranges_are_open_below_and_closed_above() {
    let s = Store::in_memory().unwrap();
    for t in [100, 115, 130] {
        s.record_tick("h1", Some(&host_at(t, 1.0)), &[], &[])
            .unwrap();
    }
    let ts = |from, to| -> Vec<u64> {
        s.host_samples("h1", from, to)
            .unwrap()
            .iter()
            .map(|x| x.t)
            .collect()
    };
    assert_eq!(ts(100, 130), vec![115, 130]);
    assert_eq!(ts(0, 115), vec![100, 115]);
}

#[test]
fn a_sample_with_the_same_time_replaces_the_old() {
    let s = Store::in_memory().unwrap();
    s.record_tick("h1", Some(&host_at(100, 1.0)), &[], &[])
        .unwrap();
    s.record_tick("h1", Some(&host_at(100, 9.0)), &[], &[])
        .unwrap();
    let got = s.host_samples("h1", 0, 200).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].psi.cpu.some_avg10, Some(9.0));
}

#[test]
fn last_event_finds_the_newest_of_the_kinds() {
    let s = Store::in_memory().unwrap();
    s.record_tick(
        "h1",
        None,
        &[],
        &[
            ev(1, event::AGENT_DOWN),
            ev(2, event::REBOOT),
            ev(3, event::AGENT_UP),
        ],
    )
    .unwrap();
    let k = [event::AGENT_DOWN, event::AGENT_UP];
    assert_eq!(
        s.last_host_event("h1", &k).unwrap().unwrap().kind,
        "agent_up"
    );
    assert_eq!(
        s.last_host_event("h1", &[event::REBOOT])
            .unwrap()
            .unwrap()
            .t,
        2
    );
    assert!(s
        .last_host_event("h1", &[event::NO_AGENT])
        .unwrap()
        .is_none());
    assert!(s.last_host_event("h2", &k).unwrap().is_none());
}

#[test]
fn long_event_text_is_cut() {
    let s = Store::in_memory().unwrap();
    let e = HostEvent {
        t: 1,
        kind: "x".into(),
        detail: "é".repeat(5000),
    };
    s.record_tick("h1", None, &[], &[e]).unwrap();
    let got = s.host_events("h1", 0).unwrap();
    assert!(got[0].detail.len() < 4010 && got[0].detail.ends_with("..."));
}

#[test]
fn prune_rolls_up_then_deletes_only_what_is_old() {
    let s = Store::in_memory().unwrap();
    // Aligned to a bucket so the arithmetic below is plain.
    let now = 100 * DAY + 1234;
    let old = bucket(now - RAW_SECS) - 600; // two buckets before the cut
                                            // Ten host samples in one old bucket: some = 0, 10, ... 90.
    for i in 0..10u64 {
        s.record_tick(
            "h1",
            Some(&host_at(old + i * 15, (i * 10) as f64)),
            &[],
            &[],
        )
        .unwrap();
    }
    // A guest in the same bucket, and a different guest alone.
    for i in 0..4u64 {
        s.record_tick(
            "h1",
            None,
            &[guest_at(old + i * 15, 101, (i + 1) as f64)],
            &[],
        )
        .unwrap();
    }
    s.record_tick("h1", None, &[guest_at(old, 102, 50.0)], &[])
        .unwrap();
    // Fresh samples that must survive.
    s.record_tick(
        "h1",
        Some(&host_at(now - 60, 5.0)),
        &[guest_at(now - 60, 101, 1.0)],
        &[],
    )
    .unwrap();

    let p = s.prune_samples(now).unwrap();
    assert_eq!((p.raw_host, p.raw_guest), (10, 5));
    assert!(p.rollups_written > 0);

    assert_eq!(s.host_samples("h1", 0, now).unwrap().len(), 1);
    assert_eq!(s.guest_samples("h1", 101, 0, now).unwrap().len(), 1);
    assert!(s.guest_samples("h1", 102, 0, now).unwrap().is_empty());

    let r = s.rollups(false, "h1", 0, 0).unwrap();
    let cpu = r.iter().find(|x| x.metric == "psi_cpu_some").unwrap();
    assert_eq!(cpu.t, bucket(old));
    assert_eq!((cpu.n, cpu.p50, cpu.p90, cpu.max), (10, 40.0, 80.0, 90.0));
    // A metric no sample had is not rolled up.
    assert!(r.iter().all(|x| x.metric != "psi_cpu_full"));
    let mem = r.iter().find(|x| x.metric == "mem_avail").unwrap();
    assert_eq!(mem.p50, (40u64 << 30) as f64);

    let g = s.rollups(true, "h1", 101, 0).unwrap();
    let c = g.iter().find(|x| x.metric == "psi_cpu_some").unwrap();
    assert_eq!((c.n, c.p50, c.max), (4, 2.0, 4.0));
    // Never-set disk_write is absent, set disk_read is there.
    assert!(g.iter().any(|x| x.metric == "disk_read"));
    assert!(g.iter().all(|x| x.metric != "disk_write"));
    assert_eq!(s.rollups(true, "h1", 102, 0).unwrap().len(), 4);

    // A second run finds nothing to do and changes nothing.
    let again = s.prune_samples(now).unwrap();
    assert_eq!(again, Pruned::default());
    assert_eq!(s.rollups(false, "h1", 0, 0).unwrap(), r);
}

#[test]
fn the_cut_is_a_bucket_boundary() {
    let s = Store::in_memory().unwrap();
    let now = 100 * DAY + 100;
    let cut = bucket(now - RAW_SECS);
    // One sample just under the cut, one on it: only the first goes.
    s.record_tick("h1", Some(&host_at(cut - 1, 1.0)), &[], &[])
        .unwrap();
    s.record_tick("h1", Some(&host_at(cut, 2.0)), &[], &[])
        .unwrap();
    let p = s.prune_samples(now).unwrap();
    assert_eq!(p.raw_host, 1);
    let left = s.host_samples("h1", 0, now).unwrap();
    assert_eq!(left.iter().map(|x| x.t).collect::<Vec<_>>(), vec![cut]);
}

#[test]
fn prune_handles_a_backlog_over_many_slices() {
    let s = Store::in_memory().unwrap();
    let now = 200 * DAY;
    // Three days of one-minute host samples, starting 20 days ago.
    let start = now - 20 * DAY;
    for i in 0..(3 * 1440u64) {
        s.record_tick(
            "h1",
            Some(&host_at(start + i * 60, (i % 100) as f64)),
            &[],
            &[],
        )
        .unwrap();
    }
    s.record_tick("h1", Some(&host_at(now - 10, 1.0)), &[], &[])
        .unwrap();
    let p = s.prune_samples(now).unwrap();
    assert_eq!(p.raw_host, 3 * 1440);
    assert_eq!(s.host_samples("h1", 0, now).unwrap().len(), 1);
    let r = s.rollups(false, "h1", 0, 0).unwrap();
    let per_bucket: Vec<_> = r.iter().filter(|x| x.metric == "psi_cpu_some").collect();
    // 3 days of 5-minute buckets, each from five one-minute samples.
    assert_eq!(per_bucket.len(), 3 * 288);
    assert!(per_bucket.iter().all(|x| x.n == 5));
}

#[test]
fn rollups_and_events_age_out_on_their_own_schedule() {
    let s = Store::in_memory().unwrap();
    let now = 500 * DAY;
    // A sample so old its rollup is past the rollup horizon too.
    let ancient = now - ROLLUP_KEEP_SECS - 2 * DAY;
    s.record_tick(
        "h1",
        Some(&host_at(ancient, 1.0)),
        &[],
        &[ev(ancient, "reboot")],
    )
    .unwrap();
    let recent_old = now - RAW_SECS - DAY;
    s.record_tick(
        "h1",
        Some(&host_at(recent_old, 1.0)),
        &[],
        &[
            ev(now - 60 * DAY, "reboot"),
            ev(now - 100 * DAY, "agent_down"),
        ],
    )
    .unwrap();
    let p = s.prune_samples(now).unwrap();
    assert_eq!(p.raw_host, 2);
    // Only the second sample's rollups survive; the ancient ones were written
    // and dropped within the same prune.
    let r = s.rollups(false, "h1", 0, 0).unwrap();
    assert!(!r.is_empty() && r.iter().all(|x| x.t >= bucket(recent_old)));
    assert_eq!(p.rollups_dropped, p.rollups_written - r.len());
    // 90-day events: the 100-day-old one goes, the 60- and 32-day ones stay.
    let e = s.host_events("h1", 0).unwrap();
    assert_eq!(
        e.iter().map(|x| x.kind.as_str()).collect::<Vec<_>>(),
        vec!["reboot", "reboot"]
    );
    assert_eq!(p.events_dropped, 1);
}

#[test]
fn a_database_from_before_samples_gains_the_tables() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concord.db");
    {
        // Version 1 as released: only the first migration applied.
        let mut conn = Connection::open(&path).unwrap();
        migrate(&path, &mut conn, &crate::MIGRATIONS[..1]).unwrap();
        conn.execute(
            "INSERT INTO events (host, vmid, at, kind, result, detail) VALUES ('h1', 1, 5, 'update', 'ok', 'd')",
            [],
        )
        .unwrap();
    }
    let s = Store::open(&path).unwrap();
    assert_eq!(
        s.schema_version().unwrap() as usize,
        crate::MIGRATIONS.len()
    );
    assert_eq!(s.events("h1", 1, 10).unwrap().len(), 1);
    s.record_tick("h1", Some(&host_at(1, 1.0)), &[], &[])
        .unwrap();
}
