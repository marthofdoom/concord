use super::*;

const IV: u64 = 15;

/// A series from `start`, one sample per interval, `n` of them, with `f(i)`.
fn gen(start: u64, n: usize, f: impl Fn(usize) -> f64) -> Vec<(u64, f64)> {
    (0..n).map(|i| (start + i as u64 * IV, f(i))).collect()
}

fn gen_at(step: u64, n: usize, f: impl Fn(usize) -> f64) -> Vec<(u64, f64)> {
    (0..n).map(|i| (i as u64 * step, f(i))).collect()
}

fn at(series: &[(u64, f64)]) -> u64 {
    series.last().map_or(0, |s| s.0)
}

#[test]
fn percentile_is_nearest_rank() {
    let v: Vec<f64> = (1..=10).map(f64::from).collect();
    assert_eq!(percentile(&v, 50.0), Some(5.0));
    assert_eq!(percentile(&v, 90.0), Some(9.0));
    assert_eq!(percentile(&v, 100.0), Some(10.0));
    assert_eq!(percentile(&v, 0.0), Some(1.0));
    assert_eq!(percentile(&[7.0], 90.0), Some(7.0));
    assert_eq!(percentile(&[], 90.0), None);
}

#[test]
fn dist_ignores_unordered_input_and_non_finite() {
    let d = dist(&[5.0, f64::NAN, 1.0, 3.0, f64::INFINITY, 2.0, 4.0]).unwrap();
    assert_eq!(d.n, 5);
    assert_eq!(d.p50, 3.0);
    assert_eq!(d.max, 5.0);
    assert!(dist(&[]).is_none());
    assert!(dist(&[f64::NAN]).is_none());
}

#[test]
fn window_is_open_below_and_closed_above() {
    let s = gen(1000, 10, |i| i as f64);
    let w = window(&s, 1060, 30);
    assert_eq!(w.iter().map(|x| x.0).collect::<Vec<_>>(), vec![1045, 1060]);
    assert!(window(&s, 500, 100).is_empty());
    assert_eq!(window(&s, 5000, 100).len(), 0);
    assert_eq!(window(&[], 10, 5).len(), 0);
    // A window longer than the history is the history.
    assert_eq!(window(&s, 1135, 10_000).len(), 10);
}

#[test]
fn no_data_is_no_verdict_not_quiet() {
    let v = classify(&[], 10_000);
    assert_eq!(v.level, None);
    assert!(!v.long_covered);
    assert_eq!(v.long_p90, None);
    // A handful of old samples are no verdict now either.
    let s = gen(0, 100, |_| 90.0);
    assert_eq!(classify(&s, 100_000).level, None);
}

#[test]
fn flat_load_over_the_enter_line_is_sustained() {
    let s = gen(0, 130, |_| 60.0);
    let v = classify(&s, at(&s));
    assert!(v.long_covered);
    assert_eq!(v.level, Some(Level::Sustained));
    assert_eq!(v.long_p90, Some(60.0));
}

#[test]
fn flat_load_under_the_enter_line_is_quiet() {
    let s = gen(0, 130, |_| 24.9);
    assert_eq!(classify(&s, at(&s)).level, Some(Level::Quiet));
    // Exactly the line is not over it.
    let s = gen(0, 130, |_| 25.0);
    assert_eq!(classify(&s, at(&s)).level, Some(Level::Quiet));
}

#[test]
fn a_synthetic_spike_is_a_spike_and_never_sustained() {
    // Thirty minutes at 2%, then three minutes (12 samples, 10% of the
    // window) pinned at 95%, then the sampler goes on for a minute.
    let n = 121 + 12 + 4;
    let s = gen(0, n, |i| if (121..133).contains(&i) { 95.0 } else { 2.0 });
    // Right at the end of the burst, and four samples after it.
    for upto in [133, 137] {
        let end = s[upto - 1].0;
        let v = classify(&s[..upto], end);
        assert_ne!(v.level, Some(Level::Sustained), "at {end}");
        assert!(v.long_p90.unwrap() < ENTER_PCT, "long p90 {:?}", v.long_p90);
    }
    // While it is happening the short window sees it: that is what a spike is.
    let end = s[132].0;
    let v = classify(&s[..133], end);
    assert_eq!(v.level, Some(Level::Spike));
    assert_eq!(v.short_p90, Some(95.0));
    // And once it has aged out of the short window it is quiet again.
    let s2 = gen(0, 121 + 12 + 25, |i| {
        if (121..133).contains(&i) {
            95.0
        } else {
            2.0
        }
    });
    assert_eq!(classify(&s2, at(&s2)).level, Some(Level::Quiet));
}

#[test]
fn a_burst_shorter_than_the_window_is_never_sustained() {
    // 30 minutes of 1% with a pinned 95% burst at the end: from 3 minutes up
    // to 20, it is never sustained, at the end of the burst or at any later
    // point while it stays in the window. (A sub-window counts as hot when a
    // majority of it is, so the shortest burst that can fill all six is about
    // 25 minutes: four whole slices and half of each end slice.)
    for burst in [13usize, 14, 40, 80] {
        let s = gen(0, 121 + burst, |i| if i >= 121 { 95.0 } else { 1.0 });
        for upto in [121 + burst, 121 + burst + 30, 121 + burst + 60] {
            let tail = gen(s.last().unwrap().0 + IV, upto - s.len(), |_| 1.0);
            let all: Vec<_> = s.iter().chain(tail.iter()).copied().collect();
            let v = classify(&all, at(&all));
            assert_ne!(v.level, Some(Level::Sustained), "burst {burst} upto {upto}");
        }
    }
}

#[test]
fn an_intermittent_load_is_not_sustained() {
    // 45 s of saturation every 5 minutes (15% duty), at every phase, for hours.
    for phase in 0..20usize {
        let s = gen(0, 960, |i| if (i + phase) % 20 < 3 { 95.0 } else { 1.0 });
        assert_ne!(
            classify(&s, at(&s)).level,
            Some(Level::Sustained),
            "phase {phase}"
        );
    }
    // At one sample a minute a slice holds five: one hot sample per slice is a
    // 15 s burst a tick happened to land on, not pressure.
    for phase in 0..5u64 {
        let s: Vec<(u64, f64)> = (0..240)
            .map(|i| (i * 60, if (i + phase) % 5 == 0 { 95.0 } else { 1.0 }))
            .collect();
        assert_ne!(
            classify(&s, at(&s)).level,
            Some(Level::Sustained),
            "phase {phase}"
        );
    }
}

#[test]
fn a_continuous_burst_of_about_25_minutes_is_sustained() {
    // The shortest one sits inside the half hour with cold edges: half of the
    // oldest and of the newest slice, four whole slices between. 26 minutes
    // with 2 minutes of quiet either side is enough; 22 is not.
    let run = |step: u64, burst_min: u64| {
        let per = 60 / step;
        let quiet = 40 * per;
        let hot = burst_min * per;
        let tail = 2 * per;
        let s = gen_at(step, (quiet + hot + tail) as usize, |i| {
            if (quiet..quiet + hot).contains(&(i as u64)) {
                95.0
            } else {
                1.0
            }
        });
        // Was it ever sustained along the way?
        (quiet..s.len() as u64)
            .any(|k| classify(&s[..=k as usize], s[k as usize].0).level == Some(Level::Sustained))
    };
    for step in [15, 60] {
        assert!(run(step, 26), "26 min at {step} s");
        assert!(!run(step, 22), "22 min at {step} s");
    }
}

#[test]
fn pressure_that_fills_every_sub_window_is_sustained() {
    // A full half hour above the line, even if each 5-minute slice only just
    // clears it.
    let s = gen(0, 121, |_| 26.0);
    assert_eq!(classify(&s, at(&s)).level, Some(Level::Sustained));
    // One slice that dips under (the oldest 5 minutes) is enough to refuse it.
    let s = gen(0, 121, |i| if i < 25 { 5.0 } else { 90.0 });
    assert_ne!(classify(&s, at(&s)).level, Some(Level::Sustained));
    // The same pressure a little later has filled the window.
    let s = gen(0, 150, |i| if i < 25 { 5.0 } else { 90.0 });
    assert_eq!(classify(&s, at(&s)).level, Some(Level::Sustained));
}

#[test]
fn nothing_is_sustained_until_the_long_window_is_observed() {
    // Twenty minutes of 99% is not yet a long window.
    let s = gen(0, 80, |_| 99.0);
    let v = classify(&s, at(&s));
    assert!(!v.long_covered);
    assert_eq!(v.level, Some(Level::Spike));
    // Ten more minutes make it one.
    let s = gen(0, 121, |_| 99.0);
    assert_eq!(classify(&s, at(&s)).level, Some(Level::Sustained));
}

#[test]
fn a_gappy_window_is_not_covered() {
    // Samples at the start and the end of the half hour only.
    let mut s = gen(0, 20, |_| 99.0);
    s.extend(gen(1500, 20, |_| 99.0));
    let end = at(&s);
    let v = classify(&s, end);
    assert!(!v.long_covered);
    assert_ne!(v.level, Some(Level::Sustained));
    // Span is there but samples are 150 s apart: gaps over two minutes.
    let sparse: Vec<(u64, f64)> = (0..13).map(|i| (i * 150, 99.0)).collect();
    let v = classify(&sparse, 1800);
    assert!(!v.long_covered);
}

#[test]
fn a_sampling_outage_is_not_hidden_by_crowding() {
    // Four samples at the start, a 14-minute outage, then the rest crowded in
    // at 99%: more than half the window's samples, but not observed.
    let mut s = gen(0, 4, |_| 99.0);
    s.extend(gen(900, 61, |_| 99.0));
    let v = classify(&s, at(&s));
    assert!(!v.long_covered);
    assert_ne!(v.level, Some(Level::Sustained));
    // A single missed tick (30 s) is no outage.
    let mut s = gen(0, 60, |_| 99.0);
    s.extend(gen(60 * IV + IV, 61, |_| 99.0));
    assert_eq!(classify(&s, at(&s)).level, Some(Level::Sustained));
}

#[test]
fn verdicts_work_at_the_slowest_allowed_interval() {
    // One sample a minute: the short window holds five.
    let s: Vec<(u64, f64)> = (0..40).map(|i| (i * 60, 60.0)).collect();
    let v = classify(&s, at(&s));
    assert!(v.short_p90.is_some());
    assert_eq!(v.level, Some(Level::Sustained));
    let q: Vec<(u64, f64)> = (0..40).map(|i| (i * 60, 1.0)).collect();
    assert_eq!(classify(&q, at(&q)).level, Some(Level::Quiet));
}

#[test]
fn verdicts_do_not_depend_on_how_much_history_was_given() {
    // Two hours at 60%, then seven hours at 15%: sustained from the first
    // part is out of the replay's reach, so 24 hours of input and 6 hours of
    // input give the same answer.
    let mut s = gen(0, 480, |_| 60.0);
    s.extend(gen(480 * IV, 7 * 240, |_| 15.0));
    let now = at(&s);
    let all = classify(&s, now);
    let cut = s.partition_point(|(t, _)| *t <= now - VERDICT_HISTORY_SECS);
    let last = classify(&s[cut..], now);
    assert_eq!(all, last);
    assert_eq!(all.level, Some(Level::Quiet));
}

#[test]
fn hysteresis_holds_between_exit_and_enter() {
    // An hour at 60%, then 15%: between the two lines, so it stays sustained.
    let mut s = gen(0, 240, |_| 60.0);
    s.extend(gen(240 * IV, 140, |_| 15.0));
    let end = at(&s);
    let v = classify(&s, end);
    assert_eq!(v.level, Some(Level::Sustained));
    assert!(v.long_p90.unwrap() > EXIT_PCT);
}

#[test]
fn it_leaves_sustained_once_the_window_is_under_exit() {
    let mut s = gen(0, 240, |_| 60.0);
    s.extend(gen(240 * IV, 300, |_| 3.0));
    let end = at(&s);
    let v = classify(&s, end);
    assert_eq!(v.level, Some(Level::Quiet));
    assert!(v.long_p90.unwrap() <= EXIT_PCT);
}

#[test]
fn hovering_at_the_enter_line_does_not_flap() {
    // Two samples in three at 26, one at 24: the median is 26 once the half
    // hour is full, 24 never clears the exit line, so it enters once and then
    // stays.
    let s = gen(0, 400, |i| if i % 3 == 0 { 24.0 } else { 26.0 });
    let mut levels = Vec::new();
    for k in 125..400 {
        levels.push(classify(&s[..=k], s[k].0).level);
    }
    assert!(levels.iter().all(|l| *l == Some(Level::Sustained)));
}

#[test]
fn a_dip_inside_the_band_never_enters() {
    // Between the lines from a quiet start: not sustained, since it never
    // went over the enter line.
    let s = gen(0, 300, |_| 15.0);
    assert_eq!(classify(&s, at(&s)).level, Some(Level::Quiet));
}

#[test]
fn verdicts_take_the_worst_resource() {
    let calm = gen(0, 130, |_| 1.0);
    let hot = gen(0, 130, |_| 80.0);
    let now = at(&calm);
    let v = verdicts(&calm, &calm, &hot, now);
    assert_eq!(v.io.level, Some(Level::Sustained));
    assert_eq!(v.cpu.level, Some(Level::Quiet));
    assert_eq!(v.level, Some(Level::Sustained));
    let v = verdicts(&calm, &[], &[], now);
    assert_eq!(v.level, Some(Level::Quiet));
    assert_eq!(v.memory.level, None);
    let v = verdicts(&[], &[], &[], now);
    assert_eq!(v.level, None);
}

#[test]
fn level_order_makes_sustained_the_worst() {
    assert!(Level::Quiet < Level::Spike && Level::Spike < Level::Sustained);
}

#[test]
fn commitment_ratios() {
    let c = commitment(
        [
            (Some(8 << 30), Some(4.0)),
            (Some(4 << 30), Some(2.0)),
            (None, None),
        ],
        Some(32 << 30),
        Some(8 << 30),
        Some(8),
    );
    assert_eq!(c.committed_mem, 12 << 30);
    assert_eq!(c.usable_mem, Some(24 << 30));
    assert_eq!(c.mem_ratio, Some(0.5));
    assert_eq!(c.vcpus, 6.0);
    assert_eq!(c.vcpu_ratio, Some(0.75));
}

#[test]
fn commitment_without_inputs_has_no_ratio() {
    let c = commitment([(Some(1 << 30), Some(1.0))], None, None, None);
    assert_eq!(c.mem_ratio, None);
    assert_eq!(c.vcpu_ratio, None);
    // An ARC as large as RAM leaves nothing usable, which is no ratio rather
    // than a division by zero.
    let c = commitment(
        [(Some(1 << 30), None)],
        Some(8 << 30),
        Some(8 << 30),
        Some(0),
    );
    assert_eq!(c.usable_mem, None);
    assert_eq!(c.mem_ratio, None);
    assert_eq!(c.vcpu_ratio, None);
    // No guests is a commitment of zero, not a missing one.
    let c = commitment([], Some(8 << 30), None, Some(4));
    assert_eq!(c.mem_ratio, Some(0.0));
    assert_eq!(c.vcpu_ratio, Some(0.0));
}

#[test]
fn psi_conversions() {
    let hp = HostPsi {
        cpu: PsiAvg {
            some_avg10: Some(1.0),
            some_avg60: Some(2.0),
            full_avg10: None,
            full_avg60: None,
        },
        memory: PsiAvg {
            some_avg10: Some(3.0),
            full_avg10: Some(4.0),
            ..PsiAvg::default()
        },
        io: PsiAvg::default(),
    };
    let p: Psi6 = (&hp).into();
    assert_eq!(p.get(Resource::Cpu, Stall::Some), Some(1.0));
    assert_eq!(p.get(Resource::Cpu, Stall::Full), None);
    assert_eq!(p.get(Resource::Memory, Stall::Full), Some(4.0));
    assert_eq!(p.get(Resource::Io, Stall::Some), None);
    assert!(HostPsi::default().is_empty() && !hp.is_empty());
    assert_eq!(hp.of(Resource::Memory).some_avg10, Some(3.0));
}

#[test]
fn windows_by_name() {
    assert_eq!(window_secs("5m"), Some(300));
    assert_eq!(window_secs("30m"), Some(1800));
    assert_eq!(window_secs("24h"), Some(86_400));
    for bad in ["", "1h", "5", "5M", "300s"] {
        assert_eq!(window_secs(bad), None, "{bad}");
    }
}

fn point(t: u64, cpu_some: f64) -> HostPoint {
    HostPoint {
        t,
        psi: Psi6 {
            cpu_some: Some(cpu_some),
            ..Psi6::default()
        },
        mem_avail: Some(t),
        arc_size: None,
    }
}

#[test]
fn thinning_keeps_the_peak_and_the_end() {
    let few: Vec<HostPoint> = (0..MAX_POINTS as u64).map(|t| point(t, 1.0)).collect();
    assert_eq!(thin_host(&few), few);
    // 5760 points (a day) with one spike: it must survive the thinning.
    let day: Vec<HostPoint> = (0..5760u64)
        .map(|t| point(t * 15, if t == 3001 { 97.0 } else { 2.0 }))
        .collect();
    let thin = thin_host(&day);
    assert!(thin.len() <= MAX_POINTS);
    assert_eq!(thin.last().unwrap().t, 5759 * 15);
    assert_eq!(
        thin.iter()
            .filter_map(|p| p.psi.cpu_some)
            .fold(0.0, f64::max),
        97.0
    );
    assert!(thin.windows(2).all(|w| w[0].t < w[1].t));
}

#[test]
fn stats_cover_the_window_and_verdicts_the_history() {
    // Two hours of memory pressure at 40%, cpu quiet; ask for five minutes.
    let timed: Vec<(u64, Psi6)> = (0..480u64)
        .map(|i| {
            (
                i * 15,
                Psi6 {
                    cpu_some: Some(1.0),
                    memory_some: Some(40.0),
                    ..Psi6::default()
                },
            )
        })
        .collect();
    let now = 479 * 15;
    let s = stats(&timed, now, 300);
    assert_eq!(s.samples, 20);
    assert_eq!(s.dists.memory_some.unwrap().p90, 40.0);
    assert_eq!(s.dists.io_some, None);
    assert_eq!(s.verdicts.memory.level, Some(Level::Sustained));
    assert_eq!(s.verdicts.cpu.level, Some(Level::Quiet));
    assert_eq!(s.verdicts.io.level, None);
    assert_eq!(s.verdicts.level, Some(Level::Sustained));
}
