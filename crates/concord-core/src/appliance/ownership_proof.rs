//! Exhaustive check of the pool-ownership machine (`PoolOwnership::apply` and `resolve`,
//! `should_force_export`): every small world of import reports is run through every interleaving
//! of deliveries, resends and decisions, and the invariants listed on `PoolOwnership` are checked
//! after every step.
//!
//! A world is a fixed set of reports that hosts have written. They honour what a host guarantees:
//! `seq` grows with each import and, where the host could read it, its txg does not go down.
//! Everything else is free: which reports the controller has fetched, in what order, how often,
//! and when a decision is made. The search is a closure over reachable states, not a walk of
//! bounded length, so a state that any interleaving of any length reaches is visited.
//!
//! The checks recompute what the machine may conclude from the delivery history alone. They read
//! the record's own bookkeeping (claims, floor) only to compare it with that history, so a wrong
//! rule in the machine cannot agree with itself.

use super::*;
use std::collections::{BTreeMap, HashSet, VecDeque};

const HOSTS: [&str; 3] = ["a", "b", "c"];

struct World {
    reports: Vec<ImportReport>,
    /// Linear worlds only: the host of the last import, whose pool is the live one.
    holder: Option<&'static str>,
    /// Every report has a txg and no two share one.
    all_ordered: bool,
}

fn rep(host: &str, seq: u64, txg: Option<u64>) -> ImportReport {
    ImportReport {
        guid: "g".into(),
        hostid: host.into(),
        host: format!("host-{host}"),
        kind: ImportKind::Normal,
        seq,
        at: 0,
        txg,
    }
}

/// One pool moved between hosts over time, as a single-attach pool does: import `i` is by
/// `hosts[i]`, every import reads a higher txg than the one before, and `known` says which
/// imports could read their txg. Host names are canonical (first appearance in order a, b, c).
fn linear_worlds(max_imports: usize) -> Vec<World> {
    let mut out = Vec::new();
    for n in 1..=max_imports {
        for code in 0..3usize.pow(n as u32) {
            let hosts: Vec<usize> = (0..n).map(|i| code / 3usize.pow(i as u32) % 3).collect();
            let canonical = hosts
                .iter()
                .enumerate()
                .all(|(i, &h)| h <= hosts[..i].iter().map(|&p| p + 1).max().unwrap_or(0));
            if !canonical {
                continue;
            }
            for known in 0..1u32 << n {
                let reports = (0..n)
                    .map(|i| {
                        let txg = (known >> i & 1 == 1).then_some(10 * (i as u64 + 1));
                        rep(HOSTS[hosts[i]], i as u64 + 1, txg)
                    })
                    .collect();
                out.push(World {
                    reports,
                    holder: Some(HOSTS[hosts[n - 1]]),
                    all_ordered: known == (1 << n) - 1,
                });
            }
        }
    }
    out
}

/// Worlds with no single truth: hosts `a` and `b` each wrote one or two reports and `c` none or
/// one, with any txg from a small range (so two hosts can report the same one: split brain) or
/// none. Within a host the txg does not go down.
fn free_worlds(txgs: &[Option<u64>], max_reports: usize) -> Vec<World> {
    let mut per_host: Vec<Vec<Option<u64>>> = vec![vec![]];
    for &a in txgs {
        per_host.push(vec![a]);
        for &b in txgs {
            if a.zip(b).is_none_or(|(a, b)| a <= b) {
                per_host.push(vec![a, b]);
            }
        }
    }
    let mut out = Vec::new();
    // `a` and `b` are interchangeable, so one of each mirrored pair is enough.
    for (ia, a) in per_host.iter().enumerate().filter(|(_, l)| !l.is_empty()) {
        for b in per_host[..=ia].iter().filter(|l| !l.is_empty()) {
            for c in per_host.iter().filter(|l| l.len() < 2) {
                if a.len() + b.len() + c.len() > max_reports {
                    continue;
                }
                let mut reports = Vec::new();
                for (h, list) in [a, b, c].into_iter().enumerate() {
                    for (i, &txg) in list.iter().enumerate() {
                        reports.push(rep(HOSTS[h], i as u64 + 1, txg));
                    }
                }
                out.push(World {
                    reports,
                    holder: None,
                    all_ordered: false,
                });
            }
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    /// The controller ingests report `i` of the world (again, if it already has).
    Deliver(usize),
    /// An operator decision that host `k` keeps the pool.
    Keep(usize),
}

/// What an accepted decision had on the table, recomputed from the deliveries (not read from
/// the record).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Decision {
    kept: usize,
    /// The highest txg delivered before it.
    floor: Option<u64>,
    /// The highest `seq` delivered before it, for each of `HOSTS`.
    seqs: [u64; 3],
}

#[derive(Clone)]
struct Node {
    rec: Option<PoolOwnership>,
    /// The same machine fed the same events, except that every `at` is 0 for `rec` and a clock
    /// that runs against the order of the imports for this one.
    shadow: Option<PoolOwnership>,
    /// Bit `i`: report `i` has been delivered at least once.
    delivered: u32,
    /// The last decision that was accepted.
    decision: Option<Decision>,
    trace: Vec<Event>,
}

#[derive(Default)]
struct Run {
    /// First counterexample per invariant.
    findings: BTreeMap<&'static str, String>,
    states: usize,
    exports: usize,
    exports_by_decision: usize,
    contests: usize,
    decisions: usize,
}

impl Run {
    fn check(&mut self, ok: bool, tag: &'static str, w: &World, n: &Node, why: &str) {
        if ok {
            return;
        }
        self.findings.entry(tag).or_insert_with(|| {
            let reports: Vec<String> = w
                .reports
                .iter()
                .map(|r| format!("{}#{}@{:?}", r.hostid, r.seq, r.txg))
                .collect();
            format!(
                "{why}\n  reports {reports:?}\n  trace {:?}\n  record {:?}",
                n.trace, n.rec
            )
        });
    }
}

fn delivered(w: &World, mask: u32) -> impl Iterator<Item = (usize, &ImportReport)> {
    w.reports
        .iter()
        .enumerate()
        .filter(move |(i, _)| mask >> i & 1 == 1)
}

fn max_seq(w: &World, host: &str, mask: u32) -> u64 {
    delivered(w, mask)
        .filter(|(_, r)| r.hostid == host)
        .map(|(_, r)| r.seq)
        .max()
        .unwrap_or(0)
}

fn max_txg(w: &World, mask: u32) -> Option<u64> {
    delivered(w, mask).filter_map(|(_, r)| r.txg).max()
}

fn index(host: &str) -> usize {
    HOSTS.iter().position(|h| *h == host).expect("a known host")
}

/// A report a decision did not rule on: newer than anything the decision had seen from that
/// host, and not at or below the highest txg it had seen.
fn new_since(d: &Decision, r: &ImportReport) -> bool {
    r.seq > d.seqs[index(&r.hostid)] && r.txg.is_none_or(|t| d.floor.is_none_or(|floor| t > floor))
}

/// What the history allows. A host stands on its newest import (the highest `seq` delivered).
/// It may be told to force-export only if a decision ruled on that import, or that import has a
/// txg and some other host has reported a higher one, so it was not the last to import. Against
/// the host a decision kept, only a report the decision had not ruled on counts.
fn export_justified(w: &World, n: &Node, host: &str) -> bool {
    let newest = delivered(w, n.delivered)
        .map(|(_, r)| r)
        .filter(|r| r.hostid == host)
        .max_by_key(|r| r.seq);
    let Some(newest) = newest else {
        return true;
    };
    let kept = n.decision.filter(|d| HOSTS[d.kept] == host);
    if matches!(&n.decision, Some(d) if kept.is_none() && !new_since(d, newest)) {
        return true;
    }
    newest.txg.is_some()
        && delivered(w, n.delivered).any(|(_, r)| {
            r.hostid != host && r.txg > newest.txg && kept.is_none_or(|d| new_since(&d, r))
        })
}

fn answer(rec: &PoolOwnership, ingested_seq: u64) -> OwnerAnswer {
    OwnerAnswer {
        record: Some(rec.clone()),
        ingested_seq,
    }
}

fn keep(k: usize) -> ContestDecision {
    ContestDecision::Operator {
        keep_hostid: HOSTS[k].into(),
        keep_host: format!("host-{}", HOSTS[k]),
        by: "op".into(),
    }
}

fn fence(fenced: usize, k: usize) -> ContestDecision {
    ContestDecision::Fence {
        id: "f1".into(),
        fenced_hostid: HOSTS[fenced].into(),
        keep_hostid: HOSTS[k].into(),
        keep_host: format!("host-{}", HOSTS[k]),
    }
}

fn deliver(rec: &mut Option<PoolOwnership>, r: &ImportReport) -> ApplyOutcome {
    match rec {
        Some(rec) => rec.apply(r),
        None => {
            *rec = Some(PoolOwnership::from_report(r));
            ApplyOutcome::Applied
        }
    }
}

/// The record without the fields that are information only (they hold wall-clock times).
fn timeless(rec: &Option<PoolOwnership>) -> Option<PoolOwnership> {
    let mut rec = rec.clone()?;
    rec.at = 0;
    if let Some(c) = &mut rec.contested {
        c.since = 0;
    }
    if let Some(r) = &mut rec.resolved {
        r.at = 0;
        r.contest.since = 0;
    }
    Some(rec)
}

fn step(w: &World, shadow: &[ImportReport], from: &Node, ev: Event, run: &mut Run) -> Node {
    let mut to = from.clone();
    to.trace.push(ev);
    match ev {
        Event::Deliver(i) => {
            let r = &w.reports[i];
            let out = deliver(&mut to.rec, r);
            let shadow_out = deliver(&mut to.shadow, &shadow[i]);
            to.delivered |= 1 << i;
            run.check(
                out == shadow_out && timeless(&to.rec) == timeless(&to.shadow),
                "I3 wall-clock time changes an outcome",
                w,
                &to,
                "",
            );
            let (Some(before), Some(after)) = (&from.rec, to.rec.clone()) else {
                return to;
            };
            let same_owner = after.owner_hostid == before.owner_hostid;
            if from.delivered >> i & 1 == 1 {
                run.check(
                    out == ApplyOutcome::Ignored && &after == before,
                    "I4 a resend is not a no-op",
                    w,
                    &to,
                    &format!("{out:?}"),
                );
            }
            if !same_owner {
                let above_all = r
                    .txg
                    .is_some_and(|t| max_txg(w, from.delivered).is_none_or(|top| t > top));
                run.check(
                    out == ApplyOutcome::Applied && after.owner_hostid == r.hostid && above_all,
                    "I1 a report moved the owner without a txg above every txg seen",
                    w,
                    &to,
                    &format!("{out:?}"),
                );
            }
            if before.contested.is_some() {
                run.check(
                    after.contested.is_some(),
                    "I2 a report cleared a contest",
                    w,
                    &to,
                    "",
                );
            }
            if matches!(out, ApplyOutcome::Unordered | ApplyOutcome::SplitBrain) {
                let named = after.contested.as_ref().is_some_and(|c| {
                    c.hosts.contains(&r.hostid) && c.hosts.contains(&after.owner_hostid)
                });
                run.check(
                    named && same_owner,
                    "I1 an unorderable report did not leave the owner alone and contested",
                    w,
                    &to,
                    &format!("{out:?}"),
                );
            }
            if let Some(d) = &from.decision {
                if r.hostid != HOSTS[d.kept] && !new_since(d, r) {
                    run.check(
                        out == ApplyOutcome::Ignored
                            && same_owner
                            && after.contested == before.contested,
                        "I2 a report the decision had ruled on was not ignored",
                        w,
                        &to,
                        &format!("{out:?}"),
                    );
                }
            }
        }
        Event::Keep(k) => {
            let Some(before) = &from.rec else {
                return to;
            };
            let expect = before
                .contested
                .as_ref()
                .is_some_and(|c| c.hosts.iter().any(|h| h == HOSTS[k]));
            let ok = to.rec.as_mut().expect("record").resolve(keep(k), 0);
            let shadow_ok = to.shadow.as_mut().expect("record").resolve(keep(k), 1);
            run.check(
                ok == shadow_ok && timeless(&to.rec) == timeless(&to.shadow),
                "I3 wall-clock time changes an outcome",
                w,
                &to,
                "resolve",
            );
            run.check(
                ok == expect,
                "I2 resolve must accept exactly a contested host",
                w,
                &to,
                &format!("accepted: {ok}"),
            );
            let after = to.rec.clone().expect("record");
            // Fence evidence is the same decision with one more condition: the fenced host is
            // a contested host other than the kept one. The record differs only in what it
            // names as the decision, which nothing reads back, so the search follows the
            // operator's branch for both.
            for (fenced, fenced_host) in HOSTS.into_iter().enumerate() {
                let mut fenced_rec = before.clone();
                let fence_ok = fenced_rec.resolve(fence(fenced, k), 0);
                let fenced_is_party = before
                    .contested
                    .as_ref()
                    .is_some_and(|c| c.hosts.iter().any(|h| h == fenced_host));
                if let Some(r) = &mut fenced_rec.resolved {
                    if fence_ok {
                        r.decision = keep(k);
                    }
                }
                run.check(
                    fence_ok == (expect && fenced != k && fenced_is_party)
                        && fenced_rec
                            == if fence_ok {
                                after.clone()
                            } else {
                                before.clone()
                            },
                    "I2 a fence decision differs from the operator's",
                    w,
                    &to,
                    fenced_host,
                );
            }
            if ok {
                run.decisions += 1;
                to.decision = Some(Decision {
                    kept: k,
                    floor: max_txg(w, from.delivered),
                    seqs: HOSTS.map(|h| max_seq(w, h, from.delivered)),
                });
                let every_other_host_exports = HOSTS.iter().filter(|h| **h != HOSTS[k]).all(|h| {
                    let seq = max_seq(w, h, to.delivered);
                    should_force_export(Some(&answer(&after, seq)), h, seq)
                });
                run.check(
                    after.contested.is_none()
                        && after.owner_hostid == HOSTS[k]
                        && after.resolved.is_some()
                        && every_other_host_exports,
                    "I2 a decision did not settle the pool on the kept host",
                    w,
                    &to,
                    "",
                );
            } else {
                run.check(
                    &after == before,
                    "I2 a refused decision changed the record",
                    w,
                    &to,
                    "",
                );
            }
        }
    }
    to
}

fn check_state(w: &World, n: &Node, run: &mut Run) {
    let Some(rec) = &n.rec else {
        return;
    };
    run.states += 1;
    run.contests += usize::from(rec.contested.is_some());
    let owner = rec.owner_hostid.as_str();
    let mut ans = answer(rec, 0);
    for host in HOSTS {
        let ingested = max_seq(w, host, n.delivered);
        let newest = max_seq(w, host, u32::MAX);
        ans.ingested_seq = ingested;
        if should_force_export(Some(&ans), host, ingested) {
            run.exports += 1;
            run.exports_by_decision += usize::from(n.decision.is_some());
            run.check(
                rec.contested.is_none() && owner != host,
                "I1 export authorised by a contested record or for the owner",
                w,
                n,
                host,
            );
            run.check(
                export_justified(w, n, host),
                "I1 export authorised without txg order or a decision",
                w,
                n,
                host,
            );
        }
        if newest > ingested {
            run.check(
                !should_force_export(Some(&ans), host, newest),
                "I1 export authorised before the host's newest report was ingested",
                w,
                n,
                host,
            );
        }
        // The host of the last import holds the live pool. Only a decision taken with that
        // import's report on the table may take it away.
        if w.holder == Some(host) {
            let ruled = n.decision.filter(|d| d.seqs[index(host)] >= newest);
            if should_force_export(Some(&ans), host, newest) {
                run.check(
                    ruled.is_some_and(|d| HOSTS[d.kept] != host),
                    "I5 the live pool's host is told to force-export",
                    w,
                    n,
                    host,
                );
            }
            if ingested == newest && ruled.is_none() {
                run.check(
                    owner == host || rec.contested.is_some(),
                    "I5 the record settled on a host that does not hold the pool",
                    w,
                    n,
                    host,
                );
            }
        }
        // The claim is the host's newest delivered report.
        let claim_seq = rec.claims.get(host).map_or(0, |c| c.seq);
        run.check(
            claim_seq == ingested,
            "bookkeeping: a claim is not the host's newest report",
            w,
            n,
            host,
        );
    }
    let parties_have_claims = rec.contested.as_ref().is_none_or(|c| {
        c.hosts.contains(&rec.owner_hostid) && c.hosts.iter().all(|h| rec.claims.contains_key(h))
    });
    run.check(
        rec.claims.get(owner).map(|c| c.txg) == Some(rec.owner_txg)
            && rec.high_txg == max_txg(w, n.delivered)
            && rec.resolved.as_ref().map(|r| r.floor) == n.decision.map(|d| d.floor)
            && rec.previous_hostid.as_deref() != Some(owner)
            && parties_have_claims,
        "bookkeeping: the record disagrees with the history",
        w,
        n,
        "",
    );
    if w.all_ordered {
        // With every txg known, the record is a function of the set of reports delivered.
        let (_, top) = delivered(w, n.delivered)
            .max_by_key(|(_, r)| r.txg)
            .expect("a record exists");
        let others_export = HOSTS.iter().filter(|h| **h != top.hostid).all(|h| {
            ans.ingested_seq = max_seq(w, h, n.delivered);
            should_force_export(Some(&ans), h, ans.ingested_seq)
        });
        run.check(
            rec.contested.is_none()
                && owner == top.hostid
                && rec.owner_txg == top.txg
                && others_export,
            "I3 arrival order changes the owner of a fully ordered pool",
            w,
            n,
            "",
        );
    }
}

fn explore(w: &World, run: &mut Run) {
    let shadow: Vec<ImportReport> = w
        .reports
        .iter()
        .enumerate()
        .map(|(i, r)| ImportReport {
            at: 1_000 - 37 * i as u64,
            ..r.clone()
        })
        .collect();
    let events: Vec<Event> = (0..w.reports.len())
        .map(Event::Deliver)
        .chain((0..HOSTS.len()).map(Event::Keep))
        .collect();
    let mut seen = HashSet::new();
    let mut queue = VecDeque::from([Node {
        rec: None,
        shadow: None,
        delivered: 0,
        decision: None,
        trace: Vec::new(),
    }]);
    // A broken machine can have far more states than a sound one: stop at the first finding.
    while let Some(node) = queue.pop_front().filter(|_| run.findings.is_empty()) {
        for &ev in &events {
            if node.rec.is_none() && matches!(ev, Event::Keep(_)) {
                continue;
            }
            let next = step(w, &shadow, &node, ev, run);
            check_state(w, &next, run);
            // The shadow is left out of a state's identity: it was just checked equal to `rec`,
            // clock fields aside.
            if seen.insert((next.rec.clone(), next.delivered, next.decision)) {
                queue.push_back(next);
            }
        }
    }
}

fn run(worlds: &[World]) {
    let mut run = Run::default();
    for w in worlds {
        explore(w, &mut run);
    }
    let mut broken = String::new();
    for (invariant, example) in &run.findings {
        broken += &format!("- {invariant}: {example}\n");
    }
    assert!(broken.is_empty(), "invariants broken:\n{broken}");
    // The search is not vacuous: it reaches contests, decisions, and exports authorised both
    // by txg order and by a decision.
    assert!(run.contests > 0 && run.decisions > 0);
    assert!(run.exports > run.exports_by_decision && run.exports_by_decision > 0);
    eprintln!(
        "{} worlds, {} steps, {} contested, {} decisions, {} exports authorised",
        worlds.len(),
        run.states,
        run.contests,
        run.decisions,
        run.exports
    );
}

/// Up to four imports of one pool by up to three hosts, each with or without a readable txg.
#[test]
fn ownership_invariants_hold_for_every_interleaving_of_a_moving_pool() {
    run(&linear_worlds(4));
}

/// Up to four reports with txgs that may collide across hosts.
#[test]
fn ownership_invariants_hold_for_every_interleaving_with_split_brain() {
    run(&free_worlds(&[None, Some(10), Some(20), Some(30)], 4));
}

/// The same with five reports (two hosts with two each, a third with one) over fewer txgs.
#[test]
fn ownership_invariants_hold_for_every_interleaving_of_five_reports() {
    let worlds: Vec<World> = free_worlds(&[None, Some(10), Some(20)], 5)
        .into_iter()
        .filter(|w| w.reports.len() == 5)
        .collect();
    run(&worlds);
}
