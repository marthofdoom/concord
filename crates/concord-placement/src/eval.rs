//! The evaluator: may this guest run on that host, and what happens to it
//! when its host is lost.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::detect::Profile;
use crate::rules::{Rule, RuleKind, Source};

/// The answer for one host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "verdict", rename_all = "lowercase")]
pub enum Verdict {
    /// Nothing says no, and the guest has no preference about it (or lists
    /// preferences that do not name this host: a consumer may warn).
    Allow,
    /// On the guest's prefer list, at this place (0 is the first choice).
    Prefer {
        rank: usize,
    },
    Deny {
        reason: String,
    },
}

/// For each anti-affinity group, the hosts that hold its other members.
pub type Occupancy = BTreeMap<String, BTreeSet<String>>;

/// [`allowed_with`] when no other guest's whereabouts are known; anti rules
/// then have nothing to compare against.
pub fn allowed(rules: &[Rule], profile: &Profile, host: &str) -> Verdict {
    allowed_with(rules, profile, host, &Occupancy::new())
}

/// May the guest run on `host`?
///
/// - A hard rule (a user's or a detector's) denies every other host.
/// - A hardware-tied guest with no hard rule is denied everywhere: it is tied
///   to a host Concord has no record of, and a wrong "yes" would start it
///   without its hardware.
/// - An `Unknown` profile is denied (see [`allowed_preflight`]).
/// - An anti rule denies a host that holds another member of the group.
/// - A prefer list ranks the hosts it names; the others stay allowed.
pub fn allowed_with(rules: &[Rule], profile: &Profile, host: &str, others: &Occupancy) -> Verdict {
    judge(rules, profile, host, others, Mode::Automatic)
}

/// [`allowed_with`] for an operator-initiated move (a migration preflight).
///
/// The one difference is the `Unknown` profile, which automatic placement
/// (proposals, balancing, drain) never gets past: here it is judged by the
/// rules alone, because the operator is looking at the guest and the
/// preflight can resolve it. **The caller must first re-read the guest's
/// config with the migration token** (which may see what the inventory's
/// token cannot), rebuild the facts, and pass the profile that gives; only a
/// guest that is still `Unknown` after that reaches the operator's decision.
pub fn allowed_preflight(
    rules: &[Rule],
    profile: &Profile,
    host: &str,
    others: &Occupancy,
) -> Verdict {
    judge(rules, profile, host, others, Mode::Preflight)
}

/// May the guest stay on the host it runs on?
///
/// [`allowed_with`] refuses an `Unknown` profile everywhere because automatic
/// placement must not *move* a guest whose ties it cannot see; that is no reason
/// to say the guest may not run where it already runs. Everything else (a pin
/// that names other hosts, an anti-affinity member next to it) still counts.
pub fn allowed_here(rules: &[Rule], profile: &Profile, host: &str, others: &Occupancy) -> Verdict {
    judge(rules, profile, host, others, Mode::Preflight)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Automatic,
    Preflight,
    Recovery,
}

/// The same question when the guest's host is lost and it is to be
/// restored elsewhere: a hard user pin whose owner accepted that
/// (`recovery_override`) no longer forbids the move, and prefer lists do not
/// count (§7.3: a floating guest restarts as soon as it can).
pub fn recovery_target(
    rules: &[Rule],
    profile: &Profile,
    host: &str,
    others: &Occupancy,
) -> Verdict {
    match judge(rules, profile, host, others, Mode::Recovery) {
        Verdict::Prefer { .. } => Verdict::Allow,
        v => v,
    }
}

fn judge(rules: &[Rule], profile: &Profile, host: &str, others: &Occupancy, mode: Mode) -> Verdict {
    let recovering = mode == Mode::Recovery;
    if let (Profile::Unknown { reasons }, Mode::Automatic) = (profile, mode) {
        let why = reasons
            .iter()
            .map(|t| t.key.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Verdict::Deny {
            reason: format!("ties unknown ({why}): only an operator's preflight may move it"),
        };
    }
    for r in rules.iter().filter(|r| r.kind == RuleKind::Hard) {
        if recovering && ((r.source == Source::User && r.recovery_override) || r.migration_only()) {
            continue;
        }
        if !r.hosts.iter().any(|h| h == host) {
            let of = match r.source {
                Source::User => "pinned",
                Source::Auto => "tied",
            };
            return Verdict::Deny {
                reason: format!("{of} to {}: {}", r.hosts.join(", "), r.reason),
            };
        }
    }
    if let Profile::HardwareTied { reasons } = profile {
        if !rules.iter().any(|r| r.kind == RuleKind::Hard) {
            let why = reasons
                .iter()
                .map(|t| t.key.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            return Verdict::Deny {
                reason: format!("hardware-tied ({why}) and no host is recorded for it"),
            };
        }
    }
    for r in rules.iter().filter(|r| r.kind == RuleKind::Anti) {
        let Some(g) = &r.group else { continue };
        if others.get(g).is_some_and(|hs| hs.contains(host)) {
            return Verdict::Deny {
                reason: format!("anti-affinity group {g}: another member runs on {host}"),
            };
        }
    }
    match rank(rules, host) {
        Some(rank) => Verdict::Prefer { rank },
        None => Verdict::Allow,
    }
}

/// The best place `host` holds on any prefer list.
fn rank(rules: &[Rule], host: &str) -> Option<usize> {
    rules
        .iter()
        .filter(|r| r.kind == RuleKind::Prefer)
        .filter_map(|r| r.hosts.iter().position(|h| h == host))
        .min()
}

/// The hosts the guest prefers, in order: prefer lists merged, first choices
/// first. A consumer that places only on preferred hosts reads this.
pub fn preferred_hosts(rules: &[Rule]) -> Vec<String> {
    let mut seen: Vec<(usize, usize, String)> = Vec::new();
    for (n, r) in rules
        .iter()
        .filter(|r| r.kind == RuleKind::Prefer)
        .enumerate()
    {
        for (rank, h) in r.hosts.iter().enumerate() {
            if !seen.iter().any(|(_, _, s)| s == h) {
                seen.push((rank, n, h.clone()));
            }
        }
    }
    seen.sort();
    seen.into_iter().map(|(_, _, h)| h).collect()
}

/// What happens to the guest when `lost_host` is lost (§7.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Recovery {
    /// Restart elsewhere as soon as the loss is certain. Preferred hosts are
    /// tried first, but a prefer pin never makes the guest wait.
    RestartElsewhere { prefer_first: Vec<String> },
    /// Hardware or a local mount ties it to the host: it stays down until the
    /// host is back, and what depends on it stays broken meanwhile.
    WaitForHost { host: String, reasons: Vec<String> },
    /// A user's hard pin holds it, and the pin does not allow recovery
    /// elsewhere.
    Blocked { host: String, reason: String },
    /// Concord does not know what ties the guest: its config was withheld, or
    /// it has settings Concord cannot see. Neither restart nor wait is
    /// known to be right. CON-22 reads the config out of the guest's backup,
    /// runs `profile` on it and asks again: a floating guest then restarts
    /// at once, a tied one waits.
    DecideFromBackup { host: String, reasons: Vec<String> },
}

pub fn recovery(profile: &Profile, rules: &[Rule], lost_host: &str) -> Recovery {
    if let Profile::HardwareTied { reasons } = profile {
        return Recovery::WaitForHost {
            host: lost_host.to_string(),
            reasons: reasons.iter().map(|t| t.key.clone()).collect(),
        };
    }
    if let Some(r) = rules.iter().find(|r| {
        r.kind == RuleKind::Hard
            && r.source == Source::User
            && !r.recovery_override
            && r.hosts.iter().any(|h| h == lost_host)
    }) {
        return Recovery::Blocked {
            host: lost_host.to_string(),
            reason: r.reason.clone(),
        };
    }
    if let Profile::Unknown { reasons } = profile {
        return Recovery::DecideFromBackup {
            host: lost_host.to_string(),
            reasons: reasons.iter().map(|t| t.key.clone()).collect(),
        };
    }
    // A hard pin on another host (the guest was forced off its pinned host)
    // is where `recovery_target` allows it, so it leads.
    let mut prefer_first: Vec<String> = rules
        .iter()
        .filter(|r| r.kind == RuleKind::Hard && r.source == Source::User)
        .flat_map(|r| r.hosts.iter().cloned())
        .filter(|h| h != lost_host)
        .collect();
    for h in preferred_hosts(rules) {
        if h != lost_host && !prefer_first.contains(&h) {
            prefer_first.push(h);
        }
    }
    Recovery::RestartElsewhere { prefer_first }
}

/// May the migration engine remove the stopped source copy it left on
/// `host`? Never when the host is one the guest is pinned to or prefers
/// (§7.1): the copy is how a guest forced off its pinned host comes back.
///
/// `rules` are the guest's rules **where it runs now**: they follow it
/// through `Store::move_placement`, so after a move off the pinned host A to
/// B the rules read at B still name A, and the copy left on A is kept.
pub fn may_remove_copy(rules: &[Rule], host: &str) -> bool {
    !rules.iter().any(|r| {
        matches!(r.kind, RuleKind::Hard | RuleKind::Prefer) && r.hosts.iter().any(|h| h == host)
    })
}
