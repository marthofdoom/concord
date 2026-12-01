//! The pins check: the one placement evaluator, asked as an operator's
//! preflight. A guest whose profile is `Unknown` gets its config read again
//! with the migration token, which may see keys the inventory's cannot, and
//! its profile is rebuilt before the evaluator is asked.

use concord_inventory::{config_lxc_keys, filter_config, Guest};
use concord_placement::{
    allowed_preflight, auto_rules, profile, GuestFacts, Occupancy, Profile, Rule, RuleKind, Verdict,
};
use serde_json::{Map, Value};

use crate::gather::{raw_config, Endpoint};
use crate::types::Check;

/// The guest as the inventory holds it, and the rules its operator set.
pub struct PlacementInput<'a> {
    pub guest: &'a Guest,
    /// Operator rules only; the automatic ones are derived here, from the
    /// profile this check settles on.
    pub user_rules: &'a [Rule],
    pub occupancy: &'a Occupancy,
}

/// A config read again with the migration token, filtered as the
/// inventory's is.
pub struct Fresh {
    pub config: Map<String, Value>,
    pub omitted: Vec<String>,
    pub lxc_keys: Vec<String>,
}

pub struct PlacementResult {
    pub check: Check,
    /// The config it was judged from when it had to be read again, for the
    /// checks that read the config (the freshest one there is).
    pub fresh: Option<Fresh>,
}

fn facts<'a>(
    g: &'a Guest,
    config: Option<&'a Map<String, Value>>,
    lxc_keys: &'a [String],
    omitted: &'a [String],
) -> GuestFacts<'a> {
    GuestFacts {
        kind: g.kind,
        config,
        lxc_keys,
        omitted,
        ha: g.ha,
        replicated: g.replicated,
        config_restricted: g.config_restricted,
    }
}

pub async fn check(from: &Endpoint, target: &str, i: &PlacementInput<'_>) -> PlacementResult {
    let g = i.guest;
    let first = profile(&facts(g, g.config.as_ref(), &g.lxc_keys, &g.config_omitted));
    let mut note = String::new();
    let mut fresh = None;
    let mut settled = first.clone();
    if first.is_unknown() {
        match &from.migrate {
            Ok(api) => match raw_config(api.as_ref(), &from.node, g.kind, g.vmid).await {
                Ok(raw) => {
                    let keys = config_lxc_keys(&raw);
                    let (kept, omitted) = filter_config(raw);
                    settled = profile(&facts(g, Some(&kept), &keys, &omitted));
                    note = if settled.is_unknown() {
                        " (the config was read again with the migration token and the ties are still unknown)".into()
                    } else {
                        " (the config was read again with the migration token, which settled the guest's ties)".into()
                    };
                    fresh = Some(Fresh {
                        config: kept,
                        omitted,
                        lxc_keys: keys,
                    });
                }
                Err(e) => {
                    note = format!(" (re-reading the config with the migration token failed: {e})");
                }
            },
            Err(why) => {
                note = format!(" (the config could not be read again: {why})");
            }
        }
    }
    // The automatic rules of the settled profile, beside the operator's.
    let (cfg, keys, omitted): (Option<&Map<String, Value>>, &[String], &[String]) = match &fresh {
        Some(f) => (Some(&f.config), f.lxc_keys.as_slice(), f.omitted.as_slice()),
        None => (g.config.as_ref(), &g.lxc_keys, &g.config_omitted),
    };
    let f = facts(g, cfg, keys, omitted);
    let mut rules: Vec<Rule> = i.user_rules.to_vec();
    rules.extend(auto_rules(&from.host, &settled, &f));
    let verdict = allowed_preflight(&rules, &settled, target, i.occupancy);
    let prefers = rules.iter().any(|r| r.kind == RuleKind::Prefer);
    let check = match verdict {
        Verdict::Deny { reason } => Check::fail("placement", format!("{reason}{note}")).with_fix(
            "change or clear the guest's pin, or choose the host it allows (concordctl pin ...)",
        ),
        Verdict::Prefer { rank } => Check::pass(
            "placement",
            format!(
                "{target} is on the guest's prefer list, at place {}{note}",
                rank + 1
            ),
        ),
        Verdict::Allow if prefers => Check::warn(
            "placement",
            format!("{target} is allowed but is not on the guest's prefer list{note}"),
        ),
        Verdict::Allow => Check::pass("placement", format!("no pin forbids {target}{note}")),
    };
    // Unknown ties after the re-read go to the operator: say so beside an
    // otherwise clean verdict.
    let check = match (&settled, check) {
        (Profile::Unknown { reasons }, c) if c.status != crate::types::Status::Fail => {
            let why: Vec<String> = reasons
                .iter()
                .map(|t| format!("{} ({})", t.key, t.reason))
                .collect();
            Check::warn(
                "placement",
                format!(
                    "the guest's ties to its host are unknown: {}; a move is your decision{note}",
                    why.join("; ")
                ),
            )
        }
        (_, c) => c,
    };
    PlacementResult { check, fresh }
}
