//! Where a guest may run (ARCHITECTURE "Placement and pinning").
//!
//! Everything here is pure: rules and a guest's facts go in, a verdict comes
//! out. The store keeps the rules, the server feeds the facts, and every
//! consumer that places a guest (preflight, proposals, drain, recovery) asks
//! [`allowed`] or [`recovery`], so there is one answer to "may it go there".

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod arch;
mod detect;
mod eval;
mod rules;

pub use arch::{arch_refusal, ArchFit};
pub use detect::{auto_rules, config_unknown_reason, profile, GuestFacts, Profile, Tie};
pub use eval::{
    allowed, allowed_here, allowed_preflight, allowed_with, may_remove_copy, preferred_hosts,
    recovery, recovery_target, Occupancy, Recovery, Verdict,
};
pub use rules::{validate_user_rules, Rule, RuleInput, RuleKind, Source, MAX_REASON};

#[cfg(test)]
mod tests;
