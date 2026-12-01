//! The rule model, and the check a user's rules pass before they are kept.

use serde::{Deserialize, Serialize};

/// Longest reason or group name kept; both are shown in the console.
pub const MAX_REASON: usize = 500;
const MAX_GROUP: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleKind {
    /// An ordered list of hosts the guest should run on. Soft: it orders
    /// targets, it never forbids one.
    Prefer,
    /// Exactly one host the guest may run on.
    Hard,
    /// A group name: guests of one group are kept on different hosts.
    Anti,
}

impl RuleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleKind::Prefer => "prefer",
            RuleKind::Hard => "hard",
            RuleKind::Anti => "anti",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "prefer" => Some(RuleKind::Prefer),
            "hard" => Some(RuleKind::Hard),
            "anti" => Some(RuleKind::Anti),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// Set by an operator.
    User,
    /// Derived from the guest's config. Recomputed, never edited by hand, and
    /// gone when its cause is.
    Auto,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::User => "user",
            Source::Auto => "auto",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "user" => Some(Source::User),
            "auto" => Some(Source::Auto),
            _ => None,
        }
    }
}

/// One rule of one guest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub kind: RuleKind,
    /// `Prefer`: the order of preference. `Hard`: the one host. Empty for
    /// `Anti`.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// `Anti` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub source: Source,
    pub reason: String,
    /// What the rule was derived from (an auto rule's config key); empty for
    /// a user's.
    #[serde(default)]
    pub evidence: String,
    /// A hard user pin otherwise blocks restoring the guest elsewhere when
    /// its host is lost; this says the operator accepts that move.
    #[serde(default)]
    pub recovery_override: bool,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub created_at: u64,
}

/// Evidence of the automatic rules that only block migration: HA and
/// replication tie nothing to the host's hardware.
pub(crate) const MIGRATION_ONLY: [&str; 2] = ["ha", "replication"];

impl Rule {
    /// An automatic rule that stops PVE migrating the guest but not
    /// restoring it onto another host.
    pub fn migration_only(&self) -> bool {
        self.source == Source::Auto && MIGRATION_ONLY.contains(&self.evidence.as_str())
    }
}

/// A rule as a user submits it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleInput {
    pub kind: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub recovery_override: bool,
}

fn group_ok(g: &str) -> bool {
    !g.is_empty()
        && g.len() <= MAX_GROUP
        && g.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Checks a guest's complete set of user rules and builds them. `known` is
/// the host names of the inventory: a pin to a host Concord does not manage
/// could never be honoured, and a typo must not pass as a pin.
///
/// At most one `prefer` and one `hard` rule, and each anti group once, so the
/// set says one thing about each.
pub fn validate_user_rules(
    inputs: &[RuleInput],
    known: &[String],
    user: &str,
    now: u64,
) -> Result<Vec<Rule>, String> {
    let mut out: Vec<Rule> = Vec::new();
    for i in inputs {
        let kind = RuleKind::parse(&i.kind)
            .ok_or_else(|| "a rule's kind is `prefer`, `hard` or `anti`".to_string())?;
        let k = kind.as_str();
        if i.reason.chars().count() > MAX_REASON || i.reason.chars().any(char::is_control) {
            return Err(format!(
                "the reason of a {k} rule is text of at most {MAX_REASON} characters"
            ));
        }
        if i.recovery_override && kind != RuleKind::Hard {
            return Err("recovery_override belongs to a hard rule".into());
        }
        let mut rule = Rule {
            kind,
            hosts: Vec::new(),
            group: None,
            source: Source::User,
            reason: i.reason.clone(),
            evidence: String::new(),
            recovery_override: i.recovery_override,
            created_by: user.to_string(),
            created_at: now,
        };
        match kind {
            RuleKind::Prefer | RuleKind::Hard => {
                if i.group.is_some() {
                    return Err(format!("a {k} rule names hosts, not a group"));
                }
                if kind == RuleKind::Prefer && i.hosts.is_empty() {
                    return Err("a prefer rule lists at least one host".into());
                }
                if kind == RuleKind::Hard && i.hosts.len() != 1 {
                    return Err("a hard rule names exactly one host".into());
                }
                for (n, h) in i.hosts.iter().enumerate() {
                    if !known.contains(h) {
                        return Err("a rule names a host that is not in the inventory".into());
                    }
                    if i.hosts[..n].contains(h) {
                        return Err(format!("a {k} rule names a host twice"));
                    }
                }
                if out.iter().any(|r| r.kind == kind) {
                    return Err(format!("at most one {k} rule per guest"));
                }
                rule.hosts = i.hosts.clone();
            }
            RuleKind::Anti => {
                if !i.hosts.is_empty() {
                    return Err("an anti rule names a group, not hosts".into());
                }
                let g = i.group.as_deref().unwrap_or_default();
                if !group_ok(g) {
                    return Err(format!(
                        "an anti rule needs a group name of 1 to {MAX_GROUP} letters, digits, `.`, `_` or `-`"
                    ));
                }
                if out.iter().any(|r| r.group.as_deref() == Some(g)) {
                    return Err("an anti group is named once per guest".into());
                }
                rule.group = Some(g.to_string());
            }
        }
        out.push(rule);
    }
    Ok(out)
}
