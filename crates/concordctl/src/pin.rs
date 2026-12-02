//! `pin` commands: where a guest may run, through the server's placement API
//! (`/api/v1/guests/{host}/{vmid}/placement`), the path the web console takes
//! too. The server holds the rules and judges every host; this reads them and
//! sends the operator's side of them back.
//!
//! The API replaces a guest's whole set of operator rules, so a change reads
//! the set, alters one rule in it and writes it back, quoting the version it
//! read. If someone else changed the rules in between the server answers 409;
//! the change is one rule, so it is read and applied once more on the fresh
//! set before giving up. The result shows what the guest now has.

use clap::Subcommand;
use reqwest::Method;
use serde_json::{json, Value};

use super::{encode_segment, pretty, request, sanitize, table, Cli, CtlError};

#[derive(Subcommand, Debug)]
pub enum PinCommand {
    /// A guest's placement: its profile, every rule with its reason, what
    /// each host would answer and what happens if its host is lost.
    Show { host: String, vmid: u32 },
    /// Prefer these hosts, in this order. Soft: other hosts stay allowed.
    Prefer {
        host: String,
        vmid: u32,
        /// The preferred hosts, first choice first.
        #[arg(required = true)]
        hosts: Vec<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Allow the guest on one host only.
    Hard {
        host: String,
        vmid: u32,
        /// The only host the guest may run on.
        target: String,
        #[arg(long)]
        reason: Option<String>,
        /// Accept restoring the guest elsewhere if this host is lost. Without
        /// it a lost host's pinned guests wait for it.
        #[arg(long)]
        recovery_override: bool,
    },
    /// Keep the guest off any host that holds another guest of this group.
    Anti {
        host: String,
        vmid: u32,
        group: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Operator rules whose guest is gone, or was replaced by another guest
    /// with the same host and VMID. They apply to nobody.
    Orphans,
    /// Deletes one orphaned set (the time is the ORPHANED column of
    /// `pin orphans`).
    Discard {
        host: String,
        vmid: u32,
        orphaned_at: u64,
    },
    /// Removes your rules from the guest: all of them, or one kind. The rules
    /// Concord derives from the guest's hardware cannot be removed; they go
    /// when the hardware does.
    Clear {
        host: String,
        vmid: u32,
        /// `prefer`, `hard` or `anti`; without it, all.
        #[arg(long, value_parser = ["prefer", "hard", "anti"])]
        kind: Option<String>,
        /// With `--kind anti`: only this group.
        #[arg(long, requires = "kind")]
        group: Option<String>,
    },
}

fn path(host: &str, vmid: u32) -> String {
    format!("/api/v1/guests/{}/{vmid}/placement", encode_segment(host))
}

fn str_of(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("-").to_string()
}

/// The operator's rules in a placement answer, as the API takes them back.
fn user_rules(view: &Value) -> Vec<Value> {
    view["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["source"] == "user")
        .map(|r| {
            let mut o = json!({"kind": r["kind"], "reason": r["reason"]});
            if let Some(h) = r.get("hosts") {
                o["hosts"] = h.clone();
            }
            if let Some(g) = r.get("group") {
                o["group"] = g.clone();
            }
            if r["recovery_override"] == true {
                o["recovery_override"] = json!(true);
            }
            o
        })
        .collect()
}

/// `rules` with `new` in place of what it replaces: the rule of the same
/// kind, or for an anti rule the one of the same group.
fn put_rule(mut rules: Vec<Value>, new: Value) -> Vec<Value> {
    rules.retain(|r| {
        r["kind"] != new["kind"] || (new["kind"] == "anti" && r["group"] != new["group"])
    });
    rules.push(new);
    rules
}

fn without(mut rules: Vec<Value>, kind: Option<&str>, group: Option<&str>) -> Vec<Value> {
    rules.retain(|r| match kind {
        None => false,
        Some(k) => r["kind"] != k || group.is_some_and(|g| r["group"] != g),
    });
    rules
}

/// Runs `attempt` and, if the server says the rules changed under it (409),
/// once more: it reads the set afresh each time.
async fn retried<F, Fut>(mut attempt: F) -> Result<Value, CtlError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Value, CtlError>>,
{
    match attempt().await {
        Err(CtlError::Server { status: 409, .. }) => attempt().await.map_err(|e| match e {
            CtlError::Server { status: 409, .. } => CtlError::Server {
                status: 409,
                message: "the rules were changed by someone else twice in a row; run it again"
                    .into(),
            },
            e => e,
        }),
        r => r,
    }
}

pub(super) async fn pin(cli: &Cli, cmd: &PinCommand) -> Result<String, CtlError> {
    match cmd {
        PinCommand::Orphans => {
            let v = request(cli, Method::GET, "/api/v1/placement/orphans", &[], None).await?;
            return render_orphans(cli, &v);
        }
        PinCommand::Discard {
            host,
            vmid,
            orphaned_at,
        } => {
            let path = format!(
                "/api/v1/placement/orphans/{}/{vmid}/{orphaned_at}",
                encode_segment(host)
            );
            let v = request(cli, Method::DELETE, &path, &[], None).await?;
            return if cli.json {
                pretty(&v)
            } else {
                Ok(format!("discarded the rules of {}/{vmid}", sanitize(host)))
            };
        }
        _ => {}
    }
    let (host, vmid) = match cmd {
        PinCommand::Orphans | PinCommand::Discard { .. } => {
            return Err(CtlError::Decode("no guest".into()))
        }
        PinCommand::Show { host, vmid }
        | PinCommand::Prefer { host, vmid, .. }
        | PinCommand::Hard { host, vmid, .. }
        | PinCommand::Anti { host, vmid, .. }
        | PinCommand::Clear { host, vmid, .. } => (host, *vmid),
    };
    let path = path(host, vmid);
    if let PinCommand::Show { .. } = cmd {
        let current = request(cli, Method::GET, &path, &[], None).await?;
        return render(cli, &current);
    }
    let now = retried(|| change(cli, cmd, &path)).await?;
    render(cli, &now)
}

/// One read-modify-write of the guest's operator rules.
async fn change(cli: &Cli, cmd: &PinCommand, path: &str) -> Result<Value, CtlError> {
    let current = request(cli, Method::GET, path, &[], None).await?;
    let reason = |r: &Option<String>| json!(r.clone().unwrap_or_default());
    let rules = match cmd {
        PinCommand::Prefer {
            hosts, reason: r, ..
        } => put_rule(
            user_rules(&current),
            json!({"kind": "prefer", "hosts": hosts, "reason": reason(r)}),
        ),
        PinCommand::Hard {
            target,
            reason: r,
            recovery_override,
            ..
        } => put_rule(
            user_rules(&current),
            json!({"kind": "hard", "hosts": [target], "reason": reason(r),
                   "recovery_override": recovery_override}),
        ),
        PinCommand::Anti {
            group, reason: r, ..
        } => put_rule(
            user_rules(&current),
            json!({"kind": "anti", "group": group, "reason": reason(r)}),
        ),
        PinCommand::Clear { kind, group, .. } => {
            without(user_rules(&current), kind.as_deref(), group.as_deref())
        }
        _ => return Err(CtlError::Decode("not a change".into())),
    };
    request(
        cli,
        Method::PUT,
        path,
        &[],
        Some(&json!({ "version": current["rules_version"], "rules": rules })),
    )
    .await
}

fn render_orphans(cli: &Cli, v: &Value) -> Result<String, CtlError> {
    if cli.json {
        return pretty(v);
    }
    let rows: Vec<Vec<String>> = v["orphans"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|o| {
            let (host, vmid, at) = (
                str_of(o, "host"),
                o["vmid"].to_string(),
                o["orphaned_at"].to_string(),
            );
            o["rules"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| {
                    let what = match r["group"].as_str() {
                        Some(g) => format!("group {g}"),
                        None => r["hosts"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" > "),
                    };
                    vec![
                        sanitize(&host),
                        vmid.clone(),
                        at.clone(),
                        sanitize(&str_of(r, "kind")),
                        sanitize(&what),
                        sanitize(&str_of(r, "reason")),
                    ]
                })
                .collect::<Vec<_>>()
        })
        .collect();
    if rows.is_empty() {
        return Ok("no orphaned rules".into());
    }
    Ok(table(
        &["HOST", "VMID", "ORPHANED", "KIND", "WHAT", "WHY"],
        rows,
    ))
}

fn render(cli: &Cli, v: &Value) -> Result<String, CtlError> {
    if cli.json {
        return pretty(v);
    }
    let mut out = vec![format!(
        "{}/{} ({})",
        sanitize(&str_of(v, "host")),
        v["vmid"],
        sanitize(&str_of(v, "kind"))
    )];
    let p = &v["profile"];
    if p["kind"] == "hardware_tied" {
        out.push("profile   hardware-tied: it waits for its host, and cannot move".into());
        for t in p["reasons"].as_array().into_iter().flatten() {
            out.push(format!(
                "  {:<14}{}",
                sanitize(&str_of(t, "key")),
                sanitize(&str_of(t, "reason"))
            ));
        }
    } else if p["kind"] == "unknown" {
        out.push(
            "profile   unknown: it is not moved automatically, and an operator's preflight must read its config first"
                .into(),
        );
        for t in p["reasons"].as_array().into_iter().flatten() {
            out.push(format!(
                "  {:<14}{}",
                sanitize(&str_of(t, "key")),
                sanitize(&str_of(t, "reason"))
            ));
        }
    } else {
        out.push("profile   floating: nothing ties it to a host".into());
    }
    if let Some(note) = v["config_note"].as_str() {
        out.push(format!("note      {}", sanitize(note)));
    }
    if v["config_source"] == "host_agent" {
        out.push(
            "note      its config was read by the host agent, because PVE refuses it to the read-only token"
                .into(),
        );
    }
    let r = &v["recovery"];
    out.push(format!(
        "if its host is lost: {}",
        match r["action"].as_str() {
            Some("restart_elsewhere") => "restart elsewhere at once".to_string(),
            Some("wait_for_host") => "wait for the host to return".to_string(),
            Some("decide_from_backup") =>
                "check the backup's config before restoring (what ties it is not known)".to_string(),
            Some("blocked") => format!(
                "blocked by its pin ({}); `pin hard ... --recovery-override` accepts a restore elsewhere",
                sanitize(&str_of(r, "reason"))
            ),
            _ => "unknown".to_string(),
        }
    ));
    let rows: Vec<Vec<String>> = v["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| {
            let what = match r["group"].as_str() {
                Some(g) => format!("group {g}"),
                None => r["hosts"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" > "),
            };
            let mut why = str_of(r, "reason");
            if r["recovery_override"] == true {
                why.push_str(" (restore elsewhere allowed)");
            }
            vec![
                sanitize(&str_of(r, "source")),
                sanitize(&str_of(r, "kind")),
                sanitize(&what),
                sanitize(&why),
            ]
        })
        .collect();
    out.push(String::new());
    if rows.is_empty() {
        out.push("no rules".into());
    } else {
        out.push(table(&["SOURCE", "KIND", "WHAT", "WHY"], rows));
    }
    let rows: Vec<Vec<String>> = v["verdicts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|h| {
            let mut verdict = str_of(h, "verdict");
            if h["current"] == true {
                // The host it runs on: whether it may stay, not whether it may move.
                verdict = if verdict == "deny" {
                    "running here (not allowed)".into()
                } else {
                    "running here".into()
                };
            } else if verdict == "prefer" {
                verdict = format!("prefer #{}", h["rank"].as_u64().map_or(0, |r| r + 1));
            } else if h["not_preferred"] == true {
                verdict = "allow (not preferred)".into();
            }
            vec![
                sanitize(&str_of(h, "host")),
                sanitize(&verdict),
                sanitize(h["reason"].as_str().unwrap_or("")),
            ]
        })
        .collect();
    out.push(String::new());
    out.push(table(&["HOST", "MAY RUN THERE", "WHY NOT"], rows));
    Ok(out.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `pin show` prints for one of the console's fixtures, which are the
    /// server's own answers (`concord-server/ui-tests/fixtures/placement`).
    fn shown(fixture: &str) -> String {
        use clap::Parser;
        let cli = crate::Cli::parse_from([
            "concordctl",
            "--server",
            "http://x",
            "pin",
            "show",
            "h",
            "1",
        ]);
        let v: Value = serde_json::from_str(fixture).expect("fixture");
        render(&cli, &v).expect("render")
    }

    const RESTRICTED: &str =
        include_str!("../../concord-server/ui-tests/fixtures/placement/restricted.json");
    const UNKNOWN_KEYS: &str =
        include_str!("../../concord-server/ui-tests/fixtures/placement/unknown_keys.json");
    const AGENT_FLOATING: &str =
        include_str!("../../concord-server/ui-tests/fixtures/placement/agent_floating.json");

    #[test]
    fn a_refused_config_is_worded_once_and_the_host_it_runs_on_is_not_refused() {
        let out = shown(RESTRICTED);
        // The profile's reason is the one wording; there is no note beside it.
        assert_eq!(out.matches("environment variables").count(), 1, "{out}");
        assert!(!out.contains("note      "), "{out}");
        let rows: Vec<&str> = out
            .lines()
            .filter(|l| l.starts_with("h1 ") || l.starts_with("h2 "))
            .collect();
        assert!(
            rows.iter()
                .any(|l| l.starts_with("h1 ") && l.contains("running here") && !l.contains("deny")),
            "{out}"
        );
        assert!(
            rows.iter().any(|l| l.starts_with("h2 ")
                && l.contains("deny")
                && l.contains("only an operator's preflight")),
            "{out}"
        );
        assert!(shown(UNKNOWN_KEYS).contains("running here"));
    }

    #[test]
    fn a_config_read_by_the_host_agent_says_so() {
        let out = shown(AGENT_FLOATING);
        assert!(
            out.contains("floating") && out.contains("read by the host agent"),
            "{out}"
        );
        assert!(
            !out.contains("not known") && !out.contains("unknown"),
            "{out}"
        );
    }

    #[test]
    fn the_servers_note_is_printed_as_it_is_sent() {
        let mut v: Value = serde_json::from_str(RESTRICTED).expect("fixture");
        v["config_note"] = json!("what the server says");
        use clap::Parser;
        let cli = crate::Cli::parse_from([
            "concordctl",
            "--server",
            "http://x",
            "pin",
            "show",
            "h",
            "1",
        ]);
        let out = render(&cli, &v).expect("render");
        assert!(out.contains("note      what the server says"), "{out}");
    }

    fn rules() -> Vec<Value> {
        vec![
            json!({"kind": "prefer", "hosts": ["a"], "reason": ""}),
            json!({"kind": "anti", "group": "g1", "reason": ""}),
            json!({"kind": "anti", "group": "g2", "reason": ""}),
        ]
    }

    #[tokio::test]
    async fn a_conflict_is_retried_once_and_then_reported() {
        let conflict = || CtlError::Server {
            status: 409,
            message: "x".into(),
        };
        let calls = std::cell::Cell::new(0);
        let r = retried(|| {
            calls.set(calls.get() + 1);
            let first = calls.get() == 1;
            async move {
                if first {
                    Err(conflict())
                } else {
                    Ok(json!("done"))
                }
            }
        })
        .await;
        assert_eq!(r.unwrap(), json!("done"));
        assert_eq!(calls.get(), 2);

        calls.set(0);
        let r = retried(|| {
            calls.set(calls.get() + 1);
            async { Err(conflict()) }
        })
        .await;
        assert!(
            matches!(r, Err(CtlError::Server { status: 409, ref message }) if message.contains("twice"))
        );
        assert_eq!(calls.get(), 2);

        // Other errors are not retried.
        calls.set(0);
        let r = retried(|| {
            calls.set(calls.get() + 1);
            async {
                Err(CtlError::Server {
                    status: 403,
                    message: "no".into(),
                })
            }
        })
        .await;
        assert!(matches!(r, Err(CtlError::Server { status: 403, .. })));
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn a_new_rule_replaces_its_own_kind_and_for_anti_its_own_group() {
        let r = put_rule(
            rules(),
            json!({"kind": "prefer", "hosts": ["b"], "reason": "x"}),
        );
        assert_eq!(r.len(), 3);
        assert_eq!(r.iter().filter(|x| x["kind"] == "prefer").count(), 1);
        assert_eq!(r.last().unwrap()["hosts"], json!(["b"]));
        let r = put_rule(
            rules(),
            json!({"kind": "anti", "group": "g1", "reason": "y"}),
        );
        assert_eq!(r.len(), 3);
        let r = put_rule(
            rules(),
            json!({"kind": "anti", "group": "g3", "reason": ""}),
        );
        assert_eq!(r.len(), 4);
        let r = put_rule(
            rules(),
            json!({"kind": "hard", "hosts": ["a"], "reason": ""}),
        );
        assert_eq!(r.len(), 4);
    }

    #[test]
    fn clear_removes_all_one_kind_or_one_group() {
        assert!(without(rules(), None, None).is_empty());
        assert_eq!(without(rules(), Some("anti"), None).len(), 1);
        let r = without(rules(), Some("anti"), Some("g1"));
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|x| x["group"] != "g1"));
        assert_eq!(without(rules(), Some("hard"), None).len(), 3);
    }

    #[test]
    fn only_the_operators_rules_are_sent_back() {
        let v = json!({"rules": [
            {"kind": "hard", "hosts": ["a"], "source": "auto", "reason": "r", "evidence": "usb0"},
            {"kind": "hard", "hosts": ["a"], "source": "user", "reason": "nas", "recovery_override": true,
             "created_by": "u", "created_at": 1},
            {"kind": "anti", "group": "g", "hosts": [], "source": "user", "reason": ""},
        ]});
        let r = user_rules(&v);
        assert_eq!(r.len(), 2);
        assert_eq!(
            r[0],
            json!({"kind": "hard", "hosts": ["a"], "reason": "nas", "recovery_override": true})
        );
        assert_eq!(r[1]["group"], "g");
        assert!(r
            .iter()
            .all(|x| x.get("source").is_none() && x.get("created_by").is_none()));
    }
}
