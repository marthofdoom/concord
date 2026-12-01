//! `concordctl lease list`: which guests are held, by what, and until when.
//! Read-only: it asks the server. Breaking a stale lease is the console's.

use clap::Subcommand;
use reqwest::Method;
use serde::Deserialize;

use super::{escape_json, request, sanitize, table, Cli, CtlError};

#[derive(Subcommand, Debug)]
pub enum LeaseCommand {
    /// Every guest lease: who holds it, for what, and until when.
    List,
}

#[derive(Deserialize)]
struct Body {
    #[serde(default)]
    leases: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    host: String,
    vmid: u32,
    purpose: String,
    instance: String,
    job: String,
    expires: u64,
    term: u64,
    expired: bool,
    mine: bool,
}

pub(super) async fn run(cli: &Cli, cmd: &LeaseCommand) -> Result<String, CtlError> {
    let LeaseCommand::List = cmd;
    let body = request(cli, Method::GET, "/api/v1/leases", &[], None).await?;
    if cli.json {
        return Ok(escape_json(
            &serde_json::to_string_pretty(&body).map_err(|e| CtlError::Decode(e.to_string()))?,
        ));
    }
    let b: Body = serde_json::from_value(body).map_err(|e| CtlError::Decode(e.to_string()))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Ok(text(&b, now))
}

fn text(b: &Body, now: u64) -> String {
    if b.leases.is_empty() {
        return "no guest is held".into();
    }
    table(
        &["HOST", "VMID", "PURPOSE", "HOLDER", "UNTIL", "TERM"],
        b.leases
            .iter()
            .map(|l| {
                let who = if l.mine { "this Concord" } else { &l.instance };
                vec![
                    sanitize(&l.host),
                    l.vmid.to_string(),
                    sanitize(&l.purpose),
                    format!("{}/{}", sanitize(who), sanitize(&l.job)),
                    until(l.expires, l.expired, now),
                    l.term.to_string(),
                ]
            })
            .collect(),
    )
}

fn until(expires: u64, expired: bool, now: u64) -> String {
    if expired || expires <= now {
        return "expired (reclaimable)".into();
    }
    let s = expires - now;
    if s >= 60 {
        format!("in {}m {}s", s / 60, s % 60)
    } else {
        format!("in {s}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_names_holder_purpose_and_time_left() {
        let b = Body {
            leases: vec![
                Row {
                    host: "h1".into(),
                    vmid: 120,
                    purpose: "oci-update".into(),
                    instance: "aaaa".into(),
                    job: "j1".into(),
                    expires: 1500,
                    term: 1,
                    expired: false,
                    mine: true,
                },
                Row {
                    host: "h2".into(),
                    vmid: 5,
                    purpose: "migration".into(),
                    instance: "bbbb".into(),
                    job: "m1".into(),
                    expires: 900,
                    term: 1,
                    expired: true,
                    mine: false,
                },
            ],
        };
        let t = text(&b, 1000);
        assert!(t.contains("oci-update"), "{t}");
        assert!(t.contains("this Concord/j1"), "{t}");
        assert!(t.contains("in 8m 20s"), "{t}");
        assert!(t.contains("bbbb/m1"), "{t}");
        assert!(t.contains("expired (reclaimable)"), "{t}");
        assert_eq!(text(&Body { leases: vec![] }, 0), "no guest is held");
    }
}
