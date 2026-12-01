//! `oci` commands through the Concord server's API (`--host`), the path the
//! web UI takes too. The server holds the records, bind classes, journals
//! and tokens; this sends the request and follows the job it starts.

use std::time::Duration;

use reqwest::Method;
use serde_json::{json, Value};

use super::{
    escape_json, request, sanitize, sanitize_lines, table, Cli, CtlError, EnrolCommand, OciCommand,
    UpdateArgs,
};

/// How often a followed job is asked for its progress.
const FOLLOW_EVERY: Duration = Duration::from_secs(2);

/// Whether the command goes to the server rather than to a host or a file.
pub(super) fn wants_server(cmd: &OciCommand) -> bool {
    match cmd {
        OciCommand::Update { target, .. }
        | OciCommand::Commit { target }
        | OciCommand::Rollback { target }
        | OciCommand::Recover { target }
        | OciCommand::DiscardParked { target, .. }
        | OciCommand::Adopt { target, .. } => target.host.is_some(),
        OciCommand::Status { record, .. } => record.is_none(),
        OciCommand::Import { .. } | OciCommand::Job { .. } => true,
        OciCommand::Resolve { .. } | OciCommand::Check { .. } => false,
    }
}

fn seg(s: &str) -> String {
    super::encode_segment(s)
}

fn guest_path(t: &UpdateArgs) -> Result<String, CtlError> {
    let Some(host) = &t.host else {
        return Err(CtlError::Config("--host is required".into()));
    };
    if t.node.is_some() {
        return Err(CtlError::Config(
            "--node is for --target and --harness; the server knows each guest's node".into(),
        ));
    }
    let a = &t.agent;
    if a.agent_url.is_some() || a.agent_fingerprint.is_some() || a.agent_token_file.is_some() {
        return Err(CtlError::Config(
            "the host agent is part of the server's configuration; drop the --agent-* options"
                .into(),
        ));
    }
    Ok(format!("/api/v1/oci/{}/{}", seg(host), t.vmid))
}

fn str_of(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("-").to_string()
}

pub(super) async fn oci(cli: &Cli, cmd: &OciCommand) -> Result<String, CtlError> {
    match cmd {
        OciCommand::Status { .. } => {
            let v = request(cli, Method::GET, "/api/v1/oci", &[], None).await?;
            if cli.json {
                return pretty(&v);
            }
            Ok(status_table(&v))
        }
        OciCommand::Import { record } => {
            let text = std::fs::read(record)
                .map_err(|e| CtlError::Config(sanitize(&format!("{}: {e}", record.display()))))?;
            let file: Value = serde_json::from_slice(&text).map_err(|e| {
                CtlError::Config(format!(
                    "{}: not JSON (line {}, column {})",
                    sanitize(&record.display().to_string()),
                    e.line(),
                    e.column()
                ))
            })?;
            let v = request(cli, Method::POST, "/api/v1/oci/import", &[], Some(&file)).await?;
            if cli.json {
                return pretty(&v);
            }
            let rows = v["imported"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| {
                    vec![
                        sanitize(&str_of(r, "host")),
                        format!("{}/{}", sanitize(&str_of(r, "node")), r["vmid"]),
                        sanitize(&str_of(r, "result")),
                        sanitize(&str_of(r, "detail")),
                    ]
                })
                .collect::<Vec<_>>();
            if rows.is_empty() {
                return Ok("the file holds no records".into());
            }
            Ok(table(&["HOST", "GUEST", "RESULT", "DETAIL"], rows))
        }
        OciCommand::Job { id } => {
            let v = request(
                cli,
                Method::GET,
                &format!("/api/v1/jobs/{}", seg(id)),
                &[],
                None,
            )
            .await?;
            if cli.json {
                return pretty(&v);
            }
            Ok(job_text(&v))
        }
        OciCommand::Adopt {
            target,
            reference,
            digest,
            yes,
        } => {
            let base = guest_path(target)?;
            // Without a digest the record is whatever the tag means now; the
            // same --yes as a local adopt says that is meant.
            if digest.is_none() && !reference.contains('@') && !yes {
                return Err(CtlError::Config(
                    "without --digest this records what the reference resolves to now, which is wrong if the tag has moved since the guest was created; check with `concordctl oci resolve`, then pass --yes (or give --digest)".into(),
                ));
            }
            let v = request(
                cli,
                Method::POST,
                &format!("{base}/adopt"),
                &[],
                Some(&json!({ "reference": reference, "digest": digest })),
            )
            .await?;
            if cli.json {
                return pretty(&v);
            }
            let mut l = vec![
                format!(
                    "{}/{}: recorded",
                    target.host.as_deref().unwrap_or("-"),
                    target.vmid
                ),
                format!("  reference        {}", str_of(&v, "reference")),
                format!("  platform digest  {}", str_of(&v, "platform_digest")),
            ];
            if let Some(r) = v["replaces"].as_str() {
                l.push(format!("  replaces         {r}"));
            }
            for w in v["warnings"].as_array().into_iter().flatten() {
                l.push(format!("warning: {}", w.as_str().unwrap_or_default()));
            }
            Ok(sanitize_lines(&l))
        }
        OciCommand::Update {
            target,
            dry_run,
            to,
            backup_storage,
            reuse_backup_hours,
            backup_max_age_hours,
            bulk_bind,
            config_bind,
            accept_image_defaults,
            force_rollback,
        } => {
            let base = guest_path(target)?;
            if backup_storage.is_some() || *force_rollback {
                return Err(CtlError::Config(
                    "--backup-storage and --force-rollback are for --target and --harness; the server's configuration names the backup storage".into(),
                ));
            }
            if !bulk_bind.is_empty() || !config_bind.is_empty() {
                classify(cli, &base, bulk_bind, config_bind, *dry_run).await?;
            }
            let body = json!({
                "to": to,
                "reuse_backup_hours": reuse_backup_hours.or(*backup_max_age_hours),
                "accept_image_defaults": accept_image_defaults,
            });
            if *dry_run {
                let v =
                    request(cli, Method::POST, &format!("{base}/plan"), &[], Some(&body)).await?;
                if cli.json {
                    return pretty(&v);
                }
                let lines = |k: &str| -> Vec<String> {
                    v[k].as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                };
                if v["ok"] == true {
                    return Ok(sanitize_lines(&lines("steps")));
                }
                return Err(CtlError::Refused(
                    "oci update".into(),
                    sanitize_lines(&lines("refusals")),
                ));
            }
            start(cli, &format!("{base}/update"), &body, target.detach).await
        }
        OciCommand::Commit { target } => step(cli, target, "commit").await,
        OciCommand::Rollback { target } => step(cli, target, "rollback").await,
        OciCommand::Recover { target } => step(cli, target, "recover").await,
        OciCommand::DiscardParked { target, yes } => {
            if *yes {
                return step(cli, target, "discard-parked").await;
            }
            let base = guest_path(target)?;
            let g = request(cli, Method::GET, &base, &[], None).await?;
            let parked: Vec<String> = g["parked"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(|p| format!("parked: {p}"))
                .collect();
            if parked.is_empty() {
                return Ok("nothing is parked".into());
            }
            Ok(sanitize_lines(
                &[parked, vec!["run again with --yes to free them (each is checked against what was recorded when it was parked)".into()]].concat(),
            ))
        }
        OciCommand::Resolve { .. } | OciCommand::Check { .. } => Err(CtlError::Config(
            "this command does not go to the server".into(),
        )),
    }
}

fn pretty(v: &Value) -> Result<String, CtlError> {
    Ok(escape_json(
        &serde_json::to_string_pretty(v).map_err(|e| CtlError::Decode(e.to_string()))?,
    ))
}

async fn step(cli: &Cli, target: &UpdateArgs, what: &str) -> Result<String, CtlError> {
    let base = guest_path(target)?;
    start(cli, &format!("{base}/{what}"), &json!({}), target.detach).await
}

/// Names the binds the server should remember, by host path as the local
/// options do; the server keys them by mount point, read here from the guest.
async fn classify(
    cli: &Cli,
    base: &str,
    bulk: &[String],
    config: &[String],
    dry_run: bool,
) -> Result<(), CtlError> {
    let g = request(cli, Method::GET, base, &[], None).await?;
    let binds = g["binds"].as_array().cloned().unwrap_or_default();
    let mut set = serde_json::Map::new();
    let wanted = bulk
        .iter()
        .map(|b| (b, "bulk"))
        .chain(config.iter().map(|b| (b, "config")));
    for (path, class) in wanted {
        let want = concord_core::agent::bind_source(path);
        let Some(b) = binds.iter().find(|b| {
            b["path"]
                .as_str()
                .is_some_and(|p| concord_core::agent::bind_source(p) == want)
        }) else {
            return Err(CtlError::Config(sanitize(&format!(
                "{path} is not a bind mount of the guest"
            ))));
        };
        let mp = b["mp"].as_str().unwrap_or_default().to_string();
        if set.insert(mp, json!(class)).is_some_and(|c| c != class) {
            return Err(CtlError::Config(sanitize(&format!(
                "{path} is given two classes"
            ))));
        }
    }
    if dry_run {
        // A dry run changes nothing, the remembered classes included.
        let differs = set.iter().any(|(mp, c)| {
            binds
                .iter()
                .find(|b| b["mp"] == mp.as_str())
                .is_none_or(|b| b["class"] != *c)
        });
        if differs {
            eprintln!("concordctl: the dry run uses the classes the server has; drop --dry-run to set these first");
        }
        return Ok(());
    }
    request(
        cli,
        Method::POST,
        &format!("{base}/binds"),
        &[],
        Some(&Value::Object(set)),
    )
    .await?;
    Ok(())
}

/// Starts a job and, unless detached, follows it to its end, printing its
/// progress to stderr as the local commands do.
async fn start(cli: &Cli, path: &str, body: &Value, detach: bool) -> Result<String, CtlError> {
    let v = request(cli, Method::POST, path, &[], Some(body)).await?;
    let Some(id) = v["job"].as_str().map(str::to_string) else {
        return Err(CtlError::Decode("the server started no job".into()));
    };
    if detach {
        return Ok(format!("job {}", sanitize(&id)));
    }
    eprintln!("concordctl: job {}", sanitize(&id));
    let mut shown = 0;
    loop {
        let j = request(
            cli,
            Method::GET,
            &format!("/api/v1/jobs/{}", seg(&id)),
            &[],
            None,
        )
        .await?;
        let progress = j["progress"].as_array().cloned().unwrap_or_default();
        for p in progress.iter().skip(shown) {
            eprintln!("{}", sanitize(p["msg"].as_str().unwrap_or_default()));
        }
        shown = progress.len();
        match j["state"].as_str() {
            Some("running") => tokio::time::sleep(FOLLOW_EVERY).await,
            Some("done") => return Ok(lines(j["result"].as_str().unwrap_or("done"))),
            _ => {
                return Err(CtlError::Refused(
                    format!("job {}", sanitize(&id)),
                    lines(j["error"].as_str().unwrap_or("failed")),
                ))
            }
        }
    }
}

/// A job's text, whose line breaks are the server's own.
fn lines(text: &str) -> String {
    sanitize_lines(&text.lines().collect::<Vec<_>>())
}

fn job_text(j: &Value) -> String {
    let mut l = vec![format!(
        "job {} ({} on {}/{}): {}",
        str_of(j, "id"),
        str_of(j, "kind"),
        str_of(j, "host"),
        j["vmid"],
        str_of(j, "state")
    )];
    for p in j["progress"].as_array().into_iter().flatten() {
        l.push(format!("  {}", p["msg"].as_str().unwrap_or_default()));
    }
    if let Some(r) = j["result"].as_str() {
        l.extend(r.lines().map(str::to_string));
    }
    if let Some(e) = j["error"].as_str() {
        l.push(format!("error: {e}"));
    }
    sanitize_lines(&l)
}

fn status_table(v: &Value) -> String {
    let mut out = String::new();
    for h in v["hosts"].as_array().into_iter().flatten() {
        if h["updates_enabled"] != true {
            out.push_str(&sanitize(&format!(
                "{}: updates off ({})\n",
                str_of(h, "host"),
                str_of(h, "reason")
            )));
        }
    }
    let rows: Vec<Vec<String>> = v["guests"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|g| {
            let update = if g["update_available"] == true {
                format!(
                    "yes {}",
                    g["latest"]["platform_digest"].as_str().unwrap_or_default()
                )
            } else if let Some(e) = g["latest"]["error"].as_str() {
                format!("unknown: {e}")
            } else if g["latest"].is_null() {
                "-".into()
            } else {
                "no".into()
            };
            let unclassified = g["binds"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|b| b["class"] == "unclassified")
                .count();
            let mut state = str_of(g, "state");
            if unclassified > 0 {
                state.push_str(&format!(", {unclassified} bind(s) unclassified"));
            }
            vec![
                sanitize(&format!("{}/{}", str_of(g, "host"), g["vmid"])),
                sanitize(&str_of(g, "name")),
                sanitize(&str_of(g, "reference")),
                sanitize(&state),
                sanitize(&update),
            ]
        })
        .collect();
    if rows.is_empty() {
        out.push_str("no OCI containers");
        return out;
    }
    out.push_str(&table(
        &["GUEST", "NAME", "REFERENCE", "STATE", "UPDATE"],
        rows,
    ));
    out
}

fn when(v: &Value) -> String {
    v.as_u64().map_or("-".into(), |t| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if t > now {
            format!("in {}m", (t - now).div_ceil(60))
        } else {
            format!("{}m ago", (now - t) / 60)
        }
    })
}

/// `enrol` commands: the server's record of hosts enrolled from the host.
pub(super) async fn enrol(cli: &Cli, cmd: &EnrolCommand) -> Result<String, CtlError> {
    match cmd {
        EnrolCommand::Status => {
            let v = request(cli, Method::GET, "/api/v1/enrol", &[], None).await?;
            if cli.json {
                return pretty(&v);
            }
            Ok(enrol_text(&v))
        }
        EnrolCommand::Code { host } => {
            let body = json!({ "host": host });
            let v = request(cli, Method::POST, "/api/v1/enrol/codes", &[], Some(&body)).await?;
            if cli.json {
                return pretty(&v);
            }
            Ok(sanitize_lines(&[
                format!("code      {}", str_of(&v, "code")),
                format!("host      {}", str_of(&v, "host")),
                format!("expires   {} (once used, it is spent)", when(&v["expires_at"])),
                format!("server    fingerprint {}", str_of(&v, "server_fingerprint")),
                String::new(),
                "On that host, as root, in the release directory, run the command below and give the code when asked:".into(),
                format!("  {}", str_of(&v, "command")),
                "(The address is the one you reached the server at; use the one the host reaches it at.)".into(),
            ]))
        }
        EnrolCommand::Remove { host, force } => {
            let q: &[(&str, &str)] = if *force { &[("force", "1")] } else { &[] };
            let v = request(
                cli,
                Method::DELETE,
                &format!("/api/v1/enrol/hosts/{}", seg(host)),
                q,
                None,
            )
            .await?;
            if cli.json {
                return pretty(&v);
            }
            Ok(format!(
                "removed the enrolment of {}; its updates are off. Its token and agent stay on the host: run deploy.sh --unenroll --updates there",
                sanitize(host)
            ))
        }
    }
}

fn enrol_text(v: &Value) -> String {
    let rows = v["hosts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|h| {
            let e = &h["enrolment"];
            let updates = if h["updates_enabled"].as_bool() == Some(true) {
                "on".to_string()
            } else {
                format!("off: {}", str_of(h, "reason"))
            };
            vec![
                sanitize(&str_of(h, "host")),
                sanitize(&str_of(h, "source")),
                sanitize(&updates),
                if e.is_object() {
                    sanitize(&format!(
                        "node {}, pool {}, agent {}, enrolled {} by {}",
                        str_of(e, "node"),
                        str_of(e, "pool"),
                        str_of(e, "agent_url"),
                        when(&e["enrolled_at"]),
                        str_of(e, "enrolled_by")
                    ))
                } else {
                    "-".into()
                },
            ]
        })
        .collect::<Vec<_>>();
    let mut out = table(&["HOST", "FROM", "UPDATES", "ENROLMENT"], rows);
    for u in v["unknown_hosts"].as_array().into_iter().flatten() {
        out.push('\n');
        out.push_str(&sanitize(&format!(
            "enrolled but not in the configuration: {} (concordctl enrol remove --host {})",
            str_of(u, "host"),
            str_of(u, "host")
        )));
    }
    for c in v["codes"].as_array().into_iter().flatten() {
        out.push('\n');
        out.push_str(&sanitize(&format!(
            "unused code for {}, made by {}, expires {}",
            str_of(c, "host"),
            str_of(c, "created_by"),
            when(&c["expires_at"])
        )));
    }
    out
}
