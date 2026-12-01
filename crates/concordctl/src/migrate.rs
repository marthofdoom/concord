//! `migrate` commands: whether a guest could move to another host, through
//! the server's preflight (`/api/v1/guests/{host}/{vmid}/migrate/preflight`),
//! the same answer the web console shows. Read-only.

use clap::Subcommand;
use reqwest::Method;
use serde_json::Value;

use super::{encode_segment, pretty, request, sanitize, table, Cli, CtlError};

#[derive(Subcommand, Debug)]
pub enum MigrateCommand {
    /// Checks whether a guest could move to a host, and how: every check with
    /// its reason and, where something can be done, the fix. Changes nothing.
    /// Exits non-zero when the move cannot run.
    Check {
        /// The guest, as HOST/VMID.
        #[arg(long)]
        guest: String,
        /// The host to move it to.
        #[arg(long)]
        target: String,
    },
}

fn parse_guest(g: &str) -> Result<(&str, u32), CtlError> {
    g.rsplit_once('/')
        .and_then(|(h, v)| Some((h, v.parse::<u32>().ok().filter(|v| *v > 0)?)))
        .filter(|(h, _)| !h.is_empty())
        .ok_or_else(|| CtlError::Config(format!("--guest is HOST/VMID, not {:?}", sanitize(g))))
}

fn s(v: &Value, k: &str) -> String {
    sanitize(v.get(k).and_then(Value::as_str).unwrap_or("-"))
}

/// The text to print, and whether the move can run.
pub(super) async fn migrate(cli: &Cli, cmd: &MigrateCommand) -> Result<(String, bool), CtlError> {
    let MigrateCommand::Check { guest, target } = cmd;
    let (host, vmid) = parse_guest(guest)?;
    let path = format!(
        "/api/v1/guests/{}/{vmid}/migrate/preflight",
        encode_segment(host)
    );
    let v = request(cli, Method::GET, &path, &[("target", target)], None).await?;
    let text = if cli.json { pretty(&v)? } else { render(&v) };
    Ok((text, v["ok"] == true))
}

fn render(v: &Value) -> String {
    let checks = v["checks"].as_array().cloned().unwrap_or_default();
    let n = |st: &str| checks.iter().filter(|c| c["status"] == st).count();
    let (fails, warns) = (n("fail"), n("warn"));
    let verdict = if v["ok"] == true {
        if warns > 0 {
            format!(
                "can move ({warns} warning{})",
                if warns == 1 { "" } else { "s" }
            )
        } else {
            "can move".to_string()
        }
    } else {
        format!(
            "cannot move ({fails} failed check{})",
            if fails == 1 { "" } else { "s" }
        )
    };
    let mut out = vec![format!(
        "{}/{} ({}) -> {}: {verdict}",
        sanitize(v["guest"]["host"].as_str().unwrap_or("-")),
        v["guest"]["vmid"],
        sanitize(v["guest"]["kind"].as_str().unwrap_or("-")),
        s(v, "target")
    )];
    let p = &v["plan"];
    if let Some(m) = p["mode"].as_str() {
        out.push(format!("mode      {m}: {}", s(p, "mode_reason")));
    }
    if let Some(x) = p["storage_param"].as_str() {
        out.push(format!("storage   {}", sanitize(x)));
    }
    if let Some(x) = p["bridge_param"].as_str() {
        out.push(format!("bridges   {}", sanitize(x)));
    }
    if p["address"].is_object() {
        out.push(format!(
            "address   {}: {}",
            s(&p["address"], "address"),
            s(&p["address"], "reason")
        ));
    }
    out.push(String::new());
    let rows: Vec<Vec<String>> = checks
        .iter()
        .map(|c| vec![s(c, "status").to_uppercase(), s(c, "name"), s(c, "reason")])
        .collect();
    out.push(table(&["STATUS", "CHECK", "WHY"], rows));
    for c in &checks {
        if let Some(f) = c["fix"].as_str() {
            if c["status"] != "pass" {
                out.push(format!("fix {}: {}", s(c, "name"), sanitize(f)));
            }
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn guests_are_host_slash_vmid() {
        assert_eq!(parse_guest("h1/101").unwrap(), ("h1", 101));
        assert_eq!(parse_guest("a/b/7").unwrap(), ("a/b", 7));
        for bad in ["101", "h1/", "/101", "h1/0", "h1/x"] {
            assert!(parse_guest(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_text_leads_with_the_verdict_and_ends_with_fixes_and_strips_controls() {
        let v = json!({
            "ok": false,
            "guest": {"host": "h1", "vmid": 101, "kind": "qemu"},
            "target": "h2\u{1b}[31m",
            "checks": [
                {"name": "lock", "status": "pass", "reason": "no lock"},
                {"name": "storage:local", "status": "fail", "reason": "needs 11 GiB", "fix": "free space"},
                {"name": "cpu", "status": "warn", "reason": "differs", "fix": "offline"}
            ],
            "plan": {"mode": "offline", "mode_reason": "cpu differs", "storage_param": null}
        });
        let t = render(&v);
        assert!(
            t.starts_with("h1/101 (qemu) -> h2?[31m: cannot move (1 failed check)"),
            "{t}"
        );
        assert!(t.contains("FAIL") && t.contains("storage:local") && t.contains("needs 11 GiB"));
        assert!(t.contains("fix storage:local: free space") && t.contains("fix cpu: offline"));
        assert!(!t.contains("fix lock"));
        assert!(!t.contains('\u{1b}'));
    }
}
