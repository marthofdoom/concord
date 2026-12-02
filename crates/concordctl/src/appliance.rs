//! `appliance` commands: the node card of an appliance host (the SG-1100 board and its kin), its
//! pools and its alerts, through the server (`/api/v1/hosts/{host}/appliance`), the same answer
//! the web console draws, in the same words. `ack` is the one write (admin). `probe` asks a board
//! directly with its inventory token, read-only, before the server knows it.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use clap::Subcommand;
use concord_core::appliance::node_card::{AlertView, NodeCard, PoolSummary, SlotLine};
use concord_core::appliance::ApplianceView;
use concord_pve::{Fingerprint, HttpPveClient, Method as PveMethod, PveApi, Secret};
use reqwest::Method;
use serde::Deserialize;
use serde_json::json;
use url::Url;

use super::{encode_segment, pretty, request, sanitize, table, Cli, CtlError};

#[derive(Subcommand, Debug)]
pub enum ApplianceCommand {
    /// The node card of an appliance host: alerts first, then the board, the image slots,
    /// health, memory and the pools.
    Status {
        #[arg(long)]
        host: String,
    },
    /// An appliance's pools: state, how full, the slowest disk link and each disk's state.
    Pools {
        #[arg(long)]
        host: String,
    },
    /// Acknowledges an alert (admin). `ALERT` is its id as `status` prints it, for example
    /// `trial_failed:A`. The board clears every acknowledgeable alert together.
    Ack {
        #[arg(long)]
        host: String,
        alert: String,
    },
    /// Reads a board directly, with its inventory token, and prints the same card as `status`.
    /// Read-only: it sends one GET, so it can be run before the board is in the server's
    /// configuration.
    Probe {
        /// `https://<board address>:8017`.
        #[arg(long)]
        appliance_url: String,
        /// The SHA-256 fingerprint `concord-agent init` printed on the board.
        #[arg(long)]
        appliance_fingerprint: String,
        /// A file holding the board's inventory token (mode 0600).
        #[arg(long)]
        appliance_token_file: PathBuf,
        /// Bounds the call.
        #[arg(long, default_value_t = 10)]
        appliance_timeout_secs: u64,
    },
}

/// One appliance of the API's answer.
#[derive(Deserialize)]
struct Entry {
    host: String,
    status: String,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    stale: bool,
    #[serde(default)]
    appliance_error: Option<String>,
    #[serde(default)]
    card: Option<NodeCard>,
}

#[derive(Deserialize)]
struct One {
    appliance: Entry,
}

pub(super) async fn run(cli: &Cli, cmd: &ApplianceCommand) -> Result<String, CtlError> {
    match cmd {
        ApplianceCommand::Status { host } | ApplianceCommand::Pools { host } => {
            let v = request(cli, Method::GET, &card_path(host), &[], None).await?;
            if cli.json {
                return pretty(&v);
            }
            let one: One =
                serde_json::from_value(v).map_err(|e| CtlError::Decode(e.to_string()))?;
            let e = one.appliance;
            let Some(card) = &e.card else {
                return Ok(format!(
                    "{}\n{}",
                    head(&e),
                    "No card has been read from this board yet."
                ));
            };
            Ok(if matches!(cmd, ApplianceCommand::Pools { .. }) {
                format!("{}\n{}", head(&e), pools_text(&card.pools))
            } else {
                status_text(&e, card, now())
            })
        }
        ApplianceCommand::Ack { host, alert } => {
            let body = json!({ "alert": alert });
            let v = request(
                cli,
                Method::POST,
                &format!("{}/ack", card_path(host)),
                &[],
                Some(&body),
            )
            .await?;
            if cli.json {
                return pretty(&v);
            }
            if v["acknowledged"] == true {
                Ok(ACKED.into())
            } else {
                Err(CtlError::Decode(
                    "the server did not say it was acknowledged".into(),
                ))
            }
        }
        ApplianceCommand::Probe { .. } => {
            let view = probe(cmd).await?;
            let card = NodeCard::from_view(&view);
            if cli.json {
                return pretty(&card);
            }
            let e = Entry {
                host: sanitize(&view.node),
                status: "ok".into(),
                arch: Some(view.board.arch.clone()),
                stale: false,
                appliance_error: None,
                card: None,
            };
            Ok(status_text(&e, &card, now()))
        }
    }
}

fn card_path(host: &str) -> String {
    format!("/api/v1/hosts/{}/appliance", encode_segment(host))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// One GET of the board's card, with its inventory token.
async fn probe(cmd: &ApplianceCommand) -> Result<ApplianceView, CtlError> {
    let ApplianceCommand::Probe {
        appliance_url,
        appliance_fingerprint,
        appliance_token_file,
        appliance_timeout_secs,
    } = cmd
    else {
        return Err(CtlError::Config("not a probe".into()));
    };
    let cfg = |e: &dyn std::fmt::Display| CtlError::Config(sanitize(&e.to_string()));
    let pin: Fingerprint = appliance_fingerprint.parse().map_err(|e| cfg(&e))?;
    let url = Url::parse(appliance_url).map_err(|e| cfg(&e))?;
    let text = concord_config::read_private(appliance_token_file).map_err(|e| cfg(&e))?;
    let client = HttpPveClient::appliance(
        url,
        Secret::new(text.trim()),
        None,
        pin,
        Duration::from_secs(*appliance_timeout_secs),
    )
    .map_err(|e| cfg(&e))?;
    let v = client
        .request(PveMethod::Get, "/appliance", &[])
        .await
        .map_err(|e| cfg(&e))?;
    serde_json::from_value(v).map_err(|e| CtlError::Decode(format!("card: {e}")))
}

// ---- the words of the card; the console says the same (assets/appliance.js) ----

const NO_ALERTS: &str = "No alerts.";
const TEMPS: &str = "not available through the API (the board's own status page shows them)";
const ACKED: &str = "Acknowledged. The board clears every acknowledgeable alert together; the card shows it at the next poll.";

/// As the console's `fmtBytes`: 1024-based, two decimals under 10 and one above, halves up.
fn bytes(n: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut x = n as f64;
    let mut i = 0;
    while x >= 1024.0 && i < units.len() - 1 {
        x /= 1024.0;
        i += 1;
    }
    if i == 0 {
        return format!("{n} B");
    }
    let d = if x < 10.0 { 2 } else { 1 };
    let scale = 10f64.powi(d);
    format!(
        "{:.*} {}",
        d as usize,
        (x * scale).round() / scale,
        units[i]
    )
}

/// As the console's `fmtDuration`.
fn duration(secs: u64) -> String {
    let (d, h, m, s) = (
        secs / 86400,
        secs % 86400 / 3600,
        secs % 3600 / 60,
        secs % 60,
    );
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

fn mbps(n: Option<u32>) -> String {
    n.map_or("not known".into(), |n| format!("{n} Mbit/s"))
}

fn slot_text(s: &SlotLine, now: u64) -> String {
    let flags: Vec<&str> = [
        s.booted.then_some("booted"),
        s.active.then_some("confirmed"),
        s.trial.then_some("set to try next boot"),
    ]
    .into_iter()
    .flatten()
    .collect();
    let when = s.installed_at.map_or(String::new(), |t| {
        format!(", installed {} ago", duration(now.saturating_sub(t)))
    });
    let flags = if flags.is_empty() {
        String::new()
    } else {
        format!(" ({})", flags.join(", "))
    };
    format!(
        "{}: {}{when}{flags}",
        s.slot,
        s.version.as_deref().unwrap_or("version not known")
    )
}

fn trial_text(c: &NodeCard) -> String {
    let i = &c.image;
    let mut parts = Vec::new();
    if i.booted_trial {
        parts.push("this boot is an unconfirmed trial".to_string());
    }
    if let Some(t) = i.trial {
        let tries = i
            .trial_tries_left
            .map_or(String::new(), |n| format!(" ({n} tries left)"));
        parts.push(format!(
            "slot {t} is set to be tried on the next boot{tries}"
        ));
    }
    if let Some(s) = i.state.as_deref().filter(|s| *s != "valid") {
        parts.push(format!("boot state {s}"));
    }
    if parts.is_empty() {
        "no trial pending".into()
    } else {
        parts.join("; ")
    }
}

fn health_text(c: &NodeCard) -> String {
    let h = &c.health;
    if h.healthy && h.failing.is_empty() {
        return "healthy".into();
    }
    if h.failing.is_empty() {
        return "not healthy".into();
    }
    let bad: Vec<String> = h
        .failing
        .iter()
        .map(|f| {
            if f.detail.is_empty() {
                f.name.clone()
            } else {
                format!("{} ({})", f.name, f.detail)
            }
        })
        .collect();
    format!(
        "{}{}",
        if h.healthy {
            "healthy, but failing: "
        } else {
            "not healthy: "
        },
        bad.join(", ")
    )
}

fn board_text(c: &NodeCard) -> String {
    let b = &c.board;
    let cpus = format!("{} CPU{}", b.cpus, if b.cpus == 1 { "" } else { "s" });
    let mut parts = vec![b.model.clone()];
    parts.extend(b.soc.clone().filter(|s| !s.is_empty()));
    parts.extend([b.arch.clone(), cpus, format!("{} RAM", bytes(b.ram_bytes))]);
    parts.join(", ")
}

fn memory_text(c: &NodeCard) -> String {
    let m = &c.memory;
    format!(
        "{} OS, {} agent, {} guests (at their maximum), {} unallocated, of {}",
        bytes(m.os_used),
        bytes(m.agent_rss),
        bytes(m.guests_maxmem_sum),
        bytes(m.unallocated),
        bytes(m.mem_total)
    )
}

fn head(e: &Entry) -> String {
    format!(
        "{}: {}, appliance, {}",
        sanitize(&e.host),
        sanitize(&e.status),
        sanitize(e.arch.as_deref().unwrap_or("architecture not known"))
    )
}

fn alert_line(host: &str, a: &AlertView) -> String {
    let level = serde_json::to_value(a.level)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let ack = if a.ackable {
        format!(
            "  (acknowledge: concordctl appliance ack --host {} {})",
            sanitize(host),
            sanitize(&a.id)
        )
    } else {
        String::new()
    };
    format!(
        "  {level:<8} {}  {}{ack}",
        sanitize(&a.id),
        sanitize(&a.message)
    )
}

fn pools_text(pools: &[PoolSummary]) -> String {
    if pools.is_empty() {
        return "No pool is imported.".into();
    }
    table(
        &["POOL", "GUID", "STATE", "USED", "LINK", "DISKS"],
        pools
            .iter()
            .map(|p| {
                vec![
                    sanitize(&p.name),
                    sanitize(&p.guid),
                    sanitize(&p.state),
                    format!("{} of {}", bytes(p.alloc), bytes(p.size)),
                    mbps(p.link_mbps),
                    sanitize(
                        &p.devices
                            .iter()
                            .map(|d| format!("{} {}", d.name, d.state))
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                ]
            })
            .collect(),
    )
}

/// The card, alerts first (the order the API gives them: most severe first).
fn status_text(e: &Entry, c: &NodeCard, now: u64) -> String {
    let mut s = head(e);
    if let Some(why) = &e.appliance_error {
        let _ = write!(
            s,
            "\nNot current. The board's card could not be read in the last poll: {}. What follows is the last card read.",
            sanitize(why)
        );
    } else if e.stale {
        s.push_str("\nNot current. The host did not answer the last poll. What follows is the last card read.");
    }
    s.push_str("\nAlerts:");
    if c.alerts.is_empty() {
        let _ = write!(s, "\n  {NO_ALERTS}");
    }
    for a in &c.alerts {
        let _ = write!(s, "\n{}", alert_line(&e.host, a));
    }
    let _ = write!(s, "\nBoard: {}", sanitize(&board_text(c)));
    s.push_str("\nImage:");
    for slot in &c.image.slots {
        let _ = write!(s, "\n  {}", sanitize(&slot_text(slot, now)));
    }
    let _ = write!(s, "\n  {}", sanitize(&trial_text(c)));
    let _ = write!(s, "\nHealth: {}", sanitize(&health_text(c)));
    let _ = write!(s, "\nMemory: {}", memory_text(c));
    let _ = write!(
        s,
        "\nARC: {} in use, limit {}",
        bytes(c.memory.arc_size),
        bytes(c.memory.arc_max)
    );
    let _ = write!(s, "\nzram: {}", bytes(c.memory.zram_bytes));
    let _ = write!(s, "\nTemperatures: {TEMPS}");
    if let Some(f) = &c.fenced {
        let _ = write!(s, "\nFenced: {}", sanitize(&f.reason));
    }
    let _ = write!(s, "\nPools:\n{}", pools_text(&c.pools));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card() -> NodeCard {
        serde_json::from_value(json!({
            "node": "board1", "version": "0.3.2",
            "board": {"model": "Netgate 1100", "soc": "Marvell Armada 3720", "arch": "arm64", "cpus": 2, "ram_bytes": 1u64 << 30},
            "image": {"booted_slot": "B", "booted_trial": false, "state": "valid", "active": "B", "trial": null,
                      "trial_tries_left": 0, "last_trial_failed": "A", "auto_switched": false,
                      "slots": [
                        {"slot": "A", "version": "1.0.1", "installed_at": 100, "booted": false, "active": false, "trial": false},
                        {"slot": "B", "version": null, "installed_at": null, "booted": true, "active": true, "trial": false}]},
            "health": {"healthy": false, "failing": [{"name": "state_rw", "detail": "read-only"}]},
            "memory": {"mem_total": 1u64 << 30, "os_used": 100u64 << 20, "agent_rss": 5u64 << 20, "arc_max": 256u64 << 20,
                       "arc_size": 0, "zram_bytes": 0, "guests_maxmem_sum": 384u64 << 20, "unallocated": 400u64 << 20},
            "pools": [{"guid": "1111", "name": "tank", "state": "DEGRADED", "size": 6u64 << 30, "alloc": 2u64 << 30,
                       "free": 4u64 << 30, "link_mbps": 480, "scan": null,
                       "devices": [{"name": "usb-DISK_A", "state": "ONLINE"}, {"name": "usb-DISK_B", "state": "UNAVAIL"}]}],
            "alerts": [
                {"id": "trial_failed:A", "kind": "trial_failed", "level": "alert", "message": "update to slot A rolled back", "ackable": true},
                {"id": "pool_slow_link:1111", "kind": "pool_slow_link", "level": "warning", "message": "pool tank has a disk linked at 480 Mbit/s", "ackable": false}],
            "fenced": null
        }))
        .unwrap()
    }

    fn entry() -> Entry {
        Entry {
            host: "sg1100".into(),
            status: "ok".into(),
            arch: Some("arm64".into()),
            stale: false,
            appliance_error: None,
            card: None,
        }
    }

    // These strings are pinned the same in assets/appliance.js's tests (ui-tests/appliance.test.mjs).
    #[test]
    fn the_words_are_the_consoles() {
        assert_eq!(mbps(Some(480)), "480 Mbit/s");
        assert_eq!(mbps(None), "not known");
        let c = card();
        assert_eq!(
            board_text(&c),
            "Netgate 1100, Marvell Armada 3720, arm64, 2 CPUs, 1.00 GiB RAM"
        );
        assert_eq!(
            slot_text(&c.image.slots[0], 7300),
            "A: 1.0.1, installed 2h 0m ago"
        );
        assert_eq!(
            slot_text(&c.image.slots[1], 0),
            "B: version not known (booted, confirmed)"
        );
        assert_eq!(trial_text(&c), "no trial pending");
        assert_eq!(health_text(&c), "not healthy: state_rw (read-only)");
        assert_eq!(
            memory_text(&c),
            "100.0 MiB OS, 5.00 MiB agent, 384.0 MiB guests (at their maximum), 400.0 MiB unallocated, of 1.00 GiB"
        );
        assert_eq!(bytes(2 << 30), "2.00 GiB");
        assert_eq!(bytes(0), "0 B");
        // A tie rounds up, as the console's toFixed does.
        assert_eq!(bytes(1152 << 20), "1.13 GiB");
        let mut c = card();
        c.image.booted_trial = true;
        c.image.trial = Some(concord_core::appliance::SlotId::B);
        c.image.trial_tries_left = Some(2);
        c.image.state = Some("invalid".into());
        assert_eq!(
            trial_text(&c),
            "this boot is an unconfirmed trial; slot B is set to be tried on the next boot (2 tries left); boot state invalid"
        );
        c.health.failing.clear();
        assert_eq!(health_text(&c), "not healthy");
        c.health.healthy = true;
        assert_eq!(health_text(&c), "healthy");
    }

    #[test]
    fn status_puts_alerts_first_with_their_ids_and_the_ack_to_run() {
        let t = status_text(&entry(), &card(), 7300);
        let at = |s: &str| t.find(s).unwrap_or_else(|| panic!("{s} in {t}"));
        assert!(
            at("Alerts:") < at("Board:")
                && at("Board:") < at("Image:")
                && at("Image:") < at("Pools:"),
            "{t}"
        );
        assert!(t.starts_with("sg1100: ok, appliance, arm64"), "{t}");
        assert!(t.contains("alert    trial_failed:A  update to slot A rolled back  (acknowledge: concordctl appliance ack --host sg1100 trial_failed:A)"), "{t}");
        // A warning nobody can acknowledge has no ack to run.
        assert!(
            t.contains("warning  pool_slow_link:1111  pool tank has a disk linked at 480 Mbit/s\n"),
            "{t}"
        );
        assert!(
            t.contains("Temperatures: not available through the API"),
            "{t}"
        );
        assert!(t.contains("tank  1111  DEGRADED  2.00 GiB of 6.00 GiB  480 Mbit/s  usb-DISK_A ONLINE, usb-DISK_B UNAVAIL"), "{t}");
        let mut quiet = card();
        quiet.alerts.clear();
        assert!(status_text(&entry(), &quiet, 0).contains("Alerts:\n  No alerts.\n"));
    }

    #[test]
    fn an_old_card_says_so_before_anything_else_is_believed() {
        let mut e = entry();
        e.appliance_error = Some("request to PVE host timed out".into());
        let t = status_text(&e, &card(), 0);
        assert!(t.contains("Not current. The board's card could not be read in the last poll: request to PVE host timed out. What follows is the last card read."), "{t}");
        let mut e = entry();
        e.stale = true;
        assert!(status_text(&e, &card(), 0).contains("Not current. The host did not answer"));
    }

    #[test]
    fn what_a_board_says_is_printed_without_its_control_characters() {
        let mut c = card();
        c.alerts[0].message = "rolled back\x1b[31m".into();
        c.pools[0].name = "ta\u{202e}nk".into();
        let t = status_text(&entry(), &c, 0);
        assert!(!t.contains('\x1b') && !t.contains('\u{202e}'), "{t:?}");
    }

    #[test]
    fn the_commands_parse_with_the_arguments_the_docs_name() {
        use clap::Parser;
        let parse =
            |a: &[&str]| crate::Cli::try_parse_from(["concordctl", "appliance"].iter().chain(a));
        let ok = parse(&["ack", "--host", "sg1100", "trial_failed:A"]).unwrap();
        let crate::Command::Appliance(ApplianceCommand::Ack { host, alert }) = ok.command else {
            panic!("not ack");
        };
        assert_eq!(
            (host.as_str(), alert.as_str()),
            ("sg1100", "trial_failed:A")
        );
        assert!(parse(&["status", "--host", "x"]).is_ok());
        assert!(parse(&["pools", "--host", "x"]).is_ok());
        assert!(parse(&["status"]).is_err(), "a host is required");
        assert!(
            parse(&["ack", "--host", "x"]).is_err(),
            "an alert is required"
        );
        let p = parse(&[
            "probe",
            "--appliance-url",
            "https://192.0.2.25:8017",
            "--appliance-fingerprint",
            "AA",
            "--appliance-token-file",
            "/x",
        ])
        .unwrap();
        assert!(matches!(
            p.command,
            crate::Command::Appliance(ApplianceCommand::Probe {
                appliance_timeout_secs: 10,
                ..
            })
        ));
    }
}
