//! `concordctl pressure host|guest`: how loaded a host or guest has been
//! (PSI), what the load is judged to be, and how far a host is committed.
//! Read-only: it asks the server, which has the history.

use std::fmt::Write as _;

use clap::Subcommand;
use concord_core::pressure::{
    Commitment, Dist, GuestPressure, HostPressure, Level, PressureStats, Verdict,
};
use reqwest::Method;
use serde_json::Value;

use super::{encode_segment, escape_json, request, sanitize, table, Cli, CtlError};

#[derive(Subcommand, Debug)]
pub enum PressureCommand {
    /// A host's pressure over a window.
    Host {
        host: String,
        /// `5m`, `30m` or `24h`.
        #[arg(long, default_value = "30m")]
        window: String,
    },
    /// A guest's pressure over a window, as PVE reports it.
    Guest {
        host: String,
        vmid: u32,
        /// `5m`, `30m` or `24h`.
        #[arg(long, default_value = "30m")]
        window: String,
    },
}

pub(super) async fn run(cli: &Cli, cmd: &PressureCommand) -> Result<String, CtlError> {
    let (path, window) = match cmd {
        PressureCommand::Host { host, window } => (
            format!("/api/v1/hosts/{}/pressure", encode_segment(host)),
            window,
        ),
        PressureCommand::Guest { host, vmid, window } => (
            format!("/api/v1/guests/{}/{vmid}/pressure", encode_segment(host)),
            window,
        ),
    };
    let body = request(cli, Method::GET, &path, &[("window", window)], None).await?;
    if cli.json {
        return Ok(escape_json(
            &serde_json::to_string_pretty(&body).map_err(|e| CtlError::Decode(e.to_string()))?,
        ));
    }
    match cmd {
        PressureCommand::Host { .. } => Ok(host_text(&decode(body)?)),
        PressureCommand::Guest { .. } => Ok(guest_text(&decode(body)?)),
    }
}

fn decode<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, CtlError> {
    serde_json::from_value(v).map_err(|e| CtlError::Decode(e.to_string()))
}

fn level(l: Option<Level>) -> &'static str {
    match l {
        Some(Level::Quiet) => "quiet",
        Some(Level::Spike) => "spike (short burst; changes nothing)",
        Some(Level::Sustained) => "SUSTAINED",
        None => "no data",
    }
}

fn pct(v: Option<f64>) -> String {
    v.map_or_else(|| "-".into(), |v| format!("{v:.1}"))
}

fn dist_row(res: &str, stall: &str, d: Option<Dist>) -> Vec<String> {
    match d {
        Some(d) => vec![
            res.into(),
            stall.into(),
            d.n.to_string(),
            pct(Some(d.p50)),
            pct(Some(d.p90)),
            pct(Some(d.max)),
        ],
        None => vec![
            res.into(),
            stall.into(),
            "0".into(),
            "-".into(),
            "-".into(),
            "-".into(),
        ],
    }
}

fn stats_text(s: &PressureStats, out: &mut String) {
    let d = &s.dists;
    let rows = vec![
        dist_row("cpu", "some", d.cpu_some),
        dist_row("cpu", "full", d.cpu_full),
        dist_row("memory", "some", d.memory_some),
        dist_row("memory", "full", d.memory_full),
        dist_row("io", "some", d.io_some),
        dist_row("io", "full", d.io_full),
    ];
    out.push_str(&table(
        &["RESOURCE", "STALL", "N", "P50 %", "P90 %", "MAX %"],
        rows,
    ));
    out.push_str("\n\njudged on the last 5 and 30 minutes (some, p90):\n");
    let v = &s.verdicts;
    let one = |name: &str, v: &Verdict| {
        vec![
            name.to_string(),
            level(v.level).to_string(),
            pct(v.short_p90),
            pct(v.long_p90),
            if v.long_covered { "yes" } else { "no" }.into(),
        ]
    };
    out.push_str(&table(
        &["RESOURCE", "STATE", "5M P90 %", "30M P90 %", "30M OBSERVED"],
        vec![
            one("cpu", &v.cpu),
            one("memory", &v.memory),
            one("io", &v.io),
        ],
    ));
    let _ = write!(out, "\noverall: {}", level(v.level));
}

fn commitment_text(c: &Commitment, out: &mut String) {
    let gib = |b: u64| format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64);
    let ratio =
        |r: Option<f64>| r.map_or_else(|| "unknown".into(), |r| format!("{:.0}%", r * 100.0));
    let _ = write!(
        out,
        "\ncommitment: memory {} ({} of {} usable), vCPU {} ({} vCPUs on {} threads)",
        ratio(c.mem_ratio),
        gib(c.committed_mem),
        c.usable_mem.map_or_else(|| "unknown".into(), gib),
        ratio(c.vcpu_ratio),
        c.vcpus,
        c.threads
            .map_or_else(|| "unknown".into(), |t| t.to_string()),
    );
}

fn notes_text(notes: &[String], out: &mut String) {
    for n in notes {
        let _ = write!(out, "\nnote: {}", sanitize(n));
    }
}

/// Unix seconds as `2026-12-01 09:30:05Z` (Howard Hinnant's civil calendar
/// algorithm, so this needs no date dependency).
fn utc_text(secs: u64) -> String {
    let z = secs / 86400 + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    let t = secs % 86400;
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z",
        t / 3600,
        t / 60 % 60,
        t % 60
    )
}

pub(super) fn host_text(p: &HostPressure) -> String {
    let mut s = format!(
        "{}: pressure over the last {} ({} samples)\n\n",
        sanitize(&p.host),
        sanitize(&p.window),
        p.stats.samples
    );
    stats_text(&p.stats, &mut s);
    if let Some(c) = &p.commitment {
        commitment_text(c, &mut s);
    }
    if !p.events.is_empty() {
        let _ = write!(s, "\n\nevents, last 24h:");
        if p.events_total > p.events.len() {
            let _ = write!(s, " (newest {} of {})", p.events.len(), p.events_total);
        }
        for e in &p.events {
            let _ = write!(
                s,
                "\n  {}  {}  {}",
                utc_text(e.t),
                sanitize(&e.kind),
                sanitize(&e.detail)
            );
        }
    }
    notes_text(&p.notes, &mut s);
    s
}

pub(super) fn guest_text(p: &GuestPressure) -> String {
    let mut s = format!(
        "{}/{}: pressure over the last {} ({} samples)\n\n",
        sanitize(&p.host),
        p.vmid,
        sanitize(&p.window),
        p.stats.samples
    );
    stats_text(&p.stats, &mut s);
    notes_text(&p.notes, &mut s);
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use concord_core::pressure::{Dists, HostEvent, Verdicts};

    fn verdict(level: Option<Level>) -> Verdict {
        Verdict {
            level,
            short_p90: Some(3.0),
            long_p90: Some(40.25),
            long_covered: true,
        }
    }

    fn stats() -> PressureStats {
        PressureStats {
            samples: 120,
            dists: Dists {
                cpu_some: Some(Dist {
                    n: 120,
                    p50: 1.0,
                    p90: 40.25,
                    max: 90.0,
                }),
                ..Dists::default()
            },
            verdicts: Verdicts {
                cpu: verdict(Some(Level::Sustained)),
                memory: verdict(Some(Level::Quiet)),
                io: verdict(None),
                level: Some(Level::Sustained),
            },
        }
    }

    fn host() -> HostPressure {
        HostPressure {
            host: "h1".into(),
            window: "30m".into(),
            window_secs: 1800,
            now: 10,
            interval_secs: 15,
            series: vec![],
            stats: stats(),
            commitment: Some(Commitment {
                committed_mem: 12 << 30,
                usable_mem: Some(24 << 30),
                mem_ratio: Some(0.5),
                vcpus: 6.0,
                threads: Some(8),
                vcpu_ratio: Some(0.75),
            }),
            events_total: 1,
            events: vec![HostEvent {
                t: 1_796_113_109,
                kind: "reboot".into(),
                detail: "boot id\u{1b}[31m changed".into(),
            }],
            notes: vec!["x\u{1b}y".into()],
        }
    }

    #[test]
    fn the_host_text_shows_figures_verdicts_commitment_events_and_notes() {
        let t = host_text(&host());
        assert!(
            t.starts_with("h1: pressure over the last 30m (120 samples)"),
            "{t}"
        );
        assert!(
            t.contains("cpu") && t.contains("40.2") && t.contains("90.0"),
            "{t}"
        );
        assert!(
            t.contains("SUSTAINED") && t.contains("quiet") && t.contains("no data"),
            "{t}"
        );
        assert!(t.contains("overall: SUSTAINED"));
        assert!(
            t.contains("memory 50% (12.0 GiB of 24.0 GiB usable), vCPU 75% (6 vCPUs on 8 threads)"),
            "{t}"
        );
        assert!(t.contains("reboot"));
        // Event times are readable UTC, not epoch seconds.
        assert!(t.contains("2026-12-01 08:18:29Z  reboot"), "{t}");
        assert!(!t.contains("1796113109"), "{t}");
        // Text from the server is never passed to the terminal as it came.
        assert!(!t.contains('\u{1b}'), "{t:?}");
        assert!(t.contains("note: x"));
    }

    #[test]
    fn utc_text_is_the_calendar_date() {
        assert_eq!(utc_text(0), "1970-01-01 00:00:00Z");
        assert_eq!(utc_text(951_782_400 + 86_399), "2000-02-29 23:59:59Z");
        assert_eq!(utc_text(1_796_113_109), "2026-12-01 08:18:29Z");
    }

    #[test]
    fn capped_events_say_how_many_there_were() {
        let mut p = host();
        p.events_total = 900;
        assert!(host_text(&p).contains("events, last 24h: (newest 1 of 900)"));
    }

    #[test]
    fn missing_figures_print_as_dashes_not_zeros() {
        let mut p = host();
        p.stats.dists = Dists::default();
        p.commitment = Some(Commitment {
            committed_mem: 0,
            usable_mem: None,
            mem_ratio: None,
            vcpus: 0.0,
            threads: None,
            vcpu_ratio: None,
        });
        let t = host_text(&p);
        assert!(
            t.contains("memory unknown (0.0 GiB of unknown usable)"),
            "{t}"
        );
        assert!(
            t.lines().any(|l| l.starts_with("cpu") && l.contains(" - ")),
            "{t}"
        );
    }

    #[test]
    fn the_guest_text_names_the_guest() {
        let g = GuestPressure {
            host: "h1".into(),
            vmid: 120,
            window: "5m".into(),
            window_secs: 300,
            now: 1,
            interval_secs: 15,
            series: vec![],
            stats: stats(),
            notes: vec![],
        };
        assert!(guest_text(&g).starts_with("h1/120: pressure over the last 5m"));
    }

    #[test]
    fn arguments() {
        use clap::Parser;
        let c = crate::Cli::try_parse_from(["concordctl", "pressure", "host", "h1"]).unwrap();
        assert!(matches!(
            c.command,
            crate::Command::Pressure(PressureCommand::Host { ref window, .. }) if window == "30m"
        ));
        let c = crate::Cli::try_parse_from([
            "concordctl",
            "pressure",
            "guest",
            "h1",
            "120",
            "--window",
            "24h",
        ])
        .unwrap();
        assert!(matches!(
            c.command,
            crate::Command::Pressure(PressureCommand::Guest { vmid: 120, .. })
        ));
        assert!(
            crate::Cli::try_parse_from(["concordctl", "pressure", "guest", "h1", "x"]).is_err()
        );
    }
}
