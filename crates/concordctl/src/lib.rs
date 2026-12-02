//! `concordctl`: a thin client for the Concord API. It never talks to PVE.
//! `layout` is the exception: it reads files, and talks to nothing. `oci` talks
//! to container registries (anonymously) and reads a record file.

use std::fmt::Write as _;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, Subcommand};
use concord_inventory::{Conflict, EstateSnapshot, Guest, HostSummary};
use concord_oci::update::{self, BindClass, Outcome, UpdateError, UpdateOptions};
use concord_oci::{
    update_available, ConfigSource, EnvVisibility, ImageCandidate, ImageRef, ImageResolver, Layout,
    MountSource, Platform, Property, RecordStore, RegistryClient, ReqwestFetch, Resolved,
    UpdateStatus,
};
use concord_pve::{pinned_client_config, ApiToken, Fingerprint, HttpPveClient, PveApi, Secret};
use serde::Deserialize;
use serde_json::Value;
use url::{Host, Url};
use zeroize::Zeroizing;

mod appliance;
mod lease;
mod migrate;
mod pin;
mod pressure;
mod server;

pub use appliance::ApplianceCommand;
pub use lease::LeaseCommand;
pub use pressure::PressureCommand;

const DEFAULT_SERVER: &str = "http://127.0.0.1:8010";

#[derive(Parser, Debug)]
#[command(
    name = "concordctl",
    version,
    about = "Command-line client for the Concord API"
)]
pub struct Cli {
    /// Concord API base URL.
    #[arg(long, env = "CONCORD_SERVER", default_value = DEFAULT_SERVER, global = true)]
    pub server: String,
    /// SHA-256 fingerprint of the server's certificate, as the server logs it
    /// on start. Required for https.
    #[arg(long, env = "CONCORD_FINGERPRINT", global = true)]
    pub fingerprint: Option<String>,
    /// File (mode 0600) holding the API token; CONCORD_TOKEN is used otherwise.
    /// There is no flag for the token itself: arguments are visible to every
    /// process on the machine.
    #[arg(long, env = "CONCORD_TOKEN_FILE", global = true)]
    pub token_file: Option<PathBuf>,
    /// Print the API's JSON body instead of a table.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
// Parsed once per run, so a large variant costs nothing worth a Box.
#[allow(clippy::large_enum_variant)]
pub enum Command {
    /// The server's version.
    Version,
    /// Every host and whether it is reachable.
    Hosts,
    /// Guests across the estate.
    Guests {
        #[arg(long)]
        host: Option<String>,
        /// `qemu` or `lxc`.
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        status: Option<String>,
    },
    /// One guest, including its config.
    Guest { host: String, vmid: u32 },
    /// The whole inventory snapshot.
    Estate,
    /// How Concord reads a container's config, from a file. Values are not shown.
    Layout {
        /// The config, as `pvesh get /nodes/NODE/lxc/VMID/config` prints it
        /// with `--output-format json`.
        #[arg(long)]
        file: PathBuf,
        /// The same for `.../pending`. Without it the config is refused: it
        /// does not itself show pending changes.
        #[arg(long)]
        pending: Option<PathBuf>,
        /// State that whoever fetched the files holds VM.Config.Options, so an
        /// absent `env` means there is none.
        #[arg(long)]
        env_visible: bool,
    },
    /// Container images: from the registry, and their update on a PVE host.
    #[command(subcommand)]
    Oci(OciCommand),
    /// The host agent on a PVE node: what it sees and holds.
    #[command(subcommand)]
    Agent(AgentCommand),
    /// Where a guest may run: pins, anti-affinity, and what ties it to a host.
    #[command(subcommand)]
    Pin(pin::PinCommand),
    /// How loaded a host or guest has been, and how far a host is committed.
    #[command(subcommand)]
    Pressure(PressureCommand),
    /// Moving a guest to another host: whether it can, and how.
    #[command(subcommand)]
    Migrate(migrate::MigrateCommand),
    /// Hosts enrolled for updates from the host itself, through the server:
    /// `deploy.sh --enroll --server` with a one-time code made here.
    #[command(subcommand)]
    Enrol(EnrolCommand),
    /// Which guests are held by a job, and until when.
    #[command(subcommand)]
    Lease(LeaseCommand),
    /// An appliance host: its node card, pools and alerts, and acknowledging an alert.
    #[command(subcommand)]
    Appliance(ApplianceCommand),
}

#[derive(Subcommand, Debug)]
pub enum EnrolCommand {
    /// Each configured host: whether its updates are on, set up how, and what
    /// its enrolment says (never its secrets); and the unused codes.
    Status,
    /// A one-time code for enrolling one configured host (admin). It is
    /// printed once, works once, for 15 minutes, and only for that host.
    Code {
        #[arg(long)]
        host: String,
    },
    /// Forgets a host's enrolment and turns its updates off (admin). Refused
    /// while an update of the host is in flight, unless --force. Run
    /// `deploy.sh --unenroll --updates` on the host instead where you can:
    /// it removes this record and the host's token and agent.
    Remove {
        #[arg(long)]
        host: String,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum AgentCommand {
    /// A guest's bind mounts, status and bind snapshots as the agent sees them.
    Binds {
        #[command(flatten)]
        agent: AgentArgs,
        #[arg(long)]
        vmid: u32,
        /// Also size the binds at these mount indices (repeatable).
        #[arg(long)]
        size: Vec<u16>,
    },
    /// What the host itself reports: pressure, memory, CPU, disks, NICs and
    /// whether the required kernel modules are loaded.
    Report {
        #[command(flatten)]
        agent: AgentArgs,
    },
    /// Whether a guest's bind mount source exists on the node, by the guest
    /// and mount index only (the agent reads the path from the config).
    Path {
        #[command(flatten)]
        agent: AgentArgs,
        #[arg(long)]
        vmid: u32,
        /// The mount, as `mp0`, `mp1`, ...
        #[arg(long, value_parser = parse_mp)]
        mp: u16,
    },
    /// Deletes a bind snapshot and what its restores set aside beside the
    /// bind. Without --yes it only shows the snapshot.
    DeleteSnapshot {
        #[command(flatten)]
        agent: AgentArgs,
        #[arg(long)]
        vmid: u32,
        #[arg(long)]
        id: String,
        #[arg(long)]
        yes: bool,
    },
}

/// How to reach a node's host agent; all three or none.
#[derive(clap::Args, Debug, Clone)]
pub struct AgentArgs {
    /// `https://<node address>:8017`.
    #[arg(long)]
    pub agent_url: Option<String>,
    /// The SHA-256 `concord-agent fingerprint` printed at install.
    #[arg(long)]
    pub agent_fingerprint: Option<String>,
    /// A file holding the agent's bearer token (mode 0600).
    #[arg(long)]
    pub agent_token_file: Option<PathBuf>,
    /// Bounds one agent call, a full copy included.
    #[arg(long, default_value_t = 3600)]
    pub agent_timeout_secs: u64,
}

/// `mp3` is 3. The agent takes the same strict form: no sign, no leading zero.
fn parse_mp(s: &str) -> Result<u16, String> {
    let n = s
        .strip_prefix("mp")
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .filter(|n| *n == "0" || !n.starts_with('0'))
        .and_then(|n| n.parse::<u16>().ok())
        .filter(|n| *n <= 255);
    n.ok_or_else(|| format!("{s:?} is not a mount like mp0 (0-255)"))
}

fn host_agent(a: &AgentArgs) -> Result<Option<std::sync::Arc<dyn update::BindAgent>>, CtlError> {
    Ok(http_agent(a)?.map(|h| std::sync::Arc::new(h) as std::sync::Arc<dyn update::BindAgent>))
}

fn http_agent(a: &AgentArgs) -> Result<Option<update::HttpAgent>, CtlError> {
    let (url, pin, token) = match (&a.agent_url, &a.agent_fingerprint, &a.agent_token_file) {
        (None, None, None) => return Ok(None),
        (Some(u), Some(f), Some(t)) => (u, f, t),
        _ => {
            return Err(CtlError::Config(
                "--agent-url, --agent-fingerprint and --agent-token-file go together".into(),
            ))
        }
    };
    let pin: Fingerprint = pin
        .parse()
        .map_err(|e: concord_pve::PveError| CtlError::Config(e.to_string()))?;
    let token = Zeroizing::new(
        std::fs::read_to_string(token)
            .map_err(|e| CtlError::Config(format!("{}: {e}", token.display())))?,
    );
    let agent = update::HttpAgent::new(
        url,
        pin,
        token.to_string(),
        Duration::from_secs(a.agent_timeout_secs),
    )
    .map_err(|e| CtlError::Config(sanitize(&e.to_string())))?;
    Ok(Some(agent))
}

fn pretty<T: serde::Serialize>(v: &T) -> Result<String, CtlError> {
    serde_json::to_string_pretty(v)
        .map(|j| escape_json(&j))
        .map_err(|e| CtlError::Decode(e.to_string()))
}

fn mib(b: u64) -> String {
    format!("{} MiB", b / (1024 * 1024))
}

fn hopt<T: std::fmt::Display>(v: &Option<T>) -> String {
    v.as_ref().map_or("-".into(), |v| sanitize(&v.to_string()))
}

fn psi_text(p: &Option<concord_core::agent::Psi>) -> String {
    p.as_ref().map_or("-".into(), |p| {
        format!(
            "some avg10 {:.2} avg60 {:.2}{}",
            p.some.avg10,
            p.some.avg60,
            p.full
                .as_ref()
                .map_or(String::new(), |f| format!(", full avg10 {:.2}", f.avg10))
        )
    })
}

fn report_text(r: &concord_core::agent::HostFacts) -> String {
    let mut l = vec![
        format!("pressure cpu: {}", psi_text(&r.pressure.cpu)),
        format!("pressure memory: {}", psi_text(&r.pressure.memory)),
        format!("pressure io: {}", psi_text(&r.pressure.io)),
        format!(
            "memory: {} available of {}",
            r.mem_available_bytes.map_or("-".into(), mib),
            r.mem_total_bytes.map_or("-".into(), mib)
        ),
        format!("ksm pages shared: {}", hopt(&r.ksm_pages_shared)),
        format!("ksm saved: {}", r.ksm_saved_bytes.map_or("-".into(), mib)),
        format!(
            "zfs arc: {}",
            r.zfs_arc.as_ref().map_or("none".into(), |z| format!(
                "{} of max {}",
                mib(z.size),
                mib(z.c_max)
            ))
        ),
        format!(
            "cpu: {} ({} threads, {} flags)",
            hopt(&r.cpu.model),
            r.cpu.threads,
            r.cpu.flags.len()
        ),
        format!("io.cost supported: {}", r.io_cost_supported),
    ];
    for b in &r.block_devices {
        l.push(format!(
            "disk {}: scheduler {}, io.cost enabled {}",
            sanitize(&b.name),
            hopt(&b.scheduler),
            hopt(&b.io_cost_enabled)
        ));
    }
    for n in &r.nics {
        l.push(format!(
            "nic {}: {} Mb/s, {}",
            sanitize(&n.name),
            hopt(&n.speed_mbps),
            hopt(&n.operstate)
        ));
    }
    l.push(format!(
        "uptime: {} s",
        hopt(&r.uptime_secs.map(|u| u as u64))
    ));
    l.push(format!("boot id: {}", hopt(&r.boot_id)));
    l.push(format!(
        "required modules: {}",
        if r.storage_module_ok {
            "all loaded".to_string()
        } else {
            format!("missing {}", sanitize(&r.missing_modules.join(", ")))
        }
    ));
    sanitize_lines(&l)
}

fn path_text(vmid: u32, mp: u16, p: &concord_core::agent::PathCheck) -> String {
    let path = sanitize(&p.path);
    if !p.exists {
        return format!("guest {vmid} mp{mp}: {path} does not exist on this node");
    }
    format!(
        "guest {vmid} mp{mp}: {path} exists ({}, {})",
        if p.is_dir {
            "directory"
        } else {
            "not a directory"
        },
        p.fs_type.as_deref().map_or("unknown fs".into(), sanitize)
    )
}

async fn agent_cmd(cmd: &AgentCommand, json: bool) -> Result<String, CtlError> {
    let fail = |e: update::AgentCallError| CtlError::Config(sanitize(&e.to_string()));
    let missing = || {
        CtlError::Config(
            "--agent-url, --agent-fingerprint and --agent-token-file are required".into(),
        )
    };
    match cmd {
        AgentCommand::Report { agent } => {
            let h = http_agent(agent)?.ok_or_else(missing)?;
            let r = h.host_report().await.map_err(fail)?;
            if json {
                pretty(&r)
            } else {
                Ok(report_text(&r))
            }
        }
        AgentCommand::Path { agent, vmid, mp } => {
            let h = http_agent(agent)?.ok_or_else(missing)?;
            let p = h.path_check(*vmid, *mp).await.map_err(fail)?;
            if json {
                pretty(&p)
            } else {
                Ok(path_text(*vmid, *mp, &p))
            }
        }
        AgentCommand::Binds { agent, vmid, size } => {
            let agent = host_agent(agent)?.ok_or_else(missing)?;
            let b = agent.binds(*vmid, size).await.map_err(fail)?;
            pretty(&b)
        }
        AgentCommand::DeleteSnapshot {
            agent,
            vmid,
            id,
            yes,
        } => {
            let agent = host_agent(agent)?.ok_or_else(missing)?;
            let vmid = *vmid;
            let b = agent.binds(vmid, &[]).await.map_err(fail)?;
            let Some(s) = b.snapshots.iter().find(|s| &s.id == id) else {
                return Ok(format!(
                    "guest {vmid} has no bind snapshot {}",
                    sanitize(id)
                ));
            };
            let what = format!(
                "bind snapshot {} of guest {vmid}: {} bind(s), {} replaced copies",
                sanitize(id),
                s.mounts.len(),
                s.replaced.len()
            );
            if !*yes {
                return Ok(format!("would delete {what}; add --yes"));
            }
            agent.delete(vmid, id).await.map_err(fail)?;
            Ok(format!("deleted {what}"))
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum OciCommand {
    /// What a reference means right now: digests and the image's config.
    Resolve {
        reference: String,
        /// `os/arch[/variant]`.
        #[arg(long, default_value = "linux/amd64")]
        platform: String,
        /// Print environment values; they are hidden by default, as images
        /// sometimes carry credentials.
        #[arg(long)]
        show_env: bool,
    },
    /// Whether a guest's recorded image is behind its tag. Changes nothing.
    Check {
        /// The image record file.
        #[arg(long)]
        record: PathBuf,
        #[arg(long)]
        vmid: u32,
        #[arg(long)]
        node: String,
        reference: String,
        #[arg(long, default_value = "linux/amd64")]
        platform: String,
    },
    /// Replaces a guest's image in place, keeping its config and data; the
    /// old root volume stays parked until `commit`. With --host, through the
    /// Concord server; with --target or --harness, talking to one PVE host
    /// directly.
    Update {
        #[command(flatten)]
        target: UpdateArgs,
        /// Check everything and print the plan; change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Follow this reference instead of the recorded one (a new tag).
        #[arg(long)]
        to: Option<String>,
        /// The storage the update's own backup goes to, instead of the
        /// target config's `backup_storage` (with --harness: its first
        /// storage). The update token needs it as a --storage.
        #[arg(long)]
        backup_storage: Option<String>,
        /// Skip the update's own backup when the guest has one newer than
        /// this many hours on a storage the token can see; without one that
        /// recent, a backup is taken anyway.
        #[arg(long, value_name = "N")]
        reuse_backup_hours: Option<u64>,
        /// Deprecated: the same as --reuse-backup-hours.
        #[arg(
            long,
            value_name = "N",
            hide = true,
            conflicts_with = "reuse_backup_hours"
        )]
        backup_max_age_hours: Option<u64>,
        /// A bind mount source that holds bulk data (repeatable).
        #[arg(long)]
        bulk_bind: Vec<String>,
        /// A bind mount source that holds configuration: the host agent
        /// copies it while the guest is stopped (repeatable).
        #[arg(long)]
        config_bind: Vec<String>,
        /// Take the new image's entrypoint and environment as they are when
        /// the old image's config is no longer available.
        #[arg(long)]
        accept_image_defaults: bool,
        /// Fail verification on purpose, to prove the rollback.
        #[arg(long, hide = true)]
        force_rollback: bool,
    },
    /// Frees the old root volume of a verified update.
    Commit {
        #[command(flatten)]
        target: UpdateArgs,
    },
    /// Swaps a verified update back to the old image.
    Rollback {
        #[command(flatten)]
        target: UpdateArgs,
    },
    /// Finishes or undoes an interrupted update from its journal.
    Recover {
        #[command(flatten)]
        target: UpdateArgs,
    },
    /// Records which image a guest runs now, so updates can compare against
    /// it. PVE does not keep the digest a container was made from: without
    /// `--digest` this records what REFERENCE resolves to today, shows it,
    /// and writes only with `--yes`.
    Adopt {
        #[command(flatten)]
        target: UpdateArgs,
        reference: String,
        /// The exact image the guest runs (`sha256:...`), if known.
        #[arg(long)]
        digest: Option<String>,
        /// Record it (needed without --digest, and to replace a record).
        #[arg(long)]
        yes: bool,
    },
    /// Every adopted guest and whether its reference has a newer image.
    /// With --record, reads that file and the registries; without, asks the
    /// Concord server (--server), which also lists the containers not yet
    /// adopted. Changes nothing.
    Status {
        /// A local image record file.
        #[arg(long)]
        record: Option<PathBuf>,
        #[arg(long, default_value = "linux/amd64")]
        platform: String,
    },
    /// Brings a local image record file into the Concord server's store
    /// (--server), so guests adopted with --target keep their records. A
    /// guest the server already has a record for keeps it. Finish or recover
    /// any update in flight locally first: its journal stays local.
    Import {
        #[arg(long)]
        record: PathBuf,
    },
    /// One job of the Concord server (--server): its progress and result.
    Job { id: String },
    /// Lists, and with `--yes` frees, the new root volumes that rollbacks
    /// left parked on the guest. Only volumes Concord created and listed;
    /// never one the guest had before an update.
    DiscardParked {
        #[command(flatten)]
        target: UpdateArgs,
        /// Free them; without this only lists what would be freed.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(clap::Args, Debug)]
pub struct UpdateArgs {
    /// The PVE host to update on (TOML, see docs/DEPLOY.md): API address,
    /// its pin, the update token, node, scratch VMIDs, template storage and
    /// pool. Writes reach PVE directly, limited by the token's grants.
    #[arg(
        long = "target",
        conflicts_with_all = ["harness", "host"],
        required_unless_present_any = ["harness", "host"]
    )]
    pub target_file: Option<PathBuf>,
    /// A harness config (TOML) instead: every write is confined to its
    /// scratch VMIDs, storages and pool. For tests on a scratch estate.
    #[arg(long, conflicts_with = "host")]
    pub harness: Option<PathBuf>,
    /// Go through the Concord server (--server) instead, naming the host as
    /// the server's configuration does. The server keeps the image records,
    /// bind classes and journals, and runs the command as a job.
    #[arg(long)]
    pub host: Option<String>,
    /// The image record file (with --target or --harness).
    #[arg(long, required_unless_present = "host", conflicts_with = "host")]
    pub record: Option<PathBuf>,
    /// Where update journals live; must survive a crash of this process
    /// (with --target or --harness).
    #[arg(long, required_unless_present = "host", conflicts_with = "host")]
    pub journal_dir: Option<PathBuf>,
    #[arg(long)]
    pub vmid: u32,
    /// The guest's node. The target config or harness already names it, so
    /// this is only a cross-check: it must match, or be left out.
    #[arg(long)]
    pub node: Option<String>,
    /// The storage templates are pulled to; default the first scratch storage.
    #[arg(long, conflicts_with = "host")]
    pub template_storage: Option<String>,
    /// With --host: print the job's id and return, instead of following it.
    #[arg(long, conflicts_with_all = ["target_file", "harness"])]
    pub detach: bool,
    /// The host agent of the guest's node; needed with --config-bind, and
    /// by commit, rollback and recover of such an update.
    #[command(flatten)]
    pub agent: AgentArgs,
}

impl UpdateArgs {
    /// The record file and journal directory of a local run; clap requires
    /// both unless --host is given.
    fn local(&self) -> Result<(PathBuf, PathBuf), CtlError> {
        match (&self.record, &self.journal_dir) {
            (Some(r), Some(j)) => Ok((r.clone(), j.clone())),
            _ => Err(CtlError::Config(
                "--record and --journal-dir are required with --target or --harness".into(),
            )),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CtlError {
    #[error("{0}")]
    Config(String),
    #[error("cannot reach {server}: {reason}")]
    Connect { server: String, reason: String },
    /// The server answered with an error; `message` is its `error` field.
    #[error("server returned {status}: {message}")]
    Server { status: u16, message: String },
    #[error("unexpected response: {0}")]
    Decode(String),
    #[error("output failed: {0}")]
    Output(String),
    #[error("{0} refused:\n{1}")]
    Refused(String, String),
}

/// Strips control characters: guest names and tags are chosen by whoever can
/// create a guest, and must not be able to drive the operator's terminal.
///
/// Bidi overrides are removed too: they reorder what follows, so a name could
/// make a table row read differently from what it contains.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() || is_bidi(c) { '?' } else { c })
        .collect()
}

/// [`sanitize`] for each line: the line breaks between them are ours.
fn sanitize_lines<S: AsRef<str>>(lines: &[S]) -> String {
    lines
        .iter()
        .map(|l| sanitize(l.as_ref()))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_bidi(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Pretty JSON with control (C0, C1) and bidi characters written as `\u`
/// escapes. serde_json only escapes below 0x20; raw C1 bytes can still drive a
/// terminal. Such characters only occur inside strings, where an escape is
/// valid and means the same character.
fn escape_json(json: &str) -> String {
    let mut o = String::with_capacity(json.len());
    for c in json.chars() {
        if (c.is_control() && c != '\n') || is_bidi(c) {
            let _ = write!(o, "\\u{:04x}", c as u32);
        } else {
            o.push(c);
        }
    }
    o
}

/// An error with its causes, since reqwest's top-level text is only
/// "error sending request".
fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let _ = write!(s, ": {c}");
        cur = c.source();
    }
    s
}

fn shown(base: &Url) -> String {
    sanitize(&base.origin().ascii_serialization())
}

/// The server, and the certificate to expect of it. Plain http is only for
/// loopback, so neither the token nor the estate crosses a network in clear.
fn target(cli: &Cli) -> Result<(Url, Option<Fingerprint>), CtlError> {
    let config = |m: &str| Err(CtlError::Config(m.to_string()));
    // The text is not repeated in errors: it may hold a pasted password.
    let Ok(base) = cli.server.parse::<Url>() else {
        return config("--server is not a URL");
    };
    if !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return config("--server must be a plain base URL such as https://192.0.2.10:8010");
    }
    let pin = match cli.fingerprint.as_deref().filter(|f| !f.is_empty()) {
        Some(f) => Some(
            f.parse::<Fingerprint>()
                .map_err(|e| CtlError::Config(e.to_string()))?,
        ),
        None => None,
    };
    match (base.scheme(), pin) {
        ("https", Some(pin)) => Ok((base, Some(pin))),
        ("https", None) => config(
            "https needs --fingerprint (or CONCORD_FINGERPRINT); the server logs it on start",
        ),
        ("http", Some(_)) => config("--fingerprint cannot be honoured over plain http"),
        ("http", None) if is_loopback(&base) => Ok((base, None)),
        ("http", None) => config("plain http is only for loopback; use https"),
        _ => config("--server must be http or https"),
    }
}

fn is_loopback(base: &Url) -> bool {
    match base.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.to_canonical().is_loopback(),
        None => false,
    }
}

fn token(cli: &Cli) -> Result<Option<Zeroizing<String>>, CtlError> {
    let text = match &cli.token_file {
        Some(p) => concord_config::read_private(p).map_err(|e| CtlError::Config(e.to_string()))?,
        // The error is not shown: for a non-UTF-8 value it quotes it.
        None => match std::env::var("CONCORD_TOKEN") {
            Ok(v) => Zeroizing::new(v),
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(_) => return Err(CtlError::Config("CONCORD_TOKEN is not UTF-8".into())),
        },
    };
    let t = text.trim();
    // Checked here so that a bad one is never quoted by the HTTP library.
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(CtlError::Config(
            "the API token is empty or malformed".into(),
        ));
    }
    Ok(Some(Zeroizing::new(t.to_string())))
}

async fn fetch(cli: &Cli, path: &str, query: &[(&str, &str)]) -> Result<Value, CtlError> {
    request(cli, reqwest::Method::GET, path, query, None).await
}

/// One API call. A body is sent as JSON; the server answers JSON.
async fn request(
    cli: &Cli,
    method: reqwest::Method,
    path: &str,
    query: &[(&str, &str)],
    body: Option<&Value>,
) -> Result<Value, CtlError> {
    let (base, pin) = target(cli)?;
    let token = token(cli)?;
    let connect_err = |e: reqwest::Error| CtlError::Connect {
        server: shown(&base),
        // without_url: the query string is not needed in the message.
        reason: chain(&e.without_url()),
    };
    // No proxy: the operator's proxy variables must not receive a request
    // meant for the Concord server. No redirects: one could carry the token to
    // another port or to plain http. Timeouts so a silent server cannot hang us.
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        // A dry run may size the guest's configuration binds on the host;
        // the server bounds it a little under this.
        .timeout(Duration::from_secs(if path.ends_with("/plan") {
            300
        } else {
            30
        }));
    if let Some(pin) = pin {
        let tls = pinned_client_config(pin).map_err(|e| CtlError::Config(e.to_string()))?;
        builder = builder.use_preconfigured_tls(tls).https_only(true);
    } else {
        // reqwest builds a TLS client even for http, and wants a provider.
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    let client = builder.build().map_err(connect_err)?;
    let url = format!("{}{path}", base.as_str().trim_end_matches('/'));
    let mut req = client.request(method, &url);
    if let Some(b) = body {
        req = req.json(b);
    }
    if let Some(t) = token {
        // Marked sensitive by reqwest, so it stays out of debug output.
        req = req.bearer_auth(t.as_str());
    }
    let resp = req.query(query).send().await.map_err(connect_err)?;
    let status = resp.status();
    // Status first: an error page need not be JSON.
    if !status.is_success() {
        let message = match resp.json::<Value>().await {
            Ok(b) => b
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("no error message")
                .to_string(),
            Err(_) => status
                .canonical_reason()
                .unwrap_or("no error message")
                .to_string(),
        };
        return Err(CtlError::Server {
            status: status.as_u16(),
            message: sanitize(&message),
        });
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|e| CtlError::Decode(chain(&e.without_url())))?;
    Ok(body)
}

fn decode<T: for<'de> Deserialize<'de>>(v: Value) -> Result<T, CtlError> {
    serde_json::from_value(v).map_err(|e| CtlError::Decode(e.to_string()))
}

/// Runs one command, writing its output to `out`.
pub async fn run(cli: &Cli, out: &mut dyn Write) -> Result<(), CtlError> {
    let (path, query): (String, Vec<(&str, &str)>) = match &cli.command {
        Command::Agent(cmd) => {
            let text = agent_cmd(cmd, cli.json).await?;
            return writeln!(out, "{text}").map_err(|e| CtlError::Output(e.to_string()));
        }
        Command::Migrate(cmd) => {
            let (text, ok) = migrate::migrate(cli, cmd).await?;
            writeln!(out, "{text}").map_err(|e| CtlError::Output(e.to_string()))?;
            // The report is the output; the exit status is the answer.
            return if ok {
                Ok(())
            } else {
                Err(CtlError::Refused(
                    "migrate check".into(),
                    "the move cannot run: see the failed checks above".into(),
                ))
            };
        }
        Command::Pin(cmd) => {
            let text = pin::pin(cli, cmd).await?;
            return writeln!(out, "{text}").map_err(|e| CtlError::Output(e.to_string()));
        }
        Command::Pressure(cmd) => {
            let text = pressure::run(cli, cmd).await?;
            return writeln!(out, "{text}").map_err(|e| CtlError::Output(e.to_string()));
        }
        Command::Enrol(cmd) => {
            let text = server::enrol(cli, cmd).await?;
            return writeln!(out, "{text}").map_err(|e| CtlError::Output(e.to_string()));
        }
        Command::Lease(cmd) => {
            let text = lease::run(cli, cmd).await?;
            return writeln!(out, "{text}").map_err(|e| CtlError::Output(e.to_string()));
        }
        Command::Appliance(cmd) => {
            let text = appliance::run(cli, cmd).await?;
            return writeln!(out, "{text}").map_err(|e| CtlError::Output(e.to_string()));
        }
        Command::Oci(cmd) => {
            let text = match server::wants_server(cmd) {
                true => server::oci(cli, cmd).await?,
                false => oci(cmd, cli.json).await?,
            };
            return writeln!(out, "{text}").map_err(|e| CtlError::Output(e.to_string()));
        }
        Command::Layout {
            file,
            pending,
            env_visible,
        } => {
            let layout = read_layout(file, pending.as_deref(), *env_visible)?;
            let text = if cli.json {
                escape_json(&format!("{:#}", layout_json(&layout)))
            } else {
                layout_table(&layout)
            };
            return writeln!(out, "{text}").map_err(|e| CtlError::Output(e.to_string()));
        }
        Command::Version => ("/api/v1/version".into(), vec![]),
        Command::Hosts => ("/api/v1/hosts".into(), vec![]),
        Command::Estate => ("/api/v1/estate".into(), vec![]),
        Command::Guests { host, kind, status } => {
            let mut q = Vec::new();
            if let Some(h) = host {
                q.push(("host", h.as_str()));
            }
            if let Some(k) = kind {
                q.push(("kind", k.as_str()));
            }
            if let Some(s) = status {
                q.push(("status", s.as_str()));
            }
            ("/api/v1/guests".into(), q)
        }
        // Path segments are percent-encoded so a host name cannot add
        // components.
        Command::Guest { host, vmid } => (
            format!("/api/v1/guests/{}/{}", encode_segment(host), vmid),
            vec![],
        ),
    };
    let body = fetch(cli, &path, &query).await?;
    let text = if cli.json {
        escape_json(
            &serde_json::to_string_pretty(&body).map_err(|e| CtlError::Decode(e.to_string()))?,
        )
    } else {
        render(&cli.command, body)?
    };
    writeln!(out, "{text}").map_err(|e| CtlError::Output(e.to_string()))
}

async fn resolve_ref(reference: &str, platform: &str) -> Result<Resolved, CtlError> {
    // The text is not repeated in errors: a reference can be pasted wrongly.
    let image: ImageRef = reference
        .parse()
        .map_err(|e: concord_oci::ReferenceError| CtlError::Config(e.to_string()))?;
    let platform: Platform = platform
        .parse()
        .map_err(|e: concord_oci::ReferenceError| CtlError::Config(e.to_string()))?;
    let fetch = ReqwestFetch::new().map_err(|e| CtlError::Config(sanitize(&e.to_string())))?;
    RegistryClient::new(Box::new(fetch))
        .resolve(&image, &platform)
        .await
        .map_err(|e| CtlError::Config(sanitize(&e.to_string())))
}

/// Registry text is untrusted: every value passes through [`sanitize`].
fn list(v: &Option<Vec<String>>) -> String {
    match v {
        None => "-".into(),
        Some(v) => sanitize(&serde_json::to_string(v).unwrap_or_default()),
    }
}

fn resolved_json(r: &Resolved, show_env: bool) -> Value {
    let env = r
        .config
        .env
        .as_ref()
        .map(|e| e.iter().map(|v| env_line(v, show_env)).collect::<Vec<_>>());
    serde_json::json!({
        "reference": r.reference.to_string(),
        "platform": r.platform.to_string(),
        "index_digest": r.index_digest.as_ref().map(ToString::to_string),
        "platform_digest": r.platform_digest.to_string(),
        "config_digest": r.config_digest.to_string(),
        "user": r.config.user,
        "working_dir": r.config.working_dir,
        "stop_signal": r.config.stop_signal,
        "env": env,
        "entrypoint": r.config.entrypoint,
        "cmd": r.config.cmd,
    })
}

fn env_line(v: &str, show: bool) -> String {
    match v.split_once('=') {
        Some((k, val)) if !show => format!("{k}=<hidden, {} bytes>", val.len()),
        _ if show => v.to_string(),
        _ => "<hidden>".into(),
    }
}

/// Where `oci update` and its siblings act when no harness confines them.
/// The token secret lives in its own 0600 file; nothing here is secret.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    /// The node name the host reports.
    pub node: String,
    /// `host:port` of its API.
    pub api: String,
    /// SHA-256 of its certificate.
    pub fingerprint: String,
    /// `USER@REALM!TOKENID`.
    pub token_id: String,
    /// Holds only the token's secret; must be yours, mode 0600.
    pub token_secret_file: PathBuf,
    /// Scratch containers take a free VMID from this range.
    pub scratch_vmid_first: u32,
    pub scratch_vmid_last: u32,
    /// Templates are pulled to this storage.
    pub template_storage: String,
    /// The pool the update token is granted on. Scratch containers are made
    /// in it, and only guests in it can be updated.
    pub pool: String,
    /// The node's OCI platform, `linux/amd64` or `linux/arm64`. Stated here
    /// so the update token needs no Sys.Audit on the node to read it.
    pub platform: String,
    /// Where each update's own backup goes; one of the update token's
    /// storages. `--backup-storage` overrides it.
    #[serde(default)]
    pub backup_storage: Option<String>,
    /// The node's host agent, as `--agent-url`, `--agent-fingerprint` and
    /// `--agent-token-file` would give it: all three or none. `deploy.sh
    /// --enroll` writes them, so no update needs the options; options given
    /// on the command line win.
    #[serde(default)]
    pub agent_url: Option<String>,
    #[serde(default)]
    pub agent_fingerprint: Option<String>,
    #[serde(default)]
    pub agent_token_file: Option<PathBuf>,
}

/// The platforms PVE nodes run on that Concord maps (as `uname -m`
/// x86_64 and aarch64); skopeo always pulls the node's own.
const NODE_PLATFORMS: [&str; 2] = ["linux/amd64", "linux/arm64"];

fn ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

impl TargetConfig {
    pub fn load(path: &Path) -> Result<Self, CtlError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| CtlError::Config(format!("cannot read {}: {e}", path.display())))?;
        let t: TargetConfig = toml::from_str(&text)
            .map_err(|e| CtlError::Config(sanitize(&format!("{}: {e}", path.display()))))?;
        t.check()?;
        Ok(t)
    }

    fn check(&self) -> Result<(), CtlError> {
        let bad = |m: &str| Err(CtlError::Config(format!("target config: {m}")));
        if !ident(&self.node) || !ident(&self.template_storage) || !ident(&self.pool) {
            return bad("node, template_storage and pool must be plain names");
        }
        if self.backup_storage.as_deref().is_some_and(|s| !ident(s)) {
            return bad("backup_storage must be a plain name");
        }
        let (a, b) = (self.scratch_vmid_first, self.scratch_vmid_last);
        if a < 100 || b < a || b - a >= 100 {
            return bad("the scratch VMID range must be 100 or above, ascending, at most 100 wide");
        }
        if !NODE_PLATFORMS.contains(&self.platform.as_str()) {
            return bad("platform must be linux/amd64 or linux/arm64, the node's own");
        }
        if ApiToken::parse_full_id(&self.token_id).is_err() {
            return bad("token_id must be USER@REALM!TOKENID");
        }
        if self.fingerprint.parse::<Fingerprint>().is_err() {
            return bad("fingerprint is not a SHA-256 fingerprint");
        }
        match (
            &self.agent_url,
            &self.agent_fingerprint,
            &self.agent_token_file,
        ) {
            (None, None, None) => {}
            (Some(_), Some(f), Some(_)) => {
                if f.parse::<Fingerprint>().is_err() {
                    return bad("agent_fingerprint is not a SHA-256 fingerprint");
                }
            }
            _ => return bad("agent_url, agent_fingerprint and agent_token_file go together"),
        }
        match Url::parse(&format!("https://{}", self.api)) {
            Ok(u) if u.path() == "/" && u.host_str().is_some() && u.query().is_none() => Ok(()),
            _ => bad("api must be host:port"),
        }
    }

    /// The command line's agent options, or else the config's.
    fn agent(&self, given: &AgentArgs) -> AgentArgs {
        let mut a = given.clone();
        if a.agent_url.is_none() && a.agent_fingerprint.is_none() && a.agent_token_file.is_none() {
            a.agent_url = self.agent_url.clone();
            a.agent_fingerprint = self.agent_fingerprint.clone();
            a.agent_token_file = self.agent_token_file.clone();
        }
        a
    }

    /// The token, read now from its 0600 file; never kept past the client.
    fn token(&self) -> Result<ApiToken, CtlError> {
        let text = concord_config::read_private(&self.token_secret_file)
            .map_err(|e| CtlError::Config(e.to_string()))?;
        let t = text.trim();
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_graphic()) || t.contains('=') {
            return Err(CtlError::Config(
                "the token secret file must hold only the secret".into(),
            ));
        }
        let (user, id) =
            ApiToken::parse_full_id(&self.token_id).map_err(|e| CtlError::Config(e.to_string()))?;
        Ok(ApiToken::new(user, id, Secret::new(t)))
    }

    async fn connect(&self) -> Result<HttpPveClient, CtlError> {
        let cfg = |e: &dyn std::fmt::Display| CtlError::Config(sanitize(&e.to_string()));
        let fp: Fingerprint = self.fingerprint.parse().map_err(|e| cfg(&e))?;
        let url = Url::parse(&format!("https://{}", self.api)).map_err(|e| cfg(&e))?;
        let client = HttpPveClient::new(url, self.token()?, fp, Duration::from_secs(30))
            .map_err(|e| cfg(&e))?;
        let nodes = client.nodes().await.map_err(|e| cfg(&e))?;
        if !nodes.iter().any(|n| n.node == self.node) {
            return Err(CtlError::Config(format!(
                "the host at {} does not report a node named {}",
                sanitize(&self.api),
                sanitize(&self.node)
            )));
        }
        Ok(client)
    }
}

/// The host to act on and the options for it, from `--target` or `--harness`.
/// Every update command reads the node from its config; a `--node` that
/// disagrees means the operator has the wrong file in hand, so refuse.
fn check_node(given: Option<&str>, named: &str) -> Result<(), CtlError> {
    match given {
        Some(n) if n != named => Err(CtlError::Config(format!(
            "--node {} is not the node the config names ({})",
            sanitize(n),
            sanitize(named)
        ))),
        _ => Ok(()),
    }
}

/// The operator's bind classes, each source in the one spelling Concord
/// records: `--config-bind /x/` and `--config-bind /x` name the same bind,
/// whichever of the two the guest's config was typed with.
fn bind_classes(bulk: &[String], config: &[String]) -> Vec<(String, BindClass)> {
    let named = |b: &String| concord_core::agent::bind_source(b).to_string();
    bulk.iter()
        .map(|b| (named(b), BindClass::Bulk))
        .chain(config.iter().map(|b| (named(b), BindClass::Configuration)))
        .collect()
}

async fn update_target(a: &UpdateArgs) -> Result<(Box<dyn PveApi>, UpdateOptions), CtlError> {
    let cfg = |e: &dyn std::fmt::Display| CtlError::Config(sanitize(&e.to_string()));
    if let Some(path) = &a.target_file {
        let t = TargetConfig::load(path)?;
        check_node(a.node.as_deref(), &t.node)?;
        let scratch = t.scratch_vmid_first..=t.scratch_vmid_last;
        if scratch.contains(&a.vmid) {
            return Err(CtlError::Config(format!(
                "guest {} is inside the scratch VMID range",
                a.vmid
            )));
        }
        let (record, journal_dir) = a.local()?;
        let mut o = UpdateOptions::new(&t.node, a.vmid, journal_dir, record);
        o.template_storage = a
            .template_storage
            .clone()
            .unwrap_or(t.template_storage.clone());
        o.scratch_vmids = scratch;
        o.scratch_pool = Some(t.pool.clone());
        o.backup_storage = t.backup_storage.clone();
        o.platform = Some(
            t.platform
                .parse()
                .map_err(|e: concord_oci::ReferenceError| CtlError::Config(e.to_string()))?,
        );
        o.agent = host_agent(&t.agent(&a.agent))?;
        return Ok((Box::new(t.connect().await?), o));
    }
    let Some(path) = &a.harness else {
        return Err(CtlError::Config("give --target or --harness".into()));
    };
    let h = concord_harness::HarnessConfig::load(path).map_err(|e| cfg(&e))?;
    check_node(a.node.as_deref(), &h.endpoint)?;
    let (record, journal_dir) = a.local()?;
    let mut o = UpdateOptions::new(&h.endpoint, a.vmid, journal_dir, record);
    o.template_storage = match &a.template_storage {
        Some(s) => s.clone(),
        None => h
            .storages
            .first()
            .cloned()
            .ok_or_else(|| CtlError::Config("the harness config names no storage".into()))?,
    };
    o.template_prefix = h.name_prefix.clone();
    o.backup_storage = h.storages.first().cloned();
    o.scratch_vmids = h.vmid_first..=h.vmid_last;
    o.scratch_pool = Some(h.pool.clone());
    o.agent = host_agent(&a.agent)?;
    let api = concord_harness::connect(&h).await.map_err(|e| cfg(&e))?;
    Ok((Box::new(api), o))
}

/// The update token sees a guest only through its pool, and cannot put one
/// there: PUT /pools needs Pool.Allocate on the pool and VM.Allocate (or
/// Permissions.Modify) on /vms/{vmid} (pve-access-control API2/Pool.pm,
/// RPCEnvironment::check_perm_modify), and a guest outside the pool gives the
/// token nothing on its /vms path. Granting that would widen the token to every
/// guest, so root adds it, once, and this says how.
///
/// Membership is read from the pool itself, `GET /pools?poolid=P`, which needs
/// Pool.Audit on /pool/P (API2/Pool.pm index). Seeing the guest is no proof:
/// VM.Audit on it can come from other ACLs, groups or pools. A token made
/// before the update role carried Pool.Audit gets a 403, and `deploy.sh
/// --enroll` adds that privilege.
async fn require_in_pool(api: &dyn PveApi, vmid: u32, pool: &str) -> Result<(), CtlError> {
    let pools = match api
        .request(
            concord_pve::Method::Get,
            "/pools",
            &[("poolid", pool.to_string())],
        )
        .await
    {
        Ok(v) => v,
        Err(concord_pve::PveError::Http { status: 403, .. }) => {
            return Err(CtlError::Refused(
                "oci adopt".into(),
                sanitize_lines(&[
                    format!("the update token cannot read the members of pool {pool} (it has no Pool.Audit there, as a token made before Concord gave it that privilege)."),
                    "Add it as root, once: on the host, in the release directory, run".into(),
                    "  sudo bash ./deploy.sh --enroll".into(),
                    "which adds Pool.Audit to the ConcordUpdate role and replaces no token; then adopt again.".into(),
                ]),
            ))
        }
        Err(e) => return Err(CtlError::Config(sanitize(&format!("reading pool {pool}: {e}")))),
    };
    let in_pool = pools
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p.get("poolid").and_then(Value::as_str) == Some(pool))
        .filter_map(|p| p.get("members").and_then(Value::as_array))
        .flatten()
        .any(|m| m.get("vmid").and_then(Value::as_u64) == Some(u64::from(vmid)));
    if in_pool {
        return Ok(());
    }
    Err(CtlError::Refused(
        "oci adopt".into(),
        sanitize_lines(&[
            format!("guest {vmid} is not in pool {pool}, so the update token cannot update it (or there is no guest {vmid} on this host)."),
            "Putting a guest in the pool needs root, once: on the host, in the release directory, run".into(),
            format!("  sudo bash ./deploy.sh --enroll --add-guest {vmid}"),
            "then adopt again.".into(),
        ]),
    ))
}

fn adoption_text(node: &str, vmid: u32, a: &update::Adoption, by_digest: bool) -> String {
    let i = &a.image;
    let mut l = vec![
        format!(
            "{node}/{vmid}: {}",
            if a.recorded {
                "recorded"
            } else {
                "would record"
            }
        ),
        format!("  reference        {}", i.reference),
        format!("  platform digest  {}", i.platform_digest),
        format!("  config digest    {}", i.config_digest),
    ];
    if let Some(r) = &a.replaces {
        l.push(format!(
            "  replaces         {} ({})",
            r.platform_digest, r.reference
        ));
    }
    l.extend(a.warnings.iter().map(|w| format!("warning: {w}")));
    if !a.recorded {
        if !by_digest {
            l.push("PVE does not keep the digest a container was created from: this is what the reference resolves to now. If the tag has moved since the guest was created, the record is wrong and the first update compares against the wrong image.".into());
        }
        l.push("Run again with --yes to record it.".into());
    }
    sanitize_lines(&l)
}

fn outcome_text(o: &Outcome) -> String {
    let lines = match o {
        Outcome::Verified {
            park_key,
            old_volid,
            new_volid,
            backup,
            notes,
        } => {
            let mut l = vec![
                format!("updated: rootfs is now {new_volid}"),
                match backup {
                    Some(b) => format!("backup {b} kept (Concord never deletes it)"),
                    None => "no backup recorded for this update".into(),
                },
                format!("old root volume {old_volid} parked as {park_key}; run `oci commit` to free it or `oci rollback` to go back"),
            ];
            l.extend(notes.iter().cloned());
            l
        }
        Outcome::Undone(n) => [vec!["undone".to_string()], n.clone()].concat(),
        Outcome::RolledBack(n) => [vec!["rolled back".to_string()], n.clone()].concat(),
        Outcome::Committed { freed, backup } => {
            let mut l = vec![format!("committed: {freed} freed")];
            l.extend(
                backup
                    .iter()
                    .map(|b| format!("backup {b} kept; Concord never deletes it")),
            );
            l
        }
        Outcome::AwaitingCommit {
            park_key,
            old_volid,
        } => {
            vec![format!(
                "verified, awaiting commit: old root volume {old_volid} is parked as {park_key}"
            )]
        }
    };
    sanitize_lines(&lines)
}

async fn update_cmd(cmd: &OciCommand) -> Result<String, CtlError> {
    let (OciCommand::Update { target, .. }
    | OciCommand::Commit { target }
    | OciCommand::Rollback { target }
    | OciCommand::Recover { target }
    | OciCommand::DiscardParked { target, .. }
    | OciCommand::Adopt { target, .. }) = cmd
    else {
        return Err(CtlError::Config("not an update command".into()));
    };
    let (api, mut o) = update_target(target).await?;
    let api = api.as_ref();
    let fetch = ReqwestFetch::new().map_err(|e| CtlError::Config(sanitize(&e.to_string())))?;
    let resolver = RegistryClient::new(Box::new(fetch));
    let fail = |e: UpdateError| match e.not_supported() {
        Some(ns) => CtlError::Refused("oci update".into(), sanitize(&ns.to_string())),
        None => CtlError::Config(sanitize(&e.to_string())),
    };
    let out = match cmd {
        OciCommand::Update {
            dry_run,
            to,
            backup_storage,
            reuse_backup_hours,
            backup_max_age_hours,
            bulk_bind,
            config_bind,
            accept_image_defaults,
            force_rollback,
            ..
        } => {
            if let Some(r) = to {
                o.reference =
                    Some(r.parse().map_err(|e: concord_oci::ReferenceError| {
                        CtlError::Config(e.to_string())
                    })?);
            }
            if let Some(s) = backup_storage {
                if !ident(s) {
                    return Err(CtlError::Config(
                        "--backup-storage must be a plain name".into(),
                    ));
                }
                o.backup_storage = Some(s.clone());
            }
            if backup_max_age_hours.is_some() {
                eprintln!("concordctl: --backup-max-age-hours is deprecated; it now means --reuse-backup-hours (the update takes its own backup otherwise)");
            }
            o.reuse_backup = reuse_backup_hours
                .or(*backup_max_age_hours)
                .map(|h| Duration::from_secs(h.saturating_mul(3600)));
            o.progress = Some(update::Progress(std::sync::Arc::new(|m: &str| {
                eprintln!("{}", sanitize(m))
            })));
            o.binds = bind_classes(bulk_bind, config_bind);
            o.accept_image_defaults = *accept_image_defaults;
            o.faults.fail_verify = *force_rollback;
            if *dry_run {
                let plan = update::preflight(api, &resolver, &o).await.map_err(fail)?;
                return Ok(sanitize_lines(&plan.summary()));
            }
            update::run(api, &resolver, &o).await
        }
        OciCommand::Adopt {
            reference,
            digest,
            yes,
            ..
        } => {
            let mut r: ImageRef = reference
                .parse()
                .map_err(|e: concord_oci::ReferenceError| CtlError::Config(e.to_string()))?;
            if let Some(d) = digest {
                let d: concord_oci::Digest = d
                    .parse()
                    .map_err(|e: concord_oci::ReferenceError| CtlError::Config(e.to_string()))?;
                if r.digest.as_ref().is_some_and(|x| *x != d) {
                    return Err(CtlError::Config(
                        "the reference carries another digest than --digest".into(),
                    ));
                }
                r.digest = Some(d);
            }
            if target.target_file.is_some() {
                if let Some(pool) = &o.scratch_pool {
                    require_in_pool(api, o.vmid, pool).await?;
                }
            }
            let a = update::adopt(api, &resolver, &o, &r, *yes)
                .await
                .map_err(fail)?;
            return Ok(adoption_text(&o.node, o.vmid, &a, r.digest.is_some()));
        }
        OciCommand::DiscardParked { yes, .. } => {
            let notes = update::discard_parked(api, &o, *yes).await.map_err(fail)?;
            return Ok(sanitize_lines(&notes));
        }
        OciCommand::Commit { .. } => update::commit(api, &resolver, &o).await,
        OciCommand::Rollback { .. } => update::rollback(api, &resolver, &o).await,
        _ => update::recover(api, &resolver, &o).await,
    }
    .map_err(fail)?;
    Ok(outcome_text(&out))
}

async fn oci(cmd: &OciCommand, json: bool) -> Result<String, CtlError> {
    match cmd {
        OciCommand::Update { .. }
        | OciCommand::Commit { .. }
        | OciCommand::Rollback { .. }
        | OciCommand::Recover { .. }
        | OciCommand::DiscardParked { .. }
        | OciCommand::Adopt { .. } => update_cmd(cmd).await,
        OciCommand::Import { .. }
        | OciCommand::Job { .. }
        | OciCommand::Status { record: None, .. } => Err(CtlError::Config(
            "this command goes to the Concord server".into(),
        )),
        OciCommand::Status {
            record: Some(record),
            platform,
        } => {
            let store = RecordStore::open(record)
                .map_err(|e| CtlError::Config(sanitize(&e.to_string())))?;
            let platform: Platform = platform
                .parse()
                .map_err(|e: concord_oci::ReferenceError| CtlError::Config(e.to_string()))?;
            let fetch =
                ReqwestFetch::new().map_err(|e| CtlError::Config(sanitize(&e.to_string())))?;
            let rows =
                update::status_all(&store, &RegistryClient::new(Box::new(fetch)), &platform).await;
            Ok(status_text(&rows, json))
        }
        OciCommand::Resolve {
            reference,
            platform,
            show_env,
        } => {
            let r = resolve_ref(reference, platform).await?;
            if json {
                return Ok(escape_json(&format!("{:#}", resolved_json(&r, *show_env))));
            }
            let env = match &r.config.env {
                None => "-".to_string(),
                Some(e) => sanitize(
                    &e.iter()
                        .map(|v| env_line(v, *show_env))
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
            };
            let none = |s: &str| {
                if s.is_empty() {
                    "-".to_string()
                } else {
                    sanitize(s)
                }
            };
            Ok(table(
                &["FIELD", "VALUE"],
                vec![
                    vec!["reference".into(), r.reference.to_string()],
                    vec!["platform".into(), r.platform.to_string()],
                    vec![
                        "index digest".into(),
                        r.index_digest
                            .as_ref()
                            .map_or("-".into(), ToString::to_string),
                    ],
                    vec!["platform digest".into(), r.platform_digest.to_string()],
                    vec!["config digest".into(), r.config_digest.to_string()],
                    vec!["user".into(), none(&r.config.user)],
                    vec!["working dir".into(), none(&r.config.working_dir)],
                    vec!["stop signal".into(), none(&r.config.stop_signal)],
                    vec!["env".into(), env],
                    vec!["entrypoint".into(), list(&r.config.entrypoint)],
                    vec!["cmd".into(), list(&r.config.cmd)],
                ],
            ))
        }
        OciCommand::Check {
            record,
            vmid,
            node,
            reference,
            platform,
        } => {
            let store = RecordStore::open(record)
                .map_err(|e| CtlError::Config(sanitize(&e.to_string())))?;
            let r = resolve_ref(reference, platform).await?;
            let status = update_available(store.get(node, *vmid), &r);
            if json {
                let (state, from, to) = match &status {
                    UpdateStatus::NotAdopted => ("not-adopted", None, None),
                    UpdateStatus::UpToDate => ("up-to-date", None, None),
                    UpdateStatus::Available { from, to } => (
                        "update-available",
                        Some(from.to_string()),
                        Some(to.to_string()),
                    ),
                    UpdateStatus::DifferentReference => ("different-reference", None, None),
                };
                return Ok(escape_json(&format!(
                    "{:#}",
                    serde_json::json!({
                        "node": node,
                        "vmid": vmid,
                        "reference": r.reference.to_string(),
                        "status": state,
                        "platform_digest": r.platform_digest.to_string(),
                        "from": from,
                        "to": to,
                    })
                )));
            }
            let who = format!("{}/{vmid}", sanitize(node));
            Ok(match status {
                UpdateStatus::NotAdopted => format!(
                    "{who}: not adopted; Concord has no record of its image and will not guess one"
                ),
                UpdateStatus::UpToDate => format!("{who}: up to date ({})", r.platform_digest),
                UpdateStatus::Available { from, to } => {
                    format!("{who}: update available, {from} -> {to}")
                }
                UpdateStatus::DifferentReference => format!(
                    "{who}: recorded for another reference than {}; nothing compared",
                    r.reference
                ),
            })
        }
    }
}

fn status_text(rows: &[update::GuestStatus], json: bool) -> String {
    let word = |s: &Result<UpdateStatus, String>| match s {
        Ok(UpdateStatus::NotAdopted) => "not-adopted".to_string(),
        Ok(UpdateStatus::UpToDate) => "up-to-date".to_string(),
        Ok(UpdateStatus::Available { to, .. }) => format!("update-available {to}"),
        Ok(UpdateStatus::DifferentReference) => "different-reference".to_string(),
        Err(e) => format!("unknown: {e}"),
    };
    if json {
        let v: Vec<Value> = rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "node": r.node,
                    "vmid": r.vmid,
                    "reference": r.image.reference,
                    "platform_digest": r.image.platform_digest.to_string(),
                    "status": word(&r.status),
                })
            })
            .collect();
        return escape_json(&format!("{:#}", Value::Array(v)));
    }
    if rows.is_empty() {
        return "no adopted guests".into();
    }
    table(
        &["GUEST", "REFERENCE", "RECORDED", "STATUS"],
        rows.iter()
            .map(|r| {
                vec![
                    sanitize(&format!("{}/{}", r.node, r.vmid)),
                    sanitize(&r.image.reference),
                    r.image.platform_digest.to_string(),
                    sanitize(&word(&r.status)),
                ]
            })
            .collect(),
    )
}

fn read_json(path: &Path) -> Result<Value, CtlError> {
    let config = |e: String| CtlError::Config(sanitize(&format!("{}: {e}", path.display())));
    let text = Zeroizing::new(std::fs::read(path).map_err(|e| config(e.to_string()))?);
    // Only the position: serde's message can quote the text.
    serde_json::from_slice(&text).map_err(|e| {
        config(format!(
            "not JSON (line {}, column {})",
            e.line(),
            e.column()
        ))
    })
}

fn read_layout(file: &Path, pending: Option<&Path>, env_visible: bool) -> Result<Layout, CtlError> {
    let config = read_json(file)?;
    let pending = pending.map(read_json).transpose()?;
    Layout::parse(ConfigSource {
        config: &config,
        pending: pending.as_ref(),
        env: if env_visible {
            EnvVisibility::Established
        } else {
            EnvVisibility::Unknown
        },
    })
    .map_err(|r| {
        let reasons: Vec<String> = r
            .reasons()
            .iter()
            .map(|r| sanitize(&format!("  {r}")))
            .collect();
        CtlError::Refused(sanitize(&file.display().to_string()), reasons.join("\n"))
    })
}

/// Key, class and option names of everything carried. Never a value: any of
/// them may hold a credential.
fn layout_rows(l: &Layout) -> Vec<[String; 3]> {
    let names = |p: &Property| {
        let names: Vec<&str> = p.options().iter().map(|o| o.name).collect();
        names.join(",")
    };
    let row = |key: String, class: &str, options: String| [key, class.to_string(), options];
    let mut rows = Vec::new();
    for m in l.mounts() {
        let class = match m.source {
            MountSource::Volume(_) => "storage volume: preserve",
            MountSource::Bind(_) => "bind mount: declare again",
            MountSource::Device(_) => "device: declare again",
        };
        rows.push(row(m.slot.key(), class, names(&m.property)));
    }
    for (i, p) in l.nets() {
        rows.push(row(format!("net{i}"), "network", names(p)));
    }
    for (i, p) in l.devs() {
        rows.push(row(format!("dev{i}"), "passthrough", names(p)));
    }
    for (i, _) in l.unused() {
        rows.push(row(
            format!("unused{i}"),
            "unused volume: preserve",
            String::new(),
        ));
    }
    for (i, r) in l.raw_lxc().iter().enumerate() {
        rows.push(row(format!("lxc[{i}]"), "raw line", r.key.clone()));
    }
    for key in l.keys() {
        if l.setting(&key).is_some() {
            rows.push(row(key, "setting", String::new()));
        } else if key == "features" {
            rows.push(row(
                key,
                "setting",
                l.features().map(names).unwrap_or_default(),
            ));
        }
    }
    for c in l.image_candidates() {
        let key = match c {
            ImageCandidate::Entrypoint(_) => "entrypoint".to_string(),
            ImageCandidate::Env(_) => "env".to_string(),
            ImageCandidate::Cmode(_) => "cmode".to_string(),
            ImageCandidate::HostManaged { net, .. } => format!("net{net}"),
            ImageCandidate::Lxc(i, _) => format!("lxc[{i}]"),
        };
        rows.push(row(key, "image-derived candidate", String::new()));
    }
    if l.parent().is_some() {
        rows.push(row(
            "parent".into(),
            "has snapshots: not carried",
            String::new(),
        ));
    }
    rows
}

fn layout_table(l: &Layout) -> String {
    table(
        &["KEY", "CLASS", "OPTIONS"],
        layout_rows(l)
            .into_iter()
            .map(|r| r.iter().map(|c| sanitize(c)).collect())
            .collect(),
    )
}

fn layout_json(l: &Layout) -> Value {
    layout_rows(l)
        .into_iter()
        .map(|[key, class, options]| serde_json::json!({"key": key, "class": class, "options": options}))
        .collect()
}

fn encode_segment(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            let _ = write!(o, "%{b:02X}");
        }
    }
    o
}

fn opt(s: &Option<String>) -> String {
    s.as_deref().map_or("-".into(), sanitize)
}

fn mem_mib(v: Option<u64>) -> String {
    v.map_or("-".into(), |b| format!("{}M", b / (1024 * 1024)))
}

/// Left-aligned columns, widths from the data.
fn table(header: &[&str], rows: Vec<Vec<String>>) -> String {
    let mut w: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for r in &rows {
        for (i, c) in r.iter().enumerate() {
            w[i] = w[i].max(c.chars().count());
        }
    }
    let line = |cells: Vec<String>| -> String {
        let mut s = String::new();
        for (i, c) in cells.iter().enumerate() {
            let _ = write!(s, "{c:<width$}  ", width = w[i]);
        }
        s.trim_end().to_string()
    };
    let mut lines = vec![line(header.iter().map(|h| h.to_string()).collect())];
    lines.extend(rows.into_iter().map(line));
    lines.join("\n")
}

fn guest_rows(rows: &[(String, &Guest)]) -> String {
    table(
        &[
            "HOST", "VMID", "KIND", "NAME", "STATUS", "CPUS", "MEM", "MAXMEM", "TAGS", "NOTE",
        ],
        rows.iter()
            .map(|(host, g)| {
                let mut note = Vec::new();
                if g.stale {
                    note.push("stale");
                }
                if g.template {
                    note.push("template");
                }
                if g.detail_error.is_some() {
                    note.push("detail-error");
                }
                vec![
                    sanitize(host),
                    g.vmid.to_string(),
                    format!("{:?}", g.kind).to_lowercase(),
                    opt(&g.name),
                    sanitize(&g.status),
                    g.cpus.map_or("-".into(), |c| c.to_string()),
                    mem_mib(g.mem),
                    mem_mib(g.maxmem),
                    if g.tags.is_empty() {
                        "-".into()
                    } else {
                        sanitize(&g.tags.join(","))
                    },
                    note.join(","),
                ]
            })
            .collect(),
    )
}

fn host_table(hosts: &[HostSummary]) -> String {
    table(
        &[
            "HOST", "KIND", "NODE", "STATUS", "ARCH", "VERSION", "GUESTS", "STALE", "ERROR",
        ],
        hosts
            .iter()
            .map(|h| {
                vec![
                    sanitize(&h.name),
                    h.kind.to_string(),
                    opt(&h.node),
                    format!("{:?}", h.status).to_lowercase(),
                    opt(&h.arch),
                    opt(&h.pve_version),
                    h.guest_count.to_string(),
                    h.stale_guests.to_string(),
                    opt(&h.error),
                ]
            })
            .collect(),
    )
}

fn conflicts_text(c: &[Conflict]) -> String {
    c.iter()
        .map(|c| {
            format!(
                "\nCONFLICT: vmid {} exists on {}",
                c.vmid,
                sanitize(&c.hosts.join(", "))
            )
        })
        .collect()
}

#[derive(Deserialize)]
struct HostsBody {
    hosts: Vec<HostSummary>,
    conflicts: Vec<Conflict>,
}

#[derive(Deserialize)]
struct GuestsBody {
    guests: Vec<GuestRow>,
}

#[derive(Deserialize)]
struct GuestRow {
    host: String,
    #[serde(flatten)]
    guest: Guest,
}

fn render(cmd: &Command, body: Value) -> Result<String, CtlError> {
    Ok(match cmd {
        // Handled without the server.
        Command::Layout { .. }
        | Command::Oci(_)
        | Command::Agent(_)
        | Command::Pin(_)
        | Command::Pressure(_)
        | Command::Migrate(_)
        | Command::Enrol(_)
        | Command::Lease(_)
        | Command::Appliance(_) => return Err(CtlError::Decode("no response".into())),
        Command::Version => body
            .get("version")
            .and_then(Value::as_str)
            .map(sanitize)
            .ok_or_else(|| CtlError::Decode("no version field".into()))?,
        Command::Hosts => {
            let b: HostsBody = decode(body)?;
            host_table(&b.hosts) + &conflicts_text(&b.conflicts)
        }
        Command::Guests { .. } => {
            let b: GuestsBody = decode(body)?;
            let rows: Vec<(String, &Guest)> = b
                .guests
                .iter()
                .map(|r| (r.host.clone(), &r.guest))
                .collect();
            guest_rows(&rows)
        }
        Command::Guest { .. } => {
            let r: GuestRow = decode(body)?;
            let mut s = guest_rows(&[(r.host.clone(), &r.guest)]);
            if let Some(e) = &r.guest.detail_error {
                let _ = write!(s, "\ndetail error: {}", sanitize(e));
            }
            if r.guest.config_from_agent {
                s.push_str(
                    "\nconfiguration read by the host agent: Proxmox refuses it to read-only tokens when the container sets environment variables.",
                );
            } else if r.guest.config_restricted {
                s.push_str(
                    "\nconfiguration hidden: Proxmox refuses it to read-only tokens when the container sets environment variables.",
                );
            }
            if let Some(c) = &r.guest.config {
                s.push_str("\nconfig:");
                for (k, v) in c {
                    let _ = write!(s, "\n  {}: {}", sanitize(k), sanitize(&v.to_string()));
                }
            }
            if !r.guest.config_omitted.is_empty() {
                // Said out loud, so a missing key is not read as an unset one.
                let keys = r.guest.config_omitted.join(", ");
                let _ = write!(s, "\nwithheld config: {}", sanitize(&keys));
            }
            s
        }
        Command::Estate => {
            let e: EstateSnapshot = decode(body)?;
            let summaries: Vec<HostSummary> = e.hosts.iter().map(|h| h.summary()).collect();
            let rows: Vec<(String, &Guest)> = e
                .hosts
                .iter()
                .flat_map(|h| h.guests.iter().map(move |g| (h.name.clone(), g)))
                .collect();
            format!(
                "cycle {} at {}\n\n{}\n\n{}{}",
                e.cycle,
                e.taken_at,
                host_table(&summaries),
                guest_rows(&rows),
                conflicts_text(&e.conflicts)
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use concord_pve::MockPve;

    #[test]
    fn agent_report_and_path_arguments() {
        let base = ["concordctl", "agent"];
        let parse = |extra: &[&str]| Cli::try_parse_from(base.iter().chain(extra));
        let Command::Agent(AgentCommand::Path { vmid, mp, .. }) = parse(&[
            "path",
            "--vmid",
            "181",
            "--mp",
            "mp3",
            "--agent-url",
            "https://x:8017",
        ])
        .unwrap()
        .command
        else {
            panic!()
        };
        assert_eq!((vmid, mp), (181, 3));
        for bad in ["mp", "3", "mp03", "mp256", "mp-1", "rootfs", "mp1x"] {
            assert!(
                parse(&["path", "--vmid", "181", "--mp", bad]).is_err(),
                "{bad}"
            );
        }
        assert!(parse(&["path", "--vmid", "181"]).is_err());
        assert!(parse(&["path", "--vmid", "181", "--mp", "mp0"]).is_ok());
        let cli = parse(&["report", "--json"]).unwrap();
        assert!(cli.json && matches!(cli.command, Command::Agent(AgentCommand::Report { .. })));
    }

    #[test]
    fn agent_text_output() {
        let p = concord_core::agent::PathCheck {
            exists: true,
            path: "/srv/a\x1b".into(),
            is_dir: true,
            fs_type: Some("zfs".into()),
        };
        assert_eq!(
            path_text(181, 0, &p),
            "guest 181 mp0: /srv/a? exists (directory, zfs)"
        );
        let gone = concord_core::agent::PathCheck {
            exists: false,
            is_dir: false,
            fs_type: None,
            ..p
        };
        assert!(path_text(181, 1, &gone).contains("does not exist"));
    }

    #[test]
    fn agent_binds_json_is_valid_json() {
        // `agent binds` once ran pretty JSON through `sanitize`, which turned
        // every newline into `?`; it now uses `pretty`, as the other commands.
        let v = serde_json::json!({"vmid": 181, "binds": [{"source": "/srv/a\x1b"}]});
        let out = pretty(&v).unwrap();
        assert!(out.contains('\n') && !out.contains('?'));
        let back: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(back["vmid"], 181);
    }

    #[test]
    fn sanitize_removes_control_characters() {
        assert_eq!(sanitize("a\x1b[31mb\nc"), "a?[31mb?c");
    }

    #[test]
    fn sanitize_removes_bidi_overrides() {
        assert_eq!(sanitize("a\u{202e}b"), "a?b");
    }

    #[test]
    fn json_escapes_c1_and_bidi_but_stays_valid() {
        let v = serde_json::json!({"name": "a\u{9b}b\u{202e}c"});
        let out = escape_json(&serde_json::to_string_pretty(&v).unwrap());
        assert!(!out.contains('\u{9b}') && !out.contains('\u{202e}'));
        let back: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(back, v);
    }

    #[tokio::test]
    async fn layout_shows_classes_and_no_values() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        let pending = dir.path().join("pending.json");
        std::fs::write(
            &file,
            r#"{"arch":"amd64","digest":"d","ostype":"debian",
                "rootfs":"SECRETst:SECRETvol,size=8G","mp0":"/SECRETbind,mp=/SECRETtarget",
                "env":"A=SECRETenv","description":"SECRETnote","features":"nesting=1",
                "lxc":[["lxc.init.cwd","/SECRETlxc"]]}"#,
        )
        .unwrap();
        std::fs::write(&pending, r#"[{"key":"digest","value":"d"}]"#).unwrap();
        let args = |tail: &[&str]| {
            let mut a = vec!["concordctl", "layout", "--file", file.to_str().unwrap()];
            a.extend(tail);
            Cli::parse_from(a)
        };
        let p = pending.to_str().unwrap();
        for tail in [vec![], vec!["--json"]] {
            let mut out = Vec::new();
            let mut full = vec!["--pending", p, "--env-visible"];
            full.extend(tail);
            run(&args(&full), &mut out).await.unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(!text.contains("SECRET"), "{text}");
            for shown in ["bind mount", "storage volume", "image-derived", "nesting"] {
                assert!(text.contains(shown), "{text}");
            }
        }
        let mut out = Vec::new();
        let e = run(&args(&[]), &mut out).await.unwrap_err().to_string();
        assert!(out.is_empty());
        assert!(
            e.contains("VM.Config.Options") && e.contains("pending"),
            "{e}"
        );
        std::fs::write(&file, r#"{"a": SECRET}"#).unwrap();
        let e = run(&args(&[]), &mut out).await.unwrap_err().to_string();
        assert!(e.contains("line 1") && !e.contains("SECRET"), "{e}");
    }

    #[test]
    fn env_values_are_hidden_unless_asked() {
        assert_eq!(env_line("TOKEN=hunter2", false), "TOKEN=<hidden, 7 bytes>");
        assert_eq!(env_line("TOKEN=hunter2", true), "TOKEN=hunter2");
        assert_eq!(env_line("junk", false), "<hidden>");
    }

    #[tokio::test]
    async fn oci_rejects_bad_input_without_echoing_it() {
        let err = oci(
            &OciCommand::Resolve {
                reference: "Bad\u{1b}[31mRef".into(),
                platform: "linux/amd64".into(),
                show_env: false,
            },
            false,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(!err.contains('\u{1b}') && !err.contains("Bad"), "{err}");
    }

    #[test]
    fn segments_are_encoded() {
        assert_eq!(encode_segment("a/b ../c"), "a%2Fb%20..%2Fc");
    }

    fn target_file(dir: &Path, extra: &str) -> PathBuf {
        let secret = dir.join("secret");
        std::fs::write(&secret, "00000000-0000-4000-8000-000000000000\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        let p = dir.join("target.toml");
        std::fs::write(
            &p,
            format!(
                "node = \"node1\"\napi = \"192.0.2.10:8006\"\nfingerprint = \"00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\"\ntoken_id = \"user1@pve!token-1\"\ntoken_secret_file = \"{}\"\nscratch_vmid_first = 9180\nscratch_vmid_last = 9189\ntemplate_storage = \"local\"\npool = \"concord-update\"\nplatform = \"linux/amd64\"\n{extra}",
                secret.display()
            ),
        )
        .unwrap();
        p
    }

    #[test]
    fn target_config_names_the_backup_storage_and_flags_override_it() {
        let d = tempfile::tempdir().unwrap();
        let t = TargetConfig::load(&target_file(d.path(), "")).unwrap();
        assert_eq!(t.backup_storage, None);
        let t = TargetConfig::load(&target_file(d.path(), "backup_storage = \"bk1\"\n")).unwrap();
        assert_eq!(t.backup_storage.as_deref(), Some("bk1"));
        assert!(TargetConfig::load(&target_file(d.path(), "backup_storage = \"a b\"\n")).is_err());

        let base = [
            "concordctl",
            "oci",
            "update",
            "--target",
            "t.toml",
            "--record",
            "r",
            "--journal-dir",
            "j",
            "--vmid",
            "120",
        ];
        let parse = |extra: &[&str]| {
            let argv: Vec<&str> = base.iter().chain(extra).copied().collect();
            Cli::try_parse_from(argv)
        };
        let Command::Oci(OciCommand::Update {
            backup_storage,
            reuse_backup_hours,
            backup_max_age_hours,
            ..
        }) = parse(&["--backup-storage", "bk2", "--reuse-backup-hours", "168"])
            .unwrap()
            .command
        else {
            panic!()
        };
        assert_eq!(
            (
                backup_storage.as_deref(),
                reuse_backup_hours,
                backup_max_age_hours
            ),
            (Some("bk2"), Some(168), None)
        );
        // No default: without either flag every update takes a backup.
        let Command::Oci(OciCommand::Update {
            reuse_backup_hours,
            backup_max_age_hours,
            ..
        }) = parse(&[]).unwrap().command
        else {
            panic!()
        };
        assert_eq!((reuse_backup_hours, backup_max_age_hours), (None, None));
        assert!(parse(&["--backup-max-age-hours", "24"]).is_ok());
        assert!(parse(&["--backup-max-age-hours", "24", "--reuse-backup-hours", "1"]).is_err());
    }

    #[test]
    fn target_config_is_checked_and_its_secret_kept_private() {
        let d = tempfile::tempdir().unwrap();
        let p = target_file(d.path(), "");
        let t = TargetConfig::load(&p).unwrap();
        assert_eq!(t.node, "node1");
        t.token().unwrap();
        // A wider mode is refused, and so is a full id=secret line.
        use std::os::unix::fs::PermissionsExt;
        let secret = d.path().join("secret");
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(t.token().is_err());
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&secret, "user1@pve!token-1=x").unwrap();
        assert!(t.token().is_err());
        assert!(TargetConfig::load(&target_file(d.path(), "extra = 1\n")).is_err());
        for (from, to) in [
            ("9189", "9179"),
            ("9189", "9300"),
            ("\"local\"", "\"../x\""),
            ("192.0.2.10:8006", "192.0.2.10:8006/x"),
            ("user1@pve!token-1", "user1"),
            ("linux/amd64", "linux/s390x"),
            ("linux/amd64", "linux/arm64/v8"),
            ("platform = \"linux/amd64\"", ""),
        ] {
            let p = target_file(d.path(), "");
            let text = std::fs::read_to_string(&p).unwrap().replacen(from, to, 1);
            std::fs::write(&p, text).unwrap();
            assert!(TargetConfig::load(&p).is_err(), "{from} -> {to}");
        }
    }

    #[test]
    fn the_target_config_may_name_the_agent_but_only_whole() {
        let d = tempfile::tempdir().unwrap();
        let fp = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F";
        let all = format!("agent_url = \"https://127.0.0.1:8017\"\nagent_fingerprint = \"{fp}\"\nagent_token_file = \"/x/agent.token\"\n");
        let t = TargetConfig::load(&target_file(d.path(), &all)).unwrap();
        let none = AgentArgs {
            agent_url: None,
            agent_fingerprint: None,
            agent_token_file: None,
            agent_timeout_secs: 60,
        };
        let a = t.agent(&none);
        assert_eq!(a.agent_url.as_deref(), Some("https://127.0.0.1:8017"));
        assert_eq!(a.agent_token_file, Some(PathBuf::from("/x/agent.token")));
        // Options on the command line win, as a whole.
        let given = AgentArgs {
            agent_url: Some("https://192.0.2.10:8017".into()),
            ..none.clone()
        };
        assert_eq!(
            t.agent(&given).agent_url.as_deref(),
            Some("https://192.0.2.10:8017")
        );
        assert_eq!(t.agent(&given).agent_token_file, None);
        let part = all.lines().take(2).collect::<Vec<_>>().join("\n") + "\n";
        assert!(TargetConfig::load(&target_file(d.path(), &part)).is_err());
        let badfp = all.replace(fp, "00:01");
        assert!(TargetConfig::load(&target_file(d.path(), &badfp)).is_err());
    }

    // GET /pools?poolid=P as the update token answered on a PVE 9.2 node
    // (names and IDs replaced): with Pool.Audit on the pool, with the guest
    // in it and with the pool empty.
    const POOLS_MEMBER: &str = include_str!("fixtures/pools_member.json");
    const POOLS_EMPTY: &str = include_str!("fixtures/pools_empty.json");

    fn pools(body: &str) -> MockPve {
        MockPve::new().on(
            concord_pve::Method::Get,
            "/pools",
            serde_json::from_str(body).unwrap(),
        )
    }

    #[tokio::test]
    async fn adopt_requires_the_guest_in_the_pool_as_pve_lists_it() {
        let api = pools(POOLS_MEMBER);
        require_in_pool(&api, 120, "concord-update").await.unwrap();
        assert_eq!(
            api.calls()[0].params,
            vec![("poolid".to_string(), "concord-update".to_string())]
        );
        // A guest in another pool or none, or no guest at all, is not in it;
        // nor is any guest when the pool PVE answers for is another one.
        for (api, vmid) in [
            (pools(POOLS_MEMBER), 121),
            (pools(POOLS_EMPTY), 120),
            (pools(&POOLS_MEMBER.replace("concord-update", "other")), 120),
        ] {
            match require_in_pool(&api, vmid, "concord-update").await {
                Err(CtlError::Refused(_, why)) => {
                    assert!(
                        why.contains(&format!("deploy.sh --enroll --add-guest {vmid}")),
                        "{why}"
                    );
                }
                other => panic!("{vmid}: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn adopt_names_the_top_up_when_the_token_cannot_read_the_pool() {
        // As PVE answers a token whose role on the pool lacks Pool.Audit.
        let api = MockPve::new().on_err(
            concord_pve::Method::Get,
            "/pools",
            concord_pve::PveError::Http {
                status: 403,
                message: "Permission check failed (/pool/concord-update, Pool.Audit)\n".into(),
                errors: None,
            },
        );
        match require_in_pool(&api, 120, "concord-update").await {
            Err(CtlError::Refused(_, why)) => {
                assert!(why.contains("sudo bash ./deploy.sh --enroll\n"), "{why}");
                assert!(!why.contains("--add-guest"), "{why}");
            }
            other => panic!("{other:?}"),
        }
        // Anything else is reported as it is, with no command to run.
        let api = MockPve::new().on_err(
            concord_pve::Method::Get,
            "/pools",
            concord_pve::PveError::Timeout,
        );
        assert!(matches!(
            require_in_pool(&api, 120, "concord-update").await,
            Err(CtlError::Config(_))
        ));
    }

    #[test]
    fn update_takes_exactly_one_of_target_and_harness() {
        let base = [
            "concordctl",
            "oci",
            "update",
            "--record",
            "r",
            "--journal-dir",
            "j",
            "--vmid",
            "120",
        ];
        let with = |extra: &[&str]| Cli::try_parse_from(base.iter().chain(extra));
        assert!(with(&["--target", "t.toml"]).is_ok());
        assert!(with(&["--harness", "h.toml"]).is_ok());
        assert!(with(&[]).is_err());
        assert!(with(&["--target", "t.toml", "--harness", "h.toml"]).is_err());
    }

    #[test]
    fn bind_sources_are_named_without_trailing_slashes() {
        let cli = Cli::try_parse_from([
            "concordctl",
            "oci",
            "update",
            "--record",
            "r",
            "--journal-dir",
            "j",
            "--vmid",
            "120",
            "--target",
            "t.toml",
            "--config-bind",
            "/srv/conf/",
            "--bulk-bind",
            "/srv/media//",
            "--config-bind",
            "/srv/other",
        ])
        .unwrap();
        let Command::Oci(OciCommand::Update {
            bulk_bind,
            config_bind,
            ..
        }) = cli.command
        else {
            panic!("not an update")
        };
        assert_eq!(
            bind_classes(&bulk_bind, &config_bind),
            [
                ("/srv/media".to_string(), BindClass::Bulk),
                ("/srv/conf".to_string(), BindClass::Configuration),
                ("/srv/other".to_string(), BindClass::Configuration),
            ]
        );
    }

    #[tokio::test]
    async fn update_refuses_a_guest_in_the_scratch_range() {
        let d = tempfile::tempdir().unwrap();
        let a = UpdateArgs {
            target_file: Some(target_file(d.path(), "")),
            harness: None,
            host: None,
            detach: false,
            record: Some(d.path().join("r.json")),
            journal_dir: Some(d.path().into()),
            vmid: 9181,
            node: None,
            template_storage: None,
            agent: AgentArgs {
                agent_url: None,
                agent_fingerprint: None,
                agent_token_file: None,
                agent_timeout_secs: 3600,
            },
        };
        let e = update_target(&a).await.err().unwrap();
        assert!(e.to_string().contains("scratch VMID range"), "{e}");
    }

    #[tokio::test]
    async fn every_update_command_takes_node_only_as_a_cross_check() {
        // adopt and update parse --node alike, and both accept it left out.
        for cmd in ["update", "adopt", "commit", "rollback", "recover"] {
            let mut argv = vec![
                "concordctl",
                "oci",
                cmd,
                "--target",
                "t.toml",
                "--record",
                "r",
                "--journal-dir",
                "j",
                "--vmid",
                "120",
            ];
            if cmd == "adopt" {
                argv.push("nginx:1");
            }
            assert!(Cli::try_parse_from(&argv).is_ok(), "{cmd} without --node");
            argv.extend(["--node", "node1"]);
            assert!(Cli::try_parse_from(&argv).is_ok(), "{cmd} with --node");
        }
        let d = tempfile::tempdir().unwrap();
        let a = UpdateArgs {
            target_file: Some(target_file(d.path(), "")),
            harness: None,
            host: None,
            detach: false,
            record: Some(d.path().join("r.json")),
            journal_dir: Some(d.path().into()),
            vmid: 120,
            node: Some("node2".into()),
            template_storage: None,
            agent: AgentArgs {
                agent_url: None,
                agent_fingerprint: None,
                agent_token_file: None,
                agent_timeout_secs: 3600,
            },
        };
        let e = update_target(&a).await.err().unwrap();
        assert!(
            e.to_string().contains("is not the node the config names"),
            "{e}"
        );
        assert!(check_node(Some("node1"), "node1").is_ok());
        assert!(check_node(None, "node1").is_ok());
    }
}
