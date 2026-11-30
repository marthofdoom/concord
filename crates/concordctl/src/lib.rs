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
use concord_pve::{pinned_client_config, Fingerprint};
use serde::Deserialize;
use serde_json::Value;
use url::{Host, Url};
use zeroize::Zeroizing;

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
        /// The image record file (a stand-in until the state store exists).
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
    /// old root volume stays parked until `commit`. Talks to one PVE host
    /// directly, confined by a harness config: going through the Concord
    /// server is not built yet.
    Update {
        #[command(flatten)]
        target: UpdateArgs,
        /// Check everything and print the plan; change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Follow this reference instead of the recorded one (a new tag).
        #[arg(long)]
        to: Option<String>,
        /// The newest backup of the guest may be at most this many hours old.
        #[arg(long, default_value_t = 24)]
        backup_max_age_hours: u64,
        /// A bind mount source that holds bulk data (repeatable).
        #[arg(long)]
        bulk_bind: Vec<String>,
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
    /// A harness config (TOML): the endpoint, its pin, token file, scratch
    /// VMIDs, storages, pool and name prefix. Every write is confined to it.
    #[arg(long)]
    pub harness: PathBuf,
    /// The image record file (a stand-in until the state store exists).
    #[arg(long)]
    pub record: PathBuf,
    /// Where update journals live; must survive a crash of this process.
    #[arg(long)]
    pub journal_dir: PathBuf,
    #[arg(long)]
    pub vmid: u32,
    /// The storage templates are pulled to; default the first scratch storage.
    #[arg(long)]
    pub template_storage: Option<String>,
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
        .timeout(Duration::from_secs(30));
    if let Some(pin) = pin {
        let tls = pinned_client_config(pin).map_err(|e| CtlError::Config(e.to_string()))?;
        builder = builder.use_preconfigured_tls(tls).https_only(true);
    } else {
        // reqwest builds a TLS client even for http, and wants a provider.
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    let client = builder.build().map_err(connect_err)?;
    let url = format!("{}{path}", base.as_str().trim_end_matches('/'));
    let mut req = client.get(&url);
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
        Command::Oci(cmd) => {
            let text = oci(cmd, cli.json).await?;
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

fn update_options(
    a: &UpdateArgs,
    h: &concord_harness::HarnessConfig,
) -> Result<UpdateOptions, CtlError> {
    let mut o = UpdateOptions::new(&h.endpoint, a.vmid, a.journal_dir.clone(), a.record.clone());
    o.template_storage = match &a.template_storage {
        Some(s) => s.clone(),
        None => h
            .storages
            .first()
            .cloned()
            .ok_or_else(|| CtlError::Config("the harness config names no storage".into()))?,
    };
    o.template_prefix = h.name_prefix.clone();
    o.scratch_vmids = h.vmid_first..=h.vmid_last;
    o.scratch_pool = Some(h.pool.clone());
    Ok(o)
}

fn outcome_text(o: &Outcome) -> String {
    let lines = match o {
        Outcome::Verified {
            park_key,
            old_volid,
            new_volid,
            notes,
        } => {
            let mut l = vec![
                format!("updated: rootfs is now {new_volid}"),
                format!("old root volume {old_volid} parked as {park_key}; run `oci commit` to free it or `oci rollback` to go back"),
            ];
            l.extend(notes.iter().cloned());
            l
        }
        Outcome::Undone(n) => [vec!["undone".to_string()], n.clone()].concat(),
        Outcome::RolledBack(n) => [vec!["rolled back".to_string()], n.clone()].concat(),
        Outcome::Committed { freed } => vec![format!("committed: {freed} freed")],
        Outcome::AwaitingCommit {
            park_key,
            old_volid,
        } => {
            vec![format!(
                "verified, awaiting commit: old root volume {old_volid} is parked as {park_key}"
            )]
        }
    };
    sanitize(&lines.join("\n"))
}

async fn update_cmd(cmd: &OciCommand) -> Result<String, CtlError> {
    let (OciCommand::Update { target, .. }
    | OciCommand::Commit { target }
    | OciCommand::Rollback { target }
    | OciCommand::Recover { target }
    | OciCommand::DiscardParked { target, .. }) = cmd
    else {
        return Err(CtlError::Config("not an update command".into()));
    };
    let h = concord_harness::HarnessConfig::load(&target.harness)
        .map_err(|e| CtlError::Config(sanitize(&e.to_string())))?;
    let mut o = update_options(target, &h)?;
    let api = concord_harness::connect(&h)
        .await
        .map_err(|e| CtlError::Config(sanitize(&e.to_string())))?;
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
            backup_max_age_hours,
            bulk_bind,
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
            o.backup_max_age = Duration::from_secs(backup_max_age_hours.saturating_mul(3600));
            o.binds = bulk_bind
                .iter()
                .map(|b| (b.clone(), BindClass::Bulk))
                .collect();
            o.accept_image_defaults = *accept_image_defaults;
            o.faults.fail_verify = *force_rollback;
            if *dry_run {
                let plan = update::preflight(&api, &resolver, &o).await.map_err(fail)?;
                return Ok(sanitize(&plan.summary().join("\n")));
            }
            update::run(&api, &resolver, &o).await
        }
        OciCommand::DiscardParked { yes, .. } => {
            let notes = update::discard_parked(&api, &o, *yes).await.map_err(fail)?;
            return Ok(sanitize(&notes.join("\n")));
        }
        OciCommand::Commit { .. } => update::commit(&api, &resolver, &o).await,
        OciCommand::Rollback { .. } => update::rollback(&api, &resolver, &o).await,
        _ => update::recover(&api, &resolver, &o).await,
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
        | OciCommand::DiscardParked { .. } => update_cmd(cmd).await,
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
            "HOST", "NODE", "STATUS", "VERSION", "GUESTS", "STALE", "ERROR",
        ],
        hosts
            .iter()
            .map(|h| {
                vec![
                    sanitize(&h.name),
                    opt(&h.node),
                    format!("{:?}", h.status).to_lowercase(),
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
        Command::Layout { .. } | Command::Oci(_) => {
            return Err(CtlError::Decode("no response".into()))
        }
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
            if r.guest.config_restricted {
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
}
