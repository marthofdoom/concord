//! `concord-agent`: `init` writes the config, certificate and token hash;
//! `serve` runs the API (the systemd unit's command); `fingerprint` prints
//! the certificate's SHA-256 for callers to pin.

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand, ValueEnum};
use concord_agent::appliance::board::BoardProfile;
use concord_agent::appliance::bootctl::BootctlCli;
use concord_agent::appliance::guests::{clk_tck, LxcBackend};
use concord_agent::appliance::health::{
    evaluate, load_identity, loopback_health, HealthWriter, HostProbe, RECHECK,
};
use concord_agent::appliance::http::{router as appliance_router, ApplianceApp, Parts};
use concord_agent::appliance::init::{init as appliance_init, ApplianceInit, TokenKind};
use concord_agent::appliance::node::hostname;
use concord_agent::appliance::status::{
    router as status_router, serve as serve_status, Limits, StatusPage,
};
use concord_agent::appliance::sys::SysRoot;
use concord_agent::appliance::zfs::ZfsCli;
use concord_agent::auth::{hash_token, new_token, parse_hashes, Auth, RoleAuth, MAX_TOKENS};
use concord_agent::config::{Config, Role, DEFAULT_PATH};
use concord_agent::guest::PveHost;
use concord_agent::hostfacts::HostFactsSource;
use concord_agent::http::{router, serve, Admit, App};
use concord_agent::migration::{self, Migrations, PveTools, OBSERVE_EVERY};
use concord_agent::runner::{CommandRunner, SystemRunner};
use concord_agent::setup::{
    cert_sha256, colon_hex, ensure_certificate, fingerprint, write_hashes, write_new,
};
use concord_agent::store::Store;

#[derive(Parser)]
#[command(version = concord_core::VERSION, about = "Concord's host agent")]
struct Cli {
    #[arg(long, default_value = DEFAULT_PATH)]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Writes what is missing: config, certificate and key, token hash.
    /// Prints the fingerprint, and the token when one was made. An existing
    /// token is never shown again; `--rotate-token` makes a new one.
    ///
    /// With `--role appliance` it enrols an island appliance instead: the
    /// board makes its certificate and its ZFS hostid, and stores the hashes
    /// of the two tokens the controller made. No token is made or shown.
    Init(Box<InitArgs>),
    /// Prints the certificate's SHA-256, as callers pin it.
    Fingerprint,
    /// Serves the API.
    Serve,
}

#[derive(clap::Args)]
struct InitArgs {
    /// What this agent is. Without it, an existing config keeps its
    /// role and a new one is a PVE host's.
    #[arg(long, value_enum)]
    role: Option<RoleArg>,
    /// Appliance: the SHA-256 (hex) of the inventory token.
    #[arg(long, value_name = "SHA256")]
    inventory_hash: Option<String>,
    /// Appliance: the SHA-256 (hex) of the action token.
    #[arg(long, value_name = "SHA256")]
    action_hash: Option<String>,
    /// Appliance: replaces one role's token hash with `--hash`.
    #[arg(long, value_enum, value_name = "TOKEN", requires = "hash")]
    rotate: Option<TokenArg>,
    /// Appliance: the new hash for `--rotate`.
    #[arg(long, value_name = "SHA256", requires = "rotate")]
    hash: Option<String>,
    /// Appliance: an address a controller calls from (repeatable). The
    /// board refuses every other caller, and every caller when none is
    /// given.
    #[arg(long, value_name = "ADDR")]
    allow: Vec<IpAddr>,
    /// Appliance: the address to listen on.
    #[arg(long, value_name = "ADDR:PORT")]
    listen: Option<SocketAddr>,
    /// Replaces every token with a new one, without reading the old
    /// ones: the repair for a hash file the agent cannot read.
    #[arg(long, group = "tok")]
    rotate_token: bool,
    /// Makes a new token and keeps the ones there are, so that whatever
    /// holds an old one goes on working until it is retired.
    #[arg(long, group = "tok")]
    add_token: bool,
    /// Keeps only the token with this SHA-256 (hex): the others are
    /// retired once its holder has it.
    #[arg(long, group = "tok", value_name = "SHA256")]
    keep_token: Option<String>,
    /// Retires the token with this SHA-256 (hex), when others are left:
    /// a token added for a handover that did not happen.
    #[arg(long, group = "tok", value_name = "SHA256")]
    drop_token: Option<String>,
    /// Name or address for the certificate (repeatable). Callers pin
    /// the fingerprint, so this is for people reading the certificate.
    #[arg(long)]
    name: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RoleArg {
    Pve,
    Appliance,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TokenArg {
    Inventory,
    Action,
}

/// What `init` does to the token hashes.
enum TokenOp {
    /// A first token when there is none.
    Keep,
    Rotate,
    Add,
    KeepOnly([u8; 32]),
    Drop([u8; 32]),
}

fn one_hash(s: &str) -> anyhow::Result<[u8; 32]> {
    match parse_hashes(s)?.as_slice() {
        [h] => Ok(*h),
        _ => bail!("give one token hash"),
    }
}

fn init(path: &Path, op: TokenOp, names: Vec<String>) -> anyhow::Result<()> {
    let dir = path.parent().context("the config path has no directory")?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    if !path.exists() {
        let c = Config::defaults(dir);
        write_new(path, toml::to_string(&c)?.as_bytes(), 0o600)?;
    }
    let c = Config::load(path)?;
    if c.role != Role::Pve {
        bail!(
            "{} is an appliance's config; its tokens are set with --inventory-hash, --action-hash and --rotate",
            path.display()
        );
    }
    let token_hash = c.pve_token_hash()?;
    ensure_certificate(&c.cert, &c.key, names)?;
    let mut out = format!("fingerprint {}\n", fingerprint(&c.cert)?);
    // A rotation replaces every token, so it never reads the file: that is
    // the repair for one the running agent cannot read either (it then
    // refuses every token). The other operations keep some of what is there,
    // which a broken file cannot tell them.
    let have = if matches!(op, TokenOp::Rotate) || !token_hash.exists() {
        Vec::new()
    } else {
        std::fs::read_to_string(token_hash)
            .map_err(anyhow::Error::from)
            .and_then(|t| parse_hashes(&t))
            .with_context(|| {
                format!(
                    "{} cannot be read as token hashes; `concord-agent init --rotate-token` replaces it with one new token (whatever holds an old one must then be given the new)",
                    token_hash.display()
                )
            })?
    };
    match op {
        TokenOp::Keep if !have.is_empty() => {}
        TokenOp::Keep | TokenOp::Rotate | TokenOp::Add => {
            let mut keep = if matches!(op, TokenOp::Add) {
                have
            } else {
                Vec::new()
            };
            if keep.len() >= MAX_TOKENS {
                bail!(
                    "{} holds {MAX_TOKENS} tokens already; retire some first (--keep-token)",
                    token_hash.display()
                );
            }
            let token = new_token()?;
            keep.push(hash_token(&token));
            write_hashes(token_hash, &keep)?;
            out.push_str(&format!("token {token}\n"));
        }
        TokenOp::KeepOnly(h) => {
            if !have.contains(&h) {
                bail!("the agent has no token with that hash; nothing retired");
            }
            if have.len() > 1 {
                write_hashes(token_hash, &[h])?;
            }
        }
        TokenOp::Drop(h) => {
            if have.contains(&h) {
                let left: Vec<_> = have.into_iter().filter(|x| *x != h).collect();
                if left.is_empty() {
                    bail!("that is the agent's only token; not retiring it");
                }
                write_hashes(token_hash, &left)?;
            }
        }
    }
    std::io::stdout().write_all(out.as_bytes())?;
    Ok(())
}

fn tls_config(c: &Config) -> anyhow::Result<rustls::ServerConfig> {
    let (certs, key) = load_identity(&c.cert, &c.key).map_err(anyhow::Error::msg)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?)
}

/// Runs `serving` until it ends or the process is told to stop.
async fn until_stopped(
    serving: impl std::future::Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        r = serving => r,
        _ = term.recv() => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

async fn run(path: &Path) -> anyhow::Result<()> {
    let c = Config::load(path)?;
    match c.role {
        Role::Pve => run_pve(c).await,
        Role::Appliance => run_appliance(path, c).await,
    }
}

/// The appliance role: the node API on the real backends, and the health gate beside it.
async fn run_appliance(path: &Path, c: Config) -> anyhow::Result<()> {
    let a = c.appliance()?.clone();
    let tls = tls_config(&c)?;
    let cert_sha256 = cert_sha256(&c.cert)?;
    let profile = BoardProfile::load(&a.board_profile).map_err(anyhow::Error::msg)?;
    let runner: Arc<dyn CommandRunner> = Arc::new(SystemRunner);
    let sys = SysRoot::host();
    let auth = Arc::new(RoleAuth::from_files(&a.inventory_hash, &a.action_hash));
    if let Err(e) = auth.loaded() {
        // Not a reason to stay down: the daemon then answers 401 to everything, and the health
        // gate does not pass, so a trial of this image is not confirmed.
        tracing::error!(error = %e, "token hashes not loaded; every request but /v1/health is refused");
    }
    if c.allow.is_empty() {
        tracing::warn!("the allow list is empty; no caller but the board itself is let in");
    }
    let health = Arc::new(HealthWriter::new(a.healthy_file.clone()));
    let app = ApplianceApp::new(Parts {
        auth: auth.clone(),
        node: hostname(),
        fingerprint: colon_hex(&cert_sha256),
        profile: Arc::new(profile),
        facts: Arc::new(HostFactsSource::new(Vec::new())),
        sys: sys.clone(),
        state_mount: a.state_mount.clone(),
        state_dir: a.state_dir.clone(),
        rootfs: "/".into(),
        guests: Arc::new(LxcBackend {
            runner: runner.clone(),
            guests_dir: a.state_dir.join("guests"),
            lxc_path: a.lxc_path.clone(),
            cgroup_root: a.cgroup_root.clone(),
            lxc_info: a.lxc_bin_dir.join("lxc-info"),
            sys: sys.clone(),
            clk_tck: clk_tck(),
        }),
        zfs: Arc::new(ZfsCli {
            runner: runner.clone(),
            zpool: a.zpool.clone(),
            zfs: a.zfs.clone(),
            sys: sys.clone(),
        }),
        bootctl: Arc::new(BootctlCli {
            runner: runner.clone(),
            bootctl: a.bootctl.clone(),
            systemctl: a.systemctl.clone(),
            confirm_unit: a.boot_confirm_unit.clone(),
        }),
        health: health.clone(),
    });
    // The status page reads through the same backends as the API; it is on by default for this
    // role and off only when the config says so.
    let status_page = c.status_addr().map(|_| StatusPage::new(app.clone()));
    let listener = tokio::net::TcpListener::bind(c.listen).await?;
    // The port the kernel gave, when the config asked for any.
    let listen = listener.local_addr()?;
    // A page that was asked for and cannot be bound stops the daemon, as the API's own bind
    // does: a trial of an image whose page is not up is not confirmed.
    let status_listener = match c.status_addr() {
        Some(a) => Some(
            tokio::net::TcpListener::bind(a)
                .await
                .with_context(|| format!("status_listen: cannot bind {a}"))?,
        ),
        None => None,
    };
    tracing::info!(version = concord_core::VERSION, role = "appliance", %listen, status = ?status_listener.as_ref().and_then(|l| l.local_addr().ok()), allow = ?c.allow, "concord-agent serving");
    let probe = Arc::new(HostProbe {
        config_path: path.to_path_buf(),
        cfg: a,
        sys,
        runner,
        auth,
    });
    let alert_page = status_page.clone();
    let gate = async move {
        loop {
            let loopback = loopback_health(listen, cert_sha256).await;
            let p = probe.clone();
            match tokio::task::spawn_blocking(move || evaluate(p.as_ref(), loopback)).await {
                Ok(checks) => health.record(checks),
                Err(e) => tracing::error!(error = %e, "the health checks did not run"),
            }
            // Gives the status page's alerts their start time even when nobody is looking at it.
            if let Some(page) = alert_page.clone() {
                let _ = tokio::task::spawn_blocking(move || page.body()).await;
            }
            tokio::time::sleep(RECHECK).await;
        }
    };
    let serving = serve(
        listener,
        tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
        appliance_router(app),
        Admit::ListedOnly(c.allow.clone()),
    );
    let status_serving = async {
        match (status_listener, status_page) {
            (Some(l), Some(page)) => serve_status(l, status_router(page), Limits::default()).await,
            _ => std::future::pending().await,
        }
    };
    until_stopped(async {
        tokio::select! {
            r = serving => r,
            r = status_serving => r,
            () = gate => Ok(()),
        }
    })
    .await
}

async fn run_pve(c: Config) -> anyhow::Result<()> {
    let auth = Auth::from_file(c.pve_token_hash()?)?;
    let tls = tls_config(&c)?;
    let store_dir = c.pve_store()?.to_path_buf();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&store_dir)?;
    let store = Store::new(
        store_dir.clone(),
        c.cp.clone(),
        c.margin_bytes,
        Box::new(PveHost::new(c.lxc_config_dir.clone(), c.pct.clone())),
    );
    store.recover_locks();
    let moves = Arc::new(Migrations::new(
        store_dir.clone(),
        Box::new(PveTools::new(c.lxc_config_dir.clone(), c.pct.clone())),
        migration::Limits {
            shared_roots: c.shared_roots.clone(),
            record_ttl: std::time::Duration::from_secs(c.move_record_ttl_secs),
        },
    ));
    // An arrival is put on record, and a record past its time ended, without
    // waiting for the server to ask about the move again.
    let watched = moves.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(OBSERVE_EVERY);
        loop {
            tick.tick().await;
            let m = watched.clone();
            match tokio::task::spawn_blocking(move || m.observe()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "cannot look at the open migration records")
                }
                Err(e) => tracing::warn!(error = %e, "looking at the migration records failed"),
            }
        }
    });
    let app = router(App {
        store: Arc::new(store),
        auth: Arc::new(auth),
        facts: Arc::new(HostFactsSource::new(c.required_modules.clone())),
        moves: Some(moves),
    });
    let listener = tokio::net::TcpListener::bind(c.listen).await?;
    tracing::info!(version = concord_core::VERSION, listen = %c.listen, store = %store_dir.display(), allow = ?c.allow, "concord-agent serving");
    until_stopped(serve(
        listener,
        tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
        app,
        Admit::AnyIfEmpty(c.allow.clone()),
    ))
    .await
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init(args) => {
            let InitArgs {
                role,
                inventory_hash,
                action_hash,
                rotate,
                hash,
                allow,
                listen,
                rotate_token,
                add_token,
                keep_token,
                drop_token,
                name,
            } = *args;
            // An existing config keeps its role unless told otherwise, so a
            // rotation on a board needs no --role.
            let existing = cli
                .config
                .exists()
                .then(|| Config::load(&cli.config).map(|c| c.role))
                .transpose()?;
            let appliance = match (role, existing) {
                (Some(RoleArg::Appliance), _) => true,
                (Some(RoleArg::Pve), _) => false,
                (None, r) => r == Some(Role::Appliance),
            };
            let pve_flags =
                rotate_token || add_token || keep_token.is_some() || drop_token.is_some();
            let appliance_flags = inventory_hash.is_some()
                || action_hash.is_some()
                || rotate.is_some()
                || !allow.is_empty()
                || listen.is_some();
            if appliance {
                if pve_flags {
                    bail!("--rotate-token, --add-token, --keep-token and --drop-token are for the pve role; an appliance's tokens are made by the controller (--inventory-hash, --action-hash, --rotate)");
                }
                let rotate = rotate.zip(hash).map(|(k, h)| {
                    let kind = match k {
                        TokenArg::Inventory => TokenKind::Inventory,
                        TokenArg::Action => TokenKind::Action,
                    };
                    (kind, h)
                });
                let out = appliance_init(
                    &cli.config,
                    ApplianceInit {
                        inventory_hash,
                        action_hash,
                        rotate,
                        allow,
                        listen,
                        names: name,
                    },
                    &SystemRunner,
                )?;
                std::io::stdout().write_all(out.as_bytes())?;
                return Ok(());
            }
            if appliance_flags {
                bail!("--inventory-hash, --action-hash, --rotate, --allow and --listen are for --role appliance");
            }
            let op = if rotate_token {
                TokenOp::Rotate
            } else if add_token {
                TokenOp::Add
            } else if let Some(h) = keep_token {
                TokenOp::KeepOnly(one_hash(&h)?)
            } else if let Some(h) = drop_token {
                TokenOp::Drop(one_hash(&h)?)
            } else {
                TokenOp::Keep
            };
            init(&cli.config, op, name)
        }
        Cmd::Fingerprint => {
            let c = Config::load(&cli.config)?;
            println!("{}", fingerprint(&c.cert)?);
            Ok(())
        }
        Cmd::Serve => {
            // journald adds its own timestamps and shows no colours.
            tracing_subscriber::fmt()
                .with_ansi(false)
                .without_time()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "info".into()),
                )
                .init();
            let mut rt = tokio::runtime::Builder::new_multi_thread();
            // An appliance has two small cores and 40 MiB for this daemon: a thread per core,
            // and a bound on the threads that wait on host tools.
            if Config::load(&cli.config)?.role == Role::Appliance {
                rt.worker_threads(2).max_blocking_threads(16);
            }
            rt.enable_all().build()?.block_on(run(&cli.config))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use concord_agent::auth::hex;

    fn hashes(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("token.sha256")).unwrap()
    }

    #[test]
    fn a_broken_hash_file_is_replaced_by_a_rotation_and_refused_by_the_rest() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("agent.toml");
        init(&cfg, TokenOp::Keep, Vec::new()).unwrap();
        let first = hashes(d.path());
        let h = one_hash(first.trim()).unwrap();

        // Truncated in the middle of a line: neither the agent nor these
        // operations can tell which tokens it held.
        std::fs::write(d.path().join("token.sha256"), &first[..20]).unwrap();
        for op in [
            TokenOp::Keep,
            TokenOp::Add,
            TokenOp::KeepOnly(h),
            TokenOp::Drop(h),
        ] {
            let e = format!("{:#}", init(&cfg, op, Vec::new()).unwrap_err());
            assert!(e.contains("--rotate-token"), "{e}");
        }
        assert_eq!(hashes(d.path()), first[..20]);

        init(&cfg, TokenOp::Rotate, Vec::new()).unwrap();
        let after = parse_hashes(&hashes(d.path())).unwrap();
        assert_eq!(after.len(), 1);
        assert_ne!(after[0], h);

        // More hashes than the agent takes is as unreadable to it.
        let many: String = (0..=MAX_TOKENS)
            .map(|i| format!("{}\n", hex(&[i as u8; 32])))
            .collect();
        std::fs::write(d.path().join("token.sha256"), many).unwrap();
        assert!(init(&cfg, TokenOp::Add, Vec::new()).is_err());
        init(&cfg, TokenOp::Rotate, Vec::new()).unwrap();
        assert_eq!(parse_hashes(&hashes(d.path())).unwrap().len(), 1);

        // Unreadable (here a directory where the file should be): a rotation
        // cannot rename over it either, and says so instead of going on.
        std::fs::remove_file(d.path().join("token.sha256")).unwrap();
        std::fs::create_dir(d.path().join("token.sha256")).unwrap();
        let e = format!("{:#}", init(&cfg, TokenOp::Add, Vec::new()).unwrap_err());
        assert!(e.contains("--rotate-token"), "{e}");
    }
}
