//! `concord-agent`: `init` writes the config, certificate and token hash;
//! `serve` runs the API (the systemd unit's command); `fingerprint` prints
//! the certificate's SHA-256 for callers to pin.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use concord_agent::auth::{hash_token, hex, new_token, Auth};
use concord_agent::config::{Config, DEFAULT_PATH};
use concord_agent::guest::PveHost;
use concord_agent::hostfacts::HostFactsSource;
use concord_agent::http::{router, serve, App};
use concord_agent::store::Store;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};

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
    Init {
        #[arg(long)]
        rotate_token: bool,
        /// Name or address for the certificate (repeatable). Callers pin
        /// the fingerprint, so this is for people reading the certificate.
        #[arg(long)]
        name: Vec<String>,
    },
    /// Prints the certificate's SHA-256, as callers pin it.
    Fingerprint,
    /// Serves the API.
    Serve,
}

fn write_new(path: &Path, data: &[u8], mode: u32) -> anyhow::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .with_context(|| path.display().to_string())?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn fingerprint(cert: &Path) -> anyhow::Result<String> {
    let der = CertificateDer::pem_file_iter(cert)
        .with_context(|| cert.display().to_string())?
        .next()
        .context("no certificate in the PEM file")??;
    let d = Sha256::digest(der.as_ref());
    Ok(d.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}

fn init(path: &Path, rotate: bool, names: Vec<String>) -> anyhow::Result<()> {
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
    if !c.cert.exists() || !c.key.exists() {
        if c.cert.exists() != c.key.exists() {
            bail!("only one of the certificate and key exists; remove it and run init again");
        }
        let names = if names.is_empty() {
            vec!["concord-agent".to_string()]
        } else {
            names
        };
        let made = rcgen::generate_simple_self_signed(names)?;
        write_new(&c.key, made.key_pair.serialize_pem().as_bytes(), 0o600)?;
        write_new(&c.cert, made.cert.pem().as_bytes(), 0o644)?;
    }
    let mut out = format!("fingerprint {}\n", fingerprint(&c.cert)?);
    if rotate || !c.token_hash.exists() {
        let token = new_token()?;
        let tmp = c.token_hash.with_extension("new");
        let _ = std::fs::remove_file(&tmp);
        write_new(
            &tmp,
            format!("{}\n", hex(&hash_token(&token))).as_bytes(),
            0o600,
        )?;
        std::fs::rename(&tmp, &c.token_hash)?;
        out.push_str(&format!("token {token}\n"));
    }
    std::io::stdout().write_all(out.as_bytes())?;
    Ok(())
}

async fn run(path: &Path) -> anyhow::Result<()> {
    let c = Config::load(path)?;
    let auth = Auth::from_hex(
        &std::fs::read_to_string(&c.token_hash)
            .with_context(|| c.token_hash.display().to_string())?,
    )?;
    let certs = CertificateDer::pem_file_iter(&c.cert)
        .with_context(|| c.cert.display().to_string())?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&c.key).with_context(|| c.key.display().to_string())?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&c.store)?;
    let store = Store::new(
        c.store.clone(),
        c.cp.clone(),
        c.margin_bytes,
        Box::new(PveHost::new(c.lxc_config_dir.clone(), c.pct.clone())),
    );
    store.recover_locks();
    let app = router(App {
        store: Arc::new(store),
        auth: Arc::new(auth),
        facts: Arc::new(HostFactsSource::new(c.required_modules.clone())),
    });
    let listener = tokio::net::TcpListener::bind(c.listen).await?;
    tracing::info!(version = concord_core::VERSION, listen = %c.listen, store = %c.store.display(), allow = ?c.allow, "concord-agent serving");
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        r = serve(listener, tokio_rustls::TlsAcceptor::from(Arc::new(tls)), app, c.allow.clone()) => r,
        _ = term.recv() => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init { rotate_token, name } => init(&cli.config, rotate_token, name),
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
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(run(&cli.config))
        }
    }
}
