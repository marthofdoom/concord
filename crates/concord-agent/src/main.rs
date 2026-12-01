//! `concord-agent`: `init` writes the config, certificate and token hash;
//! `serve` runs the API (the systemd unit's command); `fingerprint` prints
//! the certificate's SHA-256 for callers to pin.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use concord_agent::auth::{hash_token, hex, new_token, parse_hashes, Auth, MAX_TOKENS};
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

/// Replaces the hash file by renaming a complete one over it: the running
/// agent reads it again on its next request.
fn write_hashes(path: &Path, hashes: &[[u8; 32]]) -> anyhow::Result<()> {
    let tmp = path.with_extension("new");
    let _ = std::fs::remove_file(&tmp);
    let text: String = hashes.iter().map(|h| format!("{}\n", hex(h))).collect();
    write_new(&tmp, text.as_bytes(), 0o600)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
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
    // A rotation replaces every token, so it never reads the file: that is
    // the repair for one the running agent cannot read either (it then
    // refuses every token). The other operations keep some of what is there,
    // which a broken file cannot tell them.
    let have = if matches!(op, TokenOp::Rotate) || !c.token_hash.exists() {
        Vec::new()
    } else {
        std::fs::read_to_string(&c.token_hash)
            .map_err(anyhow::Error::from)
            .and_then(|t| parse_hashes(&t))
            .with_context(|| {
                format!(
                    "{} cannot be read as token hashes; `concord-agent init --rotate-token` replaces it with one new token (whatever holds an old one must then be given the new)",
                    c.token_hash.display()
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
                    c.token_hash.display()
                );
            }
            let token = new_token()?;
            keep.push(hash_token(&token));
            write_hashes(&c.token_hash, &keep)?;
            out.push_str(&format!("token {token}\n"));
        }
        TokenOp::KeepOnly(h) => {
            if !have.contains(&h) {
                bail!("the agent has no token with that hash; nothing retired");
            }
            if have.len() > 1 {
                write_hashes(&c.token_hash, &[h])?;
            }
        }
        TokenOp::Drop(h) => {
            if have.contains(&h) {
                let left: Vec<_> = have.into_iter().filter(|x| *x != h).collect();
                if left.is_empty() {
                    bail!("that is the agent's only token; not retiring it");
                }
                write_hashes(&c.token_hash, &left)?;
            }
        }
    }
    std::io::stdout().write_all(out.as_bytes())?;
    Ok(())
}

async fn run(path: &Path) -> anyhow::Result<()> {
    let c = Config::load(path)?;
    let auth = Auth::from_file(&c.token_hash)?;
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
        Cmd::Init {
            rotate_token,
            add_token,
            keep_token,
            drop_token,
            name,
        } => {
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
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(run(&cli.config))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
