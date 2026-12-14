//! Concord's orchestrator. Runs in a container on a PVE host and serves the
//! API and web UI that stand in for a cluster's.
//!
//! The listener, health surface, login and read-only inventory are real; the
//! other subsystems land per `docs/ARCHITECTURE.md`.

use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use concord_config::{Config, Secrets};
use concord_inventory::{InventoryConfig, Poller};
use concord_server::agents::{AgentConfigs, AgentDirectory};
use concord_server::appliance::{self, ApplianceState};
use concord_server::cli::{self, Cli};
use concord_server::leases;
use concord_server::migrate::{self, MigrateState};
use concord_server::moves::Moves;
use concord_server::oci::{self, EnrolSetup, Oci, OciHost, Settings};
use concord_server::placement;
use concord_server::pressure;
use concord_server::serve::{self, Limits};
use concord_server::{guard_host, router_full, tls, AppState, Auth, AuthConfig};

/// Per PVE request. A dark host must fail well inside the host deadline, so
/// one powered-off machine delays the others' fresh data by seconds only.
const PVE_TIMEOUT: Duration = Duration::from_secs(5);

/// PVE holds a refusal back for three seconds, so this is not `PVE_TIMEOUT`.
const PVE_LOGIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound on one host's whole poll.
const HOST_DEADLINE: Duration = Duration::from_secs(20);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        // Under a supervisor the output goes to syslog, where colour codes are
        // noise.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let path = &cli.config;
    let config =
        Config::load(path).with_context(|| format!("loading config {}", path.display()))?;
    if let Some(command) = &cli.command {
        return cli::manage(command, &config.users_path(), &mut std::io::stdout());
    }
    let secrets = Secrets::load(&config).context("loading token secrets")?;
    let hosts = config.build_clients(&secrets, PVE_TIMEOUT)?;
    let mut oci_hosts = oci::hosts(&config, &secrets);
    let mut harness = None;
    if let Some(path) = &cli.update_harness {
        let h = concord_harness::HarnessConfig::load(path)?;
        confine(&config, &secrets, &mut oci_hosts, &h).await?;
        harness = Some(std::sync::Arc::new(h));
    }
    for (host, why) in oci::updates_off(&config, &oci_hosts) {
        tracing::warn!(%host, reason = %why, "OCI updates are off on this host");
    }
    oci::create_private_dir(&config.state_dir)?;
    let store = std::sync::Arc::new(
        concord_store::Store::open(&config.state_dir.join("concord.db"))
            .context("opening the state store")?,
    );
    // One lookup of every host's agent, configured or enrolled, for the sampler, the
    // migration preflight and the configs PVE refuses to the read-only token.
    let agents = std::sync::Arc::new(AgentDirectory::new(&config, &secrets, store.clone()));
    let sampler_hosts = pressure::hosts(&config, &agents, &hosts);
    // The appliances' own clients, which send the action token for the one write the console and
    // `concordctl` have: the acknowledgement of an alert.
    let appliance_clients = std::sync::Arc::new(appliance::clients(&config, &hosts));
    let migrate_hosts = std::sync::Arc::new(migrate::hosts(&config, &secrets, &agents)?);
    drop(secrets);

    let addr = config.listen;
    let tls = tls::setup(&config)?;
    match &tls {
        Some(t) => tracing::info!(fingerprint = %t.fingerprint, "serving HTTPS"),
        None => tracing::info!("serving plain HTTP, on loopback only"),
    }
    let mut auth = AuthConfig::new(config.users_path(), tls.is_some());
    auth.pve = config.build_root_logins(PVE_LOGIN_TIMEOUT)?;
    if !auth.pve.is_empty() {
        tracing::info!("root on any configured host may sign in (pve_root_login)");
    }
    let auth = Auth::new(auth)?;

    let (poller, inventory) = Poller::new(
        hosts,
        InventoryConfig {
            interval: config.poll_interval(),
            host_deadline: HOST_DEADLINE,
            ..InventoryConfig::default()
        },
    );
    let poller = tokio::spawn(
        poller
            .with_kinds(config.hosts.iter().map(|h| (h.name.clone(), h.kind)))
            .with_config_fallback(std::sync::Arc::new(AgentConfigs::new(agents.clone())))
            .run(),
    );

    let fetch = concord_oci::ReqwestFetch::new().context("registry client")?;
    let resolver = std::sync::Arc::new(concord_oci::RegistryClient::new(Box::new(fetch)));
    let mut settings = Settings::new(
        config.state_dir.join("oci-journal"),
        Duration::from_secs(config.oci_check_interval_secs),
    );
    settings.instance_id = leases::instance_id(&config.state_dir).context("instance id")?;
    let pins = placement::PlacementState {
        store: store.clone(),
        inventory: inventory.clone(),
    };
    let moves = MigrateState {
        store: store.clone(),
        inventory: inventory.clone(),
        hosts: migrate_hosts,
    };
    let _pin_sync = placement::spawn_sync(store.clone(), inventory.clone());
    // The pressure history is its own file and must never keep OCI updates
    // from starting: if it cannot be opened there is no history, not no Concord.
    let (_sampler, pressure_routes) = match concord_store::SampleStore::open(
        &config.state_dir.join("samples.db"),
        config.samples_max_mb.saturating_mul(1 << 20),
    ) {
        Ok(samples) => {
            let samples = std::sync::Arc::new(samples);
            let tasks = pressure::Sampler::new(
                sampler_hosts,
                inventory.clone(),
                samples.clone(),
                Duration::from_secs(config.sampler_interval_secs),
            )
            .with_floor(
                config.samples_min_free_mb.saturating_mul(1 << 20),
                pressure::Sampler::probe_of(config.state_dir.clone()),
            )
            .spawn();
            let routes = pressure::routes(samples, inventory.clone(), config.sampler_interval_secs);
            (Some(tasks), routes)
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot open the pressure history (samples.db): pressure sampling is off");
            (None, pressure::unavailable_routes(e.to_string()))
        }
    };
    settings.enrol = EnrolSetup {
        hosts: config.hosts.clone(),
        harness,
        server_fingerprint: tls.as_ref().map(|t| t.fingerprint),
    };
    let appliances = ApplianceState {
        inventory: inventory.clone(),
        clients: appliance_clients,
    };
    let oci = Oci::new(store, inventory.clone(), resolver, oci_hosts, settings)?;
    oci.load_enrolments().await?;
    let _checks = oci.spawn_checks();
    let _lease_reconcile = oci.spawn_lease_reconcile();
    // Moves a previous run left in flight are picked up from their journal.
    // No agent call restores a source copy yet, so an arrival that fails
    // its verification is left as it is and reported, not rolled back.
    let mover = Moves::new(
        moves.clone(),
        oci.leases().clone(),
        None,
        concord_migrate::Tuning::default(),
    );
    let _move_recover = mover
        .spawn_recover()
        .context("reading the migration journal")?;
    let app = guard_host(
        router_full(
            AppState { inventory },
            auth,
            leases::routes(oci.leases().clone())
                .merge(oci::routes(oci.clone()))
                .merge(placement::routes(pins))
                .merge(pressure_routes)
                .merge(migrate::routes(moves))
                .merge(appliance::routes(appliances)),
            oci::public_routes(oci),
        ),
        addr,
    );

    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, version = concord_core::VERSION, "concord listening");

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = stop_tx.send(true);
    });
    tokio::select! {
        served = serve::serve(listener, app, tls.as_ref(), Limits::default(), stop_rx) => {
            served.map_err(Into::into)
        }
        // The poller never returns, so this is a panic. Serving on would
        // present a frozen estate as a live one.
        ended = poller => {
            ended.context("inventory poller died")?;
            anyhow::bail!("inventory poller stopped")
        }
    }
}

/// Puts the harness's confined client under updates on the one host it
/// names, and refuses to start if updates are configured anywhere else: a test
/// run must not be able to reach a real host's guests.
async fn confine(
    config: &Config,
    secrets: &Secrets,
    hosts: &mut [OciHost],
    h: &concord_harness::HarnessConfig,
) -> anyhow::Result<()> {
    for (cfg, host) in config.hosts.iter().zip(hosts.iter_mut()) {
        let Some(u) = &cfg.updates else { continue };
        if cfg.name != h.endpoint {
            anyhow::bail!(
                "--update-harness: host {} has updates configured, but the harness confines only {}",
                cfg.name,
                h.endpoint
            );
        }
        if let Err(why) = oci::within_harness(
            h,
            &u.pool,
            u.scratch_vmid_first,
            u.scratch_vmid_last,
            &u.template_storage,
            &u.backup_storage,
        ) {
            anyhow::bail!("--update-harness: host {}: {why}", cfg.name);
        }
        let api = concord_harness::connect(h).await?;
        let agent = oci::agent(cfg, secrets).map_err(|e| anyhow::anyhow!("{e}"))?;
        host.updates = Ok(oci::Updater {
            api: std::sync::Arc::new(api),
            agent,
            pool: u.pool.clone(),
            scratch: u.scratch_vmid_first..=u.scratch_vmid_last,
            template_storage: u.template_storage.clone(),
            backup_storage: u.backup_storage.clone(),
            platform: u
                .platform
                .parse()
                .map_err(|e: concord_oci::ReferenceError| anyhow::anyhow!("{e}"))?,
            template_prefix: h.name_prefix.clone(),
            check_pool: false,
        });
        tracing::warn!(host = %cfg.name, "updates on this host go through the test harness");
    }
    Ok(())
}

/// Ctrl-C interactively; SIGTERM is how systemd and container runtimes stop it.
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "cannot listen for SIGTERM");
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    tracing::info!("shutting down");
}
