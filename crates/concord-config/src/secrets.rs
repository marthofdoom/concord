use std::collections::BTreeMap;
use std::env::VarError;
use std::path::{Path, PathBuf};

use concord_core::HostKind;
use concord_pve::Secret;
use zeroize::Zeroizing;

use crate::{error_line, read_private, Config, ConfigError};

/// Overrides the configuration's `secrets_file`.
pub const SECRETS_FILE_ENV: &str = "CONCORD_SECRETS_FILE";

/// Token secrets by host name, and for hosts with updates the update token's
/// and the host agent's. For an appliance `hosts` holds its inventory token (a
/// read-only bearer token) and `action` its action token. Printing it shows
/// names only, since [`Secret`] redacts itself.
#[derive(Clone, Debug)]
pub struct Secrets {
    hosts: BTreeMap<String, Secret>,
    action: BTreeMap<String, Secret>,
    update: BTreeMap<String, Secret>,
    agent: BTreeMap<String, AgentToken>,
    migrate: BTreeMap<String, Secret>,
}

/// A host agent's bearer token. Unlike a PVE token it is sent by another
/// client (the agent's own), so it can be read; it still prints redacted.
pub struct AgentToken(Zeroizing<String>);

impl AgentToken {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Clone for AgentToken {
    fn clone(&self) -> Self {
        AgentToken(self.0.clone())
    }
}

impl std::fmt::Debug for AgentToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The variable that overrides one host's secret.
pub fn token_env_var(host: &str) -> String {
    format!("CONCORD_TOKEN_{}", env_name(host))
}

/// The variable that overrides one host's update token secret; in the file,
/// the key `"<host>/update"`.
pub fn update_env_var(host: &str) -> String {
    format!("CONCORD_UPDATE_TOKEN_{}", env_name(host))
}

/// The variable that overrides one appliance's action token; in the file, the key
/// `"<host>/action"`. The appliance's inventory token is the host's own secret
/// ([`token_env_var`], the key `"<host>"`).
pub fn action_env_var(host: &str) -> String {
    format!("CONCORD_ACTION_TOKEN_{}", env_name(host))
}

/// The variable that overrides one host's migration token secret; in the file,
/// the key `"<host>/migrate"`.
pub fn migrate_env_var(host: &str) -> String {
    format!("CONCORD_MIGRATE_TOKEN_{}", env_name(host))
}

/// The variable that overrides one host's agent token; in the file, the key
/// `"<host>/agent"`.
pub fn agent_env_var(host: &str) -> String {
    format!("CONCORD_AGENT_TOKEN_{}", env_name(host))
}

fn env_name(host: &str) -> String {
    host.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

pub(crate) fn missing(host: &str) -> ConfigError {
    ConfigError::MissingSecret {
        host: host.to_string(),
        env: token_env_var(host),
    }
}

impl Secrets {
    /// Gathers a secret for every configured host, the environment winning over
    /// the file. Secrets for hosts that are not configured are not kept.
    pub fn load(cfg: &Config) -> Result<Secrets, ConfigError> {
        Self::load_with(cfg, &|k| std::env::var(k))
    }

    // The environment is a parameter because changing the real one in a test
    // races with every other test in the process.
    pub(crate) fn load_with(
        cfg: &Config,
        env: &dyn Fn(&str) -> Result<String, VarError>,
    ) -> Result<Secrets, ConfigError> {
        let path = lookup(env, SECRETS_FILE_ENV)?
            .map(PathBuf::from)
            .or_else(|| cfg.secrets_file.clone());
        let mut raw = match path {
            Some(p) => read_file(&p)?,
            None => BTreeMap::new(),
        };
        let mut out = Secrets {
            hosts: BTreeMap::new(),
            action: BTreeMap::new(),
            update: BTreeMap::new(),
            agent: BTreeMap::new(),
            migrate: BTreeMap::new(),
        };
        for h in &cfg.hosts {
            let from_env = lookup(env, &token_env_var(&h.name))?.map(Secret::new);
            let secret = from_env
                .or_else(|| raw.remove(&h.name).map(take))
                .ok_or_else(|| missing(&h.name))?;
            out.hosts.insert(h.name.clone(), secret);
            // Optional: without it the appliance is read and never written, because the
            // client refuses a write it has no action token for.
            if h.kind == HostKind::Appliance {
                let action = lookup(env, &action_env_var(&h.name))?
                    .map(Secret::new)
                    .or_else(|| raw.remove(&format!("{}/action", h.name)).map(take));
                if let Some(s) = action {
                    out.action.insert(h.name.clone(), s);
                }
            }
            // Missing ones are not an error here: updates are then off on
            // that host, and say why, while the rest of Concord runs.
            // Also optional: without it the migration preflight says so.
            if h.migrate.is_some() {
                let migrate = lookup(env, &migrate_env_var(&h.name))?
                    .map(Secret::new)
                    .or_else(|| raw.remove(&format!("{}/migrate", h.name)).map(take));
                if let Some(s) = migrate {
                    out.migrate.insert(h.name.clone(), s);
                }
            }
            if h.updates.is_some() {
                let keyed = |kind: &str| format!("{}/{kind}", h.name);
                let update = lookup(env, &update_env_var(&h.name))?
                    .map(Secret::new)
                    .or_else(|| raw.remove(&keyed("update")).map(take));
                if let Some(s) = update {
                    out.update.insert(h.name.clone(), s);
                }
                let agent = lookup(env, &agent_env_var(&h.name))?
                    .map(Zeroizing::new)
                    .or_else(|| raw.remove(&keyed("agent")))
                    .map(AgentToken);
                if let Some(s) = agent {
                    out.agent.insert(h.name.clone(), s);
                }
            }
        }
        Ok(out)
    }

    pub fn get(&self, host: &str) -> Option<&Secret> {
        self.hosts.get(host)
    }

    /// The action token of an appliance, if one was provided.
    pub fn action(&self, host: &str) -> Option<&Secret> {
        self.action.get(host)
    }

    /// The update token's secret of a host with updates configured.
    pub fn update(&self, host: &str) -> Option<&Secret> {
        self.update.get(host)
    }

    /// The migration token's secret of a host with `[hosts.migrate]`.
    pub fn migrate(&self, host: &str) -> Option<&Secret> {
        self.migrate.get(host)
    }

    /// The host agent's token of a host with updates configured.
    pub fn agent(&self, host: &str) -> Option<&AgentToken> {
        self.agent.get(host)
    }
}

/// Moves the text out, leaving the zeroizing wrapper empty.
fn take(mut z: Zeroizing<String>) -> Secret {
    Secret::new(std::mem::take(&mut *z))
}

fn lookup(
    env: &dyn Fn(&str) -> Result<String, VarError>,
    key: &str,
) -> Result<Option<String>, ConfigError> {
    match env(key) {
        Ok(v) if v.is_empty() => Err(ConfigError::Invalid {
            field: key.to_string(),
            reason: "set but empty".into(),
        }),
        Ok(v) => Ok(Some(v)),
        Err(VarError::NotPresent) => Ok(None),
        // VarError's own text quotes the value, which may be a secret.
        Err(VarError::NotUnicode(_)) => Err(ConfigError::Invalid {
            field: key.to_string(),
            reason: "not valid UTF-8".into(),
        }),
    }
}

fn read_file(path: &Path) -> Result<BTreeMap<String, Zeroizing<String>>, ConfigError> {
    let text = read_private(path)?;
    let refuse = |reason: &str| ConfigError::SecretsFile {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    };
    // The parser's own text quotes the offending line, so only where it is.
    let raw: BTreeMap<String, String> = toml::from_str(&text).map_err(|e| {
        refuse(&format!(
            "line {}: expected `host = \"secret\"` entries",
            error_line(&text, &e)
        ))
    })?;
    Ok(raw
        .into_iter()
        .map(|(k, v)| (k, Zeroizing::new(v)))
        .collect())
}
