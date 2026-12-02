use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use concord_core::{HostKind, FENCE_DEADLINE};
use concord_pve::{ApiToken, Fingerprint, PveError};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize, Serializer};
use url::Url;

use crate::secrets::token_env_var;
use crate::{error_line, Budget, ConfigError};

/// Loopback, so that reaching the API from elsewhere is a decision.
const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 8010);
const DEFAULT_STATE_DIR: &str = "/var/lib/concord";
const DEFAULT_POLL_SECS: u64 = 10;
/// How often adopted guests' references are resolved again.
const DEFAULT_OCI_CHECK_SECS: u64 = 6 * 3600;
const OCI_CHECK_SECS: std::ops::RangeInclusive<u64> = 300..=7 * 86400;
const DEFAULT_SAMPLER_SECS: u64 = 15;
/// At most 60: the short pressure window (5 minutes) must hold enough samples
/// to judge, and the long window may not have a gap over two ticks.
const SAMPLER_SECS: std::ops::RangeInclusive<u64> = 5..=60;
/// Disk the pressure history may use, in MB (its own database file).
const DEFAULT_SAMPLES_MAX_MB: u64 = 128;
const SAMPLES_MAX_MB: std::ops::RangeInclusive<u64> = 16..=8192;
/// Sampling stops while the state filesystem has less than this free.
const DEFAULT_SAMPLES_MIN_FREE_MB: u64 = 100;
const SAMPLES_MIN_FREE_MB: std::ops::RangeInclusive<u64> = 16..=102_400;
/// The platforms PVE nodes run on that Concord maps; skopeo pulls the node's own.
const NODE_PLATFORMS: [&str; 2] = ["linux/amd64", "linux/arm64"];
/// Far past any sensible setting; keeps arithmetic on the durations, such as
/// `restore_delay`, away from overflow.
const MAX_SECS: u64 = 3600;

/// A validated configuration. Not `Deserialize`: [`Config::parse`] and
/// [`Config::load`] are the only ways in from text, so nothing can skip the
/// checks.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Config {
    pub listen: SocketAddr,
    pub poll_interval_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fence_deadline_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secrets_file: Option<PathBuf>,
    /// What Concord itself keeps, such as its generated certificate.
    pub state_dir: PathBuf,
    /// API users and tokens. [`Config::users_path`] applies the default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub users_file: Option<PathBuf>,
    /// Whether root on any host may sign in here, as an admin of all of them.
    pub pve_root_login: bool,
    /// Both or neither.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<PathBuf>,
    pub hosts: Vec<HostConfig>,
    pub budget: Budget,
    /// Seconds between registry checks of every adopted guest.
    pub oci_check_interval_secs: u64,
    /// Seconds between pressure samples of every host (CON-35).
    pub sampler_interval_secs: u64,
    /// Most the pressure history may take on disk, in MB.
    pub samples_max_mb: u64,
    /// Free space on the state filesystem under which sampling pauses, in MB.
    pub samples_min_free_mb: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct HostConfig {
    pub name: String,
    /// Bare https origin, e.g. `https://pve1:8006`.
    #[serde(serialize_with = "as_string")]
    pub api_url: Url,
    #[serde(serialize_with = "as_string")]
    pub fingerprint: Fingerprint,
    /// A Proxmox VE node (the default) or an island appliance, which is read through its own
    /// API (`docs/APPLIANCE-API.md`) with bearer tokens instead of a PVE token.
    #[serde(skip_serializing_if = "HostKind::is_pve")]
    pub kind: HostKind,
    /// `USER@REALM!TOKENID`, without the secret. Present for a PVE host and only then: an
    /// appliance has no token id, its inventory token is the secret `"<host>"` and its action
    /// token `"<host>/action"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    /// OCI updates on this host; without it they are off here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updates: Option<HostUpdates>,
    /// Migration preflight and (later) moves from and to this host; without
    /// it the preflight reports the missing token as a failed check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub migrate: Option<HostMigrate>,
}

/// What a host needs to be the source or the target of a migration: a
/// token of its own, kept apart from the read-only inventory token because
/// it holds write privileges. Its secret is in the secrets file under
/// `"<host>/migrate"` (or `CONCORD_MIGRATE_TOKEN_<HOST>`). Concord does not
/// create it; `docs/DEPLOY.md` lists the privileges it needs.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct HostMigrate {
    /// `USER@REALM!TOKENID`.
    pub token_id: String,
}

/// What OCI updates on one host need, as `deploy.sh --enroll` sets it up. The
/// update token's secret, and the agent's, are in the secrets file under
/// `"<host>/update"` and `"<host>/agent"`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct HostUpdates {
    /// The update token, `USER@REALM!TOKENID`. It is granted on `pool` only.
    pub token_id: String,
    /// Only guests in it can be updated; scratch containers are made in it.
    pub pool: String,
    pub scratch_vmid_first: u32,
    pub scratch_vmid_last: u32,
    /// Where images are pulled to.
    pub template_storage: String,
    /// Where each update's own backup goes; one of the update token's storages.
    pub backup_storage: String,
    /// The node's own, `linux/amd64` or `linux/arm64`, so the token needs no
    /// Sys.Audit to read it.
    pub platform: String,
    /// The node's host agent, for guests with configuration binds. Both or
    /// neither.
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "opt_string")]
    pub agent_url: Option<Url>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "opt_string")]
    pub agent_fingerprint: Option<Fingerprint>,
}

fn opt_string<S: Serializer, T: std::fmt::Display>(v: &Option<T>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(v) => s.collect_str(v),
        None => s.serialize_none(),
    }
}

fn as_string<S: Serializer>(v: &impl std::fmt::Display, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(v)
}

// Hosts and budget stay untyped here and are decoded one at a time, so an error
// in one can say which.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    listen: Option<SocketAddr>,
    poll_interval_secs: Option<u64>,
    fence_deadline_secs: Option<u64>,
    secrets_file: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    users_file: Option<PathBuf>,
    pve_root_login: Option<bool>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    #[serde(default)]
    hosts: Vec<toml::Value>,
    budget: Option<toml::Value>,
    oci_check_interval_secs: Option<u64>,
    sampler_interval_secs: Option<u64>,
    samples_max_mb: Option<u64>,
    samples_min_free_mb: Option<u64>,
}

// Optional so that a missing field is reported by its own path.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHost {
    name: Option<String>,
    api_url: Option<String>,
    fingerprint: Option<String>,
    /// Text, so a wrong value is reported without being echoed.
    kind: Option<String>,
    token_id: Option<String>,
    updates: Option<RawUpdates>,
    migrate: Option<RawMigrate>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMigrate {
    token_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpdates {
    token_id: Option<String>,
    pool: Option<String>,
    scratch_vmid_first: Option<u32>,
    scratch_vmid_last: Option<u32>,
    template_storage: Option<String>,
    backup_storage: Option<String>,
    platform: Option<String>,
    agent_url: Option<String>,
    agent_fingerprint: Option<String>,
}

impl Config {
    /// Reads and validates `path`. Relative paths are taken relative to the
    /// configuration file, so they do not depend on the working directory a
    /// service happens to start in.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let mut cfg = Config::parse(&text)?;
        if let Some(dir) = path.parent() {
            cfg.state_dir = dir.join(&cfg.state_dir);
            for file in [
                &mut cfg.secrets_file,
                &mut cfg.users_file,
                &mut cfg.tls_cert,
                &mut cfg.tls_key,
            ]
            .into_iter()
            .flatten()
            {
                *file = dir.join(&*file);
            }
        }
        Ok(cfg)
    }

    pub fn parse(text: &str) -> Result<Config, ConfigError> {
        let table: toml::Table = toml::from_str(text).map_err(|e| ConfigError::Syntax {
            what: "configuration",
            line: error_line(text, &e),
        })?;
        let raw: RawConfig = decode("", toml::Value::Table(table))?;

        if raw.hosts.is_empty() {
            return Err(invalid("hosts", "at least one [[hosts]] entry is required"));
        }
        let mut hosts: Vec<HostConfig> = Vec::with_capacity(raw.hosts.len());
        // Distinct names can share an override variable, and then one host
        // would be sent another's token.
        let mut vars: HashMap<String, usize> = HashMap::new();
        for (i, value) in raw.hosts.into_iter().enumerate() {
            let at = format!("hosts[{i}]");
            let host = check_host(&at, decode(&at, value)?)?;
            if let Some(j) = vars.insert(token_env_var(&host.name), i) {
                let reason = if hosts[j].name == host.name {
                    format!("same name as hosts[{j}]")
                } else {
                    format!(
                        "shares the variable {} with hosts[{j}]; rename one of them",
                        token_env_var(&host.name)
                    )
                };
                return Err(invalid(&format!("{at}.name"), reason));
            }
            hosts.push(host);
        }

        let budget: Budget = match raw.budget {
            Some(v) => decode("budget", v)?,
            None => Budget::default(),
        };
        budget
            .check()
            .map_err(|(field, reason)| invalid(&format!("budget.{field}"), reason))?;

        let poll_interval_secs = raw.poll_interval_secs.unwrap_or(DEFAULT_POLL_SECS);
        check_secs("poll_interval_secs", poll_interval_secs)?;
        if let Some(secs) = raw.fence_deadline_secs {
            check_secs("fence_deadline_secs", secs)?;
        }
        let oci_check_interval_secs = raw
            .oci_check_interval_secs
            .unwrap_or(DEFAULT_OCI_CHECK_SECS);
        if !OCI_CHECK_SECS.contains(&oci_check_interval_secs) {
            return Err(invalid(
                "oci_check_interval_secs",
                format!(
                    "must be {} to {}",
                    OCI_CHECK_SECS.start(),
                    OCI_CHECK_SECS.end()
                ),
            ));
        }
        match (&raw.tls_cert, &raw.tls_key) {
            (Some(_), None) => return Err(invalid("tls_key", "required with tls_cert")),
            (None, Some(_)) => return Err(invalid("tls_cert", "required with tls_key")),
            _ => {}
        }
        let sampler_interval_secs = raw.sampler_interval_secs.unwrap_or(DEFAULT_SAMPLER_SECS);
        if !SAMPLER_SECS.contains(&sampler_interval_secs) {
            return Err(invalid(
                "sampler_interval_secs",
                format!("must be {} to {}", SAMPLER_SECS.start(), SAMPLER_SECS.end()),
            ));
        }
        let samples_max_mb = raw.samples_max_mb.unwrap_or(DEFAULT_SAMPLES_MAX_MB);
        if !SAMPLES_MAX_MB.contains(&samples_max_mb) {
            return Err(invalid(
                "samples_max_mb",
                format!(
                    "must be {} to {}",
                    SAMPLES_MAX_MB.start(),
                    SAMPLES_MAX_MB.end()
                ),
            ));
        }
        let samples_min_free_mb = raw
            .samples_min_free_mb
            .unwrap_or(DEFAULT_SAMPLES_MIN_FREE_MB);
        if !SAMPLES_MIN_FREE_MB.contains(&samples_min_free_mb) {
            return Err(invalid(
                "samples_min_free_mb",
                format!(
                    "must be {} to {}",
                    SAMPLES_MIN_FREE_MB.start(),
                    SAMPLES_MIN_FREE_MB.end()
                ),
            ));
        }
        Ok(Config {
            listen: raw.listen.unwrap_or(DEFAULT_LISTEN),
            poll_interval_secs,
            fence_deadline_secs: raw.fence_deadline_secs,
            secrets_file: raw.secrets_file,
            state_dir: raw.state_dir.unwrap_or_else(|| DEFAULT_STATE_DIR.into()),
            users_file: raw.users_file,
            pve_root_login: raw.pve_root_login.unwrap_or(true),
            tls_cert: raw.tls_cert,
            tls_key: raw.tls_key,
            hosts,
            budget,
            oci_check_interval_secs,
            sampler_interval_secs,
            samples_max_mb,
            samples_min_free_mb,
        })
    }

    pub fn poll_interval(&self) -> Duration {
        Duration::from_secs(self.poll_interval_secs)
    }

    pub fn users_path(&self) -> PathBuf {
        self.users_file
            .clone()
            .unwrap_or_else(|| self.state_dir.join("users.toml"))
    }

    /// The override, or [`FENCE_DEADLINE`].
    pub fn fence_deadline(&self) -> Duration {
        self.fence_deadline_secs
            .map_or(FENCE_DEADLINE, Duration::from_secs)
    }
}

fn invalid(field: &str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        field: field.to_string(),
        reason: reason.into(),
    }
}

/// Decodes an already parsed value, so the error has a key to name and no
/// source text to quote.
fn decode<T: DeserializeOwned>(at: &str, value: toml::Value) -> Result<T, ConfigError> {
    value.try_into().map_err(|e: toml::de::Error| {
        // Its Display ends in "in `key`" when the fault is below `value`.
        let full = e.to_string();
        let key = full
            .trim_end()
            .rsplit_once("\nin `")
            .and_then(|(_, k)| k.strip_suffix('`'));
        let field = match (at, key) {
            ("", None) => "configuration".to_string(),
            ("", Some(k)) => k.to_string(),
            (at, None) => at.to_string(),
            (at, Some(k)) => format!("{at}.{k}"),
        };
        // Serde quotes a string of the wrong type, and a credential pasted into
        // the wrong field should not reach a log.
        let msg = e.message();
        let reason = if let Some(rest) = msg.strip_prefix("unknown field `") {
            // From the right, because the key itself may contain anything.
            match rest.rsplit_once("`, expected ") {
                Some((k, want)) if plausible_field(k) => {
                    format!("unknown field `{k}`, expected {want}")
                }
                _ => "unknown field (name withheld, it may be a misplaced credential)".to_string(),
            }
        } else if msg.starts_with("invalid type") || msg.starts_with("invalid value") {
            match msg.rsplit_once(", expected ") {
                Some((_, want)) => format!("wrong type, expected {want}"),
                None => "wrong type".to_string(),
            }
        } else {
            msg.to_string()
        };
        invalid(&field, reason)
    })
}

/// Whether a key looks like a mistyped field name, and so can be repeated. A
/// token secret, with its digits, never does.
fn plausible_field(key: &str) -> bool {
    key.len() <= 24 && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

fn check_secs(field: &str, secs: u64) -> Result<(), ConfigError> {
    if (1..=MAX_SECS).contains(&secs) {
        Ok(())
    } else {
        Err(invalid(field, format!("must be 1 to {MAX_SECS}")))
    }
}

fn check_host(at: &str, raw: RawHost) -> Result<HostConfig, ConfigError> {
    let field = |f: &str| format!("{at}.{f}");
    let need = |v: Option<String>, f: &str| v.ok_or_else(|| invalid(&field(f), "missing"));
    let from_pve = |f: &str, e: PveError| match e {
        PveError::InvalidRequest(why) => invalid(&field(f), why),
        other => invalid(&field(f), other.to_string()),
    };

    let name = need(raw.name, "name")?;
    let starts_ok = name
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric());
    if !starts_ok
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(invalid(
            &field("name"),
            "must start with a letter or digit and contain only letters, digits, '.', '-' and '_'",
        ));
    }

    let text = need(raw.api_url, "api_url")?;
    let api_url: Url = text
        .parse()
        .map_err(|e: url::ParseError| invalid(&field("api_url"), e.to_string()))?;
    if api_url.scheme() != "https" {
        return Err(invalid(&field("api_url"), "must be https"));
    }
    // HttpPveClient refuses these too; checked here so the error names the
    // field, and so userinfo never becomes part of a Config that is printed.
    if api_url.path() != "/"
        || api_url.query().is_some()
        || api_url.fragment().is_some()
        || !api_url.username().is_empty()
        || api_url.password().is_some()
    {
        return Err(invalid(
            &field("api_url"),
            "must be a bare origin such as https://pve1:8006",
        ));
    }

    let fingerprint = need(raw.fingerprint, "fingerprint")?
        .parse()
        .map_err(|e| from_pve("fingerprint", e))?;
    let kind = match raw.kind.as_deref() {
        None | Some("pve") => HostKind::Pve,
        Some("appliance") => HostKind::Appliance,
        // Not echoed: it is a free-text field and could be a pasted secret.
        Some(_) => return Err(invalid(&field("kind"), "must be \"pve\" or \"appliance\"")),
    };
    if kind == HostKind::Appliance {
        // What an appliance does not take is refused rather than ignored, so that a section
        // that would have given it a PVE token or an update job is never silently dead.
        for (present, key, why) in [
            (
                raw.token_id.is_some(),
                "token_id",
                "an appliance has no PVE token: its inventory token is the secret \"<host>\" and its action token \"<host>/action\"",
            ),
            (
                raw.updates.is_some(),
                "updates",
                "OCI updates are not supported on an appliance",
            ),
            (
                raw.migrate.is_some(),
                "migrate",
                "migration is not supported on an appliance",
            ),
        ] {
            if present {
                return Err(invalid(&field(key), why));
            }
        }
        return Ok(HostConfig {
            name,
            api_url,
            fingerprint,
            kind,
            token_id: None,
            updates: None,
            migrate: None,
        });
    }
    let token_id = need(raw.token_id, "token_id")?;
    ApiToken::parse_full_id(&token_id).map_err(|e| from_pve("token_id", e))?;
    let updates = match raw.updates {
        Some(u) => Some(check_updates(&format!("{at}.updates"), u)?),
        None => None,
    };

    let migrate = match raw.migrate {
        Some(m) => {
            let token_id = need(m.token_id, "migrate.token_id")?;
            ApiToken::parse_full_id(&token_id).map_err(|e| from_pve("migrate.token_id", e))?;
            Some(HostMigrate { token_id })
        }
        None => None,
    };

    Ok(HostConfig {
        name,
        api_url,
        fingerprint,
        kind,
        token_id: Some(token_id),
        updates,
        migrate,
    })
}

/// A PVE identifier as `deploy.sh` checks one: storages, pools.
fn ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn check_updates(at: &str, raw: RawUpdates) -> Result<HostUpdates, ConfigError> {
    let field = |f: &str| format!("{at}.{f}");
    let need = |v: Option<String>, f: &str| v.ok_or_else(|| invalid(&field(f), "missing"));
    let name = |v: Option<String>, f: &str| {
        let v = need(v, f)?;
        if ident(&v) {
            Ok(v)
        } else {
            Err(invalid(&field(f), "must be a plain PVE name"))
        }
    };
    let token_id = need(raw.token_id, "token_id")?;
    ApiToken::parse_full_id(&token_id).map_err(|e| match e {
        PveError::InvalidRequest(why) => invalid(&field("token_id"), why),
        other => invalid(&field("token_id"), other.to_string()),
    })?;
    let pool = name(raw.pool, "pool")?;
    let template_storage = name(raw.template_storage, "template_storage")?;
    let backup_storage = name(raw.backup_storage, "backup_storage")?;
    let (Some(first), Some(last)) = (raw.scratch_vmid_first, raw.scratch_vmid_last) else {
        return Err(invalid(
            &field("scratch_vmid_first"),
            "scratch_vmid_first and scratch_vmid_last are both required",
        ));
    };
    if first < 100 || last < first || last - first >= 100 {
        return Err(invalid(
            &field("scratch_vmid_first"),
            "the scratch range must be 100 or above, ascending, at most 100 wide",
        ));
    }
    let platform = need(raw.platform, "platform")?;
    if !NODE_PLATFORMS.contains(&platform.as_str()) {
        return Err(invalid(
            &field("platform"),
            "must be linux/amd64 or linux/arm64, the node's own",
        ));
    }
    let (agent_url, agent_fingerprint) = match (raw.agent_url, raw.agent_fingerprint) {
        (None, None) => (None, None),
        (Some(u), Some(f)) => {
            let url: Url = u
                .parse()
                .map_err(|e: url::ParseError| invalid(&field("agent_url"), e.to_string()))?;
            if url.scheme() != "https"
                || url.path() != "/"
                || url.query().is_some()
                || url.fragment().is_some()
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err(invalid(
                    &field("agent_url"),
                    "must be a bare https origin such as https://192.0.2.10:8017",
                ));
            }
            let fp: Fingerprint = f.parse().map_err(|e| match e {
                PveError::InvalidRequest(why) => invalid(&field("agent_fingerprint"), why),
                other => invalid(&field("agent_fingerprint"), other.to_string()),
            })?;
            (Some(url), Some(fp))
        }
        _ => {
            return Err(invalid(
                &field("agent_url"),
                "agent_url and agent_fingerprint go together",
            ))
        }
    };
    Ok(HostUpdates {
        token_id,
        pool,
        scratch_vmid_first: first,
        scratch_vmid_last: last,
        template_storage,
        backup_storage,
        platform,
        agent_url,
        agent_fingerprint,
    })
}
