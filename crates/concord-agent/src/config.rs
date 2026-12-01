//! The agent's config file, written by `concord-agent init`.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const DEFAULT_PATH: &str = "/etc/concord-agent/agent.toml";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    /// The only addresses a connection is accepted from; empty accepts any.
    /// The agent runs as root and its token is the only other lock, so an
    /// enrolled host lets in the Concord server and itself, not its LAN.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<IpAddr>,
    /// PEM certificate and key; callers pin the certificate's SHA-256.
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Hex SHA-256 of the bearer token. The token itself is never stored.
    pub token_hash: PathBuf,
    /// Snapshots live under `<store>/snapshots`; it must be on host storage
    /// with room for a full copy of every configuration bind.
    pub store: PathBuf,
    /// Where PVE keeps this node's container configs.
    #[serde(default = "default_lxc_dir")]
    pub lxc_config_dir: PathBuf,
    #[serde(default = "default_pct")]
    pub pct: PathBuf,
    #[serde(default = "default_cp")]
    pub cp: PathBuf,
    /// Bytes left free on the target filesystem beyond a full copy.
    #[serde(default = "default_margin")]
    pub margin_bytes: u64,
    /// Kernel modules the host must have loaded (e.g. a DKMS filesystem);
    /// `/v1/host/report` says whether they are. Empty asks for none.
    #[serde(default)]
    pub required_modules: Vec<String>,
}

fn default_lxc_dir() -> PathBuf {
    "/etc/pve/lxc".into()
}
fn default_pct() -> PathBuf {
    "/usr/sbin/pct".into()
}
fn default_cp() -> PathBuf {
    "/usr/bin/cp".into()
}
fn default_margin() -> u64 {
    1 << 30
}

impl Config {
    /// Defaults for a config kept in `dir`.
    pub fn defaults(dir: &Path) -> Self {
        Config {
            listen: SocketAddr::from(([0, 0, 0, 0], concord_core::agent::DEFAULT_PORT)),
            allow: Vec::new(),
            cert: dir.join("tls.pem"),
            key: dir.join("tls.key"),
            token_hash: dir.join("token.sha256"),
            store: "/var/lib/concord-agent".into(),
            lxc_config_dir: default_lxc_dir(),
            pct: default_pct(),
            cp: default_cp(),
            margin_bytes: default_margin(),
            required_modules: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let c: Config =
            toml::from_str(&text).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        for (what, p) in [
            ("cert", &c.cert),
            ("key", &c.key),
            ("token_hash", &c.token_hash),
            ("store", &c.store),
            ("lxc_config_dir", &c.lxc_config_dir),
        ] {
            if !p.is_absolute() {
                anyhow::bail!("{}: {what} must be an absolute path", path.display());
            }
        }
        // Matched against /proc/modules names, so only a module name fits.
        if let Some(m) = c.required_modules.iter().find(|m| {
            m.is_empty()
                || !m
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        }) {
            anyhow::bail!(
                "{}: required_modules: {m:?} is not a module name",
                path.display()
            );
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_unknown_keys() {
        let c = Config::defaults(Path::new("/etc/concord-agent"));
        let text = toml::to_string(&c).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.toml");
        std::fs::write(&p, &text).unwrap();
        assert_eq!(Config::load(&p).unwrap(), c);
        std::fs::write(&p, format!("{text}\nextra = 1\n")).unwrap();
        assert!(Config::load(&p).is_err());
        std::fs::write(&p, text.replace("/var/lib/concord-agent", "rel")).unwrap();
        assert!(Config::load(&p).is_err());
        let ok = text.replace("required_modules = []", "required_modules = [\"bcachefs\"]");
        std::fs::write(&p, &ok).unwrap();
        assert_eq!(Config::load(&p).unwrap().required_modules, ["bcachefs"]);
        std::fs::write(&p, ok.replace("bcachefs", "../x")).unwrap();
        assert!(Config::load(&p).is_err());
        let allow = format!("allow = [\"192.0.2.20\", \"2001:db8::1\"]\n{text}");
        std::fs::write(&p, &allow).unwrap();
        assert_eq!(Config::load(&p).unwrap().allow.len(), 2);
        std::fs::write(&p, allow.replace("192.0.2.20", "pve1")).unwrap();
        assert!(Config::load(&p).is_err());
    }
}
