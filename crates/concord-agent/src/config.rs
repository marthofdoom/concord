//! The agent's config file, written by `concord-agent init`.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const DEFAULT_PATH: &str = "/etc/concord-agent/agent.toml";

/// What the agent is on this machine. One binary serves both, so TLS, the token store, the
/// throttle and the allow list are one code path; each role mounts only its own routes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// A Proxmox host: bind snapshots and host facts.
    #[default]
    Pve,
    /// An island appliance: the whole node API of `docs/APPLIANCE-API.md`.
    Appliance,
}

impl Role {
    fn is_pve(&self) -> bool {
        *self == Role::Pve
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Pve => "pve",
            Role::Appliance => "appliance",
        }
    }
}

/// Keys only the PVE role reads. An appliance config that sets one is refused: a key that is
/// silently ignored would look like a setting.
const PVE_ONLY_KEYS: [&str; 7] = [
    "token_hash",
    "store",
    "lxc_config_dir",
    "pct",
    "cp",
    "margin_bytes",
    "required_modules",
];

/// `status_listen`: where the appliance's read-only status page listens. An address turns it on
/// there, `true` on the default address, `false` off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StatusListen {
    Flag(bool),
    Addr(SocketAddr),
}

/// The status page's default address: the wildcard, because the board's nftables ruleset (br0 and
/// tailscale0 only) is the gate, not the bind (design §29.9).
pub fn default_status_addr() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], concord_core::agent::STATUS_PORT))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Absent means `pve`, and it is not written for one, so a PVE host's file stays readable by
    /// an older agent.
    #[serde(default, skip_serializing_if = "Role::is_pve")]
    pub role: Role,
    pub listen: SocketAddr,
    /// The appliance's read-only status page. Absent means on at `0.0.0.0:8018` for the appliance
    /// role; the PVE role has no such page and refuses an address (`false` is accepted there).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_listen: Option<StatusListen>,
    /// The only addresses a connection is accepted from. For the PVE role an empty list accepts
    /// any; for the appliance role it accepts none but the board itself.
    /// The agent runs as root and its token is the only other lock, so an
    /// enrolled host lets in the Concord server and itself, not its LAN.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<IpAddr>,
    /// PEM certificate and key; callers pin the certificate's SHA-256.
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Hex SHA-256 of the bearer token. The token itself is never stored. PVE role only (and
    /// required there); the appliance role has two, in `[appliance]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_hash: Option<PathBuf>,
    /// Snapshots live under `<store>/snapshots`; it must be on host storage
    /// with room for a full copy of every configuration bind. PVE role only, and required there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<PathBuf>,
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
    /// The appliance role's settings; required for it and refused without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appliance: Option<ApplianceConfig>,
}

/// `[appliance]`: where the appliance role keeps its state and finds its tools. Only the two
/// hash files have no default; the rest name what the slot image ships.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplianceConfig {
    /// Hex SHA-256 of the inventory (read) token.
    pub inventory_hash: PathBuf,
    /// Hex SHA-256 of the action (write) token.
    pub action_hash: PathBuf,
    /// The daemon's own state: `guests/<vmid>.conf`, `fenced`, `hostid`.
    #[serde(default = "d_state_dir")]
    pub state_dir: PathBuf,
    /// The persistent filesystem the health gate checks: mounted, writable, with room.
    #[serde(default = "d_state_mount")]
    pub state_mount: PathBuf,
    /// The file that tells the boot-confirm unit this boot is healthy.
    #[serde(default = "d_healthy_file")]
    pub healthy_file: PathBuf,
    /// What the image says about the board it was built for.
    #[serde(default = "d_board_profile")]
    pub board_profile: PathBuf,
    /// LXC's `lxc.lxcpath`: a running container has the command socket `@<lxc_path>/<vmid>/command`.
    #[serde(default = "d_lxc_path")]
    pub lxc_path: PathBuf,
    /// The cgroup2 mount; a running container's statistics are read from `lxc.payload.<vmid>` in it.
    #[serde(default = "d_cgroup_root")]
    pub cgroup_root: PathBuf,
    /// Where `lxc-start`, `lxc-info` and `lxc-stop` are.
    #[serde(default = "d_lxc_bin_dir")]
    pub lxc_bin_dir: PathBuf,
    #[serde(default = "d_bootctl")]
    pub bootctl: PathBuf,
    /// The unit that confirms a boot; `script-check` is trusted only once it has finished.
    #[serde(default = "d_boot_confirm_unit")]
    pub boot_confirm_unit: String,
    #[serde(default = "d_systemctl")]
    pub systemctl: PathBuf,
    #[serde(default = "d_zpool")]
    pub zpool: PathBuf,
    #[serde(default = "d_zfs")]
    pub zfs: PathBuf,
    #[serde(default = "d_modprobe")]
    pub modprobe: PathBuf,
    #[serde(default = "d_zgenhostid")]
    pub zgenhostid: PathBuf,
}

fn d_state_dir() -> PathBuf {
    "/state/concord".into()
}
fn d_state_mount() -> PathBuf {
    "/state".into()
}
fn d_healthy_file() -> PathBuf {
    "/run/concord/healthy".into()
}
fn d_board_profile() -> PathBuf {
    "/usr/share/concord/board.toml".into()
}
fn d_lxc_path() -> PathBuf {
    "/state/lxc".into()
}
fn d_cgroup_root() -> PathBuf {
    "/sys/fs/cgroup".into()
}
fn d_lxc_bin_dir() -> PathBuf {
    "/usr/bin".into()
}
fn d_bootctl() -> PathBuf {
    "/usr/sbin/concord-bootctl".into()
}
fn d_boot_confirm_unit() -> String {
    "concord-boot-confirm.service".into()
}
fn d_systemctl() -> PathBuf {
    "/usr/bin/systemctl".into()
}
fn d_zpool() -> PathBuf {
    "/usr/sbin/zpool".into()
}
fn d_zfs() -> PathBuf {
    "/usr/sbin/zfs".into()
}
fn d_modprobe() -> PathBuf {
    "/usr/sbin/modprobe".into()
}
fn d_zgenhostid() -> PathBuf {
    "/usr/sbin/zgenhostid".into()
}

impl ApplianceConfig {
    /// Defaults for an agent whose config is kept in `dir` (`/state/concord/agent` on a board).
    pub fn defaults(dir: &Path) -> Self {
        ApplianceConfig {
            inventory_hash: dir.join("tokens/inventory.sha256"),
            action_hash: dir.join("tokens/action.sha256"),
            state_dir: d_state_dir(),
            state_mount: d_state_mount(),
            healthy_file: d_healthy_file(),
            board_profile: d_board_profile(),
            lxc_path: d_lxc_path(),
            cgroup_root: d_cgroup_root(),
            lxc_bin_dir: d_lxc_bin_dir(),
            bootctl: d_bootctl(),
            boot_confirm_unit: d_boot_confirm_unit(),
            systemctl: d_systemctl(),
            zpool: d_zpool(),
            zfs: d_zfs(),
            modprobe: d_modprobe(),
            zgenhostid: d_zgenhostid(),
        }
    }

    fn paths(&self) -> [(&'static str, &PathBuf); 15] {
        [
            ("appliance.inventory_hash", &self.inventory_hash),
            ("appliance.action_hash", &self.action_hash),
            ("appliance.state_dir", &self.state_dir),
            ("appliance.state_mount", &self.state_mount),
            ("appliance.healthy_file", &self.healthy_file),
            ("appliance.board_profile", &self.board_profile),
            ("appliance.lxc_path", &self.lxc_path),
            ("appliance.cgroup_root", &self.cgroup_root),
            ("appliance.lxc_bin_dir", &self.lxc_bin_dir),
            ("appliance.bootctl", &self.bootctl),
            ("appliance.systemctl", &self.systemctl),
            ("appliance.zpool", &self.zpool),
            ("appliance.zfs", &self.zfs),
            ("appliance.modprobe", &self.modprobe),
            ("appliance.zgenhostid", &self.zgenhostid),
        ]
    }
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
            role: Role::Pve,
            listen: SocketAddr::from(([0, 0, 0, 0], concord_core::agent::DEFAULT_PORT)),
            status_listen: None,
            allow: Vec::new(),
            cert: dir.join("tls.pem"),
            key: dir.join("tls.key"),
            token_hash: Some(dir.join("token.sha256")),
            store: Some("/var/lib/concord-agent".into()),
            lxc_config_dir: default_lxc_dir(),
            pct: default_pct(),
            cp: default_cp(),
            margin_bytes: default_margin(),
            required_modules: Vec::new(),
            appliance: None,
        }
    }

    /// Defaults for an appliance's config kept in `dir`.
    pub fn appliance_defaults(dir: &Path) -> Self {
        Config {
            role: Role::Appliance,
            // Written out, so an operator reading the file sees the page and its address.
            status_listen: Some(StatusListen::Addr(default_status_addr())),
            token_hash: None,
            store: None,
            appliance: Some(ApplianceConfig::defaults(dir)),
            ..Config::defaults(dir)
        }
    }

    /// The file's text. For an appliance the PVE-only keys are left out, as `load` refuses them.
    pub fn to_toml(&self) -> anyhow::Result<String> {
        let mut t = toml::Table::try_from(self)?;
        if self.role == Role::Appliance {
            for k in PVE_ONLY_KEYS {
                t.remove(k);
            }
        }
        Ok(toml::to_string(&t)?)
    }

    /// Where the status page listens, or `None` when it is off. On by default for the appliance
    /// role, never on for the PVE role.
    pub fn status_addr(&self) -> Option<SocketAddr> {
        match (self.role, self.status_listen) {
            (Role::Pve, _) | (_, Some(StatusListen::Flag(false))) => None,
            (Role::Appliance, None | Some(StatusListen::Flag(true))) => Some(default_status_addr()),
            (Role::Appliance, Some(StatusListen::Addr(a))) => Some(a),
        }
    }

    /// The PVE role's hash file; `load` has checked it is there for that role.
    pub fn pve_token_hash(&self) -> anyhow::Result<&Path> {
        self.token_hash
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("token_hash is not set"))
    }

    /// The PVE role's snapshot store; `load` has checked it is there for that role.
    pub fn pve_store(&self) -> anyhow::Result<&Path> {
        self.store
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("store is not set"))
    }

    /// The appliance role's settings; `load` has checked they are there for that role.
    pub fn appliance(&self) -> anyhow::Result<&ApplianceConfig> {
        self.appliance
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("the config has no [appliance] table"))
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let c: Config =
            toml::from_str(&text).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let mut paths = vec![
            ("cert", &c.cert),
            ("key", &c.key),
            ("lxc_config_dir", &c.lxc_config_dir),
        ];
        match c.role {
            Role::Pve => {
                if c.appliance.is_some() {
                    anyhow::bail!("{}: [appliance] needs role = \"appliance\"", path.display());
                }
                // A key that is silently ignored would look like a setting.
                if matches!(
                    c.status_listen,
                    Some(StatusListen::Addr(_) | StatusListen::Flag(true))
                ) {
                    anyhow::bail!(
                        "{}: status_listen is a key of the appliance role; the pve role has no status page",
                        path.display()
                    );
                }
                for (what, p) in [("token_hash", &c.token_hash), ("store", &c.store)] {
                    match p {
                        Some(p) => paths.push((what, p)),
                        None => anyhow::bail!("{}: missing field `{what}`", path.display()),
                    }
                }
            }
            Role::Appliance => {
                let Some(a) = &c.appliance else {
                    anyhow::bail!(
                        "{}: role = \"appliance\" needs an [appliance] table",
                        path.display()
                    );
                };
                let raw: toml::Table = toml::from_str(&text)
                    .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
                if let Some(k) = PVE_ONLY_KEYS.iter().find(|k| raw.contains_key(**k)) {
                    anyhow::bail!(
                        "{}: {k} is a key of the pve role; the appliance role does not read it",
                        path.display()
                    );
                }
                if matches!(c.status_addr(), Some(s) if s.port() != 0 && s.port() == c.listen.port())
                {
                    anyhow::bail!(
                        "{}: status_listen and listen must use different ports",
                        path.display()
                    );
                }
                if a.inventory_hash == a.action_hash {
                    anyhow::bail!(
                        "{}: appliance.inventory_hash and appliance.action_hash are the same file",
                        path.display()
                    );
                }
                // It becomes an argument of systemctl, so only a unit name fits.
                let u = &a.boot_confirm_unit;
                if !u.ends_with(".service")
                    || !u.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@')
                    })
                    || u.starts_with('-')
                {
                    anyhow::bail!(
                        "{}: appliance.boot_confirm_unit: {u:?} is not a service unit name",
                        path.display()
                    );
                }
                paths.extend(a.paths());
            }
        }
        for (what, p) in paths {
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
        // The role is not written for a PVE host, and a PVE host needs its two paths.
        assert!(!text.contains("role"));
        for gone in ["token_hash", "store"] {
            let cut: String = text
                .lines()
                .filter(|l| !l.starts_with(gone))
                .map(|l| format!("{l}\n"))
                .collect();
            std::fs::write(&p, cut).unwrap();
            let e = Config::load(&p).unwrap_err().to_string();
            assert!(e.contains(gone), "{e}");
        }
    }

    #[test]
    fn the_example_config_loads_and_spells_out_every_default() {
        let text = include_str!("../../../deploy/agent/agent.appliance.example.toml");
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("agent.toml");
        std::fs::write(&p, text).unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(c.role, Role::Appliance);
        assert_eq!(c.allow.len(), 2);
        // The example is the file `init` writes on a board, key for key.
        let mut d = Config::appliance_defaults(Path::new("/state/concord/agent"));
        d.allow = c.allow.clone();
        assert_eq!(c, d);
        // Every key of the table is shown, so a new one cannot be added without its line here.
        let shown: toml::Table = toml::from_str(text).unwrap();
        let written: toml::Table = toml::from_str(&d.to_toml().unwrap()).unwrap();
        let keys = |t: &toml::Table| {
            t["appliance"]
                .as_table()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(keys(&shown), keys(&written));
    }

    #[test]
    fn the_role_decides_which_keys_a_config_may_and_must_have() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.toml");
        let c = Config::appliance_defaults(Path::new("/state/concord/agent"));
        let text = c.to_toml().unwrap();
        std::fs::write(&p, &text).unwrap();
        let back = Config::load(&p).unwrap();
        assert_eq!(back.role, Role::Appliance);
        assert_eq!(back.appliance, c.appliance);
        assert_eq!((&back.token_hash, &back.store), (&None, &None));
        for k in PVE_ONLY_KEYS {
            assert!(!text.contains(k), "{k} is written:\n{text}");
        }

        // An appliance without its table, a PVE host with one, and a missing role.
        let no_table: String = text.split("[appliance]").next().unwrap().to_string();
        std::fs::write(&p, &no_table).unwrap();
        assert!(Config::load(&p)
            .unwrap_err()
            .to_string()
            .contains("[appliance]"));
        let pve = Config::defaults(Path::new("/etc/concord-agent"))
            .to_toml()
            .unwrap();
        let table = text.split("[appliance]").nth(1).unwrap();
        std::fs::write(&p, format!("{pve}\n[appliance]{table}")).unwrap();
        assert!(Config::load(&p).unwrap_err().to_string().contains("role"));
        std::fs::write(
            &p,
            text.replace("role = \"appliance\"", "role = \"router\""),
        )
        .unwrap();
        assert!(Config::load(&p).is_err());

        // A PVE-only key, an unknown key, a relative path, one file for both tokens, a unit
        // name that would be read as an option.
        for bad in [
            format!("store = \"/var/lib/x\"\n{text}"),
            format!("required_modules = []\n{text}"),
            format!("{text}\nextra = 1\n"),
            text.replace("/usr/sbin/zpool", "zpool"),
            text.replace("tokens/action.sha256", "tokens/inventory.sha256"),
            text.replace("concord-boot-confirm.service", "--all"),
            text.replace("concord-boot-confirm.service", "x y.service"),
        ] {
            assert_ne!(bad, text);
            std::fs::write(&p, &bad).unwrap();
            assert!(Config::load(&p).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_status_page_is_on_for_an_appliance_and_never_for_a_pve_host() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.toml");
        let load = |text: &str| {
            std::fs::write(&p, text).unwrap();
            Config::load(&p)
        };
        let app = Config::appliance_defaults(Path::new("/state/concord/agent"))
            .to_toml()
            .unwrap();
        let key = "status_listen = \"0.0.0.0:8018\"\n";
        assert!(app.contains(key), "{app}");
        let bare = app.replace(key, "");
        let want = Some(SocketAddr::from(([0, 0, 0, 0], 8018)));
        // Absent, written, `true` and an address that is not the default.
        assert_eq!(load(&bare).unwrap().status_addr(), want);
        assert_eq!(load(&app).unwrap().status_addr(), want);
        assert_eq!(
            load(&format!("status_listen = true\n{bare}"))
                .unwrap()
                .status_addr(),
            want
        );
        assert_eq!(
            load(&format!("status_listen = \"192.0.2.9:9000\"\n{bare}"))
                .unwrap()
                .status_addr(),
            Some("192.0.2.9:9000".parse().unwrap())
        );
        // Off is a choice that has to be made.
        assert_eq!(
            load(&format!("status_listen = false\n{bare}"))
                .unwrap()
                .status_addr(),
            None
        );
        // The API's port, and anything that is not an address.
        for bad in [
            "status_listen = \"0.0.0.0:8017\"\n",
            "status_listen = \"not-an-address\"\n",
            "status_listen = 8018\n",
        ] {
            assert!(load(&format!("{bad}{bare}")).is_err(), "{bad}");
        }

        // A PVE host has no page: absent or off, never an address, and `status_addr` says so.
        let pve = Config::defaults(Path::new("/etc/concord-agent"));
        assert_eq!(pve.status_addr(), None);
        let text = pve.to_toml().unwrap();
        assert!(!text.contains("status_listen"));
        assert_eq!(load(&text).unwrap().status_addr(), None);
        assert_eq!(
            load(&format!("status_listen = false\n{text}"))
                .unwrap()
                .status_addr(),
            None
        );
        for bad in [
            "status_listen = true\n",
            "status_listen = \"0.0.0.0:8018\"\n",
        ] {
            let e = load(&format!("{bad}{text}")).unwrap_err().to_string();
            assert!(e.contains("status_listen"), "{e}");
        }
        // Even a config that got past `load` with an address never opens a page on a PVE role.
        let mut c = pve;
        c.status_listen = Some(StatusListen::Addr(default_status_addr()));
        assert_eq!(c.status_addr(), None);
    }
}
