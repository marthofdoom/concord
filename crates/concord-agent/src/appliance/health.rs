//! The health gate (`docs/APPLIANCE-API.md`, "Health gate"). A trial boot of a new OS image is
//! confirmed only when `/run/concord/healthy` exists, and the boot-confirm unit fails closed: no
//! file by its deadline and the board reboots into the previous slot. So this file is what
//! decides whether an update sticks, and it is written only after every gating check passes.
//!
//! The gate never looks at a pool or a guest: a failed disk must not roll back the OS, because a
//! slot change cannot fix a disk. Once written the file is never removed by a later failure (the
//! trial has ended by then); later failures show in the checks. The daemon never marks a slot
//! good itself.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_core::appliance::{Health, HealthCheck};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::SignatureScheme;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::board::BoardProfile;
use super::sys::{now_unix, parse_mounts, read_capped, statvfs, SysRoot};
use super::{TOOL_OUTPUT_MAX, TOOL_TIMEOUT};
use crate::auth::RoleAuth;
use crate::config::{ApplianceConfig, Config, Role};
use crate::runner::CommandRunner;

/// `/state` must have more than this free.
pub const MIN_STATE_FREE: u64 = 50 << 20;
/// The gate is checked again this often, before and after the file is written.
pub const RECHECK: Duration = Duration::from_secs(30);
/// The whole loopback request, connect to last byte.
const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(5);
/// The most of the loopback answer that is read; `/v1/health` is a few dozen bytes.
const LOOPBACK_MAX: u64 = 8192;
/// The LXC tools the gate requires (APPLIANCE-API.md, "Health gate", check 4).
pub const LXC_TOOLS: [&str; 3] = ["lxc-start", "lxc-info", "lxc-stop"];
/// The modules the image must be able to load. A failure is a fault of the image, never of the
/// disks.
pub const MODULES: [&str; 2] = ["zfs", "tun"];

/// What the state filesystem looks like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateFs {
    /// The state directory is a mount of its own, not a directory of the read-only root.
    pub mounted: bool,
    pub read_only: bool,
    pub avail: u64,
}

/// What the gate asks of the system; a trait so the gate's own logic is tested without a board.
pub trait Probe: Send + Sync {
    fn state_fs(&self) -> Result<StateFs, String>;
    /// The configuration, the board profile, the certificate and key and both token hashes load.
    fn config(&self) -> Result<(), String>;
    /// The controllers of the cgroup2 root; an error when cgroup2 is not mounted there.
    fn cgroup_controllers(&self) -> Result<Vec<String>, String>;
    /// The LXC tools of [`LXC_TOOLS`] that are not there.
    fn missing_lxc_tools(&self) -> Vec<String>;
    /// The module is loaded, or loads now.
    fn module(&self, name: &str) -> Result<(), String>;
}

fn check(name: &str, r: Result<String, String>) -> HealthCheck {
    let (ok, detail) = match r {
        Ok(d) => (true, d),
        Err(d) => (false, d),
    };
    HealthCheck {
        name: name.into(),
        ok,
        detail,
    }
}

/// Every gating check, in the contract's order. `loopback` is the result of
/// [`loopback_health`], which is asynchronous and so is run by the caller.
pub fn evaluate(p: &dyn Probe, loopback: Result<(), String>) -> Vec<HealthCheck> {
    let state = p.state_fs().and_then(|s| {
        if !s.mounted {
            Err("the state filesystem is not mounted".into())
        } else if s.read_only {
            Err("the state filesystem is read-only".into())
        } else if s.avail <= MIN_STATE_FREE {
            Err(format!(
                "{} MiB free; more than {} MiB is required",
                s.avail >> 20,
                MIN_STATE_FREE >> 20
            ))
        } else {
            Ok(format!("read-write, {} MiB free", s.avail >> 20))
        }
    });
    let cgroups = p.cgroup_controllers().and_then(|c| {
        let missing: Vec<&str> = ["memory", "cpu"]
            .into_iter()
            .filter(|need| !c.iter().any(|have| have == need))
            .collect();
        if missing.is_empty() {
            Ok("cgroup2 with memory and cpu".into())
        } else {
            Err(format!(
                "cgroup2 lacks the {} controller",
                missing.join(" and ")
            ))
        }
    });
    let tools = p.missing_lxc_tools();
    let mut out = vec![
        check("state_rw", state),
        check("config", p.config().map(|()| "loaded".into())),
        check(
            "api_loopback",
            loopback
                .map(|()| "GET /v1/health answered over TLS with the pinned certificate".into()),
        ),
        check("cgroups", cgroups),
        check(
            "lxc_tools",
            if tools.is_empty() {
                Ok("present".into())
            } else {
                Err(format!("missing: {}", tools.join(", ")))
            },
        ),
    ];
    for m in MODULES {
        out.push(check(
            &format!("mod_{m}"),
            p.module(m).map(|()| "loaded".into()),
        ));
    }
    out
}

/// The health the node card serves, and the one place the health file is written.
pub struct HealthWriter {
    file: PathBuf,
    state: Mutex<Health>,
}

impl HealthWriter {
    pub fn new(file: PathBuf) -> Self {
        let healthy_file = file.exists();
        HealthWriter {
            file,
            state: Mutex::new(Health {
                healthy: false,
                healthy_file,
                since: None,
                checks: Vec::new(),
            }),
        }
    }

    pub fn current(&self) -> Health {
        let mut h = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        h.healthy_file = self.file.exists();
        h
    }

    /// Takes one evaluation of the gate. The file is created when, and only when, every check
    /// passed; it is never removed here, whatever the checks say.
    pub fn record(&self, checks: Vec<HealthCheck>) {
        // No checks is not "no failures": an evaluation that produced nothing proves nothing.
        let healthy = !checks.is_empty() && checks.iter().all(|c| c.ok);
        if healthy && !self.file.exists() {
            match write_marker(&self.file) {
                Ok(()) => {
                    tracing::info!(file = %self.file.display(), "every health check passed; boot reported healthy")
                }
                Err(e) => {
                    tracing::error!(file = %self.file.display(), error = %e, "the health file could not be written")
                }
            }
        }
        let mut h = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if healthy != h.healthy || h.checks.is_empty() {
            for c in checks.iter().filter(|c| !c.ok) {
                tracing::warn!(check = %c.name, detail = %c.detail, "health check failing");
            }
        }
        h.since = match (healthy, h.healthy) {
            (true, true) => h.since,
            (true, false) => Some(now_unix()),
            (false, _) => None,
        };
        h.healthy = healthy;
        h.healthy_file = self.file.exists();
        h.checks = checks;
    }
}

/// Creates the file by renaming a complete one into place, in a directory made 0755: the
/// boot-confirm unit only tests that it exists.
fn write_marker(file: &Path) -> std::io::Result<()> {
    let dir = file
        .parent()
        .ok_or_else(|| std::io::Error::other("the health file has no directory"))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(dir)?;
    let tmp = file.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)?;
    std::fs::rename(&tmp, file)
}

// ---------------------------------------------------------------------------------------------
// The loopback self-check
// ---------------------------------------------------------------------------------------------

/// Accepts exactly one certificate: the daemon's own. The handshake signature is really
/// verified, so the peer must also hold the key; the fingerprint alone could be replayed.
#[derive(Debug)]
struct OwnCert {
    sha256: [u8; 32],
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for OwnCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let seen: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if bool::from(seen.ct_eq(&self.sha256)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "the listener presented a certificate that is not this daemon's".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Where the daemon reaches its own listener: the address it listens on, or loopback when that
/// is the wildcard.
pub fn loopback_target(listen: SocketAddr) -> SocketAddr {
    let ip = match listen.ip() {
        IpAddr::V4(a) if a.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(a) if a.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, listen.port())
}

/// `GET /v1/health` against the daemon's own listener over TLS, accepting only the certificate
/// whose DER SHA-256 is `cert_sha256`. Success proves the API is serving with this daemon's
/// certificate and key: `200`, `ok: true`, and the appliance role.
pub async fn loopback_health(listen: SocketAddr, cert_sha256: [u8; 32]) -> Result<(), String> {
    let target = loopback_target(listen);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = OwnCert {
        sha256: cert_sha256,
        algs: provider.signature_verification_algorithms,
    };
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let request = async {
        let tcp = tokio::net::TcpStream::connect(target)
            .await
            .map_err(|e| format!("connect {target}: {e}"))?;
        let mut tls = connector
            .connect(ServerName::IpAddress(target.ip().into()), tcp)
            .await
            .map_err(|e| format!("TLS to {target}: {e}"))?;
        tls.write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .map_err(|e| format!("send: {e}"))?;
        let mut buf = Vec::new();
        // A peer that closes without a TLS close_notify still gave its answer; what was read
        // is judged below.
        let _ = (&mut tls).take(LOOPBACK_MAX).read_to_end(&mut buf).await;
        Ok::<_, String>(buf)
    };
    let buf = tokio::time::timeout(LOOPBACK_TIMEOUT, request)
        .await
        .map_err(|_| {
            format!(
                "no answer from {target} within {} s",
                LOOPBACK_TIMEOUT.as_secs()
            )
        })??;
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or("the answer is not an HTTP response")?;
    let status = head.lines().next().unwrap_or("");
    if !status.starts_with("HTTP/1.1 200") {
        return Err(format!("GET /v1/health answered {status:?}"));
    }
    let v: serde_json::Value = serde_json::from_str(body.trim())
        .map_err(|e| format!("GET /v1/health: the body is not JSON: {e}"))?;
    if v["ok"] != true || v["role"] != "appliance" {
        return Err("GET /v1/health did not answer ok for the appliance role".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The real probe
// ---------------------------------------------------------------------------------------------

/// The first certificate of a PEM file and its key, as the listener needs them.
pub fn load_identity(
    cert: &Path,
    key: &Path,
) -> Result<
    (
        Vec<CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ),
    String,
> {
    use rustls::pki_types::pem::PemObject;
    let certs = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "{}: no certificate in the PEM file",
            cert.display()
        ));
    }
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(key)
        .map_err(|e| format!("{}: {e}", key.display()))?;
    Ok((certs, key))
}

pub struct HostProbe {
    pub config_path: PathBuf,
    pub cfg: ApplianceConfig,
    pub sys: SysRoot,
    pub runner: Arc<dyn CommandRunner>,
    pub auth: Arc<RoleAuth>,
}

impl Probe for HostProbe {
    fn state_fs(&self) -> Result<StateFs, String> {
        let m = &self.cfg.state_mount;
        let fs = statvfs(m).map_err(|e| format!("{}: {e}", m.display()))?;
        let mounts = parse_mounts(&self.sys.proc("self/mounts").unwrap_or_default());
        // Mount targets have no trailing slash, except the root itself.
        let target = m.to_string_lossy();
        let target = match target.trim_end_matches('/') {
            "" => "/",
            t => t,
        };
        Ok(StateFs {
            mounted: mounts.iter().any(|x| x.target == target),
            read_only: fs.read_only,
            avail: fs.avail,
        })
    }

    fn config(&self) -> Result<(), String> {
        let c = Config::load(&self.config_path).map_err(|e| e.to_string())?;
        if c.role != Role::Appliance {
            return Err(format!(
                "{}: the role is not appliance",
                self.config_path.display()
            ));
        }
        let a = c.appliance().map_err(|e| e.to_string())?;
        BoardProfile::load(&a.board_profile)?;
        load_identity(&c.cert, &c.key)?;
        self.auth.loaded()
    }

    fn cgroup_controllers(&self) -> Result<Vec<String>, String> {
        // cgroup.controllers exists only at a cgroup2 mount (cgroup-v2.rst).
        let p = self.cfg.cgroup_root.join("cgroup.controllers");
        let t = read_capped(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        Ok(t.split_whitespace().map(String::from).collect())
    }

    fn missing_lxc_tools(&self) -> Vec<String> {
        LXC_TOOLS
            .iter()
            .filter(|t| {
                std::fs::metadata(self.cfg.lxc_bin_dir.join(t)).map_or(true, |m| {
                    !m.is_file() || m.permissions().mode() & 0o111 == 0
                })
            })
            .map(|t| t.to_string())
            .collect()
    }

    fn module(&self, name: &str) -> Result<(), String> {
        // A loaded (or built-in) module has a directory here; then there is nothing to load and
        // no process to start every thirty seconds.
        if self.sys.sys.join("module").join(name).is_dir() {
            return Ok(());
        }
        let o = self
            .runner
            .run(&self.cfg.modprobe, &[name], TOOL_TIMEOUT, TOOL_OUTPUT_MAX)
            .map_err(|e| e.to_string())?;
        if o.ok() {
            Ok(())
        } else {
            Err(format!(
                "modprobe {name}: exit {}: {}",
                o.code.map_or("signal".to_string(), |c| c.to_string()),
                o.stderr.lines().next().unwrap_or("").trim()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appliance::fake::FakeProbe;

    fn names(checks: &[HealthCheck], ok: bool) -> Vec<&str> {
        checks
            .iter()
            .filter(|c| c.ok == ok)
            .map(|c| c.name.as_str())
            .collect()
    }

    const ALL: [&str; 7] = [
        "state_rw",
        "config",
        "api_loopback",
        "cgroups",
        "lxc_tools",
        "mod_zfs",
        "mod_tun",
    ];

    #[test]
    fn every_gating_check_can_fail_on_its_own() {
        let good = FakeProbe::healthy();
        assert_eq!(names(&evaluate(&good, Ok(())), true), ALL);

        let fails = |p: &FakeProbe, lb: Result<(), String>| {
            names(&evaluate(p, lb), false)
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>()
        };
        let state = |s: StateFs| FakeProbe {
            state: Ok(s),
            ..FakeProbe::healthy()
        };
        let ok_fs = StateFs {
            mounted: true,
            read_only: false,
            avail: MIN_STATE_FREE + 1,
        };
        assert_eq!(fails(&state(ok_fs), Ok(())), Vec::<String>::new());
        // Exactly 50 MiB is not "more than 50 MiB".
        for bad in [
            StateFs {
                avail: MIN_STATE_FREE,
                ..ok_fs
            },
            StateFs {
                read_only: true,
                ..ok_fs
            },
            StateFs {
                mounted: false,
                ..ok_fs
            },
        ] {
            assert_eq!(fails(&state(bad), Ok(())), ["state_rw"], "{bad:?}");
        }
        let p = FakeProbe {
            state: Err("no such directory".into()),
            ..FakeProbe::healthy()
        };
        assert_eq!(fails(&p, Ok(())), ["state_rw"]);
        let p = FakeProbe {
            config: Err("no action token hash".into()),
            ..FakeProbe::healthy()
        };
        assert_eq!(fails(&p, Ok(())), ["config"]);
        assert_eq!(
            fails(&good, Err("connect refused".into())),
            ["api_loopback"]
        );
        for (controllers, _why) in [
            (Ok(vec!["cpu".to_string(), "io".into()]), "no memory"),
            (Ok(vec!["memory".to_string()]), "no cpu"),
            (
                Ok(vec!["cpuset".to_string(), "memory.x".into()]),
                "lookalikes",
            ),
            (Err("not cgroup2".to_string()), "v1"),
        ] {
            let p = FakeProbe {
                controllers,
                ..FakeProbe::healthy()
            };
            assert_eq!(fails(&p, Ok(())), ["cgroups"]);
        }
        let p = FakeProbe {
            missing_tools: vec!["lxc-stop".into()],
            ..FakeProbe::healthy()
        };
        assert_eq!(fails(&p, Ok(())), ["lxc_tools"]);
        for m in MODULES {
            let p = FakeProbe {
                failing_modules: vec![m.to_string()],
                ..FakeProbe::healthy()
            };
            assert_eq!(fails(&p, Ok(())), [format!("mod_{m}")]);
        }
    }

    #[test]
    fn the_file_is_written_only_when_all_pass_and_never_removed_after() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("run/concord/healthy");
        let w = HealthWriter::new(file.clone());
        assert!(!w.current().healthy && !w.current().healthy_file);
        let good = FakeProbe::healthy();

        // One failing check, whichever it is, writes nothing.
        for failing in ALL {
            let mut checks = evaluate(&good, Ok(()));
            checks.iter_mut().find(|c| c.name == failing).unwrap().ok = false;
            w.record(checks);
            assert!(!file.exists(), "{failing} failed and the file was written");
            let h = w.current();
            assert!(!h.healthy && !h.healthy_file && h.since.is_none());
        }
        // Nothing evaluated is not healthy either.
        w.record(Vec::new());
        assert!(!file.exists() && !w.current().healthy);

        w.record(evaluate(&good, Ok(())));
        assert!(file.exists());
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o644
        );
        let h = w.current();
        assert!(h.healthy && h.healthy_file);
        let since = h.since.unwrap();
        assert_eq!(h.checks.len(), ALL.len());

        // A later failure shows in the checks and leaves the file: the trial has ended.
        w.record(evaluate(&good, Err("listener gone".into())));
        let h = w.current();
        assert!(file.exists() && h.healthy_file);
        assert!(!h.healthy && h.since.is_none());
        assert_eq!(names(&h.checks, false), ["api_loopback"]);
        // Healthy again keeps counting from the recovery, and rewrites nothing.
        w.record(evaluate(&good, Ok(())));
        assert!(w.current().since.unwrap() >= since);

        // A daemon restarted after the file was written reports it without owning the claim.
        let again = HealthWriter::new(file.clone());
        assert!(again.current().healthy_file && !again.current().healthy);
    }

    #[test]
    fn an_unwritable_health_directory_is_not_reported_as_written() {
        let d = tempfile::tempdir().unwrap();
        // A file where the directory should be: the marker cannot be created.
        std::fs::write(d.path().join("run"), "x").unwrap();
        let w = HealthWriter::new(d.path().join("run/healthy"));
        w.record(evaluate(&FakeProbe::healthy(), Ok(())));
        let h = w.current();
        assert!(h.healthy && !h.healthy_file);
    }

    #[test]
    fn the_real_probe_reads_the_mounts_the_cgroup_root_the_tools_and_the_modules() {
        use crate::appliance::fake::FnRunner;
        use crate::runner::{Output, RunError};
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let w = |rel: &str, text: &str, mode: u32| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let state = root.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let mounts = |targets: &[&str]| {
            let text: String = targets
                .iter()
                .map(|t| format!("/dev/x {t} ext4 rw 0 0\n"))
                .collect();
            w("proc/self/mounts", &text, 0o644);
        };
        w(
            "cg/cgroup.controllers",
            "cpuset cpu io memory pids\n",
            0o644,
        );
        w("bin/lxc-start", "", 0o755);
        w("bin/lxc-info", "", 0o755);
        w("bin/lxc-stop", "", 0o644);
        std::fs::create_dir_all(root.join("sys/module/zfs")).unwrap();
        let mut cfg = ApplianceConfig::defaults(root);
        cfg.state_mount = state.clone();
        cfg.cgroup_root = root.join("cg");
        cfg.lxc_bin_dir = root.join("bin");
        let probe = |cfg: ApplianceConfig, modprobe_ok: bool| HostProbe {
            config_path: root.join("agent.toml"),
            cfg,
            sys: SysRoot::under(root),
            runner: Arc::new(FnRunner(
                move |p: &Path, a: &[&str]| -> Result<Output, RunError> {
                    assert_eq!((p, a), (Path::new("/usr/sbin/modprobe"), &["tun"][..]));
                    Ok(Output {
                        code: Some(if modprobe_ok { 0 } else { 1 }),
                        stdout: String::new(),
                        stderr: "modprobe: FATAL: Module tun not found\n".into(),
                    })
                },
            )),
            auth: Arc::new(RoleAuth::from_files(&root.join("i"), &root.join("a"))),
        };
        let p = probe(cfg.clone(), true);

        // Mounted means a line of its own in the mount table, not a directory of the root.
        let s = state.to_string_lossy().into_owned();
        mounts(&["/", &s]);
        let fs = p.state_fs().unwrap();
        assert!(fs.mounted && !fs.read_only && fs.avail > 0);
        mounts(&["/", &format!("{s}x"), &format!("{s}/sub")]);
        assert!(!p.state_fs().unwrap().mounted);
        // A trailing slash in the config, and the root as the state mount, still match.
        mounts(&["/", &s]);
        let mut slash = cfg.clone();
        slash.state_mount = format!("{s}/").into();
        assert!(probe(slash, true).state_fs().unwrap().mounted);
        let mut rootfs = cfg.clone();
        rootfs.state_mount = "/".into();
        assert!(probe(rootfs, true).state_fs().unwrap().mounted);
        let mut gone = cfg.clone();
        gone.state_mount = root.join("absent");
        assert!(probe(gone, true).state_fs().is_err());

        assert_eq!(
            p.cgroup_controllers().unwrap(),
            ["cpuset", "cpu", "io", "memory", "pids"]
        );
        let mut v1 = cfg.clone();
        v1.cgroup_root = root.join("nowhere");
        assert!(probe(v1, true).cgroup_controllers().is_err());
        // Present means a file someone can execute.
        assert_eq!(p.missing_lxc_tools(), ["lxc-stop"]);
        // A loaded module needs no modprobe (the runner would refuse `zfs`); one that is not
        // loaded is whatever modprobe makes of it.
        assert_eq!(p.module("zfs"), Ok(()));
        assert_eq!(p.module("tun"), Ok(()));
        let e = probe(cfg.clone(), false).module("tun").unwrap_err();
        assert!(e.contains("exit 1") && e.contains("not found"), "{e}");
        // The config check fails closed on a config that does not load.
        assert!(p.config().is_err());
    }

    #[test]
    fn the_wildcard_listen_address_is_reached_over_loopback() {
        let t = |s: &str| loopback_target(s.parse().unwrap()).to_string();
        assert_eq!(t("0.0.0.0:8017"), "127.0.0.1:8017");
        let v6 = |ip: Ipv6Addr| SocketAddr::new(IpAddr::V6(ip), 8017);
        assert_eq!(
            loopback_target(v6(Ipv6Addr::UNSPECIFIED)),
            v6(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(t("192.0.2.7:8017"), "192.0.2.7:8017");
    }
}
