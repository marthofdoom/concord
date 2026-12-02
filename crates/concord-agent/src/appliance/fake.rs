//! Fakes of the appliance backends, and a router built on them. They are part of the library,
//! not test-only, so the controller's tests can run its client and poller against the same
//! routes a board serves.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_core::appliance::{BootctlStatus, ImportablePool, ScriptCheck};

use super::board::BoardProfile;
use super::bootctl::Bootctl;
use super::guests::{GuestBackend, GuestStats};
use super::health::{HealthWriter, Probe, StateFs, MIN_STATE_FREE};
use super::http::ApplianceApp;
use super::sys::SysRoot;
use super::zfs::{Zfs, ZfsError, ZfsSnapshot};
use crate::auth::{hash_token, RoleAuth};
use crate::hostfacts::HostFactsSource;
use crate::runner::{CommandRunner, Output, RunError};

/// A runner that answers from a closure instead of starting a process.
pub struct FnRunner<F>(pub F);

impl<F> CommandRunner for FnRunner<F>
where
    F: Fn(&Path, &[&str]) -> Result<Output, RunError> + Send + Sync,
{
    fn run(
        &self,
        program: &Path,
        args: &[&str],
        _: Duration,
        _: usize,
    ) -> Result<Output, RunError> {
        (self.0)(program, args)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `concord-bootctl` as text: what `status` and `script-check` print.
pub struct FakeBootctl {
    pub status: Mutex<Result<String, String>>,
    pub script_check: Mutex<Result<String, String>>,
    pub confirm_done: Mutex<Result<bool, String>>,
    pub version: Option<String>,
    /// How many times `script-check` ran.
    pub script_checks: AtomicUsize,
}

/// `concord-bootctl status` on a board running its confirmed slot A.
pub const STATUS_NORMAL: &str = "booted_slot=A\nbooted_trial=0\nbooted_why=normal\nbooted_script=main\nbooted_src=main\nstate=valid\nactive=A\ntrial=-\ntrial_tries_left=0\nunconfirmed_boots=0\nlast_trial_failed=-\nauto_switched=no\nscript_candidate=-\n";
/// `concord-bootctl script-check` with all three copies intact.
pub const SCRIPT_CHECK_OK: &str = "boot.scr=ok sha256=dd6ce8230d463fa3\nboot.scr.bak=ok sha256=dd6ce8230d463fa3\nraw=ok sha256=dd6ce8230d463fa3\n";

impl Default for FakeBootctl {
    fn default() -> Self {
        FakeBootctl {
            status: Mutex::new(Ok(STATUS_NORMAL.into())),
            script_check: Mutex::new(Ok(SCRIPT_CHECK_OK.into())),
            confirm_done: Mutex::new(Ok(true)),
            version: Some("00000000".into()),
            script_checks: AtomicUsize::new(0),
        }
    }
}

impl Bootctl for FakeBootctl {
    fn status(&self) -> Result<BootctlStatus, String> {
        let text = lock(&self.status).clone()?;
        BootctlStatus::from_text(&text).map_err(|e| e.to_string())
    }
    fn script_check(&self) -> Result<ScriptCheck, String> {
        self.script_checks.fetch_add(1, Ordering::SeqCst);
        let text = lock(&self.script_check).clone()?;
        ScriptCheck::from_text(&text).map_err(|e| e.to_string())
    }
    fn boot_confirm_done(&self) -> Result<bool, String> {
        lock(&self.confirm_done).clone()
    }
    fn version(&self) -> Option<String> {
        self.version.clone()
    }
}

pub struct FakeZfs {
    pub snapshot: Mutex<Result<ZfsSnapshot, ZfsError>>,
    pub importable: Mutex<Result<Vec<ImportablePool>, ZfsError>>,
    /// How many times the pools were read.
    pub reads: AtomicUsize,
}

impl Default for FakeZfs {
    fn default() -> Self {
        FakeZfs {
            snapshot: Mutex::new(Ok(ZfsSnapshot::default())),
            importable: Mutex::new(Ok(Vec::new())),
            reads: AtomicUsize::new(0),
        }
    }
}

impl Zfs for FakeZfs {
    fn snapshot(&self) -> Result<ZfsSnapshot, ZfsError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        lock(&self.snapshot).clone()
    }
    fn importable(&self) -> Result<Vec<ImportablePool>, ZfsError> {
        lock(&self.importable).clone()
    }
}

#[derive(Default)]
pub struct FakeGuests {
    pub configs: Mutex<BTreeMap<u32, String>>,
    pub running: Mutex<BTreeMap<u32, Option<u32>>>,
    pub stats: Mutex<BTreeMap<u32, GuestStats>>,
    /// Set to make every read fail.
    pub broken: Mutex<Option<String>>,
}

impl FakeGuests {
    fn check(&self) -> Result<(), String> {
        lock(&self.broken).clone().map_or(Ok(()), Err)
    }
}

impl GuestBackend for FakeGuests {
    fn configs(&self) -> Result<Vec<(u32, String)>, String> {
        self.check()?;
        Ok(lock(&self.configs)
            .iter()
            .map(|(v, c)| (*v, c.clone()))
            .collect())
    }
    fn config(&self, vmid: u32) -> Result<Option<String>, String> {
        self.check()?;
        Ok(lock(&self.configs).get(&vmid).cloned())
    }
    fn running(&self) -> Result<BTreeMap<u32, Option<u32>>, String> {
        self.check()?;
        Ok(lock(&self.running).clone())
    }
    fn stats(&self, vmid: u32, _pid: Option<u32>) -> GuestStats {
        lock(&self.stats).get(&vmid).cloned().unwrap_or_default()
    }
}

/// A health probe with every answer settable.
#[derive(Clone, Debug)]
pub struct FakeProbe {
    pub state: Result<StateFs, String>,
    pub config: Result<(), String>,
    pub controllers: Result<Vec<String>, String>,
    pub missing_tools: Vec<String>,
    pub failing_modules: Vec<String>,
}

impl FakeProbe {
    /// A board on which every gating check passes.
    pub fn healthy() -> Self {
        FakeProbe {
            state: Ok(StateFs {
                mounted: true,
                read_only: false,
                avail: MIN_STATE_FREE * 10,
            }),
            config: Ok(()),
            controllers: Ok(vec![
                "cpuset".into(),
                "cpu".into(),
                "io".into(),
                "memory".into(),
            ]),
            missing_tools: Vec::new(),
            failing_modules: Vec::new(),
        }
    }
}

impl Probe for FakeProbe {
    fn state_fs(&self) -> Result<StateFs, String> {
        self.state.clone()
    }
    fn config(&self) -> Result<(), String> {
        self.config.clone()
    }
    fn cgroup_controllers(&self) -> Result<Vec<String>, String> {
        self.controllers.clone()
    }
    fn missing_lxc_tools(&self) -> Vec<String> {
        self.missing_tools.clone()
    }
    fn module(&self, name: &str) -> Result<(), String> {
        if self.failing_modules.iter().any(|m| m == name) {
            Err(format!("modprobe {name}: exit 1"))
        } else {
            Ok(())
        }
    }
}

/// The fakes behind a [`fake_app`], kept so a test can change what the board "has".
pub struct Fakes {
    pub guests: Arc<FakeGuests>,
    pub zfs: Arc<FakeZfs>,
    pub bootctl: Arc<FakeBootctl>,
    pub health: Arc<HealthWriter>,
}

/// The tokens a [`fake_app`] accepts.
pub const FAKE_INVENTORY_TOKEN: &str = "fake-inventory-token";
pub const FAKE_ACTION_TOKEN: &str = "fake-action-token";

/// An appliance on fakes: node `node`, the given board profile, and host files under `root`
/// (`<root>/proc`, `<root>/sys`, `<root>/dev`, `<root>/etc`, with state in `<root>/state`).
pub fn fake_app(node: &str, profile: BoardProfile, root: &Path) -> (ApplianceApp, Fakes) {
    fake_app_pinned(node, profile, root, "AA:BB:CC")
}

/// As [`fake_app`], reporting `fingerprint` as the certificate it is served with.
pub fn fake_app_pinned(
    node: &str,
    profile: BoardProfile,
    root: &Path,
    fingerprint: &str,
) -> (ApplianceApp, Fakes) {
    let fakes = Fakes {
        guests: Arc::new(FakeGuests::default()),
        zfs: Arc::new(FakeZfs::default()),
        bootctl: Arc::new(FakeBootctl::default()),
        health: Arc::new(HealthWriter::new(root.join("run/concord/healthy"))),
    };
    let sys = SysRoot::under(root);
    let app = ApplianceApp::with_ttl(
        super::http::Parts {
            auth: Arc::new(RoleAuth::new(
                hash_token(FAKE_INVENTORY_TOKEN),
                hash_token(FAKE_ACTION_TOKEN),
            )),
            node: node.to_string(),
            fingerprint: fingerprint.into(),
            profile: Arc::new(profile),
            facts: Arc::new(HostFactsSource {
                proc_dir: sys.proc.clone(),
                sys_dir: sys.sys.clone(),
                required_modules: Vec::new(),
                page_size: 4096,
            }),
            sys,
            state_mount: root.join("state"),
            state_dir: root.join("state/concord"),
            rootfs: root.to_path_buf(),
            guests: fakes.guests.clone(),
            zfs: fakes.zfs.clone(),
            bootctl: fakes.bootctl.clone(),
            health: fakes.health.clone(),
        },
        // Fakes cost nothing to read, and a test changes them between requests.
        Duration::ZERO,
    );
    (app, fakes)
}

/// A fake board served over TLS on a loopback port, through the daemon's own `serve` and its
/// real router: what the controller's client and poller are tested against. The certificate
/// is made for the test, and `fingerprint` is the pin a controller would configure for it.
/// The server stops when this is dropped.
pub struct FakeServer {
    pub addr: SocketAddr,
    /// SHA-256 of the certificate, upper-case hex pairs joined by colons, as a controller pins.
    pub fingerprint: String,
    /// The board's node name, as the server reports it.
    pub node: String,
    pub fakes: Fakes,
    task: tokio::task::JoinHandle<()>,
}

impl FakeServer {
    /// A board `node` whose host files are built under `root` (see [`fake_tree`]): no guests,
    /// no pool, a normal bootctl, and [`FAKE_INVENTORY_TOKEN`] / [`FAKE_ACTION_TOKEN`] as its
    /// tokens. Nobody is on the allow list, so only a caller on the board itself, such as a test
    /// on the same host, is admitted, exactly as on a board.
    pub async fn start(node: &str, root: &Path) -> std::io::Result<FakeServer> {
        use sha2::Digest;
        let other = |e: &dyn std::fmt::Display| std::io::Error::other(e.to_string());
        fake_tree(root);
        std::fs::write(root.join("proc/uptime"), "3600.25 100.00\n")?;
        std::fs::write(root.join("proc/loadavg"), "0.10 0.20 0.30 1/100 4242\n")?;
        let profile = BoardProfile::parse(FAKE_PROFILE).map_err(|e| other(&e))?;
        let made = rcgen::generate_simple_self_signed(vec!["concord-agent".to_string()])
            .map_err(|e| other(&e))?;
        let der = made.cert.der().clone();
        let fingerprint = crate::setup::colon_hex(sha2::Sha256::digest(der.as_ref()).as_slice());
        let key = rustls::pki_types::PrivateKeyDer::try_from(made.key_pair.serialize_der())
            .map_err(|e| other(&e))?;
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| other(&e))?
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .map_err(|e| other(&e))?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (app, fakes) = fake_app_pinned(node, profile, root, &fingerprint);
        let task = tokio::spawn(async move {
            let _ = crate::http::serve(
                listener,
                tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
                super::http::router(app),
                crate::http::Admit::ListedOnly(Vec::new()),
            )
            .await;
        });
        Ok(FakeServer {
            addr,
            fingerprint,
            node: node.to_string(),
            fakes,
            task,
        })
    }

    /// `https://127.0.0.1:PORT`, the form a controller's `api_url` takes.
    pub fn url(&self) -> String {
        format!("https://{}", self.addr)
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A board profile (`board.toml`) for a fake board.
pub const FAKE_PROFILE: &str = r#"
profile = "example-board"
model = "Example Board 1"
soc = "Example SoC"
isa_level = "armv8.0-a"
base_mac_ifname = "end0"
bridge = "br0"

[[ports]]
label = "WAN"
ifname = "lan1"
kind = "switch_port"
uplink = true

[[ports]]
label = "LAN"
ifname = "lan0"
kind = "switch_port"

[[usb_ports]]
label = "USB"
bus = "usb1"
max_mbps = 5000

[bootctl]
kind = "concord-bootctl"
slots = ["A", "B"]
trial_deadline_s = 600
commands = ["install", "set-trial", "cancel-trial", "ack", "script-check"]
"#;

/// A fixture tree with one eMMC (the state partition on it) and one USB disk: the host files a
/// [`fake_app`] reads under its `root` (and a [`FAKE_PROFILE`] board is read from).
pub fn fake_tree(root: &Path) {
    let w = |rel: &str, text: &str| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    w("sys/class/net/end0/address", "02:00:00:aa:bb:01\n");
    w("sys/class/net/lan1/address", "02:00:00:aa:bb:02\n");
    w("sys/class/net/lan1/operstate", "up\n");
    w("sys/class/net/lan1/speed", "1000\n");
    w("sys/class/net/lan0/address", "02:00:00:aa:bb:03\n");
    w("sys/class/net/lan0/operstate", "down\n");
    w("sys/class/net/lan0/speed", "-1\n");
    w("sys/class/net/br0/operstate", "up\n");
    w(
        "sys/class/watchdog/watchdog0/identity",
        "Example Watchdog\n",
    );
    w("sys/class/watchdog/watchdog0/timeout", "180\n");
    w("etc/machine-id", "0123456789abcdef0123456789abcdef\n");
    w(
        "proc/cpuinfo",
        "processor\t: 0\nFeatures\t: fp asimd aes\n\nprocessor\t: 1\nFeatures\t: fp asimd aes\n",
    );
    w("proc/meminfo", "MemTotal:         973824 kB\nMemFree:          500000 kB\nMemAvailable:     800000 kB\nSwapTotal:        262140 kB\nSwapFree:         262140 kB\n");
    w(
        "proc/self/mounts",
        "/dev/mmcblk1p4 /state ext4 rw,relatime 0 0\ntank/video /pool/mnt/video zfs rw 0 0\n",
    );
    // The eMMC and its partitions.
    w(
        "sys/devices/platform/soc/mmc0/block/mmcblk1/size",
        "15269888\n",
    );
    w("sys/devices/platform/soc/mmc0/block/mmcblk1/device/x", "");
    w(
        "sys/devices/platform/soc/mmc0/block/mmcblk1/mmcblk1p4/partition",
        "4\n",
    );
    w(
        "sys/devices/platform/soc/mmc0/block/mmcblk1/mmcblk1p2/partition",
        "2\n",
    );
    // A USB disk, one level below the USB device that carries the ids.
    w("sys/devices/platform/soc/usb1/1-1/idVendor", "152d\n");
    w("sys/devices/platform/soc/usb1/1-1/idProduct", "0578\n");
    w("sys/devices/platform/soc/usb1/1-1/speed", "5000\n");
    w(
        "sys/devices/platform/soc/usb1/1-1/1-1:1.0/host0/block/sda/size",
        "2000\n",
    );
    w(
        "sys/devices/platform/soc/usb1/1-1/1-1:1.0/host0/block/sda/device/x",
        "",
    );
    w(
        "sys/devices/platform/soc/usb1/1-1/1-1:1.0/host0/block/sda/sda1/partition",
        "1\n",
    );
    // Not physical: no device link.
    w("sys/devices/virtual/block/zram0/size", "524288\n");
    std::fs::create_dir_all(root.join("sys/block")).unwrap();
    for (name, target) in [
        ("mmcblk1", "../devices/platform/soc/mmc0/block/mmcblk1"),
        (
            "sda",
            "../devices/platform/soc/usb1/1-1/1-1:1.0/host0/block/sda",
        ),
        ("zram0", "../devices/virtual/block/zram0"),
    ] {
        symlink(target, root.join("sys/block").join(name)).unwrap();
    }
    std::fs::create_dir_all(root.join("dev/disk/by-id")).unwrap();
    std::fs::create_dir_all(root.join("dev/disk/by-partlabel")).unwrap();
    for (dir, name, target) in [
        ("by-id", "wwn-0x5000000000000001", "../../sda"),
        ("by-id", "usb-Example_Disk_0001-0:0", "../../sda"),
        ("by-id", "usb-Example_Disk_0001-0:0-part1", "../../sda1"),
        ("by-id", "mmc-EXAMPLE_0x1234", "../../mmcblk1"),
        ("by-partlabel", "state", "../../mmcblk1p4"),
        ("by-partlabel", "slot-a", "../../mmcblk1p2"),
    ] {
        symlink(target, root.join("dev/disk").join(dir).join(name)).unwrap();
    }
}
