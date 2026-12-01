//! Fakes of the appliance backends, and a router built on them. They are part of the library,
//! not test-only, so the controller's tests can run its client and poller against the same
//! routes a board serves.

use std::collections::BTreeMap;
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
            fingerprint: "AA:BB:CC".into(),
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
