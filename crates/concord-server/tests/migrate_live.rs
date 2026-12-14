//! The migration engine against two nested PVE nodes, through the harness's
//! guard: the server's own `Moves`, leases, store and inventory poller, with
//! the confined clients as every host's API. Off unless `CONCORD_IT=1` and
//! `CONCORD_IT_CONFIG` names a harness config with a `[migrate_target]`;
//! without them each test prints why it skipped and passes. See
//! `docs/TESTBED.md`.
//!
//! Run with `--test-threads=1`: the cases share the scratch VMID range.
//!
//! A move that completes leaves its source copy stopped and locked `migrate`
//! (only root can remove it: `testbed/nested/scratch-retire.sh`), and
//! destroying the copy that arrived drops that VMID's grant on the target
//! (`scratch-acl.sh --migrate-target` puts it back).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use concord_harness::{connect, Confined, HarnessConfig};
use concord_inventory::{InventoryConfig, Poller};
use concord_migrate::{Remote, Tuning};
use concord_pve::{
    api_path, wait_for_task, ApiToken, HttpPveClient, Method, PveApi, PveError, Secret, TaskOutcome,
};
use concord_server::leases::{self, Leases};
use concord_server::migrate::{MigHost, MigrateState};
use concord_server::moves::Moves;
use concord_store::{Migration, Store};
use serde_json::Value;

type H = Arc<Confined<HttpPveClient>>;

/// Set for the child of the crash test: the state directory to run in.
const CRASH_DIR: &str = "CONCORD_IT_CRASH_DIR";
const CRASH_VMID: &str = "CONCORD_IT_CRASH_VMID";
/// Slow enough that a 1 GiB disk is still moving when the test acts on it.
const SLOW_KIB: u32 = 8192;

fn gate() -> Option<HarnessConfig> {
    if std::env::var("CONCORD_IT").as_deref() != Ok("1") {
        eprintln!(
            "skipped: set CONCORD_IT=1 and CONCORD_IT_CONFIG to run against the nested estate"
        );
        return None;
    }
    let path = std::env::var_os("CONCORD_IT_CONFIG")
        .map(PathBuf::from)
        .expect("CONCORD_IT=1 but CONCORD_IT_CONFIG is not set");
    let cfg = HarnessConfig::load(&path).unwrap_or_else(|e| panic!("{e}"));
    if cfg.migrate_target.is_none() {
        eprintln!("skipped: the harness config has no [migrate_target]");
        return None;
    }
    Some(cfg)
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// A Concord over the two nodes: what `main` builds, with the guard between
/// it and each host.
struct Estate {
    cfg: HarnessConfig,
    src: H,
    dst: H,
    src_node: String,
    dst_node: String,
    store: Arc<Store>,
    leases: Arc<Leases>,
    moves: Arc<Moves>,
    poller: tokio::sync::Mutex<Poller>,
}

/// The target's token as the source's PVE is given it. Read here, as the
/// server reads it from its secrets file; it leaves this process only inside
/// the one parameter the guard checks.
fn remote(cfg: &HarnessConfig) -> Remote {
    let t = cfg.migrate_target.as_ref().expect("migrate target");
    let line = std::fs::read_to_string(&t.token_file).expect("target token file");
    let (id, secret) = line.trim_end().split_once('=').expect("token file shape");
    assert_eq!(id, t.token_id, "the token file holds another token");
    let (user, name) = ApiToken::parse_full_id(id).expect("token id");
    let node = cfg.nodes.iter().find(|n| n.name == t.node).expect("node");
    let port = node
        .api
        .rsplit_once(':')
        .expect("api")
        .1
        .parse()
        .expect("port");
    Remote {
        token: ApiToken::new(user, name, Secret::new(secret)),
        fingerprint: node.fingerprint.parse().expect("fingerprint"),
        port,
    }
}

async fn estate(cfg: HarnessConfig, state_dir: &Path) -> Estate {
    let src: H = Arc::new(connect(&cfg).await.unwrap_or_else(|e| panic!("{e}")));
    let side = cfg.migrate_target_side().unwrap_or_else(|e| panic!("{e}"));
    let dst: H = Arc::new(connect(&side).await.unwrap_or_else(|e| panic!("{e}")));
    let (src_node, dst_node) = (cfg.endpoint.clone(), side.endpoint.clone());
    let ip = |node: &str| {
        let n = cfg.nodes.iter().find(|n| n.name == node).expect("node");
        n.api.rsplit_once(':').and_then(|(h, _)| h.parse().ok())
    };
    let host = |name: &str, api: &H, remote: Result<Arc<Remote>, String>| MigHost {
        name: name.to_string(),
        api: api.clone(),
        migrate: Ok(api.clone() as Arc<dyn PveApi>),
        agent: None,
        agents: None,
        api_ip: ip(name),
        remote,
        enrolled: None,
    };
    let hosts = vec![
        host(
            &src_node,
            &src,
            Err("the source is not a target here".into()),
        ),
        host(&dst_node, &dst, Ok(Arc::new(remote(&cfg)))),
    ];
    let (poller, inventory) = Poller::new(
        vec![
            (src_node.clone(), src.clone() as Arc<dyn PveApi>),
            (dst_node.clone(), dst.clone() as Arc<dyn PveApi>),
        ],
        InventoryConfig::default(),
    );
    let store = Arc::new(Store::open(&state_dir.join("concord.db")).expect("store"));
    let instance = leases::instance_id(state_dir).expect("instance id");
    let leases = Leases::new(store.clone(), instance);
    let state = MigrateState {
        store: store.clone(),
        inventory,
        hosts: Arc::new(hosts),
    };
    let tuning = Tuning {
        poll: Duration::from_secs(1),
        ..Tuning::default()
    };
    let moves = Moves::new(state, leases.clone(), None, tuning);
    Estate {
        cfg,
        src,
        dst,
        src_node,
        dst_node,
        store,
        leases,
        moves,
        poller: tokio::sync::Mutex::new(poller),
    }
}

async fn wait(h: &H, node: &str, v: &Value, secs: u64) -> Result<(), String> {
    let upid = v.as_str().ok_or("write did not return a UPID")?;
    match wait_for_task(
        h.as_ref(),
        node,
        upid,
        Duration::from_secs(1),
        Duration::from_secs(secs),
    )
    .await
    .map_err(err)?
    {
        TaskOutcome::Ok | TaskOutcome::Warnings(_) => Ok(()),
        other => Err(format!("task {upid}: {other:?}")),
    }
}

async fn post(h: &H, node: &str, path: &[&str], params: &[(&str, String)]) -> Result<(), String> {
    let p = api_path(path).map_err(err)?;
    let v = h.request(Method::Post, &p, params).await.map_err(err)?;
    wait(h, node, &v, 180).await
}

async fn get(h: &H, path: &[&str]) -> Result<Value, PveError> {
    h.request(Method::Get, &api_path(path)?, &[]).await
}

/// `(status, lock)` of a guest, or `None` when the node has no such VMID.
async fn seen(h: &H, node: &str, kind: &str, vmid: u32) -> Option<(String, Option<String>)> {
    let free = h
        .request(
            Method::Get,
            "/cluster/nextid",
            &[("vmid", vmid.to_string())],
        )
        .await
        .is_ok();
    if free {
        return None;
    }
    let v = get(
        h,
        &["nodes", node, kind, &vmid.to_string(), "status", "current"],
    )
    .await
    .unwrap_or_else(|e| panic!("status of {kind} {vmid} on {node}: {e}"));
    Some((
        v["status"].as_str().unwrap_or_default().to_string(),
        v["lock"].as_str().map(str::to_string),
    ))
}

impl Estate {
    /// The first scratch VMID free on both nodes that the target token may
    /// still receive (PVE drops a guest's `/vms/{vmid}` ACL with the guest).
    async fn free_vmid(&self) -> u32 {
        for vmid in self.cfg.vmid_first..=self.cfg.vmid_last {
            let q = [("vmid", vmid.to_string())];
            let a = self.src.request(Method::Get, "/cluster/nextid", &q).await;
            let b = self.dst.request(Method::Get, "/cluster/nextid", &q).await;
            let path = format!("/vms/{vmid}");
            let granted = self
                .dst
                .request(
                    Method::Get,
                    "/access/permissions",
                    &[("path", path.clone())],
                )
                .await
                .is_ok_and(|v| v[&path]["VM.Allocate"] == 1);
            if a.is_ok() && b.is_ok() && granted {
                return vmid;
            }
        }
        panic!(
            "no scratch VMID is free on both nodes and granted on the target: run \
             scratch-retire.sh on the source and scratch-acl.sh --migrate-target on the target"
        );
    }

    /// A VM with one empty 1 GiB disk and no network device.
    async fn create_vm(&self, vmid: u32, start: bool) {
        let storage = &self.cfg.storages[0];
        let n = &self.src_node;
        post(
            &self.src,
            n,
            &["nodes", n, "qemu"],
            &[
                ("vmid", vmid.to_string()),
                ("name", format!("{}{vmid}", self.cfg.name_prefix)),
                ("pool", self.cfg.pool.clone()),
                ("memory", "64".into()),
                ("cores", "1".into()),
                ("scsi0", format!("{storage}:1")),
            ],
        )
        .await
        .unwrap();
        if start {
            let id = vmid.to_string();
            post(
                &self.src,
                n,
                &["nodes", n, "qemu", &id, "status", "start"],
                &[],
            )
            .await
            .unwrap();
        }
    }

    /// A running container from the harness's template.
    async fn create_ct(&self, vmid: u32) {
        let storage = &self.cfg.storages[0];
        let (n, id) = (&self.src_node, vmid.to_string());
        post(
            &self.src,
            n,
            &["nodes", n, "lxc"],
            &[
                ("vmid", id.clone()),
                ("ostemplate", self.cfg.template.clone()),
                ("storage", storage.clone()),
                ("rootfs", format!("{storage}:1")),
                ("pool", self.cfg.pool.clone()),
                ("hostname", format!("{}{vmid}", self.cfg.name_prefix)),
                ("memory", "64".into()),
                ("swap", "0".into()),
                ("unprivileged", "1".into()),
            ],
        )
        .await
        .unwrap();
        post(
            &self.src,
            n,
            &["nodes", n, "lxc", &id, "status", "start"],
            &[],
        )
        .await
        .unwrap();
    }

    /// Starts the move as the server would for an API call, after one
    /// inventory cycle so that the guest is in the snapshot.
    async fn start(&self, vmid: u32, bwlimit: Option<u32>) -> String {
        self.poller.lock().await.run_cycle().await;
        match self
            .moves
            .start(&self.src_node, vmid, &self.dst_node, bwlimit, "harness")
        {
            Ok(id) => id,
            Err(_) => panic!("the move of {vmid} could not be started"),
        }
    }

    async fn until(
        &self,
        id: &str,
        secs: u64,
        what: &str,
        f: impl Fn(&Migration) -> bool,
    ) -> Migration {
        let begun = Instant::now();
        loop {
            if let Some(m) = self.store.migration(id).unwrap() {
                if f(&m) {
                    return m;
                }
                assert!(
                    m.ended.is_none(),
                    "migration {id} ended before it was {what}: {:?} {:?}",
                    m.outcome,
                    m.reason
                );
            }
            assert!(
                begun.elapsed() < Duration::from_secs(secs),
                "migration {id} was not {what} within {secs} s"
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    async fn ended(&self, id: &str) -> Migration {
        let begun = Instant::now();
        loop {
            if let Some(m) = self
                .store
                .migration(id)
                .unwrap()
                .filter(|m| m.ended.is_some())
            {
                self.print(&m);
                return m;
            }
            assert!(
                begun.elapsed() < Duration::from_secs(900),
                "migration {id} did not end"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// The journal, for the run's log, checked for the target's secret
    /// before a line of it is printed.
    fn print(&self, m: &Migration) {
        let steps = self.store.migration_steps(&m.id).unwrap();
        let text = format!("{m:?} {steps:?}");
        let secret = self.cfg.remote_endpoint().unwrap();
        assert!(
            !secret.secret_in(&text),
            "the journal holds the target token's secret"
        );
        eprintln!(
            "--- migration {}: {} {} {} -> {} mode={} upid={:?}",
            m.id, m.kind, m.vmid, m.host, m.dst, m.mode, m.upid
        );
        for s in &steps {
            eprintln!(
                "  {:>2} {} {} {}",
                s.seq,
                s.t - m.started,
                s.state,
                s.detail
            );
        }
        eprintln!(
            "  outcome={:?} source_copy={:?} path={:?} maps={}",
            m.outcome, m.source_copy, m.path, m.mapping_json
        );
    }

    /// Removes what the case left that this token may remove: the copy on
    /// the target, and an unlocked copy on the source. A source copy locked
    /// `migrate` is root's (`scratch-retire.sh`).
    async fn cleanup(&self, kind: &str, vmid: u32) {
        self.cleanup_kind(kind, vmid).await
    }

    async fn cleanup_kind(&self, kind: &str, vmid: u32) {
        for (h, node) in [(&self.dst, &self.dst_node), (&self.src, &self.src_node)] {
            // A VMID that is taken by the other kind of guest is not this one.
            let id = vmid.to_string();
            let Ok(v) = get(h, &["nodes", node, kind, &id, "status", "current"]).await else {
                continue;
            };
            let (status, lock) = (
                v["status"].as_str().unwrap_or_default().to_string(),
                v["lock"].as_str().map(str::to_string),
            );
            if lock.is_some() {
                eprintln!("{kind} {vmid} on {node}: locked {lock:?}, left for scratch-retire.sh");
                continue;
            }
            let id = vmid.to_string();
            if status != "stopped" {
                post(h, node, &["nodes", node, kind, &id, "status", "stop"], &[])
                    .await
                    .unwrap();
            }
            let p = api_path(&["nodes", node, kind, &id]).unwrap();
            let v = h
                .request(Method::Delete, &p, &[("purge", "1".into())])
                .await
                .unwrap();
            wait(h, node, &v, 180).await.unwrap();
        }
    }

    fn no_refusals(&self) {
        assert!(self.src.refusals().is_empty(), "{:?}", self.src.refusals());
        assert!(self.dst.refusals().is_empty(), "{:?}", self.dst.refusals());
    }

    /// Migration tasks for the guest that the source lists since `since`.
    async fn migration_tasks(&self, kind: &str, vmid: u32, since: u64) -> Vec<String> {
        let p = api_path(&["nodes", &self.src_node, "tasks"]).unwrap();
        let t = if kind == "qemu" {
            "qmigrate"
        } else {
            "vzmigrate"
        };
        let v = self
            .src
            .request(
                Method::Get,
                &p,
                &[
                    ("vmid", vmid.to_string()),
                    ("typefilter", t.to_string()),
                    ("source", "all".to_string()),
                    ("since", since.to_string()),
                ],
            )
            .await
            .unwrap();
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| t["upid"].as_str().map(str::to_string))
            .collect()
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A completed move: the journal says so, and the two nodes agree.
async fn completes(e: &Estate, kind: &str, vmid: u32, mode: &str, running: bool) -> Migration {
    let id = e.start(vmid, None).await;
    let m = e.ended(&id).await;
    arrived(e, kind, vmid, mode, running, &m).await;
    m
}

async fn arrived(e: &Estate, kind: &str, vmid: u32, mode: &str, running: bool, m: &Migration) {
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{:?}", m.reason);
    assert_eq!(m.mode, mode);
    assert_eq!(m.source_copy.as_deref(), Some("locked-migrate"));
    let want = if running { "running" } else { "stopped" };
    assert_eq!(
        seen(&e.dst, &e.dst_node, kind, vmid).await,
        Some((want.to_string(), None))
    );
    assert_eq!(
        seen(&e.src, &e.src_node, kind, vmid).await,
        Some(("stopped".to_string(), Some("migrate".to_string())))
    );
    // The lease went with the move.
    assert!(e.leases.get(&e.src_node, vmid).unwrap().is_none());
    eprintln!(
        "{kind} {vmid}: {want} on {}, source copy stopped and locked migrate",
        e.dst_node
    );
}

#[tokio::test]
async fn a_running_vm_moves_live() {
    let Some(cfg) = gate() else { return };
    let dir = tempfile::tempdir().unwrap();
    let e = estate(cfg, dir.path()).await;
    let vmid = e.free_vmid().await;
    e.create_vm(vmid, true).await;
    completes(&e, "qemu", vmid, "online", true).await;
    e.cleanup("qemu", vmid).await;
    e.no_refusals();
}

#[tokio::test]
async fn a_stopped_vm_moves_offline() {
    let Some(cfg) = gate() else { return };
    let dir = tempfile::tempdir().unwrap();
    let e = estate(cfg, dir.path()).await;
    let vmid = e.free_vmid().await;
    e.create_vm(vmid, false).await;
    completes(&e, "qemu", vmid, "offline", false).await;
    e.cleanup("qemu", vmid).await;
    e.no_refusals();
}

#[tokio::test]
async fn a_running_container_moves_in_restart_mode() {
    let Some(cfg) = gate() else { return };
    let dir = tempfile::tempdir().unwrap();
    let e = estate(cfg, dir.path()).await;
    let vmid = e.free_vmid().await;
    e.create_ct(vmid).await;
    completes(&e, "lxc", vmid, "restart", true).await;
    e.cleanup("lxc", vmid).await;
    e.no_refusals();
}

/// A guest with a network device: the target applies the config as its
/// token, and for a `netN` that needs SDN.Use on the bridge there. The
/// harness's token cannot give a guest a NIC, so root does, on the stopped
/// VM (`testbed/nested/scratch-nic.sh`, which the VMID is appended to).
#[tokio::test]
async fn a_running_vm_with_a_nic_moves_live() {
    let Some(cfg) = gate() else { return };
    let Some(cmd) = std::env::var("CONCORD_IT_NIC").ok() else {
        eprintln!(
            "skipped: set CONCORD_IT_NIC (scratch-nic.sh) to run the case of a guest with a NIC"
        );
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let e = estate(cfg, dir.path()).await;
    let vmid = e.free_vmid().await;
    e.create_vm(vmid, false).await;
    let st = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("{cmd} {vmid}"))
        .status()
        .expect("running the NIC command");
    assert!(st.success(), "CONCORD_IT_NIC failed");
    let (n, id) = (&e.src_node, vmid.to_string());
    let nic = |v: &Value| v["net0"].as_str().map(str::to_string);
    let before = nic(&get(&e.src, &["nodes", n, "qemu", &id, "config"])
        .await
        .unwrap())
    .expect("the VM has no net0 after CONCORD_IT_NIC");
    let bridge = before
        .split(',')
        .find_map(|p| p.strip_prefix("bridge="))
        .expect("net0 names no bridge")
        .to_string();
    post(
        &e.src,
        n,
        &["nodes", n, "qemu", &id, "status", "start"],
        &[],
    )
    .await
    .unwrap();
    let m = completes(&e, "qemu", vmid, "online", true).await;
    // The NIC went as a bridge map, and is on the target as it was.
    let to = &e.cfg.migrate_target.as_ref().unwrap().bridge;
    assert!(
        m.mapping_json.contains(&format!("\"{bridge}:{to}\"")),
        "{}",
        m.mapping_json
    );
    let d = &e.dst_node;
    let after = nic(&get(&e.dst, &["nodes", d, "qemu", &id, "config"])
        .await
        .unwrap());
    assert_eq!(after.as_deref(), Some(before.as_str()));
    eprintln!("qemu {vmid}: net0 on {d} is {before}");
    e.cleanup("qemu", vmid).await;
    e.no_refusals();
}

/// The target is slow to answer the source's `/cluster/status`, which
/// Proxmox asks for before it forks the task: this Concord's request ends
/// without an answer, and the task exists only afterwards. The engine must
/// keep the lease, find the task and follow it; nothing is sent twice.
/// `CONCORD_IT_SLOW` (`testbed/nested/scratch-slow.sh`) makes the target deaf
/// to the source for long enough that the source's connection gets through
/// only on a retry after the 30 s this suite's clients wait.
#[tokio::test]
async fn a_task_forked_after_the_request_was_given_up_is_found_and_followed() {
    let Some(cfg) = gate() else { return };
    if std::env::var_os("CONCORD_IT_SLOW").is_none() {
        eprintln!("skipped: set CONCORD_IT_SLOW (scratch-slow.sh) to run the slow-target case");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let e = estate(cfg, dir.path()).await;
    let vmid = e.free_vmid().await;
    e.create_vm(vmid, true).await;
    let since = now() - 5;
    shell("CONCORD_IT_SLOW");
    let id = e.start(vmid, None).await;
    // The answer is lost, and the engine says so before any task is known.
    let begun = Instant::now();
    loop {
        let steps = e.store.migration_steps(&id).unwrap();
        if steps
            .iter()
            .any(|s| s.detail.contains("got no definite answer"))
        {
            break;
        }
        let m = e.store.migration(&id).unwrap();
        assert!(
            m.as_ref()
                .is_none_or(|m| m.upid.is_none() && m.ended.is_none()),
            "the request was answered in time, so the case proved nothing: {m:?}"
        );
        assert!(
            begun.elapsed() < Duration::from_secs(90),
            "no answer was lost"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    eprintln!(
        "the request ended without an answer after {} s",
        begun.elapsed().as_secs()
    );
    // Not given up: the move is open and the guest still held.
    let m = e.store.migration(&id).unwrap().unwrap();
    assert_eq!((m.state.as_str(), m.ended), ("starting", None));
    let lease = e
        .store
        .lease(&e.src_node, vmid)
        .unwrap()
        .expect("the lease");
    assert!(lease.holder.ends_with(&format!("/{id}")));
    let m = e.ended(&id).await;
    arrived(&e, "qemu", vmid, "online", true, &m).await;
    let upid = m.upid.clone().expect("the adopted task");
    let tasks = e.migration_tasks("qemu", vmid, since).await;
    assert_eq!(tasks, [upid], "the move was sent more than once");
    e.cleanup("qemu", vmid).await;
    e.no_refusals();
}

struct Unfill;

impl Drop for Unfill {
    fn drop(&mut self) {
        let cmd = std::env::var_os("CONCORD_IT_UNFILL").unwrap_or_default();
        let ok = std::process::Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            eprintln!("CONCORD_IT_UNFILL failed: the target's scratch storage may still be full");
        }
    }
}

/// Runs one of the two commands that fill and free the target's scratch
/// storage (`testbed/nested/scratch-fill.sh`), named by the environment.
fn shell(var: &str) -> bool {
    let Some(cmd) = std::env::var_os(var) else {
        return false;
    };
    let st = std::process::Command::new("sh")
        .arg("-c")
        .arg(&cmd)
        .status()
        .expect("running the fill command");
    assert!(st.success(), "{var} failed");
    true
}

#[tokio::test]
async fn a_move_that_fails_on_a_full_target_leaves_both_hosts_as_they_were() {
    let Some(cfg) = gate() else { return };
    if std::env::var_os("CONCORD_IT_FILL").is_none()
        || std::env::var_os("CONCORD_IT_UNFILL").is_none()
    {
        eprintln!("skipped: set CONCORD_IT_FILL and CONCORD_IT_UNFILL (scratch-fill.sh) to run the full-target case");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let e = estate(cfg, dir.path()).await;
    let vmid = e.free_vmid().await;
    e.create_ct(vmid).await;
    // The preflight passes on an empty target; the storage fills once the
    // transfer is under way.
    let id = e.start(vmid, Some(2048)).await;
    e.until(&id, 120, "transferring", |m| m.state == "transferring")
        .await;
    // Freed again whatever happens next: a full scratch storage fails
    // every later case.
    let _unfill = Unfill;
    shell("CONCORD_IT_FILL");
    let m = e.ended(&id).await;
    drop(_unfill);
    assert_eq!(m.outcome.as_deref(), Some("failed"), "{:?}", m.reason);
    assert_eq!(m.source_copy, None);
    // Proxmox restarted the container on the source and removed what it
    // had made on the target.
    assert_eq!(
        seen(&e.src, &e.src_node, "lxc", vmid).await,
        Some(("running".to_string(), None))
    );
    assert_eq!(seen(&e.dst, &e.dst_node, "lxc", vmid).await, None);
    assert!(e.leases.get(&e.src_node, vmid).unwrap().is_none());
    e.cleanup("lxc", vmid).await;
    e.no_refusals();
}

/// What a cancel leaves, on both nodes and in the journal. Stopping the
/// source's task kills its tunnel with it, so Proxmox restores the source
/// (unlocks it; starts a container again) but cannot tell the target to
/// clean up: the unfinished copy stays there, locked, and only root removes
/// it (`scratch-retire.sh --arrivals`). The engine says exactly that, with
/// the command, instead of calling the cancel clean.
async fn cancelled(e: &Estate, kind: &str, vmid: u32, id: &str, left: (&str, &str), fix: &str) {
    let (_, _, progress) = e.moves.get(id).ok().flatten().expect("the move");
    eprintln!("progress at cancel: {progress:?}");
    assert!(e.moves.cancel(id).unwrap());
    let m = e.ended(id).await;
    assert_eq!(
        seen(&e.src, &e.src_node, kind, vmid).await,
        Some(("running".to_string(), None))
    );
    assert_eq!(
        seen(&e.dst, &e.dst_node, kind, vmid).await,
        Some((left.0.to_string(), Some(left.1.to_string())))
    );
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    let why = m.reason.unwrap_or_default();
    for part in ["cancelled: ", "it did not move", fix] {
        assert!(why.contains(part), "{part:?} is not in {why:?}");
    }
    assert_eq!(m.source_copy, None);
    assert!(e.leases.get(&e.src_node, vmid).unwrap().is_none());
    e.cleanup(kind, vmid).await;
    e.no_refusals();
}

#[tokio::test]
async fn a_cancel_mid_transfer_leaves_the_vm_running_on_the_source() {
    let Some(cfg) = gate() else { return };
    let dir = tempfile::tempdir().unwrap();
    let e = estate(cfg, dir.path()).await;
    let vmid = e.free_vmid().await;
    e.create_vm(vmid, true).await;
    // An empty disk mirrors in seconds whatever the limit, so the cancel
    // goes in as soon as the task exists: PVE is then setting up the tunnel
    // or mirroring.
    let id = e.start(vmid, Some(SLOW_KIB)).await;
    e.until(&id, 120, "transferring", |m| m.state == "transferring")
        .await;
    let fix = format!("`qm stop {vmid} --skiplock 1 && qm unlock {vmid} && qm destroy {vmid}`");
    cancelled(&e, "qemu", vmid, &id, ("running", "migrate"), &fix).await;
}

/// A container's volume is sent whole, so the limit holds the transfer open
/// and the cancel lands well inside it. Proxmox has stopped the container by
/// then, and starts it on the source again.
#[tokio::test]
async fn a_cancel_mid_transfer_restarts_the_container_on_the_source() {
    let Some(cfg) = gate() else { return };
    let dir = tempfile::tempdir().unwrap();
    let e = estate(cfg, dir.path()).await;
    let vmid = e.free_vmid().await;
    e.create_ct(vmid).await;
    let id = e.start(vmid, Some(2048)).await;
    e.until(&id, 120, "transferring", |m| m.state == "transferring")
        .await;
    tokio::time::sleep(Duration::from_secs(15)).await;
    let fix = format!(
        "`pct unlock {vmid} && pct destroy {vmid}` on {}. What had arrived of its volumes stays",
        e.dst_node
    );
    cancelled(&e, "lxc", vmid, &id, ("stopped", "create"), &fix).await;
}

/// The child of the crash test: a Concord that starts a slow move and is
/// killed while it runs. Does nothing unless the parent set its directory.
#[tokio::test]
async fn crash_child() {
    let Some(dir) = std::env::var_os(CRASH_DIR).map(PathBuf::from) else {
        return;
    };
    let cfg = gate().expect("the child runs with the parent's configuration");
    let vmid: u32 = std::env::var(CRASH_VMID).unwrap().parse().unwrap();
    let e = estate(cfg, &dir).await;
    let id = e.start(vmid, Some(SLOW_KIB)).await;
    std::fs::write(dir.join("migration-id"), &id).unwrap();
    // Until killed.
    tokio::time::sleep(Duration::from_secs(3600)).await;
}

#[tokio::test]
async fn a_concord_killed_mid_transfer_resumes_the_move_and_sends_nothing_twice() {
    let Some(cfg) = gate() else { return };
    if std::env::var_os(CRASH_DIR).is_some() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let e = estate(cfg, dir.path()).await;
    let vmid = e.free_vmid().await;
    e.create_vm(vmid, true).await;
    let since = now() - 5;

    // A second Concord process on the same state directory starts the move.
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["crash_child", "--exact", "--nocapture", "--test-threads=1"])
        .env(CRASH_DIR, dir.path())
        .env(CRASH_VMID, vmid.to_string())
        .spawn()
        .expect("starting the child");
    let id_file = dir.path().join("migration-id");
    let begun = Instant::now();
    let id = loop {
        if let Ok(id) = std::fs::read_to_string(&id_file) {
            break id;
        }
        assert!(
            begun.elapsed() < Duration::from_secs(120),
            "the child never started the move"
        );
        assert!(child.try_wait().unwrap().is_none(), "the child ended early");
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    let before = e
        .until(&id, 120, "transferring", |m| {
            m.state == "transferring" && m.upid.is_some()
        })
        .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    // SIGKILL: no destructor runs, nothing is released or journaled.
    child.kill().unwrap();
    child.wait().unwrap();
    eprintln!(
        "the child was killed with the move in state {:?}, task {:?}",
        before.state, before.upid
    );
    let m = e.store.migration(&id).unwrap().unwrap();
    assert_eq!((m.state.as_str(), m.ended), ("transferring", None));
    // What the dead run left: its lease, and the task still running on
    // the source.
    let lease = e
        .store
        .lease(&e.src_node, vmid)
        .unwrap()
        .expect("the dead run's lease");
    assert_eq!(lease.purpose, "migration");
    assert!(lease.holder.ends_with(&format!("/{id}")));
    let upid = before.upid.clone().unwrap();
    let st = e.src.task_status(&e.src_node, &upid).await.unwrap();
    eprintln!("task after the kill: {st:?}");

    // This Concord starts on that state, as `main` does, its poller running.
    e.poller.lock().await.run_cycle().await;
    let handles = e.moves.spawn_recover().unwrap();
    assert_eq!(handles.len(), 1);
    for h in handles {
        h.await.unwrap();
    }
    let m = e.ended(&id).await;
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{:?}", m.reason);
    assert_eq!(m.upid.as_deref(), Some(upid.as_str()));
    assert_eq!(
        seen(&e.dst, &e.dst_node, "qemu", vmid).await,
        Some(("running".to_string(), None))
    );
    assert_eq!(
        seen(&e.src, &e.src_node, "qemu", vmid).await,
        Some(("stopped".to_string(), Some("migrate".to_string())))
    );
    // One migration task for the guest, the one the dead run started.
    let tasks = e.migration_tasks("qemu", vmid, since).await;
    assert_eq!(tasks, [upid], "the move was sent more than once");
    assert!(e.leases.get(&e.src_node, vmid).unwrap().is_none());
    e.cleanup("qemu", vmid).await;
    e.no_refusals();
}

/// Clears the scratch range of what an interrupted run left: every guest in
/// it that this token may remove, on both nodes. Only with
/// `CONCORD_IT_SWEEP=1`.
#[tokio::test]
async fn sweep() {
    if std::env::var("CONCORD_IT_SWEEP").as_deref() != Ok("1") {
        return;
    }
    let Some(cfg) = gate() else { return };
    let dir = tempfile::tempdir().unwrap();
    let e = estate(cfg, dir.path()).await;
    for vmid in e.cfg.vmid_first..=e.cfg.vmid_last {
        for (h, node) in [(&e.dst, &e.dst_node), (&e.src, &e.src_node)] {
            let id = vmid.to_string();
            for kind in ["qemu", "lxc"] {
                if get(h, &["nodes", node, kind, &id, "status", "current"])
                    .await
                    .is_ok()
                {
                    eprintln!("sweep: {kind} {vmid} on {node}");
                }
            }
        }
        for kind in ["qemu", "lxc"] {
            let on = |h: &H, node: &str| {
                let (h, node, id) = (h.clone(), node.to_string(), vmid.to_string());
                async move {
                    get(&h, &["nodes", &node, kind, &id, "status", "current"])
                        .await
                        .is_ok()
                }
            };
            if on(&e.src, &e.src_node).await || on(&e.dst, &e.dst_node).await {
                e.cleanup_kind(kind, vmid).await;
            }
        }
    }
}
