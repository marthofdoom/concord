//! The engine over two scripted hosts: the preflight's healthy world, plus a
//! `Sim` whose answers a test changes as the "migration" proceeds.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use concord_core::GuestKind;
use concord_placement::{ArchFit, Occupancy};
use concord_pve::{api_path, ApiToken, Method, MockPve, PveApi, PveError, Secret};
use concord_store::Store;
use serde_json::{json, Value};

use super::{endpoint, guest, qemu_cfg, qemu_world, Fake, Paths};
use crate::engine::{
    Engine, EngineError, GuestLeases, Held, Move, Outcome, Remote, Tuning, SOURCE_LOCKED,
};
use crate::gather::{AgentFault, Endpoint};
use crate::verify::{self, Maps, Verdict};
use crate::Request;

const SECRET: &str = "5ec7e75e-cafe-4bad-8eed-c0ffee000009";

type Answer = Result<Value, PveError>;
type Hook = Box<dyn Fn(&Sim) + Send + Sync>;

type Call = (Method, String, Vec<(String, String)>);

/// A host whose answers can be replaced while a test runs, and that records
/// every call. A hook runs when its route is called, before the answer.
struct Sim {
    base: Arc<MockPve>,
    over: Mutex<HashMap<(Method, String), Answer>>,
    calls: Mutex<Vec<Call>>,
    hooks: Mutex<Vec<(Method, String, Arc<Hook>)>>,
}

impl Sim {
    fn new(base: Arc<MockPve>) -> Arc<Sim> {
        Arc::new(Sim {
            base,
            over: Mutex::default(),
            calls: Mutex::default(),
            hooks: Mutex::default(),
        })
    }

    fn set(&self, method: Method, path: &str, a: Answer) {
        self.over.lock().unwrap().insert((method, path.into()), a);
    }

    fn get(&self, path: &str, v: Value) {
        self.set(Method::Get, path, Ok(v));
    }

    fn hook(&self, method: Method, path: &str, f: impl Fn(&Sim) + Send + Sync + 'static) {
        self.hooks
            .lock()
            .unwrap()
            .push((method, path.into(), Arc::new(Box::new(f))));
    }

    fn count(&self, method: Method, path: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, p, _)| *m == method && p == path)
            .count()
    }

    fn writes(&self) -> Vec<(Method, String)> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _, _)| *m != Method::Get)
            .map(|(m, p, _)| (*m, p.clone()))
            .collect()
    }

    fn params(&self, method: Method, path: &str) -> Vec<(String, String)> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .find(|(m, p, _)| *m == method && p == path)
            .map(|(_, _, q)| q.clone())
            .unwrap_or_default()
    }
}

#[async_trait]
impl PveApi for Sim {
    async fn request(&self, method: Method, path: &str, params: &[(&str, String)]) -> Answer {
        self.calls.lock().unwrap().push((
            method,
            path.to_string(),
            params
                .iter()
                .map(|(k, v)| ((*k).to_string(), v.clone()))
                .collect(),
        ));
        // Outside the lock: a hook may add hooks or answers.
        let hooks: Vec<Arc<Hook>> = self
            .hooks
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, p, _)| *m == method && p == path)
            .map(|(_, _, f)| f.clone())
            .collect();
        for f in hooks {
            f(self);
        }
        let over = self
            .over
            .lock()
            .unwrap()
            .get(&(method, path.to_string()))
            .cloned();
        match over {
            Some(a) => a,
            None => self.base.request(method, path, params).await,
        }
    }
}

#[derive(Default)]
struct Leases {
    /// `acquire host/vmid job` and `release host/vmid`, in order.
    log: Arc<Mutex<Vec<String>>>,
    held_by_other: Option<String>,
    /// Set by a test to break every lease handed out.
    lost: Arc<AtomicBool>,
}

struct Hold(Arc<Mutex<Vec<String>>>, String, Arc<AtomicBool>);

impl Held for Hold {
    fn is_held(&self) -> bool {
        !self.2.load(Ordering::SeqCst)
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.0.lock().unwrap().push(format!("release {}", self.1));
    }
}

impl GuestLeases for Leases {
    fn acquire(&self, host: &str, vmid: u32, job: &str) -> Result<Box<dyn Held>, String> {
        if let Some(why) = &self.held_by_other {
            return Err(why.clone());
        }
        let key = format!("{host}/{vmid}");
        self.log
            .lock()
            .unwrap()
            .push(format!("acquire {key} {job}"));
        Ok(Box::new(Hold(self.log.clone(), key, self.lost.clone())))
    }
}

/// A source agent whose restore does what root's unlock and start would
/// show, or refuses; and the target's agent a restore needs (see
/// [`restorers`]).
fn restorer(w: World, fail: bool) -> (World, Arc<Fake>) {
    let (w, f, _) = restorers(w, fail);
    (w, f)
}

/// [`restorer`], with the target's agent as well: its release locks the
/// stopped copy there as the real one does, and its removal frees the VMID.
fn restorers(mut w: World, fail: bool) -> (World, Arc<Fake>, Arc<Fake>) {
    let (f, t) = (Arc::new(Fake::new()), Arc::new(Fake::new()));
    if fail {
        f.fail("restore", AgentFault::Failed("the agent said no".into()));
    } else {
        let src = w.src.clone();
        f.on("restore", move || src.get(STATUS, status(true, None)));
    }
    let tgt = w.tgt.clone();
    t.on("release", move || {
        tgt.get(STATUS, status(false, Some("migrate")))
    });
    let tgt = w.tgt.clone();
    t.on("remove_arrival", move || tgt.get(NEXTID, json!(101)));
    w.a.agent = Some(f.clone());
    w.b.agent = Some(t.clone());
    (w, f, t)
}

const STATUS: &str = "/nodes/node1/qemu/101/status/current";
const CONFIG: &str = "/nodes/node1/qemu/101/config";
const MIGRATE: &str = "/nodes/node1/qemu/101/remote_migrate";
const TASKS: &str = "/nodes/node1/tasks";
const STOP: &str = "/nodes/node1/qemu/101/status/stop";
const START: &str = "/nodes/node1/qemu/101/status/start";
const GUEST: &str = "/nodes/node1/qemu/101";
const NEXTID: &str = "/cluster/nextid";
const CONTENT: &str = "/nodes/node1/storage/local/content";

/// The captured `status/current` of VM 101, in the state asked for.
fn status(running: bool, lock: Option<&str>) -> Value {
    static BASE: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    let mut v = BASE
        .get_or_init(|| super::fixture("9.2.28")[STATUS].clone())
        .clone();
    v["status"] = json!(if running { "running" } else { "stopped" });
    if let Some(l) = lock {
        v["lock"] = json!(l);
    }
    v
}

/// The VM's config: the preflight's, with the UUID every real VM carries.
fn cfg() -> Value {
    let mut c = qemu_cfg();
    c["smbios1"] = json!("uuid=11111111-1111-4111-8111-111111111111");
    c
}

fn upid(kind: &str, start: u64) -> String {
    format!("UPID:node1:0000C0DE:00ABCDEF:{start:08X}:{kind}:101:user3@pve!token-3:")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A task's status, log and own path.
fn task_paths(upid: &str) -> (String, String, String) {
    let base = api_path(&["nodes", "node1", "tasks", upid]).unwrap();
    (format!("{base}/status"), format!("{base}/log"), base)
}

fn ended(exit: &str) -> Value {
    json!({"status": "stopped", "exitstatus": exit})
}

/// PVE's answer to `nextid` for a VMID in use.
fn taken() -> Answer {
    Err(PveError::Http {
        status: 400,
        message: "Parameter verification failed.".into(),
        errors: Some(json!({"vmid": "VM 101 already exists on node 'node1'"})),
    })
}

fn tuning() -> Tuning {
    Tuning {
        poll: Duration::from_millis(5),
        start_wait: Duration::from_millis(150),
        settle: Duration::from_millis(400),
        verify_wait: Duration::from_millis(400),
        task_wait: Duration::from_secs(2),
        stall_after: Duration::from_secs(60),
        max_duration: Duration::from_secs(20),
    }
}

struct World {
    src: Arc<Sim>,
    tgt: Arc<Sim>,
    a: Endpoint,
    b: Endpoint,
    store: Arc<Store>,
    leases: Arc<Mutex<Vec<String>>>,
    lost: Arc<AtomicBool>,
    remote: Remote,
    upid: String,
}

/// The preflight's healthy world with a running VM 101 on `a`, nothing on
/// `b`, and a `remote_migrate` that answers with a task that runs.
fn world() -> World {
    let (sp, tp): (Paths, Paths) = qemu_world();
    let (mut a, am) = endpoint("a", &sp, true);
    let (mut b, bm) = endpoint("b", &tp, true);
    let (src, tgt) = (Sim::new(am), Sim::new(bm));
    a.api = src.clone();
    a.migrate = Ok(src.clone());
    b.api = tgt.clone();
    b.migrate = Ok(tgt.clone());
    let upid = upid("qmigrate", now());
    src.get(STATUS, status(true, None));
    src.get(CONFIG, cfg());
    src.set(Method::Post, MIGRATE, Ok(json!(upid)));
    src.get(TASKS, json!([]));
    let (st, log, _) = task_paths(&upid);
    src.get(&st, json!({"status": "running"}));
    src.get(&log, json!([{"n": 1, "t": "no content"}]));
    World {
        src,
        tgt,
        a,
        b,
        store: Arc::new(Store::in_memory().unwrap()),
        leases: Arc::default(),
        lost: Arc::default(),
        remote: Remote {
            token: ApiToken::new("user3@pve", "token-3", Secret::new(SECRET)),
            fingerprint: ["AB"; 32].join(":").parse().unwrap(),
            port: 8006,
        },
        upid,
    }
}

/// The guest is on the target as a real move leaves it: running there, its
/// config and disks as the source's, the source stopped and locked.
fn arrive(src: &Sim, tgt: &Sim) {
    src.get(STATUS, status(false, Some("migrate")));
    tgt.set(Method::Get, NEXTID, taken());
    tgt.get(STATUS, status(true, None));
    tgt.get(CONFIG, cfg());
    tgt.get(
        CONTENT,
        json!([
            {"volid": "local:101/vm-101-disk-0.qcow2", "size": 32u64 << 30},
            {"volid": "local:101/vm-101-disk-1.raw", "size": 4u64 << 20},
            {"volid": "local:101/vm-101-cloudinit.qcow2", "size": 4u64 << 20},
        ]),
    );
}

impl World {
    fn engine(&self) -> Engine {
        self.engine_with(tuning())
    }

    fn engine_with(&self, t: Tuning) -> Engine {
        let leases = Leases {
            log: self.leases.clone(),
            held_by_other: None,
            lost: self.lost.clone(),
        };
        Engine::new(self.store.clone(), Arc::new(leases), t)
    }

    /// The task ends `exit` the first time its status is read, and `then`
    /// shows what it left behind.
    fn task_ends(&self, exit: &'static str, then: impl Fn(&Sim) + Send + Sync + 'static) {
        let (st, _, _) = task_paths(&self.upid);
        let path = st.clone();
        self.src.hook(Method::Get, &st, move |s| {
            s.get(&path, ended(exit));
            then(s);
        });
    }

    async fn run(
        &self,
        engine: &Engine,
        id: &str,
    ) -> Result<concord_store::Migration, EngineError> {
        let g = guest(GuestKind::Qemu, 101, cfg());
        engine
            .run(Move {
                id: id.into(),
                request: Request {
                    source: &self.a,
                    target: &self.b,
                    guest: &g,
                    user_rules: &[],
                    occupancy: &Occupancy::new(),
                    target_flag: None,
                    arch: ArchFit::default(),
                },
                remote: &self.remote,
                bwlimit: Some(51200),
                user: "admin",
            })
            .await
    }

    async fn resume(&self, id: &str) -> Result<concord_store::Migration, EngineError> {
        self.engine()
            .resume(id, &self.a, &self.b, &self.remote.token)
            .await
    }

    async fn until(&self, id: &str, state: &str) {
        for _ in 0..2000 {
            if matches!(self.store.migration(id), Ok(Some(m)) if m.state == state) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("migration {id} never reached {state}");
    }

    fn states(&self, id: &str) -> Vec<String> {
        self.store
            .migration_steps(id)
            .unwrap()
            .into_iter()
            .map(|s| s.state)
            .collect()
    }

    /// Everything the journal holds for the move, as text.
    fn journal(&self, id: &str) -> String {
        let m = self.store.migration(id).unwrap().unwrap();
        let steps = self.store.migration_steps(id).unwrap();
        format!("{m:?} {steps:?}")
    }
}

fn reason(m: &concord_store::Migration) -> &str {
    m.reason.as_deref().unwrap_or("")
}

#[tokio::test]
async fn a_live_move_is_journaled_before_it_is_sent_verified_and_leaves_the_source_locked() {
    let w = world();
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| arrive(s, &tgt));
    // What the journal holds at the moment Proxmox is called.
    let at_send: Arc<Mutex<Vec<String>>> = Arc::default();
    let (store, seen) = (w.store.clone(), at_send.clone());
    w.src.hook(Method::Post, MIGRATE, move |_| {
        let m = store.migration("m1").unwrap().unwrap();
        seen.lock()
            .unwrap()
            .extend([m.state, m.mode, m.path.unwrap_or_default()]);
    });
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert_eq!(
        *at_send.lock().unwrap(),
        ["starting", "online", "192.0.2.2"]
    );
    assert_eq!(
        w.states("m1"),
        [
            "created",
            "preflight",
            "preparing",
            "starting",
            "transferring",
            "verifying",
            "completed"
        ]
    );
    assert_eq!(m.upid.as_deref(), Some(w.upid.as_str()));
    assert_eq!(m.source_copy.as_deref(), Some(SOURCE_LOCKED));
    assert!(m.was_running);
    assert_eq!(
        m.mapping_json,
        Maps::new("local:local", "vmbr0:vmbr0").to_json()
    );
    // Exactly one write, to the source, with the pinned endpoint and the
    // source kept.
    assert_eq!(w.src.writes(), [(Method::Post, MIGRATE.to_string())]);
    assert!(w.tgt.writes().is_empty());
    let p: HashMap<String, String> = w.src.params(Method::Post, MIGRATE).into_iter().collect();
    assert_eq!(
        p["target-endpoint"],
        format!(
            "host=192.0.2.2,port=8006,fingerprint={},apitoken=PVEAPIToken=user3@pve!token-3={SECRET}",
            w.remote.fingerprint
        )
    );
    assert_eq!(p["target-storage"], "local:local");
    assert_eq!(p["target-bridge"], "vmbr0:vmbr0");
    assert_eq!(p["target-vmid"], "101");
    assert_eq!(p["online"], "1");
    assert_eq!(p["bwlimit"], "51200");
    assert!(!p.contains_key("delete") && !p.contains_key("restart"));
    // The secret is in that one parameter and nowhere in the journal.
    assert!(!w.journal("m1").contains(SECRET));
    assert_eq!(
        *w.leases.lock().unwrap(),
        ["acquire a/101 m1", "release a/101"]
    );
}

#[tokio::test]
async fn a_failing_preflight_or_a_held_lease_refuses_and_sends_nothing() {
    // The target has no room: the preflight's own refusal is the reason.
    let w = world();
    w.tgt.get(
        "/nodes/node1/storage",
        json!([super::dir("local", 1 << 30, "images,rootdir", false)]),
    );
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("refused"));
    assert!(
        reason(&m).contains("migrate is not supported"),
        "{}",
        reason(&m)
    );
    assert!(w.src.writes().is_empty() && w.tgt.writes().is_empty());
    assert_eq!(
        *w.leases.lock().unwrap(),
        ["acquire a/101 m1", "release a/101"]
    );

    // Someone else holds the guest: not even the preflight runs.
    let w = world();
    let engine = Engine::new(
        w.store.clone(),
        Arc::new(Leases {
            log: w.leases.clone(),
            held_by_other: Some("guest a/101 is held by oci-update".into()),
            lost: Arc::default(),
        }),
        tuning(),
    );
    let m = w.run(&engine, "m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("refused"));
    assert_eq!(reason(&m), "guest a/101 is held by oci-update");
    assert_eq!(w.states("m2"), ["created", "refused"]);
    assert!(w.src.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_second_move_of_a_guest_in_flight_is_busy() {
    let w = Arc::new(world());
    let engine = Arc::new(w.engine());
    // The first never ends by itself: its task keeps running.
    let (e, w2) = (engine.clone(), w.clone());
    let first = tokio::spawn(async move { w2.run(&e, "m1").await });
    w.until("m1", "transferring").await;
    assert!(matches!(w.run(&engine, "m2").await, Err(EngineError::Busy)));
    assert_eq!(w.src.count(Method::Post, MIGRATE), 1);
    first.abort();
}

#[tokio::test]
async fn a_refusal_by_proxmox_fails_clean_and_is_not_sent_again() {
    let w = world();
    w.src.set(
        Method::Post,
        MIGRATE,
        Err(PveError::Http {
            status: 403,
            message: format!("target said no to {SECRET}"),
            errors: None,
        }),
    );
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"));
    let why = reason(&m);
    assert!(
        why.contains("Proxmox refused the migration") && why.contains("<redacted>"),
        "{why}"
    );
    assert!(why.contains("unlocked and running as before"), "{why}");
    assert!(!w.journal("m1").contains(SECRET));
    assert_eq!(w.src.count(Method::Post, MIGRATE), 1);
    // A definite no needs no look at the task list.
    assert_eq!(w.src.count(Method::Get, TASKS), 0);
}

/// The task list answers `[]` until it has been read `after` times, then
/// lists the world's task. `held` records whether the guest's lease was
/// still held at that moment.
fn task_shows_late(w: &World, after: usize) -> Arc<AtomicBool> {
    let held = Arc::new(AtomicBool::new(false));
    let (reads, leases, upid, h) = (
        Arc::new(Mutex::new(0)),
        w.leases.clone(),
        w.upid.clone(),
        held.clone(),
    );
    w.src.hook(Method::Get, TASKS, move |s| {
        let mut n = reads.lock().unwrap();
        *n += 1;
        if *n == after {
            let released = leases
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.starts_with("release"));
            h.store(!released, Ordering::SeqCst);
            s.get(TASKS, json!([{"upid": upid}]));
        }
    });
    held
}

#[tokio::test]
async fn a_task_proxmox_forks_long_after_the_request_was_given_up_is_still_followed() {
    // The target is slow to answer the source's `/cluster/status`: Concord's
    // request times out, and the task shows in the list only later. The
    // same when the proxy in front of the daemon gives up first (596).
    let answers = [
        PveError::Timeout,
        PveError::Http {
            status: 596,
            message: format!("Connection timed out, said {SECRET}"),
            errors: None,
        },
        PveError::Transport("connection reset".into()),
    ];
    for (i, lost) in answers.into_iter().enumerate() {
        let w = world();
        w.src.set(Method::Post, MIGRATE, Err(lost));
        let held = task_shows_late(&w, 4);
        let tgt = w.tgt.clone();
        w.task_ends("OK", move |s| arrive(s, &tgt));
        let id = format!("m{i}");
        let m = w.run(&w.engine(), &id).await.unwrap();
        assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
        assert_eq!(m.upid.as_deref(), Some(w.upid.as_str()));
        assert!(held.load(Ordering::SeqCst), "the lease was given up early");
        assert_eq!(w.src.count(Method::Get, TASKS), 4);
        assert_eq!(w.src.count(Method::Post, MIGRATE), 1);
        // The wait is in the journal, without the secret.
        let j = w.journal(&id);
        assert!(
            j.contains("got no definite answer") && !j.contains(SECRET),
            "{j}"
        );
    }

    // A 5xx that nothing follows is a failure only once the wait is over,
    // and is not called a refusal.
    let w = world();
    w.src.set(
        Method::Post,
        MIGRATE,
        Err(PveError::Http {
            status: 500,
            message: "remote: failed to query cluster status".into(),
            errors: None,
        }),
    );
    let begun = std::time::Instant::now();
    let m = w.run(&w.engine(), "m9").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"));
    assert!(begun.elapsed() >= tuning().start_wait);
    assert!(w.src.count(Method::Get, TASKS) > 2);
    let why = reason(&m);
    assert!(
        why.contains("got no definite answer") && why.contains("Proxmox lists no task for it"),
        "{why}"
    );
    assert!(!why.contains("refused"), "{why}");

    // The task list is unreadable at first: asked again, not given up on.
    let w = world();
    w.src.set(Method::Post, MIGRATE, Err(PveError::Timeout));
    w.src.set(Method::Get, TASKS, Err(PveError::Timeout));
    task_shows_late(&w, 3);
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| arrive(s, &tgt));
    let m = w.run(&w.engine(), "m10").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
}

#[tokio::test]
async fn a_restart_in_starting_waits_for_a_task_proxmox_has_yet_to_fork() {
    let w = world();
    left(&w, "m1", "starting", None);
    let held = task_shows_late(&w, 4);
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| arrive(s, &tgt));
    let m = w.resume("m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert_eq!(m.upid.as_deref(), Some(w.upid.as_str()));
    assert!(held.load(Ordering::SeqCst), "the lease was given up early");
    assert_eq!(w.src.count(Method::Post, MIGRATE), 0);

    // No task ever shows: not concluded before the wait is over.
    let w = world();
    left(&w, "m2", "starting", None);
    let begun = std::time::Instant::now();
    let m = w.resume("m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"));
    assert!(begun.elapsed() >= tuning().start_wait);
    assert!(w.src.count(Method::Get, TASKS) > 2);
}

#[tokio::test]
async fn a_lost_lease_refuses_before_the_send_and_stops_the_task_after_it() {
    // Lost while the preflight ran: nothing is sent.
    let w = world();
    let lost = w.lost.clone();
    w.tgt.hook(Method::Get, NEXTID, move |_| {
        lost.store(true, Ordering::SeqCst);
    });
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("refused"));
    assert!(reason(&m).contains("lease was lost"), "{}", reason(&m));
    assert!(w.src.writes().is_empty());

    // Lost mid-transfer: the task is stopped as for a cancel, and the
    // reason says why.
    let w = Arc::new(world());
    let engine = Arc::new(w.engine());
    let (st, _, task) = task_paths(&w.upid);
    w.src.set(Method::Delete, &task, Ok(Value::Null));
    w.src.hook(Method::Delete, &task, move |s| {
        s.get(&st, ended("migration aborted"));
    });
    let (e, w2) = (engine.clone(), w.clone());
    let run = tokio::spawn(async move { w2.run(&e, "m2").await });
    w.until("m2", "transferring").await;
    assert_eq!(w.src.count(Method::Delete, &task), 0);
    w.lost.store(true, Ordering::SeqCst);
    let m = run.await.unwrap().unwrap();
    assert_eq!(m.outcome.as_deref(), Some("cancelled"), "{}", reason(&m));
    assert!(
        reason(&m).contains("the guest's lease was lost while the move ran"),
        "{}",
        reason(&m)
    );
    assert_eq!(w.src.count(Method::Delete, &task), 1);
    assert!(w.states("m2").contains(&"cancelling".to_string()));
    assert!(w.tgt.writes().is_empty());
}

#[tokio::test]
async fn a_task_that_failed_by_itself_is_failed_even_if_a_cancel_was_asked() {
    // The cancel is in the journal, but the task had already ended: no
    // stop is sent and the move is not called cancelled.
    let w = world();
    left(&w, "m1", "transferring", Some(&w.upid));
    w.store.migration_request_cancel("m1").unwrap();
    let (st, _, task) = task_paths(&w.upid);
    w.src.set(Method::Delete, &task, Ok(Value::Null));
    w.src.get(&st, ended("migration aborted"));
    let m = w.resume("m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"), "{}", reason(&m));
    assert!(reason(&m).starts_with("failed: "), "{}", reason(&m));
    assert_eq!(w.src.count(Method::Delete, &task), 0);
    assert!(!w.states("m1").contains(&"cancelling".to_string()));

    // The stop is never accepted and the task then fails: its own failure.
    let w = Arc::new(world());
    let engine = Arc::new(w.engine());
    let (st, _, task) = task_paths(&w.upid);
    w.src.set(Method::Delete, &task, Err(PveError::Timeout));
    let (n, path) = (Arc::new(Mutex::new(0)), st.clone());
    w.src.hook(Method::Delete, &task, move |s| {
        let mut n = n.lock().unwrap();
        *n += 1;
        if *n == 2 {
            s.get(&path, ended("migration aborted"));
        }
    });
    let (e, w2) = (engine.clone(), w.clone());
    let run = tokio::spawn(async move { w2.run(&e, "m2").await });
    w.until("m2", "transferring").await;
    engine.cancel("m2").unwrap();
    let m = run.await.unwrap().unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"), "{}", reason(&m));
}

#[tokio::test]
async fn a_lost_answer_is_settled_from_the_task_list_never_by_sending_again() {
    // The request timed out, but Proxmox started the task.
    let w = world();
    w.src.set(Method::Post, MIGRATE, Err(PveError::Timeout));
    let old = upid("qmigrate", now() - 4000);
    let other = upid("qmstart", now());
    w.src.get(
        TASKS,
        json!([{"upid": old}, {"upid": other}, {"upid": w.upid}]),
    );
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| arrive(s, &tgt));
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert_eq!(m.upid.as_deref(), Some(w.upid.as_str()));
    assert_eq!(w.src.count(Method::Post, MIGRATE), 1);
    let q: HashMap<String, String> = w.src.params(Method::Get, TASKS).into_iter().collect();
    assert_eq!(
        (
            q["vmid"].as_str(),
            q["typefilter"].as_str(),
            q["source"].as_str()
        ),
        ("101", "qmigrate", "all")
    );

    // The request timed out and nothing was started: an older task of the
    // guest is not taken for this move's.
    let w = world();
    w.src.set(Method::Post, MIGRATE, Err(PveError::Timeout));
    w.src.get(TASKS, json!([{"upid": old}, {"upid": other}]));
    let m = w.run(&w.engine(), "m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"));
    assert!(reason(&m).contains("Proxmox lists no task for it"));
    assert_eq!(m.upid, None);
    assert_eq!(w.src.count(Method::Post, MIGRATE), 1);

    // The request timed out and the task list cannot be read: nothing is
    // claimed, and nothing is sent again.
    let w = world();
    w.src.set(Method::Post, MIGRATE, Err(PveError::Timeout));
    w.src.set(Method::Get, TASKS, Err(PveError::Timeout));
    let m = w.run(&w.engine(), "m3").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(reason(&m).contains("not known whether a migration runs"));
    assert_eq!(w.src.count(Method::Post, MIGRATE), 1);
}

#[tokio::test]
async fn a_task_another_journal_knows_is_never_adopted() {
    let w = world();
    // An earlier move of the same guest recorded this very task.
    w.task_ends("migration aborted", |_| {});
    let m = w.run(&w.engine(), "old").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"));
    assert_eq!(m.upid.as_deref(), Some(w.upid.as_str()));
    w.src.set(Method::Post, MIGRATE, Err(PveError::Timeout));
    w.src.get(TASKS, json!([{"upid": w.upid}]));
    let m = w.run(&w.engine(), "new").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"));
    assert_eq!(m.upid, None);
}

#[tokio::test]
async fn a_failed_task_is_failed_only_when_both_hosts_are_as_they_were() {
    // Clean: Proxmox unlocked the source and left nothing on the target.
    let w = world();
    let (_, log, _) = task_paths(&w.upid);
    w.src.get(
        &log,
        json!([
            {"n": 1, "t": "starting migration"},
            {"n": 2, "t": format!("ERROR: disk full, said {SECRET}")},
            {"n": 3, "t": "ERROR: migration aborted (duration 00:00:07): disk full"},
        ]),
    );
    w.task_ends("migration aborted", |_| {});
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"));
    let why = reason(&m);
    assert!(
        why.contains("`migration aborted`") && why.contains("disk full, said <redacted>"),
        "{why}"
    );
    assert!(why.contains("nothing is left on the target"), "{why}");
    assert_eq!(m.source_copy, None);
    assert!(!w.journal("m1").contains(SECRET));
    assert_eq!(
        w.states("m1"),
        [
            "created",
            "preflight",
            "preparing",
            "starting",
            "transferring",
            "failed"
        ]
    );

    // Not clean: a locked leftover on the target. Nothing is removed.
    let w = world();
    let tgt = w.tgt.clone();
    w.task_ends("migration aborted", move |_| {
        tgt.set(Method::Get, NEXTID, taken());
        tgt.get(STATUS, status(false, Some("migrate")));
    });
    let m = w.run(&w.engine(), "m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    let why = reason(&m);
    assert!(
        why.starts_with("failed: ")
            && why.contains("unlocked and running as before; it did not move")
            && why.contains("on b (stopped, locked `migrate`)")
            && why.contains("run `qm unlock 101 && qm destroy 101` on b"),
        "{why}"
    );
    assert!(w.tgt.writes().is_empty());
    assert_eq!(w.src.writes().len(), 1);

    // A live move's leftover still runs (QEMU waiting for the guest that
    // never came): it is stopped first.
    let w = world();
    let tgt = w.tgt.clone();
    w.task_ends("migration problems", move |_| {
        tgt.set(Method::Get, NEXTID, taken());
        tgt.get(STATUS, status(true, Some("migrate")));
    });
    let m = w.run(&w.engine(), "m2b").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    let why = reason(&m);
    assert!(
        why.contains("on b (running, locked `migrate`)")
            && why.contains("`qm stop 101 --skiplock 1 && qm unlock 101 && qm destroy 101` on b"),
        "{why}"
    );
    assert!(w.tgt.writes().is_empty());

    // A source that is still locked is not vouched for, whatever the target.
    let w = world();
    let tgt = w.tgt.clone();
    w.task_ends("migration aborted", move |s| {
        s.get(STATUS, status(true, Some("migrate")));
        tgt.set(Method::Get, NEXTID, taken());
        tgt.get(STATUS, status(false, Some("create")));
    });
    let m = w.run(&w.engine(), "m2c").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    let why = reason(&m);
    assert!(
        why.contains(
            "source copy: running, locked `migrate`; target copy: stopped, locked `create`"
        ) && !why.contains("did not move"),
        "{why}"
    );
    assert!(w.tgt.writes().is_empty());

    // The guest was running and Proxmox left it stopped: said, not hidden.
    let w = world();
    w.task_ends("migration aborted", |s| s.get(STATUS, status(false, None)));
    let m = w.run(&w.engine(), "m3").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(reason(&m).contains("is stopped and was running before"));

    // Proxmox's exit status is its own text; whatever it repeats, the
    // token's secret is not journaled with it.
    let w = world();
    w.task_ends(
        "unable to connect with 5ec7e75e-cafe-4bad-8eed-c0ffee000009",
        |_| {},
    );
    let m = w.run(&w.engine(), "m4").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"));
    assert!(reason(&m).contains("unable to connect with <redacted>"));
    assert!(!w.journal("m4").contains(SECRET));
}

#[tokio::test]
async fn a_task_that_failed_after_the_handover_is_judged_as_an_arrival() {
    let w = world();
    let tgt = w.tgt.clone();
    w.task_ends("migration problems", move |s| arrive(s, &tgt));
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"));
    let why = reason(&m);
    assert!(
        why.contains("reported a problem after the guest had gone over")
            && why.contains("migration problems"),
        "{why}"
    );
    assert_eq!(m.source_copy.as_deref(), Some(SOURCE_LOCKED));
}

#[tokio::test]
async fn a_cancel_stops_the_task_and_checks_both_hosts() {
    let w = Arc::new(world());
    let engine = Arc::new(w.engine());
    let (st, _, task) = task_paths(&w.upid);
    // Proxmox's stop: the task ends, the source is as before.
    w.src.set(Method::Delete, &task, Ok(Value::Null));
    w.src.hook(Method::Delete, &task, move |s| {
        s.get(&st, ended("migration aborted"));
    });
    let (e, w2) = (engine.clone(), w.clone());
    let run = tokio::spawn(async move { w2.run(&e, "m1").await });
    w.until("m1", "transferring").await;
    assert!(engine.cancel("m1").unwrap());
    let m = run.await.unwrap().unwrap();
    assert_eq!(m.outcome.as_deref(), Some("cancelled"), "{}", reason(&m));
    assert!(reason(&m).contains("nothing is left on the target"));
    assert_eq!(
        w.states("m1"),
        [
            "created",
            "preflight",
            "preparing",
            "starting",
            "transferring",
            "cancelling",
            "cancelled"
        ]
    );
    assert_eq!(w.src.count(Method::Delete, &task), 1);
    assert!(w.tgt.writes().is_empty());
    // An ended move has nothing to cancel.
    assert!(!engine.cancel("m1").unwrap());
    assert!(!engine.cancel("nope").unwrap());
    assert_eq!(w.leases.lock().unwrap().last().unwrap(), "release a/101");
}

#[tokio::test]
async fn a_cancel_that_comes_too_early_or_does_not_take() {
    // Asked while the preflight ran: nothing is sent.
    let w = world();
    let store = w.store.clone();
    w.tgt.hook(Method::Get, NEXTID, move |_| {
        store.migration_request_cancel("m1").unwrap();
    });
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("cancelled"));
    assert!(reason(&m).contains("before anything was sent"));
    assert!(w.src.writes().is_empty());

    // Asked, but the task does not stop: not called cancelled.
    let w = Arc::new(world());
    let (_, _, task) = task_paths(&w.upid);
    w.src.set(Method::Delete, &task, Ok(Value::Null));
    let engine = Arc::new(w.engine());
    let (e, w2) = (engine.clone(), w.clone());
    let run = tokio::spawn(async move { w2.run(&e, "m2").await });
    w.until("m2", "transferring").await;
    engine.cancel("m2").unwrap();
    let m = run.await.unwrap().unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(reason(&m).contains("was asked to stop and still runs"));
    assert!(w.src.count(Method::Delete, &task) > 1);
}

/// The target answers a stop and a destroy with tasks that succeed, and
/// shows their effect.
fn target_obeys(w: &World) {
    let (stop, del) = (upid("qmstop", now()), upid("qmdestroy", now() + 1));
    w.tgt.set(Method::Post, STOP, Ok(json!(stop)));
    w.tgt.set(Method::Delete, GUEST, Ok(json!(del)));
    for u in [&stop, &del] {
        w.tgt.get(&task_paths(u).0, ended("OK"));
    }
    w.tgt
        .hook(Method::Post, STOP, |t| t.get(STATUS, status(false, None)));
    w.tgt
        .hook(Method::Delete, GUEST, |t| t.get(NEXTID, json!(101)));
}

#[tokio::test]
async fn two_running_copies_are_rolled_back_by_removing_the_arrival() {
    let w = world();
    let tgt = w.tgt.clone();
    // The source's copy runs as well: the one state that cannot wait.
    w.task_ends("OK", move |s| {
        arrive(s, &tgt);
        s.get(STATUS, status(true, None));
    });
    target_obeys(&w);
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("rolled_back"), "{}", reason(&m));
    assert!(reason(&m).contains("the source's copy is running as well"));
    assert_eq!(
        w.tgt.writes(),
        [
            (Method::Post, STOP.to_string()),
            (Method::Delete, GUEST.to_string())
        ]
    );
    assert_eq!(m.source_copy, None);
    assert_eq!(
        w.states("m1"),
        [
            "created",
            "preflight",
            "preparing",
            "starting",
            "transferring",
            "verifying",
            "rolling_back",
            "rolling_back",
            "rolled_back"
        ]
    );
}

/// An arrival that fails verification for good: the guest runs on the
/// target, and the target's storage lists none of its disks.
fn bad_arrival(w: &World) {
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| {
        arrive(s, &tgt);
        tgt.get(CONTENT, json!([]));
    });
}

#[tokio::test]
async fn a_rollback_restores_the_source_before_it_removes_anything() {
    // With both agents: the target's copy is stopped, its agent vouches for
    // that and locks it, the source is unlocked and started with that
    // agent's proof, and only then the target's copy goes.
    let w = world();
    bad_arrival(&w);
    target_obeys(&w);
    let (w, r, t) = restorers(w, false);
    let (r2, in_order) = (r.clone(), Arc::new(AtomicBool::new(false)));
    let (ok, tgt) = (in_order.clone(), w.tgt.clone());
    t.on("remove_arrival", move || {
        ok.store(r2.called("restore") > 0, Ordering::SeqCst);
        tgt.get(NEXTID, json!(101));
    });
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("rolled_back"), "{}", reason(&m));
    assert!(in_order.load(Ordering::SeqCst));
    assert!(reason(&m).contains("its storage does not list it"));
    // The copy its agent locked is removed by that agent, not by the token.
    assert_eq!(w.tgt.writes(), [(Method::Post, STOP.to_string())]);
    assert_eq!(
        t.calls(),
        [
            "announce m1 Target",
            "release m1",
            "remove_arrival m1",
            "forget m1"
        ]
    );
    assert_eq!(
        r.calls(),
        [
            "announce m1 Source hash-of-m1",
            "restore m1 start=true proof-of-m1",
            "forget m1"
        ]
    );
    // The proof is in no journal step.
    let steps = w.store.migration_steps("m1").unwrap();
    assert!(!format!("{steps:?}{m:?}").contains("proof-of-m1"));

    // The target's agent does not vouch (its copy would not stop being
    // startable): the source's agent is not even asked, and the target's
    // copy, still unlocked, is started again: the guest must not stay down
    // on both hosts.
    let w = world();
    bad_arrival(&w);
    target_obeys(&w);
    let start = upid("qmstart", now() + 2);
    w.tgt.set(Method::Post, START, Ok(json!(start)));
    w.tgt.get(&task_paths(&start).0, ended("OK"));
    let (w, r, t) = restorers(w, false);
    t.fail("release", AgentFault::Conflict("a task runs".into()));
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(
        reason(&m).contains("does not vouch that no copy of the guest can run on b (a task runs)")
            && reason(&m).contains("was started again and is the guest"),
        "{}",
        reason(&m)
    );
    assert_eq!(r.called("restore"), 0);
    assert_eq!(
        w.tgt.writes(),
        [
            (Method::Post, STOP.to_string()),
            (Method::Post, START.to_string())
        ]
    );
    assert_eq!(m.source_copy.as_deref(), Some(SOURCE_LOCKED));

    // A target that will not start it again is said to be down on both.
    let w = world();
    bad_arrival(&w);
    target_obeys(&w);
    let (w, _, t) = restorers(w, false);
    t.fail("release", AgentFault::Conflict("a task runs".into()));
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(
        reason(&m).contains("could not be started again")
            && reason(&m).contains("the guest is down on both hosts"),
        "{}",
        reason(&m)
    );

    // The target's agent vouched and locked its copy, and then the restore
    // failed: nothing unlocks that copy again but root, and the engine says
    // on which host to do what. It does not try to start it.
    let w = world();
    bad_arrival(&w);
    target_obeys(&w);
    let (w, r, t) = restorers(w, true);
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    let why = reason(&m);
    for part in [
        "The source's copy could not be restored: the agent said no",
        "its host agent then locked it `migrate`",
        "the guest is down on both hosts",
        "`qm unlock 101`",
        "never both",
    ] {
        assert!(why.contains(part), "{part:?} is not in {why}");
    }
    assert_eq!((r.called("restore"), t.called("release")), (1, 1));
    assert_eq!(t.called("remove_arrival"), 0);
    assert_eq!(w.tgt.writes(), [(Method::Post, STOP.to_string())]);

    // A restore that was refused but did bring the source up leaves the
    // target's copy stopped: two running copies would be worse.
    let w = world();
    bad_arrival(&w);
    target_obeys(&w);
    let (w, r) = restorer(w, true);
    let src = w.src.clone();
    w.tgt.hook(Method::Post, STOP, move |_| {
        src.get(STATUS, status(true, Some("migrate")))
    });
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(
        reason(&m).contains("The target's copy was stopped and kept"),
        "{}",
        reason(&m)
    );
    assert_eq!(r.called("restore"), 1);
    assert_eq!(w.tgt.writes(), [(Method::Post, STOP.to_string())]);
}

#[tokio::test]
async fn without_a_restorer_a_failed_arrival_is_left_running_on_the_target() {
    // The source's copy is locked and nothing here can unlock it: stopping
    // the target's would leave the guest down on both hosts.
    let w = world();
    bad_arrival(&w);
    target_obeys(&w);
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    let why = reason(&m);
    assert!(
        why.contains("its storage does not list it")
            && why.contains(
                "Nothing was stopped or removed: the target's copy was left as it is (running)"
            )
            && why.contains("run `qm unlock 101` on the source")
            && why.contains("target copy: running, not locked"),
        "{why}"
    );
    assert!(w.tgt.writes().is_empty(), "{:?}", w.tgt.writes());
    assert_eq!(w.src.writes(), [(Method::Post, MIGRATE.to_string())]);
    assert_eq!(m.source_copy.as_deref(), Some(SOURCE_LOCKED));
    assert!(!w.states("m1").contains(&"rolling_back".to_string()));

    // The same after a restart that finds the journal in `rolling_back`.
    let w = world();
    left(&w, "m2", "rolling_back", Some(&w.upid));
    arrive(&w.src, &w.tgt);
    target_obeys(&w);
    let m = w.resume("m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(w.tgt.writes().is_empty(), "{:?}", w.tgt.writes());

    // And with an agent on the source only: it restores its copy only when
    // the target's agent vouches that none can run there, and none can be
    // asked, so nothing is stopped for a restore that cannot follow.
    let w = world();
    bad_arrival(&w);
    target_obeys(&w);
    let (mut w, r) = restorer(w, false);
    w.b.agent = None;
    let m = w.run(&w.engine(), "m3").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    let why = reason(&m);
    assert!(
        why.contains("Nothing was stopped or removed")
            && why.contains("only when the agent on b vouches that no copy can run there"),
        "{why}"
    );
    assert!(w.tgt.writes().is_empty(), "{:?}", w.tgt.writes());
    assert_eq!(r.called("restore"), 0);
}

#[tokio::test]
async fn an_arrival_still_settling_at_the_deadline_is_not_rolled_back() {
    // Still locked, or not yet started, when the wait is over: wrong, but
    // not for good. Even an engine that could restore the source leaves it.
    for (i, late) in [status(true, Some("migrate")), status(false, None)]
        .into_iter()
        .enumerate()
    {
        let w = world();
        let tgt = w.tgt.clone();
        w.task_ends("OK", move |s| {
            arrive(s, &tgt);
            tgt.get(STATUS, late.clone());
        });
        target_obeys(&w);
        let (w, r) = restorer(w, false);
        let m = w.run(&w.engine(), &format!("m{i}")).await.unwrap();
        assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
        let why = reason(&m);
        assert!(
            why.contains("That may still change, so the move was not undone"),
            "{why}"
        );
        assert!(w.tgt.writes().is_empty(), "{:?}", w.tgt.writes());
        assert!(!(r.called("restore") > 0));
        assert_eq!(m.source_copy.as_deref(), Some(SOURCE_LOCKED));
        // It was asked more than once before the engine gave up waiting.
        assert!(w.tgt.count(Method::Get, STATUS) > 2);
    }
}

#[tokio::test]
async fn a_rollback_removes_only_a_copy_shown_to_be_this_moves() {
    let w = world();
    // Whatever sits on the target under that VMID carries another UUID.
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| {
        arrive(s, &tgt);
        tgt.get(CONTENT, json!([]));
        let mut other = cfg();
        other["smbios1"] = json!("uuid=22222222-2222-4222-8222-222222222222");
        tgt.get(CONFIG, other);
    });
    target_obeys(&w);
    let (w, _) = restorer(w, false);
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(
        reason(&m)
            .contains("could not be shown to be this move's: the two configs differ in smbios1"),
        "{}",
        reason(&m)
    );
    // Stopped for the restore, and not removed.
    assert_eq!(w.tgt.writes(), [(Method::Post, STOP.to_string())]);
}

#[tokio::test]
async fn an_arrival_that_cannot_be_read_is_not_rolled_back() {
    let w = world();
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| {
        arrive(s, &tgt);
        tgt.set(Method::Get, CONFIG, Err(PveError::Timeout));
    });
    target_obeys(&w);
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("needs_attention"));
    assert!(
        reason(&m).contains("could not be verified: the target's config could not be read"),
        "{}",
        reason(&m)
    );
    assert!(w.tgt.writes().is_empty());
}

/// A journal as a run that died left it.
fn left(w: &World, id: &str, state: &str, upid: Option<&str>) {
    w.store
        .migration_create(&concord_store::Migration {
            id: id.into(),
            host: "a".into(),
            vmid: 101,
            kind: "qemu".into(),
            src_node: "node1".into(),
            dst: "b".into(),
            dst_node: "node1".into(),
            mode: String::new(),
            was_running: false,
            state: "created".into(),
            upid: None,
            path: None,
            mapping_json: "{}".into(),
            started: now(),
            ended: None,
            outcome: None,
            reason: None,
            source_copy: None,
            cancel: false,
            user: "admin".into(),
        })
        .unwrap();
    if state == "created" {
        return;
    }
    w.store
        .migration_step(
            id,
            now(),
            state,
            "",
            &concord_store::MigrationPatch {
                mode: Some("online".into()),
                was_running: Some(true),
                path: Some("192.0.2.2".into()),
                mapping_json: Some(Maps::new("local:local", "vmbr0:vmbr0").to_json()),
                upid: upid.map(str::to_string),
            },
        )
        .unwrap();
}

#[tokio::test]
async fn a_restart_reconciles_each_state_and_never_sends_the_move_again() {
    // Died before sending: ended, nothing asked of Proxmox.
    let w = world();
    left(&w, "m0", "created", None);
    let m = w.resume("m0").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"));
    assert!(reason(&m).contains("nothing was started"));
    assert!(w.src.calls.lock().unwrap().is_empty());

    // Died between the journal and the answer; the task exists and has
    // since finished.
    let w = world();
    left(&w, "m1", "starting", None);
    w.src.get(TASKS, json!([{"upid": w.upid}]));
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| arrive(s, &tgt));
    let m = w.resume("m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert_eq!(m.upid.as_deref(), Some(w.upid.as_str()));
    assert_eq!(w.src.count(Method::Post, MIGRATE), 0);
    assert_eq!(
        *w.leases.lock().unwrap(),
        ["acquire a/101 m1", "release a/101"]
    );

    // Died between the journal and the answer; Proxmox never got it.
    let w = world();
    left(&w, "m2", "starting", None);
    let m = w.resume("m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("failed"));
    assert!(reason(&m).contains("Proxmox lists no task for it"));
    assert_eq!(w.src.count(Method::Post, MIGRATE), 0);

    // Died mid-transfer; the task still runs, then ends.
    let w = world();
    left(&w, "m3", "transferring", Some(&w.upid));
    let (st, _, _) = task_paths(&w.upid);
    let (polls, tgt, path) = (Arc::new(Mutex::new(0)), w.tgt.clone(), st.clone());
    w.src.hook(Method::Get, &st, move |s| {
        let mut n = polls.lock().unwrap();
        *n += 1;
        if *n == 3 {
            s.get(&path, ended("OK"));
            arrive(s, &tgt);
        }
    });
    let m = w.resume("m3").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert!(w.src.writes().is_empty());
    assert_eq!(
        w.states("m3"),
        ["created", "transferring", "verifying", "completed"]
    );

    // Died while verifying an arrival.
    let w = world();
    left(&w, "m4", "verifying", Some(&w.upid));
    arrive(&w.src, &w.tgt);
    let m = w.resume("m4").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert!(w.src.writes().is_empty() && w.tgt.writes().is_empty());

    // Died in a rollback that had already stopped the target's copy.
    let w = world();
    left(&w, "m5", "rolling_back", Some(&w.upid));
    arrive(&w.src, &w.tgt);
    w.tgt.get(STATUS, status(false, None));
    target_obeys(&w);
    let (w, _, t) = restorers(w, false);
    let m = w
        .engine()
        .resume("m5", &w.a, &w.b, &w.remote.token)
        .await
        .unwrap();
    assert_eq!(m.outcome.as_deref(), Some("rolled_back"), "{}", reason(&m));
    assert!(w.tgt.writes().is_empty());
    assert_eq!(t.calls(), ["release m5", "remove_arrival m5", "forget m5"]);

    // An ended move is returned as it is; an unknown one is an error.
    assert_eq!(w.resume("m5").await.unwrap(), m);
    assert!(matches!(
        w.resume("nope").await,
        Err(EngineError::Unknown(_))
    ));
}

#[tokio::test]
async fn a_cancel_asked_before_a_crash_is_honoured_after_it() {
    let w = world();
    left(&w, "m1", "transferring", Some(&w.upid));
    w.store.migration_request_cancel("m1").unwrap();
    let (st, _, task) = task_paths(&w.upid);
    w.src.set(Method::Delete, &task, Ok(Value::Null));
    w.src.hook(Method::Delete, &task, move |s| {
        s.get(&st, ended("migration aborted"));
    });
    let m = w.resume("m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("cancelled"), "{}", reason(&m));
    assert_eq!(w.src.count(Method::Delete, &task), 1);
}

#[tokio::test]
async fn a_stopped_vm_moves_offline_and_a_running_one_that_cannot_move_live_is_refused() {
    let w = world();
    w.src.get(STATUS, status(false, None));
    let tgt = w.tgt.clone();
    w.task_ends("OK", move |s| {
        arrive(s, &tgt);
        tgt.get(STATUS, status(false, None));
    });
    let m = w.run(&w.engine(), "m1").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("completed"), "{}", reason(&m));
    assert_eq!((m.mode.as_str(), m.was_running), ("offline", false));
    let p: HashMap<String, String> = w.src.params(Method::Post, MIGRATE).into_iter().collect();
    assert!(!p.contains_key("online"));

    // `cpu: host` with no agents to compare the CPUs: the preflight plans an
    // offline move of a running VM, which cannot be sent as it is.
    let w = world();
    let mut c = cfg();
    c["cpu"] = json!("host");
    w.src.get(CONFIG, c);
    let m = w.run(&w.engine(), "m2").await.unwrap();
    assert_eq!(m.outcome.as_deref(), Some("refused"), "{}", reason(&m));
    assert!(reason(&m).contains("shut it down first"), "{}", reason(&m));
    assert!(w.src.writes().is_empty());
}

#[tokio::test]
async fn progress_follows_the_task_log_and_a_quiet_log_is_one_journal_line() {
    let w = Arc::new(world());
    let mut t = tuning();
    t.stall_after = Duration::from_millis(30);
    let engine = Arc::new(w.engine_with(t));
    let (_, log, _) = task_paths(&w.upid);
    w.src.get(
        &log,
        json!([{"n": 1, "t": "starting"}, {"n": 2, "t": format!("mirror 10% with {SECRET}")}]),
    );
    let (e, w2) = (engine.clone(), w.clone());
    let run = tokio::spawn(async move { w2.run(&e, "m1").await });
    let stalls = || {
        w.store
            .migration_steps("m1")
            .unwrap()
            .iter()
            .filter(|s| s.detail.starts_with("stalled"))
            .count()
    };
    for _ in 0..600 {
        if stalls() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let p = engine.progress("m1").unwrap();
    assert_eq!(
        (p.lines, p.last.as_str(), p.stalled),
        (2, "mirror 10% with <redacted>", true)
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(stalls(), 1);
    assert_eq!(
        w.store.migration("m1").unwrap().unwrap().state,
        "transferring"
    );
    run.abort();
}

#[tokio::test]
async fn verification_fails_only_what_is_positively_wrong() {
    let w = world();
    arrive(&w.src, &w.tgt);
    let maps = Maps::new("local:local", "vmbr0:vmbr0");
    let check = || verify::check(GuestKind::Qemu, 101, &w.a, &w.b, true, &maps);
    assert_eq!(check().await, Verdict::Pass(vec![]));
    let first = |v: Verdict| match v {
        Verdict::Fail { reasons, final_ } => (reasons[0].clone(), final_),
        other => panic!("{other:?}"),
    };

    // A disk that landed elsewhere, one that shrank, one that is gone, one
    // the storage does not list.
    let mut c = cfg();
    c["scsi0"] = json!("storage1:101/vm-101-disk-0.qcow2,size=32G");
    w.tgt.get(CONFIG, c);
    let (why, final_) = first(check().await);
    assert!(final_);
    assert_eq!(
        why,
        "disk scsi0 is on storage storage1 on the target, and the map sent it to local"
    );
    let mut c = cfg();
    c["scsi0"] = json!("local:101/vm-101-disk-0.qcow2,size=16G");
    w.tgt.get(CONFIG, c);
    assert!(first(check().await)
        .0
        .starts_with("disk scsi0 is 17179869184 bytes"));
    let mut c = cfg();
    c.as_object_mut().unwrap().remove("efidisk0");
    w.tgt.get(CONFIG, c);
    assert_eq!(
        first(check().await).0,
        "disk efidisk0 is missing on the target"
    );
    w.tgt.get(CONFIG, cfg());
    w.tgt.get(CONTENT, json!([]));
    assert!(first(check().await)
        .0
        .contains("its storage does not list it"));

    // An unreadable listing and a rewritten key are notes, not failures.
    w.tgt.set(Method::Get, CONTENT, Err(PveError::Timeout));
    let mut c = cfg();
    c["cores"] = json!(4);
    c.as_object_mut().unwrap().remove("name");
    w.tgt.get(CONFIG, c);
    let Verdict::Pass(notes) = check().await else {
        panic!()
    };
    assert!(
        notes
            .iter()
            .any(|n| n.contains("could not be confirmed in the listing")),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("cores") && n.contains("name is missing")),
        "{notes:?}"
    );
    // A NIC that did not arrive is a failure, and one on the mapped bridge
    // is not a difference.
    let mut c = cfg();
    c.as_object_mut().unwrap().remove("net0");
    w.tgt.get(CONFIG, c);
    arrive_listing(&w);
    assert_eq!(first(check().await).0, "net0 is missing on the target");
    let mut c = cfg();
    c["net0"] = json!("virtio=02:00:00:00:00:01,bridge=vmbr9,firewall=1");
    w.tgt.get(CONFIG, c);
    let other = Maps::new("local:local", "vmbr0:vmbr9");
    assert_eq!(
        verify::check(GuestKind::Qemu, 101, &w.a, &w.b, true, &other).await,
        Verdict::Pass(vec![])
    );

    // Still locked, or in the wrong state: wrong now, may yet change.
    arrive(&w.src, &w.tgt);
    w.tgt.get(STATUS, status(true, Some("migrate")));
    assert_eq!(
        first(check().await),
        (
            "the target's copy is still locked `migrate`".to_string(),
            false
        )
    );
    w.tgt.get(STATUS, status(false, None));
    assert!(!first(check().await).1);
    // An unlocked source copy is said.
    arrive(&w.src, &w.tgt);
    w.src.get(STATUS, status(false, None));
    let Verdict::Pass(notes) = check().await else {
        panic!()
    };
    assert!(notes[0].contains("not locked `migrate`"), "{notes:?}");
    // What cannot be read is unknown, never a failure.
    arrive(&w.src, &w.tgt);
    w.tgt.set(Method::Get, STATUS, Err(PveError::Timeout));
    assert!(matches!(check().await, Verdict::Unknown(_)));
    w.tgt.set(Method::Get, NEXTID, Err(PveError::Timeout));
    assert!(matches!(check().await, Verdict::Unknown(_)));
    // No guest on the target at all.
    w.tgt.get(NEXTID, json!(101));
    assert_eq!(
        first(check().await),
        ("the target has no guest 101".to_string(), true)
    );
    // A journal without maps fails closed.
    arrive(&w.src, &w.tgt);
    let none = Maps::from_json("{}");
    assert!(matches!(
        verify::check(GuestKind::Qemu, 101, &w.a, &w.b, true, &none).await,
        Verdict::Fail { .. }
    ));
}

fn arrive_listing(w: &World) {
    let kept = w.tgt.over.lock().unwrap()[&(Method::Get, CONFIG.to_string())].clone();
    arrive(&w.src, &w.tgt);
    w.tgt.set(Method::Get, CONFIG, kept);
}

#[test]
fn outcomes_have_stable_names() {
    let all = [
        (Outcome::Completed, "completed"),
        (Outcome::Refused, "refused"),
        (Outcome::Failed, "failed"),
        (Outcome::Cancelled, "cancelled"),
        (Outcome::RolledBack, "rolled_back"),
        (Outcome::NeedsAttention, "needs_attention"),
    ];
    for (o, s) in all {
        assert_eq!(o.as_str(), s);
    }
}

// What the host agents do for a move.
#[path = "engine_agent_tests.rs"]
mod agents;
