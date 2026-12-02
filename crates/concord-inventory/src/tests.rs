use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use concord_core::GuestKind;
use concord_pve::{FixtureSet, Method, MockPve, PveApi, PveError};
use serde_json::{json, Value};

use crate::*;

fn cfg() -> InventoryConfig {
    InventoryConfig {
        interval: Duration::from_secs(1),
        host_deadline: Duration::from_millis(200),
        detail_concurrency: 4,
    }
}

fn arc(m: MockPve) -> Arc<dyn PveApi> {
    Arc::new(m)
}

fn nodes_json(nodes: &[(&str, &str)]) -> Value {
    Value::Array(
        nodes
            .iter()
            .map(|(n, s)| json!({"node": n, "status": s}))
            .collect(),
    )
}

fn base(nodes: Value) -> MockPve {
    MockPve::new().on(Method::Get, "/nodes", nodes).on(
        Method::Get,
        "/version",
        json!({"version": "9.2.21", "release": "9.2", "repoid": "x"}),
    )
}

/// Registers the detail routes for one guest.
fn guest(m: MockPve, node: &str, kind: &str, vmid: u32, status: &str) -> MockPve {
    m.on(
        Method::Get,
        &format!("/nodes/{node}/{kind}/{vmid}/config"),
        json!({"memory": 512, "cipassword": "hunter2", "sshkeys": "fake-public-key", "description": "note"}),
    )
    .on(
        Method::Get,
        &format!("/nodes/{node}/{kind}/{vmid}/status/current"),
        json!({"vmid": vmid, "status": status}),
    )
}

fn lst(m: MockPve, node: &str, kind: &str, items: Value) -> MockPve {
    m.on(Method::Get, &format!("/nodes/{node}/{kind}"), items)
}

fn simple(vmids: &[u32]) -> MockPve {
    let mut m = base(nodes_json(&[("n1", "online")]));
    let items: Vec<Value> = vmids
        .iter()
        .map(|v| json!({"vmid": v, "name": format!("g{v}"), "status": "running"}))
        .collect();
    m = lst(m, "n1", "qemu", Value::Array(items));
    m = lst(m, "n1", "lxc", json!([]));
    for v in vmids {
        m = guest(m, "n1", "qemu", *v, "running");
    }
    m
}

fn snap(h: &InventoryHandle) -> Arc<EstateSnapshot> {
    h.current().expect("snapshot")
}

#[tokio::test]
async fn nothing_published_before_first_cycle() {
    let (_p, h) = Poller::new(vec![("a".into(), arc(simple(&[1])))], cfg());
    assert!(h.current().is_none());
}

#[tokio::test]
async fn fixture_estate_is_read() {
    let set = FixtureSet::committed("9.2.21").expect("fixture");
    let (mut p, h) = Poller::new(vec![("a".into(), arc(set.mock()))], cfg());
    p.run_cycle().await;
    let s = snap(&h);
    assert_eq!(s.cycle, 1);
    let host = &s.hosts[0];
    assert_eq!(host.status, HostStatus::Ok);
    assert_eq!(host.node.as_deref(), Some("node1"));
    assert_eq!(host.pve_version.as_deref(), Some("9.2.21"));
    let ids: Vec<u32> = host.guests.iter().map(|g| g.vmid).collect();
    assert_eq!(ids, vec![101, 102, 103, 9001, 9106]);
    let g103 = host.guests.iter().find(|g| g.vmid == 103).expect("103");
    assert_eq!(g103.kind, GuestKind::Lxc);
    assert_eq!(g103.status, "stopped");
    assert!(g103
        .config
        .as_ref()
        .is_some_and(|c| c.contains_key("rootfs")));
    let g9001 = host.guests.iter().find(|g| g.vmid == 9001).expect("9001");
    assert_eq!(g9001.tags, vec!["tag-3"]);
    assert!(s.conflicts.is_empty());
}

#[tokio::test]
async fn failed_host_keeps_guests_stale_then_recovers() {
    // /nodes answers ok, fails, ok: one route, three cycles.
    let m = MockPve::new()
        .on(Method::Get, "/nodes", nodes_json(&[("n1", "online")]))
        .on_err(Method::Get, "/nodes", PveError::Connect("down".into()))
        .on(Method::Get, "/nodes", nodes_json(&[("n1", "online")]))
        .on(
            Method::Get,
            "/version",
            json!({"version":"9.2.21","release":"9.2","repoid":"x"}),
        )
        .on(
            Method::Get,
            "/nodes/n1/qemu",
            json!([{"vmid":1,"status":"running"},{"vmid":2,"status":"running"}]),
        )
        .on(Method::Get, "/nodes/n1/lxc", json!([]));
    let m = guest(
        guest(m, "n1", "qemu", 1, "running"),
        "n1",
        "qemu",
        2,
        "running",
    );
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    let first = snap(&h);
    let ok_at = first.hosts[0].last_success;
    assert!(ok_at.is_some());
    p.run_cycle().await;
    let s = snap(&h);
    let host = &s.hosts[0];
    assert_eq!(host.status, HostStatus::Unreachable);
    assert!(host.error.as_deref().is_some_and(|e| e.contains("down")));
    assert_eq!(host.guests.len(), 2);
    assert!(host.guests.iter().all(|g| g.stale));
    assert_eq!(host.last_success, ok_at);
    p.run_cycle().await;
    let s = snap(&h);
    let host = &s.hosts[0];
    assert_eq!(host.status, HostStatus::Ok);
    assert!(host.error.is_none());
    assert!(host.guests.iter().all(|g| !g.stale));
}

#[tokio::test]
async fn successful_omission_deletes_guest() {
    let m = base(nodes_json(&[("n1", "online")]))
        .on(
            Method::Get,
            "/nodes/n1/qemu",
            json!([{"vmid":1,"status":"running"},{"vmid":2,"status":"running"}]),
        )
        .on(
            Method::Get,
            "/nodes/n1/qemu",
            json!([{"vmid":1,"status":"running"}]),
        )
        .on(Method::Get, "/nodes/n1/lxc", json!([]));
    let m = guest(
        guest(m, "n1", "qemu", 1, "running"),
        "n1",
        "qemu",
        2,
        "running",
    );
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    assert_eq!(snap(&h).hosts[0].guests.len(), 2);
    p.run_cycle().await;
    let g = &snap(&h).hosts[0].guests;
    assert_eq!(g.len(), 1);
    assert_eq!(g[0].vmid, 1);
}

#[tokio::test]
async fn lxc_failure_fails_the_host_and_keeps_containers() {
    let m = base(nodes_json(&[("n1", "online")]))
        .on(Method::Get, "/nodes/n1/qemu", json!([]))
        .on(
            Method::Get,
            "/nodes/n1/lxc",
            json!([{"vmid":5,"status":"running"}]),
        )
        .on_err(Method::Get, "/nodes/n1/lxc", PveError::Timeout);
    let m = guest(m, "n1", "lxc", 5, "running");
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    p.run_cycle().await;
    let host = snap(&h).hosts[0].clone();
    assert_eq!(host.status, HostStatus::Unreachable);
    assert_eq!(host.guests.len(), 1);
    assert!(host.guests[0].stale);
}

/// Never answers.
struct Hung;

#[async_trait]
impl PveApi for Hung {
    async fn request(
        &self,
        _m: Method,
        _p: &str,
        _q: &[(&str, String)],
    ) -> Result<Value, PveError> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn slow_host_does_not_stall_others() {
    let (mut p, h) = Poller::new(
        vec![
            ("slow".into(), Arc::new(Hung) as Arc<dyn PveApi>),
            ("fast".into(), arc(simple(&[7]))),
        ],
        cfg(),
    );
    let started = std::time::Instant::now();
    p.run_cycle().await;
    assert!(started.elapsed() < Duration::from_secs(2));
    let s = snap(&h);
    assert_eq!(s.hosts[0].status, HostStatus::Unreachable);
    assert!(s.hosts[0].error.is_some());
    assert_eq!(s.hosts[1].status, HostStatus::Ok);
    assert_eq!(s.hosts[1].guests.len(), 1);
}

#[tokio::test]
async fn snapshot_swaps_atomically() {
    let m = base(nodes_json(&[("n1", "online")]))
        .on(
            Method::Get,
            "/nodes/n1/qemu",
            json!([{"vmid":1,"status":"running"}]),
        )
        .on(
            Method::Get,
            "/nodes/n1/qemu",
            json!([{"vmid":1,"status":"running"},{"vmid":2,"status":"running"}]),
        )
        .on(Method::Get, "/nodes/n1/lxc", json!([]));
    let m = guest(
        guest(m, "n1", "qemu", 1, "running"),
        "n1",
        "qemu",
        2,
        "running",
    );
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    let old = snap(&h);
    p.run_cycle().await;
    let new = snap(&h);
    // A reader holding the old snapshot is unaffected by the swap.
    assert_eq!(old.cycle, 1);
    assert_eq!(old.hosts[0].guests.len(), 1);
    assert_eq!(new.cycle, 2);
    assert_eq!(new.hosts[0].guests.len(), 2);
}

#[tokio::test]
async fn same_vmid_on_two_hosts_is_a_conflict() {
    let (mut p, h) = Poller::new(
        vec![
            ("a".into(), arc(simple(&[100, 101]))),
            ("b".into(), arc(simple(&[100]))),
        ],
        cfg(),
    );
    p.run_cycle().await;
    let s = snap(&h);
    assert_eq!(
        s.conflicts,
        vec![Conflict {
            vmid: 100,
            hosts: vec!["a".into(), "b".into()]
        }]
    );
    // Not merged.
    assert_eq!(s.hosts[0].guests.len(), 2);
    assert_eq!(s.hosts[1].guests.len(), 1);
}

#[tokio::test]
async fn secret_config_keys_are_stripped() {
    let (mut p, h) = Poller::new(vec![("a".into(), arc(simple(&[1])))], cfg());
    p.run_cycle().await;
    let s = snap(&h);
    let cfgmap = s.hosts[0].guests[0].config.as_ref().expect("config");
    assert!(cfgmap.contains_key("memory"));
    let omitted = &s.hosts[0].guests[0].config_omitted;
    for k in ["cipassword", "sshkeys", "description"] {
        assert!(!cfgmap.contains_key(k), "{k} leaked");
        assert!(omitted.iter().any(|o| o == k), "{k} dropped silently");
    }
    let text = serde_json::to_string(&*s).expect("json");
    assert!(!text.contains("hunter2") && !text.contains("fake-public-key"));
}

#[tokio::test]
async fn detail_failure_keeps_list_data() {
    let m = base(nodes_json(&[("n1", "online")]))
        .on(
            Method::Get,
            "/nodes/n1/qemu",
            json!([{"vmid":1,"name":"web","status":"weirdstate","maxmem":1024,"template":1,"tags":"a;b"}]),
        )
        .on(Method::Get, "/nodes/n1/lxc", json!([]));
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    let s = snap(&h);
    assert_eq!(s.hosts[0].status, HostStatus::Ok);
    let g = &s.hosts[0].guests[0];
    assert_eq!(g.status, "weirdstate");
    assert_eq!(g.name.as_deref(), Some("web"));
    assert_eq!(g.maxmem, Some(1024));
    assert!(g.template);
    assert_eq!(g.tags, vec!["a", "b"]);
    assert!(g.config.is_none());
    assert!(g
        .detail_error
        .as_deref()
        .is_some_and(|e| e.contains("config")));
}

#[tokio::test]
async fn offline_cluster_node_guests_go_stale() {
    let both = nodes_json(&[("n1", "online"), ("n2", "online")]);
    let one_down = nodes_json(&[("n1", "online"), ("n2", "offline")]);
    let mut m = MockPve::new()
        .on(Method::Get, "/nodes", both)
        .on(Method::Get, "/nodes", one_down)
        .on(
            Method::Get,
            "/version",
            json!({"version":"9.2.21","release":"9.2","repoid":"x"}),
        );
    m = lst(m, "n1", "qemu", json!([{"vmid":1,"status":"running"}]));
    m = lst(m, "n1", "lxc", json!([]));
    m = lst(m, "n2", "qemu", json!([{"vmid":2,"status":"running"}]));
    m = lst(m, "n2", "lxc", json!([]));
    m = guest(
        guest(m, "n1", "qemu", 1, "running"),
        "n2",
        "qemu",
        2,
        "running",
    );
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    assert!(snap(&h).hosts[0].guests.iter().all(|g| !g.stale));
    p.run_cycle().await;
    let s = snap(&h);
    let host = &s.hosts[0];
    assert_eq!(host.status, HostStatus::Ok);
    let g1 = host.guests.iter().find(|g| g.vmid == 1).expect("1");
    let g2 = host.guests.iter().find(|g| g.vmid == 2).expect("2");
    assert!(!g1.stale);
    assert!(g2.stale);
}

#[tokio::test]
async fn string_and_garbage_numbers_do_not_fail_the_host() {
    let m = base(nodes_json(&[("n1", "online")]))
        .on(Method::Get, "/nodes/n1/qemu", json!([]))
        .on(
            Method::Get,
            "/nodes/n1/lxc",
            json!([
                {"vmid":"5","status":"running","cpus":"2","maxmem":"1024","mem":"x","uptime":[1],"name":7},
                {"vmid":6,"cpus":"0.5","status":"stopped"},
                {"vmid":7,"cpus":{"a":1}}
            ]),
        );
    let m = guest(
        guest(
            guest(m, "n1", "lxc", 5, "running"),
            "n1",
            "lxc",
            6,
            "stopped",
        ),
        "n1",
        "lxc",
        7,
        "stopped",
    );
    // Detail calls also answer with strings for numbers.
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    let s = snap(&h);
    let host = &s.hosts[0];
    assert_eq!(host.status, HostStatus::Ok);
    assert_eq!(host.guests.len(), 3);
    let g5 = &host.guests[0];
    assert_eq!((g5.vmid, g5.cpus, g5.maxmem), (5, Some(2.0), Some(1024)));
    assert_eq!((g5.mem, g5.uptime, g5.name.clone()), (None, None, None));
    assert_eq!(host.guests[1].cpus, Some(0.5));
    assert_eq!(host.guests[2].cpus, None);
}

#[tokio::test]
async fn unusable_list_entry_keeps_unlisted_guests_stale() {
    let m = base(nodes_json(&[("n1", "online")]))
        .on(
            Method::Get,
            "/nodes/n1/qemu",
            json!([{"vmid":1,"status":"running"},{"vmid":2,"status":"running"}]),
        )
        .on(
            Method::Get,
            "/nodes/n1/qemu",
            json!([{"vmid":1,"status":"running"},{"name":"no id"}]),
        )
        .on(Method::Get, "/nodes/n1/lxc", json!([]));
    let m = guest(
        guest(m, "n1", "qemu", 1, "running"),
        "n1",
        "qemu",
        2,
        "running",
    );
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    p.run_cycle().await;
    let s = snap(&h);
    let host = &s.hosts[0];
    assert_eq!(host.guests.len(), 2);
    assert!(!host.guests[0].stale);
    assert!(host.guests[1].stale && host.guests[1].vmid == 2);
    assert!(host.error.is_some());
}

#[tokio::test]
async fn failed_config_call_keeps_last_known_config() {
    let m = base(nodes_json(&[("n1", "online")]))
        .on(
            Method::Get,
            "/nodes/n1/qemu",
            json!([{"vmid":1,"status":"running"}]),
        )
        .on(Method::Get, "/nodes/n1/lxc", json!([]))
        .on(
            Method::Get,
            "/nodes/n1/qemu/1/config",
            json!({"memory": 512}),
        )
        .on_err(Method::Get, "/nodes/n1/qemu/1/config", PveError::Timeout)
        .on(
            Method::Get,
            "/nodes/n1/qemu/1/status/current",
            json!({"status":"running"}),
        );
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    p.run_cycle().await;
    let s = snap(&h);
    let g = &s.hosts[0].guests[0];
    assert!(!g.stale);
    assert!(g.config.as_ref().is_some_and(|c| c.contains_key("memory")));
    assert!(g
        .detail_error
        .as_deref()
        .is_some_and(|e| e.contains("config")));
}

/// One LXC guest 7 whose config call answers `cfg`; status/current answers `st`.
async fn lxc_with(conf: Result<Value, PveError>, st: Result<Value, PveError>, kind: &str) -> Guest {
    let other = if kind == "lxc" { "qemu" } else { "lxc" };
    let m = base(nodes_json(&[("n1", "online")]))
        .on(Method::Get, &format!("/nodes/n1/{other}"), json!([]))
        .on(
            Method::Get,
            &format!("/nodes/n1/{kind}"),
            json!([{"vmid":7,"status":"running"}]),
        )
        .on_result(Method::Get, &format!("/nodes/n1/{kind}/7/config"), conf)
        .on_result(
            Method::Get,
            &format!("/nodes/n1/{kind}/7/status/current"),
            st,
        );
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    snap(&h).hosts[0].guests[0].clone()
}

fn e403(msg: &str) -> PveError {
    PveError::Http {
        status: 403,
        message: msg.into(),
        errors: None,
    }
}

const ENV_403: &str = "Permission check failed (/vms/7, VM.Config.Options)";

fn ok_status() -> Result<Value, PveError> {
    Ok(json!({"status":"running"}))
}

#[tokio::test]
async fn env_config_403_is_restricted_not_an_error() {
    let g = lxc_with(Err(e403(ENV_403)), ok_status(), "lxc").await;
    assert!(g.config_restricted);
    assert!(g.config.is_none() && g.config_omitted.is_empty());
    assert!(g.detail_error.is_none());
}

#[tokio::test]
async fn other_403s_stay_detail_errors() {
    for (msg, kind) in [
        ("Permission check failed (/vms/7, VM.Audit)", "lxc"),
        (
            "Permission check failed (/vms/70, VM.Config.Options)",
            "lxc",
        ),
        ("Permission check failed (/vms/8, VM.Config.Options)", "lxc"),
        (ENV_403, "qemu"),
    ] {
        let g = lxc_with(Err(e403(msg)), ok_status(), kind).await;
        assert!(!g.config_restricted, "{msg} {kind}");
        assert!(
            g.detail_error
                .as_deref()
                .is_some_and(|e| e.contains("config")),
            "{msg} {kind}"
        );
    }
    let g = lxc_with(
        Err(PveError::Http {
            status: 500,
            message: ENV_403.into(),
            errors: None,
        }),
        ok_status(),
        "lxc",
    )
    .await;
    assert!(!g.config_restricted && g.detail_error.is_some());
}

#[tokio::test]
async fn restricted_config_still_reports_status_failure() {
    let g = lxc_with(Err(e403(ENV_403)), Err(PveError::Timeout), "lxc").await;
    assert!(g.config_restricted);
    let e = g.detail_error.expect("status error kept");
    assert!(e.contains("status") && !e.contains("config"));
}

#[tokio::test]
async fn placement_facts_are_read_without_their_values() {
    let g = lxc_with(
        Ok(json!({"hostname": "c", "lxc": [["lxc.mount.entry", "/srv/hunter2 x none bind 0 0"]]})),
        Ok(json!({"status": "running", "ha": {"managed": 1}})),
        "lxc",
    )
    .await;
    assert_eq!(g.lxc_keys, ["lxc.mount.entry"]);
    assert!(g.ha && !g.replicated);
    assert!(!serde_json::to_string(&g).unwrap().contains("hunter2"));
    let g = lxc_with(
        Ok(json!({"hostname": "c"})),
        Ok(json!({"status": "running", "ha": {"managed": 0}})),
        "lxc",
    )
    .await;
    assert!(g.lxc_keys.is_empty() && !g.ha);
    // Unset facts stay out of the JSON.
    let v = serde_json::to_value(&g).unwrap();
    assert!(v.get("ha").is_none() && v.get("lxc_keys").is_none() && v.get("replicated").is_none());
}

#[tokio::test]
async fn config_facts_survive_a_failed_config_call() {
    let m = base(nodes_json(&[("n1", "online")]))
        .on(Method::Get, "/nodes/n1/qemu", json!([]))
        .on(
            Method::Get,
            "/nodes/n1/lxc",
            json!([{"vmid":7,"status":"running"}]),
        )
        .on(
            Method::Get,
            "/nodes/n1/lxc/7/config",
            json!({"lxc": [["lxc.cgroup2.devices.allow", "c 1:3 rwm"]]}),
        )
        .on_err(Method::Get, "/nodes/n1/lxc/7/config", PveError::Timeout)
        .on(
            Method::Get,
            "/nodes/n1/lxc/7/status/current",
            json!({"status":"running"}),
        );
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    p.run_cycle().await;
    assert_eq!(
        snap(&h).hosts[0].guests[0].lxc_keys,
        ["lxc.cgroup2.devices.allow"]
    );
}

#[tokio::test]
async fn ha_survives_a_failed_status_call() {
    let m = base(nodes_json(&[("n1", "online")]))
        .on(
            Method::Get,
            "/nodes/n1/qemu",
            json!([{"vmid":5,"status":"running"}]),
        )
        .on(Method::Get, "/nodes/n1/lxc", json!([]))
        .on(Method::Get, "/nodes/n1/qemu/5/config", json!({"cores": 1}))
        .on(
            Method::Get,
            "/nodes/n1/qemu/5/status/current",
            json!({"status":"running","ha":{"managed":1}}),
        )
        .on_err(
            Method::Get,
            "/nodes/n1/qemu/5/status/current",
            PveError::Timeout,
        );
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    assert!(snap(&h).hosts[0].guests[0].ha);
    p.run_cycle().await;
    let g = &snap(&h).hosts[0].guests[0];
    assert!(g
        .detail_error
        .as_deref()
        .is_some_and(|e| e.contains("status")));
    assert!(g.ha, "a failed status call must not clear HA");
}

#[tokio::test]
async fn replication_jobs_mark_their_guests_and_an_unreadable_list_changes_nothing() {
    let m = simple(&[1, 2])
        .on(
            Method::Get,
            "/cluster/replication",
            json!([{"guest": 2, "id": "2-0"}]),
        )
        .on_err(Method::Get, "/cluster/replication", PveError::Timeout);
    let (mut p, h) = Poller::new(vec![("a".into(), arc(m))], cfg());
    p.run_cycle().await;
    let flags = |s: &EstateSnapshot| -> Vec<bool> {
        s.hosts[0].guests.iter().map(|g| g.replicated).collect()
    };
    assert_eq!(flags(&snap(&h)), [false, true]);
    // The list failed this time: the last answer stands.
    p.run_cycle().await;
    assert_eq!(flags(&snap(&h)), [false, true]);
}

// ---- the host agent as a fallback for the configs PVE refuses ----

use concord_core::agent::GuestConfigView;

/// Answers per vmid, and says how often it was asked.
struct FakeAgent {
    answers: std::collections::HashMap<u32, Result<GuestConfigView, String>>,
    asked: std::sync::Mutex<Vec<(String, u32)>>,
    /// Each `listed` call: the host, its guests' ids, and how many reads had been
    /// asked for by then.
    listed: std::sync::Mutex<Vec<(String, Vec<u32>, usize)>>,
    /// Never answers.
    hangs: bool,
}

impl FakeAgent {
    fn new(answers: Vec<(u32, Result<GuestConfigView, String>)>) -> Arc<Self> {
        Arc::new(FakeAgent {
            answers: answers.into_iter().collect(),
            asked: Default::default(),
            listed: Default::default(),
            hangs: false,
        })
    }
}

#[async_trait]
impl ConfigFallback for FakeAgent {
    fn listed(&self, host: &str, guests: &[Guest]) {
        let asked = self.asked.lock().unwrap().len();
        self.listed.lock().unwrap().push((
            host.into(),
            guests.iter().map(|g| g.vmid).collect(),
            asked,
        ));
    }

    async fn restricted_config(&self, host: &str, vmid: u32) -> Result<GuestConfigView, String> {
        self.asked.lock().unwrap().push((host.into(), vmid));
        if self.hangs {
            std::future::pending::<()>().await;
        }
        self.answers
            .get(&vmid)
            .cloned()
            .unwrap_or_else(|| Err("no such guest".into()))
    }
}

fn view(config: Value, omitted: &[&str], lxc: &[&str]) -> GuestConfigView {
    GuestConfigView {
        config: config.as_object().cloned().unwrap_or_default(),
        omitted: omitted.iter().map(|s| s.to_string()).collect(),
        lxc_keys: lxc.iter().map(|s| s.to_string()).collect(),
    }
}

/// A host `a` with containers 7 (sets `env`: PVE refuses its config) and 8 (readable),
/// and a VM 9, which the fallback is never asked about.
fn restricted_estate() -> MockPve {
    let m = base(nodes_json(&[("n1", "online")]))
        .on(
            Method::Get,
            "/nodes/n1/lxc",
            json!([{"vmid":7,"status":"running"},{"vmid":8,"status":"running"}]),
        )
        .on(
            Method::Get,
            "/nodes/n1/qemu",
            json!([{"vmid":9,"status":"running"}]),
        )
        .on_err(Method::Get, "/nodes/n1/lxc/7/config", e403(ENV_403))
        .on(
            Method::Get,
            "/nodes/n1/lxc/8/config",
            json!({"hostname": "ok"}),
        )
        .on(
            Method::Get,
            "/nodes/n1/qemu/9/config",
            json!({"memory": 512}),
        );
    [("lxc", 7), ("lxc", 8), ("qemu", 9)]
        .into_iter()
        .fold(m, |m, (k, v)| {
            m.on(
                Method::Get,
                &format!("/nodes/n1/{k}/{v}/status/current"),
                json!({"vmid": v, "status": "running"}),
            )
        })
}

async fn poll_with(fb: Arc<dyn ConfigFallback>) -> Vec<Guest> {
    let (p, h) = Poller::new(vec![("a".into(), arc(restricted_estate()))], cfg());
    let mut p = p.with_config_fallback(fb);
    p.run_cycle().await;
    snap(&h).hosts[0].guests.clone()
}

#[tokio::test]
async fn a_refused_config_is_read_from_the_host_agent() {
    let fb = FakeAgent::new(vec![(
        7,
        Ok(view(
            json!({"hostname": "media", "mp0": "/srv/media,mp=/media"}),
            &["env", "lxc"],
            &["lxc.mount.entry"],
        )),
    )]);
    let guests = poll_with(fb.clone()).await;
    let g = guests.iter().find(|g| g.vmid == 7).unwrap();
    assert!(g.config_from_agent);
    // PVE did refuse it; the agent supplied what it refused.
    assert!(g.config_restricted);
    let c = g.config.as_ref().expect("config from the agent");
    assert_eq!(c["mp0"], "/srv/media,mp=/media");
    assert_eq!(g.config_omitted, ["env", "lxc"]);
    assert_eq!(g.lxc_keys, ["lxc.mount.entry"]);
    // Only the guest PVE refused is asked about, with the operator's host name.
    assert_eq!(*fb.asked.lock().unwrap(), [("a".to_string(), 7)]);
    let ok = guests.iter().find(|g| g.vmid == 8).unwrap();
    assert!(!ok.config_from_agent && !ok.config_restricted);
}

#[tokio::test]
async fn what_the_agent_sends_goes_through_the_allowlist_again() {
    let fb = FakeAgent::new(vec![(
        7,
        Ok(view(
            json!({"hostname": "media", "env": "APP_CLAIM=hunter2", "cipassword": "hunter2",
                   "invented": "hunter2", "mp0": {"nested": "hunter2"}}),
            &["hunter2-key", "env"],
            &["lxc.mount.entry", "hunter2", "lxc.Bad"],
        )),
    )]);
    let guests = poll_with(fb).await;
    let g = guests.iter().find(|g| g.vmid == 7).unwrap();
    let all = serde_json::to_string(g).unwrap();
    assert!(!all.contains("hunter2"), "{all}");
    assert_eq!(
        g.config.as_ref().unwrap().keys().collect::<Vec<_>>(),
        ["hostname"]
    );
    assert_eq!(g.lxc_keys, ["lxc.mount.entry"]);
    // A name the controller does not know is `(unrecognised)`, so a tie cannot
    // be hidden behind one.
    assert!(g.config_omitted.contains(&"(unrecognised)".to_string()));
}

#[tokio::test]
async fn an_agent_that_fails_leaves_the_guest_as_pve_left_it() {
    let fb = FakeAgent::new(vec![(7, Err("host agent: connection refused".into()))]);
    let guests = poll_with(fb).await;
    let g = guests.iter().find(|g| g.vmid == 7).unwrap();
    assert!(g.config_restricted && !g.config_from_agent);
    assert!(g.config.is_none() && g.config_omitted.is_empty() && g.lxc_keys.is_empty());
    // Not an error of the guest: the same as today without an agent.
    assert!(g.detail_error.is_none());
}

#[tokio::test(start_paused = true)]
async fn an_agent_that_never_answers_does_not_hold_the_poll() {
    let fb = Arc::new(FakeAgent {
        answers: Default::default(),
        asked: Default::default(),
        listed: Default::default(),
        hangs: true,
    });
    let long = InventoryConfig {
        host_deadline: Duration::from_secs(30),
        ..cfg()
    };
    let (p, h) = Poller::new(vec![("a".into(), arc(restricted_estate()))], long);
    let mut p = p.with_config_fallback(fb.clone());
    let at = tokio::time::Instant::now();
    p.run_cycle().await;
    // The fallback phase is bounded, well inside the host deadline.
    assert!(at.elapsed() < Duration::from_secs(10), "{:?}", at.elapsed());
    let s = snap(&h);
    assert_eq!(s.hosts[0].status, HostStatus::Ok);
    let g = s.hosts[0].guests.iter().find(|g| g.vmid == 7).unwrap();
    assert!(g.config_restricted && g.config.is_none());
    // The rest of the host is as it was.
    assert!(s.hosts[0]
        .guests
        .iter()
        .find(|g| g.vmid == 8)
        .unwrap()
        .config
        .is_some());
}

#[tokio::test]
async fn without_a_fallback_a_refused_config_is_unknown_as_before() {
    let (mut p, h) = Poller::new(vec![("a".into(), arc(restricted_estate()))], cfg());
    p.run_cycle().await;
    let s = snap(&h);
    let g = s.hosts[0].guests.iter().find(|g| g.vmid == 7).unwrap();
    assert!(g.config_restricted && !g.config_from_agent && g.config.is_none());
    let v = serde_json::to_value(g).unwrap();
    assert!(v.get("config_from_agent").is_none());
}

#[tokio::test]
async fn the_fallback_hears_every_listed_guest_before_it_is_asked() {
    let fb = FakeAgent::new(vec![]);
    poll_with(fb.clone()).await;
    // All of the host's guests, VMs too: an id that is a VM now is not the
    // container it was.
    assert_eq!(
        *fb.listed.lock().unwrap(),
        [("a".to_string(), vec![7, 8, 9], 0)]
    );
    assert_eq!(*fb.asked.lock().unwrap(), [("a".to_string(), 7)]);
}

// ---- appliances ----

fn status_json(machine: &str) -> Value {
    json!({
        "cpu": 0.1,
        "memory": {"total": 1000, "used": 400, "free": 600, "available": 600},
        "pveversion": "concord-appliance/1.0.0",
        "current-kernel": {"machine": machine, "release": "6.12", "sysname": "Linux", "version": "#1"},
    })
}

/// The node card as the daemon serves it, with `guests` as (vmid, arch).
fn card_json(arch: &str, guests: &[(u32, &str)]) -> Value {
    json!({
        "api": 1, "version": "1.0.0", "node": "board", "role": "appliance",
        "identity": {"cert_fingerprint": "AA:BB", "base_mac": "02:00:00:00:00:01"},
        "board": {"profile": "p", "model": "m", "arch": arch, "cpus": 2, "ram_bytes": 1},
        "bootctl_status": {"keys": {"state": "valid"}},
        "health": {"healthy": true},
        "guests": guests.iter().map(|(v, a)| json!({"vmid": v, "arch": a})).collect::<Vec<_>>(),
        "a_field_a_newer_daemon_adds": 7,
    })
}

/// A board on the mirror routes with one container, 200, whose config names no `arch`.
fn board_mock() -> MockPve {
    let m = base(nodes_json(&[("board", "online")]))
        .on(Method::Get, "/nodes/board/status", status_json("aarch64"))
        .on(Method::Get, "/cluster/replication", json!([]));
    let m = lst(m, "board", "qemu", json!([]));
    let m = lst(
        m,
        "board",
        "lxc",
        json!([{"vmid":200,"name":"files","status":"running"}]),
    );
    guest(m, "board", "lxc", 200, "running")
}

fn kinds(names: &[&str]) -> Vec<(String, concord_core::HostKind)> {
    names
        .iter()
        .map(|n| (n.to_string(), concord_core::HostKind::Appliance))
        .collect()
}

fn board_poller(m: Arc<dyn PveApi>, config: InventoryConfig) -> (Poller, InventoryHandle) {
    let (p, h) = Poller::new(vec![("sg1100".into(), m)], config);
    (p.with_kinds(kinds(&["sg1100"])), h)
}

#[tokio::test]
async fn an_appliance_is_polled_through_the_mirror_and_its_card_is_kept() {
    let m = board_mock().on(
        Method::Get,
        "/appliance",
        card_json("arm64", &[(200, "arm64")]),
    );
    let (mut p, h) = board_poller(arc(m), cfg());
    p.run_cycle().await;
    let s = snap(&h);
    let host = &s.hosts[0];
    assert_eq!(host.status, HostStatus::Ok);
    assert_eq!(host.kind, concord_core::HostKind::Appliance);
    assert_eq!(host.arch.as_deref(), Some("arm64"));
    assert_eq!(host.node.as_deref(), Some("board"));
    let card = host.appliance.as_ref().expect("card");
    assert_eq!(card.board.arch, "arm64");
    assert!(host.appliance_error.is_none());
    // The guest is the board's, and the board says what it is: its config has no `arch` key.
    assert_eq!(host.guests.len(), 1);
    assert_eq!(host.guests[0].kind, GuestKind::Lxc);
    assert_eq!(host.guests[0].arch.as_deref(), Some("arm64"));
    // The overview carries what the host list shows.
    let sum = host.summary();
    assert_eq!((sum.kind, sum.arch.as_deref()), (host.kind, Some("arm64")));
    let j = serde_json::to_value(host).unwrap();
    assert_eq!(j["kind"], "appliance");
    assert_eq!(serde_json::from_value::<Host>(j).unwrap(), *host);
}

#[tokio::test]
async fn the_card_names_the_arch_when_the_kernels_status_cannot_be_read() {
    let m = base(nodes_json(&[("board", "online")]))
        .on(Method::Get, "/cluster/replication", json!([]))
        .on(Method::Get, "/appliance", card_json("arm64", &[]));
    let m = lst(
        lst(m, "board", "qemu", json!([])),
        "board",
        "lxc",
        json!([]),
    );
    let (mut p, h) = board_poller(arc(m), cfg());
    p.run_cycle().await;
    let host = snap(&h).hosts[0].clone();
    assert_eq!(host.status, HostStatus::Ok, "{:?}", host.error);
    assert_eq!(host.arch.as_deref(), Some("arm64"));
}

#[tokio::test]
async fn without_a_card_the_arch_is_the_kernels_and_a_guest_keeps_its_configs() {
    // The card is down; the kernel's machine names the architecture, and a container's own
    // `arch` key is what it says.
    let m = base(nodes_json(&[("board", "online")]))
        .on(Method::Get, "/nodes/board/status", status_json("aarch64"))
        .on(Method::Get, "/appliance", json!({"not": "a card"}))
        .on(Method::Get, "/cluster/replication", json!([]));
    let m = lst(m, "board", "qemu", json!([]));
    let m = lst(m, "board", "lxc", json!([{"vmid":200,"status":"running"}]))
        .on(
            Method::Get,
            "/nodes/board/lxc/200/config",
            json!({"arch": "arm64", "memory": 128}),
        )
        .on(
            Method::Get,
            "/nodes/board/lxc/200/status/current",
            json!({"vmid": 200, "status": "running"}),
        );
    let (mut p, h) = board_poller(arc(m), cfg());
    p.run_cycle().await;
    let host = snap(&h).hosts[0].clone();
    assert_eq!(host.status, HostStatus::Ok, "{:?}", host.error);
    assert_eq!(host.arch.as_deref(), Some("arm64"));
    assert!(host.appliance.is_none());
    assert!(host
        .appliance_error
        .as_deref()
        .is_some_and(|e| e.starts_with("card:")));
    assert_eq!(host.guests[0].arch.as_deref(), Some("arm64"));
}

#[tokio::test]
async fn a_card_that_fails_leaves_the_host_ok_and_the_last_card_in_place() {
    let m = board_mock()
        .on(
            Method::Get,
            "/appliance",
            card_json("arm64", &[(200, "arm64")]),
        )
        .on_err(
            Method::Get,
            "/appliance",
            PveError::NotSupported("no card today".into()),
        )
        .on(
            Method::Get,
            "/appliance",
            card_json("arm64", &[(200, "arm64")]),
        );
    let (mut p, h) = board_poller(arc(m), cfg());
    p.run_cycle().await;
    let first = snap(&h).hosts[0].appliance.clone().expect("card");
    p.run_cycle().await;
    let host = snap(&h).hosts[0].clone();
    assert_eq!(host.status, HostStatus::Ok);
    assert_eq!(
        host.appliance.as_ref(),
        Some(&first),
        "the last card is kept"
    );
    assert!(host
        .appliance_error
        .as_deref()
        .is_some_and(|e| e.contains("no card today")));
    assert_eq!(host.summary().appliance_error, host.appliance_error);
    // A card read again clears the reason.
    p.run_cycle().await;
    let host = snap(&h).hosts[0].clone();
    assert!(host.appliance.is_some() && host.appliance_error.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_card_that_never_answers_costs_the_card_and_not_the_host() {
    /// The mirror answers; the card never does.
    struct HungCard(MockPve);
    #[async_trait]
    impl PveApi for HungCard {
        async fn request(
            &self,
            m: Method,
            p: &str,
            q: &[(&str, String)],
        ) -> Result<Value, PveError> {
            if p == "/appliance" {
                return std::future::pending().await;
            }
            self.0.request(m, p, q).await
        }
    }
    let config = InventoryConfig {
        host_deadline: Duration::from_secs(30),
        ..cfg()
    };
    let (mut p, h) = board_poller(Arc::new(HungCard(board_mock())), config);
    let started = tokio::time::Instant::now();
    p.run_cycle().await;
    let host = snap(&h).hosts[0].clone();
    assert_eq!(host.status, HostStatus::Ok, "{:?}", host.error);
    assert_eq!(host.guests.len(), 1);
    assert!(host.appliance.is_none());
    assert!(host
        .appliance_error
        .as_deref()
        .is_some_and(|e| e.contains("no answer")));
    // Bounded by the card's own clock, well inside the host deadline.
    assert!(
        started.elapsed() <= Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_failed_card_read_still_names_the_arch_from_the_card_kept() {
    // The container's config has no `arch` line and the kernel says aarch64 in both cycles: what
    // the second cycle shows of the guest's arch can only come from the card kept from the first.
    let m = board_mock()
        .on(
            Method::Get,
            "/appliance",
            card_json("arm64", &[(200, "arm64")]),
        )
        .on_err(
            Method::Get,
            "/appliance",
            PveError::Decode("garbled".into()),
        );
    let (mut p, h) = board_poller(arc(m), cfg());
    p.run_cycle().await;
    p.run_cycle().await;
    let host = snap(&h).hosts[0].clone();
    assert!(host.appliance_error.is_some(), "the second read failed");
    assert_eq!(host.arch.as_deref(), Some("arm64"));
    assert_eq!(host.guests[0].arch.as_deref(), Some("arm64"));
}

#[tokio::test]
async fn an_appliance_guest_the_board_never_named_has_no_arch_and_is_not_defaulted() {
    // No card has ever been read, and the config says nothing: unknown stays unknown.
    let m = board_mock().on(Method::Get, "/appliance", json!({"not": "a card"}));
    let (mut p, h) = board_poller(arc(m), cfg());
    p.run_cycle().await;
    let host = snap(&h).hosts[0].clone();
    assert!(host.appliance.is_none());
    assert_eq!(host.guests[0].arch, None);
    assert_eq!(host.guest_arch(&host.guests[0]), None);
}

#[tokio::test]
async fn amd64_is_the_default_only_for_a_pve_container_whose_config_was_read() {
    let (mut p, h) = Poller::new(vec![("a".into(), arc(simple(&[1])))], cfg());
    p.run_cycle().await;
    let mut host = snap(&h).hosts[0].clone();
    let ct = |config: Option<serde_json::Map<String, Value>>, arch: Option<&str>| Guest {
        vmid: 9,
        kind: GuestKind::Lxc,
        node: "n1".into(),
        name: None,
        arch: arch.map(str::to_string),
        status: "running".into(),
        cpus: None,
        maxmem: None,
        mem: None,
        uptime: None,
        template: false,
        tags: vec![],
        stale: false,
        config,
        config_omitted: vec![],
        config_restricted: false,
        config_from_agent: false,
        lxc_keys: vec![],
        ha: false,
        replicated: false,
        detail_error: None,
    };
    let read = Some(serde_json::Map::new());
    // PVE: no `arch` line in a config that was read is amd64 (PVE::LXC::Config); its own wins.
    assert_eq!(host.guest_arch(&ct(read.clone(), None)), Some("amd64"));
    assert_eq!(
        host.guest_arch(&ct(read.clone(), Some("arm64"))),
        Some("arm64")
    );
    // A config that was withheld says nothing: not a default.
    assert_eq!(host.guest_arch(&ct(None, None)), None);
    // A VM's arch is not read.
    let mut vm = ct(read.clone(), None);
    vm.kind = GuestKind::Qemu;
    assert_eq!(host.guest_arch(&vm), None);
    // On an appliance the default does not apply: only the board's entry names it.
    host.kind = concord_core::HostKind::Appliance;
    assert_eq!(host.guest_arch(&ct(read, None)), None);
}

#[tokio::test(start_paused = true)]
async fn a_node_status_that_never_answers_costs_the_arch_and_not_the_host() {
    /// Everything answers but the node's status.
    struct HungStatus(MockPve);
    #[async_trait]
    impl PveApi for HungStatus {
        async fn request(
            &self,
            m: Method,
            p: &str,
            q: &[(&str, String)],
        ) -> Result<Value, PveError> {
            if p == "/nodes/n1/status" {
                return std::future::pending().await;
            }
            self.0.request(m, p, q).await
        }
    }
    let config = InventoryConfig {
        host_deadline: Duration::from_secs(30),
        ..cfg()
    };
    let (mut p, h) = Poller::new(
        vec![(
            "a".into(),
            Arc::new(HungStatus(simple(&[1]))) as Arc<dyn PveApi>,
        )],
        config,
    );
    let started = tokio::time::Instant::now();
    p.run_cycle().await;
    let host = snap(&h).hosts[0].clone();
    assert_eq!(host.status, HostStatus::Ok, "{:?}", host.error);
    assert_eq!(host.arch, None);
    assert_eq!(host.guests.len(), 1);
    // Its own short clock, far inside the host's deadline.
    assert!(
        started.elapsed() <= Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_pve_host_is_polled_exactly_as_before() {
    let mock = Arc::new(simple(&[1]));
    let (mut p, h) = Poller::new(vec![("a".into(), mock.clone() as Arc<dyn PveApi>)], cfg());
    p.run_cycle().await;
    let host = snap(&h).hosts[0].clone();
    assert_eq!(host.kind, concord_core::HostKind::Pve);
    assert!(host.appliance.is_none() && host.appliance_error.is_none());
    assert!(
        mock.calls().iter().all(|c| c.path != "/appliance"),
        "a PVE host is never asked for a card"
    );
    // Its JSON has none of the appliance fields.
    let j = serde_json::to_value(&host).unwrap();
    for key in ["kind", "appliance", "appliance_error"] {
        assert!(j.get(key).is_none(), "{key} in {j}");
    }
}

#[tokio::test]
async fn a_pve_hosts_arch_is_read_once_and_a_failed_read_is_not_fatal() {
    let set = FixtureSet::committed("9.2.21").expect("fixture");
    let mock = Arc::new(set.mock());
    let (mut p, h) = Poller::new(vec![("a".into(), mock.clone() as Arc<dyn PveApi>)], cfg());
    p.run_cycle().await;
    p.run_cycle().await;
    let host = snap(&h).hosts[0].clone();
    assert_eq!(host.status, HostStatus::Ok);
    assert_eq!(
        host.arch.as_deref(),
        Some("amd64"),
        "from the captured kernel"
    );
    let reads = mock
        .calls()
        .iter()
        .filter(|c| c.path == "/nodes/node1/status")
        .count();
    assert_eq!(reads, 1, "known after the first poll, so not asked again");

    // A token that may not read node status: the host is still fine, arch unknown, asked again.
    let m = Arc::new(simple(&[1]).on_err(
        Method::Get,
        "/nodes/n1/status",
        PveError::Http {
            status: 403,
            message: "Permission check failed".into(),
            errors: None,
        },
    ));
    let (mut p, h) = Poller::new(vec![("b".into(), m.clone() as Arc<dyn PveApi>)], cfg());
    p.run_cycle().await;
    p.run_cycle().await;
    let host = snap(&h).hosts[0].clone();
    assert_eq!((host.status, host.arch.clone()), (HostStatus::Ok, None));
    assert_eq!(
        m.calls()
            .iter()
            .filter(|c| c.path == "/nodes/n1/status")
            .count(),
        2
    );
}

#[test]
fn kernels_machines_are_named_as_pve_names_an_arch() {
    use crate::poller::pve_arch;
    for (machine, arch) in [
        ("x86_64", "amd64"),
        ("aarch64", "arm64"),
        ("armv7l", "armhf"),
        ("i686", "i386"),
        ("riscv64", "riscv64"),
        (" AARCH64\n", "arm64"),
        ("sparc64", "sparc64"),
    ] {
        assert_eq!(pve_arch(machine), arch, "{machine}");
    }
}
