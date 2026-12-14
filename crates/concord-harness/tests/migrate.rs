//! `remote_migrate` between two nested nodes, through the guard. Off unless
//! `CONCORD_IT=1` and `CONCORD_IT_CONFIG` names a harness config with a
//! `[migrate_target]`; without them each test prints why it skipped and
//! passes. See `docs/TESTBED.md`.
//!
//! PVE keeps the source copy of a migrated guest, stopped and locked
//! `migrate`, and only root can remove a locked guest: after a run,
//! `testbed/nested/scratch-retire.sh` clears those copies. Destroying the
//! copy that arrived on the target also drops that VMID's grant there, which
//! `scratch-acl.sh --migrate-target` puts back.

use std::path::PathBuf;
use std::time::Duration;

use concord_harness::{connect, Confined, HarnessConfig, RemoteEndpoint};
use concord_pve::{api_path, wait_for_task, HttpPveClient, Method, PveApi, PveError, TaskOutcome};
use serde_json::Value;

type H = Confined<HttpPveClient>;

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

/// Both ends of a migration: the source node and the migrate target, each
/// through its own guard and token.
struct Estate {
    cfg: HarnessConfig,
    src: H,
    dst: H,
    dst_node: String,
    endpoint: RemoteEndpoint,
}

async fn estate(cfg: HarnessConfig) -> Estate {
    let src = connect(&cfg).await.unwrap_or_else(|e| panic!("{e}"));
    let side = cfg.migrate_target_side().unwrap_or_else(|e| panic!("{e}"));
    let dst = connect(&side).await.unwrap_or_else(|e| panic!("{e}"));
    let endpoint = cfg.remote_endpoint().unwrap_or_else(|e| panic!("{e}"));
    Estate {
        cfg,
        src,
        dst,
        dst_node: side.endpoint,
        endpoint,
    }
}

impl Estate {
    fn src_node(&self) -> &str {
        &self.cfg.endpoint
    }

    fn bridge(&self) -> String {
        self.cfg
            .migrate_target
            .as_ref()
            .map(|t| t.bridge.clone())
            .unwrap_or_default()
    }

    fn migrate_params(&self) -> Vec<(&'static str, String)> {
        vec![
            ("target-endpoint", self.endpoint.param()),
            ("target-storage", self.cfg.storages[0].clone()),
            ("target-bridge", self.bridge()),
        ]
    }

    /// The first scratch VMID that is free on both nodes and that the target
    /// token may still receive. `/cluster/nextid` answers for a VMID whatever
    /// the caller may see. The grant is checked because PVE drops a guest's
    /// `/vms/{vmid}` ACL when the guest is destroyed, so each VMID takes one
    /// migration per run of `scratch-acl.sh --migrate-target`.
    async fn free_vmid(&self) -> Result<u32, String> {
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
                return Ok(vmid);
            }
        }
        Err(
            "no scratch VMID is free on both nodes and granted on the target: run \
             scratch-retire.sh on the source and scratch-acl.sh --migrate-target on the target"
                .into(),
        )
    }
}

async fn wait(h: &H, node: &str, v: &Value, secs: u64) -> Result<(), String> {
    let upid = v.as_str().ok_or("write did not return a UPID")?;
    match wait_for_task(
        h,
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

async fn post(
    h: &H,
    node: &str,
    path: &[&str],
    params: &[(&str, String)],
    secs: u64,
) -> Result<(), String> {
    let p = api_path(path).map_err(err)?;
    let v = h.request(Method::Post, &p, params).await.map_err(err)?;
    wait(h, node, &v, secs).await
}

async fn get(h: &H, path: &[&str]) -> Result<Value, PveError> {
    h.request(Method::Get, &api_path(path)?, &[]).await
}

async fn status(h: &H, node: &str, kind: &str, id: &str) -> Result<String, PveError> {
    let v = get(h, &["nodes", node, kind, id, "status", "current"]).await?;
    Ok(v["status"].as_str().unwrap_or_default().to_string())
}

/// The task's log as one string.
async fn task_log(h: &H, node: &str, upid: &str) -> Result<String, String> {
    let p = api_path(&["nodes", node, "tasks", upid, "log"]).map_err(err)?;
    let v = h
        .request(Method::Get, &p, &[("limit", "5000".to_string())])
        .await
        .map_err(err)?;
    Ok(v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| l["t"].as_str())
        .collect::<Vec<_>>()
        .join("\n"))
}

/// `remote_migrate` through the guard, then what PVE wrote about it checked
/// for the target token's secret before any of it is printed.
async fn migrate(
    e: &Estate,
    kind: &str,
    id: &str,
    extra: &[(&'static str, &str)],
) -> Result<(), String> {
    let mut params = e.migrate_params();
    params.extend(extra.iter().map(|(k, v)| (*k, v.to_string())));
    let p = api_path(&["nodes", e.src_node(), kind, id, "remote_migrate"]).map_err(err)?;
    let v = e
        .src
        .request(Method::Post, &p, &params)
        .await
        .map_err(err)?;
    let upid = v.as_str().ok_or("remote_migrate did not return a UPID")?;
    let outcome = wait_for_task(
        &e.src,
        e.src_node(),
        upid,
        Duration::from_secs(1),
        Duration::from_secs(600),
    )
    .await
    .map_err(err)?;
    let log = task_log(&e.src, e.src_node(), upid).await?;
    let said = format!("{upid} {outcome:?} {log}");
    if e.endpoint.secret_in(&said) {
        return Err("PVE repeated the target token's secret in the task; not printed".into());
    }
    eprintln!(
        "--- task log, {kind} {id} ({} lines) ---",
        log.lines().count()
    );
    // Without the tunnel chatter and dd's progress.
    for line in log
        .lines()
        .filter(|l| l.starts_with("20") || l.starts_with("TASK"))
    {
        eprintln!("  {line}");
    }
    match outcome {
        TaskOutcome::Ok | TaskOutcome::Warnings(_) => Ok(()),
        other => Err(format!("task {upid}: {other:?}")),
    }
}

/// After a migration: the target holds the guest, unlocked, in `want`
/// state and with its disk on the scratch storage; the source copy is
/// stopped and locked `migrate`.
async fn verify(e: &Estate, kind: &str, id: &str, disk: &str, want: &str) -> Result<(), String> {
    let conf = get(&e.dst, &["nodes", &e.dst_node, kind, id, "config"])
        .await
        .map_err(err)?;
    if !conf["lock"].is_null() {
        return Err(format!("target copy is locked: {}", conf["lock"]));
    }
    let on_scratch = conf[disk]
        .as_str()
        .is_some_and(|d| d.starts_with(&format!("{}:", e.cfg.storages[0])));
    if !on_scratch {
        return Err(format!(
            "target {disk} is not on the scratch storage: {}",
            conf[disk]
        ));
    }
    let s = status(&e.dst, &e.dst_node, kind, id).await.map_err(err)?;
    if s != want {
        return Err(format!("target copy is {s:?}, expected {want:?}"));
    }
    let src = get(&e.src, &["nodes", e.src_node(), kind, id, "config"])
        .await
        .map_err(err)?;
    if src["lock"].as_str() != Some("migrate") {
        return Err(format!(
            "source copy lock is {}, expected \"migrate\"",
            src["lock"]
        ));
    }
    let s = status(&e.src, e.src_node(), kind, id).await.map_err(err)?;
    if s != "stopped" {
        return Err(format!("source copy is {s:?}, expected \"stopped\""));
    }
    eprintln!(
        "{kind} {id}: {want} on {}, unlocked, {disk} = {}; source copy on {} stopped, lock migrate",
        e.dst_node,
        conf[disk],
        e.src_node()
    );
    Ok(())
}

/// Stops and destroys the guest on one node if this token can; a guest that
/// is not there is fine. A copy locked `migrate` is left: PVE lets only root
/// remove it (`scratch-retire.sh`).
async fn cleanup(h: &H, node: &str, kind: &str, id: &str) -> Result<(), String> {
    let Ok(conf) = get(h, &["nodes", node, kind, id, "config"]).await else {
        return Ok(());
    };
    if conf["lock"].as_str() == Some("migrate") {
        // The guard allows this destroy; PVE refuses it for anyone but
        // root, a container's at once and a VM's inside the task.
        let p = api_path(&["nodes", node, kind, id]).map_err(err)?;
        let refused = match h.request(Method::Delete, &p, &[]).await {
            Err(PveError::Http { message, .. }) => message,
            Err(e) => return Err(err(e)),
            Ok(v) => match wait(h, node, &v, 120).await {
                Err(why) => why,
                Ok(()) => return Err("PVE destroyed the locked source copy".into()),
            },
        };
        if !refused.contains("locked") {
            return Err(format!("destroying the locked source copy: {refused}"));
        }
        eprintln!(
            "{kind} {id} on {node}: PVE refuses to destroy the locked copy; left for scratch-retire.sh"
        );
        return Ok(());
    }
    if status(h, node, kind, id)
        .await
        .is_ok_and(|s| s != "stopped")
    {
        post(
            h,
            node,
            &["nodes", node, kind, id, "status", "stop"],
            &[],
            120,
        )
        .await?;
    }
    let p = api_path(&["nodes", node, kind, id]).map_err(err)?;
    let v = h
        .request(Method::Delete, &p, &[("purge", "1".into())])
        .await
        .map_err(err)?;
    wait(h, node, &v, 120).await
}

async fn cleanup_both(e: &Estate, kind: &str, id: &str) -> Result<(), String> {
    let a = cleanup(&e.dst, &e.dst_node, kind, id).await;
    let b = cleanup(&e.src, e.src_node(), kind, id).await;
    a.and(b)
}

/// A VM with one empty 1 GB disk and no network device.
async fn create_vm(e: &Estate, vmid: u32) -> Result<(), String> {
    let storage = &e.cfg.storages[0];
    post(
        &e.src,
        e.src_node(),
        &["nodes", e.src_node(), "qemu"],
        &[
            ("vmid", vmid.to_string()),
            ("name", format!("{}{vmid}", e.cfg.name_prefix)),
            ("pool", e.cfg.pool.clone()),
            ("memory", "64".into()),
            ("cores", "1".into()),
            ("scsi0", format!("{storage}:1")),
        ],
        120,
    )
    .await
}

async fn vm_case(e: &Estate, vmid: u32, online: bool) -> Result<(), String> {
    let id = vmid.to_string();
    create_vm(e, vmid).await?;
    if online {
        let start = ["nodes", e.src_node(), "qemu", &id, "status", "start"];
        post(&e.src, e.src_node(), &start, &[], 120).await?;
        migrate(e, "qemu", &id, &[("online", "1")]).await?;
        verify(e, "qemu", &id, "scsi0", "running").await
    } else {
        migrate(e, "qemu", &id, &[]).await?;
        verify(e, "qemu", &id, "scsi0", "stopped").await
    }
}

#[tokio::test]
async fn vm_remote_migrate_offline() {
    let Some(cfg) = gate() else { return };
    let e = estate(cfg).await;
    let vmid = e.free_vmid().await.unwrap();
    let res = vm_case(&e, vmid, false).await;
    let clean = cleanup_both(&e, "qemu", &vmid.to_string()).await;
    res.unwrap();
    clean.unwrap();
    assert!(e.src.refusals().is_empty(), "{:?}", e.src.refusals());
    assert!(e.dst.refusals().is_empty(), "{:?}", e.dst.refusals());
}

#[tokio::test]
async fn vm_remote_migrate_online() {
    let Some(cfg) = gate() else { return };
    let e = estate(cfg).await;
    let vmid = e.free_vmid().await.unwrap();
    let res = vm_case(&e, vmid, true).await;
    let clean = cleanup_both(&e, "qemu", &vmid.to_string()).await;
    res.unwrap();
    clean.unwrap();
    assert!(e.src.refusals().is_empty(), "{:?}", e.src.refusals());
}

async fn ct_case(e: &Estate, vmid: u32) -> Result<(), String> {
    let id = vmid.to_string();
    let storage = &e.cfg.storages[0];
    post(
        &e.src,
        e.src_node(),
        &["nodes", e.src_node(), "lxc"],
        &[
            ("vmid", id.clone()),
            ("ostemplate", e.cfg.template.clone()),
            ("storage", storage.clone()),
            ("rootfs", format!("{storage}:1")),
            ("pool", e.cfg.pool.clone()),
            ("hostname", format!("{}{vmid}", e.cfg.name_prefix)),
            ("memory", "64".into()),
            ("swap", "0".into()),
            ("unprivileged", "1".into()),
        ],
        180,
    )
    .await?;
    let start = ["nodes", e.src_node(), "lxc", &id, "status", "start"];
    post(&e.src, e.src_node(), &start, &[], 120).await?;
    // A running container moves only in restart mode.
    migrate(e, "lxc", &id, &[("restart", "1"), ("timeout", "30")]).await?;
    verify(e, "lxc", &id, "rootfs", "running").await
}

#[tokio::test]
async fn ct_remote_migrate_restart() {
    let Some(cfg) = gate() else { return };
    let e = estate(cfg).await;
    let vmid = e.free_vmid().await.unwrap();
    let res = ct_case(&e, vmid).await;
    let clean = cleanup_both(&e, "lxc", &vmid.to_string()).await;
    res.unwrap();
    clean.unwrap();
    assert!(e.src.refusals().is_empty(), "{:?}", e.src.refusals());
}

/// Each of these would take a guest, a storage or a host outside the scratch
/// estate. None is sent, and no refusal repeats the token secret.
#[tokio::test]
async fn live_refusals_of_remote_migrate() {
    let Some(cfg) = gate() else { return };
    let e = estate(cfg).await;
    let node = e.src_node();
    let inside = e.cfg.vmid_first.to_string();
    let outside = (e.cfg.vmid_first - 1).to_string();
    let good = e.migrate_params();
    let with = |key: &'static str, value: &str| {
        let mut p = good.clone();
        p.retain(|(k, _)| *k != key);
        p.push((key, value.to_string()));
        p
    };
    // The target's endpoint with only the host changed.
    let elsewhere = e.endpoint.param().replacen("host=", "host=x", 1);
    let cases = [
        ("a guest outside the scratch range", &outside, good.clone()),
        (
            "a target storage that is not scratch",
            &inside,
            with("target-storage", "local"),
        ),
        ("deleting the source", &inside, with("delete", "1")),
        (
            "a target VMID outside the scratch range",
            &inside,
            with("target-vmid", &outside),
        ),
        (
            "an endpoint that is not the migrate target",
            &inside,
            with("target-endpoint", &elsewhere),
        ),
    ];
    let before = e.src.forwarded();
    for kind in ["qemu", "lxc"] {
        for (what, vmid, params) in &cases {
            let p = api_path(&["nodes", node, kind, vmid, "remote_migrate"]).unwrap();
            let r = e.src.request(Method::Post, &p, params).await;
            let Err(PveError::Refused(why)) = &r else {
                panic!("{kind}, {what}: not refused");
            };
            assert!(
                !e.endpoint.secret_in(why),
                "{kind}, {what}: secret repeated"
            );
            eprintln!("{kind} {vmid}, {what}: refused before sending: {why}");
        }
    }
    assert_eq!(e.src.forwarded(), before, "a refused request was sent");
    assert_eq!(e.src.refusals().len(), 2 * cases.len());
    assert!(!e.endpoint.secret_in(&format!("{:?}", e.src.refusals())));
}
