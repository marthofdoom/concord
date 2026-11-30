//! The suite against a nested node. Off unless `CONCORD_IT=1` and
//! `CONCORD_IT_CONFIG` names a harness config; without the gate each test
//! prints why it skipped and passes, so CI and a stray `cargo test` never
//! reach a host. With `CONCORD_IT=1` a missing or bad config fails loudly.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use concord_harness::{connect, Confined, HarnessConfig};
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
    Some(HarnessConfig::load(&path).unwrap_or_else(|e| panic!("{e}")))
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

async fn task(h: &H, node: &str, v: Value) -> Result<(), String> {
    let upid = v.as_str().ok_or("write did not return a UPID")?.to_string();
    match wait_for_task(
        h,
        node,
        &upid,
        Duration::from_secs(1),
        Duration::from_secs(180),
    )
    .await
    .map_err(err)?
    {
        TaskOutcome::Ok | TaskOutcome::Warnings(_) => Ok(()),
        other => Err(format!("task {upid}: {other:?}")),
    }
}

async fn status(h: &H, node: &str, vmid: u32) -> Result<String, PveError> {
    let p = api_path(&["nodes", node, "lxc", &vmid.to_string(), "status", "current"])?;
    let v = h.request(Method::Get, &p, &[]).await?;
    Ok(v["status"].as_str().unwrap_or_default().to_string())
}

/// A free VMID in the range, from the guests this token can see. A VMID in
/// use by a guest it cannot see makes the create fail, which is safe.
async fn free_vmid(h: &H, cfg: &HarnessConfig) -> Result<u32, String> {
    let p = api_path(&["nodes", &cfg.endpoint, "lxc"]).map_err(err)?;
    let list = h.request(Method::Get, &p, &[]).await.map_err(err)?;
    let used: Vec<u64> = list
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|g| {
            g["vmid"]
                .as_u64()
                .or_else(|| g["vmid"].as_str()?.parse().ok())
        })
        .collect();
    (cfg.vmid_first..=cfg.vmid_last)
        .find(|v| !used.contains(&u64::from(*v)))
        .ok_or_else(|| "no free VMID in the scratch range".into())
}

async fn lifecycle(h: &H, cfg: &HarnessConfig, vmid: u32) -> Result<(), String> {
    let node = cfg.endpoint.as_str();
    let id = vmid.to_string();
    let create = api_path(&["nodes", node, "lxc"]).map_err(err)?;
    let storage = &cfg.storages[0];
    let v = h
        .request(
            Method::Post,
            &create,
            &[
                ("vmid", id.clone()),
                ("ostemplate", cfg.template.clone()),
                ("storage", storage.clone()),
                ("rootfs", format!("{storage}:1")),
                ("pool", cfg.pool.clone()),
                ("hostname", format!("{}{vmid}", cfg.name_prefix)),
                ("memory", "64".into()),
                ("swap", "0".into()),
                ("unprivileged", "1".into()),
            ],
        )
        .await
        .map_err(err)?;
    task(h, node, v).await?;
    eprintln!("created CT {vmid}");

    let start = api_path(&["nodes", node, "lxc", &id, "status", "start"]).map_err(err)?;
    task(
        h,
        node,
        h.request(Method::Post, &start, &[]).await.map_err(err)?,
    )
    .await?;
    let s = status(h, node, vmid).await.map_err(err)?;
    if s != "running" {
        return Err(format!("after start, status is {s:?}"));
    }
    eprintln!("CT {vmid} running");

    let stop = api_path(&["nodes", node, "lxc", &id, "status", "stop"]).map_err(err)?;
    task(
        h,
        node,
        h.request(Method::Post, &stop, &[]).await.map_err(err)?,
    )
    .await?;
    let s = status(h, node, vmid).await.map_err(err)?;
    if s != "stopped" {
        return Err(format!("after stop, status is {s:?}"));
    }
    eprintln!("CT {vmid} stopped");
    Ok(())
}

/// Stops (if running) and destroys with purge; a guest that is already gone
/// is fine. Runs whatever the lifecycle did.
async fn cleanup(h: &H, node: &str, vmid: u32) -> Result<(), String> {
    let id = vmid.to_string();
    match status(h, node, vmid).await {
        Ok(s) if s == "running" => {
            let stop = api_path(&["nodes", node, "lxc", &id, "status", "stop"]).map_err(err)?;
            task(
                h,
                node,
                h.request(Method::Post, &stop, &[]).await.map_err(err)?,
            )
            .await?;
        }
        Ok(_) => {}
        Err(_) => return Ok(()),
    }
    let p = api_path(&["nodes", node, "lxc", &id]).map_err(err)?;
    let v = h
        .request(Method::Delete, &p, &[("purge", "1".into())])
        .await
        .map_err(err)?;
    task(h, node, v).await
}

#[tokio::test]
async fn ct_lifecycle_in_scratch() {
    let Some(cfg) = gate() else { return };
    let h = connect(&cfg).await.unwrap_or_else(|e| panic!("{e}"));
    let vmid = free_vmid(&h, &cfg).await.unwrap();
    let res = lifecycle(&h, &cfg, vmid).await;
    let clean = cleanup(&h, &cfg.endpoint, vmid).await;
    res.unwrap();
    clean.unwrap();
    // Gone: a status read would 403 once purge drops the pool membership,
    // which cannot tell "gone" from "hidden". /cluster/nextid with a VMID
    // answers whether that VMID is free whatever the caller may see.
    let free = h
        .request(
            Method::Get,
            "/cluster/nextid",
            &[("vmid", vmid.to_string())],
        )
        .await;
    match free {
        Ok(v) if v.as_u64() == Some(u64::from(vmid)) || v.as_str() == Some(&vmid.to_string()) => {
            eprintln!("CT {vmid} gone (VMID free again)")
        }
        other => panic!("VMID {vmid} is not free after destroy: {other:?}"),
    }
    assert!(h.refusals().is_empty(), "{:?}", h.refusals());
}

/// Counts what reaches the real client, to show a refusal never does.
struct Counting<'a>(&'a H, AtomicUsize);

#[async_trait]
impl PveApi for Counting<'_> {
    async fn request(&self, m: Method, p: &str, q: &[(&str, String)]) -> Result<Value, PveError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.inner().request(m, p, q).await
    }
}

#[tokio::test]
async fn live_refusal_of_out_of_range_stop() {
    let Some(cfg) = gate() else { return };
    let h = connect(&cfg).await.unwrap_or_else(|e| panic!("{e}"));
    // Just below the range: a VMID the harness must never act on.
    let outside = (cfg.vmid_first - 1).to_string();
    let counted = Confined::new(Counting(&h, AtomicUsize::new(0)), h.scope().clone());
    let read = api_path(&["nodes", &cfg.endpoint, "lxc", &outside, "status", "current"]).unwrap();
    // The read is allowed through; PVE itself then decides (403 or 500 for
    // this token, or data if it can see the guest).
    let r = counted.request(Method::Get, &read, &[]).await;
    assert!(!matches!(r, Err(PveError::Refused(_))), "{r:?}");
    assert_eq!(counted.inner().1.load(Ordering::SeqCst), 1);
    let stop = api_path(&["nodes", &cfg.endpoint, "lxc", &outside, "status", "stop"]).unwrap();
    let r = counted.request(Method::Post, &stop, &[]).await;
    assert!(matches!(r, Err(PveError::Refused(_))), "{r:?}");
    assert_eq!(
        counted.inner().1.load(Ordering::SeqCst),
        1,
        "the stop reached the client"
    );
    if let Err(e) = r {
        eprintln!("read of CT {outside} reached PVE; stop refused before sending: {e}");
    }
}
