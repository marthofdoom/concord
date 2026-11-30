//! The OCI update (CON-6, CON-7) against a nested node, end to end. Gated like
//! `nested.rs`, and it also needs `CONCORD_IT_EXEC`: a command that, given
//! `<vmid> -- <cmd..>`, runs `cmd` inside that guest and prints its output
//! (for instance an ssh to the node running `sudo pct exec`). It is used only
//! to read a marker file and a checksum; every change goes through the
//! harness token. With `CONCORD_IT_ROOT` (a command that runs its arguments as
//! root on the node) and `max-protected-backups=2` on the storage, it also
//! locks the guest just after room was made under the cap, so that update's
//! vzdump fails.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use concord_harness::{connect, HarnessConfig};
use concord_oci::update::{self, Outcome, UpdateError, UpdateOptions};
use concord_oci::{
    pull_template_named, DeployedImage, ImageRef, ImageResolver, Platform, PullOptions,
    RecordStore, RegistryClient, ReqwestFetch,
};
use concord_pve::{api_path, wait_for_task, Method, PveApi};
use serde_json::Value;

const T: u32 = 9181;
const OLD: &str = "docker.io/library/nginx:1.27-alpine";
const NEW: &str = "docker.io/library/nginx:1.28-alpine";

fn gate() -> Option<HarnessConfig> {
    if std::env::var("CONCORD_IT").as_deref() != Ok("1") {
        eprintln!("skipped: set CONCORD_IT=1, CONCORD_IT_CONFIG and CONCORD_IT_EXEC");
        return None;
    }
    let path = std::env::var_os("CONCORD_IT_CONFIG").expect("CONCORD_IT_CONFIG is not set");
    Some(HarnessConfig::load(path.as_ref()).unwrap_or_else(|e| panic!("{e}")))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn send(
    h: &dyn PveApi,
    node: &str,
    m: Method,
    seg: &[&str],
    p: &[(&str, String)],
) -> Result<Value, String> {
    let mut s = vec!["nodes", node];
    s.extend_from_slice(seg);
    let path = api_path(&s).map_err(|e| e.to_string())?;
    let v = h
        .request(m, &path, p)
        .await
        .map_err(|e| format!("{m:?} {seg:?}: {e}"))?;
    if let Some(u) = v.as_str().filter(|u| u.starts_with("UPID:")) {
        let wait = Duration::from_secs(600);
        wait_for_task(h, node, u, Duration::from_millis(500), wait)
            .await
            .map_err(|e| e.to_string())?
            .into_result(u, wait)
            .map_err(|e| format!("{seg:?}: {e}"))?;
    }
    Ok(v)
}

fn inside(cmd: &[&str]) -> Result<String, String> {
    let exec = std::env::var("CONCORD_IT_EXEC").map_err(|_| "CONCORD_IT_EXEC is not set")?;
    let mut parts = exec.split_whitespace();
    let out = std::process::Command::new(parts.next().ok_or("empty CONCORD_IT_EXEC")?)
        .args(parts)
        .arg(T.to_string())
        .arg("--")
        .args(cmd)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Runs `cmd` as root on the node through `CONCORD_IT_ROOT`, if it is set.
fn root(cmd: &[&str]) -> Option<Result<String, String>> {
    let exec = std::env::var("CONCORD_IT_ROOT").ok()?;
    let mut parts = exec.split_whitespace();
    let out = std::process::Command::new(parts.next()?)
        .args(parts)
        .args(cmd)
        .output();
    Some(match out {
        Err(e) => Err(e.to_string()),
        Ok(o) if !o.status.success() => Err(String::from_utf8_lossy(&o.stderr).into_owned()),
        Ok(o) => Ok(String::from_utf8_lossy(&o.stdout).trim().to_string()),
    })
}

fn ensure(ok: bool, what: &str) -> Result<(), String> {
    if ok {
        eprintln!("ok: {what}");
        Ok(())
    } else {
        Err(format!("FAILED: {what}"))
    }
}

async fn flow(
    h: &dyn PveApi,
    cfg: &HarnessConfig,
    reg: &RegistryClient,
    template: &str,
) -> Result<(), String> {
    let node = cfg.endpoint.as_str();
    let st = cfg.storages[0].as_str();
    let pool = cfg.pool.clone();
    send(
        h,
        node,
        Method::Post,
        &["lxc"],
        &[
            ("vmid", T.to_string()),
            ("ostemplate", template.into()),
            ("rootfs", format!("{st}:2")),
            ("mp0", format!("{st}:1,mp=/data,backup=1")),
            ("unprivileged", "1".into()),
            ("hostname", "it-oci".into()),
            ("pool", pool),
        ],
    )
    .await?;
    // A user's own entrypoint: it writes the marker once, then runs the
    // image's. The update must keep it, and the marker must survive.
    let ep = "/bin/sh -c '[ -e /data/marker ] || date +%s%N >/data/marker; exec /docker-entrypoint.sh nginx -g \"daemon off;\"'";
    send(
        h,
        node,
        Method::Put,
        &["lxc", &T.to_string(), "config"],
        &[("entrypoint", ep.into())],
    )
    .await?;
    send(
        h,
        node,
        Method::Post,
        &["lxc", &T.to_string(), "status", "start"],
        &[],
    )
    .await?;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let marker = inside(&["cat", "/data/marker"])?;
    let sum_old = inside(&["md5sum", "/usr/sbin/nginx"])?;
    eprintln!("created {T} from {OLD}; marker {marker}");
    // Two older backups: one the user protects, one left to retention.
    let dump = |protected: &str| {
        vec![
            ("vmid", T.to_string()),
            ("storage", st.to_string()),
            ("mode", "stop".to_string()),
            ("compress", "zstd".to_string()),
            ("remove", "0".to_string()),
            ("protected", protected.to_string()),
        ]
    };
    send(h, node, Method::Post, &["vzdump"], &dump("1")).await?;
    send(h, node, Method::Post, &["vzdump"], &dump("0")).await?;
    let older = backups(h, node, st).await?;
    ensure(older.len() == 2, "two older backups exist")?;
    let users = older[0].clone();
    eprintln!("older backups: {older:?}; {users} protected by the user");
    ensure(
        protected(h, node, st).await? == [users.clone()],
        "the user's backup is protected",
    )?;
    // With a retention limit the guest is already at (keep-last=1 on the
    // run that proves this), an unprotected remove=0 backup is refused.
    let prune = h
        .request(Method::Get, "/storage", &[])
        .await
        .map_err(|e| e.to_string())?
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s["storage"] == st)
        .and_then(|s| s["prune-backups"].as_str().map(str::to_string));
    let cap = h
        .request(Method::Get, "/storage", &[])
        .await
        .map_err(|e| e.to_string())?
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s["storage"] == st)
        .and_then(|s| s["max-protected-backups"].as_u64());
    eprintln!("retention of {st}: {prune:?}; max-protected-backups {cap:?}");
    if prune.as_deref() == Some("keep-last=1") {
        let e = send(h, node, Method::Post, &["vzdump"], &dump("0")).await;
        eprintln!("unprotected at the limit: {e:?}");
        ensure(
            e.is_err() && backups(h, node, st).await? == older,
            "at its retention limit, PVE refuses an unprotected backup",
        )?;
    }

    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).map_err(|e| e.to_string())?;
    let old: ImageRef = OLD.parse().map_err(|_| "ref")?;
    let resolved = reg
        .resolve(&old, &Platform::linux_amd64())
        .await
        .map_err(|e| e.to_string())?;
    let mut o = UpdateOptions::new(node, T, dir.path().into(), dir.path().join("record.json"));
    RecordStore::open(&o.record_path)
        .and_then(|mut r| {
            r.put(
                node,
                T,
                DeployedImage::from_resolved(&resolved, template, now()),
            )
        })
        .map_err(|e| e.to_string())?;
    eprintln!("ok: adopted at {}", resolved.platform_digest);
    o.reference = Some(NEW.parse().map_err(|_| "ref")?);
    o.template_storage = st.into();
    o.template_prefix = cfg.name_prefix.clone();
    o.scratch_vmids = cfg.vmid_first..=cfg.vmid_last;
    o.scratch_pool = Some(cfg.pool.clone());
    o.backup_storage = Some(st.into());
    // Armed for the failing backup at the cap: once room is made, the guest
    // is locked, which the preflight would have refused, so vzdump fails.
    let lock_after_room = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let armed = lock_after_room.clone();
    let vmid = T.to_string();
    o.progress = Some(update::Progress(std::sync::Arc::new(move |m: &str| {
        eprintln!("progress: {m}");
        if m.contains("is unprotected") && armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let r = root(&["pct", "set", &vmid, "--lock", "backup"]);
            eprintln!("locked {vmid} after room was made: {r:?}");
        }
    })));
    o.poll_interval = Duration::from_millis(500);

    let plan = update::preflight(h, reg, &o)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("dry run:\n  {}", plan.summary().join("\n  "));

    // An operator edit between the preflight and the swap: refused, the
    // edit kept, nothing else of the guest changed.
    let v = T.to_string();
    let before = send(h, node, Method::Get, &["lxc", &v, "config"], &[]).await?;
    o.faults.edit_env_before_swap = true;
    let e = update::run(h, reg, &o).await.err();
    o.faults.edit_env_before_swap = false;
    eprintln!("edited before the swap: {e:?}");
    ensure(
        matches!(&e, Some(UpdateError::Undone { cause, .. }) if cause.contains("changed since the preflight")),
        "an edit before the swap is refused and undone",
    )?;
    let after = send(h, node, Method::Get, &["lxc", &v, "config"], &[]).await?;
    ensure(
        after["env"]
            .as_str()
            .is_some_and(|e| e.ends_with("CONCORD_EDIT=1")),
        "the operator's edit survived",
    )?;
    let vols = |c: &Value| -> Vec<(String, Value)> {
        c.as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| {
                k.as_str() == "rootfs" || k.starts_with("mp") || k.starts_with("unused")
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    ensure(
        vols(&after) == vols(&before),
        "volumes untouched by the refused run",
    )?;
    ensure(
        inside(&["md5sum", "/usr/sbin/nginx"])? == sum_old,
        "old image after the refused run",
    )?;
    // On a running guest the edit is pending; take it back the same way.
    let pending = send(h, node, Method::Get, &["lxc", &v, "pending"], &[]).await?;
    let env_pending = pending
        .as_array()
        .into_iter()
        .flatten()
        .any(|e| e["key"] == "env" && e.get("pending").is_some());
    let digest = after["digest"].as_str().unwrap_or_default().to_string();
    let mut put = vec![("digest", digest)];
    match before["env"].as_str() {
        _ if env_pending => put.push(("revert", "env".into())),
        Some(env) => put.push(("env", env.to_string())),
        None => put.push(("delete", "env".into())),
    }
    send(h, node, Method::Put, &["lxc", &v, "config"], &put).await?;

    let mut ours: Vec<String> = Vec::new();
    // The refused run still took its backup first, and kept it.
    let after = backups(h, node, st).await?;
    ensure(
        after.len() == older.len() + 1,
        "the refused run's backup was taken and kept",
    )?;
    ours.extend(after.into_iter().filter(|v| !older.contains(v)));
    ensure(
        protected(h, node, st).await? == [users.clone(), ours[0].clone()],
        "the refused run's backup is protected, beside the user's",
    )?;

    let out = update::run(h, reg, &o).await.map_err(|e| e.to_string())?;
    eprintln!("update: {out:?}");
    ensure(matches!(out, Outcome::Verified { .. }), "update verified")?;
    if let Outcome::Verified {
        backup: Some(b), ..
    } = &out
    {
        ours.push(b.clone());
    }
    keeps(h, node, st, &older, &ours, 2).await?;
    ensure(
        protected(h, node, st).await? == [users.clone(), ours[1].clone()],
        "the update's backup is protected and the earlier update's is not; the user's still is",
    )?;
    ensure(
        inside(&["cat", "/data/marker"])? == marker,
        "marker survived the update",
    )?;
    let sum_new = inside(&["md5sum", "/usr/sbin/nginx"])?;
    ensure(sum_new != sum_old, "the nginx binary changed")?;

    let out = update::rollback(h, reg, &o)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("rollback: {out:?}");
    keeps(h, node, st, &older, &ours, 2).await?;
    ensure(
        inside(&["md5sum", "/usr/sbin/nginx"])? == sum_old,
        "rollback restored the old image",
    )?;
    ensure(
        inside(&["cat", "/data/marker"])? == marker,
        "marker survived the rollback",
    )?;

    o.faults.fail_verify = true;
    let e = update::run(h, reg, &o).await.err();
    eprintln!("forced: {e:?}");
    ours = new_since(h, node, st, &older).await?;
    keeps(h, node, st, &older, &ours, 3).await?;
    ensure(
        protected(h, node, st).await? == [users.clone(), ours[2].clone()],
        "after the forced rollback only its backup and the user's are protected",
    )?;
    ensure(
        matches!(e, Some(UpdateError::RolledBack { .. })),
        "forced failure rolled back",
    )?;
    ensure(
        inside(&["md5sum", "/usr/sbin/nginx"])? == sum_old,
        "old image after the forced rollback",
    )?;

    o.faults.fail_verify = false;
    let out = update::run(h, reg, &o).await.map_err(|e| e.to_string())?;
    ensure(
        matches!(out, Outcome::Verified { .. }),
        "update again verified",
    )?;
    ensure(
        inside(&["md5sum", "/usr/sbin/nginx"])? == sum_new,
        "new image again",
    )?;
    let out = update::commit(h, reg, &o)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("commit: {out:?}");
    ours = new_since(h, node, st, &older).await?;
    keeps(h, node, st, &older, &ours, 4).await?;
    ensure(
        protected(h, node, st).await? == [users.clone(), ours[3].clone()],
        "after commit only the last update's backup and the user's are protected",
    )?;
    // What the storage's own retention would do now: nothing Concord did
    // pruned, whatever it marks.
    let marks = send(
        h,
        node,
        Method::Get,
        &["storage", st, "prunebackups"],
        &[("vmid", T.to_string()), ("type", "lxc".into())],
    )
    .await?;
    for m in marks.as_array().into_iter().flatten() {
        eprintln!("retention would mark {} as {}", m["volid"], m["mark"]);
    }
    ensure(
        inside(&["cat", "/data/marker"])? == marker,
        "marker survived to the end",
    )?;

    // The two rollbacks each left their new volume parked.
    let dry = update::discard_parked(h, &o, false)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("discard-parked (dry): {dry:?}");
    ensure(
        dry.iter().filter(|n| n.starts_with("would free")).count() == 2,
        "two parked volumes listed",
    )?;
    let freed = update::discard_parked(h, &o, true)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("discard-parked: {freed:?}");
    let c = send(h, node, Method::Get, &["lxc", &v, "config"], &[]).await?;
    ensure(
        !vols(&c).iter().any(|(k, _)| k.starts_with("unused")),
        "no unused volume left",
    )?;
    ensure(
        inside(&["cat", "/data/marker"])? == marker,
        "marker survived discarding the parked volumes",
    )?;

    // At a cap of two, the user's backup and the last update's fill it, so
    // the next update unprotects the latter to make room. Its vzdump then
    // fails (the guest is locked); undo must protect it again.
    if cap != Some(2) {
        return Ok(());
    }
    if std::env::var_os("CONCORD_IT_ROOT").is_none() {
        eprintln!("skipped the failing backup at the cap: CONCORD_IT_ROOT is not set");
        return Ok(());
    }
    let last = ours[3].clone();
    o.reference = Some(OLD.parse().map_err(|_| "ref")?);
    let plan = update::preflight(h, reg, &o)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("dry run at the cap:\n  {}", plan.summary().join("\n  "));
    lock_after_room.store(true, std::sync::atomic::Ordering::SeqCst);
    let e = update::run(h, reg, &o).await.err();
    let unlocked = root(&["pct", "unlock", &v]);
    eprintln!("failing backup at the cap: {e:?}; unlock: {unlocked:?}");
    ensure(
        plan.summary()
            .iter()
            .any(|l| l.contains(&last) && l.contains("unprotected just before")),
        "the dry run makes room by unprotecting the last update's backup",
    )?;
    ensure(
        matches!(&e, Some(UpdateError::Undone { undo, .. })
            if undo.iter().any(|u| u.contains(&last) && u.contains("protected again"))),
        "the failed backup is undone and the last update's backup protected again",
    )?;
    ensure(
        protected(h, node, st).await? == [users.clone(), last.clone()],
        "the user's and the last update's backups are protected, as before the run",
    )?;
    ensure(
        new_since(h, node, st, &older).await? == ours,
        "the failed run left no backup",
    )?;
    ensure(
        inside(&["md5sum", "/usr/sbin/nginx"])? == sum_new,
        "the guest still runs the new image",
    )?;
    // Back on the list: the next update unprotects it again.
    o.reference = Some(OLD.parse().map_err(|_| "ref")?);
    let out = update::run(h, reg, &o).await.map_err(|e| e.to_string())?;
    eprintln!("update at the cap: {out:?}");
    let Outcome::Verified {
        backup: Some(b), ..
    } = &out
    else {
        return Err("FAILED: update at the cap verified".into());
    };
    ensure(
        protected(h, node, st).await? == [users.clone(), b.clone()],
        "the next update at the cap unprotected the last one and protected its own",
    )?;
    let out = update::rollback(h, reg, &o)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("rollback: {out:?}");
    Ok(())
}

/// The guest's protected backups on `st`, oldest first.
async fn protected(h: &dyn PveApi, node: &str, st: &str) -> Result<Vec<String>, String> {
    let list = send(
        h,
        node,
        Method::Get,
        &["storage", st, "content"],
        &[("content", "backup".into()), ("vmid", T.to_string())],
    )
    .await?;
    let mut v: Vec<(u64, String)> = list
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["protected"].as_u64() == Some(1))
        .filter_map(|e| Some((e["ctime"].as_u64()?, e["volid"].as_str()?.to_string())))
        .collect();
    v.sort();
    Ok(v.into_iter().map(|(_, v)| v).collect())
}

/// The guest's backups on `st`, oldest first.
async fn backups(h: &dyn PveApi, node: &str, st: &str) -> Result<Vec<String>, String> {
    let list = send(
        h,
        node,
        Method::Get,
        &["storage", st, "content"],
        &[("content", "backup".into()), ("vmid", T.to_string())],
    )
    .await?;
    let mut v: Vec<(u64, String)> = list
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| Some((e["ctime"].as_u64()?, e["volid"].as_str()?.to_string())))
        .collect();
    v.sort();
    Ok(v.into_iter().map(|(_, v)| v).collect())
}

async fn new_since(
    h: &dyn PveApi,
    node: &str,
    st: &str,
    older: &[String],
) -> Result<Vec<String>, String> {
    Ok(backups(h, node, st)
        .await?
        .into_iter()
        .filter(|v| !older.contains(v))
        .collect())
}

/// The older backups and every backup the updates took are all still there.
async fn keeps(
    h: &dyn PveApi,
    node: &str,
    st: &str,
    older: &[String],
    ours: &[String],
    want: usize,
) -> Result<(), String> {
    let now = backups(h, node, st).await?;
    eprintln!("backups now: {now:?}");
    ensure(
        older.iter().chain(ours).all(|v| now.contains(v)) && ours.len() == want,
        &format!("the older backups and the {want} taken by updates are kept"),
    )
}

async fn cleanup(h: &dyn PveApi, cfg: &HarnessConfig, template: &str) {
    let node = cfg.endpoint.as_str();
    let st = cfg.storages[0].as_str();
    let v = T.to_string();
    // Backups first: the token's VM.Backup on the guest comes from the pool,
    // which the guest leaves when it is deleted.
    let list = send(h, node, Method::Get, &["storage", st, "content"], &[])
        .await
        .unwrap_or_default();
    for e in list.as_array().into_iter().flatten() {
        let volid = e["volid"].as_str().unwrap_or_default();
        let ours = volid.contains(&format!("vzdump-lxc-{T}-"))
            || volid == template
            || volid.contains(&format!("vztmpl/{}nginx", cfg.name_prefix));
        if ours {
            if e["protected"].as_u64() == Some(1) {
                let r = send(
                    h,
                    node,
                    Method::Put,
                    &["storage", st, "content", volid],
                    &[("protected", "0".into())],
                )
                .await;
                eprintln!("cleanup: unprotect {volid}: {r:?}");
            }
            let r = send(
                h,
                node,
                Method::Delete,
                &["storage", st, "content", volid],
                &[],
            )
            .await;
            eprintln!("cleanup: {volid}: {r:?}");
        }
    }
    if let Some(r) = root(&["pct", "unlock", &v]) {
        eprintln!("cleanup: unlock {T}: {r:?}");
    }
    let _ = send(h, node, Method::Post, &["lxc", &v, "status", "stop"], &[]).await;
    let r = send(
        h,
        node,
        Method::Delete,
        &["lxc", &v],
        &[
            ("purge", "1".into()),
            ("destroy-unreferenced-disks", "1".into()),
        ],
    )
    .await;
    eprintln!("cleanup: delete {T}: {r:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn oci_update_on_a_nested_node() {
    let Some(cfg) = gate() else { return };
    let h = connect(&cfg).await.unwrap_or_else(|e| panic!("{e}"));
    let reg = RegistryClient::new(Box::new(ReqwestFetch::new().unwrap()));
    let old: ImageRef = OLD.parse().unwrap();
    let name = format!("{}nginx-old-{}", cfg.name_prefix, now());
    let pulled = pull_template_named(
        &h,
        &reg,
        &cfg.endpoint,
        &cfg.storages[0],
        &old,
        &name,
        PullOptions::default(),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    let r = flow(&h, &cfg, &reg, &pulled.volid).await;
    cleanup(&h, &cfg, &pulled.volid).await;
    r.unwrap();
}
