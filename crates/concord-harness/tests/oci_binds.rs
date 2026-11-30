//! The OCI update of a guest with a configuration bind mount, with the host
//! agent copying it (CON-44). Gated like `oci_update.rs`, and it also needs:
//!
//! - `CONCORD_IT_AGENT_URL`, `CONCORD_IT_AGENT_FP`, `CONCORD_IT_AGENT_TOKEN`
//!   (a token file): the agent installed on the node.
//! - `CONCORD_IT_ROOT`: a command that runs its arguments as root on the node
//!   (an ssh with sudo). The harness token cannot add a bind mount (PVE
//!   allows that to root@pam only), so the test uses it to make the bind
//!   directory, attach it, and read it from the host side.
//! - `CONCORD_IT_EXEC`: as in `oci_update.rs`, runs a command in the guest.
//!
//! Both commands are taken to go through ssh: arguments are quoted for the
//! remote shell.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use concord_harness::{connect, HarnessConfig};
use concord_oci::update::{self, BindAgent, BindClass, HttpAgent, Outcome, UpdateOptions};
use concord_oci::{
    pull_template_named, DeployedImage, ImageRef, ImageResolver, Platform, PullOptions,
    RecordStore, RegistryClient, ReqwestFetch,
};
use concord_pve::{api_path, wait_for_task, Fingerprint, Method, PveApi};
use serde_json::Value;

const T: u32 = 9182;
const OLD: &str = "docker.io/library/nginx:1.27-alpine";
const NEW: &str = "docker.io/library/nginx:1.28-alpine";
const DIR: &str = "/var/tmp/concord-it";
const BIND: &str = "/var/tmp/concord-it/app";
/// How the bind is typed into the guest's config: PVE keeps a trailing slash,
/// and the operator names the bind without it (and once with it).
const BIND_TYPED: &str = "/var/tmp/concord-it/app/";

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"))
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

/// Both commands reach the node through ssh, whose remote shell splits the
/// words again, so each argument goes quoted for it.
fn quote(a: &str) -> String {
    format!("'{}'", a.replace('\'', "'\\''"))
}

fn sh(var: &str, pre: &[String], cmd: &[&str]) -> Result<String, String> {
    let exec = env(var);
    let mut parts = exec.split_whitespace();
    let out = std::process::Command::new(parts.next().ok_or("empty command")?)
        .args(parts)
        .args(pre.iter().map(|a| quote(a)))
        .args(cmd.iter().map(|a| quote(a)))
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "{cmd:?}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn inside(cmd: &[&str]) -> Result<String, String> {
    sh("CONCORD_IT_EXEC", &[T.to_string(), "--".into()], cmd)
}

fn root(cmd: &[&str]) -> Result<String, String> {
    sh("CONCORD_IT_ROOT", &[], cmd)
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
    agent: Arc<HttpAgent>,
    template: &str,
) -> Result<(), String> {
    let node = cfg.endpoint.as_str();
    let st = cfg.storages[0].as_str();
    let v = T.to_string();
    send(
        h,
        node,
        Method::Post,
        &["lxc"],
        &[
            ("vmid", v.clone()),
            ("ostemplate", template.into()),
            ("rootfs", format!("{st}:2")),
            ("unprivileged", "1".into()),
            ("hostname", "it-binds".into()),
            ("pool", cfg.pool.clone()),
        ],
    )
    .await?;
    // Test setup as root: the bind, owned by the guest's mapped root so the
    // container can write it, with a hardlink and a mode to keep.
    root(&[
        "sh",
        "-c",
        &format!(
            "set -e; mkdir -p {BIND}; echo v1 >{BIND}/app.conf; ln -f {BIND}/app.conf {BIND}/app.link; \
             chmod 0640 {BIND}/app.conf; chown -R 100000:100000 {DIR}; pct set {T} --mp0 {BIND_TYPED},mp=/etc/app"
        ),
    ])?;
    eprintln!("ok: bind {BIND_TYPED} attached as mp0 (as root)");
    let conf = send(h, node, Method::Get, &["lxc", &v, "config"], &[]).await?;
    let mp0 = conf["mp0"].as_str().unwrap_or_default().to_string();
    ensure(
        mp0.starts_with(&format!("{BIND_TYPED},")),
        &format!("PVE keeps the trailing slash ({mp0})"),
    )?;
    send(h, node, Method::Post, &["lxc", &v, "status", "start"], &[]).await?;
    tokio::time::sleep(Duration::from_secs(5)).await;
    ensure(
        inside(&["cat", "/etc/app/app.conf"])? == "v1",
        "the guest sees the bind",
    )?;
    send(
        h,
        node,
        Method::Post,
        &["vzdump"],
        &[
            ("vmid", v.clone()),
            ("storage", st.into()),
            ("mode", "stop".into()),
            ("compress", "zstd".into()),
            ("remove", "0".into()),
        ],
    )
    .await?;
    let host_sum = || {
        root(&[
            "sh",
            "-c",
            &format!("cd {BIND} && find . -printf '%p %m %U %G %n\\n' | sort && cat app.conf"),
        ])
    };
    let before = host_sum()?;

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
    o.reference = Some(NEW.parse().map_err(|_| "ref")?);
    o.template_storage = st.into();
    o.template_prefix = cfg.name_prefix.clone();
    o.scratch_vmids = cfg.vmid_first..=cfg.vmid_last;
    o.scratch_pool = Some(cfg.pool.clone());
    o.backup_storage = Some(st.into());
    o.poll_interval = Duration::from_millis(500);
    o.binds = vec![(BIND.into(), BindClass::Configuration)];

    let e = update::preflight(h, reg, &o)
        .await
        .err()
        .map(|e| e.to_string());
    ensure(
        e.as_deref()
            .is_some_and(|e| e.contains("none is configured")),
        "without an agent the update is refused",
    )?;
    o.agent = Some(agent.clone() as Arc<dyn BindAgent>);
    let mut typed = o.clone();
    typed.binds = vec![(BIND_TYPED.into(), BindClass::Configuration)];
    update::preflight(h, reg, &typed)
        .await
        .map_err(|e| format!("named as typed: {e}"))?;
    eprintln!("ok: the bind named as typed, {BIND_TYPED}, passes the preflight");
    let plan = update::preflight(h, reg, &o)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("dry run:\n  {}", plan.summary().join("\n  "));

    let out = update::run(h, reg, &o).await.map_err(|e| e.to_string())?;
    eprintln!("update: {out:?}");
    ensure(matches!(out, Outcome::Verified { .. }), "update verified")?;
    let snaps = agent.binds(T, &[]).await.map_err(|e| e.to_string())?;
    ensure(
        snaps.snapshots.len() == 1,
        "the agent holds one bind snapshot",
    )?;
    // The new version migrates its configuration.
    inside(&[
        "sh",
        "-c",
        "echo v2-migrated >/etc/app/app.conf; echo x >/etc/app/new-file",
    ])?;
    ensure(
        inside(&["cat", "/etc/app/app.conf"])? == "v2-migrated",
        "the new image changed the bind",
    )?;

    let out = update::rollback(h, reg, &o)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("rollback: {out:?}");
    ensure(
        inside(&["cat", "/etc/app/app.conf"])? == "v1",
        "rollback restored the bind content",
    )?;
    ensure(
        inside(&["sh", "-c", "test ! -e /etc/app/new-file && echo gone"])? == "gone",
        "the new image's file is gone from the bind",
    )?;
    ensure(
        host_sum()? == before,
        "names, modes, owners and hardlinks as before",
    )?;
    let kept = root(&[
        "sh",
        "-c",
        &format!("cat {DIR}/.app.concord-replaced-*/app.conf"),
    ])?;
    ensure(
        kept == "v2-migrated",
        "what the new image wrote is kept beside the bind",
    )?;

    let out = update::run(h, reg, &o).await.map_err(|e| e.to_string())?;
    ensure(
        matches!(out, Outcome::Verified { .. }),
        "update again verified",
    )?;
    let out = update::commit(h, reg, &o)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("commit: {out:?}");
    let snaps = agent.binds(T, &[]).await.map_err(|e| e.to_string())?;
    ensure(
        snaps.snapshots.len() == 1,
        "commit deleted its snapshot; the rollback's is kept",
    )?;
    for s in &snaps.snapshots {
        agent.delete(T, &s.id).await.map_err(|e| e.to_string())?;
    }
    let left = root(&["sh", "-c", &format!("ls -A {DIR}")])?;
    ensure(
        left == "app",
        "deleting the kept snapshot removed its replaced copy",
    )?;
    ensure(
        inside(&["cat", "/etc/app/app.conf"])? == "v1",
        "the bind is intact after commit",
    )?;
    update::discard_parked(h, &o, true)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn cleanup(h: &dyn PveApi, cfg: &HarnessConfig, template: &str) {
    let node = cfg.endpoint.as_str();
    let st = cfg.storages[0].as_str();
    let v = T.to_string();
    let list = send(h, node, Method::Get, &["storage", st, "content"], &[])
        .await
        .unwrap_or_default();
    for e in list.as_array().into_iter().flatten() {
        let volid = e["volid"].as_str().unwrap_or_default();
        if volid.contains(&format!("vzdump-lxc-{T}-"))
            || volid == template
            || volid.contains(&format!("vztmpl/{}nginx", cfg.name_prefix))
        {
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
    eprintln!("cleanup: {:?}", root(&["rm", "-rf", "--", DIR]));
}

#[tokio::test(flavor = "current_thread")]
async fn oci_update_with_a_configuration_bind() {
    if std::env::var("CONCORD_IT").as_deref() != Ok("1")
        || std::env::var_os("CONCORD_IT_AGENT_URL").is_none()
    {
        eprintln!("skipped: set CONCORD_IT=1, CONCORD_IT_CONFIG, CONCORD_IT_EXEC, CONCORD_IT_ROOT and CONCORD_IT_AGENT_*");
        return;
    }
    let cfg =
        HarnessConfig::load(env("CONCORD_IT_CONFIG").as_ref()).unwrap_or_else(|e| panic!("{e}"));
    let fp: Fingerprint = env("CONCORD_IT_AGENT_FP").parse().unwrap();
    let token = std::fs::read_to_string(env("CONCORD_IT_AGENT_TOKEN")).unwrap();
    let agent = Arc::new(
        HttpAgent::new(
            &env("CONCORD_IT_AGENT_URL"),
            fp,
            token,
            Duration::from_secs(600),
        )
        .unwrap(),
    );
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
    let r = flow(&h, &cfg, &reg, agent, &pulled.volid).await;
    cleanup(&h, &cfg, &pulled.volid).await;
    r.unwrap();
}
