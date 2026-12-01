use std::collections::BTreeSet;

use concord_core::GuestKind;
use concord_inventory::{filter_config, Guest};
use concord_placement::{Occupancy, Rule};
use concord_pve::PveApi;
use serde_json::{Map, Value};

use crate::checks::{self, Need, StateReads};
use crate::gather::{self, Endpoint, GuestState, Read};
use crate::placement::{self, PlacementInput};
use crate::route;
use crate::storage;
use crate::types::{Check, GuestRef, Mode, Plan, Report};
use crate::volumes::{self, Layout};

/// Everything one preflight is asked about.
pub struct Request<'a> {
    pub source: &'a Endpoint,
    pub target: &'a Endpoint,
    /// The guest as the inventory last saw it, on the source.
    pub guest: &'a Guest,
    /// The operator's own placement rules for the guest.
    pub user_rules: &'a [Rule],
    /// Where the members of the guest's anti-affinity groups run.
    pub occupancy: &'a Occupancy,
    /// Why the target is flagged unreliable, when it is (no such flag exists
    /// yet; the server passes `None`).
    pub target_flag: Option<&'a str>,
}

/// Runs every check. Only reads; never fails as a whole: what could not be
/// read is a failed check.
pub async fn preflight(r: &Request<'_>) -> Report {
    let g = r.guest;
    let kind = g.kind;
    let vmid = g.vmid;
    let (from, to) = (r.source, r.target);
    let mut checks: Vec<Check> = Vec::new();
    let mut plan = Plan::default();
    let guest_ref = GuestRef {
        host: from.host.clone(),
        vmid,
        kind,
    };
    let done = |checks: Vec<Check>, plan: Plan| Report {
        guest: guest_ref.clone(),
        target: to.host.clone(),
        ok: checks::overall(&checks),
        checks,
        plan,
    };

    if from.host == to.host {
        checks.push(
            Check::fail("target", "the target is the host the guest is already on")
                .with_fix("choose another host"),
        );
        return done(checks, plan);
    }

    // Pins first: it may read the config again, and the rest uses that read.
    let pins = placement::check(
        from,
        &to.host,
        &PlacementInput {
            guest: g,
            user_rules: r.user_rules,
            occupancy: r.occupancy,
        },
    )
    .await;

    // The config the plan is built from: the freshest there is.
    let cfg: Read<Map<String, Value>> = match pins.fresh {
        Some(f) => Ok(f.config),
        None => match gather::raw_config(from.api.as_ref(), &from.node, kind, vmid).await {
            Ok(raw) => Ok(filter_config(raw).0),
            Err(e) => g.config.clone().ok_or(e),
        },
    };
    let (cfg, config_failed) = match cfg {
        Ok(c) => (c, None),
        Err(e) => (Map::new(), Some(e)),
    };
    if let Some(e) = &config_failed {
        checks.push(
            Check::fail(
                "config",
                format!("the guest's config could not be read, so its volumes and networks are unknown: {e}"),
            )
            .with_fix("give the inventory token VM.Audit on the guest, or the migration token on the source"),
        );
    }
    let layout = volumes::layout(kind, &cfg);

    // Reads.
    let storages: Vec<String> = layout
        .volumes
        .iter()
        .map(|v| v.storage.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let (src, tgt, state, snaps, free, contents, machines) = tokio::join!(
        gather::side(from),
        gather::side(to),
        gather::guest_state(from.api.as_ref(), &from.node, kind, vmid),
        gather::snapshots(from.api.as_ref(), &from.node, kind, vmid),
        gather::vmid_free(to.api.as_ref(), vmid),
        gather::contents(from.api.as_ref(), &from.node, &storages, vmid),
        async {
            if kind == GuestKind::Qemu {
                gather::machines(to.api.as_ref(), &to.node).await
            } else {
                Ok(Vec::new())
            }
        },
    );

    // State.
    checks.extend(checks::state(&StateReads {
        src_state: &state,
        config_lock: cfg.get("lock").and_then(Value::as_str),
        inventory_ha: g.ha,
        replicated: g.replicated,
        snapshots: &snaps,
        vmid_free: &free,
        vmid,
        target_flag: r.target_flag,
    }));
    if let Err(e) = &state {
        checks.push(Check::fail(
            "status",
            format!("the guest's status could not be read: {e}"),
        ));
    }
    checks.push(pins.check);
    checks.push(checks::versions(&src.node, &tgt.node));

    // Hardware and versions.
    let mut offline: Vec<String> = Vec::new();
    let cpu = checks::cpu(kind, &cfg, &src, &tgt);
    offline.extend(cpu.offline);
    checks.push(cpu.check);
    let running = state.as_ref().is_ok_and(|s| s.running);
    if kind == GuestKind::Qemu {
        let st = state.as_ref().ok();
        let q = checks::qemu(
            &cfg,
            running,
            st.and_then(|s| s.running_machine.as_deref()),
            st.and_then(|s| s.running_qemu.as_deref()),
            &machines,
        );
        offline.extend(q.offline);
        checks.push(q.check);
    }
    let maxmem = state
        .as_ref()
        .ok()
        .and_then(|s| s.maxmem)
        .or_else(|| memory_from_config(&cfg));
    checks.push(checks::memory(maxmem, running, &tgt.node, &tgt.host_report));

    // Volumes, storages, binds, networks.
    for f in &layout.refused {
        checks.push(
            Check::fail(
                format!("volume:{}", f.key),
                format!("{}: {}", f.key, f.reason),
            )
            .with_fix(f.fix.clone()),
        );
    }
    let st = storage::plan(kind, &layout, &src.storages, &tgt.storages, &contents);
    checks.extend(st.checks);
    plan.volumes = st.volumes;
    plan.storage_param = storage_param(&st.pairs);
    plan.storage_map = st.pairs;
    binds(&layout, vmid, to, &mut checks).await;
    let br = checks::bridges(&layout.nics, &src, &tgt, src.firewall, tgt.firewall);
    checks.extend(br.checks);
    plan.bridge_param = bridge_param(&br.pairs);
    plan.bridge_map = br.pairs;
    let (addr_check, addr) = route::address(&src, &tgt, to);
    checks.push(addr_check);
    plan.address = addr;

    // Privileges.
    privileges(r, &layout, &plan, &mut checks).await;

    // Mode.
    let (mode, why, check) = mode(kind, &state, &offline);
    plan.mode = mode;
    plan.mode_reason = why;
    checks.push(check);

    done(checks, plan)
}

fn memory_from_config(cfg: &Map<String, Value>) -> Option<u64> {
    let m = cfg.get("memory")?;
    let mib = match m {
        Value::Number(n) => n.as_u64()?,
        Value::String(s) => s.parse().ok()?,
        _ => return None,
    };
    mib.checked_mul(1 << 20)
}

fn storage_param(pairs: &[crate::types::StoragePair]) -> Option<String> {
    if pairs.is_empty() || pairs.iter().any(|p| p.target.is_none()) {
        return None;
    }
    Some(
        pairs
            .iter()
            .filter_map(|p| p.target.as_ref().map(|t| format!("{}:{t}", p.source)))
            .collect::<Vec<_>>()
            .join(","),
    )
}

fn bridge_param(pairs: &[crate::types::BridgePair]) -> Option<String> {
    if pairs.is_empty() || pairs.iter().any(|p| p.target.is_none()) {
        return None;
    }
    Some(
        pairs
            .iter()
            .filter_map(|p| p.target.as_ref().map(|t| format!("{}:{t}", p.source)))
            .collect::<Vec<_>>()
            .join(","),
    )
}

fn mode(
    kind: GuestKind,
    state: &Read<GuestState>,
    offline: &[String],
) -> (Option<Mode>, String, Check) {
    let Ok(s) = state else {
        return (
            None,
            "the guest's status could not be read".into(),
            Check::fail("mode", "no mode can be chosen without the guest's status"),
        );
    };
    let (m, why) = match (kind, s.running) {
        (GuestKind::Lxc, true) => (
            Mode::Restart,
            "PVE has no live migration for containers: the container is stopped, moved and started again".to_string(),
        ),
        (GuestKind::Qemu, true) if offline.is_empty() => {
            (Mode::Online, "the VM is running and moves live".to_string())
        }
        (GuestKind::Qemu, true) => (
            Mode::Offline,
            format!(
                "the VM is running but cannot move live ({}); it must be shut down first",
                offline.join("; ")
            ),
        ),
        (_, false) => (Mode::Offline, "the guest is stopped".to_string()),
    };
    let check = if m == Mode::Offline && s.running {
        Check::warn("mode", why.clone())
    } else {
        Check::pass("mode", why.clone())
    };
    (Some(m), why, check)
}

/// Bind mounts: PVE refuses a local one unless it says `shared=1`, and then
/// takes the operator's word that the path is on the target too.
async fn binds(layout: &Layout, vmid: u32, to: &Endpoint, checks: &mut Vec<Check>) {
    for b in &layout.binds {
        let name = format!("bind:{}", b.key);
        if !b.shared {
            checks.push(
                Check::fail(
                    name,
                    format!("{} mounts the host path {} and PVE refuses to move a container with a local bind mount", b.key, b.source),
                )
                .with_fix(format!(
                    "set shared=1 on {} only if the same path exists on the target, or remove the mount",
                    b.key
                )),
            );
            continue;
        }
        let Some(agent) = &to.agent else {
            checks.push(
                Check::fail(
                    name,
                    format!("{} is marked shared=1, so PVE will not copy {}; the target has no host agent to confirm the path is there", b.key, b.source),
                )
                .with_fix("configure the host agent for the target so the path can be checked"),
            );
            continue;
        };
        checks.push(match agent.path_check(vmid, b.index).await {
            Ok(p) if p.exists => Check::pass(name, format!("{} exists on the target", b.source)),
            Ok(_) => Check::fail(name, format!("{} does not exist on the target", b.source))
                .with_fix("create the path on the target before moving"),
            Err(gather::AgentFault::NotUsable(why)) => Check::fail(
                name,
                format!("the target's agent will not use {}: {why}", b.source),
            )
            .with_fix("use a plain directory on the target, not one reached through a symlink"),
            // The agent reads the guest's config on its own host, and this
            // guest is not on the target yet: it can only say it does not know it.
            Err(gather::AgentFault::Unknown(_)) => Check::warn(
                name,
                format!("{} is marked shared=1 but could not be confirmed on the target: the agent looks a guest's mounts up in its own host's config, and the guest is not there yet", b.source),
            )
            .with_fix(format!("check by hand that {} exists on the target", b.source)),
            Err(gather::AgentFault::Failed(why)) => Check::fail(
                name,
                format!("the target's agent could not check {}: {why}", b.source),
            ),
        });
    }
}

async fn held(api: &dyn PveApi, path: &str, privs: &[&'static str]) -> Vec<Read<bool>> {
    match gather::permissions(api, path).await {
        Ok(p) => privs.iter().map(|x| Ok(p.has(path, x))).collect(),
        Err(e) => privs.iter().map(|_| Err(e.clone())).collect(),
    }
}

/// The token privileges PVE's remote migration checks, each at the ACL path
/// the code checks it on (`PVE::API2::Qemu`/`LXC` `remote_migrate_vm`:
/// `VM.Migrate` on `/vms/{vmid}`; their `mtunnel`: `VM.Allocate` on
/// `/vms/{vmid}` and `Sys.Incoming` on `/`, then `Datastore.AllocateSpace`
/// on `/storage/{id}` for each storage).
async fn privileges(r: &Request<'_>, layout: &Layout, plan: &Plan, checks: &mut Vec<Check>) {
    let vmid = r.guest.vmid;
    let vm_path = format!("/vms/{vmid}");
    // Source.
    match &r.source.migrate {
        Ok(api) => {
            let h = held(api.as_ref(), &vm_path, &["VM.Migrate"]).await;
            let needs = vec![Need {
                path: vm_path.clone(),
                privilege: "VM.Migrate",
                what: "start the move",
                held: h.into_iter().next().unwrap_or(Err("no answer".into())),
            }];
            checks.push(checks::privileges(
                "token:source",
                "source",
                &needs,
                &Ok(()),
            ));
        }
        Err(why) => checks.push(checks::privileges(
            "token:source",
            "source",
            &[],
            &Err(why.clone()),
        )),
    }
    // Target.
    let Ok(api) = &r.target.migrate else {
        let why = r.target.migrate.as_ref().err().cloned().unwrap_or_default();
        checks.push(checks::privileges("token:target", "target", &[], &Err(why)));
        return;
    };
    let api = api.as_ref();
    let (root, vm) = (
        held(api, "/", &["Sys.Incoming"]).await,
        held(api, &vm_path, &["VM.Allocate"]).await,
    );
    let mut needs = vec![
        Need {
            path: "/".into(),
            privilege: "Sys.Incoming",
            what: "accept an incoming migration",
            held: root.into_iter().next().unwrap_or(Err("no answer".into())),
        },
        Need {
            path: vm_path.clone(),
            privilege: "VM.Allocate",
            what: "create the guest",
            held: vm.into_iter().next().unwrap_or(Err("no answer".into())),
        },
    ];
    let targets: BTreeSet<&str> = plan
        .storage_map
        .iter()
        .filter_map(|p| p.target.as_deref())
        .collect();
    for t in targets {
        let path = format!("/storage/{t}");
        let h = held(api, &path, &["Datastore.AllocateSpace"]).await;
        needs.push(Need {
            path,
            privilege: "Datastore.AllocateSpace",
            what: "allocate its disks",
            held: h.into_iter().next().unwrap_or(Err("no answer".into())),
        });
    }
    checks.push(checks::privileges(
        "token:target",
        "target",
        &needs,
        &Ok(()),
    ));

    // SDN.Use: PVE's own migration code does not test it on the target, so
    // this is advisory. It is asked only for SDN vnets, whose zone PVE
    // reports; the built-in zone of plain bridges is not looked at here.
    let mut sdn = Vec::new();
    for n in &layout.nics {
        let Some(pair) = plan
            .bridge_map
            .iter()
            .find(|p| p.source == n.bridge && p.target.is_some())
        else {
            continue;
        };
        let Some(bridge) = &pair.target else { continue };
        let is_vnet = r
            .target
            .api
            .node_bridges(&r.target.node)
            .await
            .ok()
            .and_then(|l| l.into_iter().find(|i| &i.iface == bridge))
            .is_some_and(|i| i.kind == "vnet");
        if !is_vnet {
            continue;
        }
        let Some(zone) = gather::vnet_zone(api, bridge).await else {
            continue;
        };
        let path = match n.tag {
            Some(t) => format!("/sdn/zones/{zone}/{bridge}/{t}"),
            None => format!("/sdn/zones/{zone}/{bridge}"),
        };
        if sdn.iter().any(|x: &Need| x.path == path) {
            continue;
        }
        let h = held(api, &path, &["SDN.Use"]).await;
        sdn.push(Need {
            path,
            privilege: "SDN.Use",
            what: "attach a NIC to the bridge",
            held: h.into_iter().next().unwrap_or(Err("no answer".into())),
        });
    }
    if !sdn.is_empty() {
        checks.push(checks::advisory("token:target-network", "target", &sdn));
    }
}
