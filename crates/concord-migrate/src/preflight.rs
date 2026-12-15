use std::collections::{BTreeMap, BTreeSet};

use concord_core::agent::{MountLine, MountVerdict};
use concord_core::GuestKind;
use concord_inventory::{filter_config, Guest};
use concord_placement::{arch_refusal, ArchFit, Occupancy, Rule};
use concord_pve::{Permissions, PveApi};
use serde_json::{Map, Value};

use crate::checks::{self, Need, StateReads};
use crate::gather::{self, AgentFault, Endpoint, GuestState, Read};
use crate::perms;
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
    /// The guest's and the target's architecture, as the inventory holds them. A target the
    /// guest cannot run on is refused here whatever the node status says, and an appliance is
    /// only offered a guest known to match.
    pub arch: ArchFit<'a>,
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

    // The architecture is a fact, not a rule: no pin makes a guest run on another one.
    if let Some(why) = arch_refusal(&to.host, r.arch) {
        checks.push(
            Check::fail("architecture", why).with_fix("choose a target with the same architecture"),
        );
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

    // The config the plan is built from: the freshest there is, with the names
    // of the keys the inventory's filter leaves out (they cost privileges too).
    let (cfg, omitted): (Read<Map<String, Value>>, Vec<String>) = match pins.fresh {
        Some(f) => (Ok(f.config), f.omitted),
        None => match gather::raw_config(from.api.as_ref(), &from.node, kind, vmid).await {
            Ok(raw) => {
                let (c, o) = filter_config(raw);
                (Ok(c), o)
            }
            Err(e) => (g.config.clone().ok_or(e), g.config_omitted.clone()),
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
    let mut layout = volumes::layout(kind, &cfg);
    volumes::refuse_foreign(&mut layout, vmid);

    // Reads.
    let storages: Vec<String> = layout
        .volumes
        .iter()
        .map(|v| v.storage.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let (src, tgt, state, snaps, free, contents, machines, ha) = tokio::join!(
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
        gather::ha_configured(from.api.as_ref(), kind, vmid),
    );

    // State.
    checks.extend(checks::state(&StateReads {
        src_state: &state,
        config_lock: cfg.get("lock").and_then(Value::as_str),
        inventory_ha: g.ha,
        ha_configured: &ha,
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
    checks.extend(base_volumes(from, &layout).await);
    let st = storage::plan(
        kind,
        &layout,
        &src.storages,
        &tgt.storages,
        &tgt.storage_conf,
        &contents,
    );
    checks.extend(st.checks);
    plan.volumes = st.volumes;
    plan.storage_param = storage_param(&st.pairs);
    plan.storage_map = st.pairs;
    plan.shared_mounts = binds(r, &cfg, &layout, &mut checks).await;
    let br = checks::bridges(&layout.nics, &src, &tgt, src.firewall, tgt.firewall);
    checks.extend(br.checks);
    plan.bridge_param = bridge_param(&br.pairs);
    plan.bridge_map = br.pairs;
    let (addr_check, addr) = route::address(&src, &tgt, to);
    checks.push(addr_check);
    plan.address = addr;

    // What no token can set, then the privileges.
    let mut required = perms::required(kind, vmid, &cfg, &omitted);
    if kind == GuestKind::Qemu && omitted.iter().any(|k| k == "cicustom") {
        checks.push(cicustom(from, to, vmid, &tgt, &mut required).await);
    }
    for ro in &required.root_only {
        // A bind or device mount point already has its own check.
        if layout.binds.iter().any(|b| b.key == ro.key) {
            continue;
        }
        let fix = if ro.key == "(unrecognised)" {
            "update Concord so its config allowlist knows the key, or compare the guest's config (`qm config` / `pct config`) with the PVE 9.2 schema for a key that is not in it".to_string()
        } else {
            format!(
                "remove or replace {} on the guest before the move; no API token can move a guest that has it",
                ro.key
            )
        };
        checks.push(
            Check::fail(
                format!("config:{}", ro.key),
                format!("{}: {}", ro.key, ro.reason),
            )
            .with_fix(fix),
        );
    }
    // A running container with shared mounts is stopped and started by
    // Concord itself, with the migration tokens.
    let power = running && !plan.shared_mounts.is_empty();
    privileges(r, &layout, &plan, &tgt, &required, power, &mut checks).await;
    checks.extend(tags(r, &cfg).await);

    // Mode.
    let (mode, mut why, check) = mode(kind, &state, &offline);
    if power {
        why.push_str(". Its shared bind mounts cannot travel with it, so Concord shuts it down itself, moves it stopped, and starts it on the target once the mounts are back");
    }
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

/// Bind and device mount points. PVE's target applies the incoming config as
/// the migration token, which may not set a bind or device mount point
/// (`check_ct_modify_config_perm` raises "mount point type ... is only allowed
/// for root@pam"), and `shared=1` only makes the source side skip the mount
/// point. So a bind never travels with the config: a `shared=1` one is taken
/// off by the source's agent before the move and added by the target's agent
/// before the container starts, when the target's agent finds the same path
/// there. One that is not shared holds data only this host has, and stays
/// refused. So does any bind of a privileged container: the target's agent
/// hands a host directory only to an unprivileged one, where the container's
/// root is nobody on the host. Returns the mounts the agents will carry,
/// empty unless every bind passed.
async fn binds(
    r: &Request<'_>,
    cfg: &Map<String, Value>,
    layout: &Layout,
    checks: &mut Vec<Check>,
) -> Vec<MountLine> {
    if layout.binds.is_empty() {
        return Vec::new();
    }
    let mut ok = true;
    let mut lines = Vec::new();
    for b in &layout.binds {
        let name = format!("bind:{}", b.key);
        if b.source.starts_with("/dev/") || b.source == "/dev" {
            ok = false;
            checks.push(
                Check::fail(
                    name,
                    format!(
                        "{} is a device of the host ({}): PVE lets only root@pam set a device mount point, and a device is not on another host",
                        b.key, b.source
                    ),
                )
                .with_fix(format!("this container is tied to its host by {}", b.key)),
            );
        } else if !b.shared {
            ok = false;
            checks.push(
                Check::fail(
                    name,
                    format!(
                        "{} mounts the host path {}, which is not marked shared=1: its data is on this host only, and Concord does not copy bind data yet",
                        b.key, b.source
                    ),
                )
                .with_fix(format!(
                    "if the same data is at {} on every host (a share mounted on each), mark the mount shared: `pct set {} --{} {},shared=1`; otherwise the container stays on its host until Concord replicates bind data",
                    b.source, r.guest.vmid, b.key, b.value
                )),
            );
        } else {
            lines.push(MountLine {
                key: b.key.clone(),
                value: b.value.clone(),
            });
        }
    }
    if !ok {
        return Vec::new();
    }
    if !crate::perms::unprivileged(cfg) {
        for l in &lines {
            checks.push(
                Check::fail(
                    format!("bind:{}", l.key),
                    format!(
                        "{} is a shared bind mount and the container is privileged: its root is root on the host's files, so the target's host agent does not add a host directory to it",
                        l.key
                    ),
                )
                .with_fix("this container stays on its host; only an unprivileged container moves with its shared mounts"),
            );
        }
        return Vec::new();
    }
    let (Some(src), Some(tgt)) = (&r.source.agent, &r.target.agent) else {
        let which = match (&r.source.agent, &r.target.agent) {
            (None, None) => "neither host has",
            (None, _) => "the source has no",
            _ => "the target has no",
        };
        for l in &lines {
            checks.push(
                Check::fail(
                    format!("bind:{}", l.key),
                    format!(
                        "{} is a shared bind mount, which only root can set: the source's host agent takes it off before the move and the target's adds it before the container starts, and {which} host agent Concord can reach",
                        l.key
                    ),
                )
                .with_fix("enrol both hosts (`deploy.sh --enroll`), which installs the host agent"),
            );
        }
        return Vec::new();
    };
    let verdicts = tgt.mounts_check(&lines).await;
    for (l, b) in lines.iter().zip(&layout.binds) {
        let name = format!("bind:{}", l.key);
        let v = match &verdicts {
            Ok(v) => v.iter().find(|v| v.key == l.key),
            Err(e) => {
                ok = false;
                let why = match e {
                    AgentFault::Unknown(_) => {
                        "the target's host agent is older than this check; upgrade it".to_string()
                    }
                    other => format!("the target's host agent could not be asked ({other})"),
                };
                checks.push(Check::fail(
                    name,
                    format!("{} is a shared bind mount of {}, and whether that path is on the target is not known: {why}", l.key, b.source),
                ));
                continue;
            }
        };
        match v {
            Some(MountVerdict {
                refusal: None,
                fs_type,
                ..
            }) => {
                let there = fs_type.as_deref().unwrap_or("an unnamed filesystem");
                // The same share shows as the same kind of filesystem on both
                // hosts; a different kind suggests a local directory that
                // only has the share's name.
                let here = match src.path_check(r.guest.vmid, b.index).await {
                    Ok(p) => p.fs_type,
                    Err(_) => None,
                };
                let what = format!(
                    "{} is a shared bind mount of {}, which is on the target too ({there}); the host agents take it off before the move and add it on the target before the container starts",
                    l.key, b.source
                );
                match (here, fs_type) {
                    (Some(h), Some(t)) if h != *t => checks.push(Check::warn(
                        name,
                        format!("{what}. The path is on {h} on the source and on {t} on the target: make sure it is the same share on both, not a local directory of the same name"),
                    )),
                    _ => checks.push(Check::pass(name, what)),
                }
            }
            Some(MountVerdict {
                refusal: Some(why), ..
            }) => {
                ok = false;
                checks.push(
                    Check::fail(
                        name,
                        format!("{} is a shared bind mount of {}, and the target's host agent would not add it there: {why}", l.key, b.source),
                    )
                    .with_fix(format!("mount the share at {} on the target as it is on the source", b.source)),
                );
            }
            None => {
                ok = false;
                checks.push(Check::fail(
                    name,
                    format!("the target's host agent did not answer for {}", l.key),
                ));
            }
        }
    }
    if ok {
        lines
    } else {
        Vec::new()
    }
}

/// `cicustom` snippets: the `config` step runs `check_volume_access(..., 'snippets')`
/// on each, which needs the storage to exist on the target (`parse_volname`
/// dies otherwise) and Datastore.AllocateSpace or Datastore.Allocate on it
/// (API2/Qemu.pm:280-287, Storage.pm:619-656). Remote migration does not carry
/// snippets (`foreach_volid` skips `cicustom`), and the guest's next start that
/// is not a migration start reads each file (`read_cloudinit_snippets_file`
/// dies when it is absent), so the files must be on the target too. PVE shows
/// snippets in a listing only to a token with Datastore.Allocate (which the role
/// does not hold), so the files are confirmed when listed and otherwise warned
/// about by name, never failed.
/// The key is outside the inventory's filter, so the raw config is read again,
/// with the inventory token (it holds VM.Audit on `/`, which the config GET
/// needs on the guest, API2/Qemu.pm:1815); the migration token, which the
/// documented role gives no VM.Audit, is only the fallback.
async fn cicustom(
    from: &Endpoint,
    to: &Endpoint,
    vmid: u32,
    tgt: &gather::Side,
    required: &mut perms::Required,
) -> Check {
    let fix = "give the target a storage of the same ID that takes `snippets` content, copy the snippet files to it (same storage, same names), or remove cicustom from the guest";
    let value = match cicustom_value(from.api.as_ref(), &from.node, vmid).await {
        Ok(v) => Ok(v),
        Err(first) => match &from.migrate {
            Ok(api) => cicustom_value(api.as_ref(), &from.node, vmid)
                .await
                .map_err(|second| format!("{first}; with the migration token: {second}")),
            Err(_) => Err(first),
        },
    };
    let volids = match value {
        Ok(Some(v)) => perms::cicustom_volids(&v),
        Ok(None) => return Check::pass("cicustom", "the guest has no cicustom snippets"),
        Err(e) => {
            return Check::fail(
                "cicustom",
                format!("the guest has a cicustom key and its snippet storages could not be read, so the target storages cannot be checked: {e}"),
            )
            .with_fix("give the inventory token VM.Audit on the guest (it holds it on / by default), or the migration token on the source")
        }
    };
    let mut problems = Vec::new();
    let mut unchecked = Vec::new();
    let mut unreadable: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();
    for volid in &volids {
        let Some((sid, _)) = volid
            .split_once(':')
            .filter(|(s, n)| !s.is_empty() && !n.is_empty() && !s.starts_with('/'))
        else {
            problems.push(format!(
                "{volid} is not a storage volume, and only root@pam may pass a file path"
            ));
            continue;
        };
        if !seen.insert(sid.to_string()) {
            continue;
        }
        let mut usable = false;
        match &tgt.storages {
            Ok(list) => match list.iter().find(|s| s.storage == sid) {
                None => problems.push(format!("the target has no storage {sid}")),
                Some(s) if !s.has_content("snippets") => problems.push(format!(
                    "storage {sid} on the target does not take `snippets` content"
                )),
                Some(_) => usable = true,
            },
            Err(e) => problems.push(format!("the target's storages could not be read: {e}")),
        }
        required.want(
            &format!("/storage/{sid}"),
            "Datastore.AllocateSpace|Datastore.Allocate",
            "cicustom",
        );
        if !usable {
            continue;
        }
        // PVE filters snippets out of a content listing for a token without
        // Datastore.Allocate on the storage (Content.pm:170-177 passes no type
        // to check_volume_access, which then dies for snippets, Storage.pm:630,
        // 647-653), and answers 200 all the same: a file that is listed is there,
        // a file that is not listed proves nothing. So the listing can only
        // confirm; whatever it does not show is reported as unchecked.
        // A listing that cannot be read (403, inactive storage, timeout) is not
        // an empty one: it is reported with its error, not with the filtering reason.
        let listed = match gather::snippet_listing(to.api.as_ref(), &to.node, sid).await {
            Ok(l) => l,
            Err(e) => {
                unreadable.push(format!("{sid}: {e}"));
                Vec::new()
            }
        };
        for v in volids
            .iter()
            .filter(|v| v.split_once(':').map(|x| x.0) == Some(sid))
        {
            if !listed.iter().any(|f| &f.volid == v) {
                unchecked.push(v.clone());
            }
        }
    }
    if !problems.is_empty() {
        Check::fail("cicustom", format!("cicustom: {}; the move does not carry snippets, and the target's `config` step refuses a volume it cannot use", problems.join("; "))).with_fix(fix)
    } else if !unchecked.is_empty() {
        let why = if unreadable.is_empty() {
            "Proxmox lists snippets only to a token with Datastore.Allocate, which neither of Concord's documented roles holds".to_string()
        } else {
            format!(
                "the snippet listing could not be read: {}; where it can be read, Proxmox lists snippets only to a token with Datastore.Allocate, which neither of Concord's documented roles holds",
                unreadable.join("; ")
            )
        };
        Check::warn(
            "cicustom",
            format!(
                "the snippet files {} are not carried by the move and could not be checked ({why}): the guest's next start on the target fails if they are missing",
                unchecked.join(", ")
            ),
        )
        .with_fix("make sure these snippet files exist on the target, in the same storage under the same names, before the guest's next start")
    } else {
        Check::pass(
            "cicustom",
            format!("the snippet files {} are on the target", volids.join(", ")),
        )
    }
}

/// The `cicustom` value of the guest's raw config, read with `api`.
async fn cicustom_value(api: &dyn PveApi, node: &str, vmid: u32) -> Read<Option<String>> {
    gather::raw_config(api, node, GuestKind::Qemu, vmid)
        .await
        .map(|c| {
            c.get("cicustom")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
}

/// The allowed-tags rules, for a guest with tags and a target token that lacks
/// Sys.Modify on `/` (`assert_tag_permissions`).
async fn tags(r: &Request<'_>, cfg: &Map<String, Value>) -> Option<Check> {
    let tags: Vec<String> = cfg
        .get("tags")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .split([';', ',', ' '])
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();
    if tags.is_empty() {
        return None;
    }
    // Without a readable token the privilege check already fails.
    let Ok(api) = &r.target.migrate else {
        return None;
    };
    let mut held = Held {
        api: api.as_ref(),
        cache: BTreeMap::new(),
    };
    match held.any("/", "Sys.Modify").await {
        Ok(true) => None,
        Ok(false) => {
            let opts = gather::cluster_options(api.as_ref()).await;
            Some(checks::tags(&tags, &opts))
        }
        Err(e) => Some(Check::warn(
            "tags",
            format!("the guest has tags and whether the target's token may set them could not be read: {e}"),
        )),
    }
}

/// PVE refuses to move a template's base volume while linked clones use it
/// (`PVE::Storage::volume_is_base_and_used`, which reads the storage's volume
/// list; for LVM-thin the clone is not named in the list, and PVE cannot tell
/// either). Read the same list to say so first.
async fn base_volumes(from: &Endpoint, layout: &Layout) -> Vec<Check> {
    let mut out = Vec::new();
    let mut listings: BTreeMap<&str, Read<Vec<gather::Content>>> = BTreeMap::new();
    for v in layout.volumes.iter().filter(|v| volumes::is_base(&v.volid)) {
        if !listings.contains_key(v.storage.as_str()) {
            listings.insert(
                &v.storage,
                gather::storage_listing(from.api.as_ref(), &from.node, &v.storage).await,
            );
        }
        let name = v.volid.split_once(':').map_or("", |(_, n)| n);
        let prefix = format!("{}:{name}/", v.storage);
        out.push(match &listings[v.storage.as_str()] {
            Ok(l) => {
                let clones: Vec<&str> = l
                    .iter()
                    .filter(|c| c.volid.starts_with(&prefix))
                    .map(|c| c.volid.as_str())
                    .collect();
                if clones.is_empty() {
                    continue;
                }
                Check::fail(
                    format!("volume:{}", v.key),
                    format!(
                        "{} is a template's base volume that linked clones still use ({}); PVE refuses to move it",
                        v.volid,
                        clones.join(", ")
                    ),
                )
                .with_fix("make the clones full copies or remove them, then move the template")
            }
            Err(e) => Check::fail(
                format!("volume:{}", v.key),
                format!(
                    "{} is a template's base volume, and whether linked clones use it could not be checked: {e}",
                    v.volid
                ),
            ),
        });
    }
    out
}

/// Reads each ACL path once.
struct Held<'a> {
    api: &'a dyn PveApi,
    cache: BTreeMap<String, Read<Permissions>>,
}

impl Held<'_> {
    /// Whether the token holds any one of `privs` (`|`-separated) at `path`.
    async fn any(&mut self, path: &str, privs: &str) -> Read<bool> {
        if !self.cache.contains_key(path) {
            let r = gather::permissions(self.api, path).await;
            self.cache.insert(path.to_string(), r);
        }
        match &self.cache[path] {
            Ok(p) => Ok(privs.split('|').any(|x| p.has(path, x))),
            Err(e) => Err(e.clone()),
        }
    }
}

/// VLAN ids a `trunks=` value covers (`10;20-30`), as PVE expands it.
fn trunk_tags(t: &str) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for part in t.split(';') {
        let mut it = part.splitn(2, '-');
        let Some(a) = it.next().and_then(|x| x.trim().parse::<u32>().ok()) else {
            continue;
        };
        match it.next().and_then(|x| x.trim().parse::<u32>().ok()) {
            Some(b) if b > a => out.extend(a..=b),
            _ => {
                out.insert(a);
            }
        }
    }
    out
}

/// Past this many VLANs a trunk is not asked about one by one.
const TRUNK_LIMIT: usize = 256;

/// The `SDN.Use` paths `PVE::GuestHelpers::check_vnet_access` checks for one
/// NIC: each VLAN tag, each trunk VLAN, or the bridge when it has neither.
pub(crate) fn sdn_paths(
    zone: &str,
    bridge: &str,
    tag: Option<u32>,
    trunks: Option<&str>,
) -> Result<Vec<String>, String> {
    let base = format!("/sdn/zones/{zone}/{bridge}");
    let mut out = Vec::new();
    let tag = tag.filter(|t| *t != 0);
    if let Some(t) = tag {
        out.push(format!("{base}/{t}"));
    }
    if let Some(tr) = trunks {
        let tags = trunk_tags(tr);
        if tags.len() > TRUNK_LIMIT {
            return Err(format!(
                "trunks={tr} covers {} VLANs; PVE checks each one and Concord asks about at most {TRUNK_LIMIT}",
                tags.len()
            ));
        }
        out.extend(tags.into_iter().map(|t| format!("{base}/{t}")));
    }
    if tag.is_none() && trunks.is_none() {
        out.push(base);
    }
    Ok(out)
}

/// The token privileges PVE's remote migration checks, each at the ACL path
/// the code checks it on.
///
/// Source: `VM.Migrate` on `/vms/{vmid}` (`remote_migrate_vm`). Target:
/// `Sys.Audit` on `/` (the source calls the target's `GET /cluster/status`
/// with the token), `VM.Allocate` on `/vms/{vmid}` and `Sys.Incoming` on `/`
/// (`mtunnel`), `Datastore.AllocateSpace` on each storage, then what the
/// `config` step costs: the `VM.Config.*` privileges of the guest's keys
/// (`perms`), and `SDN.Use` for every NIC's bridge (`check_vnet_access`).
async fn privileges(
    r: &Request<'_>,
    layout: &Layout,
    plan: &Plan,
    tgt: &gather::Side,
    required: &perms::Required,
    power: bool,
    checks: &mut Vec<Check>,
) {
    let vmid = r.guest.vmid;
    let vm_path = format!("/vms/{vmid}");
    // Source.
    match &r.source.migrate {
        Ok(api) => {
            let mut held = Held {
                api: api.as_ref(),
                cache: BTreeMap::new(),
            };
            let mut needs = vec![Need {
                path: vm_path.clone(),
                privilege: "VM.Migrate".into(),
                what: "start the move".into(),
                held: held.any(&vm_path, "VM.Migrate").await,
            }];
            if power {
                needs.push(Need {
                    path: vm_path.clone(),
                    privilege: "VM.PowerMgmt".into(),
                    what: "shut the container down before its shared mounts are taken off".into(),
                    held: held.any(&vm_path, "VM.PowerMgmt").await,
                });
            }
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
    let mut held = Held {
        api: api.as_ref(),
        cache: BTreeMap::new(),
    };
    // (path, privilege, why), once per path and privilege.
    let mut specs: Vec<(String, String, String)> = vec![
        (
            "/".into(),
            "Sys.Audit".into(),
            "let the source read the target's node name".into(),
        ),
        (
            "/".into(),
            "Sys.Incoming".into(),
            "accept an incoming migration".into(),
        ),
        (
            vm_path.clone(),
            "VM.Allocate".into(),
            "create the guest".into(),
        ),
    ];
    if power {
        specs.push((
            vm_path.clone(),
            "VM.PowerMgmt".into(),
            "start the container once its shared mounts are back".into(),
        ));
    }
    let targets: BTreeSet<&str> = plan
        .storage_map
        .iter()
        .filter_map(|p| p.target.as_deref())
        .collect();
    for t in targets {
        specs.push((
            format!("/storage/{t}"),
            "Datastore.AllocateSpace".into(),
            "allocate its disks".into(),
        ));
    }
    let add =
        |specs: &mut Vec<(String, String, String)>, p: String, pr: String, why: String| match specs
            .iter_mut()
            .find(|s| s.0 == p && s.1 == pr)
        {
            Some(s) => {
                s.2.push_str(", ");
                s.2.push_str(&why);
            }
            None => specs.push((p, pr, why)),
        };
    for w in &required.wants {
        add(
            &mut specs,
            w.path.clone(),
            w.privilege.clone(),
            format!("for {}", w.keys.join(", ")),
        );
    }
    // SDN.Use for the bridge each NIC lands on, in the zone it belongs to.
    let mut unreadable: Vec<Need> = Vec::new();
    for n in &layout.nics {
        let Some(bridge) = plan
            .bridge_map
            .iter()
            .find(|p| p.source == n.bridge)
            .and_then(|p| p.target.as_deref())
        else {
            // No such bridge on the target: the bridge check says so.
            continue;
        };
        let what = format!("attach {} to {bridge}", n.key);
        let paths = match gather::bridge_zone(r.target.api.as_ref(), &tgt.bridges, bridge).await {
            Ok(zone) => sdn_paths(&zone, bridge, n.tag, n.trunks.as_deref()),
            Err(e) => Err(format!("the zone of {bridge} could not be read: {e}")),
        };
        match paths {
            Ok(ps) => {
                for p in ps {
                    add(&mut specs, p, "SDN.Use".into(), what.clone());
                }
            }
            Err(e) => unreadable.push(Need {
                path: format!("/sdn/zones/*/{bridge}"),
                privilege: "SDN.Use".into(),
                what,
                held: Err(e),
            }),
        }
    }
    let mut needs = Vec::new();
    for (path, privilege, what) in specs {
        let h = held.any(&path, &privilege).await;
        needs.push(Need {
            path,
            privilege,
            what,
            held: h,
        });
    }
    needs.extend(unreadable);
    checks.push(checks::privileges(
        "token:target",
        "target",
        &needs,
        &Ok(()),
    ));
}
