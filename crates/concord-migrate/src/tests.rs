//! Per-check unit tests on direct inputs, and whole preflights over the
//! captured fixtures (`concord-pve/tests/fixtures`) with a mock PVE.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use concord_core::agent::{
    CpuFacts, HostFacts, MountLine, MountVerdict, MoveExpect, MoveRecord, NicFacts, PathCheck,
    Pressure,
};
use concord_core::GuestKind;
use concord_inventory::Guest;
use concord_placement::{ArchFit, Occupancy, Rule, RuleKind, Source};
use concord_pve::{FixtureSet, Method, MockPve, NodeStatusInfo, PveApi, PveError, StorageInfo};
use serde_json::{json, Map, Value};

use crate::checks::{self, Need};
use crate::gather::{
    AgentFault, Content, Endpoint, GuestState, HostAgent, Machine, Read, Side, StorageConf,
};
use crate::types::{Check, Mode, Status};
use crate::volumes::{self, parse_size};
use crate::{preflight, storage, Request};

// ---- helpers ----

fn obj(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

fn storages(v: Value) -> Vec<StorageInfo> {
    serde_json::from_value(v).expect("storages")
}

fn dir(name: &str, avail: u64, content: &str, shared: bool) -> Value {
    json!({"storage": name, "type": "dir", "content": content, "active": 1, "enabled": 1,
           "shared": u8::from(shared), "avail": avail, "total": avail * 2, "used": avail})
}

const GIB: u64 = 1 << 30;

fn node(version: &str, model: &str, machine: &str, avail: u64) -> NodeStatusInfo {
    serde_json::from_value(json!({
        "cpu": 0.1,
        "cpuinfo": {"cores": 2, "cpus": 2, "model": model, "sockets": 1},
        "current-kernel": {"machine": machine, "release": "r", "sysname": "Linux", "version": "v"},
        "memory": {"available": avail, "free": avail, "total": 64 * GIB, "used": 0},
        "pveversion": format!("pve-manager/{version}/abcdef0123456789"),
    }))
    .expect("node")
}

fn side(node: NodeStatusInfo, storages_v: Value, bridges: Value) -> Side {
    Side {
        node: Ok(node),
        storages: Ok(storages(storages_v)),
        storage_conf: Ok(Vec::new()),
        bridges: Ok(serde_json::from_value(bridges.clone()).expect("bridges")),
        interfaces: Ok(serde_json::from_value(bridges).expect("ifaces")),
        firewall: None,
        host_report: Err("no agent".into()),
    }
}

fn bridge(name: &str) -> Value {
    json!({"iface": name, "type": "bridge", "bridge_ports": "nic0", "cidr": "192.0.2.1/24", "address": "192.0.2.1", "netmask": "24"})
}

fn facts(flags: &[&str], avail: Option<u64>) -> HostFacts {
    HostFacts {
        pressure: Pressure::default(),
        mem_total_bytes: Some(64 * GIB),
        mem_available_bytes: avail,
        ksm_pages_shared: None,
        ksm_saved_bytes: None,
        zfs_arc: None,
        cpu: CpuFacts {
            model: Some("m".into()),
            flags: flags.iter().map(ToString::to_string).collect(),
            threads: 4,
        },
        io_cost_supported: false,
        block_devices: vec![],
        nics: vec![NicFacts {
            name: "nic0".into(),
            speed_mbps: Some(10_000),
            operstate: Some("up".into()),
        }],
        uptime_secs: None,
        boot_id: None,
        storage_module_ok: true,
        missing_modules: vec![],
    }
}

fn named<'a>(c: &'a [Check], name: &str) -> &'a Check {
    c.iter().find(|c| c.name == name).unwrap_or_else(|| {
        panic!(
            "no check {name} in {:?}",
            c.iter().map(|c| &c.name).collect::<Vec<_>>()
        )
    })
}

// ---- sizes and the config layout ----

#[test]
fn sizes_parse_as_pve_writes_them() {
    assert_eq!(parse_size("32G"), Some(32 * GIB));
    assert_eq!(parse_size("4M"), Some(4 << 20));
    assert_eq!(parse_size("1T"), Some(1 << 40));
    assert_eq!(parse_size("512K"), Some(512 << 10));
    assert_eq!(parse_size("1.5G"), Some(GIB + GIB / 2));
    assert_eq!(parse_size("1000"), Some(1000));
    assert_eq!(parse_size("G"), None);
    assert_eq!(parse_size("12X"), None);
}

#[test]
fn a_qemu_layout_lists_every_kind_of_volume_and_refuses_what_pve_refuses() {
    let cfg = obj(json!({
        "scsi0": "local-lvm:vm-101-disk-0,size=32G",
        "efidisk0": "local-lvm:vm-101-disk-1,efitype=4m,size=4M",
        "tpmstate0": "local-lvm:vm-101-disk-2,size=4M,version=v2.0",
        "unused1": "local:101/vm-101-disk-3.qcow2",
        "ide0": "local-lvm:vm-101-cloudinit,media=cdrom",
        "ide2": "local:iso/debian.iso,media=cdrom",
        "sata0": "none,media=cdrom",
        "scsi1": "/dev/sdb,size=10G",
        "virtio0": "local-zfs:base-100-disk-0/vm-101-disk-0,size=8G",
        "net0": "virtio=02:00:00:00:00:01,bridge=vmbr0,tag=20,firewall=1",
        "net1": "virtio=02:00:00:00:00:02,bridge=vmbr1",
        "memory": "2048",
    }));
    let l = volumes::layout(GuestKind::Qemu, &cfg);
    let keys: Vec<&str> = l.volumes.iter().map(|v| v.key.as_str()).collect();
    assert_eq!(keys, ["efidisk0", "ide0", "scsi0", "tpmstate0", "unused1"]);
    let ci = l.volumes.iter().find(|v| v.key == "ide0").expect("ide0");
    assert!(ci.cloudinit);
    assert_eq!(l.volumes[2].size, Some(32 * GIB));
    assert_eq!(l.volumes[4].size, None);
    let refused: Vec<&str> = l.refused.iter().map(|r| r.key.as_str()).collect();
    assert!(
        refused.contains(&"ide2") && refused.contains(&"scsi1") && refused.contains(&"virtio0")
    );
    assert!(!refused.contains(&"sata0"));
    assert!(l.refused.iter().all(|r| !r.fix.is_empty()));
    assert_eq!(l.nics.len(), 2);
    assert_eq!((l.nics[0].tag, l.nics[0].firewall), (Some(20), true));
}

#[test]
fn a_suspended_vm_is_refused() {
    let l = volumes::layout(
        GuestKind::Qemu,
        &obj(json!({"vmstate": "local:101/vm-101-state.raw"})),
    );
    assert_eq!(l.refused[0].key, "vmstate");
}

#[test]
fn an_lxc_layout_has_rootfs_mounts_binds_and_unused() {
    let cfg = obj(json!({
        "rootfs": "local-lvm:vm-102-disk-0,size=8G",
        "mp0": "local-lvm:vm-102-disk-1,mp=/data,size=20G",
        "mp1": "/srv/media,mp=/media",
        "mp2": "/srv/shared/,mp=/shared,shared=1",
        "unused0": "local-lvm:vm-102-disk-2",
        "net0": "name=eth0,bridge=vmbr0,firewall=1,ip=dhcp",
    }));
    let l = volumes::layout(GuestKind::Lxc, &cfg);
    let keys: Vec<&str> = l.volumes.iter().map(|v| v.key.as_str()).collect();
    assert_eq!(keys, ["mp0", "rootfs", "unused0"]);
    assert_eq!(l.binds.len(), 2);
    assert!(!l.binds[0].shared && l.binds[1].shared);
    assert_eq!(l.binds[1].source, "/srv/shared");
    assert_eq!(l.binds[1].index, 2);
    assert_eq!(l.nics[0].bridge, "vmbr0");
}

// ---- storage map ----

fn noconf() -> Read<Vec<StorageConf>> {
    Ok(Vec::new())
}

fn vol_layout(vols: &[(&str, &str, Option<u64>)]) -> volumes::Layout {
    let mut l = volumes::Layout::default();
    for (key, storage, size) in vols {
        l.volumes.push(volumes::Volume {
            key: (*key).into(),
            volid: format!("{storage}:{key}"),
            storage: (*storage).into(),
            size: *size,
            cloudinit: false,
        });
    }
    l
}

#[test]
fn a_volume_goes_to_the_same_named_storage_when_it_fits() {
    let src = Ok(storages(json!([dir(
        "local",
        500 * GIB,
        "images,rootdir",
        false
    )])));
    let tgt = Ok(storages(json!([
        dir("big", 900 * GIB, "images,rootdir", false),
        dir("local", 100 * GIB, "images,rootdir", false)
    ])));
    let l = vol_layout(&[
        ("scsi0", "local", Some(32 * GIB)),
        ("efidisk0", "local", Some(4 << 20)),
    ]);
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &noconf(), &BTreeMap::new());
    assert_eq!(o.pairs.len(), 1);
    assert_eq!(o.pairs[0].target.as_deref(), Some("local"));
    assert_eq!(o.pairs[0].volumes, ["scsi0", "efidisk0"]);
    assert_eq!(named(&o.checks, "storage:local").status, Status::Pass);
    assert_eq!(o.volumes.len(), 2);
}

#[test]
fn headroom_of_ten_percent_is_required() {
    let src = Ok(storages(json!([dir("local", GIB * 500, "images", false)])));
    // 100 GiB of disk needs 110 GiB free.
    let l = vol_layout(&[("scsi0", "local", Some(100 * GIB))]);
    let tight = Ok(storages(json!([dir("t", 105 * GIB, "images", false)])));
    let o = storage::plan(
        GuestKind::Qemu,
        &l,
        &src,
        &tight,
        &noconf(),
        &BTreeMap::new(),
    );
    let c = named(&o.checks, "storage:local");
    assert_eq!(c.status, Status::Fail);
    assert!(c.reason.contains("110.0 GiB") && c.fix.is_some(), "{c:?}");
    assert_eq!(o.pairs[0].target, None);
    let enough = Ok(storages(json!([dir("t", 111 * GIB, "images", false)])));
    let o = storage::plan(
        GuestKind::Qemu,
        &l,
        &src,
        &enough,
        &noconf(),
        &BTreeMap::new(),
    );
    assert_eq!(o.pairs[0].target.as_deref(), Some("t"));
}

#[test]
fn two_groups_do_not_both_claim_the_same_free_space() {
    let src = Ok(storages(json!([
        dir("a", GIB * 500, "images", false),
        dir("b", GIB * 500, "images", false)
    ])));
    let tgt = Ok(storages(json!([dir("t", 130 * GIB, "images", false)])));
    let l = vol_layout(&[
        ("scsi0", "a", Some(60 * GIB)),
        ("scsi1", "b", Some(60 * GIB)),
    ]);
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &noconf(), &BTreeMap::new());
    let n_fail = o.checks.iter().filter(|c| c.status == Status::Fail).count();
    assert_eq!(n_fail, 1, "{:?}", o.checks);
}

#[test]
fn a_disk_on_shared_storage_needs_a_target_local_store() {
    let src = Ok(storages(json!([dir("nas", GIB * 500, "images", true)])));
    let l = vol_layout(&[("scsi0", "nas", Some(10 * GIB))]);
    // The target has only shared storage that takes images.
    let only_shared = Ok(storages(json!([dir("nas", GIB * 500, "images", true)])));
    let o = storage::plan(
        GuestKind::Qemu,
        &l,
        &src,
        &only_shared,
        &noconf(),
        &BTreeMap::new(),
    );
    let c = named(&o.checks, "storage:nas");
    assert_eq!(c.status, Status::Fail);
    assert!(
        c.reason.contains("shared") && c.reason.contains("local"),
        "{c:?}"
    );
    // With a local one it is mapped there, and says so.
    let with_local = Ok(storages(json!([
        dir("nas", GIB * 500, "images", true),
        dir("local", 100 * GIB, "images", false)
    ])));
    let o = storage::plan(
        GuestKind::Qemu,
        &l,
        &src,
        &with_local,
        &noconf(),
        &BTreeMap::new(),
    );
    assert_eq!(o.pairs[0].target.as_deref(), Some("local"));
    assert!(named(&o.checks, "storage:nas").reason.contains("shared"));
}

#[test]
fn content_kind_and_activity_are_required_on_the_target() {
    let src = Ok(storages(json!([dir("local", GIB * 500, "rootdir", false)])));
    let l = vol_layout(&[("rootfs", "local", Some(8 * GIB))]);
    let wrong = Ok(storages(json!([
        dir("isos", 900 * GIB, "iso,vztmpl", false),
        {"storage": "off", "type": "dir", "content": "rootdir", "active": 0, "enabled": 1, "avail": 900 * GIB},
        {"storage": "dis", "type": "dir", "content": "rootdir", "active": 1, "enabled": 0, "avail": 900 * GIB}
    ])));
    let o = storage::plan(
        GuestKind::Lxc,
        &l,
        &src,
        &wrong,
        &noconf(),
        &BTreeMap::new(),
    );
    let c = named(&o.checks, "storage:local");
    assert_eq!(c.status, Status::Fail);
    assert!(c.reason.contains("rootdir"), "{c:?}");
}

#[test]
fn an_unmovable_container_storage_type_is_refused() {
    let src = Ok(storages(
        json!([{"storage": "iscsi", "type": "iscsi", "content": "rootdir", "active": 1, "enabled": 1, "avail": 1}]),
    ));
    let tgt = Ok(storages(json!([dir("t", 900 * GIB, "rootdir", false)])));
    let l = vol_layout(&[("rootfs", "iscsi", Some(GIB))]);
    let o = storage::plan(GuestKind::Lxc, &l, &src, &tgt, &noconf(), &BTreeMap::new());
    assert_eq!(named(&o.checks, "storage:iscsi").status, Status::Fail);
}

#[test]
fn an_unsized_volume_is_looked_up_on_its_storage_and_unknown_fails() {
    let src = Ok(storages(json!([dir("local", GIB * 500, "images", false)])));
    let tgt = Ok(storages(json!([dir("local", 100 * GIB, "images", false)])));
    let l = vol_layout(&[("unused1", "local", None)]);
    let mut contents = BTreeMap::new();
    contents.insert(
        "local".to_string(),
        Ok(vec![Content {
            volid: "local:unused1".into(),
            size: Some(20 * GIB),
        }]),
    );
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &noconf(), &contents);
    assert_eq!(o.volumes[0].bytes, Some(20 * GIB));
    assert!(
        o.checks.iter().all(|c| c.status == Status::Pass),
        "{:?}",
        o.checks
    );
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &noconf(), &BTreeMap::new());
    assert_eq!(named(&o.checks, "volume:unused1").status, Status::Fail);
}

#[test]
fn a_thin_pool_is_counted_by_provisioned_size() {
    let src = Ok(storages(
        json!([{"storage": "thin", "type": "lvmthin", "content": "images", "active": 1, "enabled": 1, "avail": 1}]),
    ));
    let tgt = Ok(storages(
        json!([{"storage": "thin", "type": "lvmthin", "content": "images", "active": 1, "enabled": 1, "avail": 200 * GIB}]),
    ));
    let l = vol_layout(&[("scsi0", "thin", Some(150 * GIB))]);
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &noconf(), &BTreeMap::new());
    assert!(named(&o.checks, "storage:thin")
        .reason
        .contains("provisioned"));
    // 150 GiB provisioned needs 165 free, whatever the pool has in use.
    let small = Ok(storages(
        json!([{"storage": "thin", "type": "lvmthin", "content": "images", "active": 1, "enabled": 1, "avail": 160 * GIB}]),
    ));
    let o = storage::plan(
        GuestKind::Qemu,
        &l,
        &src,
        &small,
        &noconf(),
        &BTreeMap::new(),
    );
    assert_eq!(named(&o.checks, "storage:thin").status, Status::Fail);
}

#[test]
fn an_unreadable_target_is_a_failed_check_with_the_reason() {
    let src = Ok(storages(json!([dir("local", GIB, "images", false)])));
    let l = vol_layout(&[("scsi0", "local", Some(GIB))]);
    let o = storage::plan(
        GuestKind::Qemu,
        &l,
        &src,
        &Err("HTTP 403".into()),
        &noconf(),
        &BTreeMap::new(),
    );
    assert!(named(&o.checks, "storage").reason.contains("403"));
}

// ---- bridges ----

fn two_sides(src_bridges: Value, tgt_bridges: Value) -> (Side, Side) {
    (
        side(
            node("9.2.28", "A", "x86_64", 40 * GIB),
            json!([]),
            src_bridges,
        ),
        side(
            node("9.2.28", "A", "x86_64", 40 * GIB),
            json!([]),
            tgt_bridges,
        ),
    )
}

#[test]
fn a_bridge_the_target_has_maps_to_itself_and_a_missing_one_fails() {
    let (s, t) = two_sides(
        json!([bridge("vmbr0"), bridge("vmbr1")]),
        json!([bridge("vmbr0")]),
    );
    let l = volumes::layout(
        GuestKind::Qemu,
        &obj(
            json!({"net0": "virtio=02:00:00:00:00:01,bridge=vmbr0", "net1": "virtio=02:00:00:00:00:02,bridge=vmbr1"}),
        ),
    );
    let o = checks::bridges(&l.nics, &s, &t, None, None);
    assert_eq!(named(&o.checks, "bridge:vmbr0").status, Status::Pass);
    let c = named(&o.checks, "bridge:vmbr1");
    assert_eq!(c.status, Status::Fail);
    assert!(c.reason.contains("vmbr0") && c.fix.is_some());
    assert_eq!(o.pairs[1].target, None);
}

#[test]
fn an_empty_bridge_list_is_unknown_not_no_bridge() {
    let (s, t) = two_sides(json!([bridge("vmbr0")]), json!([]));
    let l = volumes::layout(
        GuestKind::Qemu,
        &obj(json!({"net0": "virtio=02:00:00:00:00:01,bridge=vmbr0"})),
    );
    let o = checks::bridges(&l.nics, &s, &t, None, None);
    let c = named(&o.checks, "bridge:vmbr0");
    assert_eq!(c.status, Status::Fail);
    assert!(c.reason.contains("SDN.Audit"), "{c:?}");
}

#[test]
fn vlan_awareness_mtu_and_firewall_differences_warn() {
    let mut sb = bridge("vmbr0");
    sb["bridge_vlan_aware"] = json!(1);
    sb["mtu"] = json!(9000);
    let (s, t) = two_sides(json!([sb]), json!([bridge("vmbr0")]));
    let l = volumes::layout(
        GuestKind::Qemu,
        &obj(json!({"net0": "virtio=02:00:00:00:00:01,bridge=vmbr0,tag=30,firewall=1"})),
    );
    let o = checks::bridges(&l.nics, &s, &t, Some(true), Some(false));
    let c = named(&o.checks, "bridge:vmbr0");
    assert_eq!(c.status, Status::Warn);
    assert!(
        c.reason.contains("VLAN-aware") && c.reason.contains("firewall"),
        "{c:?}"
    );
    let mut mt = bridge("vmbr0");
    mt["mtu"] = json!(1500);
    let (s2, t2) = two_sides(
        json!([{"iface": "vmbr0", "type": "bridge", "mtu": 9000}]),
        json!([mt]),
    );
    let o = checks::bridges(&l.nics, &s2, &t2, None, None);
    assert!(named(&o.checks, "bridge:vmbr0").reason.contains("MTU"));
}

// ---- CPU, machine, versions, memory ----

#[test]
fn cpu_host_with_a_different_model_or_flags_forces_offline() {
    let cfg = obj(json!({"cpu": "host"}));
    let a = side(
        node("9.2.28", "Xeon A", "x86_64", GIB),
        json!([]),
        json!([]),
    );
    let b = side(
        node("9.2.28", "Xeon B", "x86_64", GIB),
        json!([]),
        json!([]),
    );
    let r = checks::cpu(GuestKind::Qemu, &cfg, &a, &b);
    assert_eq!(r.check.status, Status::Warn);
    assert!(r.offline.expect("offline").contains("Xeon A"));
    // Same model, same flags: live is fine.
    let mut a2 = side(
        node("9.2.28", "Xeon A", "x86_64", GIB),
        json!([]),
        json!([]),
    );
    let mut b2 = side(
        node("9.2.28", "Xeon A", "x86_64", GIB),
        json!([]),
        json!([]),
    );
    a2.host_report = Ok(facts(&["sse4_2", "avx2"], None));
    b2.host_report = Ok(facts(&["avx2", "sse4_2"], None));
    let r = checks::cpu(GuestKind::Qemu, &cfg, &a2, &b2);
    assert_eq!(r.check.status, Status::Pass, "{:?}", r.check);
    assert!(r.offline.is_none());
    // Same model but the target lacks a flag.
    b2.host_report = Ok(facts(&["sse4_2"], None));
    let r = checks::cpu(GuestKind::Qemu, &cfg, &a2, &b2);
    assert!(r.offline.expect("offline").contains("avx2"));
}

#[test]
fn other_cpu_cases_and_architecture() {
    let a = side(node("9.2.28", "A", "x86_64", GIB), json!([]), json!([]));
    let b = side(node("9.2.28", "B", "x86_64", GIB), json!([]), json!([]));
    assert_eq!(
        checks::cpu(GuestKind::Qemu, &obj(json!({})), &a, &b)
            .check
            .status,
        Status::Pass
    );
    assert_eq!(
        checks::cpu(
            GuestKind::Qemu,
            &obj(json!({"cpu": "x86-64-v2-AES,flags=+aes"})),
            &a,
            &b
        )
        .check
        .status,
        Status::Pass
    );
    let c = checks::cpu(GuestKind::Qemu, &obj(json!({"cpu": "custom-mine"})), &a, &b);
    assert_eq!(c.check.status, Status::Warn);
    assert!(c.offline.is_none());
    let arm = side(node("9.2.28", "A", "aarch64", GIB), json!([]), json!([]));
    let c = checks::cpu(GuestKind::Qemu, &obj(json!({})), &a, &arm);
    assert_eq!(c.check.status, Status::Fail);
    assert!(c.check.reason.contains("aarch64"));
}

#[test]
fn machine_names_parse() {
    assert_eq!(
        checks::parse_machine("pc-q35-9.2+pve1"),
        Some(("q35".into(), vec![9, 2]))
    );
    assert_eq!(
        checks::parse_machine("pc-i440fx-11.1+pve0"),
        Some(("i440fx".into(), vec![11, 1]))
    );
    assert_eq!(checks::parse_machine("q35"), None);
}

fn machines(list: &[(&str, &str)]) -> Result<Vec<Machine>, String> {
    Ok(list
        .iter()
        .map(|(k, v)| Machine {
            kind: (*k).into(),
            version: (*v).into(),
        })
        .collect())
}

#[test]
fn an_older_target_qemu_forces_offline_and_a_pinned_newer_machine_fails() {
    let tgt = machines(&[("i440fx", "9.2"), ("i440fx", "10.0"), ("q35", "10.0")]);
    let r = checks::qemu(
        &obj(json!({})),
        true,
        Some("pc-i440fx-11.1+pve0"),
        Some("11.1.3"),
        &tgt,
    );
    assert_eq!(r.check.status, Status::Warn);
    assert!(r.offline.expect("offline").contains("11.1"));
    let r = checks::qemu(
        &obj(json!({})),
        true,
        Some("pc-i440fx-10.0+pve1"),
        Some("10.0.2"),
        &tgt,
    );
    assert_eq!(r.check.status, Status::Pass, "{:?}", r.check);
    let r = checks::qemu(
        &obj(json!({"machine": "pc-q35-11.1"})),
        false,
        None,
        None,
        &tgt,
    );
    assert_eq!(r.check.status, Status::Fail);
    assert!(r.check.fix.is_some());
    // The QEMU version alone: machine fine, QEMU newer than the target's newest.
    let r = checks::qemu(
        &obj(json!({})),
        true,
        Some("pc-q35-10.0"),
        Some("10.1.0"),
        &tgt,
    );
    assert!(r.offline.is_some(), "{:?}", r.check);
    // Proxmox revisions of a machine (`11.0+pve2`) count as that version.
    let revs = machines(&[("q35", "10.0+pve2"), ("i440fx", "9.2")]);
    let r = checks::qemu(
        &obj(json!({})),
        true,
        Some("pc-q35-10.0+pve1"),
        Some("10.0.2"),
        &revs,
    );
    assert_eq!(r.check.status, Status::Pass, "{:?}", r.check);
    // Unreadable list: no claim, a warning.
    let r = checks::qemu(
        &obj(json!({})),
        true,
        Some("pc-q35-10.0"),
        None,
        &Err("403".into()),
    );
    assert_eq!(r.check.status, Status::Warn);
}

fn ver(v: &str) -> Result<NodeStatusInfo, String> {
    Ok(node(v, "A", "x86_64", GIB))
}

#[test]
fn pve_versions_floor_and_major_skew() {
    assert_eq!(
        checks::pve_version("pve-manager/9.2.28/310cfbc"),
        Some((9, 2, 28))
    );
    assert_eq!(
        checks::versions(&ver("9.2.28"), &ver("9.3.1")).status,
        Status::Pass
    );
    let skew = checks::versions(&ver("9.2.28"), &ver("10.0.1"));
    assert_eq!(skew.status, Status::Fail);
    assert!(skew.reason.contains("major") && skew.fix.is_some());
    let low = checks::versions(&ver("9.1.4"), &ver("9.1.4"));
    assert_eq!(low.status, Status::Fail);
    assert!(low.reason.contains("9.2"));
    assert_eq!(
        checks::versions(&ver("9.3.0"), &ver("9.2.5")).status,
        Status::Warn
    );
    assert_eq!(
        checks::versions(&Err("x".into()), &ver("9.2.0")).status,
        Status::Fail
    );
}

#[test]
fn memory_headroom_uses_the_agent_figure_then_the_node_status() {
    let t = Ok(node("9.2.28", "A", "x86_64", 20 * GIB));
    // 20 GiB free less 3.2 GiB (5% of 64) reserve: 16 GiB fits, 17 does not.
    assert_eq!(
        checks::memory(Some(16 * GIB), true, &t, &Err("x".into())).status,
        Status::Pass
    );
    let c = checks::memory(Some(17 * GIB), true, &t, &Err("x".into()));
    assert_eq!(c.status, Status::Fail);
    assert!(c.reason.contains("balancing") && c.fix.is_some());
    // A stopped guest only warns.
    assert_eq!(
        checks::memory(Some(17 * GIB), false, &t, &Err("x".into())).status,
        Status::Warn
    );
    // The agent's MemAvailable wins over the node status.
    assert_eq!(
        checks::memory(Some(17 * GIB), true, &t, &Ok(facts(&[], Some(30 * GIB)))).status,
        Status::Pass
    );
    assert_eq!(
        checks::memory(None, true, &t, &Err("x".into())).status,
        Status::Warn
    );
}

// ---- state ----

fn reads<'a>(
    state: &'a Result<GuestState, String>,
    snaps: &'a Result<Vec<String>, String>,
    free: &'a Result<bool, String>,
) -> checks::StateReads<'a> {
    checks::StateReads {
        src_state: state,
        config_lock: None,
        inventory_ha: false,
        ha_configured: &Ok(false),
        replicated: false,
        snapshots: snaps,
        vmid_free: free,
        vmid: 101,
        target_flag: None,
    }
}

#[test]
fn state_checks_each_have_a_reason_and_a_fix_when_resolvable() {
    let ok_state = Ok(GuestState::default());
    let none = Ok(vec![]);
    let yes = Ok(true);
    let base = checks::state(&reads(&ok_state, &none, &yes));
    assert!(base.iter().all(|c| c.status == Status::Pass), "{base:?}");

    let locked = Ok(GuestState {
        lock: Some("backup".into()),
        ..GuestState::default()
    });
    let c = checks::state(&reads(&locked, &none, &yes));
    assert_eq!(named(&c, "lock").status, Status::Fail);
    assert!(named(&c, "lock").fix.is_some());

    let ha = Ok(GuestState {
        ha: true,
        ..GuestState::default()
    });
    assert_eq!(
        named(&checks::state(&reads(&ha, &none, &yes)), "ha").status,
        Status::Fail
    );

    let mut r = reads(&ok_state, &none, &yes);
    r.replicated = true;
    r.target_flag = Some("rebooted unannounced");
    let c = checks::state(&r);
    assert_eq!(named(&c, "replication").status, Status::Fail);
    assert!(named(&c, "target-reliable").reason.contains("rebooted"));

    let snaps = Ok(vec!["before-upgrade".to_string()]);
    let c = checks::state(&reads(&ok_state, &snaps, &yes));
    assert!(named(&c, "snapshots").reason.contains("before-upgrade"));

    let taken = Ok(false);
    let c = checks::state(&reads(&ok_state, &none, &taken));
    assert_eq!(named(&c, "vmid").status, Status::Fail);
    let unread = Err("HTTP 500".to_string());
    let c = checks::state(&reads(&ok_state, &none, &unread));
    assert!(named(&c, "vmid").reason.contains("500"));
}

// ---- privileges ----

#[test]
fn privilege_checks_name_what_is_missing_and_where() {
    let needs = vec![
        Need {
            path: "/".into(),
            privilege: "Sys.Incoming".into(),
            what: "x".into(),
            held: Ok(true),
        },
        Need {
            path: "/vms/101".into(),
            privilege: "VM.Allocate".into(),
            what: "y".into(),
            held: Ok(false),
        },
        Need {
            path: "/storage/local".into(),
            privilege: "Datastore.AllocateSpace".into(),
            what: "z".into(),
            held: Ok(false),
        },
    ];
    let c = checks::privileges("token:target", "target", &needs, &Ok(()));
    assert_eq!(c.status, Status::Fail);
    assert!(
        c.reason.contains("VM.Allocate on /vms/101")
            && c.reason
                .contains("Datastore.AllocateSpace on /storage/local")
    );
    assert!(!c.reason.contains("Sys.Incoming"));
    assert!(c.fix.is_some());
    let none = checks::privileges(
        "token:target",
        "target",
        &[],
        &Err("no migration token is configured for host b".into()),
    );
    assert!(none.reason.contains("no migration token") && none.fix.is_some());
    let unread = vec![Need {
        path: "/".into(),
        privilege: "Sys.Incoming".into(),
        what: "x".into(),
        held: Err("HTTP 401".into()),
    }];
    assert!(checks::privileges("t", "target", &unread, &Ok(()))
        .reason
        .contains("401"));
    // PVE accepts any one of a `|` list, and the reason says so.
    let any = vec![Need {
        path: "/vms/101".into(),
        privilege: "VM.Config.Cloudinit|VM.Config.Network".into(),
        what: "for nameserver".into(),
        held: Ok(false),
    }];
    let c = checks::privileges("t", "target", &any, &Ok(()));
    assert!(
        c.reason
            .contains("VM.Config.Cloudinit or VM.Config.Network on /vms/101"),
        "{c:?}"
    );
}

// ---- addresses ----

#[test]
fn the_address_list_includes_ipv6_and_ranks_the_shared_subnet_first() {
    let mut a = side(node("9.2.28", "A", "x86_64", GIB), json!([]), json!([]));
    a.interfaces = Ok(serde_json::from_value(json!([
        {"iface": "vmbr0", "type": "bridge", "bridge_ports": "nic0", "cidr": "192.0.2.5/24", "address6": "2001:db8::5", "cidr6": "2001:db8::5/64"},
    ])).expect("ifaces"));
    a.host_report = Ok(facts(&[], None));
    let nets = crate::route::local_nets(&a);
    assert_eq!(nets.len(), 2, "{nets:?}");
    assert!(nets
        .iter()
        .any(|n| n.addr.is_ipv6() && n.addr.to_string() == "2001:db8::5"));
    assert_eq!(
        nets.iter()
            .find(|n| n.addr.is_ipv4())
            .and_then(|n| n.speed_mbps),
        Some(10_000)
    );

    let mut t = side(node("9.2.28", "A", "x86_64", GIB), json!([]), json!([]));
    t.interfaces = Ok(serde_json::from_value(json!([
        {"iface": "vmbr0", "type": "bridge", "bridge_ports": "nic0", "cidr": "192.0.2.9/24"},
        {"iface": "vmbr9", "type": "bridge", "cidr": "203.0.113.1/24"},
        {"iface": "tailscale0", "type": "eth", "cidr": "198.51.100.7/32"},
        {"iface": "vmbr1", "type": "bridge", "bridge_ports": "nic1", "address6": "2001:db8::9"},
    ]))
    .expect("ifaces"));
    let to = endpoint_stub();
    let (c, plan) = crate::route::address(&a, &t, &to);
    assert_eq!(c.status, Status::Pass);
    let plan = plan.expect("plan");
    assert_eq!(plan.address, "192.0.2.9");
    assert!(plan.reason.contains("same subnet"), "{plan:?}");
    assert!(!plan.reason.starts_with("192.0.2.9"), "{plan:?}");
    assert!(c.reason.starts_with("192.0.2.9: "), "{c:?}");
    // The isolated bridge (no ports) is not a way in.
    assert!(!plan.reason.contains("203.0.113.1"));
}

#[test]
fn no_candidate_fails_with_a_fix() {
    let a = side(node("9.2.28", "A", "x86_64", GIB), json!([]), json!([]));
    let mut t = side(node("9.2.28", "A", "x86_64", GIB), json!([]), json!([]));
    t.interfaces = Err("403".into());
    let (c, plan) = crate::route::address(&a, &t, &endpoint_stub());
    assert_eq!(c.status, Status::Fail);
    assert!(plan.is_none() && c.fix.is_some());
}

fn endpoint_stub() -> Endpoint {
    Endpoint {
        host: "b".into(),
        node: "node1".into(),
        api: Arc::new(MockPve::new()),
        migrate: Err("none".into()),
        agent: None,
        api_ip: None,
    }
}

// ---- whole preflights over the captured fixtures ----

type Paths = BTreeMap<String, Value>;

fn fixture(version: &str) -> Paths {
    let set = FixtureSet::committed(version).expect("fixture set");
    set.endpoints
        .into_iter()
        .filter(|(_, status, _)| (200..300).contains(status))
        .map(|(p, _, v)| (p, v))
        .collect()
}

fn mock(paths: &Paths) -> Arc<MockPve> {
    let mut m = MockPve::new();
    for (p, v) in paths {
        m = m.on(Method::Get, p, v.clone());
    }
    Arc::new(m)
}

/// Everything the guest and the hosts need to be movable: roomy storage on
/// both, the bridge on both, a newer-enough QEMU, and a token that holds
/// every privilege.
fn healthy(version: &str, node_addr: &str) -> Paths {
    let mut p = fixture(version);
    p.insert(
        "/nodes/node1/storage".into(),
        json!([
            dir("local", 500 * GIB, "images,rootdir,iso", false),
            dir("storage1", 500 * GIB, "images,rootdir", false)
        ]),
    );
    p.insert(
        "/nodes/node1/network".into(),
        json!([{"iface": "vmbr0", "type": "bridge", "bridge_ports": "nic0", "cidr": format!("{node_addr}/24"), "address": node_addr, "netmask": "24", "active": 1}]),
    );
    p.insert(
        "/nodes/node1/network".into(),
        p["/nodes/node1/network"].clone(),
    );
    p.insert(
        "/nodes/node1/capabilities/qemu/machines".into(),
        json!([{"id": "pc-i440fx-11.1", "type": "i440fx", "version": "11.1"}, {"id": "pc-q35-11.1", "type": "q35", "version": "11.1"}]),
    );
    p.insert("/cluster/nextid".into(), json!(101));
    p.insert("/cluster/firewall/options".into(), json!({"enable": 0}));
    p.insert("/cluster/ha/resources".into(), json!([]));
    p.insert(
        "/storage".into(),
        json!([
            {"storage": "local", "type": "dir", "path": "/var/lib/vz", "content": "images,rootdir,iso"},
            {"storage": "storage1", "type": "dir", "path": "/srv/s1", "content": "images,rootdir"},
        ]),
    );
    p.insert("/access/permissions".into(), healthy_permissions());
    p
}

/// The healthy privileges plus the one a container with shared mounts needs
/// on both hosts: Concord stops and starts it itself.
fn powered_permissions() -> Value {
    let mut p = healthy_permissions();
    p["/vms/103"]["VM.PowerMgmt"] = json!(1);
    p
}

/// The migration token's privileges, every ACL path the preflights ask about.
fn healthy_permissions() -> Value {
    let vm = json!({
        "VM.Migrate": 1, "VM.Allocate": 1, "VM.Config.CPU": 1, "VM.Config.Memory": 1,
        "VM.Config.Disk": 1, "VM.Config.Network": 1, "VM.Config.Options": 1,
        "VM.Config.Cloudinit": 1, "VM.Config.CDROM": 1, "VM.Config.HWType": 1,
    });
    json!({
        "/": {"Sys.Incoming": 1, "Sys.Audit": 1, "Sys.Modify": 1},
        "/vms/101": vm,
        "/vms/103": vm,
        "/storage/local": {"Datastore.AllocateSpace": 1},
        "/storage/storage1": {"Datastore.AllocateSpace": 1},
        "/sdn/zones/localnetwork/vmbr0": {"SDN.Use": 1},
    })
}

fn qemu_cfg() -> Value {
    json!({
        "name": "guest-101", "memory": "3072", "cores": 2,
        "scsi0": "local:101/vm-101-disk-0.qcow2,size=32G",
        "efidisk0": "local:101/vm-101-disk-1.raw,size=4M",
        "ide2": "local:101/vm-101-cloudinit.qcow2,media=cdrom",
        "net0": "virtio=02:00:00:00:00:01,bridge=vmbr0,firewall=1",
        "meta": "creation-qemu=10.0.0,ctime=1767229200",
    })
}

fn guest(kind: GuestKind, vmid: u32, cfg: Value) -> Guest {
    Guest {
        vmid,
        kind,
        node: "node1".into(),
        name: None,
        arch: None,
        status: "running".into(),
        cpus: None,
        maxmem: None,
        mem: None,
        uptime: None,
        template: false,
        tags: vec![],
        stale: false,
        config: Some(obj(cfg)),
        config_omitted: vec![],
        config_restricted: false,
        config_from_agent: false,
        lxc_keys: vec![],
        ha: false,
        replicated: false,
        detail_error: None,
    }
}

type Effect = Box<dyn Fn() + Send + Sync>;

/// A host agent that answers as it was set to and records what it was asked.
struct Fake {
    report: Result<HostFacts, String>,
    path: Result<PathCheck, AgentFault>,
    /// What it says to a mount check; `None` accepts every mount.
    mounts: Option<Result<Vec<MountVerdict>, AgentFault>>,
    /// The shared mounts it reads in the guest's own config when a move is
    /// announced to it as the source.
    reads: Vec<MountLine>,
    /// Every move call, as `name id` (`restore id start=true`).
    calls: Mutex<Vec<String>>,
    /// The mounts each announcement named.
    told: Mutex<Vec<Vec<MountLine>>>,
    /// The calls that are refused, by name, and how many more times.
    fails: Mutex<HashMap<&'static str, (AgentFault, usize)>>,
    /// What a call that succeeds changes on its host, by name.
    effects: Mutex<HashMap<&'static str, Effect>>,
}

impl Fake {
    fn new() -> Fake {
        Fake {
            report: Err("-".into()),
            path: Err(AgentFault::Unknown("-".into())),
            mounts: None,
            reads: Vec::new(),
            calls: Mutex::default(),
            told: Mutex::default(),
            fails: Mutex::default(),
            effects: Mutex::default(),
        }
    }

    fn fail(&self, call: &'static str, f: AgentFault) {
        self.fail_times(call, f, usize::MAX);
    }

    fn fail_times(&self, call: &'static str, f: AgentFault, times: usize) {
        self.fails.lock().unwrap().insert(call, (f, times));
    }

    fn on(&self, call: &'static str, f: impl Fn() + Send + Sync + 'static) {
        self.effects.lock().unwrap().insert(call, Box::new(f));
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn called(&self, call: &str) -> usize {
        self.calls()
            .iter()
            .filter(|c| c.split(' ').next() == Some(call))
            .count()
    }

    fn act(&self, call: &'static str, said: String) -> Result<String, AgentFault> {
        self.calls.lock().unwrap().push(said);
        if let Some((f, left)) = self.fails.lock().unwrap().get_mut(call) {
            if *left > 0 {
                *left -= 1;
                return Err(f.clone());
            }
        }
        if let Some(e) = self.effects.lock().unwrap().get(call) {
            e();
        }
        Ok(format!("did {call}"))
    }
}

#[async_trait]
impl HostAgent for Fake {
    async fn host_report(&self) -> Result<HostFacts, String> {
        self.report.clone()
    }
    async fn path_check(&self, _: u32, _: u16) -> Result<PathCheck, AgentFault> {
        self.path.clone()
    }
    async fn mounts_check(&self, m: &[MountLine]) -> Result<Vec<MountVerdict>, AgentFault> {
        match &self.mounts {
            Some(r) => r.clone(),
            None => Ok(m
                .iter()
                .map(|m| MountVerdict {
                    key: m.key.clone(),
                    refusal: None,
                    fs_type: Some("nfs4".into()),
                })
                .collect()),
        }
    }
    async fn announce(&self, id: &str, e: &MoveExpect) -> Result<MoveRecord, AgentFault> {
        let source = e.role == concord_core::agent::MoveRole::Source;
        self.told.lock().unwrap().push(e.mounts.clone());
        self.act(
            "announce",
            match &e.proof_hash {
                Some(h) => format!("announce {id} {:?} {h}", e.role),
                None => format!("announce {id} {:?}", e.role),
            },
        )?;
        Ok(MoveRecord {
            id: id.into(),
            vmid: e.vmid,
            kind: e.kind.clone(),
            role: e.role,
            peer: e.peer.clone(),
            created: 0,
            storages: e.storages.clone(),
            mounts: if source {
                self.reads.clone()
            } else {
                e.mounts.clone()
            },
            proof_hash: if source {
                e.proof_hash.clone()
            } else {
                Some(format!("hash-of-{id}"))
            },
        })
    }
    async fn detach(&self, id: &str) -> Result<String, AgentFault> {
        self.act("detach", format!("detach {id}"))
    }
    async fn attach(&self, id: &str) -> Result<String, AgentFault> {
        self.act("attach", format!("attach {id}"))
    }
    async fn release(&self, id: &str) -> Result<String, AgentFault> {
        self.act("release", format!("release {id}"))
            .map(|_| format!("proof-of-{id}"))
    }
    async fn restore(&self, id: &str, start: bool, proof: &str) -> Result<String, AgentFault> {
        self.act("restore", format!("restore {id} start={start} {proof}"))
    }
    async fn retire(&self, id: &str, digest: &str) -> Result<String, AgentFault> {
        self.act("retire", format!("retire {id} {digest}"))
    }
    async fn remove_arrival(&self, id: &str) -> Result<String, AgentFault> {
        self.act("remove_arrival", format!("remove_arrival {id}"))
    }
    async fn forget(&self, id: &str) -> Result<(), AgentFault> {
        self.act("forget", format!("forget {id}")).map(drop)
    }
}

fn endpoint(host: &str, paths: &Paths, token: bool) -> (Endpoint, Arc<MockPve>) {
    let m = mock(paths);
    let api: Arc<dyn PveApi> = m.clone();
    (
        Endpoint {
            host: host.into(),
            node: "node1".into(),
            api: api.clone(),
            migrate: if token {
                Ok(api)
            } else {
                Err(format!("no migration token is configured for host {host}: add \"{host}/migrate\" to the secrets file"))
            },
            agent: None,
            api_ip: None,
        },
        m,
    )
}

async fn run(a: &Endpoint, b: &Endpoint, g: &Guest, rules: &[Rule]) -> crate::Report {
    run_arch(a, b, g, rules, ArchFit::default()).await
}

async fn run_arch(
    a: &Endpoint,
    b: &Endpoint,
    g: &Guest,
    rules: &[Rule],
    arch: ArchFit<'_>,
) -> crate::Report {
    preflight(&Request {
        source: a,
        target: b,
        guest: g,
        user_rules: rules,
        occupancy: &Occupancy::new(),
        target_flag: None,
        arch,
    })
    .await
}

fn qemu_world() -> (Paths, Paths) {
    let mut src = healthy("9.2.28", "192.0.2.1");
    src.insert("/nodes/node1/qemu/101/config".into(), qemu_cfg());
    let mut tgt = healthy("9.2.21", "192.0.2.2");
    tgt.insert(
        "/nodes/node1/storage".into(),
        json!([dir("local", 500 * GIB, "images,rootdir", false)]),
    );
    (src, tgt)
}

#[tokio::test]
async fn a_guest_is_refused_a_target_of_another_architecture_with_both_named() {
    let (src, tgt) = qemu_world();
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let g = guest(GuestKind::Qemu, 101, qemu_cfg());
    let fit = |guest, host| ArchFit {
        guest,
        host,
        appliance: false,
    };
    let r = run_arch(&a, &b, &g, &[], fit(Some("amd64"), Some("arm64"))).await;
    let c = named(&r.checks, "architecture");
    assert_eq!(c.status, Status::Fail);
    assert!(
        c.reason.contains("amd64") && c.reason.contains("arm64"),
        "{}",
        c.reason
    );
    assert!(c.fix.is_some());
    assert!(!r.ok);
    // The same architecture, or nothing known on a PVE target, adds no check at all.
    for f in [fit(Some("amd64"), Some("amd64")), fit(None, None)] {
        let r = run_arch(&a, &b, &g, &[], f).await;
        assert!(r.checks.iter().all(|c| c.name != "architecture"));
        assert!(r.ok);
    }
    // An appliance is offered a guest only when it is known to match.
    let unknown = ArchFit {
        guest: None,
        host: Some("arm64"),
        appliance: true,
    };
    assert_eq!(
        named(
            &run_arch(&a, &b, &g, &[], unknown).await.checks,
            "architecture"
        )
        .status,
        Status::Fail
    );
}

#[tokio::test]
async fn a_healthy_running_vm_moves_live_with_a_full_plan() {
    let (src, tgt) = qemu_world();
    let (a, a_mock) = endpoint("a", &src, true);
    let (b, b_mock) = endpoint("b", &tgt, true);
    let g = guest(GuestKind::Qemu, 101, qemu_cfg());
    let r = run(&a, &b, &g, &[]).await;
    let bad: Vec<_> = r
        .checks
        .iter()
        .filter(|c| c.status != Status::Pass)
        .collect();
    assert!(r.ok, "failures: {bad:?}");
    assert_eq!(r.plan.mode, Some(Mode::Online));
    assert_eq!(r.plan.storage_param.as_deref(), Some("local:local"));
    assert_eq!(r.plan.bridge_param.as_deref(), Some("vmbr0:vmbr0"));
    assert_eq!(r.plan.volumes.len(), 3);
    let addr = r.plan.address.expect("address");
    assert_eq!(addr.address, "192.0.2.2");
    assert!(addr.reason.contains("same subnet"));
    for n in [
        "token:source",
        "token:target",
        "memory",
        "qemu",
        "cpu",
        "versions",
        "placement",
        "vmid",
    ] {
        assert_eq!(named(&r.checks, n).status, Status::Pass, "{n}");
    }
    // Read-only: nothing but GET went out.
    for c in a_mock.calls().iter().chain(b_mock.calls().iter()) {
        assert_eq!(c.method, Method::Get, "{c:?}");
    }
    // The privileges were asked for at the paths PVE checks them on.
    let paths: Vec<String> = b_mock
        .calls()
        .iter()
        .filter(|c| c.path == "/access/permissions")
        .map(|c| c.params[0].1.clone())
        .collect();
    assert!(
        paths.contains(&"/".to_string())
            && paths.contains(&"/vms/101".to_string())
            && paths.contains(&"/storage/local".to_string())
            && paths.contains(&"/sdn/zones/localnetwork/vmbr0".to_string()),
        "{paths:?}"
    );
    let src_paths: Vec<String> = a_mock
        .calls()
        .iter()
        .filter(|c| c.path == "/access/permissions")
        .map(|c| c.params[0].1.clone())
        .collect();
    assert_eq!(src_paths, ["/vms/101"]);
}

#[tokio::test]
async fn the_report_serialises_for_the_api() {
    let (src, tgt) = qemu_world();
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, qemu_cfg()), &[]).await;
    let j = serde_json::to_value(&r).expect("json");
    assert_eq!(j["ok"], true);
    assert_eq!(j["plan"]["mode"], "online");
    assert_eq!(j["checks"][0]["status"], "pass");
    assert_eq!(j["guest"]["kind"], "qemu");
}

#[tokio::test]
async fn without_a_migration_token_the_privilege_checks_fail_with_the_reason() {
    let (src, tgt) = qemu_world();
    let (a, _) = endpoint("a", &src, false);
    let (b, _) = endpoint("b", &tgt, false);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, qemu_cfg()), &[]).await;
    assert!(!r.ok);
    let c = named(&r.checks, "token:target");
    assert_eq!(c.status, Status::Fail);
    assert!(c.reason.contains("b/migrate") && c.fix.is_some());
    assert_eq!(named(&r.checks, "token:source").status, Status::Fail);
    assert!(r.refusal().is_some());
}

#[tokio::test]
async fn a_token_without_the_privileges_names_each_missing_one() {
    let (src, mut tgt) = qemu_world();
    tgt.insert(
        "/access/permissions".into(),
        json!({"/": {"Sys.Modify": 1}}),
    );
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, qemu_cfg()), &[]).await;
    let c = named(&r.checks, "token:target");
    assert_eq!(c.status, Status::Fail);
    for want in [
        "Sys.Audit on /",
        "Sys.Incoming on /",
        "VM.Allocate on /vms/101",
        "Datastore.AllocateSpace on /storage/local",
        "VM.Config.Disk on /vms/101 (for efidisk0, scsi0)",
        "VM.Config.Cloudinit on /vms/101",
        "VM.Config.CDROM on /vms/101",
        "VM.Config.Network on /vms/101 (for net0)",
        "VM.Config.Memory on /vms/101 (for memory)",
        "VM.Config.CPU on /vms/101 (for cores)",
        "VM.Config.Options on /vms/101 (for name)",
        "SDN.Use on /sdn/zones/localnetwork/vmbr0 (attach net0 to vmbr0)",
    ] {
        assert!(c.reason.contains(want), "{want}: {c:?}");
    }
    assert!(r.checks.iter().all(|c| c.name != "token:target-network"));
}

#[tokio::test]
async fn sdn_use_is_a_hard_check_in_the_zone_and_at_the_tag_paths_pve_uses() {
    // A plain bridge, a VLAN tag: the tag's path is asked, the bare bridge's is not.
    let (mut src, mut tgt) = qemu_world();
    let mut cfg = qemu_cfg();
    cfg["net0"] = json!("virtio=02:00:00:00:00:01,bridge=vmbr0,tag=20");
    cfg["net1"] = json!("virtio=02:00:00:00:00:02,bridge=vmbr0,trunks=30;40-41");
    src.insert("/nodes/node1/qemu/101/config".into(), cfg.clone());
    let (a, _) = endpoint("a", &src, true);
    let (b, b_mock) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, cfg.clone()), &[]).await;
    let c = named(&r.checks, "token:target");
    assert_eq!(c.status, Status::Fail, "{c:?}");
    for p in ["20", "30", "40", "41"] {
        assert!(
            c.reason
                .contains(&format!("SDN.Use on /sdn/zones/localnetwork/vmbr0/{p}")),
            "{p}: {c:?}"
        );
    }
    assert!(!c
        .reason
        .contains("SDN.Use on /sdn/zones/localnetwork/vmbr0 "));
    let asked: Vec<String> = b_mock
        .calls()
        .iter()
        .filter(|c| c.path == "/access/permissions")
        .map(|c| c.params[0].1.clone())
        .collect();
    assert!(
        !asked.contains(&"/sdn/zones/localnetwork/vmbr0".to_string()),
        "{asked:?}"
    );

    // A vnet is asked in its own zone, and the grant makes it pass.
    src.insert("/nodes/node1/qemu/101/config".into(), qemu_cfg());
    let (a, _) = endpoint("a", &src, true);
    tgt.insert(
        "/nodes/node1/network".into(),
        json!([{"iface": "vmbr0", "type": "vnet", "active": 1}]),
    );
    tgt.insert("/cluster/sdn/vnets/vmbr0".into(), json!({"zone": "zone1"}));
    let mut perms = healthy_permissions();
    perms["/sdn/zones/zone1/vmbr0"] = json!({"SDN.Use": 1});
    tgt.insert("/access/permissions".into(), perms);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, qemu_cfg()), &[]).await;
    let c = named(&r.checks, "token:target");
    assert_eq!(c.status, Status::Pass, "{c:?}");
    assert!(c.reason.contains("SDN.Use on /sdn/zones/zone1/vmbr0"));

    // A vnet whose zone cannot be read, or a permission read that fails,
    // is a failure, never "holds".
    tgt.remove("/cluster/sdn/vnets/vmbr0");
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, qemu_cfg()), &[]).await;
    let c = named(&r.checks, "token:target");
    assert_eq!(c.status, Status::Fail, "{c:?}");
    assert!(
        c.reason.contains("zone of vmbr0 could not be read"),
        "{c:?}"
    );
}

#[test]
fn sdn_paths_follow_check_vnet_access() {
    use crate::preflight::sdn_paths;
    let p = |tag, trunks| sdn_paths("z", "v", tag, trunks).expect("paths");
    assert_eq!(p(None, None), ["/sdn/zones/z/v"]);
    assert_eq!(p(Some(5), None), ["/sdn/zones/z/v/5"]);
    assert_eq!(
        p(None, Some("10;20-22")),
        [
            "/sdn/zones/z/v/10",
            "/sdn/zones/z/v/20",
            "/sdn/zones/z/v/21",
            "/sdn/zones/z/v/22"
        ]
    );
    assert_eq!(
        p(Some(5), Some("7")),
        ["/sdn/zones/z/v/5", "/sdn/zones/z/v/7"]
    );
    assert!(sdn_paths("z", "v", None, Some("1-4000")).is_err());
}

#[tokio::test]
async fn a_failed_permission_read_is_never_taken_as_held() {
    let (src, mut tgt) = qemu_world();
    tgt.remove("/access/permissions");
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, qemu_cfg()), &[]).await;
    let c = named(&r.checks, "token:target");
    assert_eq!(c.status, Status::Fail);
    assert!(c.reason.contains("could not be read"), "{c:?}");
}

#[tokio::test]
async fn keys_only_root_can_set_fail_with_the_reason_and_no_token_can_move_them() {
    let (mut src, tgt) = qemu_world();
    let mut cfg = qemu_cfg();
    cfg["args"] = json!("-smbios type=1");
    cfg["hookscript"] = json!("local:snippets/hook.pl");
    cfg["affinity"] = json!("0-1");
    cfg["hostpci0"] = json!("0000:01:00.0");
    cfg["usb0"] = json!("host=1234:5678");
    cfg["startup"] = json!("order=1");
    src.insert("/nodes/node1/qemu/101/config".into(), cfg.clone());
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, cfg), &[]).await;
    assert!(!r.ok);
    for k in ["args", "hookscript", "affinity", "hostpci0", "usb0"] {
        let c = named(&r.checks, &format!("config:{k}"));
        assert_eq!(c.status, Status::Fail, "{k}");
        assert!(c.reason.contains("no token can move this guest"), "{c:?}");
    }
}

fn bind_world(mp0: &str) -> (Endpoint, Endpoint, Guest) {
    bind_world_of(&[("mp0", mp0)], true)
}

fn bind_world_of(mounts: &[(&str, &str)], power: bool) -> (Endpoint, Endpoint, Guest) {
    bind_world_as(mounts, power, true)
}

fn bind_world_as(
    mounts: &[(&str, &str)],
    power: bool,
    unprivileged: bool,
) -> (Endpoint, Endpoint, Guest) {
    let mut src = healthy("9.2.28", "192.0.2.1");
    let mut cfg = json!({
        "hostname": "guest-103", "memory": 3072, "arch": "amd64",
        "rootfs": "local:103/vm-103-disk-0.raw,size=48G",
        "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
    });
    if unprivileged {
        cfg["unprivileged"] = json!(1);
    }
    for (k, v) in mounts {
        cfg[*k] = json!(v);
    }
    src.insert("/nodes/node1/lxc/103/config".into(), cfg.clone());
    let mut tgt = healthy("9.2.21", "192.0.2.2");
    if power {
        src.insert("/access/permissions".into(), powered_permissions());
        tgt.insert("/access/permissions".into(), powered_permissions());
    }
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    (a, b, guest(GuestKind::Lxc, 103, cfg))
}

const SHARED_MP0: &str = "/srv/shared,mp=/shared,shared=1";

#[tokio::test]
async fn a_shared_bind_moves_when_the_targets_agent_has_the_path() {
    let (mut a, mut b, g) = bind_world(SHARED_MP0);
    let pc = |fs: &str| PathCheck {
        exists: true,
        path: "/srv/shared".into(),
        is_dir: true,
        fs_type: Some(fs.into()),
    };
    a.agent = Some(Arc::new(Fake {
        path: Ok(pc("nfs4")),
        ..Fake::new()
    }));
    b.agent = Some(Arc::new(Fake::new()));
    let r = run(&a, &b, &g, &[]).await;
    let c = named(&r.checks, "bind:mp0");
    assert_eq!(c.status, Status::Pass, "{c:?}");
    assert!(c.reason.contains("on the target too (nfs4)"), "{c:?}");
    // The exact line is what the agents carry.
    assert_eq!(
        r.plan.shared_mounts,
        [MountLine {
            key: "mp0".into(),
            value: SHARED_MP0.into()
        }]
    );
    assert_eq!(r.plan.mode, Some(Mode::Restart));
    assert!(
        r.plan.mode_reason.contains("Concord shuts it down itself"),
        "{}",
        r.plan.mode_reason
    );
    assert!(r.ok, "{:?}", r.failures().collect::<Vec<_>>());

    // Another kind of filesystem under the same path is worth a warning: it
    // may be a local directory that only has the share's name.
    a.agent = Some(Arc::new(Fake {
        path: Ok(pc("ext4")),
        ..Fake::new()
    }));
    let r = run(&a, &b, &g, &[]).await;
    let c = named(&r.checks, "bind:mp0");
    assert_eq!(c.status, Status::Warn, "{c:?}");
    assert!(
        c.reason
            .contains("ext4 on the source and on nfs4 on the target"),
        "{c:?}"
    );
    assert_eq!(r.plan.shared_mounts.len(), 1);

    // Stopping and starting it are Concord's own calls, with the migration
    // tokens: both must hold VM.PowerMgmt on the guest.
    let (mut a, mut b, g) = bind_world_of(&[("mp0", SHARED_MP0)], false);
    a.agent = Some(Arc::new(Fake::new()));
    b.agent = Some(Arc::new(Fake::new()));
    let r = run(&a, &b, &g, &[]).await;
    assert!(!r.ok);
    for side in ["token:source", "token:target"] {
        let p = named(&r.checks, side);
        assert_eq!(p.status, Status::Fail, "{p:?}");
        assert!(p.reason.contains("lacks VM.PowerMgmt on /vms/103"), "{p:?}");
    }
}

#[tokio::test]
async fn a_privileged_container_does_not_move_with_shared_binds() {
    // The target's agent would refuse to add them once it had arrived; the
    // preflight says so before anything is stopped. The agent is not asked.
    let (mut a, mut b, g) = bind_world_as(&[("mp0", SHARED_MP0)], true, false);
    a.agent = Some(Arc::new(Fake::new()));
    b.agent = Some(Arc::new(Fake {
        mounts: Some(Err(AgentFault::Failed("must not be asked".into()))),
        ..Fake::new()
    }));
    let r = run(&a, &b, &g, &[]).await;
    assert!(!r.ok);
    let c = named(&r.checks, "bind:mp0");
    assert_eq!(c.status, Status::Fail, "{c:?}");
    assert!(c.reason.contains("the container is privileged"), "{c:?}");
    assert!(r.plan.shared_mounts.is_empty());
    // Without a bind a privileged container is judged as before.
    let (a, b, g) = bind_world_as(&[], true, false);
    let r = run(&a, &b, &g, &[]).await;
    assert!(!r.checks.iter().any(|c| c.name.starts_with("bind:")));
}

#[tokio::test]
async fn a_shared_bind_is_refused_unless_the_targets_agent_would_add_it() {
    let (mut a, mut b, g) = bind_world(SHARED_MP0);
    let failed = |a: &Endpoint, b: &Endpoint| {
        let (a, b, g) = (a.clone(), b.clone(), g.clone());
        async move {
            let r = run(&a, &b, &g, &[]).await;
            let c = named(&r.checks, "bind:mp0").clone();
            assert_eq!(c.status, Status::Fail, "{c:?}");
            // Nothing is carried for a move that is refused.
            assert!(r.plan.shared_mounts.is_empty());
            assert!(!r.ok);
            c
        }
    };
    // No agent on either host, or on one.
    let c = failed(&a, &b).await;
    assert!(c.reason.contains("neither host has"), "{c:?}");
    a.agent = Some(Arc::new(Fake::new()));
    let c = failed(&a, &b).await;
    assert!(c.reason.contains("the target has no host agent"), "{c:?}");
    a.agent = None;
    b.agent = Some(Arc::new(Fake::new()));
    let c = failed(&a, &b).await;
    assert!(c.reason.contains("the source has no host agent"), "{c:?}");
    a.agent = Some(Arc::new(Fake::new()));

    // The target's agent refuses the mount, cannot be asked, is too old, or
    // leaves the mount out of its answer.
    let verdict = |refusal: Option<&str>, key: &str| MountVerdict {
        key: key.into(),
        refusal: refusal.map(str::to_string),
        fs_type: None,
    };
    for (mounts, says) in [
        (
            Ok(vec![verdict(Some("/srv/shared does not exist"), "mp0")]),
            "would not add it there: /srv/shared does not exist",
        ),
        (
            Err(AgentFault::Failed("connection refused".into())),
            "could not be asked (connection refused)",
        ),
        (
            Err(AgentFault::Unknown("404".into())),
            "older than this check",
        ),
        (Ok(vec![verdict(None, "mp1")]), "did not answer for mp0"),
        (Ok(vec![]), "did not answer for mp0"),
    ] {
        b.agent = Some(Arc::new(Fake {
            mounts: Some(mounts),
            ..Fake::new()
        }));
        let c = failed(&a, &b).await;
        assert!(c.reason.contains(says), "{c:?}");
    }
}

#[tokio::test]
async fn a_bind_that_is_not_shared_or_is_a_device_cannot_move() {
    // Agents on both hosts that would take anything: it is still refused.
    for (mp0, says, fix) in [
        (
            "/srv/data,mp=/data",
            "not marked shared=1",
            "pct set 103 --mp0 /srv/data,mp=/data,shared=1",
        ),
        (
            "/srv/data,mp=/data,shared=0",
            "not marked shared=1",
            "until Concord replicates bind data",
        ),
        (
            "/dev/sdb1,mp=/data,shared=1",
            "is a device of the host",
            "tied to its host",
        ),
    ] {
        let (mut a, mut b, g) = bind_world(mp0);
        a.agent = Some(Arc::new(Fake::new()));
        b.agent = Some(Arc::new(Fake::new()));
        let r = run(&a, &b, &g, &[]).await;
        let c = named(&r.checks, "bind:mp0");
        assert_eq!(c.status, Status::Fail, "{c:?}");
        assert!(c.reason.contains(says), "{c:?}");
        assert!(c.fix.as_deref().unwrap_or_default().contains(fix), "{c:?}");
        assert!(r.plan.shared_mounts.is_empty());
        assert!(!r.checks.iter().any(|c| c.name == "config:mp0"));
    }

    // One bind that cannot move keeps the shared one beside it off the plan.
    let (mut a, mut b, g) =
        bind_world_of(&[("mp0", SHARED_MP0), ("mp1", "/srv/data,mp=/data")], true);
    a.agent = Some(Arc::new(Fake::new()));
    b.agent = Some(Arc::new(Fake::new()));
    let r = run(&a, &b, &g, &[]).await;
    assert_eq!(named(&r.checks, "bind:mp1").status, Status::Fail);
    assert!(r.plan.shared_mounts.is_empty());
}

#[tokio::test]
async fn a_privileged_container_needs_sys_modify_and_its_features_fail() {
    let mut src = healthy("9.2.28", "192.0.2.1");
    let cfg = json!({
        "hostname": "guest-103", "memory": 3072, "arch": "amd64", "features": "keyctl=1",
        "rootfs": "local:103/vm-103-disk-0.raw,size=48G",
        "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
    });
    src.insert("/nodes/node1/lxc/103/config".into(), cfg.clone());
    let mut tgt = healthy("9.2.21", "192.0.2.2");
    let mut perms = healthy_permissions();
    perms["/"] = json!({"Sys.Incoming": 1, "Sys.Audit": 1});
    tgt.insert("/access/permissions".into(), perms);
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Lxc, 103, cfg), &[]).await;
    let c = named(&r.checks, "token:target");
    assert!(
        c.reason
            .contains("Sys.Modify on / (for a privileged container)"),
        "{c:?}"
    );
    assert_eq!(named(&r.checks, "config:features").status, Status::Fail);
}

#[tokio::test]
async fn a_stopped_vm_moves_offline_and_a_cpu_host_vm_is_offline_only() {
    let (mut src, tgt) = qemu_world();
    let mut st = src["/nodes/node1/qemu/101/status/current"].clone();
    st["status"] = json!("stopped");
    src.insert("/nodes/node1/qemu/101/status/current".into(), st);
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, qemu_cfg()), &[]).await;
    assert_eq!(r.plan.mode, Some(Mode::Offline));

    // Running, `cpu: host`, and the two hosts' CPUs differ.
    let (mut src, mut tgt) = qemu_world();
    let mut cfg = qemu_cfg();
    cfg["cpu"] = json!("host");
    src.insert("/nodes/node1/qemu/101/config".into(), cfg.clone());
    let mut n = tgt["/nodes/node1/status"].clone();
    n["cpuinfo"]["model"] = json!("Another CPU");
    tgt.insert("/nodes/node1/status".into(), n);
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, cfg), &[]).await;
    assert!(r.ok);
    assert_eq!(r.plan.mode, Some(Mode::Offline));
    assert!(
        r.plan.mode_reason.contains("cpu: host"),
        "{}",
        r.plan.mode_reason
    );
    assert_eq!(named(&r.checks, "mode").status, Status::Warn);
}

#[tokio::test]
async fn a_running_container_can_only_restart_and_every_failure_has_a_reason() {
    let mut src = healthy("9.2.28", "192.0.2.1");
    let cfg = json!({
        "hostname": "guest-103", "memory": 3072, "arch": "amd64", "unprivileged": 1,
        "rootfs": "local:103/vm-103-disk-0.raw,size=48G",
        "mp0": "/srv/media,mp=/media",
        "net0": "name=eth0,bridge=vmbr9,firewall=1,ip=dhcp",
    });
    src.insert("/nodes/node1/lxc/103/config".into(), cfg.clone());
    let mut tgt = healthy("9.2.21", "192.0.2.2");
    // Too little room, and a VMID that is taken.
    tgt.insert(
        "/nodes/node1/storage".into(),
        json!([dir("local", 40 * GIB, "rootdir", false)]),
    );
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let b = Endpoint {
        api: Arc::new(MockPve::new().on_err(
            Method::Get,
            "/cluster/nextid",
            PveError::Http {
                status: 400,
                message: "Parameter verification failed.".into(),
                errors: Some(json!({"vmid": "VM 103 already exists"})),
            },
        )),
        ..b
    };
    let r = run(&a, &b, &guest(GuestKind::Lxc, 103, cfg), &[]).await;
    assert_eq!(r.plan.mode, Some(Mode::Restart));
    // The target is a stub with no reads registered, so most checks fail with
    // the mock's reason; each failure still carries one.
    assert!(!r.ok);
    for c in r.failures() {
        assert!(!c.reason.is_empty(), "{c:?}");
    }
    assert_eq!(named(&r.checks, "vmid").status, Status::Fail);
    assert!(named(&r.checks, "vmid").reason.contains("already in use"));
    assert_eq!(named(&r.checks, "bind:mp0").status, Status::Fail);
}

#[tokio::test]
async fn pins_deny_a_target_and_the_other_blockers_are_named() {
    let (mut src, tgt) = qemu_world();
    let mut st = src["/nodes/node1/qemu/101/status/current"].clone();
    st["lock"] = json!("backup");
    st["ha"] = json!({"managed": 1});
    src.insert("/nodes/node1/qemu/101/status/current".into(), st);
    src.insert(
        "/nodes/node1/qemu/101/snapshot".into(),
        json!([{"name": "s1"}, {"name": "current"}]),
    );
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let pin = Rule {
        kind: RuleKind::Hard,
        hosts: vec!["a".into()],
        group: None,
        source: Source::User,
        reason: "licensed to this host".into(),
        evidence: String::new(),
        recovery_override: false,
        created_by: "owner".into(),
        created_at: 0,
    };
    let mut g = guest(GuestKind::Qemu, 101, qemu_cfg());
    g.replicated = true;
    let r = run(&a, &b, &g, &[pin]).await;
    assert!(!r.ok);
    for n in ["lock", "ha", "replication", "snapshots", "placement"] {
        let c = named(&r.checks, n);
        assert_eq!(c.status, Status::Fail, "{n}");
        assert!(!c.reason.is_empty());
    }
    assert!(named(&r.checks, "placement").reason.contains("licensed"));
    // The same host is refused outright.
    let r = run(&a, &a, &g, &[]).await;
    assert_eq!(named(&r.checks, "target").status, Status::Fail);
}

#[tokio::test]
async fn an_unknown_profile_is_read_again_with_the_migration_token() {
    // The inventory's token cannot see the guest's config at all.
    let (mut src, tgt) = qemu_world();
    let mut g = guest(GuestKind::Qemu, 101, qemu_cfg());
    g.config = None;
    g.config_restricted = true;
    // The migration token's read shows a passed-through PCI device.
    let mut cfg = qemu_cfg();
    cfg["hostpci0"] = json!("0000:01:00.0");
    src.insert("/nodes/node1/qemu/101/config".into(), cfg);
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &g, &[]).await;
    let c = named(&r.checks, "placement");
    assert_eq!(c.status, Status::Fail, "{c:?}");
    assert!(c.reason.contains("PCI"), "{c:?}");
    assert!(
        c.reason.contains("read again with the migration token"),
        "{c:?}"
    );

    // Re-read shows nothing hidden: the guest is floating, so it may go.
    let (src, tgt) = qemu_world();
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &g, &[]).await;
    let c = named(&r.checks, "placement");
    assert_eq!(c.status, Status::Pass, "{c:?}");
    assert!(c.reason.contains("settled"), "{c:?}");

    // No migration token: it stays unknown and the operator decides.
    let (a, _) = endpoint("a", &src, false);
    let r = run(&a, &b, &g, &[]).await;
    let c = named(&r.checks, "placement");
    assert_eq!(c.status, Status::Warn, "{c:?}");
    assert!(c.reason.contains("unknown"), "{c:?}");
}

// ---- round 2: live-safety facts, HA, pools, refusals, per-key privileges ----

#[test]
fn cpu_host_is_live_only_when_both_hosts_flags_were_read() {
    let cfg = obj(json!({"cpu": "host"}));
    let mk = |report: Option<HostFacts>| {
        let mut s = side(
            node("9.2.28", "Xeon A", "x86_64", GIB),
            json!([]),
            json!([]),
        );
        if let Some(r) = report {
            s.host_report = Ok(r);
        }
        s
    };
    // Same model, no agent on either side: the flags are unknown.
    let r = checks::cpu(GuestKind::Qemu, &cfg, &mk(None), &mk(None));
    assert_eq!(r.check.status, Status::Warn, "{:?}", r.check);
    assert!(r.offline.expect("offline").contains("flags"));
    // One side only.
    let r = checks::cpu(
        GuestKind::Qemu,
        &cfg,
        &mk(Some(facts(&["avx2"], None))),
        &mk(None),
    );
    let why = r.offline.expect("offline");
    assert!(why.contains("target") && !why.contains("source:"), "{why}");
    // An agent that reports no flags is not a read of them.
    let r = checks::cpu(
        GuestKind::Qemu,
        &cfg,
        &mk(Some(facts(&[], None))),
        &mk(Some(facts(&["avx2"], None))),
    );
    assert!(r.offline.is_some());
}

#[test]
fn an_unreadable_machine_list_or_running_machine_forces_offline() {
    let cfg = obj(json!({}));
    let r = checks::qemu(
        &cfg,
        true,
        Some("pc-q35-9.2+pve1"),
        Some("9.2.0"),
        &Err("HTTP 500".into()),
    );
    assert_eq!(r.check.status, Status::Warn);
    assert!(r.offline.expect("offline").contains("500"));
    let ok = machines(&[("q35", "10.0")]);
    let r = checks::qemu(&cfg, true, None, None, &ok);
    assert_eq!(r.check.status, Status::Warn);
    assert!(r.offline.is_some());
    // A stopped guest has nothing live to protect.
    let r = checks::qemu(&cfg, false, None, None, &Err("HTTP 500".into()));
    assert!(r.offline.is_none());
}

#[tokio::test]
async fn a_cpu_host_vm_with_no_agents_moves_offline_whole_preflight() {
    let (mut src, tgt) = qemu_world();
    let mut cfg = qemu_cfg();
    cfg["cpu"] = json!("host");
    src.insert("/nodes/node1/qemu/101/config".into(), cfg.clone());
    // Same CPU model on both hosts.
    let mut sn = src["/nodes/node1/status"].clone();
    sn["cpuinfo"]["model"] = json!("Same CPU");
    let mut tn = tgt["/nodes/node1/status"].clone();
    tn["cpuinfo"]["model"] = json!("Same CPU");
    let mut tgt = tgt;
    src.insert("/nodes/node1/status".into(), sn);
    tgt.insert("/nodes/node1/status".into(), tn);
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, cfg), &[]).await;
    assert_eq!(r.plan.mode, Some(Mode::Offline), "{:?}", r.plan);
    assert!(
        r.plan.mode_reason.contains("flags"),
        "{}",
        r.plan.mode_reason
    );
}

#[tokio::test]
async fn an_ha_entry_in_any_state_blocks_and_an_unread_list_fails() {
    // `ignored` shows as unmanaged in the status, but the resource exists.
    let (mut src, tgt) = qemu_world();
    src.insert(
        "/cluster/ha/resources".into(),
        json!([{"sid": "vm:101", "state": "ignored", "type": "vm"}]),
    );
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let g = guest(GuestKind::Qemu, 101, qemu_cfg());
    let r = run(&a, &b, &g, &[]).await;
    let c = named(&r.checks, "ha");
    assert_eq!(c.status, Status::Fail);
    assert!(c.reason.contains("ignored"), "{c:?}");
    // Another guest's entry does not count.
    src.insert(
        "/cluster/ha/resources".into(),
        json!([{"sid": "ct:101"}, {"sid": "vm:1010"}]),
    );
    let (a, _) = endpoint("a", &src, true);
    assert_eq!(
        named(&run(&a, &b, &g, &[]).await.checks, "ha").status,
        Status::Pass
    );
    // Unreadable: a failed check with the reason.
    src.remove("/cluster/ha/resources");
    let (a, _) = endpoint("a", &src, true);
    let c = named(&run(&a, &b, &g, &[]).await.checks, "ha").clone();
    assert_eq!(c.status, Status::Fail);
    assert!(c.reason.contains("could not be read"), "{c:?}");
}

fn conf(v: Value) -> Read<Vec<StorageConf>> {
    Ok(serde_json::from_value(v).expect("conf"))
}

#[test]
fn storages_on_one_pool_share_its_free_space() {
    let src = Ok(storages(json!([
        dir("a", GIB * 500, "images", false),
        dir("b", GIB * 500, "images", false)
    ])));
    let l = vol_layout(&[
        ("scsi0", "a", Some(60 * GIB)),
        ("scsi1", "b", Some(60 * GIB)),
    ]);
    let n_fail =
        |o: &storage::Outcome| o.checks.iter().filter(|c| c.status == Status::Fail).count();
    // Two ZFS storages (datasets) of one zpool: 130 GiB is all there is.
    let zfs = |name: &str| json!({"storage": name, "type": "zfspool", "content": "images", "active": 1, "enabled": 1, "avail": 130 * GIB, "total": 500 * GIB});
    let tgt = Ok(storages(json!([zfs("z1"), zfs("z2")])));
    let c = conf(json!([
        {"storage": "z1", "type": "zfspool", "pool": "rpool/data"},
        {"storage": "z2", "type": "zfspool", "pool": "rpool/other"},
    ]));
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &c, &BTreeMap::new());
    assert_eq!(n_fail(&o), 1, "{:?}", o.checks);
    // Two zpools are two pools.
    let c = conf(json!([
        {"storage": "z1", "type": "zfspool", "pool": "rpool/data"},
        {"storage": "z2", "type": "zfspool", "pool": "tank"},
    ]));
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &c, &BTreeMap::new());
    assert_eq!(n_fail(&o), 0, "{:?}", o.checks);
    // LVM-thin: the same pool of one volume group, then another.
    let lv = |name: &str| json!({"storage": name, "type": "lvmthin", "content": "images", "active": 1, "enabled": 1, "avail": 130 * GIB, "total": 400 * GIB});
    let tgt = Ok(storages(json!([lv("t1"), lv("t2")])));
    let same = conf(json!([
        {"storage": "t1", "type": "lvmthin", "vgname": "pve", "thinpool": "data"},
        {"storage": "t2", "type": "lvmthin", "vgname": "pve", "thinpool": "data"},
    ]));
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &same, &BTreeMap::new());
    assert_eq!(n_fail(&o), 1, "{:?}", o.checks);
    let other = conf(json!([
        {"storage": "t1", "type": "lvmthin", "vgname": "pve", "thinpool": "data"},
        {"storage": "t2", "type": "lvmthin", "vgname": "pve", "thinpool": "more"},
    ]));
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &other, &BTreeMap::new());
    assert_eq!(n_fail(&o), 0, "{:?}", o.checks);
    // Directories: the same path, or the same free space (whatever the
    // totals), are one pool; a different free figure is not.
    let d = |name: &str, total: u64, avail: u64| json!({"storage": name, "type": "dir", "content": "images", "active": 1, "enabled": 1, "avail": avail, "total": total});
    let tgt = Ok(storages(json!([
        d("d1", 500 * GIB, 130 * GIB),
        d("d2", 500 * GIB, 130 * GIB)
    ])));
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &noconf(), &BTreeMap::new());
    assert_eq!(n_fail(&o), 1, "{:?}", o.checks);
    let tgt = Ok(storages(json!([
        d("d1", 500 * GIB, 130 * GIB),
        d("d2", 800 * GIB, 400 * GIB)
    ])));
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &noconf(), &BTreeMap::new());
    assert_eq!(n_fail(&o), 0, "{:?}", o.checks);
    // The default ZFS layout: `local` (a dir on a dataset of rpool) and
    // `local-zfs` (rpool/data) share rpool's free space, each with its own
    // total. They are one pool, so 120 GiB of disks do not fit 130 free.
    let tgt = Ok(storages(json!([
        {"storage": "local", "type": "dir", "content": "images", "active": 1, "enabled": 1, "avail": 130 * GIB, "total": 140 * GIB},
        {"storage": "local-zfs", "type": "zfspool", "content": "images", "active": 1, "enabled": 1, "avail": 130 * GIB, "total": 480 * GIB},
    ])));
    let zconf = conf(json!([
        {"storage": "local", "type": "dir", "path": "/var/lib/vz"},
        {"storage": "local-zfs", "type": "zfspool", "pool": "rpool/data"},
    ]));
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &zconf, &BTreeMap::new());
    assert_eq!(n_fail(&o), 1, "{:?}", o.checks);
    // The same dir next to a zpool with other free space is independent.
    let tgt = Ok(storages(json!([
        {"storage": "local", "type": "dir", "content": "images", "active": 1, "enabled": 1, "avail": 130 * GIB, "total": 140 * GIB},
        {"storage": "local-zfs", "type": "zfspool", "content": "images", "active": 1, "enabled": 1, "avail": 300 * GIB, "total": 480 * GIB},
    ])));
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &zconf, &BTreeMap::new());
    assert_eq!(n_fail(&o), 0, "{:?}", o.checks);
    let tgt = Ok(storages(json!([
        d("d1", 500 * GIB, 130 * GIB),
        d("d2", 800 * GIB, 130 * GIB)
    ])));
    let samepath = conf(json!([
        {"storage": "d1", "type": "dir", "path": "/mnt/x"},
        {"storage": "d2", "type": "dir", "path": "/mnt/x/"},
    ]));
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &samepath, &BTreeMap::new());
    assert_eq!(n_fail(&o), 1, "{:?}", o.checks);
    // An unreadable config says what it assumed.
    let o = storage::plan(
        GuestKind::Qemu,
        &vol_layout(&[("scsi0", "a", Some(GIB))]),
        &src,
        &tgt,
        &Err("HTTP 403".into()),
        &BTreeMap::new(),
    );
    assert!(named(&o.checks, "storage:a")
        .reason
        .contains("config could not be read"));
}

#[test]
fn the_two_refusal_reasons_say_what_pve_does() {
    let l = volumes::layout(
        GuestKind::Qemu,
        &obj(json!({
            "vmstate": "local:101/vm-101-state.raw",
            "ide2": "nas:iso/debian.iso,media=cdrom",
        })),
    );
    let vm = l
        .refused
        .iter()
        .find(|r| r.key == "vmstate")
        .expect("vmstate");
    assert!(vm.reason.contains("lock: suspended"), "{}", vm.reason);
    let iso = l.refused.iter().find(|r| r.key == "ide2").expect("ide2");
    assert!(
        !iso.reason.contains("local ones") && iso.reason.contains("whatever storage"),
        "{}",
        iso.reason
    );
}

#[test]
fn a_volume_another_guest_owns_is_refused() {
    let mut l = volumes::layout(
        GuestKind::Qemu,
        &obj(json!({
            "scsi0": "local:101/vm-101-disk-0.qcow2,size=8G",
            "scsi1": "local-lvm:vm-200-disk-0,size=8G",
            "scsi2": "local:200/vm-200-disk-1.qcow2,size=8G",
            "ide2": "local:101/vm-101-cloudinit.qcow2,media=cdrom",
        })),
    );
    volumes::refuse_foreign(&mut l, 101);
    let keys: Vec<&str> = l.volumes.iter().map(|v| v.key.as_str()).collect();
    assert_eq!(keys, ["ide2", "scsi0"]);
    let refused: Vec<&str> = l.refused.iter().map(|r| r.key.as_str()).collect();
    assert_eq!(refused, ["scsi1", "scsi2"]);
    assert!(l.refused[0].reason.contains("200") && !l.refused[0].fix.is_empty());
    assert_eq!(volumes::owner_of("subvol-102-disk-0"), Some(102));
    assert_eq!(volumes::owner_of("iso/debian.iso"), None);
}

#[test]
fn base_volumes_are_told_from_linked_clones() {
    assert!(volumes::is_base("local-lvm:base-100-disk-0"));
    assert!(volumes::is_base("local:100/base-100-disk-0.qcow2"));
    assert!(volumes::is_base("local-zfs:basevol-100-disk-0"));
    assert!(!volumes::is_base("local-zfs:base-100-disk-0/vm-101-disk-0"));
    assert!(!volumes::is_base("local-lvm:vm-100-disk-0"));
    // A directory storage's base is not a linked clone.
    let l = volumes::layout(
        GuestKind::Qemu,
        &obj(json!({"scsi0": "local:100/base-100-disk-0.qcow2,size=8G"})),
    );
    assert!(l.refused.is_empty() && l.volumes.len() == 1);
}

#[test]
fn a_directory_linked_clone_is_refused_and_a_plain_base_is_not() {
    // A clone of a qcow2 template on a directory storage.
    let l = volumes::layout(
        GuestKind::Qemu,
        &obj(json!({
            "scsi0": "local:100/base-100-disk-0.qcow2/101/vm-101-disk-0.qcow2,size=8G",
            "scsi1": "local:101/base-101-disk-1.qcow2,size=8G",
        })),
    );
    let refused: Vec<&str> = l.refused.iter().map(|r| r.key.as_str()).collect();
    assert_eq!(refused, ["scsi0"], "{l:?}");
    assert!(l.refused[0].reason.contains("linked clone"));
    let keys: Vec<&str> = l.volumes.iter().map(|v| v.key.as_str()).collect();
    assert_eq!(keys, ["scsi1"]);
    // A plain base volume named like a base is a volume, not a clone.
    let l = volumes::layout(
        GuestKind::Qemu,
        &obj(json!({"scsi0": "local:base-100-disk-0.qcow2,size=8G"})),
    );
    assert!(l.refused.is_empty() && l.volumes.len() == 1, "{l:?}");
    // A container's clone on a directory storage.
    let l = volumes::layout(
        GuestKind::Lxc,
        &obj(
            json!({"rootfs": "local:100/basevol-100-disk-0.subvol/101/subvol-101-disk-0.subvol,size=8G"}),
        ),
    );
    assert_eq!(l.refused.len(), 1, "{l:?}");
}

#[tokio::test]
async fn a_template_base_still_used_by_linked_clones_is_refused() {
    let (mut src, tgt) = qemu_world();
    let cfg = json!({
        "name": "tpl", "template": 1, "memory": "1024",
        "scsi0": "local:101/base-101-disk-0.qcow2,size=8G",
        "net0": "virtio=02:00:00:00:00:01,bridge=vmbr0",
    });
    src.insert("/nodes/node1/qemu/101/config".into(), cfg.clone());
    let clone_list = json!([
        {"volid": "local:101/base-101-disk-0.qcow2", "size": 8 * GIB},
        {"volid": "local:101/base-101-disk-0.qcow2/105/vm-105-disk-0.qcow2", "size": 8 * GIB},
    ]);
    src.insert("/nodes/node1/storage/local/content".into(), clone_list);
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let g = guest(GuestKind::Qemu, 101, cfg.clone());
    let r = run(&a, &b, &g, &[]).await;
    let c = named(&r.checks, "volume:scsi0");
    assert_eq!(c.status, Status::Fail, "{c:?}");
    assert!(c.reason.contains("vm-105-disk-0"), "{c:?}");
    // No clone listed: nothing to say. Unreadable: a failed check.
    src.insert(
        "/nodes/node1/storage/local/content".into(),
        json!([{"volid": "local:101/base-101-disk-0.qcow2", "size": 8 * GIB}]),
    );
    let (a, _) = endpoint("a", &src, true);
    assert!(!run(&a, &b, &g, &[])
        .await
        .checks
        .iter()
        .any(|c| c.name == "volume:scsi0"));
    src.remove("/nodes/node1/storage/local/content");
    let (a, _) = endpoint("a", &src, true);
    let c = named(&run(&a, &b, &g, &[]).await.checks, "volume:scsi0").clone();
    assert_eq!(c.status, Status::Fail);
}

#[test]
fn privileges_are_derived_from_the_keys_the_config_has() {
    use crate::perms::required;
    let cfg = obj(json!({
        "name": "x", "memory": "1024", "cores": 2, "startup": "order=1",
        "scsi0": "local:101/vm-101-disk-0.qcow2,size=8G",
        "ide2": "none,media=cdrom",
        "net0": "virtio=02:00:00:00:00:01,bridge=vmbr0",
        "cpu": "custom-mine", "tags": "a;b",
        "hostpci0": "mapping=gpu", "usb0": "mapping=key", "serial0": "socket",
        "nameserver": "192.0.2.1",
    }));
    let r = required(GuestKind::Qemu, 101, &cfg, &["description".to_string()]);
    assert!(r.root_only.is_empty(), "{:?}", r.root_only);
    let has = |path: &str, p: &str| r.wants.iter().any(|w| w.path == path && w.privilege == p);
    for (path, p) in [
        ("/vms/101", "VM.Config.Options"),
        ("/vms/101", "VM.Config.Memory"),
        ("/vms/101", "VM.Config.CPU"),
        ("/vms/101", "VM.Config.Disk"),
        ("/vms/101", "VM.Config.CDROM"),
        ("/vms/101", "VM.Config.Network"),
        ("/vms/101", "VM.Config.HWType"),
        ("/vms/101", "VM.Config.Cloudinit|VM.Config.Network"),
        ("/", "Sys.Modify"),
        ("/mapping/cpu/mine", "Mapping.Use"),
        ("/mapping/pci/gpu", "Mapping.Use"),
        ("/mapping/usb/key", "Mapping.Use"),
    ] {
        assert!(has(path, p), "{path} {p}: {:?}", r.wants);
    }
    // Not derived: a superset. No Cloudinit-only, PowerMgmt or Sys.Modify
    // beyond `startup`'s.
    assert!(!has("/vms/101", "VM.Config.Cloudinit"));
    assert!(!has("/vms/101", "VM.PowerMgmt"));

    // The smallest guest costs the smallest set.
    let tiny = required(GuestKind::Qemu, 101, &obj(json!({"memory": "512"})), &[]);
    assert_eq!(tiny.wants.len(), 1);
    assert_eq!(tiny.wants[0].privilege, "VM.Config.Memory");

    // Root-only: args and hookscript (named only in `omitted`), a host PCI
    // or USB device, a real serial port, an unknown key.
    let cfg = obj(json!({
        "hostpci0": "0000:01:00.0", "usb1": "1-2", "serial0": "/dev/ttyS0", "affinity": "0",
    }));
    let omitted: Vec<String> = ["args", "hookscript", "(unrecognised)"]
        .map(String::from)
        .to_vec();
    let r = required(GuestKind::Qemu, 101, &cfg, &omitted);
    let keys: Vec<&str> = r.root_only.iter().map(|x| x.key.as_str()).collect();
    for k in [
        "hostpci0",
        "usb1",
        "serial0",
        "affinity",
        "args",
        "hookscript",
        "(unrecognised)",
    ] {
        assert!(keys.contains(&k), "{k}: {keys:?}");
    }
    // A spice USB device is not a host device.
    let r = required(GuestKind::Qemu, 101, &obj(json!({"usb0": "spice"})), &[]);
    assert!(r.root_only.is_empty());
}

#[test]
fn container_privileges_and_root_only_keys() {
    use crate::perms::required;
    let cfg = obj(json!({
        "unprivileged": "1", "arch": "amd64", "hostname": "h", "memory": 512, "swap": 0,
        "cores": 1, "rootfs": "local:102/vm-102-disk-0.raw,size=8G",
        "mp0": "local:102/vm-102-disk-1.raw,mp=/d,size=1G",
        "net0": "name=eth0,bridge=vmbr0", "features": "nesting=1", "onboot": "1",
    }));
    let r = required(GuestKind::Lxc, 102, &cfg, &[]);
    assert!(r.root_only.is_empty(), "{:?}", r.root_only);
    assert!(!r.wants.iter().any(|w| w.privilege == "Sys.Modify"));
    for p in [
        "VM.Config.CPU",
        "VM.Config.Memory",
        "VM.Config.Disk",
        "VM.Config.Network",
        "VM.Config.Options",
        "VM.Allocate",
    ] {
        assert!(r.wants.iter().any(|w| w.privilege == p), "{p}");
    }
    // A privileged one adds Sys.Modify; bind, device, dev, hookscript and
    // other features are root's alone.
    let cfg = obj(json!({
        "arch": "amd64", "rootfs": "local:102/vm-102-disk-0.raw,size=8G",
        "mp0": "/srv/x,mp=/x,shared=1", "mp1": "/dev/sdb,mp=/y", "dev0": "/dev/fuse",
        "features": "fuse=1,nesting=1",
    }));
    let r = required(GuestKind::Lxc, 102, &cfg, &["hookscript".to_string()]);
    assert!(r
        .wants
        .iter()
        .any(|w| w.privilege == "Sys.Modify" && w.path == "/"));
    let keys: Vec<&str> = r.root_only.iter().map(|x| x.key.as_str()).collect();
    for k in ["mp0", "mp1", "dev0", "features", "hookscript"] {
        assert!(keys.contains(&k), "{k}: {keys:?}");
    }
}

#[test]
fn a_bare_hwrng_source_needs_the_mapping() {
    use crate::perms::required;
    for v in ["/dev/hwrng", "source=/dev/hwrng,max_bytes=1024"] {
        let r = required(GuestKind::Qemu, 101, &obj(json!({"rng0": v})), &[]);
        assert!(
            r.wants
                .iter()
                .any(|w| w.path == "/mapping/hwrng" && w.privilege == "Mapping.Use"),
            "{v}: {:?}",
            r.wants
        );
    }
    let r = required(
        GuestKind::Qemu,
        101,
        &obj(json!({"rng0": "/dev/urandom"})),
        &[],
    );
    assert!(!r.wants.iter().any(|w| w.path == "/mapping/hwrng"));
}

#[tokio::test]
async fn an_unknown_qemu_key_blames_the_allowlist_and_says_what_to_do() {
    let (mut src, tgt) = qemu_world();
    let mut cfg = qemu_cfg();
    cfg["zz-future"] = json!("1");
    src.insert("/nodes/node1/qemu/101/config".into(), cfg.clone());
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, qemu_cfg()), &[]).await;
    let c = named(&r.checks, "config:(unrecognised)");
    assert_eq!(c.status, Status::Fail);
    assert!(c.reason.contains("allowlist"), "{c:?}");
    let fix = c.fix.as_deref().unwrap_or_default();
    assert!(fix.contains("update Concord"), "{fix}");
    assert!(!format!("{c:?}").contains("zz-future"));
    assert!(!c.reason.contains("no token can move"), "{c:?}");
}

/// A world whose source guest has a `cicustom` and `vmstatestorage`.
fn snippet_world(snippets_on_target: bool) -> (Paths, Paths, Value) {
    let (mut src, mut tgt) = qemu_world();
    let mut cfg = qemu_cfg();
    cfg["cicustom"] = json!("user=local:snippets/u.yaml");
    src.insert("/nodes/node1/qemu/101/config".into(), cfg.clone());
    tgt.insert(
        "/nodes/node1/storage".into(),
        json!([dir(
            "local",
            500 * GIB,
            if snippets_on_target {
                "images,rootdir,snippets"
            } else {
                "images,rootdir"
            },
            false
        )]),
    );
    // The token is the documented one (AllocateSpace, no Allocate): PVE answers
    // 200 with the snippets filtered out of the listing.
    set_snippet_listing(&mut tgt, true);
    (src, tgt, cfg)
}

/// The target's snippet listing as PVE serves it (Content.pm:170-177,
/// Storage.pm:630, 647-653): the file is listed only to a token holding
/// Datastore.Allocate on the storage, and everyone else gets a 200 without it.
/// Re-run after changing the permissions.
fn set_snippet_listing(tgt: &mut Paths, file_on_disk: bool) {
    let allocate = tgt["/access/permissions"]["/storage/local"]
        .get("Datastore.Allocate")
        .is_some();
    let listed = if file_on_disk && allocate {
        json!([{"volid": "local:snippets/u.yaml", "size": 10, "format": "snippet", "content": "snippets"}])
    } else {
        json!([])
    };
    tgt.insert("/nodes/node1/storage/local/content".into(), listed);
}

#[tokio::test]
async fn cicustom_needs_a_snippet_storage_and_allocate_space_on_the_target() {
    // Storage takes snippets and the token may allocate: the file cannot be
    // confirmed with this token, so the check warns (the move itself is not blocked).
    let (src, tgt, cfg) = snippet_world(true);
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let g = guest(GuestKind::Qemu, 101, cfg);
    let r = run(&a, &b, &g, &[]).await;
    assert_eq!(named(&r.checks, "cicustom").status, Status::Warn, "{r:?}");
    assert_eq!(named(&r.checks, "token:target").status, Status::Pass);
    // The storage has no snippets content.
    let (src, tgt, _) = snippet_world(false);
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let c = named(&run(&a, &b, &g, &[]).await.checks, "cicustom").clone();
    assert_eq!(c.status, Status::Fail);
    assert!(c.reason.contains("snippets"), "{c:?}");
    // The storage does not exist on the target.
    let (mut src, tgt, mut cfg) = snippet_world(true);
    cfg["cicustom"] = json!("user=gone:snippets/u.yaml");
    src.insert("/nodes/node1/qemu/101/config".into(), cfg);
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let c = named(&run(&a, &b, &g, &[]).await.checks, "cicustom").clone();
    assert!(
        c.status == Status::Fail && c.reason.contains("no storage gone"),
        "{c:?}"
    );
    // The token lacks Datastore.AllocateSpace on it.
    let (src, mut tgt, _) = snippet_world(true);
    let mut perms = healthy_permissions();
    perms["/storage/local"] = json!({});
    tgt.insert("/access/permissions".into(), perms);
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &g, &[]).await;
    let c = named(&r.checks, "token:target");
    assert!(
        c.status == Status::Fail
            && c.reason
                .contains("Datastore.AllocateSpace or Datastore.Allocate on /storage/local"),
        "{c:?}"
    );
    // Without Datastore.Allocate the listing is filtered, so the file cannot be
    // confirmed: a warning that names it, never a failure and never a pass.
    let (src, tgt, _) = snippet_world(true);
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let c = named(&run(&a, &b, &g, &[]).await.checks, "cicustom").clone();
    let fix = c.fix.as_deref().unwrap_or_default();
    assert!(
        c.status == Status::Warn
            && c.reason.contains("local:snippets/u.yaml")
            && c.reason.contains("could not be checked")
            && c.reason.contains("neither of Concord's documented roles")
            && !c.reason.contains("could not be read")
            && fix.contains("before the guest's next start")
            && !fix.contains("Datastore.Audit"),
        "{c:?}"
    );
    // A token that holds Datastore.Allocate sees the file: a pass.
    let (src, mut tgt, _) = snippet_world(true);
    tgt.get_mut("/access/permissions").unwrap()["/storage/local"]["Datastore.Allocate"] = json!(1);
    set_snippet_listing(&mut tgt, true);
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let c = named(&run(&a, &b, &g, &[]).await.checks, "cicustom").clone();
    assert_eq!(c.status, Status::Pass, "{c:?}");
    // The same token with the file really gone: not confirmed, so a warning.
    tgt.get_mut("/access/permissions").unwrap()["/storage/local"]["Datastore.Allocate"] = json!(1);
    set_snippet_listing(&mut tgt, false);
    let (b, _) = endpoint("b", &tgt, true);
    let c = named(&run(&a, &b, &g, &[]).await.checks, "cicustom").clone();
    assert_eq!(c.status, Status::Warn, "{c:?}");
    // The listing cannot be read at all: still a warning, but it says so and
    // carries the error instead of the filtering reason.
    let (src, mut tgt, _) = snippet_world(true);
    tgt.remove("/nodes/node1/storage/local/content");
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let c = named(&run(&a, &b, &g, &[]).await.checks, "cicustom").clone();
    assert!(
        c.status == Status::Warn
            && c.reason.contains("local:snippets/u.yaml")
            && c.reason.contains("could not be read: local:")
            && c.reason.contains("/nodes/node1/storage/local/content"),
        "{c:?}"
    );
    // Neither token can read the source's config again: a failed check, not a pass.
    let (mut src, tgt, _) = snippet_world(true);
    src.remove("/nodes/node1/qemu/101/config");
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let mut g2 = g.clone();
    g2.config_omitted = vec!["cicustom".into()];
    let c = named(&run(&a, &b, &g2, &[]).await.checks, "cicustom").clone();
    assert_eq!(c.status, Status::Fail, "{c:?}");
    assert!(
        c.fix
            .as_deref()
            .unwrap_or_default()
            .contains("inventory token VM.Audit"),
        "{c:?}"
    );
}

#[tokio::test]
async fn cicustom_reads_the_config_with_the_inventory_token_not_the_migration_token() {
    // The migration token (VM.Migrate only) cannot read the config; the
    // inventory token can: a pass.
    let (src, tgt, cfg) = snippet_world(true);
    let g = guest(GuestKind::Qemu, 101, cfg);
    let (mut a, _) = endpoint("a", &src, true);
    let mut migrate_only = Paths::new();
    migrate_only.insert("/access/permissions".into(), healthy_permissions());
    a.migrate = Ok(mock(&migrate_only));
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &g, &[]).await;
    assert_eq!(named(&r.checks, "cicustom").status, Status::Warn, "{r:?}");
    // The other way round (the inventory token cannot, the migration token can):
    // the fallback reads it.
    let (mut src, tgt, cfg) = snippet_world(true);
    let with_cfg = src.remove("/nodes/node1/qemu/101/config").unwrap();
    let (mut a, _) = endpoint("a", &src, true);
    let mut full = src.clone();
    full.insert("/nodes/node1/qemu/101/config".into(), with_cfg);
    a.migrate = Ok(mock(&full));
    let (b, _) = endpoint("b", &tgt, true);
    let mut g = guest(GuestKind::Qemu, 101, cfg);
    g.config_omitted = vec!["cicustom".into()];
    let r = run(&a, &b, &g, &[]).await;
    assert_eq!(named(&r.checks, "cicustom").status, Status::Warn, "{r:?}");
}

#[test]
fn vmstatestorage_needs_allocate_space_on_that_storage() {
    use crate::perms::required;
    let r = required(
        GuestKind::Qemu,
        101,
        &obj(json!({"vmstatestorage": "fast"})),
        &[],
    );
    assert!(r
        .wants
        .iter()
        .any(|w| w.path == "/storage/fast" && w.privilege == "Datastore.AllocateSpace"));
}

#[test]
fn the_allowed_tags_rules_decide_as_pve_does() {
    use crate::checks::tags;
    let t = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let st = |o: Value, l: &[&str]| tags(&t(l), &Ok(o)).status;
    // `user-allow` absent or free: only registered tags fail.
    assert_eq!(st(json!({}), &["a"]), Status::Pass);
    assert_eq!(
        st(json!({"user-tag-access": {"user-allow": "free"}}), &["a"]),
        Status::Pass
    );
    assert_eq!(
        st(json!({"registered-tags": ["b"]}), &["a", "b"]),
        Status::Fail
    );
    let c = tags(&t(&["b"]), &Ok(json!({"registered-tags": "x;b"})));
    assert!(c.reason.contains("`b`"), "{c:?}");
    // list: pass only when every tag is listed.
    let list = |l: &str| json!({"user-tag-access": {"user-allow": "list", "user-allow-list": l}});
    assert_eq!(st(list("a;b"), &["a", "b"]), Status::Pass);
    assert_eq!(st(list("a"), &["a", "b"]), Status::Fail);
    let as_array = json!({"user-tag-access": {"user-allow": "list", "user-allow-list": ["a"]}});
    assert_eq!(st(as_array, &["a"]), Status::Pass);
    // existing: without `allowed-tags` it depends on other guests, so a
    // warning; with it, PVE's own set decides; none fails.
    let ex = json!({"user-tag-access": {"user-allow": "existing"}});
    assert_eq!(st(ex, &["a"]), Status::Warn);
    let ex = |a: Value| json!({"user-tag-access": {"user-allow": "existing"}, "allowed-tags": a});
    assert_eq!(st(ex(json!(["a", "b"])), &["a"]), Status::Pass);
    assert_eq!(st(ex(json!(["b"])), &["a"]), Status::Fail);
    assert_eq!(
        st(json!({"user-tag-access": {"user-allow": "none"}}), &["a"]),
        Status::Fail
    );
    // The stored property-string form reads the same.
    assert_eq!(
        st(
            json!({"user-tag-access": "user-allow=list,user-allow-list=a"}),
            &["b"]
        ),
        Status::Fail
    );
    // Unreadable options: a warning.
    assert_eq!(tags(&t(&["a"]), &Err("403".into())).status, Status::Warn);
}

#[tokio::test]
async fn a_tagged_guest_reads_the_targets_tag_rules_unless_the_token_has_sys_modify() {
    let (mut src, mut tgt) = qemu_world();
    let mut cfg = qemu_cfg();
    cfg["tags"] = json!("prod;web");
    src.insert("/nodes/node1/qemu/101/config".into(), cfg.clone());
    let g = guest(GuestKind::Qemu, 101, cfg);
    tgt.insert(
        "/cluster/options".into(),
        json!({"registered-tags": ["prod"]}),
    );
    let (a, _) = endpoint("a", &src, true);
    // With Sys.Modify on /, the rules do not apply.
    let (b, _) = endpoint("b", &tgt, true);
    assert!(!run(&a, &b, &g, &[])
        .await
        .checks
        .iter()
        .any(|c| c.name == "tags"));
    // Without it, a registered tag fails.
    let mut perms = healthy_permissions();
    perms["/"] = json!({"Sys.Incoming": 1, "Sys.Audit": 1});
    tgt.insert("/access/permissions".into(), perms);
    let (b, _) = endpoint("b", &tgt, true);
    let c = named(&run(&a, &b, &g, &[]).await.checks, "tags").clone();
    assert!(
        c.status == Status::Fail && c.reason.contains("`prod`"),
        "{c:?}"
    );
    // Unreadable options: a warning.
    tgt.remove("/cluster/options");
    let (b, _) = endpoint("b", &tgt, true);
    let c = named(&run(&a, &b, &g, &[]).await.checks, "tags").clone();
    assert_eq!(c.status, Status::Warn, "{c:?}");
}

// The engine's tests build on the worlds above.
#[path = "engine_tests.rs"]
mod engine;
