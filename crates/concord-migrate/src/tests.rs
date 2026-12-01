//! Per-check unit tests on direct inputs, and whole preflights over the
//! captured fixtures (`concord-pve/tests/fixtures`) with a mock PVE.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use concord_core::agent::{CpuFacts, HostFacts, NicFacts, PathCheck, Pressure};
use concord_core::GuestKind;
use concord_inventory::Guest;
use concord_placement::{Occupancy, Rule, RuleKind, Source};
use concord_pve::{FixtureSet, Method, MockPve, NodeStatusInfo, PveApi, PveError, StorageInfo};
use serde_json::{json, Map, Value};

use crate::checks::{self, Need};
use crate::gather::{AgentFault, Content, Endpoint, GuestState, HostAgent, Machine, Side};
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
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &BTreeMap::new());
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
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tight, &BTreeMap::new());
    let c = named(&o.checks, "storage:local");
    assert_eq!(c.status, Status::Fail);
    assert!(c.reason.contains("110.0 GiB") && c.fix.is_some(), "{c:?}");
    assert_eq!(o.pairs[0].target, None);
    let enough = Ok(storages(json!([dir("t", 111 * GIB, "images", false)])));
    let o = storage::plan(GuestKind::Qemu, &l, &src, &enough, &BTreeMap::new());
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
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &BTreeMap::new());
    let n_fail = o.checks.iter().filter(|c| c.status == Status::Fail).count();
    assert_eq!(n_fail, 1, "{:?}", o.checks);
}

#[test]
fn a_disk_on_shared_storage_needs_a_target_local_store() {
    let src = Ok(storages(json!([dir("nas", GIB * 500, "images", true)])));
    let l = vol_layout(&[("scsi0", "nas", Some(10 * GIB))]);
    // The target has only shared storage that takes images.
    let only_shared = Ok(storages(json!([dir("nas", GIB * 500, "images", true)])));
    let o = storage::plan(GuestKind::Qemu, &l, &src, &only_shared, &BTreeMap::new());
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
    let o = storage::plan(GuestKind::Qemu, &l, &src, &with_local, &BTreeMap::new());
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
    let o = storage::plan(GuestKind::Lxc, &l, &src, &wrong, &BTreeMap::new());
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
    let o = storage::plan(GuestKind::Lxc, &l, &src, &tgt, &BTreeMap::new());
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
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &contents);
    assert_eq!(o.volumes[0].bytes, Some(20 * GIB));
    assert!(
        o.checks.iter().all(|c| c.status == Status::Pass),
        "{:?}",
        o.checks
    );
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &BTreeMap::new());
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
    let o = storage::plan(GuestKind::Qemu, &l, &src, &tgt, &BTreeMap::new());
    assert!(named(&o.checks, "storage:thin")
        .reason
        .contains("provisioned"));
    // 150 GiB provisioned needs 165 free, whatever the pool has in use.
    let small = Ok(storages(
        json!([{"storage": "thin", "type": "lvmthin", "content": "images", "active": 1, "enabled": 1, "avail": 160 * GIB}]),
    ));
    let o = storage::plan(GuestKind::Qemu, &l, &src, &small, &BTreeMap::new());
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
            privilege: "Sys.Incoming",
            what: "x",
            held: Ok(true),
        },
        Need {
            path: "/vms/101".into(),
            privilege: "VM.Allocate",
            what: "y",
            held: Ok(false),
        },
        Need {
            path: "/storage/local".into(),
            privilege: "Datastore.AllocateSpace",
            what: "z",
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
        privilege: "Sys.Incoming",
        what: "x",
        held: Err("HTTP 401".into()),
    }];
    assert!(checks::privileges("t", "target", &unread, &Ok(()))
        .reason
        .contains("401"));
    let adv = checks::advisory(
        "n",
        "target",
        &[Need {
            path: "/sdn/zones/zone1/vnet1".into(),
            privilege: "SDN.Use",
            what: "x",
            held: Ok(false),
        }],
    );
    assert_eq!(adv.status, Status::Warn);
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
    p.insert(
        "/access/permissions".into(),
        json!({
            "/": {"Sys.Incoming": 1},
            "/vms/101": {"VM.Migrate": 1, "VM.Allocate": 1},
            "/vms/103": {"VM.Migrate": 1, "VM.Allocate": 1},
            "/storage/local": {"Datastore.AllocateSpace": 1},
            "/storage/storage1": {"Datastore.AllocateSpace": 1},
        }),
    );
    p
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
        lxc_keys: vec![],
        ha: false,
        replicated: false,
        detail_error: None,
    }
}

struct Fake {
    report: Result<HostFacts, String>,
    path: Result<PathCheck, AgentFault>,
}

#[async_trait]
impl HostAgent for Fake {
    async fn host_report(&self) -> Result<HostFacts, String> {
        self.report.clone()
    }
    async fn path_check(&self, _: u32, _: u16) -> Result<PathCheck, AgentFault> {
        self.path.clone()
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
    preflight(&Request {
        source: a,
        target: b,
        guest: g,
        user_rules: rules,
        occupancy: &Occupancy::new(),
        target_flag: None,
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
            && paths.contains(&"/storage/local".to_string()),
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
    tgt.insert("/access/permissions".into(), json!({"/": {"Sys.Audit": 1}}));
    let (a, _) = endpoint("a", &src, true);
    let (b, _) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, qemu_cfg()), &[]).await;
    let c = named(&r.checks, "token:target");
    assert_eq!(c.status, Status::Fail);
    for want in [
        "Sys.Incoming on /",
        "VM.Allocate on /vms/101",
        "Datastore.AllocateSpace on /storage/local",
    ] {
        assert!(c.reason.contains(want), "{want}: {c:?}");
    }
    // A plain bridge has no SDN check; an SDN vnet is asked in its own zone.
    assert!(r.checks.iter().all(|c| c.name != "token:target-network"));
    tgt.insert(
        "/nodes/node1/network".into(),
        json!([{"iface": "vmbr0", "type": "vnet", "active": 1}]),
    );
    tgt.insert("/cluster/sdn/vnets/vmbr0".into(), json!({"zone": "zone1"}));
    let (b, b_mock) = endpoint("b", &tgt, true);
    let r = run(&a, &b, &guest(GuestKind::Qemu, 101, qemu_cfg()), &[]).await;
    let c = named(&r.checks, "token:target-network");
    assert_eq!(c.status, Status::Warn);
    assert!(
        c.reason.contains("SDN.Use on /sdn/zones/zone1/vmbr0"),
        "{c:?}"
    );
    assert!(b_mock
        .calls()
        .iter()
        .any(|c| c.path == "/access/permissions" && c.params[0].1 == "/sdn/zones/zone1/vmbr0"));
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
        "hostname": "guest-103", "memory": 3072, "arch": "amd64",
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
async fn a_container_restarts_and_binds_need_the_target_agent() {
    let mut src = healthy("9.2.28", "192.0.2.1");
    let cfg = json!({
        "hostname": "guest-103", "memory": 3072, "arch": "amd64",
        "rootfs": "local:103/vm-103-disk-0.raw,size=48G",
        "mp0": "/srv/shared,mp=/shared,shared=1",
        "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
    });
    src.insert("/nodes/node1/lxc/103/config".into(), cfg.clone());
    let tgt = healthy("9.2.21", "192.0.2.2");
    let (a, _) = endpoint("a", &src, true);
    let (mut b, _) = endpoint("b", &tgt, true);
    let g = guest(GuestKind::Lxc, 103, cfg);

    // No agent on the target: refused with a reason.
    let r = run(&a, &b, &g, &[]).await;
    assert_eq!(r.plan.mode, Some(Mode::Restart));
    assert!(r.plan.mode_reason.contains("no live migration"));
    assert_eq!(named(&r.checks, "bind:mp0").status, Status::Fail);

    let pc = |exists| PathCheck {
        exists,
        path: "/srv/shared".into(),
        is_dir: true,
        fs_type: Some("ext4".into()),
    };
    for (path, want) in [
        (Ok(pc(true)), Status::Pass),
        (Ok(pc(false)), Status::Fail),
        (Err(AgentFault::NotUsable("a symlink".into())), Status::Fail),
        (Err(AgentFault::Unknown("no guest".into())), Status::Warn),
        (Err(AgentFault::Failed("refused".into())), Status::Fail),
    ] {
        b.agent = Some(Arc::new(Fake {
            report: Err("-".into()),
            path: path.clone(),
        }));
        let r = run(&a, &b, &g, &[]).await;
        let c = named(&r.checks, "bind:mp0");
        assert_eq!(c.status, want, "{path:?} -> {c:?}");
        assert!(!c.reason.is_empty());
    }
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
