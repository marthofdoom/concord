//! The refusals are the feature: each class has a test, and the guard is
//! shown not to call the wrapped client when it refuses.

use std::collections::HashSet;

use concord_pve::{Method, MockPve, PveApi, PveError};
use serde_json::json;

use crate::{Confined, HarnessConfig, Refusal, Scope};

fn scope() -> Scope {
    Scope {
        nodes: ["node1".to_string()].into(),
        vmids: 9180..=9189,
        storages: ["scratch".to_string()].into(),
        pool: "concord-scratch".into(),
        prefix: "concord-it-".into(),
    }
}

fn p(kv: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
    kv.iter().map(|(k, v)| (*k, v.to_string())).collect()
}

fn check(m: Method, path: &str, kv: &[(&'static str, &str)]) -> Result<(), Refusal> {
    scope().check(m, path, &p(kv), &HashSet::new())
}

fn refused(m: Method, path: &str, kv: &[(&'static str, &str)]) -> Refusal {
    match check(m, path, kv) {
        Err(r) => r,
        Ok(()) => panic!("{} {path} {kv:?} was allowed", m.as_str()),
    }
}

const CT: &str = "scratch:vztmpl/alpine.tar.xz";

#[test]
fn reads_pass_anywhere() {
    for path in [
        "/version",
        "/nodes/other/lxc/100/status/current",
        "/cluster/resources",
    ] {
        check(Method::Get, path, &[]).unwrap();
    }
}

#[test]
fn malformed_paths_are_refused_even_for_reads() {
    for path in [
        "nodes/node1/lxc",
        "/",
        "/nodes//lxc",
        "/nodes/node1/lxc/",
        "/nodes/node1/../../access/users",
        "/nodes/node1/%2e%2E/x",
        "/nodes/node1/lxc/9180%2F..%2F9112/status/stop",
        "/nodes/node1/lxc/%25391%38%30/status/stop",
        "/nodes/node1/lxc/9180?x=1",
        "/nodes/node1/lxc/9180%3Fx",
        "/nodes/node1\\lxc",
        "/nodes/node1/lxc/9180%00",
        "/nodes/node1/lxc/%ff",
    ] {
        assert!(
            matches!(
                check(Method::Get, path, &[]),
                Err(Refusal::MalformedPath(_))
            ),
            "{path}"
        );
        assert!(check(Method::Post, path, &[]).is_err(), "{path}");
    }
}

#[test]
fn guest_power_in_range_is_allowed() {
    for verb in ["start", "stop", "shutdown"] {
        check(
            Method::Post,
            &format!("/nodes/node1/lxc/9180/status/{verb}"),
            &[],
        )
        .unwrap();
    }
    // Encoded but equivalent: decoded once, then compared.
    check(
        Method::Post,
        "/nodes/node%31/lxc/%39%31%38%30/status/stop",
        &[],
    )
    .unwrap();
    check(Method::Delete, "/nodes/node1/lxc/9189", &[("purge", "1")]).unwrap();
}

#[test]
fn out_of_range_vmid_is_refused() {
    for path in [
        "/nodes/node1/lxc/9112/status/stop",
        "/nodes/node1/qemu/9111/status/stop",
        "/nodes/node1/lxc/9179/status/stop",
        "/nodes/node1/lxc/9190/status/stop",
        "/nodes/node1/lxc/09180/status/stop",
        "/nodes/node1/lxc/+9180/status/stop",
        "/nodes/node1/lxc/91800/status/stop",
        "/nodes/node1/lxc/abc/status/stop",
    ] {
        assert!(
            matches!(
                refused(Method::Post, path, &[]),
                Refusal::VmidOutOfRange { .. }
            ),
            "{path}"
        );
    }
    assert!(matches!(
        refused(
            Method::Delete,
            "/nodes/node1/lxc/9112",
            &[("purge", "1"), ("force", "1")]
        ),
        Refusal::VmidOutOfRange { .. }
    ));
}

#[test]
fn case_tricks_are_refused() {
    for path in [
        "/NODES/node1/lxc/9112/status/stop",
        "/nodes/node1/LXC/9112/status/stop",
        "/nodes/node1/Lxc/9180/status/stop",
        "/nodes/node1/lxc/9180/STATUS/stop",
        "/nodes/node1/lxc/9180/status/Stop",
        "/nodes/%4Eode1/lxc/9180/status/stop",
    ] {
        assert!(check(Method::Post, path, &[]).is_err(), "{path}");
    }
    assert!(matches!(
        refused(
            Method::Post,
            "/nodes/node1/lxc/9180/status/stop",
            &[("ForceStop", "1")]
        ),
        Refusal::UnknownParam(_)
    ));
}

#[test]
fn unconfigured_node_is_refused() {
    assert_eq!(
        refused(Method::Post, "/nodes/prod1/lxc/9180/status/stop", &[]),
        Refusal::NodeNotInScope("prod1".into())
    );
    assert!(matches!(
        refused(
            Method::Post,
            "/nodes/node1/lxc/9180/migrate",
            &[("target", "node2")]
        ),
        Refusal::NodeNotInScope(_)
    ));
}

#[test]
fn create_needs_vmid_in_range() {
    let ok = [("vmid", "9180"), ("ostemplate", CT), ("storage", "scratch")];
    check(Method::Post, "/nodes/node1/lxc", &ok).unwrap();
    assert_eq!(
        refused(Method::Post, "/nodes/node1/lxc", &[("ostemplate", CT)]),
        Refusal::MissingParam("vmid")
    );
    for v in ["9112", "100", "09180", "9180 "] {
        assert!(matches!(
            refused(
                Method::Post,
                "/nodes/node1/lxc",
                &[("vmid", v), ("ostemplate", CT)]
            ),
            Refusal::VmidOutOfRange { .. }
        ));
    }
    assert!(matches!(
        refused(Method::Post, "/nodes/node1/qemu", &[("vmid", "9111")]),
        Refusal::VmidOutOfRange { .. }
    ));
}

#[test]
fn duplicate_params_are_refused() {
    assert!(matches!(
        refused(
            Method::Post,
            "/nodes/node1/lxc",
            &[("vmid", "9180"), ("ostemplate", CT), ("vmid", "9112")]
        ),
        Refusal::DuplicateParam(_)
    ));
}

#[test]
fn unlisted_storage_is_refused() {
    let base = [("vmid", "9180"), ("ostemplate", CT)];
    let with = |k: &'static str, v: &'static str| {
        let mut x = base.to_vec();
        x.push((k, v));
        refused(Method::Post, "/nodes/node1/lxc", &x)
    };
    for (k, v) in [
        ("storage", "local"),
        ("storage", "SCRATCH"),
        ("rootfs", "local:8"),
        ("rootfs", "local:0.5"),
        ("rootfs", "volume=local:8,size=8G"),
        ("mp0", "local-lvm:4,mp=/data"),
    ] {
        assert!(
            matches!(with(k, v), Refusal::StorageNotInScope { .. }),
            "{k}={v}"
        );
    }
    assert!(matches!(
        refused(
            Method::Post,
            "/nodes/node1/lxc",
            &[
                ("vmid", "9180"),
                ("ostemplate", "local:vztmpl/alpine.tar.xz")
            ]
        ),
        Refusal::StorageNotInScope { .. }
    ));
    check(
        Method::Post,
        "/nodes/node1/lxc",
        &[base[0], base[1], ("rootfs", "scratch:1")],
    )
    .unwrap();
    // Moves, clones and migrations must land on scratch storage too.
    for (sub, kv) in [
        ("move_volume", [("volume", "rootfs"), ("storage", "local")]),
        ("clone", [("newid", "9181"), ("storage", "local")]),
        (
            "migrate",
            [("target", "node1"), ("target-storage", "scratch:local")],
        ),
    ] {
        assert!(matches!(
            refused(Method::Post, &format!("/nodes/node1/lxc/9180/{sub}"), &kv),
            Refusal::StorageNotInScope { .. }
        ));
    }
    assert!(matches!(
        refused(
            Method::Post,
            "/nodes/node1/qemu/9180/config",
            &[("scsi0", "local:32")]
        ),
        Refusal::StorageNotInScope { .. }
    ));
}

#[test]
fn other_guests_volumes_are_refused() {
    for v in [
        "scratch:9112/vm-9112-disk-0.raw",
        "scratch:vm-9111-disk-0",
        "scratch:subvol-9150-disk-0",
        "scratch:base-9111-disk-0/vm-9180-disk-0",
        "scratch:some-volume",
    ] {
        assert!(matches!(
            refused(Method::Put, "/nodes/node1/lxc/9180/config", &[("mp1", v)]),
            Refusal::VmidOutOfRange { .. }
        ));
    }
    check(
        Method::Put,
        "/nodes/node1/lxc/9180/config",
        &[("mp1", "scratch:9181/vm-9181-disk-0.raw,mp=/x")],
    )
    .unwrap();
    assert!(matches!(
        refused(
            Method::Put,
            "/nodes/node1/qemu/9180/config",
            &[(
                "scsi1",
                "scratch:1,import-from=local:9111/vm-9111-disk-0.qcow2"
            )]
        ),
        Refusal::BadParam { .. }
    ));
}

#[test]
fn bind_mounts_and_raw_paths_are_refused() {
    for (k, v) in [
        ("mp0", "/srv/host,mp=/mnt"),
        ("mp0", "volume=/,mp=/host"),
        ("rootfs", "/dev/sda"),
        ("mp1", "relative/path,mp=/x"),
    ] {
        assert!(matches!(
            refused(Method::Put, "/nodes/node1/lxc/9180/config", &[(k, v)]),
            Refusal::HostPath { .. }
        ));
    }
    assert!(matches!(
        refused(
            Method::Post,
            "/nodes/node1/lxc",
            &[
                ("vmid", "9180"),
                ("ostemplate", "/var/lib/vz/template/x.tar")
            ]
        ),
        Refusal::HostPath { .. }
    ));
}

#[test]
fn host_reaching_config_keys_are_refused() {
    for k in [
        "hookscript",
        "lxc.mount.entry",
        "dev0",
        "hostpci0",
        "usb0",
        "args",
        "net0",
        "features",
        "Memory",
    ] {
        assert!(matches!(
            refused(Method::Put, "/nodes/node1/lxc/9180/config", &[(k, "x")]),
            Refusal::UnknownParam(_)
        ));
    }
    assert!(matches!(
        refused(
            Method::Put,
            "/nodes/node1/lxc/9180/config",
            &[("delete", "memory,hookscript")]
        ),
        Refusal::UnknownParam(_)
    ));
    check(
        Method::Put,
        "/nodes/node1/lxc/9180/config",
        &[("memory", "128"), ("delete", "mp0")],
    )
    .unwrap();
}

#[test]
fn targets_pool_and_flags_are_checked() {
    assert!(matches!(
        refused(
            Method::Post,
            "/nodes/node1/lxc/9180/clone",
            &[("newid", "9112")]
        ),
        Refusal::VmidOutOfRange { .. }
    ));
    assert!(matches!(
        refused(
            Method::Post,
            "/nodes/node1/lxc/9180/move_volume",
            &[("volume", "rootfs"), ("target-vmid", "9150")]
        ),
        Refusal::VmidOutOfRange { .. }
    ));
    assert!(matches!(
        refused(
            Method::Post,
            "/nodes/node1/lxc",
            &[("vmid", "9180"), ("ostemplate", CT), ("pool", "other-pool")]
        ),
        Refusal::PoolNotInScope(_)
    ));
    assert!(matches!(
        refused(Method::Delete, "/nodes/node1/lxc/9180", &[("purge", "yes")]),
        Refusal::BadParam { .. }
    ));
    assert!(matches!(
        refused(
            Method::Post,
            "/nodes/node1/lxc/9180/migrate",
            &[("target-storage", "1")]
        ),
        Refusal::StorageNotInScope { .. }
    ));
    assert!(matches!(
        refused(
            Method::Post,
            "/nodes/node1/lxc/9180/status/stop",
            &[("skiplock", "1")]
        ),
        Refusal::UnknownParam(_)
    ));
}

#[test]
fn unknown_write_paths_are_refused() {
    for (m, path) in [
        (Method::Put, "/cluster/options"),
        (Method::Post, "/access/users"),
        (Method::Put, "/access/acl"),
        (Method::Post, "/pools"),
        (Method::Post, "/storage"),
        (Method::Put, "/nodes/node1/config"),
        (Method::Post, "/nodes/node1/network"),
        (Method::Put, "/nodes/node1/network"),
        (Method::Post, "/nodes/node1/apt/update"),
        (Method::Put, "/nodes/node1/firewall/options"),
        (Method::Post, "/nodes/node1/execute"),
        (Method::Post, "/nodes/node1/startall"),
        (Method::Post, "/nodes/node1/stopall"),
        (Method::Post, "/nodes/node1/lxc/9180/firewall/rules"),
        (Method::Post, "/nodes/node1/lxc/9180/vncproxy"),
        (Method::Post, "/nodes/node1/lxc/9180/status/current"),
        (Method::Put, "/nodes/node1/lxc"),
        (Method::Post, "/nodes/node1/storage/scratch/upload"),
        (Method::Post, "/nodes/node1/storage/scratch/download-url"),
    ] {
        assert!(
            matches!(refused(m, path, &[]), Refusal::UnknownWrite { .. }),
            "{path}"
        );
    }
}

#[test]
fn task_stop_only_for_our_tasks() {
    let ours = "UPID:node1:000ABCDE:0012A3F4:6744C0DE:vzstart:9180:user1@pve!token-1:";
    let theirs = "UPID:node1:000ABCDF:0012A3F4:6744C0DE:vzstart:9112:root@pam:";
    let path = |u: &str| concord_pve::api_path(&["nodes", "node1", "tasks", u]).unwrap();
    let started: HashSet<String> = [ours.to_string()].into();
    let s = scope();
    s.check(Method::Delete, &path(ours), &[], &started).unwrap();
    assert!(matches!(
        s.check(Method::Delete, &path(theirs), &[], &started),
        Err(Refusal::TaskNotOurs(_))
    ));
    // Right UPID, wrong node in the path.
    let other = "UPID:node1:000ABCDE:0012A3F4:6744C0DE:vzstart:9180:user2@pve:";
    let started2: HashSet<String> = [other.to_string()].into();
    let mut s2 = scope();
    s2.nodes.insert("node2".into());
    let p2 = concord_pve::api_path(&["nodes", "node2", "tasks", other]).unwrap();
    assert!(matches!(
        s2.check(Method::Delete, &p2, &[], &started2),
        Err(Refusal::TaskNotOurs(_))
    ));
}

#[test]
fn templates_only_with_the_harness_prefix_on_scratch() {
    let pull = "/nodes/node1/storage/scratch/oci-registry-pull";
    check(
        Method::Post,
        pull,
        &[
            ("reference", "docker.io/library/alpine:3"),
            ("filename", "concord-it-alpine.tar"),
        ],
    )
    .unwrap();
    assert!(matches!(
        refused(Method::Post, pull, &[("reference", "x")]),
        Refusal::MissingParam(_)
    ));
    assert!(matches!(
        refused(
            Method::Post,
            pull,
            &[("reference", "x"), ("filename", "alpine.tar")]
        ),
        Refusal::NotHarnessTemplate(_)
    ));
    assert!(matches!(
        refused(
            Method::Post,
            "/nodes/node1/storage/local/oci-registry-pull",
            &[("filename", "concord-it-x")]
        ),
        Refusal::StorageNotInScope { .. }
    ));
    let del = |v: &str| {
        concord_pve::api_path(&["nodes", "node1", "storage", "scratch", "content", v]).unwrap()
    };
    check(
        Method::Delete,
        &del("scratch:vztmpl/concord-it-alpine.tar"),
        &[],
    )
    .unwrap();
    for v in [
        "scratch:vztmpl/alpine-3.24-default.tar.xz",
        "local:vztmpl/concord-it-alpine.tar",
        "scratch:9112/vm-9112-disk-0.raw",
        "scratch:iso/concord-it-x.iso",
    ] {
        assert!(
            matches!(
                refused(Method::Delete, &del(v), &[]),
                Refusal::NotHarnessTemplate(_)
            ),
            "{v}"
        );
    }
}

#[tokio::test]
async fn refusals_never_reach_the_client_and_are_recorded() {
    let mock = MockPve::new()
        .on(
            Method::Get,
            "/nodes/node1/lxc/9112/status/current",
            json!({"status": "running"}),
        )
        .on(
            Method::Post,
            "/nodes/node1/lxc/9180/status/start",
            json!("UPID:node1:000ABCDE:0012A3F4:6744C0DE:vzstart:9180:user2@pve:"),
        );
    let h = Confined::new(mock, scope());
    // A read of an out-of-range guest passes...
    h.request(Method::Get, "/nodes/node1/lxc/9112/status/current", &[])
        .await
        .unwrap();
    // ...its stop does not, and the mock never sees it.
    let err = h
        .request(Method::Post, "/nodes/node1/lxc/9112/status/stop", &[])
        .await
        .unwrap_err();
    assert!(matches!(err, PveError::Refused(_)), "{err}");
    assert_eq!(h.forwarded(), 1);
    assert_eq!(h.refusals().len(), 1);
    // A started task's UPID becomes stoppable.
    let upid = h
        .request(Method::Post, "/nodes/node1/lxc/9180/status/start", &[])
        .await
        .unwrap();
    let p = concord_pve::api_path(&["nodes", "node1", "tasks", upid.as_str().unwrap()]).unwrap();
    h.check(Method::Delete, &p, &[]).unwrap();
}

fn cfg(toml: &str) -> Result<HarnessConfig, String> {
    let c: HarnessConfig = toml::from_str(toml).map_err(|e| e.to_string())?;
    c.scope().map_err(|e| e.to_string())?;
    Ok(c)
}

const GOOD: &str = r#"
endpoint = "node1"
token_file = "/nonexistent"
vmid_first = 9180
vmid_last = 9189
storages = ["scratch"]
pool = "concord-scratch"
name_prefix = "concord-it-"
template = "scratch:vztmpl/alpine.tar.xz"
[[nodes]]
name = "node1"
api = "node1.invalid:8006"
fingerprint = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F"
"#;

#[test]
fn config_refuses_loose_scopes() {
    cfg(GOOD).unwrap();
    for (from, to) in [
        ("endpoint = \"node1\"", "endpoint = \"prod1\""),
        ("vmid_last = 9189", "vmid_last = 91890"),
        ("vmid_last = 9189", "vmid_last = 9170"),
        ("vmid_first = 9180", "vmid_first = 0"),
        ("storages = [\"scratch\"]", "storages = []"),
        ("storages = [\"scratch\"]", "storages = [\"a/b\"]"),
        ("template = \"scratch:", "template = \"local:"),
        ("pool = \"concord-scratch\"", "pool = \"\""),
    ] {
        let bad = GOOD.replace(from, to);
        assert!(cfg(&bad).is_err(), "{to}");
    }
    // No default host: a config without the endpoint does not parse.
    assert!(cfg(&GOOD.replace("endpoint = \"node1\"\n", "")).is_err());
    assert!(cfg(&format!("{GOOD}\nextra = 1")).is_err());
}

#[test]
fn oci_update_writes_are_confined() {
    let cfg = "/nodes/node1/lxc/9181/config";
    for ok in [
        p(&[("entrypoint", "/x 'a b'"), ("env", "A=1"), ("digest", "d")]),
        p(&[("revert", "rootfs,unused0,env,entrypoint")]),
        p(&[("delete", "env,entrypoint,unused1")]),
    ] {
        check_owned(Method::Put, cfg, &ok).unwrap();
    }
    for bad in [p(&[("revert", "digest")]), p(&[("revert", "hookscript")])] {
        assert!(check_owned(Method::Put, cfg, &bad).is_err(), "{bad:?}");
    }
    let mv = "/nodes/node1/lxc/9180/move_volume";
    check_owned(
        Method::Post,
        mv,
        &p(&[
            ("volume", "mp200"),
            ("target-vmid", "9181"),
            ("target-volume", "unused0"),
            ("target-digest", "d"),
        ]),
    )
    .unwrap();
    assert!(check_owned(
        Method::Post,
        mv,
        &p(&[("volume", "mp200"), ("target-vmid", "9190")])
    )
    .is_err());

    let dump = "/nodes/node1/vzdump";
    check_owned(
        Method::Post,
        dump,
        &p(&[
            ("vmid", "9181"),
            ("storage", "scratch"),
            ("mode", "snapshot"),
            ("compress", "zstd"),
            ("remove", "0"),
            ("notes-template", "before {{guestname}}"),
            ("protected", "1"),
        ]),
    )
    .unwrap();
    for bad in [
        p(&[("vmid", "9190"), ("storage", "scratch")]),
        p(&[("vmid", "9181"), ("storage", "local")]),
        p(&[("vmid", "9181"), ("storage", "scratch"), ("mode", "x")]),
        p(&[("vmid", "9181"), ("storage", "scratch"), ("remove", "1")]),
        p(&[("vmid", "9181"), ("storage", "scratch"), ("mode", "stop")]),
        p(&[
            ("vmid", "9181"),
            ("storage", "scratch"),
            ("prune-backups", "keep-all=1"),
        ]),
        p(&[
            ("vmid", "9181"),
            ("storage", "scratch"),
            ("notes-template", "a\nb"),
        ]),
        p(&[
            ("vmid", "9181"),
            ("storage", "scratch"),
            ("remove", "0"),
            ("protected", "yes"),
        ]),
        p(&[("all", "1"), ("storage", "scratch")]),
        p(&[]),
    ] {
        assert!(check_owned(Method::Post, dump, &bad).is_err(), "{bad:?}");
    }

    let content = |v: &str| {
        format!(
            "/nodes/node1/storage/scratch/content/{}",
            v.replace(':', "%3A").replace('/', "%2F")
        )
    };
    check_owned(
        Method::Delete,
        &content("scratch:backup/vzdump-lxc-9181-2026_11_29-10_00_00.tar.zst"),
        &[],
    )
    .unwrap();
    for bad in [
        "scratch:backup/vzdump-lxc-9150-2026_11_29-10_00_00.tar.zst",
        "scratch:backup/vzdump-lxc-9181/../x",
        "other:backup/vzdump-lxc-9181-x.tar",
        "scratch:backup/other-lxc-9181-x.tar",
        "scratch:images/vm-9181-disk-0.raw",
    ] {
        assert!(
            check_owned(Method::Delete, &content(bad), &[]).is_err(),
            "{bad}"
        );
        assert!(
            check_owned(Method::Put, &content(bad), &p(&[("protected", "0")])).is_err(),
            "{bad}"
        );
    }
    // Only a scratch guest's backup, and only its protection.
    let ours = content("scratch:backup/vzdump-lxc-9181-2026_11_29-10_00_00.tar.zst");
    for v in ["0", "1"] {
        check_owned(Method::Put, &ours, &p(&[("protected", v)])).unwrap();
    }
    for bad in [
        p(&[("protected", "2")]),
        p(&[("notes", "x")]),
        p(&[("protected", "0"), ("notes", "x")]),
        p(&[]),
    ] {
        assert!(check_owned(Method::Put, &ours, &bad).is_err(), "{bad:?}");
    }
    let tmpl = content("scratch:vztmpl/concord-it-x.tar");
    assert!(check_owned(Method::Put, &tmpl, &p(&[("protected", "0")])).is_err());
}

fn check_owned(m: Method, path: &str, v: &[(&'static str, String)]) -> Result<(), Refusal> {
    let v: Vec<(&str, &str)> = v.iter().map(|(k, x)| (*k, x.as_str())).collect();
    check(m, path, &v)
}
