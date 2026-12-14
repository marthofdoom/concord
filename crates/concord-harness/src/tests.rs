//! The refusals are the feature: each class has a test, and the guard is
//! shown not to call the wrapped client when it refuses.

use std::collections::HashSet;

use concord_pve::{Method, MockPve, PveApi, PveError};
use serde_json::json;

use crate::{Confined, HarnessConfig, Refusal, RemoteTarget, Scope};

fn scope() -> Scope {
    Scope {
        nodes: ["node1".to_string()].into(),
        vmids: 9180..=9189,
        storages: ["scratch".to_string()].into(),
        pool: "concord-scratch".into(),
        prefix: "concord-it-".into(),
        remote: None,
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

// ---- remote_migrate ---------------------------------------------------------

const FP: &str = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F";
const TOKEN_ID: &str = "user2@pve!token-1";
/// Made up, in the form PVE generates. No refusal or error may repeat it.
const SECRET: &str = "0f0e0d0c-1111-4222-8333-a1b2c3d4e5f6";

fn mscope() -> Scope {
    Scope {
        remote: Some(RemoteTarget {
            host: "node2.invalid".into(),
            port: 8006,
            fingerprint: FP.into(),
            token_id: TOKEN_ID.into(),
            bridge: "vmbr0".into(),
        }),
        ..scope()
    }
}

fn endpoint() -> String {
    format!(
        "host=node2.invalid,port=8006,fingerprint={FP},apitoken=PVEAPIToken={TOKEN_ID}={SECRET}"
    )
}

/// A `remote_migrate` the guard allows, as owned pairs to edit.
fn good() -> Vec<(&'static str, String)> {
    vec![
        ("target-endpoint", endpoint()),
        ("target-storage", "scratch".into()),
        ("target-bridge", "vmbr0".into()),
    ]
}

fn with(key: &'static str, value: &str) -> Vec<(&'static str, String)> {
    let mut v = good();
    v.retain(|(k, _)| *k != key);
    v.push((key, value.to_string()));
    v
}

fn without(key: &str) -> Vec<(&'static str, String)> {
    let mut v = good();
    v.retain(|(k, _)| *k != key);
    v
}

const RM_VM: &str = "/nodes/node1/qemu/9180/remote_migrate";
const RM_CT: &str = "/nodes/node1/lxc/9180/remote_migrate";

fn rm(path: &str, params: &[(&'static str, String)]) -> Result<(), Refusal> {
    mscope().check(Method::Post, path, params, &HashSet::new())
}

/// The refusal, shown not to repeat the secret in either rendering.
fn rm_refused(path: &str, params: &[(&'static str, String)]) -> Refusal {
    let r = match rm(path, params) {
        Err(r) => r,
        Ok(()) => panic!("{path} was allowed"),
    };
    let shown = format!("{r} {r:?}");
    assert!(!shown.contains(SECRET), "a refusal repeats the secret");
    assert!(
        !shown.contains("PVEAPIToken"),
        "a refusal repeats the endpoint"
    );
    r
}

fn reason(path: &str, params: &[(&'static str, String)]) -> &'static str {
    match rm_refused(path, params) {
        Refusal::RemoteMigrate(why) => why,
        other => panic!("expected a remote_migrate refusal, got {other}"),
    }
}

#[test]
fn remote_migrate_to_the_configured_target_is_allowed() {
    rm(RM_VM, &good()).unwrap();
    rm(RM_CT, &good()).unwrap();
    let mut vm = good();
    vm.extend(p(&[
        ("target-vmid", "9181"),
        ("online", "1"),
        ("delete", "0"),
        ("bwlimit", "10240"),
    ]));
    rm(RM_VM, &vm).unwrap();
    let mut ct = good();
    ct.extend(p(&[("restart", "1"), ("timeout", "60")]));
    rm(RM_CT, &ct).unwrap();
    // A map with both sides scratch; PVE's default port left out; the
    // fingerprint in lowercase (PVE upper-cases it before comparing).
    rm(RM_VM, &with("target-storage", "scratch:scratch")).unwrap();
    let no_port = endpoint().replace("port=8006,", "");
    rm(RM_VM, &with("target-endpoint", &no_port)).unwrap();
    let lower = endpoint().replace(FP, &FP.to_lowercase());
    rm(RM_VM, &with("target-endpoint", &lower)).unwrap();
}

#[test]
fn remote_migrate_needs_a_configured_target() {
    for path in [RM_VM, RM_CT] {
        let r = scope()
            .check(Method::Post, path, &good(), &HashSet::new())
            .unwrap_err();
        assert_eq!(r, Refusal::RemoteMigrate("no migrate target is configured"));
        assert!(!format!("{r} {r:?}").contains(SECRET));
    }
}

#[test]
fn remote_migrate_source_must_be_a_scratch_guest_on_a_scratch_node() {
    for path in [
        "/nodes/node1/qemu/9112/remote_migrate",
        "/nodes/node1/lxc/100/remote_migrate",
    ] {
        assert!(
            matches!(rm_refused(path, &good()), Refusal::VmidOutOfRange { .. }),
            "{path}"
        );
    }
    assert!(matches!(
        rm_refused("/nodes/prod1/qemu/9180/remote_migrate", &good()),
        Refusal::NodeNotInScope(_)
    ));
    // Only POST is a route.
    assert!(matches!(
        mscope().check(Method::Put, RM_VM, &good(), &HashSet::new()),
        Err(Refusal::UnknownWrite { .. })
    ));
}

#[test]
fn remote_migrate_endpoint_must_be_the_configured_target() {
    const HOST: &str = "the target endpoint's host is not the configured migrate target";
    const PORT: &str = "the target endpoint's port is not the configured migrate target's";
    const PIN: &str =
        "the target endpoint must pin the configured migrate target's certificate fingerprint";
    const TOKEN: &str = "the target endpoint's token is not the configured scratch target token";
    const MALFORMED: &str = "target-endpoint is malformed";
    let other_fp = FP.replace("00:01", "FF:01");
    for (from, to, why) in [
        // Another host, however it is dressed up.
        ("host=node2.invalid", "host=prod1.invalid", HOST),
        ("host=node2.invalid", "host=NODE2.invalid", HOST),
        ("host=node2.invalid", "host=node2.invalid.", HOST),
        ("host=node2.invalid", "host=node2.invalid:8006", HOST),
        (
            "host=node2.invalid",
            "host=node2.invalid@prod1.invalid",
            HOST,
        ),
        ("port=8006", "port=8007", PORT),
        ("port=8006", "port=08006", PORT),
        ("port=8006", "port=+8006", PORT),
        ("port=8006", "port=99999", PORT),
        // No pin would fall back to the system trust store.
        (&format!("fingerprint={FP},"), "", PIN),
        (FP, &other_fp, PIN),
        (FP, &FP[..92], PIN),
        (FP, &FP.replace(':', "-"), PIN),
        // Another identity on the right host.
        (TOKEN_ID, "root@pam!token-1", TOKEN),
        (TOKEN_ID, "user2@pve!token-2", TOKEN),
        ("PVEAPIToken=", "", TOKEN),
        ("PVEAPIToken=", "Bearer=", TOKEN),
        (&format!("={SECRET}"), "", TOKEN),
        (&format!("={SECRET}"), "=", TOKEN),
        // A secret outside PVE's form could move the `=` PVE splits the id at.
        (SECRET, &format!("x={SECRET}"), TOKEN),
        (SECRET, &format!("{SECRET}!"), TOKEN),
        // Anything PVE's property-string parser might read differently.
        ("host=node2.invalid,", "", MALFORMED),
        ("host=node2.invalid", "host=", MALFORMED),
        (
            "host=node2.invalid",
            "host=node2.invalid,host=prod1.invalid",
            MALFORMED,
        ),
        (
            "host=node2.invalid",
            "host=prod1.invalid,host=node2.invalid",
            MALFORMED,
        ),
        ("host=node2.invalid", "host=node2.invalid,,", MALFORMED),
        ("host=node2.invalid", " host=node2.invalid", MALFORMED),
        ("host=node2.invalid", "host=node2.invalid\n", MALFORMED),
        (
            "host=node2.invalid",
            "host=node2.invalid,proxy=prod1.invalid",
            MALFORMED,
        ),
        ("host=node2.invalid", "node2.invalid", MALFORMED),
        (
            &format!("apitoken=PVEAPIToken={TOKEN_ID}={SECRET}"),
            "",
            MALFORMED,
        ),
        (
            &format!(",apitoken=PVEAPIToken={TOKEN_ID}={SECRET}"),
            &format!(",apitoken=PVEAPIToken={TOKEN_ID}={SECRET},"),
            MALFORMED,
        ),
    ] {
        let ep = endpoint();
        assert!(
            ep.contains(from),
            "test bug: {from:?} is not in the endpoint"
        );
        let ep = ep.replacen(from, to, 1);
        for path in [RM_VM, RM_CT] {
            assert_eq!(
                reason(path, &with("target-endpoint", &ep)),
                why,
                "{from:?} -> {to:?}"
            );
        }
    }
    assert_eq!(reason(RM_VM, &with("target-endpoint", "")), MALFORMED);
    assert_eq!(
        rm_refused(RM_VM, &without("target-endpoint")),
        Refusal::MissingParam("target-endpoint")
    );
}

#[test]
fn remote_migrate_storage_bridge_and_vmid_must_be_scratch() {
    const STORAGE: &str = "target-storage names a storage that is not a scratch storage";
    for v in [
        "local",
        // "Same as the source": PVE refuses it too, and the source is not visible here.
        "1",
        "scratch:local",
        "local:scratch",
        "scratch,local",
        "scratch;local",
        "scratch local",
        "",
    ] {
        assert_eq!(reason(RM_VM, &with("target-storage", v)), STORAGE, "{v:?}");
        assert_eq!(reason(RM_CT, &with("target-storage", v)), STORAGE, "{v:?}");
    }
    assert_eq!(
        rm_refused(RM_VM, &without("target-storage")),
        Refusal::MissingParam("target-storage")
    );
    for v in [
        "vmbr1",
        "1",
        "vmbr0:vmbr1",
        "vmbr0,vmbr1",
        "",
        // A map is allowed only when every entry ends on the bridge.
        "vmbr0:vmbr0,vmbr1:vmbr1",
        "vmbr0:vmbr0,",
        ",vmbr0",
        ":vmbr0",
        "vmbr0:",
        "vmbr0:vmbr0:vmbr0",
        "vmbr0;vmbr1:vmbr1",
        "vmbr0 vmbr1",
        "vm br:vmbr0",
        "0br:vmbr0",
        "averyveryverylongname:vmbr0",
    ] {
        assert_eq!(
            reason(RM_VM, &with("target-bridge", v)),
            "target-bridge is not the configured migrate target bridge",
            "{v:?}"
        );
    }
    for v in ["vmbr0:vmbr0", "vmbr7:vmbr0", "vmbr0:vmbr0,vnet1:vmbr0"] {
        rm(RM_VM, &with("target-bridge", v)).unwrap_or_else(|e| panic!("{v:?}: {e}"));
    }
    assert_eq!(
        rm_refused(RM_CT, &without("target-bridge")),
        Refusal::MissingParam("target-bridge")
    );
    for v in ["9112", "100", "09180", "9180 ", ""] {
        assert_eq!(
            reason(RM_VM, &with("target-vmid", v)),
            "target-vmid is outside the scratch VMID range",
            "{v:?}"
        );
    }
}

#[test]
fn remote_migrate_never_deletes_the_source_and_takes_no_other_parameter() {
    // PVE reads 1, on, yes and true alike as "delete the source".
    for v in ["1", "on", "yes", "true", "TRUE", ""] {
        for path in [RM_VM, RM_CT] {
            assert_eq!(
                reason(path, &with("delete", v)),
                "deleting the source is refused: delete must be absent or 0",
                "{v:?}"
            );
        }
    }
    for (k, v) in [("online", "yes"), ("online", ""), ("restart", "true")] {
        assert_eq!(
            reason(RM_CT, &with(k, v)),
            "online and restart must be 0 or 1"
        );
    }
    for (k, v) in [
        ("bwlimit", "-1"),
        ("bwlimit", "1e9"),
        ("timeout", ""),
        ("timeout", "1 "),
    ] {
        assert_eq!(
            reason(RM_CT, &with(k, v)),
            "bwlimit and timeout must be whole numbers"
        );
    }
    // restart and timeout are container parameters.
    for k in ["restart", "timeout"] {
        assert_eq!(
            rm_refused(RM_VM, &with(k, "1")),
            Refusal::UnknownParam(k.into())
        );
    }
    for k in [
        "skiplock",
        "force",
        "storage",
        "target",
        "with-local-disks",
        "node",
    ] {
        for path in [RM_VM, RM_CT] {
            assert_eq!(
                rm_refused(path, &with(k, "1")),
                Refusal::UnknownParam(k.into())
            );
        }
    }
    let mut twice = good();
    twice.push(("target-endpoint", endpoint()));
    assert_eq!(
        rm_refused(RM_VM, &twice),
        Refusal::DuplicateParam("target-endpoint".into())
    );
}

#[test]
fn a_target_endpoint_is_refused_on_every_other_route_without_being_repeated() {
    for (m, path) in [
        (Method::Post, "/nodes/node1/qemu/9180/migrate"),
        (Method::Post, "/nodes/node1/lxc/9180/status/start"),
        (Method::Put, "/nodes/node1/lxc/9180/config"),
        (Method::Post, "/nodes/node1/lxc"),
    ] {
        let mut params = p(&[("vmid", "9180"), ("ostemplate", CT)]);
        params.retain(|_| path.ends_with("/lxc"));
        params.push(("target-endpoint", endpoint()));
        let r = mscope()
            .check(m, path, &params, &HashSet::new())
            .unwrap_err();
        assert_eq!(r, Refusal::UnknownParam("target-endpoint".into()), "{path}");
    }
}

#[tokio::test]
async fn remote_migrate_refusals_never_reach_the_client() {
    let upid = "UPID:node1:000ABCDE:0012A3F4:6744C0DE:qmigrate:9180:user2@pve:";
    let h = Confined::new(
        MockPve::new().on(Method::Post, RM_VM, json!(upid)),
        mscope(),
    );
    for params in [
        with("delete", "1"),
        with("target-storage", "local"),
        with("target-endpoint", &endpoint().replace("node2", "prod1")),
    ] {
        let err = h.request(Method::Post, RM_VM, &params).await.unwrap_err();
        assert!(matches!(err, PveError::Refused(_)), "{err}");
        assert!(!format!("{err} {err:?}").contains(SECRET));
    }
    let err = h
        .request(
            Method::Post,
            "/nodes/node1/qemu/9112/remote_migrate",
            &good(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, PveError::Refused(_)), "{err}");
    assert_eq!(h.forwarded(), 0);
    assert_eq!(h.refusals().len(), 4);
    assert!(!format!("{:?}", h.refusals()).contains(SECRET));
    // The allowed one is sent, and its task becomes stoppable.
    let out = h.request(Method::Post, RM_VM, &good()).await.unwrap();
    assert_eq!(out, json!(upid));
    assert_eq!(h.forwarded(), 1);
    let stop = concord_pve::api_path(&["nodes", "node1", "tasks", upid]).unwrap();
    h.check(Method::Delete, &stop, &[]).unwrap();
}

#[tokio::test]
async fn an_error_that_repeats_the_endpoint_secret_is_withheld() {
    let http = |message: String, errors| PveError::Http {
        status: 400,
        message,
        errors,
    };
    for leaking in [
        http(format!("bad endpoint {}", endpoint()), None),
        http(
            "Parameter verification failed.".into(),
            Some(json!({"target-endpoint": format!("invalid: {SECRET}")})),
        ),
        PveError::Transport(format!("reset while sending {SECRET}")),
    ] {
        let h = Confined::new(
            MockPve::new().on_err(Method::Post, RM_VM, leaking),
            mscope(),
        );
        let err = h.request(Method::Post, RM_VM, &good()).await.unwrap_err();
        assert!(!format!("{err} {err:?}").contains(SECRET), "leaked");
        assert!(matches!(err, PveError::Transport(_)), "{err}");
        assert_eq!(h.forwarded(), 1);
    }
    // An error that does not repeat it comes back as PVE sent it.
    let plain = http("VM is locked (migrate)".into(), None);
    let h = Confined::new(MockPve::new().on_err(Method::Post, RM_VM, plain), mscope());
    let err = h.request(Method::Post, RM_VM, &good()).await.unwrap_err();
    assert!(
        matches!(&err, PveError::Http { status: 400, message, .. } if message == "VM is locked (migrate)"),
        "{err}"
    );
}

const TARGET: &str = r#"
[[nodes]]
name = "node2"
api = "node2.invalid:8006"
fingerprint = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F"
[migrate_target]
node = "node2"
token_file = "/nonexistent"
token_id = "user2@pve!token-1"
bridge = "vmbr0"
"#;

#[test]
fn config_refuses_a_loose_migrate_target() {
    let good = format!("{GOOD}{TARGET}");
    let c = cfg(&good).unwrap();
    assert_eq!(c.scope().unwrap().remote, mscope().remote);
    // Without the table there is no target, and no remote_migrate.
    assert_eq!(cfg(GOOD).unwrap().scope().unwrap().remote, None);
    for (from, to) in [
        // Itself, or a node that is not configured.
        ("node = \"node2\"", "node = \"node1\""),
        ("node = \"node2\"", "node = \"node3\""),
        ("bridge = \"vmbr0\"", "bridge = \"vmbr0,vmbr1\""),
        ("bridge = \"vmbr0\"", "bridge = \"\""),
        (
            "token_id = \"user2@pve!token-1\"",
            "token_id = \"user2@pve\"",
        ),
        // The guard compares the host as text, so it must be HOST:PORT.
        ("api = \"node2.invalid:8006\"", "api = \"node2.invalid\""),
        (
            "api = \"node2.invalid:8006\"",
            "api = \"node2.invalid:8006/\"",
        ),
        (
            "api = \"node2.invalid:8006\"",
            "api = \"[node2.invalid]:8006\"",
        ),
        (
            "api = \"node2.invalid:8006\"",
            "api = \"user@node2.invalid:8006\"",
        ),
        (
            "api = \"node2.invalid:8006\"",
            "api = \"node2.invalid:0x1F46\"",
        ),
        ("bridge = \"vmbr0\"", "bridge = \"vmbr0\"\nextra = 1"),
        ("bridge = \"vmbr0\"\n", ""),
    ] {
        assert!(good.contains(from), "test bug: {from:?}");
        assert!(cfg(&good.replacen(from, to, 1)).is_err(), "{to}");
    }
    // The node's own fingerprint must parse.
    let bad_fp = good.replace(
        "name = \"node2\"\napi = \"node2.invalid:8006\"\nfingerprint = \"00:",
        "name = \"node2\"\napi = \"node2.invalid:8006\"\nfingerprint = \"0:",
    );
    assert_ne!(bad_fp, good);
    assert!(cfg(&bad_fp).is_err());
}

fn token_file(dir: &std::path::Path, line: &str, mode: u32) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(format!("token-{mode:o}-{}", line.len()));
    std::fs::write(&path, line).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

fn target_cfg(token: &std::path::Path) -> HarnessConfig {
    let toml = format!("{GOOD}{TARGET}").replace(
        "node = \"node2\"\ntoken_file = \"/nonexistent\"",
        &format!("node = \"node2\"\ntoken_file = \"{}\"", token.display()),
    );
    cfg(&toml).unwrap()
}

#[test]
fn the_built_endpoint_passes_the_guard_and_hides_its_secret() {
    let dir = tempfile::tempdir().unwrap();
    let c = target_cfg(&token_file(
        dir.path(),
        &format!("{TOKEN_ID}={SECRET}\n"),
        0o600,
    ));
    let ep = c.remote_endpoint().unwrap();
    assert_eq!(ep.param(), endpoint());
    assert_eq!(format!("{ep:?}"), "RemoteEndpoint(<redacted>)");
    assert!(ep.secret_in(&format!("x {SECRET} y")));
    assert!(!ep.secret_in("TASK OK"));
    let params = with("target-endpoint", &ep.param());
    c.scope()
        .unwrap()
        .check(Method::Post, RM_VM, &params, &HashSet::new())
        .unwrap();

    // The other side: the target as endpoint, with its token, and nowhere
    // further to migrate to.
    let side = c.migrate_target_side().unwrap();
    assert_eq!(side.endpoint, "node2");
    assert_eq!(
        side.token_file,
        c.migrate_target.as_ref().unwrap().token_file
    );
    assert!(side.migrate_target.is_none());
    assert_eq!(side.scope().unwrap().remote, None);
    assert_eq!(side.scope().unwrap().vmids, c.scope().unwrap().vmids);
    assert!(cfg(GOOD).unwrap().migrate_target_side().is_err());
    assert!(cfg(GOOD).unwrap().remote_endpoint().is_err());

    // A target reached with another token than the harness's own there: the
    // side uses the scratch token, the endpoint still the one configured.
    let mut c = c;
    let scratch = dir.path().join("side");
    c.migrate_target.as_mut().unwrap().side_token_file = Some(scratch.clone());
    assert_eq!(c.migrate_target_side().unwrap().token_file, scratch);
    assert_eq!(c.remote_endpoint().unwrap().param(), endpoint());
}

#[test]
fn a_bad_target_token_file_is_refused_without_repeating_it() {
    let dir = tempfile::tempdir().unwrap();
    for (line, mode) in [
        // Readable by others.
        (format!("{TOKEN_ID}={SECRET}\n"), 0o644),
        // Another token than the configured one.
        (format!("user2@pve!token-2={SECRET}\n"), 0o600),
        (format!("root@pam!token-1={SECRET}\n"), 0o600),
        // A "secret" that would add a part to the property string.
        (format!("{TOKEN_ID}={SECRET},host=prod1.invalid\n"), 0o600),
        (format!("{TOKEN_ID}=0f0e0d0c 1111-{SECRET}\n"), 0o600),
        (format!("{TOKEN_ID}=\n"), 0o600),
        (format!("{TOKEN_ID}\n"), 0o600),
    ] {
        let c = target_cfg(&token_file(dir.path(), &line, mode));
        let e = match c.remote_endpoint() {
            Err(e) => e,
            Ok(_) => panic!("{line:?} mode {mode:o} was accepted"),
        };
        assert!(!format!("{e} {e:?}").contains(SECRET), "{line:?}");
    }
}
