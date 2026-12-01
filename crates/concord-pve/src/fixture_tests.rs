//! Tests over the committed fixture sets: that they are clean, that
//! they still parse into the types this crate uses, that the capture routine
//! is read-only, and that it and the fixtures agree on what gets fetched.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use crate::http::parse_envelope;
use crate::normalise::{normalise_keeping, TEST_ESTATE_VMIDS};
use crate::*;

fn sets() -> Vec<FixtureSet> {
    let sets = FixtureSet::load_all(Path::new(FIXTURE_ROOT)).unwrap();
    assert!(sets.len() >= 3, "expected one set per captured PVE version");
    sets
}

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files_under(&p, out);
        } else {
            out.push(p);
        }
    }
}

#[test]
fn manifest_versions_match_their_directories() {
    for s in sets() {
        let dir = s.dir.file_name().unwrap().to_str().unwrap();
        assert_eq!(dir, format!("pve-{}", s.pve_version));
        let reported = s.data("/version").unwrap()["version"].as_str().unwrap();
        assert_eq!(
            reported, s.pve_version,
            "{dir}: MANIFEST disagrees with /version"
        );
    }
}

#[test]
fn every_fixture_file_is_in_a_manifest_and_free_of_estate_identifiers() {
    let scanner = LeakScanner::from_env().unwrap();
    for s in sets() {
        let mut files = Vec::new();
        files_under(&s.dir, &mut files);
        let listed: Vec<String> = {
            let m: Value = serde_json::from_str(
                &std::fs::read_to_string(s.dir.join("MANIFEST.json")).unwrap(),
            )
            .unwrap();
            m["endpoints"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["file"].as_str().unwrap().to_string())
                .collect()
        };
        for f in &files {
            let rel = f
                .strip_prefix(&s.dir)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            // A file nobody listed is one nobody reviewed.
            assert!(
                rel == "MANIFEST.json" || listed.contains(&rel),
                "unlisted fixture {rel}"
            );
            let text = std::fs::read_to_string(f).unwrap();
            let mut leaks = scanner.find_leaks(&text);
            leaks.extend(scanner.find_leaks(&rel));
            assert!(leaks.is_empty(), "{}: {leaks:?}", f.display());
        }
        assert_eq!(files.len(), listed.len() + 1);
    }
}

/// A committed set, as the capture would hand it to the sanitiser.
fn entries_of(s: &FixtureSet) -> Vec<Entry> {
    s.endpoints
        .iter()
        .map(|(path, status, body)| Entry {
            path: path.clone(),
            params: vec![],
            result: if *status == 200 {
                Ok(body.clone())
            } else {
                Err(ErrBody {
                    status: *status,
                    message: str_of(body, "message").to_string(),
                    errors: body.get("errors").filter(|e| !e.is_null()).cloned(),
                })
            },
        })
        .collect()
}

#[test]
fn committed_fixtures_are_normalised() {
    for s in sets() {
        let before = entries_of(&s);
        let mut after = before.clone();
        normalise_keeping(&mut after, TEST_ESTATE_VMIDS);
        for (b, a) in before.iter().zip(&after) {
            assert_eq!(b, a, "{}: not normalised", s.pve_version);
        }
    }
}

#[tokio::test]
async fn fixtures_decode_into_the_client_types() {
    for s in sets() {
        let m = s.mock();
        let v = m.version().await.unwrap();
        assert_eq!(v.version, s.pve_version);
        assert!(v.release.starts_with(&v.version[..3]));
        assert_eq!(v.repoid.len(), 16);

        let nodes = m.nodes().await.unwrap();
        assert!(!nodes.is_empty());
        for n in &nodes {
            assert_eq!(n.status, NodeStatus::Online);
            assert!(n.uptime.is_some() && n.ssl_fingerprint.is_some());
            let fp: Fingerprint = n.ssl_fingerprint.as_deref().unwrap().parse().unwrap();
            // Round-trips in PVE's own display form.
            assert_eq!(fp.to_string(), n.ssl_fingerprint.clone().unwrap());
        }

        let mut seen = 0;
        for (path, status, body) in &s.endpoints {
            if !(path.contains("/tasks/UPID") && path.ends_with("/status") && *status == 200) {
                continue;
            }
            seen += 1;
            let upid = body["upid"].as_str().unwrap();
            let node = body["node"].as_str().unwrap();
            let parsed: Upid = upid.parse().unwrap();
            assert_eq!(parsed.to_string(), upid);
            assert_eq!(parsed.node, node);
            // The path the capture fetched is the path `api_path` builds.
            assert_eq!(
                api_path(&["nodes", node, "tasks", upid, "status"]).unwrap(),
                *path
            );
            let st = m.task_status(node, upid).await.unwrap();
            assert_eq!(st.status, TaskState::Stopped);
            let out = wait_for_task(
                &m,
                node,
                upid,
                Duration::from_secs(1),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            match body["exitstatus"].as_str().unwrap() {
                "OK" => assert_eq!(out, TaskOutcome::Ok),
                other => assert_eq!(out, TaskOutcome::Failed(other.to_string())),
            }
        }
        assert!(seen >= 1, "{}: no task status captured", s.pve_version);

        // Every UPID the task list shows parses, and its pieces agree with the
        // fields PVE lists next to it.
        for (path, _, body) in &s.endpoints {
            if !path.ends_with("/tasks") {
                continue;
            }
            for t in body.as_array().unwrap() {
                let u: Upid = t["upid"].as_str().unwrap().parse().unwrap();
                assert_eq!(u.node, t["node"].as_str().unwrap());
                assert_eq!(u.task_type, t["type"].as_str().unwrap());
                assert_eq!(u.id, t["id"].as_str().unwrap());
                assert_eq!(u.pid as u64, t["pid"].as_u64().unwrap());
                assert_eq!(u.pstart, t["pstart"].as_u64().unwrap());
                assert_eq!(u64::from(u.starttime), t["starttime"].as_u64().unwrap());
            }
        }
    }
}

fn str_of<'v>(v: &'v Value, k: &str) -> &'v str {
    v[k].as_str()
        .unwrap_or_else(|| panic!("`{k}` not a string in {v}"))
}

#[test]
fn guest_and_storage_shapes_are_what_later_code_will_rely_on() {
    for s in sets() {
        let res = s.data("/cluster/resources").unwrap().as_array().unwrap();
        for g in res {
            assert!(g["vmid"].is_u64());
            assert!(matches!(str_of(g, "type"), "qemu" | "lxc"));
            assert_eq!(
                str_of(g, "id"),
                format!("{}/{}", str_of(g, "type"), g["vmid"])
            );
            assert!(matches!(str_of(g, "status"), "running" | "stopped"));
            assert!(g["template"].is_u64());
        }
        for (path, status, body) in &s.endpoints {
            if *status != 200 {
                continue;
            }
            let segs: Vec<&str> = path.split('/').collect();
            match segs.as_slice() {
                ["", "nodes", _, kind @ ("qemu" | "lxc")] => {
                    for g in body.as_array().unwrap() {
                        assert!(g["vmid"].is_u64());
                        assert!(!str_of(g, "name").is_empty());
                        assert!(
                            matches!(str_of(g, "status"), "running" | "stopped"),
                            "{kind}"
                        );
                    }
                }
                ["", "nodes", _, "qemu", _, "config"] => {
                    assert!(body["name"].is_string() && body["digest"].is_string());
                }
                ["", "nodes", _, "lxc", _, "config"] => {
                    assert!(body["hostname"].is_string() && body["rootfs"].is_string());
                }
                ["", "nodes", _, "qemu" | "lxc", _, "status", "current"] => {
                    assert!(matches!(str_of(body, "status"), "running" | "stopped"));
                    assert!(body["vmid"].is_u64());
                }
                ["", "nodes", _, "qemu" | "lxc", _, "snapshot"] => {
                    // The live state is always listed last, named `current`.
                    let last = body.as_array().unwrap().last().unwrap();
                    assert_eq!(str_of(last, "name"), "current");
                }
                ["", "storage"] | ["", "nodes", _, "storage"] => {
                    for st in body.as_array().unwrap() {
                        assert!(st["storage"].is_string() && st["type"].is_string());
                        assert!(st["content"].is_string());
                    }
                }
                ["", "nodes", _, "storage", _, "content"] => {
                    for c in body.as_array().unwrap() {
                        assert!(c["volid"].is_string() && c["size"].is_u64());
                    }
                }
                _ => {}
            }
        }
    }
}

#[test]
fn error_fixtures_parse_back_through_the_envelope() {
    let mut n = 0;
    for s in sets() {
        for (path, status, body) in &s.endpoints {
            if (200..300).contains(status) {
                continue;
            }
            n += 1;
            let wire = json!({"data": null, "message": body["message"], "errors": body["errors"]});
            match parse_envelope(*status, None, wire.to_string().as_bytes()) {
                Err(PveError::Http {
                    status: st,
                    message,
                    errors,
                }) => {
                    assert_eq!(st, *status, "{path}");
                    assert_eq!(message, str_of(body, "message"));
                    assert_eq!(errors, body.get("errors").filter(|e| !e.is_null()).cloned());
                }
                other => panic!("{path}: {other:?}"),
            }
        }
    }
    assert!(n >= 3 * 3, "expected the error probes from every set");
}

#[test]
fn read_only_wrapper_issues_get_and_nothing_else() {
    // The wrapper's only method is `get`; the capture module must not even
    // name another verb. Cheap, and catches someone widening it.
    let src = include_str!("capture.rs");
    for verb in ["Method::Post", "Method::Put", "Method::Delete"] {
        assert!(!src.contains(verb), "capture.rs mentions {verb}");
    }
}

#[tokio::test]
async fn capture_replays_get_only_and_fetches_exactly_what_was_committed() {
    for s in sets() {
        let mut m = s.mock();
        // The write-permission probe is recorded only when it fails, so an
        // admin-host set has no route for it.
        let apt = format!("/nodes/{}/apt/update", "node1");
        if !s.endpoints.iter().any(|(p, _, _)| *p == apt) {
            m = m.on(Method::Get, &apt, json!([]));
        }
        // Sets captured before the migration reads were added lack those
        // endpoints: answer them as absent, and expect no entry for them.
        let lacking: Vec<String> = ["/nodes/node1/network", "/access/permissions"]
            .into_iter()
            .map(str::to_string)
            .chain(
                s.endpoints
                    .iter()
                    .filter(|(p, _, _)| p.contains("/tasks/UPID") && p.ends_with("/status"))
                    .map(|(p, _, _)| p.replace("/status", "/log")),
            )
            .filter(|p| !s.endpoints.iter().any(|(q, _, _)| q == p))
            .collect();
        for p in &lacking {
            m = m.on_err(
                Method::Get,
                p,
                PveError::Http {
                    status: 404,
                    message: "not captured".into(),
                    errors: None,
                },
            );
        }
        let entries = capture_all(&ReadOnly::new(&m), CaptureLimits::default())
            .await
            .unwrap();

        let calls = m.calls();
        assert!(calls.len() >= s.endpoints.len());
        assert!(
            calls.iter().all(|c| c.method == Method::Get),
            "capture issued a non-GET"
        );

        let mut got: Vec<&str> = entries
            .iter()
            .map(|e| e.path.as_str())
            .filter(|p| !lacking.iter().any(|l| l == p))
            .collect();
        let mut want: Vec<&str> = s.endpoints.iter().map(|(p, _, _)| p.as_str()).collect();
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(
            got, want,
            "{}: capture and fixtures disagree",
            s.pve_version
        );
    }
}

#[tokio::test]
async fn capture_aborts_on_transport_errors_and_records_http_ones() {
    let m = MockPve::new().on_err(
        Method::Get,
        "/version",
        PveError::Http {
            status: 403,
            message: "no".into(),
            errors: None,
        },
    );
    // /version failing at HTTP level is recorded; the next fetch has no route.
    assert!(matches!(
        capture_all(&ReadOnly::new(&m), CaptureLimits::default()).await,
        Err(PveError::Mock(_))
    ));
    let t = MockPve::new().on_err(Method::Get, "/version", PveError::Timeout);
    assert!(matches!(
        capture_all(&ReadOnly::new(&t), CaptureLimits::default()).await,
        Err(PveError::Timeout)
    ));
}

#[test]
fn write_set_refuses_a_version_that_is_not_digits_and_dots() {
    let out = std::env::temp_dir().join(format!("concord-fixture-test-{}", std::process::id()));
    for bad in ["../..", "", "9.2.", ".9", "9..2", "9.2/1", "9.2-1"] {
        let entry = Entry {
            path: "/version".to_string(),
            params: vec![],
            result: Ok(json!({"version": bad})),
        };
        let err = write_set(&out, vec![entry]).unwrap_err();
        assert!(err.contains("version"), "{bad}: {err}");
    }
    assert!(!out.exists(), "nothing may be written");
}

// ---- the read calls migration planning uses ----

/// Every captured `status/current` path of one guest kind, with its body.
fn guest_statuses<'a>(s: &'a FixtureSet, kind: &str) -> Vec<(String, u32, &'a Value)> {
    s.endpoints
        .iter()
        .filter(|(_, st, _)| *st == 200)
        .filter_map(|(path, _, body)| {
            let segs: Vec<&str> = path.split('/').collect();
            match segs.as_slice() {
                ["", "nodes", node, k, vmid, "status", "current"] if *k == kind => {
                    Some((node.to_string(), vmid.parse().ok()?, body))
                }
                _ => None,
            }
        })
        .collect()
}

#[tokio::test]
async fn read_calls_decode_every_captured_response() {
    let (mut qemu, mut lxc, mut bridges, mut logs, mut perms) = (0, 0, 0, 0, 0);
    for s in sets() {
        let m = s.mock();
        for n in m.nodes().await.unwrap() {
            let st = m.node_status(&n.node).await.unwrap();
            assert!(st.memory.total >= st.memory.used);
            assert!(st.pveversion.contains(&s.pve_version), "{}", st.pveversion);
            assert_eq!(st.loadavg.as_ref().map(Vec::len), Some(3));

            let stores = m.node_storages(&n.node).await.unwrap();
            assert!(!stores.is_empty());
            for sto in &stores {
                assert_eq!(sto.active, Some(true), "captured hosts have it up");
                assert!(sto.avail.is_some() && sto.total.is_some() && sto.used.is_some());
            }
            assert!(stores.iter().any(|x| x.has_content("images")));

            let net = api_path(&["nodes", &n.node, "network"]).unwrap();
            if s.data(&net).is_some() {
                bridges += 1;
                let b = m.node_bridges(&n.node).await.unwrap();
                assert!(b.iter().any(|i| i.kind == "bridge" && i.iface == "vmbr0"));
                let call = m.calls().pop().unwrap();
                assert_eq!(
                    call.params,
                    [("type".to_string(), "any_bridge".to_string())]
                );
            }
        }
        for (node, vmid, _) in guest_statuses(&s, "qemu") {
            qemu += 1;
            let g = m.qemu_status(&node, vmid).await.unwrap();
            assert_eq!(g.vmid, vmid);
            if g.status == GuestRunState::Running {
                assert!(g.running_machine.is_some() && g.running_qemu.is_some());
            }
        }
        for (node, vmid, _) in guest_statuses(&s, "lxc") {
            lxc += 1;
            let g = m.lxc_status(&node, vmid).await.unwrap();
            assert_eq!(g.vmid, vmid);
        }
        for (path, _, body) in &s.endpoints {
            if path.ends_with("/log") {
                logs += 1;
                let segs: Vec<&str> = path.split('/').collect();
                let upid = decode_segment(segs[4]);
                let lines = m.task_log(segs[2], &upid, 0, 20).await.unwrap();
                assert_eq!(lines.len(), body.as_array().unwrap().len());
                assert!(lines.iter().zip(1..).all(|(l, n)| l.n == n));
                let call = m.calls().pop().unwrap();
                assert_eq!(call.path, *path);
                assert_eq!(
                    call.params,
                    [("start", "0"), ("limit", "20")].map(|(k, v)| (k.into(), v.into()))
                );
            }
            if path == "/access/permissions" {
                perms += 1;
                let scope = body.as_object().unwrap().keys().next().unwrap().clone();
                let p = m.permissions(Some(&scope)).await.unwrap();
                assert!(p.has(&scope, "VM.Audit"));
                assert!(!p.has(&scope, "VM.Allocate"));
                assert!(!p.has("/storage/none", "VM.Audit"));
            }
        }
    }
    assert!(qemu >= 1 && lxc >= 1, "a guest of each kind was captured");
    assert!(
        bridges >= 1 && logs >= 2 && perms >= 1,
        "new reads captured"
    );
}

fn decode_segment(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

/// PSI is new in 9.2 and QEMU and LXC spell it differently, so both wire
/// shapes, and its absence, must decode.
#[tokio::test]
async fn pressure_decodes_as_number_string_or_absent() {
    let s = FixtureSet::committed("9.2.28").unwrap();
    let (node, vmid, qbody) = guest_statuses(&s, "qemu").remove(0);
    let (lnode, lvmid, lbody) = guest_statuses(&s, "lxc").remove(0);
    assert!(qbody["pressurecpusome"].is_number(), "QEMU sends numbers");
    assert!(lbody["pressurecpusome"].is_string(), "LXC sends strings");

    let with = |kind: &str, vmid: u32, node: &str, body: Value| {
        MockPve::new().on(
            Method::Get,
            &api_path(&["nodes", node, kind, &vmid.to_string(), "status", "current"]).unwrap(),
            body,
        )
    };
    let q = with("qemu", vmid, &node, qbody.clone());
    let g = q.qemu_status(&node, vmid).await.unwrap();
    assert_eq!(g.pressure.cpu_some, qbody["pressurecpusome"].as_f64());
    assert!(g.pressure.io_full.is_some() && g.pressure.memory_some.is_some());
    let l = with("lxc", lvmid, &lnode, lbody.clone());
    let g = l.lxc_status(&lnode, lvmid).await.unwrap();
    let want: f64 = lbody["pressurecpusome"].as_str().unwrap().parse().unwrap();
    assert_eq!(g.pressure.cpu_some, Some(want));

    // A host older than 9.2 sends none of them.
    let strip = |mut b: Value| {
        b.as_object_mut()
            .unwrap()
            .retain(|k, _| !k.starts_with("pressure"));
        b
    };
    let q = with("qemu", vmid, &node, strip(qbody.clone()));
    assert_eq!(
        q.qemu_status(&node, vmid).await.unwrap().pressure,
        Pressure::default()
    );
    let l = with("lxc", lvmid, &lnode, strip(lbody.clone()));
    assert_eq!(
        l.lxc_status(&lnode, lvmid).await.unwrap().pressure,
        Pressure::default()
    );

    // A stopped guest has no running machine.
    let mut stopped = qbody.clone();
    for k in ["running-machine", "running-qemu", "pid", "qmpstatus"] {
        stopped.as_object_mut().unwrap().remove(k);
    }
    stopped["status"] = json!("stopped");
    let q = with("qemu", vmid, &node, stopped);
    let g = q.qemu_status(&node, vmid).await.unwrap();
    assert_eq!(g.status, GuestRunState::Stopped);
    assert!(g.running_machine.is_none());
}

/// Booleans arrive as 0/1 (storage, network) or true/false (QEMU `agent`);
/// the lenient decoder takes both and refuses anything else.
#[tokio::test]
async fn storage_flags_accept_ints_and_bools_and_reject_junk() {
    let s = FixtureSet::committed("9.2.28").unwrap();
    let node = "node1";
    let path = api_path(&["nodes", node, "storage"]).unwrap();
    let mut body = s.data(&path).unwrap().clone();
    body[0]["active"] = json!(false);
    body[0]["enabled"] = json!(true);
    body[0]["shared"] = json!("1");
    let m = MockPve::new().on(Method::Get, &path, body.clone());
    let st = &m.node_storages(node).await.unwrap()[0];
    assert_eq!(
        (st.active, st.enabled, st.shared),
        (Some(false), Some(true), Some(true))
    );
    body[0]["active"] = json!(7);
    let m = MockPve::new().on(Method::Get, &path, body);
    assert!(matches!(
        m.node_storages(node).await,
        Err(PveError::Decode(_))
    ));
}

#[tokio::test]
async fn stop_task_sends_delete_and_nothing_else() {
    // Mock only: it is never run against a real host from this repo's tests.
    let (node, up) = (
        "node1",
        "UPID:node1:00001000:00010000:6955F140:vzdump:101:root@pam:",
    );
    let path = api_path(&["nodes", node, "tasks", up]).unwrap();
    let m = MockPve::new().on(Method::Delete, &path, Value::Null);
    m.stop_task(node, up).await.unwrap();
    let calls = m.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, Method::Delete);
    assert_eq!(calls[0].path, path);
    assert!(calls[0].params.is_empty());

    // A refusal, or a task whose log is gone (400 "no such task"), is an error.
    // Success only means the task is not running any more: PVE answers `null`
    // for a finished task too, so Ok is not proof that this call stopped it.
    let m = MockPve::new().on_err(
        Method::Delete,
        &path,
        PveError::Http {
            status: 403,
            message: "Permission check failed".into(),
            errors: None,
        },
    );
    assert!(matches!(
        m.stop_task(node, up).await,
        Err(PveError::Http { status: 403, .. })
    ));
    // A hostile id cannot add path components.
    assert!(matches!(
        m.stop_task(node, "..").await,
        Err(PveError::InvalidRequest(_))
    ));
}

#[tokio::test]
async fn permissions_without_a_path_sends_no_query() {
    let m = MockPve::new().on(
        Method::Get,
        "/access/permissions",
        json!({"/": {"Sys.Audit": 1}, "/vms/101": {"VM.Audit": 0}}),
    );
    let p = m.permissions(None).await.unwrap();
    assert!(m.calls()[0].params.is_empty());
    assert!(p.has("/", "Sys.Audit"));
    // Held without propagating still counts as held.
    assert!(p.has("/vms/101", "VM.Audit"));
}

#[tokio::test]
async fn node_status_needs_only_memory_cpu_and_version() {
    // Hand-written, not captured: an older release without the informational
    // sub-objects must still decode, so preflight is not lost with them.
    let m = MockPve::new().on(
        Method::Get,
        "/nodes/node1/status",
        json!({"cpu": 0.5, "memory": {"free": 1, "total": 4, "used": 3},
               "pveversion": "pve-manager/9.0.0/abc"}),
    );
    let st = m.node_status("node1").await.unwrap();
    assert!(st.boot_info.is_none() && st.current_kernel.is_none() && st.cpuinfo.is_none());
    assert!(st.rootfs.is_none() && st.loadavg.is_none());
    // The planning fields stay required.
    let m = MockPve::new().on(
        Method::Get,
        "/nodes/node1/status",
        json!({"cpu": 0.5, "pveversion": "x"}),
    );
    assert!(matches!(
        m.node_status("node1").await,
        Err(PveError::Decode(_))
    ));
}

#[tokio::test]
async fn an_empty_guest_list_is_a_valid_answer() {
    // Hand-written, not captured: a fresh node lists no guests (`[]`). No
    // committed capture has this shape any more, so it is pinned here.
    let m = MockPve::new()
        .on(Method::Get, "/nodes/node1/qemu", json!([]))
        .on(Method::Get, "/nodes/node1/lxc", json!([]));
    for kind in ["qemu", "lxc"] {
        let v = m
            .request(Method::Get, &format!("/nodes/node1/{kind}"), &[])
            .await
            .unwrap();
        assert_eq!(v, json!([]));
    }
}

#[test]
fn synthesised_task_log_lines_are_not_real_output() {
    // PVE answers these with HTTP 200 (PVE::Tools::dump_logfile).
    let line = |n, t: &str| TaskLogLine { n, t: t.into() };
    assert!(real_log_lines(&[line(1, "no content")]).is_empty());
    assert!(
        real_log_lines(&[line(1, "unable to open file - No such file or directory")]).is_empty()
    );
    // A real log that happens to say the same thing is kept when it has more lines.
    let real = [line(1, "no content"), line(2, "TASK OK")];
    assert_eq!(real_log_lines(&real), real);
    assert!(real_log_lines(&[]).is_empty());
}
