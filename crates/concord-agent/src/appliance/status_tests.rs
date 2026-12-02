//! The status page: its fixed key list, what must never appear on it, its sensors, its refusals
//! and limits, and the listener over a real socket.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use concord_core::appliance::{Pool, Vdev};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

use super::board::tests::{tree, PROFILE};
use super::board::BoardProfile;
use super::fake::{fake_app, Fakes, FAKE_ACTION_TOKEN, FAKE_INVENTORY_TOKEN};
use super::guests::GuestStats;
use super::http::{router as api_router, ApplianceApp};
use super::status::{
    read_hwmon, router, serve, AlertClock, AlertJson, CoreUse, Limits, RateLimit, StatusPage,
    MAX_JSON_BYTES, PAGE, STATUS_TTL,
};
use super::sys::SysRoot;
use super::zfs::{Dataset, ZfsSnapshot};
use crate::http::set_peer;

fn w(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

/// The SG-1100's sensors as §26 describes them: three switch PHY sensors found by name (their
/// numbers are not in name order), no SoC thermal, no fan. The exact driver names are not known
/// yet; only the `*switch*` pattern is.
fn sg1100_sensors(root: &Path) {
    for (n, name, milli) in [
        (4, "mv88e6141_switch0", "41000"),
        (7, "mv88e6141_switch1", "47500"),
        (2, "mv88e6141_switch2", "44000"),
        // Hotter, but not a switch sensor.
        (9, "nvme", "90000"),
    ] {
        w(
            root,
            &format!("sys/class/hwmon/hwmon{n}/name"),
            &format!("{name}\n"),
        );
        w(
            root,
            &format!("sys/class/hwmon/hwmon{n}/temp1_input"),
            &format!("{milli}\n"),
        );
    }
}

const GUEST_NAME: &str = "plexfiler-x7";
const GUEST_IP: &str = "192.0.2.77";
const POOL_NAME: &str = "zqpoolname";
const HOSTID: &str = "a8c0ffee";
const CONTROLLER_IP: &str = "192.0.2.20";
const PEER: &str = "198.51.100.5";

struct Page {
    page: Arc<StatusPage>,
    app: ApplianceApp,
    fakes: Fakes,
    dir: tempfile::TempDir,
}

fn pool(state: &str) -> Pool {
    Pool {
        name: POOL_NAME.into(),
        guid: "4242".into(),
        state: state.into(),
        size: 1000,
        alloc: 400,
        free: 600,
        frag: None,
        scan: None,
        vdevs: vec![Vdev {
            name: None,
            by_id: Some("usb-Example_Disk_0001-0:0".into()),
            state: if state == "ONLINE" {
                "ONLINE"
            } else {
                "UNAVAIL"
            }
            .into(),
            read: 0,
            write: 0,
            cksum: 0,
            children: Vec::new(),
        }],
        zfs_version: None,
        upgrade_available: false,
    }
}

fn snapshot(pools: Vec<Pool>) -> ZfsSnapshot {
    ZfsSnapshot {
        datasets: pools
            .iter()
            .map(|p| Dataset {
                name: format!("{}/concord", p.name),
                used: 1,
                avail: 1,
            })
            .collect(),
        pools,
    }
}

fn board_with(limiter: RateLimit) -> Page {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    tree(root);
    sg1100_sensors(root);
    w(root, "proc/uptime", "3600.25 100.00\n");
    w(root, "proc/loadavg", "0.10 0.20 0.30 1/100 4242\n");
    w(
        root,
        "proc/stat",
        "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 50 0 50 350 50 0 0 0 0 0\ncpu1 50 0 50 350 50 0 0 0 0 0\n",
    );
    w(
        root,
        "proc/pressure/cpu",
        "some avg10=1.50 avg60=0.16 avg300=0.41 total=1\n",
    );
    w(
        root,
        "proc/pressure/memory",
        "some avg10=0.25 avg60=0.16 avg300=0.41 total=1\nfull avg10=0.05 avg60=0 avg300=0 total=1\n",
    );
    w(
        root,
        "proc/pressure/io",
        "some avg10=22.49 avg60=19.70 avg300=18.33 total=1\nfull avg10=3.00 avg60=0 avg300=0 total=1\n",
    );
    w(
        root,
        "proc/spl/kstat/zfs/arcstats",
        "name type data\nc_max 4 204800\nsize 4 102400\n",
    );
    w(root, "sys/block/zram0/disksize", "268435456\n");
    w(root, "state/concord/hostid", &format!("{HOSTID}\n"));
    let (app, fakes) = fake_app(
        "boardnode-secret",
        BoardProfile::parse(PROFILE).unwrap(),
        root,
    );
    *fakes.zfs.snapshot.lock().unwrap() = Ok(snapshot(vec![pool("ONLINE")]));
    fakes.guests.configs.lock().unwrap().insert(
        200,
        format!(
            "arch: arm64\nhostname: {GUEST_NAME}\nmemory: 128\nrootfs: {POOL_NAME}:subvol-200-disk-0,size=4G\n\
             mp0: /pool/mnt/secretvideo,mp=/mnt/video\nnet0: name=eth0,bridge=br0,ip={GUEST_IP}/24,type=veth\n"
        ),
    );
    fakes.guests.running.lock().unwrap().insert(200, Some(4321));
    fakes.guests.stats.lock().unwrap().insert(
        200,
        GuestStats {
            mem: Some(1 << 20),
            ..GuestStats::default()
        },
    );
    let page = StatusPage::with(app.clone(), Duration::ZERO, limiter);
    Page {
        page,
        app,
        fakes,
        dir,
    }
}

fn board() -> Page {
    board_with(RateLimit::new(256, Duration::from_secs(10), 1000))
}

type Answer = (StatusCode, axum::http::HeaderMap, Vec<u8>);

async fn call(app: &Router, method: Method, path: &str, ip: &str) -> Answer {
    let mut r = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .unwrap();
    set_peer(&mut r, SocketAddr::new(ip.parse().unwrap(), 40000));
    let resp = app.clone().oneshot(r).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, body.to_vec())
}

async fn get_json(p: &Page) -> (Value, String) {
    let (s, _, body) = call(&router(p.page.clone()), Method::GET, "/status.json", PEER).await;
    assert_eq!(s, StatusCode::OK);
    (
        serde_json::from_slice(&body).unwrap(),
        String::from_utf8(body).unwrap(),
    )
}

/// Every key of a JSON value as a path; the elements of an array are `[]`.
fn key_paths(v: &Value) -> BTreeSet<String> {
    fn walk(v: &Value, at: &str, out: &mut BTreeSet<String>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let p = if at.is_empty() {
                        k.clone()
                    } else {
                        format!("{at}.{k}")
                    };
                    out.insert(p.clone());
                    walk(x, &p, out);
                }
            }
            Value::Array(a) => {
                for x in a {
                    let p = format!("{at}[]");
                    out.insert(p.clone());
                    walk(x, &p, out);
                }
            }
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    walk(v, "", &mut out);
    out
}

/// THE allow-list. A field added to the page's JSON must be added here, which is the moment to ask
/// whether it belongs on a page with no password.
const KEYS: &[&str] = &[
    "alerts",
    "alerts[]",
    "alerts[].kind",
    "alerts[].since",
    "complete",
    "controller_last_contact",
    "cpu",
    "cpu.cores_pct",
    "cpu.cores_pct[]",
    "cpu.use_pct",
    "fan_rpm",
    "generated_at",
    "healthy",
    "image",
    "image.pending_trial",
    "image.slot",
    "image.trial",
    "image.version",
    "load",
    "load[]",
    "memory",
    "memory.arc_bytes",
    "memory.arc_max_bytes",
    "memory.available_bytes",
    "memory.swap_total_bytes",
    "memory.swap_used_bytes",
    "memory.total_bytes",
    "memory.zram_size_bytes",
    "pools",
    "pools[]",
    "pools[].link_mbps",
    "pools[].state",
    "pressure",
    "pressure.cpu",
    "pressure.cpu.full_avg10",
    "pressure.cpu.some_avg10",
    "pressure.io",
    "pressure.io.full_avg10",
    "pressure.io.some_avg10",
    "pressure.memory",
    "pressure.memory.full_avg10",
    "pressure.memory.some_avg10",
    "temps",
    "temps.cpu_c",
    "temps.cpu_note",
    "temps.switch_c",
    "uptime_s",
];

fn expected_keys() -> BTreeSet<String> {
    KEYS.iter().map(|k| k.to_string()).collect()
}

#[tokio::test]
async fn the_json_has_exactly_the_listed_keys_whatever_the_board() {
    let b = board();
    // Give the page something in every list: an alert, a pool, cores, a fan.
    *b.fakes.zfs.snapshot.lock().unwrap() = Ok(snapshot(vec![pool("SUSPENDED")]));
    w(b.dir.path(), "sys/class/hwmon/hwmon1/name", "fan_ctrl\n");
    w(b.dir.path(), "sys/class/hwmon/hwmon1/fan1_input", "3000\n");
    let _ = get_json(&b).await; // the first read has no CPU figures yet
    let (full, _) = get_json(&b).await;
    assert_eq!(key_paths(&full), expected_keys(), "{full}");

    // A board with nothing readable has the same keys but for the contents of lists.
    let bare = tempfile::tempdir().unwrap();
    let (app, _) = fake_app("n", BoardProfile::parse(PROFILE).unwrap(), bare.path());
    let page = StatusPage::with(app, Duration::ZERO, RateLimit::default());
    let v = serde_json::to_value(page.build()).unwrap();
    let skeleton = |s: &BTreeSet<String>| {
        s.iter()
            .filter(|k| !k.contains("[]"))
            .cloned()
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(skeleton(&key_paths(&v)), skeleton(&expected_keys()), "{v}");
    assert_eq!(v["complete"], false);
}

#[tokio::test]
async fn nothing_that_names_a_guest_a_pool_a_path_or_a_secret_reaches_the_page() {
    let b = board();
    // Raise every alert whose details name something: a pool that is gone, a failing check whose
    // detail has a path in it, and a rolled-back update.
    *b.fakes.zfs.snapshot.lock().unwrap() = Ok(snapshot(vec![pool("SUSPENDED")]));
    *b.fakes.bootctl.status.lock().unwrap() = Ok(super::fake::STATUS_NORMAL
        .replace("last_trial_failed=-", "last_trial_failed=B")
        .replace("trial=-", "trial=B"));
    *b.fakes.guests.broken.lock().unwrap() =
        Some("cannot read /state/concord/guests/200.conf".into());
    // The controller reaches the API, so its address is in the process.
    let mut r = Request::builder()
        .uri("/v1/appliance")
        .header("authorization", format!("Bearer {FAKE_INVENTORY_TOKEN}"))
        .body(Body::empty())
        .unwrap();
    set_peer(
        &mut r,
        SocketAddr::new(CONTROLLER_IP.parse().unwrap(), 4000),
    );
    assert_eq!(
        api_router(b.app.clone()).oneshot(r).await.unwrap().status(),
        StatusCode::OK
    );

    let (v, text) = get_json(&b).await;
    let kinds: Vec<&str> = v["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["kind"].as_str().unwrap())
        .collect();
    assert!(
        kinds.contains(&"pool_unhealthy")
            && kinds.contains(&"health_check")
            && kinds.contains(&"trial_failed"),
        "{kinds:?}"
    );
    assert!(v["controller_last_contact"].is_u64());

    // The card does hold these, so the page is where they stop.
    *b.fakes.guests.broken.lock().unwrap() = None;
    let card = serde_json::to_string(&super::card::build(&b.app).unwrap()).unwrap();
    for n in [
        POOL_NAME,
        "usb-Example_Disk_0001-0:0",
        "02:00:00:aa:bb:01",
        "0123456789abcdef0123456789abcdef",
        "AA:BB:CC",
        "boardnode-secret",
    ] {
        assert!(
            card.contains(n),
            "the fixture no longer puts {n} on the card, so the test says nothing about it"
        );
    }
    for n in [
        GUEST_NAME,
        GUEST_IP,
        POOL_NAME,
        "subvol-200",
        "/pool/mnt",
        "secretvideo",
        "/state/concord",
        "guests/200",
        "usb-Example",
        "wwn-",
        HOSTID,
        "hostid",
        FAKE_INVENTORY_TOKEN,
        FAKE_ACTION_TOKEN,
        "AA:BB:CC",
        "02:00:00:aa",
        "0123456789abcdef",
        "boardnode-secret",
        CONTROLLER_IP,
        "sha256",
        "fenced",
    ] {
        assert!(!text.contains(n), "the JSON carries {n:?}: {text}");
        assert!(!PAGE.contains(n), "the page carries {n:?}");
    }
}

#[test]
fn the_switch_temp_is_the_hottest_switch_sensor_found_by_name() {
    let d = tempfile::tempdir().unwrap();
    sg1100_sensors(d.path());
    let h = read_hwmon(&SysRoot::under(d.path()));
    // The hottest switch is hwmon7, neither first nor last, and the hotter nvme is not a switch.
    assert_eq!(h.switch_c, Some(47.5));
    // No SoC thermal on the SG-1100, and no fan.
    assert_eq!((h.cpu_c, h.fan_rpm), (None, None));

    // Numbered in another order: the answer does not change.
    let e = tempfile::tempdir().unwrap();
    for (n, name, milli) in [
        (0, "mv88e6141_switch1", "47500"),
        (1, "mv88e6141_switch0", "41000"),
        (2, "nvme", "99000"),
    ] {
        w(
            e.path(),
            &format!("sys/class/hwmon/hwmon{n}/name"),
            &format!("{name}\n"),
        );
        w(
            e.path(),
            &format!("sys/class/hwmon/hwmon{n}/temp1_input"),
            &format!("{milli}\n"),
        );
    }
    assert_eq!(read_hwmon(&SysRoot::under(e.path())).switch_c, Some(47.5));

    // A sensor at index 0 is not the switch because of where it is, and a switch whose reading
    // cannot be parsed gives no reading.
    let f = tempfile::tempdir().unwrap();
    w(f.path(), "sys/class/hwmon/hwmon0/name", "nvme\n");
    w(f.path(), "sys/class/hwmon/hwmon0/temp1_input", "50000\n");
    w(
        f.path(),
        "sys/class/hwmon/hwmon1/name",
        "mv88e6141_switch0\n",
    );
    w(
        f.path(),
        "sys/class/hwmon/hwmon1/temp1_input",
        "not a number\n",
    );
    assert_eq!(read_hwmon(&SysRoot::under(f.path())), Default::default());

    // A board with no hwmon at all.
    let g = tempfile::tempdir().unwrap();
    assert_eq!(read_hwmon(&SysRoot::under(g.path())), Default::default());
}

#[tokio::test]
async fn the_cpu_temp_says_it_is_not_available_unless_the_board_has_one() {
    let b = board();
    let (v, _) = get_json(&b).await;
    assert_eq!(v["temps"]["switch_c"], 47.5);
    assert_eq!(v["temps"]["cpu_c"], Value::Null);
    assert_eq!(v["temps"]["cpu_note"], "not available on this board");
    assert_eq!(v["fan_rpm"], Value::Null);

    // A board with a SoC sensor and a fan shows both, and drops the note.
    w(b.dir.path(), "sys/class/hwmon/hwmon3/name", "cpu_thermal\n");
    w(
        b.dir.path(),
        "sys/class/hwmon/hwmon3/temp1_input",
        "61250\n",
    );
    w(b.dir.path(), "sys/class/hwmon/hwmon3/fan1_input", "2400\n");
    let (v, _) = get_json(&b).await;
    assert_eq!(v["temps"]["cpu_c"], 61.3);
    assert_eq!(v["temps"]["cpu_note"], Value::Null);
    assert_eq!(v["fan_rpm"], 2400);
}

#[tokio::test]
async fn what_the_board_reports_is_what_the_page_shows() {
    let b = board();
    let (v, _) = get_json(&b).await;
    assert_eq!(v["complete"], true);
    assert_eq!(v["uptime_s"], 3600);
    assert_eq!(v["load"], json!([0.1, 0.2, 0.3]));
    assert_eq!(v["image"]["slot"], "A");
    assert_eq!(v["image"]["version"], concord_core::VERSION);
    assert_eq!(v["image"]["trial"], false);
    assert_eq!(v["image"]["pending_trial"], Value::Null);
    assert_eq!(v["memory"]["total_bytes"], 973824u64 * 1024);
    assert_eq!(v["memory"]["available_bytes"], 800000u64 * 1024);
    assert_eq!(v["memory"]["swap_used_bytes"], 0);
    assert_eq!(v["memory"]["arc_bytes"], 102400);
    assert_eq!(v["memory"]["arc_max_bytes"], 204800);
    assert_eq!(v["memory"]["zram_size_bytes"], 268435456u64);
    assert_eq!(
        v["pressure"]["cpu"],
        json!({"some_avg10": 1.5, "full_avg10": null})
    );
    assert_eq!(v["pressure"]["io"]["full_avg10"], 3.0);
    // One pool, ONLINE, on the USB 3 port. It is not named.
    assert_eq!(v["pools"], json!([{"state": "ONLINE", "link_mbps": 5000}]));
    assert_eq!(v["alerts"], json!([]));
    // Nobody has called the API, and the health gate has not run.
    assert_eq!(v["controller_last_contact"], Value::Null);
    assert_eq!(v["healthy"], false);
    // The first read has no CPU figures; the second does.
    assert_eq!(v["cpu"]["use_pct"], Value::Null);
    w(
        b.dir.path(),
        "proc/stat",
        "cpu  130 0 120 840 110 0 0 0 0 0\ncpu0 80 0 70 390 60 0 0 0 0 0\ncpu1 50 0 50 450 50 0 0 0 0 0\n",
    );
    let (v, _) = get_json(&b).await;
    assert_eq!(v["cpu"]["use_pct"], 25.0);
    assert_eq!(v["cpu"]["cores_pct"], json!([50.0, 0.0]));

    // The pool's disk fell back to USB 2: the page shows the slow link.
    w(
        b.dir.path(),
        "sys/devices/platform/soc/usb1/1-1/speed",
        "480\n",
    );
    let (v, _) = get_json(&b).await;
    assert_eq!(v["pools"][0]["link_mbps"], 480);
}

#[tokio::test]
async fn the_page_still_answers_when_the_card_cannot_be_read() {
    let b = board();
    // The card needs the base MAC; without it the controller's own card is an error too.
    std::fs::remove_file(b.dir.path().join("sys/class/net/end0/address")).unwrap();
    let (v, _) = get_json(&b).await;
    assert_eq!(v["complete"], false);
    assert_eq!((&v["pools"], &v["alerts"]), (&json!([]), &json!([])));
    assert_eq!(v["image"]["slot"], Value::Null);
    assert_eq!(v["temps"]["switch_c"], 47.5);
    assert_eq!(v["uptime_s"], 3600);
}

#[test]
fn alerts_carry_the_time_this_agent_first_saw_them() {
    let c = AlertClock::default();
    let set = |k: &[&'static str]| k.iter().copied().collect::<BTreeSet<_>>();
    let at = |v: Vec<AlertJson>| v.into_iter().map(|a| (a.kind, a.since)).collect::<Vec<_>>();
    assert_eq!(
        at(c.observe(&set(&["pool_unhealthy"]), 100)),
        [("pool_unhealthy".to_string(), 100)]
    );
    // Still there later: the first time stands. A second kind gets its own.
    assert_eq!(
        at(c.observe(&set(&["pool_unhealthy", "health_check"]), 160)),
        [
            ("health_check".to_string(), 160),
            ("pool_unhealthy".to_string(), 100)
        ]
    );
    // Gone, then back: a new time, not the old one.
    assert!(c.observe(&set(&[]), 200).is_empty());
    assert_eq!(
        at(c.observe(&set(&["pool_unhealthy"]), 300)),
        [("pool_unhealthy".to_string(), 300)]
    );
}

#[tokio::test]
async fn an_alert_keeps_its_time_across_reads_and_goes_when_it_clears() {
    let b = board();
    *b.fakes.zfs.snapshot.lock().unwrap() = Ok(snapshot(vec![pool("DEGRADED")]));
    let (first, _) = get_json(&b).await;
    assert_eq!(first["alerts"][0]["kind"], "pool_unhealthy");
    let since = first["alerts"][0]["since"].as_u64().unwrap();
    let (again, _) = get_json(&b).await;
    assert_eq!(again["alerts"][0]["since"], since);
    *b.fakes.zfs.snapshot.lock().unwrap() = Ok(snapshot(vec![pool("ONLINE")]));
    let (gone, _) = get_json(&b).await;
    assert_eq!(gone["alerts"], json!([]));
}

#[tokio::test]
async fn controller_contact_is_a_valid_token_reaching_the_api_and_nothing_else() {
    let b = board();
    let api = api_router(b.app.clone());
    assert_eq!(b.app.last_contact(), None);
    let from = |uri: &str, token: Option<&str>| {
        let mut r = Request::builder().uri(uri.to_string());
        if let Some(t) = token {
            r = r.header("authorization", format!("Bearer {t}"));
        }
        let mut r = r.body(Body::empty()).unwrap();
        set_peer(
            &mut r,
            SocketAddr::new(CONTROLLER_IP.parse().unwrap(), 4000),
        );
        r
    };
    // A wrong token, none, and the public health route (what the board's own gate calls).
    for r in [
        from("/v1/appliance", Some("not-a-token")),
        from("/v1/appliance", None),
        from("/v1/health", None),
    ] {
        let _ = api.clone().oneshot(r).await.unwrap();
        assert_eq!(b.app.last_contact(), None);
    }
    let r = from("/v1/version", Some(FAKE_INVENTORY_TOKEN));
    assert_eq!(api.oneshot(r).await.unwrap().status(), StatusCode::OK);
    assert!(b.app.last_contact().is_some());
}

#[test]
fn cpu_use_is_between_two_reads_per_core_and_in_total() {
    let u = CoreUse::default();
    let a = "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 50 0 50 350 50 0 0 0 0 0\ncpu1 50 0 50 350 50 0 0 0 0 0\nintr 1\n";
    assert_eq!(u.sample(a), [None, None, None]);
    // cpu0 ran half of 100 jiffies, cpu1 was idle for 100: a quarter of the 200 in all.
    let b = "cpu  130 0 120 840 110 0 0 0 0 0\ncpu0 80 0 70 390 60 0 0 0 0 0\ncpu1 50 0 50 450 50 0 0 0 0 0\n";
    assert_eq!(u.sample(b), [Some(25.0), Some(50.0), Some(0.0)]);
    // The same text again, in the same tick: the figures stay.
    assert_eq!(u.sample(b), [Some(25.0), Some(50.0), Some(0.0)]);
    // No /proc/stat: no figures, and no failure.
    assert!(CoreUse::default().sample("").is_empty());
}

#[tokio::test]
async fn the_json_is_bounded_whatever_the_board_has() {
    let b = board();
    let mut stat = String::from("cpu  100 0 100 700 100 0 0 0 0 0\n");
    for i in 0..200 {
        stat.push_str(&format!("cpu{i} 1 0 1 7 1 0 0 0 0 0\n"));
    }
    w(b.dir.path(), "proc/stat", &stat);
    for n in 20..120 {
        w(
            b.dir.path(),
            &format!("sys/class/hwmon/hwmon{n}/name"),
            "mv88e6141_switch9\n",
        );
        w(
            b.dir.path(),
            &format!("sys/class/hwmon/hwmon{n}/temp1_input"),
            "1000\n",
        );
    }
    let many: Vec<Pool> = (0..40)
        .map(|i| Pool {
            name: format!("p{i}"),
            guid: i.to_string(),
            ..pool("DEGRADED")
        })
        .collect();
    *b.fakes.zfs.snapshot.lock().unwrap() = Ok(snapshot(many));
    let _ = get_json(&b).await;
    let (v, text) = get_json(&b).await;
    assert_eq!(v["cpu"]["cores_pct"].as_array().unwrap().len(), 64);
    assert_eq!(v["pools"].as_array().unwrap().len(), 16);
    assert!(text.len() < MAX_JSON_BYTES / 2, "{}", text.len());
}

#[test]
fn the_rate_limit_is_per_client_and_its_table_stays_bounded() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let t0 = Instant::now();
    let l = RateLimit::new(4, Duration::from_secs(10), 3);
    for _ in 0..3 {
        assert!(l.admit(ip("198.51.100.1"), t0));
    }
    assert!(
        !l.admit(ip("198.51.100.1"), t0),
        "a fourth in the window is refused"
    );
    assert!(
        l.admit(ip("198.51.100.2"), t0),
        "another client is not affected"
    );
    // The window over: the client is let in again.
    assert!(l.admit(ip("198.51.100.1"), t0 + Duration::from_secs(10)));
    // An IPv6 client is its /64, and a v4-mapped address is its v4 address.
    let l6 = RateLimit::new(8, Duration::from_secs(10), 1);
    assert!(l6.admit(ip("2001:db8::1"), t0));
    assert!(!l6.admit(ip("2001:db8::ffff:2"), t0));
    assert!(l6.admit(ip("2001:db8:0:1::1"), t0));
    assert!(l6.admit(ip("198.51.100.9"), t0));
    let mapped = IpAddr::V6(std::net::Ipv4Addr::new(198, 51, 100, 9).to_ipv6_mapped());
    assert!(!l6.admit(mapped, t0));

    // A flood of addresses cannot grow the table: it holds at its limit and refuses the rest.
    let flood = RateLimit::new(4, Duration::from_secs(10), 3);
    let mut admitted = 0;
    for i in 0..1000u32 {
        if flood.admit(IpAddr::from([10, (i >> 8) as u8, i as u8, 1]), t0) {
            admitted += 1;
        }
        assert!(flood.len() <= 4);
    }
    assert_eq!(admitted, 4);
    // Once their windows are over, new clients get in again, and the table is still bounded.
    assert!(flood.admit(ip("203.0.113.1"), t0 + Duration::from_secs(11)));
    assert!(flood.len() <= 4);
}

#[tokio::test]
async fn too_many_requests_from_one_client_get_429_at_the_page() {
    let b = board_with(RateLimit::new(8, Duration::from_secs(60), 3));
    let app = router(b.page.clone());
    for _ in 0..3 {
        assert_eq!(call(&app, Method::GET, "/", PEER).await.0, StatusCode::OK);
    }
    let (s, h, _) = call(&app, Method::GET, "/status.json", PEER).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert!(h.contains_key("retry-after"));
    // Refusals count too, so a client cannot probe paths for free.
    let other = "198.51.100.6";
    assert_eq!(
        call(&app, Method::GET, "/nope", other).await.0,
        StatusCode::NOT_FOUND
    );
    for _ in 0..2 {
        let _ = call(&app, Method::POST, "/", other).await;
    }
    assert_eq!(
        call(&app, Method::GET, "/", other).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Someone else still gets the page.
    assert_eq!(
        call(&app, Method::GET, "/", "198.51.100.7").await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn only_get_of_the_page_and_the_json_is_served() {
    let b = board();
    let app = router(b.page.clone());
    let (s, h, body) = call(&app, Method::GET, "/", PEER).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["content-type"], "text/html; charset=utf-8");
    assert_eq!(h["cache-control"], "no-store");
    assert!(h["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("default-src 'none'"));
    assert_eq!(body, PAGE.as_bytes());
    let (s, h, body) = call(&app, Method::GET, "/status.json", PEER).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["content-type"], "application/json");
    assert!(serde_json::from_slice::<Value>(&body).unwrap().is_object());

    for m in [
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::PATCH,
        Method::HEAD,
        Method::OPTIONS,
    ] {
        for path in ["/", "/status.json", "/nope"] {
            let (s, h, _) = call(&app, m.clone(), path, PEER).await;
            assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED, "{m} {path}");
            assert_eq!(h["allow"], "GET");
        }
    }
    for path in [
        "/nope",
        "/status",
        "/status.json/x",
        "//",
        "/v1/appliance",
        "/v1/health",
        "/index.html",
        "/status.json/",
    ] {
        assert_eq!(
            call(&app, Method::GET, path, PEER).await.0,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    // No cookie is ever set, on any answer.
    for (m, p) in [
        (Method::GET, "/"),
        (Method::GET, "/status.json"),
        (Method::GET, "/nope"),
        (Method::POST, "/"),
    ] {
        assert!(!call(&app, m, p, PEER).await.1.contains_key("set-cookie"));
    }
    // A GET that claims a body is refused unread.
    let mut r = Request::builder()
        .uri("/")
        .header("content-length", "5")
        .body(Body::empty())
        .unwrap();
    set_peer(&mut r, SocketAddr::new(PEER.parse().unwrap(), 1));
    assert_eq!(
        app.clone().oneshot(r).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
}

#[test]
fn the_page_is_self_contained_and_takes_no_input() {
    for banned in [
        "http:",
        "https:",
        "//",
        "<form",
        "<input",
        "<textarea",
        "<select",
        "<button",
        "<link",
        "<iframe",
        "<img",
        "src=",
        "@import",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "cookie",
        "localStorage",
        "sessionStorage",
        "XMLHttpRequest",
        "method:",
        "POST",
    ] {
        assert!(!PAGE.contains(banned), "the page contains {banned:?}");
    }
    assert!(PAGE.contains("name=\"viewport\""));
    assert!(PAGE.len() < 16 * 1024, "{}", PAGE.len());
    // The one thing it fetches is the board's own JSON.
    assert_eq!(PAGE.matches("fetch(").count(), 1);
    assert!(PAGE.contains("fetch(\"/status.json\""));
}

#[tokio::test]
async fn a_status_is_shared_for_a_moment_and_rebuilt_after() {
    let b = board();
    let shared = StatusPage::with(b.app.clone(), STATUS_TTL, RateLimit::default());
    let first = shared.body().unwrap();
    // A change on the board is not seen inside the sharing time.
    *b.fakes.zfs.snapshot.lock().unwrap() = Ok(snapshot(vec![pool("DEGRADED")]));
    assert!(Arc::ptr_eq(&first, &shared.body().unwrap()));
    let fresh = StatusPage::with(b.app.clone(), Duration::ZERO, RateLimit::default());
    let text = String::from_utf8(fresh.body().unwrap().to_vec()).unwrap();
    assert!(text.contains("DEGRADED"));
}

#[test]
fn a_build_under_way_is_not_joined_by_every_viewer() {
    let b = board();
    // A build is under way (a host tool that does not answer): a viewer with nothing to show is
    // told so at once instead of waiting.
    let hold = b.page.building.lock().unwrap();
    assert!(b.page.body().is_err());
    drop(hold);
    let first = b.page.body().unwrap();
    // With a body that is old enough to rebuild but not stale, the viewer gets that one.
    let hold = b.page.building.lock().unwrap();
    assert!(Arc::ptr_eq(&first, &b.page.body().unwrap()));
    drop(hold);
    assert!(!Arc::ptr_eq(&first, &b.page.body().unwrap()));
}

// ---------------------------------------------------------------------------------------------
// The listener
// ---------------------------------------------------------------------------------------------

async fn listen(limits: Limits) -> (SocketAddr, Page) {
    let b = board();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(serve(l, router(b.page.clone()), limits));
    (addr, b)
}

/// What the server sends before it closes the connection; `None` if it had not closed within
/// `wait`.
async fn exchange(addr: SocketAddr, request: &[u8], wait: Duration) -> Option<String> {
    let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
    s.write_all(request).await.ok()?;
    let mut out = Vec::new();
    // A connection the server closed with our bytes unread ends in a reset, which is closed too.
    tokio::time::timeout(wait, s.read_to_end(&mut out))
        .await
        .ok()?
        .ok();
    Some(String::from_utf8_lossy(&out).into_owned())
}

#[tokio::test]
async fn the_listener_serves_plain_http_one_request_a_connection() {
    let (addr, _b) = listen(Limits::default()).await;
    let five = Duration::from_secs(5);
    let ok = exchange(addr, b"GET /status.json HTTP/1.1\r\nHost: x\r\n\r\n", five)
        .await
        .unwrap();
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert!(
        ok.to_ascii_lowercase().contains("connection: close"),
        "{ok}"
    );
    assert!(ok.contains("\"generated_at\""));
    let page = exchange(addr, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", five)
        .await
        .unwrap();
    assert!(page.starts_with("HTTP/1.1 200") && page.contains("<!doctype html>"));
    let no = exchange(
        addr,
        b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
        five,
    )
    .await
    .unwrap();
    assert!(no.starts_with("HTTP/1.1 405"), "{no}");
    // Bytes that are not HTTP get no page.
    let junk = exchange(addr, b"\x16\x03\x01 not http\r\n\r\n", five)
        .await
        .unwrap_or_default();
    assert!(!junk.contains("200 OK"), "{junk}");
}

#[tokio::test]
async fn a_slow_client_cannot_hold_a_connection() {
    // A head that never finishes is dropped at the header timeout.
    let (addr, _b) = listen(Limits {
        header_timeout: Duration::from_millis(200),
        lifetime: Duration::from_secs(60),
        connections: 16,
    })
    .await;
    let started = Instant::now();
    let r = exchange(addr, b"GET / HT", Duration::from_secs(5)).await;
    assert!(r.is_some(), "the server held the connection past 5 s");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(!r.unwrap().contains("200 OK"));

    // And a connection ends at its lifetime whatever the client is doing.
    let (addr, _b) = listen(Limits {
        header_timeout: Duration::from_secs(60),
        lifetime: Duration::from_millis(300),
        connections: 16,
    })
    .await;
    let started = Instant::now();
    assert!(exchange(addr, b"GET / HT", Duration::from_secs(5))
        .await
        .is_some());
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn connections_past_the_limit_are_closed_unanswered() {
    let (addr, _b) = listen(Limits {
        header_timeout: Duration::from_secs(30),
        lifetime: Duration::from_secs(30),
        connections: 1,
    })
    .await;
    // One client holds the only slot with a head it never finishes.
    let mut hold = tokio::net::TcpStream::connect(addr).await.unwrap();
    hold.write_all(b"GET / HT").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let r = exchange(
        addr,
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(r.as_deref(), Some(""), "{r:?}");
    drop(hold);
}
