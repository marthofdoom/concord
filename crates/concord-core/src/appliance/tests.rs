use super::*;

// Outputs in the exact format `concord-bootctl status` prints (one echo per key), with the
// values of the proven runs: normal boot, trial, rollback, boot-script fallbacks.
const NORMAL: &str =
    "booted_slot=A\nbooted_trial=0\nbooted_why=normal\nbooted_script=main\nbooted_src=main\n\
state=valid\nactive=A\ntrial=-\ntrial_tries_left=0\nunconfirmed_boots=0\nlast_trial_failed=-\n\
auto_switched=no\nscript_candidate=-\n";
const TRIAL_BOOT: &str =
    "booted_slot=B\nbooted_trial=1\nbooted_why=trial\nbooted_script=main\nbooted_src=main\n\
state=valid\nactive=A\ntrial=B\ntrial_tries_left=0\nunconfirmed_boots=0\nlast_trial_failed=-\n\
auto_switched=no\nscript_candidate=-\n";
const ROLLED_BACK: &str =
    "booted_slot=A\nbooted_trial=0\nbooted_why=fallback\nbooted_script=main\nbooted_src=main\n\
state=valid\nactive=A\ntrial=-\ntrial_tries_left=0\nunconfirmed_boots=0\nlast_trial_failed=B\n\
auto_switched=no\nscript_candidate=-\n";
const AUTO_SWITCHED: &str =
    "booted_slot=B\nbooted_trial=0\nbooted_why=normal\nbooted_script=main\nbooted_src=main\n\
state=valid\nactive=B\ntrial=-\ntrial_tries_left=0\nunconfirmed_boots=1\nlast_trial_failed=-\n\
auto_switched=yes\nscript_candidate=-\n";
const RAW: &str =
    "booted_slot=A\nbooted_trial=0\nbooted_why=normal\nbooted_script=main\nbooted_src=raw\n\
state=valid\nactive=A\ntrial=-\ntrial_tries_left=0\nunconfirmed_boots=0\nlast_trial_failed=-\n\
auto_switched=no\nscript_candidate=failed\n";
const INVALID: &str = "booted_slot=usb\nbooted_trial=0\nbooted_why=\nbooted_script=main\nbooted_src=main\nstate=invalid\n";

const SCRIPT_OK: &str =
    "boot.scr=ok sha256=0123456789abcdef\nboot.scr.bak=ok sha256=0123456789abcdef\n\
raw=ok sha256=0123456789abcdef\n";
const SCRIPT_BAD: &str = "boot.scr=bad (absent)\nboot.scr.bak=ok sha256=0123456789abcdef\n\
raw=ok sha256=0123456789abcdef\nboot_partition=unreadable\n";

fn view(status: &str) -> ApplianceView {
    ApplianceView {
        api: 1,
        version: "1.0.0".into(),
        node: "board".into(),
        role: "appliance".into(),
        identity: Identity {
            cert_fingerprint: "AA:BB".into(),
            base_mac: "02:00:00:00:00:01".into(),
            machine_id: None,
        },
        board: serde_json::from_str(
            r#"{"profile":"p","model":"m","arch":"arm64","cpus":2,"ram_bytes":1}"#,
        )
        .unwrap(),
        bootctl_status: BootctlStatus::from_text(status).unwrap(),
        script_check: Some(ScriptCheck::from_text(SCRIPT_OK).unwrap()),
        slots: BTreeMap::new(),
        health: Health {
            healthy: true,
            healthy_file: true,
            since: None,
            checks: vec![],
        },
        resources: Resources::default(),
        pools: vec![],
        guests: vec![],
        tasks_running: vec![],
        update: None,
        fallback: None,
    }
}

fn kinds(v: &ApplianceView) -> Vec<AlertKind> {
    alerts(v).into_iter().map(|a| a.kind).collect()
}

#[test]
fn parses_real_status_outputs() {
    let n = BootctlStatus::from_text(NORMAL).unwrap();
    assert_eq!(n.booted_slot(), Some(SlotId::A));
    assert!(!n.booted_trial());
    assert_eq!(n.booted_src(), Some(BootSrc::Main));
    assert_eq!(n.state(), Some(BootState::Valid));
    assert_eq!(n.active(), Some(SlotId::A));
    assert_eq!(n.trial(), None);
    assert_eq!(n.trial_tries_left(), Some(0));
    assert_eq!(n.unconfirmed_boots(), Some(0));
    assert_eq!(n.last_trial_failed(), None);
    assert!(!n.auto_switched());
    assert_eq!(n.script_candidate(), None);

    let t = BootctlStatus::from_text(TRIAL_BOOT).unwrap();
    assert_eq!(t.booted_slot(), Some(SlotId::B));
    assert!(t.booted_trial());
    assert_eq!(t.trial(), Some(SlotId::B));

    let r = BootctlStatus::from_text(ROLLED_BACK).unwrap();
    assert_eq!(r.last_trial_failed(), Some(SlotId::B));
    assert_eq!(r.get("booted_why"), Some("fallback"));

    let a = BootctlStatus::from_text(AUTO_SWITCHED).unwrap();
    assert!(a.auto_switched());
    assert_eq!(a.unconfirmed_boots(), Some(1));

    let raw = BootctlStatus::from_text(RAW).unwrap();
    assert_eq!(raw.booted_src(), Some(BootSrc::Raw));
    assert_eq!(raw.script_candidate(), Some("failed"));

    let i = BootctlStatus::from_text(INVALID).unwrap();
    assert_eq!(i.state(), Some(BootState::Invalid));
    assert_eq!(i.booted_slot(), None, "usb is not a slot");
    assert_eq!(i.get("booted_why"), Some(""), "an empty value is kept");
    assert_eq!(i.active(), None);
}

#[test]
fn unknown_keys_survive_and_values_split_on_first_equals() {
    let s = BootctlStatus::from_text("state=valid\nfuture_key=a=b c\n").unwrap();
    assert_eq!(s.get("future_key"), Some("a=b c"));
    let json = serde_json::to_value(&s).unwrap();
    assert_eq!(json["future_key"], "a=b c");
    let back: BootctlStatus = serde_json::from_value(json).unwrap();
    assert_eq!(back, s);
}

#[test]
fn malformed_lines_are_errors_with_line_numbers() {
    let e = parse_bootctl("state=valid\n\nnot a pair\n").unwrap_err();
    assert_eq!(e.line, 3);
    let e = parse_bootctl("state=valid\nState=x\n").unwrap_err();
    assert_eq!((e.line, e.msg.contains("bad key")), (2, true));
    let e = parse_bootctl("=x\n").unwrap_err();
    assert_eq!(e.line, 1);
    let e = parse_bootctl("a=1\nb=2\na=3\n").unwrap_err();
    assert_eq!((e.line, e.msg.contains("duplicate")), (3, true));
    let e = parse_bootctl("a=1\r\n").unwrap_err();
    assert_eq!(e.line, 1);
    assert!(
        parse_bootctl("boot.scr=ok\n").is_err(),
        "script-check keys are not status keys"
    );
    assert!(parse_bootctl("").unwrap().is_empty());
}

#[test]
fn script_check_parses_and_derives_ok() {
    let ok = ScriptCheck::from_text(SCRIPT_OK).unwrap();
    assert!(ok.ok && ok.boot_partition.is_none() && ok.bad_copies().is_empty());
    let bad = ScriptCheck::from_text(SCRIPT_BAD).unwrap();
    assert!(!bad.ok);
    assert_eq!(bad.bad_copies(), vec!["boot.scr"]);
    assert_eq!(bad.boot_partition.as_deref(), Some("unreadable"));
    // A partition that could not be read fails the check even when every copy read ok.
    let busy = ScriptCheck::from_text(&format!("{SCRIPT_OK}boot_partition=busy\n")).unwrap();
    assert!(!busy.ok && busy.bad_copies().is_empty());
}

#[test]
fn script_check_is_strict() {
    let e = ScriptCheck::from_text("boot.scr=maybe\n").unwrap_err();
    assert_eq!(e.line, 1);
    let e = ScriptCheck::from_text("boot.scr=ok sha256=zz\n").unwrap_err();
    assert_eq!(e.line, 1);
    let e = ScriptCheck::from_text("bogus=ok\n").unwrap_err();
    assert_eq!(e.line, 1);
    let e = ScriptCheck::from_text("boot.scr=ok\nboot.scr.bak=ok\n").unwrap_err();
    assert_eq!(e.line, 0, "a missing copy is an error about the whole text");
    let e = ScriptCheck::from_text(&format!("{SCRIPT_OK}boot_partition=weird\n")).unwrap_err();
    assert_eq!(e.line, 4);
}

#[test]
fn healthy_card_has_no_alerts() {
    assert!(alerts(&view(NORMAL)).is_empty());
    // A trial boot in progress is not an alert by itself.
    assert!(alerts(&view(TRIAL_BOOT)).is_empty());
}

#[test]
fn alert_booted_src() {
    let a = alerts(&view(RAW));
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].level, AlertLevel::Warning);
    assert_eq!(
        a[0].kind,
        AlertKind::BootScriptFallback { src: "raw".into() }
    );
    assert!(a[0].message.contains("update-script"));
    let bak = NORMAL.replace("booted_src=main", "booted_src=bak");
    let a = alerts(&view(&bak));
    assert_eq!(
        a[0].kind,
        AlertKind::BootScriptFallback { src: "bak".into() }
    );
    assert!(!a[0].message.contains("update-script"));
}

#[test]
fn alert_script_check() {
    let mut v = view(NORMAL);
    v.script_check = Some(ScriptCheck::from_text(SCRIPT_BAD).unwrap());
    let a = alerts(&v);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].level, AlertLevel::Warning);
    assert_eq!(
        a[0].kind,
        AlertKind::ScriptCheck {
            bad: vec!["boot.scr".into()],
            partition: Some("unreadable".into())
        }
    );
    assert!(a[0].message.contains("boot.scr") && a[0].message.contains("repair"));
    v.script_check =
        Some(ScriptCheck::from_text(&format!("{SCRIPT_OK}boot_partition=busy\n")).unwrap());
    assert!(alerts(&v)[0].message.contains("ask again"));
    v.script_check = None;
    assert!(alerts(&v).is_empty(), "no check yet is not an alert");
}

#[test]
fn alert_last_trial_failed_and_auto_switched_are_ackable() {
    let a = alerts(&view(ROLLED_BACK));
    assert_eq!(a.len(), 1);
    assert_eq!((a[0].level, a[0].ackable), (AlertLevel::Alert, true));
    assert_eq!(a[0].kind, AlertKind::TrialFailed { slot: SlotId::B });
    assert!(a[0].message.contains("slot B"));

    let a = alerts(&view(AUTO_SWITCHED));
    // auto_switched plus the one unconfirmed boot it comes with.
    assert_eq!(
        kinds(&view(AUTO_SWITCHED)),
        vec![
            AlertKind::AutoSwitched,
            AlertKind::UnconfirmedBoots { count: 1 }
        ]
    );
    assert!(a[0].ackable && !a[1].ackable);
}

#[test]
fn alert_unconfirmed_boots() {
    let s = NORMAL.replace("unconfirmed_boots=0", "unconfirmed_boots=2");
    let a = alerts(&view(&s));
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].level, AlertLevel::Warning);
    assert_eq!(a[0].kind, AlertKind::UnconfirmedBoots { count: 2 });
}

#[test]
fn alert_state_invalid_is_critical_and_first() {
    let mut v = view(INVALID);
    v.health.checks.push(HealthCheck {
        name: "state_rw".into(),
        ok: false,
        detail: "ro".into(),
    });
    let a = alerts(&v);
    assert_eq!(a[0].kind, AlertKind::StateInvalid);
    assert_eq!(a[0].level, AlertLevel::Critical);
    assert_eq!(a.len(), 2);
    assert_eq!(a[1].level, AlertLevel::Alert);
}

fn pool(state: &str, disk_state: &str) -> Pool {
    serde_json::from_value(serde_json::json!({
        "name": "tank", "guid": "1", "state": state,
        "vdevs": [{"name": "raidz2-0", "state": state, "children": [
            {"by_id": "usb-DISK_A", "state": "ONLINE"},
            {"by_id": "usb-DISK_B", "state": disk_state, "read": 0, "write": 3, "cksum": 0}]}]
    }))
    .unwrap()
}

#[test]
fn alert_pool_degraded_and_faulted_name_the_device() {
    let mut v = view(NORMAL);
    v.pools = vec![pool("DEGRADED", "UNAVAIL")];
    let a = alerts(&v);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].level, AlertLevel::Alert);
    assert_eq!(
        a[0].kind,
        AlertKind::PoolUnhealthy {
            pool: "tank".into(),
            state: "DEGRADED".into(),
            devices: vec!["usb-DISK_B".into()]
        }
    );
    assert!(a[0].message.contains("usb-DISK_B"));
    v.pools = vec![pool("FAULTED", "FAULTED")];
    assert_eq!(alerts(&v).len(), 1);
    v.pools = vec![pool("ONLINE", "ONLINE")];
    assert!(alerts(&v).is_empty());
}

#[test]
fn alert_failing_health_check() {
    let mut v = view(NORMAL);
    v.health.checks = vec![
        HealthCheck {
            name: "state_rw".into(),
            ok: true,
            detail: "".into(),
        },
        HealthCheck {
            name: "loopback_tls".into(),
            ok: false,
            detail: "refused".into(),
        },
    ];
    let a = alerts(&v);
    assert_eq!(a.len(), 1);
    assert_eq!(
        a[0].kind,
        AlertKind::HealthCheck {
            name: "loopback_tls".into()
        }
    );
    assert_eq!(a[0].level, AlertLevel::Alert);
}

#[test]
fn alerts_sort_most_severe_first() {
    let mut v = view(INVALID);
    v.script_check = Some(ScriptCheck::from_text(SCRIPT_BAD).unwrap());
    v.pools = vec![pool("DEGRADED", "OFFLINE")];
    let levels: Vec<_> = alerts(&v).iter().map(|a| a.level).collect();
    assert_eq!(
        levels,
        vec![AlertLevel::Critical, AlertLevel::Alert, AlertLevel::Warning]
    );
}

#[test]
fn node_card_round_trips_and_tolerates_unknown_fields() {
    let json = serde_json::json!({
        "api": 1, "version": "1.0.0", "node": "board", "role": "appliance",
        "identity": {"cert_fingerprint": "AA:BB", "base_mac": "02:00:00:00:00:01", "machine_id": "x"},
        "board": {"profile": "p", "model": "m", "arch": "arm64", "cpus": 2, "ram_bytes": 1000,
            "kvm": true, "future_field": 1,
            "isa": {"level": "armv8.0-a", "features": ["fp", "asimd"]},
            "storage": [{"name": "mmcblk1", "role": "system", "transport": "mmc", "bytes": 5,
                "partitions": [{"label": "slot-a"}, {"label": "state", "mount": "/state", "fs": "ext4", "total": 9, "avail": 4}]},
              {"name": "sda", "role": "data", "transport": "usb", "bytes": 6, "by_id": "usb-DISK_A", "pool": "tank",
                "usb": {"vendor_id": "0000", "product_id": "0000", "speed_mbps": 5000, "port": "1-1"}, "smart": {"ok": true}}],
            "ports": [{"label": "WAN", "ifname": "lan1", "kind": "switch_port", "mac": "02:00:00:00:00:02",
                "link": "up", "speed_mbps": 1000, "uplink": true}],
            "usb_ports": [{"label": "USB", "bus": "usb1", "max_mbps": 5000}],
            "radios": [{"ifname": "wlan0", "bands": ["2.4", "5"], "mode": "client", "calibration_backed_up": true}],
            "watchdog": {"driver": "wdt", "timeout_s": 180},
            "bootctl": {"kind": "concord-bootctl", "version": "0", "slots": ["A", "B"], "trial_deadline_s": 600,
                "commands": ["install", "ack"]}},
        "bootctl_status": {"booted_slot": "A", "state": "valid", "active": "A", "read_at": 1, "boot_confirm_done": true},
        "script_check": {"ok": true, "boot_scr": "ok", "boot_scr_bak": "ok", "raw": "ok", "boot_partition": null, "checked_at": 2},
        "slots": {"A": {"version": "1", "image_sha256": "ab", "installed_at": 3}, "B": {}},
        "health": {"healthy": true, "healthy_file": true, "since": 4, "checks": [{"name": "state_rw", "ok": true, "detail": "x"}]},
        "resources": {"mem_total": 1, "os_used": 1, "agent_rss": 1, "arc_max": 1, "arc_size": 1, "zram_bytes": 1, "guests_maxmem_sum": 1, "unallocated": 1},
        "pools": [{"name": "tank", "guid": "7", "state": "ONLINE", "size": 1, "alloc": 1, "free": 0, "frag": 3,
            "scan": {"func": "scrub", "state": "finished", "end": 5, "errors": 0},
            "vdevs": [{"name": "raidz2-0", "state": "ONLINE", "children": [{"by_id": "usb-DISK_A", "state": "ONLINE", "read": 0, "write": 0, "cksum": 0}]}],
            "zfs_version": "2.4.4", "upgrade_available": true}],
        "guests": [{"vmid": 100, "arch": "arm64", "critical_hint": true,
            "hardware": [{"key": "mp0", "kind": "zfs_dataset", "pool": "tank", "dataset": "tank/share", "devices": ["usb-DISK_A"]}]}],
        "tasks_running": [],
        "update": {"id": "u1", "version": "1.0.1", "target_slot": "B", "state": "rolled_back", "message": "x"},
        "fallback": {"host": "fallback-host", "twins": [{"vmid": 9100, "present": true, "last_config_sync": 6, "age_s": 60}]},
        "unknown_top_level": true
    });
    let v: ApplianceView = serde_json::from_value(json).unwrap();
    assert_eq!(v.board.storage[1].pool.as_deref(), Some("tank"));
    assert_eq!(v.bootctl_status.read_at, Some(1));
    assert!(v.bootctl_status.boot_confirm_done);
    assert_eq!(v.bootctl_status.get("state"), Some("valid"));
    assert_eq!(v.update.as_ref().unwrap().state, UpdateState::RolledBack);
    assert!(v.update.as_ref().unwrap().state.is_final());
    assert_eq!(v.guests[0].vmid, Vmid(100));
    assert_eq!(v.fallback.as_ref().unwrap().twins[0].age_s, Some(60));
    assert!(alerts(&v).is_empty());
    let again: ApplianceView = serde_json::from_str(&serde_json::to_string(&v).unwrap()).unwrap();
    assert_eq!(again, v);
}

#[test]
fn unknown_update_state_does_not_break_the_card() {
    let u: UpdateRecord = serde_json::from_str(
        r#"{"id":"u","version":"1","target_slot":"A","state":"from_the_future"}"#,
    )
    .unwrap();
    assert_eq!(u.state, UpdateState::Unknown);
    assert!(!u.state.is_final());
}

#[test]
fn importable_pool_entry() {
    let p: ImportablePool = serde_json::from_str(
        r#"{"name":"tank","guid":"123","state":"ONLINE","last_hostname":"old","last_hostid":"00a1b2c3",
        "cleanly_exported":true,"vdevs":[{"by_id":"usb-DISK_A","serial":"SERIAL_A","present":true},{"by_id":"usb-DISK_B"}],
        "features_unsupported":[],"ddt_entries":0}"#,
    )
    .unwrap();
    assert!(p.cleanly_exported && p.features_unsupported.is_empty());
    assert!(
        p.vdevs[1].present,
        "present defaults to true only when the scan listed the disk"
    );
    assert_eq!(p.vdevs[1].serial, None);
}
