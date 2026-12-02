use super::*;

// Verbatim `concord-bootctl status` and `script-check` outputs from the board's hardware runs
// (fixtures/, copied unchanged from the appliance's captures; none holds a serial or an address).
// Files 3-6 are older bootctl rounds: they lack `booted_src`, and 3 also lacks `booted_script` and
// `script_candidate`.
const NORMAL: &str = include_str!("fixtures/status_1_normal.txt");
const TRIAL_BOOT: &str = include_str!("fixtures/status_2_trial_boot.txt");
const TRIAL_FAILED_A: &str = include_str!("fixtures/status_3_fallback_h4.txt");
const AUTOSWITCH_TRIAL_B: &str = include_str!("fixtures/status_4_autoswitch_trial_b.txt");
const AFTER_AUTOSWITCH: &str = include_str!("fixtures/status_5_after_autoswitch.txt");
const SCRIPT_PENDING: &str = include_str!("fixtures/status_6_script_candidate_pending.txt");
const SCRIPT_OK: &str = include_str!("fixtures/script_check_1_ok.txt");

// Not captured; derived from a capture by changing only the key under test.
fn bak() -> String {
    NORMAL.replace("booted_src=main", "booted_src=bak")
}
fn raw() -> String {
    bak()
        .replace("booted_src=bak", "booted_src=raw")
        .replace("script_candidate=-", "script_candidate=failed")
}
// Not captured: the invalid-state tail the bootctl source prints (`booted_slot=?` is its
// no-`concord.slot` value).
const INVALID: &str = "booted_slot=usb\nbooted_trial=0\nbooted_why=\nbooted_script=main\nbooted_src=main\nstate=invalid\n";

// Not captured; the combinations bootctl prints (it checks the raw copy on boot1 either way, and
// never looks at the two FAT copies when partition 1 cannot be mounted).
const SCRIPT_BUSY: &str = "boot.scr=bad (absent)\nboot.scr.bak=bad (absent)\n\
raw=ok sha256=dd6ce8230d463fa3\nboot_partition=busy\n";
const SCRIPT_UNREADABLE: &str = "boot.scr=bad (absent)\nboot.scr.bak=bad (absent)\n\
raw=ok sha256=dd6ce8230d463fa3\nboot_partition=unreadable\n";
const SCRIPT_UNREADABLE_RAW_BAD: &str = "boot.scr=bad (absent)\nboot.scr.bak=bad (absent)\n\
raw=bad (absent)\nboot_partition=unreadable\n";
const SCRIPT_FAT_BAD: &str = "boot.scr=bad (absent)\nboot.scr.bak=ok sha256=dd6ce8230d463fa3\n\
raw=ok sha256=dd6ce8230d463fa3\n";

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
        fenced: None,
        import_reports: vec![],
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
    assert_eq!(t.booted_slot(), Some(SlotId::A));
    assert!(t.booted_trial());
    assert_eq!(t.trial(), Some(SlotId::A));
    assert_eq!(t.active(), Some(SlotId::B));
    assert_eq!(t.get("booted_why"), Some("trial"));

    let f = BootctlStatus::from_text(TRIAL_FAILED_A).unwrap();
    assert_eq!(f.booted_slot(), Some(SlotId::B));
    assert_eq!(f.get("booted_why"), Some("trialfailed"));
    assert_eq!(f.last_trial_failed(), Some(SlotId::A));

    let a = BootctlStatus::from_text(AUTOSWITCH_TRIAL_B).unwrap();
    assert!(a.booted_trial() && a.auto_switched());
    assert_eq!(a.get("booted_why"), Some("autoswitch"));
    assert_eq!(a.active(), Some(SlotId::A));
    assert_eq!(a.trial(), Some(SlotId::B));
    assert_eq!(a.last_trial_failed(), Some(SlotId::B));

    let p = BootctlStatus::from_text(SCRIPT_PENDING).unwrap();
    assert_eq!(p.script_candidate(), Some("pending"));

    let r = BootctlStatus::from_text(&raw()).unwrap();
    assert_eq!(r.booted_src(), Some(BootSrc::Raw));
    assert_eq!(r.script_candidate(), Some("failed"));

    let i = BootctlStatus::from_text(INVALID).unwrap();
    assert_eq!(i.state(), Some(BootState::Invalid));
    assert_eq!(i.booted_slot(), None, "usb is not a slot");
    assert_eq!(i.get("booted_why"), Some(""), "an empty value is kept");
    assert_eq!(i.active(), None);
    let q = BootctlStatus::from_text("booted_slot=?\nstate=valid\n").unwrap();
    assert_eq!(q.booted_slot(), None, "? is not a slot");
}

#[test]
fn older_bootctl_rounds_parse_with_missing_keys_as_none() {
    // No booted_src, no booted_script, no script_candidate: older bootctl versions are real, and
    // a missing key is not an error.
    let h4 = BootctlStatus::from_text(TRIAL_FAILED_A).unwrap();
    assert_eq!(h4.booted_src(), None);
    assert_eq!(h4.get("booted_script"), None);
    assert_eq!(h4.script_candidate(), None);
    // No booted_src only.
    for text in [AUTOSWITCH_TRIAL_B, AFTER_AUTOSWITCH, SCRIPT_PENDING] {
        let s = BootctlStatus::from_text(text).unwrap();
        assert_eq!(s.booted_src(), None);
        assert_eq!(s.state(), Some(BootState::Valid));
    }
    // And a card built from one derives no boot-script alert from the missing key.
    assert!(!kinds(&view(TRIAL_FAILED_A))
        .iter()
        .any(|k| matches!(k, AlertKind::BootScriptFallback { .. })));
}

#[test]
fn unknown_keys_survive_and_values_split_on_first_equals() {
    let s = BootctlStatus::from_text("state=valid\nfuture_key=a=b c\n").unwrap();
    assert_eq!(s.get("future_key"), Some("a=b c"));
    let json = serde_json::to_value(&s).unwrap();
    assert_eq!(json["keys"]["future_key"], "a=b c");
    let back: BootctlStatus = serde_json::from_value(json).unwrap();
    assert_eq!(back, s);
}

#[test]
fn a_future_integer_or_bool_key_does_not_break_the_card() {
    // F1: a newer daemon adds a timestamp and a flag inside `keys`; an older controller must still
    // read the whole card, with the typed accessors unaffected.
    let s: BootctlStatus = serde_json::from_value(serde_json::json!({
        "keys": {"booted_slot": "A", "state": "valid", "boot_confirm_at": 17000, "dirty": true,
                 "unconfirmed_boots": "0"},
        "read_at": 1, "boot_confirm_done": true
    }))
    .unwrap();
    assert_eq!(s.booted_slot(), Some(SlotId::A));
    assert_eq!(s.state(), Some(BootState::Valid));
    assert_eq!(s.unconfirmed_boots(), Some(0));
    assert_eq!(s.get("boot_confirm_at"), None, "not a string");
    assert_eq!(
        s.get_value("boot_confirm_at"),
        Some(&serde_json::json!(17000))
    );
    assert_eq!(s.get_value("dirty"), Some(&serde_json::json!(true)));
    let back: BootctlStatus = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
    assert_eq!(back, s);
    // A card without `keys` (nothing read yet) is still a card.
    let e: BootctlStatus = serde_json::from_str(r#"{"read_at": 1}"#).unwrap();
    assert!(e.keys.is_empty());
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
    let bad = ScriptCheck::from_text(SCRIPT_FAT_BAD).unwrap();
    assert!(!bad.ok);
    assert_eq!(bad.bad_copies(), vec!["boot.scr"]);
    // A partition that could not be read fails the check; the FAT copies are then unchecked, not
    // damaged, and only the raw copy is judged.
    let busy = ScriptCheck::from_text(SCRIPT_BUSY).unwrap();
    assert!(!busy.ok && busy.bad_copies().is_empty());
    assert_eq!(busy.boot_partition.as_deref(), Some("busy"));
    let unreadable = ScriptCheck::from_text(SCRIPT_UNREADABLE_RAW_BAD).unwrap();
    assert!(!unreadable.ok);
    assert_eq!(unreadable.bad_copies(), vec!["raw"]);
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
    // A pending script candidate is not an alert either.
    assert!(alerts(&view(SCRIPT_PENDING)).is_empty());
}

#[test]
fn alert_booted_src() {
    let a = alerts(&view(&raw()));
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].level, AlertLevel::Warning);
    assert_eq!(
        a[0].kind,
        AlertKind::BootScriptFallback { src: "raw".into() }
    );
    assert!(a[0].message.contains("update-script"));
    let a = alerts(&view(&bak()));
    assert_eq!(
        a[0].kind,
        AlertKind::BootScriptFallback { src: "bak".into() }
    );
    assert!(!a[0].message.contains("update-script"));
}

#[test]
fn alert_script_check() {
    let mut v = view(NORMAL);
    v.script_check = Some(ScriptCheck::from_text(SCRIPT_FAT_BAD).unwrap());
    let a = alerts(&v);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].level, AlertLevel::Warning);
    assert_eq!(
        a[0].kind,
        AlertKind::ScriptCheck {
            bad: vec!["boot.scr".into()],
            partition: None
        }
    );
    assert!(a[0].message.contains("damaged") && a[0].message.contains("boot.scr"));

    // F7: a partition that could not be read is not a damaged copy.
    v.script_check = Some(ScriptCheck::from_text(SCRIPT_UNREADABLE).unwrap());
    let a = alerts(&v);
    assert_eq!(
        a[0].kind,
        AlertKind::ScriptCheck {
            bad: vec![],
            partition: Some("unreadable".into())
        }
    );
    assert!(a[0].message.contains("could not be read") && a[0].message.contains("repair"));
    assert!(!a[0].message.contains("damaged"));
    v.script_check = Some(ScriptCheck::from_text(SCRIPT_BUSY).unwrap());
    let m = &alerts(&v)[0].message;
    assert!(m.contains("could not be read") && m.contains("ask again") && !m.contains("damaged"));
    // The raw copy is still checked, and named alongside the unreadable partition.
    v.script_check = Some(ScriptCheck::from_text(SCRIPT_UNREADABLE_RAW_BAD).unwrap());
    let m = &alerts(&v)[0].message;
    assert!(m.contains("could not be read") && m.contains("damaged boot script copy: raw"));
    assert!(!m.contains("boot.scr"));
    v.script_check = None;
    assert!(alerts(&v).is_empty(), "no check yet is not an alert");
}

#[test]
fn alert_last_trial_failed_and_auto_switched_are_ackable() {
    // Captured rollback: the old slot is running and the trial of A failed.
    let a = alerts(&view(TRIAL_FAILED_A));
    assert_eq!(a.len(), 1);
    assert_eq!((a[0].level, a[0].ackable), (AlertLevel::Alert, true));
    assert_eq!(a[0].kind, AlertKind::TrialFailed { slot: SlotId::A });
    assert!(a[0].message.contains("slot A"));

    // Captured auto-switch, during the trial boot of B and after it: both alerts, both ackable.
    for text in [AUTOSWITCH_TRIAL_B, AFTER_AUTOSWITCH] {
        let v = view(text);
        assert_eq!(
            kinds(&v),
            vec![
                AlertKind::TrialFailed { slot: SlotId::B },
                AlertKind::AutoSwitched
            ]
        );
        assert!(alerts(&v).iter().all(|a| a.ackable));
    }
}

#[test]
fn alert_unconfirmed_boots() {
    let s = NORMAL.replace("unconfirmed_boots=0", "unconfirmed_boots=2");
    assert_ne!(s, NORMAL);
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
fn alert_pool_in_any_state_but_online_names_the_device() {
    let mut v = view(NORMAL);
    for state in [
        "DEGRADED",
        "FAULTED",
        "UNAVAIL",
        "SUSPENDED",
        "REMOVED",
        "OFFLINE",
    ] {
        v.pools = vec![pool(state, "UNAVAIL")];
        let a = alerts(&v);
        assert_eq!(a.len(), 1, "{state}");
        assert_eq!(a[0].level, AlertLevel::Alert);
        assert_eq!(
            a[0].kind,
            AlertKind::PoolUnhealthy {
                pool: "tank".into(),
                state: state.into(),
                devices: vec!["usb-DISK_B".into()]
            }
        );
        assert!(a[0].message.contains("usb-DISK_B") && a[0].message.contains(state));
    }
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
    v.script_check = Some(ScriptCheck::from_text(SCRIPT_FAT_BAD).unwrap());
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
        "bootctl_status": {"keys": {"booted_slot": "A", "state": "valid", "active": "A", "future": 5},
            "read_at": 1, "boot_confirm_done": true},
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
        "fenced": {"since": 7, "reason": "twin started", "by": "controller-1", "future": 1},
        "unknown_top_level": true
    });
    let v: ApplianceView = serde_json::from_value(json).unwrap();
    assert_eq!(v.board.storage[1].pool.as_deref(), Some("tank"));
    assert_eq!(v.bootctl_status.read_at, Some(1));
    assert!(v.bootctl_status.boot_confirm_done);
    assert_eq!(v.bootctl_status.get("state"), Some("valid"));
    assert_eq!(v.update.as_ref().unwrap().state, UpdateState::RolledBack);
    assert!(v.update.as_ref().unwrap().state.is_final());
    // The wire card has no fallback: that is the controller's own view (F3).
    assert!(serde_json::to_value(&v).unwrap().get("fallback").is_none());
    assert_eq!(v.guests[0].vmid, Vmid(100));
    let f = v.fenced.as_ref().unwrap();
    assert_eq!(
        (f.since, f.reason.as_str(), f.by.as_str()),
        (7, "twin started", "controller-1")
    );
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
    assert!(!u.state.blocks_update(), "an unreadable state never blocks");
}

#[test]
fn terminal_update_states_never_block_a_later_update() {
    // F5: every state is exactly one of in flight, terminal or unknown.
    let table = [
        ("open", false, true),
        ("installed", false, true),
        ("rebooting", false, true),
        ("succeeded", true, false),
        ("rolled_back", true, false),
        ("cancelled", true, false),
        ("auto_switched", true, false),
        ("failed", true, false),
    ];
    for (name, fin, blocks) in table {
        let u: UpdateRecord = serde_json::from_value(serde_json::json!(
            {"id":"u","version":"1","target_slot":"B","state":name,"message":"m"}
        ))
        .unwrap();
        assert_ne!(u.state, UpdateState::Unknown, "{name}");
        assert_eq!(
            (u.state.is_final(), u.state.blocks_update()),
            (fin, blocks),
            "{name}"
        );
        assert_eq!(serde_json::to_value(u.state).unwrap(), name);
    }
}

#[test]
fn fallback_is_a_controller_side_view() {
    let f: Fallback = serde_json::from_str(
        r#"{"host":"fallback-host","twins":[{"vmid":9100,"present":true,"last_config_sync":6,"age_s":60}]}"#,
    )
    .unwrap();
    assert_eq!(f.twins[0].age_s, Some(60));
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

#[test]
fn importable_pool_import_state_and_takeover_request() {
    let p: ImportablePool = serde_json::from_str(
        r#"{"name":"tank","guid":"1","state":"ONLINE","last_hostname":"old","last_hostid":"00a1b2c3",
        "cleanly_exported":false,"import_state":"foreign_unexported"}"#,
    )
    .unwrap();
    assert_eq!(p.import_state, ImportState::ForeignUnexported);
    assert_eq!(p.last_hostid.as_deref(), Some("00a1b2c3"));
    for (text, want) in [
        ("exported", ImportState::Exported),
        ("own_unexported", ImportState::OwnUnexported),
        ("from_the_future", ImportState::Unknown),
    ] {
        let v: ImportState = serde_json::from_value(serde_json::json!(text)).unwrap();
        assert_eq!(v, want);
    }
    // An older appliance without the field still lists the pool.
    let old: ImportablePool = serde_json::from_str(
        r#"{"name":"tank","guid":"1","state":"ONLINE","cleanly_exported":true}"#,
    )
    .unwrap();
    assert_eq!(old.import_state, ImportState::Unknown);

    let r: TakeoverRequest = serde_json::from_value(serde_json::json!({
        "guid": "1", "last_hostid": "00a1b2c3", "confirmed": true,
        "evidence": {"kind": "fence_record", "id": "f-1"}
    }))
    .unwrap();
    assert_eq!(
        r.evidence,
        Some(TakeoverEvidence::FenceRecord { id: "f-1".into() })
    );
    assert!(r.mount && !r.readonly && r.confirmed);
    // A single-attach takeover carries the confirmation and no evidence.
    let usb: TakeoverRequest = serde_json::from_value(
        serde_json::json!({"guid": "1", "last_hostid": "x", "confirmed": true}),
    )
    .unwrap();
    assert_eq!(usb.evidence, None);
    // The confirmation itself is required.
    assert!(serde_json::from_value::<TakeoverRequest>(
        serde_json::json!({"guid": "1", "last_hostid": "x"})
    )
    .is_err());
    assert!(!p.single_attach);
    let s: ImportablePool = serde_json::from_str(
        r#"{"name":"t","guid":"1","state":"ONLINE","cleanly_exported":false,"single_attach":true}"#,
    )
    .unwrap();
    assert!(s.single_attach);
    let r: ImportReport = serde_json::from_str(
        r#"{"guid":"1","hostid":"a1","host":"old","kind":"forced","seq":3,"at":5}"#,
    )
    .unwrap();
    assert_eq!(
        (r.kind, r.seq, r.at, r.hostid.as_str(), r.txg),
        (ImportKind::Forced, 3, 5, "a1", None),
        "an older host's report has no txg"
    );
    let r: ImportReport = serde_json::from_str(
        r#"{"guid":"1","hostid":"a1","host":"old","kind":"normal","seq":4,"at":6,"txg":812}"#,
    )
    .unwrap();
    assert_eq!(r.txg, Some(812));
    for e in [
        serde_json::json!({"kind": "owner_confirmation", "token": "t"}),
        serde_json::json!({"kind": "old_host_not_imported"}),
    ] {
        serde_json::from_value::<TakeoverEvidence>(e).unwrap();
    }
}

// --- §17 rules -------------------------------------------------------------------------------

fn rebooting(target: SlotId) -> UpdateRecord {
    serde_json::from_value(serde_json::json!({
        "id": "u1", "version": "2", "target_slot": target.to_string(), "state": "rebooting"
    }))
    .unwrap()
}

fn st(text: &str) -> BootctlStatus {
    BootctlStatus::from_text(text).unwrap()
}

#[test]
fn reconcile_waits_until_the_boot_is_settled() {
    // Fixture 2: the target's own trial boot, unconfirmed (old slot still active).
    let rec = rebooting(SlotId::A);
    assert_eq!(reconcile_update(&rec, &st(TRIAL_BOOT), false, false), None);
    // Fixture 4: mid-trial after an auto-switch; also not resolved yet.
    let rec_b = rebooting(SlotId::B);
    assert_eq!(
        reconcile_update(&rec_b, &st(AUTOSWITCH_TRIAL_B), false, false),
        None
    );
    // Settled by the deadline plus grace alone resolves it.
    assert!(reconcile_update(&rec_b, &st(AUTOSWITCH_TRIAL_B), false, true).is_some());
}

#[test]
fn reconcile_only_touches_rebooting_records() {
    let mut rec = rebooting(SlotId::A);
    rec.state = UpdateState::Installed;
    assert_eq!(reconcile_update(&rec, &st(NORMAL), true, true), None);
}

#[test]
fn reconcile_order_fixture_5_is_auto_switched_exactly() {
    // Booted A, last_trial_failed=B, auto_switched=yes: matches both the auto_switched and the
    // rolled_back rule; auto_switched wins.
    let rec = rebooting(SlotId::B);
    assert_eq!(
        reconcile_update(&rec, &st(AFTER_AUTOSWITCH), true, false),
        Some(UpdateState::AutoSwitched)
    );
}

#[test]
fn reconcile_succeeded_rolled_back_and_failed() {
    // Target A confirmed active (status of a normal boot on A).
    assert_eq!(
        reconcile_update(&rebooting(SlotId::A), &st(NORMAL), true, false),
        Some(UpdateState::Succeeded)
    );
    // Rolled back without an auto-switch: old slot A booted, target B failed.
    let rolled = AFTER_AUTOSWITCH.replace("auto_switched=yes", "auto_switched=no");
    assert_eq!(
        reconcile_update(&rebooting(SlotId::B), &st(&rolled), true, false),
        Some(UpdateState::RolledBack)
    );
    // Nothing matches: the old slot booted and no trial failed is recorded.
    assert_eq!(
        reconcile_update(&rebooting(SlotId::B), &st(NORMAL), true, false),
        Some(UpdateState::Failed)
    );
    // Succeeded outranks a stale auto_switched flag the operator has not acked.
    let stale = NORMAL.replace("auto_switched=no", "auto_switched=yes");
    assert_eq!(
        reconcile_update(&rebooting(SlotId::A), &st(&stale), true, false),
        Some(UpdateState::Succeeded)
    );
}

fn importable(single_attach: bool, state: ImportState) -> ImportablePool {
    serde_json::from_value(serde_json::json!({
        "name": "tank", "guid": "1", "state": "ONLINE", "last_hostid": "old",
        "cleanly_exported": false, "single_attach": single_attach,
        "import_state": state,
        "vdevs": [{"by_id": "usb-DISK_A", "present": true}]
    }))
    .unwrap()
}

fn takeover(confirmed: bool, evidence: Option<TakeoverEvidence>) -> TakeoverRequest {
    TakeoverRequest {
        guid: "1".into(),
        last_hostid: "old".into(),
        confirmed,
        evidence,
        readonly: false,
        mount: true,
    }
}

#[test]
fn plain_import_refuses_every_foreign_unexported_pool() {
    for single in [true, false] {
        let p = importable(single, ImportState::ForeignUnexported);
        assert_eq!(
            import_refusals(&p, ImportRoute::Plain, false),
            vec![ImportRefusal::UseTakeover]
        );
    }
    for ok in [ImportState::Exported, ImportState::OwnUnexported] {
        let p = importable(false, ok);
        assert!(import_refusals(&p, ImportRoute::Plain, false).is_empty());
    }
}

#[test]
fn takeover_applies_every_import_refusal() {
    let mut p = importable(true, ImportState::ForeignUnexported);
    p.vdevs[0].present = false;
    p.features_unsupported = vec!["x".into()];
    p.ddt_entries = 3;
    let req = takeover(true, None);
    let r = import_refusals(&p, ImportRoute::Takeover(&req), true);
    assert_eq!(
        r,
        vec![
            ImportRefusal::Fenced,
            ImportRefusal::MissingVdev("usb-DISK_A".into()),
            ImportRefusal::FeaturesUnsupported(vec!["x".into()]),
            ImportRefusal::DedupTable,
        ]
    );
}

#[test]
fn takeover_own_refusals() {
    let single = importable(true, ImportState::ForeignUnexported);
    let multi = importable(false, ImportState::ForeignUnexported);
    let ok = takeover(true, None);
    assert!(import_refusals(&single, ImportRoute::Takeover(&ok), false).is_empty());
    assert_eq!(
        import_refusals(&multi, ImportRoute::Takeover(&ok), false),
        vec![ImportRefusal::NoEvidence]
    );
    let with = takeover(true, Some(TakeoverEvidence::OldHostNotImported));
    assert!(import_refusals(&multi, ImportRoute::Takeover(&with), false).is_empty());
    let unconfirmed = takeover(false, None);
    assert_eq!(
        import_refusals(&single, ImportRoute::Takeover(&unconfirmed), false),
        vec![ImportRefusal::NotConfirmed]
    );
    let mut stale = takeover(true, None);
    stale.last_hostid = "newer".into();
    assert_eq!(
        import_refusals(&single, ImportRoute::Takeover(&stale), false),
        vec![ImportRefusal::StaleLastHostid]
    );
}

#[test]
fn boot_auto_takeover_is_expected_single_attach_foreign_and_unfenced() {
    let p = importable(true, ImportState::ForeignUnexported);
    assert!(boot_auto_takeover(&p, true, false));
    assert!(!boot_auto_takeover(&p, false, false), "not expected");
    assert!(!boot_auto_takeover(&p, true, true), "fenced");
    let multi = importable(false, ImportState::ForeignUnexported);
    assert!(
        !boot_auto_takeover(&multi, true, false),
        "not single-attach"
    );
    let own = importable(true, ImportState::OwnUnexported);
    assert!(!boot_auto_takeover(&own, true, false), "not foreign");
}

#[test]
fn a_controller_answer_never_clears_a_local_fence() {
    assert!(boot_fenced(true, Some(false)));
    assert!(boot_fenced(true, None));
    assert!(boot_fenced(false, Some(true)));
    assert!(!boot_fenced(false, Some(false)));
    assert!(!boot_fenced(false, None));
}

fn report(hostid: &str, kind: ImportKind, seq: u64, at: u64, txg: u64) -> ImportReport {
    ImportReport {
        txg: Some(txg),
        ..report_no_txg(hostid, kind, seq, at)
    }
}

fn report_no_txg(hostid: &str, kind: ImportKind, seq: u64, at: u64) -> ImportReport {
    ImportReport {
        guid: "g1".into(),
        hostid: hostid.into(),
        host: format!("host-{hostid}"),
        kind,
        seq,
        at,
        txg: None,
    }
}

fn answer(rec: &PoolOwnership, ingested_seq: u64) -> OwnerAnswer {
    OwnerAnswer {
        record: Some(rec.clone()),
        ingested_seq,
    }
}

#[test]
fn force_export_needs_a_controller_naming_another_owner() {
    let rec = PoolOwnership::from_report(&report("new", ImportKind::Forced, 1, 10, 50));
    let a = answer(&rec, 4);
    assert!(should_force_export(Some(&a), "old", 4));
    assert!(
        !should_force_export(Some(&a), "new", 4),
        "this host owns it"
    );
    assert!(!should_force_export(None, "old", 4), "no controller answer");
    let none = OwnerAnswer {
        record: None,
        ingested_seq: 4,
    };
    assert!(!should_force_export(Some(&none), "old", 4), "no record");
    let mut rec = rec;
    rec.previous_hostid = Some("old".into());
    assert!(rec.previous_ineligible("old"));
    assert!(!rec.previous_ineligible("new"));
    rec.previous_confirmed = true;
    assert!(!rec.previous_ineligible("old"));
}

#[test]
fn force_export_waits_for_the_asking_hosts_reports_to_be_ingested() {
    // The record still names another owner, but the asking host has a newer report the
    // controller has not ingested: it may predate that host's own import.
    let rec = PoolOwnership::from_report(&report("f", ImportKind::Forced, 1, 10, 50));
    assert!(!should_force_export(Some(&answer(&rec, 5)), "board", 6));
    assert!(should_force_export(Some(&answer(&rec, 6)), "board", 6));
    assert!(should_force_export(Some(&answer(&rec, 6)), "board", 0));
}

#[test]
fn takeover_then_normal_reimport_makes_the_board_owner_and_hotplug_does_not_export() {
    // Fallback host F takes the pool over from the board; later F exports it and the board
    // imports it normally, with no -f. The board's report is what moves the owner back.
    let forced = report("f", ImportKind::Forced, 1, 100, 50);
    let mut rec = PoolOwnership::from_report(&forced);
    assert_eq!(rec.owner_hostid, "f");
    let back = report("board", ImportKind::Normal, 7, 200, 60);
    // Before the controller ingests it, the board's hotplug must not export.
    assert!(!should_force_export(Some(&answer(&rec, 6)), "board", 7));
    assert_eq!(rec.apply(&back), ApplyOutcome::Applied);
    assert_eq!(rec.owner_hostid, "board");
    assert_eq!(rec.previous_hostid.as_deref(), Some("f"));
    assert!(!rec.previous_confirmed);
    assert!(!should_force_export(Some(&answer(&rec, 7)), "board", 7));
    // F is now the one that would be exported if it still held the pool.
    assert!(should_force_export(Some(&answer(&rec, 1)), "f", 1));
}

#[test]
fn a_stale_host_report_never_takes_the_owner_back() {
    // Stale F (pool SUSPENDED, still listed imported) imported at txg 50; the new host H
    // imported at txg 60. Either arrival order ends with H as owner.
    let stale = report("f", ImportKind::Normal, 3, 100, 50);
    let new = report("h", ImportKind::Forced, 1, 200, 60);
    let mut a = PoolOwnership::from_report(&stale);
    assert_eq!(a.apply(&new), ApplyOutcome::Applied);
    assert_eq!(
        a.apply(&stale),
        ApplyOutcome::Ignored,
        "replayed stale report"
    );
    assert_eq!(a.owner_hostid, "h");
    let mut b = PoolOwnership::from_report(&new);
    assert_eq!(b.apply(&stale), ApplyOutcome::Ignored, "late stale report");
    assert_eq!(b.owner_hostid, "h");
    assert_eq!(b.previous_hostid, None);
    assert!(should_force_export(Some(&answer(&b, 3)), "f", 3));
}

#[test]
fn a_stale_host_with_a_fast_clock_does_not_keep_the_pool() {
    // Review scenario 2: F's clock runs ahead, so its import carries a later `at` than H's
    // takeover, but H imported from F's last txg or later, so H's txg is higher.
    let f = report("f", ImportKind::Normal, 3, 1_000, 50);
    let h = report("h", ImportKind::Forced, 1, 900, 60);
    for order in [[&f, &h], [&h, &f]] {
        let mut rec = PoolOwnership::from_report(order[0]);
        rec.apply(order[1]);
        assert_eq!(rec.owner_hostid, "h", "{:?}", order[0].hostid);
        assert_eq!(rec.owner_txg, Some(60));
        // H's hotplug is not told to export; the stale F is.
        assert!(!should_force_export(Some(&answer(&rec, 1)), "h", 1));
        assert!(should_force_export(Some(&answer(&rec, 3)), "f", 3));
    }
}

#[test]
fn a_board_with_an_old_clock_reimporting_after_the_takeover_becomes_owner() {
    // Review scenario 1: F took over at t=5_000 (txg 60); the board, whose clock has not synced
    // yet, re-imports normally with `at` = 100 but a higher txg, so it becomes the owner and its
    // hotplug does not force-export.
    let f = report("f", ImportKind::Forced, 1, 5_000, 60);
    let back = report("board", ImportKind::Normal, 7, 100, 65);
    let mut rec = PoolOwnership::from_report(&f);
    assert_eq!(rec.apply(&back), ApplyOutcome::Applied);
    assert_eq!(rec.owner_hostid, "board");
    assert_eq!(rec.previous_hostid.as_deref(), Some("f"));
    assert!(!should_force_export(Some(&answer(&rec, 7)), "board", 7));
    assert_eq!(rec.apply(&f), ApplyOutcome::Ignored, "F's old report");
    assert_eq!(rec.owner_hostid, "board");
}

#[test]
fn apply_orders_one_hosts_reports_by_txg_and_is_idempotent() {
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 5, 100, 50));
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 5, 300, 50)),
        ApplyOutcome::Ignored,
        "same txg, same host"
    );
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 9, 300, 40)),
        ApplyOutcome::Ignored,
        "a newer seq and a later clock never lower the txg"
    );
    assert_eq!((rec.owner_txg, rec.at), (Some(50), 100));
    let claim = Claim {
        seq: 9,
        txg: Some(50),
    };
    assert_eq!(rec.claims["a"], claim, "nor the host's claim");
    assert_eq!(
        rec.apply(&report("a", ImportKind::Forced, 10, 90, 51)),
        ApplyOutcome::Applied,
        "higher txg wins over time"
    );
    assert_eq!((rec.owner_txg, rec.at), (Some(51), 90));
    assert_eq!(rec.previous_hostid, None, "same owner keeps no previous");
    let before = rec.clone();
    for seq in [5, 9, 10] {
        assert_eq!(
            rec.apply(&report("a", ImportKind::Forced, seq, 90, 51)),
            ApplyOutcome::Ignored
        );
    }
    assert_eq!(rec, before, "resends leave the record as it was");
    // Another host at a higher txg takes the pool, whatever its clock says.
    assert_eq!(
        rec.apply(&report("b", ImportKind::Normal, 1, 1, 52)),
        ApplyOutcome::Applied
    );
    assert_eq!(rec.owner_hostid, "b");
}

#[test]
fn equal_txg_from_different_hosts_is_split_brain_and_changes_nothing() {
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Forced, 1, 100, 70));
    let before = rec.clone();
    assert_eq!(
        rec.apply(&report("b", ImportKind::Forced, 1, 200, 70)),
        ApplyOutcome::SplitBrain
    );
    assert_eq!(rec.owner_hostid, before.owner_hostid);
    assert_eq!(rec.owner_txg, before.owner_txg);
    assert_eq!(rec.previous_hostid, None);
    let c = rec.contested.as_ref().expect("split brain is contested");
    assert_eq!(c.reason, ContestReason::SplitBrain);
    assert_eq!(c.hosts, ["a", "b"]);
}

#[test]
fn a_report_without_txg_never_changes_the_owner_across_hosts() {
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 100, 70));
    let before = rec.clone();
    // Even with a later clock and a higher seq.
    assert_eq!(
        rec.apply(&report_no_txg("b", ImportKind::Forced, 9, 9_999)),
        ApplyOutcome::Unordered
    );
    assert_eq!(rec.owner_hostid, before.owner_hostid);
    assert_eq!(rec.owner_txg, before.owner_txg);
    assert_eq!(
        rec.contested.as_ref().map(|c| c.reason),
        Some(ContestReason::Unordered)
    );
    let contested = rec.clone();
    assert_eq!(
        rec.apply(&report_no_txg("b", ImportKind::Forced, 9, 9_999)),
        ApplyOutcome::Ignored,
        "a resend"
    );
    assert_eq!(rec, contested);
    // A record started by a txg-less report cannot be taken over by another host either, but
    // its own host's first txg completes it.
    let mut old = PoolOwnership::from_report(&report_no_txg("a", ImportKind::Normal, 1, 100));
    assert_eq!(old.owner_txg, None);
    assert_eq!(
        old.apply(&report("b", ImportKind::Forced, 1, 200, 80)),
        ApplyOutcome::Unordered
    );
    assert_eq!(old.owner_hostid, "a");
    assert_eq!(
        old.apply(&report("a", ImportKind::Normal, 2, 300, 75)),
        ApplyOutcome::Applied
    );
    assert_eq!(old.owner_txg, Some(75));
    // B's report again is a resend: the contest stands and waits for a decision.
    assert_eq!(
        old.apply(&report("b", ImportKind::Forced, 1, 200, 80)),
        ApplyOutcome::Ignored
    );
    assert_eq!(old.owner_hostid, "a");
    assert_eq!(old.contested.as_ref().map(|c| c.hosts.len()), Some(2));
}

#[test]
fn an_owner_reimporting_without_a_txg_is_not_exported_for_a_late_report() {
    // A owns at 75. B imports at 80 and is cut off before its report is fetched. The disks go
    // back to A, whose import cannot read the txg. B's report then arrives: 80 is above A's
    // last known txg, but A imported after B.
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 100, 75));
    assert_eq!(
        rec.apply(&report_no_txg("a", ImportKind::Forced, 2, 300)),
        ApplyOutcome::Applied
    );
    assert_eq!(rec.owner_txg, None, "the owner's position is unknown now");
    // A's older report, fetched again, does not bring the old txg back.
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 1, 100, 75)),
        ApplyOutcome::Ignored
    );
    assert_eq!(rec.owner_txg, None);
    assert_eq!(
        rec.apply(&report("b", ImportKind::Forced, 1, 200, 80)),
        ApplyOutcome::Unordered
    );
    assert_eq!(rec.owner_hostid, "a");
    assert_eq!(
        rec.contested.as_ref().map(|c| c.reason),
        Some(ContestReason::NoTxgRecord)
    );
    for h in ["a", "b"] {
        assert!(!should_force_export(Some(&answer(&rec, 2)), h, 2), "{h}");
    }
    // The other arrival order ends the same way: B first, then A's two reports.
    let mut rec = PoolOwnership::from_report(&report("b", ImportKind::Forced, 1, 200, 80));
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 1, 100, 75)),
        ApplyOutcome::Ignored
    );
    assert_eq!(
        rec.apply(&report_no_txg("a", ImportKind::Forced, 2, 300)),
        ApplyOutcome::Unordered
    );
    assert!(!should_force_export(Some(&answer(&rec, 2)), "a", 2));
    // The owner's next import with a txg completes the record again.
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 100, 75));
    rec.apply(&report_no_txg("a", ImportKind::Forced, 2, 300));
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 3, 400, 90)),
        ApplyOutcome::Applied
    );
    assert_eq!(rec.owner_txg, Some(90));
}

#[test]
fn an_older_report_arriving_after_a_newer_one_from_the_same_host_is_dropped() {
    // C's newest import (seq 4) has no txg; its older one (seq 3, txg 30) is fetched later.
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 100, 10));
    assert_eq!(
        rec.apply(&report_no_txg("c", ImportKind::Forced, 4, 400)),
        ApplyOutcome::Unordered
    );
    let before = rec.clone();
    assert_eq!(
        rec.apply(&report("c", ImportKind::Forced, 3, 300, 30)),
        ApplyOutcome::Ignored
    );
    assert_eq!(
        rec.claims, before.claims,
        "C still stands on its newest import"
    );
    assert_eq!(rec.high_txg, Some(30), "but the disks did reach txg 30");
    // So B's late 20 was not the last import, although it is above the owner's 10.
    assert_eq!(
        rec.apply(&report("b", ImportKind::Forced, 2, 200, 20)),
        ApplyOutcome::Ignored
    );
    assert_eq!(rec.owner_hostid, "a");
}

#[test]
fn a_txg_level_with_another_hosts_is_split_brain_even_above_the_owner() {
    // A (no txg) is met by B at 80, then reports 75. C then reports 80 as well: above the
    // owner, level with B.
    let mut rec = contested_spot2();
    rec.apply(&report("a", ImportKind::Normal, 2, 300, 75));
    assert_eq!(
        rec.apply(&report("c", ImportKind::Forced, 1, 400, 80)),
        ApplyOutcome::SplitBrain
    );
    assert_eq!(rec.owner_hostid, "a");
    assert_eq!(rec.contested.as_ref().unwrap().hosts, ["a", "b", "c"]);
    // C importing the same state again is its own txg, not a tie.
    assert_eq!(
        rec.apply(&report("c", ImportKind::Forced, 2, 500, 80)),
        ApplyOutcome::Ignored
    );
}

#[test]
fn a_higher_txg_under_a_lower_seq_is_still_a_later_import() {
    // F lost its seq store (it restarts at 1) but kept its hostid. A host's txg never goes
    // down, so a txg above everything seen proves a later import whatever the seq says.
    let mut rec = PoolOwnership::from_report(&report("f", ImportKind::Normal, 9, 100, 50));
    rec.apply(&report("h", ImportKind::Forced, 3, 200, 60));
    assert_eq!(
        rec.apply(&report("f", ImportKind::Normal, 1, 300, 70)),
        ApplyOutcome::Applied
    );
    assert_eq!((rec.owner_hostid.as_str(), rec.owner_txg), ("f", Some(70)));
    // Not above everything seen: an old report, dropped.
    assert_eq!(
        rec.apply(&report("h", ImportKind::Forced, 2, 150, 65)),
        ApplyOutcome::Ignored
    );
    assert_eq!(rec.claims["h"].seq, 3);
    // Against a claim without a txg nothing proves which import is newer: dropped, and the
    // owner's unknown position is not replaced by the older report's txg.
    let mut rec = PoolOwnership::from_report(&report_no_txg("a", ImportKind::Normal, 5, 100));
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 4, 90, 70)),
        ApplyOutcome::Ignored
    );
    assert_eq!(rec.owner_txg, None);
}

#[test]
fn boot_import_applies_every_refusal() {
    let mut p = importable(true, ImportState::ForeignUnexported);
    assert!(boot_auto_takeover(&p, true, false));
    p.ddt_entries = 1;
    assert!(!boot_auto_takeover(&p, true, false), "dedup table");
    assert!(!boot_import_allowed(&p, false));
    let mut p = importable(true, ImportState::ForeignUnexported);
    p.features_unsupported = vec!["x".into()];
    assert!(!boot_auto_takeover(&p, true, false), "unsupported features");
    let mut p = importable(true, ImportState::ForeignUnexported);
    p.vdevs[0].present = false;
    assert!(!boot_auto_takeover(&p, true, false), "missing vdev");
    // A normal boot import of an exported pool applies them too.
    let mut e = importable(false, ImportState::Exported);
    assert!(boot_import_allowed(&e, false));
    e.ddt_entries = 2;
    assert!(!boot_import_allowed(&e, false));
    assert!(
        !boot_import_allowed(&importable(false, ImportState::Exported), true),
        "fenced"
    );
}

#[test]
fn reconcile_grace_exceeds_the_second_forced_reboot_unit() {
    // The second independent forced-reboot unit fires 120 s after the deadline; a board about to
    // be rebooted into a rollback must not be reconciled `failed` first.
    const { assert!(RECONCILE_GRACE_S > 120) };
}

fn contested_spot2() -> PoolOwnership {
    // A (older agent, no txg) is recorded; B really imports later at txg 80.
    let mut rec = PoolOwnership::from_report(&report_no_txg("a", ImportKind::Normal, 1, 100));
    assert_eq!(
        rec.apply(&report("b", ImportKind::Forced, 1, 200, 80)),
        ApplyOutcome::Unordered
    );
    rec
}

#[test]
fn a_no_txg_record_met_by_another_host_is_contested_and_nobody_exports() {
    let rec = contested_spot2();
    let c = rec.contested.as_ref().expect("contested");
    assert_eq!((c.reason, c.since), (ContestReason::NoTxgRecord, 200));
    assert_eq!(c.hosts, ["a", "b"]);
    assert!(
        !should_force_export(Some(&answer(&rec, 1)), "b", 1),
        "B's agent must not export the pool it just imported"
    );
    assert!(
        !should_force_export(Some(&answer(&rec, 1)), "a", 1),
        "A is not asked either"
    );
}

#[test]
fn split_brain_never_authorises_an_export_for_either_host() {
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Forced, 1, 100, 70));
    rec.apply(&report("b", ImportKind::Forced, 1, 200, 70));
    for h in ["a", "b", "c"] {
        assert!(!should_force_export(Some(&answer(&rec, 1)), h, 1), "{h}");
    }
}

#[test]
fn a_later_higher_txg_does_not_clear_a_contest() {
    let mut rec = contested_spot2();
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 2, 300, 75)),
        ApplyOutcome::Applied
    );
    assert!(rec.contested.is_some());
    assert!(!should_force_export(Some(&answer(&rec, 2)), "b", 1));
}

#[test]
fn an_explicit_decision_resolves_a_contest_and_is_recorded() {
    let mut rec = contested_spot2();
    // A stranger, or a pool that is not contested, changes nothing.
    let stranger = ContestDecision::Operator {
        keep_hostid: "z".into(),
        keep_host: "host-z".into(),
        by: "op".into(),
    };
    assert!(!rec.resolve(stranger, 500));
    assert!(rec.contested.is_some());
    let fence_self = ContestDecision::Fence {
        id: "f1".into(),
        fenced_hostid: "b".into(),
        keep_hostid: "b".into(),
        keep_host: "host-b".into(),
    };
    assert!(!rec.resolve(fence_self, 500));
    let mut clear = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 1, 5));
    assert!(!clear.resolve(
        ContestDecision::Operator {
            keep_hostid: "a".into(),
            keep_host: "host-a".into(),
            by: "op".into(),
        },
        500
    ));
    // Fence evidence for A: B keeps it, A becomes the previous owner.
    let d = ContestDecision::Fence {
        id: "f1".into(),
        fenced_hostid: "a".into(),
        keep_hostid: "b".into(),
        keep_host: "host-b".into(),
    };
    assert!(rec.resolve(d.clone(), 500));
    assert_eq!(rec.contested, None);
    assert_eq!(rec.owner_hostid, "b");
    assert_eq!(rec.previous_hostid.as_deref(), Some("a"));
    let r = rec.resolved.as_ref().expect("recorded");
    assert_eq!((r.decision.clone(), r.at), (d, 500));
    assert_eq!(r.contest.reason, ContestReason::NoTxgRecord);
    // Now A is the stale one and may be force-exported.
    assert!(should_force_export(Some(&answer(&rec, 1)), "a", 1));
    assert!(!should_force_export(Some(&answer(&rec, 1)), "b", 1));
}

#[test]
fn an_uncontested_txg_ordered_record_still_force_exports_the_stale_host() {
    let mut rec = PoolOwnership::from_report(&report("f", ImportKind::Normal, 3, 100, 50));
    assert_eq!(
        rec.apply(&report("h", ImportKind::Forced, 1, 200, 60)),
        ApplyOutcome::Applied
    );
    assert_eq!(rec.contested, None);
    assert!(should_force_export(Some(&answer(&rec, 3)), "f", 3));
}

fn keep(host: &str) -> ContestDecision {
    ContestDecision::Operator {
        keep_hostid: host.into(),
        keep_host: format!("host-{host}"),
        by: "op".into(),
    }
}

#[test]
fn resolve_to_a_host_without_txg_does_not_let_the_loser_reclaim_it() {
    // A owns at 70; A's txg-80 report is still pending; B imports at 90 without a txg.
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 100, 70));
    assert_eq!(
        rec.apply(&report_no_txg("b", ImportKind::Forced, 1, 200)),
        ApplyOutcome::Unordered
    );
    assert!(rec.resolve(keep("b"), 300));
    assert_eq!((rec.owner_hostid.as_str(), rec.owner_txg), ("b", None));
    // A's late 80 is not an uncontested owner change.
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 2, 150, 80)),
        ApplyOutcome::Unordered
    );
    assert_eq!(rec.owner_hostid, "b");
    assert!(rec.contested.is_some());
    for h in ["a", "b"] {
        assert!(!should_force_export(Some(&answer(&rec, 2)), h, 1), "{h}");
    }
}

#[test]
fn the_kept_hosts_first_report_after_resolve_sets_owner_txg() {
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 100, 70));
    rec.apply(&report_no_txg("b", ImportKind::Forced, 1, 200));
    assert!(rec.resolve(keep("b"), 300));
    assert_eq!(
        rec.apply(&report("b", ImportKind::Forced, 2, 310, 90)),
        ApplyOutcome::Applied
    );
    assert_eq!(rec.owner_txg, Some(90));
    // A's 80 is now below the owner's txg.
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 2, 150, 80)),
        ApplyOutcome::Ignored
    );
    assert_eq!(rec.owner_hostid, "b");
    assert!(should_force_export(Some(&answer(&rec, 2)), "a", 2));
    assert!(!should_force_export(Some(&answer(&rec, 2)), "b", 2));
}

#[test]
fn resolve_takes_owner_txg_from_the_kept_hosts_own_report() {
    // No-txg record, B reports 80, then resolve keeps B: owner_txg is B's 80.
    let mut rec = contested_spot2();
    assert!(rec.resolve(keep("b"), 500));
    assert_eq!(rec.owner_txg, Some(80));
    // A's lower txg cannot reclaim; a higher one legitimately can.
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 2, 300, 75)),
        ApplyOutcome::Ignored
    );
    assert_eq!(rec.owner_hostid, "b");
    assert!(rec.contested.is_none());
    assert_eq!(
        rec.apply(&report("a", ImportKind::Forced, 3, 400, 81)),
        ApplyOutcome::Applied
    );
}

#[test]
fn a_lost_host_cannot_reclaim_with_a_txg_below_the_kept_hosts_latest() {
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 100, 70));
    // Split brain at 70; B then reports 85 (a different host, higher: B becomes owner).
    rec.apply(&report("b", ImportKind::Forced, 1, 200, 70));
    assert_eq!(
        rec.apply(&report("b", ImportKind::Forced, 2, 210, 85)),
        ApplyOutcome::Applied
    );
    // A reports 78: ignored, but recorded as its latest; resolve then keeps B at 85.
    rec.apply(&report("a", ImportKind::Normal, 2, 220, 78));
    assert_eq!(rec.claims["a"].txg, Some(78));
    assert!(rec.resolve(keep("b"), 300));
    assert_eq!(rec.owner_txg, Some(85));
    for (seq, t) in [(3, 79), (4, 84), (5, 85)] {
        let before = rec.clone();
        assert_eq!(
            rec.apply(&report("a", ImportKind::Normal, seq, 400, t)),
            ApplyOutcome::Ignored,
            "txg {t}"
        );
        assert_eq!(rec.owner_hostid, "b", "txg {t}");
        assert_eq!(rec.owner_txg, before.owner_txg, "txg {t}");
        assert_eq!(rec.contested, None, "txg {t}");
    }
}

/// A at 70; B reports 70 (split brain), then 85 and becomes owner; the contest is resolved to A,
/// the host with the LOWER txg.
fn resolved_to_the_lower_txg() -> PoolOwnership {
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 100, 70));
    rec.apply(&report("b", ImportKind::Forced, 1, 200, 70));
    rec.apply(&report("b", ImportKind::Forced, 2, 210, 85));
    assert!(rec.resolve(keep("a"), 300));
    assert_eq!(rec.owner_txg, Some(70), "the kept host's own txg");
    assert_eq!(rec.resolved.as_ref().unwrap().floor, Some(85));
    rec
}

#[test]
fn a_decision_stands_against_every_report_at_or_below_its_floor() {
    let mut rec = resolved_to_the_lower_txg();
    let settled = rec.clone();
    // The very report the decision ruled on, fetched again.
    assert_eq!(
        rec.apply(&report("b", ImportKind::Forced, 2, 210, 85)),
        ApplyOutcome::Ignored
    );
    assert_eq!(rec, settled);
    // New reports at or below the floor, from the loser and from a host the contest never saw:
    // above the kept host's 70, but not later than what the decision ruled on.
    for (host, seq, txg) in [("b", 3, 85), ("c", 1, 80), ("c", 2, 85), ("d", 1, 70)] {
        assert_eq!(
            rec.apply(&report(host, ImportKind::Forced, seq, 400, txg)),
            ApplyOutcome::Ignored,
            "{host} at {txg}"
        );
        assert_eq!(rec.owner_hostid, "a");
        assert_eq!(rec.contested, None, "{host} at {txg}");
        assert!(!should_force_export(Some(&answer(&rec, 9)), "a", 1));
        assert!(should_force_export(Some(&answer(&rec, 9)), host, seq));
    }
    // Above the floor is an import later than anything the decision saw.
    assert_eq!(
        rec.apply(&report("b", ImportKind::Forced, 4, 500, 86)),
        ApplyOutcome::Applied
    );
    assert_eq!(rec.owner_hostid, "b");
    assert_eq!(rec.contested, None);
}

#[test]
fn the_kept_hosts_own_reports_keep_their_meaning_below_the_floor() {
    let mut rec = resolved_to_the_lower_txg();
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 2, 400, 80)),
        ApplyOutcome::Applied
    );
    assert_eq!((rec.owner_hostid.as_str(), rec.owner_txg), ("a", Some(80)));
    assert_eq!(rec.contested, None);
}

#[test]
fn keeping_an_owner_without_txg_holds_against_the_losers_report() {
    // Review round 7, scenario 2: A is on record without a txg, B reported 80, A is kept.
    let mut rec = contested_spot2();
    assert!(rec.resolve(keep("a"), 500));
    assert_eq!(rec.owner_txg, None);
    // A's first txg is lower than B's.
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 2, 600, 75)),
        ApplyOutcome::Applied
    );
    let settled = rec.clone();
    assert_eq!(
        rec.apply(&report("b", ImportKind::Forced, 1, 200, 80)),
        ApplyOutcome::Ignored
    );
    assert_eq!(rec, settled);
    assert!(!should_force_export(Some(&answer(&rec, 2)), "a", 2));
    assert!(should_force_export(Some(&answer(&rec, 1)), "b", 1));
}

#[test]
fn keeping_a_host_whose_first_txg_is_lower_holds_against_the_losers_report() {
    // Review round 7, scenario 3: A at 70, B without a txg is kept, then reports 60.
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 100, 70));
    rec.apply(&report_no_txg("b", ImportKind::Forced, 1, 200));
    assert!(rec.resolve(keep("b"), 300));
    assert_eq!(
        rec.apply(&report("b", ImportKind::Forced, 2, 400, 60)),
        ApplyOutcome::Applied
    );
    assert_eq!(rec.owner_txg, Some(60));
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 1, 100, 70)),
        ApplyOutcome::Ignored
    );
    assert_eq!(rec.owner_hostid, "b");
    assert_eq!(rec.contested, None);
    assert!(!should_force_export(Some(&answer(&rec, 2)), "b", 2));
    assert_eq!(
        rec.apply(&report("a", ImportKind::Normal, 2, 500, 71)),
        ApplyOutcome::Applied,
        "above the floor"
    );
}

#[test]
fn a_losers_resend_does_not_reopen_a_resolved_contest() {
    // Split brain resolved to the owner: B's 70 again is not a new split brain.
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 100, 70));
    let tie = report("b", ImportKind::Forced, 4, 200, 70);
    assert_eq!(rec.apply(&tie), ApplyOutcome::SplitBrain);
    assert!(rec.resolve(keep("a"), 300));
    let settled = rec.clone();
    assert_eq!(rec.apply(&tie), ApplyOutcome::Ignored);
    assert_eq!(rec, settled);
    // The same without a txg: the resend, and anything older from that host, is ignored.
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 100, 70));
    let blind = report_no_txg("b", ImportKind::Forced, 4, 200);
    assert_eq!(rec.apply(&blind), ApplyOutcome::Unordered);
    assert!(rec.resolve(keep("a"), 300));
    let settled = rec.clone();
    assert_eq!(rec.apply(&blind), ApplyOutcome::Ignored);
    assert_eq!(
        rec.apply(&report_no_txg("b", ImportKind::Forced, 3, 150)),
        ApplyOutcome::Ignored
    );
    assert_eq!(rec, settled);
    // A NEWER import by B without a txg is one the decision did not see: contested again.
    assert_eq!(
        rec.apply(&report_no_txg("b", ImportKind::Forced, 5, 400)),
        ApplyOutcome::Unordered
    );
    assert!(rec.contested.is_some());
    assert!(!should_force_export(Some(&answer(&rec, 5)), "b", 5));
    assert!(!should_force_export(Some(&answer(&rec, 1)), "a", 1));
}

#[test]
fn a_new_owner_during_a_contest_can_be_kept() {
    let mut rec = PoolOwnership::from_report(&report("a", ImportKind::Normal, 1, 100, 70));
    assert_eq!(
        rec.apply(&report("b", ImportKind::Forced, 1, 200, 70)),
        ApplyOutcome::SplitBrain
    );
    assert_eq!(
        rec.apply(&report("c", ImportKind::Forced, 1, 300, 90)),
        ApplyOutcome::Applied
    );
    let c = rec.contested.as_ref().expect("still contested");
    assert_eq!(c.hosts, ["a", "b", "c"]);
    assert_eq!(rec.owner_hostid, "c");
    assert!(rec.resolve(keep("c"), 400));
    assert_eq!(rec.owner_hostid, "c");
    assert_eq!(rec.owner_txg, Some(90));
    assert_eq!(rec.previous_hostid.as_deref(), Some("a"));
    assert!(rec.contested.is_none());
}

#[test]
fn an_ownership_record_round_trips_with_its_claims_and_floor() {
    let mut rec = resolved_to_the_lower_txg();
    rec.apply(&report_no_txg("c", ImportKind::Forced, 1, 400));
    let json = serde_json::to_value(&rec).unwrap();
    assert_eq!(
        json["claims"]["b"],
        serde_json::json!({"seq": 2, "txg": 85})
    );
    assert_eq!(json["claims"]["c"], serde_json::json!({"seq": 1}));
    assert_eq!(json["high_txg"], 85);
    assert_eq!(json["resolved"]["floor"], 85);
    assert_eq!(json["contested"]["hosts"], serde_json::json!(["a", "c"]));
    let back: PoolOwnership = serde_json::from_value(json).unwrap();
    assert_eq!(back, rec);
}

// ---- pool_slow_link and the node card ----

fn board_with_usb(pool_disk_mbps: &[u32], ports: &[u32]) -> ApplianceView {
    let mut v = view(NORMAL);
    v.board.usb_ports = ports
        .iter()
        .enumerate()
        .map(|(i, m)| UsbPort {
            label: format!("USB{i}"),
            bus: format!("usb{i}"),
            max_mbps: *m,
        })
        .collect();
    v.board.storage = pool_disk_mbps
        .iter()
        .enumerate()
        .map(|(i, m)| {
            serde_json::from_value(serde_json::json!({
                "name": format!("sd{i}"), "role": "data", "transport": "usb", "bytes": 1,
                "pool": "tank",
                "usb": {"vendor_id": "152d", "product_id": "0578", "speed_mbps": m}
            }))
            .unwrap()
        })
        .collect();
    v.pools = vec![pool("ONLINE", "ONLINE")];
    v
}

#[test]
fn alert_pool_member_slower_than_the_fastest_usb_port() {
    let v = board_with_usb(&[5000, 480], &[480, 5000]);
    let a = alerts(&v);
    assert_eq!(a.len(), 1, "{a:?}");
    assert_eq!(a[0].level, AlertLevel::Warning);
    assert_eq!(
        a[0].kind,
        AlertKind::PoolSlowLink {
            pool: "tank".into(),
            link_mbps: 480,
            fastest_mbps: 5000
        }
    );
    assert!(!a[0].ackable);
    assert!(a[0].message.contains("480") && a[0].message.contains("5000"));
    assert_eq!(a[0].kind.word(), "pool_slow_link");
    // Every member on the fast port, or a board with no USB port to compare against: nothing.
    assert!(alerts(&board_with_usb(&[5000, 5000], &[480, 5000])).is_empty());
    assert!(alerts(&board_with_usb(&[480], &[])).is_empty());
    // A member whose speed is not known does not raise it.
    let mut unknown = board_with_usb(&[5000], &[5000]);
    unknown.board.storage[0].usb.as_mut().unwrap().speed_mbps = None;
    assert!(alerts(&unknown).is_empty());
}

#[test]
fn the_node_card_names_slots_pools_and_alerts_by_identity() {
    let mut v = board_with_usb(&[5000, 480], &[5000]);
    v.bootctl_status = BootctlStatus::from_text(TRIAL_FAILED_A).unwrap();
    v.slots.insert(
        "A".into(),
        serde_json::from_str(r#"{"version":"1.0.1","installed_at":10}"#).unwrap(),
    );
    v.pools = vec![pool("DEGRADED", "UNAVAIL")];
    v.health.checks = vec![HealthCheck {
        name: "state_rw".into(),
        ok: false,
        detail: "read-only".into(),
    }];
    let c = node_card::NodeCard::from_view(&v);
    assert_eq!(c.board.arch, "arm64");
    assert_eq!(c.image.booted_slot, Some(SlotId::B));
    assert_eq!(c.image.last_trial_failed, Some(SlotId::A));
    let a = c.image.slots.iter().find(|s| s.slot == SlotId::A).unwrap();
    assert_eq!(a.version.as_deref(), Some("1.0.1"));
    assert!(!a.booted);
    let b = c.image.slots.iter().find(|s| s.slot == SlotId::B).unwrap();
    assert!(b.booted);
    // The pool is named by guid in alert ids, by name for people, and its slowest link is read.
    assert_eq!(c.pools[0].guid, "1");
    assert_eq!(c.pools[0].link_mbps, Some(480));
    assert_eq!(
        c.pools[0]
            .devices
            .iter()
            .map(|d| (d.name.as_str(), d.state.as_str()))
            .collect::<Vec<_>>(),
        [("usb-DISK_A", "ONLINE"), ("usb-DISK_B", "UNAVAIL")]
    );
    let ids: Vec<&str> = c.alerts.iter().map(|a| a.id.as_str()).collect();
    assert!(ids.contains(&"trial_failed:A"), "{ids:?}");
    assert!(ids.contains(&"pool_unhealthy:1"), "{ids:?}");
    assert!(ids.contains(&"pool_slow_link:1"), "{ids:?}");
    assert!(ids.contains(&"health_check:state_rw"), "{ids:?}");
    let mut unique = ids.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), ids.len(), "ids are unique");
    assert!(c.alert("trial_failed:A").unwrap().ackable);
    assert!(!c.alert("pool_unhealthy:1").unwrap().ackable);
    assert!(c.alert("trial_failed:B").is_none());
    assert_eq!(c.health.failing[0].name, "state_rw");
}
