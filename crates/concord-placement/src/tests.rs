use concord_core::GuestKind;
use serde_json::{json, Map, Value};

use super::*;

fn cfg(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => unreachable!(),
    }
}

fn prof(kind: GuestKind, c: Value) -> Profile {
    profile(&GuestFacts {
        kind,
        config: Some(&cfg(c)),
        lxc_keys: &[],
        omitted: &[],
        ha: false,
        replicated: false,
        config_restricted: false,
    })
}

fn keys(p: &Profile) -> Vec<&str> {
    match p {
        Profile::Floating => vec![],
        Profile::HardwareTied { reasons } | Profile::Unknown { reasons } => {
            reasons.iter().map(|t| t.key.as_str()).collect()
        }
    }
}

fn rule(kind: RuleKind, hosts: &[&str], source: Source) -> Rule {
    Rule {
        kind,
        hosts: hosts.iter().map(|h| h.to_string()).collect(),
        group: None,
        source,
        reason: "why".into(),
        evidence: String::new(),
        recovery_override: false,
        created_by: "u".into(),
        created_at: 1,
    }
}

fn anti(g: &str) -> Rule {
    Rule {
        group: Some(g.into()),
        ..rule(RuleKind::Anti, &[], Source::User)
    }
}

fn tied() -> Profile {
    Profile::HardwareTied {
        reasons: vec![Tie {
            key: "hostpci0".into(),
            reason: "r".into(),
        }],
    }
}

// Detectors.

#[test]
fn a_plain_guest_is_floating() {
    let q = prof(
        GuestKind::Qemu,
        json!({"cores": 2, "memory": "2048", "net0": "virtio=02:00:00:00:00:01,bridge=vmbr0",
               "scsi0": "local-lvm:vm-1-disk-0,size=8G", "ide2": "none,media=cdrom",
               "efidisk0": "local-lvm:vm-1-disk-1,size=4M", "serial0": "socket",
               "usb0": "host=spice", "usb1": "spice,usb3=1"}),
    );
    assert_eq!(q, Profile::Floating);
    let c = prof(
        GuestKind::Lxc,
        json!({"rootfs": "local-lvm:vm-2-disk-0,size=8G", "mp0": "local-lvm:vm-2-disk-1,mp=/data,size=1G",
               "mp1": "/srv/x,mp=/x,shared=1", "mp2": "/dev/sdb1,mp=/y,shared=1", "net0": "name=eth0,bridge=vmbr0"}),
    );
    assert_eq!(c, Profile::Floating);
}

#[test]
fn qemu_devices_tie_the_guest() {
    let p = prof(
        GuestKind::Qemu,
        json!({"hostpci0": "0000:01:00.0,pcie=1", "hostpci1": "mapping=gpu",
               "usb0": "host=1234:5678", "usb1": "2-1.3", "usb2": "mapping=dongle",
               "serial0": "/dev/ttyS0", "serial1": "socket", "parallel0": "/dev/parport0",
               "virtiofs0": "share1,cache=auto"}),
    );
    assert_eq!(
        keys(&p),
        [
            "hostpci0",
            "hostpci1",
            "parallel0",
            "serial0",
            "usb0",
            "usb1",
            "usb2",
            "virtiofs0"
        ]
    );
}

#[test]
fn a_disk_that_is_a_host_path_ties_the_guest() {
    let p = prof(
        GuestKind::Qemu,
        json!({"scsi1": "/dev/disk/by-id/ata-X,size=1T", "sata0": "file=/mnt/x.img",
               "virtio0": "local-lvm:vm-1-disk-0", "ide2": "cdrom", "tpmstate0": "/dev/x"}),
    );
    assert_eq!(keys(&p), ["ide2", "sata0", "scsi1", "tpmstate0"]);
}

#[test]
fn lxc_devices_and_unshared_binds_tie_the_container() {
    let p = prof(
        GuestKind::Lxc,
        json!({"dev0": "/dev/dri/card0,mode=0660", "mp0": "/srv/data,mp=/data",
               "mp1": "/dev/sdb1,mp=/raw", "mp2": "/srv/s,mp=/s,shared=1",
               "mp3": "/srv/t,mp=/t,shared=0", "mp4": "local-lvm:vm-1-disk-1,mp=/v",
               "rootfs": "/mnt/rootdir"}),
    );
    assert_eq!(keys(&p), ["dev0", "mp0", "mp1", "mp3", "rootfs"]);
}

#[test]
fn qemu_keys_mean_nothing_on_a_container_and_the_reverse() {
    assert_eq!(
        prof(
            GuestKind::Lxc,
            json!({"hostpci0": "x", "usb0": "1:2", "serial0": "/dev/x"})
        ),
        Profile::Floating
    );
    assert_eq!(
        prof(
            GuestKind::Qemu,
            json!({"dev0": "/dev/x", "mp0": "/srv,mp=/x"})
        ),
        Profile::Floating
    );
}

#[test]
fn only_indexes_pve_has_count() {
    let p = prof(
        GuestKind::Qemu,
        json!({"hostpci": "x", "hostpci1234": "x", "hostpcix": "x", "usb": "1:2", "serial0x": "/dev/x"}),
    );
    assert_eq!(p, Profile::Floating);
}

#[test]
fn raw_lxc_settings_tie_only_when_they_map_a_device_or_mount() {
    let k: Vec<String> = [
        "lxc.mount.entry",
        "lxc.cgroup2.devices.allow",
        "lxc.cgroup.devices.allow",
        "lxc.mount.fstab",
        "lxc.mount",
        "lxc.cgroup2.memory.high",
        "lxc.apparmor.profile",
        "lxc.mount.auto",
        "lxc.environment",
    ]
    .map(String::from)
    .to_vec();
    let p = profile(&GuestFacts {
        kind: GuestKind::Lxc,
        config: Some(&Map::new()),
        lxc_keys: &k,
        omitted: &[],
        ha: false,
        replicated: false,
        config_restricted: false,
    });
    assert_eq!(
        keys(&p),
        [
            "lxc.cgroup.devices.allow",
            "lxc.cgroup2.devices.allow",
            "lxc.mount",
            "lxc.mount.entry",
            "lxc.mount.fstab"
        ]
    );
    // They are read apart from the config, so they count without one.
    let p = profile(&GuestFacts {
        kind: GuestKind::Lxc,
        config: None,
        lxc_keys: &k,
        omitted: &[],
        ha: false,
        replicated: false,
        config_restricted: false,
    });
    assert!(p.is_tied());
}

fn facts<'a>(c: Option<&'a Map<String, Value>>, ha: bool, replicated: bool) -> GuestFacts<'a> {
    GuestFacts {
        kind: GuestKind::Qemu,
        config: c,
        lxc_keys: &[],
        omitted: &[],
        ha,
        replicated,
        config_restricted: false,
    }
}

#[test]
fn ha_and_replication_block_migration_but_are_not_hardware_ties() {
    for (ha, replicated, key) in [(true, false, "ha"), (false, true, "replication")] {
        let c = Map::new();
        let f = facts(Some(&c), ha, replicated);
        let p = profile(&f);
        assert_eq!(p, Profile::Floating);
        let rules = auto_rules("h1", &p, &f);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].evidence, key);
        assert!(rules[0].migration_only());
        // Migration: denied elsewhere. Recovery: not held by it.
        assert!(matches!(allowed(&rules, &p, "h2"), Verdict::Deny { .. }));
        assert_eq!(allowed(&rules, &p, "h1"), Verdict::Allow);
        assert_eq!(
            recovery_target(&rules, &p, "h2", &Occupancy::new()),
            Verdict::Allow
        );
        assert_eq!(
            recovery(&p, &rules, "h1"),
            Recovery::RestartElsewhere {
                prefer_first: vec![]
            }
        );
    }
}

#[test]
fn a_withheld_config_is_unknown_not_floating() {
    let f = facts(None, false, false);
    let p = profile(&f);
    assert_eq!(keys(&p), ["config"]);
    assert!(p.is_unknown());
    assert!(auto_rules("h1", &p, &f).is_empty());
}

#[test]
fn opaque_settings_make_the_guest_unknown() {
    let c = Map::new();
    let k: Vec<String> = [
        "lxc.net.1.type",
        "lxc.include",
        "lxc.hook.pre-start",
        "lxc.cgroup2.memory.high",
    ]
    .map(String::from)
    .to_vec();
    let p = profile(&GuestFacts {
        kind: GuestKind::Lxc,
        config: Some(&c),
        lxc_keys: &k,
        omitted: &[],
        ha: false,
        replicated: false,
        config_restricted: false,
    });
    assert_eq!(
        keys(&p),
        ["lxc.hook.pre-start", "lxc.include", "lxc.net.1.type"]
    );
    assert!(p.is_unknown());
    for (kind, omitted, want) in [
        (GuestKind::Qemu, vec!["args"], true),
        (GuestKind::Qemu, vec!["hookscript"], true),
        (GuestKind::Lxc, vec!["hookscript"], true),
        (GuestKind::Qemu, vec!["description", "smbios1"], false),
        (GuestKind::Lxc, vec!["args"], false),
    ] {
        let omitted: Vec<String> = omitted.into_iter().map(String::from).collect();
        let p = profile(&GuestFacts {
            kind,
            config: Some(&c),
            lxc_keys: &[],
            omitted: &omitted,
            ha: false,
            replicated: false,
            config_restricted: false,
        });
        assert_eq!(p.is_unknown(), want, "{kind:?} {omitted:?}");
    }
}

#[test]
fn a_known_tie_outranks_an_unknown() {
    let k = vec!["lxc.net.0.type".to_string()];
    let c = cfg(json!({"dev0": "/dev/dri/card0"}));
    let p = profile(&GuestFacts {
        kind: GuestKind::Lxc,
        config: Some(&c),
        lxc_keys: &k,
        omitted: &[],
        ha: false,
        replicated: false,
        config_restricted: false,
    });
    assert!(p.is_tied());
}

#[test]
fn the_hosts_physical_cdrom_drive_is_a_tie() {
    let p = prof(
        GuestKind::Qemu,
        json!({"ide2": "cdrom,media=cdrom", "ide0": "file=cdrom", "sata1": "local:iso/x.iso,media=cdrom", "scsi0": "none,media=cdrom"}),
    );
    assert_eq!(keys(&p), ["ide0", "ide2"]);
}

#[test]
fn only_the_hardware_rng_is_a_tie() {
    for (v, tied) in [
        ("/dev/hwrng", true),
        ("source=/dev/hwrng,max_bytes=0", true),
        ("/dev/urandom", false),
        ("source=/dev/random,period=100", false),
    ] {
        let p = prof(GuestKind::Qemu, json!({"rng0": v}));
        assert_eq!(p.is_tied(), tied, "{v}");
    }
}

#[test]
fn sev_and_tdx_need_a_host_cpu_feature() {
    for k in ["amd-sev", "intel-tdx"] {
        let om = [k.to_string()];
        let c = cfg(json!({"memory": "1024"}));
        let p = profile(&GuestFacts {
            kind: GuestKind::Qemu,
            config: Some(&c),
            lxc_keys: &[],
            omitted: &om,
            ha: false,
            replicated: false,
            config_restricted: false,
        });
        assert_eq!(keys(&p), [k]);
        assert!(p.is_tied());
    }
}

#[test]
fn an_unrecognised_key_makes_the_guest_unknown() {
    for kind in [GuestKind::Qemu, GuestKind::Lxc] {
        let om = ["(unrecognised)".to_string()];
        let c = cfg(json!({"memory": "1024"}));
        let p = profile(&GuestFacts {
            kind,
            config: Some(&c),
            lxc_keys: &[],
            omitted: &om,
            ha: false,
            replicated: false,
            config_restricted: false,
        });
        assert!(p.is_unknown(), "{kind:?}");
        match p {
            Profile::Unknown { reasons } => {
                assert!(reasons[0].reason.contains("does not know"))
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn a_vm_suspended_to_disk_is_unknown_with_its_own_reason() {
    let c = json!({"memory": "1024", "vmstate": "local:100/vm-100-state-suspend-1.raw",
        "runningmachine": "pc-i440fx-9.2+pve1", "lock": "suspended"});
    let p = prof(GuestKind::Qemu, c.clone());
    assert!(p.is_unknown());
    assert_eq!(keys(&p), ["vmstate"]);
    match p {
        Profile::Unknown { reasons } => assert!(reasons[0].reason.contains("suspended to disk")),
        _ => unreachable!(),
    }
    // Not a container setting, and a hardware tie still outranks it.
    assert_eq!(prof(GuestKind::Lxc, c.clone()), Profile::Floating);
    let mut tied = c;
    tied["hostpci0"] = json!("0000:01:00.0");
    assert_eq!(keys(&prof(GuestKind::Qemu, tied)), ["hostpci0"]);
}

#[test]
fn unknown_is_denied_for_automatic_placement_and_open_to_a_preflight() {
    let p = Profile::Unknown {
        reasons: vec![Tie {
            key: "config".into(),
            reason: "r".into(),
        }],
    };
    for h in ["h1", "h2"] {
        assert!(matches!(allowed(&[], &p, h), Verdict::Deny { .. }));
        assert!(matches!(
            allowed_with(&[], &p, h, &Occupancy::new()),
            Verdict::Deny { .. }
        ));
        assert_eq!(
            allowed_preflight(&[], &p, h, &Occupancy::new()),
            Verdict::Allow
        );
    }
    // A preflight still honours the operator's pins.
    let r = [rule(RuleKind::Hard, &["h1"], Source::User)];
    assert!(matches!(
        allowed_preflight(&r, &p, "h2", &Occupancy::new()),
        Verdict::Deny { .. }
    ));
}

#[test]
fn an_unknown_guest_on_a_lost_host_is_decided_from_its_backup() {
    let p = Profile::Unknown {
        reasons: vec![Tie {
            key: "args".into(),
            reason: "r".into(),
        }],
    };
    assert_eq!(
        recovery(&p, &[], "h1"),
        Recovery::DecideFromBackup {
            host: "h1".into(),
            reasons: vec!["args".into()]
        }
    );
    // An operator's pin that does not allow recovery still holds.
    let r = [rule(RuleKind::Hard, &["h1"], Source::User)];
    assert!(matches!(recovery(&p, &r, "h1"), Recovery::Blocked { .. }));
    // Once the backup's config is read, the answer is the profile's.
    assert_eq!(
        recovery(&Profile::Floating, &[], "h1"),
        Recovery::RestartElsewhere {
            prefer_first: vec![]
        }
    );
    assert!(matches!(
        recovery(&tied(), &[], "h1"),
        Recovery::WaitForHost { .. }
    ));
}

#[test]
fn recovery_tries_the_hard_pinned_host_of_a_floating_guest_first() {
    // Forced off its pinned host B onto A, and A is lost.
    let mut hard = rule(RuleKind::Hard, &["b"], Source::User);
    hard.recovery_override = false;
    let pref = rule(RuleKind::Prefer, &["c", "b"], Source::User);
    assert_eq!(
        recovery(&Profile::Floating, &[hard.clone(), pref], "a"),
        Recovery::RestartElsewhere {
            prefer_first: vec!["b".into(), "c".into()]
        }
    );
    assert_eq!(
        recovery_target(&[hard], &Profile::Floating, "b", &Occupancy::new()),
        Verdict::Allow
    );
}

#[test]
fn the_profile_does_not_depend_on_config_order() {
    let a = prof(GuestKind::Qemu, json!({"usb1": "1:2", "hostpci0": "x"}));
    let b = prof(GuestKind::Qemu, json!({"hostpci0": "x", "usb1": "1:2"}));
    assert_eq!(a, b);
}

#[test]
fn each_tie_becomes_one_automatic_hard_rule_for_the_guests_host() {
    let p = prof(
        GuestKind::Qemu,
        json!({"hostpci0": "x", "serial0": "/dev/ttyS0"}),
    );
    let rules = auto_rules("h1", &p, &facts(None, false, false));
    assert_eq!(rules.len(), 2);
    for r in &rules {
        assert_eq!(r.kind, RuleKind::Hard);
        assert_eq!(r.source, Source::Auto);
        assert_eq!(r.hosts, ["h1"]);
        assert!(!r.recovery_override);
    }
    assert_eq!(rules[0].evidence, "hostpci0");
    assert!(auto_rules(
        "h1",
        &Profile::Floating,
        &facts(Some(&Map::new()), false, false)
    )
    .is_empty());
}

// The evaluator.

#[test]
fn a_guest_without_rules_may_go_anywhere() {
    assert_eq!(allowed(&[], &Profile::Floating, "h1"), Verdict::Allow);
}

#[test]
fn a_hard_pin_denies_every_other_host() {
    let r = [rule(RuleKind::Hard, &["h1"], Source::User)];
    assert_eq!(allowed(&r, &Profile::Floating, "h1"), Verdict::Allow);
    let Verdict::Deny { reason } = allowed(&r, &Profile::Floating, "h2") else {
        panic!("not denied")
    };
    assert!(
        reason.contains("pinned to h1") && reason.contains("why"),
        "{reason}"
    );
}

#[test]
fn an_automatic_pin_says_tied_not_pinned() {
    let r = [rule(RuleKind::Hard, &["h1"], Source::Auto)];
    let Verdict::Deny { reason } = allowed(&r, &tied(), "h2") else {
        panic!("not denied")
    };
    assert!(reason.starts_with("tied to h1"), "{reason}");
}

#[test]
fn two_pins_that_disagree_allow_nowhere() {
    let r = [
        rule(RuleKind::Hard, &["h1"], Source::Auto),
        rule(RuleKind::Hard, &["h2"], Source::User),
    ];
    for h in ["h1", "h2", "h3"] {
        assert!(
            matches!(allowed(&r, &tied(), h), Verdict::Deny { .. }),
            "{h}"
        );
    }
}

#[test]
fn a_tied_guest_with_no_recorded_host_is_denied_everywhere() {
    assert!(matches!(allowed(&[], &tied(), "h1"), Verdict::Deny { .. }));
    let r = [rule(RuleKind::Hard, &["h1"], Source::Auto)];
    assert_eq!(allowed(&r, &tied(), "h1"), Verdict::Allow);
}

#[test]
fn prefer_ranks_the_hosts_it_names_and_forbids_none() {
    let r = [rule(RuleKind::Prefer, &["h2", "h1"], Source::User)];
    assert_eq!(
        allowed(&r, &Profile::Floating, "h2"),
        Verdict::Prefer { rank: 0 }
    );
    assert_eq!(
        allowed(&r, &Profile::Floating, "h1"),
        Verdict::Prefer { rank: 1 }
    );
    assert_eq!(allowed(&r, &Profile::Floating, "h3"), Verdict::Allow);
}

#[test]
fn a_denial_outweighs_a_preference() {
    let r = [
        rule(RuleKind::Prefer, &["h2"], Source::User),
        rule(RuleKind::Hard, &["h1"], Source::User),
    ];
    assert!(matches!(
        allowed(&r, &Profile::Floating, "h2"),
        Verdict::Deny { .. }
    ));
    assert_eq!(allowed(&r, &Profile::Floating, "h1"), Verdict::Allow);
}

#[test]
fn anti_affinity_denies_a_host_that_holds_another_member() {
    let r = [anti("db")];
    let mut occ = Occupancy::new();
    occ.entry("db".into()).or_default().insert("h2".into());
    occ.entry("other".into()).or_default().insert("h3".into());
    assert!(matches!(
        allowed_with(&r, &Profile::Floating, "h2", &occ),
        Verdict::Deny { .. }
    ));
    assert_eq!(
        allowed_with(&r, &Profile::Floating, "h1", &occ),
        Verdict::Allow
    );
    assert_eq!(
        allowed_with(&r, &Profile::Floating, "h3", &occ),
        Verdict::Allow
    );
    // Without occupancy there is nothing to compare.
    assert_eq!(allowed(&r, &Profile::Floating, "h2"), Verdict::Allow);
}

#[test]
fn preferred_hosts_merges_lists_best_rank_first() {
    let r = [
        rule(RuleKind::Prefer, &["a", "b"], Source::User),
        rule(RuleKind::Prefer, &["c", "a"], Source::User),
        rule(RuleKind::Hard, &["z"], Source::User),
    ];
    assert_eq!(preferred_hosts(&r), ["a", "c", "b"]);
    assert!(preferred_hosts(&[]).is_empty());
}

// Recovery (§7.3).

#[test]
fn a_floating_guest_restarts_elsewhere_whatever_it_prefers() {
    let r = [rule(RuleKind::Prefer, &["h1", "h2"], Source::User)];
    assert_eq!(
        recovery(&Profile::Floating, &r, "h1"),
        Recovery::RestartElsewhere {
            prefer_first: vec!["h2".into()]
        }
    );
    assert_eq!(
        recovery(&Profile::Floating, &[], "h1"),
        Recovery::RestartElsewhere {
            prefer_first: vec![]
        }
    );
}

#[test]
fn a_tied_guest_waits_for_its_host_even_with_an_override() {
    let mut pin = rule(RuleKind::Hard, &["h1"], Source::User);
    pin.recovery_override = true;
    let r = [pin, rule(RuleKind::Hard, &["h1"], Source::Auto)];
    assert_eq!(
        recovery(&tied(), &r, "h1"),
        Recovery::WaitForHost {
            host: "h1".into(),
            reasons: vec!["hostpci0".into()]
        }
    );
}

#[test]
fn a_hard_user_pin_blocks_recovery_unless_overridden() {
    let mut r = vec![rule(RuleKind::Hard, &["h1"], Source::User)];
    assert!(matches!(
        recovery(&Profile::Floating, &r, "h1"),
        Recovery::Blocked { .. }
    ));
    // Losing another host does not touch it.
    assert!(matches!(
        recovery(&Profile::Floating, &r, "h2"),
        Recovery::RestartElsewhere { .. }
    ));
    r[0].recovery_override = true;
    assert!(matches!(
        recovery(&Profile::Floating, &r, "h1"),
        Recovery::RestartElsewhere { .. }
    ));
}

#[test]
fn an_override_lifts_the_pin_for_recovery_targets_only() {
    let mut pin = rule(RuleKind::Hard, &["h1"], Source::User);
    pin.recovery_override = true;
    let r = [pin, rule(RuleKind::Prefer, &["h3"], Source::User)];
    let occ = Occupancy::new();
    assert!(matches!(
        allowed(&r, &Profile::Floating, "h2"),
        Verdict::Deny { .. }
    ));
    assert_eq!(
        recovery_target(&r, &Profile::Floating, "h2", &occ),
        Verdict::Allow
    );
    // A preference ranks nothing in recovery: any host will do, soonest first.
    assert_eq!(
        recovery_target(&r, &Profile::Floating, "h3", &occ),
        Verdict::Allow
    );
}

#[test]
fn recovery_still_keeps_anti_affinity_and_hardware() {
    let mut occ = Occupancy::new();
    occ.entry("g".into()).or_default().insert("h2".into());
    assert!(matches!(
        recovery_target(&[anti("g")], &Profile::Floating, "h2", &occ),
        Verdict::Deny { .. }
    ));
    let mut pin = rule(RuleKind::Hard, &["h1"], Source::User);
    pin.recovery_override = true;
    let auto = rule(RuleKind::Hard, &["h1"], Source::Auto);
    assert!(matches!(
        recovery_target(&[pin, auto], &tied(), "h2", &occ),
        Verdict::Deny { .. }
    ));
}

// Copies (§7.1).

#[test]
fn a_copy_on_a_pinned_or_preferred_host_is_never_removed() {
    let r = [
        rule(RuleKind::Hard, &["h1"], Source::User),
        rule(RuleKind::Prefer, &["h2", "h3"], Source::User),
        rule(RuleKind::Hard, &["h4"], Source::Auto),
        anti("g"),
    ];
    for h in ["h1", "h2", "h3", "h4"] {
        assert!(!may_remove_copy(&r, h), "{h}");
    }
    assert!(may_remove_copy(&r, "h5"));
    assert!(may_remove_copy(&[], "h1"));
}

#[test]
fn the_copy_left_on_a_pinned_host_is_kept_after_the_rules_follow_the_guest() {
    // Pinned to A, forced off to B: the rules read at B still name A.
    let r = [rule(RuleKind::Hard, &["a"], Source::User)];
    assert!(!may_remove_copy(&r, "a"));
    assert!(may_remove_copy(&r, "b"));
}

// Validation.

fn input(kind: &str, hosts: &[&str]) -> RuleInput {
    RuleInput {
        kind: kind.into(),
        hosts: hosts.iter().map(|h| h.to_string()).collect(),
        ..RuleInput::default()
    }
}

fn known() -> Vec<String> {
    vec!["h1".into(), "h2".into(), "h3".into()]
}

#[test]
fn valid_rules_are_built_as_the_users() {
    let mut hard = input("hard", &["h1"]);
    hard.recovery_override = true;
    hard.reason = "storage lives there".into();
    let mut a = input("anti", &[]);
    a.group = Some("dns-1".into());
    let rules = validate_user_rules(
        &[input("prefer", &["h2", "h1"]), hard, a],
        &known(),
        "ann",
        7,
    )
    .unwrap();
    assert_eq!(rules.len(), 3);
    assert!(rules
        .iter()
        .all(|r| r.source == Source::User && r.created_by == "ann" && r.created_at == 7));
    assert_eq!(rules[0].hosts, ["h2", "h1"]);
    assert!(rules[1].recovery_override);
    assert_eq!(rules[2].group.as_deref(), Some("dns-1"));
    assert!(validate_user_rules(&[], &known(), "ann", 7)
        .unwrap()
        .is_empty());
}

#[test]
fn bad_rules_are_refused() {
    let k = known();
    let mut grp = input("anti", &[]);
    grp.group = Some("a b".into());
    let mut over = input("prefer", &["h1"]);
    over.recovery_override = true;
    let mut long = input("hard", &["h1"]);
    long.reason = "x".repeat(MAX_REASON + 1);
    let mut ctl = input("hard", &["h1"]);
    ctl.reason = "a\nb".into();
    let mut hosted_anti = input("anti", &["h1"]);
    hosted_anti.group = Some("g".into());
    let mut grouped = input("hard", &["h1"]);
    grouped.group = Some("g".into());
    let mut dup_group = input("anti", &[]);
    dup_group.group = Some("g".into());
    let bad: Vec<Vec<RuleInput>> = vec![
        vec![input("nope", &["h1"])],
        vec![input("prefer", &[])],
        vec![input("prefer", &["h1", "h1"])],
        vec![input("prefer", &["nowhere"])],
        vec![input("hard", &[])],
        vec![input("hard", &["h1", "h2"])],
        vec![input("hard", &["nowhere"])],
        vec![input("prefer", &["h1"]), input("prefer", &["h2"])],
        vec![input("hard", &["h1"]), input("hard", &["h2"])],
        vec![input("anti", &[])],
        vec![grp],
        vec![over],
        vec![long],
        vec![ctl],
        vec![hosted_anti],
        vec![grouped],
        vec![dup_group.clone(), dup_group],
    ];
    for (n, b) in bad.iter().enumerate() {
        assert!(validate_user_rules(b, &k, "ann", 1).is_err(), "case {n}");
    }
}

#[test]
fn a_refusal_does_not_repeat_the_host_it_was_given() {
    let e = validate_user_rules(&[input("hard", &["secret-name"])], &known(), "u", 1).unwrap_err();
    assert!(!e.contains("secret-name"));
}

#[test]
fn rules_serialise_for_the_api() {
    let r = rule(RuleKind::Prefer, &["h1"], Source::User);
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["kind"], "prefer");
    assert_eq!(v["source"], "user");
    assert!(v.get("group").is_none());
    let v = serde_json::to_value(tied()).unwrap();
    assert_eq!(v["kind"], "hardware_tied");
    assert_eq!(
        serde_json::to_value(Profile::Floating).unwrap()["kind"],
        "floating"
    );
    assert_eq!(
        serde_json::to_value(Verdict::Prefer { rank: 1 }).unwrap(),
        json!({"verdict": "prefer", "rank": 1})
    );
}

#[test]
fn an_architecture_that_differs_is_refused_with_both_named() {
    let fit = |guest, host, appliance| ArchFit {
        guest,
        host,
        appliance,
    };
    let why = arch_refusal("sg1100", fit(Some("amd64"), Some("arm64"), true)).unwrap();
    assert!(
        why.contains("amd64") && why.contains("arm64") && why.contains("sg1100"),
        "{why}"
    );
    // On a PVE host too: an arm guest does not go to an x86 host.
    assert!(arch_refusal("h2", fit(Some("arm64"), Some("amd64"), false)).is_some());
    // The same architecture is no reason.
    assert_eq!(
        arch_refusal("h2", fit(Some("amd64"), Some("amd64"), false)),
        None
    );
    assert_eq!(
        arch_refusal("sg1100", fit(Some("arm64"), Some("arm64"), true)),
        None
    );
}

#[test]
fn what_is_not_known_is_never_a_yes_for_an_appliance_and_never_a_no_elsewhere() {
    let fit = |guest, host, appliance| ArchFit {
        guest,
        host,
        appliance,
    };
    // An appliance is offered only a guest known to match.
    assert!(arch_refusal("sg1100", fit(None, Some("arm64"), true))
        .unwrap()
        .contains("not known"));
    assert!(arch_refusal("sg1100", fit(Some("arm64"), None, true))
        .unwrap()
        .contains("not been read"));
    // A PVE host with an unread architecture is not refused on that account (as before).
    assert_eq!(arch_refusal("h2", fit(None, Some("amd64"), false)), None);
    assert_eq!(arch_refusal("h2", fit(Some("amd64"), None, false)), None);
}
