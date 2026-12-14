use super::*;

const D1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const D2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

fn image(d: &str) -> DeployedImage {
    DeployedImage {
        reference: "docker.io/library/app1:1".into(),
        index_digest: None,
        platform_digest: d.parse().unwrap(),
        config_digest: D2.parse().unwrap(),
        template_volid: String::new(),
        recorded_at: 10,
    }
}

/// A write that quotes the version it reads now.
fn put(s: &Store, host: &str, vmid: u32, rules: &[Rule], e: &Event) -> Result<u64, StoreError> {
    s.set_user_placement(host, vmid, rules, e, s.placement_version(host, vmid)?)
}

fn event(kind: &str, at: u64) -> Event {
    Event {
        host: "h1".into(),
        vmid: 120,
        at,
        kind: kind.into(),
        result: "ok".into(),
        detail: format!("{kind} detail"),
        backup: None,
        parked: None,
        error: None,
        job: None,
        user: Some("user1".into()),
    }
}

#[test]
fn a_new_store_is_at_the_current_version_and_reopens_with_its_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concord.db");
    let s = Store::open(&path).unwrap();
    assert_eq!(s.schema_version().unwrap() as usize, MIGRATIONS.len());
    s.put_image("h1", 120, &image(D1)).unwrap();
    s.add_event(&event("update", 5)).unwrap();
    drop(s);
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let s = Store::open(&path).unwrap();
    assert_eq!(s.image("h1", 120).unwrap(), Some(image(D1)));
    assert_eq!(s.events("h1", 120, 10).unwrap().len(), 1);
}

#[test]
fn migrations_run_from_the_version_found_and_a_newer_store_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concord.db");
    // A store made by a Concord that knew only the first migration, with one
    // more that later Concords add after all of this build's.
    let mut conn = Connection::open(&path).unwrap();
    migrate(&path, &mut conn, &MIGRATIONS[..1]).unwrap();
    put_image(&conn, "h1", 1, &image(D1)).unwrap();
    let mut later = MIGRATIONS.to_vec();
    later.push("CREATE TABLE later (x INTEGER);");
    let newest = u32::try_from(later.len()).unwrap();
    migrate(&path, &mut conn, &later).unwrap();
    assert_eq!(version(&conn).unwrap(), newest);
    assert_eq!(get_image(&conn, "h1", 1).unwrap(), Some(image(D1)));
    // Running them again is a no-op.
    migrate(&path, &mut conn, &later).unwrap();
    drop(conn);
    // This build knows fewer migrations than the file has had.
    match Store::open(&path) {
        Err(StoreError::TooNew { found, .. }) if found == newest => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_failed_migration_leaves_the_version_where_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concord.db");
    let mut conn = Connection::open(&path).unwrap();
    migrate(&path, &mut conn, &MIGRATIONS[..1]).unwrap();
    let broken = [MIGRATIONS[0], "CREATE TABLE ok (x INTEGER); NOT SQL;"];
    assert!(migrate(&path, &mut conn, &broken).is_err());
    assert_eq!(version(&conn).unwrap(), 1);
    let has_ok: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name = 'ok'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(has_ok, 0);
}

#[test]
fn import_adds_but_never_replaces() {
    let s = Store::in_memory().unwrap();
    let e = event("import", 1);
    assert_eq!(
        s.import_image("h1", 120, &image(D1), &e).unwrap(),
        Imported::Added
    );
    assert_eq!(
        s.import_image("h1", 120, &image(D1), &e).unwrap(),
        Imported::Same
    );
    assert_eq!(
        s.import_image("h1", 120, &image(D2), &e).unwrap(),
        Imported::Kept(image(D1))
    );
    assert_eq!(s.image("h1", 120).unwrap(), Some(image(D1)));
    assert_eq!(s.events("h1", 120, 10).unwrap().len(), 1);
}

#[test]
fn bind_classes_are_kept_with_their_source() {
    let s = Store::in_memory().unwrap();
    let set = vec![
        ("mp0".to_string(), "/srv/a".to_string(), BindClass::Config),
        ("mp1".to_string(), "/srv/b".to_string(), BindClass::Bulk),
    ];
    s.set_bind_classes("h1", 120, &set, &event("binds", 3))
        .unwrap();
    s.set_bind_classes(
        "h1",
        120,
        &[("mp1".into(), "/srv/c".into(), BindClass::Config)],
        &event("binds", 4),
    )
    .unwrap();
    let got = s.bind_classes("h1", 120).unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(
        (got[1].source.as_str(), got[1].class, got[1].set_by.as_str()),
        ("/srv/c", BindClass::Config, "user1")
    );
    assert!(s.bind_classes("h1", 121).unwrap().is_empty());
    // The bind at /srv/a moved to mp2: its old row goes.
    s.set_bind_classes(
        "h1",
        120,
        &[("mp2".into(), "/srv/a".into(), BindClass::Bulk)],
        &event("binds", 5),
    )
    .unwrap();
    let got = s.bind_classes("h1", 120).unwrap();
    assert_eq!(
        got.iter().map(|b| b.mp.as_str()).collect::<Vec<_>>(),
        ["mp1", "mp2"]
    );
}

#[test]
fn jobs_record_progress_and_end_with_their_event() {
    let s = Store::in_memory().unwrap();
    let j = Job {
        id: "j1".into(),
        kind: "update".into(),
        host: "h1".into(),
        vmid: 120,
        state: JobState::Running,
        user: "user1".into(),
        started_at: 1,
        ended_at: None,
        progress: Vec::new(),
        result: None,
        error: None,
    };
    s.create_job(&j).unwrap();
    s.add_progress("j1", 2, "one").unwrap();
    s.add_progress("j1", 3, "two").unwrap();
    assert_eq!(s.jobs(true, 10).unwrap().len(), 1);
    let mut e = event("update", 4);
    e.backup = Some("bk1:backup/x".into());
    s.finish_job("j1", JobState::Done, 4, Some("updated"), None, Some(&e))
        .unwrap();
    let got = s.job("j1").unwrap().unwrap();
    assert_eq!(got.state, JobState::Done);
    assert_eq!(got.progress.len(), 2);
    assert_eq!(got.progress[1].msg, "two");
    assert!(s.jobs(true, 10).unwrap().is_empty());
    let last = s
        .last_event("h1", 120, &["update", "commit"])
        .unwrap()
        .unwrap();
    assert_eq!(last.backup.as_deref(), Some("bk1:backup/x"));
    assert!(s.last_event("h1", 120, &["commit"]).unwrap().is_none());
}

#[test]
fn progress_is_capped() {
    let s = Store::in_memory().unwrap();
    s.create_job(&Job {
        id: "j1".into(),
        kind: "check".into(),
        host: "h1".into(),
        vmid: 1,
        state: JobState::Running,
        user: "u".into(),
        started_at: 1,
        ended_at: None,
        progress: Vec::new(),
        result: None,
        error: None,
    })
    .unwrap();
    for i in 0..MAX_PROGRESS + 5 {
        s.add_progress("j1", 1, &format!("line {i}")).unwrap();
    }
    let p = s.job("j1").unwrap().unwrap().progress;
    assert_eq!(p.len(), MAX_PROGRESS);
    assert!(p[MAX_PROGRESS - 1].msg.contains("not recorded"));
}

#[test]
fn jobs_left_running_by_a_stopped_server_are_failed_into_history() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concord.db");
    let s = Store::open(&path).unwrap();
    s.create_job(&Job {
        id: "j1".into(),
        kind: "update".into(),
        host: "h1".into(),
        vmid: 120,
        state: JobState::Running,
        user: "user1".into(),
        started_at: 1,
        ended_at: None,
        progress: Vec::new(),
        result: None,
        error: None,
    })
    .unwrap();
    drop(s);
    let s = Store::open(&path).unwrap();
    let failed = s.fail_interrupted(9).unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(s.job("j1").unwrap().unwrap().state, JobState::Failed);
    let h = s.events("h1", 120, 10).unwrap();
    assert_eq!(
        (h[0].kind.as_str(), h[0].result.as_str()),
        ("update", "failed")
    );
    assert!(s.fail_interrupted(10).unwrap().is_empty());
}

#[test]
fn host_records_refuse_another_node() {
    let store = Arc::new(Store::in_memory().unwrap());
    let r = HostRecords {
        store: store.clone(),
        host: "h1".into(),
        node: "node1".into(),
    };
    r.put("node1", 120, &image(D1)).unwrap();
    assert_eq!(r.get("node1", 120).unwrap(), Some(image(D1)));
    assert!(r.get("node2", 120).is_err());
    assert!(r.put("node2", 120, &image(D1)).is_err());
    assert_eq!(store.images().unwrap().len(), 1);
}

fn rule(kind: RuleKind, hosts: &[&str], source: Source, reason: &str) -> Rule {
    Rule {
        kind,
        hosts: hosts.iter().map(|h| h.to_string()).collect(),
        group: None,
        source,
        reason: reason.into(),
        evidence: if source == Source::Auto {
            "hostpci0".into()
        } else {
            String::new()
        },
        recovery_override: false,
        created_by: if source == Source::User {
            "user1".into()
        } else {
            String::new()
        },
        created_at: 5,
    }
}

fn enrolment(host: &str) -> Enrolment {
    Enrolment {
        host: host.into(),
        node: "node1".into(),
        token_id: "user2@pve!token-2".into(),
        update_secret: Zeroizing::new("secret-update-1".into()),
        pool: "pool1".into(),
        scratch_vmid_first: 9180,
        scratch_vmid_last: 9183,
        template_storage: "store1".into(),
        backup_storage: "store2".into(),
        platform: "linux/amd64".into(),
        agent_url: "https://192.0.2.11:8017".into(),
        agent_fingerprint: "AA".into(),
        agent_token: Zeroizing::new("secret-agent-1".into()),
        key_sha256: "00".repeat(32),
        enrolled_at: 7,
        enrolled_by: "user1".into(),
    }
}

#[test]
fn user_rules_are_replaced_whole_and_automatic_ones_are_left_alone() {
    let s = Store::in_memory().unwrap();
    assert!(s.placement_rules("h1", 120).unwrap().is_empty());
    let auto = rule(
        RuleKind::Hard,
        &["h1"],
        Source::Auto,
        "passes a host PCI device through",
    );
    assert!(s
        .sync_auto_placement("h1", 120, std::slice::from_ref(&auto), 9)
        .unwrap());

    let mut pin = rule(RuleKind::Hard, &["h1"], Source::User, "nas");
    pin.recovery_override = true;
    let mut grp = rule(RuleKind::Anti, &[], Source::User, "");
    grp.group = Some("dns".into());
    let prefer = rule(
        RuleKind::Prefer,
        &["h2", "h1"],
        Source::User,
        "faster disks",
    );
    put(
        &s,
        "h1",
        120,
        &[prefer.clone(), pin.clone(), grp.clone()],
        &event("pin", 6),
    )
    .unwrap();
    let got = s.placement_rules("h1", 120).unwrap();
    assert_eq!(got.len(), 4);
    assert_eq!(
        got[0],
        Rule {
            created_at: 9,
            ..auto
        }
    );
    assert_eq!(&got[1..], [prefer, pin, grp.clone()]);
    // Another guest's rules are its own.
    assert!(s.placement_rules("h1", 121).unwrap().is_empty());
    assert!(s.placement_rules("h2", 120).unwrap().is_empty());

    // Replacing with fewer rules drops the rest; an empty set clears the user's.
    put(&s, "h1", 120, &[grp], &event("pin", 7)).unwrap();
    assert_eq!(s.placement_rules("h1", 120).unwrap().len(), 2);
    put(&s, "h1", 120, &[], &event("pin", 8)).unwrap();
    let left = s.placement_rules("h1", 120).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].source, Source::Auto);
    // Each change left its event.
    assert_eq!(s.events("h1", 120, 10).unwrap().len(), 3);
}

#[test]
fn only_user_rules_are_set_by_hand_and_the_event_goes_with_them_or_not_at_all() {
    let s = Store::in_memory().unwrap();
    let auto = rule(RuleKind::Hard, &["h1"], Source::Auto, "r");
    assert!(s
        .set_user_placement("h1", 1, std::slice::from_ref(&auto), &event("pin", 1), 0)
        .is_err());
    assert!(s
        .sync_auto_placement(
            "h1",
            1,
            &[rule(RuleKind::Hard, &["h1"], Source::User, "x")],
            1
        )
        .is_err());
    assert!(s.events("h1", 1, 10).unwrap().is_empty());
    assert!(s.placement_rules("h1", 1).unwrap().is_empty());
}

#[test]
fn automatic_rules_follow_their_cause_and_keep_their_stamp_while_it_lasts() {
    let s = Store::in_memory().unwrap();
    let a = rule(RuleKind::Hard, &["h1"], Source::Auto, "a");
    let mut b = rule(RuleKind::Hard, &["h1"], Source::Auto, "b");
    b.evidence = "usb0".into();
    assert!(s
        .sync_auto_placement("h1", 5, &[a.clone(), b.clone()], 10)
        .unwrap());
    // The same causes again: nothing changes, nothing is restamped.
    assert!(!s
        .sync_auto_placement("h1", 5, &[a.clone(), b.clone()], 20)
        .unwrap());
    assert!(s
        .placement_rules("h1", 5)
        .unwrap()
        .iter()
        .all(|r| r.created_at == 10));
    // One cause goes away.
    assert!(s.sync_auto_placement("h1", 5, &[b.clone()], 30).unwrap());
    let left = s.placement_rules("h1", 5).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(
        (left[0].evidence.as_str(), left[0].created_at),
        ("usb0", 10)
    );
    // All of them.
    assert!(s.sync_auto_placement("h1", 5, &[], 40).unwrap());
    assert!(s.placement_rules("h1", 5).unwrap().is_empty());
    assert!(!s.sync_auto_placement("h1", 5, &[], 50).unwrap());
}

#[test]
fn a_guest_that_is_gone_loses_its_automatic_rules_and_keeps_the_operators() {
    let s = Store::in_memory().unwrap();
    let auto = rule(RuleKind::Hard, &["h1"], Source::Auto, "a");
    s.sync_auto_placement("h1", 1, std::slice::from_ref(&auto), 1)
        .unwrap();
    s.sync_auto_placement("h1", 2, &[auto], 1).unwrap();
    put(
        &s,
        "h1",
        2,
        &[rule(RuleKind::Prefer, &["h1"], Source::User, "p")],
        &event("pin", 1),
    )
    .unwrap();
    assert_eq!(s.prune_auto_placement(&[("h1".into(), 1)]).unwrap(), 1);
    assert_eq!(s.placement_rules("h1", 1).unwrap().len(), 1);
    let two = s.placement_rules("h1", 2).unwrap();
    assert_eq!(two.len(), 1);
    assert_eq!(two[0].source, Source::User);
}

#[test]
fn anti_groups_list_their_members() {
    let s = Store::in_memory().unwrap();
    put(&s, "h1", 1, &[anti("dns")], &event("pin", 1)).unwrap();
    put(&s, "h2", 2, &[anti("dns"), anti("web")], &event("pin", 1)).unwrap();
    put(&s, "h3", 3, &[anti("web")], &event("pin", 1)).unwrap();
    assert_eq!(
        s.anti_members(&["dns".into()]).unwrap(),
        [
            ("h1".into(), 1, "dns".into()),
            ("h2".into(), 2, "dns".into())
        ]
    );
    assert!(s.anti_members(&[]).unwrap().is_empty());
}

#[test]
fn a_store_from_before_placement_gains_its_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concord.db");
    let mut conn = Connection::open(&path).unwrap();
    migrate(&path, &mut conn, &MIGRATIONS[..1]).unwrap();
    put_image(&conn, "h1", 1, &image(D1)).unwrap();
    drop(conn);
    let s = Store::open(&path).unwrap();
    assert_eq!(s.image("h1", 1).unwrap(), Some(image(D1)));
    assert!(s.placement_rules("h1", 1).unwrap().is_empty());
}

// Placement: versions, stamps, identity and moves.

fn anti(g: &str) -> Rule {
    Rule {
        group: Some(g.into()),
        ..rule(RuleKind::Anti, &[], Source::User, "")
    }
}

fn stamped(mut r: Rule, by: &str, at: u64) -> Rule {
    r.created_by = by.into();
    r.created_at = at;
    r
}

#[test]
fn a_write_must_quote_the_current_version_and_stale_ones_conflict() {
    let s = Store::in_memory().unwrap();
    assert_eq!(s.placement_version("h1", 120).unwrap(), 0);
    let p = rule(RuleKind::Prefer, &["h1"], Source::User, "a");
    let v = s
        .set_user_placement("h1", 120, std::slice::from_ref(&p), &event("pin", 1), 0)
        .unwrap();
    assert_eq!(v, 1);
    // Someone else read version 0 too and writes after: refused, nothing kept.
    let q = rule(RuleKind::Hard, &["h1"], Source::User, "b");
    let e = s.set_user_placement("h1", 120, &[q], &event("pin", 2), 0);
    assert!(matches!(e, Err(StoreError::Conflict)));
    assert_eq!(s.placement_rules("h1", 120).unwrap(), [p]);
    assert_eq!(s.events("h1", 120, 10).unwrap().len(), 1);
    assert_eq!(s.placement_version("h1", 120).unwrap(), 1);
}

#[test]
fn unchanged_rules_keep_their_author_and_only_new_ones_take_the_editors_stamp() {
    let s = Store::in_memory().unwrap();
    let mut pin = stamped(
        rule(RuleKind::Hard, &["h1"], Source::User, "nas"),
        "alice",
        10,
    );
    pin.recovery_override = true;
    put(&s, "h1", 120, &[pin.clone()], &event("pin", 1)).unwrap();
    // Bob adds an anti rule; the whole set comes back stamped by him.
    let grp = stamped(anti("dns"), "bob", 20);
    put(
        &s,
        "h1",
        120,
        &[stamped(pin.clone(), "bob", 20), grp.clone()],
        &event("pin", 2),
    )
    .unwrap();
    let got = s.placement_rules("h1", 120).unwrap();
    assert_eq!(got, [pin.clone(), grp]);
    // Changing the pin's reason is a new rule: Bob's.
    let mut changed = pin.clone();
    changed.reason = "other".into();
    put(
        &s,
        "h1",
        120,
        &[stamped(changed, "bob", 30)],
        &event("pin", 3),
    )
    .unwrap();
    let got = s.placement_rules("h1", 120).unwrap();
    assert_eq!((got[0].created_by.as_str(), got[0].created_at), ("bob", 30));
}

#[test]
fn anti_membership_is_by_host_and_vmid_with_duplicate_vmids_across_hosts() {
    let s = Store::in_memory().unwrap();
    put(&s, "a", 100, &[anti("dns")], &event("pin", 1)).unwrap();
    put(&s, "b", 100, &[anti("web")], &event("pin", 1)).unwrap();
    assert_eq!(
        s.anti_members(&["dns".into()]).unwrap(),
        [("a".to_string(), 100, "dns".to_string())]
    );
    assert_eq!(
        s.anti_members(&["web".into()]).unwrap(),
        [("b".to_string(), 100, "web".to_string())]
    );
}

#[test]
fn rules_follow_the_guest_when_it_moves() {
    let s = Store::in_memory().unwrap();
    s.observe_guest("a", 100, Some(5), true, 1).unwrap();
    let mut pin = stamped(
        rule(RuleKind::Hard, &["a"], Source::User, "nas"),
        "alice",
        10,
    );
    pin.recovery_override = true;
    let grp = stamped(anti("dns"), "alice", 10);
    put(&s, "a", 100, &[pin.clone(), grp.clone()], &event("pin", 1)).unwrap();
    let v = s.placement_version("a", 100).unwrap();

    assert_eq!(s.move_placement("a", 100, "b", 7).unwrap(), 2);
    assert!(s.placement_rules("a", 100).unwrap().is_empty());
    // Pins and the group came along, with their authors.
    assert_eq!(s.placement_rules("b", 7).unwrap(), [pin, grp]);
    assert_eq!(
        s.anti_members(&["dns".into()]).unwrap(),
        [("b".to_string(), 7, "dns".to_string())]
    );
    // One audit event, filed under the guest's new place; both versions moved.
    let ev = s.events("b", 7, 10).unwrap();
    assert_eq!(ev.len(), 1);
    assert!(ev.iter().any(|e| e.detail.contains("moved")));
    assert!(s.placement_version("a", 100).unwrap() > v);
    assert!(s.placement_version("b", 7).unwrap() > 0);
    // The guest turning up at its new place is the same guest: not orphaned.
    assert_eq!(s.observe_guest("b", 7, Some(5), true, 2).unwrap(), 0);
    assert_eq!(s.placement_rules("b", 7).unwrap().len(), 2);
    assert!(s.placement_orphans().unwrap().is_empty());
}

#[test]
fn a_move_onto_a_guest_with_rules_of_its_own_is_refused_and_changes_nothing() {
    let s = Store::in_memory().unwrap();
    put(&s, "a", 1, &[anti("x")], &event("pin", 1)).unwrap();
    put(&s, "b", 2, &[anti("y")], &event("pin", 1)).unwrap();
    assert!(s.move_placement("a", 1, "b", 2).is_err());
    assert!(s.move_placement("a", 1, "a", 1).is_err());
    assert_eq!(s.placement_rules("a", 1).unwrap().len(), 1);
    assert_eq!(s.placement_rules("b", 2).unwrap().len(), 1);
    // A guest without rules moves nothing and writes no event.
    assert_eq!(s.move_placement("c", 3, "d", 4).unwrap(), 0);
    assert!(s.events("d", 4, 10).unwrap().is_empty());
}

#[test]
fn a_new_guest_under_a_known_key_does_not_inherit_the_old_guests_pins() {
    let s = Store::in_memory().unwrap();
    // A container, known by when it was first seen.
    s.observe_guest("a", 100, None, true, 10).unwrap();
    let mut pin = rule(RuleKind::Hard, &["a"], Source::User, "nas");
    pin.recovery_override = true;
    put(&s, "a", 100, &[pin], &event("pin", 1)).unwrap();
    let live = vec![("a".to_string(), 100u32)];
    let answered = vec!["a".to_string()];
    assert_eq!(s.orphan_absent(&live, &answered, 20).unwrap(), 0);

    // It is deleted; the host answers without it.
    assert_eq!(s.orphan_absent(&[], &answered, 30).unwrap(), 1);
    assert!(s.placement_rules("a", 100).unwrap().is_empty());
    let o = s.placement_orphans().unwrap();
    assert_eq!(
        (o.len(), o[0].host.as_str(), o[0].vmid, o[0].orphaned_at),
        (1, "a", 100, 30)
    );
    assert!(o[0].rules[0].recovery_override);

    // Another guest is created as 100: it has no rules and gets none.
    s.observe_guest("a", 100, None, true, 40).unwrap();
    assert!(s.placement_rules("a", 100).unwrap().is_empty());
    assert_eq!(s.placement_orphans().unwrap().len(), 1);
    // Its own rules and the orphans are separate sets.
    put(&s, "a", 100, &[anti("g")], &event("pin", 2)).unwrap();
    assert_eq!(s.placement_rules("a", 100).unwrap().len(), 1);
    assert_eq!(s.placement_orphans().unwrap().len(), 1);
}

#[test]
fn a_replacement_that_appears_before_the_absence_is_seen_is_told_by_its_creation_time() {
    let s = Store::in_memory().unwrap();
    s.observe_guest("a", 100, Some(111), true, 10).unwrap();
    put(&s, "a", 100, &[anti("g")], &event("pin", 1)).unwrap();
    assert_eq!(s.observe_guest("a", 100, Some(111), true, 20).unwrap(), 0);
    // Deleted and recreated between two cycles: another creation time.
    assert_eq!(s.observe_guest("a", 100, Some(222), true, 30).unwrap(), 1);
    assert!(s.placement_rules("a", 100).unwrap().is_empty());
    assert_eq!(s.placement_orphans().unwrap().len(), 1);
}

#[test]
fn the_same_guest_coming_back_takes_its_rules_back() {
    let s = Store::in_memory().unwrap();
    s.observe_guest("a", 100, Some(111), true, 10).unwrap();
    put(&s, "a", 100, &[anti("g")], &event("pin", 1)).unwrap();
    s.orphan_absent(&[], &["a".to_string()], 20).unwrap();
    assert_eq!(s.placement_orphans().unwrap().len(), 1);
    s.observe_guest("a", 100, Some(111), true, 30).unwrap();
    assert_eq!(s.placement_rules("a", 100).unwrap().len(), 1);
    assert!(s.placement_orphans().unwrap().is_empty());
}

#[test]
fn a_vm_without_meta_replacing_one_with_it_does_not_inherit_its_pins() {
    let s = Store::in_memory().unwrap();
    s.observe_guest("a", 100, Some(111), true, 10).unwrap();
    put(&s, "a", 100, &[anti("g")], &event("pin", 1)).unwrap();
    // A withheld config shows no creation time, which says nothing.
    assert_eq!(s.observe_guest("a", 100, None, false, 20).unwrap(), 0);
    assert_eq!(s.placement_rules("a", 100).unwrap().len(), 1);
    // A visible config without `meta`: another VM.
    assert_eq!(s.observe_guest("a", 100, None, true, 30).unwrap(), 1);
    assert!(s.placement_rules("a", 100).unwrap().is_empty());
    assert_eq!(s.placement_orphans().unwrap().len(), 1);
    // Now known by when it was first seen, and stays so across cycles.
    assert_eq!(s.observe_guest("a", 100, None, true, 40).unwrap(), 0);
    assert_eq!(s.observe_guest("a", 100, None, false, 50).unwrap(), 0);
    put(&s, "a", 100, &[anti("h")], &event("pin", 2)).unwrap();
    assert_eq!(s.observe_guest("a", 100, None, true, 60).unwrap(), 0);
    assert_eq!(s.placement_rules("a", 100).unwrap().len(), 1);
}

#[test]
fn a_guest_first_seen_without_a_creation_time_keeps_its_rules_when_one_shows_up_if_it_predates_the_sight(
) {
    let s = Store::in_memory().unwrap();
    // First seen with the config withheld.
    s.observe_guest("a", 100, None, false, 1000).unwrap();
    put(&s, "a", 100, &[anti("g")], &event("pin", 1)).unwrap();
    // The config turns visible: the creation time is long before (or within
    // clock skew of) the first sight, so it is the same guest.
    assert_eq!(s.observe_guest("a", 100, Some(500), true, 1010).unwrap(), 0);
    assert_eq!(s.placement_rules("a", 100).unwrap().len(), 1);
    assert!(s.placement_orphans().unwrap().is_empty());
    assert_eq!(s.observe_guest("a", 100, Some(500), true, 1020).unwrap(), 0);

    s.observe_guest("b", 200, None, false, 1000).unwrap();
    put(&s, "b", 200, &[anti("g")], &event("pin", 1)).unwrap();
    assert_eq!(
        s.observe_guest("b", 200, Some(1100), true, 1010).unwrap(),
        0
    );
    assert_eq!(s.placement_rules("b", 200).unwrap().len(), 1);
}

#[test]
fn a_creation_time_after_the_first_sight_is_a_new_guest() {
    let s = Store::in_memory().unwrap();
    s.observe_guest("a", 100, None, true, 1000).unwrap();
    put(&s, "a", 100, &[anti("g")], &event("pin", 1)).unwrap();
    // Created well after Concord first saw the old guest: not the same one.
    assert_eq!(
        s.observe_guest("a", 100, Some(5000), true, 5100).unwrap(),
        1
    );
    assert!(s.placement_rules("a", 100).unwrap().is_empty());
    assert_eq!(s.placement_orphans().unwrap().len(), 1);
    // And that guest is now known by its creation time.
    assert_eq!(
        s.observe_guest("a", 100, Some(5000), true, 5200).unwrap(),
        0
    );
}

#[test]
fn a_host_that_did_not_answer_orphans_nothing_and_orphans_can_be_discarded() {
    let s = Store::in_memory().unwrap();
    s.observe_guest("a", 100, None, true, 10).unwrap();
    put(&s, "a", 100, &[anti("g")], &event("pin", 1)).unwrap();
    assert_eq!(s.orphan_absent(&[], &["b".to_string()], 20).unwrap(), 0);
    assert_eq!(s.placement_rules("a", 100).unwrap().len(), 1);

    s.orphan_absent(&[], &["a".to_string()], 30).unwrap();
    // The orphan's anti membership counts for nothing.
    assert!(s.anti_members(&["g".into()]).unwrap().is_empty());
    let e = event("pin", 31);
    assert!(!s.discard_orphan("a", 100, 99, &e).unwrap());
    assert!(s.discard_orphan("a", 100, 30, &e).unwrap());
    assert!(s.placement_orphans().unwrap().is_empty());
}

#[test]
fn a_version_never_goes_back_so_a_stale_write_cannot_slip_in_after_an_orphaning() {
    let s = Store::in_memory().unwrap();
    s.observe_guest("a", 100, None, true, 10).unwrap();
    put(&s, "a", 100, &[anti("g")], &event("pin", 1)).unwrap();
    let v = s.placement_version("a", 100).unwrap();
    s.orphan_absent(&[], &["a".to_string()], 20).unwrap();
    assert!(s.placement_version("a", 100).unwrap() > v);
    let e = s.set_user_placement("a", 100, &[], &event("pin", 2), v);
    assert!(matches!(e, Err(StoreError::Conflict)));
}

#[test]
fn rules_and_version_are_read_together() {
    use std::sync::Arc;
    let s = Arc::new(Store::in_memory().unwrap());
    let (r, v) = s.placement_rules_versioned("h1", 7).unwrap();
    assert!(r.is_empty());
    assert_eq!(v, s.placement_version("h1", 7).unwrap());
    // The writer alternates one rule / none, so an odd version has exactly
    // one rule: a reader that saw a version not belonging to its rules would
    // trip the assertion.
    let w = Arc::clone(&s);
    let writer = std::thread::spawn(move || {
        for i in 1..=200u64 {
            let rules = if i % 2 == 1 {
                vec![rule(RuleKind::Prefer, &["h1"], Source::User, "p")]
            } else {
                vec![]
            };
            w.set_user_placement("h1", 7, &rules, &event("pin", i), i - 1)
                .unwrap();
        }
    });
    while !writer.is_finished() {
        let (r, v) = s.placement_rules_versioned("h1", 7).unwrap();
        assert_eq!(r.len() as u64, v % 2, "version {v}");
        std::thread::yield_now();
    }
    writer.join().unwrap();
}

fn migrate_token(host: &str, n: u8) -> MigrateToken {
    MigrateToken {
        host: host.into(),
        token_id: format!("user9{}pve!token-{n}", '@'),
        secret: format!("secret-migrate-{n}").into(),
        storages: vec!["local-lvm".into(), "tank".into()],
        enrolled_at: 7,
    }
}

#[test]
fn a_migration_token_lives_and_dies_with_its_hosts_enrolment() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concord.db");
    let s = Store::open(&path).unwrap();
    assert_eq!(s.migrate_token("h1").unwrap(), None);
    s.put_enrolment_with_migrate(&enrolment("h1"), Some(&migrate_token("h1", 1)))
        .unwrap();
    s.put_enrolment_with_migrate(&enrolment("h2"), Some(&migrate_token("h2", 2)))
        .unwrap();
    drop(s);
    let s = Store::open(&path).unwrap();
    assert_eq!(s.migrate_token("h1").unwrap(), Some(migrate_token("h1", 1)));
    let shown = format!("{:?}", s.migrate_token("h1").unwrap());
    assert!(!shown.contains("secret-"), "{shown}");
    // The plain write, as tests and older callers use it, leaves the token.
    s.put_enrolment(&enrolment("h1")).unwrap();
    assert_eq!(s.migrate_token("h1").unwrap(), Some(migrate_token("h1", 1)));
    // A later enrolment replaces it, and one that brings none removes it:
    // the token kept is never of an earlier enrolment.
    s.put_enrolment_with_migrate(&enrolment("h1"), Some(&migrate_token("h1", 3)))
        .unwrap();
    assert_eq!(s.migrate_token("h1").unwrap(), Some(migrate_token("h1", 3)));
    s.put_enrolment_with_migrate(&enrolment("h1"), None)
        .unwrap();
    assert_eq!(s.migrate_token("h1").unwrap(), None);
    assert_eq!(s.enrolment("h1").unwrap(), Some(enrolment("h1")));
    // Removing the enrolment removes the token, and its secret from the file.
    assert_eq!(s.migrate_token("h2").unwrap(), Some(migrate_token("h2", 2)));
    assert!(s.remove_enrolment("h2").unwrap());
    assert_eq!(s.migrate_token("h2").unwrap(), None);
    assert!(s.remove_enrolment("h1").unwrap());
    drop(s);
    let bytes = std::fs::read(&path).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("secret-"));
}

#[test]
fn enrolments_survive_a_reopen_are_replaced_and_removed_and_never_print_a_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concord.db");
    let s = Store::open(&path).unwrap();
    s.put_enrolment(&enrolment("h1")).unwrap();
    drop(s);
    let s = Store::open(&path).unwrap();
    assert_eq!(s.enrolment("h1").unwrap(), Some(enrolment("h1")));
    let mut e = enrolment("h1");
    e.pool = "pool2".into();
    s.put_enrolment(&e).unwrap();
    s.put_enrolment(&enrolment("h2")).unwrap();
    let all = s.enrolments().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].pool, "pool2");
    let shown = format!("{:?}", all[0]);
    assert!(!shown.contains("secret-"), "{shown}");
    assert!(s.remove_enrolment("h1").unwrap());
    assert!(!s.remove_enrolment("h1").unwrap());
    assert_eq!(s.enrolment("h1").unwrap(), None);
    drop(s);
    // secure_delete: the removed row's secrets are not left in the file.
    let bytes = std::fs::read(&path).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("secret-update-1"), "h2 is still enrolled");
    let s = Store::open(&path).unwrap();
    assert!(s.remove_enrolment("h2").unwrap());
    drop(s);
    let bytes = std::fs::read(&path).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("secret-"));
}
