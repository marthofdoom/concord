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
    s.set_user_placement(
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
    s.set_user_placement("h1", 120, &[grp], &event("pin", 7))
        .unwrap();
    assert_eq!(s.placement_rules("h1", 120).unwrap().len(), 2);
    s.set_user_placement("h1", 120, &[], &event("pin", 8))
        .unwrap();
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
        .set_user_placement("h1", 1, std::slice::from_ref(&auto), &event("pin", 1))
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
    s.set_user_placement(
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
    let anti = |g: &str| Rule {
        group: Some(g.into()),
        ..rule(RuleKind::Anti, &[], Source::User, "")
    };
    s.set_user_placement("h1", 1, &[anti("dns")], &event("pin", 1))
        .unwrap();
    s.set_user_placement("h2", 2, &[anti("dns"), anti("web")], &event("pin", 1))
        .unwrap();
    s.set_user_placement("h3", 3, &[anti("web")], &event("pin", 1))
        .unwrap();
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
