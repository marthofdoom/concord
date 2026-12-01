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
    // A store made by a Concord that knew only the first migration, with a
    // second one that later Concords add.
    let mut conn = Connection::open(&path).unwrap();
    migrate(&path, &mut conn, &MIGRATIONS[..1]).unwrap();
    put_image(&conn, "h1", 1, &image(D1)).unwrap();
    let later = [MIGRATIONS[0], "CREATE TABLE later (x INTEGER);"];
    migrate(&path, &mut conn, &later).unwrap();
    assert_eq!(version(&conn).unwrap(), 2);
    assert_eq!(get_image(&conn, "h1", 1).unwrap(), Some(image(D1)));
    // Running them again is a no-op.
    migrate(&path, &mut conn, &later).unwrap();
    drop(conn);
    // This build knows fewer migrations than the file has had.
    match Store::open(&path) {
        Err(StoreError::TooNew { found: 2, .. }) => {}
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
