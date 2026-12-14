use super::*;

fn m(id: &str, host: &str, vmid: u32, started: u64) -> Migration {
    Migration {
        id: id.into(),
        host: host.into(),
        vmid,
        kind: "qemu".into(),
        src_node: "n1".into(),
        dst: "h2".into(),
        dst_node: "n2".into(),
        mode: String::new(),
        was_running: false,
        state: "created".into(),
        upid: None,
        path: None,
        mapping_json: "{}".into(),
        started,
        ended: None,
        outcome: None,
        reason: None,
        source_copy: None,
        cancel: false,
        user: "admin".into(),
    }
}

#[test]
fn a_guest_has_one_move_in_flight_and_vmids_are_per_host() {
    let s = Store::in_memory().unwrap();
    s.migration_create(&m("a", "h1", 120, 10)).unwrap();
    assert!(matches!(
        s.migration_create(&m("b", "h1", 120, 11)),
        Err(StoreError::Conflict)
    ));
    // The same number on another host is another guest.
    s.migration_create(&m("c", "h3", 120, 12)).unwrap();
    assert!(s.migration_finish("a", 20, "failed", "why", None).unwrap());
    s.migration_create(&m("b", "h1", 120, 21)).unwrap();
    let ids: Vec<String> = s
        .migrations_in_flight()
        .unwrap()
        .into_iter()
        .map(|x| x.id)
        .collect();
    assert_eq!(ids, ["c", "b"]);
}

#[test]
fn a_step_is_journaled_with_what_it_records_and_survives_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concord.db");
    {
        let s = Store::open(&path).unwrap();
        s.migration_create(&m("a", "h1", 120, 10)).unwrap();
        s.migration_step(
            "a",
            11,
            "starting",
            "{\"target-vmid\":\"120\"}",
            &MigrationPatch {
                mode: Some("online".into()),
                was_running: Some(true),
                path: Some("192.0.2.12".into()),
                mapping_json: Some("{\"storage\":\"a:b\"}".into()),
                ..MigrationPatch::default()
            },
        )
        .unwrap();
        s.migration_step(
            "a",
            12,
            "transferring",
            "",
            &MigrationPatch {
                upid: Some("UPID:x".into()),
                ..MigrationPatch::default()
            },
        )
        .unwrap();
    }
    let s = Store::open(&path).unwrap();
    let got = s.migration("a").unwrap().unwrap();
    assert_eq!(got.state, "transferring");
    assert_eq!(got.mode, "online");
    assert!(got.was_running);
    assert_eq!(got.upid.as_deref(), Some("UPID:x"));
    // A later step that records nothing keeps what earlier ones did.
    assert_eq!(got.path.as_deref(), Some("192.0.2.12"));
    assert_eq!(got.mapping_json, "{\"storage\":\"a:b\"}");
    let steps = s.migration_steps("a").unwrap();
    let states: Vec<&str> = steps.iter().map(|x| x.state.as_str()).collect();
    assert_eq!(states, ["created", "starting", "transferring"]);
    assert_eq!(steps[1].seq, 2);
    assert_eq!(s.migration_upids("h1", 120).unwrap(), ["UPID:x"]);
    assert!(s.migration_upids("h3", 120).unwrap().is_empty());
}

#[test]
fn an_ended_journal_is_not_reopened_and_its_first_outcome_stands() {
    let s = Store::in_memory().unwrap();
    s.migration_create(&m("a", "h1", 120, 10)).unwrap();
    assert!(s.migration_request_cancel("a").unwrap());
    assert!(s
        .migration_finish("a", 20, "completed", "ok", Some("locked-migrate"))
        .unwrap());
    assert!(!s.migration_finish("a", 21, "failed", "late", None).unwrap());
    assert!(matches!(
        s.migration_step("a", 22, "verifying", "", &MigrationPatch::default()),
        Err(StoreError::Invalid(_))
    ));
    assert!(!s.migration_request_cancel("a").unwrap());
    let got = s.migration("a").unwrap().unwrap();
    assert_eq!(got.outcome.as_deref(), Some("completed"));
    assert_eq!(got.state, "completed");
    assert_eq!(got.ended, Some(20));
    assert_eq!(got.source_copy.as_deref(), Some("locked-migrate"));
    assert!(got.cancel);
    assert_eq!(s.migration_steps("a").unwrap().len(), 2);
    assert!(s.migrations_in_flight().unwrap().is_empty());
    assert!(matches!(
        s.migration_step("nope", 1, "x", "", &MigrationPatch::default()),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn the_journal_and_the_history_are_bounded() {
    let s = Store::in_memory().unwrap();
    s.migration_create(&m("a", "h1", 120, 10)).unwrap();
    for i in 0..MAX_MIGRATION_STEPS + 20 {
        s.migration_step(
            "a",
            11,
            "stalled",
            &format!("n{i}"),
            &MigrationPatch::default(),
        )
        .unwrap();
    }
    s.migration_finish("a", 12, "failed", "the end", None)
        .unwrap();
    let steps = s.migration_steps("a").unwrap();
    assert_eq!(steps.len(), MAX_MIGRATION_STEPS);
    let last = steps.last().unwrap();
    assert_eq!(last.state, "failed");
    assert!(last.detail.contains("journal is full") && last.detail.ends_with("the end"));

    for i in 0..MAX_MIGRATIONS + 5 {
        let id = format!("m{i:05}");
        s.migration_create(&m(&id, "h9", 1000 + i as u32, 100 + i as u64))
            .unwrap();
        s.migration_finish(&id, 200 + i as u64, "completed", "", None)
            .unwrap();
    }
    let all = s.migrations(usize::MAX).unwrap();
    assert_eq!(all.len(), MAX_MIGRATIONS);
    assert_eq!(all[0].id, format!("m{:05}", MAX_MIGRATIONS + 4));
    // The oldest went, and its steps with it.
    assert!(s.migration("a").unwrap().is_none());
    assert!(s.migration_steps("a").unwrap().is_empty());
}

#[test]
fn the_source_copy_of_an_ended_move_changes_only_from_the_state_named() {
    let s = Store::in_memory().unwrap();
    s.migration_create(&m("a", "h1", 120, 10)).unwrap();
    // Not while the move is in flight.
    assert!(!s
        .migration_source_copy("a", 11, "locked-migrate", "retired", "x")
        .unwrap());
    s.migration_finish("a", 20, "completed", "ok", Some("locked-migrate"))
        .unwrap();
    assert!(!s
        .migration_source_copy("a", 21, "something-else", "retired", "x")
        .unwrap());
    assert!(s
        .migration_source_copy("a", 22, "locked-migrate", "retired", "destroyed")
        .unwrap());
    // Once only.
    assert!(!s
        .migration_source_copy("a", 23, "locked-migrate", "retired", "again")
        .unwrap());
    let row = s.migration("a").unwrap().unwrap();
    assert_eq!(row.source_copy.as_deref(), Some("retired"));
    assert_eq!(row.outcome.as_deref(), Some("completed"));
    let last = s.migration_steps("a").unwrap().pop().unwrap();
    assert_eq!(
        (last.state.as_str(), last.detail.as_str()),
        ("retired", "destroyed")
    );
}
