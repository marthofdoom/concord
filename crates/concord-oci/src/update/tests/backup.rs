//! The update's own backup: taken first, with pruning off, verified on its
//! storage, journaled, and never deleted by rollback, recover or commit.

use concord_pve::{api_path, MockPve};

use super::*;

/// Every write the update sent, in order, as `METHOD path`.
fn writes(w: &World) -> Vec<String> {
    w.s()
        .writes
        .iter()
        .map(|(m, p, _)| format!("{} {p}", m.as_str()))
        .collect()
}

fn backup_volids(w: &World) -> Vec<String> {
    w.s()
        .backups
        .iter()
        .map(|b| b["volid"].as_str().unwrap().to_string())
        .collect()
}

const OLDER: &str = "bk:backup/vzdump-lxc-181-x.tar.zst";

#[tokio::test]
async fn the_backup_comes_first_prunes_nothing_and_outlives_commit() {
    let w = world();
    let out = w.run().await.unwrap();
    let Outcome::Verified { backup, .. } = &out else {
        panic!("{out:?}")
    };
    let made = backup.clone().expect("no backup in the outcome");
    assert_ne!(made, OLDER);
    // vzdump is the first write, with pruning off, before the pull.
    {
        let s = w.s();
        let (m, path, p) = &s.writes[0];
        assert_eq!(
            (*m, path.as_str()),
            (Method::Post, "/nodes/pve-test/vzdump")
        );
        let p: Vec<(&str, &str)> = p.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        for want in [
            ("vmid", "181"),
            ("storage", "bk"),
            ("mode", "snapshot"),
            ("remove", "0"),
        ] {
            assert!(p.contains(&want), "{want:?} not in {p:?}");
        }
        assert!(!p.iter().any(|(k, _)| *k == "prune-backups"));
        assert!(s.writes[1].1.ends_with("/oci-registry-pull"));
    }
    assert!(w.journal());
    let (_, j) = JournalFile::open(&w.opts.journal_path()).unwrap();
    let b = j.backup.unwrap();
    assert_eq!(b.volid.as_deref(), Some(made.as_str()));
    assert_eq!(b.before, [OLDER]);
    assert!(b.upid.unwrap().contains(":vzdump:"));

    let c = commit(&w.fake, &w.images, &w.opts).await.unwrap();
    assert_eq!(
        c,
        Outcome::Committed {
            freed: OLD_ROOT.into(),
            backup: Some(made.clone()),
        }
    );
    assert_eq!(backup_volids(&w), [OLDER.to_string(), made]);
    assert!(!writes(&w).iter().any(|c| c.contains("/backup/")));
}

#[tokio::test]
async fn rollback_and_recover_keep_the_backup_and_say_so() {
    let w = world();
    w.run().await.unwrap();
    let made = backup_volids(&w)[1].clone();
    let out = rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    let Outcome::RolledBack(notes) = out else {
        panic!()
    };
    assert!(
        notes
            .iter()
            .any(|n| n.contains(&made) && n.contains("kept")),
        "{notes:?}"
    );
    // A forced rollback, then a crash recovered: each run takes its own.
    let mut w2 = world();
    w2.opts.faults.fail_verify = true;
    let e = w2.run().await.unwrap_err();
    let UpdateError::RolledBack { notes, .. } = &e else {
        panic!("{e}")
    };
    assert!(notes.iter().any(|n| n.contains("kept")), "{notes:?}");
    w2.opts.faults = Faults {
        crash_after: Some(Step::Moved),
        ..Faults::default()
    };
    w2.run().await.unwrap_err();
    w2.opts.faults = Faults::default();
    let Outcome::Undone(notes) = recover(&w2.fake, &w2.images, &w2.opts).await.unwrap() else {
        panic!()
    };
    assert!(notes.iter().any(|n| n.contains("kept")), "{notes:?}");
    assert_eq!(backup_volids(&w2).len(), 3);
    for w in [&w, &w2] {
        assert!(!writes(w).iter().any(|c| c.contains("/backup/")));
        w.assert_safe(false);
    }
}

#[tokio::test]
async fn a_failed_backup_stops_the_update_with_nothing_changed() {
    let w = world();
    w.s().vzdump_fails = true;
    let e = w.run().await.unwrap_err();
    let UpdateError::Undone { cause, .. } = &e else {
        panic!("{e}")
    };
    assert!(cause.contains("max backup limit of 3"), "{cause}");
    assert_eq!(writes(&w), ["POST /nodes/pve-test/vzdump"]);
    w.assert_untouched();
    assert!(!w.journal());
    assert_eq!(backup_volids(&w), [OLDER]);
}

#[tokio::test]
async fn a_storage_at_its_retention_limit_is_refused_before_anything() {
    let w = world();
    w.s().prune = fixture(VZ_DEFAULTS_LIMIT)["prune-backups"]
        .as_str()
        .unwrap()
        .into();
    assert_eq!(w.s().prune, "keep-daily=3");
    // Two of the guest's own plus a protected one and another type's: two count.
    {
        let mut s = w.s();
        s.backups.push(json!({"volid": "bk:backup/vzdump-lxc-181-y.tar.zst", "vmid": T, "ctime": 5, "subtype": "lxc"}));
        s.backups.push(json!({"volid": "bk:backup/vzdump-lxc-181-p.tar.zst", "vmid": T, "ctime": 6, "protected": 1}));
        s.backups.push(json!({"volid": "bk:backup/vzdump-qemu-181-q.vma.zst", "vmid": T, "ctime": 7, "subtype": "qemu"}));
    }
    preflight(&w.fake, &w.images, &w.opts).await.unwrap();
    w.s()
        .backups
        .push(json!({"volid": "bk:backup/vzdump-lxc-181-z.tar.zst", "vmid": T, "ctime": 8}));
    let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &w.opts).await else {
        panic!()
    };
    assert!(
        why.iter()
            .any(|r| r.contains("keeps at most 3 backups") && r.contains("has 3")),
        "{why:?}"
    );
    assert!(writes(&w).is_empty());
}

#[tokio::test]
async fn reuse_takes_a_recent_backup_and_otherwise_backs_up_anyway() {
    let mut w = world();
    w.opts.reuse_backup = Some(Duration::from_secs(3600));
    let plan = preflight(&w.fake, &w.images, &w.opts).await.unwrap();
    assert!(
        plan.summary()
            .iter()
            .any(|l| l.contains("reuses backup") && l.contains(OLDER)),
        "{:?}",
        plan.summary()
    );
    // Reusing needs no backup storage.
    w.opts.backup_storage = None;
    let out = w.run().await.unwrap();
    let Outcome::Verified { backup, .. } = out else {
        panic!()
    };
    assert_eq!(backup.as_deref(), Some(OLDER));
    assert!(!writes(&w).iter().any(|c| c.ends_with("/vzdump")));
    commit(&w.fake, &w.images, &w.opts).await.unwrap();

    // Nothing that recent: a backup is taken, never a refusal.
    let mut w = world();
    w.s().backups[0]["ctime"] = json!(now_secs() - 7200);
    w.opts.reuse_backup = Some(Duration::from_secs(3600));
    let plan = preflight(&w.fake, &w.images, &w.opts).await.unwrap();
    let text = plan.summary().join("\n");
    assert!(text.contains("would back up to bk"), "{text}");
    assert!(text.contains("newer than 1 h"), "{text}");
    w.run().await.unwrap();
    assert_eq!(writes(&w)[0], "POST /nodes/pve-test/vzdump");
}

#[tokio::test]
async fn the_dry_run_says_where_it_would_back_up() {
    let w = world();
    let plan = preflight(&w.fake, &w.images, &w.opts).await.unwrap();
    assert!(plan.summary()[1].starts_with("would back up to bk first"));
    let mut o = w.opts.clone();
    o.backup_storage = Some("tank".into());
    let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &o).await else {
        panic!()
    };
    assert!(
        why.iter().any(|r| r.contains("does not hold backups")),
        "{why:?}"
    );
    o.backup_storage = Some("nowhere".into());
    let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &o).await else {
        panic!()
    };
    assert!(why.iter().any(|r| r.contains("not visible")), "{why:?}");
    assert!(writes(&w).is_empty());
}

#[test]
fn retention_limits_count_as_vzdump_does() {
    assert_eq!(retention_limit("keep-all=1"), None);
    assert_eq!(retention_limit("keep-all=0,keep-last=2"), Some(2));
    assert_eq!(retention_limit("keep-daily=5"), Some(5));
    assert_eq!(
        retention_limit("keep-last=3,keep-weekly=2,keep-monthly=1"),
        Some(6)
    );
    assert_eq!(retention_limit(""), None);
    assert_eq!(
        retention_limit(fixture(VZ_DEFAULTS)["prune-backups"].as_str().unwrap()),
        Some(5)
    );
}

/// The backup step alone, replaying what PVE answered to a real run.
async fn ctx_on<'a>(mock: &'a MockPve, w: &'a World, o: &'a UpdateOptions) -> Ctx<'a> {
    let mut j = preflight(&w.fake, &w.images, &w.opts)
        .await
        .unwrap()
        .journal;
    j.node = "node1".into();
    j.vmid = 9183;
    j.backup = Some(BackupJournal {
        storage: "bk1".into(),
        ..BackupJournal::default()
    });
    Ctx {
        p: pve(mock, o),
        api: mock,
        resolver: &w.images,
        o,
        file: None,
        j,
    }
}

fn opts_for_mock(w: &World) -> UpdateOptions {
    let mut o = w.opts.clone();
    o.node = "node1".into();
    o.vmid = 9183;
    o
}

#[tokio::test]
async fn captured_vzdump_run_is_found_and_journaled() {
    let w = world();
    let o = opts_for_mock(&w);
    let content = api_path(&["nodes", "node1", "storage", "bk1", "content"]).unwrap();
    let upid = fixture(VZ_POST).as_str().unwrap().to_string();
    let status = api_path(&["nodes", "node1", "tasks", &upid, "status"]).unwrap();
    let mock = MockPve::new()
        .on(Method::Get, &content, fixture(VZ_CONTENT_BEFORE))
        .on(Method::Get, &content, fixture(VZ_CONTENT_AFTER))
        .on(Method::Post, "/nodes/node1/vzdump", fixture(VZ_POST))
        .on(Method::Get, &status, fixture(VZ_STATUS_RUNNING))
        .on(Method::Get, &status, fixture(VZ_STATUS_DONE));
    let mut c = ctx_on(&mock, &w, &o).await;
    c.take_backup().await.unwrap();
    let b = c.j.backup.clone().unwrap();
    assert_eq!(
        b.volid.as_deref(),
        Some("bk1:backup/vzdump-lxc-9183-2026_11_30-19_09_07.tar.zst")
    );
    assert_eq!(b.before.len(), 2);
    assert_eq!(b.upid.as_deref(), Some(upid.as_str()));
    assert_eq!(c.j.step, Step::BackedUp);
    let post = mock
        .calls()
        .into_iter()
        .find(|c| c.method == Method::Post)
        .unwrap();
    let p: BTreeMap<String, String> = post.params.into_iter().collect();
    assert_eq!(p["remove"], "0");
    assert_eq!(p["mode"], "snapshot");
    assert!(p["notes-template"].contains("{{guestname}}"));
}

#[tokio::test]
async fn captured_limit_failure_reports_pves_reason() {
    let w = world();
    let o = opts_for_mock(&w);
    let content = api_path(&["nodes", "node1", "storage", "bk1", "content"]).unwrap();
    let upid = fixture(VZ_POST_LIMIT).as_str().unwrap().to_string();
    let status = api_path(&["nodes", "node1", "tasks", &upid, "status"]).unwrap();
    let log = api_path(&["nodes", "node1", "tasks", &upid, "log"]).unwrap();
    let mock = MockPve::new()
        .on(Method::Get, &content, fixture(VZ_CONTENT_AFTER))
        .on(Method::Post, "/nodes/node1/vzdump", fixture(VZ_POST_LIMIT))
        .on(Method::Get, &status, fixture(VZ_STATUS_LIMIT))
        .on(Method::Get, &log, fixture(VZ_LOG_LIMIT));
    let mut c = ctx_on(&mock, &w, &o).await;
    let e = c.take_backup().await.unwrap_err();
    assert!(e.to_string().contains("max backup limit of 3"), "{e}");
    assert_eq!(c.backup_volid(), None);
}

#[tokio::test]
async fn a_backup_that_does_not_show_up_is_a_failure() {
    let w = world();
    let o = opts_for_mock(&w);
    let content = api_path(&["nodes", "node1", "storage", "bk1", "content"]).unwrap();
    let upid = fixture(VZ_POST).as_str().unwrap().to_string();
    let status = api_path(&["nodes", "node1", "tasks", &upid, "status"]).unwrap();
    let mock = MockPve::new()
        .on(Method::Get, &content, fixture(VZ_CONTENT_BEFORE))
        .on(Method::Post, "/nodes/node1/vzdump", fixture(VZ_POST))
        .on(Method::Get, &status, fixture(VZ_STATUS_DONE));
    let mut c = ctx_on(&mock, &w, &o).await;
    let e = c.take_backup().await.unwrap_err();
    assert!(e.to_string().contains("lists no new backup"), "{e}");
}
