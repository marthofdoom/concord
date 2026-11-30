//! The update's own backup: taken first, protected and with pruning off,
//! verified on its storage, journaled, and never deleted by rollback, recover
//! or commit. The next update's backup unprotects it; nothing else is ever
//! unprotected.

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

fn is_protected(w: &World, volid: &str) -> bool {
    w.s()
        .backups
        .iter()
        .any(|b| b["volid"] == json!(volid) && b["protected"] == json!(1))
}

/// Concord's list of the backups it protected for the guest.
fn on_list(w: &World) -> Vec<String> {
    journal::read_protected(&protected_path(&w.opts.journal_dir, NODE, T))
        .unwrap()
        .into_iter()
        .map(|e| e.volid)
        .collect()
}

/// The list entry an update would have made for a listed backup.
fn listed_entry(b: &Value, reference: &str) -> ProtectedBackup {
    ProtectedBackup {
        volid: b["volid"].as_str().unwrap().into(),
        reference: reference.into(),
        since: now_secs(),
        stamp: Some(journal::BackupStamp {
            ctime: b["ctime"].as_u64(),
            size: b["size"].as_u64(),
            notes: b["notes"].as_str().unwrap_or_default().into(),
        }),
    }
}

/// As the fake records it, decoded.
fn content_path(volid: &str) -> String {
    format!("/nodes/{NODE}/storage/bk/content/{volid}")
}

/// A context on the guest's journal as it is on disk, for single steps.
fn ctx(w: &World) -> Ctx<'_> {
    let j = serde_json::from_slice(&std::fs::read(w.opts.journal_path()).unwrap()).unwrap();
    Ctx {
        p: pve(&w.fake, &w.opts),
        api: &w.fake,
        resolver: &w.images,
        o: &w.opts,
        file: None,
        j,
    }
}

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
            ("protected", "1"),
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
    assert!(b.protected);
    assert!(b.upid.unwrap().contains(":vzdump:"));
    assert_eq!(on_list(&w), std::slice::from_ref(&made));
    assert!(is_protected(&w, &made));

    let c = commit(&w.fake, &w.images, &w.opts).await.unwrap();
    assert_eq!(
        c,
        Outcome::Committed {
            freed: OLD_ROOT.into(),
            backup: Some(made.clone()),
        }
    );
    assert_eq!(backup_volids(&w), [OLDER.to_string(), made.clone()]);
    assert!(!writes(&w)
        .iter()
        .any(|c| c.starts_with("DELETE") && c.contains("backup")));
    // Commit leaves it protected and on the list for the next update.
    assert!(is_protected(&w, &made));
    assert_eq!(on_list(&w), [made]);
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
async fn a_guest_at_its_retention_limit_is_still_backed_up() {
    let w = world();
    w.s().prune = "keep-daily=3".into();
    // At the limit: three of the guest's own unprotected container backups;
    // a protected one and another type's do not count.
    {
        let mut s = w.s();
        for (v, extra) in [
            ("y", json!({"subtype": "lxc"})),
            ("z", json!({})),
            ("p", json!({"protected": 1})),
            ("q", json!({"subtype": "qemu"})),
        ] {
            let mut e = json!({"volid": format!("bk:backup/vzdump-lxc-181-{v}.tar.zst"), "vmid": T, "ctime": 5});
            e.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            s.backups.push(e);
        }
    }
    // Unprotected, remove=0 would now fail as PVE does ("max backup limit").
    let at_limit = {
        let mut c = w.s();
        let q = [("vmid", "181"), ("storage", "bk"), ("remove", "0")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        c.route(Method::Post, "/nodes/pve-test/vzdump", &q)
            .map(|_| c.vzdump_result.unwrap().0)
    };
    assert_eq!(at_limit.unwrap(), VZ_STATUS_LIMIT);
    let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
        panic!()
    };
    assert!(is_protected(&w, &backup.unwrap()));
}

#[tokio::test]
async fn the_next_update_unprotects_the_previous_one_and_never_the_users() {
    let w = world();
    const USERS: &str = "bk:backup/vzdump-lxc-181-mine.tar.zst";
    w.s()
        .backups
        .push(json!({"volid": USERS, "vmid": T, "ctime": 3, "protected": 1, "subtype": "lxc"}));
    let Outcome::Verified { backup: first, .. } = w.run().await.unwrap() else {
        panic!()
    };
    let first = first.unwrap();
    rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    assert!(is_protected(&w, &first));
    let out = w.run().await.unwrap();
    let Outcome::Verified { backup, notes, .. } = &out else {
        panic!("{out:?}")
    };
    let second = backup.clone().unwrap();
    assert!(
        !is_protected(&w, &first),
        "the earlier update's backup is still protected"
    );
    assert!(is_protected(&w, &second));
    assert!(is_protected(&w, USERS), "the user's protection was touched");
    assert_eq!(on_list(&w), std::slice::from_ref(&second));
    assert!(
        notes
            .iter()
            .any(|n| n.contains(&first) && n.contains("unprotected")),
        "{notes:?}"
    );
    // Exactly one unprotect, of the earlier update's backup, after the new
    // backup was taken.
    let puts: Vec<(String, BTreeMap<String, String>)> = w
        .s()
        .writes
        .iter()
        .filter(|(m, p, _)| *m == Method::Put && p.contains("/content/"))
        .map(|(_, p, a)| (p.clone(), a.clone()))
        .collect();
    assert_eq!(puts.len(), 1, "{puts:?}");
    assert_eq!(puts[0].0, content_path(&first));
    assert_eq!(puts[0].1["protected"], "0");
    let order = writes(&w);
    let put = order
        .iter()
        .position(|c| c.starts_with("PUT") && c.contains("/content/"));
    let dump = order.iter().rposition(|c| c.ends_with("/vzdump"));
    assert!(put > dump, "{order:?}");
    // A backup on the list that someone deleted, or unprotected, is dropped
    // from it without a write.
    w.s().backups.retain(|b| b["volid"] != json!(second));
    let c = ctx(&w);
    let n = c.release(&second).await.unwrap().note();
    assert!(n.contains("no longer on its storage"), "{n}");
    assert!(on_list(&w).is_empty());
    // And one that is not on the list is refused outright.
    let e = c.release(USERS).await.unwrap_err();
    assert!(e.to_string().contains("not on Concord's list"), "{e}");
    assert!(is_protected(&w, USERS));
}

#[tokio::test]
async fn the_protected_cap_refuses_only_for_the_users_protections() {
    const U1: &str = "bk:backup/vzdump-lxc-181-u1.tar.zst";
    const U2: &str = "bk:backup/vzdump-lxc-181-u2.tar.zst";
    let w = world();
    w.s().max_protected = Some(2);
    for v in [U1, U2] {
        w.s()
            .backups
            .push(json!({"volid": v, "vmid": T, "ctime": 3, "protected": 1}));
    }
    let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &w.opts).await else {
        panic!()
    };
    let r = why
        .iter()
        .find(|r| r.contains("max-protected-backups=2"))
        .expect("no cap refusal");
    assert!(
        r.contains(U1) && r.contains(U2) && r.contains("did not protect"),
        "{r}"
    );
    assert!(writes(&w).is_empty());

    // One of the user's and one of Concord's: room is made from Concord's,
    // just before the backup, and the update goes ahead.
    w.s().backups.retain(|b| b["volid"] != json!(U2));
    w.s().max_protected = None;
    let Outcome::Verified { backup: first, .. } = w.run().await.unwrap() else {
        panic!()
    };
    let first = first.unwrap();
    rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    w.s().max_protected = Some(2);
    let plan = preflight(&w.fake, &w.images, &w.opts).await.unwrap();
    assert_eq!(
        plan.journal.backup.as_ref().unwrap().release_first,
        std::slice::from_ref(&first)
    );
    assert!(plan
        .summary()
        .iter()
        .any(|l| l.contains(&first) && l.contains("unprotected just before")));
    let n = w.s().writes.len();
    let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
        panic!()
    };
    let new: Vec<String> = writes(&w)[n..].to_vec();
    assert!(
        new[0].starts_with("PUT") && new[1].ends_with("/vzdump"),
        "{new:?}"
    );
    assert!(!is_protected(&w, &first));
    assert!(is_protected(&w, U1));
    assert!(is_protected(&w, &backup.clone().unwrap()));
    assert_eq!(on_list(&w), [backup.unwrap()]);

    // max-protected-backups=0 allows none at all.
    let w = world();
    w.s().max_protected = Some(0);
    let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &w.opts).await else {
        panic!()
    };
    assert!(
        why.iter().any(|r| r.contains("allows no protected backup")),
        "{why:?}"
    );
}

#[tokio::test]
async fn without_a_setting_the_cap_is_pves_default_for_the_token() {
    let w = world();
    for i in 0..5 {
        w.s().backups.push(json!({"volid": format!("bk:backup/vzdump-lxc-181-u{i}.tar.zst"), "vmid": T, "ctime": 3, "protected": 1}));
    }
    let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &w.opts).await else {
        panic!()
    };
    assert!(
        why.iter().any(|r| r.contains("PVE's default of 5")),
        "{why:?}"
    );
    // With Datastore.Allocate there, PVE sets no cap.
    w.s().allocate = true;
    preflight(&w.fake, &w.images, &w.opts).await.unwrap();
}

#[tokio::test]
async fn a_timed_out_backup_is_stopped_and_what_it_wrote_is_kept() {
    let mut w = world();
    w.opts.backup_timeout = Duration::from_millis(300);
    w.s().vzdump_hangs = true;
    let e = w.run().await.unwrap_err();
    let UpdateError::Undone { cause, undo } = &e else {
        panic!("{e}")
    };
    assert!(
        cause.contains("did not finish within 0 s") && cause.contains("its task was stopped"),
        "{cause}"
    );
    let order = writes(&w);
    assert_eq!(order[0], "POST /nodes/pve-test/vzdump");
    assert!(
        order[1].starts_with("DELETE /nodes/pve-test/tasks/UPID") && order[1].contains("vzdump"),
        "{order:?}"
    );
    assert_eq!(order.len(), 2, "{order:?}");
    // The stopped task still wrote its archive, as PVE's did: kept, and on
    // the list so the next update unprotects it.
    let made = backup_volids(&w)[1].clone();
    assert!(is_protected(&w, &made));
    assert_eq!(on_list(&w), std::slice::from_ref(&made));
    assert!(
        undo.iter()
            .any(|n| n.contains(&made) && n.contains("protected")),
        "{undo:?}"
    );
    w.assert_untouched();
    assert!(!w.journal());
}

#[tokio::test]
async fn a_backup_that_may_still_run_keeps_the_journal_until_it_ends() {
    // The task ignores the stop: undo cannot tell what it will leave.
    let mut w = world();
    w.opts.backup_timeout = Duration::from_millis(300);
    w.s().vzdump_hangs = true;
    w.s().stop_ignored = true;
    let e = w.run().await.unwrap_err();
    assert!(
        matches!(&e, UpdateError::UndoFailed { undo_error, .. } if undo_error.contains("may still be running")),
        "{e}"
    );
    assert!(w.journal());
    let e = recover(&w.fake, &w.images, &w.opts).await.unwrap_err();
    assert!(e.to_string().contains("may still be running"), "{e}");
    // It ends and leaves its archive: recover finishes and keeps it.
    {
        let mut s = w.s();
        s.vzdump_hangs = false;
        let b = s.hung_backup.take().unwrap();
        s.backups.push(b);
    }
    let Outcome::Undone(notes) = recover(&w.fake, &w.images, &w.opts).await.unwrap() else {
        panic!()
    };
    let made = backup_volids(&w)[1].clone();
    assert!(notes.iter().any(|n| n.contains(&made)), "{notes:?}");
    assert_eq!(on_list(&w), [made]);
    assert!(!w.journal());
    w.assert_untouched();
}

#[tokio::test]
async fn recover_without_the_task_id_looks_for_a_running_vzdump() {
    // A crash after the journal said "backing up" but before the task's id
    // was written: recover goes by the token's running vzdump tasks.
    let mut w = world();
    w.opts.faults.crash_after = Some(Step::BackingUp);
    assert!(matches!(
        w.run().await,
        Err(UpdateError::Crashed(Step::BackingUp))
    ));
    w.opts.faults = Faults::default();
    w.s().vzdump_active = true;
    let e = recover(&w.fake, &w.images, &w.opts).await.unwrap_err();
    assert!(
        e.to_string().contains("may still be running") && e.to_string().contains(":vzdump:"),
        "{e}"
    );
    assert!(w.journal());
    // It ended and wrote a protected archive with the update's notes; a
    // backup someone else took meanwhile is left alone and off the list.
    const ITS: &str = "bk:backup/vzdump-lxc-181-its.tar.zst";
    const OTHER: &str = "bk:backup/vzdump-lxc-181-job.tar.zst";
    const KEPT: &str = "bk:backup/vzdump-lxc-181-kept.tar.zst";
    {
        let mut s = w.s();
        s.vzdump_active = false;
        s.backups
            .push(json!({"volid": ITS, "vmid": T, "ctime": 9, "protected": 1,
            "notes": "Concord: taken before updating web to docker.io/library/nginx:1.27"}));
        s.backups
            .push(json!({"volid": OTHER, "vmid": T, "ctime": 9, "notes": "nightly"}));
        // Protected too, but by the user: only Concord's notes make it ours.
        s.backups.push(
            json!({"volid": KEPT, "vmid": T, "ctime": 9, "protected": 1, "notes": "by hand"}),
        );
    }
    let Outcome::Undone(notes) = recover(&w.fake, &w.images, &w.opts).await.unwrap() else {
        panic!()
    };
    assert!(
        notes
            .iter()
            .any(|n| n.contains(ITS) && n.contains("protected")),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains(OTHER) && n.contains("left alone")),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains(KEPT) && n.contains("left alone")),
        "{notes:?}"
    );
    assert_eq!(on_list(&w), [ITS]);
    assert!(writes(&w).is_empty(), "{:?}", writes(&w));
    w.assert_untouched();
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

#[tokio::test]
async fn captured_protected_run_at_the_retention_limit() {
    // PVE refused the unprotected vzdump at keep-last=1 and took the
    // protected one: the limit is skipped and the archive marked.
    let log: Vec<String> = fixture(VZ_PROT_LOG)
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["t"].as_str().unwrap().to_string())
        .collect();
    assert!(log[0].contains("--protected 1") && log[0].contains("--remove 0"));
    assert!(log.iter().any(|l| l == "INFO: marking backup as protected"));
    assert_eq!(fixture(STORAGE_INDEX)[0]["prune-backups"], "keep-last=1");

    let w = world();
    let mut o = opts_for_mock(&w);
    o.journal_dir = w.opts.journal_dir.join("mock");
    std::fs::create_dir(&o.journal_dir).unwrap();
    let content = api_path(&["nodes", "node1", "storage", "bk1", "content"]).unwrap();
    let upid = fixture(VZ_PROT_POST).as_str().unwrap().to_string();
    let status = api_path(&["nodes", "node1", "tasks", &upid, "status"]).unwrap();
    let before = json!([fixture(VZ_CONTENT_PROT)[0].clone()]);
    let mock = MockPve::new()
        .on(Method::Get, &content, before)
        .on(Method::Get, &content, fixture(VZ_CONTENT_PROT))
        .on(Method::Post, "/nodes/node1/vzdump", fixture(VZ_PROT_POST))
        .on(Method::Get, &status, fixture(VZ_PROT_STATUS_RUNNING))
        .on(Method::Get, &status, fixture(VZ_PROT_STATUS_DONE));
    let mut c = ctx_on(&mock, &w, &o).await;
    c.j.vmid = 9185;
    c.j.backup.as_mut().unwrap().protected = true;
    c.take_backup().await.unwrap();
    let made = "bk1:backup/vzdump-lxc-9185-2026_11_30-19_36_24.tar.zst";
    assert_eq!(c.backup_volid().as_deref(), Some(made));
    let list: Vec<String> = journal::read_protected(&protected_path(&o.journal_dir, "node1", 9185))
        .unwrap()
        .into_iter()
        .map(|e| e.volid)
        .collect();
    assert_eq!(list, [made]);
    let post = mock
        .calls()
        .into_iter()
        .find(|c| c.method == Method::Post)
        .unwrap();
    let p: BTreeMap<String, String> = post.params.into_iter().collect();
    assert_eq!((p["protected"].as_str(), p["remove"].as_str()), ("1", "0"));
    assert!(p["notes-template"].starts_with("Concord: taken before updating {{guestname}}"));
    // The notes PVE rendered are what recover recognises.
    assert!(fixture(VZ_CONTENT_PROT)[1]["notes"]
        .as_str()
        .unwrap()
        .starts_with("Concord: taken before updating app1"));
}

#[tokio::test]
async fn captured_unprotect_is_verified_and_only_for_listed_backups() {
    let w = world();
    let mut o = opts_for_mock(&w);
    o.journal_dir = w.opts.journal_dir.join("mock");
    std::fs::create_dir(&o.journal_dir).unwrap();
    let made = "bk1:backup/vzdump-lxc-9185-2026_11_30-19_36_24.tar.zst";
    let other = "bk1:backup/vzdump-lxc-9185-2026_11_30-19_36_23.tar.zst";
    let content = api_path(&["nodes", "node1", "storage", "bk1", "content"]).unwrap();
    let put = api_path(&["nodes", "node1", "storage", "bk1", "content", made]).unwrap();
    let cfg = api_path(&["nodes", "node1", "lxc", "9185", "config"]).unwrap();
    let mock = MockPve::new()
        .on(Method::Get, &cfg, json!({"hostname": "app1"}))
        .on(Method::Get, &content, fixture(VZ_CONTENT_PROT))
        .on(Method::Get, &content, fixture(VZ_CONTENT_UNPROT))
        .on(Method::Put, &put, fixture(CONTENT_PUT_PROTECTED));
    let mut c = ctx_on(&mock, &w, &o).await;
    c.j.vmid = 9185;
    c.j.reference = "docker.io/library/app:1".into();
    c.remember(listed_entry(&fixture(VZ_CONTENT_PROT)[1], &c.j.reference))
        .unwrap();
    let e = c.release(other).await.unwrap_err();
    assert!(e.to_string().contains("not on Concord's list"), "{e}");
    assert!(mock.calls().is_empty());
    let n = c.release(made).await.unwrap().note();
    assert!(n.contains("is unprotected"), "{n}");
    let calls = mock.calls();
    let put_call = calls.iter().find(|c| c.method == Method::Put).unwrap();
    assert_eq!(put_call.path, put);
    assert_eq!(
        put_call.params,
        [("protected".to_string(), "0".to_string())]
    );
    assert!(
        journal::read_protected(&protected_path(&o.journal_dir, "node1", 9185))
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn captured_cap_failure_and_cap_sources() {
    let w = world();
    let o = opts_for_mock(&w);
    let content = api_path(&["nodes", "node1", "storage", "bk1", "content"]).unwrap();
    let upid = fixture(VZ_POST).as_str().unwrap().to_string();
    let status = api_path(&["nodes", "node1", "tasks", &upid, "status"]).unwrap();
    let log = api_path(&["nodes", "node1", "tasks", &upid, "log"]).unwrap();
    let mock = MockPve::new()
        .on(Method::Get, &content, fixture(VZ_CONTENT_PROT))
        .on(Method::Post, "/nodes/node1/vzdump", fixture(VZ_POST))
        .on(Method::Get, &status, fixture(VZ_CAP_STATUS))
        .on(Method::Get, &log, fixture(VZ_CAP_LOG));
    let mut c = ctx_on(&mock, &w, &o).await;
    c.j.backup.as_mut().unwrap().protected = true;
    let e = c.take_backup().await.unwrap_err();
    assert!(
        e.to_string()
            .contains("number of protected backups per guest is limited to 1"),
        "{e}"
    );

    // The storage's own setting, as the index lists it to AllocateSpace.
    let perms = api_path(&["access", "permissions"]).unwrap();
    let mock = MockPve::new().on(Method::Get, "/storage", fixture(STORAGE_INDEX_CAP));
    let p = pve(&mock, &o);
    let (cap, whence) = crate::update::backup::protected_cap(&p, "bk1")
        .await
        .unwrap();
    assert_eq!(
        (cap, whence.as_str()),
        (Some(1), "max-protected-backups=1 on \"bk1\"")
    );
    // Unset: unlimited with Datastore.Allocate, 5 without.
    let mock = MockPve::new()
        .on(Method::Get, "/storage", fixture(STORAGE_INDEX))
        .on(Method::Get, &perms, fixture(PERMS_STORAGE_ALLOCATE));
    let p = pve(&mock, &o);
    assert_eq!(
        crate::update::backup::protected_cap(&p, "bk1")
            .await
            .unwrap()
            .0,
        None
    );
    let mut no_alloc = fixture(PERMS_STORAGE_ALLOCATE);
    no_alloc["/storage/bk1"]
        .as_object_mut()
        .unwrap()
        .remove("Datastore.Allocate");
    let mock = MockPve::new()
        .on(Method::Get, "/storage", fixture(STORAGE_INDEX))
        .on(Method::Get, &perms, no_alloc);
    let p = pve(&mock, &o);
    assert_eq!(
        crate::update::backup::protected_cap(&p, "bk1")
            .await
            .unwrap()
            .0,
        Some(5)
    );
}

#[tokio::test]
async fn captured_running_task_list_names_the_backup() {
    let w = world();
    let mut o = opts_for_mock(&w);
    o.vmid = 9185;
    let tasks = api_path(&["nodes", "node1", "tasks"]).unwrap();
    let listed = fixture(TASKS_ACTIVE)[0]["upid"]
        .as_str()
        .unwrap()
        .to_string();
    let status = api_path(&["nodes", "node1", "tasks", &listed, "status"]).unwrap();
    // The captured list and that task's own status, read in the same run.
    assert_eq!(fixture(VZ_STOP_STATUS_RUNNING)["upid"], json!(listed));
    let mock = MockPve::new()
        .on(Method::Get, &tasks, fixture(TASKS_ACTIVE))
        .on(Method::Get, &status, fixture(VZ_STOP_STATUS_RUNNING));
    let mut c = ctx_on(&mock, &w, &o).await;
    c.j.vmid = 9185;
    c.j.step = Step::BackingUp;
    c.j.backup.as_mut().unwrap().protected = true;
    let e = c.settle_backup().await.unwrap_err();
    assert!(
        e.to_string()
            .contains("UPID:node1:002F8EC1:0376A89B:6B0DD050:vzdump:9185:user1@pve!token-1:"),
        "{e}"
    );
    let call = &mock.calls()[0];
    let q: BTreeMap<String, String> = call.params.iter().cloned().collect();
    assert_eq!(q["typefilter"], "vzdump");
    assert_eq!(q["vmid"], "9185");
    assert_eq!(q["source"], "active");
    // The stopped task in the capture still ended OK and wrote its archive.
    assert_eq!(fixture(VZ_STOP_STATUS_RUNNING)["status"], "running");
    assert_eq!(fixture(TASK_DELETE), Value::Null);
    assert_eq!(fixture(VZ_STOP_STATUS_AFTER)["exitstatus"], "OK");
    assert!(fixture(VZ_STOP_LOG)
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l["t"] == "INFO: marking backup as protected"));
    assert_eq!(fixture(TASKS_NONE), json!([]));
}

/// Concord's list as it is on disk, entries whole.
fn list_entries(w: &World) -> Vec<ProtectedBackup> {
    journal::read_protected(&protected_path(&w.opts.journal_dir, NODE, T)).unwrap()
}

/// Every protect or unprotect sent, as (path, value).
fn protect_puts(w: &World) -> Vec<(String, String)> {
    w.s()
        .writes
        .iter()
        .filter(|(m, p, _)| *m == Method::Put && p.contains("/content/"))
        .map(|(_, p, a)| (p.clone(), a["protected"].clone()))
        .collect()
}

/// A first update's backup protected and listed, rolled back, and the cap
/// at one: the next update has to make room by unprotecting it first.
async fn at_the_cap() -> (World, String) {
    let w = world();
    let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
        panic!()
    };
    rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    w.s().max_protected = Some(1);
    (w, backup.unwrap())
}

#[tokio::test]
async fn a_failed_backup_after_making_room_protects_the_earlier_one_again() {
    let (w, first) = at_the_cap().await;
    let entries = list_entries(&w);
    w.s().vzdump_fails = true;
    let n = w.s().writes.len();
    let e = w.run().await.unwrap_err();
    let UpdateError::Undone { undo, .. } = &e else {
        panic!("{e}")
    };
    assert!(is_protected(&w, &first));
    // Back on the list as it was, stamp and all.
    assert_eq!(list_entries(&w), entries);
    assert!(
        undo.iter()
            .any(|u| u.contains(&first) && u.contains("protected again")),
        "{undo:?}"
    );
    let order: Vec<String> = writes(&w)[n..].to_vec();
    assert_eq!(order.len(), 3, "{order:?}");
    assert!(order[1].ends_with("/vzdump"), "{order:?}");
    assert_eq!(
        protect_puts(&w),
        [
            (content_path(&first), "0".to_string()),
            (content_path(&first), "1".to_string())
        ]
    );
    assert!(!w.journal());
    w.assert_untouched();
    // The next update makes room again and goes ahead.
    w.s().vzdump_fails = false;
    let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
        panic!()
    };
    assert!(!is_protected(&w, &first));
    assert_eq!(on_list(&w), [backup.unwrap()]);
    // The new backup settles the room made: nothing is left for undo to
    // protect again.
    let (_, j) = JournalFile::open(&w.opts.journal_path()).unwrap();
    assert!(j.backup.unwrap().unprotected_first.is_empty());
}

#[tokio::test]
async fn a_crash_after_making_room_is_recovered_by_protecting_it_again() {
    let (mut w, first) = at_the_cap().await;
    let entries = list_entries(&w);
    w.opts.faults.crash_before_backup = true;
    assert!(matches!(
        w.run().await,
        Err(UpdateError::Crashed(Step::BackingUp))
    ));
    // The crash came after the unprotect: off the list, unprotected, and
    // only the journal remembers it.
    assert!(!is_protected(&w, &first));
    assert!(on_list(&w).is_empty());
    let (_, j) = JournalFile::open(&w.opts.journal_path()).unwrap();
    assert_eq!(j.backup.unwrap().unprotected_first, entries);
    w.opts.faults = Faults::default();
    let Outcome::Undone(notes) = recover(&w.fake, &w.images, &w.opts).await.unwrap() else {
        panic!()
    };
    assert!(is_protected(&w, &first));
    assert_eq!(list_entries(&w), entries);
    assert!(
        notes
            .iter()
            .any(|n| n.contains(&first) && n.contains("protected again")),
        "{notes:?}"
    );
    assert!(!w.journal());
    w.assert_untouched();
}

#[tokio::test]
async fn an_unprotect_whose_answer_was_lost_is_protected_again() {
    let (w, first) = at_the_cap().await;
    w.s().fail = Some((Method::Put, first.clone(), When::After));
    let n = w.s().writes.len();
    let e = w.run().await.unwrap_err();
    let UpdateError::Undone { cause, undo } = &e else {
        panic!("{e}")
    };
    assert!(cause.contains("making room"), "{cause}");
    assert!(is_protected(&w, &first));
    assert_eq!(on_list(&w), std::slice::from_ref(&first));
    assert!(
        undo.iter().any(|u| u.contains("protected again")),
        "{undo:?}"
    );
    // vzdump was never sent.
    assert!(!writes(&w)[n..].iter().any(|c| c.ends_with("/vzdump")));
    assert!(!w.journal());
}

#[tokio::test]
async fn a_stopped_backup_that_wrote_its_archive_stands_in_for_the_released_one() {
    let (mut w, first) = at_the_cap().await;
    w.opts.backup_timeout = Duration::from_millis(300);
    w.s().vzdump_hangs = true;
    let e = w.run().await.unwrap_err();
    assert!(matches!(&e, UpdateError::Undone { .. }), "{e}");
    let made = backup_volids(&w).last().unwrap().clone();
    assert_ne!(made, first);
    // A protected backup of this update stands: nothing is protected again.
    assert!(is_protected(&w, &made));
    assert!(!is_protected(&w, &first));
    assert_eq!(on_list(&w), [made]);
    assert_eq!(protect_puts(&w).len(), 1);
}

#[tokio::test]
async fn a_backup_that_no_longer_matches_its_entry_stays_protected() {
    type Change = fn(&mut State, &str);
    let cases: [(&str, Change); 5] = [
        // Another guest now has the VMID: vzdump names it differently.
        ("another guest", |s, _| {
            s.guests
                .get_mut(&T)
                .unwrap()
                .conf
                .insert("hostname".into(), json!("other"));
        }),
        ("notes edited", |s, v| {
            let b = s
                .backups
                .iter_mut()
                .find(|b| b["volid"] == json!(v))
                .unwrap();
            b["notes"] = json!("keep: before the big migration");
        }),
        // The guest was renamed and the notes edited to say so, in
        // Concord's own form: only the notes recorded at the time differ.
        ("renamed, notes follow", |s, v| {
            let g = s.guests.get_mut(&T).unwrap();
            let old = g.conf["hostname"].as_str().unwrap().to_string();
            g.conf.insert("hostname".into(), json!("renamed"));
            let b = s
                .backups
                .iter_mut()
                .find(|b| b["volid"] == json!(v))
                .unwrap();
            let notes = b["notes"].as_str().unwrap().replacen(&old, "renamed", 1);
            assert_ne!(b["notes"], json!(notes));
            b["notes"] = json!(notes);
        }),
        ("size", |s, v| {
            let b = s
                .backups
                .iter_mut()
                .find(|b| b["volid"] == json!(v))
                .unwrap();
            b["size"] = json!(b["size"].as_u64().unwrap() + 1);
        }),
        ("ctime", |s, v| {
            let b = s
                .backups
                .iter_mut()
                .find(|b| b["volid"] == json!(v))
                .unwrap();
            b["ctime"] = json!(b["ctime"].as_u64().unwrap() + 1);
        }),
    ];
    for (what, change) in cases {
        let w = world();
        let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
            panic!()
        };
        let first = backup.unwrap();
        rollback(&w.fake, &w.images, &w.opts).await.unwrap();
        change(&mut w.s(), &first);
        // At a cap of one it counts as the user's: the update refuses.
        w.s().max_protected = Some(1);
        let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &w.opts).await else {
            panic!("{what}")
        };
        assert!(
            why.iter()
                .any(|r| r.contains(&first) && r.contains("did not protect")),
            "{what}: {why:?}"
        );
        // Without the cap the update goes ahead and leaves it alone.
        w.s().max_protected = None;
        let out = w.run().await.unwrap();
        let Outcome::Verified { backup, notes, .. } = &out else {
            panic!("{what}: {out:?}")
        };
        assert!(is_protected(&w, &first), "{what}");
        assert_eq!(
            on_list(&w),
            [first.clone(), backup.clone().unwrap()],
            "{what}"
        );
        assert!(
            notes
                .iter()
                .any(|n| n.contains(&first) && n.contains("no longer matches")),
            "{what}: {notes:?}"
        );
        if what == "renamed, notes follow" {
            assert!(
                notes.iter().any(|n| n.contains("notes changed")),
                "{what}: {notes:?}"
            );
        }
        assert!(protect_puts(&w).is_empty(), "{what}");
    }
}

#[tokio::test]
async fn a_list_from_before_the_stamp_loads_and_is_still_checked() {
    let w = world();
    let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
        panic!()
    };
    let first = backup.unwrap();
    rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    let path = protected_path(&w.opts.journal_dir, NODE, T);
    let old = |since: u64| {
        let e = &list_entries(&w)[0];
        // Exactly the fields 0.3's list had.
        json!([{ "volid": e.volid, "reference": e.reference, "since": since }]).to_string()
    };
    std::fs::write(&path, old(now_secs() + 1)).unwrap();
    assert_eq!(list_entries(&w)[0].stamp, None);
    let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
        panic!()
    };
    let second = backup.unwrap();
    assert!(!is_protected(&w, &first));
    rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    // An entry older than its backup is not that backup.
    std::fs::write(&path, old(1)).unwrap();
    let Outcome::Verified { notes, .. } = w.run().await.unwrap() else {
        panic!()
    };
    assert!(is_protected(&w, &second));
    assert!(
        notes
            .iter()
            .any(|n| n.contains(&second) && n.contains("not before")),
        "{notes:?}"
    );
}

#[tokio::test]
async fn a_new_backup_listed_unprotected_releases_nothing() {
    let w = world();
    let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
        panic!()
    };
    let first = backup.unwrap();
    rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    w.s().vzdump_unprotected = true;
    let e = w.run().await.unwrap_err();
    let UpdateError::Undone { cause, .. } = &e else {
        panic!("{e}")
    };
    assert!(cause.contains("lists it unprotected"), "{cause}");
    assert!(is_protected(&w, &first));
    assert_eq!(on_list(&w), [first]);
    assert!(protect_puts(&w).is_empty());
}

#[tokio::test]
async fn recover_counts_only_running_vzdumps_of_the_guest() {
    let mut w = world();
    w.opts.faults.crash_after = Some(Step::BackingUp);
    assert!(matches!(
        w.run().await,
        Err(UpdateError::Crashed(Step::BackingUp))
    ));
    w.opts.faults = Faults::default();
    let ended = active_upid("181");
    let other_type = format!("UPID:{NODE}:00000001:00000001:6B0DD050:vzcreate:181:root@pam:");
    let other_guest = active_upid("999");
    let running = format!("UPID:{NODE}:00000002:00000002:6B0DD051:vzdump:181:root@pam:");
    {
        let mut s = w.s();
        // Not archived yet, so listed, but its own status says it ended.
        s.active_tasks = Some(json!([
            {"upid": ended, "type": "vzdump", "id": "181", "status": "RUNNING"},
            {"upid": other_type, "type": "vzcreate", "id": "181", "status": "RUNNING"},
            {"upid": other_guest, "type": "vzdump", "id": "999", "status": "RUNNING"},
            {"upid": running, "type": "vzdump", "id": "181", "status": "RUNNING"},
        ]));
        s.running
            .extend([other_type.clone(), other_guest.clone(), running.clone()]);
    }
    let e = recover(&w.fake, &w.images, &w.opts).await.unwrap_err();
    let e = e.to_string();
    assert!(
        e.contains("may still be running") && e.contains(&running),
        "{e}"
    );
    for u in [&ended, &other_type, &other_guest] {
        assert!(!e.contains(u.as_str()), "{e}");
    }
    w.s().running.remove(&running);
    let Outcome::Undone(_) = recover(&w.fake, &w.images, &w.opts).await.unwrap() else {
        panic!()
    };
    assert!(!w.journal());
}

#[tokio::test]
async fn a_backup_listed_for_another_node_is_reported_not_touched() {
    let w = world();
    // An update of a guest 181 on another node protected OLDER, on a
    // storage this node lists too.
    let elsewhere = protected_path(&w.opts.journal_dir, "pve-old", T);
    journal::write_protected(
        &elsewhere,
        &[listed_entry(
            &json!({"volid": OLDER, "ctime": 1, "notes": "x"}),
            "docker.io/library/nginx:1.27",
        )],
    )
    .unwrap();
    w.s().backups[0]["protected"] = json!(1);
    let plan = preflight(&w.fake, &w.images, &w.opts).await.unwrap();
    assert!(
        plan.summary().iter().any(|l| l.contains(OLDER)
            && l.contains("node pve-old")
            && l.contains("leaves it protected")),
        "{:?}",
        plan.summary()
    );
    w.run().await.unwrap();
    rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    w.run().await.unwrap();
    assert!(is_protected(&w, OLDER));
    assert!(!protect_puts(&w).iter().any(|(p, _)| p.contains(OLDER)));
    assert_eq!(journal::read_protected(&elsewhere).unwrap().len(), 1);
}

#[tokio::test]
async fn another_types_protected_backup_does_not_count_against_the_cap() {
    let w = world();
    w.s().max_protected = Some(1);
    w.s().backups.push(
        json!({"volid": "bk:backup/vzdump-qemu-181-q.vma.zst", "vmid": T,
        "ctime": 3, "protected": 1, "subtype": "qemu"}),
    );
    let plan = preflight(&w.fake, &w.images, &w.opts).await.unwrap();
    assert!(plan.journal.backup.unwrap().release_first.is_empty());
    w.run().await.unwrap();
}

#[tokio::test]
async fn an_unprotect_that_does_not_take_keeps_the_backup_listed() {
    let w = world();
    let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
        panic!()
    };
    let first = backup.unwrap();
    rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    w.s().put_ignored = true;
    let Outcome::Verified { backup, notes, .. } = w.run().await.unwrap() else {
        panic!()
    };
    assert!(
        notes
            .iter()
            .any(|n| n.contains(&first) && n.contains("still protected after unprotecting")),
        "{notes:?}"
    );
    assert_eq!(on_list(&w), [first, backup.unwrap()]);
}

#[tokio::test]
async fn a_stopped_backup_is_waited_for_before_undo_looks() {
    // Stopping the task does not end it at once; it ends two reads later
    // and still writes its archive.
    let mut w = world();
    w.opts.backup_timeout = Duration::from_secs(1);
    w.s().vzdump_hangs = true;
    w.s().stop_polls = 2;
    let e = w.run().await.unwrap_err();
    assert!(matches!(&e, UpdateError::Undone { .. }), "{e}");
    let made = backup_volids(&w)[1].clone();
    assert_eq!(on_list(&w), [made]);
    assert!(!w.journal());
}

/// `run`, with `change` made to PVE between the preflight and the update.
async fn run_after(w: &World, change: impl FnOnce(&mut State)) -> Result<Outcome, UpdateError> {
    let plan = preflight(&w.fake, &w.images, &w.opts).await?;
    change(&mut w.s());
    let file = JournalFile::create(&w.opts.journal_path(), &plan.journal)?;
    let mut c = Ctx {
        p: pve(&w.fake, &w.opts),
        api: &w.fake,
        resolver: &w.images,
        o: &w.opts,
        file: Some(file),
        j: plan.journal,
    };
    c.save(Step::Planned)?;
    match c.prepare().await {
        Ok(()) => c.complete().await,
        Err(e @ UpdateError::Crashed(_)) => Err(e),
        Err(e) => c.undo_and_report(e.to_string()).await,
    }
}

/// The journal's backups unprotected to make room, as on disk.
fn unprotected_first(w: &World) -> Vec<String> {
    let (_, j) = JournalFile::open(&w.opts.journal_path()).unwrap();
    j.backup
        .unwrap()
        .unprotected_first
        .into_iter()
        .map(|e| e.volid)
        .collect()
}

fn listed_backup<'a>(s: &'a mut State, volid: &str) -> &'a mut Value {
    s.backups
        .iter_mut()
        .find(|b| b["volid"] == json!(volid))
        .unwrap()
}

#[tokio::test]
async fn a_crash_right_after_an_unprotect_is_recovered_from_the_journal() {
    let (mut w, first) = at_the_cap().await;
    let entries = list_entries(&w);
    let n = w.s().writes.len();
    w.opts.faults.crash_after_unprotect = true;
    assert!(matches!(
        w.run().await,
        Err(UpdateError::Crashed(Step::BackingUp))
    ));
    // The unprotect took and nothing after it ran: the journal written
    // before it is all that says it happened.
    assert!(!is_protected(&w, &first));
    assert_eq!(unprotected_first(&w), std::slice::from_ref(&first));
    w.opts.faults = Faults::default();
    let Outcome::Undone(notes) = recover(&w.fake, &w.images, &w.opts).await.unwrap() else {
        panic!()
    };
    assert!(is_protected(&w, &first));
    assert_eq!(list_entries(&w), entries);
    assert!(
        notes
            .iter()
            .any(|n| n.contains(&first) && n.contains("protected again")),
        "{notes:?}"
    );
    assert!(!writes(&w)[n..].iter().any(|c| c.ends_with("/vzdump")));
    assert!(!w.journal());
}

#[tokio::test]
async fn a_protect_again_that_does_not_take_keeps_the_journal() {
    let (w, first) = at_the_cap().await;
    let entries = list_entries(&w);
    w.s().vzdump_fails = true;
    w.s().protect_ignored.insert(first.clone());
    let e = w.run().await.unwrap_err();
    let UpdateError::UndoFailed { undo_error, .. } = &e else {
        panic!("{e}")
    };
    assert!(
        undo_error.contains(&first) && undo_error.contains("does not list it as protected"),
        "{undo_error}"
    );
    assert!(!is_protected(&w, &first));
    assert_eq!(unprotected_first(&w), std::slice::from_ref(&first));
    // Once PVE takes it, recover finishes the job.
    w.s().protect_ignored.clear();
    let Outcome::Undone(_) = recover(&w.fake, &w.images, &w.opts).await.unwrap() else {
        panic!()
    };
    assert!(is_protected(&w, &first));
    assert_eq!(list_entries(&w), entries);
    assert!(!w.journal());
}

#[tokio::test]
async fn a_name_that_now_holds_another_backup_is_not_protected_again() {
    let (mut w, first) = at_the_cap().await;
    w.opts.faults.crash_before_backup = true;
    assert!(matches!(
        w.run().await,
        Err(UpdateError::Crashed(Step::BackingUp))
    ));
    // The backup was pruned and another one took its name.
    {
        let mut s = w.s();
        let b = listed_backup(&mut s, &first);
        b["size"] = json!(b["size"].as_u64().unwrap() + 1);
    }
    w.opts.faults = Faults::default();
    let Outcome::Undone(notes) = recover(&w.fake, &w.images, &w.opts).await.unwrap() else {
        panic!()
    };
    assert!(
        notes
            .iter()
            .any(|n| n.contains(&first) && n.contains("another backup under that name")),
        "{notes:?}"
    );
    assert!(!is_protected(&w, &first));
    assert!(on_list(&w).is_empty());
    assert_eq!(protect_puts(&w), [(content_path(&first), "0".to_string())]);
    assert!(!w.journal());
}

#[tokio::test]
async fn a_backup_that_stops_matching_before_room_is_made_stops_the_update() {
    let (w, first) = at_the_cap().await;
    let n = w.s().writes.len();
    let e = run_after(&w, |s| {
        listed_backup(s, &first)["notes"] = json!("keep: before the big migration");
    })
    .await
    .unwrap_err();
    let UpdateError::Undone { cause, undo } = &e else {
        panic!("{e}")
    };
    assert!(
        cause.contains("making room") && cause.contains("no longer matches"),
        "{cause}"
    );
    // Nothing was sent, and undo has nothing to protect again.
    assert!(writes(&w)[n..].is_empty(), "{:?}", writes(&w));
    assert!(!undo.iter().any(|u| u.contains(&first)), "{undo:?}");
    assert!(is_protected(&w, &first));
    assert_eq!(on_list(&w), [first]);
    assert!(!w.journal());
}

#[tokio::test]
async fn an_owners_unprotect_before_room_is_made_is_never_reversed() {
    // Undo after a failed backup, and recover after a crash.
    for crash in [false, true] {
        let (mut w, first) = at_the_cap().await;
        w.s().vzdump_fails = true;
        w.opts.faults.crash_before_backup = crash;
        let n = w.s().writes.len();
        let out = run_after(&w, |s| {
            listed_backup(s, &first)
                .as_object_mut()
                .unwrap()
                .remove("protected");
        })
        .await;
        let notes = if crash {
            assert!(
                matches!(out, Err(UpdateError::Crashed(Step::BackingUp))),
                "{out:?}"
            );
            assert!(unprotected_first(&w).is_empty());
            w.opts.faults = Faults::default();
            let Outcome::Undone(notes) = recover(&w.fake, &w.images, &w.opts).await.unwrap() else {
                panic!()
            };
            notes
        } else {
            let Err(UpdateError::Undone { undo, .. }) = out else {
                panic!("{out:?}")
            };
            undo
        };
        assert!(!is_protected(&w, &first), "crash {crash}");
        assert!(protect_puts(&w).is_empty(), "crash {crash}");
        assert!(
            !notes
                .iter()
                .any(|u| u.contains(&first) && u.contains("is protected")),
            "crash {crash}: {notes:?}"
        );
        // It is off the list: no later update touches it either.
        assert!(on_list(&w).is_empty(), "crash {crash}");
        assert!(!writes(&w)[n..].iter().any(|c| c.starts_with("PUT")));
        assert!(!w.journal());
    }
}

#[tokio::test]
async fn a_list_from_before_the_stamp_needs_a_ctime_before_its_entry() {
    // (since relative to the backup's ctime, ctime listed, unprotected)
    for (delta, has_ctime, released) in [(-1i64, true, false), (0, true, true), (1, false, false)] {
        let w = world();
        let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
            panic!()
        };
        let first = backup.unwrap();
        rollback(&w.fake, &w.images, &w.opts).await.unwrap();
        let ctime = {
            let mut s = w.s();
            let b = listed_backup(&mut s, &first);
            let c = b["ctime"].as_u64().unwrap();
            if !has_ctime {
                b.as_object_mut().unwrap().remove("ctime");
            }
            c
        };
        let e = &list_entries(&w)[0];
        let since = ctime.checked_add_signed(delta).unwrap();
        std::fs::write(
            protected_path(&w.opts.journal_dir, NODE, T),
            json!([{ "volid": e.volid, "reference": e.reference, "since": since }]).to_string(),
        )
        .unwrap();
        let Outcome::Verified { notes, .. } = w.run().await.unwrap() else {
            panic!()
        };
        let case = format!("since ctime{delta:+}, ctime listed {has_ctime}");
        assert_eq!(is_protected(&w, &first), !released, "{case}");
        assert_eq!(
            notes
                .iter()
                .any(|n| n.contains(&first) && n.contains("not before")),
            !released,
            "{case}: {notes:?}"
        );
    }
}

#[tokio::test]
async fn a_partly_protected_again_room_keeps_only_what_is_left_in_the_journal() {
    // Two of Concord's backups protected at a cap of one: room-making
    // unprotects both.
    let w = world();
    let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
        panic!()
    };
    let first = backup.unwrap();
    rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    w.s().put_ignored = true;
    let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
        panic!()
    };
    let second = backup.unwrap();
    rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    w.s().put_ignored = false;
    assert_eq!(on_list(&w), [first.clone(), second.clone()]);
    let entries = list_entries(&w);
    w.s().max_protected = Some(1);
    w.s().vzdump_fails = true;
    w.s().protect_ignored.insert(second.clone());
    let e = w.run().await.unwrap_err();
    assert!(matches!(&e, UpdateError::UndoFailed { .. }), "{e}");
    assert!(is_protected(&w, &first));
    assert!(!is_protected(&w, &second));
    // The first is settled and out of the journal; only the second waits.
    assert_eq!(unprotected_first(&w), std::slice::from_ref(&second));
    w.s().protect_ignored.clear();
    recover(&w.fake, &w.images, &w.opts).await.unwrap();
    assert!(is_protected(&w, &first) && is_protected(&w, &second));
    let mut got = list_entries(&w);
    got.sort_by(|a, b| a.volid.cmp(&b.volid));
    let mut want = entries;
    want.sort_by(|a, b| a.volid.cmp(&b.volid));
    assert_eq!(got, want);
    assert!(!w.journal());
}

#[tokio::test]
async fn an_unprotect_that_never_arrived_is_not_called_protected_again() {
    let (w, first) = at_the_cap().await;
    w.s().fail = Some((Method::Put, first.clone(), When::Before));
    let e = w.run().await.unwrap_err();
    let UpdateError::Undone { undo, .. } = &e else {
        panic!("{e}")
    };
    assert!(
        undo.iter()
            .any(|u| u.contains(&first) && u.contains("tried to unprotect")),
        "{undo:?}"
    );
    assert!(is_protected(&w, &first));
    assert_eq!(on_list(&w), std::slice::from_ref(&first));
    // The failed unprotect is the only one sent; no protect was needed.
    assert_eq!(protect_puts(&w), [(content_path(&first), "0".to_string())]);
}

#[tokio::test]
async fn a_room_made_backup_that_is_pruned_meanwhile_is_reported_gone_by_undo() {
    let (w, first) = at_the_cap().await;
    // A concurrent prune takes it while vzdump runs, and vzdump fails.
    w.s().vzdump_fails = true;
    w.s().pruned_by_vzdump.insert(first.clone());
    let e = w.run().await.unwrap_err();
    let UpdateError::Undone { undo, .. } = &e else {
        panic!("{e}")
    };
    assert!(
        undo.iter()
            .any(|u| u.contains(&first) && u.contains("no longer on its storage")),
        "{undo:?}"
    );
    // Only the room-making unprotect was sent.
    assert_eq!(protect_puts(&w), [(content_path(&first), "0".to_string())]);
    assert!(on_list(&w).is_empty());
    assert!(!w.journal());
}

#[tokio::test]
async fn a_room_made_backup_that_is_pruned_before_recover_is_reported_gone() {
    let (mut w, first) = at_the_cap().await;
    w.opts.faults.crash_before_backup = true;
    assert!(matches!(
        w.run().await,
        Err(UpdateError::Crashed(Step::BackingUp))
    ));
    assert_eq!(unprotected_first(&w), std::slice::from_ref(&first));
    w.s().backups.retain(|b| b["volid"] != json!(first));
    w.opts.faults = Faults::default();
    let Outcome::Undone(notes) = recover(&w.fake, &w.images, &w.opts).await.unwrap() else {
        panic!()
    };
    assert!(
        notes
            .iter()
            .any(|n| n.contains(&first) && n.contains("no longer on its storage")),
        "{notes:?}"
    );
    assert_eq!(protect_puts(&w), [(content_path(&first), "0".to_string())]);
    assert!(on_list(&w).is_empty());
    assert!(!w.journal());
}

#[tokio::test]
async fn a_second_entry_that_stops_matching_stops_the_update_and_undo_protects_the_first() {
    // Two of Concord's backups protected at a cap of one: room-making
    // unprotects the first, then finds the second changed.
    let w = world();
    let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
        panic!()
    };
    let first = backup.unwrap();
    rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    w.s().put_ignored = true;
    let Outcome::Verified { backup, .. } = w.run().await.unwrap() else {
        panic!()
    };
    let second = backup.unwrap();
    rollback(&w.fake, &w.images, &w.opts).await.unwrap();
    w.s().put_ignored = false;
    w.s().max_protected = Some(1);
    let n = w.s().writes.len();
    let plan = preflight(&w.fake, &w.images, &w.opts).await.unwrap();
    let release = plan.journal.backup.unwrap().release_first;
    assert_eq!(release.len(), 2, "{release:?}");
    assert_eq!(
        release.iter().collect::<BTreeSet<_>>(),
        BTreeSet::from([&first, &second])
    );
    let (a, b) = (release[0].clone(), release[1].clone());
    let e = run_after(&w, |s| {
        listed_backup(s, &b)["notes"] = json!("keep: before the big migration");
    })
    .await
    .unwrap_err();
    let UpdateError::Undone { cause, undo } = &e else {
        panic!("{e}")
    };
    assert!(
        cause.contains("making room") && cause.contains("no longer matches"),
        "{cause}"
    );
    // vzdump was never sent; the first is protected again, the second
    // was never touched.
    assert!(!writes(&w)[n..].iter().any(|c| c.ends_with("/vzdump")));
    assert!(is_protected(&w, &a) && is_protected(&w, &b));
    assert!(
        undo.iter()
            .any(|u| u.contains(&a) && u.contains("protected again")),
        "{undo:?}"
    );
    assert!(!undo.iter().any(|u| u.contains(&b)), "{undo:?}");
    assert_eq!(
        protect_puts(&w)[protect_puts(&w).len() - 2..],
        [
            (content_path(&a), "0".to_string()),
            (content_path(&a), "1".to_string())
        ]
    );
    assert!(!w.journal());
}
