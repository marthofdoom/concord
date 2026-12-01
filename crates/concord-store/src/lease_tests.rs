use super::*;
use std::sync::Arc;

fn grab(s: &Store, holder: &str, purpose: &str, now: u64) -> Acquired {
    s.lease_acquire("h1", 120, holder, purpose, now, 600, 1)
        .unwrap()
}

#[test]
fn a_free_guest_is_granted_and_a_live_lease_refuses_another_holder() {
    let s = Store::in_memory().unwrap();
    let Acquired::Granted(l) = grab(&s, "a/j1", "oci-update", 100) else {
        panic!("not granted")
    };
    assert_eq!((l.acquired, l.expires, l.term), (100, 700, 1));
    match grab(&s, "b/j2", "migration", 200) {
        Acquired::Held(h) => {
            assert_eq!(h.holder, "a/j1");
            assert_eq!(h.purpose, "oci-update");
            assert_eq!(h.expires, 700);
        }
        other => panic!("{other:?}"),
    }
    // The refused ask changed nothing.
    assert_eq!(s.lease("h1", 120).unwrap().unwrap().holder, "a/j1");
    // Another guest is free.
    assert!(matches!(
        s.lease_acquire("h1", 121, "b/j2", "migration", 200, 600, 1)
            .unwrap(),
        Acquired::Granted(_)
    ));
}

#[test]
fn two_acquirers_at_once_one_wins() {
    let s = Arc::new(Store::in_memory().unwrap());
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let s = s.clone();
            std::thread::spawn(move || {
                s.lease_acquire("h1", 120, &format!("i/j{i}"), "backup", 100, 600, 1)
                    .unwrap()
            })
        })
        .collect();
    let won = threads
        .into_iter()
        .map(|t| t.join().unwrap())
        .filter(|a| matches!(a, Acquired::Granted(_)))
        .count();
    assert_eq!(won, 1);
    assert_eq!(s.leases().unwrap().len(), 1);
}

#[test]
fn an_expired_lease_is_reclaimable_and_expiry_is_exact() {
    let s = Store::in_memory().unwrap();
    grab(&s, "a/j1", "oci-update", 100);
    // Still live one second before it runs out; not at the second it does.
    assert!(matches!(grab(&s, "b/j2", "backup", 699), Acquired::Held(_)));
    let Acquired::Granted(l) = grab(&s, "b/j2", "backup", 700) else {
        panic!("not reclaimed")
    };
    assert_eq!((l.holder.as_str(), l.purpose.as_str()), ("b/j2", "backup"));
    assert_eq!(s.leases().unwrap().len(), 1);
    // The earlier holder lost it: its renew and release do nothing.
    assert!(!s.lease_renew("h1", 120, "a/j1", 710, 600).unwrap());
    assert!(!s.lease_release("h1", 120, "a/j1").unwrap());
    assert_eq!(s.lease("h1", 120).unwrap().unwrap().holder, "b/j2");
}

#[test]
fn renew_extends_only_the_holders_lease() {
    let s = Store::in_memory().unwrap();
    grab(&s, "a/j1", "oci-update", 100);
    assert!(s.lease_renew("h1", 120, "a/j1", 500, 600).unwrap());
    assert_eq!(s.lease("h1", 120).unwrap().unwrap().expires, 1100);
    assert!(!s.lease_renew("h1", 120, "b/j2", 500, 600).unwrap());
    assert!(!s.lease_renew("h1", 999, "a/j1", 500, 600).unwrap());
    assert_eq!(s.lease("h1", 120).unwrap().unwrap().expires, 1100);
    // The same holder asking again renews, and keeps the guest.
    assert!(matches!(
        grab(&s, "a/j1", "oci-update", 600),
        Acquired::Granted(_)
    ));
}

#[test]
fn release_frees_the_guest_for_anyone() {
    let s = Store::in_memory().unwrap();
    grab(&s, "a/j1", "oci-update", 100);
    assert!(!s.lease_release("h1", 120, "b/j2").unwrap());
    assert!(s.lease_release("h1", 120, "a/j1").unwrap());
    assert!(!s.lease_release("h1", 120, "a/j1").unwrap());
    assert!(matches!(
        grab(&s, "b/j2", "migration", 101),
        Acquired::Granted(_)
    ));
}

#[test]
fn break_removes_any_lease_and_says_what_it_was() {
    let s = Store::in_memory().unwrap();
    assert_eq!(s.lease_break("h1", 120).unwrap(), None);
    grab(&s, "a/j1", "oci-update", 100);
    let was = s.lease_break("h1", 120).unwrap().unwrap();
    assert_eq!(was.holder, "a/j1");
    assert_eq!(s.lease("h1", 120).unwrap(), None);
}

#[test]
fn a_term_never_goes_backwards() {
    let s = Store::in_memory().unwrap();
    s.lease_acquire("h1", 120, "a/j1", "backup", 100, 600, 5)
        .unwrap();
    // Even over an expired lease: the older term is fenced out.
    let e = s.lease_acquire("h1", 120, "b/j2", "backup", 900, 600, 4);
    assert!(matches!(e, Err(StoreError::Invalid(_))), "{e:?}");
    assert!(matches!(
        s.lease_acquire("h1", 120, "b/j2", "backup", 900, 600, 6)
            .unwrap(),
        Acquired::Granted(l) if l.term == 6
    ));
}

#[test]
fn leases_survive_a_reopen_and_list_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concord.db");
    let s = Store::open(&path).unwrap();
    s.lease_acquire("h2", 5, "a/j1", "backup", 100, 600, 1)
        .unwrap();
    s.lease_acquire("h1", 7, "a/j2", "balance", 100, 600, 1)
        .unwrap();
    drop(s);
    let s = Store::open(&path).unwrap();
    let all = s.leases().unwrap();
    assert_eq!(
        all.iter()
            .map(|l| (l.host.as_str(), l.vmid))
            .collect::<Vec<_>>(),
        [("h1", 7), ("h2", 5)]
    );
}

#[test]
fn a_term_survives_release_and_break() {
    let s = Store::in_memory().unwrap();
    s.lease_acquire("h1", 120, "a/j1", "backup", 100, 600, 6)
        .unwrap();
    assert!(s.lease_release("h1", 120, "a/j1").unwrap());
    // The guest is free and unlisted, but its term is remembered.
    assert_eq!(s.lease("h1", 120).unwrap(), None);
    assert!(s.leases().unwrap().is_empty());
    assert_eq!(s.lease_term("h1", 120).unwrap(), Some(6));
    let e = s.lease_acquire("h1", 120, "b/j2", "backup", 101, 600, 5);
    assert!(matches!(e, Err(StoreError::Invalid(_))), "{e:?}");
    // The same or a newer term takes it.
    assert!(matches!(
        s.lease_acquire("h1", 120, "b/j2", "backup", 101, 600, 6)
            .unwrap(),
        Acquired::Granted(_)
    ));
    // Break keeps it too, and says what it removed (nothing, the second time).
    assert!(s.lease_break("h1", 120).unwrap().is_some());
    assert_eq!(s.lease_break("h1", 120).unwrap(), None);
    assert_eq!(s.lease_term("h1", 120).unwrap(), Some(6));
    assert!(matches!(
        s.lease_acquire("h1", 120, "c/j3", "backup", 102, 600, 4),
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(s.lease_term("h1", 999).unwrap(), None);
}

/// The transaction is what keeps two connections apart; one `Store` would
/// only exercise its own mutex.
#[test]
fn separate_connections_on_one_file_one_wins() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concord.db");
    let stores: Vec<_> = (0..6).map(|_| Store::open(&path).unwrap()).collect();
    let barrier = Arc::new(std::sync::Barrier::new(stores.len()));
    let threads: Vec<_> = stores
        .into_iter()
        .enumerate()
        .map(|(i, s)| {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                s.lease_acquire("h1", 120, &format!("i/j{i}"), "backup", 100, 600, 1)
                    .unwrap()
            })
        })
        .collect();
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    let won = results
        .iter()
        .filter(|a| matches!(a, Acquired::Granted(_)))
        .count();
    assert_eq!(won, 1, "{results:?}");
    let winner = results
        .iter()
        .find_map(|a| match a {
            Acquired::Granted(l) => Some(l.holder.clone()),
            _ => None,
        })
        .unwrap();
    for r in &results {
        if let Acquired::Held(l) = r {
            assert_eq!(l.holder, winner);
        }
    }
    assert_eq!(Store::open(&path).unwrap().leases().unwrap().len(), 1);
}
