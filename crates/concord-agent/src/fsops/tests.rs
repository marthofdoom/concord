use std::collections::BTreeMap;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use concord_core::agent::{MountRef, SnapshotRequest};
use tower::ServiceExt;

use super::*;
use crate::auth::{hash_token, Auth};
use crate::guest::Host;
use crate::http::{router, test_peer, App};
use crate::store::{AgentError, Store};

const CP: &str = "/usr/bin/cp";

/// A guest whose config and status the test controls.
#[derive(Clone, Default)]
struct FakeHost(
    Arc<Mutex<BTreeMap<u32, (String, String)>>>,
    Arc<Mutex<Extra>>,
);

/// PVE's config locks and directory mappings, and a start that someone
/// attempts at the `start_at` status read after `arm_start`.
#[derive(Default)]
struct Extra {
    maps: String,
    locks: BTreeMap<u32, String>,
    log: Vec<String>,
    calls: usize,
    /// (status read that triggers it, whether it forces past the lock)
    start_at: Option<(usize, bool)>,
    /// Bumped by every config write the fake models.
    writes: BTreeMap<u32, u64>,
    virtiofsd: Vec<String>,
}

impl FakeHost {
    fn arm_start(&self, at: usize, skiplock: bool) {
        let mut x = self.1.lock().unwrap();
        x.calls = 0;
        x.start_at = Some((at, skiplock));
    }
    fn x(&self) -> std::sync::MutexGuard<'_, Extra> {
        self.1.lock().unwrap()
    }
}

impl FakeHost {
    fn set(&self, vmid: u32, conf: &str, status: &str) {
        self.0
            .lock()
            .unwrap()
            .insert(vmid, (conf.into(), status.into()));
    }
}

impl Host for FakeHost {
    fn config(&self, vmid: u32) -> Result<String, String> {
        self.0
            .lock()
            .unwrap()
            .get(&vmid)
            .map(|g| g.0.clone())
            .ok_or_else(|| format!("no guest {vmid}"))
    }
    fn status(&self, vmid: u32) -> Result<String, String> {
        let mut x = self.1.lock().unwrap();
        x.calls += 1;
        if let Some((at, skip)) = x.start_at {
            if x.calls == at {
                x.start_at = None;
                if x.locks.contains_key(&vmid) && !skip {
                    x.log.push(format!("start {vmid} refused: locked"));
                } else if let Some(g) = self.0.lock().unwrap().get_mut(&vmid) {
                    x.log.push(format!("start {vmid}"));
                    g.1 = "running".into();
                }
            }
        }
        drop(x);
        self.0
            .lock()
            .unwrap()
            .get(&vmid)
            .map(|g| g.1.clone())
            .ok_or_else(|| format!("no guest {vmid}"))
    }
    fn all_configs(&self) -> Result<Vec<(u32, String)>, String> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|(v, g)| (*v, g.0.clone()))
            .collect())
    }
    fn dir_mappings(&self) -> Result<String, String> {
        Ok(self.x().maps.clone())
    }
    fn set_lock(&self, vmid: u32, lock: &str) -> Result<(), String> {
        let mut x = self.x();
        if let Some(l) = x.locks.get(&vmid) {
            return Err(format!("CT is locked ({l})"));
        }
        x.locks.insert(vmid, lock.into());
        *x.writes.entry(vmid).or_default() += 1;
        x.log.push(format!("lock {vmid} {lock}"));
        Ok(())
    }
    fn remove_lock(&self, vmid: u32, lock: &str) -> Result<(), String> {
        let mut x = self.x();
        match x.locks.get(&vmid) {
            None => Ok(()),
            Some(l) if l == lock => {
                x.locks.remove(&vmid);
                *x.writes.entry(vmid).or_default() += 1;
                x.log.push(format!("unlock {vmid} {lock}"));
                Ok(())
            }
            Some(l) => Err(format!("found lock '{l}'")),
        }
    }
    fn config_stamp(&self, vmid: u32) -> Result<String, String> {
        use sha2::{Digest, Sha256};
        let conf = self.config(vmid)?;
        let x = self.x();
        let s = format!("{conf}|{:?}|{:?}", x.locks.get(&vmid), x.writes.get(&vmid));
        Ok(format!("{:x}", Sha256::digest(s.as_bytes())))
    }
    fn virtiofsd_dirs(&self) -> Result<Vec<String>, String> {
        Ok(self.x().virtiofsd.clone())
    }
}

/// A tree with the awkward cases: hardlinks, a sparse file, a symlink that
/// points outside, a fifo, setuid/sticky modes, an empty dir, a non-UTF-8
/// name, and a user xattr where the filesystem takes one.
fn odd_tree(root: &Path) -> bool {
    fs::create_dir_all(root.join("sub/empty")).unwrap();
    fs::write(root.join("a.conf"), "key = 1\n").unwrap();
    fs::hard_link(root.join("a.conf"), root.join("sub/a-link.conf")).unwrap();
    let f = File::create(root.join("sparse.img")).unwrap();
    f.set_len(16 << 20).unwrap();
    drop(f);
    symlink("/etc/passwd", root.join("escape")).unwrap();
    symlink("a.conf", root.join("rel-link")).unwrap();
    let fifo = cstr(&root.join("fifo")).unwrap();
    // SAFETY: a valid path; mkfifo only creates the node.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o640) }, 0);
    let s = root.join("suid");
    fs::write(&s, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&s, fs::Permissions::from_mode(0o4751)).unwrap();
    fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o1770)).unwrap();
    fs::write(root.join(OsStr::from_bytes(b"bad-\xff-name")), "x").unwrap();
    let c = cstr(&root.join("a.conf")).unwrap();
    let (n, v) = (CString::new("user.concord").unwrap(), b"kept");
    // SAFETY: valid name and value buffers.
    unsafe { libc::setxattr(c.as_ptr(), n.as_ptr(), v.as_ptr().cast(), v.len(), 0) == 0 }
}

#[test]
fn copy_keeps_everything_and_is_verified() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("conf");
    let xattr = odd_tree(&src);
    let dst = t.path().join("copy");
    let m = copy_verified(Path::new(CP), &src, &dst).unwrap();
    assert_eq!(m, manifest(&dst).unwrap());
    let a = fs::symlink_metadata(dst.join("a.conf")).unwrap();
    let b = fs::symlink_metadata(dst.join("sub/a-link.conf")).unwrap();
    assert_eq!(a.ino(), b.ino(), "hardlink kept");
    let sp = fs::metadata(dst.join("sparse.img")).unwrap();
    assert_eq!(sp.len(), 16 << 20);
    assert!(
        sp.blocks() * 512 < 1 << 20,
        "holes kept: {} blocks",
        sp.blocks()
    );
    assert_eq!(
        fs::read_link(dst.join("escape")).unwrap(),
        Path::new("/etc/passwd")
    );
    assert_eq!(
        fs::symlink_metadata(dst.join("suid")).unwrap().mode() & 0o7777,
        0o4751
    );
    assert_eq!(
        fs::symlink_metadata(dst.join("sub")).unwrap().mode() & 0o7777,
        0o1770
    );
    let entry = m.entries.iter().find(|e| e.path == hex(b"a.conf")).unwrap();
    assert_eq!(entry.xattrs.len(), usize::from(xattr), "{entry:?}");
    // Two names, one inode: the second refers to the first, hashed once.
    let link = m
        .entries
        .iter()
        .find(|e| e.path == hex(b"sub/a-link.conf"))
        .unwrap();
    assert_eq!(link.link.as_deref(), Some(hex(b"a.conf").as_str()));
    assert_eq!(m.bytes(), 8 + (16 << 20) + 10 + 1);
}

#[test]
fn a_copy_that_loses_something_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("conf");
    odd_tree(&src);
    // A cp that drops the modes: the manifest compare must catch it.
    let fake = t.path().join("badcp");
    fs::write(
        &fake,
        "#!/bin/sh\nfor a; do s=$d; d=$a; done\ncp -R --no-target-directory \"$s\" \"$d\"\n",
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let e = copy_verified(&fake, &src, &t.path().join("copy")).unwrap_err();
    assert!(e.contains("does not match"), "{e}");
}

#[test]
fn bind_paths_are_refused_unless_plain_real_directories() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let store = base.join("store");
    let real = base.join("real");
    fs::create_dir_all(real.join("inner")).unwrap();
    fs::create_dir_all(&store).unwrap();
    symlink(&real, base.join("via-link")).unwrap();
    fs::write(base.join("file"), "").unwrap();
    let ok = real.display().to_string();
    assert_eq!(check_bind_dir(&ok, &store).unwrap(), real);
    // PVE keeps the source as typed: a trailing slash is the same directory.
    for typed in [format!("{ok}/"), format!("{ok}///")] {
        assert_eq!(check_bind_dir(&typed, &store).unwrap(), real, "{typed}");
    }
    let b = base.display();
    for sys in [
        "/etc/app",
        "/usr/local/share/x",
        "/var/lib/pve-cluster",
        "/var/lib/vz/dump",
    ] {
        let e = check_bind_dir(sys, &store).unwrap_err();
        assert!(e.contains("system path"), "{sys}: {e}");
    }
    for bad in [
        "relative/path".to_string(),
        format!("{b}/real/../real"),
        format!("{b}/./real"),
        format!("{b}//real"),
        format!("{b}//real/"),
        format!("{b}/real/../real/"),
        format!("{b}/./real/"),
        format!("{b}/via-link"),
        format!("{b}/via-link/"),
        format!("{b}/file/"),
        format!("{b}/store/"),
        "/etc/".into(),
        "//".into(),
        "relative/path/".into(),
        format!("{b}/via-link/inner"),
        format!("{b}/file"),
        format!("{b}/missing"),
        format!("{b}/store"),
        format!("{b}/store/x"),
        b.to_string(),
        "/".into(),
        "/etc".into(),
        "/etc/pve/lxc".into(),
        "/proc/1".into(),
        "/dev/shm".into(),
    ] {
        assert!(check_bind_dir(&bad, &store).is_err(), "{bad} accepted");
    }
}

fn store_with(host: &FakeHost, root: &Path) -> Store {
    Store::new(root.into(), CP.into(), 0, Box::new(host.clone()))
}

#[test]
fn snapshot_restore_delete_round_trip() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let bind = base.join("binds/app");
    odd_tree(&bind);
    let bulk = base.join("binds/media");
    fs::create_dir_all(&bulk).unwrap();
    let host = FakeHost::default();
    let conf = format!(
        "rootfs: local:181/vm-181-disk-0.raw,size=4G\nmp0: {},mp=/etc/app\nmp1: {},mp=/media\n",
        bind.display(),
        bulk.display()
    );
    host.set(181, &conf, "running");
    let s = store_with(&host, &base.join("store"));
    let req = SnapshotRequest {
        id: "upd-1".into(),
        mounts: vec![MountRef {
            index: 0,
            source: bind.display().to_string(),
        }],
    };
    assert!(matches!(
        s.snapshot(181, &req),
        Err(AgentError::Conflict(_))
    ));
    host.set(181, &conf, "stopped");
    let snap = s.snapshot(181, &req).unwrap();
    assert_eq!(
        snap.mounts[0].entries,
        manifest(&bind).unwrap().entries.len() as u64
    );
    // Asked again: the same snapshot, not a second copy.
    assert_eq!(s.snapshot(181, &req).unwrap(), snap);
    let mut other = req.clone();
    other.mounts[0].index = 1;
    assert!(matches!(
        s.snapshot(181, &other),
        Err(AgentError::Conflict(_))
    ));

    // The new image rewrites the config while it runs.
    let before = manifest(&bind).unwrap();
    fs::write(bind.join("a.conf"), "key = 2, migrated\n").unwrap();
    fs::write(bind.join("new-file"), "v2").unwrap();
    host.set(181, &conf, "running");
    assert!(matches!(
        s.restore(181, "upd-1"),
        Err(AgentError::Conflict(_))
    ));
    host.set(181, &conf, "stopped");
    let r = s.restore(181, "upd-1").unwrap();
    assert_eq!(manifest(&bind).unwrap(), before, "bind back as it was");
    assert_eq!(r.replaced.len(), 1);
    let kept = Path::new(&r.replaced[0]);
    assert_eq!(fs::read_to_string(kept.join("new-file")).unwrap(), "v2");
    // A second restore is harmless and keeps both replaced copies.
    let r2 = s.restore(181, "upd-1").unwrap();
    assert_eq!((r2.replaced.len(), r2.restores), (2, 2));
    assert_eq!(manifest(&bind).unwrap(), before);

    let listed = s.list(181, &[0]).unwrap();
    assert_eq!(listed.snapshots.len(), 1);
    assert_eq!(listed.binds[0].bytes, Some(before.bytes()));
    assert_eq!(listed.binds[1].bytes, None, "bulk binds are not walked");

    s.delete(181, "upd-1").unwrap();
    assert!(!kept.exists());
    assert!(!base.join("store/snapshots/181").exists());
    assert!(matches!(
        s.delete(181, "upd-1"),
        Err(AgentError::NotFound(_))
    ));
    assert_eq!(manifest(&bind).unwrap(), before);
}

#[test]
fn snapshots_refuse_what_the_config_does_not_say() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let bind = base.join("app");
    fs::create_dir_all(&bind).unwrap();
    symlink(&bind, base.join("link")).unwrap();
    let host = FakeHost::default();
    let conf = format!(
        "mp0: {},mp=/a\nmp1: {}/link,mp=/b\nmp2: local-lvm:vm-181-disk-1,mp=/c\n",
        bind.display(),
        base.display()
    );
    host.set(181, &conf, "stopped");
    let s = store_with(&host, &base.join("store"));
    let snap = |index: u16, source: String| {
        s.snapshot(
            181,
            &SnapshotRequest {
                id: "x".into(),
                mounts: vec![MountRef { index, source }],
            },
        )
    };
    // A path the caller made up, even a real directory, is never used.
    let e = snap(0, base.join("store").display().to_string()).unwrap_err();
    assert!(matches!(e, AgentError::Conflict(_)), "{e:?}");
    let e = snap(1, format!("{}/link", base.display())).unwrap_err();
    assert!(
        matches!(e, AgentError::Refused(ref m) if m.contains("symlink")),
        "{e:?}"
    );
    let e = snap(2, "local-lvm:vm-181-disk-1".into()).unwrap_err();
    assert!(matches!(e, AgentError::Refused(_)), "{e:?}");
    let e = snap(7, "/x".into()).unwrap_err();
    assert!(matches!(e, AgentError::Refused(_)), "{e:?}");
    assert!(matches!(s.list(999, &[]), Err(AgentError::NotFound(_))));
    // mp1 reaches mp0 through a symlink: the same tree twice in one guest.
    let e = snap(0, bind.display().to_string()).unwrap_err();
    assert!(
        matches!(e, AgentError::Refused(ref m) if m.contains("guest 181 (mp1")),
        "{e:?}"
    );
    let bad_id = SnapshotRequest {
        id: "../x".into(),
        mounts: vec![MountRef {
            index: 0,
            source: bind.display().to_string(),
        }],
    };
    assert!(matches!(
        s.snapshot(181, &bad_id),
        Err(AgentError::BadRequest(_))
    ));
    assert!(matches!(s.list(5, &[]), Err(AgentError::BadRequest(_))));
}

#[test]
fn no_room_means_no_copy() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let bind = base.join("app");
    fs::create_dir_all(&bind).unwrap();
    fs::write(bind.join("f"), "x").unwrap();
    let host = FakeHost::default();
    host.set(181, &format!("mp0: {},mp=/a\n", bind.display()), "stopped");
    let s = Store::new(base.join("store"), CP.into(), u64::MAX / 2, Box::new(host));
    let req = SnapshotRequest {
        id: "x".into(),
        mounts: vec![MountRef {
            index: 0,
            source: bind.display().to_string(),
        }],
    };
    assert!(matches!(s.snapshot(181, &req), Err(AgentError::NoSpace(_))));
    assert!(!base.join("store/snapshots/181/x").exists());
}

#[tokio::test]
async fn the_api_wants_the_token() {
    let t = tempfile::tempdir().unwrap();
    let host = FakeHost::default();
    host.set(181, "", "stopped");
    let app = router(App {
        store: Arc::new(store_with(&host, t.path())),
        auth: Arc::new(Auth::new(hash_token("tok"))),
        facts: Arc::new(crate::hostfacts::HostFactsSource::new(Vec::new())),
        moves: None,
    });
    let call = |uri: &str, auth: Option<&str>| {
        let mut r = Request::get(uri);
        if let Some(a) = auth {
            r = r.header("authorization", a);
        }
        let mut r = r.body(Body::empty()).unwrap();
        test_peer(&mut r, "192.0.2.9");
        app.clone().oneshot(r)
    };
    assert_eq!(
        call("/v1/health", None).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        call("/v1/binds/181", None).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call("/v1/binds/181", Some("Bearer tok"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    for _ in 1..crate::auth::MAX_FAILURES {
        call("/v1/binds/181", Some("Bearer nope")).await.unwrap();
    }
    assert_eq!(
        call("/v1/binds/181", Some("Bearer tok"))
            .await
            .unwrap()
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// A guest 181 with one configuration bind, `base/binds/app`, stopped.
fn one_bind(base: &Path) -> (FakeHost, PathBuf, String, SnapshotRequest) {
    let bind = base.join("binds/app");
    fs::create_dir_all(bind.join("sub")).unwrap();
    fs::write(bind.join("a.conf"), "v1").unwrap();
    let host = FakeHost::default();
    let conf = format!("mp0: {},mp=/etc/app\n", bind.display());
    host.set(181, &conf, "stopped");
    let req = SnapshotRequest {
        id: "upd-1".into(),
        mounts: vec![MountRef {
            index: 0,
            source: bind.display().to_string(),
        }],
    };
    (host, bind, conf, req)
}

#[test]
fn shared_or_nested_binds_are_refused_however_they_are_spelled() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, bind, conf, req) = one_bind(&base);
    symlink(base.join("binds"), base.join("link")).unwrap();
    let s = store_with(&host, &base.join("store"));
    let (b, l) = (bind.display(), base.join("link").display().to_string());
    let others = [
        format!("lxc.mount.entry: {b} srv/app none bind,create=dir 0 0\n"),
        format!("mp0: {l}/app/sub,mp=/x\n"),
        format!("mp0: {l}/app/not-yet,mp=/x\n"),
        format!(
            "arch: amd64\n[snap1]\nmp0: {},mp=/x\n",
            base.join("binds").display()
        ),
        format!("[pve:pending]\nmp3: {b},mp=/x\n"),
        "lxc.mount.fstab: /etc/ct.fstab\n".to_string(),
        format!("args: -virtfs local,path={l},mount_tag=t,security_model=none\n"),
    ];
    for o in &others {
        host.set(182, o, "running");
        let e = s.snapshot(181, &req).unwrap_err();
        assert!(
            matches!(&e, AgentError::Refused(m) if m.contains("guest 182")),
            "{o}: {e:?}"
        );
    }
    // A sibling whose name only starts the same is not shared.
    host.set(182, &format!("mp0: {b}lication,mp=/x\n"), "running");
    host.x().maps = format!("dir: d\n\tmap node=n,path={l}/app\n");
    let e = s.snapshot(181, &req).unwrap_err();
    assert!(
        matches!(&e, AgentError::Refused(m) if m.contains("virtiofs")),
        "{e:?}"
    );
    host.x().maps.clear();
    // Nested within the guest itself; its own snapshot section is fine.
    host.set(181, &format!("{conf}mp1: {b}/sub,mp=/sub\n"), "stopped");
    let e = s.snapshot(181, &req).unwrap_err();
    assert!(
        matches!(&e, AgentError::Refused(m) if m.contains("guest 181")),
        "{e:?}"
    );
    host.set(181, &format!("{conf}[snap]\n{conf}"), "stopped");
    s.snapshot(181, &req).unwrap();
}

#[test]
fn delete_keeps_a_replaced_copy_that_a_guest_reaches() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, _bind, _conf, req) = one_bind(&base);
    let s = store_with(&host, &base.join("store"));
    s.snapshot(181, &req).unwrap();
    let r = s.restore(181, "upd-1").unwrap();
    let kept = PathBuf::from(&r.replaced[0]);
    host.set(
        182,
        &format!("lxc.mount.entry: {} x none bind 0 0\n", kept.display()),
        "running",
    );
    let e = s.delete(181, "upd-1").unwrap_err();
    assert!(
        matches!(&e, AgentError::Conflict(m) if m.contains("guest 182")),
        "{e:?}"
    );
    assert!(kept.exists());
    host.set(182, "arch: amd64\n", "running");
    s.delete(181, "upd-1").unwrap();
    assert!(!kept.exists());
}

#[test]
fn copies_and_restores_hold_the_pve_lock() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, bind, conf, req) = one_bind(&base);
    let s = store_with(&host, &base.join("store"));
    // Someone tries to start the guest while it is copied, then restored.
    host.arm_start(2, false);
    s.snapshot(181, &req).unwrap();
    fs::write(bind.join("a.conf"), "v2").unwrap();
    host.arm_start(2, false);
    s.restore(181, "upd-1").unwrap();
    assert_eq!(
        host.x().log,
        [
            "lock 181 backup",
            "start 181 refused: locked",
            "unlock 181 backup",
            "lock 181 rollback",
            "start 181 refused: locked",
            "unlock 181 rollback"
        ]
    );
    assert_eq!(host.status(181).unwrap(), "stopped");
    assert_eq!(fs::read_to_string(bind.join("a.conf")).unwrap(), "v1");
    // A start forced past the lock is reported with what it may be using.
    host.arm_start(2, true);
    let e = s.restore(181, "upd-1").unwrap_err();
    assert!(
        matches!(&e, AgentError::Conflict(m) if m.contains("concord-replaced")),
        "{e:?}"
    );
    assert!(host.x().locks.is_empty());
    // Another lock (a migration, a backup) means hands off.
    host.set(181, &conf, "stopped");
    host.x().locks.insert(181, "migrate".into());
    let e = s.restore(181, "upd-1").unwrap_err();
    assert!(
        matches!(&e, AgentError::Conflict(m) if m.contains("cannot be locked")),
        "{e:?}"
    );
    assert_eq!(host.x().locks[&181], "migrate");
}

#[test]
fn a_lock_left_by_a_crash_is_cleared_at_start() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, _bind, _conf, req) = one_bind(&base);
    let store = base.join("store");
    let rec = store.join("snapshots/181/.pve-lock");
    let stamp = |vmid| host.config_stamp(vmid).unwrap();
    let record = |rec: &Path, text: String| {
        fs::create_dir_all(rec.parent().unwrap()).unwrap();
        fs::write(rec, text).unwrap();
    };
    // What the agent leaves when it stops while holding the lock.
    let left = |vmid: u32, lock: &str, rec: &Path| {
        host.set_lock(vmid, lock).unwrap();
        record(rec, format!("{lock}\nset {}\n", stamp(vmid)));
    };
    left(181, "rollback", &rec);
    let s = store_with(&host, &store);
    s.recover_locks();
    assert!(host.x().locks.is_empty());
    assert!(!rec.exists());
    // Left again, and found by the next operation instead.
    left(181, "backup", &rec);
    s.snapshot(181, &req).unwrap();
    assert!(host.x().locks.is_empty());
    // The operator ran `pct unlock` and vzdump took the same `backup` lock:
    // the config was written since, so the lock is not the agent's.
    left(181, "backup", &rec);
    host.remove_lock(181, "backup").unwrap();
    host.set_lock(181, "backup").unwrap();
    s.recover_locks();
    assert_eq!(host.x().locks[&181], "backup");
    assert!(!rec.exists());
    host.x().locks.clear();
    // Stopped before the set: nothing to clear.
    record(&rec, format!("backup\npre {}\n", stamp(181)));
    s.recover_locks();
    assert!(!rec.exists());
    assert!(host.x().locks.is_empty());
    // Stopped between the set and its record: ambiguous, so left in place.
    record(&rec, format!("backup\npre {}\n", stamp(181)));
    host.set_lock(181, "backup").unwrap();
    s.recover_locks();
    assert_eq!(host.x().locks[&181], "backup");
    host.x().locks.clear();
    // A record without a stamp is never trusted.
    record(&rec, "backup".into());
    host.set_lock(181, "backup").unwrap();
    s.recover_locks();
    assert_eq!(host.x().locks[&181], "backup");
    host.x().locks.clear();
    // Someone else's lock is not ours to clear.
    let rec2 = store.join("snapshots/182/.pve-lock");
    host.set(182, "arch: amd64\n", "stopped");
    host.x().locks.insert(182, "migrate".into());
    record(&rec2, format!("rollback\nset {}\n", stamp(182)));
    s.recover_locks();
    assert_eq!(host.x().locks[&182], "migrate");
    assert!(rec2.exists());
    // The guest is destroyed: its record goes, and asking about it is 404.
    let rec3 = store.join("snapshots/183/.pve-lock");
    record(&rec3, "rollback\nset x\n".into());
    s.recover_locks();
    assert!(!rec3.exists());
    let mut r = req.clone();
    r.id = "upd-2".into();
    assert!(matches!(s.snapshot(183, &r), Err(AgentError::NotFound(_))));
    assert!(matches!(
        s.restore(183, "upd-1"),
        Err(AgentError::NotFound(_))
    ));
}

#[test]
fn a_directory_a_running_virtiofsd_shares_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, _bind, _conf, req) = one_bind(&base);
    let s = store_with(&host, &base.join("store"));
    host.x().virtiofsd = vec![base.join("binds").display().to_string()];
    let e = s.snapshot(181, &req).unwrap_err();
    assert!(
        matches!(&e, AgentError::Refused(m) if m.contains("virtiofsd")),
        "{e:?}"
    );
    host.x().virtiofsd = vec![base.join("elsewhere").display().to_string()];
    s.snapshot(181, &req).unwrap();
}

/// PVE keeps `mpN` sources as typed, so `/x/` and `/x` both occur. Every
/// spelling of the guest's own bind, of the caller's request and of another
/// guest's reach must be the same directory to the agent.
#[test]
fn a_trailing_slash_is_the_same_bind_everywhere() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, bind, _conf, mut req) = one_bind(&base);
    let s = store_with(&host, &base.join("store"));
    let b = bind.display().to_string();
    let slashed = format!("{b}/");
    // The config says `/x/`, the caller `/x`, then the other way round.
    let conf = format!("mp0: {slashed},mp=/etc/app\n");
    host.set(181, &conf, "stopped");
    let listed = s.list(181, &[0]).unwrap();
    assert_eq!(listed.binds[0].refusal, None);
    assert!(listed.binds[0].bytes.is_some());
    let snap = s.snapshot(181, &req).unwrap();
    assert_eq!(snap.mounts[0].source, b, "recorded in one spelling");
    // A retry in the other spelling is the same snapshot, not a conflict.
    let mut retry = req.clone();
    retry.mounts[0].source = slashed.clone();
    assert_eq!(s.snapshot(181, &retry).unwrap(), snap);
    fs::write(bind.join("a.conf"), "v2").unwrap();
    // The config is edited to drop the slash between copy and restore.
    host.set(181, &format!("mp0: {b},mp=/etc/app\n"), "stopped");
    let r = s.restore(181, "upd-1").unwrap();
    assert_eq!(fs::read_to_string(bind.join("a.conf")).unwrap(), "v1");
    s.delete(181, "upd-1").unwrap();
    assert!(!Path::new(&r.replaced[0]).exists());

    req.id = "upd-2".into();
    req.mounts[0].source = slashed.clone();
    let snap = s.snapshot(181, &req).unwrap();
    assert_eq!(snap.mounts[0].source, b);
    s.delete(181, "upd-2").unwrap();
    // A different directory is still a different directory.
    req.id = "upd-3".into();
    req.mounts[0].source = format!("{b}lication/");
    assert!(matches!(
        s.snapshot(181, &req),
        Err(AgentError::Conflict(_))
    ));
}

#[test]
fn sharing_is_seen_whichever_side_has_the_slash() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, bind, _conf, req) = one_bind(&base);
    let s = store_with(&host, &base.join("store"));
    let b = bind.display().to_string();
    let parent = base.join("binds").display().to_string();
    for own in [b.clone(), format!("{b}/")] {
        host.set(181, &format!("mp0: {own},mp=/etc/app\n"), "stopped");
        let others = [
            format!("mp0: {b}/,mp=/x\n"),
            format!("mp0: {b},mp=/x\n"),
            format!("mp0: {b}//,mp=/x\n"),
            format!("mp0: {b}/sub/,mp=/x\n"),
            format!("mp0: {parent}/,mp=/x\n"),
            format!("arch: amd64\n[snap1]\nmp0: {b}/,mp=/x\n"),
            format!("[pve:pending]\nmp3: {b}/,mp=/x\n"),
            format!("lxc.mount.entry: {b}/ srv/app none bind,create=dir 0 0\n"),
            format!("args: -virtfs local,path={b}/,mount_tag=t,security_model=none\n"),
        ];
        for o in &others {
            host.set(182, o, "running");
            let e = s.snapshot(181, &req).unwrap_err();
            assert!(
                matches!(&e, AgentError::Refused(m) if m.contains("guest 182")),
                "own {own}, other {o}: {e:?}"
            );
        }
        host.set(182, "arch: amd64\n", "running");
        host.x().maps = format!("dir: d\n\tmap node=n,path={b}/\n");
        let e = s.snapshot(181, &req).unwrap_err();
        assert!(
            matches!(&e, AgentError::Refused(m) if m.contains("virtiofs")),
            "own {own}: {e:?}"
        );
        host.x().maps.clear();
        host.x().virtiofsd = vec![format!("{b}/")];
        let e = s.snapshot(181, &req).unwrap_err();
        assert!(
            matches!(&e, AgentError::Refused(m) if m.contains("virtiofsd")),
            "own {own}: {e:?}"
        );
        host.x().virtiofsd.clear();
        // Nested within the guest itself, spelled with a slash.
        host.set(
            181,
            &format!("mp0: {own},mp=/etc/app\nmp1: {b}/sub/,mp=/sub\n"),
            "stopped",
        );
        let e = s.snapshot(181, &req).unwrap_err();
        assert!(
            matches!(&e, AgentError::Refused(m) if m.contains("guest 181")),
            "own {own}: {e:?}"
        );
        // Its own snapshot section in the other spelling is still its own.
        host.set(
            181,
            &format!("mp0: {own},mp=/etc/app\n[snap]\nmp0: {b}/,mp=/etc/app\n"),
            "stopped",
        );
        s.snapshot(181, &req).unwrap();
        s.delete(181, "upd-1").unwrap();
    }
}

#[test]
fn delete_sees_a_replaced_copy_reached_with_a_slash() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, _bind, _conf, req) = one_bind(&base);
    let s = store_with(&host, &base.join("store"));
    s.snapshot(181, &req).unwrap();
    let r = s.restore(181, "upd-1").unwrap();
    let kept = PathBuf::from(&r.replaced[0]);
    for o in [
        format!("mp0: {}/,mp=/x\n", kept.display()),
        format!("lxc.mount.entry: {}/ x none bind 0 0\n", kept.display()),
    ] {
        host.set(182, &o, "running");
        let e = s.delete(181, "upd-1").unwrap_err();
        assert!(
            matches!(&e, AgentError::Conflict(m) if m.contains("guest 182")),
            "{o}: {e:?}"
        );
        assert!(kept.exists());
    }
    host.set(182, "arch: amd64\n", "running");
    host.x().maps = format!("dir: d\n\tmap node=n,path={}/\n", kept.display());
    assert!(matches!(
        s.delete(181, "upd-1"),
        Err(AgentError::Conflict(_))
    ));
    host.x().maps.clear();
    host.x().virtiofsd = vec![format!("{}/", kept.display())];
    assert!(matches!(
        s.delete(181, "upd-1"),
        Err(AgentError::Conflict(_))
    ));
    host.x().virtiofsd.clear();
    s.delete(181, "upd-1").unwrap();
    assert!(!kept.exists());
}

fn entry(path: &str, xattrs: &[(&str, &str)]) -> Entry {
    Entry {
        path: hex(path.as_bytes()),
        kind: 'f',
        mode: 0o640,
        uid: 0,
        gid: 0,
        size: 2,
        mtime: Some((1, 0)),
        target: None,
        rdev: None,
        xattrs: xattrs
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        sha256: Some("00".into()),
        link: None,
        effective: Vec::new(),
    }
}

fn one(xattrs: &[(&str, &str)]) -> Manifest {
    Manifest {
        entries: vec![entry("a.conf", xattrs)],
    }
}

/// bcachefs reports `bcachefs_effective.*` on whatever was created under a
/// directory with options, so a copy made there gains them and one made
/// elsewhere loses them; stored xattrs, its own `bcachefs.*` included,
/// still have to match.
#[test]
fn synthesized_xattrs_never_count_and_stored_ones_always_do() {
    let snap = one(&[("user.k", "11")]);
    let gained = one(&[
        ("bcachefs_effective.background_compression", "aa"),
        ("bcachefs_effective.compression", "bb"),
        ("user.k", "11"),
    ]);
    assert_eq!(snap.difference(&gained), None);
    assert_eq!(gained.difference(&snap), None, "lost the other way");
    for wrong in [
        one(&[("user.k", "12")]),
        one(&[]),
        one(&[("user.k", "11"), ("user.other", "11")]),
        one(&[("bcachefs.compression", "bb"), ("user.k", "11")]),
        one(&[("bcachefs_effective.compression", "bb"), ("user.k", "12")]),
    ] {
        let d = snap.difference(&wrong);
        assert!(
            d.as_deref().is_some_and(|d| d.contains("became")),
            "{wrong:?}: {d:?}"
        );
    }
    let mut more = gained.clone();
    more.entries.push(entry("b.conf", &[]));
    assert_eq!(
        snap.difference(&more).as_deref(),
        Some("1 entries became 2")
    );
}

/// Rewrites the stored manifest of mp0 as `edit` says.
fn edit_stored(store: &Path, edit: impl Fn(&mut Entry)) {
    let p = store.join("snapshots/181/upd-1/mp0.manifest.json");
    let mut m: Manifest = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    m.entries.iter_mut().for_each(edit);
    fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
}

/// A 0.2.x snapshot taken on bcachefs into a bcachefs store recorded the
/// synthesized names: restoring it anywhere must still verify, and a real
/// xattr difference must still be refused.
#[test]
fn a_stored_manifest_with_synthesized_xattrs_still_restores() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, bind, _, req) = one_bind(&base);
    let s = store_with(&host, &base.join("store"));
    s.snapshot(181, &req).unwrap();
    let before = manifest(&bind).unwrap();
    fs::write(bind.join("a.conf"), "v2").unwrap();
    edit_stored(&base.join("store"), |e| {
        e.xattrs
            .push(("bcachefs_effective.compression".into(), "ab".into()));
        e.xattrs.sort();
    });
    s.restore(181, "upd-1").unwrap();
    assert_eq!(manifest(&bind).unwrap(), before);

    fs::write(bind.join("a.conf"), "v3").unwrap();
    edit_stored(&base.join("store"), |e| {
        e.xattrs.push(("user.lost".into(), "ab".into()));
        e.xattrs.sort();
    });
    let e = s.restore(181, "upd-1").unwrap_err();
    assert!(
        matches!(&e, AgentError::Internal(m) if m.contains("does not match") && m.contains("user.lost")),
        "{e:?}"
    );
    assert_eq!(fs::read_to_string(bind.join("a.conf")).unwrap(), "v3");
    let tmp = sibling(&bind, "restore", "upd-1").unwrap();
    assert!(!tmp.exists(), "the refused copy is not left behind");
}

/// A POSIX default ACL on `dir`: inherited by whatever is created in it.
fn default_acl(dir: &Path) -> bool {
    // Version 2; USER_OBJ rwx, USER 65534 rwx, GROUP_OBJ rwx, MASK rwx,
    // OTHER r-x; each tag, perm, id little-endian.
    let mut v = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (1u16, 7u16, u32::MAX),
        (2, 7, 65534),
        (4, 7, u32::MAX),
        (0x10, 7, u32::MAX),
        (0x20, 5, u32::MAX),
    ] {
        v.extend(tag.to_le_bytes());
        v.extend(perm.to_le_bytes());
        v.extend(id.to_le_bytes());
    }
    let c = cstr(dir).unwrap();
    let n = CString::new("system.posix_acl_default").unwrap();
    // SAFETY: valid path, name and value buffers.
    unsafe { libc::setxattr(c.as_ptr(), n.as_ptr(), v.as_ptr().cast(), v.len(), 0) == 0 }
}

/// A restore is built beside the bind, so it inherits the parent's default
/// ACL; `cp --preserve=mode` does not remove it, the copy must.
#[test]
fn a_copy_does_not_keep_what_its_new_parent_passes_down() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("conf");
    let xattr = odd_tree(&src);
    let parent = t.path().join("parent");
    fs::create_dir(&parent).unwrap();
    if !default_acl(&parent) {
        eprintln!("no POSIX ACLs on this filesystem; skipped");
        return;
    }
    let dst = parent.join("copy");
    let m = copy_verified(Path::new(CP), &src, &dst).unwrap();
    assert!(m.entries.iter().all(|e| e
        .xattrs
        .iter()
        .all(|(n, _)| !n.starts_with("system.posix_acl"))));
    let a = m.entries.iter().find(|e| e.path == hex(b"a.conf")).unwrap();
    assert_eq!(a.xattrs.len(), usize::from(xattr), "{a:?}");
}

/// On a real bcachefs directory named by CONCORD_BCACHEFS_DIR (with inode
/// options set on it or above it, so new entries report
/// `bcachefs_effective.*`): a bind there is snapshotted into a store on
/// another filesystem and restored, and a tree with an explicit
/// `bcachefs.*` option is refused by that store rather than copied without
/// it. Skipped without the variable.
#[test]
fn a_bind_on_bcachefs_snapshots_and_restores_through_another_filesystem() {
    let Some(dir) = std::env::var_os("CONCORD_BCACHEFS_DIR") else {
        eprintln!("CONCORD_BCACHEFS_DIR not set; skipped");
        return;
    };
    let on = tempfile::tempdir_in(dir).unwrap();
    let on = fs::canonicalize(on.path()).unwrap();
    let off = tempfile::tempdir().unwrap();
    let off = fs::canonicalize(off.path()).unwrap();
    let (host, bind, _, req) = one_bind(&on);
    let raw = |p: &Path| {
        let c = cstr(p).unwrap();
        xattr_names(&c).unwrap()
    };
    assert!(
        raw(&bind.join("a.conf"))
            .iter()
            .any(|n| n.starts_with(b"bcachefs_effective.")),
        "CONCORD_BCACHEFS_DIR has no inode options to inherit"
    );
    let c = cstr(&bind.join("a.conf")).unwrap();
    let (n, v) = (CString::new("user.concord").unwrap(), b"kept");
    // SAFETY: valid name and value buffers.
    assert_eq!(
        unsafe { libc::setxattr(c.as_ptr(), n.as_ptr(), v.as_ptr().cast(), v.len(), 0) },
        0
    );
    let s = store_with(&host, &off.join("store"));
    s.snapshot(181, &req).unwrap();
    let before = manifest(&bind).unwrap();
    fs::write(bind.join("a.conf"), "v2").unwrap();
    s.restore(181, "upd-1").unwrap();
    assert_eq!(manifest(&bind).unwrap(), before);
    assert!(raw(&bind.join("a.conf"))
        .iter()
        .any(|n| n.starts_with(b"bcachefs_effective.")));
    s.delete(181, "upd-1").unwrap();

    // An option set on the entry itself is its own state: kept on bcachefs,
    // and a store without the namespace refuses the copy.
    let c = cstr(&bind.join("sub")).unwrap();
    let (n, v) = (CString::new("bcachefs.compression").unwrap(), b"none");
    // SAFETY: valid name and value buffers.
    assert_eq!(
        unsafe { libc::setxattr(c.as_ptr(), n.as_ptr(), v.as_ptr().cast(), v.len(), 0) },
        0,
        "{}",
        io::Error::last_os_error()
    );
    let m = copy_verified(Path::new(CP), &bind, &on.join("copy")).unwrap();
    assert!(m
        .entries
        .iter()
        .any(|e| e.xattrs.iter().any(|(n, _)| n == "bcachefs.compression")));
    let e = s.snapshot(181, &req).unwrap_err();
    assert!(
        matches!(&e, AgentError::Internal(m) if m.contains("bcachefs.compression cannot be kept")),
        "{e:?}"
    );
}

fn with_effective(mut e: Entry, kind: char, effective: &[(&str, &str)]) -> Entry {
    e.kind = kind;
    e.effective = effective
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
    e
}

/// What a copy made under a directory with bcachefs options must look like:
/// what is set on an entry is its own, everything else comes from its
/// directory, and the top from wherever the copy was made.
#[test]
fn bcachefs_options_must_come_down_from_the_directory() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("copy");
    let opts = [("compression", "zstd"), ("data_replicas", "2")];
    let tree = |f: &[(&str, &str)], top: &[(&str, &str)], top_own: &[(&str, &str)]| Manifest {
        entries: vec![
            with_effective(entry("", top_own), 'd', top),
            with_effective(
                entry(
                    "sub",
                    &[
                        ("bcachefs.compression", "aa"),
                        ("bcachefs.data_replicas", "bb"),
                    ],
                ),
                'd',
                &opts,
            ),
            with_effective(entry("sub/f", &[]), 'f', f),
        ],
    };
    assert_eq!(check_inherited(&root, &tree(&opts, &[], &[])), Ok(()));
    for wrong in [
        &[("compression", "zstd"), ("data_replicas", "1")][..],
        &[("compression", "zstd")],
        &[("compression", "lz4"), ("data_replicas", "2")],
        &[
            ("compression", "zstd"),
            ("data_replicas", "2"),
            ("nocow", "1"),
        ],
    ] {
        let e = check_inherited(&root, &tree(wrong, &[], &[])).unwrap_err();
        assert!(e.contains("sub/f: bcachefs"), "{wrong:?}: {e}");
    }
    // The top inherits from the directory the copy was made in (here none),
    // unless the option is its own.
    let top = [("background_compression", "lz4")];
    let e = check_inherited(&root, &tree(&opts, &top, &[])).unwrap_err();
    assert!(e.contains("background_compression"), "{e}");
    assert_eq!(
        check_inherited(
            &root,
            &tree(&opts, &top, &[("bcachefs.background_compression", "cc")])
        ),
        Err(format!(
            "{}: bcachefs background_compression is the filesystem default, but its directory passes down \"lz4\"",
            root.join("sub").display()
        )),
        "sub inherits it from the top"
    );
    // A hardlinked file got its values in whichever directory held it first.
    let mut linked = tree(&[], &[], &[]);
    linked.entries.push(entry("g", &[]));
    linked.entries[3].link = Some(hex(b"sub/f"));
    assert_eq!(check_inherited(&root, &linked), Ok(()));
}

/// The directory a restored copy is made in, for messages.
const PARENT: &str = "/srv/binds";

/// `option_changes` on a filesystem whose own options are `fs`.
fn changes(want: &Manifest, got: &Manifest, fs: &[(&str, &str)]) -> Result<Vec<String>, String> {
    let fs_default = |name: &str| {
        fs.iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.to_string())
            .ok_or_else(|| format!("no {name} here"))
    };
    option_changes(want, got, Path::new(PARENT), &fs_default)
}

#[test]
fn a_restore_may_not_weaken_bcachefs_durability() {
    let m = |effective: &[(&str, &str)], xattrs: &[(&str, &str)]| Manifest {
        entries: vec![with_effective(entry("a.conf", xattrs), 'f', effective)],
    };
    let fs = [("data_replicas", "2")];
    let snap = m(&[("compression", "zstd"), ("data_replicas", "2")], &[]);
    assert_eq!(changes(&snap, &snap, &fs), Ok(Vec::new()));
    let moved = m(&[("compression", "lz4"), ("data_replicas", "2")], &[]);
    assert_eq!(
        changes(&snap, &moved, &fs),
        Ok(vec!["a.conf: compression \"zstd\" -> \"lz4\"".to_string()])
    );
    let more = m(&[("compression", "zstd"), ("data_replicas", "3")], &[]);
    assert_eq!(
        changes(&snap, &more, &fs),
        Ok(vec!["a.conf: data_replicas \"2\" -> \"3\"".to_string()])
    );
    for (weaker, fix) in [
        (
            m(&[("compression", "zstd"), ("data_replicas", "1")], &[]),
            "set bcachefs.data_replicas to 2 or more on /srv/binds",
        ),
        (
            m(
                &[
                    ("compression", "zstd"),
                    ("data_replicas", "2"),
                    ("nocow", "1"),
                ],
                &[],
            ),
            "set bcachefs.nocow to 0 on /srv/binds",
        ),
        (
            m(
                &[
                    ("compression", "zstd"),
                    ("data_checksum", "none"),
                    ("data_replicas", "2"),
                ],
                &[],
            ),
            "set bcachefs.data_checksum to crc32c on /srv/binds",
        ),
        (
            m(
                &[
                    ("compression", "zstd"),
                    ("data_replicas", "2"),
                    ("erasure_code", "1"),
                ],
                &[],
            ),
            "set bcachefs.erasure_code to 0 on /srv/binds",
        ),
    ] {
        // The filesystem's own: no checksum off, no nocow, no erasure coding.
        let fs = [
            ("data_replicas", "2"),
            ("data_checksum", "crc32c"),
            ("nocow", "0"),
            ("erasure_code", "0"),
        ];
        let e = changes(&snap, &weaker, &fs).unwrap_err();
        assert!(e.starts_with("a.conf: bcachefs "), "{weaker:?}: {e}");
        assert!(e.contains(fix), "{weaker:?}: {e}");
        assert!(e.contains("passed down by the directory the bind is in, /srv/binds"));
    }
    // Stronger or only another kind is logged, not refused.
    let checked = m(&[("data_checksum", "crc64")], &[]);
    for (was, now) in [("none", "crc32c"), ("crc32c", "xxhash")] {
        let fs = [("data_checksum", was)];
        assert_eq!(
            changes(&m(&[], &[]), &m(&[("data_checksum", now)], &[]), &fs).map(|c| c.len()),
            Ok(1),
            "{was} -> {now}"
        );
    }
    assert_eq!(
        changes(&m(&[("nocow", "1")], &[]), &m(&[("nocow", "0")], &[]), &[]).map(|c| c.len()),
        Ok(1)
    );
    assert!(changes(&checked, &m(&[("data_checksum", "none")], &[]), &[]).is_err());

    // Not listed is the filesystem's own value, which is read and compared:
    // a bind left at the default under a parent raised since is a raise.
    let at_default = m(&[("compression", "zstd")], &[]);
    let raised = m(&[("compression", "zstd"), ("data_replicas", "3")], &[]);
    assert_eq!(
        changes(&at_default, &raised, &fs),
        Ok(vec![
            "a.conf: data_replicas \"2\" (the filesystem's) -> \"3\"".to_string()
        ])
    );
    assert_eq!(changes(&at_default, &snap, &fs), Ok(Vec::new()));
    let e = changes(&at_default, &snap, &[("data_replicas", "3")]).unwrap_err();
    assert!(
        e.contains("was \"3\" (the filesystem's)")
            && e.contains("set bcachefs.data_replicas to 3 or more on /srv/binds"),
        "{e}"
    );
    // And the other way: a parent that passes down nothing now gives the
    // filesystem's value.
    assert!(changes(&snap, &at_default, &fs).is_ok());
    let e = changes(&snap, &at_default, &[("data_replicas", "1")]).unwrap_err();
    assert!(e.contains("would be \"1\" (the filesystem's)"), "{e}");
    // Unreadable, it cannot be judged, and the error says so; no remedy
    // that lowers anything.
    let e = changes(&at_default, &raised, &[]).unwrap_err();
    assert!(
        e.contains("could not read (no data_replicas here)") && !e.contains("setfattr"),
        "{e}"
    );

    // 0.2.x recorded a hash of each effective value; a durability one is
    // read back.
    let h = |v: &str| hex(&Sha256::digest(v.as_bytes()));
    let (two, zstd) = (h("2"), h("zstd"));
    let old = m(
        &[],
        &[
            ("bcachefs_effective.compression", &zstd),
            ("bcachefs_effective.data_replicas", &two),
        ],
    );
    assert_eq!(changes(&old, &snap, &fs), Ok(Vec::new()));
    assert_eq!(changes(&old, &moved, &fs).map(|c| c.len()), Ok(1));
    assert_eq!(
        changes(&old, &more, &fs),
        Ok(vec!["a.conf: data_replicas \"2\" -> \"3\"".to_string()])
    );
    let e = changes(&old, &m(&[("data_replicas", "1")], &[]), &fs).unwrap_err();
    assert!(e.contains("to 2 or more"), "{e}");
    let junk = m(&[], &[("bcachefs_effective.data_replicas", "ab")]);
    let e = changes(&junk, &more, &fs).unwrap_err();
    assert!(
        e.contains("matches no value") && !e.contains("setfattr"),
        "{e}"
    );
}

/// What a directory inside the snapshot sets is what the restore gets, so
/// only what the bind's parent passes down is refused, and the remedy names
/// the most replicas any refused entry had.
#[test]
fn only_what_the_parent_passes_down_is_refused() {
    let fs = [("data_replicas", "2")];
    let tree = |sub: &str, f: &str, g: &str, h: &str| Manifest {
        entries: vec![
            with_effective(entry("", &[]), 'd', &[("data_replicas", "3")]),
            with_effective(
                entry("sub", &[("bcachefs.data_replicas", "aa")]),
                'd',
                &[("data_replicas", sub)],
            ),
            with_effective(entry("sub/f", &[]), 'f', &[("data_replicas", f)]),
            with_effective(entry("g", &[]), 'f', &[("data_replicas", g)]),
            with_effective(entry("h", &[]), 'f', &[("data_replicas", h)]),
        ],
    };
    // sub/f was made before sub got 2: the restore gives it 2, as sub asks.
    let snap = tree("2", "4", "3", "4");
    let mut got = tree("2", "2", "4", "4");
    got.entries[0].effective = vec![("data_replicas".into(), "4".into())];
    let c = changes(&snap, &got, &fs).unwrap();
    assert_eq!(
        c,
        vec![
            ".: data_replicas \"3\" -> \"4\"".to_string(),
            "sub/f: data_replicas \"4\" -> \"2\" (set inside the snapshot)".to_string(),
            "g: data_replicas \"3\" -> \"4\"".to_string(),
        ]
    );
    let low = tree("2", "2", "1", "1");
    let e = changes(&snap, &low, &fs).unwrap_err();
    assert!(
        e.starts_with("g: bcachefs data_replicas was \"3\"")
            && e.contains("(1 more refused likewise)")
            && e.contains("set bcachefs.data_replicas to 4 or more on /srv/binds"),
        "{e}"
    );
}

/// Source entries made while the parent's erasure_code differed keep
/// different values. Turning it off is logged (data_replicas still sets how
/// many failures are survived); turning it on is refused, with a remedy that
/// passes every entry once followed.
#[test]
fn mixed_erasure_code_restores_or_gets_one_remedy_that_works() {
    let fs = [("erasure_code", "0")];
    let tree = |a: &str, b: Option<&str>| Manifest {
        entries: vec![
            with_effective(entry("", &[]), 'd', &[]),
            with_effective(entry("a", &[]), 'f', &[("erasure_code", a)]),
            with_effective(
                entry("b", &[]),
                'f',
                &b.map(|b| vec![("erasure_code", b)]).unwrap_or_default(),
            ),
        ],
    };
    // a was made under erasure_code 1, b under the filesystem's 0.
    let snap = tree("1", None);
    // The parent passes down 1: the top and b would turn it on.
    let mut on = tree("1", Some("1"));
    on.entries[0].effective = vec![("erasure_code".into(), "1".into())];
    let e = changes(&snap, &on, &fs).unwrap_err();
    assert!(
        e.starts_with(".: bcachefs erasure_code was \"0\" (the filesystem's)")
            && e.contains("(1 more refused likewise)")
            && e.contains("set bcachefs.erasure_code to 0 on /srv/binds"),
        "{e}"
    );
    // Followed: everything gets 0, and a turning it off is logged.
    let mut off = tree("0", Some("0"));
    off.entries[0].effective = vec![("erasure_code".into(), "0".into())];
    assert_eq!(
        changes(&snap, &off, &fs),
        Ok(vec!["a: erasure_code \"1\" -> \"0\"".to_string()])
    );
    // Mixed replicas the same way: one value, the most any had, passes all.
    let r = |a: &str, b: &str| Manifest {
        entries: vec![
            with_effective(entry("a", &[]), 'f', &[("data_replicas", a)]),
            with_effective(entry("b", &[]), 'f', &[("data_replicas", b)]),
        ],
    };
    let e = changes(&r("2", "3"), &r("1", "1"), &[]).unwrap_err();
    assert!(e.contains("set bcachefs.data_replicas to 3 or more"), "{e}");
    assert!(changes(&r("2", "3"), &r("3", "3"), &[]).is_ok());
    // A value no setting can satisfy gets no remedy at all.
    let n = |v: &str| Manifest {
        entries: vec![with_effective(entry("a", &[]), 'f', &[("nocow", v)])],
    };
    let e = changes(&n("x"), &n("1"), &[]).unwrap_err();
    assert!(
        e.contains("No value of the option set on /srv/binds") && !e.contains("setfattr"),
        "{e}"
    );
    // Nor half a remedy when another option has one.
    let both = |r: &str, v: &str| Manifest {
        entries: vec![with_effective(
            entry("a", &[]),
            'f',
            &[("data_replicas", r), ("nocow", v)],
        )],
    };
    let e = changes(&both("2", "x"), &both("1", "1"), &[]).unwrap_err();
    assert!(
        !e.contains("setfattr") && !e.contains("to 2 or more"),
        "{e}"
    );
}

/// A hardlinked file is one inode named both under a directory of the
/// snapshot that sets the option and directly under the parent; it was
/// created under one of them, and its value says which.
#[test]
fn a_hardlinked_file_is_judged_by_where_its_value_came_from() {
    let fs = [("data_replicas", "1")];
    // The inode was made at g under a parent with 3, before sub got 2.
    let tree = |top: &str, ino: &str| {
        let mut m = Manifest {
            entries: vec![
                with_effective(entry("", &[]), 'd', &[("data_replicas", top)]),
                with_effective(entry("g", &[]), 'f', &[("data_replicas", ino)]),
                with_effective(
                    entry("sub", &[("bcachefs.data_replicas", "aa")]),
                    'd',
                    &[("data_replicas", "2")],
                ),
                with_effective(entry("sub/f", &[]), 'f', &[("data_replicas", ino)]),
            ],
        };
        m.entries[3].link = Some(hex(b"g"));
        m
    };
    let snap = tree("3", "3");
    // cp created it under sub: it has what sub sets, at both names.
    let mut under_sub = tree("3", "2");
    under_sub.entries[0].effective = vec![("data_replicas".into(), "3".into())];
    assert_eq!(
        changes(&snap, &under_sub, &fs),
        Ok(vec![
            "g: data_replicas \"3\" -> \"2\" (set inside the snapshot)".to_string(),
            "sub/f: data_replicas \"3\" -> \"2\" (set inside the snapshot)".to_string(),
        ])
    );
    // cp created it at g under a parent passing 1: refused at both names,
    // even sub/f, and raising the parent reaches it.
    let e = changes(&snap, &tree("1", "1"), &fs).unwrap_err();
    assert!(
        e.starts_with(".: bcachefs data_replicas was \"3\"")
            && e.contains("(2 more refused likewise)")
            && e.contains("set bcachefs.data_replicas to 3 or more on /srv/binds"),
        "{e}"
    );
    assert_eq!(changes(&snap, &tree("3", "3"), &fs), Ok(Vec::new()));
    // The same with sub/f as the name the manifest walked first.
    let swap = |mut m: Manifest| {
        m.entries[3].link = None;
        m.entries[1].link = Some(hex(b"sub/f"));
        m
    };
    assert_eq!(
        changes(&swap(tree("3", "3")), &swap(under_sub), &fs).map(|c| c.len()),
        Ok(2)
    );
    assert!(changes(&swap(tree("3", "3")), &swap(tree("1", "1")), &fs).is_err());
}

#[test]
fn casefold_and_inodes_32bit_trees_are_not_copied() {
    for n in [&b"bcachefs.casefold"[..], b"bcachefs.inodes_32bit"] {
        assert!(not_copyable(n).is_some_and(|w| w.contains("empty directory")));
    }
    for n in [&b"bcachefs.compression"[..], b"bcachefs_effective.casefold"] {
        assert_eq!(not_copyable(n), None);
    }
}

/// The real xattrs, plus `bcachefs.casefold` on any directory named `sub`:
/// what a casefolded directory reports, without making one.
fn casefold_sub(p: &Path) -> io::Result<(Pairs, Pairs)> {
    let (mut x, e) = xattrs(p)?;
    if p.file_name() == Some(OsStr::new("sub")) {
        x.push(("bcachefs.casefold".into(), hex(&Sha256::digest(b"1"))));
        x.sort();
    }
    Ok((x, e))
}

/// The same with `bcachefs.inodes_32bit` on a file named `a.conf`.
fn inodes_32bit_file(p: &Path) -> io::Result<(Pairs, Pairs)> {
    let (mut x, e) = xattrs(p)?;
    if p.file_name() == Some(OsStr::new("a.conf")) {
        x.push(("bcachefs.inodes_32bit".into(), hex(&Sha256::digest(b"1"))));
        x.sort();
    }
    Ok((x, e))
}

#[test]
fn a_tree_with_casefold_or_inodes_32bit_is_refused_when_walked() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (_, bind, _, _) = one_bind(&base);
    manifest_with(&bind, xattrs).unwrap();
    for (reader, name, at) in [
        (casefold_sub as XattrReader, "bcachefs.casefold", "sub"),
        (inodes_32bit_file, "bcachefs.inodes_32bit", "a.conf"),
    ] {
        let e = manifest_with(&bind, reader).unwrap_err();
        assert_eq!(
            e,
            format!(
                "{}: {name}: {}",
                bind.join(at).display(),
                not_copyable(name.as_bytes()).unwrap()
            )
        );
    }
}

/// The list's size preflight shows such a bind as refused, and a snapshot
/// of it is a refusal (422), not an internal error, and copies nothing.
#[tokio::test]
async fn the_api_reports_a_casefold_tree_as_refused() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, bind, _, req) = one_bind(&base);
    let mut s = store_with(&host, &base.join("store"));
    s.read_xattrs = casefold_sub;
    let app = router(App {
        store: Arc::new(s),
        auth: Arc::new(Auth::new(hash_token("tok"))),
        facts: Arc::new(crate::hostfacts::HostFactsSource::new(Vec::new())),
        moves: None,
    });
    let call = |r: axum::http::request::Builder, body: Body| {
        let mut r = r.header("authorization", "Bearer tok").body(body).unwrap();
        test_peer(&mut r, "192.0.2.9");
        app.clone().oneshot(r)
    };
    let r = call(Request::get("/v1/binds/181?size=0"), Body::empty())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    let list: concord_core::agent::GuestBinds = serde_json::from_slice(&body).unwrap();
    let refusal = list.binds[0].refusal.as_deref().unwrap_or_default();
    assert!(
        refusal.starts_with(&format!(
            "{}: bcachefs.casefold: ",
            bind.join("sub").display()
        )),
        "{refusal}"
    );
    assert_eq!(list.binds[0].bytes, None);

    let r = call(
        Request::post("/v1/binds/181/snapshot").header("content-type", "application/json"),
        Body::from(serde_json::to_vec(&req).unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    assert!(
        String::from_utf8_lossy(&body).contains("bcachefs.casefold"),
        "{body:?}"
    );
    assert!(!base.join("store/snapshots/181/upd-1").exists());
}

/// A restore that cannot put back one bind puts back none of them.
#[test]
fn a_refused_restore_leaves_every_bind_as_it_was() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, app, _, mut req) = one_bind(&base);
    let other = base.join("binds/other");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("b.conf"), "v1").unwrap();
    host.set(
        181,
        &format!(
            "mp0: {},mp=/etc/app\nmp1: {},mp=/etc/other\n",
            app.display(),
            other.display()
        ),
        "stopped",
    );
    req.mounts.push(MountRef {
        index: 1,
        source: other.display().to_string(),
    });
    let s = store_with(&host, &base.join("store"));
    s.snapshot(181, &req).unwrap();
    fs::write(app.join("a.conf"), "v2").unwrap();
    let p = base.join("store/snapshots/181/upd-1/mp1.manifest.json");
    let mut m: Manifest = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    m.entries[1].mode = 0o600;
    fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap();
    let e = s.restore(181, "upd-1").unwrap_err();
    assert!(
        matches!(&e, AgentError::Internal(m) if m.contains("mp1 does not match")),
        "{e:?}"
    );
    assert_eq!(fs::read_to_string(app.join("a.conf")).unwrap(), "v2");
    for b in [&app, &other] {
        assert!(!sibling(b, "restore", "upd-1").unwrap().exists());
    }
    let meta = s.list(181, &[]).unwrap().snapshots;
    assert!(meta[0].replaced.is_empty(), "{meta:?}");
}

fn effective(p: &Path, name: &str) -> Option<String> {
    let c = cstr(p).unwrap();
    xattr_value(&c, format!("bcachefs_effective.{name}").as_bytes())
        .ok()
        .map(|v| String::from_utf8(v).unwrap())
}

fn set_option(p: &Path, name: &str, v: &str) {
    let c = cstr(p).unwrap();
    let n = CString::new(format!("bcachefs.{name}")).unwrap();
    // SAFETY: valid path, name and value buffers.
    let r = unsafe { libc::setxattr(c.as_ptr(), n.as_ptr(), v.as_ptr().cast(), v.len(), 0) };
    assert_eq!(
        r,
        0,
        "{}: {name}: {}",
        p.display(),
        io::Error::last_os_error()
    );
}

/// On a real bcachefs directory named by CONCORD_BCACHEFS_DIR, with a store
/// there too: a file under a directory with its own `data_replicas` and
/// `compression` gets them in the store and when restored, and a restore
/// under a parent that now passes down fewer replicas is refused until the
/// parent has them again. Only `data_replicas` and `compression` are set,
/// and only inside a temporary directory. Skipped without the variable.
#[test]
fn bcachefs_options_of_a_directory_reach_its_copied_contents() {
    let Some(dir) = std::env::var_os("CONCORD_BCACHEFS_DIR") else {
        eprintln!("CONCORD_BCACHEFS_DIR not set; skipped");
        return;
    };
    let on = tempfile::tempdir_in(dir).unwrap();
    let on = fs::canonicalize(on.path()).unwrap();
    let binds = on.join("binds");
    fs::create_dir(&binds).unwrap();
    set_option(&binds, "data_replicas", "2");
    let (host, bind, _, req) = one_bind(&on);
    let sub = bind.join("sub");
    set_option(&sub, "compression", "zstd");
    set_option(&sub, "data_replicas", "2");
    fs::create_dir(sub.join("deep")).unwrap();
    fs::write(sub.join("f"), "f").unwrap();
    fs::write(sub.join("deep/g"), "g").unwrap();
    let want = (Some("zstd".to_string()), Some("2".to_string()));
    let got = |p: &Path| (effective(p, "compression"), effective(p, "data_replicas"));
    assert_eq!(got(&sub.join("deep/g")), want);
    assert_ne!(
        effective(&on, "compression"),
        want.0,
        "the copy's parent must pass down another compression"
    );

    let s = store_with(&host, &on.join("store"));
    s.snapshot(181, &req).unwrap();
    let stored = on.join("store/snapshots/181/upd-1/mp0/sub");
    assert_eq!(got(&stored.join("f")), want);
    assert_eq!(got(&stored.join("deep/g")), want);

    let before = manifest(&bind).unwrap();
    fs::write(bind.join("a.conf"), "v2").unwrap();
    s.restore(181, "upd-1").unwrap();
    assert_eq!(manifest(&bind).unwrap(), before);
    assert_eq!(got(&sub.join("f")), want);
    assert_eq!(got(&sub.join("deep/g")), want);

    fs::write(bind.join("a.conf"), "v3").unwrap();
    set_option(&binds, "data_replicas", "1");
    let e = s.restore(181, "upd-1").unwrap_err();
    assert!(
        matches!(&e, AgentError::Refused(m) if m.contains("data_replicas was \"2\"")),
        "{e:?}"
    );
    assert_eq!(fs::read_to_string(bind.join("a.conf")).unwrap(), "v3");
    assert!(!sibling(&bind, "restore", "upd-1").unwrap().exists());
    set_option(&binds, "data_replicas", "2");
    s.restore(181, "upd-1").unwrap();
    assert_eq!(manifest(&bind).unwrap(), before);
}

#[test]
fn a_sysfs_option_reads_as_its_current_choice() {
    assert_eq!(current_choice("2\n"), "2");
    assert_eq!(current_choice("none [crc32c] crc64 xxhash \n"), "crc32c");
    assert_eq!(current_choice("lz4:9\n"), "lz4:9");
    let t = tempfile::tempdir().unwrap();
    let e = fs_option(t.path(), "data_replicas").unwrap_err();
    assert!(e.contains(&t.path().display().to_string()), "{e}");
}

/// A `cp` that, while `marker` exists, gives the directory `sub` of its
/// destination `bcachefs.compression=zstd` before copying: everything it
/// then puts in `sub` is compressed with zstd, and `copy_xattrs` removes the
/// option again (the source has none), so `sub` reinherits its parent's
/// while its contents keep zstd. Both manifests stay equal; only
/// `check_inherited` sees it.
fn zstd_cp(dir: &Path, marker: &Path) -> PathBuf {
    let p = dir.join("zstd-cp");
    fs::write(
        &p,
        format!(
            "#!/bin/sh\nfor a; do d=$a; done\nif [ -e '{}' ]; then setfattr -n bcachefs.compression -v zstd \"$d/sub\" || exit 1; fi\nexec {CP} \"$@\"\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// On a real bcachefs directory named by CONCORD_BCACHEFS_DIR, whose
/// compression is not zstd: a copy whose contents did not get their
/// options from their directory is refused, both as a snapshot and as a
/// restore, which leaves the bind as it was. Only `compression` is set, and
/// only inside a temporary directory. Skipped without the variable.
#[test]
fn a_copy_whose_contents_did_not_inherit_is_refused() {
    let Some(dir) = std::env::var_os("CONCORD_BCACHEFS_DIR") else {
        eprintln!("CONCORD_BCACHEFS_DIR not set; skipped");
        return;
    };
    let on = tempfile::tempdir_in(dir).unwrap();
    let on = fs::canonicalize(on.path()).unwrap();
    let off = tempfile::tempdir().unwrap();
    let off = fs::canonicalize(off.path()).unwrap();
    let (host, bind, _, req) = one_bind(&on);
    fs::write(bind.join("sub/f"), "f").unwrap();
    assert_ne!(
        effective(&on, "compression").as_deref(),
        Some("zstd"),
        "CONCORD_BCACHEFS_DIR must pass down another compression than zstd"
    );
    let marker = off.join("armed");
    let cp = zstd_cp(&off, &marker);

    fs::write(&marker, "").unwrap();
    let e = copy_verified(&cp, &bind, &on.join("copy")).unwrap_err();
    assert!(
        e.starts_with(&format!(
            "{}: bcachefs compression is \"zstd\", but its directory passes down",
            on.join("copy/sub/f").display()
        )),
        "{e}"
    );

    // The snapshot is made with the honest cp, the restore with this one.
    fs::remove_file(&marker).unwrap();
    store_with(&host, &off.join("store"))
        .snapshot(181, &req)
        .unwrap();
    fs::write(bind.join("a.conf"), "v2").unwrap();
    let before = manifest(&bind).unwrap();
    fs::write(&marker, "").unwrap();
    let s = Store::new(off.join("store"), cp, 0, Box::new(host.clone()));
    let e = s.restore(181, "upd-1").unwrap_err();
    let tmp = sibling(&bind, "restore", "upd-1").unwrap();
    assert!(
        matches!(&e, AgentError::Internal(m) if m.starts_with(&format!(
            "the restored copy of mp0: {}: bcachefs compression is \"zstd\"",
            tmp.join("sub/f").display()
        ))),
        "{e:?}"
    );
    assert_eq!(manifest(&bind).unwrap(), before);
    assert!(!tmp.exists());
}

/// On a real bcachefs directory named by CONCORD_BCACHEFS_DIR: a bind whose
/// source listed no `data_replicas` (the filesystem's own value; emulated by
/// removing it from the stored manifest, since nothing under an explicit
/// value can be made without one) restores under a parent given the
/// filesystem's value or more since, is refused under one given less with a
/// remedy, and restores once that remedy is followed. Only `data_replicas`
/// is set, and only inside a temporary directory. Skipped without the
/// variable.
#[test]
fn a_bind_at_the_default_is_judged_by_the_filesystems_value() {
    let Some(dir) = std::env::var_os("CONCORD_BCACHEFS_DIR") else {
        eprintln!("CONCORD_BCACHEFS_DIR not set; skipped");
        return;
    };
    let on = tempfile::tempdir_in(dir).unwrap();
    let on = fs::canonicalize(on.path()).unwrap();
    let off = tempfile::tempdir().unwrap();
    let off = fs::canonicalize(off.path()).unwrap();
    let binds = on.join("binds");
    fs::create_dir(&binds).unwrap();
    set_option(&binds, "data_replicas", "1");
    let (host, bind, _, req) = one_bind(&on);
    let fs_value: u64 = fs_option(&binds, "data_replicas").unwrap().parse().unwrap();
    let s = store_with(&host, &off.join("store"));
    s.snapshot(181, &req).unwrap();
    edit_stored(&off.join("store"), |e| {
        e.effective.retain(|(n, _)| n != "data_replicas")
    });
    let before = manifest(&bind).unwrap();
    let restore_with = |replicas: u64| {
        set_option(&binds, "data_replicas", &replicas.to_string());
        fs::write(bind.join("a.conf"), "changed").unwrap();
        let r = s.restore(181, "upd-1");
        if r.is_ok() {
            assert_eq!(before.difference(&manifest(&bind).unwrap()), None);
            assert_eq!(
                effective(&bind.join("a.conf"), "data_replicas"),
                Some(replicas.to_string())
            );
        }
        r
    };
    // Raised from 1 since the snapshot, to the filesystem's value and above.
    restore_with(fs_value).unwrap();
    if fs_value < 4 {
        restore_with(fs_value + 1).unwrap();
    }
    if fs_value > 1 {
        let e = restore_with(fs_value - 1).unwrap_err();
        let fix = format!(
            "set bcachefs.data_replicas to {fs_value} or more on {}",
            binds.display()
        );
        assert!(
            matches!(&e, AgentError::Refused(m) if m.contains(&format!("was \"{fs_value}\" (the filesystem's)")) && m.contains(&fix)),
            "{e:?}"
        );
        assert_eq!(fs::read_to_string(bind.join("a.conf")).unwrap(), "changed");
        restore_with(fs_value).unwrap();
    }
}

#[test]
fn path_check_reports_the_configs_own_source() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, bind, _, _) = one_bind(&base);
    let gone = base.join("binds/gone");
    let link = base.join("binds/link");
    std::os::unix::fs::symlink(&bind, &link).unwrap();
    let dangling = base.join("binds/dangling");
    std::os::unix::fs::symlink(base.join("binds/nowhere"), &dangling).unwrap();
    fs::write(base.join("binds/file"), "x").unwrap();
    host.set(
        182,
        &format!(
            "mp0: {}/,mp=/a\nmp1: {},mp=/b\nmp2: {},mp=/c\nmp3: {}/file,mp=/d\n\
             mp4: /etc,mp=/e\nmp5: local:100/vm-1.raw,mp=/f\n\
             mp6: {}/new,mp=/g\nmp7: {}/new,mp=/h\n",
            bind.display(),
            gone.display(),
            link.display(),
            base.join("binds").display(),
            link.display(),
            dangling.display()
        ),
        "stopped",
    );
    let s = store_with(&host, &base.join("store"));
    let ok = s.path_check(182, 0).unwrap();
    assert!(ok.exists && ok.is_dir);
    // Trailing slash dropped, as the caller compares it.
    assert_eq!(ok.path, bind.display().to_string());
    assert!(ok.fs_type.is_some());
    let missing = s.path_check(182, 1).unwrap();
    assert!(!missing.exists && !missing.is_dir && missing.fs_type.is_none());
    assert!(matches!(s.path_check(182, 2), Err(AgentError::Refused(_))));
    let file = s.path_check(182, 3).unwrap();
    assert!(file.exists && !file.is_dir);
    assert!(matches!(s.path_check(182, 4), Err(AgentError::Refused(_))));
    // A missing leaf under a symlinked parent is refused like a symlinked source.
    assert!(matches!(s.path_check(182, 6), Err(AgentError::Refused(_))));
    // ...and so is one under a dangling symlink, not an internal error.
    assert!(matches!(s.path_check(182, 7), Err(AgentError::Refused(_))));
    // A volume mount is not a bind, so it has no host path to check.
    assert!(matches!(s.path_check(182, 5), Err(AgentError::NotFound(_))));
    assert!(matches!(s.path_check(182, 9), Err(AgentError::NotFound(_))));
    assert!(matches!(s.path_check(999, 0), Err(AgentError::NotFound(_))));
    assert!(matches!(s.path_check(5, 0), Err(AgentError::BadRequest(_))));
}

#[tokio::test]
async fn the_new_routes_are_gated_and_strict() {
    let t = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(t.path()).unwrap();
    let (host, _, _, _) = one_bind(&base);
    let app = router(App {
        store: Arc::new(store_with(&host, &base.join("store"))),
        auth: Arc::new(Auth::new(hash_token("tok"))),
        facts: Arc::new(crate::hostfacts::HostFactsSource::new(Vec::new())),
        moves: None,
    });
    let call = |uri: &str, auth: Option<&str>| {
        let mut r = Request::get(uri);
        if let Some(a) = auth {
            r = r.header("authorization", a);
        }
        let mut r = r.body(Body::empty()).unwrap();
        test_peer(&mut r, "192.0.2.9");
        app.clone().oneshot(r)
    };
    for uri in ["/v1/host/report", "/v1/paths/181/mp0"] {
        assert_eq!(
            call(uri, None).await.unwrap().status(),
            StatusCode::UNAUTHORIZED,
            "{uri}"
        );
    }
    let r = call("/v1/host/report", Some("Bearer tok")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: concord_core::agent::HostFacts =
        serde_json::from_slice(&axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap())
            .unwrap();
    assert!(v.storage_module_ok);
    for (uri, want) in [
        ("/v1/paths/181/mp0", StatusCode::OK),
        ("/v1/paths/181/mp7", StatusCode::NOT_FOUND),
        ("/v1/paths/999/mp0", StatusCode::NOT_FOUND),
        ("/v1/paths/181/mp00", StatusCode::BAD_REQUEST),
        ("/v1/paths/181/mp256", StatusCode::BAD_REQUEST),
        ("/v1/paths/181/mp-1", StatusCode::BAD_REQUEST),
        ("/v1/paths/181/rootfs", StatusCode::BAD_REQUEST),
        ("/v1/paths/181/%2Fetc", StatusCode::BAD_REQUEST),
        ("/v1/paths/50/mp0", StatusCode::BAD_REQUEST),
    ] {
        let r = call(uri, Some("Bearer tok")).await.unwrap();
        assert_eq!(r.status(), want, "{uri}");
    }
}

/// A container that sets `env` (as `lxc.environment.runtime` lines, which is how PVE
/// writes it: Config.pm:1271-1276) and carries the other things that can hold a secret.
const ENV_CT: &str = "#note: the claim is hunter2\n\
    arch: amd64\n\
    dev0: /dev/dri/card0,gid=44\n\
    entrypoint: /init --token=hunter2\n\
    hookscript: local:snippets/hook.pl\n\
    hostname: media\n\
    lxc.environment.runtime: APP_CLAIM=claim-hunter2\n\
    lxc.mount.entry: /dev/dri dev/dri none bind,create=dir 0 0\n\
    memory: 2048\n\
    mp0: /srv/media,mp=/media\n\
    rootfs: local-zfs:subvol-190-disk-0,size=8G\n";

fn config_app(base: &Path, host: &FakeHost) -> axum::Router {
    router(App {
        store: Arc::new(store_with(host, &base.join("store"))),
        auth: Arc::new(Auth::new(hash_token("tok"))),
        facts: Arc::new(crate::hostfacts::HostFactsSource::new(Vec::new())),
        moves: None,
    })
}

async fn config_call(app: &axum::Router, uri: &str, auth: Option<&str>) -> (StatusCode, String) {
    let mut r = Request::get(uri);
    if let Some(a) = auth {
        r = r.header("authorization", a);
    }
    let mut r = r.body(Body::empty()).unwrap();
    test_peer(&mut r, "192.0.2.9");
    let resp = app.clone().oneshot(r).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn the_config_route_serves_the_allowlisted_keys_and_never_env() {
    let t = tempfile::tempdir().unwrap();
    let host = FakeHost::default();
    host.set(190, ENV_CT, "running");
    let app = config_app(t.path(), &host);
    let (status, body) = config_call(&app, "/v1/config/190", Some("Bearer tok")).await;
    assert_eq!(status, StatusCode::OK);
    // Nothing of any secret, in any key, anywhere in the answer.
    for secret in ["hunter2", "claim-", "APP_CLAIM", "hook.pl", "the claim"] {
        assert!(!body.contains(secret), "{secret} is in {body}");
    }
    let v: concord_core::agent::GuestConfigView = serde_json::from_str(&body).unwrap();
    let keys: Vec<&str> = v.config.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["arch", "dev0", "hostname", "memory", "mp0", "rootfs"]
    );
    assert!(!v.config.contains_key("env"));
    assert_eq!(
        v.omitted,
        ["description", "entrypoint", "env", "hookscript", "lxc"]
    );
    assert_eq!(v.lxc_keys, ["lxc.mount.entry"]);
}

#[tokio::test]
async fn the_config_route_is_gated_and_takes_only_a_guest_id() {
    let t = tempfile::tempdir().unwrap();
    let host = FakeHost::default();
    host.set(190, ENV_CT, "running");
    let app = config_app(t.path(), &host);
    for auth in [None, Some("Bearer nope"), Some("tok")] {
        let (status, body) = config_call(&app, "/v1/config/190", auth).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{auth:?}");
        assert!(!body.contains("hunter2"));
    }
    for (uri, want) in [
        ("/v1/config/190", StatusCode::OK),
        // Not this host's guest.
        ("/v1/config/191", StatusCode::NOT_FOUND),
        // PVE's id range is 100 to 999999999; nothing else is a guest id.
        ("/v1/config/99", StatusCode::BAD_REQUEST),
        ("/v1/config/0", StatusCode::BAD_REQUEST),
        ("/v1/config/1000000000", StatusCode::BAD_REQUEST),
        // The route takes a number; no path, name or sign gets through.
        ("/v1/config/-1", StatusCode::BAD_REQUEST),
        ("/v1/config/abc", StatusCode::BAD_REQUEST),
        ("/v1/config/%2Fetc%2Fshadow", StatusCode::BAD_REQUEST),
        ("/v1/config/190%2F..%2F100", StatusCode::BAD_REQUEST),
    ] {
        let (status, body) = config_call(&app, uri, Some("Bearer tok")).await;
        assert_eq!(status, want, "{uri}");
        assert!(!body.contains("hunter2"), "{uri}: {body}");
    }
}

#[tokio::test]
async fn the_config_route_reports_a_failed_read_without_the_config() {
    let t = tempfile::tempdir().unwrap();
    let host = FakeHost::default();
    let app = config_app(t.path(), &host);
    let (status, body) = config_call(&app, "/v1/config/500", Some("Bearer tok")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains("error"));
}

#[test]
fn a_directory_is_on_the_mount_with_the_longest_mount_point_above_it() {
    let info = "\
25 1 0:24 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
40 25 0:35 / /mnt/net rw shared:20 - autofs systemd-1 rw
41 40 0:50 / /mnt/net/video rw,relatime shared:21 - cifs //nas/video rw,vers=3.1.1
42 25 0:51 / /mnt/with\\040space rw - nfs4 nas:/x rw
43 25 0:52 / /mnt/over rw - nfs4 nas:/y rw
44 25 0:53 / /mnt/over rw - ext4 /dev/sdb1 rw
45 25 0:54 / /etc/pve rw - fuse /dev/fuse rw
46 25 0:55 / /var/lib/lxcfs rw - fuse.lxcfs lxcfs rw
garbage line
";
    let t = |p: &str| mount_type(info, Path::new(p));
    assert_eq!(t("/mnt/net/video/music").as_deref(), Some("cifs"));
    assert_eq!(t("/mnt/net/video").as_deref(), Some("cifs"));
    assert_eq!(t("/mnt/net/other").as_deref(), Some("autofs"));
    // A name that only begins like a mount point is not under it.
    assert_eq!(t("/mnt/net/videos").as_deref(), Some("autofs"));
    assert_eq!(t("/mnt/with space/a").as_deref(), Some("nfs4"));
    // Of two mounts on one point the later is on top.
    assert_eq!(t("/mnt/over/a").as_deref(), Some("ext4"));
    assert_eq!(t("/root/.ssh").as_deref(), Some("ext4"));
    assert_eq!(mount_type("", Path::new("/a")), None);

    // Both the mount table and statfs must name a network filesystem.
    assert!(is_network_fs("cifs", "cifs"));
    assert!(is_network_fs("cifs", "smb2"));
    assert!(is_network_fs("nfs4", "nfs"));
    assert!(is_network_fs("ceph", "ceph"));
    assert!(is_network_fs("fuse.sshfs", "fuse"));
    for (mounted, statfs) in [
        ("ext4", "ext4"),
        ("zfs", "zfs"),
        ("bcachefs", "bcachefs"),
        ("tmpfs", "tmpfs"),
        ("autofs", "0x187"),
        // Proxmox's own config filesystem and lxcfs are FUSE, and local.
        ("fuse", "fuse"),
        ("fuse.lxcfs", "fuse"),
        ("fuse.mergerfs", "fuse"),
        ("fuseblk", "fuse"),
        // A mount hidden under another: the table and statfs disagree.
        ("nfs4", "ext4"),
        ("cifs", "nfs"),
    ] {
        assert!(!is_network_fs(mounted, statfs), "{mounted} {statfs}");
    }
    // A directory of this machine's own disk is on none.
    let t = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(t.path()).unwrap();
    let e = network_fs_of(&dir).unwrap_err();
    assert!(e.contains("local filesystem"), "{e}");
}
