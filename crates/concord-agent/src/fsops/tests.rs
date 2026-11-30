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
struct FakeHost(Arc<Mutex<BTreeMap<u32, (String, String)>>>);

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
    let b = base.display();
    for bad in [
        "relative/path".to_string(),
        format!("{b}/real/../real"),
        format!("{b}/./real"),
        format!("{b}//real"),
        format!("{b}/real/"),
        format!("{b}/via-link"),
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
    // Another guest binding the same tree, or a part of it, refuses the copy.
    host.set(
        182,
        &format!("mp3: {}/app/sub,mp=/s\n", base.display()),
        "running",
    );
    let e = snap(0, bind.display().to_string()).unwrap_err();
    assert!(
        matches!(e, AgentError::Refused(ref m) if m.contains("guest 182")),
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
