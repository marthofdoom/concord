use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use concord_core::agent::{MountLine, MoveExpect, MoveRole};

use super::*;

#[derive(Default)]
struct State {
    confs: HashMap<(Kind, u32), String>,
    run: HashMap<u32, Run>,
    tasks: Vec<String>,
    volumes: HashMap<String, Vec<String>>,
    calls: Vec<String>,
    /// Calls whose name is here fail.
    fail: Vec<&'static str>,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<State>>);

impl Fake {
    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }
    fn conf(&self, kind: Kind, vmid: u32, text: &str) {
        self.st().confs.insert((kind, vmid), text.to_string());
    }
    fn get(&self, kind: Kind, vmid: u32) -> Option<String> {
        self.st().confs.get(&(kind, vmid)).cloned()
    }
    fn calls(&self) -> Vec<String> {
        self.st().calls.clone()
    }
    fn call(&self, name: &'static str, what: String) -> Result<(), String> {
        let mut s = self.st();
        s.calls.push(what);
        if s.fail.contains(&name) {
            Err(format!("{name} failed"))
        } else {
            Ok(())
        }
    }
}

fn without_lock(conf: &str) -> String {
    conf.lines()
        .filter(|l| !l.starts_with("lock:"))
        .map(|l| format!("{l}\n"))
        .collect()
}

impl MoveHost for Fake {
    fn config(&self, kind: Kind, vmid: u32) -> Result<Option<String>, String> {
        Ok(self.get(kind, vmid))
    }
    fn digest(&self, kind: Kind, vmid: u32) -> Result<String, String> {
        self.get(kind, vmid)
            .map(|c| format!("{:040x}", c.len()))
            .ok_or_else(|| "no config".into())
    }
    fn run_state(&self, _: Kind, vmid: u32) -> Result<Run, String> {
        Ok(self.st().run.get(&vmid).copied().unwrap_or(Run::Stopped))
    }
    fn active_tasks(&self, _: u32) -> Result<Vec<String>, String> {
        Ok(self.st().tasks.clone())
    }
    fn set_lock(&self, kind: Kind, vmid: u32, lock: &str) -> Result<(), String> {
        self.call("set_lock", format!("lock {vmid} {lock}"))?;
        let c = self.get(kind, vmid).ok_or("gone")?;
        self.conf(kind, vmid, &format!("lock: {lock}\n{c}"));
        Ok(())
    }
    fn remove_lock(&self, kind: Kind, vmid: u32, lock: &str) -> Result<(), String> {
        self.call("remove_lock", format!("unlock {vmid} {lock}"))?;
        let c = self.get(kind, vmid).ok_or("gone")?;
        match conf_lock(&c) {
            None => Ok(()),
            Some(l) if l == lock => {
                self.conf(kind, vmid, &without_lock(&c));
                Ok(())
            }
            Some(l) => Err(format!("locked ({l}), not {lock}")),
        }
    }
    fn destroy(&self, kind: Kind, vmid: u32, skiplock: bool) -> Result<(), String> {
        self.call("destroy", format!("destroy {vmid} skiplock={skiplock}"))?;
        let c = self.get(kind, vmid).ok_or("gone")?;
        if conf_lock(&c).is_some() && !skiplock {
            return Err("locked".into());
        }
        self.st().confs.remove(&(kind, vmid));
        Ok(())
    }
    fn stop_incoming(&self, vmid: u32) -> Result<(), String> {
        self.call("stop_incoming", format!("stop {vmid}"))?;
        self.st().run.insert(vmid, Run::Stopped);
        Ok(())
    }
    fn start(&self, _: Kind, vmid: u32) -> Result<(), String> {
        self.call("start", format!("start {vmid}"))?;
        self.st().run.insert(vmid, Run::Running);
        Ok(())
    }
    fn set_mounts(&self, vmid: u32, mounts: &[MountLine]) -> Result<(), String> {
        self.call("set_mounts", format!("set {vmid} {}", mounts.len()))?;
        let mut c = self.get(Kind::Lxc, vmid).ok_or("gone")?;
        for m in mounts {
            c.push_str(&format!("{}: {}\n", m.key, m.value));
        }
        self.conf(Kind::Lxc, vmid, &c);
        Ok(())
    }
    fn delete_mounts(&self, vmid: u32, keys: &[String]) -> Result<(), String> {
        self.call("delete_mounts", format!("delete {vmid} {}", keys.join(",")))?;
        let c = self.get(Kind::Lxc, vmid).ok_or("gone")?;
        let kept: String = c
            .lines()
            .filter(|l| !keys.iter().any(|k| l.starts_with(&format!("{k}:"))))
            .map(|l| format!("{l}\n"))
            .collect();
        self.conf(Kind::Lxc, vmid, &kept);
        Ok(())
    }
    fn volumes(&self, storage: &str, _: u32) -> Result<Vec<String>, String> {
        Ok(self.st().volumes.get(storage).cloned().unwrap_or_default())
    }
    fn free_volume(&self, volid: &str) -> Result<(), String> {
        self.call("free_volume", format!("free {volid}"))?;
        for v in self.st().volumes.values_mut() {
            v.retain(|x| x != volid);
        }
        Ok(())
    }
}

struct Env {
    _t: tempfile::TempDir,
    host: Fake,
    m: Migrations,
    /// A directory a bind mount may name.
    share: String,
}

fn env() -> Env {
    let t = tempfile::tempdir().unwrap();
    // The temp directory may sit behind a symlink (`/tmp` on some hosts).
    let root = std::fs::canonicalize(t.path()).unwrap();
    let share = root.join("share");
    std::fs::create_dir(&share).unwrap();
    let host = Fake::default();
    Env {
        m: Migrations::new(root.join("store"), Box::new(host.clone())),
        host,
        share: share.to_string_lossy().into_owned(),
        _t: t,
    }
}

fn expect(vmid: u32, kind: &str, role: MoveRole) -> MoveExpect {
    MoveExpect {
        vmid,
        kind: kind.into(),
        role,
        peer: "other".into(),
        storages: Vec::new(),
        mounts: Vec::new(),
    }
}

fn target(vmid: u32, kind: &str, storages: &[&str], mounts: &[MountLine]) -> MoveExpect {
    MoveExpect {
        storages: storages.iter().map(|s| s.to_string()).collect(),
        mounts: mounts.to_vec(),
        ..expect(vmid, kind, MoveRole::Target)
    }
}

fn mp(key: &str, value: String) -> MountLine {
    MountLine {
        key: key.into(),
        value,
    }
}

const VM: &str = "cores: 1\nsmbios1: uuid=1\n";
const CT: &str = "arch: amd64\nhostname: c\nrootfs: local:181/vm-181-disk-0.raw,size=1G\n";

fn is_conflict(r: Result<impl std::fmt::Debug, AgentError>) -> String {
    match r {
        Err(Conflict(m)) => m,
        other => panic!("expected a conflict, got {other:?}"),
    }
}

#[test]
fn a_source_is_announced_only_for_an_unlocked_guest_that_is_there() {
    let e = env();
    assert!(matches!(
        e.m.expect("m1", &expect(181, "qemu", MoveRole::Source)),
        Err(NotFound(_))
    ));
    e.host.conf(Kind::Qemu, 181, &format!("lock: backup\n{VM}"));
    is_conflict(e.m.expect("m1", &expect(181, "qemu", MoveRole::Source)));
    e.host.conf(Kind::Qemu, 181, VM);
    let r =
        e.m.expect("m1", &expect(181, "qemu", MoveRole::Source))
            .unwrap();
    assert_eq!((r.vmid, r.role), (181, MoveRole::Source));
    // The same announcement again is the same record; another under the id is not.
    assert_eq!(
        e.m.expect("m1", &expect(181, "qemu", MoveRole::Source))
            .unwrap(),
        r
    );
    is_conflict(e.m.expect("m1", &expect(182, "qemu", MoveRole::Source)));
    is_conflict(e.m.expect("m1", &expect(181, "qemu", MoveRole::Target)));
    // A source names neither storages nor mounts.
    assert!(matches!(
        e.m.expect(
            "m2",
            &MoveExpect {
                storages: vec!["local".into()],
                ..expect(181, "qemu", MoveRole::Source)
            }
        ),
        Err(BadRequest(_))
    ));
}

#[test]
fn a_target_is_announced_only_where_the_vmid_and_its_storages_are_free() {
    let e = env();
    e.host.conf(Kind::Lxc, 181, CT);
    // Taken by the other kind counts: a VMID is one namespace.
    is_conflict(e.m.expect("m1", &target(181, "qemu", &["local"], &[])));
    e.host.st().confs.clear();
    e.host
        .st()
        .volumes
        .insert("local".into(), vec!["local:181/vm-181-disk-0.raw".into()]);
    let why = is_conflict(e.m.expect("m1", &target(181, "qemu", &["local"], &[])));
    assert!(why.contains("already holds volumes"), "{why}");
    e.host.st().volumes.clear();
    e.m.expect("m1", &target(181, "qemu", &["local"], &[]))
        .unwrap();
    for bad in ["x/../y", "", "-a", "a b"] {
        assert!(
            matches!(
                e.m.expect("m9", &target(182, "qemu", &[bad], &[])),
                Err(BadRequest(_))
            ),
            "{bad}"
        );
    }
    assert!(matches!(
        e.m.expect("../x", &target(182, "qemu", &[], &[])),
        Err(BadRequest(_))
    ));
}

#[test]
fn a_mount_is_taken_only_if_shared_plain_and_a_real_directory() {
    let e = env();
    let ok = mp("mp0", format!("{},mp=/data,shared=1", e.share));
    assert_eq!(
        e.m.check_mounts(std::slice::from_ref(&ok)).unwrap()[0].refusal,
        None
    );
    let file = format!("{}/f", e.share);
    std::fs::write(&file, b"x").unwrap();
    let link = format!("{}-link", e.share);
    std::os::unix::fs::symlink(&e.share, &link).unwrap();
    for (bad, why) in [
        (mp("mp0", format!("{},mp=/data", e.share)), "shared=1"),
        (
            mp("mp0", format!("{},mp=/data,shared=0", e.share)),
            "shared=1",
        ),
        (
            mp("mp0", format!("{}/missing,mp=/data,shared=1", e.share)),
            "No such file",
        ),
        (
            mp("mp0", format!("{file},mp=/data,shared=1")),
            "not a directory",
        ),
        (mp("mp0", format!("{link},mp=/data,shared=1")), "symlink"),
        (
            mp("mp0", "/etc/pve,mp=/data,shared=1".into()),
            "system path",
        ),
        (mp("mp0", "/,mp=/data,shared=1".into()), "system path"),
        (
            mp("mp0", format!("{}/../share,mp=/data,shared=1", e.share)),
            "plain path",
        ),
        (mp("mp0", "/dev/sdb1,mp=/data,shared=1".into()), "device"),
        (
            mp(
                "mp0",
                "local:181/vm-181-disk-1.raw,mp=/data,shared=1".into(),
            ),
            "a volume",
        ),
        (mp("mp0", format!("{},shared=1", e.share)), "mount path"),
        (
            mp("mp0", format!("{},mp=/data,shared=1,idmap=1", e.share)),
            "property string",
        ),
        (
            mp("mp0", format!("{},mp=/data,shared=1\nlxc.x: y", e.share)),
            "mount point value",
        ),
        (mp("mp256", format!("{},mp=/data,shared=1", e.share)), "key"),
        (
            mp("lxc.mount.entry", format!("{},mp=/data,shared=1", e.share)),
            "key",
        ),
        // The agent's own store.
        (
            mp(
                "mp0",
                format!("{},mp=/data,shared=1", e.m.store_root.display()),
            ),
            "",
        ),
    ] {
        let v =
            e.m.check_mounts(std::slice::from_ref(&bad))
                .unwrap()
                .remove(0);
        let got = v.refusal.unwrap_or_else(|| panic!("{bad:?} was accepted"));
        assert!(got.contains(why), "{bad:?}: {got}");
        // And an announcement with it is refused whole.
        assert!(
            matches!(
                e.m.expect("m1", &target(181, "lxc", &[], std::slice::from_ref(&bad))),
                Err(Refused(_))
            ),
            "{bad:?}"
        );
    }
    assert!(matches!(
        e.m.expect("m1", &target(181, "qemu", &[], std::slice::from_ref(&ok))),
        Err(BadRequest(_))
    ));
    assert!(matches!(
        e.m.expect("m1", &target(181, "lxc", &[], &[ok.clone(), ok.clone()])),
        Err(BadRequest(_))
    ));
    e.m.expect("m1", &target(181, "lxc", &[], &[ok])).unwrap();
}

/// A container with one shared bind, announced as the source of `m1`.
fn shared_source(e: &Env) -> MountLine {
    let line = mp("mp0", format!("{},mp=/data,shared=1", e.share));
    e.host.conf(
        Kind::Lxc,
        181,
        &format!(
            "{CT}mp0: {}\nmp1: local:181/vm-181-disk-1.raw,mp=/v\n",
            line.value
        ),
    );
    let r =
        e.m.expect("m1", &expect(181, "lxc", MoveRole::Source))
            .unwrap();
    assert_eq!(r.mounts, vec![line.clone()]);
    line
}

#[test]
fn detach_takes_off_exactly_the_announced_shared_mounts_of_a_stopped_container() {
    let e = env();
    shared_source(&e);
    e.host.st().run.insert(181, Run::Running);
    is_conflict(e.m.detach("m1"));
    e.host.st().run.insert(181, Run::Stopped);
    e.host.st().tasks.push("UPID:x".into());
    is_conflict(e.m.detach("m1"));
    e.host.st().tasks.clear();
    assert!(e.host.calls().is_empty());
    e.m.detach("m1").unwrap();
    let c = e.host.get(Kind::Lxc, 181).unwrap();
    assert!(!c.contains("mp0:") && c.contains("mp1:"), "{c}");
    // Again: nothing to do, and nothing done.
    let n = e.host.calls().len();
    assert!(e.m.detach("m1").unwrap().done.contains("already off"));
    assert_eq!(e.host.calls().len(), n);
}

#[test]
fn detach_refuses_a_config_that_changed_or_a_bind_that_is_not_shared() {
    let e = env();
    shared_source(&e);
    // A bind added since the announcement, and not shared.
    let c = e.host.get(Kind::Lxc, 181).unwrap();
    e.host
        .conf(Kind::Lxc, 181, &format!("{c}mp2: {},mp=/x\n", e.share));
    is_conflict(e.m.detach("m1"));
    // The announced one, changed.
    e.host.conf(
        Kind::Lxc,
        181,
        &format!("{CT}mp0: {},mp=/elsewhere,shared=1\n", e.share),
    );
    is_conflict(e.m.detach("m1"));
    e.host.conf(Kind::Lxc, 181, &format!("lock: backup\n{CT}"));
    is_conflict(e.m.detach("m1"));
    assert!(e.host.calls().is_empty());
    // Not the source's call on a target's record, and not without a record.
    e.m.expect("t1", &target(190, "lxc", &[], &[])).unwrap();
    is_conflict(e.m.detach("t1"));
    assert!(matches!(e.m.detach("nope"), Err(NotFound(_))));
}

#[test]
fn restore_unlocks_puts_the_mounts_back_and_starts() {
    let e = env();
    let line = shared_source(&e);
    e.m.detach("m1").unwrap();
    // What a completed move leaves: stopped, locked `migrate`, no mounts.
    let c = e.host.get(Kind::Lxc, 181).unwrap();
    e.host.conf(Kind::Lxc, 181, &format!("lock: migrate\n{c}"));
    e.m.restore("m1", true).unwrap();
    let c = e.host.get(Kind::Lxc, 181).unwrap();
    assert!(conf_lock(&c).is_none(), "{c}");
    assert!(c.contains(&format!("mp0: {}", line.value)), "{c}");
    assert_eq!(e.host.st().run[&181], Run::Running);
    // Asked again after a lost answer: already done.
    let n = e.host.calls().len();
    assert!(e.m.restore("m1", true).unwrap().done.contains("already"));
    assert_eq!(e.host.calls().len(), n);
}

#[test]
fn restore_touches_only_a_copy_a_migration_left() {
    let e = env();
    e.host.conf(Kind::Qemu, 181, VM);
    e.m.expect("m1", &expect(181, "qemu", MoveRole::Source))
        .unwrap();
    // Another lock is not a migration's.
    e.host.conf(Kind::Qemu, 181, &format!("lock: backup\n{VM}"));
    is_conflict(e.m.restore("m1", true));
    // Locked `migrate` with a process: a migration still under way.
    e.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    e.host.st().run.insert(181, Run::Running);
    is_conflict(e.m.restore("m1", true));
    e.host.st().run.insert(181, Run::Stopped);
    e.host.st().tasks.push("UPID:x".into());
    is_conflict(e.m.restore("m1", true));
    assert!(e.host.calls().is_empty());
    e.host.st().tasks.clear();
    // Without `start` it is unlocked and left stopped.
    e.m.restore("m1", false).unwrap();
    assert_eq!(e.host.calls(), ["unlock 181 migrate"]);
    // A forgotten move permits nothing more.
    e.m.forget("m1").unwrap();
    is_conflict(e.m.restore("m1", true));
    assert!(matches!(e.m.restore("nope", true), Err(NotFound(_))));
}

/// A VM announced as the source of `m1`, then left as a completed move
/// leaves it. Returns the digest of that config.
fn left_behind(e: &Env, kind: Kind) -> String {
    let (text, name) = match kind {
        Kind::Qemu => (VM, "qemu"),
        Kind::Lxc => (CT, "lxc"),
    };
    e.host.conf(kind, 181, text);
    e.m.expect("m1", &expect(181, name, MoveRole::Source))
        .unwrap();
    e.host.conf(kind, 181, &format!("lock: migrate\n{text}"));
    e.host.digest(kind, 181).unwrap()
}

#[test]
fn retire_destroys_the_locked_stopped_copy_with_the_digest_the_caller_read() {
    for kind in [Kind::Qemu, Kind::Lxc] {
        let e = env();
        let d = left_behind(&e, kind);
        e.m.retire("m1", &d).unwrap();
        assert!(e.host.get(kind, 181).is_none());
        match kind {
            Kind::Qemu => assert_eq!(e.host.calls(), ["destroy 181 skiplock=true"]),
            Kind::Lxc => assert_eq!(
                e.host.calls(),
                ["unlock 181 migrate", "destroy 181 skiplock=false"]
            ),
        }
        // Asked again: done already, and nothing more is run.
        assert!(e.m.retire("m1", &d).unwrap().done.contains("already"));
        assert_eq!(e.host.calls().len(), if kind == Kind::Qemu { 1 } else { 2 });
    }
}

#[test]
fn retire_refuses_anything_but_that_copy() {
    let e = env();
    let d = left_behind(&e, Kind::Qemu);
    // Another config than the one the caller verified.
    is_conflict(e.m.retire("m1", &"0".repeat(40)));
    is_conflict(e.m.retire("m1", ""));
    e.host.st().run.insert(181, Run::Running);
    is_conflict(e.m.retire("m1", &d));
    e.host.st().run.insert(181, Run::Stopped);
    e.host.st().tasks.push("UPID:x".into());
    is_conflict(e.m.retire("m1", &d));
    e.host.st().tasks.clear();
    // Unlocked: the guest itself, not a copy left behind.
    e.host.conf(Kind::Qemu, 181, VM);
    let d2 = e.host.digest(Kind::Qemu, 181).unwrap();
    is_conflict(e.m.retire("m1", &d2));
    e.host.conf(Kind::Qemu, 181, &format!("lock: backup\n{VM}"));
    let d3 = e.host.digest(Kind::Qemu, 181).unwrap();
    is_conflict(e.m.retire("m1", &d3));
    assert!(e.host.calls().is_empty());
    assert!(e.host.get(Kind::Qemu, 181).is_some());
    // A target's record does not retire, and neither does no record.
    e.m.expect("t1", &target(190, "qemu", &[], &[])).unwrap();
    is_conflict(e.m.retire("t1", &d));
    assert!(matches!(e.m.retire("nope", &d), Err(NotFound(_))));
    // A guest that was never there under this record is not "already retired".
    e.host.st().confs.clear();
    assert!(matches!(e.m.retire("m1", &d), Err(NotFound(_))));
}

#[test]
fn a_container_whose_destroy_fails_is_locked_again() {
    let e = env();
    let d = left_behind(&e, Kind::Lxc);
    e.host.st().fail.push("destroy");
    let err = e.m.retire("m1", &d).unwrap_err();
    assert!(err.to_string().contains("locked `migrate` again"), "{err}");
    assert_eq!(
        conf_lock(&e.host.get(Kind::Lxc, 181).unwrap()),
        Some("migrate")
    );
}

#[test]
fn an_unfinished_arrival_is_removed_with_its_volumes() {
    // A container: a bare config locked `create`, part of a volume beside it.
    let e = env();
    e.m.expect("m1", &target(181, "lxc", &["local"], &[]))
        .unwrap();
    e.host.conf(Kind::Lxc, 181, "lock: create\n");
    e.host
        .st()
        .volumes
        .insert("local".into(), vec!["local:181/vm-181-disk-0.raw".into()]);
    e.m.remove_arrival("m1").unwrap();
    assert!(e.host.get(Kind::Lxc, 181).is_none());
    assert_eq!(
        e.host.calls(),
        [
            "unlock 181 create",
            "destroy 181 skiplock=false",
            "free local:181/vm-181-disk-0.raw"
        ]
    );
    assert!(e.m.remove_arrival("m1").unwrap().done.contains("already"));
    // A VM moved live: locked `migrate`, its QEMU waiting for the guest.
    let e = env();
    e.m.expect("m1", &target(181, "qemu", &["local"], &[]))
        .unwrap();
    e.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    e.host.st().run.insert(181, Run::Incoming);
    e.m.remove_arrival("m1").unwrap();
    assert_eq!(e.host.calls(), ["stop 181", "destroy 181 skiplock=true"]);
    // Nothing left at all is not an error.
    let e = env();
    e.m.expect("m1", &target(181, "qemu", &["local"], &[]))
        .unwrap();
    assert!(e.m.remove_arrival("m1").unwrap().done.contains("nothing"));
    assert!(e.host.calls().is_empty());
}

#[test]
fn only_an_unfinished_arrival_of_the_announced_move_is_removed() {
    let e = env();
    e.m.expect("m1", &target(181, "qemu", &["local"], &[]))
        .unwrap();
    // An arrival that finished is unlocked.
    e.host.conf(Kind::Qemu, 181, VM);
    is_conflict(e.m.remove_arrival("m1"));
    e.host.conf(Kind::Qemu, 181, &format!("lock: backup\n{VM}"));
    is_conflict(e.m.remove_arrival("m1"));
    // Locked `migrate` but really running: the guest, not a waiting process.
    e.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    e.host.st().run.insert(181, Run::Running);
    is_conflict(e.m.remove_arrival("m1"));
    e.host.st().run.insert(181, Run::Stopped);
    // The target's own task still runs.
    e.host.st().tasks.push("UPID:x".into());
    is_conflict(e.m.remove_arrival("m1"));
    e.host.st().tasks.clear();
    // A guest of the other kind holds the VMID: not this move's.
    e.host.conf(Kind::Lxc, 181, "lock: create\n");
    is_conflict(e.m.remove_arrival("m1"));
    assert!(e.host.calls().is_empty());
    // A source's record never removes an arrival; nor does a missing one.
    e.host.conf(Kind::Qemu, 190, VM);
    e.m.expect("s1", &expect(190, "qemu", MoveRole::Source))
        .unwrap();
    e.host
        .conf(Kind::Qemu, 190, &format!("lock: migrate\n{VM}"));
    is_conflict(e.m.remove_arrival("s1"));
    assert!(matches!(e.m.remove_arrival("nope"), Err(NotFound(_))));
    assert!(e.host.get(Kind::Qemu, 190).is_some());
    // A move that was ended here removes nothing afterwards, whatever sits
    // under its VMID by then.
    let e = env();
    e.m.expect("m1", &target(181, "qemu", &["local"], &[]))
        .unwrap();
    e.m.forget("m1").unwrap();
    e.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    is_conflict(e.m.remove_arrival("m1"));
    assert!(e.host.calls().is_empty());
}

#[test]
fn only_a_guests_disks_count_as_its_volumes_on_a_storage() {
    // A storage lists backups, templates and images of other guests too; a
    // backup of the same VMID is not something a move brought.
    let listing = r#"[
        {"volid":"local:181/vm-181-disk-0.raw","vmid":181,"content":"images","format":"raw"},
        {"volid":"local:181/subvol-181-disk-1.subvol","vmid":"181","content":"rootdir"},
        {"volid":"local:backup/vzdump-lxc-181-2026_12_01-00_00_00.tar.zst","vmid":181,"content":"backup"},
        {"volid":"local:182/vm-182-disk-0.raw","vmid":182,"content":"images"},
        {"volid":"local:181/vm-181-disk-9.raw","content":"images"},
        {"volid":"local:vztmpl/alpine.tar.xz","content":"vztmpl"}
    ]"#;
    assert_eq!(
        parse_volumes(listing, 181).unwrap(),
        [
            "local:181/vm-181-disk-0.raw",
            "local:181/subvol-181-disk-1.subvol"
        ]
    );
    assert!(parse_volumes("[]", 181).unwrap().is_empty());
    assert!(parse_volumes("no json", 181).is_err());
}

#[test]
fn attach_adds_the_announced_mounts_to_the_stopped_arrival() {
    let e = env();
    let line = mp("mp0", format!("{}/,mp=/data,shared=1", e.share));
    e.m.expect(
        "m1",
        &target(181, "lxc", &["local"], std::slice::from_ref(&line)),
    )
    .unwrap();
    assert!(matches!(e.m.attach("m1"), Err(NotFound(_))));
    e.host.conf(Kind::Lxc, 181, &format!("lock: migrate\n{CT}"));
    is_conflict(e.m.attach("m1"));
    e.host.conf(Kind::Lxc, 181, CT);
    e.host.st().run.insert(181, Run::Running);
    is_conflict(e.m.attach("m1"));
    e.host.st().run.insert(181, Run::Stopped);
    // The directory went away since the announcement.
    std::fs::remove_dir(&e.share).unwrap();
    assert!(matches!(e.m.attach("m1"), Err(Refused(_))));
    assert!(e.host.calls().is_empty());
    std::fs::create_dir(&e.share).unwrap();
    e.m.attach("m1").unwrap();
    assert!(e
        .host
        .get(Kind::Lxc, 181)
        .unwrap()
        .contains(&format!("mp0: {}", line.value)));
    let n = e.host.calls().len();
    assert!(e.m.attach("m1").unwrap().done.contains("already"));
    assert_eq!(e.host.calls().len(), n);
    // The key taken by something else is not overwritten.
    let e = env();
    let line = mp("mp0", format!("{},mp=/data,shared=1", e.share));
    e.m.expect("m1", &target(181, "lxc", &[], &[line])).unwrap();
    e.host.conf(
        Kind::Lxc,
        181,
        &format!("{CT}mp0: {},mp=/other,shared=1\n", e.share),
    );
    is_conflict(e.m.attach("m1"));
    assert!(e.host.calls().is_empty());
}

#[test]
fn a_new_announcement_ends_an_older_open_one_for_the_guest() {
    let e = env();
    e.host.conf(Kind::Qemu, 181, VM);
    e.m.expect("m1", &expect(181, "qemu", MoveRole::Source))
        .unwrap();
    e.m.expect("m2", &expect(181, "qemu", MoveRole::Source))
        .unwrap();
    e.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    let d = e.host.digest(Kind::Qemu, 181).unwrap();
    let why = is_conflict(e.m.retire("m1", &d));
    assert!(why.contains("superseded by m2"), "{why}");
    e.m.retire("m2", &d).unwrap();
}

#[test]
fn records_are_bounded_and_closed_ones_make_room() {
    let e = env();
    for i in 0..MAX_RECORDS {
        e.m.expect(&format!("m{i}"), &target(1000 + i as u32, "qemu", &[], &[]))
            .unwrap();
    }
    assert!(matches!(
        e.m.expect("more", &target(99_000, "qemu", &[], &[])),
        Err(Refused(_))
    ));
    e.m.forget("m0").unwrap();
    e.m.expect("more", &target(99_000, "qemu", &[], &[]))
        .unwrap();
    assert!(e.m.load("m0").unwrap().is_none());
}

#[test]
fn run_states_are_read_from_the_tools_own_words() {
    assert_eq!(parse_run(Kind::Lxc, "status: stopped\n"), Ok(Run::Stopped));
    assert_eq!(parse_run(Kind::Lxc, "status: running\n"), Ok(Run::Running));
    let vm = |q: &str| format!("cpus: 1\nqmpstatus: {q}\nstatus: running\n");
    assert_eq!(parse_run(Kind::Qemu, &vm("running")), Ok(Run::Running));
    assert_eq!(parse_run(Kind::Qemu, &vm("paused")), Ok(Run::Running));
    assert_eq!(parse_run(Kind::Qemu, &vm("inmigrate")), Ok(Run::Incoming));
    assert_eq!(parse_run(Kind::Qemu, "status: running\n"), Ok(Run::Running));
    assert!(parse_run(Kind::Qemu, "").is_err());
    assert!(parse_run(Kind::Lxc, "status: unknown\n").is_err());
}

#[test]
fn mount_values_compare_by_what_they_say() {
    assert!(same_mount("/a/,mp=/d,shared=1", "volume=/a,shared=1,mp=/d"));
    assert!(!same_mount("/a,mp=/d,shared=1", "/a,mp=/d,shared=1,ro=1"));
    assert!(!same_mount("/a,mp=/d,shared=1", "/b,mp=/d,shared=1"));
    assert!(!same_mount("/a,mp=/d,bogus=1", "/a,mp=/d,bogus=1"));
}
