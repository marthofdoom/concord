use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use concord_core::agent::{MountLine, MoveExpect, MoveRole};

use std::path::Path;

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
    /// A config that is written while the tasks are being read.
    meanwhile: Option<(Kind, u32, String)>,
    /// Directory trees that are on a network filesystem.
    network: Vec<std::path::PathBuf>,
    /// The host's storage.cfg; `None` is a file that cannot be read.
    storage_cfg: Option<String>,
    /// What a start that got in before the lock leaves to be seen after it.
    at_lock: Option<AtLock>,
}

enum AtLock {
    Running,
    Task,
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
        let mut s = self.st();
        if let Some((kind, vmid, text)) = s.meanwhile.take() {
            s.confs.insert((kind, vmid), text);
        }
        Ok(s.tasks.clone())
    }
    fn set_lock(&self, kind: Kind, vmid: u32, lock: &str) -> Result<(), String> {
        self.call("set_lock", format!("lock {vmid} {lock}"))?;
        if self.st().fail.contains(&"lock_kept") {
            return Ok(());
        }
        let c = self.get(kind, vmid).ok_or("gone")?;
        self.conf(kind, vmid, &format!("lock: {lock}\n{c}"));
        // As Proxmox's set_lock: whether the guest runs is not asked.
        let mut s = self.st();
        match s.at_lock.take() {
            Some(AtLock::Running) => drop(s.run.insert(vmid, Run::Running)),
            Some(AtLock::Task) => s.tasks.push("UPID:start".into()),
            None => {}
        }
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
    fn network_fs(&self, dir: &Path) -> Result<String, String> {
        if self.st().network.iter().any(|n| dir.starts_with(n)) {
            Ok("nfs4".into())
        } else {
            Err(format!("{}: on a local filesystem (ext4)", dir.display()))
        }
    }
    fn storage_cfg(&self) -> Result<String, String> {
        self.st()
            .storage_cfg
            .clone()
            .ok_or_else(|| "/etc/pve/storage.cfg: Input/output error".into())
    }
}

/// A fresh Proxmox host's storage.cfg.
const STORAGES: &str = "dir: local\n\tpath /var/lib/vz\n\tcontent iso,vztmpl,backup\n\n\
    lvmthin: local-lvm\n\tthinpool data\n\tvgname pve\n\tcontent rootdir,images\n";

struct Env {
    _t: tempfile::TempDir,
    root: std::path::PathBuf,
    host: Fake,
    m: Migrations,
    /// A directory a bind mount may name: the fake host has it on a network
    /// filesystem.
    share: String,
}

fn env() -> Env {
    env_with(Limits::default())
}

fn env_with(limits: Limits) -> Env {
    let t = tempfile::tempdir().unwrap();
    // The temp directory may sit behind a symlink (`/tmp` on some hosts).
    let root = std::fs::canonicalize(t.path()).unwrap();
    let share = root.join("share");
    std::fs::create_dir(&share).unwrap();
    let host = Fake::default();
    host.st().network.push(share.clone());
    host.st().storage_cfg = Some(STORAGES.into());
    Env {
        m: Migrations::new(root.join("store"), Box::new(host.clone()), limits),
        host,
        share: share.to_string_lossy().into_owned(),
        root,
        _t: t,
    }
}

impl Env {
    /// Announces a target and returns the proof its `release` would give.
    fn hash_of(&self, id: &str) -> String {
        self.m.load(id).unwrap().unwrap().proof_hash.unwrap()
    }
    /// Sets a record's announcement back by `secs`.
    fn age(&self, id: &str, secs: u64) {
        let mut r = self.m.load(id).unwrap().unwrap();
        r.created -= secs;
        self.m.save(&r).unwrap();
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
        proof_hash: None,
    }
}

fn target(vmid: u32, kind: &str, storages: &[&str], mounts: &[MountLine]) -> MoveExpect {
    MoveExpect {
        storages: storages.iter().map(|s| s.to_string()).collect(),
        mounts: mounts.to_vec(),
        ..expect(vmid, kind, MoveRole::Target)
    }
}

/// What the target's agent would answer to `release`, for a source that is
/// tested alone.
const PROOF: &str = "the-target-agents-proof";

/// A source announced with the hash of [`PROOF`].
fn source(vmid: u32, kind: &str, mounts: &[MountLine]) -> MoveExpect {
    MoveExpect {
        mounts: mounts.to_vec(),
        proof_hash: Some(proof_hash(PROOF)),
        ..expect(vmid, kind, MoveRole::Source)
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

/// A container as it arrives: unprivileged, without its bind mounts.
const UCT: &str =
    "arch: amd64\nhostname: c\nrootfs: local:181/vm-181-disk-0.raw,size=1G\nunprivileged: 1\n";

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
        e.m.expect("m1", &source(181, "lxc", std::slice::from_ref(&line)))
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
    e.m.restore("m1", true, PROOF).unwrap();
    let c = e.host.get(Kind::Lxc, 181).unwrap();
    assert!(conf_lock(&c).is_none(), "{c}");
    assert!(c.contains(&format!("mp0: {}", line.value)), "{c}");
    assert_eq!(e.host.st().run[&181], Run::Running);
    // Asked again after a lost answer: already done.
    let n = e.host.calls().len();
    assert!(e
        .m
        .restore("m1", true, PROOF)
        .unwrap()
        .done
        .contains("already"));
    assert_eq!(e.host.calls().len(), n);
}

#[test]
fn restore_touches_only_a_copy_a_migration_left() {
    let e = env();
    e.host.conf(Kind::Qemu, 181, VM);
    e.m.expect("m1", &source(181, "qemu", &[])).unwrap();
    // Another lock is not a migration's.
    e.host.conf(Kind::Qemu, 181, &format!("lock: backup\n{VM}"));
    is_conflict(e.m.restore("m1", true, PROOF));
    // Locked `migrate` with a process: a migration still under way.
    e.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    e.host.st().run.insert(181, Run::Running);
    is_conflict(e.m.restore("m1", true, PROOF));
    e.host.st().run.insert(181, Run::Stopped);
    e.host.st().tasks.push("UPID:x".into());
    is_conflict(e.m.restore("m1", true, PROOF));
    assert!(e.host.calls().is_empty());
    e.host.st().tasks.clear();
    // Without `start` it is unlocked and left stopped.
    e.m.restore("m1", false, PROOF).unwrap();
    assert_eq!(e.host.calls(), ["unlock 181 migrate"]);
    // A forgotten move permits nothing more.
    e.host
        .conf(Kind::Qemu, 182, &format!("lock: migrate\n{VM}"));
    e.m.expect("m2", &source(182, "qemu", &[])).unwrap_err();
    e.host.conf(Kind::Qemu, 182, VM);
    e.m.expect("m2", &source(182, "qemu", &[])).unwrap();
    e.host
        .conf(Kind::Qemu, 182, &format!("lock: migrate\n{VM}"));
    e.m.forget("m2").unwrap();
    is_conflict(e.m.restore("m2", true, PROOF));
    assert_eq!(e.host.calls(), ["unlock 181 migrate"]);
    assert!(matches!(e.m.restore("nope", true, PROOF), Err(NotFound(_))));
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
    e.host.conf(Kind::Qemu, 181, &format!("lock: backup\n{VM}"));
    let why = is_conflict(e.m.remove_arrival("m1"));
    assert!(why.contains("locked `backup`"), "{why}");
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
fn a_guest_seen_unlocked_has_arrived_and_is_never_removed_as_unfinished() {
    // Seen by the removal call itself, by the timer's look, or by attach.
    for seen_by in ["call", "timer"] {
        let e = env();
        e.m.expect("m1", &target(181, "qemu", &["local"], &[]))
            .unwrap();
        e.host.conf(Kind::Qemu, 181, VM);
        match seen_by {
            "call" => {
                let why = is_conflict(e.m.remove_arrival("m1"));
                assert!(why.contains("arrived"), "{why}");
            }
            _ => e.m.observe().unwrap(),
        }
        assert!(e.m.load("m1").unwrap().unwrap().arrived.is_some());
        // Later Proxmox itself migrates the guest on and leaves its copy
        // here stopped and locked `migrate`, with a disk on the storage:
        // exactly what an unfinished arrival looks like.
        e.host
            .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
        e.host
            .st()
            .volumes
            .insert("local".into(), vec!["local:181/vm-181-disk-0.raw".into()]);
        let why = is_conflict(e.m.remove_arrival("m1"));
        assert!(why.contains("arrived"), "{seen_by}: {why}");
        // Nor after the guest is gone: the volumes are not this move's.
        e.host.st().confs.clear();
        is_conflict(e.m.remove_arrival("m1"));
        assert!(e.host.calls().is_empty(), "{seen_by}");
        // And the target does not give such a copy up for a restore.
        e.host
            .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
        let why = is_conflict(e.m.release("m1"));
        assert!(why.contains("not by this agent"), "{why}");
        assert!(e.host.calls().is_empty());
    }
    // The incoming migration's own task writes the config in steps, and it
    // carries no lock between two of them: that is not an arrival.
    let e = env();
    e.m.expect("m1", &target(181, "lxc", &[], &[])).unwrap();
    e.host
        .conf(Kind::Lxc, 181, "arch: amd64\nunprivileged: 1\n");
    e.host.st().tasks.push("UPID:vzmtunnel".into());
    e.m.observe().unwrap();
    is_conflict(e.m.remove_arrival("m1"));
    assert!(e.m.load("m1").unwrap().unwrap().arrived.is_none());
    e.host.st().tasks.clear();
    // Nor is a config that the task finished writing while it was asked for.
    e.host.st().meanwhile = Some((Kind::Lxc, 181, format!("lock: migrate\n{UCT}")));
    e.m.observe().unwrap();
    assert!(e.m.load("m1").unwrap().unwrap().arrived.is_none());
    e.m.remove_arrival("m1").unwrap();
    // A guest never seen unlocked is still an unfinished arrival.
    let e = env();
    e.m.expect("m1", &target(181, "qemu", &[], &[])).unwrap();
    e.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    e.m.observe().unwrap();
    assert!(e.m.load("m1").unwrap().unwrap().arrived.is_none());
    e.m.remove_arrival("m1").unwrap();
}

#[test]
fn a_record_permits_nothing_after_its_time() {
    let ttl = Limits {
        record_ttl: Duration::from_secs(3600),
        ..Limits::default()
    };
    // The target: an unfinished copy is not removed, nor given up.
    let e = env_with(ttl.clone());
    e.m.expect("m1", &target(181, "qemu", &["local"], &[]))
        .unwrap();
    e.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    e.age("m1", 3599);
    e.m.observe().unwrap();
    assert!(e.m.load("m1").unwrap().unwrap().closed.is_none());
    e.age("m1", 2);
    let why = is_conflict(e.m.remove_arrival("m1"));
    assert!(why.contains("expired"), "{why}");
    is_conflict(e.m.release("m1"));
    is_conflict(e.m.attach("m1"));
    assert!(e.host.calls().is_empty());
    // The timer ends it too, without a call.
    let e = env_with(ttl.clone());
    e.m.expect("m1", &target(181, "qemu", &[], &[])).unwrap();
    e.age("m1", 3601);
    e.m.observe().unwrap();
    let r = e.m.load("m1").unwrap().unwrap();
    assert!(r.closed.unwrap().contains("expired"));
    // The source: neither retired nor restored.
    let e = env_with(ttl);
    e.host.conf(Kind::Qemu, 181, VM);
    e.m.expect("m1", &source(181, "qemu", &[])).unwrap();
    e.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    let d = e.host.digest(Kind::Qemu, 181).unwrap();
    e.age("m1", 3601);
    is_conflict(e.m.retire("m1", &d));
    is_conflict(e.m.restore("m1", true, PROOF));
    is_conflict(e.m.detach("m1"));
    assert!(e.host.calls().is_empty());
    // An expired record no longer counts against the bound on open ones.
    assert!(e.m.all().unwrap().iter().all(|r| r.closed.is_some()));
}

#[test]
fn a_mount_source_is_one_this_host_itself_shares() {
    let e = env();
    // A local directory that passes every path rule: `/root/.ssh` is one.
    let local = e.root.join("local");
    std::fs::create_dir(&local).unwrap();
    let line = |dir: &Path| mp("mp0", format!("{},mp=/x,shared=1", dir.display()));
    let verdict = |m: &Migrations, l: &MountLine| {
        m.check_mounts(std::slice::from_ref(l))
            .unwrap()
            .remove(0)
            .refusal
    };
    let why = verdict(&e.m, &line(&local)).unwrap();
    assert!(
        why.contains("local filesystem") && why.contains("shared_roots"),
        "{why}"
    );
    assert!(matches!(
        e.m.expect("m1", &target(181, "lxc", &[], &[line(&local)])),
        Err(Refused(_))
    ));
    // The same directory on a network filesystem is taken.
    assert_eq!(verdict(&e.m, &line(Path::new(&e.share))), None);
    // Or under a root this host's own config names; a sibling is not.
    let listed = env_with(Limits {
        shared_roots: vec![e.root.join("local")],
        ..Limits::default()
    });
    let sub = local.join("sub");
    std::fs::create_dir(&sub).unwrap();
    assert_eq!(verdict(&listed.m, &line(&local)), None);
    assert_eq!(verdict(&listed.m, &line(&sub)), None);
    let beside = e.root.join("local2");
    std::fs::create_dir(&beside).unwrap();
    assert!(verdict(&listed.m, &line(&beside)).is_some());
    // A root behind a symlink names nothing.
    let link = e.root.join("link");
    std::os::unix::fs::symlink(&local, &link).unwrap();
    let linked = env_with(Limits {
        shared_roots: vec![link],
        ..Limits::default()
    });
    assert!(verdict(&linked.m, &line(&local)).is_some());
    // Proxmox's storage mounts are network filesystems, and hold other
    // guests' disks: only a listed root opens one.
    let nas = Path::new("/mnt/pve/nas/share");
    e.host.st().network.push("/mnt/pve".into());
    let why = e.m.shared_here(nas).unwrap_err();
    assert!(why.contains("/mnt/pve"), "{why}");
    let opened = env_with(Limits {
        shared_roots: vec!["/mnt/pve/nas/share".into()],
        ..Limits::default()
    });
    // (The root does not exist here, so it still names nothing.)
    assert!(opened.m.shared_here(nas).is_err());
    // The line was vetted when the move was announced; a directory that is
    // local by the time the container arrives is not added.
    e.m.expect("m2", &target(181, "lxc", &[], &[line(Path::new(&e.share))]))
        .unwrap();
    e.host.conf(Kind::Lxc, 181, UCT);
    e.host.st().network.clear();
    assert!(matches!(e.m.attach("m2"), Err(Refused(_))));
    assert!(e.host.calls().is_empty());
}

/// `e`'s host with `cfg` as its storage.cfg and every directory on a network
/// filesystem, so only the storages decide.
fn with_storages(e: &Env, cfg: &str) {
    e.host.st().storage_cfg = Some(cfg.into());
    e.host.st().network.push("/".into());
}

#[test]
fn no_part_of_a_proxmox_storage_is_a_mount_source() {
    let e = env();
    // A directory storage on a CIFS mount that the owner put outside
    // /mnt/pve, beside a share that is no storage.
    with_storages(
        &e,
        "dir: local\n\tpath /var/lib/vz\n\ndir: nasdump\n\tpath /mnt/nasdump\n\tcontent backup,images\n\tshared 1\n",
    );
    let ok = |p: &str| e.m.shared_here(Path::new(p));
    assert_eq!(ok("/mnt/net/video/music"), Ok(()));
    assert_eq!(ok("/mnt/net"), Ok(()));
    assert_eq!(ok("/mnt/nasdump2"), Ok(()));
    // Under it, the storage itself, and above it (which would hand the
    // storage over inside a larger tree).
    for p in [
        "/mnt/nasdump/dump",
        "/mnt/nasdump/images/100",
        "/mnt/nasdump",
    ] {
        let why = ok(p).unwrap_err();
        assert!(why.contains("is in the Proxmox storage nasdump"), "{why}");
    }
    let why = ok("/mnt").unwrap_err();
    assert!(why.contains("holds the Proxmox storage"), "{why}");
    // Network storages where the owner put them, a type the agent does not
    // know, a ZFS pool with and without a mount point, the mount a directory
    // storage waits for, and Proxmox's own place for the rest.
    with_storages(
        &e,
        "nfs: nas\n\texport /tank\n\tpath /srv/nfsstore/\n\tserver 192.0.2.1\n\n\
         CIFS: win\n\tpath /media/win\n\tshare s\n\n\
         cephfs: cf\n\tpath /ceph/fs\n\n\
         cifs: bare\n\tserver 192.0.2.2\n\tshare s\n\n\
         fancy: new\n\tpath /opt/fancy\n\n\
         ZFSpool: z1\n\tpool tank/guests\n\n\
         zfspool: z2\n\tpool rpool/data\n\tmountpoint /zdata\n\n\
         dir: usb\n\tpath /media/usb/pve\n\tis_mountpoint /media/usb\n",
    );
    for p in [
        "/srv/nfsstore/dump",
        "/srv/nfsstore",
        "/srv",
        "/media/win/x",
        "/ceph/fs/x",
        "/ceph",
        "/mnt/pve/bare/dump",
        "/mnt/pve",
        "/mnt",
        "/opt/fancy/x",
        "/tank/guests/subvol-100-disk-0",
        "/tank",
        "/zdata/x",
        "/media/usb/other",
        "/var/lib/vz/dump",
    ] {
        assert!(ok(p).unwrap_err().contains("Proxmox storage"), "{p}");
    }
    assert_eq!(ok("/rpool/data"), Ok(()));
    assert_eq!(ok("/srv/nfsstore2"), Ok(()));
    assert_eq!(ok("/mnt/net/video/music"), Ok(()));
    // A file that cannot be read, or that says something this agent does
    // not understand, opens nothing: a storage may be what it missed.
    for cfg in [
        None,
        Some("dir: local\n\tpath /var/lib/vz\nstray words\n"),
        Some("\tpath /x\n"),
        Some("dir: d\n\tpath relative/dir\n"),
        Some("dir: d\n\tpath\n"),
        Some("zfspool: z\n\tsparse 1\n"),
        Some("dir local\n"),
        Some("dir: d\n\tpath /d\n\n\tcontent backup\n"),
    ] {
        e.host.st().storage_cfg = cfg.map(str::to_string);
        let why = ok("/mnt/net/video/music").unwrap_err();
        assert!(why.contains("storages could not be read"), "{cfg:?}: {why}");
    }
    let line = mp("mp0", format!("{},mp=/x,shared=1", e.share));
    assert!(matches!(
        e.m.expect("m1", &target(181, "lxc", &[], &[line])),
        Err(Refused(_))
    ));
}

#[test]
fn a_storage_is_the_directory_its_path_resolves_to() {
    let e = env();
    let dir = |n: &str| {
        let p = e.root.join(n);
        std::fs::create_dir_all(&p).unwrap();
        p
    };
    // The storage's path is a symlink to a directory elsewhere; a mount
    // source never is one, so it names the directory behind the link.
    let real = dir("nas/pve");
    let dump = dir("nas/pve/dump");
    let media = dir("nas/media");
    let link = e.root.join("pvelink");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    // A storage whose last part is not there yet, behind a link as well.
    let far = dir("far");
    let far_link = e.root.join("farlink");
    std::os::unix::fs::symlink(&far, &far_link).unwrap();
    with_storages(
        &e,
        &format!(
            "dir: linked\n\tpath {}\n\ndir: later\n\tpath {}/not/yet\n",
            link.display(),
            far_link.display()
        ),
    );
    for p in [&dump, &real, &e.root.join("nas"), &far] {
        let why = e.m.shared_here(p).unwrap_err();
        assert!(why.contains("Proxmox storage"), "{why}");
    }
    assert_eq!(e.m.shared_here(&media), Ok(()));
    // The whole way, through the line a caller sends.
    let line = |d: &Path| mp("mp0", format!("{},mp=/x,shared=1", d.display()));
    let refusal = |m: &Migrations, d: &Path| m.check_mounts(&[line(d)]).unwrap().remove(0).refusal;
    let why = refusal(&e.m, &dump).unwrap();
    assert!(why.contains("storage linked"), "{why}");
    assert_eq!(refusal(&e.m, &media), None);
    // A root listed inside a storage is root's word for that part of it,
    // and for no more; a root above a storage says nothing about it.
    let inside = env_with(Limits {
        shared_roots: vec![dump.clone()],
        ..Limits::default()
    });
    let above = env_with(Limits {
        shared_roots: vec![e.root.join("nas")],
        ..Limits::default()
    });
    let cfg = format!("dir: s\n\tpath {}\n", real.display());
    inside.host.st().storage_cfg = Some(cfg.clone());
    above.host.st().storage_cfg = Some(cfg);
    let sub = dir("nas/pve/dump/sub");
    assert_eq!(inside.m.shared_here(&dump), Ok(()));
    assert_eq!(inside.m.shared_here(&sub), Ok(()));
    assert!(inside.m.shared_here(&real).is_err());
    assert!(inside.m.shared_here(&dir("nas/pve/images")).is_err());
    assert_eq!(above.m.shared_here(&media), Ok(()));
    assert!(above.m.shared_here(&dump).is_err());
    assert!(above.m.shared_here(&real).is_err());
    assert!(above.m.shared_here(&e.root.join("nas")).is_err());
    // A listed root does not stand in for a storage file that cannot be read.
    above.host.st().storage_cfg = None;
    assert!(above.m.shared_here(&media).is_err());
}

#[test]
fn a_look_that_does_not_return_is_waited_for_once() {
    let busy = Arc::new(AtomicUsize::new(0));
    let short = Duration::from_millis(50);
    assert_eq!(within(short, &busy, || 7), Ok(7));
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let why = within(short, &busy, move || rx.recv().is_ok()).unwrap_err();
    assert!(why.contains("no answer"), "{why}");
    // While that one is out, the next is refused without a wait or a thread.
    let begun = std::time::Instant::now();
    let why = within(Duration::from_secs(60), &busy, || ()).unwrap_err();
    assert!(why.contains("earlier look"), "{why}");
    assert!(begun.elapsed() < Duration::from_secs(5));
    assert_eq!(busy.load(Ordering::SeqCst), 1);
    // It returns: looks are taken again.
    tx.send(()).unwrap();
    let begun = std::time::Instant::now();
    while busy.load(Ordering::SeqCst) != 0 {
        assert!(begun.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(within(short, &busy, || 8), Ok(8));
}

#[test]
fn storage_paths_are_read_as_proxmox_writes_them() {
    let got = storage_paths(
        "# a comment\ndir: local\n\tpath /var/lib/vz\n\tcontent iso\n  \n\tshared 0\n\n\n\
         pbs: backups\n\tdatastore d\n\tserver 192.0.2.3\n\n\
         btrfs: b\n        path /b//\n\tis_mountpoint yes\n\
         lvm: l\n\tvgname vg\n",
    )
    .unwrap();
    let got: Vec<(&str, &str)> = got
        .iter()
        .map(|(i, p)| (i.as_str(), p.to_str().unwrap()))
        .collect();
    assert_eq!(got, [("local", "/var/lib/vz"), ("b", "/b")]);
    assert_eq!(storage_paths("").unwrap(), []);
    assert_eq!(
        storage_paths("dir: root\n\tpath /\n").unwrap()[0].1,
        Path::new("/")
    );
}

#[test]
fn a_mount_line_carries_only_what_a_shared_bind_needs() {
    let e = env();
    let v = |rest: &str| {
        e.m.check_mounts(&[mp("mp0", format!("{},{rest}", e.share))])
            .unwrap()
            .remove(0)
            .refusal
    };
    for ok in [
        "mp=/data,shared=1",
        "mp=/data,shared=1,ro=1",
        "mp=/data,shared=on,backup=0,replicate=0,acl=1",
        "mp=/data,shared=1,mountoptions=nosuid;nodev;noexec",
    ] {
        assert_eq!(v(ok), None, "{ok}");
    }
    for (bad, why) in [
        ("mp=/data,shared=1,quota=1", "`quota`"),
        ("mp=/data,shared=1,size=8G", "`size`"),
        ("mp=/data,shared=1,mountoptions=suid", "mountoptions"),
        ("mp=/data,shared=1,mountoptions=nosuid;", "mountoptions"),
        ("mp=/data,shared=1,ro=maybe", "`ro=maybe`"),
        ("mp=/,shared=1", "`mp=/`"),
        ("mp=data,shared=1", "`mp=data`"),
        ("mp=/data/../etc,shared=1", "`mp=/data/../etc`"),
    ] {
        let got = v(bad).unwrap_or_else(|| panic!("{bad} was accepted"));
        assert!(got.contains(why), "{bad}: {got}");
    }
}

#[test]
fn mounts_are_added_only_to_an_unprivileged_arrival() {
    for (conf, ok) in [
        (UCT.to_string(), true),
        // Privileged: no `unprivileged` line, or 0.
        (CT.to_string(), false),
        (format!("{CT}unprivileged: 0\n"), false),
        // Root's own id mapping may map the container's root to the host's.
        (format!("{UCT}lxc.idmap: u 0 0 65536\n"), false),
        // A snapshot's section does not speak for the container.
        (format!("{CT}\n[snap]\nunprivileged: 1\n"), false),
    ] {
        let e = env();
        let line = mp("mp0", format!("{},mp=/data,shared=1", e.share));
        e.m.expect("m1", &target(181, "lxc", &[], &[line])).unwrap();
        e.host.conf(Kind::Lxc, 181, &conf);
        match (e.m.attach("m1"), ok) {
            (Ok(_), true) => assert_eq!(e.host.calls(), ["set 181 1"]),
            (Err(Refused(why)), false) => {
                assert!(why.contains("unprivileged"), "{why}");
                assert!(e.host.calls().is_empty());
            }
            (other, _) => panic!("{conf:?}: {other:?}"),
        }
    }
}

#[test]
fn a_source_refuses_a_move_planned_with_other_mounts_than_it_reads() {
    let e = env();
    let line = mp("mp0", format!("{},mp=/data,shared=1", e.share));
    e.host
        .conf(Kind::Lxc, 181, &format!("{CT}mp0: {}\n", line.value));
    let ask = |mounts: &[MountLine]| e.m.expect("m1", &source(181, "lxc", mounts));
    // None named, another path, another option, one more: all differ.
    let why = is_conflict(ask(&[]));
    assert!(why.contains("other shared bind mounts"), "{why}");
    is_conflict(ask(&[mp("mp0", "/root/.ssh,mp=/data,shared=1".into())]));
    is_conflict(ask(&[mp("mp0", format!("{},ro=1", line.value))]));
    is_conflict(ask(&[mp("mp1", line.value.clone())]));
    is_conflict(ask(&[
        line.clone(),
        mp("mp1", "/root/.ssh,mp=/x,shared=1".into()),
    ]));
    assert!(e.m.all().unwrap().is_empty());
    // The same lines, as the API renders them or with a trailing slash.
    let r = ask(&[mp("mp0", format!("{}/,mp=/data,shared=1", e.share))]).unwrap();
    assert_eq!(r.mounts, vec![line]);
    // A container without shared mounts is announced with none.
    e.host.conf(Kind::Lxc, 182, CT);
    is_conflict(e.m.expect(
        "m2",
        &source(182, "lxc", &[mp("mp0", "/root/.ssh,mp=/x,shared=1".into())]),
    ));
    e.m.expect("m2", &source(182, "lxc", &[])).unwrap();
}

/// A target that took move `m1` of VM 181, and a source announced with the
/// target's proof hash and left as a migration leaves it.
fn both_ends() -> (Env, Env) {
    let (src, tgt) = (env(), env());
    let t = tgt
        .m
        .expect("m1", &target(181, "qemu", &["local"], &[]))
        .unwrap();
    assert_eq!(t.proof_hash, Some(tgt.hash_of("m1")));
    src.host.conf(Kind::Qemu, 181, VM);
    src.m
        .expect(
            "m1",
            &MoveExpect {
                proof_hash: t.proof_hash,
                ..expect(181, "qemu", MoveRole::Source)
            },
        )
        .unwrap();
    src.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    (src, tgt)
}

#[test]
fn a_source_is_restored_only_with_the_targets_word_that_no_copy_runs_there() {
    // The guest went over and runs on the target: no proof, no restore.
    let (src, tgt) = both_ends();
    tgt.host.conf(Kind::Qemu, 181, VM);
    tgt.host.st().run.insert(181, Run::Running);
    let why = is_conflict(tgt.m.release("m1"));
    assert!(why.contains("running here"), "{why}");
    for guess in ["", "x", &tgt.hash_of("m1")] {
        assert!(matches!(src.m.restore("m1", true, guess), Err(Refused(_))));
    }
    assert!(src.host.calls().is_empty() && tgt.host.calls().is_empty());
    // Stopped, the target locks its copy before it answers.
    tgt.host.st().run.insert(181, Run::Stopped);
    let got = tgt.m.release("m1").unwrap();
    assert_eq!(tgt.host.calls(), ["lock 181 migrate"]);
    assert_eq!(
        conf_lock(&tgt.host.get(Kind::Qemu, 181).unwrap()),
        Some("migrate")
    );
    // Asked again: the same proof, nothing done twice.
    assert_eq!(tgt.m.release("m1").unwrap().proof, got.proof);
    assert_eq!(tgt.host.calls().len(), 1);
    src.m.restore("m1", true, &got.proof).unwrap();
    assert_eq!(src.host.calls(), ["unlock 181 migrate", "start 181"]);
    // The copy that was given up can now be removed, though it had arrived.
    tgt.m.remove_arrival("m1").unwrap();
    assert!(tgt.host.get(Kind::Qemu, 181).is_none());
    // (Not if it is another guest by then, locked `migrate` or not.)
    let (_, other) = both_ends();
    other.host.conf(Kind::Qemu, 181, VM);
    other.m.release("m1").unwrap();
    other.host.conf(
        Kind::Qemu,
        181,
        "lock: migrate\ncores: 8\nsmbios1: uuid=2\n",
    );
    let why = is_conflict(other.m.remove_arrival("m1"));
    assert!(why.contains("not the one that arrived"), "{why}");
    assert_eq!(other.host.calls(), ["lock 181 migrate"]);
    // The restore is done and its record ended: Proxmox later moves the
    // guest away itself, and a replay of the restore, proof and all, does
    // not start the copy that leaves behind.
    src.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    src.host.st().run.insert(181, Run::Stopped);
    let n = src.host.calls().len();
    assert!(src
        .m
        .restore("m1", true, &got.proof)
        .unwrap()
        .done
        .contains("already restored"));
    assert_eq!(src.host.calls().len(), n);
}

#[test]
fn a_target_gives_up_only_a_copy_that_cannot_run() {
    // Nothing there: the proof, and nothing done.
    let (src, tgt) = both_ends();
    let got = tgt.m.release("m1").unwrap();
    assert!(got.done.contains("no copy"), "{}", got.done);
    assert!(tgt.host.calls().is_empty());
    src.m.restore("m1", false, &got.proof).unwrap();
    // An unfinished arrival, stopped or a VM waiting for its guest.
    for run in [Run::Stopped, Run::Incoming] {
        let (_, tgt) = both_ends();
        tgt.host
            .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
        tgt.host.st().run.insert(181, run);
        tgt.m.release("m1").unwrap();
        assert!(tgt.host.calls().is_empty());
    }
    // Locked and really running, another lock, a task, the other kind.
    let (_, tgt) = both_ends();
    tgt.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    tgt.host.st().run.insert(181, Run::Running);
    is_conflict(tgt.m.release("m1"));
    tgt.host.st().run.insert(181, Run::Stopped);
    tgt.host
        .conf(Kind::Qemu, 181, &format!("lock: backup\n{VM}"));
    is_conflict(tgt.m.release("m1"));
    tgt.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    tgt.host.st().tasks.push("UPID:x".into());
    is_conflict(tgt.m.release("m1"));
    tgt.host.st().tasks.clear();
    tgt.host.conf(Kind::Lxc, 181, CT);
    is_conflict(tgt.m.release("m1"));
    assert!(tgt.host.calls().is_empty());
    assert!(!tgt.m.load("m1").unwrap().unwrap().released);
    // An arrived guest whose config is another's by now is not locked.
    let (_, tgt) = both_ends();
    tgt.host.conf(Kind::Qemu, 181, VM);
    tgt.m.observe().unwrap();
    tgt.host
        .conf(Kind::Qemu, 181, "cores: 8\nsmbios1: uuid=2\n");
    let why = is_conflict(tgt.m.release("m1"));
    assert!(why.contains("not the one that arrived"), "{why}");
    assert!(tgt.host.calls().is_empty());
    // A description or a lock is not a change of guest.
    tgt.host.conf(Kind::Qemu, 181, &format!("#note\n{VM}"));
    tgt.m.release("m1").unwrap();
    // The lock could not be set: no proof.
    let (_, tgt) = both_ends();
    tgt.host.conf(Kind::Qemu, 181, VM);
    tgt.host.st().fail.push("set_lock");
    assert!(matches!(tgt.m.release("m1"), Err(Internal(_))));
    // Nor when the tool said yes and the config shows no lock.
    let (_, tgt) = both_ends();
    tgt.host.conf(Kind::Qemu, 181, VM);
    tgt.host.st().fail.push("lock_kept");
    assert!(matches!(tgt.m.release("m1"), Err(Internal(_))));
    // A start that got in between the look and the lock (Proxmox locks a
    // running guest too): no proof, the lock taken off again, and the copy
    // not marked as given up.
    for (race, word) in [(AtLock::Running, "running"), (AtLock::Task, "UPID:start")] {
        let (_, tgt) = both_ends();
        tgt.host.conf(Kind::Qemu, 181, VM);
        tgt.host.st().at_lock = Some(race);
        let why = is_conflict(tgt.m.release("m1"));
        assert!(why.contains("started") && why.contains(word), "{why}");
        assert_eq!(tgt.host.calls(), ["lock 181 migrate", "unlock 181 migrate"]);
        assert_eq!(conf_lock(&tgt.host.get(Kind::Qemu, 181).unwrap()), None);
        assert!(!tgt.m.load("m1").unwrap().unwrap().released);
        // Stopped again later, it is given up as any arrived copy.
        tgt.host.st().run.insert(181, Run::Stopped);
        tgt.host.st().tasks.clear();
        tgt.m.release("m1").unwrap();
    }
    // The lock that cannot be taken off again stays, said as such, and a
    // repeated call still gives no proof while the guest runs.
    let (_, tgt) = both_ends();
    tgt.host.conf(Kind::Qemu, 181, VM);
    tgt.host.st().at_lock = Some(AtLock::Running);
    tgt.host.st().fail.push("remove_lock");
    match tgt.m.release("m1") {
        Err(Internal(why)) => assert!(why.contains("only root unlocks"), "{why}"),
        other => panic!("{other:?}"),
    }
    is_conflict(tgt.m.release("m1"));
    // A source's record gives nothing up, and a released copy gets no mounts.
    let (src, _) = both_ends();
    is_conflict(src.m.release("m1"));
    let e = env();
    let line = mp("mp0", format!("{},mp=/data,shared=1", e.share));
    e.m.expect("m1", &target(181, "lxc", &[], &[line])).unwrap();
    e.host.conf(Kind::Lxc, 181, UCT);
    e.m.release("m1").unwrap();
    let why = is_conflict(e.m.attach("m1"));
    assert!(why.contains("gave its copy here up"), "{why}");
}

#[test]
fn a_source_announced_without_a_proof_hash_is_not_restored() {
    let e = env();
    e.host.conf(Kind::Qemu, 181, VM);
    e.m.expect("m1", &expect(181, "qemu", MoveRole::Source))
        .unwrap();
    e.host
        .conf(Kind::Qemu, 181, &format!("lock: migrate\n{VM}"));
    let why = is_conflict(e.m.restore("m1", true, ""));
    assert!(why.contains("without the target agent's proof"), "{why}");
    assert!(e.host.calls().is_empty());
    // The hash is the source's to be given and the target's to make.
    let bad = |h: &str, role| MoveExpect {
        proof_hash: Some(h.into()),
        ..expect(182, "qemu", role)
    };
    for e2 in [
        bad("abc", MoveRole::Source),
        bad(&"G".repeat(64), MoveRole::Source),
        bad(&"a".repeat(64), MoveRole::Target),
    ] {
        assert!(matches!(e.m.expect("m2", &e2), Err(BadRequest(_))));
    }
    // The proof is in no answer but `release`'s.
    let t = e.m.expect("t1", &target(190, "qemu", &[], &[])).unwrap();
    let proof = e.m.load("t1").unwrap().unwrap().proof.unwrap();
    assert!(!serde_json::to_string(&t).unwrap().contains(&proof));
    assert_eq!(t.proof_hash, Some(proof_hash(&proof)));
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
    e.host
        .conf(Kind::Lxc, 181, &format!("lock: migrate\n{UCT}"));
    is_conflict(e.m.attach("m1"));
    e.host.conf(Kind::Lxc, 181, UCT);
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
        &format!("{UCT}mp0: {},mp=/other,shared=1\n", e.share),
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
