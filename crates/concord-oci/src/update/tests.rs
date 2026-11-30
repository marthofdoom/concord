use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;
use concord_pve::{Method, PveApi, PveError, MIN_POLL_INTERVAL};
use serde_json::{json, Map, Value};

use super::*;
use crate::reference::{Digest, Platform};
use crate::registry::{ImageConfig, OciError};

const NODE: &str = "pve-test";
const T: u32 = 181;
const S: u32 = 180;
const OLD_ROOT: &str = "tank:vm-181-disk-0";
const DATA: &str = "tank:vm-181-disk-1";

#[derive(Clone, Default)]
struct Guest {
    conf: Map<String, Value>,
    pending: Map<String, Value>,
    pdelete: BTreeSet<String>,
    running: bool,
    uptime: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum When {
    /// The call fails and does nothing.
    Before,
    /// The call takes effect, then the answer is lost.
    After,
}

#[derive(Default)]
struct State {
    guests: BTreeMap<u32, Guest>,
    gen: u64,
    volumes: BTreeSet<String>,
    /// volid -> (ctime, size) as the content listing reports them.
    stamps: BTreeMap<String, (u64, u64)>,
    clock: u64,
    destroyed: Vec<String>,
    /// volid -> the image config PVE would write (entrypoint, env, lxc).
    templates: BTreeMap<String, Value>,
    pull_image: Value,
    backups: Vec<Value>,
    /// The backup storage's `prune-backups`.
    prune: String,
    /// Make the next vzdump task fail as PVE does at its retention limit.
    vzdump_fails: bool,
    /// These backups are pruned by someone else while the next vzdump runs.
    pruned_by_vzdump: BTreeSet<String>,
    /// The status and log fixtures of the last vzdump task.
    vzdump_result: Option<(&'static str, &'static str)>,
    /// vzdump runs until its task is stopped; it then still writes its
    /// archive, as PVE's did when the capture stopped one.
    vzdump_hangs: bool,
    hung_backup: Option<Value>,
    /// Stopping the hung task does nothing.
    stop_ignored: bool,
    /// A vzdump of the guest shows in the token's active task list.
    vzdump_active: bool,
    /// The token's active task list as given, in place of the above, and
    /// which of its tasks still run.
    active_tasks: Option<Value>,
    running: BTreeSet<String>,
    /// vzdump writes its archive unprotected whatever it was asked.
    vzdump_unprotected: bool,
    /// A stopped vzdump runs on for this many status reads, then writes
    /// its archive.
    stop_polls: u32,
    stopping: bool,
    /// Unprotecting answers as usual but changes nothing.
    put_ignored: bool,
    /// Protecting these volumes again answers as usual but changes nothing.
    protect_ignored: BTreeSet<String>,
    /// The token holds Datastore.Allocate on the backup storage.
    allocate: bool,
    /// The backup storage's `max-protected-backups`.
    max_protected: Option<i64>,
    /// Every write with its parameters, for checking what vzdump was sent.
    writes: Vec<(Method, String, BTreeMap<String, String>)>,
    calls: Vec<(Method, String)>,
    fail: Option<(Method, String, When)>,
    reboot_breaks: bool,
    /// Runs as `move_volume` arrives, before PVE checks anything: an
    /// operator acting while the move is on its way.
    before_move: Option<fn(&mut State)>,
    /// Runs on the guest once the scratch container is deleted, between
    /// the preflight and the swap.
    after_scratch_delete: Option<fn(&mut Guest)>,
}

struct Fake(Mutex<State>);

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

/// The upid of the vzdump the token's active list shows for `vmid`.
fn active_upid(vmid: &str) -> String {
    format!("UPID:{NODE}:002F8EC1:0376A89B:6B0DD050:vzdump:{vmid}:user1@pve!token-1:")
}

fn upid(kind: &str) -> Value {
    json!(format!(
        "UPID:{NODE}:0000AAAA:00BBBBBB:6740C0DE:{kind}:1:root@pam:"
    ))
}

fn http(status: u16, m: &str) -> PveError {
    PveError::Http {
        status,
        message: m.into(),
        errors: None,
    }
}

fn is_vol_key(k: &str) -> bool {
    k == "rootfs" || k.starts_with("mp") || k.starts_with("unused")
}

impl State {
    fn digest(&self) -> String {
        format!("{:040x}", self.gen)
    }

    fn guest(&mut self, v: &str) -> Result<&mut Guest, PveError> {
        let v: u32 = v.parse().map_err(|_| http(400, "bad vmid"))?;
        self.guests
            .get_mut(&v)
            .ok_or_else(|| http(500, "Configuration file does not exist"))
    }

    fn apply_pending(g: &mut Guest) {
        for (k, v) in std::mem::take(&mut g.pending) {
            g.conf.insert(k, v);
        }
        for k in std::mem::take(&mut g.pdelete) {
            g.conf.remove(&k);
        }
    }

    fn destroy(&mut self, line: &str) {
        let vol = volid_of(line).to_string();
        if self.volumes.remove(&vol) {
            self.destroyed.push(vol);
        }
    }

    fn route(
        &mut self,
        m: Method,
        path: &str,
        p: &BTreeMap<String, String>,
    ) -> Result<Value, PveError> {
        let seg: Vec<String> = path
            .trim_start_matches('/')
            .split('/')
            .map(decode)
            .collect();
        let seg: Vec<&str> = seg.iter().map(String::as_str).collect();
        let arg = |k: &str| p.get(k).cloned().unwrap_or_default();
        use Method::*;
        match (m, seg.as_slice()) {
            (Get, ["cluster", "nextid"]) => {
                let v: u32 = arg("vmid").parse().unwrap();
                if self.guests.contains_key(&v) {
                    Err(http(400, "VM already exists"))
                } else {
                    Ok(json!(v.to_string()))
                }
            }
            (Get, ["access", "permissions"]) if arg("path").starts_with("/storage/") => {
                let mut privs = fixture(PERMS_STORAGE_ALLOCATE)["/storage/bk1"].clone();
                if !self.allocate {
                    privs.as_object_mut().unwrap().remove("Datastore.Allocate");
                }
                Ok(json!({ arg("path"): privs }))
            }
            (Get, ["access", "permissions"]) => {
                Ok(json!({ arg("path"): {"VM.Config.Options": 1} }))
            }
            (Get, ["storage"]) => {
                let mut bk = fixture(STORAGE_INDEX_CAP)[0].clone();
                bk["storage"] = json!("bk");
                let o = bk.as_object_mut().unwrap();
                match self.max_protected {
                    Some(n) => o.insert("max-protected-backups".into(), json!(n)),
                    None => o.remove("max-protected-backups"),
                };
                Ok(json!([{"storage": "tank", "type": "lvmthin"}, bk]))
            }
            (Get, ["nodes", _, "tasks"]) => Ok(if let Some(l) = &self.active_tasks {
                l.clone()
            } else if self.vzdump_active {
                // PVE filters by VMID; the captured entry, for this guest.
                let mut t = fixture(TASKS_ACTIVE);
                t[0]["id"] = json!(arg("vmid"));
                t[0]["upid"] = json!(active_upid(&arg("vmid")));
                t
            } else {
                fixture(TASKS_NONE)
            }),
            (Delete, ["nodes", _, "tasks", u]) if u.contains(":vzdump:") => {
                if self.stop_ignored {
                    return Ok(fixture(TASK_DELETE));
                }
                if self.stop_polls > 0 {
                    self.stopping = true;
                    return Ok(fixture(TASK_DELETE));
                }
                if let Some(b) = self.hung_backup.take() {
                    self.backups.push(b);
                }
                self.vzdump_hangs = false;
                self.vzdump_result = Some((VZ_STOP_STATUS_AFTER, VZ_STOP_LOG));
                Ok(fixture(TASK_DELETE))
            }
            (Put, ["nodes", _, "storage", _, "content", volid]) => {
                let b = self
                    .backups
                    .iter_mut()
                    .find(|b| b["volid"] == *volid)
                    .ok_or_else(|| http(500, "no such volume"))?;
                let o = b.as_object_mut().unwrap();
                if self.put_ignored {
                } else if arg("protected") == "1" {
                    if self.protect_ignored.contains(*volid) {
                        return Ok(fixture(CONTENT_PUT_PROTECTED));
                    }
                    o.insert("protected".into(), json!(1));
                } else {
                    o.remove("protected");
                }
                Ok(fixture(CONTENT_PUT_PROTECTED))
            }
            (Get, ["nodes", _, "status"]) => Ok(json!({"current-kernel": {"machine": "x86_64"}})),
            (Get, ["nodes", _, "tasks", u, "status"]) if self.active_tasks.is_some() => {
                Ok(if self.running.contains(*u) {
                    json!({"upid": u, "status": "running"})
                } else {
                    json!({"upid": u, "status": "stopped", "exitstatus": "OK"})
                })
            }
            (Get, ["nodes", _, "tasks", u, "status"])
                if self.vzdump_active && u.contains(":vzdump:") =>
            {
                Ok(fixture(VZ_STOP_STATUS_RUNNING))
            }
            (Get, ["nodes", _, "tasks", u, "status"]) if u.contains(":vzdump:") => {
                // A stopped task that has not ended yet.
                if self.stopping {
                    self.stop_polls -= 1;
                    if self.stop_polls == 0 {
                        self.stopping = false;
                        if let Some(b) = self.hung_backup.take() {
                            self.backups.push(b);
                        }
                        self.vzdump_hangs = false;
                        self.vzdump_result = Some((VZ_STOP_STATUS_AFTER, VZ_STOP_LOG));
                    }
                    return Ok(fixture(VZ_STOP_STATUS_RUNNING));
                }
                Ok(if self.vzdump_hangs {
                    fixture(VZ_STOP_STATUS_RUNNING)
                } else {
                    fixture(self.vzdump_result.map_or(VZ_STATUS_DONE, |r| r.0))
                })
            }
            (Get, ["nodes", _, "tasks", _, "log"]) => {
                Ok(fixture(self.vzdump_result.map_or(VZ_LOG_LIMIT, |r| r.1)))
            }
            (Get, ["nodes", _, "tasks", _, "status"]) => {
                Ok(json!({"status": "stopped", "exitstatus": "OK"}))
            }
            (Post, ["nodes", _, "vzdump"]) => {
                assert_eq!(arg("remove"), "0", "a backup that may prune");
                let vmid: u32 = arg("vmid").parse().unwrap();
                let protected = arg("protected") == "1";
                let gone = std::mem::take(&mut self.pruned_by_vzdump);
                self.backups
                    .retain(|b| !gone.contains(b["volid"].as_str().unwrap_or_default()));
                let own: Vec<&Value> = self
                    .backups
                    .iter()
                    .filter(|b| {
                        b["vmid"] == json!(vmid)
                            && b["volid"]
                                .as_str()
                                .is_some_and(|v| v.starts_with(&format!("{}:", arg("storage"))))
                            && b["subtype"].as_str().is_none_or(|t| t == "lxc")
                    })
                    .collect();
                let held = own.iter().filter(|b| b["protected"] == json!(1)).count() as i64;
                // VZDump.pm: protected=1 checks the protected cap and skips
                // the retention limit; otherwise remove=0 hits that limit.
                let limit: i64 = self
                    .prune
                    .split(',')
                    .filter_map(|o| o.split_once('='))
                    .filter(|(k, _)| k.starts_with("keep-") && *k != "keep-all")
                    .map(|(_, v)| v.parse::<i64>().unwrap())
                    .sum();
                let cap = self
                    .max_protected
                    .unwrap_or(if self.allocate { -1 } else { 5 });
                self.vzdump_result = if self.vzdump_fails {
                    Some((VZ_STATUS_LIMIT, VZ_LOG_LIMIT))
                } else if protected && cap > -1 && held >= cap {
                    Some((VZ_CAP_STATUS, VZ_CAP_LOG))
                } else if !protected
                    && !self.prune.contains("keep-all=1")
                    && limit > 0
                    && own.len() as i64 - held >= limit
                {
                    Some((VZ_STATUS_LIMIT, VZ_LOG_LIMIT))
                } else {
                    Some((VZ_PROT_STATUS_DONE, VZ_PROT_LOG))
                };
                if self.vzdump_result.unwrap().0 == VZ_PROT_STATUS_DONE {
                    // Shaped like the entry PVE listed after the captured run.
                    let mut e = fixture(VZ_CONTENT_PROT)[1].clone();
                    self.clock += 1;
                    e["vmid"] = json!(vmid);
                    e["ctime"] = json!(now_secs());
                    e["volid"] = json!(format!(
                        "{}:backup/vzdump-lxc-{vmid}-{}.tar.zst",
                        arg("storage"),
                        self.clock
                    ));
                    // VZDump/LXC.pm: the hostname, or CT<vmid>.
                    let name = self
                        .guests
                        .get(&vmid)
                        .and_then(|g| g.conf.get("hostname")?.as_str().map(str::to_string))
                        .unwrap_or_else(|| format!("CT{vmid}"));
                    e["notes"] = json!(arg("notes-template").replace("{{guestname}}", &name));
                    if !protected || self.vzdump_unprotected {
                        e.as_object_mut().unwrap().remove("protected");
                    }
                    if self.vzdump_hangs {
                        self.hung_backup = Some(e);
                    } else {
                        self.backups.push(e);
                    }
                }
                Ok(fixture(VZ_POST))
            }
            (Get, ["nodes", _, "storage"]) => Ok(json!([
                {"storage": "tank", "type": "lvmthin", "avail": 100u64 << 30, "content": "rootdir,images"},
                {"storage": "bk", "type": "dir", "avail": 100u64 << 30, "content": "backup,vztmpl"},
            ])),
            (Get, ["nodes", _, "storage", st, "content"]) => Ok(match arg("content").as_str() {
                "backup" => Value::Array(self.backups.clone()),
                "" => {
                    let vmid: u32 = arg("vmid").parse().unwrap();
                    Value::Array(
                        self.volumes
                            .iter()
                            .filter(|v| v.starts_with(&format!("{st}:")) && owned_by(v, vmid))
                            .map(|v| match self.stamps.get(v) {
                                Some((c, z)) => {
                                    json!({ "volid": v, "content": "rootdir", "ctime": c, "size": z })
                                }
                                None => json!({ "volid": v, "content": "rootdir" }),
                            })
                            .collect(),
                    )
                }
                _ => Value::Array(
                    self.templates
                        .keys()
                        .filter(|v| v.starts_with(&format!("{st}:")))
                        .map(|v| json!({ "volid": v }))
                        .collect(),
                ),
            }),
            (Post, ["nodes", _, "storage", st, "oci-registry-pull"]) => {
                let volid = format!("{st}:vztmpl/{}.tar", arg("filename"));
                if self.templates.contains_key(&volid) {
                    return Err(http(500, "exists"));
                }
                self.templates.insert(volid, self.pull_image.clone());
                Ok(upid("ocipull"))
            }
            (Delete, ["nodes", _, "storage", _, "content", volid]) => {
                self.templates
                    .remove(*volid)
                    .ok_or_else(|| http(500, "no such volume"))?;
                Ok(upid("imgdel"))
            }
            (Post, ["nodes", _, "lxc"]) => {
                let v: u32 = arg("vmid").parse().unwrap();
                if self.guests.contains_key(&v) {
                    return Err(http(500, "exists"));
                }
                let image = self
                    .templates
                    .get(&arg("ostemplate"))
                    .cloned()
                    .ok_or_else(|| http(500, "no template"))?;
                let rootfs = arg("rootfs");
                let (st, gib) = rootfs.split_once(':').unwrap();
                let vol = format!("{st}:vm-{v}-disk-0");
                self.volumes.insert(vol.clone());
                self.clock += 1;
                let bytes = gib.parse::<u64>().unwrap_or(1) << 30;
                self.stamps.insert(vol.clone(), (self.clock, bytes));
                let mut conf = Map::new();
                conf.insert("arch".into(), json!("amd64"));
                conf.insert("ostype".into(), json!("debian"));
                conf.insert("rootfs".into(), json!(format!("{vol},size={gib}G")));
                for k in ["hostname", "unprivileged"] {
                    conf.insert(k.into(), json!(arg(k)));
                }
                conf.insert(
                    "description".into(),
                    json!(format!("{}\n", arg("description"))),
                );
                for (k, val) in image.as_object().unwrap() {
                    conf.insert(k.clone(), val.clone());
                }
                self.guests.insert(
                    v,
                    Guest {
                        conf,
                        ..Guest::default()
                    },
                );
                self.gen += 1;
                Ok(upid("vzcreate"))
            }
            (Get, ["nodes", _, "lxc", v, "config"]) => {
                let d = self.digest();
                let mut c = self.guest(v)?.conf.clone();
                c.insert("digest".into(), json!(d));
                Ok(Value::Object(c))
            }
            (Get, ["nodes", _, "lxc", v, "pending"]) => {
                let d = self.digest();
                let g = self.guest(v)?.clone();
                let mut out = vec![json!({"key": "digest", "value": d})];
                let keys: BTreeSet<&String> = g
                    .conf
                    .keys()
                    .chain(g.pending.keys())
                    .chain(g.pdelete.iter())
                    .collect();
                for k in keys {
                    let mut e = json!({ "key": k });
                    if let Some(v) = g.conf.get(k) {
                        e["value"] = v.clone();
                    }
                    if let Some(v) = g.pending.get(k) {
                        e["pending"] = v.clone();
                    }
                    if g.pdelete.contains(k) {
                        e["delete"] = json!(1);
                    }
                    out.push(e);
                }
                Ok(Value::Array(out))
            }
            (Get, ["nodes", _, "lxc", v, "status", "current"]) => {
                let g = self.guest(v)?;
                if g.running {
                    g.uptime += 5;
                }
                let status = if g.running { "running" } else { "stopped" };
                Ok(json!({"status": status, "uptime": g.uptime}))
            }
            (Put, ["nodes", _, "lxc", v, "config"]) => {
                let d = self.digest();
                if p.get("digest").is_some_and(|x| *x != d) {
                    return Err(http(500, "digest mismatch"));
                }
                let mut freed = Vec::new();
                let g = self.guest(v)?;
                for (k, val) in p {
                    match k.as_str() {
                        "digest" => {}
                        "revert" => {
                            for r in val.split(',') {
                                g.pending.remove(r);
                                g.pdelete.remove(r);
                            }
                        }
                        "delete" => {
                            for r in val.split(',') {
                                if r.starts_with("unused") {
                                    // PVE applies this at once, running or not.
                                    if let Some(l) = g.conf.remove(r) {
                                        freed.push(l.as_str().unwrap().to_string());
                                    }
                                } else if g.running {
                                    g.pdelete.insert(r.to_string());
                                } else {
                                    g.conf.remove(r);
                                }
                            }
                        }
                        _ if g.running && (is_vol_key(k) || k == "env" || k == "entrypoint") => {
                            g.pending.insert(k.clone(), json!(val));
                        }
                        _ => {
                            g.conf.insert(k.clone(), json!(val));
                        }
                    }
                }
                for l in freed {
                    self.destroy(&l);
                }
                self.gen += 1;
                Ok(Value::Null)
            }
            (Post, ["nodes", _, "lxc", v, "move_volume"]) => {
                if let Some(hook) = self.before_move.take() {
                    hook(self);
                }
                let target: u32 = arg("target-vmid").parse().unwrap();
                let key = arg("target-volume");
                let d = self.digest();
                for k in ["digest", "target-digest"] {
                    if p.get(k).is_some_and(|x| *x != d) {
                        return Err(http(500, "config file has been modified by another user"));
                    }
                }
                if self.guests[&target].conf.contains_key(&key) {
                    return Err(http(
                        500,
                        &format!("Target volume key '{key}' is already in use"),
                    ));
                }
                let src = self
                    .guest(v)?
                    .conf
                    .remove(&arg("volume"))
                    .ok_or_else(|| http(500, "no volume"))?;
                let old = volid_of(src.as_str().unwrap()).to_string();
                let st = old.split(':').next().unwrap().to_string();
                let new = (0..)
                    .map(|k| format!("{st}:vm-{target}-disk-{k}"))
                    .find(|n| !self.volumes.contains(n))
                    .unwrap();
                self.volumes.remove(&old);
                self.volumes.insert(new.clone());
                // An LV keeps its creation time across lvrename.
                if let Some(st) = self.stamps.remove(&old) {
                    self.stamps.insert(new.clone(), st);
                }
                let tg = self.guests.get_mut(&target).unwrap();
                tg.conf.insert(key, json!(new));
                self.gen += 1;
                Ok(upid("move_volume"))
            }
            (Delete, ["nodes", _, "lxc", v]) => {
                let g = self.guest(v)?.clone();
                assert!(!g.running);
                for (k, l) in &g.conf {
                    if is_vol_key(k) {
                        self.destroy(l.as_str().unwrap());
                    }
                }
                self.guests.remove(&v.parse::<u32>().unwrap());
                if let Some(hook) = self.after_scratch_delete.take() {
                    hook(self.guests.get_mut(&T).unwrap());
                    self.gen += 1;
                }
                Ok(upid("vzdestroy"))
            }
            (Post, ["nodes", _, "lxc", v, "status", op]) => {
                let breaks = self.reboot_breaks;
                let g = self.guest(v)?;
                match *op {
                    "reboot" | "start" if breaks => {
                        g.running = false;
                        return Err(http(500, "startup for container failed"));
                    }
                    "reboot" | "start" => {
                        Self::apply_pending(g);
                        g.running = true;
                        g.uptime = 0;
                    }
                    "stop" | "shutdown" => g.running = false,
                    _ => panic!("unexpected {op}"),
                }
                self.gen += 1;
                Ok(upid(op))
            }
            _ => panic!("unexpected {m:?} {path}"),
        }
    }
}

#[async_trait]
impl PveApi for Fake {
    async fn request(
        &self,
        m: Method,
        path: &str,
        params: &[(&str, String)],
    ) -> Result<Value, PveError> {
        let mut s = self.0.lock().unwrap();
        let p: BTreeMap<String, String> = params
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        s.calls.push((m, decode(path)));
        if m != Method::Get {
            s.writes.push((m, decode(path), p.clone()));
        }
        let fail = s
            .fail
            .clone()
            .filter(|(fm, fp, _)| *fm == m && decode(path).ends_with(fp.as_str()));
        if let Some((_, _, w)) = fail {
            s.fail = None;
            if w == When::Before {
                return Err(PveError::Mock("injected".into()));
            }
            s.route(m, path, &p)?;
            return Err(PveError::Mock("injected after the effect".into()));
        }
        s.route(m, path, &p)
    }
}

// Responses captured from PVE 9.2.28 (a vzdump of a scratch container through
// the API), with node, storage, user and guest name replaced.
const VZ_POST: &str = include_str!("fixtures/vzdump_post.json");
const VZ_POST_LIMIT: &str = include_str!("fixtures/vzdump_post_limit.json");
const VZ_STATUS_RUNNING: &str = include_str!("fixtures/vzdump_status_running.json");
const VZ_STATUS_DONE: &str = include_str!("fixtures/vzdump_status_done.json");
const VZ_STATUS_LIMIT: &str = include_str!("fixtures/vzdump_status_limit.json");
const VZ_LOG_LIMIT: &str = include_str!("fixtures/vzdump_log_limit.json");
const VZ_CONTENT_BEFORE: &str = include_str!("fixtures/vzdump_content_before.json");
const VZ_CONTENT_AFTER: &str = include_str!("fixtures/vzdump_content_after.json");
// Captured from PVE 9.2.28 the same way: a protected vzdump at a retention
// limit of one, the protected cap at one, unprotecting, the storage index and
// permissions, and a vzdump stopped through DELETE tasks/{upid} (which still
// wrote its archive: the signal interrupted only the guest's shutdown).
const VZ_PROT_POST: &str = include_str!("fixtures/vzdump_prot_post.json");
const VZ_PROT_STATUS_RUNNING: &str = include_str!("fixtures/vzdump_prot_status_running.json");
const VZ_PROT_STATUS_DONE: &str = include_str!("fixtures/vzdump_prot_status_done.json");
const VZ_PROT_LOG: &str = include_str!("fixtures/vzdump_prot_log.json");
const VZ_CONTENT_PROT: &str = include_str!("fixtures/vzdump_content_prot.json");
const VZ_CONTENT_UNPROT: &str = include_str!("fixtures/vzdump_content_unprot.json");
const VZ_CAP_STATUS: &str = include_str!("fixtures/vzdump_cap_status.json");
const VZ_CAP_LOG: &str = include_str!("fixtures/vzdump_cap_log.json");
const CONTENT_PUT_PROTECTED: &str = include_str!("fixtures/content_put_protected.json");
const STORAGE_INDEX: &str = include_str!("fixtures/storage_index.json");
const STORAGE_INDEX_CAP: &str = include_str!("fixtures/storage_index_cap.json");
const PERMS_STORAGE_ALLOCATE: &str = include_str!("fixtures/perms_storage_allocate.json");
const TASKS_ACTIVE: &str = include_str!("fixtures/tasks_active_vzdump.json");
const TASKS_NONE: &str = include_str!("fixtures/tasks_active_none.json");
const TASK_DELETE: &str = include_str!("fixtures/task_delete.json");
const VZ_STOP_STATUS_RUNNING: &str = include_str!("fixtures/vzdump_stop_status_running.json");
const VZ_STOP_STATUS_AFTER: &str = include_str!("fixtures/vzdump_stop_status_after.json");
const VZ_STOP_LOG: &str = include_str!("fixtures/vzdump_stop_log.json");

fn fixture(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

struct Images(BTreeMap<String, Resolved>);

#[async_trait]
impl ImageResolver for Images {
    async fn resolve(&self, image: &ImageRef, _: &Platform) -> Result<Resolved, OciError> {
        let key = match &image.digest {
            Some(d) => d.to_string(),
            None => image.to_string(),
        };
        self.0.get(&key).cloned().ok_or(OciError::Status {
            status: 404,
            what: "manifest",
        })
    }
}

fn resolved(tag: &str, seed: &str, env: &[&str]) -> Resolved {
    Resolved {
        reference: format!("docker.io/library/nginx:{tag}").parse().unwrap(),
        index_digest: None,
        platform_digest: Digest::of(seed.as_bytes()),
        config_digest: Digest::of(format!("{seed}-config").as_bytes()),
        platform: Platform::linux_amd64(),
        config: ImageConfig {
            user: String::new(),
            working_dir: "/".into(),
            stop_signal: "SIGQUIT".into(),
            env: Some(env.iter().map(|s| s.to_string()).collect()),
            entrypoint: Some(vec!["/docker-entrypoint.sh".into()]),
            cmd: Some(vec!["nginx".into(), "-g".into(), "daemon off;".into()]),
            volumes: vec![],
        },
    }
}

/// What PVE writes into a container made from `r`.
fn pve_image(r: &Resolved) -> Value {
    json!({
        "entrypoint": merge::render_entrypoint(&r.config),
        "env": merge::render_env(&r.config),
        "lxc": [["lxc.init.cwd", "/"], ["lxc.signal.halt", "SIGQUIT"]],
    })
}

struct World {
    fake: Fake,
    images: Images,
    opts: UpdateOptions,
    _dir: tempfile::TempDir,
    old: Resolved,
    new: Resolved,
}

impl World {
    fn s(&self) -> MutexGuard<'_, State> {
        self.fake.0.lock().unwrap()
    }

    fn t(&self) -> Map<String, Value> {
        self.s().guests[&T].conf.clone()
    }

    /// The hard rule: nothing ever destroys the guest or its data.
    fn assert_safe(&self, old_root_may_go: bool) {
        let s = self.s();
        assert!(
            !s.destroyed.iter().any(|v| v == DATA),
            "data volume destroyed"
        );
        if !old_root_may_go {
            assert!(
                !s.destroyed.iter().any(|v| v == OLD_ROOT),
                "old root destroyed"
            );
        }
        let guest = format!("/lxc/{T}");
        assert!(
            !s.calls
                .iter()
                .any(|(m, p)| *m == Method::Delete && p.ends_with(&guest)),
            "the guest was deleted"
        );
        assert!(s.guests.contains_key(&T));
    }

    /// The guest as before the update.
    fn assert_untouched(&self) {
        let c = self.t();
        assert_eq!(c["rootfs"], json!(format!("{OLD_ROOT},size=4G")));
        assert_eq!(c["mp0"], json!(format!("{DATA},mp=/data,backup=1,size=1G")));
        assert_eq!(c["env"], self.old_env());
        let s = self.s();
        assert!(s.guests[&T].pending.is_empty() && s.guests[&T].pdelete.is_empty());
        assert!(!s.guests.contains_key(&S), "scratch left behind");
        assert!(
            s.templates.keys().all(|t| t == "bk:vztmpl/old.tar"),
            "template left behind"
        );
    }

    fn old_env(&self) -> Value {
        json!(format!(
            "{}\0USERVAR=1",
            merge::render_env(&self.old.config).unwrap()
        ))
    }

    fn journal(&self) -> bool {
        self.opts.journal_path().exists()
    }

    async fn run(&self) -> Result<Outcome, UpdateError> {
        run(&self.fake, &self.images, &self.opts).await
    }
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let old = resolved("1.26", "old", &["PATH=/usr/bin", "NGINX_VERSION=1.26"]);
    let new = resolved("1.27", "new", &["PATH=/usr/bin", "NGINX_VERSION=1.27"]);
    let mut target = Map::new();
    for (k, v) in [
        ("arch", json!("amd64")),
        ("ostype", json!("debian")),
        ("hostname", json!("web")),
        ("memory", json!(512)),
        ("unprivileged", json!(1)),
        ("rootfs", json!(format!("{OLD_ROOT},size=4G"))),
        ("mp0", json!(format!("{DATA},mp=/data,backup=1,size=1G"))),
        (
            "entrypoint",
            json!(merge::render_entrypoint(&old.config).unwrap()),
        ),
        (
            "env",
            json!(format!(
                "{}\0USERVAR=1",
                merge::render_env(&old.config).unwrap()
            )),
        ),
        (
            "lxc",
            json!([["lxc.init.cwd", "/"], ["lxc.signal.halt", "SIGQUIT"]]),
        ),
    ] {
        target.insert(k.into(), v);
    }
    let mut st = State::default();
    st.guests.insert(
        T,
        Guest {
            conf: target,
            running: true,
            uptime: 100,
            ..Guest::default()
        },
    );
    st.volumes.extend([OLD_ROOT.to_string(), DATA.to_string()]);
    st.stamps.insert(OLD_ROOT.into(), (1, 4 << 30));
    st.stamps.insert(DATA.into(), (2, 1 << 30));
    st.clock = 10;
    st.templates.insert("bk:vztmpl/old.tar".into(), Value::Null);
    st.pull_image = pve_image(&new);
    st.backups.push(json!({
        "volid": format!("bk:backup/vzdump-lxc-{T}-x.tar.zst"),
        "vmid": T,
        "ctime": now_secs() - 60,
    }));

    st.prune = "keep-all=1".into();

    let mut opts = UpdateOptions::new(NODE, T, dir.path().into(), dir.path().join("record.json"));
    opts.template_storage = "bk".into();
    opts.backup_storage = Some("bk".into());
    opts.scratch_vmids = 180..=189;
    opts.poll_interval = MIN_POLL_INTERVAL;
    opts.task_timeout = Duration::from_secs(5);
    opts.settle = Duration::ZERO;
    opts.reference = Some(new.reference.clone());
    let mut store = RecordStore::open(&opts.record_path).unwrap();
    store
        .put(
            NODE,
            T,
            DeployedImage::from_resolved(&old, "bk:vztmpl/old.tar", 0),
        )
        .unwrap();
    let mut map = BTreeMap::new();
    map.insert(new.reference.to_string(), new.clone());
    map.insert(old.reference.to_string(), old.clone());
    map.insert(old.platform_digest.to_string(), old.clone());
    map.insert(new.platform_digest.to_string(), new.clone());
    World {
        fake: Fake(Mutex::new(st)),
        images: Images(map),
        opts,
        _dir: dir,
        old,
        new,
    }
}

fn assert_updated(w: &World, park: &str, old_volid: &str) {
    let c = w.t();
    let root = c["rootfs"].as_str().unwrap();
    assert_ne!(volid_of(root), old_volid);
    assert!(owned_by(volid_of(root), T));
    assert!(root.ends_with(",size=4G"), "{root}");
    assert_eq!(c[park], json!(old_volid));
    assert_eq!(c["mp0"], json!(format!("{DATA},mp=/data,backup=1,size=1G")));
    let env = c["env"].as_str().unwrap();
    assert!(
        env.contains("NGINX_VERSION=1.27") && env.contains("USERVAR=1") && !env.contains("1.26"),
        "{env:?}"
    );
    let s = w.s();
    assert!(!s.guests.contains_key(&S));
    assert!(s.guests[&T].running && s.guests[&T].pending.is_empty());
}

#[tokio::test]
async fn update_then_commit() {
    let w = world();
    let out = w.run().await.unwrap();
    let Outcome::Verified {
        park_key,
        old_volid,
        ..
    } = out
    else {
        panic!("{out:?}")
    };
    assert_eq!(
        (park_key.as_str(), old_volid.as_str()),
        ("unused0", OLD_ROOT)
    );
    assert_updated(&w, "unused0", OLD_ROOT);
    w.assert_safe(false);
    assert!(!w.s().destroyed.iter().any(|v| v == "tank:vm-181-disk-2"));
    let rec = RecordStore::open(&w.opts.record_path).unwrap();
    assert_eq!(
        rec.get(NODE, T).unwrap().platform_digest,
        w.new.platform_digest
    );
    assert!(w.journal());

    let again = recover(&w.fake, &w.images, &w.opts).await.unwrap();
    assert!(matches!(again, Outcome::AwaitingCommit { .. }));
    let c = commit(&w.fake, &w.images, &w.opts).await.unwrap();
    assert_eq!(
        c,
        Outcome::Committed {
            freed: OLD_ROOT.into(),
            backup: Some(format!("bk:backup/vzdump-lxc-{T}-11.tar.zst")),
        }
    );
    assert_eq!(w.s().destroyed, vec![OLD_ROOT.to_string()]);
    assert!(!w.t().contains_key("unused0"));
    w.assert_safe(true);
    assert!(!w.journal());
}

#[tokio::test]
async fn preflight_lists_every_reason_and_writes_nothing() {
    let w = world();
    {
        let mut s = w.s();
        let g = s.guests.get_mut(&T).unwrap();
        g.conf.insert("protection".into(), json!(1));
        g.conf
            .insert("mp0".into(), json!(format!("{DATA},mp=/data,size=1G")));
        g.conf.insert("mp1".into(), json!("/srv/conf,mp=/etc/app"));
        g.conf.insert("mp2".into(), json!("/srv/bulk,mp=/bulk"));
        s.backups.clear();
    }
    let mut o = w.opts.clone();
    o.binds = vec![("/srv/conf".into(), BindClass::Configuration)];
    o.backup_storage = None;
    let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &o).await else {
        panic!()
    };
    for needle in [
        "protected",
        "mp0 is left out of backups",
        "mp1 is a configuration bind",
        "mp2 is a bind mount nobody classified",
        "no backup storage is named",
    ] {
        assert!(
            why.iter().any(|r| r.contains(needle)),
            "{needle} missing from {why:?}"
        );
    }
    assert!(w.s().calls.iter().all(|(m, _)| *m == Method::Get));
    let e = UpdateError::Refused(why).not_supported().unwrap();
    assert!(e.to_string().contains("oci update"));
}

#[tokio::test]
async fn preflight_refuses_a_bind_given_two_classes() {
    let w = world();
    w.s()
        .guests
        .get_mut(&T)
        .unwrap()
        .conf
        .insert("mp1".into(), json!("/srv/conf/,mp=/etc/app"));
    for binds in [
        vec![
            ("/srv/conf".to_string(), BindClass::Bulk),
            ("/srv/conf".to_string(), BindClass::Configuration),
        ],
        vec![
            ("/srv/conf/".to_string(), BindClass::Bulk),
            ("/srv/conf".to_string(), BindClass::Configuration),
        ],
    ] {
        let mut o = w.opts.clone();
        o.binds = binds;
        let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &o).await else {
            panic!("{:?} was not refused", o.binds)
        };
        assert_eq!(
            why,
            ["bind source /srv/conf is given two different classes; name it once, as bulk, read-only or configuration"]
        );
    }
    // The same class twice is no contradiction.
    let mut o = w.opts.clone();
    o.binds = vec![
        ("/srv/conf/".to_string(), BindClass::Bulk),
        ("/srv/conf".to_string(), BindClass::Bulk),
    ];
    preflight(&w.fake, &w.images, &o).await.unwrap();
}

#[tokio::test]
async fn refuses_unknown_old_image_unless_defaults_accepted() {
    let w = world();
    let mut images = BTreeMap::new();
    images.insert(w.new.reference.to_string(), w.new.clone());
    images.insert(w.new.platform_digest.to_string(), w.new.clone());
    let images = Images(images);
    let Err(UpdateError::Refused(why)) = preflight(&w.fake, &images, &w.opts).await else {
        panic!()
    };
    assert!(
        why.iter().any(|r| r.contains("old image's config")),
        "{why:?}"
    );
    let mut o = w.opts.clone();
    o.accept_image_defaults = true;
    let out = run(&w.fake, &images, &o).await.unwrap();
    assert!(matches!(out, Outcome::Verified { .. }));
    assert_eq!(
        w.t()["env"],
        json!(merge::render_env(&w.new.config).unwrap())
    );
    w.assert_safe(false);
}

#[tokio::test]
async fn refuses_up_to_date_and_image_volume_not_covered() {
    let mut w = world();
    let mut new = w.new.clone();
    new.config.volumes = vec!["/var/cache/nginx".into(), "/data/x".into()];
    w.images.0.insert(new.reference.to_string(), new);
    let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &w.opts).await else {
        panic!()
    };
    assert_eq!(why.len(), 1, "{why:?}");
    assert!(why[0].contains("/var/cache/nginx"));
    let mut o = w.opts.clone();
    o.reference = Some(w.old.reference.clone());
    let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &o).await else {
        panic!()
    };
    assert!(why.iter().any(|r| r.contains("no update")), "{why:?}");
}

#[tokio::test]
async fn render_mismatch_is_refused_and_undone() {
    let w = world();
    w.s().pull_image["entrypoint"] = json!("/docker-entrypoint.sh nginx -g daemon off;");
    let e = w.run().await.unwrap_err();
    assert!(matches!(e, UpdateError::Undone { .. }), "{e}");
    assert!(e.to_string().contains("rendered"));
    w.assert_untouched();
    w.assert_safe(false);
    assert!(!w.journal());
}

#[tokio::test]
async fn every_step_failure_is_undone_or_rolled_back() {
    let points: &[(Method, &str, bool)] = &[
        (Method::Post, "/oci-registry-pull", false),
        (Method::Post, "/nodes/pve-test/lxc", false),
        (Method::Put, "/lxc/180/config", false),
        (Method::Post, "/move_volume", false),
        (Method::Delete, "/lxc/180", false),
        (Method::Put, "/lxc/181/config", true),
        (Method::Post, "/status/reboot", true),
    ];
    for &(m, suffix, after_swap) in points {
        for when in [When::Before, When::After] {
            let w = world();
            w.s().fail = Some((m, suffix.into(), when));
            let e = w.run().await.unwrap_err();
            let ctx = format!("{m:?} {suffix} {when:?}: {e}");
            w.assert_safe(false);
            assert!(!w.journal(), "{ctx}");
            let swap_taken =
                after_swap && !(suffix.ends_with("181/config") && when == When::Before);
            if swap_taken {
                assert!(matches!(e, UpdateError::RolledBack { .. }), "{ctx}");
                let c = w.t();
                assert_eq!(c["rootfs"], json!(format!("{OLD_ROOT},size=4G")), "{ctx}");
                assert_eq!(c["env"], w.old_env(), "{ctx}");
                assert!(owned_by(c["unused0"].as_str().unwrap(), T), "{ctx}");
                assert!(w.s().guests[&T].running);
            } else {
                assert!(matches!(e, UpdateError::Undone { .. }), "{ctx}");
                w.assert_untouched();
                assert!(!w.t().contains_key("unused0"), "{ctx}");
            }
            let rec = RecordStore::open(&w.opts.record_path).unwrap();
            assert_eq!(
                rec.get(NODE, T).unwrap().platform_digest,
                w.old.platform_digest,
                "{ctx}"
            );
        }
    }
}

#[tokio::test]
async fn recovers_from_a_crash_after_every_step() {
    use Step::*;
    for step in [
        Planned,
        BackingUp,
        BackedUp,
        Pulled,
        ScratchCreating,
        ScratchCreated,
        ScratchMounted,
        Moving,
        Moved,
        ScratchDeleted,
        SwapRequested,
        Swapped,
        Restarted,
        Verified,
    ] {
        let mut w = world();
        w.opts.faults.crash_after = Some(step);
        let e = w.run().await.unwrap_err();
        assert!(
            matches!(e, UpdateError::Crashed(s) if s == step),
            "{step:?}: {e}"
        );
        assert!(w.journal());
        w.opts.faults = Faults::default();
        let out = recover(&w.fake, &w.images, &w.opts).await.unwrap();
        w.assert_safe(false);
        if step <= SwapRequested {
            assert!(matches!(out, Outcome::Undone(_)), "{step:?}: {out:?}");
            w.assert_untouched();
            assert!(!w.t().contains_key("unused0"), "{step:?}");
            assert!(!w.journal());
            let again = recover(&w.fake, &w.images, &w.opts).await.unwrap_err();
            assert!(matches!(
                again,
                UpdateError::Journal(JournalError::Missing(_))
            ));
        } else {
            assert!(
                matches!(
                    out,
                    Outcome::Verified { .. } | Outcome::AwaitingCommit { .. }
                ),
                "{step:?}: {out:?}"
            );
            assert_updated(&w, "unused0", OLD_ROOT);
            let again = recover(&w.fake, &w.images, &w.opts).await.unwrap();
            assert!(matches!(again, Outcome::AwaitingCommit { .. }), "{step:?}");
        }
    }
}

#[tokio::test]
async fn crash_while_rolling_back_or_committing_recovers() {
    for step in [Step::RollingBack, Step::Committing] {
        let mut w = world();
        w.run().await.unwrap();
        w.opts.faults.crash_after = Some(step);
        let e = if step == Step::RollingBack {
            rollback(&w.fake, &w.images, &w.opts).await
        } else {
            commit(&w.fake, &w.images, &w.opts).await
        }
        .unwrap_err();
        assert!(matches!(e, UpdateError::Crashed(_)));
        w.opts.faults = Faults::default();
        let out = recover(&w.fake, &w.images, &w.opts).await.unwrap();
        if step == Step::RollingBack {
            assert!(matches!(out, Outcome::RolledBack(_)), "{out:?}");
            assert_eq!(w.t()["rootfs"], json!(format!("{OLD_ROOT},size=4G")));
            w.assert_safe(false);
        } else {
            assert!(matches!(out, Outcome::Committed { .. }));
            w.assert_safe(true);
        }
        assert!(!w.journal());
    }
}

#[tokio::test]
async fn forced_rollback_then_update_again() {
    let mut w = world();
    w.opts.faults.fail_verify = true;
    let e = w.run().await.unwrap_err();
    assert!(matches!(e, UpdateError::RolledBack { .. }), "{e}");
    assert!(w.s().templates.keys().all(|t| t == "bk:vztmpl/old.tar"));
    let parked = w.t()["unused0"].as_str().unwrap().to_string();
    assert_eq!(w.t()["rootfs"], json!(format!("{OLD_ROOT},size=4G")));
    assert_eq!(w.t()["env"], w.old_env());
    w.assert_safe(false);

    w.opts.faults = Faults::default();
    let out = w.run().await.unwrap();
    let Outcome::Verified { park_key, .. } = out else {
        panic!()
    };
    assert_eq!(park_key, "unused1");
    assert_updated(&w, "unused1", OLD_ROOT);
    assert_eq!(w.t()["unused0"], json!(parked));
    commit(&w.fake, &w.images, &w.opts).await.unwrap();
    assert_eq!(w.s().destroyed, vec![OLD_ROOT.to_string()]);
    w.assert_safe(true);
}

#[tokio::test]
async fn failed_rollback_stops_the_guest_and_keeps_the_journal() {
    let w = world();
    w.run().await.unwrap();
    w.s().reboot_breaks = true;
    let e = rollback(&w.fake, &w.images, &w.opts).await.unwrap_err();
    let UpdateError::RollbackFailed { state, .. } = &e else {
        panic!("{e}")
    };
    assert!(state.contains("stopped"), "{state}");
    assert!(!w.s().guests[&T].running);
    assert!(w.journal());
    w.assert_safe(false);
    w.s().reboot_breaks = false;
    let out = recover(&w.fake, &w.images, &w.opts).await.unwrap();
    assert!(matches!(out, Outcome::RolledBack(_)), "{out:?}");
    assert_eq!(w.t()["rootfs"], json!(format!("{OLD_ROOT},size=4G")));
    assert!(w.s().guests[&T].running);
    w.assert_safe(false);
}

#[tokio::test]
async fn stopped_guest_is_updated_and_stays_stopped() {
    let w = world();
    w.s().guests.get_mut(&T).unwrap().running = false;
    let out = w.run().await.unwrap();
    assert!(matches!(out, Outcome::Verified { .. }), "{out:?}");
    assert!(!w.s().guests[&T].running);
    assert!(!w
        .s()
        .calls
        .iter()
        .any(|(_, p)| p.contains("/status/reboot") || p.contains("/status/start")));
    w.assert_safe(false);
}

#[tokio::test]
async fn a_second_update_waits_for_the_first() {
    use std::os::unix::fs::PermissionsExt;
    let w = world();
    w.run().await.unwrap();
    let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &w.opts).await else {
        panic!()
    };
    assert!(why.iter().any(|r| r.contains("journal exists")));
    let mode = std::fs::metadata(w.opts.journal_path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn helpers() {
    assert_eq!(parse_size("8G"), Some(8 << 30));
    assert_eq!(parse_size("512M"), Some(512 << 20));
    assert_eq!(parse_size("x"), None);
    assert_eq!(
        rootfs_line("a:vm-1-disk-0,size=8G,acl=1", "a:vm-1-disk-3", "8G"),
        "a:vm-1-disk-3,acl=1,size=8G"
    );
    assert!(owned_by("st:181/vm-181-disk-1.raw", 181));
    assert!(!owned_by("st:vm-1810-disk-1", 181));
    assert!(rename_supported("dir", "st:181/subvol-181-disk-0.subvol").is_err());
    assert!(rename_supported("dir", "st:181/vm-181-disk-0.raw").is_ok());
    assert!(rename_supported("lvm", "st:vm-181-disk-0.qcow2").is_err());
    assert!(rename_supported("lvmthin", "st:vm-181-disk-0").is_ok());
    assert!(rename_supported("pbs", "st:x").is_err());
}

/// What `pct set --delete mp0` does to a stopped guest: the volume goes to
/// the lowest free unusedN.
fn detach_mp0(g: &mut Guest) {
    let line = g.conf.remove("mp0").unwrap();
    let key = (0..)
        .map(|n| format!("unused{n}"))
        .find(|k| !g.conf.contains_key(k))
        .unwrap();
    g.conf.insert(key, json!(volid_of(line.as_str().unwrap())));
}

fn detach_mp0_of_t(s: &mut State) {
    detach_mp0(s.guests.get_mut(&T).unwrap());
    s.gen += 1;
}

#[tokio::test]
async fn crash_at_moving_then_mp0_detached_into_the_park_key_is_kept() {
    let mut w = world();
    w.opts.faults.crash_after = Some(Step::Moving);
    assert!(matches!(
        w.run().await,
        Err(UpdateError::Crashed(Step::Moving))
    ));
    detach_mp0_of_t(&mut w.s());
    assert_eq!(w.t()["unused0"], json!(DATA));
    w.opts.faults = Faults::default();
    let out = recover(&w.fake, &w.images, &w.opts).await.unwrap();
    assert!(matches!(out, Outcome::Undone(_)), "{out:?}");
    w.assert_safe(false);
    assert_eq!(w.t()["unused0"], json!(DATA));
    assert!(!w.s().guests.contains_key(&S));
}

#[tokio::test]
async fn mp0_detached_while_the_move_is_sent_is_kept() {
    let w = world();
    w.s().before_move = Some(detach_mp0_of_t);
    let e = w.run().await.unwrap_err();
    assert!(matches!(e, UpdateError::Undone { .. }), "{e}");
    w.assert_safe(false);
    assert_eq!(w.t()["unused0"], json!(DATA));
    assert!(!w.s().guests.contains_key(&S));
    assert!(!w.journal());
}

#[tokio::test]
async fn guest_edited_before_the_swap_refuses_and_keeps_the_edit() {
    type Edit = fn(&mut Guest);
    let edits: [(Edit, &str); 5] = [
        (
            |g| {
                let e = g.conf["env"].as_str().unwrap().to_string();
                g.conf.insert("env".into(), json!(format!("{e}\0EDITED=1")));
            },
            "env",
        ),
        (
            |g| {
                g.conf.insert("entrypoint".into(), json!("/bin/edited"));
            },
            "entrypoint",
        ),
        (
            |g| {
                g.conf.insert(
                    "rootfs".into(),
                    json!(format!("{OLD_ROOT},size=4G,quota=1")),
                );
            },
            "rootfs",
        ),
        (
            |g| {
                g.conf.insert(
                    "mp0".into(),
                    json!(format!("{DATA},mp=/data,backup=1,size=1G,ro=1")),
                );
            },
            "mount",
        ),
        (detach_mp0, "mount"),
    ];
    for (edit, what) in edits {
        let w = world();
        w.s().after_scratch_delete = Some(edit);
        let e = w.run().await.unwrap_err();
        let UpdateError::Undone { cause, .. } = &e else {
            panic!("{what}: {e}");
        };
        assert!(
            cause.contains("changed since the preflight"),
            "{what}: {cause}"
        );
        w.assert_safe(false);
        let mut expect = Guest {
            conf: world().t(),
            ..Guest::default()
        };
        // While the edit lands, the new volume holds unused0.
        expect.conf.insert("unused0".into(), json!("new"));
        edit(&mut expect);
        expect.conf.remove("unused0");
        assert_eq!(
            w.t(),
            expect.conf,
            "{what}: the edit must survive, nothing added"
        );
        assert!(!w.journal());
    }
}

#[tokio::test]
async fn volume_renamed_by_a_cut_short_move_is_reported_not_deleted() {
    let mut w = world();
    w.opts.faults.crash_after = Some(Step::Moving);
    assert!(w.run().await.is_err());
    // PVE renamed the scratch volume to the guest's name, then died before
    // writing either config.
    let orphan = "tank:vm-181-disk-2";
    {
        let mut s = w.s();
        assert!(s.volumes.remove("tank:vm-180-disk-0"));
        s.volumes.insert(orphan.into());
    }
    w.opts.faults = Faults::default();
    let Outcome::Undone(notes) = recover(&w.fake, &w.images, &w.opts).await.unwrap() else {
        panic!()
    };
    let n = notes.join("\n");
    assert!(n.contains(&format!("config unused0={orphan}")), "{n}");
    assert!(w.s().volumes.contains(orphan));
    assert!(!w.s().destroyed.iter().any(|v| v == orphan));
    w.assert_safe(false);
}

#[tokio::test]
async fn parked_volumes_are_listed_and_freed_only_on_request() {
    let mut w = world();
    w.opts.faults.fail_verify = true;
    assert!(matches!(w.run().await, Err(UpdateError::RolledBack { .. })));
    let parked = w.t()["unused0"].as_str().unwrap().to_string();
    let path = parked_path(&w.opts.journal_dir, NODE, T);
    let list = journal::read_parked(&path).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].volid, parked);

    // A forged entry for the data volume, detached so it looks parked.
    detach_mp0_of_t(&mut w.s());
    let mut forged = list.clone();
    forged.push(journal::Parked {
        key: "unused1".into(),
        volid: DATA.into(),
        image: "x".into(),
        since: 0,
        plan_volids: vec![DATA.into()],
        stamp: None,
    });
    journal::write_parked(&path, &forged).unwrap();

    w.opts.faults = Faults::default();
    let plan = preflight(&w.fake, &w.images, &w.opts).await.unwrap();
    assert!(plan.summary().join("\n").contains(&parked));

    let dry = discard_parked(&w.fake, &w.opts, false).await.unwrap();
    assert!(dry.iter().any(|n| n.contains("would free")), "{dry:?}");
    assert!(w.t().contains_key("unused0"));
    let done = discard_parked(&w.fake, &w.opts, true).await.unwrap();
    assert!(done.iter().any(|n| n.contains("freed")), "{done:?}");
    assert!(!w.t().contains_key("unused0"));
    assert_eq!(w.t()["unused1"], json!(DATA));
    assert_eq!(w.s().destroyed, vec![parked]);
    w.assert_safe(false);
    // The forged entry stays listed and untouched.
    assert_eq!(journal::read_parked(&path).unwrap().len(), 1);
}

/// Frees the volume `key` holds by hand, as `pct set --delete` would, then
/// creates a new disk that PVE names the same, left at the same key. It
/// keeps the original's size, so only the ctime tells the two apart.
fn reuse_name_at(s: &mut State, key: &str) -> String {
    let vol = s.guests[&T].conf[key].as_str().unwrap().to_string();
    assert!(s.volumes.contains(&vol));
    let (_, size) = s.stamps.remove(&vol).unwrap();
    s.clock += 1000;
    s.stamps.insert(vol.clone(), (s.clock, size));
    s.gen += 1;
    vol
}

#[tokio::test]
async fn crash_after_the_move_then_name_reused_frees_nothing() {
    let mut w = world();
    w.opts.faults.crash_after = Some(Step::Moved);
    assert!(w.run().await.is_err());
    let vol = reuse_name_at(&mut w.s(), "unused0");
    w.opts.faults = Faults::default();
    let Outcome::Undone(notes) = recover(&w.fake, &w.images, &w.opts).await.unwrap() else {
        panic!()
    };
    let n = notes.join("\n");
    assert!(n.contains("a different volume under the same name"), "{n}");
    assert!(n.contains("delete=unused0"), "{n}");
    assert_eq!(w.t()["unused0"], json!(vol));
    assert!(!w.s().destroyed.contains(&vol));
    assert!(!w.s().guests.contains_key(&S));
}

#[tokio::test]
async fn move_result_not_journaled_then_key_refilled_frees_nothing() {
    let mut w = world();
    w.opts.faults.crash_after = Some(Step::Moving);
    assert!(w.run().await.is_err());
    {
        let mut s = w.s();
        // The move ran in full and only the journal write after it was lost.
        let line = s
            .guests
            .get_mut(&S)
            .unwrap()
            .conf
            .remove(SCRATCH_MP)
            .unwrap();
        let old = volid_of(line.as_str().unwrap()).to_string();
        let new = "tank:vm-181-disk-2".to_string();
        s.volumes.remove(&old);
        s.volumes.insert(new.clone());
        let st = s.stamps.remove(&old).unwrap();
        s.stamps.insert(new.clone(), st);
        s.guests
            .get_mut(&T)
            .unwrap()
            .conf
            .insert("unused0".into(), json!(new));
        s.gen += 1;
        // Then the operator freed it and a later disk took its name and key.
        reuse_name_at(&mut s, "unused0");
    }
    w.opts.faults = Faults::default();
    let Outcome::Undone(notes) = recover(&w.fake, &w.images, &w.opts).await.unwrap() else {
        panic!()
    };
    let n = notes.join("\n");
    assert!(n.contains("cannot prove"), "{n}");
    assert_eq!(w.t()["unused0"], json!("tank:vm-181-disk-2"));
    assert!(!w.s().destroyed.iter().any(|v| v == "tank:vm-181-disk-2"));
    w.assert_safe(false);
}

#[tokio::test]
async fn parked_volume_replaced_under_its_name_is_not_freed() {
    let mut w = world();
    w.opts.faults.fail_verify = true;
    assert!(matches!(w.run().await, Err(UpdateError::RolledBack { .. })));
    let vol = reuse_name_at(&mut w.s(), "unused0");
    w.opts.faults = Faults::default();
    let done = discard_parked(&w.fake, &w.opts, true).await.unwrap();
    let n = done.join("\n");
    assert!(n.contains("a different volume under the same name"), "{n}");
    assert_eq!(w.t()["unused0"], json!(vol));
    assert!(!w.s().destroyed.contains(&vol));
    let path = parked_path(&w.opts.journal_dir, NODE, T);
    assert_eq!(journal::read_parked(&path).unwrap().len(), 1);
}

#[tokio::test]
async fn parked_volume_without_a_readable_stamp_is_not_freed() {
    let mut w = world();
    w.opts.faults.fail_verify = true;
    assert!(matches!(w.run().await, Err(UpdateError::RolledBack { .. })));
    w.s().stamps.clear();
    w.opts.faults = Faults::default();
    let done = discard_parked(&w.fake, &w.opts, true).await.unwrap();
    assert!(done.join("\n").contains("left alone"), "{done:?}");
    let vol = w.t()["unused0"].as_str().unwrap().to_string();
    assert!(!w.s().destroyed.contains(&vol));
}

#[tokio::test]
async fn adopt_by_tag_shows_then_records_only_when_confirmed() {
    let mut w = world();
    w.opts.record_path = w._dir.path().join("fresh.json");
    let r: ImageRef = "docker.io/library/nginx:1.26".parse().unwrap();
    let a = adopt(&w.fake, &w.images, &w.opts, &r, false).await.unwrap();
    assert!(!a.recorded);
    assert_eq!(a.image.platform_digest, w.old.platform_digest);
    assert!(a.warnings.is_empty(), "{:?}", a.warnings);
    assert!(RecordStore::open(&w.opts.record_path)
        .unwrap()
        .get(NODE, T)
        .is_none());

    let a = adopt(&w.fake, &w.images, &w.opts, &r, true).await.unwrap();
    assert!(a.recorded && a.replaces.is_none());
    let store = RecordStore::open(&w.opts.record_path).unwrap();
    assert_eq!(store.get(NODE, T), Some(&a.image));

    // A second adoption replaces a record, so it asks again, digest or not.
    let pinned: ImageRef = format!("docker.io/library/nginx:1.26@{}", w.new.platform_digest)
        .parse()
        .unwrap();
    let again = adopt(&w.fake, &w.images, &w.opts, &pinned, false)
        .await
        .unwrap();
    assert!(!again.recorded && again.replaces.is_some());
    // The new image's entrypoint is the same; nothing to warn about.
    assert_eq!(again.image.platform_digest, w.new.platform_digest);
    assert!(w.s().calls.iter().all(|(m, _)| *m == Method::Get));
}

#[tokio::test]
async fn adopt_by_digest_records_without_confirmation() {
    let mut w = world();
    w.opts.record_path = w._dir.path().join("fresh.json");
    let r: ImageRef = format!("docker.io/library/nginx:1.26@{}", w.old.platform_digest)
        .parse()
        .unwrap();
    let a = adopt(&w.fake, &w.images, &w.opts, &r, false).await.unwrap();
    assert!(a.recorded);
    assert_eq!(a.image.reference, "docker.io/library/nginx:1.26");
    assert_eq!(
        RecordStore::open(&w.opts.record_path).unwrap().get(NODE, T),
        Some(&a.image)
    );
}

#[tokio::test]
async fn adopt_refuses_or_warns_on_guests_it_cannot_place() {
    let mut w = world();
    w.opts.record_path = w._dir.path().join("fresh.json");
    let r: ImageRef = "docker.io/library/nginx:1.26".parse().unwrap();
    w.s()
        .guests
        .get_mut(&T)
        .unwrap()
        .conf
        .insert("template".into(), json!(1));
    assert!(matches!(
        adopt(&w.fake, &w.images, &w.opts, &r, true).await,
        Err(UpdateError::Refused(_))
    ));
    w.s().guests.get_mut(&T).unwrap().conf.remove("template");
    w.opts.vmid = 999;
    assert!(matches!(
        adopt(&w.fake, &w.images, &w.opts, &r, true).await,
        Err(UpdateError::Refused(_))
    ));
    w.opts.vmid = T;
    {
        let mut s = w.s();
        let c = &mut s.guests.get_mut(&T).unwrap().conf;
        c.remove("entrypoint");
        c.remove("lxc");
    }
    let a = adopt(&w.fake, &w.images, &w.opts, &r, false).await.unwrap();
    assert!(
        a.warnings[0].contains("no sign of an OCI image"),
        "{:?}",
        a.warnings
    );
    w.s()
        .guests
        .get_mut(&T)
        .unwrap()
        .conf
        .insert("entrypoint".into(), json!("/other"));
    let a = adopt(&w.fake, &w.images, &w.opts, &r, false).await.unwrap();
    assert!(
        a.warnings[0].contains("entrypoint differs"),
        "{:?}",
        a.warnings
    );
    // Not while an update holds the journal.
    let mut w = world();
    w.opts.faults.crash_after = Some(Step::Planned);
    assert!(w.run().await.is_err());
    assert!(w.journal());
    assert!(adopt(&w.fake, &w.images, &w.opts, &r, true).await.is_err());
}

#[tokio::test]
async fn status_lists_every_adopted_guest() {
    let w = world();
    let mut store = RecordStore::open(&w.opts.record_path).unwrap();
    let mut behind = DeployedImage::from_resolved(&w.old, "", 0);
    behind.reference = "docker.io/library/nginx:1.27".into();
    store.put("node2", 300, behind).unwrap();
    let mut gone = DeployedImage::from_resolved(&w.old, "", 0);
    gone.reference = "docker.io/library/nginx:9".into();
    store.put("node2", 301, gone).unwrap();
    let rows = status_all(&store, &w.images, &Platform::linux_amd64()).await;
    let by = |v: u32| rows.iter().find(|r| r.vmid == v).unwrap().status.clone();
    assert_eq!(by(T), Ok(UpdateStatus::UpToDate));
    assert!(matches!(by(300), Ok(UpdateStatus::Available { .. })));
    assert!(by(301).is_err());
    assert_eq!(rows.len(), 3);
}

#[test]
fn a_stamp_differing_only_in_ctime_is_unproven() {
    let want = VolumeStamp {
        ctime: 100,
        size: Some(1 << 30),
    };
    let now = VolumeStamp {
        ctime: 101,
        size: Some(1 << 30),
    };
    let why = unproven("tank:vm-1-disk-0", Some(&want), Some(&now)).unwrap();
    assert!(
        why.contains("a different volume under the same name"),
        "{why}"
    );
    assert!(unproven("tank:vm-1-disk-0", Some(&want), Some(&want)).is_none());
}

#[tokio::test]
async fn adopt_by_digest_with_a_warning_needs_confirmation() {
    let mut w = world();
    w.opts.record_path = w._dir.path().join("fresh.json");
    w.s()
        .guests
        .get_mut(&T)
        .unwrap()
        .conf
        .insert("entrypoint".into(), json!("/other"));
    let r: ImageRef = format!("docker.io/library/nginx:1.26@{}", w.old.platform_digest)
        .parse()
        .unwrap();
    let a = adopt(&w.fake, &w.images, &w.opts, &r, false).await.unwrap();
    assert!(!a.warnings.is_empty());
    assert!(!a.recorded);
    assert!(RecordStore::open(&w.opts.record_path)
        .unwrap()
        .get(NODE, T)
        .is_none());
    let a = adopt(&w.fake, &w.images, &w.opts, &r, true).await.unwrap();
    assert!(a.recorded);
}

fn node_status_reads(s: &State) -> usize {
    s.calls
        .iter()
        .filter(|(m, p)| {
            *m == Method::Get
                && p.trim_end_matches('/')
                    .ends_with(&format!("nodes/{NODE}/status"))
        })
        .count()
}

#[tokio::test]
async fn a_configured_platform_spares_the_node_status_read() {
    let mut w = world();
    w.opts.platform = Some(Platform::linux_amd64());
    assert!(matches!(w.run().await, Ok(Outcome::Verified { .. })));
    assert_eq!(node_status_reads(&w.s()), 0);
    let mut w = world();
    w.opts.platform = Some(Platform::linux_amd64());
    let r: ImageRef = "docker.io/library/nginx:1.26".parse().unwrap();
    adopt(&w.fake, &w.images, &w.opts, &r, false).await.unwrap();
    assert_eq!(node_status_reads(&w.s()), 0);
    // Without one, the node's status is where the platform comes from.
    w.opts.platform = None;
    adopt(&w.fake, &w.images, &w.opts, &r, false).await.unwrap();
    assert_eq!(node_status_reads(&w.s()), 1);
}

#[tokio::test]
async fn a_configured_platform_the_guest_does_not_run_is_refused() {
    let mut w = world();
    w.opts.platform = Some("linux/arm64".parse().unwrap());
    let Err(UpdateError::Refused(why)) = preflight(&w.fake, &w.images, &w.opts).await else {
        panic!("preflight accepted an arm64 platform for an amd64 guest")
    };
    assert!(why.iter().any(|y| y.contains("arch is amd64")), "{why:?}");
    let r: ImageRef = "docker.io/library/nginx:1.26".parse().unwrap();
    assert!(matches!(
        adopt(&w.fake, &w.images, &w.opts, &r, true).await,
        Err(UpdateError::Refused(_))
    ));
    w.s()
        .guests
        .get_mut(&T)
        .unwrap()
        .conf
        .insert("arch".into(), json!("arm64"));
    adopt(&w.fake, &w.images, &w.opts, &r, false).await.unwrap();
}
mod backup;
mod binds;
