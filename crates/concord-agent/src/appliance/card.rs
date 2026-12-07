//! The node card, `GET /v1/appliance`: everything about the board in one call
//! (`concord_core::appliance::ApplianceView`).
//!
//! A backend that cannot be read never fails the card and never reads as "nothing there": the
//! part it feeds is left empty and a failing check (`bootctl_read`, `pools_read`, `guests_read`)
//! is added to `health.checks`, which the controller turns into an alert. Those three are
//! reported only; they are not part of the health gate.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use concord_core::appliance::{
    ApplianceView, BootctlStatus, Fenced, HealthCheck, Resources, SlotInfo, API_VERSION,
};

use super::board::{board, identity, pve_arch, BoardInputs, BoardProfile};
use super::guests::{guest_entry, maxmem_bytes};
use super::http::ApplianceApp;
use super::sys::{parse_mounts, read_capped, safe_name, SysRoot};
use crate::hostfacts::{meminfo_bytes, parse_arc};

/// The fence record, `<state_dir>/fenced`: the JSON of [`Fenced`]. A record that exists but
/// cannot be read still fences: a damaged file must not read as "not fenced".
pub fn fenced(state_dir: &Path) -> Option<Fenced> {
    let p = state_dir.join("fenced");
    if std::fs::symlink_metadata(&p).is_err() {
        return None;
    }
    let read = read_capped(&p)
        .map_err(|e| e.to_string())
        .and_then(|t| serde_json::from_str::<Fenced>(&t).map_err(|e| e.to_string()));
    Some(read.unwrap_or_else(|e| {
        tracing::error!(file = %p.display(), error = %e, "the fence record cannot be read; the board is treated as fenced");
        Fenced {
            since: 0,
            reason: "the fence record on the board cannot be read".into(),
            by: "unknown".into(),
        }
    }))
}

/// The most slots read from a profile; a boot control has two.
const MAX_SLOTS: usize = 16;

/// What there is to log about slot records: a slot with its fault where that appeared or
/// changed, a slot with `None` where it went.
type SlotNews = Vec<(String, Option<String>)>;

/// What was last logged about each slot's record: the fault of every slot whose record is there
/// and refused. The card is built for every poll of the controller and of the status page, so a
/// fault is logged when it appears, changes or goes, not for each build. One entry at most for
/// each slot read, so no more than [`MAX_SLOTS`].
#[derive(Default)]
pub struct SlotFaults(Mutex<BTreeMap<String, String>>);

impl SlotFaults {
    /// Takes the faults of one read and returns what is new since the last.
    fn replace(&self, now: BTreeMap<String, String>) -> SlotNews {
        let mut last = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let news = now
            .iter()
            .filter(|(s, f)| last.get(*s) != Some(*f))
            .map(|(s, f)| (s.clone(), Some(f.clone())))
            .chain(
                last.keys()
                    .filter(|s| !now.contains_key(*s))
                    .map(|s| (s.clone(), None)),
            )
            .collect();
        *last = now;
        news
    }
}

/// Which image is in each slot, from `<state_dir>/slots/<SLOT>.json` (the JSON of
/// [`SlotInfo`]), written by the board's install tooling. Only the slots the profile's bootctl
/// lists are read. A slot whose record is missing, is not a regular file, cannot be read, or
/// fails [`slot_ok`] is left out: the card then claims nothing about it, which is also what a
/// slot that was never installed looks like.
pub fn slots(
    state_dir: &Path,
    profile: &BoardProfile,
    faults: &SlotFaults,
) -> BTreeMap<String, SlotInfo> {
    let (slots, news) = read_slots(state_dir, profile, faults);
    let dir = state_dir.join("slots");
    for (slot, fault) in news {
        let p = dir.join(format!("{slot}.json"));
        match fault {
            Some(reason) => {
                tracing::warn!(file = %p.display(), reason = %reason, "the slot record is left off the node card")
            }
            None => {
                tracing::info!(file = %p.display(), "the slot record is no longer refused: it is sound, or gone")
            }
        }
    }
    slots
}

/// [`slots`] without the logging: the records, and what there is to log about them.
fn read_slots(
    state_dir: &Path,
    profile: &BoardProfile,
    faults: &SlotFaults,
) -> (BTreeMap<String, SlotInfo>, SlotNews) {
    let dir = state_dir.join("slots");
    let mut slots = BTreeMap::new();
    let mut bad = BTreeMap::new();
    let listed = profile.bootctl.iter().flat_map(|b| &b.slots);
    // The slot name becomes a path component.
    for s in listed.take(MAX_SLOTS).filter(|s| safe_name(s)) {
        let p = dir.join(format!("{s}.json"));
        // Not a FIFO or a device: opening one could block the card or read without end.
        if !std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()) {
            continue;
        }
        match read_slot(&p) {
            Ok(r) => {
                slots.insert(s.clone(), r);
            }
            Err(reason) => {
                bad.insert(s.clone(), reason);
            }
        }
    }
    (slots, faults.replace(bad))
}

/// One record, or why it is refused. The reason never holds text from the record: it is logged,
/// and a record may be as large as the read cap. serde's own message quotes the value it
/// rejects, so only its kind and position are kept.
fn read_slot(p: &Path) -> Result<SlotInfo, String> {
    // An I/O error's text is the system's, or `read_capped`'s path and size.
    let text = read_capped(p).map_err(|e| format!("cannot be read: {e}"))?;
    let r = serde_json::from_str::<SlotInfo>(&text).map_err(|e| {
        use serde_json::error::Category;
        let kind = match e.classify() {
            Category::Syntax => "a syntax error",
            Category::Eof => "an unexpected end",
            Category::Data => "a field of the wrong type",
            Category::Io => "a read error",
        };
        format!(
            "not the JSON of a slot record: {kind} at line {} column {}",
            e.line(),
            e.column()
        )
    })?;
    slot_ok(&r).map(|()| r)
}

/// A record with one bad field is dropped whole rather than served without that field: a
/// version without its image hash, or the other way round, would be a claim about the slot
/// that whoever wrote the record did not make.
fn slot_ok(r: &SlotInfo) -> Result<(), String> {
    if let Some(v) = &r.version {
        if !(1..=64).contains(&v.len())
            || !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
        {
            return Err("version is not 1 to 64 of [A-Za-z0-9._+-]".into());
        }
    }
    if let Some(h) = &r.image_sha256 {
        if h.len() != 64 || !h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err("image_sha256 is not 64 lower-case hex digits".into());
        }
    }
    Ok(())
}

/// `VmRSS` of `/proc/self/status`, in bytes.
fn agent_rss(sys: &SysRoot) -> u64 {
    sys.proc("self/status")
        .and_then(|t| meminfo_bytes(&t, "VmRSS"))
        .unwrap_or(0)
}

/// The sum of `disksize` over the zram devices (ABI: sysfs-block-zram, bytes).
pub(super) fn zram_bytes(sys: &SysRoot) -> u64 {
    let Ok(rd) = std::fs::read_dir(sys.sys.join("block")) else {
        return 0;
    };
    rd.filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .filter(|n| {
            n.strip_prefix("zram")
                .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
        })
        .take(16)
        .filter_map(|n| {
            sys.sys_line(&format!("block/{n}/disksize"))?
                .parse::<u64>()
                .ok()
        })
        .fold(0, u64::saturating_add)
}

/// The memory figures of the card. `os_used` is what is in use and is neither the ARC nor a
/// guest; `unallocated` is what remains of the RAM once `os_used`, a full ARC and every guest's
/// limit are taken out.
pub fn resources(sys: &SysRoot, guests_maxmem_sum: u64, guests_mem: u64) -> Resources {
    let meminfo = sys.proc("meminfo").unwrap_or_default();
    let mem = |k: &str| meminfo_bytes(&meminfo, k).unwrap_or(0);
    let arc = sys
        .proc("spl/kstat/zfs/arcstats")
        .and_then(|t| parse_arc(&t));
    let (arc_max, arc_size) = arc.map_or((0, 0), |a| (a.c_max, a.size));
    let mem_total = mem("MemTotal");
    let os_used = mem_total
        .saturating_sub(mem("MemAvailable"))
        .saturating_sub(arc_size)
        .saturating_sub(guests_mem);
    Resources {
        mem_total,
        os_used,
        agent_rss: agent_rss(sys),
        arc_max,
        arc_size,
        zram_bytes: zram_bytes(sys),
        guests_maxmem_sum,
        unallocated: mem_total
            .saturating_sub(os_used)
            .saturating_sub(arc_max)
            .saturating_sub(guests_maxmem_sum),
    }
}

fn read_check(name: &str, r: &Result<(), String>) -> HealthCheck {
    HealthCheck {
        name: name.into(),
        ok: r.is_ok(),
        detail: r.as_ref().err().cloned().unwrap_or_else(|| "read".into()),
    }
}

pub fn build(app: &ApplianceApp) -> Result<ApplianceView, String> {
    let p = app.parts();
    let zfs = app.zfs_snapshot();
    let zfs_ok = zfs.as_ref().ok();
    let boot = app.boot_status();
    // A script check that fails to run is a bootctl failure like a status that fails.
    let script = match &boot {
        Ok(_) => app.script_check(false),
        Err(e) => Err(e.clone()),
    };
    let bootctl_read = boot
        .as_ref()
        .map(|_| ())
        .map_err(Clone::clone)
        .and(script.as_ref().map(|_| ()).map_err(Clone::clone));
    let configs = p.guests.configs();
    let running = app.running();
    let guests_read = configs
        .as_ref()
        .map(|_| ())
        .map_err(Clone::clone)
        .and(running.as_ref().map(|_| ()).map_err(Clone::clone));
    let configs = configs.unwrap_or_default();
    let running: BTreeMap<u32, Option<u32>> = running.unwrap_or_default();

    let mounts = parse_mounts(&p.sys.proc("self/mounts").unwrap_or_default());
    let arch = pve_arch();
    let guests = configs
        .iter()
        .map(|(v, c)| guest_entry(*v, c, arch, &mounts, zfs_ok))
        .collect();
    let maxmem_sum = configs
        .iter()
        .map(|(_, c)| maxmem_bytes(c))
        .fold(0, u64::saturating_add);
    let guests_mem = running
        .iter()
        .filter_map(|(v, pid)| p.guests.stats(*v, *pid).mem)
        .fold(0, u64::saturating_add);

    let mut health = p.health.current();
    health
        .checks
        .push(read_check("bootctl_read", &bootctl_read));
    health.checks.push(read_check(
        "pools_read",
        &zfs.as_ref().map(|_| ()).map_err(|e| e.to_string()),
    ));
    health.checks.push(read_check("guests_read", &guests_read));

    Ok(ApplianceView {
        api: API_VERSION,
        version: concord_core::VERSION.into(),
        node: p.node.clone(),
        role: "appliance".into(),
        identity: identity(&p.profile, &p.sys, &p.fingerprint)?,
        board: board(
            &p.profile,
            &BoardInputs {
                sys: &p.sys,
                state_mount: &p.state_mount,
                zfs: zfs_ok,
                bootctl_version: p.bootctl.version(),
            },
        ),
        bootctl_status: boot.unwrap_or_else(|_| BootctlStatus::default()),
        script_check: script.ok().flatten(),
        slots: slots(&p.state_dir, &p.profile, app.slot_faults()),
        health,
        resources: resources(&p.sys, maxmem_sum, guests_mem),
        pools: zfs_ok.map(|z| z.pools.clone()).unwrap_or_default(),
        guests,
        // No route of this version starts a task, runs an update or imports a pool.
        tasks_running: Vec::new(),
        update: None,
        fenced: fenced(&p.state_dir),
        import_reports: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fence_record_that_cannot_be_read_still_fences() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(fenced(d.path()), None);
        let p = d.path().join("fenced");
        std::fs::write(
            &p,
            r#"{"since": 1764547200, "reason": "fallback", "by": "ctl-1"}"#,
        )
        .unwrap();
        let f = fenced(d.path()).unwrap();
        assert_eq!(
            (f.since, f.reason.as_str(), f.by.as_str()),
            (1764547200, "fallback", "ctl-1")
        );
        for damaged in ["", "{", r#"{"since": "x"}"#, "fenced\n"] {
            std::fs::write(&p, damaged).unwrap();
            let f = fenced(d.path()).unwrap();
            assert_eq!(f.by, "unknown", "{damaged:?}");
        }
        // A directory where the file should be is also "there but unreadable".
        std::fs::remove_file(&p).unwrap();
        std::fs::create_dir(&p).unwrap();
        assert!(fenced(d.path()).is_some());
    }

    #[test]
    fn slot_records_are_read_only_for_the_profiles_slots_and_only_when_sound() {
        let d = tempfile::tempdir().unwrap();
        let profile = BoardProfile::parse(super::super::fake::FAKE_PROFILE).unwrap();
        // No directory at all: nothing is claimed.
        assert!(slots(d.path(), &profile, &SlotFaults::default()).is_empty());
        let dir = d.path().join("slots");
        std::fs::create_dir(&dir).unwrap();
        let sha = "0123456789abcdef".repeat(4);
        let w = |slot: &str, text: &str| {
            std::fs::write(dir.join(format!("{slot}.json")), text).unwrap()
        };
        w(
            "A",
            &format!(r#"{{"version":"r11","image_sha256":"{sha}","installed_at":1765141234}}"#),
        );
        // Not a slot of the profile: never read.
        w("C", r#"{"version":"r9"}"#);
        let s = slots(d.path(), &profile, &SlotFaults::default());
        assert_eq!(s.keys().collect::<Vec<_>>(), ["A"]);
        assert_eq!(
            s["A"],
            SlotInfo {
                version: Some("r11".into()),
                image_sha256: Some(sha.clone()),
                installed_at: Some(1765141234),
            }
        );
        // Fields are optional; unknown ones are ignored.
        w("B", r#"{"installed_at":7,"later":true}"#);
        assert_eq!(
            slots(d.path(), &profile, &SlotFaults::default())["B"].installed_at,
            Some(7)
        );

        let long = "v".repeat(65);
        let upper = sha.to_uppercase();
        let short = &sha[1..];
        for bad in [
            String::new(),
            "{".into(),
            "null".into(),
            r#"{"installed_at":"x"}"#.into(),
            r#"{"version":""}"#.into(),
            format!(r#"{{"version":"{long}"}}"#),
            r#"{"version":"r11 beta"}"#.into(),
            r#"{"version":"../r11"}"#.into(),
            format!(r#"{{"version":"r11","image_sha256":"{upper}"}}"#),
            format!(r#"{{"version":"r11","image_sha256":"{short}"}}"#),
            r#"{"version":"r11","image_sha256":"zz"}"#.into(),
        ] {
            w("B", &bad);
            let s = slots(d.path(), &profile, &SlotFaults::default());
            assert!(!s.contains_key("B") && s.contains_key("A"), "{bad:?}");
        }
        let max = "v".repeat(64);
        w("B", &format!(r#"{{"version":"{max}"}}"#));
        assert!(slots(d.path(), &profile, &SlotFaults::default()).contains_key("B"));
        // Not UTF-8, and larger than any host file is read.
        std::fs::write(dir.join("B.json"), [b'{', 0xff, b'}']).unwrap();
        assert!(!slots(d.path(), &profile, &SlotFaults::default()).contains_key("B"));
        let mut big = br#"{"version":"r11","pad":""#.to_vec();
        big.resize(super::super::sys::FILE_MAX as usize + 1, b' ');
        std::fs::write(dir.join("B.json"), big).unwrap();
        assert!(!slots(d.path(), &profile, &SlotFaults::default()).contains_key("B"));
        // A directory or a link where the record should be is not read.
        std::fs::remove_file(dir.join("B.json")).unwrap();
        std::fs::create_dir(dir.join("B.json")).unwrap();
        assert!(!slots(d.path(), &profile, &SlotFaults::default()).contains_key("B"));
        std::fs::remove_dir(dir.join("B.json")).unwrap();
        std::os::unix::fs::symlink(dir.join("A.json"), dir.join("B.json")).unwrap();
        assert!(!slots(d.path(), &profile, &SlotFaults::default()).contains_key("B"));

        // A profile with no boot control, or a slot name that is not a path component.
        let mut none = profile.clone();
        none.bootctl = None;
        assert!(slots(d.path(), &none, &SlotFaults::default()).is_empty());
        let mut odd = profile.clone();
        odd.bootctl.as_mut().unwrap().slots = vec!["../slots/A".into(), "..".into()];
        assert!(slots(d.path(), &odd, &SlotFaults::default()).is_empty());
    }

    #[test]
    fn a_refused_slot_record_is_news_once_and_its_reason_holds_none_of_it() {
        let d = tempfile::tempdir().unwrap();
        let profile = BoardProfile::parse(super::super::fake::FAKE_PROFILE).unwrap();
        let dir = d.path().join("slots");
        std::fs::create_dir(&dir).unwrap();
        let w = |text: &str| std::fs::write(dir.join("B.json"), text).unwrap();
        let faults = SlotFaults::default();
        let news = || read_slots(d.path(), &profile, &faults).1;
        let fault = |n: SlotNews| match n.as_slice() {
            [(slot, Some(reason))] if slot == "B" => reason.clone(),
            _ => panic!("{n:?}"),
        };
        let gone = vec![("B".to_string(), None)];

        // Every build of the card reads the record; only the first has something to log.
        w(r#"{"installed_at":"x"}"#);
        let first = fault(news());
        assert!(first.contains("wrong type"), "{first}");
        assert!(news().is_empty() && news().is_empty());
        // Another fault is news again, once.
        w("{");
        let second = fault(news());
        assert_ne!(first, second);
        assert!(news().is_empty());
        w(r#"{"version":"r11 beta"}"#);
        assert!(fault(news()).starts_with("version"));
        assert!(news().is_empty());
        // So is its end, whether the record is sound again or gone.
        w(r#"{"version":"r11"}"#);
        assert_eq!(news(), gone);
        assert!(news().is_empty());
        w("{");
        fault(news());
        std::fs::remove_file(dir.join("B.json")).unwrap();
        assert_eq!(news(), gone);
        assert!(news().is_empty());
        // The same fault again after that is new.
        w("{");
        assert_eq!(fault(news()), second);

        // Nothing of the record reaches the reason, wherever in it the fault is.
        let mark = "Zq7".repeat(200);
        for bad in [
            format!(r#"{{"installed_at":"{mark}"}}"#),
            format!(r#"{{"installed_at":{{"{mark}":1}}}}"#),
            format!(r#"{{"version":"{mark}"}}"#),
            format!(r#"{{"version":"r11","image_sha256":"{mark}"}}"#),
            format!(r#"{{"version":["{mark}"]}}"#),
            format!(r#"{{"{mark}":1,}}"#),
            format!(r#""{mark}""#),
            format!(r#"{{"version":"r11"}}{mark}"#),
            mark.clone(),
        ] {
            w(&bad);
            let reason = read_slot(&dir.join("B.json")).unwrap_err();
            assert!(!reason.contains("Zq7") && reason.len() < 100, "{reason}");
        }
        let mut raw = mark.clone().into_bytes();
        raw.push(0xff);
        std::fs::write(dir.join("B.json"), raw).unwrap();
        let reason = read_slot(&dir.join("B.json")).unwrap_err();
        assert!(!reason.contains("Zq7"), "{reason}");
    }

    #[test]
    fn no_more_faults_are_remembered_than_slots_are_read() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("slots");
        std::fs::create_dir(&dir).unwrap();
        let mut profile = BoardProfile::parse(super::super::fake::FAKE_PROFILE).unwrap();
        let names: Vec<String> = (0..40).map(|i| format!("S{i:02}")).collect();
        for n in &names {
            std::fs::write(dir.join(format!("{n}.json")), "{").unwrap();
        }
        let faults = SlotFaults::default();
        let held = || faults.0.lock().unwrap().len();
        profile.bootctl.as_mut().unwrap().slots = names.clone();
        assert_eq!(read_slots(d.path(), &profile, &faults).1.len(), MAX_SLOTS);
        assert_eq!(held(), MAX_SLOTS);
        // A slot the profile no longer lists is forgotten, not kept beside the new ones.
        profile.bootctl.as_mut().unwrap().slots = names[20..].to_vec();
        assert_eq!(
            read_slots(d.path(), &profile, &faults).1.len(),
            2 * MAX_SLOTS
        );
        assert_eq!(held(), MAX_SLOTS);
        profile.bootctl = None;
        assert_eq!(read_slots(d.path(), &profile, &faults).1.len(), MAX_SLOTS);
        assert_eq!(held(), 0);
    }

    #[test]
    fn the_memory_budget_is_derived_from_what_the_kernel_reports() {
        let d = tempfile::tempdir().unwrap();
        let w = |rel: &str, text: &str| {
            let p = d.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        w(
            "proc/meminfo",
            "MemTotal:        1000 kB\nMemAvailable:    400 kB\n",
        );
        w(
            "proc/self/status",
            "Name:\tconcord-agent\nVmRSS:\t    8 kB\n",
        );
        w(
            "proc/spl/kstat/zfs/arcstats",
            "name type data\nc_max 4 204800\nsize 4 102400\n",
        );
        w("sys/block/zram0/disksize", "268435456\n");
        w("sys/block/zramctl/disksize", "1\n");
        w("sys/block/sda/size", "1\n");
        let r = resources(&SysRoot::under(d.path()), 300 * 1024, 200 * 1024);
        assert_eq!(r.mem_total, 1000 * 1024);
        // 600 in use, less 100 of ARC and 200 in guests.
        assert_eq!(r.os_used, 300 * 1024);
        assert_eq!((r.arc_max, r.arc_size), (204800, 102400));
        assert_eq!(r.agent_rss, 8 * 1024);
        assert_eq!(r.zram_bytes, 268435456);
        assert_eq!(r.guests_maxmem_sum, 300 * 1024);
        // 1000 - 300 (os) - 200 (full ARC) - 300 (guest limits).
        assert_eq!(r.unallocated, 200 * 1024);
        // Overcommitted: zero, not a wrapped number.
        assert_eq!(
            resources(&SysRoot::under(d.path()), u64::MAX, 0).unallocated,
            0
        );
    }
}
