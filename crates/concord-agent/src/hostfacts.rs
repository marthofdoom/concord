//! What the host says about itself, read from `/proc` and `/sys`. Nothing
//! here writes, and a file that cannot be read (older kernel, missing
//! privilege, no ZFS) makes its fact absent rather than failing the report.
//! Each reader is a pure function over the file's text; `HostFactsSource`
//! only decides which files to feed them.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use concord_core::agent::{
    BlockFacts, CpuFacts, HostFacts, NicFacts, Pressure, Psi, PsiLine, ZfsArc,
};

/// `some avg10=0.09 avg60=0.16 avg300=0.41 total=106130499392`
fn psi_line(line: &str) -> Option<(&str, PsiLine)> {
    let mut it = line.split_whitespace();
    let kind = it.next()?;
    let (mut a10, mut a60, mut a300, mut total) = (None, None, None, None);
    for kv in it {
        let (k, v) = kv.split_once('=')?;
        match k {
            "avg10" => a10 = v.parse().ok(),
            "avg60" => a60 = v.parse().ok(),
            "avg300" => a300 = v.parse().ok(),
            "total" => total = v.parse().ok(),
            _ => {}
        }
    }
    Some((
        kind,
        PsiLine {
            avg10: a10?,
            avg60: a60?,
            avg300: a300?,
            total: total?,
        },
    ))
}

/// A `/proc/pressure/*` file. `full` is absent for cpu on kernels before 5.13.
pub fn parse_psi(text: &str) -> Option<Psi> {
    let (mut some, mut full) = (None, None);
    for l in text.lines() {
        match psi_line(l) {
            Some(("some", p)) => some = Some(p),
            Some(("full", p)) => full = Some(p),
            _ => {}
        }
    }
    Some(Psi { some: some?, full })
}

/// Whether `io.cost.qos` (`259:0 enable=1 ctrl=auto ...`, one line per device
/// that has ever been configured) enables `io.cost` for `majmin`. A device
/// with no line is off, so an empty file means off everywhere.
pub fn parse_io_cost_enabled(text: &str, majmin: &str) -> bool {
    text.lines().any(|l| {
        let mut it = l.split_whitespace();
        it.next() == Some(majmin) && it.any(|kv| kv == "enable=1")
    })
}

/// A `Key:   123 kB` line of `/proc/meminfo`, in bytes.
pub fn meminfo_bytes(text: &str, key: &str) -> Option<u64> {
    let rest = text
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))?;
    let mut it = rest.split_whitespace();
    let n: u64 = it.next()?.parse().ok()?;
    match it.next() {
        Some("kB") => n.checked_mul(1024),
        None => Some(n),
        Some(_) => None,
    }
}

/// One row of `/proc/spl/kstat/zfs/arcstats` (`name type data`).
pub fn parse_arc(text: &str) -> Option<ZfsArc> {
    let row = |name: &str| -> Option<u64> {
        text.lines().find_map(|l| {
            let mut it = l.split_whitespace();
            (it.next()? == name).then(|| it.nth(1)?.parse().ok())?
        })
    };
    Some(ZfsArc {
        c_max: row("c_max")?,
        size: row("size")?,
    })
}

/// The first processor's model and flags, and how many processors there are.
pub fn parse_cpuinfo(text: &str) -> CpuFacts {
    let (mut model, mut flags, mut threads) = (None, None, 0u32);
    for l in text.lines() {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        match k.trim() {
            "processor" => threads += 1,
            "model name" if model.is_none() => model = Some(v.trim().to_string()),
            // Arm calls them Features.
            "flags" | "Features" if flags.is_none() => {
                flags = Some(v.split_whitespace().map(String::from).collect())
            }
            _ => {}
        }
    }
    CpuFacts {
        model,
        flags: flags.unwrap_or_default(),
        threads,
    }
}

/// The active scheduler of `[none] mq-deadline`; a device with one choice
/// and no brackets (some drivers) gives that choice.
pub fn parse_scheduler(text: &str) -> Option<String> {
    let t = text.trim();
    if let Some(s) = t.find('[') {
        let e = t[s..].find(']')? + s;
        return Some(t[s + 1..e].to_string());
    }
    let mut it = t.split_whitespace();
    let first = it.next()?;
    it.next().is_none().then(|| first.to_string())
}

/// `/sys/class/net/*/speed`: the kernel prints -1 (or fails the read) when
/// the link is down or the driver has no speed.
pub fn parse_speed(text: &str) -> Option<u32> {
    text.trim().parse::<i64>().ok()?.try_into().ok()
}

/// `/proc/uptime`: seconds since boot.
pub fn parse_uptime(text: &str) -> Option<f64> {
    text.split_whitespace().next()?.parse().ok()
}

/// The module names of `/proc/modules` (the first column of each line).
pub fn loaded_modules(text: &str) -> BTreeSet<&str> {
    text.lines()
        .filter_map(|l| l.split_whitespace().next())
        .collect()
}

/// Which of `required` are not loaded. The kernel prints `-` as `_` in
/// module names, and `modprobe` treats them alike, so this does too.
pub fn missing_modules(modules_text: &str, required: &[String]) -> Vec<String> {
    let norm = |s: &str| s.replace('-', "_");
    let have: BTreeSet<String> = loaded_modules(modules_text).into_iter().map(norm).collect();
    required
        .iter()
        .filter(|m| !have.contains(&norm(m)))
        .cloned()
        .collect()
}

/// Where the facts come from; the roots are fields so tests can point them
/// at a fixture tree.
#[derive(Clone, Debug)]
pub struct HostFactsSource {
    pub proc_dir: PathBuf,
    pub sys_dir: PathBuf,
    /// Kernel modules the host must have loaded (e.g. `bcachefs`).
    pub required_modules: Vec<String>,
    /// Bytes in a kernel page, for turning KSM page counts into bytes.
    pub page_size: u64,
}

/// The kernel's page size; 4096 where sysconf cannot say (it never fails on
/// Linux, so this is only the type-level fallback).
fn page_size() -> u64 {
    // SAFETY: sysconf takes an integer constant and has no side effects.
    let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(n).ok().filter(|n| *n > 0).unwrap_or(4096)
}

impl HostFactsSource {
    pub fn new(required_modules: Vec<String>) -> Self {
        HostFactsSource {
            proc_dir: "/proc".into(),
            sys_dir: "/sys".into(),
            required_modules,
            page_size: page_size(),
        }
    }

    fn proc(&self, rel: &str) -> Option<String> {
        fs::read_to_string(self.proc_dir.join(rel)).ok()
    }

    fn sys(&self, rel: &str) -> Option<String> {
        fs::read_to_string(self.sys_dir.join(rel)).ok()
    }

    /// Names of the entries of a `/sys` directory that have a `device` link:
    /// the physical ones. Loop, dm, zram, bridges and veths have none.
    fn physical(&self, dir: &str) -> Vec<String> {
        let Ok(rd) = fs::read_dir(self.sys_dir.join(dir)) else {
            return Vec::new();
        };
        let mut v: Vec<String> = rd
            .filter_map(Result::ok)
            .filter(|e| e.path().join("device").exists())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    pub fn report(&self) -> HostFacts {
        let psi = |n: &str| {
            self.proc(&format!("pressure/{n}"))
                .and_then(|t| parse_psi(&t))
        };
        let meminfo = self.proc("meminfo");
        let mem = |k: &str| meminfo.as_deref().and_then(|t| meminfo_bytes(t, k));
        let io_cost_qos = self.sys("fs/cgroup/io.cost.qos");
        let modules = self.proc("modules").unwrap_or_default();
        let missing = missing_modules(&modules, &self.required_modules);
        HostFacts {
            pressure: Pressure {
                cpu: psi("cpu"),
                memory: psi("memory"),
                io: psi("io"),
            },
            mem_total_bytes: mem("MemTotal"),
            mem_available_bytes: mem("MemAvailable"),
            ksm_pages_shared: self
                .sys("kernel/mm/ksm/pages_shared")
                .and_then(|t| t.trim().parse().ok()),
            ksm_saved_bytes: self
                .sys("kernel/mm/ksm/pages_sharing")
                .and_then(|t| t.trim().parse::<u64>().ok())
                .map(|p| p.saturating_mul(self.page_size)),
            zfs_arc: self
                .proc("spl/kstat/zfs/arcstats")
                .and_then(|t| parse_arc(&t)),
            cpu: parse_cpuinfo(&self.proc("cpuinfo").unwrap_or_default()),
            io_cost_supported: io_cost_qos.is_some(),
            block_devices: self
                .physical("block")
                .into_iter()
                .map(|name| BlockFacts {
                    scheduler: self
                        .sys(&format!("block/{name}/queue/scheduler"))
                        .and_then(|t| parse_scheduler(&t)),
                    io_cost_enabled: io_cost_qos.as_deref().and_then(|q| {
                        let dev = self.sys(&format!("block/{name}/dev"))?;
                        Some(parse_io_cost_enabled(q, dev.trim()))
                    }),
                    name,
                })
                .collect(),
            nics: self
                .physical("class/net")
                .into_iter()
                .map(|name| NicFacts {
                    speed_mbps: self
                        .sys(&format!("class/net/{name}/speed"))
                        .and_then(|t| parse_speed(&t)),
                    operstate: self
                        .sys(&format!("class/net/{name}/operstate"))
                        .map(|t| t.trim().to_string()),
                    name,
                })
                .collect(),
            uptime_secs: self.proc("uptime").and_then(|t| parse_uptime(&t)),
            boot_id: self
                .proc("sys/kernel/random/boot_id")
                .map(|t| t.trim().to_string()),
            storage_module_ok: missing.is_empty(),
            missing_modules: missing,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Samples are real text from a PVE host, trimmed.
    const PSI_IO: &str = "some avg10=22.49 avg60=19.70 avg300=18.33 total=4156910634\n\
        full avg10=19.04 avg60=16.64 avg300=15.69 total=2901849769\n";
    const PSI_CPU_OLD: &str = "some avg10=0.09 avg60=0.16 avg300=0.41 total=106130499392\n";
    const MEMINFO: &str = "MemTotal:       65748808 kB\nMemFree:         1000 kB\n\
        MemAvailable:   30834752 kB\nHugePages_Total:       0\n";
    const ARC: &str = "22 1 0x01 148 40256 6373775243 613781088981323\n\
        name                            type data\nhits                            4    0\n\
        c_max                           4    34359738368\nsize                            4    3840\n";
    const CPUINFO: &str = "processor\t: 0\nvendor_id\t: AuthenticAMD\n\
        model name\t: Example CPU 8-Core Processor\n\
        flags\t\t: fpu vme de pse tsc avx2 sse4_2 aes\n\n\
        processor\t: 1\nmodel name\t: Example CPU 8-Core Processor\n\
        flags\t\t: fpu vme\n";
    const MODULES: &str = "dm_snapshot 65536 0 - Live 0x0000000000000000\n\
        bcachefs 4104192 2 - Live 0x0000000000000000 (OE)\n\
        lz4hc_compress 20480 2 zram,bcachefs, Live 0x0000000000000000\n";

    #[test]
    fn pressure_with_and_without_full() {
        let p = parse_psi(PSI_IO).unwrap();
        assert_eq!(p.some.avg10, 22.49);
        assert_eq!(p.some.total, 4156910634);
        assert_eq!(p.full.unwrap().avg300, 15.69);
        let c = parse_psi(PSI_CPU_OLD).unwrap();
        assert!(c.full.is_none());
        assert_eq!(c.some.avg60, 0.16);
        assert!(parse_psi("").is_none());
        assert!(parse_psi("some avg10=x avg60=1 avg300=1 total=1\n").is_none());
    }

    #[test]
    fn meminfo_in_bytes() {
        assert_eq!(meminfo_bytes(MEMINFO, "MemTotal"), Some(65748808 * 1024));
        assert_eq!(
            meminfo_bytes(MEMINFO, "MemAvailable"),
            Some(30834752 * 1024)
        );
        assert_eq!(meminfo_bytes(MEMINFO, "HugePages_Total"), Some(0));
        assert_eq!(meminfo_bytes(MEMINFO, "Nope"), None);
        // MemTotal must not match MemTotalFoo.
        assert_eq!(meminfo_bytes("MemTotalFoo: 1 kB\n", "MemTotal"), None);
    }

    #[test]
    fn arc_rows() {
        let a = parse_arc(ARC).unwrap();
        assert_eq!((a.c_max, a.size), (34359738368, 3840));
        assert!(parse_arc("name type data\n").is_none());
    }

    #[test]
    fn cpuinfo_takes_the_first_processor() {
        let c = parse_cpuinfo(CPUINFO);
        assert_eq!(c.threads, 2);
        assert_eq!(c.model.as_deref(), Some("Example CPU 8-Core Processor"));
        assert_eq!(
            c.flags,
            ["fpu", "vme", "de", "pse", "tsc", "avx2", "sse4_2", "aes"]
        );
        let e = parse_cpuinfo("");
        assert_eq!((e.threads, e.model, e.flags.len()), (0, None, 0));
    }

    #[test]
    fn schedulers_and_speeds() {
        assert_eq!(
            parse_scheduler("[none] mq-deadline \n").as_deref(),
            Some("none")
        );
        assert_eq!(
            parse_scheduler("none [mq-deadline] kyber bfq\n").as_deref(),
            Some("mq-deadline")
        );
        assert_eq!(parse_scheduler("none\n").as_deref(), Some("none"));
        assert_eq!(parse_scheduler("a b\n"), None);
        assert_eq!(parse_speed("1000\n"), Some(1000));
        assert_eq!(parse_speed("-1\n"), None);
        assert_eq!(parse_speed(""), None);
        assert_eq!(parse_uptime("613790.24 3512224.85\n"), Some(613790.24));
    }

    #[test]
    fn io_cost_state_is_per_device() {
        let q = "259:0 enable=1 ctrl=user rpct=0.00\n8:0 enable=0 ctrl=auto rpct=0.00\n";
        assert!(parse_io_cost_enabled(q, "259:0"));
        assert!(!parse_io_cost_enabled(q, "8:0"));
        assert!(!parse_io_cost_enabled(q, "259:1"));
        // An empty file (supported, enabled nowhere) is off for every device.
        assert!(!parse_io_cost_enabled("", "259:0"));
    }

    #[test]
    fn required_modules() {
        assert!(loaded_modules(MODULES).contains("bcachefs"));
        assert!(missing_modules(MODULES, &[]).is_empty());
        assert!(missing_modules(MODULES, &["bcachefs".into(), "dm-snapshot".into()]).is_empty());
        assert_eq!(
            missing_modules(MODULES, &["bcachefs".into(), "zfs".into()]),
            ["zfs"]
        );
        // Not matched as a substring of another module's dependents list.
        assert_eq!(missing_modules(MODULES, &["zram".into()]), ["zram"]);
    }

    #[test]
    fn report_from_a_fixture_tree() {
        let d = tempfile::tempdir().unwrap();
        let (p, s) = (d.path().join("proc"), d.path().join("sys"));
        let w = |root: &std::path::Path, rel: &str, text: &str| {
            let f = root.join(rel);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, text).unwrap();
        };
        w(&p, "pressure/io", PSI_IO);
        w(&p, "pressure/cpu", PSI_CPU_OLD);
        w(&p, "meminfo", MEMINFO);
        w(&p, "cpuinfo", CPUINFO);
        w(&p, "modules", MODULES);
        w(&p, "uptime", "613790.24 3512224.85\n");
        w(&p, "sys/kernel/random/boot_id", "example-boot-id\n");
        w(&s, "kernel/mm/ksm/pages_shared", "0\n");
        w(&s, "kernel/mm/ksm/pages_sharing", "25\n");
        w(
            &s,
            "fs/cgroup/io.cost.qos",
            "259:0 enable=1 ctrl=user rpct=0.00\n8:0 enable=0 ctrl=auto\n",
        );
        w(&s, "block/nvme0n1/device/x", "");
        w(&s, "block/nvme0n1/dev", "259:0\n");
        w(&s, "block/nvme0n1/queue/scheduler", "[none] mq-deadline\n");
        w(&s, "block/loop0/queue/scheduler", "none\n");
        w(&s, "class/net/nic0/device/x", "");
        w(&s, "class/net/nic0/speed", "1000\n");
        w(&s, "class/net/nic0/operstate", "up\n");
        w(&s, "class/net/lo/operstate", "unknown\n");
        let src = HostFactsSource {
            proc_dir: p,
            sys_dir: s,
            required_modules: vec!["bcachefs".into()],
            page_size: 16384,
        };
        let r = src.report();
        assert!(r.pressure.memory.is_none());
        assert!(r.pressure.io.unwrap().full.is_some());
        assert_eq!(r.mem_total_bytes, Some(65748808 * 1024));
        assert_eq!(r.ksm_pages_shared, Some(0));
        // pages_sharing times the page size the source was given.
        assert_eq!(r.ksm_saved_bytes, Some(25 * 16384));
        assert!(r.zfs_arc.is_none());
        assert_eq!(r.block_devices.len(), 1);
        assert_eq!(r.block_devices[0].scheduler.as_deref(), Some("none"));
        assert!(r.io_cost_supported);
        assert_eq!(r.block_devices[0].io_cost_enabled, Some(true));
        assert_eq!(r.nics.len(), 1);
        assert_eq!(r.nics[0].speed_mbps, Some(1000));
        assert_eq!(r.nics[0].operstate.as_deref(), Some("up"));
        assert_eq!(r.boot_id.as_deref(), Some("example-boot-id"));
        assert!(r.storage_module_ok);

        // Nothing readable: every fact absent, no panic.
        let empty = HostFactsSource {
            proc_dir: d.path().join("none"),
            sys_dir: d.path().join("none"),
            required_modules: vec!["bcachefs".into()],
            page_size: 4096,
        };
        let r = empty.report();
        assert!(r.mem_total_bytes.is_none() && r.nics.is_empty() && r.boot_id.is_none());
        assert!(!r.storage_module_ok);
        assert!(!r.io_cost_supported);
        assert_eq!(r.missing_modules, ["bcachefs"]);
        assert!(r.ksm_saved_bytes.is_none());

        // The real source asks the kernel for its page size.
        let n = HostFactsSource::new(Vec::new()).page_size;
        assert!(n >= 4096 && n.is_power_of_two(), "{n}");
    }
}
