//! The board-local status page (design §26): one static page and `/status.json`, served by the
//! agent on a listener of its own (`status_listen`, port 8018), so the board can be checked
//! without the controller. See `docs/APPLIANCE-API.md`, "The status page".
//!
//! There is no authentication here and nothing to authenticate: plain GET, no cookies, no forms,
//! no action of any kind. What stands in front of it is the board's nftables ruleset (br0 and
//! tailscale0 only, §29.9); what stands behind it is this module's rule that **the JSON is a
//! fixed allow-list**. [`StatusJson`] is a struct written for the page and nothing else: it is
//! never a serialization of the node card or of any internal type, so a new field on those cannot
//! reach the page, and a field added here must be added to the key list in the tests.
//!
//! Board health only. Never on this page: guest names, addresses or configuration, pool or
//! dataset names and paths, device ids, tokens or their hashes, the hostid, the machine id, any
//! certificate detail, MAC addresses, or the controller's address.
//!
//! The readings reuse what the node card reads: the card is built (so alerts are the very ones
//! the controller derives) and projected onto [`StatusJson`], and the host files come through
//! [`SysRoot`], so the fixture trees of the other appliance tests serve here too.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::Router;
use concord_core::appliance::{alerts, AlertKind, ApplianceView};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use serde::Serialize;
use tokio::net::TcpListener;
use tower::ServiceExt;

use super::card;
use super::http::ApplianceApp;
use super::node::{line_jiffies, uptime};
use super::sys::{now_unix, safe_name, SysRoot};
use crate::hostfacts::{meminfo_bytes, parse_arc, parse_psi};
use crate::http::Peer;

/// The page, with its style and script inline: it loads nothing from anywhere else.
pub const PAGE: &str = include_str!("status.html");

/// The most a `/status.json` body may be. The structure is bounded by construction (see the
/// caps below); this is the check that says so at run time.
pub const MAX_JSON_BYTES: usize = 16 * 1024;
/// Cores, pools and sensors listed at most; a board has a handful of each.
const MAX_CORES: usize = 64;
const MAX_POOLS: usize = 16;
const MAX_HWMON: usize = 64;
const MAX_TEMPS_PER_HWMON: usize = 16;
/// How long a built status is served again. The page polls every 5 s and building it reads the
/// node card, so several viewers cost one build.
pub const STATUS_TTL: Duration = Duration::from_secs(2);
/// The oldest body served to a caller that finds a build under way.
pub const STALE_MAX: Duration = Duration::from_secs(60);

/// hwmon `name` of the switch's temperature sensors, matched as `*switch*` (§26 amendments).
const SWITCH_HWMON: &str = "switch";
/// hwmon `name`s of CPU or SoC temperature sensors the page recognises. A board with none of
/// them says so: "not available on this board".
const CPU_HWMON: [&str; 5] = [
    "coretemp",
    "k10temp",
    "cpu_thermal",
    "soc_thermal",
    "armada_thermal",
];
const CPU_TEMP_NOTE: &str = "not available on this board";

// ---------------------------------------------------------------------------------------------
// The JSON: a fixed allow-list
// ---------------------------------------------------------------------------------------------

/// `GET /status.json`. Every field is always written (`null` when unknown), so the set of keys
/// does not depend on the board.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct StatusJson {
    /// Unix seconds on the board when this was read; the page measures every age against it, so
    /// the viewer's clock does not matter.
    pub generated_at: u64,
    /// False when the node card could not be read: pools, alerts and the image are then empty.
    pub complete: bool,
    pub healthy: bool,
    pub uptime_s: Option<u64>,
    pub image: ImageJson,
    pub temps: TempsJson,
    pub fan_rpm: Option<u32>,
    pub load: Option<[f64; 3]>,
    pub cpu: CpuJson,
    pub memory: MemoryJson,
    pub pressure: PressureJson,
    pub pools: Vec<PoolJson>,
    pub alerts: Vec<AlertJson>,
    /// When a caller with a valid token last reached the API; `null` since this agent started
    /// if none has.
    pub controller_last_contact: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ImageJson {
    /// The slot this boot runs from, `A` or `B`.
    pub slot: Option<String>,
    /// The Concord version of the image (the agent's own).
    pub version: String,
    /// This boot is an unconfirmed trial of an update.
    pub trial: bool,
    /// The slot an update is waiting to try, if one is.
    pub pending_trial: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TempsJson {
    /// The hottest of the hwmon sensors named `*switch*`, in degrees Celsius.
    pub switch_c: Option<f64>,
    pub cpu_c: Option<f64>,
    /// Why `cpu_c` is `null`; `null` when it is not.
    pub cpu_note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CpuJson {
    /// Percent busy since the previous build; `null` until there are two.
    pub use_pct: Option<f64>,
    pub cores_pct: Vec<Option<f64>>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MemoryJson {
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub swap_total_bytes: Option<u64>,
    pub swap_used_bytes: Option<u64>,
    pub arc_bytes: Option<u64>,
    pub arc_max_bytes: Option<u64>,
    /// The size the zram devices are set to (`disksize`), not what they hold.
    pub zram_size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PressureJson {
    pub cpu: PsiJson,
    pub memory: PsiJson,
    pub io: PsiJson,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PsiJson {
    pub some_avg10: Option<f64>,
    pub full_avg10: Option<f64>,
}

/// A pool is named by its place in the list, not by its name: the name is the operator's, and the
/// page does not carry names.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PoolJson {
    /// ONLINE, DEGRADED, SUSPENDED, ...
    pub state: String,
    /// The slowest known link among the pool's USB members.
    pub link_mbps: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AlertJson {
    /// The alert's kind word only, never its details (they name pools and devices).
    pub kind: String,
    /// When this agent first saw the alert, in unix seconds.
    pub since: u64,
}

/// The kind word of an alert. An exhaustive match: a kind added in `concord_core` does not
/// compile here until it has been looked at.
fn kind_word(k: &AlertKind) -> &'static str {
    match k {
        AlertKind::BootScriptFallback { .. } => "boot_script_fallback",
        AlertKind::ScriptCheck { .. } => "script_check",
        AlertKind::TrialFailed { .. } => "trial_failed",
        AlertKind::AutoSwitched => "auto_switched",
        AlertKind::UnconfirmedBoots { .. } => "unconfirmed_boots",
        AlertKind::StateInvalid => "state_invalid",
        AlertKind::PoolUnhealthy { .. } => "pool_unhealthy",
        AlertKind::HealthCheck { .. } => "health_check",
        AlertKind::PoolSlowLink { .. } => "pool_slow_link",
    }
}

// ---------------------------------------------------------------------------------------------
// Readings
// ---------------------------------------------------------------------------------------------

/// What the hwmon sensors say.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hwmon {
    pub switch_c: Option<f64>,
    pub cpu_c: Option<f64>,
    pub fan_rpm: Option<u32>,
}

fn max_f(a: Option<f64>, b: f64) -> Option<f64> {
    Some(a.map_or(b, |a| a.max(b)))
}

/// Reads `/sys/class/hwmon`. A sensor is found by its `name`, never by its number: `hwmonN` is
/// handed out in probe order and changes between boots.
pub fn read_hwmon(sys: &SysRoot) -> Hwmon {
    let mut out = Hwmon::default();
    let Ok(rd) = std::fs::read_dir(sys.sys.join("class/hwmon")) else {
        return out;
    };
    let mut dirs: Vec<String> = rd
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| safe_name(n))
        .collect();
    dirs.sort();
    for dir in dirs.into_iter().take(MAX_HWMON) {
        let base = format!("class/hwmon/{dir}");
        let Some(name) = sys.sys_line(&format!("{base}/name")) else {
            continue;
        };
        let name = name.to_ascii_lowercase();
        let is_switch = name.contains(SWITCH_HWMON);
        let is_cpu = CPU_HWMON.contains(&name.as_str());
        let Ok(files) = std::fs::read_dir(sys.sys.join(&base)) else {
            continue;
        };
        let mut files: Vec<String> = files
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        files.sort();
        let channel = |f: &str, prefix: &str| {
            let n = f.strip_prefix(prefix)?.strip_suffix("_input")?;
            (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then_some(())
        };
        let mut temps = 0;
        for f in &files {
            if channel(f, "temp").is_some() && (is_switch || is_cpu) && temps < MAX_TEMPS_PER_HWMON
            {
                temps += 1;
                // Millidegrees Celsius (hwmon ABI, sysfs-class-hwmon).
                let Some(c) = sys
                    .sys_line(&format!("{base}/{f}"))
                    .and_then(|t| t.parse::<i64>().ok())
                    .map(|m| m as f64 / 1000.0)
                else {
                    continue;
                };
                if is_switch {
                    out.switch_c = max_f(out.switch_c, c);
                } else {
                    out.cpu_c = max_f(out.cpu_c, c);
                }
            } else if channel(f, "fan").is_some() {
                if let Some(r) = sys
                    .sys_line(&format!("{base}/{f}"))
                    .and_then(|t| t.parse::<u32>().ok())
                {
                    out.fan_rpm = Some(out.fan_rpm.map_or(r, |o| o.max(r)));
                }
            }
        }
    }
    out
}

/// Per-core and total CPU use between two reads of `/proc/stat`.
#[derive(Default)]
pub struct CoreUse(Mutex<Vec<(u64, u64, Option<f64>)>>);

impl CoreUse {
    /// The first entry is all CPUs, then one per core. `None` for a CPU with no earlier read.
    pub fn sample(&self, stat: &str) -> Vec<Option<f64>> {
        let lines: Vec<(u64, u64)> = stat
            .lines()
            .filter(|l| {
                l.strip_prefix("cpu").is_some_and(|r| {
                    r.starts_with(' ') || r.starts_with(|c: char| c.is_ascii_digit())
                })
            })
            .take(MAX_CORES + 1)
            .map_while(line_jiffies)
            .collect();
        let mut last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let next: Vec<(u64, u64, Option<f64>)> = lines
            .iter()
            .enumerate()
            .map(|(i, &(busy, total))| match last.get(i) {
                // Two reads within one tick: keep the figure rather than divide by zero.
                Some(&old) if total <= old.1 => old,
                Some(&(b, t, _)) => {
                    let used = busy.saturating_sub(b) as f64 / (total - t) as f64;
                    (busy, total, Some(used.clamp(0.0, 1.0) * 100.0))
                }
                None => (busy, total, None),
            })
            .collect();
        let pct = next.iter().map(|c| c.2.map(round1)).collect();
        *last = next;
        pct
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn psi(sys: &SysRoot, name: &str) -> PsiJson {
    let p = sys
        .proc(&format!("pressure/{name}"))
        .and_then(|t| parse_psi(&t));
    PsiJson {
        some_avg10: p.as_ref().map(|p| p.some.avg10),
        full_avg10: p.and_then(|p| p.full).map(|f| f.avg10),
    }
}

fn load(sys: &SysRoot) -> Option<[f64; 3]> {
    let t = sys.proc("loadavg")?;
    let v: Vec<f64> = t
        .split_whitespace()
        .take(3)
        .map(|x| x.parse().ok())
        .collect::<Option<_>>()?;
    <[f64; 3]>::try_from(v).ok()
}

/// The slowest known link among the USB disks that belong to `pool`.
fn pool_link(view: &ApplianceView, pool: &str) -> Option<u32> {
    view.board
        .storage
        .iter()
        .filter(|d| d.pool.as_deref() == Some(pool))
        .filter_map(|d| d.usb.as_ref()?.speed_mbps)
        .min()
}

/// When each alert kind was first seen. One entry per kind, and the kinds are a fixed set, so the
/// table cannot grow past it; a kind that is gone is forgotten, and comes back with a new time.
#[derive(Default)]
pub struct AlertClock(Mutex<BTreeMap<&'static str, u64>>);

impl AlertClock {
    pub fn observe(&self, kinds: &BTreeSet<&'static str>, now: u64) -> Vec<AlertJson> {
        let mut seen = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        seen.retain(|k, _| kinds.contains(k));
        for k in kinds {
            seen.entry(k).or_insert(now);
        }
        seen.iter()
            .map(|(k, since)| AlertJson {
                kind: (*k).into(),
                since: *since,
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// The page's state
// ---------------------------------------------------------------------------------------------

/// What serves the page: the appliance's backends, and the little state the page itself keeps.
pub struct StatusPage {
    app: ApplianceApp,
    cores: CoreUse,
    clock: AlertClock,
    cache: Mutex<Option<(Instant, Arc<Vec<u8>>)>>,
    /// Held while a status is built, so that a build that waits on a hung host tool holds one
    /// thread, not one per viewer.
    pub(super) building: Mutex<()>,
    /// The card failed on the last build and that was logged; it is logged again only after a
    /// build that worked, so a board that stays broken does not fill the journal.
    card_failing: AtomicBool,
    ttl: Duration,
    limiter: RateLimit,
}

impl StatusPage {
    pub fn new(app: ApplianceApp) -> Arc<Self> {
        Self::with(app, STATUS_TTL, RateLimit::default())
    }

    /// As [`StatusPage::new`] with another sharing time and limiter.
    pub fn with(app: ApplianceApp, ttl: Duration, limiter: RateLimit) -> Arc<Self> {
        Arc::new(StatusPage {
            app,
            cores: CoreUse::default(),
            clock: AlertClock::default(),
            cache: Mutex::new(None),
            building: Mutex::new(()),
            card_failing: AtomicBool::new(false),
            ttl,
            limiter,
        })
    }

    /// Reads the board and fills in [`StatusJson`]. It also notes which alerts are active, so it
    /// is what the agent's periodic check calls to give them a start time.
    pub fn build(&self) -> StatusJson {
        let p = self.app.parts();
        let sys = &p.sys;
        let now = now_unix();
        let view = match card::build(&self.app) {
            Ok(v) => {
                self.card_failing.store(false, Ordering::Relaxed);
                Some(v)
            }
            Err(e) => {
                if !self.card_failing.swap(true, Ordering::Relaxed) {
                    tracing::warn!(error = %e, "status page: the node card cannot be read");
                }
                None
            }
        };
        let kinds: BTreeSet<&'static str> = view
            .as_ref()
            .map(|v| alerts(v).iter().map(|a| kind_word(&a.kind)).collect())
            .unwrap_or_default();
        let hw = read_hwmon(sys);
        let meminfo = sys.proc("meminfo").unwrap_or_default();
        let mem = |k: &str| meminfo_bytes(&meminfo, k);
        let arc = sys
            .proc("spl/kstat/zfs/arcstats")
            .and_then(|t| parse_arc(&t));
        let mut cores = self.cores.sample(&sys.proc("stat").unwrap_or_default());
        let total = if cores.is_empty() {
            None
        } else {
            cores.remove(0)
        };
        let boot = view.as_ref().map(|v| &v.bootctl_status);
        StatusJson {
            generated_at: now,
            complete: view.is_some(),
            healthy: p.health.current().healthy,
            uptime_s: uptime(sys),
            image: ImageJson {
                slot: boot.and_then(|b| b.booted_slot()).map(|s| s.to_string()),
                version: concord_core::VERSION.into(),
                trial: boot.is_some_and(|b| b.booted_trial()),
                pending_trial: boot.and_then(|b| b.trial()).map(|s| s.to_string()),
            },
            temps: TempsJson {
                switch_c: hw.switch_c.map(round1),
                cpu_c: hw.cpu_c.map(round1),
                cpu_note: hw.cpu_c.is_none().then(|| CPU_TEMP_NOTE.to_string()),
            },
            fan_rpm: hw.fan_rpm,
            load: load(sys),
            cpu: CpuJson {
                use_pct: total,
                cores_pct: cores,
            },
            memory: MemoryJson {
                total_bytes: mem("MemTotal"),
                available_bytes: mem("MemAvailable"),
                swap_total_bytes: mem("SwapTotal"),
                swap_used_bytes: mem("SwapTotal")
                    .zip(mem("SwapFree"))
                    .map(|(t, f)| t.saturating_sub(f)),
                arc_bytes: arc.as_ref().map(|a| a.size),
                arc_max_bytes: arc.as_ref().map(|a| a.c_max),
                zram_size_bytes: card::zram_bytes(sys),
            },
            pressure: PressureJson {
                cpu: psi(sys, "cpu"),
                memory: psi(sys, "memory"),
                io: psi(sys, "io"),
            },
            pools: view
                .as_ref()
                .map(|v| {
                    v.pools
                        .iter()
                        .take(MAX_POOLS)
                        .map(|pool| PoolJson {
                            state: pool.state.clone(),
                            link_mbps: pool_link(v, &pool.name),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            alerts: self.clock.observe(&kinds, now),
            controller_last_contact: self.app.last_contact(),
        }
    }

    /// The JSON body, shared for [`STATUS_TTL`]. Blocking: it reads files and may wait on a host
    /// tool, so callers run it off the async threads. Only one build runs at a time: a caller that
    /// finds one under way gets the last body if it is under [`STALE_MAX`] old, else `Err`, so a
    /// host tool that hangs cannot park every blocking thread of a 2-core board.
    pub fn body(&self) -> Result<Arc<Vec<u8>>, String> {
        let cached = |max: Duration| {
            let slot = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            slot.as_ref()
                .filter(|(at, _)| at.elapsed() < max)
                .map(|(_, b)| b.clone())
        };
        if let Some(b) = cached(self.ttl) {
            return Ok(b);
        }
        let _building = match self.building.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                return cached(STALE_MAX).ok_or_else(|| "a status is being built".to_string());
            }
        };
        // Another caller may have finished a build between the check above and the lock.
        if let Some(b) = cached(self.ttl) {
            return Ok(b);
        }
        let bytes = serde_json::to_vec(&self.build()).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_JSON_BYTES {
            return Err(format!("the status is {} bytes", bytes.len()));
        }
        let bytes = Arc::new(bytes);
        *self.cache.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((Instant::now(), bytes.clone()));
        Ok(bytes)
    }
}

// ---------------------------------------------------------------------------------------------
// Rate limit
// ---------------------------------------------------------------------------------------------

/// Per-client request limit: `per_window` requests in each `window`, for at most `max_clients`
/// clients at once. A client is an address (an IPv6 address by its /64). The table never holds
/// more than `max_clients` entries: when it is full, entries whose window is over are dropped,
/// and a client still not in it is refused until one goes. A flood of addresses can therefore
/// shut out new viewers for one window, but cannot grow the table or the work.
pub struct RateLimit {
    pub max_clients: usize,
    pub window: Duration,
    pub per_window: u32,
    table: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl Default for RateLimit {
    fn default() -> Self {
        RateLimit::new(256, Duration::from_secs(10), 20)
    }
}

fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::V6(o.into())
        }
        v4 => v4,
    }
}

impl RateLimit {
    pub fn new(max_clients: usize, window: Duration, per_window: u32) -> Self {
        RateLimit {
            max_clients,
            window,
            per_window,
            table: Mutex::new(HashMap::new()),
        }
    }

    /// Whether a request from `ip` at `now` is let through.
    pub fn admit(&self, ip: IpAddr, now: Instant) -> bool {
        let key = client_key(ip);
        let mut t = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((start, n)) = t.get_mut(&key) {
            if now.saturating_duration_since(*start) >= self.window {
                (*start, *n) = (now, 1);
                return true;
            }
            if *n >= self.per_window {
                return false;
            }
            *n += 1;
            return true;
        }
        if t.len() >= self.max_clients {
            t.retain(|_, (s, _)| now.saturating_duration_since(*s) < self.window);
            if t.len() >= self.max_clients {
                return false;
            }
        }
        t.insert(key, (now, 1));
        true
    }

    /// Clients in the table.
    pub fn len(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------------------------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------------------------

fn reply(status: StatusCode, ctype: &'static str, body: impl Into<Body>) -> Response {
    let mut r = Response::new(body.into());
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    r
}

fn text(status: StatusCode, msg: &'static str) -> Response {
    reply(status, "text/plain; charset=utf-8", msg)
}

/// Nothing may be loaded but this page's own inline style and script, and the page may fetch
/// only from its own origin.
const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

async fn handle(State(page): State<Arc<StatusPage>>, req: Request) -> Response {
    let Some(ip) = req.extensions().get::<Peer>().map(|p| p.0.ip()) else {
        return text(StatusCode::INTERNAL_SERVER_ERROR, "no peer address\n");
    };
    if !page.limiter.admit(ip, Instant::now()) {
        let mut r = text(StatusCode::TOO_MANY_REQUESTS, "too many requests\n");
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("10"));
        return r;
    }
    if req.method() != Method::GET {
        let mut r = text(StatusCode::METHOD_NOT_ALLOWED, "GET only\n");
        r.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET"));
        return r;
    }
    // A GET has no body here. One that claims to is not read, and not answered.
    let h = req.headers();
    let body_claimed = h.contains_key(header::TRANSFER_ENCODING)
        || h.get(header::CONTENT_LENGTH)
            .is_some_and(|v| v.as_bytes() != b"0");
    if body_claimed {
        return text(StatusCode::BAD_REQUEST, "a GET carries no body\n");
    }
    match req.uri().path() {
        "/" => {
            let mut r = reply(StatusCode::OK, "text/html; charset=utf-8", PAGE);
            r.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(CSP),
            );
            r
        }
        "/status.json" => match tokio::task::spawn_blocking(move || page.body()).await {
            Ok(Ok(b)) => reply(StatusCode::OK, "application/json", Body::from(b.to_vec())),
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "status page: no status to serve");
                let mut r = text(StatusCode::SERVICE_UNAVAILABLE, "no status yet\n");
                r.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
                r
            }
            Err(e) => {
                tracing::warn!(error = %e, "status page: the status read did not finish");
                text(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the status cannot be read\n",
                )
            }
        },
        _ => text(StatusCode::NOT_FOUND, "not found\n"),
    }
}

pub fn router(page: Arc<StatusPage>) -> Router {
    Router::new().fallback(handle).with_state(page)
}

// ---------------------------------------------------------------------------------------------
// The listener
// ---------------------------------------------------------------------------------------------

/// What keeps a slow or greedy client from holding the listener.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// A request's head must arrive within this.
    pub header_timeout: Duration,
    /// A connection is closed after this, whatever it is doing: it carries one request.
    pub lifetime: Duration,
    /// Connections served at once; more are closed unanswered.
    pub connections: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            header_timeout: Duration::from_secs(5),
            lifetime: Duration::from_secs(15),
            connections: 16,
        }
    }
}

/// Serves plain HTTP until the process stops. One request per connection (no keep-alive), the
/// request head is bounded in size and time, and the connection in lifetime. An error from
/// `accept` (out of descriptors, say) is logged and waited out, never fatal: this page is not
/// the daemon.
pub async fn serve(listener: TcpListener, app: Router, limits: Limits) -> anyhow::Result<()> {
    let slots = Arc::new(tokio::sync::Semaphore::new(limits.connections));
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "status page: accept failed");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let svc = app.map_request(move |mut r: Request<hyper::body::Incoming>| {
                r.extensions_mut().insert(Peer(peer));
                r.map(Body::new)
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_timeout)
                .keep_alive(false)
                .max_buf_size(8 * 1024)
                .serve_connection(TokioIo::new(tcp), TowerToHyperService::new(svc));
            let _ = tokio::time::timeout(limits.lifetime, conn).await;
        });
    }
}
