//! Pressure samples and what is made of them (CON-35): the shapes the sampler
//! stores and the API serves, and the pure statistics the balancer will read
//! them through.
//!
//! The rule that matters is the spike-versus-sustained one. A guest that
//! saturates a host for a few minutes is not a reason to move anything;
//! pressure that lasted the whole long window is. "Sustained" is therefore
//! only entered when the long window was observed end to end (at least 90% of
//! it, with no sampling gap over two minutes) **and** every 5-minute
//! sub-window of it has its p50 over the enter line, that is a majority of
//! the slice is hot. A periodic load needs more than half duty at the default
//! 15 s (5 to 30 s); at 60 s each sample stands for a minute, so a load in
//! step with the ticks can count from about 40% duty. A burst shorter than
//! about 25 minutes cannot make every sub-window hot, however hard it hits
//! (the two end slices need half of themselves each), at any interval. Once
//! entered the state is kept until the 30-minute p90 falls to the lower exit
//! line, so a reading that hovers at the line does not flap.

use serde::{Deserialize, Serialize};

/// Seconds between samples, by default.
pub const SAMPLE_SECS: u64 = 15;
/// Drives quick, reversible reactions.
pub const SHORT_WINDOW_SECS: u64 = 300;
/// Drives anything that moves a guest.
pub const LONG_WINDOW_SECS: u64 = 1800;
/// Percent of PSI `some` at which pressure becomes sustained.
pub const ENTER_PCT: f64 = 25.0;
/// Percent under which sustained pressure is over.
pub const EXIT_PCT: f64 = 10.0;
/// A window is "covered" when its samples span this share of it, and no gap
/// between samples (or between a window edge and its nearest sample) is longer
/// than [`MAX_GAP_SECS`]. A sampler that was down for ten minutes of the half
/// hour has not observed it, however many samples crowd the rest.
const MIN_SPAN: f64 = 0.9;
/// Longest silence a covered window may hold: two missed 60-second ticks,
/// which is also why the sampler interval is capped at 60 seconds.
pub const MAX_GAP_SECS: u64 = 120;
/// Fewest samples a short-window verdict is given on. A 300-second window at
/// the slowest allowed interval (60 s) holds 5, so it can always be reached.
const MIN_SHORT_SAMPLES: usize = 4;
/// Spacing of the replay that carries the hysteresis forward in time.
const REPLAY_STEP_SECS: u64 = 60;
/// How much history the verdicts replay, whatever window the caller asked
/// the figures for: the verdict is a property of the host now, not of the
/// view of it.
pub const VERDICT_HISTORY_SECS: u64 = 6 * 3600;

/// Rollup buckets are this long (an hour; see the store for why).
pub const ROLLUP_SECS: u64 = 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Resource {
    Cpu,
    Memory,
    Io,
}

impl Resource {
    pub const ALL: [Resource; 3] = [Resource::Cpu, Resource::Memory, Resource::Io];

    pub fn as_str(self) -> &'static str {
        match self {
            Resource::Cpu => "cpu",
            Resource::Memory => "memory",
            Resource::Io => "io",
        }
    }
}

/// `some`: at least one task stalled; `full`: all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stall {
    Some,
    Full,
}

/// One resource's host PSI averages, in percent. Each is `None` when the
/// kernel (or the source) does not report it; cpu has no `full` on older
/// kernels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PsiAvg {
    pub some_avg10: Option<f64>,
    pub some_avg60: Option<f64>,
    pub full_avg10: Option<f64>,
    pub full_avg60: Option<f64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HostPsi {
    pub cpu: PsiAvg,
    pub memory: PsiAvg,
    pub io: PsiAvg,
}

impl HostPsi {
    pub fn of(&self, r: Resource) -> &PsiAvg {
        match r {
            Resource::Cpu => &self.cpu,
            Resource::Memory => &self.memory,
            Resource::Io => &self.io,
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == HostPsi::default()
    }
}

/// One reading of a host. `t` is Unix seconds.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HostSample {
    pub t: u64,
    pub psi: HostPsi,
    pub mem_total: Option<u64>,
    pub mem_avail: Option<u64>,
    pub ksm_shared: Option<u64>,
    pub arc_size: Option<u64>,
    pub arc_max: Option<u64>,
    pub threads: Option<u32>,
    /// What reboot detection compares: the boot id when the agent gives one,
    /// otherwise uptime going backwards.
    pub uptime_secs: Option<f64>,
    pub boot_id: Option<String>,
}

/// A guest's PSI as PVE gives it: one figure per line, percent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct GuestPsi {
    pub cpu_some: Option<f64>,
    pub cpu_full: Option<f64>,
    pub memory_some: Option<f64>,
    pub memory_full: Option<f64>,
    pub io_some: Option<f64>,
    pub io_full: Option<f64>,
}

impl GuestPsi {
    pub fn get(&self, r: Resource, s: Stall) -> Option<f64> {
        match (r, s) {
            (Resource::Cpu, Stall::Some) => self.cpu_some,
            (Resource::Cpu, Stall::Full) => self.cpu_full,
            (Resource::Memory, Stall::Some) => self.memory_some,
            (Resource::Memory, Stall::Full) => self.memory_full,
            (Resource::Io, Stall::Some) => self.io_some,
            (Resource::Io, Stall::Full) => self.io_full,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct GuestSample {
    pub t: u64,
    pub vmid: u32,
    /// PVE's `cpu`: a fraction of the guest's vCPUs in use.
    pub cpu: Option<f64>,
    pub mem: Option<u64>,
    pub maxmem: Option<u64>,
    pub psi: GuestPsi,
    /// Bytes since the previous sample; `None` for the first sample after a
    /// start or a counter reset, never a made-up zero.
    pub disk_read: Option<u64>,
    pub disk_write: Option<u64>,
}

/// Something that happened to a host which pressure history should be read
/// next to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEvent {
    pub t: u64,
    pub kind: String,
    pub detail: String,
}

pub mod event {
    pub const REBOOT: &str = "reboot";
    pub const AGENT_DOWN: &str = "agent_down";
    pub const AGENT_UP: &str = "agent_up";
    pub const NO_AGENT: &str = "no_agent";
    /// Sampling stopped (and later resumed) because the state filesystem ran
    /// low; recorded on every host, since it is the whole sampler that stops.
    pub const SAMPLES_PAUSED: &str = "samples_paused";
    pub const SAMPLES_RESUMED: &str = "samples_resumed";
}

// ---- served shapes ----

/// The six PSI series a host or guest has, for one point in time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Psi6 {
    pub cpu_some: Option<f64>,
    pub cpu_full: Option<f64>,
    pub memory_some: Option<f64>,
    pub memory_full: Option<f64>,
    pub io_some: Option<f64>,
    pub io_full: Option<f64>,
}

impl Psi6 {
    pub fn get(&self, r: Resource, s: Stall) -> Option<f64> {
        GuestPsi {
            cpu_some: self.cpu_some,
            cpu_full: self.cpu_full,
            memory_some: self.memory_some,
            memory_full: self.memory_full,
            io_some: self.io_some,
            io_full: self.io_full,
        }
        .get(r, s)
    }
}

impl From<GuestPsi> for Psi6 {
    fn from(p: GuestPsi) -> Self {
        Psi6 {
            cpu_some: p.cpu_some,
            cpu_full: p.cpu_full,
            memory_some: p.memory_some,
            memory_full: p.memory_full,
            io_some: p.io_some,
            io_full: p.io_full,
        }
    }
}

impl From<&HostPsi> for Psi6 {
    /// The 10-second averages: the freshest, and what the sampler reads at
    /// its own 15-second pace.
    fn from(p: &HostPsi) -> Self {
        Psi6 {
            cpu_some: p.cpu.some_avg10,
            cpu_full: p.cpu.full_avg10,
            memory_some: p.memory.some_avg10,
            memory_full: p.memory.full_avg10,
            io_some: p.io.some_avg10,
            io_full: p.io.full_avg10,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HostPoint {
    pub t: u64,
    #[serde(flatten)]
    pub psi: Psi6,
    pub mem_avail: Option<u64>,
    pub arc_size: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GuestPoint {
    pub t: u64,
    #[serde(flatten)]
    pub psi: Psi6,
    pub cpu: Option<f64>,
    pub mem: Option<u64>,
}

/// Where a pressure series stands. `Spike` is a short burst, and by design
/// changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Quiet,
    Spike,
    Sustained,
}

/// A verdict on one series, with the figures it rests on.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    /// `None` when there is too little recent data to say anything.
    pub level: Option<Level>,
    pub short_p90: Option<f64>,
    pub long_p90: Option<f64>,
    /// Whether the long window has been observed end to end. Until it has,
    /// nothing can be sustained.
    pub long_covered: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Dist {
    pub n: usize,
    pub p50: f64,
    pub p90: f64,
    pub max: f64,
}

/// Distribution of the requested window, per series. `None`: no data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Dists {
    pub cpu_some: Option<Dist>,
    pub cpu_full: Option<Dist>,
    pub memory_some: Option<Dist>,
    pub memory_full: Option<Dist>,
    pub io_some: Option<Dist>,
    pub io_full: Option<Dist>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Verdicts {
    pub cpu: Verdict,
    pub memory: Verdict,
    pub io: Verdict,
    /// The worst of the three, `None` only when none has data.
    pub level: Option<Level>,
}

/// How far a host is promised out.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Commitment {
    /// Sum of running guests' `maxmem`.
    pub committed_mem: u64,
    /// RAM minus the ARC's ceiling; `None` when the host's RAM is unknown.
    pub usable_mem: Option<u64>,
    pub mem_ratio: Option<f64>,
    pub vcpus: f64,
    pub threads: Option<u32>,
    pub vcpu_ratio: Option<f64>,
}

// ---- statistics ----

/// Nearest-rank percentile of `sorted` (ascending): the smallest value that
/// at least `p` percent of the data is at or under. No interpolation, so a
/// burst shorter than `100 - p` percent of the window cannot move it.
pub fn percentile(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let n = sorted.len();
    let rank = ((p / 100.0) * n as f64).ceil().clamp(1.0, n as f64) as usize;
    sorted.get(rank - 1).copied()
}

pub fn dist(values: &[f64]) -> Option<Dist> {
    let mut v: Vec<f64> = values.iter().copied().filter(|x| x.is_finite()).collect();
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    Some(Dist {
        n: v.len(),
        p50: percentile(&v, 50.0)?,
        p90: percentile(&v, 90.0)?,
        max: *v.last()?,
    })
}

/// The part of a time-ordered series in `(now - secs, now]`.
pub fn window(series: &[(u64, f64)], now: u64, secs: u64) -> &[(u64, f64)] {
    let lo = now.saturating_sub(secs);
    let a = series.partition_point(|(t, _)| *t <= lo);
    let b = series.partition_point(|(t, _)| *t <= now);
    &series[a..b.max(a)]
}

fn p90_of(w: &[(u64, f64)]) -> Option<f64> {
    let v: Vec<f64> = w.iter().map(|(_, x)| *x).collect();
    dist(&v).map(|d| d.p90)
}

fn p50_of(w: &[(u64, f64)]) -> Option<f64> {
    let v: Vec<f64> = w.iter().map(|(_, x)| *x).collect();
    dist(&v).map(|d| d.p50)
}

/// Whether `w` observed the window `(now - secs, now]` end to end.
fn covered(w: &[(u64, f64)], now: u64, secs: u64) -> bool {
    let (Some(first), Some(last)) = (w.first(), w.last()) else {
        return false;
    };
    let lo = now.saturating_sub(secs);
    let span = last.0.saturating_sub(first.0) as f64;
    let edge = first.0.saturating_sub(lo).max(now.saturating_sub(last.0));
    let gap = w.windows(2).map(|p| p[1].0 - p[0].0).max().unwrap_or(0);
    span >= MIN_SPAN * secs as f64 && edge.max(gap) <= MAX_GAP_SECS
}

/// What the long window ending at `at` says about the sustained state:
/// `Some(true)` enter, `Some(false)` exit, `None` hold (or not observed).
fn long_move(series: &[(u64, f64)], at: u64) -> Option<bool> {
    let w = window(series, at, LONG_WINDOW_SECS);
    if !covered(w, at, LONG_WINDOW_SECS) {
        return None;
    }
    // Every 5-minute slice of the half hour must be hot on its own, judged on
    // its median: a majority of the slice, so an intermittent load (or one
    // hot sample per slice at a slow interval) is not "the whole window".
    let all_hot = (0..LONG_WINDOW_SECS / SHORT_WINDOW_SECS).all(|k| {
        let end = at - k * SHORT_WINDOW_SECS;
        p50_of(window(series, end, SHORT_WINDOW_SECS)).is_some_and(|p| p > ENTER_PCT)
    });
    if all_hot {
        return Some(true);
    }
    p90_of(w).filter(|p| *p <= EXIT_PCT).map(|_| false)
}

/// The verdict on `series` (PSI `some` for one resource, percent, time
/// ordered) at `now`.
///
/// Sustained is a state with memory: it is entered when every 5-minute
/// sub-window of the long window is over [`ENTER_PCT`] (p50), and left when
/// the long window's p90 is at or under [`EXIT_PCT`]. The state at `now`
/// therefore depends on the history, so it is replayed minute by minute over
/// the last [`VERDICT_HISTORY_SECS`] of the series given, starting from quiet,
/// whatever more the caller passed.
pub fn classify(series: &[(u64, f64)], now: u64) -> Verdict {
    let from = now.saturating_sub(VERDICT_HISTORY_SECS);
    let series = &series[series.partition_point(|(t, _)| *t <= from)..];
    let long_w = window(series, now, LONG_WINDOW_SECS);
    let short_w = window(series, now, SHORT_WINDOW_SECS);
    let long_covered = covered(long_w, now, LONG_WINDOW_SECS);
    let long_p90 = p90_of(long_w);
    let short_p90 = (short_w.len() >= MIN_SHORT_SAMPLES)
        .then(|| p90_of(short_w))
        .flatten();

    let mut sustained = false;
    if let Some(first) = series.first() {
        let mut at = first.0 + LONG_WINDOW_SECS;
        while at < now {
            if let Some(s) = long_move(series, at) {
                sustained = s;
            }
            at += REPLAY_STEP_SECS;
        }
    }
    if let Some(s) = long_move(series, now) {
        sustained = s;
    }

    let level = if sustained && long_covered {
        Some(Level::Sustained)
    } else {
        short_p90.map(|p| {
            if p > ENTER_PCT {
                Level::Spike
            } else {
                Level::Quiet
            }
        })
    };
    Verdict {
        level,
        short_p90,
        long_p90,
        long_covered,
    }
}

/// Verdicts for the three resources, from their `some` series.
pub fn verdicts(
    cpu: &[(u64, f64)],
    memory: &[(u64, f64)],
    io: &[(u64, f64)],
    now: u64,
) -> Verdicts {
    let cpu = classify(cpu, now);
    let memory = classify(memory, now);
    let io = classify(io, now);
    let level = [cpu.level, memory.level, io.level]
        .into_iter()
        .flatten()
        .max();
    Verdicts {
        cpu,
        memory,
        io,
        level,
    }
}

/// Commitment of a host: `running` is each running guest's `(maxmem, vcpus)`.
/// Guests PVE gave no figure for count as nothing, and the ratio says so by
/// being a lower bound only in that case; callers show the inputs too.
pub fn commitment(
    running: impl IntoIterator<Item = (Option<u64>, Option<f64>)>,
    mem_total: Option<u64>,
    arc_max: Option<u64>,
    threads: Option<u32>,
) -> Commitment {
    let mut committed_mem = 0u64;
    let mut vcpus = 0.0;
    for (m, c) in running {
        committed_mem = committed_mem.saturating_add(m.unwrap_or(0));
        vcpus += c.unwrap_or(0.0);
    }
    let usable_mem = mem_total
        .map(|t| t.saturating_sub(arc_max.unwrap_or(0)))
        .filter(|u| *u > 0);
    Commitment {
        committed_mem,
        usable_mem,
        mem_ratio: usable_mem.map(|u| committed_mem as f64 / u as f64),
        vcpus,
        threads,
        vcpu_ratio: threads.filter(|t| *t > 0).map(|t| vcpus / f64::from(t)),
    }
}

// ---- the API's answers ----

/// Windows `?window=` accepts.
pub const WINDOWS: [(&str, u64); 3] = [("5m", 300), ("30m", 1800), ("24h", 86_400)];

/// The seconds of a `?window=` value.
pub fn window_secs(name: &str) -> Option<u64> {
    WINDOWS.iter().find(|(n, _)| *n == name).map(|(_, s)| *s)
}

/// Figures over the requested window, and the verdicts, which always use the
/// fixed short and long windows whatever was asked for.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PressureStats {
    pub samples: usize,
    pub dists: Dists,
    pub verdicts: Verdicts,
}

/// `GET /api/v1/hosts/{host}/pressure`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HostPressure {
    pub host: String,
    pub window: String,
    pub window_secs: u64,
    pub now: u64,
    /// Seconds between samples, as configured now.
    pub interval_secs: u64,
    /// Peaks per step when the window holds more than [`MAX_POINTS`].
    pub series: Vec<HostPoint>,
    pub stats: PressureStats,
    pub commitment: Option<Commitment>,
    /// The newest events of the last 24 hours, capped (see `events_total`).
    pub events: Vec<HostEvent>,
    /// How many events the last 24 hours held, of which `events` shows the
    /// newest.
    #[serde(default)]
    pub events_total: usize,
    /// Why something is missing, in words.
    pub notes: Vec<String>,
}

/// `GET /api/v1/guests/{host}/{vmid}/pressure`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GuestPressure {
    pub host: String,
    pub vmid: u32,
    pub window: String,
    pub window_secs: u64,
    pub now: u64,
    pub interval_secs: u64,
    pub series: Vec<GuestPoint>,
    pub stats: PressureStats,
    pub notes: Vec<String>,
}

/// Most points a served series has.
pub const MAX_POINTS: usize = 720;

/// Thins `points` to at most [`MAX_POINTS`], keeping each step's peak PSI so a
/// spike cannot be averaged out of a picture of it.
pub fn thin<T: Clone>(points: &[T], peak: impl Fn(&[T]) -> T) -> Vec<T> {
    if points.len() <= MAX_POINTS {
        return points.to_vec();
    }
    let step = points.len().div_ceil(MAX_POINTS);
    points.chunks(step).map(peak).collect()
}

fn max_opt(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

impl Psi6 {
    /// The larger of each pair.
    pub fn peak(&self, o: &Psi6) -> Psi6 {
        Psi6 {
            cpu_some: max_opt(self.cpu_some, o.cpu_some),
            cpu_full: max_opt(self.cpu_full, o.cpu_full),
            memory_some: max_opt(self.memory_some, o.memory_some),
            memory_full: max_opt(self.memory_full, o.memory_full),
            io_some: max_opt(self.io_some, o.io_some),
            io_full: max_opt(self.io_full, o.io_full),
        }
    }
}

pub fn thin_host(points: &[HostPoint]) -> Vec<HostPoint> {
    thin(points, |c| {
        let mut p = c[c.len() - 1].clone();
        p.psi = c.iter().fold(c[0].psi, |a, x| a.peak(&x.psi));
        p
    })
}

pub fn thin_guest(points: &[GuestPoint]) -> Vec<GuestPoint> {
    thin(points, |c| {
        let mut p = c[c.len() - 1].clone();
        p.psi = c.iter().fold(c[0].psi, |a, x| a.peak(&x.psi));
        p
    })
}

/// Distributions of a window's points.
pub fn dists(points: &[Psi6]) -> Dists {
    let of = |r: Resource, s: Stall| -> Option<Dist> {
        let v: Vec<f64> = points.iter().filter_map(|p| p.get(r, s)).collect();
        dist(&v)
    };
    Dists {
        cpu_some: of(Resource::Cpu, Stall::Some),
        cpu_full: of(Resource::Cpu, Stall::Full),
        memory_some: of(Resource::Memory, Stall::Some),
        memory_full: of(Resource::Memory, Stall::Full),
        io_some: of(Resource::Io, Stall::Some),
        io_full: of(Resource::Io, Stall::Full),
    }
}

/// `(t, some)` for one resource, from timed points; the series a verdict reads.
pub fn some_series(points: &[(u64, Psi6)], r: Resource) -> Vec<(u64, f64)> {
    points
        .iter()
        .filter_map(|(t, p)| p.get(r, Stall::Some).map(|v| (*t, v)))
        .collect()
}

/// Stats for `timed` (oldest first), figures over the last `win_secs` of it.
/// The verdicts replay only the last [`VERDICT_HISTORY_SECS`], so they are the
/// same whatever `win_secs` and however much more history was loaded.
pub fn stats(timed: &[(u64, Psi6)], now: u64, win_secs: u64) -> PressureStats {
    let lo = now.saturating_sub(win_secs);
    let in_win: Vec<Psi6> = timed
        .iter()
        .filter(|(t, _)| *t > lo && *t <= now)
        .map(|(_, p)| *p)
        .collect();
    PressureStats {
        samples: in_win.len(),
        dists: dists(&in_win),
        verdicts: verdicts(
            &some_series(timed, Resource::Cpu),
            &some_series(timed, Resource::Memory),
            &some_series(timed, Resource::Io),
            now,
        ),
    }
}

#[cfg(test)]
#[path = "pressure_tests.rs"]
mod tests;
