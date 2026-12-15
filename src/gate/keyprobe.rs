//! How a captured keyboard behaves, beyond what it types. Three probes, all pure (timestamped
//! events in, decisions and line text out; capture.rs does the I/O):
//!
//! - [`KeyTiming`]: keystroke timing. Injectors hold every key for the same few milliseconds,
//!   space keys with machine regularity and send Shift in the same report as the key it
//!   shifts; people do none of that.
//! - [`LockProbe`]: payloads press Caps/Num/Scroll Lock and watch which LED reports the host
//!   sends back to tell which OS they are on.
//! - [`LedChallenge`]: while the device is quiet we change its LEDs (Caps, Num, Scroll Lock)
//!   one at a time; a payload waiting for that answer starts typing right after.
//!
//! Times are microseconds on one clock (capture.rs: the performance counter, taken when each
//! transfer completed). Every buffer is bounded; nothing panics on odd input.

use std::collections::VecDeque;

/// KEYSTATS goes out after this many key presses (and once when the reader ends).
pub const STATS_EVERY: u32 = 25;
/// Most hold and flight samples kept (the latest).
pub const MAX_SAMPLES: usize = 4096;
/// A gap between presses longer than this is a pause, not a flight time.
pub const PAUSE_US: u64 = 2_000_000;
/// Report sources (interface and report ID) followed, and keys followed as held per source.
const MAX_SOURCES: usize = 64;
const MAX_TRACKED: usize = 256;
/// Left and right Shift in a boot report's modifier byte.
const SHIFT: u8 = 0x22;

// ------------------------------------------------------------------ lock keys

/// A lock key, by the LED it toggles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lock {
    Caps,
    Num,
    Scroll,
}

/// LED bits of a boot keyboard's output report (usage 1 Num Lock, 2 Caps Lock, 3 Scroll Lock).
pub const NUM: u8 = 0x01;
pub const CAPS: u8 = 0x02;
pub const SCROLL: u8 = 0x04;

impl Lock {
    const ALL: [Lock; 3] = [Lock::Caps, Lock::Num, Lock::Scroll];

    /// The lock key a keyboard usage (page 0x07) presses, the locking variants included.
    pub fn of(usage: u16) -> Option<Lock> {
        match usage {
            0x39 | 0x82 => Some(Lock::Caps),
            0x53 | 0x83 => Some(Lock::Num),
            0x47 | 0x84 => Some(Lock::Scroll),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Lock::Caps => "Caps Lock",
            Lock::Num => "Num Lock",
            Lock::Scroll => "Scroll Lock",
        }
    }

    /// Its LED bit ([`NUM`], [`CAPS`], [`SCROLL`]).
    pub fn led(self) -> u8 {
        match self {
            Lock::Caps => CAPS,
            Lock::Num => NUM,
            Lock::Scroll => SCROLL,
        }
    }

    fn index(self) -> usize {
        match self {
            Lock::Caps => 0,
            Lock::Num => 1,
            Lock::Scroll => 2,
        }
    }
}

// ------------------------------------------------------------------ keystroke timing

/// The latest [`MAX_SAMPLES`] values.
#[derive(Default)]
struct Samples(VecDeque<u64>);

impl Samples {
    fn push(&mut self, v: u64) {
        if self.0.len() >= MAX_SAMPLES {
            self.0.pop_front();
        }
        self.0.push_back(v);
    }

    fn sorted(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self.0.iter().copied().collect();
        v.sort_unstable();
        v
    }
}

/// Linearly interpolated quantile `q` (0..=1) of sorted values.
fn quantile(sorted: &[u64], q: f64) -> Option<u64> {
    let last = sorted.len().checked_sub(1)?;
    let pos = q.clamp(0.0, 1.0) * last as f64;
    let (lo, hi) = (pos.floor() as usize, (pos.ceil() as usize).min(last));
    let (a, b) = (sorted[lo] as f64, sorted[hi] as f64);
    Some((a + (b - a) * (pos - lo as f64)).round() as u64)
}

/// What [`KeyTiming`] says so far; `None` is a value not computable yet (an empty field).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Key presses (keys going down; modifiers on their own are not counted).
    pub keys: u32,
    /// Median and interquartile range of how long keys were held.
    pub hold_median_us: Option<u64>,
    pub hold_iqr_us: Option<u64>,
    /// Mean time from one press to the next, pauses over [`PAUSE_US`] left out...
    pub flight_mean_us: Option<u64>,
    /// ...and its coefficient of variation × 1000 (at least two flight times).
    pub flight_cv_milli: Option<u64>,
    /// Of the presses made with Shift held, the percentage whose Shift went down in the same
    /// report as the key (no Shift-only report before it).
    pub shift_together_pct: Option<u32>,
    /// From the reader starting to the first key press.
    pub first_key_ms: Option<u64>,
}

impl Stats {
    /// The fields of a `KEYSTATS` line after its kind: keys, hold median, hold IQR, flight
    /// mean, flight CV (milli), shift-together %, first key (ms). Empty: not computable yet.
    pub fn fields(&self) -> Vec<String> {
        fn f<T: ToString>(v: Option<T>) -> String {
            v.map(|v| v.to_string()).unwrap_or_default()
        }
        vec![
            self.keys.to_string(),
            f(self.hold_median_us),
            f(self.hold_iqr_us),
            f(self.flight_mean_us),
            f(self.flight_cv_milli),
            f(self.shift_together_pct),
            f(self.first_key_ms),
        ]
    }
}

/// One report source's state: its modifiers and the keys it holds, with when each went down.
struct Source {
    id: u32,
    mods: u8,
    down: Vec<(u16, u64)>,
}

/// What one report did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// Keys newly pressed (page 0x07 usages; modifiers excluded), in report order.
    pub pressed: Vec<u16>,
    /// Modifier bits newly down (across every source).
    pub mods_down: u8,
}

/// Keystroke timing over a capture: hold times (press to release of each key), flight times
/// (press to next press) and whether Shift comes in the same report as the key it shifts.
/// Like Windows' keyboard state, modifiers held by one report source apply to keys sent by
/// another.
pub struct KeyTiming {
    /// When the reader started.
    start: u64,
    sources: Vec<Source>,
    holds: Samples,
    flights: Samples,
    presses: u32,
    first: Option<u64>,
    last: Option<u64>,
    shifted: u32,
    together: u32,
    next_stats: u32,
}

impl KeyTiming {
    /// `start_us`: when the HID reader started (first_key_ms counts from it).
    pub fn new(start_us: u64) -> Self {
        Self {
            start: start_us,
            sources: Vec::new(),
            holds: Samples::default(),
            flights: Samples::default(),
            presses: 0,
            first: None,
            last: None,
            shifted: 0,
            together: 0,
            next_stats: STATS_EVERY,
        }
    }

    /// Key presses so far.
    pub fn presses(&self) -> u32 {
        self.presses
    }

    /// One keyboard report from `source` (any number naming the interface and report ID),
    /// completed at `t`: its modifier byte (boot layout) and the other keys it holds.
    pub fn report(&mut self, t: u64, source: u32, mods: u8, held: &[u16]) -> Seen {
        let i = match self.sources.iter().position(|s| s.id == source) {
            Some(i) => i,
            None if self.sources.len() < MAX_SOURCES => {
                self.sources.push(Source {
                    id: source,
                    mods: 0,
                    down: Vec::new(),
                });
                self.sources.len() - 1
            }
            None => return Seen::default(),
        };
        let held = &held[..held.len().min(MAX_TRACKED)];
        let before = self.sources.iter().fold(0u8, |m, s| m | s.mods);
        self.sources[i].mods = mods;
        let after = self.sources.iter().fold(0u8, |m, s| m | s.mods);
        let shift_new = after & SHIFT != 0 && before & SHIFT == 0;
        let mut seen = Seen {
            mods_down: after & !before,
            ..Default::default()
        };
        // Sorted copies for lookups: a hostile report holding hundreds of keys costs
        // n log n, not n².
        let mut now: Vec<u16> = held.to_vec();
        now.sort_unstable();
        // Released first: each one's hold time.
        let holds = &mut self.holds;
        let src = &mut self.sources[i];
        src.down.retain(|&(u, t0)| {
            let kept = now.binary_search(&u).is_ok();
            if !kept {
                holds.push(t.saturating_sub(t0));
            }
            kept
        });
        let mut down: Vec<u16> = src.down.iter().map(|d| d.0).collect();
        down.sort_unstable();
        for &u in held {
            // Modifiers travel in the modifier byte; 0..=3 are no keys.
            if u < 4 || (0xE0..=0xE7).contains(&u) || down.len() >= MAX_TRACKED {
                continue;
            }
            // Already down (or listed twice in this report): no new press.
            let Err(at) = down.binary_search(&u) else {
                continue;
            };
            down.insert(at, u);
            self.sources[i].down.push((u, t));
            seen.pressed.push(u);
            self.presses = self.presses.saturating_add(1);
            self.first.get_or_insert(t);
            if let Some(l) = self.last {
                let gap = t.saturating_sub(l);
                if gap <= PAUSE_US {
                    self.flights.push(gap);
                }
            }
            self.last = Some(self.last.map_or(t, |l| l.max(t)));
            if after & SHIFT != 0 {
                self.shifted = self.shifted.saturating_add(1);
                if shift_new {
                    self.together = self.together.saturating_add(1);
                }
            }
        }
        seen
    }

    /// The statistics so far.
    pub fn stats(&self) -> Stats {
        let holds = self.holds.sorted();
        let hold_iqr_us = (holds.len() >= 2)
            .then(|| Some(quantile(&holds, 0.75)?.saturating_sub(quantile(&holds, 0.25)?)))
            .flatten();
        let f: Vec<f64> = self.flights.0.iter().map(|&x| x as f64).collect();
        let n = f.len() as f64;
        let mean = (!f.is_empty()).then(|| f.iter().sum::<f64>() / n);
        let cv = mean.filter(|&m| f.len() >= 2 && m > 0.0).map(|m| {
            let var = f.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (n - 1.0);
            (var.sqrt() / m * 1000.0).round() as u64
        });
        Stats {
            keys: self.presses,
            hold_median_us: quantile(&holds, 0.5),
            hold_iqr_us,
            flight_mean_us: mean.map(|m| m.round() as u64),
            flight_cv_milli: cv,
            shift_together_pct: (self.shifted > 0).then(|| {
                ((self.together as u64 * 100 + self.shifted as u64 / 2) / self.shifted as u64)
                    as u32
            }),
            first_key_ms: self.first.map(|f| f.saturating_sub(self.start) / 1000),
        }
    }

    /// The statistics when another [`STATS_EVERY`] presses have come since they were last
    /// due.
    pub fn due(&mut self) -> Option<Stats> {
        if self.presses < self.next_stats {
            return None;
        }
        self.next_stats = (self.presses / STATS_EVERY)
            .saturating_add(1)
            .saturating_mul(STATS_EVERY);
        Some(self.stats())
    }
}

// ------------------------------------------------------------------ lock-key probing

/// Lock presses within this long of the reader starting...
const EARLY_US: u64 = 3_000_000;
/// ...this many or more, is probing.
const EARLY_MIN: u32 = 2;
/// So is more than [`BURST_MAX`] lock presses within this long, at any time.
const BURST_US: u64 = 1_000_000;
const BURST_MAX: usize = 6;

enum Trigger {
    /// [`EARLY_MIN`] or more in the first [`EARLY_US`].
    Early,
    /// A burst counted for [`BURST_US`] from `from`.
    Burst { from: u64, counts: [u32; 3] },
}

/// Lock-key probing: Caps, Num or Scroll Lock pressed twice or more within 3 s of the reader
/// starting, or more than 6 times within any second. Said once, when the window that showed
/// it has closed (so the count is whole), or when the capture ends.
pub struct LockProbe {
    start: u64,
    /// Lock presses of the last second (at most 64).
    recent: VecDeque<(u64, Lock)>,
    /// Lock presses in the first 3 s, per lock, and the last of them (from the start).
    early: [u32; 3],
    early_last: u64,
    trigger: Option<Trigger>,
    said: bool,
}

fn times(n: u32) -> String {
    match n {
        1 => "once".into(),
        2 => "twice".into(),
        n => format!("{n} times"),
    }
}

/// "Caps Lock 4 times", "Caps Lock twice and Num Lock once", ...
fn counted(counts: &[u32; 3]) -> String {
    let parts: Vec<String> = Lock::ALL
        .iter()
        .filter(|l| counts[l.index()] > 0)
        .map(|l| format!("{} {}", l.name(), times(counts[l.index()])))
        .collect();
    match parts.len() {
        0 => "lock keys".into(),
        1 => parts[0].clone(),
        n => format!("{} and {}", parts[..n - 1].join(", "), parts[n - 1]),
    }
}

impl LockProbe {
    /// `start_us`: when the HID reader started.
    pub fn new(start_us: u64) -> Self {
        Self {
            start: start_us,
            recent: VecDeque::new(),
            early: [0; 3],
            early_last: 0,
            trigger: None,
            said: false,
        }
    }

    /// A lock key pressed at `t`.
    pub fn press(&mut self, t: u64, lock: Lock) {
        if self.said {
            return;
        }
        let rel = t.saturating_sub(self.start);
        if rel < EARLY_US {
            let c = &mut self.early[lock.index()];
            *c = c.saturating_add(1);
            self.early_last = self.early_last.max(rel);
        }
        while let Some(&(t0, _)) = self.recent.front() {
            if t.saturating_sub(t0) > BURST_US || self.recent.len() >= 64 {
                self.recent.pop_front();
            } else {
                break;
            }
        }
        self.recent.push_back((t, lock));
        match &mut self.trigger {
            None if self.early.iter().map(|&c| c as u64).sum::<u64>() >= EARLY_MIN as u64 => {
                self.trigger = Some(Trigger::Early)
            }
            None if self.recent.len() > BURST_MAX => {
                let mut counts = [0u32; 3];
                for &(_, l) in &self.recent {
                    counts[l.index()] += 1;
                }
                let from = self.recent.front().map_or(t, |r| r.0);
                self.trigger = Some(Trigger::Burst { from, counts });
            }
            Some(Trigger::Burst { from, counts }) if t <= from.saturating_add(BURST_US) => {
                let c = &mut counts[lock.index()];
                *c = c.saturating_add(1);
            }
            _ => {}
        }
    }

    /// The `PROBE locks probed` text, once, when its window has closed by `now`.
    pub fn poll(&mut self, now: u64) -> Option<String> {
        let ready = match self.trigger.as_ref()? {
            Trigger::Early => now.saturating_sub(self.start) >= EARLY_US,
            Trigger::Burst { from, .. } => now.saturating_sub(*from) > BURST_US,
        };
        if ready { self.finish() } else { None }
    }

    /// The text, if probing was seen and not said yet (the capture is ending).
    pub fn finish(&mut self) -> Option<String> {
        if self.said {
            return None;
        }
        let text = match self.trigger.as_ref()? {
            Trigger::Early => format!(
                "pressed {} in its first {} s (how payloads detect the OS)",
                counted(&self.early),
                self.early_last.div_ceil(1_000_000).max(1)
            ),
            Trigger::Burst { from, counts } => format!(
                "pressed {} within 1 s, {} s after its reader started (how payloads detect the OS)",
                counted(counts),
                from.saturating_sub(self.start) / 1_000_000
            ),
        };
        self.said = true;
        Some(text)
    }
}

// ------------------------------------------------------------------ LED challenge

/// Quiet this long (no key press) before the challenge starts...
pub const QUIET_US: u64 = 8_000_000;
/// ...which must happen within this long of the reader starting.
pub const START_BY_US: u64 = 60_000_000;
/// Each LED state is held (and the device watched) this long.
pub const STEP_US: u64 = 3_000_000;
/// Runs given up because the device typed just as one began (before the first change).
const MAX_TRIES: u32 = 3;

/// What the capture should do for the challenge now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Idle,
    /// Set the device's LEDs to these bits ([`NUM`], [`CAPS`], [`SCROLL`]; 0 all off) now,
    /// then call [`LedChallenge::sent`] or [`LedChallenge::failed`].
    Send(u8),
    /// Say `PROBE  led  <verdict>  <text>` (verdict: reacted, quiet or skipped).
    Probe(&'static str, String),
}

type Verdict = (&'static str, String);

enum State {
    /// Waiting for the device to be quiet for [`QUIET_US`].
    Waiting {
        quiet_since: u64,
    },
    /// Steps sent so far (`changes[k]`: when step k reached the device); the next is due at
    /// `due`.
    Running {
        changes: Vec<u64>,
        due: u64,
    },
    /// Turning the LEDs back off; then the verdict, or (None) back to waiting for quiet from
    /// `resume`.
    Restoring {
        then: Option<Verdict>,
        resume: u64,
    },
    Report(Verdict),
    Done,
}

/// The LED challenge, once per capture: when the keyboard has been quiet for 8 s, turn Caps
/// Lock on, then off, then Num Lock on and off, then Scroll Lock on, then all off, 3 s apart.
/// A key pressed after a change (the device having been quiet before it) is an answer: the
/// LEDs go back off and the challenge stops. Every way out leaves the LEDs off.
pub struct LedChallenge {
    start: u64,
    /// (LED bits, what that step changed).
    steps: Vec<(u8, String)>,
    /// What the device was last sent (0: all off, as it starts).
    leds: u8,
    tries: u32,
    state: State,
}

impl LedChallenge {
    /// `available`: the LEDs the keyboard's output report has ([`NUM`] | [`CAPS`] | [`SCROLL`]).
    pub fn new(start_us: u64, available: u8) -> Self {
        let mut steps = Vec::new();
        for l in Lock::ALL {
            if available & l.led() != 0 {
                steps.push((l.led(), format!("{} turned on", l.name())));
                steps.push((0, format!("{} turned off", l.name())));
            }
        }
        let state = if steps.is_empty() {
            State::Report((
                "skipped",
                "its LED output report has no Caps, Num or Scroll Lock LED".into(),
            ))
        } else {
            State::Waiting {
                quiet_since: start_us,
            }
        };
        Self {
            start: start_us,
            steps,
            leds: 0,
            tries: 0,
            state,
        }
    }

    /// A challenge that cannot run: says why (`PROBE led skipped`) and does nothing else.
    pub fn skipped(why: impl Into<String>) -> Self {
        Self {
            start: 0,
            steps: Vec::new(),
            leds: 0,
            tries: 0,
            state: State::Report(("skipped", why.into())),
        }
    }

    /// No challenge and nothing said (a device with no keyboard).
    pub fn none() -> Self {
        Self {
            start: 0,
            steps: Vec::new(),
            leds: 0,
            tries: 0,
            state: State::Done,
        }
    }

    /// The device pressed a key at `t` (a transfer's completion time).
    pub fn key(&mut self, t: u64) {
        let state = std::mem::replace(&mut self.state, State::Done);
        self.state = match state {
            State::Waiting { quiet_since } => State::Waiting {
                quiet_since: quiet_since.max(t),
            },
            // After a change it was quiet for (the run only starts after 8 s of quiet, and
            // any key ends it): an answer to the latest change that had reached it.
            State::Running { changes, due } => match changes.iter().rposition(|&c| c <= t) {
                Some(k) => {
                    let text = format!(
                        "started typing {} ms after {}",
                        (t - changes[k]) / 1000,
                        self.steps.get(k).map_or("an LED change", |s| s.1.as_str())
                    );
                    self.restore(Some(("reacted", text)), t)
                }
                // It typed before the first change reached it: not quiet, so no answer.
                // Restore and wait for quiet again.
                None if !changes.is_empty() => self.restore(None, t),
                None => State::Running { changes, due },
            },
            State::Restoring { then, resume } => State::Restoring {
                resume: if then.is_none() {
                    resume.max(t)
                } else {
                    resume
                },
                then,
            },
            s => s,
        };
    }

    fn restore(&mut self, then: Option<Verdict>, resume: u64) -> State {
        if self.leds != 0 {
            State::Restoring { then, resume }
        } else {
            self.restored(then, resume)
        }
    }

    fn restored(&mut self, then: Option<Verdict>, resume: u64) -> State {
        match then {
            Some(v) => State::Report(v),
            None => {
                self.tries += 1;
                if self.tries >= MAX_TRIES {
                    State::Report((
                        "skipped",
                        "it started typing each time the challenge began".into(),
                    ))
                } else {
                    State::Waiting {
                        quiet_since: resume,
                    }
                }
            }
        }
    }

    /// When [`LedChallenge::poll`] next has something to do (None: never).
    pub fn due(&self) -> Option<u64> {
        match &self.state {
            State::Waiting { quiet_since } => Some(
                quiet_since
                    .saturating_add(QUIET_US)
                    .min(self.start.saturating_add(START_BY_US)),
            ),
            State::Running { due, .. } => Some(*due),
            State::Restoring { .. } | State::Report(_) => Some(0),
            State::Done => None,
        }
    }

    /// What to do at `now`. After a [`Action::Send`], call [`LedChallenge::sent`] or
    /// [`LedChallenge::failed`] before polling again.
    pub fn poll(&mut self, now: u64) -> Action {
        let state = std::mem::replace(&mut self.state, State::Done);
        let (state, action) = match state {
            State::Waiting { quiet_since } => {
                let ready_at = quiet_since.saturating_add(QUIET_US);
                let deadline = self.start.saturating_add(START_BY_US);
                if ready_at <= deadline && now >= ready_at {
                    let first = self.steps.first().map_or(0, |s| s.0);
                    let run = State::Running {
                        changes: Vec::new(),
                        due: now,
                    };
                    (run, Action::Send(first))
                } else if ready_at > deadline && now >= deadline {
                    let why = "it never stayed quiet for 8 s within its first 60 s";
                    (State::Done, Action::Probe("skipped", why.into()))
                } else {
                    (State::Waiting { quiet_since }, Action::Idle)
                }
            }
            State::Running { changes, due } => {
                if now < due {
                    (State::Running { changes, due }, Action::Idle)
                } else if let Some(step) = self.steps.get(changes.len()) {
                    let bits = step.0;
                    (State::Running { changes, due }, Action::Send(bits))
                } else {
                    // Every change made and watched for 3 s: no answer.
                    let names: Vec<&str> = Lock::ALL
                        .iter()
                        .filter(|l| self.steps.iter().any(|s| s.0 == l.led()))
                        .map(|l| l.name())
                        .collect();
                    let text = format!(
                        "turned {} on and off, 3 s each, while it was quiet; it typed nothing in reply",
                        match names.len() {
                            0 => String::from("no LED"),
                            1 => names[0].to_string(),
                            n => format!("{} and {}", names[..n - 1].join(", "), names[n - 1]),
                        }
                    );
                    (State::Done, Action::Probe("quiet", text))
                }
            }
            s @ State::Restoring { .. } => (s, Action::Send(0)),
            State::Report((v, text)) => (State::Done, Action::Probe(v, text)),
            State::Done => (State::Done, Action::Idle),
        };
        self.state = state;
        action
    }

    /// The LEDs were set to `bits`; the device took it at `t`.
    pub fn sent(&mut self, bits: u8, t: u64) {
        self.leds = bits;
        let state = std::mem::replace(&mut self.state, State::Done);
        self.state = match state {
            State::Running { mut changes, .. } => {
                changes.push(t);
                State::Running {
                    changes,
                    due: t.saturating_add(STEP_US),
                }
            }
            State::Restoring { then, resume } if bits == 0 => self.restored(then, resume),
            s => s,
        };
    }

    /// Setting the LEDs failed: the challenge ends as skipped (turning them back off first
    /// if any is on).
    pub fn failed(&mut self, why: &str) {
        let state = std::mem::replace(&mut self.state, State::Done);
        self.state = match state {
            State::Restoring { then, .. } => {
                let (v, text) = then.unwrap_or((
                    "skipped",
                    "it started typing just as the challenge began".into(),
                ));
                State::Report((
                    v,
                    format!("{text} (turning its LEDs back off failed: {why})"),
                ))
            }
            State::Waiting { .. } | State::Running { .. } => {
                let v = (
                    "skipped",
                    format!("the LED output report was refused: {why}"),
                );
                if self.leds != 0 {
                    State::Restoring {
                        then: Some(v),
                        resume: 0,
                    }
                } else {
                    State::Report(v)
                }
            }
            s => s,
        };
    }

    /// The capture is ending (stopped or unplugged): what is left to do at once, in order.
    /// LEDs back off if any is on, then the verdict if none was said.
    pub fn finish(&mut self) -> Vec<Action> {
        let verdict = match std::mem::replace(&mut self.state, State::Done) {
            State::Waiting { .. } | State::Restoring { then: None, .. } => Some((
                "skipped",
                "the capture ended before the device had been quiet for 8 s".to_string(),
            )),
            State::Running { .. } => Some((
                "skipped",
                "the capture ended during the challenge".to_string(),
            )),
            State::Restoring { then: Some(v), .. } | State::Report(v) => Some(v),
            State::Done => None,
        };
        let mut out = Vec::new();
        if self.leds != 0 {
            out.push(Action::Send(0));
            self.leds = 0;
        }
        if let Some((v, text)) = verdict {
            out.push(Action::Probe(v, text));
        }
        out
    }

    /// LEDs the device was last told are on (0: all off).
    pub fn leds(&self) -> u8 {
        self.leds
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000;
    const S: u64 = 1_000_000;

    /// Deterministic jitter in `lo..hi` (a small LCG; no randomness in tests).
    struct Jitter(u64);
    impl Jitter {
        fn next(&mut self, lo: u64, hi: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            lo + (self.0 >> 33) % (hi - lo)
        }
    }

    /// Types `n` letters: press at `t`, release after `hold`, next press after `flight`.
    fn type_keys(
        k: &mut KeyTiming,
        mut t: u64,
        n: usize,
        mut hold: impl FnMut() -> u64,
        mut flight: impl FnMut() -> u64,
    ) {
        for i in 0..n {
            let key = 0x04 + (i % 26) as u16;
            k.report(t, 1, 0, &[key]);
            let h = hold();
            k.report(t + h, 1, 0, &[]);
            t += flight().max(h + 1);
        }
    }

    #[test]
    fn machine_typing_is_regular_with_short_holds() {
        let mut k = KeyTiming::new(0);
        type_keys(&mut k, 50 * MS, 200, || 4 * MS, || 8 * MS);
        let s = k.stats();
        assert_eq!(s.keys, 200);
        assert_eq!(s.hold_median_us, Some(4 * MS));
        assert_eq!(s.hold_iqr_us, Some(0));
        assert_eq!(s.flight_mean_us, Some(8 * MS));
        assert!(s.flight_cv_milli.unwrap() < 10, "{s:?}");
        assert_eq!(s.first_key_ms, Some(50));
    }

    #[test]
    fn human_typing_is_irregular_with_longer_holds() {
        let mut k = KeyTiming::new(0);
        let (mut a, mut b) = (Jitter(7), Jitter(99));
        type_keys(
            &mut k,
            2 * S,
            200,
            || a.next(60 * MS, 160 * MS),
            || b.next(90 * MS, 450 * MS),
        );
        let s = k.stats();
        assert!(s.hold_median_us.unwrap() > 60 * MS, "{s:?}");
        assert!(s.hold_iqr_us.unwrap() > 20 * MS, "{s:?}");
        assert!(s.flight_cv_milli.unwrap() > 200, "{s:?}");
        assert_eq!(s.first_key_ms, Some(2000));
    }

    #[test]
    fn pauses_are_not_flight_times() {
        let mut k = KeyTiming::new(0);
        for (i, t) in [0, 100 * MS, 200 * MS, 10 * S, 10 * S + 100 * MS]
            .into_iter()
            .enumerate()
        {
            k.report(t, 1, 0, &[0x04 + i as u16]);
            k.report(t + 50 * MS, 1, 0, &[]);
        }
        let s = k.stats();
        assert_eq!(s.flight_mean_us, Some(100 * MS));
        assert_eq!(s.flight_cv_milli, Some(0));
    }

    #[test]
    fn empty_fields_until_computable() {
        let mut k = KeyTiming::new(0);
        assert_eq!(k.stats().fields(), vec!["0", "", "", "", "", "", ""]);
        k.report(1500 * MS, 1, 0, &[0x04]);
        // One press, still held: no hold, no flight, no shift.
        assert_eq!(k.stats().fields(), vec!["1", "", "", "", "", "", "1500"]);
        k.report(1600 * MS, 1, 0, &[]);
        k.report(1700 * MS, 1, 0, &[0x05]);
        let f = k.stats().fields();
        assert_eq!(f[1], "100000");
        assert_eq!(f[2], ""); // one hold: no IQR yet
        assert_eq!(f[3], "200000");
        assert_eq!(f[4], ""); // one flight: no CV yet
        assert_eq!(f.len(), 7);
    }

    #[test]
    fn stats_are_due_every_25_presses() {
        let mut k = KeyTiming::new(0);
        let mut due = 0;
        for i in 0..60u64 {
            k.report(i * 100 * MS, 1, 0, &[0x04 + (i % 20) as u16]);
            k.report(i * 100 * MS + 30 * MS, 1, 0, &[]);
            if let Some(s) = k.due() {
                due += 1;
                assert_eq!(s.keys % 25, 0);
            }
        }
        assert_eq!(due, 2);
        // Up to 70, then six keys in one report crossing 75: due once, with all 76.
        for i in 0..10u64 {
            k.report(10 * S + i * 100 * MS, 1, 0, &[0x04]);
            k.report(10 * S + i * 100 * MS + 30 * MS, 1, 0, &[]);
        }
        assert!(k.due().is_none());
        k.report(12 * S, 1, 0, &[0x04, 0x05, 0x06, 0x07, 0x08, 0x09]);
        assert_eq!(k.due().map(|s| s.keys), Some(76));
        assert!(k.due().is_none());
    }

    #[test]
    fn shift_together_percentage() {
        // Injector: Shift and the key in one report, three times.
        let mut k = KeyTiming::new(0);
        for i in 0..3u64 {
            k.report(i * S, 1, 0x02, &[0x04]);
            k.report(i * S + 10 * MS, 1, 0, &[]);
        }
        // Person: Shift alone first, then the key.
        k.report(5 * S, 1, 0x20, &[]);
        k.report(5 * S + 80 * MS, 1, 0x20, &[0x05]);
        k.report(5 * S + 150 * MS, 1, 0x20, &[]);
        // A second key under the same Shift: not together either.
        k.report(5 * S + 300 * MS, 1, 0x20, &[0x06]);
        k.report(5 * S + 400 * MS, 1, 0, &[]);
        // Unshifted keys do not count.
        k.report(6 * S, 1, 0, &[0x07]);
        assert_eq!(k.stats().shift_together_pct, Some(60));

        // Shift held by another report source still counts as held.
        let mut k = KeyTiming::new(0);
        k.report(0, 1, 0x02, &[]);
        k.report(100 * MS, 2, 0, &[0x04]);
        assert_eq!(k.stats().shift_together_pct, Some(0));
    }

    #[test]
    fn odd_reports_are_bounded() {
        let mut k = KeyTiming::new(10 * S);
        let many: Vec<u16> = (0..2000u16).collect();
        let seen = k.report(5 * S, 1, 0xFF, &many); // before the start, too
        assert!(seen.pressed.len() <= MAX_TRACKED);
        assert!(!seen.pressed.contains(&0xE1) && !seen.pressed.contains(&0x01));
        assert_eq!(k.stats().first_key_ms, Some(0));
        // A key listed twice in one report is one press.
        let seen = k.report(6 * S, 2, 0, &[0x05, 0x05, 0x04]);
        assert_eq!(seen.pressed, vec![0x05, 0x04]);
        for s in 0..1000u32 {
            k.report(u64::MAX - 1, s, 0, &[0x04, 0x04]);
        }
        assert!(k.sources.len() <= MAX_SOURCES);
        for i in 0..10_000u64 {
            k.report(20 * S + i * 10, 1, 0, &[0x04]);
            k.report(20 * S + i * 10 + 5, 1, 0, &[]);
        }
        assert!(k.holds.0.len() <= MAX_SAMPLES && k.flights.0.len() <= MAX_SAMPLES);
        let _ = k.stats().fields();
    }

    #[test]
    fn lock_keys_pressed_early_are_probing() {
        let mut p = LockProbe::new(10 * S);
        for t in [300 * MS, 800 * MS, 1200 * MS, 1700 * MS] {
            p.press(10 * S + t, Lock::Caps);
        }
        assert_eq!(p.poll(12 * S), None); // still in the first 3 s
        assert_eq!(
            p.poll(13 * S).as_deref(),
            Some("pressed Caps Lock 4 times in its first 2 s (how payloads detect the OS)")
        );
        assert_eq!(p.poll(14 * S), None);
        assert_eq!(p.finish(), None);
    }

    #[test]
    fn lock_key_bursts_are_probing() {
        let mut p = LockProbe::new(0);
        // One press early and a few spread out: nothing.
        p.press(S, Lock::Num);
        for i in 0..6 {
            p.press(10 * S + i * 150 * MS, Lock::Caps);
        }
        assert_eq!(p.poll(20 * S), None);
        // Seven within one second: probing.
        for i in 0..4 {
            p.press(30 * S + i * 100 * MS, Lock::Caps);
            p.press(30 * S + i * 100 * MS + 50 * MS, Lock::Num);
        }
        assert_eq!(p.poll(30 * S + 500 * MS), None);
        let text = p.poll(32 * S).unwrap();
        assert!(
            text.contains("Caps Lock 4 times and Num Lock 4 times within 1 s"),
            "{text}"
        );
        assert!(text.contains("30 s after"), "{text}");
        assert_eq!(p.poll(40 * S), None);
    }

    #[test]
    fn lock_probe_is_said_when_the_capture_ends_early() {
        let mut p = LockProbe::new(0);
        p.press(100 * MS, Lock::Scroll);
        p.press(200 * MS, Lock::Caps);
        assert_eq!(
            p.finish().as_deref(),
            Some(
                "pressed Caps Lock once and Scroll Lock once in its first 1 s (how payloads detect the OS)"
            )
        );
        let mut quiet = LockProbe::new(0);
        quiet.press(100 * MS, Lock::Caps);
        assert_eq!(quiet.finish(), None);
    }

    /// Runs `c` from `from` to `to` in 100 ms polls, sending successfully; returns what it
    /// sent and said.
    fn drive(c: &mut LedChallenge, from: u64, to: u64, log: &mut Vec<Action>) {
        let mut now = from;
        while now <= to {
            for _ in 0..4 {
                match c.poll(now) {
                    Action::Idle => break,
                    Action::Send(b) => {
                        c.sent(b, now);
                        log.push(Action::Send(b));
                    }
                    a => log.push(a),
                }
            }
            now += 100 * MS;
        }
    }

    #[test]
    fn led_change_answered_by_typing_is_a_reaction() {
        let mut c = LedChallenge::new(0, NUM | CAPS | SCROLL);
        let mut log = Vec::new();
        drive(&mut c, 0, 7900 * MS, &mut log);
        assert!(log.is_empty()); // not quiet for 8 s yet
        drive(&mut c, 8 * S, 8 * S, &mut log);
        assert_eq!(log, vec![Action::Send(CAPS)]);
        assert_eq!(c.leds(), CAPS);
        c.key(8 * S + 420 * MS);
        drive(&mut c, 8500 * MS, 8500 * MS, &mut log);
        assert_eq!(
            log[1..],
            [
                Action::Send(0),
                Action::Probe(
                    "reacted",
                    "started typing 420 ms after Caps Lock turned on".into()
                )
            ]
        );
        assert_eq!(c.leds(), 0);
        assert!(c.finish().is_empty());
        assert_eq!(c.due(), None);
    }

    #[test]
    fn quiet_device_sees_the_whole_sequence() {
        let mut c = LedChallenge::new(0, NUM | CAPS | SCROLL);
        let mut log = Vec::new();
        c.key(2 * S); // typed at 2 s: quiet from then on, so it starts at 10 s
        drive(&mut c, 0, 9900 * MS, &mut log);
        assert!(log.is_empty());
        drive(&mut c, 10 * S, 40 * S, &mut log);
        let sends: Vec<u8> = log
            .iter()
            .filter_map(|a| match a {
                Action::Send(b) => Some(*b),
                _ => None,
            })
            .collect();
        assert_eq!(sends, vec![CAPS, 0, NUM, 0, SCROLL, 0]);
        assert!(
            matches!(log.last(), Some(Action::Probe("quiet", t)) if t.contains("Caps Lock, Num Lock and Scroll Lock"))
        );
        assert_eq!(c.leds(), 0);
        assert!(c.finish().is_empty());
    }

    #[test]
    fn only_declared_leds_are_toggled() {
        let mut c = LedChallenge::new(0, NUM | CAPS);
        let mut log = Vec::new();
        drive(&mut c, 0, 40 * S, &mut log);
        assert_eq!(
            log.iter().filter(|a| matches!(a, Action::Send(_))).count(),
            4
        );
        assert!(!log.contains(&Action::Send(SCROLL)));
        let mut none = LedChallenge::new(0, 0x18);
        assert!(matches!(none.poll(0), Action::Probe("skipped", _)));
        assert_eq!(none.poll(1), Action::Idle);
    }

    #[test]
    fn reaction_to_a_later_change_names_it() {
        let mut c = LedChallenge::new(0, NUM | CAPS | SCROLL);
        let mut log = Vec::new();
        drive(&mut c, 0, 14500 * MS, &mut log); // Caps on at 8 s, off at 11 s, Num on at 14 s
        assert_eq!(
            log,
            vec![Action::Send(CAPS), Action::Send(0), Action::Send(NUM)]
        );
        // A key that was sent before Num Lock changed but is handled after it: an answer to
        // Caps Lock turning off.
        c.key(13 * S);
        drive(&mut c, 14600 * MS, 14600 * MS, &mut log);
        assert_eq!(
            log[3..],
            [
                Action::Send(0),
                Action::Probe(
                    "reacted",
                    "started typing 2000 ms after Caps Lock turned off".into()
                )
            ]
        );
    }

    #[test]
    fn typing_before_the_first_change_is_no_answer() {
        let mut c = LedChallenge::new(0, CAPS);
        let mut log = Vec::new();
        drive(&mut c, 8 * S, 8 * S, &mut log);
        assert_eq!(log, vec![Action::Send(CAPS)]);
        // A report from just before the change, handled after it.
        c.key(8 * S - 5 * MS);
        drive(&mut c, 8100 * MS, 8100 * MS, &mut log);
        assert_eq!(log[1..], [Action::Send(0)]);
        // Back to waiting for 8 s of quiet from that key; then it runs again.
        drive(&mut c, 8200 * MS, 15 * S, &mut log);
        assert_eq!(log.len(), 2);
        drive(&mut c, 16 * S, 30 * S, &mut log);
        assert_eq!(
            log[2..],
            [
                Action::Send(CAPS),
                Action::Send(0),
                Action::Probe(
                    "quiet",
                    "turned Caps Lock on and off, 3 s each, while it was quiet; it typed nothing in reply"
                        .into()
                )
            ]
        );
    }

    #[test]
    fn never_quiet_is_skipped() {
        let mut c = LedChallenge::new(0, CAPS);
        let mut log = Vec::new();
        let mut t = 0;
        while t <= 61 * S {
            c.key(t);
            drive(&mut c, t, t + 4900 * MS, &mut log);
            t += 5 * S;
        }
        assert_eq!(
            log,
            vec![Action::Probe(
                "skipped",
                "it never stayed quiet for 8 s within its first 60 s".into()
            )]
        );
    }

    #[test]
    fn stopping_mid_run_turns_the_leds_off() {
        let mut c = LedChallenge::new(0, NUM | CAPS | SCROLL);
        let mut log = Vec::new();
        drive(&mut c, 0, 8 * S, &mut log);
        assert_eq!(c.leds(), CAPS);
        assert_eq!(
            c.finish(),
            vec![
                Action::Send(0),
                Action::Probe("skipped", "the capture ended during the challenge".into())
            ]
        );
        assert_eq!(c.poll(9 * S), Action::Idle);
        // Ended before it ever ran: said, nothing sent.
        let mut early = LedChallenge::new(0, CAPS);
        assert!(matches!(early.finish()[..], [Action::Probe("skipped", _)]));
    }

    #[test]
    fn refused_led_report_is_skipped_and_restored() {
        let mut c = LedChallenge::new(0, NUM | CAPS);
        assert_eq!(c.poll(8 * S), Action::Send(CAPS));
        c.sent(CAPS, 8 * S);
        assert_eq!(c.poll(11 * S), Action::Send(0));
        c.failed("error 31");
        // It tries once to turn Caps Lock back off, then says why it stopped.
        assert_eq!(c.poll(11 * S), Action::Send(0));
        c.sent(0, 11 * S);
        assert_eq!(
            c.poll(11 * S),
            Action::Probe(
                "skipped",
                "the LED output report was refused: error 31".into()
            )
        );
        // Refused on the very first report: nothing is on, so just said.
        let mut c = LedChallenge::new(0, CAPS);
        assert_eq!(c.poll(8 * S), Action::Send(CAPS));
        c.failed("error 22");
        assert!(matches!(c.poll(8 * S), Action::Probe("skipped", _)));
        assert!(c.finish().is_empty());
    }
}
