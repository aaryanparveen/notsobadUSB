//! The shield engine: keyboard hook, device watcher and event bus.
//!
//! Threads:
//! - **hook**: owns the `WH_KEYBOARD_LL` hook and pumps its own message loop. The hook
//!   callback only reads atomics and does a lock-free channel send, so it can never be
//!   slow enough for Windows to time it out (`LowLevelHooksTimeout`).
//! - **watch**: a hidden top-level window that receives `WM_DEVICECHANGE` for every
//!   device-interface class. Blocking decisions are made right here, before anything
//!   reaches the UI, so the shield reacts in microseconds.
//! - **bus**: single consumer of all events. Writes the journal, tracks block windows,
//!   runs periodic hook self-tests and forwards events to the UI.

pub mod bus;
pub mod hook;
pub mod keymap;
pub mod watch;

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, RwLock};

use crate::win::tick_ms;

/// `dwExtraInfo` tag on the self-test key so the hook can recognise its own injection.
pub const SELFTEST_MAGIC: usize = 0x676F_6F64_5553_4221; // "goodUSB!"
/// VK_F24: a key no physical keyboard has and no app binds by default.
pub const SELFTEST_VK: u16 = 0x87;

/// Interface classes the watcher distinguishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IfaceClass {
    Keyboard,
    Mouse,
    Hid,
    Network,
    SerialPort,
    Disk,
    CdRom,
    Volume,
    UsbDevice,
    UsbHub,
    Portable,
    Other,
}

impl IfaceClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::Keyboard => "KEYBOARD",
            Self::Mouse => "MOUSE",
            Self::Hid => "HID",
            Self::Network => "NETWORK",
            Self::SerialPort => "SERIAL",
            Self::Disk => "DISK",
            Self::CdRom => "CD-ROM",
            Self::Volume => "VOLUME",
            Self::UsbDevice => "USB",
            Self::UsbHub => "HUB",
            Self::Portable => "WPD",
            Self::Other => "OTHER",
        }
    }

    /// Interfaces a malicious USB device uses to attack the host.
    pub fn is_attack_surface(self) -> bool {
        matches!(self, Self::Keyboard | Self::Mouse | Self::Network | Self::SerialPort | Self::CdRom)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockReason {
    /// A new USB interface appeared: hold keys while it settles.
    NewDevice,
    /// A keyboard interface appeared (known or not).
    KeyboardArrival,
    /// A keyboard that is not in the baseline is plugged in.
    NewKeyboard,
    /// Keystrokes arrived faster than a human can type.
    TypingBurst,
    /// The user started a block by hand.
    Manual,
}

impl BlockReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::NewDevice => "new device settling",
            Self::KeyboardArrival => "keyboard arrived",
            Self::NewKeyboard => "unknown keyboard present",
            Self::TypingBurst => "superhuman typing",
            Self::Manual => "manual lock",
        }
    }
    pub fn is_threat(self) -> bool {
        matches!(self, Self::NewKeyboard | Self::TypingBurst)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertLevel {
    Danger,
    Warning,
}

#[derive(Clone, Debug)]
pub struct IfaceEvent {
    pub arrival: bool,
    pub class: IfaceClass,
    pub guid: String,
    pub instance: String,
    pub path: String,
    pub is_new: bool,
    pub on_usb: bool,
    /// Instance ID of the USB device node this interface belongs to (`USB\VID_..`).
    pub usb_root: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct KeyEvent {
    pub vk: u16,
    pub scan: u16,
    pub flags: u32,
    pub up: bool,
    pub injected: bool,
    /// Message time from the hook struct (ms).
    pub time: u32,
    pub tick: u64,
}

#[derive(Clone, Debug)]
pub enum Event {
    Armed { baseline: usize },
    Disarmed,
    HookInstalled { ok: bool, err: u32 },
    WatchRegistered { ok: bool },
    SelfTest { ok: bool, elevated_fg: bool },
    Iface(IfaceEvent),
    Volume { arrival: bool, letters: String },
    BlockStart { reason: BlockReason, until: u64 },
    BlockExtended { reason: BlockReason, until: u64 },
    BlockEnd { keys: u32, threat: bool, released: bool },
    Key(KeyEvent),
    Burst { keys: u32, avg_ms: u32 },
    Alert { level: AlertLevel, class: IfaceClass, instance: String },
    KeyboardGone { instance: String },
    Note(String),
    /// Internal: ask the bus to run a hook self-test now.
    RunSelfTest,
    /// Internal: tray asked to show the main window.
    ShowWindow,
    /// Tray menu command (see `tray::CMD_*`), handled by the UI.
    Tray(u32),
    Quit,
}

/// An event with its wall-clock and monotonic timestamps.
#[derive(Clone, Debug)]
pub struct Stamped {
    pub clock: String,
    pub stamp: String,
    pub tick: u64,
    pub ev: Event,
}

/// Live tunables. All atomics so the UI can change them while armed.
pub struct Config {
    pub settle_ms: AtomicU32,
    pub lock_ms: AtomicU32,
    pub block_known_keyboards: AtomicBool,
    pub typing_guard: AtomicBool,
    pub burst_keys: AtomicU32,
    pub burst_avg_ms: AtomicU32,
    /// Write keystroke codes to the journal. Off by default: the hook cannot tell keyboards
    /// apart, so the capture can include the user's own typing. Captures stay in memory and
    /// the user exports them explicitly.
    pub journal_keys: AtomicBool,
    pub selftest_every_s: AtomicU32,
}

/// State shared by every engine thread.
pub struct Shared {
    pub armed: AtomicBool,
    /// Max of `deadlines`; the only thing the hook reads per keystroke.
    pub block_until: AtomicU64,
    /// One deadline per [`BlockReason`], so ending one reason never ends another.
    pub deadlines: [AtomicU64; 5],
    pub threat: AtomicBool,
    pub reason: AtomicU32,
    pub keys_blocked_total: AtomicU64,
    pub selftest_seen: AtomicBool,
    pub hook_ok: AtomicBool,
    pub cfg: Config,
    pub baseline: RwLock<HashSet<String>>,
    pub trusted: RwLock<HashSet<String>>,
    pub new_keyboards: Mutex<HashSet<String>>,
}

impl Shared {
    fn new() -> Self {
        Shared {
            armed: AtomicBool::new(false),
            block_until: AtomicU64::new(0),
            deadlines: [const { AtomicU64::new(0) }; 5],
            threat: AtomicBool::new(false),
            reason: AtomicU32::new(0),
            keys_blocked_total: AtomicU64::new(0),
            selftest_seen: AtomicBool::new(false),
            hook_ok: AtomicBool::new(false),
            cfg: Config {
                settle_ms: AtomicU32::new(15_000),
                lock_ms: AtomicU32::new(300_000),
                block_known_keyboards: AtomicBool::new(true),
                typing_guard: AtomicBool::new(true),
                burst_keys: AtomicU32::new(8),
                burst_avg_ms: AtomicU32::new(20),
                journal_keys: AtomicBool::new(false),
                selftest_every_s: AtomicU32::new(120),
            },
            baseline: RwLock::new(HashSet::new()),
            trusted: RwLock::new(HashSet::new()),
            new_keyboards: Mutex::new(HashSet::new()),
        }
    }

    #[inline]
    pub fn blocking(&self) -> bool {
        tick_ms() < self.block_until.load(Acquire)
    }

    pub fn remaining_ms(&self) -> u64 {
        self.block_until.load(Acquire).saturating_sub(tick_ms())
    }

    pub fn current_reason(&self) -> BlockReason {
        reason_from(self.reason.load(Relaxed))
    }

    /// Extends the block window for `reason` to at least `ms` from now. Lock-free; hook-safe.
    /// Returns `Some(true)` if this started a new block, `Some(false)` if it extended one,
    /// `None` if the existing window already covered it.
    pub fn block_for(&self, ms: u64, reason: BlockReason) -> Option<bool> {
        let now = tick_ms();
        let until = now + ms;
        self.deadlines[reason as usize].fetch_max(until, SeqCst);
        let prev = self.block_until.fetch_max(until, SeqCst);
        if reason.is_threat() {
            self.threat.store(true, Release);
        }
        let started = prev <= now;
        if started || reason_rank(reason) >= reason_rank(self.current_reason()) {
            self.reason.store(reason_code(reason), Relaxed);
        }
        if prev >= until { None } else { Some(started) }
    }

    /// Ends `reason`'s part of the block `grace_ms` from now. Other reasons keep their deadlines.
    pub fn end_reason(&self, reason: BlockReason, grace_ms: u64) {
        let target = tick_ms() + grace_ms;
        let _ = self.deadlines[reason as usize].fetch_min(target, AcqRel);
        self.recompute();
    }

    /// Clears every deadline (user override / disarm).
    pub fn clear_all(&self) {
        for d in &self.deadlines {
            d.store(0, Release);
        }
        self.block_until.store(0, Release);
    }

    fn recompute(&self) {
        let max = self.deadlines.iter().map(|d| d.load(SeqCst)).max().unwrap_or(0);
        self.block_until.store(max, SeqCst);
        // A concurrent block_for may have raised a deadline between our read and the store
        // above. It writes its deadline before block_until, so re-asserting every deadline
        // here can never lose it (no fail-open window).
        for d in &self.deadlines {
            self.block_until.fetch_max(d.load(SeqCst), SeqCst);
        }
        // The strongest reason still active becomes the displayed reason.
        let now = tick_ms();
        let best = [BlockReason::NewKeyboard, BlockReason::TypingBurst, BlockReason::Manual, BlockReason::KeyboardArrival, BlockReason::NewDevice]
            .into_iter()
            .find(|r| self.deadlines[*r as usize].load(Acquire) > now);
        if let Some(r) = best {
            self.reason.store(reason_code(r), Relaxed);
            if !r.is_threat() && !self.deadlines.iter().enumerate().any(|(i, d)| reason_from(i as u32).is_threat() && d.load(Acquire) > now) {
                self.threat.store(false, Release);
            }
        }
    }

    pub fn is_known(&self, instance_upper: &str) -> bool {
        self.baseline.read().map(|b| b.contains(instance_upper)).unwrap_or(false)
            || self.trusted.read().map(|t| t.contains(instance_upper)).unwrap_or(false)
    }
}

fn reason_code(r: BlockReason) -> u32 {
    r as u32
}
fn reason_from(c: u32) -> BlockReason {
    match c {
        1 => BlockReason::KeyboardArrival,
        2 => BlockReason::NewKeyboard,
        3 => BlockReason::TypingBurst,
        4 => BlockReason::Manual,
        _ => BlockReason::NewDevice,
    }
}
fn reason_rank(r: BlockReason) -> u8 {
    match r {
        BlockReason::NewDevice => 0,
        BlockReason::KeyboardArrival => 1,
        BlockReason::Manual => 2,
        BlockReason::TypingBurst => 3,
        BlockReason::NewKeyboard => 4,
    }
}

/// Handle the UI holds. Cheap to clone.
#[derive(Clone)]
pub struct Engine {
    pub shared: Arc<Shared>,
    tx: Sender<Event>,
    hook_thread: Arc<Mutex<Option<u32>>>,
}

impl Engine {
    /// Starts the bus and watcher threads. `wake` is called (from the bus thread) whenever
    /// new events are ready for the UI.
    pub fn start(wake: Box<dyn Fn() + Send + Sync>) -> (Engine, Receiver<Stamped>) {
        let shared = Arc::new(Shared::new());
        let (tx, rx) = mpsc::channel::<Event>();
        let (ui_tx, ui_rx) = mpsc::channel::<Stamped>();
        let engine = Engine { shared: shared.clone(), tx: tx.clone(), hook_thread: Arc::new(Mutex::new(None)) };
        hook::init(shared.clone(), tx.clone());
        bus::spawn(engine.clone(), rx, ui_tx, wake);
        watch::spawn(shared, tx);
        (engine, ui_rx)
    }

    pub fn send(&self, ev: Event) {
        let _ = self.tx.send(ev);
    }

    pub fn is_armed(&self) -> bool {
        self.shared.armed.load(Acquire)
    }

    /// Takes a fresh baseline of present devices and installs the keyboard hook.
    pub fn arm(&self) {
        if self.is_armed() {
            return;
        }
        let ids = crate::device::cfg::present_device_ids();
        let n = ids.len();
        if let Ok(mut b) = self.shared.baseline.write() {
            *b = ids.into_iter().map(|s| s.to_uppercase()).collect();
        }
        if let Ok(mut k) = self.shared.new_keyboards.lock() {
            k.clear();
        }
        self.shared.armed.store(true, Release);
        let tid = hook::spawn_thread();
        *self.hook_thread.lock().unwrap() = tid;
        self.send(Event::Armed { baseline: n });
        self.send(Event::RunSelfTest);
    }

    pub fn disarm(&self) {
        if !self.is_armed() {
            return;
        }
        self.shared.armed.store(false, Release);
        self.shared.clear_all();
        self.shared.threat.store(false, Release);
        if let Some(tid) = self.hook_thread.lock().unwrap().take() {
            hook::stop_thread(tid);
        }
        self.send(Event::Disarmed);
    }

    /// Re-installs the hook (after a failed self-test).
    pub fn reinstall_hook(&self) {
        if let Some(tid) = *self.hook_thread.lock().unwrap() {
            hook::reinstall(tid);
        }
    }

    /// Ends the current block immediately (user override).
    pub fn release(&self) {
        self.shared.clear_all();
        if let Ok(mut k) = self.shared.new_keyboards.lock() {
            k.clear();
        }
    }

    /// Blocks the keyboard for `ms` by hand.
    pub fn lock_now(&self, ms: u64) {
        if self.is_armed() {
            if let Some(started) = self.shared.block_for(ms, BlockReason::Manual) {
                let until = self.shared.block_until.load(Acquire);
                self.send(if started {
                    Event::BlockStart { reason: BlockReason::Manual, until }
                } else {
                    Event::BlockExtended { reason: BlockReason::Manual, until }
                });
            }
        }
    }

    pub fn self_test(&self) {
        self.send(Event::RunSelfTest);
    }

    pub fn set_trusted(&self, ids: impl IntoIterator<Item = String>) {
        if let Ok(mut t) = self.shared.trusted.write() {
            *t = ids.into_iter().map(|s| s.to_uppercase()).collect();
        }
    }

    pub fn shutdown(&self) {
        self.disarm();
        self.send(Event::Quit);
    }
}
