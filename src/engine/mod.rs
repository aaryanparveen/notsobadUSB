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
//!
//! The engine channel is unbounded on purpose: the hook callback must never block, and the
//! shield's events must never be dropped. Lines from capture helpers (a device's own output,
//! as fast as it can send it) do not use it: they go to the UI on a bounded [`capture_queue`].

pub mod bus;
pub mod hook;
pub mod keymap;
pub mod watch;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};

use crate::win::tick_ms;

/// `dwExtraInfo` tag on the self-test key so the hook can recognise its own injection.
pub const SELFTEST_MAGIC: usize = 0x676F_6F64_5553_4221; // arbitrary tag ("goodUSB!" in ASCII)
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
        matches!(
            self,
            Self::Keyboard | Self::Mouse | Self::Network | Self::SerialPort | Self::CdRom
        )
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

/// Which keystroke-timing rule fired (thresholds from UKIP/USBlock research, see docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimingRule {
    /// R1: N consecutive gaps <= ~20 ms.
    Burst,
    /// R2: 15 consecutive gaps <= 40 ms with coefficient of variation < 0.3.
    Robotic,
    /// R3: 6 consecutive keys held < 15 ms (injectors release within one poll).
    Dwell,
    /// R0: modifier + key pressed within ~4 ms (sent as one USB report, e.g. `GUI r`).
    Chord,
}

impl TimingRule {
    pub fn label(self) -> &'static str {
        match self {
            TimingRule::Burst => "keys faster than a human can type",
            TimingRule::Robotic => "machine-regular typing rhythm",
            TimingRule::Dwell => "keys released faster than a finger can",
            TimingRule::Chord => "a shortcut pressed in one machine stroke",
        }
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
    Armed {
        baseline: usize,
    },
    Disarmed,
    HookInstalled {
        ok: bool,
        err: u32,
    },
    WatchRegistered {
        ok: bool,
    },
    SelfTest {
        ok: bool,
        elevated_fg: bool,
    },
    Iface(IfaceEvent),
    Volume {
        arrival: bool,
        letters: String,
    },
    BlockStart {
        reason: BlockReason,
        until: u64,
    },
    BlockExtended {
        reason: BlockReason,
        until: u64,
    },
    BlockEnd {
        keys: u32,
        threat: bool,
        released: bool,
    },
    Key(KeyEvent),
    Burst {
        rule: TimingRule,
        ms: u32,
    },
    /// The on-screen unlock code was typed (hook thread); carries the code that matched.
    CodeAccepted(u32),
    /// Too many wrong digits: the hook voided the code; the bus locks and re-issues.
    CodeExhausted,
    /// The keyboards that were held have been trusted by unlock code.
    KeyboardsTrusted(Vec<String>),
    /// Request (from the hook) or report (from the bus) of a workstation lock.
    LockWorkstation {
        why: &'static str,
    },
    /// A new unlock code for the held keyboard(s).
    UnlockCode(u32),
    /// The shield switched an untrusted keyboard/mouse device off (Device Manager style) so
    /// it can do nothing while your own keyboard and mouse keep working.
    SwitchedOff {
        root: String,
        class: IfaceClass,
    },
    /// A trusted device came back with the same IDs and serial but other descriptors (or ones
    /// that could not be read): it is treated as a new device.
    IdentityChanged {
        root: String,
        why: &'static str,
    },
    /// A device's descriptor pin, to save with its trust.
    Pinned {
        root: String,
        pin: String,
    },
    /// A switched-off device was unplugged, or you allowed it (`allowed`).
    SwitchedOffEnded {
        root: String,
        allowed: bool,
    },
    /// Keys that got through in the seconds before a threat was detected (memory only).
    Slipped(Vec<KeyEvent>),
    /// A Win / Ctrl+Alt shortcut reached Windows within a minute of a USB arrival (evidence
    /// for "the Run box opened": which shortcut, never what was typed after it).
    ShortcutPassed {
        combo: String,
    },
    /// A line from a live capture of a gated device (kind: STATUS, KEY, MOUSE, RAW, DONE,
    /// ERROR, END). Shown in the app only; never written to the journal.
    Capture {
        root: String,
        kind: String,
        text: String,
    },
    /// The keyboard hook saw keys late (Windows lets a key through unhooked once a hook takes
    /// too long): how many since the last report and the worst lag.
    HookLate {
        count: u32,
        max_ms: u32,
    },
    Alert {
        level: AlertLevel,
        class: IfaceClass,
        instance: String,
    },
    KeyboardGone {
        instance: String,
    },
    Note(String),
    /// A device instance was enumerated (fires even when no driver loads, e.g. held by the
    /// quarantine gate). `usb_root` is the hub-attached device it belongs to.
    Enumerated {
        instance: String,
        usb_root: Option<String>,
    },
    /// Result of an elevated gate action (enable/disable/approve).
    GateResult {
        action: String,
        ok: bool,
        message: String,
    },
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

/// How many capture lines may wait for the UI (a frame drains thousands).
pub const CAPTURE_QUEUE: usize = 65_536;
/// And how many bytes of them: lines may be long (a big packet), so the count alone is no
/// bound on memory.
pub const CAPTURE_QUEUE_BYTES: usize = 256 << 20;

/// The sending side of the capture queue: helper-reader threads put each helper line on it as
/// an `Event::Capture`, stamped. Never used from the UI thread (it drains the queue, so a full
/// queue would wait for itself).
#[derive(Clone)]
pub struct CaptureTx {
    tx: SyncSender<Stamped>,
    wake: Arc<dyn Fn() + Send + Sync>,
    /// Text bytes queued and not yet taken, and the most allowed.
    bytes: Arc<std::sync::atomic::AtomicUsize>,
    budget: usize,
    /// The receiving side is gone.
    closed: Arc<AtomicBool>,
}

/// The receiving side of the capture queue (the UI): taking a line frees its bytes.
pub struct CaptureRx {
    rx: Receiver<Stamped>,
    bytes: Arc<std::sync::atomic::AtomicUsize>,
    closed: Arc<AtomicBool>,
}

fn text_len(s: &Stamped) -> usize {
    match &s.ev {
        Event::Capture { text, .. } => text.len(),
        _ => 0,
    }
}

impl CaptureRx {
    pub fn try_recv(&self) -> Result<Stamped, mpsc::TryRecvError> {
        let s = self.rx.try_recv()?;
        self.bytes.fetch_sub(text_len(&s), SeqCst);
        Ok(s)
    }

    pub fn recv(&self) -> Result<Stamped, mpsc::RecvError> {
        let s = self.rx.recv()?;
        self.bytes.fetch_sub(text_len(&s), SeqCst);
        Ok(s)
    }

    pub fn try_iter(&self) -> impl Iterator<Item = Stamped> + '_ {
        std::iter::from_fn(move || self.try_recv().ok())
    }
}

impl Drop for CaptureRx {
    fn drop(&mut self) {
        self.closed.store(true, SeqCst);
    }
}

/// Why a capture line was not queued.
#[derive(Debug, PartialEq, Eq)]
pub enum CaptureFull {
    /// The queue is full (the line is dropped; count it).
    Full,
    /// The UI is gone.
    Closed,
}

impl CaptureTx {
    fn stamped(root: &str, kind: &str, text: &str) -> Stamped {
        Stamped {
            clock: crate::win::local_clock(),
            stamp: crate::win::local_timestamp(),
            tick: tick_ms(),
            ev: Event::Capture {
                root: root.to_string(),
                kind: kind.to_string(),
                text: text.to_string(),
            },
        }
    }

    /// Room for `n` more bytes (an empty queue always has room for one line).
    fn fits(&self, n: usize) -> bool {
        let q = self.bytes.load(SeqCst);
        q == 0 || q + n <= self.budget
    }

    /// Queues a line, waiting for room in lines and bytes (the helper's pipe waits with it).
    /// `false` once the UI is gone.
    pub fn send(&self, root: &str, kind: &str, text: &str) -> bool {
        while !self.fits(text.len()) {
            if self.closed.load(SeqCst) {
                return false;
            }
            (self.wake)();
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        self.bytes.fetch_add(text.len(), SeqCst);
        let ok = self.tx.send(Self::stamped(root, kind, text)).is_ok();
        if !ok {
            self.bytes.fetch_sub(text.len(), SeqCst);
        }
        (self.wake)();
        ok
    }

    /// Queues a line if there is room; a full queue drops it.
    pub fn try_send(&self, root: &str, kind: &str, text: &str) -> Result<(), CaptureFull> {
        if self.closed.load(SeqCst) {
            return Err(CaptureFull::Closed);
        }
        if !self.fits(text.len()) {
            return Err(CaptureFull::Full);
        }
        self.bytes.fetch_add(text.len(), SeqCst);
        match self.tx.try_send(Self::stamped(root, kind, text)) {
            Ok(()) => {
                (self.wake)();
                Ok(())
            }
            Err(e) => {
                self.bytes.fetch_sub(text.len(), SeqCst);
                Err(match e {
                    TrySendError::Full(_) => CaptureFull::Full,
                    TrySendError::Disconnected(_) => CaptureFull::Closed,
                })
            }
        }
    }
}

/// A bounded queue for capture lines (`bound` lines), separate from the engine channel; `wake`
/// runs after each queued line (the UI repaints and drains it).
pub fn capture_queue(bound: usize, wake: Arc<dyn Fn() + Send + Sync>) -> (CaptureTx, CaptureRx) {
    let (tx, rx) = mpsc::sync_channel(bound);
    let bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let closed = Arc::new(AtomicBool::new(false));
    (
        CaptureTx {
            tx,
            wake,
            bytes: bytes.clone(),
            budget: CAPTURE_QUEUE_BYTES,
            closed: closed.clone(),
        },
        CaptureRx { rx, bytes, closed },
    )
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
    /// Lock the workstation when a typing rule fires.
    pub lock_on_burst: AtomicBool,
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
    /// The app runs elevated (devices can be switched off; the mouse is never blocked).
    pub elevated: AtomicBool,
    /// Keys the hook saw more than 150 ms after they happened, and the worst lag (ms).
    pub hook_late: AtomicU32,
    pub hook_late_max: AtomicU32,
    pub mouse_blocked_total: AtomicU64,
    /// Tick of the most recent USB device-instance enumeration (earliest arrival signal).
    pub last_usb_arrival: AtomicU64,
    pub selftest_seen: AtomicBool,
    pub hook_ok: AtomicBool,
    pub cfg: Config,
    pub baseline: RwLock<HashSet<String>>,
    /// Baseline entries that belong to the machine itself (internal keyboard, webcam...):
    /// kept across unplug/replug events caused by sleep and resume.
    pub internal: RwLock<HashSet<String>>,
    pub trusted: RwLock<HashSet<String>>,
    /// Trusted only until unplugged (devices without a unique serial: their instance ID is just
    /// "this port", so a different device of the same model on that port would inherit it).
    pub session_trusted: RwLock<HashSet<String>>,
    /// USB roots the shield switched off (upper-case), until unplugged or allowed.
    pub switched_off: Mutex<HashSet<String>>,
    /// USB roots you allowed after a switch-off: their keyboard/mouse functions are trusted
    /// until the device is unplugged.
    pub allowed_roots: RwLock<HashSet<String>>,
    /// Roots you trusted while they were switched off: the functions that appear when they
    /// come back on are trusted (saved only with a unique serial), and nothing after that.
    pub trust_pending: Mutex<HashMap<String, u64>>,
    /// Descriptor pins of trusted devices (root instance ID -> SHA-256 of its device and
    /// configuration descriptors). A trusted serial can be cloned; its descriptors rarely are.
    pub pins: RwLock<HashMap<String, String>>,
    /// Roots whose pin is being checked right now, or that failed the check (until unplugged).
    pub pin_check: Mutex<HashMap<String, PinCheck>>,
    pub pin_gen: AtomicU64,
    pub new_keyboards: Mutex<HashSet<String>>,
    /// Lock-free mirror of `new_keyboards.len()`. While non-zero the keyboard stays
    /// blocked regardless of deadlines: an attached unknown keyboard is never released
    /// silently (a `DELAY 300000` payload would otherwise just wait out the cap).
    pub held_keyboards: AtomicU32,
    /// 6-digit code that releases held keyboards when typed (0 = none/void).
    pub unlock_code: AtomicU32,
    /// The current code together with the held keyboards it was issued for. Code and set
    /// change together under this lock; `unlock_code` is only the hook's lock-free copy.
    pub code_set: Mutex<Option<(u32, Vec<String>)>>,
    /// Digits typed in the current unlock attempt (0..=5), for the takeover's code fill.
    pub code_typed: AtomicU32,
    /// Wrong attempts against the current code.
    pub code_misses: AtomicU32,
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
            elevated: AtomicBool::new(crate::gate::is_elevated()),
            hook_late: AtomicU32::new(0),
            hook_late_max: AtomicU32::new(0),
            mouse_blocked_total: AtomicU64::new(0),
            last_usb_arrival: AtomicU64::new(0),
            selftest_seen: AtomicBool::new(false),
            hook_ok: AtomicBool::new(false),
            cfg: Config {
                settle_ms: AtomicU32::new(15_000),
                lock_ms: AtomicU32::new(180_000),
                block_known_keyboards: AtomicBool::new(true),
                typing_guard: AtomicBool::new(true),
                burst_keys: AtomicU32::new(3),
                burst_avg_ms: AtomicU32::new(20),
                journal_keys: AtomicBool::new(false),
                lock_on_burst: AtomicBool::new(true),
                selftest_every_s: AtomicU32::new(120),
            },
            baseline: RwLock::new(HashSet::new()),
            internal: RwLock::new(HashSet::new()),
            trusted: RwLock::new(HashSet::new()),
            session_trusted: RwLock::new(HashSet::new()),
            switched_off: Mutex::new(HashSet::new()),
            allowed_roots: RwLock::new(HashSet::new()),
            trust_pending: Mutex::new(HashMap::new()),
            pins: RwLock::new(HashMap::new()),
            pin_check: Mutex::new(HashMap::new()),
            pin_gen: AtomicU64::new(0),
            new_keyboards: Mutex::new(HashSet::new()),
            held_keyboards: AtomicU32::new(0),
            unlock_code: AtomicU32::new(0),
            code_set: Mutex::new(None),
            code_typed: AtomicU32::new(0),
            code_misses: AtomicU32::new(0),
        }
    }

    #[inline]
    pub fn blocking(&self) -> bool {
        tick_ms() < self.block_until.load(Acquire) || self.held_keyboards.load(Acquire) > 0
    }

    /// Mouse input is blocked while an untrusted keyboard/mouse is held or a threat hold runs.
    /// The mouse hook is only needed when the app is not elevated: elevated, an untrusted
    /// mouse device is switched off as a device and your own mouse is never blocked (user
    /// decision). Without admin rights switching off is impossible, so the old fallback applies.
    pub fn mouse_hook_needed() -> bool {
        !crate::gate::is_elevated()
    }

    #[inline]
    pub fn mouse_blocked(&self) -> bool {
        !self.elevated.load(Relaxed)
            && (self.keyboard_held()
                || (tick_ms() < self.block_until.load(Acquire) && self.threat.load(Acquire)))
    }

    #[inline]
    pub fn keyboard_held(&self) -> bool {
        self.held_keyboards.load(Acquire) > 0
    }

    /// Deadline of one block reason (tick ms).
    pub fn deadline(&self, r: BlockReason) -> u64 {
        self.deadlines[r as usize].load(Acquire)
    }

    /// Adds a held keyboard and issues a fresh code bound to the full held set: a code shown
    /// for keyboard A must never also release keyboard B that arrived afterwards.
    pub fn hold_keyboard(&self, instance_upper: String) -> u32 {
        if let Ok(mut k) = self.new_keyboards.lock() {
            k.insert(instance_upper);
            self.held_keyboards.store(k.len() as u32, Release);
        }
        self.rotate_code()
    }

    /// Issues a new code for the keyboards held right now (voids any previous code).
    pub fn rotate_code(&self) -> u32 {
        let Ok(mut slot) = self.code_set.lock() else {
            return 0;
        };
        let set: Vec<String> = self
            .new_keyboards
            .lock()
            .map(|k| k.iter().cloned().collect())
            .unwrap_or_default();
        if set.is_empty() {
            *slot = None;
            self.unlock_code.store(0, Release);
            return 0;
        }
        let code = random_code();
        *slot = Some((code, set));
        self.code_typed.store(0, Relaxed);
        self.code_misses.store(0, Relaxed);
        self.unlock_code.store(code, Release);
        code
    }

    /// `typed` was matched by the hook. Releases exactly the keyboards that code was issued
    /// for, and only if it is still the current code (a keyboard that arrived after the code
    /// was shown re-issues it, so a stale match is rejected). Returns (trusted, next code).
    pub fn accept_code(&self, typed: u32) -> (Vec<String>, Option<u32>) {
        let issued: Vec<String> = {
            let Ok(mut slot) = self.code_set.lock() else {
                return (Vec::new(), None);
            };
            match slot.as_ref() {
                Some((code, _)) if *code == typed => {
                    slot.take().map(|(_, s)| s).unwrap_or_default()
                }
                _ => {
                    // Stale: keep holding; make sure a valid code is displayed.
                    let current = slot.as_ref().map(|(c, _)| *c);
                    drop(slot);
                    return (
                        Vec::new(),
                        current.or_else(|| Some(self.rotate_code()).filter(|c| *c != 0)),
                    );
                }
            }
        };
        let mut trusted = Vec::new();
        let remaining = match self.new_keyboards.lock() {
            Ok(mut k) => {
                for id in &issued {
                    if k.remove(id) {
                        trusted.push(id.clone());
                    }
                }
                self.held_keyboards.store(k.len() as u32, Release);
                k.len()
            }
            Err(_) => 0,
        };
        let next = if remaining > 0 {
            Some(self.rotate_code())
        } else {
            self.unlock_code.store(0, Release);
            None
        };
        (trusted, next)
    }

    /// Removes a held keyboard; returns true when none are left.
    /// Releases every held keyboard/mouse function that belongs to `root_upper` (a device you
    /// just trusted). Ends the unknown-keyboard hold if nothing else is held.
    pub fn release_keyboards_under(&self, root_upper: &str) {
        let held: Vec<String> = self
            .new_keyboards
            .lock()
            .map(|k| k.iter().cloned().collect())
            .unwrap_or_default();
        for id in held {
            if crate::device::cfg::usb_root(&id).is_some_and(|r| r.eq_ignore_ascii_case(root_upper))
            {
                self.unhold_keyboard(&id);
            }
        }
        if !self.keyboard_held() {
            self.end_reason(BlockReason::NewKeyboard, 0);
        }
    }

    pub fn unhold_keyboard(&self, instance_upper: &str) -> bool {
        match self.new_keyboards.lock() {
            Ok(mut k) => {
                let removed = k.remove(instance_upper);
                self.held_keyboards.store(k.len() as u32, Release);
                let empty = k.is_empty();
                drop(k);
                if empty {
                    if let Ok(mut c) = self.code_set.lock() {
                        *c = None;
                    }
                    self.unlock_code.store(0, Release);
                } else if removed {
                    self.rotate_code(); // the held set changed: re-bind the code
                }
                removed && empty
            }
            Err(_) => false,
        }
    }

    /// Releases every held keyboard; returns their instance IDs.
    pub fn release_keyboards(&self) -> Vec<String> {
        let ids = match self.new_keyboards.lock() {
            Ok(mut k) => k.drain().collect(),
            Err(_) => Vec::new(),
        };
        if let Ok(mut c) = self.code_set.lock() {
            *c = None;
        }
        self.held_keyboards.store(0, Release);
        self.unlock_code.store(0, Release);
        ids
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
        let max = self
            .deadlines
            .iter()
            .map(|d| d.load(SeqCst))
            .max()
            .unwrap_or(0);
        self.block_until.store(max, SeqCst);
        // A concurrent block_for may have raised a deadline between our read and the store
        // above. It writes its deadline before block_until, so re-asserting every deadline
        // here can never lose it (no fail-open window).
        for d in &self.deadlines {
            self.block_until.fetch_max(d.load(SeqCst), SeqCst);
        }
        // The strongest reason still active becomes the displayed reason.
        let now = tick_ms();
        let best = [
            BlockReason::NewKeyboard,
            BlockReason::TypingBurst,
            BlockReason::Manual,
            BlockReason::KeyboardArrival,
            BlockReason::NewDevice,
        ]
        .into_iter()
        .find(|r| self.deadlines[*r as usize].load(Acquire) > now);
        if let Some(r) = best {
            self.reason.store(reason_code(r), Relaxed);
            if !r.is_threat()
                && !self
                    .deadlines
                    .iter()
                    .enumerate()
                    .any(|(i, d)| reason_from(i as u32).is_threat() && d.load(Acquire) > now)
            {
                self.threat.store(false, Release);
            }
        }
    }

    /// Ends session-only trust for an interface whose device was unplugged.
    pub fn drop_session_trust(&self, instance_upper: &str) {
        let was = self
            .session_trusted
            .write()
            .map(|mut s| s.remove(instance_upper))
            .unwrap_or(false);
        if was {
            if let Ok(mut t) = self.trusted.write() {
                t.remove(instance_upper);
            }
        }
    }

    /// Drops a removable device's interface from the baseline when it is unplugged.
    pub fn forget_baseline(&self, instance_upper: &str) {
        if self
            .internal
            .read()
            .map(|i| i.contains(instance_upper))
            .unwrap_or(false)
        {
            return;
        }
        if let Ok(mut b) = self.baseline.write() {
            b.remove(instance_upper);
        }
    }

    /// You allowed this device at the gate: its keyboard/mouse functions are not held or
    /// switched off when they appear (until it is unplugged). Typing-speed rules still apply.
    pub fn allow_root(&self, root: &str) {
        if let Ok(mut a) = self.allowed_roots.write() {
            a.insert(root.to_uppercase());
        }
    }

    pub fn disallow_root(&self, root: &str) {
        if let Ok(mut a) = self.allowed_roots.write() {
            a.remove(&root.to_uppercase());
        }
    }

    /// Trusts these exact function instance IDs of `root`. Saved (Event::KeyboardsTrusted)
    /// only when the device has a unique serial; otherwise until it is unplugged (anything
    /// copying a serial-less device's IDs on that port would inherit saved trust).
    /// Returns the IDs to save when the trust is permanent (send them as KeyboardsTrusted).
    pub fn trust_functions(&self, root_upper: &str, functions: &[String]) -> Option<Vec<String>> {
        if functions.is_empty() {
            return None;
        }
        let persist = crate::device::cfg::has_unique_serial(root_upper);
        let ups: Vec<String> = functions.iter().map(|f| f.to_uppercase()).collect();
        if let Ok(mut t) = self.trusted.write() {
            t.extend(ups.iter().cloned());
        }
        if persist {
            return Some(ups);
        }
        if let Ok(mut st) = self.session_trusted.write() {
            st.extend(ups);
        }
        None
    }

    /// Session trust for a function arriving while a trust given to a switched-off device is
    /// completing (10 s after switching it on). Never saved: once it is on, Trust again saves
    /// the functions it actually has.
    pub fn trust_function_for_session(&self, function_upper: &str) {
        if let Ok(mut t) = self.trusted.write() {
            t.insert(function_upper.to_string());
        }
        if let Ok(mut st) = self.session_trusted.write() {
            st.insert(function_upper.to_string());
        }
    }

    /// Whether functions arriving under `root_upper` right now complete a trust given while
    /// it was switched off (valid for 10 s after it is switched back on).
    pub fn trust_pending_for(&self, root_upper: &str) -> bool {
        let now = tick_ms();
        self.trust_pending
            .lock()
            .map(|mut p| {
                p.retain(|_, t| now.saturating_sub(*t) < 10_000);
                p.contains_key(root_upper)
            })
            .unwrap_or(false)
    }

    pub fn root_allowed(&self, root_upper: &str) -> bool {
        self.allowed_roots
            .read()
            .map(|r| r.contains(root_upper))
            .unwrap_or(false)
    }

    pub fn is_switched_off(&self, root_upper: &str) -> bool {
        self.switched_off
            .lock()
            .map(|s| s.contains(root_upper))
            .unwrap_or(false)
    }

    /// Switched-off roots that are no longer plugged in (removed from the set). Allowed roots
    /// that left are dropped here too (an allow never outlives the device).
    pub fn switched_off_gone(&self) -> Vec<String> {
        let present = |r: &String| crate::device::cfg::locate(r, false).is_some();
        if let Ok(mut a) = self.allowed_roots.write() {
            a.retain(present);
        }
        if let Ok(mut p) = self.trust_pending.lock() {
            p.retain(|r, _| present(r));
        }
        let Ok(mut s) = self.switched_off.lock() else {
            return Vec::new();
        };
        let gone: Vec<String> = s.iter().filter(|r| !present(r)).cloned().collect();
        for g in &gone {
            s.remove(g);
        }
        gone
    }

    pub fn pin_of(&self, root_upper: &str) -> Option<String> {
        self.pins
            .read()
            .ok()
            .and_then(|p| p.get(root_upper).cloned())
    }

    pub fn set_pin_check(&self, root_upper: &str, state: Option<PinCheck>) {
        if let Ok(mut m) = self.pin_check.lock() {
            match state {
                Some(st) => {
                    m.insert(root_upper.to_string(), st);
                }
                None => {
                    m.remove(root_upper);
                }
            }
        }
    }

    /// Starts a check of `root_upper`; returns its generation.
    pub fn begin_pin_check(&self, root_upper: &str) -> u64 {
        let g = self.pin_gen.fetch_add(1, AcqRel) + 1;
        self.set_pin_check(root_upper, Some(PinCheck::Checking(g)));
        g
    }

    /// Ends check `generation` of `root_upper`, only if it is still the running one: a late check of a
    /// device that was unplugged (and maybe replaced by a clone) changes nothing.
    pub fn finish_pin_check(&self, root_upper: &str, generation: u64, failed: bool) -> bool {
        let Ok(mut m) = self.pin_check.lock() else {
            return false;
        };
        if m.get(root_upper) != Some(&PinCheck::Checking(generation)) {
            return false;
        }
        if failed {
            m.insert(root_upper.to_string(), PinCheck::Failed);
        } else {
            m.remove(root_upper);
        }
        true
    }

    /// True if the device under `root_upper` must not count as the one you trusted: its pin
    /// check failed, or is still running after `wait_ms` (fail closed).
    pub fn pin_suspect(&self, root_upper: &str, wait_ms: u64) -> bool {
        let t0 = tick_ms();
        loop {
            let st = self
                .pin_check
                .lock()
                .ok()
                .and_then(|m| m.get(root_upper).copied());
            match st {
                None => return false,
                Some(PinCheck::Failed) => return true,
                Some(PinCheck::Checking(_)) if tick_ms().saturating_sub(t0) >= wait_ms => {
                    return true;
                }
                Some(PinCheck::Checking(_)) => {
                    std::thread::sleep(std::time::Duration::from_millis(15))
                }
            }
        }
    }

    pub fn is_known(&self, instance_upper: &str) -> bool {
        self.baseline
            .read()
            .map(|b| b.contains(instance_upper))
            .unwrap_or(false)
            || self
                .trusted
                .read()
                .map(|t| t.contains(instance_upper))
                .unwrap_or(false)
    }
}

/// State of a pinned device's identity check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinCheck {
    /// Checking, by the check with this generation (only it may finish it).
    Checking(u64),
    Failed,
}

/// Checks a pinned device's descriptors against its pin. Runs off the notification thread.
/// `None` = no pin for it; `Some(Ok(()))` = same descriptors; `Some(Err(why))` = not the
/// device you trusted, or it could not be verified (treated the same).
pub fn check_pin(shared: &Shared, root_upper: &str) -> Option<Result<(), &'static str>> {
    let want = shared.pin_of(root_upper)?;
    Some(match crate::device::usb::pin(root_upper) {
        Some(got) if got == want => Ok(()),
        Some(_) => Err("its descriptors differ from when you trusted it"),
        None => Err("its descriptors could not be read to verify it"),
    })
}

fn descendants(dn: u32, out: &mut Vec<String>) {
    for c in crate::device::cfg::children(dn) {
        if out.len() > 128 {
            return;
        }
        if let Some(id) = crate::device::cfg::device_id(c) {
            out.push(id);
        }
        descendants(c, out);
    }
}

/// Six random digits (100000..=999999) from the system CSPRNG.
fn random_code() -> u32 {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    loop {
        let mut b = [0u8; 4];
        let st = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                b.as_mut_ptr(),
                4,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if st < 0 {
            // CSPRNG unavailable (should never happen): fall back to OS-keyed SipHash.
            use std::hash::{BuildHasher, Hasher};
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u64(tick_ms());
            return 100_000 + (h.finish() % 900_000) as u32;
        }
        let v = u32::from_le_bytes(b);
        // Rejection sampling: no modulo bias.
        if v < u32::MAX - (u32::MAX % 900_000) {
            return 100_000 + v % 900_000;
        }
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
        let engine = Engine {
            shared: shared.clone(),
            tx: tx.clone(),
            hook_thread: Arc::new(Mutex::new(None)),
        };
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
        // Session trust only covers devices still plugged in (an unplug may have been missed).
        let present: HashSet<String> = ids.iter().map(|s| s.to_uppercase()).collect();
        let gone: Vec<String> = self
            .shared
            .session_trusted
            .read()
            .map(|s| {
                s.iter()
                    .filter(|i| !present.contains(*i))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        for g in &gone {
            self.shared.drop_session_trust(g);
        }
        let internal: HashSet<String> = ids
            .iter()
            .filter(|id| crate::device::cfg::is_internal(id))
            .map(|s| s.to_uppercase())
            .collect();
        if let Ok(mut b) = self.shared.baseline.write() {
            *b = ids.into_iter().map(|s| s.to_uppercase()).collect();
        }
        if let Ok(mut i) = self.shared.internal.write() {
            *i = internal;
        }
        self.shared.release_keyboards();
        self.shared.armed.store(true, Release);
        let tid = hook::spawn_thread();
        *self.hook_thread.lock().unwrap() = tid;
        self.send(Event::Armed { baseline: n });
        self.hold_untrusted_keyboards();
        self.send(Event::RunSelfTest);
    }

    /// True while turning the shield off would release a threat: an unknown keyboard is held
    /// or a threat block (typing rule) is running. Mouse-driven UI (tray, buttons) must not be
    /// able to end those; a BadUSB can be a mouse too.
    pub fn release_locked(&self) -> bool {
        self.shared.keyboard_held() || (self.shared.blocking() && self.shared.threat.load(Acquire))
    }

    /// Turns the shield off. Refused (returns false) while `release_locked()`.
    /// Zero trust for keyboards: an external USB keyboard that is already plugged in when the
    /// shield arms is not "known" just because it was first. A BadUSB that enumerated before
    /// arming (a Flipper switches to keyboard mode as soon as its BadUSB app opens, long before
    /// Run) would otherwise type freely. Built-in and user-trusted keyboards are exempt.
    fn hold_untrusted_keyboards(&self) {
        use windows_sys::Win32::Devices::HumanInterfaceDevice::GUID_DEVINTERFACE_KEYBOARD;
        let mut held = Vec::new();
        for path in crate::device::cfg::interfaces_present(&GUID_DEVINTERFACE_KEYBOARD) {
            let Some(inst) = crate::device::cfg::interface_instance(&path) else {
                continue;
            };
            let upper = inst.to_uppercase();
            let root = crate::device::cfg::usb_root(&inst);
            let trusted = self
                .shared
                .trusted
                .read()
                .map(|t| t.contains(&upper))
                .unwrap_or(false);
            // A trusted keyboard is only exempt while its descriptors match its pin. Trusted
            // before pins existed: pinned now (trust on first use).
            let mut clone_of_trusted = false;
            if trusted {
                if let Some(r) = root.as_deref().map(str::to_uppercase) {
                    match check_pin(&self.shared, &r) {
                        Some(Err(why)) => {
                            self.shared.set_pin_check(&r, Some(PinCheck::Failed));
                            self.send(Event::IdentityChanged { root: r, why });
                            clone_of_trusted = true;
                        }
                        Some(Ok(())) => {}
                        None => self.learn_pin(r),
                    }
                }
            }
            if (trusted && !clone_of_trusted)
                || crate::device::cfg::is_internal(&inst)
                || root.is_none()
            {
                continue;
            }
            held.push((inst, upper));
        }
        if held.is_empty() {
            return;
        }
        // Deadline before the held count (see watch.rs): no instant 'cap reached'.
        let lock = self.shared.cfg.lock_ms.load(Relaxed) as u64;
        if let Some(started) = self.shared.block_for(lock, BlockReason::NewKeyboard) {
            let until = self.shared.block_until.load(Acquire);
            self.send(if started {
                Event::BlockStart {
                    reason: BlockReason::NewKeyboard,
                    until,
                }
            } else {
                Event::BlockExtended {
                    reason: BlockReason::NewKeyboard,
                    until,
                }
            });
        }
        let mut code = 0;
        for (_, upper) in &held {
            code = self.shared.hold_keyboard(upper.clone());
        }
        self.send(Event::UnlockCode(code));
        for (inst, _) in held {
            self.send(Event::Alert {
                level: AlertLevel::Danger,
                class: IfaceClass::Keyboard,
                instance: inst,
            });
        }
    }

    pub fn disarm(&self) -> bool {
        if !self.is_armed() {
            return true;
        }
        if self.release_locked() {
            self.send(Event::Note(
                "refused to turn the shield off while a keyboard is held".into(),
            ));
            return false;
        }
        self.force_disarm();
        true
    }

    /// Unconditional disarm, only for process shutdown paths that already passed the gate.
    fn force_disarm(&self) {
        self.shared.armed.store(false, Release);
        self.shared.release_keyboards();
        self.shared.clear_all();
        self.shared.threat.store(false, Release);
        if let Some(tid) = self.hook_thread.lock().unwrap().take() {
            hook::stop_thread(tid);
        }
        self.send(Event::Disarmed);
    }

    /// Re-installs the hook (after a failed self-test).
    pub fn reinstall_hook(&self) {
        hook::request_reinstall(true);
    }

    /// The alarm card was clicked away: the devices it was about are trusted until unplugged,
    /// and every hold and block ends (the keys come back, no lock countdown).
    pub fn dismiss_alarm(&self, roots: &[String]) {
        for r in roots {
            self.trust_root_for_session(r);
        }
        self.shared.release_keyboards();
        self.shared.clear_all();
        self.shared.threat.store(false, Release);
    }

    /// Ends the current block immediately (user override). Refused for threats, like `disarm`.
    pub fn release(&self) -> bool {
        if self.release_locked() {
            return false;
        }
        self.shared.release_keyboards();
        self.shared.clear_all();
        true
    }

    /// Blocks the keyboard for `ms` by hand.
    pub fn lock_now(&self, ms: u64) {
        if self.is_armed() {
            if let Some(started) = self.shared.block_for(ms, BlockReason::Manual) {
                let until = self.shared.block_until.load(Acquire);
                self.send(if started {
                    Event::BlockStart {
                        reason: BlockReason::Manual,
                        until,
                    }
                } else {
                    Event::BlockExtended {
                        reason: BlockReason::Manual,
                        until,
                    }
                });
            }
        }
    }

    pub fn self_test(&self) {
        self.send(Event::RunSelfTest);
    }

    pub fn set_pins(&self, pins: impl IntoIterator<Item = (String, String)>) {
        if let Ok(mut p) = self.shared.pins.write() {
            *p = pins
                .into_iter()
                .map(|(r, h)| (r.to_uppercase(), h))
                .collect();
        }
    }

    /// Pins `root` now (its descriptors as they are) and sends the pin to be saved. Only for a
    /// device with a unique serial: without one its trust is never saved either.
    fn learn_pin(&self, root_upper: String) {
        if !crate::device::cfg::has_unique_serial(&root_upper) {
            return;
        }
        let shared = self.shared.clone();
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            if let Some(pin) = crate::device::usb::pin(&root_upper) {
                if let Ok(mut p) = shared.pins.write() {
                    p.insert(root_upper.clone(), pin.clone());
                }
                let _ = tx.send(Event::Pinned {
                    root: root_upper,
                    pin,
                });
            }
        });
    }

    /// Right-click "Untrust": the device and the functions it has now lose the shield's trust
    /// and its descriptor pin; the next arrival is treated as new. Returns the IDs removed (for
    /// the saved settings).
    pub fn untrust_root(&self, root: &str) -> Vec<String> {
        let up = root.to_uppercase();
        let mut ids = vec![up.clone()];
        if let Some(dn) = crate::device::cfg::locate(&up, false) {
            let mut f = Vec::new();
            descendants(dn, &mut f);
            ids.extend(f.into_iter().map(|s| s.to_uppercase()));
        }
        if let Ok(mut t) = self.shared.trusted.write() {
            for i in &ids {
                t.remove(i);
            }
        }
        for i in &ids {
            self.shared.drop_session_trust(i);
        }
        if let Ok(mut p) = self.shared.pins.write() {
            p.remove(&up);
        }
        if let Ok(mut a) = self.shared.allowed_roots.write() {
            a.remove(&up);
        }
        if let Ok(mut p) = self.shared.trust_pending.lock() {
            p.remove(&up);
        }
        self.shared.set_pin_check(&up, None);
        ids
    }

    pub fn set_trusted(&self, ids: impl IntoIterator<Item = String>) {
        if let Ok(mut t) = self.shared.trusted.write() {
            *t = ids.into_iter().map(|s| s.to_uppercase()).collect();
        }
    }

    /// Trusts a whole device (you right-clicked it and chose Trust): the shield never holds or
    /// switches off its keyboard/mouse functions, and if it is switched off right now it is
    /// switched back on. Saved for good only if it has a unique serial number; otherwise
    /// until it is unplugged.
    /// Trusts the device until it is unplugged, never saved: the functions it has now, a
    /// switched-off one is switched back on, and its held keyboards are let go.
    pub fn trust_root_for_session(&self, root: &str) {
        let up = root.to_uppercase();
        let mut functions = Vec::new();
        if let Some(dn) = crate::device::cfg::locate(&up, false) {
            descendants(dn, &mut functions);
        }
        for f in &functions {
            self.shared.trust_function_for_session(&f.to_uppercase());
        }
        if self.shared.is_switched_off(&up) {
            if let Ok(mut p) = self.shared.trust_pending.lock() {
                p.insert(up.clone(), tick_ms());
            }
            self.allow_switched_off(&up);
        }
        self.shared.release_keyboards_under(&up);
    }

    pub fn trust_root(&self, root: &str) {
        let up = root.to_uppercase();
        // Trust covers the functions the device has now (exact instance IDs), never ones it
        // grows later: a trusted stick that re-appears with a keyboard is still held.
        let mut functions = Vec::new();
        if let Some(dn) = crate::device::cfg::locate(&up, false) {
            descendants(dn, &mut functions);
        }
        if let Some(save) = self.shared.trust_functions(&up, &functions) {
            self.send(Event::KeyboardsTrusted(save));
        }
        // Trusting it again accepts the identity it has now (firmware update, new config).
        self.shared.set_pin_check(&up, None);
        self.learn_pin(up.clone());
        if self.shared.is_switched_off(&up) {
            // Its functions are gone while it is off: trust the ones that appear in the next
            // 10 s, when it comes back on (the watcher completes it), then switch it on.
            if let Ok(mut p) = self.shared.trust_pending.lock() {
                p.insert(up.clone(), tick_ms());
            }
            if !self.allow_switched_off(&up) {
                if let Ok(mut p) = self.shared.trust_pending.lock() {
                    p.remove(&up);
                }
            }
        }
        self.shared.release_keyboards_under(&up);
    }

    /// Lets a switched-off device work: its functions are trusted until it is unplugged, then
    /// it is switched back on. Only the app's UI calls this; the device itself is off and can
    /// neither type nor click.
    pub fn allow_switched_off(&self, root: &str) -> bool {
        let up = root.to_uppercase();
        if !self.shared.is_switched_off(&up) {
            return false;
        }
        // Marked before switching on (its functions arrive right after), rolled back if that fails.
        if let Ok(mut a) = self.shared.allowed_roots.write() {
            a.insert(up.clone());
        }
        let ok = watch::switch_on(&up);
        if ok {
            if let Ok(mut s) = self.shared.switched_off.lock() {
                s.remove(&up);
            }
            self.send(Event::SwitchedOffEnded {
                root: up,
                allowed: true,
            });
        } else if let Ok(mut a) = self.shared.allowed_roots.write() {
            a.remove(&up);
        }
        ok
    }

    pub fn shutdown(&self) {
        self.force_disarm();
        self.send(Event::Quit);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_check_fails_closed() {
        let s = Shared::new();
        let r = "USB\\VID_1234&PID_ABCD\\SER1";
        assert!(!s.pin_suspect(r, 0), "no check running: not suspect");
        let g1 = s.begin_pin_check(r);
        assert!(
            s.pin_suspect(r, 30),
            "still checking after the wait: suspect"
        );
        // Unplugged, a clone plugged in: a new check starts; the old one finishing late
        // (passing) must not clear the clone's check.
        s.set_pin_check(r, None);
        let g2 = s.begin_pin_check(r);
        assert!(!s.finish_pin_check(r, g1, false));
        assert!(s.pin_suspect(r, 0));
        assert!(s.finish_pin_check(r, g2, true));
        s.set_pin_check(r, Some(PinCheck::Failed));
        assert!(s.pin_suspect(r, 0));
        s.set_pin_check(r, None);
        assert!(!s.pin_suspect(r, 0));
        // A device with no pin is never checked.
        assert!(check_pin(&s, r).is_none());
    }

    #[test]
    fn code_releases_only_the_keyboards_it_was_issued_for() {
        let s = Shared::new();
        let c1 = s.hold_keyboard("USB\\A".into());
        assert!((100_000..1_000_000).contains(&c1));
        let c2 = s.hold_keyboard("USB\\B".into());
        assert_ne!(s.unlock_code.load(Acquire), 0);
        let _ = (c1, c2);
        // Code now bound to {A, B}; a third keyboard arriving re-binds to {A, B, C}.
        let c3 = s.hold_keyboard("USB\\C".into());
        // A stale code (issued before C arrived) is rejected and releases nothing.
        let (none, _) = s.accept_code(c2);
        assert!(none.is_empty() || c2 == c3);
        let (trusted, next) = s.accept_code(c3);
        assert_eq!(trusted.len(), 3);
        assert!(next.is_none());
        assert!(!s.keyboard_held());
    }

    #[test]
    fn removal_rebinds_code() {
        let s = Shared::new();
        s.hold_keyboard("USB\\A".into());
        let before = s.unlock_code.load(Acquire);
        s.hold_keyboard("USB\\B".into());
        assert!(!s.unhold_keyboard("USB\\A"));
        let after = s.unlock_code.load(Acquire);
        assert_ne!(after, 0);
        assert_eq!(
            s.code_set.lock().unwrap().as_ref().map(|(_, v)| v.clone()),
            Some(vec!["USB\\B".to_string()])
        );
        let _ = before;
        assert!(s.unhold_keyboard("USB\\B"));
        assert_eq!(s.unlock_code.load(Acquire), 0);
        assert!(!s.blocking() || s.block_until.load(Acquire) > tick_ms());
    }
}

#[cfg(test)]
mod capture_queue_tests {
    use super::*;

    #[test]
    fn the_capture_queue_is_bounded_in_bytes_too() {
        let (mut tx, rx) = capture_queue(1000, Arc::new(|| {}));
        tx.budget = 10;
        assert_eq!(tx.try_send("dev", "PKT", "123456"), Ok(()));
        assert_eq!(
            tx.try_send("dev", "PKT", "123456"),
            Err(CaptureFull::Full),
            "over 10 bytes"
        );
        assert_eq!(tx.try_send("dev", "PKT", "1234"), Ok(()), "exactly 10");
        let _ = rx.try_recv().unwrap();
        assert_eq!(
            tx.try_send("dev", "PKT", "123456"),
            Ok(()),
            "taking a line frees its bytes"
        );
        drop(rx);
        assert_eq!(tx.try_send("dev", "PKT", "x"), Err(CaptureFull::Closed));
        assert!(!tx.send("dev", "FILE", "x"));
    }

    #[test]
    fn the_capture_queue_is_bounded_and_says_when_full() {
        let woken = Arc::new(AtomicU32::new(0));
        let w = woken.clone();
        let (tx, rx) = capture_queue(
            3,
            Arc::new(move || {
                w.fetch_add(1, Relaxed);
            }),
        );
        for i in 0..3 {
            assert_eq!(tx.try_send("dev", "PKT", &i.to_string()), Ok(()));
        }
        assert_eq!(tx.try_send("dev", "PKT", "x"), Err(CaptureFull::Full));
        assert_eq!(woken.load(Relaxed), 3);
        // A waiting sender goes on once the UI takes a line.
        let t = {
            let tx = tx.clone();
            std::thread::spawn(move || tx.send("dev", "FILE", "late"))
        };
        std::thread::sleep(std::time::Duration::from_millis(100));
        let first = rx.recv().unwrap();
        assert!(matches!(first.ev, Event::Capture { ref text, .. } if text == "0"));
        assert!(t.join().unwrap());
        let rest: Vec<String> = rx
            .try_iter()
            .map(|s| match s.ev {
                Event::Capture { text, .. } => text,
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(rest, vec!["1", "2", "late"]);
        drop(rx);
        assert_eq!(tx.try_send("dev", "PKT", "x"), Err(CaptureFull::Closed));
        assert!(!tx.send("dev", "END", ""));
    }
}
