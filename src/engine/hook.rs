//! `WH_KEYBOARD_LL` hook on its own time-critical thread.
//!
//! Rules for the callback (Windows silently drops hooks that are slow, see
//! `LowLevelHooksTimeout`; after the 11th timeout the hook is gone with no signal):
//! no I/O, no locks, no allocation beyond a channel send, no panics.

use std::cell::RefCell;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicI64, AtomicPtr, AtomicU32, Ordering::*};
use std::sync::mpsc::Sender;
use std::sync::{Arc, OnceLock};

use windows_sys::Win32::Foundation::{GetLastError, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, GetCurrentThreadId, SetThreadPriority, THREAD_PRIORITY_TIME_CRITICAL,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetMessageW, HC_ACTION, KBDLLHOOKSTRUCT, LLKHF_INJECTED,
    LLKHF_UP, LLMHF_INJECTED, MSG, MSLLHOOKSTRUCT, PM_NOREMOVE, PeekMessageW, PostThreadMessageW,
    SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_APP,
    WM_QUIT,
};

use super::{BlockReason, Event, KeyEvent, SELFTEST_MAGIC, SELFTEST_VK, Shared, TimingRule};
use crate::win::tick_ms;

const WM_REINSTALL: u32 = WM_APP + 1;
/// Asks the hook thread to report keys that passed in the last few seconds.
const WM_SLIPPED: u32 = WM_APP + 2;
/// A typing rule fired: report what got through before it.
const WM_SLIPPED_RULE: u32 = WM_APP + 3;
/// A Win / Ctrl+Alt shortcut passed soon after a USB arrival (wParam = vk, lParam = mods).
const WM_SHORTCUT_PASSED: u32 = WM_APP + 6;
/// Release a Win/Alt key whose press was delivered before a hold began, masked so the
/// Start menu / menu bar does not open (wParam = vk).
const WM_RELEASE_MOD: u32 = WM_APP + 4;

/// The last keys that were allowed through, kept only so that when a threat is detected the
/// user can see what slipped past before the block. Memory only, a few seconds deep.
struct Recent {
    keys: [Option<KeyEvent>; 48],
    head: usize,
}

impl Recent {
    const fn new() -> Self {
        Recent {
            keys: [None; 48],
            head: 0,
        }
    }
    fn push(&mut self, k: KeyEvent) {
        self.keys[self.head] = Some(k);
        self.head = (self.head + 1) % self.keys.len();
    }
    /// The ring's contents, oldest first (not cleared).
    fn all(&self) -> Vec<KeyEvent> {
        let n = self.keys.len();
        (0..n)
            .filter_map(|i| self.keys[(self.head + i) % n])
            .collect()
    }
    /// Removes the given events from the ring (only what was reported).
    fn forget(&mut self, from_tick: u64) {
        for k in self.keys.iter_mut() {
            if k.map(|e| e.tick >= from_tick).unwrap_or(false) {
                *k = None;
            }
        }
    }
    /// Keys at or after `tick` (a device cannot have typed before it existed). Time-bounded,
    /// not gap-based, so an attacker cannot hide earlier keys behind a pause. Clears the ring.
    fn take_after(&mut self, tick: u64) -> Vec<KeyEvent> {
        let out: Vec<KeyEvent> = self.all().into_iter().filter(|k| k.tick >= tick).collect();
        self.forget(0);
        out
    }
    /// No recent USB arrival (e.g. a trusted keyboard tripped a rule): show only the
    /// machine-speed run that ends now, so the user's own earlier typing is not displayed.
    /// Nothing else is discarded.
    fn take_burst(&mut self) -> Vec<KeyEvent> {
        let all = self.all();
        let mut start = all.len();
        let mut last_down: Option<u64> = None;
        for (i, k) in all.iter().enumerate().rev() {
            if !k.up {
                if let Some(t) = last_down {
                    if t.saturating_sub(k.tick) > 60 {
                        break;
                    }
                }
                last_down = Some(k.tick);
            }
            start = i;
        }
        let out = all[start..].to_vec();
        self.forget(0);
        out
    }
}

static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();
static TX: OnceLock<Sender<Event>> = OnceLock::new();
static HOOK: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());
static MHOOK: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());
/// Tag on our own key-up/mask injections (see `WM_RELEASE_MOD`).
const MASK_MAGIC: usize = 0x6D61_736B_6E73_6221; // "masknsb!"
/// Unassigned virtual key used to mask a lone Win/Alt release (as AutoHotkey does).
const VK_MASK: u16 = 0xE8;
static HOOK_TID: AtomicU32 = AtomicU32::new(0);
static QPC_FREQ: AtomicI64 = AtomicI64::new(0);

pub fn init(shared: Arc<Shared>, tx: Sender<Event>) {
    let _ = SHARED.set(shared);
    let _ = TX.set(tx);
    let mut f = 0i64;
    unsafe { QueryPerformanceFrequency(&mut f) };
    QPC_FREQ.store(f.max(1), Relaxed);
}

/// Microseconds from QPC. `KBDLLHOOKSTRUCT.time` has 10-16 ms resolution, too coarse
/// for the 15-20 ms timing rules.
#[inline]
fn now_us() -> u64 {
    let mut c = 0i64;
    unsafe { QueryPerformanceCounter(&mut c) };
    let f = QPC_FREQ.load(Relaxed);
    ((c as i128 * 1_000_000) / f as i128) as u64
}

const RING: usize = 32;

/// Timing detector and unlock-code matcher. Only ever touched on the hook thread.
struct Detector {
    downs: [u64; RING],
    n_downs: usize,
    head: usize,
    dwells: [u64; 8],
    n_dwells: usize,
    dhead: usize,
    down_at: [u64; 256],
    /// Unlock-code entry.
    code_buf: [u8; 6],
    code_len: usize,
    last_digit_us: u64,
    /// Wrong 6-digit attempts against the current code.
    digits_total: u32,
    /// The code the attempt counters belong to; a new code resets them.
    last_want: u32,
    /// QPC time (us) a Win/Ctrl/Alt key went down, while it is held (0 = up).
    mod_down: [u64; 3],
    /// Key-downs that were delivered to Windows (so their key-up must be too).
    delivered: [u64; 4],
}

impl Detector {
    const fn new() -> Self {
        Detector {
            downs: [0; RING],
            n_downs: 0,
            head: 0,
            dwells: [0; 8],
            n_dwells: 0,
            dhead: 0,
            down_at: [0; 256],
            code_buf: [0; 6],
            code_len: 0,
            last_digit_us: 0,
            digits_total: 0,
            last_want: 0,
            mod_down: [0; 3],
            delivered: [0; 4],
        }
    }
    fn set_delivered(&mut self, vk: usize, on: bool) {
        let (w, b) = (vk / 64, vk % 64);
        if on {
            self.delivered[w] |= 1 << b;
        } else {
            self.delivered[w] &= !(1 << b);
        }
    }
    fn was_delivered(&self, vk: usize) -> bool {
        self.delivered[vk / 64] & (1 << (vk % 64)) != 0
    }
    fn reset_timing(&mut self) {
        self.n_downs = 0;
        self.n_dwells = 0;
    }
    /// Gaps between the last `n + 1` key-downs, newest first.
    fn gaps(&self, n: usize) -> Option<impl Iterator<Item = u64> + '_> {
        if self.n_downs < n + 1 || n + 1 > RING {
            return None;
        }
        Some((0..n).map(move |i| {
            let a = self.downs[(self.head + RING - 1 - i) % RING];
            let b = self.downs[(self.head + RING - 2 - i) % RING];
            a.saturating_sub(b)
        }))
    }
    fn key_down(&mut self, vk: usize, t: u64) -> bool {
        if self.down_at[vk] != 0 {
            return false; // auto-repeat of a held key
        }
        self.down_at[vk] = t;
        self.downs[self.head] = t;
        self.head = (self.head + 1) % RING;
        self.n_downs = (self.n_downs + 1).min(RING);
        true
    }
    fn key_up(&mut self, vk: usize, t: u64) {
        let d = self.down_at[vk];
        self.down_at[vk] = 0;
        if d != 0 {
            self.dwells[self.dhead] = t.saturating_sub(d);
            self.dhead = (self.dhead + 1) % 8;
            self.n_dwells = (self.n_dwells + 1).min(8);
        }
    }
    /// R1 burst, R2 robotic cadence, R3 injector dwell (thresholds in ms from config).
    fn check(&self, r1_gaps: usize, r1_ms: u64) -> Option<(TimingRule, u32)> {
        if let Some(mut g) = self.gaps(r1_gaps) {
            let v: Vec<u64> = (&mut g).collect();
            if v.iter().all(|&x| x <= r1_ms * 1000) {
                return Some((
                    TimingRule::Burst,
                    (v.iter().sum::<u64>() / v.len() as u64 / 1000) as u32,
                ));
            }
        }
        if let Some(g) = self.gaps(15) {
            let v: Vec<u64> = g.collect();
            if v.iter().all(|&x| x <= 40_000) {
                let mean = v.iter().sum::<u64>() as f64 / v.len() as f64;
                let var =
                    v.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / v.len() as f64;
                if mean > 0.0 && var.sqrt() / mean < 0.3 {
                    return Some((TimingRule::Robotic, (mean / 1000.0) as u32));
                }
            }
        }
        if self.n_dwells >= 6 {
            let last6 = (0..6).map(|i| self.dwells[(self.dhead + 8 - 1 - i) % 8]);
            let v: Vec<u64> = last6.collect();
            if v.iter().all(|&d| d < 15_000) {
                return Some((TimingRule::Dwell, (v.iter().sum::<u64>() / 6 / 1000) as u32));
            }
        }
        None
    }
}

thread_local! {
    static DET: RefCell<Detector> = const { RefCell::new(Detector::new()) };
    static RECENT: RefCell<Recent> = const { RefCell::new(Recent::new()) };
}

/// 0 = Win, 1 = Ctrl, 2 = Alt.
fn mod_index(vk: usize) -> Option<usize> {
    match vk {
        0x5B | 0x5C => Some(0),
        0x11 | 0xA2 | 0xA3 => Some(1),
        0x12 | 0xA4 | 0xA5 => Some(2),
        _ => None,
    }
}

fn is_modifier(vk: usize) -> bool {
    mod_index(vk).is_some() || matches!(vk, 0x10 | 0xA0 | 0xA1)
}

fn digit(vk: u32) -> Option<u8> {
    match vk {
        0x30..=0x39 => Some((vk - 0x30) as u8),
        0x60..=0x69 => Some((vk - 0x60) as u8),
        _ => None,
    }
}

fn send(ev: Event) {
    if let Some(tx) = TX.get() {
        let _ = tx.send(ev);
    }
}

unsafe extern "system" fn hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let hook = HOOK.load(Relaxed);
    if code != HC_ACTION as i32 || lparam == 0 {
        return unsafe { CallNextHookEx(hook, code, wparam, lparam) };
    }
    let k = unsafe { &*(lparam as *const KBDLLHOOKSTRUCT) };
    let Some(shared) = SHARED.get() else {
        return unsafe { CallNextHookEx(hook, code, wparam, lparam) };
    };
    let injected = k.flags & LLKHF_INJECTED != 0;
    let up = k.flags & LLKHF_UP != 0;

    // Our own self-test key: always swallowed, never reaches an app.
    if injected && k.dwExtraInfo == SELFTEST_MAGIC {
        shared.selftest_seen.store(true, Release);
        return 1;
    }
    // Our own masked releases (see WM_RELEASE_MOD) must reach Windows.
    if injected && k.dwExtraInfo == MASK_MAGIC {
        return unsafe { CallNextHookEx(hook, code, wparam, lparam) };
    }
    if !shared.armed.load(Relaxed) {
        return unsafe { CallNextHookEx(hook, code, wparam, lparam) };
    }
    let t = now_us();
    let vk = (k.vkCode & 0xFF) as usize;
    // Lateness: Windows skips a hook that answers too slowly and lets the key through, so a
    // late hook is a leak. k.time is the event's own tick.
    if !injected {
        let lag = (unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount() })
            .wrapping_sub(k.time);
        if (150..60_000).contains(&lag) {
            shared.hook_late.fetch_add(1, Relaxed);
            shared.hook_late_max.fetch_max(lag, Relaxed);
        }
    }
    let ev = KeyEvent {
        vk: k.vkCode as u16,
        scan: k.scanCode as u16,
        flags: k.flags,
        up,
        injected,
        time: k.time,
        tick: tick_ms(),
    };

    if shared.blocking() {
        // A key whose press was delivered before the hold began must be released, or it sticks
        // (and a stuck Win/Ctrl/Alt turns later keys into shortcuts). Win and Alt are released
        // through a masked injection so the Start menu / menu bar does not open.
        if up {
            let release = DET.with(|d| {
                let mut d = d.borrow_mut();
                if d.was_delivered(vk) {
                    d.set_delivered(vk, false);
                    if let Some(i) = mod_index(vk) {
                        d.mod_down[i] = 0;
                    }
                    Some(matches!(vk, 0x5B | 0x5C | 0x12 | 0xA4 | 0xA5))
                } else {
                    None
                }
            });
            match release {
                Some(true) => {
                    let tid = HOOK_TID.load(Relaxed);
                    if tid != 0 {
                        unsafe { PostThreadMessageW(tid, WM_RELEASE_MOD, vk, 0) };
                    }
                    return 1;
                }
                Some(false) => return unsafe { CallNextHookEx(hook, code, wparam, lparam) },
                None => {}
            }
        }
        shared.keys_blocked_total.fetch_add(1, Relaxed);
        send(Event::Key(ev));
        // Unlock code: typed digits while an unknown keyboard is held. Hardware keys only
        // (injected keys could come from the on-screen keyboard driven by a BadUSB mouse).
        let want = shared.unlock_code.load(Acquire);
        if want != 0 && !injected && shared.keyboard_held() {
            DET.with(|d| {
                let mut d = d.borrow_mut();
                if d.last_want != want {
                    d.last_want = want;
                    d.code_len = 0;
                    d.digits_total = 0;
                }
                if up {
                    return;
                }
                if vk == 0x1B {
                    d.code_len = 0; // Esc clears the entry
                    shared.code_typed.store(0, Relaxed);
                    return;
                }
                let Some(n) = digit(k.vkCode) else { return };
                // Machines type digits back-to-back; a human needs more than 30 ms.
                if d.last_digit_us != 0 && t.saturating_sub(d.last_digit_us) < 30_000 {
                    d.last_digit_us = t;
                    d.code_len = 0;
                    shared.code_typed.store(0, Relaxed);
                    return;
                }
                d.last_digit_us = t;
                let i = d.code_len;
                d.code_buf[i] = n;
                d.code_len += 1;
                shared.code_typed.store(d.code_len as u32 % 6, Relaxed);
                if d.code_len < 6 {
                    return;
                }
                // A full 6-digit attempt.
                d.code_len = 0;
                let got = d.code_buf.iter().fold(0u32, |a, &x| a * 10 + x as u32);
                if got == want % 1_000_000 {
                    d.digits_total = 0;
                    send(Event::CodeAccepted(want));
                    return;
                }
                // Three wrong attempts void the code for good (not just reset a counter); the
                // bus issues a new one and locks the workstation, so guessing progress is lost.
                d.digits_total += 1;
                shared.code_misses.store(d.digits_total, Relaxed);
                if d.digits_total >= 3 {
                    d.digits_total = 0;
                    shared.unlock_code.store(0, Release);
                    send(Event::CodeExhausted);
                }
            });
        }
        DET.with(|d| d.borrow_mut().reset_timing());
        return 1;
    }

    // R0 machine chord: a BadUSB sends `GUI r` / `CTRL ALT t` as ONE USB report, so Windows
    // sees the modifier and the key a few microseconds apart. Fingers are never that tight.
    // Catching it on the chord itself blocks WIN+R before the Run box opens.
    if !injected && !up && shared.cfg.typing_guard.load(Relaxed) && !is_modifier(vk) {
        let chord_us = DET.with(|d| {
            let d = d.borrow();
            d.mod_down
                .iter()
                .filter(|&&m| m != 0)
                .map(|&m| t.saturating_sub(m))
                .min()
        });
        if let Some(gap) = chord_us {
            if gap <= CHORD_US {
                let settle = shared.cfg.settle_ms.load(Relaxed) as u64;
                if let Some(started) = shared.block_for(settle, BlockReason::TypingBurst) {
                    let until = shared.block_until.load(Acquire);
                    send(Event::Burst {
                        rule: TimingRule::Chord,
                        ms: (gap / 1000) as u32,
                    });
                    send(if started {
                        Event::BlockStart {
                            reason: BlockReason::TypingBurst,
                            until,
                        }
                    } else {
                        Event::BlockExtended {
                            reason: BlockReason::TypingBurst,
                            until,
                        }
                    });
                }
                let tid = HOOK_TID.load(Relaxed);
                if tid != 0 {
                    unsafe { PostThreadMessageW(tid, WM_SLIPPED_RULE, 0, 0) };
                }
                shared.keys_blocked_total.fetch_add(1, Relaxed);
                send(Event::Key(ev));
                return 1;
            }
        }
    }

    // Typing-speed guard: hardware keystrokes faster or more regular than a human types.
    // Injected input (password managers, AutoHotkey, OSK, IME) cannot come from a USB device.
    if !injected && shared.cfg.typing_guard.load(Relaxed) {
        let r1_gaps = shared.cfg.burst_keys.load(Relaxed).clamp(2, 30) as usize;
        let r1_ms = shared.cfg.burst_avg_ms.load(Relaxed) as u64;
        let hit = DET.with(|d| {
            let mut d = d.borrow_mut();
            if up {
                d.key_up(vk, t);
                // Dwell rule evaluates on key-up.
                return d
                    .check(r1_gaps, r1_ms)
                    .filter(|(r, _)| *r == TimingRule::Dwell);
            }
            if !d.key_down(vk, t) {
                return None;
            }
            d.check(r1_gaps, r1_ms)
        });
        if let Some((rule, ms)) = hit {
            DET.with(|d| d.borrow_mut().reset_timing());
            // What got through before the rule fired is collected outside this callback (the
            // message loop may take a lock; the hook callback must not).
            let tid = HOOK_TID.load(Relaxed);
            if tid != 0 {
                unsafe { PostThreadMessageW(tid, WM_SLIPPED_RULE, 0, 0) };
            }
            let lock = shared.cfg.lock_ms.load(Relaxed) as u64;
            if let Some(started) = shared.block_for(lock, BlockReason::TypingBurst) {
                let until = shared.block_until.load(Acquire);
                send(Event::Burst { rule, ms });
                send(if started {
                    Event::BlockStart {
                        reason: BlockReason::TypingBurst,
                        until,
                    }
                } else {
                    Event::BlockExtended {
                        reason: BlockReason::TypingBurst,
                        until,
                    }
                });
                if shared.cfg.lock_on_burst.load(Relaxed) {
                    send(Event::LockWorkstation { why: rule.label() });
                }
            }
            shared.keys_blocked_total.fetch_add(1, Relaxed);
            send(Event::Key(ev));
            return 1;
        }
    }
    if !injected {
        RECENT.with(|r| r.borrow_mut().push(ev));
        // Evidence: a Win or Ctrl+Alt shortcut reaching Windows within a minute of a USB
        // arrival. Reported outside the callback (no allocation or locks here).
        if !up
            && !is_modifier(vk)
            && tick_ms().saturating_sub(shared.last_usb_arrival.load(Relaxed)) < 60_000
        {
            let mods = DET.with(|d| {
                let d = d.borrow();
                (d.mod_down[0] != 0) as isize
                    | ((d.mod_down[1] != 0) as isize) << 1
                    | ((d.mod_down[2] != 0) as isize) << 2
            });
            if mods & 1 != 0 || mods & 6 == 6 {
                let tid = HOOK_TID.load(Relaxed);
                if tid != 0 {
                    unsafe { PostThreadMessageW(tid, WM_SHORTCUT_PASSED, vk, mods) };
                }
            }
        }
    }
    DET.with(|d| {
        let mut d = d.borrow_mut();
        d.set_delivered(vk, !up);
        if let Some(i) = mod_index(vk) {
            d.mod_down[i] = if up || injected {
                0
            } else if d.mod_down[i] == 0 {
                t
            } else {
                d.mod_down[i]
            };
        }
    });
    unsafe { CallNextHookEx(hook, code, wparam, lparam) }
}

/// Max microseconds between a modifier press and a key press for R0 (one USB report).
const CHORD_US: u64 = 4_000;

/// `WH_MOUSE_LL`: while a threat hold is active (an untrusted keyboard or mouse is held, or a
/// typing rule fired), mouse input is blocked too: a BadUSB can be a mouse. Ctrl+Alt+Del,
/// unplugging and the hook-side unlock code still work.
unsafe extern "system" fn mouse_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let hook = MHOOK.load(Relaxed);
    if code != HC_ACTION as i32 || lparam == 0 {
        return unsafe { CallNextHookEx(hook, code, wparam, lparam) };
    }
    let Some(shared) = SHARED.get() else {
        return unsafe { CallNextHookEx(hook, code, wparam, lparam) };
    };
    let m = unsafe { &*(lparam as *const MSLLHOOKSTRUCT) };
    let _injected = m.flags & LLMHF_INJECTED != 0;
    if shared.armed.load(Relaxed) && shared.mouse_blocked() {
        shared.mouse_blocked_total.fetch_add(1, Relaxed);
        return 1;
    }
    unsafe { CallNextHookEx(hook, code, wparam, lparam) }
}

fn install_new() -> Result<*mut core::ffi::c_void, u32> {
    let h = unsafe {
        SetWindowsHookExW(
            WH_KEYBOARD_LL,
            Some(hook_proc),
            GetModuleHandleW(std::ptr::null()),
            0,
        )
    };
    if h.is_null() {
        Err(unsafe { GetLastError() })
    } else {
        Ok(h)
    }
}

fn install_mouse() {
    // The mouse is never blocked any more, so no mouse hook (no cost on every mouse move).
    if !Shared::mouse_hook_needed() {
        return;
    }
    let h = unsafe {
        SetWindowsHookExW(
            WH_MOUSE_LL,
            Some(mouse_proc),
            GetModuleHandleW(std::ptr::null()),
            0,
        )
    };
    if !h.is_null() {
        let old = MHOOK.swap(h, AcqRel);
        if !old.is_null() {
            unsafe { UnhookWindowsHookEx(old) };
        }
    }
}

/// Make-before-break: the new hook is live before the old one is removed, so there is
/// no instant without a hook.
fn reinstall() -> (bool, u32) {
    match install_new() {
        Ok(h) => {
            let old = HOOK.swap(h, AcqRel);
            if !old.is_null() {
                unsafe { UnhookWindowsHookEx(old) };
            }
            install_mouse();
            if let Some(s) = SHARED.get() {
                s.hook_ok.store(true, Release);
            }
            (true, 0)
        }
        Err(e) => (!HOOK.load(Acquire).is_null(), e),
    }
}

fn uninstall() {
    let h = HOOK.swap(null_mut(), AcqRel);
    if !h.is_null() {
        unsafe { UnhookWindowsHookEx(h) };
    }
    let m = MHOOK.swap(null_mut(), AcqRel);
    if !m.is_null() {
        unsafe { UnhookWindowsHookEx(m) };
    }
    if let Some(s) = SHARED.get() {
        s.hook_ok.store(false, Release);
    }
}

/// Spawns the hook thread and returns its thread id once its message queue exists.
pub fn spawn_thread() -> Option<u32> {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("notsobadusb-hook".into())
        .spawn(move || {
            unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL) };
            let mut msg: MSG = unsafe { std::mem::zeroed() };
            // Create the message queue before anyone posts to us.
            unsafe { PeekMessageW(&mut msg, null_mut(), 0, 0, PM_NOREMOVE) };
            let tid = unsafe { GetCurrentThreadId() };
            HOOK_TID.store(tid, Release);
            let (ok, err) = reinstall();
            let _ = ready_tx.send(tid);
            send(Event::HookInstalled { ok, err });
            loop {
                let r = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
                if r == 0 || r == -1 {
                    break;
                }
                if msg.hwnd.is_null() && msg.message == WM_RELEASE_MOD {
                    release_masked(msg.wParam as u16);
                    continue;
                }
                if msg.hwnd.is_null() && msg.message == WM_SLIPPED_RULE {
                    // If a keyboard-class device arrived in the last minute: everything since
                    // the earliest such arrival, capped at 10 s back (time-bounded, cannot be
                    // hidden by pauses). Otherwise only the machine-speed run, which keeps the
                    // user's own earlier typing off the screen. The ring is cleared either way.
                    let now = tick_ms();
                    let since = super::watch::earliest_keyboard_arrival_within(60_000)
                        .map(|t| t.max(now.saturating_sub(10_000)));
                    let slipped = RECENT.with(|r| match since {
                        Some(t) => r.borrow_mut().take_after(t),
                        None => r.borrow_mut().take_burst(),
                    });
                    if !slipped.is_empty() {
                        send(Event::Slipped(slipped));
                    }
                    continue;
                }
                if msg.hwnd.is_null() && msg.message == WM_SHORTCUT_PASSED {
                    let mods = msg.lParam;
                    let mut combo = String::new();
                    if mods & 1 != 0 {
                        combo.push_str("Win+");
                    }
                    if mods & 2 != 0 {
                        combo.push_str("Ctrl+");
                    }
                    if mods & 4 != 0 {
                        combo.push_str("Alt+");
                    }
                    combo.push_str(&super::keymap::vk_name(msg.wParam as u16));
                    send(Event::ShortcutPassed { combo });
                    continue;
                }
                if msg.hwnd.is_null() && msg.message == WM_SLIPPED {
                    let slipped = RECENT.with(|r| r.borrow_mut().take_after(msg.wParam as u64));
                    if !slipped.is_empty() {
                        send(Event::Slipped(slipped));
                    }
                    continue;
                }
                if msg.hwnd.is_null() && msg.message == WM_REINSTALL {
                    let (ok, err) = reinstall();
                    if msg.wParam == 1 {
                        send(Event::HookInstalled { ok, err });
                    }
                    continue;
                }
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            uninstall();
            HOOK_TID.store(0, Release);
        })
        .ok()?;
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .ok()
}

pub fn stop_thread(tid: u32) {
    unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) };
}

/// Re-installs the hook on its thread. `announce` reports the result as an event.
pub fn request_reinstall(announce: bool) {
    let tid = HOOK_TID.load(Acquire);
    if tid != 0 {
        unsafe { PostThreadMessageW(tid, WM_REINSTALL, announce as usize, 0) };
    }
}

/// Asks the hook thread to report the keys that passed at or after `since_tick`.
pub fn request_slipped(since_tick: u64) {
    let tid = HOOK_TID.load(Acquire);
    if tid != 0 {
        unsafe { PostThreadMessageW(tid, WM_SLIPPED, since_tick as usize, 0) };
    }
}

/// Releases a Win/Alt key whose press reached Windows before a hold: a masked key first, so
/// Windows sees "Win + something" and does not open the Start menu (or the menu bar for Alt).
fn release_masked(vk: u16) {
    let mk = |v: u16, flags| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: v,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: MASK_MAGIC,
            },
        },
    };
    let inputs = [
        mk(VK_MASK, 0),
        mk(VK_MASK, KEYEVENTF_KEYUP),
        mk(vk, KEYEVENTF_KEYUP),
    ];
    unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            std::mem::size_of::<INPUT>() as i32,
        )
    };
}

/// Injects the tagged F24 press/release. The hook swallows it and sets `selftest_seen`.
pub fn inject_selftest() -> u32 {
    let mk = |flags| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: SELFTEST_VK,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: SELFTEST_MAGIC,
            },
        },
    };
    let inputs = [mk(0), mk(KEYEVENTF_KEYUP)];
    unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            std::mem::size_of::<INPUT>() as i32,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(d: &mut Detector, gaps_ms: &[u64]) -> Option<(TimingRule, u32)> {
        let mut t = 1_000_000u64;
        let mut hit = None;
        for (i, g) in gaps_ms.iter().enumerate() {
            t += g * 1000;
            let vk = 0x41 + (i % 20);
            d.key_down(vk, t);
            hit = hit.or(d.check(5, 20));
            d.key_up(vk, t + 60_000);
        }
        hit
    }

    #[test]
    fn ducky_speed_triggers_burst() {
        let mut d = Detector::new();
        assert_eq!(feed(&mut d, &[8; 10]).map(|h| h.0), Some(TimingRule::Burst));
    }

    #[test]
    fn human_typing_passes() {
        let mut d = Detector::new();
        let human = [
            180, 95, 140, 60, 210, 120, 33, 150, 90, 260, 110, 45, 175, 130, 85, 200, 70, 140,
        ];
        assert_eq!(feed(&mut d, &human), None);
    }

    #[test]
    fn auto_repeat_is_ignored() {
        let mut d = Detector::new();
        assert!(d.key_down(0x08, 1000));
        for i in 0..20 {
            assert!(!d.key_down(0x08, 1000 + i * 31_000)); // Backspace held, 31 ms repeats
        }
    }

    #[test]
    fn robotic_cadence_triggers() {
        let mut d = Detector::new();
        let jittered: Vec<u64> = (0..20).map(|i| 30 + (i % 3)).collect();
        assert_eq!(
            feed(&mut d, &jittered).map(|h| h.0),
            Some(TimingRule::Robotic)
        );
    }
}
