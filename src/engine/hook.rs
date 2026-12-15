//! `WH_KEYBOARD_LL` hook on its own thread.
//!
//! Rules for the callback (Windows silently drops hooks that are slow, see
//! `LowLevelHooksTimeout`): no I/O, no locks, no allocation beyond a channel send.

use std::cell::RefCell;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicPtr, Ordering::*};
use std::sync::mpsc::Sender;
use std::sync::{Arc, OnceLock};

use windows_sys::Win32::Foundation::{GetLastError, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetMessageW, HC_ACTION, KBDLLHOOKSTRUCT, LLKHF_INJECTED,
    LLKHF_UP, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW, SetWindowsHookExW,
    TranslateMessage, UnhookWindowsHookEx, WH_KEYBOARD_LL, WM_APP, WM_QUIT,
};

use super::{BlockReason, Event, KeyEvent, SELFTEST_MAGIC, SELFTEST_VK, Shared};
use crate::win::tick_ms;

const WM_REINSTALL: u32 = WM_APP + 1;

static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();
static TX: OnceLock<Sender<Event>> = OnceLock::new();
static HOOK: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());

pub fn init(shared: Arc<Shared>, tx: Sender<Event>) {
    let _ = SHARED.set(shared);
    let _ = TX.set(tx);
}

/// Typing-burst detector state. Only ever touched on the hook thread.
struct Burst {
    /// Message times of the last keydowns (ring).
    times: [u32; 64],
    len: usize,
    head: usize,
    /// Virtual keys currently held, to ignore auto-repeat.
    held: [u64; 4],
}

impl Burst {
    const fn new() -> Self {
        Burst { times: [0; 64], len: 0, head: 0, held: [0; 4] }
    }
    fn is_held(&self, vk: u32) -> bool {
        let vk = (vk & 0xFF) as usize;
        self.held[vk / 64] & (1 << (vk % 64)) != 0
    }
    fn set_held(&mut self, vk: u32, on: bool) {
        let vk = (vk & 0xFF) as usize;
        if on {
            self.held[vk / 64] |= 1 << (vk % 64);
        } else {
            self.held[vk / 64] &= !(1 << (vk % 64));
        }
    }
    fn push(&mut self, t: u32) {
        self.times[self.head] = t;
        self.head = (self.head + 1) % self.times.len();
        self.len = (self.len + 1).min(self.times.len());
    }
    fn reset(&mut self) {
        self.len = 0;
    }
    /// Mean interval (ms) across the last `n` keydowns, if we have that many.
    fn mean_interval(&self, n: usize) -> Option<u32> {
        let n = n.clamp(2, self.times.len());
        if self.len < n {
            return None;
        }
        let cap = self.times.len();
        let newest = self.times[(self.head + cap - 1) % cap];
        let oldest = self.times[(self.head + cap - n) % cap];
        Some(newest.wrapping_sub(oldest) / (n as u32 - 1))
    }
}

thread_local! {
    static BURST: RefCell<Burst> = const { RefCell::new(Burst::new()) };
}

unsafe extern "system" fn hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let hook = HOOK.load(Relaxed);
    if code != HC_ACTION as i32 || lparam == 0 {
        return unsafe { CallNextHookEx(hook, code, wparam, lparam) };
    }
    let k = unsafe { &*(lparam as *const KBDLLHOOKSTRUCT) };
    let (Some(shared), Some(tx)) = (SHARED.get(), TX.get()) else {
        return unsafe { CallNextHookEx(hook, code, wparam, lparam) };
    };
    let injected = k.flags & LLKHF_INJECTED != 0;
    let up = k.flags & LLKHF_UP != 0;

    // Our own self-test key: always swallow, never let it reach an app.
    if injected && k.dwExtraInfo == SELFTEST_MAGIC {
        shared.selftest_seen.store(true, Release);
        return 1;
    }
    if !shared.armed.load(Relaxed) {
        return unsafe { CallNextHookEx(hook, code, wparam, lparam) };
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
        shared.keys_blocked_total.fetch_add(1, Relaxed);
        let _ = tx.send(Event::Key(ev));
        BURST.with(|b| b.borrow_mut().reset());
        return 1;
    }

    // Typing-speed guard: hardware keystrokes arriving faster than a human can type.
    // Injected input (password managers, AutoHotkey, remote desktop) is not a BadUSB.
    if !injected && shared.cfg.typing_guard.load(Relaxed) {
        let window = shared.cfg.burst_keys.load(Relaxed) as usize;
        let limit = shared.cfg.burst_avg_ms.load(Relaxed);
        let hit = BURST.with(|b| {
            let mut b = b.borrow_mut();
            if up {
                b.set_held(k.vkCode, false);
                return None;
            }
            if b.is_held(k.vkCode) {
                return None; // auto-repeat of a held key
            }
            b.set_held(k.vkCode, true);
            b.push(k.time);
            match b.mean_interval(window) {
                Some(avg) if avg <= limit => {
                    b.reset();
                    Some(avg)
                }
                _ => None,
            }
        });
        if let Some(avg) = hit {
            let lock = shared.cfg.lock_ms.load(Relaxed) as u64;
            if let Some(started) = shared.block_for(lock, BlockReason::TypingBurst) {
                let until = shared.block_until.load(Acquire);
                let _ = tx.send(Event::Burst { keys: window as u32, avg_ms: avg });
                let _ = tx.send(if started {
                    Event::BlockStart { reason: BlockReason::TypingBurst, until }
                } else {
                    Event::BlockExtended { reason: BlockReason::TypingBurst, until }
                });
            }
            shared.keys_blocked_total.fetch_add(1, Relaxed);
            let _ = tx.send(Event::Key(ev));
            return 1;
        }
    }
    unsafe { CallNextHookEx(hook, code, wparam, lparam) }
}

fn install() -> (bool, u32) {
    let h = unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook_proc), GetModuleHandleW(std::ptr::null()), 0) };
    let err = if h.is_null() { unsafe { GetLastError() } } else { 0 };
    HOOK.store(h, Release);
    if let Some(s) = SHARED.get() {
        s.hook_ok.store(!h.is_null(), Release);
    }
    (!h.is_null(), err)
}

fn uninstall() {
    let h = HOOK.swap(null_mut(), AcqRel);
    if !h.is_null() {
        unsafe { UnhookWindowsHookEx(h) };
    }
    if let Some(s) = SHARED.get() {
        s.hook_ok.store(false, Release);
    }
}

/// Spawns the hook thread and returns its thread id once its message queue exists.
pub fn spawn_thread() -> Option<u32> {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("goodusb-hook".into())
        .spawn(move || {
            let mut msg: MSG = unsafe { std::mem::zeroed() };
            // Create the message queue before anyone posts to us.
            unsafe { PeekMessageW(&mut msg, null_mut(), 0, 0, PM_NOREMOVE) };
            let tid = unsafe { GetCurrentThreadId() };
            let (ok, err) = install();
            let _ = ready_tx.send(tid);
            if let Some(tx) = TX.get() {
                let _ = tx.send(Event::HookInstalled { ok, err });
            }
            loop {
                let r = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
                if r == 0 || r == -1 {
                    break;
                }
                if msg.hwnd.is_null() && msg.message == WM_REINSTALL {
                    uninstall();
                    let (ok, err) = install();
                    if let Some(tx) = TX.get() {
                        let _ = tx.send(Event::HookInstalled { ok, err });
                    }
                    continue;
                }
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            uninstall();
        })
        .ok()?;
    ready_rx.recv_timeout(std::time::Duration::from_secs(2)).ok()
}

pub fn stop_thread(tid: u32) {
    unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) };
}

pub fn reinstall(tid: u32) {
    unsafe { PostThreadMessageW(tid, WM_REINSTALL, 0, 0) };
}

/// Injects the tagged F24 press/release. The hook swallows it and sets `selftest_seen`.
pub fn inject_selftest() -> u32 {
    let mk = |flags| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT { wVk: SELFTEST_VK, wScan: 0, dwFlags: flags, time: 0, dwExtraInfo: SELFTEST_MAGIC },
        },
    };
    let inputs = [mk(0), mk(KEYEVENTF_KEYUP)];
    unsafe { SendInput(inputs.len() as u32, inputs.as_ptr(), std::mem::size_of::<INPUT>() as i32) }
}
