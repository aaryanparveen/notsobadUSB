//! Notification-area icon, hosted on the watcher thread's hidden window.
//! The icon itself is pixel art drawn at runtime, so it reflects shield state.

use std::ptr::null_mut;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicPtr, AtomicU32, Ordering::*};
use std::sync::mpsc::Sender;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, DestroyIcon, DestroyMenu, GetCursorPos, GetSystemMetrics, HICON,
    IsIconic, MF_SEPARATOR, MF_STRING, PostMessageW, RegisterWindowMessageW, SM_CXSMICON, SW_RESTORE, SW_SHOW,
    SetForegroundWindow, ShowWindow, TPM_BOTTOMALIGN, TPM_RIGHTBUTTON, TrackPopupMenu, WM_APP, WM_COMMAND,
    WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP,
};

use crate::engine::Event;
use crate::win::wide;

pub const WM_TRAY: u32 = WM_APP + 10;

pub const CMD_OPEN: u32 = 1;
pub const CMD_TOGGLE_ARM: u32 = 2;
pub const CMD_SELFTEST: u32 = 3;
pub const CMD_LOCK: u32 = 4;
pub const CMD_QUIT: u32 = 9;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum TrayState {
    Off = 0,
    Armed = 1,
    Settling = 2,
    Danger = 3,
}

static TX: OnceLock<Sender<Event>> = OnceLock::new();
static MAIN: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());
static STATE: AtomicU32 = AtomicU32::new(0);
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);
static ICON: Mutex<usize> = Mutex::new(0);

pub fn set_sender(tx: Sender<Event>) {
    let _ = TX.set(tx);
}

/// Remembers the main egui window so the tray can bring it back.
pub fn set_main_window(hwnd: HWND) {
    MAIN.store(hwnd, Release);
}

pub fn show_main() {
    let h = MAIN.load(Acquire);
    if h.is_null() {
        return;
    }
    unsafe {
        ShowWindow(h, if IsIconic(h) != 0 { SW_RESTORE } else { SW_SHOW });
        SetForegroundWindow(h);
    }
}

// ------------------------------------------------------------------- icon art

/// 16x16 shield silhouette; '#' = outline, '+' = fill.
const SHIELD: [&str; 16] = [
    "................",
    "..############..",
    "..#++++++++++#..",
    "..#++++++++++#..",
    "..#++++++++++#..",
    "..#++++++++++#..",
    "..#++++++++++#..",
    "..#++++++++++#..",
    "..#++++++++++#..",
    "...#++++++++#...",
    "...#++++++++#...",
    "....#++++++#....",
    ".....#++++#.....",
    "......#++#......",
    ".......##.......",
    "................",
];

const BAYER4: [[u8; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];

fn state_colors(s: TrayState) -> ([u8; 3], u8) {
    // (ink colour, fill density 0..16)
    match s {
        TrayState::Off => ([0x8A, 0x8A, 0x84], 0),
        TrayState::Armed => ([0x9E, 0xE0, 0x6B], 6),
        TrayState::Settling => ([0xF2, 0xB1, 0x3A], 10),
        TrayState::Danger => ([0xFF, 0x4D, 0x3D], 16),
    }
}

fn make_icon(s: TrayState) -> HICON {
    let size = unsafe { GetSystemMetrics(SM_CXSMICON) }.clamp(16, 64) as usize;
    let scale = (size / 16).max(1);
    let (ink, density) = state_colors(s);
    let mut bgra = vec![0u8; size * size * 4];
    let off = (size - 16 * scale) / 2;
    for y in 0..16 {
        let row = SHIELD[y].as_bytes();
        for x in 0..16 {
            let on = match row[x] {
                b'#' => true,
                b'+' => BAYER4[y % 4][x % 4] < density,
                _ => false,
            };
            if !on {
                continue;
            }
            for dy in 0..scale {
                for dx in 0..scale {
                    let px = off + x * scale + dx;
                    let py = off + y * scale + dy;
                    let i = (py * size + px) * 4;
                    bgra[i] = ink[2];
                    bgra[i + 1] = ink[1];
                    bgra[i + 2] = ink[0];
                    bgra[i + 3] = 255;
                }
            }
        }
    }
    let and_mask = vec![0u8; size * size / 8];
    unsafe {
        CreateIcon(GetModuleHandleW(std::ptr::null()), size as i32, size as i32, 1, 32, and_mask.as_ptr(), bgra.as_ptr())
    }
}

fn tooltip(s: TrayState) -> &'static str {
    match s {
        TrayState::Off => "notsobadUSB: shield off",
        TrayState::Armed => "notsobadUSB: armed",
        TrayState::Settling => "notsobadUSB: keyboard held while a device settles",
        TrayState::Danger => "notsobadUSB: UNKNOWN KEYBOARD, keyboard locked",
    }
}

fn nid(hwnd: HWND, s: TrayState, icon: HICON) -> NOTIFYICONDATAW {
    let mut n: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    n.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    n.hWnd = hwnd;
    n.uID = 1;
    n.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    n.uCallbackMessage = WM_TRAY;
    n.hIcon = icon;
    let tip = wide(tooltip(s));
    let len = tip.len().min(n.szTip.len());
    n.szTip[..len].copy_from_slice(&tip[..len]);
    n
}

fn swap_icon(new: HICON) {
    let mut cur = ICON.lock().unwrap();
    if *cur != 0 {
        unsafe { DestroyIcon(*cur as HICON) };
    }
    *cur = new as usize;
}

pub fn install(hwnd: HWND) {
    let m = wide("TaskbarCreated");
    TASKBAR_CREATED.store(unsafe { RegisterWindowMessageW(m.as_ptr()) }, Relaxed);
    // When the app runs elevated, UIPI drops messages from the (non-elevated) taskbar: allow
    // exactly the tray callback and TaskbarCreated, nothing else.
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{ChangeWindowMessageFilterEx, MSGFLT_ALLOW};
        unsafe {
            ChangeWindowMessageFilterEx(hwnd, WM_TRAY, MSGFLT_ALLOW, std::ptr::null_mut());
            ChangeWindowMessageFilterEx(hwnd, TASKBAR_CREATED.load(Relaxed), MSGFLT_ALLOW, std::ptr::null_mut());
        }
    }
    let s = state_from(STATE.load(Relaxed));
    let icon = make_icon(s);
    let n = nid(hwnd, s, icon);
    unsafe { Shell_NotifyIconW(NIM_ADD, &n) };
    swap_icon(icon);
}

pub fn remove(hwnd: HWND) {
    let n = nid(hwnd, TrayState::Off, null_mut());
    unsafe { Shell_NotifyIconW(NIM_DELETE, &n) };
    swap_icon(null_mut());
}

fn state_from(v: u32) -> TrayState {
    match v {
        1 => TrayState::Armed,
        2 => TrayState::Settling,
        3 => TrayState::Danger,
        _ => TrayState::Off,
    }
}

/// Updates the icon if the state changed. Callable from any thread.
pub fn set_state(s: TrayState) {
    if STATE.swap(s as u32, AcqRel) == s as u32 {
        return;
    }
    let hwnd = crate::engine::watch::hwnd();
    if hwnd.is_null() {
        return;
    }
    let icon = make_icon(s);
    let n = nid(hwnd, s, icon);
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) };
    swap_icon(icon);
}

fn send(cmd: u32) {
    if let Some(tx) = TX.get() {
        let _ = tx.send(Event::Tray(cmd));
    }
}

fn menu(hwnd: HWND) {
    unsafe {
        let m = CreatePopupMenu();
        let state = STATE.load(Relaxed);
        let armed = state != 0;
        let locked = state == TrayState::Danger as u32;
        let all: [(u32, &str); 4] = [
            (CMD_OPEN, "Open notsobadUSB"),
            (CMD_TOGGLE_ARM, if armed { "Turn shield off" } else { "Turn shield on" }),
            (CMD_LOCK, "Lock keyboard 60 s"),
            (CMD_SELFTEST, "Run self-test"),
        ];
        // While a keyboard is locked the menu offers nothing that could release it.
        let items: &[(u32, &str)] = if locked { &all[..1] } else { &all };
        for &(id, label) in items {
            let w = wide(label);
            AppendMenuW(m, MF_STRING, id as usize, w.as_ptr());
        }
        if !locked {
            AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
            let q = wide("Quit");
            AppendMenuW(m, MF_STRING, CMD_QUIT as usize, q.as_ptr());
        }
        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, std::ptr::null());
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(m);
    }
}

/// Window-procedure hook for tray traffic. Returns `Some` when handled.
pub fn handle_message(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> Option<LRESULT> {
    if msg == WM_TRAY {
        match lparam as u32 {
            WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                show_main();
                send(CMD_OPEN);
            }
            WM_RBUTTONUP => menu(hwnd),
            _ => {}
        }
        return Some(0);
    }
    if msg == WM_COMMAND {
        let id = (wparam & 0xFFFF) as u32;
        if id == CMD_OPEN {
            show_main();
        }
        send(id);
        return Some(0);
    }
    let tc = TASKBAR_CREATED.load(Relaxed);
    if tc != 0 && msg == tc {
        install(hwnd); // Explorer restarted
        return Some(0);
    }
    None
}
