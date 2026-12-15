//! The elevated side of the gate: `notsobadusb.exe --gate <command>`, launched through UAC.
//! This is the ONLY path that loosens security. It never trusts what the unelevated app
//! says about a device: it re-reads the device itself and shows its own confirmation
//! (an elevated window, which unelevated processes cannot drive with SendInput).

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HWND, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, IDYES, MB_ICONQUESTION, MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO, MessageBoxW, SW_HIDE, SendMessageW, WM_COMMAND,
};

use super::{Mode, policy, service};
use crate::win::wide;

pub const EXIT_OK: u32 = 0;
pub const EXIT_ERROR: u32 = 1;
pub const EXIT_DECLINED: u32 = 2;
pub const EXIT_REVERTED: u32 = 3;

/// Appends a line to `<Program Files>\notsobadUSB\gate.log` (helper and service). Only
/// privileged processes write it, and only into the admin-only install folder: a log in a
/// user-writable folder could be pre-planted as a link to a system file.
pub fn log_line(s: &str) {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    if !super::is_elevated() {
        return;
    }
    let Ok(dir) = super::service::ensure_install_dir() else { return };
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let path = dir.join("gate.log");
    if let Ok(md) = std::fs::symlink_metadata(&path) {
        if md.file_type().is_symlink() {
            return;
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path) {
        let _ = writeln!(f, "{} {}", crate::win::local_timestamp(), s);
    }
}

pub fn gate_log_path() -> std::path::PathBuf {
    super::service::install_dir().join("gate.log")
}

/// Runs this exe elevated with `args` (UAC prompt) and waits. Returns its exit code;
/// `Err` if the user declined the UAC prompt or it could not start.
pub fn run_elevated(args: &str) -> Result<u32, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let file = wide(&exe.display().to_string());
    let params = wide(args);
    let verb = wide("runas");
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = SW_HIDE;
    if unsafe { ShellExecuteExW(&mut sei) } == 0 {
        let e = unsafe { GetLastError() };
        return Err(if e == 1223 { "You declined the administrator prompt.".into() } else { format!("could not start the elevated helper (error {e})") });
    }
    if sei.hProcess.is_null() {
        return Err("no process handle".into());
    }
    let mut code = EXIT_ERROR;
    unsafe {
        if WaitForSingleObject(sei.hProcess, INFINITE) == WAIT_OBJECT_0 {
            GetExitCodeProcess(sei.hProcess, &mut code);
        }
        CloseHandle(sei.hProcess);
    }
    Ok(code)
}

fn ask(caption: &str, text: &str, warn: bool) -> bool {
    let c = wide(caption);
    let t = wide(text);
    let icon = if warn { MB_ICONWARNING } else { MB_ICONQUESTION };
    unsafe { MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), MB_YESNO | icon | MB_TOPMOST | MB_SETFOREGROUND) == IDYES }
}

/// Yes/No dialog that answers "No" by itself after `secs` (keep-or-revert).
fn ask_with_timeout(caption: &str, text: &str, secs: u64) -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    let cap = caption.to_string();
    let txt = text.to_string();
    std::thread::spawn(move || {
        let _ = tx.send(ask(&cap, &txt, true));
    });
    match rx.recv_timeout(std::time::Duration::from_secs(secs)) {
        Ok(v) => v,
        Err(_) => {
            // Press "No" on the dialog for the user, then wait for the thread to finish.
            let c = wide(caption);
            let h: HWND = unsafe { FindWindowW(wide("#32770").as_ptr(), c.as_ptr()) };
            if !h.is_null() {
                unsafe { SendMessageW(h, WM_COMMAND, 7 /* IDNO */, 0) };
            }
            let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
            false
        }
    }
}

fn console(s: &str) {
    println!("{s}");
    log_line(s);
}

/// `--gate <cmd> ...` dispatcher. Returns the process exit code.
pub fn cli(args: &[String]) -> u32 {
    let cmd = args.first().map(String::as_str).unwrap_or("status");
    let mut log = |s: &str| console(s);
    match cmd {
        "status" => {
            let s = super::state();
            console(&format!(
                "gate: {} · allowlist {} · one-time approvals {} · service {} · self-test {}",
                if s.enabled { "ENABLED" } else { "off" },
                s.allow_count,
                s.once,
                s.service.label(),
                s.self_test.unwrap_or_else(|| "never run".into())
            ));
            if s.foreign_policy {
                console("note: a device-install policy that notsobadUSB did not write is present; it will be backed up and restored exactly");
            }
            EXIT_OK
        }
        "plan" => {
            let p = policy::plan();
            console(&format!("dry run: would allowlist {} present devices by exact instance ID", p.allow.len()));
            console(&format!("would deny device IDs: {}", p.deny_ids.join(", ")));
            console(&format!("would deny setup classes: {}", p.deny_classes.join(", ")));
            console("would set AllowDenyLayered=1, DenyRemovableDevices=1; never retroactive");
            console(if p.existing_policy { "existing policy found: would be backed up and restored on disable" } else { "no existing policy" });
            EXIT_OK
        }
        _ if !super::is_elevated() => {
            console("this command needs an elevated (administrator) process");
            EXIT_ERROR
        }
        "enable" => {
            log_line("enable requested");
            match policy::enable(&mut log) {
                Ok(msg) => {
                    console(&msg);
                    if let Err(e) = service::install() {
                        console(&format!("service install failed: {e} (one-time approvals will not auto-revoke)"));
                    }
                    let keep = ask_with_timeout(
                        "notsobadUSB: keep the quarantine gate?",
                        "The quarantine gate is ON. New USB devices now wait for your approval with no drivers loaded. Everything already connected keeps working.\n\nCan you still use your keyboard and mouse?\n\nYes keeps the gate. No, or no answer within 30 seconds, turns it back off.",
                        30,
                    );
                    if keep {
                        console("kept");
                        EXIT_OK
                    } else {
                        let _ = policy::disable(&mut log);
                        let _ = service::uninstall();
                        console("reverted");
                        EXIT_REVERTED
                    }
                }
                Err(e) => {
                    console(&e);
                    EXIT_ERROR
                }
            }
        }
        "selftest" => {
            log_line("standalone self-test requested");
            match super::selftest::standalone(&mut log) {
                Ok(m) => {
                    console(&format!("RESULT: PASS: {m}"));
                    EXIT_OK
                }
                Err(e) => {
                    console(&format!("RESULT: FAIL: {e}"));
                    EXIT_ERROR
                }
            }
        }
        "disable" => {
            log_line("disable requested");
            let r = policy::disable(&mut log);
            let _ = service::uninstall();
            match r {
                Ok(()) => {
                    console("gate off; previous policy restored");
                    EXIT_OK
                }
                Err(e) => {
                    console(&e);
                    EXIT_ERROR
                }
            }
        }
        "approve" => {
            let (Some(id), Some(mode)) = (args.get(1), args.get(2).and_then(|m| Mode::parse(m))) else {
                console("usage: --gate approve <USB instance id> <full|storage|hid> [always]");
                return EXIT_ERROR;
            };
            if !super::safe_instance_id(id) || args.len() > 4 {
                console("refused: malformed instance ID or extra arguments");
                return EXIT_ERROR;
            }
            if let Err(e) = policy::validate_root(id) {
                console(&e);
                return EXIT_ERROR;
            }
            // Re-read the device here; never trust the requester's description.
            let r = crate::device::inspect(id, &crate::device::risk::Behaviour::default());
            let mut always = args.get(3).map(|s| s == "always").unwrap_or(false);
            let mut note = String::new();
            if always && !r.serial_is_unique {
                always = false;
                note = "\n\nThis device has no unique serial number, so the approval is one-time only (another device with the same IDs on this port would inherit it).".into();
            }
            let funcs = crate::ui::rail::surface_words(Some(&r));
            let text = format!(
                "Allow this device?\n\n{}\n{} · {}\nClaims to be: {} / {}\nUSB functions: {}\nVerdict: {} ({})\n\nAllow: {}\nFor: {}{}",
                r.title,
                r.vid_pid(),
                r.vendor_label,
                r.claimed_manufacturer.as_deref().unwrap_or("-"),
                r.claimed_product.as_deref().unwrap_or("-"),
                interface_summary(&r),
                r.risk.level.label(),
                r.risk.summary,
                mode.label(),
                if always { "always (remembered by serial number)" } else { "this time only (revoked when unplugged)" },
                note
            );
            let _ = funcs;
            if !ask("notsobadUSB: approve USB device", &text, r.risk.level >= crate::device::risk::Level::Caution) {
                console("declined");
                return EXIT_DECLINED;
            }
            match policy::approve(id, mode, always, &mut log) {
                Ok(ids) => {
                    console(&format!("approved {} node(s)", ids.len()));
                    EXIT_OK
                }
                Err(e) => {
                    console(&e);
                    EXIT_ERROR
                }
            }
        }
        other => {
            console(&format!("unknown gate command: {other}"));
            EXIT_ERROR
        }
    }
}

fn interface_summary(r: &crate::device::DeviceReport) -> String {
    let Some(c) = r.usb.as_ref().and_then(|u| u.config.as_ref()) else { return "unknown (descriptors unreadable)".into() };
    let mut v: Vec<String> = c
        .interfaces
        .iter()
        .filter(|i| i.alt == 0)
        .map(|i| crate::device::ids::interface_triple(i.class, i.subclass, i.protocol).unwrap_or(crate::device::ids::class_name(i.class)).to_string())
        .collect();
    v.dedup();
    v.join(", ")
}
