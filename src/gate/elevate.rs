//! The elevated side of the gate: `notsobadusb.exe --gate <command>`, launched through UAC.
//! This is the ONLY path that loosens security. It never trusts what the unelevated app
//! says about a device: it re-reads the device itself and shows its own confirmation
//! (an elevated window, which unelevated processes cannot drive with SendInput).

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HWND, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_ICONWARNING, MB_SETFOREGROUND,
    MB_TOPMOST, MB_YESNO, MessageBoxW, SW_HIDE, SendMessageW, WM_COMMAND,
};

use super::{Mode, policy};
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
    // Never creates the folder: the log exists only while the helper is installed.
    let Some(dir) = super::service::existing_install_dir() else {
        return;
    };
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let path = dir.join("gate.log");
    if let Ok(md) = std::fs::symlink_metadata(&path) {
        if md.file_type().is_symlink() {
            return;
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
    {
        let _ = writeln!(f, "{} {}", crate::win::local_timestamp(), s);
    }
}

pub fn gate_log_path() -> std::path::PathBuf {
    super::service::install_dir().join("gate.log")
}

/// Runs this exe elevated with `args` (UAC prompt) and waits. Returns its exit code;
/// `Err` if the user declined the UAC prompt or it could not start.
/// The installed helper, whatever its build (enough for turning the gate off).
pub fn installed_exe() -> Option<std::path::PathBuf> {
    let exe = super::service::existing_install_dir()?.join("notsobadusb.exe");
    exe.is_file().then_some(exe)
}

/// Which binary to elevate for a gate action, and with what arguments:
/// - enable: nothing is installed while the gate is off, so this app's exe installs the
///   helper and runs `enable` from the installed (admin-only) copy in the same elevation.
/// - approve: the installed copy (re-installed first if this app is a newer build).
/// - disable: the installed copy, which removes itself; this exe only if it is missing.
pub fn elevation_for(action: &str, args: &str) -> Result<(std::path::PathBuf, String), String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let install_then = || args.replacen("--gate ", "--gate install-then ", 1);
    Ok(match action {
        "enable" => (me, install_then()),
        "approve" => match installed_matches() {
            Some(p) => (p, args.to_string()),
            None => (me, install_then()),
        },
        // From an app already running as admin, this exe removes the helper folder at once.
        // Otherwise the installed copy (it schedules removing its own folder).
        "disable" if super::is_elevated() => (me, args.to_string()),
        "disable" => (installed_exe().unwrap_or(me), args.to_string()),
        _ => (me, args.to_string()),
    })
}

/// Starts this exe again elevated with the same arguments (the app's "Run as administrator").
/// Returns false if the prompt was declined or failed.
pub fn relaunch_elevated(args: &[String]) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let params: Vec<String> = args
        .iter()
        .filter(|a| a.starts_with("--") && a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        .cloned()
        .collect();
    let file = wide(&exe.display().to_string());
    let p = wide(&params.join(" "));
    let verb = wide("runas");
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOASYNC;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = p.as_ptr();
    sei.nShow = 1; // SW_SHOWNORMAL
    unsafe { ShellExecuteExW(&mut sei) != 0 }
}

pub fn run_elevated(exe: &std::path::Path, args: &str) -> Result<u32, String> {
    // The helper's confirmation dialogs must be able to come to the front (Windows keeps a
    // background process from stealing focus; the app is in front and lets it).
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(
            u32::MAX, /* ASFW_ANY */
        )
    };
    // Already admin (Run as administrator): start the helper directly, no prompt.
    if super::is_elevated() {
        use std::os::windows::process::CommandExt;
        return std::process::Command::new(exe)
            .raw_arg(args)
            .status()
            .map(|s| s.code().unwrap_or(EXIT_ERROR as i32) as u32)
            .map_err(|e| format!("could not start the helper: {e}"));
    }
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
        return Err(if e == 1223 {
            "You declined the administrator prompt.".into()
        } else {
            format!("could not start the elevated helper (error {e})")
        });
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
    let icon = if warn {
        MB_ICONWARNING
    } else {
        MB_ICONQUESTION
    };
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            t.as_ptr(),
            c.as_ptr(),
            MB_YESNO | icon | MB_TOPMOST | MB_SETFOREGROUND | if warn { MB_DEFBUTTON2 } else { 0 },
        ) == IDYES
    }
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
                unsafe {
                    SendMessageW(h, WM_COMMAND, 7 /* IDNO */, 0)
                };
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

/// Shows a result in a dialog when there is no console to print it to (launched from the
/// app through UAC): the gate log is deleted with the helper when the gate turns off.
fn show(caption: &str, s: &str, error: bool) {
    use windows_sys::Win32::System::Console::GetConsoleWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_ICONINFORMATION, MB_OK};
    if unsafe { GetConsoleWindow() }.is_null() {
        let c = wide(caption);
        let t = wide(s);
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                t.as_ptr(),
                c.as_ptr(),
                MB_OK
                    | MB_TOPMOST
                    | MB_SETFOREGROUND
                    | if error {
                        MB_ICONERROR
                    } else {
                        MB_ICONINFORMATION
                    },
            )
        };
    }
}

fn fail(s: &str) -> u32 {
    console(s);
    show("notsobadUSB gate", s, true);
    EXIT_ERROR
}

/// Reads our stdin as lines of at most 4 KiB until EOF; a longer line is thrown away whole.
fn commands(on_line: &mut dyn FnMut(&str)) {
    use std::io::{BufRead, Read};
    let stdin = std::io::stdin();
    let mut r = stdin.lock();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match (&mut r).take(4097).read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if !buf.ends_with(b"\n") {
            if buf.len() <= 4096 {
                return; // EOF inside a line
            }
            // Over-long: drop the rest of it.
            loop {
                buf.clear();
                match (&mut r).take(4096).read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(_) if buf.ends_with(b"\n") => break,
                    Ok(_) => {}
                }
            }
            continue;
        }
        if let Ok(line) = std::str::from_utf8(&buf) {
            on_line(line.trim_end_matches(['\r', '\n']));
        }
    }
}

/// Takes the gate lock for a change; refuses while another change runs.
fn take_lock() -> Result<super::Lock, u32> {
    match super::lock(120_000) {
        super::Lock::Busy => Err(fail(
            "another gate change is still running; try again in a minute",
        )),
        l => Ok(l),
    }
}

/// After the gate is off: remove the helper, its service, its log and our HKLM key.
fn cleanup_if_off(log: policy::Log) -> Result<(), String> {
    if policy::phase() != policy::Phase::Off {
        return Ok(());
    }
    super::remove_legacy_program_data();
    let mut r = super::service::remove_all();
    if !super::reg::delete_tree(super::APP_KEY) && r.is_ok() {
        r = Err(format!("could not delete HKLM\\{}", super::APP_KEY));
    }
    match &r {
        Ok(()) => log("helper, service and log removed; nothing of the gate is left on this PC"),
        Err(e) => log(e),
    }
    r
}

/// True when this process runs from the admin-only install folder.
fn running_installed() -> bool {
    let inst = super::service::install_dir().join("notsobadusb.exe");
    std::env::current_exe()
        .map(|e| {
            e.eq(&inst)
                || e.to_string_lossy()
                    .eq_ignore_ascii_case(&inst.to_string_lossy())
        })
        .unwrap_or(false)
}

/// The binary the GUI should elevate: the installed copy if it is the same build as the
/// running app, otherwise None (the caller elevates itself with `install-then`).
pub fn installed_matches() -> Option<std::path::PathBuf> {
    let inst = super::service::install_dir().join("notsobadusb.exe");
    let me = std::env::current_exe().ok()?;
    let a = std::fs::read(&inst).ok()?;
    let b = std::fs::read(&me).ok()?;
    (a == b).then_some(inst)
}

fn has(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// `--gate <cmd> ...` dispatcher. Returns the process exit code.
pub fn cli(args: &[String]) -> u32 {
    let cmd = args.first().map(String::as_str).unwrap_or("status");
    let mut log = |s: &str| console(s);
    match cmd {
        "status" => {
            let s = super::state();
            println!(
                "gate: {} · allowlist {} · one-time approvals {} · service {} · self-test {}{}",
                s.phase,
                s.allow_count,
                s.once,
                s.service.label(),
                s.self_test.clone().unwrap_or_else(|| "never run".into()),
                s.integrity
                    .as_ref()
                    .map(|i| format!(" · INTEGRITY: {i}"))
                    .unwrap_or_default()
            );
            if s.orphaned {
                println!(
                    "note: the gate's own policy is still in force but its records are gone; turning the gate on or off clears it"
                );
            } else if s.foreign_policy {
                println!("note: a device-install policy that notsobadUSB did not write is present");
            }
            EXIT_OK
        }
        "plan" => {
            let p = policy::plan(has(args, "--hid-friendly"));
            println!(
                "dry run ({} mode):",
                if p.hid_friendly {
                    "keyboard-friendly"
                } else {
                    "strict"
                }
            );
            println!(
                "  allowlist {} devices that have drivers now (exact instance IDs)",
                p.allow.len()
            );
            println!(
                "  forget {} remembered USB devices so they are checked again when plugged in",
                p.phantoms.len()
            );
            for ph in p
                .phantoms
                .iter()
                .filter(|x| x.to_uppercase().starts_with("USB\\") && !x.contains("&MI_"))
                .take(40)
            {
                println!("    {ph}");
            }
            println!("  deny device IDs: {}", p.deny_ids.join(", "));
            println!("  deny setup classes: {}", p.deny_classes.join(", "));
            println!(
                "  allow classes (monitors, printers): {}",
                p.allow_classes.join(", ")
            );
            println!("  AllowDenyLayered=1, DenyRemovableDevices=1, never retroactive");
            if !p.foreign.is_empty() {
                println!(
                    "  CONSENT NEEDED, existing weakening policy: {}",
                    p.foreign.join("; ")
                );
            }
            EXIT_OK
        }
        _ if !super::is_elevated() => {
            println!("this command needs an elevated (administrator) process");
            EXIT_ERROR
        }
        // Turning the gate on: copy ourselves into the admin-only install folder, run the
        // command from THAT copy (inherits this elevation: one prompt), and if the gate ends
        // up off (failed, declined, reverted) remove the helper again.
        "install-then" => {
            if !matches!(
                args.get(1).map(String::as_str),
                Some("enable" | "approve" | "capture-test" | "capture" | "sandbox")
            ) {
                return fail(
                    "install-then only runs enable, approve, capture-test, capture or sandbox",
                );
            }
            // Start the service now only if the gate is already on (approve); after an
            // enable it is started once the gate is on (below).
            let on = policy::phase() == policy::Phase::On;
            if let Err(e) = super::service::install(on) {
                let _ = cleanup_if_off(&mut log);
                return fail(&format!("install failed: {e}"));
            }
            let inst = super::service::install_dir().join("notsobadusb.exe");
            let code = match std::process::Command::new(&inst)
                .arg("--gate")
                .args(&args[1..])
                .status()
            {
                Ok(st) => st.code().unwrap_or(EXIT_ERROR as i32) as u32,
                Err(e) => {
                    console(&format!("could not run the installed helper: {e}"));
                    EXIT_ERROR
                }
            };
            let on = {
                let _g = super::lock(120_000);
                let on = policy::phase() == policy::Phase::On;
                if on {
                    if let Err(e) = super::service::start() {
                        show(
                            "notsobadUSB gate",
                            &format!("the gate is on, but its service did not start: {e}"),
                            true,
                        );
                    }
                }
                on
            };
            // Off: remove everything (after releasing the lock, whose file lives in the folder).
            if !on {
                if let Err(e) = cleanup_if_off(&mut log) {
                    show("notsobadUSB gate", &e, true);
                }
            }
            code
        }
        // Off: normally from the installed copy (removes itself after exit); also from the
        // app's exe, so a missing helper never blocks turning the gate off.
        "disable" | "uninstall" => {
            log_line("disable requested");
            {
                // Turning the gate off must always be possible: if the lock stays busy, go
                // ahead (recover() inside makes the restore idempotent) and say so.
                let _g = super::lock(120_000);
                if _g.busy() {
                    log_line(
                        "WARNING: another gate change held the lock for 2 minutes; turning off anyway",
                    );
                }
                if let Err(e) = policy::disable(&mut log) {
                    return fail(&e);
                }
            }
            if let Err(e) = cleanup_if_off(&mut log) {
                return fail(&format!("gate off and previous policy restored, but: {e}"));
            }
            console("gate off; previous policy restored and verified; helper removed");
            EXIT_OK
        }
        // Leaves nothing behind (minimal policy, verified restore, no log folder).
        "selftest" => {
            let _g = match take_lock() {
                Ok(l) => l,
                Err(code) => return code,
            };
            match super::selftest::standalone(&mut log) {
                Ok(m) => {
                    console(&format!("RESULT: PASS: {m}"));
                    show("notsobadUSB gate self-test", &format!("PASS: {m}"), false);
                    EXIT_OK
                }
                Err(e) => fail(&format!("RESULT: FAIL: {e}")),
            }
        }
        // Everything below loosens or sets security state: only from the installed copy.
        _ if !running_installed() => {
            fail("refused: enable and approve run only from the installed copy in Program Files")
        }
        "enable" => {
            let _g = match take_lock() {
                Ok(l) => l,
                Err(code) => return code,
            };
            log_line("enable requested");
            let keep: Vec<String> = args
                .windows(2)
                .filter(|w| w[0] == "--keep")
                .map(|w| w[1].clone())
                .filter(|k| super::safe_instance_id(k))
                .collect();
            let o = policy::EnableOptions {
                hid_friendly: has(args, "--hid-friendly"),
                consent_foreign: has(args, "--consent-foreign"),
                keep_phantoms: keep,
            };
            let r = policy::enable(&o, &mut log);
            // Never hold the lock across a dialog: the service must stay able to revoke.
            drop(_g);
            match r {
                Ok(msg) => {
                    console(&msg);
                    let keep = ask_with_timeout(
                        "notsobadUSB: keep the quarantine gate?",
                        "The quarantine gate is ON. New USB devices now wait for your approval with no driver loaded. Everything already connected keeps working.\n\nCan you still use your keyboard and mouse?\n\nYes keeps the gate. No, or no answer within 30 seconds, turns it back off.",
                        30,
                    );
                    if keep {
                        console("kept");
                        EXIT_OK
                    } else {
                        let _g = match take_lock() {
                            Ok(l) => l,
                            Err(code) => return code,
                        };
                        let _ = policy::disable(&mut log);
                        console("reverted");
                        EXIT_REVERTED
                    }
                }
                Err(e) => fail(&e),
            }
        }
        // Safety experiment for the capture-only driver (docs/review/capture-driver.md §8).
        // The device stays switched off throughout; everything is undone at the end.
        "capture-test" => {
            let Some(id) = args.get(1).filter(|i| super::safe_instance_id(i)) else {
                return fail(
                    "usage: --gate capture-test <USB instance id of a device the gate is holding>",
                );
            };
            let _g = match take_lock() {
                Ok(l) => l,
                Err(code) => return code,
            };
            match super::capture::test(id, &mut log) {
                Ok(r) => {
                    console(&format!("CAPTURE TEST PASSED\n{r}"));
                    show("notsobadUSB capture test", &format!("PASSED\n\n{r}"), false);
                    EXIT_OK
                }
                Err(e) => fail(&format!("CAPTURE TEST FAILED\n{e}")),
            }
        }
        // Sandbox setup: usbipd-win, the Alpine ISO (hash checked) and the agent, once.
        "sandbox-setup" => {
            let (Some(iso), Some(agent)) = (args.get(1), args.get(2)) else {
                return fail("usage: --gate sandbox-setup <alpine iso> <agent> [usbipd-win msi]");
            };
            let msi = args.get(3).map(std::path::Path::new);
            match super::sandbox::setup(
                std::path::Path::new(iso),
                std::path::Path::new(agent),
                msi,
                &mut log,
            ) {
                Ok(m) => {
                    console(&format!("SANDBOX SETUP OK\n{m}"));
                    EXIT_OK
                }
                Err(e) => fail(&format!("SANDBOX SETUP FAILED\n{e}")),
            }
        }
        // Sandbox run: hands a device the gate holds to a disposable VM and streams what it
        // does (same lines as a capture). The app closing our stdin stops it; teardown always runs.
        "sandbox" => {
            let (Some(id), Some(fp)) = (
                args.get(1).filter(|i| super::safe_instance_id(i)),
                args.get(2),
            ) else {
                return fail("usage: --gate sandbox <instance id> <fingerprint>");
            };
            if fp.len() != 16 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) || args.len() > 3 {
                return fail("refused: malformed fingerprint or extra arguments");
            }
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    commands(&mut |_| {}); // a sandbox run takes no commands
                    stop.store(true, std::sync::atomic::Ordering::Release);
                });
            }
            let out = super::capture::Out(std::io::stdout());
            let mut quiet = |s: &str| log_line(s); // the gate log never gets what the device did
            log_line(&format!("sandbox requested for {id}"));
            match super::sandbox::session(id, fp, &out, &stop, &mut quiet) {
                Ok(m) => {
                    out.line("DONE", &m);
                    log_line("sandbox run ended");
                    EXIT_OK
                }
                Err(e) => {
                    out.line("ERROR", &e);
                    log_line(&format!("sandbox run failed: {e}"));
                    EXIT_ERROR
                }
            }
        }
        // Live capture: binds WinUSB to a device the gate holds and streams what it sends to
        // stdout (the app reads it). The app closing our stdin stops it; teardown always runs.
        "capture" => {
            let (Some(id), Some(fp)) = (
                args.get(1).filter(|i| super::safe_instance_id(i)),
                args.get(2),
            ) else {
                return fail("usage: --gate capture <instance id> <fingerprint> [scan]");
            };
            // Optional last word "scan": have Defender scan a stick's files.
            let defender = args.get(3).map(String::as_str) == Some("scan");
            if fp.len() != 16
                || !fp.bytes().all(|b| b.is_ascii_hexdigit())
                || args.len() > 4
                || (args.len() == 4 && !defender)
            {
                return fail("refused: malformed fingerprint or extra arguments");
            }
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            {
                let stop = stop.clone();
                // Our stdin is an anonymous pipe only the elevated app holds: EOF means stop,
                // and the one command it may send is a confirmed FORMAT (bounded lines, strict
                // grammar; anything else is ignored).
                std::thread::spawn(move || {
                    commands(&mut |line| {
                        if let Some(req) = super::msc::parse_request(line) {
                            log_line("capture: a confirmed format was requested");
                            super::msc::submit(req);
                        } else if let Some(req) = super::msc::parse_read(line) {
                            super::msc::submit_read(req);
                        }
                    });
                    stop.store(true, std::sync::atomic::Ordering::Release);
                });
            }
            let out = super::capture::Out(std::io::stdout());
            let mut quiet = |s: &str| log_line(s); // the gate log never gets captured content
            log_line(&format!("capture requested for {id}"));
            match super::capture::session(id, fp, &out, &stop, defender, true, &mut quiet) {
                Ok(m) => {
                    out.line("DONE", &m);
                    log_line(&format!(
                        "capture ended: {}",
                        m.split(';').next().unwrap_or("")
                    ));
                    EXIT_OK
                }
                Err(e) => {
                    out.line("ERROR", &e);
                    log_line(&format!("capture failed: {e}"));
                    EXIT_ERROR
                }
            }
        }
        "approve" => {
            // The revoking service must run while the gate is on (it may be missing after a
            // crash); start it before taking the lock, since it takes the lock at start.
            if policy::phase() == policy::Phase::On
                && super::service::status() != super::service::SvcState::Running
            {
                if let Err(e) = super::service::install(true) {
                    console(&format!("could not start the service: {e}"));
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            let (Some(id), Some(mode)) = (args.get(1), args.get(2).and_then(|m| Mode::parse(m)))
            else {
                console(
                    "usage: --gate approve <USB instance id> <full|storage|hid> <once|always> <fingerprint>",
                );
                return EXIT_ERROR;
            };
            let want_fp = args.get(4).cloned().unwrap_or_default();
            if !super::safe_instance_id(id)
                || args.len() > 5
                || !want_fp.bytes().all(|b| b.is_ascii_hexdigit())
                || want_fp.len() != 16
            {
                console("refused: malformed instance ID, fingerprint or extra arguments");
                return EXIT_ERROR;
            }
            if let Err(e) = policy::validate_root(id) {
                console(&e);
                return EXIT_ERROR;
            }
            // Re-read the device here; never trust the requester's description, and refuse if it
            // is not the device the user was shown.
            let r = crate::device::inspect(id, &crate::device::risk::Behaviour::default());
            let fp = super::fingerprint(&r);
            if fp != want_fp {
                console(&format!(
                    "refused: the device changed since it was shown (fingerprint {fp} != {want_fp})"
                ));
                return EXIT_ERROR;
            }
            let mut always = args.get(3).map(|s| s == "always").unwrap_or(false);
            let mut note = String::new();
            if always && !r.serial_is_unique {
                always = false;
                note = "\n\nThis device has no unique serial number, so the approval is one-time only (another device with the same IDs on this port would inherit it).".into();
            }
            if always && mode == Mode::StorageReadOnly {
                always = false;
                note.push_str("\n\nRead-only storage is approved one time only (read-only cannot be guaranteed on the next plug).");
            }
            // Our own facts first (descriptors, our VID table); device-supplied names last,
            // quoted and capped, so they cannot pose as our text.
            let text = format!(
                "Allow this device?\n\n{} · {}\nUSB functions (from its descriptors): {}\nNames it gives itself (unverified): {} by {}\nVerdict: {} ({})\n\nAllow: {}\nFor: {}{}",
                r.vid_pid(),
                r.vendor_label,
                super::functions_summary(&r),
                super::untrusted_label(r.claimed_product.as_deref()),
                super::untrusted_label(r.claimed_manufacturer.as_deref()),
                r.risk.level.label(),
                r.risk.summary,
                if mode == Mode::Full && super::has_hid(&r) {
                    format!("{} (INCLUDING its keyboard/mouse functions)", mode.label())
                } else {
                    mode.label().to_string()
                },
                if always {
                    "always (remembered by serial number)"
                } else {
                    "this time only (revoked when unplugged)"
                },
                note
            );
            if !ask("notsobadUSB: approve USB device", &text, true) {
                console("declined");
                return EXIT_DECLINED;
            }
            // The lock covers the change only, never the dialog above (the service must stay
            // able to revoke one-time approvals while a prompt is open).
            let _g = match take_lock() {
                Ok(l) => l,
                Err(code) => return code,
            };
            match policy::approve(id, mode, always, &mut log) {
                Ok(ids) => {
                    console(&format!("approved; {} new allow entries", ids.len()));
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
