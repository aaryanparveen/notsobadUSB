//! The notsobadUSB service (LocalSystem). It never loosens anything on request: its only
//! job is housekeeping that needs SYSTEM, i.e. revoking one-time approvals when the device
//! is unplugged (Windows never re-checks an installed device, so a one-time approval must
//! be uninstalled to be re-gated next time).
//!
//! The service binary lives under Program Files (admin-only writable): a service path in a
//! user-writable folder would let any user process swap the exe and run as SYSTEM.

use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, GetLastError};
use windows_sys::Win32::System::Services::*;

use super::SERVICE_NAME;
use crate::win::wide;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SvcState {
    #[default]
    NotInstalled,
    Stopped,
    Running,
    Other,
}

impl SvcState {
    pub fn label(self) -> &'static str {
        match self {
            SvcState::NotInstalled => "not installed",
            SvcState::Stopped => "stopped",
            SvcState::Running => "running",
            SvcState::Other => "starting",
        }
    }
}

struct Sc(SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseServiceHandle(self.0) };
        }
    }
}

pub fn status() -> SvcState {
    unsafe {
        let m = Sc(OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_CONNECT,
        ));
        if m.0.is_null() {
            return SvcState::Other;
        }
        let n = wide(SERVICE_NAME);
        let s = Sc(OpenServiceW(m.0, n.as_ptr(), SERVICE_QUERY_STATUS));
        if s.0.is_null() {
            return if GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST {
                SvcState::NotInstalled
            } else {
                SvcState::Other
            };
        }
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        if QueryServiceStatus(s.0, &mut st) == 0 {
            return SvcState::Other;
        }
        match st.dwCurrentState {
            SERVICE_RUNNING => SvcState::Running,
            SERVICE_STOPPED => SvcState::Stopped,
            _ => SvcState::Other,
        }
    }
}

/// `<Program Files>\notsobadUSB`: admin-only writable, so neither the service binary nor
/// the gate log can be swapped or link-planted by a standard user.
pub fn install_dir() -> std::path::PathBuf {
    super::program_files().join("notsobadUSB")
}

/// Creates the install folder (inheriting Program Files' admin-only ACL) and refuses it if
/// something replaced it with a junction/symlink.
pub fn ensure_install_dir() -> Result<std::path::PathBuf, String> {
    let dir = install_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let md = std::fs::symlink_metadata(&dir).map_err(|e| e.to_string())?;
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    if md.file_type().is_symlink() || md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!(
            "{} is a reparse point; refusing to use it",
            dir.display()
        ));
    }
    Ok(dir)
}

/// Copies the exe to Program Files and registers the service; starts it only when `start`
/// (the gate must already be on: a service that starts while the gate is off unregisters
/// itself as a crash leftover). Elevated only.
pub fn install(start: bool) -> Result<(), String> {
    let dir = ensure_install_dir()?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let target = dir.join("notsobadusb.exe");
    if exe != target {
        // A running old copy cannot be overwritten; stop it first.
        let _ = stop();
        // The stopped process can hold its image for a moment after SERVICE_STOPPED.
        let mut tries = 0;
        loop {
            match std::fs::copy(&exe, &target) {
                Ok(_) => break,
                Err(e) if tries < 20 => {
                    let _ = e;
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                Err(e) => return Err(format!("copy service binary: {e}")),
            }
        }
    }
    let cmd = wide(&format!("\"{}\" --service", target.display()));
    unsafe {
        let m = Sc(OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ALL_ACCESS,
        ));
        if m.0.is_null() {
            return Err(format!("OpenSCManager: error {}", GetLastError()));
        }
        let n = wide(SERVICE_NAME);
        let disp = wide("notsobadUSB quarantine gate");
        let mut s = Sc(OpenServiceW(m.0, n.as_ptr(), SERVICE_ALL_ACCESS));
        if s.0.is_null() {
            s = Sc(CreateServiceW(
                m.0,
                n.as_ptr(),
                disp.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                cmd.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(), // LocalSystem
                std::ptr::null(),
            ));
            if s.0.is_null() {
                return Err(format!("CreateService: error {}", GetLastError()));
            }
        } else {
            ChangeServiceConfigW(
                s.0,
                SERVICE_NO_CHANGE,
                SERVICE_AUTO_START,
                SERVICE_NO_CHANGE,
                cmd.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                disp.as_ptr(),
            );
        }
        let desc = wide(
            "Exists only while the notsobadUSB quarantine gate is on: revokes one-time USB approvals when the device is unplugged and re-checks enforcement at boot. Removed when the gate is turned off.",
        );
        let d = SERVICE_DESCRIPTIONW {
            lpDescription: desc.as_ptr() as *mut u16,
        };
        ChangeServiceConfig2W(
            s.0,
            SERVICE_CONFIG_DESCRIPTION,
            &d as *const _ as *const core::ffi::c_void,
        );
        // Restart on failure: a dead service would leave one-time approvals in place.
        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 30_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 60_000,
            },
        ];
        let fa = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: std::ptr::null_mut(),
            lpCommand: std::ptr::null_mut(),
            cActions: 3,
            lpsaActions: actions.as_mut_ptr(),
        };
        ChangeServiceConfig2W(
            s.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            &fa as *const _ as *const core::ffi::c_void,
        );
        if start && StartServiceW(s.0, 0, std::ptr::null()) == 0 {
            let e = GetLastError();
            if e != 1056 {
                // 1056 = already running
                return Err(format!("StartService: error {e}"));
            }
        }
    }
    Ok(())
}

/// Starts the registered service (no-op when already running).
pub fn start() -> Result<(), String> {
    unsafe {
        let m = Sc(OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_CONNECT,
        ));
        let n = wide(SERVICE_NAME);
        let s = Sc(OpenServiceW(m.0, n.as_ptr(), SERVICE_START));
        if s.0.is_null() {
            return Err(format!(
                "the service is not registered (error {})",
                GetLastError()
            ));
        }
        if StartServiceW(s.0, 0, std::ptr::null()) == 0 && GetLastError() != 1056 {
            return Err(format!("StartService: error {}", GetLastError()));
        }
    }
    Ok(())
}

/// Takes the gate lock in 1 s slices so a stop request is never ignored while waiting.
fn lock_or_stop() -> Option<super::Lock> {
    loop {
        if STOP.load(Ordering::Acquire) {
            return None;
        }
        let l = super::lock(1_000);
        if !l.busy() {
            return Some(l);
        }
    }
}

fn stop() -> Result<(), String> {
    unsafe {
        let m = Sc(OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ALL_ACCESS,
        ));
        let n = wide(SERVICE_NAME);
        let s = Sc(OpenServiceW(m.0, n.as_ptr(), SERVICE_ALL_ACCESS));
        if s.0.is_null() {
            return Ok(());
        }
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        ControlService(s.0, SERVICE_CONTROL_STOP, &mut st);
        for _ in 0..40 {
            if QueryServiceStatus(s.0, &mut st) != 0 && st.dwCurrentState == SERVICE_STOPPED {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
    Ok(())
}

/// The install folder if it exists and is a real folder (never a junction/symlink).
pub fn existing_install_dir() -> Option<std::path::PathBuf> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let dir = install_dir();
    let md = std::fs::symlink_metadata(&dir).ok()?;
    (md.is_dir() && md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0).then_some(dir)
}

fn delete_service() {
    unsafe {
        let m = Sc(OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ALL_ACCESS,
        ));
        let n = wide(SERVICE_NAME);
        let s = Sc(OpenServiceW(m.0, n.as_ptr(), SERVICE_ALL_ACCESS));
        if !s.0.is_null() {
            DeleteService(s.0);
        }
    }
    // The SCM deletes it once the last handle closes; wait until it is really gone.
    for _ in 0..40 {
        if status() == SvcState::NotInstalled {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

/// True when this process runs from inside the install folder.
pub fn running_from_install_dir() -> bool {
    let dir = install_dir().to_string_lossy().to_lowercase();
    std::env::current_exe()
        .map(|e| {
            e.to_string_lossy()
                .to_lowercase()
                .starts_with(&(dir + "\\"))
        })
        .unwrap_or(false)
}

/// Removes everything the gate installed: the service (stopped, deleted, gone) and the
/// install folder with the binary and gate.log. Nothing of the helper survives the gate
/// being off. From inside the folder (a running exe cannot delete itself) the files are
/// scheduled for deletion at the next restart instead. Elevated only.
pub fn remove_all() -> Result<(), String> {
    let _ = stop();
    delete_service();
    if status() != SvcState::NotInstalled {
        return Err("the notsobadUSB service is still registered".into());
    }
    let dir = install_dir();
    if std::fs::symlink_metadata(&dir).is_err() {
        return Ok(());
    }
    if existing_install_dir().is_none() {
        // A link planted in place of the folder: remove the link itself, never its target.
        let _ = std::fs::remove_dir(&dir);
        return Ok(());
    }
    if running_from_install_dir() {
        // A running exe cannot delete itself: everything else goes now, and System32's
        // cmd.exe removes the folder two seconds after this process exits. The path is
        // Program Files' (known-folder) plus a fixed name, no outside input.
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let _ = std::fs::remove_file(e.path());
            }
        }
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        let sys = super::system32();
        let ping = sys.join("PING.EXE");
        let regx = sys.join("reg.exe");
        // Skip the delete if the gate was turned on again meanwhile (its key exists again):
        // the folder then holds the fresh helper.
        let cmdline = format!(
            "/d /s /c \"\"{}\" -n 3 127.0.0.1 >nul & \"{}\" query HKLM\\{} >nul 2>&1 || rd /s /q \"{}\"\"",
            ping.display(),
            regx.display(),
            super::GATE_KEY,
            dir.display()
        );
        // CREATE_NO_WINDOW only: with DETACHED_PROCESS, ping gets a console window of its own.
        let _ = DETACHED_PROCESS;
        return match std::process::Command::new(sys.join("cmd.exe"))
            .raw_arg(cmdline)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        {
            Ok(_) => Ok(()),
            Err(e) => {
                use windows_sys::Win32::Storage::FileSystem::{
                    MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW,
                };
                for p in [dir.join("notsobadusb.exe"), dir.clone()] {
                    unsafe {
                        MoveFileExW(
                            wide(&p.to_string_lossy()).as_ptr(),
                            std::ptr::null(),
                            MOVEFILE_DELAY_UNTIL_REBOOT,
                        )
                    };
                }
                Err(format!(
                    "could not start the folder cleanup ({e}); {} is removed at the next restart",
                    dir.display()
                ))
            }
        };
    }
    // The stopped service process can hold its image for a moment.
    for _ in 0..20 {
        if std::fs::remove_dir_all(&dir).is_ok() || std::fs::symlink_metadata(&dir).is_err() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Err(format!("could not remove {}", dir.display()))
}

// ------------------------------------------------------------------ service process

static STOP: AtomicBool = AtomicBool::new(false);
static mut STATUS_HANDLE: SERVICE_STATUS_HANDLE = std::ptr::null_mut();

fn report(state: u32) {
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 3000,
    };
    unsafe { SetServiceStatus(STATUS_HANDLE, &st) };
}

unsafe extern "system" fn handler(
    ctrl: u32,
    _t: u32,
    _d: *mut core::ffi::c_void,
    _c: *mut core::ffi::c_void,
) -> u32 {
    if ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN {
        STOP.store(true, Ordering::Release);
        report(SERVICE_STOP_PENDING);
    }
    0
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let n = wide(SERVICE_NAME);
    unsafe {
        STATUS_HANDLE = RegisterServiceCtrlHandlerExW(n.as_ptr(), Some(handler), std::ptr::null())
    };
    report(SERVICE_RUNNING);
    let mut log = |s: &str| super::elevate::log_line(&format!("service: {s}"));
    use super::policy::{self, Phase};
    {
        // Never while an enable/approve/disable is running (they hold the lock).
        let Some(_g) = lock_or_stop() else {
            report(SERVICE_STOPPED);
            return;
        };
        // Finish a change a crash interrupted (restores the previous policy).
        let _ = policy::recover(&mut log);
        if policy::phase() == Phase::Off {
            // Left over from a crash while the gate is off: unregister so it does not come
            // back at the next boot. The app offers to remove the files.
            log("gate is off: unregistering the left-over service");
            delete_self();
            report(SERVICE_STOPPED);
            return;
        }
    }
    let started = crate::win::tick_ms();
    let mut boot_test_done = false;
    let mut integrity_err: Option<String> = None;
    let mut revoke_waiting_since: Option<u64> = None;
    let mut revoke_wait_logged = false;
    let mut last_integrity = 0u64;
    let mut last_sweep = 0u64;
    while !STOP.load(Ordering::Acquire) {
        // Poll cheaply: one CfgMgr lookup per one-time approval every 3 s.
        let gone = policy::unplugged_once();
        if gone.is_empty() {
            revoke_waiting_since = None;
        } else {
            let l = super::lock(500);
            if !l.busy() {
                for root in gone {
                    policy::revoke_once(&root, &mut log);
                }
                revoke_waiting_since = None;
            } else {
                // A gate change is running (bounded: no change holds the lock across a
                // dialog). Retried every 3 s; logged if it ever takes long.
                let since = *revoke_waiting_since.get_or_insert(crate::win::tick_ms());
                if crate::win::tick_ms() - since > 60_000 && !revoke_wait_logged {
                    revoke_wait_logged = true;
                    log(
                        "WARNING: revoking an unplugged one-time approval has waited over 60 s for a gate change",
                    );
                }
            }
        }
        let now = crate::win::tick_ms();
        // Windows updates can change enforcement: prove it again after every boot, once the
        // system has settled.
        if !boot_test_done && now - started > 90_000 && policy::phase() == Phase::On {
            let _g = super::lock(500);
            if !_g.busy() {
                boot_test_done = true;
                match super::selftest::run(&mut log) {
                    Ok(m) => log(&format!("boot self-test PASS: {m}")),
                    Err(e) => log(&format!("boot self-test FAIL: {e}")),
                }
            }
        }
        // A capture helper that died leaves its record (and its allow entry): repair it
        // within a minute instead of at the next gate operation. Cheap when nothing is
        // recorded (a registry read); recover() skips live helpers.
        if now - last_sweep > 60_000 {
            last_sweep = now;
            if records_exist() {
                let l = super::lock(500);
                if !l.busy() {
                    super::capture::recover(&mut log);
                    super::defender::remove_stale_copies();
                    super::policy::retire_sandbox(&mut log);
                }
            }
        }
        // Tamper evidence: log when the policy stops (or starts again) matching what we wrote.
        if now - last_integrity > 60_000 && policy::phase() == Phase::On {
            last_integrity = now;
            let cur = policy::integrity().err();
            if cur != integrity_err {
                match &cur {
                    Some(e) => log(&format!("INTEGRITY: {e}")),
                    None => log("integrity restored"),
                }
                integrity_err = cur;
            }
        }
        for _ in 0..30 {
            if STOP.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    report(SERVICE_STOPPED);
}

/// Some capture run left a record (running or dead; recover() tells them apart).
fn records_exist() -> bool {
    super::reg::open(super::reg::PRIVATE_ROOTS[0], false)
        .is_some_and(|k| !k.subkeys().is_empty() || k.sz("Instance").is_some())
        // An old build's sandbox run (policy::recover retires it).
        || super::reg::exists(r"SOFTWARE\notsobadUSB\Gate\Sandbox")
}

fn delete_self() {
    unsafe {
        let m = Sc(OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_CONNECT,
        ));
        let n = wide(SERVICE_NAME);
        let s = Sc(OpenServiceW(m.0, n.as_ptr(), 0x0001_0000 /* DELETE */));
        if !s.0.is_null() {
            DeleteService(s.0);
        }
    }
}

/// Entry point for `--service` (called by the SCM).
pub fn run() -> bool {
    let n = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: n.as_ptr() as *mut u16,
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) != 0 }
}
