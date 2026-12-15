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
        let m = Sc(OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT));
        if m.0.is_null() {
            return SvcState::Other;
        }
        let n = wide(SERVICE_NAME);
        let s = Sc(OpenServiceW(m.0, n.as_ptr(), SERVICE_QUERY_STATUS));
        if s.0.is_null() {
            return if GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST { SvcState::NotInstalled } else { SvcState::Other };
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
        return Err(format!("{} is a reparse point; refusing to use it", dir.display()));
    }
    Ok(dir)
}

/// Copies the exe to Program Files and registers + starts the service. Elevated only.
pub fn install() -> Result<(), String> {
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
        let m = Sc(OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS));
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
            ChangeServiceConfigW(s.0, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, cmd.as_ptr(), std::ptr::null(), std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), disp.as_ptr());
        }
        let desc = wide("Revokes one-time USB approvals of the notsobadUSB quarantine gate when the device is unplugged.");
        let d = SERVICE_DESCRIPTIONW { lpDescription: desc.as_ptr() as *mut u16 };
        ChangeServiceConfig2W(s.0, SERVICE_CONFIG_DESCRIPTION, &d as *const _ as *const core::ffi::c_void);
        // Restart on failure: a dead service would leave one-time approvals in place.
        let mut actions = [SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5_000 }, SC_ACTION { Type: SC_ACTION_RESTART, Delay: 30_000 }, SC_ACTION { Type: SC_ACTION_RESTART, Delay: 60_000 }];
        let fa = SERVICE_FAILURE_ACTIONSW { dwResetPeriod: 86_400, lpRebootMsg: std::ptr::null_mut(), lpCommand: std::ptr::null_mut(), cActions: 3, lpsaActions: actions.as_mut_ptr() };
        ChangeServiceConfig2W(s.0, SERVICE_CONFIG_FAILURE_ACTIONS, &fa as *const _ as *const core::ffi::c_void);
        if StartServiceW(s.0, 0, std::ptr::null()) == 0 {
            let e = GetLastError();
            if e != 1056 {
                // 1056 = already running
                return Err(format!("StartService: error {e}"));
            }
        }
    }
    Ok(())
}

fn stop() -> Result<(), String> {
    unsafe {
        let m = Sc(OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS));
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

/// Stops and deletes the service and removes its binary. Elevated only.
pub fn uninstall() -> Result<(), String> {
    stop()?;
    unsafe {
        let m = Sc(OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS));
        let n = wide(SERVICE_NAME);
        let s = Sc(OpenServiceW(m.0, n.as_ptr(), SERVICE_ALL_ACCESS));
        if !s.0.is_null() {
            DeleteService(s.0);
        }
    }
    // Keep gate.log for the record; remove the binary.
    let _ = std::fs::remove_file(install_dir().join("notsobadusb.exe"));
    Ok(())
}

// ------------------------------------------------------------------ service process

static STOP: AtomicBool = AtomicBool::new(false);
static mut STATUS_HANDLE: SERVICE_STATUS_HANDLE = std::ptr::null_mut();

fn report(state: u32) {
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 3000,
    };
    unsafe { SetServiceStatus(STATUS_HANDLE, &st) };
}

unsafe extern "system" fn handler(ctrl: u32, _t: u32, _d: *mut core::ffi::c_void, _c: *mut core::ffi::c_void) -> u32 {
    if ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN {
        STOP.store(true, Ordering::Release);
        report(SERVICE_STOP_PENDING);
    }
    0
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let n = wide(SERVICE_NAME);
    unsafe { STATUS_HANDLE = RegisterServiceCtrlHandlerExW(n.as_ptr(), Some(handler), std::ptr::null()) };
    report(SERVICE_RUNNING);
    let mut log = |s: &str| super::elevate::log_line(&format!("service: {s}"));
    while !STOP.load(Ordering::Acquire) {
        // Poll cheaply: one CfgMgr lookup per one-time approval every 3 s.
        for root in super::policy::unplugged_once() {
            super::policy::revoke_once(&root, &mut log);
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

/// Entry point for `--service` (called by the SCM).
pub fn run() -> bool {
    let n = wide(SERVICE_NAME);
    let table = [SERVICE_TABLE_ENTRYW { lpServiceName: n.as_ptr() as *mut u16, lpServiceProc: Some(service_main) }, SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None }];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) != 0 }
}
