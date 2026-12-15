//! Proves the policy is actually enforced on this machine (the device-install policy is only
//! documented for Pro and above; Home has the engine but Microsoft does not promise it).
//!
//! Two throwaway software devices that Windows would normally install with its inbox
//! "Generic software device" driver (`SWD\GenericRaw`, c_swdevice.inf):
//! - CONTROL: an ID we do not deny: must install, or the test is inconclusive.
//! - PROBE: an ID we temporarily add to DenyDeviceIDs: must stay uninstalled.
//! Both are removed and uninstalled afterwards; the temporary deny entry is removed.

use std::sync::mpsc;

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Uninstall_DevNode;
use windows_sys::Win32::Devices::Enumeration::Pnp::{HSWDEVICE, SW_DEVICE_CREATE_INFO, SwDeviceClose, SwDeviceCreate};
use windows_sys::core::{HRESULT, PCWSTR};

use super::policy::{Log, sync};
use super::{RESTRICTIONS, reg};
use crate::device::cfg;
use crate::win::{from_wide_ptr, wide};

const PROBE_ID: &str = r"NOTSOBADUSB\GATE_SELFTEST";
const CONTROL_ID: &str = r"NOTSOBADUSB\GATE_CONTROL";

unsafe extern "system" fn on_created(_h: HSWDEVICE, hr: HRESULT, ctx: *const core::ffi::c_void, id: PCWSTR) {
    let tx = unsafe { &*(ctx as *const mpsc::Sender<(HRESULT, String)>) };
    let id = unsafe { from_wide_ptr(id, 400) };
    let _ = tx.send((hr, id));
}

fn multi(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v.push(0);
    v
}

pub(crate) struct SwDev {
    h: HSWDEVICE,
    pub(crate) instance: String,
    _ctx: Box<mpsc::Sender<(HRESULT, String)>>,
}

impl Drop for SwDev {
    fn drop(&mut self) {
        unsafe { SwDeviceClose(self.h) };
        std::thread::sleep(std::time::Duration::from_millis(300));
        if let Some(dn) = cfg::locate(&self.instance, true) {
            unsafe { CM_Uninstall_DevNode(dn, 0) };
        }
    }
}

pub(crate) fn create(hwid: &str, tag: &str) -> Result<SwDev, String> {
    create_named(hwid, &format!("{tag}{}", crate::win::tick_ms()))
}

/// Creates a software device with an exact instance suffix.
pub(crate) fn create_named(hwid: &str, inst_name: &str) -> Result<SwDev, String> {
    let (tx, rx) = mpsc::channel();
    let ctx = Box::new(tx);
    let hw = multi(hwid);
    let compat = multi(r"SWD\GenericRaw");
    let inst = wide(inst_name);
    let desc = wide("notsobadUSB gate self-test");
    let info = SW_DEVICE_CREATE_INFO {
        cbSize: std::mem::size_of::<SW_DEVICE_CREATE_INFO>() as u32,
        pszInstanceId: inst.as_ptr(),
        pszzHardwareIds: hw.as_ptr(),
        pszzCompatibleIds: compat.as_ptr(),
        pContainerId: std::ptr::null(),
        CapabilityFlags: 0x2 | 0x4, // silent install, not shown in UI
        pszDeviceDescription: desc.as_ptr(),
        pszDeviceLocation: std::ptr::null(),
        pSecurityDescriptor: std::ptr::null(),
    };
    let enumerator = wide("notsobadUSB");
    let parent = wide(r"HTREE\ROOT\0");
    let mut h: HSWDEVICE = std::ptr::null_mut();
    let hr = unsafe {
        SwDeviceCreate(enumerator.as_ptr(), parent.as_ptr(), &info, 0, std::ptr::null(), Some(on_created), &*ctx as *const _ as *const core::ffi::c_void, &mut h)
    };
    if hr < 0 {
        return Err(format!("SwDeviceCreate failed 0x{:08X}", hr as u32));
    }
    match rx.recv_timeout(std::time::Duration::from_secs(20)) {
        Ok((hr, id)) if hr >= 0 => Ok(SwDev { h, instance: id, _ctx: ctx }),
        Ok((hr, _)) => {
            unsafe { SwDeviceClose(h) };
            Err(format!("software device creation failed 0x{:08X}", hr as u32))
        }
        Err(_) => {
            unsafe { SwDeviceClose(h) };
            Err("software device creation timed out".into())
        }
    }
}

fn set_probe_deny(on: bool) -> Result<(), String> {
    let path = format!(r"{RESTRICTIONS}\DenyDeviceIDs");
    let mut v = reg::read_list(&path);
    v.retain(|s| !s.eq_ignore_ascii_case(PROBE_ID));
    if on {
        v.push(PROBE_ID.to_string());
    }
    reg::write_list(&path, &v).map_err(|e| format!("deny list: error {e}"))
}

/// True once Windows has installed a driver for the device. A software device can START
/// without any driver (raw), so "started" proves nothing; an installed driver (INF path) is
/// what the policy decides.
pub(crate) fn driver_installed(instance: &str) -> bool {
    use windows_sys::Win32::Devices::Properties::DEVPKEY_Device_DriverInfPath;
    cfg::locate(instance, true).and_then(|dn| cfg::prop_str(dn, &DEVPKEY_Device_DriverInfPath)).is_some()
}

/// Waits up to `ms` for a driver to be installed.
fn installed_within(instance: &str, ms: u64) -> Option<u64> {
    let t0 = crate::win::tick_ms();
    loop {
        if driver_installed(instance) {
            return Some(crate::win::tick_ms() - t0);
        }
        if crate::win::tick_ms() - t0 > ms {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

fn set_allow_probe(instance: Option<&str>) -> Result<(), String> {
    let path = format!(r"{RESTRICTIONS}\AllowInstanceIDs");
    let mut v = reg::read_list(&path);
    v.retain(|s| !s.to_uppercase().contains(r"\GATEALLOWED"));
    if let Some(i) = instance {
        v.push(i.to_string());
    }
    reg::write_list(&path, &v).map_err(|e| format!("allow list: error {e}"))
}

/// Proves, with three throwaway software devices on the inbox SWD\GenericRaw driver, that
/// Windows enforces the gate's policy on this machine:
/// 1. CONTROL (ID not denied): a driver must be installed, else the test proves nothing;
/// 2. PROBE (ID denied): no driver may be installed in at least as long as the control took
///    (x4, minimum 6 s);
/// 3. LAYERED (ID denied, instance ID allowlisted): a driver must be installed: proves that
///    allow-by-instance overrides deny-by-ID, which every approval depends on.
pub fn run(log: Log) -> Result<String, String> {
    set_probe_deny(true)?;
    let allowed_inst = format!("GateAllowed{}", crate::win::tick_ms());
    let allowed_full = format!(r"SWD\notsobadUSB\{allowed_inst}");
    set_allow_probe(Some(&allowed_full))?;
    sync(false, log);
    let result = (|| {
        let control = create(CONTROL_ID, "GateControl")?;
        let took = installed_within(&control.instance, 20_000).ok_or("control device got no driver, so the test proves nothing")?;
        log(&format!("self-test: control device got its driver in {took} ms"));
        let probe = create(PROBE_ID, "GateProbe")?;
        let wait = (took * 4).max(6_000);
        if installed_within(&probe.instance, wait).is_some() {
            return Err("a denied device got a driver anyway".to_string());
        }
        log(&format!("self-test: denied device stayed without a driver for {wait} ms"));
        let layered = create_named(PROBE_ID, &allowed_inst)?;
        if installed_within(&layered.instance, 20_000).is_none() {
            return Err("an allowlisted instance of a denied ID got no driver: approvals would not work".to_string());
        }
        log("self-test: allowlisted instance overrode the deny (approvals will work)");
        Ok("Windows enforces the gate on this machine".to_string())
    })();
    let _ = set_allow_probe(None);
    let _ = set_probe_deny(false);
    sync(false, log);
    result
}

/// Standalone check with a MINIMAL policy (deny only the probe ID, allowlist only the layered
/// probe). No USB class is denied, so nothing real can be blocked. Whatever policy existed is
/// backed up first and restored exactly afterwards.
pub fn standalone(log: Log) -> Result<String, String> {
    const TEST_BACKUP: &str = r"SOFTWARE\notsobadUSB\Gate\TestBackup";
    if super::policy::phase() == super::policy::Phase::On {
        return run(log); // the real policy is already in place
    }
    reg::delete_tree(TEST_BACKUP);
    let had = reg::exists(RESTRICTIONS);
    if had {
        reg::copy_tree(RESTRICTIONS, TEST_BACKUP).map_err(|e| format!("backup: error {e}"))?;
    }
    let setup = (|| {
        let k = reg::create(RESTRICTIONS).map_err(|e| format!("policy key: error {e}"))?;
        k.set_dword("AllowDenyLayered", 1).map_err(|e| format!("layered: {e}"))?;
        k.set_dword("DenyDeviceIDs", 1).map_err(|e| format!("deny flag: {e}"))?;
        k.set_dword("AllowInstanceIDs", 1).map_err(|e| format!("allow flag: {e}"))?;
        Ok::<(), String>(())
    })();
    let result = setup.and_then(|_| run(log));
    // Exact restore.
    reg::delete_tree(RESTRICTIONS);
    if had {
        if let Err(e) = reg::copy_tree(TEST_BACKUP, RESTRICTIONS) {
            return Err(format!("{result:?}; RESTORE FAILED: error {e}, backup kept at HKLM\\{TEST_BACKUP}"));
        }
    }
    reg::delete_tree(TEST_BACKUP);
    sync(false, log);
    result
}
