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
const DN_STARTED: u32 = 0x8;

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

struct SwDev {
    h: HSWDEVICE,
    instance: String,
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

fn create(hwid: &str, tag: &str) -> Result<SwDev, String> {
    let (tx, rx) = mpsc::channel();
    let ctx = Box::new(tx);
    let hw = multi(hwid);
    let compat = multi(r"SWD\GenericRaw");
    let inst = wide(&format!("{tag}{}", crate::win::tick_ms()));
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

/// Waits up to `ms` for the device to start; returns whether it did.
fn started_within(instance: &str, ms: u64) -> bool {
    let end = crate::win::tick_ms() + ms;
    loop {
        if let Some(dn) = cfg::locate(instance, false) {
            if let Some((st, _)) = cfg::status(dn) {
                if st & DN_STARTED != 0 {
                    return true;
                }
            }
        }
        if crate::win::tick_ms() > end {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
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

pub fn run(log: Log) -> Result<String, String> {
    set_probe_deny(true)?;
    sync(false, log);
    let result = (|| {
        let control = create(CONTROL_ID, "GateControl")?;
        if !started_within(&control.instance, 15_000) {
            return Err("control device did not install, so the test proves nothing".to_string());
        }
        log("self-test: control device installed normally");
        let probe = create(PROBE_ID, "GateProbe")?;
        if started_within(&probe.instance, 8_000) {
            return Err("a denied device installed anyway".into());
        }
        log("self-test: denied device stayed driverless");
        Ok("Windows enforces the gate on this machine".to_string())
    })();
    let _ = set_probe_deny(false);
    sync(false, log);
    result
}
