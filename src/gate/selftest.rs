//! Self-test v2 (docs/review/gate-grill.md §14.4): proves with throwaway software devices that
//! Windows enforces every part of the gate's policy on this machine, using POSITIVE evidence
//! of a block (Windows' own install log), not merely "no driver yet".
//!
//! All probes use the inbox "Generic software device" driver (`SWD\GenericRaw`,
//! c_swdevice.inf), so a probe that is allowed always gets a driver quickly.
//!
//! | probe             | setup                                  | pass                      |
//! |-------------------|----------------------------------------|---------------------------|
//! | control           | ID not denied                          | driver installed          |
//! | hwid              | hardware ID denied                     | blocked by policy (log)   |
//! | compat            | only a compatible ID denied            | blocked by policy (log)   |
//! | removable*        | removable capability, IDs not denied   | blocked by policy (log)   |
//! | layered           | denied ID, instance allowlisted        | driver installed          |
//! | layered-removable*| removable, instance allowlisted        | driver installed          |
//! (* only on the real gate policy, which has DenyRemovableDevices.)
//! Every probe entry is appended to the policy lists and removed again in place.

use std::sync::mpsc;

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Uninstall_DevNode;
use windows_sys::Win32::Devices::Enumeration::Pnp::{
    HSWDEVICE, SW_DEVICE_CREATE_INFO, SwDeviceClose, SwDeviceCreate,
};
use windows_sys::core::{HRESULT, PCWSTR};

use super::policy::{ALLOW_IDS, Log, list_path, sync};
use super::{RESTRICTIONS, reg};
use crate::device::cfg;
use crate::win::{from_wide_ptr, wide};

const HWID_PROBE: &str = r"NOTSOBADUSB\GATE_SELFTEST";
const COMPAT_PROBE: &str = r"NOTSOBADUSB\GATE_COMPAT";
const COMPAT_HW: &str = r"NOTSOBADUSB\GATE_COMPATHW";
const REMOVABLE_HW: &str = r"NOTSOBADUSB\GATE_REMOVABLE";
const CONTROL_ID: &str = r"NOTSOBADUSB\GATE_CONTROL";
const SWD_ENUM: &str = "notsobadUSB";

unsafe extern "system" fn on_created(
    _h: HSWDEVICE,
    hr: HRESULT,
    ctx: *const core::ffi::c_void,
    id: PCWSTR,
) {
    let tx = unsafe { &*(ctx as *const mpsc::Sender<(HRESULT, String)>) };
    let id = unsafe { from_wide_ptr(id, 400) };
    let _ = tx.send((hr, id));
}

fn multi(items: &[&str]) -> Vec<u16> {
    let mut v: Vec<u16> = Vec::new();
    for s in items {
        v.extend(s.encode_utf16());
        v.push(0);
    }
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

/// Creates a software device. `removable` sets SWDeviceCapabilitiesRemovable.
pub(crate) fn create_named(
    hwid: &str,
    extra_compat: Option<&str>,
    inst_name: &str,
    removable: bool,
) -> Result<SwDev, String> {
    let (tx, rx) = mpsc::channel();
    let ctx = Box::new(tx);
    let hw = multi(&[hwid]);
    let compat = match extra_compat {
        Some(c) => multi(&[c, r"SWD\GenericRaw"]),
        None => multi(&[r"SWD\GenericRaw"]),
    };
    let inst = wide(inst_name);
    let desc = wide("notsobadUSB gate self-test");
    let info = SW_DEVICE_CREATE_INFO {
        cbSize: std::mem::size_of::<SW_DEVICE_CREATE_INFO>() as u32,
        pszInstanceId: inst.as_ptr(),
        pszzHardwareIds: hw.as_ptr(),
        pszzCompatibleIds: compat.as_ptr(),
        pContainerId: std::ptr::null(),
        CapabilityFlags: 0x2 | 0x4 | if removable { 0x1 } else { 0 }, // silent, hidden, [removable]
        pszDeviceDescription: desc.as_ptr(),
        pszDeviceLocation: std::ptr::null(),
        pSecurityDescriptor: std::ptr::null(),
    };
    let enumerator = wide(SWD_ENUM);
    let parent = wide(r"HTREE\ROOT\0");
    let mut h: HSWDEVICE = std::ptr::null_mut();
    let hr = unsafe {
        SwDeviceCreate(
            enumerator.as_ptr(),
            parent.as_ptr(),
            &info,
            0,
            std::ptr::null(),
            Some(on_created),
            &*ctx as *const _ as *const core::ffi::c_void,
            &mut h,
        )
    };
    if hr < 0 {
        return Err(format!("SwDeviceCreate failed 0x{:08X}", hr as u32));
    }
    match rx.recv_timeout(std::time::Duration::from_secs(20)) {
        Ok((hr, id)) if hr >= 0 => Ok(SwDev {
            h,
            instance: id,
            _ctx: ctx,
        }),
        other => {
            unsafe { SwDeviceClose(h) };
            // The callback may still fire after a timeout: never free its context.
            Box::leak(ctx);
            Err(match other {
                Ok((hr, _)) => format!("software device creation failed 0x{:08X}", hr as u32),
                Err(_) => "software device creation timed out".into(),
            })
        }
    }
}

fn swd_instance(name: &str) -> String {
    format!(r"SWD\{SWD_ENUM}\{name}")
}

/// True once Windows has installed a driver for the device. A software device can START
/// without any driver (raw), so "started" proves nothing; an installed driver (INF path) is
/// what the policy decides.
pub(crate) fn driver_installed(instance: &str) -> bool {
    use windows_sys::Win32::Devices::Properties::DEVPKEY_Device_DriverInfPath;
    cfg::locate(instance, true)
        .and_then(|dn| cfg::prop_str(dn, &DEVPKEY_Device_DriverInfPath))
        .is_some()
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

/// Positive evidence: Windows' install log says this instance's install was blocked by policy.
pub fn blocked_in_setupapi(instance: &str) -> bool {
    let path = super::system32()
        .parent()
        .map(|w| w.join("INF").join("setupapi.dev.log"))
        .unwrap_or_default();
    let Ok(bytes) = std::fs::read(&path) else {
        return false;
    };
    let text =
        String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(4 << 20)..]).to_lowercase();
    let head = format!(
        "device install (hardware initiated) - {}]",
        instance.to_lowercase()
    );
    let Some(start) = text.rfind(&head) else {
        return false;
    };
    // This instance's own section only: never past the next section header.
    let rest = &text[start + head.len()..];
    let section = &rest[..rest.find(">>>  [").unwrap_or(rest.len())];
    // It must have finished, with Windows' policy-block status, and say why.
    let Some(exit) = section.find("<<<  [exit status:") else {
        return false;
    };
    let exit_line = section[exit..].lines().next().unwrap_or("");
    exit_line.contains("failure(0xe0000248)")
        && section[..exit].contains("installation of device is blocked by policy")
}

/// Waits until a probe's block shows up in the install log (and it still has no driver).
fn blocked_within(instance: &str, ms: u64) -> Result<(), String> {
    let t0 = crate::win::tick_ms();
    loop {
        if driver_installed(instance) {
            return Err(format!("{instance} got a driver"));
        }
        if blocked_in_setupapi(instance) {
            return Ok(());
        }
        if crate::win::tick_ms() - t0 > ms {
            return Err(format!(
                "no 'blocked by policy' record for {instance} in setupapi.dev.log"
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

struct Entries {
    deny: Vec<String>,
    allow: Vec<String>,
}

fn add_entries(e: &Entries) -> Result<(), String> {
    reg::append_list(&list_path("DenyDeviceIDs"), &e.deny)
        .map_err(|x| format!("deny list: error {x}"))?;
    reg::append_list(&list_path(ALLOW_IDS), &e.allow)
        .map_err(|x| format!("allow list: error {x}"))?;
    super::policy::record_hash();
    Ok(())
}

fn remove_entries(e: &Entries) {
    let _ = reg::remove_from_list(&list_path("DenyDeviceIDs"), &e.deny);
    let _ = reg::remove_from_list(&list_path(ALLOW_IDS), &e.allow);
    super::policy::record_hash();
}

/// Runs the probes against whatever policy is in place. `full` adds the removable probes
/// (only meaningful when DenyRemovableDevices is set, i.e. on the real gate policy).
pub fn run_probes(full: bool, log: Log) -> Result<String, String> {
    let t = crate::win::tick_ms();
    let layered_name = format!("GateAllowed{t}");
    let lrem_name = format!("GateAllowedRem{t}");
    let entries = Entries {
        deny: vec![HWID_PROBE.into(), COMPAT_PROBE.into()],
        allow: if full {
            vec![swd_instance(&layered_name), swd_instance(&lrem_name)]
        } else {
            vec![swd_instance(&layered_name)]
        },
    };
    add_entries(&entries)?;
    sync(log);
    let result = (|| {
        let control = create_named(CONTROL_ID, None, &format!("GateControl{t}"), false)?;
        let took = installed_within(&control.instance, 20_000)
            .ok_or("INCONCLUSIVE: the control device got no driver, so the test proves nothing")?;
        log(&format!("self-test: control got its driver in {took} ms"));
        let wait = (took * 4).max(6_000);

        let hw = create_named(HWID_PROBE, None, &format!("GateProbe{t}"), false)?;
        blocked_within(&hw.instance, wait.max(10_000))
            .map_err(|e| format!("denied hardware ID was not blocked: {e}"))?;
        log("self-test: denied hardware ID blocked by policy (setupapi)");

        let cp = create_named(
            COMPAT_HW,
            Some(COMPAT_PROBE),
            &format!("GateCompat{t}"),
            false,
        )?;
        blocked_within(&cp.instance, wait.max(10_000))
            .map_err(|e| format!("denied compatible ID was not blocked: {e}"))?;
        log("self-test: denied compatible ID blocked by policy (USB class denies work)");

        let layered = create_named(HWID_PROBE, None, &layered_name, false)?;
        installed_within(&layered.instance, 20_000).ok_or(
            "an allowlisted instance of a denied ID got no driver: approvals would not work",
        )?;
        log("self-test: allowlisted instance overrode the deny (approvals work)");

        if full {
            let rem = create_named(REMOVABLE_HW, None, &format!("GateRemovable{t}"), true)?;
            blocked_within(&rem.instance, wait.max(10_000))
                .map_err(|e| format!("removable device was not blocked: {e}"))?;
            log("self-test: removable device blocked by policy");
            let lrem = create_named(REMOVABLE_HW, None, &lrem_name, true)?;
            installed_within(&lrem.instance, 20_000)
                .ok_or("an allowlisted removable device got no driver")?;
            log("self-test: allowlisted removable device installed");
        }
        Ok("Windows enforces the gate on this machine".to_string())
    })();
    // No second sync: the policy Windows cached still holds the probe entries, which only
    // name throwaway IDs; the next sync drops them. Saves ~2.5 s on every enable.
    remove_entries(&entries);
    result
}

/// The real gate policy is in place (called by enable and the service at boot).
pub fn run(log: Log) -> Result<String, String> {
    let r = run_probes(true, log);
    super::policy::record_self_test(&r);
    r
}

/// Standalone check with a MINIMAL policy (deny only the probe IDs, allowlist only the
/// layered probe, no USB class or removable denies): nothing real can be blocked. Whatever
/// policy existed is backed up first and restored exactly (verified) afterwards.
pub fn standalone(log: Log) -> Result<String, String> {
    const TEST_BACKUP: &str = r"SOFTWARE\notsobadUSB\Gate\TestBackup";
    if super::policy::phase() == super::policy::Phase::On {
        return run(log);
    }
    if super::policy::phase() != super::policy::Phase::Off {
        return Err("a gate change is in progress; run disable first".into());
    }
    if reg::exists(TEST_BACKUP) {
        return Err(format!(
            "a previous self-test did not finish restoring; HKLM\\{TEST_BACKUP} holds the original policy"
        ));
    }
    let had = reg::exists(RESTRICTIONS);
    if had {
        reg::copy_tree(RESTRICTIONS, TEST_BACKUP).map_err(|e| format!("backup: error {e}"))?;
    }
    let setup = (|| {
        let k = reg::create(RESTRICTIONS).map_err(|e| format!("policy key: error {e}"))?;
        k.set_dword("AllowDenyLayered", 1)
            .map_err(|e| format!("layered: {e}"))?;
        k.set_dword("DenyDeviceIDs", 1)
            .map_err(|e| format!("deny flag: {e}"))?;
        k.set_dword(ALLOW_IDS, 1)
            .map_err(|e| format!("allow flag: {e}"))?;
        k.flush();
        Ok::<(), String>(())
    })();
    let result = setup.and_then(|_| run_probes(false, log));
    // Exact, verified restore.
    reg::delete_tree(RESTRICTIONS);
    if had {
        if let Err(e) = reg::copy_tree(TEST_BACKUP, RESTRICTIONS) {
            return Err(format!(
                "{result:?}; RESTORE FAILED: error {e}; original kept at HKLM\\{TEST_BACKUP}"
            ));
        }
        if reg::snapshot(TEST_BACKUP) != reg::snapshot(RESTRICTIONS) {
            return Err(format!(
                "{result:?}; RESTORE MISMATCH; original kept at HKLM\\{TEST_BACKUP}"
            ));
        }
    }
    reg::delete_tree(TEST_BACKUP);
    sync(log);
    result
}

#[cfg(test)]
mod tests {
    /// Reads this machine's real setupapi.dev.log (run with --ignored).
    #[test]
    #[ignore]
    fn parses_blocked_probe_from_real_log() {
        assert!(super::blocked_in_setupapi(
            r"SWD\notsobadUSB\GateProbe62208734"
        ));
        assert!(!super::blocked_in_setupapi(
            r"SWD\notsobadUSB\DoesNotExist1"
        ));
        assert!(super::blocked_in_setupapi(
            r"SWD\notsobadUSB\GateCompat63982859"
        ));
        // An installed probe has no blocked section (allowed devices install through the
        // kernel fast path and leave no install section at all).
        assert!(!super::blocked_in_setupapi(
            r"SWD\notsobadUSB\GateControl63982859"
        ));
    }
}
