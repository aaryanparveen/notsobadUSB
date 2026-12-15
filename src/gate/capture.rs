//! Capture-only driver, step 0: the safety experiment (docs/review/capture-driver.md §8, E1-E3
//! and E6). It answers whether Microsoft's inbox WinUSB driver can be put on a device the gate
//! is holding, without the device ever running. The device stays switched off (persistently
//! disabled) the whole time, and everything is undone at the end.
//!
//! E1  the held device's setup class can be switched to USBDevice and winusb.inf offers its
//!     generic WINUSB driver for it;
//! E2  DiInstallDevice installs it while the instance is allow-listed for ~1 s, with no policy
//!     sync (a sync would let Windows sweep in the real HID driver);
//! E3  the device is still switched off after the install (it never started);
//! E6  teardown: uninstalled, re-detected, and blocked by the gate again.
//!
//! Nothing here ever enables the device. A crash between the allow and its removal is repaired
//! by `recover()` (called from `policy::recover()`).

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;
use windows_sys::Win32::Devices::Properties::{DEVPKEY_Device_DriverInfPath, DEVPKEY_Device_DriverInfSection, DEVPKEY_Device_Service};
use windows_sys::Win32::System::Registry::{REG_DWORD, REG_MULTI_SZ, RegCloseKey, RegSetValueExW};

use super::policy::{Log, add_allows, phase, remove_allows, Phase};
use super::{GATE_KEY, reg};
use crate::device::cfg;
use crate::win::wide;

const RECORD: &str = r"SOFTWARE\notsobadUSB\Gate\Capture";
const USBDEVICE_CLASS: &str = "{88BAE032-5A81-49f0-BC3D-A4FF138216D6}";
const CAPTURE_IF: &str = "{10085efc-c995-4b90-a609-4b5b74cff6da}";
const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
const CM_PROB_DISABLED: u32 = 22;

fn multi(items: &[&str]) -> Vec<u16> {
    let mut v = Vec::new();
    for s in items {
        v.extend(s.encode_utf16());
        v.push(0);
    }
    v.push(0);
    v
}

fn bytes(w: &[u16]) -> (&[u8], u32) {
    let b = unsafe { std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 2) };
    (b, (w.len() * 2) as u32)
}

fn wstr(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

fn problem(instance: &str) -> Option<u32> {
    let dn = cfg::locate(instance, false)?;
    let (mut st, mut pr) = (0u32, 0u32);
    (unsafe { CM_Get_DevNode_Status(&mut st, &mut pr, dn, 0) } == 0).then_some(pr)
}

struct DevInfo {
    set: HDEVINFO,
    dev: SP_DEVINFO_DATA,
}

impl Drop for DevInfo {
    fn drop(&mut self) {
        unsafe { SetupDiDestroyDeviceInfoList(self.set) };
    }
}

fn open(instance: &str) -> Result<DevInfo, String> {
    let set = unsafe { SetupDiCreateDeviceInfoList(std::ptr::null(), std::ptr::null_mut()) };
    if set == INVALID_HANDLE_VALUE || set == 0 {
        return Err("SetupDiCreateDeviceInfoList failed".into());
    }
    let mut dev: SP_DEVINFO_DATA = unsafe { std::mem::zeroed() };
    dev.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
    let w = wide(instance);
    if unsafe { SetupDiOpenDeviceInfoW(set, w.as_ptr(), std::ptr::null_mut(), 0, &mut dev) } == 0 {
        unsafe { SetupDiDestroyDeviceInfoList(set) };
        return Err(format!("SetupDiOpenDeviceInfo failed ({})", last()));
    }
    Ok(DevInfo { set, dev })
}

const INVALID_HANDLE_VALUE: isize = -1;

fn last() -> u32 {
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

/// Removes a stale allow entry and record left by a crash mid-experiment. The devnode itself
/// stays persistently disabled, so it never runs; it is uninstalled when found.
pub fn recover(log: Log) {
    let Some(k) = reg::open(RECORD, false) else { return };
    let Some(instance) = k.sz("Instance") else {
        drop(k);
        reg::delete_tree(RECORD);
        return;
    };
    drop(k);
    log(&format!("capture test was interrupted: removing its allow entry for {instance}"));
    let _ = remove_allows(&[instance.clone()]);
    if let Some(dn) = cfg::locate(&instance, true) {
        unsafe { CM_Uninstall_DevNode(dn, 0) };
    }
    reg::delete_tree(RECORD);
}

/// Runs E1-E3 and E6 on a device the gate is holding. Never enables it.
pub fn test(instance: &str, log: Log) -> Result<String, String> {
    if phase() != Phase::On {
        return Err("the gate must be on (the device has to be one the gate is holding)".into());
    }
    super::policy::validate_root(instance)?;
    let dn = cfg::locate(instance, false).ok_or("the device is not plugged in")?;
    if cfg::is_hub(dn, instance) {
        return Err("refused: a hub".into());
    }
    if cfg::prop_str(dn, &DEVPKEY_Device_DriverInfPath).is_some() {
        return Err("refused: the device already has a driver (the gate is not holding it)".into());
    }
    let mut parent = 0u32;
    unsafe { CM_Get_Parent(&mut parent, dn, 0) };
    let mut report: Vec<String> = Vec::new();

    // Record first, flushed: a crash from here on is repaired by recover().
    let rec = reg::create(RECORD).map_err(|e| format!("record: error {e}"))?;
    rec.set_sz("Instance", instance).map_err(|e| format!("record: error {e}"))?;
    rec.set_sz("Phase", "Arming").map_err(|e| format!("record: error {e}"))?;
    rec.flush();

    let result = (|| -> Result<(), String> {
        // E3a: switch it off persistently before anything else.
        if unsafe { CM_Disable_DevNode(dn, CM_DISABLE_PERSIST | 0x4 /* UI_NOT_OK */) } != 0 {
            return Err("E3a FAIL: could not switch the held device off".into());
        }
        if problem(instance) != Some(CM_PROB_DISABLED) {
            return Err(format!("E3a FAIL: device not reported as disabled (problem {:?})", problem(instance)));
        }
        report.push("E3a pass: held device switched off (problem 22)".into());

        let mut d = open(instance)?;
        // E1a: setup class -> USBDevice.
        let cls = wide(USBDEVICE_CLASS);
        let (b, n) = bytes(&cls);
        if unsafe { SetupDiSetDeviceRegistryPropertyW(d.set, &mut d.dev, SPDRP_CLASSGUID, b.as_ptr(), n) } == 0 {
            return Err(format!("E1a FAIL: class switch refused ({})", last()));
        }
        report.push("E1a pass: setup class switched to USBDevice".into());

        // Interface GUID + our marker, and admin/SYSTEM-only access.
        let hk = unsafe { SetupDiCreateDevRegKeyW(d.set, &d.dev, DICS_FLAG_GLOBAL, 0, DIREG_DEV, std::ptr::null(), std::ptr::null()) };
        if hk.is_null() || hk as isize == INVALID_HANDLE_VALUE {
            return Err(format!("could not open Device Parameters ({})", last()));
        }
        let guids = multi(&[CAPTURE_IF]);
        let (gb, gn) = bytes(&guids);
        let one = 1u32.to_le_bytes();
        unsafe {
            RegSetValueExW(hk, wide("DeviceInterfaceGUIDs").as_ptr(), 0, REG_MULTI_SZ, gb.as_ptr(), gn);
            RegSetValueExW(hk, wide("NotsobadusbCapture").as_ptr(), 0, REG_DWORD, one.as_ptr(), 4);
            RegCloseKey(hk);
        }
        let sd = wide(SDDL);
        let (sb, sn) = bytes(&sd);
        if unsafe { SetupDiSetDeviceRegistryPropertyW(d.set, &mut d.dev, SPDRP_SECURITY_SDS, sb.as_ptr(), sn) } == 0 {
            report.push(format!("note: device security not set ({})", last()));
        }

        // E1b: winusb.inf's generic WINUSB node offered for this device.
        let mut ip: SP_DEVINSTALL_PARAMS_W = unsafe { std::mem::zeroed() };
        ip.cbSize = std::mem::size_of::<SP_DEVINSTALL_PARAMS_W>() as u32;
        if unsafe { SetupDiGetDeviceInstallParamsW(d.set, &d.dev, &mut ip) } == 0 {
            return Err(format!("install params ({})", last()));
        }
        ip.Flags |= DI_ENUMSINGLEINF | DI_QUIETINSTALL;
        ip.FlagsEx |= DI_FLAGSEX_ALLOWEXCLUDEDDRVS;
        let inf = super::system32().parent().map(|w| w.join("INF").join("winusb.inf")).unwrap_or_default();
        let infw = wide(&inf.to_string_lossy());
        ip.DriverPath = [0; 260];
        ip.DriverPath[..infw.len().min(259)].copy_from_slice(&infw[..infw.len().min(259)]);
        if unsafe { SetupDiSetDeviceInstallParamsW(d.set, &d.dev, &ip) } == 0 {
            return Err(format!("install params ({})", last()));
        }
        if unsafe { SetupDiBuildDriverInfoList(d.set, &mut d.dev, SPDIT_CLASSDRIVER) } == 0 {
            return Err(format!("E1b FAIL: driver list ({})", last()));
        }
        let mut chosen: Option<SP_DRVINFO_DATA_V2_W> = None;
        let mut seen: Vec<String> = Vec::new();
        let mut buf = vec![0u64; 1024]; // 8 KiB, 8-byte aligned
        for i in 0..64 {
            let mut drv: SP_DRVINFO_DATA_V2_W = unsafe { std::mem::zeroed() };
            drv.cbSize = std::mem::size_of::<SP_DRVINFO_DATA_V2_W>() as u32;
            if unsafe { SetupDiEnumDriverInfoW(d.set, &d.dev, SPDIT_CLASSDRIVER, i, &mut drv) } == 0 {
                break;
            }
            let det = buf.as_mut_ptr() as *mut SP_DRVINFO_DETAIL_DATA_W;
            unsafe { (*det).cbSize = std::mem::size_of::<SP_DRVINFO_DETAIL_DATA_W>() as u32 };
            let mut need = 0u32;
            if unsafe { SetupDiGetDriverInfoDetailW(d.set, &d.dev, &drv, det, (buf.len() * 8) as u32, &mut need) } == 0 {
                continue;
            }
            let (section, hwid, provider) = unsafe { (wstr(&(*det).SectionName), wstr(std::slice::from_raw_parts((*det).HardwareID.as_ptr(), 200)), wstr(&drv.ProviderName)) };
            seen.push(format!("{section} [{hwid}] {provider}"));
            if section.eq_ignore_ascii_case("WINUSB") && hwid.eq_ignore_ascii_case(r"USB\MS_COMP_WINUSB") && provider.eq_ignore_ascii_case("Microsoft") && chosen.is_none() {
                chosen = Some(drv);
            }
        }
        let Some(drv) = chosen else {
            return Err(format!("E1b FAIL: winusb.inf offered no generic WINUSB node; saw: {}", seen.join("; ")));
        };
        report.push(format!("E1b pass: WINUSB node offered ({} node(s) total)", seen.len()));

        // E2: install with the instance allowed for about a second, no sync.
        rec.set_sz("Phase", "Allowed").map_err(|e| format!("record: error {e}"))?;
        rec.flush();
        add_allows(&[instance.to_string()])?;
        let t0 = crate::win::tick_ms();
        let mut reboot = 0;
        let ok = unsafe { DiInstallDevice(std::ptr::null_mut(), d.set, &d.dev, &drv, DIIDFLAG_NOFINISHINSTALLUI, &mut reboot) } != 0;
        let err = last();
        let _ = remove_allows(&[instance.to_string()]);
        let _ = rec.set_sz("Phase", "Bound");
        rec.flush();
        log(&format!("allow entry existed for {} ms", crate::win::tick_ms() - t0));
        if !ok {
            return Err(format!("E2 FAIL: DiInstallDevice error 0x{err:08X}{}", if err == 0xE000_0248 { " (blocked by policy: the install did not see the allow without a sync)" } else { "" }));
        }
        let service = cfg::locate(instance, true).and_then(|n| cfg::prop_str(n, &DEVPKEY_Device_Service)).unwrap_or_default();
        let section = cfg::locate(instance, true).and_then(|n| cfg::prop_str(n, &DEVPKEY_Device_DriverInfSection)).unwrap_or_default();
        if !service.eq_ignore_ascii_case("WinUSB") {
            return Err(format!("E2 FAIL: installed service is '{service}' (section '{section}'), not WinUSB"));
        }
        report.push(format!("E2 pass: WinUSB installed without a policy sync (reboot needed: {})", reboot != 0));

        // E3b: it must still be off.
        if problem(instance) != Some(CM_PROB_DISABLED) {
            return Err(format!("E3b FAIL: after the install the device is not disabled (problem {:?})", problem(instance)));
        }
        report.push("E3b pass: still switched off after the install (it never ran)".into());
        Ok(())
    })();

    // E6: teardown, whatever happened above. Uninstalling deletes Device Parameters, the
    // security setting and the class switch; re-detection must end blocked by the gate.
    let _ = remove_allows(&[instance.to_string()]);
    if let Ok(d) = open(instance) {
        let mut reboot = 0;
        if unsafe { DiUninstallDevice(std::ptr::null_mut(), d.set, &d.dev, 0, &mut reboot) } == 0 {
            if let Some(n) = cfg::locate(instance, true) {
                unsafe { CM_Uninstall_DevNode(n, 0) };
            }
        }
    }
    if parent != 0 {
        unsafe { CM_Reenumerate_DevNode(parent, 0) };
    }
    let mut teardown = "E6: device not seen again within 8 s (unplugged?)".to_string();
    let t0 = crate::win::tick_ms();
    while crate::win::tick_ms() - t0 < 8_000 {
        if let Some(n) = cfg::locate(instance, false) {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            let drv = cfg::prop_str(n, &DEVPKEY_Device_DriverInfPath);
            teardown = match drv {
                None => format!("E6 pass: re-detected with no driver{}", if super::selftest::blocked_in_setupapi(instance) { " (blocked by policy)" } else { "" }),
                Some(inf) => {
                    unsafe { CM_Disable_DevNode(n, 0x4) };
                    format!("E6 FAIL: re-detected WITH driver {inf}; switched it off")
                }
            };
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    report.push(teardown);
    reg::delete_tree(RECORD);
    let _ = GATE_KEY;
    for l in &report {
        log(l);
    }
    match result {
        Ok(()) => Ok(report.join("\n")),
        Err(e) => Err(format!("{e}\n{}", report.join("\n"))),
    }
}
