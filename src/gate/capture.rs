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
use windows_sys::Win32::Devices::Properties::{
    DEVPKEY_Device_DriverInfPath, DEVPKEY_Device_DriverInfSection, DEVPKEY_Device_Service,
};
use windows_sys::Win32::System::Registry::{REG_DWORD, REG_MULTI_SZ, RegCloseKey, RegSetValueExW};

use super::policy::{Log, Phase, add_allows, phase, remove_allows};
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

/// Creation time of a running process (None if it is not running).
pub(super) fn process_start(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let h = crate::win::Handle(h);
    let mut code = 0u32;
    if unsafe { GetExitCodeProcess(h.0, &mut code) } == 0 || code != 259 {
        return None; // not STILL_ACTIVE
    }
    let z = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut c, mut e, mut k, mut u) = (z, z, z, z);
    if unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) } == 0 {
        return None;
    }
    Some(((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
}

fn last() -> u32 {
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

/// Removes a stale allow entry and record left by a crash mid-experiment. The devnode itself
/// stays persistently disabled, so it never runs; it is uninstalled when found.
/// The crash record of one capture: its own key per device, so captures of several devices
/// at once never share (or delete) each other's record.
fn record_path(instance: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in instance.to_uppercase().bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!(r"{RECORD}\{h:016x}")
}

/// Repairs captures that were interrupted (crash, power loss): for each record whose helper
/// is no longer running, removes its allow entry and uninstalls the device (it is re-detected
/// and blocked again). Records of captures that are running right now are left alone.
pub fn recover(log: Log) {
    let Some(root) = reg::open(RECORD, false) else {
        return;
    };
    let mut paths: Vec<String> = root
        .subkeys()
        .into_iter()
        .map(|k| format!(r"{RECORD}\{k}"))
        .collect();
    // A record from before per-device records lived in the Capture key itself.
    if root.sz("Instance").is_some() {
        paths.push(RECORD.to_string());
    }
    drop(root);
    for path in paths {
        let Some(k) = reg::open(&path, false) else {
            continue;
        };
        // Same PID and same start time = still running (a recycled PID is some other process).
        let start = k.sz("PidStart").and_then(|s| s.parse::<u64>().ok());
        if let (Some(pid), Some(start)) = (k.dword("Pid"), start) {
            if process_start(pid) == Some(start) {
                continue;
            }
        }
        let instance = k.sz("Instance");
        drop(k);
        if let Some(instance) = instance {
            log(&format!(
                "capture was interrupted: removing its allow entry for {instance}"
            ));
            let _ = remove_allows(&[instance.clone()]);
            if let Some(dn) = cfg::locate(&instance, true) {
                unsafe { CM_Uninstall_DevNode(dn, 0) };
            }
        }
        if path == RECORD {
            for v in ["Instance", "Phase", "Pid", "PidStart"] {
                if let Some(k) = reg::open(RECORD, true) {
                    k.delete_value(v);
                }
            }
        } else {
            reg::delete_tree(&path);
        }
    }
}

/// E3a, E1, E2, E3b: switch the held device off, bind WinUSB to it with the instance
/// allow-listed for about a second, and verify it is WinUSB and still off. Never enables it.
fn bind(
    instance: &str,
    dn: u32,
    rec: &reg::Key,
    report: &mut Vec<String>,
    log: Log,
) -> Result<(), String> {
    // E3a: switch it off persistently before anything else.
    if unsafe {
        CM_Disable_DevNode(dn, CM_DISABLE_PERSIST | 0x4 /* UI_NOT_OK */)
    } != 0
    {
        return Err("E3a FAIL: could not switch the held device off".into());
    }
    if problem(instance) != Some(CM_PROB_DISABLED) {
        return Err(format!(
            "E3a FAIL: device not reported as disabled (problem {:?})",
            problem(instance)
        ));
    }
    report.push("E3a pass: held device switched off (problem 22)".into());

    let mut d = open(instance)?;
    // E1a: setup class -> USBDevice.
    let cls = wide(USBDEVICE_CLASS);
    let (b, n) = bytes(&cls);
    if unsafe {
        SetupDiSetDeviceRegistryPropertyW(d.set, &mut d.dev, SPDRP_CLASSGUID, b.as_ptr(), n)
    } == 0
    {
        return Err(format!("E1a FAIL: class switch refused ({})", last()));
    }
    report.push("E1a pass: setup class switched to USBDevice".into());

    // Interface GUID + our marker, and admin/SYSTEM-only access.
    let hk = unsafe {
        SetupDiCreateDevRegKeyW(
            d.set,
            &d.dev,
            DICS_FLAG_GLOBAL,
            0,
            DIREG_DEV,
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if hk.is_null() || hk as isize == INVALID_HANDLE_VALUE {
        return Err(format!("could not open Device Parameters ({})", last()));
    }
    let guids = multi(&[CAPTURE_IF]);
    let (gb, gn) = bytes(&guids);
    let one = 1u32.to_le_bytes();
    unsafe {
        RegSetValueExW(
            hk,
            wide("DeviceInterfaceGUIDs").as_ptr(),
            0,
            REG_MULTI_SZ,
            gb.as_ptr(),
            gn,
        );
        RegSetValueExW(
            hk,
            wide("NotsobadusbCapture").as_ptr(),
            0,
            REG_DWORD,
            one.as_ptr(),
            4,
        );
        RegCloseKey(hk);
    }
    // Fatal, and before anything is installed: without it the WinUSB interface would be open
    // to standard users, and any medium-integrity process could send the device arbitrary
    // transfers (SCSI writes to a stick, for one) while we hold it. The caller tears down.
    let sd = wide(SDDL);
    let (sb, sn) = bytes(&sd);
    if unsafe {
        SetupDiSetDeviceRegistryPropertyW(d.set, &mut d.dev, SPDRP_SECURITY_SDS, sb.as_ptr(), sn)
    } == 0
    {
        return Err(format!(
            "E1a FAIL: could not restrict the device to administrators ({}); nothing installed",
            last()
        ));
    }
    report.push("E1a pass: device access restricted to SYSTEM and administrators".into());

    // E1b: winusb.inf's generic WINUSB node offered for this device.
    let mut ip: SP_DEVINSTALL_PARAMS_W = unsafe { std::mem::zeroed() };
    ip.cbSize = std::mem::size_of::<SP_DEVINSTALL_PARAMS_W>() as u32;
    if unsafe { SetupDiGetDeviceInstallParamsW(d.set, &d.dev, &mut ip) } == 0 {
        return Err(format!("install params ({})", last()));
    }
    ip.Flags |= DI_ENUMSINGLEINF | DI_QUIETINSTALL;
    ip.FlagsEx |= DI_FLAGSEX_ALLOWEXCLUDEDDRVS;
    let inf = super::system32()
        .parent()
        .map(|w| w.join("INF").join("winusb.inf"))
        .unwrap_or_default();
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
        if unsafe {
            SetupDiGetDriverInfoDetailW(d.set, &d.dev, &drv, det, (buf.len() * 8) as u32, &mut need)
        } == 0
        {
            continue;
        }
        let (section, hwid, provider) = unsafe {
            (
                wstr(&(*det).SectionName),
                wstr(std::slice::from_raw_parts((*det).HardwareID.as_ptr(), 200)),
                wstr(&drv.ProviderName),
            )
        };
        seen.push(format!("{section} [{hwid}] {provider}"));
        if section.eq_ignore_ascii_case("WINUSB")
            && hwid.eq_ignore_ascii_case(r"USB\MS_COMP_WINUSB")
            && provider.eq_ignore_ascii_case("Microsoft")
            && chosen.is_none()
        {
            chosen = Some(drv);
        }
    }
    let Some(drv) = chosen else {
        return Err(format!(
            "E1b FAIL: winusb.inf offered no generic WINUSB node; saw: {}",
            seen.join("; ")
        ));
    };
    report.push(format!(
        "E1b pass: WINUSB node offered ({} node(s) total)",
        seen.len()
    ));

    // E2: install with the instance allowed for about a second, no sync.
    rec.set_sz("Phase", "Allowed")
        .map_err(|e| format!("record: error {e}"))?;
    rec.flush();
    add_allows(&[instance.to_string()])?;
    let t0 = crate::win::tick_ms();
    let mut reboot = 0;
    let ok = unsafe {
        DiInstallDevice(
            std::ptr::null_mut(),
            d.set,
            &d.dev,
            &drv,
            DIIDFLAG_NOFINISHINSTALLUI,
            &mut reboot,
        )
    } != 0;
    let err = last();
    let _ = remove_allows(&[instance.to_string()]);
    let _ = rec.set_sz("Phase", "Bound");
    rec.flush();
    log(&format!(
        "allow entry existed for {} ms",
        crate::win::tick_ms() - t0
    ));
    if !ok {
        return Err(format!(
            "E2 FAIL: DiInstallDevice error 0x{err:08X}{}",
            if err == 0xE000_0248 {
                " (blocked by policy: the install did not see the allow without a sync)"
            } else {
                ""
            }
        ));
    }
    let service = cfg::locate(instance, true)
        .and_then(|n| cfg::prop_str(n, &DEVPKEY_Device_Service))
        .unwrap_or_default();
    let section = cfg::locate(instance, true)
        .and_then(|n| cfg::prop_str(n, &DEVPKEY_Device_DriverInfSection))
        .unwrap_or_default();
    if !service.eq_ignore_ascii_case("WinUSB") {
        return Err(format!(
            "E2 FAIL: installed service is '{service}' (section '{section}'), not WinUSB"
        ));
    }
    report.push(format!(
        "E2 pass: WinUSB installed without a policy sync (reboot needed: {})",
        reboot != 0
    ));

    // E3b: whatever runs now must be WinUSB alone. DiInstallDevice clears the disabled flag
    // and starts the device (seen on Windows 11 Home 26300), which is safe only because the
    // driver is WinUSB: it passes nothing to Windows' input stack. So: the service must be
    // WinUSB (checked above) and no child device may exist (a HID driver would create HID
    // collections under it). Anything else: switch it off and stop.
    let children = cfg::locate(instance, false)
        .map(cfg::children)
        .unwrap_or_default();
    if !children.is_empty() {
        if let Some(n) = cfg::locate(instance, false) {
            unsafe { CM_Disable_DevNode(n, CM_DISABLE_PERSIST | 0x4) };
        }
        let ids: Vec<String> = children.iter().filter_map(|c| cfg::device_id(*c)).collect();
        return Err(format!(
            "E3b FAIL: child devices appeared under it ({}); switched it off",
            ids.join(", ")
        ));
    }
    let state = if problem(instance) == Some(CM_PROB_DISABLED) {
        "still switched off"
    } else {
        "running under WinUSB only, no child devices"
    };
    report.push(format!("E3b pass: {state}"));
    Ok(())
}

/// E6: undo everything, whatever happened before. Uninstalling deletes Device Parameters,
/// the security setting and the class switch; re-detection must end blocked by the gate.
fn teardown(instance: &str, parent: u32) -> String {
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
                None => format!(
                    "E6 pass: re-detected with no driver{}",
                    if super::selftest::blocked_in_setupapi(instance) {
                        " (blocked by policy)"
                    } else {
                        ""
                    }
                ),
                Some(inf) => {
                    unsafe { CM_Disable_DevNode(n, 0x4) };
                    format!("E6 FAIL: re-detected WITH driver {inf}; switched it off")
                }
            };
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    teardown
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
    let rec_path = record_path(instance);
    let rec = reg::create(&rec_path).map_err(|e| format!("record: error {e}"))?;
    rec.set_sz("Instance", instance)
        .map_err(|e| format!("record: error {e}"))?;
    rec.set_sz("Phase", "Arming")
        .map_err(|e| format!("record: error {e}"))?;
    let _ = rec.set_dword("Pid", std::process::id());
    let _ = rec.set_sz(
        "PidStart",
        &process_start(std::process::id())
            .map(|t| t.to_string())
            .unwrap_or_default(),
    );
    rec.flush();

    let result = bind(instance, dn, &rec, &mut report, log);

    let teardown = teardown(instance, parent);
    report.push(teardown);
    reg::delete_tree(&rec_path);
    let _ = GATE_KEY;
    for l in &report {
        log(l);
    }
    match result {
        Ok(()) => Ok(report.join("\n")),
        Err(e) => Err(format!("{e}\n{}", report.join("\n"))),
    }
}

// ------------------------------------------------------------------ live capture session

/// Streams one line per event to the app (stdout of the helper): `STATUS\t…`, `KEY\t…`,
/// `MOUSE\t…`, `RAW\t…`, `KEYSTATS\t…` and `PROBE\t…` (keyprobe.rs), then `DONE\t…` or
/// `ERROR\t…`. Typed content goes nowhere else (not the gate log).
pub struct Out(pub std::io::Stdout);

/// Microseconds on the system-wide performance counter (comparable across processes, so
/// packets from several captured devices line up).
pub fn qpc_us() -> u64 {
    use windows_sys::Win32::System::Performance::{
        QueryPerformanceCounter, QueryPerformanceFrequency,
    };
    let (mut c, mut f) = (0i64, 0i64);
    unsafe {
        QueryPerformanceCounter(&mut c);
        QueryPerformanceFrequency(&mut f);
    }
    if f <= 0 {
        0
    } else {
        (c as i128 * 1_000_000 / f as i128) as u64
    }
}

fn hexs(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02X}"));
    }
    s
}

impl Out {
    /// One transfer: `PKT  t_us  dir(in|out)  endpoint  kind(ctrl|intr|bulk)  class  setup|-  length  data`.
    /// Data is kept up to 64 KiB per packet (the length field keeps the real size).
    pub fn pkt(&self, dir: &str, ep: u8, kind: &str, class: u8, setup: Option<&[u8]>, data: &[u8]) {
        self.pkt_capped(dir, ep, kind, class, setup, data, 64 * 1024);
    }

    /// [`Out::pkt`] keeping at most `cap` bytes of the data (the length field keeps the real
    /// size): bulk writes of a whole disk would otherwise flood the packet view.
    #[allow(clippy::too_many_arguments)]
    pub fn pkt_capped(
        &self,
        dir: &str,
        ep: u8,
        kind: &str,
        class: u8,
        setup: Option<&[u8]>,
        data: &[u8],
        cap: usize,
    ) {
        use std::io::Write;
        let setup = setup.map(hexs).unwrap_or_else(|| "-".into());
        let mut l = self.0.lock();
        let _ = writeln!(
            l,
            "PKT\t{}\t{dir}\t{ep:02X}\t{kind}\t{class:02X}\t{setup}\t{}\t{}",
            qpc_us(),
            data.len(),
            hexs(&data[..data.len().min(cap)])
        );
        let _ = l.flush();
    }

    /// A line of tab-separated fields (each cleaned of tabs and line breaks).
    pub fn fields(&self, kind: &str, fields: &[String]) {
        let clean: Vec<String> = fields
            .iter()
            .map(|f| {
                f.chars()
                    .map(|c| {
                        if c == '\t' || c == '\n' || c == '\r' {
                            ' '
                        } else {
                            c
                        }
                    })
                    .collect()
            })
            .collect();
        self.line_raw(&format!("{kind}\t{}", clean.join("\t")));
    }

    /// A line passed through from another source (the sandbox agent): kind, then its fields
    /// as they are (tabs kept, line breaks dropped).
    pub fn raw(&self, kind: &str, rest: &str) {
        let rest: String = rest.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        self.line_raw(&format!("{kind}\t{rest}"));
    }

    fn line_raw(&self, l: &str) {
        use std::io::Write;
        let mut o = self.0.lock();
        let _ = writeln!(o, "{l}");
        let _ = o.flush();
    }

    pub fn line(&self, kind: &str, text: &str) {
        self.lines(kind, std::slice::from_ref(&text));
    }

    /// Several lines of one kind in one write (each cleaned of tabs and line breaks).
    pub fn lines<S: AsRef<str>>(&self, kind: &str, texts: &[S]) {
        use std::io::Write;
        let mut buf = String::new();
        for t in texts {
            buf.push_str(kind);
            buf.push('\t');
            buf.extend(t.as_ref().chars().map(|c| {
                if c == '\t' || c == '\n' || c == '\r' {
                    ' '
                } else {
                    c
                }
            }));
            buf.push('\n');
        }
        let mut l = self.0.lock();
        let _ = l.write_all(buf.as_bytes());
        let _ = l.flush();
    }
}

struct Winusb {
    file: crate::win::Handle,
    main: windows_sys::Win32::Devices::Usb::WINUSB_INTERFACE_HANDLE,
    assoc: Vec<windows_sys::Win32::Devices::Usb::WINUSB_INTERFACE_HANDLE>,
}

impl Drop for Winusb {
    fn drop(&mut self) {
        use windows_sys::Win32::Devices::Usb::WinUsb_Free;
        for h in self.assoc.drain(..) {
            unsafe { WinUsb_Free(h) };
        }
        unsafe { WinUsb_Free(self.main) };
        let _ = &self.file; // closed by its own Drop, after the WinUSB handles
    }
}

/// One IN pipe to read: its interface's WinUSB handle, number and class, the pipe, and (for
/// HID) the report field map.
struct InPipe {
    handle: usize,
    iface: u8,
    class: u8,
    pipe: u8,
    max: u16,
    kind: &'static str,
    map: Option<super::hidcap::ReportMap>,
    /// A keyboard with LEDs: its interface's interrupt OUT pipe, if it has one (where a host
    /// sends LED reports; see [`LedTarget`]).
    intr_out: Option<u8>,
}

impl InPipe {
    /// Bytes asked for per read: one packet for interrupt pipes (reports longer than a packet
    /// are put back together by [`Transfers`]), 4 KiB for bulk.
    fn read_len(&self) -> usize {
        if self.kind == "bulk" {
            4096
        } else {
            self.max.clamp(8, 1024) as usize
        }
    }
}

/// Puts HID transfers back together from packets the way the host controller ends a transfer
/// for Windows' HID driver: at a short packet, or once the longest input report has arrived.
/// Reports are then split by their declared lengths, so a report never gets decoded in pieces.
#[derive(Default)]
struct Transfers {
    pending: Vec<Vec<u8>>,
}

impl Transfers {
    /// Adds one read of pipe `idx`; returns the transfer when it is complete.
    fn add(&mut self, idx: usize, p: &InPipe, data: &[u8]) -> Option<Vec<u8>> {
        if self.pending.len() <= idx {
            self.pending.resize(idx + 1, Vec::new());
        }
        let want = p
            .map
            .as_ref()
            .map_or(0, |m| m.max_input_len())
            .clamp(1, super::hidcap::MAX_DESCRIPTOR);
        let buf = &mut self.pending[idx];
        buf.extend_from_slice(data);
        (data.len() < p.read_len() || buf.len() >= want).then(|| std::mem::take(buf))
    }

    /// Whatever is left half-sent when the capture ends.
    fn rest(&mut self) -> Vec<(usize, Vec<u8>)> {
        self.pending
            .iter_mut()
            .enumerate()
            .filter(|(_, b)| !b.is_empty())
            .map(|(i, b)| (i, std::mem::take(b)))
            .collect()
    }
}

/// KEY lines, never dropped. Up to 500 a second go out one by one as they come; past that (an
/// injector flooding junk to bury its payload in) the rest of that second's keys are held and
/// written together when the second ends (or every 4096 keys), each still its own KEY line in
/// order, followed by a RAW line saying how many came in that second.
struct KeyOut {
    window: u64,
    in_window: u32,
    held: Vec<String>,
}

impl KeyOut {
    const LIVE: u32 = 500;
    const BATCH: usize = 4096;

    fn new() -> Self {
        Self {
            window: crate::win::tick_ms(),
            in_window: 0,
            held: Vec::new(),
        }
    }

    fn push(&mut self, out: &Out, t: String) {
        self.tick(out);
        self.in_window = self.in_window.saturating_add(1);
        if self.in_window <= Self::LIVE && self.held.is_empty() {
            out.line("KEY", &t);
        } else {
            self.held.push(t);
            if self.held.len() >= Self::BATCH {
                out.lines("KEY", &std::mem::take(&mut self.held));
            }
        }
    }

    /// Ends the current second when it is over.
    fn tick(&mut self, out: &Out) {
        let now = crate::win::tick_ms();
        if now.saturating_sub(self.window) >= 1_000 {
            self.flush(out);
            self.window = now;
            self.in_window = 0;
        }
    }

    fn flush(&mut self, out: &Out) {
        if !self.held.is_empty() {
            out.lines("KEY", &std::mem::take(&mut self.held));
        }
        if self.in_window > Self::LIVE {
            out.line(
                "RAW",
                &format!(
                    "{} keys within one second, far faster than anyone types (all shown)",
                    self.in_window
                ),
            );
            self.in_window = 0;
        }
    }
}

/// A control transfer we make, logged as request + response packets.
pub(super) fn control(
    out: &Out,
    h: windows_sys::Win32::Devices::Usb::WINUSB_INTERFACE_HANDLE,
    class: u8,
    rt: u8,
    req: u8,
    value: u16,
    index: u16,
    len: u16,
) -> Option<Vec<u8>> {
    use windows_sys::Win32::Devices::Usb::{WINUSB_SETUP_PACKET, WinUsb_ControlTransfer};
    let setup_bytes = [
        rt,
        req,
        value as u8,
        (value >> 8) as u8,
        index as u8,
        (index >> 8) as u8,
        len as u8,
        (len >> 8) as u8,
    ];
    out.pkt("out", 0x00, "ctrl", class, Some(&setup_bytes), &[]);
    let mut buf = vec![0u8; len as usize];
    let mut got = 0u32;
    let setup = WINUSB_SETUP_PACKET {
        RequestType: rt,
        Request: req,
        Value: value,
        Index: index,
        Length: len,
    };
    let ok = unsafe {
        WinUsb_ControlTransfer(
            h,
            setup,
            buf.as_mut_ptr(),
            len as u32,
            &mut got,
            std::ptr::null(),
        )
    } != 0;
    if !ok {
        return None;
    }
    buf.truncate(got as usize);
    out.pkt("in", 0x80, "ctrl", class, Some(&setup_bytes), &buf);
    Some(buf)
}

fn guid_from(s: &str) -> windows_sys::core::GUID {
    let h: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let p = |a: usize, b: usize| u128::from_str_radix(&h[a..b], 16).unwrap_or(0);
    windows_sys::core::GUID::from_u128(p(0, 32))
}

/// Reads one HID interface's report descriptor (as long as its HID descriptor says, which is
/// what Windows asks for) and maps its reports. Whatever may keep keystrokes from being
/// decoded is said as an INCOMPLETE line.
fn hid_map(
    out: &Out,
    h: windows_sys::Win32::Devices::Usb::WINUSB_INTERFACE_HANDLE,
    d: &windows_sys::Win32::Devices::Usb::USB_INTERFACE_DESCRIPTOR,
    config: &[u8],
) -> super::hidcap::ReportMap {
    use super::hidcap::{self, MAX_DESCRIPTOR};
    let n = d.bInterfaceNumber;
    let incomplete = |why: &str| {
        out.line(
            "INCOMPLETE",
            &format!("keystrokes may be missed on interface {n}: {why}"),
        )
    };
    let declared = hidcap::report_descriptor_len(config, n).filter(|&l| l > 0);
    let ask = declared.map_or(MAX_DESCRIPTOR, |l| (l as usize).min(MAX_DESCRIPTOR));
    let read = control(out, h, 3, 0x81, 6, 0x2200, n as u16, ask as u16).filter(|r| !r.is_empty());
    let map = match &read {
        Some(rd) => {
            if let Some(l) = declared {
                if l as usize > MAX_DESCRIPTOR {
                    incomplete(&format!(
                        "its report descriptor is {l} bytes; only the first {MAX_DESCRIPTOR} were read"
                    ));
                } else if rd.len() < l as usize {
                    incomplete(&format!(
                        "it returned {} of the {l} report descriptor bytes it declares",
                        rd.len()
                    ));
                }
            }
            // Device bytes: a parser panic must not skip the teardown.
            let map = std::panic::catch_unwind(|| hidcap::report_map(rd)).unwrap_or_else(|_| {
                incomplete("its report descriptor could not be parsed");
                hidcap::ReportMap::default()
            });
            for why in &map.lossy {
                incomplete(why);
            }
            map
        }
        // Unreadable: a boot keyboard or mouse is decoded by the boot layout, flagged as a
        // guess; anything else cannot be decoded at all.
        None => match (d.bInterfaceSubClass, d.bInterfaceProtocol) {
            (1, 1) => {
                incomplete(
                    "its report descriptor could not be read; reports are decoded as a boot keyboard's, which may be wrong",
                );
                // Its LED report would be a guess too: the LED challenge never sends one.
                hidcap::ReportMap {
                    leds: None,
                    ..hidcap::report_map(hidcap::BOOT_KEYBOARD)
                }
            }
            (1, 2) => {
                incomplete(
                    "its report descriptor could not be read; reports are decoded as a boot mouse's, which may be wrong",
                );
                hidcap::report_map(hidcap::BOOT_MOUSE)
            }
            _ => {
                incomplete(
                    "its report descriptor could not be read, so nothing it sends can be decoded",
                );
                hidcap::ReportMap::default()
            }
        },
    };
    let kinds: Vec<String> = map
        .reports
        .iter()
        .map(|r| {
            let mut k: Vec<&str> = Vec::new();
            if r.keys {
                k.push("keys");
            }
            if r.pointer {
                k.push("pointer");
            }
            if r.controls {
                k.push("controls");
            }
            if k.is_empty() {
                k.push("not decoded");
            }
            let id = if map.uses_ids {
                format!("report {}", r.id)
            } else {
                "reports".into()
            };
            format!("{id} ({}, {} bytes)", k.join("+"), r.byte_len())
        })
        .collect();
    if !kinds.is_empty() {
        out.line(
            "STATUS",
            &format!("interface {n}: HID {}", kinds.join(", ")),
        );
    }
    map
}

/// What a bound device offers to read, by kind of reader.
struct Opened {
    dev: Winusb,
    pipes: Vec<InPipe>,
    storage: Vec<super::msc::Msc>,
    cdc: Vec<super::cdc::CdcFunction>,
    ptp: Vec<super::ptp::PtpFunction>,
}

fn open_winusb(instance: &str, out: &Out) -> Result<Opened, String> {
    use windows_sys::Win32::Devices::Usb::*;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    let guid = guid_from(CAPTURE_IF);
    let t0 = crate::win::tick_ms();
    let path = loop {
        let paths = cfg::interfaces_of(&guid, instance);
        if paths.len() == 1 {
            break paths[0].clone();
        }
        if paths.len() > 1 {
            return Err("more than one capture interface appeared".into());
        }
        if crate::win::tick_ms() - t0 > 8_000 {
            return Err("the WinUSB interface never appeared".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    let w = wide(&path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            0x8000_0000 | 0x4000_0000,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if h.is_null() || h == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Err(format!(
            "could not open the device through WinUSB ({})",
            last()
        ));
    }
    let file = crate::win::Handle(h);
    let mut main: WINUSB_INTERFACE_HANDLE = std::ptr::null_mut();
    if unsafe { WinUsb_Initialize(file.0, &mut main) } == 0 {
        return Err(format!("WinUsb_Initialize failed ({})", last()));
    }
    let mut dev = Winusb {
        file,
        main,
        assoc: Vec::new(),
    };
    // A suspended device stops talking (a Flipper drops its connection): keep it awake.
    let off = 0u8;
    unsafe {
        WinUsb_SetPowerPolicy(
            dev.main,
            0x81, /* AUTO_SUSPEND */
            1,
            &off as *const u8 as *const _,
        )
    };
    let mut handles = vec![dev.main];
    for i in 0..32u8 {
        let mut a: WINUSB_INTERFACE_HANDLE = std::ptr::null_mut();
        if unsafe { WinUsb_GetAssociatedInterface(dev.main, i, &mut a) } == 0 {
            break;
        }
        dev.assoc.push(a);
        handles.push(a);
    }
    // The standard descriptors, read again over EP0 (read-only): they open the packet log the
    // way an enumeration does.
    let _ = control(out, dev.main, 0, 0x80, 6, 0x0100, 0, 18);
    let mut config_raw = Vec::new();
    if let Some(head) = control(out, dev.main, 0, 0x80, 6, 0x0200, 0, 9) {
        let total = head
            .get(2..4)
            .map(|t| u16::from_le_bytes([t[0], t[1]]))
            .unwrap_or(9)
            .clamp(9, 4096);
        config_raw = control(out, dev.main, 0, 0x80, 6, 0x0200, 0, total).unwrap_or_default();
    }
    if let Some(langs) = control(out, dev.main, 0, 0x80, 6, 0x0300, 0, 255) {
        let lang = langs
            .get(2..4)
            .map(|t| u16::from_le_bytes([t[0], t[1]]))
            .unwrap_or(0x0409);
        for i in 1..=3u16 {
            let _ = control(out, dev.main, 0, 0x80, 6, 0x0300 | i, lang, 255);
        }
    }
    let mut pipes = Vec::new();
    let mut storage = Vec::new();
    let mut ptp = Vec::new();
    // CDC functions (serial, network) span two interfaces and are driven by cdc.rs, which
    // also picks the data alternate setting: their pipes are never read free-running here.
    let mut iface_class: Vec<(u8, u8)> = Vec::new();
    let iface_handles: Vec<(u8, usize)> = handles
        .iter()
        .filter_map(|&h| {
            let mut d: USB_INTERFACE_DESCRIPTOR = unsafe { std::mem::zeroed() };
            (unsafe { WinUsb_QueryInterfaceSettings(h, 0, &mut d) } != 0).then(|| {
                iface_class.push((d.bInterfaceNumber, d.bInterfaceClass));
                (d.bInterfaceNumber, h as usize)
            })
        })
        .collect();
    // A CDC function's interfaces are taken away from the other readers only when they really
    // are communications interfaces (control 02/E0/EF, data 0A). A union descriptor naming the
    // keyboard as its "data interface" would otherwise hide what the keyboard types.
    let class_of = |n: u8| iface_class.iter().find(|(i, _)| *i == n).map(|(_, c)| *c);
    let (cdc, conflicting): (Vec<_>, Vec<_>) = super::cdc::detect(&config_raw, &iface_handles)
        .into_iter()
        .partition(|f| {
            matches!(class_of(f.control_iface), Some(0x02 | 0xE0 | 0xEF))
                && class_of(f.data_iface) == Some(0x0A)
        });
    for f in &conflicting {
        out.fields(
            "NOTE",
            &[format!(
                "suspicious: a CDC descriptor claims interfaces {} and {}, which are not communications interfaces; they are read as what they are",
                f.control_iface, f.data_iface
            )],
        );
    }
    let cdc_ifaces: Vec<u8> = cdc
        .iter()
        .flat_map(|f| [f.control_iface, f.data_iface])
        .collect();
    for f in &cdc {
        out.line("STATUS", &super::cdc::describe(f));
    }
    for h in handles {
        let mut d: USB_INTERFACE_DESCRIPTOR = unsafe { std::mem::zeroed() };
        if unsafe { WinUsb_QueryInterfaceSettings(h, 0, &mut d) } == 0 {
            continue;
        }
        out.line(
            "STATUS",
            &format!(
                "interface {}: class {:02X}/{:02X}/{:02X}, {} endpoint(s)",
                d.bInterfaceNumber,
                d.bInterfaceClass,
                d.bInterfaceSubClass,
                d.bInterfaceProtocol,
                d.bNumEndpoints
            ),
        );
        if cdc_ifaces.contains(&d.bInterfaceNumber) {
            continue;
        }
        // Still image / MTP (cameras, phones): listed by ptp.rs with read-only operations.
        if (
            d.bInterfaceClass,
            d.bInterfaceSubClass,
            d.bInterfaceProtocol,
        ) == (0x06, 0x01, 0x01)
        {
            let (mut bin, mut bout, mut iin) = (None, None, None);
            for p in 0..d.bNumEndpoints.min(16) {
                let mut pi: WINUSB_PIPE_INFORMATION = unsafe { std::mem::zeroed() };
                if unsafe { WinUsb_QueryPipe(h, 0, p, &mut pi) } == 0 {
                    continue;
                }
                match (pi.PipeType, pi.PipeId & 0x80 != 0) {
                    (t, true) if t == UsbdPipeTypeBulk => {
                        bin.get_or_insert(pi.PipeId);
                    }
                    (t, false) if t == UsbdPipeTypeBulk => {
                        bout.get_or_insert(pi.PipeId);
                    }
                    (t, true) if t == UsbdPipeTypeInterrupt => {
                        iin.get_or_insert(pi.PipeId);
                    }
                    _ => {}
                }
            }
            if let (Some(bulk_in), Some(bulk_out)) = (bin, bout) {
                ptp.push(super::ptp::PtpFunction {
                    handle: h as usize,
                    iface: d.bInterfaceNumber,
                    bulk_in,
                    bulk_out,
                    intr_in: iin,
                });
            }
            continue;
        }
        // Mass storage (SCSI over Bulk-Only Transport): asked with read-only commands by the
        // storage reader (msc.rs), never read free-running (its bulk IN only answers commands).
        if (
            d.bInterfaceClass,
            d.bInterfaceSubClass,
            d.bInterfaceProtocol,
        ) == (0x08, 0x06, 0x50)
        {
            let (mut bin, mut bout) = (None, None);
            for p in 0..d.bNumEndpoints.min(16) {
                let mut pi: WINUSB_PIPE_INFORMATION = unsafe { std::mem::zeroed() };
                if unsafe { WinUsb_QueryPipe(h, 0, p, &mut pi) } == 0
                    || pi.PipeType != UsbdPipeTypeBulk
                {
                    continue;
                }
                if pi.PipeId & 0x80 != 0 {
                    bin.get_or_insert(pi.PipeId);
                } else {
                    bout.get_or_insert(pi.PipeId);
                }
            }
            if let (Some(bulk_in), Some(bulk_out)) = (bin, bout) {
                storage.push(super::msc::Msc {
                    handle: h as usize,
                    iface: d.bInterfaceNumber,
                    bulk_in,
                    bulk_out,
                });
            }
            continue;
        }
        // HID: the report descriptor, mapped field by field (where every key is).
        let map = (d.bInterfaceClass == 0x03).then(|| hid_map(out, h, &d, &config_raw));
        // A keyboard with LEDs: its interrupt OUT pipe, if it has one, is where a host sends
        // LED reports (the LED challenge's, the only writes ever made to a HID interface).
        // Never forever: 1 s per write.
        let mut intr_out = None;
        if map.as_ref().is_some_and(|m| m.leds.is_some()) {
            for p in 0..d.bNumEndpoints.min(16) {
                let mut pi: WINUSB_PIPE_INFORMATION = unsafe { std::mem::zeroed() };
                if unsafe { WinUsb_QueryPipe(h, 0, p, &mut pi) } != 0
                    && pi.PipeId & 0x80 == 0
                    && pi.PipeType == UsbdPipeTypeInterrupt
                {
                    let timeout = 1000u32;
                    unsafe {
                        WinUsb_SetPipePolicy(
                            h,
                            pi.PipeId,
                            PIPE_TRANSFER_TIMEOUT,
                            4,
                            &timeout as *const u32 as *const _,
                        )
                    };
                    intr_out = Some(pi.PipeId);
                    break;
                }
            }
        }
        // Every IN pipe, interrupt or bulk: whatever the device sends is logged. Nothing is
        // written to these interfaces' OUT pipes but those LED reports.
        for p in 0..d.bNumEndpoints.min(16) {
            let mut pi: WINUSB_PIPE_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe { WinUsb_QueryPipe(h, 0, p, &mut pi) } == 0 || pi.PipeId & 0x80 == 0 {
                continue;
            }
            let kind = match pi.PipeType {
                t if t == UsbdPipeTypeInterrupt => "intr",
                t if t == UsbdPipeTypeBulk => "bulk",
                _ => continue, // isochronous: not read
            };
            let timeout = 500u32;
            unsafe {
                WinUsb_SetPipePolicy(
                    h,
                    pi.PipeId,
                    PIPE_TRANSFER_TIMEOUT,
                    4,
                    &timeout as *const u32 as *const _,
                );
                let one = 1u8;
                WinUsb_SetPipePolicy(
                    h,
                    pi.PipeId,
                    AUTO_CLEAR_STALL,
                    1,
                    &one as *const u8 as *const _,
                );
            }
            pipes.push(InPipe {
                handle: h as usize,
                iface: d.bInterfaceNumber,
                class: d.bInterfaceClass,
                pipe: pi.PipeId,
                max: pi.MaximumPacketSize,
                kind,
                map: map.clone(),
                intr_out,
            });
        }
    }
    Ok(Opened {
        dev,
        pipes,
        storage,
        cdc,
        ptp,
    })
}

/// A reader stopped before the capture did. Unless the device is gone within 2 s (unplugged,
/// or re-enumerated as something else), what it would have read is missing: INCOMPLETE.
fn reader_ended(instance: &str, what: &str) {
    let t0 = crate::win::tick_ms();
    while crate::win::tick_ms().saturating_sub(t0) < 2_000 {
        if cfg::locate(instance, false).is_none() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Out(std::io::stdout()).line("INCOMPLETE", what);
}

/// Turns HID transfers into KEY, MOUSE and INCOMPLETE lines. One decoder for every HID
/// interface of the device: a modifier held in one report applies to keys sent in another.
struct HidSink {
    decoder: super::hidcap::Decoder,
    keys: KeyOut,
    /// KEY lines written.
    typed: u32,
    /// (interface, reason) already said as INCOMPLETE: each is said once.
    said: Vec<(u8, &'static str)>,
    moves: u32,
    mx: i64,
    my: i64,
    clicks: u32,
    at: Option<(Option<i32>, Option<i32>)>,
    last_mouse: u64,
    /// Keystroke timing (KEYSTATS), lock-key probing and the LED challenge (PROBE lines):
    /// keyprobe.rs, fed with each report's completion time.
    timing: super::keyprobe::KeyTiming,
    locks: super::keyprobe::LockProbe,
    led: super::keyprobe::LedChallenge,
}

/// A `PROBE  <what>  <verdict>  <text>` line.
fn probe_line(out: &Out, what: &str, verdict: &str, text: String) {
    out.fields("PROBE", &[what.to_string(), verdict.to_string(), text]);
}

impl HidSink {
    /// `started`: when the HID readers started (qpc µs).
    fn new(started: u64, led: super::keyprobe::LedChallenge) -> Self {
        Self {
            decoder: Default::default(),
            keys: KeyOut::new(),
            typed: 0,
            said: Vec::new(),
            moves: 0,
            mx: 0,
            my: 0,
            clicks: 0,
            at: None,
            last_mouse: 0,
            timing: super::keyprobe::KeyTiming::new(started),
            locks: super::keyprobe::LockProbe::new(started),
            led,
        }
    }

    /// One decoded report, completed at `t`, for the timing and the probes. `typed`: it
    /// produced KEY tokens (keys, a modifier tapped alone, or a media/power control).
    fn probe(&mut self, t: u64, source: u32, d: &super::hidcap::Decoded, typed: bool) {
        let mut active = typed;
        // A rollover report cannot say which keys are down: timing leaves it out.
        if let Some(k) = d.keys.as_ref().filter(|k| !k.rollover) {
            let seen = self.timing.report(t, source, k.mods, &k.held);
            for &u in &seen.pressed {
                if let Some(l) = super::keyprobe::Lock::of(u) {
                    self.locks.press(t, l);
                }
            }
            active |= !seen.pressed.is_empty() || seen.mods_down != 0;
        }
        if active {
            self.led.key(t);
        }
    }

    fn once(&mut self, out: &Out, iface: u8, reason: &'static str, text: String) {
        if !self.said.contains(&(iface, reason)) {
            self.said.push((iface, reason));
            out.line("INCOMPLETE", &text);
        }
    }

    /// One complete transfer of HID pipe `idx`, completed at `t` (qpc µs).
    fn transfer(&mut self, out: &Out, idx: usize, p: &InPipe, data: &[u8], t: u64) {
        // Device bytes: the decoder never panics on them, and if it did, the capture (and its
        // teardown) would go on with this transfer marked as not decoded.
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.decode(out, idx, p, data, t)
        }));
        if r.is_err() {
            self.once(
                out,
                p.iface,
                "panic",
                format!(
                    "keystrokes not decodable: the decoder failed on a report (interface {})",
                    p.iface
                ),
            );
        }
    }

    fn decode(&mut self, out: &Out, idx: usize, p: &InPipe, data: &[u8], t: u64) {
        use super::hidcap::{MAX_HELD, MAX_PIECES};
        let Some(map) = &p.map else { return };
        let iface = p.iface;
        let (pieces, cut) = map.split(data);
        if cut {
            self.once(
                out,
                iface,
                "cut",
                format!(
                    "keystrokes not decodable: more than {MAX_PIECES} reports in one transfer (interface {iface})"
                ),
            );
        }
        for pc in pieces {
            let Some(d) = pc.decoded else {
                // A report that is no keyboard, pointer or control we know: it may type
                // something we cannot show, so the capture is not complete.
                self.once(
                    out,
                    iface,
                    "report",
                    format!(
                        "keystrokes not decodable: report id {}, {} bytes (interface {iface})",
                        pc.id.map_or("none".to_string(), |i| i.to_string()),
                        pc.len
                    ),
                );
                continue;
            };
            let source = ((idx as u32) << 8) | pc.id.unwrap_or(0) as u32;
            let ev = self.decoder.feed(source, &d);
            self.probe(t, source, &d, !ev.tokens.is_empty());
            if ev.overflow {
                self.once(
                    out,
                    iface,
                    "overflow",
                    format!(
                        "keystrokes not decodable: more than {MAX_HELD} keys held at once (interface {iface})"
                    ),
                );
            }
            if ev.suspicious_rollover {
                self.once(
                    out,
                    iface,
                    "rollover",
                    format!(
                        "suspicious rollover: a report said ErrorRollOver (keys unknown) and sent real keys too; those are shown, other keys in that field may be missing (interface {iface})"
                    ),
                );
            }
            for tok in ev.tokens {
                self.typed = self.typed.saturating_add(1);
                self.keys.push(out, tok);
            }
            if let Some(ptr) = ev.pointer {
                self.moves = self.moves.saturating_add(1);
                self.mx = self.mx.saturating_add(ptr.dx as i64);
                self.my = self.my.saturating_add(ptr.dy as i64);
                if ptr.buttons != 0 {
                    self.clicks = self.clicks.saturating_add(1);
                }
                if ptr.x.is_some() || ptr.y.is_some() {
                    self.at = Some((ptr.x, ptr.y));
                }
            }
        }
        // Every 25 key presses: how it types so far.
        if let Some(s) = self.timing.due() {
            out.fields("KEYSTATS", &s.fields());
        }
    }

    /// Ends the KEY second, writes the pointer summary every half second, and says lock-key
    /// probing once its window has closed.
    fn tick(&mut self, out: &Out) {
        self.keys.tick(out);
        if self.moves > 0 && crate::win::tick_ms().saturating_sub(self.last_mouse) > 500 {
            self.mouse_line(out);
        }
        if let Some(text) = self.locks.poll(qpc_us()) {
            probe_line(out, "locks", "probed", text);
        }
    }

    fn mouse_line(&mut self, out: &Out) {
        let mut s = format!("moved {},{}", self.mx, self.my);
        if self.clicks > 0 {
            s.push_str(&format!(", {} click report(s)", self.clicks));
        }
        if let Some((x, y)) = self.at {
            let v = |c: Option<i32>| c.map_or("?".to_string(), |c| c.to_string());
            s.push_str(&format!(", pointer at {},{} (absolute)", v(x), v(y)));
        }
        out.line("MOUSE", &s);
        (self.moves, self.mx, self.my, self.clicks, self.at) = (0, 0, 0, 0, None);
        self.last_mouse = crate::win::tick_ms();
    }

    /// Writes everything still held, then the lock-key verdict if one is pending and the
    /// final KEYSTATS (when anything was typed).
    fn finish(&mut self, out: &Out) {
        self.keys.flush(out);
        if self.moves > 0 {
            self.mouse_line(out);
        }
        if let Some(text) = self.locks.finish() {
            probe_line(out, "locks", "probed", text);
        }
        if self.timing.presses() > 0 {
            out.fields("KEYSTATS", &self.timing.stats().fields());
        }
    }
}

/// Where the LED challenge's output reports go: the first keyboard interface whose report
/// descriptor declares LEDs. They are the only thing ever written to a captured HID device.
struct LedTarget {
    handle: usize,
    iface: u8,
    intr_out: Option<u8>,
    leds: super::hidcap::LedReport,
}

impl LedTarget {
    /// Sets the keyboard's LEDs to `bits` (Num 0x01, Caps 0x02, Scroll 0x04) as a host does:
    /// the output report on the interface's interrupt OUT pipe if it has one, else HID
    /// SET_REPORT (Output) on the control pipe. Both are logged as packets.
    fn write(&self, out: &Out, bits: u8) -> Result<(), String> {
        use windows_sys::Win32::Devices::Usb::{
            WINUSB_INTERFACE_HANDLE, WINUSB_SETUP_PACKET, WinUsb_ControlTransfer, WinUsb_WritePipe,
        };
        let mut report = self.leds.report(bits); // at most 65 bytes
        let len = report.len();
        let h = self.handle as WINUSB_INTERFACE_HANDLE;
        if let Some(ep) = self.intr_out {
            out.pkt("out", ep, "intr", 0x03, None, &report);
            let mut n = 0u32;
            let ok = unsafe {
                WinUsb_WritePipe(h, ep, report.as_ptr(), len as u32, &mut n, std::ptr::null())
            } != 0;
            return match (ok, n as usize == len) {
                (true, true) => Ok(()),
                (true, false) => Err(format!("it took {n} of the report's {len} bytes")),
                (false, _) => Err(format!("error {}", last())),
            };
        }
        // bmRequestType 0x21 (class, interface), SET_REPORT, wValue Output << 8 | report ID.
        let (value, index) = (0x0200 | self.leds.id as u16, self.iface as u16);
        let setup = [
            0x21,
            0x09,
            value as u8,
            (value >> 8) as u8,
            index as u8,
            (index >> 8) as u8,
            len as u8,
            (len >> 8) as u8,
        ];
        out.pkt("out", 0x00, "ctrl", 0x03, Some(&setup), &report);
        let packet = WINUSB_SETUP_PACKET {
            RequestType: 0x21,
            Request: 0x09,
            Value: value,
            Index: index,
            Length: len as u16,
        };
        let mut got = 0u32;
        if unsafe {
            WinUsb_ControlTransfer(
                h,
                packet,
                report.as_mut_ptr(),
                len as u32,
                &mut got,
                std::ptr::null(),
            )
        } == 0
        {
            return Err(format!("error {}", last()));
        }
        out.pkt("in", 0x80, "ctrl", 0x03, Some(&setup), &[]);
        Ok(())
    }
}

/// The capture's LED challenge and where it writes: the first keyboard interface whose report
/// descriptor declares an LED output report. A device that types but has none is told so
/// (PROBE led skipped); a device with no keyboard at all gets no challenge and no line.
fn led_challenge(
    hids: &[InPipe],
    started: u64,
) -> (Option<LedTarget>, super::keyprobe::LedChallenge) {
    use super::hidcap::MAX_LED_REPORT;
    use super::keyprobe::LedChallenge;
    let typing = hids.iter().any(|p| {
        p.map
            .as_ref()
            .is_some_and(|m| m.reports.iter().any(|r| r.keys))
    });
    let Some((p, leds)) = hids.iter().find_map(|p| Some((p, p.map.as_ref()?.leds?))) else {
        let c = if typing {
            LedChallenge::skipped(
                "no keyboard interface with a readable report descriptor declares an LED output report",
            )
        } else {
            LedChallenge::none()
        };
        return (None, c);
    };
    if leds.len > MAX_LED_REPORT {
        let why = format!(
            "its LED output report is {} bytes, longer than any keyboard's",
            leds.len
        );
        return (None, LedChallenge::skipped(why));
    }
    if p.intr_out.is_none() {
        // SET_REPORT goes on the control pipe: never forever, 1 s per write.
        use windows_sys::Win32::Devices::Usb::{PIPE_TRANSFER_TIMEOUT, WinUsb_SetPipePolicy};
        let timeout = 1000u32;
        unsafe {
            WinUsb_SetPipePolicy(
                p.handle as _,
                0,
                PIPE_TRANSFER_TIMEOUT,
                4,
                &timeout as *const u32 as *const _,
            )
        };
    }
    let target = LedTarget {
        handle: p.handle,
        iface: p.iface,
        intr_out: p.intr_out,
        leds,
    };
    (Some(target), LedChallenge::new(started, leds.available()))
}

/// Does what the LED challenge asks now: sends the LED reports it is due (each change timed
/// from when its write began: it cannot reach the device earlier) and says its verdict.
fn led_drive(out: &Out, led: &mut super::keyprobe::LedChallenge, target: Option<&LedTarget>) {
    use super::keyprobe::Action;
    // Bounded: each poll idles, says something, or sends (answered before the next poll).
    for _ in 0..4 {
        match led.poll(qpc_us()) {
            Action::Idle => return,
            Action::Send(bits) => {
                let t = qpc_us();
                match target.map(|x| x.write(out, bits)) {
                    Some(Ok(())) => led.sent(bits, t),
                    Some(Err(e)) => led.failed(&e),
                    None => led.failed("there is no LED report to send"),
                }
            }
            Action::Probe(verdict, text) => probe_line(out, "led", verdict, text),
        }
    }
}

/// Captures a device the gate is holding: binds WinUSB while it is switched off, verifies,
/// switches it on, and streams what it sends until `stop` is set (the app closed our stdin),
/// it is unplugged, or 30 minutes pass. Always ends with the full teardown.
pub fn session(
    instance: &str,
    fingerprint: &str,
    out: &Out,
    stop: &std::sync::atomic::AtomicBool,
    defender: bool,
    offer_format: bool,
    log: Log,
) -> Result<String, String> {
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::Devices::Usb::{WinUsb_AbortPipe, WinUsb_ReadPipe};
    if phase() != Phase::On {
        return Err("the gate must be on".into());
    }
    super::policy::validate_root(instance)?;
    let dn = cfg::locate(instance, false).ok_or("the device is not plugged in")?;
    if cfg::is_hub(dn, instance) {
        return Err("refused: a hub".into());
    }
    if cfg::prop_str(dn, &DEVPKEY_Device_DriverInfPath).is_some() {
        return Err("refused: the device already has a driver (the gate is not holding it)".into());
    }
    // The device on the port must be the one the user was shown.
    let r = crate::device::inspect(instance, &crate::device::risk::Behaviour::default());
    if super::fingerprint(&r) != fingerprint {
        return Err("refused: the device changed since it was shown".into());
    }
    // What the hub read just now (and the fingerprint pinned): the probe compares with it.
    let hub_copy = r.usb.as_ref().map(|u| super::probe::HubCopy {
        device: u.device_raw.clone(),
        config: u.config_raw.clone(),
    });
    let mut parent = 0u32;
    unsafe { CM_Get_Parent(&mut parent, dn, 0) };
    let rec_path = record_path(instance);
    let rec = reg::create(&rec_path).map_err(|e| format!("record: error {e}"))?;
    rec.set_sz("Instance", instance)
        .map_err(|e| format!("record: error {e}"))?;
    rec.set_sz("Phase", "Arming")
        .map_err(|e| format!("record: error {e}"))?;
    let _ = rec.set_dword("Pid", std::process::id());
    let _ = rec.set_sz(
        "PidStart",
        &process_start(std::process::id())
            .map(|t| t.to_string())
            .unwrap_or_default(),
    );
    rec.flush();

    let mut report = Vec::new();
    let guard = super::lock(120_000);
    if guard.busy() {
        reg::delete_tree(&rec_path);
        return Err("another gate change is running; try again in a minute".into());
    }
    let result = (move || -> Result<String, String> {
        let guard = guard;
        bind(instance, dn, &rec, &mut report, log)?;
        for l in &report {
            out.line("STATUS", l);
        }
        // The fail-safe holds: WinUSB is installed and the device has never run. Switch on.
        let _ = rec.set_sz("Phase", "Live");
        rec.flush();
        if problem(instance) == Some(CM_PROB_DISABLED) && unsafe { CM_Enable_DevNode(dn, 0) } != 0 {
            return Err("could not switch the device on under WinUSB".into());
        }
        // Bound and verified: no gate change may wait on a capture that runs for minutes.
        drop(guard);
        let Opened {
            dev,
            pipes: hids,
            storage,
            cdc,
            ptp,
        } = open_winusb(instance, out)?;
        // Active descriptor probe (probe.rs): read-only GET_DESCRIPTORs on the control pipe,
        // at most ~10 s, before any reader starts so nothing else uses the pipe meanwhile.
        super::probe::run_on(dev.main, out, stop, hub_copy.as_ref());
        if hids.is_empty() && storage.is_empty() && cdc.is_empty() && ptp.is_empty() {
            return Err("it has no IN endpoint to read".into());
        }
        out.line(
            "STATUS",
            "capturing: whatever it sends is shown here and reaches nothing else",
        );
        // Bounded: if a device floods, its readers wait (the device is simply not read faster);
        // memory never grows without limit. The capture keeps running.
        // Each read goes with when it completed (qpc µs): keystroke timing and the LED
        // challenge count from the transfers themselves, not from when they are handled.
        let (tx, rx) = std::sync::mpsc::sync_channel::<(usize, Vec<u8>, u64)>(4096);
        // When the HID readers started (first_key_ms, lock-key probing and the challenge's
        // quiet clock count from here).
        let hid_started = qpc_us();
        // Every reader with what it reads, so one that dies is named (M6).
        let mut threads: Vec<(String, std::thread::JoinHandle<()>)> = Vec::new();
        for (idx, hif) in hids.iter().enumerate() {
            let tx = tx.clone();
            let (h, pipe, len, hid) = (hif.handle, hif.pipe, hif.read_len(), hif.map.is_some());
            let what = format!("interface {} pipe {:02X} reader", hif.iface, hif.pipe);
            let (w, inst) = (what.clone(), instance.to_string());
            let stop_ptr = stop as *const std::sync::atomic::AtomicBool as usize;
            threads.push((
                what,
                std::thread::spawn(move || {
                    let stop = unsafe { &*(stop_ptr as *const std::sync::atomic::AtomicBool) };
                    let mut buf = vec![0u8; len];
                    let mut failed = None;
                    while !stop.load(Ordering::Acquire) {
                        let mut got = 0u32;
                        let ok = unsafe {
                            WinUsb_ReadPipe(
                                h as _,
                                pipe,
                                buf.as_mut_ptr(),
                                buf.len() as u32,
                                &mut got,
                                std::ptr::null(),
                            )
                        } != 0;
                        if ok {
                            // HID: an empty packet ends a transfer too, so it is passed on.
                            let got = (got as usize).min(buf.len());
                            if (got > 0 || hid)
                                && tx.send((idx, buf[..got].to_vec(), qpc_us())).is_err()
                            {
                                break;
                            }
                            continue;
                        }
                        match last() {
                            121 => {} // ERROR_SEM_TIMEOUT: nothing sent in 500 ms
                            // DEVICE_NOT_CONNECTED, BAD_COMMAND, OPERATION_ABORTED, INVALID_HANDLE:
                            // the device is gone (unplugged or re-enumerated), we stopped, or
                            // the pipe broke.
                            e @ (1167 | 22 | 995 | 6) => {
                                failed = Some(e);
                                break;
                            }
                            _ => std::thread::sleep(std::time::Duration::from_millis(100)), // anything else: keep reading
                        }
                    }
                    if let Some(e) = failed.filter(|_| !stop.load(Ordering::Acquire)) {
                        reader_ended(&inst, &format!("{w} stopped unexpectedly (error {e})"));
                    }
                }),
            ));
        }
        // Storage: one reader per mass-storage interface asks what is on it (read-only SCSI)
        // and lists it. The device stays captured afterwards, until you stop or unplug it.
        for m in storage.iter().copied() {
            let stop_ptr = stop as *const std::sync::atomic::AtomicBool as usize;
            threads.push((
                format!("storage (interface {}) reader", m.iface),
                std::thread::spawn(move || {
                    let stop = unsafe { &*(stop_ptr as *const std::sync::atomic::AtomicBool) };
                    let out = Out(std::io::stdout());
                    super::msc::scan(m, &out, stop, defender, offer_format);
                }),
            ));
        }
        // Serial and network functions (cdc.rs), cameras and phones (ptp.rs): each driven by its
        // own reader with the same stop flag; they only ever send the requests their module's
        // closed enum allows, plus, for a network function, the few frames of its active probe
        // (netprobe.rs), to the device only.
        for f in cdc.iter().cloned() {
            let stop_ptr = stop as *const std::sync::atomic::AtomicBool as usize;
            let what = format!("{} (interface {}) reader", f.kind.label(), f.control_iface);
            let (w, inst) = (what.clone(), instance.to_string());
            threads.push((
                what,
                std::thread::spawn(move || {
                    let stop = unsafe { &*(stop_ptr as *const std::sync::atomic::AtomicBool) };
                    let out = Out(std::io::stdout());
                    let summary = super::cdc::run(
                        &f,
                        stop,
                        &mut |k, fields| out.fields(k, &fields),
                        &mut |d, ep, k, c, st, x| out.pkt(d, ep, k, c, st, x),
                    );
                    out.line("STATUS", &summary);
                    // It streams until stopped: ending before that, with the device still
                    // there, leaves the rest of what it says unread.
                    if !stop.load(Ordering::Acquire) {
                        reader_ended(&inst, &format!("{w} stopped unexpectedly: {summary}"));
                    }
                }),
            ));
        }
        for f in ptp.iter().copied() {
            let stop_ptr = stop as *const std::sync::atomic::AtomicBool as usize;
            threads.push((
                format!("camera/phone (interface {}) reader", f.iface),
                std::thread::spawn(move || {
                    let stop = unsafe { &*(stop_ptr as *const std::sync::atomic::AtomicBool) };
                    let out = Out(std::io::stdout());
                    super::ptp::run(
                        &f,
                        stop,
                        &mut |k, fields| out.fields(k, &fields),
                        &mut |d, ep, k, c, st, x| out.pkt(d, ep, k, c, st, x),
                    );
                }),
            ));
        }
        // Without IN pipes nothing would keep the queue open: watch for the unplug instead.
        let keep_open = hids.is_empty().then(|| tx.clone());
        drop(tx);
        let mut transfers = Transfers::default();
        let (led_target, led) = led_challenge(&hids, hid_started);
        let mut sink = HidSink::new(hid_started, led);
        // Runs until you stop it (the app closes our stdin) or the device is really gone. No time
        // or volume limit: the app caps what it keeps on screen.
        let end_reason = loop {
            if stop.load(Ordering::Acquire) {
                break "stopped by you";
            }
            // Shorter waits when an LED challenge step is due sooner, so each LED state lasts
            // its 3 s and no longer.
            let wait = sink
                .led
                .due()
                .map_or(250_000, |d| d.saturating_sub(qpc_us()))
                .clamp(1_000, 250_000);
            match rx.recv_timeout(std::time::Duration::from_micros(wait)) {
                Ok((idx, data, at)) => {
                    let p = &hids[idx];
                    if !data.is_empty() {
                        out.pkt("in", p.pipe, p.kind, p.class, None, &data);
                    }
                    if p.map.is_some() {
                        if let Some(t) = transfers.add(idx, p, &data) {
                            sink.transfer(out, idx, p, &t, at);
                        }
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if keep_open.is_some() && cfg::locate(instance, false).is_none() {
                        break "the device was unplugged";
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    break "the device was unplugged or re-enumerated";
                }
            }
            sink.tick(out);
            if !stop.load(Ordering::Acquire) {
                led_drive(out, &mut sink.led, led_target.as_ref());
            }
        };
        // The LED challenge ends here, whatever it was doing: LEDs back off, then its verdict.
        for a in sink.led.finish() {
            match a {
                super::keyprobe::Action::Send(bits) => {
                    if let Some(x) = &led_target {
                        let _ = x.write(out, bits);
                    }
                }
                super::keyprobe::Action::Probe(verdict, text) => {
                    probe_line(out, "led", verdict, text)
                }
                super::keyprobe::Action::Idle => {}
            }
        }
        // A report still half-sent is decoded as far as it goes.
        let now = qpc_us();
        for (idx, t) in transfers.rest() {
            sink.transfer(out, idx, &hids[idx], &t, now);
        }
        sink.finish(out);
        let keys = sink.typed;
        stop.store(true, Ordering::Release);
        // Close the queue first: a reader blocked on a full queue then gets an error and exits,
        // so joining can never hang and the teardown always runs.
        drop(rx);
        drop(keep_open);
        for hif in &hids {
            unsafe { WinUsb_AbortPipe(hif.handle as _, hif.pipe) };
        }
        for m in &storage {
            unsafe {
                WinUsb_AbortPipe(m.handle as _, m.bulk_in);
                WinUsb_AbortPipe(m.handle as _, m.bulk_out);
            }
        }
        for (what, t) in threads {
            if t.join().is_err() {
                out.line("INCOMPLETE", &format!("{what} stopped unexpectedly"));
            }
        }
        drop(dev);
        Ok(format!("{end_reason}; {keys} key(s) captured"))
    })();

    out.line(
        "STATUS",
        "putting it back: uninstalling WinUSB, the gate blocks it again",
    );
    let _g = super::lock(120_000);
    let t = teardown(instance, parent);
    out.line("STATUS", &t);
    reg::delete_tree(&rec_path);
    result.map(|m| format!("{m}. {t}"))
}
