//! Quarantine gate: new USB devices get no driver until the user approves them.
//!
//! Mechanism: Windows' layered Device Installation Restriction policy
//! (`HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`), see
//! docs/research/zero-trust-usb.md §2.1. Everything present when the gate is enabled is
//! allowlisted by exact instance ID; everything new is denied by device ID / setup class /
//! removable, so the hub enumerates it (descriptors stay readable) but no function driver
//! loads: it cannot type, mount or reach the network.
//!
//! Safety rules (research §6.3): never retroactive, never deny Disk/Net/USB classes, exact
//! backup and restore of any pre-existing policy, a self-test that proves enforcement
//! before claiming protection, a keep-or-revert countdown after enabling, and only an
//! elevated (UAC) process can loosen anything.

pub mod capture;
pub mod cdc;
pub mod defender;
pub mod diskfs;
pub mod elevate;
pub mod format;
pub mod hidcap;
pub mod iso9660;
pub mod keyprobe;
pub mod msc;
pub mod netdecode;
pub mod netprobe;
pub mod policy;
pub mod probe;
pub mod ptp;
pub mod reg;
pub mod selftest;
pub mod service;
pub mod twice;

pub const RESTRICTIONS: &str = r"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions";
pub const APP_KEY: &str = r"SOFTWARE\notsobadUSB";
pub const GATE_KEY: &str = r"SOFTWARE\notsobadUSB\Gate";
pub const BACKUP_KEY: &str = r"SOFTWARE\notsobadUSB\Gate\Backup";
pub const ONCE_KEY: &str = r"SOFTWARE\notsobadUSB\Gate\Once";
pub const SERVICE_NAME: &str = "notsobadUSB";

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn instance_id_allowlist() {
        assert!(safe_instance_id(r"USB\VID_0483&PID_5740\FLIP_AIRPODS"));
        assert!(safe_instance_id(r"USB\VID_346D&PID_5678\FC134DFC01243"));
        assert!(!safe_instance_id("USB\\VID_1&PID_2\\x\" enable"));
        assert!(!safe_instance_id("USB\\VID_1 &PID_2"));
        assert!(!safe_instance_id(""));
    }
}

/// Device IDs denied for anything not allowlisted. Matched against hardware AND compatible
/// IDs. Deliberately no `USB\Class_FF` (it would kill the usbipd/VBox capture stub) and no
/// root hubs or host controllers.
pub const DENY_DEVICE_IDS: &[&str] = &[
    r"USB\COMPOSITE",
    r"USB\Class_01",
    r"USB\Class_02",
    r"USB\Class_03",
    r"USB\Class_06",
    r"USB\Class_07",
    r"USB\Class_08",
    r"USB\Class_09",
    r"USB\Class_0A",
    r"USB\Class_0B",
    r"USB\Class_0E",
    r"USB\Class_E0",
    r"USB\Class_EF",
    "HID_DEVICE_SYSTEM_KEYBOARD",
    "HID_DEVICE_SYSTEM_MOUSE",
];

/// Setup classes denied as a backstop. NOT DiskDrive, Net, CDROM or USB: denying those can
/// brick a machine or break Hyper-V/WSL virtual NICs and ISO/VHD mounts.
pub const DENY_CLASSES: &[&str] = &[
    "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}", // HIDClass
    "{4d36e96b-e325-11ce-bfc1-08002be10318}", // Keyboard
    "{4d36e96f-e325-11ce-bfc1-08002be10318}", // Mouse
    "{4d36e978-e325-11ce-bfc1-08002be10318}", // Ports (COM)
    "{eec5ad98-8080-425f-922a-dabf3de3f69a}", // WPD
];

/// What the user approved a held device as.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// Every function of the device.
    Full,
    /// Mass storage only, disk set read-only; keyboard/network/serial functions stay blocked.
    StorageReadOnly,
    /// HID only (keyboard/mouse); storage/network/serial stay blocked.
    HidOnly,
}

impl Mode {
    pub fn arg(self) -> &'static str {
        match self {
            Mode::Full => "full",
            Mode::StorageReadOnly => "storage",
            Mode::HidOnly => "hid",
        }
    }
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "full" => Some(Mode::Full),
            "storage" => Some(Mode::StorageReadOnly),
            "hid" => Some(Mode::HidOnly),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Mode::Full => "everything it offers",
            Mode::StorageReadOnly => {
                "read-only storage (keyboard, network and serial stay blocked)"
            }
            Mode::HidOnly => "keyboard/mouse only (storage, network and serial stay blocked)",
        }
    }
}

/// Gate state as an unelevated process can see it (HKLM is readable by users).
#[derive(Clone, Debug, Default)]
pub struct GateState {
    pub enabled: bool,
    /// "Off", "Enabling", "On", "NotEnforced", "Disabling".
    pub phase: String,
    /// None = intact (or off); Some(reason) = the live policy no longer matches what we wrote.
    pub integrity: Option<String>,
    pub foreign_policy: bool,
    /// The gate's own policy is still in force but its records are gone (see orphaned_ours).
    pub orphaned: bool,
    pub allow_count: usize,
    pub self_test: Option<String>,
    pub since: Option<String>,
    pub service: service::SvcState,
    pub once: usize,
    pub hid_friendly: bool,
    pub installed: bool,
}

pub fn state() -> GateState {
    let ph = policy::phase();
    let ours = reg::open(GATE_KEY, false);
    let enabled = ph == policy::Phase::On;
    GateState {
        enabled,
        phase: format!("{ph:?}"),
        integrity: if enabled {
            policy::integrity().err()
        } else {
            None
        },
        foreign_policy: !enabled && reg::exists(RESTRICTIONS) && !policy::policy_empty(),
        orphaned: policy::orphaned_ours(),
        allow_count: reg::read_list(&policy::list_path(policy::ALLOW_IDS)).len(),
        self_test: ours.as_ref().and_then(|k| k.sz("SelfTest")),
        since: ours.as_ref().and_then(|k| k.sz("Since")),
        service: service::status(),
        once: reg::open(ONCE_KEY, false)
            .map(|k| k.values().iter().filter(|(n, _)| !n.contains('|')).count())
            .unwrap_or(0),
        hid_friendly: ours.as_ref().and_then(|k| k.dword("HidFriendly")) == Some(1),
        // Anything of ours under Program Files or a registered service counts: while the gate
        // is off there should be nothing, and the UI offers to remove what is left.
        installed: service::existing_install_dir().is_some()
            || service::status() != service::SvcState::NotInstalled,
    }
}

/// `C:\Program Files` from the shell's known-folder database, never from environment
/// variables (an elevated helper must not trust the caller's environment).
pub fn program_files() -> std::path::PathBuf {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};
    let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
    let hr =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, std::ptr::null_mut(), &mut p) };
    let path = if hr >= 0 && !p.is_null() {
        unsafe { crate::win::from_wide_ptr(p, 1024) }
    } else {
        String::new()
    };
    if !p.is_null() {
        unsafe { CoTaskMemFree(p as *const core::ffi::c_void) };
    }
    if path.is_empty() {
        std::path::PathBuf::from(r"C:\Program Files")
    } else {
        std::path::PathBuf::from(path)
    }
}

/// Removes `%ProgramData%\notsobadUSB` (gate log of early builds). Elevated only; the
/// folder is admin-only, and a link in its place is removed as a link, never walked.
pub fn remove_legacy_program_data() {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};
    let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
    let hr =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &mut p) };
    let base = if hr >= 0 && !p.is_null() {
        unsafe { crate::win::from_wide_ptr(p, 1024) }
    } else {
        String::new()
    };
    if !p.is_null() {
        unsafe { CoTaskMemFree(p as *const core::ffi::c_void) };
    }
    if base.is_empty() {
        return;
    }
    let dir = std::path::PathBuf::from(base).join("notsobadUSB");
    match std::fs::symlink_metadata(&dir) {
        Ok(md) if md.file_type().is_symlink() => {
            let _ = std::fs::remove_dir(&dir);
        }
        Ok(md) if md.is_dir() => {
            use std::os::windows::fs::MetadataExt;
            if md.file_attributes() & 0x400 != 0 {
                let _ = std::fs::remove_dir(&dir); // junction: the link only
            } else {
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
        _ => {}
    }
}

/// `C:\Windows\System32` from the kernel, never from `%SystemRoot%`.
pub fn system32() -> std::path::PathBuf {
    let mut buf = [0u16; 512];
    let n = unsafe {
        windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    } as usize;
    if n == 0 || n >= buf.len() {
        return std::path::PathBuf::from(r"C:\Windows\System32");
    }
    std::path::PathBuf::from(crate::win::from_wide(&buf[..n]))
}

/// Characters a USB instance ID may contain for the gate to act on it. Anything else (quotes,
/// spaces, control characters) is refused, so an ID can never inject arguments into the
/// elevated helper's command line.
pub fn safe_instance_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"&_\\.-#{}".contains(&b))
}

/// What the user was shown, as a short hash: VID/PID, serial, the raw device and configuration
/// descriptors and the instance ID. The elevated helper recomputes it from its own fresh read
/// and refuses to approve if it differs (the device must not show one face and get approved
/// as another).
pub fn fingerprint(r: &crate::device::DeviceReport) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |b: &[u8]| {
        for x in b {
            h ^= *x as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    };
    eat(r.instance.to_uppercase().as_bytes());
    eat(r.vid_pid().as_bytes());
    eat(r.serial.as_deref().unwrap_or("").as_bytes());
    if let Some(u) = &r.usb {
        eat(&u.device_raw);
        eat(&u.config_raw);
    }
    format!("{h:016x}")
}

/// Serialises every gate change across processes (the elevated helper, its install-then
/// parent and the service): none of them may act while another is half-way through.
///
/// The lock is `gate.lock` in the install folder, held open with no sharing. The folder is
/// writable by administrators only and the file is created with a DACL for SYSTEM and
/// Administrators only, so a standard user can neither create nor open it: the lock cannot be
/// squatted (a named mutex in Global\ could be). Closing the handle (also by a crash)
/// releases it. While the gate is off there is no folder and nothing to serialise against
/// (no service), so the lock is Free.
pub struct GateLock {
    _file: crate::win::Handle,
}

pub enum Lock {
    Held(GateLock),
    /// No install folder: the gate is off and nothing else runs.
    Free,
    /// Another gate change holds it.
    Busy,
}

impl Lock {
    pub fn busy(&self) -> bool {
        matches!(self, Lock::Busy)
    }
}

pub fn lock(timeout_ms: u32) -> Lock {
    use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT, OPEN_ALWAYS,
    };
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const ERROR_SHARING_VIOLATION: u32 = 32;
    let Some(dir) = service::existing_install_dir() else {
        return Lock::Free;
    };
    let path = crate::win::wide(&dir.join("gate.lock").to_string_lossy());
    let sddl = crate::win::wide("D:P(A;;FA;;;SY)(A;;FA;;;BA)");
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Lock::Busy;
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let t0 = crate::win::tick_ms();
    let r = loop {
        let h = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                &sa,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE && !h.is_null() {
            break Lock::Held(GateLock {
                _file: crate::win::Handle(h),
            });
        }
        let e = unsafe { GetLastError() };
        // The folder went away (gate turned off meanwhile): nothing left to serialise.
        if service::existing_install_dir().is_none() {
            break Lock::Free;
        }
        if e != ERROR_SHARING_VIOLATION || crate::win::tick_ms() - t0 >= timeout_ms as u64 {
            break Lock::Busy;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    unsafe { LocalFree(sd as _) };
    r
}

/// A name the device gives itself, for display next to security decisions: quoted, capped
/// at 32 characters, with separators and quotes removed, so it cannot pose as our own text
/// (e.g. "Mouse · functions: mouse") or push the real information out of view.
pub fn untrusted_label(s: Option<&str>) -> String {
    let Some(s) = s.map(str::trim).filter(|s| !s.is_empty()) else {
        return "(none)".into();
    };
    let clean: String = crate::win::sanitize(s)
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '·' | '•' | '|' | '"' | '\u{201C}' | '\u{201D}' | ':' | '\n' | '\r' | '\t'
            )
        })
        .collect();
    let mut out: String = clean.chars().take(32).collect();
    if clean.chars().count() > 32 {
        out.push('…');
    }
    format!("\"{out}\"")
}

/// True when any function is HID (keyboard, mouse, macro keys...).
pub fn has_hid(r: &crate::device::DeviceReport) -> bool {
    r.usb
        .as_ref()
        .map(|u| {
            u.device.class == 0x03
                || u.config
                    .as_ref()
                    .map(|c| c.interfaces.iter().any(|i| i.class == 0x03))
                    .unwrap_or(false)
        })
        .unwrap_or(false)
}

/// A USB mass-storage function the capture can read (SCSI over Bulk-Only Transport).
pub fn has_storage(r: &crate::device::DeviceReport) -> bool {
    r.usb
        .as_ref()
        .and_then(|u| u.config.as_ref())
        .map(|c| {
            c.interfaces
                .iter()
                .any(|i| (i.class, i.subclass, i.protocol) == (0x08, 0x06, 0x50))
        })
        .unwrap_or(false)
}

/// What the device says it is, function by function (from its configuration descriptor).
pub fn functions_summary(r: &crate::device::DeviceReport) -> String {
    let Some(c) = r.usb.as_ref().and_then(|u| u.config.as_ref()) else {
        return "unknown (descriptors unreadable)".into();
    };
    let mut v: Vec<String> = c
        .interfaces
        .iter()
        .filter(|i| i.alt == 0)
        .map(|i| {
            crate::device::ids::interface_triple(i.class, i.subclass, i.protocol)
                .unwrap_or(crate::device::ids::class_name(i.class))
                .to_string()
        })
        .collect();
    v.dedup();
    v.join(", ")
}

/// True when this process runs elevated (high integrity, admin token).
pub fn is_elevated() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

#[cfg(test)]
mod label_tests {
    use super::untrusted_label;

    #[test]
    fn device_names_cannot_pose_as_our_text() {
        let l = untrusted_label(Some("Mouse · functions: mouse"));
        assert!(!l.contains('·') && !l.contains(':'), "{l}");
        assert!(l.starts_with('"') && l.ends_with('"'));
        let rtlo = untrusted_label(Some("x\"y\u{202E}z"));
        assert!(
            !rtlo.contains('\u{202E}') && rtlo.matches('"').count() == 2,
            "{rtlo}"
        );
        let long = untrusted_label(Some(&"A".repeat(200)));
        assert_eq!(long.chars().count(), 32 + 3);
        assert_eq!(untrusted_label(None), "(none)");
        assert_eq!(untrusted_label(Some("   ")), "(none)");
    }
}
