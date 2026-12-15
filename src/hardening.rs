//! Storage hardening toggles that work for the current user WITHOUT admin rights.
//!
//! - AutoPlay off (`DisableAutoplay = 1`), so inserting a stick never opens a handler.
//!
//! `NoDriveTypeAutoRun` lives under a Policies key that is read-only for standard users
//! on current Windows builds (verified on this machine), so AutoRun and the other machine
//! policies (deny execute/write, device-install gate) belong to the privileged service.
//! A toggle only reports "on" after reading the value back.
//!
//! The previous values are recorded so turning a toggle off restores them exactly.
//! Machine-wide controls (deny execute/write on removable disks, device-install policy)
//! need the privileged service and live elsewhere.

use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, RegCloseKey,
    RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};

use crate::win::wide;

const EXPLORER_POLICIES: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
const AUTOPLAY_HANDLERS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers";
const BACKUP: &str = r"Software\notsobadUSB\HardeningBackup";

fn read_dword(sub: &str, name: &str) -> Option<u32> {
    let (s, n) = (wide(sub), wide(name));
    let mut hk: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, s.as_ptr(), 0, KEY_READ, &mut hk) } != 0 {
        return None;
    }
    let mut v = 0u32;
    let mut cb = 4u32;
    let mut ty = 0u32;
    let r = unsafe {
        RegQueryValueExW(
            hk,
            n.as_ptr(),
            std::ptr::null(),
            &mut ty,
            &mut v as *mut u32 as *mut u8,
            &mut cb,
        )
    };
    unsafe { RegCloseKey(hk) };
    (r == 0 && ty == REG_DWORD).then_some(v)
}

fn write_dword(sub: &str, name: &str, v: Option<u32>) -> bool {
    let (s, n) = (wide(sub), wide(name));
    let mut hk: HKEY = std::ptr::null_mut();
    let r = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            s.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_READ,
            std::ptr::null(),
            &mut hk,
            std::ptr::null_mut(),
        )
    };
    if r != 0 {
        return false;
    }
    let ok = match v {
        Some(v) => {
            (unsafe {
                RegSetValueExW(
                    hk,
                    n.as_ptr(),
                    0,
                    REG_DWORD,
                    &v as *const u32 as *const u8,
                    4,
                )
            }) == 0
        }
        None => {
            let r = unsafe { RegDeleteValueW(hk, n.as_ptr()) };
            r == 0 || r == 2 // ERROR_FILE_NOT_FOUND: already absent
        }
    };
    unsafe { RegCloseKey(hk) };
    ok
}

/// Deletes `HKCU\Software\notsobadUSB\HardeningBackup` and `HKCU\Software\notsobadUSB` when
/// they hold nothing (a backup is only needed while a toggle is on).
pub fn tidy_registry() {
    use windows_sys::Win32::System::Registry::RegDeleteKeyW;
    for sub in [BACKUP, r"Software\notsobadUSB"] {
        if key_is_empty(sub) {
            let s = wide(sub);
            unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, s.as_ptr()) };
        }
    }
}

fn key_is_empty(sub: &str) -> bool {
    use windows_sys::Win32::System::Registry::RegQueryInfoKeyW;
    let s = wide(sub);
    let mut hk: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, s.as_ptr(), 0, KEY_READ, &mut hk) } != 0 {
        return false;
    }
    let (mut subkeys, mut values) = (0u32, 0u32);
    let r = unsafe {
        RegQueryInfoKeyW(
            hk,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            &mut subkeys,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut values,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    unsafe { RegCloseKey(hk) };
    r == 0 && subkeys == 0 && values == 0
}

/// Sentinel stored in the backup key meaning "the value did not exist".
const ABSENT: u32 = 0xFFFF_FFFE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Toggle {
    AutoRunOff,
    AutoPlayOff,
}

impl Toggle {
    /// Toggles a standard user can actually set. (`AutoRunOff` needs HKLM: service only.)
    pub const ALL: [Toggle; 1] = [Toggle::AutoPlayOff];

    fn loc(self) -> (&'static str, &'static str, u32) {
        match self {
            Toggle::AutoRunOff => (EXPLORER_POLICIES, "NoDriveTypeAutoRun", 0xFF),
            Toggle::AutoPlayOff => (AUTOPLAY_HANDLERS, "DisableAutoplay", 1),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Toggle::AutoRunOff => "AutoRun off for all drives",
            Toggle::AutoPlayOff => "AutoPlay off (no handler pops up on insert)",
        }
    }

    pub fn is_on(self) -> bool {
        let (k, n, want) = self.loc();
        read_dword(k, n) == Some(want)
    }

    /// Sets the toggle and returns whether the read-back state matches the request.
    pub fn set(self, on: bool) -> bool {
        self.set_inner(on);
        self.is_on() == on
    }

    fn set_inner(self, on: bool) -> bool {
        let (k, n, want) = self.loc();
        let backup_name = format!("{n}");
        if on {
            if self.is_on() {
                return true;
            }
            let prev = read_dword(k, n).unwrap_or(ABSENT);
            write_dword(BACKUP, &backup_name, Some(prev)) && write_dword(k, n, Some(want))
        } else {
            let prev = read_dword(BACKUP, &backup_name);
            let restore = match prev {
                Some(ABSENT) | None => None,
                Some(v) => Some(v),
            };
            let ok = write_dword(k, n, restore);
            write_dword(BACKUP, &backup_name, None);
            tidy_registry();
            ok
        }
    }
}
