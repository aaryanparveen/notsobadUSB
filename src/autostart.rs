//! Start with Windows via the per-user Run key (no admin). Starts minimized to the tray.

use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegDeleteValueW, RegSetValueExW,
};

use crate::win::wide;

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const NAME: &str = "notsobadUSB";

pub fn set(on: bool) -> bool {
    let k = wide(RUN);
    let n = wide(NAME);
    let mut hk: HKEY = std::ptr::null_mut();
    if unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            k.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut hk,
            std::ptr::null_mut(),
        )
    } != 0
    {
        return false;
    }
    let ok = if on {
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let cmd = wide(&format!("\"{exe}\" --tray"));
        unsafe {
            RegSetValueExW(
                hk,
                n.as_ptr(),
                0,
                REG_SZ,
                cmd.as_ptr() as *const u8,
                (cmd.len() * 2) as u32,
            ) == 0
        }
    } else {
        let r = unsafe { RegDeleteValueW(hk, n.as_ptr()) };
        r == 0 || r == 2
    };
    // Clean up the pre-rename entry.
    let old = wide("goodUSB");
    unsafe { RegDeleteValueW(hk, old.as_ptr()) };
    unsafe { RegCloseKey(hk) };
    ok
}
