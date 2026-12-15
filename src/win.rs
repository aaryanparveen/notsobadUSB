//! Small Win32 helpers shared by the engine and the inspector.

use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};

use windows_sys::core::GUID;

/// Makes a device-supplied string safe to display: drops control characters and Unicode
/// bidi overrides/isolates/marks (an RTLO in a product name can make text read backwards),
/// collapses whitespace and caps the length.
pub fn sanitize(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(256));
    let mut last_space = false;
    for c in s.chars() {
        let bidi = matches!(c, '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
        let invisible = matches!(c, '\u{200B}'..='\u{200D}' | '\u{FEFF}' | '\u{00AD}');
        if c.is_control() || bidi || invisible {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if c.is_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        last_space = false;
        out.push(c);
        if out.len() > 240 {
            out.push('…');
            break;
        }
    }
    out.trim_end().to_string()
}

/// Null-terminated UTF-16 copy of `s`.
pub fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(Some(0))
        .collect()
}

/// String from a UTF-16 buffer, stopping at the first NUL.
pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end])
        .to_string_lossy()
        .into_owned()
}

/// Reads a NUL-terminated UTF-16 string from a raw pointer, capped at `max` units.
///
/// # Safety
/// `p` must point to readable memory holding a NUL within `max` units, or `max` readable units.
pub unsafe fn from_wide_ptr(p: *const u16, max: usize) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    while len < max && unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    from_wide(unsafe { std::slice::from_raw_parts(p, len) })
}

/// Splits a REG_MULTI_SZ style UTF-16 buffer into strings.
pub fn multi_sz(buf: &[u16]) -> Vec<String> {
    buf.split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .map(|s| OsString::from_wide(s).to_string_lossy().into_owned())
        .collect()
}

pub fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

pub fn guid_str(g: &GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    )
}

/// Milliseconds since boot. Monotonic, cheap; safe to call from the keyboard hook.
#[inline]
pub fn tick_ms() -> u64 {
    unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() }
}

/// Local wall-clock time as `YYYY-MM-DDTHH:MM:SS.mmm`.
pub fn local_timestamp() -> String {
    let mut st = unsafe { std::mem::zeroed::<windows_sys::Win32::Foundation::SYSTEMTIME>() };
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut st) };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds
    )
}

/// Local time of day as `HH:MM:SS`.
pub fn local_clock() -> String {
    let mut st = unsafe { std::mem::zeroed::<windows_sys::Win32::Foundation::SYSTEMTIME>() };
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut st) };
    format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
}

/// Escapes a string for embedding in JSON.
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// True if the foreground window belongs to an elevated (or protected) process.
/// A non-admin keyboard hook cannot see keystrokes sent to such windows (UIPI).
pub fn foreground_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId,
    };
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return false;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 || pid == std::process::id() {
            return false;
        }
        let proc_: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if proc_.is_null() {
            return true; // cannot even query it: protected/elevated
        }
        let mut tok: HANDLE = std::ptr::null_mut();
        let elevated = if OpenProcessToken(proc_, TOKEN_QUERY, &mut tok) == 0 {
            true
        } else {
            let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut len = 0u32;
            let ok = GetTokenInformation(
                tok,
                TokenElevation,
                &mut e as *mut _ as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            );
            CloseHandle(tok);
            ok != 0 && e.TokenIsElevated != 0
        };
        CloseHandle(proc_);
        elevated
    }
}

/// Milliseconds since the user's last keyboard/mouse input.
pub fn idle_ms() -> u64 {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut li = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    if unsafe { GetLastInputInfo(&mut li) } == 0 {
        return 0;
    }
    let now = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount() };
    now.wrapping_sub(li.dwTime) as u64
}

/// `%LOCALAPPDATA%\notsobadUSB` (falls back to the exe folder).
pub fn data_dir() -> std::path::PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        })
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let dir = base.join("notsobadUSB");
    // One-time migration from the old name.
    let old = base.join("goodUSB");
    if !dir.exists() && old.join("settings.ini").exists() {
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::copy(old.join("settings.ini"), dir.join("settings.ini"));
    }
    dir
}

/// Deletes what the app leaves behind for the current user: its logs and saved reports,
/// the folder of the app's old name, and empty registry keys. Settings (incl. trusted
/// devices) stay. Never follows links: a junction planted in place of a folder is removed
/// as a link, not walked.
pub fn wipe_user_data() {
    let base = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from);
    let mut targets = vec![data_dir().join("logs"), data_dir().join("reports")];
    if let Some(b) = &base {
        targets.push(b.join("goodUSB"));
    }
    for t in targets {
        let Ok(md) = std::fs::symlink_metadata(&t) else {
            continue;
        };
        if md.file_type().is_symlink() || md.file_type().is_file() {
            let _ = std::fs::remove_file(&t).or_else(|_| std::fs::remove_dir(&t));
        } else {
            let _ = std::fs::remove_dir_all(&t);
        }
    }
    crate::hardening::tidy_registry();
}

/// A Win32 handle closed on drop.
pub struct Handle(pub windows_sys::Win32::Foundation::HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

/// Opens a device path for metadata queries only (no read/write access requested).
pub fn open_device(path: &str) -> Option<Handle> {
    open_device_access(path, 0)
}

pub fn open_device_access(path: &str, access: u32) -> Option<Handle> {
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    let w = wide(path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if h == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE || h.is_null() {
        None
    } else {
        Some(Handle(h))
    }
}

/// DeviceIoControl with byte buffers. Returns bytes written or the Win32 error.
pub fn ioctl(h: &Handle, code: u32, input: &[u8], output: &mut [u8]) -> Result<usize, u32> {
    let mut ret = 0u32;
    let ok = unsafe {
        windows_sys::Win32::System::IO::DeviceIoControl(
            h.0,
            code,
            if input.is_empty() {
                std::ptr::null()
            } else {
                input.as_ptr() as *const _
            },
            input.len() as u32,
            if output.is_empty() {
                std::ptr::null_mut()
            } else {
                output.as_mut_ptr() as *mut _
            },
            output.len() as u32,
            &mut ret,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        Ok(ret as usize)
    } else {
        Err(unsafe { windows_sys::Win32::Foundation::GetLastError() })
    }
}

/// In-place variant: the same buffer is input and output (hub IOCTLs work this way).
pub fn ioctl_inplace(h: &Handle, code: u32, buf: &mut [u8]) -> Result<usize, u32> {
    let mut ret = 0u32;
    let ok = unsafe {
        windows_sys::Win32::System::IO::DeviceIoControl(
            h.0,
            code,
            buf.as_ptr() as *const _,
            buf.len() as u32,
            buf.as_mut_ptr() as *mut _,
            buf.len() as u32,
            &mut ret,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        Ok(ret as usize)
    } else {
        Err(unsafe { windows_sys::Win32::Foundation::GetLastError() })
    }
}

pub fn le16(b: &[u8], off: usize) -> u16 {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .unwrap_or(0)
}
pub fn le32(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .unwrap_or(0)
}
pub fn le64(b: &[u8], off: usize) -> u64 {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .unwrap_or(0)
}

/// Reads a GUID stored little-endian at `off`.
pub fn guid_at(b: &[u8], off: usize) -> Option<GUID> {
    let s = b.get(off..off + 16)?;
    Some(GUID {
        data1: u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
        data2: u16::from_le_bytes([s[4], s[5]]),
        data3: u16::from_le_bytes([s[6], s[7]]),
        data4: s[8..16].try_into().ok()?,
    })
}

/// FILETIME (100 ns since 1601, UTC) to local `YYYY-MM-DD HH:MM:SS`.
pub fn filetime_local(ft: u64) -> String {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    let f = FILETIME {
        dwLowDateTime: ft as u32,
        dwHighDateTime: (ft >> 32) as u32,
    };
    let mut utc: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let mut loc: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe {
        if FileTimeToSystemTime(&f, &mut utc) == 0 {
            return format!("FILETIME {ft}");
        }
        if SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut loc) == 0 {
            loc = utc;
        }
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        loc.wYear, loc.wMonth, loc.wDay, loc.wHour, loc.wMinute, loc.wSecond
    )
}

pub fn human_bytes(n: u64) -> String {
    const U: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1000.0 && i < U.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.2} {}", U[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sanitize_strips_rtlo_and_controls() {
        assert_eq!(sanitize("invoice\u{202E}fdp.exe"), "invoice fdp.exe");
        assert_eq!(sanitize("a\u{0}b\n\tc"), "a b c");
        assert_eq!(sanitize("  Logitech  "), "Logitech");
    }
}

/// A known folder as Windows itself resolves it (never from environment variables, which the
/// user, or malware running as the user, can point anywhere before an elevated run).
pub fn known_folder(id: &GUID) -> Option<std::path::PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
    let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p) };
    let path = (hr >= 0 && !p.is_null()).then(|| unsafe { from_wide_ptr(p, 1024) });
    if !p.is_null() {
        unsafe { CoTaskMemFree(p as *const core::ffi::c_void) };
    }
    path.filter(|s| !s.is_empty()).map(std::path::PathBuf::from)
}

/// %SystemRoot%\System32, from the API.
pub fn system32() -> std::path::PathBuf {
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return std::path::PathBuf::from(r"C:\Windows\System32");
    }
    std::path::PathBuf::from(String::from_utf16_lossy(&buf[..n]))
}

/// Program Files and ProgramData, from the known-folder API.
pub fn program_files() -> std::path::PathBuf {
    known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Program Files"))
}

pub fn program_data() -> std::path::PathBuf {
    known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramData)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"))
}

/// Access rights that let a holder change a folder or what is in it: write/append data (add
/// file, add subfolder), write EA/attributes, delete child, DELETE, WRITE_DAC, WRITE_OWNER,
/// and the generic forms that include them.
pub fn mask_allows_write(mask: u32) -> bool {
    const WRITES: u32 = 0x0002 // FILE_WRITE_DATA / FILE_ADD_FILE
        | 0x0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
        | 0x0010 // FILE_WRITE_EA
        | 0x0040 // FILE_DELETE_CHILD
        | 0x0100 // FILE_WRITE_ATTRIBUTES
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x0200_0000 // MAXIMUM_ALLOWED
        | 0x1000_0000 // GENERIC_ALL
        | 0x4000_0000; // GENERIC_WRITE
    mask & WRITES != 0
}

/// Every allow entry of the DACL that grants a write right goes to SYSTEM or Administrators
/// (inherit-only entries included: they are what files created inside will carry). A missing
/// (NULL) DACL grants everyone everything and fails.
///
/// # Safety
/// `dacl` must be null or point to a valid ACL.
unsafe fn dacl_writers_are_admins(
    dacl: *const windows_sys::Win32::Security::ACL,
) -> Result<(), String> {
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL_SIZE_INFORMATION, AclSizeInformation, GetAce,
        GetAclInformation, IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    if dacl.is_null() {
        return Err("it has no DACL (everyone has full access)".into());
    }
    let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe {
        GetAclInformation(
            dacl,
            &mut info as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err("its DACL cannot be read".into());
    }
    for i in 0..info.AceCount {
        let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
        if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
            return Err("its DACL cannot be read".into());
        }
        let hdr = unsafe { &*(ace as *const ACE_HEADER) };
        match hdr.AceType {
            // ACCESS_DENIED_ACE_TYPE and its object/callback forms take rights away.
            1 | 6 | 10 | 12 => continue,
            // ACCESS_ALLOWED_ACE_TYPE: the SID follows the mask.
            0 => {
                let a = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
                if !mask_allows_write(a.Mask) {
                    continue;
                }
                let sid = &a.SidStart as *const u32 as *mut core::ffi::c_void;
                let admin = unsafe {
                    IsWellKnownSid(sid, WinLocalSystemSid) != 0
                        || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                };
                if !admin {
                    return Err(
                        "its DACL lets someone other than SYSTEM or Administrators write to it"
                            .into(),
                    );
                }
            }
            // Audit, label and other entries grant nothing; any other allow form (object,
            // callback, compound) is not something we ever write: refuse it.
            2 | 3 | 7 | 8 | 13..=16 | 0x11..=0x15 => continue,
            t => {
                return Err(format!(
                    "its DACL has an entry of type {t} we do not accept"
                ));
            }
        }
    }
    Ok(())
}

/// Makes sure `path` is a real directory only administrators control. A missing one is created
/// with `sddl` as its security descriptor from the start (no window with looser rights). An
/// existing one must not be a reparse point, must be owned by Administrators or SYSTEM
/// (anyone may create folders in ProgramData; one a user made first is refused), and its DACL
/// may grant write rights to SYSTEM and Administrators only.
pub fn secure_dir(path: &std::path::Path, sddl: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    };
    let w = wide(&path.to_string_lossy());
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let sw = wide(sddl);
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sw.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err("bad security descriptor".into());
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let created = unsafe { CreateDirectoryW(w.as_ptr(), &sa) } != 0;
    let err = unsafe { GetLastError() };
    unsafe { LocalFree(sd as _) };
    if created {
        return Ok(());
    }
    if err != ERROR_ALREADY_EXISTS {
        return Err(format!("could not create {}: error {err}", path.display()));
    }
    let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES
        || attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || attrs & 0x10 == 0
    {
        return Err(format!("{} is not a plain directory", path.display()));
    }
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut psd,
        )
    };
    let owner_ok = rc == 0
        && !owner.is_null()
        && unsafe {
            IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(owner, WinLocalSystemSid) != 0
        };
    let dacl_ok = if owner_ok {
        unsafe { dacl_writers_are_admins(dacl) }
    } else {
        Ok(())
    };
    if !psd.is_null() {
        unsafe { LocalFree(psd as _) };
    }
    if !owner_ok {
        return Err(format!(
            "{} is not owned by Administrators or SYSTEM",
            path.display()
        ));
    }
    dacl_ok.map_err(|e| format!("{} is refused: {e}", path.display()))
}

#[cfg(test)]
mod secure_dir_tests {
    #[test]
    fn a_folder_a_user_owns_is_refused() {
        // Created by this (non-elevated) test process: owned by the user, so refused.
        let d = std::env::temp_dir().join(format!("nsbu-sd-{}", std::process::id()));
        let _ = std::fs::create_dir(&d);
        let r = super::secure_dir(&d, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        let _ = std::fs::remove_dir(&d);
        if !crate::gate::is_elevated() {
            assert!(r.is_err(), "{r:?}");
        }
        assert!(super::system32().join("kernel32.dll").is_file());
        assert!(super::program_files().is_dir());
    }

    fn check(sddl: &str) -> Result<(), String> {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{ACL, GetSecurityDescriptorDacl};
        let mut sd = std::ptr::null_mut();
        let w = super::wide(sddl);
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            },
            0,
            "{sddl}"
        );
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
        let r = unsafe {
            super::dacl_writers_are_admins(if present != 0 {
                dacl
            } else {
                std::ptr::null_mut()
            })
        };
        unsafe { LocalFree(sd as _) };
        r
    }

    #[test]
    fn only_admins_may_write() {
        assert!(check("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").is_ok());
        // The sandbox folder: users may read files and traverse, never list or write.
        assert!(check(crate::gate::sandbox::DIR_SDDL).is_ok());
        assert!(check("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)").is_ok());
        // Users (or anyone) able to add files, even only to files created later, is refused.
        assert!(check("D:P(A;OICI;FA;;;SY)(A;OIIO;FA;;;BU)").is_err());
        assert!(check("D:P(A;OICI;FA;;;SY)(A;;0x2;;;AU)").is_err());
        assert!(check("D:P(A;OICI;GW;;;WD)").is_err());
        assert!(check("D:P(A;OICI;FA;;;SY)(A;CI;0x4;;;BU)").is_err());
        // Deny entries take rights away and are fine.
        assert!(check("D:P(D;OICI;FA;;;BU)(A;OICI;FA;;;BA)").is_ok());
        // No DACL at all: everyone has full access.
        assert!(check("D:NO_ACCESS_CONTROL").is_err());
        assert!(super::mask_allows_write(0x1F01FF));
        assert!(!super::mask_allows_write(0x1200A9));
        assert!(!super::mask_allows_write(0x1000A0));
    }
}

/// %SystemRoot%, from the API.
pub fn windows_dir() -> std::path::PathBuf {
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return std::path::PathBuf::from(r"C:\Windows");
    }
    std::path::PathBuf::from(String::from_utf16_lossy(&buf[..n]))
}

/// A child process for privileged work, with a clean environment: nothing inherited from the
/// desktop user's (HKCU\Environment is writable at medium integrity, and variables such as
/// COR_PROFILER, DOTNET_STARTUP_HOOKS, PSModulePath or PATH would load their code into an
/// elevated child). Only system locations, from the API; temp and profile folders are an
/// admin-only folder (%SystemRoot%\SystemTemp).
pub fn privileged_command(exe: &std::path::Path) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    let win = windows_dir();
    let sys = system32();
    let ps = sys.join(r"WindowsPowerShell\v1.0");
    let pf = program_files();
    let pd = program_data();
    // Temp and profile folders only administrators control: Windows 11's SystemTemp, else our
    // own admin-only folder under Program Files (users can create folders in %SystemRoot%\Temp
    // and in ProgramData, so neither is used).
    let temp = {
        let st = win.join("SystemTemp");
        if st.is_dir() {
            st
        } else {
            // Under Program Files: standard users can't create entries there, so nobody can
            // plant this folder (or a link in its place) before we make it.
            let own = program_files().join("notsobadUSB-run");
            match secure_dir(&own, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)") {
                Ok(()) => own,
                Err(_) => st, // missing: the child's temp writes fail rather than go elsewhere
            }
        }
    };
    let drive = win.to_string_lossy().chars().take(2).collect::<String>();
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .to_string();
    let mut c = std::process::Command::new(exe);
    c.env_clear()
        .env("SystemRoot", &win)
        .env("windir", &win)
        .env("SystemDrive", &drive)
        .env("ComSpec", sys.join("cmd.exe"))
        .env(
            "PATH",
            format!(
                "{};{};{}",
                sys.display(),
                sys.join("Wbem").display(),
                ps.display()
            ),
        )
        .env("PATHEXT", ".COM;.EXE;.BAT;.CMD")
        .env("PSModulePath", ps.join("Modules"))
        .env("TEMP", &temp)
        .env("TMP", &temp)
        .env("LOCALAPPDATA", &temp)
        .env("APPDATA", &temp)
        .env("USERPROFILE", &temp)
        .env("ProgramData", &pd)
        .env("ALLUSERSPROFILE", &pd)
        .env("ProgramFiles", &pf)
        .env("ProgramW6432", &pf)
        .env("CommonProgramFiles", pf.join("Common Files"))
        .env("OS", "Windows_NT")
        .env("PROCESSOR_ARCHITECTURE", "AMD64")
        .env("NUMBER_OF_PROCESSORS", cpus)
        .creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    c
}

#[cfg(test)]
mod privileged_env_tests {
    #[test]
    fn child_gets_no_user_variables() {
        // SAFETY of the test: setting a variable in this test process only.
        unsafe { std::env::set_var("COR_PROFILER", "{deadbeef}") };
        let out = super::privileged_command(&super::system32().join("cmd.exe"))
            .args(["/c", "set"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_uppercase();
        assert!(!text.contains("COR_PROFILER"), "{text}");
        assert!(text.contains("PSMODULEPATH="));
        assert!(!text.contains("USERNAME="));
    }

    /// The modules the sandbox scripts use load under AllSigned in the clean environment.
    #[test]
    fn signed_modules_load_in_the_clean_environment() {
        let ps = super::system32().join(r"WindowsPowerShell\v1.0\powershell.exe");
        let out = super::privileged_command(&ps)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "AllSigned",
                "-Command",
                "Import-Module Hyper-V,NetSecurity,NetTCPIP,NetAdapter -ErrorAction Stop; (Get-Command Get-VMSwitch,New-NetFirewallRule,New-NetIPAddress,Get-NetAdapter).Count",
            ])
            .output()
            .unwrap();
        let so = String::from_utf8_lossy(&out.stdout);
        let se = String::from_utf8_lossy(&out.stderr);
        assert!(so.trim().ends_with('4'), "stdout {so} stderr {se}");
    }
}
