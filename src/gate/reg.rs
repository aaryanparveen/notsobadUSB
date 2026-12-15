//! Minimal HKLM registry helpers for the gate (64-bit view, explicit errors).

use windows_sys::Win32::System::Registry::*;

use crate::win::{from_wide, wide};

pub struct Key(pub HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { RegCloseKey(self.0) };
        }
    }
}

pub fn open(path: &str, write: bool) -> Option<Key> {
    let p = wide(path);
    let mut hk: HKEY = std::ptr::null_mut();
    let sam = if write {
        KEY_READ | KEY_WRITE
    } else {
        KEY_READ
    } | KEY_WOW64_64KEY;
    (unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, p.as_ptr(), 0, sam, &mut hk) } == 0)
        .then(|| Key(hk))
}

/// Keys that hold the records of running helpers (capture and sandbox runs: instance IDs,
/// VM names, file names a medium-integrity process could use to race a run). Only SYSTEM
/// and Administrators may read them; `create` gives every key under these roots, and the
/// roots themselves, this protected DACL, whoever the caller is.
pub const PRIVATE_ROOTS: [&str; 2] = [
    r"SOFTWARE\notsobadUSB\Gate\Capture",
    r"SOFTWARE\notsobadUSB\Gate\Sandbox",
];
/// SYSTEM and Administrators full control, inherited by subkeys; nobody else.
pub const ADMIN_ONLY_SDDL: &str = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)";

/// True when `path` is `root` or below it (registry paths are case-insensitive).
pub fn is_under(path: &str, root: &str) -> bool {
    let (p, r) = (path.to_ascii_lowercase(), root.to_ascii_lowercase());
    let p = p.trim_end_matches('\\');
    p == r || p.starts_with(&format!("{r}\\"))
}

/// Creates (or opens) an HKLM key. Keys under [`PRIVATE_ROOTS`] are made admin-only.
pub fn create(path: &str) -> Result<Key, u32> {
    if let Some(root) = PRIVATE_ROOTS.iter().find(|r| is_under(path, r)) {
        if !path.trim_end_matches('\\').eq_ignore_ascii_case(root) {
            drop(create_with_sddl(root, ADMIN_ONLY_SDDL)?);
        }
        return create_with_sddl(path, ADMIN_ONLY_SDDL);
    }
    create_plain(path)
}

/// Creates (or opens) an HKLM key and gives it exactly the DACL of `sddl`, protected from
/// inheritance: a new key gets it at creation (no window with the parent's rights), an
/// existing one gets it re-applied. Fails rather than leave the key with other rights.
pub fn create_with_sddl(path: &str, sddl: &str) -> Result<Key, u32> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        SECURITY_ATTRIBUTES,
    };
    const WRITE_DAC: u32 = 0x0004_0000;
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
        return Err(unsafe { windows_sys::Win32::Foundation::GetLastError() });
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let p = wide(path);
    let mut hk: HKEY = std::ptr::null_mut();
    let mut r = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            p.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_WRITE | WRITE_DAC | KEY_WOW64_64KEY,
            &sa,
            &mut hk,
            std::ptr::null_mut(),
        )
    };
    if r == 0 {
        // An existing key kept its old rights: set them now.
        r = unsafe {
            RegSetKeySecurity(
                hk,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                sd,
            )
        };
        if r != 0 {
            unsafe { RegCloseKey(hk) };
        }
    }
    unsafe { LocalFree(sd as _) };
    if r == 0 { Ok(Key(hk)) } else { Err(r) }
}

fn create_plain(path: &str) -> Result<Key, u32> {
    let p = wide(path);
    let mut hk: HKEY = std::ptr::null_mut();
    let r = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            p.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_WRITE | KEY_WOW64_64KEY,
            std::ptr::null(),
            &mut hk,
            std::ptr::null_mut(),
        )
    };
    if r == 0 { Ok(Key(hk)) } else { Err(r) }
}

pub fn exists(path: &str) -> bool {
    open(path, false).is_some()
}

pub fn flush_path(path: &str) {
    if let Some(k) = open(path, true) {
        k.flush();
    }
}

impl Key {
    /// Forces the key to disk (state transitions must survive a crash or power loss).
    pub fn flush(&self) {
        unsafe { RegFlushKey(self.0) };
    }
    /// All values with raw type and data.
    pub fn raw_values(&self) -> Vec<(String, u32, Vec<u8>)> {
        let (mut max_name, mut max_data, mut count) = (0u32, 0u32, 0u32);
        unsafe {
            RegQueryInfoKeyW(
                self.0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut count,
                &mut max_name,
                &mut max_data,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        let mut out = Vec::new();
        for i in 0..count {
            let mut name = vec![0u16; max_name as usize + 2];
            let mut data = vec![0u8; max_data as usize + 4];
            let mut nlen = name.len() as u32;
            let mut dlen = data.len() as u32;
            let mut ty = 0u32;
            if unsafe {
                RegEnumValueW(
                    self.0,
                    i,
                    name.as_mut_ptr(),
                    &mut nlen,
                    std::ptr::null(),
                    &mut ty,
                    data.as_mut_ptr(),
                    &mut dlen,
                )
            } != 0
            {
                break;
            }
            data.truncate(dlen as usize);
            out.push((from_wide(&name[..nlen as usize]), ty, data));
        }
        out
    }
    /// Names of direct subkeys.
    pub fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        for i in 0..10_000u32 {
            let mut name = [0u16; 256];
            let mut nlen = name.len() as u32;
            if unsafe {
                RegEnumKeyExW(
                    self.0,
                    i,
                    name.as_mut_ptr(),
                    &mut nlen,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            } != 0
            {
                break;
            }
            out.push(from_wide(&name[..nlen as usize]));
        }
        out
    }
    pub fn set_dword(&self, name: &str, v: u32) -> Result<(), u32> {
        let n = wide(name);
        let r = unsafe {
            RegSetValueExW(
                self.0,
                n.as_ptr(),
                0,
                REG_DWORD,
                &v as *const u32 as *const u8,
                4,
            )
        };
        if r == 0 { Ok(()) } else { Err(r) }
    }
    pub fn set_sz(&self, name: &str, v: &str) -> Result<(), u32> {
        let n = wide(name);
        let w = wide(v);
        let r = unsafe {
            RegSetValueExW(
                self.0,
                n.as_ptr(),
                0,
                REG_SZ,
                w.as_ptr() as *const u8,
                (w.len() * 2) as u32,
            )
        };
        if r == 0 { Ok(()) } else { Err(r) }
    }
    pub fn set_multi(&self, name: &str, v: &[String]) -> Result<(), u32> {
        let n = wide(name);
        let mut w: Vec<u16> = Vec::new();
        for s in v {
            w.extend(s.encode_utf16());
            w.push(0);
        }
        w.push(0);
        let r = unsafe {
            RegSetValueExW(
                self.0,
                n.as_ptr(),
                0,
                REG_MULTI_SZ,
                w.as_ptr() as *const u8,
                (w.len() * 2) as u32,
            )
        };
        if r == 0 { Ok(()) } else { Err(r) }
    }
    pub fn delete_value(&self, name: &str) {
        let n = wide(name);
        unsafe { RegDeleteValueW(self.0, n.as_ptr()) };
    }
    pub fn dword(&self, name: &str) -> Option<u32> {
        let n = wide(name);
        let (mut v, mut cb, mut ty) = (0u32, 4u32, 0u32);
        let r = unsafe {
            RegQueryValueExW(
                self.0,
                n.as_ptr(),
                std::ptr::null(),
                &mut ty,
                &mut v as *mut u32 as *mut u8,
                &mut cb,
            )
        };
        (r == 0 && ty == REG_DWORD).then_some(v)
    }
    fn raw(&self, name: &str) -> Option<(u32, Vec<u16>)> {
        let n = wide(name);
        let (mut cb, mut ty) = (0u32, 0u32);
        if unsafe {
            RegQueryValueExW(
                self.0,
                n.as_ptr(),
                std::ptr::null(),
                &mut ty,
                std::ptr::null_mut(),
                &mut cb,
            )
        } != 0
        {
            return None;
        }
        let mut buf = vec![0u16; (cb as usize).div_ceil(2) + 1];
        let r = unsafe {
            RegQueryValueExW(
                self.0,
                n.as_ptr(),
                std::ptr::null(),
                &mut ty,
                buf.as_mut_ptr() as *mut u8,
                &mut cb,
            )
        };
        (r == 0).then(|| {
            buf.truncate((cb as usize).div_ceil(2));
            (ty, buf)
        })
    }
    pub fn sz(&self, name: &str) -> Option<String> {
        self.raw(name)
            .filter(|(t, _)| *t == REG_SZ || *t == REG_EXPAND_SZ)
            .map(|(_, b)| from_wide(&b))
    }
    pub fn multi(&self, name: &str) -> Vec<String> {
        self.raw(name)
            .filter(|(t, _)| *t == REG_MULTI_SZ)
            .map(|(_, b)| crate::win::multi_sz(&b))
            .unwrap_or_default()
    }
    /// All (name, string data) value pairs; non-string values have empty data. Buffers are
    /// sized from RegQueryInfoKeyW and grown on ERROR_MORE_DATA: a long value must never end
    /// the enumeration early (that would silently skip a one-time revocation).
    pub fn values(&self) -> Vec<(String, String)> {
        let (mut max_name, mut max_data, mut count) = (0u32, 0u32, 0u32);
        unsafe {
            RegQueryInfoKeyW(
                self.0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut count,
                &mut max_name,
                &mut max_data,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        let mut out = Vec::with_capacity(count as usize);
        let mut name = vec![0u16; max_name as usize + 2];
        let mut data = vec![0u8; max_data as usize + 4];
        let mut i = 0u32;
        let mut retries = 0;
        while i < 1_000_000 {
            let mut nlen = name.len() as u32;
            let mut dlen = data.len() as u32;
            let mut ty = 0u32;
            let r = unsafe {
                RegEnumValueW(
                    self.0,
                    i,
                    name.as_mut_ptr(),
                    &mut nlen,
                    std::ptr::null(),
                    &mut ty,
                    data.as_mut_ptr(),
                    &mut dlen,
                )
            };
            match r {
                0 => {}
                259 => break, // ERROR_NO_MORE_ITEMS
                234 if retries < 4 => {
                    // ERROR_MORE_DATA: the key changed under us; grow and retry this index.
                    retries += 1;
                    name.resize(name.len() * 2 + 256, 0);
                    data.resize((dlen as usize).max(data.len() * 2), 0);
                    continue;
                }
                _ => {
                    out.push((String::from("\u{0}error"), String::new()));
                    break;
                }
            }
            retries = 0;
            let n = from_wide(&name[..nlen as usize]);
            if ty == REG_SZ || ty == REG_MULTI_SZ {
                let u: Vec<u16> = data[..dlen as usize]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                out.push((n, from_wide(&u)));
            } else {
                out.push((n, String::new()));
            }
            i += 1;
        }
        out.retain(|(n, _)| n != "\u{0}error");
        out
    }
}

pub fn delete_tree(path: &str) -> bool {
    // Opens the key itself (never its parent: opening e.g. HKLM\SOFTWARE for write is not
    // what deleting one subkey needs), clears it, then deletes it by full path.
    const DELETE: u32 = 0x0001_0000;
    let p = wide(path);
    let mut hk: HKEY = std::ptr::null_mut();
    let r = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            p.as_ptr(),
            0,
            DELETE | KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
            &mut hk,
        )
    };
    if r == 2 {
        return true;
    }
    if r != 0 {
        return false;
    }
    let k = Key(hk);
    let cleared = unsafe { RegDeleteTreeW(k.0, std::ptr::null()) };
    drop(k);
    let deleted = unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, p.as_ptr(), KEY_WOW64_64KEY, 0) };
    (cleared == 0 || cleared == 2) && (deleted == 0 || deleted == 2) && !exists(path)
}

/// Copies the whole tree at `src` into `dst` (created if needed).
pub fn copy_tree(src: &str, dst: &str) -> Result<(), u32> {
    let s = open(src, false).ok_or(2u32)?;
    let d = create(dst)?;
    let r = unsafe { RegCopyTreeW(s.0, std::ptr::null(), d.0) };
    if r == 0 { Ok(()) } else { Err(r) }
}

/// Writes a policy list subkey IN PLACE: values "1".."n" are set (overwriting), then any
/// higher-numbered leftovers are deleted. The key is never deleted first, so a crash mid-write
/// never leaves a list flag pointing at an empty list (which would deny everything).
pub fn write_list(path: &str, items: &[String]) -> Result<(), u32> {
    let k = create(path)?;
    for (i, it) in items.iter().enumerate() {
        k.set_sz(&(i + 1).to_string(), it)?;
    }
    let extra: Vec<String> = k
        .values()
        .into_iter()
        .filter_map(|(n, _)| n.parse::<usize>().ok())
        .filter(|&i| i > items.len())
        .map(|i| i.to_string())
        .collect();
    for n in extra {
        k.delete_value(&n);
    }
    k.flush();
    Ok(())
}

/// Appends items to a policy list (purely additive: safe at every instant).
pub fn append_list(path: &str, items: &[String]) -> Result<usize, u32> {
    let cur = read_list(path);
    let have: std::collections::HashSet<String> = cur.iter().map(|s| s.to_uppercase()).collect();
    let k = create(path)?;
    let mut next = cur.len() + 1;
    let mut added = 0;
    for it in items {
        if have.contains(&it.to_uppercase()) {
            continue;
        }
        while k.sz(&next.to_string()).is_some() {
            next += 1;
        }
        k.set_sz(&next.to_string(), it)?;
        next += 1;
        added += 1;
    }
    k.flush();
    Ok(added)
}

/// Removes items from a policy list by rewriting it in place.
pub fn remove_from_list(path: &str, items: &[String]) -> Result<(), u32> {
    // Never create a list (or the policy key above it) just to remove from it.
    if !exists(path) {
        return Ok(());
    }
    let gone: std::collections::HashSet<String> = items.iter().map(|s| s.to_uppercase()).collect();
    let keep: Vec<String> = read_list(path)
        .into_iter()
        .filter(|s| !gone.contains(&s.to_uppercase()))
        .collect();
    write_list(path, &keep)
}

/// Recursive snapshot of a key: (relative path, value name, type, data).
pub fn snapshot(path: &str) -> Option<Vec<(String, String, u32, Vec<u8>)>> {
    fn walk(k: &Key, rel: &str, out: &mut Vec<(String, String, u32, Vec<u8>)>, depth: usize) {
        if depth > 8 {
            return;
        }
        for (n, t, d) in k.raw_values() {
            out.push((rel.to_string(), n, t, d));
        }
        for sub in k.subkeys() {
            let child = if rel.is_empty() {
                sub.clone()
            } else {
                format!(r"{rel}\{sub}")
            };
            let mut hk: HKEY = std::ptr::null_mut();
            let w = wide(&sub);
            if unsafe { RegOpenKeyExW(k.0, w.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hk) }
                == 0
            {
                walk(&Key(hk), &child, out, depth + 1);
            }
        }
    }
    let k = open(path, false)?;
    let mut out = Vec::new();
    walk(&k, "", &mut out, 0);
    out.sort();
    Some(out)
}

pub fn read_list(path: &str) -> Vec<String> {
    let Some(k) = open(path, false) else {
        return Vec::new();
    };
    let mut v: Vec<(u32, String)> = k
        .values()
        .into_iter()
        .filter_map(|(n, d)| n.parse::<u32>().ok().map(|i| (i, d)))
        .collect();
    v.sort_by_key(|x| x.0);
    v.into_iter().map(|x| x.1).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_keys_are_private() {
        let cap = r"SOFTWARE\notsobadUSB\Gate\Capture";
        assert!(is_under(cap, PRIVATE_ROOTS[0]));
        assert!(is_under(
            &format!(r"{cap}\00ff00ff00ff00ff"),
            PRIVATE_ROOTS[0]
        ));
        assert!(is_under(
            r"software\NOTSOBADUSB\gate\sandbox\1234",
            PRIVATE_ROOTS[1]
        ));
        assert!(is_under(
            r"SOFTWARE\notsobadUSB\Gate\Sandbox\",
            PRIVATE_ROOTS[1]
        ));
        // Not a prefix match on the name: a sibling key is not private.
        assert!(!is_under(
            r"SOFTWARE\notsobadUSB\Gate\CaptureX",
            PRIVATE_ROOTS[0]
        ));
        assert!(!is_under(r"SOFTWARE\notsobadUSB\Gate", PRIVATE_ROOTS[0]));
    }

    #[test]
    fn admin_only_sddl_parses_and_names_only_admins() {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        let mut sd = std::ptr::null_mut();
        let w = wide(ADMIN_ONLY_SDDL);
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0);
        unsafe { LocalFree(sd as _) };
        assert!(ADMIN_ONLY_SDDL.starts_with("D:P"));
        assert!(!ADMIN_ONLY_SDDL.contains("BU") && !ADMIN_ONLY_SDDL.contains("WD"));
    }
}
