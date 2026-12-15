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
    let sam = if write { KEY_READ | KEY_WRITE } else { KEY_READ } | KEY_WOW64_64KEY;
    (unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, p.as_ptr(), 0, sam, &mut hk) } == 0).then(|| Key(hk))
}

pub fn create(path: &str) -> Result<Key, u32> {
    let p = wide(path);
    let mut hk: HKEY = std::ptr::null_mut();
    let r = unsafe {
        RegCreateKeyExW(HKEY_LOCAL_MACHINE, p.as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, std::ptr::null(), &mut hk, std::ptr::null_mut())
    };
    if r == 0 { Ok(Key(hk)) } else { Err(r) }
}

pub fn exists(path: &str) -> bool {
    open(path, false).is_some()
}

impl Key {
    pub fn set_dword(&self, name: &str, v: u32) -> Result<(), u32> {
        let n = wide(name);
        let r = unsafe { RegSetValueExW(self.0, n.as_ptr(), 0, REG_DWORD, &v as *const u32 as *const u8, 4) };
        if r == 0 { Ok(()) } else { Err(r) }
    }
    pub fn set_sz(&self, name: &str, v: &str) -> Result<(), u32> {
        let n = wide(name);
        let w = wide(v);
        let r = unsafe { RegSetValueExW(self.0, n.as_ptr(), 0, REG_SZ, w.as_ptr() as *const u8, (w.len() * 2) as u32) };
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
        let r = unsafe { RegSetValueExW(self.0, n.as_ptr(), 0, REG_MULTI_SZ, w.as_ptr() as *const u8, (w.len() * 2) as u32) };
        if r == 0 { Ok(()) } else { Err(r) }
    }
    pub fn delete_value(&self, name: &str) {
        let n = wide(name);
        unsafe { RegDeleteValueW(self.0, n.as_ptr()) };
    }
    pub fn dword(&self, name: &str) -> Option<u32> {
        let n = wide(name);
        let (mut v, mut cb, mut ty) = (0u32, 4u32, 0u32);
        let r = unsafe { RegQueryValueExW(self.0, n.as_ptr(), std::ptr::null(), &mut ty, &mut v as *mut u32 as *mut u8, &mut cb) };
        (r == 0 && ty == REG_DWORD).then_some(v)
    }
    fn raw(&self, name: &str) -> Option<(u32, Vec<u16>)> {
        let n = wide(name);
        let (mut cb, mut ty) = (0u32, 0u32);
        if unsafe { RegQueryValueExW(self.0, n.as_ptr(), std::ptr::null(), &mut ty, std::ptr::null_mut(), &mut cb) } != 0 {
            return None;
        }
        let mut buf = vec![0u16; (cb as usize).div_ceil(2) + 1];
        let r = unsafe { RegQueryValueExW(self.0, n.as_ptr(), std::ptr::null(), &mut ty, buf.as_mut_ptr() as *mut u8, &mut cb) };
        (r == 0).then(|| {
            buf.truncate((cb as usize).div_ceil(2));
            (ty, buf)
        })
    }
    pub fn sz(&self, name: &str) -> Option<String> {
        self.raw(name).filter(|(t, _)| *t == REG_SZ || *t == REG_EXPAND_SZ).map(|(_, b)| from_wide(&b))
    }
    pub fn multi(&self, name: &str) -> Vec<String> {
        self.raw(name).filter(|(t, _)| *t == REG_MULTI_SZ).map(|(_, b)| crate::win::multi_sz(&b)).unwrap_or_default()
    }
    /// All (name, string data) value pairs; non-string values have empty data. Buffers are
    /// sized from RegQueryInfoKeyW and grown on ERROR_MORE_DATA: a long value must never end
    /// the enumeration early (that would silently skip a one-time revocation).
    pub fn values(&self) -> Vec<(String, String)> {
        let (mut max_name, mut max_data, mut count) = (0u32, 0u32, 0u32);
        unsafe {
            RegQueryInfoKeyW(self.0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut count, &mut max_name, &mut max_data, std::ptr::null_mut(), std::ptr::null_mut())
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
            let r = unsafe { RegEnumValueW(self.0, i, name.as_mut_ptr(), &mut nlen, std::ptr::null(), &mut ty, data.as_mut_ptr(), &mut dlen) };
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
                let u: Vec<u16> = data[..dlen as usize].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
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
    let (parent, leaf) = match path.rsplit_once('\\') {
        Some(x) => x,
        None => return false,
    };
    let Some(p) = open(parent, true) else { return true };
    let l = wide(leaf);
    let r = unsafe { RegDeleteTreeW(p.0, l.as_ptr()) };
    if r == 0 || r == 2 {
        // RegDeleteTree removes subkeys and values; remove the (now empty) key itself.
        unsafe { RegDeleteKeyExW(p.0, l.as_ptr(), KEY_WOW64_64KEY, 0) };
        true
    } else {
        false
    }
}

/// Copies the whole tree at `src` into `dst` (created if needed).
pub fn copy_tree(src: &str, dst: &str) -> Result<(), u32> {
    let s = open(src, false).ok_or(2u32)?;
    let d = create(dst)?;
    let r = unsafe { RegCopyTreeW(s.0, std::ptr::null(), d.0) };
    if r == 0 { Ok(()) } else { Err(r) }
}

/// Writes a policy list subkey: values "1".."n" (REG_SZ), replacing what was there.
pub fn write_list(path: &str, items: &[String]) -> Result<(), u32> {
    delete_tree(path);
    let k = create(path)?;
    for (i, it) in items.iter().enumerate() {
        k.set_sz(&(i + 1).to_string(), it)?;
    }
    Ok(())
}

pub fn read_list(path: &str) -> Vec<String> {
    let Some(k) = open(path, false) else { return Vec::new() };
    let mut v: Vec<(u32, String)> = k.values().into_iter().filter_map(|(n, d)| n.parse::<u32>().ok().map(|i| (i, d))).collect();
    v.sort_by_key(|x| x.0);
    v.into_iter().map(|x| x.1).collect()
}
