//! Windows' own Save As and folder pickers: where an export goes is always your choice.

use std::path::PathBuf;

/// A name Windows accepts as a file name: no path or reserved characters, no controls or bidi
/// marks (a device chose it), not empty.
pub fn safe_file_name(name: &str) -> String {
    let n: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let n = n.trim_matches(|c: char| c == ' ' || c == '.').to_string();
    if n.is_empty() {
        "file".into()
    } else {
        n.chars().take(200).collect()
    }
}

/// Save As, starting with `default_name`. None if you cancelled.
pub fn save_file(default_name: &str, owner: usize) -> Option<PathBuf> {
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetSaveFileNameW, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    let mut buf = vec![0u16; 32_768];
    let init: Vec<u16> = safe_file_name(default_name).encode_utf16().collect();
    buf[..init.len().min(32_000)].copy_from_slice(&init[..init.len().min(32_000)]);
    let filter: Vec<u16> = "All files\0*.*\0\0".encode_utf16().collect();
    let title: Vec<u16> = "Export from the stick (nothing is opened)\0"
        .encode_utf16()
        .collect();
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner as _;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST;
    if unsafe { GetSaveFileNameW(&mut ofn) } == 0 {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
    (n > 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..n])))
}

/// A folder picker (for exporting several files). None if you cancelled.
pub fn pick_folder(owner: usize) -> Option<PathBuf> {
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree,
    };
    use windows_sys::Win32::UI::Shell::{
        BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW, SHBrowseForFolderW,
        SHGetPathFromIDListW,
    };
    unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) };
    let title: Vec<u16> = "Export the selected files into this folder (nothing is opened)\0"
        .encode_utf16()
        .collect();
    let mut bi: BROWSEINFOW = unsafe { std::mem::zeroed() };
    bi.hwndOwner = owner as _;
    bi.lpszTitle = title.as_ptr();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    let pidl = unsafe { SHBrowseForFolderW(&bi) };
    if pidl.is_null() {
        return None;
    }
    let mut buf = [0u16; 260];
    let ok = unsafe { SHGetPathFromIDListW(pidl, buf.as_mut_ptr()) } != 0;
    unsafe { CoTaskMemFree(pidl as *const core::ffi::c_void) };
    let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
    (ok && n > 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..n])))
}

/// What to ask for.
pub enum Ask {
    /// Save As, starting with this name.
    File(String),
    /// A folder.
    Folder,
}

/// Asks on its own thread (the app keeps drawing and reading the capture meanwhile); the
/// answer arrives on the channel: a path, or None if you cancelled.
pub fn ask(what: Ask) -> std::sync::mpsc::Receiver<Option<PathBuf>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let owner = crate::tray::main_window() as usize;
    std::thread::spawn(move || {
        let r = match what {
            Ask::File(n) => save_file(&n, owner),
            Ask::Folder => pick_folder(owner),
        };
        let _ = tx.send(r);
    });
    rx
}

#[cfg(test)]
mod tests {
    #[test]
    fn file_names_are_made_safe() {
        assert_eq!(super::safe_file_name("inv\u{202E}fdp.exe"), "inv_fdp.exe");
        assert_eq!(super::safe_file_name("a/b\\c:d"), "a_b_c_d");
        assert_eq!(super::safe_file_name(" .. "), "file");
    }
}
