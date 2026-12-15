//! Writing exports from this elevated app into folders you chose, without being steered by
//! links. Anyone running as you can put a junction or symbolic link inside such a folder; a
//! plain write would follow it and drop a stick's file into, say, System32. So: the folder you
//! chose is opened as itself (not followed) and must be where you chose; every subfolder and
//! file is created new; and before a byte is written, the open handle is asked where it really
//! is. Anything that landed elsewhere is deleted while still empty. Folders stay open without
//! delete sharing, so they can't be swapped for links meanwhile.

use std::os::windows::io::FromRawHandle;
use std::path::Path;
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TRAVERSE, FileDispositionInfo, GetFileInformationByHandle,
    GetFinalPathNameByHandleW, OPEN_EXISTING, SetFileInformationByHandle,
};

struct Owned(HANDLE);
// A kernel handle may be used from any thread.
unsafe impl Send for Owned {}
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

fn err(what: &str) -> String {
    format!("{what} (error {})", unsafe { GetLastError() })
}

fn final_path(h: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 32_768];
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    (n > 0 && n < buf.len()).then(|| String::from_utf16_lossy(&buf[..n]))
}

/// `\\?\C:\a` and `C:\a\` are the same place; `\\?\UNC\srv\s` is `\\srv\s`.
fn same_path(real: &str, asked: &str) -> bool {
    let plain = |s: &str| {
        let s = match s.strip_prefix(r"\\?\UNC\") {
            Some(rest) => format!(r"\\{rest}"),
            None => s.strip_prefix(r"\\?\").unwrap_or(s).to_string(),
        };
        s.trim_end_matches('\\').to_lowercase()
    };
    plain(real) == plain(asked)
}

fn info(h: HANDLE) -> Option<BY_HANDLE_FILE_INFORMATION> {
    let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    (unsafe { GetFileInformationByHandle(h, &mut i) } != 0).then_some(i)
}

/// A plain name for one path component (no separators, nothing that walks up).
fn plain_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['\\', '/', ':', '\0']) {
        return Err(format!("{name}: not a plain name"));
    }
    Ok(())
}

/// A folder, checked and held open.
pub struct Dir {
    h: Owned,
    /// Where it really is, as Windows reports it.
    real: String,
}

impl Dir {
    fn open_checked(path: &str, expect: &str) -> Result<Dir, String> {
        let w = crate::win::wide(path);
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
                // No delete sharing: it can't be renamed, removed or replaced while held.
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(err(&format!("{path}: could not open the folder")));
        }
        let h = Owned(h);
        let i = info(h.0).ok_or_else(|| err(path))?;
        if i.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!("{path} is a link; choose a real folder"));
        }
        if i.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(format!("{path} is not a folder"));
        }
        let real = final_path(h.0).ok_or_else(|| err(path))?;
        if !same_path(&real, expect) {
            return Err(format!(
                "{path} leads somewhere else ({real}): a link on the way; nothing written"
            ));
        }
        Ok(Dir { h, real })
    }

    /// The folder you chose: it must be reached without any link on the way.
    pub fn open(path: &Path) -> Result<Dir, String> {
        let p = path.to_string_lossy();
        Self::open_checked(&p, &p)
    }

    fn child(&self, name: &str) -> String {
        format!("{}\\{name}", self.real.trim_end_matches('\\'))
    }

    /// A subfolder (made if missing), held and checked like this one.
    pub fn sub(&self, name: &str) -> Result<Dir, String> {
        plain_name(name)?;
        let p = self.child(name);
        let w = crate::win::wide(&p);
        if unsafe { CreateDirectoryW(w.as_ptr(), std::ptr::null()) } == 0 {
            const ERROR_ALREADY_EXISTS: u32 = 183;
            if unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
                return Err(err(&format!("{p}: could not make the folder")));
            }
        }
        Self::open_checked(&p, &p)
    }

    /// A new file `name` in this folder (an existing name, a link included, is refused).
    pub fn create(&self, name: &str) -> Result<NewFile, String> {
        plain_name(name)?;
        let p = self.child(name);
        let w = crate::win::wide(&p);
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ,
                std::ptr::null(),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(err(&format!("{p}: could not create it")));
        }
        let h = Owned(h);
        // Where did it land? Only here, as a plain file with one name, is it written to.
        let ok = final_path(h.0).is_some_and(|r| same_path(&r, &p))
            && info(h.0).is_some_and(|i| {
                i.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 && i.nNumberOfLinks == 1
            });
        if !ok {
            delete_by_handle(h.0);
            return Err(format!("{p}: it was redirected (a link?); nothing written"));
        }
        let raw = h.0;
        std::mem::forget(h);
        Ok(NewFile {
            file: unsafe { std::fs::File::from_raw_handle(raw as _) },
        })
    }
}

fn delete_by_handle(h: HANDLE) {
    let d = FILE_DISPOSITION_INFO { DeleteFile: true };
    unsafe {
        SetFileInformationByHandle(
            h,
            FileDispositionInfo,
            &d as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
}

/// A file this app created and checked; written through its handle only.
pub struct NewFile {
    pub file: std::fs::File,
}

/// How a rename went.
pub enum Renamed {
    Done,
    /// The name is taken (and replacing it was not allowed).
    Taken,
}

impl NewFile {
    /// Gives it `name` in `dir` (the folder it was made in), through its handle: no path is
    /// looked up again. `replace` only for a name you chose to overwrite; replacing swaps the
    /// name's entry and never writes through an existing file or link.
    pub fn rename(&self, dir: &Dir, name: &str, replace: bool) -> Result<Renamed, String> {
        use std::os::windows::io::AsRawHandle;
        plain_name(name)?;
        use windows_sys::Wdk::Storage::FileSystem::{
            FILE_RENAME_INFORMATION, FileRenameInformation, NtSetInformationFile,
        };
        let wname: Vec<u16> = name.encode_utf16().collect();
        let head = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
        let bytes = (head + wname.len() * 2).max(std::mem::size_of::<FILE_RENAME_INFORMATION>());
        let mut buf = vec![0u64; bytes.div_ceil(8)];
        let info = buf.as_mut_ptr() as *mut FILE_RENAME_INFORMATION;
        unsafe {
            (*info).Anonymous.ReplaceIfExists = replace;
            // Relative to the held folder: the new name is not looked up as a path.
            (*info).RootDirectory = dir.h.0;
            (*info).FileNameLength = (wname.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(
                wname.as_ptr(),
                (buf.as_mut_ptr() as *mut u8).add(head) as *mut u16,
                wname.len(),
            );
        }
        let h = self.file.as_raw_handle() as HANDLE;
        let mut io: windows_sys::Win32::System::IO::IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        let st = unsafe {
            NtSetInformationFile(
                h,
                &mut io,
                buf.as_ptr() as *const core::ffi::c_void,
                bytes as u32,
                FileRenameInformation,
            )
        };
        if st < 0 {
            const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
            if st == STATUS_OBJECT_NAME_COLLISION {
                return Ok(Renamed::Taken);
            }
            return Err(format!(
                "{name}: could not name it (status {:#x})",
                st as u32
            ));
        }
        let want = dir.child(name);
        if !final_path(h).is_some_and(|r| same_path(&r, &want)) {
            return Err(format!("{name}: it did not end up where it should"));
        }
        Ok(Renamed::Done)
    }

    /// Removes it (a partial export nobody wants).
    pub fn discard(self) {
        use std::os::windows::io::AsRawHandle;
        delete_by_handle(self.file.as_raw_handle() as HANDLE);
    }
}

/// Writes `bytes` as `name` in `dir` (via a checked "<name>.partial"). `replace` only for a
/// name you chose to overwrite; else a taken name is an error.
pub fn write_whole(dir: &Dir, name: &str, bytes: &[u8], replace: bool) -> Result<(), String> {
    use std::io::Write;
    let mut part = format!("{name}.partial");
    let mut n = 2;
    let mut f = loop {
        match dir.create(&part) {
            Ok(f) => break f,
            Err(e) if n > 100 => return Err(e),
            Err(_) => {
                part = format!("{}.partial", numbered(name, n));
                n += 1;
            }
        }
    };
    if let Err(e) = f.file.write_all(bytes).and_then(|_| f.file.sync_all()) {
        f.discard();
        return Err(format!("{name}: {e}"));
    }
    match f.rename(dir, name, replace) {
        Ok(Renamed::Done) => Ok(()),
        Ok(Renamed::Taken) => {
            f.discard();
            Err(format!("{name} already exists; choose another name"))
        }
        Err(e) => {
            f.discard();
            Err(e)
        }
    }
}

/// `stem (n).ext` for n = 2, 3, ...
pub fn numbered(name: &str, n: u32) -> String {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({n}).{ext}"),
        _ => format!("{name} ({n})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn files_are_made_new_checked_and_renamed_by_handle() {
        let root = std::env::temp_dir().join(format!("nsbu-safewrite-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let d = Dir::open(&root).unwrap();
        let sub = d.sub("a").unwrap();
        let mut f = sub.create("x.bin.partial").unwrap();
        f.file.write_all(b"hello").unwrap();
        assert!(
            sub.create("x.bin.partial").is_err(),
            "an existing name is refused"
        );
        assert!(matches!(
            f.rename(&sub, "x.bin", false).unwrap(),
            Renamed::Done
        ));
        drop(f);
        assert_eq!(
            std::fs::read(root.join("a").join("x.bin")).unwrap(),
            b"hello"
        );
        let g = sub.create("y.partial").unwrap();
        assert!(matches!(
            g.rename(&sub, "x.bin", false).unwrap(),
            Renamed::Taken
        ));
        assert!(matches!(
            g.rename(&sub, "x.bin", true).unwrap(),
            Renamed::Done
        ));
        drop(g);
        assert_eq!(std::fs::read(root.join("a").join("x.bin")).unwrap(), b"");
        assert!(d.sub("..").is_err() && d.create("a\\b").is_err());
        assert_eq!(numbered("a.txt", 2), "a (2).txt");
        assert_eq!(numbered("noext", 3), "noext (3)");
        drop((d, sub));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A junction planted in the chosen folder (anyone running as you can make one) is never
    /// written through, as a subfolder or as the folder itself.
    #[test]
    fn junctions_are_refused() {
        let root = std::env::temp_dir().join(format!("nsbu-junction-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let link = root.join("pick");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&elsewhere)
            .output()
            .is_ok_and(|o| o.status.success());
        if !made {
            eprintln!("mklink /J unavailable; skipped");
            return;
        }
        let d = Dir::open(&root).unwrap();
        assert!(d.sub("pick").is_err(), "a junction as a subfolder");
        assert!(Dir::open(&link).is_err(), "a junction as the chosen folder");
        assert!(Dir::open(&link.join("x")).is_err(), "through a junction");
        assert!(
            std::fs::read_dir(&elsewhere).unwrap().next().is_none(),
            "nothing landed"
        );
        drop(d);
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn paths_compare_without_their_prefix() {
        assert!(same_path(r"\\?\C:\Users\me\x", r"c:\users\ME\x\"));
        assert!(same_path(r"\\?\UNC\srv\share\d", r"\\srv\share\d"));
        assert!(!same_path(r"\\?\C:\Windows\System32", r"C:\Users\me\x"));
    }
}
