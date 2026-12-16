//! Compiles the exe's Windows resources: its icon (assets/app.ico, what Explorer, the Start
//! menu and shortcuts show) and its version info (Properties > Details). Uses the Windows
//! SDK's resource compiler; without one the exe is built anyway, with no icon.

use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/app.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let ico = root.join("assets").join("app.ico");
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());
    let n: Vec<u16> = version
        .split(['.', '-', '+'])
        .take(3)
        .map(|p| p.parse().unwrap_or(0))
        .collect();
    let (a, b, c) = (
        n.first().copied().unwrap_or(0),
        n.get(1).copied().unwrap_or(0),
        n.get(2).copied().unwrap_or(0),
    );
    let rc = format!(
        r#"1 ICON "{ico}"
1 VERSIONINFO
FILEVERSION {a},{b},{c},0
PRODUCTVERSION {a},{b},{c},0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "FileDescription", "notsobadUSB"
            VALUE "FileVersion", "{version}"
            VALUE "InternalName", "notsobadusb"
            VALUE "OriginalFilename", "notsobadusb.exe"
            VALUE "ProductName", "notsobadUSB"
            VALUE "ProductVersion", "{version}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#,
        ico = ico.display().to_string().replace('\\', "\\\\"),
    );
    let rc_path = out.join("app.rc");
    let res_path = out.join("app.res");
    if std::fs::write(&rc_path, rc).is_err() {
        println!("cargo:warning=could not write app.rc; the exe has no icon");
        return;
    }
    let Some(rc_exe) = find_rc() else {
        println!("cargo:warning=rc.exe (Windows SDK) not found; the exe has no icon");
        return;
    };
    let ok = std::process::Command::new(&rc_exe)
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg(&rc_path)
        .status()
        .is_ok_and(|s| s.success());
    if ok {
        // Linked into the exe only (MSVC's link.exe takes .res files as inputs).
        println!("cargo:rustc-link-arg-bins={}", res_path.display());
    } else {
        println!("cargo:warning=rc.exe failed; the exe has no icon");
    }
}

/// The newest x64 rc.exe of an installed Windows 10/11 SDK (or RC from the environment).
fn find_rc() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("RC")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
    {
        return Some(p);
    }
    let kits = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<PathBuf> = std::fs::read_dir(kits)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("10."))
        })
        .collect();
    versions.sort();
    versions
        .into_iter()
        .rev()
        .map(|v| v.join("x64").join("rc.exe"))
        .find(|p| p.is_file())
}
