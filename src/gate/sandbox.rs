//! Sandbox: a device the gate holds goes to a disposable Hyper-V VM instead of to Windows.
//!
//! usbipd-win shares it over USB/IP on a host-only virtual switch; the VM boots Alpine Linux
//! from its ISO with no writable disk, plus a second tiny ISO holding our overlay (the agent
//! and its network settings). The agent attaches the device, Linux loads the real drivers,
//! and everything it does comes back over a virtual serial port as the same lines a capture
//! sends. Nothing outlives the run: the VM, the switch, the firewall rules, the gate exception
//! and the USB/IP binding are created for it and removed afterwards (also after a crash, by
//! `recover`, which the service runs every minute while a run's helper is dead). What stays is
//! what the next run needs: the Alpine ISO and the agent binary (both re-verified every run).
//!
//! The guest is treated as hostile once the device is attached: its switch port passes only
//! TCP to and from usbipd (192.168.250.1:3240), it can't answer as a router or DHCP server,
//! and the host's side of the switch has no IPv6, NetBIOS or DNS registration. Its serial
//! pipe is opened only after proving Hyper-V's worker serves it, and the relay passes only
//! allowlisted lines and says INCOMPLETE when it can't prove it saw the whole run.

use super::capture::{Out, process_start};
use super::policy::Log;
use super::{policy, reg};
use crate::device::cfg;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const SWITCH: &str = "nsbu-sandbox";
pub const HOST_IP: &str = "192.168.250.1";
pub const GUEST_IP: &str = "192.168.250.2";
/// usbipd-win's stub: a shared device re-enumerates under this ID while a client holds it.
pub const STUB_ID: &str = r"USB\VID_80EE&PID_CAFE";
const FIREWALL_RULE: &str = "notsobadUSB sandbox USB/IP";
/// Host firewall rules that keep the host quiet on, and closed to, the sandbox network.
const ISOLATION_RULE: &str = "notsobadUSB sandbox isolation";
pub const ISO_NAME: &str = "alpine-standard-3.25.0-x86_64.iso";
pub const ISO_SHA256: &str = "41e0182e9059c9732806a3ce648f9a39146ac30924d9bc87e187be87c052fa11";
pub const AGENT_NAME: &str = "nsbu-agent";
/// usbipd-win 5.3.0 x64 (github.com/dorssel/usbipd-win), pinned like the ISO.
pub const MSI_NAME: &str = "usbipd-win_5.3.0_x64.msi";
pub const MSI_SHA256: &str = "1c984914aec944de19b64eff232421439629699f8138e3ddc29301175bc6d938";
const RECORD: &str = r"SOFTWARE\notsobadUSB\Gate\Sandbox";
/// What setup installed, kept outside the gate's key (turning the gate off deletes that, and
/// the sandbox folder stays): the agent's SHA-256, re-checked before every run.
const SETUP_KEY: &str = r"SOFTWARE\notsobadUSB-sandbox";
/// Administrators write, users may read (the app shows whether setup ran).
const SETUP_SDDL: &str = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)";
/// The admin-only folder's security: SYSTEM and Administrators full. Users may read the files
/// (the app checks they are there) and pass through the folder, but not list it: the overlay's
/// name carries the run's tag. Hyper-V's workers (NT VIRTUAL MACHINE\Virtual Machines) may pass
/// through too; each VM's worker reads its ISOs through the entry Hyper-V adds for the VM's own
/// account when they are attached (Add-VMDvdDrive).
pub const DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OIIO;0x1200a9;;;BU)(A;;0x1000a0;;;BU)(A;;0x1000a0;;;S-1-5-83-0)";

const MAX_ISO: u64 = 2 << 30;
const MAX_AGENT: u64 = 64 << 20;
const MAX_MSI: u64 = 64 << 20;

const PROBE_TIMEOUT: Duration = Duration::from_secs(60);
const BIND_TIMEOUT: Duration = Duration::from_secs(60);
const UP_TIMEOUT: Duration = Duration::from_secs(180);
const DOWN_TIMEOUT: Duration = Duration::from_secs(120);
const SETUP_TIMEOUT: Duration = Duration::from_secs(600);
/// A record whose binding could not be removed is retried this many times, then dropped.
const MAX_TRIES: u32 = 5;
/// The agent says HEARTBEAT every 2 s; a longer silence means lines may be missing.
const HEARTBEAT_GAP_MS: u64 = 6_000;

// usbipd-win listens on every interface (0.0.0.0/[::]:3240; 5.3 has no setting to bind one
// address). The firewall rule admits only the guest on the sandbox adapter, but loopback is
// never filtered: while a run's usbipd is up, a local process could connect to it too. That is
// why usbipd is started only for a run and stopped after it, a run refuses to start while any
// other device is shared, and the guest imports only the device it was told to.

fn usbipd() -> PathBuf {
    crate::win::program_files().join(r"usbipd-win\usbipd.exe")
}

/// Where the sandbox keeps what it needs between runs (admin-writable, readable by Hyper-V).
/// From the known-folder API, never an environment variable. Separate from the gate's own
/// `%ProgramData%\notsobadUSB`, which turning the gate off removes.
pub fn dir() -> PathBuf {
    crate::win::program_data().join("notsobadUSB-sandbox")
}

/// Creates the sandbox folder locked down, or checks that the existing one is ours (owned by
/// Administrators or SYSTEM, only they may write, not a link) and gives it the current rights
/// (older versions let users list it).
pub fn secure_dir() -> Result<PathBuf, String> {
    let d = dir();
    crate::win::secure_dir(&d, DIR_SDDL)?;
    if crate::gate::is_elevated() {
        set_dir_dacl(&d, DIR_SDDL)?;
    }
    Ok(d)
}

/// Re-applies `sddl`'s protected DACL to an existing folder (and what inherits from it).
fn set_dir_dacl(path: &Path, sddl: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };
    let mut sd = std::ptr::null_mut();
    let w = crate::win::wide(sddl);
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err("bad security descriptor".into());
    }
    let (mut present, mut defaulted) = (0, 0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
    let p = crate::win::wide(&path.to_string_lossy());
    let rc = unsafe {
        SetNamedSecurityInfoW(
            p.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    unsafe { LocalFree(sd as _) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "could not set the rights of {}: error {rc}",
            path.display()
        ))
    }
}

/// Why the sandbox can't run yet, or `None` when it can.
pub fn missing() -> Option<String> {
    let d = dir();
    if !d.join(ISO_NAME).is_file() {
        return Some(format!("the Alpine ISO is not in {}", d.display()));
    }
    if !d.join(AGENT_NAME).is_file() {
        return Some(format!("the sandbox agent is not in {}", d.display()));
    }
    if reg::open(SETUP_KEY, false)
        .and_then(|k| k.sz("AgentSha256"))
        .is_none()
    {
        return Some("the agent's hash was not recorded; run the sandbox setup again".into());
    }
    if !usbipd().is_file() {
        return Some("usbipd-win is not installed".into());
    }
    None
}

// ---------------------------------------------------------------- hashes and files

/// SHA-256 of everything `r` yields, hex (Windows' own implementation, streamed).
fn sha256_reader(mut r: impl Read) -> Result<String, String> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCryptCreateHash, BCryptDestroyHash,
        BCryptFinishHash, BCryptHashData,
    };
    let mut h: BCRYPT_HASH_HANDLE = std::ptr::null_mut();
    if unsafe {
        BCryptCreateHash(
            BCRYPT_SHA256_ALG_HANDLE,
            &mut h,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            0,
            0,
        )
    } < 0
    {
        return Err("SHA-256 is not available".into());
    }
    struct Guard(BCRYPT_HASH_HANDLE);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe { BCryptDestroyHash(self.0) };
        }
    }
    let g = Guard(h);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read: {e}")),
        };
        if unsafe { BCryptHashData(g.0, buf.as_ptr(), n as u32, 0) } < 0 {
            return Err("SHA-256 failed".into());
        }
    }
    let mut out = [0u8; 32];
    if unsafe { BCryptFinishHash(g.0, out.as_mut_ptr(), 32, 0) } < 0 {
        return Err("SHA-256 failed".into());
    }
    Ok(out.iter().map(|b| format!("{b:02x}")).collect())
}

fn sha256_file(p: &Path) -> Result<String, String> {
    let f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    sha256_reader(std::io::BufReader::new(f)).map_err(|e| format!("{}: {e}", p.display()))
}

/// The whole file, refused past `max` bytes.
fn read_capped(p: &Path, max: u64) -> Result<Vec<u8>, String> {
    let f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut v = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut v)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if v.len() as u64 > max {
        return Err(format!("{} is larger than {} MiB", p.display(), max >> 20));
    }
    Ok(v)
}

/// Copies `src` (any path the caller chose) to the new file `dst`, at most `max` bytes. Data
/// only: no alternate streams, no security descriptor; `dst` inherits its folder's rights.
fn copy_in(src: &Path, dst: &Path, max: u64) -> Result<(), String> {
    let s = std::fs::File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
    let mut d = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| format!("{}: {e}", dst.display()))?;
    let n = std::io::copy(&mut s.take(max + 1), &mut d);
    drop(d);
    match n {
        Ok(n) if n <= max => Ok(()),
        Ok(_) => {
            let _ = std::fs::remove_file(dst);
            Err(format!(
                "{} is larger than {} MiB",
                src.display(),
                max >> 20
            ))
        }
        Err(e) => {
            let _ = std::fs::remove_file(dst);
            Err(format!("copying {}: {e}", src.display()))
        }
    }
}

/// Moves a finished file over its final name in the same folder.
fn replace(tmp: &Path, dst: &Path) -> Result<(), String> {
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let (a, b) = (
        crate::win::wide(&tmp.to_string_lossy()),
        crate::win::wide(&dst.to_string_lossy()),
    );
    if unsafe {
        MoveFileExW(
            a.as_ptr(),
            b.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        let e = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        let _ = std::fs::remove_file(tmp);
        return Err(format!(
            "could not replace {} (error {e}; is a sandbox run using it?)",
            dst.display()
        ));
    }
    Ok(())
}

/// The agent must be a 64-bit little-endian x86-64 ELF executable: anything else (another
/// file the caller pointed setup at) is refused before it lands in the folder.
fn check_elf(b: &[u8]) -> Result<(), String> {
    let ok = b.len() >= 64
        && b[..4] == *b"\x7fELF"
        && b[4] == 2
        && b[5] == 1
        && u16::from_le_bytes([b[18], b[19]]) == 0x3E;
    if ok {
        Ok(())
    } else {
        Err("the agent is not an x86-64 Linux executable".into())
    }
}

/// What goes into the VM, verified before every run: the ISO against its pinned hash, the
/// agent against the hash setup recorded. Returns the agent's bytes (the ones that were
/// hashed are the ones that go into the overlay).
fn verify_installed() -> Result<Vec<u8>, String> {
    let d = secure_dir()?;
    let iso = sha256_file(&d.join(ISO_NAME))?;
    if iso != ISO_SHA256 {
        return Err(format!(
            "the Alpine ISO in {} does not match its pinned hash (sha256 {iso}); run the sandbox setup again",
            d.display()
        ));
    }
    let want = reg::open(SETUP_KEY, false)
        .and_then(|k| k.sz("AgentSha256"))
        .ok_or("the agent's hash was not recorded at setup; run the sandbox setup again")?;
    let agent = read_capped(&d.join(AGENT_NAME), MAX_AGENT)?;
    let got = sha256_reader(&agent[..])?;
    if !got.eq_ignore_ascii_case(want.trim()) {
        return Err(format!(
            "the sandbox agent in {} changed since setup (sha256 {got}); run the sandbox setup again",
            d.display()
        ));
    }
    check_elf(&agent)?;
    Ok(agent)
}

// ---------------------------------------------------------------- PowerShell

/// Runs a child to completion or until `timeout`, then kills it and everything it started.
/// Returns (success, stdout, stderr).
fn run_timed(
    mut cmd: std::process::Command,
    timeout: Duration,
) -> Result<(bool, String, String), String> {
    use std::process::Stdio;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let reader = |p: Option<Box<dyn Read + Send>>| {
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(p) = p {
                let _ = p.take(16 << 20).read_to_end(&mut v);
            }
            let _ = tx.send(v);
        });
        rx
    };
    let so = reader(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let se = reader(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let t0 = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if t0.elapsed() < timeout => std::thread::sleep(Duration::from_millis(100)),
            Ok(None) => {
                // The whole tree: PowerShell may be waiting on a child of its own.
                let _ =
                    crate::win::privileged_command(&crate::win::system32().join("taskkill.exe"))
                        .args(["/F", "/T", "/PID", &child.id().to_string()])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    // A grandchild that inherited the pipes could keep them open: wait a little, not forever.
    let text = |rx: std::sync::mpsc::Receiver<Vec<u8>>| {
        rx.recv_timeout(Duration::from_secs(5))
            .map(|v| String::from_utf8_lossy(&v).trim().to_string())
            .unwrap_or_default()
    };
    let (out, err) = (text(so), text(se));
    match status {
        Some(s) => Ok((s.success(), out, err)),
        None => Err(format!(
            "timed out after {} s and was stopped{}",
            timeout.as_secs(),
            if err.is_empty() {
                String::new()
            } else {
                format!(" ({err})")
            }
        )),
    }
}

/// Runs a PowerShell script (no profile, non-interactive, signed modules only, in a clean
/// environment), passed encoded so nothing in it is ever re-parsed by a shell. Values reach it
/// only as environment variables of the child (`$env:NSBU_*`), never inside the script text.
/// Returns stdout, or stderr/stdout on failure; killed after `timeout`.
fn ps(script: &str, env: &[(&str, String)], timeout: Duration) -> Result<String, String> {
    // UTF-8 out, whatever the system's OEM code page: values and messages arrive intact.
    let script =
        format!("[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false\n{script}");
    let wide: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let enc = base64(&wide);
    let exe = crate::win::system32().join(r"WindowsPowerShell\v1.0\powershell.exe");
    // Clean environment (no user PSModulePath, COR_*, DOTNET_*, PATH...), and only signed
    // modules: what loads into this elevated PowerShell is Microsoft's own.
    let mut cmd = crate::win::privileged_command(&exe);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "AllSigned",
        "-EncodedCommand",
        &enc,
    ]);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let (ok, so, se) = run_timed(cmd, timeout).map_err(|e| format!("powershell: {e}"))?;
    if ok {
        Ok(so)
    } else {
        Err(if se.is_empty() { so } else { se })
    }
}

/// A PowerShell single-quoted string literal. PowerShell takes U+2018..U+201B as quotes too,
/// so every one of them is doubled like the apostrophe. (Scripts get values through the
/// environment; this is for constants.)
fn q(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('\'');
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            o.push(c);
        }
        o.push(c);
    }
    o.push('\'');
    o
}

fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

// ---------------------------------------------------------------- the overlay

fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

enum TarEntry<'a> {
    Dir(&'a str),
    File(&'a str, u32, &'a [u8]),
    Link(&'a str, &'a str),
}

/// A ustar archive (what Alpine's initramfs unpacks as the overlay).
fn tar(entries: &[TarEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        let (name, mode, kind, data, link): (&str, u32, u8, &[u8], &str) = match e {
            TarEntry::Dir(n) => (n, 0o755, b'5', &[], ""),
            TarEntry::File(n, m, d) => (n, *m, b'0', d, ""),
            TarEntry::Link(n, t) => (n, 0o777, b'2', &[], t),
        };
        let mut h = [0u8; 512];
        h[..name.len().min(99)].copy_from_slice(&name.as_bytes()[..name.len().min(99)]);
        let oct = |h: &mut [u8; 512], off: usize, len: usize, v: u64| {
            let s = format!("{v:0w$o}\0", w = len - 1);
            h[off..off + len].copy_from_slice(s.as_bytes());
        };
        oct(&mut h, 100, 8, mode as u64);
        oct(&mut h, 108, 8, 0);
        oct(&mut h, 116, 8, 0);
        oct(&mut h, 124, 12, data.len() as u64);
        oct(&mut h, 136, 12, 1_765_756_800); // 2025-12-15, any fixed time
        h[148..156].copy_from_slice(b"        ");
        h[156] = kind;
        h[157..157 + link.len().min(99)].copy_from_slice(&link.as_bytes()[..link.len().min(99)]);
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[265..269].copy_from_slice(b"root");
        h[297..301].copy_from_slice(b"root");
        let sum: u32 = h.iter().map(|&b| b as u32).sum();
        let s = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(s.as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

/// gzip with stored (uncompressed) deflate blocks: valid gzip, no compressor needed.
fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[][..]]
    } else {
        data.chunks(65_535).collect()
    };
    for (i, c) in chunks.iter().enumerate() {
        out.push(if i + 1 == chunks.len() { 1 } else { 0 });
        let len = c.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// A minimal ISO 9660 image with one file in its root (the overlay, as a second DVD: the
/// guest's initramfs already reads ISO 9660, and the host never mounts anything).
fn iso9660(file_name: &str, data: &[u8]) -> Vec<u8> {
    const S: usize = 2048;
    let both32 = |v: u32| {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&v.to_le_bytes());
        b[4..].copy_from_slice(&v.to_be_bytes());
        b
    };
    let both16 = |v: u16| {
        let mut b = [0u8; 4];
        b[..2].copy_from_slice(&v.to_le_bytes());
        b[2..].copy_from_slice(&v.to_be_bytes());
        b
    };
    let date7 = [126u8, 12, 15, 0, 0, 0, 0]; // 2026-12-15 00:00 UTC
    let dir_rec = |lba: u32, len: u32, flags: u8, name: &[u8]| -> Vec<u8> {
        let mut r = vec![0u8; 33 + name.len() + (1 - name.len() % 2)];
        r[0] = r.len() as u8;
        r[2..10].copy_from_slice(&both32(lba));
        r[10..18].copy_from_slice(&both32(len));
        r[18..25].copy_from_slice(&date7);
        r[25] = flags;
        r[28..32].copy_from_slice(&both16(1));
        r[32] = name.len() as u8;
        r[33..33 + name.len()].copy_from_slice(name);
        r
    };
    let (root_lba, file_lba) = (20u32, 21u32);
    let file_sectors = data.len().div_ceil(S).max(1);
    let total = file_lba as usize + file_sectors;
    let mut img = vec![0u8; total * S];
    // Primary volume descriptor.
    let p = &mut img[16 * S..17 * S];
    p[0] = 1;
    p[1..6].copy_from_slice(b"CD001");
    p[6] = 1;
    p[8..40].fill(b' ');
    p[40..72].fill(b' ');
    p[40..52].copy_from_slice(b"NSBU_OVERLAY");
    p[80..88].copy_from_slice(&both32(total as u32));
    p[120..124].copy_from_slice(&both16(1));
    p[124..128].copy_from_slice(&both16(1));
    p[128..132].copy_from_slice(&both16(S as u16));
    p[132..140].copy_from_slice(&both32(10));
    p[140..144].copy_from_slice(&18u32.to_le_bytes());
    p[148..152].copy_from_slice(&19u32.to_be_bytes());
    p[156..190].copy_from_slice(&dir_rec(root_lba, S as u32, 2, &[0]));
    p[190..813].fill(b' ');
    for off in [813usize, 830, 847, 864] {
        p[off..off + 16].copy_from_slice(b"2026121500000000");
    }
    p[881] = 1;
    // Terminator.
    let t = &mut img[17 * S..18 * S];
    t[0] = 255;
    t[1..6].copy_from_slice(b"CD001");
    t[6] = 1;
    // Path tables (root only): L at 18, M at 19.
    img[18 * S..18 * S + 10].copy_from_slice(&[1, 0, root_lba as u8, 0, 0, 0, 1, 0, 0, 0]);
    let mut m = [1u8, 0, 0, 0, 0, 0, 0, 1, 0, 0];
    m[2..6].copy_from_slice(&root_lba.to_be_bytes());
    img[19 * S..19 * S + 10].copy_from_slice(&m);
    // Root directory: ".", "..", the file.
    let mut root = Vec::new();
    root.extend(dir_rec(root_lba, S as u32, 2, &[0]));
    root.extend(dir_rec(root_lba, S as u32, 2, &[1]));
    root.extend(dir_rec(
        file_lba,
        data.len() as u32,
        0,
        format!("{};1", file_name.to_uppercase()).as_bytes(),
    ));
    img[root_lba as usize * S..root_lba as usize * S + root.len()].copy_from_slice(&root);
    img[file_lba as usize * S..file_lba as usize * S + data.len()].copy_from_slice(data);
    img
}

/// Replaces Alpine's /etc/mdev.conf. Its default runs /lib/mdev/persistent-storage for every
/// block device, which `eval`s blkid's output: a volume label the device chose (say
/// `$(sh /dev/sda2)`) would run as root before the agent does anything. Here no rule runs a
/// command on a device event except module loading, where the alias is the kernel's (hex IDs)
/// and is passed quoted, never re-parsed. Nodes are created plain; the agent makes the nodes it
/// needs itself. (apk keeps this file over the package's: /etc is protected.)
const MDEV_CONF: &str = "# notsobadUSB sandbox: nodes and module loading only, no scripts.\n\
$MODALIAS=.*\troot:root 0600 @modprobe -q -b \"$MODALIAS\"\n\
null\troot:root 0666\n\
zero\troot:root 0666\n\
full\troot:root 0666\n\
random\troot:root 0666\n\
urandom\troot:root 0444\n\
tty\troot:root 0666\n\
ptmx\troot:root 0666\n\
.*\troot:root 0600\n";

/// The guest's network stack: IPv4 only, no redirects, no source routing, strict reverse path
/// filtering, ARP answered only for the address on the interface asked.
const SYSCTL_CONF: &str = "kernel.sysrq = 0\n\
net.ipv6.conf.all.disable_ipv6 = 1\n\
net.ipv6.conf.default.disable_ipv6 = 1\n\
net.ipv4.ip_forward = 0\n\
net.ipv4.conf.all.arp_ignore = 1\n\
net.ipv4.conf.all.arp_announce = 2\n\
net.ipv4.conf.all.rp_filter = 1\n\
net.ipv4.conf.default.rp_filter = 1\n\
net.ipv4.conf.all.accept_redirects = 0\n\
net.ipv4.conf.default.accept_redirects = 0\n\
net.ipv4.conf.all.secure_redirects = 0\n\
net.ipv4.conf.all.send_redirects = 0\n\
net.ipv4.conf.default.send_redirects = 0\n\
net.ipv4.conf.eth0.send_redirects = 0\n\
net.ipv4.conf.all.accept_source_route = 0\n";

/// The overlay Alpine applies at boot: our agent, a static address on the host-only
/// switch, the services diskless Alpine normally sets up by itself, and nothing else.
pub fn overlay_iso(agent: &[u8]) -> Vec<u8> {
    let interfaces = format!(
        "auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet static\n\taddress {GUEST_IP}\n\tnetmask 255.255.255.0\n"
    );
    // The guest's own pcap is kept small (1 MiB): every packet already reaches the app as a
    // PKT line, and the serial link is slow.
    let start = format!(
        "#!/bin/sh\n/usr/local/bin/{AGENT_NAME} --pcap-max-mb 1 </dev/null >/dev/console 2>&1 &\n"
    );
    let modules = "vhci-hcd\nusbip-core\nusbmon\n";
    let mut e: Vec<TarEntry> = vec![
        TarEntry::Dir("etc/"),
        TarEntry::File("etc/hostname", 0o644, b"nsbu-sandbox\n"),
        TarEntry::File("etc/hosts", 0o644, b"127.0.0.1 localhost nsbu-sandbox\n"),
        TarEntry::File("etc/modules", 0o644, modules.as_bytes()),
        TarEntry::File("etc/mdev.conf", 0o644, MDEV_CONF.as_bytes()),
        // Keys a device types before the agent grabs it must reach nothing: no login on any
        // console (diskless Alpine's root has no password), no Ctrl+Alt+Del, no SysRq.
        TarEntry::File(
            "etc/inittab",
            0o644,
            b"::sysinit:/sbin/openrc sysinit\n::sysinit:/sbin/openrc boot\n::wait:/sbin/openrc default\n::shutdown:/sbin/openrc shutdown\n",
        ),
        TarEntry::File("etc/shadow", 0o640, b"root:*:20000:0:::::\n"),
        TarEntry::File("etc/sysctl.conf", 0o644, SYSCTL_CONF.as_bytes()),
        TarEntry::Dir("etc/apk/"),
        TarEntry::File("etc/apk/world", 0o644, b"alpine-base\n"),
        TarEntry::Dir("etc/network/"),
        TarEntry::File("etc/network/interfaces", 0o644, interfaces.as_bytes()),
        TarEntry::Dir("etc/local.d/"),
        TarEntry::File("etc/local.d/nsbu.start", 0o755, start.as_bytes()),
        TarEntry::Dir("usr/"),
        TarEntry::Dir("usr/local/"),
        TarEntry::Dir("usr/local/bin/"),
        TarEntry::File("usr/local/bin/nsbu-agent", 0o755, agent),
        TarEntry::Dir("etc/runlevels/"),
    ];
    // hwdrivers runs at boot, before any device is attached: it only modprobes the aliases of
    // the VM's own hardware. Nothing here runs blkid or reads a device's data.
    let levels: [(&str, &[&str]); 4] = [
        (
            "sysinit",
            &["devfs", "dmesg", "mdev", "hwdrivers", "modloop"],
        ),
        ("boot", &["modules", "sysctl", "hostname", "bootmisc"]),
        ("default", &["networking", "local"]),
        ("shutdown", &["killprocs", "mount-ro"]),
    ];
    let mut names = Vec::new();
    for (lvl, svcs) in levels {
        names.push((format!("etc/runlevels/{lvl}/"), None));
        for s in svcs {
            names.push((
                format!("etc/runlevels/{lvl}/{s}"),
                Some(format!("/etc/init.d/{s}")),
            ));
        }
    }
    for (n, t) in &names {
        e.push(match t {
            Some(t) => TarEntry::Link(n, t),
            None => TarEntry::Dir(n),
        });
    }
    iso9660("nsbu.apkovl.tar.gz", &gzip_stored(&tar(&e)))
}

// ---------------------------------------------------------------- setup (once)

/// usbipd-win from the admin-only copy (hash checked by the caller and again here, signature
/// checked), its service set to manual and stopped, its LAN-wide firewall rule disabled.
const SETUP_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$usbipd = $env:NSBU_USBIPD
$msi = $env:NSBU_MSI
if (-not (Test-Path -LiteralPath $usbipd)) {
    if (-not $msi) { throw 'usbipd-win is not installed and no installer was given' }
    $mh = (Get-FileHash -Algorithm SHA256 -LiteralPath $msi).Hash.ToLower()
    if ($mh -ne $env:NSBU_MSI_SHA256) { throw "usbipd-win installer hash mismatch: $mh" }
    if ((Get-AuthenticodeSignature -LiteralPath $msi).Status -ne 'Valid') { throw 'usbipd-win installer signature is not valid' }
    $p = Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", '/qn', '/norestart' -Wait -PassThru
    if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "usbipd-win install failed: $($p.ExitCode)" }
}
Set-Service -Name usbipd -StartupType Manual
Stop-Service -Name usbipd -Force -ErrorAction SilentlyContinue
Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'usbipd' } | Disable-NetFirewallRule
"ok"
"#;

/// Installs what the sandbox needs into `dir()` (admins write, users read): the Alpine ISO and
/// the agent are copied in first and then checked (the file that is checked is the file that
/// is used), the ISO against its pinned hash, the agent for being an x86-64 ELF; the agent's
/// hash is recorded, and every run re-checks both. usbipd-win is installed the same way.
pub fn setup(iso: &Path, agent: &Path, msi: Option<&Path>, log: Log) -> Result<String, String> {
    let d = secure_dir()?;
    log("sandbox setup: installing the Alpine ISO, the agent and usbipd-win");
    let tag = random_tag();

    let iso_tmp = d.join(format!("iso-{tag}.part"));
    copy_in(iso, &iso_tmp, MAX_ISO)?;
    let h = sha256_file(&iso_tmp);
    if h.as_deref() != Ok(ISO_SHA256) {
        let _ = std::fs::remove_file(&iso_tmp);
        return Err(match h {
            Ok(h) => format!("Alpine ISO hash mismatch: {h} (want {ISO_SHA256})"),
            Err(e) => e,
        });
    }
    replace(&iso_tmp, &d.join(ISO_NAME))?;

    let agent_tmp = d.join(format!("agent-{tag}.part"));
    copy_in(agent, &agent_tmp, MAX_AGENT)?;
    let checked = read_capped(&agent_tmp, MAX_AGENT).and_then(|b| {
        check_elf(&b)?;
        sha256_reader(&b[..])
    });
    let agent_sha = match checked {
        Ok(h) => h,
        Err(e) => {
            let _ = std::fs::remove_file(&agent_tmp);
            return Err(e);
        }
    };
    replace(&agent_tmp, &d.join(AGENT_NAME))?;
    let k = reg::create_with_sddl(SETUP_KEY, SETUP_SDDL)
        .map_err(|e| format!("could not record the agent's hash: error {e}"))?;
    k.set_sz("AgentSha256", &agent_sha)
        .map_err(|e| format!("could not record the agent's hash: error {e}"))?;
    k.flush();

    let mut env = vec![
        ("NSBU_USBIPD", usbipd().to_string_lossy().to_string()),
        ("NSBU_MSI_SHA256", MSI_SHA256.to_string()),
        ("NSBU_MSI", String::new()),
    ];
    let mut local_msi = None;
    if !usbipd().is_file() {
        let m = msi.ok_or("usbipd-win is not installed and no installer was given")?;
        let local = d.join(format!("msi-{tag}.msi"));
        copy_in(m, &local, MAX_MSI)?;
        if sha256_file(&local).as_deref() != Ok(MSI_SHA256) {
            let _ = std::fs::remove_file(&local);
            return Err("usbipd-win installer hash mismatch".into());
        }
        env[2].1 = local.to_string_lossy().to_string();
        local_msi = Some(local);
    }
    let r = ps(SETUP_SCRIPT, &env, SETUP_TIMEOUT);
    if let Some(l) = local_msi {
        let _ = std::fs::remove_file(l);
    }
    r?;
    Ok(format!(
        "ready in {}; agent sha256 {agent_sha}",
        d.display()
    ))
}

// ---------------------------------------------------------------- usbipd state

/// One device as `usbipd state` reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct UsbipdDev {
    busid: String,
    instance: String,
    guid: String,
    client: String,
}

impl UsbipdDev {
    /// Shared (bound) or attached right now: a VM on the sandbox switch would see it.
    fn shared_now(&self) -> bool {
        !self.busid.is_empty() && (!self.guid.is_empty() || !self.client.is_empty())
    }
}

/// The `DEV` lines the probe script prints (busid, instance, guid, client).
fn parse_state(text: &str) -> Vec<UsbipdDev> {
    text.lines()
        .filter_map(|l| l.trim_end_matches('\r').strip_prefix("DEV\t"))
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let g = |i: usize| f.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
            UsbipdDev {
                busid: g(0),
                instance: g(1),
                guid: g(2),
                client: g(3),
            }
        })
        .collect()
}

/// Devices other than `instance` that usbipd shares or has attached right now.
fn others_shared<'a>(devs: &'a [UsbipdDev], instance: &str) -> Vec<&'a UsbipdDev> {
    devs.iter()
        .filter(|d| !d.instance.eq_ignore_ascii_case(instance) && d.shared_now())
        .collect()
}

/// A USB/IP bus id as usbipd-win names hub ports ("1-4", "2-10").
fn valid_busid(b: &str) -> bool {
    !b.is_empty()
        && b.len() < 32
        && b.bytes()
            .all(|c| c.is_ascii_digit() || c == b'-' || c == b'.')
        && b.bytes().any(|c| c.is_ascii_digit())
}

/// `vvvv:pppp` (lower-case hex) from `USB\VID_vvvv&PID_pppp\...`.
fn vid_pid_of(instance: &str) -> Option<String> {
    let u = instance.to_ascii_uppercase();
    let v = u.find("VID_")?;
    let p = u.find("PID_")?;
    let hex4 = |s: &str| {
        let h = s.get(..4)?;
        h.bytes()
            .all(|c| c.is_ascii_hexdigit())
            .then(|| h.to_ascii_lowercase())
    };
    Some(format!("{}:{}", hex4(&u[v + 4..])?, hex4(&u[p + 4..])?))
}

/// "BOUND\t<instance>\t<guid>" from the bind script.
fn parse_bound(text: &str) -> Option<(String, String)> {
    let l = text
        .lines()
        .find_map(|l| l.trim_end_matches('\r').strip_prefix("BOUND\t"))?;
    let (i, g) = l.split_once('\t').unwrap_or((l, ""));
    Some((i.trim().to_string(), g.trim().to_string()))
}

/// Whether the down script reports none of our bindings left. No BINDING line means usbipd is
/// not installed (nothing can be bound); a failed script means we don't know (keep trying).
fn binding_gone(down: &Result<String, String>) -> bool {
    match down {
        Ok(t) => t
            .lines()
            .find_map(|l| l.trim_end_matches('\r').strip_prefix("BINDING\t"))
            .is_none_or(|n| n.trim() == "0"),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------- one run: scripts

/// usbipd's view of the machine: every device with bus id, instance, binding and client.
const PROBE_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$usbipd = $env:NSBU_USBIPD
Start-Service -Name usbipd
$ErrorActionPreference = 'Continue'
$raw = & $usbipd state 2>&1
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($code -ne 0) { throw "usbipd state failed ($code): $raw" }
$st = (@($raw) | Where-Object { $_ -is [string] }) -join "`n" | ConvertFrom-Json
foreach ($d in $st.Devices) {
    "DEV`t$($d.BusId)`t$($d.InstanceId)`t$($d.PersistedGuid)`t$($d.ClientIPAddress)"
}
"END"
"#;

/// Shares the device on NSBU_BUSID and says which device that bound, with its binding's GUID
/// (what unbinds it even when it is unplugged).
const BIND_SCRIPT: &str = r#"
$ErrorActionPreference = 'Continue'
$usbipd = $env:NSBU_USBIPD
$out = & $usbipd bind --force --busid $env:NSBU_BUSID 2>&1
$code = $LASTEXITCODE
if ($code -ne 0) { throw "usbipd bind failed ($code): $out" }
$raw = & $usbipd state 2>&1
$st = (@($raw) | Where-Object { $_ -is [string] }) -join "`n" | ConvertFrom-Json
$d = $st.Devices | Where-Object { $_.BusId -eq $env:NSBU_BUSID } | Select-Object -First 1
"BOUND`t$($d.InstanceId)`t$($d.PersistedGuid)"
"#;

/// The network and the VM. Values come from the environment: NSBU_VM, NSBU_ISO, NSBU_OVERLAY,
/// NSBU_PIPE. Hardening that is best effort prints WARN lines; the port ACL is not best
/// effort (no ACL, no run).
fn up_script() -> String {
    format!(
        r#"
$ErrorActionPreference = 'Stop'
$vm = $env:NSBU_VM
$sw = {switch}
$alias = {alias}
$hostIp = {host_ip}
$guestIp = {guest_ip}
$rule = {rule}
$iso = {isolation}
if (-not (Get-VMSwitch -Name $sw -ErrorAction SilentlyContinue)) {{
    New-VMSwitch -Name $sw -SwitchType Internal | Out-Null
}}
$if = Get-NetAdapter | Where-Object {{ $_.Name -eq $alias }} | Select-Object -First 1
if (-not $if) {{ throw "the host adapter $alias did not appear" }}
$idx = $if.ifIndex
# The host's side talks IPv4 to the guest and nothing else: no IPv6 (router advertisements,
# RDNSS, DHCPv6 from a guest find nothing to configure), no NetBIOS, no DNS registration, and
# a metric that never makes it a preferred route (it has no gateway either).
try {{ Disable-NetAdapterBinding -Name $alias -ComponentID ms_tcpip6 -ErrorAction Stop }} catch {{ "WARN`tIPv6 stays bound on the sandbox adapter: $_" }}
try {{ Set-DnsClient -InterfaceIndex $idx -RegisterThisConnectionsAddress $false -ErrorAction Stop }} catch {{ "WARN`tDNS registration not turned off: $_" }}
try {{ Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -InterfaceMetric 9999 -RouterDiscovery Disabled -ErrorAction Stop }} catch {{ "WARN`tinterface metric not set: $_" }}
try {{
    $cfg = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex = $idx" -ErrorAction Stop
    $r = Invoke-CimMethod -InputObject $cfg -MethodName SetTcpipNetbios -Arguments @{{ TcpipNetbiosOptions = [uint32]2 }} -ErrorAction Stop
    if ($r.ReturnValue -ne 0) {{ "WARN`tNetBIOS not turned off (code $($r.ReturnValue))" }}
}} catch {{ "WARN`tNetBIOS not turned off: $_" }}
if (-not (Get-NetIPAddress -InterfaceIndex $idx -IPAddress $hostIp -ErrorAction SilentlyContinue)) {{
    New-NetIPAddress -InterfaceIndex $idx -IPAddress $hostIp -PrefixLength 24 | Out-Null
}}
# Made fresh every run (an older version's rule was not tied to the adapter).
Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Get-NetFirewallRule -DisplayName $iso -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $rule -Direction Inbound -Protocol TCP -LocalPort 3240 -LocalAddress $hostIp `
    -RemoteAddress $guestIp -InterfaceAlias $alias -Profile Any -Action Allow | Out-Null
# Should the switch ACLs be weaker than meant: nothing else from the guest reaches the host,
# and the host sends no name resolution or discovery onto this network (nothing for a guest
# to answer, and no SMB or HTTP to it, so no hash to capture).
New-NetFirewallRule -DisplayName $iso -Direction Inbound -Protocol TCP -LocalPort '1-3239','3241-65535' `
    -RemoteAddress $guestIp -InterfaceAlias $alias -Profile Any -Action Block | Out-Null
New-NetFirewallRule -DisplayName $iso -Direction Inbound -Protocol UDP -RemoteAddress $guestIp `
    -InterfaceAlias $alias -Profile Any -Action Block | Out-Null
New-NetFirewallRule -DisplayName $iso -Direction Outbound -Protocol UDP -RemotePort 137,138,1900,3702,5353,5355 `
    -InterfaceAlias $alias -Profile Any -Action Block | Out-Null
New-NetFirewallRule -DisplayName $iso -Direction Outbound -Protocol TCP -RemotePort 80,139,445 `
    -InterfaceAlias $alias -Profile Any -Action Block | Out-Null
New-VM -Name $vm -Generation 2 -MemoryStartupBytes 1GB -NoVHD -SwitchName $sw | Out-Null
Set-VM -Name $vm -ProcessorCount 2 -StaticMemory -CheckpointType Disabled -AutomaticStopAction TurnOff -AutomaticStartAction Nothing
Set-VMFirmware -VMName $vm -EnableSecureBoot Off
# The guest's switch port: no router advertisements or redirects, no DHCP answers, no forged MAC.
Set-VMNetworkAdapter -VMName $vm -RouterGuard On -DhcpGuard On -MacAddressSpoofing Off
# Port ACLs: TCP between the guest and usbipd (host:3240) only. Extended ACLs filter by
# protocol and port; without them, address ACLs allow only the host's address.
$acl = 'extended'
try {{
    if (-not (Get-Command Add-VMNetworkAdapterExtendedAcl -ErrorAction SilentlyContinue)) {{ throw 'not available' }}
    Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Deny -Direction Inbound -Weight 1 -ErrorAction Stop
    Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Deny -Direction Outbound -Weight 1 -ErrorAction Stop
    Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Allow -Direction Outbound -RemoteIPAddress $hostIp `
        -RemotePort 3240 -Protocol TCP -Weight 10 -ErrorAction Stop
    Add-VMNetworkAdapterExtendedAcl -VMName $vm -Action Allow -Direction Inbound -RemoteIPAddress $hostIp `
        -RemotePort 3240 -Protocol TCP -Weight 10 -ErrorAction Stop
}} catch {{
    $acl = "address ($_)"
    Get-VMNetworkAdapterExtendedAcl -VMName $vm -ErrorAction SilentlyContinue | Remove-VMNetworkAdapterExtendedAcl -ErrorAction SilentlyContinue
    Add-VMNetworkAdapterAcl -VMName $vm -RemoteIPAddress "$hostIp/32" -Direction Both -Action Allow
    Add-VMNetworkAdapterAcl -VMName $vm -RemoteIPAddress '0.0.0.0/0' -Direction Both -Action Deny
    try {{ Add-VMNetworkAdapterAcl -VMName $vm -RemoteIPAddress '::/0' -Direction Both -Action Deny -ErrorAction Stop }} catch {{ "WARN`tno IPv6 deny ACL: $_" }}
}}
"ACL`t$acl"
Add-VMDvdDrive -VMName $vm -Path $env:NSBU_ISO
Add-VMDvdDrive -VMName $vm -Path $env:NSBU_OVERLAY
Set-VMComPort -VMName $vm -Number 2 -Path $env:NSBU_PIPE
Set-VMFirmware -VMName $vm -FirstBootDevice (Get-VMDvdDrive -VMName $vm | Where-Object {{ $_.Path -eq $env:NSBU_ISO }})
Start-VM -Name $vm
"UP"
"#,
        switch = q(SWITCH),
        alias = q(&format!("vEthernet ({SWITCH})")),
        host_ip = q(HOST_IP),
        guest_ip = q(GUEST_IP),
        rule = q(FIREWALL_RULE),
        isolation = q(ISOLATION_RULE),
    )
}

/// Everything a run creates, and how to remove it. Idempotent: safe to run on a half-made
/// sandbox and after a crash. From the environment: NSBU_VM, NSBU_INSTANCE, NSBU_GUID,
/// NSBU_BUSID (any may be empty). The binding is removed by its GUID (works for an unplugged
/// device), also every binding usbipd has for the run's instance, and only by bus id when
/// neither is known; then says how many of ours are left. The switch, the firewall rules
/// and usbipd's service go when no other sandbox VM exists.
fn down_script() -> String {
    format!(
        r#"
$ErrorActionPreference = 'Continue'
$vm = $env:NSBU_VM
$usbipd = $env:NSBU_USBIPD
if ($vm -and (Get-VM -Name $vm -ErrorAction SilentlyContinue)) {{
    Stop-VM -Name $vm -TurnOff -Force -ErrorAction SilentlyContinue
    $paths = (Get-VMDvdDrive -VMName $vm -ErrorAction SilentlyContinue).Path
    Remove-VM -Name $vm -Force -ErrorAction SilentlyContinue
    foreach ($p in $paths) {{ if ($p -and $p -like '*nsbu-overlay-*') {{ Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }} }}
}}
function Get-State {{
    $raw = & $usbipd state 2>$null
    if ($LASTEXITCODE -ne 0) {{ return $null }}
    (@($raw) | Where-Object {{ $_ -is [string] }}) -join "`n" | ConvertFrom-Json
}}
function Test-Ours($d) {{
    $d.PersistedGuid -and (($env:NSBU_INSTANCE -and $d.InstanceId -eq $env:NSBU_INSTANCE) -or ($env:NSBU_GUID -and $d.PersistedGuid -eq $env:NSBU_GUID))
}}
if ($usbipd -and (Test-Path -LiteralPath $usbipd)) {{
    $guids = @()
    if ($env:NSBU_GUID) {{ $guids += $env:NSBU_GUID }}
    $st = Get-State
    if ($st) {{ foreach ($d in $st.Devices) {{ if (Test-Ours $d) {{ $guids += [string]$d.PersistedGuid }} }} }}
    $guids = @($guids | Select-Object -Unique)
    foreach ($g in $guids) {{ & $usbipd unbind --guid $g 2>$null | Out-Null }}
    if ($guids.Count -eq 0 -and $env:NSBU_BUSID) {{ & $usbipd unbind --busid $env:NSBU_BUSID 2>$null | Out-Null }}
    $st = Get-State
    if ($null -eq $st) {{ "BINDING`t-1" }} else {{ "BINDING`t$(@($st.Devices | Where-Object {{ Test-Ours $_ }}).Count)" }}
}}
if (-not (Get-VM -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -like 'nsbu-sbx-*' }})) {{
    Stop-Service -Name usbipd -Force -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName {rule} -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName {isolation} -ErrorAction SilentlyContinue
    Remove-VMSwitch -Name {switch} -Force -ErrorAction SilentlyContinue
}}
"down"
"#,
        rule = q(FIREWALL_RULE),
        isolation = q(ISOLATION_RULE),
        switch = q(SWITCH),
    )
}

fn down_env(vm: &str, instance: &str, guid: &str, busid: &str) -> Vec<(&'static str, String)> {
    vec![
        ("NSBU_USBIPD", usbipd().to_string_lossy().to_string()),
        ("NSBU_VM", vm.to_string()),
        ("NSBU_INSTANCE", instance.to_string()),
        ("NSBU_GUID", guid.to_string()),
        ("NSBU_BUSID", busid.to_string()),
    ]
}

// ---------------------------------------------------------------- one run

fn record_path(instance: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in instance.to_uppercase().bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!(r"{RECORD}\{h:016x}")
}

/// The stub devnode usbipd's capture makes of *this* device: hardware ID 80EE:CAFE, on the
/// same hub port (same parent, same address) as the device the gate holds.
fn find_stub(parent: u32, address: Option<u32>) -> Option<String> {
    use windows_sys::Win32::Devices::Properties::DEVPKEY_Device_Address;
    let prefix = format!("{STUB_ID}\\");
    cfg::present_device_ids()
        .into_iter()
        .filter(|id| id.to_uppercase().starts_with(&prefix))
        .find(|id| {
            cfg::locate(id, false).is_some_and(|dn| {
                cfg::parent(dn) == Some(parent)
                    && cfg::prop_u32(dn, &DEVPKEY_Device_Address) == address
            })
        })
}

/// Lets exactly one stub instance through the gate (an instance allow, like an approval),
/// then asks Windows to install it.
fn allow_stub(stub: &str, log: Log) -> Result<(), String> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Reenumerate_DevNode;
    {
        let g = super::lock(30_000);
        if g.busy() {
            return Err("another gate change is running".into());
        }
        policy::add_allows(&[stub.to_string()])?;
        policy::sync(log);
    }
    if let Some(dn) = cfg::locate(stub, false) {
        unsafe { CM_Reenumerate_DevNode(dn, 0) };
    }
    Ok(())
}

/// Takes this run's stub instance out of AllowInstanceIDs, and the stub's hardware ID out of
/// AllowDeviceIDs (an early version put it there for every device; never again). The caller
/// holds the gate lock. True when nothing of it is left.
fn remove_stub_allow_locked(stub: Option<&str>, log: Log) -> bool {
    let mut ok = true;
    if let Some(stub) = stub {
        ok &= policy::remove_allows(&[stub.to_string()]).is_ok();
    }
    let ids_path = policy::list_path("AllowDeviceIDs");
    let ids = reg::read_list(&ids_path);
    if ids.iter().any(|i| i.eq_ignore_ascii_case(STUB_ID)) {
        let keep: Vec<String> = ids
            .into_iter()
            .filter(|i| !i.eq_ignore_ascii_case(STUB_ID))
            .collect();
        ok &= reg::write_list(&ids_path, &keep).is_ok();
    }
    policy::sync(log);
    ok
}

/// The same, taking the gate lock first (for a run's own teardown). Never without the lock:
/// a list rewritten next to another gate change could bring back what that change removed.
/// If the lock stays busy for a minute, false: the run's record stays and recover(), which
/// runs under the lock (the service's sweep within a minute), removes it.
fn remove_stub_allow(stub: Option<&str>, log: Log) -> bool {
    for _ in 0..12 {
        let g = super::lock(5_000);
        if !g.busy() {
            return remove_stub_allow_locked(stub, log);
        }
    }
    log("sandbox: gate lock busy; the stub exception is left to recover()");
    false
}

/// Eight random bytes from the system CSPRNG, as hex: names nobody can guess in advance.
fn random_tag() -> String {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut b = [0u8; 8];
    unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            b.as_mut_ptr(),
            8,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// True when some run left a record (the service's minute sweep calls `recover` only then).
pub fn has_records() -> bool {
    reg::open(RECORD, false).is_some_and(|k| !k.subkeys().is_empty())
}

/// Repairs runs that were interrupted (crash, power loss): their VM, overlay, binding, rules,
/// switch and gate exception are removed. Runs whose helper is still alive are left alone.
/// The caller holds the gate lock.
pub fn recover(log: Log) {
    // Defender scan folders a crashed capture left behind (a live scan takes minutes at most).
    {
        let base = dir();
        for e in std::fs::read_dir(&base).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age.as_secs() > 1800);
            if old && (name.starts_with("scan-") || name.ends_with(".part")) {
                let p = e.path();
                let _ = std::fs::remove_dir_all(&p).or_else(|_| std::fs::remove_file(&p));
            }
        }
    }
    let legacy = reg::read_list(&policy::list_path("AllowDeviceIDs"))
        .iter()
        .any(|i| i.eq_ignore_ascii_case(STUB_ID));
    let keys = reg::open(RECORD, false)
        .map(|root| root.subkeys())
        .unwrap_or_default();
    let mut cleaned_legacy = false;
    for k in keys {
        let path = format!(r"{RECORD}\{k}");
        let Some(r) = reg::open(&path, false) else {
            continue;
        };
        let start = r.sz("PidStart").and_then(|s| s.parse::<u64>().ok());
        if let (Some(pid), Some(start)) = (r.dword("Pid"), start) {
            if process_start(pid) == Some(start) {
                continue;
            }
        }
        let vm = r.sz("Vm").unwrap_or_default();
        let instance = r.sz("Instance").unwrap_or_default();
        let busid = r.sz("BusId").unwrap_or_default();
        let guid = r.sz("Guid").unwrap_or_default();
        let stub = r.sz("Stub");
        let overlay = r.sz("Overlay");
        let tries = r.dword("Tries").unwrap_or(0) + 1;
        drop(r);
        log(&format!("sandbox run was interrupted: removing {vm}"));
        let down = ps(
            &down_script(),
            &down_env(&vm, &instance, &guid, &busid),
            DOWN_TIMEOUT,
        );
        if let Some(o) = overlay.filter(|o| o.contains("nsbu-overlay-")) {
            let _ = std::fs::remove_file(o);
        }
        let unbound = binding_gone(&down);
        if !unbound {
            if let Ok(rk) = reg::create(&path) {
                let _ = rk.set_dword("Tries", tries);
                rk.flush();
            }
        }
        // The record goes only once its exception and its binding are gone, so a failure is
        // retried next time (a binding that will not go is given up after a few tries).
        if remove_stub_allow_locked(stub.as_deref(), log) {
            cleaned_legacy = true;
            if unbound || tries >= MAX_TRIES {
                if !unbound {
                    log(&format!(
                        "sandbox: could not remove usbipd's binding of {instance} after {tries} tries; remove it with `usbipd unbind --all`"
                    ));
                }
                reg::delete_tree(&path);
            }
        }
    }
    if legacy && !cleaned_legacy {
        remove_stub_allow_locked(None, log);
    }
}

/// Hands a device the gate holds to a fresh sandbox VM and streams what it does until
/// `stop` is set (the app closed our stdin) or the device is gone; then removes everything.
pub fn session(
    instance: &str,
    fingerprint: &str,
    out: &Out,
    stop: &AtomicBool,
    log: Log,
) -> Result<String, String> {
    use windows_sys::Win32::Devices::Properties::DEVPKEY_Device_Address;
    if policy::phase() != policy::Phase::On {
        return Err("the gate must be on".into());
    }
    if let Some(m) = missing() {
        return Err(format!("the sandbox is not set up: {m}"));
    }
    policy::validate_root(instance)?;
    let vid_pid = vid_pid_of(instance).ok_or("refused: the instance id names no VID/PID")?;
    let dn = cfg::locate(instance, false).ok_or("the device is not plugged in")?;
    if cfg::is_hub(dn, instance) {
        return Err("refused: a hub".into());
    }
    let r = crate::device::inspect(instance, &crate::device::risk::Behaviour::default());
    if super::fingerprint(&r) != fingerprint {
        return Err("refused: the device changed since it was shown".into());
    }
    let held_parent = cfg::parent(dn).ok_or("the device has no parent hub")?;
    let held_address = cfg::prop_u32(dn, &DEVPKEY_Device_Address);
    // What goes into the VM is checked before anything is made.
    out.line("STATUS", "sandbox: checking the Alpine ISO and the agent");
    let agent = verify_installed()?;
    // Separate random names for the VM (and its overlay) and for its serial pipe.
    let tag = random_tag();
    let vm = format!("nsbu-sbx-{tag}");
    let pipe = format!(r"\\.\pipe\nsbu-sbx-{}", random_tag());
    // In the admin-only sandbox folder, under a name nobody can guess, never over a file
    // that is already there.
    let overlay = secure_dir()?.join(format!("nsbu-overlay-{tag}.iso"));

    // The record first (readable by administrators only): whatever happens next, recover()
    // can undo it.
    let rec_path = record_path(instance);
    let rec = reg::create(&rec_path).map_err(|e| format!("record: error {e}"))?;
    let _ = rec.set_sz("Instance", instance);
    let _ = rec.set_sz("Vm", &vm);
    let _ = rec.set_sz("Overlay", &overlay.to_string_lossy());
    let _ = rec.set_dword("Pid", std::process::id());
    let _ = rec.set_sz(
        "PidStart",
        &process_start(std::process::id())
            .map(|t| t.to_string())
            .unwrap_or_default(),
    );
    rec.flush();

    let made = (|| -> Result<(), String> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&overlay)
            .map_err(|e| format!("overlay: {e}"))?;
        f.write_all(&overlay_iso(&agent))
            .map_err(|e| format!("overlay: {e}"))
    })();
    if let Err(e) = made {
        let _ = std::fs::remove_file(&overlay);
        reg::delete_tree(&rec_path);
        return Err(e);
    }

    let usbipd_env = ("NSBU_USBIPD", usbipd().to_string_lossy().to_string());
    let result = (|| -> Result<String, String> {
        out.line("STATUS", "sandbox: checking what usbipd-win shares");
        let state = ps(PROBE_SCRIPT, &[usbipd_env.clone()], PROBE_TIMEOUT)?;
        let devs = parse_state(&state);
        // Whatever usbipd shares is exported to the VM: nothing but this device may be.
        let others = others_shared(&devs, instance);
        if !others.is_empty() {
            let list: Vec<String> = others
                .iter()
                .map(|d| format!("bus {} ({})", d.busid, d.instance))
                .collect();
            return Err(format!(
                "refused: usbipd-win already shares {} (the VM would see it); unshare it with `usbipd unbind --busid <bus>`, or wait for the other sandbox run to end",
                list.join(", ")
            ));
        }
        let me = devs
            .iter()
            .find(|d| d.instance.eq_ignore_ascii_case(instance) && !d.busid.is_empty())
            .ok_or("usbipd does not see the device")?;
        if !valid_busid(&me.busid) {
            return Err(format!("usbipd reported an odd bus id {:?}", me.busid));
        }
        let busid = me.busid.clone();
        // Recorded before binding: a crash from here on is undone by the instance and bus id.
        let _ = rec.set_sz("BusId", &busid);
        rec.flush();
        let bound = ps(
            BIND_SCRIPT,
            &[
                usbipd_env.clone(),
                ("NSBU_BUSID", busid.clone()),
                ("NSBU_INSTANCE", instance.to_string()),
            ],
            BIND_TIMEOUT,
        )?;
        let (bound_instance, guid) = parse_bound(&bound).unwrap_or_default();
        if !guid.is_empty() {
            let _ = rec.set_sz("Guid", &guid);
            rec.flush();
        }
        if !bound_instance.eq_ignore_ascii_case(instance) {
            return Err(format!(
                "refused: bus {busid} now holds {bound_instance:?}, not the device that was checked"
            ));
        }
        out.line(
            "STATUS",
            "sandbox: creating the host-only network and the VM",
        );
        let up = ps(
            &up_script(),
            &[
                ("NSBU_VM", vm.clone()),
                (
                    "NSBU_ISO",
                    dir().join(ISO_NAME).to_string_lossy().to_string(),
                ),
                ("NSBU_OVERLAY", overlay.to_string_lossy().to_string()),
                ("NSBU_PIPE", pipe.clone()),
            ],
            UP_TIMEOUT,
        )?;
        for l in up.lines().map(|l| l.trim_end_matches('\r')) {
            if let Some(w) = l.strip_prefix("WARN\t") {
                log(&format!("sandbox: {w}"));
                out.line("STATUS", &format!("sandbox: host network hardening: {w}"));
            } else if let Some(a) = l.strip_prefix("ACL\t") {
                if a != "extended" {
                    log(&format!("sandbox: port ACLs by address only: {a}"));
                    out.line(
                        "STATUS",
                        "sandbox: the VM's switch port allows any traffic to and from the host's address (extended port ACLs are not available)",
                    );
                }
            }
        }
        out.line(
            "STATUS",
            &format!("sandbox: {vm} is booting; the device is shared as bus {busid}"),
        );
        // The stub usbipd makes of this device appears once the VM attaches it: exactly that
        // instance (found by its hub port) is let through the gate, nothing else.
        let mut on_attach = || -> Option<String> {
            let t0 = crate::win::tick_ms();
            while crate::win::tick_ms() - t0 < 15_000 {
                if let Some(stub) = find_stub(held_parent, held_address) {
                    let _ = rec.set_sz("Stub", &stub);
                    rec.flush();
                    let mut quiet = |_: &str| {};
                    return allow_stub(&stub, &mut quiet).ok().map(|_| stub);
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            None
        };
        relay(&pipe, &busid, &vid_pid, out, stop, &mut on_attach)
    })();

    out.line(
        "STATUS",
        "sandbox: removing the VM, the network and the exception",
    );
    let (busid, guid, stub) = reg::open(&rec_path, false)
        .map(|k| (k.sz("BusId"), k.sz("Guid"), k.sz("Stub")))
        .unwrap_or((None, None, None));
    let down = ps(
        &down_script(),
        &down_env(
            &vm,
            instance,
            guid.as_deref().unwrap_or(""),
            busid.as_deref().unwrap_or(""),
        ),
        DOWN_TIMEOUT,
    );
    let _ = std::fs::remove_file(&overlay);
    let unbound = binding_gone(&down);
    if !unbound {
        out.line(
            "STATUS",
            "sandbox: usbipd's binding is not removed yet; the service retries within a minute",
        );
    }
    // The record goes only once the exception and the binding are gone; otherwise recover()
    // (the service's sweep, since this helper's PID is gone by then) retries it.
    if (stub.is_none() || remove_stub_allow(stub.as_deref(), log)) && unbound {
        reg::delete_tree(&rec_path);
    }
    match (result, down) {
        (Ok(m), Ok(_)) => Ok(format!("{m}; the sandbox is gone")),
        (Ok(m), Err(e)) => Ok(format!("{m}; cleanup reported: {e}")),
        (Err(e), _) => Err(e),
    }
}

// ---------------------------------------------------------------- the serial pipe

/// What the VM may say: observations of the device, plus the agent's own HEARTBEAT and FINAL
/// (consumed here, never forwarded) and KEYS (a batch of keys, forwarded one KEY at a time).
/// It can never end the run (DONE) or speak as the helper: its STATUS lines are marked as its
/// own, its ERRORs become notes.
const FROM_VM: [&str; 22] = [
    "VMETA",
    "GAP",
    "RAW",
    "PCAPEND",
    "KEY",
    "KEYS",
    "MOUSE",
    "PKT",
    "DISK",
    "VOL",
    "FILE",
    "NOTE",
    "INCOMPLETE",
    "NET",
    "SERIAL",
    "KMSG",
    "ATTACHED",
    "STATUS",
    "ERROR",
    "DETACHED",
    "HEARTBEAT",
    "FINAL",
];

/// The agent names network signals its own way; the app's verdict reads these names.
fn net_flags_to_app(text: &str) -> String {
    let mut f: Vec<&str> = text.splitn(3, '\t').collect();
    let flags = f.pop().unwrap_or("");
    if f.len() < 2 {
        return text.to_string();
    }
    let mapped: Vec<&str> = flags
        .split(',')
        .filter(|x| !x.is_empty())
        .map(|x| match x {
            "dhcp-server" => "dhcp-offer",
            "router" => "default-route",
            "ipv6-ra" => "rogue-ra",
            other => other,
        })
        .collect();
    format!("{}\t{}\t{}", f[0], f[1], mapped.join(","))
}

/// A NT VIRTUAL MACHINE\<VM id> account: what Hyper-V's worker for a VM runs as.
fn is_vm_account(sid: &str) -> bool {
    sid.len() > "S-1-5-83-1-".len() && sid.to_ascii_uppercase().starts_with("S-1-5-83-1-")
}

/// Who may serve a VM's serial pipe: Hyper-V's worker (System32\vmwp.exe) running as a VM
/// account. The account comes from the process token when it can be read; otherwise from the
/// pipe's owner, which its creator can't choose (a VM account, or SYSTEM). A medium-integrity
/// process can create the pipe first, and can even start vmwp.exe and put code into it, but
/// it can't run as either of those accounts.
fn vm_worker_ok(
    image: &str,
    expected_image: &Path,
    token_user: Option<&str>,
    pipe_owner: Option<&str>,
) -> Result<(), String> {
    if !image.eq_ignore_ascii_case(&expected_image.to_string_lossy()) {
        return Err(format!(
            "the VM's serial pipe is served by {image:?}, not Hyper-V's worker"
        ));
    }
    match (token_user, pipe_owner) {
        (Some(u), _) if is_vm_account(u) => Ok(()),
        (Some(u), _) => Err(format!(
            "the VM's serial pipe is served by vmwp.exe running as {u}, not as a VM"
        )),
        (None, Some(o)) if is_vm_account(o) || o.eq_ignore_ascii_case("S-1-5-18") => Ok(()),
        (None, Some(o)) => Err(format!(
            "the VM's serial pipe belongs to {o}, not to a VM's worker"
        )),
        (None, None) => Err("could not tell who serves the VM's serial pipe".into()),
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetNamedPipeServerProcessId(
        pipe: windows_sys::Win32::Foundation::HANDLE,
        pid: *mut u32,
    ) -> i32;
}

fn sid_string(sid: windows_sys::Win32::Security::PSID) -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    if sid.is_null() {
        return None;
    }
    let mut s: windows_sys::core::PWSTR = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 || s.is_null() {
        return None;
    }
    let r = unsafe { crate::win::from_wide_ptr(s, 256) };
    unsafe { LocalFree(s as _) };
    Some(r)
}

/// The user SID of a process's token, if we may read it.
fn token_user(process: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    let mut tok = std::ptr::null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut tok) } == 0 {
        return None;
    }
    let tok = crate::win::Handle(tok);
    let mut buf = vec![0u64; 64]; // 512 bytes, aligned for TOKEN_USER
    let mut len = 0u32;
    if unsafe {
        GetTokenInformation(
            tok.0,
            TokenUser,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            (buf.len() * 8) as u32,
            &mut len,
        )
    } == 0
    {
        return None;
    }
    let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    sid_string(tu.User.Sid)
}

/// The owner SID of the pipe our handle is connected to.
fn pipe_owner(h: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
    let mut owner = std::ptr::null_mut();
    let mut sd = std::ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            h,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    let r = (rc == 0).then(|| sid_string(owner)).flatten();
    if !sd.is_null() {
        unsafe { LocalFree(sd as _) };
    }
    r
}

/// Proves the other end of the pipe is Hyper-V's worker for a VM (see [`vm_worker_ok`]).
fn verify_pipe_server(f: &std::fs::File) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    let h = f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let mut pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(h, &mut pid) } == 0 || pid == 0 {
        return Err("could not tell which process serves the VM's serial pipe".into());
    }
    // Held open while we check: its PID can't be reused by another process meanwhile.
    let ph = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if ph.is_null() {
        return Err(format!(
            "could not open the process (pid {pid}) serving the VM's serial pipe"
        ));
    }
    let ph = crate::win::Handle(ph);
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(ph.0, 0, buf.as_mut_ptr(), &mut len) } == 0 {
        return Err(format!(
            "could not read the image of the process (pid {pid}) serving the VM's serial pipe"
        ));
    }
    let image = String::from_utf16_lossy(&buf[..len as usize]);
    let user = token_user(ph.0);
    let owner = if user.is_none() { pipe_owner(h) } else { None };
    vm_worker_ok(
        &image,
        &crate::win::system32().join("vmwp.exe"),
        user.as_deref(),
        owner.as_deref(),
    )
}

/// Opens the VM's serial pipe as a client that can't be impersonated beyond identification
/// (a pipe server never gets to act with our elevated token).
fn open_pipe(pipe: &str) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(pipe)
}

// ---------------------------------------------------------------- end-of-run proof

/// What the relay saw of the agent, to prove (or not) that the app got the whole run: the
/// agent sends HEARTBEAT every 2 s and, when told to stop, FINAL with the number of lines it
/// wrote after its "ready" line. The run is complete only when FINAL (or PCAPEND, an older
/// agent's end marker) arrived, the counts match, no line was cut, and the agent was never
/// silent for more than 6 s.
#[derive(Default, Debug)]
struct Proof {
    ready: bool,
    /// Lines from the agent after "ready" and before FINAL.
    counted: u64,
    final_count: Option<u64>,
    pcapend: bool,
    first_hb: bool,
    last_hb: u64,
    max_gap: u64,
    gap_reported: bool,
    truncated: u64,
}

impl Proof {
    /// One line from the agent (`at`: when it was received, in ms).
    fn on_line(&mut self, kind: &str, text: &str, at: u64, truncated: bool) {
        if truncated {
            self.truncated += 1;
        }
        if self.final_count.is_some() {
            return;
        }
        match kind {
            "STATUS" if text == "ready" && !self.ready => {
                self.ready = true;
                self.counted = 0;
                return;
            }
            "FINAL" => {
                self.final_count = Some(
                    text.split('\t')
                        .next()
                        .and_then(|n| n.trim().parse().ok())
                        .unwrap_or(u64::MAX),
                );
                return;
            }
            "PCAPEND" => self.pcapend = true,
            "HEARTBEAT" => {
                if self.first_hb {
                    self.max_gap = self.max_gap.max(at.saturating_sub(self.last_hb));
                }
                self.first_hb = true;
                self.last_hb = at;
            }
            _ => {}
        }
        if self.ready {
            self.counted += 1;
        }
    }

    /// Once, when the agent has been silent too long (checked while no line is waiting).
    fn silence(&mut self, now: u64) -> Option<String> {
        if !self.first_hb || self.gap_reported || self.final_count.is_some() {
            return None;
        }
        let gap = now.saturating_sub(self.last_hb);
        self.max_gap = self.max_gap.max(gap);
        (gap > HEARTBEAT_GAP_MS).then(|| {
            self.gap_reported = true;
            format!(
                "sandbox: the VM's agent has been silent for {} s: what the device did meanwhile may be missing",
                gap / 1000
            )
        })
    }

    /// Why the run can't be called complete; empty when it can.
    fn verdict(&self) -> Vec<String> {
        let mut v = Vec::new();
        if !self.ready {
            v.push("the VM's agent never reported ready".to_string());
        }
        match self.final_count {
            None if !self.pcapend => v.push(
                "the VM did not confirm the end of the run: anything after the last line received is missing".into(),
            ),
            Some(n) if self.ready && n != self.counted => v.push(format!(
                "{} line(s) from the VM were lost on the way (the agent wrote {n}, {} arrived)",
                n.abs_diff(self.counted),
                self.counted
            )),
            _ => {}
        }
        if !self.first_hb {
            v.push("the VM's agent sent no heartbeat".into());
        } else if self.max_gap > HEARTBEAT_GAP_MS && !self.gap_reported {
            v.push(format!(
                "the VM's agent was silent for {} s during the run",
                self.max_gap / 1000
            ));
        }
        if self.truncated > 0 {
            v.push(format!(
                "{} over-long line(s) from the VM were cut and dropped",
                self.truncated
            ));
        }
        v
    }
}

/// Connects to the VM's serial pipe (after proving who serves it) and passes the agent's
/// lines through as capture lines. Tells the agent which device to attach once it is ready,
/// and to stop when we are told to; says INCOMPLETE when it can't prove it saw the whole run.
fn relay(
    pipe: &str,
    busid: &str,
    vid_pid: &str,
    out: &Out,
    stop: &AtomicBool,
    on_attach: &mut dyn FnMut() -> Option<String>,
) -> Result<String, String> {
    let t0 = crate::win::tick_ms();
    let file = loop {
        match open_pipe(pipe) {
            Ok(f) => break f,
            Err(_) if crate::win::tick_ms() - t0 < 30_000 && !stop.load(Ordering::Acquire) => {
                std::thread::sleep(Duration::from_millis(250))
            }
            Err(e) => return Err(format!("the VM's serial port did not open: {e}")),
        }
    };
    verify_pipe_server(&file).map_err(|e| format!("refused: {e}"))?;
    let mut writer = file.try_clone().map_err(|e| e.to_string())?;
    let (tx, rx) = std::sync::mpsc::channel::<(u64, String, bool)>();
    std::thread::spawn(move || {
        let mut r = std::io::BufReader::new(file);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            // A line is capped: a guest can't make us buffer without end.
            match std::io::Read::take(&mut r, 64 * 1024).read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let cut = buf.last() != Some(&b'\n');
                    let l = String::from_utf8_lossy(&buf)
                        .trim_end_matches(['\r', '\n'])
                        .to_string();
                    if tx.send((crate::win::tick_ms(), l, cut)).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut attached = false;
    let mut stopping_since: Option<u64> = None;
    let mut seen = 0u64;
    let mut proof = Proof::default();
    loop {
        if stop.load(Ordering::Acquire) && stopping_since.is_none() {
            let _ = writer.write_all(b"STOP\n");
            stopping_since = Some(crate::win::tick_ms());
        }
        if stopping_since.is_some_and(|t| crate::win::tick_ms() - t > 10_000) {
            break;
        }
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok((at, l, cut)) => {
                // Only the agent's lines (the console and boot noise are dropped).
                let Some(rest) = l.strip_prefix("NSBU\t") else {
                    continue;
                };
                let (kind, text) = rest.split_once('\t').unwrap_or((rest, ""));
                proof.on_line(kind, text, at, cut);
                if cut || !FROM_VM.contains(&kind) {
                    continue;
                }
                seen += 1;
                match kind {
                    "HEARTBEAT" => {}
                    // The end of the run, when we asked for it (an early one ends nothing).
                    "FINAL" => {
                        if stopping_since.is_some() {
                            break;
                        }
                    }
                    "STATUS" if text == "ready" && !attached => {
                        attached = true;
                        let _ = writer.write_all(format!("ATTACH {busid} {vid_pid}\n").as_bytes());
                        out.line("STATUS", "sandbox: the VM is up, attaching the device");
                        match on_attach() {
                            Some(stub) => out.line(
                                "STATUS",
                                &format!("sandbox: let {stub} through the gate"),
                            ),
                            None => out.line(
                                "STATUS",
                                "sandbox: usbipd's stub did not appear (is the device still there?)",
                            ),
                        }
                    }
                    "STATUS" => out.line("STATUS", &format!("VM: {text}")),
                    "ERROR" => out.line("NOTE", &format!("VM error: {text}")),
                    "KEYS" => {
                        for k in text.split('\t').filter(|k| !k.is_empty()).take(4096) {
                            out.line("KEY", k);
                        }
                    }
                    "DETACHED" => {
                        out.line("STATUS", "sandbox: the device was detached in the VM");
                        // FINAL follows at once; wait at most a few seconds for it.
                        // Only ever earlier: the guest can't push the 10 s cap from STOP back.
                        if let Some(t) = stopping_since.as_mut() {
                            *t = (*t).min(crate::win::tick_ms().saturating_sub(7_000));
                        }
                    }
                    "PCAPEND" => {
                        if stopping_since.is_some() {
                            break;
                        }
                    }
                    "NET" => out.raw("NET", &net_flags_to_app(text)),
                    _ => out.raw(kind, text),
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if let Some(m) = proof.silence(crate::win::tick_ms()) {
                    out.line("INCOMPLETE", &m);
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let why = proof.verdict();
    for w in &why {
        out.line("INCOMPLETE", &format!("sandbox: {w}"));
    }
    Ok(format!(
        "sandbox run ended ({seen} lines from the VM{})",
        if why.is_empty() && !proof.gap_reported {
            ", all accounted for"
        } else {
            "; the record is incomplete"
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_and_gzip() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let g = gzip_stored(b"hello");
        assert_eq!(&g[..3], &[0x1f, 0x8b, 8]);
        assert_eq!(g[10], 1, "one final stored block");
        assert_eq!(&g[11..15], &[5, 0, 0xFA, 0xFF]);
        assert_eq!(&g[15..20], b"hello");
        let big = vec![7u8; 70_000];
        let g = gzip_stored(&big);
        assert_eq!(g.len(), 10 + 5 + 65_535 + 5 + (70_000 - 65_535) + 8);
    }

    #[test]
    fn tar_header_checksum() {
        let t = tar(&[
            TarEntry::File("etc/hostname", 0o644, b"x\n"),
            TarEntry::Link("a", "/b"),
        ]);
        assert_eq!(t.len(), 512 + 512 + 512 + 1024);
        let h = &t[..512];
        let mut copy = h.to_vec();
        copy[148..156].copy_from_slice(b"        ");
        let sum: u32 = copy.iter().map(|&b| b as u32).sum();
        let stored = u32::from_str_radix(std::str::from_utf8(&h[148..154]).unwrap(), 8).unwrap();
        assert_eq!(sum, stored);
        assert_eq!(&h[257..262], b"ustar");
        assert_eq!(t[1024 + 156], b'2');
    }

    #[test]
    fn overlay_iso_has_the_file() {
        let img = overlay_iso(b"\x7fELF fake agent");
        assert_eq!(img.len() % 2048, 0);
        assert_eq!(&img[16 * 2048 + 1..16 * 2048 + 6], b"CD001");
        let root = &img[20 * 2048..21 * 2048];
        let name = b"NSBU.APKOVL.TAR.GZ;1";
        assert!(root.windows(name.len()).any(|w| w == name));
        assert_eq!(&img[21 * 2048..21 * 2048 + 2], &[0x1f, 0x8b]);
        // Stored gzip: the tar is readable inside it. No getty anywhere, root locked.
        let body = &img[21 * 2048..];
        let has = |needle: &[u8]| body.windows(needle.len()).any(|w| w == needle);
        assert!(has(b"etc/inittab"));
        assert!(!has(b"getty"));
        assert!(has(b"root:*:"));
        assert!(has(b"kernel.sysrq = 0"));
        // Our mdev.conf replaces Alpine's: no persistent-storage helper, no blkid.
        assert!(has(b"etc/mdev.conf"));
        assert!(!has(b"persistent-storage"));
        assert!(!has(b"blkid"));
        // The guest's stack: no IPv6, no redirects; no hv_sock module.
        assert!(has(b"net.ipv6.conf.all.disable_ipv6 = 1"));
        assert!(has(b"net.ipv4.conf.all.send_redirects = 0"));
        assert!(!has(b"hv_sock"));
    }

    #[test]
    fn mdev_conf_runs_nothing_on_block_devices() {
        let rules: Vec<&str> = MDEV_CONF
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .collect();
        // Only the module-loading rule runs a command, with the alias quoted.
        assert_eq!(
            rules[0],
            "$MODALIAS=.*\troot:root 0600 @modprobe -q -b \"$MODALIAS\""
        );
        // Every other rule is a name, an owner and a mode: no command (@ $ *), no rename or
        // link (= >), nothing per subsystem.
        for r in &rules[1..] {
            let f: Vec<&str> = r.split_whitespace().collect();
            assert_eq!(f.len(), 3, "{r}");
            assert!(
                !f[0].contains('=') && !f[0].starts_with('$') && !f[0].starts_with('@'),
                "{r}"
            );
        }
        assert_eq!(*rules.last().unwrap(), ".*\troot:root 0600");
    }

    #[test]
    fn base64_matches() {
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
    }

    #[test]
    fn single_quotes_of_every_kind_are_doubled() {
        assert_eq!(q("a'b"), "'a''b'");
        assert_eq!(
            q("x\u{2018}y\u{2019}z"),
            "'x\u{2018}\u{2018}y\u{2019}\u{2019}z'"
        );
        assert_eq!(q("\u{201A}\u{201B}"), "'\u{201A}\u{201A}\u{201B}\u{201B}'");
        assert_eq!(q("plain"), "'plain'");
    }

    #[test]
    fn usbipd_state_and_names() {
        let t = "DEV\t1-4\tUSB\\VID_0483&PID_5740\\ABC\t\t\r\n\
DEV\t2-1\tUSB\\VID_046D&PID_C52B\\5&1\t3c1a0d6e-0000-0000-0000-000000000001\t\n\
DEV\t\tUSB\\VID_1050&PID_0407\\X\t5f00-guid\t\n\
DEV\t3-2\tUSB\\VID_DEAD&PID_BEEF\\Y\t\t192.168.250.2\n\
END\n";
        let d = parse_state(t);
        assert_eq!(d.len(), 4);
        assert_eq!(d[0].busid, "1-4");
        assert_eq!(d[0].instance, r"USB\VID_0483&PID_5740\ABC");
        assert!(!d[0].shared_now());
        assert!(d[1].shared_now());
        assert!(
            !d[2].shared_now(),
            "bound but not plugged in: not exported now"
        );
        assert!(d[3].shared_now(), "attached to a client");
        let o = others_shared(&d, r"usb\vid_0483&pid_5740\abc");
        assert_eq!(o.len(), 2);
        assert!(
            others_shared(&d, r"USB\VID_046D&PID_C52B\5&1")
                .iter()
                .all(|x| x.busid != "2-1")
        );
        assert!(valid_busid("1-4") && valid_busid("2-10") && valid_busid("1-1.3"));
        assert!(
            !valid_busid("")
                && !valid_busid("1 4")
                && !valid_busid("--")
                && !valid_busid(&"1".repeat(40))
        );
        assert_eq!(
            vid_pid_of(r"USB\VID_0483&PID_5740\ABC").as_deref(),
            Some("0483:5740")
        );
        assert_eq!(
            vid_pid_of(r"usb\vid_046d&pid_c52b\5&1").as_deref(),
            Some("046d:c52b")
        );
        assert_eq!(vid_pid_of(r"USB\ROOT_HUB30\4&1"), None);
        assert_eq!(vid_pid_of(r"USB\VID_04&PID_1\x"), None);
        assert_eq!(
            parse_bound("noise\r\nBOUND\tUSB\\VID_0483&PID_5740\\ABC\tabcd-ef\r\n"),
            Some((r"USB\VID_0483&PID_5740\ABC".into(), "abcd-ef".into()))
        );
        assert_eq!(
            parse_bound("BOUND\t\t"),
            Some((String::new(), String::new()))
        );
        assert!(binding_gone(&Ok("BINDING\t0\ndown".into())));
        assert!(binding_gone(&Ok("down".into())), "no usbipd: nothing bound");
        assert!(!binding_gone(&Ok("BINDING\t1\ndown".into())));
        assert!(!binding_gone(&Ok("BINDING\t-1\ndown".into())));
        assert!(!binding_gone(&Err("timed out".into())));
    }

    #[test]
    fn agent_must_be_an_x86_64_elf() {
        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[18] = 0x3E;
        assert!(check_elf(&elf).is_ok());
        let mut arm = elf.clone();
        arm[18] = 0xB7;
        assert!(check_elf(&arm).is_err());
        assert!(check_elf(b"MZ\x90\x00").is_err());
        assert!(check_elf(&elf[..32]).is_err());
    }

    #[test]
    fn sha256_streams() {
        assert_eq!(
            sha256_reader(&b"abc"[..]).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let big = vec![0x61u8; 3 << 20];
        let a = sha256_reader(&big[..]).unwrap();
        assert_eq!(a.len(), 64);
        assert_eq!(Some(a), crate::device::usb::sha256_hex(&big));
    }

    #[test]
    fn files_are_copied_capped() {
        let d = std::env::temp_dir().join(format!("nsbu-sbx-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let src = d.join("src.bin");
        std::fs::write(&src, vec![1u8; 5000]).unwrap();
        let dst = d.join("dst.bin");
        copy_in(&src, &dst, 5000).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap().len(), 5000);
        // Never over an existing file.
        assert!(copy_in(&src, &dst, 5000).is_err());
        let dst2 = d.join("dst2.bin");
        assert!(copy_in(&src, &dst2, 4999).is_err());
        assert!(!dst2.exists(), "a refused copy leaves nothing");
        assert!(read_capped(&src, 4999).is_err());
        assert_eq!(read_capped(&src, 5000).unwrap().len(), 5000);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn pipe_server_must_be_a_vm_worker() {
        let vmwp = Path::new(r"C:\WINDOWS\system32\vmwp.exe");
        let img = r"C:\Windows\System32\vmwp.exe";
        let vm = "S-1-5-83-1-1234-5678-9012-3456";
        assert!(vm_worker_ok(img, vmwp, Some(vm), None).is_ok());
        // Someone's own copy of vmwp.exe, or code put into one they started: their account.
        assert!(vm_worker_ok(img, vmwp, Some("S-1-5-21-1-2-3-1001"), Some(vm)).is_err());
        assert!(vm_worker_ok(r"C:\Users\x\vmwp.exe", vmwp, Some(vm), None).is_err());
        assert!(vm_worker_ok(r"C:\Windows\System32\cmd.exe", vmwp, Some(vm), None).is_err());
        // Token unreadable: the pipe's owner decides.
        assert!(vm_worker_ok(img, vmwp, None, Some(vm)).is_ok());
        assert!(vm_worker_ok(img, vmwp, None, Some("S-1-5-18")).is_ok());
        assert!(vm_worker_ok(img, vmwp, None, Some("S-1-5-21-1-2-3-1001")).is_err());
        assert!(vm_worker_ok(img, vmwp, None, None).is_err());
        assert!(!is_vm_account("S-1-5-83-1-") && !is_vm_account("S-1-5-83-0"));
    }

    fn feed(p: &mut Proof, lines: &[(&str, &str, u64)]) {
        for (k, t, at) in lines {
            p.on_line(k, t, *at, false);
        }
    }

    #[test]
    fn a_whole_run_is_proven() {
        let mut p = Proof::default();
        feed(
            &mut p,
            &[
                ("HEARTBEAT", "1", 1_000),
                ("STATUS", "agent starting", 1_100),
                ("STATUS", "ready", 2_000),
                ("HEARTBEAT", "2", 3_000),
                ("ATTACHED", "1-4\t0483:5740\thigh\t0", 3_100),
                ("KEY", "a", 3_200),
                ("HEARTBEAT", "3", 5_000),
                ("DETACHED", "", 5_500),
                ("FINAL", "5", 5_600),
                ("PCAP", "AAAA", 5_700),
            ],
        );
        assert_eq!(p.silence(6_000), None);
        assert!(p.verdict().is_empty(), "{:?}", p.verdict());
    }

    #[test]
    fn lost_lines_silence_and_no_end_are_incomplete() {
        // The agent wrote 5 lines after ready, 4 arrived.
        let mut p = Proof::default();
        feed(
            &mut p,
            &[
                ("STATUS", "ready", 0),
                ("HEARTBEAT", "1", 1_000),
                ("KEY", "a", 1_500),
                ("HEARTBEAT", "2", 3_000),
                ("HEARTBEAT", "3", 5_000),
                ("FINAL", "5", 5_100),
            ],
        );
        assert!(
            p.verdict().iter().any(|w| w.contains("1 line(s)")),
            "{:?}",
            p.verdict()
        );
        // A heartbeat gap longer than 6 s.
        let mut p = Proof::default();
        feed(
            &mut p,
            &[
                ("STATUS", "ready", 0),
                ("HEARTBEAT", "1", 1_000),
                ("HEARTBEAT", "2", 9_000),
                ("FINAL", "2", 9_100),
            ],
        );
        assert!(
            p.verdict().iter().any(|w| w.contains("silent for 8 s")),
            "{:?}",
            p.verdict()
        );
        // The agent went quiet: reported once, live.
        let mut p = Proof::default();
        feed(&mut p, &[("STATUS", "ready", 0), ("HEARTBEAT", "1", 1_000)]);
        assert_eq!(p.silence(5_000), None);
        assert!(p.silence(7_500).unwrap().contains("silent for 6 s"));
        assert_eq!(p.silence(9_000), None);
        let v = p.verdict();
        assert!(
            v.iter().any(|w| w.contains("did not confirm the end")),
            "{v:?}"
        );
        assert!(
            !v.iter().any(|w| w.contains("silent")),
            "already said live: {v:?}"
        );
        // Nothing at all.
        let v = Proof::default().verdict();
        assert!(v.iter().any(|w| w.contains("never reported ready")));
        assert!(v.iter().any(|w| w.contains("no heartbeat")));
        // A cut line.
        let mut p = Proof::default();
        feed(&mut p, &[("STATUS", "ready", 0), ("HEARTBEAT", "1", 100)]);
        p.on_line("FILE", "x", 200, true);
        feed(&mut p, &[("FINAL", "2", 300)]);
        let v = p.verdict();
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].contains("cut"));
        // An older agent: PCAPEND ends the run, no count to check.
        let mut p = Proof::default();
        feed(
            &mut p,
            &[
                ("STATUS", "ready", 0),
                ("HEARTBEAT", "1", 100),
                ("PCAPEND", "24", 200),
            ],
        );
        assert!(p.verdict().is_empty(), "{:?}", p.verdict());
    }

    /// Every script parses (PowerShell's own parser, nothing is run), and no value from
    /// outside is inside one: they read `$env:NSBU_*`.
    #[test]
    fn scripts_parse() {
        let scripts = [
            ("setup", SETUP_SCRIPT.to_string()),
            ("probe", PROBE_SCRIPT.to_string()),
            ("bind", BIND_SCRIPT.to_string()),
            ("up", up_script()),
            ("down", down_script()),
        ];
        for (name, s) in &scripts {
            // The encoded command must fit a command line.
            assert!(
                s.encode_utf16().count() * 2 * 4 / 3 < 30_000,
                "{name} too long"
            );
        }
        // Each script reaches the parser through the environment (no command-line limit).
        let check = "$e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($env:NSBU_T, [ref]$null, [ref]$e); foreach ($x in $e) { \"$($x.Message) at line $($x.Extent.StartLineNumber)\" }; \"errors=$(@($e).Count)\"";
        for (name, s) in &scripts {
            let r = ps(check, &[("NSBU_T", s.clone())], Duration::from_secs(60)).unwrap();
            assert!(r.ends_with("errors=0"), "{name}: {r}");
        }
        // The check itself sees a broken script.
        let r = ps(
            check,
            &[("NSBU_T", "if ($x) { 'a' ".into())],
            Duration::from_secs(60),
        )
        .unwrap();
        assert!(!r.ends_with("errors=0"), "{r}");
    }

    /// The child gets values only through its environment, and a hung child is killed.
    #[test]
    fn powershell_env_and_timeout() {
        let r = ps(
            "$env:NSBU_TEST",
            &[("NSBU_TEST", "it's a \u{2019}test\u{2019}; $(whoami)".into())],
            Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(r, "it's a \u{2019}test\u{2019}; $(whoami)");
        let t = std::time::Instant::now();
        let e = ps(
            "Start-Sleep -Seconds 60; 'late'",
            &[],
            Duration::from_secs(3),
        )
        .unwrap_err();
        assert!(e.contains("timed out"), "{e}");
        assert!(t.elapsed() < Duration::from_secs(30));
        assert!(
            ps("throw 'nope'", &[], Duration::from_secs(60))
                .unwrap_err()
                .contains("nope")
        );
    }
}
