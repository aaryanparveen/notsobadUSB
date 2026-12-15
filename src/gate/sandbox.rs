//! Sandbox: a device the gate holds goes to a disposable Hyper-V VM instead of to Windows.
//!
//! usbipd-win shares it over USB/IP on a host-only virtual switch; the VM boots Alpine Linux
//! from its ISO with no writable disk, plus a second tiny ISO holding our overlay (the agent
//! and its network settings). The agent attaches the device, Linux loads the real drivers,
//! and everything it does comes back over a virtual serial port as the same lines a capture
//! sends. Nothing outlives the run: the VM, the switch, the firewall rule, the gate exception
//! and the USB/IP binding are created for it and removed afterwards (also after a crash, by
//! `recover`). What stays is what the next run needs: the Alpine ISO and the agent binary.

use super::capture::{Out, process_start};
use super::policy::Log;
use super::{policy, reg};
use crate::device::cfg;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

pub const SWITCH: &str = "nsbu-sandbox";
pub const HOST_IP: &str = "192.168.250.1";
pub const GUEST_IP: &str = "192.168.250.2";
/// usbipd-win's stub: a shared device re-enumerates under this ID while a client holds it.
pub const STUB_ID: &str = r"USB\VID_80EE&PID_CAFE";
const FIREWALL_RULE: &str = "notsobadUSB sandbox USB/IP";
pub const ISO_NAME: &str = "alpine-standard-3.25.0-x86_64.iso";
pub const ISO_SHA256: &str = "41e0182e9059c9732806a3ce648f9a39146ac30924d9bc87e187be87c052fa11";
pub const AGENT_NAME: &str = "nsbu-agent";
/// usbipd-win 5.3.0 x64 (github.com/dorssel/usbipd-win), pinned like the ISO.
pub const MSI_NAME: &str = "usbipd-win_5.3.0_x64.msi";
pub const MSI_SHA256: &str = "1c984914aec944de19b64eff232421439629699f8138e3ddc29301175bc6d938";
const RECORD: &str = r"SOFTWARE\notsobadUSB\Gate\Sandbox";
/// The admin-only folder's security: SYSTEM and Administrators full, Users read (Hyper-V's
/// worker reads the ISOs through the VM's own access entry, added when they are attached).
pub const DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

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
/// Administrators or SYSTEM, not a link).
pub fn secure_dir() -> Result<PathBuf, String> {
    let d = dir();
    crate::win::secure_dir(&d, DIR_SDDL)?;
    Ok(d)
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
    if !usbipd().is_file() {
        return Some("usbipd-win is not installed".into());
    }
    None
}

// ---------------------------------------------------------------- PowerShell

/// Runs a PowerShell script (no profile, non-interactive), passed encoded so nothing in it
/// is ever re-parsed by a shell. Returns stdout, or stderr/stdout on failure.
fn ps(script: &str) -> Result<String, String> {
    let wide: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let enc = base64(&wide);
    let exe = crate::win::system32().join(r"WindowsPowerShell\v1.0\powershell.exe");
    // Clean environment (no user PSModulePath, COR_*, DOTNET_*, PATH...), and only signed
    // modules: what loads into this elevated PowerShell is Microsoft's own.
    let out = crate::win::privileged_command(&exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "AllSigned",
            "-EncodedCommand",
            &enc,
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("powershell: {e}"))?;
    let so = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let se = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.success() {
        Ok(so)
    } else {
        Err(if se.is_empty() { so } else { se })
    }
}

/// A PowerShell single-quoted string literal.
fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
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
    let modules = "vhci-hcd\nusbip-core\nusbmon\nhv_sock\n";
    let mut e: Vec<TarEntry> = vec![
        TarEntry::Dir("etc/"),
        TarEntry::File("etc/hostname", 0o644, b"nsbu-sandbox\n"),
        TarEntry::File("etc/hosts", 0o644, b"127.0.0.1 localhost nsbu-sandbox\n"),
        TarEntry::File("etc/modules", 0o644, modules.as_bytes()),
        // Keys a device types before the agent grabs it must reach nothing: no login on any
        // console (diskless Alpine's root has no password), no Ctrl+Alt+Del, no SysRq.
        TarEntry::File(
            "etc/inittab",
            0o644,
            b"::sysinit:/sbin/openrc sysinit\n::sysinit:/sbin/openrc boot\n::wait:/sbin/openrc default\n::shutdown:/sbin/openrc shutdown\n",
        ),
        TarEntry::File("etc/shadow", 0o640, b"root:*:20000:0:::::\n"),
        TarEntry::File("etc/sysctl.conf", 0o644, b"kernel.sysrq = 0\n"),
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

/// Installs what the sandbox needs: usbipd-win (service set to manual and stopped; its
/// LAN-wide firewall rule disabled), the Alpine ISO (hash checked) and the agent, into
/// `dir()` (admins write, users read).
pub fn setup(iso: &Path, agent: &Path, msi: Option<&Path>, log: Log) -> Result<String, String> {
    let d = secure_dir()?;
    let script = format!(
        r#"
$ErrorActionPreference = 'Stop'
$d = {d}
$h = (Get-FileHash -Algorithm SHA256 -Path {iso}).Hash.ToLower()
if ($h -ne {sha}) {{ throw "Alpine ISO hash mismatch: $h" }}
Copy-Item -Force {iso} (Join-Path $d {iso_name})
Copy-Item -Force {agent} (Join-Path $d {agent_name})
$msi = {msi}
if (-not (Test-Path {usbipd})) {{
    if (-not $msi) {{ throw 'usbipd-win is not installed and no installer was given' }}
    # Copied into the admin-only folder first, then checked and installed from there: the file
    # that is checked is the file that runs. Pinned by hash, and its signature must be valid.
    $local = Join-Path $d {msi_name}
    Copy-Item -Force $msi $local
    $mh = (Get-FileHash -Algorithm SHA256 -Path $local).Hash.ToLower()
    if ($mh -ne {msi_sha}) {{ Remove-Item -Force $local; throw "usbipd-win installer hash mismatch: $mh" }}
    if ((Get-AuthenticodeSignature $local).Status -ne 'Valid') {{ Remove-Item -Force $local; throw 'usbipd-win installer signature is not valid' }}
    $p = Start-Process msiexec.exe -ArgumentList '/i', "`"$local`"", '/qn', '/norestart' -Wait -PassThru
    Remove-Item -Force $local
    if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) {{ throw "usbipd-win install failed: $($p.ExitCode)" }}
}}
Set-Service -Name usbipd -StartupType Manual
Stop-Service -Name usbipd -Force -ErrorAction SilentlyContinue
Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {{ $_.DisplayName -match 'usbipd' }} | Disable-NetFirewallRule
"ready in $d"
"#,
        d = q(&d.to_string_lossy()),
        iso = q(&iso.to_string_lossy()),
        sha = q(ISO_SHA256),
        iso_name = q(ISO_NAME),
        agent = q(&agent.to_string_lossy()),
        agent_name = q(AGENT_NAME),
        msi = msi
            .map(|m| q(&m.to_string_lossy()))
            .unwrap_or_else(|| "$null".into()),
        msi_name = q(MSI_NAME),
        msi_sha = q(MSI_SHA256),
        usbipd = q(&usbipd().to_string_lossy()),
    );
    log("sandbox setup: installing usbipd-win, the Alpine ISO and the agent");
    ps(&script)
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

/// Everything a run creates, and how to remove it. Idempotent: safe to run on a half-made
/// sandbox and after a crash.
fn down_script(vm: &str, busid: Option<&str>) -> String {
    format!(
        r#"
$ErrorActionPreference = 'Continue'
$vm = {vm}
if (Get-VM -Name $vm -ErrorAction SilentlyContinue) {{
    Stop-VM -Name $vm -TurnOff -Force -ErrorAction SilentlyContinue
    $paths = (Get-VMDvdDrive -VMName $vm -ErrorAction SilentlyContinue).Path
    Remove-VM -Name $vm -Force -ErrorAction SilentlyContinue
    foreach ($p in $paths) {{ if ($p -and $p -like '*nsbu-overlay-*') {{ Remove-Item -Force $p -ErrorAction SilentlyContinue }} }}
}}
$b = {busid}
if ($b) {{ & {usbipd} unbind --busid $b 2>$null }}
Stop-Service -Name usbipd -Force -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName {rule} -ErrorAction SilentlyContinue
if (-not (Get-VM -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -like 'nsbu-sbx-*' }})) {{
    Remove-VMSwitch -Name {switch} -Force -ErrorAction SilentlyContinue
}}
"down"
"#,
        vm = q(vm),
        busid = busid.map(q).unwrap_or_else(|| "$null".into()),
        usbipd = q(&usbipd().to_string_lossy()),
        rule = q(FIREWALL_RULE),
        switch = q(SWITCH),
    )
}

fn up_script(vm: &str, instance: &str, overlay: &Path, pipe: &str) -> String {
    format!(
        r#"
$ErrorActionPreference = 'Stop'
$vm = {vm}
Start-Service -Name usbipd
if (-not (Get-VMSwitch -Name {switch} -ErrorAction SilentlyContinue)) {{
    New-VMSwitch -Name {switch} -SwitchType Internal | Out-Null
}}
$if = Get-NetAdapter | Where-Object {{ $_.Name -eq 'vEthernet ({switch_raw})' }}
if (-not (Get-NetIPAddress -InterfaceIndex $if.ifIndex -IPAddress {host_ip} -ErrorAction SilentlyContinue)) {{
    New-NetIPAddress -InterfaceIndex $if.ifIndex -IPAddress {host_ip} -PrefixLength 24 | Out-Null
}}
if (-not (Get-NetFirewallRule -DisplayName {rule} -ErrorAction SilentlyContinue)) {{
    New-NetFirewallRule -DisplayName {rule} -Direction Inbound -Protocol TCP -LocalPort 3240 `
        -LocalAddress {host_ip} -RemoteAddress {guest_ip} -Profile Any -Action Allow | Out-Null
}}
$dev = (& {usbipd} state | ConvertFrom-Json).Devices | Where-Object {{ $_.InstanceId -eq {instance} }} | Select-Object -First 1
if (-not $dev -or -not $dev.BusId) {{ throw 'usbipd does not see the device' }}
& {usbipd} bind --force --busid $dev.BusId | Out-Null
if ($LASTEXITCODE -ne 0) {{ throw "usbipd bind failed ($LASTEXITCODE)" }}
New-VM -Name $vm -Generation 2 -MemoryStartupBytes 1GB -NoVHD -SwitchName {switch} | Out-Null
Set-VM -Name $vm -ProcessorCount 2 -StaticMemory -CheckpointType Disabled -AutomaticStopAction TurnOff -AutomaticStartAction Nothing
Set-VMFirmware -VMName $vm -EnableSecureBoot Off
Add-VMDvdDrive -VMName $vm -Path {iso}
Add-VMDvdDrive -VMName $vm -Path {overlay}
Set-VMComPort -VMName $vm -Number 2 -Path {pipe}
Set-VMFirmware -VMName $vm -FirstBootDevice (Get-VMDvdDrive -VMName $vm | Where-Object {{ $_.Path -eq {iso} }})
Start-VM -Name $vm
$dev.BusId
"#,
        vm = q(vm),
        switch = q(SWITCH),
        switch_raw = SWITCH,
        host_ip = q(HOST_IP),
        guest_ip = q(GUEST_IP),
        rule = q(FIREWALL_RULE),
        instance = q(instance),
        usbipd = q(&usbipd().to_string_lossy()),
        iso = q(&dir().join(ISO_NAME).to_string_lossy()),
        overlay = q(&overlay.to_string_lossy()),
        pipe = q(pipe),
    )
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
/// runs under the lock at the next gate operation or service start, removes it.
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

/// Repairs runs that were interrupted (crash, power loss): their VM, overlay, binding, rule,
/// switch and gate exception are removed. Runs whose helper is still alive are left alone.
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
            if name.starts_with("scan-") && old {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    // Called inside a privileged operation that already holds the gate lock: lock-free here.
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
        let busid = r.sz("BusId");
        let stub = r.sz("Stub");
        let overlay = r.sz("Overlay");
        drop(r);
        log(&format!("sandbox run was interrupted: removing {vm}"));
        let _ = ps(&down_script(&vm, busid.as_deref()));
        if let Some(o) = overlay.filter(|o| o.contains("nsbu-overlay-")) {
            let _ = std::fs::remove_file(o);
        }
        // The record goes only once its exception is gone, so a failure is retried next time.
        if remove_stub_allow_locked(stub.as_deref(), log) {
            cleaned_legacy = true;
            reg::delete_tree(&path);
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
    let tag = random_tag();
    let vm = format!("nsbu-sbx-{tag}");
    let pipe = format!(r"\\.\pipe\nsbu-sbx-{tag}");
    // In the admin-only sandbox folder, under a name nobody can guess, never over a file
    // that is already there.
    let overlay = secure_dir()?.join(format!("nsbu-overlay-{tag}.iso"));

    // The record first: whatever happens next, recover() can undo it.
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
        let agent = std::fs::read(dir().join(AGENT_NAME)).map_err(|e| format!("agent: {e}"))?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&overlay)
            .map_err(|e| format!("overlay: {e}"))?;
        f.write_all(&overlay_iso(&agent))
            .map_err(|e| format!("overlay: {e}"))
    })();
    if let Err(e) = made {
        reg::delete_tree(&rec_path);
        return Err(e);
    }

    out.line(
        "STATUS",
        "sandbox: creating the host-only network and the VM",
    );
    let result = (|| -> Result<String, String> {
        let busid = ps(&up_script(&vm, instance, &overlay, &pipe))?;
        let busid = busid.lines().last().unwrap_or("").trim().to_string();
        let _ = rec.set_sz("BusId", &busid);
        rec.flush();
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
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            None
        };
        relay(&pipe, out, stop, &mut on_attach)
    })();

    out.line(
        "STATUS",
        "sandbox: removing the VM, the network and the exception",
    );
    let (busid, stub) = reg::open(&rec_path, false)
        .map(|k| (k.sz("BusId"), k.sz("Stub")))
        .unwrap_or((None, None));
    let down = ps(&down_script(&vm, busid.as_deref()));
    let _ = std::fs::remove_file(&overlay);
    // The record goes only once the exception is gone; otherwise recover() retries it.
    if stub.is_none() || remove_stub_allow(stub.as_deref(), log) {
        reg::delete_tree(&rec_path);
    }
    match (result, down) {
        (Ok(m), Ok(_)) => Ok(format!("{m}; the sandbox is gone")),
        (Ok(m), Err(e)) => Ok(format!("{m}; cleanup reported: {e}")),
        (Err(e), _) => Err(e),
    }
}

/// What the VM may say: observations of the device. It can never end the run (DONE) or
/// speak as the helper: its STATUS lines are marked as its own, its ERRORs become notes.
const FROM_VM: [&str; 19] = [
    "VMETA",
    "GAP",
    "RAW",
    "PCAPEND",
    "KEY",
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

/// Connects to the VM's serial pipe and passes the agent's lines through as capture lines.
/// Tells the agent to attach once it is ready, and to stop when we are told to.
fn relay(
    pipe: &str,
    out: &Out,
    stop: &AtomicBool,
    on_attach: &mut dyn FnMut() -> Option<String>,
) -> Result<String, String> {
    use std::fs::OpenOptions;
    let t0 = crate::win::tick_ms();
    let file = loop {
        match OpenOptions::new().read(true).write(true).open(pipe) {
            Ok(f) => break f,
            Err(_) if crate::win::tick_ms() - t0 < 30_000 && !stop.load(Ordering::Acquire) => {
                std::thread::sleep(std::time::Duration::from_millis(250))
            }
            Err(e) => return Err(format!("the VM's serial port did not open: {e}")),
        }
    };
    let mut writer = file.try_clone().map_err(|e| e.to_string())?;
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut r = std::io::BufReader::new(file);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            // A line is capped: a guest can't make us buffer without end.
            match std::io::Read::take(&mut r, 64 * 1024).read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let l = String::from_utf8_lossy(&buf)
                        .trim_end_matches(['\r', '\n'])
                        .to_string();
                    if tx.send(l).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut attached = false;
    let mut stopping_since: Option<u64> = None;
    let mut seen = 0u64;
    loop {
        if stop.load(Ordering::Acquire) && stopping_since.is_none() {
            let _ = writer.write_all(b"STOP\n");
            stopping_since = Some(crate::win::tick_ms());
        }
        if stopping_since.is_some_and(|t| crate::win::tick_ms() - t > 10_000) {
            break;
        }
        match rx.recv_timeout(std::time::Duration::from_millis(250)) {
            Ok(l) => {
                // Only the agent's lines (the console and boot noise are dropped).
                let Some(rest) = l.strip_prefix("NSBU\t") else {
                    continue;
                };
                let (kind, text) = rest.split_once('\t').unwrap_or((rest, ""));
                if !FROM_VM.contains(&kind) {
                    continue;
                }
                seen += 1;
                match kind {
                    "STATUS" if text == "ready" && !attached => {
                        attached = true;
                        let _ = writer.write_all(b"ATTACH\n");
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
                    "DETACHED" => {
                        out.line("STATUS", "sandbox: the device was detached in the VM");
                        // Its own pcap follows; the packets already came as PKT lines, so
                        // wait at most a few seconds for the end marker.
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
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(format!("sandbox run ended ({seen} lines from the VM)"))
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
    }

    #[test]
    fn base64_matches() {
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
    }
}
