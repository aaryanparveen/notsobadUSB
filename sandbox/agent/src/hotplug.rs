//! Watches for what the device turns into (input devices, disks, network interfaces, serial
//! ports below vhci_hcd) and starts one reader thread per new node.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::agent::{incomplete_once, out, stopping};
use crate::input::{self, KeyBatch, Keys, Mouse};
use crate::proto::{escape, hex, tidy};
use crate::{net, storage, sys, sysfs, tty};

/// Grabbed input devices, kept for NUDGE (LED writes).
static GRABBED: Mutex<Vec<(String, File)>> = Mutex::new(Vec::new());
static MOUSE: LazyLock<Mutex<Mouse>> = LazyLock::new(Default::default);

#[derive(Default)]
struct Seen {
    disks: HashMap<String, String>,
    nets: HashMap<String, String>,
    ttys: HashMap<String, String>,
}

/// Calls `on_new` for each entry of `dir` that passes `want`, sits below vhci_hcd and wasn't
/// there (with the same real path) on the previous pass.
fn scan(
    dir: &str,
    want: impl Fn(&str) -> bool,
    seen: &mut HashMap<String, String>,
    mut on_new: impl FnMut(String),
) {
    let names = sysfs::list(dir);
    seen.retain(|n, _| names.contains(n));
    for n in names.into_iter().filter(|n| want(n)) {
        let Some(real) = sysfs::real(format!("{dir}/{n}")) else {
            continue;
        };
        if seen.get(&n) == Some(&real) {
            continue;
        }
        seen.insert(n.clone(), real.clone());
        if real.contains("vhci_hcd") {
            on_new(n);
        }
    }
}

pub fn start() {
    std::thread::spawn(input_watcher);
    std::thread::spawn(|| {
        let mut s = Seen::default();
        loop {
            scan(
                "/sys/block",
                |n| n.starts_with("sd") || n.starts_with("sr"),
                &mut s.disks,
                |n| {
                    std::thread::spawn(move || storage::handle_disk(n));
                },
            );
            scan(
                "/sys/class/net",
                |n| n != "lo",
                &mut s.nets,
                |n| {
                    std::thread::spawn(move || net_capture(n));
                },
            );
            scan(
                "/sys/class/tty",
                |n| n.starts_with("ttyACM") || n.starts_with("ttyUSB"),
                &mut s.ttys,
                |n| {
                    std::thread::spawn(move || serial_reader(n));
                },
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    });
    std::thread::spawn(|| {
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let s = MOUSE.lock().unwrap_or_else(|p| p.into_inner()).take();
            if let Some(s) = s {
                out().emit("MOUSE", &[&s]);
            }
        }
    });
}

// ------------------------------------------------------------------ input

/// Input devices are grabbed as early as possible: keys typed before the grab reach the VM
/// console instead of the agent. inotify on /dev and /dev/input (devtmpfs makes the node as the
/// device is added) wakes the scan at once; it also runs every 50 ms regardless.
fn input_watcher() {
    let mut ino: Option<File> = sys::inotify_init().ok().map(File::from);
    let (mut dev_watched, mut input_watched) = (false, false);
    let mut seen = HashMap::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(fd) = &ino {
            let mask = sys::IN_CREATE | sys::IN_ATTRIB;
            if !dev_watched {
                dev_watched =
                    sys::inotify_add_watch(fd.as_raw_fd(), Path::new("/dev"), mask).is_ok();
            }
            if !input_watched {
                input_watched =
                    sys::inotify_add_watch(fd.as_raw_fd(), Path::new("/dev/input"), mask).is_ok();
            }
        }
        scan(
            "/sys/class/input",
            |n| n.starts_with("event"),
            &mut seen,
            |n| match grab(&n) {
                Ok((f, label)) => {
                    std::thread::spawn(move || input_reader(n, f, label));
                }
                Err(why) => grab_failed(&n, &why),
            },
        );
        match ino.as_mut() {
            Some(f) if dev_watched || input_watched => {
                if sys::poll_in(f.as_raw_fd(), 50).unwrap_or(false) {
                    // Drain (non-blocking): the events only say "look again".
                    while f.read(&mut buf).is_ok_and(|n| n > 0) {}
                }
            }
            _ => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Opens an input node below vhci_hcd and takes it exclusively (EVIOCGRAB).
fn grab(name: &str) -> Result<(File, String), String> {
    let sys_dir = Path::new("/sys/class/input").join(name);
    let node = Path::new("/dev/input").join(name);
    sys::ensure_node(&node, &sys_dir.join("dev"), false)
        .map_err(|e| format!("no device node: {e}"))?;
    // Read-write for NUDGE's LED writes; read-only still allows the grab.
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&node)
        .or_else(|_| File::open(&node))
        .map_err(|e| format!("cannot open {}: {e}", node.display()))?;
    sys::ioctl_int(f.as_raw_fd(), input::EVIOCGRAB, 1).map_err(|e| format!("EVIOCGRAB: {e}"))?;
    let label = sysfs::read(sys_dir.join("device/name"))
        .map(|s| tidy(&s, 80))
        .unwrap_or_default();
    Ok((f, label))
}

/// An input device we can't hold exclusively could type into the VM: detach the device.
fn grab_failed(name: &str, why: &str) {
    if !Path::new("/sys/class/input").join(name).exists() {
        out().status(&format!(
            "input: {name} went away before it could be grabbed ({why})"
        ));
        incomplete_once(
            &format!("grab-{name}"),
            &format!(
                "input {name}: went away before it could be grabbed; anything it typed meanwhile is not recorded"
            ),
        );
        return;
    }
    out().status(&format!("input: {name}: {why}"));
    out().error(&format!("input {name} could not be grabbed; detaching"));
    incomplete_once(
        &format!("grab-{name}"),
        &format!(
            "input {name}: could not be held exclusively ({why}); the device was detached, so what it would type is not recorded"
        ),
    );
    crate::attach::detach_for_safety();
}

fn input_reader(name: String, f: File, label: String) {
    out().status(&format!(
        "input: {name} \"{label}\" grabbed, its keys reach only the agent"
    ));
    if let Ok(c) = f.try_clone() {
        GRABBED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((name.clone(), c));
    }
    let mut f = f;
    let fd = f.as_raw_fd();
    let mut keys = Keys::default();
    let mut buf = vec![0u8; input::EVENT_LEN * 64];
    // Keys go out in batches: whatever arrived within 100 ms (at most KeyBatch::MAX) is one
    // line, so a device typing faster than the link never loses a key here. If the reader
    // still falls behind, the kernel says SYN_DROPPED and the record says INCOMPLETE.
    const WINDOW: Duration = Duration::from_millis(100);
    let mut batch = KeyBatch::default();
    let mut oldest: Option<Instant> = None;
    let flush = |b: &mut KeyBatch| {
        if let Some((kind, toks)) = b.take() {
            let refs: Vec<&str> = toks.iter().map(String::as_str).collect();
            out().emit(kind, &refs);
        }
    };
    let why = loop {
        let wait = oldest.map_or(1000, |t| {
            WINDOW.saturating_sub(t.elapsed()).as_millis().max(1) as i32
        });
        if sys::poll_in(fd, wait).unwrap_or(true) {
            let n = match f.read(&mut buf) {
                Ok(0) => break "end of file".to_string(),
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => break e.to_string(),
            };
            for ev in input::parse_events(&buf[..n]) {
                if input::is_syn_dropped(&ev) {
                    incomplete_once(
                        &format!("syn-dropped-{name}"),
                        &format!(
                            "input {name}: the kernel dropped input events (its buffer overflowed); some keys may be missing"
                        ),
                    );
                } else if let Some(t) = keys.feed(&ev) {
                    oldest.get_or_insert_with(Instant::now);
                    batch.push(t);
                    if batch.full() {
                        flush(&mut batch);
                        oldest = None;
                    }
                } else {
                    MOUSE.lock().unwrap_or_else(|p| p.into_inner()).feed(&ev);
                }
            }
        }
        if oldest.is_some_and(|t| t.elapsed() >= WINDOW) {
            flush(&mut batch);
            oldest = None;
        }
    };
    flush(&mut batch);
    GRABBED
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|(n, _)| n != &name);
    if !stopping() {
        out().status(&format!("input: {name} \"{label}\" gone ({why})"));
    }
}

/// NUDGE: Caps Lock and Num Lock LEDs on and off three times, 300 ms apart, on every grabbed
/// input device (payloads that wait for an LED change fire then).
pub fn nudge() {
    let devs: Vec<(String, File)> = GRABBED
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .filter_map(|(n, f)| f.try_clone().ok().map(|f| (n.clone(), f)))
        .collect();
    if devs.is_empty() {
        out().status("nudge: no grabbed keyboard to nudge");
        return;
    }
    let names: Vec<&str> = devs.iter().map(|(n, _)| n.as_str()).collect();
    out().status(&format!(
        "nudge: toggling Caps Lock and Num Lock on {}",
        names.join(",")
    ));
    let mut failed = 0;
    for _ in 0..3 {
        for on in [true, false] {
            for (_, f) in &devs {
                if (&*f).write_all(&input::led_events(on)).is_err() {
                    failed += 1;
                }
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }
    out().status(&format!(
        "nudge: done, Caps Lock and Num Lock toggled 3 times{}",
        if failed > 0 {
            format!(" ({failed} LED write(s) failed)")
        } else {
            String::new()
        }
    ));
}

// ------------------------------------------------------------------ network

const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCSIFFLAGS: u64 = 0x8914;
const IFF_UP: i16 = 0x1;
const IFF_PROMISC: i16 = 0x100;
const AF_INET: usize = 2;
const AF_PACKET: usize = 17;
const SOCK_DGRAM: usize = 2;
const SOCK_RAW: usize = 3;
const ETH_P_ALL_BE: u16 = 0x0003u16.to_be();
const PACKET_OUTGOING: u8 = 4;

fn up_promisc(name: &str) -> std::io::Result<()> {
    let s = sys::socket(AF_INET, SOCK_DGRAM, 0)?;
    let mut ifr = [0u8; 40];
    let nb = name.as_bytes();
    if nb.len() >= 16 {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    ifr[..nb.len()].copy_from_slice(nb);
    // SAFETY: SIOCGIFFLAGS/SIOCSIFFLAGS use a 40-byte struct ifreq.
    unsafe { sys::ioctl_ptr(s.as_raw_fd(), SIOCGIFFLAGS, ifr.as_mut_ptr())? };
    let flags = i16::from_le_bytes([ifr[16], ifr[17]]) | IFF_UP | IFF_PROMISC;
    ifr[16..18].copy_from_slice(&flags.to_le_bytes());
    unsafe { sys::ioctl_ptr(s.as_raw_fd(), SIOCSIFFLAGS, ifr.as_mut_ptr())? };
    Ok(())
}

fn packet_socket(ifindex: i32) -> std::io::Result<File> {
    let s = sys::socket(AF_PACKET, SOCK_RAW, usize::from(ETH_P_ALL_BE))?;
    let mut sll = [0u8; 20];
    sll[0..2].copy_from_slice(&(AF_PACKET as u16).to_le_bytes());
    sll[2..4].copy_from_slice(&0x0003u16.to_be_bytes());
    sll[4..8].copy_from_slice(&ifindex.to_le_bytes());
    sys::bind(s.as_raw_fd(), &sll)?;
    Ok(File::from(s))
}

fn net_capture(name: String) {
    let sys_dir = Path::new("/sys/class/net").join(&name);
    let Some(ifindex) = sysfs::read_u64(sys_dir.join("ifindex")).map(|i| i as i32) else {
        out().error(&format!("net: {name} has no ifindex"));
        return;
    };
    let addr = sysfs::read(sys_dir.join("address")).unwrap_or_default();
    let driver = sysfs::driver(sys_dir.join("device")).unwrap_or_else(|| "?".into());
    // Keep the VM's own stack silent on it (default already set at start; this covers a
    // race with interface creation).
    let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1");
    if let Err(e) = up_promisc(&name) {
        out().error(&format!("net: cannot bring {name} up: {e}"));
    }
    let sock = match packet_socket(ifindex) {
        Ok(s) => s,
        Err(e) => {
            out().error(&format!("net: cannot capture on {name}: {e}"));
            return;
        }
    };
    out().status(&format!(
        "net: {name} ({driver}, mac {}) up and promiscuous, capturing; nothing is sent except one DHCPDISCOVER",
        tidy(&addr, 32)
    ));
    if let Ok(tx) = sock.try_clone() {
        let n = name.clone();
        std::thread::spawn(move || send_discover(n, tx));
    }
    let fd = sock.as_raw_fd();
    let mut buf = vec![0u8; 65536];
    let mut addr_buf = [0u8; 20];
    let (mut window, mut shown, mut dropped, mut errors) = (Instant::now(), 0u32, 0u32, 0u32);
    let why = loop {
        let (n, _) = match sys::recvfrom(fd, &mut buf, &mut addr_buf) {
            Ok(r) => r,
            Err(e) => {
                // ENETDOWN, ENODEV, ENXIO: the interface is gone.
                if matches!(e.raw_os_error(), Some(100) | Some(19) | Some(6)) || errors > 50 {
                    break e.to_string();
                }
                errors += 1;
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        errors = 0;
        let frame = &buf[..n.min(buf.len())];
        if window.elapsed() >= Duration::from_secs(1) {
            if dropped > 0 {
                out().status(&format!("net: {dropped} more frame(s) on {name} in that second not shown (they are in the guest's pcap)"));
                incomplete_once(
                    &format!("net-rate-{name}"),
                    &format!(
                        "net {name}: more than 100 frames a second; some frames are not shown"
                    ),
                );
            }
            (window, shown, dropped) = (Instant::now(), 0, 0);
        }
        shown += 1;
        if shown > 100 {
            dropped += 1;
            continue;
        }
        let s = net::summarize(frame);
        let mut flags = vec![if addr_buf[10] == PACKET_OUTGOING {
            "out"
        } else {
            "in"
        }];
        flags.extend(s.flags.iter().copied());
        out().emit(
            "NET",
            &[s.proto, &format!("{name}: {}", s.text), &flags.join(",")],
        );
        out().emit("FRAME", &[&hex(&frame[..frame.len().min(2048)])]);
    };
    if !stopping() {
        out().status(&format!("net: {name} gone ({why})"));
    }
}

/// The one frame we send: a DHCPDISCOVER from a made-up MAC, once the link is up.
fn send_discover(name: String, mut sock: File) {
    let carrier = Path::new("/sys/class/net").join(&name).join("carrier");
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(10) && !stopping() {
        if sysfs::read(&carrier).as_deref() == Some("1") {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    std::thread::sleep(Duration::from_secs(1));
    if stopping() {
        return;
    }
    let frame = net::dhcp_discover(net::FAKE_MAC, net::DISCOVER_XID);
    match sock.write_all(&frame) {
        Ok(()) => out().status(&format!(
            "net: sent one DHCPDISCOVER on {name} from {} (xid {:08x})",
            net::mac(&net::FAKE_MAC),
            net::DISCOVER_XID
        )),
        Err(e) => out().error(&format!("net: DHCPDISCOVER on {name} failed: {e}")),
    }
}

// ------------------------------------------------------------------ serial

fn serial_reader(name: String) {
    let sys_dir = Path::new("/sys/class/tty").join(&name);
    let node = Path::new("/dev").join(&name);
    if let Err(e) = sys::ensure_node(&node, &sys_dir.join("dev"), false) {
        out().error(&format!("serial: no node for {name}: {e}"));
        return;
    }
    let f = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(sys::O_NOCTTY | sys::O_NONBLOCK)
        .open(&node)
    {
        Ok(f) => f,
        Err(e) => {
            out().error(&format!("serial: cannot open {}: {e}", node.display()));
            return;
        }
    };
    let fd = f.as_raw_fd();
    let setup = tty::set_raw(fd, 0, 2)
        .and_then(|_| sys::set_blocking(fd))
        .and_then(|_| tty::raise_dtr_rts(fd));
    match setup {
        Ok(()) => out().status(&format!(
            "serial: {name} open at 115200 8N1, DTR/RTS raised, reading (nothing is written)"
        )),
        Err(e) => out().status(&format!(
            "serial: {name} open, line setup incomplete ({e}), reading"
        )),
    }
    let mut f = f;
    let mut buf = [0u8; 4096];
    let mut pending: Vec<u8> = Vec::new();
    let mut since = Instant::now();
    let flush = |p: &mut Vec<u8>| {
        if !p.is_empty() {
            out().emit("SERIAL", &[&escape(p)]);
            p.clear();
        }
    };
    let why = loop {
        let t0 = Instant::now();
        match f.read(&mut buf) {
            Ok(0) => {
                flush(&mut pending);
                if !sys_dir.exists() {
                    break "unplugged".to_string();
                }
                if t0.elapsed() < Duration::from_millis(50) {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            Ok(n) => {
                for &b in &buf[..n] {
                    if pending.is_empty() {
                        since = Instant::now();
                    }
                    if b == b'\n' {
                        if pending.last() == Some(&b'\r') {
                            pending.pop();
                        }
                        let line = std::mem::take(&mut pending);
                        if !line.is_empty() {
                            out().emit("SERIAL", &[&escape(&line)]);
                        }
                    } else {
                        pending.push(b);
                        if pending.len() >= 1024 {
                            flush(&mut pending);
                        }
                    }
                }
                if since.elapsed() >= Duration::from_millis(200) {
                    flush(&mut pending);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(e) => {
                flush(&mut pending);
                break e.to_string();
            }
        }
    };
    if !stopping() {
        out().status(&format!("serial: {name} closed ({why})"));
    }
}
