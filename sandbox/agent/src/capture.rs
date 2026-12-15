//! usbmon reader: every event into /tmp/usb.pcap, the vhci bus's into PKT lines.
//!
//! The reader never waits on the host link: PKT lines go through a bounded queue to their
//! own thread, and when the serial line can't keep up they are dropped (and counted), never
//! the pcap.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::time::Duration;

use crate::agent::{self, config, incomplete_once, out, stopping};
use crate::usbmon::{
    self, HDR_LEN, Hdr, MON_IOCG_STATS, MON_IOCT_RING_SIZE, MON_IOCX_GET, SetupMemory,
};

pub const PCAP_PATH: &str = "/tmp/usb.pcap";
const NODE: &str = "/dev/usbmon0";
const DATA_BUF: usize = 64 * 1024;
const RING: usize = 1200 * 1024;

struct Pcap {
    w: BufWriter<File>,
    bytes: u64,
    full: bool,
}

static PCAP: Mutex<Option<Pcap>> = Mutex::new(None);
static PKT_DROPPED: AtomicU64 = AtomicU64::new(0);
/// PKT_DROPPED as last reported.
static PKT_REPORTED: AtomicU64 = AtomicU64::new(0);
/// The usbmon fd (for its drop counter), -1 before start.
static MON_FD: AtomicI32 = AtomicI32::new(-1);
/// The kernel ring's drop count as last reported.
static RING_REPORTED: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
struct MonGet {
    hdr: *mut u8,
    data: *mut u8,
    alloc: usize,
}

struct Item {
    hdr: Hdr,
    data: Vec<u8>,
    class: u8,
    setup: Option<[u8; 8]>,
}

fn pcap_write(raw: &[u8; HDR_LEN], data: &[u8]) {
    let mut g = PCAP.lock().unwrap_or_else(|p| p.into_inner());
    let Some(p) = g.as_mut() else { return };
    if p.full {
        return;
    }
    let rec = usbmon::pcap_record(raw, data, config().snaplen);
    if p.bytes + rec.len() as u64 > config().pcap_max {
        p.full = true;
        out().status(&format!(
            "pcap: reached {} MiB; later packets are only in PKT lines",
            config().pcap_max >> 20
        ));
        return;
    }
    if p.w.write_all(&rec).is_ok() {
        p.bytes += rec.len() as u64;
    }
}

pub fn start() {
    let node = Path::new(NODE);
    if let Err(e) = crate::sys::ensure_node(node, Path::new("/sys/class/usbmon/usbmon0/dev"), false)
    {
        out().error(&format!(
            "usbmon: no {NODE}: {e} (is the usbmon module loaded?)"
        ));
        return;
    }
    let f = match File::open(node) {
        Ok(f) => f,
        Err(e) => {
            out().error(&format!("usbmon: cannot open {NODE}: {e}"));
            return;
        }
    };
    let fd = f.as_raw_fd();
    MON_FD.store(fd, Ordering::Release);
    let _ = crate::sys::ioctl_int(fd, MON_IOCT_RING_SIZE, RING);
    match File::create(PCAP_PATH) {
        Ok(pf) => {
            let mut w = BufWriter::with_capacity(256 * 1024, pf);
            let h = usbmon::pcap_header(config().snaplen as u32);
            let _ = w.write_all(&h);
            *PCAP.lock().unwrap_or_else(|p| p.into_inner()) = Some(Pcap {
                w,
                bytes: h.len() as u64,
                full: false,
            });
        }
        Err(e) => out().error(&format!("usbmon: cannot create {PCAP_PATH}: {e}")),
    }
    let (tx, rx) = sync_channel::<Item>(1024);
    std::thread::spawn(move || emitter(rx));
    std::thread::spawn(move || reader(f, tx));
    out().status(&format!("usbmon: capturing all buses into {PCAP_PATH}"));
}

fn reader(f: File, tx: std::sync::mpsc::SyncSender<Item>) {
    let fd = f.as_raw_fd();
    let mut hdr = [0u8; HDR_LEN];
    let mut data = vec![0u8; DATA_BUF];
    let mut setups = SetupMemory::default();
    let mut errors = 0u32;
    loop {
        let mut arg = MonGet {
            hdr: hdr.as_mut_ptr(),
            data: data.as_mut_ptr(),
            alloc: data.len(),
        };
        // SAFETY: MON_IOCX_GET writes at most 48 header bytes and `alloc` data bytes into
        // buffers that live across the call.
        if let Err(e) = unsafe { crate::sys::ioctl_ptr(fd, MON_IOCX_GET, &mut arg) } {
            errors += 1;
            if errors > 100 {
                out().error(&format!("usbmon: reading stopped: {e}"));
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        errors = 0;
        let Some(h) = usbmon::parse_hdr(&hdr) else {
            continue;
        };
        let n = if h.flag_data == 0 {
            (h.len_cap as usize).min(data.len())
        } else {
            0
        };
        pcap_write(&hdr, &data[..n]);
        setups.remember(&h);
        let setup_c = setups.take(&h);
        // The device's traffic only: vhci buses, the root hub (always address 1) left out.
        // Address 0 stays: that is the device before SET_ADDRESS (its first descriptor read).
        if h.devnum == 1 || !usbmon::is_shown(&h) || !agent::is_vhci_bus(h.busnum) {
            continue;
        }
        let class_setup = if h.has_setup() {
            Some(h.setup)
        } else {
            setup_c
        };
        let class = agent::CLASSES
            .read()
            .map(|c| c.class_for(h.busnum, h.devnum, h.epnum, class_setup.as_ref()))
            .unwrap_or(0);
        let shown = n.min(usbmon::PKT_DATA_MAX);
        let item = Item {
            hdr: h,
            data: data[..shown].to_vec(),
            class,
            setup: setup_c,
        };
        if tx.try_send(item).is_err() {
            PKT_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn emitter(rx: std::sync::mpsc::Receiver<Item>) {
    let mut checked = std::time::Instant::now();
    loop {
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(it) => {
                if !stopping() {
                    if let Some(f) = usbmon::pkt_fields(&it.hdr, &it.data, it.class, it.setup) {
                        let refs: Vec<&str> = f.iter().map(String::as_str).collect();
                        out().emit("PKT", &refs);
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        // Every 2 s, busy or idle.
        if checked.elapsed() >= Duration::from_secs(2) && !stopping() {
            checked = std::time::Instant::now();
            report_drops();
        }
    }
}

/// Packet lines that never went out (the link is too slow) and events the kernel's ring
/// lost: said as STATUS with the count, and once as INCOMPLETE. Also called by STOP before
/// FINAL, so drops right before the end are not missed.
pub fn report_drops() {
    let d = PKT_DROPPED.load(Ordering::Relaxed);
    let before = PKT_REPORTED.swap(d, Ordering::AcqRel);
    if d > before {
        out().status(&format!(
            "usbmon: {} packet line(s) not sent, the host link is too slow (they are in the guest's pcap)",
            d - before
        ));
        incomplete_once(
            "usbmon-pkt",
            "usbmon: some USB packets were not sent to the host (the link was too slow); the packet view is incomplete",
        );
    }
    let fd: RawFd = MON_FD.load(Ordering::Acquire);
    if fd < 0 {
        return;
    }
    let mut stats = [0u32; 2];
    // SAFETY: MON_IOCG_STATS fills struct mon_bin_stats { u32 queued; u32 dropped }.
    if unsafe { crate::sys::ioctl_ptr(fd, MON_IOCG_STATS, stats.as_mut_ptr()) }.is_ok() {
        let lost = u64::from(stats[1]);
        let before = RING_REPORTED.swap(lost, Ordering::AcqRel);
        if lost > before {
            out().status(&format!("usbmon: the kernel ring lost {lost} event(s)"));
            incomplete_once(
                "usbmon-ring",
                "usbmon: the kernel's capture ring overflowed and lost USB events",
            );
        }
    }
}

/// STOP: closes the pcap and sends it as PCAP lines (base64, at most 32 KiB of text each),
/// then PCAPEND with the byte count.
pub fn stream_pcap() {
    let taken = PCAP.lock().unwrap_or_else(|p| p.into_inner()).take();
    let Some(mut p) = taken else {
        out().status("pcap: no capture to send");
        out().emit("PCAPEND", &["0"]);
        return;
    };
    let _ = p.w.flush();
    drop(p);
    let data = match std::fs::read(PCAP_PATH) {
        Ok(d) => d,
        Err(e) => {
            out().error(&format!("pcap: cannot read {PCAP_PATH}: {e}"));
            out().emit("PCAPEND", &["0"]);
            return;
        }
    };
    out().status(&format!("pcap: sending {} bytes", data.len()));
    for chunk in data.chunks(24 * 1024) {
        out().emit("PCAP", &[&crate::proto::base64(chunk)]);
    }
    out().emit("PCAPEND", &[&data.len().to_string()]);
}
