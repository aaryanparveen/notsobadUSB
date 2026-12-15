//! Attaching the one device the host named (ATTACH <busid> <vid:pid>) to vhci_hcd, watching
//! that it stays attached, and attaching it again when it comes back (a device that resets
//! drops its USB/IP connection; the host exports it again on the same bus id). Whatever else
//! the host exports is never imported, only reported; an import reply that names another bus
//! or another VID:PID is refused before the socket reaches the kernel.

use std::collections::HashSet;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::sync::Mutex;
use std::sync::mpsc::{RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use crate::agent::{config, incomplete_once, out, stopping};
use crate::proto::Target;
use crate::{sys, usbip, vhci};

#[derive(Clone, Debug)]
pub struct Attached {
    pub busid: String,
    pub vid_pid: String,
    pub port: u32,
}

static ATTACHED: Mutex<Vec<Attached>> = Mutex::new(Vec::new());
/// The device ATTACH named: kept attached until STOP. `None` before ATTACH and after STOP.
static WANT: Mutex<Option<Target>> = Mutex::new(None);
/// One attach or detach at a time.
static BUSY: Mutex<()> = Mutex::new(());
/// Bus ids of other exported devices already reported.
static OTHERS: Mutex<Option<HashSet<String>>> = Mutex::new(None);

const EBUSY: i32 = 16;

fn attached() -> std::sync::MutexGuard<'static, Vec<Attached>> {
    ATTACHED.lock().unwrap_or_else(|p| p.into_inner())
}

fn want() -> Option<Target> {
    WANT.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

pub fn start() -> Sender<Target> {
    let (tx, rx) = std::sync::mpsc::channel::<Target>();
    std::thread::spawn(move || {
        let mut last_error = Instant::now() - Duration::from_secs(3600);
        loop {
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(t) => {
                    {
                        let mut w = WANT.lock().unwrap_or_else(|p| p.into_inner());
                        if w.as_ref().is_some_and(|cur| *cur != t) {
                            out().error(&format!(
                                "usbip: ATTACH {} {} ignored: this run already attaches {} {}",
                                t.busid,
                                t.vid_pid(),
                                cur_busid(&w),
                                w.as_ref().map(Target::vid_pid).unwrap_or_default()
                            ));
                            continue;
                        }
                        *w = Some(t.clone());
                    }
                    attach_target(&t, true, &mut last_error);
                }
                Err(RecvTimeoutError::Timeout) => {
                    if let Some(t) = want().filter(|_| !stopping()) {
                        if check_ports() {
                            attach_target(&t, false, &mut last_error);
                        }
                    }
                }
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    });
    tx
}

fn cur_busid(w: &Option<Target>) -> String {
    w.as_ref().map(|t| t.busid.clone()).unwrap_or_default()
}

/// Drops entries whose vhci port went free. True when nothing is attached any more.
fn check_ports() -> bool {
    let Ok(ports) = vhci::read_ports() else {
        return false;
    };
    let mut a = attached();
    a.retain(|x| {
        let still = ports
            .iter()
            .any(|p| p.port == x.port && p.sta != vhci::ST_FREE);
        if !still {
            out().status(&format!(
                "usbip: {} ({}) left vhci port {} (unplugged, reset or re-enumerated); attaching again when the host exports it",
                x.busid, x.vid_pid, x.port
            ));
        }
        still
    });
    a.is_empty()
}

fn attach_target(t: &Target, explicit: bool, last_error: &mut Instant) {
    let server = config().server;
    let mut report = |msg: String| {
        if explicit || last_error.elapsed() >= Duration::from_secs(30) {
            out().error(&msg);
            *last_error = Instant::now();
        }
    };
    let mut list = Err(String::new());
    for attempt in 0..if explicit { 5 } else { 1 } {
        if stopping() {
            return;
        }
        if attempt > 0 {
            std::thread::sleep(Duration::from_secs(1));
        }
        list = usbip::devlist(server);
        if list.is_ok() {
            break;
        }
    }
    let list = match list {
        Ok(l) => l,
        Err(e) => return report(format!("usbip: device list from {server}: {e}")),
    };
    // Anything else exported is never imported; said once per bus id.
    for d in list.iter().filter(|d| d.busid != t.busid) {
        let mut seen = OTHERS.lock().unwrap_or_else(|p| p.into_inner());
        if seen
            .get_or_insert_with(HashSet::new)
            .insert(d.busid.clone())
        {
            out().status(&format!(
                "usbip: {server} also exports {} {}; ignored (only {} is attached)",
                crate::proto::escape(d.busid.as_bytes()),
                d.vid_pid(),
                t.busid
            ));
        }
    }
    let Some(d) = list.iter().find(|d| d.busid == t.busid) else {
        return report(format!("usbip: {server} does not export {}", t.busid));
    };
    if attached().iter().any(|a| a.busid == d.busid) {
        if explicit {
            out().status(&format!("usbip: {} is already attached", d.busid));
        }
        return;
    }
    let ifs: Vec<String> = d
        .interfaces
        .iter()
        .map(|(c, s, p)| format!("{c:02x}/{s:02x}/{p:02x}"))
        .collect();
    out().status(&format!(
        "usbip: {server} exports {} {} {} speed, class {:02x}/{:02x}/{:02x}, interfaces {}",
        d.busid,
        d.vid_pid(),
        usbip::speed_name(d.speed),
        d.class,
        d.subclass,
        d.protocol,
        if ifs.is_empty() {
            "-".into()
        } else {
            ifs.join(",")
        }
    ));
    if d.id_vendor != t.vid || d.id_product != t.pid {
        incomplete_once(
            &format!("usbip-id-{}", t.busid),
            &format!(
                "usbip: bus {} is {} in the host's list, not the {} the host checked; not attached",
                t.busid,
                d.vid_pid(),
                t.vid_pid()
            ),
        );
        return report(format!(
            "usbip: refusing bus {}: {} is not {}",
            t.busid,
            d.vid_pid(),
            t.vid_pid()
        ));
    }
    let _g = BUSY.lock().unwrap_or_else(|p| p.into_inner());
    if stopping() || want().as_ref() != Some(t) {
        return;
    }
    match attach_one(t) {
        Ok((a, speed)) => {
            out().emit(
                "ATTACHED",
                &[
                    &a.busid,
                    &a.vid_pid,
                    usbip::speed_name(speed),
                    &a.port.to_string(),
                ],
            );
            attached().push(a);
        }
        Err(e) => report(format!("usbip: attach {}: {e}", t.busid)),
    }
}

/// OP_REQ_IMPORT, the reply checked against the target, then the socket goes to vhci_hcd.
/// Returns what was attached and its speed.
fn attach_one(t: &Target) -> Result<(Attached, u32), String> {
    let (stream, dev) = usbip::import(config().server, &t.busid)?;
    if let Err(e) = usbip::check_import(&dev, t) {
        incomplete_once(
            &format!("usbip-import-{}", t.busid),
            &format!("usbip: {e}; not attached"),
        );
        return Err(e);
    }
    let fd = stream.as_raw_fd();
    // As usbip(8) does: keepalive, so a dead host link is noticed.
    let _ = sys::setsockopt_int(fd, 1 /* SOL_SOCKET */, 9 /* SO_KEEPALIVE */, 1);
    let hub = vhci::hub_for_speed(dev.speed);
    let mut tried = Vec::new();
    for _ in 0..16 {
        let ports = vhci::read_ports().map_err(|e| e.to_string())?;
        let port = vhci::pick_free(&ports, hub, &tried).ok_or_else(|| {
            format!(
                "no free vhci port on the {} hub",
                if hub == vhci::Hub::Super {
                    "super-speed"
                } else {
                    "high-speed"
                }
            )
        })?;
        let line = vhci::attach_line(port, fd, dev.devid(), dev.speed);
        let r = std::fs::OpenOptions::new()
            .write(true)
            .open(format!("{}/attach", vhci::BASE))
            .and_then(|mut f| f.write_all(line.as_bytes()));
        match r {
            Ok(()) => {
                // vhci_hcd holds its own reference to the socket now; like usbip(8), close ours.
                drop(stream);
                return Ok((
                    Attached {
                        busid: dev.busid.clone(),
                        vid_pid: dev.vid_pid(),
                        port,
                    },
                    dev.speed,
                ));
            }
            Err(e) if e.raw_os_error() == Some(EBUSY) => tried.push(port),
            Err(e) => return Err(format!("vhci attach \"{line}\": {e}")),
        }
    }
    Err("every free vhci port refused the device".into())
}

/// STOP: detach everything and stop re-attaching. Every vhci port in use is detached, not
/// only the ones recorded here.
pub fn detach_all() {
    *WANT.lock().unwrap_or_else(|p| p.into_inner()) = None;
    let _g = BUSY.lock().unwrap_or_else(|p| p.into_inner());
    let mut list = std::mem::take(&mut *attached());
    if let Ok(ports) = vhci::read_ports() {
        for p in ports.iter().filter(|p| p.sta != vhci::ST_FREE) {
            if !list.iter().any(|a| a.port == p.port) {
                list.push(Attached {
                    busid: p.busid.clone(),
                    vid_pid: "?".into(),
                    port: p.port,
                });
            }
        }
    }
    for a in list {
        let r = std::fs::OpenOptions::new()
            .write(true)
            .open(format!("{}/detach", vhci::BASE))
            .and_then(|mut f| f.write_all(a.port.to_string().as_bytes()));
        match r {
            Ok(()) => out().status(&format!(
                "usbip: detached {} ({}) from vhci port {}",
                a.busid, a.vid_pid, a.port
            )),
            Err(e) => out().error(&format!("usbip: detach port {} ({}): {e}", a.port, a.busid)),
        }
    }
}

/// The device did something the agent can't contain (an input device it could not grab):
/// detach it now and don't attach it again until the host asks.
pub fn detach_for_safety() {
    detach_all();
    out().emit("DETACHED", &[]);
}
