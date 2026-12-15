//! Start-up, shared state, the host command loop and the STOP sequence.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use crate::proto::{Command, LineSplitter, Out, Target};
use crate::{attach, capture, hotplug, kmsg, storage, sys, sysfs, tty, usbdev};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SERIAL: &str = "/dev/ttyS1";

pub const MODULES: [&str; 19] = [
    "vhci-hcd",
    "usbip-core",
    "usbmon",
    "usb-storage",
    "uas",
    "sd_mod",
    "usbhid",
    "hid-generic",
    "cdc_ether",
    "rndis_host",
    "cdc_ncm",
    "cdc_acm",
    "usbserial",
    "ch341",
    "cp210x",
    "ftdi_sio",
    "pl2303",
    "cdc_eem",
    "sr_mod",
];

#[derive(Clone, Debug)]
pub struct Config {
    pub server: SocketAddr,
    /// `--attach BUSID VID:PID` (manual runs): attach this device without waiting for ATTACH.
    pub attach: Option<Target>,
    pub pcap_max: u64,
    pub snaplen: usize,
    pub force_stdout: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server: SocketAddr::from(([192, 168, 250, 1], 3240)),
            attach: None,
            pcap_max: 16 << 20,
            snaplen: 4096,
            force_stdout: false,
        }
    }
}

static OUT: OnceLock<Out> = OnceLock::new();
static CONFIG: OnceLock<Config> = OnceLock::new();
static STOPPING: AtomicBool = AtomicBool::new(false);
/// Bus numbers of the vhci root hubs (USB 2 and USB 3, per controller).
pub static VHCI_BUSES: RwLock<Vec<u16>> = RwLock::new(Vec::new());
pub static CLASSES: LazyLock<RwLock<usbdev::ClassMap>> = LazyLock::new(Default::default);

pub fn out() -> &'static Out {
    OUT.get_or_init(|| Out::new(Box::new(std::io::stdout())))
}

pub fn config() -> &'static Config {
    CONFIG.get_or_init(Config::default)
}

pub fn stopping() -> bool {
    STOPPING.load(Ordering::Acquire)
}

/// INCOMPLETE `text`, once per `key`: something the record can't show (dropped lines, a
/// device that could not be read or held, an interface nothing reads).
pub fn incomplete_once(key: &str, text: &str) {
    static SAID: Mutex<Option<HashSet<String>>> = Mutex::new(None);
    let first = SAID
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get_or_insert_with(HashSet::new)
        .insert(key.to_string());
    if first {
        out().emit("INCOMPLETE", &[text]);
    }
}

pub fn is_vhci_bus(bus: u16) -> bool {
    VHCI_BUSES.read().map(|v| v.contains(&bus)).unwrap_or(false)
}

pub fn refresh_vhci_buses() {
    let mut buses = Vec::new();
    for c in sysfs::list("/sys/devices/platform")
        .iter()
        .filter(|n| n.starts_with("vhci_hcd."))
    {
        for n in sysfs::list(format!("/sys/devices/platform/{c}")) {
            if let Some(b) = sysfs::root_hub_bus(&n) {
                buses.push(b);
            }
        }
    }
    buses.sort();
    if let Ok(mut v) = VHCI_BUSES.write() {
        *v = buses;
    }
}

fn parse_args(args: &[String]) -> Result<Config, String> {
    let mut c = Config::default();
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        let mut val = |name: &str| it.next().cloned().ok_or(format!("{name} needs a value"));
        match a.as_str() {
            "--attach" => {
                let busid = val("--attach")?;
                let vid_pid = val("--attach")?;
                c.attach =
                    Some(Target::parse(&busid, &vid_pid).map_err(|e| format!("--attach: {e}"))?);
            }
            "--stdout" => c.force_stdout = true,
            "--server" => {
                c.server = val("--server")?
                    .parse()
                    .map_err(|e| format!("--server: {e}"))?;
            }
            "--pcap-max-mb" => {
                let mb: u64 = val("--pcap-max-mb")?
                    .parse()
                    .map_err(|e| format!("--pcap-max-mb: {e}"))?;
                c.pcap_max = mb.clamp(1, 1024) << 20;
            }
            "--pcap-snaplen" => {
                let n: usize = val("--pcap-snaplen")?
                    .parse()
                    .map_err(|e| format!("--pcap-snaplen: {e}"))?;
                c.snaplen = n.clamp(64, 65536);
            }
            o => return Err(format!("unknown argument {o}")),
        }
    }
    Ok(c)
}

/// The host link: COM2 in raw mode. Returns (reader, writer).
fn open_serial() -> std::io::Result<(File, File)> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(sys::O_NOCTTY | sys::O_NONBLOCK)
        .open(SERIAL)?;
    tty::set_raw(f.as_raw_fd(), 1, 0)?;
    sys::set_blocking(f.as_raw_fd())?;
    let w = f.try_clone()?;
    Ok((f, w))
}

fn mount_debugfs() {
    let mounted = std::fs::read_to_string("/proc/mounts")
        .map(|m| {
            m.lines()
                .any(|l| l.split_whitespace().nth(1) == Some("/sys/kernel/debug"))
        })
        .unwrap_or(false);
    if mounted {
        return;
    }
    if let Err(e) = sys::mount("debugfs", "/sys/kernel/debug", "debugfs", 0) {
        out().status(&format!("debugfs not mounted: {e}"));
    }
}

fn load_modules() {
    let mut failed = Vec::new();
    for m in MODULES {
        match std::process::Command::new("modprobe").arg(m).output() {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                let why = crate::proto::tidy(&String::from_utf8_lossy(&o.stderr), 200);
                out().status(&format!(
                    "modprobe {m} failed: {}",
                    if why.is_empty() {
                        o.status.to_string()
                    } else {
                        why
                    }
                ));
                failed.push(m);
            }
            Err(e) => {
                out().status(&format!("modprobe {m} failed: {e}"));
                failed.push(m);
            }
        }
    }
    out().status(&format!(
        "modules: {} of {} loaded{}",
        MODULES.len() - failed.len(),
        MODULES.len(),
        if failed.is_empty() {
            String::new()
        } else {
            format!(", failed: {}", failed.join(" "))
        }
    ));
}

/// New interfaces start with IPv6 off, so the VM's own stack never speaks on a device's
/// network (no router solicitations, no DAD, no MLD). The capture still sees everything.
fn quiet_new_interfaces() {
    let _ = std::fs::write("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    let _ = std::fs::write("/proc/sys/net/ipv6/conf/default/accept_ra", "0");
}

fn kmsg_thread() {
    let mut f = match File::open("/dev/kmsg") {
        Ok(f) => f,
        Err(e) => {
            out().status(&format!("kmsg: cannot open /dev/kmsg: {e}"));
            return;
        }
    };
    let _ = f.seek(SeekFrom::End(0));
    let mut buf = vec![0u8; 8192];
    let (mut window, mut count, mut dropped) = (Instant::now(), 0u32, 0u32);
    loop {
        match f.read(&mut buf) {
            Ok(0) => std::thread::sleep(Duration::from_millis(100)),
            Ok(n) => {
                let Some(t) = kmsg::filter(&String::from_utf8_lossy(&buf[..n])) else {
                    continue;
                };
                if window.elapsed() >= Duration::from_secs(1) {
                    if dropped > 0 {
                        out().emit(
                            "KMSG",
                            &[&format!(
                                "({dropped} more kernel messages in that second not shown)"
                            )],
                        );
                        incomplete_once(
                            "kmsg-rate",
                            "kmsg: the kernel logged faster than 50 messages a second; some messages are not shown",
                        );
                    }
                    (window, count, dropped) = (Instant::now(), 0, 0);
                }
                count += 1;
                if count <= 50 {
                    out().emit("KMSG", &[&t]);
                } else {
                    dropped += 1;
                }
            }
            // EPIPE: messages were overwritten before we read them; carry on.
            Err(e) if e.raw_os_error() == Some(32) => incomplete_once(
                "kmsg-lost",
                "kmsg: kernel messages were overwritten before the agent read them",
            ),
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

fn usb_poller() {
    let mut prev = BTreeMap::new();
    // Interfaces by sysfs name and description: when first seen.
    let mut since: HashMap<String, Instant> = HashMap::new();
    loop {
        refresh_vhci_buses();
        let buses = VHCI_BUSES.read().map(|v| v.clone()).unwrap_or_default();
        let snap = usbdev::snapshot(Path::new(usbdev::ROOT), &buses);
        for l in usbdev::diff(&prev, &snap.entries) {
            out().status(&l);
        }
        // An interface no reader covers (no driver, or one whose output the agent doesn't
        // read), once its driver had a few seconds to bind: only its raw packets are recorded.
        since.retain(|k, _| snap.ifaces.iter().any(|i| i.key() == *k));
        for i in &snap.ifaces {
            let t = *since.entry(i.key()).or_insert_with(Instant::now);
            if t.elapsed() >= Duration::from_secs(5) && !usbdev::covered(i.driver.as_deref()) {
                incomplete_once(
                    &format!("iface-{}", i.key()),
                    &format!(
                        "usb {}: interface {} class {:02x}/{:02x}/{:02x} ({}) is not read by the agent; only its raw USB packets are recorded",
                        i.name,
                        i.number,
                        i.class,
                        i.subclass,
                        i.protocol,
                        i.driver
                            .as_deref()
                            .map(|d| format!("driver {d}"))
                            .unwrap_or_else(|| "no driver".into())
                    ),
                );
            }
        }
        if let Ok(mut c) = CLASSES.write() {
            *c = snap.classes;
        }
        prev = snap.entries;
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn command_loop(
    mut input: Box<dyn Read + Send>,
    from_serial: bool,
    attach_tx: std::sync::mpsc::Sender<Target>,
) {
    let mut sp = LineSplitter::default();
    let mut buf = [0u8; 256];
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) if from_serial => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Ok(0) => {
                // stdin closed (no host link): keep capturing; only STOP ends the agent.
                loop {
                    std::thread::sleep(Duration::from_secs(3600));
                }
            }
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        for line in sp.feed(&buf[..n], 128) {
            match crate::proto::parse_command(&line) {
                None => {}
                Some(Command::Attach(t)) => {
                    let _ = attach_tx.send(t);
                }
                Some(Command::Bad(why)) => out().error(&why),
                Some(Command::Nudge) => {
                    std::thread::spawn(hotplug::nudge);
                }
                Some(Command::Stop) => return,
                Some(Command::Unknown(c)) => out().error(&format!(
                    "unknown command {}",
                    crate::proto::escape(c.as_bytes())
                )),
            }
        }
    }
}

/// STOP: detach, end every walk still running (each says INCOMPLETE now, while the host
/// still listens), DETACHED, then FINAL with the line count (the host stops reading there).
/// The guest's own pcap follows for manual runs on stdout.
fn stop() -> ! {
    STOPPING.store(true, Ordering::Release);
    out().status("stopping");
    attach::detach_all();
    // Let usbmon and the watchers see the disconnect before the capture is closed.
    std::thread::sleep(Duration::from_millis(700));
    capture::report_drops();
    for unit in storage::stop_walks(Duration::from_secs(3)) {
        out().emit(
            "INCOMPLETE",
            &[&format!(
                "unit {unit}: listing cut short: the run stopped before the walk finished"
            )],
        );
    }
    out().emit("DETACHED", &[]);
    out().final_line();
    capture::stream_pcap();
    std::process::exit(0)
}

/// HEARTBEAT every 2 s, from start to exit: a silence the host notices means lost lines.
fn heartbeat_thread() {
    loop {
        out().heartbeat();
        std::thread::sleep(Duration::from_secs(2));
    }
}

pub fn run(args: Vec<String>) -> i32 {
    if args.get(1).map(String::as_str) == Some("--scan-disk") {
        return storage::scan_child(&args[2..]);
    }
    let cfg = match parse_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("nsbu-agent: {e}");
            eprintln!(
                "usage: nsbu-agent [--attach BUSID VID:PID] [--server IP:PORT] [--pcap-max-mb N] [--pcap-snaplen N] [--stdout]"
            );
            return 2;
        }
    };
    let force_stdout = cfg.force_stdout;
    let _ = CONFIG.set(cfg);
    sys::ignore_sighup();
    let (input, from_serial): (Box<dyn Read + Send>, bool) = match (!force_stdout).then(open_serial)
    {
        Some(Ok((r, w))) => {
            let _ = OUT.set(Out::new(Box::new(w)));
            (Box::new(r), true)
        }
        other => {
            let _ = OUT.set(Out::new(Box::new(std::io::stdout())));
            if let Some(Err(e)) = other {
                out().status(&format!("{SERIAL} unavailable ({e}); using stdout/stdin"));
            }
            (Box::new(std::io::stdin()), false)
        }
    };
    std::thread::spawn(heartbeat_thread);
    out().status(&format!(
        "agent {VERSION} starting (pid {})",
        std::process::id()
    ));
    std::thread::spawn(kmsg_thread);
    mount_debugfs();
    quiet_new_interfaces();
    load_modules();
    refresh_vhci_buses();
    let buses = VHCI_BUSES.read().map(|v| v.clone()).unwrap_or_default();
    if buses.is_empty() {
        out().error("no vhci_hcd root hub found: USB/IP attach will fail (is vhci-hcd available?)");
    } else {
        out().status(&format!(
            "vhci buses: {}",
            buses
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    capture::start();
    std::thread::spawn(usb_poller);
    hotplug::start();
    let attach_tx = attach::start();
    out().ready();
    if let Some(t) = config().attach.clone() {
        let _ = attach_tx.send(t);
    }
    command_loop(input, from_serial, attach_tx);
    stop()
}
