//! UI-side model: devices, holds, key captures and the timeline, fed by engine events.
//! Device inspection runs on a worker thread; the UI thread never blocks on I/O.

use std::cell::RefCell;
use std::collections::{BTreeSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

use crate::device::{self, DeviceReport, risk::Behaviour};
use crate::engine::keymap::{self, Token};
use crate::engine::{AlertLevel, BlockReason, Event, IfaceClass, KeyEvent, Stamped, TimingRule};
use crate::win::tick_ms;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    /// Present when the shield was armed.
    Baseline,
    /// Arrived after arming.
    New,
}

pub struct DeviceEntry {
    pub id: String,
    pub origin: Origin,
    pub present: bool,
    pub first_seen: String,
    pub surfaces: BTreeSet<IfaceClassKey>,
    pub report: Option<Arc<DeviceReport>>,
    pub inspecting: bool,
    /// Re-inspect once things settle (tick ms of last change).
    pub dirty_since: Option<u64>,
    pub keys_while_held: u32,
    pub burst: Option<(TimingRule, u32)>,
    pub held_keyboard: bool,
    pub letters: String,
    /// Clock (HH:MM) when it was unplugged; `None` while connected.
    pub gone_at: Option<String>,
    /// The keyboard shield switched the device off (it cannot type or click).
    pub switched_off: bool,
    /// Same IDs and serial as a device you trusted, other descriptors (why).
    pub identity_changed: Option<&'static str>,
    /// A live capture of this device (WinUSB in place of its real driver).
    pub capture: Option<CaptureView>,
}

/// One USB transfer between our capture driver (WinUSB) and a quarantined device.
#[derive(Clone, Debug)]
pub struct Packet {
    pub no: u64,
    pub device: String,
    /// System-wide microseconds (performance counter): comparable across devices.
    pub t_us: u64,
    pub dir_in: bool,
    pub ep: u8,
    /// "ctrl", "intr" or "bulk".
    pub kind: &'static str,
    /// Interface class the endpoint belongs to (0 for the device's EP0 requests).
    pub class: u8,
    pub setup: Option<[u8; 8]>,
    /// Real length (data is capped at 4 KiB).
    pub len: u32,
    pub data: Vec<u8>,
}

impl Packet {
    /// Parses the fields of a helper `PKT` line (after the kind).
    pub fn parse(no: u64, device: &str, f: &str) -> Option<Packet> {
        let mut it = f.split('\t');
        let t_us = it.next()?.parse().ok()?;
        let dir_in = it.next()? == "in";
        let ep = u8::from_str_radix(it.next()?, 16).ok()?;
        let kind = match it.next()? {
            "ctrl" => "ctrl",
            "intr" => "intr",
            "bulk" => "bulk",
            "iso" => "iso",
            _ => return None,
        };
        let class = u8::from_str_radix(it.next()?, 16).ok()?;
        let setup = match it.next()? {
            "-" => None,
            h => {
                let b = unhex(h);
                (b.len() == 8).then(|| [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
            }
        };
        let len = it.next()?.parse().ok()?;
        let data = unhex(it.next().unwrap_or(""));
        Some(Packet {
            no,
            device: device.to_string(),
            t_us,
            dir_in,
            ep,
            kind,
            class,
            setup,
            len,
            data,
        })
    }
}

fn unhex(h: &str) -> Vec<u8> {
    let b = h.as_bytes();
    (0..b.len() / 2)
        .filter_map(|i| {
            std::str::from_utf8(&b[i * 2..i * 2 + 2])
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
        })
        .collect()
}

/// What a capture has seen so far. Kept in memory only.
#[derive(Clone, Default)]
pub struct CaptureView {
    pub live: bool,
    pub status: String,
    /// What it typed: characters as typed, special keys and shortcuts as `[WIN+R]`.
    pub typed: String,
    pub keys: u32,
    /// Other activity (mouse, raw reports, steps), newest last, capped.
    pub notes: Vec<String>,
    pub failed: bool,
    /// Storage read through the capture driver (read-only SCSI, nothing mounted).
    pub disks: Vec<CapDisk>,
    pub volumes: Vec<CapVolume>,
    /// Shared so the UI can hold a copy of the view each frame without copying the list.
    pub files: std::sync::Arc<Vec<CapFile>>,
    /// Space outside any file system, with whether data was found there.
    pub gaps: Vec<CapGap>,
    /// Files past the cap, not kept.
    pub files_dropped: u32,
    pub disk_notes: Vec<String>,
    /// Running in the sandbox VM (real drivers) rather than under the capture driver.
    pub sandbox: bool,
    /// What a fake network adapter sent: "proto  summary  [flags]", newest last, capped.
    pub net: Vec<String>,
    /// Attack signals seen in its network traffic (dhcp-offer, route-hijack, ...).
    pub net_flags: std::collections::BTreeSet<String>,
    /// What a serial port printed.
    pub serial: String,
    /// Microsoft Defender's detections in the stick's files: (path on the stick, threat).
    pub av: Vec<(u8, usize, String, String)>,
    /// Files Defender scanned whole and found nothing in: (unit, volume, path). Anything not
    /// here and not in `av` was not scanned (cut, skipped, deleted, or no scan ran).
    pub av_ok: std::collections::HashSet<(u8, usize, String)>,
    /// Defender's scan finished: files scanned, detections, complete or partial.
    pub av_done: Option<(u32, u32, bool)>,
    /// The reader said its listing was cut short (an INCOMPLETE line, or a note marked
    /// "incomplete: "). A flag, so no cap on stored notes can lose it.
    pub incomplete: bool,
}

#[derive(Clone, Debug, Default)]
pub struct CapDisk {
    pub lun: u8,
    pub vendor: String,
    pub product: String,
    pub revision: String,
    pub blocks: u64,
    pub block_size: u32,
    pub device_type: u8,
    pub removable: bool,
    /// Why it could not be read ("" = read).
    pub error: String,
}

#[derive(Clone, Debug, Default)]
pub struct CapVolume {
    pub lun: u8,
    pub index: usize,
    pub scheme: String,
    pub part_type: String,
    pub fs: String,
    pub start: u64,
    pub sectors: u64,
    pub label: String,
    /// A partition Windows hides or gives no letter (hidden type, GPT attributes, EFI...).
    pub hidden: bool,
    pub part_name: String,
    /// What the partition table and the file system say about it, in order.
    pub meta: Vec<(String, String)>,
}

/// Space outside any file system: unallocated, before or after the partitions, or the slack
/// between a file system's end and its partition's end. `nonzero`: data was found there.
#[derive(Clone, Debug, Default)]
pub struct CapGap {
    pub lun: u8,
    pub start: u64,
    pub sectors: u64,
    pub kind: String,
    pub nonzero: bool,
    pub sampled: u64,
}

#[derive(Clone, Debug, Default)]
pub struct CapFile {
    pub lun: u8,
    pub volume: usize,
    pub path: String,
    pub dir: bool,
    pub size: u64,
    pub hidden: bool,
    pub system: bool,
    pub modified: String,
    pub flags: Vec<String>,
    pub created: String,
    pub accessed: String,
    /// Attribute letters as the file system stores them (R H S A D C E T O P L).
    pub attrs: String,
    /// A deleted entry still on the stick.
    pub deleted: bool,
}

impl CaptureView {
    /// The stick's listing is incomplete: a limit, budget, loop or read error cut it short
    /// (the parser prefixes those notes with "incomplete: "), files were dropped, or a unit
    /// could not be read at all. Whatever was not listed can't be called clean.
    pub fn listing_incomplete(&self) -> bool {
        self.incomplete || self.files_dropped > 0 || self.disks.iter().any(|d| !d.error.is_empty())
    }
}

impl CapDisk {
    fn parse(t: &str) -> Option<CapDisk> {
        let f: Vec<&str> = t.split('\t').collect();
        Some(CapDisk {
            lun: f.first()?.parse().ok()?,
            vendor: f.get(1)?.to_string(),
            product: f.get(2)?.to_string(),
            revision: f.get(3)?.to_string(),
            blocks: f.get(4)?.parse().unwrap_or(0),
            block_size: f.get(5)?.parse().unwrap_or(0),
            device_type: f.get(6)?.parse().unwrap_or(0),
            removable: f.get(7) == Some(&"true"),
            error: f.get(8).map(|s| s.to_string()).unwrap_or_default(),
        })
    }
}

impl CapVolume {
    fn parse(t: &str) -> Option<CapVolume> {
        let f: Vec<&str> = t.split('\t').collect();
        Some(CapVolume {
            lun: f.first()?.parse().ok()?,
            index: f.get(1)?.parse().ok()?,
            scheme: f.get(2)?.to_string(),
            part_type: f.get(3)?.to_string(),
            fs: f.get(4)?.to_string(),
            start: f.get(5)?.parse().unwrap_or(0),
            sectors: f.get(6)?.parse().unwrap_or(0),
            label: f.get(7).map(|s| s.to_string()).unwrap_or_default(),
            hidden: f.get(8) == Some(&"true"),
            part_name: f.get(9).map(|s| s.to_string()).unwrap_or_default(),
            meta: Vec::new(),
        })
    }
}

impl CapGap {
    fn parse(t: &str) -> Option<CapGap> {
        let f: Vec<&str> = t.split('\t').collect();
        Some(CapGap {
            lun: f.first()?.parse().ok()?,
            start: f.get(1)?.parse().ok()?,
            sectors: f.get(2)?.parse().ok()?,
            kind: f.get(3)?.to_string(),
            nonzero: f.get(4) == Some(&"true"),
            sampled: f.get(5).and_then(|v| v.parse().ok()).unwrap_or(0),
        })
    }
}

impl CapFile {
    fn parse(t: &str) -> Option<CapFile> {
        let f: Vec<&str> = t.split('\t').collect();
        Some(CapFile {
            lun: f.first()?.parse().ok()?,
            volume: f.get(1)?.parse().ok()?,
            path: f.get(2)?.to_string(),
            dir: f.get(3) == Some(&"true"),
            size: f.get(4)?.parse().unwrap_or(0),
            hidden: f.get(5) == Some(&"true"),
            system: f.get(6) == Some(&"true"),
            modified: f.get(7).map(|s| s.to_string()).unwrap_or_default(),
            flags: f
                .get(8)
                .map(|s| {
                    s.split(',')
                        .filter(|x| !x.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default(),
            created: f.get(9).map(|s| s.to_string()).unwrap_or_default(),
            accessed: f.get(10).map(|s| s.to_string()).unwrap_or_default(),
            attrs: f.get(11).map(|s| s.to_string()).unwrap_or_default(),
            deleted: f.get(12) == Some(&"true"),
        })
    }
}

/// IfaceClass as an orderable key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct IfaceClassKey(pub u8);

impl IfaceClassKey {
    pub fn of(c: IfaceClass) -> Self {
        IfaceClassKey(c as u8)
    }
}

impl DeviceEntry {
    pub fn new(id: String, origin: Origin, first_seen: String, dirty_since: u64) -> DeviceEntry {
        DeviceEntry {
            id,
            origin,
            present: true,
            first_seen,
            surfaces: BTreeSet::new(),
            report: None,
            inspecting: false,
            dirty_since: Some(dirty_since),
            identity_changed: None,
            keys_while_held: 0,
            burst: None,
            held_keyboard: false,
            letters: String::new(),
            gone_at: None,
            switched_off: false,
            capture: None,
        }
    }
    pub fn title(&self) -> String {
        self.report
            .as_ref()
            .map(|r| r.title.clone())
            .unwrap_or_else(|| short_id(&self.id))
    }
    pub fn behaviour(&self) -> Behaviour {
        Behaviour {
            is_new: self.origin == Origin::New,
            keys_while_held: self.keys_while_held,
            typing_burst: self.burst.is_some(),
            burst_avg_ms: self.burst.map(|b| b.1),
        }
    }
}

/// "VID:PID" of an instance ID (timeline details), or the ID itself.
pub fn vid_pid_of(id: &str) -> String {
    let (v, p, _) = device::report::parse_ids(id);
    match (v, p) {
        (Some(v), Some(p)) => format!("{v:04X}:{p:04X}"),
        _ => id.to_string(),
    }
}

pub fn short_id(id: &str) -> String {
    let (v, p, _) = device::report::parse_ids(id);
    match (v, p) {
        (Some(v), Some(p)) => format!("USB device {v:04X}:{p:04X}"),
        _ => id.to_string(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RowIcon {
    Check,
    Info,
    Warn,
    Danger,
    Lock,
    ArrowIn,
    ArrowOut,
    Volume,
    Keycap,
    Shield,
}

pub struct TimelineRow {
    pub clock: String,
    pub stamp: String,
    pub icon: RowIcon,
    pub title: String,
    pub detail: String,
    pub tone: u8, // 0 normal, 1 caution, 2 danger, 3 good
}

pub struct Hold {
    /// Keys that got through just before the hold (memory only).
    pub slipped: Vec<KeyEvent>,
    pub reason: BlockReason,
    pub started_clock: String,
    pub started_tick: u64,
    pub ended_clock: Option<String>,
    pub keys: Vec<KeyEvent>,
    pub threat: bool,
    pub released: bool,
    /// Decoded view of `keys`, rebuilt only when keys were added (drawn every frame).
    cache: RefCell<HoldStats>,
}

#[derive(Default)]
struct HoldStats {
    len: usize,
    tokens: Rc<Vec<Token>>,
    downs: usize,
    median: Option<u64>,
}

impl Hold {
    pub fn new(
        reason: BlockReason,
        started_clock: String,
        started_tick: u64,
        slipped: Vec<KeyEvent>,
    ) -> Hold {
        Hold {
            slipped,
            reason,
            started_clock,
            started_tick,
            ended_clock: None,
            keys: Vec::new(),
            threat: reason.is_threat(),
            released: false,
            cache: RefCell::default(),
        }
    }
    fn stats(&self) -> std::cell::Ref<'_, HoldStats> {
        if self.cache.borrow().len != self.keys.len() {
            let downs: Vec<u64> = self.keys.iter().filter(|k| !k.up).map(|k| k.tick).collect();
            let median = (downs.len() >= 3).then(|| {
                let mut gaps: Vec<u64> = downs
                    .windows(2)
                    .map(|w| w[1].saturating_sub(w[0]))
                    .collect();
                gaps.sort_unstable();
                gaps[gaps.len() / 2]
            });
            *self.cache.borrow_mut() = HoldStats {
                len: self.keys.len(),
                tokens: Rc::new(keymap::decode(&self.keys)),
                downs: downs.len(),
                median,
            };
        }
        self.cache.borrow()
    }
    pub fn tokens(&self) -> Rc<Vec<Token>> {
        self.stats().tokens.clone()
    }
    pub fn keydowns(&self) -> usize {
        self.stats().downs
    }
    /// Median gap between key-downs (ms), from the hook's tick stamps.
    pub fn median_gap_ms(&self) -> Option<u64> {
        self.stats().median
    }
}

pub struct Toast {
    pub title: String,
    pub body: String,
    pub tone: u8,
    pub at: u64,
    pub show_keys: bool,
}

pub struct Model {
    pub devices: Vec<DeviceEntry>,
    pub selected: Option<String>,
    pub timeline: VecDeque<TimelineRow>,
    pub hold: Option<Hold>,
    pub last_hold: Option<Hold>,
    pub unlock_code: Option<u32>,
    pub selftest: Option<(bool, String, bool)>,
    pub hook_ok: bool,
    pub watch_ok: bool,
    pub baseline: usize,
    pub armed_clock: Option<String>,
    pub toast: Option<Toast>,
    pub takeover: bool,
    pub muted: bool,
    pub events_total: usize,
    pub notes: Vec<String>,
    pub trusted_now: Vec<String>,
    pub gate: crate::gate::GateState,
    /// Slipped keys that arrived before their hold's BlockStart event.
    pub pending_slipped: Vec<KeyEvent>,
    pub gate_busy: bool,
    /// USB transfers seen by captures (newest last, at most 50 000), and how many ever.
    pub packets: VecDeque<Packet>,
    pub packets_total: u64,
    pub gate_polled: u64,
    /// Devices the user chose to keep blocked this session (the card collapses).
    pub gate_dismissed: BTreeSet<String>,
    /// Devices already announced (window brought forward once per device).
    pub gate_announced: BTreeSet<String>,
    /// The device an approval is running for, and the last outcome per device.
    pub gate_inflight: Option<String>,
    pub gate_outcome: Option<(String, bool, String)>,
    /// Storage hardening state (registry), polled with the gate state.
    pub hardening_on: bool,
    /// Sample data (`--demo`): nothing is polled or re-inspected.
    pub frozen: bool,
    /// Removed from the list while still plugged in (upper-case IDs): interface churn does not
    /// bring them back; unplugging and plugging in again does.
    hidden: BTreeSet<String>,
    /// Trusted with right-click "Trust" but without a unique serial: until it is unplugged
    /// (upper-case IDs; not saved).
    pub trusted_session: BTreeSet<String>,
    req_tx: Sender<(String, Behaviour)>,
    res_rx: Receiver<(String, Arc<DeviceReport>)>,
}

impl Model {
    /// The live model: present USB devices, inspected on a worker thread.
    pub fn new(ctx: eframe::egui::Context) -> Model {
        let mut m = Model::blank(ctx);
        m.gate = crate::gate::state();
        m.hardening_on = crate::hardening::Toggle::ALL.iter().all(|t| t.is_on());
        let clock = crate::win::local_clock()[..5].to_string();
        for id in device::present_usb_devices() {
            m.devices
                .push(DeviceEntry::new(id, Origin::Baseline, clock.clone(), 0));
        }
        m.selected = m.devices.first().map(|d| d.id.clone());
        m
    }

    /// An empty model that reads nothing from the system (filled by the caller).
    pub fn blank(ctx: eframe::egui::Context) -> Model {
        let (req_tx, req_rx) = channel::<(String, Behaviour)>();
        let (res_tx, res_rx) = channel::<(String, Arc<DeviceReport>)>();
        let _ = std::thread::Builder::new()
            .name("notsobadusb-inspect".into())
            .spawn(move || {
                while let Ok((id, b)) = req_rx.recv() {
                    let r = Arc::new(device::inspect(&id, &b));
                    if res_tx.send((id, r)).is_err() {
                        break;
                    }
                    ctx.request_repaint();
                }
            });
        Model {
            devices: Vec::new(),
            selected: None,
            timeline: VecDeque::new(),
            hold: None,
            last_hold: None,
            unlock_code: None,
            selftest: None,
            hook_ok: false,
            watch_ok: false,
            baseline: 0,
            armed_clock: None,
            toast: None,
            takeover: false,
            muted: false,
            events_total: 0,
            notes: Vec::new(),
            trusted_now: Vec::new(),
            gate: crate::gate::GateState::default(),
            pending_slipped: Vec::new(),
            gate_busy: false,
            packets: VecDeque::new(),
            packets_total: 0,
            gate_polled: tick_ms(),
            gate_dismissed: BTreeSet::new(),
            gate_announced: BTreeSet::new(),
            gate_inflight: None,
            gate_outcome: None,
            hardening_on: false,
            frozen: false,
            hidden: BTreeSet::new(),
            trusted_session: BTreeSet::new(),
            req_tx,
            res_rx,
        }
    }

    /// Takes a device off the list. If it was selected, the next one is selected. A device
    /// that is still plugged in comes back when it is plugged in again.
    pub fn remove_device(&mut self, id: &str) {
        let Some(i) = self
            .devices
            .iter()
            .position(|d| d.id.eq_ignore_ascii_case(id))
        else {
            return;
        };
        let d = self.devices.remove(i);
        if d.present {
            self.hidden.insert(d.id.to_uppercase());
        }
        if self
            .selected
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case(id))
        {
            self.selected = self
                .devices
                .get(i)
                .or_else(|| self.devices.last())
                .map(|d| d.id.clone());
        }
    }

    pub fn device(&self, id: &str) -> Option<&DeviceEntry> {
        self.devices.iter().find(|d| d.id.eq_ignore_ascii_case(id))
    }
    pub fn device_mut(&mut self, id: &str) -> Option<&mut DeviceEntry> {
        self.devices
            .iter_mut()
            .find(|d| d.id.eq_ignore_ascii_case(id))
    }
    pub fn selected_device(&self) -> Option<&DeviceEntry> {
        self.selected.as_deref().and_then(|s| self.device(s))
    }

    fn push_row(
        &mut self,
        s: &Stamped,
        icon: RowIcon,
        title: impl Into<String>,
        detail: impl Into<String>,
        tone: u8,
    ) {
        self.timeline.push_front(TimelineRow {
            clock: s.clock.clone(),
            stamp: s.stamp.clone(),
            icon,
            title: title.into(),
            detail: detail.into(),
            tone,
        });
        if self.timeline.len() > 500 {
            self.timeline.pop_back();
        }
    }

    /// Re-inspect devices whose state settled; collect finished reports.
    pub fn pump(&mut self) {
        while let Ok((id, r)) = self.res_rx.try_recv() {
            if let Some(d) = self.device_mut(&id) {
                d.inspecting = false;
                d.report = Some(r);
            }
        }
        if self.frozen {
            return;
        }
        let now = tick_ms();
        // Gate status follows outside changes too (boot self-test, tamper, helper cleanup).
        if !self.gate_busy && now.saturating_sub(self.gate_polled) >= 3_000 {
            self.gate_polled = now;
            self.gate = crate::gate::state();
            self.hardening_on = crate::hardening::Toggle::ALL.iter().all(|t| t.is_on());
        }
        let mut todo = Vec::new();
        for d in self.devices.iter_mut() {
            if d.inspecting || !d.present {
                continue;
            }
            if let Some(t) = d.dirty_since {
                if now.saturating_sub(t) >= 500 {
                    d.dirty_since = None;
                    d.inspecting = true;
                    todo.push((d.id.clone(), d.behaviour()));
                }
            }
        }
        for t in todo {
            let _ = self.req_tx.send(t);
        }
    }

    pub fn needs_pump(&self) -> bool {
        !self.frozen
            && self
                .devices
                .iter()
                .any(|d| d.inspecting || (d.present && d.dirty_since.is_some()))
    }

    pub fn reinspect(&mut self, id: &str) {
        if let Some(d) = self.device_mut(id) {
            d.dirty_since = Some(0);
        }
    }

    pub fn apply(&mut self, s: Stamped) {
        self.events_total += 1;
        match &s.ev {
            Event::Armed { baseline } => {
                self.baseline = *baseline;
                self.armed_clock = Some(s.clock[..5].to_string());
                for d in self.devices.iter_mut() {
                    if d.present {
                        d.origin = Origin::Baseline;
                    }
                }
                self.push_row(
                    &s,
                    RowIcon::Shield,
                    "Shield armed",
                    format!("{baseline} devices"),
                    3,
                );
            }
            Event::Disarmed => {
                self.armed_clock = None;
                self.unlock_code = None;
                self.takeover = false;
                for d in self.devices.iter_mut() {
                    d.held_keyboard = false;
                }
                self.push_row(&s, RowIcon::Info, "Shield off", "", 1);
            }
            Event::HookInstalled { ok, err } => {
                self.hook_ok = *ok;
                if !ok {
                    self.push_row(
                        &s,
                        RowIcon::Danger,
                        "Keyboard hook failed",
                        format!("SetWindowsHookEx error {err}"),
                        2,
                    );
                }
            }
            Event::WatchRegistered { ok } => self.watch_ok = *ok,
            Event::SelfTest { ok, elevated_fg } => {
                self.selftest = Some((*ok, s.clock[..5].to_string(), *elevated_fg));
                if !ok {
                    let why = if *elevated_fg {
                        "an elevated window is in front (UIPI hides keys from the hook)"
                    } else {
                        "hook did not see the test key; re-installing"
                    };
                    self.push_row(&s, RowIcon::Warn, "Self-test failed", why, 1);
                }
            }
            Event::Iface(i) => {
                // A device that was already connected when the app started was never seen
                // arriving, so its removal carries no root: its own USB-device interface names it.
                let root = i
                    .usb_root
                    .clone()
                    .or_else(|| (i.class == IfaceClass::UsbDevice).then(|| i.instance.clone()));
                if let Some(root) = root {
                    let unplugged = !i.arrival
                        && i.class == IfaceClass::UsbDevice
                        && i.instance.eq_ignore_ascii_case(&root);
                    let up = root.to_uppercase();
                    // Temporary trust ends at unplug, listed or not.
                    if unplugged {
                        self.trusted_session.remove(&up);
                    }
                    if self.hidden.contains(&up) {
                        // Taken off the list by the user: back only after a real unplug.
                        if unplugged {
                            self.hidden.remove(&up);
                        }
                        return;
                    }
                    let clock = s.clock[..5].to_string();
                    let exists = self.device(&root).is_some();
                    if i.arrival && !exists {
                        self.devices.insert(
                            0,
                            DeviceEntry::new(root.clone(), Origin::New, clock.clone(), tick_ms()),
                        );
                        self.selected = Some(root.clone());
                        self.push_row(
                            &s,
                            RowIcon::ArrowIn,
                            "Device connected",
                            format!("{} · {}", vid_pid_of(&root), i.class.label().to_lowercase()),
                            0,
                        );
                    }
                    if let Some(d) = self.device_mut(&root) {
                        if i.arrival {
                            d.present = true;
                            d.gone_at = None;
                            d.surfaces.insert(IfaceClassKey::of(i.class));
                            if i.class == IfaceClass::Keyboard && i.is_new {
                                d.held_keyboard = true;
                            }
                            d.dirty_since = Some(tick_ms());
                        } else if unplugged {
                            d.present = false;
                            d.identity_changed = None;
                            d.held_keyboard = false;
                            d.gone_at = Some(clock);
                        }
                    }
                    if unplugged {
                        self.trusted_session.remove(&up);
                        self.push_row(
                            &s,
                            RowIcon::ArrowOut,
                            "Device disconnected",
                            vid_pid_of(&root),
                            0,
                        );
                    }
                }
            }
            Event::Volume { arrival, letters } => {
                if *arrival {
                    self.push_row(
                        &s,
                        RowIcon::Volume,
                        format!("Drive {letters}: mounted"),
                        "",
                        0,
                    );
                    // Attribute to the most recent new storage device.
                    if let Some(d) = self
                        .devices
                        .iter_mut()
                        .find(|d| d.origin == Origin::New && d.present)
                    {
                        d.letters = letters.clone();
                        d.dirty_since = Some(tick_ms());
                    }
                }
            }
            Event::BlockStart { reason, .. } => {
                self.hold = Some(Hold::new(
                    *reason,
                    s.clock.clone(),
                    s.tick,
                    std::mem::take(&mut self.pending_slipped),
                ));
                // A routine settle hold gets a row only if something was typed (see BlockEnd).
                if reason.is_threat() {
                    self.push_row(&s, RowIcon::Lock, "Keyboard held", reason.label(), 2);
                    self.takeover = true;
                }
            }
            Event::BlockExtended { reason, .. } => {
                if let Some(h) = self.hold.as_mut() {
                    if reason.is_threat() {
                        h.threat = true;
                        h.reason = *reason;
                        self.takeover = true;
                    }
                }
            }
            Event::BlockEnd {
                keys,
                threat,
                released,
            } => {
                if let Some(mut h) = self.hold.take() {
                    h.ended_clock = Some(s.clock.clone());
                    h.released = *released;
                    let human = h.median_gap_ms().map(|m| m >= 60).unwrap_or(true);
                    // Nothing typed and no threat: nothing to report.
                    if *threat || *keys > 0 {
                        let (title, tone) = if *threat {
                            ("Hold ended · threat", 2)
                        } else if human {
                            ("Hold ended · typed by a person", 3)
                        } else {
                            ("Hold ended · machine-speed keys", 2)
                        };
                        // One row; the keys themselves are in LAST HOLD (no toast repeating it).
                        self.push_row(
                            &s,
                            if tone == 2 {
                                RowIcon::Danger
                            } else {
                                RowIcon::Check
                            },
                            title,
                            format!("{keys} keys not delivered"),
                            tone,
                        );
                    }
                    self.last_hold = Some(h);
                }
                self.takeover = false;
                self.unlock_code = None;
            }
            Event::Key(k) => {
                if let Some(h) = self.hold.as_mut() {
                    if h.keys.len() < 20_000 {
                        h.keys.push(*k);
                    }
                }
                // Attribute to held devices (the hook cannot tell keyboards apart).
                if !k.up {
                    for d in self
                        .devices
                        .iter_mut()
                        .filter(|d| d.held_keyboard && d.present)
                    {
                        d.keys_while_held += 1;
                    }
                }
            }
            Event::Burst { rule, ms } => {
                self.push_row(
                    &s,
                    RowIcon::Danger,
                    "Typing rule fired",
                    format!("{} · {ms} ms", rule.label()),
                    2,
                );
                for d in self.devices.iter_mut().filter(|d| {
                    d.origin == Origin::New
                        && d.present
                        && d.surfaces
                            .contains(&IfaceClassKey::of(IfaceClass::Keyboard))
                }) {
                    d.burst = Some((*rule, *ms));
                    d.dirty_since = Some(tick_ms());
                }
                self.takeover = true;
            }
            Event::UnlockCode(c) => self.unlock_code = Some(*c),
            Event::Slipped(keys) => {
                let n = keys.iter().filter(|k| !k.up).count();
                let text = keymap::to_plain(&keymap::decode(keys));
                self.push_row(
                    &s,
                    RowIcon::Danger,
                    format!("{n} keys got through first"),
                    text.replace('\n', " "),
                    2,
                );
                match self.hold.as_mut() {
                    Some(h) => h.slipped.extend(keys.iter().copied()),
                    // The rule fired before its BlockStart reached us: attach to that hold.
                    None => self.pending_slipped.extend(keys.iter().copied()),
                }
            }
            Event::CodeAccepted(_) => {
                self.unlock_code = None;
                self.push_row(&s, RowIcon::Check, "Keyboard allowed with its code", "", 3);
            }
            Event::Pinned { root, .. } => {
                if let Some(d) = self.device_mut(root) {
                    d.identity_changed = None;
                }
            }
            Event::KeyboardsTrusted(ids) => {
                self.trusted_now.extend(ids.iter().cloned());
                for d in self.devices.iter_mut() {
                    d.held_keyboard = false;
                }
            }
            Event::LockWorkstation { why } => {
                self.push_row(&s, RowIcon::Lock, "Workstation locked", *why, 2)
            }
            Event::Alert {
                level,
                class,
                instance,
            } => {
                let (tone, icon) = if *level == AlertLevel::Danger {
                    (2, RowIcon::Danger)
                } else {
                    (1, RowIcon::Warn)
                };
                self.push_row(
                    &s,
                    icon,
                    format!("New {}", class.label().to_lowercase()),
                    vid_pid_of(instance),
                    tone,
                );
            }
            Event::KeyboardGone { instance } => {
                self.push_row(
                    &s,
                    RowIcon::ArrowOut,
                    "Unknown keyboard removed",
                    vid_pid_of(instance),
                    0,
                );
                if self
                    .hold
                    .as_ref()
                    .map(|h| h.reason == BlockReason::NewKeyboard)
                    .unwrap_or(false)
                {
                    self.takeover = false;
                }
            }
            Event::Note(n) => self.notes.push(n.clone()),
            Event::Enumerated {
                usb_root: Some(root),
                ..
            } => {
                if self.hidden.contains(&root.to_uppercase()) {
                    return;
                }
                if self.device(root).is_none() {
                    self.devices.insert(
                        0,
                        DeviceEntry::new(
                            root.clone(),
                            Origin::New,
                            s.clock[..5].to_string(),
                            tick_ms(),
                        ),
                    );
                    self.selected = Some(root.clone());
                    self.push_row(
                        &s,
                        RowIcon::ArrowIn,
                        "Device connected",
                        vid_pid_of(root),
                        0,
                    );
                } else if let Some(d) = self.device_mut(root) {
                    d.present = true;
                    d.gone_at = None;
                    d.dirty_since = Some(tick_ms());
                }
            }
            Event::Enumerated { .. } => {}
            Event::GateResult {
                action,
                ok,
                message,
            } => {
                let (icon, tone) = if *ok {
                    (RowIcon::Check, 3)
                } else {
                    (RowIcon::Warn, 1)
                };
                self.push_row(&s, icon, format!("Gate · {action}"), message.clone(), tone);
                self.gate_busy = false;
                if action == "approve" {
                    if let Some(dev) = self.gate_inflight.take() {
                        self.gate_outcome = Some((dev, *ok, message.clone()));
                    }
                }
                self.gate = crate::gate::state();
                for d in self.devices.iter_mut().filter(|d| d.present) {
                    d.dirty_since = Some(tick_ms());
                }
            }
            Event::IdentityChanged { root, why } => {
                if let Some(d) = self.device_mut(root) {
                    d.identity_changed = Some(why);
                    d.dirty_since = Some(tick_ms());
                }
                self.selected = Some(root.clone());
                self.push_row(&s, RowIcon::Danger, "Not the device you trusted", *why, 2);
            }
            Event::SwitchedOff { root, class } => {
                if let Some(d) = self.device_mut(root) {
                    d.switched_off = true;
                    d.dirty_since = Some(tick_ms());
                }
                self.selected = Some(root.clone());
                self.push_row(
                    &s,
                    RowIcon::Lock,
                    "Device switched off",
                    format!("untrusted {}", class.label().to_lowercase()),
                    2,
                );
            }
            Event::SwitchedOffEnded { root, allowed } => {
                if let Some(d) = self.device_mut(root) {
                    d.switched_off = false;
                    d.dirty_since = Some(tick_ms());
                }
                self.push_row(
                    &s,
                    if *allowed {
                        RowIcon::Check
                    } else {
                        RowIcon::ArrowOut
                    },
                    if *allowed {
                        "Device allowed"
                    } else {
                        "Switched-off device unplugged"
                    },
                    vid_pid_of(root),
                    if *allowed { 3 } else { 0 },
                );
            }
            Event::Capture { root, kind, text } if kind == "PKT" => {
                self.packets_total += 1;
                if let Some(p) = Packet::parse(self.packets_total, root, text) {
                    if self.packets.len() >= 50_000 {
                        self.packets.pop_front();
                    }
                    self.packets.push_back(p);
                }
            }
            Event::Capture { root, kind, text } => {
                if let Some(d) = self.device_mut(root) {
                    let c = d.capture.get_or_insert_with(CaptureView::default);
                    match kind.as_str() {
                        "KEY" => {
                            c.keys += 1;
                            if c.typed.chars().count() < 20_000 {
                                if text.chars().count() == 1 {
                                    c.typed.push_str(text);
                                } else {
                                    c.typed.push_str(&format!("[{text}]"));
                                    if text == "ENTER" {
                                        c.typed.push('\n');
                                    }
                                }
                            }
                        }
                        "STATUS" => {
                            c.live = true;
                            c.status = text.clone();
                            c.notes.push(text.clone());
                        }
                        "MOUSE" | "RAW" | "KMSG" => c.notes.push(text.clone()),
                        "MODE" => c.sandbox = text == "sandbox",
                        "AV" => {
                            let f: Vec<&str> = text.splitn(4, '\t').collect();
                            if let (Some(l), Some(v), Some(p), Some(t)) = (
                                f.first().and_then(|x| x.parse::<u8>().ok()),
                                f.get(1).and_then(|x| x.parse::<usize>().ok()),
                                f.get(2),
                                f.get(3),
                            ) {
                                if c.av.len() < 1000 {
                                    c.av.push((l, v, p.to_string(), t.to_string()));
                                }
                            }
                        }
                        "AVOK" => {
                            let f: Vec<&str> = text.splitn(3, '\t').collect();
                            if let (Some(l), Some(v), Some(p)) = (
                                f.first().and_then(|x| x.parse::<u8>().ok()),
                                f.get(1).and_then(|x| x.parse::<usize>().ok()),
                                f.get(2),
                            ) {
                                if c.av_ok.len() < 20_000 {
                                    c.av_ok.insert((l, v, p.to_string()));
                                }
                            }
                        }
                        "AVDONE" => {
                            let f: Vec<&str> = text.split('\t').collect();
                            let n = |i: usize| f.get(i).and_then(|v| v.parse().ok()).unwrap_or(0);
                            c.av_done = Some((n(1), n(2), f.get(3) == Some(&"complete")));
                        }
                        "ATTACHED" => {
                            c.live = true;
                            c.status = format!("attached in the VM: {}", text.replace('\t', "  "));
                            c.notes.push(c.status.clone());
                        }
                        "NET" => {
                            let mut f = text.splitn(3, '\t');
                            let (proto, sum, flags) = (
                                f.next().unwrap_or(""),
                                f.next().unwrap_or(""),
                                f.next().unwrap_or(""),
                            );
                            for fl in flags.split(',').filter(|x| !x.is_empty()) {
                                c.net_flags.insert(fl.to_string());
                            }
                            if c.net.len() >= 2000 {
                                c.net.drain(..500);
                            }
                            c.net.push(if flags.is_empty() {
                                format!("{proto}  {sum}")
                            } else {
                                format!("{proto}  {sum}  [{flags}]")
                            });
                        }
                        "SERIAL" => {
                            if c.serial.len() < 200_000 {
                                c.serial.push_str(text);
                                c.serial.push('\n');
                            }
                        }
                        "DISK" => {
                            if let Some(d) = CapDisk::parse(text) {
                                c.disks.retain(|x| x.lun != d.lun);
                                c.disks.push(d);
                            }
                        }
                        "VOL" => {
                            if let Some(v) = CapVolume::parse(text) {
                                c.volumes.push(v);
                            }
                        }
                        "VMETA" => {
                            let f: Vec<&str> = text.splitn(4, '\t').collect();
                            if let (Some(l), Some(i), Some(k), Some(v)) = (
                                f.first().and_then(|x| x.parse::<u8>().ok()),
                                f.get(1).and_then(|x| x.parse::<usize>().ok()),
                                f.get(2),
                                f.get(3),
                            ) {
                                if let Some(vol) =
                                    c.volumes.iter_mut().find(|x| x.lun == l && x.index == i)
                                {
                                    if vol.meta.len() < 64 {
                                        vol.meta.push((k.to_string(), v.to_string()));
                                    }
                                }
                            }
                        }
                        "GAP" => {
                            if let Some(g) = CapGap::parse(text) {
                                if c.gaps.len() < 256 {
                                    c.gaps.push(g);
                                }
                            }
                        }
                        "FILE" => match CapFile::parse(text) {
                            Some(f) if c.files.len() < 20_000 => {
                                std::sync::Arc::make_mut(&mut c.files).push(f)
                            }
                            Some(_) => c.files_dropped += 1,
                            // A file line we can't read is a file we can't show.
                            None => c.incomplete = true,
                        },
                        "NOTE" | "INCOMPLETE" => {
                            if kind == "INCOMPLETE" || text.contains("incomplete: ") {
                                c.incomplete = true;
                            }
                            if c.disk_notes.len() < 200 {
                                c.disk_notes.push(text.clone());
                            } else if kind == "INCOMPLETE" {
                                // The reason it is incomplete is always kept.
                                c.disk_notes.push(text.clone());
                            }
                        }
                        "DONE" | "ERROR" => {
                            c.live = false;
                            c.failed = kind == "ERROR";
                            c.status = text.clone();
                            c.notes.push(text.clone());
                        }
                        _ => c.live = false, // END: the helper exited
                    }
                    if c.notes.len() > 300 {
                        c.notes.drain(..100);
                    }
                }
                if kind == "DONE" || kind == "ERROR" {
                    let (icon, tone) = if kind == "DONE" {
                        (RowIcon::Check, 3)
                    } else {
                        (RowIcon::Warn, 1)
                    };
                    self.push_row(&s, icon, "Capture ended", text.clone(), tone);
                }
            }
            Event::ShortcutPassed { combo } => {
                self.push_row(
                    &s,
                    RowIcon::Warn,
                    format!("{combo} reached Windows"),
                    "soon after a USB device arrived",
                    1,
                );
            }
            Event::HookLate { count, max_ms } => {
                self.push_row(
                    &s,
                    RowIcon::Danger,
                    "Keyboard hook ran late",
                    format!("{count} keys, up to {max_ms} ms late"),
                    2,
                );
            }
            Event::CodeExhausted => {}
            Event::RunSelfTest | Event::ShowWindow | Event::Tray(_) | Event::Quit => {}
        }
    }
}
