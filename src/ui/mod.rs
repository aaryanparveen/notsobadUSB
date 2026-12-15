//! The notsobadUSB window, custom-painted on egui in the logo's palette and pixel language
//! (docs/assets/logo.svg; components from docs/design).

pub mod art;
pub mod demo;
pub mod dialogs;
pub mod dock;
pub mod export;
pub mod fileexport;
pub mod files;
pub mod gfx;
pub mod inspector;
pub mod packets;
pub mod pcap;
pub mod pixdata;
pub mod png;
pub mod rail;
pub mod safewrite;
pub mod settings_view;
pub mod shot;
pub mod state;
pub mod theme;
pub mod usbdecode;
pub mod widgets;

use std::sync::mpsc::Receiver;

use eframe::egui::{
    self, Align2, Color32, Context, Rect, ResizeDirection, Sense, ViewportCommand, pos2, vec2,
};

use crate::engine::{BlockReason, Engine, Event, Stamped};
use crate::settings::Settings;
use crate::tray::{self, TrayState};
use gfx::{Gfx, Pattern};
use state::Model;
use theme::*;

/// The Format confirmation: what you typed, and whether you confirmed.
#[derive(Clone, Debug, Default)]
pub struct FormatDialog {
    pub device: String,
    pub unit: u16,
    pub label: String,
    pub wipe: bool,
    pub typed: String,
    pub confirmed: bool,
    pub error: Option<String>,
}

/// What a Save As answer is for.
pub enum SaveFor {
    /// One device's report (JSON, with .pcap and .txt beside it).
    Report(String),
    /// These packets (by number), as a Wireshark file.
    Pcap(Vec<u64>),
    /// Files off a stick.
    Files {
        device: String,
        items: Vec<ExportItem>,
    },
}

/// One listed file to export or scan.
#[derive(Clone, Debug)]
pub struct ExportItem {
    pub unit: u16,
    pub volume: usize,
    /// As listed: "\\dir\\name".
    pub path: String,
    /// Where it goes under the folder you chose: its path from the folder you were in.
    pub rel: String,
    /// It came from a folder you picked (so it goes into a folder even if it is alone).
    pub in_folder: bool,
    /// The deleted entry of that path.
    pub deleted: bool,
}

impl ExportItem {
    /// "l" or "d": which entry of the path the helper should read.
    fn which(&self) -> &'static str {
        if self.deleted { "d" } else { "l" }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Descriptors,
    Interfaces,
    Driver,
    Storage,
    Files,
    Properties,
    Dump,
}

/// One frame's read of the shield: the engine's atomics, or fixed values in the demo.
#[derive(Clone, Copy, Debug)]
pub struct Shield {
    pub armed: bool,
    pub blocking: bool,
    pub keyboard_held: bool,
    /// Turning the shield off or quitting now would release a threat.
    pub release_locked: bool,
    pub reason: BlockReason,
    pub remaining_ms: u64,
    /// Time left before Windows locks for a held unknown keyboard.
    pub held_ms: u64,
    pub settle_ms: u64,
    pub lock_ms: u64,
    /// Unlock code on screen (0 = none) and how far it has been typed.
    pub code: u32,
    pub code_typed: u32,
    pub code_misses: u32,
}

impl Shield {
    pub const OFF: Shield = Shield {
        armed: false,
        blocking: false,
        keyboard_held: false,
        release_locked: false,
        reason: BlockReason::NewDevice,
        remaining_ms: 0,
        held_ms: 0,
        settle_ms: 15_000,
        lock_ms: 180_000,
        code: 0,
        code_typed: 0,
        code_misses: 0,
    };

    pub fn read(e: &Engine) -> Shield {
        use std::sync::atomic::Ordering::Relaxed;
        let s = &e.shared;
        Shield {
            armed: e.is_armed(),
            blocking: s.blocking(),
            keyboard_held: s.keyboard_held(),
            release_locked: e.release_locked(),
            reason: s.current_reason(),
            remaining_ms: s.remaining_ms(),
            held_ms: s
                .deadline(BlockReason::NewKeyboard)
                .saturating_sub(crate::win::tick_ms()),
            settle_ms: s.cfg.settle_ms.load(Relaxed) as u64,
            lock_ms: s.cfg.lock_ms.load(Relaxed) as u64,
            code: s.unlock_code.load(Relaxed),
            code_typed: s.code_typed.load(Relaxed),
            code_misses: s.code_misses.load(Relaxed),
        }
    }
}

pub struct App {
    /// `None` in the dev modes (`--demo`, `--shot`): no hook, no watcher, no journal.
    pub engine: Option<Engine>,
    rx: Receiver<Stamped>,
    /// Capture helpers' lines: their own bounded queue (see `engine::capture_queue`), filled by
    /// the helper-reader threads and drained a bounded amount per frame.
    cap_tx: crate::engine::CaptureTx,
    cap_rx: crate::engine::CaptureRx,
    pub model: Model,
    pub gfx: Gfx,
    pub settings: Settings,
    pub tab: Tab,
    /// Ctrl+F text for the Dump tab, and whether its box should take focus this frame.
    pub dump_query: String,
    pub dump_focus: bool,
    /// The Files tab's folder, selection, search and switches.
    pub files_view: files::FilesView,
    /// The Format confirmation, while it is open.
    pub format_dialog: Option<FormatDialog>,
    /// A Save As or folder picker that is open, and what its answer is for.
    pub pending_save: Option<(
        SaveFor,
        std::sync::mpsc::Receiver<Option<std::path::PathBuf>>,
    )>,
    pub new_only: bool,
    pub show_settings: bool,
    quitting: bool,
    was_takeover: bool,
    last_alarm: u64,
    pub prop_filter: String,
    /// The bottom dock (timeline, last hold) folded to its header; kept for the session.
    pub dock_collapsed: bool,
    /// The running capture helper (device ID, process), if any. Only one at a time.
    /// Running capture helpers by device ID (one per captured device).
    pub capture_procs: std::collections::HashMap<String, std::process::Child>,
    /// The packet view (bottom-left button) is open in place of the inspector.
    pub show_packets: bool,
    pub packet_scope_all: bool,
    pub packet_filter: String,
    pub packet_sel: Option<u64>,
    pub packet_cache: packets::PacketCache,
    /// Device selected last frame (a click on the left switches the packet view to it).
    pub packet_last_sel: Option<String>,
    /// The sandbox has its ISO, agent and usbipd-win (checked when the layer is switched).
    pub sandbox_ready: bool,
    /// Where the last pcap was saved, or why it wasn't.
    pub packet_note: Option<String>,
    /// Packet list share of the packet view (the rest is the detail pane); dragged.
    pub packet_split: f32,
    /// Height of the live capture panel in the inspector; dragged (small = collapsed).
    pub cap_h: f32,
    /// When each device's last capture ended (tick ms): no automatic restart right after.
    pub capture_ended: std::collections::HashMap<String, u64>,
    /// The shield as read at the start of this frame.
    pub sh: Shield,
    /// Dev mode (sample data and/or screenshot capture).
    pub dev: Option<shot::Dev>,
}

/// Most capture lines folded into the model per frame (the rest wait for the next one).
const MAX_CAPTURE_LINES_PER_FRAME: usize = 20_000;
/// Longest helper line taken; a longer one is dropped and counted (a FILE or VMETA line is a
/// few hundred bytes, a packet at most about 8 KiB).
const MAX_HELPER_LINE: usize = 1024 * 1024;
/// The helper line kinds the app takes.
const HELPER_KINDS: [&str; 29] = [
    "PROBE",
    "KEYSTATS",
    "AVSEL",
    "STATUS",
    "KEY",
    "MOUSE",
    "RAW",
    "DONE",
    "ERROR",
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
    "AV",
    "AVDONE",
    "AVOK",
    "AVSKIP",
    "VMETA",
    "GAP",
    "FORMATREADY",
    "FORMATDONE",
    "CONTENT",
    "CONTENTEND",
];

fn capture_queue(ctx: &Context) -> (crate::engine::CaptureTx, crate::engine::CaptureRx) {
    let ctx = ctx.clone();
    crate::engine::capture_queue(
        crate::engine::CAPTURE_QUEUE,
        std::sync::Arc::new(move || ctx.request_repaint()),
    )
}

/// One line of at most `max` bytes (its "\n" or "\r\n" removed) into `buf`: `Ok(None)` at the
/// end, `Ok(Some(true))` when the line was longer (the rest of it is read and dropped).
fn read_line_capped(
    r: &mut impl std::io::BufRead,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<Option<bool>> {
    buf.clear();
    let mut long = false;
    let mut any = false;
    loop {
        let avail = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            return Ok(any.then_some(long));
        }
        any = true;
        let (take, end) = match avail.iter().position(|&b| b == b'\n') {
            Some(i) => (i, true),
            None => (avail.len(), false),
        };
        let room = max.saturating_sub(buf.len());
        if take > room {
            long = true;
        }
        buf.extend_from_slice(&avail[..take.min(room)]);
        r.consume(if end { take + 1 } else { take });
        if end {
            break;
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some(long))
}

/// Hands a capture helper's output to the UI, line by line, then END. A packet line meets a
/// full queue by being dropped (and counted); every other line waits for room, so the listing
/// and its verdict lose nothing (the helper just waits). Lines too long to take are dropped and
/// counted. Counts go out as `DROPPED  packets  lines` (lines lost mark the listing incomplete).
fn pump_helper(out: impl std::io::Read, root: &str, q: &crate::engine::CaptureTx) {
    use crate::engine::CaptureFull;
    let mut r = std::io::BufReader::with_capacity(64 * 1024, out);
    let mut buf = Vec::new();
    let (mut pkts, mut lines) = (0u64, 0u64);
    let report = |pkts: &mut u64, lines: &mut u64, wait: bool| {
        if *pkts == 0 && *lines == 0 {
            return;
        }
        let t = format!("{pkts}\t{lines}");
        let sent = if wait {
            q.send(root, "DROPPED", &t)
        } else {
            q.try_send(root, "DROPPED", &t).is_ok()
        };
        if sent {
            (*pkts, *lines) = (0, 0);
        }
    };
    loop {
        match read_line_capped(&mut r, &mut buf, MAX_HELPER_LINE) {
            Ok(None) | Err(_) => break,
            Ok(Some(true)) => {
                if buf.starts_with(b"PKT\t") {
                    pkts += 1;
                } else {
                    lines += 1;
                }
                continue;
            }
            Ok(Some(false)) => {}
        }
        let line = String::from_utf8_lossy(&buf);
        let Some((k, t)) = line.split_once('\t') else {
            continue;
        };
        if !HELPER_KINDS.contains(&k) {
            continue;
        }
        // An export's content goes to its file from here, whole, whatever the queue holds.
        if (k == "CONTENT" || k == "CONTENTEND") && fileexport::take(root, k, t) {
            continue;
        }
        if k == "PKT" {
            match q.try_send(root, k, t) {
                Ok(()) => report(&mut pkts, &mut lines, false),
                Err(CaptureFull::Full) => pkts += 1,
                Err(CaptureFull::Closed) => return,
            }
        } else {
            report(&mut pkts, &mut lines, true);
            if !q.send(root, k, t) {
                return;
            }
        }
    }
    report(&mut pkts, &mut lines, true);
    fileexport::helper_ended(root);
    q.send(root, "END", "");
}

pub const TITLE_H: f32 = 40.0;
pub const RAIL_W: f32 = 320.0;
pub const DOCK_H: f32 = 192.0;
/// The dock folded to its header bar.
pub const DOCK_H_COLLAPSED: f32 = 40.0;

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        engine: Engine,
        rx: Receiver<Stamped>,
        settings: Settings,
    ) -> App {
        install_fonts(&cc.egui_ctx);
        install_style(&cc.egui_ctx);
        {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            if let Ok(h) = cc.window_handle() {
                if let RawWindowHandle::Win32(w) = h.as_raw() {
                    tray::set_main_window(w.hwnd.get() as *mut core::ffi::c_void);
                }
            }
        }
        settings.apply(&engine);
        if settings.start_armed {
            engine.arm();
        }
        let model = Model::new(cc.egui_ctx.clone());
        let sh = Shield::read(&engine);
        let (cap_tx, cap_rx) = capture_queue(&cc.egui_ctx);
        App {
            engine: Some(engine),
            rx,
            cap_tx,
            cap_rx,
            model,
            gfx: Gfx::default(),
            settings,
            tab: Tab::Overview,
            dump_query: String::new(),
            dump_focus: false,
            files_view: Default::default(),
            pending_save: None,
            format_dialog: None,
            new_only: false,
            show_settings: false,
            quitting: false,
            was_takeover: false,
            last_alarm: 0,
            prop_filter: String::new(),
            dock_collapsed: false,
            capture_procs: Default::default(),
            show_packets: false,
            packet_scope_all: true,
            packet_filter: String::new(),
            packet_sel: None,
            packet_cache: Default::default(),
            packet_last_sel: None,
            sandbox_ready: crate::gate::sandbox::missing().is_none(),
            packet_note: None,
            packet_split: 0.56,
            cap_h: 168.0,
            capture_ended: Default::default(),
            sh,
            dev: None,
        }
    }

    /// The window without the shield, for screenshots and demos: nothing is armed, hooked,
    /// journaled or saved, and gate commands do nothing.
    pub fn dev(cc: &eframe::CreationContext<'_>, dev: shot::Dev) -> App {
        install_fonts(&cc.egui_ctx);
        install_style(&cc.egui_ctx);
        let mut settings = Settings {
            close_to_tray: false,
            sounds: false,
            alert_window: false,
            start_with_windows: false,
            ..Settings::default()
        };
        if dev.demo {
            settings.trusted.extend(demo::trusted());
        }
        let (model, sh) = if dev.demo {
            demo::build(cc.egui_ctx.clone(), dev.view)
        } else {
            (Model::new(cc.egui_ctx.clone()), Shield::OFF)
        };
        let (_tx, rx) = std::sync::mpsc::channel();
        let (cap_tx, cap_rx) = capture_queue(&cc.egui_ctx);
        App {
            engine: None,
            rx,
            cap_tx,
            cap_rx,
            model,
            gfx: Gfx::default(),
            settings,
            tab: dev.tab,
            dump_query: dev.find.clone(),
            dump_focus: false,
            pending_save: None,
            files_view: if dev.view == shot::View::File {
                files::FilesView::opened(demo::STICK_ID, (0, 0), "", "\\invoice_2026.pdf.exe")
            } else {
                Default::default()
            },
            format_dialog: (dev.view == shot::View::Format).then(|| FormatDialog {
                device: demo::STICK_ID.to_string(),
                unit: 0,
                label: "USB".into(),
                typed: "ERASE".into(),
                ..Default::default()
            }),
            new_only: false,
            show_settings: dev.view == shot::View::Settings,
            show_packets: dev.view == shot::View::Packets,
            quitting: false,
            was_takeover: false,
            last_alarm: 0,
            prop_filter: String::new(),
            dock_collapsed: dev.fold,
            capture_procs: Default::default(),
            packet_scope_all: true,
            packet_filter: String::new(),
            packet_sel: None,
            packet_cache: Default::default(),
            packet_last_sel: None,
            sandbox_ready: crate::gate::sandbox::missing().is_none(),
            packet_note: None,
            packet_split: 0.56,
            cap_h: if dev.view == shot::View::Stick {
                40.0
            } else {
                168.0
            },
            capture_ended: Default::default(),
            sh,
            dev: Some(dev),
        }
    }

    /// Is this device (root instance ID) trusted by you? Some(true) = saved, Some(false) =
    /// until unplugged (no unique serial), None = not trusted.
    pub fn trust_of(&self, id: &str) -> Option<bool> {
        let up = id.to_uppercase();
        if self.settings.trusted.contains(&up) {
            Some(true)
        } else if self.model.trusted_session.contains(&up) {
            Some(false)
        } else {
            None
        }
    }

    /// Right-click "Untrust": the shield stops trusting it (and its functions), its pin goes,
    /// and the saved settings forget it. An unplugged device is matched by its VID and PID.
    pub fn untrust_device(&mut self, id: &str) {
        let up = id.to_uppercase();
        let mut ids = match &self.engine {
            Some(e) => e.untrust_root(id),
            None => vec![up.clone()],
        };
        // Unplugged: its saved functions can't be walked; they carry its VID and PID.
        if !self.model.device(id).is_some_and(|d| d.present) {
            if let Some(vp) = up.split('\\').nth(1).filter(|s| s.starts_with("VID_")) {
                let vp = vp.split("&MI_").next().unwrap_or(vp).to_string();
                ids.extend(
                    self.settings
                        .trusted
                        .iter()
                        .filter(|t| t.contains(&vp))
                        .cloned(),
                );
            }
        }
        for i in &ids {
            self.settings.trusted.remove(i);
            self.model.trusted_session.remove(i);
        }
        self.settings.pins.remove(&up);
        if let Some(e) = &self.engine {
            e.set_trusted(self.settings.trusted.iter().cloned());
        }
        self.save_settings();
    }

    /// Right-click "Trust": exempt the whole device from the shield for good, and if it is
    /// waiting at the quarantine gate, approve it there for good as well.
    pub fn trust_device(&mut self, id: &str) {
        let Some(engine) = self.engine.clone() else {
            return;
        };
        // Only a device that is plugged in right now: trust is bound to what is there.
        if !self.model.device(id).is_some_and(|d| d.present) {
            return;
        }
        let rep = self
            .model
            .device(id)
            .filter(|d| d.present)
            .and_then(|d| d.report.clone());
        let unique = rep.as_ref().is_some_and(|r| r.serial_is_unique);
        // Shield trust for the whole device (saved by `drain` via Event::KeyboardsTrusted only
        // with a unique serial), and a switched-off device is switched back on.
        engine.trust_root(id);
        if unique {
            // The engine saves the device's functions; the root is saved too so the list can
            // show TRUSTED (a root in the trusted set exempts nothing by itself).
            self.settings.trusted.insert(id.to_uppercase());
            self.save_settings();
        } else {
            self.model.trusted_session.insert(id.to_uppercase());
        }
        if let Some(rep) = rep.filter(|r| r.driverless && self.model.gate.enabled) {
            let fp = crate::gate::fingerprint(&rep);
            self.gate_approve(id, crate::gate::Mode::Full, rep.serial_is_unique, &fp);
        }
    }

    /// Starts a live capture of a device the gate is holding: the installed helper binds
    /// WinUSB in place of its real driver and streams what it sends back over a pipe. Needs the
    /// app to run elevated (the helper is started without a prompt).
    /// Asks the capture helper of `id` for the first bytes of one listed file (read-only; the
    /// helper caps it at 64 KiB). The answer arrives as CONTENT lines into the preview.
    pub fn send_read(
        &mut self,
        id: &str,
        unit: u16,
        volume: usize,
        path: &str,
        deleted: bool,
    ) -> Result<(), String> {
        use std::io::Write;
        let hex: String = path.bytes().map(|b| format!("{b:02x}")).collect();
        if hex.len() > 16_384 {
            return Err("the path is too long to ask for".into());
        }
        let child = self
            .capture_procs
            .get_mut(id)
            .ok_or("the capture is no longer running")?;
        let stdin = child.stdin.as_mut().ok_or("no channel to the helper")?;
        let rid = fileexport::new_id();
        stdin
            .write_all(
                format!(
                    "READ {rid} {unit} {volume} {hex} {}\n",
                    if deleted { "d" } else { "l" }
                )
                .as_bytes(),
            )
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("the helper did not take it: {e}"))?;
        if let Some(c) = self.model.device_mut(id).and_then(|d| d.capture.as_mut()) {
            c.preview = Some(state::Preview {
                id: rid,
                unit,
                volume,
                path: path.to_string(),
                deleted,
                ..Default::default()
            });
        }
        Ok(())
    }

    fn helper_line(&mut self, id: &str, line: &str) -> Result<(), String> {
        use std::io::Write;
        let child = self
            .capture_procs
            .get_mut(id)
            .ok_or("the capture is no longer running")?;
        let stdin = child.stdin.as_mut().ok_or("no channel to the helper")?;
        stdin
            .write_all(line.as_bytes())
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("the helper did not take it: {e}"))
    }

    /// Asks Windows where to save (a file or a folder) on its own thread; [`poll_save`] acts on
    /// the answer. One at a time.
    pub fn ask_save(&mut self, what: SaveFor) {
        if self.pending_save.is_some() {
            return;
        }
        let ask = match &what {
            SaveFor::Report(id) => dialogs::Ask::File(export::default_name(self, id)),
            SaveFor::Pcap(_) => dialogs::Ask::File(format!(
                "notsobadusb-{}.pcap",
                crate::win::local_timestamp().replace([':', '.', ' '], "-")
            )),
            SaveFor::Files { items, .. } if items.len() == 1 && !items[0].in_folder => {
                dialogs::Ask::File(dialogs::safe_file_name(&items[0].rel))
            }
            SaveFor::Files { .. } => dialogs::Ask::Folder,
        };
        self.pending_save = Some((what, dialogs::ask(ask)));
    }

    /// The Save As answer, once there is one: the export starts (or nothing, if cancelled).
    fn poll_save(&mut self, ctx: &Context) {
        let Some((_, rx)) = &self.pending_save else {
            return;
        };
        let answer = match rx.try_recv() {
            Ok(a) => a,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(std::time::Duration::from_millis(150));
                return;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => None,
        };
        let Some((what, _)) = self.pending_save.take() else {
            return;
        };
        let Some(path) = answer else {
            return;
        };
        match what {
            SaveFor::Report(id) => {
                let msg = export::export(self, &id, &path)
                    .unwrap_or_else(|e| format!("export failed: {e}"));
                if let Some(c) = self.model.device_mut(&id).and_then(|d| d.capture.as_mut()) {
                    c.status = msg;
                }
            }
            SaveFor::Pcap(nums) => self.packet_note = Some(packets::save_pcap(self, &nums, &path)),
            SaveFor::Files { device, items } => self.send_export(&device, &items, &path),
        }
    }

    /// Each file streamed from the stick into `dest` (one file: that path; several: that folder,
    /// keeping their folders). Nothing is limited in size or number.
    fn send_export(&mut self, device: &str, items: &[ExportItem], dest: &std::path::Path) {
        let one = items.len() == 1 && !items[0].in_folder;
        // One file: the folder of the name you chose; several: the folder you chose. Checked
        // now (no link on the way), and again for every file as it is written.
        let root = if one {
            dest.parent().map(|p| p.to_path_buf()).unwrap_or_default()
        } else {
            dest.to_path_buf()
        };
        if let Err(e) = safewrite::Dir::open(&root) {
            if let Some(c) = self
                .model
                .device_mut(device)
                .and_then(|d| d.capture.as_mut())
            {
                c.status = format!("export failed: {e}");
            }
            return;
        }
        for it in items {
            let target = if one {
                fileexport::Target {
                    root: root.clone(),
                    dirs: Vec::new(),
                    name: dest
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| dialogs::safe_file_name(&it.rel)),
                    // Save As asked before overwriting it.
                    replace: true,
                }
            } else {
                let mut parts: Vec<String> = it
                    .rel
                    .split('\\')
                    .filter(|p| !p.is_empty())
                    .map(dialogs::safe_file_name)
                    .collect();
                let name = parts.pop().unwrap_or_else(|| "file".into());
                fileexport::Target {
                    root: root.clone(),
                    dirs: parts,
                    name,
                    replace: false,
                }
            };
            let rid = fileexport::new_id();
            fileexport::start(&rid, device, target);
            let hex: String = it.path.bytes().map(|b| format!("{b:02x}")).collect();
            if let Err(e) = self.helper_line(
                device,
                &format!(
                    "EXPORT {rid} {} {} {hex} {}\n",
                    it.unit,
                    it.volume,
                    it.which()
                ),
            ) {
                fileexport::abandon(&rid, &e);
                if let Some(c) = self
                    .model
                    .device_mut(device)
                    .and_then(|d| d.capture.as_mut())
                {
                    c.status = format!("export failed: {e}");
                }
                break;
            }
        }
    }

    /// Defender scans every file of `unit` (its button): copied out read-only into the helper's
    /// throwaway folder, scanned, deleted.
    pub fn send_scan_unit(&mut self, device: &str, unit: u16) {
        let r = self.helper_line(device, &format!("SCANUNIT {unit}\n"));
        if let Some(c) = self
            .model
            .device_mut(device)
            .and_then(|d| d.capture.as_mut())
        {
            match r {
                Ok(()) => {
                    c.av_requested = true;
                    c.av_done.remove(&unit);
                    c.av_skip.remove(&unit);
                    c.av_units_pending.insert(unit);
                }
                Err(e) => c.status = format!("scan not started: {e}"),
            }
        }
    }

    /// Defender scans these files whole (no size limit), in the helper's own throwaway folder.
    pub fn send_scan(&mut self, device: &str, items: &[ExportItem]) {
        for it in items {
            let hex: String = it.path.bytes().map(|b| format!("{b:02x}")).collect();
            if let Err(e) = self.helper_line(
                device,
                &format!("SCAN {} {} {hex} {}\n", it.unit, it.volume, it.which()),
            ) {
                if let Some(c) = self
                    .model
                    .device_mut(device)
                    .and_then(|d| d.capture.as_mut())
                {
                    c.status = format!("scan not started: {e}");
                }
                return;
            }
            if let Some(c) = self
                .model
                .device_mut(device)
                .and_then(|d| d.capture.as_mut())
            {
                c.av_pending.insert((it.unit, it.volume, it.path.clone()));
            }
        }
    }

    /// Sends a confirmed FORMAT to the capture helper of `id` (its stdin pipe, which only this
    /// elevated app holds). The helper checks the code, the size and the unit again.
    pub fn send_format(
        &mut self,
        id: &str,
        unit: u16,
        label: &str,
        wipe: bool,
    ) -> Result<(), String> {
        use std::io::Write;
        let (code, blocks, bs) = self
            .model
            .device(id)
            .and_then(|d| d.capture.as_ref())
            .and_then(|c| c.format_offers.get(&unit).cloned())
            .ok_or("this unit is not offered for formatting (any more)")?;
        let label = crate::gate::format::check_label(label)?;
        let label_hex = if label.is_empty() {
            "-".to_string()
        } else {
            label.bytes().map(|b| format!("{b:02X}")).collect()
        };
        let child = self
            .capture_procs
            .get_mut(id)
            .ok_or("the capture is no longer running")?;
        let stdin = child.stdin.as_mut().ok_or("no channel to the helper")?;
        let line = format!(
            "FORMAT {code} {unit} {blocks} {bs} {label_hex} {}\n",
            if wipe { "wipe" } else { "quick" }
        );
        stdin
            .write_all(line.as_bytes())
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("the helper did not take it: {e}"))
    }

    pub fn capture_start(&mut self, id: &str, fingerprint: &str) {
        self.helper_start(id, fingerprint, "capture");
    }

    /// Sends a device the gate holds to a throwaway sandbox VM (same plumbing as a capture).
    pub fn sandbox_start(&mut self, id: &str, fingerprint: &str) {
        self.helper_start(id, fingerprint, "sandbox");
    }

    fn helper_start(&mut self, id: &str, fingerprint: &str, cmd: &'static str) {
        use std::os::windows::process::CommandExt;
        if self.capture_procs.contains_key(id) {
            return;
        }
        let Some(engine) = self.engine.clone() else {
            return;
        };
        let say = |kind: &str, msg: &str| {
            engine.send(Event::Capture {
                root: id.to_string(),
                kind: kind.into(),
                text: msg.into(),
            })
        };
        if !crate::gate::is_elevated() {
            say(
                "ERROR",
                if cmd == "sandbox" {
                    "The sandbox needs the app to run as administrator (Settings)."
                } else {
                    "Capture needs the app to run as administrator (Settings)."
                },
            );
            return;
        }
        if !crate::gate::safe_instance_id(id) || fingerprint.len() != 16 {
            say("ERROR", "refused: malformed device ID");
            return;
        }
        let (exe, mut args) = match crate::gate::elevate::installed_matches() {
            Some(p) => (p, vec!["--gate".to_string(), cmd.into()]),
            None => match std::env::current_exe() {
                Ok(p) => (
                    p,
                    vec!["--gate".to_string(), "install-then".into(), cmd.into()],
                ),
                Err(e) => return say("ERROR", &e.to_string()),
            },
        };
        args.push(id.to_string());
        args.push(fingerprint.to_string());
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let spawned = std::process::Command::new(exe)
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
        match spawned {
            Ok(mut child) => {
                // A new capture starts from a clean view (an earlier one's files are gone).
                // Defender only scans when you press its button.
                if let Some(d) = self.model.device_mut(id) {
                    d.capture = None;
                }
                if cmd == "sandbox" {
                    say("MODE", "sandbox");
                }
                say(
                    "STATUS",
                    if cmd == "sandbox" {
                        "starting: preparing a throwaway VM for it…"
                    } else {
                        "starting: switching it off and putting WinUSB on it…"
                    },
                );
                let stdout = child.stdout.take();
                let (q, root) = (self.cap_tx.clone(), id.to_string());
                std::thread::spawn(move || match stdout {
                    Some(out) => pump_helper(out, &root, &q),
                    None => {
                        q.send(&root, "END", "");
                    }
                });
                self.capture_procs.insert(id.to_string(), child);
            }
            Err(e) => say("ERROR", &format!("could not start the helper: {e}")),
        }
    }

    /// A helper's output ended: reap it, and note when.
    fn capture_ended_for(&mut self, root: &str) {
        if let Some(mut c) = self.capture_procs.remove(root) {
            let _ = c.wait();
        }
        // Its teardown re-detects the device; don't start another capture of it straight away
        // (it would look like a fresh plug-in).
        self.capture_ended
            .insert(root.to_uppercase(), crate::win::tick_ms());
    }

    /// Asks the capture to stop; the helper tears down (the device is blocked again) and exits.
    pub fn capture_stop(&mut self, id: &str) {
        if let Some(c) = self.capture_procs.get_mut(id) {
            drop(c.stdin.take());
        }
    }

    pub fn capture_stop_all(&mut self) {
        for c in self.capture_procs.values_mut() {
            drop(c.stdin.take());
        }
    }

    /// Captures every device the gate is holding right now (or just `only`).
    pub fn capture_all(&mut self, only: Option<String>) {
        let targets: Vec<(String, String)> = self
            .model
            .devices
            .iter()
            .filter(|d| d.present && only.as_ref().is_none_or(|o| o == &d.id))
            .filter_map(|d| {
                d.report
                    .as_ref()
                    .filter(|r| r.driverless)
                    .map(|r| (d.id.clone(), crate::gate::fingerprint(r)))
            })
            .collect();
        for (id, fp) in targets {
            self.capture_start(&id, &fp);
        }
    }

    pub fn arm(&self) {
        if let Some(e) = &self.engine {
            e.arm();
        }
    }

    /// Refused by the engine while a threat is held.
    pub fn disarm(&self) {
        if let Some(e) = &self.engine {
            e.disarm();
        }
    }

    pub fn save_settings(&mut self) {
        let Some(engine) = &self.engine else { return };
        self.settings.apply(engine);
        let mut persisted = self.settings.clone();
        if std::env::args().any(|a| a == "--disarmed") {
            persisted.start_armed = Settings::load().start_armed;
        }
        let _ = persisted.save();
        crate::autostart::set(self.settings.start_with_windows);
    }

    /// Runs a gate command in the elevated helper (UAC prompt) on a background thread; the
    /// result comes back as an event. Nothing here loosens anything by itself.
    pub fn gate_run(&mut self, action: &str, args: String) {
        let Some(engine) = self.engine.clone() else {
            return;
        };
        if self.model.gate_busy {
            return;
        }
        self.model.gate_busy = true;
        let action = action.to_string();
        std::thread::spawn(move || {
            use crate::gate::elevate::*;
            let (ok, message) = match elevation_for(&action, &args)
                .and_then(|(exe, args)| run_elevated(&exe, &args))
            {
                Ok(EXIT_OK) => (
                    true,
                    match action.as_str() {
                        "enable" => "on, self-test passed".to_string(),
                        "disable" => "off, policy restored".to_string(),
                        _ => "approved".to_string(),
                    },
                ),
                Ok(EXIT_DECLINED) => (false, "declined".to_string()),
                Ok(EXIT_REVERTED) => (false, "reverted, not confirmed in 30 s".to_string()),
                Ok(c) => (false, format!("failed (code {c})")),
                Err(e) => (false, e),
            };
            engine.send(Event::GateResult {
                action,
                ok,
                message,
            });
        });
    }

    pub fn gate_approve(
        &mut self,
        id: &str,
        mode: crate::gate::Mode,
        always: bool,
        fingerprint: &str,
    ) {
        let Some(engine) = &self.engine else { return };
        if !crate::gate::safe_instance_id(id) || fingerprint.len() != 16 {
            engine.send(Event::GateResult {
                action: "approve".into(),
                ok: false,
                message: "this device's ID has characters the gate refuses to pass on".into(),
            });
            return;
        }
        let args = format!(
            "--gate approve \"{id}\" {} {} {fingerprint}",
            mode.arg(),
            if always { "always" } else { "once" }
        );
        if !self.model.gate_busy {
            self.model.gate_inflight = Some(id.to_string());
            self.model.gate_outcome = None;
            // Allowing a device's keyboard/mouse at the gate is your decision: the shield does
            // not hold it again (no lockout); its typing-speed rules still watch it. Only for
            // modes that allow HID and devices that have it; set before the driver loads
            // (the gate gives it none until the helper allows it), undone if it fails.
            let hid = self
                .model
                .device(id)
                .and_then(|d| d.report.as_ref())
                .is_some_and(|r| crate::gate::has_hid(r));
            if hid && mode != crate::gate::Mode::StorageReadOnly {
                engine.shared.allow_root(id);
            }
        }
        self.gate_run("approve", args);
    }

    /// Current shield tone for the hero, tray and title bar.
    pub fn tone(&self) -> Tone {
        let s = &self.sh;
        if !s.armed {
            Tone::Off
        } else if s.keyboard_held || (s.blocking && s.reason.is_threat()) {
            Tone::Locked
        } else if s.blocking {
            Tone::Hold
        } else {
            Tone::Armed
        }
    }

    fn drain(&mut self, ctx: &Context) {
        // Capture lines first, a bounded number per frame: a device flooding its helper must
        // not keep this thread (which also draws the shield) from the rest of its frame.
        let mut n = 0usize;
        while n < MAX_CAPTURE_LINES_PER_FRAME {
            let Ok(s) = self.cap_rx.try_recv() else {
                break;
            };
            n += 1;
            if let Event::Capture { root, kind, .. } = &s.ev {
                if kind == "END" {
                    self.capture_ended_for(root);
                }
            }
            self.model.apply(s);
        }
        if n == MAX_CAPTURE_LINES_PER_FRAME {
            ctx.request_repaint();
        }
        while let Ok(s) = self.rx.try_recv() {
            match &s.ev {
                Event::Tray(cmd) => self.tray_cmd(ctx, *cmd),
                Event::ShowWindow => tray::show_main(),
                Event::GateResult {
                    action, ok: false, ..
                } if action == "approve" => {
                    if let (Some(e), Some(id)) = (&self.engine, &self.model.gate_inflight) {
                        e.shared.disallow_root(id);
                    }
                }
                Event::Capture { root, kind, .. } if kind == "END" => {
                    let root = root.clone();
                    self.capture_ended_for(&root);
                }
                Event::KeyboardsTrusted(ids) => {
                    for id in ids {
                        self.settings.trusted.insert(id.to_uppercase());
                    }
                    let _ = self.settings.save();
                }
                Event::Pinned { root, pin } => {
                    self.settings.pins.insert(root.to_uppercase(), pin.clone());
                    let _ = self.settings.save();
                }
                _ => {}
            }
            self.model.apply(s);
        }
    }

    fn tray_cmd(&mut self, ctx: &Context, cmd: u32) {
        let Some(engine) = self.engine.clone() else {
            return;
        };
        match cmd {
            tray::CMD_OPEN => {
                ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(ViewportCommand::Focus);
            }
            tray::CMD_TOGGLE_ARM => {
                if engine.is_armed() {
                    engine.disarm(); // refused while a keyboard is held
                } else {
                    engine.arm();
                }
            }
            tray::CMD_SELFTEST => engine.self_test(),
            tray::CMD_LOCK => engine.lock_now(60_000),
            tray::CMD_QUIT => {
                // Quitting would drop the hook: not while a keyboard is held.
                if engine.release_locked() {
                    tray::show_main();
                } else {
                    self.quitting = true;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
            _ => {}
        }
    }

    fn alarm(&mut self) {
        if self.engine.is_none() || !self.settings.sounds || self.model.muted {
            return;
        }
        let now = crate::win::tick_ms();
        if now.saturating_sub(self.last_alarm) > 2500 {
            self.last_alarm = now;
            unsafe { windows_sys::Win32::System::Diagnostics::Debug::MessageBeep(0x10) };
        }
    }

    fn title_bar(&mut self, ctx: &Context, ui: &mut egui::Ui, rect: Rect) {
        let p = ui.painter().clone();
        let tone = self.tone();
        if tone == Tone::Locked {
            p.rect_filled(rect, 0.0, VERM_FIELD);
        }
        // Drag + double-click maximize on the empty area.
        let drag = ui.interact(
            Rect::from_min_max(rect.min, pos2(rect.max.x - 230.0, rect.max.y - 2.0)),
            ui.id().with("tb"),
            Sense::click_and_drag(),
        );
        if drag.drag_started() {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
        if drag.double_clicked() {
            let m = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!m));
        }
        // The logo: the mark (its face follows the shield) and the Nib wordmark, "USB" in the
        // state colour.
        let (rows, id) = art::mark_for(tone);
        self.gfx.art(
            ctx,
            &p,
            rect.min + vec2(12.0, 4.0),
            rows,
            id,
            2.0,
            tone.ink(),
            tone.shade(),
            false,
        );
        self.gfx.nib(
            ctx,
            &p,
            rect.min + vec2(54.0, 13.0),
            "notsobadUSB",
            2.0,
            T1,
            Some((8, tone.ink())),
        );
        // Caption buttons: log folder, settings, min, max, close.
        let x = rect.max.x;
        let btns: [(&str, f32, u8); 5] = [
            ("folder", x - 218.0, 0),
            ("sliders", x - 178.0, 1),
            ("min", x - 138.0, 2),
            ("max", x - 92.0, 3),
            ("close", x - 46.0, 4),
        ];
        for (icon, bx, i) in btns {
            let w = if i < 2 { 40.0 } else { 46.0 };
            let r = Rect::from_min_size(pos2(bx, rect.min.y), vec2(w, 38.0));
            let resp = ui.interact(r, ui.id().with(("cap", i)), Sense::click());
            let resp = match i {
                0 => resp.on_hover_text("Log folder"),
                1 => resp.on_hover_text("Settings"),
                _ => resp,
            };
            if resp.hovered() {
                p.rect_filled(r, 0.0, if i == 4 { VERM } else { RAISED });
            }
            let on = i == 1 && self.show_settings;
            let c = if resp.hovered() && i == 4 {
                ON_INK
            } else if resp.hovered() || on {
                T1
            } else {
                T2
            };
            self.gfx.icon(
                ctx,
                &p,
                pos2(r.center().x - 6.0, r.center().y - 6.0),
                icon,
                1.0,
                c,
                2,
            );
            if resp.clicked() {
                match i {
                    0 => open_folder(&crate::win::data_dir().join("logs")),
                    1 => self.show_settings = !self.show_settings,
                    2 => ctx.send_viewport_cmd(ViewportCommand::Minimized(true)),
                    3 => {
                        let m = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                        ctx.send_viewport_cmd(ViewportCommand::Maximized(!m));
                    }
                    _ => ctx.send_viewport_cmd(ViewportCommand::Close),
                }
            }
        }
        // 2-px dithered state rule under the bar.
        let k = if tone == Tone::Locked { 4 } else { 2 };
        self.gfx.field(
            ctx,
            &p,
            Rect::from_min_size(pos2(rect.min.x, rect.max.y - 2.0), vec2(rect.width(), 2.0)),
            Pattern::Bayer { m: 2, k },
            tone.ink(),
            None,
            1.0,
        );
    }

    fn resize_edges(&self, ctx: &Context, ui: &egui::Ui, full: Rect) {
        if ctx.input(|i| i.viewport().maximized.unwrap_or(false)) {
            return;
        }
        let t = 5.0;
        let edges = [
            (
                Rect::from_min_max(full.min, pos2(full.max.x, full.min.y + t)),
                ResizeDirection::North,
                egui::CursorIcon::ResizeVertical,
            ),
            (
                Rect::from_min_max(pos2(full.min.x, full.max.y - t), full.max),
                ResizeDirection::South,
                egui::CursorIcon::ResizeVertical,
            ),
            (
                Rect::from_min_max(full.min, pos2(full.min.x + t, full.max.y)),
                ResizeDirection::West,
                egui::CursorIcon::ResizeHorizontal,
            ),
            (
                Rect::from_min_max(pos2(full.max.x - t, full.min.y), full.max),
                ResizeDirection::East,
                egui::CursorIcon::ResizeHorizontal,
            ),
            (
                Rect::from_min_max(pos2(full.max.x - 12.0, full.max.y - 12.0), full.max),
                ResizeDirection::SouthEast,
                egui::CursorIcon::ResizeNwSe,
            ),
        ];
        for (i, (r, dir, cur)) in edges.into_iter().enumerate() {
            let resp = ui.interact(r, ui.id().with(("edge", i)), Sense::drag());
            if resp.hovered() {
                ctx.set_cursor_icon(cur);
            }
            if resp.drag_started() {
                ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
            }
        }
    }
}

pub fn ui_f(size: f32) -> egui::FontId {
    theme::uif(size)
}

pub fn open_folder(path: &std::path::Path) {
    let _ = std::fs::create_dir_all(path);
    // By full path: this process may be elevated.
    let _ = std::process::Command::new(crate::win::windows_dir().join("explorer.exe"))
        .arg(path)
        .spawn();
}

impl eframe::App for App {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        let c = GROUND;
        [
            c.r() as f32 / 255.0,
            c.g() as f32 / 255.0,
            c.b() as f32 / 255.0,
            1.0,
        ]
    }

    fn raw_input_hook(&mut self, _ctx: &Context, raw: &mut egui::RawInput) {
        // A screenshot must not show where the user's pointer happens to be.
        if self.dev.as_ref().is_some_and(|d| d.out.is_some()) {
            raw.events
                .retain(|e| matches!(e, egui::Event::Screenshot { .. }));
            raw.events.push(egui::Event::PointerGone);
        }
    }

    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.gfx.begin(ctx);
        if let Some(e) = &self.engine {
            self.sh = Shield::read(e);
        }
        self.drain(ctx);
        self.model.pump();
        self.poll_save(ctx);
        if self
            .model
            .selected
            .as_deref()
            .and_then(fileexport::summary)
            .is_some_and(|s| s.running)
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }

        // Tray icon follows the shield state.
        let tone = self.tone();
        if self.engine.is_some() {
            tray::set_state(match tone {
                Tone::Off => TrayState::Off,
                Tone::Armed => TrayState::Armed,
                Tone::Hold | Tone::Held => TrayState::Settling,
                Tone::Locked => TrayState::Danger,
            });
        }

        // Threat takeover: bring the window up and keep it on top while the threat lasts.
        let takeover = self.model.takeover && self.sh.blocking;
        if takeover && !self.was_takeover && self.settings.alert_window {
            tray::show_main();
            ctx.send_viewport_cmd(ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(egui::WindowLevel::AlwaysOnTop));
            ctx.send_viewport_cmd(ViewportCommand::Focus);
            self.model.muted = false;
        }
        if !takeover && self.was_takeover {
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(egui::WindowLevel::Normal));
        }
        self.was_takeover = takeover;
        if takeover {
            self.alarm();
        }

        // A device the quarantine gate is holding: bring the window forward once and show
        // its card. The held device has no driver, so it cannot type into the window.
        if self.model.gate.enabled {
            let waiting = self.model.devices.iter().find(|d| {
                d.present
                    && !self.model.gate_announced.contains(&d.id)
                    && d.report.as_ref().map(|r| r.driverless).unwrap_or(false)
            });
            // With a keyboard, mouse or storage in it, start capturing straight away (setting, on
            // by default): it shows what the device tries to type, or what is on the stick,
            // while it stays quarantined.
            let now = crate::win::tick_ms();
            let recently = waiting.is_some_and(|d| {
                self.capture_ended
                    .get(&d.id)
                    .is_some_and(|t| now.saturating_sub(*t) < 20_000)
            });
            let auto = waiting.and_then(|d| d.report.clone()).filter(|r| {
                self.settings.auto_capture
                    && (crate::gate::has_hid(r) || crate::gate::has_storage(r))
                    && crate::gate::is_elevated()
                    && !recently
            });
            if let Some(id) = waiting.map(|d| d.id.clone()) {
                self.model.gate_announced.insert(id.clone());
                self.model.selected = Some(id.clone());
                tray::show_main();
                ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(ViewportCommand::Focus);
                if let Some(r) = auto {
                    if !self.capture_procs.contains_key(&id) {
                        let fp = crate::gate::fingerprint(&r);
                        self.capture_start(&id, &fp);
                    }
                }
            }
        }
        // Unplugged devices can be announced (and captured) again when they come back.
        {
            let present: std::collections::BTreeSet<String> = self
                .model
                .devices
                .iter()
                .filter(|d| d.present)
                .map(|d| d.id.clone())
                .collect();
            self.model.gate_announced.retain(|id| present.contains(id));
        }

        // Close → tray (unless quitting from the tray menu). Never close during a hold.
        if ctx.input(|i| i.viewport().close_requested()) && self.engine.is_some() {
            if self.sh.release_locked {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                self.quitting = false;
            } else if self.settings.close_to_tray && !self.quitting {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            }
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(GROUND))
            .show(ctx, |ui| {
                let full = ui.max_rect();
                let title = Rect::from_min_size(full.min, vec2(full.width(), TITLE_H));
                let rail_r = Rect::from_min_max(
                    pos2(full.min.x, full.min.y + TITLE_H),
                    pos2(full.min.x + RAIL_W, full.max.y),
                );
                let dock_h = if self.dock_collapsed {
                    DOCK_H_COLLAPSED
                } else {
                    DOCK_H
                };
                let dock_r =
                    Rect::from_min_max(pos2(full.min.x + RAIL_W, full.max.y - dock_h), full.max);
                let insp_r = Rect::from_min_max(
                    pos2(full.min.x + RAIL_W, full.min.y + TITLE_H),
                    pos2(full.max.x, full.max.y - dock_h),
                );

                self.title_bar(ctx, ui, title);
                rail::show(self, ctx, ui, rail_r);
                ui.painter().vline(
                    rail_r.max.x - 0.5,
                    rail_r.y_range(),
                    egui::Stroke::new(1.0, RULE),
                );
                if self.show_packets {
                    packets::show(self, ctx, ui, Rect::from_min_max(insp_r.min, dock_r.max));
                } else {
                    inspector::show(self, ctx, ui, insp_r);
                    dock::show(self, ctx, ui, dock_r);
                    dock::toast(self, ctx, ui, insp_r);
                }
                if self.show_settings {
                    settings_view::show(
                        self,
                        ctx,
                        ui,
                        Rect::from_min_max(
                            pos2(full.max.x - 440.0, full.min.y + TITLE_H),
                            full.max,
                        ),
                    );
                }
                if takeover {
                    dock::takeover(
                        self,
                        ctx,
                        ui,
                        Rect::from_min_max(pos2(full.min.x, full.min.y + TITLE_H), full.max),
                    );
                }
                self.resize_edges(ctx, ui, full);
            });

        if let Some(d) = self.dev.as_mut() {
            d.step(ctx, self.model.needs_pump());
        }

        // Repaint only while something moves: countdowns, inspection, toasts. Idle = 0 % CPU.
        if self.sh.blocking {
            ctx.request_repaint_after(std::time::Duration::from_millis(125));
        } else if self.model.needs_pump() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        } else if let Some(t) = &self.model.toast {
            let left = 9_000u64.saturating_sub(crate::win::tick_ms().saturating_sub(t.at));
            if left == 0 {
                self.model.toast = None;
            }
            ctx.request_repaint_after(std::time::Duration::from_millis(left.max(16)));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // A running capture must tear down (uninstall WinUSB, back to blocked): ask it to stop
        // and give it time, never kill it mid-way.
        for c in self.capture_procs.values_mut() {
            drop(c.stdin.take());
        }
        for _ in 0..150 {
            if self
                .capture_procs
                .values_mut()
                .all(|c| c.try_wait().ok().flatten().is_some())
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let Some(engine) = &self.engine else { return };
        engine.shutdown();
        self.save_settings();
        if self.settings.wipe_on_exit {
            // Let the journal thread see Quit and stop writing first.
            std::thread::sleep(std::time::Duration::from_millis(150));
            crate::win::wipe_user_data();
        }
    }
}

/// A typing rule in plain words.
pub fn rule_words(r: crate::engine::TimingRule) -> &'static str {
    use crate::engine::TimingRule::*;
    match r {
        Burst => "keys less than 20 ms apart",
        Robotic => "perfectly even rhythm",
        Dwell => "keys held for under 15 ms",
        Chord => "a shortcut pressed in one instant",
    }
}

/// Paints a block reason in words.
pub fn reason_words(r: BlockReason) -> &'static str {
    match r {
        BlockReason::NewDevice => "A new USB device is settling",
        BlockReason::KeyboardArrival => "A keyboard just connected",
        BlockReason::NewKeyboard => "An unknown keyboard is plugged in",
        BlockReason::TypingBurst => "Something typed faster than a human",
        BlockReason::Manual => "You locked the keyboard",
    }
}

pub fn fmt_mmss(ms: u64) -> String {
    let s = ms.div_ceil(1000);
    format!("{}:{:02}", s / 60, s % 60)
}

pub fn center_text(p: &egui::Painter, r: Rect, s: &str, font: egui::FontId, c: Color32) {
    p.text(r.center(), Align2::CENTER_CENTER, s, font, c);
}

#[cfg(test)]
mod helper_pump_tests {
    use super::*;
    use crate::engine::Event;

    fn texts(rx: &crate::engine::CaptureRx) -> Vec<(String, String)> {
        rx.try_iter()
            .map(|s| match s.ev {
                Event::Capture { kind, text, .. } => (kind, text),
                _ => unreachable!(),
            })
            .collect()
    }

    #[test]
    fn long_lines_are_cut_and_counted() {
        let mut r = std::io::Cursor::new(b"ab\r\ncdefgh\nij".to_vec());
        let mut buf = Vec::new();
        assert_eq!(read_line_capped(&mut r, &mut buf, 4).unwrap(), Some(false));
        assert_eq!(buf, b"ab");
        assert_eq!(read_line_capped(&mut r, &mut buf, 4).unwrap(), Some(true));
        assert_eq!(buf, b"cdef");
        assert_eq!(read_line_capped(&mut r, &mut buf, 4).unwrap(), Some(false));
        assert_eq!(buf, b"ij");
        assert_eq!(read_line_capped(&mut r, &mut buf, 4).unwrap(), None);
    }

    #[test]
    fn a_flood_of_packets_is_dropped_and_counted_but_the_listing_is_not() {
        // A queue of 4: the pump outruns the (absent) UI.
        let (q, rx) = crate::engine::capture_queue(4, std::sync::Arc::new(|| {}));
        let mut input = String::new();
        for i in 0..50 {
            input.push_str(&format!("PKT\t{i}\tin\t81\tbulk\t08\t-\t1\t00\n"));
        }
        input.push_str("BOGUS\tignored\n");
        input.push_str(&format!("NOTE\t{}\n", "x".repeat(MAX_HELPER_LINE + 10)));
        input.push_str("FILE\t0\t0\t\\a.txt\tfalse\t1\n");
        let t = std::thread::spawn(move || pump_helper(std::io::Cursor::new(input), "dev", &q));
        // Take lines as a slow UI would, until the pump is done.
        let mut got = Vec::new();
        loop {
            std::thread::sleep(std::time::Duration::from_millis(20));
            got.extend(texts(&rx));
            if t.is_finished() {
                got.extend(texts(&rx));
                break;
            }
        }
        t.join().unwrap();
        let kinds: Vec<&str> = got.iter().map(|(k, _)| k.as_str()).collect();
        let pkts = kinds.iter().filter(|k| **k == "PKT").count() as u64;
        let dropped: (u64, u64) = got
            .iter()
            .filter(|(k, _)| k == "DROPPED")
            .map(|(_, t)| {
                let mut f = t.split('\t').map(|x| x.parse::<u64>().unwrap());
                (f.next().unwrap(), f.next().unwrap())
            })
            .fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
        // Every packet is either delivered or counted; the over-long note is counted.
        assert_eq!(pkts + dropped.0, 50, "{kinds:?}");
        assert!(
            dropped.0 > 0,
            "the flood should have overflowed a queue of 4"
        );
        assert_eq!(dropped.1, 1);
        // The file line and END always arrive, END last; unknown kinds never do.
        assert!(kinds.contains(&"FILE"));
        assert_eq!(kinds.last(), Some(&"END"));
        assert!(!kinds.contains(&"BOGUS"));
    }
}
