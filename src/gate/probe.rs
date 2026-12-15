//! Active descriptor probe: once per capture session, right after WinUSB opens the device and
//! before any class reader starts (so nothing else is on its control pipe), the device is
//! asked for its descriptors again, on purpose in ways a host normally would not.
//!
//! * Read It Twice: the device descriptor with wLength 8, 18 and 64 and the configuration
//!   descriptor with wLength 9 and then its wTotalLength, the whole set twice, 200 ms apart.
//!   Every read must agree byte for byte on the bytes it shares with every other read and with
//!   the copy the hub read before the capture began. Firmware that answers according to who is
//!   asking (hosts tell themselves apart by these lengths) or that changes its story after
//!   enumeration shows up here.
//! * Hidden strings: string 0 (the LANGIDs, at most 8 used), then every index 1..=255 in each
//!   language. A non-empty string no descriptor names is reported, and so is a named string
//!   whose text depends on the language asked for.
//!
//! Lines, after `PROBE`: `desc same|changed|error <detail>` (exactly one),
//! `strings hidden <detail>` (at most 64), `strings done <detail>`, and
//! `langs same|differ|missing <detail>` once string 0 was asked.
//!
//! Read-only: the only request a [`Wire`] can make is a standard GET_DESCRIPTOR; nothing is
//! ever set and the device is never reset. Bounded: 500 ms per request, about 10 s in all, an
//! immediate end when the capture is stopped or the device is gone, and an end after 5 failed
//! requests in a row. A STALL counts as failed only where an answer is due (the device and
//! configuration descriptors, string 0 when strings are named, a named string in the first
//! language); anywhere else it is the device's normal "no such string". Everything the device
//! returns is hostile: every length and type is checked, nothing is indexed past its end, and a
//! malformed answer is reported, never a panic.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::device::usb::{
    Config, DT_CONFIG, DT_CS_INTERFACE, DT_DEVICE, DT_IAD, DT_INTERFACE, DT_STRING,
    DeviceDescriptor,
};
use crate::win::le16;
use windows_sys::Win32::Devices::Usb::{
    PIPE_TRANSFER_TIMEOUT, WINUSB_INTERFACE_HANDLE, WINUSB_SETUP_PACKET, WinUsb_ControlTransfer,
    WinUsb_GetPipePolicy, WinUsb_SetPipePolicy,
};

use super::capture::Out;

/// The whole probe, first request to last.
pub const BUDGET_MS: u64 = 10_000;
/// Longest wait for one answer.
pub const REQUEST_TIMEOUT_MS: u32 = 500;
/// Between the two rounds of descriptor reads.
const ROUND_GAP_MS: u64 = 200;
const MAX_LANGS: usize = 8;
const MAX_HIDDEN_LINES: usize = 64;
const MAX_FAILS_IN_A_ROW: u32 = 5;
/// Longest hidden-string text shown, in characters.
const MAX_TEXT: usize = 120;
/// Longest text shown per language when two languages disagree.
const MAX_LANG_TEXT: usize = 40;
/// Longest configuration descriptor asked for (as the hub reader does).
const MAX_CONFIG: u16 = 4096;
/// A string descriptor is at most 255 bytes (bLength is one byte).
const STRING_LEN: u16 = 255;
/// Asked when the device lists no LANGIDs (what Windows assumes).
const FALLBACK_LANG: u16 = 0x0409;

/// Why one request got no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// The device refused the request (STALL).
    Stall,
    /// No answer within [`REQUEST_TIMEOUT_MS`].
    Timeout,
    /// The device is gone (unplugged, re-enumerated) or the handle broke: Windows error code.
    Gone(u32),
    /// Any other failure: Windows error code.
    Other(u32),
}

impl Fail {
    fn says(self) -> String {
        match self {
            Fail::Stall => "STALL".into(),
            Fail::Timeout => format!("no answer in {REQUEST_TIMEOUT_MS} ms"),
            Fail::Gone(e) => format!("device gone (error {e})"),
            Fail::Other(e) => format!("error {e}"),
        }
    }
}

/// What the probe needs from the device and the session: the one request it may send, a
/// clock, and the stop flag. [`run_on`] drives a real device through WinUSB; the tests script
/// one.
pub trait Wire {
    /// One standard GET_DESCRIPTOR (bmRequestType 0x80, bRequest 6, wValue `dtype << 8 |
    /// index`, wIndex `langid`, wLength `len`). Any answer longer than `len` is cut to `len`.
    fn get(&mut self, dtype: u8, index: u8, langid: u16, len: u16) -> Result<Vec<u8>, Fail>;
    /// Milliseconds on a monotonic clock.
    fn now_ms(&self) -> u64;
    /// Waits `ms`, or less once the capture is stopped.
    fn pause(&mut self, ms: u64);
    /// The capture was stopped.
    fn stopped(&self) -> bool;
}

/// The descriptors the hub read before the capture began (`UsbInfo::device_raw`, `config_raw`).
#[derive(Clone, Debug, Default)]
pub struct HubCopy {
    pub device: Vec<u8>,
    pub config: Vec<u8>,
}

/// Why the probe stopped asking.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Halt {
    Stopped,
    OutOfTime,
    Gone(u32),
    /// [`MAX_FAILS_IN_A_ROW`] requests in a row failed; the last failure.
    Failing(Fail),
}

impl Halt {
    fn says(&self) -> String {
        match self {
            Halt::Stopped => "the capture was stopped".into(),
            Halt::OutOfTime => format!("the {} s time budget ran out", BUDGET_MS / 1000),
            Halt::Gone(e) => format!("the device stopped answering (error {e})"),
            Halt::Failing(f) => format!(
                "{MAX_FAILS_IN_A_ROW} requests in a row failed (last: {})",
                f.says()
            ),
        }
    }
}

/// Sends requests while the time, the stop flag and the device allow.
struct Asker<'a> {
    w: &'a mut dyn Wire,
    /// No request starts after this, so the last one ends within the budget.
    last_start: u64,
    /// Failed requests since the last answer.
    fails: u32,
}

impl Asker<'_> {
    /// One request. `due`: an answer is due, so a STALL counts as a failure (elsewhere it is
    /// the normal "no such string" and neither counts nor resets the count).
    fn get(
        &mut self,
        dtype: u8,
        index: u8,
        langid: u16,
        len: u16,
        due: bool,
    ) -> Result<Result<Vec<u8>, Fail>, Halt> {
        if self.w.stopped() {
            return Err(Halt::Stopped);
        }
        if self.w.now_ms() > self.last_start {
            return Err(Halt::OutOfTime);
        }
        match self.w.get(dtype, index, langid, len) {
            Ok(mut b) => {
                self.fails = 0;
                b.truncate(len as usize);
                Ok(Ok(b))
            }
            Err(Fail::Gone(e)) => Err(Halt::Gone(e)),
            Err(Fail::Stall) if !due => Ok(Err(Fail::Stall)),
            Err(f) => {
                self.fails += 1;
                if self.fails >= MAX_FAILS_IN_A_ROW {
                    Err(Halt::Failing(f))
                } else {
                    Ok(Err(f))
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Device,
    Config,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Device => "device",
            Kind::Config => "configuration",
        }
    }

    /// The field at byte `off` of this descriptor (None past the fixed header).
    fn field(self, off: usize) -> Option<&'static str> {
        let names: &[&str] = match self {
            Kind::Device => &[
                "bLength",
                "bDescriptorType",
                "bcdUSB",
                "bcdUSB",
                "bDeviceClass",
                "bDeviceSubClass",
                "bDeviceProtocol",
                "bMaxPacketSize0",
                "idVendor",
                "idVendor",
                "idProduct",
                "idProduct",
                "bcdDevice",
                "bcdDevice",
                "iManufacturer",
                "iProduct",
                "iSerialNumber",
                "bNumConfigurations",
            ],
            Kind::Config => &[
                "bLength",
                "bDescriptorType",
                "wTotalLength",
                "wTotalLength",
                "bNumInterfaces",
                "bConfigurationValue",
                "iConfiguration",
                "bmAttributes",
                "bMaxPower",
            ],
        };
        names.get(off).copied()
    }
}

/// One descriptor read of the Read It Twice set.
struct Read {
    kind: Kind,
    round: u8,
    wlen: u16,
    got: Result<Vec<u8>, Fail>,
}

impl Read {
    fn label(&self) -> String {
        format!("round {} wLength {}", self.round, self.wlen)
    }
}

/// Runs the probe on `w`, comparing with the hub's copy when there is one, and hands every
/// line to `emit` as (check, verdict, detail).
pub fn run(w: &mut dyn Wire, hub: Option<&HubCopy>, emit: &mut dyn FnMut(&str, &str, String)) {
    let start = w.now_ms();
    let mut a = Asker {
        w,
        last_start: start + BUDGET_MS - REQUEST_TIMEOUT_MS as u64,
        fails: 0,
    };
    let mut reads = Vec::new();
    let halted = rounds(&mut a, &mut reads).err();
    let (verdict, detail) = desc_verdict(&reads, hub, halted.as_ref());
    emit("desc", verdict, detail);

    let mut st = Sweep::default();
    let halted = match halted {
        Some(h) => Some(h),
        None => {
            let refs = referenced(&reads, hub);
            sweep(&mut a, &refs, &mut st, emit).err()
        }
    };
    let mut done = format!("{} strings read, {} unreferenced", st.read, st.hidden);
    if st.malformed > 0 {
        let (i, l) = st.first_malformed.unwrap_or_default();
        done.push_str(&format!(
            "; {} malformed answer(s), the first for index 0x{i:02X} (LANGID {l:04X})",
            st.malformed
        ));
    }
    if let Some(h) = &halted {
        done.push_str(&format!("; stopped: {}", h.says()));
    }
    emit("strings", "done", done);

    // Only once string 0 was asked: before that there is nothing to say about languages.
    let Some(langs) = &st.langs else { return };
    if let Some(d) = langs_differ(&st.texts) {
        emit("langs", "differ", d);
    } else if st.no_table && st.named {
        emit("langs", "missing", "no LANGID table".into());
    } else {
        let n = if st.no_table { 0 } else { langs.len() };
        let mut d = format!("{n} languages");
        if st.listed > MAX_LANGS {
            d.push_str(&format!(
                " (it lists {}; the first {MAX_LANGS} were read)",
                st.listed
            ));
        }
        if !st.compared {
            if let Some(h) = &halted {
                d.push_str(&format!(" (compared only in part: {})", h.says()));
            }
        }
        emit("langs", "same", d);
    }
}

/// Read It Twice: the whole set, twice, [`ROUND_GAP_MS`] apart.
fn rounds(a: &mut Asker, reads: &mut Vec<Read>) -> Result<(), Halt> {
    for round in 1..=2u8 {
        if round == 2 {
            a.w.pause(ROUND_GAP_MS);
        }
        for wlen in [8u16, 18, 64] {
            let got = a.get(DT_DEVICE, 0, 0, wlen, true)?;
            reads.push(Read {
                kind: Kind::Device,
                round,
                wlen,
                got,
            });
        }
        let head = a.get(DT_CONFIG, 0, 0, 9, true)?;
        // wTotalLength is the device's word: bounded, and only from a header that is one.
        let total = match &head {
            Ok(h) if h.len() >= 4 && h[1] == DT_CONFIG => Some(le16(h, 2).clamp(9, MAX_CONFIG)),
            _ => None,
        };
        reads.push(Read {
            kind: Kind::Config,
            round,
            wlen: 9,
            got: head,
        });
        if let Some(total) = total {
            let got = a.get(DT_CONFIG, 0, 0, total, true)?;
            reads.push(Read {
                kind: Kind::Config,
                round,
                wlen: total,
                got,
            });
        }
    }
    Ok(())
}

/// First and last byte at which two reads differ, over the bytes they share.
fn differ(a: &[u8], b: &[u8]) -> Option<(usize, usize)> {
    let n = a.len().min(b.len());
    let first = (0..n).find(|&i| a[i] != b[i])?;
    let last = (first..n).rev().find(|&i| a[i] != b[i]).unwrap_or(first);
    Some((first, last))
}

/// Bytes `first..=last` of `b` in hex, at most 8 of them.
fn window(b: &[u8], first: usize, last: usize) -> String {
    let end = (last + 1).min(first + 8).min(b.len());
    let mut s = b
        .get(first..end)
        .unwrap_or(&[])
        .iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    if last + 1 > end {
        s.push_str(" …");
    }
    s
}

fn describe_diff(
    kind: Kind,
    (first, last): (usize, usize),
    a: &(String, &[u8]),
    b: &(String, &[u8]),
) -> String {
    let (what, verb) = if first == last {
        (format!("byte {first}"), "differs")
    } else {
        (format!("bytes {first}-{last}"), "differ")
    };
    let names = match (kind.field(first), kind.field(last)) {
        (Some(x), Some(y)) if x == y => format!(" ({x})"),
        (Some(x), Some(y)) => format!(" ({x} to {y})"),
        (Some(x), None) => format!(" (from {x})"),
        _ => String::new(),
    };
    format!(
        "{} descriptor {what}{names} {verb}: {} in {}, {} in {}",
        kind.name(),
        window(a.1, first, last),
        a.0,
        window(b.1, first, last),
        b.0
    )
}

/// `changed` when any two reads (or a read and the hub's copy) disagree, else `error` when the
/// set is incomplete or malformed, else `same`.
fn desc_verdict(
    reads: &[Read],
    hub: Option<&HubCopy>,
    halted: Option<&Halt>,
) -> (&'static str, String) {
    // The hub's copies only when they are what they claim to be (a failed hub read is zeros).
    let hub_dev = hub
        .map(|h| h.device.as_slice())
        .filter(|d| DeviceDescriptor::parse(d).is_some());
    let hub_cfg = hub
        .map(|h| h.config.as_slice())
        .filter(|c| c.len() >= 9 && c[1] == DT_CONFIG);
    for (kind, copy) in [(Kind::Device, hub_dev), (Kind::Config, hub_cfg)] {
        let mut all: Vec<(String, &[u8])> = reads
            .iter()
            .filter(|r| r.kind == kind)
            .filter_map(|r| r.got.as_ref().ok().map(|b| (r.label(), b.as_slice())))
            .collect();
        if let Some(b) = copy {
            all.push(("the hub's copy".into(), b));
        }
        for j in 1..all.len() {
            for i in 0..j {
                if let Some(at) = differ(all[i].1, all[j].1) {
                    return ("changed", describe_diff(kind, at, &all[i], &all[j]));
                }
            }
        }
        // The same request in both rounds must get the same number of bytes back.
        for r1 in reads.iter().filter(|r| r.kind == kind && r.round == 1) {
            let Ok(b1) = &r1.got else { continue };
            let twin = reads
                .iter()
                .find(|r| r.kind == kind && r.round == 2 && r.wlen == r1.wlen);
            if let Some(Ok(b2)) = twin.map(|r| &r.got) {
                if b1.len() != b2.len() {
                    return (
                        "changed",
                        format!(
                            "{} descriptor asked with wLength {}: {} bytes in round 1, {} in round 2",
                            kind.name(),
                            r1.wlen,
                            b1.len(),
                            b2.len()
                        ),
                    );
                }
            }
        }
    }
    if let Some(h) = halted {
        return ("error", format!("stopped before it finished: {}", h.says()));
    }
    for r in reads {
        if let Err(f) = &r.got {
            return (
                "error",
                format!(
                    "{} descriptor read with wLength {} failed in round {}: {}",
                    r.kind.name(),
                    r.wlen,
                    r.round,
                    f.says()
                ),
            );
        }
    }
    for r in reads {
        let Ok(b) = &r.got else { continue };
        let ty = b
            .get(1)
            .map_or("none".to_string(), |t| format!("0x{t:02X}"));
        match r.kind {
            Kind::Device => {
                let want = (r.wlen as usize).min(18);
                if b.len() < want {
                    return (
                        "error",
                        format!(
                            "device descriptor read with wLength {} returned {} bytes in round {}",
                            r.wlen,
                            b.len(),
                            r.round
                        ),
                    );
                }
                if r.wlen >= 18 && DeviceDescriptor::parse(b).is_none() {
                    return (
                        "error",
                        format!(
                            "device descriptor in round {} is malformed (type {ty})",
                            r.round
                        ),
                    );
                }
            }
            Kind::Config => {
                if b.len() < 9 || b[1] != DT_CONFIG {
                    return (
                        "error",
                        format!(
                            "configuration descriptor read with wLength {} in round {} is malformed ({} bytes, type {ty})",
                            r.wlen,
                            r.round,
                            b.len()
                        ),
                    );
                }
                if b.len() < r.wlen as usize {
                    return (
                        "error",
                        format!(
                            "configuration descriptor in round {}: wTotalLength {} but {} bytes came",
                            r.round,
                            le16(b, 2),
                            b.len()
                        ),
                    );
                }
            }
        }
    }
    let longest = |kind: Kind| {
        reads
            .iter()
            .filter(|r| r.kind == kind)
            .filter_map(|r| r.got.as_ref().ok().map(Vec::len))
            .max()
            .unwrap_or(0)
    };
    let mut d = format!("{} reads in 2 rounds agree byte for byte", reads.len());
    d.push_str(match (hub_dev.is_some(), hub_cfg.is_some()) {
        (true, true) => ", and with the hub's copy",
        (true, false) => ", and with the hub's device descriptor (no configuration copy)",
        (false, true) => ", and with the hub's configuration copy (no device descriptor copy)",
        (false, false) => " (no hub copy to compare)",
    });
    d.push_str(&format!(
        "; device {} bytes, configuration {} bytes",
        longest(Kind::Device),
        longest(Kind::Config)
    ));
    if let Some(n) = reads
        .iter()
        .filter(|r| r.kind == Kind::Device && r.wlen == 64)
        .filter_map(|r| r.got.as_ref().ok().map(Vec::len))
        .find(|&n| n > 18)
    {
        d.push_str(&format!(
            "; asked for 64 bytes it sent {n}, a device descriptor has 18"
        ));
    }
    ("same", d)
}

/// Every string index the reads and the hub's copy name.
fn referenced(reads: &[Read], hub: Option<&HubCopy>) -> Vec<u8> {
    let ok = |k: Kind| {
        reads
            .iter()
            .filter(move |r| r.kind == k)
            .filter_map(|r| r.got.as_ref().ok().map(Vec::as_slice))
    };
    let mut devices: Vec<&[u8]> = ok(Kind::Device).collect();
    let mut configs: Vec<&[u8]> = ok(Kind::Config).collect();
    if let Some(h) = hub {
        devices.push(&h.device);
        configs.push(&h.config);
    }
    string_refs(&devices, &configs)
}

/// String indices named by descriptors, sorted, without 0: iManufacturer, iProduct and
/// iSerialNumber of every device descriptor; iConfiguration, every iInterface (all alternate
/// settings) and every IAD iFunction of every configuration descriptor; and the iMACAddress of
/// a CDC Ethernet Networking descriptor (the CDC reader asks for it).
fn string_refs(devices: &[&[u8]], configs: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for d in devices {
        if let Some(p) = DeviceDescriptor::parse(d) {
            v.extend([p.i_manufacturer, p.i_product, p.i_serial]);
        }
    }
    for c in configs {
        if let Some(p) = Config::parse(c, false) {
            v.push(p.i_config);
            v.extend(p.interfaces.iter().map(|i| i.i_interface));
        }
        v.extend(extra_refs(c));
    }
    v.retain(|&i| i != 0);
    v.sort_unstable();
    v.dedup();
    v
}

/// IAD iFunction and CDC iMACAddress, which `Config` does not keep: walked the way
/// `Config::parse` walks (stops at a bad bLength, at most 512 descriptors).
fn extra_refs(b: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    if b.len() < 9 || b[1] != DT_CONFIG {
        return v;
    }
    let end = (le16(b, 2) as usize).min(b.len());
    let mut off = (b[0] as usize).max(9);
    let mut class = None;
    for _ in 0..512 {
        if off + 2 > end {
            break;
        }
        let len = b[off] as usize;
        if len < 2 || off + len > end {
            break;
        }
        let d = &b[off..off + len];
        match d[1] {
            DT_INTERFACE if len >= 9 => class = Some(d[5]),
            DT_IAD if len >= 8 => v.push(d[7]),
            // Ethernet Networking Functional Descriptor, in a communications interface.
            DT_CS_INTERFACE if len >= 4 && d[2] == 0x0F && class == Some(0x02) => v.push(d[3]),
            _ => {}
        }
        off += len;
    }
    v
}

/// The LANGIDs string 0 lists, distinct and in its order: (the first [`MAX_LANGS`], how many
/// it lists).
fn langids(d: &[u8]) -> (Vec<u16>, usize) {
    if d.len() < 2 || d[1] != DT_STRING {
        return (Vec::new(), 0);
    }
    let n = (d[0] as usize).min(d.len());
    let mut all: Vec<u16> = Vec::new();
    for c in d.get(2..n).unwrap_or(&[]).chunks_exact(2) {
        let l = u16::from_le_bytes([c[0], c[1]]);
        if !all.contains(&l) {
            all.push(l);
        }
    }
    let listed = all.len();
    all.truncate(MAX_LANGS);
    (all, listed)
}

/// A string descriptor's text as UTF-16 units, trailing NULs dropped (empty: no string). None
/// when the answer is not a string descriptor.
fn string_units(d: &[u8]) -> Option<Vec<u16>> {
    if d.is_empty() {
        return Some(Vec::new());
    }
    if d.len() < 2 || d[1] != DT_STRING {
        return None;
    }
    // bLength is the device's word: never past what came, never below the header.
    let n = (d[0] as usize).min(d.len());
    if n < 2 {
        return None;
    }
    let mut u: Vec<u16> = d[2..n]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    while u.last() == Some(&0) {
        u.pop();
    }
    Some(u)
}

/// Device text for a line: control and invisible characters gone, at most `max` characters.
fn clean(units: &[u16], max: usize) -> String {
    let s = crate::win::sanitize(&String::from_utf16_lossy(units));
    if s.chars().count() <= max {
        return s;
    }
    let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
    t.push('…');
    t
}

/// What the string sweep found.
#[derive(Default)]
struct Sweep {
    /// Non-empty strings read.
    read: u32,
    /// Non-empty strings at indices no descriptor names, per (index, LANGID).
    hidden: u32,
    /// Hidden lines written.
    shown: usize,
    malformed: u32,
    first_malformed: Option<(u8, u16)>,
    /// Named strings as read: (index, LANGID, text).
    texts: Vec<(u8, u16, Vec<u16>)>,
    /// LANGIDs asked with (None: string 0 was never asked).
    langs: Option<Vec<u16>>,
    /// How many LANGIDs string 0 lists.
    listed: usize,
    no_table: bool,
    /// The descriptors name at least one string.
    named: bool,
    /// Every named string was read in every language.
    compared: bool,
}

impl Sweep {
    fn take(
        &mut self,
        index: u8,
        lang: u16,
        got: Result<Vec<u8>, Fail>,
        named: bool,
        emit: &mut dyn FnMut(&str, &str, String),
    ) {
        let Ok(d) = got else { return };
        let Some(units) = string_units(&d) else {
            self.malformed += 1;
            self.first_malformed.get_or_insert((index, lang));
            return;
        };
        if !units.is_empty() {
            self.read += 1;
        }
        if named {
            self.texts.push((index, lang, units));
            return;
        }
        if units.is_empty() {
            return;
        }
        self.hidden += 1;
        if self.shown < MAX_HIDDEN_LINES {
            self.shown += 1;
            emit(
                "strings",
                "hidden",
                format!(
                    "index 0x{index:02X} (LANGID {lang:04X}): \"{}\"",
                    clean(&units, MAX_TEXT)
                ),
            );
        }
    }
}

/// String 0, then the named strings in every language, then every other index 1..=255 in
/// every language.
fn sweep(
    a: &mut Asker,
    refs: &[u8],
    st: &mut Sweep,
    emit: &mut dyn FnMut(&str, &str, String),
) -> Result<(), Halt> {
    st.named = !refs.is_empty();
    let zero = a.get(DT_STRING, 0, 0, STRING_LEN, st.named)?;
    let (mut langs, listed) = match &zero {
        Ok(d) => {
            if string_units(d).is_none() {
                st.malformed += 1;
                st.first_malformed.get_or_insert((0, 0));
            }
            langids(d)
        }
        Err(_) => (Vec::new(), 0),
    };
    st.listed = listed;
    st.no_table = langs.is_empty();
    if langs.is_empty() {
        langs.push(FALLBACK_LANG);
    }
    st.langs = Some(langs.clone());
    for (n, &lang) in langs.iter().enumerate() {
        for &i in refs {
            let got = a.get(DT_STRING, i, lang, STRING_LEN, n == 0)?;
            st.take(i, lang, got, true, emit);
        }
    }
    st.compared = true;
    for &lang in &langs {
        for i in 1..=255u8 {
            if refs.binary_search(&i).is_ok() {
                continue;
            }
            let got = a.get(DT_STRING, i, lang, STRING_LEN, false)?;
            st.take(i, lang, got, false, emit);
        }
    }
    Ok(())
}

/// The first named string whose text depends on the language asked for.
fn langs_differ(texts: &[(u8, u16, Vec<u16>)]) -> Option<String> {
    for (k, (i, l, t)) in texts.iter().enumerate() {
        for (j, m, u) in &texts[..k] {
            if j == i && m != l && u != t {
                return Some(format!(
                    "index 0x{i:02X}: LANGID {m:04X} \"{}\" vs LANGID {l:04X} \"{}\"",
                    clean(u, MAX_LANG_TEXT),
                    clean(t, MAX_LANG_TEXT)
                ));
            }
        }
    }
    None
}

// ------------------------------------------------------------------ the real device

/// Windows' documented default timeout of the control pipe, put back if the one in force could
/// not be read.
const DEFAULT_CONTROL_TIMEOUT_MS: u32 = 5_000;

fn last_error() -> u32 {
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

/// GET_DESCRIPTOR on the default pipe through WinUSB. Every exchange that gets an answer is
/// logged as a request + response packet pair, like the capture's own control transfers.
struct WinusbWire<'a> {
    h: WINUSB_INTERFACE_HANDLE,
    out: &'a Out,
    stop: &'a AtomicBool,
    t0: std::time::Instant,
}

impl Wire for WinusbWire<'_> {
    fn get(&mut self, dtype: u8, index: u8, langid: u16, len: u16) -> Result<Vec<u8>, Fail> {
        let value = ((dtype as u16) << 8) | index as u16;
        let setup = WINUSB_SETUP_PACKET {
            RequestType: 0x80, // device to host, standard, device
            Request: 6,        // GET_DESCRIPTOR
            Value: value,
            Index: langid,
            Length: len,
        };
        let mut buf = vec![0u8; len as usize];
        let mut got = 0u32;
        let ok = unsafe {
            WinUsb_ControlTransfer(
                self.h,
                setup,
                buf.as_mut_ptr(),
                len as u32,
                &mut got,
                std::ptr::null(),
            )
        } != 0;
        if !ok {
            return Err(match last_error() {
                31 => Fail::Stall,    // ERROR_GEN_FAILURE: the device STALLed
                121 => Fail::Timeout, // ERROR_SEM_TIMEOUT: the pipe's timeout ran out
                // DEVICE_NOT_CONNECTED, BAD_COMMAND, OPERATION_ABORTED, INVALID_HANDLE,
                // NO_SUCH_DEVICE: unplugged, re-enumerated, or the handle broke.
                e @ (1167 | 22 | 995 | 6 | 433) => Fail::Gone(e),
                e => Fail::Other(e),
            });
        }
        buf.truncate((got as usize).min(len as usize));
        let s = [
            0x80,
            6,
            value as u8,
            (value >> 8) as u8,
            langid as u8,
            (langid >> 8) as u8,
            len as u8,
            (len >> 8) as u8,
        ];
        self.out.pkt("out", 0x00, "ctrl", 0, Some(&s), &[]);
        self.out.pkt("in", 0x80, "ctrl", 0, Some(&s), &buf);
        Ok(buf)
    }

    fn now_ms(&self) -> u64 {
        self.t0.elapsed().as_millis() as u64
    }

    fn pause(&mut self, ms: u64) {
        let end = self.now_ms() + ms;
        while !self.stopped() && self.now_ms() < end {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
}

/// [`REQUEST_TIMEOUT_MS`] on the control pipe while the probe runs; the timeout in force before
/// is put back when this is dropped (the class readers keep theirs).
struct ControlTimeout {
    h: WINUSB_INTERFACE_HANDLE,
    old: u32,
}

impl ControlTimeout {
    fn set(h: WINUSB_INTERFACE_HANDLE) -> Result<Self, u32> {
        let (mut old, mut n) = (0u32, 4u32);
        let read = unsafe {
            WinUsb_GetPipePolicy(
                h,
                0,
                PIPE_TRANSFER_TIMEOUT,
                &mut n,
                &mut old as *mut u32 as *mut _,
            )
        } != 0
            && n == 4;
        let t = REQUEST_TIMEOUT_MS;
        if unsafe {
            WinUsb_SetPipePolicy(h, 0, PIPE_TRANSFER_TIMEOUT, 4, &t as *const u32 as *const _)
        } == 0
        {
            return Err(last_error());
        }
        Ok(Self {
            h,
            old: if read {
                old
            } else {
                DEFAULT_CONTROL_TIMEOUT_MS
            },
        })
    }
}

impl Drop for ControlTimeout {
    fn drop(&mut self) {
        unsafe {
            WinUsb_SetPipePolicy(
                self.h,
                0,
                PIPE_TRANSFER_TIMEOUT,
                4,
                &self.old as *const u32 as *const _,
            )
        };
    }
}

/// Runs the probe on a device WinUSB has just opened (`h`: its first interface's handle), before
/// any class reader starts, and writes the PROBE lines to `out`. Never panics: a failure on
/// something the device sent ends the probe with what it has.
pub(super) fn run_on(
    h: WINUSB_INTERFACE_HANDLE,
    out: &Out,
    stop: &AtomicBool,
    hub: Option<&HubCopy>,
) {
    let line = |check: &str, verdict: &str, detail: String| {
        out.fields("PROBE", &[check.to_string(), verdict.to_string(), detail])
    };
    let _timeout = match ControlTimeout::set(h) {
        Ok(t) => t,
        Err(e) => {
            let why = format!("could not limit a request to {REQUEST_TIMEOUT_MS} ms (error {e})");
            line("desc", "error", format!("{why}; nothing was asked"));
            line(
                "strings",
                "done",
                format!("0 strings read, 0 unreferenced; stopped: {why}"),
            );
            return;
        }
    };
    let mut wire = WinusbWire {
        h,
        out,
        stop,
        t0: std::time::Instant::now(),
    };
    let (mut desc, mut done, mut hidden) = (false, false, 0u32);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run(&mut wire, hub, &mut |check, verdict, detail| {
            match (check, verdict) {
                ("desc", _) => desc = true,
                ("strings", "done") => done = true,
                ("strings", "hidden") => hidden += 1,
                _ => {}
            }
            line(check, verdict, detail)
        })
    }));
    if r.is_err() {
        let why = "the probe failed on something the device sent";
        if !desc {
            line("desc", "error", why.into());
        }
        if !done {
            line(
                "strings",
                "done",
                format!("{hidden} strings read, {hidden} unreferenced; stopped: {why}"),
            );
        }
    }
    // _timeout drops here: the control pipe gets its old timeout back.
}

#[cfg(test)]
mod tests {
    use super::*;

    type Lines = Vec<(String, String, String)>;

    fn sd(s: &str) -> Vec<u8> {
        let u: Vec<u16> = s.encode_utf16().collect();
        let mut v = vec![(2 + u.len() * 2) as u8, DT_STRING];
        for x in u {
            v.extend(x.to_le_bytes());
        }
        v
    }

    /// iManufacturer 1, iProduct 2, no serial.
    fn device(vid: u16, pid: u16) -> Vec<u8> {
        let mut d = vec![18, 1, 0x00, 0x02, 0, 0, 0, 64];
        d.extend(vid.to_le_bytes());
        d.extend(pid.to_le_bytes());
        d.extend([0x00, 0x01, 1, 2, 0, 1]);
        d
    }

    /// One boot keyboard interface, no strings named.
    fn config() -> Vec<u8> {
        vec![
            9, 2, 34, 0, 1, 1, 0, 0xA0, 50, // configuration
            9, 4, 0, 0, 1, 3, 1, 1, 0, // interface 0: HID boot keyboard
            9, 0x21, 0x11, 0x01, 0, 1, 0x22, 63, 0, // HID
            7, 5, 0x81, 3, 8, 0, 10, // EP1 IN interrupt
        ]
    }

    /// A scripted device: a receiver with strings 1 and 2 in US English.
    struct Fake {
        t: u64,
        device: Vec<u8>,
        /// From this device-descriptor read on (counted from 1), this one is served.
        swap: Option<(usize, Vec<u8>)>,
        /// Served for device-descriptor requests of 64 bytes or more.
        long: Option<Vec<u8>>,
        config: Option<Vec<u8>>,
        table: Option<Vec<u8>>,
        strings: Vec<(u8, u16, Vec<u8>)>,
        /// Served for any other string index (in any language).
        every: Option<Vec<u8>>,
        /// From this request on (counted from 1), nothing answers.
        hang_from: Option<usize>,
        latency: u64,
        /// Stopped once this many requests were made.
        stop_after: Option<usize>,
        device_reads: usize,
        asked: Vec<(u8, u8, u16, u16)>,
    }

    impl Fake {
        fn new() -> Self {
            Fake {
                t: 0,
                device: device(0x046D, 0xC529),
                swap: None,
                long: None,
                config: Some(config()),
                table: Some(vec![4, 3, 0x09, 0x04]),
                strings: vec![(1, 0x0409, sd("Logitech")), (2, 0x0409, sd("USB Receiver"))],
                every: None,
                hang_from: None,
                latency: 1,
                stop_after: None,
                device_reads: 0,
                asked: Vec::new(),
            }
        }

        fn hub(&self) -> HubCopy {
            HubCopy {
                device: self.device.clone(),
                config: self.config.clone().unwrap_or_default(),
            }
        }
    }

    impl Wire for Fake {
        fn get(&mut self, dtype: u8, index: u8, langid: u16, len: u16) -> Result<Vec<u8>, Fail> {
            self.asked.push((dtype, index, langid, len));
            if self.hang_from.is_some_and(|n| self.asked.len() >= n) {
                self.t += REQUEST_TIMEOUT_MS as u64;
                return Err(Fail::Timeout);
            }
            self.t += self.latency;
            let full = match (dtype, index) {
                (DT_DEVICE, 0) => {
                    self.device_reads += 1;
                    match (&self.swap, &self.long) {
                        (Some((n, d)), _) if self.device_reads >= *n => d.clone(),
                        (_, Some(d)) if len >= 64 => d.clone(),
                        _ => self.device.clone(),
                    }
                }
                (DT_CONFIG, 0) => self.config.clone().ok_or(Fail::Stall)?,
                (DT_STRING, 0) => self.table.clone().ok_or(Fail::Stall)?,
                (DT_STRING, i) => self
                    .strings
                    .iter()
                    .find(|(k, l, _)| *k == i && *l == langid)
                    .map(|(_, _, s)| s.clone())
                    .or_else(|| self.every.clone())
                    .ok_or(Fail::Stall)?,
                _ => return Err(Fail::Stall),
            };
            Ok(full[..full.len().min(len as usize)].to_vec())
        }
        fn now_ms(&self) -> u64 {
            self.t
        }
        fn pause(&mut self, ms: u64) {
            self.t += ms;
        }
        fn stopped(&self) -> bool {
            self.stop_after.is_some_and(|n| self.asked.len() >= n)
        }
    }

    fn probe(f: &mut Fake, hub: Option<&HubCopy>) -> Lines {
        let mut lines = Vec::new();
        run(f, hub, &mut |c, v, d| {
            lines.push((c.to_string(), v.to_string(), d))
        });
        lines
    }

    fn of<'a>(lines: &'a Lines, check: &str) -> Vec<&'a (String, String, String)> {
        lines.iter().filter(|l| l.0 == check).collect()
    }

    fn one<'a>(lines: &'a Lines, check: &str, verdict: &str) -> &'a str {
        let v: Vec<_> = lines
            .iter()
            .filter(|l| l.0 == check && l.1 == verdict)
            .collect();
        assert_eq!(v.len(), 1, "{check} {verdict} in {lines:#?}");
        &v[0].2
    }

    #[test]
    fn stable_descriptors_are_same() {
        let mut f = Fake::new();
        let hub = f.hub();
        let l = probe(&mut f, Some(&hub));
        assert_eq!(l[0].0, "desc");
        assert_eq!(of(&l, "desc").len(), 1);
        let d = one(&l, "desc", "same");
        assert!(
            d.contains("10 reads in 2 rounds agree") && d.contains("hub's copy"),
            "{d}"
        );
        assert_eq!(one(&l, "strings", "done"), "2 strings read, 0 unreferenced");
        assert_eq!(one(&l, "langs", "same"), "1 languages");
        assert!(of(&l, "strings").iter().all(|x| x.1 != "hidden"));
        // The whole sweep ran: unreferenced STALLs are the normal answer, not failures.
        assert_eq!(f.asked.len(), 10 + 1 + 255);
        assert!(f.t < BUDGET_MS);
        // Read-only: only GET_DESCRIPTOR of device, configuration and string descriptors.
        assert!(
            f.asked
                .iter()
                .all(|a| matches!(a.0, DT_DEVICE | DT_CONFIG | DT_STRING))
        );
        let dev_lens: Vec<u16> = f
            .asked
            .iter()
            .filter(|a| a.0 == DT_DEVICE)
            .map(|a| a.3)
            .collect();
        assert_eq!(dev_lens, [8, 18, 64, 8, 18, 64]);
        let cfg_lens: Vec<u16> = f
            .asked
            .iter()
            .filter(|a| a.0 == DT_CONFIG)
            .map(|a| a.3)
            .collect();
        assert_eq!(cfg_lens, [9, 34, 9, 34]);
    }

    #[test]
    fn same_without_hub_copy_compares_reads_only() {
        let mut f = Fake::new();
        let l = probe(&mut f, None);
        assert!(one(&l, "desc", "same").contains("no hub copy"));
        // A failed hub read (zeros) is not compared either.
        let mut f = Fake::new();
        let hub = HubCopy {
            device: vec![0; 18],
            config: Vec::new(),
        };
        let l = probe(&mut f, Some(&hub));
        assert!(one(&l, "desc", "same").contains("no hub copy"));
    }

    #[test]
    fn device_descriptor_changing_between_reads_is_changed() {
        let mut f = Fake::new();
        // Round 2 (device reads 4-6) answers with another product ID.
        f.swap = Some((4, device(0x046D, 0xABCD)));
        let hub = f.hub();
        let l = probe(&mut f, Some(&hub));
        assert_eq!(of(&l, "desc").len(), 1);
        assert_eq!(
            one(&l, "desc", "changed"),
            "device descriptor bytes 10-11 (idProduct) differ: 29 C5 in round 1 wLength 18, CD AB in round 2 wLength 18"
        );
        // The rest of the probe still runs.
        assert_eq!(one(&l, "strings", "done"), "2 strings read, 0 unreferenced");
    }

    #[test]
    fn answer_by_request_length_is_changed() {
        let mut f = Fake::new();
        f.long = Some(device(0x1234, 0xC529));
        let l = probe(&mut f, None);
        let d = one(&l, "desc", "changed");
        assert!(
            d.contains("bytes 8-9 (idVendor)") && d.contains("round 1 wLength 64"),
            "{d}"
        );
    }

    #[test]
    fn disagreeing_with_the_hub_copy_is_changed() {
        let mut f = Fake::new();
        let mut hub = f.hub();
        hub.config[8] = 250; // 500 mA when the hub read it
        let l = probe(&mut f, Some(&hub));
        assert_eq!(
            one(&l, "desc", "changed"),
            "configuration descriptor byte 8 (bMaxPower) differs: 32 in round 1 wLength 9, FA in the hub's copy"
        );
    }

    #[test]
    fn answer_length_changing_between_rounds_is_changed() {
        let mut f = Fake::new();
        // The last read (round 2, wLength 64) comes back two bytes longer.
        let mut longer = device(0x046D, 0xC529);
        longer.extend([0xAA, 0xBB]);
        f.swap = Some((6, longer));
        let l = probe(&mut f, None);
        assert_eq!(
            one(&l, "desc", "changed"),
            "device descriptor asked with wLength 64: 18 bytes in round 1, 20 in round 2"
        );
    }

    #[test]
    fn total_length_disagreeing_with_the_hub_is_changed() {
        let mut f = Fake::new();
        let hub = f.hub();
        let mut c = config();
        c.extend([7, 5, 0x02, 3, 8, 0, 10]); // an OUT endpoint the hub never saw
        c[2] = 41;
        f.config = Some(c);
        let l = probe(&mut f, Some(&hub));
        assert_eq!(
            one(&l, "desc", "changed"),
            "configuration descriptor byte 2 (wTotalLength) differs: 29 in round 1 wLength 9, 22 in the hub's copy"
        );
    }

    #[test]
    fn failed_descriptor_read_is_error() {
        let mut f = Fake::new();
        f.config = None; // every configuration request STALLs
        let l = probe(&mut f, None);
        assert_eq!(
            one(&l, "desc", "error"),
            "configuration descriptor read with wLength 9 failed in round 1: STALL"
        );
        // Strings are still swept, from what the device descriptor names.
        assert_eq!(one(&l, "strings", "done"), "2 strings read, 0 unreferenced");
    }

    #[test]
    fn hidden_string_is_reported() {
        let mut f = Fake::new();
        f.strings
            .push((0x42, 0x0409, sd("powershell -w hidden\t-c \u{7}iex")));
        let hub = f.hub();
        let l = probe(&mut f, Some(&hub));
        assert_eq!(
            one(&l, "strings", "hidden"),
            "index 0x42 (LANGID 0409): \"powershell -w hidden -c iex\""
        );
        assert_eq!(one(&l, "strings", "done"), "3 strings read, 1 unreferenced");
        // Lines come in order: desc, hidden, done, langs.
        let order: Vec<&str> = l.iter().map(|x| x.1.as_str()).collect();
        assert_eq!(order, ["same", "hidden", "done", "same"]);
    }

    #[test]
    fn hidden_text_is_cut_and_lines_are_capped() {
        let mut f = Fake::new();
        f.every = Some(sd(&"A".repeat(126)));
        let l = probe(&mut f, None);
        let hidden: Vec<_> = l.iter().filter(|x| x.1 == "hidden").collect();
        assert_eq!(hidden.len(), MAX_HIDDEN_LINES);
        let text = hidden[0].2.split('"').nth(1).unwrap();
        assert_eq!(text.chars().count(), MAX_TEXT);
        assert!(text.ends_with('…'));
        assert_eq!(
            one(&l, "strings", "done"),
            "255 strings read, 253 unreferenced"
        );
    }

    #[test]
    fn referenced_strings_differing_by_language() {
        let mut f = Fake::new();
        f.table = Some(vec![6, 3, 0x09, 0x04, 0x07, 0x04]);
        f.strings.push((1, 0x0407, sd("Logitech")));
        f.strings.push((2, 0x0407, sd("USB-Empfänger")));
        let l = probe(&mut f, None);
        assert_eq!(
            one(&l, "langs", "differ"),
            "index 0x02: LANGID 0409 \"USB Receiver\" vs LANGID 0407 \"USB-Empfänger\""
        );
        assert_eq!(f.asked.len(), 10 + 1 + 2 * 255);

        let mut f = Fake::new();
        f.table = Some(vec![6, 3, 0x09, 0x04, 0x07, 0x04]);
        f.strings.push((1, 0x0407, sd("Logitech")));
        f.strings.push((2, 0x0407, sd("USB Receiver")));
        let l = probe(&mut f, None);
        assert_eq!(one(&l, "langs", "same"), "2 languages");
    }

    #[test]
    fn missing_langid_table() {
        let mut f = Fake::new();
        f.table = None;
        let l = probe(&mut f, None);
        assert_eq!(one(&l, "langs", "missing"), "no LANGID table");
        // Swept in US English all the same.
        assert_eq!(one(&l, "strings", "done"), "2 strings read, 0 unreferenced");
        // No strings named and none listed: nothing is missing.
        let mut f = Fake::new();
        f.device = vec![18, 1, 0, 2, 0, 0, 0, 64, 1, 2, 3, 4, 0, 1, 0, 0, 0, 1];
        f.table = None;
        f.strings.clear();
        let l = probe(&mut f, None);
        assert_eq!(one(&l, "langs", "same"), "0 languages");
        assert_eq!(one(&l, "strings", "done"), "0 strings read, 0 unreferenced");
    }

    #[test]
    fn repeated_timeouts_stop_the_sweep() {
        let mut f = Fake::new();
        // Requests 1-10 are the descriptors, 11 is string 0, 12-13 the named strings: the sweep
        // answers a few STALLs, then hangs.
        f.hang_from = Some(20);
        let l = probe(&mut f, None);
        assert_eq!(
            one(&l, "strings", "done"),
            "2 strings read, 0 unreferenced; stopped: 5 requests in a row failed (last: no answer in 500 ms)"
        );
        assert_eq!(f.asked.len(), 24, "nothing is asked after the fifth");
        assert!(f.t < 3_000);
        assert_eq!(one(&l, "langs", "same"), "1 languages");
    }

    #[test]
    fn repeated_stalls_where_answers_are_due_stop_the_sweep() {
        let mut f = Fake::new();
        // A device that names strings 1-6 and STALLs them all, string 0 included.
        f.device = vec![18, 1, 0, 2, 0, 0, 0, 64, 1, 2, 3, 4, 0, 1, 1, 2, 3, 1];
        let mut c = config();
        c[6] = 4; // iConfiguration
        c[17] = 5; // iInterface
        f.config = Some(c);
        f.table = None;
        f.strings.clear();
        let l = probe(&mut f, None);
        assert!(
            one(&l, "strings", "done")
                .ends_with("stopped: 5 requests in a row failed (last: STALL)")
        );
        assert_eq!(f.asked.len(), 10 + 5);
        assert_eq!(one(&l, "langs", "missing"), "no LANGID table");
    }

    #[test]
    fn hanging_descriptor_reads_end_the_probe() {
        let mut f = Fake::new();
        f.hang_from = Some(1);
        let l = probe(&mut f, None);
        assert_eq!(
            one(&l, "desc", "error"),
            "stopped before it finished: 5 requests in a row failed (last: no answer in 500 ms)"
        );
        assert!(one(&l, "strings", "done").starts_with("0 strings read, 0 unreferenced; stopped:"));
        assert!(of(&l, "langs").is_empty());
        assert_eq!(f.asked.len(), 5);
    }

    #[test]
    fn stop_flag_ends_the_probe_at_once() {
        let mut f = Fake::new();
        f.stop_after = Some(3);
        let l = probe(&mut f, None);
        assert_eq!(
            one(&l, "desc", "error"),
            "stopped before it finished: the capture was stopped"
        );
        assert_eq!(
            one(&l, "strings", "done"),
            "0 strings read, 0 unreferenced; stopped: the capture was stopped"
        );
        assert_eq!(f.asked.len(), 3);

        // Stopped in the sweep: what was read is still said.
        let mut f = Fake::new();
        f.strings.push((0x10, 0x0409, sd("x")));
        f.stop_after = Some(40);
        let l = probe(&mut f, None);
        assert_eq!(
            one(&l, "strings", "done"),
            "3 strings read, 1 unreferenced; stopped: the capture was stopped"
        );
        assert_eq!(f.asked.len(), 40);
    }

    #[test]
    fn time_budget_is_kept() {
        let mut f = Fake::new();
        // Eight languages at 10 ms a request would take 20 s.
        let mut t = vec![18, 3];
        for l in 0x0401u16..=0x0408 {
            t.extend(l.to_le_bytes());
        }
        f.table = Some(t);
        f.latency = 10;
        let l = probe(&mut f, None);
        assert!(one(&l, "strings", "done").ends_with("stopped: the 10 s time budget ran out"));
        assert!(f.t <= BUDGET_MS, "{} ms", f.t);
        assert_eq!(one(&l, "langs", "same"), "8 languages");

        // More than 8 LANGIDs: the first 8 are used.
        let mut f = Fake::new();
        let mut t = vec![22, 3];
        for l in 0x0401u16..=0x040A {
            t.extend(l.to_le_bytes());
        }
        f.table = Some(t);
        let l = probe(&mut f, None);
        assert_eq!(
            one(&l, "langs", "same"),
            "8 languages (it lists 10; the first 8 were read)"
        );
        assert!(f.asked.iter().all(|a| a.2 != 0x0409 && a.2 != 0x040A));
    }

    #[test]
    fn device_gone_ends_the_probe() {
        struct Gone(u64, usize);
        impl Wire for Gone {
            fn get(&mut self, _: u8, _: u8, _: u16, _: u16) -> Result<Vec<u8>, Fail> {
                self.1 += 1;
                Err(Fail::Gone(1167))
            }
            fn now_ms(&self) -> u64 {
                self.0
            }
            fn pause(&mut self, ms: u64) {
                self.0 += ms;
            }
            fn stopped(&self) -> bool {
                false
            }
        }
        let mut g = Gone(0, 0);
        let mut lines = Vec::new();
        run(&mut g, None, &mut |c, v, d| {
            lines.push((c.to_string(), v.to_string(), d))
        });
        assert_eq!(g.1, 1);
        assert_eq!(
            one(&lines, "desc", "error"),
            "stopped before it finished: the device stopped answering (error 1167)"
        );
    }

    #[test]
    fn references_include_iad_and_cdc_mac() {
        let dev = device(0x1209, 0x0001);
        let cfg: Vec<u8> = vec![
            9, 2, 0x53, 0, 2, 1, 3, 0x80, 50, // configuration, iConfiguration 3
            8, 0x0B, 0, 2, 2, 6, 0, 7, // IAD, iFunction 7
            9, 4, 0, 0, 1, 2, 6, 0, 4, // CDC ECM control, iInterface 4
            5, 0x24, 0, 0x10, 0x01, // header
            13, 0x24, 0x0F, 9, 0, 0, 0, 0, 0xEA, 5, 0, 0, 0, // ethernet, iMACAddress 9
            7, 5, 0x83, 3, 16, 0, 9, // notification
            9, 4, 1, 0, 0, 0x0A, 0, 0, 0, // data, alt 0
            9, 4, 1, 1, 2, 0x0A, 0, 0, 8, // data, alt 1, iInterface 8
            7, 5, 0x81, 2, 64, 0, 0, //
            7, 5, 0x02, 2, 64, 0, 0, //
        ];
        assert_eq!(cfg.len(), 0x53);
        assert_eq!(
            string_refs(&[dev.as_slice()], &[cfg.as_slice()]),
            [1, 2, 3, 4, 7, 8, 9]
        );
        // The same subtype outside a communications interface names nothing.
        let mut other = cfg.clone();
        other[22] = 0xFF;
        assert_eq!(
            string_refs(&[dev.as_slice()], &[other.as_slice()]),
            [1, 2, 3, 4, 7, 8]
        );
    }

    #[test]
    fn string_answers_are_hostile() {
        assert_eq!(string_units(&[]), Some(vec![]));
        assert_eq!(string_units(&[0xFF]), None);
        assert_eq!(string_units(&[1, 3]), None);
        assert_eq!(string_units(&[0, 3, 0x41, 0]), None);
        assert_eq!(string_units(&[4, 5, 0x41, 0]), None);
        assert_eq!(string_units(&[0xFF, 3, 0x41, 0, 0x42]), Some(vec![0x41]));
        assert_eq!(string_units(&[6, 3, 0x41, 0, 0, 0]), Some(vec![0x41]));
        assert_eq!(langids(&[0xFF, 3, 9, 4, 9, 4, 7]), (vec![0x0409], 1));
        assert_eq!(langids(&[4, 1, 9, 4]), (vec![], 0));
        assert_eq!(window(&[1, 2, 3], 0, 99), "01 02 03 …");
        assert_eq!(differ(&[1, 2], &[1, 2, 3]), None);
        assert_eq!(differ(&[1, 2, 3, 4], &[1, 9, 3, 9]), Some((1, 3)));
    }

    #[test]
    fn malformed_answers_are_reported_not_panicked_on() {
        let mut f = Fake::new();
        f.strings
            .push((0x30, 0x0409, vec![9, 5, 1, 2, 3, 4, 5, 6, 7])); // not a string
        f.config = Some(vec![9, 2, 0xFF, 0xFF, 1, 1, 0, 0x80, 50, 0, 4]); // huge wTotalLength
        let l = probe(&mut f, None);
        assert!(f.asked.iter().all(|a| a.3 <= MAX_CONFIG));
        assert!(
            f.asked
                .iter()
                .any(|a| a.0 == DT_CONFIG && a.3 == MAX_CONFIG)
        );
        assert!(
            one(&l, "desc", "error").contains("wTotalLength 65535 but 11 bytes came"),
            "{l:#?}"
        );
        assert_eq!(
            one(&l, "strings", "done"),
            "2 strings read, 0 unreferenced; 1 malformed answer(s), the first for index 0x30 (LANGID 0409)"
        );
    }

    /// Random device answers (a fixed LCG): the probe always ends with its lines and never
    /// asks for more than it may.
    #[test]
    fn random_answers_never_panic() {
        let mut seed: u64 = 0x5eed_1234_abcd_0001;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u32
        };
        fn bytes(n: usize, next: &mut dyn FnMut() -> u32) -> Vec<u8> {
            (0..n).map(|_| next() as u8).collect()
        }
        for _ in 0..300 {
            let mut f = Fake::new();
            let n = (next() % 40) as usize;
            f.device = bytes(n, &mut next);
            if next() % 2 == 0 && f.device.len() > 1 {
                f.device[1] = DT_DEVICE;
            }
            let n = (next() % 80) as usize;
            let mut c = bytes(n, &mut next);
            if c.len() > 1 {
                c[1] = DT_CONFIG;
            }
            f.config = Some(c);
            let n = (next() % 24) as usize;
            let mut t = bytes(n, &mut next);
            if t.len() > 1 {
                t[1] = DT_STRING;
            }
            f.table = Some(t);
            let n = (next() % 12) as usize;
            f.every = (next() % 3 == 0).then(|| bytes(n, &mut next));
            let hub = HubCopy {
                device: bytes((next() % 20) as usize, &mut next),
                config: bytes((next() % 40) as usize, &mut next),
            };
            let l = probe(&mut f, Some(&hub));
            assert_eq!(of(&l, "desc").len(), 1);
            assert_eq!(l.iter().filter(|x| x.1 == "done").count(), 1);
            assert!(l.iter().filter(|x| x.1 == "hidden").count() <= MAX_HIDDEN_LINES);
            assert!(f.t <= BUDGET_MS);
            assert!(f.asked.iter().all(|a| a.3 <= MAX_CONFIG));
            for x in &l {
                assert!(!x.2.contains('\t') && !x.2.contains('\n'), "{x:?}");
            }
        }
    }
}
