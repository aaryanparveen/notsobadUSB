//! Reading what a captured HID device sends. A bounded walk of the HID report descriptor
//! builds a field map for every report ID (where each Input field sits, its usages, logical
//! range and size, with Push/Pop, Report ID and extended usages handled as Windows' parser
//! handles them), and decoders turn reports into what the device tried to type (every Input
//! field on usage page 0x07, array or bitmap, at any bit offset and in any collection), the
//! media/launch/power buttons it pressed and how it moved the pointer. Everything here
//! handles device-supplied bytes, so every loop is bounded and every index is checked.

/// Report IDs of the device's keyboard and mouse collections (None = no report IDs used, or
/// no such collection), and the consumer/system control reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    pub uses_ids: bool,
    /// The first report ID that carries input in a Keyboard or Keypad collection (or is
    /// declared inside one). Decoding does not depend on it: see [`ReportMap`].
    pub keyboard_id: Option<u8>,
    pub mouse_id: Option<u8>,
    /// A Keyboard (01:06) or Keypad (01:07) top-level collection, extended usages included.
    pub has_keyboard: bool,
    /// A Mouse (01:02) or Pointer (01:01) top-level collection.
    pub has_mouse: bool,
    /// A Consumer Control collection (usage page 0x0C, usage 0x01): media and launch keys.
    pub has_consumer: bool,
    /// A System Control collection (page 0x01, usage 0x80): power down, sleep, wake.
    pub has_system: bool,
    pub consumer_id: Option<u8>,
    pub system_id: Option<u8>,
    /// Where the consumer-control input fields are (first report ID of the collection).
    pub consumer: Option<CtlReport>,
    pub system: Option<CtlReport>,
}

/// Most input fields kept per consumer/system report.
pub const MAX_FIELDS: usize = 4;
/// Most explicit Usage items kept per field.
pub const MAX_USAGES: usize = 24;

/// One input field of a consumer or system control report, as the descriptor declares it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtlField {
    /// Bit offset in the payload (report ID removed).
    pub bit: u16,
    /// Bits per element (1..=32).
    pub size: u8,
    /// Elements (capped at 255; at most 32 are decoded).
    pub count: u8,
    /// Array style (each element holds the index of a pressed usage) rather than variable
    /// (bitmap: one element per usage).
    pub array: bool,
    pub page: u16,
    pub logical_min: i32,
    pub logical_max: i32,
    /// Usage Minimum/Maximum (used when no Usage items were listed).
    pub usage_min: u16,
    pub usage_max: u16,
    /// Usage items in order (the first `n_usages`).
    pub usages: [u16; MAX_USAGES],
    pub n_usages: u8,
}

/// The input fields of one consumer or system control report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtlReport {
    /// Report ID (None when the descriptor uses no report IDs).
    pub id: Option<u8>,
    pub fields: [CtlField; MAX_FIELDS],
    pub n_fields: u8,
}

// ------------------------------------------------------------------ report field map

/// Report descriptors are read up to this size (and the longest report a transfer is
/// gathered for is capped at it).
pub const MAX_DESCRIPTOR: usize = 4096;
/// Most keys decoded as held at once in one report (an NKRO bitmap has about 110 real keys);
/// more is flagged in [`Keys::overflow`].
pub const MAX_HELD: usize = 256;
/// Most reports decoded from one transfer; more is flagged by [`ReportMap::split`].
pub const MAX_PIECES: usize = 512;
/// Push items nested deeper than this make the map lossy.
const MAX_PUSH: usize = 64;

/// The kind of top-level collection an item sits in, as Windows binds its drivers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tlc {
    #[default]
    Other,
    /// Keyboard (01:06) or Keypad (01:07): kbdhid.
    Keyboard,
    /// Mouse (01:02) or Pointer (01:01): mouhid.
    Mouse,
    /// Consumer Control (0C:01).
    Consumer,
    /// System Control (01:80).
    System,
}

/// One Input field of a report, as the descriptor declares it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Field {
    /// Bit offset in the report payload (report ID removed).
    pub bit: u32,
    /// Bits per element, 1..=32.
    pub size: u8,
    /// Elements.
    pub count: u32,
    /// Array (each element holds the index of a pressed usage) rather than variable (one
    /// element per usage: a bitmap, or values).
    pub array: bool,
    pub relative: bool,
    pub logical_min: i32,
    pub logical_max: i32,
    /// Usages in declared order as (page, first, last) runs: a Usage item is a run of one, a
    /// Usage Minimum/Maximum pair a longer one. Short usages carry the Usage Page in force
    /// at the main item (as Windows reads them); extended (4-byte) ones their own page.
    pub usages: Vec<(u16, u16, u16)>,
    /// Usages counted through each run (for lookups by index).
    ends: Vec<u64>,
    pub tlc: Tlc,
}

/// The Input fields of one report ID.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Report ID (0 when the descriptor uses none).
    pub id: u8,
    /// Input bits declared for it (payload, report ID excluded), padding included.
    pub bits: u32,
    pub fields: Vec<Field>,
    /// Some field holds keyboard usages (page 0x07).
    pub keys: bool,
    /// Some field is a pointer's: in a Mouse/Pointer collection, X/Y/wheel, or a digitizer.
    pub pointer: bool,
    /// Some field holds consumer controls (page 0x0C, outside a mouse) or system controls.
    pub controls: bool,
}

impl Report {
    /// Payload bytes (report ID excluded).
    pub fn byte_len(&self) -> usize {
        (self.bits as usize).div_ceil(8)
    }

    /// It types, points or presses something we decode.
    pub fn decodable(&self) -> bool {
        self.keys || self.pointer || self.controls
    }
}

/// Every report ID of one HID interface and its Input fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportMap {
    pub uses_ids: bool,
    pub reports: Vec<Report>,
    /// Why decoding may miss input this descriptor declares (empty: nothing known).
    pub lossy: Vec<String>,
    /// The keyboard's LED output report, if a Keyboard/Keypad collection declares one with a
    /// Num, Caps or Scroll Lock LED (the first such report ID).
    pub leds: Option<LedReport>,
}

/// Longest LED output report built (payload bytes, report ID excluded).
pub const MAX_LED_REPORT: usize = 64;

/// A keyboard's LED output report as its descriptor declares it: where the Num, Caps and
/// Scroll Lock LEDs (page 0x08, usages 1-3) sit, and how long the whole report is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LedReport {
    /// Report ID (0 when the descriptor uses none).
    pub id: u8,
    pub uses_ids: bool,
    /// Output bytes declared for this report ID (report ID excluded), padding included.
    pub len: usize,
    /// Bit offsets (in the payload) of the Num, Caps and Scroll Lock LEDs.
    pub num: Option<u32>,
    pub caps: Option<u32>,
    pub scroll: Option<u32>,
}

impl LedReport {
    /// The LEDs it has, as boot LED bits: Num 0x01, Caps 0x02, Scroll 0x04.
    pub fn available(&self) -> u8 {
        let fits =
            |b: Option<u32>| b.is_some_and(|b| (b as usize) < self.len.min(MAX_LED_REPORT) * 8);
        (fits(self.num) as u8) | (fits(self.caps) as u8) << 1 | (fits(self.scroll) as u8) << 2
    }

    /// The output report that sets the LEDs to `bits` (boot LED bits) and every other output
    /// field to zero: the report ID first when the descriptor uses them, as a host sends it.
    /// At most [`MAX_LED_REPORT`] payload bytes.
    pub fn report(&self, bits: u8) -> Vec<u8> {
        let len = self.len.min(MAX_LED_REPORT);
        let mut payload = vec![0u8; len];
        for (mask, at) in [(0x01, self.num), (0x02, self.caps), (0x04, self.scroll)] {
            if let Some(at) = at.map(|a| a as usize).filter(|&a| a < len * 8) {
                if bits & mask != 0 {
                    payload[at / 8] |= 1 << (at % 8);
                }
            }
        }
        if self.uses_ids {
            payload.insert(0, self.id);
        }
        payload
    }
}

/// One report taken from a transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Piece {
    /// Report ID (None without report IDs).
    pub id: Option<u8>,
    /// Bytes of the transfer it took, report ID included.
    pub len: usize,
    /// None: it matches no keyboard, pointer or consumer/system control report of the map
    /// (an undeclared report ID, or a report of fields we do not decode).
    pub decoded: Option<Decoded>,
}

/// What one report holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    /// Some when the report has key fields (even with nothing held).
    pub keys: Option<Keys>,
    /// Consumer/system controls held, as (page, usage); Some when the report has such fields.
    pub controls: Option<Vec<(u16, u16)>>,
    pub pointer: Option<Pointer>,
    /// More keys or controls were held than decoded ([`MAX_HELD`] of each).
    pub overflow: bool,
    /// ErrorRollOver together with real keys ([`Keys::suspicious`]).
    pub suspicious_rollover: bool,
}

/// The keys one report holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Keys {
    /// Modifiers as in a boot report: LCTRL LSHIFT LALT LWIN RCTRL RSHIFT RALT RWIN.
    pub mods: u8,
    /// Other keys held (page 0x07 usages), in report order, each once.
    pub held: Vec<u16>,
    /// Some field sent ErrorRollOver, POSTFail or ErrorUndefined: that keyboard cannot tell
    /// which of its keys are held, so the keys that field covers keep their previous state
    /// (`keep`); every other field is decoded as usual.
    pub rollover: bool,
    /// Page 0x07 usage runs (first, last) of the fields that sent a rollover code...
    pub keep: Vec<(u16, u16)>,
    /// ...and of the fields that did not (what they say about a key stands).
    pub fresh: Vec<(u16, u16)>,
    /// A rollover code came with real keys in the same report (a keyboard in phantom state
    /// reports none): those keys are still in `held`, and the report is suspicious.
    pub suspicious: bool,
    /// More than [`MAX_HELD`] keys held: the rest were not decoded.
    pub overflow: bool,
}

impl Keys {
    fn kept(&self, usage: u16) -> bool {
        let within = |runs: &[(u16, u16)]| runs.iter().any(|&(a, z)| a <= usage && usage <= z);
        within(&self.keep) && !within(&self.fresh)
    }
}

/// What one report does with the pointer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pointer {
    /// Buttons held (bit 0 = button 1; a digitizer's tip switch counts as button 1).
    pub buttons: u32,
    /// Relative movement.
    pub dx: i32,
    pub dy: i32,
    pub wheel: i32,
    /// Absolute position (tablets, touch, absolute mice).
    pub x: Option<i32>,
    pub y: Option<i32>,
}

impl ReportMap {
    pub fn report(&self, id: u8) -> Option<&Report> {
        self.reports.iter().find(|r| r.id == id)
    }

    /// The longest input report in bytes, report ID included: the size Windows reads in one
    /// interrupt transfer.
    pub fn max_input_len(&self) -> usize {
        self.reports
            .iter()
            .map(|r| r.byte_len().saturating_add(self.uses_ids as usize))
            .max()
            .unwrap_or(0)
            .min(MAX_DESCRIPTOR)
    }

    /// Splits one transfer into reports and decodes each. A transfer can carry several
    /// reports back to back (Windows' HID class driver splits them the same way), so after
    /// each report the next starts where its declared length ends. A short report is
    /// decoded as far as it goes. The flag is set when more than [`MAX_PIECES`] reports were
    /// in it (the rest are not decoded).
    pub fn split(&self, data: &[u8]) -> (Vec<Piece>, bool) {
        // Bounded by the transfer (a few KiB at most) and MAX_PIECES; nothing is cut unflagged.
        let mut rest = data;
        let mut out = Vec::new();
        while !rest.is_empty() {
            if out.len() >= MAX_PIECES {
                return (out, true);
            }
            let (id, body) = if self.uses_ids {
                (Some(rest[0]), &rest[1..])
            } else {
                (None, rest)
            };
            let Some(r) = self.report(id.unwrap_or(0)) else {
                out.push(Piece {
                    id,
                    len: rest.len(),
                    decoded: None,
                });
                break;
            };
            let n = r.byte_len();
            let (this, next) = if n == 0 || body.len() <= n {
                (body, &body[body.len()..])
            } else {
                body.split_at(n)
            };
            out.push(Piece {
                id,
                len: this.len() + self.uses_ids as usize,
                decoded: r.decodable().then(|| decode(r, this)),
            });
            rest = next;
        }
        (out, false)
    }
}

/// Global items that matter for field layout (saved by Push, restored by Pop).
#[derive(Clone, Copy, Default)]
struct Globals {
    page: u16,
    lmin: i32,
    lmax_raw: u32,
    lmax_size: u8,
    rsize: u32,
    rcount: u32,
    rid: u8,
}

impl Globals {
    /// Logical Maximum, signed unless that puts it below the minimum (a descriptor writing
    /// 255 as `25 FF` means 255).
    fn lmax(&self) -> i32 {
        let s = signed(self.lmax_raw, self.lmax_size as usize);
        if s < self.lmin {
            self.lmax_raw.min(i32::MAX as u32) as i32
        } else {
            s
        }
    }
}

/// A Usage, Usage Minimum or Usage Maximum: (its own page if it carried one, usage ID).
type LocalUsage = (Option<u16>, u16);

fn signed(data: u32, size: usize) -> i32 {
    match size {
        1 => data as u8 as i8 as i32,
        2 => data as u16 as i16 as i32,
        4 => data as i32,
        _ => 0,
    }
}

/// The collection kind of the first usage that names one.
fn tlc_of(runs: &[(u16, u16, u16)]) -> Tlc {
    for &(p, u, _) in runs {
        match (p, u) {
            (0x01, 0x06 | 0x07) => return Tlc::Keyboard,
            (0x01, 0x01 | 0x02) => return Tlc::Mouse,
            (0x0C, 0x01) => return Tlc::Consumer,
            (0x01, 0x80) => return Tlc::System,
            _ => {}
        }
    }
    Tlc::Other
}

/// A usage run of the next main item: (its own page if extended, first, last).
type Run = (Option<u16>, u16, u16);

fn take(runs: &mut Vec<Run>, set: &mut Option<Vec<Run>>, run: Run) {
    match set {
        Some(s) => s.push(run),
        None => runs.push(run),
    }
}

/// Closes an open delimiter set. Its usages are aliases for one control: the set takes one
/// slot of the usage list, decoded as its first (preferred) usage, and the whole set is kept
/// so the field counts as a keyboard/consumer/system field if any alias is one.
fn close_set(runs: &mut Vec<Run>, set: &mut Option<Vec<Run>>, sets: &mut Vec<Vec<Run>>) {
    if let Some(s) = set.take() {
        if let Some(&first) = s.first() {
            runs.push(first);
            if s.len() > 1 {
                sets.push(s);
            }
        }
    }
}

fn note_lossy(map: &mut ReportMap, why: &str) {
    if !map.lossy.iter().any(|w| w == why) {
        map.lossy.push(why.to_string());
    }
}

/// Walks a report descriptor (at most [`MAX_DESCRIPTOR`] bytes).
pub fn layout(desc: &[u8]) -> Layout {
    parse(desc).0
}

/// The field map of a report descriptor (at most [`MAX_DESCRIPTOR`] bytes).
pub fn report_map(desc: &[u8]) -> ReportMap {
    parse(desc).1
}

/// Both [`layout`] and [`report_map`] in one walk.
pub fn parse(desc: &[u8]) -> (Layout, ReportMap) {
    let desc = &desc[..desc.len().min(MAX_DESCRIPTOR)];
    let mut l = Layout::default();
    let mut map = ReportMap::default();
    let mut depth = 0u32;
    let mut tlc = Tlc::Other;
    let mut g = Globals::default();
    let mut pushed: Vec<Globals> = Vec::new();
    // The local usages of the next main item in declared order, as (own page, first, last),
    // and the delimiter sets among them (an open one collects its aliases until closed).
    let mut runs: Vec<Run> = Vec::new();
    let mut set: Option<Vec<Run>> = None;
    let mut sets: Vec<Vec<Run>> = Vec::new();
    let (mut lo, mut hi): (Option<LocalUsage>, Option<LocalUsage>) = (None, None);
    // For the consumer/system control layout (Layout::consumer/system): explicit usages and
    // the minimum/maximum, as that decoder reads them.
    let mut usages: Vec<LocalUsage> = Vec::new();
    let (mut umin, mut umax): (Option<LocalUsage>, Option<LocalUsage>) = (None, None);
    // Output bits declared per report ID, and LED fields found in keyboard collections.
    let mut out_bits: Vec<(u8, u32)> = Vec::new();
    let mut leds: Vec<LedReport> = Vec::new();
    let mut i = 0usize;
    while i < desc.len() {
        let b = desc[i];
        if b == 0xFE {
            // Long item: size in the next byte.
            let size = *desc.get(i + 1).unwrap_or(&0) as usize;
            i = i.saturating_add(3 + size);
            continue;
        }
        let size = match b & 0x03 {
            3 => 4,
            n => n as usize,
        };
        let mut data = 0u32;
        for k in 0..size {
            data |= (*desc.get(i + 1 + k).unwrap_or(&0) as u32) << (8 * k);
        }
        // A 4-byte usage carries its own page in the high half.
        let local: LocalUsage = ((size == 4).then_some((data >> 16) as u16), data as u16);
        let main = matches!(b & 0xFC, 0x80 | 0x90 | 0xB0 | 0xA0 | 0xC0);
        if main {
            close_set(&mut runs, &mut set, &mut sets);
        }
        match b & 0xFC {
            0x04 => g.page = data as u16, // Usage Page
            0x14 => g.lmin = signed(data, size),
            0x24 => {
                g.lmax_raw = data;
                g.lmax_size = size as u8;
            }
            0x74 => g.rsize = data,
            0x94 => g.rcount = data,
            0x84 => {
                // Report ID: a global, in force for every main item until the next one.
                l.uses_ids = true;
                map.uses_ids = true;
                let id = data as u8;
                g.rid = id;
                match tlc {
                    Tlc::Keyboard if l.keyboard_id.is_none() => l.keyboard_id = Some(id),
                    Tlc::Mouse if l.mouse_id.is_none() => l.mouse_id = Some(id),
                    _ => {}
                }
            }
            0xA4 => {
                // Push
                if pushed.len() < MAX_PUSH {
                    pushed.push(g);
                } else {
                    note_lossy(&mut map, "Push items are nested too deep to follow");
                }
            }
            0xB4 => {
                // Pop
                if let Some(p) = pushed.pop() {
                    g = p;
                }
            }
            0x08 => {
                // Usage
                take(&mut runs, &mut set, (local.0, local.1, local.1));
                if usages.len() < MAX_USAGES {
                    usages.push(local);
                }
            }
            0x18 => {
                // Usage Minimum
                umin = Some(local);
                lo = Some(local);
                if let Some(h) = hi.take() {
                    take(&mut runs, &mut set, (local.0, local.1, h.1));
                    lo = None;
                }
            }
            0x28 => {
                // Usage Maximum
                umax = Some(local);
                hi = Some(local);
                if let Some(m) = lo.take() {
                    take(&mut runs, &mut set, (m.0, m.1, local.1));
                    hi = None;
                }
            }
            0xA8 => {
                // Delimiter: open (1) or close (0) a set of aliases.
                close_set(&mut runs, &mut set, &mut sets);
                if data != 0 {
                    set = Some(Vec::new());
                }
            }
            0x80 => {
                // Input
                let resolve = |&(p, a, z): &Run| (p.unwrap_or(g.page), a.min(z), a.max(z));
                let resolved: Vec<(u16, u16, u16)> = runs.iter().map(resolve).collect();
                // What the field is: its usages and every alias of them.
                let all: Vec<(u16, u16, u16)> = resolved
                    .iter()
                    .copied()
                    .chain(sets.iter().flatten().map(resolve))
                    .collect();
                let touches = |page: u16, from: u16, to: u16| {
                    all.iter()
                        .any(|&(p, a, z)| p == page && a <= to && z >= from)
                };
                let has_keys = touches(0x07, 0, 0xFFFF);
                if has_keys
                    && sets.iter().any(|s| {
                        let r: Vec<_> = s.iter().map(resolve).collect();
                        r.iter().any(|x| *x != r[0])
                    })
                {
                    note_lossy(
                        &mut map,
                        "a key field names different keys as aliases of one control; the first of each set is decoded",
                    );
                }
                let rid = g.rid;
                let ri = match map.reports.iter().position(|r| r.id == rid) {
                    Some(ri) => ri,
                    None => {
                        map.reports.push(Report {
                            id: rid,
                            ..Default::default()
                        });
                        map.reports.len() - 1
                    }
                };
                let off = map.reports[ri].bits;
                map.reports[ri].bits = off.saturating_add(g.rsize.saturating_mul(g.rcount));
                if !resolved.is_empty() && g.rsize > 0 && g.rcount > 0 {
                    if g.rsize > 32 {
                        if has_keys {
                            note_lossy(&mut map, "a key field has elements over 32 bits");
                        }
                    } else if off as usize >= MAX_DESCRIPTOR * 8 {
                        if has_keys {
                            note_lossy(
                                &mut map,
                                "a key field lies past the first 4 KiB of its report",
                            );
                        }
                    } else {
                        let mut ends = Vec::with_capacity(resolved.len());
                        let mut n = 0u64;
                        for &(_, a, z) in &resolved {
                            n += (z - a) as u64 + 1;
                            ends.push(n);
                        }
                        let pointer = tlc == Tlc::Mouse
                            || touches(0x01, 0x30, 0x31)
                            || touches(0x01, 0x38, 0x38)
                            || touches(0x0D, 0, 0xFFFF);
                        let controls = (tlc != Tlc::Mouse && touches(0x0C, 1, 0xFFFF))
                            || touches(0x01, 0x81, 0xB7);
                        let r = &mut map.reports[ri];
                        r.keys |= has_keys;
                        r.pointer |= pointer;
                        r.controls |= controls;
                        r.fields.push(Field {
                            bit: off,
                            size: g.rsize as u8,
                            count: g.rcount,
                            array: data & 0x02 == 0,
                            relative: data & 0x04 != 0,
                            logical_min: g.lmin,
                            logical_max: g.lmax(),
                            usages: resolved.clone(),
                            ends,
                            tlc,
                        });
                    }
                }
                match tlc {
                    Tlc::Keyboard if l.keyboard_id.is_none() && l.uses_ids => {
                        l.keyboard_id = Some(rid)
                    }
                    Tlc::Mouse if l.mouse_id.is_none() && l.uses_ids => l.mouse_id = Some(rid),
                    _ => {}
                }
                // The consumer/system control layout: a data field inside such a collection.
                let report = match tlc {
                    Tlc::Consumer => Some(&mut l.consumer),
                    Tlc::System => Some(&mut l.system),
                    _ => None,
                };
                if let Some(report) = report {
                    if data & 0x01 == 0
                        && (1..=32).contains(&g.rsize)
                        && g.rcount >= 1
                        && off <= u16::MAX as u32
                    {
                        let id = l.uses_ids.then_some(rid);
                        let r = report.get_or_insert(CtlReport {
                            id,
                            ..Default::default()
                        });
                        if r.id == id && (r.n_fields as usize) < MAX_FIELDS {
                            let first = usages.first().copied().or(umin);
                            let mut f = CtlField {
                                bit: off as u16,
                                size: g.rsize as u8,
                                count: g.rcount.min(255) as u8,
                                array: data & 0x02 == 0,
                                page: first.and_then(|u| u.0).unwrap_or(g.page),
                                logical_min: g.lmin,
                                logical_max: g.lmax(),
                                usage_min: umin.map_or(0, |u| u.1),
                                usage_max: umax.map_or(0, |u| u.1),
                                n_usages: usages.len() as u8,
                                ..Default::default()
                            };
                            for (k, u) in usages.iter().enumerate() {
                                f.usages[k] = u.1;
                            }
                            r.fields[r.n_fields as usize] = f;
                            r.n_fields += 1;
                        }
                    }
                }
                l.consumer_id = l.consumer.and_then(|r| r.id);
                l.system_id = l.system.and_then(|r| r.id);
            }
            0x90 => {
                // Output: how long each output report is, and where a keyboard's LEDs sit.
                let rid = g.rid;
                let oi = match out_bits.iter().position(|o| o.0 == rid) {
                    Some(oi) => oi,
                    None => {
                        out_bits.push((rid, 0));
                        out_bits.len() - 1
                    }
                };
                let off = out_bits[oi].1;
                out_bits[oi].1 = off.saturating_add(g.rsize.saturating_mul(g.rcount));
                // A variable data field of a Keyboard/Keypad collection: element k is the
                // k-th usage of its list. Only the first 256 elements are looked at.
                if tlc == Tlc::Keyboard && data & 0x03 == 0x02 && (1..=32).contains(&g.rsize) {
                    let count = g.rcount.min(256) as u64;
                    let mut found: [Option<u32>; 3] = [None; 3];
                    let mut k = 0u64;
                    'runs: for &(p, a, z) in &runs {
                        let page = p.unwrap_or(g.page);
                        for u in a.min(z)..=a.max(z) {
                            if k >= count {
                                break 'runs;
                            }
                            if page == 0x08 && (1..=3).contains(&u) {
                                let bit = off as u64 + k * g.rsize as u64;
                                if let Ok(bit) = u32::try_from(bit) {
                                    found[(u - 1) as usize].get_or_insert(bit);
                                }
                            }
                            k += 1;
                        }
                    }
                    if found.iter().any(Option::is_some) {
                        let li = match leds.iter().position(|r| r.id == rid) {
                            Some(li) => li,
                            None => {
                                leds.push(LedReport {
                                    id: rid,
                                    ..Default::default()
                                });
                                leds.len() - 1
                            }
                        };
                        let r = &mut leds[li];
                        r.num = r.num.or(found[0]);
                        r.caps = r.caps.or(found[1]);
                        r.scroll = r.scroll.or(found[2]);
                    }
                }
            }
            0xA0 => {
                // Collection: a top-level one decides the kind of everything inside it. Its
                // usage may be extended (`0B 06 00 01 00` is Keyboard whatever the page).
                if depth == 0 {
                    let resolved: Vec<(u16, u16, u16)> = runs
                        .iter()
                        .chain(sets.iter().flatten())
                        .map(|&(p, a, z)| (p.unwrap_or(g.page), a, z))
                        .collect();
                    tlc = tlc_of(&resolved);
                    match tlc {
                        Tlc::Keyboard => l.has_keyboard = true,
                        Tlc::Mouse => l.has_mouse = true,
                        Tlc::Consumer => l.has_consumer = true,
                        Tlc::System => l.has_system = true,
                        Tlc::Other => {}
                    }
                }
                depth = depth.saturating_add(1);
            }
            0xC0 => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    tlc = Tlc::Other;
                }
            }
            _ => {}
        }
        // Local items last only until the next main item.
        if main {
            runs.clear();
            sets.clear();
            lo = None;
            hi = None;
            usages.clear();
            umin = None;
            umax = None;
        }
        i += 1 + size;
    }
    // The first keyboard LED report, now that every output field of its ID is counted.
    map.leds = leds.into_iter().next().map(|mut r| {
        r.uses_ids = map.uses_ids;
        r.len = out_bits
            .iter()
            .find(|o| o.0 == r.id)
            .map_or(0, |o| (o.1 as usize).div_ceil(8));
        r
    });
    (l, map)
}

/// `n` bits (1..=32) at bit `at`, little-endian; `None` past the end of the report.
fn bits(p: &[u8], at: usize, n: u8) -> Option<u32> {
    let mut v = 0u32;
    for k in 0..n.min(32) as usize {
        let bit = at.checked_add(k)?;
        let byte = *p.get(bit / 8)?;
        v |= (((byte >> (bit % 8)) & 1) as u32) << k;
    }
    Some(v)
}

impl Field {
    /// The `k`-th usage of the field's list.
    fn usage_at(&self, k: u64) -> Option<(u16, u16)> {
        let i = self.ends.partition_point(|&e| e <= k);
        let &(p, a, _) = self.usages.get(i)?;
        let before = if i == 0 { 0 } else { self.ends[i - 1] };
        Some((p, a + (k - before) as u16))
    }

    /// Calls `f(page, usage, value)` for every element that names a usage: for an array, each
    /// element holding a usage index (value 1); for a variable field, every element with its
    /// value (elements past the usage list take its last usage, as the HID spec says).
    fn each(&self, payload: &[u8], f: &mut dyn FnMut(u16, u16, i64)) {
        let total: u64 = self.ends.last().copied().unwrap_or(0);
        if total == 0 {
            return;
        }
        let last = self.usage_at(total - 1);
        for i in 0..self.count as u64 {
            let at = self.bit as u64 + i * self.size as u64;
            if at >= payload.len() as u64 * 8 {
                break;
            }
            let Some(raw) = bits(payload, at as usize, self.size) else {
                break;
            };
            let v = if self.logical_min < 0 && self.size < 32 && raw & (1 << (self.size - 1)) != 0 {
                raw as i64 - (1i64 << self.size)
            } else if self.logical_min < 0 {
                raw as i32 as i64
            } else {
                raw as i64
            };
            if self.array {
                // The element holds which usage is pressed: an index into the usage list
                // counted from the logical minimum. Below it, or past the list: nothing.
                // (The logical maximum is not enforced: a value Windows would ignore is
                // shown rather than a key it would type hidden.)
                let idx = v - self.logical_min as i64;
                if idx < 0 {
                    continue;
                }
                if let Some((p, u)) = self.usage_at(idx as u64) {
                    f(p, u, 1);
                }
            } else if let Some((p, u)) = self.usage_at(i).or(last) {
                f(p, u, v);
            }
        }
    }
}

/// Decodes one report payload (report ID removed) by its fields.
fn decode(r: &Report, payload: &[u8]) -> Decoded {
    let mut keys = Keys::default();
    let mut controls: Vec<(u16, u16)> = Vec::new();
    let mut ptr = Pointer::default();
    // Seen usages (page 0x07, and page 0x0C then system controls), so a hostile report full
    // of set bits costs one pass, not a search per bit.
    let mut seen_keys = [0u64; 1024];
    let mut seen_ctl = [0u64; 1025];
    fn first(seen: &mut [u64], u: usize) -> bool {
        let (w, b) = (u / 64, 1u64 << (u % 64));
        let new = seen.get(w).is_some_and(|x| x & b == 0);
        if let Some(x) = seen.get_mut(w) {
            *x |= b;
        }
        new
    }
    let mut ctl_overflow = false;
    for fl in &r.fields {
        let mut field_rollover = false;
        fl.each(payload, &mut |page, usage, v| match (page, usage) {
            (0x07, 0x00) => {}
            (0x07, 0x01..=0x03) => {
                if v != 0 {
                    field_rollover = true;
                }
            }
            (0x07, 0xE0..=0xE7) => {
                if v != 0 {
                    keys.mods |= 1 << (usage - 0xE0);
                }
            }
            (0x07, k) => {
                if v != 0 && first(&mut seen_keys, k as usize) {
                    if keys.held.len() < MAX_HELD {
                        keys.held.push(k);
                    } else {
                        keys.overflow = true;
                    }
                }
            }
            (0x0C, u) if fl.tlc != Tlc::Mouse && u != 0 => {
                // A relative Volume control: up or down by its sign.
                let u = match u {
                    0xE0 if v > 0 => 0xE9,
                    0xE0 if v < 0 => 0xEA,
                    0xE0 => 0,
                    u if v != 0 => u,
                    _ => 0,
                };
                if u != 0 && first(&mut seen_ctl, u as usize) {
                    if controls.len() < MAX_HELD {
                        controls.push((0x0C, u));
                    } else {
                        ctl_overflow = true;
                    }
                }
            }
            (0x01, 0x81..=0xB7) => {
                // System controls fit in the last word of the seen set (0x81..=0xB7 - 0x80).
                if v != 0 && first(&mut seen_ctl, 1024 * 64 + (usage - 0x80) as usize) {
                    if controls.len() < MAX_HELD {
                        controls.push((0x01, usage));
                    } else {
                        ctl_overflow = true;
                    }
                }
            }
            (0x01, 0x30 | 0x31) => {
                let v = v.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
                match (usage == 0x30, fl.relative) {
                    (true, true) => ptr.dx = ptr.dx.saturating_add(v),
                    (false, true) => ptr.dy = ptr.dy.saturating_add(v),
                    (true, false) => ptr.x = Some(v),
                    (false, false) => ptr.y = Some(v),
                }
            }
            (0x01, 0x38) => {
                ptr.wheel = ptr
                    .wheel
                    .saturating_add(v.clamp(i32::MIN as i64, i32::MAX as i64) as i32)
            }
            (0x09, b @ 1..=32) => {
                if v != 0 {
                    ptr.buttons |= 1 << (b - 1);
                }
            }
            (0x0D, 0x42) => {
                if v != 0 {
                    ptr.buttons |= 1; // tip switch
                }
            }
            _ => {}
        });
        // Only this field's keys keep their previous state; real keys it also listed stay
        // in `held` (shown, and the report marked suspicious below).
        let runs = fl.usages.iter().filter(|u| u.0 == 0x07).map(|u| (u.1, u.2));
        if field_rollover {
            keys.rollover = true;
            keys.keep.extend(runs);
        } else {
            keys.fresh.extend(runs);
        }
    }
    keys.suspicious = keys.rollover && !keys.held.is_empty();
    let overflow = (r.keys && keys.overflow) || (r.controls && ctl_overflow);
    let suspicious_rollover = r.keys && keys.suspicious;
    Decoded {
        keys: r.keys.then_some(keys),
        controls: r.controls.then_some(controls),
        pointer: r.pointer.then_some(ptr),
        overflow,
        suspicious_rollover,
    }
}

// ------------------------------------------------------------------ typing

/// Turns key states into what was typed, across every keyboard report of a device: a
/// modifier held in one report applies to keys sent in another (Windows keeps one keyboard
/// state for all of them), and a modifier pressed and released on its own is a keystroke too
/// (WIN alone opens the Start menu).
#[derive(Default)]
pub struct Typist {
    /// Per source (report of an interface): modifiers and keys held.
    held: Vec<(u32, u8, Vec<u16>)>,
    /// Modifiers pressed since all were last up, and whether a key came meanwhile.
    tap: u8,
    tap_spoiled: bool,
}

impl Typist {
    /// One report's keys from `source` (any number naming the interface and report ID).
    /// Returns a token for each newly pressed key: a character, or a name in capitals for
    /// special keys and shortcuts ("WIN+R", "ENTER", "CTRL+SHIFT+ENTER"), and the modifiers'
    /// names when they were tapped alone ("WIN").
    pub fn feed(&mut self, source: u32, k: &Keys) -> Vec<String> {
        let i = match self.held.iter().position(|h| h.0 == source) {
            Some(i) => i,
            None => {
                self.held.push((source, 0, Vec::new()));
                self.held.len() - 1
            }
        };
        // Keys (and modifiers) covered by a field that sent a rollover code stay as they were.
        let mut now = k.held.clone();
        let mut now_mods = k.mods;
        if k.rollover {
            for &p in &self.held[i].2 {
                if k.kept(p) && !now.contains(&p) {
                    now.push(p);
                }
            }
            for b in 0..8u16 {
                if k.kept(0xE0 + b) {
                    now_mods |= self.held[i].1 & (1 << b);
                }
            }
        }
        let prev = std::mem::replace(&mut self.held[i].2, now.clone());
        self.held[i].1 = now_mods;
        let mods = self.held.iter().fold(0u8, |m, h| m | h.1);
        let mut out = Vec::new();
        // Released before the new keys go down (Windows sends the breaks first).
        if mods == 0 {
            if self.tap != 0 && !self.tap_spoiled {
                out.push(combo(self.tap).join("+"));
            }
            self.tap = 0;
            self.tap_spoiled = false;
        }
        for &key in &now {
            if prev.contains(&key) {
                continue;
            }
            out.push(token(mods, key));
            if mods != 0 {
                self.tap_spoiled = true;
            }
        }
        self.tap |= mods;
        out
    }
}

/// Turns a stream of boot-layout keyboard reports into what was typed.
#[derive(Default)]
pub struct KeyDecoder {
    typist: Typist,
}

impl KeyDecoder {
    /// One keyboard report payload (report ID already removed): `mods, reserved, keys...`
    /// (boot layout, up to 16 keys). Returns a token for each newly pressed key (see
    /// [`Typist::feed`]). A device's own layout is decoded with [`ReportMap`] and [`Decoder`].
    pub fn feed(&mut self, payload: &[u8]) -> Vec<String> {
        let Some(&mods) = payload.first() else {
            return Vec::new();
        };
        let mut k = Keys {
            mods,
            ..Default::default()
        };
        for &b in payload.get(2..).unwrap_or(&[]).iter().take(16) {
            match b {
                0 => {}
                1..=3 => {
                    // The array's keys stay as they were; byte 0 still decides modifiers.
                    k.rollover = true;
                    k.keep = vec![(0, 0xFF)];
                    k.fresh = vec![(0xE0, 0xE7)];
                }
                0xE0..=0xE7 => k.mods |= 1 << (b - 0xE0),
                _ if !k.held.contains(&(b as u16)) => k.held.push(b as u16),
                _ => {}
            }
        }
        k.suspicious = k.rollover && !k.held.is_empty();
        self.typist.feed(0, &k)
    }
}

/// Modifier names (left and right alike) in the order CTRL, SHIFT, ALT, WIN.
fn combo(mods: u8) -> Vec<&'static str> {
    let m = (mods | (mods >> 4)) & 0x0F;
    ["CTRL", "SHIFT", "ALT", "WIN"]
        .into_iter()
        .enumerate()
        .filter(|(b, _)| m & (1 << b) != 0)
        .map(|(_, n)| n)
        .collect()
}

fn token(mods: u8, key: u16) -> String {
    let m = (mods | (mods >> 4)) & 0x0F;
    let shift = m & 0x02 != 0;
    // Only SHIFT (or nothing): the character it types.
    if m & 0x0D == 0 {
        if let Some(c) = printable(key, shift) {
            return c.to_string();
        }
    }
    // A shortcut or a special key: modifiers by name, SHIFT included (SHIFT+TAB,
    // CTRL+SHIFT+ENTER), and the key by its unshifted name.
    let name = printable(key, false)
        .map(|c| c.to_ascii_uppercase().to_string())
        .unwrap_or_else(|| special(key));
    let mut parts: Vec<&str> = combo(m);
    parts.push(&name);
    parts.join("+")
}

fn printable(key: u16, shift: bool) -> Option<char> {
    const UNSHIFTED: &[u8] = b"1234567890";
    const SHIFTED: &[u8] = b"!@#$%^&*()";
    let pick = |plain: char, shifted: char| if shift { shifted } else { plain };
    Some(match key {
        0x04..=0x1D => {
            let c = (b'a' + (key - 0x04) as u8) as char;
            if shift { c.to_ascii_uppercase() } else { c }
        }
        0x1E..=0x27 => (if shift { SHIFTED } else { UNSHIFTED })[(key - 0x1E) as usize] as char,
        0x2C => ' ',
        0x2D => pick('-', '_'),
        0x2E => pick('=', '+'),
        0x2F => pick('[', '{'),
        0x30 => pick(']', '}'),
        // 0x32 (non-US # ~) and 0x64 (non-US \ |) type the backslash key on a US layout.
        0x31 | 0x32 | 0x64 => pick('\\', '|'),
        0x33 => pick(';', ':'),
        0x34 => pick('\'', '"'),
        0x35 => pick('`', '~'),
        0x36 => pick(',', '<'),
        0x37 => pick('.', '>'),
        0x38 => pick('/', '?'),
        _ => return None,
    })
}

fn special(key: u16) -> String {
    match key {
        0x28 => "ENTER".into(),
        0x29 => "ESC".into(),
        0x2A => "BACKSPACE".into(),
        0x2B => "TAB".into(),
        0x39 => "CAPSLOCK".into(),
        0x3A..=0x45 => format!("F{}", key - 0x39),
        0x46 => "PRINTSCREEN".into(),
        0x47 => "SCROLLLOCK".into(),
        0x48 => "PAUSE".into(),
        0x49 => "INSERT".into(),
        0x4A => "HOME".into(),
        0x4B => "PAGEUP".into(),
        0x4C => "DELETE".into(),
        0x4D => "END".into(),
        0x4E => "PAGEDOWN".into(),
        0x4F => "RIGHT".into(),
        0x50 => "LEFT".into(),
        0x51 => "DOWN".into(),
        0x52 => "UP".into(),
        0x53 => "NUMLOCK".into(),
        0x54 => "KP_/".into(),
        0x55 => "KP_*".into(),
        0x56 => "KP_-".into(),
        0x57 => "KP_+".into(),
        0x58 => "KP_ENTER".into(),
        0x59..=0x61 => format!("KP_{}", key - 0x58),
        0x62 => "KP_0".into(),
        0x63 => "KP_.".into(),
        0x65 => "MENU".into(),
        0x66 => "POWER".into(),
        0x67 => "KP_=".into(),
        0x68..=0x73 => format!("F{}", key - 0x68 + 13),
        0x74 => "EXECUTE".into(),
        0x75 => "HELP".into(),
        0x76 => "MENU".into(),
        0x77 => "SELECT".into(),
        0x78 => "STOP".into(),
        0x79 => "AGAIN".into(),
        0x7A => "UNDO".into(),
        0x7B => "CUT".into(),
        0x7C => "COPY".into(),
        0x7D => "PASTE".into(),
        0x7E => "FIND".into(),
        0x7F => "MUTE".into(),
        0x80 => "VOLUME UP".into(),
        0x81 => "VOLUME DOWN".into(),
        0x85 => "KP_,".into(),
        0x87..=0x8F => format!("INTL{}", key - 0x86),
        0x90..=0x98 => format!("LANG{}", key - 0x8F),
        0x9A => "SYSREQ".into(),
        0xE0..=0xE7 => combo(1 << (key - 0xE0)).join(""),
        k if k <= 0xFF => format!("KEY_{k:02X}"),
        k => format!("KEY_{k:04X}"),
    }
}

/// Turns decoded reports into what the app is told: typed tokens and control presses (KEY
/// lines) and pointer activity. One per capture, shared by every HID interface of the device,
/// so modifiers held in one report apply to keys sent in another.
#[derive(Default)]
pub struct Decoder {
    typist: Typist,
    controls: Vec<(u32, Vec<&'static str>)>,
}

/// What one decoded report amounts to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Events {
    /// Newly pressed keys, then newly pressed controls ("VOLUME UP", "AL COMMAND LINE").
    pub tokens: Vec<String>,
    pub pointer: Option<Pointer>,
    /// More keys were held than decoded ([`MAX_HELD`]).
    pub overflow: bool,
    /// ErrorRollOver together with real keys: shown, but suspicious.
    pub suspicious_rollover: bool,
}

impl Decoder {
    /// `source` names the interface and report ID the report came from.
    pub fn feed(&mut self, source: u32, d: &Decoded) -> Events {
        let mut ev = Events {
            pointer: d.pointer,
            ..Default::default()
        };
        ev.overflow = d.overflow;
        ev.suspicious_rollover = d.suspicious_rollover;
        if let Some(k) = &d.keys {
            ev.tokens.extend(self.typist.feed(source, k));
        }
        if let Some(c) = &d.controls {
            let mut now: Vec<&'static str> = Vec::new();
            for &(p, u) in c {
                let n = usage_name(p, u);
                if !now.contains(&n) {
                    now.push(n);
                }
            }
            let i = match self.controls.iter().position(|x| x.0 == source) {
                Some(i) => i,
                None => {
                    self.controls.push((source, Vec::new()));
                    self.controls.len() - 1
                }
            };
            let prev = std::mem::replace(&mut self.controls[i].1, now.clone());
            ev.tokens.extend(
                now.into_iter()
                    .filter(|n| !prev.contains(n))
                    .map(String::from),
            );
        }
        ev
    }
}

/// The boot keyboard report descriptor (HID 1.11, Appendix B.1).
pub const BOOT_KEYBOARD: &[u8] = &[
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x95, 0x05, 0x75, 0x01,
    0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, 0x95, 0x01, 0x75, 0x03, 0x91, 0x01, 0x95, 0x06,
    0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, 0xC0,
];

/// The boot mouse report descriptor (HID 1.11, Appendix B.2).
pub const BOOT_MOUSE: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03,
    0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06,
    0xC0, 0xC0,
];

/// wDescriptorLength of the report descriptor named in interface `iface`'s HID descriptor
/// (alternate setting 0) inside a configuration descriptor: the length Windows asks for.
pub fn report_descriptor_len(config: &[u8], iface: u8) -> Option<u16> {
    let mut i = 0usize;
    let mut ours = false;
    while i + 2 <= config.len() {
        let len = config[i] as usize;
        if len < 2 {
            break;
        }
        let d = &config[i..(i + len).min(config.len())];
        match d[1] {
            0x04 => ours = d.len() >= 4 && d[2] == iface && d[3] == 0,
            0x21 if ours && d.len() >= 6 => {
                for k in 0..d[5] as usize {
                    if let Some(e) = d.get(6 + 3 * k..9 + 3 * k) {
                        if e[0] == 0x22 {
                            return Some(u16::from_le_bytes([e[1], e[2]]));
                        }
                    }
                }
                return None;
            }
            _ => {}
        }
        i += len;
    }
    None
}

/// Mouse report payload (report ID removed): `buttons, dx, dy, [wheel]`. Returns
/// (buttons, dx, dy).
pub fn mouse(payload: &[u8]) -> Option<(u8, i8, i8)> {
    (payload.len() >= 3).then(|| (payload[0], payload[1] as i8, payload[2] as i8))
}

// ------------------------------------------------------------------ consumer / system control

/// The (page, usage) pairs active in one report.
fn active(r: &CtlReport, payload: &[u8]) -> Vec<(u16, u16)> {
    let mut out: Vec<(u16, u16)> = Vec::new();
    for f in r.fields.iter().take((r.n_fields as usize).min(MAX_FIELDS)) {
        if f.size == 0 || f.size > 32 {
            continue;
        }
        let listed = (f.n_usages as usize).min(MAX_USAGES);
        for i in 0..(f.count as usize).min(32) {
            let Some(raw) = bits(payload, f.bit as usize + i * f.size as usize, f.size) else {
                break;
            };
            let v = if f.logical_min < 0 && f.size < 32 && raw & (1 << (f.size - 1)) != 0 {
                raw as i64 - (1i64 << f.size)
            } else {
                raw as i64
            };
            let usage = if f.array {
                // The element holds which usage is pressed; out of range = nothing (null).
                if v < f.logical_min as i64 || v > f.logical_max as i64 {
                    continue;
                }
                let idx = (v - f.logical_min as i64) as usize;
                if listed > 0 {
                    if idx >= listed {
                        continue;
                    }
                    f.usages[idx]
                } else {
                    let u = f.usage_min as usize + idx;
                    if u > f.usage_max as usize {
                        continue;
                    }
                    u as u16
                }
            } else {
                // One element per usage; non-zero = pressed. Fewer usages than elements: the
                // last one repeats.
                if v == 0 {
                    continue;
                }
                let u = if listed > 0 {
                    f.usages[i.min(listed - 1)]
                } else {
                    let u = f.usage_min as usize + i;
                    if u > f.usage_max as usize {
                        continue;
                    }
                    u as u16
                };
                // A relative Volume control: up or down by its sign.
                match (f.page, u) {
                    (0x0C, 0xE0) if v > 0 => 0xE9,
                    (0x0C, 0xE0) => 0xEA,
                    _ => u,
                }
            };
            if usage != 0 && !out.contains(&(f.page, usage)) {
                out.push((f.page, usage));
            }
        }
    }
    out
}

fn names(r: Option<CtlReport>, payload: &[u8]) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    if let Some(r) = r {
        for (p, u) in active(&r, payload) {
            let n = usage_name(p, u);
            if !v.contains(&n) {
                v.push(n);
            }
        }
    }
    v
}

/// The consumer-control buttons held in this report payload (report ID removed), e.g.
/// "VOLUME UP", "AL COMMAND LINE", "AC SEARCH". Empty when none (or no such report).
pub fn consumer(l: &Layout, payload: &[u8]) -> Vec<&'static str> {
    names(l.consumer, payload)
}

/// The system-control buttons held in this report payload, e.g. "SYSTEM POWER DOWN".
pub fn system(l: &Layout, payload: &[u8]) -> Vec<&'static str> {
    names(l.system, payload)
}

/// 3 = consumer report, 4 = system report, by report ID (or, without IDs, when it is the
/// interface's only collection).
fn which(l: &Layout, id: Option<u8>) -> Option<u8> {
    if l.uses_ids {
        id?;
        if l.consumer.is_some_and(|r| r.id == id) {
            return Some(3);
        }
        if l.system.is_some_and(|r| r.id == id) {
            return Some(4);
        }
        return None;
    }
    let kinds = l.has_keyboard as u8
        + l.has_mouse as u8
        + l.consumer.is_some() as u8
        + l.system.is_some() as u8;
    if kinds != 1 {
        return None;
    }
    if l.consumer.is_some() {
        Some(3)
    } else if l.system.is_some() {
        Some(4)
    } else {
        None
    }
}

/// The buttons held in a report if it is a consumer or system control report (`id` as
/// split off by the caller, None without report IDs); `None` for any other report.
pub fn controls(l: &Layout, id: Option<u8>, payload: &[u8]) -> Option<Vec<&'static str>> {
    match which(l, id)? {
        3 => Some(consumer(l, payload)),
        _ => Some(system(l, payload)),
    }
}

/// Turns consumer/system reports into presses (a held button reports nothing new).
#[derive(Default)]
pub struct ControlDecoder {
    consumer: Vec<&'static str>,
    system: Vec<&'static str>,
}

impl ControlDecoder {
    /// Newly pressed buttons; `None` when the report is not a consumer/system one.
    pub fn feed(
        &mut self,
        l: &Layout,
        id: Option<u8>,
        payload: &[u8],
    ) -> Option<Vec<&'static str>> {
        let (now, prev) = match which(l, id)? {
            3 => (consumer(l, payload), &mut self.consumer),
            _ => (system(l, payload), &mut self.system),
        };
        let new = now.iter().copied().filter(|n| !prev.contains(n)).collect();
        *prev = now;
        Some(new)
    }
}

/// A control that launches something, acts on an application or powers the machine down
/// (AL, AC, SYSTEM, POWER, SLEEP): worth flagging when a held device sends it.
pub fn consumer_risky(name: &str) -> bool {
    name.starts_with("AL ")
        || name.starts_with("AC ")
        || name.starts_with("SYSTEM ")
        || matches!(name, "POWER" | "RESET" | "SLEEP" | "SLEEP MODE")
}

/// A name for a consumer (page 0x0C) or system control (page 0x01) usage.
pub fn usage_name(page: u16, usage: u16) -> &'static str {
    match (page, usage) {
        (0x01, 0x81) => "SYSTEM POWER DOWN",
        (0x01, 0x82) => "SYSTEM SLEEP",
        (0x01, 0x83) => "SYSTEM WAKE UP",
        (0x01, 0x84) => "SYSTEM CONTEXT MENU",
        (0x01, 0x85) => "SYSTEM MAIN MENU",
        (0x01, 0x86) => "SYSTEM APP MENU",
        (0x01, 0x8E) => "SYSTEM COLD RESTART",
        (0x01, 0x8F) => "SYSTEM WARM RESTART",
        (0x01, 0xA8) => "SYSTEM HIBERNATE",
        (0x01, _) => "SYSTEM OTHER",
        (0x0C, u) => consumer_name(u),
        _ => "OTHER CONTROL",
    }
}

fn consumer_name(u: u16) -> &'static str {
    match u {
        0x30 => "POWER",
        0x31 => "RESET",
        0x32 => "SLEEP",
        0x34 => "SLEEP MODE",
        0x40 => "MENU",
        0x6F => "BRIGHTNESS UP",
        0x70 => "BRIGHTNESS DOWN",
        0xB0 => "PLAY",
        0xB1 => "PAUSE",
        0xB2 => "RECORD",
        0xB3 => "FAST FORWARD",
        0xB4 => "REWIND",
        0xB5 => "NEXT TRACK",
        0xB6 => "PREVIOUS TRACK",
        0xB7 => "STOP",
        0xB8 => "EJECT",
        0xCC => "STOP/EJECT",
        0xCD => "PLAY/PAUSE",
        0xE2 => "MUTE",
        0xE5 => "BASS BOOST",
        0xE9 => "VOLUME UP",
        0xEA => "VOLUME DOWN",
        0x183 => "AL MEDIA PLAYER",
        0x184 => "AL WORD PROCESSOR",
        0x185 => "AL TEXT EDITOR",
        0x186 => "AL SPREADSHEET",
        0x187 => "AL GRAPHICS EDITOR",
        0x188 => "AL PRESENTATION",
        0x189 => "AL DATABASE",
        0x18A => "AL EMAIL",
        0x18B => "AL NEWSREADER",
        0x18C => "AL VOICEMAIL",
        0x18D => "AL CONTACTS",
        0x18E => "AL CALENDAR",
        0x18F => "AL PROJECT MANAGER",
        0x190 => "AL JOURNAL",
        0x191 => "AL FINANCE",
        0x192 => "AL CALCULATOR",
        0x193 => "AL A/V CAPTURE",
        0x194 => "AL MY COMPUTER",
        0x195 => "AL NETWORK BROWSER",
        0x196 => "AL INTERNET BROWSER",
        0x197 => "AL REMOTE NETWORKING",
        0x198 => "AL NETWORK CONFERENCE",
        0x199 => "AL CHAT",
        0x19A => "AL DIALER",
        0x19B => "AL LOGON",
        0x19C => "AL LOGOFF",
        0x19D => "AL LOGON/LOGOFF",
        0x19E => "AL TERMINAL LOCK",
        0x19F => "AL CONTROL PANEL",
        0x1A0 => "AL COMMAND LINE",
        0x1A1 => "AL TASK MANAGER",
        0x1A2 => "AL SELECT TASK",
        0x1A3 => "AL NEXT TASK",
        0x1A4 => "AL PREVIOUS TASK",
        0x1A5 => "AL HALT TASK",
        0x1A6 => "AL HELP",
        0x1A7 => "AL DOCUMENTS",
        0x1AA => "AL DESKTOP",
        0x1AB => "AL SPELL CHECK",
        0x1AE => "AL KEYBOARD LAYOUT",
        0x1AF => "AL VIRUS PROTECTION",
        0x1B0 => "AL ENCRYPTION",
        0x1B1 => "AL SCREEN SAVER",
        0x1B4 => "AL FILE BROWSER",
        0x1B6 => "AL IMAGE BROWSER",
        0x1B7 => "AL AUDIO BROWSER",
        0x1B8 => "AL MOVIE BROWSER",
        0x1BC => "AL INSTANT MESSAGING",
        0x1C7 => "AL AUDIO PLAYER",
        0x1CB => "AL ASSISTANT",
        0x180..=0x1FF => "AL OTHER",
        0x201 => "AC NEW",
        0x202 => "AC OPEN",
        0x203 => "AC CLOSE",
        0x204 => "AC EXIT",
        0x207 => "AC SAVE",
        0x208 => "AC PRINT",
        0x209 => "AC PROPERTIES",
        0x21A => "AC UNDO",
        0x21B => "AC COPY",
        0x21C => "AC CUT",
        0x21D => "AC PASTE",
        0x21E => "AC SELECT ALL",
        0x21F => "AC FIND",
        0x221 => "AC SEARCH",
        0x222 => "AC GO TO",
        0x223 => "AC HOME",
        0x224 => "AC BACK",
        0x225 => "AC FORWARD",
        0x226 => "AC STOP",
        0x227 => "AC REFRESH",
        0x22A => "AC BOOKMARKS",
        0x22D => "AC ZOOM IN",
        0x22E => "AC ZOOM OUT",
        0x238 => "AC PAN",
        0x279 => "AC REDO",
        0x289 => "AC REPLY",
        0x28B => "AC FORWARD MAIL",
        0x28C => "AC SEND",
        0x29F => "AC SHOW ALL WINDOWS",
        0x200..=0x2FF => "AC OTHER",
        _ => "CONSUMER OTHER",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Boot keyboard with report ID 1, then a mouse collection with report ID 2 (Flipper-like).
    const DESC: &[u8] = &[
        0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15,
        0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0xC0, 0x05, 0x01, 0x09, 0x02, 0xA1,
        0x01, 0x85, 0x02, 0x09, 0x01, 0xA1, 0x00, 0xC0, 0xC0,
    ];

    #[test]
    fn finds_keyboard_and_mouse_report_ids() {
        let l = layout(DESC);
        assert!(l.uses_ids && l.has_keyboard && l.has_mouse);
        assert_eq!(l.keyboard_id, Some(1));
        assert_eq!(l.mouse_id, Some(2));
    }

    #[test]
    fn hostile_descriptors_do_not_panic() {
        let _ = layout(&[0xFE]);
        let _ = layout(&[0xFE, 0xFF]);
        let _ = layout(&[0x07]);
        let _ = layout(&[0xA1; 5000]);
        let _ = layout(&[0xC0; 100]);
        let mut d = KeyDecoder::default();
        assert!(d.feed(&[]).is_empty());
        assert!(d.feed(&[0x08]).is_empty());
        let _ = d.feed(&[0xFF; 300]);
    }

    #[test]
    fn decodes_win_r_then_text_then_enter() {
        let mut d = KeyDecoder::default();
        assert_eq!(d.feed(&[0x08, 0, 0x15, 0, 0, 0, 0, 0]), vec!["WIN+R"]);
        assert!(d.feed(&[0, 0, 0, 0, 0, 0, 0, 0]).is_empty());
        let mut typed = String::new();
        for k in [0x11u8, 0x12, 0x17, 0x08, 0x13, 0x04, 0x07] {
            typed.extend(d.feed(&[0, 0, k, 0, 0, 0, 0, 0]));
            d.feed(&[0; 8]);
        }
        assert_eq!(typed, "notepad");
        assert_eq!(d.feed(&[0x02, 0, 0x1E, 0, 0, 0, 0, 0]), vec!["!"]);
        d.feed(&[0; 8]);
        assert_eq!(d.feed(&[0, 0, 0x28, 0, 0, 0, 0, 0]), vec!["ENTER"]);
        // A held key repeats nothing.
        assert!(d.feed(&[0, 0, 0x28, 0, 0, 0, 0, 0]).is_empty());
    }

    // Boot keyboard with report ID 1 (LED output, 6-key array).
    const KEYBOARD_1: &[u8] = &[
        0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15,
        0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x03,
        0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, 0x95, 0x01, 0x75,
        0x03, 0x91, 0x03, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x05, 0x07, 0x19,
        0x00, 0x2A, 0xFF, 0x00, 0x81, 0x00, 0xC0,
    ];

    #[test]
    fn finds_the_keyboard_led_report() {
        // Boot keyboard, no report IDs: Num, Caps, Scroll in bits 0-2 of one output byte.
        let l = report_map(BOOT_KEYBOARD).leds.unwrap();
        assert_eq!((l.id, l.uses_ids, l.len), (0, false, 1));
        assert_eq!((l.num, l.caps, l.scroll), (Some(0), Some(1), Some(2)));
        assert_eq!(l.available(), 0x07);
        assert_eq!(l.report(0x02), vec![0x02]);
        assert_eq!(l.report(0), vec![0x00]);
        // Report ID 1: the ID goes first.
        let l = report_map(KEYBOARD_1).leds.unwrap();
        assert_eq!(l.report(0x04), vec![0x01, 0x04]);
        // A composite: the keyboard's (a vendor collection's output is no LED report).
        assert_eq!(report_map(&logitech_like()).leds.map(|l| l.id), Some(1));
        // No output report, or a mouse: none.
        assert_eq!(report_map(DESC).leds, None);
        assert_eq!(report_map(BOOT_MOUSE).leds, None);
    }

    #[test]
    fn led_report_follows_the_declared_order_and_padding() {
        // Report ID 3: 8 constant output bits first, then Scroll, Num, Caps as explicit usages,
        // then 5 bits of padding: 2 bytes.
        let desc = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x03, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7,
            0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x75, 0x08, 0x95, 0x01,
            0x91, 0x03, 0x05, 0x08, 0x09, 0x03, 0x09, 0x01, 0x09, 0x02, 0x75, 0x01, 0x95, 0x03,
            0x91, 0x02, 0x75, 0x05, 0x95, 0x01, 0x91, 0x03, 0xC0,
        ];
        let l = report_map(&desc).leds.unwrap();
        assert_eq!((l.id, l.uses_ids, l.len), (3, true, 2));
        assert_eq!((l.scroll, l.num, l.caps), (Some(8), Some(9), Some(10)));
        assert_eq!(l.report(0x02), vec![0x03, 0x00, 0x04]);
        assert_eq!(l.report(0x05), vec![0x03, 0x00, 0x03]);
        // LEDs outside a keyboard collection are not a keyboard's.
        let mut vendor = desc;
        vendor[3] = 0x05; // Game Pad
        assert_eq!(report_map(&vendor).leds, None);
    }

    #[test]
    fn hostile_led_reports_stay_bounded() {
        // 65535 32-bit constant output elements, then the LEDs: far past any keyboard's report.
        let desc = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x75, 0x20, 0x96, 0xFF, 0xFF, 0x91, 0x03, 0x05,
            0x08, 0x19, 0x01, 0x29, 0x03, 0x75, 0x01, 0x96, 0xFF, 0xFF, 0x91, 0x02, 0xC0,
        ];
        let l = report_map(&desc).leds.unwrap();
        assert!(l.len > MAX_LED_REPORT);
        assert_eq!(l.available(), 0);
        assert_eq!(l.report(0x07).len(), MAX_LED_REPORT);
        assert!(l.report(0x07).iter().all(|&b| b == 0));
        // An LED field with a huge usage range and count is walked only so far.
        let _ = report_map(&[
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x08, 0x19, 0x00, 0x2A, 0xFF, 0xFF, 0x75,
            0x01, 0x97, 0xFF, 0xFF, 0xFF, 0xFF, 0x91, 0x02, 0xC0,
        ]);
    }

    /// A Logitech-receiver-like composite: keyboard (1), mouse with an AC Pan wheel (2),
    /// consumer control as two 16-bit array slots (3), system control as a 2-bit array over an
    /// explicit usage list in the order sleep, power down, wake (4), vendor (0x10).
    fn logitech_like() -> Vec<u8> {
        let mut d = KEYBOARD_1.to_vec();
        d.extend_from_slice(&[
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x02, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09,
            0x19, 0x01, 0x29, 0x10, 0x15, 0x00, 0x25, 0x01, 0x95, 0x10, 0x75, 0x01, 0x81, 0x02,
            0x05, 0x01, 0x16, 0x01, 0xF8, 0x26, 0xFF, 0x07, 0x75, 0x0C, 0x95, 0x02, 0x09, 0x30,
            0x09, 0x31, 0x81, 0x06, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x09, 0x38,
            0x81, 0x06, 0x05, 0x0C, 0x0A, 0x38, 0x02, 0x95, 0x01, 0x81, 0x06, 0xC0, 0xC0,
        ]);
        d.extend_from_slice(&[
            0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x03, 0x75, 0x10, 0x95, 0x02, 0x15, 0x01,
            0x26, 0x8C, 0x02, 0x19, 0x01, 0x2A, 0x8C, 0x02, 0x81, 0x00, 0xC0,
        ]);
        d.extend_from_slice(&[
            0x05, 0x01, 0x09, 0x80, 0xA1, 0x01, 0x85, 0x04, 0x75, 0x02, 0x95, 0x01, 0x15, 0x01,
            0x25, 0x03, 0x09, 0x82, 0x09, 0x81, 0x09, 0x83, 0x81, 0x60, 0x75, 0x06, 0x81, 0x03,
            0xC0,
        ]);
        d.extend_from_slice(&[
            0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x10, 0x75, 0x08, 0x95, 0x06, 0x15,
            0x00, 0x26, 0xFF, 0x00, 0x09, 0x01, 0x81, 0x00, 0x09, 0x01, 0x91, 0x00, 0xC0,
        ]);
        d
    }

    #[test]
    fn logitech_like_consumer_and_system_reports() {
        let l = layout(&logitech_like());
        assert_eq!(l.keyboard_id, Some(1));
        assert_eq!(l.mouse_id, Some(2));
        assert!(l.has_consumer && l.has_system);
        assert_eq!(l.consumer_id, Some(3));
        assert_eq!(l.system_id, Some(4));
        let c = l.consumer.unwrap();
        assert_eq!(
            c.n_fields, 1,
            "the mouse's AC Pan is not a consumer-control field"
        );
        assert!(c.fields[0].array && c.fields[0].size == 16 && c.fields[0].count == 2);
        assert_eq!(consumer(&l, &[0xE9, 0x00, 0x00, 0x00]), vec!["VOLUME UP"]);
        assert_eq!(
            consumer(&l, &[0xA0, 0x01, 0xE2, 0x00]),
            vec!["AL COMMAND LINE", "MUTE"]
        );
        assert_eq!(consumer(&l, &[0x8A, 0x01, 0x00, 0x00]), vec!["AL EMAIL"]);
        assert!(consumer(&l, &[0, 0, 0, 0]).is_empty());
        assert!(
            consumer(&l, &[0xFF, 0x0F, 0, 0]).is_empty(),
            "beyond logical max"
        );
        assert!(consumer(&l, &[0xE9]).is_empty(), "short report");
        // The explicit usage list order: 1 = sleep, 2 = power down, 3 = wake.
        assert_eq!(system(&l, &[0x01]), vec!["SYSTEM SLEEP"]);
        assert_eq!(system(&l, &[0x02]), vec!["SYSTEM POWER DOWN"]);
        assert_eq!(system(&l, &[0x03]), vec!["SYSTEM WAKE UP"]);
        assert!(system(&l, &[0x00]).is_empty(), "null state");
        assert_eq!(
            controls(&l, Some(3), &[0x23, 0x02, 0, 0]),
            Some(vec!["AC HOME"])
        );
        assert_eq!(
            controls(&l, Some(4), &[0x02]),
            Some(vec!["SYSTEM POWER DOWN"])
        );
        assert_eq!(controls(&l, Some(1), &[0; 8]), None);
        assert_eq!(controls(&l, Some(0x10), &[0; 6]), None);
        assert_eq!(controls(&l, None, &[0; 6]), None);
    }

    /// Flipper Zero-like: keyboard (1), mouse whose report ID sits in the physical collection
    /// (2), consumer control as two 16-bit array slots over 0..0x3FF (3).
    fn flipper_like() -> Vec<u8> {
        let mut d = KEYBOARD_1.to_vec();
        d.extend_from_slice(&[
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x85, 0x02, 0x05, 0x09,
            0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02,
            0x95, 0x01, 0x75, 0x05, 0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38,
            0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x03, 0x81, 0x06, 0xC0, 0xC0,
        ]);
        d.extend_from_slice(&[
            0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x03, 0x15, 0x00, 0x26, 0xFF, 0x03, 0x19,
            0x00, 0x2A, 0xFF, 0x03, 0x95, 0x02, 0x75, 0x10, 0x81, 0x00, 0xC0,
        ]);
        d
    }

    #[test]
    fn flipper_like_consumer_report() {
        let l = layout(&flipper_like());
        assert_eq!(
            (l.keyboard_id, l.mouse_id, l.consumer_id),
            (Some(1), Some(2), Some(3))
        );
        assert!(!l.has_system && l.system.is_none());
        assert_eq!(consumer(&l, &[0x23, 0x02, 0x00, 0x00]), vec!["AC HOME"]);
        assert_eq!(
            consumer(&l, &[0x92, 0x01, 0x21, 0x02]),
            vec!["AL CALCULATOR", "AC SEARCH"]
        );
        assert_eq!(consumer(&l, &[0x24, 0x02, 0x24, 0x02]), vec!["AC BACK"]);
        assert_eq!(
            consumer(&l, &[0x9F, 0x01, 0x00, 0x00]),
            vec!["AL CONTROL PANEL"]
        );
        assert!(consumer(&l, &[0, 0, 0, 0]).is_empty(), "usage 0 is nothing");
        assert_eq!(consumer(&l, &[0x55, 0x03, 0, 0]), vec!["CONSUMER OTHER"]);
        assert_eq!(consumer(&l, &[0xFE, 0x01, 0, 0]), vec!["AL OTHER"]);
    }

    /// Ducky/DIY-like: keyboard (1), consumer control as an 8-bit bitmap over listed usages
    /// (2), system control as a 3-bit bitmap plus padding (3).
    fn bitmap_like() -> Vec<u8> {
        let mut d = KEYBOARD_1.to_vec();
        d.extend_from_slice(&[
            0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x02, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01,
            0x95, 0x08, 0x09, 0xE9, 0x09, 0xEA, 0x09, 0xE2, 0x09, 0xCD, 0x09, 0xB5, 0x09, 0xB6,
            0x0A, 0x94, 0x01, 0x0A, 0x92, 0x01, 0x81, 0x02, 0xC0,
        ]);
        d.extend_from_slice(&[
            0x05, 0x01, 0x09, 0x80, 0xA1, 0x01, 0x85, 0x03, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01,
            0x95, 0x03, 0x09, 0x81, 0x09, 0x82, 0x09, 0x83, 0x81, 0x02, 0x95, 0x05, 0x81, 0x03,
            0xC0,
        ]);
        d
    }

    #[test]
    fn bitmap_consumer_and_system_reports() {
        let l = layout(&bitmap_like());
        assert_eq!((l.consumer_id, l.system_id), (Some(2), Some(3)));
        let c = l.consumer.unwrap();
        assert!(!c.fields[0].array);
        assert_eq!(c.fields[0].n_usages, 8);
        assert_eq!(consumer(&l, &[0b0000_0001]), vec!["VOLUME UP"]);
        assert_eq!(
            consumer(&l, &[0b1100_0100]),
            vec!["MUTE", "AL MY COMPUTER", "AL CALCULATOR"]
        );
        assert!(consumer(&l, &[0]).is_empty());
        assert!(consumer(&l, &[]).is_empty());
        assert_eq!(system(&l, &[0b001]), vec!["SYSTEM POWER DOWN"]);
        assert_eq!(system(&l, &[0b110]), vec!["SYSTEM SLEEP", "SYSTEM WAKE UP"]);
        assert!(system(&l, &[0b1111_1000]).is_empty(), "padding bits");
    }

    #[test]
    fn consumer_only_interface_without_report_ids() {
        // A media-key interface on its own: 16-bit array, no report IDs, an extended usage
        // for the collection (page in the high half).
        let d = [
            0x05, 0x01, 0x0B, 0x01, 0x00, 0x0C, 0x00, 0xA1, 0x01, 0x15, 0x00, 0x26, 0xFF, 0x03,
            0x19, 0x00, 0x2A, 0xFF, 0x03, 0x75, 0x10, 0x95, 0x01, 0x05, 0x0C, 0x81, 0x00, 0xC0,
        ];
        let l = layout(&d);
        assert!(l.has_consumer && !l.uses_ids && l.consumer_id.is_none());
        assert_eq!(controls(&l, None, &[0xE9, 0x00]), Some(vec!["VOLUME UP"]));
        let mut dec = ControlDecoder::default();
        assert_eq!(dec.feed(&l, None, &[0xE9, 0x00]), Some(vec!["VOLUME UP"]));
        assert_eq!(dec.feed(&l, None, &[0xE9, 0x00]), Some(vec![]), "held");
        assert_eq!(dec.feed(&l, None, &[0x00, 0x00]), Some(vec![]));
        assert_eq!(dec.feed(&l, None, &[0xE9, 0x00]), Some(vec!["VOLUME UP"]));
        // A keyboard-only descriptor has no consumer reports.
        let kb = layout(DESC);
        assert_eq!(controls(&kb, Some(1), &[0; 8]), None);
        assert!(consumer(&kb, &[0xE9, 0]).is_empty());
    }

    #[test]
    fn decoder_keeps_consumer_and_system_state_apart() {
        let l = layout(&logitech_like());
        let mut dec = ControlDecoder::default();
        assert_eq!(
            dec.feed(&l, Some(4), &[0x02]),
            Some(vec!["SYSTEM POWER DOWN"])
        );
        assert_eq!(
            dec.feed(&l, Some(3), &[0xE9, 0, 0, 0]),
            Some(vec!["VOLUME UP"])
        );
        assert_eq!(dec.feed(&l, Some(4), &[0x02]), Some(vec![]), "still held");
        assert_eq!(dec.feed(&l, Some(1), &[0; 8]), None);
    }

    #[test]
    fn risky_controls() {
        for n in [
            "AL COMMAND LINE",
            "AL CALCULATOR",
            "AC SEARCH",
            "SYSTEM POWER DOWN",
            "POWER",
            "AL OTHER",
        ] {
            assert!(consumer_risky(n), "{n}");
        }
        for n in ["VOLUME UP", "MUTE", "PLAY/PAUSE", "CONSUMER OTHER"] {
            assert!(!consumer_risky(n), "{n}");
        }
    }

    #[test]
    fn hostile_control_descriptors_and_reports() {
        // Push without pop, pop without push, huge sizes and counts, deep usage lists.
        let mut d = vec![0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x05];
        d.extend_from_slice(&[0xB4, 0xA4, 0xA4, 0xA4]);
        d.extend_from_slice(&[
            0x77, 0xFF, 0xFF, 0xFF, 0xFF, 0x97, 0xFF, 0xFF, 0xFF, 0xFF, 0x81, 0x00,
        ]);
        d.extend_from_slice(&[0x75, 0x20, 0x95, 0xFF, 0x15, 0x80, 0x25, 0x7F, 0x81, 0x00]);
        for _ in 0..40 {
            d.extend_from_slice(&[0x09, 0xE9]);
        }
        d.extend_from_slice(&[0x75, 0x01, 0x95, 0x30, 0x81, 0x02, 0xC0]);
        let l = layout(&d);
        let _ = consumer(&l, &[0xFF; 64]);
        let _ = consumer(&l, &[]);
        let mut x = 0xDEAD_BEEFu32;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        for _ in 0..3000 {
            let n = (rnd() % 300) as usize;
            let mut desc: Vec<u8> = (0..n).map(|_| rnd() as u8).collect();
            if rnd() % 2 == 0 {
                desc.splice(0..0, [0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01]);
            }
            let l = layout(&desc);
            let payload: Vec<u8> = (0..(rnd() % 40)).map(|_| rnd() as u8).collect();
            let _ = consumer(&l, &payload);
            let _ = system(&l, &payload);
            let _ = controls(&l, payload.first().copied(), &payload);
        }
    }

    // ---------------------------------------------------------- field map and typing

    /// Tokens as the app shows them: characters as typed, names in brackets.
    fn shown(tokens: &[String]) -> String {
        tokens
            .iter()
            .map(|t| {
                if t.chars().count() == 1 {
                    t.clone()
                } else {
                    format!("[{t}]")
                }
            })
            .collect()
    }

    /// Feeds whole transfers through the map and one decoder; every report must decode.
    fn type_out(map: &ReportMap, transfers: &[Vec<u8>]) -> Vec<String> {
        let mut d = Decoder::default();
        let mut out = Vec::new();
        for t in transfers {
            let (pieces, cut) = map.split(t);
            assert!(!cut);
            for p in pieces {
                let dec = p
                    .decoded
                    .unwrap_or_else(|| panic!("report {:?} of {t:02X?} not decodable", p.id));
                out.extend(d.feed(p.id.unwrap_or(0) as u32, &dec).tokens);
            }
        }
        out
    }

    /// `len` bytes with `(bit, size, value)` fields packed little-endian.
    fn pack(len: usize, fields: &[(usize, u8, u32)]) -> Vec<u8> {
        let mut v = vec![0u8; len];
        for &(at, n, val) in fields {
            for k in 0..n as usize {
                if (val >> k) & 1 != 0 {
                    v[(at + k) / 8] |= 1 << ((at + k) % 8);
                }
            }
        }
        v
    }

    /// A boot keyboard's input fields (modifier bitmap, reserved byte, 6-key array).
    const BOOT_FIELDS: &[u8] = &[
        0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81,
        0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65,
        0x19, 0x00, 0x29, 0x65, 0x81, 0x00,
    ];

    fn with(head: &[u8], body: &[u8], tail: &[u8]) -> Vec<u8> {
        let mut d = head.to_vec();
        d.extend_from_slice(body);
        d.extend_from_slice(tail);
        d
    }

    /// WIN+R, "cmd", ENTER as 8-byte boot reports with a release after each.
    fn win_r_cmd_enter(id: Option<u8>) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        for (m, k) in [(0x08u8, 0x15u8), (0, 0x06), (0, 0x10), (0, 0x07), (0, 0x28)] {
            for r in [[m, 0, k, 0, 0, 0, 0, 0], [0; 8]] {
                let mut x: Vec<u8> = id.into_iter().collect();
                x.extend_from_slice(&r);
                v.push(x);
            }
        }
        v
    }

    #[test]
    fn report_id_before_the_collection_is_the_keyboards() {
        // 05 01 09 06 85 01 A1 01 ...: the Report ID is a global in force inside.
        let mut d = with(
            &[0x05, 0x01, 0x09, 0x06, 0x85, 0x01, 0xA1, 0x01],
            BOOT_FIELDS,
            &[0xC0],
        );
        d.extend_from_slice(&[
            0x05, 0x01, 0x09, 0x02, 0x85, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09,
            0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02,
            0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81,
            0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06, 0xC0, 0xC0,
        ]);
        let (l, map) = parse(&d);
        assert_eq!((l.keyboard_id, l.mouse_id), (Some(1), Some(2)));
        assert!(l.has_keyboard && l.has_mouse && map.uses_ids && map.lossy.is_empty());
        assert_eq!(
            shown(&type_out(&map, &win_r_cmd_enter(Some(1)))),
            "[WIN+R]cmd[ENTER]"
        );
        let (p, _) = map.split(&[2, 0x01, 5, 0xFB]);
        let ptr = p[0].decoded.as_ref().unwrap().pointer.unwrap();
        assert_eq!((ptr.buttons, ptr.dx, ptr.dy), (1, 5, -5));
    }

    #[test]
    fn extended_usages_name_a_keyboard() {
        // Usage Page FF, then Usage 0001:0006 (extended): Windows sees a Keyboard collection.
        let mut d = with(
            &[
                0x05, 0xFF, 0x0B, 0x06, 0x00, 0x01, 0x00, 0xA1, 0x01, 0x85, 0x07,
            ],
            BOOT_FIELDS,
            &[0xC0],
        );
        // Key usages given as extended usages under a vendor page, in a vendor collection.
        d.extend_from_slice(&[
            0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x08, 0x1B, 0x00, 0x00, 0x07, 0x00,
            0x2B, 0x65, 0x00, 0x07, 0x00, 0x15, 0x00, 0x25, 0x65, 0x75, 0x08, 0x95, 0x02, 0x81,
            0x00, 0xC0,
        ]);
        let (l, map) = parse(&d);
        assert!(l.has_keyboard);
        assert_eq!(l.keyboard_id, Some(7));
        assert_eq!(
            shown(&type_out(&map, &win_r_cmd_enter(Some(7)))),
            "[WIN+R]cmd[ENTER]"
        );
        assert_eq!(
            type_out(&map, &[vec![8, 0x0B, 0x0C], vec![8, 0, 0]]),
            vec!["h", "i"]
        );
    }

    #[test]
    fn keypad_collection_is_a_keyboard() {
        let d = [
            0x05, 0x01, 0x09, 0x07, 0xA1, 0x01, 0x05, 0x07, 0x19, 0x00, 0x29, 0xFF, 0x15, 0x00,
            0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x04, 0x81, 0x00, 0xC0,
        ];
        let (l, map) = parse(&d);
        assert!(l.has_keyboard && !l.uses_ids);
        assert_eq!(
            type_out(
                &map,
                &[
                    vec![0x59, 0, 0, 0],
                    vec![0x62, 0, 0, 0],
                    vec![0x58, 0, 0, 0]
                ]
            ),
            vec!["KP_1", "KP_0", "KP_ENTER"]
        );
    }

    #[test]
    fn every_keyboard_report_id_is_decoded() {
        // Report 1: boot-like; report 3: a second keyboard collection with an NKRO bitmap.
        let mut d = KEYBOARD_1.to_vec();
        d.extend_from_slice(&[
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x03, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7,
            0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x19, 0x00, 0x29, 0x77,
            0x95, 0x78, 0x81, 0x02, 0xC0,
        ]);
        let (l, map) = parse(&d);
        assert_eq!(l.keyboard_id, Some(1), "the first one, as before");
        let r3 = |mods: u32, keys: &[u32]| {
            let mut f = vec![(0usize, 8u8, 3u32), (8, 8, mods)];
            f.extend(keys.iter().map(|&k| (16 + k as usize, 1u8, 1u32)));
            pack(17, &f)
        };
        assert_eq!(
            shown(&type_out(
                &map,
                &[
                    r3(0x08, &[0x15]),
                    r3(0, &[]),
                    r3(0, &[0x06]),
                    r3(0, &[0x06, 0x10])
                ]
            )),
            "[WIN+R]cm"
        );
        // Report 1 still decodes alongside.
        assert_eq!(
            type_out(&map, &[vec![1, 0, 0, 0x28, 0, 0, 0, 0, 0]]),
            vec!["ENTER"]
        );
    }

    #[test]
    fn keys_first_and_modifiers_last() {
        let d = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0x00, 0x29, 0xFF, 0x15, 0x00,
            0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x06, 0x81, 0x00, 0x19, 0xE0, 0x29, 0xE7, 0x15,
            0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0xC0,
        ];
        let map = report_map(&d);
        assert_eq!(map.max_input_len(), 7);
        assert_eq!(
            type_out(
                &map,
                &[
                    vec![0x15, 0, 0, 0, 0, 0, 0x08],
                    vec![0; 7],
                    vec![0x1E, 0, 0, 0, 0, 0, 0x20]
                ]
            ),
            vec!["WIN+R", "!"]
        );
    }

    #[test]
    fn nkro_bitmap_without_report_ids() {
        let d = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00,
            0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x19, 0x00, 0x29, 0x77, 0x95, 0x78,
            0x81, 0x02, 0xC0,
        ];
        let map = report_map(&d);
        let r = |mods: u32, keys: &[u32]| {
            let mut f = vec![(0usize, 8u8, mods)];
            f.extend(keys.iter().map(|&k| (8 + k as usize, 1u8, 1u32)));
            pack(16, &f)
        };
        let word = [0x11, 0x12, 0x17, 0x08, 0x13, 0x04, 0x07];
        let t: Vec<Vec<u8>> = word.iter().flat_map(|&k| [r(0, &[k]), r(0, &[])]).collect();
        assert_eq!(type_out(&map, &t).concat(), "notepad");
        // Seven keys at once (more than a boot report holds) come in usage order, as Windows
        // reads a bitmap; then shift+a.
        assert_eq!(
            type_out(&map, &[r(0, &word), r(0, &[]), r(0x02, &[0x04])]).concat(),
            "adenoptA"
        );
    }

    #[test]
    fn sixteen_bit_usages_and_other_logical_ranges() {
        // 16-bit array over usages 0..0x3FF.
        let d = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00,
            0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x19, 0x00, 0x2A, 0xFF, 0x03, 0x15,
            0x00, 0x26, 0xFF, 0x03, 0x75, 0x10, 0x95, 0x03, 0x81, 0x00, 0xC0,
        ];
        let map = report_map(&d);
        assert_eq!(
            type_out(&map, &[vec![0, 0x0B, 0x00, 0x23, 0x01, 0, 0]]),
            vec!["h", "KEY_0123"]
        );
        // Logical minimum 1: element value v is usage v-1; 0 is nothing.
        let d = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x15, 0x01, 0x25, 0x66, 0x19, 0x00,
            0x29, 0x65, 0x75, 0x08, 0x95, 0x06, 0x81, 0x00, 0xC0,
        ];
        let map = report_map(&d);
        assert_eq!(
            type_out(&map, &[vec![0x16, 0, 0, 0, 0, 0]]),
            vec!["r"],
            "value 0x16 is usage 0x15"
        );
        // An explicit usage list indexed by 2-bit elements (1 = r, 2 = n, 3 = ENTER).
        let d = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x09, 0x15, 0x09, 0x11, 0x09, 0x28,
            0x15, 0x01, 0x25, 0x03, 0x75, 0x02, 0x95, 0x04, 0x81, 0x00, 0xC0,
        ];
        let map = report_map(&d);
        assert_eq!(
            type_out(&map, &[vec![0b0011_1001], vec![0]]),
            vec!["r", "n", "ENTER"]
        );
    }

    #[test]
    fn keys_at_any_bit_offset() {
        // Modifiers, 3 padding bits, then three 7-bit array elements from bit 11.
        let d = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00,
            0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x75, 0x03, 0x95, 0x01, 0x81, 0x01,
            0x19, 0x00, 0x29, 0x7F, 0x15, 0x00, 0x25, 0x7F, 0x75, 0x07, 0x95, 0x03, 0x81, 0x00,
            0xC0,
        ];
        let map = report_map(&d);
        assert_eq!(map.max_input_len(), 4);
        let r = pack(4, &[(0, 8, 0x02), (11, 7, 0x04), (18, 7, 0x05)]);
        assert_eq!(type_out(&map, &[r]), vec!["A", "B"]);
    }

    #[test]
    fn push_and_pop_restore_page_sizes_and_report_id() {
        let d = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x07, 0x75, 0x08, 0x95, 0x06,
            0x15, 0x00, 0x25, 0x65, 0xA4, // Push
            0x85, 0x09, 0x05, 0x01, 0x75, 0x01, 0x95, 0x01, 0xB4, // Pop
            0x19, 0x00, 0x29, 0x65, 0x81, 0x00, 0xC0,
        ];
        let map = report_map(&d);
        assert_eq!(map.reports.len(), 1);
        assert_eq!((map.reports[0].id, map.reports[0].bits), (1, 48));
        assert_eq!(type_out(&map, &[vec![1, 0x15, 0, 0, 0, 0, 0]]), vec!["r"]);
    }

    #[test]
    fn delimited_aliases_take_one_slot() {
        // bit 0: LCTRL (alias RCTRL inside a delimiter set), bit 1: LSHIFT.
        let d = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01,
            0x95, 0x02, 0xA9, 0x01, 0x09, 0xE0, 0x09, 0xE4, 0xA9, 0x00, 0x09, 0xE1, 0x81, 0x02,
            0x75, 0x06, 0x95, 0x01, 0x81, 0x01, 0x15, 0x00, 0x25, 0x65, 0x19, 0x00, 0x29, 0x65,
            0x75, 0x08, 0x95, 0x01, 0x81, 0x00, 0xC0,
        ];
        let map = report_map(&d);
        assert_eq!(type_out(&map, &[vec![0b10, 0x04]]), vec!["A"]);
        // LCTRL and RCTRL are different keys: said, not picked silently.
        assert_eq!(map.lossy.len(), 1, "{:?}", map.lossy);
        // A set repeating one usage is no ambiguity.
        let mut same = d.to_vec();
        same[21] = 0xE0;
        assert!(report_map(&same).lossy.is_empty());
    }

    #[test]
    fn any_alias_makes_a_keyboard_field_or_collection() {
        // A vendor collection whose usage set aliases Keyboard, holding one 8-bit field whose
        // set is (vendor usage, key 'a'): both count as keyboard for what they are.
        let d = [
            0xA9, 0x01, 0x0B, 0x01, 0x00, 0x00, 0xFF, 0x0B, 0x06, 0x00, 0x01, 0x00, 0xA9, 0x00,
            0xA1, 0x01, 0x85, 0x05, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0xA9, 0x01,
            0x0B, 0x01, 0x00, 0x00, 0xFF, 0x0B, 0x04, 0x00, 0x07, 0x00, 0xA9, 0x00, 0x81, 0x02,
            0x75, 0x07, 0x81, 0x01, 0xC0,
        ];
        let (l, map) = parse(&d);
        assert!(l.has_keyboard);
        assert_eq!(l.keyboard_id, Some(5));
        let r = map.report(5).unwrap();
        assert!(r.keys && r.decodable());
        assert!(!map.lossy.is_empty(), "aliases mean different things");
        let (p, _) = map.split(&[5, 0x01]);
        assert!(p[0].decoded.as_ref().unwrap().keys.is_some());
    }

    /// Rubber Ducky-like: the boot keyboard descriptor, no report IDs, 8-byte reports.
    #[test]
    fn rubber_ducky_like_payload() {
        let (l, map) = parse(BOOT_KEYBOARD);
        assert!(l.has_keyboard && !l.uses_ids && l.keyboard_id.is_none());
        assert_eq!(map.max_input_len(), 8);
        let mut t = win_r_cmd_enter(None);
        t.truncate(8); // WIN+R, c, m, d
        let mut press = |m: u8, k: u8| {
            t.push(vec![m, 0, k, 0, 0, 0, 0, 0]);
            t.push(vec![0; 8]);
        };
        // " /c E", then CTRL+SHIFT+ENTER (run elevated from the Run box), ALT+Y on the
        // consent prompt.
        press(0, 0x2C);
        press(0, 0x38);
        press(0, 0x06);
        press(0, 0x2C);
        press(0x02, 0x08);
        press(0x03, 0x28);
        press(0x04, 0x1C);
        assert_eq!(
            shown(&type_out(&map, &t)),
            "[WIN+R]cmd /c E[CTRL+SHIFT+ENTER][ALT+Y]"
        );
    }

    /// Flipper Zero-like: keyboard (1), mouse (2), consumer control (3) on one interface.
    #[test]
    fn flipper_like_typing_pointing_and_media() {
        let map = report_map(&flipper_like());
        assert_eq!(map.max_input_len(), 9);
        assert_eq!(
            shown(&type_out(&map, &win_r_cmd_enter(Some(1)))),
            "[WIN+R]cmd[ENTER]"
        );
        let consumer = vec![vec![3, 0x92, 0x01, 0, 0], vec![3, 0, 0, 0, 0]];
        assert_eq!(type_out(&map, &consumer), vec!["AL CALCULATOR"]);
        let (p, _) = map.split(&[2, 0x01, 0x10, 0xF0, 0x00]);
        let ptr = p[0].decoded.as_ref().unwrap().pointer.unwrap();
        assert_eq!((ptr.buttons, ptr.dx, ptr.dy), (1, 16, -16));
        assert!(p[0].decoded.as_ref().unwrap().keys.is_none());
    }

    #[test]
    fn several_reports_in_one_transfer() {
        let map = report_map(&flipper_like());
        let mut t = vec![1, 0x08, 0, 0x15, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        t.extend_from_slice(&[1, 0, 0, 0x11, 0, 0, 0, 0, 0, 1, 0, 0, 0x12, 0, 0, 0, 0, 0]);
        t.extend_from_slice(&[3, 0xE9, 0x00, 0, 0]);
        let (pieces, cut) = map.split(&t);
        assert!(!cut);
        assert_eq!(pieces.len(), 5);
        assert_eq!(type_out(&map, &[t]), vec!["WIN+R", "n", "o", "VOLUME UP"]);
    }

    #[test]
    fn undeclared_and_vendor_reports_are_not_decodable() {
        let map = report_map(&logitech_like());
        let (p, _) = map.split(&[0x10, 1, 2, 3, 4, 5, 6]);
        assert_eq!((p.len(), p[0].id, p[0].len), (1, Some(0x10), 7));
        assert!(p[0].decoded.is_none(), "vendor page");
        let (p, _) = map.split(&[0x55, 1, 2]);
        assert!(p[0].decoded.is_none() && p[0].len == 3, "undeclared");
        // A keyboard report followed by junk: the junk is a piece of its own.
        let (p, _) = map.split(&[1, 0, 0, 4, 0, 0, 0, 0, 0, 0x77]);
        assert_eq!(p.len(), 2);
        assert!(p[0].decoded.is_some() && p[1].decoded.is_none());
        // Logitech-like consumer, system and mouse reports through the field map.
        let t = vec![
            vec![3, 0xA0, 0x01, 0xE2, 0x00],
            vec![3, 0xA0, 0x01, 0xE2, 0x00],
            vec![4, 0x02],
            vec![2, 0, 0, 0, 0, 0, 0, 0x01],
        ];
        assert_eq!(
            type_out(&map, &t),
            vec!["AL COMMAND LINE", "MUTE", "SYSTEM POWER DOWN"],
            "a held control repeats nothing; the mouse's AC Pan is not a control"
        );
    }

    #[test]
    fn too_many_reports_in_a_transfer_are_flagged() {
        let d = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65,
            0x15, 0x00, 0x25, 0x65, 0x75, 0x08, 0x95, 0x01, 0x81, 0x00, 0xC0,
        ];
        let map = report_map(&d);
        let t: Vec<u8> = (0..4096).map(|i| if i % 2 == 0 { 1 } else { 0 }).collect();
        let (p, cut) = map.split(&t);
        assert!(cut && p.len() == MAX_PIECES);
        // Past 4 KiB nothing is cut: a 4500-byte vendor report, then a key.
        let mut d = d.to_vec();
        d.extend_from_slice(&[
            0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x02, 0x09, 0x01, 0x75, 0x08, 0x96,
            0x94, 0x11, 0x81, 0x02, 0xC0,
        ]);
        let map = report_map(&d);
        let mut t = vec![2u8];
        t.resize(4501, 0);
        t.extend_from_slice(&[1, 0x04]);
        let (p, cut) = map.split(&t);
        assert!(!cut && p.len() == 2 && p[0].decoded.is_none());
        assert_eq!(
            p[1].decoded.as_ref().unwrap().keys.as_ref().unwrap().held,
            vec![0x04]
        );
    }

    #[test]
    fn rollover_keeps_the_previous_state() {
        let map = report_map(BOOT_KEYBOARD);
        let t = vec![
            vec![0, 0, 0x04, 0, 0, 0, 0, 0],
            vec![0, 0, 1, 1, 1, 1, 1, 1],
            vec![0, 0, 0x04, 0, 0, 0, 0, 0],
            vec![0; 8],
            vec![0, 0, 0x04, 0, 0, 0, 0, 0],
        ];
        assert_eq!(type_out(&map, &t), vec!["a", "a"]);
    }

    #[test]
    fn rollover_keeps_only_its_own_field() {
        // Modifiers, a 3-slot array over 0..0x1D (letters and the error codes), a bitmap of
        // the digit keys, padding.
        let d = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00,
            0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x19, 0x00, 0x29, 0x1D, 0x15, 0x00,
            0x25, 0x1D, 0x75, 0x08, 0x95, 0x03, 0x81, 0x00, 0x19, 0x1E, 0x29, 0x27, 0x15, 0x00,
            0x25, 0x01, 0x75, 0x01, 0x95, 0x0A, 0x81, 0x02, 0x75, 0x06, 0x95, 0x01, 0x81, 0x01,
            0xC0,
        ];
        let map = report_map(&d);
        assert_eq!(map.max_input_len(), 6);
        let mut dec = Decoder::default();
        let mut feed = |r: &[u8]| {
            let (p, _) = map.split(r);
            let ev = dec.feed(0, p[0].decoded.as_ref().unwrap());
            (ev.tokens, ev.suspicious_rollover)
        };
        assert_eq!(feed(&[0, 0x04, 0, 0, 0, 0]), (vec!["a".to_string()], false));
        // The array says ErrorRollOver; the bitmap still says '1': '1' is shown, 'a' is kept
        // as held, and the report is suspicious.
        assert_eq!(feed(&[0, 1, 1, 1, 0x01, 0]), (vec!["1".to_string()], true));
        assert_eq!(
            feed(&[0, 0x04, 0, 0, 0, 0]),
            (vec![], false),
            "a was still held"
        );
        assert_eq!(feed(&[0; 6]), (vec![], false));
        assert_eq!(feed(&[0, 0x04, 0, 0, 0, 0]), (vec!["a".to_string()], false));
        // A real key in another slot of the same rollover array is shown, and suspicious.
        assert_eq!(feed(&[0, 1, 0x05, 0, 0, 0]), (vec!["b".to_string()], true));
        // A real phantom state (all slots ErrorRollOver, SHIFT held) is not suspicious.
        assert_eq!(feed(&[0x02, 1, 1, 1, 0, 0]), (vec![], false));
        // The boot decoder alike.
        let mut k = KeyDecoder::default();
        assert_eq!(k.feed(&[0, 0, 0x04, 0, 0, 0, 0, 0]), vec!["a"]);
        assert!(k.feed(&[0x02, 0, 1, 1, 1, 1, 1, 1]).is_empty());
        assert_eq!(k.feed(&[0x02, 0, 0x04, 0x05, 0, 0, 0, 0]), vec!["B"]);
    }

    #[test]
    fn modifiers_tapped_alone_and_across_reports() {
        let mut t = Typist::default();
        let k = |mods: u8, held: &[u16]| Keys {
            mods,
            held: held.to_vec(),
            ..Default::default()
        };
        assert!(t.feed(1, &k(0x08, &[])).is_empty());
        assert_eq!(t.feed(1, &k(0, &[])), vec!["WIN"], "WIN alone opens Start");
        // WIN released and r pressed in one report: WIN first, then r.
        assert!(t.feed(1, &k(0x80, &[])).is_empty());
        assert_eq!(t.feed(1, &k(0, &[0x15])), vec!["WIN", "r"]);
        assert!(t.feed(1, &k(0, &[])).is_empty());
        // SHIFT held by one report, a key sent by another.
        assert!(t.feed(1, &k(0x02, &[])).is_empty());
        assert_eq!(t.feed(2, &k(0, &[0x04])), vec!["A"]);
        assert!(t.feed(2, &k(0, &[])).is_empty());
        assert!(t.feed(1, &k(0, &[])).is_empty(), "used with a key: no tap");
        // Left and right alike; SHIFT named with special keys.
        assert_eq!(t.feed(3, &k(0x11, &[0x29])), vec!["CTRL+ESC"]);
        assert_eq!(t.feed(3, &k(0x13, &[0x29])), Vec::<String>::new(), "held");
        t.feed(3, &k(0, &[]));
        assert_eq!(t.feed(3, &k(0x23, &[0x29])), vec!["CTRL+SHIFT+ESC"]);
        t.feed(3, &k(0, &[]));
        assert_eq!(t.feed(3, &k(0x02, &[0x2B])), vec!["SHIFT+TAB"]);
        t.feed(3, &k(0, &[]));
        assert_eq!(t.feed(3, &k(0x04, &[0x3D])), vec!["ALT+F4"]);
    }

    #[test]
    fn hid_descriptor_length_from_the_configuration() {
        let mut cfg = vec![9u8, 2, 0, 0, 2, 1, 0, 0x80, 50];
        cfg.extend([9, 4, 0, 0, 1, 3, 1, 1, 0]);
        cfg.extend([9, 0x21, 0x11, 0x01, 0, 1, 0x22, 0x3F, 0x00]);
        cfg.extend([7, 5, 0x81, 3, 8, 0, 10]);
        cfg.extend([9, 4, 1, 0, 1, 3, 0, 0, 0]);
        cfg.extend([9, 0x21, 0x11, 0x01, 0, 1, 0x22, 0x23, 0x01]);
        cfg.extend([7, 5, 0x82, 3, 64, 0, 1]);
        assert_eq!(report_descriptor_len(&cfg, 0), Some(63));
        assert_eq!(report_descriptor_len(&cfg, 1), Some(0x123));
        assert_eq!(report_descriptor_len(&cfg, 2), None);
        assert_eq!(report_descriptor_len(&cfg[..20], 0), None);
        assert_eq!(report_descriptor_len(&[0, 0, 0], 0), None);
    }

    #[test]
    fn hostile_maps_do_not_panic_and_are_flagged() {
        let mut deep = vec![0x05, 0x07];
        deep.extend(std::iter::repeat_n(0xA4, 70));
        deep.extend_from_slice(&[0x19, 0x00, 0x29, 0x65, 0x75, 0x08, 0x95, 0x06, 0x81, 0x00]);
        assert!(!report_map(&deep).lossy.is_empty());
        let wide = [
            0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x75, 0x40, 0x95, 0x01, 0x81, 0x00,
        ];
        assert!(!report_map(&wide).lossy.is_empty());
        let mut x = 0x1234_5678u32;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        let mut dec = Decoder::default();
        for _ in 0..3000 {
            let n = (rnd() % 400) as usize;
            let mut desc: Vec<u8> = (0..n).map(|_| rnd() as u8).collect();
            if rnd() % 2 == 0 {
                desc.splice(0..0, [0x05, 0x07, 0x19, 0x00, 0x2A, 0xFF, 0xFF]);
            }
            let map = report_map(&desc);
            let _ = map.max_input_len();
            let payload: Vec<u8> = (0..(rnd() % 80)).map(|_| rnd() as u8).collect();
            let (pieces, _) = map.split(&payload);
            for p in pieces {
                if let Some(d) = p.decoded {
                    let _ = dec.feed(p.id.unwrap_or(0) as u32, &d);
                }
            }
        }
        // All bits set in a huge bitmap: bounded, flagged.
        let d = [
            0x05, 0x07, 0x19, 0x00, 0x2A, 0xFF, 0xFF, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x96,
            0xFF, 0x7F, 0x81, 0x02,
        ];
        let (p, _) = report_map(&d).split(&[0xFF; 4096]);
        let k = p[0].decoded.as_ref().unwrap().keys.as_ref().unwrap();
        assert!(k.overflow && k.held.len() == MAX_HELD);
    }
}
