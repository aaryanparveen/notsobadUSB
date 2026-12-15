//! Reading what a captured HID device sends: a small, bounded HID report-descriptor walk (to
//! find which report ID is the keyboard and which the mouse, and where the consumer-control
//! and system-control fields are) and decoders that turn keyboard reports into what the device
//! tried to type, and media/launch/power reports into the buttons it pressed. Everything here
//! handles device-supplied bytes, so every loop is bounded and every index is checked.

/// Report IDs of the device's keyboard and mouse collections (None = no report IDs used, or
/// no such collection), and the consumer/system control reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    pub uses_ids: bool,
    pub keyboard_id: Option<u8>,
    pub mouse_id: Option<u8>,
    pub has_keyboard: bool,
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

/// Global items that matter for field layout (saved by Push, restored by Pop).
#[derive(Clone, Copy, Default)]
struct Globals {
    page: u32,
    lmin: i32,
    lmax: i32,
    lmax_raw: u32,
    rsize: u32,
    rcount: u32,
    rid: u8,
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

/// Walks a report descriptor (at most 4 KiB, 2048 items).
pub fn layout(desc: &[u8]) -> Layout {
    let desc = &desc[..desc.len().min(4096)];
    let mut l = Layout::default();
    let (mut page, mut usage, mut depth) = (0u32, 0u32, 0u32);
    let mut kind: u8 = 0; // 1 keyboard, 2 mouse, 3 consumer, 4 system, 0 other (top level)
    // For the consumer/system field layout: globals (with a small Push/Pop stack), the local
    // usages of the next main item, and input bits so far per report ID.
    let mut g = Globals::default();
    let mut pushed: Vec<Globals> = Vec::new();
    // (page if the usage carried one, usage): the Usage Page in force at the main item applies
    // to the others.
    let mut usages: Vec<LocalUsage> = Vec::new();
    let (mut umin, mut umax): (Option<LocalUsage>, Option<LocalUsage>) = (None, None);
    let mut ext_page: Option<u32> = None;
    let mut offsets = [0u32; 256];
    let mut i = 0usize;
    let mut items = 0;
    while i < desc.len() && items < 2048 {
        items += 1;
        let b = desc[i];
        if b == 0xFE {
            // Long item: size in the next byte.
            let size = *desc.get(i + 1).unwrap_or(&0) as usize;
            i += 3 + size;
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
        let local = ((size == 4).then_some((data >> 16) as u16), data as u16);
        match b & 0xFC {
            0x04 => {
                // Usage Page
                page = data;
                g.page = data;
            }
            0x08 => {
                // Usage
                usage = if size == 4 { data & 0xFFFF } else { data };
                ext_page = (size == 4).then_some(data >> 16);
                if usages.len() < MAX_USAGES {
                    usages.push(local);
                }
            }
            0x18 => umin = Some(local), // Usage Minimum
            0x28 => umax = Some(local), // Usage Maximum
            0x14 => g.lmin = signed(data, size),
            0x24 => {
                g.lmax = signed(data, size);
                g.lmax_raw = data;
            }
            0x74 => g.rsize = data,
            0x94 => g.rcount = data,
            0xA4 => {
                // Push
                if pushed.len() < 8 {
                    pushed.push(g);
                }
            }
            0xB4 => {
                // Pop
                if let Some(p) = pushed.pop() {
                    g = p;
                    page = p.page;
                }
            }
            0x80 => {
                // Input: a data field inside a consumer/system collection is recorded.
                let slot = g.rid as usize;
                let off = offsets[slot];
                let report = match kind {
                    3 => Some(&mut l.consumer),
                    4 => Some(&mut l.system),
                    _ => None,
                };
                if let Some(report) = report {
                    if data & 0x01 == 0
                        && (1..=32).contains(&g.rsize)
                        && g.rcount >= 1
                        && off <= u16::MAX as u32
                    {
                        let id = l.uses_ids.then_some(g.rid);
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
                                page: first.and_then(|u| u.0).unwrap_or(page as u16),
                                logical_min: g.lmin,
                                logical_max: if g.lmax < g.lmin {
                                    g.lmax_raw.min(i32::MAX as u32) as i32
                                } else {
                                    g.lmax
                                },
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
                offsets[slot] = off.saturating_add(g.rsize.saturating_mul(g.rcount));
            }
            0x84 => {
                // Report ID
                l.uses_ids = true;
                let id = data as u8;
                g.rid = id;
                match kind {
                    1 if l.keyboard_id.is_none() => l.keyboard_id = Some(id),
                    2 if l.mouse_id.is_none() => l.mouse_id = Some(id),
                    _ => {}
                }
            }
            0xA0 => {
                // Collection
                if depth == 0 {
                    kind = match (page, usage) {
                        (0x01, 0x06) => {
                            l.has_keyboard = true;
                            1
                        }
                        (0x01, 0x02) => {
                            l.has_mouse = true;
                            2
                        }
                        _ => match (ext_page.unwrap_or(page), usage) {
                            (0x0C, 0x01) => {
                                l.has_consumer = true;
                                3
                            }
                            (0x01, 0x80) => {
                                l.has_system = true;
                                4
                            }
                            _ => 0,
                        },
                    };
                }
                depth = depth.saturating_add(1).min(64);
            }
            0xC0 => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    kind = 0;
                }
            }
            _ => {}
        }
        // Local items last only until the next main item.
        if matches!(b & 0xFC, 0x80 | 0x90 | 0xB0 | 0xA0 | 0xC0) {
            usages.clear();
            umin = None;
            umax = None;
        }
        i += 1 + size;
    }
    l
}

/// Turns a stream of keyboard reports into what was typed.
#[derive(Default)]
pub struct KeyDecoder {
    prev: Vec<u8>,
}

const MOD_NAMES: [&str; 8] = ["CTRL", "SHIFT", "ALT", "WIN", "CTRL", "SHIFT", "ALT", "WIN"];

impl KeyDecoder {
    /// One keyboard report payload (report ID already removed): `mods, reserved, keys...`
    /// (boot layout). Returns a token for each newly pressed key: a character, or a name in
    /// capitals for special keys and shortcuts ("WIN+R", "ENTER").
    pub fn feed(&mut self, payload: &[u8]) -> Vec<String> {
        if payload.is_empty() {
            return Vec::new();
        }
        let mods = payload[0];
        let keys: Vec<u8> = payload
            .get(2..)
            .unwrap_or(&[])
            .iter()
            .take(16)
            .copied()
            .filter(|&k| k >= 4)
            .collect();
        let mut out = Vec::new();
        for &k in &keys {
            if self.prev.contains(&k) {
                continue;
            }
            out.push(token(mods, k));
        }
        self.prev = keys;
        out
    }
}

fn token(mods: u8, key: u8) -> String {
    let shift = mods & 0x22 != 0;
    let combo: Vec<&str> = (0..8)
        .filter(|b| mods & (1 << b) != 0 && b % 4 != 1)
        .map(|b| MOD_NAMES[b as usize])
        .collect();
    let printable = printable(key, shift);
    match (combo.is_empty(), printable) {
        (true, Some(c)) => c.to_string(),
        _ => {
            let mut combo: Vec<&str> = combo;
            combo.dedup();
            let name = printable
                .map(|c| c.to_ascii_uppercase().to_string())
                .unwrap_or_else(|| special(key));
            if combo.is_empty() {
                name
            } else {
                format!("{}+{}", combo.join("+"), name)
            }
        }
    }
}

fn printable(key: u8, shift: bool) -> Option<char> {
    const UNSHIFTED: &[u8] = b"1234567890";
    const SHIFTED: &[u8] = b"!@#$%^&*()";
    Some(match key {
        0x04..=0x1D => {
            let c = (b'a' + key - 0x04) as char;
            if shift { c.to_ascii_uppercase() } else { c }
        }
        0x1E..=0x27 => (if shift { SHIFTED } else { UNSHIFTED })[(key - 0x1E) as usize] as char,
        0x2C => ' ',
        0x2D => {
            if shift {
                '_'
            } else {
                '-'
            }
        }
        0x2E => {
            if shift {
                '+'
            } else {
                '='
            }
        }
        0x2F => {
            if shift {
                '{'
            } else {
                '['
            }
        }
        0x30 => {
            if shift {
                '}'
            } else {
                ']'
            }
        }
        0x31 => {
            if shift {
                '|'
            } else {
                '\\'
            }
        }
        0x33 => {
            if shift {
                ':'
            } else {
                ';'
            }
        }
        0x34 => {
            if shift {
                '"'
            } else {
                '\''
            }
        }
        0x35 => {
            if shift {
                '~'
            } else {
                '`'
            }
        }
        0x36 => {
            if shift {
                '<'
            } else {
                ','
            }
        }
        0x37 => {
            if shift {
                '>'
            } else {
                '.'
            }
        }
        0x38 => {
            if shift {
                '?'
            } else {
                '/'
            }
        }
        _ => return None,
    })
}

fn special(key: u8) -> String {
    match key {
        0x28 => "ENTER".into(),
        0x29 => "ESC".into(),
        0x2A => "BACKSPACE".into(),
        0x2B => "TAB".into(),
        0x39 => "CAPSLOCK".into(),
        0x3A..=0x45 => format!("F{}", key - 0x39),
        0x46 => "PRINTSCREEN".into(),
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
        0x65 => "MENU".into(),
        k => format!("KEY_{k:02X}"),
    }
}

/// Mouse report payload (report ID removed): `buttons, dx, dy, [wheel]`. Returns
/// (buttons, dx, dy).
pub fn mouse(payload: &[u8]) -> Option<(u8, i8, i8)> {
    (payload.len() >= 3).then(|| (payload[0], payload[1] as i8, payload[2] as i8))
}

// ------------------------------------------------------------------ consumer / system control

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
}
