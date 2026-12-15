//! Risk verdict: what this device can do to the host, and what it has tried.
//! A score built from weighted, explained reasons; never a black box.

use super::report::DeviceReport;
use crate::engine::IfaceClass;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Level {
    #[default]
    Unknown,
    Clean,
    Caution,
    Danger,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Unknown => "UNKNOWN",
            Level::Clean => "CLEAN",
            Level::Caution => "CAUTION",
            Level::Danger => "DANGER",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Reason {
    pub weight: i32,
    pub text: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Risk {
    pub level: Level,
    pub score: i32,
    pub reasons: Vec<Reason>,
    /// One-line plain-language verdict.
    pub summary: String,
}

/// What the engine saw the device do (not derivable from descriptors).
#[derive(Clone, Debug, Default)]
pub struct Behaviour {
    pub is_new: bool,
    pub keys_while_held: u32,
    pub typing_burst: bool,
    pub burst_avg_ms: Option<u32>,
}

const GENERIC: [&str; 10] = [
    "vendorco",
    "productcode",
    "generic",
    "usb device",
    "usb disk",
    "mass storage",
    "composite device",
    "hid keyboard",
    "keyboard",
    "vendorc",
];

fn generic(s: &Option<String>) -> bool {
    match s {
        None => true,
        Some(s) => {
            let l = s.trim().to_lowercase();
            l.is_empty() || GENERIC.iter().any(|g| l == *g || l.starts_with(g))
        }
    }
}

/// Loose vendor match: any shared word of 3+ letters ("Logitech" vs "Logitech USA").
fn claims_match(owner: &str, claim: &str) -> bool {
    let words = |s: &str| -> Vec<String> {
        s.to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| {
                w.len() >= 3
                    && !matches!(
                        *w,
                        "inc"
                            | "ltd"
                            | "corp"
                            | "co"
                            | "the"
                            | "technology"
                            | "electronics"
                            | "computer"
                    )
            })
            .map(str::to_string)
            .collect()
    };
    let o = words(owner);
    o.is_empty()
        || o.iter().any(|w| claim.to_lowercase().contains(w.as_str()))
        || owner.starts_with("Vendor ")
}

/// A registered product name for something that has no business typing.
fn borrowed_id(name: &str) -> bool {
    let n = name.to_lowercase();
    let typing = [
        "keyboard",
        "keypad",
        "combo",
        "receiver",
        "composite",
        "hid",
        "remote",
        "barcode",
        "scanner",
        "kvm",
        "dongle",
        "wireless",
        "presenter",
        "macro",
    ];
    let not_typing = [
        "flash drive",
        "flash disk",
        "mass storage",
        "card reader",
        "storage",
        "disk",
        "webcam",
        "camera",
        "headset",
        "speaker",
        "audio",
        "microphone",
        "printer",
        "ethernet",
        "network adapter",
        "wlan",
        "bluetooth",
        "serial",
        "uart",
        "modem",
        "hub",
    ];
    not_typing.iter().any(|w| n.contains(w)) && !typing.iter().any(|w| n.contains(w))
}

/// Vendor IDs of maker boards and shared open-hardware pools (an honest identity there is a
/// programmable board, not a brand being impersonated).
const MAKER_VIDS: [u16; 12] = [
    0x2341, 0x2A03, 0x1B4F, 0x16C0, 0x16D0, 0x239A, 0x2E8A, 0x1209, 0xCAFE, 0x303A, 0x1D50, 0x1D6B,
];

/// The checks gathered by the research (see data/chip_ids.tsv for the ID table): tool and
/// bootloader IDs, Linux gadget leftovers, firmware-library fingerprints, a known tool's
/// default shape, chip IDs that present what that chip can't, endpoint and alternate-setting
/// sanity, and a fuller reading of HID report descriptors. Each only ever adds.
fn research_checks(
    r: &DeviceReport,
    kb: bool,
    mouse: bool,
    disk: bool,
    add: &mut dyn FnMut(i32, String),
) {
    use super::kind::{self, Kind as K, Row};
    let (vid, pid) = (r.vid.unwrap_or(0), r.pid.unwrap_or(0));
    // A tool's or board's default ID (the curated attack list has its own line).
    if r.attack_match.is_none() {
        if let Some(t) = kind::tool(vid, pid) {
            add(
                20,
                format!("Its ID {vid:04X}:{pid:04X} is {t}: a programmable board or attack tool"),
            );
        }
    }
    let Some(u) = &r.usb else {
        return;
    };
    let lower = |o: &Option<String>| o.as_deref().unwrap_or("").to_lowercase();
    let (mfr, prod, serial) = (
        lower(&u.manufacturer),
        lower(&u.product),
        u.serial.clone().unwrap_or_default(),
    );
    let names: Vec<String> = u
        .config
        .iter()
        .flat_map(|c| c.interfaces.iter().filter_map(|i| i.name.clone()))
        .collect();
    let named = |w: &str| names.iter().any(|n| n.to_lowercase().contains(w));
    // Linux's USB gadget stack left on its defaults: a small computer posing as a device.
    const GADGET_IFS: [&str; 9] = [
        "rndis communications control",
        "rndis ethernet data",
        "cdc ethernet control model (ecm)",
        "cdc ethernet data",
        "cdc network control model (ncm)",
        "cdc network data",
        "cdc abstract control model (acm)",
        "cdc acm data",
        "cdc serial",
    ];
    let linux_mfr = mfr.starts_with("linux ") && mfr.contains(" with ");
    if linux_mfr || GADGET_IFS.iter().any(|g| named(g)) {
        add(
            if kb { 35 } else { 25 },
            "Runs Linux's USB gadget stack with its default strings: a small computer posing as a device (Pi Zero, Bash Bunny, P4wnP1, Key Croc)".into(),
        );
    }
    // Defaults of injection frameworks and maker libraries.
    let brand = !MAKER_VIDS.contains(&vid) && super::ids::vendor_name(vid).is_some();
    let mut lib: Option<&str> = None;
    if mfr == "usb input device" && prod == "usb input device" {
        lib = Some(if serial == "111111111111" {
            "USB Rubber Ducky defaults (\"USB Input Device\", serial 111111111111)"
        } else {
            "USB Rubber Ducky default strings (\"USB Input Device\")"
        });
    } else if mfr.contains("mame82")
        || prod.contains("p4wnp1")
        || serial == "deadbeef1337"
        || serial == "deadbeefdeadbeef"
    {
        lib = Some("P4wnP1 defaults");
    } else if mfr.contains("digistump") || prod == "digikey" {
        lib = Some("Digispark DigiKeyboard defaults");
    } else if mfr.contains("teensyduino") {
        lib = Some("Teensyduino");
    } else if mfr.contains("tinyusb") || prod.contains("tinyusb") {
        lib = Some("TinyUSB example defaults");
    } else if named("circuitpython") {
        lib = Some("CircuitPython (pico-ducky and similar)");
    } else if serial.len() == 5
        && serial.starts_with("HID")
        && serial[3..].bytes().all(|b| (b'A'..=b'P').contains(&b))
    {
        lib = Some("Arduino's HID library (serial HIDxx)");
    } else if names.iter().any(|n| n == "Reset") && mfr.contains("raspberry pi") {
        lib = Some("the Raspberry Pi Pico SDK");
    }
    if let Some(l) = lib {
        if brand {
            add(
                35,
                format!(
                    "Firmware fingerprint of {l} under {}'s vendor ID: an impersonation",
                    super::ids::vendor_name(vid).unwrap_or("a brand")
                ),
            );
        } else {
            add(
                20,
                format!("Firmware fingerprint of {l}: a programmable injector"),
            );
        }
    }
    let Some(c) = &u.config else {
        return;
    };
    let self_powered = c.attributes & 0x40 != 0;
    let boot_kb: Vec<_> = c
        .interfaces
        .iter()
        .filter(|i| i.alt == 0 && i.class == 3 && i.protocol == 1)
        .collect();
    // The Flipper Zero's BadUSB default: Logitech's ID, no serial, self-powered at 500 mA, one
    // boot keyboard with 16-byte interrupt IN and OUT endpoints.
    if (vid, pid) == (0x046D, 0xC529)
        && u.serial.is_none()
        && self_powered
        && c.interfaces.iter().filter(|i| i.alt == 0).count() == 1
        && boot_kb.len() == 1
        && boot_kb[0]
            .endpoints
            .iter()
            .filter(|e| e.attributes & 3 == 3 && e.max_packet == 16)
            .count()
            == 2
    {
        add(35, "Matches the Flipper Zero's BadUSB default: Logitech's ID with no serial, self-powered at 500 mA, one boot keyboard with 16-byte IN and OUT endpoints".into());
    } else if kb && self_powered {
        add(
            10,
            "A self-powered keyboard: it says it has its own power supply, which keyboards don't"
                .into(),
        );
    }
    if kb && c.attributes & 0x20 == 0 {
        add(
            5,
            "A keyboard that can't wake the PC (no remote wakeup), unlike most real ones".into(),
        );
    }
    // A known chip's ID presenting what that chip can't.
    let chips: Vec<&str> = kind::rows(vid, pid)
        .iter()
        .filter(|(r, _)| {
            matches!(
                r,
                Row::Chip(K::WiFi | K::Ethernet | K::Serial | K::Radio | K::Bluetooth)
            )
        })
        .map(|(_, n)| *n)
        .collect();
    if let Some(chip) = chips.first() {
        if kb {
            add(
                35,
                format!("Its ID is {chip}, but it presents a keyboard: that chip can't type"),
            );
        } else if disk {
            add(15, format!("Its ID is {chip}, but it presents storage"));
        }
    }
    // Endpoint sanity.
    let mp0 = u.device.max_packet0;
    let bad_mp0 = match u.speed {
        super::usb::Speed::Low => mp0 != 8,
        super::usb::Speed::Full => ![8, 16, 32, 64].contains(&mp0),
        super::usb::Speed::High => mp0 != 64,
        _ => false,
    };
    if bad_mp0 {
        add(
            10,
            format!(
                "Endpoint 0 size {mp0} is not allowed at {}",
                u.speed.short()
            ),
        );
    }
    for i in c.interfaces.iter().filter(|i| i.class == 3) {
        if i.endpoints.iter().any(|e| e.attributes & 3 == 2) {
            add(
                10,
                format!(
                    "HID interface {} has bulk endpoints (HID uses interrupt endpoints)",
                    i.number
                ),
            );
            break;
        }
    }
    if matches!(u.speed, super::usb::Speed::Low)
        && c.interfaces.iter().any(|i| {
            i.endpoints
                .iter()
                .any(|e| e.attributes & 3 == 3 && e.interval < 10)
        })
    {
        add(
            5,
            "Low-speed interrupt endpoint polled faster than every 10 ms (not allowed)".into(),
        );
    }
    // Alternate settings of another class: a function switched on later.
    for i in c.interfaces.iter().filter(|i| i.alt != 0) {
        if let Some(base) = c
            .interfaces
            .iter()
            .find(|b| b.number == i.number && b.alt == 0)
        {
            if base.class != i.class {
                add(
                    15,
                    format!(
                        "Interface {} has an alternate setting of another class ({:02X} under {:02X}): a function that can be switched on later",
                        i.number, i.class, base.class
                    ),
                );
                break;
            }
        }
    }
    // Interface associations that misname what they group.
    for a in &c.iads {
        if let Some(first) = c
            .interfaces
            .iter()
            .find(|i| i.number == a.first && i.alt == 0)
        {
            if first.class != a.class
                && !(a.class == 0x02 && first.class == 0x0A)
                && !(a.class == 0x0E || a.class == 0x01)
            {
                add(
                    10,
                    format!(
                        "An interface association says class {:02X} but its first interface is {:02X}",
                        a.class, first.class
                    ),
                );
                break;
            }
        }
    }
    // A fuller reading of the HID report descriptors (only ever raises).
    for i in c.interfaces.iter().filter(|i| i.alt == 0 && i.class == 3) {
        let Some(rd) = i.report_descriptor.as_deref() else {
            continue;
        };
        let h = hid_scan(rd);
        if let Some(what) = h.abuse {
            add(
                20,
                format!(
                    "Interface {}'s report descriptor breaks the HID rules ({what}): hand-made, or aimed at the parser",
                    i.number
                ),
            );
        }
        if h.keys_elsewhere {
            add(
                15,
                format!(
                    "Interface {} hides keyboard keys in a non-keyboard collection",
                    i.number
                ),
            );
        }
        if h.app_launch && !kb {
            add(
                if mouse { 10 } else { 20 },
                format!(
                    "Interface {} can press app-launch and system keys (browser, search, power) without being a keyboard",
                    i.number
                ),
            );
        }
        if h.keyboard && !h.led && h.minimal {
            add(
                15,
                format!(
                    "Interface {} is a bare-bones keyboard (tiny key array, no LEDs): how injection libraries write them",
                    i.number
                ),
            );
        }
    }
}

/// What a HID report descriptor holds, read item by item (only ever used to raise the verdict).
#[derive(Default, Debug)]
pub struct HidScan {
    pub keyboard: bool,
    pub led: bool,
    /// A key array of at most 2 keys, or one that stops at 0x73, without LEDs (with `led`).
    pub minimal: bool,
    /// Keyboard-page keys inside a collection that is not a keyboard.
    pub keys_elsewhere: bool,
    /// Consumer app-launch/AC usages or system power/sleep.
    pub app_launch: bool,
    /// The first broken rule found.
    pub abuse: Option<&'static str>,
}

pub fn hid_scan(rd: &[u8]) -> HidScan {
    let mut h = HidScan::default();
    let (mut page, mut stack): (u32, Vec<u32>) = (0, Vec::new());
    let (mut lmin, mut lmax, mut rsize, mut rcount): (i64, i64, u32, u32) = (0, 0, 0, 0);
    let mut usages: Vec<(u32, u32)> = Vec::new();
    let mut umin: Option<(u32, u32)> = None;
    let mut depth = 0usize;
    let mut tlc: (u32, u32) = (0, 0);
    let mut i = 0usize;
    let abuse = |h: &mut HidScan, w: &'static str| {
        if h.abuse.is_none() {
            h.abuse = Some(w);
        }
    };
    while i < rd.len() {
        let b = rd[i];
        if b == 0xFE {
            abuse(&mut h, "a long item");
            let n = rd.get(i + 1).copied().unwrap_or(0) as usize;
            i += 3 + n;
            continue;
        }
        let size = match b & 3 {
            3 => 4,
            n => n as usize,
        };
        if size > 0 && i + 1 + size > rd.len() {
            abuse(&mut h, "an item cut off at the end");
            break;
        }
        let mut v: u32 = 0;
        for k in 0..size {
            v |= u32::from(rd.get(i + 1 + k).copied().unwrap_or(0)) << (8 * k);
        }
        let signed = match size {
            1 => i64::from(v as u8 as i8),
            2 => i64::from(v as u16 as i16),
            4 => i64::from(v as i32),
            _ => 0,
        };
        let (pg, us) = if size == 4 {
            (v >> 16, v & 0xFFFF)
        } else {
            (page, v)
        };
        match b & 0xFC {
            // Main items.
            0x80 | 0x90 | 0xB0 => {
                let input = b & 0xFC == 0x80;
                let output = b & 0xFC == 0x90;
                let mut all: Vec<(u32, u32)> = usages.clone();
                if let Some(m) = umin {
                    all.push(m);
                }
                let keys = all.iter().any(|(p, _)| *p == 0x07);
                if input && keys {
                    if tlc == (0x01, 6) || tlc == (0x01, 7) {
                        h.keyboard = true;
                        if v & 2 == 0 && (rcount <= 2 || lmax <= 0x73) {
                            h.minimal = true;
                        }
                    } else {
                        h.keys_elsewhere = true;
                    }
                }
                if output && all.iter().any(|(p, _)| *p == 0x08) {
                    h.led = true;
                }
                if input
                    && all.iter().any(|(p, u)| {
                        (*p == 0x0C && (0x180..=0x29F).contains(u))
                            || (*p == 0x01 && (*u == 0x81 || *u == 0x82))
                    })
                {
                    h.app_launch = true;
                }
                if rsize > 32 {
                    abuse(&mut h, "a field wider than 32 bits");
                }
                if lmin > lmax && !(lmin >= 0 && lmax < 0) {
                    abuse(&mut h, "a logical minimum above its maximum");
                }
                usages.clear();
                umin = None;
            }
            0xA0 => {
                if depth == 0 {
                    tlc = usages.first().copied().unwrap_or((page, 0));
                }
                depth += 1;
                if depth > 8 {
                    abuse(&mut h, "collections nested more than 8 deep");
                }
                usages.clear();
                umin = None;
            }
            0xC0 => {
                if depth == 0 {
                    abuse(&mut h, "an End Collection with no collection open");
                } else {
                    depth -= 1;
                }
            }
            0xD0 | 0xE0 | 0xF0 => abuse(&mut h, "a reserved main item"),
            // Global items.
            0x04 => page = v,
            0x14 => lmin = signed,
            0x24 => {
                lmax = if size > 0 && signed < 0 && lmin >= 0 {
                    i64::from(v)
                } else {
                    signed
                }
            }
            0x74 => rsize = v,
            0x84 if v == 0 => abuse(&mut h, "report ID 0"),
            0x94 => {
                rcount = v;
            }
            0xA4 => stack.push(page),
            0xB4 => match stack.pop() {
                Some(p) => page = p,
                None => abuse(&mut h, "a Pop with nothing pushed"),
            },
            // Local items.
            0x08 => usages.push((pg, us)),
            0x18 => umin = Some((pg, us)),
            0x28 => {
                if let Some((p0, u0)) = umin {
                    if pg == p0 && u0 > us {
                        abuse(&mut h, "a usage minimum above its maximum");
                    }
                }
                if umin.is_none() {
                    umin = Some((pg, us));
                }
            }
            _ => {}
        }
        i += 1 + size;
    }
    if depth != 0 {
        abuse(&mut h, "collections left open");
    }
    h
}

/// Control, zero-width or direction-changing characters: invisible, or reorder what is shown.
fn hides_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{061C}' | '\u{00AD}')
    })
}

/// A word with Latin letters and Cyrillic or Greek ones: "Logitеch" with a Cyrillic е.
fn mixed_script(s: &str) -> bool {
    s.split(|c: char| !c.is_alphanumeric()).any(|w| {
        let latin = w.chars().any(|c| c.is_ascii_alphabetic());
        let other = w
            .chars()
            .any(|c| matches!(c, '\u{0370}'..='\u{03FF}' | '\u{0400}'..='\u{04FF}'));
        latin && other
    })
}

/// Serial numbers that thousands of units share.
fn default_serial(s: &str) -> bool {
    let t = s.trim();
    let l = t.to_lowercase();
    let chars: Vec<char> = t.chars().collect();
    (chars.len() >= 4 && chars.iter().all(|c| *c == chars[0]))
        || [
            "0123456789",
            "123456789",
            "12345678",
            "1234567890",
            "deadbeef",
            "0123456789abcdef",
            "abcdef",
        ]
        .iter()
        .any(|d| l == *d)
        || (chars.len() >= 6 && l.trim_start_matches('0') == "1")
}

/// A HID report descriptor with a keyboard application collection (Generic Desktop, usage 6)
/// or keys from the Keyboard/Keypad usage page. Only ever used to raise the verdict.
pub fn hid_keyboard(rd: &[u8]) -> bool {
    let mut page: u32 = 0;
    let mut last_usage: Option<(u32, u32)> = None;
    let mut stack: Vec<u32> = Vec::new();
    let mut i = 0usize;
    while i < rd.len() {
        let b = rd[i];
        if b == 0xFE {
            // Long item: skip it.
            let n = rd.get(i + 1).copied().unwrap_or(0) as usize;
            i += 3 + n;
            continue;
        }
        let size = match b & 3 {
            3 => 4,
            n => n as usize,
        };
        let mut v: u32 = 0;
        for k in 0..size {
            v |= u32::from(rd.get(i + 1 + k).copied().unwrap_or(0)) << (8 * k);
        }
        // A 4-byte Usage, Usage Minimum or Maximum carries its own page in the high half.
        let (pg, us) = if size == 4 {
            (v >> 16, v & 0xFFFF)
        } else {
            (page, v)
        };
        match b & 0xFC {
            0x04 => page = v,
            // Push and Pop save and restore the global state (the usage page among it).
            0xA4 => stack.push(page),
            0xB4 => page = stack.pop().unwrap_or(page),
            0x08 if pg == 0x07 => return true,
            0x08 => last_usage = Some((pg, us)),
            0x18 | 0x28 if pg == 0x07 => return true,
            0xA0 => {
                // Collection (Application) of Generic Desktop / Keyboard.
                if v == 1 && last_usage == Some((0x01, 6)) {
                    return true;
                }
                last_usage = None;
            }
            _ => {}
        }
        i += 1 + size;
    }
    false
}

/// A Device Firmware Upgrade interface (class FE, subclass 01), runtime or DFU mode.
fn has_dfu(c: &super::usb::Config) -> bool {
    c.interfaces
        .iter()
        .any(|i| i.class == 0xFE && i.subclass == 0x01)
}

pub fn assess(r: &DeviceReport, b: &Behaviour) -> Risk {
    let mut reasons: Vec<Reason> = Vec::new();
    let mut add = |w: i32, t: String| reasons.push(Reason { weight: w, text: t });

    // What it is. Normally from the interfaces Windows created; a device with no driver (held
    // by the gate) has none yet, so its own descriptors say what it would become.
    // A capture or the sandbox puts another driver on it, so what it declares counts whatever
    // driver Windows shows; only the vendor-specific note waits for a device with no driver.
    let declared = |pred: &dyn Fn(u8, u8, u8) -> bool| {
        r.usb
            .as_ref()
            .and_then(|u| u.config.as_ref())
            .is_some_and(|c| {
                c.interfaces
                    .iter()
                    .any(|i| i.alt == 0 && pred(i.class, i.subclass, i.protocol))
            })
    };
    // Any HID function can type (boot protocol or not) unless its report descriptor was read
    // and shows no keyboard; the device chooses its subclass/protocol bytes.
    let hid_read = !r.hid.is_empty();
    // Fails closed: without Windows' own HID view, any HID function counts as able to type.
    // Our reading of a report descriptor only ever raises the verdict (a parser of ours that
    // differs from Windows' must not be a way to look harmless).
    let kb = r.has(IfaceClass::Keyboard)
        || (declared(&|c, _, _| c == 0x03) && (!hid_read || r.hid.iter().any(|h| h.is_keyboard())));
    let mouse = r.has(IfaceClass::Mouse) || declared(&|c, _, p| c == 0x03 && p == 2);
    // What it is from every clue (class codes, known chip IDs, names): Wi-Fi, Ethernet and
    // serial chips, radios and debug probes mostly declare vendor-specific codes.
    let clues = super::kind::clues(r);
    let is = |k: super::kind::Kind| clues.iter().any(|c| c.kind == k);
    use super::kind::Kind as K;
    let wifi = is(K::WiFi);
    let unexplained = super::kind::unexplained(r, &clues);
    if unexplained {
        add(
            25,
            "Unidentified: only vendor-specific interfaces, and no ID or name says what it is; what it does is up to its own driver".into(),
        );
    } else if r.driverless
        && declared(&|c, _, _| c == 0xFF)
        && !clues.iter().any(|c| {
            matches!(
                c.kind,
                K::WiFi | K::Ethernet | K::Serial | K::Radio | K::Debug | K::Phone | K::Cellular
            )
        })
    {
        add(
            10,
            "Vendor-specific function: its purpose can't be read from the descriptors".into(),
        );
    }
    let disk = r.has(IfaceClass::Disk) || declared(&|c, _, _| c == 0x08);
    let net = r.has(IfaceClass::Network)
        || declared(&|c, s, p| {
            (c == 0x02 && matches!(s, 0x06 | 0x0D))
                || (c == 0x02 && s == 0x02 && p == 0xFF)
                || (c == 0xE0 && s == 0x01 && p == 0x03)
                || (c == 0xEF && s == 0x04)
        });
    let net = net || wifi || is(K::Ethernet);
    let serial = r.has(IfaceClass::SerialPort)
        || declared(&|c, s, p| c == 0x02 && s == 0x02 && p != 0xFF)
        || is(K::Serial);
    let cd = r.has(IfaceClass::CdRom);

    // What it can do.
    // A keyboard interface on a pointing device is how gaming mice expose macro keys, and
    // also how mouse-shaped implants (O.MG-style) type. Same capability, kinder wording.
    // Real keyboards have a Caps/Num Lock LED output report; macro keys on a mouse don't.
    let kb_has_led = r.hid.iter().any(|h| h.is_keyboard() && h.has_led_output);
    let macro_mouse = kb && mouse && !kb_has_led && !disk && !net && !serial;
    if macro_mouse {
        // Wording only: the score must not drop on attacker-controlled descriptors.
        add(20, "Mouse with programmable keys (or something imitating one): its keyboard interface can type".into());
    } else if kb {
        add(
            20,
            "Presents a keyboard: it can type commands into any window".into(),
        );
    }
    if kb && disk {
        add(
            35,
            "Keyboard and mass storage in one device: the classic BadUSB combination".into(),
        );
    }
    if kb && serial {
        add(
            20,
            "Keyboard plus a serial port: typical of a programmable microcontroller board".into(),
        );
    }
    if kb && net {
        add(
            25,
            "Keyboard plus a network adapter: can type and reroute traffic".into(),
        );
    }
    if wifi {
        add(30, "Wi-Fi adapter: can join or host networks behind your back, bridge this PC to an attacker's access point (evil twin), sniff and inject frames in monitor mode, and take over routes and DNS".into());
    } else if net {
        add(30, "USB network adapter: can hand out DHCP routes/DNS and hijack traffic (PoisonTap, LAN Turtle)".into());
    }
    if is(K::Cellular) {
        add(30, "Mobile broadband modem: gives this PC a route to the internet around your network and its filters".into());
    }
    if is(K::Bluetooth) {
        add(15, "Bluetooth adapter: can pair this PC with devices nearby (keyboards, phones) and expose it over the air".into());
    }
    if is(K::Radio) {
        add(
            10,
            "Radio tool (SDR, RFID or sub-GHz): built for capturing and replaying signals".into(),
        );
    }
    if is(K::Debug) {
        add(
            15,
            "Debug probe or programmer: reads and rewrites the firmware of other hardware".into(),
        );
    }
    if is(K::Phone) {
        add(
            10,
            "A phone in debug or download mode: it can run commands or be flashed".into(),
        );
    }
    if !clues.is_empty() {
        let what: Vec<String> = clues
            .iter()
            .map(|c| format!("{} ({})", c.kind.label(), c.because))
            .collect();
        add(0, format!("What it is: {}", what.join("; ")));
    }
    if serial && !kb {
        add(
            10,
            "Serial port: a microcontroller, modem or debug interface".into(),
        );
    }
    if cd {
        add(
            15,
            "Emulated CD-ROM: an old trick to get autorun-style launchers onto the screen".into(),
        );
    }
    if mouse && !kb {
        add(
            10,
            "Presents a mouse: can move the pointer and click (not blockable by the keyboard hook)"
                .into(),
        );
    }
    // A printer interface (class 07) adds nothing here.
    if r.usb
        .as_ref()
        .and_then(|u| u.config.as_ref())
        .is_some_and(has_dfu)
    {
        add(
            10,
            "Firmware update (DFU) interface: its firmware can be replaced".into(),
        );
    }

    // Strings that hide characters or borrow look-alike letters.
    if let Some(u) = &r.usb {
        let mut fields: Vec<(&str, &String)> = Vec::new();
        if let Some(m) = &u.manufacturer {
            fields.push(("manufacturer", m));
        }
        if let Some(p) = &u.product {
            fields.push(("product", p));
        }
        if let Some(sn) = &u.serial {
            fields.push(("serial number", sn));
        }
        if let Some(c) = &u.config {
            for i in &c.interfaces {
                if let Some(n) = &i.name {
                    fields.push(("interface name", n));
                }
            }
        }
        for (what, v) in fields {
            if hides_chars(v) {
                add(
                    15,
                    format!(
                        "Its {what} string hides characters (control, zero-width or direction marks)"
                    ),
                );
            } else if mixed_script(v) {
                add(
                    20,
                    format!(
                        "Its {what} \"{v}\" mixes Latin letters with look-alike Cyrillic or Greek ones"
                    ),
                );
            } else if v.chars().count() > 64 {
                add(
                    5,
                    format!("Its {what} string is {} characters long", v.chars().count()),
                );
            }
        }
        // Speed: a USB 3 device never drops to USB 1 speeds.
        let slow = matches!(u.speed, super::usb::Speed::Low | super::usb::Speed::Full);
        if slow && u.device.bcd_usb >= 0x0300 {
            add(
                5,
                format!(
                    "Says it is USB {} but runs at {}",
                    super::ids::bcd(u.device.bcd_usb),
                    u.speed.short()
                ),
            );
        } else if slow
            && u.product.as_ref().is_some_and(|p| {
                let l = p.to_lowercase();
                l.contains("usb 3")
                    || l.contains("usb3")
                    || l.contains("3.0")
                    || l.contains("3.1")
                    || l.contains("3.2")
            })
        {
            add(
                5,
                format!("Its name says USB 3, but it runs at {}", u.speed.short()),
            );
        }
        if let Some(c) = &u.config {
            if matches!(u.speed, super::usb::Speed::Low)
                && c.interfaces
                    .iter()
                    .any(|i| i.endpoints.iter().any(|e| e.attributes & 3 == 2))
            {
                add(
                    10,
                    "Low-speed device with bulk endpoints (the USB spec does not allow it)".into(),
                );
            }
            // Power: bus power past what a port gives, or a keyboard/mouse asking for a lot.
            let bus_powered = c.attributes & 0x40 == 0;
            let port_max = if u.device.bcd_usb >= 0x0300 { 900 } else { 500 };
            if bus_powered && c.max_power_ma > port_max {
                add(
                    10,
                    format!(
                        "Asks for {} mA of bus power; a port gives at most {port_max} mA",
                        c.max_power_ma
                    ),
                );
            } else if (kb || mouse) && !disk && !net && c.max_power_ma > 100 {
                add(
                    3,
                    format!(
                        "A keyboard or mouse that asks for {} mA (most need 100 mA or less)",
                        c.max_power_ma
                    ),
                );
            }
            // A "mouse" whose report descriptor makes it a keyboard.
            for i in c
                .interfaces
                .iter()
                .filter(|i| i.class == 0x03 && i.protocol == 2)
            {
                if i.report_descriptor.as_deref().is_some_and(hid_keyboard) {
                    add(
                        30,
                        format!(
                            "Interface {} says it is a mouse, but its report descriptor makes it a keyboard",
                            i.number
                        ),
                    );
                }
            }
        }
        if u.device.num_configs > 1 {
            add(
                10,
                format!(
                    "Has {} configurations: it can switch what it is without being unplugged",
                    u.device.num_configs
                ),
            );
        }
        // Platform capabilities in its BOS descriptor.
        const WEBUSB: [u8; 16] = [
            0x38, 0xB6, 0x08, 0x34, 0xA9, 0x09, 0xA0, 0x47, 0x8B, 0xFD, 0xA0, 0x76, 0x88, 0x15,
            0xB6, 0x65,
        ];
        const MSOS20: [u8; 16] = [
            0xDF, 0x60, 0xDD, 0xD8, 0x89, 0x45, 0xC7, 0x4C, 0x9C, 0xD2, 0x65, 0x9D, 0x9E, 0x64,
            0x8A, 0x9F,
        ];
        let has_uuid = |id: &[u8; 16]| u.bos.iter().any(|b| b.raw.windows(16).any(|w| w == id));
        if has_uuid(&WEBUSB) {
            add(
                10,
                "Advertises a WebUSB landing page: Chrome and Edge offer to open a website for it"
                    .into(),
            );
        }
        if has_uuid(&MSOS20)
            || u.strings
                .iter()
                .any(|(i, s)| *i == 0xEE && s.starts_with("MSFT"))
        {
            add(5, "Carries Microsoft OS descriptors: asks Windows to choose its driver and set registry values for it".into());
        }
        if let Some(sn) = &u.serial {
            if default_serial(sn) {
                add(
                    5,
                    format!("Its serial number \"{sn}\" is a default that many units share"),
                );
            }
        }
    }
    research_checks(r, kb, mouse, disk, &mut add);

    // What its ID is registered as against what it presents (keyboards have their own rule).
    if let Some(name) = r
        .vid
        .zip(r.pid)
        .and_then(|(v, p)| super::ids::registered_product(v, p))
    {
        let named = super::kind::kinds_named(name);
        let multi = [
            "receiver",
            "combo",
            "composite",
            "dock",
            "hub",
            "kvm",
            "multi",
            "hid",
        ]
        .iter()
        .any(|w| name.to_lowercase().contains(w));
        if !named.is_empty() && !multi {
            let presented: Vec<&str> = [
                (disk, K::Storage, "storage"),
                (net, K::Ethernet, "a network adapter"),
                (serial, K::Serial, "a serial port"),
            ]
            .iter()
            .filter(|(on, k, _)| {
                *on && !named.contains(k) && !(*k == K::Ethernet && named.contains(&K::WiFi))
            })
            .map(|(.., l)| *l)
            .collect();
            if !presented.is_empty() {
                add(
                    15,
                    format!(
                        "Its ID is registered as \"{name}\", but it presents {}",
                        presented.join(" and ")
                    ),
                );
            }
        }
    }

    // Who it claims to be.
    if let Some(a) = r.attack_match {
        add(
            a.weight,
            format!("VID:PID {} matches {}", r.vid_pid(), a.name),
        );
    }
    if let Some(u) = &r.usb {
        if let Some(c) = &u.config {
            if !c.anomalies.is_empty() {
                add(
                    (10 * c.anomalies.len() as i32).min(30),
                    format!("Malformed descriptors: {}", c.anomalies.join("; ")),
                );
            }
        }
        if kb
            && matches!(
                u.speed,
                super::usb::Speed::High | super::usb::Speed::Super | super::usb::Speed::SuperPlus
            )
        {
            add(
                8,
                format!(
                    "Keyboard on a {} device: real keyboards are low/full speed; gadgets and dev boards are not",
                    u.speed.short()
                ),
            );
        }
        if kb && generic(&u.manufacturer) && generic(&u.product) {
            add(
                10,
                "Keyboard with no or generic manufacturer/product strings".into(),
            );
        }
        if disk && !kb && (generic(&u.manufacturer) || generic(&u.product)) {
            add(
                5,
                "Generic controller strings (cheap or relabelled flash controller)".into(),
            );
        }
        if disk && u.serial.is_none() {
            add(3, "No serial number: Windows cannot tell this stick apart from another of the same model".into());
        }
        if u.device.class == 0xEF && kb {
            add(
                5,
                "Miscellaneous/IAD device class with a keyboard function".into(),
            );
        }
    }
    for h in r.hid.iter().filter(|h| h.is_keyboard()) {
        if !h.has_led_output {
            add(
                15,
                "Keyboard has no LED output report (Caps/Num Lock): common in injection firmware"
                    .into(),
            );
            break;
        }
    }

    // What it did.
    if b.is_new && kb {
        add(15, "Keyboard not present when the shield was armed".into());
    }
    if b.keys_while_held > 0 {
        add(
            40,
            format!("Sent {} key events while it was held", b.keys_while_held),
        );
    }
    if b.typing_burst {
        let ms = b
            .burst_avg_ms
            .map(|m| format!(" ({m} ms between keys)"))
            .unwrap_or_default();
        add(50, format!("Typed faster than a human can{ms}"));
    }

    // Identity claims that contradict the VID's registered owner. Brands in the curated list
    // make their own devices, so a mismatch there counts; elsewhere many devices ship with
    // their chip maker's ID, so it is only shown.
    if let (Some(vid), Some(claim)) = (r.vid, r.claimed_manufacturer.as_deref()) {
        if let Some(owner) = super::ids::vendor_name(vid) {
            if !claims_match(owner, claim) {
                add(
                    10,
                    format!(
                        "Claims to be made by \"{claim}\" but its vendor ID belongs to {owner}"
                    ),
                );
            }
        } else if let Some(owner) = super::ids::registered_vendor(vid) {
            if !claims_match(owner, claim) {
                add(
                    0,
                    format!(
                        "Says it is made by \"{claim}\"; its vendor ID is registered to {owner} (often the chip maker)"
                    ),
                );
            }
        }
    }
    if let Some(who) = r.vid.and_then(super::ids::unallocated_vendor) {
        add(
            30,
            format!(
                "Vendor ID {:04X} was never allocated by the USB-IF: it is {who}",
                r.vid.unwrap_or(0)
            ),
        );
    } else if let Some(vid) = r.vid {
        if super::ids::registered_vendor(vid).is_none() && super::ids::vendor_name(vid).is_none() {
            add(
                if kb { 10 } else { 5 },
                format!(
                    "Vendor ID {vid:04X} is not in the USB ID list: nobody registered it publicly"
                ),
            );
        }
    }
    // A keyboard using an ID registered for a storage, camera or audio product: borrowed IDs
    // are how injection tools blend in.
    if kb {
        if let Some(name) = r
            .vid
            .zip(r.pid)
            .and_then(|(v, p)| super::ids::registered_product(v, p))
        {
            if borrowed_id(name) {
                add(
                    15,
                    format!("Presents a keyboard, but its ID is registered as \"{name}\""),
                );
            }
        }
    }
    if r.driverless && r.present {
        add(
            0,
            "No driver loaded yet: what it would become is read from its descriptors".into(),
        );
    }
    if r.error.is_some() {
        add(
            60,
            "Its descriptor data crashed the parser: treated as hostile".into(),
        );
    }

    let score: i32 = reasons.iter().map(|r| r.weight).sum();
    let level = if r.error.is_some() {
        Level::Danger
    } else if !r.present && r.usb.is_none() && r.nodes.is_empty() {
        Level::Unknown
    } else if score >= 60 {
        Level::Danger
    } else if score >= 25 {
        Level::Caution
    } else {
        Level::Clean
    };
    reasons.sort_by(|a, b| b.weight.cmp(&a.weight));

    let summary = if level == Level::Unknown {
        "Not enough information yet.".to_string()
    } else if disk && !kb && !mouse && !net && !serial && !cd {
        "Mass storage only. No keyboard, mouse, network or serial interface: it cannot type. Files on it can still be malicious.".into()
    } else if kb && (disk || net || serial || r.attack_match.is_some()) {
        "Behaves like a keystroke-injection tool. Keep it unplugged.".into()
    } else if unexplained {
        "Unidentified: nothing it gives says what it does. Keep it held until you know what it is."
            .into()
    } else if is(K::Cellular) {
        "A mobile broadband modem: it can give this PC a route around your network. Unplug unless you expected one.".into()
    } else if wifi {
        "A Wi-Fi adapter: it can connect this PC to networks you don't control. Unplug unless you expected one.".into()
    } else if net {
        "Adds a network adapter. Unplug unless you expected one.".into()
    } else if macro_mouse {
        "A mouse with programmable keys, or an implant imitating one. It can type. Trust it only if you know where it came from.".into()
    } else if kb {
        "A keyboard. Make sure it is one you just plugged in on purpose.".into()
    } else if level == Level::Clean && is(K::Handset) && !clues.iter().any(|c| c.kind.acts()) {
        "A phone or tablet. Nothing that can type or reroute traffic in this mode.".into()
    } else if level == Level::Clean && !clues.iter().any(|c| c.kind.acts()) {
        "Nothing that can type, click or reroute traffic.".into()
    } else {
        "Review the reasons below before trusting it.".into()
    };
    Risk {
        level,
        score,
        reasons,
        summary,
    }
}

/// What a finding means, for the rows that open up (matched on how each finding begins).
pub fn more_about(text: &str) -> Option<&'static str> {
    const MORE: &[(&str, &str)] = &[
        (
            "Claims to be made by",
            "The manufacturer string is just text the device sends; the vendor ID is registered to a company. They disagree: either a chip maker's ID on a rebranded product, or a device pretending to be a brand you trust.",
        ),
        (
            "Says it is made by",
            "The vendor ID belongs to the chip maker, which many real products ship with. Shown so you can judge the claim yourself.",
        ),
        (
            "Vendor ID",
            "Every legitimate vendor ID is assigned by the USB-IF and listed publicly. One nobody registered is common on clones, dev boards and attack tools.",
        ),
        (
            "Presents a keyboard, but its ID",
            "The ID is registered for a product that has no reason to type. Injection tools borrow IDs of harmless products to blend in.",
        ),
        (
            "VID:PID",
            "This exact ID belongs to boards and tools known to be used for keystroke injection or serial access.",
        ),
        (
            "Keyboard has no LED",
            "Real keyboards accept Caps/Num/Scroll Lock LED reports; most injection firmware doesn't declare them.",
        ),
        (
            "Keyboard on a",
            "Keyboards run at low or full speed. High speed suggests a microcontroller board or a gadget pretending to be a keyboard.",
        ),
        (
            "Keyboard with no or generic",
            "Real keyboards name their maker and model; injection firmware often leaves the defaults.",
        ),
        (
            "Keyboard and mass storage",
            "A stick that is also a keyboard can type a command that runs a file from itself: the classic BadUSB.",
        ),
        (
            "Keyboard plus a serial port",
            "Typical of programmable boards (Arduino, Pico, Flipper): they can type and be reprogrammed.",
        ),
        (
            "Keyboard plus a network adapter",
            "It can type a command and route your traffic through itself.",
        ),
        (
            "Presents a keyboard",
            "Anything that is a keyboard can open a Run box and type a command, faster than you can react.",
        ),
        (
            "Mouse with programmable keys",
            "Gaming mice expose macro keys as a keyboard; implants hidden in mice use the same trick.",
        ),
        (
            "Presents a mouse",
            "A mouse can click through prompts. The keyboard shield can't block pointer input.",
        ),
        (
            "USB network adapter",
            "A new network adapter can become this PC's preferred route and DNS server and see or change its traffic (PoisonTap, LAN Turtle).",
        ),
        (
            "Wi-Fi adapter",
            "A Wi-Fi adapter can connect this PC to networks you don't control, host a hotspot, bridge to an attacker's access point, or capture and inject frames in monitor mode.",
        ),
        (
            "Serial port",
            "A serial interface usually means a microcontroller, modem or debug port; it can be reprogrammed or used to talk to firmware.",
        ),
        (
            "Emulated CD-ROM",
            "A fake CD drive is an old trick to put a launcher in front of you that looks like setup software.",
        ),
        (
            "Firmware update (DFU)",
            "Its firmware can be replaced over USB: what it is today says little about what it will be.",
        ),
        (
            "Vendor-specific function",
            "Its purpose isn't described by any standard class: only its own driver knows what it does.",
        ),
        (
            "Malformed descriptors",
            "Descriptors that break the USB rules are a sign of hand-made firmware or an attempt to confuse drivers.",
        ),
        (
            "Typed",
            "A capture shows exactly what the device sends; nothing reached Windows.",
        ),
        (
            "Pressed",
            "These shortcuts open a Run box, a terminal or an elevated prompt: the first step of most keystroke-injection payloads.",
        ),
        (
            "Microsoft Defender found",
            "Defender scanned copies of its files in a throwaway folder; see Files for which ones.",
        ),
        (
            "Files on it look like a USB worm",
            "USB worms hide your files and leave a shortcut or a program named like a document that runs the payload.",
        ),
        (
            "It tried to take over",
            "Routes, WPAD or router adverts from a USB device redirect this PC's traffic through it.",
        ),
        (
            "Came back as a different device",
            "Devices that unplug themselves and return with another ID (a keyboard after a storage stick, say) are switching roles under firmware control.",
        ),
        (
            "Its serial number was just seen",
            "A serial number is meant to be unique to one unit; the same one under another ID is the same hardware pretending to be something else.",
        ),
        (
            "Fake capacity",
            "Counterfeit drives report a bigger size than their flash holds; files written past the real size come back empty or corrupt.",
        ),
        (
            "A partition claims more space",
            "The partition table describes space the disk doesn't have: counterfeit firmware, or a table edited to hide data.",
        ),
        (
            "Brands disagree",
            "The USB chip and the disk inside are labelled by different brands: a relabelled or counterfeit drive.",
        ),
        (
            "Unidentified",
            "Only its own vendor's driver knows what it does. Wi-Fi, network and radio chips, debug probes and many attack tools look like this.",
        ),
        (
            "Mobile broadband modem",
            "A modem gives this PC an internet connection that skips your network, firewall and proxy.",
        ),
        (
            "Bluetooth adapter",
            "A new Bluetooth radio lets nearby devices pair with this PC, including keyboards that can type.",
        ),
        (
            "Radio tool",
            "Software-defined radios and RFID/sub-GHz tools capture and replay signals: car keys, badges, remotes.",
        ),
        (
            "Debug probe",
            "A debug probe can dump and rewrite the firmware of the hardware it is wired to.",
        ),
        (
            "A phone in debug",
            "In ADB, fastboot or download mode a phone accepts commands or new firmware from this PC, and the other way round.",
        ),
        (
            "Its manufacturer string hides",
            "Invisible characters make two different names look the same, or reorder what you see.",
        ),
        (
            "Its product string hides",
            "Invisible characters make two different names look the same, or reorder what you see.",
        ),
        (
            "Its serial number string hides",
            "Invisible characters make two different names look the same, or reorder what you see.",
        ),
        (
            "Its interface name string hides",
            "Invisible characters make two different names look the same, or reorder what you see.",
        ),
        (
            "Its product \"",
            "Letters from another alphabet that look Latin make a fake name read like a real brand.",
        ),
        (
            "Its manufacturer \"",
            "Letters from another alphabet that look Latin make a fake name read like a real brand.",
        ),
        (
            "Says it is USB",
            "A USB 3 device on any port runs at least at USB 2 high speed; dropping to USB 1 speeds points at different hardware than claimed.",
        ),
        (
            "Its name says USB 3",
            "Cheap or counterfeit hardware often claims USB 3 in its name.",
        ),
        (
            "Low-speed device with bulk",
            "Low-speed devices can't use bulk endpoints; hand-made firmware ignores rules like this.",
        ),
        (
            "Asks for",
            "No port supplies that much bus power: the descriptors are wrong, or made up.",
        ),
        (
            "A keyboard or mouse that asks",
            "Plain keyboards and mice need little power; a microcontroller board posing as one often asks for the default 500 mA.",
        ),
        (
            "Interface",
            "The interface protocol is just a label; the report descriptor decides what Windows creates. A mouse label over a keyboard is camouflage.",
        ),
        (
            "Has ",
            "Switching configurations lets a device change what it is (storage to keyboard, say) after you looked at it.",
        ),
        (
            "Advertises a WebUSB",
            "The browser shows a notification inviting you to open the device's website, which can then talk to it.",
        ),
        (
            "Carries Microsoft OS",
            "These descriptors let a device pick its own Windows driver (often WinUSB) without an installer.",
        ),
        (
            "Its serial number \"",
            "Default serials are left by cheap firmware and dev boards; Windows can't tell these units apart.",
        ),
        (
            "Its ID is registered as",
            "The ID belongs to a product of another kind: IDs get borrowed to look familiar.",
        ),
        (
            "Its descriptors changed",
            "Real firmware serves the same descriptors every time; a device that changes them is reacting to who asks (Read It Twice, WOOT 2012).",
        ),
        (
            "A string its descriptors never mention",
            "Firmware frameworks leave unused strings behind; spoofed identities usually change only the three that are shown.",
        ),
        (
            "Holds ",
            "Strings no descriptor points to are leftovers of the firmware it really runs.",
        ),
        (
            "Its names change with the language",
            "A device that names itself differently per language can show each host a different identity.",
        ),
        (
            "It reacted to the lock-key lights",
            "Payloads wait for Caps Lock to change (DuckyScript WAIT_FOR_CAPS) or use the lights to detect the OS and smuggle data out; a real keyboard never types because a light changed.",
        ),
        (
            "Probed the lock keys",
            "Toggling Caps or Num Lock right after plugging in is how injection payloads learn which OS they are on.",
        ),
        (
            "Its disk served different data",
            "A stick that answers a scanner with clean data and something else later defeats any scan (TOCTOU).",
        ),
        (
            "Answered name lookups",
            "Answering LLMNR or NetBIOS for names that don't exist is Responder-style poisoning, used to steal password hashes.",
        ),
        (
            "Its DNS answers for any name",
            "A DNS server that resolves every name sends all traffic to itself (PoisonTap).",
        ),
        (
            "A computer behind its network adapter",
            "A USB network adapter is a dumb bridge; open SSH or web ports mean a small Linux computer (LAN Turtle, Bash Bunny, WiFi Pineapple on 1471).",
        ),
        (
            "It scanned this PC",
            "Probing SMB, RPC or RDP ports, or sweeping addresses, is reconnaissance.",
        ),
        (
            "Typed with a machine's rhythm",
            "People hold keys for different times and pause unevenly; injectors release on the next report and keep a constant pace, even when slowed down.",
        ),
        (
            "Pressed Shift in the same instant",
            "A person presses Shift tens of milliseconds before the key; injection libraries send both in one report.",
        ),
        (
            "Started typing",
            "Nobody types before a keyboard has finished connecting; injectors start within milliseconds.",
        ),
        (
            "Typed a payload",
            "What it typed matches the families of public keystroke-injection payloads (hidden PowerShell, download-and-run, Defender tampering, credential theft, exfiltration, covering tracks).",
        ),
        (
            "Handed out",
            "Known implants (Bash Bunny, WiFi Pineapple, P4wnP1) hand out these networks by default.",
        ),
        (
            "Its disk answers as Linux",
            "A real flash controller names its maker; Linux's gadget driver answers with its own default name.",
        ),
        (
            "Its ID ",
            "Default IDs of programmable boards and injection tools; changeable, but often left as shipped.",
        ),
        (
            "Runs Linux's USB gadget stack",
            "Linux gadgets fill in their manufacturer and interface names by default; real products replace them.",
        ),
        (
            "Firmware fingerprint",
            "Injection frameworks and maker libraries leave recognisable strings and serials behind.",
        ),
        (
            "Matches the Flipper Zero",
            "The Flipper's BadUSB app borrows a Logitech ID but keeps its own descriptor shape.",
        ),
        (
            "A self-powered keyboard",
            "Keyboards take their power from the port; a microcontroller board's default descriptor often says otherwise.",
        ),
        (
            "A keyboard that can't wake",
            "Keyboards are expected to wake the PC; some injection cables can't be configured to.",
        ),
        (
            "Endpoint 0 size",
            "The USB spec fixes endpoint 0's size per speed; other values come from hand-written firmware.",
        ),
        (
            "HID interface",
            "HID uses interrupt endpoints; bulk endpoints on it carry something else.",
        ),
        (
            "Low-speed interrupt",
            "Low-speed endpoints may not be polled faster than every 10 ms.",
        ),
        (
            "An interface association",
            "Interface associations tell Windows how to group and name functions; a wrong class mislabels one.",
        ),
        (
            "Vendor ID",
            "Every legitimate vendor ID is assigned by the USB-IF; some tools use IDs that never were.",
        ),
    ];
    MORE.iter()
        .find(|(k, _)| text.starts_with(k))
        .map(|(_, v)| *v)
}

/// What a capture or the sandbox saw it do: facts its descriptors can't give, and that weigh
/// more than anything they say.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    pub keys: u32,
    /// Characters typed as Alt+numpad codes.
    pub alt_codes: u32,
    /// Shortcuts that open a Run box, a terminal or an elevated prompt.
    pub launchers: Vec<String>,
    pub keys_incomplete: bool,
    pub defender_hits: usize,
    /// A program posing as a document, a payload hidden in a stream or metafile, a shortcut
    /// over hidden files.
    pub worm_files: bool,
    pub odd_files: bool,
    pub listing_incomplete: bool,
    pub net_hijack: bool,
    pub net_services: bool,
    /// What left the same port seconds before it came, as something else.
    pub replugged_from: Option<String>,
    /// Another device (other ID) that had its serial number.
    pub serial_twin: Option<String>,
    /// "its name says 64 GB, the disk holds 7.75 GB".
    pub fake_capacity: Option<String>,
    /// A partition runs past the end of the disk.
    pub past_end: bool,
    /// "its USB strings say SanDisk, its disk says Kingston".
    pub brand_mismatch: Option<String>,
    /// What a typed payload does: "hidden PowerShell", "download and run"...
    pub payload: Vec<String>,
    /// The DHCP network of a known implant it handed out.
    pub implant_net: Option<String>,
    /// Its disk answers as Linux's file-storage gadget.
    pub gadget_disk: bool,
    /// Active probes during the capture (each holds what was found).
    pub desc_changed: Option<String>,
    pub hidden_strings: Vec<String>,
    pub langs: Option<String>,
    pub led_reacted: Option<String>,
    pub locks_probed: Option<String>,
    pub read_twice: Option<String>,
    pub name_poisoning: Option<String>,
    pub wildcard_dns: Option<String>,
    pub open_ports: Option<String>,
    pub host_scan: Option<String>,
    /// From its keystroke timing: "every key held 8 ms", "flight times vary by 3%".
    pub machine_rhythm: Option<String>,
    pub shift_together: Option<u32>,
    pub first_key_ms: Option<u32>,
}

/// `base` (from the descriptors) with what was seen laid over it; recomputed as it happens.
pub fn with_seen(base: &Risk, s: &Seen) -> Risk {
    let mut reasons = base.reasons.clone();
    let mut add = |w: i32, t: String| reasons.push(Reason { weight: w, text: t });
    if s.keys > 0 {
        add(
            45,
            format!(
                "Typed {} keys while captured: it is a keyboard, whatever else it claims",
                s.keys
            ),
        );
    }
    if s.alt_codes > 0 {
        add(
            40,
            format!(
                "Typed {} characters as Alt+numpad codes: spells out a payload whatever the keyboard layout",
                s.alt_codes
            ),
        );
    }
    if !s.launchers.is_empty() {
        add(
            35,
            format!(
                "Pressed {}: opens a Run box, a terminal or an elevated prompt",
                s.launchers.join(", ")
            ),
        );
    }
    if s.keys_incomplete {
        add(
            10,
            "Some of its keystrokes may be missing from the capture".into(),
        );
    }
    if s.defender_hits > 0 {
        add(
            60,
            format!(
                "Microsoft Defender found {} threat(s) on it",
                s.defender_hits
            ),
        );
    }
    if s.worm_files {
        add(
            40,
            "Files on it look like a USB worm's: a program posing as a document, a hidden payload, or a shortcut over hidden files".into(),
        );
    } else if s.odd_files {
        add(10, "Some of its files are flagged (see Files)".into());
    }
    if let Some(p) = &s.replugged_from {
        add(
            30,
            format!(
                "Came back as a different device seconds after {p} left the same port: BadUSB tools switch identities this way"
            ),
        );
    }
    if let Some(t) = &s.serial_twin {
        add(
            15,
            format!("Its serial number was just seen on {t}: one device changing its ID"),
        );
    }
    if let Some(f) = &s.fake_capacity {
        add(
            20,
            format!("Fake capacity: {f}; writes past the real size are lost"),
        );
    }
    if s.past_end {
        add(
            15,
            "A partition claims more space than the disk has (fake-capacity firmware or a tampered table)".into(),
        );
    }
    if let Some(b) = &s.brand_mismatch {
        add(15, format!("Brands disagree: {b}"));
    }
    if !s.payload.is_empty() {
        add(40, format!("Typed a payload: {}", s.payload.join(", ")));
    }
    if let Some(n) = &s.implant_net {
        add(35, format!("Handed out {n}"));
    }
    if let Some(d) = &s.desc_changed {
        add(
            35,
            format!("Its descriptors changed between two reads: {d}"),
        );
    }
    const TOOL_WORDS: [&str; 13] = [
        "hak5",
        "bunny",
        "ducky",
        "o.mg",
        "omg",
        "mame82",
        "p4wnp1",
        "payload",
        "inject",
        "badusb",
        "flipper",
        "circuitpython",
        "tinyusb",
    ];
    if let Some(h) = s.hidden_strings.iter().find(|h| {
        let l = h.to_lowercase();
        TOOL_WORDS.iter().any(|w| l.contains(w)) || (l.contains("linux ") && l.contains(" with "))
    }) {
        add(
            30,
            format!("A string its descriptors never mention gives it away: {h}"),
        );
    } else if !s.hidden_strings.is_empty() {
        add(
            5,
            format!(
                "Holds {} string(s) its descriptors never mention",
                s.hidden_strings.len()
            ),
        );
    }
    if let Some(l) = &s.langs {
        add(
            15,
            format!("Its names change with the language asked for: {l}"),
        );
    }
    if let Some(l) = &s.led_reacted {
        add(30, format!("It reacted to the lock-key lights: {l}"));
    }
    if let Some(l) = &s.locks_probed {
        add(20, format!("Probed the lock keys: {l}"));
    }
    if let Some(t) = &s.read_twice {
        add(
            40,
            format!("Its disk served different data the second time: {t}"),
        );
    }
    if let Some(n) = &s.name_poisoning {
        add(
            40,
            format!("Answered name lookups for a name that doesn't exist: {n}"),
        );
    }
    if let Some(d) = &s.wildcard_dns {
        add(25, format!("Its DNS answers for any name: {d}"));
    }
    if let Some(p) = &s.open_ports {
        add(
            if p.contains("1471") { 35 } else { 15 },
            format!("A computer behind its network adapter: open ports {p}"),
        );
    }
    if let Some(sc) = &s.host_scan {
        add(30, format!("It scanned this PC: {sc}"));
    }
    if let Some(r) = &s.machine_rhythm {
        add(25, format!("Typed with a machine's rhythm: {r}"));
    }
    if let Some(p) = s.shift_together.filter(|p| *p >= 90) {
        add(
            15,
            format!("Pressed Shift in the same instant as the key {p}% of the time"),
        );
    }
    if let Some(ms) = s.first_key_ms {
        let w = if ms < 100 {
            25
        } else if ms < 500 {
            15
        } else if ms < 2000 {
            5
        } else {
            0
        };
        if w > 0 {
            add(
                w,
                format!("Started typing {ms} ms after the capture connected it"),
            );
        }
    }
    if s.gadget_disk {
        add(
            25,
            "Its disk answers as Linux's \"File-Stor Gadget\": a computer posing as a flash drive"
                .into(),
        );
    }
    if s.listing_incomplete {
        add(5, "Its file listing is incomplete".into());
    }
    if s.net_hijack {
        add(
            60,
            "It tried to take over this PC's traffic: routes, WPAD or router adverts".into(),
        );
    } else if s.net_services {
        add(20, "It acts as a DHCP or DNS server for this PC".into());
    }
    let score: i32 = reasons.iter().map(|r| r.weight).sum();
    let from_score = if score >= 60 {
        Level::Danger
    } else if score >= 25 {
        Level::Caution
    } else {
        Level::Clean
    };
    let level = base.level.max(from_score);
    reasons.sort_by(|a, b| b.weight.cmp(&a.weight));
    let summary = if s.led_reacted.is_some() || s.read_twice.is_some() || s.desc_changed.is_some() {
        "It changes what it does depending on who is looking. Keep it unplugged.".into()
    } else if s.name_poisoning.is_some() || s.host_scan.is_some() {
        "It attacks over its network adapter. Keep it unplugged.".into()
    } else if !s.payload.is_empty() {
        "It typed an attack payload while captured. Keep it unplugged.".into()
    } else if s.keys > 0 && (s.alt_codes > 0 || !s.launchers.is_empty()) {
        "It typed commands while captured: a keystroke-injection tool. Keep it unplugged.".into()
    } else if s.net_hijack {
        "It tried to take over network traffic. Keep it unplugged.".into()
    } else if s.defender_hits > 0 || s.worm_files {
        "Its files look malicious. Don't open them on this PC.".into()
    } else if s.keys > 0 {
        "It typed while captured. Make sure that was you.".into()
    } else if level != base.level {
        "Review the reasons below before trusting it.".into()
    } else {
        base.summary.clone()
    };
    Risk {
        level,
        score,
        reasons,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::usb::Config;

    #[test]
    fn strings_serials_and_report_descriptors_are_read() {
        assert!(mixed_script("Logit\u{0435}ch"), "a Cyrillic e");
        assert!(!mixed_script("Logitech Gaming"));
        assert!(
            !mixed_script(
                "\u{041A}\u{043B}\u{0430}\u{0432}\u{0438}\u{0430}\u{0442}\u{0443}\u{0440}\u{0430}"
            ),
            "all Cyrillic is fine"
        );
        assert!(hides_chars("Kingston\u{200B}"));
        assert!(hides_chars("abc\u{202E}gpj.exe"));
        assert!(!hides_chars("SanDisk Ultra"));
        assert!(default_serial("000000000001"));
        assert!(default_serial("123456789"));
        assert!(default_serial("AAAAAAAA"));
        assert!(!default_serial("4C530001230918117531"));
        // Boot keyboard: Usage Page (Generic Desktop), Usage (Keyboard), Collection (App).
        assert!(hid_keyboard(&[0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0xC0]));
        // A mouse: Usage (Mouse).
        assert!(!hid_keyboard(&[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xC0]));
        // Push, a vendor page, Pop back to Keyboard/Keypad keys.
        assert!(hid_keyboard(&[
            0x05, 0x07, 0xA4, 0x06, 0x00, 0xFF, 0xB4, 0x19, 0x00, 0xC0
        ]));
        // A 4-byte usage on the Keyboard page inside a vendor page.
        assert!(hid_keyboard(&[
            0x06, 0x00, 0xFF, 0x0B, 0x04, 0x00, 0x07, 0x00, 0xC0
        ]));
        // Keys from the Keyboard page inside a vendor collection still type.
        assert!(hid_keyboard(&[
            0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0xC0
        ]));
    }

    #[test]
    fn hid_descriptors_are_scanned_item_by_item() {
        // The HID spec's boot keyboard (Appendix B.1): a keyboard with LEDs, nothing broken.
        let boot: [u8; 63] = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00,
            0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01,
            0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, 0x95, 0x01,
            0x75, 0x03, 0x91, 0x01, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07,
            0x19, 0x00, 0x29, 0x65, 0x81, 0x00, 0xC0,
        ];
        let h = hid_scan(&boot);
        assert!(
            h.keyboard && h.led && h.abuse.is_none() && !h.keys_elsewhere,
            "{h:?}"
        );
        // Keys in a vendor collection.
        let v = hid_scan(&[
            0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81,
            0x00, 0xC0,
        ]);
        assert!(v.keys_elsewhere && !v.keyboard);
        // App launch from a consumer collection.
        let c = hid_scan(&[
            0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01, 0x0A, 0x96, 0x01, 0x81, 0x00, 0xC0,
        ]);
        assert!(c.app_launch);
        // Broken: End Collection with nothing open; report ID 0.
        assert!(hid_scan(&[0xC0]).abuse.is_some());
        assert!(hid_scan(&[0x85, 0x00]).abuse.is_some());
    }

    #[test]
    fn what_was_seen_raises_the_verdict() {
        let clean = Risk {
            level: Level::Clean,
            score: 0,
            reasons: Vec::new(),
            summary: "Nothing that can type, click or reroute traffic.".into(),
        };
        assert_eq!(with_seen(&clean, &Seen::default()), clean);
        let typed = with_seen(
            &clean,
            &Seen {
                keys: 1236,
                alt_codes: 300,
                ..Default::default()
            },
        );
        assert_eq!(typed.level, Level::Danger);
        assert!(typed.summary.contains("keystroke-injection"));
        let caution = with_seen(
            &clean,
            &Seen {
                keys: 3,
                ..Default::default()
            },
        );
        assert_eq!(caution.level, Level::Caution);
        let danger = Risk {
            level: Level::Danger,
            ..clean.clone()
        };
        assert_eq!(
            with_seen(&danger, &Seen::default()).level,
            Level::Danger,
            "never lowered"
        );
    }

    fn config(ifaces: &[(u8, u8, u8)]) -> Config {
        let total = 9 + 9 * ifaces.len();
        let mut b = vec![9, 2, total as u8, 0, ifaces.len() as u8, 1, 0, 0x80, 50];
        for (n, (c, s, p)) in ifaces.iter().enumerate() {
            b.extend_from_slice(&[9, 4, n as u8, 0, 0, *c, *s, *p, 0]);
        }
        Config::parse(&b, false).unwrap()
    }

    #[test]
    fn dfu_interfaces_are_found() {
        assert!(has_dfu(&config(&[(0x03, 1, 1), (0xFE, 0x01, 0x01)])));
        assert!(has_dfu(&config(&[(0xFE, 0x01, 0x02)])));
        assert!(
            !has_dfu(&config(&[(0xFE, 0x02, 0x00)])),
            "IrDA bridge, not DFU"
        );
        assert!(!has_dfu(&config(&[(0x07, 0x01, 0x02), (0x08, 0x06, 0x50)])));
    }

    #[test]
    fn borrowed_ids() {
        use super::borrowed_id;
        assert!(borrowed_id("Flash Drive"));
        assert!(borrowed_id("USB2.0 HD UVC WebCam"));
        assert!(borrowed_id("CH340 serial converter"));
        assert!(!borrowed_id("Unifying Receiver"));
        assert!(!borrowed_id("Logitech Keyboard + Mice"));
        assert!(!borrowed_id("G502 SE HERO Gaming Mouse"));
        assert!(!borrowed_id("Keyboard Hub"), "a keyboard's own hub is fine");
    }
}

#[cfg(test)]
mod hw_tests {
    /// Hardware check: what the USB-ID rules say about the devices plugged in now.
    #[test]
    #[ignore]
    fn usb_id_findings_on_present_devices() {
        for id in crate::device::cfg::present_device_ids() {
            let u = id.to_uppercase();
            if !u.starts_with("USB\\VID_") || u.contains("&MI_") {
                continue;
            }
            let r = crate::device::inspect(&id, &super::Behaviour::default());
            println!("{id}  [{}]  {}", r.vendor_label, r.title);
            for x in &r.risk.reasons {
                println!("    {:+} {}", x.weight, x.text);
            }
        }
    }
}
