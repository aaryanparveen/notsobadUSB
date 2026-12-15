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
    let kb = r.has(IfaceClass::Keyboard)
        || (declared(&|c, _, _| c == 0x03) && (!hid_read || r.hid.iter().any(|h| h.is_keyboard())));
    let mouse = r.has(IfaceClass::Mouse) || declared(&|c, _, p| c == 0x03 && p == 2);
    if r.driverless && declared(&|c, _, _| c == 0xFF) {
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
    // Wi-Fi and Ethernet adapters mostly use vendor-specific descriptors; their names give
    // them away (the product string, or what the ID is registered as).
    let named = |pat: &[&str]| {
        let mut names: Vec<String> = Vec::new();
        if let Some(u) = &r.usb {
            names.extend(u.product.iter().cloned());
        }
        if let Some(n) = r
            .vid
            .zip(r.pid)
            .and_then(|(v, p)| super::ids::registered_product(v, p))
        {
            names.push(n.to_string());
        }
        names.push(r.title.clone());
        names.iter().any(|n| {
            let l = n.to_lowercase();
            pat.iter().any(|w| l.contains(w))
        })
    };
    let wifi = named(&[
        "802.11",
        "wlan",
        "wireless lan",
        "wi-fi",
        "wifi",
        "wireless adapter",
        "wireless network",
        "wireless usb adapter",
    ]);
    let net = net
        || wifi
        || named(&[
            "ethernet",
            "gigabit",
            "lan adapter",
            "network adapter",
            "nic",
        ]);
    let serial =
        r.has(IfaceClass::SerialPort) || declared(&|c, s, p| c == 0x02 && s == 0x02 && p != 0xFF);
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
    if let Some(vid) = r.vid {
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
    } else if wifi {
        "A Wi-Fi adapter: it can connect this PC to networks you don't control. Unplug unless you expected one.".into()
    } else if net {
        "Adds a network adapter. Unplug unless you expected one.".into()
    } else if macro_mouse {
        "A mouse with programmable keys, or an implant imitating one. It can type. Trust it only if you know where it came from.".into()
    } else if kb {
        "A keyboard. Make sure it is one you just plugged in on purpose.".into()
    } else if level == Level::Clean {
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
    const MORE: [(&str, &str); 26] = [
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
    let summary = if s.keys > 0 && (s.alt_codes > 0 || !s.launchers.is_empty()) {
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
