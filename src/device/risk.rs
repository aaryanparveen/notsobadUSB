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

#[derive(Clone, Debug)]
pub struct Reason {
    pub weight: i32,
    pub text: String,
}

#[derive(Clone, Debug, Default)]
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
    let declared = |pred: &dyn Fn(u8, u8, u8) -> bool| {
        r.driverless
            && r.usb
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
    if declared(&|c, _, _| c == 0xFF) {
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
    if net {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::usb::Config;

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
