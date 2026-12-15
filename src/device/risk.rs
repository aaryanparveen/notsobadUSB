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

    // Identity claims that contradict the VID's registered owner.
    if let (Some(owner), Some(claim)) = (
        r.vid.and_then(super::ids::vendor_name),
        r.claimed_manufacturer.as_deref(),
    ) {
        if !claims_match(owner, claim) {
            add(
                10,
                format!("Claims to be made by \"{claim}\" but its vendor ID belongs to {owner}"),
            );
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
