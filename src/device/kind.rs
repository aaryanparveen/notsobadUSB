//! What a device is, from every clue it gives before a driver loads: the class codes of its
//! interfaces, known chip IDs (Wi-Fi, Ethernet and USB-serial chips, radios and debug probes
//! mostly use vendor-specific codes, which say nothing), and its names (product string and
//! what its ID is registered as). A device none of these explains is reported as unknown,
//! never as harmless.

use super::report::DeviceReport;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Keyboard,
    Mouse,
    Storage,
    Ethernet,
    WiFi,
    Bluetooth,
    Cellular,
    Serial,
    Radio,
    Debug,
    Phone,
    /// A phone or tablet in its ordinary modes (file transfer, sync).
    Handset,
    Audio,
    Video,
    Camera,
    Printer,
    SmartCard,
    Hub,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Keyboard => "keyboard",
            Kind::Mouse => "mouse",
            Kind::Storage => "storage",
            Kind::Ethernet => "Ethernet adapter",
            Kind::WiFi => "Wi-Fi adapter",
            Kind::Bluetooth => "Bluetooth adapter",
            Kind::Cellular => "mobile broadband modem",
            Kind::Serial => "serial port",
            Kind::Radio => "radio (SDR, RFID or sub-GHz)",
            Kind::Debug => "debug probe or programmer",
            Kind::Phone => "phone in debug or download mode",
            Kind::Handset => "phone or tablet",
            Kind::Audio => "audio",
            Kind::Video => "video",
            Kind::Camera => "camera or media player",
            Kind::Printer => "printer",
            Kind::SmartCard => "smart card reader",
            Kind::Hub => "hub",
        }
    }

    /// Kinds that can act on this PC (type, click, store, route traffic, open a console).
    pub fn acts(self) -> bool {
        !matches!(
            self,
            Kind::Audio
                | Kind::Video
                | Kind::Camera
                | Kind::Printer
                | Kind::SmartCard
                | Kind::Hub
                | Kind::Handset
        )
    }
}

/// One clue: the kind, and what said so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clue {
    pub kind: Kind,
    pub because: String,
}

/// Chips and tools known by their exact ID (they declare vendor-specific codes).
const CHIPS: &[(u16, u16, Kind, &str)] = &[
    // Wi-Fi: Realtek
    (0x0BDA, 0x8812, Kind::WiFi, "Realtek RTL8812AU"),
    (0x0BDA, 0x881A, Kind::WiFi, "Realtek RTL8812AU"),
    (0x0BDA, 0x8813, Kind::WiFi, "Realtek RTL8814AU"),
    (0x0BDA, 0x0811, Kind::WiFi, "Realtek RTL8811AU"),
    (0x0BDA, 0xA811, Kind::WiFi, "Realtek RTL8811AU"),
    (0x0BDA, 0x8176, Kind::WiFi, "Realtek RTL8188CUS"),
    (0x0BDA, 0x8178, Kind::WiFi, "Realtek RTL8192CU"),
    (0x0BDA, 0x8179, Kind::WiFi, "Realtek RTL8188EUS"),
    (0x0BDA, 0x818B, Kind::WiFi, "Realtek RTL8192EU"),
    (0x0BDA, 0xB812, Kind::WiFi, "Realtek RTL88x2BU"),
    (0x0BDA, 0xC811, Kind::WiFi, "Realtek RTL8811CU"),
    (0x0BDA, 0xF179, Kind::WiFi, "Realtek RTL8188FU"),
    // Wi-Fi: MediaTek / Ralink
    (0x148F, 0x7601, Kind::WiFi, "MediaTek MT7601U"),
    (0x148F, 0x761A, Kind::WiFi, "MediaTek MT7610U"),
    (0x148F, 0x2870, Kind::WiFi, "Ralink RT2870"),
    (0x148F, 0x3070, Kind::WiFi, "Ralink RT3070"),
    (0x148F, 0x5370, Kind::WiFi, "Ralink RT5370"),
    (0x148F, 0x5572, Kind::WiFi, "Ralink RT5572"),
    (0x0E8D, 0x7610, Kind::WiFi, "MediaTek MT7610U"),
    (0x0E8D, 0x7612, Kind::WiFi, "MediaTek MT7612U"),
    (0x0E8D, 0x7961, Kind::WiFi, "MediaTek MT7921AU"),
    // Wi-Fi: Atheros
    (0x0CF3, 0x9271, Kind::WiFi, "Atheros AR9271"),
    (0x0CF3, 0x7015, Kind::WiFi, "Atheros AR7010"),
    // Ethernet
    (0x0BDA, 0x8150, Kind::Ethernet, "Realtek RTL8150"),
    (0x0BDA, 0x8152, Kind::Ethernet, "Realtek RTL8152"),
    (0x0BDA, 0x8153, Kind::Ethernet, "Realtek RTL8153"),
    (0x0BDA, 0x8156, Kind::Ethernet, "Realtek RTL8156"),
    (0x0B95, 0x1780, Kind::Ethernet, "ASIX AX88178"),
    (0x0B95, 0x1790, Kind::Ethernet, "ASIX AX88179"),
    (0x0B95, 0x7720, Kind::Ethernet, "ASIX AX88772"),
    (0x0B95, 0x772A, Kind::Ethernet, "ASIX AX88772A"),
    (0x0B95, 0x772B, Kind::Ethernet, "ASIX AX88772B"),
    (0x0424, 0xEC00, Kind::Ethernet, "Microchip LAN9512/9514"),
    (0x0424, 0x7800, Kind::Ethernet, "Microchip LAN7800"),
    // USB-serial bridges
    (0x0403, 0x6001, Kind::Serial, "FTDI FT232R"),
    (0x0403, 0x6010, Kind::Serial, "FTDI FT2232"),
    (0x0403, 0x6011, Kind::Serial, "FTDI FT4232"),
    (0x0403, 0x6014, Kind::Serial, "FTDI FT232H"),
    (0x0403, 0x6015, Kind::Serial, "FTDI FT-X"),
    (0x1A86, 0x7523, Kind::Serial, "WCH CH340"),
    (0x1A86, 0x5523, Kind::Serial, "WCH CH341"),
    (0x1A86, 0x55D4, Kind::Serial, "WCH CH9102"),
    (0x10C4, 0xEA60, Kind::Serial, "Silicon Labs CP210x"),
    (0x10C4, 0xEA70, Kind::Serial, "Silicon Labs CP2105"),
    (0x10C4, 0xEA71, Kind::Serial, "Silicon Labs CP2108"),
    (0x067B, 0x2303, Kind::Serial, "Prolific PL2303"),
    (0x067B, 0x23A3, Kind::Serial, "Prolific PL2303GC"),
    // Radios
    (0x0BDA, 0x2832, Kind::Radio, "Realtek RTL2832U (SDR)"),
    (0x0BDA, 0x2838, Kind::Radio, "Realtek RTL2838 (SDR)"),
    (
        0x1D50,
        0x6089,
        Kind::Radio,
        "Great Scott Gadgets HackRF One",
    ),
    (
        0x1D50,
        0x6002,
        Kind::Radio,
        "Ubertooth One (Bluetooth sniffer)",
    ),
    (0x1D50, 0x605B, Kind::Radio, "YARD Stick One (sub-GHz)"),
    (0x9AC4, 0x4B8F, Kind::Radio, "Proxmark3 (RFID)"),
    (0x2D2D, 0x504D, Kind::Radio, "Proxmark3 (RFID)"),
    // Debug probes and programmers
    (0x0483, 0x3748, Kind::Debug, "ST-Link/V2"),
    (0x0483, 0x374B, Kind::Debug, "ST-Link/V2-1"),
    (0x0483, 0x374F, Kind::Debug, "ST-Link V3"),
    (0x0483, 0x3752, Kind::Debug, "ST-Link V2-1"),
    (0x1D50, 0x6018, Kind::Debug, "Black Magic Probe"),
    (
        0x16C0,
        0x05DC,
        Kind::Debug,
        "USBasp (or another libusb gadget)",
    ),
    (0x0D28, 0x0204, Kind::Debug, "ARM DAPLink (CMSIS-DAP)"),
    // Phones in download modes
    (
        0x05C6,
        0x9008,
        Kind::Phone,
        "Qualcomm EDL (emergency download)",
    ),
    (0x04E8, 0x685D, Kind::Phone, "Samsung download mode (Odin)"),
    (0x0E8D, 0x2000, Kind::Phone, "MediaTek preloader"),
];

/// The research table (data/chip_ids.tsv): chips and tools by exact ID, from Linux driver ID
/// tables, tool udev rules and vendor repos. Loaded once.
static TABLE: &str = include_str!("../../data/chip_ids.tsv");

/// What a row of the table is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    Chip(Kind),
    /// A programmable board, injector, implant or its bootloader.
    Tool,
}

fn table() -> &'static std::collections::HashMap<(u16, u16), Vec<(Row, &'static str)>> {
    static T: std::sync::OnceLock<std::collections::HashMap<(u16, u16), Vec<(Row, &'static str)>>> =
        std::sync::OnceLock::new();
    T.get_or_init(|| {
        let mut m: std::collections::HashMap<(u16, u16), Vec<(Row, &'static str)>> =
            std::collections::HashMap::new();
        for line in TABLE.lines().filter(|l| !l.starts_with('#')) {
            let f: Vec<&str> = line.split('\t').collect();
            let (Some(fam), Some(v), Some(p), Some(name)) =
                (f.first(), f.get(1), f.get(2), f.get(3))
            else {
                continue;
            };
            let (Ok(v), Ok(p)) = (u16::from_str_radix(v, 16), u16::from_str_radix(p, 16)) else {
                continue;
            };
            let row = match *fam {
                "wifi" => Row::Chip(Kind::WiFi),
                "ethernet" => Row::Chip(Kind::Ethernet),
                "serial" => Row::Chip(Kind::Serial),
                "sdr" => Row::Chip(Kind::Radio),
                "debug" => Row::Chip(Kind::Debug),
                "phone" => Row::Chip(Kind::Phone),
                "bluetooth" => Row::Chip(Kind::Bluetooth),
                "attack" => Row::Tool,
                _ => continue,
            };
            m.entry((v, p)).or_default().push((row, *name));
        }
        m
    })
}

/// Every row of the table for this ID.
pub fn rows(vid: u16, pid: u16) -> &'static [(Row, &'static str)] {
    table().get(&(vid, pid)).map(Vec::as_slice).unwrap_or(&[])
}

/// A programmable board, injector or implant this ID is the default of.
pub fn tool(vid: u16, pid: u16) -> Option<&'static str> {
    rows(vid, pid)
        .iter()
        .find(|(r, _)| *r == Row::Tool)
        .map(|(_, n)| *n)
}

/// A bootloader (the stage that runs before a board's program, then re-enumerates as it).
pub fn bootloader(vid: u16, pid: u16) -> Option<&'static str> {
    const MORE: [(u16, u16, &str); 2] = [
        (0x0483, 0xDF11, "STM32 DFU bootloader"),
        (0x16D0, 0x0753, "Digispark micronucleus bootloader"),
    ];
    MORE.iter()
        .find(|(v, p, _)| (*v, *p) == (vid, pid))
        .map(|(.., n)| *n)
        .or_else(|| {
            tool(vid, pid).filter(|n| {
                let l = n.to_lowercase();
                l.contains("bootloader") || l.contains("bootsel") || l.contains("dfu")
            })
        })
}

/// Vendors that make one kind of thing.
const VENDORS: &[(u16, Kind, &str)] = &[
    (0x1366, Kind::Debug, "SEGGER (J-Link)"),
    (0x0B95, Kind::Ethernet, "ASIX"),
    (0x067B, Kind::Serial, "Prolific"),
    (0x148F, Kind::WiFi, "Ralink"),
];

/// Words in a name, by kind (lower case).
const NAMES: &[(Kind, &[&str])] = &[
    (
        Kind::WiFi,
        &[
            "802.11",
            "wlan",
            "wireless lan",
            "wi-fi",
            "wifi",
            "wireless adapter",
            "wireless network",
            "wireless usb adapter",
            "wireless-n",
            "wireless-ac",
        ],
    ),
    (
        Kind::Ethernet,
        &[
            "ethernet",
            "gigabit",
            "lan adapter",
            "network adapter",
            "10/100",
            "2.5g",
            "rtl815",
            "ax88",
        ],
    ),
    (Kind::Bluetooth, &["bluetooth"]),
    (
        Kind::Cellular,
        &[
            "lte",
            "mobile broadband",
            "wwan",
            "gsm",
            "hsdpa",
            "umts",
            "4g modem",
            "5g modem",
        ],
    ),
    (
        Kind::Serial,
        &[
            "uart", "serial", "rs232", "rs-232", "rs485", "ch340", "ch341", "cp210", "ft232",
            "pl2303", "usb-ttl",
        ],
    ),
    (
        Kind::Radio,
        &[
            "rtl2838",
            "rtl2832",
            "dvb-t",
            "sdr",
            "hackrf",
            "ubertooth",
            "proxmark",
            "yard stick",
            "rfcat",
        ],
    ),
    (
        Kind::Debug,
        &[
            "st-link",
            "stlink",
            "j-link",
            "jlink",
            "cmsis-dap",
            "daplink",
            "jtag",
            "debugger",
            "programmer",
            "black magic",
            "usbasp",
            "bus pirate",
        ],
    ),
    (
        Kind::Phone,
        &[
            "adb interface",
            "fastboot",
            "qdloader",
            "qhsusb",
            "download mode",
            "preloader",
        ],
    ),
    (
        Kind::Handset,
        &[
            "iphone", "ipad", "android", "pixel", "galaxy", "oneplus", "xiaomi", "redmi", "huawei",
            "motorola", "nokia", "mtp",
        ],
    ),
    (Kind::Keyboard, &["keyboard", "keypad"]),
    (Kind::Mouse, &["mouse", "trackball", "touchpad"]),
    (
        Kind::Storage,
        &[
            "flash drive",
            "flash disk",
            "mass storage",
            "card reader",
            "usb disk",
            "ssd",
        ],
    ),
    (
        Kind::Audio,
        &["audio", "headset", "speaker", "microphone", "dac"],
    ),
    (Kind::Video, &["webcam", "camera", "capture"]),
    (Kind::Printer, &["printer"]),
    (Kind::SmartCard, &["smart card", "smartcard", "ccid"]),
    (Kind::Hub, &["hub"]),
];

/// Kinds a name speaks of.
pub fn kinds_named(name: &str) -> Vec<Kind> {
    let l = name.to_lowercase();
    let word = |w: &str| {
        // Short tokens ("lte", "sdr", "dac", "hub", "ssd") must stand alone.
        if w.len() <= 4 && w.chars().all(|c| c.is_ascii_alphanumeric()) {
            l.split(|c: char| !c.is_ascii_alphanumeric())
                .any(|t| t == w)
        } else {
            l.contains(w)
        }
    };
    let mut out: Vec<Kind> = NAMES
        .iter()
        .filter(|(_, ws)| ws.iter().any(|w| word(w)))
        .map(|(k, _)| *k)
        .collect();
    out.dedup();
    // "WLAN adapter" contains "lan adapter": a name that says Wi-Fi is not also Ethernet.
    if out.contains(&Kind::WiFi) {
        out.retain(|k| *k != Kind::Ethernet);
    }
    out
}

fn by_class(class: u8, sub: u8, proto: u8) -> Option<(Kind, &'static str)> {
    Some(match (class, sub, proto) {
        (0x01, ..) => (Kind::Audio, "audio class"),
        (0x02, 0x02, _) => (Kind::Serial, "CDC ACM (serial)"),
        (0x02, 0x06 | 0x0C | 0x0D, _) => (Kind::Ethernet, "CDC network class"),
        (0x02, 0x0E, _) => (Kind::Cellular, "CDC MBIM (mobile broadband)"),
        (0x02, 0x08 | 0x09 | 0x0A | 0x0B, _) => (Kind::Cellular, "CDC wireless/mobile class"),
        (0x03, _, 1) => (Kind::Keyboard, "HID boot keyboard"),
        (0x03, _, 2) => (Kind::Mouse, "HID boot mouse"),
        (0x06, ..) => (Kind::Camera, "still image (PTP/MTP)"),
        (0x07, ..) => (Kind::Printer, "printer class"),
        (0x08, ..) => (Kind::Storage, "mass storage class"),
        (0x09, ..) => (Kind::Hub, "hub class"),
        (0x0B, ..) => (Kind::SmartCard, "smart card class"),
        (0x0E, ..) => (Kind::Video, "video class"),
        (0xE0, 0x01, 0x01) => (Kind::Bluetooth, "Bluetooth HCI (class E0/01/01)"),
        (0xE0, 0x01, 0x03) => (Kind::Ethernet, "RNDIS (class E0/01/03)"),
        (0xEF, 0x04, _) => (Kind::Ethernet, "RNDIS (class EF/04)"),
        (0xFF, 0x42, 0x01) => (Kind::Phone, "Android ADB interface (FF/42/01)"),
        (0xFF, 0x42, 0x03) => (Kind::Phone, "Android fastboot interface (FF/42/03)"),
        (0xFF, 0xFE, 0x02) => (
            Kind::Handset,
            "Apple usbmux, how iPhones and iPads sync (FF/FE/02)",
        ),
        (0xFE, 0x01, _) => return None, // DFU: its own rule
        _ => return None,
    })
}

/// Every clue about what `r` is, strongest first (codes, then IDs, then names); one clue
/// per kind.
pub fn clues(r: &DeviceReport) -> Vec<Clue> {
    let mut out: Vec<Clue> = Vec::new();
    let mut put = |kind: Kind, because: String| {
        if !out.iter().any(|c| c.kind == kind) {
            out.push(Clue { kind, because });
        }
    };
    if let Some(u) = &r.usb {
        let d = &u.device;
        if let Some((k, why)) = by_class(d.class, d.subclass, d.protocol) {
            put(k, format!("its device class says {why}"));
        }
        if let Some(c) = &u.config {
            for i in c.interfaces.iter().filter(|i| i.alt == 0) {
                if let Some((k, why)) = by_class(i.class, i.subclass, i.protocol) {
                    put(k, format!("interface {} is {why}", i.number));
                }
            }
        }
    }
    if let (Some(v), Some(p)) = (r.vid, r.pid) {
        let mut by_id = false;
        if let Some((.., k, name)) = CHIPS.iter().find(|(cv, cp, ..)| (*cv, *cp) == (v, p)) {
            put(*k, format!("its ID {v:04X}:{p:04X} is a {name}"));
            by_id = true;
        }
        for (row, name) in rows(v, p) {
            if let Row::Chip(k) = row {
                put(*k, format!("its ID {v:04X}:{p:04X} is {name}"));
                by_id = true;
            }
        }
        if !by_id {
            if let Some((_, k, name)) = VENDORS.iter().find(|(cv, ..)| *cv == v) {
                put(*k, format!("its vendor ID {v:04X} is {name}"));
            }
        }
    }
    let mut names: Vec<(&str, String)> = Vec::new();
    if let Some(p) = r.usb.as_ref().and_then(|u| u.product.clone()) {
        names.push(("its product string", p));
    }
    if let Some(n) = r
        .vid
        .zip(r.pid)
        .and_then(|(v, p)| super::ids::registered_product(v, p))
    {
        names.push(("its ID is registered as", n.to_string()));
    }
    if let Some(c) = &r.usb.as_ref().and_then(|u| u.config.clone()) {
        for i in &c.interfaces {
            if let Some(n) = &i.name {
                names.push(("an interface is named", n.clone()));
            }
        }
    }
    for (what, n) in names {
        for k in kinds_named(&n) {
            put(k, format!("{what} \"{n}\""));
        }
    }
    out
}

/// Interfaces with vendor-specific codes that no clue explains: what they do is up to the
/// vendor's own driver.
pub fn unexplained(r: &DeviceReport, clues: &[Clue]) -> bool {
    let Some(c) = r.usb.as_ref().and_then(|u| u.config.as_ref()) else {
        return false;
    };
    let vendor = c
        .interfaces
        .iter()
        .filter(|i| i.alt == 0)
        .filter(|i| i.class == 0xFF && by_class(i.class, i.subclass, i.protocol).is_none())
        .count();
    let standard = c
        .interfaces
        .iter()
        .filter(|i| i.alt == 0)
        .filter(|i| i.class != 0xFF && i.class != 0xFE)
        .count();
    vendor > 0 && standard == 0 && clues.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_names_chips_tools_and_bootloaders() {
        assert!(
            rows(0x0BDA, 0x8812)
                .iter()
                .any(|(r, _)| *r == Row::Chip(Kind::WiFi))
        );
        assert!(
            rows(0x0403, 0x6001)
                .iter()
                .any(|(r, _)| *r == Row::Chip(Kind::Serial))
        );
        assert!(tool(0xF000, 0xFF01).is_some_and(|n| n.contains("Bash Bunny")));
        assert!(
            tool(0x046D, 0xC529).is_none(),
            "a real Logitech ID is no tool by itself"
        );
        assert!(bootloader(0x2341, 0x0036).is_some());
        assert!(bootloader(0x2E8A, 0x0003).is_some());
        assert!(table().len() > 2500);
    }

    #[test]
    fn names_say_what_a_device_is() {
        assert_eq!(kinds_named("802.11ac WLAN Adapter"), [Kind::WiFi]);
        assert_eq!(kinds_named("USB2.0 Ethernet"), [Kind::Ethernet]);
        assert_eq!(
            kinds_named("CP2102 USB to UART Bridge Controller"),
            [Kind::Serial]
        );
        assert!(kinds_named("Bluetooth Radio").contains(&Kind::Bluetooth));
        assert!(kinds_named("Hubble mouse").contains(&Kind::Mouse));
        assert!(
            !kinds_named("Hubble mouse").contains(&Kind::Hub),
            "short words stand alone"
        );
        assert!(kinds_named("Sierra Wireless LTE Modem").contains(&Kind::Cellular));
        assert!(kinds_named("Flash Drive").contains(&Kind::Storage));
        assert!(kinds_named("Pixel 7").contains(&Kind::Handset));
        assert!(kinds_named("MTP").contains(&Kind::Handset));
        assert!(
            !kinds_named("Smtpd relay").contains(&Kind::Handset),
            "short words stand alone"
        );
    }
}
