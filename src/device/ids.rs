//! Offline name tables: USB vendors, class codes, and known attack platforms.
//! Kept small and curated on purpose (no network lookups).

/// Known keystroke-injection / attack platforms and maker boards that ship default IDs.
/// Every entry is trivially spoofable: a match is evidence, absence proves nothing.
#[derive(Debug)]
pub struct AttackId {
    pub vid: u16,
    /// `None` = whole vendor.
    pub pid: Option<u16>,
    pub name: &'static str,
    /// Points added to the risk score on a match.
    pub weight: i32,
}

pub const ATTACK_IDS: &[AttackId] = &[
    AttackId {
        vid: 0x16C0,
        pid: Some(0x27DB),
        name: "V-USB shared keyboard ID (Digispark DigiKeyboard, ATtiny85)",
        weight: 45,
    },
    AttackId {
        vid: 0x16D0,
        pid: Some(0x0753),
        name: "Digispark / micronucleus bootloader (ATtiny85)",
        weight: 40,
    },
    AttackId {
        vid: 0x16C0,
        pid: Some(0x0482),
        name: "Teensy keyboard+mouse+joystick",
        weight: 40,
    },
    AttackId {
        vid: 0x16C0,
        pid: Some(0x0487),
        name: "Teensy serial+keyboard+mouse",
        weight: 40,
    },
    AttackId {
        vid: 0x16C0,
        pid: Some(0x0478),
        name: "Teensy HalfKay bootloader",
        weight: 30,
    },
    AttackId {
        vid: 0x16C0,
        pid: None,
        name: "Van Ooijen / PJRC shared VID (Teensy, V-USB hobby devices)",
        weight: 20,
    },
    AttackId {
        vid: 0x2341,
        pid: Some(0x8036),
        name: "Arduino Leonardo (ATmega32u4 HID)",
        weight: 35,
    },
    AttackId {
        vid: 0x2341,
        pid: Some(0x8037),
        name: "Arduino Micro (ATmega32u4 HID)",
        weight: 35,
    },
    AttackId {
        vid: 0x2341,
        pid: Some(0x0036),
        name: "Arduino Leonardo bootloader",
        weight: 30,
    },
    AttackId {
        vid: 0x2341,
        pid: Some(0x0037),
        name: "Arduino Micro bootloader",
        weight: 30,
    },
    AttackId {
        vid: 0x2A03,
        pid: Some(0x8036),
        name: "Arduino.org Leonardo",
        weight: 35,
    },
    AttackId {
        vid: 0x2341,
        pid: None,
        name: "Arduino SA (dev board)",
        weight: 15,
    },
    AttackId {
        vid: 0x1B4F,
        pid: Some(0x9205),
        name: "SparkFun Pro Micro 5V (ATmega32u4)",
        weight: 35,
    },
    AttackId {
        vid: 0x1B4F,
        pid: Some(0x9206),
        name: "SparkFun Pro Micro 3.3V (ATmega32u4)",
        weight: 35,
    },
    AttackId {
        vid: 0x1B4F,
        pid: None,
        name: "SparkFun (dev board)",
        weight: 15,
    },
    AttackId {
        vid: 0x03EB,
        pid: Some(0x2401),
        name: "Atmel AT90USB HID default (USB Rubber Ducky Mk1 firmware default)",
        weight: 45,
    },
    AttackId {
        vid: 0x2E8A,
        pid: Some(0x0003),
        name: "Raspberry Pi RP2040 boot ROM (Pico in BOOTSEL)",
        weight: 25,
    },
    AttackId {
        vid: 0x2E8A,
        pid: Some(0x000A),
        name: "Raspberry Pi Pico SDK default (stdio CDC)",
        weight: 20,
    },
    AttackId {
        vid: 0x2E8A,
        pid: None,
        name: "Raspberry Pi (RP2040/RP2350 board)",
        weight: 15,
    },
    AttackId {
        vid: 0x239A,
        pid: Some(0x80F4),
        name: "Raspberry Pi Pico running CircuitPython (pico-ducky)",
        weight: 40,
    },
    AttackId {
        vid: 0x239A,
        pid: None,
        name: "Adafruit / CircuitPython board",
        weight: 15,
    },
    AttackId {
        vid: 0x303A,
        pid: None,
        name: "Espressif ESP32-S2/S3 native USB",
        weight: 15,
    },
    AttackId {
        vid: 0x1D6B,
        pid: Some(0x0104),
        name: "Linux Foundation multifunction composite gadget (Pi Zero / P4wnP1 / gadget HID)",
        weight: 40,
    },
    AttackId {
        vid: 0x0525,
        pid: Some(0xA4A2),
        name: "Linux USB Ethernet/RNDIS gadget (PoisonTap default)",
        weight: 40,
    },
    AttackId {
        vid: 0x0525,
        pid: Some(0xA4A1),
        name: "Linux USB CDC Ethernet gadget",
        weight: 35,
    },
    AttackId {
        vid: 0x0525,
        pid: Some(0xA4A7),
        name: "Linux USB serial gadget",
        weight: 20,
    },
    AttackId {
        vid: 0x0483,
        pid: Some(0x5740),
        name: "STM32 virtual COM port (Flipper Zero serial, many STM32 boards)",
        weight: 15,
    },
    AttackId {
        vid: 0x1234,
        pid: Some(0xABCD),
        name: "Flipper Zero BadUSB example ID (\"Generic:USB Keyboard\")",
        weight: 45,
    },
    AttackId {
        vid: 0x1234,
        pid: None,
        name: "VID 0x1234: a placeholder vendor ID used by test and attack firmware",
        weight: 20,
    },
    AttackId {
        vid: 0x1209,
        pid: None,
        name: "pid.codes open-source hardware VID",
        weight: 10,
    },
];

pub fn attack_match(vid: u16, pid: u16) -> Option<&'static AttackId> {
    ATTACK_IDS
        .iter()
        .find(|a| a.vid == vid && a.pid == Some(pid))
        .or_else(|| ATTACK_IDS.iter().find(|a| a.vid == vid && a.pid.is_none()))
}

pub fn vendor_name(vid: u16) -> Option<&'static str> {
    Some(match vid {
        0x03EB => "Atmel / Microchip",
        0x03F0 => "HP",
        0x0408 => "Quanta",
        0x040B => "Weltrend",
        0x041E => "Creative",
        0x0424 => "Microchip (SMSC)",
        0x045E => "Microsoft",
        0x046D => "Logitech",
        0x0483 => "STMicroelectronics",
        0x04B4 => "Cypress",
        0x04CA => "Lite-On",
        0x04D9 => "Holtek",
        0x04E8 => "Samsung",
        0x04F2 => "Chicony",
        0x04F3 => "Elan",
        0x0525 => "Netchip / Linux USB gadget",
        0x054C => "Sony",
        0x056A => "Wacom",
        0x058F => "Alcor Micro",
        0x05AC => "Apple",
        0x05E3 => "Genesys Logic",
        0x0603 => "Novatek",
        0x062A => "MosArt",
        0x067B => "Prolific",
        0x06CB => "Synaptics",
        0x0781 => "SanDisk",
        0x07CA => "AVerMedia",
        0x0846 => "NETGEAR",
        0x090C => "Silicon Motion",
        0x0930 => "Toshiba / Kioxia",
        0x0951 => "Kingston",
        0x0A12 => "Cambridge Silicon Radio",
        0x0A5C => "Broadcom",
        0x0B05 => "ASUSTek",
        0x0B95 => "ASIX",
        0x0BDA => "Realtek",
        0x0C45 => "Microdia / Sonix",
        0x0CF3 => "Qualcomm Atheros",
        0x0D8C => "C-Media",
        0x0E8D => "MediaTek",
        0x0FCE => "Sony Ericsson",
        0x1004 => "LG",
        0x1038 => "SteelSeries",
        0x10C4 => "Silicon Labs",
        0x1058 => "Western Digital",
        0x1209 => "pid.codes (open hardware)",
        0x125F => "ADATA",
        0x12D1 => "Huawei",
        0x13FE => "Phison",
        0x1532 => "Razer",
        0x1597 => "SmartDisk",
        0x16C0 => "Van Ooijen Technische Informatica (V-USB / PJRC Teensy)",
        0x16D0 => "MCS Electronics (Digispark)",
        0x174C => "ASMedia",
        0x17EF => "Lenovo",
        0x18D1 => "Google",
        0x1915 => "Nordic Semiconductor",
        0x1A40 => "Terminus Technology",
        0x1A86 => "QinHeng (WCH, CH340/CH55x/CH9329)",
        0x1B1C => "Corsair",
        0x1B4F => "SparkFun",
        0x1BCF => "Sunplus Innovation",
        0x1D50 => "OpenMoko (open hardware)",
        0x1D6B => "Linux Foundation",
        0x1E7D => "ROCCAT",
        0x1EA7 => "SHARKOON",
        0x1F75 => "Innostor",
        0x2109 => "VIA Labs",
        0x2341 => "Arduino SA",
        0x239A => "Adafruit",
        0x22B8 => "Motorola",
        0x2717 => "Xiaomi",
        0x2808 => "Focal Tech",
        0x2A03 => "Arduino.org (dog hunter)",
        0x2B89 => "Vendor 2B89",
        0x2C7C => "Quectel",
        0x2E8A => "Raspberry Pi",
        0x2EF8 => "Vendor 2EF8",
        0x303A => "Espressif",
        0x3151 => "Vendor 3151",
        0x322E => "Vendor 322E (webcam OEM)",
        0x3434 => "Keychron",
        0x346D => "Vendor 346D (generic flash controller)",
        0x413C => "Dell",
        0x8086 => "Intel",
        0x8087 => "Intel",
        _ => return None,
    })
}

pub fn class_name(class: u8) -> &'static str {
    match class {
        0x00 => "Defined per interface",
        0x01 => "Audio",
        0x02 => "Communications (CDC)",
        0x03 => "Human Interface Device",
        0x05 => "Physical",
        0x06 => "Still imaging",
        0x07 => "Printer",
        0x08 => "Mass storage",
        0x09 => "Hub",
        0x0A => "CDC data",
        0x0B => "Smart card",
        0x0D => "Content security",
        0x0E => "Video",
        0x0F => "Personal healthcare",
        0x10 => "Audio/Video",
        0x11 => "Billboard",
        0x12 => "Type-C bridge",
        0x13 => "Bulk display",
        0x14 => "MCTP",
        0x3C => "I3C",
        0xDC => "Diagnostic",
        0xE0 => "Wireless controller",
        0xEF => "Miscellaneous",
        0xFE => "Application specific",
        0xFF => "Vendor specific",
        _ => "Reserved",
    }
}

/// Human description of an interface triple, when it is a well-known one.
pub fn interface_triple(class: u8, sub: u8, proto: u8) -> Option<&'static str> {
    Some(match (class, sub, proto) {
        (0x03, 0x01, 0x01) => "HID boot keyboard",
        (0x03, 0x01, 0x02) => "HID boot mouse",
        (0x03, 0x00, _) => "HID (report protocol)",
        (0x08, 0x06, 0x50) => "Mass storage · SCSI transparent · bulk-only",
        (0x08, 0x06, 0x62) => "Mass storage · UAS (USB Attached SCSI)",
        (0x08, 0x05, _) => "Mass storage · SFF-8070i",
        (0x08, 0x04, _) => "Mass storage · UFI floppy",
        (0x08, 0x02, _) => "Mass storage · ATAPI (CD/DVD)",
        (0x02, 0x02, _) => "CDC ACM (virtual serial port)",
        (0x02, 0x06, _) => "CDC ECM (Ethernet)",
        (0x02, 0x0D, _) => "CDC NCM (Ethernet)",
        (0x02, 0x0E, _) => "CDC MBIM (mobile broadband)",
        (0x0A, _, _) => "CDC data channel",
        (0xE0, 0x01, 0x01) => "Bluetooth controller",
        (0xE0, 0x01, 0x03) => "RNDIS (Ethernet over USB)",
        (0xEF, 0x04, 0x01) => "RNDIS over Ethernet",
        (0xEF, 0x02, 0x01) => "Interface association",
        (0xFE, 0x01, _) => "DFU (firmware update)",
        (0xFE, 0x02, _) => "IrDA bridge",
        (0xFE, 0x03, _) => "USB test & measurement",
        (0x01, 0x01, _) => "Audio control",
        (0x01, 0x02, _) => "Audio streaming",
        (0x01, 0x03, _) => "MIDI streaming",
        (0x0E, 0x01, _) => "Video control",
        (0x0E, 0x02, _) => "Video streaming",
        (0x06, 0x01, 0x01) => "Still image (PTP)",
        (0x0B, _, _) => "Smart card (CCID)",
        (0xFF, _, _) => "Vendor specific",
        _ => return None,
    })
}

/// A binary-coded decimal version (bcdUSB, bcdDevice): each nibble is a digit, so 0x1100 is
/// "11.00" and 0x0210 is "2.10".
pub fn bcd(v: u16) -> String {
    format!("{:X}.{:02X}", v >> 8, v & 0xFF)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bcd_reads_nibbles_as_digits() {
        assert_eq!(bcd(0x1100), "11.00");
        assert_eq!(bcd(0x0200), "2.00");
        assert_eq!(bcd(0x0210), "2.10");
    }

    #[test]
    fn exact_pid_beats_vendor_wildcard() {
        assert!(
            attack_match(0x16C0, 0x27DB)
                .unwrap()
                .name
                .contains("Digispark")
        );
        assert!(attack_match(0x16C0, 0x1234).unwrap().pid.is_none());
        assert!(attack_match(0x046D, 0xC31C).is_none());
    }
}

// ---- The USB ID list (data/usb.ids, from linux-usb.org: the list devicehunt.com shows).
// Names anyone can register; a match says who the ID belongs to, never who made the device.

struct Vendor {
    vid: u16,
    name: &'static str,
    products: Vec<(u16, &'static str)>,
}

static USB_IDS: &[u8] = include_bytes!("../../data/usb.ids");

/// The vendor section as text. The tables after it are not all UTF-8 and aren't needed;
/// anything invalid ends the text there.
fn usb_ids_text() -> &'static str {
    let end = USB_IDS
        .windows(32)
        .position(|w| w == b"# List of known device classes, ")
        .unwrap_or(USB_IDS.len());
    let part = &USB_IDS[..end];
    match std::str::from_utf8(part) {
        Ok(t) => t,
        Err(e) => std::str::from_utf8(&part[..e.valid_up_to()]).unwrap_or(""),
    }
}

fn usb_ids() -> &'static [Vendor] {
    static DB: std::sync::OnceLock<Vec<Vendor>> = std::sync::OnceLock::new();
    DB.get_or_init(|| parse_usb_ids(usb_ids_text()))
}

fn parse_usb_ids(text: &'static str) -> Vec<Vendor> {
    let hex4 = |s: &str| s.get(0..4).and_then(|h| u16::from_str_radix(h, 16).ok());
    let name = |s: &'static str| s.get(4..).map(str::trim).filter(|n| !n.is_empty());
    let mut out: Vec<Vendor> = Vec::new();
    for line in text.lines() {
        // The vendor list ends where the class/language/HID tables begin.
        if line.starts_with("# List of known device classes") || line.starts_with("C ") {
            break;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with("\t\t") {
            continue;
        }
        if let Some(dev) = line.strip_prefix('\t') {
            if let (Some(pid), Some(n), Some(v)) = (hex4(dev), name(dev), out.last_mut()) {
                v.products.push((pid, n));
            }
        } else if let (Some(vid), Some(n)) = (hex4(line), name(line)) {
            out.push(Vendor {
                vid,
                name: n,
                products: Vec::new(),
            });
        }
    }
    out.sort_by_key(|v| v.vid);
    out.dedup_by_key(|v| v.vid);
    for v in &mut out {
        v.products.sort_by_key(|p| p.0);
    }
    out
}

/// The list's version line ("2026.11.25").
pub fn usb_ids_version() -> &'static str {
    usb_ids_text()
        .lines()
        .take(40)
        .find_map(|l| l.strip_prefix("# Version:"))
        .map(str::trim)
        .unwrap_or("?")
}

/// Who the vendor ID is registered to, per the USB ID list.
pub fn registered_vendor(vid: u16) -> Option<&'static str> {
    let db = usb_ids();
    db.binary_search_by_key(&vid, |v| v.vid)
        .ok()
        .map(|i| db[i].name)
        .or_else(|| {
            // Assigned by the USB-IF but missing from the public list.
            Some(match vid {
                0x2E8A => "Raspberry Pi",
                0x1B4F => "SparkFun Electronics",
                0x303A => "Espressif Systems",
                _ => return None,
            })
        })
}

/// Vendor IDs the USB-IF never allocated, with who is known to use them.
pub fn unallocated_vendor(vid: u16) -> Option<&'static str> {
    Some(match vid {
        0xF000 => "the Hak5 Bash Bunny's default",
        0xCAFE => "the TinyUSB examples' default (any TinyUSB gadget left on defaults)",
        0xD3C0 => "seen on an O.MG cable",
        _ => return None,
    })
}

/// What the product ID is registered as under its vendor, per the USB ID list.
pub fn registered_product(vid: u16, pid: u16) -> Option<&'static str> {
    let db = usb_ids();
    let v = &db[db.binary_search_by_key(&vid, |v| v.vid).ok()?];
    v.products
        .binary_search_by_key(&pid, |p| p.0)
        .ok()
        .map(|i| v.products[i].1)
}

/// A vendor name to show: the short curated name, else the USB ID list's.
pub fn vendor_label(vid: u16) -> Option<&'static str> {
    vendor_name(vid).or_else(|| registered_vendor(vid))
}

#[cfg(test)]
mod usb_ids_tests {
    use super::*;

    #[test]
    fn lookups() {
        assert_eq!(registered_vendor(0x046D), Some("Logitech, Inc."));
        assert_eq!(
            registered_product(0x046D, 0xC52B),
            Some("Unifying Receiver")
        );
        assert_eq!(
            registered_product(0x046D, 0xC08B),
            Some("G502 SE HERO Gaming Mouse")
        );
        assert_eq!(registered_vendor(0x03F0), Some("HP, Inc"));
        assert_eq!(registered_product(0x046D, 0xFFFE), None);
        assert!(usb_ids().len() > 3000);
        assert!(usb_ids_version().starts_with("20"));
        assert_eq!(vendor_label(0x046D), Some("Logitech"));
    }

    #[test]
    fn hostile_lines_do_not_panic() {
        let v = parse_usb_ids(
            "zz\n\t\n\tqqqq x\n0001\n0002  A\n\t0003  B\n\t\t0004  C\n\tXYZ\nC 00  x\n0005  D\n",
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].products, vec![(3, "B")]);
    }
}
