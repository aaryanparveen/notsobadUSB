//! Turns captured USB transfers into what a packet analyser shows: a protocol name, a one-line
//! summary, decoded fields and a hex dump. Device-supplied bytes: every index is checked.

use super::state::Packet;

pub fn protocol(p: &Packet) -> &'static str {
    match (p.kind, p.class) {
        ("ctrl", 0x03) => "USBHID",
        ("ctrl", _) => "USB",
        (_, 0x03) => "USBHID",
        (_, 0x08) => "USBMS",
        (_, 0x02) | (_, 0x0A) => "USBCDC",
        (_, 0x0E) => "USBVIDEO",
        (_, 0x01) => "USBAUDIO",
        (_, 0xE0) => "USBWIRELESS",
        (_, 0xFF) => "USBVENDOR",
        _ => "USB",
    }
}

pub fn request_name(rt: u8, req: u8) -> String {
    let class = (rt >> 5) & 3 == 1;
    if class {
        return match req {
            0x01 => "GET_REPORT",
            0x02 => "GET_IDLE",
            0x03 => "GET_PROTOCOL",
            0x09 => "SET_REPORT",
            0x0A => "SET_IDLE",
            0x0B => "SET_PROTOCOL",
            _ => return format!("CLASS 0x{req:02X}"),
        }
        .into();
    }
    match req {
        0x00 => "GET_STATUS",
        0x01 => "CLEAR_FEATURE",
        0x03 => "SET_FEATURE",
        0x05 => "SET_ADDRESS",
        0x06 => "GET_DESCRIPTOR",
        0x07 => "SET_DESCRIPTOR",
        0x08 => "GET_CONFIGURATION",
        0x09 => "SET_CONFIGURATION",
        0x0A => "GET_INTERFACE",
        0x0B => "SET_INTERFACE",
        _ => return format!("REQUEST 0x{req:02X}"),
    }
    .into()
}

pub fn descriptor_name(t: u8) -> &'static str {
    match t {
        0x01 => "DEVICE",
        0x02 => "CONFIGURATION",
        0x03 => "STRING",
        0x04 => "INTERFACE",
        0x05 => "ENDPOINT",
        0x0B => "INTERFACE ASSOCIATION",
        0x0F => "BOS",
        0x21 => "HID",
        0x22 => "HID REPORT",
        _ => "UNKNOWN",
    }
}

fn wv(s: &[u8; 8], i: usize) -> u16 {
    u16::from_le_bytes([s[i], s[i + 1]])
}

/// The Info column.
pub fn info(p: &Packet) -> String {
    if let Some(s) = p.setup {
        let name = request_name(s[0], s[1]);
        let what = if s[1] == 0x06 && (s[0] >> 5) & 3 == 0 || s[1] == 0x06 && s[0] == 0x81 {
            let t = (wv(&s, 2) >> 8) as u8;
            let idx = wv(&s, 2) as u8;
            let mut d = descriptor_name(t).to_string();
            if t == 0x03 && idx > 0 {
                d.push_str(&format!(" {idx}"));
                if let Some(st) = string_descriptor(&p.data).filter(|_| p.dir_in) {
                    return format!("{name} Response {d}: \"{st}\"");
                }
            }
            d
        } else {
            String::new()
        };
        return if p.dir_in {
            format!("{name} Response {what}").trim_end().to_string()
        } else {
            format!("{name} Request {what}").trim_end().to_string()
        };
    }
    let mut s = format!(
        "URB_{} {}",
        if p.kind == "intr" {
            "INTERRUPT"
        } else {
            "BULK"
        },
        if p.dir_in { "in" } else { "out" }
    );
    if p.class == 0x03 {
        if let Some(k) = keyboard_summary(&p.data) {
            s.push_str(&format!("  ·  keys {k}"));
        } else if p.data.iter().all(|b| *b == 0)
            || p.data.get(1..).is_some_and(|r| r.iter().all(|b| *b == 0))
        {
            s.push_str("  ·  keys released");
        }
    } else if let Some(m) = (p.class == 0x08).then(|| scsi_summary(&p.data)).flatten() {
        s.push_str(&format!("  ·  {m}"));
    } else if !p.data.is_empty() {
        let text: String = p
            .data
            .iter()
            .take(40)
            .map(|&b| {
                if (0x20..0x7F).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        s.push_str(&format!("  ·  {text}"));
    }
    s
}

/// A string descriptor's text (UTF-16LE after the 2-byte header).
pub fn string_descriptor(d: &[u8]) -> Option<String> {
    if d.len() < 2 || d[1] != 0x03 {
        return None;
    }
    // bLength is device-supplied: below 2 means no text (and never a reversed slice).
    let n = (d[0] as usize).min(d.len());
    if n < 2 {
        return None;
    }
    let units: Vec<u16> = d[2..n]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(
        crate::win::sanitize(&String::from_utf16_lossy(&units))
            .chars()
            .take(64)
            .collect(),
    )
}

/// Pressed keys of a boot-style keyboard report (an optional report ID first), e.g. "WIN+R".
pub fn keyboard_summary(d: &[u8]) -> Option<String> {
    // Boot reports are 8 bytes; Flipper-style ones carry a report ID first (9 bytes).
    let r = match d.len() {
        8 => d,
        9 => &d[1..],
        _ => return None,
    };
    let mods = r[0];
    let keys: Vec<u8> = r[2..].iter().copied().filter(|&k| k >= 4).collect();
    if keys.is_empty() && mods == 0 {
        return None;
    }
    let mut dec = crate::gate::hidcap::KeyDecoder::default();
    let mut toks = dec.feed(r);
    if toks.is_empty() && mods != 0 {
        let names = [
            "CTRL", "SHIFT", "ALT", "WIN", "RCTRL", "RSHIFT", "RALT", "RWIN",
        ];
        toks = (0..8)
            .filter(|b| mods & (1 << b) != 0)
            .map(|b| names[b as usize].to_string())
            .collect();
    }
    Some(toks.join(" "))
}

/// Decoded fields, Wireshark-style: (field, value), with indentation by two spaces in field.
/// SCSI opcode names (the read-only set the capture sends, plus common others a log may show).
pub fn scsi_op(op: u8) -> &'static str {
    match op {
        0x00 => "TEST UNIT READY",
        0x03 => "REQUEST SENSE",
        0x12 => "INQUIRY",
        0x1A => "MODE SENSE(6)",
        0x25 => "READ CAPACITY(10)",
        0x28 => "READ(10)",
        0x2A => "WRITE(10)",
        0x88 => "READ(16)",
        0x8A => "WRITE(16)",
        0x9E => "READ CAPACITY(16)",
        0xA0 => "REPORT LUNS",
        _ => "SCSI command",
    }
}

/// Bulk-Only Transport: a command wrapper (CBW) or status wrapper (CSW), in a few words.
pub fn scsi_summary(d: &[u8]) -> Option<String> {
    if d.len() == 31 && &d[0..4] == b"USBC" {
        let op = d[15];
        let mut s = format!("CBW  {}", scsi_op(op));
        let be32 = |i: usize| u32::from_be_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
        if op == 0x28 {
            let n = u16::from_be_bytes([d[22], d[23]]);
            s.push_str(&format!("  LBA {}  × {n}", be32(17)));
        } else if op == 0x88 {
            let lba = u64::from_be_bytes(d[17..25].try_into().ok()?);
            s.push_str(&format!("  LBA {lba}  × {}", be32(25)));
        }
        if d[13] & 0x0F != 0 {
            s.push_str(&format!("  LUN {}", d[13] & 0x0F));
        }
        return Some(s);
    }
    if d.len() == 13 && &d[0..4] == b"USBS" {
        let residue = u32::from_le_bytes([d[8], d[9], d[10], d[11]]);
        let st = match d[12] {
            0 => "passed",
            1 => "failed",
            _ => "phase error",
        };
        return Some(if residue > 0 {
            format!("CSW  {st}, {residue} bytes short")
        } else {
            format!("CSW  {st}")
        });
    }
    None
}

pub fn fields(p: &Packet) -> Vec<(String, String)> {
    let mut f: Vec<(String, String)> = vec![
        (
            "URB transfer type".into(),
            match p.kind {
                "ctrl" => "URB_CONTROL (0x02)",
                "intr" => "URB_INTERRUPT (0x01)",
                _ => "URB_BULK (0x03)",
            }
            .into(),
        ),
        (
            "Endpoint".into(),
            format!(
                "0x{:02X}, Direction: {}",
                p.ep,
                if p.dir_in { "IN" } else { "OUT" }
            ),
        ),
        (
            "Interface class".into(),
            format!(
                "0x{:02X} {}",
                p.class,
                crate::device::ids::class_name(p.class)
            ),
        ),
        (
            "Data length".into(),
            format!(
                "{} bytes{}",
                p.len,
                if (p.len as usize) > p.data.len() {
                    format!(" (first {} kept)", p.data.len())
                } else {
                    String::new()
                }
            ),
        ),
    ];
    if let Some(s) = p.setup {
        f.push(("Setup Data".into(), String::new()));
        let dir = if s[0] & 0x80 != 0 {
            "Device-to-host"
        } else {
            "Host-to-device"
        };
        let ty = ["Standard", "Class", "Vendor", "Reserved"][((s[0] >> 5) & 3) as usize];
        let rcp = ["Device", "Interface", "Endpoint", "Other"]
            .get((s[0] & 0x1F) as usize)
            .copied()
            .unwrap_or("Reserved");
        f.push((
            "  bmRequestType".into(),
            format!("0x{:02X} ({dir}, {ty}, {rcp})", s[0]),
        ));
        f.push((
            "  bRequest".into(),
            format!("{} ({})", request_name(s[0], s[1]), s[1]),
        ));
        if s[1] == 0x06 {
            f.push((
                "  bDescriptorType".into(),
                format!(
                    "0x{:02X} {}",
                    wv(&s, 2) >> 8,
                    descriptor_name((wv(&s, 2) >> 8) as u8)
                ),
            ));
            f.push(("  bDescriptorIndex".into(), format!("{}", wv(&s, 2) as u8)));
            f.push((
                "  wLanguageId / wIndex".into(),
                format!("0x{:04X}", wv(&s, 4)),
            ));
        } else {
            f.push(("  wValue".into(), format!("0x{:04X}", wv(&s, 2))));
            f.push(("  wIndex".into(), format!("0x{:04X}", wv(&s, 4))));
        }
        f.push(("  wLength".into(), format!("{}", wv(&s, 6))));
    }
    // Descriptor contents.
    if p.dir_in && p.setup.is_some_and(|s| s[1] == 0x06) {
        let d = &p.data;
        match d.get(1) {
            Some(0x01) if d.len() >= 18 => {
                f.push(("DEVICE DESCRIPTOR".into(), String::new()));
                f.push((
                    "  bcdUSB".into(),
                    crate::device::ids::bcd(u16::from_le_bytes([d[2], d[3]])),
                ));
                f.push((
                    "  bDeviceClass".into(),
                    format!("0x{:02X} {}", d[4], crate::device::ids::class_name(d[4])),
                ));
                f.push(("  bMaxPacketSize0".into(), d[7].to_string()));
                f.push((
                    "  idVendor".into(),
                    format!(
                        "0x{:04X} {}",
                        u16::from_le_bytes([d[8], d[9]]),
                        crate::device::ids::registered_vendor(u16::from_le_bytes([d[8], d[9]]))
                            .unwrap_or("")
                    ),
                ));
                f.push(("  idProduct".into(), {
                    let (v, p) = (
                        u16::from_le_bytes([d[8], d[9]]),
                        u16::from_le_bytes([d[10], d[11]]),
                    );
                    format!(
                        "0x{p:04X} {}",
                        crate::device::ids::registered_product(v, p).unwrap_or("")
                    )
                    .trim_end()
                    .to_string()
                }));
                f.push((
                    "  bcdDevice".into(),
                    crate::device::ids::bcd(u16::from_le_bytes([d[12], d[13]])),
                ));
                f.push((
                    "  iManufacturer / iProduct / iSerialNumber".into(),
                    format!("{} / {} / {}", d[14], d[15], d[16]),
                ));
                f.push(("  bNumConfigurations".into(), d[17].to_string()));
            }
            Some(0x02) if d.len() >= 9 => {
                f.push(("CONFIGURATION DESCRIPTOR".into(), String::new()));
                f.push((
                    "  wTotalLength".into(),
                    u16::from_le_bytes([d[2], d[3]]).to_string(),
                ));
                f.push(("  bNumInterfaces".into(), d[4].to_string()));
                f.push((
                    "  bmAttributes".into(),
                    format!(
                        "0x{:02X}{}{}",
                        d[7],
                        if d[7] & 0x40 != 0 {
                            ", self-powered"
                        } else {
                            ""
                        },
                        if d[7] & 0x20 != 0 {
                            ", remote wakeup"
                        } else {
                            ""
                        }
                    ),
                ));
                f.push(("  bMaxPower".into(), format!("{} mA", d[8] as u32 * 2)));
                let mut i = d[0] as usize;
                let mut n = 0;
                while i + 2 <= d.len() && n < 64 {
                    let l = d[i] as usize;
                    if l < 2 || i + l > d.len() {
                        break;
                    }
                    match d[i + 1] {
                        0x04 if l >= 9 => f.push((
                            format!("  INTERFACE {}", d[i + 2]),
                            format!(
                                "class {:02X}/{:02X}/{:02X} {}, {} endpoint(s)",
                                d[i + 5],
                                d[i + 6],
                                d[i + 7],
                                crate::device::ids::interface_triple(d[i + 5], d[i + 6], d[i + 7])
                                    .unwrap_or(crate::device::ids::class_name(d[i + 5])),
                                d[i + 4]
                            ),
                        )),
                        0x05 if l >= 7 => f.push((
                            format!("    ENDPOINT 0x{:02X}", d[i + 2]),
                            format!(
                                "{} {} B, interval {}",
                                ["control", "isochronous", "bulk", "interrupt"]
                                    [(d[i + 3] & 3) as usize],
                                u16::from_le_bytes([d[i + 4], d[i + 5]]),
                                d[i + 6]
                            ),
                        )),
                        0x21 if l >= 6 => f.push((
                            "    HID".into(),
                            format!(
                                "bcdHID {}",
                                crate::device::ids::bcd(u16::from_le_bytes([d[i + 2], d[i + 3]]))
                            ),
                        )),
                        _ => {}
                    }
                    i += l;
                    n += 1;
                }
            }
            Some(0x03) => {
                if let Some(t) = string_descriptor(d) {
                    f.push(("STRING DESCRIPTOR".into(), format!("\"{t}\"")));
                }
            }
            _ => {
                if p.setup.is_some_and(|s| (wv(&s, 2) >> 8) == 0x22) {
                    let l = crate::gate::hidcap::layout(d);
                    f.push(("HID REPORT DESCRIPTOR".into(), String::new()));
                    f.push((
                        "  Keyboard collection".into(),
                        format!(
                            "{}{}",
                            l.has_keyboard,
                            l.keyboard_id
                                .map(|i| format!(", report ID {i}"))
                                .unwrap_or_default()
                        ),
                    ));
                    f.push((
                        "  Mouse collection".into(),
                        format!(
                            "{}{}",
                            l.has_mouse,
                            l.mouse_id
                                .map(|i| format!(", report ID {i}"))
                                .unwrap_or_default()
                        ),
                    ));
                }
            }
        }
    }
    if p.class == 0x03 && p.setup.is_none() {
        if let Some(k) = keyboard_summary(&p.data) {
            f.push(("HID KEYBOARD REPORT".into(), String::new()));
            let r = if p.data.len() == 9 {
                &p.data[1..]
            } else {
                &p.data[..]
            };
            if p.data.len() == 9 {
                f.push(("  Report ID".into(), p.data[0].to_string()));
            }
            f.push(("  Modifiers".into(), format!("0x{:02X}", r[0])));
            f.push((
                "  Key codes".into(),
                r[2..]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" "),
            ));
            f.push(("  Means".into(), k));
        }
    }
    f
}

/// Hex dump lines: offset, hex bytes, printable text (16 per line, at most 256 lines).
pub fn hexdump(d: &[u8]) -> Vec<(String, String, String)> {
    d.chunks(16)
        .take(256)
        .enumerate()
        .map(|(i, c)| {
            let mut hex = String::new();
            for (j, b) in c.iter().enumerate() {
                if j == 8 {
                    hex.push(' ');
                }
                hex.push_str(&format!("{b:02x} "));
            }
            let text: String = c
                .iter()
                .map(|&b| {
                    if (0x20..0x7F).contains(&b) {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            (format!("{:04x}", i * 16), hex, text)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bulk_only_wrappers() {
        let mut cbw = [0u8; 31];
        cbw[0..4].copy_from_slice(b"USBC");
        cbw[15] = 0x28;
        cbw[17..21].copy_from_slice(&2048u32.to_be_bytes());
        cbw[22..24].copy_from_slice(&8u16.to_be_bytes());
        assert_eq!(scsi_summary(&cbw).unwrap(), "CBW  READ(10)  LBA 2048  × 8");
        let csw = *b"USBS\x01\0\0\0\0\0\0\0\0";
        assert_eq!(scsi_summary(&csw).unwrap(), "CSW  passed");
        assert!(scsi_summary(b"USBC").is_none());
    }

    fn pkt(
        setup: Option<[u8; 8]>,
        dir_in: bool,
        kind: &'static str,
        class: u8,
        data: &[u8],
    ) -> Packet {
        Packet {
            no: 1,
            device: "d".into(),
            t_us: 0,
            dir_in,
            ep: 0x81,
            kind,
            class,
            setup,
            len: data.len() as u32,
            data: data.to_vec(),
        }
    }

    #[test]
    fn names_descriptor_requests_and_key_reports() {
        let s = [0x80, 0x06, 0x00, 0x01, 0, 0, 18, 0];
        assert_eq!(
            info(&pkt(Some(s), false, "ctrl", 0, &[])),
            "GET_DESCRIPTOR Request DEVICE"
        );
        let r = pkt(None, true, "intr", 3, &[1, 0x08, 0, 0x15, 0, 0, 0, 0, 0]);
        assert!(info(&r).contains("WIN+R"), "{}", info(&r));
        let st = [0x80, 0x06, 0x02, 0x03, 0x09, 0x04, 255, 0];
        let d = [10u8, 3, b'F', 0, b'l', 0, b'i', 0, b'p', 0];
        assert_eq!(
            info(&pkt(Some(st), true, "ctrl", 0, &d)),
            "GET_DESCRIPTOR Response STRING 2: \"Flip\""
        );
    }

    #[test]
    fn hostile_bytes_do_not_panic() {
        for len in 0..40 {
            let d = vec![0xFFu8; len];
            let p = pkt(
                Some([0x80, 0x06, 0x00, 0x02, 0, 0, 9, 0]),
                true,
                "ctrl",
                0,
                &d,
            );
            let _ = (info(&p), fields(&p), hexdump(&p.data));
            let p = pkt(None, true, "intr", 3, &d);
            let _ = (info(&p), fields(&p));
        }
        let mut cfg = vec![9u8, 2, 255, 255, 1, 1, 0, 0x80, 50];
        cfg.extend([9, 4, 0, 0, 1, 3, 1, 1, 0, 1, 5]);
        let _ = fields(&pkt(
            Some([0x80, 0x06, 0x00, 0x02, 0, 0, 255, 0]),
            true,
            "ctrl",
            0,
            &cfg,
        ));
    }
}
