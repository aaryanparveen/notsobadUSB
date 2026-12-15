//! Reading what a captured HID device sends: a small, bounded HID report-descriptor walk (to
//! find which report ID is the keyboard and which the mouse) and a decoder that turns keyboard
//! reports into what the device tried to type. Everything here handles device-supplied bytes,
//! so every loop is bounded and every index is checked.

/// Report IDs of the device's keyboard and mouse collections (None = no report IDs used, or
/// no such collection).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    pub uses_ids: bool,
    pub keyboard_id: Option<u8>,
    pub mouse_id: Option<u8>,
    pub has_keyboard: bool,
    pub has_mouse: bool,
}

/// Walks a report descriptor (at most 4 KiB, 2048 items).
pub fn layout(desc: &[u8]) -> Layout {
    let desc = &desc[..desc.len().min(4096)];
    let mut l = Layout::default();
    let (mut page, mut usage, mut depth) = (0u32, 0u32, 0u32);
    let mut kind: u8 = 0; // 1 keyboard, 2 mouse, 0 other (current top-level collection)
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
        match b & 0xFC {
            0x04 => page = data,                                          // Usage Page
            0x08 => usage = if size == 4 { data & 0xFFFF } else { data }, // Usage
            0x84 => {
                // Report ID
                l.uses_ids = true;
                let id = data as u8;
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
                        _ => 0,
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
}
