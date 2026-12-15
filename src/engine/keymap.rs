//! Turns captured key events back into what they would have typed.

use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyboardLayout, ToUnicodeEx};

use super::KeyEvent;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Token {
    Text(String),
    /// A non-printing key or chord, e.g. `WIN+R`, `ENTER`.
    Key(String),
}

const VK_SHIFT: u16 = 0x10;
const VK_CAPITAL: u16 = 0x14;
const VK_LWIN: u16 = 0x5B;
const VK_RWIN: u16 = 0x5C;

fn is_mod(vk: u16) -> bool {
    matches!(vk, 0x10..=0x12 | 0xA0..=0xA5 | VK_LWIN | VK_RWIN)
}

pub fn vk_name(vk: u16) -> String {
    let s = match vk {
        0x08 => "BKSP",
        0x09 => "TAB",
        0x0D => "ENTER",
        0x13 => "PAUSE",
        0x14 => "CAPS",
        0x1B => "ESC",
        0x20 => "SPACE",
        0x21 => "PGUP",
        0x22 => "PGDN",
        0x23 => "END",
        0x24 => "HOME",
        0x25 => "LEFT",
        0x26 => "UP",
        0x27 => "RIGHT",
        0x28 => "DOWN",
        0x2C => "PRTSC",
        0x2D => "INS",
        0x2E => "DEL",
        0x5B | 0x5C => "WIN",
        0x5D => "MENU",
        0x10 | 0xA0 | 0xA1 => "SHIFT",
        0x11 | 0xA2 | 0xA3 => "CTRL",
        0x12 | 0xA4 | 0xA5 => "ALT",
        0x70..=0x87 => return format!("F{}", vk - 0x6F),
        0x30..=0x39 | 0x41..=0x5A => return ((vk as u8) as char).to_string(),
        0x60..=0x69 => return format!("NUM{}", vk - 0x60),
        _ => return format!("VK_{vk:02X}"),
    };
    s.to_string()
}

#[derive(Default)]
struct Mods {
    shift: bool,
    ctrl: bool,
    alt: bool,
    win: bool,
    caps: bool,
}

fn printable(vk: u16, scan: u16, m: &Mods) -> Option<String> {
    let mut state = [0u8; 256];
    if m.shift {
        state[VK_SHIFT as usize] = 0x80;
    }
    if m.caps {
        state[VK_CAPITAL as usize] = 0x01;
    }
    let mut buf = [0u16; 8];
    // Flag 0x4: do not touch the thread's dead-key state (Win10 1607+).
    let n = unsafe {
        ToUnicodeEx(
            vk as u32,
            scan as u32,
            state.as_ptr(),
            buf.as_mut_ptr(),
            buf.len() as i32,
            0x4,
            GetKeyboardLayout(0),
        )
    };
    if n <= 0 {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..n as usize]);
    if s.chars().all(|c| !c.is_control()) {
        Some(s)
    } else {
        None
    }
}

/// Decodes a key-event stream into text and chord tokens.
pub fn decode(keys: &[KeyEvent]) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::new();
    let mut m = Mods::default();
    let push_text = |out: &mut Vec<Token>, s: &str| match out.last_mut() {
        Some(Token::Text(t)) => t.push_str(s),
        _ => out.push(Token::Text(s.to_string())),
    };
    for k in keys {
        let down = !k.up;
        match k.vk {
            0x10 | 0xA0 | 0xA1 => m.shift = down,
            0x11 | 0xA2 | 0xA3 => m.ctrl = down,
            0x12 | 0xA4 | 0xA5 => m.alt = down,
            VK_LWIN | VK_RWIN => {
                // A lone WIN tap opens Start; record it on release if nothing else was chorded.
                m.win = down;
            }
            VK_CAPITAL if down => m.caps = !m.caps,
            _ => {}
        }
        if !down || is_mod(k.vk) || k.vk == VK_CAPITAL {
            continue;
        }
        let chord = m.ctrl || m.alt || m.win;
        if !chord {
            match k.vk {
                0x20 => {
                    push_text(&mut out, " ");
                    continue;
                }
                0x0D => {
                    out.push(Token::Key("ENTER".into()));
                    continue;
                }
                _ => {}
            }
            if let Some(s) = printable(k.vk, k.scan, &m) {
                push_text(&mut out, &s);
                continue;
            }
            out.push(Token::Key(vk_name(k.vk)));
        } else {
            let mut name = String::new();
            if m.ctrl {
                name.push_str("CTRL+");
            }
            if m.alt {
                name.push_str("ALT+");
            }
            if m.shift {
                name.push_str("SHIFT+");
            }
            if m.win {
                name.push_str("WIN+");
            }
            name.push_str(&vk_name(k.vk));
            out.push(Token::Key(name));
        }
    }
    out
}

/// Flat text rendering, chords in angle brackets.
pub fn to_plain(tokens: &[Token]) -> String {
    let mut s = String::new();
    for t in tokens {
        match t {
            Token::Text(x) => s.push_str(x),
            Token::Key(k) if k == "ENTER" => s.push_str("<ENTER>\n"),
            Token::Key(k) => {
                s.push('<');
                s.push_str(k);
                s.push('>');
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    fn kd(vk: u16) -> KeyEvent {
        KeyEvent {
            vk,
            scan: 0,
            flags: 0,
            up: false,
            injected: false,
            time: 0,
            tick: 0,
        }
    }
    fn ku(vk: u16) -> KeyEvent {
        KeyEvent { up: true, ..kd(vk) }
    }

    #[test]
    fn win_r_chord() {
        let t = decode(&[kd(0x5B), kd(0x52), ku(0x52), ku(0x5B)]);
        assert_eq!(t, vec![Token::Key("WIN+R".into())]);
    }

    #[test]
    fn enter_and_space() {
        let t = decode(&[kd(0x20), ku(0x20), kd(0x0D), ku(0x0D)]);
        assert_eq!(t, vec![Token::Text(" ".into()), Token::Key("ENTER".into())]);
    }
}
