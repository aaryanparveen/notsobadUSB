//! evdev events (struct input_event on x86_64: timeval 16 bytes, u16 type, u16 code,
//! i32 value) turned into the host's KEY tokens and MOUSE summaries. Keycodes are Linux's
//! (include/uapi/linux/input-event-codes.h), shown as a US layout would type them.

pub const EVENT_LEN: usize = 24;
pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_REL: u16 = 2;
pub const EV_ABS: u16 = 3;
pub const EV_LED: u16 = 0x11;
/// EV_SYN code: the kernel's event buffer overflowed and events were thrown away.
pub const SYN_DROPPED: u16 = 3;
pub const LED_NUML: u16 = 0;
pub const LED_CAPSL: u16 = 1;
/// _IOW('E', 0x90, int)
pub const EVIOCGRAB: u64 = 0x4004_4590;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Event {
    pub typ: u16,
    pub code: u16,
    pub value: i32,
}

/// Whole events in a read buffer (a partial tail is ignored).
pub fn parse_events(b: &[u8]) -> Vec<Event> {
    b.chunks_exact(EVENT_LEN)
        .map(|c| Event {
            typ: u16::from_le_bytes([c[16], c[17]]),
            code: u16::from_le_bytes([c[18], c[19]]),
            value: i32::from_le_bytes([c[20], c[21], c[22], c[23]]),
        })
        .collect()
}

/// The kernel lost events of this device (its evdev buffer overflowed).
pub fn is_syn_dropped(ev: &Event) -> bool {
    ev.typ == EV_SYN && ev.code == SYN_DROPPED
}

/// Key tokens waiting to go out together: a device typing fast costs one line per batch,
/// never a dropped key.
#[derive(Default)]
pub struct KeyBatch {
    toks: Vec<String>,
}

impl KeyBatch {
    /// Tokens per line at most (a line stays far below the host's 64 KiB cap).
    pub const MAX: usize = 256;

    pub fn push(&mut self, t: String) {
        self.toks.push(t);
    }

    pub fn full(&self) -> bool {
        self.toks.len() >= Self::MAX
    }

    /// The line to send: `KEY <token>` for one, `KEYS <token>\t<token>...` for more (the
    /// host turns it back into one KEY per token). Tokens never hold a tab or line break.
    pub fn take(&mut self) -> Option<(&'static str, Vec<String>)> {
        match self.toks.len() {
            0 => None,
            1 => Some(("KEY", std::mem::take(&mut self.toks))),
            _ => Some(("KEYS", std::mem::take(&mut self.toks))),
        }
    }
}

/// An event to write to an evdev node (time zero: the kernel stamps it).
pub fn encode_event(typ: u16, code: u16, value: i32) -> [u8; EVENT_LEN] {
    let mut b = [0u8; EVENT_LEN];
    b[16..18].copy_from_slice(&typ.to_le_bytes());
    b[18..20].copy_from_slice(&code.to_le_bytes());
    b[20..24].copy_from_slice(&value.to_le_bytes());
    b
}

/// Caps Lock and Num Lock LEDs both on or off, then a sync.
pub fn led_events(on: bool) -> Vec<u8> {
    let v = i32::from(on);
    let mut b = Vec::with_capacity(3 * EVENT_LEN);
    b.extend(encode_event(EV_LED, LED_CAPSL, v));
    b.extend(encode_event(EV_LED, LED_NUML, v));
    b.extend(encode_event(EV_SYN, 0, 0));
    b
}

const KEY_LEFTCTRL: u16 = 29;
const KEY_LEFTSHIFT: u16 = 42;
const KEY_RIGHTSHIFT: u16 = 54;
const KEY_LEFTALT: u16 = 56;
const KEY_CAPSLOCK: u16 = 58;
const KEY_RIGHTCTRL: u16 = 97;
const KEY_RIGHTALT: u16 = 100;
const KEY_LEFTMETA: u16 = 125;
const KEY_RIGHTMETA: u16 = 126;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mod {
    Ctrl,
    Shift,
    Alt,
    Win,
}

fn modifier(code: u16) -> Option<Mod> {
    Some(match code {
        KEY_LEFTCTRL | KEY_RIGHTCTRL => Mod::Ctrl,
        KEY_LEFTSHIFT | KEY_RIGHTSHIFT => Mod::Shift,
        KEY_LEFTALT | KEY_RIGHTALT => Mod::Alt,
        KEY_LEFTMETA | KEY_RIGHTMETA => Mod::Win,
        _ => return None,
    })
}

/// Mouse and other pointer buttons (BTN_MOUSE..BTN_TASK), counted as clicks.
pub fn is_mouse_button(code: u16) -> bool {
    (0x110..=0x117).contains(&code)
}

/// Joystick, gamepad and digitizer buttons: not keys.
fn is_other_button(code: u16) -> bool {
    (0x100..0x160).contains(&code) && !is_mouse_button(code)
}

/// The character a key types on a US layout, if it types one.
pub fn printable(code: u16, shift: bool) -> Option<char> {
    const LETTERS: [(u16, char); 26] = [
        (30, 'a'),
        (48, 'b'),
        (46, 'c'),
        (32, 'd'),
        (18, 'e'),
        (33, 'f'),
        (34, 'g'),
        (35, 'h'),
        (23, 'i'),
        (36, 'j'),
        (37, 'k'),
        (38, 'l'),
        (50, 'm'),
        (49, 'n'),
        (24, 'o'),
        (25, 'p'),
        (16, 'q'),
        (19, 'r'),
        (31, 's'),
        (20, 't'),
        (22, 'u'),
        (47, 'v'),
        (17, 'w'),
        (45, 'x'),
        (21, 'y'),
        (44, 'z'),
    ];
    if let Some(&(_, c)) = LETTERS.iter().find(|(k, _)| *k == code) {
        return Some(if shift { c.to_ascii_uppercase() } else { c });
    }
    let (plain, shifted) = match code {
        2..=10 => {
            let d = b'0' + (code - 1) as u8;
            (d as char, b"!@#$%^&*("[(code - 2) as usize] as char)
        }
        11 => ('0', ')'),
        12 => ('-', '_'),
        13 => ('=', '+'),
        26 => ('[', '{'),
        27 => (']', '}'),
        39 => (';', ':'),
        40 => ('\'', '"'),
        41 => ('`', '~'),
        43 => ('\\', '|'),
        51 => (',', '<'),
        52 => ('.', '>'),
        53 => ('/', '?'),
        57 => (' ', ' '),
        _ => return None,
    };
    Some(if shift { shifted } else { plain })
}

fn is_letter(code: u16) -> bool {
    printable(code, false).is_some_and(|c| c.is_ascii_lowercase())
}

/// Names for keys that don't type a character.
pub fn key_name(code: u16) -> Option<&'static str> {
    Some(match code {
        1 => "ESC",
        14 => "BACKSPACE",
        15 => "TAB",
        28 => "ENTER",
        57 => "SPACE",
        58 => "CAPSLOCK",
        59 => "F1",
        60 => "F2",
        61 => "F3",
        62 => "F4",
        63 => "F5",
        64 => "F6",
        65 => "F7",
        66 => "F8",
        67 => "F9",
        68 => "F10",
        87 => "F11",
        88 => "F12",
        69 => "NUMLOCK",
        70 => "SCROLLLOCK",
        71 => "KP7",
        72 => "KP8",
        73 => "KP9",
        74 => "KPMINUS",
        75 => "KP4",
        76 => "KP5",
        77 => "KP6",
        78 => "KPPLUS",
        79 => "KP1",
        80 => "KP2",
        81 => "KP3",
        82 => "KP0",
        83 => "KPDOT",
        55 => "KPASTERISK",
        86 => "102ND",
        96 => "KPENTER",
        98 => "KPSLASH",
        99 => "PRINTSCREEN",
        102 => "HOME",
        103 => "UP",
        104 => "PAGEUP",
        105 => "LEFT",
        106 => "RIGHT",
        107 => "END",
        108 => "DOWN",
        109 => "PAGEDOWN",
        110 => "INSERT",
        111 => "DELETE",
        113 => "MUTE",
        114 => "VOLUMEDOWN",
        115 => "VOLUMEUP",
        116 => "POWER",
        117 => "KPEQUAL",
        119 => "PAUSE",
        127 => "MENU",
        128 => "STOP",
        138 => "HELP",
        139 => "MENU",
        140 => "CALC",
        142 => "SLEEP",
        143 => "WAKEUP",
        150 => "WWW",
        152 => "SCREENLOCK",
        155 => "MAIL",
        156 => "BOOKMARKS",
        157 => "COMPUTER",
        158 => "BACK",
        159 => "FORWARD",
        161 => "EJECTCD",
        163 => "NEXTSONG",
        164 => "PLAYPAUSE",
        165 => "PREVIOUSSONG",
        166 => "STOPCD",
        171 => "CONFIG",
        172 => "HOMEPAGE",
        173 => "REFRESH",
        183 => "F13",
        184 => "F14",
        185 => "F15",
        186 => "F16",
        187 => "F17",
        188 => "F18",
        189 => "F19",
        190 => "F20",
        191 => "F21",
        192 => "F22",
        193 => "F23",
        194 => "F24",
        200 => "PLAYCD",
        201 => "PAUSECD",
        205 => "SUSPEND",
        207 => "PLAY",
        208 => "FASTFORWARD",
        210 => "PRINT",
        212 => "CAMERA",
        215 => "EMAIL",
        217 => "SEARCH",
        224 => "BRIGHTNESSDOWN",
        225 => "BRIGHTNESSUP",
        226 => "MEDIA",
        240 => "UNKNOWN",
        _ => return None,
    })
}

/// Turns key events into tokens: a character as typed, or a name ("ENTER", "WIN+R",
/// "CTRL+SHIFT+ESC"). Honours Shift and Caps Lock; Ctrl/Alt/Win make a combo.
#[derive(Default)]
pub struct Keys {
    down: Vec<u16>,
    caps: bool,
    /// A modifier pressed with nothing else since: released alone it is a key of its own
    /// (WIN on its own opens the Start menu).
    lone: Option<u16>,
}

impl Keys {
    fn held(&self, m: Mod) -> bool {
        self.down.iter().any(|&k| modifier(k) == Some(m))
    }

    /// The token for one event, if it is a key press worth showing.
    pub fn feed(&mut self, ev: &Event) -> Option<String> {
        if ev.typ != EV_KEY || is_mouse_button(ev.code) || is_other_button(ev.code) {
            return None;
        }
        let code = ev.code;
        match ev.value {
            0 => {
                self.down.retain(|&k| k != code);
                if self.lone == Some(code) {
                    self.lone = None;
                    return match modifier(code) {
                        Some(Mod::Win) => Some("WIN".into()),
                        Some(Mod::Ctrl) => Some("CTRL".into()),
                        Some(Mod::Alt) => Some("ALT".into()),
                        _ => None,
                    };
                }
                None
            }
            1 => {
                if !self.down.contains(&code) && self.down.len() < 32 {
                    self.down.push(code);
                }
                if modifier(code).is_some() {
                    self.lone = Some(code);
                    return None;
                }
                self.lone = None;
                Some(self.token(code))
            }
            _ => None, // autorepeat
        }
    }

    fn token(&mut self, code: u16) -> String {
        let shift = self.held(Mod::Shift);
        let (ctrl, alt, win) = (
            self.held(Mod::Ctrl),
            self.held(Mod::Alt),
            self.held(Mod::Win),
        );
        if code == KEY_CAPSLOCK {
            self.caps = !self.caps;
        }
        let combo = ctrl || alt || win;
        if !combo {
            let upper = shift ^ (self.caps && is_letter(code));
            if let Some(c) = printable(code, upper) {
                return c.to_string();
            }
        }
        let name = match printable(code, false) {
            Some(' ') => "SPACE".to_string(),
            Some(c) => c.to_ascii_uppercase().to_string(),
            None => key_name(code)
                .map(str::to_string)
                .unwrap_or_else(|| format!("KEYCODE_{code}")),
        };
        let mut parts: Vec<&str> = Vec::new();
        if ctrl {
            parts.push("CTRL");
        }
        if shift {
            parts.push("SHIFT");
        }
        if alt {
            parts.push("ALT");
        }
        if win {
            parts.push("WIN");
        }
        parts.push(&name);
        parts.join("+")
    }
}

/// Pointer activity between two summaries.
#[derive(Default)]
pub struct Mouse {
    dx: i64,
    dy: i64,
    wheel: i64,
    clicks: u32,
    abs: u32,
    any: bool,
}

impl Mouse {
    /// Takes the pointer part of an event; `true` if it was one.
    pub fn feed(&mut self, ev: &Event) -> bool {
        match ev.typ {
            EV_REL => {
                let v = i64::from(ev.value);
                match ev.code {
                    0 => self.dx = self.dx.saturating_add(v),
                    1 => self.dy = self.dy.saturating_add(v),
                    8 | 6 => self.wheel = self.wheel.saturating_add(v),
                    _ => {}
                }
                self.any = true;
                true
            }
            EV_ABS => {
                self.abs = self.abs.saturating_add(1);
                self.any = true;
                true
            }
            EV_KEY if is_mouse_button(ev.code) => {
                if ev.value == 1 {
                    self.clicks = self.clicks.saturating_add(1);
                }
                self.any = true;
                true
            }
            _ => false,
        }
    }

    /// `moved dx,dy, N click(s)` (plus wheel/absolute counts when there were any).
    pub fn take(&mut self) -> Option<String> {
        if !self.any {
            return None;
        }
        let mut s = format!("moved {},{}", self.dx, self.dy);
        if self.clicks > 0 {
            s.push_str(&format!(", {} click(s)", self.clicks));
        }
        if self.wheel != 0 {
            s.push_str(&format!(", wheel {}", self.wheel));
        }
        if self.abs > 0 {
            s.push_str(&format!(", {} absolute event(s)", self.abs));
        }
        *self = Mouse::default();
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: u16, value: i32) -> Event {
        Event {
            typ: EV_KEY,
            code,
            value,
        }
    }

    fn tap(k: &mut Keys, code: u16) -> Option<String> {
        let t = k.feed(&key(code, 1));
        assert!(k.feed(&key(code, 0)).is_none() || modifier(code).is_some());
        t
    }

    #[test]
    fn events_round_trip() {
        let mut b = encode_event(EV_KEY, 30, 1).to_vec();
        b.extend(encode_event(EV_SYN, 0, 0));
        b.extend([1, 2, 3]); // partial tail
        let e = parse_events(&b);
        assert_eq!(
            e,
            vec![
                key(30, 1),
                Event {
                    typ: 0,
                    code: 0,
                    value: 0
                }
            ]
        );
        let led = led_events(true);
        let e = parse_events(&led);
        assert_eq!(
            e[0],
            Event {
                typ: EV_LED,
                code: LED_CAPSL,
                value: 1
            }
        );
        assert_eq!(
            e[1],
            Event {
                typ: EV_LED,
                code: LED_NUML,
                value: 1
            }
        );
        assert_eq!(e[2].typ, EV_SYN);
    }

    #[test]
    fn typing_with_shift() {
        let mut k = Keys::default();
        let mut typed = String::new();
        // "Hi!" then ENTER
        k.feed(&key(KEY_LEFTSHIFT, 1));
        typed.push_str(&tap(&mut k, 35).unwrap());
        k.feed(&key(KEY_LEFTSHIFT, 0));
        typed.push_str(&tap(&mut k, 23).unwrap());
        k.feed(&key(KEY_RIGHTSHIFT, 1));
        typed.push_str(&tap(&mut k, 2).unwrap());
        k.feed(&key(KEY_RIGHTSHIFT, 0));
        assert_eq!(typed, "Hi!");
        assert_eq!(tap(&mut k, 28).unwrap(), "ENTER");
        assert_eq!(tap(&mut k, 57).unwrap(), " ");
        assert_eq!(tap(&mut k, 15).unwrap(), "TAB");
        assert_eq!(tap(&mut k, 14).unwrap(), "BACKSPACE");
        assert_eq!(tap(&mut k, 1).unwrap(), "ESC");
        assert_eq!(tap(&mut k, 103).unwrap(), "UP");
        assert_eq!(tap(&mut k, 88).unwrap(), "F12");
        assert_eq!(tap(&mut k, 53).unwrap(), "/");
        k.feed(&key(KEY_LEFTSHIFT, 1));
        assert_eq!(tap(&mut k, 53).unwrap(), "?");
        assert_eq!(tap(&mut k, 15).unwrap(), "SHIFT+TAB");
        k.feed(&key(KEY_LEFTSHIFT, 0));
        // Autorepeat adds nothing.
        assert!(k.feed(&key(30, 1)).is_some());
        assert!(k.feed(&key(30, 2)).is_none());
        k.feed(&key(30, 0));
    }

    #[test]
    fn combos() {
        let mut k = Keys::default();
        k.feed(&key(KEY_LEFTMETA, 1));
        assert_eq!(tap(&mut k, 19).unwrap(), "WIN+R");
        k.feed(&key(KEY_LEFTMETA, 0));
        k.feed(&key(KEY_LEFTCTRL, 1));
        k.feed(&key(KEY_LEFTALT, 1));
        assert_eq!(tap(&mut k, 20).unwrap(), "CTRL+ALT+T");
        k.feed(&key(KEY_LEFTALT, 0));
        k.feed(&key(KEY_LEFTSHIFT, 1));
        assert_eq!(tap(&mut k, 1).unwrap(), "CTRL+SHIFT+ESC");
        assert_eq!(tap(&mut k, 2).unwrap(), "CTRL+SHIFT+1");
        k.feed(&key(KEY_LEFTSHIFT, 0));
        assert_eq!(tap(&mut k, 57).unwrap(), "CTRL+SPACE");
        assert_eq!(tap(&mut k, 12).unwrap(), "CTRL+-");
        k.feed(&key(KEY_LEFTCTRL, 0));
        k.feed(&key(KEY_RIGHTALT, 1));
        assert_eq!(tap(&mut k, 62).unwrap(), "ALT+F4");
        assert_eq!(tap(&mut k, 79).unwrap(), "ALT+KP1");
        k.feed(&key(KEY_RIGHTALT, 0));
        // Win pressed and released alone.
        k.feed(&key(KEY_RIGHTMETA, 1));
        assert_eq!(k.feed(&key(KEY_RIGHTMETA, 0)).as_deref(), Some("WIN"));
        // Shift alone says nothing.
        k.feed(&key(KEY_LEFTSHIFT, 1));
        assert_eq!(k.feed(&key(KEY_LEFTSHIFT, 0)), None);
    }

    #[test]
    fn caps_lock_and_consumer_keys() {
        let mut k = Keys::default();
        assert_eq!(tap(&mut k, KEY_CAPSLOCK).unwrap(), "CAPSLOCK");
        assert_eq!(tap(&mut k, 30).unwrap(), "A");
        assert_eq!(tap(&mut k, 2).unwrap(), "1");
        k.feed(&key(KEY_LEFTSHIFT, 1));
        assert_eq!(tap(&mut k, 30).unwrap(), "a");
        k.feed(&key(KEY_LEFTSHIFT, 0));
        tap(&mut k, KEY_CAPSLOCK);
        assert_eq!(tap(&mut k, 30).unwrap(), "a");
        for (code, name) in [
            (115, "VOLUMEUP"),
            (140, "CALC"),
            (150, "WWW"),
            (155, "MAIL"),
            (217, "SEARCH"),
            (116, "POWER"),
            (142, "SLEEP"),
            (164, "PLAYPAUSE"),
        ] {
            assert_eq!(tap(&mut k, code).unwrap(), name);
        }
        assert_eq!(tap(&mut k, 0x2FF).unwrap(), "KEYCODE_767");
        // Mouse and gamepad buttons are not keys.
        assert!(k.feed(&key(0x110, 1)).is_none());
        assert!(k.feed(&key(0x130, 1)).is_none());
        // Hostile codes don't grow state without bound.
        for c in 400..1000 {
            k.feed(&key(c, 1));
        }
        assert!(k.down.len() <= 32);
    }

    #[test]
    fn keys_are_batched_never_dropped() {
        let mut b = KeyBatch::default();
        assert!(b.take().is_none());
        b.push("a".into());
        assert_eq!(b.take(), Some(("KEY", vec!["a".to_string()])));
        assert!(b.take().is_none());
        let mut k = Keys::default();
        let mut typed = 0;
        for i in 0..1000u32 {
            let code = [30u16, 48, 46, 57, 28][i as usize % 5];
            if let Some(t) = k.feed(&key(code, 1)) {
                b.push(t);
                typed += 1;
            }
            k.feed(&key(code, 0));
        }
        assert!(b.full());
        let (kind, toks) = b.take().unwrap();
        assert_eq!(kind, "KEYS");
        assert_eq!(toks.len(), typed);
        assert_eq!(&toks[..5], &["a", "b", "c", " ", "ENTER"]);
        assert!(toks.iter().all(|t| !t.contains(['\t', '\r', '\n'])));
        assert!(is_syn_dropped(&Event {
            typ: EV_SYN,
            code: SYN_DROPPED,
            value: 0
        }));
        assert!(!is_syn_dropped(&Event {
            typ: EV_SYN,
            code: 0,
            value: 0
        }));
    }

    #[test]
    fn mouse_summary() {
        let mut m = Mouse::default();
        assert_eq!(m.take(), None);
        for (code, v) in [(0, 5), (1, -3), (0, 10)] {
            assert!(m.feed(&Event {
                typ: EV_REL,
                code,
                value: v
            }));
        }
        assert!(m.feed(&key(0x110, 1)));
        assert!(m.feed(&key(0x110, 0)));
        assert!(m.feed(&key(0x111, 1)));
        assert!(!m.feed(&key(30, 1)));
        assert_eq!(m.take().unwrap(), "moved 15,-3, 2 click(s)");
        assert_eq!(m.take(), None);
        m.feed(&Event {
            typ: EV_REL,
            code: 8,
            value: -1,
        });
        assert_eq!(m.take().unwrap(), "moved 0,0, wheel -1");
        m.feed(&Event {
            typ: EV_REL,
            code: 0,
            value: i32::MAX,
        });
        m.feed(&Event {
            typ: EV_REL,
            code: 0,
            value: i32::MAX,
        });
        assert!(m.take().unwrap().starts_with("moved 4294967294,0"));
    }
}
