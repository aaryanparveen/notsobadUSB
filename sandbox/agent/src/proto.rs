//! The line protocol to the host: `NSBU\t<KIND>\t<field>\t<field>...\n`, one event per line,
//! written whole under one lock and flushed. Fields never contain a tab, CR or LF.
//!
//! From the host: `ATTACH`, `STOP` and `NUDGE`, one per line.

use std::io::Write;
use std::sync::Mutex;

pub const PREFIX: &str = "NSBU";

/// A field as it goes on the wire: tabs and line breaks become spaces.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\t' | '\r' | '\n' => ' ',
            c => c,
        })
        .collect()
}

/// One complete line, without the trailing newline.
pub fn format_line(kind: &str, fields: &[&str]) -> String {
    let mut l =
        String::with_capacity(8 + kind.len() + fields.iter().map(|f| f.len() + 1).sum::<usize>());
    l.push_str(PREFIX);
    l.push('\t');
    l.push_str(&clean(kind));
    for f in fields {
        l.push('\t');
        l.push_str(&clean(f));
    }
    l
}

/// Upper-case hex, no separators (the host's `PKT`/`FRAME` data format).
pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Standard base64 with padding.
pub fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        s.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    s
}

/// Device-supplied bytes as text: printable ASCII as is, everything else (and `\`) as `\xNN`.
pub fn escape(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len());
    for &x in b {
        if (0x20..0x7F).contains(&x) && x != b'\\' {
            s.push(x as char);
        } else {
            s.push_str(&format!("\\x{x:02X}"));
        }
    }
    s
}

/// A device-supplied string (sysfs vendor/model, USB strings): control characters dropped,
/// trimmed, at most `max` characters.
pub fn tidy(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Attach,
    Stop,
    Nudge,
    Unknown(String),
}

/// One line from the host. `None` for a blank line.
pub fn parse_command(line: &str) -> Option<Command> {
    let t = line.trim_matches(|c: char| c.is_whitespace() || c == '\0');
    if t.is_empty() {
        return None;
    }
    Some(match t.to_ascii_uppercase().as_str() {
        "ATTACH" => Command::Attach,
        "STOP" => Command::Stop,
        "NUDGE" => Command::Nudge,
        _ => Command::Unknown(t.chars().take(64).collect()),
    })
}

/// Splits a byte stream into command lines (`\n` or `\r`), at most `max` bytes each.
#[derive(Default)]
pub struct LineSplitter {
    buf: Vec<u8>,
}

impl LineSplitter {
    pub fn feed(&mut self, data: &[u8], max: usize) -> Vec<String> {
        let mut out = Vec::new();
        for &b in data {
            if b == b'\n' || b == b'\r' {
                if !self.buf.is_empty() {
                    out.push(String::from_utf8_lossy(&self.buf).into_owned());
                    self.buf.clear();
                }
            } else if self.buf.len() < max {
                self.buf.push(b);
            }
        }
        out
    }
}

/// The one writer every thread goes through.
pub struct Out {
    w: Mutex<Box<dyn Write + Send>>,
}

impl Out {
    pub fn new(w: Box<dyn Write + Send>) -> Out {
        Out { w: Mutex::new(w) }
    }

    /// `NSBU\t<kind>\t<fields...>`, flushed.
    pub fn emit(&self, kind: &str, fields: &[&str]) {
        self.raw(&format_line(kind, fields));
    }

    pub fn status(&self, text: &str) {
        self.emit("STATUS", &[text]);
    }

    pub fn error(&self, text: &str) {
        self.emit("ERROR", &[text]);
    }

    /// A line that is already in protocol form (no newline inside).
    pub fn raw(&self, line: &str) {
        let mut l = String::with_capacity(line.len() + 1);
        l.push_str(line);
        l.push('\n');
        let mut w = match self.w.lock() {
            Ok(w) => w,
            Err(p) => p.into_inner(),
        };
        let _ = w.write_all(l.as_bytes());
        let _ = w.flush();
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A writer the tests can read back.
    #[derive(Clone, Default)]
    pub struct Sink(pub Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Sink {
        pub fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    #[test]
    fn fields_are_cleaned_and_prefixed() {
        assert_eq!(clean("a\tb\r\nc"), "a b  c");
        assert_eq!(
            format_line("FILE", &["0", "\\evil\tname\n.exe", ""]),
            "NSBU\tFILE\t0\t\\evil name .exe\t"
        );
        assert_eq!(format_line("STATUS", &["ready"]), "NSBU\tSTATUS\tready");
        let s = Sink::default();
        let o = Out::new(Box::new(s.clone()));
        o.emit("KEY", &["\t"]);
        o.status("x\ny");
        assert_eq!(s.text(), "NSBU\tKEY\t \nNSBU\tSTATUS\tx y\n");
    }

    #[test]
    fn hex_base64_escape() {
        assert_eq!(hex(&[0x00, 0xAB, 0x7f]), "00AB7F");
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(&[0xFF, 0xEE, 0xDD, 0xCC]), "/+7dzA==");
        assert_eq!(
            escape(b"ok \\ \x00\x1b\xff\t"),
            "ok \\x5C \\x00\\x1B\\xFF\\x09"
        );
        assert_eq!(tidy("  San\u{7}Disk \n", 64), "SanDisk");
    }

    #[test]
    fn commands() {
        assert_eq!(parse_command("ATTACH\r"), Some(Command::Attach));
        assert_eq!(parse_command(" stop "), Some(Command::Stop));
        assert_eq!(parse_command("NUDGE"), Some(Command::Nudge));
        assert_eq!(parse_command("   "), None);
        assert_eq!(
            parse_command("rm -rf"),
            Some(Command::Unknown("rm -rf".into()))
        );
        let mut sp = LineSplitter::default();
        assert_eq!(sp.feed(b"ATT", 16), Vec::<String>::new());
        assert_eq!(sp.feed(b"ACH\r\nNUDGE\n\nST", 16), vec!["ATTACH", "NUDGE"]);
        assert_eq!(sp.feed(b"OP\n", 16), vec!["STOP"]);
        // Overlong lines are cut, not grown without bound.
        let long = vec![b'A'; 1000];
        sp.feed(&long, 16);
        assert_eq!(sp.feed(b"\n", 16), vec!["A".repeat(16)]);
    }
}
