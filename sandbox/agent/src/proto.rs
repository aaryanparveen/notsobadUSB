//! The line protocol to the host: `NSBU\t<KIND>\t<field>\t<field>...\n`, one event per line,
//! written whole under one lock and flushed. Fields never contain a tab, CR or LF.
//!
//! From the host: `ATTACH <busid> <vid:pid>`, `STOP` and `NUDGE`, one per line.
//!
//! End-of-run proof: `HEARTBEAT <n>` every 2 s (written ahead of any queue of other lines),
//! and on STOP `FINAL <n>`, n = the lines written after the `ready` STATUS line. The host
//! counts what it received and calls the run incomplete when they differ.

use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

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

/// The one device the host shares for this run: its USB/IP bus id and its VID:PID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub busid: String,
    pub vid: u16,
    pub pid: u16,
}

impl Target {
    pub fn vid_pid(&self) -> String {
        format!("{:04x}:{:04x}", self.vid, self.pid)
    }

    /// `1-4` and `0483:5740`: a bus id of digits, `-` and `.`, and four hex digits each.
    pub fn parse(busid: &str, vid_pid: &str) -> Result<Target, String> {
        let ok_bus = !busid.is_empty()
            && busid.len() < 32
            && busid
                .bytes()
                .all(|c| c.is_ascii_digit() || c == b'-' || c == b'.')
            && busid.bytes().any(|c| c.is_ascii_digit());
        if !ok_bus {
            return Err(format!("bad bus id {:?}", escape(busid.as_bytes())));
        }
        let hex4 = |s: &str| {
            (s.len() == 4 && s.bytes().all(|c| c.is_ascii_hexdigit()))
                .then(|| u16::from_str_radix(s, 16).ok())
                .flatten()
        };
        let (v, p) = vid_pid
            .split_once(':')
            .and_then(|(v, p)| Some((hex4(v)?, hex4(p)?)))
            .ok_or_else(|| format!("bad VID:PID {:?}", escape(vid_pid.as_bytes())))?;
        Ok(Target {
            busid: busid.to_string(),
            vid: v,
            pid: p,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Attach exactly this device (nothing else the host may export).
    Attach(Target),
    Stop,
    Nudge,
    /// A known command with unusable arguments.
    Bad(String),
    Unknown(String),
}

/// One line from the host. `None` for a blank line.
pub fn parse_command(line: &str) -> Option<Command> {
    let t = line.trim_matches(|c: char| c.is_whitespace() || c == '\0');
    if t.is_empty() {
        return None;
    }
    let mut words = t.split_whitespace();
    let verb = words.next().unwrap_or("").to_ascii_uppercase();
    let args: Vec<&str> = words.collect();
    Some(match (verb.as_str(), args.as_slice()) {
        ("ATTACH", [busid, vid_pid]) => match Target::parse(busid, vid_pid) {
            Ok(t) => Command::Attach(t),
            Err(e) => Command::Bad(format!("ATTACH: {e}")),
        },
        ("ATTACH", _) => Command::Bad("ATTACH needs <busid> <vid:pid>".into()),
        ("STOP", []) => Command::Stop,
        ("NUDGE", []) => Command::Nudge,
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

type Writer = Box<dyn Write + Send>;

/// The one writer every thread goes through. Counts the lines it wrote whole.
pub struct Out {
    w: Mutex<Writer>,
    lines: AtomicU64,
    /// `lines` right after the `ready` line (FINAL counts from there).
    mark: AtomicU64,
    hb_due: AtomicBool,
    hb_seq: AtomicU64,
}

impl Out {
    pub fn new(w: Writer) -> Out {
        Out {
            w: Mutex::new(w),
            lines: AtomicU64::new(0),
            mark: AtomicU64::new(0),
            hb_due: AtomicBool::new(false),
            hb_seq: AtomicU64::new(0),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Writer> {
        self.w.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Writes one line with the lock held; counts it if it went out whole.
    fn put(&self, w: &mut Writer, line: &str) {
        let mut l = String::with_capacity(line.len() + 1);
        l.push_str(line);
        l.push('\n');
        if w.write_all(l.as_bytes()).and_then(|_| w.flush()).is_ok() {
            self.lines.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// A due heartbeat goes out now (lock held).
    fn put_heartbeat(&self, w: &mut Writer) {
        if self.hb_due.swap(false, Ordering::AcqRel) {
            let n = self.hb_seq.fetch_add(1, Ordering::AcqRel) + 1;
            self.put(w, &format_line("HEARTBEAT", &[&n.to_string()]));
        }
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
        let mut w = self.lock();
        self.put(&mut w, line);
        self.put_heartbeat(&mut w);
    }

    /// HEARTBEAT: written now if the writer is free, else by whoever holds it, right after
    /// its line. A busy link can't hold heartbeats back behind a queue of other lines.
    pub fn heartbeat(&self) {
        self.hb_due.store(true, Ordering::Release);
        let w = match self.w.try_lock() {
            Ok(w) => Some(w),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        };
        if let Some(mut w) = w {
            self.put_heartbeat(&mut w);
        }
    }

    /// The `ready` STATUS line; FINAL counts the lines written after it.
    pub fn ready(&self) {
        let mut w = self.lock();
        self.put(&mut w, &format_line("STATUS", &["ready"]));
        self.mark
            .store(self.lines.load(Ordering::Acquire), Ordering::Release);
        self.put_heartbeat(&mut w);
    }

    /// `FINAL <n>`: n lines were written after `ready` and before this one.
    pub fn final_line(&self) {
        let mut w = self.lock();
        self.put_heartbeat(&mut w);
        let n = self.lines.load(Ordering::Acquire) - self.mark.load(Ordering::Acquire);
        self.put(&mut w, &format_line("FINAL", &[&n.to_string()]));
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
        assert_eq!(
            parse_command("ATTACH 1-4 0483:5740\r"),
            Some(Command::Attach(Target {
                busid: "1-4".into(),
                vid: 0x0483,
                pid: 0x5740
            }))
        );
        assert_eq!(
            parse_command("attach 2-10.3 046D:c52b").map(|c| match c {
                Command::Attach(t) => t.vid_pid(),
                _ => String::new(),
            }),
            Some("046d:c52b".into())
        );
        // No target, or a malformed one: nothing is attached.
        for bad in [
            "ATTACH",
            "ATTACH 1-4",
            "ATTACH 1-4 0483:574",
            "ATTACH 1;4 0483:5740",
            "ATTACH 1-4 0483:5740 extra",
            "ATTACH -- 0483:5740",
        ] {
            assert!(matches!(parse_command(bad), Some(Command::Bad(_))), "{bad}");
        }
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

    #[test]
    fn final_counts_the_lines_after_ready() {
        let s = Sink::default();
        let o = Out::new(Box::new(s.clone()));
        o.status("starting");
        o.heartbeat();
        o.ready();
        o.emit("KEY", &["a"]);
        o.heartbeat();
        o.emit("DETACHED", &[]);
        o.final_line();
        let text = s.text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            vec![
                "NSBU\tSTATUS\tstarting",
                "NSBU\tHEARTBEAT\t1",
                "NSBU\tSTATUS\tready",
                "NSBU\tKEY\ta",
                "NSBU\tHEARTBEAT\t2",
                "NSBU\tDETACHED",
                "NSBU\tFINAL\t3",
            ]
        );
    }

    #[test]
    fn a_heartbeat_due_while_the_writer_is_busy_follows_the_next_line() {
        let s = Sink::default();
        let o = Out::new(Box::new(s.clone()));
        {
            let _busy = o.w.lock().unwrap();
            o.heartbeat(); // can't write now
        }
        assert_eq!(s.text(), "");
        o.emit("PKT", &["x"]);
        assert_eq!(s.text(), "NSBU\tPKT\tx\nNSBU\tHEARTBEAT\t1\n");
    }
}
