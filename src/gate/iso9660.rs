//! CD/DVD images, read-only: lists the files of an ISO 9660 volume under the names Windows
//! shows (Joliet when present, else the primary ISO 9660 names; Rock Ridge names are reported
//! alongside, never used). BadUSB devices emulate a CD-ROM (SCSI device type 5) to put an
//! autorun launcher in front of the user; this shows what that disc holds without Windows
//! mounting it. A UDF tree (what Windows mounts on a bridge disc) is detected, not parsed.
//!
//! Pure: every byte comes through `Sectors` (2048-byte sectors) and is treated as hostile.
//! Reads are bounded (per directory and in total), every index is checked, and the directory
//! walk has depth, entry and loop limits. Nothing here can panic on device data.
//!
//! Spec: ECMA-119 (ISO 9660), Joliet (Microsoft 1995), IEEE P1281 SUSP / P1282 Rock Ridge.

use std::collections::HashSet;

/// Bytes per sector on a CD/DVD.
pub const SECTOR: u64 = 2048;

/// Where the image is read from: 2048-byte sectors. A closure
/// `|lba: u64, count: u32| -> Result<Vec<u8>, String>` is one too.
pub trait Sectors {
    /// `count` sectors from `lba`, exactly `count * 2048` bytes.
    fn read_2048(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String>;
}

impl<F: FnMut(u64, u32) -> Result<Vec<u8>, String>> Sectors for F {
    fn read_2048(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String> {
        self(lba, count)
    }
}

/// One file or folder on the disc.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IsoEntry {
    /// `\DIR\NAME.EXT`, version suffix (`;1`) removed.
    pub path: String,
    pub dir: bool,
    pub size: u64,
    /// The "existence" bit: Windows does not show it.
    pub hidden: bool,
    /// Recording date as stored, `YYYY-MM-DD HH:MM`.
    pub modified: Option<String>,
    /// "executable", "script", "shortcut", "autorun", "double-extension", "rtl-override",
    /// "hidden-dir": always from the name Windows shows (`path`).
    pub flags: Vec<&'static str>,
    /// The Rock Ridge name (what Linux and macOS show), when it differs from the listed one.
    /// Information only: Windows ignores Rock Ridge.
    pub rr_name: Option<String>,
}

/// What the volume descriptors say.
#[derive(Clone, Debug, Default)]
pub struct IsoVolume {
    /// The disc label (Joliet's when present).
    pub volume_id: String,
    pub system_id: String,
    pub publisher: String,
    pub preparer: String,
    pub application: String,
    /// Volume creation date, `YYYY-MM-DD HH:MM`.
    pub created: Option<String>,
    /// Volume size in 2048-byte sectors, as the descriptor claims it.
    pub sectors: u64,
    /// Logical block size (512, 1024 or 2048).
    pub block_size: u32,
    pub joliet: bool,
    /// Rock Ridge names found on the primary tree (only looked for without Joliet). They are
    /// reported per entry ([`IsoEntry::rr_name`]), never listed: Windows ignores them.
    pub rock_ridge: bool,
    /// An El Torito boot record is present.
    pub bootable: bool,
    /// UDF descriptors follow the ISO ones (a UDF bridge disc). Windows mounts the UDF side;
    /// only the ISO side is listed here, so the listing may not be what Windows shows.
    pub udf: bool,
    /// The volume descriptors were not all looked at (a read failed, or there were more than
    /// this reader looks at), so a UDF tree after them would go unnoticed: why.
    pub descriptors_incomplete: Option<String>,
    /// Which names are listed: "Joliet" or "ISO 9660" (what Windows shows either way).
    pub tree: &'static str,
    root: Dir,
    rr_skip: usize,
}

/// Bounds for one listing.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_entries: usize,
    pub max_depth: usize,
    pub max_read_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_entries: 2_000_000,
            max_depth: 64,
            max_read_bytes: 16 << 30,
        }
    }
}

/// How a listing went.
#[derive(Clone, Debug, Default)]
pub struct Listing {
    /// Entries emitted.
    pub entries: usize,
    /// Something was not listed: a limit, an unreadable or oversized folder, an over-long path.
    pub truncated: bool,
    /// Why, for each thing not listed (at most 32; `truncated` is set whenever one is added).
    pub incomplete: Vec<String>,
    /// Bytes read from the device.
    pub read_bytes: u64,
    /// Anything odd: loops, unreadable directories, limits hit (at most 32).
    pub notes: Vec<String>,
}

/// Largest directory read (a real one with 5000 entries is well under 1 MiB).
const MAX_DIR_BYTES: u32 = 64 << 20;
/// Volume descriptors looked at, from sector 16.
const MAX_DESCRIPTORS: u64 = 64;
const MAX_NOTES: usize = 1024;
const MAX_PATH: usize = 1024;
const MAX_NAME: usize = 255;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Dir {
    /// Byte offset on the disc.
    off: u64,
    len: u32,
}

fn le16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2)
        .map(|x| u16::from_le_bytes([x[0], x[1]]))
        .unwrap_or(0)
}

fn le32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
        .unwrap_or(0)
}

/// Reads byte ranges through `Sectors`, within the volume and a total budget.
struct Reader<'a> {
    dev: &'a mut dyn Sectors,
    read: u64,
    max: u64,
    /// Volume end in bytes (0 = unknown).
    end: u64,
}

impl Reader<'_> {
    fn sectors(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String> {
        let want = count as u64 * SECTOR;
        if self.read.saturating_add(want) > self.max {
            return Err("read budget used up".into());
        }
        let mut out = Vec::with_capacity(want as usize);
        let mut at = lba;
        let mut left = count;
        while left > 0 {
            // At most 32 sectors (64 KiB) per device read.
            let n = left.min(32);
            let b = self.dev.read_2048(at, n)?;
            if b.len() != n as usize * SECTOR as usize {
                return Err(format!("short read at sector {at}"));
            }
            out.extend_from_slice(&b);
            at += n as u64;
            left -= n;
        }
        self.read += want;
        Ok(out)
    }

    /// `len` bytes at byte offset `off`.
    fn bytes(&mut self, off: u64, len: u32) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = off.checked_add(len as u64).ok_or("extent out of range")?;
        if self.end > 0 && end > self.end {
            return Err("extent past the end of the volume".into());
        }
        let first = off / SECTOR;
        let count =
            u32::try_from((end - 1) / SECTOR - first + 1).map_err(|_| "extent too large")?;
        let b = self.sectors(first, count)?;
        let start = (off - first * SECTOR) as usize;
        b.get(start..start + len as usize)
            .map(|s| s.to_vec())
            .ok_or_else(|| "extent out of range".into())
    }
}

/// One directory record, borrowed from the directory's bytes.
struct Rec<'a> {
    extent: u32,
    ear: u8,
    size: u32,
    date: &'a [u8],
    flags: u8,
    ident: &'a [u8],
    su: &'a [u8],
}

/// `b` starts at a record; `None` if it is not a well-formed one.
fn record(b: &[u8]) -> Option<Rec<'_>> {
    let len = *b.first()? as usize;
    if len < 34 || len > b.len() {
        return None;
    }
    let b = &b[..len];
    let n = b[32] as usize;
    if n == 0 || 33 + n > len {
        return None;
    }
    let su_at = (33 + n + usize::from(n % 2 == 0)).min(len);
    Some(Rec {
        extent: le32(b, 2),
        ear: b[1],
        size: le32(b, 10),
        date: &b[18..25],
        flags: b[25],
        ident: &b[33..33 + n],
        su: &b[su_at..],
    })
}

/// Seven-byte recording date (years since 1900, month, day, hour, minute, ...).
fn rec_date(d: &[u8]) -> Option<String> {
    let (y, mo, da, h, mi) = (
        *d.first()? as u32 + 1900,
        *d.get(1)?,
        *d.get(2)?,
        *d.get(3)?,
        *d.get(4)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || h > 23 || mi > 59 {
        return None;
    }
    Some(format!("{y:04}-{mo:02}-{da:02} {h:02}:{mi:02}"))
}

/// Seventeen-byte descriptor date (`YYYYMMDDHHMMSScc` digits, then a zone byte).
fn vd_date(d: &[u8]) -> Option<String> {
    let s = d.get(..12)?;
    if !s.iter().all(u8::is_ascii_digit) || s.iter().all(|&c| c == b'0') {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> u32 {
        s[r].iter().fold(0, |a, &c| a * 10 + (c - b'0') as u32)
    };
    let (mo, da, h, mi) = (n(4..6), n(6..8), n(8..10), n(10..12));
    if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || h > 23 || mi > 59 {
        return None;
    }
    Some(format!("{:04}-{mo:02}-{da:02} {h:02}:{mi:02}", n(0..4)))
}

fn ucs2be(b: &[u8]) -> String {
    let units = b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
    char::decode_utf16(units)
        .map(|c| c.unwrap_or('\u{FFFD}'))
        .collect()
}

/// A descriptor text field: trailing spaces and NULs removed, control characters replaced.
fn text(b: &[u8], joliet: bool) -> String {
    let s = if joliet {
        ucs2be(b)
    } else {
        b.iter().map(|&c| c as char).collect()
    };
    clean(s.trim_end_matches([' ', '\0']).trim_start())
}

/// Control characters and path separators replaced: a name must not fake a path or break a
/// line. Direction overrides are kept (they are flagged, and the UI shows them escaped).
pub fn clean(s: &str) -> String {
    s.chars()
        .take(MAX_NAME)
        .map(|c| {
            if c.is_control() || c == '\\' || c == '/' {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// A file identifier as stored: version suffix removed, ISO's trailing dot removed.
fn ident_name(ident: &[u8], joliet: bool) -> String {
    let mut s = if joliet {
        ucs2be(ident)
    } else {
        ident.iter().map(|&c| c as char).collect::<String>()
    };
    if let Some(i) = s.rfind(';') {
        if s[i + 1..].chars().all(|c| c.is_ascii_digit()) {
            s.truncate(i);
        }
    }
    if !joliet && s.len() > 1 && s.ends_with('.') {
        s.pop();
    }
    s
}

const EXECUTABLE: &[&str] = &["exe", "scr", "com", "pif", "msi", "dll", "cpl"];
const SCRIPT: &[&str] = &[
    "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
];
const SHORTCUT: &[&str] = &["lnk", "url", "library-ms", "searchconnector-ms"];
/// Extensions a double-extension name pretends to have.
const DECOY: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png",
    "gif", "bmp", "mp3", "mp4", "avi", "mov", "mkv", "wav", "zip", "rar", "7z", "htm", "html",
];

/// What a name says about a file: the same flags as the mass-storage reader. Direction
/// overrides (U+202E, also U+202B and U+2067) reverse how the extension is displayed.
pub fn name_flags(name: &str, dir: bool, hidden: bool) -> Vec<&'static str> {
    let mut f = Vec::new();
    if !dir {
        // Windows ignores trailing dots and spaces: "x.exe. " runs as x.exe.
        let lower = name.trim_end_matches(['.', ' ']).to_lowercase();
        if let Some((stem, ext)) = lower.rsplit_once('.') {
            let exe = EXECUTABLE.contains(&ext);
            let script = SCRIPT.contains(&ext);
            let link = SHORTCUT.contains(&ext);
            if exe {
                f.push("executable");
            }
            if script {
                f.push("script");
            }
            if link {
                f.push("shortcut");
            }
            if lower == "autorun.inf" {
                f.push("autorun");
            }
            if (exe || script || link)
                && stem
                    .trim_end()
                    .rsplit_once('.')
                    .is_some_and(|(_, inner)| DECOY.contains(&inner.trim()))
            {
                f.push("double-extension");
            }
        }
    } else if hidden {
        f.push("hidden-dir");
    }
    if name.contains(['\u{202E}', '\u{202B}', '\u{2067}']) {
        f.push("rtl-override");
    }
    f
}

/// System Use Sharing Protocol entries of one record: the Rock Ridge name (NM, with
/// continuation areas followed at most twice), and whether SUSP/Rock Ridge markers appear.
#[derive(Default)]
struct Susp {
    name: Option<String>,
    sp_skip: Option<usize>,
    rock_ridge: bool,
}

fn susp(su: &[u8], rd: &mut Reader, bs: u64) -> Susp {
    let mut out = Susp::default();
    let mut name: Vec<u8> = Vec::new();
    let mut name_done = false;
    let mut area: Vec<u8> = su.to_vec();
    for _hop in 0..3 {
        let mut next: Option<(u64, u32)> = None;
        let mut p = 0usize;
        let mut steps = 0;
        while p + 4 <= area.len() && steps < 256 {
            steps += 1;
            let len = area[p + 2] as usize;
            if len < 4 || p + len > area.len() {
                break;
            }
            let e = &area[p..p + len];
            match &e[0..2] {
                b"SP" if len >= 7 && e[4] == 0xBE && e[5] == 0xEF => {
                    out.sp_skip = Some(e[6] as usize)
                }
                b"ER" if len >= 8 => {
                    let n = e[4] as usize;
                    let id = e.get(8..8 + n).unwrap_or(&[]);
                    let id = String::from_utf8_lossy(id);
                    if id.contains("RRIP") || id.contains("1282") {
                        out.rock_ridge = true;
                    }
                }
                b"RR" | b"PX" | b"TF" => out.rock_ridge = true,
                b"NM" if len >= 5 && !name_done => {
                    out.rock_ridge = true;
                    let flags = e[4];
                    if flags & 0x06 == 0 {
                        name.extend_from_slice(&e[5..]);
                    }
                    if flags & 0x01 == 0 {
                        name_done = true;
                    }
                }
                b"CE" if len >= 28 => {
                    let (blk, off, n) = (le32(e, 4) as u64, le32(e, 12) as u64, le32(e, 20));
                    next = Some((blk.saturating_mul(bs).saturating_add(off), n.min(2048)));
                }
                b"ST" => break,
                _ => {}
            }
            p += len;
        }
        match next {
            Some((off, n)) if n >= 4 => match rd.bytes(off, n) {
                Ok(b) => area = b,
                Err(_) => break,
            },
            _ => break,
        }
    }
    if !name.is_empty() && name.len() <= 1024 {
        out.name = Some(String::from_utf8_lossy(&name).into_owned());
    }
    out
}

/// Reads the volume descriptors (sector 16 on). `Err` if this is not an ISO 9660 volume.
pub fn open(dev: &mut dyn Sectors) -> Result<IsoVolume, String> {
    let mut rd = Reader {
        dev,
        read: 0,
        max: 4 << 20,
        end: 0,
    };
    let mut v = IsoVolume::default();
    let mut pvd: Option<Vec<u8>> = None;
    let mut svd: Option<Vec<u8>> = None;
    let mut ended = false;
    // Whether the descriptor sequence was seen to its end (a terminator, or a sector that is
    // not a descriptor): otherwise a UDF tree after the last one looked at would go unseen.
    let mut seen_end = false;
    for lba in 16..16 + MAX_DESCRIPTORS {
        let s = match rd.sectors(lba, 1) {
            Ok(s) => s,
            Err(e) if pvd.is_none() && svd.is_none() => {
                return Err(format!("no volume descriptor ({e})"));
            }
            Err(e) => {
                v.descriptors_incomplete = Some(format!(
                    "volume descriptor at sector {lba} not read ({e}): a UDF tree would go unseen"
                ));
                seen_end = true;
                break;
            }
        };
        let id = &s[1..6];
        if id != b"CD001" {
            // A UDF volume recognition sequence may follow (or replace) the ISO descriptors.
            match id {
                b"BEA01" | b"BOOT2" | b"CDW02" => continue,
                b"NSR02" | b"NSR03" => {
                    v.udf = true;
                    continue;
                }
                b"TEA01" => {
                    seen_end = true;
                    break;
                }
                _ if pvd.is_none() && svd.is_none() => {
                    return Err(if v.udf {
                        "UDF only (no ISO 9660 side): not listed".into()
                    } else {
                        "not an ISO 9660 volume".into()
                    });
                }
                _ => {
                    seen_end = true;
                    break;
                }
            }
        }
        if ended {
            continue;
        }
        match s[0] {
            0 if s.get(7..30) == Some(b"EL TORITO SPECIFICATION".as_slice()) => v.bootable = true,
            1 if pvd.is_none() => pvd = Some(s),
            2 if svd.is_none()
                && s[88] == 0x25
                && s[89] == 0x2F
                && matches!(s[90], 0x40 | 0x43 | 0x45) =>
            {
                svd = Some(s)
            }
            255 => ended = true,
            _ => {}
        }
    }
    if !seen_end {
        v.descriptors_incomplete = Some(format!(
            "more than {MAX_DESCRIPTORS} volume descriptors: later ones (a UDF tree, say) not looked at"
        ));
    }
    let joliet = svd.is_some();
    let d = match (&svd, &pvd) {
        (Some(d), _) | (None, Some(d)) => d,
        (None, None) => return Err("not an ISO 9660 volume".into()),
    };
    let bs = match le16(d, 128) {
        b @ (512 | 1024 | 2048) => b as u32,
        _ => 2048,
    };
    v.block_size = bs;
    v.joliet = joliet;
    v.volume_id = text(&d[40..72], joliet);
    v.system_id = text(&d[8..40], joliet);
    v.publisher = text(&d[318..446], joliet);
    v.preparer = text(&d[446..574], joliet);
    v.application = text(&d[574..702], joliet);
    v.created = vd_date(&d[813..830]);
    let space = le32(d, 80) as u64 * bs as u64;
    v.sectors = space.div_ceil(SECTOR);
    let root = record(&d[156..190]).ok_or("no root directory record")?;
    v.root = Dir {
        off: (root.extent as u64 + root.ear as u64) * bs as u64,
        len: root.size,
    };
    v.tree = if joliet { "Joliet" } else { "ISO 9660" };
    // Rock Ridge names sit on the primary tree; they are only compared with the primary names
    // (Windows lists Joliet when present, the primary names otherwise, never Rock Ridge).
    // Look for SUSP "SP" in the root's "." record.
    if !joliet {
        rd.end = space;
        let first = v.root.len.clamp(34, 2048);
        if let Ok(b) = rd.bytes(v.root.off, first) {
            if let Some(dot) = record(&b) {
                let s = susp(dot.su, &mut rd, bs as u64);
                if let Some(skip) = s.sp_skip {
                    if s.rock_ridge {
                        v.rock_ridge = true;
                        v.rr_skip = skip;
                    }
                }
            }
        }
    }
    Ok(v)
}

fn add_note(out: &mut Listing, s: String) {
    if out.notes.len() < MAX_NOTES {
        out.notes.push(s);
    }
}

/// Something was not listed: always marks the listing truncated, and keeps the reason (the
/// first [`MAX_NOTES`]).
fn cut(out: &mut Listing, s: String) {
    out.truncated = true;
    if out.incomplete.len() < MAX_NOTES {
        out.incomplete.push(s);
    }
}

/// Lists every file and folder (pre-order, each folder before its contents) within `limits`.
pub fn list(
    dev: &mut dyn Sectors,
    vol: &IsoVolume,
    limits: &Limits,
    emit: &mut dyn FnMut(IsoEntry),
) -> Listing {
    let bs = vol.block_size.max(512) as u64;
    let mut rd = Reader {
        dev,
        read: 0,
        max: limits.max_read_bytes,
        end: vol.sectors.saturating_mul(SECTOR),
    };
    let mut out = Listing::default();
    let mut visited: HashSet<u64> = HashSet::new();
    visited.insert(vol.root.off);
    let mut stack: Vec<(Dir, String, usize)> = vec![(vol.root, String::new(), 0)];
    let mut depth_noted = false;
    let mut dirs_read = 0usize;
    'walk: while let Some((d, path, depth)) = stack.pop() {
        dirs_read += 1;
        if dirs_read > limits.max_entries.saturating_add(1) {
            cut(
                &mut out,
                format!(
                    "more than {} folders: the rest not read",
                    limits.max_entries
                ),
            );
            break;
        }
        let shown = if path.is_empty() { "\\" } else { path.as_str() };
        let len = if d.len > MAX_DIR_BYTES {
            cut(
                &mut out,
                format!(
                    "folder {shown}: claims {} bytes, only the first {} read",
                    d.len, MAX_DIR_BYTES
                ),
            );
            MAX_DIR_BYTES
        } else {
            d.len
        };
        let data = match rd.bytes(d.off, len) {
            Ok(b) => b,
            Err(e) => {
                cut(&mut out, format!("folder {shown}: not read ({e})"));
                if e.contains("budget") {
                    break;
                }
                continue;
            }
        };
        // Children of this folder, multi-extent files merged.
        let mut kids: Vec<(IsoEntry, Option<Dir>, bool)> = Vec::new();
        let mut p = 0usize;
        let mut steps = 0usize;
        while p < data.len() {
            if steps >= 65_536 {
                cut(
                    &mut out,
                    format!("folder {shown}: more than 65536 records, the rest not read"),
                );
                break;
            }
            steps += 1;
            let l = data[p] as usize;
            let in_sector = p % SECTOR as usize;
            // Records never cross a sector; a zero length pads to the next one.
            if l == 0 || in_sector + l > SECTOR as usize {
                p = p - in_sector + SECTOR as usize;
                continue;
            }
            let Some(r) = record(&data[p..]) else {
                p = p - in_sector + SECTOR as usize;
                continue;
            };
            p += l;
            if r.ident == [0] || r.ident == [1] {
                continue; // "." and ".."
            }
            // The name Windows shows: Joliet's, else the primary one. Never Rock Ridge's.
            let name = clean(&ident_name(r.ident, vol.joliet));
            let name = if name.is_empty() { "?".into() } else { name };
            let rr_name = if vol.rock_ridge {
                let su = r.su.get(vol.rr_skip..).unwrap_or(&[]);
                susp(su, &mut rd, bs)
                    .name
                    .map(|n| clean(&n))
                    .filter(|n| !n.is_empty() && *n != name)
            } else {
                None
            };
            let dir = r.flags & 0x02 != 0;
            let hidden = r.flags & 0x01 != 0;
            let more = r.flags & 0x80 != 0;
            let full = format!("{path}\\{name}");
            // The next piece of a multi-extent file: one entry, sizes added.
            if let Some(last) = kids.last_mut() {
                if last.2 && last.1.is_none() && !dir && last.0.path == full {
                    last.0.size = last.0.size.saturating_add(r.size as u64);
                    last.2 = more;
                    continue;
                }
            }
            let e = IsoEntry {
                flags: name_flags(&name, dir, hidden),
                path: full,
                dir,
                size: if dir { 0 } else { r.size as u64 },
                hidden,
                modified: rec_date(r.date),
                rr_name,
            };
            let sub = dir.then(|| Dir {
                off: (r.extent as u64)
                    .saturating_add(r.ear as u64)
                    .saturating_mul(bs),
                len: r.size,
            });
            kids.push((e, sub, more && !dir));
        }
        let mut subdirs = Vec::new();
        for (e, sub, _) in kids {
            if out.entries >= limits.max_entries {
                cut(
                    &mut out,
                    format!("stopped at {} entries", limits.max_entries),
                );
                break 'walk;
            }
            let p = e.path.clone();
            emit(e);
            out.entries += 1;
            let Some(sub) = sub else { continue };
            if !visited.insert(sub.off) {
                add_note(
                    &mut out,
                    format!(
                        "folder {p} points back at a folder already listed (loop): not followed"
                    ),
                );
                continue;
            }
            if depth + 1 >= limits.max_depth {
                if !depth_noted {
                    cut(
                        &mut out,
                        format!("folders deeper than {} levels not listed", limits.max_depth),
                    );
                    depth_noted = true;
                }
                out.truncated = true;
                continue;
            }
            if p.len() > MAX_PATH {
                cut(
                    &mut out,
                    format!(
                        "folder {p}: path longer than {MAX_PATH} bytes, its contents not listed"
                    ),
                );
                continue;
            }
            subdirs.push((sub, p, depth + 1));
        }
        // Reversed so the first folder is listed first.
        stack.extend(subdirs.into_iter().rev());
    }
    out.read_bytes = rd.read;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(Vec<u8>);

    impl Sectors for Mem {
        fn read_2048(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String> {
            let s = lba.checked_mul(2048).ok_or("overflow")? as usize;
            let e = s + count as usize * 2048;
            self.0
                .get(s..e)
                .map(|b| b.to_vec())
                .ok_or_else(|| format!("sector {lba} past the end"))
        }
    }

    fn both32(v: u32) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&v.to_le_bytes());
        b[4..].copy_from_slice(&v.to_be_bytes());
        b
    }

    fn rec(ident: &[u8], extent: u32, size: u32, flags: u8, su: &[u8]) -> Vec<u8> {
        let pad = usize::from(ident.len() % 2 == 0);
        let len = 33 + ident.len() + pad + su.len();
        let mut r = vec![0u8; len];
        r[0] = len as u8;
        r[2..10].copy_from_slice(&both32(extent));
        r[10..18].copy_from_slice(&both32(size));
        r[18..25].copy_from_slice(&[126, 12, 15, 10, 30, 0, 0]); // 2026-12-15 10:30
        r[25] = flags;
        r[28] = 1;
        r[31] = 1;
        r[32] = ident.len() as u8;
        r[33..33 + ident.len()].copy_from_slice(ident);
        r[33 + ident.len() + pad..].copy_from_slice(su);
        r
    }

    fn ucs(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_be_bytes()).collect()
    }

    fn vd(kind: u8, volid: &[u8], root: &[u8], joliet: bool, space: u32) -> Vec<u8> {
        let mut s = vec![0u8; 2048];
        s[0] = kind;
        s[1..6].copy_from_slice(b"CD001");
        s[6] = 1;
        s[8..72].fill(if joliet { 0 } else { b' ' });
        s[40..40 + volid.len()].copy_from_slice(volid);
        s[80..88].copy_from_slice(&both32(space));
        if joliet {
            s[88..91].copy_from_slice(&[0x25, 0x2F, 0x45]);
        }
        s[120] = 1;
        s[123] = 1;
        s[124] = 1;
        s[127] = 1;
        s[128..130].copy_from_slice(&2048u16.to_le_bytes());
        s[130..132].copy_from_slice(&2048u16.to_be_bytes());
        s[156..156 + root.len()].copy_from_slice(root);
        s[813..829].copy_from_slice(b"2026121509150000");
        s[881] = 1;
        s
    }

    fn put(img: &mut Vec<u8>, lba: usize, recs: &[Vec<u8>]) {
        let need = (lba + 1) * 2048;
        if img.len() < need {
            img.resize(need, 0);
        }
        img[lba * 2048..need].fill(0);
        let mut p = lba * 2048;
        for r in recs {
            img[p..p + r.len()].copy_from_slice(r);
            p += r.len();
        }
    }

    fn dots(own: u32, parent: u32) -> [Vec<u8>; 2] {
        [
            rec(&[0], own, 2048, 2, &[]),
            rec(&[1], parent, 2048, 2, &[]),
        ]
    }

    /// PVD at 16, Joliet SVD at 17, terminator at 18; primary tree at 20-21, Joliet tree at
    /// 22-23.
    fn image(with_joliet: bool) -> Vec<u8> {
        let mut img = vec![0u8; 30 * 2048];
        let space = 30;
        let pvd = vd(1, b"MY_DISC", &rec(&[0], 20, 2048, 2, &[]), false, space);
        img[16 * 2048..17 * 2048].copy_from_slice(&pvd);
        let mut term = vec![0u8; 2048];
        term[0] = 255;
        term[1..6].copy_from_slice(b"CD001");
        term[6] = 1;
        if with_joliet {
            let svd = vd(
                2,
                &ucs("My Disc"),
                &rec(&[0], 22, 2048, 2, &[]),
                true,
                space,
            );
            img[17 * 2048..18 * 2048].copy_from_slice(&svd);
            img[18 * 2048..19 * 2048].copy_from_slice(&term);
        } else {
            img[17 * 2048..18 * 2048].copy_from_slice(&term);
        }
        let [a, b] = dots(20, 20);
        put(
            &mut img,
            20,
            &[
                a,
                b,
                rec(b"AUTORUN.INF;1", 24, 40, 0, &[]),
                rec(b"DOCS", 21, 2048, 2, &[]),
                rec(b"SETUP.EXE;1", 24, 1000, 0, &[]),
            ],
        );
        let [a, b] = dots(21, 20);
        put(&mut img, 21, &[a, b, rec(b"README.;1", 24, 12, 0, &[])]);
        let [a, b] = dots(22, 22);
        put(
            &mut img,
            22,
            &[
                a,
                b,
                rec(&ucs("autorun.inf;1"), 24, 40, 0, &[]),
                rec(&ucs("Docs"), 23, 2048, 2, &[]),
                rec(&ucs("Invoice.pdf.exe;1"), 24, 284_160, 1, &[]),
                rec(&ucs("Setup.exe;1"), 24, 1000, 0, &[]),
            ],
        );
        let [a, b] = dots(23, 22);
        put(
            &mut img,
            23,
            &[
                a,
                b,
                rec(&ucs("Read me.txt;1"), 24, 12, 0, &[]),
                rec(&ucs("run.lnk;1"), 24, 900, 0, &[]),
                rec(&ucs("photo\u{202E}gpj.scr;1"), 24, 900, 0, &[]),
            ],
        );
        img
    }

    fn scan(img: Vec<u8>, limits: &Limits) -> (Result<IsoVolume, String>, Vec<IsoEntry>, Listing) {
        let mut m = Mem(img);
        let mut got = Vec::new();
        let v = open(&mut m);
        let l = match &v {
            Ok(v) => list(&mut m, v, limits, &mut |e| got.push(e)),
            Err(_) => Listing::default(),
        };
        (v, got, l)
    }

    fn find<'a>(v: &'a [IsoEntry], p: &str) -> &'a IsoEntry {
        v.iter()
            .find(|e| e.path == p)
            .unwrap_or_else(|| panic!("{p} not in {v:#?}"))
    }

    #[test]
    fn lists_joliet_names_when_present() {
        let (v, got, l) = scan(image(true), &Limits::default());
        let v = v.unwrap();
        assert!(v.joliet);
        assert_eq!(v.tree, "Joliet");
        assert_eq!(v.volume_id, "My Disc");
        assert_eq!(v.created.as_deref(), Some("2026-12-15 09:15"));
        assert_eq!(v.sectors, 30);
        assert!(!l.truncated, "{:?}", l.notes);
        assert_eq!(got.len(), 7, "{got:#?}");
        // Pre-order: the folder before its contents.
        let pos = |p: &str| got.iter().position(|e| e.path == p).unwrap();
        assert!(pos("\\Docs") < pos("\\Docs\\Read me.txt"));
        let a = find(&got, "\\autorun.inf");
        assert_eq!(a.flags, vec!["autorun"]);
        assert_eq!(a.size, 40);
        assert_eq!(a.modified.as_deref(), Some("2026-12-15 10:30"));
        let inv = find(&got, "\\Invoice.pdf.exe");
        assert!(inv.hidden);
        assert_eq!(inv.flags, vec!["executable", "double-extension"]);
        assert_eq!(find(&got, "\\Setup.exe").flags, vec!["executable"]);
        let d = find(&got, "\\Docs");
        assert!(d.dir && d.flags.is_empty());
        assert!(find(&got, "\\Docs\\Read me.txt").flags.is_empty());
        assert_eq!(find(&got, "\\Docs\\run.lnk").flags, vec!["shortcut"]);
        assert_eq!(
            find(&got, "\\Docs\\photo\u{202E}gpj.scr").flags,
            vec!["executable", "rtl-override"]
        );
    }

    #[test]
    fn lists_primary_names_without_joliet() {
        let (v, got, _) = scan(image(false), &Limits::default());
        let v = v.unwrap();
        assert_eq!(v.tree, "ISO 9660");
        assert_eq!(v.volume_id, "MY_DISC");
        let paths: Vec<&str> = got.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["\\AUTORUN.INF", "\\DOCS", "\\SETUP.EXE", "\\DOCS\\README"]
        );
        assert_eq!(got[0].flags, vec!["autorun"]);
    }

    #[test]
    fn rock_ridge_names_are_reported_not_listed() {
        let mut img = image(false);
        let mut sp = vec![b'S', b'P', 7, 1, 0xBE, 0xEF, 0];
        let id = b"RRIP_1991A";
        sp.extend_from_slice(&[b'E', b'R', (8 + id.len()) as u8, 1, id.len() as u8, 0, 0, 1]);
        sp.extend_from_slice(id);
        let nm = |flags: u8, s: &str| {
            let mut e = vec![b'N', b'M', (5 + s.len()) as u8, 1, flags];
            e.extend_from_slice(s.as_bytes());
            e
        };
        let mut long = nm(1, "Long Name ");
        long.extend(nm(0, "Here.ps1"));
        put(
            &mut img,
            20,
            &[
                rec(&[0], 20, 2048, 2, &sp),
                rec(&[1], 20, 2048, 2, &[]),
                rec(b"LONGNAME.PS1;1", 24, 10, 0, &long),
                rec(b"PLAIN.TXT;1", 24, 10, 0, &[]),
            ],
        );
        let (v, got, _) = scan(img, &Limits::default());
        let v = v.unwrap();
        assert!(v.rock_ridge);
        // Windows ignores Rock Ridge: the primary name is listed, flags come from it.
        assert_eq!(v.tree, "ISO 9660");
        assert_eq!(got[0].path, "\\LONGNAME.PS1");
        assert_eq!(got[0].flags, vec!["script"]);
        assert_eq!(got[0].rr_name.as_deref(), Some("Long Name Here.ps1"));
        assert_eq!(got[1].path, "\\PLAIN.TXT");
        assert_eq!(got[1].rr_name, None);
    }

    /// A Rock Ridge name can say one thing and the name Windows shows another: the listing and
    /// its flags follow Windows.
    #[test]
    fn a_rock_ridge_name_cannot_hide_what_windows_shows() {
        let mut img = image(false);
        let mut sp = vec![b'S', b'P', 7, 1, 0xBE, 0xEF, 0];
        sp.extend_from_slice(&[b'R', b'R', 5, 1, 0x81]);
        let nm = |s: &str| {
            let mut e = vec![b'N', b'M', (5 + s.len()) as u8, 1, 0];
            e.extend_from_slice(s.as_bytes());
            e
        };
        put(
            &mut img,
            20,
            &[
                rec(&[0], 20, 2048, 2, &sp),
                rec(&[1], 20, 2048, 2, &[]),
                // Linux sees a harmless text file; Windows runs SETUP.EXE.
                rec(b"SETUP.EXE;1", 24, 10, 0, &nm("readme.txt")),
                // And the other way round.
                rec(b"README.TXT;1", 24, 10, 0, &nm("payload.exe")),
            ],
        );
        let (v, got, _) = scan(img, &Limits::default());
        assert!(v.unwrap().rock_ridge);
        let setup = find(&got, "\\SETUP.EXE");
        assert_eq!(setup.flags, vec!["executable"]);
        assert_eq!(setup.rr_name.as_deref(), Some("readme.txt"));
        let readme = find(&got, "\\README.TXT");
        assert!(readme.flags.is_empty());
        assert_eq!(readme.rr_name.as_deref(), Some("payload.exe"));
    }

    #[test]
    fn a_udf_bridge_is_detected() {
        let mut img = image(true);
        // After the ISO terminator (18): BEA01, NSR02, TEA01.
        for (lba, id) in [(19usize, b"BEA01"), (20, b"NSR02"), (21, b"TEA01")] {
            img[lba * 2048..(lba + 1) * 2048].fill(0);
            img[lba * 2048 + 1..lba * 2048 + 6].copy_from_slice(id);
        }
        // (Only the descriptors are read here; the primary tree's sectors are overwritten.)
        let mut m = Mem(img);
        let v = open(&mut m).unwrap();
        assert!(v.udf);
        assert_eq!(v.descriptors_incomplete, None);
        // Without the bridge: no UDF.
        let v = open(&mut Mem(image(true))).unwrap();
        assert!(!v.udf);
        assert_eq!(v.descriptors_incomplete, None);
    }

    #[test]
    fn unseen_descriptors_are_reported() {
        // The image ends right after the PVD: what follows can't be read.
        let mut img = image(false);
        img.truncate(17 * 2048);
        let v = open(&mut Mem(img)).unwrap();
        assert!(v.descriptors_incomplete.is_some());
        // 64 primary descriptors in a row and no terminator.
        let mut img = image(false);
        img.resize(100 * 2048, 0);
        let pvd = img[16 * 2048..17 * 2048].to_vec();
        for lba in 17..90 {
            img[lba * 2048..(lba + 1) * 2048].copy_from_slice(&pvd);
        }
        let v = open(&mut Mem(img)).unwrap();
        assert!(
            v.descriptors_incomplete
                .as_deref()
                .is_some_and(|w| w.contains("more than")),
            "{:?}",
            v.descriptors_incomplete
        );
    }

    #[test]
    fn unread_and_oversized_folders_make_it_incomplete() {
        // \DOCS points past the end of the volume: not read.
        let mut img = image(false);
        let [a, b] = dots(20, 20);
        put(
            &mut img,
            20,
            &[
                a,
                b,
                rec(b"DOCS", 29, 4096, 2, &[]),
                rec(b"X.TXT;1", 24, 1, 0, &[]),
            ],
        );
        let (_, got, l) = scan(img, &Limits::default());
        assert!(got.iter().any(|e| e.path == "\\DOCS"));
        assert!(l.truncated);
        assert!(
            l.incomplete.iter().any(|w| w.contains("DOCS")),
            "{:?}",
            l.incomplete
        );
        // A folder claiming more than MAX_DIR_BYTES.
        let mut img = image(false);
        let [a, b] = dots(20, 20);
        put(
            &mut img,
            20,
            &[a, b, rec(b"BIG", 21, MAX_DIR_BYTES + 1, 2, &[])],
        );
        img[16 * 2048 + 80..16 * 2048 + 88].copy_from_slice(&both32(4000));
        let (_, _, l) = scan(img, &Limits::default());
        assert!(l.truncated);
        assert!(
            l.incomplete.iter().any(|w| w.contains("BIG")),
            "{:?}",
            l.incomplete
        );
        // A clean disc is not incomplete.
        let (_, _, l) = scan(image(true), &Limits::default());
        assert!(
            !l.truncated && l.incomplete.is_empty(),
            "{:?}",
            l.incomplete
        );
    }

    #[test]
    fn over_long_paths_make_it_incomplete() {
        // Nested folders with 100-character Joliet names of 3-byte characters: the path passes
        // 1024 bytes at the fourth level.
        let mut img = image(true);
        let long: String = "\u{20AC}".repeat(100);
        for k in 0..8u32 {
            let lba = 22 + k;
            let [a, b] = dots(lba, lba.saturating_sub(1).max(22));
            put(
                &mut img,
                lba as usize,
                &[a, b, rec(&ucs(&long), lba + 1, 2048, 2, &[])],
            );
        }
        img.resize(40 * 2048, 0);
        for at in [16usize, 17] {
            img[at * 2048 + 80..at * 2048 + 88].copy_from_slice(&both32(40));
        }
        let (_, _, l) = scan(img, &Limits::default());
        assert!(l.truncated);
        assert!(
            l.incomplete.iter().any(|w| w.contains("longer than")),
            "{:?}",
            l.incomplete
        );
    }

    #[test]
    fn multi_extent_files_are_one_entry() {
        let mut img = image(false);
        let [a, b] = dots(20, 20);
        put(
            &mut img,
            20,
            &[
                a,
                b,
                rec(b"BIG.ISO;1", 24, 4000, 0x80, &[]),
                rec(b"BIG.ISO;1", 25, 1000, 0, &[]),
            ],
        );
        let (_, got, _) = scan(img, &Limits::default());
        assert_eq!(got.len(), 1, "{got:#?}");
        assert_eq!(got[0].size, 5000);
    }

    #[test]
    fn garbage_is_rejected_without_panicking() {
        // Pseudo-random bytes.
        let mut x = 0x2545_F491u32;
        let junk: Vec<u8> = (0..40 * 2048)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        assert!(scan(junk, &Limits::default()).0.is_err());
        assert!(scan(vec![0xFF; 40 * 2048], &Limits::default()).0.is_err());
        assert!(scan(vec![0; 40 * 2048], &Limits::default()).0.is_err());
        assert!(scan(vec![0; 100], &Limits::default()).0.is_err());
        assert!(scan(Vec::new(), &Limits::default()).0.is_err());
        // Sector 16 says CD001 and nothing else is sane.
        let mut img = vec![0xA5u8; 20 * 2048];
        img[16 * 2048 + 1..16 * 2048 + 6].copy_from_slice(b"CD001");
        img[16 * 2048] = 1;
        let (_, got, _) = scan(img, &Limits::default());
        assert!(got.len() < 100);
        // A failing reader.
        let mut fail = |_: u64, _: u32| -> Result<Vec<u8>, String> { Err("gone".into()) };
        assert!(open(&mut fail).is_err());
        // A reader that returns the wrong amount.
        let mut short = |_: u64, _: u32| -> Result<Vec<u8>, String> { Ok(vec![0; 10]) };
        assert!(open(&mut short).is_err());
    }

    #[test]
    fn loops_are_not_followed() {
        let mut img = image(false);
        let [a, b] = dots(20, 20);
        // \SELF points at the root; \A\B points back at \A.
        put(
            &mut img,
            20,
            &[
                a,
                b,
                rec(b"SELF", 20, 2048, 2, &[]),
                rec(b"A", 21, 2048, 2, &[]),
            ],
        );
        let [a, b] = dots(21, 20);
        put(&mut img, 21, &[a, b, rec(b"B", 21, 2048, 2, &[])]);
        let (_, got, l) = scan(img, &Limits::default());
        let paths: Vec<&str> = got.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["\\SELF", "\\A", "\\A\\B"]);
        assert_eq!(l.notes.iter().filter(|n| n.contains("loop")).count(), 2);
    }

    #[test]
    fn absurd_extents_and_records_are_contained() {
        let mut img = image(false);
        let [a, b] = dots(20, 20);
        let mut short = rec(b"X", 24, 1, 0, &[]);
        short[0] = 20; // record length shorter than a record
        put(
            &mut img,
            20,
            &[
                a,
                b,
                rec(b"HUGE", 0xFFFF_FFF0, 0xFFFF_FFFF, 2, &[]),
                rec(b"FAR", 0x7FFF_FFFF, 2048, 2, &[]),
                rec(b"ZERO", 0, 0, 2, &[]),
                rec(b"BIGFILE.BIN;1", 0xFFFF_FFFF, 0xFFFF_FFFF, 0, &[]),
                short,
            ],
        );
        let (_, got, l) = scan(img.clone(), &Limits::default());
        assert!(got.iter().any(|e| e.path == "\\HUGE"));
        assert_eq!(find(&got, "\\BIGFILE.BIN").size, 0xFFFF_FFFF);
        // Folders that could not be read (or only in part) leave the listing incomplete.
        assert!(l.truncated);
        assert!(
            l.incomplete.iter().any(|n| n.contains("HUGE")),
            "{:?}",
            l.incomplete
        );
        assert!(l.read_bytes < 1 << 20);
        // A root directory claiming 4 GiB, and a block size of 0.
        img[16 * 2048 + 156 + 10..16 * 2048 + 156 + 14].copy_from_slice(&u32::MAX.to_le_bytes());
        img[16 * 2048 + 128..16 * 2048 + 130].copy_from_slice(&0u16.to_le_bytes());
        let (v, _, l) = scan(img.clone(), &Limits::default());
        assert_eq!(v.unwrap().block_size, 2048);
        assert!(l.read_bytes <= MAX_DIR_BYTES as u64);
        // A tiny read budget.
        let (_, _, l) = scan(
            image(true),
            &Limits {
                max_read_bytes: 2048,
                ..Limits::default()
            },
        );
        assert!(l.truncated && l.read_bytes <= 2048);
    }

    #[test]
    fn depth_and_entry_limits_hold() {
        // A chain of 30 nested folders: D\D\D...
        let mut img = image(false);
        for k in 0..30u32 {
            let lba = 20 + k;
            let [a, b] = dots(lba, lba.saturating_sub(1).max(20));
            put(
                &mut img,
                lba as usize,
                &[a, b, rec(b"D", lba + 1, 2048, 2, &[])],
            );
        }
        img.resize(60 * 2048, 0);
        img[16 * 2048 + 80..16 * 2048 + 88].copy_from_slice(&both32(60));
        let (_, got, l) = scan(
            img,
            &Limits {
                max_depth: 16,
                ..Limits::default()
            },
        );
        assert_eq!(got.len(), 16);
        assert!(l.truncated);
        // Many files, few allowed.
        let mut img = image(false);
        let [a, b] = dots(20, 20);
        let mut recs = vec![a, b];
        for i in 0..40 {
            recs.push(rec(format!("F{i:02}.TXT;1").as_bytes(), 24, 1, 0, &[]));
        }
        put(&mut img, 20, &recs);
        let (_, got, l) = scan(
            img,
            &Limits {
                max_entries: 10,
                ..Limits::default()
            },
        );
        assert_eq!(got.len(), 10);
        assert!(l.truncated);
    }

    #[test]
    fn random_corruption_never_panics() {
        let base = image(true);
        let mut x = 0x1234_5678u32;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        for _ in 0..1500 {
            let mut img = base.clone();
            for _ in 0..(1 + rnd() % 12) {
                let at = 16 * 2048 + (rnd() as usize % (8 * 2048));
                img[at] = rnd() as u8;
            }
            let _ = scan(img, &Limits::default());
        }
    }

    #[test]
    fn flags_follow_the_storage_reader() {
        assert_eq!(name_flags("AUTORUN.INF", false, false), vec!["autorun"]);
        assert_eq!(name_flags("a.PS1", false, false), vec!["script"]);
        assert_eq!(name_flags("x.exe. ", false, false), vec!["executable"]);
        assert_eq!(
            name_flags("cv.docx      .scr", false, false),
            vec!["executable", "double-extension"]
        );
        assert_eq!(name_flags("jquery.min.js", false, false), vec!["script"]);
        assert_eq!(
            name_flags("Drive.library-ms", false, false),
            vec!["shortcut"]
        );
        assert!(name_flags("photo.jpg", false, true).is_empty());
        assert_eq!(name_flags("x.exe", true, true), vec!["hidden-dir"]);
        assert_eq!(ident_name(b"FILE.TXT;1", false), "FILE.TXT");
        assert_eq!(ident_name(b"NOEXT.;1", false), "NOEXT");
        assert_eq!(clean("a\\b/c\nd"), "a?b?c?d");
    }
}
