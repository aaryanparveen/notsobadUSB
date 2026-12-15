//! Read-only partition-table and file-system walker for USB flash drives.
//!
//! The input is raw blocks read from a quarantined stick (Bulk-Only Transport, read-only SCSI
//! commands); the output is a stream of volumes, file entries and notes. The bytes are hostile
//! (a stick may be crafted to attack exactly this code) and the process is elevated, so: no
//! `unsafe`, every index is checked, every loop is bounded, cluster chains and directory trees
//! are checked for cycles, and every byte read from the device counts against
//! [`Limits::max_read_bytes`]. Nothing here fails hard: problems become [`Found::Note`]s and the
//! scan carries on where it can. File contents are never read, only metadata.
//!
//! Covered: MBR (primary + extended/logical chain), protective MBR + GPT (backup header as a
//! fallback), superfloppy (file system at LBA 0); FAT12/16/32, exFAT and NTFS.
//!
//! Transport contract (see [`Blocks`]): `read(lba, count)` is called with
//! `1 <= count <= max(1, READ_CHUNK_BYTES / block_size)` and `lba + count <= blocks()`; it must
//! return at least `count * block_size` bytes (extra bytes are dropped, fewer is an error).
//! Reads are random access, not sequential. Small metadata reads go through a 4 KiB page cache
//! (at most 4 MiB), so the same sector is not fetched twice while it stays cached.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};

/// Raw block access to the stick.
pub trait Blocks {
    /// Bytes per logical block (usually 512, may be 4096). Values outside 256..=65536 are refused.
    fn block_size(&self) -> u32;
    /// Total number of logical blocks.
    fn blocks(&self) -> u64;
    /// Reads `count` blocks from `lba`; must return `count * block_size` bytes.
    fn read(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String>;
}

/// Bounds for one scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Most entries reported over the whole device (all volumes together).
    pub max_entries: usize,
    /// Most path components below a volume root (`\a\b` has 2); clamped to 1..=64.
    pub max_depth: usize,
    /// Most bytes read from the device; once spent the scan stops with a note.
    pub max_read_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_entries: 5000,
            max_depth: 16,
            max_read_bytes: 64 << 20,
        }
    }
}

/// One partition (or the whole device, for a superfloppy).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    pub index: usize,
    /// First block, in device blocks.
    pub start_lba: u64,
    /// Length, in device blocks.
    pub sectors: u64,
    /// "MBR", "GPT" or "none" (superfloppy).
    pub scheme: &'static str,
    /// MBR type byte with its usual meaning, GPT type name or GUID, or "superfloppy".
    pub part_type: String,
    /// GPT partition name, if any.
    pub part_name: Option<String>,
    /// "FAT12", "FAT16", "FAT32", "exFAT", "NTFS" or "unknown".
    pub fs: &'static str,
    pub label: Option<String>,
}

/// One file or directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub volume: usize,
    /// `\dir\file.txt`; orphaned NTFS records appear under `\<orphaned>\`.
    pub path: String,
    pub dir: bool,
    pub size: u64,
    pub hidden: bool,
    pub system: bool,
    /// "YYYY-MM-DD HH:MM": local time on FAT/exFAT, UTC on NTFS.
    pub modified: Option<String>,
    /// See [`flags_for`].
    pub flags: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    Volume(Volume),
    Entry(Entry),
    Note(String),
}

/// Largest single `Blocks::read` request, in bytes (at least one block).
pub const READ_CHUNK_BYTES: u64 = 64 * 1024;

const PAGE_BYTES: u64 = 4096;
const CACHE_BYTES: u64 = 4 << 20;
const MAX_ONE_READ: u64 = 16 << 20;
const MAX_READ_ERRORS: u32 = 32;
const MAX_NOTES: usize = 256;
const HARD_MAX_DEPTH: usize = 64;
const MAX_PARTS: usize = 128;
const MAX_LOGICAL: usize = 64;
const MAX_GPT_ENTRIES: u32 = 1024;
const FAT_DIR_MAX: u64 = 2 << 20;
const EXFAT_DIR_MAX: u64 = 4 << 20;
const MAX_RUNS: usize = 4096;
const MFT_WINDOW: u64 = 256 * 1024;
const MAX_PARENT_FETCH: usize = 4096;
const NTFS_ROOT: u64 = 5;
const NTFS_FIRST_USER: u64 = 24;

/// Walks the partition table and every file system found on `dev`, reporting through `emit`.
/// Order: notes about the partition table, then per volume one `Found::Volume` followed by its
/// entries and notes. Never panics and never fails hard.
pub fn scan(dev: &mut dyn Blocks, limits: &Limits, emit: &mut dyn FnMut(Found)) {
    let bs = u64::from(dev.block_size());
    if !(256..=65536).contains(&bs) {
        emit(Found::Note(format!(
            "unsupported block size {bs}; nothing read"
        )));
        return;
    }
    let total = dev.blocks();
    if total == 0 {
        emit(Found::Note("device reports no blocks; nothing read".into()));
        return;
    }
    let mut ctx = Ctx {
        disk: Disk::new(dev, bs, total, limits.max_read_bytes),
        max_entries: limits.max_entries,
        max_depth: limits.max_depth.clamp(1, HARD_MAX_DEPTH),
        entries: 0,
        notes: 0,
        last_note: String::new(),
        out: Vec::new(),
        vol: 0,
    };
    let parts = partitions(&mut ctx);
    ctx.flush(emit);
    for (i, p) in parts.iter().enumerate() {
        ctx.vol = i;
        let (fs, label) = if ctx.disk.dead() {
            ("unknown", None)
        } else {
            walk_volume(&mut ctx, p)
        };
        emit(Found::Volume(Volume {
            index: i,
            start_lba: p.start,
            sectors: p.sectors,
            scheme: p.scheme,
            part_type: p.ptype.clone(),
            part_name: p.name.clone(),
            fs,
            label: label.and_then(tidy_label),
        }));
        ctx.flush(emit);
    }
    if ctx.disk.exhausted {
        let msg = format!(
            "read budget of {} bytes exhausted; the scan is incomplete",
            ctx.disk.budget
        );
        ctx.note(msg);
    } else if ctx.disk.errors >= MAX_READ_ERRORS {
        ctx.note("too many read errors; the scan is incomplete");
    }
    ctx.flush(emit);
}

const EXECUTABLE: &[&str] = &["exe", "scr", "com", "pif", "msi", "dll", "cpl"];
const SCRIPT: &[&str] = &[
    "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
];
const SHORTCUT: &[&str] = &["lnk", "url", "library-ms", "searchconnector-ms"];
/// Extensions a lure pretends to have in front of the real one (`invoice.pdf.exe`).
const DECOY: &[&str] = &[
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "rtf", "txt", "csv", "odt",
    "ods", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "mp3", "mp4", "avi", "mov", "mkv",
    "wav", "zip", "rar", "7z", "htm", "html", "xml",
];

/// Flags for things a BadUSB/USB worm uses: "executable", "script", "shortcut", "autorun"
/// (autorun.inf, desktop.ini at any level), "double-extension" (a decoy extension in front of a
/// risky one), "rtl-override" (U+202E in the name), "hidden-dir" (hidden or system directory at
/// the volume root). Extension checks ignore case and trailing dots/spaces (Windows strips them).
pub fn flags_for(
    name: &str,
    dir: bool,
    hidden: bool,
    system: bool,
    at_root: bool,
) -> Vec<&'static str> {
    let mut f = Vec::new();
    if !dir {
        let lower = name.to_lowercase();
        let n = lower.trim_end_matches(['.', ' ']);
        if let Some((base, ext)) = n.rsplit_once('.') {
            let kind = if EXECUTABLE.contains(&ext) {
                Some("executable")
            } else if SCRIPT.contains(&ext) {
                Some("script")
            } else if SHORTCUT.contains(&ext) {
                Some("shortcut")
            } else {
                None
            };
            if let Some(k) = kind {
                f.push(k);
                let base = base.trim_end_matches(['.', ' ']);
                if let Some((_, inner)) = base.rsplit_once('.') {
                    if DECOY.contains(&inner.trim()) {
                        f.push("double-extension");
                    }
                }
            }
        }
        if n == "autorun.inf" || n == "desktop.ini" {
            f.push("autorun");
        }
    }
    if name.contains('\u{202E}') {
        f.push("rtl-override");
    }
    if dir && at_root && (hidden || system) {
        f.push("hidden-dir");
    }
    f
}

// ------------------------------------------------------------------------------------------
// Byte helpers: out-of-range reads yield zeros, never a panic.

fn le<const N: usize>(b: &[u8], o: usize) -> [u8; N] {
    let mut a = [0u8; N];
    if let Some(s) = o.checked_add(N).and_then(|e| b.get(o..e)) {
        a.copy_from_slice(s);
    }
    a
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(le(b, o))
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(le(b, o))
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(le(b, o))
}

fn byte(b: &[u8], o: usize) -> u8 {
    b.get(o).copied().unwrap_or(0)
}

fn slice(b: &[u8], o: usize, n: usize) -> Option<&[u8]> {
    b.get(o..o.checked_add(n)?)
}

fn has_sig(b: &[u8]) -> bool {
    byte(b, 510) == 0x55 && byte(b, 511) == 0xAA
}

fn utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn utf16z(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

/// Makes a device-supplied name safe to put in a path: control characters and path separators
/// become U+FFFD (format characters such as U+202E stay, so they can be flagged).
fn clean_name(s: &str) -> String {
    s.chars()
        .take(512)
        .map(|c| {
            if c.is_control() || c == '\\' || c == '/' {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

fn tidy_label(s: String) -> Option<String> {
    let t = clean_name(&s);
    let t = t.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn trunc(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn show(path: &str) -> &str {
    if path.is_empty() { "\\" } else { path }
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

// ------------------------------------------------------------------------------------------
// Time

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

fn fmt_dt(y: i64, mo: u32, d: u32, h: u32, mi: u32) -> Option<String> {
    if !(1..=12).contains(&mo) || d == 0 || d > days_in_month(y, mo) || h > 23 || mi > 59 {
        return None;
    }
    Some(format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}"))
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian (H. Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // 0..=146096
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // 0..=399
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // 0..=365
    let mp = (5 * doy + 2) / 153; // 0..=11
    let d = doy - (153 * mp + 2) / 5 + 1; // 1..=31
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // 1..=12
    (y + i64::from(m <= 2), m as u32, d as u32)
}

/// FAT/exFAT packed date and time (local time, 2-second resolution).
fn fat_datetime(date: u16, time: u16) -> Option<String> {
    if date == 0 {
        return None;
    }
    fmt_dt(
        1980 + i64::from(date >> 9),
        u32::from((date >> 5) & 0x0F),
        u32::from(date & 0x1F),
        u32::from(time >> 11),
        u32::from((time >> 5) & 0x3F),
    )
}

fn exfat_datetime(ts: u32) -> Option<String> {
    fat_datetime((ts >> 16) as u16, ts as u16)
}

/// NTFS FILETIME (100 ns ticks since 1601-01-01 UTC).
fn filetime(ft: u64) -> Option<String> {
    if ft == 0 {
        return None;
    }
    let secs = ft / 10_000_000;
    let days = (secs / 86_400) as i64 - 134_774; // 1601-01-01 .. 1970-01-01
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    if y > 9999 {
        return None;
    }
    fmt_dt(y, m, d, (rem / 3600) as u32, ((rem % 3600) / 60) as u32)
}

// ------------------------------------------------------------------------------------------
// Device access: budget, chunking, page cache.

struct Disk<'a> {
    dev: &'a mut dyn Blocks,
    bs: u64,
    total: u64,
    page_blocks: u64,
    budget: u64,
    used: u64,
    errors: u32,
    exhausted: bool,
    cache: HashMap<u64, Vec<u8>>,
    order: VecDeque<u64>,
    cache_pages: usize,
}

impl<'a> Disk<'a> {
    fn new(dev: &'a mut dyn Blocks, bs: u64, total: u64, budget: u64) -> Self {
        let page_blocks = (PAGE_BYTES / bs).max(1);
        Disk {
            dev,
            bs,
            total,
            page_blocks,
            budget,
            used: 0,
            errors: 0,
            exhausted: false,
            cache: HashMap::new(),
            order: VecDeque::new(),
            cache_pages: (CACHE_BYTES / (page_blocks * bs)).max(16) as usize,
        }
    }

    fn page_bytes(&self) -> u64 {
        self.page_blocks * self.bs
    }

    fn dead(&self) -> bool {
        self.exhausted || self.errors >= MAX_READ_ERRORS
    }

    /// One device request (count <= READ_CHUNK_BYTES / bs, or 1).
    fn dev_read(&mut self, lba: u64, count: u64) -> Result<Vec<u8>, String> {
        if self.errors >= MAX_READ_ERRORS {
            return Err("too many read errors; giving up on the device".into());
        }
        if self.exhausted {
            return Err(format!("read budget of {} bytes exhausted", self.budget));
        }
        if count == 0 {
            return Ok(Vec::new());
        }
        let end = lba.checked_add(count).ok_or("LBA overflow")?;
        if end > self.total {
            return Err(format!(
                "read past the end of the device (LBA {lba}, {count} blocks; device has {})",
                self.total
            ));
        }
        let bytes = count.checked_mul(self.bs).ok_or("read size overflow")?;
        let n32 = u32::try_from(count).map_err(|_| "read too large")?;
        let want = usize::try_from(bytes).map_err(|_| "read too large")?;
        if self.used.saturating_add(bytes) > self.budget {
            self.exhausted = true;
            return Err(format!("read budget of {} bytes exhausted", self.budget));
        }
        self.used += bytes;
        match self.dev.read(lba, n32) {
            Ok(mut v) if v.len() >= want => {
                v.truncate(want);
                Ok(v)
            }
            Ok(v) => {
                self.errors += 1;
                Err(format!(
                    "short read at LBA {lba}: {} of {want} bytes",
                    v.len()
                ))
            }
            Err(e) => {
                self.errors += 1;
                Err(format!("read error at LBA {lba}: {}", trunc(&e, 200)))
            }
        }
    }

    /// Reads `count` blocks in chunks of at most READ_CHUNK_BYTES.
    fn read_blocks(&mut self, lba: u64, count: u64) -> Result<Vec<u8>, String> {
        let chunk = (READ_CHUNK_BYTES / self.bs).max(1);
        let cap = count
            .saturating_mul(self.bs)
            .min(MAX_ONE_READ + 2 * self.bs);
        let mut out = Vec::with_capacity(usize::try_from(cap).unwrap_or(0));
        let mut done = 0u64;
        while done < count {
            let n = chunk.min(count - done);
            let at = lba.checked_add(done).ok_or("LBA overflow")?;
            out.extend_from_slice(&self.dev_read(at, n)?);
            done += n;
        }
        Ok(out)
    }

    /// Uncached read of any byte range (at most 16 MiB).
    fn read_raw(&mut self, off: u64, len: u64) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > MAX_ONE_READ {
            return Err(format!("refusing a {len}-byte read"));
        }
        let end = off.checked_add(len).ok_or("offset overflow")?;
        let first = off / self.bs;
        let last = (end - 1) / self.bs;
        let mut buf = self.read_blocks(first, last - first + 1)?;
        let skip = (off - first * self.bs) as usize; // < bs
        let len = len as usize; // <= 16 MiB
        if buf.len() < skip + len {
            return Err("short read".into());
        }
        buf.drain(..skip);
        buf.truncate(len);
        Ok(buf)
    }

    fn insert_page(&mut self, p: u64, data: Vec<u8>) {
        if self.cache.contains_key(&p) {
            return;
        }
        while self.cache.len() >= self.cache_pages {
            match self.order.pop_front() {
                Some(old) => {
                    self.cache.remove(&old);
                }
                None => break,
            }
        }
        self.order.push_back(p);
        self.cache.insert(p, data);
    }

    /// Cached read through 4 KiB pages; large ranges fall through to `read_raw`.
    fn read_at(&mut self, off: u64, len: u64) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let pb = self.page_bytes();
        if len > pb.saturating_mul(16) {
            return self.read_raw(off, len);
        }
        let end = off.checked_add(len).ok_or("offset overflow")?;
        let p0 = off / pb;
        let p1 = (end - 1) / pb;
        if p0 == p1 {
            if let Some(pg) = self.cache.get(&p0) {
                let ps = p0 * pb;
                if let Some(x) = pg.get((off - ps) as usize..(end - ps) as usize) {
                    return Ok(x.to_vec());
                }
            }
        }
        let count = (p1 - p0 + 1) as usize; // <= 17
        let mut pages: Vec<Option<Vec<u8>>> = (0..count as u64)
            .map(|k| self.cache.get(&(p0 + k)).cloned())
            .collect();
        let mut i = 0;
        while i < count {
            if pages.get(i).is_some_and(|p| p.is_some()) {
                i += 1;
                continue;
            }
            let mut j = i;
            while pages.get(j).is_some_and(|p| p.is_none()) {
                j += 1;
            }
            let lba = (p0 + i as u64)
                .checked_mul(self.page_blocks)
                .ok_or("LBA overflow")?;
            if lba >= self.total {
                return Err(format!("read past the end of the device (LBA {lba})"));
            }
            let want = (j - i) as u64 * self.page_blocks;
            let data = self.read_blocks(lba, want.min(self.total - lba))?;
            for k in i..j {
                let s = (k - i) * pb as usize;
                let e = s.saturating_add(pb as usize).min(data.len());
                let page = data.get(s..e).map(<[u8]>::to_vec).unwrap_or_default();
                self.insert_page(p0 + k as u64, page.clone());
                if let Some(slot) = pages.get_mut(k) {
                    *slot = Some(page);
                }
            }
            i = j;
        }
        let mut out = Vec::with_capacity(len as usize);
        for (k, page) in pages.iter().enumerate() {
            let ps = (p0 + k as u64).saturating_mul(pb);
            let s = (off.max(ps) - ps) as usize;
            let e = (end.min(ps.saturating_add(pb)) - ps) as usize;
            match page.as_deref().and_then(|p| p.get(s..e)) {
                Some(x) => out.extend_from_slice(x),
                None => return Err(format!("read past the end of the device (byte {off})")),
            }
        }
        Ok(out)
    }
}

// ------------------------------------------------------------------------------------------
// Scan state

struct Ctx<'a> {
    disk: Disk<'a>,
    max_entries: usize,
    max_depth: usize,
    entries: usize,
    notes: usize,
    last_note: String,
    out: Vec<Found>,
    vol: usize,
}

impl Ctx<'_> {
    fn note(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        if msg == self.last_note {
            return;
        }
        if self.notes >= MAX_NOTES {
            if self.notes == MAX_NOTES {
                self.notes += 1;
                self.out.push(Found::Note(format!(
                    "more than {MAX_NOTES} notes; the rest are suppressed"
                )));
            }
            return;
        }
        self.notes += 1;
        self.last_note.clone_from(&msg);
        self.out.push(Found::Note(msg));
    }

    fn full(&self) -> bool {
        self.entries >= self.max_entries
    }

    /// Entries still allowed.
    fn room(&self) -> usize {
        self.max_entries.saturating_sub(self.entries)
    }

    fn stop(&self) -> bool {
        self.full() || self.disk.dead()
    }

    fn push(&mut self, e: Entry) {
        if self.full() {
            return;
        }
        self.entries += 1;
        self.out.push(Found::Entry(e));
        if self.full() {
            let msg = format!(
                "entry limit of {} reached; the listing is truncated",
                self.max_entries
            );
            self.note(msg);
        }
    }

    fn flush(&mut self, emit: &mut dyn FnMut(Found)) {
        for f in self.out.drain(..) {
            emit(f);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn make_entry(
    volume: usize,
    parent: &str,
    name: &str,
    dir: bool,
    size: u64,
    hidden: bool,
    system: bool,
    modified: Option<String>,
    depth: usize,
) -> Entry {
    Entry {
        volume,
        path: format!("{parent}\\{name}"),
        dir,
        size,
        hidden,
        system,
        modified,
        flags: flags_for(name, dir, hidden, system, depth == 1),
    }
}

// ------------------------------------------------------------------------------------------
// Partitions

struct Part {
    start: u64,
    sectors: u64,
    scheme: &'static str,
    ptype: String,
    name: Option<String>,
}

fn partitions(ctx: &mut Ctx) -> Vec<Part> {
    let s0 = match ctx.disk.read_at(0, 512) {
        Ok(v) => v,
        Err(e) => {
            ctx.note(format!("cannot read LBA 0: {e}"));
            return Vec::new();
        }
    };
    let sig = has_sig(&s0);
    if sig && detect_fs(&s0).is_some() {
        return vec![Part {
            start: 0,
            sectors: ctx.disk.total,
            scheme: "none",
            ptype: "superfloppy".into(),
            name: None,
        }];
    }
    let protective = sig && (0..4).any(|i| byte(&s0, 446 + 16 * i + 4) == 0xEE);
    let gpt_only = !sig
        && ctx.disk.total > 1
        && matches!(ctx.disk.read_at(ctx.disk.bs, 8), Ok(h) if h.as_slice() == b"EFI PART");
    if protective || gpt_only {
        if gpt_only {
            ctx.note("LBA 0 has no boot signature, but LBA 1 holds a GPT header");
        }
        if let Some(parts) = gpt(ctx) {
            return parts;
        }
        ctx.note("GPT unusable; falling back to the MBR partition entries");
    }
    if sig {
        return mbr(ctx, &s0);
    }
    ctx.note("no boot signature at LBA 0: no partition table or file system found");
    Vec::new()
}

fn add_part(
    ctx: &mut Ctx,
    parts: &mut Vec<Part>,
    start: u64,
    len: u64,
    scheme: &'static str,
    ptype: String,
    name: Option<String>,
) {
    let total = ctx.disk.total;
    if parts.len() >= MAX_PARTS {
        ctx.note(format!(
            "more than {MAX_PARTS} partitions; the rest are ignored"
        ));
        return;
    }
    if len == 0 {
        ctx.note(format!(
            "{scheme} partition at LBA {start} has zero length; skipped"
        ));
        return;
    }
    if start == 0 || start >= total {
        ctx.note(format!(
            "{scheme} partition at LBA {start} lies outside the device ({total} blocks); skipped"
        ));
        return;
    }
    if parts.iter().any(|p| p.start == start) {
        ctx.note(format!(
            "{scheme} partition at LBA {start} duplicates an earlier one; skipped"
        ));
        return;
    }
    let max = total - start;
    let len = if len > max {
        ctx.note(format!(
            "{scheme} partition at LBA {start} runs past the end of the device; clamped"
        ));
        max
    } else {
        len
    };
    parts.push(Part {
        start,
        sectors: len,
        scheme,
        ptype,
        name,
    });
}

struct MbrEnt {
    status: u8,
    ty: u8,
    start: u64,
    len: u64,
}

fn mbr_entry(s: &[u8], i: usize) -> MbrEnt {
    let o = 446 + 16 * i;
    MbrEnt {
        status: byte(s, o),
        ty: byte(s, o + 4),
        start: u64::from(u32_at(s, o + 8)),
        len: u64::from(u32_at(s, o + 12)),
    }
}

fn is_extended(t: u8) -> bool {
    matches!(t, 0x05 | 0x0F | 0x85)
}

fn mbr_type_name(t: u8) -> String {
    let n = match t {
        0x01 => "FAT12",
        0x04 | 0x06 => "FAT16",
        0x0E => "FAT16 LBA",
        0x05 => "extended",
        0x0F => "extended LBA",
        0x07 => "NTFS/exFAT",
        0x0B => "FAT32",
        0x0C => "FAT32 LBA",
        0x11 | 0x14 | 0x16 | 0x1E => "hidden FAT12/16",
        0x17 => "hidden NTFS/exFAT",
        0x1B | 0x1C => "hidden FAT32",
        0x27 => "Windows RE",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0x85 => "Linux extended",
        0x8E => "Linux LVM",
        0xA5 => "FreeBSD",
        0xA6 => "OpenBSD",
        0xAF => "HFS+",
        0xEE => "GPT protective",
        0xEF => "EFI System",
        _ => "unknown",
    };
    format!("0x{t:02X} {n}")
}

fn mbr(ctx: &mut Ctx, s0: &[u8]) -> Vec<Part> {
    let mut parts = Vec::new();
    for i in 0..4 {
        let e = mbr_entry(s0, i);
        if e.ty == 0 || e.ty == 0xEE {
            continue;
        }
        if e.status != 0 && e.status != 0x80 {
            ctx.note(format!(
                "MBR entry {}: invalid status byte 0x{:02X} (the table may be garbage)",
                i + 1,
                e.status
            ));
        }
        if is_extended(e.ty) {
            walk_ebr(ctx, e.start, &mut parts);
        } else {
            add_part(
                ctx,
                &mut parts,
                e.start,
                e.len,
                "MBR",
                mbr_type_name(e.ty),
                None,
            );
        }
    }
    if parts.is_empty() {
        ctx.note("the MBR holds no usable partition");
    }
    parts
}

fn walk_ebr(ctx: &mut Ctx, ext_start: u64, parts: &mut Vec<Part>) {
    let mut seen = HashSet::new();
    let mut ebr = ext_start;
    for _ in 0..MAX_LOGICAL {
        if ebr == 0 || ebr >= ctx.disk.total {
            ctx.note(format!(
                "extended partition entry points outside the device (LBA {ebr})"
            ));
            return;
        }
        if !seen.insert(ebr) {
            ctx.note(format!(
                "extended partition chain loops back to LBA {ebr}; stopped"
            ));
            return;
        }
        let Some(off) = ebr.checked_mul(ctx.disk.bs) else {
            return;
        };
        let s = match ctx.disk.read_at(off, 512) {
            Ok(s) => s,
            Err(e) => {
                ctx.note(format!("cannot read the EBR at LBA {ebr}: {e}"));
                return;
            }
        };
        if !has_sig(&s) {
            ctx.note(format!(
                "EBR at LBA {ebr} has no boot signature; chain stopped"
            ));
            return;
        }
        let l = mbr_entry(&s, 0);
        if l.ty != 0 && !is_extended(l.ty) {
            match ebr.checked_add(l.start) {
                Some(st) => add_part(
                    ctx,
                    parts,
                    st,
                    l.len,
                    "MBR",
                    format!("{} (logical)", mbr_type_name(l.ty)),
                    None,
                ),
                None => ctx.note("logical partition start overflows"),
            }
        }
        let n = mbr_entry(&s, 1);
        if !is_extended(n.ty) {
            return;
        }
        match ext_start.checked_add(n.start) {
            Some(x) => ebr = x,
            None => return,
        }
    }
    ctx.note(format!(
        "more than {MAX_LOGICAL} logical partitions; the rest are ignored"
    ));
}

const GPT_TYPES: &[(&str, &str)] = &[
    (
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
        "Microsoft basic data",
    ),
    ("C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "EFI System"),
    ("E3C9E316-0B5C-4DB8-817D-F92DF00215AE", "Microsoft reserved"),
    ("DE94BBA4-06D1-4D40-A16A-BFD50179D6AC", "Windows recovery"),
    ("5808C8AA-7E8F-42E0-85D2-E1E90434CFB3", "LDM metadata"),
    ("AF9B60A0-1431-4F62-BC68-3311714A69AD", "LDM data"),
    ("0FC63DAF-8483-4772-8E79-3D69D8477DE4", "Linux filesystem"),
    ("0657FD6D-A4AB-43C4-84E5-0933C84B4F4F", "Linux swap"),
    ("E6D6D379-F507-44C2-A23C-238F2A3DF928", "Linux LVM"),
    ("48465300-0000-11AA-AA11-00306543ECAC", "Apple HFS+"),
    ("7C3457EF-0000-11AA-AA11-00306543ECAC", "Apple APFS"),
    ("21686148-6449-6E6F-744E-656564454649", "BIOS boot"),
];

fn guid_str(g: &[u8]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32_at(g, 0),
        u16_at(g, 4),
        u16_at(g, 6),
        byte(g, 8),
        byte(g, 9),
        byte(g, 10),
        byte(g, 11),
        byte(g, 12),
        byte(g, 13),
        byte(g, 14),
        byte(g, 15)
    )
}

fn gpt_type_name(g: &[u8]) -> String {
    let s = guid_str(g);
    match GPT_TYPES.iter().find(|(id, _)| *id == s) {
        Some((_, name)) => (*name).to_string(),
        None => format!("GPT type {s}"),
    }
}

struct GptHdr {
    entries_lba: u64,
    count: u32,
    esize: u32,
    entries_crc: u32,
    crc_ok: bool,
}

fn gpt_header(ctx: &mut Ctx, lba: u64) -> Result<GptHdr, String> {
    if lba == 0 || lba >= ctx.disk.total {
        return Err(format!("LBA {lba} is outside the device"));
    }
    let off = lba.checked_mul(ctx.disk.bs).ok_or("LBA overflow")?;
    let b = ctx.disk.read_at(off, ctx.disk.bs)?;
    if b.get(0..8) != Some(b"EFI PART".as_slice()) {
        return Err("no \"EFI PART\" signature".into());
    }
    let hsize = u32_at(&b, 12) as usize;
    let mut h = match b.get(..hsize) {
        Some(h) if hsize >= 92 => h.to_vec(),
        _ => return Err(format!("bad header size {hsize}")),
    };
    if let Some(c) = h.get_mut(16..20) {
        c.fill(0);
    }
    let crc_ok = crc32(&h) == u32_at(&b, 16);
    let esize = u32_at(&b, 84);
    if !(128..=4096).contains(&esize) || esize % 8 != 0 {
        return Err(format!("bad partition entry size {esize}"));
    }
    Ok(GptHdr {
        entries_lba: u64_at(&b, 72),
        count: u32_at(&b, 80),
        esize,
        entries_crc: u32_at(&b, 88),
        crc_ok,
    })
}

/// None: no usable GPT header at all (the caller falls back to the MBR).
fn gpt(ctx: &mut Ctx) -> Option<Vec<Part>> {
    let last = ctx.disk.total - 1;
    let hdr = match gpt_header(ctx, 1) {
        Ok(h) if h.crc_ok => h,
        primary => {
            match &primary {
                Ok(_) => ctx.note("primary GPT header CRC mismatch"),
                Err(e) => ctx.note(format!("primary GPT header unusable: {e}")),
            }
            match (primary, gpt_header(ctx, last)) {
                (_, Ok(b)) if b.crc_ok => {
                    ctx.note("using the backup GPT header");
                    b
                }
                (Ok(p), _) => {
                    ctx.note("using the primary GPT header despite its CRC mismatch");
                    p
                }
                (Err(_), Ok(b)) => {
                    ctx.note("using the backup GPT header despite its CRC mismatch");
                    b
                }
                (Err(_), Err(e)) => {
                    ctx.note(format!("backup GPT header unusable: {e}"));
                    return None;
                }
            }
        }
    };
    let mut count = hdr.count;
    if count > MAX_GPT_ENTRIES {
        ctx.note(format!(
            "GPT claims {count} partition entries; reading the first {MAX_GPT_ENTRIES}"
        ));
        count = MAX_GPT_ENTRIES;
    }
    let esize = u64::from(hdr.esize);
    let bytes = u64::from(count) * esize; // <= 4 MiB
    let raw = match hdr.entries_lba.checked_mul(ctx.disk.bs) {
        Some(off) => ctx.disk.read_raw(off, bytes),
        None => Err("partition entry LBA overflows".into()),
    };
    let raw = match raw {
        Ok(r) => r,
        Err(e) => {
            ctx.note(format!("cannot read the GPT partition entries: {e}"));
            return Some(Vec::new());
        }
    };
    if count == hdr.count && crc32(&raw) != hdr.entries_crc {
        ctx.note("GPT partition entry array CRC mismatch (used anyway)");
    }
    let mut parts = Vec::new();
    for e in raw.chunks_exact(esize as usize) {
        let ty = slice(e, 0, 16).unwrap_or(&[]);
        if ty.iter().all(|&b| b == 0) {
            continue;
        }
        let first = u64_at(e, 32);
        let last = u64_at(e, 40);
        if last < first {
            ctx.note(format!(
                "GPT entry ends (LBA {last}) before it starts (LBA {first}); skipped"
            ));
            continue;
        }
        let name = clean_name(&utf16z(slice(e, 56, 72).unwrap_or(&[])));
        let name = if name.trim().is_empty() {
            None
        } else {
            Some(name)
        };
        add_part(
            ctx,
            &mut parts,
            first,
            (last - first).saturating_add(1),
            "GPT",
            gpt_type_name(ty),
            name,
        );
    }
    if parts.is_empty() {
        ctx.note("the GPT holds no usable partition");
    }
    Some(parts)
}

// ------------------------------------------------------------------------------------------
// File system detection

enum Detected {
    Fat(FatBpb),
    ExFat,
    Ntfs,
}

fn detect_fs(b: &[u8]) -> Option<Detected> {
    if b.len() < 512 || !has_sig(b) {
        return None;
    }
    let oem = slice(b, 3, 8)?;
    if oem == b"NTFS    " {
        return Some(Detected::Ntfs);
    }
    if oem == b"EXFAT   " {
        // exFAT keeps the old BPB area zeroed so FAT drivers refuse it.
        return if slice(b, 11, 53)?.iter().all(|&x| x == 0) {
            Some(Detected::ExFat)
        } else {
            None
        };
    }
    FatBpb::parse(b).map(Detected::Fat)
}

fn walk_volume(ctx: &mut Ctx, p: &Part) -> (&'static str, Option<String>) {
    let Some(off) = p.start.checked_mul(ctx.disk.bs) else {
        ctx.note("partition offset overflows");
        return ("unknown", None);
    };
    let b = match ctx.disk.read_at(off, 512) {
        Ok(b) => b,
        Err(e) => {
            ctx.note(format!(
                "cannot read the boot sector at LBA {}: {e}",
                p.start
            ));
            return ("unknown", None);
        }
    };
    match detect_fs(&b) {
        Some(Detected::Fat(bpb)) => {
            let name = match bpb.width {
                Width::F12 => "FAT12",
                Width::F16 => "FAT16",
                _ => "FAT32",
            };
            (name, walk_fat(ctx, &bpb, off))
        }
        Some(Detected::ExFat) => ("exFAT", walk_exfat(ctx, &b, off)),
        Some(Detected::Ntfs) => ("NTFS", walk_ntfs(ctx, &b, off)),
        None => {
            ctx.note(format!(
                "no FAT, exFAT or NTFS file system at LBA {}",
                p.start
            ));
            ("unknown", None)
        }
    }
}

// ------------------------------------------------------------------------------------------
// Cluster chains (FAT12/16/32 and exFAT)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Width {
    F12,
    F16,
    F32,
    Ex,
}

enum Next {
    Cluster(u32),
    End,
    Bad,
    Free,
}

struct Clus {
    width: Width,
    fat_off: u64,
    fat_bytes: u64,
    cluster_bytes: u64,
    data_off: u64,
    clusters: u64,
}

impl Clus {
    fn valid(&self, c: u32) -> bool {
        c >= 2 && u64::from(c) < self.clusters.saturating_add(2)
    }

    fn off(&self, c: u32) -> Option<u64> {
        let rel = u64::from(c)
            .checked_sub(2)?
            .checked_mul(self.cluster_bytes)?;
        self.data_off.checked_add(rel)
    }

    fn next(&self, disk: &mut Disk, c: u32) -> Result<Next, String> {
        let c64 = u64::from(c);
        let (eo, n) = match self.width {
            Width::F12 => (c64 + c64 / 2, 2),
            Width::F16 => (c64 * 2, 2),
            Width::F32 | Width::Ex => (c64 * 4, 4),
        };
        if eo + n > self.fat_bytes {
            return Err(format!(
                "cluster {c} has no FAT entry (the FAT is too small)"
            ));
        }
        let at = self.fat_off.checked_add(eo).ok_or("FAT offset overflow")?;
        let b = disk.read_at(at, n)?;
        let v = match self.width {
            Width::F12 => {
                let v = u32::from(u16_at(&b, 0));
                if c & 1 == 1 { v >> 4 } else { v & 0xFFF }
            }
            Width::F16 => u32::from(u16_at(&b, 0)),
            Width::F32 => u32_at(&b, 0) & 0x0FFF_FFFF,
            Width::Ex => u32_at(&b, 0),
        };
        let (bad, eoc) = match self.width {
            Width::F12 => (0xFF7, 0xFF8),
            Width::F16 => (0xFFF7, 0xFFF8),
            Width::F32 => (0x0FFF_FFF7, 0x0FFF_FFF8),
            Width::Ex => (0xFFFF_FFF7, 0xFFFF_FFF8),
        };
        Ok(if v <= 1 {
            Next::Free
        } else if v == bad {
            Next::Bad
        } else if v >= eoc {
            Next::End
        } else {
            Next::Cluster(v)
        })
    }
}

/// Follows a FAT chain from `start` (loop-checked, at most `max_bytes` worth of clusters) and
/// returns the data of those clusters, truncated to `max_bytes`.
fn read_chain(ctx: &mut Ctx, cl: &Clus, start: u32, max_bytes: u64, path: &str) -> Vec<u8> {
    let max_clusters = max_bytes.div_ceil(cl.cluster_bytes).max(1);
    let mut chain: Vec<u32> = Vec::new();
    let mut seen = HashSet::new();
    let mut c = start;
    loop {
        if !cl.valid(c) {
            ctx.note(format!(
                "{}: cluster chain points outside the volume (cluster {c})",
                show(path)
            ));
            break;
        }
        if !seen.insert(c) {
            ctx.note(format!(
                "{}: cluster chain loops back to cluster {c}; truncated",
                show(path)
            ));
            break;
        }
        chain.push(c);
        match cl.next(&mut ctx.disk, c) {
            Ok(Next::End) => break,
            Ok(Next::Free) => {
                ctx.note(format!(
                    "{}: cluster chain runs into a free cluster after {c}",
                    show(path)
                ));
                break;
            }
            Ok(Next::Bad) => {
                ctx.note(format!(
                    "{}: cluster chain runs into a bad cluster after {c}",
                    show(path)
                ));
                break;
            }
            Ok(Next::Cluster(n)) => {
                if chain.len() as u64 >= max_clusters {
                    ctx.note(format!(
                        "{}: directory larger than {max_bytes} bytes; truncated",
                        show(path)
                    ));
                    break;
                }
                c = n;
            }
            Err(e) => {
                ctx.note(format!("{}: {e}", show(path)));
                break;
            }
        }
    }
    read_clusters(ctx, cl, &chain, max_bytes, path)
}

/// Reads the listed clusters, merging consecutive ones into single requests.
fn read_clusters(ctx: &mut Ctx, cl: &Clus, chain: &[u32], max_bytes: u64, path: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < chain.len() {
        let Some(&first) = chain.get(i) else { break };
        let mut n = 1usize;
        while chain
            .get(i + n)
            .is_some_and(|&c| u64::from(c) == u64::from(first) + n as u64)
        {
            n += 1;
        }
        let room = max_bytes.saturating_sub(out.len() as u64);
        let len = (n as u64).saturating_mul(cl.cluster_bytes).min(room);
        if len == 0 {
            break;
        }
        let r = match cl.off(first) {
            Some(off) => ctx.disk.read_at(off, len),
            None => Err("cluster offset overflows".into()),
        };
        match r {
            Ok(b) => out.extend_from_slice(&b),
            Err(e) => {
                ctx.note(format!("{}: cannot read the directory: {e}", show(path)));
                break;
            }
        }
        i += n;
    }
    out
}

/// exFAT NoFatChain: `len` bytes of consecutive clusters from `first`.
fn read_contig(ctx: &mut Ctx, cl: &Clus, first: u32, len: u64, path: &str) -> Vec<u8> {
    let n = len.div_ceil(cl.cluster_bytes);
    let fits = u64::from(first)
        .checked_add(n)
        .is_some_and(|e| e <= cl.clusters.saturating_add(2));
    if !cl.valid(first) || !fits {
        ctx.note(format!(
            "{}: contiguous directory runs outside the volume",
            show(path)
        ));
        return Vec::new();
    }
    let r = match cl.off(first) {
        Some(off) => ctx.disk.read_at(off, len),
        None => Err("cluster offset overflows".into()),
    };
    r.unwrap_or_else(|e| {
        ctx.note(format!("{}: cannot read the directory: {e}", show(path)));
        Vec::new()
    })
}

// ------------------------------------------------------------------------------------------
// FAT12/16/32

struct FatBpb {
    width: Width,
    bps: u64,
    spc: u64,
    rsvd: u64,
    nfats: u64,
    root_entries: u64,
    fat_sz: u64,
    clusters: u64,
    root_cluster: u32,
    label: Option<String>,
}

impl FatBpb {
    fn parse(b: &[u8]) -> Option<FatBpb> {
        if !matches!(byte(b, 0), 0xEB | 0xE9) {
            return None;
        }
        let bps = u64::from(u16_at(b, 11));
        if !matches!(bps, 512 | 1024 | 2048 | 4096) {
            return None;
        }
        let spc = u64::from(byte(b, 13));
        if spc == 0 || !spc.is_power_of_two() {
            return None;
        }
        let rsvd = u64::from(u16_at(b, 14));
        let nfats = u64::from(byte(b, 16));
        let media = byte(b, 21);
        if rsvd == 0 || nfats == 0 || nfats > 4 || !(media == 0xF0 || media >= 0xF8) {
            return None;
        }
        let tot16 = u64::from(u16_at(b, 19));
        let total = if tot16 != 0 {
            tot16
        } else {
            u64::from(u32_at(b, 32))
        };
        let fatsz16 = u64::from(u16_at(b, 22));
        let fat32 = fatsz16 == 0;
        let fat_sz = if fat32 {
            u64::from(u32_at(b, 36))
        } else {
            fatsz16
        };
        if total == 0 || fat_sz == 0 {
            return None;
        }
        let root_entries = if fat32 { 0 } else { u64::from(u16_at(b, 17)) };
        let root_secs = (root_entries * 32).div_ceil(bps);
        let meta = rsvd + nfats * fat_sz + root_secs; // no overflow: each term < 2^35
        if meta >= total {
            return None;
        }
        let clusters = (total - meta) / spc;
        let width = if fat32 {
            Width::F32
        } else if clusters < 4085 {
            Width::F12
        } else {
            Width::F16
        };
        // Never trust a cluster count the FAT cannot describe.
        let (bits, max) = match width {
            Width::F12 => (12, 0xFF4),
            Width::F16 => (16, 0xFFF4),
            _ => (32, 0x0FFF_FFF4),
        };
        let clusters = clusters
            .min((fat_sz * bps * 8 / bits).saturating_sub(2))
            .min(max);
        if clusters == 0 {
            return None;
        }
        let lo = if fat32 { 64 } else { 38 };
        let label = if byte(b, lo + 2) == 0x29 {
            slice(b, lo + 7, 11)
                .map(latin1)
                .map(|s| s.trim_end().to_string())
                .filter(|s| !s.is_empty() && s != "NO NAME")
        } else {
            None
        };
        Some(FatBpb {
            width,
            bps,
            spc,
            rsvd,
            nfats,
            root_entries,
            fat_sz,
            clusters,
            root_cluster: if fat32 { u32_at(b, 44) } else { 0 },
            label,
        })
    }
}

struct FatVol {
    cl: Clus,
    root_off: u64,
    root_bytes: u64,
}

impl FatVol {
    fn new(b: &FatBpb, vol_off: u64) -> Option<FatVol> {
        let fat_off = vol_off.checked_add(b.rsvd.checked_mul(b.bps)?)?;
        let fat_bytes = b.fat_sz.checked_mul(b.bps)?;
        let root_off = fat_off.checked_add(fat_bytes.checked_mul(b.nfats)?)?;
        let root_bytes = b.root_entries * 32;
        let data_off = root_off.checked_add(root_bytes.div_ceil(b.bps).checked_mul(b.bps)?)?;
        Some(FatVol {
            cl: Clus {
                width: b.width,
                fat_off,
                fat_bytes,
                cluster_bytes: b.bps.checked_mul(b.spc)?,
                data_off,
                clusters: b.clusters,
            },
            root_off,
            root_bytes,
        })
    }
}

struct FatDirEnt {
    name: String,
    attr: u8,
    cluster: u32,
    size: u32,
    date: u16,
    time: u16,
}

#[derive(Default)]
struct FatDir {
    entries: Vec<FatDirEnt>,
    label: Option<String>,
    invalid: usize,
    orphan_lfn: usize,
}

fn lfn_checksum(short: &[u8; 11]) -> u8 {
    short
        .iter()
        .fold(0u8, |s, &b| s.rotate_right(1).wrapping_add(b))
}

fn short_name(s: &[u8; 11], case: u8) -> String {
    let mut base = [0u8; 8];
    base.copy_from_slice(&s[..8]);
    if base[0] == 0x05 {
        base[0] = 0xE5;
    }
    let conv = |b: &[u8], lower: bool| -> String {
        let t: String = b
            .iter()
            .map(|&c| char::from(if lower { c.to_ascii_lowercase() } else { c }))
            .collect();
        t.trim_end_matches(' ').to_string()
    };
    let base = conv(&base, case & 0x08 != 0);
    let ext = conv(&s[8..], case & 0x10 != 0);
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

/// Byte offsets of the 13 UTF-16 characters in a long-name entry.
const LFN_CHARS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

/// Parses up to `cap` entries (the label is still found past the cap).
fn parse_fat_dir(data: &[u8], fat32: bool, cap: usize) -> FatDir {
    let mut d = FatDir::default();
    let mut lfn = [[0u16; 13]; 20];
    let mut lfn_total = 0usize; // slots in the current sequence; 0 = none
    let mut lfn_next = 0usize; // next expected ordinal; 0 = sequence complete
    let mut lfn_sum = 0u8;
    for e in data.chunks_exact(32) {
        let b0 = byte(e, 0);
        if b0 == 0 {
            break;
        }
        if b0 == 0xE5 {
            lfn_total = 0;
            continue;
        }
        let attr = byte(e, 11);
        if attr & 0x3F == 0x0F {
            let ord = usize::from(b0 & 0x1F);
            if b0 & 0x40 != 0 {
                if lfn_total != 0 {
                    d.orphan_lfn += 1;
                }
                if ord == 0 || ord > 20 {
                    lfn_total = 0;
                    d.orphan_lfn += 1;
                    continue;
                }
                lfn_total = ord;
                lfn_sum = byte(e, 13);
            } else if lfn_total == 0 || lfn_next == 0 || ord != lfn_next || byte(e, 13) != lfn_sum {
                if lfn_total != 0 {
                    d.orphan_lfn += 1;
                }
                lfn_total = 0;
                continue;
            }
            if let Some(slot) = lfn.get_mut(ord.wrapping_sub(1)) {
                for (k, o) in LFN_CHARS.iter().enumerate() {
                    slot[k] = u16_at(e, *o);
                }
            }
            lfn_next = ord - 1;
            continue;
        }
        let short: [u8; 11] = le(e, 0);
        if attr & 0x08 != 0 {
            if attr & 0x10 == 0 && d.label.is_none() {
                let l = latin1(&short).trim_end().to_string();
                if !l.is_empty() {
                    d.label = Some(l);
                }
            }
            lfn_total = 0;
            continue;
        }
        if &short == b".          " || &short == b"..         " {
            lfn_total = 0;
            continue;
        }
        if short
            .iter()
            .enumerate()
            .any(|(i, &c)| c < 0x20 && !(i == 0 && c == 0x05))
        {
            d.invalid += 1;
            lfn_total = 0;
            continue;
        }
        let long = if lfn_total != 0 && lfn_next == 0 && lfn_checksum(&short) == lfn_sum {
            let units: Vec<u16> = lfn
                .iter()
                .take(lfn_total)
                .flatten()
                .copied()
                .take_while(|&u| u != 0 && u != 0xFFFF)
                .collect();
            Some(String::from_utf16_lossy(&units))
        } else {
            if lfn_total != 0 {
                d.orphan_lfn += 1;
            }
            None
        };
        lfn_total = 0;
        if d.entries.len() >= cap {
            continue;
        }
        let name = match long {
            Some(n) if !n.is_empty() && n != "." && n != ".." => n,
            _ => short_name(&short, byte(e, 12)),
        };
        let hi = if fat32 {
            u32::from(u16_at(e, 20)) << 16
        } else {
            0
        };
        d.entries.push(FatDirEnt {
            name: clean_name(&name),
            attr,
            cluster: hi | u32::from(u16_at(e, 26)),
            size: u32_at(e, 28),
            date: u16_at(e, 24),
            time: u16_at(e, 22),
        });
    }
    d
}

fn walk_fat(ctx: &mut Ctx, bpb: &FatBpb, vol_off: u64) -> Option<String> {
    let Some(fv) = FatVol::new(bpb, vol_off) else {
        ctx.note("FAT geometry overflows; volume not listed");
        return bpb.label.clone();
    };
    let fat32 = bpb.width == Width::F32;
    let mut visited = HashSet::new();
    let root = if fat32 {
        visited.insert(bpb.root_cluster);
        read_chain(ctx, &fv.cl, bpb.root_cluster, FAT_DIR_MAX, "")
    } else {
        match ctx.disk.read_raw(fv.root_off, fv.root_bytes) {
            Ok(r) => r,
            Err(e) => {
                ctx.note(format!("cannot read the root directory: {e}"));
                Vec::new()
            }
        }
    };
    let dir = parse_fat_dir(&root, fat32, ctx.room());
    drop(root);
    let label = dir.label.clone().or_else(|| bpb.label.clone());
    fat_list(ctx, &fv.cl, dir, "", 1, &mut visited);
    label
}

fn fat_list(
    ctx: &mut Ctx,
    cl: &Clus,
    dir: FatDir,
    path: &str,
    depth: usize,
    visited: &mut HashSet<u32>,
) {
    if dir.invalid > 0 {
        ctx.note(format!(
            "{}: {} malformed directory entries skipped",
            show(path),
            dir.invalid
        ));
    }
    if dir.orphan_lfn > 0 {
        ctx.note(format!(
            "{}: {} long-name fragments did not match their short entry (order or checksum); 8.3 names used",
            show(path),
            dir.orphan_lfn
        ));
    }
    for e in dir.entries {
        if ctx.stop() {
            return;
        }
        let is_dir = e.attr & 0x10 != 0;
        let entry = make_entry(
            ctx.vol,
            path,
            &e.name,
            is_dir,
            if is_dir { 0 } else { u64::from(e.size) },
            e.attr & 0x02 != 0,
            e.attr & 0x04 != 0,
            fat_datetime(e.date, e.time),
            depth,
        );
        let child = entry.path.clone();
        ctx.push(entry);
        if !is_dir {
            continue;
        }
        if !cl.valid(e.cluster) {
            ctx.note(format!(
                "{child}: directory starts at invalid cluster {}; not listed",
                e.cluster
            ));
            continue;
        }
        if depth >= ctx.max_depth {
            let msg = format!(
                "{child}: depth limit of {} reached; not listed",
                ctx.max_depth
            );
            ctx.note(msg);
            continue;
        }
        if !visited.insert(e.cluster) {
            ctx.note(format!(
                "{child}: directory loop (cluster {} is already listed); not descending",
                e.cluster
            ));
            continue;
        }
        let data = read_chain(ctx, cl, e.cluster, FAT_DIR_MAX, &child);
        let sub = parse_fat_dir(&data, cl.width == Width::F32, ctx.room());
        drop(data);
        fat_list(ctx, cl, sub, &child, depth + 1, visited);
    }
}

// ------------------------------------------------------------------------------------------
// exFAT

fn exfat_geom(b: &[u8], vol_off: u64) -> Result<(Clus, u32), String> {
    let bps_shift = u32::from(byte(b, 108));
    let spc_shift = u32::from(byte(b, 109));
    if !(9..=12).contains(&bps_shift) {
        return Err(format!("bad bytes-per-sector shift {bps_shift}"));
    }
    if spc_shift > 25 - bps_shift {
        return Err(format!("bad sectors-per-cluster shift {spc_shift}"));
    }
    let bps = 1u64 << bps_shift;
    let fat_off_s = u64::from(u32_at(b, 80));
    let fat_len_s = u64::from(u32_at(b, 84));
    let heap_s = u64::from(u32_at(b, 88));
    let count = u64::from(u32_at(b, 92));
    let root = u32_at(b, 96);
    let nfats = byte(b, 110);
    if count == 0 || count > 0xFFFF_FFF5 {
        return Err(format!("bad cluster count {count}"));
    }
    if nfats == 0 || nfats > 2 {
        return Err(format!("bad number of FATs {nfats}"));
    }
    let active = u64::from(nfats == 2 && u16_at(b, 106) & 1 != 0);
    let fat_bytes = fat_len_s * bps;
    let fat_off = vol_off
        .checked_add((fat_off_s + active * fat_len_s) * bps)
        .ok_or("FAT offset overflows")?;
    let data_off = vol_off
        .checked_add(heap_s * bps)
        .ok_or("heap offset overflows")?;
    let cl = Clus {
        width: Width::Ex,
        fat_off,
        fat_bytes,
        cluster_bytes: 1u64 << (bps_shift + spc_shift),
        data_off,
        clusters: count.min((fat_bytes / 4).saturating_sub(2)),
    };
    if !cl.valid(root) {
        return Err(format!(
            "root directory cluster {root} is outside the volume"
        ));
    }
    Ok((cl, root))
}

struct ExEnt {
    name: String,
    attrs: u16,
    modified: u32,
    first: u32,
    len: u64,
    nofat: bool,
}

#[derive(Default)]
struct ExDir {
    entries: Vec<ExEnt>,
    label: Option<String>,
    bad_sets: usize,
    bad_csum: usize,
}

fn exfat_set_checksum(set: &[u8]) -> u16 {
    set.iter().enumerate().fold(0u16, |c, (i, &b)| {
        if i == 2 || i == 3 {
            c
        } else {
            c.rotate_right(1).wrapping_add(u16::from(b))
        }
    })
}

fn ent(data: &[u8], k: usize) -> &[u8] {
    k.checked_mul(32)
        .and_then(|s| slice(data, s, 32))
        .unwrap_or(&[])
}

/// Parses up to `cap` entries (the label is still found past the cap).
fn parse_exfat_dir(data: &[u8], cap: usize) -> ExDir {
    let mut d = ExDir::default();
    let n = data.len() / 32;
    let mut i = 0;
    while i < n {
        let e = ent(data, i);
        let t = byte(e, 0);
        if t == 0 {
            break;
        }
        if t & 0x80 == 0 {
            i += 1; // unused or deleted
            continue;
        }
        match t {
            0x83 => {
                if d.label.is_none() {
                    let cnt = usize::from(byte(e, 1)).min(11);
                    d.label = Some(utf16(slice(e, 2, cnt * 2).unwrap_or(&[])));
                }
                i += 1;
            }
            0x85 => {
                let sc = usize::from(byte(e, 1));
                if !(2..=18).contains(&sc) {
                    d.bad_sets += 1;
                    i += 1;
                    continue;
                }
                if i + sc >= n {
                    d.bad_sets += 1;
                    break;
                }
                let set = data.get(i * 32..(i + sc + 1) * 32).unwrap_or(&[]);
                let s = ent(data, i + 1);
                if byte(s, 0) != 0xC0 {
                    d.bad_sets += 1;
                    i += 1;
                    continue;
                }
                if exfat_set_checksum(set) != u16_at(e, 2) {
                    d.bad_csum += 1;
                    i += sc + 1;
                    continue;
                }
                let name_len = usize::from(byte(s, 3));
                let mut units: Vec<u16> = Vec::with_capacity(name_len);
                for k in 2..=sc {
                    let ne = ent(data, i + k);
                    if byte(ne, 0) != 0xC1 {
                        break;
                    }
                    units.extend((0..15).map(|j| u16_at(ne, 2 + 2 * j)));
                }
                units.truncate(name_len);
                if units.is_empty() {
                    d.bad_sets += 1;
                } else if d.entries.len() < cap {
                    d.entries.push(ExEnt {
                        name: String::from_utf16_lossy(&units),
                        attrs: u16_at(e, 4),
                        modified: u32_at(e, 12),
                        first: u32_at(s, 20),
                        len: u64_at(s, 24),
                        nofat: byte(s, 1) & 0x02 != 0,
                    });
                }
                i += sc + 1;
            }
            _ => i += 1, // bitmap, upcase, GUID, padding, stray secondaries
        }
    }
    d
}

fn walk_exfat(ctx: &mut Ctx, b: &[u8], vol_off: u64) -> Option<String> {
    let (cl, root) = match exfat_geom(b, vol_off) {
        Ok(g) => g,
        Err(e) => {
            ctx.note(format!("exFAT boot sector rejected: {e}"));
            return None;
        }
    };
    let mut visited = HashSet::new();
    visited.insert(root);
    let data = read_chain(ctx, &cl, root, EXFAT_DIR_MAX, "");
    let dir = parse_exfat_dir(&data, ctx.room());
    drop(data);
    let label = dir.label.clone();
    exfat_list(ctx, &cl, dir, "", 1, &mut visited);
    label
}

fn exfat_list(
    ctx: &mut Ctx,
    cl: &Clus,
    dir: ExDir,
    path: &str,
    depth: usize,
    visited: &mut HashSet<u32>,
) {
    if dir.bad_sets > 0 {
        ctx.note(format!(
            "{}: {} malformed entry sets skipped",
            show(path),
            dir.bad_sets
        ));
    }
    if dir.bad_csum > 0 {
        ctx.note(format!(
            "{}: {} entry sets with a bad checksum skipped (Windows ignores them too)",
            show(path),
            dir.bad_csum
        ));
    }
    for e in dir.entries {
        if ctx.stop() {
            return;
        }
        let is_dir = e.attrs & 0x10 != 0;
        let entry = make_entry(
            ctx.vol,
            path,
            &clean_name(&e.name),
            is_dir,
            if is_dir { 0 } else { e.len },
            e.attrs & 0x02 != 0,
            e.attrs & 0x04 != 0,
            exfat_datetime(e.modified),
            depth,
        );
        let child = entry.path.clone();
        ctx.push(entry);
        if !is_dir || e.len == 0 {
            continue;
        }
        if !cl.valid(e.first) {
            ctx.note(format!(
                "{child}: directory starts at invalid cluster {}; not listed",
                e.first
            ));
            continue;
        }
        if depth >= ctx.max_depth {
            let msg = format!(
                "{child}: depth limit of {} reached; not listed",
                ctx.max_depth
            );
            ctx.note(msg);
            continue;
        }
        if !visited.insert(e.first) {
            ctx.note(format!(
                "{child}: directory loop (cluster {} is already listed); not descending",
                e.first
            ));
            continue;
        }
        let max = e.len.min(EXFAT_DIR_MAX);
        let mut data = if e.nofat {
            read_contig(ctx, cl, e.first, max, &child)
        } else {
            read_chain(ctx, cl, e.first, max, &child)
        };
        data.truncate(max as usize);
        let sub = parse_exfat_dir(&data, ctx.room());
        drop(data);
        exfat_list(ctx, cl, sub, &child, depth + 1, visited);
    }
}

// ------------------------------------------------------------------------------------------
// NTFS

struct NtfsBoot {
    cluster: u64,
    rs: u64,
    mft_lcn: u64,
    mirr_lcn: u64,
}

fn ntfs_boot(b: &[u8]) -> Result<NtfsBoot, String> {
    let bps = u64::from(u16_at(b, 11));
    if !(256..=4096).contains(&bps) || !bps.is_power_of_two() {
        return Err(format!("bad bytes per sector {bps}"));
    }
    let raw = byte(b, 13);
    let spc = if raw <= 0x80 {
        u64::from(raw)
    } else {
        let sh = 256 - u32::from(raw);
        if sh > 20 {
            return Err(format!("bad sectors per cluster 0x{raw:02X}"));
        }
        1u64 << sh
    };
    if spc == 0 {
        return Err("zero sectors per cluster".into());
    }
    let cluster = bps * spc;
    if cluster > 2 << 20 {
        return Err(format!("cluster size {cluster} above 2 MiB"));
    }
    let cpr = byte(b, 64) as i8;
    let rs = if cpr > 0 {
        u64::from(cpr as u8) * cluster
    } else {
        let sh = u32::from(cpr.unsigned_abs());
        if !(9..=16).contains(&sh) {
            return Err(format!("bad MFT record size code {cpr}"));
        }
        1u64 << sh
    };
    if !(512..=65536).contains(&rs) || rs % 512 != 0 {
        return Err(format!("bad MFT record size {rs}"));
    }
    Ok(NtfsBoot {
        cluster,
        rs,
        mft_lcn: u64_at(b, 48),
        mirr_lcn: u64_at(b, 56),
    })
}

/// Checks and undoes the update sequence array (the last two bytes of every 512-byte stride
/// hold the update sequence number; their real values live in the array).
fn apply_fixups(r: &mut [u8]) -> Result<(), &'static str> {
    if r.len() < 512 || r.len() % 512 != 0 {
        return Err("record size is not a multiple of 512");
    }
    let usa_ofs = usize::from(u16_at(r, 4));
    let usa_cnt = usize::from(u16_at(r, 6));
    if usa_cnt != r.len() / 512 + 1 {
        return Err("update sequence count does not match the record size");
    }
    if usa_ofs < 8 || usa_ofs % 2 != 0 || usa_ofs + 2 * usa_cnt > 510 {
        return Err("update sequence array outside the first sector");
    }
    let usn = u16_at(r, usa_ofs);
    for i in 1..usa_cnt {
        let pos = i * 512 - 2;
        if u16_at(r, pos) != usn {
            return Err("update sequence mismatch (torn or forged record)");
        }
        let fix: [u8; 2] = le(r, usa_ofs + 2 * i);
        if let Some(t) = r.get_mut(pos..pos + 2) {
            t.copy_from_slice(&fix);
        }
    }
    Ok(())
}

#[derive(Debug)]
enum RecErr {
    Empty,
    Bad(&'static str),
}

/// What one MFT record says about its file.
#[derive(Default, Debug)]
struct MftRec {
    seq: u16,
    in_use: bool,
    dir: bool,
    base: u64,
    name: Option<String>,
    rank: u8,
    parent: u64,
    parent_seq: u16,
    fn_size: u64,
    fn_attrs: u32,
    fn_mtime: u64,
    si_attrs: Option<u32>,
    si_mtime: Option<u64>,
    /// Unnamed $DATA: size, and the runlist when non-resident and starting at VCN 0.
    data_size: Option<u64>,
    data_runs: Option<Vec<u8>>,
    attr_list: bool,
    vol_name: Option<String>,
}

fn res_value(a: &[u8]) -> Option<&[u8]> {
    if byte(a, 8) != 0 {
        return None;
    }
    slice(a, usize::from(u16_at(a, 20)), u32_at(a, 16) as usize)
}

fn parse_attr(m: &mut MftRec, ty: u32, a: &[u8]) {
    let nonres = byte(a, 8) != 0;
    match ty {
        0x10 => {
            if let Some(v) = res_value(a).filter(|v| v.len() >= 36) {
                m.si_mtime = Some(u64_at(v, 8));
                m.si_attrs = Some(u32_at(v, 32));
            }
        }
        0x20 => m.attr_list = true,
        0x30 => {
            let Some(v) = res_value(a) else { return };
            let n = usize::from(byte(v, 64));
            let Some(nb) = slice(v, 66, n * 2) else {
                return;
            };
            // Win32 and Win32+DOS names beat POSIX, which beats DOS-only 8.3 names.
            let rank = match byte(v, 65) {
                1 | 3 => 3,
                0 => 2,
                _ => 1,
            };
            if rank > m.rank {
                let pr = u64_at(v, 0);
                m.rank = rank;
                m.name = Some(utf16(nb));
                m.parent = pr & 0xFFFF_FFFF_FFFF;
                m.parent_seq = (pr >> 48) as u16;
                m.fn_mtime = u64_at(v, 16);
                m.fn_size = u64_at(v, 48);
                m.fn_attrs = u32_at(v, 56);
            }
        }
        0x60 => {
            if let Some(v) = res_value(a) {
                m.vol_name = Some(utf16(v.get(..v.len().min(512)).unwrap_or(&[])));
            }
        }
        0x80 if byte(a, 9) == 0 => {
            if nonres {
                if u64_at(a, 16) == 0 {
                    m.data_size = Some(u64_at(a, 48));
                    m.data_runs = a.get(usize::from(u16_at(a, 32))..).map(<[u8]>::to_vec);
                }
            } else if let Some(v) = res_value(a) {
                m.data_size = Some(v.len() as u64);
            }
        }
        _ => {}
    }
}

/// Parses one MFT record in place (fixups are applied to `r`).
fn parse_mft_record(r: &mut [u8]) -> Result<MftRec, RecErr> {
    match slice(r, 0, 4) {
        Some(m) if m == b"FILE" => {}
        Some(m) if m.iter().all(|&x| x == 0) => return Err(RecErr::Empty),
        _ => return Err(RecErr::Bad("no FILE signature")),
    }
    apply_fixups(r).map_err(RecErr::Bad)?;
    let r: &[u8] = r;
    let flags = u16_at(r, 22);
    let mut m = MftRec {
        seq: u16_at(r, 16),
        in_use: flags & 1 != 0,
        dir: flags & 2 != 0,
        base: u64_at(r, 32) & 0xFFFF_FFFF_FFFF,
        ..Default::default()
    };
    let used = (u32_at(r, 24) as usize).min(r.len());
    let mut off = usize::from(u16_at(r, 20));
    if off < 24 || off >= used {
        return Err(RecErr::Bad("attribute offset outside the record"));
    }
    for _ in 0..256 {
        if off + 8 > used {
            break;
        }
        let ty = u32_at(r, off);
        if ty == 0xFFFF_FFFF {
            break;
        }
        let len = u32_at(r, off + 4) as usize;
        if len < 16 || len % 8 != 0 || len > used - off {
            break; // keep what was parsed so far
        }
        if let Some(a) = r.get(off..off + len) {
            parse_attr(&mut m, ty, a);
        }
        off += len;
    }
    Ok(m)
}

/// Decodes a runlist into (length in clusters, LCN or None for sparse).
fn decode_runs(rl: &[u8]) -> Result<Vec<(u64, Option<u64>)>, &'static str> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut lcn: i64 = 0;
    loop {
        let Some(&h) = rl.get(pos) else {
            return if out.is_empty() {
                Err("runlist not terminated")
            } else {
                Ok(out)
            };
        };
        if h == 0 {
            return Ok(out);
        }
        if out.len() >= MAX_RUNS {
            return Err("too many runs");
        }
        let ls = usize::from(h & 0x0F);
        let os = usize::from(h >> 4);
        if ls == 0 || ls > 8 || os > 8 {
            return Err("bad run header");
        }
        let lb = slice(rl, pos + 1, ls).ok_or("truncated run")?;
        let len = lb
            .iter()
            .enumerate()
            .fold(0u64, |a, (i, &x)| a | (u64::from(x) << (8 * i)));
        if len == 0 {
            return Err("zero-length run");
        }
        let ob = slice(rl, pos + 1 + ls, os).ok_or("truncated run")?;
        let phys = if os == 0 {
            None
        } else {
            let mut d = ob
                .iter()
                .enumerate()
                .fold(0i64, |a, (i, &x)| a | (i64::from(x) << (8 * i)));
            if os < 8 && ob.last().is_some_and(|&x| x & 0x80 != 0) {
                d |= -1i64 << (8 * os);
            }
            lcn = lcn.checked_add(d).ok_or("LCN overflow")?;
            if lcn < 0 {
                return Err("negative LCN");
            }
            Some(lcn as u64)
        };
        out.push((len, phys));
        pos += 1 + ls + os;
    }
}

struct Ext {
    vstart: u64,
    len: u64,
    phys: Option<u64>,
}

/// Reads `len` bytes at virtual offset `vofs` of the $MFT stream.
fn read_virtual(disk: &mut Disk, exts: &[Ext], vofs: u64, len: u64) -> Result<Vec<u8>, String> {
    let end = vofs.checked_add(len).ok_or("offset overflow")?;
    let mut out = Vec::new();
    let mut pos = vofs;
    for x in exts {
        if pos >= end {
            break;
        }
        let xend = x.vstart.saturating_add(x.len);
        if xend <= pos {
            continue;
        }
        if x.vstart > pos {
            break;
        }
        let take = end.min(xend) - pos;
        match x.phys {
            Some(p) => {
                let at = p.checked_add(pos - x.vstart).ok_or("offset overflow")?;
                out.extend_from_slice(&disk.read_raw(at, take)?);
            }
            None => out.resize(out.len() + take as usize, 0),
        }
        pos += take;
    }
    if pos < end {
        return Err(format!("bytes {pos}..{end} of the $MFT are not mapped"));
    }
    Ok(out)
}

struct NtNode {
    name: String,
    parent: u64,
    parent_seq: u16,
    seq: u16,
    dir: bool,
    size: u64,
    hidden: bool,
    system: bool,
    mtime: u64,
}

impl NtNode {
    /// In-use base records of user files only (metafiles 0..23 are skipped).
    fn from_rec(m: MftRec, no: u64) -> Option<NtNode> {
        if !m.in_use || m.base != 0 || no < NTFS_FIRST_USER {
            return None;
        }
        let name = clean_name(m.name.as_deref()?);
        if name.is_empty() {
            return None;
        }
        let attrs = m.si_attrs.unwrap_or(m.fn_attrs);
        Some(NtNode {
            name,
            parent: m.parent,
            parent_seq: m.parent_seq,
            seq: m.seq,
            dir: m.dir,
            size: if m.dir {
                0
            } else {
                m.data_size.unwrap_or(m.fn_size)
            },
            hidden: attrs & 0x02 != 0,
            system: attrs & 0x04 != 0,
            mtime: m.si_mtime.unwrap_or(m.fn_mtime),
        })
    }
}

enum NtPath {
    Ok(String, usize),
    Orphan,
    Meta,
    Deep,
}

fn ntfs_path(recs: &HashMap<u64, NtNode>, no: u64, max_depth: usize) -> NtPath {
    let mut names: Vec<&str> = Vec::new();
    let mut cur = no;
    for _ in 0..max_depth {
        let Some(r) = recs.get(&cur) else {
            return NtPath::Orphan;
        };
        names.push(&r.name);
        if r.parent == NTFS_ROOT {
            let depth = names.len();
            let path = names.iter().rev().map(|n| format!("\\{n}")).collect();
            return NtPath::Ok(path, depth);
        }
        if r.parent < NTFS_FIRST_USER {
            return NtPath::Meta; // e.g. under $Extend
        }
        match recs.get(&r.parent) {
            Some(p) if p.dir && (r.parent_seq == 0 || p.seq == 0 || p.seq == r.parent_seq) => {
                cur = r.parent;
            }
            _ => return NtPath::Orphan,
        }
    }
    NtPath::Deep
}

fn walk_ntfs(ctx: &mut Ctx, b: &[u8], vol_off: u64) -> Option<String> {
    let boot = match ntfs_boot(b) {
        Ok(x) => x,
        Err(e) => {
            ctx.note(format!("NTFS boot sector rejected: {e}"));
            return None;
        }
    };
    let rs = boot.rs;
    let mut rec0 = None;
    for (what, lcn) in [("$MFT", boot.mft_lcn), ("$MFTMirr", boot.mirr_lcn)] {
        let Some(off) = lcn
            .checked_mul(boot.cluster)
            .and_then(|x| x.checked_add(vol_off))
        else {
            ctx.note(format!("{what} location overflows"));
            continue;
        };
        match ctx.disk.read_raw(off, rs) {
            Ok(mut r) => match parse_mft_record(&mut r) {
                Ok(m) if m.data_runs.is_some() => {
                    if what != "$MFT" {
                        ctx.note("the $MFT's own record is damaged; using $MFTMirr");
                    }
                    rec0 = Some(m);
                    break;
                }
                Ok(_) => ctx.note(format!("{what} record 0 has no non-resident $DATA")),
                Err(RecErr::Empty) => ctx.note(format!("{what} record 0 is empty")),
                Err(RecErr::Bad(e)) => ctx.note(format!("{what} record 0: {e}")),
            },
            Err(e) => ctx.note(format!("cannot read {what}: {e}")),
        }
    }
    let rec0 = rec0?;
    if rec0.attr_list {
        ctx.note("$MFT has an attribute list; only the runs in its base record are followed");
    }
    let runs = match decode_runs(rec0.data_runs.as_deref().unwrap_or(&[])) {
        Ok(r) => r,
        Err(e) => {
            ctx.note(format!("$MFT runlist rejected: {e}"));
            return None;
        }
    };
    let mut exts = Vec::new();
    let mut v = 0u64;
    for (len, lcn) in runs {
        let bytes = len.checked_mul(boot.cluster);
        // Outer None: overflow; inner None: sparse run.
        let phys = match lcn {
            Some(l) => l
                .checked_mul(boot.cluster)
                .and_then(|p| p.checked_add(vol_off))
                .map(Some),
            None => Some(None),
        };
        let (Some(bytes), Some(phys), Some(vend)) =
            (bytes, phys, bytes.and_then(|x| v.checked_add(x)))
        else {
            ctx.note("$MFT runlist overflows; truncated");
            break;
        };
        exts.push(Ext {
            vstart: v,
            len: bytes,
            phys,
        });
        v = vend;
    }
    let records = rec0.data_size.unwrap_or(0).min(v) / rs;

    let remaining = ctx.room();
    let want = remaining.saturating_add(remaining / 4).saturating_add(64);
    let scan_cap = (ctx.max_entries as u64).saturating_mul(16).max(4096);
    let limit = if remaining == 0 {
        records.min(4) // just enough for the volume label
    } else {
        records.min(scan_cap)
    };
    let per = (MFT_WINDOW / rs).max(1);
    let mut recs: HashMap<u64, NtNode> = HashMap::new();
    let mut label = None;
    let mut bad = 0usize;
    let mut n = 0u64;
    while n < limit && recs.len() < want && !ctx.disk.dead() {
        let cnt = per.min(limit - n);
        let mut buf = match read_virtual(&mut ctx.disk, &exts, n * rs, cnt * rs) {
            Ok(b) => b,
            Err(e) => {
                ctx.note(format!("$MFT records {n}..{}: {e}", n + cnt));
                n += cnt;
                continue;
            }
        };
        for (k, r) in buf.chunks_exact_mut(rs as usize).enumerate() {
            let no = n + k as u64;
            match parse_mft_record(r) {
                Ok(m) => {
                    if no == 3 {
                        label.clone_from(&m.vol_name);
                    }
                    if let Some(node) = NtNode::from_rec(m, no) {
                        recs.insert(no, node);
                    }
                }
                Err(RecErr::Empty) => {}
                Err(RecErr::Bad(_)) => bad += 1,
            }
        }
        n += cnt;
    }
    if n < records && !ctx.disk.dead() && remaining > 0 {
        ctx.note(format!(
            "MFT scan stopped after {n} of {records} records (limits)"
        ));
    }
    if bad > 0 {
        ctx.note(format!(
            "{bad} MFT records failed validation (signature or fixups) and were skipped"
        ));
    }

    // Parents outside the scanned range: fetch them one by one.
    let mut tried = HashSet::new();
    let mut fetched = 0usize;
    for _ in 0..ctx.max_depth {
        let mut missing: Vec<u64> = recs
            .values()
            .map(|r| r.parent)
            .filter(|p| {
                *p >= NTFS_FIRST_USER && *p < records && !recs.contains_key(p) && !tried.contains(p)
            })
            .collect();
        missing.sort_unstable();
        missing.dedup();
        if missing.is_empty() || ctx.disk.dead() || fetched >= MAX_PARENT_FETCH {
            break;
        }
        for p in missing {
            if fetched >= MAX_PARENT_FETCH {
                break;
            }
            fetched += 1;
            tried.insert(p);
            if let Ok(mut r) = read_virtual(&mut ctx.disk, &exts, p * rs, rs) {
                if let Ok(m) = parse_mft_record(&mut r) {
                    if let Some(node) = NtNode::from_rec(m, p) {
                        recs.insert(p, node);
                    }
                }
            }
        }
    }

    let mut list: Vec<(String, usize, &NtNode)> = Vec::new();
    let (mut orphans, mut deep) = (0usize, 0usize);
    for (&no, r) in &recs {
        match ntfs_path(&recs, no, ctx.max_depth) {
            NtPath::Ok(p, d) => list.push((p, d, r)),
            NtPath::Orphan => {
                orphans += 1;
                list.push((format!("\\<orphaned>\\{}", r.name), 2, r));
            }
            NtPath::Meta => {}
            NtPath::Deep => deep += 1,
        }
    }
    list.sort_by_cached_key(|(p, ..)| p.to_lowercase());
    for (path, depth, r) in list {
        if ctx.stop() {
            break;
        }
        let e = Entry {
            volume: ctx.vol,
            path,
            dir: r.dir,
            size: r.size,
            hidden: r.hidden,
            system: r.system,
            modified: filetime(r.mtime),
            flags: flags_for(&r.name, r.dir, r.hidden, r.system, depth == 1),
        };
        ctx.push(e);
    }
    if orphans > 0 {
        ctx.note(format!(
            "{orphans} records have no reachable parent directory; listed under \\<orphaned>"
        ));
    }
    if deep > 0 {
        let msg = format!(
            "{deep} records skipped: deeper than {} levels or in a parent loop",
            ctx.max_depth
        );
        ctx.note(msg);
    }
    label
}

// ------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ---- in-memory device -----------------------------------------------------------------

    struct Mem {
        bs: u32,
        data: Vec<u8>,
        claim: Option<u64>,
        fail: bool,
        short: bool,
        read_bytes: u64,
    }

    impl Mem {
        fn new(data: Vec<u8>, bs: u32) -> Self {
            Mem {
                bs,
                data,
                claim: None,
                fail: false,
                short: false,
                read_bytes: 0,
            }
        }
    }

    impl Blocks for Mem {
        fn block_size(&self) -> u32 {
            self.bs
        }
        fn blocks(&self) -> u64 {
            self.claim.unwrap_or_else(|| {
                (self.data.len() as u64)
                    .checked_div(u64::from(self.bs))
                    .unwrap_or(0)
            })
        }
        fn read(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String> {
            let bs = u64::from(self.bs);
            // The transport contract scan() promises.
            assert!(count >= 1);
            assert!(
                u64::from(count) * bs <= READ_CHUNK_BYTES.max(bs),
                "oversized read"
            );
            assert!(
                lba.checked_add(u64::from(count))
                    .is_some_and(|e| e <= self.blocks()),
                "read past the claimed end"
            );
            self.read_bytes += u64::from(count) * bs;
            if self.fail {
                return Err("simulated I/O error".into());
            }
            let s = lba.checked_mul(bs).ok_or("overflow")?;
            let e = s + u64::from(count) * bs;
            let (s, e) = (
                usize::try_from(s).map_err(|_| "big")?,
                usize::try_from(e).map_err(|_| "big")?,
            );
            let mut v = self.data.get(s..e).ok_or("beyond the image")?.to_vec();
            if self.short {
                v.truncate(v.len() / 2);
            }
            Ok(v)
        }
    }

    fn run_with(dev: &mut Mem, limits: Limits) -> Vec<Found> {
        let mut v = Vec::new();
        scan(dev, &limits, &mut |f| v.push(f));
        v
    }

    fn run(img: Vec<u8>) -> Vec<Found> {
        run_with(&mut Mem::new(img, 512), Limits::default())
    }

    fn vols(f: &[Found]) -> Vec<&Volume> {
        f.iter()
            .filter_map(|x| match x {
                Found::Volume(v) => Some(v),
                _ => None,
            })
            .collect()
    }

    fn ents(f: &[Found]) -> Vec<&Entry> {
        f.iter()
            .filter_map(|x| match x {
                Found::Entry(e) => Some(e),
                _ => None,
            })
            .collect()
    }

    fn notes(f: &[Found]) -> Vec<&str> {
        f.iter()
            .filter_map(|x| match x {
                Found::Note(n) => Some(n.as_str()),
                _ => None,
            })
            .collect()
    }

    fn find<'a>(f: &'a [Found], path: &str) -> &'a Entry {
        ents(f)
            .into_iter()
            .find(|e| e.path == path)
            .unwrap_or_else(|| panic!("{path} missing; got {:#?}", ents(f)))
    }

    fn has_note(f: &[Found], needle: &str) -> bool {
        notes(f).iter().any(|n| n.contains(needle))
    }

    // ---- image builders ---------------------------------------------------------------------

    fn put(img: &mut [u8], off: usize, b: &[u8]) {
        img[off..off + b.len()].copy_from_slice(b);
    }
    fn put16(img: &mut [u8], off: usize, v: u16) {
        put(img, off, &v.to_le_bytes());
    }
    fn put32(img: &mut [u8], off: usize, v: u32) {
        put(img, off, &v.to_le_bytes());
    }
    fn put64(img: &mut [u8], off: usize, v: u64) {
        put(img, off, &v.to_le_bytes());
    }
    fn sig(img: &mut [u8], off: usize) {
        img[off + 510] = 0x55;
        img[off + 511] = 0xAA;
    }
    fn utf16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    const DATE: u16 = (44 << 9) | (5 << 5) | 17; // 2024-05-17
    const TIME: u16 = (13 << 11) | (45 << 5); // 13:45

    fn sfn(name: &str) -> [u8; 11] {
        let mut s = [b' '; 11];
        let (b, e) = name.split_once('.').unwrap_or((name, ""));
        s[..b.len()].copy_from_slice(b.as_bytes());
        s[8..8 + e.len()].copy_from_slice(e.as_bytes());
        s
    }

    fn dirent(short: [u8; 11], attr: u8, cluster: u32, size: u32) -> Vec<u8> {
        let mut e = vec![0u8; 32];
        e[..11].copy_from_slice(&short);
        e[11] = attr;
        put16(&mut e, 20, (cluster >> 16) as u16);
        put16(&mut e, 22, TIME);
        put16(&mut e, 24, DATE);
        put16(&mut e, 26, cluster as u16);
        put32(&mut e, 28, size);
        e
    }

    fn dot(cluster: u32) -> Vec<u8> {
        dirent(*b".          ", 0x10, cluster, 0)
    }
    fn dotdot(cluster: u32) -> Vec<u8> {
        dirent(*b"..         ", 0x10, cluster, 0)
    }

    /// Long-name entries (on-disk order) for `long`, tied to `short` by checksum.
    fn lfn(long: &str, short: &[u8; 11]) -> Vec<u8> {
        let mut u: Vec<u16> = long.encode_utf16().collect();
        let n = u.len().div_ceil(13);
        if u.len() % 13 != 0 {
            u.push(0);
        }
        u.resize(n * 13, 0xFFFF);
        let sum = lfn_checksum(short);
        let mut out = Vec::new();
        for ord in (1..=n).rev() {
            let mut e = vec![0u8; 32];
            e[0] = ord as u8 | if ord == n { 0x40 } else { 0 };
            e[11] = 0x0F;
            e[13] = sum;
            for (k, o) in LFN_CHARS.iter().enumerate() {
                put16(&mut e, *o, u[(ord - 1) * 13 + k]);
            }
            out.extend_from_slice(&e);
        }
        out
    }

    fn fat12_set(fat: &mut [u8], n: usize, v: u16) {
        let o = n + n / 2;
        if n & 1 == 0 {
            fat[o] = v as u8;
            fat[o + 1] = (fat[o + 1] & 0xF0) | ((v >> 8) as u8 & 0x0F);
        } else {
            fat[o] = (fat[o] & 0x0F) | ((v << 4) as u8);
            fat[o + 1] = (v >> 4) as u8;
        }
    }

    /// 512 KiB FAT12 superfloppy: label, LFN file, subdir, hidden dir, autorun.inf, deleted file.
    fn fat12_image() -> Vec<u8> {
        let mut img = vec![0u8; 1024 * 512];
        put(&mut img, 0, &[0xEB, 0x3C, 0x90]);
        put(&mut img, 3, b"MSDOS5.0");
        put16(&mut img, 11, 512);
        img[13] = 1;
        put16(&mut img, 14, 1);
        img[16] = 2;
        put16(&mut img, 17, 224);
        put16(&mut img, 19, 1024);
        img[21] = 0xF0;
        put16(&mut img, 22, 3);
        img[38] = 0x29;
        put(&mut img, 43, b"BPBLABEL   ");
        put(&mut img, 54, b"FAT12   ");
        sig(&mut img, 0);
        for fat in [512usize, 4 * 512] {
            let f = &mut img[fat..fat + 1536];
            for (c, v) in [(0, 0xFF0), (1, 0xFFF), (2, 0xFFF), (3, 0xFFF), (4, 0xFFF)] {
                fat12_set(f, c, v);
            }
        }
        let mut deleted = dirent(sfn("XELETED.EXE"), 0x20, 0, 1);
        deleted[0] = 0xE5;
        let root = [
            dirent(*b"TESTVOL    ", 0x08, 0, 0),
            lfn("Long File Name.txt", b"LONGFI~1TXT"),
            dirent(*b"LONGFI~1TXT", 0x20, 4, 100),
            dirent(sfn("SUB"), 0x10, 2, 0),
            dirent(sfn("AUTORUN.INF"), 0x22, 0, 30),
            deleted,
            dirent(sfn("HID"), 0x16, 3, 0),
        ]
        .concat();
        put(&mut img, 7 * 512, &root);
        // Data area at sector 21; cluster c at sector 21 + c - 2.
        let sub = [
            dot(2),
            dotdot(0),
            lfn("invoice.pdf.exe", b"INVOIC~1EXE"),
            dirent(*b"INVOIC~1EXE", 0x20, 0, 5000),
            dirent(sfn("RUN.BAT"), 0x20, 0, 10),
        ]
        .concat();
        put(&mut img, 21 * 512, &sub);
        let hid = [dot(3), dotdot(0), dirent(sfn("PAYLOAD.EXE"), 0x20, 0, 4096)].concat();
        put(&mut img, 22 * 512, &hid);
        img
    }

    const FAT32_PART: usize = 1 << 20;
    const FAT32_DATA: usize = FAT32_PART + (32 + 128) * 512;

    /// MBR + one FAT32 partition at 1 MiB (4 MiB, 512-byte clusters); DOCS spans clusters 3 and 5.
    fn fat32_mbr_image(bs: usize) -> Vec<u8> {
        let vol_secs = 8192usize;
        let mut img = vec![0u8; FAT32_PART + vol_secs * 512];
        img[446] = 0x80;
        img[450] = 0x0C;
        put32(&mut img, 454, (FAT32_PART / bs) as u32);
        put32(&mut img, 458, (vol_secs * 512 / bs) as u32);
        sig(&mut img, 0);
        let b = FAT32_PART;
        put(&mut img, b, &[0xEB, 0x58, 0x90]);
        put(&mut img, b + 3, b"MSWIN4.1");
        put16(&mut img, b + 11, 512);
        img[b + 13] = 1;
        put16(&mut img, b + 14, 32);
        img[b + 16] = 2;
        img[b + 21] = 0xF8;
        put32(&mut img, b + 32, vol_secs as u32);
        put32(&mut img, b + 36, 64);
        put32(&mut img, b + 44, 2);
        put16(&mut img, b + 48, 1);
        put16(&mut img, b + 50, 6);
        img[b + 66] = 0x29;
        put(&mut img, b + 71, b"NO NAME    ");
        put(&mut img, b + 82, b"FAT32   ");
        sig(&mut img, b);
        for fat in [b + 32 * 512, b + 96 * 512] {
            for (c, v) in [
                (0, 0x0FFF_FFF8),
                (1, 0x0FFF_FFFF),
                (2, 0x0FFF_FFFF),
                (3, 5),
                (5, 0x0FFF_FFFF),
            ] {
                put32(&mut img, fat + 4 * c, v);
            }
        }
        let cl = |c: usize| FAT32_DATA + (c - 2) * 512;
        let root = [
            dirent(*b"USBSTICK   ", 0x08, 0, 0),
            dirent(sfn("README.TXT"), 0x20, 0, 42),
            dirent(sfn("DOCS"), 0x10, 3, 0),
            lfn("photo.jpg.lnk", b"PHOTOJ~1LNK"),
            dirent(*b"PHOTOJ~1LNK", 0x20, 0, 900),
            dirent(sfn("DESKTOP.INI"), 0x26, 0, 80),
        ]
        .concat();
        put(&mut img, cl(2), &root);
        let mut docs = [dot(3), dotdot(0)].concat();
        for i in 1..=14 {
            docs.extend(dirent(sfn(&format!("FILE{i:02}.TXT")), 0x20, 0, i));
        }
        assert_eq!(docs.len(), 512);
        put(&mut img, cl(3), &docs);
        put(&mut img, cl(5), &dirent(sfn("LAST.TXT"), 0x20, 0, 7));
        img
    }

    const BASIC_DATA: [u8; 16] = [
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
        0xC7,
    ];

    /// Protective MBR + GPT with one basic-data partition (LBA 64) holding the FAT12 image.
    fn gpt_image() -> Vec<u8> {
        let total = 1200usize;
        let mut img = vec![0u8; total * 512];
        img[450] = 0xEE;
        put32(&mut img, 454, 1);
        put32(&mut img, 458, (total - 1) as u32);
        sig(&mut img, 0);
        let e = 2 * 512;
        put(&mut img, e, &BASIC_DATA);
        put(&mut img, e + 16, &[0x11; 16]);
        put64(&mut img, e + 32, 64);
        put64(&mut img, e + 40, 64 + 1023);
        put(&mut img, e + 56, &utf16le("USB DATA"));
        let entries_crc = crc32(&img[e..e + 128 * 128]);
        let h = 512;
        put(&mut img, h, b"EFI PART");
        put32(&mut img, h + 8, 0x0001_0000);
        put32(&mut img, h + 12, 92);
        put64(&mut img, h + 24, 1);
        put64(&mut img, h + 32, (total - 1) as u64);
        put64(&mut img, h + 40, 34);
        put64(&mut img, h + 48, (total - 34) as u64);
        put(&mut img, h + 56, &[0x22; 16]);
        put64(&mut img, h + 72, 2);
        put32(&mut img, h + 80, 128);
        put32(&mut img, h + 84, 128);
        put32(&mut img, h + 88, entries_crc);
        let hcrc = crc32(&img[h..h + 92]);
        put32(&mut img, h + 16, hcrc);
        put(&mut img, 64 * 512, &fat12_image());
        img
    }

    const EXTS: u32 = (43 << 25) | (12 << 21) | (25 << 16) | (8 << 11) | (30 << 5); // 2023-12-25 08:30

    fn ex_set(name: &str, attrs: u16, first: u32, len: u64, flags: u8) -> Vec<u8> {
        let u: Vec<u16> = name.encode_utf16().collect();
        let nn = u.len().div_ceil(15);
        let sc = 1 + nn;
        let mut v = vec![0u8; 32 * (sc + 1)];
        v[0] = 0x85;
        v[1] = sc as u8;
        put16(&mut v, 4, attrs);
        put32(&mut v, 8, EXTS);
        put32(&mut v, 12, EXTS);
        v[32] = 0xC0;
        v[33] = flags;
        v[35] = u.len() as u8;
        put64(&mut v, 40, len);
        put32(&mut v, 52, first);
        put64(&mut v, 56, len);
        for (i, x) in u.iter().enumerate() {
            let base = 64 + 32 * (i / 15);
            v[base] = 0xC1;
            put16(&mut v, base + 2 + 2 * (i % 15), *x);
        }
        let c = exfat_set_checksum(&v);
        put16(&mut v, 2, c);
        v
    }

    /// exFAT superfloppy: 512-byte clusters, root at cluster 4, NoFatChain subdir at cluster 5.
    fn exfat_image() -> Vec<u8> {
        let mut img = vec![0u8; 96 * 512];
        put(&mut img, 0, &[0xEB, 0x76, 0x90]);
        put(&mut img, 3, b"EXFAT   ");
        put64(&mut img, 72, 96);
        put32(&mut img, 80, 24);
        put32(&mut img, 84, 8);
        put32(&mut img, 88, 32);
        put32(&mut img, 92, 64);
        put32(&mut img, 96, 4);
        put32(&mut img, 100, 0x1234_5678);
        put16(&mut img, 104, 0x0100);
        img[108] = 9;
        img[109] = 0;
        img[110] = 1;
        img[111] = 0x80;
        sig(&mut img, 0);
        let fat = 24 * 512;
        for (c, v) in [
            (0, 0xFFFF_FFF8u32),
            (1, 0xFFFF_FFFF),
            (2, 0xFFFF_FFFF),
            (3, 0xFFFF_FFFF),
            (4, 0xFFFF_FFFF),
        ] {
            put32(&mut img, fat + 4 * c, v);
        }
        let cl = |c: usize| 32 * 512 + (c - 2) * 512;
        let mut label = vec![0u8; 32];
        label[0] = 0x83;
        label[1] = 5;
        put(&mut label, 2, &utf16le("EXVOL"));
        let mut bitmap = vec![0u8; 32];
        bitmap[0] = 0x81;
        put32(&mut bitmap, 20, 2);
        put64(&mut bitmap, 24, 8);
        let mut upcase = vec![0u8; 32];
        upcase[0] = 0x82;
        put32(&mut upcase, 20, 3);
        put64(&mut upcase, 24, 5836);
        let root = [
            label,
            bitmap,
            upcase,
            ex_set("hello.txt", 0x20, 6, 1234, 0x01),
            ex_set("dir", 0x10, 5, 512, 0x03),
        ]
        .concat();
        put(&mut img, cl(4), &root);
        let mut gone = ex_set("gone.exe", 0x20, 8, 10, 0x01);
        for k in 0..gone.len() / 32 {
            gone[k * 32] &= 0x7F;
        }
        let sub = [gone, ex_set("run.ps1", 0x20, 7, 77, 0x01)].concat();
        put(&mut img, cl(5), &sub);
        img
    }

    // NTFS
    const FT: u64 = 133_486_382_400_000_000; // 2024-01-02 03:04 UTC

    fn nt_attr_res(ty: u32, value: &[u8]) -> Vec<u8> {
        let len = (24 + value.len() + 7) & !7;
        let mut a = vec![0u8; len];
        put32(&mut a, 0, ty);
        put32(&mut a, 4, len as u32);
        put16(&mut a, 10, 24);
        put32(&mut a, 16, value.len() as u32);
        put16(&mut a, 20, 24);
        put(&mut a, 24, value);
        a
    }

    fn nt_attr_nonres(ty: u32, runs: &[u8], size: u64) -> Vec<u8> {
        let len = (64 + runs.len() + 7) & !7;
        let mut a = vec![0u8; len];
        put32(&mut a, 0, ty);
        put32(&mut a, 4, len as u32);
        a[8] = 1;
        put16(&mut a, 10, 64);
        put16(&mut a, 32, 64);
        put64(&mut a, 40, size.next_multiple_of(4096));
        put64(&mut a, 48, size);
        put64(&mut a, 56, size);
        put(&mut a, 64, runs);
        a
    }

    fn nt_si(attrs: u32, t: u64) -> Vec<u8> {
        let mut v = vec![0u8; 72];
        for o in [0, 8, 16, 24] {
            put64(&mut v, o, t);
        }
        put32(&mut v, 32, attrs);
        nt_attr_res(0x10, &v)
    }

    fn nt_fn(parent: u64, pseq: u16, name: &str, ns: u8) -> Vec<u8> {
        let u = utf16le(name);
        let mut v = vec![0u8; 66 + u.len()];
        put64(&mut v, 0, parent | (u64::from(pseq) << 48));
        v[64] = (u.len() / 2) as u8;
        v[65] = ns;
        put(&mut v, 66, &u);
        nt_attr_res(0x30, &v)
    }

    /// 1 KiB FILE record with the update sequence applied (USN 7 at 510 and 1022).
    fn nt_record(seq: u16, flags: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut r = vec![0u8; 1024];
        put(&mut r, 0, b"FILE");
        put16(&mut r, 4, 0x30);
        put16(&mut r, 6, 3);
        put16(&mut r, 16, seq);
        put16(&mut r, 18, 1);
        put16(&mut r, 20, 0x38);
        put16(&mut r, 22, flags);
        put32(&mut r, 28, 1024);
        let mut off = 0x38;
        for a in attrs {
            put(&mut r, off, a);
            off += a.len();
        }
        put32(&mut r, off, 0xFFFF_FFFF);
        off += 8;
        put32(&mut r, 24, off as u32);
        put16(&mut r, 0x30, 7);
        for i in 1..3 {
            let pos = i * 512 - 2;
            let orig = [r[pos], r[pos + 1]];
            put(&mut r, 0x30 + 2 * i, &orig);
            put16(&mut r, pos, 7);
        }
        r
    }

    const NT_MFT_LCN: usize = 16;
    const NT_RUN2_LCN: usize = 120;

    fn nt_rec_off(n: usize) -> usize {
        if n < 20 {
            NT_MFT_LCN * 512 + n * 1024
        } else {
            NT_RUN2_LCN * 512 + (n - 20) * 1024
        }
    }

    /// NTFS superfloppy, 512-byte clusters, 1 KiB records, $MFT in two runs (records 0-19, 20-39).
    fn ntfs_image() -> Vec<u8> {
        let mut img = vec![0u8; 256 * 512];
        put(&mut img, 0, &[0xEB, 0x52, 0x90]);
        put(&mut img, 3, b"NTFS    ");
        put16(&mut img, 11, 512);
        img[13] = 1;
        img[21] = 0xF8;
        put64(&mut img, 40, 255);
        put64(&mut img, 48, NT_MFT_LCN as u64);
        put64(&mut img, 56, 8);
        img[64] = 0xF6; // 2^10 = 1 KiB records
        img[68] = 0x01;
        sig(&mut img, 0);
        let runs = [
            0x11,
            40,
            NT_MFT_LCN as u8,
            0x11,
            40,
            (NT_RUN2_LCN - NT_MFT_LCN) as u8,
            0,
        ];
        let recs: Vec<(usize, Vec<u8>)> = vec![
            (
                0,
                nt_record(
                    1,
                    1,
                    &[
                        nt_si(6, FT),
                        nt_fn(5, 5, "$MFT", 3),
                        nt_attr_nonres(0x80, &runs, 40 * 1024),
                    ],
                ),
            ),
            (
                3,
                nt_record(
                    3,
                    1,
                    &[
                        nt_si(6, FT),
                        nt_fn(5, 5, "$Volume", 3),
                        nt_attr_res(0x60, &utf16le("NTVOL")),
                    ],
                ),
            ),
            (5, nt_record(5, 3, &[nt_si(6, FT), nt_fn(5, 5, ".", 3)])),
            (11, nt_record(11, 3, &[nt_fn(5, 5, "$Extend", 3)])),
            (25, nt_record(1, 1, &[nt_fn(11, 11, "$Quota", 3)])),
            (
                30,
                nt_record(1, 3, &[nt_si(0, FT), nt_fn(5, 5, "folder", 1)]),
            ),
            (
                31,
                nt_record(
                    1,
                    1,
                    &[
                        nt_si(0x20, FT),
                        nt_fn(30, 1, "doc.txt", 3),
                        nt_attr_res(0x80, b"hello"),
                    ],
                ),
            ),
            (
                32,
                nt_record(
                    1,
                    1,
                    &[
                        nt_si(6, FT),
                        nt_fn(5, 5, "desktop.ini", 3),
                        nt_attr_res(0x80, &[0; 10]),
                    ],
                ),
            ),
            (
                33,
                nt_record(
                    2,
                    1,
                    &[
                        nt_si(0x20, FT),
                        nt_fn(30, 1, "INVOIC~1.EXE", 2),
                        nt_fn(30, 1, "invoice.pdf.exe", 1),
                        nt_attr_nonres(0x80, &[0x01, 0x10, 0x00], 123_456),
                    ],
                ),
            ),
            (34, nt_record(1, 0, &[nt_fn(5, 5, "deleted.exe", 3)])),
            (35, nt_record(1, 3, &[nt_fn(36, 1, "loop1", 3)])),
            (36, nt_record(1, 3, &[nt_fn(35, 1, "loop2", 3)])),
            (37, nt_record(1, 1, &[nt_fn(39, 1, "orphan.txt", 3)])),
        ];
        for (n, r) in &recs {
            put(&mut img, nt_rec_off(*n), r);
        }
        put(&mut img, 8 * 512, &recs[0].1); // $MFTMirr
        img
    }

    // ---- happy paths ------------------------------------------------------------------------

    #[test]
    fn fat12_superfloppy() {
        let f = run(fat12_image());
        let v = vols(&f);
        assert_eq!(v.len(), 1, "{f:#?}");
        assert_eq!(
            (v[0].scheme, v[0].fs, v[0].start_lba, v[0].sectors),
            ("none", "FAT12", 0, 1024)
        );
        assert_eq!(v[0].label.as_deref(), Some("TESTVOL"));
        let long = find(&f, "\\Long File Name.txt");
        assert_eq!(long.size, 100);
        assert_eq!(long.modified.as_deref(), Some("2024-05-17 13:45"));
        assert!(long.flags.is_empty());
        assert!(find(&f, "\\SUB").dir);
        assert_eq!(
            find(&f, "\\SUB\\invoice.pdf.exe").flags,
            ["executable", "double-extension"]
        );
        assert_eq!(find(&f, "\\SUB\\RUN.BAT").flags, ["script"]);
        let ar = find(&f, "\\AUTORUN.INF");
        assert!(ar.hidden && ar.flags == ["autorun"]);
        let hid = find(&f, "\\HID");
        assert!(hid.hidden && hid.system && hid.flags == ["hidden-dir"]);
        assert_eq!(find(&f, "\\HID\\PAYLOAD.EXE").flags, ["executable"]);
        assert_eq!(ents(&f).len(), 7, "{:#?}", ents(&f));
        assert!(!ents(&f).iter().any(|e| e.path.contains("ELETED")));
        assert!(notes(&f).is_empty(), "{:?}", notes(&f));
        // Children follow their directory.
        let order: Vec<&str> = ents(&f).iter().map(|e| e.path.as_str()).collect();
        let sub = order.iter().position(|p| *p == "\\SUB").unwrap();
        assert_eq!(order[sub + 1], "\\SUB\\invoice.pdf.exe");
    }

    #[test]
    fn fat32_in_mbr() {
        let f = run(fat32_mbr_image(512));
        let v = vols(&f);
        assert_eq!(v.len(), 1, "{f:#?}");
        assert_eq!(
            (v[0].scheme, v[0].fs, v[0].start_lba, v[0].sectors),
            ("MBR", "FAT32", 2048, 8192)
        );
        assert_eq!(v[0].part_type, "0x0C FAT32 LBA");
        assert_eq!(v[0].label.as_deref(), Some("USBSTICK"));
        assert_eq!(find(&f, "\\README.TXT").size, 42);
        assert_eq!(
            find(&f, "\\photo.jpg.lnk").flags,
            ["shortcut", "double-extension"]
        );
        let d = find(&f, "\\DESKTOP.INI");
        assert!(d.hidden && d.system && d.flags == ["autorun"]);
        assert_eq!(find(&f, "\\DOCS\\FILE14.TXT").size, 14);
        assert_eq!(find(&f, "\\DOCS\\LAST.TXT").size, 7); // second cluster of the chain
        assert_eq!(ents(&f).len(), 4 + 14 + 1);
        assert!(notes(&f).is_empty(), "{:?}", notes(&f));
    }

    #[test]
    fn fat32_on_4k_blocks() {
        let mut dev = Mem::new(fat32_mbr_image(4096), 4096);
        let f = run_with(&mut dev, Limits::default());
        let v = vols(&f);
        assert_eq!(
            (v[0].start_lba, v[0].sectors, v[0].fs),
            (256, 1024, "FAT32")
        );
        assert_eq!(ents(&f).len(), 19, "{f:#?}");
        find(&f, "\\DOCS\\LAST.TXT");
    }

    #[test]
    fn gpt_one_partition() {
        let f = run(gpt_image());
        let v = vols(&f);
        assert_eq!(v.len(), 1, "{f:#?}");
        assert_eq!(v[0].scheme, "GPT");
        assert_eq!(v[0].part_type, "Microsoft basic data");
        assert_eq!(v[0].part_name.as_deref(), Some("USB DATA"));
        assert_eq!((v[0].start_lba, v[0].sectors, v[0].fs), (64, 1024, "FAT12"));
        assert_eq!(ents(&f).len(), 7);
        assert!(ents(&f).iter().all(|e| e.volume == 0));
        assert!(notes(&f).is_empty(), "{:?}", notes(&f));
    }

    #[test]
    fn gpt_bad_header_crc_still_used() {
        let mut img = gpt_image();
        img[512 + 16] ^= 0xFF;
        let f = run(img);
        assert_eq!(vols(&f).len(), 1, "{f:#?}");
        assert!(has_note(&f, "CRC mismatch"));
        assert_eq!(ents(&f).len(), 7);
    }

    #[test]
    fn exfat_minimal() {
        let f = run(exfat_image());
        let v = vols(&f);
        assert_eq!(v.len(), 1, "{f:#?}");
        assert_eq!((v[0].fs, v[0].scheme), ("exFAT", "none"));
        assert_eq!(v[0].label.as_deref(), Some("EXVOL"));
        let h = find(&f, "\\hello.txt");
        assert_eq!(h.size, 1234);
        assert_eq!(h.modified.as_deref(), Some("2023-12-25 08:30"));
        assert!(find(&f, "\\dir").dir);
        assert_eq!(find(&f, "\\dir\\run.ps1").flags, ["script"]);
        assert_eq!(ents(&f).len(), 3, "{:#?}", ents(&f));
        assert!(notes(&f).is_empty(), "{:?}", notes(&f));
    }

    #[test]
    fn exfat_on_4k_blocks_and_bad_checksum() {
        let mut dev = Mem::new(exfat_image(), 4096);
        let f = run_with(&mut dev, Limits::default());
        assert_eq!(ents(&f).len(), 3, "{f:#?}");
        let mut img = exfat_image();
        // Corrupt a name character of hello.txt: the set checksum no longer matches.
        let root = 32 * 512 + 2 * 512;
        img[root + 3 * 32 + 64 + 2] ^= 1;
        let f = run(img);
        assert!(ents(&f).iter().all(|e| e.path != "\\hello.txt"));
        assert!(has_note(&f, "bad checksum"));
    }

    #[test]
    fn ntfs_record_parser_with_fixups() {
        // A filler attribute pushes the file name across offset 510, so it is only intact
        // once the update sequence has been undone.
        let rec = nt_record(
            4,
            1,
            &[
                nt_si(0x02, FT),
                nt_attr_res(0x100, &[0xAA; 232]),
                nt_fn(30, 1, "evil.pdf.exe", 1),
                nt_fn(30, 1, "EVILPD~1.EXE", 2),
                nt_attr_nonres(0x80, &[0x21, 0x10, 0x00, 0x01, 0x00], 123_456),
            ],
        );
        assert_eq!(
            u16_at(&rec, 510),
            7,
            "the name must straddle the fixup slot"
        );
        let mut r = rec.clone();
        let m = parse_mft_record(&mut r).unwrap();
        assert!(m.in_use && !m.dir);
        assert_eq!(m.seq, 4);
        assert_eq!(m.name.as_deref(), Some("evil.pdf.exe"));
        assert_eq!((m.parent, m.parent_seq), (30, 1));
        assert_eq!(m.data_size, Some(123_456));
        assert_eq!(m.si_attrs, Some(0x02));
        assert_eq!(
            filetime(m.si_mtime.unwrap()).as_deref(),
            Some("2024-01-02 03:04")
        );
        assert_eq!(
            decode_runs(m.data_runs.as_deref().unwrap()).unwrap(),
            [(16, Some(256))]
        );
        // Torn write: the second stride no longer carries the USN.
        let mut torn = rec.clone();
        torn[1022] ^= 0xFF;
        assert!(matches!(parse_mft_record(&mut torn), Err(RecErr::Bad(_))));
        // Wrong update sequence count.
        let mut cnt = rec;
        put16(&mut cnt, 6, 9);
        assert!(matches!(parse_mft_record(&mut cnt), Err(RecErr::Bad(_))));
        assert!(matches!(
            parse_mft_record(&mut [0u8; 1024]),
            Err(RecErr::Empty)
        ));
    }

    #[test]
    fn ntfs_runlist_negative_delta() {
        // 8 clusters at LCN 0x1000, then 4 at 0x1000 - 0x10, then sparse 2.
        let rl = [0x21, 0x08, 0x00, 0x10, 0x11, 0x04, 0xF0, 0x01, 0x02, 0x00];
        assert_eq!(
            decode_runs(&rl).unwrap(),
            [(8, Some(0x1000)), (4, Some(0x0FF0)), (2, None)]
        );
        assert!(decode_runs(&[0x11, 0x04, 0x80]).is_err()); // LCN goes negative
        assert!(decode_runs(&[0x19, 1, 2]).is_err()); // bad header
    }

    #[test]
    fn ntfs_image_full() {
        let f = run(ntfs_image());
        let v = vols(&f);
        assert_eq!(v.len(), 1, "{f:#?}");
        assert_eq!((v[0].fs, v[0].scheme), ("NTFS", "none"));
        assert_eq!(v[0].label.as_deref(), Some("NTVOL"));
        let d = find(&f, "\\desktop.ini");
        assert!(d.hidden && d.system && d.flags == ["autorun"]);
        assert!(find(&f, "\\folder").dir);
        let doc = find(&f, "\\folder\\doc.txt");
        assert_eq!(doc.size, 5);
        assert_eq!(doc.modified.as_deref(), Some("2024-01-02 03:04"));
        let inv = find(&f, "\\folder\\invoice.pdf.exe");
        assert_eq!(inv.size, 123_456);
        assert_eq!(inv.flags, ["executable", "double-extension"]);
        find(&f, "\\<orphaned>\\orphan.txt");
        assert_eq!(ents(&f).len(), 5, "{:#?}", ents(&f));
        for bad in ["$MFT", "$Quota", "deleted", "loop", "$Volume"] {
            assert!(!ents(&f).iter().any(|e| e.path.contains(bad)), "{bad}");
        }
        assert!(has_note(&f, "parent loop"));
        assert!(has_note(&f, "orphaned"));
    }

    #[test]
    fn ntfs_mirror_fallback() {
        let mut img = ntfs_image();
        img[nt_rec_off(0) + 510] ^= 0xFF; // break record 0's fixup
        let f = run(img);
        assert!(has_note(&f, "$MFTMirr"), "{f:#?}");
        find(&f, "\\folder\\doc.txt");
    }

    fn ebr_image(looping: bool) -> Vec<u8> {
        let total = 2048 + 64 + 1024 + 64;
        let mut img = vec![0u8; total * 512];
        img[450] = 0x0F;
        put32(&mut img, 454, 2048);
        put32(&mut img, 458, (total - 2048) as u32);
        sig(&mut img, 0);
        let e = 2048 * 512;
        img[e + 450] = 0x01;
        put32(&mut img, e + 454, 64);
        put32(&mut img, e + 458, 1024);
        if looping {
            img[e + 466] = 0x05;
            put32(&mut img, e + 470, 0); // next EBR = itself
        }
        sig(&mut img, e);
        put(&mut img, (2048 + 64) * 512, &fat12_image());
        img
    }

    #[test]
    fn mbr_logical_partition_and_ebr_loop() {
        let f = run(ebr_image(false));
        let v = vols(&f);
        assert_eq!(v.len(), 1, "{f:#?}");
        assert_eq!((v[0].start_lba, v[0].fs), (2048 + 64, "FAT12"));
        assert!(v[0].part_type.contains("logical"));
        assert_eq!(ents(&f).len(), 7);
        let f = run(ebr_image(true));
        assert_eq!(vols(&f).len(), 1);
        assert!(has_note(&f, "loops back"), "{f:#?}");
    }

    // ---- hostile input ----------------------------------------------------------------------

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    #[test]
    fn garbage_never_panics() {
        let mut rng = Rng(0x1234_5678_9ABC_DEF1);
        for round in 0..48 {
            let mut img = vec![0u8; 256 * 1024];
            for c in img.chunks_exact_mut(8) {
                c.copy_from_slice(&rng.next().to_le_bytes());
            }
            if round % 2 == 0 {
                sig(&mut img, 0);
            }
            if round % 3 == 0 {
                img[450] = 0xEE;
                put(&mut img, 512, b"EFI PART");
            }
            match round % 5 {
                0 => put(&mut img, 3, b"NTFS    "),
                1 => {
                    put(&mut img, 3, b"EXFAT   ");
                    img[11..64].fill(0);
                }
                2 => {
                    img[0] = 0xEB;
                    put16(&mut img, 11, 512);
                    img[13] = 1 << (round % 8);
                    img[21] = 0xF8;
                }
                _ => {}
            }
            let f = run(img);
            assert!(notes(&f).len() <= MAX_NOTES + 1);
        }
    }

    /// `DISKFS_FUZZ=<iterations>[,<seed>]` runs a longer fuzz pass (default 200 per image).
    #[test]
    fn mutated_images_never_panic() {
        let cfg = std::env::var("DISKFS_FUZZ").unwrap_or_default();
        let mut cfg = cfg.split(',').map(|x| x.trim().parse::<u64>().ok());
        let iters = cfg.next().flatten().unwrap_or(200);
        let mut rng = Rng(cfg.next().flatten().unwrap_or(0xDEAD_BEEF_CAFE_F00D) | 1);
        let lim = Limits {
            max_entries: 300,
            max_depth: 8,
            max_read_bytes: 8 << 20,
        };
        type Case = (Vec<u8>, Vec<(usize, usize)>); // image, regions to mutate
        let cases: Vec<Case> = vec![
            (fat12_image(), vec![(0, 23 * 512)]),
            (
                fat32_mbr_image(512),
                vec![
                    (0, 512),
                    (FAT32_PART, 512),
                    (FAT32_PART + 32 * 512, 512),
                    (FAT32_DATA, 4 * 512),
                ],
            ),
            (gpt_image(), vec![(0, 3 * 512), (64 * 512, 23 * 512)]),
            (
                exfat_image(),
                vec![(0, 512), (24 * 512, 512), (34 * 512, 2 * 512)],
            ),
            (
                ntfs_image(),
                vec![
                    (0, 512),
                    (NT_MFT_LCN * 512, 6 * 1024),
                    (NT_RUN2_LCN * 512, 20 * 1024),
                ],
            ),
        ];
        for (img, regions) in cases {
            let mut dev = Mem::new(img, 512);
            for _ in 0..iters {
                let mut undo = Vec::new();
                for _ in 0..1 + rng.below(24) {
                    let (start, len) = regions[rng.below(regions.len())];
                    let pos = start + rng.below(len);
                    undo.push((pos, dev.data[pos]));
                    dev.data[pos] = if rng.next() & 1 == 0 {
                        rng.next() as u8
                    } else {
                        dev.data[pos] ^ (1 << rng.below(8))
                    };
                }
                let f = run_with(&mut dev, lim);
                assert!(ents(&f).len() <= 300);
                for (pos, old) in undo.into_iter().rev() {
                    dev.data[pos] = old;
                }
            }
        }
    }

    #[test]
    fn fat_chain_loop_terminates() {
        let mut img = fat32_mbr_image(512);
        for fat in [FAT32_PART + 32 * 512, FAT32_PART + 96 * 512] {
            put32(&mut img, fat + 4 * 5, 3); // 3 -> 5 -> 3 -> ...
        }
        let f = run(img);
        assert!(has_note(&f, "loops back to cluster 3"), "{f:#?}");
        let last: Vec<_> = ents(&f)
            .into_iter()
            .filter(|e| e.path == "\\DOCS\\LAST.TXT")
            .collect();
        assert_eq!(last.len(), 1);
    }

    #[test]
    fn directory_containing_itself() {
        let mut img = fat12_image();
        // SUB (cluster 2) holds 6 entries; add SELF -> cluster 2, and a link to HID (cluster 3).
        put(
            &mut img,
            21 * 512 + 6 * 32,
            &dirent(sfn("SELF"), 0x10, 2, 0),
        );
        put(
            &mut img,
            21 * 512 + 7 * 32,
            &dirent(sfn("HIDLINK"), 0x10, 3, 0),
        );
        let f = run(img);
        assert!(has_note(&f, "directory loop"), "{f:#?}");
        find(&f, "\\SUB\\SELF");
        assert!(!ents(&f).iter().any(|e| e.path.starts_with("\\SUB\\SELF\\")));
        // HID's contents are listed once (under whichever path reached it first).
        let payloads = ents(&f)
            .iter()
            .filter(|e| e.path.ends_with("PAYLOAD.EXE"))
            .count();
        assert_eq!(payloads, 1);
    }

    #[test]
    fn lfn_checksum_mismatch_falls_back_to_short_name() {
        let mut long = lfn("Readme Please.txt", b"README~1TXT");
        long[13] ^= 0x55;
        long[32 + 13] ^= 0x55;
        let dir = [long, dirent(*b"README~1TXT", 0x20, 0, 1)].concat();
        let d = parse_fat_dir(&dir, false, 100);
        assert_eq!(d.entries.len(), 1);
        assert_eq!(d.entries[0].name, "README~1.TXT");
        assert_eq!(d.orphan_lfn, 1);
        // Lowercase flags in byte 12 (NT case bits).
        let mut e = dirent(sfn("NOTES.TXT"), 0x20, 0, 1);
        e[12] = 0x18;
        assert_eq!(parse_fat_dir(&e, false, 100).entries[0].name, "notes.txt");
        // An LFN sequence of ordinal 0 or a stray continuation entry must not panic.
        let mut stray = vec![0u8; 32];
        stray[11] = 0x0F;
        let d = parse_fat_dir(&[stray.clone(), stray].concat(), true, 100);
        assert!(d.entries.is_empty());
    }

    #[test]
    fn absurd_sizes() {
        // GPT claiming 4 billion entries of 4 KiB at an absurd LBA.
        let mut img = gpt_image();
        put64(&mut img, 512 + 72, u64::MAX / 3);
        put32(&mut img, 512 + 80, u32::MAX);
        put32(&mut img, 512 + 84, 4096);
        let f = run(img);
        assert!(has_note(&f, "partition entries"), "{f:#?}");

        // FAT32 BPB with huge totals and a root cluster beyond the volume.
        let mut img = fat32_mbr_image(512);
        let b = FAT32_PART;
        img[b + 13] = 128;
        put32(&mut img, b + 32, u32::MAX);
        put32(&mut img, b + 36, 0xFFFF_FFF0 / 128);
        put32(&mut img, b + 44, 0x0FFF_FFF0);
        let f = run(img);
        assert_eq!(vols(&f).len(), 1);

        // NTFS: $MFT at an absurd LCN, then an absurd cluster-size code.
        let mut img = ntfs_image();
        put64(&mut img, 48, u64::MAX / 2);
        put64(&mut img, 56, u64::MAX / 2);
        let f = run(img);
        assert!(has_note(&f, "$MFT"), "{f:#?}");
        let mut img = ntfs_image();
        img[13] = 0xE0;
        let f = run(img);
        assert!(has_note(&f, "rejected"), "{f:#?}");

        // NTFS $MFT data size far beyond its runs.
        let mut img = ntfs_image();
        let rec0 = nt_rec_off(0);
        let mut r = img[rec0..rec0 + 1024].to_vec();
        // Find the $DATA attribute and set a huge data size (fixups do not touch it).
        let mut off = 0x38;
        while u32_at(&r, off) != 0x80 {
            off += u32_at(&r, off + 4) as usize;
        }
        put64(&mut r, off + 48, u64::MAX);
        put(&mut img, rec0, &r);
        let f = run(img);
        find(&f, "\\folder\\doc.txt");

        // exFAT with a heap and cluster count at the type limits.
        let mut img = exfat_image();
        put32(&mut img, 88, u32::MAX);
        put32(&mut img, 92, 0xFFFF_FFF5);
        put32(&mut img, 84, u32::MAX);
        img[109] = 25 - 9;
        let f = run(img);
        assert_eq!(vols(&f).len(), 1);

        // MBR partition far larger than the device, and a device that lies about its size.
        let mut img = fat32_mbr_image(512);
        put32(&mut img, 458, u32::MAX);
        let f = run(img.clone());
        assert!(has_note(&f, "clamped"));
        let mut dev = Mem::new(img, 512);
        dev.claim = Some(u64::MAX / 512);
        put32(&mut dev.data, 454, u32::MAX - 8);
        let f = run_with(&mut dev, Limits::default());
        assert!(!notes(&f).is_empty());
    }

    #[test]
    fn read_budget_is_respected() {
        let mut dev = Mem::new(fat32_mbr_image(512), 512);
        let lim = Limits {
            max_read_bytes: 8 * 1024,
            ..Limits::default()
        };
        let f = run_with(&mut dev, lim);
        assert!(dev.read_bytes <= 8 * 1024, "{}", dev.read_bytes);
        assert!(has_note(&f, "budget"), "{f:#?}");
    }

    #[test]
    fn entry_and_depth_limits() {
        let lim = Limits {
            max_entries: 3,
            ..Limits::default()
        };
        let f = run_with(&mut Mem::new(fat32_mbr_image(512), 512), lim);
        assert_eq!(ents(&f).len(), 3);
        assert!(has_note(&f, "entry limit"));
        let lim = Limits {
            max_depth: 1,
            ..Limits::default()
        };
        let f = run_with(&mut Mem::new(fat12_image(), 512), lim);
        assert!(ents(&f).iter().all(|e| e.path.matches('\\').count() == 1));
        assert!(has_note(&f, "depth limit"));
    }

    #[test]
    fn read_errors_become_notes() {
        let mut dev = Mem::new(fat12_image(), 512);
        dev.fail = true;
        let f = run_with(&mut dev, Limits::default());
        assert!(vols(&f).is_empty() && has_note(&f, "simulated I/O error"));
        let mut dev = Mem::new(fat12_image(), 512);
        dev.short = true;
        let f = run_with(&mut dev, Limits::default());
        assert!(has_note(&f, "short read"));
        for bs in [0, 100, 1 << 20] {
            let f = run_with(&mut Mem::new(vec![0; 4096], bs), Limits::default());
            assert!(has_note(&f, "block size"));
        }
        let f = run_with(&mut Mem::new(Vec::new(), 512), Limits::default());
        assert!(has_note(&f, "no blocks"));
        // Unformatted partition: a Volume with fs "unknown".
        let mut img = fat32_mbr_image(512);
        img[FAT32_PART..FAT32_PART + 512].fill(0);
        let f = run(img);
        assert_eq!(vols(&f)[0].fs, "unknown");
    }

    // ---- small pieces ----------------------------------------------------------------------

    #[test]
    fn times() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(-134_774), (1601, 1, 1));
        assert_eq!(filetime(FT).as_deref(), Some("2024-01-02 03:04"));
        assert_eq!(filetime(1).as_deref(), Some("1601-01-01 00:00"));
        assert_eq!(filetime(0), None);
        assert_eq!(filetime(u64::MAX), None);
        assert_eq!(
            fat_datetime(DATE, TIME).as_deref(),
            Some("2024-05-17 13:45")
        );
        assert_eq!(fat_datetime(0, 0), None);
        assert_eq!(fat_datetime((44 << 9) | (13 << 5) | 1, 0), None); // month 13
        assert_eq!(fat_datetime((44 << 9) | (2 << 5) | 30, 0), None); // Feb 30
        assert_eq!(fat_datetime(DATE, 24 << 11), None);
        assert_eq!(exfat_datetime(EXTS).as_deref(), Some("2023-12-25 08:30"));
    }

    #[test]
    fn flags() {
        assert_eq!(
            flags_for("invoice.pdf.exe", false, false, false, false),
            ["executable", "double-extension"]
        );
        assert_eq!(flags_for("Run.PS1", false, false, false, false), ["script"]);
        assert_eq!(
            flags_for("x.Library-MS", false, false, false, true),
            ["shortcut"]
        );
        assert_eq!(
            flags_for("AUTORUN.INF", false, false, false, true),
            ["autorun"]
        );
        assert_eq!(
            flags_for("Desktop.ini", false, true, true, false),
            ["autorun"]
        );
        assert_eq!(
            flags_for("photo\u{202E}gpj.exe", false, false, false, false),
            ["executable", "rtl-override"]
        );
        assert_eq!(
            flags_for("setup.exe. . ", false, false, false, false),
            ["executable"]
        );
        assert_eq!(
            flags_for("report  .doc   .scr", false, false, false, false),
            ["executable", "double-extension"]
        );
        assert_eq!(
            flags_for("setup.v2.exe", false, false, false, false),
            ["executable"]
        );
        assert_eq!(flags_for("cache", true, true, false, true), ["hidden-dir"]);
        assert!(flags_for("cache", true, true, false, false).is_empty());
        assert!(flags_for("evil.exe", true, false, false, true).is_empty());
        assert!(flags_for("readme.txt", false, true, false, true).is_empty());
    }

    #[test]
    fn crc_and_checksums() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        // Microsoft's FAT spec: checksum of "FOO     BAR" computed by its reference loop.
        let mut s = 0u8;
        for &b in b"FOO     BAR" {
            s = (if s & 1 != 0 { 0x80u8 } else { 0 })
                .wrapping_add(s >> 1)
                .wrapping_add(b);
        }
        assert_eq!(lfn_checksum(b"FOO     BAR"), s);
        let set = [0x85u8, 2, 0xAA, 0xBB, 1, 2, 3];
        let mut c = 0u16;
        for (i, &b) in set.iter().enumerate() {
            if i != 2 && i != 3 {
                c = (if c & 1 != 0 { 0x8000u16 } else { 0 })
                    .wrapping_add(c >> 1)
                    .wrapping_add(u16::from(b));
            }
        }
        assert_eq!(exfat_set_checksum(&set), c);
        assert_eq!(
            guid_str(&BASIC_DATA),
            "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
        );
    }

    #[test]
    fn names_are_sanitised() {
        assert_eq!(
            clean_name("a\\b/c\u{7}d\u{202E}"),
            "a\u{FFFD}b\u{FFFD}c\u{FFFD}d\u{202E}"
        );
    }
}
