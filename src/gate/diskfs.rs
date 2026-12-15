//! Read-only partition-table and file-system walker for USB flash drives.
//!
//! The input is raw blocks read from a quarantined stick (Bulk-Only Transport, read-only SCSI
//! commands); the output is a stream of volumes, file entries and notes. The bytes are hostile
//! (a stick may be crafted to attack exactly this code) and the process is elevated, so: no
//! `unsafe`, every index is checked, every loop is bounded, cluster chains and directory trees
//! are checked for cycles, and every byte read from the device counts against
//! [`Limits::max_read_bytes`]. Nothing here fails hard: problems become [`Found::Note`]s and the
//! scan carries on where it can. [`scan`] reads metadata only; [`extract`] walks the same way
//! and also streams the contents of the files the caller asks for.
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
    /// The current time in Unix seconds, for the "odd-time" future check; None skips it.
    pub now_unix: Option<i64>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_entries: 2_000_000,
            max_depth: 64,
            max_read_bytes: 16 << 30,
            now_unix: None,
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
    /// Windows would give this partition no drive letter (hidden/OEM type, GPT attributes,
    /// or a type it never mounts); the reason is in `meta` under "Hidden".
    pub hidden: bool,
    /// Ordered (name, value) pairs for people: partition-table and file-system details.
    pub meta: Vec<(&'static str, String)>,
}

/// One file or directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub volume: usize,
    /// `\dir\file.txt`. NTFS names without a reachable parent directory appear under
    /// `\<orphaned>\`, names hanging off a metafile under `\<metafile-N>\`.
    pub path: String,
    pub dir: bool,
    pub size: u64,
    pub hidden: bool,
    pub system: bool,
    /// "YYYY-MM-DD HH:MM": local time on FAT/exFAT, UTC on NTFS.
    pub modified: Option<String>,
    /// Same format as `modified`.
    pub created: Option<String>,
    /// Same format as `modified`; FAT keeps only a date: "YYYY-MM-DD".
    pub accessed: Option<String>,
    /// Letters for the attributes set, in this order: R(ead-only) H(idden) S(ystem) A(rchive)
    /// D(irectory) C(ompressed) E(ncrypted) T(emporary) O(ffline) P (reparse point) L (sparse).
    pub attrs: String,
    /// A deleted directory entry or MFT record (see FLAG_DELETED); never extracted.
    pub deleted: bool,
    /// See [`flags_for`]; the walkers may add [`FLAG_FAT_AMBIGUOUS`],
    /// [`FLAG_HIDDEN_IN_METAFILE`], [`FLAG_INDEX_ONLY`], [`FLAG_HIDDEN_PARTITION`],
    /// [`FLAG_ADS`], [`FLAG_ZONE_ID`], [`FLAG_DELETED`], [`FLAG_ODD_TIME`],
    /// [`FLAG_TIMES_ALTERED`] and [`FLAG_PAST_VALID`].
    pub flags: Vec<&'static str>,
    /// Where and how the file system keeps it (its "inode"): label and value pairs, e.g. the
    /// MFT record, the first cluster, the 8.3 name, NTFS's $FILE_NAME times.
    pub ondisk: Vec<(&'static str, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    Volume(Volume),
    Entry(Entry),
    /// A remark for humans. Notes that mean the listing is incomplete start with
    /// [`INCOMPLETE`]. At most 256 notes per scan.
    Note(String),
    /// The listing is incomplete, for this reason: one of the [`reason`] strings. Sent once per
    /// distinct reason per scan and never capped; it comes in stream order (after the `Volume`
    /// it concerns, or before any volume for device and partition-table reasons), always next
    /// to an "incomplete: " note with the details.
    Incomplete(String),
    /// Space outside every partition, or after a file system's end inside its partition.
    Gap(Gap),
}

/// Space where data can hide outside the file systems.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gap {
    /// First block, in device blocks.
    pub start_lba: u64,
    /// Length, in device blocks.
    pub sectors: u64,
    /// "unallocated" (between partitions), "before-first-partition" (after the table area),
    /// "after-last-partition", "volume-slack" (between a file system's end and its
    /// partition's end) or "outside-gpt-usable". Partition-table gaps are reported from 1 MiB
    /// up, volume slack at any size.
    pub kind: &'static str,
    /// A sampled byte was not zero (the partition table's own structures excluded).
    pub nonzero: bool,
    /// Bytes sampled: the first and last 64 KiB and one 64 KiB block per 8 MiB, at most 4 MiB
    /// per gap and 16 MiB per scan.
    pub sampled_bytes: u64,
}

/// The reasons carried by [`Found::Incomplete`].
pub mod reason {
    /// Block size outside 256..=65536 or no blocks: nothing was read.
    pub const UNSUPPORTED_DEVICE: &str = "unsupported device geometry";
    /// A read failed and what it held is missing.
    pub const READ_ERROR: &str = "read error";
    /// 32 reads failed; the device was given up.
    pub const DEVICE_GAVE_UP: &str = "too many read errors";
    /// `Limits::max_read_bytes` was spent.
    pub const READ_BUDGET: &str = "read budget exhausted";
    /// `Limits::max_entries` was reached.
    pub const ENTRY_LIMIT: &str = "entry limit reached";
    /// A directory deeper than `Limits::max_depth` was not listed.
    pub const DEPTH_LIMIT: &str = "depth limit reached";
    /// More than 256 notes: later notes were dropped (Incomplete events never are).
    pub const NOTES_SUPPRESSED: &str = "notes suppressed";
    /// The partition table could not be fully read or recognised.
    pub const PARTITION_TABLE: &str = "partition table not fully readable";
    /// A partition was skipped or clamped to the device.
    pub const PARTITION_SKIPPED: &str = "partition skipped or clamped";
    /// Neither GPT header was usable.
    pub const GPT_UNUSABLE: &str = "GPT headers unusable";
    /// A partition holds something other than FAT, exFAT or NTFS (and is not blank).
    pub const UNKNOWN_FS: &str = "file system not recognised";
    /// Boot sector or core structures of a FAT/exFAT/NTFS volume were rejected.
    pub const FS_REJECTED: &str = "file system structures rejected";
    /// FAT12/FAT16 cluster count where readers disagree; the volume was listed both ways.
    pub const AMBIGUOUS_FAT: &str = "ambiguous FAT width";
    /// A directory was larger than the size cap and was truncated.
    pub const DIR_SIZE_CAP: &str = "directory size cap";
    /// A FAT/exFAT cluster chain looped.
    pub const CHAIN_LOOP: &str = "cluster chain loop";
    /// A directory pointed back at one already listed.
    pub const DIR_CYCLE: &str = "directory cycle";
    /// A cluster chain ended early (outside the volume, free or bad cluster, short FAT).
    pub const BROKEN_CHAIN: &str = "broken cluster chain";
    /// Malformed directory entries or entry sets were skipped.
    pub const BAD_ENTRIES: &str = "malformed directory entries skipped";
    /// The NTFS record scan stopped at its cap before the end of the $MFT.
    pub const MFT_SCAN_CAP: &str = "NTFS record scan cap";
    /// NTFS records or names were skipped (failed fixups, parent loops, too deep, name cap).
    pub const RECORDS_SKIPPED: &str = "NTFS records skipped";
    /// extract(): a file was longer than `ExtractLimits::max_file_bytes` and was cut there.
    pub const FILE_CUT: &str = "file cut at the size limit";
    /// extract(): `max_files` or `max_total_bytes` was reached; later files were not streamed.
    pub const EXTRACT_LIMIT: &str = "extraction limit reached";
    /// extract(): a file's data could not be streamed (compressed or encrypted NTFS data, data
    /// in an extension record, unusable record or runlist).
    pub const EXTRACT_SKIPPED: &str = "file data not extracted";
    /// The NTFS root directory index could not be fully cross-checked.
    pub const ROOT_INDEX: &str = "NTFS root index not fully checked";
    /// An MFT record had more than 16 alternate data streams; the rest were not listed.
    pub const ADS_CAP: &str = "alternate data streams capped";
    /// More than 1000 deleted entries; the rest were not listed.
    pub const DELETED_CAP: &str = "deleted entries capped";
    /// A gap could not be sampled as planned (the 16 MiB sampling cap was reached).
    pub const GAP_NOT_SAMPLED: &str = "gap not fully sampled";
}

/// Prefix of every [`Found::Note`] that means the listing is incomplete.
pub const INCOMPLETE: &str = "incomplete: ";

/// Flag on every entry of a FAT volume whose cluster count sits near the FAT12/FAT16 cut-off,
/// where readers disagree on the FAT width (the spec says FAT12 below 4085 clusters, Windows'
/// fastfat below 4087); such a volume is listed with both widths.
pub const FLAG_FAT_AMBIGUOUS: &str = "fat-ambiguous";
/// Flag on NTFS names whose parent reference leads into a metafile other than the root
/// (listed under `\<metafile-N>\`).
pub const FLAG_HIDDEN_IN_METAFILE: &str = "hidden-in-metafile";
/// Flag on names in the NTFS root directory index ($I30) that no MFT record places in the root.
pub const FLAG_INDEX_ONLY: &str = "index-only";
/// Flag on every entry of a partition Windows would give no drive letter.
pub const FLAG_HIDDEN_PARTITION: &str = "hidden-partition";
/// Flag on an NTFS alternate data stream (listed as `\dir\file:stream`).
pub const FLAG_ADS: &str = "ads";
/// Flag on a Zone.Identifier stream (the mark-of-the-web), instead of FLAG_ADS.
pub const FLAG_ZONE_ID: &str = "zone-id";
/// Flag on a deleted directory entry or MFT record.
pub const FLAG_DELETED: &str = "deleted";
/// Flag on timestamps that were probably set by hand: NTFS times before 1980, any time more
/// than a day after `Limits::now_unix`, or an NTFS creation time more than a day after the
/// modification time.
pub const FLAG_ODD_TIME: &str = "odd-time";
/// NTFS: its $STANDARD_INFORMATION times say it was created before its own $FILE_NAME entry
/// was, or carry no sub-second part while those do: times set by a tool (timestomping), or a
/// copy made with times preserved.
pub const FLAG_TIMES_ALTERED: &str = "timestamps-altered";
/// exFAT: its valid data length is shorter than its size; what lies past it reads as zeros
/// but stays on the stick.
pub const FLAG_PAST_VALID: &str = "past-valid-data";

/// Largest single `Blocks::read` request, in bytes (at least one block).
pub const READ_CHUNK_BYTES: u64 = 64 * 1024;

/// Largest chunk [`extract`] hands to its sink.
pub const EXTRACT_CHUNK: usize = 1 << 20;

/// Bounds for [`extract`] on top of [`Limits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtractLimits {
    /// Most bytes streamed per file; longer files are cut there (reported).
    pub max_file_bytes: u64,
    /// Most bytes streamed in total; extraction stops there (reported).
    pub max_total_bytes: u64,
    /// Most files streamed; extraction stops there (reported).
    pub max_files: usize,
    /// Device reads allowed for file data, added to `Limits::max_read_bytes` (one shared budget).
    pub max_read_bytes: u64,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        ExtractLimits {
            max_file_bytes: 64 << 20,
            max_total_bytes: 512 << 20,
            max_files: 2000,
            max_read_bytes: 640 << 20,
        }
    }
}

const PAGE_BYTES: u64 = 4096;
const CACHE_BYTES: u64 = 4 << 20;
const MAX_ONE_READ: u64 = 16 << 20;
const MAX_READ_ERRORS: u32 = 32;
#[cfg(not(test))]
const MAX_NOTES: usize = 4096;
/// Small in tests, so the cap itself can be reached and checked.
#[cfg(test)]
const MAX_NOTES: usize = 256;
const HARD_MAX_DEPTH: usize = 64;
const MAX_PARTS: usize = 128;
const MAX_LOGICAL: usize = 64;
const MAX_GPT_ENTRIES: u32 = 1024;
const FAT_DIR_MAX: u64 = 2 << 20;
const EXFAT_DIR_MAX: u64 = 256 << 20;
const MAX_RUNS: usize = 1 << 20;
const MFT_WINDOW: u64 = 256 * 1024;
const MAX_PARENT_FETCH: usize = 1 << 20;
const NTFS_ROOT: u64 = 5;
const NTFS_FIRST_USER: u64 = 24;
const NTFS_EXTEND: u64 = 11;
#[cfg(not(test))]
const MAX_LINKS: usize = 1024;
#[cfg(test)]
const MAX_LINKS: usize = 64;
#[cfg(not(test))]
const MAX_STREAMS: usize = 1024;
#[cfg(test)]
const MAX_STREAMS: usize = 16;
const MAX_DELETED: usize = 1_000_000;
const MAX_INDEX_NODES: usize = 1 << 20;
const MAX_INDEX_DEPTH: usize = 32;
/// Cluster counts where FAT readers disagree on FAT12 vs FAT16 (generous around 4085..4087).
const FAT12_BAND: std::ops::RangeInclusive<u64> = 4080..=4095;

/// Walks the partition table and every file system found on `dev`, reporting through `emit`.
/// Order: notes about the partition table, then per volume one `Found::Volume` followed by its
/// entries and notes. Entries come breadth-first: every directory's own entries before any of
/// its subdirectories (NTFS: sorted by depth, then path), so the entry limit cannot hide
/// root-level files behind a deep tree. Never panics and never fails hard.
pub fn scan(dev: &mut dyn Blocks, limits: &Limits, emit: &mut dyn FnMut(Found)) {
    run_scan(dev, limits, limits.max_read_bytes, None, None, emit);
}

/// Where a listed file's data starts on the device, in device blocks: its first cluster (at
/// most [`READ_CHUNK_BYTES`]), or for NTFS data kept inside the MFT record (`resident`), that
/// record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Located {
    pub lba: u64,
    /// 1 ..= max(1, READ_CHUNK_BYTES / block size), never past the end of the device.
    pub count: u32,
    pub resident: bool,
}

/// Lists exactly like [`scan`] (same volumes, entries, flags and notes) and, for every live
/// non-directory entry `pick` returns true for, also says where its data starts through
/// `located` (nothing when it has none: empty, broken first cluster, data in an extension
/// record). Finding that reads nothing more on FAT and exFAT; on NTFS it reads the file's MFT
/// record once more (uncached, counted against the read budget like any read; a failure there
/// only leaves the file unlocated). Deleted entries are never located.
pub fn scan_locating(
    dev: &mut dyn Blocks,
    limits: &Limits,
    pick: &mut dyn FnMut(&Entry) -> bool,
    located: &mut dyn FnMut(&Entry, Located),
    emit: &mut dyn FnMut(Found),
) {
    let loc = Locator { pick, located };
    run_scan(dev, limits, limits.max_read_bytes, None, Some(loc), emit);
}

/// Walks exactly like [`scan`] (same volumes, entries, flags and notes) and, for every
/// non-directory entry for which `want` returns true, streams the file's contents to `sink`
/// as `(entry, chunk, last)` with chunks of at most [`EXTRACT_CHUNK`] bytes. Every file whose
/// streaming starts gets exactly one call with `last == true` (an empty file gets one empty
/// chunk). FAT/exFAT data comes from the cluster chain (exFAT NoFatChain runs are contiguous;
/// bytes past ValidDataLength are zeros); NTFS data from the unnamed $DATA, resident or by
/// runlist (sparse runs and bytes past the initialized size are zeros). A chain is never
/// followed past the file size and is loop-checked. A file cut short (size cap, broken or
/// looping chain, read error) still ends with `last == true`, and a `Found::Incomplete` plus an
/// "incomplete: " note naming it are emitted; files not started (compressed or encrypted NTFS
/// data, data in extension records, extraction limits) get the same report and no sink call.
/// In a volume with an ambiguous FAT width a file can be streamed once per reading.
/// Device reads share one budget: `limits.max_read_bytes + x.max_read_bytes`.
pub fn extract(
    dev: &mut dyn Blocks,
    limits: &Limits,
    x: &ExtractLimits,
    want: &mut dyn FnMut(&Entry) -> bool,
    sink: &mut dyn FnMut(&Entry, &[u8], bool),
    emit: &mut dyn FnMut(Found),
) {
    let ex = Extractor {
        limits: *x,
        want,
        sink,
        files: 0,
        total: 0,
        stopped: false,
    };
    let budget = limits.max_read_bytes.saturating_add(x.max_read_bytes);
    run_scan(dev, limits, budget, Some(ex), None, emit);
}

fn run_scan<'a>(
    dev: &'a mut dyn Blocks,
    limits: &Limits,
    budget: u64,
    ex: Option<Extractor<'a>>,
    loc: Option<Locator<'a>>,
    emit: &mut dyn FnMut(Found),
) {
    let bs = u64::from(dev.block_size());
    if !(256..=65536).contains(&bs) {
        emit(Found::Incomplete(reason::UNSUPPORTED_DEVICE.into()));
        emit(Found::Note(format!(
            "{INCOMPLETE}unsupported block size {bs}; nothing read"
        )));
        return;
    }
    let total = dev.blocks();
    if total == 0 {
        emit(Found::Incomplete(reason::UNSUPPORTED_DEVICE.into()));
        emit(Found::Note(format!(
            "{INCOMPLETE}device reports no blocks; nothing read"
        )));
        return;
    }
    let mut ctx = Ctx {
        disk: Disk::new(dev, bs, total, budget),
        max_entries: limits.max_entries,
        max_depth: limits.max_depth.clamp(1, HARD_MAX_DEPTH),
        entries: 0,
        notes: 0,
        last_note: String::new(),
        out: Vec::new(),
        vol: 0,
        gaps: HashSet::new(),
        dedupe: None,
        extra_flags: Vec::new(),
        now: limits.now_unix,
        deleted: 0,
        vol_meta: Vec::new(),
        fs_bytes: None,
        sampled: 0,
        ex,
        loc,
    };
    let (parts, layout) = partitions(&mut ctx);
    for (start, len, kind) in table_gaps(total, bs, &parts, &layout) {
        sample_gap(&mut ctx, start, len, kind, &layout.structures);
    }
    ctx.flush(emit);
    for (i, p) in parts.iter().enumerate() {
        ctx.vol = i;
        ctx.vol_meta.clear();
        ctx.fs_bytes = None;
        if p.hidden.is_some() {
            ctx.extra_flags.push(FLAG_HIDDEN_PARTITION);
        }
        let (fs, label) = if ctx.disk.dead() {
            ("unknown", None)
        } else {
            walk_volume(&mut ctx, p)
        };
        ctx.extra_flags.clear();
        let mut meta = p.meta.clone();
        if let Some(why) = &p.hidden {
            meta.push(("Hidden", why.clone()));
        }
        meta.append(&mut ctx.vol_meta);
        let mut slack = None;
        if let Some(fs_bytes) = ctx.fs_bytes {
            let fs_blocks = fs_bytes.div_ceil(bs);
            meta.push(("File system size", size_vs(fs_blocks, p.sectors)));
            if fs_blocks < p.sectors {
                slack = Some((p.start + fs_blocks, p.sectors - fs_blocks));
            }
        }
        emit(Found::Volume(Volume {
            index: i,
            start_lba: p.start,
            sectors: p.sectors,
            scheme: p.scheme,
            part_type: p.ptype.clone(),
            part_name: p.name.clone(),
            fs,
            label: label.and_then(tidy_label),
            hidden: p.hidden.is_some(),
            meta,
        }));
        if let Some((start, len)) = slack {
            sample_gap(&mut ctx, start, len, "volume-slack", &[]);
        }
        ctx.flush(emit);
    }
    if ctx.disk.exhausted {
        let msg = format!(
            "read budget of {} bytes exhausted; the scan stopped there",
            ctx.disk.budget
        );
        ctx.gap(reason::READ_BUDGET, msg);
    } else if ctx.disk.errors >= MAX_READ_ERRORS {
        ctx.gap(
            reason::DEVICE_GAVE_UP,
            format!("{MAX_READ_ERRORS} read errors; the device was given up"),
        );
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

/// (year, month, day) to days since 1970-01-01; the inverse of `civil_from_days`.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // 0..=399
    let m = i64::from(m);
    let mp = if m > 2 { m - 3 } else { m + 9 }; // March is 0
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Unix seconds for a civil date and time; None when a field is out of range.
fn unix_time(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
    if !(1..=12).contains(&mo) || d == 0 || d > days_in_month(y, mo) || h > 23 || mi > 59 || s > 59
    {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + i64::from(h * 3600 + mi * 60 + s))
}

/// "YYYY-MM-DD HH:MM" for years 1..=9999.
fn fmt_unix(t: i64) -> Option<String> {
    let (y, m, d) = civil_from_days(t.div_euclid(86_400));
    let r = t.rem_euclid(86_400);
    (1..=9999)
        .contains(&y)
        .then(|| format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", r / 3600, r % 3600 / 60))
}

/// "YYYY-MM-DD".
fn fmt_date(t: i64) -> Option<String> {
    fmt_unix(t).and_then(|s| s.get(..10).map(str::to_string))
}

/// FAT/exFAT packed date and time (local time, 2-second resolution) as seconds since 1970,
/// reading the local time as if it were UTC.
fn fat_unix(date: u16, time: u16) -> Option<i64> {
    if date == 0 {
        return None;
    }
    unix_time(
        1980 + i64::from(date >> 9),
        u32::from((date >> 5) & 0x0F),
        u32::from(date & 0x1F),
        u32::from(time >> 11),
        u32::from((time >> 5) & 0x3F),
        (u32::from(time & 0x1F) * 2).min(59),
    )
}

fn exfat_unix(ts: u32) -> Option<i64> {
    fat_unix((ts >> 16) as u16, ts as u16)
}

/// NTFS FILETIME (100 ns ticks since 1601-01-01 UTC) as Unix seconds.
fn filetime_unix(ft: u64) -> Option<i64> {
    (ft != 0).then(|| (ft / 10_000_000) as i64 - 11_644_473_600)
}

/// 1980-01-01 00:00 UTC.
const UNIX_1980: i64 = 315_532_800;

/// Timestamps that were probably set by hand: NTFS times before 1980, any time more than a day
/// in the future, or an NTFS creation time more than a day after the modification time.
fn odd_time(created: Option<i64>, modified: Option<i64>, now: Option<i64>, ntfs: bool) -> bool {
    const DAY: i64 = 86_400;
    let times = || [created, modified].into_iter().flatten();
    (ntfs && times().any(|t| t < UNIX_1980))
        || now.is_some_and(|n| times().any(|t| t > n.saturating_add(DAY)))
        || (ntfs && matches!((created, modified), (Some(c), Some(m)) if c > m.saturating_add(DAY)))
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
    /// Reasons already sent as Found::Incomplete (each goes out once per scan).
    gaps: HashSet<&'static str>,
    /// While set, entries whose (path, size, dir) was already emitted are dropped.
    dedupe: Option<HashSet<(String, u64, bool)>>,
    /// Added to every entry's flags (hidden partition, ambiguous FAT width).
    extra_flags: Vec<&'static str>,
    /// Limits::now_unix, for the odd-time check.
    now: Option<i64>,
    /// Deleted entries listed so far (their own cap, MAX_DELETED).
    deleted: usize,
    /// The current volume's file-system details and size in bytes, set by its walker.
    vol_meta: Vec<(&'static str, String)>,
    fs_bytes: Option<u64>,
    /// Bytes sampled from gaps so far.
    sampled: u64,
    /// extract(): the caller's filter and sink, and what has been streamed.
    ex: Option<Extractor<'a>>,
    /// scan_locating(): which files to locate, and where their locations go.
    loc: Option<Locator<'a>>,
}

struct Locator<'a> {
    pick: &'a mut dyn FnMut(&Entry) -> bool,
    located: &'a mut dyn FnMut(&Entry, Located),
}

struct Extractor<'a> {
    limits: ExtractLimits,
    want: &'a mut dyn FnMut(&Entry) -> bool,
    sink: &'a mut dyn FnMut(&Entry, &[u8], bool),
    files: usize,
    total: u64,
    stopped: bool,
}

/// Where a file's data lives.
#[derive(Clone, Copy)]
enum FileData<'c> {
    Clusters(Span<'c>),
    /// The unnamed $DATA of an MFT record, or the named stream at this index with this raw
    /// name.
    Mft {
        vol: &'c NtfsVol,
        rec: u64,
        stream: Option<(usize, &'c str)>,
    },
}

/// FAT/exFAT file data: `len` bytes from cluster `first` (chained, or contiguous for exFAT
/// NoFatChain), of which the first `valid` are real (exFAT ValidDataLength).
#[derive(Clone, Copy)]
struct Span<'c> {
    cl: &'c Clus,
    first: u32,
    len: u64,
    valid: u64,
    contiguous: bool,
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
                self.incomplete(reason::NOTES_SUPPRESSED);
                self.out.push(Found::Note(format!(
                    "{INCOMPLETE}more than {MAX_NOTES} notes; the rest are suppressed"
                )));
            }
            return;
        }
        self.notes += 1;
        self.last_note.clone_from(&msg);
        self.out.push(Found::Note(msg));
    }

    /// Sends `reason` as a Found::Incomplete, once per scan; not subject to the note cap.
    fn incomplete(&mut self, reason: &'static str) {
        if self.gaps.insert(reason) {
            self.out.push(Found::Incomplete(reason.to_string()));
        }
    }

    /// Something was skipped or cut short: a Found::Incomplete plus an "incomplete: " note.
    fn gap(&mut self, reason: &'static str, detail: impl Into<String>) {
        self.incomplete(reason);
        self.note(format!("{INCOMPLETE}{}", detail.into()));
    }

    /// A read failed: the reason tells the budget, a dead device and a single error apart.
    fn gap_read(&mut self, detail: impl Into<String>) {
        let r = if self.disk.exhausted {
            reason::READ_BUDGET
        } else if self.disk.errors >= MAX_READ_ERRORS {
            reason::DEVICE_GAVE_UP
        } else {
            reason::READ_ERROR
        };
        self.gap(r, detail);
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

    /// Emits `e`; under extract(), also streams its data if the caller wants it.
    fn push_file(&mut self, mut e: Entry, data: Option<FileData<'_>>) {
        if self.full() {
            return;
        }
        for f in &self.extra_flags {
            if !e.flags.contains(f) {
                e.flags.push(f);
            }
        }
        let dup = match &mut self.dedupe {
            Some(seen) => !seen.insert((e.path.clone(), e.size, e.dir)),
            None => false,
        };
        // A duplicate from the second reading of an ambiguous FAT may still hold other data.
        let job = match data {
            Some(d) if self.ex.is_some() && !e.dir => Some((e.clone(), d)),
            _ => None,
        };
        // scan_locating(): where the data of a file the caller picked starts.
        let find = match (data, self.loc.as_mut()) {
            (Some(d), Some(l)) if !dup && !e.dir => (l.pick)(&e).then(|| (e.clone(), d)),
            _ => None,
        };
        if let Some((entry, d)) = find {
            locate_file(self, &entry, d);
        }
        if !dup {
            self.entries += 1;
            self.out.push(Found::Entry(e));
            if self.full() {
                let msg = format!(
                    "entry limit of {} reached; the listing is truncated",
                    self.max_entries
                );
                self.gap(reason::ENTRY_LIMIT, msg);
            }
        }
        if let Some((entry, d)) = job {
            extract_file(self, &entry, d);
        }
    }

    /// Emits a deleted entry, counted against MAX_DELETED, not max_entries; under extract(),
    /// streams what is still where its data was (it may since have been reused).
    fn push_deleted(&mut self, mut e: Entry, data: Option<FileData<'_>>) {
        if self.deleted >= MAX_DELETED {
            if self.deleted == MAX_DELETED {
                self.deleted += 1;
                self.gap(
                    reason::DELETED_CAP,
                    format!("more than {MAX_DELETED} deleted entries; the rest are not listed"),
                );
            }
            return;
        }
        for f in &self.extra_flags {
            if !e.flags.contains(f) {
                e.flags.push(f);
            }
        }
        if let Some(seen) = &mut self.dedupe {
            if !seen.insert((e.path.clone(), e.size, e.dir)) {
                return;
            }
        }
        self.deleted += 1;
        let job = match data {
            Some(d) if self.ex.is_some() && !e.dir => Some((e.clone(), d)),
            _ => None,
        };
        self.out.push(Found::Entry(e));
        if let Some((entry, d)) = job {
            extract_file(self, &entry, d);
        }
    }

    fn flush(&mut self, emit: &mut dyn FnMut(Found)) {
        for f in self.out.drain(..) {
            emit(f);
        }
    }
}

/// What an Entry says about a file apart from where it is.
#[derive(Clone, Copy, Default)]
struct FileMeta {
    dir: bool,
    size: u64,
    /// Windows FILE_ATTRIBUTE_* bits (FAT and exFAT use the same low bits).
    attrs: u32,
    created: Option<i64>,
    modified: Option<i64>,
    accessed: Option<i64>,
    /// FAT keeps only a date for the last access.
    access_date_only: bool,
    deleted: bool,
    ntfs: bool,
}

/// Attribute letters in a fixed order: R H S A D C E T O P L.
fn attr_letters(a: u32, dir: bool) -> String {
    const BITS: [(u32, char); 11] = [
        (0x0001, 'R'),
        (0x0002, 'H'),
        (0x0004, 'S'),
        (0x0020, 'A'),
        (0x0010, 'D'),
        (0x0800, 'C'),
        (0x4000, 'E'),
        (0x0100, 'T'),
        (0x1000, 'O'),
        (0x0400, 'P'),
        (0x0200, 'L'),
    ];
    let a = if dir { a | 0x10 } else { a };
    BITS.iter()
        .filter(|(b, _)| a & b != 0)
        .map(|(_, c)| *c)
        .collect()
}

/// The Entry for a file at `path` (last component `name`), `depth` levels below the root.
fn entry_at(ctx: &Ctx, path: String, name: &str, depth: usize, m: &FileMeta) -> Entry {
    let hidden = m.attrs & 0x02 != 0;
    let system = m.attrs & 0x04 != 0;
    let mut flags = flags_for(name, m.dir, hidden, system, depth == 1);
    if m.deleted {
        flags.push(FLAG_DELETED);
    }
    if odd_time(m.created, m.modified, ctx.now, m.ntfs) {
        flags.push(FLAG_ODD_TIME);
    }
    let accessed = if m.access_date_only {
        m.accessed.and_then(fmt_date)
    } else {
        m.accessed.and_then(fmt_unix)
    };
    Entry {
        volume: ctx.vol,
        path,
        dir: m.dir,
        size: m.size,
        hidden,
        system,
        modified: m.modified.and_then(fmt_unix),
        created: m.created.and_then(fmt_unix),
        accessed,
        attrs: attr_letters(m.attrs, m.dir),
        deleted: m.deleted,
        flags,
        ondisk: Vec::new(),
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
    /// Why Windows would give this partition no drive letter, when it would not.
    hidden: Option<String>,
    meta: Vec<(&'static str, String)>,
}

impl Part {
    fn new(start: u64, sectors: u64, scheme: &'static str, ptype: String) -> Part {
        Part {
            start,
            sectors,
            scheme,
            ptype,
            name: None,
            hidden: None,
            meta: Vec::new(),
        }
    }
}

/// The partition table's shape, used to find space outside every partition.
#[derive(Default)]
struct Layout {
    /// A partition table (MBR or GPT) was found; a superfloppy has none.
    table: bool,
    /// Sectors (start, count) holding the table itself: MBR, EBRs, GPT headers and entries.
    structures: Vec<(u64, u64)>,
    /// GPT: the first and last usable LBA.
    usable: Option<(u64, u64)>,
}

fn partitions(ctx: &mut Ctx) -> (Vec<Part>, Layout) {
    let mut layout = Layout::default();
    let s0 = match ctx.disk.read_at(0, 512) {
        Ok(v) => v,
        Err(e) => {
            ctx.gap_read(format!("cannot read LBA 0: {e}"));
            return (Vec::new(), layout);
        }
    };
    let sig = has_sig(&s0);
    if sig && detect_fs(&s0).is_some() {
        let p = Part::new(0, ctx.disk.total, "none", "superfloppy".into());
        return (vec![p], layout);
    }
    layout.structures.push((0, 1));
    let protective = sig && (0..4).any(|i| byte(&s0, 446 + 16 * i + 4) == 0xEE);
    let gpt_only = !sig
        && ctx.disk.total > 1
        && matches!(ctx.disk.read_at(ctx.disk.bs, 8), Ok(h) if h.as_slice() == b"EFI PART");
    if protective || gpt_only {
        if gpt_only {
            ctx.note("LBA 0 has no boot signature, but LBA 1 holds a GPT header");
        }
        if let Some(parts) = gpt(ctx, &mut layout) {
            layout.table = true;
            return (parts, layout);
        }
        ctx.gap(
            reason::GPT_UNUSABLE,
            "GPT unusable; falling back to the MBR partition entries",
        );
    }
    if sig {
        layout.table = true;
        let parts = mbr(ctx, &s0, &mut layout);
        return (parts, layout);
    }
    if s0.iter().all(|&b| b == 0) {
        ctx.note("LBA 0 is blank: no partition table or file system");
    } else {
        ctx.gap(
            reason::PARTITION_TABLE,
            "no partition table or file system recognised at LBA 0",
        );
    }
    (Vec::new(), layout)
}

fn add_part(ctx: &mut Ctx, parts: &mut Vec<Part>, mut p: Part) {
    let total = ctx.disk.total;
    let (start, len, scheme) = (p.start, p.sectors, p.scheme);
    if parts.len() >= MAX_PARTS {
        ctx.gap(
            reason::PARTITION_SKIPPED,
            format!("more than {MAX_PARTS} partitions; the rest are ignored"),
        );
        return;
    }
    if len == 0 {
        ctx.gap(
            reason::PARTITION_SKIPPED,
            format!("{scheme} partition at LBA {start} has zero length; skipped"),
        );
        return;
    }
    if start == 0 || start >= total {
        ctx.gap(
            reason::PARTITION_SKIPPED,
            format!(
                "{scheme} partition at LBA {start} lies outside the device ({total} blocks); skipped"
            ),
        );
        return;
    }
    if parts.iter().any(|q| q.start == start) {
        ctx.gap(
            reason::PARTITION_SKIPPED,
            format!("{scheme} partition at LBA {start} duplicates an earlier one; skipped"),
        );
        return;
    }
    let max = total - start;
    if len > max {
        ctx.gap(
            reason::PARTITION_SKIPPED,
            format!("{scheme} partition at LBA {start} runs past the end of the device; clamped"),
        );
        p.sectors = max;
    }
    parts.push(p);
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
        0x12 => "Compaq diagnostics (OEM)",
        0x17 => "hidden NTFS/exFAT",
        0x1B | 0x1C => "hidden FAT32",
        0x27 => "Windows RE",
        0x42 => "Windows LDM (dynamic disk)",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0x84 => "hibernation (OEM)",
        0x85 => "Linux extended",
        0x8E => "Linux LVM",
        0xA5 => "FreeBSD",
        0xA6 => "OpenBSD",
        0xAF => "HFS+",
        0xDE => "Dell utility (OEM)",
        0xEE => "GPT protective",
        0xEF => "EFI System",
        0xFE => "OEM (LANstep)",
        _ => "unknown",
    };
    format!("0x{t:02X} {n}")
}

/// Why Windows gives an MBR partition of type `t` no drive letter, if it does not: hidden and
/// OEM types, and any type other than the FAT and NTFS/exFAT ones it mounts.
fn mbr_hidden(t: u8) -> Option<String> {
    const HIDDEN: &[u8] = &[
        0x11, 0x12, 0x14, 0x16, 0x17, 0x1B, 0x1C, 0x1E, 0x27, 0x42, 0x84, 0xDE, 0xFE,
    ];
    const LETTERED: &[u8] = &[0x01, 0x04, 0x06, 0x07, 0x0B, 0x0C, 0x0E];
    if HIDDEN.contains(&t) {
        Some(format!("hidden/OEM partition type {}", mbr_type_name(t)))
    } else if !LETTERED.contains(&t) {
        Some(format!(
            "partition type {} gets no drive letter in Windows",
            mbr_type_name(t)
        ))
    } else {
        None
    }
}

fn boot_indicator(s: u8) -> String {
    match s {
        0x80 => "0x80 (active)".into(),
        0x00 => "0x00 (inactive)".into(),
        x => format!("0x{x:02X} (invalid)"),
    }
}

fn mbr_part(start: u64, e: &MbrEnt, disk_sig: &str, logical: bool) -> Part {
    let mut ptype = mbr_type_name(e.ty);
    if logical {
        ptype.push_str(" (logical)");
    }
    let mut p = Part::new(start, e.len, "MBR", ptype.clone());
    p.hidden = mbr_hidden(e.ty);
    p.meta = vec![
        ("Disk signature", disk_sig.to_string()),
        ("Boot indicator", boot_indicator(e.status)),
        ("Partition type", ptype),
    ];
    p
}

fn mbr(ctx: &mut Ctx, s0: &[u8], layout: &mut Layout) -> Vec<Part> {
    let disk_sig = format!("{:08X}", u32_at(s0, 440));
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
            walk_ebr(ctx, e.start, &disk_sig, &mut parts, layout);
        } else {
            add_part(ctx, &mut parts, mbr_part(e.start, &e, &disk_sig, false));
        }
    }
    if parts.is_empty() {
        ctx.note("the MBR holds no usable partition");
    }
    parts
}

fn walk_ebr(
    ctx: &mut Ctx,
    ext_start: u64,
    disk_sig: &str,
    parts: &mut Vec<Part>,
    layout: &mut Layout,
) {
    let mut seen = HashSet::new();
    let mut ebr = ext_start;
    for _ in 0..MAX_LOGICAL {
        if ebr == 0 || ebr >= ctx.disk.total {
            ctx.gap(
                reason::PARTITION_SKIPPED,
                format!("extended partition entry points outside the device (LBA {ebr})"),
            );
            return;
        }
        if !seen.insert(ebr) {
            ctx.gap(
                reason::PARTITION_TABLE,
                format!("extended partition chain loops back to LBA {ebr}; stopped"),
            );
            return;
        }
        let Some(off) = ebr.checked_mul(ctx.disk.bs) else {
            return;
        };
        let s = match ctx.disk.read_at(off, 512) {
            Ok(s) => s,
            Err(e) => {
                ctx.gap_read(format!("cannot read the EBR at LBA {ebr}: {e}"));
                return;
            }
        };
        if !has_sig(&s) {
            ctx.gap(
                reason::PARTITION_TABLE,
                format!("EBR at LBA {ebr} has no boot signature; chain stopped"),
            );
            return;
        }
        layout.structures.push((ebr, 1));
        let l = mbr_entry(&s, 0);
        if l.ty != 0 && !is_extended(l.ty) {
            match ebr.checked_add(l.start) {
                Some(st) => add_part(ctx, parts, mbr_part(st, &l, disk_sig, true)),
                None => ctx.gap(
                    reason::PARTITION_SKIPPED,
                    "logical partition start overflows",
                ),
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
    ctx.gap(
        reason::PARTITION_SKIPPED,
        format!("more than {MAX_LOGICAL} logical partitions; the rest are ignored"),
    );
}

const BASIC_DATA_GUID: &str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";

const GPT_TYPES: &[(&str, &str)] = &[
    (BASIC_DATA_GUID, "Microsoft basic data"),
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

/// GPT attribute bits: 0-2 are defined by UEFI, 60-63 by Microsoft for basic data partitions.
const GPT_ATTRS: [(u32, &str); 7] = [
    (0, "platform required"),
    (1, "EFI ignore"),
    (2, "legacy BIOS bootable"),
    (60, "read-only"),
    (61, "shadow copy"),
    (62, "hidden"),
    (63, "no drive letter"),
];

fn gpt_attrs(a: u64) -> String {
    let set: Vec<&str> = GPT_ATTRS
        .iter()
        .filter(|(b, _)| a >> b & 1 == 1)
        .map(|(_, n)| *n)
        .collect();
    if set.is_empty() {
        format!("0x{a:016X}")
    } else {
        format!("0x{a:016X} ({})", set.join(", "))
    }
}

/// Why Windows gives a GPT partition no drive letter, if it does not: any type other than
/// Microsoft basic data, or the platform-required, EFI-ignore, hidden or no-drive-letter bits.
fn gpt_hidden(ty: &[u8], a: u64) -> Option<String> {
    let mut why = Vec::new();
    if guid_str(ty) != BASIC_DATA_GUID {
        why.push(format!(
            "type {} gets no drive letter in Windows",
            gpt_type_name(ty)
        ));
    }
    let bits: Vec<&str> = [0u32, 1, 62, 63]
        .iter()
        .filter(|b| a >> **b & 1 == 1)
        .filter_map(|b| GPT_ATTRS.iter().find(|(x, _)| x == b).map(|(_, n)| *n))
        .collect();
    if !bits.is_empty() {
        why.push(format!("attributes: {}", bits.join(", ")));
    }
    (!why.is_empty()).then(|| why.join("; "))
}

struct GptHdr {
    entries_lba: u64,
    count: u32,
    esize: u32,
    entries_crc: u32,
    crc_ok: bool,
    first_usable: u64,
    last_usable: u64,
    disk_guid: [u8; 16],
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
        first_usable: u64_at(&b, 40),
        last_usable: u64_at(&b, 48),
        disk_guid: le(&b, 56),
    })
}

/// None: no usable GPT header at all (the caller falls back to the MBR).
fn gpt(ctx: &mut Ctx, layout: &mut Layout) -> Option<Vec<Part>> {
    let total = ctx.disk.total;
    let last = total - 1;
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
        ctx.gap(
            reason::PARTITION_SKIPPED,
            format!("GPT claims {count} partition entries; reading the first {MAX_GPT_ENTRIES}"),
        );
        count = MAX_GPT_ENTRIES;
    }
    let esize = u64::from(hdr.esize);
    let bytes = u64::from(count) * esize; // <= 4 MiB
    // The table's own sectors: both headers and both entry arrays.
    let esec = bytes.div_ceil(ctx.disk.bs);
    layout.structures.extend([
        (1, 1),
        (2, esec),
        (hdr.entries_lba, esec),
        (last, 1),
        (last.saturating_sub(esec), esec),
    ]);
    if hdr.first_usable <= hdr.last_usable && hdr.first_usable < total {
        layout.usable = Some((hdr.first_usable, hdr.last_usable.min(last)));
    }
    let raw = match hdr.entries_lba.checked_mul(ctx.disk.bs) {
        Some(off) => ctx.disk.read_raw(off, bytes),
        None => Err("partition entry LBA overflows".into()),
    };
    let raw = match raw {
        Ok(r) => r,
        Err(e) => {
            ctx.gap_read(format!("cannot read the GPT partition entries: {e}"));
            return Some(Vec::new());
        }
    };
    if count == hdr.count && crc32(&raw) != hdr.entries_crc {
        ctx.note("GPT partition entry array CRC mismatch (used anyway)");
    }
    let disk_guid = guid_str(&hdr.disk_guid);
    let mut parts = Vec::new();
    for e in raw.chunks_exact(esize as usize) {
        let ty = slice(e, 0, 16).unwrap_or(&[]);
        if ty.iter().all(|&b| b == 0) {
            continue;
        }
        let first = u64_at(e, 32);
        let last = u64_at(e, 40);
        if last < first {
            ctx.gap(
                reason::PARTITION_SKIPPED,
                format!("GPT entry ends (LBA {last}) before it starts (LBA {first}); skipped"),
            );
            continue;
        }
        let name = clean_name(&utf16z(slice(e, 56, 72).unwrap_or(&[])));
        let name = if name.trim().is_empty() {
            None
        } else {
            Some(name)
        };
        let attrs = u64_at(e, 48);
        let mut p = Part::new(
            first,
            (last - first).saturating_add(1),
            "GPT",
            gpt_type_name(ty),
        );
        p.hidden = gpt_hidden(ty, attrs);
        p.meta = vec![
            ("Disk GUID", disk_guid.clone()),
            ("Partition GUID", guid_str(slice(e, 16, 16).unwrap_or(&[]))),
            ("Partition type GUID", guid_str(ty)),
            ("Partition type", gpt_type_name(ty)),
            (
                "Partition name",
                name.as_deref().map_or_else(|| "none".into(), quote),
            ),
            ("Attributes", gpt_attrs(attrs)),
        ];
        p.name = name;
        add_part(ctx, &mut parts, p);
    }
    if parts.is_empty() {
        ctx.note("the GPT holds no usable partition");
    }
    Some(parts)
}

fn quote(s: &str) -> String {
    format!("\"{s}\"")
}

// ------------------------------------------------------------------------------------------
// Gaps: space outside every partition, and slack after a file system

const GAP_MIN_BYTES: u64 = 1 << 20;
const SAMPLE_BLOCK: u64 = 64 * 1024;
const SAMPLE_STRIDE: u64 = 8 << 20;
const SAMPLE_PER_GAP: u64 = 4 << 20;
const SAMPLE_TOTAL: u64 = 16 << 20;

/// Space outside every partition, as (start, length, kind) in device blocks: stretches of at
/// least 1 MiB after LBA 0, split where the GPT usable range begins and ends.
fn table_gaps(
    total: u64,
    bs: u64,
    parts: &[Part],
    layout: &Layout,
) -> Vec<(u64, u64, &'static str)> {
    let mut out = Vec::new();
    if !layout.table || total < 2 {
        return out;
    }
    let mut cov: Vec<(u64, u64)> = parts
        .iter()
        .map(|p| (p.start, p.start.saturating_add(p.sectors).min(total)))
        .collect();
    cov.sort_unstable();
    let first = cov.first().map(|c| c.0);
    let last = cov.iter().map(|c| c.1).max();
    let mut cuts = vec![1, total];
    if let Some((fu, lu)) = layout.usable {
        cuts.push(fu.clamp(1, total));
        cuts.push(lu.saturating_add(1).clamp(1, total));
    }
    cuts.sort_unstable();
    cuts.dedup();
    let kind = |a: u64, b: u64| -> &'static str {
        if layout.usable.is_some_and(|(fu, lu)| b <= fu || a > lu) {
            "outside-gpt-usable"
        } else if first.is_some_and(|f| b <= f) {
            "before-first-partition"
        } else if last.is_some_and(|l| a >= l) {
            "after-last-partition"
        } else {
            "unallocated"
        }
    };
    for w in cuts.windows(2) {
        let (lo, hi) = (w[0], w[1]);
        let mut cur = lo;
        for &(s, e) in &cov {
            if e <= cur {
                continue;
            }
            if s >= hi || cur >= hi {
                break;
            }
            if s > cur {
                out.push((cur, s - cur, kind(cur, s)));
            }
            cur = cur.max(e);
        }
        if cur < hi {
            out.push((cur, hi - cur, kind(cur, hi)));
        }
    }
    out.retain(|(_, len, _)| len.saturating_mul(bs) >= GAP_MIN_BYTES);
    out
}

/// Samples a gap (its first and last 64 KiB plus one 64 KiB block per 8 MiB, at most 4 MiB
/// per gap and 16 MiB per scan, all through the read budget) and reports it. Bytes of the
/// partition table's own structures (`skip`, in blocks) do not count as data.
fn sample_gap(ctx: &mut Ctx, start: u64, len: u64, kind: &'static str, skip: &[(u64, u64)]) {
    let bs = ctx.disk.bs;
    let (Some(base), Some(bytes)) = (start.checked_mul(bs), len.checked_mul(bs)) else {
        return;
    };
    let mut blocks: Vec<(u64, u64)> = Vec::new();
    if bytes <= 2 * SAMPLE_BLOCK {
        let mut o = 0;
        while o < bytes {
            let n = (bytes - o).min(SAMPLE_BLOCK);
            blocks.push((o, n));
            o += n;
        }
    } else {
        let n = (2 + bytes / SAMPLE_STRIDE).min(SAMPLE_PER_GAP / SAMPLE_BLOCK);
        let span = u128::from(bytes - SAMPLE_BLOCK);
        for i in 0..n {
            let o = (span * u128::from(i) / u128::from(n - 1)) as u64;
            let o = o - o % bs;
            if blocks.last().is_none_or(|&(p, l)| o >= p + l) {
                blocks.push((o, SAMPLE_BLOCK.min(bytes - o)));
            }
        }
    }
    let (mut nonzero, mut sampled, mut capped) = (false, 0u64, false);
    for (o, n) in blocks {
        if ctx.sampled.saturating_add(n) > SAMPLE_TOTAL {
            capped = true;
            break;
        }
        let Some(at) = base.checked_add(o) else { break };
        match ctx.disk.read_raw(at, n) {
            Ok(mut d) => {
                for &(s, c) in skip {
                    let (Some(lo), Some(hi)) = (
                        s.checked_mul(bs),
                        s.checked_add(c).and_then(|e| e.checked_mul(bs)),
                    ) else {
                        continue;
                    };
                    let (lo, hi) = (lo.max(at), hi.min(at + n));
                    if lo < hi {
                        if let Some(r) = d.get_mut((lo - at) as usize..(hi - at) as usize) {
                            r.fill(0);
                        }
                    }
                }
                nonzero |= d.iter().any(|&b| b != 0);
                sampled += n;
                ctx.sampled += n;
            }
            Err(e) => {
                ctx.gap_read(format!("{kind} space at LBA {start}: {e}"));
                break;
            }
        }
    }
    ctx.out.push(Found::Gap(Gap {
        start_lba: start,
        sectors: len,
        kind,
        nonzero,
        sampled_bytes: sampled,
    }));
    if nonzero {
        ctx.note(format!(
            "data in {kind} space: {len} sectors at LBA {start} are not all zero"
        ));
    }
    if capped {
        ctx.gap(
            reason::GAP_NOT_SAMPLED,
            format!(
                "{kind} space at LBA {start} sampled only in part: the scan's {} MiB sampling cap was reached",
                SAMPLE_TOTAL >> 20
            ),
        );
    }
}

/// How a file system's own size compares with its partition's (both in device blocks).
fn size_vs(fs: u64, part: u64) -> String {
    match fs.cmp(&part) {
        std::cmp::Ordering::Equal => format!("{fs} sectors, the size of the partition"),
        std::cmp::Ordering::Less => format!(
            "{fs} sectors; the partition has {part} ({} sectors of slack)",
            part - fs
        ),
        std::cmp::Ordering::Greater => {
            format!("{fs} sectors, larger than the partition ({part}); its end is cut off")
        }
    }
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
        ctx.gap(reason::PARTITION_SKIPPED, "partition offset overflows");
        return ("unknown", None);
    };
    let b = match ctx.disk.read_at(off, 512) {
        Ok(b) => b,
        Err(e) => {
            ctx.gap_read(format!(
                "cannot read the boot sector at LBA {}: {e}",
                p.start
            ));
            return ("unknown", None);
        }
    };
    match detect_fs(&b) {
        Some(Detected::Fat(bpb)) => (fat_name(bpb.width), walk_fat(ctx, &bpb, off)),
        Some(Detected::ExFat) => ("exFAT", walk_exfat(ctx, &b, off)),
        Some(Detected::Ntfs) => ("NTFS", walk_ntfs(ctx, &b, off)),
        None if b.iter().all(|&x| x == 0) => {
            ctx.note(format!("LBA {} is blank: no file system", p.start));
            ("unknown", None)
        }
        None => {
            ctx.gap(
                reason::UNKNOWN_FS,
                format!("no FAT, exFAT or NTFS file system at LBA {}", p.start),
            );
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
    /// The FAT has no entry for this cluster.
    NoEntry,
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
        let Some(at) = self
            .fat_off
            .checked_add(eo)
            .filter(|_| eo + n <= self.fat_bytes)
        else {
            return Ok(Next::NoEntry);
        };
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
            ctx.gap(
                reason::BROKEN_CHAIN,
                format!(
                    "{}: cluster chain points outside the volume (cluster {c})",
                    show(path)
                ),
            );
            break;
        }
        if !seen.insert(c) {
            ctx.gap(
                reason::CHAIN_LOOP,
                format!(
                    "{}: cluster chain loops back to cluster {c}; truncated",
                    show(path)
                ),
            );
            break;
        }
        chain.push(c);
        match cl.next(&mut ctx.disk, c) {
            Ok(Next::End) => break,
            Ok(Next::Free) => {
                ctx.gap(
                    reason::BROKEN_CHAIN,
                    format!(
                        "{}: cluster chain runs into a free cluster after {c}",
                        show(path)
                    ),
                );
                break;
            }
            Ok(Next::Bad) => {
                ctx.gap(
                    reason::BROKEN_CHAIN,
                    format!(
                        "{}: cluster chain runs into a bad cluster after {c}",
                        show(path)
                    ),
                );
                break;
            }
            Ok(Next::Cluster(n)) => {
                if chain.len() as u64 >= max_clusters {
                    ctx.gap(
                        reason::DIR_SIZE_CAP,
                        format!(
                            "{}: directory larger than {max_bytes} bytes; truncated",
                            show(path)
                        ),
                    );
                    break;
                }
                c = n;
            }
            Ok(Next::NoEntry) => {
                ctx.gap(
                    reason::BROKEN_CHAIN,
                    format!(
                        "{}: cluster {c} has no FAT entry (the FAT is too small)",
                        show(path)
                    ),
                );
                break;
            }
            Err(e) => {
                ctx.gap_read(format!("{}: {e}", show(path)));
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
                ctx.gap_read(format!("{}: cannot read the directory: {e}", show(path)));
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
        ctx.gap(
            reason::BROKEN_CHAIN,
            format!(
                "{}: contiguous directory runs outside the volume",
                show(path)
            ),
        );
        return Vec::new();
    }
    let r = match cl.off(first) {
        Some(off) => ctx.disk.read_at(off, len),
        None => Err("cluster offset overflows".into()),
    };
    r.unwrap_or_else(|e| {
        ctx.gap_read(format!("{}: cannot read the directory: {e}", show(path)));
        Vec::new()
    })
}

// ------------------------------------------------------------------------------------------
// FAT12/16/32

struct FatBpb {
    width: Width,
    /// The other width, also read when the cluster count is near the FAT12/FAT16 cut-off.
    alt: Option<Width>,
    bps: u64,
    spc: u64,
    rsvd: u64,
    nfats: u64,
    root_entries: u64,
    fat_sz: u64,
    /// Cluster count from the geometry, before any clamping.
    raw_clusters: u64,
    root_cluster: u32,
    /// The boot sector's volume label (BS_VolLab), when it has one.
    label: Option<String>,
    oem: String,
    serial: Option<u32>,
    total: u64,
    media: u8,
    /// FAT32: sector of the FSInfo structure.
    fsinfo: u64,
}

/// Clusters usable when the FAT is read with width `w`: no more than the FAT holds or the width
/// can address (the highest cluster number stays below the "bad cluster" value).
fn fat_clusters(raw: u64, fat_sz: u64, bps: u64, w: Width) -> u64 {
    let (bits, max) = match w {
        Width::F12 => (12, 0xFF5),
        Width::F16 => (16, 0xFFF5),
        _ => (32, 0x0FFF_FFF5),
    };
    raw.min((fat_sz * bps * 8 / bits).saturating_sub(2))
        .min(max)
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
        let raw = (total - meta) / spc;
        // FAT32 is chosen by the BPB layout (sectors-per-FAT16 == 0), as Windows and Linux do.
        // FAT12 vs FAT16 goes by cluster count, and readers disagree near the cut-off (the spec
        // says FAT12 below 4085, fastfat below 4087): there both widths are read.
        let width = if fat32 {
            Width::F32
        } else if raw < 4085 {
            Width::F12
        } else {
            Width::F16
        };
        let alt = match width {
            Width::F12 if FAT12_BAND.contains(&raw) => Some(Width::F16),
            Width::F16 if FAT12_BAND.contains(&raw) => Some(Width::F12),
            _ => None,
        };
        if fat_clusters(raw, fat_sz, bps, width) == 0 {
            return None;
        }
        // Extended boot record: drive number, then signature 0x29, serial, label, type.
        // FAT12/16 put it at 36, FAT32 at 64.
        let ebr = if fat32 { 64 } else { 36 };
        let extended = byte(b, ebr + 2) == 0x29;
        let label = if extended {
            slice(b, ebr + 7, 11)
                .map(latin1)
                .map(|s| s.trim_end().to_string())
                .filter(|s| !s.is_empty() && s != "NO NAME")
        } else {
            None
        };
        Some(FatBpb {
            width,
            alt,
            bps,
            spc,
            rsvd,
            nfats,
            root_entries,
            fat_sz,
            raw_clusters: raw,
            root_cluster: if fat32 { u32_at(b, 44) } else { 0 },
            label,
            oem: clean_name(&latin1(slice(b, 3, 8).unwrap_or(&[]))),
            serial: extended.then(|| u32_at(b, ebr + 3)),
            total,
            media,
            fsinfo: if fat32 { u64::from(u16_at(b, 48)) } else { 0 },
        })
    }
}

struct FatVol {
    cl: Clus,
    root_off: u64,
    root_bytes: u64,
}

impl FatVol {
    fn new(b: &FatBpb, vol_off: u64, width: Width) -> Option<FatVol> {
        let fat_off = vol_off.checked_add(b.rsvd.checked_mul(b.bps)?)?;
        let fat_bytes = b.fat_sz.checked_mul(b.bps)?;
        let root_off = fat_off.checked_add(fat_bytes.checked_mul(b.nfats)?)?;
        let root_bytes = b.root_entries * 32;
        let data_off = root_off.checked_add(root_bytes.div_ceil(b.bps).checked_mul(b.bps)?)?;
        Some(FatVol {
            cl: Clus {
                width,
                fat_off,
                fat_bytes,
                cluster_bytes: b.bps.checked_mul(b.spc)?,
                data_off,
                clusters: fat_clusters(b.raw_clusters, b.fat_sz, b.bps, width),
            },
            root_off,
            root_bytes,
        })
    }
}

/// A directory waiting to be listed (the FAT and exFAT walks are breadth-first, so every
/// directory's own entries are emitted before any of its subdirectories is read).
struct PendingDir {
    first: u32,
    /// exFAT only: directory size and the NoFatChain flag.
    len: u64,
    nofat: bool,
    path: String,
    depth: usize,
}

struct FatDirEnt {
    name: String,
    /// The 8.3 name as stored ("INVOIC~1.EXE"; a deleted entry's first letter is "?").
    short: String,
    attr: u8,
    cluster: u32,
    size: u32,
    date: u16,
    time: u16,
    cdate: u16,
    ctime: u16,
    adate: u16,
    deleted: bool,
}

/// The 8.3 name of a raw FAT directory entry, "NAME.EXT".
fn short_83(e: &[u8]) -> String {
    let ch = |b: u8, first: bool| match b {
        0xE5 if first => '?',
        0x05 if first => '\u{E5}',
        0x20..=0x7E => b as char,
        _ => '?',
    };
    let base: String = (0..8.min(e.len()))
        .map(|i| ch(e[i], i == 0))
        .collect::<String>()
        .trim_end()
        .to_string();
    let ext: String = (8..11.min(e.len()))
        .map(|i| ch(e[i], false))
        .collect::<String>()
        .trim_end()
        .to_string();
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

impl FatDirEnt {
    fn from_raw(e: &[u8], name: &str, fat32: bool, deleted: bool) -> FatDirEnt {
        let hi = if fat32 {
            u32::from(u16_at(e, 20)) << 16
        } else {
            0
        };
        FatDirEnt {
            name: clean_name(name),
            short: short_83(e),
            attr: byte(e, 11),
            cluster: hi | u32::from(u16_at(e, 26)),
            size: u32_at(e, 28),
            date: u16_at(e, 24),
            time: u16_at(e, 22),
            cdate: u16_at(e, 16),
            ctime: u16_at(e, 14),
            adate: u16_at(e, 18),
            deleted,
        }
    }

    fn meta(&self) -> FileMeta {
        let dir = self.attr & 0x10 != 0;
        FileMeta {
            dir,
            size: if dir { 0 } else { u64::from(self.size) },
            attrs: u32::from(self.attr & 0x37),
            created: fat_unix(self.cdate, self.ctime),
            modified: fat_unix(self.date, self.time),
            accessed: fat_unix(self.adate, 0),
            access_date_only: true,
            deleted: self.deleted,
            ntfs: false,
        }
    }
}

#[derive(Default)]
struct FatDir {
    entries: Vec<FatDirEnt>,
    /// Deleted entries (0xE5), names recovered where a long name allows.
    gone: Vec<FatDirEnt>,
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

fn lfn_units(e: &[u8]) -> [u16; 13] {
    let mut slot = [0u16; 13];
    for (k, o) in LFN_CHARS.iter().enumerate() {
        slot[k] = u16_at(e, *o);
    }
    slot
}

/// A deleted short entry: its first byte is lost (0xE5). When deleted long-name entries with
/// one checksum precede it, the checksum pins that byte down and the long name comes back;
/// otherwise the name starts with '?'.
fn deleted_entry(e: &[u8], lfn: &[[u16; 13]], sum: Option<u8>, fat32: bool) -> Option<FatDirEnt> {
    let short: [u8; 11] = le(e, 0);
    let rest = short.get(1..).unwrap_or(&[]);
    if rest.iter().any(|&c| c < 0x20) || rest == b"          " || rest == b".         " {
        return None;
    }
    let first = sum.filter(|_| !lfn.is_empty()).and_then(|s| {
        (0x21u8..=0x7E).find(|&c| {
            let mut t = short;
            t[0] = c;
            lfn_checksum(&t) == s
        })
    });
    let first = first.filter(|c| !c.is_ascii_lowercase() && !b"\"*+,./:;<=>?[\\]|".contains(c));
    let long = first.and_then(|_| {
        let units: Vec<u16> = lfn
            .iter()
            .rev()
            .flatten()
            .copied()
            .take_while(|&u| u != 0 && u != 0xFFFF)
            .collect();
        (!units.is_empty()).then(|| String::from_utf16_lossy(&units))
    });
    let mut s = short;
    s[0] = first.unwrap_or(b'?');
    let name = long.unwrap_or_else(|| short_name(&s, byte(e, 12)));
    Some(FatDirEnt::from_raw(e, &name, fat32, true))
}

/// Parses up to `cap` live entries (the label is still found past the cap) and up to
/// MAX_DELETED deleted ones.
fn parse_fat_dir(data: &[u8], fat32: bool, cap: usize) -> FatDir {
    let mut d = FatDir::default();
    let mut lfn = [[0u16; 13]; 20];
    let mut lfn_total = 0usize; // slots in the current sequence; 0 = none
    let mut lfn_next = 0usize; // next expected ordinal; 0 = sequence complete
    let mut lfn_sum = 0u8;
    // Deleted long-name entries (on-disk order) and their common checksum.
    let mut del: Vec<[u16; 13]> = Vec::new();
    let mut del_sum: Option<u8> = None;
    for e in data.chunks_exact(32) {
        let b0 = byte(e, 0);
        if b0 == 0 {
            break;
        }
        let attr = byte(e, 11);
        if b0 == 0xE5 {
            lfn_total = 0;
            if attr & 0x3F == 0x0F {
                let s = byte(e, 13);
                del_sum = match (del.is_empty(), del_sum) {
                    (true, _) => Some(s),
                    (false, Some(x)) if x == s => Some(x),
                    _ => None,
                };
                if del.len() < 20 {
                    del.push(lfn_units(e));
                } else {
                    del_sum = None;
                }
                continue;
            }
            if attr & 0x08 == 0 && d.gone.len() < MAX_DELETED {
                if let Some(g) = deleted_entry(e, &del, del_sum, fat32) {
                    d.gone.push(g);
                }
            }
            del.clear();
            del_sum = None;
            continue;
        }
        del.clear();
        del_sum = None;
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
                *slot = lfn_units(e);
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
        d.entries.push(FatDirEnt::from_raw(e, &name, fat32, false));
    }
    d
}

fn fat_name(w: Width) -> &'static str {
    match w {
        Width::F12 => "FAT12",
        Width::F16 => "FAT16",
        Width::F32 => "FAT32",
        Width::Ex => "exFAT",
    }
}

fn walk_fat(ctx: &mut Ctx, bpb: &FatBpb, vol_off: u64) -> Option<String> {
    let raw = bpb.raw_clusters;
    let root_label = if let Some(alt) = bpb.alt {
        // Readers disagree on the width here, and the two readings can follow different
        // cluster chains: list both, so neither reading can hide a directory from us.
        ctx.gap(
            reason::AMBIGUOUS_FAT,
            format!(
                "ambiguous FAT width ({raw} clusters): listed as {} and {}",
                fat_name(bpb.width),
                fat_name(alt)
            ),
        );
        ctx.extra_flags.push(FLAG_FAT_AMBIGUOUS);
        ctx.dedupe = Some(HashSet::new());
        let a = walk_fat_as(ctx, bpb, vol_off, bpb.width);
        let b = walk_fat_as(ctx, bpb, vol_off, alt);
        ctx.extra_flags.retain(|f| *f != FLAG_FAT_AMBIGUOUS);
        ctx.dedupe = None;
        a.or(b)
    } else {
        match bpb.width {
            Width::F32 if raw < 65525 => ctx.note(format!(
                "FAT32 layout with only {raw} clusters (the spec would call that FAT16); read as FAT32 because sectors-per-FAT16 is 0, as Windows and Linux do"
            )),
            Width::F16 if raw >= 65525 => ctx.note(format!(
                "FAT16 layout with {raw} clusters (the spec would call that FAT32); read as FAT16 because sectors-per-FAT16 is set"
            )),
            _ => {}
        }
        walk_fat_as(ctx, bpb, vol_off, bpb.width)
    };
    fat_volume_meta(ctx, bpb, vol_off, root_label.as_deref());
    ctx.fs_bytes = bpb.total.checked_mul(bpb.bps);
    root_label.or_else(|| bpb.label.clone())
}

fn fat_volume_meta(ctx: &mut Ctx, bpb: &FatBpb, vol_off: u64, root_label: Option<&str>) {
    let label = |s: Option<&str>| s.map_or_else(|| "none".to_string(), quote);
    let mut m = vec![
        ("OEM name", quote(&bpb.oem)),
        (
            "Volume serial",
            bpb.serial.map_or_else(
                || "none".into(),
                |s| format!("{:04X}-{:04X}", s >> 16, s & 0xFFFF),
            ),
        ),
        ("BPB label", label(bpb.label.as_deref())),
        ("Root label", label(root_label)),
        ("Bytes per sector", bpb.bps.to_string()),
        ("Cluster size", format!("{} bytes", bpb.bps * bpb.spc)),
        ("Reserved sectors", bpb.rsvd.to_string()),
        ("FATs", bpb.nfats.to_string()),
        ("FAT size", format!("{} sectors", bpb.fat_sz)),
        ("Total clusters", bpb.raw_clusters.to_string()),
        ("Media byte", format!("0x{:02X}", bpb.media)),
    ];
    if bpb.width == Width::F32 {
        let at = bpb
            .fsinfo
            .checked_mul(bpb.bps)
            .and_then(|o| o.checked_add(vol_off))
            .filter(|_| bpb.fsinfo != 0 && bpb.fsinfo < bpb.rsvd);
        let free = match at.map(|o| ctx.disk.read_at(o, 512)) {
            Some(Ok(s)) if u32_at(&s, 0) == 0x4161_5252 && u32_at(&s, 484) == 0x6141_7272 => {
                match u32_at(&s, 488) {
                    0xFFFF_FFFF => "unknown".to_string(),
                    n => format!("{n} (claimed)"),
                }
            }
            Some(Ok(_)) => "no valid FSInfo sector".to_string(),
            Some(Err(e)) => {
                ctx.gap_read(format!("cannot read the FSInfo sector: {e}"));
                "unreadable".to_string()
            }
            None => "no FSInfo sector".to_string(),
        };
        m.push(("FSInfo free clusters", free));
    }
    ctx.vol_meta.extend(m);
}

/// Lists the volume reading the FAT with `width`, breadth-first; returns the root label.
fn walk_fat_as(ctx: &mut Ctx, bpb: &FatBpb, vol_off: u64, width: Width) -> Option<String> {
    let Some(fv) = FatVol::new(bpb, vol_off, width) else {
        ctx.gap(
            reason::FS_REJECTED,
            "FAT geometry overflows; volume not listed",
        );
        return None;
    };
    let fat32 = width == Width::F32;
    let mut visited = HashSet::new();
    let root = if fat32 {
        visited.insert(bpb.root_cluster);
        read_chain(ctx, &fv.cl, bpb.root_cluster, FAT_DIR_MAX, "")
    } else {
        match ctx.disk.read_raw(fv.root_off, fv.root_bytes) {
            Ok(r) => r,
            Err(e) => {
                ctx.gap_read(format!("cannot read the root directory: {e}"));
                Vec::new()
            }
        }
    };
    let dir = parse_fat_dir(&root, fat32, ctx.room());
    drop(root);
    let label = dir.label.clone();
    let mut queue = VecDeque::new();
    fat_list(ctx, &fv.cl, dir, "", 1, &mut visited, &mut queue);
    while let Some(p) = queue.pop_front() {
        if ctx.stop() {
            break;
        }
        let data = read_chain(ctx, &fv.cl, p.first, FAT_DIR_MAX, &p.path);
        let dir = parse_fat_dir(&data, fat32, ctx.room());
        drop(data);
        fat_list(ctx, &fv.cl, dir, &p.path, p.depth, &mut visited, &mut queue);
    }
    label
}

/// Emits one directory's entries (live first, then deleted) and queues its subdirectories.
fn fat_list(
    ctx: &mut Ctx,
    cl: &Clus,
    dir: FatDir,
    path: &str,
    depth: usize,
    visited: &mut HashSet<u32>,
    queue: &mut VecDeque<PendingDir>,
) {
    if dir.invalid > 0 {
        ctx.gap(
            reason::BAD_ENTRIES,
            format!(
                "{}: {} malformed directory entries skipped",
                show(path),
                dir.invalid
            ),
        );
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
        let m = e.meta();
        let child = format!("{path}\\{}", e.name);
        let mut entry = entry_at(ctx, child.clone(), &e.name, depth, &m);
        entry.ondisk = vec![
            ("First cluster", e.cluster.to_string()),
            ("8.3 name", e.short.clone()),
        ];
        let data = (!m.dir).then_some(FileData::Clusters(Span {
            cl,
            first: e.cluster,
            len: m.size,
            valid: m.size,
            contiguous: false,
        }));
        ctx.push_file(entry, data);
        if !m.dir {
            continue;
        }
        if !cl.valid(e.cluster) {
            ctx.gap(
                reason::BROKEN_CHAIN,
                format!(
                    "{child}: directory starts at invalid cluster {}; not listed",
                    e.cluster
                ),
            );
            continue;
        }
        if depth >= ctx.max_depth {
            let msg = format!(
                "{child}: depth limit of {} reached; not listed",
                ctx.max_depth
            );
            ctx.gap(reason::DEPTH_LIMIT, msg);
            continue;
        }
        if !visited.insert(e.cluster) {
            ctx.gap(
                reason::DIR_CYCLE,
                format!(
                    "{child}: directory loop (cluster {} is already listed); not descending",
                    e.cluster
                ),
            );
            continue;
        }
        queue.push_back(PendingDir {
            first: e.cluster,
            len: 0,
            nofat: false,
            path: child,
            depth: depth + 1,
        });
    }
    for g in dir.gone {
        if ctx.disk.dead() {
            return;
        }
        let m = g.meta();
        let mut entry = entry_at(ctx, format!("{path}\\{}", g.name), &g.name, depth, &m);
        entry.ondisk = vec![
            ("First cluster", g.cluster.to_string()),
            ("8.3 name", g.short.clone()),
            ("Cluster chain", "cleared when it was deleted".into()),
        ];
        // Deleting clears its FAT chain: what is left is read as one run from its first
        // cluster, the way it was most likely written.
        let data = (!m.dir).then_some(FileData::Clusters(Span {
            cl,
            first: g.cluster,
            len: m.size,
            valid: m.size,
            contiguous: true,
        }));
        ctx.push_deleted(entry, data);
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
    created: u32,
    modified: u32,
    accessed: u32,
    first: u32,
    len: u64,
    /// ValidDataLength: bytes past it read as zeros.
    valid: u64,
    nofat: bool,
    deleted: bool,
}

/// An exFAT entry's on-disk details.
fn ex_ondisk(e: &ExEnt) -> Vec<(&'static str, String)> {
    let mut v = vec![
        ("First cluster", e.first.to_string()),
        (
            "Stored",
            if e.nofat {
                "as one unbroken run (no FAT chain)".to_string()
            } else {
                "through the FAT chain".to_string()
            },
        ),
    ];
    if e.valid < e.len {
        v.push((
            "Valid data length",
            format!("{} of {} bytes (the rest reads as zeros)", e.valid, e.len),
        ));
    }
    v
}

impl ExEnt {
    fn meta(&self) -> FileMeta {
        let dir = self.attrs & 0x10 != 0;
        FileMeta {
            dir,
            size: if dir { 0 } else { self.len },
            attrs: u32::from(self.attrs & 0x37),
            created: exfat_unix(self.created),
            modified: exfat_unix(self.modified),
            accessed: exfat_unix(self.accessed),
            access_date_only: false,
            deleted: self.deleted,
            ntfs: false,
        }
    }
}

#[derive(Default)]
struct ExDir {
    entries: Vec<ExEnt>,
    /// Deleted entry sets (InUse bits cleared).
    gone: Vec<ExEnt>,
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

/// The File entry at `i` with its `sc` secondaries: a Stream entry of type `stream`, then
/// File Name entries of type `name_ty`. None when the stream entry or the name is missing.
fn ex_entry(
    data: &[u8],
    i: usize,
    sc: usize,
    stream: u8,
    name_ty: u8,
    deleted: bool,
) -> Option<ExEnt> {
    let e = ent(data, i);
    let s = ent(data, i + 1);
    if byte(s, 0) != stream {
        return None;
    }
    let name_len = usize::from(byte(s, 3));
    let mut units: Vec<u16> = Vec::with_capacity(name_len);
    for k in 2..=sc {
        let ne = ent(data, i + k);
        if byte(ne, 0) != name_ty {
            break;
        }
        units.extend((0..15).map(|j| u16_at(ne, 2 + 2 * j)));
    }
    units.truncate(name_len);
    if units.is_empty() {
        return None;
    }
    Some(ExEnt {
        name: String::from_utf16_lossy(&units),
        attrs: u16_at(e, 4),
        created: u32_at(e, 8),
        modified: u32_at(e, 12),
        accessed: u32_at(e, 16),
        first: u32_at(s, 20),
        len: u64_at(s, 24),
        valid: u64_at(s, 8),
        nofat: byte(s, 1) & 0x02 != 0,
        deleted,
    })
}

/// Parses up to `cap` live entry sets (the label is still found past the cap) and up to
/// MAX_DELETED deleted ones.
fn parse_exfat_dir(data: &[u8], cap: usize) -> ExDir {
    let mut d = ExDir::default();
    let n = data.len() / 32;
    // The `sc` entries after `i` are present and every one is a secondary of the given kind
    // (live: 0xC0..=0xFF; deleted: InUse clear, 0x40..=0x7F).
    let secondaries = |i: usize, sc: usize, live: bool| {
        i + sc < n
            && (1..=sc).all(|k| {
                let t = byte(ent(data, i + k), 0);
                if live {
                    t >= 0xC0
                } else {
                    (0x40..=0x7F).contains(&t)
                }
            })
    };
    let mut i = 0;
    while i < n {
        let e = ent(data, i);
        let t = byte(e, 0);
        if t == 0 {
            break;
        }
        let sc = usize::from(byte(e, 1));
        if t == 0x05 {
            // A deleted File entry set. Its checksum covered the InUse bits, so it cannot be
            // checked; it is taken (and skipped as a whole) only when all its secondaries are
            // deleted secondaries and it parses. Anything else advances one entry, so a crafted
            // deleted entry cannot swallow the live sets after it.
            if (2..=18).contains(&sc) && secondaries(i, sc, false) {
                if let Some(g) = ex_entry(data, i, sc, 0x40, 0x41, true) {
                    if d.gone.len() < MAX_DELETED {
                        d.gone.push(g);
                    }
                    i += sc + 1;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if t & 0x80 == 0 {
            i += 1; // other unused entries
            continue;
        }
        match t {
            0x83 => {
                if d.label.is_none() {
                    let cnt = sc.min(11);
                    d.label = Some(utf16(slice(e, 2, cnt * 2).unwrap_or(&[])));
                }
                i += 1;
            }
            0x85 => {
                // A rejected set advances one entry only: its real secondaries are then
                // skipped as strays, and no File entry hidden inside it is lost.
                if !(2..=18).contains(&sc) || !secondaries(i, sc, true) {
                    d.bad_sets += 1;
                    i += 1;
                    continue;
                }
                let set = data.get(i * 32..(i + sc + 1) * 32).unwrap_or(&[]);
                if exfat_set_checksum(set) != u16_at(e, 2) {
                    d.bad_csum += 1;
                    i += 1;
                    continue;
                }
                match ex_entry(data, i, sc, 0xC0, 0xC1, false) {
                    Some(x) => {
                        if d.entries.len() < cap {
                            d.entries.push(x);
                        }
                        i += sc + 1;
                    }
                    None => {
                        d.bad_sets += 1;
                        i += 1;
                    }
                }
            }
            _ => i += 1, // bitmap, upcase, GUID, padding, stray secondaries
        }
    }
    d
}

fn exfat_flags(f: u16) -> String {
    let names: Vec<&str> = [
        (0, "second FAT active"),
        (1, "dirty"),
        (2, "media failure"),
        (3, "clear to zero"),
    ]
    .iter()
    .filter(|(b, _)| f >> b & 1 == 1)
    .map(|(_, n)| *n)
    .collect();
    if names.is_empty() {
        format!("0x{f:04X}")
    } else {
        format!("0x{f:04X} ({})", names.join(", "))
    }
}

fn walk_exfat(ctx: &mut Ctx, b: &[u8], vol_off: u64) -> Option<String> {
    let serial = u32_at(b, 100);
    let rev = u16_at(b, 104);
    let bps_shift = u32::from(byte(b, 108)).min(12);
    ctx.vol_meta.extend([
        (
            "Volume serial",
            format!("{:04X}-{:04X}", serial >> 16, serial & 0xFFFF),
        ),
        ("Revision", format!("{}.{:02}", rev >> 8, rev & 0xFF)),
        (
            "Cluster size",
            format!(
                "{} bytes",
                1u64 << (bps_shift + u32::from(byte(b, 109)).min(25 - bps_shift.min(25)))
            ),
        ),
        ("Cluster count", u32_at(b, 92).to_string()),
        (
            "Percent in use",
            match byte(b, 112) {
                0xFF => "unknown".to_string(),
                p => format!("{p}%"),
            },
        ),
        ("Volume flags", exfat_flags(u16_at(b, 106))),
    ]);
    ctx.fs_bytes = u64_at(b, 72).checked_mul(1u64 << bps_shift);
    let (cl, root) = match exfat_geom(b, vol_off) {
        Ok(g) => g,
        Err(e) => {
            ctx.gap(
                reason::FS_REJECTED,
                format!("exFAT boot sector rejected: {e}"),
            );
            return None;
        }
    };
    let mut visited = HashSet::new();
    visited.insert(root);
    let data = read_chain(ctx, &cl, root, EXFAT_DIR_MAX, "");
    let dir = parse_exfat_dir(&data, ctx.room());
    drop(data);
    let label = dir.label.clone();
    let mut queue = VecDeque::new();
    exfat_list(ctx, &cl, dir, "", 1, &mut visited, &mut queue);
    while let Some(p) = queue.pop_front() {
        if ctx.stop() {
            break;
        }
        if p.len > EXFAT_DIR_MAX {
            ctx.gap(
                reason::DIR_SIZE_CAP,
                format!(
                    "{}: directory of {} bytes; only the first {EXFAT_DIR_MAX} are read",
                    p.path, p.len
                ),
            );
        }
        let max = p.len.min(EXFAT_DIR_MAX);
        let mut data = if p.nofat {
            read_contig(ctx, &cl, p.first, max, &p.path)
        } else {
            read_chain(ctx, &cl, p.first, max, &p.path)
        };
        data.truncate(max as usize);
        let dir = parse_exfat_dir(&data, ctx.room());
        drop(data);
        exfat_list(ctx, &cl, dir, &p.path, p.depth, &mut visited, &mut queue);
    }
    label
}

/// Emits one directory's entries (live first, then deleted) and queues its subdirectories.
fn exfat_list(
    ctx: &mut Ctx,
    cl: &Clus,
    dir: ExDir,
    path: &str,
    depth: usize,
    visited: &mut HashSet<u32>,
    queue: &mut VecDeque<PendingDir>,
) {
    if dir.bad_sets > 0 {
        ctx.gap(
            reason::BAD_ENTRIES,
            format!(
                "{}: {} malformed entry sets skipped",
                show(path),
                dir.bad_sets
            ),
        );
    }
    if dir.bad_csum > 0 {
        ctx.gap(
            reason::BAD_ENTRIES,
            format!(
                "{}: {} entry sets with a bad checksum skipped (Linux ignores them too)",
                show(path),
                dir.bad_csum
            ),
        );
    }
    for e in dir.entries {
        if ctx.stop() {
            return;
        }
        let m = e.meta();
        let name = clean_name(&e.name);
        let child = format!("{path}\\{name}");
        let mut entry = entry_at(ctx, child.clone(), &name, depth, &m);
        entry.ondisk = ex_ondisk(&e);
        if !m.dir && e.valid < e.len {
            entry.flags.push(FLAG_PAST_VALID);
        }
        let data = (!m.dir).then_some(FileData::Clusters(Span {
            cl,
            first: e.first,
            len: e.len,
            valid: e.valid.min(e.len),
            contiguous: e.nofat,
        }));
        ctx.push_file(entry, data);
        if !m.dir || e.len == 0 {
            continue;
        }
        if !cl.valid(e.first) {
            ctx.gap(
                reason::BROKEN_CHAIN,
                format!(
                    "{child}: directory starts at invalid cluster {}; not listed",
                    e.first
                ),
            );
            continue;
        }
        if depth >= ctx.max_depth {
            let msg = format!(
                "{child}: depth limit of {} reached; not listed",
                ctx.max_depth
            );
            ctx.gap(reason::DEPTH_LIMIT, msg);
            continue;
        }
        if !visited.insert(e.first) {
            ctx.gap(
                reason::DIR_CYCLE,
                format!(
                    "{child}: directory loop (cluster {} is already listed); not descending",
                    e.first
                ),
            );
            continue;
        }
        queue.push_back(PendingDir {
            first: e.first,
            len: e.len,
            nofat: e.nofat,
            path: child,
            depth: depth + 1,
        });
    }
    for g in dir.gone {
        if ctx.disk.dead() {
            return;
        }
        let name = clean_name(&g.name);
        let m = g.meta();
        let mut entry = entry_at(ctx, format!("{path}\\{name}"), &name, depth, &m);
        entry.ondisk = ex_ondisk(&g);
        // exFAT leaves a deleted file's FAT chain as it was (only its bitmap bits clear).
        let data = (!m.dir).then_some(FileData::Clusters(Span {
            cl,
            first: g.first,
            len: g.len,
            valid: g.valid.min(g.len),
            contiguous: g.nofat,
        }));
        ctx.push_deleted(entry, data);
    }
}

// ------------------------------------------------------------------------------------------
// NTFS

struct NtfsBoot {
    bps: u64,
    cluster: u64,
    rs: u64,
    mft_lcn: u64,
    mirr_lcn: u64,
    total_sectors: u64,
    serial: u64,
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
        bps,
        cluster,
        rs,
        mft_lcn: u64_at(b, 48),
        mirr_lcn: u64_at(b, 56),
        total_sectors: u64_at(b, 40),
        serial: u64_at(b, 72),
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

/// One $FILE_NAME value (also the key of a directory index entry).
#[derive(Debug, Clone)]
struct FnName {
    name: String,
    ns: u8,
    parent: u64,
    parent_seq: u16,
}

/// A named $DATA attribute (alternate data stream).
#[derive(Debug, Clone)]
struct DataAttr {
    size: u64,
    init: u64,
    flags: u16,
    res: Option<Vec<u8>>,
    runs: Option<Vec<u8>>,
}

/// What one MFT record says about its file.
#[derive(Default, Debug)]
struct MftRec {
    seq: u16,
    in_use: bool,
    dir: bool,
    base: u64,
    /// Every distinct (parent, name) $FILE_NAME, at most MAX_LINKS.
    names: Vec<FnName>,
    names_capped: bool,
    /// Namespace rank of the $FILE_NAME the times, size and attributes below come from.
    rank: u8,
    fn_size: u64,
    fn_attrs: u32,
    fn_ctime: u64,
    fn_mtime: u64,
    fn_atime: u64,
    si_attrs: Option<u32>,
    si_ctime: Option<u64>,
    si_mtime: Option<u64>,
    si_atime: Option<u64>,
    /// Unnamed $DATA: size, and the runlist when non-resident and starting at VCN 0.
    data_size: Option<u64>,
    data_runs: Option<Vec<u8>>,
    /// Resident unnamed $DATA, initialized size and attribute flags (compressed, encrypted).
    data_res: Option<Vec<u8>>,
    data_init: u64,
    data_flags: u16,
    /// Named $DATA attributes, at most MAX_STREAMS.
    streams: Vec<(String, DataAttr)>,
    streams_capped: bool,
    attr_list: bool,
    vol_name: Option<String>,
    /// $VOLUME_INFORMATION: major and minor version, flags.
    vol_info: Option<(u8, u8, u16)>,
    /// Directory index "$I30": the $INDEX_ROOT value and the $INDEX_ALLOCATION runlist.
    i30_root: Option<Vec<u8>>,
    i30_alloc: Option<Vec<u8>>,
}

fn res_value(a: &[u8]) -> Option<&[u8]> {
    if byte(a, 8) != 0 {
        return None;
    }
    slice(a, usize::from(u16_at(a, 20)), u32_at(a, 16) as usize)
}

fn attr_name(a: &[u8]) -> String {
    let n = usize::from(byte(a, 9));
    utf16(slice(a, usize::from(u16_at(a, 10)), n * 2).unwrap_or(&[]))
}

/// A $FILE_NAME value: parent reference at 0, name length at 64, namespace at 65, name at 66.
fn parse_fn(v: &[u8]) -> Option<FnName> {
    let n = usize::from(byte(v, 64));
    let nb = slice(v, 66, n * 2)?;
    let pr = u64_at(v, 0);
    Some(FnName {
        name: utf16(nb),
        ns: byte(v, 65),
        parent: pr & 0xFFFF_FFFF_FFFF,
        parent_seq: (pr >> 48) as u16,
    })
}

/// Win32 and Win32+DOS names beat POSIX, which beats DOS-only 8.3 aliases.
fn fn_rank(ns: u8) -> u8 {
    match ns {
        1 | 3 => 3,
        0 => 2,
        _ => 1,
    }
}

/// Attribute flags of a non-resident $DATA; a compression unit means compressed data even
/// with the flag bits clear.
fn data_flags(a: &[u8]) -> u16 {
    let f = u16_at(a, 12);
    if byte(a, 8) != 0 && u16_at(a, 34) != 0 {
        f | 0x0001
    } else {
        f
    }
}

fn parse_attr(m: &mut MftRec, ty: u32, a: &[u8]) {
    let nonres = byte(a, 8) != 0;
    match ty {
        0x10 => {
            if let Some(v) = res_value(a).filter(|v| v.len() >= 36) {
                m.si_ctime = Some(u64_at(v, 0));
                m.si_mtime = Some(u64_at(v, 8));
                m.si_atime = Some(u64_at(v, 24));
                m.si_attrs = Some(u32_at(v, 32));
            }
        }
        0x20 => m.attr_list = true,
        0x30 => {
            let Some(v) = res_value(a) else { return };
            let Some(f) = parse_fn(v) else { return };
            let rank = fn_rank(f.ns);
            if rank > m.rank {
                m.rank = rank;
                m.fn_ctime = u64_at(v, 8);
                m.fn_mtime = u64_at(v, 16);
                m.fn_atime = u64_at(v, 32);
                m.fn_size = u64_at(v, 48);
                m.fn_attrs = u32_at(v, 56);
            }
            // Every name counts: hard links live in other directories under other names.
            let known = m
                .names
                .iter_mut()
                .find(|x| x.parent == f.parent && x.name == f.name);
            if let Some(x) = known {
                if x.ns == 2 && f.ns != 2 {
                    x.ns = f.ns;
                }
            } else if m.names.len() < MAX_LINKS {
                m.names.push(f);
            } else {
                m.names_capped = true;
            }
        }
        0x60 => {
            if let Some(v) = res_value(a) {
                m.vol_name = Some(utf16(v.get(..v.len().min(512)).unwrap_or(&[])));
            }
        }
        0x70 => {
            if let Some(v) = res_value(a).filter(|v| v.len() >= 12) {
                m.vol_info = Some((byte(v, 8), byte(v, 9), u16_at(v, 10)));
            }
        }
        0x80 if byte(a, 9) == 0 => {
            if nonres {
                if u64_at(a, 16) == 0 {
                    m.data_size = Some(u64_at(a, 48));
                    m.data_init = u64_at(a, 56);
                    m.data_flags = data_flags(a);
                    m.data_runs = a.get(usize::from(u16_at(a, 32))..).map(<[u8]>::to_vec);
                }
            } else if let Some(v) = res_value(a) {
                m.data_size = Some(v.len() as u64);
                m.data_flags = u16_at(a, 12);
                m.data_res = Some(v.to_vec());
            }
        }
        0x80 => {
            // A named $DATA: an alternate data stream.
            let d = if nonres {
                if u64_at(a, 16) != 0 {
                    return; // a later piece of a stream whose start is elsewhere
                }
                DataAttr {
                    size: u64_at(a, 48),
                    init: u64_at(a, 56),
                    flags: data_flags(a),
                    res: None,
                    runs: a.get(usize::from(u16_at(a, 32))..).map(<[u8]>::to_vec),
                }
            } else {
                let Some(v) = res_value(a) else { return };
                DataAttr {
                    size: v.len() as u64,
                    init: v.len() as u64,
                    flags: u16_at(a, 12),
                    res: Some(v.to_vec()),
                    runs: None,
                }
            };
            let name = attr_name(a);
            if m.streams.iter().any(|(n, _)| *n == name) {
                return;
            }
            if m.streams.len() < MAX_STREAMS {
                m.streams.push((name, d));
            } else {
                m.streams_capped = true;
            }
        }
        0x90 if attr_name(a) == "$I30" => m.i30_root = res_value(a).map(<[u8]>::to_vec),
        0xA0 if nonres && u64_at(a, 16) == 0 && attr_name(a) == "$I30" => {
            m.i30_alloc = a.get(usize::from(u16_at(a, 32))..).map(<[u8]>::to_vec);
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
        return Err(format!("bytes {pos}..{end} are not mapped by the runlist"));
    }
    Ok(out)
}

struct Link {
    name: String,
    parent: u64,
    parent_seq: u16,
}

struct NtNode {
    /// Every name of the record (hard links), best namespace first. DOS-only 8.3 aliases
    /// appear only when the record has no other name.
    links: Vec<Link>,
    capped: bool,
    seq: u16,
    dir: bool,
    size: u64,
    attrs: u32,
    ctime: u64,
    mtime: u64,
    atime: u64,
    /// A record no longer in use: what is left of a deleted file.
    deleted: bool,
    /// Alternate data streams: raw name, name as shown, size.
    streams: Vec<(String, String, u64)>,
    streams_capped: bool,
    /// $FILE_NAME's times, and whether $STANDARD_INFORMATION was there (its times are above).
    fn_times: (u64, u64, u64),
    si_set: bool,
    /// The unnamed $DATA: inside the record, or (extents, first cluster, clusters); its
    /// initialized size and attribute flags.
    resident: bool,
    runs: Option<(usize, Option<u64>, u64)>,
    init: u64,
    data_flags: u16,
}

impl NtNode {
    /// Its on-disk details, and whether its times look set by a tool.
    fn ondisk(&self, no: u64) -> (Vec<(&'static str, String)>, bool) {
        let mut v = vec![("MFT record", format!("{no} (sequence {})", self.seq))];
        if self.links.len() > 1 {
            v.push(("Names", format!("{} hard links", self.links.len())));
        }
        if !self.dir {
            v.push((
                "Data",
                match (self.resident, self.runs) {
                    (true, _) => "inside the MFT record".to_string(),
                    (false, Some((n, first, clusters))) => format!(
                        "{n} extent(s), {clusters} cluster(s){}",
                        first
                            .map(|c| format!(", from cluster {c}"))
                            .unwrap_or_default()
                    ),
                    (false, None) => "none".to_string(),
                },
            ));
            if self.init < self.size && !self.resident {
                v.push((
                    "Initialized",
                    format!("{} of {} bytes", self.init, self.size),
                ));
            }
            let mut how = Vec::new();
            if self.data_flags & 0x0001 != 0 {
                how.push("compressed");
            }
            if self.data_flags & 0x4000 != 0 {
                how.push("encrypted");
            }
            if self.data_flags & 0x8000 != 0 {
                how.push("sparse");
            }
            if !how.is_empty() {
                v.push(("Stored", how.join(", ")));
            }
        }
        let t = |ft: u64| {
            filetime_unix(ft)
                .and_then(fmt_unix)
                .unwrap_or_else(|| "-".into())
        };
        let (fc, fm, fa) = self.fn_times;
        v.push((
            "$FILE_NAME times",
            format!("created {}, modified {}, accessed {}", t(fc), t(fm), t(fa)),
        ));
        // Tools that fake times change $STANDARD_INFORMATION only.
        const SECOND: u64 = 10_000_000;
        let before = self.si_set && fc > 0 && self.ctime + SECOND < fc;
        let whole = self.si_set
            && self.ctime % SECOND == 0
            && self.mtime % SECOND == 0
            && (fc % SECOND != 0 || fm % SECOND != 0);
        let altered = before || whole;
        if before {
            v.push((
                "Timestamps",
                "created before its own $FILE_NAME entry was: set by a tool, or copied with times kept".into(),
            ));
        } else if whole {
            v.push((
                "Timestamps",
                "whole seconds, unlike its $FILE_NAME times: set by a tool".into(),
            ));
        }
        (v, altered)
    }
}

impl NtNode {
    /// In-use base records of user files only (metafiles 0..23 are skipped).
    fn from_rec(m: MftRec, no: u64) -> Option<NtNode> {
        if !m.in_use {
            return None;
        }
        NtNode::from_any(m, no)
    }

    /// Like `from_rec`, but a record no longer in use comes back marked deleted.
    fn from_any(m: MftRec, no: u64) -> Option<NtNode> {
        if m.base != 0 || no < NTFS_FIRST_USER {
            return None;
        }
        let mut names: Vec<&FnName> = m.names.iter().filter(|f| f.ns != 2).collect();
        if names.is_empty() {
            names = m.names.iter().collect();
        }
        names.sort_by_key(|f| std::cmp::Reverse(fn_rank(f.ns)));
        let mut links = Vec::new();
        for f in names {
            let name = clean_name(&f.name);
            if !name.is_empty() {
                links.push(Link {
                    name,
                    parent: f.parent,
                    parent_seq: f.parent_seq,
                });
            }
        }
        if links.is_empty() {
            return None;
        }
        Some(NtNode {
            links,
            capped: m.names_capped,
            seq: m.seq,
            dir: m.dir,
            size: if m.dir {
                0
            } else {
                m.data_size.unwrap_or(m.fn_size)
            },
            attrs: m.si_attrs.unwrap_or(m.fn_attrs),
            ctime: m.si_ctime.unwrap_or(m.fn_ctime),
            mtime: m.si_mtime.unwrap_or(m.fn_mtime),
            atime: m.si_atime.unwrap_or(m.fn_atime),
            deleted: !m.in_use,
            streams: m
                .streams
                .iter()
                .map(|(n, d)| (n.clone(), clean_name(n), d.size))
                .collect(),
            streams_capped: m.streams_capped,
            fn_times: (m.fn_ctime, m.fn_mtime, m.fn_atime),
            si_set: m.si_ctime.is_some(),
            resident: m.data_res.is_some(),
            runs: m
                .data_runs
                .as_deref()
                .and_then(|rl| decode_runs(rl).ok())
                .map(|runs| {
                    let extents = runs.iter().filter(|(_, l)| l.is_some()).count();
                    let first = runs.iter().find_map(|(_, l)| *l);
                    let clusters = runs.iter().map(|(n, _)| *n).sum();
                    (extents, first, clusters)
                }),
            init: m.data_init,
            data_flags: m.data_flags,
        })
    }

    fn meta(&self) -> FileMeta {
        FileMeta {
            dir: self.dir,
            size: self.size,
            attrs: self.attrs,
            created: filetime_unix(self.ctime),
            modified: filetime_unix(self.mtime),
            accessed: filetime_unix(self.atime),
            access_date_only: false,
            deleted: self.deleted,
            ntfs: true,
        }
    }
}

#[derive(Clone)]
enum NtFail {
    Orphan,
    /// The chain reached metafile N (not the root); the path below it.
    Meta(u64, String),
    Deep,
}

fn join_rev(names: &[&str]) -> String {
    names.iter().rev().map(|n| format!("\\{n}")).collect()
}

/// Path ("" for the root) and depth of directory `dir`, as referenced with sequence number
/// `seq`. Directories resolve through their first name only.
fn dir_path(
    recs: &HashMap<u64, NtNode>,
    dir: u64,
    seq: u16,
    max_depth: usize,
) -> Result<(String, usize), NtFail> {
    let mut names: Vec<&str> = Vec::new();
    let (mut cur, mut seq) = (dir, seq);
    for _ in 0..=max_depth {
        if cur == NTFS_ROOT {
            return Ok((join_rev(&names), names.len()));
        }
        if cur < NTFS_FIRST_USER {
            return Err(NtFail::Meta(cur, join_rev(&names)));
        }
        let Some(r) = recs.get(&cur) else {
            return Err(NtFail::Orphan);
        };
        if !r.dir || (seq != 0 && r.seq != 0 && r.seq != seq) {
            return Err(NtFail::Orphan);
        }
        let Some(l) = r.links.first() else {
            return Err(NtFail::Orphan);
        };
        names.push(&l.name);
        cur = l.parent;
        seq = l.parent_seq;
    }
    Err(NtFail::Deep)
}

/// One entry of a directory index ($I30); its key is a $FILE_NAME value.
struct IndexName {
    rec: u64,
    f: FnName,
    dir: bool,
    size: u64,
    attrs: u32,
    ctime: u64,
    mtime: u64,
    atime: u64,
}

/// Reads the entries of one index node whose header sits at `hdr`; sub-node VCNs go to
/// `children`. False when the node ends without its terminating entry.
fn parse_index_node(
    node: &[u8],
    hdr: usize,
    names: &mut Vec<IndexName>,
    children: &mut Vec<u64>,
) -> bool {
    let start = hdr.saturating_add(u32_at(node, hdr) as usize);
    let end = hdr
        .saturating_add(u32_at(node, hdr.saturating_add(4)) as usize)
        .min(node.len());
    let mut off = start;
    for _ in 0..4096 {
        if off.saturating_add(16) > end {
            return false;
        }
        let elen = usize::from(u16_at(node, off + 8));
        let klen = usize::from(u16_at(node, off + 10));
        let flags = u32_at(node, off + 12);
        if elen < 16 || elen % 8 != 0 || elen > end - off {
            return false;
        }
        if flags & 1 != 0 {
            if elen < 24 {
                return false;
            }
            children.push(u64_at(node, off + elen - 8));
        }
        if flags & 2 != 0 {
            return true;
        }
        let key = slice(node, off + 16, klen).filter(|_| 16 + klen <= elen);
        if let Some((key, f)) = key.and_then(|k| parse_fn(k).map(|f| (k, f))) {
            let attrs = u32_at(key, 56);
            names.push(IndexName {
                rec: u64_at(node, off) & 0xFFFF_FFFF_FFFF,
                f,
                dir: attrs & 0x1000_0000 != 0,
                size: u64_at(key, 48),
                attrs,
                ctime: u64_at(key, 8),
                mtime: u64_at(key, 16),
                atime: u64_at(key, 32),
            });
        }
        off += elen;
    }
    false
}

/// Maps a runlist onto byte extents; true when it overflowed (extents truncated there).
fn runs_to_extents(runs: &[(u64, Option<u64>)], cluster: u64, vol_off: u64) -> (Vec<Ext>, bool) {
    let mut exts = Vec::new();
    let mut v = 0u64;
    for &(len, lcn) in runs {
        let bytes = len.checked_mul(cluster);
        // Outer None: overflow; inner None: sparse run.
        let phys = match lcn {
            Some(l) => l
                .checked_mul(cluster)
                .and_then(|p| p.checked_add(vol_off))
                .map(Some),
            None => Some(None),
        };
        let (Some(bytes), Some(phys), Some(vend)) =
            (bytes, phys, bytes.and_then(|x| v.checked_add(x)))
        else {
            return (exts, true);
        };
        exts.push(Ext {
            vstart: v,
            len: bytes,
            phys,
        });
        v = vend;
    }
    (exts, false)
}

/// The names in the root directory's $I30 B+ tree, walked from $INDEX_ROOT through the INDX
/// blocks its entries point to (fixups checked, depth, block count and name count capped).
fn root_index(
    ctx: &mut Ctx,
    root: &MftRec,
    boot: &NtfsBoot,
    vol_off: u64,
    cap: usize,
) -> Vec<IndexName> {
    let mut names = Vec::new();
    let Some(ir) = root.i30_root.as_deref() else {
        ctx.gap(
            reason::ROOT_INDEX,
            "the root directory has no $I30 index root; it is not cross-checked",
        );
        return names;
    };
    let mut kids = Vec::new();
    if !parse_index_node(ir, 0x10, &mut names, &mut kids) {
        ctx.gap(
            reason::ROOT_INDEX,
            "the root $INDEX_ROOT is malformed; cross-check partial",
        );
    }
    if kids.is_empty() {
        return names;
    }
    let bsize = u64::from(u32_at(ir, 8));
    if !(512..=65536).contains(&bsize) || bsize % 512 != 0 {
        ctx.gap(
            reason::ROOT_INDEX,
            format!("root index block size {bsize} rejected; cross-check partial"),
        );
        return names;
    }
    let Some(rl) = root.i30_alloc.as_deref() else {
        let why = if root.attr_list {
            "the root $INDEX_ALLOCATION is in an extension record"
        } else {
            "the root index has sub-nodes but no $INDEX_ALLOCATION"
        };
        ctx.gap(reason::ROOT_INDEX, format!("{why}; cross-check partial"));
        return names;
    };
    let exts = match decode_runs(rl) {
        Ok(r) => {
            let (x, overflow) = runs_to_extents(&r, boot.cluster, vol_off);
            if overflow {
                ctx.gap(
                    reason::ROOT_INDEX,
                    "root $INDEX_ALLOCATION runlist overflows; cross-check partial",
                );
            }
            x
        }
        Err(e) => {
            ctx.gap(
                reason::ROOT_INDEX,
                format!("root $INDEX_ALLOCATION runlist rejected: {e}; cross-check partial"),
            );
            return names;
        }
    };
    // VCNs count clusters, or 512-byte blocks when an index block is smaller than a cluster.
    let vcn_size = if boot.cluster <= bsize {
        boot.cluster
    } else {
        512
    };
    let mut stack: Vec<(u64, usize)> = kids.into_iter().rev().map(|v| (v, 1)).collect();
    let mut seen = HashSet::new();
    let (mut nodes, mut bad) = (0usize, 0usize);
    while let Some((vcn, depth)) = stack.pop() {
        if ctx.disk.dead() {
            ctx.gap_read("root index walk stopped");
            break;
        }
        if names.len() >= cap || nodes >= MAX_INDEX_NODES || stack.len() > 65_536 {
            ctx.gap(
                reason::ROOT_INDEX,
                format!(
                    "root index beyond the limits ({} names, {nodes} blocks); cross-check partial",
                    names.len()
                ),
            );
            break;
        }
        if depth > MAX_INDEX_DEPTH || !seen.insert(vcn) {
            bad += 1;
            continue;
        }
        nodes += 1;
        let Some(vofs) = vcn.checked_mul(vcn_size) else {
            bad += 1;
            continue;
        };
        let mut blk = match read_virtual(&mut ctx.disk, &exts, vofs, bsize) {
            Ok(b) => b,
            Err(e) => {
                ctx.gap_read(format!("root index block at VCN {vcn}: {e}"));
                continue;
            }
        };
        if slice(&blk, 0, 4) != Some(b"INDX".as_slice())
            || apply_fixups(&mut blk).is_err()
            || u64_at(&blk, 16) != vcn
        {
            bad += 1;
            continue;
        }
        let mut sub = Vec::new();
        if !parse_index_node(&blk, 0x18, &mut names, &mut sub) {
            bad += 1;
        }
        stack.extend(sub.into_iter().rev().map(|v| (v, depth + 1)));
    }
    if bad > 0 {
        ctx.gap(
            reason::ROOT_INDEX,
            format!(
                "{bad} root index blocks were malformed, repeated or failed fixups; cross-check partial"
            ),
        );
    }
    names
}

/// True for the system files NTFS itself keeps under $Extend (`rel` is the path below it).
/// Exact names only: anything else under $Extend is listed.
fn extend_system_file(rel: &str) -> bool {
    const KNOWN: &[&str] = &[
        "\\$Quota",
        "\\$ObjId",
        "\\$Reparse",
        "\\$UsnJrnl",
        "\\$Deleted",
        "\\$RmMetadata",
        "\\$RmMetadata\\$Repair",
        "\\$RmMetadata\\$Txf",
        "\\$RmMetadata\\$TxfLog",
        "\\$RmMetadata\\$TxfLog\\$Tops",
        "\\$RmMetadata\\$TxfLog\\$TxfLog.blf",
    ];
    KNOWN.contains(&rel)
        || rel
            .strip_prefix("\\$RmMetadata\\$TxfLog\\$TxfLogContainer")
            .is_some_and(|d| d.len() == 20 && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Listing paths for streams shown as `shown` on `host`: `host:name`, with `<2>`, `<3>`...
/// added when different raw names show the same; true when that happened.
fn stream_paths(host: &str, shown: &[&str]) -> (Vec<String>, bool) {
    let mut used: HashSet<String> = HashSet::new();
    let mut collided = false;
    let mut out = Vec::with_capacity(shown.len());
    for name in shown {
        let mut p = format!("{host}:{name}");
        let mut k = 2;
        while used.contains(&p) && k < 64 {
            collided = true;
            p = format!("{host}:{name}<{k}>");
            k += 1;
        }
        used.insert(p.clone());
        out.push(p);
    }
    (out, collided)
}

fn stream_tag(name: &str) -> &'static str {
    if name == "Zone.Identifier" {
        FLAG_ZONE_ID
    } else {
        FLAG_ADS
    }
}

/// One NTFS name ready to be listed.
struct NtItem {
    path: String,
    /// The last path component (for a stream, the stream name).
    name: String,
    meta: FileMeta,
    extra: Vec<&'static str>,
    /// The MFT record holding the data, when there is one, and for an ADS the stream's
    /// index in the record and its raw name (the shown name may be ambiguous).
    rec: Option<u64>,
    stream: Option<(usize, String)>,
    ondisk: Vec<(&'static str, String)>,
}

/// What extract() needs to reach MFT records.
struct NtfsVol {
    exts: Vec<Ext>,
    rs: u64,
    cluster: u64,
    vol_off: u64,
}

fn ntfs_vol_flags(f: u16) -> String {
    let names: Vec<&str> = [
        (0x0001, "dirty"),
        (0x0002, "resize log file"),
        (0x0004, "upgrade on mount"),
        (0x0008, "mounted on NT4"),
        (0x0010, "deleting USN journal"),
        (0x0020, "repair object IDs"),
        (0x4000, "chkdsk underway"),
        (0x8000, "modified by chkdsk"),
    ]
    .iter()
    .filter(|(b, _)| f & b != 0)
    .map(|(_, n)| *n)
    .collect();
    if names.is_empty() {
        format!("0x{f:04X}")
    } else {
        format!("0x{f:04X} ({})", names.join(", "))
    }
}

fn walk_ntfs(ctx: &mut Ctx, b: &[u8], vol_off: u64) -> Option<String> {
    let boot = match ntfs_boot(b) {
        Ok(x) => x,
        Err(e) => {
            ctx.gap(
                reason::FS_REJECTED,
                format!("NTFS boot sector rejected: {e}"),
            );
            return None;
        }
    };
    let rs = boot.rs;
    ctx.vol_meta.extend([
        ("Volume serial", format!("{:016X}", boot.serial)),
        ("Cluster size", format!("{} bytes", boot.cluster)),
        ("MFT record size", format!("{rs} bytes")),
        ("MFT LCN", boot.mft_lcn.to_string()),
        ("MFTMirr LCN", boot.mirr_lcn.to_string()),
        (
            "Total sectors",
            format!("{} (+1 for the backup boot sector)", boot.total_sectors),
        ),
    ]);
    // The backup boot sector follows the last counted sector.
    ctx.fs_bytes = boot
        .total_sectors
        .checked_add(1)
        .and_then(|s| s.checked_mul(boot.bps));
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
            Err(e) => ctx.note(format!("{what} unreadable: {e}")),
        }
    }
    let Some(rec0) = rec0 else {
        if ctx.disk.dead() {
            ctx.gap_read("no readable $MFT record 0; volume not listed");
        } else {
            ctx.gap(
                reason::FS_REJECTED,
                "no usable $MFT record 0; volume not listed",
            );
        }
        return None;
    };
    if rec0.attr_list {
        ctx.gap(
            reason::RECORDS_SKIPPED,
            "$MFT has an attribute list; only the runs in its base record are followed",
        );
    }
    let runs = match decode_runs(rec0.data_runs.as_deref().unwrap_or(&[])) {
        Ok(r) => r,
        Err(e) => {
            ctx.gap(reason::FS_REJECTED, format!("$MFT runlist rejected: {e}"));
            return None;
        }
    };
    let (exts, overflow) = runs_to_extents(&runs, boot.cluster, vol_off);
    if overflow {
        ctx.gap(reason::RECORDS_SKIPPED, "$MFT runlist overflows; truncated");
    }
    let mapped = exts.last().map_or(0, |x| x.vstart + x.len);
    let records = rec0.data_size.unwrap_or(0).min(mapped) / rs;
    let vol = NtfsVol {
        exts,
        rs,
        cluster: boot.cluster,
        vol_off,
    };

    let remaining = ctx.room();
    let want = remaining.saturating_add(remaining / 4).saturating_add(64);
    let scan_cap = (ctx.max_entries as u64).saturating_mul(16).max(4096);
    let limit = if remaining == 0 {
        records.min(4) // just enough for the volume label and version
    } else {
        records.min(scan_cap)
    };
    let per = (MFT_WINDOW / rs).max(1);
    let mut recs: HashMap<u64, NtNode> = HashMap::new();
    let mut gone: HashMap<u64, NtNode> = HashMap::new();
    let mut gone_capped = false;
    let mut label = None;
    let mut vol_info = None;
    let mut root_rec = None;
    let mut bad = 0usize;
    let mut n = 0u64;
    while n < limit && recs.len() < want && !ctx.disk.dead() {
        let cnt = per.min(limit - n);
        let mut buf = match read_virtual(&mut ctx.disk, &vol.exts, n * rs, cnt * rs) {
            Ok(b) => b,
            Err(e) => {
                ctx.gap_read(format!("$MFT records {n}..{}: {e}", n + cnt));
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
                        vol_info = m.vol_info;
                    }
                    if no == NTFS_ROOT {
                        root_rec = Some(m);
                    } else if m.in_use {
                        if let Some(node) = NtNode::from_rec(m, no) {
                            recs.insert(no, node);
                        }
                    } else if let Some(node) = NtNode::from_any(m, no) {
                        if gone.len() < MAX_DELETED {
                            gone.insert(no, node);
                        } else {
                            gone_capped = true;
                        }
                    }
                }
                Err(RecErr::Empty) => {}
                Err(RecErr::Bad(_)) => bad += 1,
            }
        }
        n += cnt;
    }
    if let Some((major, minor, flags)) = vol_info {
        ctx.vol_meta
            .insert(1, ("NTFS version", format!("{major}.{minor}")));
        ctx.vol_meta
            .insert(2, ("$Volume flags", ntfs_vol_flags(flags)));
    }
    if remaining == 0 {
        return label;
    }
    if n < records && !ctx.disk.dead() {
        ctx.gap(
            reason::MFT_SCAN_CAP,
            format!("MFT scan stopped after {n} of {records} records (limits)"),
        );
    }
    if bad > 0 {
        ctx.gap(
            reason::RECORDS_SKIPPED,
            format!("{bad} MFT records failed validation (signature or fixups) and were skipped"),
        );
    }
    if gone_capped {
        ctx.gap(
            reason::DELETED_CAP,
            format!("more than {MAX_DELETED} deleted MFT records; the rest are not listed"),
        );
    }

    // The root directory as Windows lists it: from its $I30 index, not from parent references.
    if root_rec.is_none() && records > NTFS_ROOT && !ctx.disk.dead() {
        if let Ok(mut r) = read_virtual(&mut ctx.disk, &vol.exts, NTFS_ROOT * rs, rs) {
            root_rec = parse_mft_record(&mut r).ok();
        }
    }
    let index = match &root_rec {
        Some(r) => root_index(
            ctx,
            r,
            &boot,
            vol_off,
            remaining.saturating_mul(4).saturating_add(1024),
        ),
        None => {
            ctx.gap(
                reason::ROOT_INDEX,
                "cannot read the root directory record; its index is not cross-checked",
            );
            Vec::new()
        }
    };

    // Records outside the scanned range that are parents of listed names or in the root index.
    let mut tried = HashSet::new();
    let mut fetched = 0usize;
    let mut extra: Vec<u64> = index.iter().map(|x| x.rec).collect();
    for _ in 0..=ctx.max_depth {
        let mut missing: Vec<u64> = recs
            .values()
            .chain(gone.values())
            .flat_map(|r| r.links.iter().map(|l| l.parent))
            .chain(extra.drain(..))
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
            if let Ok(mut r) = read_virtual(&mut ctx.disk, &vol.exts, p * rs, rs) {
                if let Ok(m) = parse_mft_record(&mut r) {
                    if let Some(node) = NtNode::from_rec(m, p) {
                        recs.insert(p, node);
                    }
                }
            }
        }
    }

    // One item per name (hard links included), each with its own parent path, plus one per
    // alternate data stream; deleted records the same way, kept apart.
    let max_depth = ctx.max_depth;
    let mut memo: HashMap<(u64, u16), Result<(String, usize), NtFail>> = HashMap::new();
    let mut items: Vec<NtItem> = Vec::new();
    let mut dead_items: Vec<NtItem> = Vec::new();
    let (mut orphans, mut deep, mut capped, mut in_meta, mut sys_meta, mut ads_capped) =
        (0usize, 0, 0, 0, 0, 0);
    let mut multi: Vec<(u64, Vec<String>)> = Vec::new();
    let mut collisions: Vec<u64> = Vec::new();
    let mut in_root: HashSet<(u64, &str)> = HashSet::new();
    for (&no, r) in recs.iter().chain(gone.iter()) {
        capped += usize::from(r.capped);
        let m = r.meta();
        let mut paths: Vec<String> = Vec::new();
        for l in &r.links {
            let res = memo
                .entry((l.parent, l.parent_seq))
                .or_insert_with(|| dir_path(&recs, l.parent, l.parent_seq, max_depth))
                .clone();
            let (path, flag) = match res {
                Ok((p, d)) if d < max_depth => {
                    if d == 0 && !r.deleted {
                        in_root.insert((no, l.name.as_str()));
                    }
                    (format!("{p}\\{}", l.name), None)
                }
                Ok(_) | Err(NtFail::Deep) => {
                    deep += 1;
                    continue;
                }
                Err(NtFail::Orphan) => {
                    orphans += usize::from(!r.deleted);
                    (format!("\\<orphaned>\\{}", l.name), None)
                }
                Err(NtFail::Meta(meta, p)) => {
                    let rel = format!("{p}\\{}", l.name);
                    // Only the real $Extend system files, hidden and system as NTFS makes
                    // them, are left out; any other name there is listed and flagged.
                    if meta == NTFS_EXTEND
                        && r.attrs & 0x06 == 0x06
                        && !r.deleted
                        && extend_system_file(&rel)
                    {
                        sys_meta += 1;
                        continue;
                    }
                    in_meta += 1;
                    (
                        format!("\\<metafile-{meta}>{rel}"),
                        Some(FLAG_HIDDEN_IN_METAFILE),
                    )
                }
            };
            if paths.contains(&path) {
                continue;
            }
            paths.push(path.clone());
            let (ondisk, altered) = r.ondisk(no);
            let mut extra: Vec<&'static str> = flag.into_iter().collect();
            if altered {
                extra.push(FLAG_TIMES_ALTERED);
            }
            let item = NtItem {
                path,
                name: l.name.clone(),
                meta: m,
                extra,
                rec: Some(no),
                stream: None,
                ondisk,
            };
            if r.deleted {
                dead_items.push(item);
            } else {
                items.push(item);
            }
        }
        // Alternate data streams hang off the record's first listed name.
        if let (Some(host), false) = (paths.first(), r.deleted) {
            ads_capped += usize::from(r.streams_capped);
            let shown: Vec<&str> = r.streams.iter().map(|(_, c, _)| c.as_str()).collect();
            let (spaths, collided) = stream_paths(host, &shown);
            if collided {
                collisions.push(no);
            }
            for (k, ((raw, sname, ssize), spath)) in r.streams.iter().zip(spaths).enumerate() {
                items.push(NtItem {
                    path: spath,
                    name: sname.clone(),
                    meta: FileMeta {
                        dir: false,
                        size: *ssize,
                        ..m
                    },
                    extra: vec![stream_tag(sname)],
                    rec: Some(no),
                    stream: Some((k, raw.clone())),
                    ondisk: vec![
                        ("MFT record", format!("{no} (sequence {})", r.seq)),
                        ("Stream", format!("named $DATA \"{sname}\" of that record")),
                    ],
                });
            }
        }
        if paths.len() > 1 && !r.deleted {
            multi.push((no, paths));
        }
    }

    // Root index names that no MFT record places in the root.
    let long_named: HashSet<u64> = index
        .iter()
        .filter(|x| x.f.ns != 2)
        .map(|x| x.rec)
        .collect();
    let mut index_only = 0usize;
    let mut seen = HashSet::new();
    for x in &index {
        if x.f.ns == 2 && long_named.contains(&x.rec) {
            continue; // the 8.3 alias of a long name in the same index
        }
        let name = clean_name(&x.f.name);
        if name.is_empty() || (x.rec < NTFS_FIRST_USER && (name.starts_with('$') || name == ".")) {
            continue; // metafiles and the root's own "." entry
        }
        if in_root.contains(&(x.rec, name.as_str())) || !seen.insert((x.rec, name.clone())) {
            continue;
        }
        index_only += 1;
        let dir = x.dir;
        items.push(NtItem {
            path: format!("\\{name}"),
            name,
            meta: FileMeta {
                dir,
                size: if dir { 0 } else { x.size },
                attrs: x.attrs,
                created: filetime_unix(x.ctime),
                modified: filetime_unix(x.mtime),
                accessed: filetime_unix(x.atime),
                access_date_only: false,
                deleted: false,
                ntfs: true,
            },
            extra: vec![FLAG_INDEX_ONLY],
            rec: (x.rec >= NTFS_FIRST_USER && x.rec < records).then_some(x.rec),
            stream: None,
            ondisk: vec![(
                "MFT record",
                format!("{} (named only in the root index)", x.rec),
            )],
        });
    }

    // Streams on the root directory itself (`\:name`): record 5 is otherwise never listed.
    if let Some(r) = &root_rec {
        ads_capped += usize::from(r.streams_capped);
        let shown: Vec<String> = r.streams.iter().map(|(n, _)| clean_name(n)).collect();
        let shown_ref: Vec<&str> = shown.iter().map(String::as_str).collect();
        let (spaths, collided) = stream_paths("\\", &shown_ref);
        if collided {
            collisions.push(NTFS_ROOT);
        }
        for (k, (((raw, d), name), spath)) in r.streams.iter().zip(shown).zip(spaths).enumerate() {
            items.push(NtItem {
                path: spath,
                meta: FileMeta {
                    dir: false,
                    size: d.size,
                    attrs: r.si_attrs.unwrap_or(r.fn_attrs),
                    created: r.si_ctime.and_then(filetime_unix),
                    modified: r.si_mtime.and_then(filetime_unix),
                    accessed: r.si_atime.and_then(filetime_unix),
                    access_date_only: false,
                    deleted: false,
                    ntfs: true,
                },
                extra: vec![stream_tag(&name)],
                rec: Some(NTFS_ROOT),
                stream: Some((k, raw.clone())),
                ondisk: vec![("MFT record", format!("{NTFS_ROOT} (the root directory)"))],
                name,
            });
        }
    }

    // Shallow first, so deep trees cannot use up the entry limit before root-level names;
    // deleted records after every live one, under their own cap.
    let key = |it: &NtItem| (it.path.matches('\\').count(), it.path.to_lowercase());
    items.sort_by_cached_key(key);
    dead_items.sort_by_cached_key(key);
    for it in items {
        if ctx.stop() {
            break;
        }
        let depth = it.path.matches('\\').count();
        let mut e = entry_at(ctx, it.path, &it.name, depth, &it.meta);
        e.flags.extend(it.extra);
        e.ondisk = it.ondisk;
        let data = it.rec.map(|rec| FileData::Mft {
            vol: &vol,
            rec,
            stream: it.stream.as_ref().map(|(k, raw)| (*k, raw.as_str())),
        });
        ctx.push_file(e, data);
    }
    for it in dead_items {
        if ctx.disk.dead() {
            break;
        }
        let depth = it.path.matches('\\').count();
        let mut e = entry_at(ctx, it.path, &it.name, depth, &it.meta);
        e.flags.extend(it.extra);
        e.ondisk = it.ondisk;
        let data = it.rec.map(|rec| FileData::Mft {
            vol: &vol,
            rec,
            stream: it.stream.as_ref().map(|(k, raw)| (*k, raw.as_str())),
        });
        ctx.push_deleted(e, data);
    }
    multi.sort_unstable_by_key(|(no, _)| *no);
    for (no, paths) in multi.iter().take(16) {
        let shown: Vec<&str> = paths.iter().take(4).map(String::as_str).collect();
        let more = if paths.len() > 4 { ", ..." } else { "" };
        ctx.note(format!(
            "MFT record {no} has {} names (hard links): {}{more}",
            paths.len(),
            shown.join(", ")
        ));
    }
    if multi.len() > 16 {
        ctx.note(format!(
            "{} more MFT records have several names",
            multi.len() - 16
        ));
    }
    if capped > 0 {
        ctx.gap(
            reason::RECORDS_SKIPPED,
            format!(
                "{capped} MFT records have more than {MAX_LINKS} names; the rest are not listed"
            ),
        );
    }
    collisions.sort_unstable();
    for no in collisions.iter().take(16) {
        ctx.note(format!(
            "MFT record {no}: alternate data streams whose names differ only in characters that cannot be shown; the later ones are listed as name<2>, name<3>..."
        ));
    }
    if ads_capped > 0 {
        ctx.gap(
            reason::ADS_CAP,
            format!(
                "{ads_capped} MFT records have more than {MAX_STREAMS} alternate data streams; the rest are not listed"
            ),
        );
    }
    if in_meta > 0 {
        ctx.note(format!(
            "{in_meta} names hang off NTFS metafiles instead of a directory; listed under \\<metafile-N> with flag {FLAG_HIDDEN_IN_METAFILE}"
        ));
    }
    if sys_meta > 0 {
        ctx.note(format!(
            "{sys_meta} NTFS system files under $Extend omitted (Windows hides them too)"
        ));
    }
    if index_only > 0 {
        ctx.note(format!(
            "{index_only} names are in the root directory index but no MFT record places them in the root; listed with flag {FLAG_INDEX_ONLY}"
        ));
    }
    if orphans > 0 {
        ctx.note(format!(
            "{orphans} names have no reachable parent directory; listed under \\<orphaned>"
        ));
    }
    if deep > 0 {
        let msg = format!(
            "{deep} names skipped: deeper than {} levels or in a parent loop",
            ctx.max_depth
        );
        ctx.gap(reason::RECORDS_SKIPPED, msg);
    }
    label
}

// ------------------------------------------------------------------------------------------
// Where file data starts (scan_locating)

/// Tells the locator where `entry`'s data starts, when it has any. Silent: a file that cannot
/// be located is simply not reported (the listing's own notes are unchanged).
fn locate_file(ctx: &mut Ctx, entry: &Entry, d: FileData<'_>) {
    let Some((off, len, resident)) = first_data(ctx, d) else {
        return;
    };
    let (bs, total) = (ctx.disk.bs, ctx.disk.total);
    let lba = off / bs;
    let end = off.saturating_add(len.max(1)).div_ceil(bs).min(total);
    let count = end.saturating_sub(lba).min((READ_CHUNK_BYTES / bs).max(1));
    let Ok(count) = u32::try_from(count) else {
        return;
    };
    if lba >= total || count == 0 {
        return;
    }
    if let Some(l) = ctx.loc.as_mut() {
        (l.located)(
            entry,
            Located {
                lba,
                count,
                resident,
            },
        );
    }
}

/// Device byte offset and length of the first piece of a file's data, and whether that is
/// the MFT record itself (resident NTFS data). `None` for an empty file or one whose data
/// can't be placed.
fn first_data(ctx: &mut Ctx, d: FileData<'_>) -> Option<(u64, u64, bool)> {
    match d {
        FileData::Clusters(s) => {
            if s.len == 0 || !s.cl.valid(s.first) {
                return None;
            }
            Some((s.cl.off(s.first)?, s.cl.cluster_bytes.min(s.len), false))
        }
        FileData::Mft { vol, rec, stream } => {
            let vofs = rec.checked_mul(vol.rs)?;
            let mut raw = read_virtual(&mut ctx.disk, &vol.exts, vofs, vol.rs).ok()?;
            let mut m = parse_mft_record(&mut raw).ok()?;
            let (size, resident, runs) = match stream {
                None => (m.data_size?, m.data_res.is_some(), m.data_runs.take()),
                Some((i, name)) => match m.streams.get_mut(i) {
                    Some((n, a)) if n == name => (a.size, a.res.is_some(), a.runs.take()),
                    _ => return None,
                },
            };
            if size == 0 {
                return None;
            }
            if resident {
                // The data is in the record: where the record sits on the device.
                let x = vol
                    .exts
                    .iter()
                    .find(|x| x.vstart <= vofs && vofs - x.vstart < x.len)?;
                let at = x.phys?.checked_add(vofs - x.vstart)?;
                return Some((at, vol.rs, true));
            }
            let runs = decode_runs(runs.as_deref()?).ok()?;
            let (exts, _) = runs_to_extents(&runs, vol.cluster, vol.vol_off);
            // The first cluster that is really on the device (a sparse start holds nothing).
            let x = exts
                .iter()
                .find(|x| x.phys.is_some() && x.len > 0 && x.vstart < size)?;
            let len = vol.cluster.min(x.len).min(size - x.vstart);
            Some((x.phys?, len, false))
        }
    }
}

// ------------------------------------------------------------------------------------------
// File contents (extract)

/// Per-file and remaining-total byte caps for one file.
#[derive(Clone, Copy)]
struct Cap {
    file: u64,
    room: u64,
}

fn extract_file(ctx: &mut Ctx, entry: &Entry, d: FileData<'_>) {
    let Some(ex) = ctx.ex.as_mut() else { return };
    if ex.stopped || !(ex.want)(entry) {
        return;
    }
    let lim = ex.limits;
    if ex.files >= lim.max_files || ex.total >= lim.max_total_bytes {
        ex.stopped = true;
        let what = if ex.files >= lim.max_files {
            format!("{} files", lim.max_files)
        } else {
            format!("{} bytes", lim.max_total_bytes)
        };
        ctx.gap(
            reason::EXTRACT_LIMIT,
            format!(
                "extraction stopped at {what}; {} and later files not extracted",
                entry.path
            ),
        );
        return;
    }
    ex.files += 1;
    let cap = Cap {
        file: lim.max_file_bytes,
        room: lim.max_total_bytes - ex.total,
    };
    match d {
        FileData::Clusters(span) => extract_clusters(ctx, entry, span, cap),
        FileData::Mft { vol, rec, stream } => extract_mft(ctx, entry, vol, rec, stream, cap),
    }
}

/// How much of a `len`-byte file to stream; reports a cut.
fn cut(ctx: &mut Ctx, entry: &Entry, len: u64, cap: Cap) -> u64 {
    let mut t = len;
    if t > cap.file {
        ctx.gap(
            reason::FILE_CUT,
            format!(
                "{}: {len} bytes; only the first {} extracted",
                entry.path, cap.file
            ),
        );
        t = cap.file;
    }
    if t > cap.room {
        if let Some(ex) = ctx.ex.as_mut() {
            ex.stopped = true;
        }
        ctx.gap(
            reason::EXTRACT_LIMIT,
            format!(
                "{}: cut at {} bytes by the total extraction limit; later files not extracted",
                entry.path, cap.room
            ),
        );
        t = cap.room;
    }
    t
}

/// Streams one file to the sink in chunks of at most EXTRACT_CHUNK bytes, never more than
/// `target` bytes, with exactly one call marked last.
struct FileOut<'e> {
    entry: &'e Entry,
    target: u64,
    sent: u64,
    buf: Vec<u8>,
    closed: bool,
}

impl<'e> FileOut<'e> {
    fn new(entry: &'e Entry, target: u64) -> Self {
        FileOut {
            entry,
            target,
            sent: 0,
            buf: Vec::new(),
            closed: false,
        }
    }

    fn send(&mut self, ctx: &mut Ctx, n: usize, force_last: bool) {
        let n = n.min(self.buf.len());
        let last = force_last || self.sent + n as u64 >= self.target;
        if let Some(ex) = ctx.ex.as_mut() {
            (ex.sink)(self.entry, self.buf.get(..n).unwrap_or(&[]), last);
            ex.total += n as u64;
        }
        self.sent += n as u64;
        self.buf.drain(..n);
        self.closed |= last;
    }

    fn feed(&mut self, ctx: &mut Ctx, data: &[u8]) {
        if self.closed {
            return;
        }
        let room = self
            .target
            .saturating_sub(self.sent + self.buf.len() as u64);
        let take = data.len().min(usize::try_from(room).unwrap_or(usize::MAX));
        self.buf.extend_from_slice(data.get(..take).unwrap_or(&[]));
        while !self.closed
            && (self.buf.len() >= EXTRACT_CHUNK
                || (!self.buf.is_empty() && self.sent + self.buf.len() as u64 >= self.target))
        {
            self.send(ctx, EXTRACT_CHUNK, false);
        }
    }

    fn zeros(&mut self, ctx: &mut Ctx, n: u64) {
        let z = vec![0u8; usize::try_from(n.min(EXTRACT_CHUNK as u64)).unwrap_or(0)];
        let mut left = n;
        while left > 0 && !self.closed {
            let k = left.min(z.len() as u64);
            self.feed(ctx, z.get(..k as usize).unwrap_or(&[]));
            left -= k;
        }
    }

    /// Ends the stream (early when something went wrong: the caller has reported it).
    fn finish(&mut self, ctx: &mut Ctx) {
        if !self.closed {
            let n = self.buf.len();
            self.send(ctx, n, true);
        }
    }
}

fn extract_clusters(ctx: &mut Ctx, entry: &Entry, span: Span<'_>, cap: Cap) {
    let cl = span.cl;
    let target = cut(ctx, entry, span.len, cap);
    let real = span.valid.min(target);
    let need = real.div_ceil(cl.cluster_bytes);
    // The clusters holding the first `real` bytes, merged into runs; never past the size.
    let mut runs: Vec<(u32, u64)> = Vec::new();
    if need > 0 && span.contiguous {
        let fits = cl.valid(span.first)
            && u64::from(span.first)
                .checked_add(need)
                .is_some_and(|e| e <= cl.clusters.saturating_add(2));
        if fits {
            runs.push((span.first, need));
        } else {
            ctx.gap(
                reason::BROKEN_CHAIN,
                format!("{}: data runs outside the volume", entry.path),
            );
        }
    } else if need > 0 {
        let mut seen = HashSet::new();
        let mut c = span.first;
        let mut got = 0u64;
        loop {
            if !cl.valid(c) {
                ctx.gap(
                    reason::BROKEN_CHAIN,
                    format!(
                        "{}: cluster chain points outside the volume (cluster {c})",
                        entry.path
                    ),
                );
                break;
            }
            if !seen.insert(c) {
                ctx.gap(
                    reason::CHAIN_LOOP,
                    format!(
                        "{}: cluster chain loops back to cluster {c}; truncated",
                        entry.path
                    ),
                );
                break;
            }
            match runs.last_mut() {
                Some((s, n)) if u64::from(*s) + *n == u64::from(c) => *n += 1,
                _ => runs.push((c, 1)),
            }
            got += 1;
            if got >= need {
                break;
            }
            match cl.next(&mut ctx.disk, c) {
                Ok(Next::Cluster(n)) => c = n,
                Ok(Next::End) => {
                    ctx.gap(
                        reason::BROKEN_CHAIN,
                        format!(
                            "{}: cluster chain ends after {got} clusters, before the file size; truncated",
                            entry.path
                        ),
                    );
                    break;
                }
                Ok(Next::Free | Next::Bad | Next::NoEntry) => {
                    ctx.gap(
                        reason::BROKEN_CHAIN,
                        format!(
                            "{}: cluster chain broken after cluster {c}; truncated",
                            entry.path
                        ),
                    );
                    break;
                }
                Err(e) => {
                    ctx.gap_read(format!("{}: {e}", entry.path));
                    break;
                }
            }
        }
    }
    let mut out = FileOut::new(entry, target);
    let mut left = real;
    'runs: for (c0, cnt) in runs {
        let run_bytes = cnt.saturating_mul(cl.cluster_bytes);
        let mut ro = 0u64;
        while ro < run_bytes && left > 0 {
            let take = (run_bytes - ro).min(left).min(EXTRACT_CHUNK as u64);
            let r = match cl.off(c0).and_then(|b| b.checked_add(ro)) {
                Some(at) => ctx.disk.read_raw(at, take),
                None => Err("cluster offset overflows".into()),
            };
            match r {
                Ok(d) => out.feed(ctx, &d),
                Err(e) => {
                    ctx.gap_read(format!("{}: {e}", entry.path));
                    break 'runs;
                }
            }
            ro += take;
            left -= take;
        }
    }
    if left == 0 {
        out.zeros(ctx, target - real); // past ValidDataLength
    }
    out.finish(ctx);
}

fn extract_mft(
    ctx: &mut Ctx,
    entry: &Entry,
    vol: &NtfsVol,
    rec: u64,
    stream: Option<(usize, &str)>,
    cap: Cap,
) {
    let raw = match rec.checked_mul(vol.rs) {
        Some(o) => read_virtual(&mut ctx.disk, &vol.exts, o, vol.rs),
        None => Err("record offset overflows".into()),
    };
    let mut m = match raw.map(|mut r| parse_mft_record(&mut r)) {
        Ok(Ok(m)) => m,
        Ok(Err(_)) => {
            ctx.gap(
                reason::EXTRACT_SKIPPED,
                format!(
                    "{}: MFT record {rec} is unusable; data not extracted",
                    entry.path
                ),
            );
            return;
        }
        Err(e) => {
            ctx.gap_read(format!("{}: MFT record {rec}: {e}", entry.path));
            return;
        }
    };
    let data = match stream {
        None => m.data_size.map(|size| DataAttr {
            size,
            init: m.data_init,
            flags: m.data_flags,
            res: m.data_res.take(),
            runs: m.data_runs.take(),
        }),
        // The listed stream by index, and only if its raw name is still the same.
        Some((i, raw)) => match m.streams.get(i) {
            Some((n, _)) if n == raw => Some(m.streams.swap_remove(i).1),
            _ => None,
        },
    };
    let Some(d) = data else {
        if m.attr_list {
            ctx.gap(
                reason::EXTRACT_SKIPPED,
                format!(
                    "{}: data is in an extension record; not extracted",
                    entry.path
                ),
            );
        } else if stream.is_some() {
            ctx.gap(
                reason::EXTRACT_SKIPPED,
                format!(
                    "{}: the stream changed or vanished on a second read; not extracted",
                    entry.path
                ),
            );
        } else {
            FileOut::new(entry, 0).finish(ctx); // no unnamed $DATA: an empty stream
        }
        return;
    };
    // Only plain data is streamed: any compression bit (0x00FF), encryption (0x4000), or any
    // flag this reader doesn't know (sparse 0x8000 is handled) fails closed.
    if d.flags & !0x8000 != 0 {
        ctx.gap(
            reason::EXTRACT_SKIPPED,
            format!(
                "{}: compressed or encrypted NTFS data; not extracted",
                entry.path
            ),
        );
        return;
    }
    let target = cut(ctx, entry, d.size, cap);
    let mut out = FileOut::new(entry, target);
    if let Some(res) = &d.res {
        out.feed(ctx, res);
    } else if let Some(rl) = d.runs.as_deref() {
        match decode_runs(rl) {
            Ok(runs) => {
                let (exts, _) = runs_to_extents(&runs, vol.cluster, vol.vol_off);
                let init = d.init.min(d.size);
                let mut pos = 0u64;
                while pos < target {
                    let take = (target - pos).min(EXTRACT_CHUNK as u64);
                    let real = take.min(init.saturating_sub(pos));
                    if real > 0 {
                        match read_virtual(&mut ctx.disk, &exts, pos, real) {
                            Ok(b) => out.feed(ctx, &b),
                            Err(e) => {
                                ctx.gap_read(format!("{}: {e}", entry.path));
                                break;
                            }
                        }
                    }
                    out.zeros(ctx, take - real); // past the initialized size
                    pos += take;
                }
            }
            Err(e) => ctx.gap(
                reason::EXTRACT_SKIPPED,
                format!("{}: runlist rejected: {e}", entry.path),
            ),
        }
    }
    out.finish(ctx);
}

// ------------------------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // ---- in-memory device -----------------------------------------------------------------

    struct Mem {
        bs: u32,
        data: Vec<u8>,
        claim: Option<u64>,
        fail: bool,
        /// Reads reaching this LBA fail.
        fail_from: Option<u64>,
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
                fail_from: None,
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
            let end = lba + u64::from(count);
            if self.fail || self.fail_from.is_some_and(|f| end > f) {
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

    /// Live entries (deleted ones are in `gone`).
    fn ents(f: &[Found]) -> Vec<&Entry> {
        f.iter()
            .filter_map(|x| match x {
                Found::Entry(e) if !e.deleted => Some(e),
                _ => None,
            })
            .collect()
    }

    fn gone(f: &[Found]) -> Vec<&Entry> {
        f.iter()
            .filter_map(|x| match x {
                Found::Entry(e) if e.deleted => Some(e),
                _ => None,
            })
            .collect()
    }

    fn gaps(f: &[Found]) -> Vec<&Gap> {
        f.iter()
            .filter_map(|x| match x {
                Found::Gap(g) => Some(g),
                _ => None,
            })
            .collect()
    }

    fn meta<'a>(v: &'a Volume, key: &str) -> &'a str {
        v.meta
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, val)| val.as_str())
            .unwrap_or_else(|| panic!("{key} missing in {:#?}", v.meta))
    }

    fn filetime(ft: u64) -> Option<String> {
        filetime_unix(ft).and_then(fmt_unix)
    }

    fn fat_datetime(date: u16, time: u16) -> Option<String> {
        fat_unix(date, time).and_then(fmt_unix)
    }

    fn exfat_datetime(ts: u32) -> Option<String> {
        exfat_unix(ts).and_then(fmt_unix)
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

    fn incs(f: &[Found]) -> Vec<&str> {
        f.iter()
            .filter_map(|x| match x {
                Found::Incomplete(r) => Some(r.as_str()),
                _ => None,
            })
            .collect()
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
    pub(crate) const FAT32_DATA: usize = FAT32_PART + (32 + 128) * 512;

    /// MBR + one FAT32 partition at 1 MiB (4 MiB, 512-byte clusters); DOCS spans clusters 3 and 5.
    pub(crate) fn fat32_mbr_image(bs: usize) -> Vec<u8> {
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
                (6, 0x0FFF_FFFF),
                (7, 10),
                (10, 0x0FFF_FFFF),
            ] {
                put32(&mut img, fat + 4 * c, v);
            }
        }
        let cl = |c: usize| FAT32_DATA + (c - 2) * 512;
        put(&mut img, cl(6), &pattern(42, 1));
        let photo = pattern(900, 2);
        put(&mut img, cl(7), &photo[..512]);
        put(&mut img, cl(10), &photo[512..]);
        let root = [
            dirent(*b"USBSTICK   ", 0x08, 0, 0),
            dirent(sfn("README.TXT"), 0x20, 6, 42),
            dirent(sfn("DOCS"), 0x10, 3, 0),
            lfn("photo.jpg.lnk", b"PHOTOJ~1LNK"),
            dirent(*b"PHOTOJ~1LNK", 0x20, 7, 900),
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
        ex_set_v(name, attrs, first, len, len, flags)
    }

    /// File entry set with a ValidDataLength of `valid`.
    fn ex_set_v(name: &str, attrs: u16, first: u32, len: u64, valid: u64, flags: u8) -> Vec<u8> {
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
        put64(&mut v, 40, valid);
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
    pub(crate) fn exfat_image() -> Vec<u8> {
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
            (6, 7),
            (7, 8),
            (8, 0xFFFF_FFFF),
        ] {
            put32(&mut img, fat + 4 * c, v);
        }
        let cl = |c: usize| 32 * 512 + (c - 2) * 512;
        put(&mut img, cl(6), &pattern(1234, 3));
        put(&mut img, cl(9), &pattern(55, 4));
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
            ex_set_v("after.lnk", 0x20, 9, 55, 20, 0x03),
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
        nt_attr_nonres_init(ty, runs, size, size)
    }

    fn nt_attr_nonres_init(ty: u32, runs: &[u8], size: u64, init: u64) -> Vec<u8> {
        let len = (64 + runs.len() + 7) & !7;
        let mut a = vec![0u8; len];
        put32(&mut a, 0, ty);
        put32(&mut a, 4, len as u32);
        a[8] = 1;
        put16(&mut a, 10, 64);
        put16(&mut a, 32, 64);
        put64(&mut a, 40, size.next_multiple_of(4096));
        put64(&mut a, 48, size);
        put64(&mut a, 56, init);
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

    /// A $FILE_NAME value (also an index key).
    fn nt_fn_value(parent: u64, pseq: u16, name: &str, ns: u8, attrs: u32, size: u64) -> Vec<u8> {
        let u = utf16le(name);
        let mut v = vec![0u8; 66 + u.len()];
        put64(&mut v, 0, parent | (u64::from(pseq) << 48));
        put64(&mut v, 16, FT);
        put64(&mut v, 48, size);
        put32(&mut v, 56, attrs);
        v[64] = (u.len() / 2) as u8;
        v[65] = ns;
        put(&mut v, 66, &u);
        v
    }

    fn nt_fn(parent: u64, pseq: u16, name: &str, ns: u8) -> Vec<u8> {
        nt_attr_res(0x30, &nt_fn_value(parent, pseq, name, ns, 0, 0))
    }

    /// Writes the update sequence (USN 7) over every 512-byte stride of a record or INDX block.
    fn protect(r: &mut [u8], usa_ofs: usize) {
        put16(r, usa_ofs, 7);
        for i in 1..=r.len() / 512 {
            let pos = i * 512 - 2;
            let orig = [r[pos], r[pos + 1]];
            put(r, usa_ofs + 2 * i, &orig);
            put16(r, pos, 7);
        }
    }

    /// FILE record of `size` bytes with the update sequence applied.
    fn nt_record_sized(size: usize, seq: u16, flags: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut r = vec![0u8; size];
        let usa_cnt = size / 512 + 1;
        let first = (0x30 + 2 * usa_cnt).next_multiple_of(8);
        put(&mut r, 0, b"FILE");
        put16(&mut r, 4, 0x30);
        put16(&mut r, 6, usa_cnt as u16);
        put16(&mut r, 16, seq);
        put16(&mut r, 18, 1);
        put16(&mut r, 20, first as u16);
        put16(&mut r, 22, flags);
        put32(&mut r, 28, size as u32);
        let mut off = first;
        for a in attrs {
            put(&mut r, off, a);
            off += a.len();
        }
        put32(&mut r, off, 0xFFFF_FFFF);
        off += 8;
        put32(&mut r, 24, off as u32);
        protect(&mut r, 0x30);
        r
    }

    /// 1 KiB FILE record (USN 7 at 510 and 1022).
    fn nt_record(seq: u16, flags: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
        nt_record_sized(1024, seq, flags, attrs)
    }

    fn nt_attr_res_named(ty: u32, name: &str, value: &[u8]) -> Vec<u8> {
        let n = utf16le(name);
        let vo = (24 + n.len()).next_multiple_of(8);
        let len = (vo + value.len()).next_multiple_of(8);
        let mut a = vec![0u8; len];
        put32(&mut a, 0, ty);
        put32(&mut a, 4, len as u32);
        a[9] = (n.len() / 2) as u8;
        put16(&mut a, 10, 24);
        put(&mut a, 24, &n);
        put32(&mut a, 16, value.len() as u32);
        put16(&mut a, 20, vo as u16);
        put(&mut a, vo, value);
        a
    }

    fn nt_attr_nonres_named(ty: u32, name: &str, runs: &[u8], size: u64) -> Vec<u8> {
        let n = utf16le(name);
        let ro = (64 + n.len()).next_multiple_of(8);
        let len = (ro + runs.len()).next_multiple_of(8);
        let mut a = vec![0u8; len];
        put32(&mut a, 0, ty);
        put32(&mut a, 4, len as u32);
        a[8] = 1;
        a[9] = (n.len() / 2) as u8;
        put16(&mut a, 10, 64);
        put(&mut a, 64, &n);
        put16(&mut a, 32, ro as u16);
        put64(&mut a, 40, size);
        put64(&mut a, 48, size);
        put64(&mut a, 56, size);
        put(&mut a, ro, runs);
        a
    }

    /// Index entry for `name` (record `rec`) in a directory index of the root.
    fn nt_ientry(rec: u64, name: &str, ns: u8, attrs: u32, size: u64) -> Vec<u8> {
        let key = nt_fn_value(5, 5, name, ns, attrs, size);
        let len = (16 + key.len()).next_multiple_of(8);
        let mut e = vec![0u8; len];
        put64(&mut e, 0, rec | (1 << 48));
        put16(&mut e, 8, len as u16);
        put16(&mut e, 10, key.len() as u16);
        put(&mut e, 16, &key);
        e
    }

    /// The terminating index entry, optionally pointing at a sub-node.
    fn nt_iend(sub: Option<u64>) -> Vec<u8> {
        let mut e = vec![0u8; if sub.is_some() { 24 } else { 16 }];
        let n = e.len() as u16;
        put16(&mut e, 8, n);
        put32(&mut e, 12, if sub.is_some() { 3 } else { 2 });
        if let Some(v) = sub {
            put64(&mut e, 16, v);
        }
        e
    }

    /// $INDEX_ROOT "$I30" over `entries` (4 KiB index blocks).
    fn nt_index_root(entries: &[Vec<u8>], has_sub: bool) -> Vec<u8> {
        let body = entries.concat();
        let mut v = vec![0u8; 32];
        put32(&mut v, 0, 0x30);
        put32(&mut v, 4, 1);
        put32(&mut v, 8, 4096);
        v[12] = 8;
        put32(&mut v, 16, 16);
        put32(&mut v, 20, (16 + body.len()) as u32);
        put32(&mut v, 24, (16 + body.len()) as u32);
        put32(&mut v, 28, u32::from(has_sub));
        v.extend(body);
        nt_attr_res_named(0x90, "$I30", &v)
    }

    /// A 4 KiB INDX block at `vcn` holding `entries`, update sequence applied.
    fn nt_indx(vcn: u64, entries: &[Vec<u8>]) -> Vec<u8> {
        let body = entries.concat();
        let mut b = vec![0u8; 4096];
        put(&mut b, 0, b"INDX");
        put16(&mut b, 4, 0x28);
        put16(&mut b, 6, 9);
        put64(&mut b, 16, vcn);
        put32(&mut b, 0x18, 0x28);
        put32(&mut b, 0x1C, (0x28 + body.len()) as u32);
        put32(&mut b, 0x20, 4096 - 0x18);
        put(&mut b, 0x40, &body);
        protect(&mut b, 0x28);
        b
    }

    const NT_MFT_LCN: usize = 16;
    /// invoice.pdf.exe: 2 clusters at LCN 220, 2 sparse, 2 at LCN 224.
    const NT_INV_RUNS: [u8; 10] = [0x21, 2, 0xDC, 0x00, 0x01, 2, 0x11, 2, 4, 0];
    const NT_RUN2_LCN: usize = 120;

    pub(crate) fn nt_rec_off(n: usize) -> usize {
        if n < 20 {
            NT_MFT_LCN * 512 + n * 1024
        } else {
            NT_RUN2_LCN * 512 + (n - 20) * 1024
        }
    }

    /// NTFS superfloppy, 512-byte clusters, 1 KiB records, $MFT in two runs (records 0-19, 20-39).
    pub(crate) fn ntfs_image() -> Vec<u8> {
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
            (
                5,
                nt_record(
                    5,
                    3,
                    &[
                        nt_si(6, FT),
                        nt_fn(5, 5, ".", 3),
                        nt_index_root(
                            &[
                                nt_ientry(0, "$MFT", 3, 6, 0),
                                nt_ientry(32, "desktop.ini", 3, 6, 10),
                                nt_ientry(30, "folder", 1, 0x1000_0000, 0),
                                nt_iend(None),
                            ],
                            false,
                        ),
                    ],
                ),
            ),
            (11, nt_record(11, 3, &[nt_fn(5, 5, "$Extend", 3)])),
            (
                25,
                nt_record(1, 1, &[nt_si(6, FT), nt_fn(11, 11, "$Quota", 3)]),
            ),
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
                        nt_attr_nonres_init(0x80, &NT_INV_RUNS, 3000, 2800),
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
        put(&mut img, 220 * 512, &pattern(1024, 5));
        put(&mut img, 224 * 512, &pattern(1024, 6));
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
        assert!(incs(&f).is_empty());
        // Root first: every root entry comes before any entry of a subdirectory.
        let depth: Vec<usize> = ents(&f)
            .iter()
            .map(|e| e.path.matches('\\').count())
            .collect();
        assert!(depth.windows(2).all(|w| w[0] <= w[1]), "{depth:?}");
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
        // A small FAT32 is read as FAT32 by its BPB layout, with a note about the count.
        assert_eq!(notes(&f).len(), 1, "{:?}", notes(&f));
        assert!(notes(&f)[0].starts_with("FAT32 layout with only 8032 clusters"));
        assert!(incs(&f).is_empty());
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
        // Its valid data length is shorter than its size: flagged.
        assert_eq!(
            find(&f, "\\after.lnk").flags,
            ["shortcut", "past-valid-data"]
        );
        assert_eq!(ents(&f).len(), 4, "{:#?}", ents(&f));
        assert!(incs(&f).is_empty());
        assert!(notes(&f).is_empty(), "{:?}", notes(&f));
    }

    #[test]
    fn exfat_on_4k_blocks_and_bad_checksum() {
        let mut dev = Mem::new(exfat_image(), 4096);
        let f = run_with(&mut dev, Limits::default());
        assert_eq!(ents(&f).len(), 4, "{f:#?}");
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
        let names: Vec<(&str, u8, u64, u16)> = m
            .names
            .iter()
            .map(|n| (n.name.as_str(), n.ns, n.parent, n.parent_seq))
            .collect();
        assert_eq!(
            names,
            [("evil.pdf.exe", 1, 30, 1), ("EVILPD~1.EXE", 2, 30, 1)]
        );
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
        assert_eq!(inv.size, 3000);
        assert_eq!(inv.flags, ["executable", "double-extension"]);
        find(&f, "\\<orphaned>\\orphan.txt");
        assert_eq!(ents(&f).len(), 5, "{:#?}", ents(&f));
        for bad in ["$MFT", "$Quota", "deleted", "loop", "$Volume"] {
            assert!(!ents(&f).iter().any(|e| e.path.contains(bad)), "{bad}");
        }
        assert!(has_note(&f, "parent loop"));
        assert!(has_note(&f, "orphaned"));
        assert!(has_note(&f, "system files under $Extend"));
        // Only the parent loop makes this listing incomplete; the root index matches.
        assert_eq!(incs(&f), [reason::RECORDS_SKIPPED]);
        assert!(!ents(&f).iter().any(|e| e.flags.contains(&FLAG_INDEX_ONLY)));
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
            ..Limits::default()
        };
        type Case = (Vec<u8>, Vec<(usize, usize)>); // image, regions to mutate
        let cases: Vec<Case> = vec![
            (fat12_image(), vec![(0, 23 * 512)]),
            (
                two_part_image(),
                vec![(0, 512), (2048 * 512, 23 * 512), (3072 * 512, 1024)],
            ),
            (
                {
                    let mut img = ntfs_image();
                    let rec = nt_record(
                        1,
                        1,
                        &[
                            nt_si(0x20, FT),
                            nt_fn(30, 1, "doc.txt", 3),
                            nt_attr_res_named(0x80, "evil.exe", b"MZ"),
                            nt_attr_nonres_named(0x80, "big", &NT_INV_RUNS, 3000),
                        ],
                    );
                    put(&mut img, nt_rec_off(31), &rec);
                    img
                },
                vec![(0, 512), (nt_rec_off(30), 8 * 1024)],
            ),
            (
                fat_band_image(4086),
                vec![(0, 512), (512, 64), (65 * 512, 2 * 512)],
            ),
            (
                ntfs_index_image(),
                vec![
                    (0, 512),
                    (nt_rec_off(5), 1024),
                    (nt_rec_off(27), 12 * 1024),
                    (NT_INDX_LCN * 512, 4096),
                ],
            ),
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
                let x = ExtractLimits {
                    max_file_bytes: 64 << 10,
                    max_total_bytes: 1 << 20,
                    max_files: 64,
                    max_read_bytes: 4 << 20,
                };
                let mut total = 0u64;
                extract(
                    &mut dev,
                    &lim,
                    &x,
                    &mut |_| true,
                    &mut |_, c, _| {
                        assert!(c.len() <= EXTRACT_CHUNK);
                        total += c.len() as u64;
                    },
                    &mut |_| {},
                );
                assert!(total <= x.max_total_bytes);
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
        assert!(incs(&f).contains(&reason::CHAIN_LOOP));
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
        assert!(incs(&f).contains(&reason::DIR_CYCLE));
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

    // ---- FAT width differential ------------------------------------------------------------

    /// FAT12/16 superfloppy with exactly `clusters` clusters. The FAT bytes are chosen so the
    /// two widths disagree: read as FAT12, DIR spans clusters 2 and 3 (HIDDEN.EXE lives in 3);
    /// read as FAT16, DIR is cluster 2 only.
    fn fat_band_image(clusters: usize) -> Vec<u8> {
        let (rsvd, fatsz, root_secs) = (1usize, 16usize, 32usize);
        let data = rsvd + 2 * fatsz + root_secs;
        let total = data + clusters;
        let mut img = vec![0u8; total * 512];
        put(&mut img, 0, &[0xEB, 0x3C, 0x90]);
        put(&mut img, 3, b"MSDOS5.0");
        put16(&mut img, 11, 512);
        img[13] = 1;
        put16(&mut img, 14, rsvd as u16);
        img[16] = 2;
        put16(&mut img, 17, 512);
        put16(&mut img, 19, total as u16);
        img[21] = 0xF8;
        put16(&mut img, 22, fatsz as u16);
        sig(&mut img, 0);
        for fat in [rsvd * 512, (rsvd + fatsz) * 512] {
            put(&mut img, fat, &[0xF8, 0xFF, 0xFF, 0x03, 0xF0, 0xFF]);
        }
        let root = [
            dirent(sfn("DIR"), 0x10, 2, 0),
            dirent(sfn("ROOT.TXT"), 0x20, 0, 5),
        ]
        .concat();
        put(&mut img, (rsvd + 2 * fatsz) * 512, &root);
        let mut dir = [dot(2), dotdot(0), dirent(sfn("A.TXT"), 0x20, 0, 1)].concat();
        for i in 1..=13 {
            dir.extend(dirent(sfn(&format!("F{i:02}.TXT")), 0x20, 0, i));
        }
        put(&mut img, data * 512, &dir);
        put(
            &mut img,
            (data + 1) * 512,
            &dirent(sfn("HIDDEN.EXE"), 0x20, 0, 666),
        );
        img
    }

    #[test]
    fn fat_ambiguous_width_lists_both_readings() {
        for (clusters, fs) in [(4084, "FAT12"), (4085, "FAT16"), (4086, "FAT16")] {
            let f = run(fat_band_image(clusters));
            assert_eq!(vols(&f)[0].fs, fs);
            assert!(
                has_note(&f, &format!("ambiguous FAT width ({clusters} clusters)")),
                "{f:#?}"
            );
            assert!(incs(&f).contains(&reason::AMBIGUOUS_FAT));
            let hidden = find(&f, "\\DIR\\HIDDEN.EXE");
            assert_eq!(hidden.flags, ["executable", "fat-ambiguous"]);
            let a = ents(&f).iter().filter(|e| e.path == "\\DIR\\A.TXT").count();
            assert_eq!(a, 1, "duplicates must be merged");
            assert_eq!(ents(&f).len(), 2 + 1 + 13 + 1, "{:#?}", ents(&f));
            assert!(
                ents(&f)
                    .iter()
                    .all(|e| e.flags.contains(&FLAG_FAT_AMBIGUOUS))
            );
        }
        // Clear of the band: one reading, no flag.
        let f = run(fat_band_image(4070));
        assert_eq!(vols(&f)[0].fs, "FAT12");
        find(&f, "\\DIR\\HIDDEN.EXE");
        assert!(!incs(&f).contains(&reason::AMBIGUOUS_FAT));
        assert!(
            ents(&f)
                .iter()
                .all(|e| e.flags.is_empty() || e.path.ends_with(".EXE"))
        );
        let f = run(fat_band_image(4100));
        assert_eq!(vols(&f)[0].fs, "FAT16");
        assert!(!ents(&f).iter().any(|e| e.path.ends_with("HIDDEN.EXE")));
        assert!(
            !ents(&f)
                .iter()
                .any(|e| e.flags.contains(&FLAG_FAT_AMBIGUOUS))
        );
    }

    // ---- NTFS hard links, metafile parents, root index -------------------------------------

    #[test]
    fn ntfs_hard_links_each_listed() {
        let mut img = ntfs_image();
        let recs = [
            (
                26,
                nt_record(1, 3, &[nt_si(0x06, FT), nt_fn(5, 5, "hid", 1)]),
            ),
            (
                27,
                nt_record(
                    1,
                    1,
                    &[
                        nt_si(0x20, FT),
                        nt_fn(30, 1, "photo.jpg", 1),
                        nt_fn(26, 1, "invoice.pdf.exe", 1),
                        nt_fn(26, 1, "INVOIC~2.EXE", 2),
                        nt_fn(30, 1, "photo.jpg", 1),
                        nt_attr_res(0x80, &[0x42; 10]),
                    ],
                ),
            ),
            (28, nt_record(1, 1, &[nt_fn(5, 5, "DOSONLY.TXT", 2)])),
        ];
        for (n, r) in &recs {
            put(&mut img, nt_rec_off(*n), r);
        }
        let f = run(img);
        let photo = find(&f, "\\folder\\photo.jpg");
        assert!(photo.flags.is_empty() && photo.size == 10);
        let inv = find(&f, "\\hid\\invoice.pdf.exe");
        assert_eq!(inv.flags, ["executable", "double-extension"]);
        assert_eq!(inv.size, 10);
        assert_eq!(find(&f, "\\hid").flags, ["hidden-dir"]);
        find(&f, "\\DOSONLY.TXT"); // DOS-only name kept: the record has nothing else
        assert!(!ents(&f).iter().any(|e| e.path.contains("INVOIC~2")));
        assert_eq!(ents(&f).len(), 5 + 4, "{:#?}", ents(&f));
        assert!(has_note(&f, "MFT record 27 has 2 names"), "{f:#?}");
        // Each link counts against the entry limit.
        let lim = Limits {
            max_entries: 7,
            ..Limits::default()
        };
        let mut img2 = ntfs_image();
        for (n, r) in &recs {
            put(&mut img2, nt_rec_off(*n), r);
        }
        let f = run_with(&mut Mem::new(img2, 512), lim);
        assert_eq!(ents(&f).len(), 7);
        assert!(incs(&f).contains(&reason::ENTRY_LIMIT));
    }

    #[test]
    fn ntfs_names_per_record_are_capped() {
        let mut attrs: Vec<Vec<u8>> = (0..100)
            .map(|i| nt_fn(30, 1, &format!("n{i:03}"), 1))
            .collect();
        attrs.insert(1, nt_fn(30, 1, "n000", 1)); // duplicate (parent, name)
        let mut r = nt_record_sized(16384, 1, 1, &attrs);
        let m = parse_mft_record(&mut r).unwrap();
        assert_eq!(m.names.len(), MAX_LINKS);
        assert!(m.names_capped);
        assert_eq!(m.names[1].name, "n001");
        let node = NtNode::from_rec(m, 40).unwrap();
        assert_eq!(node.links.len(), MAX_LINKS);
        assert!(node.capped);
    }

    const NT_INDX_LCN: usize = 200;

    /// ntfs_image plus: a root index with an INDX block (ghost.lnk only in the index, and
    /// payload.exe both in the index and hanging off $Bitmap), and notes.txt under $Extend.
    fn ntfs_index_image() -> Vec<u8> {
        let mut img = ntfs_image();
        let root = nt_record(
            5,
            3,
            &[
                nt_si(6, FT),
                nt_fn(5, 5, ".", 3),
                nt_index_root(&[nt_ientry(0, "$MFT", 3, 6, 0), nt_iend(Some(0))], true),
                nt_attr_nonres_named(0xA0, "$I30", &[0x21, 8, NT_INDX_LCN as u8, 0, 0], 4096),
            ],
        );
        put(&mut img, nt_rec_off(5), &root);
        let block = nt_indx(
            0,
            &[
                nt_ientry(32, "desktop.ini", 1, 6, 10),
                nt_ientry(32, "DESKTO~1.INI", 2, 6, 10),
                nt_ientry(30, "folder", 1, 0x1000_0000, 0),
                nt_ientry(39, "ghost.lnk", 1, 0x20, 777),
                nt_ientry(38, "payload.exe", 1, 0x20, 4096),
                nt_iend(None),
            ],
        );
        put(&mut img, NT_INDX_LCN * 512, &block);
        let recs = [
            (
                38,
                nt_record(
                    1,
                    1,
                    &[
                        nt_si(0x20, FT),
                        nt_fn(6, 6, "payload.exe", 1),
                        nt_attr_res(0x80, &[0; 3]),
                    ],
                ),
            ),
            (
                29,
                nt_record(1, 1, &[nt_si(0x20, FT), nt_fn(11, 11, "notes.txt", 1)]),
            ),
        ];
        for (n, r) in &recs {
            put(&mut img, nt_rec_off(*n), r);
        }
        img
    }

    #[test]
    fn ntfs_metafile_parents_and_root_index() {
        let f = run(ntfs_index_image());
        assert_eq!(
            find(&f, "\\<metafile-6>\\payload.exe").flags,
            ["executable", "hidden-in-metafile"]
        );
        assert_eq!(
            find(&f, "\\<metafile-11>\\notes.txt").flags,
            ["hidden-in-metafile"]
        );
        let ghost = find(&f, "\\ghost.lnk");
        assert_eq!(ghost.flags, ["shortcut", "index-only"]);
        assert_eq!(ghost.size, 777);
        assert_eq!(
            find(&f, "\\payload.exe").flags,
            ["executable", "index-only"]
        );
        // Names the MFT already places in the root are not repeated; 8.3 aliases are skipped.
        let d: Vec<&Entry> = ents(&f)
            .into_iter()
            .filter(|e| e.path == "\\desktop.ini")
            .collect();
        assert_eq!(d.len(), 1);
        assert!(!d[0].flags.contains(&FLAG_INDEX_ONLY));
        assert!(
            !ents(&f)
                .iter()
                .any(|e| e.path.contains("DESKTO~1") || e.path.contains("$"))
        );
        assert!(has_note(&f, "hang off NTFS metafiles"));
        assert!(has_note(&f, "root directory index"));
        assert!(has_note(&f, "system files under $Extend"));
        assert!(!incs(&f).contains(&reason::ROOT_INDEX), "{f:#?}");
        // A torn INDX block: the cross-check is reported as partial, nothing invented.
        let mut img = ntfs_index_image();
        img[NT_INDX_LCN * 512 + 1022] ^= 0xFF;
        let f = run(img);
        assert!(!ents(&f).iter().any(|e| e.path == "\\ghost.lnk"));
        assert!(incs(&f).contains(&reason::ROOT_INDEX), "{f:#?}");
        // Without a root index at all: also partial, never silent.
        let mut img = ntfs_image();
        put(
            &mut img,
            nt_rec_off(5),
            &nt_record(5, 3, &[nt_si(6, FT), nt_fn(5, 5, ".", 3)]),
        );
        let f = run(img);
        assert!(incs(&f).contains(&reason::ROOT_INDEX));
    }

    // ---- root first ------------------------------------------------------------------------

    #[test]
    fn root_level_entries_come_first() {
        let lim = Limits {
            max_entries: 4,
            ..Limits::default()
        };
        let f = run_with(&mut Mem::new(fat32_mbr_image(512), 512), lim);
        for p in ["\\README.TXT", "\\DOCS", "\\photo.jpg.lnk", "\\DESKTOP.INI"] {
            find(&f, p);
        }
        let lim = Limits {
            max_entries: 3,
            ..Limits::default()
        };
        let f = run_with(&mut Mem::new(exfat_image(), 512), lim);
        find(&f, "\\after.lnk");
        assert!(!ents(&f).iter().any(|e| e.path == "\\dir\\run.ps1"));
        let lim = Limits {
            max_entries: 2,
            ..Limits::default()
        };
        let f = run_with(&mut Mem::new(ntfs_image(), 512), lim);
        let paths: Vec<&str> = ents(&f).iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["\\desktop.ini", "\\folder"]);
    }

    // ---- incomplete listings ---------------------------------------------------------------

    /// fat32_mbr_image with DOCS spread over clusters 3, 5..=24 holding `n` subdirectories
    /// D00000.. whose first clusters are `first(i)`.
    fn many_dirs_image(n: usize, first: impl Fn(usize) -> u32) -> Vec<u8> {
        let mut img = fat32_mbr_image(512);
        let chain: Vec<usize> = std::iter::once(3).chain(5..=24).collect();
        for fat in [FAT32_PART + 32 * 512, FAT32_PART + 96 * 512] {
            for w in chain.windows(2) {
                put32(&mut img, fat + 4 * w[0], w[1] as u32);
            }
            put32(&mut img, fat + 4 * 24, 0x0FFF_FFFF);
            for i in 0..n {
                let c = first(i) as usize;
                if c < 8000 {
                    put32(&mut img, fat + 4 * c, 0x0FFF_FFFF);
                }
            }
        }
        let mut docs = [dot(3), dotdot(0)].concat();
        for i in 0..n {
            docs.extend(dirent(sfn(&format!("D{i:05}")), 0x10, first(i), 0));
        }
        for (k, chunk) in docs.chunks(512).enumerate() {
            put(&mut img, FAT32_DATA + (chain[k] - 2) * 512, chunk);
        }
        img
    }

    fn assert_prefixed(f: &[Found]) {
        // Every Incomplete comes with at least one "incomplete: " note (unless notes overflowed).
        if !incs(f).is_empty() && !incs(f).contains(&reason::NOTES_SUPPRESSED) {
            assert!(notes(f).iter().any(|n| n.starts_with(INCOMPLETE)), "{f:#?}");
        }
        let mut r = incs(f);
        r.sort_unstable();
        let before = r.len();
        r.dedup();
        assert_eq!(before, r.len(), "each reason once");
    }

    #[test]
    fn every_limit_path_reports_incomplete() {
        let check = |f: &[Found], r: &str| {
            assert!(incs(f).contains(&r), "{r} missing: {f:#?}");
            assert_prefixed(f);
        };
        // Clean images: complete.
        for img in [
            fat12_image(),
            gpt_image(),
            exfat_image(),
            fat32_mbr_image(512),
        ] {
            let f = run(img);
            assert!(incs(&f).is_empty(), "{f:#?}");
            assert!(!notes(&f).iter().any(|n| n.starts_with(INCOMPLETE)));
        }
        // Entry limit, depth limit, read budget.
        let lim = Limits {
            max_entries: 3,
            ..Limits::default()
        };
        check(
            &run_with(&mut Mem::new(fat12_image(), 512), lim),
            reason::ENTRY_LIMIT,
        );
        let lim = Limits {
            max_depth: 1,
            ..Limits::default()
        };
        check(
            &run_with(&mut Mem::new(fat12_image(), 512), lim),
            reason::DEPTH_LIMIT,
        );
        let lim = Limits {
            max_read_bytes: 8 * 1024,
            ..Limits::default()
        };
        check(
            &run_with(&mut Mem::new(fat32_mbr_image(512), 512), lim),
            reason::READ_BUDGET,
        );
        // One read error; then a device that keeps failing until it is given up.
        let mut dev = Mem::new(fat12_image(), 512);
        dev.fail = true;
        check(&run_with(&mut dev, Limits::default()), reason::READ_ERROR);
        let mut dev = Mem::new(many_dirs_image(300, |i| 1000 + i as u32), 512);
        dev.fail_from = Some(((FAT32_DATA + 998 * 512) / 512) as u64);
        let f = run_with(&mut dev, Limits::default());
        check(&f, reason::DEVICE_GAVE_UP);
        assert!(has_note(&f, "read errors; the device was given up"));
        // Directory size cap: DOCS chained over 4198 clusters (> 2 MiB).
        let mut img = fat32_mbr_image(512);
        for fat in [FAT32_PART + 32 * 512, FAT32_PART + 96 * 512] {
            for c in 5..4200u32 {
                put32(&mut img, fat + 4 * c as usize, c + 1);
            }
            put32(&mut img, fat + 4 * 4200, 0x0FFF_FFFF);
        }
        check(&run(img), reason::DIR_SIZE_CAP);
        // Partitions: clamped, and both GPT headers bad.
        let mut img = fat32_mbr_image(512);
        put32(&mut img, 458, u32::MAX);
        check(&run(img), reason::PARTITION_SKIPPED);
        let mut img = gpt_image();
        img[512 + 7] = b'X';
        check(&run(img), reason::GPT_UNUSABLE);
        // Something that is not FAT/exFAT/NTFS (a blank partition is not reported).
        let mut img = fat32_mbr_image(512);
        img[FAT32_PART..FAT32_PART + 512].fill(0xAB);
        check(&run(img), reason::UNKNOWN_FS);
        let mut img = fat32_mbr_image(512);
        img[FAT32_PART..FAT32_PART + 512].fill(0);
        assert!(incs(&run(img)).is_empty());
        // NTFS: record scan cap (a long sparse tail of empty records).
        let mut img = ntfs_image();
        let runs = [0x11, 40, 16, 0x11, 40, 104, 0x02, 0x10, 0x27, 0];
        let rec0 = nt_record(
            1,
            1,
            &[
                nt_si(6, FT),
                nt_fn(5, 5, "$MFT", 3),
                nt_attr_nonres(0x80, &runs, (80 + 10_000) * 512),
            ],
        );
        put(&mut img, nt_rec_off(0), &rec0);
        let lim = Limits {
            max_entries: 10,
            ..Limits::default()
        };
        check(
            &run_with(&mut Mem::new(img, 512), lim),
            reason::MFT_SCAN_CAP,
        );
        // Unsupported device.
        check(
            &run_with(&mut Mem::new(vec![0; 4096], 100), Limits::default()),
            reason::UNSUPPORTED_DEVICE,
        );
    }

    #[test]
    fn incomplete_survives_the_note_cap() {
        // 300 subdirectories with invalid first clusters: more notes than the cap, then the
        // entry limit. The Incomplete events still arrive.
        let lim = Limits {
            max_entries: 290,
            ..Limits::default()
        };
        let f = run_with(
            &mut Mem::new(many_dirs_image(300, |i| 9000 + i as u32), 512),
            lim,
        );
        assert_eq!(notes(&f).len(), MAX_NOTES + 1);
        for r in [
            reason::BROKEN_CHAIN,
            reason::NOTES_SUPPRESSED,
            reason::ENTRY_LIMIT,
        ] {
            assert!(incs(&f).contains(&r), "{r}: {:?}", incs(&f));
        }
        assert_eq!(ents(&f).len(), 290);
    }

    #[test]
    fn ntfs_extend_allowlist_only() {
        let mut img = ntfs_image();
        let recs = [
            (
                24,
                nt_record(1, 1, &[nt_si(6, FT), nt_fn(11, 11, "$Evil.exe", 3)]),
            ),
            (
                28,
                nt_record(1, 3, &[nt_si(6, FT), nt_fn(11, 11, "$RmMetadata", 3)]),
            ),
            (
                26,
                nt_record(1, 3, &[nt_si(6, FT), nt_fn(28, 1, "$TxfLog", 3)]),
            ),
            (
                27,
                nt_record(1, 1, &[nt_si(6, FT), nt_fn(26, 1, "$TxfLog.blf", 3)]),
            ),
            (
                29,
                nt_record(
                    1,
                    1,
                    &[
                        nt_si(6, FT),
                        nt_fn(26, 1, "$TxfLogContainer00000000000000000001", 3),
                    ],
                ),
            ),
            (
                38,
                nt_record(1, 1, &[nt_si(6, FT), nt_fn(26, 1, "$Tops2", 3)]),
            ),
            // A real name but without the hidden+system attributes NTFS gives it.
            (
                39,
                nt_record(1, 1, &[nt_si(0x20, FT), nt_fn(11, 11, "$ObjId", 3)]),
            ),
        ];
        for (n, r) in &recs {
            put(&mut img, nt_rec_off(*n), r);
        }
        let f = run(img);
        assert_eq!(
            find(&f, "\\<metafile-11>\\$Evil.exe").flags,
            ["executable", "hidden-in-metafile"]
        );
        assert_eq!(
            find(&f, "\\<metafile-11>\\$RmMetadata\\$TxfLog\\$Tops2").flags,
            ["hidden-in-metafile"]
        );
        assert_eq!(
            find(&f, "\\<metafile-11>\\$ObjId").flags,
            ["hidden-in-metafile"]
        );
        for gone in [
            "$Quota",
            "$RmMetadata\\$TxfLog\\$TxfLog.blf",
            "TxfLogContainer",
        ] {
            assert!(!ents(&f).iter().any(|e| e.path.ends_with(gone)), "{gone}");
        }
        assert!(!ents(&f).iter().any(|e| e.path.ends_with("\\$RmMetadata")));
        assert!(
            has_note(&f, "5 NTFS system files under $Extend omitted"),
            "{f:#?}"
        );
        assert!(extend_system_file(
            "\\$RmMetadata\\$TxfLog\\$TxfLogContainer00000000000000000002"
        ));
        assert!(!extend_system_file(
            "\\$RmMetadata\\$TxfLog\\$TxfLogContainer1.exe"
        ));
        assert!(!extend_system_file("\\$Evil.exe"));
    }

    // ---- extract ---------------------------------------------------------------------------

    fn pattern(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    #[derive(Default, Debug)]
    struct Got {
        data: Vec<u8>,
        lasts: usize,
    }

    fn extract_with(
        dev: &mut Mem,
        lim: Limits,
        x: ExtractLimits,
        want: &dyn Fn(&Entry) -> bool,
    ) -> (Vec<Found>, HashMap<String, Got>) {
        let mut found = Vec::new();
        let mut got: HashMap<String, Got> = HashMap::new();
        {
            let mut wanted = |e: &Entry| {
                assert!(!e.dir, "want() is never asked about directories");
                want(e)
            };
            let mut sink = |e: &Entry, chunk: &[u8], last: bool| {
                assert!(chunk.len() <= EXTRACT_CHUNK);
                let g = got.entry(e.path.clone()).or_default();
                assert_eq!(g.lasts, 0, "{}: data after the last chunk", e.path);
                g.data.extend_from_slice(chunk);
                g.lasts += usize::from(last);
            };
            extract(dev, &lim, &x, &mut wanted, &mut sink, &mut |f| {
                found.push(f)
            });
        }
        assert!(got.values().all(|g| g.lasts == 1), "{got:?}");
        (found, got)
    }

    fn two_files(e: &Entry) -> bool {
        e.path == "\\README.TXT" || e.path == "\\photo.jpg.lnk"
    }

    #[test]
    fn extract_fat32_files() {
        let img = fat32_mbr_image(512);
        let listing = run(img.clone());
        let (f, got) = extract_with(
            &mut Mem::new(img, 512),
            Limits::default(),
            ExtractLimits::default(),
            &two_files,
        );
        assert_eq!(ents(&f), ents(&listing), "extract lists exactly like scan");
        assert_eq!(vols(&f), vols(&listing));
        assert_eq!(got.len(), 2);
        assert_eq!(got["\\README.TXT"].data, pattern(42, 1));
        assert_eq!(got["\\photo.jpg.lnk"].data, pattern(900, 2)); // clusters 7, then 10
        assert!(incs(&f).is_empty(), "{f:#?}");
    }

    #[test]
    fn extract_exfat_files() {
        let (f, got) = extract_with(
            &mut Mem::new(exfat_image(), 512),
            Limits::default(),
            ExtractLimits::default(),
            &|e| e.path != "\\dir\\run.ps1",
        );
        assert_eq!(got["\\hello.txt"].data, pattern(1234, 3)); // FAT chain 6 -> 7 -> 8
        let mut after = pattern(20, 4); // NoFatChain; zeros past ValidDataLength
        after.resize(55, 0);
        assert_eq!(got["\\after.lnk"].data, after);
        assert!(incs(&f).is_empty(), "{f:#?}");
    }

    #[test]
    fn extract_ntfs_files() {
        let (f, got) = extract_with(
            &mut Mem::new(ntfs_image(), 512),
            Limits::default(),
            ExtractLimits::default(),
            &|_| true,
        );
        assert_eq!(got["\\folder\\doc.txt"].data, b"hello"); // resident
        assert_eq!(got["\\desktop.ini"].data, [0u8; 10]);
        let mut inv = pattern(1024, 5); // run at LCN 220
        inv.extend([0u8; 1024]); // sparse run
        inv.extend(&pattern(1024, 6)[..752]); // run at LCN 224, up to the initialized size
        inv.extend([0u8; 200]); // past the initialized size
        assert_eq!(got["\\folder\\invoice.pdf.exe"].data, inv);
        assert!(got["\\<orphaned>\\orphan.txt"].data.is_empty()); // no $DATA: empty stream
        assert_eq!(incs(&f), [reason::RECORDS_SKIPPED]);
        // Compressed data is not streamed (no LZNT1 decoder), and that is reported.
        let mut img = ntfs_image();
        let mut data = nt_attr_nonres_init(0x80, &NT_INV_RUNS, 3000, 2800);
        data[12] = 0x01;
        let rec = nt_record(
            2,
            1,
            &[nt_si(0x20, FT), nt_fn(30, 1, "invoice.pdf.exe", 1), data],
        );
        put(&mut img, nt_rec_off(33), &rec);
        let (f, got) = extract_with(
            &mut Mem::new(img, 512),
            Limits::default(),
            ExtractLimits::default(),
            &|_| true,
        );
        assert!(!got.contains_key("\\folder\\invoice.pdf.exe"));
        assert!(incs(&f).contains(&reason::EXTRACT_SKIPPED));
        assert!(has_note(&f, "invoice.pdf.exe: compressed or encrypted"));
    }

    #[test]
    fn extract_looping_chain_and_huge_size() {
        let mut img = fat32_mbr_image(512);
        let root = FAT32_DATA..FAT32_DATA + 512;
        let at = |img: &[u8], name: &[u8]| {
            FAT32_DATA
                + img[root.clone()]
                    .windows(11)
                    .position(|w| w == name)
                    .unwrap()
        };
        // photo.jpg.lnk claims 1500 bytes and its chain runs 7 -> 10 -> 7.
        let photo = at(&img, b"PHOTOJ~1LNK");
        put32(&mut img, photo + 28, 1500);
        for fat in [FAT32_PART + 32 * 512, FAT32_PART + 96 * 512] {
            put32(&mut img, fat + 4 * 10, 7);
        }
        // README.TXT claims 4 GiB with a one-cluster chain.
        let readme = at(&img, &sfn("README.TXT"));
        put32(&mut img, readme + 28, u32::MAX);
        // A 64 MiB per-file limit, to see it cut the 4 GiB claim (exports have none).
        let (f, got) = extract_with(
            &mut Mem::new(img, 512),
            Limits::default(),
            ExtractLimits {
                max_file_bytes: 64 << 20,
                max_total_bytes: 512 << 20,
                max_files: 2000,
                max_read_bytes: 640 << 20,
            },
            &two_files,
        );
        let mut photo = pattern(900, 2);
        photo.resize(1024, 0); // clusters 7 and 10, then the loop is caught
        assert_eq!(got["\\photo.jpg.lnk"].data, photo);
        let mut readme = pattern(42, 1);
        readme.resize(512, 0); // one cluster, then the chain ends
        assert_eq!(got["\\README.TXT"].data, readme);
        for r in [reason::CHAIN_LOOP, reason::FILE_CUT, reason::BROKEN_CHAIN] {
            assert!(incs(&f).contains(&r), "{r}: {f:#?}");
        }
        assert!(has_note(
            &f,
            "\\README.TXT: 4294967295 bytes; only the first 67108864"
        ));
    }

    #[test]
    fn extract_limits() {
        let img = fat32_mbr_image(512);
        let go = |x: ExtractLimits| {
            extract_with(
                &mut Mem::new(img.clone(), 512),
                Limits::default(),
                x,
                &two_files,
            )
        };
        let (f, got) = go(ExtractLimits {
            max_file_bytes: 100,
            ..ExtractLimits::default()
        });
        assert_eq!(got["\\README.TXT"].data, pattern(42, 1));
        assert_eq!(got["\\photo.jpg.lnk"].data, pattern(900, 2)[..100]);
        assert!(incs(&f).contains(&reason::FILE_CUT));
        assert!(has_note(
            &f,
            "\\photo.jpg.lnk: 900 bytes; only the first 100 extracted"
        ));
        let (f, got) = go(ExtractLimits {
            max_files: 1,
            ..ExtractLimits::default()
        });
        assert_eq!(got.len(), 1);
        assert!(got.contains_key("\\README.TXT"));
        assert!(incs(&f).contains(&reason::EXTRACT_LIMIT));
        assert!(has_note(
            &f,
            "extraction stopped at 1 files; \\photo.jpg.lnk"
        ));
        let (f, got) = go(ExtractLimits {
            max_total_bytes: 50,
            ..ExtractLimits::default()
        });
        assert_eq!(got["\\README.TXT"].data.len(), 42);
        assert_eq!(got["\\photo.jpg.lnk"].data, pattern(900, 2)[..8]);
        assert!(incs(&f).contains(&reason::EXTRACT_LIMIT));
        // Listing and data share one read budget.
        let mut dev = Mem::new(img.clone(), 512);
        let lim = Limits {
            max_read_bytes: 16 * 1024,
            ..Limits::default()
        };
        // The listing takes 16 KiB (four 4 KiB pages); README.TXT and the first cluster of
        // photo.jpg.lnk fit in the extra 1 KiB, its second cluster does not.
        let x = ExtractLimits {
            max_read_bytes: 1024,
            ..ExtractLimits::default()
        };
        let (f, got) = extract_with(&mut dev, lim, x, &two_files);
        assert!(dev.read_bytes <= 17 * 1024, "{}", dev.read_bytes);
        assert!(incs(&f).contains(&reason::READ_BUDGET), "{f:#?}");
        assert_eq!(got["\\README.TXT"].data, pattern(42, 1));
        assert_eq!(got["\\photo.jpg.lnk"].data, pattern(900, 2)[..512]);
    }

    // ---- hidden partitions, gaps, metadata, ADS, deleted entries, odd times ----------------

    #[test]
    fn hidden_mbr_partition_types() {
        let mut img = fat32_mbr_image(512);
        put32(&mut img, 440, 0x1A2B_3C4D);
        let f = run(img.clone());
        let v = vols(&f)[0];
        assert!(!v.hidden);
        assert!(!v.meta.iter().any(|(k, _)| *k == "Hidden"));
        assert_eq!(meta(v, "Disk signature"), "1A2B3C4D");
        assert_eq!(meta(v, "Boot indicator"), "0x80 (active)");
        assert_eq!(meta(v, "Partition type"), "0x0C FAT32 LBA");
        assert!(
            ents(&f)
                .iter()
                .all(|e| !e.flags.contains(&FLAG_HIDDEN_PARTITION))
        );
        for (ty, why) in [
            (0x1C, "hidden/OEM partition type 0x1C"),
            (0x83, "0x83 Linux gets no drive letter"),
        ] {
            img[450] = ty;
            let f = run(img.clone());
            let v = vols(&f)[0];
            assert!(v.hidden, "{ty:#x}");
            assert!(meta(v, "Hidden").contains(why), "{}", meta(v, "Hidden"));
            assert_eq!(v.fs, "FAT32"); // still listed
            assert_eq!(ents(&f).len(), 19);
            assert!(
                ents(&f)
                    .iter()
                    .all(|e| e.flags.contains(&FLAG_HIDDEN_PARTITION))
            );
        }
    }

    /// Recomputes the GPT entry-array and header CRCs of gpt_image().
    fn gpt_fix(img: &mut [u8]) {
        let crc = crc32(&img[1024..1024 + 128 * 128]);
        put32(img, 512 + 88, crc);
        put32(img, 512 + 16, 0);
        let h = crc32(&img[512..512 + 92]);
        put32(img, 512 + 16, h);
    }

    #[test]
    fn gpt_attributes_and_types_hide() {
        let f = run(gpt_image());
        let v = vols(&f)[0];
        assert!(!v.hidden);
        assert_eq!(meta(v, "Disk GUID"), "22222222-2222-2222-2222-222222222222");
        assert_eq!(
            meta(v, "Partition GUID"),
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(meta(v, "Partition type GUID"), BASIC_DATA_GUID);
        assert_eq!(meta(v, "Partition type"), "Microsoft basic data");
        assert_eq!(meta(v, "Partition name"), "\"USB DATA\"");
        assert_eq!(meta(v, "Attributes"), "0x0000000000000000");
        let mut img = gpt_image();
        put64(&mut img, 1024 + 48, (1 << 62) | (1 << 63));
        gpt_fix(&mut img);
        let f = run(img);
        let v = vols(&f)[0];
        assert!(v.hidden);
        assert_eq!(
            meta(v, "Attributes"),
            "0xC000000000000000 (hidden, no drive letter)"
        );
        assert_eq!(meta(v, "Hidden"), "attributes: hidden, no drive letter");
        assert!(notes(&f).is_empty(), "the CRCs were fixed: {:?}", notes(&f));
        assert!(
            ents(&f)
                .iter()
                .all(|e| e.flags.contains(&FLAG_HIDDEN_PARTITION))
        );
        // EFI System partitions get no drive letter either.
        let mut img = gpt_image();
        put(
            &mut img,
            1024,
            &[
                0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
                0xC9, 0x3B,
            ],
        );
        gpt_fix(&mut img);
        let f = run(img);
        let v = vols(&f)[0];
        assert!(v.hidden);
        assert_eq!(
            meta(v, "Hidden"),
            "type EFI System gets no drive letter in Windows"
        );
    }

    /// Two FAT12 partitions with 2 MiB of unallocated space between them (holding data) and
    /// 1 MiB of empty space after the second.
    fn two_part_image() -> Vec<u8> {
        let mut img = vec![0u8; 10240 * 512];
        for (i, start) in [2048u32, 7168].into_iter().enumerate() {
            let e = 446 + 16 * i;
            img[e + 4] = 0x01;
            put32(&mut img, e + 8, start);
            put32(&mut img, e + 12, 1024);
            put(&mut img, start as usize * 512, &fat12_image());
        }
        sig(&mut img, 0);
        put(&mut img, (3072 + 10) * 512, b"MZ hidden payload");
        img
    }

    #[test]
    fn gaps_between_and_after_partitions() {
        let f = run(two_part_image());
        assert_eq!(vols(&f).len(), 2);
        let g = gaps(&f);
        assert_eq!(g.len(), 2, "{g:#?}");
        assert_eq!(
            (g[0].start_lba, g[0].sectors, g[0].kind, g[0].nonzero),
            (3072, 4096, "unallocated", true)
        );
        assert_eq!(
            (g[1].start_lba, g[1].sectors, g[1].kind, g[1].nonzero),
            (8192, 2048, "after-last-partition", false)
        );
        assert!(g.iter().all(|g| g.sampled_bytes >= 2 * 64 * 1024));
        assert!(has_note(
            &f,
            "data in unallocated space: 4096 sectors at LBA 3072"
        ));
        // Gaps come before the volumes in the stream.
        let first_gap = f.iter().position(|x| matches!(x, Found::Gap(_))).unwrap();
        let first_vol = f
            .iter()
            .position(|x| matches!(x, Found::Volume(_)))
            .unwrap();
        assert!(first_gap < first_vol);
        assert!(incs(&f).is_empty());
        // A GPT whose usable range stops early leaves "outside-gpt-usable" space.
        let mut img = gpt_image();
        img.resize((1200 + 4096) * 512, 0);
        put64(&mut img, 512 + 48, 1200 - 34); // last usable stays where it was
        put64(&mut img, 512 + 32, 1200 + 4096 - 1);
        gpt_fix(&mut img);
        put(&mut img, 1170 * 512, b"secret"); // in the gap's first 64 KiB
        let f = run(img);
        let g = gaps(&f);
        assert!(
            g.iter()
                .any(|g| g.kind == "outside-gpt-usable" && g.nonzero),
            "{g:#?}"
        );
    }

    #[test]
    fn volume_slack() {
        let mut img = fat12_image();
        img.resize((1024 + 100) * 512, 0);
        put(&mut img, 1030 * 512, b"slack data");
        let f = run(img);
        let v = vols(&f)[0];
        assert_eq!(v.sectors, 1124);
        assert_eq!(
            meta(v, "File system size"),
            "1024 sectors; the partition has 1124 (100 sectors of slack)"
        );
        let g = gaps(&f);
        assert_eq!(g.len(), 1);
        assert_eq!(
            (
                g[0].start_lba,
                g[0].sectors,
                g[0].kind,
                g[0].nonzero,
                g[0].sampled_bytes
            ),
            (1024, 100, "volume-slack", true, 100 * 512)
        );
        assert!(has_note(&f, "data in volume-slack space"));
        // No slack, no gap.
        let f = run(ntfs_image());
        assert!(gaps(&f).is_empty());
        assert_eq!(
            meta(vols(&f)[0], "File system size"),
            "256 sectors, the size of the partition"
        );
    }

    #[test]
    fn fat16_boot_sector_label_serial_and_metadata() {
        let mut img = fat_band_image(4100);
        img[38] = 0x29;
        put32(&mut img, 39, 0x1234_ABCD);
        put(&mut img, 43, b"BOOTLABEL  ");
        put(&mut img, 54, b"FAT16   ");
        put(
            &mut img,
            33 * 512 + 2 * 32,
            &dirent(*b"ROOTLABEL  ", 0x08, 0, 0),
        );
        let f = run(img);
        let v = vols(&f)[0];
        assert_eq!(v.fs, "FAT16");
        assert_eq!(v.label.as_deref(), Some("ROOTLABEL")); // the root label wins
        let want = [
            ("OEM name", "\"MSDOS5.0\""),
            ("Volume serial", "1234-ABCD"),
            ("BPB label", "\"BOOTLABEL\""),
            ("Root label", "\"ROOTLABEL\""),
            ("Bytes per sector", "512"),
            ("Cluster size", "512 bytes"),
            ("Reserved sectors", "1"),
            ("FATs", "2"),
            ("FAT size", "16 sectors"),
            ("Total clusters", "4100"),
            ("Media byte", "0xF8"),
            (
                "File system size",
                "4165 sectors, the size of the partition",
            ),
        ];
        for (k, val) in want {
            assert_eq!(meta(v, k), val, "{k}");
        }
        // Without the root label, the BPB label names the volume.
        let mut img = fat12_image();
        put32(&mut img, 39, 0xCAFE_F00D);
        put(&mut img, 7 * 512, &[0xE5]); // delete the root label entry
        let f = run(img);
        let v = vols(&f)[0];
        assert_eq!(v.label.as_deref(), Some("BPBLABEL"));
        assert_eq!(meta(v, "Volume serial"), "CAFE-F00D");
        assert_eq!(meta(v, "Root label"), "none");
    }

    #[test]
    fn fat32_exfat_ntfs_metadata() {
        let mut img = fat32_mbr_image(512);
        let fsinfo = FAT32_PART + 512;
        put32(&mut img, fsinfo, 0x4161_5252);
        put32(&mut img, fsinfo + 484, 0x6141_7272);
        put32(&mut img, fsinfo + 488, 1234);
        let f = run(img);
        let v = vols(&f)[0];
        assert_eq!(meta(v, "OEM name"), "\"MSWIN4.1\"");
        assert_eq!(meta(v, "BPB label"), "none"); // "NO NAME"
        assert_eq!(meta(v, "Root label"), "\"USBSTICK\"");
        assert_eq!(meta(v, "Reserved sectors"), "32");
        assert_eq!(meta(v, "FAT size"), "64 sectors");
        assert_eq!(meta(v, "Total clusters"), "8032");
        assert_eq!(meta(v, "FSInfo free clusters"), "1234 (claimed)");
        let f = run(fat32_mbr_image(512));
        assert_eq!(
            meta(vols(&f)[0], "FSInfo free clusters"),
            "no valid FSInfo sector"
        );

        let f = run(exfat_image());
        let v = vols(&f)[0];
        for (k, val) in [
            ("Volume serial", "1234-5678"),
            ("Revision", "1.00"),
            ("Cluster size", "512 bytes"),
            ("Cluster count", "64"),
            ("Percent in use", "0%"),
            ("Volume flags", "0x0000"),
            ("File system size", "96 sectors, the size of the partition"),
        ] {
            assert_eq!(meta(v, k), val, "{k}");
        }

        let mut img = ntfs_image();
        put64(&mut img, 72, 0x0123_4567_89AB_CDEF);
        let mut vi = vec![0u8; 12];
        vi[8] = 3;
        vi[9] = 1;
        put16(&mut vi, 10, 0x0001);
        let rec3 = nt_record(
            3,
            1,
            &[
                nt_si(6, FT),
                nt_fn(5, 5, "$Volume", 3),
                nt_attr_res(0x60, &utf16le("NTVOL")),
                nt_attr_res(0x70, &vi),
            ],
        );
        put(&mut img, nt_rec_off(3), &rec3);
        let f = run(img);
        let v = vols(&f)[0];
        let keys: Vec<&str> = v.meta.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            keys,
            [
                "Volume serial",
                "NTFS version",
                "$Volume flags",
                "Cluster size",
                "MFT record size",
                "MFT LCN",
                "MFTMirr LCN",
                "Total sectors",
                "File system size"
            ]
        );
        for (k, val) in [
            ("Volume serial", "0123456789ABCDEF"),
            ("NTFS version", "3.1"),
            ("$Volume flags", "0x0001 (dirty)"),
            ("Cluster size", "512 bytes"),
            ("MFT record size", "1024 bytes"),
            ("MFT LCN", "16"),
            ("MFTMirr LCN", "8"),
            ("Total sectors", "255 (+1 for the backup boot sector)"),
        ] {
            assert_eq!(meta(v, k), val, "{k}");
        }
    }

    #[test]
    fn file_times_and_attribute_letters() {
        let mut img = fat12_image();
        // AUTORUN.INF (root entry 5): created 2023-01-02 03:04, last access 2024-05-18.
        let e = 7 * 512 + 5 * 32;
        assert_eq!(&img[e..e + 11], b"AUTORUN INF");
        put16(&mut img, e + 14, (3 << 11) | (4 << 5));
        put16(&mut img, e + 16, (43 << 9) | (1 << 5) | 2);
        put16(&mut img, e + 18, (44 << 9) | (5 << 5) | 18);
        let f = run(img);
        let a = find(&f, "\\AUTORUN.INF");
        assert_eq!(a.created.as_deref(), Some("2023-01-02 03:04"));
        assert_eq!(a.accessed.as_deref(), Some("2024-05-18"));
        assert_eq!(a.attrs, "HA");
        assert_eq!(find(&f, "\\HID").attrs, "HSD");
        assert_eq!(find(&f, "\\SUB").attrs, "D");
        assert_eq!(find(&f, "\\SUB\\RUN.BAT").created, None);

        let f = run(ntfs_image());
        let doc = find(&f, "\\folder\\doc.txt");
        assert_eq!(doc.attrs, "A");
        assert_eq!(doc.created.as_deref(), Some("2024-01-02 03:04"));
        assert_eq!(doc.accessed.as_deref(), Some("2024-01-02 03:04"));
        assert_eq!(find(&f, "\\desktop.ini").attrs, "HS");
        assert_eq!(find(&f, "\\folder").attrs, "D");

        let f = run(exfat_image());
        let h = find(&f, "\\hello.txt");
        assert_eq!(h.created.as_deref(), Some("2023-12-25 08:30"));
        assert_eq!(h.accessed, None);
        assert_eq!(h.attrs, "A");
        assert_eq!(attr_letters(0x7FFF, false), "RHSADCETOPL");
    }

    #[test]
    fn ntfs_alternate_data_streams() {
        let mut img = ntfs_image();
        let zone = b"[ZoneTransfer]\r\nZoneId=3\r\n";
        let rec = nt_record(
            1,
            1,
            &[
                nt_si(0x20, FT),
                nt_fn(30, 1, "doc.txt", 3),
                nt_attr_res(0x80, b"hello"),
                nt_attr_res_named(0x80, "evil.exe", b"MZ\x90\x00payload"),
                nt_attr_res_named(0x80, "Zone.Identifier", zone),
            ],
        );
        put(&mut img, nt_rec_off(31), &rec);
        // A stream on the root directory itself.
        let root = nt_record(
            5,
            3,
            &[
                nt_si(6, FT),
                nt_fn(5, 5, ".", 3),
                nt_attr_res_named(0x80, "hidden.exe", b"MZroot"),
            ],
        );
        put(&mut img, nt_rec_off(5), &root);
        // A record with 17 streams: 16 are listed.
        let mut attrs = vec![nt_si(0x20, FT), nt_fn(30, 1, "many.txt", 3)];
        attrs.extend((0..17).map(|i| nt_attr_res_named(0x80, &format!("s{i:02}"), &[i as u8])));
        put(&mut img, nt_rec_off(38), &nt_record(1, 1, &attrs));
        let f = run(img.clone());
        let evil = find(&f, "\\folder\\doc.txt:evil.exe");
        assert_eq!(evil.flags, ["executable", "ads"]);
        assert_eq!(evil.size, 11);
        assert!(!evil.dir);
        let z = find(&f, "\\folder\\doc.txt:Zone.Identifier");
        assert_eq!(z.flags, ["zone-id"]);
        assert_eq!(z.size, zone.len() as u64);
        assert_eq!(find(&f, "\\folder\\doc.txt").size, 5);
        let r = find(&f, "\\:hidden.exe");
        assert_eq!(r.flags, ["executable", "ads"]);
        assert_eq!(r.size, 6);
        let many = ents(&f)
            .iter()
            .filter(|e| e.path.starts_with("\\folder\\many.txt:"))
            .count();
        assert_eq!(many, 16);
        assert!(incs(&f).contains(&reason::ADS_CAP));
        // Streams are extracted like files.
        let (_, got) = extract_with(
            &mut Mem::new(img, 512),
            Limits::default(),
            ExtractLimits::default(),
            &|e| e.path.starts_with("\\folder\\doc.txt") || e.path == "\\:hidden.exe",
        );
        assert_eq!(got["\\:hidden.exe"].data, b"MZroot");
        assert_eq!(got["\\folder\\doc.txt"].data, b"hello");
        assert_eq!(got["\\folder\\doc.txt:evil.exe"].data, b"MZ\x90\x00payload");
        assert_eq!(got["\\folder\\doc.txt:Zone.Identifier"].data, zone);
    }

    #[test]
    fn on_disk_details_come_with_every_entry() {
        // NTFS: record, data and $FILE_NAME times.
        let f = run(ntfs_image());
        let doc = find(&f, "\\folder\\doc.txt");
        let keys: Vec<&str> = doc.ondisk.iter().map(|(k, _)| *k).collect();
        assert!(
            keys.contains(&"MFT record") && keys.contains(&"$FILE_NAME times"),
            "{keys:?}"
        );
        assert!(
            !doc.flags.contains(&FLAG_TIMES_ALTERED),
            "whole seconds on both sides"
        );
        // FAT: first cluster and the 8.3 name.
        let f = run(fat12_image());
        let e = ents(&f).into_iter().find(|e| !e.dir && !e.deleted).unwrap();
        assert!(e.ondisk.iter().any(|(k, _)| *k == "First cluster"));
        assert!(
            e.ondisk
                .iter()
                .any(|(k, v)| *k == "8.3 name" && !v.is_empty())
        );
        // exFAT: first cluster and how it is stored.
        let f = run(exfat_image());
        let e = ents(&f).into_iter().find(|e| !e.dir && !e.deleted).unwrap();
        assert!(
            e.ondisk.iter().any(|(k, _)| *k == "Stored"),
            "{:?}",
            e.ondisk
        );
        assert_eq!(short_83(b"INVOIC~1EXE"), "INVOIC~1.EXE");
        assert_eq!(short_83(b"\xE5ECRET  TXT"), "?ECRET.TXT");
    }

    #[test]
    fn faked_ntfs_times_are_flagged() {
        const DAY: u64 = 864_000_000_000;
        let rec = |si: u64, fname: u64| {
            let m = MftRec {
                in_use: true,
                names: vec![FnName {
                    name: "report.docx".into(),
                    ns: 1,
                    parent: NTFS_ROOT,
                    parent_seq: 5,
                }],
                fn_ctime: fname,
                fn_mtime: fname,
                fn_atime: fname,
                si_ctime: Some(si),
                si_mtime: Some(si),
                si_atime: Some(si),
                data_size: Some(10),
                data_res: Some(vec![0; 10]),
                ..Default::default()
            };
            NtNode::from_any(m, 40).unwrap().ondisk(40)
        };
        // Created a month before its own name entry was.
        let (v, altered) = rec(FT - 30 * DAY, FT + 1234);
        assert!(
            altered && v.iter().any(|(k, _)| *k == "Timestamps"),
            "{v:?}"
        );
        // Whole seconds while the name entry has a fraction.
        assert!(rec(FT, FT + 1234).1);
        // Created with its name: fine.
        assert!(!rec(FT + 1234, FT + 1234).1);
    }

    #[test]
    fn deleted_entries_are_listed_and_read() {
        let mut img = fat12_image();
        // A deleted file with a long name, after the HID entry (root entry 8).
        let mut del = [
            lfn("Secret Payload.exe", b"SECRET~1EXE"),
            dirent(*b"SECRET~1EXE", 0x20, 5, 321),
        ]
        .concat();
        for k in 0..del.len() / 32 {
            del[k * 32] = 0xE5;
        }
        put(&mut img, 7 * 512 + 8 * 32, &del);
        let f = run(img.clone());
        let g = gone(&f);
        let paths: Vec<&str> = g.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["\\?ELETED.EXE", "\\Secret Payload.exe"]);
        for e in &g {
            assert!(e.deleted);
            assert_eq!(e.flags, ["executable", "deleted"]);
        }
        assert_eq!(g[1].size, 321);
        assert_eq!(ents(&f).len(), 7, "live entries unchanged");
        let f = run(exfat_image());
        let g = gone(&f);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].path, "\\dir\\gone.exe");
        assert_eq!(g[0].flags, ["executable", "deleted"]);
        let f = run(ntfs_image());
        let g = gone(&f);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].path, "\\deleted.exe");
        assert_eq!(g[0].flags, ["executable", "deleted"]);
        // extract() streams what is still where their data was: FAT as one run from the
        // first cluster (its chain is gone), exFAT and NTFS as their entries say.
        let (_, got) = extract_with(
            &mut Mem::new(img, 512),
            Limits::default(),
            ExtractLimits::default(),
            &|e| e.deleted,
        );
        assert_eq!(got["\\Secret Payload.exe"].data.len(), 321);
        assert_eq!(got["\\Secret Payload.exe"].lasts, 1);
        for (img, path) in [
            (exfat_image(), "\\dir\\gone.exe"),
            (ntfs_image(), "\\deleted.exe"),
        ] {
            let (_, got) = extract_with(
                &mut Mem::new(img, 512),
                Limits::default(),
                ExtractLimits::default(),
                &|e| e.deleted,
            );
            assert!(got.contains_key(path), "{path}: {:?}", got.keys());
        }
    }

    #[test]
    fn odd_times_are_flagged() {
        let now_2020 = unix_time(2020, 1, 1, 0, 0, 0);
        let now_2030 = unix_time(2030, 1, 1, 0, 0, 0);
        let lim = |now| Limits {
            now_unix: now,
            ..Limits::default()
        };
        // FAT entries dated 2024: in the future for a clock at 2020, fine at 2030.
        let f = run_with(&mut Mem::new(fat12_image(), 512), lim(now_2020));
        let long = find(&f, "\\Long File Name.txt");
        assert_eq!(long.flags, ["odd-time"]);
        let f = run_with(&mut Mem::new(fat12_image(), 512), lim(now_2030));
        assert!(!ents(&f).iter().any(|e| e.flags.contains(&FLAG_ODD_TIME)));
        // NTFS: created two days after modified; and times before 1980.
        let mut img = ntfs_image();
        let mut si = vec![0u8; 72];
        put64(&mut si, 0, FT + 2 * 86_400 * 10_000_000); // created
        put64(&mut si, 8, FT); // modified
        put32(&mut si, 32, 0x20);
        let stomped = nt_record(
            1,
            1,
            &[nt_attr_res(0x10, &si), nt_fn(30, 1, "stomped.dll", 1)],
        );
        put(&mut img, nt_rec_off(38), &stomped);
        let old = nt_record(1, 1, &[nt_si(0x20, 1), nt_fn(30, 1, "old.txt", 1)]);
        put(&mut img, nt_rec_off(39), &old);
        let f = run(img);
        assert_eq!(
            find(&f, "\\folder\\stomped.dll").flags,
            ["executable", "odd-time"]
        );
        assert_eq!(find(&f, "\\folder\\old.txt").flags, ["odd-time"]);
        assert_eq!(
            find(&f, "\\folder\\old.txt").created.as_deref(),
            Some("1601-01-01 00:00")
        );
        assert!(find(&f, "\\folder\\doc.txt").flags.is_empty());
        assert!(odd_time(Some(0), None, None, true));
        assert!(!odd_time(Some(0), None, None, false));
        assert_eq!(days_from_civil(2000, 2, 29), 11_016);
        assert_eq!(unix_time(2024, 1, 2, 3, 4, 0), Some(1_704_164_640));
    }

    #[test]
    fn exfat_sets_cannot_swallow_live_sets() {
        let pad = |mut v: Vec<u8>| {
            v.resize(40 * 32, 0);
            v
        };
        // A deleted File entry claiming 18 secondaries, right before a live set.
        let mut del = vec![0u8; 32];
        del[0] = 0x05;
        del[1] = 18;
        let data = pad([del, ex_set("live.exe", 0x20, 6, 10, 0x01)].concat());
        let d = parse_exfat_dir(&data, 100);
        let names: Vec<&str> = d.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["live.exe"]);
        assert!(d.gone.is_empty());
        // A live File entry with 18 "secondaries" and a bad checksum.
        let mut bad = vec![0u8; 32];
        bad[0] = 0x85;
        bad[1] = 18;
        let data = pad([bad, ex_set("live.exe", 0x20, 6, 10, 0x01)].concat());
        let d = parse_exfat_dir(&data, 100);
        assert_eq!(d.entries.len(), 1);
        assert_eq!(d.entries[0].name, "live.exe");
        // A set with a valid checksum whose second "secondary" is the next File entry.
        let b = ex_set("inner.exe", 0x20, 6, 10, 0x01);
        let mut a = ex_set("outer.txt", 0x20, 6, 10, 0x01);
        a[1] = 2;
        a.truncate(64);
        a.extend_from_slice(&b[..32]);
        let c = exfat_set_checksum(&a);
        put16(&mut a, 2, c);
        let data = pad([a, b[32..].to_vec()].concat());
        let d = parse_exfat_dir(&data, 100);
        let names: Vec<&str> = d.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["inner.exe"]);
        // A genuine deleted set is still read and skipped as a whole.
        let mut g = ex_set("gone.exe", 0x20, 8, 10, 0x01);
        for k in 0..g.len() / 32 {
            g[k * 32] &= 0x7F;
        }
        let data = pad([g, ex_set("live.exe", 0x20, 6, 10, 0x01)].concat());
        let d = parse_exfat_dir(&data, 100);
        assert_eq!(d.gone.len(), 1);
        assert_eq!(d.gone[0].name, "gone.exe");
        assert_eq!(d.entries.len(), 1);
    }

    #[test]
    fn ntfs_streams_with_colliding_shown_names() {
        let mut img = ntfs_image();
        let rec = nt_record(
            1,
            1,
            &[
                nt_si(0x20, FT),
                nt_fn(30, 1, "doc.txt", 3),
                nt_attr_res(0x80, b"hello"),
                nt_attr_res_named(0x80, "x\u{1}", b"first"),
                nt_attr_res_named(0x80, "x\u{2}", b"second"),
            ],
        );
        put(&mut img, nt_rec_off(31), &rec);
        let f = run(img.clone());
        let a = find(&f, "\\folder\\doc.txt:x\u{FFFD}");
        let b = find(&f, "\\folder\\doc.txt:x\u{FFFD}<2>");
        assert_eq!((a.size, b.size), (5, 6));
        assert!(has_note(&f, "cannot be shown"), "{f:#?}");
        let (_, got) = extract_with(
            &mut Mem::new(img, 512),
            Limits::default(),
            ExtractLimits::default(),
            &|e| e.path.contains(":x"),
        );
        assert_eq!(got["\\folder\\doc.txt:x\u{FFFD}"].data, b"first");
        assert_eq!(got["\\folder\\doc.txt:x\u{FFFD}<2>"].data, b"second");
        let (p, c) = stream_paths("\\f", &["a", "a<2>", "a"]);
        assert!(c);
        assert_eq!(p, ["\\f:a", "\\f:a<2>", "\\f:a<3>"]);
    }

    // ---- scan_locating ---------------------------------------------------------------------

    fn locate_with(
        img: Vec<u8>,
        pick: &dyn Fn(&Entry) -> bool,
    ) -> (Vec<Found>, Vec<(String, Located)>) {
        let mut found = Vec::new();
        let mut at = Vec::new();
        {
            let mut p = |e: &Entry| {
                assert!(!e.dir && !e.deleted, "{e:?}");
                pick(e)
            };
            let mut l = |e: &Entry, x: Located| at.push((e.path.clone(), x));
            let mut dev = Mem::new(img, 512);
            scan_locating(&mut dev, &Limits::default(), &mut p, &mut l, &mut |f| {
                found.push(f)
            });
        }
        (found, at)
    }

    fn at(lba: usize, count: u32, resident: bool) -> Located {
        Located {
            lba: lba as u64,
            count,
            resident,
        }
    }

    #[test]
    fn scan_locating_lists_like_scan_and_finds_first_clusters() {
        // FAT32, 512-byte clusters: README.TXT at cluster 6, photo.jpg.lnk at 7 (then 10).
        // Everything else is empty or has no valid first cluster.
        let img = fat32_mbr_image(512);
        let (f, got) = locate_with(img.clone(), &|_| true);
        assert_eq!(f, run(img.clone()), "lists exactly like scan");
        let cl = |c: usize| (FAT32_DATA + (c - 2) * 512) / 512;
        let mut got_sorted = got.clone();
        got_sorted.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            got_sorted,
            [
                ("\\README.TXT".to_string(), at(cl(6), 1, false)),
                ("\\photo.jpg.lnk".to_string(), at(cl(7), 1, false)),
            ]
        );
        // Only what pick() wants.
        let (_, got) = locate_with(img, &|e| e.path.ends_with(".lnk"));
        assert_eq!(got, [("\\photo.jpg.lnk".to_string(), at(cl(7), 1, false))]);

        // exFAT: cluster c at block 32 + c - 2; NoFatChain files too; deleted gone.exe never.
        let (f, got) = locate_with(exfat_image(), &|_| true);
        assert_eq!(f, run(exfat_image()));
        for (path, c) in [
            ("\\hello.txt", 6),
            ("\\after.lnk", 9),
            ("\\dir\\run.ps1", 7),
        ] {
            assert!(
                got.contains(&(path.to_string(), at(32 + c - 2, 1, false))),
                "{path}: {got:?}"
            );
        }
        assert!(got.iter().all(|(p, _)| !p.contains("gone")));

        // NTFS: invoice.pdf.exe's first run is at LCN 220; doc.txt and desktop.ini are
        // resident, so their data is their 1 KiB MFT record; orphan.txt has no $DATA.
        let (f, got) = locate_with(ntfs_image(), &|_| true);
        assert_eq!(f, run(ntfs_image()));
        let find_at = |p: &str| got.iter().find(|(x, _)| x == p).map(|x| x.1);
        assert_eq!(
            find_at("\\folder\\invoice.pdf.exe"),
            Some(at(220, 1, false))
        );
        assert_eq!(
            find_at("\\folder\\doc.txt"),
            Some(at(nt_rec_off(31) / 512, 2, true))
        );
        assert_eq!(
            find_at("\\desktop.ini"),
            Some(at(nt_rec_off(32) / 512, 2, true))
        );
        assert_eq!(find_at("\\<orphaned>\\orphan.txt"), None);
    }
}
