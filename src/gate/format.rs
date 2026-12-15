//! Format a held USB disk: one MBR partition with a fresh FAT32 file system, then proof that the
//! device really holds what was written.
//!
//! Pure logic over [`BlockWriter`]: the elevated helper hands it an `msc::Writer`, the tests an
//! in-memory disk. Layout, in device blocks (a FAT sector is one device block, 512 or 4096):
//!
//! - LBA 0: MBR with the boot code zeroed, disk signature [`Plan::serial`] and one primary
//!   partition of type 0x0C (FAT32 LBA) from 1 MiB to the end of the device.
//! - The partition: 32 reserved sectors (boot sector at 0, FSInfo at 1, their backups at 6 and
//!   7), two FATs, then the clusters. The root directory is cluster 2 and holds only the volume
//!   label. Cluster size from Microsoft's FAT32 table (fatgen103) by volume size, never less than
//!   a sector; at least 65525 clusters or it is not FAT32.
//!
//! Writes, in order: the whole device zeroed (only with [`Plan::wipe`]); 64 probe blocks with
//! contents unique to their address spread over the data area; the first and the last MiB
//! zeroed (stale MBR/GPT, backup GPT); the reserved sectors, both FATs and the root cluster,
//! zeros except for their structures; the MBR last, so an interrupted run leaves no partition
//! table pointing at a half-made volume; then a cache flush.
//!
//! Verification: every block written is read back and compared (the wipe by sample: 64 evenly
//! spaced 64 KiB blocks, the first and last MiB being re-read anyway). Zeros read back as zeros
//! from anywhere, so it is the probes that catch a device answering from the wrong place (a
//! fake-capacity stick that wraps its addresses, for one): a probe reads back right only from its
//! own block. The probes are then zeroed again and re-checked. Last, `diskfs::scan` must find
//! exactly the volume that was made and nothing in it, and READ CAPACITY must say what it said
//! before.

#![forbid(unsafe_code)]

use super::diskfs::{self, Blocks, Found};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

/// A disk that can be written. Blocks are the device's logical blocks.
pub trait BlockWriter: Blocks {
    /// Writes whole blocks from `lba` (`format` sends at most 1 MiB per call).
    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), String>;
    /// Makes everything written so far durable (SYNCHRONIZE CACHE).
    fn sync(&mut self) -> Result<(), String>;
    /// Asks the device for its size again (READ CAPACITY): (blocks, block size). `None` when it
    /// cannot be asked.
    fn capacity(&mut self) -> Option<(u64, u32)> {
        None
    }
}

/// What to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Volume label: up to 11 of A-Z, 0-9, space, `_` and `-`; empty for none (see
    /// [`check_label`]).
    pub label: String,
    /// Volume serial number, also used as the MBR disk signature.
    pub serial: u32,
    /// Zero the whole device first.
    pub wipe: bool,
}

/// What was done and what the checks found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub bytes_written: u64,
    /// First block of the partition, in device blocks.
    pub partition_start: u64,
    /// Length of the partition, in device blocks.
    pub partition_sectors: u64,
    /// Bytes per cluster.
    pub cluster_size: u32,
    /// Every check after the writes passed. `false`: the device does not reliably hold the new
    /// file system (the notes say what differed).
    pub verified: bool,
    pub notes: Vec<String>,
}

/// Where everything goes, in device blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub block_size: u32,
    pub total_blocks: u64,
    pub partition_start: u64,
    pub partition_sectors: u64,
    pub sectors_per_cluster: u32,
    /// Sectors per FAT.
    pub fat_sectors: u32,
    /// Data clusters, numbered 2 ..= clusters + 1.
    pub clusters: u32,
}

const MIB: u64 = 1 << 20;
const RESERVED: u64 = 32;
const NUM_FATS: u64 = 2;
const FSINFO: u64 = 1;
const BACKUP_BOOT: u64 = 6;
const ROOT_CLUSTER: u32 = 2;
const MEDIA: u8 = 0xF8;
const MIN_CLUSTERS: u64 = 65_525;
const MAX_CLUSTERS: u64 = 0x0FFF_FFF5;
/// Most bytes per `BlockWriter::write`.
const WRITE_CHUNK: u64 = MIB;
const PROBES: u64 = 64;
const SAMPLES: u64 = 64;
const SAMPLE_BYTES: u64 = 64 * 1024;
/// Differing blocks described one by one in the notes; the rest are counted.
const MAX_DIFF_NOTES: u64 = 16;
/// Failed reads after which verification gives up.
const MAX_READ_ERRORS: u32 = 16;
/// `int 18h` (no bootable system here: the BIOS tries the next device), then halt for good.
const BOOT_STUB: [u8; 5] = [0xCD, 0x18, 0xF4, 0xEB, 0xFD];

impl Layout {
    pub fn cluster_size(&self) -> u32 {
        self.sectors_per_cluster * self.block_size
    }
    /// First sector of FAT `i` (0 or 1).
    pub fn fat_start(&self, i: u64) -> u64 {
        self.partition_start + RESERVED + i * u64::from(self.fat_sectors)
    }
    /// First sector of cluster 2 (the root directory).
    pub fn data_start(&self) -> u64 {
        self.fat_start(NUM_FATS)
    }
    /// The first sector after the root directory's cluster.
    fn root_end(&self) -> u64 {
        self.data_start() + u64::from(self.sectors_per_cluster)
    }
    /// The first sector of the last MiB (never inside the structures).
    fn tail_start(&self) -> u64 {
        let mib = MIB / u64::from(self.block_size);
        self.total_blocks.saturating_sub(mib).max(self.root_end())
    }
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} bytes")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Microsoft's FAT32 cluster size for a volume of `bytes` (fatgen103, DskTableFAT32, sizes in
/// 512-byte sectors). `None` up to 32.5 MB, where FAT32 is not used.
fn table_cluster_bytes(bytes: u64) -> Option<u32> {
    let s = bytes / 512;
    let spc = if s <= 66_600 {
        return None;
    } else if s <= 532_480 {
        1
    } else if s <= 16_777_216 {
        8
    } else if s <= 33_554_432 {
        16
    } else if s <= 67_108_864 {
        32
    } else {
        64
    };
    Some(spc * 512)
}

/// Plans the partition and FAT32 volume for a device, or says why it cannot be formatted.
pub fn layout(blocks: u64, block_size: u32) -> Result<Layout, String> {
    if block_size != 512 && block_size != 4096 {
        return Err(format!(
            "block size {block_size}: only 512- and 4096-byte blocks can be formatted"
        ));
    }
    let bs = u64::from(block_size);
    let size = human(blocks.saturating_mul(bs));
    if blocks > 1 << 32 {
        return Err(if block_size == 512 {
            format!(
                "the device is too large for MBR and FAT32 ({blocks} blocks, {size}): they reach at most 2 TiB of 512-byte blocks"
            )
        } else {
            format!(
                "the device is too large for an MBR partition table ({blocks} blocks, {size}): it reaches at most 2^32 blocks"
            )
        });
    }
    let too_small = |why: String| format!("the device is too small for FAT32 ({size}): {why}");
    let start = MIB / bs;
    let sectors = blocks.saturating_sub(start);
    let cluster = table_cluster_bytes(sectors * bs).ok_or_else(|| {
        too_small("FAT32 starts at 32.5 MB, plus 1 MiB in front of the partition".into())
    })?;
    let spc = u64::from((cluster / block_size).max(1));
    let avail = sectors - RESERVED; // sectors > 66600 * 512 / bs > RESERVED
    // Sectors one FAT needs to hold an entry for every cluster left over when the FATs are
    // `fat` sectors each (never more as `fat` grows); the smallest `fat` that suffices is used.
    let need = |fat: u64| -> Option<u64> {
        let data = avail.checked_sub(NUM_FATS * fat)?;
        Some(((data / spc + 2) * 4).div_ceil(bs))
    };
    let mut fat = need(0).unwrap_or(1).max(1);
    while fat > 1 && need(fat - 1).is_some_and(|n| n < fat) {
        fat -= 1;
    }
    let clusters = avail
        .checked_sub(NUM_FATS * fat)
        .map(|d| d / spc)
        .unwrap_or(0);
    let cbytes = spc * bs;
    if clusters < MIN_CLUSTERS {
        return Err(too_small(format!(
            "it holds {clusters} clusters of {cbytes} bytes and FAT32 needs at least {MIN_CLUSTERS}"
        )));
    }
    if clusters > MAX_CLUSTERS {
        return Err(format!(
            "the device is too large for FAT32 ({size}): {clusters} clusters of {cbytes} bytes, and FAT32 addresses at most {MAX_CLUSTERS}"
        ));
    }
    Ok(Layout {
        block_size,
        total_blocks: blocks,
        partition_start: start,
        partition_sectors: sectors,
        sectors_per_cluster: spc as u32,
        fat_sectors: fat as u32,
        clusters: clusters as u32,
    })
}

/// Checks a volume label and returns it as it will be written (trailing spaces dropped): up to
/// 11 characters of A-Z, 0-9, space, `_` and `-`, not starting with a space.
pub fn check_label(label: &str) -> Result<String, String> {
    let l = label.trim_end_matches(' ');
    if let Some(c) = l
        .chars()
        .find(|&c| !(c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, ' ' | '_' | '-')))
    {
        return Err(format!(
            "the label cannot contain {c:?}: use A-Z, 0-9, space, _ and -"
        ));
    }
    if l.len() > 11 {
        return Err(format!("the label {l:?} is longer than 11 characters"));
    }
    if l.starts_with(' ') {
        return Err("the label cannot start with a space".into());
    }
    Ok(l.to_string())
}

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

/// MBR cylinder/head/sector for an LBA at 255 heads and 63 sectors per track; the "use the LBA"
/// maximum (1023/254/63) past what CHS can address.
fn chs(lba: u64) -> [u8; 3] {
    const H: u64 = 255;
    const S: u64 = 63;
    if lba >= 1024 * H * S {
        return [0xFE, 0xFF, 0xFF];
    }
    let c = lba / (H * S);
    let h = (lba / S) % H;
    let s = lba % S + 1;
    [h as u8, s as u8 | ((c >> 2) as u8 & 0xC0), c as u8]
}

/// An 11-byte directory/BPB name: the label padded with spaces.
fn name11(label: &str) -> [u8; 11] {
    let mut n = [b' '; 11];
    n[..label.len()].copy_from_slice(label.as_bytes());
    n
}

fn mbr_sector(l: &Layout, serial: u32) -> Vec<u8> {
    let mut s = vec![0u8; l.block_size as usize];
    put32(&mut s, 440, serial);
    let e = 446;
    s[e] = 0x00; // not active: nothing here boots
    s[e + 1..e + 4].copy_from_slice(&chs(l.partition_start));
    s[e + 4] = 0x0C;
    s[e + 5..e + 8].copy_from_slice(&chs(l.partition_start + l.partition_sectors - 1));
    put32(&mut s, e + 8, l.partition_start as u32);
    put32(&mut s, e + 12, l.partition_sectors as u32);
    s[510] = 0x55;
    s[511] = 0xAA;
    s
}

fn boot_sector(l: &Layout, label: &str, serial: u32) -> Vec<u8> {
    let mut b = vec![0u8; l.block_size as usize];
    b[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]); // jump over the BPB to offset 90
    b[3..11].copy_from_slice(b"MSWIN4.1");
    put16(&mut b, 11, l.block_size as u16);
    b[13] = l.sectors_per_cluster as u8;
    put16(&mut b, 14, RESERVED as u16);
    b[16] = NUM_FATS as u8;
    // 17: root entries 0, 19: 16-bit total 0 (FAT32)
    b[21] = MEDIA;
    // 22: 16-bit FAT size 0 (FAT32)
    put16(&mut b, 24, 63); // sectors per track
    put16(&mut b, 26, 255); // heads
    put32(&mut b, 28, l.partition_start as u32); // hidden sectors
    put32(&mut b, 32, l.partition_sectors as u32);
    put32(&mut b, 36, l.fat_sectors);
    // 40: flags 0 (both FATs mirrored), 42: version 0.0
    put32(&mut b, 44, ROOT_CLUSTER);
    put16(&mut b, 48, FSINFO as u16);
    put16(&mut b, 50, BACKUP_BOOT as u16);
    // 52..64 reserved
    b[64] = 0x80; // drive number
    b[66] = 0x29; // extended boot signature: serial, label and type follow
    put32(&mut b, 67, serial);
    let shown = if label.is_empty() { "NO NAME" } else { label };
    b[71..82].copy_from_slice(&name11(shown));
    b[82..90].copy_from_slice(b"FAT32   ");
    b[90..90 + BOOT_STUB.len()].copy_from_slice(&BOOT_STUB);
    b[510] = 0x55;
    b[511] = 0xAA;
    b
}

fn fsinfo_sector(l: &Layout) -> Vec<u8> {
    let mut s = vec![0u8; l.block_size as usize];
    put32(&mut s, 0, 0x4161_5252);
    put32(&mut s, 484, 0x6141_7272);
    put32(&mut s, 488, l.clusters - 1); // every cluster free but the root directory's
    put32(&mut s, 492, ROOT_CLUSTER + 1); // where to look for a free cluster
    put32(&mut s, 508, 0xAA55_0000);
    s
}

fn fat_sector(l: &Layout) -> Vec<u8> {
    let mut s = vec![0u8; l.block_size as usize];
    put32(&mut s, 0, 0x0FFF_FF00 | u32::from(MEDIA));
    put32(&mut s, 4, 0x0FFF_FFFF); // end of chain; clean-shutdown and no-error bits set
    put32(&mut s, 8, 0x0FFF_FFFF); // cluster 2, the root directory: one cluster
    s
}

fn root_sector(l: &Layout, label: &str) -> Vec<u8> {
    let mut s = vec![0u8; l.block_size as usize];
    s[0..11].copy_from_slice(&name11(label));
    s[11] = 0x08; // volume label
    s
}

/// One probe block: a marker, its own address and the serial, then bytes derived from them.
fn probe_block(lba: u64, serial: u32, bs: usize) -> Vec<u8> {
    let mut b = vec![0u8; bs];
    b[0..16].copy_from_slice(b"notsobadUSB prob");
    b[16..24].copy_from_slice(&lba.to_le_bytes());
    put32(&mut b, 24, serial);
    let mut x = lba ^ (u64::from(serial) << 32) ^ 0x9E37_79B9_7F4A_7C15;
    for c in b[28..].chunks_mut(8) {
        // splitmix64
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        c.copy_from_slice(&z.to_le_bytes()[..c.len()]);
    }
    b
}

/// Probe addresses: evenly spread from the end of the root directory to the last MiB.
fn probe_lbas(l: &Layout) -> Vec<u64> {
    let (lo, hi) = (l.root_end(), l.tail_start());
    let n = PROBES.min(hi.saturating_sub(lo));
    match n {
        0 => Vec::new(),
        1 => vec![lo],
        n => (0..n).map(|i| lo + i * (hi - 1 - lo) / (n - 1)).collect(),
    }
}

/// The wipe sample: 64 evenly spaced 64 KiB runs (block start, block count).
fn sample_runs(total: u64, bs: u64) -> Vec<(u64, u64)> {
    let len = (SAMPLE_BYTES / bs).min(total);
    let span = total - len;
    (0..SAMPLES)
        .map(|i| (i * span / (SAMPLES - 1), len))
        .collect()
}

/// `n` blocks from `at`: zeros, with the blocks in `over` in their places.
fn contents(at: u64, n: u64, bs: u64, over: &BTreeMap<u64, Vec<u8>>) -> Vec<u8> {
    let mut v = vec![0u8; (n * bs) as usize];
    for (&lba, s) in over.range(at..at + n) {
        let o = ((lba - at) * bs) as usize;
        v[o..o + bs as usize].copy_from_slice(s);
    }
    v
}

/// Progress for one phase, at most once per percent.
struct Ticker {
    what: &'static str,
    total: u64,
    done: u64,
    last: Option<u64>,
}

impl Ticker {
    fn new(what: &'static str, total: u64, progress: &mut dyn FnMut(&str)) -> Ticker {
        let mut t = Ticker {
            what,
            total,
            done: 0,
            last: None,
        };
        t.add(0, progress);
        t
    }

    fn add(&mut self, bytes: u64, progress: &mut dyn FnMut(&str)) {
        self.done += bytes;
        let pct = if self.total == 0 {
            100
        } else {
            (u128::from(self.done) * 100 / u128::from(self.total)).min(100) as u64
        };
        if self.last.is_none_or(|l| pct > l) {
            self.last = Some(pct);
            progress(&format!(
                "{}: {pct}% ({} of {})",
                self.what,
                human(self.done),
                human(self.total)
            ));
        }
    }
}

/// Why a write phase ended early.
enum Halt {
    Stopped,
    Failed(String),
}

struct Run<'a> {
    dev: &'a mut dyn BlockWriter,
    stop: &'a AtomicBool,
    progress: &'a mut dyn FnMut(&str),
    bs: u64,
    written: u64,
}

impl Run<'_> {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), String> {
        self.dev
            .write(lba, data)
            .map_err(|e| format!("writing at LBA {lba} failed: {e}"))?;
        self.written += data.len() as u64;
        Ok(())
    }

    /// Writes `n` blocks from `at` (zeros, with `over` in place) in chunks of at most 1 MiB,
    /// checking `stop` before each.
    fn write_run(
        &mut self,
        at: u64,
        n: u64,
        over: &BTreeMap<u64, Vec<u8>>,
        t: &mut Ticker,
    ) -> Result<(), Halt> {
        let per = WRITE_CHUNK / self.bs;
        let mut lba = at;
        while lba < at + n {
            if self.stopped() {
                return Err(Halt::Stopped);
            }
            let k = per.min(at + n - lba);
            let data = contents(lba, k, self.bs, over);
            self.write(lba, &data).map_err(Halt::Failed)?;
            t.add(k * self.bs, &mut *self.progress);
            lba += k;
        }
        Ok(())
    }
}

/// Read-back findings.
struct Check {
    ok: bool,
    notes: Vec<String>,
    blocks_read: u64,
    bad_blocks: u64,
    read_errors: u32,
    halted: bool,
}

impl Check {
    fn fail(&mut self, note: String) {
        self.ok = false;
        self.notes.push(note);
    }

    /// Reads `n` blocks from `at` and compares them with zeros and `expect`, in reads the size
    /// diskfs uses.
    #[allow(clippy::too_many_arguments)]
    fn compare(
        &mut self,
        run: &mut Run,
        l: &Layout,
        expect: &BTreeMap<u64, Vec<u8>>,
        probes: &BTreeMap<u64, Vec<u8>>,
        at: u64,
        n: u64,
        t: &mut Ticker,
    ) {
        let bs = run.bs;
        let per = (diskfs::READ_CHUNK_BYTES / bs).max(1);
        let mut lba = at;
        while lba < at + n && !self.halted {
            if run.stopped() {
                self.halted = true;
                self.fail("verification was stopped before it finished".into());
                return;
            }
            let k = per.min(at + n - lba);
            let want = contents(lba, k, bs, expect);
            match run.dev.read(lba, k as u32) {
                Ok(got) if got.len() >= want.len() && got[..want.len()] == want[..] => {}
                Ok(got) => {
                    for i in 0..k {
                        let r = (i * bs) as usize..((i + 1) * bs) as usize;
                        let g = got.get(r.clone());
                        if g != Some(&want[r.clone()]) {
                            self.differs(lba + i, &want[r], g, l, probes);
                        }
                    }
                }
                Err(e) => {
                    self.read_errors += 1;
                    let what = region(l, lba, probes);
                    self.fail(format!("LBA {lba} ({what}): read failed: {e}"));
                    if self.read_errors >= MAX_READ_ERRORS {
                        self.halted = true;
                        self.fail(format!(
                            "verification gave up after {MAX_READ_ERRORS} failed reads"
                        ));
                    }
                }
            }
            self.blocks_read += k;
            t.add(k * bs, &mut *run.progress);
            lba += k;
        }
    }

    fn differs(
        &mut self,
        lba: u64,
        want: &[u8],
        got: Option<&[u8]>,
        l: &Layout,
        probes: &BTreeMap<u64, Vec<u8>>,
    ) {
        self.ok = false;
        self.bad_blocks += 1;
        if self.bad_blocks > MAX_DIFF_NOTES {
            return;
        }
        let what = region(l, lba, probes);
        let how = match got {
            None => "the read came back short".to_string(),
            Some(g) => {
                let i = want.iter().zip(g).position(|(a, b)| a != b).unwrap_or(0);
                if g.iter().all(|&b| b == 0) {
                    "reads back as zeros, not what was written".to_string()
                } else if want.iter().all(|&b| b == 0) {
                    format!(
                        "should read as zeros but holds other data (byte {i} is 0x{:02X})",
                        g[i]
                    )
                } else {
                    format!(
                        "reads back different data (byte {i}: wrote 0x{:02X}, read 0x{:02X})",
                        want[i], g[i]
                    )
                }
            }
        };
        self.notes.push(format!("LBA {lba} ({what}): {how}"));
    }
}

/// What a block is, for the notes.
fn region(l: &Layout, lba: u64, probes: &BTreeMap<u64, Vec<u8>>) -> &'static str {
    let ps = l.partition_start;
    if lba == 0 {
        "MBR"
    } else if lba < ps {
        "first MiB"
    } else if lba == ps {
        "boot sector"
    } else if lba == ps + FSINFO {
        "FSInfo"
    } else if lba == ps + BACKUP_BOOT {
        "backup boot sector"
    } else if lba == ps + BACKUP_BOOT + FSINFO {
        "backup FSInfo"
    } else if lba < l.fat_start(0) {
        "reserved sectors"
    } else if lba < l.fat_start(1) {
        "FAT 1"
    } else if lba < l.data_start() {
        "FAT 2"
    } else if lba < l.root_end() {
        "root directory"
    } else if probes.contains_key(&lba) {
        "probe block"
    } else if lba >= l.tail_start() {
        "last MiB"
    } else {
        "data area"
    }
}

/// `diskfs::scan` must see exactly the new volume: one MBR partition with FAT32, the label, the
/// size, no entries, nothing incomplete.
fn check_fs(dev: &mut dyn Blocks, l: &Layout, label: &str, c: &mut Check) {
    let limits = diskfs::Limits {
        max_entries: 64,
        max_depth: 4,
        max_read_bytes: 16 << 20,
    };
    let mut vols = Vec::new();
    let mut entries = Vec::new();
    let mut gaps = Vec::new();
    let mut notes = Vec::new();
    // What is read back comes from the device: diskfs treats it as hostile and never panics,
    // and a panic would only fail this check.
    let scanned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        diskfs::scan(dev, &limits, &mut |f| match f {
            Found::Volume(v) => vols.push(v),
            Found::Entry(e) => entries.push(e.path),
            Found::Incomplete(r) => gaps.push(r),
            Found::Note(n) => notes.push(n),
        })
    }));
    for n in notes {
        c.notes.push(format!("file system check: {n}"));
    }
    if scanned.is_err() {
        c.fail("file system check: the reader stopped on malformed data".into());
        return;
    }
    let before = c.notes.len();
    let mut bad = |m: String| c.fail(format!("file system check: {m}"));
    match vols.as_slice() {
        [v] => {
            if v.scheme != "MBR" {
                bad(format!("partition scheme {}, expected MBR", v.scheme));
            }
            if !v.part_type.starts_with("0x0C") {
                bad(format!("partition type {}, expected 0x0C", v.part_type));
            }
            if v.fs != "FAT32" {
                bad(format!("file system {}, expected FAT32", v.fs));
            }
            if (v.start_lba, v.sectors) != (l.partition_start, l.partition_sectors) {
                bad(format!(
                    "volume at LBA {} with {} blocks, expected LBA {} with {}",
                    v.start_lba, v.sectors, l.partition_start, l.partition_sectors
                ));
            }
            let want = (!label.is_empty()).then(|| label.to_string());
            if v.label != want {
                bad(format!("label {:?}, expected {want:?}", v.label));
            }
        }
        vs => bad(format!("{} volumes found, expected exactly one", vs.len())),
    }
    if let Some(first) = entries.first() {
        bad(format!(
            "{} entries found in a volume that should be empty (first: {first})",
            entries.len()
        ));
    }
    if !gaps.is_empty() {
        bad(format!("the listing was incomplete: {}", gaps.join(", ")));
    }
    if c.notes.len() == before {
        c.notes.push(format!(
            "file system check: one FAT32 volume{}, at LBA {}, {} blocks, empty",
            if label.is_empty() {
                String::new()
            } else {
                format!(" labelled {label}")
            },
            l.partition_start,
            l.partition_sectors
        ));
    }
}

/// Formats `dev` as described in the module docs. `Err` when it refuses (nothing written), and
/// when a write fails or `stop` is set part-way (the message says what state the device is left
/// in). Once everything is written it returns `Ok`, and [`Report::verified`] says whether the
/// device proved to hold it. `progress` gets a line per phase and at most one per percent.
pub fn format(
    dev: &mut dyn BlockWriter,
    plan: &Plan,
    stop: &AtomicBool,
    progress: &mut dyn FnMut(&str),
) -> Result<Report, String> {
    let label = check_label(&plan.label)?;
    let block_size = dev.block_size();
    let total = dev.blocks();
    let l = layout(total, block_size)?;
    if let Some(now) = dev.capacity() {
        if now != (total, block_size) {
            return Err(format!(
                "the device now reports {} blocks of {} bytes, not the {total} blocks of {block_size} bytes that were confirmed; nothing written",
                now.0, now.1
            ));
        }
    }
    if stop.load(Ordering::Acquire) {
        return Err("stopped before anything was written".into());
    }
    let bs = u64::from(block_size);
    let ps = l.partition_start;

    // What goes where.
    let boot = boot_sector(&l, &label, plan.serial);
    let fsinfo = fsinfo_sector(&l);
    let mut structures = BTreeMap::new();
    structures.insert(ps, boot.clone());
    structures.insert(ps + FSINFO, fsinfo.clone());
    structures.insert(ps + BACKUP_BOOT, boot);
    structures.insert(ps + BACKUP_BOOT + FSINFO, fsinfo);
    structures.insert(l.fat_start(0), fat_sector(&l));
    structures.insert(l.fat_start(1), fat_sector(&l));
    if !label.is_empty() {
        structures.insert(l.data_start(), root_sector(&l, &label));
    }
    let mbr = mbr_sector(&l, plan.serial);
    let probes: BTreeMap<u64, Vec<u8>> = probe_lbas(&l)
        .into_iter()
        .map(|p| (p, probe_block(p, plan.serial, bs as usize)))
        .collect();
    let tail = l.tail_start();
    let runs = [
        (0, ps),                 // the first MiB: old MBR, GPT header and table
        (tail, total - tail),    // the last MiB: the backup GPT
        (ps, l.root_end() - ps), // reserved sectors, both FATs, the root directory
    ];

    let mut run = Run {
        dev,
        stop,
        progress,
        bs,
        written: 0,
    };

    if plan.wipe {
        let mut t = Ticker::new("wiping the whole device", total * bs, &mut *run.progress);
        let zeros = vec![0u8; WRITE_CHUNK as usize];
        let per = WRITE_CHUNK / bs;
        let mut at = 0;
        while at < total {
            if run.stopped() {
                return Err(if at == 0 {
                    "stopped before anything was written".into()
                } else {
                    format!(
                        "stopped during the wipe after {} of {}: the device is now partially wiped (the start is zeros, the rest still holds old data) and has no usable partition table; format it again",
                        human(at * bs),
                        human(total * bs)
                    )
                });
            }
            let n = per.min(total - at);
            run.write(at, &zeros[..(n * bs) as usize])
                .map_err(|e| format!("the wipe failed: {e}; the device is now partially wiped"))?;
            at += n;
            t.add(n * bs, &mut *run.progress);
        }
    }

    let layout_bytes = (probes.len() as u64 + runs.iter().map(|r| r.1).sum::<u64>() + 1) * bs;
    let mut t = Ticker::new(
        "writing the partition table and FAT32",
        layout_bytes,
        &mut *run.progress,
    );
    let empty = BTreeMap::new();
    let mut wrote = || -> Result<(), Halt> {
        for (&p, b) in &probes {
            if run.stopped() {
                return Err(Halt::Stopped);
            }
            run.write(p, b).map_err(Halt::Failed)?;
            t.add(bs, &mut *run.progress);
        }
        run.write_run(runs[0].0, runs[0].1, &empty, &mut t)?;
        run.write_run(runs[1].0, runs[1].1, &empty, &mut t)?;
        run.write_run(runs[2].0, runs[2].1, &structures, &mut t)?;
        if run.stopped() {
            return Err(Halt::Stopped);
        }
        run.write(0, &mbr).map_err(Halt::Failed)?;
        t.add(bs, &mut *run.progress);
        Ok(())
    };
    if let Err(h) = wrote() {
        if run.written == 0 && matches!(h, Halt::Stopped) {
            return Err("stopped before anything was written".into());
        }
        let state = if plan.wipe {
            "the device was wiped and the new file system is not complete"
        } else {
            "the device's old contents are damaged and the new file system is not complete"
        };
        return Err(match h {
            Halt::Stopped => format!(
                "stopped part-way through the format: {state}, and no partition table points at it; format it again"
            ),
            Halt::Failed(e) => format!("{e}; {state}"),
        });
    }

    let mut c = Check {
        ok: true,
        notes: vec![format!(
            "FAT32: partition at LBA {ps}, {} blocks; {} clusters of {} bytes; 2 FATs of {} sectors",
            l.partition_sectors,
            l.clusters,
            l.cluster_size(),
            l.fat_sectors
        )],
        blocks_read: 0,
        bad_blocks: 0,
        read_errors: 0,
        halted: false,
    };
    (run.progress)("flushing the device's cache");
    if let Err(e) = run.dev.sync() {
        c.fail(format!(
            "flushing the device's cache failed ({e}): what was written may not be on the medium"
        ));
    }

    // Read back everything written: structures, zeros and probes in place.
    let mut expect = structures.clone();
    expect.insert(0, mbr);
    expect.extend(probes.iter().map(|(&p, b)| (p, b.clone())));
    let samples = if plan.wipe {
        sample_runs(total, bs)
    } else {
        Vec::new()
    };
    let verify_bytes = (runs.iter().map(|r| r.1).sum::<u64>()
        + probes.len() as u64 * 2
        + samples.iter().map(|r| r.1).sum::<u64>())
        * bs;
    let mut t = Ticker::new("verifying", verify_bytes, &mut *run.progress);
    for &(at, n) in &runs {
        c.compare(&mut run, &l, &expect, &probes, at, n, &mut t);
    }
    let bad_before_probes = c.bad_blocks + u64::from(c.read_errors);
    for &p in probes.keys() {
        c.compare(&mut run, &l, &expect, &probes, p, 1, &mut t);
    }
    let probes_bad = c.bad_blocks + u64::from(c.read_errors) - bad_before_probes;
    for &(at, n) in &samples {
        c.compare(&mut run, &l, &expect, &probes, at, n, &mut t);
    }

    // Zero the probes again and check that too.
    let mut scrub_failed = false;
    let zero = vec![0u8; bs as usize];
    for &p in probes.keys() {
        if run.write(p, &zero).is_err() {
            scrub_failed = true;
        }
    }
    if scrub_failed {
        c.fail("zeroing the probe blocks again failed".into());
    }
    if let Err(e) = run.dev.sync() {
        c.fail(format!(
            "flushing the device's cache after zeroing the probes failed ({e})"
        ));
    }
    for &p in probes.keys() {
        c.compare(&mut run, &l, &structures, &probes, p, 1, &mut t);
    }

    let read = c.blocks_read * bs;
    if c.bad_blocks > MAX_DIFF_NOTES {
        let n = c.bad_blocks;
        c.notes.push(format!(
            "... {} more blocks read back wrong ({n} in all)",
            n - MAX_DIFF_NOTES
        ));
    }
    c.notes.push(format!(
        "read back {} written{}: {} blocks differed, {} reads failed",
        human(read),
        if plan.wipe {
            " (the wipe by a 64-block sample)"
        } else {
            ""
        },
        c.bad_blocks,
        c.read_errors
    ));
    if probes_bad > 0 {
        c.notes.push(format!(
            "{probes_bad} of {} probe blocks did not read back from their own address: the device stores data somewhere other than where it says (fake capacity?) or not at all",
            probes.len()
        ));
    }

    (run.progress)("checking the new file system");
    check_fs(&mut *run.dev, &l, &label, &mut c);

    match run.dev.capacity() {
        Some(now) if now != (total, block_size) => c.fail(format!(
            "READ CAPACITY now reports {} blocks of {} bytes; the format was made for {total} blocks of {block_size} bytes",
            now.0, now.1
        )),
        Some(_) => c.notes.push("READ CAPACITY reports the same size as before".into()),
        None => {}
    }

    Ok(Report {
        bytes_written: run.written,
        partition_start: ps,
        partition_sectors: l.partition_sectors,
        cluster_size: l.cluster_size(),
        verified: c.ok,
        notes: c.notes,
    })
}
