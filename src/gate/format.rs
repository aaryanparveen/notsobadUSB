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
//! Writes, in order: the whole device zeroed (only with [`Plan::wipe`]); probe blocks, with
//! contents unique to their address, in the data area (64 spread evenly, plus one at every
//! power-of-two distance from the first, see `probe_lbas`); the first and the last MiB zeroed
//! (stale MBR/GPT, backup GPT); the reserved sectors, both FATs and the root cluster, zeros
//! except for their structures; the MBR last, so an interrupted run leaves no partition table
//! pointing at a half-made volume; then a cache flush.
//!
//! Verification: every block written is read back and compared (the wipe by sample: 64 evenly
//! spaced 64 KiB blocks, the first and last MiB being re-read anyway). Zeros read back as zeros
//! from anywhere, so it is the probes that catch a device answering from the wrong place: a
//! probe reads back right only from its own block, unless the device also stored it in the wrong
//! place, which the power-of-two probes make collide (a fake-capacity stick that ignores high
//! address bits writes them all onto the first). The probes are then zeroed again and
//! re-checked. Last, `diskfs::scan` must find exactly the volume that was made and nothing in
//! it, and READ CAPACITY must say what it said before.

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

/// Probe addresses, in the data area between the root directory and the last MiB, ascending
/// (the order they are written in): 64 spread evenly, which catch blocks the device does not
/// really have, and one at every power-of-two distance from the first (1 MiB and up), which a
/// device ignoring high address bits writes onto the first one.
fn probe_lbas(l: &Layout) -> Vec<u64> {
    let (lo, hi) = (l.root_end(), l.tail_start());
    let n = PROBES.min(hi.saturating_sub(lo));
    let mut v: Vec<u64> = match n {
        0 => return Vec::new(),
        1 => vec![lo],
        n => (0..n).map(|i| lo + i * (hi - 1 - lo) / (n - 1)).collect(),
    };
    let mut d = MIB / u64::from(l.block_size);
    while lo + d < hi {
        v.push(lo + d);
        d *= 2;
    }
    v.sort_unstable();
    v.dedup();
    v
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
        now_unix: None,
    };
    let mut vols = Vec::new();
    let mut entries = Vec::new();
    let mut gaps = Vec::new();
    let mut notes = Vec::new();
    // What is read back comes from the device: diskfs treats it as hostile and never panics,
    // and a panic would only fail this check.
    let scanned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        diskfs::scan(dev, &limits, &mut |f| {
            match f {
            Found::Volume(v) => vols.push(v),
            Found::Entry(e) => entries.push(e.path),
            Found::Incomplete(r) => gaps.push(r),
            Found::Note(n) => notes.push(n),
            // Data left outside the new volume (no wipe): said, not a failed check.
            Found::Gap(g) if g.nonzero => notes.push(format!(
                "old data remains outside the new volume: {} block(s) at LBA {} ({}); Wipe clears it",
                g.sectors, g.start_lba, g.kind
            )),
            Found::Gap(_) => {}
        }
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
    // Until the first MiB is zeroed the old partition table still stands.
    let mut cleared = false;
    let mut wrote = || -> Result<(), Halt> {
        for (&p, b) in &probes {
            if run.stopped() {
                return Err(Halt::Stopped);
            }
            run.write(p, b).map_err(Halt::Failed)?;
            t.add(bs, &mut *run.progress);
        }
        cleared = true;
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
        let state = if run.written == 0 {
            "nothing was written".to_string()
        } else if plan.wipe {
            "the device was wiped, the new file system is not complete and no partition table points at it; format it again".to_string()
        } else if !cleared {
            format!(
                "the old partition table and file system are still there, but {} of their blocks were overwritten with test data",
                human(run.written)
            )
        } else {
            "the old partition table is gone, the new file system is not complete and no partition table points at it; format it again".to_string()
        };
        return Err(match h {
            Halt::Stopped if run.written == 0 => "stopped before anything was written".into(),
            Halt::Stopped => format!("stopped part-way through the format: {state}"),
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

    // Zero the probes again and check that too; after a stop, write nothing more.
    let stopped = run.stopped();
    if stopped {
        c.fail(format!(
            "stopped before the checks finished; the {} probe blocks (test data in free clusters, which the file system does not see) were not zeroed again",
            probes.len()
        ));
    } else {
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

    if !stopped && !run.stopped() {
        (run.progress)("checking the new file system");
        check_fs(&mut *run.dev, &l, &label, &mut c);
        match run.dev.capacity() {
            Some(now) if now != (total, block_size) => c.fail(format!(
                "READ CAPACITY now reports {} blocks of {} bytes; the format was made for {total} blocks of {block_size} bytes",
                now.0, now.1
            )),
            Some(_) => c
                .notes
                .push("READ CAPACITY reports the same size as before".into()),
            None => {}
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    const G: u64 = 1 << 30;
    static ZERO: [u8; 4096] = [0; 4096];

    /// What a never-written block holds on a used device: old data, never all zeros.
    fn old_block(lba: u64, bs: usize) -> Vec<u8> {
        (0..bs)
            .map(|i| ((lba as u8).wrapping_mul(37) ^ (i as u8) ^ 0xA5) | 1)
            .collect()
    }

    /// A sparse in-memory disk, with the faults the verification has to catch.
    #[derive(Default)]
    struct Mem {
        bs: u32,
        blocks: u64,
        /// Written blocks; `None` is a written block of zeros.
        data: HashMap<u64, Option<Vec<u8>>>,
        /// Never-written blocks hold old data (else zeros).
        old: bool,
        /// Writes are acknowledged and dropped.
        ignore_writes: bool,
        /// Reads of these blocks return old data, whatever was written.
        stale: HashSet<u64>,
        /// The real number of blocks: every address wraps around it, for reads and writes.
        real: Option<u64>,
        /// Reads at or past `.0` come from `.0` blocks lower; writes go where they should.
        read_shift: Option<u64>,
        /// A write touching this block fails.
        fail_at: Option<u64>,
        fail_sync: bool,
        /// READ CAPACITY before anything is written / after (default: the real size).
        cap_before: Option<Option<(u64, u32)>>,
        cap_after: Option<Option<(u64, u32)>>,
        writes: u64,
    }

    impl Mem {
        fn new(blocks: u64, bs: u32) -> Mem {
            Mem {
                bs,
                blocks,
                ..Default::default()
            }
        }

        fn used(blocks: u64, bs: u32) -> Mem {
            Mem {
                old: true,
                ..Mem::new(blocks, bs)
            }
        }

        fn addr(&self, lba: u64) -> u64 {
            self.real.map_or(lba, |r| lba % r)
        }

        fn block(&self, lba: u64) -> Vec<u8> {
            let bs = self.bs as usize;
            if self.stale.contains(&lba) {
                return old_block(lba, bs);
            }
            let src = match self.read_shift {
                Some(s) if lba >= s => lba - s,
                _ => lba,
            };
            let a = self.addr(src);
            match self.data.get(&a) {
                Some(Some(b)) => b.clone(),
                Some(None) => vec![0; bs],
                None if self.old => old_block(a, bs),
                None => vec![0; bs],
            }
        }

        fn zero(&self, from: u64, to: u64) -> bool {
            (from..to).all(|b| self.block(b) == ZERO[..self.bs as usize])
        }
    }

    impl Blocks for Mem {
        fn block_size(&self) -> u32 {
            self.bs
        }
        fn blocks(&self) -> u64 {
            self.blocks
        }
        fn read(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String> {
            let max = (diskfs::READ_CHUNK_BYTES / u64::from(self.bs)).max(1);
            assert!(
                count >= 1 && u64::from(count) <= max,
                "read of {count} blocks"
            );
            if lba + u64::from(count) > self.blocks {
                return Err("read past the end".into());
            }
            let mut v = Vec::with_capacity(count as usize * self.bs as usize);
            for k in 0..u64::from(count) {
                v.extend(self.block(lba + k));
            }
            Ok(v)
        }
    }

    impl BlockWriter for Mem {
        fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), String> {
            let bs = self.bs as usize;
            assert!(!data.is_empty() && data.len() % bs == 0 && data.len() as u64 <= MIB);
            let n = (data.len() / bs) as u64;
            if lba + n > self.blocks {
                return Err("write past the end".into());
            }
            if self.fail_at.is_some_and(|f| (lba..lba + n).contains(&f)) {
                return Err("medium error".into());
            }
            self.writes += 1;
            if self.ignore_writes {
                return Ok(());
            }
            for (k, b) in data.chunks(bs).enumerate() {
                let a = self.addr(lba + k as u64);
                if b == &ZERO[..bs] {
                    if self.old {
                        self.data.insert(a, None);
                    } else {
                        self.data.remove(&a);
                    }
                } else {
                    self.data.insert(a, Some(b.to_vec()));
                }
            }
            Ok(())
        }
        fn sync(&mut self) -> Result<(), String> {
            if self.fail_sync {
                Err("medium error".into())
            } else {
                Ok(())
            }
        }
        fn capacity(&mut self) -> Option<(u64, u32)> {
            let real = Some((self.blocks, self.bs));
            if self.writes == 0 {
                self.cap_before.unwrap_or(real)
            } else {
                self.cap_after.unwrap_or(real)
            }
        }
    }

    fn plan(label: &str) -> Plan {
        Plan {
            label: label.into(),
            serial: 0x1234_ABCD,
            wipe: false,
        }
    }

    fn run(dev: &mut Mem, p: &Plan) -> Result<Report, String> {
        format(dev, p, &AtomicBool::new(false), &mut |_| {})
    }

    fn u16_at(b: &[u8], o: usize) -> u16 {
        u16::from_le_bytes([b[o], b[o + 1]])
    }

    fn u32_at(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    }

    /// Volumes, entry count and incomplete reasons, as diskfs reads the device.
    fn listing(dev: &mut Mem) -> (Vec<diskfs::Volume>, usize, Vec<String>) {
        let (mut vols, mut entries, mut gaps) = (Vec::new(), 0, Vec::new());
        diskfs::scan(dev, &diskfs::Limits::default(), &mut |f| match f {
            Found::Volume(v) => vols.push(v),
            Found::Entry(_) => entries += 1,
            Found::Incomplete(r) => gaps.push(r),
            Found::Note(_) | Found::Gap(_) => {}
        });
        (vols, entries, gaps)
    }

    fn says(r: &Report, what: &str) -> bool {
        r.notes.iter().any(|n| n.contains(what))
    }

    /// The percentages of one phase's progress lines.
    fn percents(lines: &[String], phase: &str) -> Vec<u64> {
        lines
            .iter()
            .filter_map(|s| s.strip_prefix(phase)?.strip_prefix(": "))
            .map(|s| s.split('%').next().unwrap().parse().unwrap())
            .collect()
    }

    /// Formats a blank device and checks it as diskfs and the on-disk numbers see it.
    fn formats(blocks: u64, bs: u32, cluster: u32) -> Mem {
        let mut dev = Mem::new(blocks, bs);
        let r = run(&mut dev, &plan("TEST VOL")).unwrap();
        assert!(r.verified, "{:#?}", r.notes);
        let start = MIB / u64::from(bs);
        assert_eq!(r.partition_start, start);
        assert_eq!(r.partition_sectors, blocks - start);
        assert_eq!(r.cluster_size, cluster);
        let (vols, entries, gaps) = listing(&mut dev);
        assert_eq!(vols.len(), 1, "{vols:?}");
        let v = &vols[0];
        assert_eq!(
            (v.scheme, v.fs, v.start_lba, v.sectors),
            ("MBR", "FAT32", start, blocks - start)
        );
        assert_eq!(v.part_type, "0x0C FAT32 LBA");
        assert_eq!(v.label.as_deref(), Some("TEST VOL"));
        assert_eq!(entries, 0);
        assert!(gaps.is_empty(), "{gaps:?}");
        // The boot sector's geometry gives the cluster count FSInfo counts free (but one).
        let b = dev.block(start);
        let (spc, rsvd, fat) = (
            u64::from(b[13]),
            u64::from(u16_at(&b, 14)),
            u64::from(u32_at(&b, 36)),
        );
        assert_eq!(spc * u64::from(bs), u64::from(cluster));
        let clusters = (u64::from(u32_at(&b, 32)) - rsvd - 2 * fat) / spc;
        assert!(clusters >= 65_525);
        assert!(
            (clusters + 2) * 4 <= fat * u64::from(bs),
            "the FAT covers every cluster"
        );
        let f = dev.block(start + 1);
        assert_eq!(u64::from(u32_at(&f, 488)), clusters - 1);
        assert_eq!(u32_at(&f, 492), 3);
        dev
    }

    #[test]
    fn cluster_sizes_follow_microsofts_table() {
        let k = |blocks: u64, bs: u32| layout(blocks, bs).map(|l| l.cluster_size());
        assert_eq!(k(64 * MIB / 512, 512), Ok(512));
        assert_eq!(k(256 * MIB / 512, 512), Ok(512));
        assert_eq!(k(G / 512, 512), Ok(4096));
        assert_eq!(k(8 * G / 512, 512), Ok(4096)); // the volume is 8 GiB less 1 MiB
        assert_eq!(k(8 * G / 512 + 4096, 512), Ok(8192));
        assert_eq!(k(16 * G / 512 + 4096, 512), Ok(16384));
        assert_eq!(k(32 * G / 512, 512), Ok(16384));
        assert_eq!(k(64 * G / 512, 512), Ok(32768));
        assert_eq!(k((1 << 32) - 1, 512), Ok(32768));
        assert_eq!(k(1 << 32, 512), Ok(32768)); // exactly 2 TiB: the MBR reaches the last block
        assert_eq!(k(32 * G / 4096, 4096), Ok(16384));
        assert_eq!(k(G / 4096, 4096), Ok(4096)); // never less than a sector
        // Refused, and why.
        let e = |blocks: u64, bs: u32| layout(blocks, bs).unwrap_err();
        assert!(e(32 * MIB / 512, 512).contains("too small for FAT32"));
        assert!(e(64 * MIB / 4096, 4096).contains("too small for FAT32"));
        assert!(e(64 * MIB / 4096, 4096).contains("65525"));
        assert!(e((1 << 32) + 1, 512).contains("2 TiB"));
        assert!(e(1 << 33, 4096).contains("2^32 blocks"));
        assert!(e(9 * 1024 * G / 4096, 4096).contains("too large for FAT32"));
        assert!(e(G / 2048, 2048).contains("block size"));
        assert!(e(0, 512).contains("too small"));
    }

    #[test]
    fn fat_size_is_the_smallest_that_covers_every_cluster() {
        for (blocks, bs) in [
            (64 * MIB / 512, 512u32),
            (G / 512, 512),
            (8 * G / 512, 512),
            (64 * G / 512, 512),
            ((1 << 32) - 1, 512),
            (12_345_678, 512),
            (32 * G / 4096, 4096),
            (3 * G / 4096 + 77, 4096),
        ] {
            let l = layout(blocks, bs).unwrap();
            let (bs, spc, fat) = (
                u64::from(bs),
                u64::from(l.sectors_per_cluster),
                u64::from(l.fat_sectors),
            );
            let avail = l.partition_sectors - 32;
            assert_eq!(u64::from(l.clusters), (avail - 2 * fat) / spc);
            assert!((u64::from(l.clusters) + 2) * 4 <= fat * bs);
            let fewer = (avail - 2 * (fat - 1)) / spc;
            assert!(
                (fewer + 2) * 4 > (fat - 1) * bs,
                "{blocks}: FAT one sector smaller fits"
            );
        }
        // Worked out by hand: 1 GiB of 512-byte blocks.
        let l = layout(G / 512, 512).unwrap();
        assert_eq!(
            (l.sectors_per_cluster, l.fat_sectors, l.clusters),
            (8, 2042, 261_373)
        );
    }

    #[test]
    fn formats_64_mib_with_512_byte_clusters() {
        formats(64 * MIB / 512, 512, 512);
    }

    #[test]
    fn formats_1_gib() {
        formats(G / 512, 512, 4096);
    }

    #[test]
    fn formats_8_gib() {
        formats(8 * G / 512, 512, 4096);
    }

    #[test]
    fn formats_64_gib() {
        formats(64 * G / 512, 512, 32768);
    }

    #[test]
    fn formats_2_tib_less_one_block() {
        let dev = formats((1 << 32) - 1, 512, 32768);
        let m = dev.block(0);
        assert_eq!(u32_at(&m, 446 + 12), u32::MAX - 2048);
    }

    #[test]
    fn formats_4kn_32_gib() {
        let dev = formats(32 * G / 4096, 4096, 16384);
        let b = dev.block(256);
        assert_eq!(b.len(), 4096);
        assert_eq!(u16_at(&b, 11), 4096); // FAT sector = device block
        assert_eq!(b[13], 4);
        assert_eq!(u32_at(&b, 28), 256); // hidden sectors: 1 MiB of 4 KiB blocks
        assert_eq!(u32_at(&b, 32), (32 * G / 4096 - 256) as u32);
        assert_eq!(&b[510..512], &[0x55, 0xAA]);
        let f = dev.block(257);
        assert_eq!(u32_at(&f, 508), 0xAA55_0000);
        let m = dev.block(0);
        assert_eq!(u32_at(&m, 446 + 8), 256);
        assert_eq!(&m[510..512], &[0x55, 0xAA]);
    }

    #[test]
    fn boot_sector_fsinfo_fats_root_and_mbr_follow_the_spec() {
        let mut dev = Mem::new(G / 512, 512);
        let r = run(&mut dev, &plan("MY STICK")).unwrap();
        assert!(r.verified, "{:#?}", r.notes);
        let b = dev.block(2048);
        assert_eq!(&b[0..3], &[0xEB, 0x58, 0x90]); // BS_jmpBoot
        assert_eq!(&b[3..11], b"MSWIN4.1"); // BS_OEMName
        assert_eq!(u16_at(&b, 11), 512); // BPB_BytsPerSec
        assert_eq!(b[13], 8); // BPB_SecPerClus: 4 KiB
        assert_eq!(u16_at(&b, 14), 32); // BPB_RsvdSecCnt
        assert_eq!(b[16], 2); // BPB_NumFATs
        assert_eq!(u16_at(&b, 17), 0); // BPB_RootEntCnt
        assert_eq!(u16_at(&b, 19), 0); // BPB_TotSec16
        assert_eq!(b[21], 0xF8); // BPB_Media
        assert_eq!(u16_at(&b, 22), 0); // BPB_FATSz16
        assert_eq!(u16_at(&b, 24), 63); // BPB_SecPerTrk
        assert_eq!(u16_at(&b, 26), 255); // BPB_NumHeads
        assert_eq!(u32_at(&b, 28), 2048); // BPB_HiddSec
        assert_eq!(u32_at(&b, 32), 2_095_104); // BPB_TotSec32
        assert_eq!(u32_at(&b, 36), 2042); // BPB_FATSz32
        assert_eq!(u16_at(&b, 40), 0); // BPB_ExtFlags: mirrored
        assert_eq!(u16_at(&b, 42), 0); // BPB_FSVer
        assert_eq!(u32_at(&b, 44), 2); // BPB_RootClus
        assert_eq!(u16_at(&b, 48), 1); // BPB_FSInfo
        assert_eq!(u16_at(&b, 50), 6); // BPB_BkBootSec
        assert!(b[52..64].iter().all(|&x| x == 0)); // BPB_Reserved
        assert_eq!(b[64], 0x80); // BS_DrvNum
        assert_eq!(b[65], 0); // BS_Reserved1
        assert_eq!(b[66], 0x29); // BS_BootSig
        assert_eq!(u32_at(&b, 67), 0x1234_ABCD); // BS_VolID
        assert_eq!(&b[71..82], b"MY STICK   "); // BS_VolLab
        assert_eq!(&b[82..90], b"FAT32   "); // BS_FilSysType
        assert_eq!(&b[90..95], &BOOT_STUB);
        assert!(b[95..510].iter().all(|&x| x == 0));
        assert_eq!(&b[510..512], &[0x55, 0xAA]);
        assert_eq!(dev.block(2048 + 6), b, "backup boot sector");

        let f = dev.block(2049);
        assert_eq!(u32_at(&f, 0), 0x4161_5252); // FSI_LeadSig
        assert!(f[4..484].iter().all(|&x| x == 0));
        assert_eq!(u32_at(&f, 484), 0x6141_7272); // FSI_StrucSig
        assert_eq!(u32_at(&f, 488), 261_372); // FSI_Free_Count: all but the root's cluster
        assert_eq!(u32_at(&f, 492), 3); // FSI_Nxt_Free
        assert!(f[496..508].iter().all(|&x| x == 0));
        assert_eq!(u32_at(&f, 508), 0xAA55_0000); // FSI_TrailSig
        assert_eq!(dev.block(2049 + 6), f, "backup FSInfo");
        for s in [2, 3, 4, 5, 8, 9, 31] {
            assert!(dev.zero(2048 + s, 2048 + s + 1), "reserved sector {s}");
        }

        for fat in [2048 + 32, 2048 + 32 + 2042] {
            let s = dev.block(fat);
            assert_eq!(u32_at(&s, 0), 0x0FFF_FFF8, "media in FAT[0]");
            assert_eq!(u32_at(&s, 4), 0x0FFF_FFFF, "FAT[1]: end of chain, clean");
            assert_eq!(u32_at(&s, 8), 0x0FFF_FFFF, "FAT[2]: the root directory");
            assert!(s[12..].iter().all(|&x| x == 0));
            assert!(dev.zero(fat + 1, fat + 2042), "the rest of the FAT is free");
        }

        let data = 2048 + 32 + 2 * 2042;
        let root = dev.read(data, 8).unwrap();
        assert_eq!(&root[0..11], b"MY STICK   ");
        assert_eq!(root[11], 0x08);
        assert!(root[12..].iter().all(|&x| x == 0));

        let m = dev.block(0);
        assert!(m[0..440].iter().all(|&x| x == 0), "boot code zeroed");
        assert_eq!(u32_at(&m, 440), 0x1234_ABCD, "disk signature");
        assert_eq!(&m[444..446], &[0, 0]);
        let e = &m[446..462];
        assert_eq!(e[0], 0x00, "not active");
        assert_eq!(&e[1..4], &[0x20, 0x21, 0x00], "CHS of LBA 2048");
        assert_eq!(e[4], 0x0C);
        assert_eq!(&e[5..8], &[138, 8, 130], "CHS of LBA 2097151");
        assert_eq!(u32_at(e, 8), 2048);
        assert_eq!(u32_at(e, 12), 2_095_104);
        assert!(m[462..510].iter().all(|&x| x == 0), "one partition only");
        assert_eq!(&m[510..512], &[0x55, 0xAA]);
    }

    #[test]
    fn old_partition_tables_and_file_system_are_cleared() {
        let blocks = 128 * MIB / 512;
        let mut dev = Mem::used(blocks, 512);
        let r = run(&mut dev, &plan("NEW")).unwrap();
        assert!(r.verified, "{:#?}", r.notes);
        let l = layout(blocks, 512).unwrap();
        assert!(dev.zero(1, 2048), "first MiB");
        assert!(dev.zero(blocks - 2048, blocks), "last MiB");
        assert!(dev.zero(2048 + 2, 2048 + 6), "reserved");
        assert!(dev.zero(l.fat_start(0) + 1, l.fat_start(1)), "FAT 1");
        assert!(dev.zero(l.fat_start(1) + 1, l.data_start()), "FAT 2");
        assert!(dev.zero(l.data_start() + 1, l.root_end()), "root directory");
        let probes = probe_lbas(&l);
        assert!(probes.len() >= 64);
        for &p in &probes {
            assert!(dev.zero(p, p + 1), "probe at {p} zeroed again");
        }
        // Old data in free clusters is left alone without a wipe.
        let free = l.root_end() + 1;
        assert!(!probes.contains(&free));
        assert_eq!(dev.block(free), old_block(free, 512));
        let (vols, entries, gaps) = listing(&mut dev);
        assert_eq!(vols.len(), 1);
        assert_eq!(vols[0].label.as_deref(), Some("NEW"));
        assert_eq!((entries, gaps.len()), (0, 0));
    }

    #[test]
    fn a_device_that_ignores_writes_is_not_verified() {
        let mut dev = Mem {
            ignore_writes: true,
            ..Mem::used(128 * MIB / 512, 512)
        };
        let r = run(&mut dev, &plan("X")).unwrap();
        assert!(!r.verified);
        assert!(says(&r, "(MBR)"), "{:#?}", r.notes);
        assert!(says(&r, "file system check: 0 volumes"), "{:#?}", r.notes);
        // Blank to begin with, every zero written reads back as zero anyway; the structures
        // and probes still give it away.
        let mut dev = Mem {
            ignore_writes: true,
            ..Mem::new(128 * MIB / 512, 512)
        };
        let r = run(&mut dev, &plan("X")).unwrap();
        assert!(!r.verified);
        assert!(
            says(&r, "(probe block): reads back as zeros"),
            "{:#?}",
            r.notes
        );
        assert!(says(&r, "probe blocks did not read back"), "{:#?}", r.notes);
    }

    #[test]
    fn stale_sectors_are_not_verified() {
        let blocks = G / 512;
        let l = layout(blocks, 512).unwrap();
        // The backup boot sector: the file system check reads the primary, only a re-read sees it.
        let mut dev = Mem {
            stale: [l.partition_start + 6].into(),
            ..Mem::new(blocks, 512)
        };
        let r = run(&mut dev, &plan("A")).unwrap();
        assert!(!r.verified);
        assert!(says(&r, "(backup boot sector)"), "{:#?}", r.notes);
        // A block in the middle of FAT 2, which should be zeros.
        let mut dev = Mem {
            stale: [l.fat_start(1) + 100].into(),
            ..Mem::new(blocks, 512)
        };
        let r = run(&mut dev, &plan("A")).unwrap();
        assert!(!r.verified);
        assert!(
            says(&r, "(FAT 2): should read as zeros but holds other data"),
            "{:#?}",
            r.notes
        );
    }

    #[test]
    fn a_fake_capacity_device_that_wraps_is_not_verified() {
        // Says 1 GiB, holds 256 MiB: it ignores the high address bits, for reads and writes.
        let mut dev = Mem {
            real: Some(256 * MIB / 512),
            ..Mem::new(G / 512, 512)
        };
        let r = run(&mut dev, &plan("FAKE")).unwrap();
        assert!(!r.verified, "{:#?}", r.notes);
        assert!(says(&r, "probe blocks did not read back"), "{:#?}", r.notes);
    }

    #[test]
    fn reads_answered_from_elsewhere_are_not_verified() {
        // Writes land where they should, reads from the upper half come from the lower half.
        let blocks = G / 512;
        let mut dev = Mem {
            read_shift: Some(blocks / 2),
            ..Mem::new(blocks, 512)
        };
        let r = run(&mut dev, &plan("SHIFT")).unwrap();
        assert!(!r.verified, "{:#?}", r.notes);
        assert!(says(&r, "(probe block)"), "{:#?}", r.notes);
    }

    #[test]
    fn a_capacity_change_is_caught() {
        let blocks = G / 512;
        let mut dev = Mem {
            cap_before: Some(Some((blocks - 8, 512))),
            ..Mem::new(blocks, 512)
        };
        let e = run(&mut dev, &plan("X")).unwrap_err();
        assert!(e.contains("nothing written"), "{e}");
        assert_eq!(dev.writes, 0);

        let mut dev = Mem {
            cap_after: Some(Some((blocks / 2, 512))),
            ..Mem::new(blocks, 512)
        };
        let r = run(&mut dev, &plan("X")).unwrap();
        assert!(!r.verified);
        assert!(says(&r, "READ CAPACITY now reports"), "{:#?}", r.notes);

        // A device that cannot be asked afterwards is no reason to doubt the rest.
        let mut dev = Mem {
            cap_after: Some(None),
            ..Mem::new(blocks, 512)
        };
        assert!(run(&mut dev, &plan("X")).unwrap().verified);
    }

    #[test]
    fn a_failed_flush_is_not_verified() {
        let mut dev = Mem {
            fail_sync: true,
            ..Mem::new(G / 512, 512)
        };
        let r = run(&mut dev, &plan("X")).unwrap();
        assert!(!r.verified);
        assert!(
            says(&r, "flushing the device's cache failed"),
            "{:#?}",
            r.notes
        );
    }

    #[test]
    fn a_failed_write_is_an_error_and_leaves_no_partition_table() {
        let blocks = G / 512;
        let l = layout(blocks, 512).unwrap();
        let mut dev = Mem {
            fail_at: Some(l.fat_start(1) + 5),
            ..Mem::used(blocks, 512)
        };
        let e = run(&mut dev, &plan("X")).unwrap_err();
        assert!(
            e.contains("failed: medium error") && e.contains("not complete"),
            "{e}"
        );
        assert!(
            dev.zero(0, 1),
            "the old MBR is gone and the new one never written"
        );

        // Failing among the probes, before the old partition table is touched: it says so.
        let probes = probe_lbas(&l);
        let mut dev = Mem {
            fail_at: Some(probes[5]),
            ..Mem::used(blocks, 512)
        };
        let e = run(&mut dev, &plan("X")).unwrap_err();
        assert!(
            e.contains("old partition table and file system are still there"),
            "{e}"
        );
        assert_eq!(dev.block(0), old_block(0, 512));
        // Failing on the very first write: nothing happened.
        let mut dev = Mem {
            fail_at: Some(probes[0]),
            ..Mem::used(blocks, 512)
        };
        let e = run(&mut dev, &plan("X")).unwrap_err();
        assert!(e.ends_with("nothing was written"), "{e}");
    }

    #[test]
    fn wipe_zeroes_every_block_and_reports_each_percent_once() {
        let blocks = 256 * MIB / 512;
        let mut dev = Mem::used(blocks, 512);
        let stop = AtomicBool::new(false);
        let mut lines = Vec::new();
        let p = Plan {
            wipe: true,
            ..plan("WIPED")
        };
        let r = format(&mut dev, &p, &stop, &mut |s| lines.push(s.to_string())).unwrap();
        assert!(r.verified, "{:#?}", r.notes);
        assert!(says(&r, "the wipe by a 64-block sample"));
        assert!(r.bytes_written > 256 * MIB);
        let l = layout(blocks, 512).unwrap();
        let ps = l.partition_start;
        let structures: HashSet<u64> = [
            0,
            ps,
            ps + 1,
            ps + 6,
            ps + 7,
            l.fat_start(0),
            l.fat_start(1),
            l.data_start(),
        ]
        .into();
        for lba in 0..blocks {
            if !structures.contains(&lba) {
                assert!(dev.zero(lba, lba + 1), "LBA {lba}");
            }
        }
        // 1 MiB is under 1% of 256 MiB: every percent comes exactly once.
        let pct = percents(&lines, "wiping the whole device");
        assert_eq!(pct, (0..=100).collect::<Vec<_>>());
        assert!(!percents(&lines, "verifying").is_empty());
    }

    #[test]
    fn stopping_mid_wipe_is_an_error_that_says_so() {
        let blocks = 64 * MIB / 512;
        let mut dev = Mem::used(blocks, 512);
        let stop = AtomicBool::new(false);
        let p = Plan {
            wipe: true,
            ..plan("X")
        };
        let e = format(&mut dev, &p, &stop, &mut |s| {
            if percents(&[s.to_string()], "wiping the whole device")
                .first()
                .is_some_and(|&p| p >= 30)
            {
                stop.store(true, Ordering::Release);
            }
        })
        .unwrap_err();
        assert!(e.contains("partially wiped"), "{e}");
        // The start is zeros (no MBR), the rest still old data.
        assert!(dev.zero(0, 2048 * 8));
        assert_eq!(dev.block(blocks - 1), old_block(blocks - 1, 512));
        assert!(
            !dev.zero(blocks / 2, blocks / 2 + 1),
            "past the stop: untouched"
        );
    }

    #[test]
    fn stopping_mid_format_is_an_error_and_leaves_no_partition_table() {
        let blocks = G / 512;
        let mut dev = Mem::used(blocks, 512);
        let stop = AtomicBool::new(false);
        let e = format(&mut dev, &plan("X"), &stop, &mut |s| {
            if s.starts_with("writing the partition table and FAT32: 50%") {
                stop.store(true, Ordering::Release);
            }
        })
        .unwrap_err();
        assert!(e.contains("stopped part-way"), "{e}");
        assert!(dev.zero(0, 1));
        // Stopped before the start: nothing at all.
        let mut dev = Mem::used(blocks, 512);
        let e = format(&mut dev, &plan("X"), &AtomicBool::new(true), &mut |_| {}).unwrap_err();
        assert!(e.contains("before anything was written"), "{e}");
        assert_eq!(dev.writes, 0);
    }

    #[test]
    fn stopping_mid_verification_is_not_verified_and_writes_nothing_more() {
        let blocks = G / 512;
        let mut dev = Mem::new(blocks, 512);
        let stop = AtomicBool::new(false);
        let r = format(&mut dev, &plan("X"), &stop, &mut |s| {
            if s.starts_with("verifying: 50%") {
                stop.store(true, Ordering::Release);
            }
        })
        .unwrap();
        assert!(!r.verified);
        assert!(says(&r, "were not zeroed again"), "{:#?}", r.notes);
        let l = layout(blocks, 512).unwrap();
        let p = probe_lbas(&l)[0];
        assert_eq!(dev.block(p), probe_block(p, 0x1234_ABCD, 512));
        // The format itself is complete.
        assert_eq!(listing(&mut dev).0.len(), 1);
    }

    #[test]
    fn labels() {
        assert_eq!(check_label("MY STICK").as_deref(), Ok("MY STICK"));
        assert_eq!(check_label("A_B-9 ").as_deref(), Ok("A_B-9"));
        assert_eq!(check_label("ABCDEFGHIJK").as_deref(), Ok("ABCDEFGHIJK"));
        assert_eq!(check_label("").as_deref(), Ok(""));
        for bad in [
            "lower",
            "ABCDEFGHIJKL",
            " LEAD",
            "DOT.TXT",
            "\u{c9}T\u{c9}",
            "TAB\t",
            "A/B",
        ] {
            assert!(check_label(bad).is_err(), "{bad:?}");
        }
        // No label: "NO NAME" in the boot sector, nothing in the root directory.
        let blocks = G / 512;
        let l = layout(blocks, 512).unwrap();
        let mut dev = Mem::used(blocks, 512);
        let r = run(&mut dev, &plan("")).unwrap();
        assert!(r.verified, "{:#?}", r.notes);
        assert_eq!(&dev.block(l.partition_start)[71..82], b"NO NAME    ");
        assert!(dev.zero(l.data_start(), l.root_end()));
        assert_eq!(listing(&mut dev).0[0].label, None);
        // A bad label is refused before anything is written.
        let mut dev = Mem::new(blocks, 512);
        assert!(run(&mut dev, &plan("bad")).is_err());
        assert_eq!(dev.writes, 0);
    }

    #[test]
    fn refusals_write_nothing() {
        for (blocks, bs) in [
            (32 * MIB / 512, 512),
            (64 * MIB / 4096, 4096),
            ((1 << 32) + 1, 512),
            (G / 2048, 2048),
        ] {
            let mut dev = Mem::new(blocks, bs);
            let e = run(&mut dev, &plan("X")).unwrap_err();
            assert!(e.contains("too") || e.contains("block size"), "{e}");
            assert_eq!(dev.writes, 0);
        }
    }
}
