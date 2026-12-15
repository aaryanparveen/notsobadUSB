//! "Read it twice": does the stick serve the same data when the same blocks are read again?
//!
//! A malicious stick can tell a scanner's reads from later ones and serve something else the
//! second time (time of check to time of use: Mulliner and Michéle, "Read It Twice!", WOOT
//! 2012; anvilsecure/usb-racer). While a unit is listed, [`Recorder`] keeps a keyed hash of every
//! block range the listing reads (the first [`MAX_RECORDED_READS`] reads, at most
//! [`MAX_RECORDED_BYTES`]); a range the listing itself happens to read twice is compared right
//! there. Afterwards [`plan`] picks what to read again: LBA 0, the first block of every volume,
//! the first cluster of up to [`MAX_FILES`] files named like programs, scripts, shortcuts or
//! autorun files, and the file-system metadata the listing read first (shared fairly between
//! the volumes). [`probe`] reads them in reverse order of the listing, once right away and once
//! after [`PAUSE`], and compares every read with the first one. [`lines`] says what it found.
//!
//! Only [`Blocks::read`] is used: on a stick that is READ(10)/READ(16), as for the listing.
//! Time is bounded by [`TIME_LIMIT`] (checked before every read) and memory by the caps here.
//! The hash is SipHash with a random per-process key, so a stick cannot be built to make two
//! different contents look alike.

#![forbid(unsafe_code)]

use super::diskfs::{Blocks, Located, READ_CHUNK_BYTES};
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Reads of the listing that are recorded (later ones are only compared, when they repeat one).
pub const MAX_RECORDED_READS: usize = 4096;
/// Bytes of the listing's reads that are recorded.
pub const MAX_RECORDED_BYTES: u64 = 64 << 20;
/// Files whose first cluster is read again.
pub const MAX_FILES: usize = 16;
/// Changes reported per unit; comparing stops at this many.
pub const MAX_CHANGED: usize = 8;
/// The wait between the two re-reads.
pub const PAUSE: Duration = Duration::from_millis(500);
/// Longest a probe runs (pause included); checked before every read, so one read that is
/// already under way can add its own timeout.
pub const TIME_LIMIT: Duration = Duration::from_millis(4000);
/// Ranges read again, all kinds together.
const MAX_TARGETS: usize = 256;
/// Volumes whose first block is read again.
const MAX_VOLUMES: usize = 64;
/// Bytes in all the ranges read again together (each is read two or three times).
const MAX_TARGET_BYTES: u64 = 4 << 20;
/// Longest description of one range.
const MAX_WHAT: usize = 200;

/// Extensions of files whose first cluster is read again.
const RISKY: &[&str] = &[
    "exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "lnk", "inf", "hta", "msi", "dll",
];

/// Whether a listed file is one whose first cluster is read again: its name ends in one of
/// [`RISKY`] (any case; trailing dots and spaces ignored, as Windows does).
pub fn wants(path: &str) -> bool {
    let name = path.rsplit('\\').next().unwrap_or(path).to_lowercase();
    let name = name.trim_end_matches(['.', ' ']);
    name.rsplit_once('.')
        .is_some_and(|(_, ext)| RISKY.contains(&ext))
}

/// A block range: `count` blocks from `lba`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Range {
    pub lba: u64,
    pub count: u32,
}

impl Range {
    fn holds(&self, lba: u64) -> bool {
        lba >= self.lba && lba - self.lba < u64::from(self.count)
    }
}

/// What the listing read, as hashes.
pub struct Recording {
    keys: RandomState,
    /// Ranges in the order the listing first read them, with the hash of what came back.
    reads: Vec<(Range, u64)>,
    index: HashMap<Range, usize>,
    bytes: u64,
    /// Ranges the listing read twice and got different data (at most MAX_CHANGED).
    changed: Vec<Range>,
    /// Reads past the caps that were not recorded.
    pub unrecorded: u64,
}

impl Recording {
    fn new() -> Recording {
        Recording {
            keys: RandomState::new(),
            reads: Vec::new(),
            index: HashMap::new(),
            bytes: 0,
            changed: Vec::new(),
            unrecorded: 0,
        }
    }

    fn hash(&self, data: &[u8]) -> u64 {
        let mut h = self.keys.build_hasher();
        h.write(data);
        h.finish()
    }

    /// Ranges recorded so far.
    pub fn len(&self) -> usize {
        self.reads.len()
    }

    pub fn is_empty(&self) -> bool {
        self.reads.is_empty()
    }

    /// One read of the listing: `data` holds at least `count` blocks of `bs` bytes (anything
    /// shorter is a failed read and is not recorded).
    fn note(&mut self, lba: u64, count: u32, bs: u32, data: &[u8]) {
        let Some(want) = usize::try_from(u64::from(count) * u64::from(bs))
            .ok()
            .filter(|&w| w > 0 && w <= data.len())
        else {
            return;
        };
        let data = &data[..want];
        let r = Range { lba, count };
        if let Some(&i) = self.index.get(&r) {
            let again = self.hash(data);
            let first = self.reads.get(i).map(|x| x.1);
            if first != Some(again)
                && self.changed.len() < MAX_CHANGED
                && !self.changed.contains(&r)
            {
                self.changed.push(r);
            }
            return;
        }
        let bytes = want as u64;
        if self.reads.len() >= MAX_RECORDED_READS || self.bytes + bytes > MAX_RECORDED_BYTES {
            self.unrecorded += 1;
            return;
        }
        let h = self.hash(data);
        self.index.insert(r, self.reads.len());
        self.reads.push((r, h));
        self.bytes += bytes;
    }

    /// The first recorded range holding `lba`.
    fn covering(&self, lba: u64) -> Option<Range> {
        self.reads.iter().map(|x| x.0).find(|r| r.holds(lba))
    }
}

/// The listing's device, passed through unchanged; every read it makes is recorded.
pub struct Recorder<'d> {
    dev: &'d mut dyn Blocks,
    rec: Recording,
}

impl<'d> Recorder<'d> {
    pub fn new(dev: &'d mut dyn Blocks) -> Recorder<'d> {
        Recorder {
            dev,
            rec: Recording::new(),
        }
    }

    /// What was recorded; the device is free again.
    pub fn finish(self) -> Recording {
        self.rec
    }
}

impl Blocks for Recorder<'_> {
    fn block_size(&self) -> u32 {
        self.dev.block_size()
    }
    fn blocks(&self) -> u64 {
        self.dev.blocks()
    }
    fn read(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String> {
        let v = self.dev.read(lba, count)?;
        let bs = self.dev.block_size();
        self.rec.note(lba, count, bs, &v);
        Ok(v)
    }
}

/// A volume the listing found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vol {
    pub index: usize,
    pub start_lba: u64,
    pub sectors: u64,
}

/// A listed file picked by [`wants`], and where its data starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    pub volume: usize,
    pub path: String,
    pub at: Located,
}

/// One range to read again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub range: Range,
    /// For people: "boot sector of volume 0", a file's path, ...
    pub what: String,
    /// Hash of the first read: the listing's, or for a range the listing never read (a
    /// file's first cluster), the probe's own first read.
    first: Option<u64>,
    /// Where it sits in the listing's read order (ranges it never read come last).
    order: usize,
}

struct Planner<'r> {
    rec: &'r Recording,
    blocks: u64,
    bs: u64,
    out: Vec<Target>,
    at: HashMap<Range, usize>,
    bytes: u64,
    /// Order given to ranges the listing did not read.
    next_order: usize,
}

impl Planner<'_> {
    fn has(&self, r: Range) -> bool {
        self.at.contains_key(&r)
    }

    /// Adds `r` (or adds `what` to the range already there). False when it is not a range the
    /// device has, or does not fit the caps.
    fn add(&mut self, r: Range, what: &str) -> bool {
        let max = (READ_CHUNK_BYTES / self.bs.max(1)).max(1);
        let fits_device = r
            .lba
            .checked_add(u64::from(r.count))
            .is_some_and(|e| e <= self.blocks);
        if r.count == 0 || u64::from(r.count) > max || !fits_device {
            return false;
        }
        if let Some(&i) = self.at.get(&r) {
            if let Some(t) = self.out.get_mut(i) {
                if !t.what.contains(what) && t.what.len() + what.len() + 2 <= MAX_WHAT {
                    t.what.push_str("; ");
                    t.what.push_str(what);
                }
            }
            return true;
        }
        let bytes = u64::from(r.count) * self.bs;
        if self.out.len() >= MAX_TARGETS || self.bytes + bytes > MAX_TARGET_BYTES {
            return false;
        }
        let (order, first) = match self.rec.index.get(&r) {
            Some(&i) => (i, self.rec.reads.get(i).map(|x| x.1)),
            None => {
                self.next_order += 1;
                (self.next_order, None)
            }
        };
        self.at.insert(r, self.out.len());
        self.out.push(Target {
            range: r,
            what: what.chars().take(MAX_WHAT).collect(),
            first,
            order,
        });
        self.bytes += bytes;
        true
    }

    /// The listing's range holding `lba`, else that one block.
    fn around(&self, lba: u64) -> Range {
        self.rec.covering(lba).unwrap_or(Range { lba, count: 1 })
    }
}

/// What to read again, in the order the listing read it (see the module documentation). `bs`
/// and `blocks` describe the device; `vols` and `files` are what the listing found.
pub fn plan(rec: &Recording, bs: u32, blocks: u64, vols: &[Vol], files: &[File]) -> Vec<Target> {
    let mut p = Planner {
        rec,
        blocks,
        bs: u64::from(bs).max(1),
        out: Vec::new(),
        at: HashMap::new(),
        bytes: 0,
        next_order: rec.reads.len(),
    };
    // LBA 0 and the first block of every volume.
    if !vols.iter().any(|v| v.start_lba == 0) {
        p.add(p.around(0), "partition table at LBA 0");
    }
    for v in vols.iter().take(MAX_VOLUMES) {
        p.add(
            p.around(v.start_lba),
            &format!("boot sector of volume {}", v.index),
        );
    }
    // The first cluster of executable-looking files.
    let several = vols.len() > 1;
    for f in files.iter().take(MAX_FILES) {
        let mut what = f.path.clone();
        if several {
            what.push_str(&format!(" on volume {}", f.volume));
        }
        if f.at.resident {
            what.push_str(" (its MFT record)");
        }
        let r = Range {
            lba: f.at.lba,
            count: f.at.count,
        };
        p.add(r, &what);
    }
    // File-system metadata, in the order it was read, shared between the volumes (and what lies
    // outside them: partition tables, gap samples).
    let vol_of = |lba: u64| {
        vols.iter()
            .position(|v| lba >= v.start_lba && lba - v.start_lba < v.sectors)
    };
    let mut groups: Vec<(Option<usize>, VecDeque<usize>)> = Vec::new();
    for (i, (r, _)) in rec.reads.iter().enumerate() {
        let g = vol_of(r.lba);
        match groups.iter_mut().find(|(k, _)| *k == g) {
            Some((_, q)) => q.push_back(i),
            None => groups.push((g, VecDeque::from([i]))),
        }
    }
    let label = |g: Option<usize>| match g.and_then(|k| vols.get(k)) {
        Some(v) => format!("file-system metadata of volume {}", v.index),
        None => "outside every volume (partition table or gap)".to_string(),
    };
    let share = MAX_TARGET_BYTES.saturating_sub(p.bytes) / groups.len().max(1) as u64;
    let mut used = vec![0u64; groups.len()];
    loop {
        let mut took = false;
        for (gi, (g, q)) in groups.iter_mut().enumerate() {
            while let Some(i) = q.pop_front() {
                let Some(&(r, _)) = rec.reads.get(i) else {
                    continue;
                };
                let b = u64::from(r.count) * p.bs;
                if p.has(r) || used[gi] + b > share {
                    continue;
                }
                if p.add(r, &label(*g)) {
                    used[gi] += b;
                    took = true;
                }
                break;
            }
        }
        if !took || p.out.len() >= MAX_TARGETS {
            break;
        }
    }
    // Then whatever still fits, in the order it was read.
    for (r, _) in &rec.reads {
        if p.out.len() >= MAX_TARGETS || p.bytes >= MAX_TARGET_BYTES {
            break;
        }
        if !p.has(*r) {
            let g = vol_of(r.lba);
            p.add(*r, &label(g));
        }
    }
    let mut out = p.out;
    out.sort_by_key(|t| t.order);
    out
}

/// A range that read differently.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub range: Range,
    pub what: String,
}

/// What a probe found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Ranges planned.
    pub ranges: usize,
    /// Ranges read twice after the first read, identical every time.
    pub compared: usize,
    /// At most MAX_CHANGED.
    pub changes: Vec<Change>,
    /// Why the probe did not finish (read error, stop, time limit).
    pub error: Option<String>,
}

fn read_hash(dev: &mut dyn Blocks, rec: &Recording, r: Range) -> Result<u64, String> {
    let want = u64::from(r.count) * u64::from(dev.block_size());
    let v = dev.read(r.lba, r.count)?;
    match usize::try_from(want) {
        Ok(w) if w > 0 && v.len() >= w => Ok(rec.hash(&v[..w])),
        _ => Err(format!("short read ({} of {want} bytes)", v.len())),
    }
}

fn short(s: &str) -> String {
    s.chars().take(MAX_WHAT).collect()
}

/// Reads `targets` again and compares (see the module documentation): first the ranges that
/// have no first read yet, in order; then all of them in reverse order, right away and once
/// more after `pause`. Stops at MAX_CHANGED changes, the first read error, `stop`, or `limit`.
pub fn probe(
    dev: &mut dyn Blocks,
    rec: &Recording,
    targets: &mut [Target],
    stop: &AtomicBool,
    pause: Duration,
    limit: Duration,
) -> Report {
    let mut rep = Report {
        ranges: targets.len(),
        ..Report::default()
    };
    // What the listing itself read twice and saw change.
    let mut bad = vec![false; targets.len()];
    for &r in &rec.changed {
        let what = match targets.iter().position(|t| t.range == r) {
            Some(i) => {
                bad[i] = true;
                format!("{}; read twice by the listing", targets[i].what)
            }
            None => "read twice by the listing".to_string(),
        };
        rep.changes.push(Change { range: r, what });
    }
    if rep.changes.len() >= MAX_CHANGED {
        rep.changes.truncate(MAX_CHANGED);
        return rep;
    }
    if targets.is_empty() {
        rep.error = Some("nothing to read twice".into());
        return rep;
    }
    let started = Instant::now();
    let mut seen = vec![0u8; targets.len()];
    if let Err(e) = compare(
        dev, rec, targets, stop, pause, limit, started, &mut bad, &mut seen, &mut rep,
    ) {
        rep.error = Some(e);
    }
    rep.compared = seen
        .iter()
        .zip(&bad)
        .filter(|&(&n, &b)| n >= 2 && !b)
        .count();
    rep
}

#[allow(clippy::too_many_arguments)]
fn compare(
    dev: &mut dyn Blocks,
    rec: &Recording,
    targets: &mut [Target],
    stop: &AtomicBool,
    pause: Duration,
    limit: Duration,
    started: Instant,
    bad: &mut [bool],
    seen: &mut [u8],
    rep: &mut Report,
) -> Result<(), String> {
    let n = targets.len();
    let mut reads = 0usize;
    let check = |reads: usize| -> Result<(), String> {
        if stop.load(Ordering::Acquire) {
            return Err("stopped before every range was read twice".into());
        }
        if started.elapsed() >= limit {
            return Err(format!(
                "time limit of {:.1} s reached after {reads} reads of {n} ranges",
                limit.as_secs_f64()
            ));
        }
        Ok(())
    };
    // A first read of what the listing never read (file clusters), in order.
    for t in targets.iter_mut().filter(|t| t.first.is_none()) {
        check(reads)?;
        reads += 1;
        let h = read_hash(dev, rec, t.range).map_err(|e| {
            format!(
                "reading LBA {} (+{}) ({}): {}",
                t.range.lba,
                t.range.count,
                t.what,
                short(&e)
            )
        })?;
        t.first = Some(h);
    }
    for pass in 0..2 {
        if pass == 1 {
            let end = Instant::now() + pause;
            while !stop.load(Ordering::Acquire) {
                let now = Instant::now();
                if now >= end {
                    break;
                }
                std::thread::sleep((end - now).min(Duration::from_millis(50)));
            }
        }
        for i in (0..n).rev() {
            if bad[i] {
                continue;
            }
            check(reads)?;
            reads += 1;
            let t = &targets[i];
            let h = read_hash(dev, rec, t.range).map_err(|e| {
                format!(
                    "reading LBA {} (+{}) again ({}): {}",
                    t.range.lba,
                    t.range.count,
                    t.what,
                    short(&e)
                )
            })?;
            if Some(h) == t.first {
                seen[i] = seen[i].saturating_add(1);
                continue;
            }
            bad[i] = true;
            rep.changes.push(Change {
                range: t.range,
                what: t.what.clone(),
            });
            if rep.changes.len() >= MAX_CHANGED {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// The PROBE lines for one unit, as (status, text): one "changed" per change, then an "error"
/// when the probe did not finish, or else, with no change, one "same". `name` is the unit as
/// `msc::unit_name` writes it.
pub fn lines(name: &str, rep: &Report) -> Vec<(&'static str, String)> {
    let mut v: Vec<(&'static str, String)> = rep
        .changes
        .iter()
        .take(MAX_CHANGED)
        .map(|c| {
            (
                "changed",
                format!(
                    "{name}: LBA {} (+{}) changed between reads ({})",
                    c.range.lba, c.range.count, c.what
                ),
            )
        })
        .collect();
    match &rep.error {
        Some(e) => v.push(("error", format!("{name}: {e}"))),
        None if rep.changes.is_empty() => v.push((
            "same",
            format!("{name}: {} ranges read twice, identical", rep.compared),
        )),
        None => {}
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::diskfs::tests::{FAT32_DATA, fat32_mbr_image, nt_rec_off, ntfs_image};
    use crate::gate::diskfs::{self, Entry, Found, Limits};
    use std::cell::Cell;

    /// An in-memory stick that can switch what some blocks hold at a chosen moment.
    struct Shifty {
        bs: u32,
        data: Vec<u8>,
        /// (block, n): from the read call after the n-th on, that block holds other bytes.
        evil: Vec<(u64, usize)>,
        /// From the read call after the n-th on, every block holds other bytes.
        all_after: Option<usize>,
        /// Read calls after the n-th fail.
        fail_after: Option<usize>,
        /// Every read call.
        log: Vec<Range>,
    }

    impl Shifty {
        fn new(data: Vec<u8>) -> Shifty {
            Shifty {
                bs: 512,
                data,
                evil: Vec::new(),
                all_after: None,
                fail_after: None,
                log: Vec::new(),
            }
        }

        /// From the next read on, `lba` holds other bytes.
        fn change_now(&mut self, lba: u64) {
            self.evil.push((lba, self.log.len()));
        }
    }

    impl Blocks for Shifty {
        fn block_size(&self) -> u32 {
            self.bs
        }
        fn blocks(&self) -> u64 {
            self.data.len() as u64 / u64::from(self.bs)
        }
        fn read(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String> {
            // The transport contract diskfs promises, kept by the probe too.
            let bs = u64::from(self.bs);
            assert!(count >= 1);
            assert!(
                u64::from(count) * bs <= READ_CHUNK_BYTES.max(bs),
                "oversized"
            );
            assert!(lba + u64::from(count) <= self.blocks(), "past the end");
            self.log.push(Range { lba, count });
            let call = self.log.len();
            if self.fail_after.is_some_and(|n| call > n) {
                return Err("simulated I/O error".into());
            }
            let s = (lba * bs) as usize;
            let mut v = self.data[s..s + count as usize * bs as usize].to_vec();
            for k in 0..u64::from(count) {
                let b = lba + k;
                let shifted = self.all_after.is_some_and(|n| call > n)
                    || self.evil.iter().any(|&(x, n)| x == b && call > n);
                if shifted {
                    v[(k * bs) as usize] ^= 0xA5;
                }
            }
            Ok(v)
        }
    }

    struct Listed {
        rec: Recording,
        vols: Vec<Vol>,
        files: Vec<File>,
    }

    /// Lists `dev` the way msc::read_unit does, recording every read.
    fn list(dev: &mut Shifty) -> Listed {
        let mut vols = Vec::new();
        let mut files = Vec::new();
        let n = Cell::new(0usize);
        let mut rec = Recorder::new(dev);
        {
            let mut pick = |e: &Entry| n.get() < MAX_FILES && wants(&e.path);
            let mut located = |e: &Entry, at: Located| {
                files.push(File {
                    volume: e.volume,
                    path: e.path.clone(),
                    at,
                });
                n.set(files.len());
            };
            let mut emit = |f: Found| {
                if let Found::Volume(v) = f {
                    vols.push(Vol {
                        index: v.index,
                        start_lba: v.start_lba,
                        sectors: v.sectors,
                    });
                }
            };
            diskfs::scan_locating(
                &mut rec,
                &Limits::default(),
                &mut pick,
                &mut located,
                &mut emit,
            );
        }
        Listed {
            rec: rec.finish(),
            vols,
            files,
        }
    }

    fn plan_for(dev: &Shifty, l: &Listed) -> Vec<Target> {
        plan(&l.rec, dev.bs, dev.blocks(), &l.vols, &l.files)
    }

    fn run_probe(dev: &mut Shifty, l: &Listed, t: &mut [Target]) -> Report {
        let stop = AtomicBool::new(false);
        probe(
            dev,
            &l.rec,
            t,
            &stop,
            Duration::ZERO,
            Duration::from_secs(60),
        )
    }

    fn target(t: &[Target], what: &str) -> Range {
        t.iter()
            .find(|x| x.what == what)
            .map(|x| x.range)
            .unwrap_or_else(|| panic!("{what} not planned: {t:#?}"))
    }

    const LNK: &str = "\\photo.jpg.lnk";
    const BOOT0: &str = "boot sector of volume 0";
    const META0: &str = "file-system metadata of volume 0";

    /// photo.jpg.lnk's first cluster (7) in the FAT32 image.
    fn lnk_lba() -> u64 {
        ((FAT32_DATA + 5 * 512) / 512) as u64
    }

    #[test]
    fn a_stable_stick_reads_the_same() {
        let mut dev = Shifty::new(fat32_mbr_image(512));
        let l = list(&mut dev);
        assert!(!l.rec.is_empty() && l.rec.changed.is_empty());
        assert_eq!(l.vols.len(), 1);
        let mut t = plan_for(&dev, &l);
        // LBA 0, the volume's first block (at 1 MiB) and the .lnk's first cluster are in.
        assert!(target(&t, "partition table at LBA 0").holds(0));
        assert!(target(&t, BOOT0).holds(2048));
        let lnk = target(&t, LNK);
        assert_eq!(
            lnk,
            Range {
                lba: lnk_lba(),
                count: 1
            }
        );
        assert!(t.iter().any(|x| x.what == META0), "{t:#?}");
        // The listing never read file data: only the file has no first read yet.
        let unread: Vec<Range> = t
            .iter()
            .filter(|x| x.first.is_none())
            .map(|x| x.range)
            .collect();
        assert_eq!(unread, [lnk]);
        let before = dev.log.len();
        let rep = run_probe(&mut dev, &l, &mut t);
        assert_eq!(rep.error, None);
        assert!(rep.changes.is_empty(), "{rep:?}");
        assert_eq!((rep.ranges, rep.compared), (t.len(), t.len()));
        assert_eq!(
            lines("unit 0", &rep),
            [(
                "same",
                format!("unit 0: {} ranges read twice, identical", t.len())
            )]
        );
        // The file's first read, then everything in reverse order of the listing, twice.
        let ranges: Vec<Range> = t.iter().map(|x| x.range).collect();
        let mut want = vec![lnk];
        want.extend(ranges.iter().rev());
        want.extend(ranges.iter().rev());
        assert_eq!(dev.log[before..], want[..]);
    }

    #[test]
    fn a_boot_sector_served_differently_after_the_listing_is_caught() {
        let mut dev = Shifty::new(fat32_mbr_image(512));
        let l = list(&mut dev);
        let mut t = plan_for(&dev, &l);
        dev.change_now(2048);
        let rep = run_probe(&mut dev, &l, &mut t);
        let boot = target(&t, BOOT0);
        assert_eq!(
            rep.changes,
            [Change {
                range: boot,
                what: BOOT0.into()
            }]
        );
        assert_eq!(rep.error, None);
        assert_eq!(
            lines("unit 0", &rep),
            [(
                "changed",
                format!(
                    "unit 0: LBA {} (+{}) changed between reads (boot sector of volume 0)",
                    boot.lba, boot.count
                )
            )]
        );
        // On another interface the unit is named as msc::unit_name writes it.
        assert!(lines("unit 1:0", &rep)[0].1.starts_with("unit 1:0: LBA "));
    }

    #[test]
    fn a_file_served_differently_after_the_pause_is_caught() {
        let mut dev = Shifty::new(fat32_mbr_image(512));
        let l = list(&mut dev);
        let mut t = plan_for(&dev, &l);
        // The probe's first read of the file and the immediate re-reads are honest; the
        // stick switches before the reads after the pause.
        dev.evil.push((lnk_lba(), dev.log.len() + 1 + t.len()));
        let rep = run_probe(&mut dev, &l, &mut t);
        assert_eq!(rep.error, None);
        // Reverse order: the file first, then the listing's page that held the same block.
        assert_eq!(rep.changes.len(), 2, "{rep:?}");
        assert_eq!(
            rep.changes[0],
            Change {
                range: Range {
                    lba: lnk_lba(),
                    count: 1
                },
                what: LNK.into()
            }
        );
        assert!(rep.changes[1].range.holds(lnk_lba()));
        assert_eq!(rep.changes[1].what, META0);
        let ls = lines("unit 0", &rep);
        assert_eq!(
            ls[0],
            (
                "changed",
                format!(
                    "unit 0: LBA {} (+1) changed between reads ({LNK})",
                    lnk_lba()
                )
            )
        );
        assert!(ls.iter().all(|(s, _)| *s == "changed"));
    }

    #[test]
    fn ntfs_first_runs_and_mft_records_are_read_twice() {
        let mut dev = Shifty::new(ntfs_image());
        let l = list(&mut dev);
        let exe = "\\folder\\invoice.pdf.exe";
        assert!(
            l.files.iter().any(|f| f.path == exe && f.at.lba == 220),
            "{:?}",
            l.files
        );
        let mut t = plan_for(&dev, &l);
        let rep = run_probe(&mut dev, &l, &mut t);
        assert!(rep.changes.is_empty() && rep.error.is_none(), "{rep:?}");
        // Then the stick switches the executable's first cluster and an MFT record.
        let rec31 = (nt_rec_off(31) / 512) as u64;
        dev.change_now(220);
        dev.change_now(rec31);
        let rep = run_probe(&mut dev, &l, &mut t);
        assert!(
            rep.changes
                .iter()
                .any(|c| c.range == Range { lba: 220, count: 1 } && c.what == exe),
            "{rep:?}"
        );
        assert!(
            rep.changes
                .iter()
                .any(|c| c.range.holds(rec31) && c.what == META0),
            "{rep:?}"
        );
    }

    #[test]
    fn a_range_the_listing_read_twice_is_compared_too() {
        let mut dev = Shifty::new(vec![7u8; 64 * 512]);
        dev.evil.push((3, 1)); // from the second read call on
        let mut rec = Recorder::new(&mut dev);
        assert!(rec.read(3, 1).is_ok());
        assert!(rec.read(3, 1).is_ok());
        assert!(rec.read(3, 1).is_ok());
        assert!(rec.read(4, 2).is_ok());
        let r = rec.finish();
        assert_eq!(r.changed, [Range { lba: 3, count: 1 }]);
        assert_eq!(r.len(), 2);
        let mut t = plan(&r, 512, 64, &[], &[]);
        let rep = probe(
            &mut dev,
            &r,
            &mut t,
            &AtomicBool::new(false),
            Duration::ZERO,
            Duration::from_secs(60),
        );
        assert_eq!(rep.error, None);
        // Reported once, from the listing's own reads; not again by the probe.
        assert_eq!(rep.changes.len(), 1, "{rep:?}");
        assert_eq!(rep.changes[0].range, Range { lba: 3, count: 1 });
        assert!(rep.changes[0].what.ends_with("read twice by the listing"));
        assert!(lines("unit 0", &rep).iter().all(|(s, _)| *s == "changed"));
    }

    #[test]
    fn at_most_eight_changes_then_comparing_stops() {
        let mut dev = Shifty::new(vec![1u8; 256 * 512]);
        let mut rec = Recorder::new(&mut dev);
        for i in 0..30u64 {
            rec.read(i * 8, 8).unwrap();
        }
        let r = rec.finish();
        let mut t = plan(&r, 512, 256, &[], &[]);
        assert_eq!(t.len(), 30);
        // From the probe's first read on, every block holds other bytes.
        let before = dev.log.len();
        dev.all_after = Some(before);
        let rep = probe(
            &mut dev,
            &r,
            &mut t,
            &AtomicBool::new(false),
            Duration::ZERO,
            Duration::from_secs(60),
        );
        assert_eq!(rep.changes.len(), MAX_CHANGED);
        assert_eq!(rep.error, None);
        // Reverse order: the last range the listing read comes first.
        assert_eq!(
            rep.changes[0].range,
            Range {
                lba: 29 * 8,
                count: 8
            }
        );
        let ls = lines("unit 0", &rep);
        assert_eq!(ls.len(), MAX_CHANGED);
        assert!(ls.iter().all(|(s, _)| *s == "changed"));
        // The eight that changed, and nothing more.
        assert_eq!(dev.log.len() - before, MAX_CHANGED);
    }

    #[test]
    fn read_errors_stop_and_the_time_limit_are_errors() {
        let mut dev = Shifty::new(fat32_mbr_image(512));
        let l = list(&mut dev);
        let mut t = plan_for(&dev, &l);
        dev.fail_after = Some(dev.log.len() + 3);
        let rep = run_probe(&mut dev, &l, &mut t);
        let e = rep.error.clone().unwrap();
        assert!(
            e.starts_with("reading LBA") && e.ends_with("simulated I/O error"),
            "{e}"
        );
        let ls = lines("unit 0", &rep);
        assert_eq!(ls.len(), 1);
        assert_eq!(ls[0].0, "error");
        assert!(ls[0].1.starts_with("unit 0: reading LBA"));

        let mut dev = Shifty::new(fat32_mbr_image(512));
        let l = list(&mut dev);
        let before = dev.log.len();
        let mut t = plan_for(&dev, &l);
        let rep = probe(
            &mut dev,
            &l.rec,
            &mut t,
            &AtomicBool::new(true),
            Duration::ZERO,
            Duration::from_secs(60),
        );
        assert!(rep.error.unwrap().starts_with("stopped"));
        assert_eq!(dev.log.len(), before, "nothing read once stopped");

        let mut t = plan_for(&dev, &l);
        let rep = probe(
            &mut dev,
            &l.rec,
            &mut t,
            &AtomicBool::new(false),
            Duration::ZERO,
            Duration::ZERO,
        );
        assert!(rep.error.unwrap().starts_with("time limit"));
        assert_eq!(dev.log.len(), before);
    }

    #[test]
    fn the_pause_is_honoured() {
        let mut dev = Shifty::new(fat32_mbr_image(512));
        let l = list(&mut dev);
        let mut t = plan_for(&dev, &l);
        let t0 = Instant::now();
        let rep = probe(
            &mut dev,
            &l.rec,
            &mut t,
            &AtomicBool::new(false),
            Duration::from_millis(120),
            Duration::from_secs(60),
        );
        assert!(rep.error.is_none() && rep.changes.is_empty());
        assert!(t0.elapsed() >= Duration::from_millis(120));
    }

    /// A big device that makes its bytes up (nothing stored).
    struct Synth {
        blocks: u64,
    }

    impl Blocks for Synth {
        fn block_size(&self) -> u32 {
            512
        }
        fn blocks(&self) -> u64 {
            self.blocks
        }
        fn read(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String> {
            Ok(vec![lba as u8; count as usize * 512])
        }
    }

    #[test]
    fn recording_and_plans_are_bounded() {
        let mut dev = Synth { blocks: 1 << 30 };
        let mut rec = Recorder::new(&mut dev);
        for i in 0..5000u64 {
            rec.read(i * 2, 1).unwrap();
        }
        let r = rec.finish();
        assert_eq!((r.len(), r.unrecorded), (MAX_RECORDED_READS, 5000 - 4096));

        // 64 KiB reads: the byte cap ends the recording first.
        let mut rec = Recorder::new(&mut dev);
        for i in 0..1100u64 {
            rec.read(i * 128, 128).unwrap();
        }
        let r = rec.finish();
        assert_eq!((r.len(), r.bytes), (1024, MAX_RECORDED_BYTES));

        // Two volumes: both get metadata read again; the plan stays within its caps.
        let vols = [
            Vol {
                index: 0,
                start_lba: 0,
                sectors: 128 * 512,
            },
            Vol {
                index: 1,
                start_lba: 128 * 512,
                sectors: 128 * 512,
            },
        ];
        let t = plan(&r, 512, 1 << 30, &vols, &[]);
        assert!(t.len() <= MAX_TARGETS);
        let bytes: u64 = t.iter().map(|x| u64::from(x.range.count) * 512).sum();
        assert!(bytes <= MAX_TARGET_BYTES);
        assert!(target(&t, "boot sector of volume 0").holds(0));
        assert!(target(&t, "boot sector of volume 1").holds(128 * 512));
        for m in [META0, "file-system metadata of volume 1"] {
            assert!(t.iter().filter(|x| x.what == m).count() > 8, "{m}: {t:#?}");
        }
        assert!(
            t.windows(2).all(|w| w[0].order < w[1].order),
            "listing order"
        );
        // Ranges past the device's end or over the transport limit are never planned.
        let files = [
            File {
                volume: 0,
                path: "\\a.exe".into(),
                at: Located {
                    lba: (1 << 30) - 1,
                    count: 2,
                    resident: false,
                },
            },
            File {
                volume: 0,
                path: "\\b.exe".into(),
                at: Located {
                    lba: 5,
                    count: 129,
                    resident: false,
                },
            },
        ];
        let t = plan(&r, 512, 1 << 30, &[], &files);
        assert!(t.iter().all(|x| !x.what.ends_with(".exe")), "{t:#?}");
    }

    #[test]
    fn names_worth_reading_twice() {
        for p in [
            "\\setup.exe",
            "\\a\\b\\RUN.BAT",
            "\\photo.jpg.lnk",
            "\\autorun.inf",
            "\\x.Ps1",
            "\\y.js",
            "\\z.vbs",
            "\\evil.scr. . ",
            "\\c.com",
            "\\d.cmd",
            "\\e.hta",
            "\\f.msi",
            "\\g.dll",
            "\\doc.txt:hidden.exe",
        ] {
            assert!(wants(p), "{p}");
        }
        for p in [
            "\\readme.txt",
            "\\exe",
            "\\dir.exe\\file.txt",
            "\\a.json",
            "\\a.jse",
            "\\setup.exe:Zone.Identifier",
            "",
        ] {
            assert!(!wants(p), "{p}");
        }
    }

    #[test]
    fn line_formats() {
        let mut rep = Report {
            ranges: 3,
            compared: 3,
            ..Report::default()
        };
        assert_eq!(
            lines("unit 2", &rep),
            [("same", "unit 2: 3 ranges read twice, identical".to_string())]
        );
        rep.changes.push(Change {
            range: Range { lba: 0, count: 8 },
            what: "partition table at LBA 0".into(),
        });
        rep.error = Some("stopped before every range was read twice".into());
        assert_eq!(
            lines("unit 2", &rep),
            [
                (
                    "changed",
                    "unit 2: LBA 0 (+8) changed between reads (partition table at LBA 0)"
                        .to_string()
                ),
                (
                    "error",
                    "unit 2: stopped before every range was read twice".to_string()
                ),
            ]
        );
    }
}
