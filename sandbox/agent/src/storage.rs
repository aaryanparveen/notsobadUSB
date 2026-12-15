//! Disks the device brings up (sd*, sr* below vhci_hcd): read through the block device,
//! read-only and never mounted, and listed with the app's own diskfs walker. Lines are exactly
//! those of the app's gate/msc.rs scan(): DISK, VOL, FILE, NOTE, INCOMPLETE, STATUS. Their
//! unit field is the app's unit id, `(USB interface number << 8) | LUN`, in decimal.
//!
//! The walk runs in a child process (this binary with `--scan-disk`): the release build
//! aborts on panic, and a parser bug on hostile data must end one listing, not the agent.

use crate::diskfs::{self, Blocks, Found, Limits};

/// The same bounds as the app's capture-driver reader.
pub fn limits() -> Limits {
    Limits {
        max_entries: 2_000_000,
        max_depth: 64,
        max_read_bytes: 16 << 30,
        // The VM's clock: times more than a day past it are flagged as forged.
        now_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs() as i64),
    }
}

/// A block device that counts what it read and what failed.
pub trait Counted: Blocks {
    fn read_bytes(&self) -> u64;
    fn read_errors(&self) -> u32;
}

/// The SCSI LUN from a `H:C:T:L` device name (`2:0:0:1` -> 1).
pub fn lun_of(hctl: &str) -> Option<u8> {
    let l: u64 = hctl.rsplit(':').next()?.parse().ok()?;
    Some(l.min(255) as u8)
}

/// The unit id of a SCSI device from its real sysfs path
/// (`.../usb3/3-1/3-1:1.0/host2/target2:0:0/2:0:0:1`): `(interface << 8) | lun`, the same
/// number the app gives the unit when it reads the stick itself. The interface is the USB
/// interface the SCSI host sits on (`3-1:1.0` -> 0); without one, the SCSI host index.
pub fn unit_of(real: &str) -> u16 {
    let parts: Vec<&str> = real.split('/').filter(|p| !p.is_empty()).collect();
    let lun = parts.last().and_then(|p| lun_of(p)).unwrap_or(0);
    let iface = parts.iter().rev().find_map(|p| {
        // `<bus>-<port path>:<config>.<interface>`
        let (dev, cfg) = p.split_once(':')?;
        let (c, i) = cfg.split_once('.')?;
        let ok = dev.contains('-')
            && dev
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'-' || b == b'.')
            && c.bytes().all(|b| b.is_ascii_digit());
        ok.then(|| i.parse::<u32>().ok()).flatten()
    });
    let host = || {
        parts
            .iter()
            .rev()
            .find_map(|p| p.strip_prefix("host").and_then(|n| n.parse::<u32>().ok()))
    };
    let hi = iface.or_else(host).unwrap_or(0).min(255) as u16;
    (hi << 8) | u16::from(lun)
}

/// DISK fields: unit, vendor, product, revision, blocks, block size, SCSI type, removable,
/// error ("" when it can be read).
#[allow(clippy::too_many_arguments)]
pub fn disk_fields(
    unit: u16,
    vendor: &str,
    model: &str,
    rev: &str,
    blocks: u64,
    block_size: u32,
    scsi_type: u8,
    removable: bool,
    error: &str,
) -> Vec<String> {
    vec![
        unit.to_string(),
        vendor.to_string(),
        model.to_string(),
        rev.to_string(),
        blocks.to_string(),
        block_size.to_string(),
        scsi_type.to_string(),
        removable.to_string(),
        error.to_string(),
    ]
}

/// Walks one unit and reports like msc::scan: VOL/FILE/NOTE as found, then INCOMPLETE if the
/// listing was cut short (the parser's first `Found::Incomplete` reason, else facts counted
/// here), then STATUS.
pub fn run_scan<D: Counted>(dev: &mut D, unit: u16, emit: &mut dyn FnMut(&str, Vec<String>)) {
    let lim = limits();
    let mut entries = 0usize;
    let mut cut_short: Option<String> = None;
    {
        let mut on_found = |f: Found| match f {
            Found::Volume(v) => {
                emit(
                    "VOL",
                    vec![
                        unit.to_string(),
                        v.index.to_string(),
                        v.scheme.to_string(),
                        v.part_type.clone(),
                        v.fs.to_string(),
                        v.start_lba.to_string(),
                        v.sectors.to_string(),
                        v.label.clone().unwrap_or_default(),
                        v.hidden.to_string(),
                        v.part_name.clone().unwrap_or_default(),
                    ],
                );
                for (k, val) in v.meta.iter().take(64) {
                    emit(
                        "VMETA",
                        vec![
                            unit.to_string(),
                            v.index.to_string(),
                            k.to_string(),
                            val.clone(),
                        ],
                    );
                }
            }
            Found::Gap(g) => emit(
                "GAP",
                vec![
                    unit.to_string(),
                    g.start_lba.to_string(),
                    g.sectors.to_string(),
                    g.kind.to_string(),
                    g.nonzero.to_string(),
                    g.sampled_bytes.to_string(),
                ],
            ),
            Found::Entry(e) => {
                if !e.deleted {
                    entries += 1;
                }
                emit(
                    "FILE",
                    vec![
                        unit.to_string(),
                        e.volume.to_string(),
                        e.path.clone(),
                        e.dir.to_string(),
                        e.size.to_string(),
                        e.hidden.to_string(),
                        e.system.to_string(),
                        e.modified.clone().unwrap_or_default(),
                        e.flags.join(","),
                        e.created.clone().unwrap_or_default(),
                        e.accessed.clone().unwrap_or_default(),
                        e.attrs.clone(),
                        e.deleted.to_string(),
                    ],
                )
            }
            // The parser's structured signal: every early exit or skip, never capped.
            Found::Incomplete(reason) => {
                if cut_short.is_none() {
                    cut_short = Some(reason);
                }
            }
            Found::Note(n) => emit("NOTE", vec![format!("unit {unit}: {n}")]),
            // Kinds diskfs may add later carry nothing the host's lines have a place for.
            #[allow(unreachable_patterns)]
            _ => {}
        };
        diskfs::scan(dev, &lim, &mut on_found);
    }
    let mut why = cut_short;
    if dev.read_errors() > 0 {
        why.get_or_insert_with(|| format!("{} read(s) failed", dev.read_errors()));
    }
    if entries >= lim.max_entries {
        why.get_or_insert_with(|| format!("stopped at the {}-entry limit", lim.max_entries));
    }
    if dev.read_bytes() + diskfs::READ_CHUNK_BYTES >= lim.max_read_bytes {
        why.get_or_insert_with(|| "the read budget ran out".into());
    }
    if let Some(why) = why {
        emit(
            "INCOMPLETE",
            vec![format!("unit {unit}: listing cut short: {why}")],
        );
    }
    emit(
        "STATUS",
        vec![format!(
            "unit {unit}: listing done, {} KiB read",
            dev.read_bytes() / 1024
        )],
    );
}

/// What the agent says for a unit whose child walker died.
pub fn crashed_lines(unit: u16) -> [(&'static str, String); 2] {
    [
        (
            "NOTE",
            format!("unit {unit}: the file system could not be parsed"),
        ),
        (
            "INCOMPLETE",
            format!("unit {unit}: listing cut short: the parser stopped on malformed data"),
        ),
    ]
}

/// A walker child: still running, and how to end it.
pub trait Proc {
    fn is_running(&mut self) -> bool;
    fn terminate(&mut self);
}

impl Proc for std::process::Child {
    fn is_running(&mut self) -> bool {
        matches!(self.try_wait(), Ok(None))
    }
    fn terminate(&mut self) {
        let _ = std::process::Child::kill(self);
    }
}

/// One disk the agent is working on, from the moment it is seen until its last line is out.
pub struct Walk<P> {
    pub unit: u16,
    pub child: Option<P>,
    /// STOP killed its child while it ran (STOP reports the unit, the walk says nothing).
    pub killed: bool,
    /// Everything it had to say went out (set last, on every way out).
    pub done: bool,
}

pub type Slot<P> = std::sync::Arc<std::sync::Mutex<Walk<P>>>;

fn lock_walk<P>(s: &Slot<P>) -> std::sync::MutexGuard<'_, Walk<P>> {
    s.lock().unwrap_or_else(|p| p.into_inner())
}

/// Every walk of the run, and whether STOP began. Registering a walk, starting its child and
/// beginning STOP all happen under the one lock around this: STOP sees every walk, and a
/// child is either started before STOP (and killed by it) or never.
pub struct Walks<P> {
    stopping: bool,
    list: Vec<Slot<P>>,
}

pub enum Started {
    Yes,
    /// STOP began first; nothing was started (STOP reports the walk).
    Stopping,
    Failed(std::io::Error),
}

impl<P: Proc> Walks<P> {
    pub const fn new() -> Self {
        Walks {
            stopping: false,
            list: Vec::new(),
        }
    }

    /// A new walk for `unit`; `None` once STOP began.
    pub fn register(&mut self, unit: u16) -> Option<Slot<P>> {
        if self.stopping {
            return None;
        }
        let s = std::sync::Arc::new(std::sync::Mutex::new(Walk {
            unit,
            child: None,
            killed: false,
            done: false,
        }));
        self.list.retain(|w| !lock_walk(w).done);
        self.list.push(s.clone());
        Some(s)
    }

    /// Starts the walk's child, unless STOP began.
    pub fn start(&mut self, slot: &Slot<P>, spawn: impl FnOnce() -> std::io::Result<P>) -> Started {
        if self.stopping {
            return Started::Stopping;
        }
        match spawn() {
            Ok(c) => {
                lock_walk(slot).child = Some(c);
                Started::Yes
            }
            Err(e) => Started::Failed(e),
        }
    }

    /// STOP: no walk or child starts from now on; every unfinished walk's child is killed.
    /// Returns the walks to wait for.
    pub fn begin_stop(&mut self) -> Vec<Slot<P>> {
        self.stopping = true;
        let list = std::mem::take(&mut self.list);
        for s in &list {
            let mut w = lock_walk(s);
            if w.done {
                continue;
            }
            let w = &mut *w;
            if let Some(c) = w.child.as_mut() {
                w.killed = c.is_running();
                c.terminate();
            }
        }
        list
    }
}

/// After STOP waited for them: the units whose walk did not end on its own with all its
/// lines out (killed while running, or still not done), each once.
pub fn cut_short<P>(list: &[Slot<P>]) -> Vec<u16> {
    let mut v: Vec<u16> = list
        .iter()
        .filter_map(|s| {
            let w = lock_walk(s);
            (w.killed || !w.done).then_some(w.unit)
        })
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Marks a walk done when the code reporting it returns, whichever way.
pub struct DoneOnDrop<P>(pub Slot<P>);

impl<P> Drop for DoneOnDrop<P> {
    fn drop(&mut self) {
        lock_walk(&self.0).done = true;
    }
}

/// A walker line longer than this is dropped (the host drops lines over 64 KiB) and the
/// unit says INCOMPLETE.
pub const MAX_LINE: usize = 60 * 1024;

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::proto::tidy;
    use crate::{agent, sysfs};
    use std::fs::File;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::FileExt;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    pub struct BlockDev {
        f: File,
        bs: u32,
        blocks: u64,
        read_bytes: u64,
        read_errors: u32,
    }

    impl Blocks for BlockDev {
        fn block_size(&self) -> u32 {
            self.bs
        }
        fn blocks(&self) -> u64 {
            self.blocks
        }
        fn read(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String> {
            let end = lba
                .checked_add(u64::from(count))
                .ok_or("read past the end")?;
            if end > self.blocks {
                return Err("read past the end".into());
            }
            let len = count as usize * self.bs as usize;
            let off = lba * u64::from(self.bs);
            let mut buf = vec![0u8; len];
            let mut got = 0;
            while got < len {
                match self.f.read_at(&mut buf[got..], off + got as u64) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        self.read_errors += 1;
                        return Err(format!("read at block {lba}: {e}"));
                    }
                }
            }
            if got < len {
                self.read_errors += 1;
                return Err(format!("read at block {lba}: short read ({got} bytes)"));
            }
            self.read_bytes += len as u64;
            Ok(buf)
        }
    }

    impl Counted for BlockDev {
        fn read_bytes(&self) -> u64 {
            self.read_bytes
        }
        fn read_errors(&self) -> u32 {
            self.read_errors
        }
    }

    /// `--scan-disk <node> <unit> <block_size> <blocks>`: the child side. Lines go to stdout.
    pub fn scan_child(args: &[String]) -> i32 {
        let out = crate::proto::Out::new(Box::new(std::io::stdout()));
        let (Some(node), Some(unit), Some(bs), Some(blocks)) = (
            args.first(),
            args.get(1).and_then(|s| s.parse::<u16>().ok()),
            args.get(2).and_then(|s| s.parse::<u32>().ok()),
            args.get(3).and_then(|s| s.parse::<u64>().ok()),
        ) else {
            out.error("scan-disk: bad arguments");
            return 2;
        };
        let f = match File::open(node) {
            Ok(f) => f,
            Err(e) => {
                out.emit("NOTE", &[&format!("unit {unit}: cannot open {node}: {e}")]);
                out.emit(
                    "INCOMPLETE",
                    &[&format!(
                        "unit {unit}: listing cut short: the disk could not be opened"
                    )],
                );
                return 1;
            }
        };
        let mut dev = BlockDev {
            f,
            bs,
            blocks,
            read_bytes: 0,
            read_errors: 0,
        };
        run_scan(&mut dev, unit, &mut |kind, fields| {
            let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
            out.emit(kind, &refs);
        });
        0
    }

    static WALKS: Mutex<Walks<std::process::Child>> = Mutex::new(Walks::new());

    fn walks() -> std::sync::MutexGuard<'static, Walks<std::process::Child>> {
        WALKS.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// STOP: ends every walk (no new one starts), waits up to `wait` for each to put out its
    /// last line, and returns the units whose listing was cut short; the caller says
    /// INCOMPLETE for them before DETACHED and FINAL, while the host still listens.
    pub fn stop_walks(wait: Duration) -> Vec<u16> {
        let list = walks().begin_stop();
        let t = Instant::now();
        while t.elapsed() < wait && list.iter().any(|s| !lock_walk(s).done) {
            std::thread::sleep(Duration::from_millis(50));
        }
        cut_short(&list)
    }

    const WALK_TIMEOUT: Duration = Duration::from_secs(20 * 60);

    /// One disk that appeared below vhci_hcd: DISK line, then the walk (sd*) or a note (sr*).
    pub fn handle_disk(name: String) {
        let out = agent::out();
        let sys = Path::new("/sys/block").join(&name);
        let cdrom = name.starts_with("sr");
        let dev = sys.join("device");
        let unit = sysfs::real(&dev).map(|p| unit_of(&p)).unwrap_or(0);
        // Known to STOP from here on: it waits for this walk and reports it if unfinished.
        let Some(slot) = walks().register(unit) else {
            out.emit(
                "INCOMPLETE",
                &[&format!(
                    "unit {unit}: not listed: the run stopped before the walk began"
                )],
            );
            return;
        };
        let _done = DoneOnDrop(slot.clone());
        // usb-storage needs a moment before the capacity is known (or there is no medium).
        let start = Instant::now();
        let mut size512 = 0;
        while start.elapsed() < Duration::from_secs(5) && !agent::stopping() {
            size512 = sysfs::read_u64(sys.join("size")).unwrap_or(0);
            if size512 > 0 || !sys.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let attr = |a: &str| {
            sysfs::read(dev.join(a))
                .map(|s| tidy(&s, 64))
                .unwrap_or_default()
        };
        let (vendor, model, rev) = (attr("vendor"), attr("model"), attr("rev"));
        let default_bs = if cdrom { 2048 } else { 512 };
        let bs = sysfs::read_u64(sys.join("queue/logical_block_size"))
            .map(|b| b as u32)
            .filter(|b| (512..=65536).contains(b))
            .unwrap_or(default_bs);
        let blocks = size512.saturating_mul(512) / u64::from(bs);
        let scsi_type =
            sysfs::read_u64(dev.join("type")).unwrap_or(if cdrom { 5 } else { 0 }) as u8;
        let removable = sysfs::read(sys.join("removable")).is_some_and(|r| r == "1");
        let node = Path::new("/dev").join(&name);
        let mut error = String::new();
        if let Err(e) = crate::sys::ensure_node(&node, &sys.join("dev"), true) {
            error = format!("no device node {}: {e}", node.display());
        } else if let Err(e) = File::open(&node) {
            error = format!("cannot open {}: {e}", node.display());
        } else if blocks == 0 {
            error = "no medium (size 0)".into();
        }
        let f = disk_fields(
            unit, &vendor, &model, &rev, blocks, bs, scsi_type, removable, &error,
        );
        let refs: Vec<&str> = f.iter().map(String::as_str).collect();
        out.emit("DISK", &refs);
        out.status(&format!("storage: /dev/{name} is unit {unit} ({vendor} {model}), {blocks} blocks of {bs} bytes, opened read-only, not mounted"));
        if !error.is_empty() {
            out.emit(
                "INCOMPLETE",
                &[&format!("unit {unit}: not listed: {error}")],
            );
        }
        if cdrom {
            out.emit(
                "NOTE",
                &[&format!(
                    "unit {unit}: ISO9660 listing is not available in the agent yet"
                )],
            );
            out.emit(
                "INCOMPLETE",
                &[&format!(
                    "unit {unit}: listing cut short: CD-ROM contents are not listed by the agent yet"
                )],
            );
            return;
        }
        if !error.is_empty() {
            return;
        }
        let exe = match std::env::current_exe() {
            Ok(e) => e,
            Err(_) => "/proc/self/exe".into(),
        };
        let started = walks().start(&slot, || {
            Command::new(exe)
                .arg("--scan-disk")
                .arg(&node)
                .arg(unit.to_string())
                .arg(bs.to_string())
                .arg(blocks.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
        });
        match started {
            Started::Yes => {}
            // STOP began: it reports this unit (the walk is not done).
            Started::Stopping => return,
            Started::Failed(e) => {
                out.emit(
                    "NOTE",
                    &[&format!("unit {unit}: the walker could not start: {e}")],
                );
                out.emit(
                    "INCOMPLETE",
                    &[&format!(
                        "unit {unit}: listing cut short: the walker could not start"
                    )],
                );
                return;
            }
        }
        let stdout = lock_walk(&slot)
            .child
            .as_mut()
            .and_then(|c| c.stdout.take());
        // Watchdog: a device that answers every read slowly can't hold the walk forever.
        let wd = slot.clone();
        std::thread::spawn(move || {
            let t = Instant::now();
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let mut g = lock_walk(&wd);
                match g.child.as_mut() {
                    None => return,
                    Some(c) if t.elapsed() > WALK_TIMEOUT => {
                        let _ = c.kill();
                        return;
                    }
                    Some(_) => {}
                }
            }
        });
        let mut saw_incomplete = false;
        let mut too_long = 0u32;
        if let Some(so) = stdout {
            let mut r = BufReader::with_capacity(64 * 1024, so);
            let mut line = Vec::new();
            loop {
                line.clear();
                match r.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let l = String::from_utf8_lossy(&line);
                let l = l.trim_end_matches(['\n', '\r']);
                if !l.starts_with("NSBU\t") {
                    continue;
                }
                if l.len() > MAX_LINE {
                    too_long += 1;
                    continue;
                }
                if l.starts_with("NSBU\tINCOMPLETE\t") {
                    saw_incomplete = true;
                }
                out.raw(l);
            }
        }
        if too_long > 0 {
            out.emit(
                "INCOMPLETE",
                &[&format!(
                    "unit {unit}: listing cut short: {too_long} entr(ies) too long to send were dropped"
                )],
            );
        }
        let (status, killed) = {
            let mut w = lock_walk(&slot);
            (w.child.take().and_then(|mut c| c.wait().ok()), w.killed)
        };
        let ok = status.is_some_and(|s| s.success());
        if !ok && !killed {
            let timed_out = start.elapsed() > WALK_TIMEOUT;
            let [(k1, t1), (k2, t2)] = crashed_lines(unit);
            out.emit(k1, &[&t1]);
            if !saw_incomplete {
                if timed_out {
                    out.emit(
                        "INCOMPLETE",
                        &[&format!(
                            "unit {unit}: listing cut short: the walk took longer than {} minutes",
                            WALK_TIMEOUT.as_secs() / 60
                        )],
                    );
                } else {
                    out.emit(k2, &[&t2]);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem {
        data: Vec<u8>,
        bs: u32,
        read_bytes: u64,
        read_errors: u32,
        fail: bool,
    }

    impl Blocks for Mem {
        fn block_size(&self) -> u32 {
            self.bs
        }
        fn blocks(&self) -> u64 {
            self.data.len() as u64 / u64::from(self.bs)
        }
        fn read(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String> {
            if self.fail {
                self.read_errors += 1;
                return Err("I/O error".into());
            }
            let s = (lba * u64::from(self.bs)) as usize;
            let e = s + count as usize * self.bs as usize;
            let b = self.data.get(s..e).ok_or("past the end")?.to_vec();
            self.read_bytes += b.len() as u64;
            Ok(b)
        }
    }

    impl Counted for Mem {
        fn read_bytes(&self) -> u64 {
            self.read_bytes
        }
        fn read_errors(&self) -> u32 {
            self.read_errors
        }
    }

    /// A 64-sector FAT12 superfloppy: AUTORUN.INF (20 bytes) and a hidden EVIL.EXE.
    fn fat12() -> Vec<u8> {
        let mut d = vec![0u8; 64 * 512];
        let b = &mut d[..512];
        b[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        b[3..11].copy_from_slice(b"MSDOS5.0");
        b[11..13].copy_from_slice(&512u16.to_le_bytes());
        b[13] = 1; // sectors per cluster
        b[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved
        b[16] = 2; // FATs
        b[17..19].copy_from_slice(&16u16.to_le_bytes()); // root entries
        b[19..21].copy_from_slice(&64u16.to_le_bytes()); // total sectors
        b[21] = 0xF8;
        b[22..24].copy_from_slice(&1u16.to_le_bytes()); // sectors per FAT
        b[24..26].copy_from_slice(&32u16.to_le_bytes());
        b[26..28].copy_from_slice(&2u16.to_le_bytes());
        b[36] = 0x80;
        b[38] = 0x29;
        b[39..43].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        b[43..54].copy_from_slice(b"TESTVOL    ");
        b[54..62].copy_from_slice(b"FAT12   ");
        b[510] = 0x55;
        b[511] = 0xAA;
        for fat in [1usize, 2] {
            let f = &mut d[fat * 512..fat * 512 + 6];
            f.copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF, 0x0F, 0x00]);
        }
        let root = 3 * 512;
        let e = &mut d[root..root + 32];
        e[0..11].copy_from_slice(b"AUTORUN INF");
        e[11] = 0x20;
        e[22..24].copy_from_slice(&0x6000u16.to_le_bytes()); // 12:00
        e[24..26].copy_from_slice(&(((2024 - 1980) << 9 | 5 << 5 | 17) as u16).to_le_bytes());
        e[26..28].copy_from_slice(&2u16.to_le_bytes());
        e[28..32].copy_from_slice(&20u32.to_le_bytes());
        let e = &mut d[root + 32..root + 64];
        e[0..11].copy_from_slice(b"EVIL    EXE");
        e[11] = 0x02;
        let e = &mut d[root + 64..root + 96];
        e[0..11].copy_from_slice(b"TESTVOL    ");
        e[11] = 0x08; // volume label entry
        d[4 * 512..4 * 512 + 20].copy_from_slice(b"[autorun]\r\nopen=x\r\n\0");
        d
    }

    fn collect(dev: &mut Mem, unit: u16) -> Vec<String> {
        let mut lines = Vec::new();
        run_scan(dev, unit, &mut |k, f| {
            lines.push(crate::proto::format_line(
                k,
                &f.iter().map(String::as_str).collect::<Vec<_>>(),
            ))
        });
        lines
    }

    #[test]
    fn fat_stick_lines_match_the_app() {
        let mut dev = Mem {
            data: fat12(),
            bs: 512,
            read_bytes: 0,
            read_errors: 0,
            fail: false,
        };
        let lines = collect(&mut dev, 1);
        let vol = lines
            .iter()
            .find(|l| l.starts_with("NSBU\tVOL\t"))
            .expect("VOL line");
        assert_eq!(
            vol,
            "NSBU\tVOL\t1\t0\tnone\tsuperfloppy\tFAT12\t0\t64\tTESTVOL\tfalse\t"
        );
        // The file system's own description follows its VOL line.
        assert!(lines.iter().any(|l| l.starts_with("NSBU\tVMETA\t1\t0\t")));
        let auto = lines
            .iter()
            .find(|l| l.contains("AUTORUN"))
            .expect("autorun line");
        assert!(
            auto.starts_with(
                "NSBU\tFILE\t1\t0\t\\AUTORUN.INF\tfalse\t20\tfalse\tfalse\t2024-05-17 12:00\tautorun\t"
            ),
            "{auto}"
        );
        assert!(auto.ends_with("\tfalse"), "live entry: {auto}");
        let evil = lines
            .iter()
            .find(|l| l.contains("EVIL"))
            .expect("evil line");
        assert!(
            evil.starts_with("NSBU\tFILE\t1\t0\t\\EVIL.EXE\tfalse\t0\ttrue\tfalse\t"),
            "{evil}"
        );
        assert!(evil.contains("\texecutable\t"), "{evil}");
        assert!(
            !lines.iter().any(|l| l.starts_with("NSBU\tINCOMPLETE")),
            "{lines:?}"
        );
        assert!(
            lines
                .last()
                .unwrap()
                .starts_with("NSBU\tSTATUS\tunit 1: listing done, ")
        );
    }

    #[test]
    fn failed_reads_mark_the_listing_incomplete() {
        let mut dev = Mem {
            data: fat12(),
            bs: 512,
            read_bytes: 0,
            read_errors: 0,
            fail: true,
        };
        let lines = collect(&mut dev, 0);
        assert!(lines.iter().any(|l| l.starts_with("NSBU\tNOTE\tunit 0: ")));
        let inc = lines
            .iter()
            .find(|l| l.starts_with("NSBU\tINCOMPLETE\t"))
            .expect("INCOMPLETE");
        assert!(
            inc.starts_with("NSBU\tINCOMPLETE\tunit 0: listing cut short: "),
            "{inc}"
        );
    }

    /// A fake walker: runs until terminated or told it finished.
    struct Fake(std::rc::Rc<std::cell::Cell<bool>>);
    impl Proc for Fake {
        fn is_running(&mut self) -> bool {
            self.0.get()
        }
        fn terminate(&mut self) {
            self.0.set(false);
        }
    }

    #[test]
    fn stop_sees_every_walk_and_starts_none_after() {
        let mut w: Walks<Fake> = Walks::new();
        // Finished on its own, all lines out: nothing to report.
        let a = w.register(0).unwrap();
        let fin = std::rc::Rc::new(std::cell::Cell::new(false));
        assert!(matches!(
            w.start(&a, || Ok(Fake(fin.clone()))),
            Started::Yes
        ));
        lock_walk(&a).done = true;
        // Still running: killed and reported.
        let b = w.register(1).unwrap();
        let run = std::rc::Rc::new(std::cell::Cell::new(true));
        assert!(matches!(
            w.start(&b, || Ok(Fake(run.clone()))),
            Started::Yes
        ));
        // Child gone, but its reader not drained yet (not done): reported.
        let c = w.register(256).unwrap();
        let ended = std::rc::Rc::new(std::cell::Cell::new(false));
        assert!(matches!(
            w.start(&c, || Ok(Fake(ended.clone()))),
            Started::Yes
        ));
        // Seen, no child yet (still waiting for the medium): reported.
        let d = w.register(513).unwrap();
        let list = w.begin_stop();
        assert!(!run.get(), "the running walker was killed");
        assert!(lock_walk(&b).killed && !lock_walk(&c).killed);
        // After STOP nothing new: no walk, no child.
        assert!(w.register(2).is_none());
        let mut spawned = false;
        assert!(matches!(
            w.start(&d, || {
                spawned = true;
                Ok(Fake(std::rc::Rc::new(std::cell::Cell::new(true))))
            }),
            Started::Stopping
        ));
        assert!(!spawned);
        // b's reader finishes after the kill; it is still cut short. c drains in time.
        lock_walk(&b).done = true;
        drop(DoneOnDrop(c.clone()));
        assert_eq!(cut_short(&list), vec![1, 513]);
    }

    #[test]
    fn unit_ids_are_the_apps() {
        let base = "/sys/devices/platform/vhci_hcd.0/usb3/3-1";
        assert_eq!(
            unit_of(&format!("{base}/3-1:1.0/host2/target2:0:0/2:0:0:0")),
            0
        );
        assert_eq!(
            unit_of(&format!("{base}/3-1:1.0/host2/target2:0:0/2:0:0:1")),
            1
        );
        // Mass storage on interface 2, LUN 1: (2 << 8) | 1.
        assert_eq!(
            unit_of(&format!("{base}/3-1:1.2/host7/target7:0:0/7:0:0:1")),
            513
        );
        // Behind a hub port path.
        assert_eq!(
            unit_of(
                "/sys/devices/platform/vhci_hcd.0/usb3/3-1/3-1.4/3-1.4:1.1/host3/target3:0:0/3:0:0:0"
            ),
            256
        );
        // No USB interface in the path: the SCSI host index.
        assert_eq!(
            unit_of("/sys/devices/x/host5/target5:0:0/5:0:0:2"),
            (5 << 8) | 2
        );
        assert_eq!(unit_of(""), 0);
    }

    #[test]
    fn small_helpers() {
        assert_eq!(lun_of("2:0:0:1"), Some(1));
        assert_eq!(lun_of("2:0:0:300"), Some(255));
        assert_eq!(lun_of("host2"), None);
        assert_eq!(
            crate::proto::format_line(
                "DISK",
                &disk_fields(0, "SanDisk", "Cruzer", "1.00", 100, 512, 0, true, "")
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
            ),
            "NSBU\tDISK\t0\tSanDisk\tCruzer\t1.00\t100\t512\t0\ttrue\t"
        );
        let [(k1, _), (k2, t2)] = crashed_lines(3);
        assert_eq!((k1, k2), ("NOTE", "INCOMPLETE"));
        assert!(t2.starts_with("unit 3: listing cut short"));
    }
}
