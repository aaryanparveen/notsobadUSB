//! USB mass storage, read-only: SCSI commands over Bulk-Only Transport, through WinUSB.
//!
//! A flash drive says nothing until the host asks, so the capture asks: what it is (INQUIRY),
//! how big (READ CAPACITY) and what is on it (READ). `Cmd` is the whole command set; there is
//! no way to build a write, a format or a vendor command with it. The only bytes ever sent on
//! the bulk OUT pipe are 31-byte command wrappers built from a `Cmd`.
//!
//! Spec: USB Mass Storage Class, Bulk-Only Transport 1.0; SCSI SPC-4 / SBC-3.

use super::capture::{Out, control};
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Devices::Usb::{
    PIPE_TRANSFER_TIMEOUT, WINUSB_INTERFACE_HANDLE, WinUsb_ReadPipe, WinUsb_ResetPipe,
    WinUsb_SetPipePolicy, WinUsb_WritePipe,
};

/// A Bulk-Only Transport interface (class 08, subclass 06 SCSI, protocol 50) and its pipes.
#[derive(Clone, Copy, Debug)]
pub struct Msc {
    pub handle: usize,
    pub iface: u8,
    pub bulk_in: u8,
    pub bulk_out: u8,
}

impl Msc {
    fn h(&self) -> WINUSB_INTERFACE_HANDLE {
        self.handle as _
    }
}

/// The only SCSI commands this module can send. All of them read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmd {
    TestUnitReady,
    RequestSense,
    Inquiry,
    ReadCapacity10,
    ReadCapacity16,
    Read10 { lba: u32, blocks: u16 },
    Read16 { lba: u64, blocks: u32 },
}

impl Cmd {
    /// The command block and how many bytes the device sends back.
    fn cdb(self, block_size: u32) -> (Vec<u8>, u32) {
        match self {
            Cmd::TestUnitReady => (vec![0x00, 0, 0, 0, 0, 0], 0),
            Cmd::RequestSense => (vec![0x03, 0, 0, 0, 18, 0], 18),
            Cmd::Inquiry => (vec![0x12, 0, 0, 0, 36, 0], 36),
            Cmd::ReadCapacity10 => (vec![0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8),
            Cmd::ReadCapacity16 => {
                let mut c = vec![0u8; 16];
                c[0] = 0x9E; // SERVICE ACTION IN(16)
                c[1] = 0x10; // READ CAPACITY(16)
                c[13] = 32; // allocation length
                (c, 32)
            }
            Cmd::Read10 { lba, blocks } => {
                let mut c = vec![0u8; 10];
                c[0] = 0x28;
                c[2..6].copy_from_slice(&lba.to_be_bytes());
                c[7..9].copy_from_slice(&blocks.to_be_bytes());
                (c, blocks as u32 * block_size)
            }
            Cmd::Read16 { lba, blocks } => {
                let mut c = vec![0u8; 16];
                c[0] = 0x88;
                c[2..10].copy_from_slice(&lba.to_be_bytes());
                c[10..14].copy_from_slice(&blocks.to_be_bytes());
                (c, blocks.saturating_mul(block_size))
            }
        }
    }
}

/// Builds a Command Block Wrapper (31 bytes, little-endian fields).
fn cbw(tag: u32, lun: u8, cmd: Cmd, block_size: u32) -> [u8; 31] {
    let (cdb, len) = cmd.cdb(block_size);
    let mut w = [0u8; 31];
    w[0..4].copy_from_slice(b"USBC");
    w[4..8].copy_from_slice(&tag.to_le_bytes());
    w[8..12].copy_from_slice(&len.to_le_bytes());
    w[12] = if len > 0 { 0x80 } else { 0 }; // data-in (or no data)
    w[13] = lun & 0x0F;
    w[14] = cdb.len() as u8;
    w[15..15 + cdb.len()].copy_from_slice(&cdb);
    w
}

/// A Command Status Wrapper: (tag, residue, status) if `b` is one.
fn csw(b: &[u8]) -> Option<(u32, u32, u8)> {
    if b.len() != 13 || &b[0..4] != b"USBS" {
        return None;
    }
    let le = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    Some((le(4), le(8), b[12]))
}

fn last() -> u32 {
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

/// What INQUIRY and READ CAPACITY said about one logical unit.
#[derive(Clone, Debug, Default)]
pub struct Unit {
    pub lun: u8,
    pub device_type: u8,
    pub removable: bool,
    pub vendor: String,
    pub product: String,
    pub revision: String,
    pub blocks: u64,
    pub block_size: u32,
}

/// One logical unit of a mass-storage interface, readable as blocks.
pub struct Disk<'a> {
    msc: Msc,
    lun: u8,
    tag: u32,
    pub unit: Unit,
    out: &'a Out,
    stop: &'a AtomicBool,
    pub read_bytes: u64,
    /// Reads that failed: every one is something the listing could not see.
    pub read_errors: u32,
}

impl<'a> Disk<'a> {
    pub fn new(msc: Msc, lun: u8, out: &'a Out, stop: &'a AtomicBool) -> Disk<'a> {
        // Media can take a moment to spin up or answer: generous, never forever.
        let t = 5_000u32;
        for p in [msc.bulk_in, msc.bulk_out] {
            unsafe {
                WinUsb_SetPipePolicy(
                    msc.h(),
                    p,
                    PIPE_TRANSFER_TIMEOUT,
                    4,
                    &t as *const u32 as *const _,
                )
            };
        }
        Disk {
            msc,
            lun,
            tag: 0x6E62_7375, // "nbsu"
            unit: Unit {
                lun,
                block_size: 512,
                ..Default::default()
            },
            out,
            stop,
            read_bytes: 0,
            read_errors: 0,
        }
    }

    fn write(&self, data: &[u8]) -> Result<(), String> {
        let mut n = 0u32;
        self.out
            .pkt("out", self.msc.bulk_out, "bulk", 0x08, None, data);
        let ok = unsafe {
            WinUsb_WritePipe(
                self.msc.h(),
                self.msc.bulk_out,
                data.as_ptr(),
                data.len() as u32,
                &mut n,
                std::ptr::null(),
            )
        } != 0;
        if !ok || n as usize != data.len() {
            return Err(format!("command not accepted (error {})", last()));
        }
        Ok(())
    }

    /// Reads up to `len` bytes from bulk IN; `Ok(None)` when the endpoint stalled (cleared).
    fn read(&self, len: usize) -> Result<Option<Vec<u8>>, String> {
        let mut buf = vec![0u8; len.max(13)];
        let mut n = 0u32;
        let ok = unsafe {
            WinUsb_ReadPipe(
                self.msc.h(),
                self.msc.bulk_in,
                buf.as_mut_ptr(),
                len.max(13) as u32,
                &mut n,
                std::ptr::null(),
            )
        } != 0;
        if !ok {
            let e = last();
            // 31 = ERROR_GEN_FAILURE: the endpoint stalled. Clear it and go on to the status.
            if e == 31 {
                unsafe { WinUsb_ResetPipe(self.msc.h(), self.msc.bulk_in) };
                return Ok(None);
            }
            return Err(format!("read failed (error {e})"));
        }
        buf.truncate(n as usize);
        self.out
            .pkt("in", self.msc.bulk_in, "bulk", 0x08, None, &buf);
        Ok(Some(buf))
    }

    /// Bulk-Only reset recovery (class reset, then clear both halts). Control only.
    fn reset(&self) {
        let _ = control(
            self.out,
            self.msc.h(),
            0x08,
            0x21,
            0xFF,
            0,
            self.msc.iface as u16,
            0,
        );
        unsafe {
            WinUsb_ResetPipe(self.msc.h(), self.msc.bulk_in);
            WinUsb_ResetPipe(self.msc.h(), self.msc.bulk_out);
        }
    }

    /// One command: wrapper out, data in, status in. `Err` on a failed command or a broken
    /// exchange (after reset recovery).
    pub fn command(&mut self, cmd: Cmd) -> Result<Vec<u8>, String> {
        if self.stop.load(Ordering::Acquire) {
            return Err("stopped".into());
        }
        self.tag = self.tag.wrapping_add(1);
        let tag = self.tag;
        let (_, len) = cmd.cdb(self.unit.block_size);
        self.write(&cbw(tag, self.lun, cmd, self.unit.block_size))?;
        let mut data = Vec::new();
        let mut status = None;
        if len > 0 {
            match self.read(len as usize)? {
                // A device with less to say may send its status right away.
                Some(b) if b.len() == 13 && len != 13 && csw(&b).is_some_and(|c| c.0 == tag) => {
                    status = csw(&b)
                }
                Some(b) => data = b,
                None => {}
            }
        }
        let status = match status {
            Some(s) => s,
            None => {
                let b = match self.read(13)? {
                    Some(b) => b,
                    None => self.read(13)?.unwrap_or_default(),
                };
                match csw(&b) {
                    Some(s) if s.0 == tag => s,
                    _ => {
                        self.reset();
                        return Err("the device broke the command/status exchange (reset)".into());
                    }
                }
            }
        };
        match status.2 {
            0 => {
                data.truncate((len - status.1.min(len)) as usize);
                Ok(data)
            }
            1 => Err("command failed".into()),
            _ => {
                self.reset();
                Err("phase error (reset)".into())
            }
        }
    }

    /// Why the last command failed, as SCSI sense text (key / ASC / ASCQ).
    pub fn sense(&mut self) -> String {
        match self.command(Cmd::RequestSense) {
            Ok(s) if s.len() >= 14 => {
                let (key, asc, ascq) = (s[2] & 0x0F, s[12], s[13]);
                let what = match (key, asc) {
                    (_, 0x3A) => "no medium",
                    (2, 0x04) => "not ready yet",
                    (6, 0x28) => "medium changed",
                    (6, 0x29) => "reset",
                    (5, _) => "illegal request",
                    (3, _) | (4, _) => "medium or hardware error",
                    _ => "",
                };
                format!("sense {key:X}/{asc:02X}/{ascq:02X} {what}")
                    .trim_end()
                    .to_string()
            }
            _ => "no sense data".into(),
        }
    }

    /// INQUIRY, TEST UNIT READY (a few tries) and READ CAPACITY. `Err` with why it can't be read.
    pub fn open(&mut self) -> Result<(), String> {
        let q = self.command(Cmd::Inquiry)?;
        let txt = |r: std::ops::Range<usize>| {
            q.get(r)
                .map(|b| {
                    String::from_utf8_lossy(b)
                        .chars()
                        .filter(|c| !c.is_control())
                        .collect::<String>()
                        .trim()
                        .to_string()
                })
                .unwrap_or_default()
        };
        self.unit.device_type = q.first().map(|b| b & 0x1F).unwrap_or(0x1F);
        self.unit.removable = q.get(1).is_some_and(|b| b & 0x80 != 0);
        self.unit.vendor = txt(8..16);
        self.unit.product = txt(16..32);
        self.unit.revision = txt(32..36);
        let mut ready = false;
        let mut why = String::new();
        for _ in 0..5 {
            match self.command(Cmd::TestUnitReady) {
                Ok(_) => {
                    ready = true;
                    break;
                }
                Err(_) => {
                    why = self.sense();
                    if why.contains("no medium") {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(300));
                }
            }
        }
        if !ready {
            return Err(format!("not ready ({why})"));
        }
        let c = self.command(Cmd::ReadCapacity10)?;
        if c.len() < 8 {
            return Err("short READ CAPACITY reply".into());
        }
        let last_lba = u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as u64;
        let mut bs = u32::from_be_bytes([c[4], c[5], c[6], c[7]]);
        let mut blocks = last_lba + 1;
        if last_lba == 0xFFFF_FFFF {
            let c = self.command(Cmd::ReadCapacity16)?;
            if c.len() < 12 {
                return Err("short READ CAPACITY(16) reply".into());
            }
            let mut l = [0u8; 8];
            l.copy_from_slice(&c[0..8]);
            blocks = u64::from_be_bytes(l).saturating_add(1);
            bs = u32::from_be_bytes([c[8], c[9], c[10], c[11]]);
        }
        if !(512..=4096).contains(&bs) || !bs.is_power_of_two() {
            return Err(format!("unusual block size {bs}"));
        }
        self.unit.block_size = bs;
        self.unit.blocks = blocks;
        Ok(())
    }
}

impl super::diskfs::Blocks for Disk<'_> {
    fn block_size(&self) -> u32 {
        self.unit.block_size
    }
    fn blocks(&self) -> u64 {
        self.unit.blocks
    }
    fn read(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String> {
        let bs = self.unit.block_size;
        let end = lba.checked_add(count as u64).ok_or("read past the end")?;
        if end > self.unit.blocks {
            return Err("read past the end".into());
        }
        // At most 64 KiB per command.
        let per = (65_536 / bs).max(1);
        let mut out = Vec::with_capacity(count as usize * bs as usize);
        let mut at = lba;
        while at < end {
            let n = ((end - at) as u32).min(per);
            let cmd = if at + n as u64 <= u32::MAX as u64 {
                Cmd::Read10 {
                    lba: at as u32,
                    blocks: n as u16,
                }
            } else {
                Cmd::Read16 { lba: at, blocks: n }
            };
            let d = match self.command(cmd) {
                Ok(d) => d,
                Err(e) => {
                    self.read_errors += 1;
                    return Err(format!("READ at {at}: {e}"));
                }
            };
            if d.len() != n as usize * bs as usize {
                self.read_errors += 1;
                return Err(format!("READ at {at}: short read ({} bytes)", d.len()));
            }
            self.read_bytes += d.len() as u64;
            out.extend(d);
            at += n as u64;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrappers_are_read_only_and_well_formed() {
        let w = cbw(
            7,
            0,
            Cmd::Read10 {
                lba: 0x0102_0304,
                blocks: 8,
            },
            512,
        );
        assert_eq!(&w[0..4], b"USBC");
        assert_eq!(u32::from_le_bytes([w[4], w[5], w[6], w[7]]), 7);
        assert_eq!(u32::from_le_bytes([w[8], w[9], w[10], w[11]]), 4096);
        assert_eq!(w[12], 0x80, "data-in");
        assert_eq!(w[14], 10);
        assert_eq!(&w[15..25], &[0x28, 0, 1, 2, 3, 4, 0, 0, 8, 0]);
        // Every command is one of the read opcodes, and every data phase is data-in.
        for c in [
            Cmd::TestUnitReady,
            Cmd::RequestSense,
            Cmd::Inquiry,
            Cmd::ReadCapacity10,
            Cmd::ReadCapacity16,
            Cmd::Read10 { lba: 1, blocks: 1 },
            Cmd::Read16 {
                lba: 1 << 40,
                blocks: 2,
            },
        ] {
            let w = cbw(1, 0, c, 512);
            assert!(
                [0x00, 0x03, 0x12, 0x25, 0x9E, 0x28, 0x88].contains(&w[15]),
                "{c:?}"
            );
            assert!(w[12] == 0x80 || (w[12] == 0 && w[8..12] == [0; 4]), "{c:?}");
        }
    }

    #[test]
    fn status_wrapper() {
        let mut b = *b"USBS\x05\0\0\0\x10\0\0\0\x01";
        assert_eq!(csw(&b), Some((5, 16, 1)));
        b[0] = b'X';
        assert_eq!(csw(&b), None);
        assert_eq!(csw(b"USBS"), None);
    }
}

/// Lists an emulated CD (2048-byte blocks, or an ISO image on 512-byte media).
fn scan_cd(d: &mut Disk, lun: u8, out: &Out) {
    use super::diskfs::Blocks;
    use super::iso9660;
    let bs = d.unit.block_size;
    let mut sec = |lba: u64, n: u32| -> Result<Vec<u8>, String> {
        match bs {
            2048 => Blocks::read(&mut *d, lba, n),
            512 => Blocks::read(&mut *d, lba * 4, n * 4),
            other => Err(format!("block size {other}")),
        }
    };
    let vol = match iso9660::open(&mut sec) {
        Ok(v) => v,
        Err(e) => {
            out.fields("NOTE", &[format!("unit {lun}: no ISO 9660 volume: {e}")]);
            out.fields(
                "INCOMPLETE",
                &[format!("unit {lun}: the CD could not be listed")],
            );
            return;
        }
    };
    out.fields(
        "VOL",
        &[
            lun.to_string(),
            "0".into(),
            "ISO".into(),
            format!(
                "{}{}",
                vol.tree,
                if vol.bootable { " · bootable" } else { "" }
            ),
            "ISO9660".into(),
            "16".into(),
            (vol.sectors * 4).to_string(),
            vol.volume_id.clone(),
        ],
    );
    let listing = iso9660::list(&mut sec, &vol, &iso9660::Limits::default(), &mut |e| {
        out.fields(
            "FILE",
            &[
                lun.to_string(),
                "0".into(),
                e.path,
                e.dir.to_string(),
                e.size.to_string(),
                e.hidden.to_string(),
                "false".into(),
                e.modified.unwrap_or_default(),
                e.flags.join(","),
            ],
        )
    });
    for n in &listing.notes {
        out.fields("NOTE", &[format!("unit {lun}: {n}")]);
    }
    if listing.truncated {
        out.fields(
            "INCOMPLETE",
            &[format!("unit {lun}: the CD listing was cut short")],
        );
    }
}

/// Reads one mass-storage interface: every logical unit's identity and size, then its
/// partitions and file list (diskfs, bounded). Lines: DISK, VOL, FILE, NOTE.
pub fn scan(m: Msc, out: &Out, stop: &AtomicBool, defender: bool) {
    use super::diskfs::{Found, Limits};
    // GET MAX LUN (class request, control IN); a stall means one unit.
    let max_lun = control(out, m.h(), 0x08, 0xA1, 0xFE, 0, m.iface as u16, 1)
        .and_then(|b| b.first().copied())
        .unwrap_or(0)
        .min(7);
    out.line(
        "STATUS",
        &format!(
            "storage interface {}: {} unit(s), reading with read-only SCSI commands",
            m.iface,
            max_lun + 1
        ),
    );
    for lun in 0..=max_lun {
        if stop.load(Ordering::Acquire) {
            return;
        }
        let mut d = Disk::new(m, lun, out, stop);
        let opened = d.open();
        let u = d.unit.clone();
        out.fields(
            "DISK",
            &[
                lun.to_string(),
                u.vendor.clone(),
                u.product.clone(),
                u.revision.clone(),
                u.blocks.to_string(),
                u.block_size.to_string(),
                u.device_type.to_string(),
                u.removable.to_string(),
                opened.as_ref().err().cloned().unwrap_or_default(),
            ],
        );
        if opened.is_err() {
            continue;
        }
        if u.device_type == 0x05 {
            // An emulated CD-ROM: the classic way to put an autorun launcher in front of the
            // user. Listed with the ISO 9660 / Joliet reader, same read-only READ commands.
            scan_cd(&mut d, lun, out);
            continue;
        }
        if u.device_type != 0 {
            out.fields(
                "NOTE",
                &[format!(
                    "unit {lun} is not a disk (SCSI type {:#04x}); its contents are not read",
                    u.device_type
                )],
            );
            continue;
        }
        let limits = Limits {
            max_entries: 5_000,
            max_depth: 16,
            max_read_bytes: 64 << 20,
            // Times more than a day in the future are flagged as forged.
            now_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs() as i64),
        };
        // Whether the listing was cut short, from facts this side can count, not only from the
        // parser's note text.
        let mut entries = 0usize;
        let mut cut_short: Option<String> = None;
        let mut emit = |f: Found| match f {
            Found::Volume(v) => {
                out.fields(
                    "VOL",
                    &[
                        lun.to_string(),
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
                // What the partition table and the file system say about it, in order.
                for (k, val) in v.meta.iter().take(64) {
                    out.fields(
                        "VMETA",
                        &[
                            lun.to_string(),
                            v.index.to_string(),
                            k.to_string(),
                            val.clone(),
                        ],
                    );
                }
            }
            Found::Gap(g) => out.fields(
                "GAP",
                &[
                    lun.to_string(),
                    g.start_lba.to_string(),
                    g.sectors.to_string(),
                    g.kind.to_string(),
                    g.nonzero.to_string(),
                    g.sampled_bytes.to_string(),
                ],
            ),
            Found::Entry(e) => {
                // Deleted entries have their own cap; only live ones count toward the limit.
                if !e.deleted {
                    entries += 1;
                }
                out.fields(
                    "FILE",
                    &[
                        lun.to_string(),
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
            Found::Note(n) => out.fields("NOTE", &[format!("unit {lun}: {n}")]),
        };
        // Hostile data parsed in an elevated process: safe Rust, and a panic only ends this scan.
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            super::diskfs::scan(&mut d, &limits, &mut emit)
        }));
        drop(emit);
        let mut why = cut_short;
        if r.is_err() {
            out.fields(
                "NOTE",
                &[format!("unit {lun}: the file system could not be parsed")],
            );
            why.get_or_insert_with(|| "the parser stopped on malformed data".into());
        }
        if d.read_errors > 0 {
            why.get_or_insert_with(|| format!("{} read(s) failed", d.read_errors));
        }
        if stop.load(Ordering::Acquire) {
            why.get_or_insert_with(|| "stopped before the listing finished".into());
        }
        if entries >= limits.max_entries {
            why.get_or_insert_with(|| format!("stopped at the {}-entry limit", limits.max_entries));
        }
        if d.read_bytes + super::diskfs::READ_CHUNK_BYTES >= limits.max_read_bytes {
            why.get_or_insert_with(|| "the read budget ran out".into());
        }
        if let Some(why) = why {
            out.fields(
                "INCOMPLETE",
                &[format!("unit {lun}: listing cut short: {why}")],
            );
        }
        out.line(
            "STATUS",
            &format!("unit {lun}: listing done, {} KiB read", d.read_bytes / 1024),
        );
        if defender && !stop.load(Ordering::Acquire) {
            super::defender::scan_unit(&mut d, lun, out, stop);
        }
    }
}
