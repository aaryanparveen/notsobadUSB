//! USB mass storage: SCSI commands over Bulk-Only Transport, through WinUSB.
//!
//! A flash drive says nothing until the host asks, so the capture asks: what it is (INQUIRY),
//! how big (READ CAPACITY) and what is on it (READ). `Cmd` is the whole read command set; there
//! is no way to build a write, a format or a vendor command with it, and [`Disk::command`] takes
//! nothing else. Scanning only ever sends 31-byte command wrappers built from a `Cmd` on the
//! bulk OUT pipe.
//!
//! Writing is a separate, narrower door used only by the Format command (`format.rs`):
//! [`WriteCmd`] (WRITE(10), WRITE(16), SYNCHRONIZE CACHE(10)) is sent only by a [`Writer`], and
//! a `Writer` comes only from [`Disk::writer`], which wants a [`WriteConsent`] equal to what the
//! device reported when it was opened and asks the device again before handing one out.
//!
//! Spec: USB Mass Storage Class, Bulk-Only Transport 1.0; SCSI SPC-4 / SBC-3.

use super::capture::{Out, control};
use super::format::BlockWriter;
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

/// The only SCSI commands that change the medium. Not part of [`Cmd`]: only a [`Writer`] sends
/// them, through the data-out path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteCmd {
    Write10 {
        lba: u32,
        blocks: u16,
    },
    Write16 {
        lba: u64,
        blocks: u32,
    },
    /// The whole medium (LBA 0, 0 blocks).
    SynchronizeCache10,
}

impl WriteCmd {
    /// The command block and how many bytes the host sends with it.
    fn cdb(self, block_size: u32) -> (Vec<u8>, u64) {
        match self {
            WriteCmd::Write10 { lba, blocks } => {
                let mut c = vec![0u8; 10];
                c[0] = 0x2A;
                c[2..6].copy_from_slice(&lba.to_be_bytes());
                c[7..9].copy_from_slice(&blocks.to_be_bytes());
                (c, u64::from(blocks) * u64::from(block_size))
            }
            WriteCmd::Write16 { lba, blocks } => {
                let mut c = vec![0u8; 16];
                c[0] = 0x8A;
                c[2..10].copy_from_slice(&lba.to_be_bytes());
                c[10..14].copy_from_slice(&blocks.to_be_bytes());
                (c, u64::from(blocks) * u64::from(block_size))
            }
            WriteCmd::SynchronizeCache10 => (vec![0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0),
        }
    }
}

/// Builds a Command Block Wrapper (31 bytes, little-endian fields). The direction flag says
/// data-in only for a read with a data phase; anything else is 0x00 (data-out, or no data).
fn wrap(tag: u32, lun: u8, cdb: &[u8], len: u32, data_in: bool) -> [u8; 31] {
    let mut w = [0u8; 31];
    w[0..4].copy_from_slice(b"USBC");
    w[4..8].copy_from_slice(&tag.to_le_bytes());
    w[8..12].copy_from_slice(&len.to_le_bytes());
    w[12] = if data_in && len > 0 { 0x80 } else { 0 };
    w[13] = lun & 0x0F;
    w[14] = cdb.len() as u8;
    w[15..15 + cdb.len()].copy_from_slice(cdb);
    w
}

/// The wrapper for a read command: data-in (or no data).
fn cbw(tag: u32, lun: u8, cmd: Cmd, block_size: u32) -> [u8; 31] {
    let (cdb, len) = cmd.cdb(block_size);
    wrap(tag, lun, &cdb, len, true)
}

/// The wrapper for a write command: data-out (or no data). `None` when its data length does
/// not fit the wrapper's 32-bit field.
fn cbw_out(tag: u32, lun: u8, cmd: WriteCmd, block_size: u32) -> Option<[u8; 31]> {
    let (cdb, len) = cmd.cdb(block_size);
    Some(wrap(tag, lun, &cdb, u32::try_from(len).ok()?, false))
}

/// Pipe timeout for reads: media can take a moment to spin up or answer.
const READ_TIMEOUT_MS: u32 = 5_000;
/// Pipe timeout while a listed unit is read twice (`read_twice`): it has just answered the
/// same reads, and the probe has a time limit of its own.
const PROBE_TIMEOUT_MS: u32 = 1_500;
/// Pipe timeout while a [`Writer`] exists: flash programming and cache flushes can take long.
const WRITE_TIMEOUT_MS: u32 = 30_000;
/// Most bytes per bulk OUT transfer in a data-out phase.
const OUT_CHUNK: usize = 64 * 1024;
/// Most data bytes per WRITE command (what Windows' own storage driver sends by default).
const WRITE_MAX_BYTES: usize = 64 * 1024;
/// Write data kept in the packet log per data-out transfer (a wipe writes the whole disk).
const OUT_LOG_BYTES: usize = 64;

/// What the user was shown and confirmed before a write. [`Disk::writer`] wants it equal to what
/// INQUIRY and READ CAPACITY reported when the unit was opened, field by field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteConsent {
    pub blocks: u64,
    pub block_size: u32,
    pub vendor: String,
    pub product: String,
}

/// The fields of `got` that differ from `want`, described; `None` when they are equal.
fn consent_diff(want: &WriteConsent, got: &WriteConsent) -> Option<String> {
    let mut d = Vec::new();
    if want.vendor != got.vendor {
        d.push(format!(
            "vendor {:?}, device says {:?}",
            want.vendor, got.vendor
        ));
    }
    if want.product != got.product {
        d.push(format!(
            "product {:?}, device says {:?}",
            want.product, got.product
        ));
    }
    if want.blocks != got.blocks {
        d.push(format!(
            "{} blocks, device says {}",
            want.blocks, got.blocks
        ));
    }
    if want.block_size != got.block_size {
        d.push(format!(
            "{}-byte blocks, device says {}",
            want.block_size, got.block_size
        ));
    }
    (!d.is_empty()).then(|| d.join("; "))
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

/// The id a logical unit goes by in every line the reader sends (DISK, VOL, VMETA, GAP, FILE,
/// AV, AVOK, AVDONE, AVSKIP): `(interface number << 8) | LUN`. Two mass-storage interfaces on
/// one device each have a LUN 0; the id keeps them apart.
pub fn unit_id(iface: u8, lun: u8) -> u16 {
    (u16::from(iface) << 8) | u16::from(lun)
}

/// A unit id as people read it: "unit 2" on interface 0, "unit 1:0" (interface 1, LUN 0)
/// elsewhere. The app formats it the same way.
pub fn unit_name(id: u16) -> String {
    match id >> 8 {
        0 => format!("unit {}", id & 0xFF),
        i => format!("unit {i}:{}", id & 0xFF),
    }
}

/// SCSI peripheral device types read as disks: direct access (0x00), optical memory (0x07)
/// and simplified direct access / RBC (0x0E). Windows mounts all three as disks.
pub fn is_disk_type(t: u8) -> bool {
    matches!(t, 0x00 | 0x07 | 0x0E)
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
        let d = Disk {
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
        };
        d.set_timeouts(READ_TIMEOUT_MS);
        d
    }

    /// Generous, never forever.
    fn set_timeouts(&self, ms: u32) {
        for p in [self.msc.bulk_in, self.msc.bulk_out] {
            unsafe {
                WinUsb_SetPipePolicy(
                    self.msc.h(),
                    p,
                    PIPE_TRANSFER_TIMEOUT,
                    4,
                    &ms as *const u32 as *const _,
                )
            };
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

    /// The data-out phase: `data` to bulk OUT in chunks. `Ok((sent, stalled))`; a stall is
    /// cleared and ends the phase early (the status that follows says why).
    fn write_data(&self, data: &[u8]) -> Result<(usize, bool), String> {
        let mut sent = 0usize;
        for chunk in data.chunks(OUT_CHUNK) {
            self.out.pkt_capped(
                "out",
                self.msc.bulk_out,
                "bulk",
                0x08,
                None,
                chunk,
                OUT_LOG_BYTES,
            );
            let mut n = 0u32;
            let ok = unsafe {
                WinUsb_WritePipe(
                    self.msc.h(),
                    self.msc.bulk_out,
                    chunk.as_ptr(),
                    chunk.len() as u32,
                    &mut n,
                    std::ptr::null(),
                )
            } != 0;
            if !ok {
                let e = last();
                // 31 = ERROR_GEN_FAILURE: the device stalled the data. Clear it, go to the status.
                if e == 31 {
                    unsafe { WinUsb_ResetPipe(self.msc.h(), self.msc.bulk_out) };
                    return Ok((sent, true));
                }
                return Err(format!("data not accepted (error {e})"));
            }
            sent += n as usize;
            if (n as usize) < chunk.len() {
                return Ok((sent, false));
            }
        }
        Ok((sent, false))
    }

    /// One write command: wrapper out, data out, status in. Private: only a [`Writer`] calls
    /// it. Anything short of a passed status with every byte taken (residue 0) is an `Err`; a
    /// broken exchange gets reset recovery first.
    fn command_out(&mut self, cmd: WriteCmd, data: &[u8]) -> Result<(), String> {
        if self.stop.load(Ordering::Acquire) {
            return Err("stopped".into());
        }
        let bs = self.unit.block_size;
        let (_, len) = cmd.cdb(bs);
        if len != data.len() as u64 {
            return Err(format!(
                "{} data bytes for a {len}-byte command",
                data.len()
            ));
        }
        self.tag = self.tag.wrapping_add(1);
        let tag = self.tag;
        let w = cbw_out(tag, self.lun, cmd, bs).ok_or("write too large for one command")?;
        if let Err(e) = self.write(&w) {
            self.reset();
            return Err(format!("{e} (reset)"));
        }
        let (sent, stalled) = if data.is_empty() {
            (0, false)
        } else {
            match self.write_data(data) {
                Ok(r) => r,
                Err(e) => {
                    self.reset();
                    return Err(format!("{e} (reset)"));
                }
            }
        };
        // The status; a stalled status endpoint is cleared and asked once more.
        let b = match self.read(13) {
            Ok(Some(b)) => Some(b),
            Ok(None) => self.read(13).ok().map(Option::unwrap_or_default),
            Err(_) => None,
        };
        let Some((_, residue, status)) = b.as_deref().and_then(csw).filter(|s| s.0 == tag) else {
            self.reset();
            return Err("the device broke the command/status exchange (reset)".into());
        };
        match status {
            0 if residue == 0 && !stalled && sent == data.len() => Ok(()),
            0 => Err(format!(
                "the device took {sent} of {} bytes{} and reported a residue of {residue}",
                data.len(),
                if stalled { " (stalled)" } else { "" }
            )),
            1 => Err("command failed".into()),
            _ => {
                self.reset();
                Err("phase error (reset)".into())
            }
        }
    }

    /// Write access to this unit, for a user who confirmed exactly this device. `confirm` must
    /// equal what INQUIRY and READ CAPACITY reported when the unit was opened, and the device is
    /// asked both again now: a unit never opened, not a disk, or answering differently from
    /// what the user confirmed is refused.
    pub fn writer(&mut self, confirm: &WriteConsent) -> Result<Writer<'_, 'a>, String> {
        let u = &self.unit;
        if u.blocks == 0 {
            return Err("the unit was not opened; there is nothing to confirm against".into());
        }
        if u.device_type != 0 {
            return Err(format!(
                "unit {} is not a disk (SCSI type {:#04x}); refusing to write",
                u.lun, u.device_type
            ));
        }
        let opened = WriteConsent {
            blocks: u.blocks,
            block_size: u.block_size,
            vendor: u.vendor.clone(),
            product: u.product.clone(),
        };
        if let Some(d) = consent_diff(confirm, &opened) {
            return Err(format!(
                "the device is not the one that was confirmed (confirmed {d}); nothing written"
            ));
        }
        // Ask again: the medium or the device behind this handle may have changed since.
        let q = self.inquiry()?;
        let (blocks, block_size) = self.read_capacity()?;
        let now = WriteConsent {
            blocks,
            block_size,
            vendor: q.vendor,
            product: q.product,
        };
        if q.device_type != 0 {
            return Err("the unit no longer reports itself as a disk; nothing written".into());
        }
        if let Some(d) = consent_diff(confirm, &now) {
            return Err(format!(
                "the device changed since it was confirmed (confirmed {d}); nothing written"
            ));
        }
        self.set_timeouts(WRITE_TIMEOUT_MS);
        Ok(Writer {
            disk: self,
            written_bytes: 0,
            sync_unsupported: false,
        })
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
                    (7, _) => "write protected",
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

    /// INQUIRY: the unit as it is now, with type, removable flag, vendor, product and revision
    /// from the reply (size fields copied from what is known).
    fn inquiry(&mut self) -> Result<Unit, String> {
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
        let mut u = self.unit.clone();
        u.device_type = q.first().map(|b| b & 0x1F).unwrap_or(0x1F);
        u.removable = q.get(1).is_some_and(|b| b & 0x80 != 0);
        u.vendor = txt(8..16);
        u.product = txt(16..32);
        u.revision = txt(32..36);
        Ok(u)
    }

    /// READ CAPACITY(10), and (16) when the medium is too big for it: (blocks, block size).
    fn read_capacity(&mut self) -> Result<(u64, u32), String> {
        let c = self.command(Cmd::ReadCapacity10)?;
        if c.len() < 8 {
            return Err("short READ CAPACITY reply".into());
        }
        let last_lba = u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as u64;
        let bs = u32::from_be_bytes([c[4], c[5], c[6], c[7]]);
        if last_lba != 0xFFFF_FFFF {
            return Ok((last_lba + 1, bs));
        }
        let c = self.command(Cmd::ReadCapacity16)?;
        if c.len() < 12 {
            return Err("short READ CAPACITY(16) reply".into());
        }
        let mut l = [0u8; 8];
        l.copy_from_slice(&c[0..8]);
        Ok((
            u64::from_be_bytes(l).saturating_add(1),
            u32::from_be_bytes([c[8], c[9], c[10], c[11]]),
        ))
    }

    /// INQUIRY, TEST UNIT READY (a few tries) and READ CAPACITY. `Err` with why it can't be read.
    pub fn open(&mut self) -> Result<(), String> {
        self.unit = self.inquiry()?;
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
        let (blocks, bs) = self.read_capacity()?;
        if !(512..=4096).contains(&bs) || !bs.is_power_of_two() {
            return Err(format!("unusual block size {bs}"));
        }
        self.unit.block_size = bs;
        self.unit.blocks = blocks;
        Ok(())
    }
}

/// Write access to one opened, confirmed unit (see [`Disk::writer`]): WRITE(10), WRITE(16) and
/// SYNCHRONIZE CACHE(10), nothing else; reads go to the same unit. Dropping it puts the read
/// timeouts back.
pub struct Writer<'w, 'a> {
    disk: &'w mut Disk<'a>,
    /// Bytes the device acknowledged (passed status, residue 0).
    pub written_bytes: u64,
    /// The device refused SYNCHRONIZE CACHE as an illegal request (many flash drives do, as
    /// they write through); `sync()` then succeeded without a flush.
    pub sync_unsupported: bool,
}

impl Writer<'_, '_> {
    /// What INQUIRY and READ CAPACITY said, as confirmed.
    pub fn unit(&self) -> &Unit {
        &self.disk.unit
    }

    /// `e` from a failed command, with the sense data when the device reported a failure.
    fn why(&mut self, e: String) -> String {
        if e == "command failed" {
            format!("{e}, {}", self.disk.sense())
        } else {
            e
        }
    }
}

impl Drop for Writer<'_, '_> {
    fn drop(&mut self) {
        self.disk.set_timeouts(READ_TIMEOUT_MS);
    }
}

impl super::diskfs::Blocks for Writer<'_, '_> {
    fn block_size(&self) -> u32 {
        self.disk.unit.block_size
    }
    fn blocks(&self) -> u64 {
        self.disk.unit.blocks
    }
    fn read(&mut self, lba: u64, count: u32) -> Result<Vec<u8>, String> {
        super::diskfs::Blocks::read(&mut *self.disk, lba, count)
    }
}

impl BlockWriter for Writer<'_, '_> {
    /// Whole blocks at `lba`, at most 64 KiB per WRITE command; WRITE(16) only past the 32-bit
    /// LBA range. Stops at the first failed command.
    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), String> {
        let bs = self.disk.unit.block_size as usize;
        if data.is_empty() || data.len() % bs != 0 {
            return Err(format!(
                "{} bytes is not a whole number of {bs}-byte blocks",
                data.len()
            ));
        }
        let count = (data.len() / bs) as u64;
        let end = lba.checked_add(count).ok_or("write past the end")?;
        if end > self.disk.unit.blocks {
            return Err(format!(
                "write past the end (LBA {lba}, {count} blocks; the device has {})",
                self.disk.unit.blocks
            ));
        }
        let per = (WRITE_MAX_BYTES / bs).max(1);
        let mut at = lba;
        for chunk in data.chunks(per * bs) {
            let n = (chunk.len() / bs) as u32;
            let cmd = if at + n as u64 <= u32::MAX as u64 {
                WriteCmd::Write10 {
                    lba: at as u32,
                    blocks: n as u16,
                }
            } else {
                WriteCmd::Write16 { lba: at, blocks: n }
            };
            if let Err(e) = self.disk.command_out(cmd, chunk) {
                let why = self.why(e);
                return Err(format!("WRITE at LBA {at}: {why}"));
            }
            self.written_bytes += chunk.len() as u64;
            at += n as u64;
        }
        Ok(())
    }

    /// SYNCHRONIZE CACHE(10) over the whole medium. A device that rejects it as an illegal
    /// request has no cache to flush through this command: noted in `sync_unsupported`, `Ok`.
    fn sync(&mut self) -> Result<(), String> {
        match self.disk.command_out(WriteCmd::SynchronizeCache10, &[]) {
            Ok(()) => Ok(()),
            Err(e) if e == "command failed" => {
                let s = self.disk.sense();
                if s.starts_with("sense 5/") {
                    self.sync_unsupported = true;
                    Ok(())
                } else {
                    Err(format!("SYNCHRONIZE CACHE: {e}, {s}"))
                }
            }
            Err(e) => Err(format!("SYNCHRONIZE CACHE: {e}")),
        }
    }

    /// READ CAPACITY again.
    fn capacity(&mut self) -> Option<(u64, u32)> {
        self.disk.read_capacity().ok()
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

    /// Every opcode in SPC-4/SBC-3 that writes the medium or changes the device's settings.
    const WRITING_OPCODES: &[u8] = &[
        0x04, // FORMAT UNIT
        0x07, // REASSIGN BLOCKS
        0x0A, // WRITE(6)
        0x15, // MODE SELECT(6)
        0x2A, // WRITE(10)
        0x2E, // WRITE AND VERIFY(10)
        0x35, // SYNCHRONIZE CACHE(10)
        0x3B, // WRITE BUFFER
        0x3F, // WRITE LONG(10)
        0x41, // WRITE SAME(10)
        0x42, // UNMAP
        0x55, // MODE SELECT(10)
        0x89, // COMPARE AND WRITE
        0x8A, // WRITE(16)
        0x8E, // WRITE AND VERIFY(16)
        0x91, // SYNCHRONIZE CACHE(16)
        0x93, // WRITE SAME(16)
        0x9F, // SERVICE ACTION OUT(16) (WRITE LONG(16))
        0xAA, // WRITE(12)
        0xAE, // WRITE AND VERIFY(12)
        0xB5, // SECURITY PROTOCOL OUT
    ];

    /// The opcode each read command must produce. Exhaustive on purpose (no `_` arm): a new
    /// `Cmd` variant does not compile until it is classified here.
    fn read_opcode(c: Cmd) -> u8 {
        match c {
            Cmd::TestUnitReady => 0x00,
            Cmd::RequestSense => 0x03,
            Cmd::Inquiry => 0x12,
            Cmd::ReadCapacity10 => 0x25,
            Cmd::ReadCapacity16 => 0x9E,
            Cmd::Read10 { .. } => 0x28,
            Cmd::Read16 { .. } => 0x88,
        }
    }

    #[test]
    fn read_commands_cannot_express_a_write() {
        let mut all = vec![
            Cmd::TestUnitReady,
            Cmd::RequestSense,
            Cmd::Inquiry,
            Cmd::ReadCapacity10,
            Cmd::ReadCapacity16,
        ];
        for lba in [0u64, 1, 0xFFFF_FFFF, 1 << 40, u64::MAX] {
            for blocks in [0u32, 1, 0xFFFF, u32::MAX] {
                all.push(Cmd::Read10 {
                    lba: lba as u32,
                    blocks: blocks as u16,
                });
                all.push(Cmd::Read16 { lba, blocks });
            }
        }
        for bs in [512, 4096] {
            for &c in &all {
                let w = cbw(1, 0, c, bs);
                assert_eq!(w[15], read_opcode(c), "{c:?}");
                assert!(!WRITING_OPCODES.contains(&w[15]), "{c:?}");
                // READ CAPACITY(16) is SERVICE ACTION IN with the READ CAPACITY action.
                if w[15] == 0x9E {
                    assert_eq!(w[16], 0x10);
                }
                let len = u32::from_le_bytes([w[8], w[9], w[10], w[11]]);
                assert!(w[12] == 0x80 || (w[12] == 0 && len == 0), "{c:?}");
            }
        }
        // And the two command sets do not overlap.
        for c in [
            WriteCmd::Write10 { lba: 0, blocks: 1 },
            WriteCmd::Write16 { lba: 0, blocks: 1 },
            WriteCmd::SynchronizeCache10,
        ] {
            let op = cbw_out(1, 0, c, 512).unwrap()[15];
            assert!(WRITING_OPCODES.contains(&op), "{c:?}");
            assert!(all.iter().all(|&r| read_opcode(r) != op), "{c:?}");
        }
    }

    #[test]
    fn write_wrappers_are_data_out() {
        let w = cbw_out(
            9,
            1,
            WriteCmd::Write10 {
                lba: 0x0A0B_0C0D,
                blocks: 128,
            },
            512,
        )
        .unwrap();
        assert_eq!(&w[0..4], b"USBC");
        assert_eq!(u32::from_le_bytes([w[4], w[5], w[6], w[7]]), 9);
        assert_eq!(u32::from_le_bytes([w[8], w[9], w[10], w[11]]), 65_536);
        assert_eq!(w[12], 0x00, "data-out");
        assert_eq!(w[13], 1);
        assert_eq!(w[14], 10);
        assert_eq!(&w[15..25], &[0x2A, 0, 0x0A, 0x0B, 0x0C, 0x0D, 0, 0, 128, 0]);
        assert!(w[25..].iter().all(|&b| b == 0));

        let w = cbw_out(
            2,
            0,
            WriteCmd::Write16 {
                lba: 0x0102_0304_0506,
                blocks: 16,
            },
            4096,
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes([w[8], w[9], w[10], w[11]]), 65_536);
        assert_eq!(w[12], 0x00, "data-out");
        assert_eq!(w[14], 16);
        assert_eq!(
            &w[15..31],
            &[0x8A, 0, 0, 0, 1, 2, 3, 4, 5, 6, 0, 0, 0, 16, 0, 0]
        );

        let w = cbw_out(3, 0, WriteCmd::SynchronizeCache10, 512).unwrap();
        assert_eq!(u32::from_le_bytes([w[8], w[9], w[10], w[11]]), 0);
        assert_eq!(w[12], 0x00, "no data");
        assert_eq!(w[14], 10);
        assert_eq!(&w[15..25], &[0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        // A data length the wrapper cannot carry is refused, never truncated.
        assert!(
            cbw_out(
                1,
                0,
                WriteCmd::Write16 {
                    lba: 0,
                    blocks: u32::MAX
                },
                4096
            )
            .is_none()
        );
    }

    #[test]
    fn consent_must_match_field_by_field() {
        let a = WriteConsent {
            blocks: 1000,
            block_size: 512,
            vendor: "Acme".into(),
            product: "Stick".into(),
        };
        assert_eq!(consent_diff(&a, &a.clone()), None);
        for b in [
            WriteConsent {
                blocks: 1001,
                ..a.clone()
            },
            WriteConsent {
                block_size: 4096,
                ..a.clone()
            },
            WriteConsent {
                vendor: "acme".into(),
                ..a.clone()
            },
            WriteConsent {
                product: "Stick ".into(),
                ..a.clone()
            },
        ] {
            assert!(consent_diff(&a, &b).is_some(), "{b:?}");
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

/// Most notes naming files whose Rock Ridge name differs from the name Windows shows.
const MAX_ALT_NAME_NOTES: usize = 1000;
/// Most INCOMPLETE lines per unit (the first reasons; the rest are counted).
const MAX_INCOMPLETE_LINES: usize = 256;

/// Lists an emulated CD (2048-byte blocks, or an ISO image on 512-byte media) under the names
/// Windows shows: Joliet when the disc has it, else the primary ISO 9660 names (Windows ignores
/// Rock Ridge). Lines: VOL, FILE, NOTE, INCOMPLETE, STATUS. Whatever keeps the listing from
/// matching what Windows would show is an INCOMPLETE line, not only a note: a UDF tree (Windows
/// mounts that side of a bridge disc and it is not parsed here), a folder that could not be read
/// or was cut, an over-long path, a read error, a parser panic, a stop.
fn scan_cd(d: &mut Disk, unit: u16, out: &Out) {
    let name = unit_name(unit);
    let stop = d.stop;
    // Hostile data parsed in an elevated process: safe Rust, and a panic only ends this listing.
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| list_cd(d, unit, out)));
    let mut why = match r {
        Ok(w) => w,
        Err(_) => {
            out.fields("NOTE", &[format!("{name}: the CD could not be parsed")]);
            vec!["the parser stopped on malformed data".to_string()]
        }
    };
    if d.read_errors > 0 {
        why.push(format!("{} read(s) failed", d.read_errors));
    }
    if stop.load(Ordering::Acquire) {
        why.push("stopped before the listing finished".into());
    }
    incomplete_lines(out, &name, "CD listing cut short", &why);
    out.line(
        "STATUS",
        &format!("{name}: listing done, {} KiB read", d.read_bytes / 1024),
    );
}

/// One INCOMPLETE line per reason (at most [`MAX_INCOMPLETE_LINES`], then a count).
fn incomplete_lines(out: &Out, name: &str, what: &str, why: &[String]) {
    for w in why.iter().take(MAX_INCOMPLETE_LINES) {
        out.fields("INCOMPLETE", &[format!("{name}: {what}: {w}")]);
    }
    if why.len() > MAX_INCOMPLETE_LINES {
        out.fields(
            "INCOMPLETE",
            &[format!(
                "{name}: {what}: {} more reason(s)",
                why.len() - MAX_INCOMPLETE_LINES
            )],
        );
    }
}

/// The CD listing itself. Returns why it does not show everything Windows would (empty when
/// it does).
fn list_cd(d: &mut Disk, unit: u16, out: &Out) -> Vec<String> {
    use super::diskfs::Blocks;
    use super::iso9660;
    let name = unit_name(unit);
    let mut why = Vec::new();
    let bs = d.unit.block_size;
    let mut sec = |lba: u64, n: u32| -> Result<Vec<u8>, String> {
        match bs {
            2048 => Blocks::read(&mut *d, lba, n),
            512 => Blocks::read(
                &mut *d,
                lba.checked_mul(4).ok_or("sector out of range")?,
                n.checked_mul(4).ok_or("read too large")?,
            ),
            other => Err(format!("block size {other}")),
        }
    };
    let vol = match iso9660::open(&mut sec) {
        Ok(v) => v,
        Err(e) => {
            out.fields("NOTE", &[format!("{name}: no ISO 9660 volume: {e}")]);
            why.push(format!("the CD could not be listed ({e})"));
            return why;
        }
    };
    out.fields(
        "VOL",
        &[
            unit.to_string(),
            "0".into(),
            "ISO".into(),
            format!(
                "{}{}{}",
                vol.tree,
                if vol.udf { " · UDF bridge" } else { "" },
                if vol.bootable { " · bootable" } else { "" }
            ),
            "ISO9660".into(),
            "0".into(),
            // In device blocks, like every other VOL line.
            (vol.sectors.saturating_mul(iso9660::SECTOR) / u64::from(bs.max(512))).to_string(),
            vol.volume_id.clone(),
        ],
    );
    if vol.udf {
        out.fields(
            "NOTE",
            &[format!(
                "{name}: the disc also carries a UDF file system. Windows shows that side of it, \
                 which is not read here: files only the UDF tree holds are not listed"
            )],
        );
        why.push("UDF tree not listed".into());
    }
    if let Some(w) = &vol.descriptors_incomplete {
        why.push(w.clone());
    }
    if vol.rock_ridge {
        out.fields(
            "NOTE",
            &[format!(
                "{name}: Rock Ridge names present; files are listed under the ISO 9660 names \
                 Windows shows"
            )],
        );
    }
    let mut alt = 0usize;
    let listing = iso9660::list(&mut sec, &vol, &iso9660::Limits::default(), &mut |e| {
        let mut flags = e.flags.clone();
        if let Some(rr) = &e.rr_name {
            flags.push("alt-name");
            alt += 1;
            if alt <= MAX_ALT_NAME_NOTES {
                out.fields(
                    "NOTE",
                    &[format!(
                        "{name}: {}: Linux and macOS show it as \"{rr}\" (its Rock Ridge name)",
                        e.path
                    )],
                );
            }
        }
        out.fields(
            "FILE",
            &[
                unit.to_string(),
                "0".into(),
                e.path,
                e.dir.to_string(),
                e.size.to_string(),
                e.hidden.to_string(),
                "false".into(),
                e.modified.unwrap_or_default(),
                flags.join(","),
            ],
        )
    });
    if alt > MAX_ALT_NAME_NOTES {
        out.fields(
            "NOTE",
            &[format!(
                "{name}: {} more file(s) have a different Rock Ridge name",
                alt - MAX_ALT_NAME_NOTES
            )],
        );
    }
    for n in &listing.notes {
        out.fields("NOTE", &[format!("{name}: {n}")]);
    }
    why.extend(listing.incomplete.iter().cloned());
    if listing.truncated && listing.incomplete.is_empty() {
        why.push("the CD listing was cut short".into());
    }
    why
}

/// Reads one mass-storage interface: every logical unit's identity and size, then its
/// partitions and file list (diskfs, bounded). Lines: DISK, VOL, VMETA, GAP, FILE, NOTE,
/// INCOMPLETE, STATUS; with `defender`, for every unit either the scan's lines (AV, AVOK,
/// AVDONE) or AVSKIP saying why it was not scanned. Every line names its unit by [`unit_id`],
/// and every unit that could not be read in full gets an INCOMPLETE line.
pub fn scan(m: Msc, out: &Out, stop: &AtomicBool, defender: bool, offer_format: bool) {
    // GET MAX LUN (class request, control IN); a stall means one unit. A CBW addresses 16.
    let reported = control(out, m.h(), 0x08, 0xA1, 0xFE, 0, m.iface as u16, 1)
        .and_then(|b| b.first().copied())
        .unwrap_or(0);
    let max_lun = reported.min(15);
    out.line(
        "STATUS",
        &format!(
            "storage interface {}: {} unit(s), reading with read-only SCSI commands",
            m.iface,
            max_lun + 1
        ),
    );
    if reported > 15 {
        out.fields(
            "NOTE",
            &[format!(
                "storage interface {}: claims {} units; a command can address only 16",
                m.iface,
                u16::from(reported) + 1
            )],
        );
    }
    for lun in 0..=max_lun {
        if !read_unit(m, lun, max_lun, out, stop, defender, offer_format) {
            return;
        }
    }
    // Then wait for a confirmed format of one of this interface's units (capture only); this
    // thread owns the interface's pipes, so nothing else talks to the device meanwhile.
    if offer_format {
        serve_formats(m, out, stop, defender);
    }
}

// ---------------------------------------------------------------- format (capture only)
//
// A unit is offered for formatting with a one-time code once it has been read; the app sends
// "FORMAT <code> <unit> <blocks> <block size> <label hex> <wipe|quick>" on the helper's stdin
// (an anonymous pipe only the elevated app holds) after you confirmed it. The thread that owns
// the interface's pipes runs it, at most once per capture, after re-reading the unit's identity.

/// What was read when a unit was offered, kept by its code.
struct Offer {
    code: String,
    unit: u16,
    blocks: u64,
    block_size: u32,
    vendor: String,
    product: String,
}

/// A confirmed request, as the app sent it.
pub struct FormatRequest {
    code: String,
    unit: u16,
    blocks: u64,
    block_size: u32,
    label: String,
    wipe: bool,
}

static OFFERS: std::sync::Mutex<Vec<Offer>> = std::sync::Mutex::new(Vec::new());
/// Content reads waiting for their interface's thread. A newer preview replaces an older one;
/// exports and scans queue.
static READS: std::sync::Mutex<Vec<ReadRequest>> = std::sync::Mutex::new(Vec::new());

/// What the app asked for, on one listed file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReadKind {
    /// The first PREVIEW_BYTES, for the Files tab.
    Preview,
    /// The whole file, streamed to where you chose to save it (no size limit).
    Export,
    /// Defender scans it (no size limit; files of one unit are scanned together).
    Scan,
    /// Defender scans every file of the unit (you pressed its button).
    ScanUnit,
}

/// "READ|EXPORT <id> <unit> <volume> <path hex>" or "SCAN <unit> <volume> <path hex>".
pub struct ReadRequest {
    pub kind: ReadKind,
    /// 16 hex digits from the app: the content lines carry it, so they can't be taken for
    /// another request's.
    id: String,
    unit: u16,
    volume: usize,
    path: String,
    /// The deleted entry of that path (a live and a deleted one can share it).
    deleted: bool,
}

/// At most this much of a file is read for a preview.
pub const PREVIEW_BYTES: usize = 64 * 1024;

fn unhex_path(hex: &str) -> Option<String> {
    if hex.is_empty() || hex.len() > 16_384 || hex.len() % 2 != 0 {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect();
    String::from_utf8(bytes?).ok()
}

pub fn parse_read(line: &str) -> Option<ReadRequest> {
    let f: Vec<&str> = line.split(' ').collect();
    let (kind, id, unit, volume, hex, which) = match f.as_slice() {
        ["READ", id, u, v, h, w] => (ReadKind::Preview, *id, *u, *v, *h, *w),
        ["EXPORT", id, u, v, h, w] => (ReadKind::Export, *id, *u, *v, *h, *w),
        ["SCAN", u, v, h, w] => (ReadKind::Scan, "0000000000000000", *u, *v, *h, *w),
        ["SCANUNIT", u] => (ReadKind::ScanUnit, "0000000000000000", *u, "0", "2f", "l"),
        _ => return None,
    };
    let deleted = match which {
        "l" => false,
        "d" => true,
        _ => return None,
    };
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let volume: usize = volume.parse().ok()?;
    if volume > 1024 {
        return None;
    }
    Some(ReadRequest {
        kind,
        id: id.to_ascii_lowercase(),
        unit: unit.parse().ok()?,
        volume,
        path: unhex_path(hex)?,
        deleted,
    })
}

pub fn submit_read(req: ReadRequest) {
    if let Ok(mut r) = READS.lock() {
        if req.kind == ReadKind::Preview {
            r.retain(|x| x.kind != ReadKind::Preview);
        }
        if r.len() < 65_536 {
            r.push(req);
        }
    }
}

/// Streams one file as it is read: CONTENT <id> <offset> <hex> (16 KiB per line), then
/// CONTENTEND <id> <file size> <bytes sent> <status>. A preview stops at PREVIEW_BYTES; an
/// export sends all of it. Nothing is held beyond one chunk.
fn run_read(m: Msc, req: &ReadRequest, out: &Out, stop: &AtomicBool) {
    use super::diskfs::{Entry, Found, Limits};
    let id = req.id.clone();
    let end = |size: u64, sent: u64, status: &str| {
        out.fields(
            "CONTENTEND",
            &[
                id.clone(),
                size.to_string(),
                sent.to_string(),
                status.into(),
            ],
        )
    };
    let lun = (req.unit & 0xFF) as u8;
    let mut d = Disk::new(m, lun, out, stop);
    if let Err(e) = d.open() {
        return end(0, 0, &format!("could not read the unit: {e}"));
    }
    if !is_disk_type(d.unit.device_type) {
        return end(0, 0, "contents of this kind of unit are not read");
    }
    let cap = match req.kind {
        ReadKind::Preview => PREVIEW_BYTES as u64,
        _ => u64::MAX,
    };
    let (vol, path, del) = (req.volume, req.path.clone(), req.deleted);
    let mut sent = 0u64;
    let mut size = 0u64;
    let mut found = false;
    let mut cut = false;
    let limits = Limits {
        max_read_bytes: u64::MAX / 4,
        ..Limits::default()
    };
    let x = super::diskfs::ExtractLimits {
        max_file_bytes: cap,
        max_total_bytes: u64::MAX,
        max_files: 1,
        max_read_bytes: u64::MAX / 4,
    };
    // The file's on-disk details, kept when the walk reaches it (sent with a preview).
    let matched = std::cell::Cell::new(false);
    let listed_size = std::cell::Cell::new(u64::MAX);
    let info: std::cell::RefCell<Vec<(&'static str, String)>> = Default::default();
    let mut want = |e: &Entry| {
        let hit = e.volume == vol && e.path == path && e.deleted == del && !e.dir;
        if hit && !matched.get() {
            matched.set(true);
            listed_size.set(e.size);
            *info.borrow_mut() = e.ondisk.clone();
        }
        hit
    };
    let mut sink = |e: &Entry, chunk: &[u8], _last: bool| {
        found = true;
        size = e.size;
        let room = cap.saturating_sub(sent).min(chunk.len() as u64) as usize;
        for piece in chunk[..room].chunks(16 * 1024) {
            let hex: String = piece.iter().map(|b| format!("{b:02x}")).collect();
            out.fields("CONTENT", &[id.clone(), sent.to_string(), hex]);
            sent += piece.len() as u64;
        }
    };
    let mut emit = |f: Found| {
        if matches!(f, Found::Incomplete(_)) {
            cut = true;
        }
    };
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        super::diskfs::extract(&mut d, &limits, &x, &mut want, &mut sink, &mut emit)
    }));
    if r.is_err() {
        return end(size, sent, "the file system could not be read");
    }
    if req.kind == ReadKind::Preview {
        for (k, v) in info.borrow().iter() {
            out.fields("FILEINFO", &[id.clone(), (*k).into(), v.clone()]);
        }
    }
    if !found && matched.get() {
        // Listed with no data streamed: an empty file only if it is listed as empty and the
        // walk was neither stopped nor cut; otherwise its data could not be read.
        return if listed_size.get() == 0 && !cut && !stop.load(Ordering::Acquire) {
            end(0, 0, "ok")
        } else {
            end(
                listed_size.get().min(u64::MAX - 1),
                0,
                "its data could not be read",
            )
        };
    }
    if !found {
        return end(0, 0, "not found (deleted, a folder, or not readable)");
    }
    if stop.load(Ordering::Acquire) {
        return end(size, sent, "stopped before the end");
    }
    if req.kind == ReadKind::Export && sent < size {
        let _ = cut;
        return end(size, sent, "not all of it could be read");
    }
    end(size, sent, "ok");
}
static REQUESTS: std::sync::Mutex<Vec<FormatRequest>> = std::sync::Mutex::new(Vec::new());
static FORMAT_USED: AtomicBool = AtomicBool::new(false);

fn random_code() -> String {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut b = [0u8; 16];
    unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            b.as_mut_ptr(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Offers a unit that was read as a disk: FORMATREADY <unit> <code> <blocks> <block size>.
fn offer(u: &Unit, unit: u16, out: &Out) {
    if u.blocks == 0 || !is_disk_type(u.device_type) || FORMAT_USED.load(Ordering::Acquire) {
        return;
    }
    let code = random_code();
    if let Ok(mut o) = OFFERS.lock() {
        o.retain(|x| x.unit != unit);
        o.push(Offer {
            code: code.clone(),
            unit,
            blocks: u.blocks,
            block_size: u.block_size,
            vendor: u.vendor.clone(),
            product: u.product.clone(),
        });
    }
    out.fields(
        "FORMATREADY",
        &[
            unit.to_string(),
            code,
            u.blocks.to_string(),
            u.block_size.to_string(),
        ],
    );
}

/// Parses one stdin line strictly. Anything else is ignored by the caller.
pub fn parse_request(line: &str) -> Option<FormatRequest> {
    let f: Vec<&str> = line.split(' ').collect();
    let ["FORMAT", code, unit, blocks, bs, label_hex, mode] = f.as_slice() else {
        return None;
    };
    if code.len() != 32 || !code.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let label = if *label_hex == "-" {
        String::new()
    } else {
        if label_hex.len() > 22 || label_hex.len() % 2 != 0 {
            return None;
        }
        let bytes: Option<Vec<u8>> = (0..label_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&label_hex[i..i + 2], 16).ok())
            .collect();
        String::from_utf8(bytes?).ok()?
    };
    Some(FormatRequest {
        code: code.to_ascii_lowercase(),
        unit: unit.parse().ok()?,
        blocks: blocks.parse().ok()?,
        block_size: bs.parse().ok()?,
        label,
        wipe: match *mode {
            "wipe" => true,
            "quick" => false,
            _ => return None,
        },
    })
}

/// Queues a confirmed request for the thread that owns its interface (one per capture).
pub fn submit(req: FormatRequest) {
    if FORMAT_USED.load(Ordering::Acquire) {
        return;
    }
    if let Ok(mut q) = REQUESTS.lock() {
        if q.is_empty() {
            q.push(req);
        }
    }
}

/// Waits for this interface's confirmed request until the capture stops; runs it, then lists
/// the unit again so the app shows what is on it now.
fn serve_formats(m: Msc, out: &Out, stop: &AtomicBool, defender: bool) {
    let _ = defender; // a freshly formatted unit is listed without a Defender pass
    while !stop.load(Ordering::Acquire) {
        // Previews and exports one at a time; scans of one unit together.
        let next = READS.lock().ok().and_then(|mut r| {
            let i = r.iter().position(|q| (q.unit >> 8) as u8 == m.iface)?;
            let first = r.remove(i);
            let (kind, unit) = (first.kind, first.unit);
            let mut batch = vec![first];
            if kind == ReadKind::Scan {
                let (scans, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut *r)
                    .into_iter()
                    .partition(|q| q.kind == ReadKind::Scan && q.unit == unit);
                *r = rest;
                batch.extend(scans);
            }
            Some(batch)
        });
        if let Some(batch) = next {
            if batch[0].kind == ReadKind::ScanUnit {
                let unit = batch[0].unit;
                let mut d = Disk::new(m, (unit & 0xFF) as u8, out, stop);
                if d.open().is_ok() {
                    super::defender::scan_unit(&mut d, unit, out, stop);
                } else {
                    out.fields(
                        "AVSKIP",
                        &[unit.to_string(), "could not read the unit".into()],
                    );
                }
            } else if batch[0].kind == ReadKind::Scan {
                let unit = batch[0].unit;
                let only: std::collections::HashSet<(usize, String, bool)> = batch
                    .iter()
                    .map(|q| (q.volume, q.path.clone(), q.deleted))
                    .collect();
                let mut d = Disk::new(m, (unit & 0xFF) as u8, out, stop);
                if d.open().is_ok() {
                    super::defender::scan_files(&mut d, unit, out, stop, Some(&only));
                } else {
                    out.fields(
                        "AVSKIP",
                        &[unit.to_string(), "could not read the unit".into()],
                    );
                }
            } else {
                run_read(m, &batch[0], out, stop);
            }
            continue;
        }
        let req = REQUESTS.lock().ok().and_then(|mut q| {
            let i = q.iter().position(|r| (r.unit >> 8) as u8 == m.iface)?;
            Some(q.remove(i))
        });
        if let Some(req) = req {
            let lun = (req.unit & 0xFF) as u8;
            run_format(m, req, out, stop);
            if !stop.load(Ordering::Acquire) {
                read_unit(m, lun, lun, out, stop, false, false);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// One format: the code must be the one offered for that unit, the size must be what you
/// confirmed, and the unit must still identify and measure as it did; then format.rs writes
/// and verifies. FORMATDONE <unit> <outcome> <verified> <bytes written> <notes>.
fn run_format(m: Msc, req: FormatRequest, out: &Out, stop: &AtomicBool) {
    let unit = req.unit;
    let name = unit_name(unit);
    let done = |outcome: &str, verified: bool, bytes: u64, notes: String| {
        out.fields(
            "FORMATDONE",
            &[
                unit.to_string(),
                outcome.into(),
                verified.to_string(),
                bytes.to_string(),
                notes,
            ],
        )
    };
    if FORMAT_USED.swap(true, Ordering::AcqRel) {
        return done("refused", false, 0, "one format per capture".into());
    }
    let offer = OFFERS.lock().ok().and_then(|mut o| {
        let i = o.iter().position(|x| x.code == req.code)?;
        Some(o.remove(i))
    });
    let Some(offer) = offer else {
        return done(
            "refused",
            false,
            0,
            "the confirmation code is unknown or used".into(),
        );
    };
    if offer.unit != unit || offer.blocks != req.blocks || offer.block_size != req.block_size {
        return done(
            "refused",
            false,
            0,
            "the confirmation doesn't match what was read".into(),
        );
    }
    if (unit >> 8) as u8 != m.iface {
        return done("refused", false, 0, "wrong interface".into());
    }
    let label = match super::format::check_label(&req.label) {
        Ok(l) => l,
        Err(e) => return done("refused", false, 0, e),
    };
    if let Err(e) = super::format::layout(offer.blocks, offer.block_size) {
        return done("refused", false, 0, e);
    }
    let lun = (unit & 0xFF) as u8;
    let mut d = Disk::new(m, lun, out, stop);
    if let Err(e) = d.open() {
        return done(
            "refused",
            false,
            0,
            format!("it could not be read again: {e}"),
        );
    }
    let u = d.unit.clone();
    if (
        u.vendor.as_str(),
        u.product.as_str(),
        u.blocks,
        u.block_size,
    ) != (
        offer.vendor.as_str(),
        offer.product.as_str(),
        offer.blocks,
        offer.block_size,
    ) {
        return done(
            "refused",
            false,
            0,
            "it identifies or measures differently than when you confirmed".into(),
        );
    }
    let consent = WriteConsent {
        blocks: offer.blocks,
        block_size: offer.block_size,
        vendor: offer.vendor.clone(),
        product: offer.product.clone(),
    };
    let mut w = match d.writer(&consent) {
        Ok(w) => w,
        Err(e) => return done("refused", false, 0, e),
    };
    let serial = u32::from_str_radix(&random_code()[..8], 16).unwrap_or(0x4E53_4255);
    let plan = super::format::Plan {
        label,
        serial,
        wipe: req.wipe,
    };
    out.line(
        "STATUS",
        &format!(
            "{name}: formatting (FAT32{})",
            if req.wipe { ", wiping first" } else { "" }
        ),
    );
    let result = super::format::format(&mut w, &plan, stop, &mut |s| {
        out.line("STATUS", &format!("{name}: {s}"))
    });
    let written = w.written_bytes;
    let mut extra = Vec::new();
    if w.sync_unsupported {
        extra.push(
            "it does not support SYNCHRONIZE CACHE; data may not have reached the medium"
                .to_string(),
        );
    }
    match result {
        Ok(r) => {
            let mut notes = r.notes.clone();
            notes.extend(extra);
            done(
                if r.verified { "verified" } else { "unverified" },
                r.verified,
                r.bytes_written,
                notes.join(" | "),
            )
        }
        Err(e) => done(
            if written == 0 {
                "nothing written"
            } else {
                "interrupted"
            },
            false,
            written,
            e,
        ),
    }
}

#[cfg(test)]
mod format_request_tests {
    use super::*;

    #[test]
    fn reads_parse_strictly() {
        let id = "00112233aabbccdd";
        let r = parse_read(&format!("READ {id} 256 1 5c612e747874 l")).unwrap();
        assert_eq!(
            (r.kind, r.unit, r.volume, r.path.as_str(), r.deleted),
            (ReadKind::Preview, 256, 1, "\\a.txt", false)
        );
        let e = parse_read(&format!("EXPORT {id} 0 0 5c61 d")).unwrap();
        assert!(e.kind == ReadKind::Export && e.deleted);
        assert_eq!(parse_read("SCAN 0 0 5c61 l").unwrap().kind, ReadKind::Scan);
        assert_eq!(parse_read("SCANUNIT 256").unwrap().kind, ReadKind::ScanUnit);
        assert!(parse_read("SCANUNIT x").is_none());
        assert!(
            parse_read(&format!("READ {id} 0 0 5c61 x")).is_none(),
            "which one"
        );
        assert!(
            parse_read(&format!("READ {id} 0 0 5c61")).is_none(),
            "which one is needed"
        );
        assert!(
            parse_read(&format!("READ {id} 0 0 5c6 l")).is_none(),
            "odd hex"
        );
        assert!(
            parse_read(&format!("READ {id} 0 9999 5c61 l")).is_none(),
            "volume too big"
        );
        assert!(parse_read(&format!("READ {id} 0 0 5c61 l extra")).is_none());
        assert!(parse_read("READ short 0 0 5c61 l").is_none(), "bad id");
        assert!(parse_read(&format!("read {id} 0 0 5c61 l")).is_none());
    }

    #[test]
    fn requests_parse_strictly() {
        let code = "0123456789abcdef0123456789abcdef";
        let r = parse_request(&format!("FORMAT {code} 0 15138816 512 555342 quick")).unwrap();
        assert_eq!(
            (r.unit, r.blocks, r.block_size, r.label.as_str(), r.wipe),
            (0, 15138816, 512, "USB", false)
        );
        assert!(
            parse_request(&format!("FORMAT {code} 0 1 512 - wipe"))
                .unwrap()
                .wipe
        );
        assert!(parse_request(&format!("FORMAT {code} 0 1 512 - erase")).is_none());
        assert!(parse_request(&format!("FORMAT {code} 0 1 512 - quick extra")).is_none());
        assert!(parse_request("FORMAT short 0 1 512 - quick").is_none());
        assert!(
            parse_request(&format!("FORMAT {code} 0 1 512 5 quick")).is_none(),
            "odd hex"
        );
        assert!(parse_request(&format!("format {code} 0 1 512 - quick")).is_none());
    }
}

/// Reads one unit: identity, size, then its listing (and Defender's scan). False when the scan
/// was stopped and the units after it should not be read.
fn read_unit(
    m: Msc,
    lun: u8,
    max_lun: u8,
    out: &Out,
    stop: &AtomicBool,
    defender: bool,
    offer_format: bool,
) -> bool {
    use super::diskfs::{Entry, Found, Limits, Located};
    use super::twice;
    let skip_av = |unit: u16, why: &str| {
        if defender {
            out.fields("AVSKIP", &[unit.to_string(), why.to_string()]);
        }
    };
    let unit = unit_id(m.iface, lun);
    let name = unit_name(unit);
    if stop.load(Ordering::Acquire) {
        out.fields(
            "INCOMPLETE",
            &[format!(
                "{name}{}: not read: stopped first",
                if lun < max_lun {
                    " and the units after it"
                } else {
                    ""
                }
            )],
        );
        for l in lun..=max_lun {
            skip_av(unit_id(m.iface, l), "stopped before it was read");
        }
        return false;
    }
    let mut d = Disk::new(m, lun, out, stop);
    let opened = d.open();
    let u = d.unit.clone();
    out.fields(
        "DISK",
        &[
            unit.to_string(),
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
    if let Err(e) = &opened {
        out.fields("INCOMPLETE", &[format!("{name}: not read: {e}")]);
        skip_av(unit, "the unit could not be read");
        return true;
    }
    if u.device_type == 0x05 {
        // An emulated CD-ROM: the classic way to put an autorun launcher in front of the
        // user. Listed with the ISO 9660 / Joliet reader, same read-only READ commands.
        scan_cd(&mut d, unit, out);
        skip_av(unit, "CD contents are not copied out for scanning");
        return true;
    }
    if !is_disk_type(u.device_type) {
        out.fields(
            "NOTE",
            &[format!(
                "{name} is not a disk (SCSI type {:#04x}); its contents are not read",
                u.device_type
            )],
        );
        out.fields(
            "INCOMPLETE",
            &[format!(
                "{name}: not read: SCSI type {:#04x} is not one this reader lists",
                u.device_type
            )],
        );
        skip_av(unit, "not a disk; its contents were not read");
        return true;
    }
    let limits = Limits {
        max_entries: 2_000_000,
        max_depth: 64,
        max_read_bytes: 16 << 30,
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
    // For the read-it-twice probe: the volumes found, and the files named like programs.
    let mut vols: Vec<twice::Vol> = Vec::new();
    let mut files: Vec<twice::File> = Vec::new();
    let located_files = std::cell::Cell::new(0usize);
    let mut pick = |e: &Entry| located_files.get() < twice::MAX_FILES && twice::wants(&e.path);
    let mut located = |e: &Entry, at: Located| {
        if files.len() < twice::MAX_FILES {
            files.push(twice::File {
                volume: e.volume,
                path: e.path.clone(),
                at,
            });
            located_files.set(files.len());
        }
    };
    let mut emit = |f: Found| match f {
        Found::Volume(v) => {
            if vols.len() < 1024 {
                vols.push(twice::Vol {
                    index: v.index,
                    start_lba: v.start_lba,
                    sectors: v.sectors,
                });
            }
            out.fields(
                "VOL",
                &[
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
            // What the partition table and the file system say about it, in order.
            for (k, val) in v.meta.iter().take(64) {
                out.fields(
                    "VMETA",
                    &[
                        unit.to_string(),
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
                unit.to_string(),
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
        Found::Note(n) => out.fields("NOTE", &[format!("{name}: {n}")]),
    };
    // Every block range the listing reads is recorded (as a hash) for the probe below.
    let mut rec = twice::Recorder::new(&mut d);
    // Hostile data parsed in an elevated process: safe Rust, and a panic only ends this scan.
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        super::diskfs::scan_locating(&mut rec, &limits, &mut pick, &mut located, &mut emit)
    }));
    let recording = rec.finish();
    drop(emit);
    drop(located);
    let mut why = cut_short;
    if r.is_err() {
        out.fields(
            "NOTE",
            &[format!("{name}: the file system could not be parsed")],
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
        out.fields("INCOMPLETE", &[format!("{name}: listing cut short: {why}")]);
    }
    out.line(
        "STATUS",
        &format!("{name}: listing done, {} KiB read", d.read_bytes / 1024),
    );
    read_twice(&mut d, &name, &recording, &vols, &files, out, stop);
    if offer_format {
        offer(&d.unit, unit, out);
    }
    if defender {
        if stop.load(Ordering::Acquire) {
            skip_av(unit, "stopped before the scan");
        } else {
            super::defender::scan_unit(&mut d, unit, out, stop);
        }
    }
    true
}

/// Read it twice: after a unit was listed, reads a sample of what the listing read again (and
/// the first cluster of files named like programs), in reverse order, right away and after a
/// pause, and says whether the stick served the same bytes. Same READ commands as the
/// listing. Lines: PROBE twice changed|same|error <text> (see `twice::lines`).
fn read_twice(
    d: &mut Disk,
    name: &str,
    recording: &super::twice::Recording,
    vols: &[super::twice::Vol],
    files: &[super::twice::File],
    out: &Out,
    stop: &AtomicBool,
) {
    use super::twice;
    let lines = if stop.load(Ordering::Acquire) {
        vec![("error", format!("{name}: stopped before the second read"))]
    } else {
        let (bs, blocks) = (d.unit.block_size, d.unit.blocks);
        d.set_timeouts(PROBE_TIMEOUT_MS);
        // No hostile data is parsed here, but a panic must still end only this probe.
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut targets = twice::plan(recording, bs, blocks, vols, files);
            twice::probe(
                &mut *d,
                recording,
                &mut targets,
                stop,
                twice::PAUSE,
                twice::TIME_LIMIT,
            )
        }));
        d.set_timeouts(READ_TIMEOUT_MS);
        match r {
            Ok(rep) => twice::lines(name, &rep),
            Err(_) => vec![("error", format!("{name}: the probe stopped unexpectedly"))],
        }
    };
    for (status, text) in lines {
        out.fields("PROBE", &["twice".into(), status.into(), text]);
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn unit_ids_keep_interfaces_apart() {
        assert_eq!(unit_id(0, 0), 0);
        assert_eq!(unit_id(0, 3), 3);
        assert_eq!(unit_id(1, 0), 256);
        assert_eq!(unit_id(2, 15), 0x020F);
        assert_ne!(unit_id(0, 0), unit_id(1, 0));
        assert_eq!(unit_name(3), "unit 3");
        assert_eq!(unit_name(unit_id(1, 0)), "unit 1:0");
        assert_eq!(unit_name(unit_id(255, 15)), "unit 255:15");
    }

    #[test]
    fn rbc_and_optical_memory_are_read_as_disks() {
        assert!(is_disk_type(0x00));
        assert!(is_disk_type(0x07));
        assert!(is_disk_type(0x0E));
        assert!(!is_disk_type(0x05), "CDs have their own reader");
        assert!(!is_disk_type(0x01));
        assert!(!is_disk_type(0x1F));
    }
}
