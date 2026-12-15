//! PTP / MTP, read-only: what a camera or a phone in file-transfer mode holds, listed without
//! opening a single file. Interface class 06/01/01 (Still Image Capture), through WinUSB.
//!
//! `Op` is the whole operation set: seven operations that only read. There is no GetObject,
//! nothing that sends, deletes, moves, formats, captures or changes a property. The only
//! bytes ever written to the bulk OUT pipe are command containers built from an `Op` (12 to
//! 24 bytes; no operation here has a host-to-device data phase). The only control requests
//! are the class requests GET_DEVICE_STATUS (a read, after a stall) and DEVICE_RESET (returns
//! the device's PTP state machine to idle after a broken exchange; it changes no data).
//!
//! Everything the device sends is hostile: containers and datasets are bounds-checked, data
//! phases are capped (kept up to what is needed, the rest drained up to 16 MiB, beyond that
//! the device is reset), loops are bounded and the folder graph is walked cycle-safe.
//!
//! Spec: PIMA 15740:2000 (PTP), USB Still Image Capture Device Definition 1.0, MTP 1.1.

use super::iso9660::{clean, name_flags};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Devices::Usb::{
    PIPE_TRANSFER_TIMEOUT, WINUSB_INTERFACE_HANDLE, WINUSB_SETUP_PACKET, WinUsb_ControlTransfer,
    WinUsb_ReadPipe, WinUsb_ResetPipe, WinUsb_SetPipePolicy, WinUsb_WritePipe,
};

/// A Still Image interface (class 06, subclass 01, protocol 01) and its pipes.
#[derive(Clone, Copy, Debug)]
pub struct PtpFunction {
    /// `WINUSB_INTERFACE_HANDLE` of this interface (the main handle or an associated one).
    pub handle: usize,
    pub iface: u8,
    pub bulk_in: u8,
    pub bulk_out: u8,
    pub intr_in: Option<u8>,
}

pub const KIND_COMMAND: u16 = 1;
pub const KIND_DATA: u16 = 2;
pub const KIND_RESPONSE: u16 = 3;
pub const KIND_EVENT: u16 = 4;

pub const RC_OK: u16 = 0x2001;
pub const RC_SESSION_NOT_OPEN: u16 = 0x2003;
pub const RC_DEVICE_BUSY: u16 = 0x2019;
pub const RC_SESSION_ALREADY_OPEN: u16 = 0x201E;

/// ObjectFormat of a folder.
pub const FORMAT_ASSOCIATION: u16 = 0x3001;

const CLASS: u8 = 0x06;
const SESSION: u32 = 1;
const READ_CHUNK: usize = 64 * 1024;
const DATASET_MAX: usize = 64 * 1024;
/// A data phase longer than this is not drained: the device is reset.
const DRAIN_MAX: u64 = 16 << 20;
const ANSWER_WAIT_MS: u64 = 30_000;
const DATA_WAIT_MS: u64 = 5_000;
const MAX_OBJECTS: usize = 2_000_000;
const MAX_STORAGES: usize = 16;
/// Folder levels followed when building a path.
const PATH_DEPTH: usize = 32;
/// Folder levels walked when a device can only list one folder at a time.
const WALK_DEPTH: usize = 16;
const LIST_MS: u64 = 180_000;
const MAX_RESETS: u32 = 3;

/// The only operations this module can send. All of them read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    GetDeviceInfo,
    OpenSession {
        session: u32,
    },
    CloseSession,
    GetStorageIds,
    GetStorageInfo {
        storage: u32,
    },
    /// `storage` 0xFFFFFFFF = all; `format` 0 = any; `parent` 0 = every object on the
    /// storage, 0xFFFFFFFF = the top level, else that folder's children.
    GetObjectHandles {
        storage: u32,
        format: u16,
        parent: u32,
    },
    GetObjectInfo {
        handle: u32,
    },
}

impl Op {
    pub fn code(self) -> u16 {
        match self {
            Op::GetDeviceInfo => 0x1001,
            Op::OpenSession { .. } => 0x1002,
            Op::CloseSession => 0x1003,
            Op::GetStorageIds => 0x1004,
            Op::GetStorageInfo { .. } => 0x1005,
            Op::GetObjectHandles { .. } => 0x1007,
            Op::GetObjectInfo { .. } => 0x1008,
        }
    }

    fn params(self) -> Vec<u32> {
        match self {
            Op::GetDeviceInfo | Op::CloseSession | Op::GetStorageIds => Vec::new(),
            Op::OpenSession { session } => vec![session],
            Op::GetStorageInfo { storage } => vec![storage],
            Op::GetObjectHandles {
                storage,
                format,
                parent,
            } => vec![storage, format as u32, parent],
            Op::GetObjectInfo { handle } => vec![handle],
        }
    }

    /// The device answers with a data phase (device to host) before the response.
    pub fn reads_data(self) -> bool {
        !matches!(self, Op::OpenSession { .. } | Op::CloseSession)
    }
}

/// The command container for `op`: the only bytes ever written to bulk OUT.
pub fn command(op: Op, tid: u32) -> Vec<u8> {
    let p = op.params();
    let len = 12 + 4 * p.len();
    let mut b = Vec::with_capacity(len);
    b.extend_from_slice(&(len as u32).to_le_bytes());
    b.extend_from_slice(&KIND_COMMAND.to_le_bytes());
    b.extend_from_slice(&op.code().to_le_bytes());
    b.extend_from_slice(&tid.to_le_bytes());
    for x in p {
        b.extend_from_slice(&x.to_le_bytes());
    }
    b
}

/// A container's 12-byte header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub len: u32,
    pub kind: u16,
    pub code: u16,
    pub tid: u32,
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

pub fn header(b: &[u8]) -> Option<Header> {
    (b.len() >= 12).then(|| Header {
        len: le32(b, 0),
        kind: le16(b, 4),
        code: le16(b, 6),
        tid: le32(b, 8),
    })
}

/// A response (or event) container: code, transaction and parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub code: u16,
    pub tid: u32,
    pub params: Vec<u32>,
}

fn small_container(b: &[u8], kind: u16, max_params: usize) -> Option<Response> {
    let h = header(b)?;
    let len = h.len as usize;
    if h.kind != kind || len < 12 || len > 12 + 4 * max_params || len > b.len() {
        return None;
    }
    Some(Response {
        code: h.code,
        tid: h.tid,
        params: b[12..len]
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect(),
    })
}

pub fn response(b: &[u8]) -> Option<Response> {
    small_container(b, KIND_RESPONSE, 5)
}

pub fn event(b: &[u8]) -> Option<Response> {
    small_container(b, KIND_EVENT, 3)
}

// ------------------------------------------------------------------ datasets

/// Device text: control characters replaced, at most 255 characters.
fn tidy(s: &str) -> String {
    s.chars()
        .take(255)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// A bounds-checked little-endian reader.
struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    fn new(b: &'a [u8]) -> Self {
        Cur { b, p: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|x| u16::from_le_bytes([x[0], x[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        let x = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(x);
        Some(u64::from_le_bytes(a))
    }
    /// A PTP string: a character count (terminator included), then UCS-2LE.
    fn string(&mut self) -> Option<String> {
        let n = self.take(1)?[0] as usize;
        let raw = self.take(n * 2)?;
        let mut units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        Some(
            char::decode_utf16(units)
                .map(|c| c.unwrap_or('\u{FFFD}'))
                .collect(),
        )
    }
    fn arr16(&mut self) -> Option<Vec<u16>> {
        let n = self.u32()? as usize;
        let raw = self.take(n.checked_mul(2)?)?;
        Some(
            raw.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect(),
        )
    }
}

/// The DeviceInfo dataset.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceInfo {
    /// 100 = PTP 1.00.
    pub standard_version: u16,
    pub vendor_ext_id: u32,
    pub vendor_ext_version: u16,
    pub vendor_ext_desc: String,
    pub functional_mode: u16,
    pub operations: Vec<u16>,
    pub events: Vec<u16>,
    pub properties: Vec<u16>,
    pub capture_formats: Vec<u16>,
    pub playback_formats: Vec<u16>,
    pub manufacturer: String,
    pub model: String,
    pub version: String,
    pub serial: String,
    /// Every field was present (a truncated tail leaves the rest empty).
    pub complete: bool,
}

impl DeviceInfo {
    /// Microsoft's vendor extension (MTP), or MTP property operations advertised.
    pub fn is_mtp(&self) -> bool {
        self.vendor_ext_id == 6
            || self
                .vendor_ext_desc
                .to_ascii_lowercase()
                .contains("microsoft.com")
            || self
                .operations
                .iter()
                .any(|o| (0x9801..=0x9805).contains(o))
    }
}

pub fn parse_device_info(b: &[u8]) -> Result<DeviceInfo, String> {
    let mut c = Cur::new(b);
    let mut d = DeviceInfo::default();
    let head = (|| {
        d.standard_version = c.u16()?;
        d.vendor_ext_id = c.u32()?;
        d.vendor_ext_version = c.u16()?;
        d.vendor_ext_desc = tidy(&c.string()?);
        d.functional_mode = c.u16()?;
        d.operations = c.arr16()?;
        Some(())
    })();
    if head.is_none() {
        return Err("DeviceInfo dataset too short or malformed".into());
    }
    let tail = (|| {
        d.events = c.arr16()?;
        d.properties = c.arr16()?;
        d.capture_formats = c.arr16()?;
        d.playback_formats = c.arr16()?;
        d.manufacturer = tidy(&c.string()?);
        d.model = tidy(&c.string()?);
        d.version = tidy(&c.string()?);
        d.serial = tidy(&c.string()?);
        Some(())
    })();
    d.complete = tail.is_some();
    Ok(d)
}

/// The StorageInfo dataset.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageInfo {
    pub storage_type: u16,
    pub fs_type: u16,
    pub access: u16,
    pub max_capacity: u64,
    pub free_bytes: u64,
    pub free_objects: u32,
    pub description: String,
    pub label: String,
}

pub fn parse_storage_info(b: &[u8]) -> Result<StorageInfo, String> {
    let mut c = Cur::new(b);
    let short = || "StorageInfo dataset too short".to_string();
    let mut s = StorageInfo {
        storage_type: c.u16().ok_or_else(short)?,
        fs_type: c.u16().ok_or_else(short)?,
        access: c.u16().ok_or_else(short)?,
        max_capacity: c.u64().ok_or_else(short)?,
        free_bytes: c.u64().ok_or_else(short)?,
        free_objects: c.u32().ok_or_else(short)?,
        ..Default::default()
    };
    s.description = c.string().map(|x| tidy(&x)).unwrap_or_default();
    s.label = c.string().map(|x| tidy(&x)).unwrap_or_default();
    Ok(s)
}

/// The ObjectInfo dataset (the fields used here).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectInfo {
    pub storage: u32,
    pub format: u16,
    pub protection: u16,
    /// 0xFFFFFFFF: 4 GiB or more (MTP gives the real size only as a property).
    pub size: u32,
    pub parent: u32,
    pub association_type: u16,
    /// As the device sent it (not cleaned).
    pub filename: String,
    pub captured: Option<String>,
    pub modified: Option<String>,
}

impl ObjectInfo {
    pub fn is_folder(&self) -> bool {
        self.format == FORMAT_ASSOCIATION
    }
}

pub fn parse_object_info(b: &[u8]) -> Result<ObjectInfo, String> {
    let mut c = Cur::new(b);
    let mut o = ObjectInfo::default();
    let head = (|| {
        o.storage = c.u32()?;
        o.format = c.u16()?;
        o.protection = c.u16()?;
        o.size = c.u32()?;
        c.take(2 + 4 * 6)?; // thumb format/size/width/height, image width/height/depth
        o.parent = c.u32()?;
        o.association_type = c.u16()?;
        c.take(4 + 4)?; // association description, sequence number
        o.filename = c.string()?;
        Some(())
    })();
    if head.is_none() {
        return Err("ObjectInfo dataset too short".into());
    }
    o.captured = c.string().and_then(|s| ptp_date(&s));
    o.modified = c.string().and_then(|s| ptp_date(&s));
    Ok(o)
}

/// "YYYYMMDDThhmmss[.s][Z|+hhmm]" → "YYYY-MM-DD HH:MM".
pub fn ptp_date(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() < 13 || b[8] != b'T' {
        return None;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        b[r].iter().try_fold(0u32, |a, &c| {
            c.is_ascii_digit().then(|| a * 10 + (c - b'0') as u32)
        })
    };
    let (y, mo, d, h, mi) = (
        digits(0..4)?,
        digits(4..6)?,
        digits(6..8)?,
        digits(9..11)?,
        digits(11..13)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 {
        return None;
    }
    Some(format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}"))
}

/// A u32 array (StorageIDs, ObjectHandles): (count the device claims, values present, at
/// most `max`). A truncated array yields what is there.
pub fn parse_u32_array(b: &[u8], max: usize) -> (u64, Vec<u32>) {
    let claimed = le32(b, 0) as u64;
    let have = b.len().saturating_sub(4) / 4;
    let n = (claimed.min(have as u64) as usize).min(max);
    let v = (0..n).map(|i| le32(b, 4 + 4 * i)).collect();
    (claimed, v)
}

// ------------------------------------------------------------------ names

/// Names of the operations PTP and MTP define (read or write).
pub fn op_name(c: u16) -> Option<&'static str> {
    Some(match c {
        0x1001 => "GetDeviceInfo",
        0x1002 => "OpenSession",
        0x1003 => "CloseSession",
        0x1004 => "GetStorageIDs",
        0x1005 => "GetStorageInfo",
        0x1006 => "GetNumObjects",
        0x1007 => "GetObjectHandles",
        0x1008 => "GetObjectInfo",
        0x1009 => "GetObject",
        0x100A => "GetThumb",
        0x100B => "DeleteObject",
        0x100C => "SendObjectInfo",
        0x100D => "SendObject",
        0x100E => "InitiateCapture",
        0x100F => "FormatStore",
        0x1010 => "ResetDevice",
        0x1011 => "SelfTest",
        0x1012 => "SetObjectProtection",
        0x1013 => "PowerDown",
        0x1014 => "GetDevicePropDesc",
        0x1015 => "GetDevicePropValue",
        0x1016 => "SetDevicePropValue",
        0x1017 => "ResetDevicePropValue",
        0x1018 => "TerminateOpenCapture",
        0x1019 => "MoveObject",
        0x101A => "CopyObject",
        0x101B => "GetPartialObject",
        0x101C => "InitiateOpenCapture",
        0x9801 => "GetObjectPropsSupported",
        0x9802 => "GetObjectPropDesc",
        0x9803 => "GetObjectPropValue",
        0x9804 => "SetObjectPropValue",
        0x9805 => "GetObjectPropList",
        0x9806 => "SetObjectPropList",
        0x9807 => "GetInterdependentPropDesc",
        0x9808 => "SendObjectPropList",
        0x9810 => "GetObjectReferences",
        0x9811 => "SetObjectReferences",
        0x9812 => "UpdateDeviceFirmware",
        0x9820 => "Skip",
        0x95C1 => "GetPartialObject64",
        0x95C2 => "SendPartialObject",
        0x95C3 => "TruncateObject",
        0x95C4 => "BeginEditObject",
        0x95C5 => "EndEditObject",
        _ => return None,
    })
}

/// Operations that change the device (its files, settings, state or firmware).
pub fn is_write_op(c: u16) -> bool {
    matches!(
        c,
        0x100B
            | 0x100C
            | 0x100D
            | 0x100E
            | 0x100F
            | 0x1010
            | 0x1012
            | 0x1013
            | 0x1016
            | 0x1017
            | 0x1019
            | 0x101A
            | 0x101C
            | 0x9804
            | 0x9806
            | 0x9808
            | 0x9811
            | 0x9812
            | 0x95C2
            | 0x95C3
            | 0x95C4
            | 0x95C5
    )
}

pub fn rc_name(c: u16) -> String {
    let n = match c {
        0x2001 => "OK",
        0x2002 => "General_Error",
        0x2003 => "Session_Not_Open",
        0x2004 => "Invalid_TransactionID",
        0x2005 => "Operation_Not_Supported",
        0x2006 => "Parameter_Not_Supported",
        0x2007 => "Incomplete_Transfer",
        0x2008 => "Invalid_StorageID",
        0x2009 => "Invalid_ObjectHandle",
        0x200F => "Access_Denied",
        0x2013 => "Store_Not_Available",
        0x2014 => "Specification_By_Format_Unsupported",
        0x2019 => "Device_Busy",
        0x201A => "Invalid_ParentObject",
        0x201D => "Invalid_Parameter",
        0x201E => "Session_Already_Open",
        0x201F => "Transaction_Cancelled",
        _ => "",
    };
    if n.is_empty() {
        format!("response {c:#06X}")
    } else {
        format!("{n} ({c:#06X})")
    }
}

fn event_name(c: u16) -> &'static str {
    match c {
        0x4001 => "CancelTransaction",
        0x4002 => "ObjectAdded",
        0x4003 => "ObjectRemoved",
        0x4004 => "StoreAdded",
        0x4005 => "StoreRemoved",
        0x4006 => "DevicePropChanged",
        0x4007 => "ObjectInfoChanged",
        0x4008 => "DeviceInfoChanged",
        0x4009 => "RequestObjectTransfer",
        0x400A => "StoreFull",
        0x400B => "DeviceReset",
        0x400C => "StorageInfoChanged",
        0x400D => "CaptureComplete",
        0x400E => "UnreportedStatus",
        0xC801 => "ObjectPropChanged",
        0xC802 => "ObjectPropDescChanged",
        0xC803 => "ObjectReferencesChanged",
        _ => "event",
    }
}

fn vendor_name(id: u32) -> String {
    match id {
        0 => "none".into(),
        1 => "Eastman Kodak".into(),
        6 => "Microsoft (MTP)".into(),
        0xA => "Nikon".into(),
        0xB => "Canon".into(),
        0xE => "Fujifilm".into(),
        0x11 => "Sony".into(),
        n => format!("vendor {n:#x}"),
    }
}

/// What DeviceInfo says worth knowing: identity, extension, and any operation advertised
/// that could change the device (never sent here) or is undocumented.
pub fn device_notes(d: &DeviceInfo) -> Vec<String> {
    let mut n = vec![format!(
        "{} device: manufacturer \"{}\", model \"{}\", version \"{}\", serial \"{}\"",
        if d.is_mtp() { "MTP" } else { "PTP" },
        d.manufacturer,
        d.model,
        d.version,
        d.serial
    )];
    n.push(format!(
        "PTP {}.{:02}; vendor extension {} v{}.{:02} \"{}\"; {} operations, {} events, {} device properties",
        d.standard_version / 100,
        d.standard_version % 100,
        vendor_name(d.vendor_ext_id),
        d.vendor_ext_version / 100,
        d.vendor_ext_version % 100,
        d.vendor_ext_desc,
        d.operations.len(),
        d.events.len(),
        d.properties.len()
    ));
    let mut writes: Vec<&str> = d
        .operations
        .iter()
        .filter(|&&c| is_write_op(c))
        .filter_map(|&c| op_name(c))
        .collect();
    writes.dedup();
    if !writes.is_empty() {
        n.push(format!(
            "advertises operations that change the device (none is ever sent here): {}",
            writes.join(", ")
        ));
    }
    let mut unknown: Vec<u16> = d
        .operations
        .iter()
        .copied()
        .filter(|&c| op_name(c).is_none())
        .collect();
    unknown.sort_unstable();
    unknown.dedup();
    if !unknown.is_empty() {
        let vendor = unknown
            .iter()
            .filter(|c| (0x9000..=0x9FFF).contains(*c))
            .count();
        let list: Vec<String> = unknown
            .iter()
            .take(24)
            .map(|c| format!("{c:#06X}"))
            .collect();
        n.push(format!(
            "advertises {} undocumented operation(s) ({vendor} in the vendor-extension range): {}{}",
            unknown.len(),
            list.join(", "),
            if unknown.len() > 24 { ", …" } else { "" }
        ));
    }
    if !d.complete {
        n.push("DeviceInfo was cut short; the fields after it are missing".into());
    }
    n
}

// ------------------------------------------------------------------ paths

/// Paths from (handle, parent, name), cycle-safe: `\a\b\name`. A chain that loops, runs past
/// 32 levels or reaches a folder not listed starts with `\…` and says why.
fn build_paths(objs: &[(u32, u32, String)]) -> Vec<(String, Option<&'static str>)> {
    let idx: HashMap<u32, usize> = objs.iter().enumerate().map(|(i, o)| (o.0, i)).collect();
    objs.iter()
        .map(|(h, parent, name)| {
            let mut names = vec![name.as_str()];
            let mut seen = vec![*h];
            let mut cur = *parent;
            let mut issue = None;
            while cur != 0 && cur != 0xFFFF_FFFF {
                if names.len() >= PATH_DEPTH {
                    issue = Some("folder chain too deep");
                    break;
                }
                if seen.contains(&cur) {
                    issue = Some("folder loop");
                    break;
                }
                match idx.get(&cur) {
                    Some(&i) => {
                        names.push(objs[i].2.as_str());
                        seen.push(cur);
                        cur = objs[i].1;
                    }
                    None => {
                        issue = Some("folder not listed");
                        break;
                    }
                }
            }
            let mut path = String::from(if issue.is_some() { "\\…" } else { "" });
            for n in names.iter().rev() {
                path.push('\\');
                path.push_str(n);
            }
            (path, issue)
        })
        .collect()
}

// ------------------------------------------------------------------ transport

/// The class requests used (interface recipient).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ctrl {
    /// 0xA1 0x67: device-to-host, what state the device is in (after a stall).
    GetDeviceStatus,
    /// 0x21 0x66, no data: back to idle after a broken exchange.
    DeviceReset,
}

/// Where the protocol runs: WinUSB, or a scripted device in tests.
trait Bus {
    /// Bulk OUT. Only `Session::send` calls it, with a command container.
    fn write_out(&mut self, b: &[u8]) -> Result<(), String>;
    /// One bulk IN transfer (up to 64 KiB); empty for a zero-length packet.
    fn read_in(&mut self, wait_ms: u64) -> Result<Vec<u8>, String>;
    /// One interrupt IN transfer within `wait_ms`, if any.
    fn read_event(&mut self, wait_ms: u64) -> Option<Vec<u8>>;
    fn control(&mut self, c: Ctrl) -> Option<Vec<u8>>;
    /// Clears both bulk pipes.
    fn clear(&mut self);
    fn stopped(&self) -> bool;
}

fn last() -> u32 {
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

fn tick() -> u64 {
    crate::win::tick_ms()
}

type PktFn<'a> = &'a mut dyn FnMut(&str, u8, &str, u8, Option<&[u8]>, &[u8]);

struct WinUsbBus<'a> {
    f: &'a PtpFunction,
    stop: &'a AtomicBool,
    pkt: PktFn<'a>,
}

impl WinUsbBus<'_> {
    fn h(&self) -> WINUSB_INTERFACE_HANDLE {
        self.f.handle as _
    }

    fn timeout(&self, pipe: u8, ms: u32) {
        unsafe {
            WinUsb_SetPipePolicy(
                self.h(),
                pipe,
                PIPE_TRANSFER_TIMEOUT,
                4,
                &ms as *const u32 as *const _,
            )
        };
    }
}

impl Bus for WinUsbBus<'_> {
    fn write_out(&mut self, b: &[u8]) -> Result<(), String> {
        (self.pkt)("out", self.f.bulk_out, "bulk", CLASS, None, b);
        let mut n = 0u32;
        let ok = unsafe {
            WinUsb_WritePipe(
                self.h(),
                self.f.bulk_out,
                b.as_ptr(),
                b.len() as u32,
                &mut n,
                std::ptr::null(),
            )
        } != 0;
        if !ok {
            return Err(format!("command not accepted (error {})", last()));
        }
        if n as usize != b.len() {
            return Err("command only partly accepted".into());
        }
        Ok(())
    }

    fn read_in(&mut self, wait_ms: u64) -> Result<Vec<u8>, String> {
        let t0 = tick();
        let mut buf = vec![0u8; READ_CHUNK];
        // One-second slices (the pipe timeout), so a stop is honoured within a second.
        loop {
            if self.stopped() {
                return Err("stopped".into());
            }
            let mut n = 0u32;
            let ok = unsafe {
                WinUsb_ReadPipe(
                    self.h(),
                    self.f.bulk_in,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut n,
                    std::ptr::null(),
                )
            } != 0;
            if ok {
                buf.truncate((n as usize).min(READ_CHUNK));
                (self.pkt)("in", self.f.bulk_in, "bulk", CLASS, None, &buf);
                return Ok(buf);
            }
            match last() {
                121 if tick().saturating_sub(t0) < wait_ms => {} // ERROR_SEM_TIMEOUT: keep waiting
                121 => return Err("no answer in time".into()),
                31 => {
                    // ERROR_GEN_FAILURE: the endpoint stalled. Ask why, then clear it.
                    let _ = self.control(Ctrl::GetDeviceStatus);
                    self.clear();
                    return Err("the device stalled the pipe".into());
                }
                e => return Err(format!("read failed (error {e})")),
            }
        }
    }

    fn read_event(&mut self, wait_ms: u64) -> Option<Vec<u8>> {
        let ep = self.f.intr_in?;
        let t0 = tick();
        let mut buf = vec![0u8; 1024];
        while !self.stopped() && tick().saturating_sub(t0) < wait_ms {
            let mut n = 0u32;
            let ok = unsafe {
                WinUsb_ReadPipe(
                    self.h(),
                    ep,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut n,
                    std::ptr::null(),
                )
            } != 0;
            if ok {
                if n == 0 {
                    continue;
                }
                buf.truncate((n as usize).min(1024));
                (self.pkt)("in", ep, "intr", CLASS, None, &buf);
                return Some(buf);
            }
            if last() != 121 {
                return None;
            }
        }
        None
    }

    fn control(&mut self, c: Ctrl) -> Option<Vec<u8>> {
        let (rt, req, len) = match c {
            Ctrl::GetDeviceStatus => (0xA1u8, 0x67u8, 64u16),
            Ctrl::DeviceReset => (0x21, 0x66, 0),
        };
        let index = self.f.iface as u16;
        let setup_bytes = [
            rt,
            req,
            0,
            0,
            index as u8,
            (index >> 8) as u8,
            len as u8,
            (len >> 8) as u8,
        ];
        (self.pkt)("out", 0x00, "ctrl", CLASS, Some(&setup_bytes), &[]);
        let mut buf = vec![0u8; len as usize];
        let mut got = 0u32;
        let setup = WINUSB_SETUP_PACKET {
            RequestType: rt,
            Request: req,
            Value: 0,
            Index: index,
            Length: len,
        };
        let ok = unsafe {
            WinUsb_ControlTransfer(
                self.h(),
                setup,
                buf.as_mut_ptr(),
                len as u32,
                &mut got,
                std::ptr::null(),
            )
        } != 0;
        if !ok {
            return None;
        }
        buf.truncate((got as usize).min(len as usize));
        (self.pkt)("in", 0x80, "ctrl", CLASS, Some(&setup_bytes), &buf);
        Some(buf)
    }

    fn clear(&mut self) {
        unsafe {
            WinUsb_ResetPipe(self.h(), self.f.bulk_in);
            WinUsb_ResetPipe(self.h(), self.f.bulk_out);
        }
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
}

/// Transactions over a `Bus`: transaction IDs, data phases, responses, recovery.
struct Session<B: Bus> {
    bus: B,
    next_tid: u32,
    /// Bytes read past the end of the last container (a device that skipped a short packet).
    pending: Vec<u8>,
    open: bool,
    resets: u32,
}

impl<B: Bus> Session<B> {
    fn new(bus: B) -> Self {
        Session {
            bus,
            next_tid: 0,
            pending: Vec::new(),
            open: false,
            resets: 0,
        }
    }

    /// The only path to bulk OUT: a command container built from an `Op`.
    fn send(&mut self, op: Op, tid: u32) -> Result<(), String> {
        if self.bus.stopped() {
            return Err("stopped".into());
        }
        self.bus.write_out(&command(op, tid))
    }

    /// Recovery after a broken exchange: DEVICE_RESET, clear both pipes; the session is gone.
    fn broken(&mut self, why: String) -> String {
        self.resets += 1;
        let _ = self.bus.control(Ctrl::DeviceReset);
        self.bus.clear();
        self.pending.clear();
        self.open = false;
        format!("{why} (PTP reset sent)")
    }

    /// The next container's first bytes: what was left over, then new transfers (zero-length
    /// packets skipped; at most five reads).
    fn container(&mut self, wait: u64) -> Result<Vec<u8>, String> {
        let mut b = std::mem::take(&mut self.pending);
        for _ in 0..5 {
            if let Some(h) = header(&b) {
                if h.kind != KIND_RESPONSE || b.len() >= h.len as usize || h.len > 64 {
                    return Ok(b);
                }
            }
            let more = self.bus.read_in(wait)?;
            b.extend_from_slice(&more);
        }
        Err(if b.is_empty() {
            "no answer".into()
        } else {
            "unreadable answer".into()
        })
    }

    /// One operation: command out, data in (the first `keep` bytes kept, the rest drained),
    /// response in. `Err` on a broken exchange (after recovery).
    fn transact(&mut self, op: Op, keep: usize) -> Result<(Response, Vec<u8>), String> {
        let tid = if matches!(op, Op::OpenSession { .. }) {
            0
        } else {
            self.next_tid
        };
        self.next_tid = tid.wrapping_add(1);
        self.pending.clear();
        if let Err(e) = self.send(op, tid) {
            return Err(if e == "stopped" { e } else { self.broken(e) });
        }
        match self.exchange(op, tid, keep) {
            Ok(r) => Ok(r),
            Err(e) if e == "stopped" => Err(e),
            Err(e) => Err(self.broken(e)),
        }
    }

    fn exchange(&mut self, op: Op, tid: u32, keep: usize) -> Result<(Response, Vec<u8>), String> {
        let mut data = Vec::new();
        let mut first = self.container(ANSWER_WAIT_MS)?;
        let h = header(&first).ok_or("unreadable answer")?;
        if h.kind == KIND_DATA {
            if !op.reads_data() || h.code != op.code() || h.tid != tid {
                return Err(format!(
                    "unexpected data (code {:#06X}, transaction {})",
                    h.code, h.tid
                ));
            }
            let total = h.len as u64;
            if total < 12 {
                return Err("data container shorter than its header".into());
            }
            if total > DRAIN_MAX {
                return Err(format!("a data phase of {total} bytes was refused"));
            }
            let mut got = 0u64; // container bytes consumed, header included
            let mut chunk = first;
            let mut zlps = 0;
            loop {
                let take = chunk.len().min((total - got) as usize);
                let skip = (12u64.saturating_sub(got) as usize).min(take);
                let body = &chunk[skip..take];
                let room = keep.saturating_sub(data.len());
                data.extend_from_slice(&body[..body.len().min(room)]);
                got += take as u64;
                if chunk.len() > take {
                    self.pending = chunk[take..].to_vec();
                }
                if got >= total {
                    break;
                }
                chunk = self.bus.read_in(DATA_WAIT_MS)?;
                if chunk.is_empty() {
                    zlps += 1;
                    if zlps > 3 {
                        return Err("the data phase stopped short".into());
                    }
                }
            }
            first = self.container(ANSWER_WAIT_MS)?;
        }
        let r = response(&first).ok_or("no valid response")?;
        if r.tid != tid {
            return Err(format!(
                "response for transaction {} (expected {tid})",
                r.tid
            ));
        }
        Ok((r, data))
    }

    fn open_session(&mut self) -> Result<(), String> {
        let (r, _) = self.transact(Op::OpenSession { session: SESSION }, 0)?;
        if r.code == RC_OK || r.code == RC_SESSION_ALREADY_OPEN {
            self.open = true;
            Ok(())
        } else {
            Err(format!("OpenSession: {}", rc_name(r.code)))
        }
    }

    /// `transact`, opening the session first when needed, and retrying a busy device.
    fn ask(&mut self, op: Op, keep: usize) -> Result<(Response, Vec<u8>), String> {
        let mut tries = 0;
        loop {
            if self.resets > MAX_RESETS {
                return Err("the device kept breaking the protocol".into());
            }
            if !self.open && !matches!(op, Op::GetDeviceInfo | Op::OpenSession { .. }) {
                self.open_session()?;
            }
            let r = self.transact(op, keep)?;
            match r.0.code {
                RC_DEVICE_BUSY if tries < 3 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(400));
                }
                RC_SESSION_NOT_OPEN if tries < 1 => {
                    tries += 1;
                    self.open = false;
                }
                _ => return Ok(r),
            }
        }
    }

    /// `ask`, wanting OK and the data.
    fn data(&mut self, op: Op, keep: usize) -> Result<Vec<u8>, String> {
        let (r, d) = self.ask(op, keep)?;
        if r.code == RC_OK {
            Ok(d)
        } else {
            Err(rc_name(r.code))
        }
    }

    /// Reads the event pipe for at most `ms`.
    fn events(&mut self, ms: u64, emit: &mut dyn FnMut(&str, Vec<String>)) {
        let t0 = tick();
        for _ in 0..16 {
            let left = ms.saturating_sub(tick().saturating_sub(t0));
            if left == 0 {
                break;
            }
            let Some(b) = self.bus.read_event(left) else {
                break;
            };
            if let Some(e) = event(&b) {
                let params: Vec<String> = e.params.iter().map(|p| format!("{p:#010X}")).collect();
                emit(
                    "STATUS",
                    vec![format!(
                        "device event: {} ({:#06X}) {}",
                        event_name(e.code),
                        e.code,
                        params.join(" ")
                    )],
                );
            }
        }
    }
}

// ------------------------------------------------------------------ the listing

/// Reads one PTP/MTP interface: device info, storages, then every object's info (at most
/// 5000), never a file's contents. Lines through `emit`: DISK, VOL, FILE, NOTE, STATUS (the
/// storage reader's formats, lun 0). Every transfer goes through `pkt`.
pub fn run(
    f: &PtpFunction,
    stop: &AtomicBool,
    emit: &mut dyn FnMut(&str, Vec<String>),
    pkt: &mut dyn FnMut(&str, u8, &str, u8, Option<&[u8]>, &[u8]),
) {
    let bus = WinUsbBus { f, stop, pkt };
    // Bulk IN in one-second slices (see `read_in`), bulk OUT 5 s, events 100 ms.
    bus.timeout(f.bulk_in, 1_000);
    bus.timeout(f.bulk_out, 5_000);
    if let Some(e) = f.intr_in {
        bus.timeout(e, 100);
    }
    run_on(bus, f.iface, emit);
}

/// One object as listed.
struct Obj {
    handle: u32,
    parent: u32,
    name: String,
    dir: bool,
    size: u64,
    modified: Option<String>,
}

fn disk(
    emit: &mut dyn FnMut(&str, Vec<String>),
    d: Option<&DeviceInfo>,
    blocks: u64,
    removable: bool,
    err: &str,
) {
    let (vendor, product, revision) = d
        .map(|d| (d.manufacturer.clone(), d.model.clone(), d.version.clone()))
        .unwrap_or_default();
    emit(
        "DISK",
        vec![
            "0".into(),
            vendor,
            product,
            revision,
            blocks.to_string(),
            "512".into(),
            "31".into(), // not a SCSI device type: "other"
            removable.to_string(),
            err.to_string(),
        ],
    );
}

fn storage_text(id: u32, s: Option<&StorageInfo>) -> String {
    let Some(s) = s else {
        return format!("storage {id:#010X} · not available");
    };
    let kind = match s.storage_type {
        1 => "fixed ROM",
        2 => "removable ROM",
        3 => "fixed RAM",
        4 => "removable RAM",
        _ => "storage",
    };
    let fs = match s.fs_type {
        1 => "flat",
        2 => "hierarchical",
        3 => "DCF",
        _ => "other layout",
    };
    let access = match s.access {
        0 => "read-write",
        1 => "read-only",
        2 => "read-only (deletable)",
        _ => "access unknown",
    };
    format!(
        "storage {id:#010X} · {kind} · {fs} · {access} · {} free",
        crate::win::human_bytes(s.free_bytes)
    )
}

fn run_on<B: Bus>(bus: B, iface: u8, emit: &mut dyn FnMut(&str, Vec<String>)) {
    let mut s = Session::new(bus);
    emit(
        "STATUS",
        vec![format!(
            "PTP/MTP interface {iface}: listing with read-only PTP operations (nothing is opened, copied or changed)"
        )],
    );
    s.events(300, emit);
    let di = match s
        .data(Op::GetDeviceInfo, DATASET_MAX)
        .and_then(|d| parse_device_info(&d))
    {
        Ok(d) => d,
        Err(e) => {
            disk(emit, None, 0, false, &format!("GetDeviceInfo: {e}"));
            return;
        }
    };
    let scheme = if di.is_mtp() { "MTP" } else { "PTP" };
    for n in device_notes(&di) {
        emit("NOTE", vec![n]);
    }
    if let Err(e) = s.open_session() {
        disk(emit, Some(&di), 0, false, &e);
        return;
    }
    let ids = match s.data(Op::GetStorageIds, DATASET_MAX) {
        Ok(d) => parse_u32_array(&d, MAX_STORAGES).1,
        Err(e) => {
            disk(emit, Some(&di), 0, false, &format!("GetStorageIDs: {e}"));
            let _ = s.transact(Op::CloseSession, 0);
            return;
        }
    };
    let mut stores: Vec<(u32, Option<StorageInfo>)> = Vec::new();
    for id in ids {
        // A logical storage ID of 0: listed by the device but not available.
        if id & 0xFFFF == 0 || stores.iter().any(|x| x.0 == id) {
            stores.push((id, None));
            continue;
        }
        match s
            .data(Op::GetStorageInfo { storage: id }, DATASET_MAX)
            .and_then(|d| parse_storage_info(&d))
        {
            Ok(i) => stores.push((id, Some(i))),
            Err(e) => {
                emit(
                    "NOTE",
                    vec![format!("storage {id:#010X}: GetStorageInfo: {e}")],
                );
                stores.push((id, None));
            }
        }
    }
    let sectors = |i: &StorageInfo| i.max_capacity.div_ceil(512);
    let blocks = stores
        .iter()
        .filter_map(|x| x.1.as_ref())
        .fold(0u64, |a, i| a.saturating_add(sectors(i)));
    let removable = stores
        .iter()
        .any(|x| matches!(x.1.as_ref().map(|i| i.storage_type), Some(2 | 4)));
    disk(emit, Some(&di), blocks, removable, "");
    if stores.iter().all(|x| x.1.is_none()) {
        emit(
            "NOTE",
            vec![
                "no storage is readable: a phone shows its files only once it is unlocked and set to file transfer"
                    .into(),
            ],
        );
    }
    for (i, (id, info)) in stores.iter().enumerate() {
        let label = info
            .as_ref()
            .map(|x| {
                if x.label.is_empty() {
                    x.description.clone()
                } else {
                    x.label.clone()
                }
            })
            .unwrap_or_default();
        emit(
            "VOL",
            vec![
                "0".into(),
                i.to_string(),
                scheme.into(),
                storage_text(*id, info.as_ref()),
                "MTP".into(),
                "0".into(),
                info.as_ref().map(sectors).unwrap_or(0).to_string(),
                label,
            ],
        );
    }
    let mut budget = MAX_OBJECTS;
    let deadline = tick().saturating_add(LIST_MS);
    let mut listed = 0usize;
    for (vol, (id, info)) in stores.iter().enumerate() {
        if info.is_none() || s.bus.stopped() {
            continue;
        }
        let objs = list_storage(&mut s, vol, *id, &mut budget, deadline, emit);
        let named: Vec<(u32, u32, String)> = objs
            .iter()
            .map(|o| (o.handle, o.parent, o.name.clone()))
            .collect();
        let paths = build_paths(&named);
        let broken = paths.iter().filter(|p| p.1.is_some()).count();
        if broken > 0 {
            emit(
                "NOTE",
                vec![format!(
                    "storage {vol}: {broken} object(s) whose folder chain does not reach the top (loop, too deep or a folder not listed) are shown under \\…"
                )],
            );
        }
        if objs.iter().any(|o| !o.dir && o.size == 0xFFFF_FFFF) {
            emit(
                "NOTE",
                vec![format!(
                    "storage {vol}: some files are 4 GiB or larger (PTP gives no exact size above that)"
                )],
            );
        }
        for (o, (path, _)) in objs.iter().zip(paths) {
            emit(
                "FILE",
                vec![
                    "0".into(),
                    vol.to_string(),
                    path,
                    o.dir.to_string(),
                    o.size.to_string(),
                    "false".into(),
                    "false".into(),
                    o.modified.clone().unwrap_or_default(),
                    name_flags(&o.name, o.dir, false).join(","),
                ],
            );
        }
        listed += objs.len();
    }
    if budget == 0 {
        emit(
            "NOTE",
            vec![format!(
                "stopped at {MAX_OBJECTS} objects; the rest are not listed"
            )],
        );
    }
    if tick() >= deadline {
        emit(
            "NOTE",
            vec!["the listing took too long and was cut short".into()],
        );
    }
    let stopped = s.bus.stopped();
    if !stopped {
        let _ = s.transact(Op::CloseSession, 0);
        s.events(300, emit);
    }
    emit(
        "STATUS",
        vec![format!(
            "{scheme} listing {}: {listed} object(s) on {} storage(s)",
            if stopped { "stopped" } else { "done" },
            stores.len()
        )],
    );
}

/// Every object of one storage: all handles at once (parent 0), or folder by folder when
/// the device cannot do that (or answered with the top level only).
fn list_storage<B: Bus>(
    s: &mut Session<B>,
    vol: usize,
    storage: u32,
    budget: &mut usize,
    deadline: u64,
    emit: &mut dyn FnMut(&str, Vec<String>),
) -> Vec<Obj> {
    let mut objs: Vec<Obj> = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    let mut queue: VecDeque<(u32, usize)> = VecDeque::new();
    let mut failures = 0usize;
    let keep = |budget: usize| 4 + 4 * budget;
    let flat = s.data(
        Op::GetObjectHandles {
            storage,
            format: 0,
            parent: 0,
        },
        keep(*budget),
    );
    let flat_ok = flat.is_ok();
    match flat {
        Ok(d) => {
            let (claimed, hs) = parse_u32_array(&d, *budget);
            if claimed > hs.len() as u64 {
                emit(
                    "NOTE",
                    vec![format!(
                        "storage {vol}: the device lists {claimed} objects; {} are read",
                        hs.len()
                    )],
                );
            }
            // Nothing at all: some devices only answer folder by folder.
            if hs.is_empty() {
                queue.push_back((0xFFFF_FFFF, 0));
            }
            for h in hs {
                if !fetch(s, h, &mut seen, &mut objs, budget, deadline, &mut failures) {
                    break;
                }
                if objs.len() % 250 == 0 && !objs.is_empty() {
                    emit(
                        "STATUS",
                        vec![format!("storage {vol}: {} objects read…", objs.len())],
                    );
                }
            }
            // A device that answered "everything" with the top level only.
            if objs.iter().any(|o| o.dir)
                && objs
                    .iter()
                    .all(|o| o.parent == 0 || o.parent == 0xFFFF_FFFF)
            {
                queue.extend(objs.iter().filter(|o| o.dir).map(|o| (o.handle, 1)));
            }
        }
        Err(e) => {
            emit(
                "NOTE",
                vec![format!(
                    "storage {vol}: listing everything at once failed ({e}); walking folder by folder"
                )],
            );
            queue.push_back((0xFFFF_FFFF, 0));
        }
    }
    let mut walked = 0usize;
    while let Some((parent, depth)) = queue.pop_front() {
        walked += 1;
        if *budget == 0 || tick() >= deadline || s.bus.stopped() || walked > MAX_OBJECTS {
            break;
        }
        let hs = match s.data(
            Op::GetObjectHandles {
                storage,
                format: 0,
                parent,
            },
            keep(*budget),
        ) {
            Ok(d) => parse_u32_array(&d, *budget).1,
            Err(_) => {
                failures += 1;
                if failures > 20 {
                    break;
                }
                continue;
            }
        };
        for h in hs {
            let before = objs.len();
            if !fetch(s, h, &mut seen, &mut objs, budget, deadline, &mut failures) {
                break;
            }
            if objs.len() > before {
                let o = &objs[objs.len() - 1];
                if o.dir && depth < WALK_DEPTH {
                    queue.push_back((o.handle, depth + 1));
                }
            }
        }
    }
    if (flat_ok && failures > 0) || (!flat_ok && failures > 1) {
        emit(
            "NOTE",
            vec![format!(
                "storage {vol}: {failures} object(s) or folder(s) could not be read"
            )],
        );
    }
    objs
}

/// GetObjectInfo for one handle not seen before. `false` when the listing must stop.
#[allow(clippy::too_many_arguments)]
fn fetch<B: Bus>(
    s: &mut Session<B>,
    h: u32,
    seen: &mut HashSet<u32>,
    objs: &mut Vec<Obj>,
    budget: &mut usize,
    deadline: u64,
    failures: &mut usize,
) -> bool {
    if *budget == 0 || tick() >= deadline || s.bus.stopped() || *failures > 20 {
        return false;
    }
    if h == 0 || h == 0xFFFF_FFFF || !seen.insert(h) {
        return true;
    }
    match s
        .data(Op::GetObjectInfo { handle: h }, DATASET_MAX)
        .and_then(|d| parse_object_info(&d))
    {
        Ok(i) => {
            *budget -= 1;
            let name = clean(&i.filename);
            objs.push(Obj {
                handle: h,
                parent: i.parent,
                name: if name.is_empty() {
                    format!("[object {h:#010X}]")
                } else {
                    name
                },
                dir: i.is_folder(),
                size: if i.is_folder() { 0 } else { i.size as u64 },
                modified: i.modified.or(i.captured),
            });
            true
        }
        Err(e) => {
            *failures += 1;
            // A broken session that cannot be reopened ends the listing.
            !e.contains("kept breaking")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ptp_str(s: &str) -> Vec<u8> {
        if s.is_empty() {
            return vec![0];
        }
        let u: Vec<u16> = s.encode_utf16().chain([0]).collect();
        let mut b = vec![u.len() as u8];
        b.extend(u.iter().flat_map(|x| x.to_le_bytes()));
        b
    }

    fn arr16(v: &[u16]) -> Vec<u8> {
        let mut b = (v.len() as u32).to_le_bytes().to_vec();
        b.extend(v.iter().flat_map(|x| x.to_le_bytes()));
        b
    }

    fn arr32(v: &[u32]) -> Vec<u8> {
        let mut b = (v.len() as u32).to_le_bytes().to_vec();
        b.extend(v.iter().flat_map(|x| x.to_le_bytes()));
        b
    }

    fn device_info(ext: u32, desc: &str, ops: &[u16]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(100u16.to_le_bytes());
        b.extend(ext.to_le_bytes());
        b.extend(100u16.to_le_bytes());
        b.extend(ptp_str(desc));
        b.extend(0u16.to_le_bytes());
        b.extend(arr16(ops));
        b.extend(arr16(&[0x4002, 0x4004]));
        b.extend(arr16(&[0x5001]));
        b.extend(arr16(&[]));
        b.extend(arr16(&[0x3801, 0x3001]));
        b.extend(ptp_str("Acme"));
        b.extend(ptp_str("Phone X"));
        b.extend(ptp_str("1.0.0"));
        b.extend(ptp_str("SN123"));
        b
    }

    fn storage_info(desc: &str, label: &str) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(4u16.to_le_bytes());
        b.extend(2u16.to_le_bytes());
        b.extend(0u16.to_le_bytes());
        b.extend(64_000_000_000u64.to_le_bytes());
        b.extend(12_000_000_000u64.to_le_bytes());
        b.extend(0xFFFF_FFFFu32.to_le_bytes());
        b.extend(ptp_str(desc));
        b.extend(ptp_str(label));
        b
    }

    fn object_info(storage: u32, parent: u32, name: &str, dir: bool, size: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(storage.to_le_bytes());
        b.extend((if dir { FORMAT_ASSOCIATION } else { 0x3000u16 }).to_le_bytes());
        b.extend(0u16.to_le_bytes());
        b.extend(size.to_le_bytes());
        b.extend([0u8; 2 + 24]);
        b.extend(parent.to_le_bytes());
        b.extend((if dir { 1u16 } else { 0 }).to_le_bytes());
        b.extend([0u8; 8]);
        b.extend(ptp_str(name));
        b.extend(ptp_str("20261214T223100"));
        b.extend(ptp_str("20261215T103000.0+0100"));
        b.extend(ptp_str(""));
        b
    }

    #[test]
    fn command_containers_are_read_only_and_well_formed() {
        assert_eq!(
            command(Op::GetObjectInfo { handle: 0x1234 }, 7),
            vec![16, 0, 0, 0, 1, 0, 0x08, 0x10, 7, 0, 0, 0, 0x34, 0x12, 0, 0]
        );
        assert_eq!(
            command(Op::GetDeviceInfo, 0),
            vec![12, 0, 0, 0, 1, 0, 0x01, 0x10, 0, 0, 0, 0]
        );
        let c = command(
            Op::GetObjectHandles {
                storage: 0x0001_0001,
                format: 0,
                parent: 0xFFFF_FFFF,
            },
            9,
        );
        assert_eq!(c.len(), 24);
        assert_eq!(le32(&c, 12), 0x0001_0001);
        assert_eq!(le32(&c, 16), 0);
        assert_eq!(le32(&c, 20), 0xFFFF_FFFF);
        for op in [
            Op::GetDeviceInfo,
            Op::OpenSession { session: 1 },
            Op::CloseSession,
            Op::GetStorageIds,
            Op::GetStorageInfo { storage: 1 },
            Op::GetObjectHandles {
                storage: 1,
                format: 0,
                parent: 0,
            },
            Op::GetObjectInfo { handle: 1 },
        ] {
            let c = command(op, 3);
            let h = header(&c).unwrap();
            assert_eq!(h.len as usize, c.len());
            assert_eq!(h.kind, KIND_COMMAND);
            assert!(
                [0x1001, 0x1002, 0x1003, 0x1004, 0x1005, 0x1007, 0x1008].contains(&h.code),
                "{op:?}"
            );
            assert!(!is_write_op(h.code));
        }
    }

    #[test]
    fn response_and_event_containers() {
        let mut b = vec![20, 0, 0, 0, 3, 0, 0x01, 0x20, 5, 0, 0, 0];
        b.extend(7u32.to_le_bytes());
        b.extend(8u32.to_le_bytes());
        assert_eq!(
            response(&b),
            Some(Response {
                code: RC_OK,
                tid: 5,
                params: vec![7, 8]
            })
        );
        assert_eq!(event(&b), None, "a response is not an event");
        assert_eq!(response(&b[..15]), None, "truncated");
        let mut big = b.clone();
        big[0] = 200;
        assert_eq!(response(&big), None, "longer than five parameters");
        assert_eq!(response(&[3, 0, 0]), None);
        let mut e = vec![16, 0, 0, 0, 4, 0, 0x04, 0x40, 0, 0, 0, 0];
        e.extend(0x0001_0001u32.to_le_bytes());
        assert_eq!(event(&e).unwrap().params, vec![0x0001_0001]);
    }

    #[test]
    fn parses_device_info() {
        let b = device_info(
            6,
            "microsoft.com: 1.0; android.com: 1.0;",
            &[
                0x1001, 0x1002, 0x1009, 0x100B, 0x100D, 0x100F, 0x9805, 0x9812, 0x9999,
            ],
        );
        let d = parse_device_info(&b).unwrap();
        assert!(d.complete && d.is_mtp());
        assert_eq!(d.standard_version, 100);
        assert_eq!(d.manufacturer, "Acme");
        assert_eq!(d.model, "Phone X");
        assert_eq!(d.version, "1.0.0");
        assert_eq!(d.serial, "SN123");
        assert_eq!(d.events, vec![0x4002, 0x4004]);
        let notes = device_notes(&d).join("\n");
        assert!(notes.contains("DeleteObject, SendObject, FormatStore, UpdateDeviceFirmware"));
        assert!(notes.contains("0x9999"), "{notes}");
        assert!(!notes.contains("GetObject,"), "reads are not flagged");
        // A camera without the MTP extension.
        let d = parse_device_info(&device_info(0xB, "", &[0x1001])).unwrap();
        assert!(!d.is_mtp());
    }

    #[test]
    fn hostile_device_info() {
        let b = device_info(6, "x", &[0x1001]);
        assert!(parse_device_info(&b[..10]).is_err());
        assert!(parse_device_info(&[]).is_err());
        // The tail cut: identity strings missing, still usable.
        let d = parse_device_info(&b[..b.len() - 20]).unwrap();
        assert!(!d.complete);
        assert_eq!(d.operations, vec![0x1001]);
        assert!(device_notes(&d).join(" ").contains("cut short"));
        // An array claiming four billion entries.
        let mut h = b[..8].to_vec();
        h.extend([0, 0, 0]);
        h.extend(0xFFFF_FFFFu32.to_le_bytes());
        assert!(parse_device_info(&h).is_err());
        // A string claiming 255 characters with 3 bytes behind it.
        let mut s = b[..8].to_vec();
        s.extend([255, 1, 2, 3]);
        assert!(parse_device_info(&s).is_err());
        // Control characters and a lone surrogate in a string.
        let mut c = vec![4u8];
        c.extend([b'A', 0, 0x0A, 0, 0x00, 0xD8, 0, 0]);
        let mut cur = Cur::new(&c);
        assert_eq!(tidy(&cur.string().unwrap()), "A?\u{FFFD}");
        let mut x = 0x9E37_79B9u32;
        for _ in 0..3000 {
            let n = (x % 200) as usize;
            let junk: Vec<u8> = (0..n)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let _ = parse_device_info(&junk);
            let _ = parse_storage_info(&junk);
            let _ = parse_object_info(&junk);
            let _ = parse_u32_array(&junk, 10);
            let _ = response(&junk);
        }
    }

    #[test]
    fn parses_storage_and_object_info() {
        let s = parse_storage_info(&storage_info("Internal shared storage", "")).unwrap();
        assert_eq!(s.max_capacity, 64_000_000_000);
        assert_eq!(s.free_bytes, 12_000_000_000);
        assert_eq!(s.description, "Internal shared storage");
        assert_eq!(s.label, "");
        assert!(parse_storage_info(&storage_info("a", "b")[..20]).is_err());
        let o = parse_object_info(&object_info(
            0x0001_0001,
            7,
            "IMG_0001.JPG",
            false,
            2_811_904,
        ))
        .unwrap();
        assert_eq!(o.parent, 7);
        assert_eq!(o.size, 2_811_904);
        assert_eq!(o.filename, "IMG_0001.JPG");
        assert_eq!(o.modified.as_deref(), Some("2026-12-15 10:30"));
        assert_eq!(o.captured.as_deref(), Some("2026-12-14 22:31"));
        assert!(!o.is_folder());
        assert!(
            parse_object_info(&object_info(1, 0, "DCIM", true, 0))
                .unwrap()
                .is_folder()
        );
        let full = object_info(1, 0, "x", false, 1);
        assert!(parse_object_info(&full[..40]).is_err());
        assert_eq!(ptp_date("2026121"), None);
        assert_eq!(ptp_date("20261399T000000"), None);
        assert_eq!(ptp_date("2026x215T103000"), None);
        assert_eq!(ptp_date("20261215 103000"), None);
        assert_eq!(parse_u32_array(&arr32(&[1, 2, 3]), 2), (3, vec![1, 2]));
        let mut t = arr32(&[1, 2, 3]);
        t.truncate(10);
        assert_eq!(parse_u32_array(&t, 10), (3, vec![1]));
    }

    #[test]
    fn paths_survive_cycles_and_orphans() {
        let o = |h: u32, p: u32, n: &str| (h, p, n.to_string());
        let objs = vec![
            o(1, 0, "DCIM"),
            o(2, 1, "100CANON"),
            o(3, 2, "IMG.JPG"),
            o(4, 0xFFFF_FFFF, "top.txt"),
            o(10, 11, "a"),
            o(11, 10, "b"),
            o(12, 12, "self"),
            o(13, 99, "orphan.exe"),
        ];
        let p = build_paths(&objs);
        assert_eq!(p[0], ("\\DCIM".into(), None));
        assert_eq!(p[2], ("\\DCIM\\100CANON\\IMG.JPG".into(), None));
        assert_eq!(p[3].0, "\\top.txt");
        assert_eq!(p[4], ("\\…\\b\\a".into(), Some("folder loop")));
        assert_eq!(p[6], ("\\…\\self".into(), Some("folder loop")));
        assert_eq!(p[7], ("\\…\\orphan.exe".into(), Some("folder not listed")));
        // A chain of 100 folders.
        let chain: Vec<(u32, u32, String)> =
            (1..=100u32).map(|i| (i, i - 1, format!("d{i}"))).collect();
        let p = build_paths(&chain);
        assert_eq!(p[99].1, Some("folder chain too deep"));
        assert!(p[99].0.starts_with("\\…\\d"));
        assert_eq!(p[10].0.matches('\\').count(), 11);
    }

    // ---------------------------------------------------------- a scripted device

    type Tamper = fn(u16, &mut Vec<Vec<u8>>);

    struct Dev {
        info: Vec<u8>,
        storages: Vec<(u32, Vec<u8>)>,
        /// (handle, parent, ObjectInfo)
        objects: Vec<(u32, u32, Vec<u8>)>,
        /// Supports parent 0 (every object at once).
        flat: bool,
        /// What "every object" returns: 0 all, 1 the top level only, 2 nothing.
        flat_answer: u8,
        /// Transfer size for data phases.
        chunk: usize,
        /// A zero-length packet after every data phase.
        zlp: bool,
        /// The response glued to the end of the data (no short packet in between).
        glue: bool,
        tamper: Option<Tamper>,
        out: Vec<Vec<u8>>,
        ctrl: Vec<Ctrl>,
        q: VecDeque<Vec<u8>>,
    }

    impl Dev {
        fn new() -> Dev {
            let sid = 0x0001_0001;
            Dev {
                info: device_info(6, "microsoft.com: 1.0;", &[0x1001, 0x1007, 0x100B]),
                storages: vec![(sid, storage_info("Internal shared storage", ""))],
                objects: vec![
                    (1, 0, object_info(sid, 0, "DCIM", true, 0)),
                    (2, 1, object_info(sid, 1, "Camera", true, 0)),
                    (3, 2, object_info(sid, 2, "IMG_0001.JPG", false, 2_811_904)),
                    (4, 0, object_info(sid, 0, "Download", true, 0)),
                    (5, 4, object_info(sid, 4, "invoice.pdf.exe", false, 284_160)),
                    (6, 0, object_info(sid, 0, "autorun.inf", false, 64)),
                ],
                flat: true,
                flat_answer: 0,
                chunk: 64 * 1024,
                zlp: false,
                glue: false,
                tamper: None,
                out: Vec::new(),
                ctrl: Vec::new(),
                q: VecDeque::new(),
            }
        }
    }

    fn container(kind: u16, code: u16, tid: u32, payload: &[u8]) -> Vec<u8> {
        let mut b = ((12 + payload.len()) as u32).to_le_bytes().to_vec();
        b.extend(kind.to_le_bytes());
        b.extend(code.to_le_bytes());
        b.extend(tid.to_le_bytes());
        b.extend_from_slice(payload);
        b
    }

    impl Bus for Dev {
        fn write_out(&mut self, b: &[u8]) -> Result<(), String> {
            self.out.push(b.to_vec());
            let h = header(b).expect("a command container");
            let p = |i: usize| le32(b, 12 + 4 * i);
            let (rc, data): (u16, Option<Vec<u8>>) = match h.code {
                0x1001 => (RC_OK, Some(self.info.clone())),
                0x1002 | 0x1003 => (RC_OK, None),
                0x1004 => (
                    RC_OK,
                    Some(arr32(
                        &self.storages.iter().map(|s| s.0).collect::<Vec<_>>(),
                    )),
                ),
                0x1005 => match self.storages.iter().find(|s| s.0 == p(0)) {
                    Some(s) => (RC_OK, Some(s.1.clone())),
                    None => (0x2008, None),
                },
                0x1007 => {
                    let parent = p(2);
                    if parent == 0 && !self.flat {
                        (0x2006, None)
                    } else if parent == 0 && self.flat_answer == 2 {
                        (RC_OK, Some(arr32(&[])))
                    } else {
                        let parent = if parent == 0 && self.flat_answer == 1 {
                            0xFFFF_FFFF
                        } else {
                            parent
                        };
                        let hs: Vec<u32> = self
                            .objects
                            .iter()
                            .filter(|o| match parent {
                                0 => true,
                                0xFFFF_FFFF => o.1 == 0,
                                x => o.1 == x,
                            })
                            .map(|o| o.0)
                            .collect();
                        (RC_OK, Some(arr32(&hs)))
                    }
                }
                0x1008 => match self.objects.iter().find(|o| o.0 == p(0)) {
                    Some(o) => (RC_OK, Some(o.2.clone())),
                    None => (0x2009, None),
                },
                c => panic!("{c:#06X} is not a read-only operation"),
            };
            let mut transfers = Vec::new();
            if let Some(d) = data {
                let c = container(KIND_DATA, h.code, h.tid, &d);
                transfers.extend(c.chunks(self.chunk).map(|x| x.to_vec()));
                if self.zlp {
                    transfers.push(Vec::new());
                }
            }
            let r = container(KIND_RESPONSE, rc, h.tid, &[]);
            match (self.glue, transfers.last_mut()) {
                (true, Some(t)) if !t.is_empty() => t.extend(r),
                _ => transfers.push(r),
            }
            if let Some(t) = self.tamper {
                t(h.code, &mut transfers);
            }
            self.q.extend(transfers);
            Ok(())
        }
        fn read_in(&mut self, _: u64) -> Result<Vec<u8>, String> {
            self.q.pop_front().ok_or_else(|| "no answer in time".into())
        }
        fn read_event(&mut self, _: u64) -> Option<Vec<u8>> {
            None
        }
        fn control(&mut self, c: Ctrl) -> Option<Vec<u8>> {
            self.ctrl.push(c);
            self.q.clear();
            Some(Vec::new())
        }
        fn clear(&mut self) {}
        fn stopped(&self) -> bool {
            false
        }
    }

    impl<B: Bus> Bus for &mut B {
        fn write_out(&mut self, b: &[u8]) -> Result<(), String> {
            (**self).write_out(b)
        }
        fn read_in(&mut self, w: u64) -> Result<Vec<u8>, String> {
            (**self).read_in(w)
        }
        fn read_event(&mut self, w: u64) -> Option<Vec<u8>> {
            (**self).read_event(w)
        }
        fn control(&mut self, c: Ctrl) -> Option<Vec<u8>> {
            (**self).control(c)
        }
        fn clear(&mut self) {
            (**self).clear()
        }
        fn stopped(&self) -> bool {
            (**self).stopped()
        }
    }

    fn run_dev(dev: &mut Dev) -> Vec<(String, Vec<String>)> {
        let mut lines = Vec::new();
        run_on(dev, 0, &mut |k: &str, f: Vec<String>| {
            lines.push((k.to_string(), f))
        });
        lines
    }

    fn files(lines: &[(String, Vec<String>)]) -> Vec<(String, String)> {
        lines
            .iter()
            .filter(|l| l.0 == "FILE")
            .map(|l| (l.1[2].clone(), l.1[8].clone()))
            .collect()
    }

    fn assert_read_only(dev: &Dev) {
        for c in &dev.out {
            let h = header(c).unwrap();
            assert_eq!(h.kind, KIND_COMMAND);
            assert_eq!(h.len as usize, c.len());
            assert!(c.len() <= 24);
            assert!([0x1001, 0x1002, 0x1003, 0x1004, 0x1005, 0x1007, 0x1008].contains(&h.code));
        }
    }

    fn expected() -> Vec<(String, String)> {
        [
            ("\\DCIM", ""),
            ("\\DCIM\\Camera", ""),
            ("\\DCIM\\Camera\\IMG_0001.JPG", ""),
            ("\\Download", ""),
            ("\\Download\\invoice.pdf.exe", "executable,double-extension"),
            ("\\autorun.inf", "autorun"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
    }

    #[test]
    fn lists_a_phone_through_the_storage_lines() {
        let mut dev = Dev::new();
        let lines = run_dev(&mut dev);
        let disk = lines.iter().find(|l| l.0 == "DISK").unwrap();
        assert_eq!(
            disk.1,
            vec![
                "0",
                "Acme",
                "Phone X",
                "1.0.0",
                "125000000",
                "512",
                "31",
                "true",
                ""
            ]
        );
        let vol = lines.iter().find(|l| l.0 == "VOL").unwrap();
        assert_eq!(vol.1[2], "MTP");
        assert_eq!(vol.1[4], "MTP");
        assert_eq!(vol.1[6], "125000000");
        assert_eq!(vol.1[7], "Internal shared storage");
        assert!(vol.1[3].contains("removable RAM") && vol.1[3].contains("read-write"));
        let mut got = files(&lines);
        got.sort();
        let mut want = expected();
        want.sort();
        assert_eq!(got, want);
        let f = lines
            .iter()
            .find(|l| l.0 == "FILE" && l.1[2].ends_with(".JPG"))
            .unwrap();
        assert_eq!(f.1[4], "2811904");
        assert_eq!(f.1[7], "2026-12-15 10:30");
        assert!(
            lines
                .iter()
                .any(|l| l.0 == "NOTE" && l.1[0].contains("DeleteObject"))
        );
        assert!(dev.ctrl.is_empty(), "no reset needed");
        assert_read_only(&dev);
        // OpenSession has transaction 0, the next operation 1.
        let opens: Vec<&Vec<u8>> = dev.out.iter().filter(|c| le16(c, 6) == 0x1002).collect();
        assert_eq!(le32(opens[0], 8), 0);
        let i = dev.out.iter().position(|c| le16(c, 6) == 0x1002).unwrap();
        assert_eq!(le32(&dev.out[i + 1], 8), 1);
        assert_eq!(le16(dev.out.last().unwrap(), 6), 0x1003, "session closed");
    }

    #[test]
    fn multi_packet_data_phases_zlps_and_glued_responses() {
        for (chunk, zlp, glue) in [
            (64, false, false),
            (7, true, false),
            (512, false, true),
            (13, true, true),
        ] {
            let mut dev = Dev::new();
            dev.chunk = chunk;
            dev.zlp = zlp;
            dev.glue = glue;
            let lines = run_dev(&mut dev);
            let mut got = files(&lines);
            got.sort();
            let mut want = expected();
            want.sort();
            assert_eq!(got, want, "chunk {chunk} zlp {zlp} glue {glue}");
            assert!(dev.ctrl.is_empty(), "chunk {chunk} zlp {zlp} glue {glue}");
        }
    }

    #[test]
    fn walks_folders_when_everything_at_once_is_refused() {
        // Refused, answered with the top level only, answered with nothing.
        for (flat, answer) in [(false, 0), (true, 1), (true, 2)] {
            let mut dev = Dev::new();
            dev.flat = flat;
            dev.flat_answer = answer;
            let lines = run_dev(&mut dev);
            let mut got = files(&lines);
            got.sort();
            let mut want = expected();
            want.sort();
            assert_eq!(got, want, "flat {flat} answer {answer}");
            assert_read_only(&dev);
        }
    }

    #[test]
    fn object_loops_and_missing_objects() {
        let mut dev = Dev::new();
        let sid = 0x0001_0001;
        dev.objects
            .push((20, 21, object_info(sid, 21, "a", true, 0)));
        dev.objects
            .push((21, 20, object_info(sid, 20, "b", true, 0)));
        dev.objects
            .push((22, 22, object_info(sid, 22, "me.lnk", false, 1)));
        dev.objects.push((23, 0, vec![1, 2, 3])); // malformed ObjectInfo
        let lines = run_dev(&mut dev);
        let got = files(&lines);
        assert!(got.contains(&("\\…\\b\\a".into(), "".into())));
        assert!(got.contains(&("\\…\\me.lnk".into(), "shortcut".into())));
        assert_eq!(got.len(), 9);
        assert!(
            lines
                .iter()
                .any(|l| l.0 == "NOTE" && l.1[0].contains("\\…"))
        );
    }

    #[test]
    fn hostile_devices_are_reset_and_contained() {
        // A data phase claiming a gigabyte.
        let mut dev = Dev::new();
        dev.tamper = Some(|code, t| {
            if code == 0x1001 {
                t[0][0..4].copy_from_slice(&0x4000_0000u32.to_le_bytes());
            }
        });
        let lines = run_dev(&mut dev);
        assert_eq!(dev.ctrl, vec![Ctrl::DeviceReset]);
        let disk = lines.iter().find(|l| l.0 == "DISK").unwrap();
        assert!(disk.1[8].contains("refused"), "{:?}", disk.1);
        assert!(!lines.iter().any(|l| l.0 == "FILE"));

        // A wrong transaction ID for one object: reset, session reopened, the rest listed.
        let mut dev = Dev::new();
        dev.tamper = Some(|code, t| {
            if code == 0x1008 {
                if let Some(r) = t.last_mut() {
                    if r.len() == 12 && le16(r, 4) == KIND_RESPONSE {
                        let tid = le32(r, 8);
                        if tid == 7 {
                            r[8..12].copy_from_slice(&999u32.to_le_bytes());
                        }
                    }
                }
            }
        });
        let lines = run_dev(&mut dev);
        assert_eq!(dev.ctrl, vec![Ctrl::DeviceReset]);
        assert_eq!(files(&lines).len(), 5);
        assert!(dev.out.iter().filter(|c| le16(c, 6) == 0x1002).count() == 2);
        assert_read_only(&dev);

        // Garbage for every answer: bounded, a DISK line with the error, no panic.
        let mut dev = Dev::new();
        dev.tamper = Some(|_, t| {
            for x in t.iter_mut() {
                *x = vec![0xEE; 40];
            }
        });
        let lines = run_dev(&mut dev);
        assert!(lines.iter().any(|l| l.0 == "DISK" && !l.1[8].is_empty()));
        assert!(dev.out.len() < 10);

        // A device that never answers.
        let mut dev = Dev::new();
        dev.tamper = Some(|_, t| t.clear());
        let lines = run_dev(&mut dev);
        assert!(
            lines
                .iter()
                .any(|l| l.0 == "DISK" && l.1[8].contains("no answer"))
        );

        // A handle list claiming a million objects, and a storage that is not available.
        let mut dev = Dev::new();
        dev.storages.push((0x0002_0000, storage_info("SD", "")));
        dev.tamper = Some(|code, t| {
            if code == 0x1007 {
                t[0][12..16].copy_from_slice(&1_000_000u32.to_le_bytes());
            }
        });
        let lines = run_dev(&mut dev);
        assert!(
            lines
                .iter()
                .any(|l| l.0 == "NOTE" && l.1[0].contains("1000000"))
        );
        assert_eq!(lines.iter().filter(|l| l.0 == "VOL").count(), 2);
        assert_eq!(files(&lines).len(), 6);

        // Random answers.
        static SEED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
        for _ in 0..200 {
            let mut dev = Dev::new();
            dev.chunk = 9;
            dev.tamper = Some(|_, t| {
                for x in t.iter_mut() {
                    let mut s = SEED.fetch_add(0x9E37_79B9, Ordering::Relaxed) | 1;
                    for b in x.iter_mut() {
                        s ^= s << 13;
                        s ^= s >> 17;
                        s ^= s << 5;
                        if s % 7 == 0 {
                            *b = s as u8;
                        }
                    }
                }
            });
            let _ = run_dev(&mut dev);
            assert_read_only(&dev);
        }
    }
}
