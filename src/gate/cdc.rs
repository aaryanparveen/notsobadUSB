//! CDC functions through WinUSB: serial ports (CDC-ACM, capture-only) and USB network
//! adapters (CDC-ECM, CDC-NCM, RNDIS: captured, then briefly probed), which is how
//! PoisonTap, LAN Turtle, Bash Bunny and Pi Zero gadgets present themselves.
//!
//! The host sends only the control requests a CDC function needs before it starts talking,
//! and `Request` is the whole list: the type cannot express anything else. A serial port's
//! bulk OUT pipe is never written (`CdcFunction` carries none for it), so it never receives a
//! byte of input.
//!
//! A network function's bulk OUT pipe carries only the short active probe of netprobe.rs:
//! Ethernet frames that only that module can build (`OutFrame`), at most
//! `netprobe::MAX_FRAMES` of them within `netprobe::WINDOW` of the start, wrapped here as the
//! function wants them (as is for ECM, in an NTB16 for NCM, in a REMOTE_NDIS_PACKET_MSG for
//! RNDIS). They reach the device and nothing else: no Windows network stack is bound to it.
//! RNDIS control traffic is still only `RndisMsg`.
//!
//! Everything the device sends back is hostile input: bounds-checked, every loop bounded,
//! sizes capped, safe Rust except the WinUSB calls themselves, and a decoder panic only loses
//! that one transfer.
//!
//! Specs: USB CDC 1.2 (PSTN 1.2 for ACM, ECM 1.2), USB NCM 1.0, Microsoft RNDIS 1.0.

use super::netdecode::{escape, summarize};
use super::netprobe::{OutFrame, Prober};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, Instant};
use windows_sys::Win32::Devices::Usb::{
    AUTO_CLEAR_STALL, PIPE_TRANSFER_TIMEOUT, WINUSB_INTERFACE_HANDLE, WINUSB_SETUP_PACKET,
    WinUsb_AbortPipe, WinUsb_ControlTransfer, WinUsb_ReadPipe, WinUsb_SetCurrentAlternateSetting,
    WinUsb_SetPipePolicy, WinUsb_WritePipe,
};

/// Lines driven by device data (SERIAL, NET, notifications) per second; the rest are counted.
const LINES_PER_SEC: u32 = 200;
/// Longest serial line, in device bytes, before it is cut.
const MAX_LINE: usize = 256;
/// What we tell an RNDIS device it may send in one transfer, and our read size.
const RNDIS_MAX_TRANSFER: u32 = 16384;
/// Directed, broadcast, multicast, all-multicast, promiscuous (CDC bit layout): gadgets filter
/// with these bits before sending, so all of them on means we see everything it emits.
const CDC_FILTER_ALL: u16 = 0x001F;
/// The same for RNDIS (NDIS bit layout: directed, multicast, all-multicast, broadcast,
/// promiscuous).
const RNDIS_FILTER_ALL: u32 = 0x0000_002F;
const OID_802_3_PERMANENT_ADDRESS: u32 = 0x0101_0101;
const OID_GEN_MAXIMUM_FRAME_SIZE: u32 = 0x0001_0106;
const OID_GEN_CURRENT_PACKET_FILTER: u32 = 0x0001_010E;

// ------------------------------------------------------------------------------ the API

/// The kind of CDC function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdcKind {
    /// Serial port (02/02, protocol not FF), data on a bulk IN pipe.
    Acm,
    /// Ethernet Control Model (02/06): one frame per bulk transfer.
    Ecm,
    /// Network Control Model (02/0D): frames packed in NTBs.
    Ncm,
    /// Microsoft RNDIS (02/02/FF, E0/01/03 or EF/04/01): frames in REMOTE_NDIS_PACKET_MSGs.
    Rndis,
}

impl CdcKind {
    pub fn label(self) -> &'static str {
        match self {
            CdcKind::Acm => "CDC-ACM serial port",
            CdcKind::Ecm => "CDC-ECM network adapter",
            CdcKind::Ncm => "CDC-NCM network adapter",
            CdcKind::Rndis => "RNDIS network adapter",
        }
    }

    fn of(class: u8, sub: u8, proto: u8) -> Option<CdcKind> {
        match (class, sub, proto) {
            (0x02, 0x02, 0xFF) | (0xE0, 0x01, 0x03) | (0xEF, 0x04, 0x01) => Some(CdcKind::Rndis),
            (0x02, 0x02, _) => Some(CdcKind::Acm),
            (0x02, 0x06, _) => Some(CdcKind::Ecm),
            (0x02, 0x0D, _) => Some(CdcKind::Ncm),
            _ => None,
        }
    }
}

/// One CDC function of the captured device, with the WinUSB handles to drive it. Only a
/// network function has a bulk OUT endpoint here, for the probe's frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CdcFunction {
    pub kind: CdcKind,
    /// The communication (control) interface: class requests and notifications.
    pub control_iface: u8,
    pub control_class: u8,
    /// WINUSB_INTERFACE_HANDLE of `control_iface`, as usize.
    pub control_handle: usize,
    /// Interrupt IN endpoint for notifications, and its max packet size.
    pub notify_in: Option<u8>,
    pub notify_max: u16,
    /// The data interface (the same as the control interface for a few one-interface ACMs).
    pub data_iface: u8,
    pub data_class: u8,
    /// Its alternate setting that has the bulk endpoints (ECM/NCM: 1; `run` selects it).
    pub data_alt: u8,
    /// WINUSB_INTERFACE_HANDLE of `data_iface`, as usize.
    pub data_handle: usize,
    pub bulk_in: u8,
    pub bulk_in_max: u16,
    /// ECM, NCM, RNDIS: the bulk OUT endpoint of the same alternate setting, and its max
    /// packet size (never set for a serial port).
    pub bulk_out: Option<u8>,
    pub bulk_out_max: u16,
    /// ECM/NCM: string index of the MAC address (0 = none), and wMaxSegmentSize (0 = unknown).
    pub mac_string: u8,
    pub max_segment: u16,
}

/// The CDC functions in a raw configuration descriptor (as read with GET_DESCRIPTOR, all
/// `wTotalLength` bytes). `handles` maps bInterfaceNumber to its WinUSB interface handle (as
/// usize) for every interface opened: the WinUsb_Initialize handle and each
/// WinUsb_GetAssociatedInterface one, numbered by WinUsb_QueryInterfaceSettings(h, 0). A
/// function whose two interfaces do not both have a handle is left out. At most 8.
pub fn detect(config: &[u8], handles: &[(u8, usize)]) -> Vec<CdcFunction> {
    let alts = parse_alts(config);
    let handle = |n: u8| handles.iter().find(|(i, _)| *i == n).map(|(_, h)| *h);
    let is_bulk_in = |e: &&Ep| e.addr & 0x80 != 0 && e.attr & 0x03 == 2;
    let mut found: Vec<CdcFunction> = Vec::new();
    for c in alts.iter().filter(|a| a.alt == 0) {
        if found.len() >= 8 {
            break;
        }
        let Some(kind) = CdcKind::of(c.class, c.sub, c.proto) else {
            continue;
        };
        let taken = |n: u8| {
            found
                .iter()
                .any(|f| f.control_iface == n || f.data_iface == n)
        };
        if taken(c.number) {
            continue;
        }
        // Data interface: the union's first subordinate, else call management's, else the
        // next interface if it is a CDC data interface (RNDIS devices without a union).
        let next = c
            .number
            .checked_add(1)
            .filter(|n| alts.iter().any(|a| a.number == *n && a.class == 0x0A));
        let Some(data_no) = c.union.or(c.call_data).or(next) else {
            continue;
        };
        if data_no != c.number && taken(data_no) {
            continue;
        }
        let pick = alts
            .iter()
            .filter(|a| a.number == data_no)
            .filter(|a| data_no == c.number || matches!(a.class, 0x0A | 0xFF))
            .filter_map(|a| a.eps.iter().find(is_bulk_in).map(|e| (a, e)))
            .min_by_key(|(a, _)| a.alt);
        let Some((d, ep)) = pick else { continue };
        let (Some(ch), Some(dh)) = (handle(c.number), handle(data_no)) else {
            continue;
        };
        let notify = c
            .eps
            .iter()
            .find(|e| e.addr & 0x80 != 0 && e.attr & 0x03 == 3);
        let (mac_string, max_segment) = c.ether.unwrap_or((0, 0));
        let out = (kind != CdcKind::Acm)
            .then(|| {
                d.eps
                    .iter()
                    .find(|e| e.addr & 0x80 == 0 && e.attr & 0x03 == 2)
            })
            .flatten();
        found.push(CdcFunction {
            kind,
            control_iface: c.number,
            control_class: c.class,
            control_handle: ch,
            notify_in: notify.map(|e| e.addr),
            notify_max: notify.map_or(0, |e| e.max),
            data_iface: data_no,
            data_class: d.class,
            data_alt: d.alt,
            data_handle: dh,
            bulk_in: ep.addr,
            bulk_in_max: ep.max,
            bulk_out: out.map(|e| e.addr),
            bulk_out_max: out.map_or(0, |e| e.max),
            mac_string,
            max_segment,
        });
    }
    found
}

/// One line saying what `f` is and which pipes are used.
pub fn describe(f: &CdcFunction) -> String {
    format!(
        "{}: control interface {}, data interface {} (alternate setting {}), bulk IN {:#04x}{}{}",
        f.kind.label(),
        f.control_iface,
        f.data_iface,
        f.data_alt,
        f.bulk_in,
        f.bulk_out
            .map(|e| format!(", bulk OUT {e:#04x} (probe frames only)"))
            .unwrap_or_default(),
        f.notify_in
            .map(|e| format!(", notifications {e:#04x}"))
            .unwrap_or_default()
    )
}

/// Makes the function talk and streams what it says until `stop` is set or the device is
/// gone. Lines go to `emit(kind, fields)`: SERIAL [text], NET [proto, text, flags
/// comma-joined], STATUS [text], NOTE [text], and for a network function the probe's results,
/// PROBE ["net", what, text] (see netprobe.rs). Every transfer, both ways, goes to
/// `pkt(dir, endpoint, kind, class, setup, data)`. Blocks; reads on two threads of its own
/// (bulk IN, notifications) that are joined before it returns; the probe's frames are written
/// from this one. Returns a one-line summary.
pub fn run(
    f: &CdcFunction,
    stop: &AtomicBool,
    emit: &mut dyn FnMut(&str, Vec<String>),
    pkt: &mut dyn FnMut(&str, u8, &str, u8, Option<&[u8]>, &[u8]),
) -> String {
    let mut io = Io::new(emit, pkt);
    io.status(describe(f));
    if let Some(ep) = f.notify_in {
        pipe_timeouts(f.control_handle, ep);
    }
    let mut ntb = None;
    let started = match f.kind {
        CdcKind::Acm => start_acm(f, &mut io),
        CdcKind::Ecm | CdcKind::Ncm => start_net(f, &mut io, &mut ntb),
        CdcKind::Rndis => start_rndis(f, &mut io, stop),
    };
    let size = match started {
        Ok(n) => n,
        Err(e) => {
            io.note(e.clone());
            return e;
        }
    };
    pipe_timeouts(f.data_handle, f.bulk_in);
    let mut st = Stream::new(f.kind);
    let mut writer = Writer::new(f, ntb);
    if let Some(w) = &writer {
        let p = Prober::new(super::netprobe::seed());
        io.status(format!(
            "network probe: for up to {} s it is treated as the Windows host it waits for \
             (DHCP, LLMNR, NBT-NS and DNS for names that do not exist, TCP SYN to {} of its \
             ports), as {}; at most {} frames, written to its bulk OUT {:#04x} only",
            super::netprobe::WINDOW.as_secs(),
            super::netprobe::TCP_PORTS.len(),
            super::netprobe::fmt_mac(p.mac()),
            super::netprobe::MAX_FRAMES,
            w.ep
        ));
        st.probe = Some(p);
        st.probe_clock = Instant::now();
    }
    let quit = AtomicBool::new(false);
    let reason = std::thread::scope(|s| {
        // Bounded: a flooding device makes its reader wait, memory never grows.
        let (tx, rx) = sync_channel::<Msg>(256);
        let quit = &quit;
        let (dh, bulk) = (f.data_handle, f.bulk_in);
        let tx_bulk = tx.clone();
        s.spawn(move || reader(dh, bulk, size, stop, quit, tx_bulk, Msg::Bulk));
        if let Some(ep) = f.notify_in {
            let (ch, n) = (f.control_handle, f.notify_max.clamp(8, 1024) as usize);
            let tx_note = tx.clone();
            s.spawn(move || reader(ch, ep, n, stop, quit, tx_note, Msg::Notify));
        }
        drop(tx);
        let reason = loop {
            if stop.load(Ordering::Acquire) {
                break "stopped by you".to_string();
            }
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(Msg::Bulk(d)) => {
                    io.log("in", f.bulk_in, "bulk", f.data_class, None, &d);
                    st.bulk(&d, &mut io);
                }
                Ok(Msg::Notify(d)) => {
                    let ep = f.notify_in.unwrap_or(0);
                    io.log("in", ep, "intr", f.control_class, None, &d);
                    st.notify(&d, f, &mut io);
                }
                Ok(Msg::Gone(e)) => break format!("the device is gone (error {e})"),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break "the device stopped answering".into(),
            }
            st.tick(&mut io);
            // The probe: what is due now goes out; a failed write is counted.
            if let Some(w) = writer.as_mut() {
                for fr in st.probe_step(&mut io) {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    if let Err(e) = w.send(&mut io, &fr) {
                        io.note(format!("network probe: a frame was not taken (error {e})"));
                        st.probe_write_failed();
                        break;
                    }
                }
            }
        };
        // Stop the readers: flag, close the queue (a reader blocked on it gets an error),
        // and abort their pending reads. The scope joins them.
        quit.store(true, Ordering::Release);
        drop(rx);
        unsafe { WinUsb_AbortPipe(f.data_handle as WINUSB_INTERFACE_HANDLE, f.bulk_in) };
        if let Some(ep) = f.notify_in {
            unsafe { WinUsb_AbortPipe(f.control_handle as WINUSB_INTERFACE_HANDLE, ep) };
        }
        reason
    });
    st.end_probe(&reason, &mut io);
    st.finish(&mut io);
    st.summary(&reason)
}

// ------------------------------------------------------------ what the host may send

/// Every request this module can put on the wire. Only two carry a data stage: the 7-byte
/// line coding and an RNDIS control message built from `RndisMsg`. No variant writes to a
/// bulk pipe; that is not expressible here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// CDC SET_LINE_CODING: 115200 baud, 8 data bits, no parity, 1 stop bit.
    SetLineCoding115200 { iface: u8 },
    /// CDC SET_CONTROL_LINE_STATE: DTR and RTS on (many devices talk only after DTR).
    SetControlLineState { iface: u8 },
    /// CDC SET_ETHERNET_PACKET_FILTER: everything (`CDC_FILTER_ALL`).
    SetEthernetPacketFilter { iface: u8 },
    /// NCM GET_NTB_PARAMETERS (device to host, 28 bytes).
    GetNtbParameters { iface: u8 },
    /// SEND_ENCAPSULATED_COMMAND carrying one RNDIS control message.
    SendEncapsulated { iface: u8, msg: RndisMsg },
    /// GET_ENCAPSULATED_RESPONSE (device to host, up to 4 KiB).
    GetEncapsulatedResponse { iface: u8 },
    /// Standard GET_DESCRIPTOR(STRING, US English) for the ECM/NCM MAC address string.
    GetMacString { index: u8 },
    /// Standard SET_INTERFACE, issued as WinUsb_SetCurrentAlternateSetting.
    SetInterface { iface: u8, alt: u8 },
}

/// The only RNDIS messages the host sends; each has a fixed request ID. There is no
/// REMOTE_NDIS_PACKET_MSG, no reset, no keepalive answer, and the one SET is the packet
/// filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RndisMsg {
    /// REMOTE_NDIS_INITIALIZE_MSG, version 1.0, MaxTransferSize `RNDIS_MAX_TRANSFER`.
    Initialize,
    /// REMOTE_NDIS_QUERY_MSG OID_802_3_PERMANENT_ADDRESS.
    QueryPermanentAddress,
    /// REMOTE_NDIS_QUERY_MSG OID_GEN_MAXIMUM_FRAME_SIZE.
    QueryMaxFrameSize,
    /// REMOTE_NDIS_SET_MSG OID_GEN_CURRENT_PACKET_FILTER = `RNDIS_FILTER_ALL`.
    SetPacketFilter,
}

fn le_words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

impl RndisMsg {
    pub fn request_id(self) -> u32 {
        match self {
            RndisMsg::Initialize => 1,
            RndisMsg::QueryPermanentAddress => 2,
            RndisMsg::QueryMaxFrameSize => 3,
            RndisMsg::SetPacketFilter => 4,
        }
    }

    /// The message as sent (little-endian 32-bit fields).
    pub fn bytes(self) -> Vec<u8> {
        let id = self.request_id();
        // QUERY: type, length, id, OID, InformationBufferLength 0, InformationBufferOffset
        // 20 (relative to RequestId, i.e. the end of the message), DeviceVcHandle 0.
        let query = |oid: u32| le_words(&[4, 28, id, oid, 0, 20, 0]);
        match self {
            RndisMsg::Initialize => le_words(&[2, 24, id, 1, 0, RNDIS_MAX_TRANSFER]),
            RndisMsg::QueryPermanentAddress => query(OID_802_3_PERMANENT_ADDRESS),
            RndisMsg::QueryMaxFrameSize => query(OID_GEN_MAXIMUM_FRAME_SIZE),
            RndisMsg::SetPacketFilter => le_words(&[
                5,
                32,
                id,
                OID_GEN_CURRENT_PACKET_FILTER,
                4,
                20,
                0,
                RNDIS_FILTER_ALL,
            ]),
        }
    }
}

impl Request {
    /// The setup packet and the OUT data stage (empty for requests that read).
    pub fn encode(self) -> ([u8; 8], Vec<u8>) {
        let s = |rt: u8, req: u8, value: u16, index: u16, len: u16| {
            let (v, i, l) = (value.to_le_bytes(), index.to_le_bytes(), len.to_le_bytes());
            [rt, req, v[0], v[1], i[0], i[1], l[0], l[1]]
        };
        match self {
            Request::SetLineCoding115200 { iface } => {
                let mut d = 115_200u32.to_le_bytes().to_vec();
                d.extend_from_slice(&[0, 0, 8]); // 1 stop bit, no parity, 8 data bits
                (s(0x21, 0x20, 0, iface as u16, 7), d)
            }
            Request::SetControlLineState { iface } => {
                (s(0x21, 0x22, 0x0003, iface as u16, 0), Vec::new())
            }
            Request::SetEthernetPacketFilter { iface } => {
                (s(0x21, 0x43, CDC_FILTER_ALL, iface as u16, 0), Vec::new())
            }
            Request::GetNtbParameters { iface } => (s(0xA1, 0x80, 0, iface as u16, 28), Vec::new()),
            Request::SendEncapsulated { iface, msg } => {
                let d = msg.bytes();
                (s(0x21, 0x00, 0, iface as u16, d.len() as u16), d)
            }
            Request::GetEncapsulatedResponse { iface } => {
                (s(0xA1, 0x01, 0, iface as u16, 4096), Vec::new())
            }
            Request::GetMacString { index } => (
                s(0x80, 0x06, 0x0300 | index as u16, 0x0409, 255),
                Vec::new(),
            ),
            Request::SetInterface { iface, alt } => {
                (s(0x01, 0x0B, alt as u16, iface as u16, 0), Vec::new())
            }
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Request::SetLineCoding115200 { .. } => "SET_LINE_CODING",
            Request::SetControlLineState { .. } => "SET_CONTROL_LINE_STATE",
            Request::SetEthernetPacketFilter { .. } => "SET_ETHERNET_PACKET_FILTER",
            Request::GetNtbParameters { .. } => "GET_NTB_PARAMETERS",
            Request::SendEncapsulated { .. } => "SEND_ENCAPSULATED_COMMAND",
            Request::GetEncapsulatedResponse { .. } => "GET_ENCAPSULATED_RESPONSE",
            Request::GetMacString { .. } => "GET_DESCRIPTOR(string)",
            Request::SetInterface { .. } => "SET_INTERFACE",
        }
    }
}

// ------------------------------------------------------------------ descriptor parsing

#[derive(Clone, Debug, Default)]
struct Ep {
    addr: u8,
    attr: u8,
    max: u16,
}

/// One interface alternate setting with its endpoints and the CDC functional descriptors
/// that follow it.
#[derive(Clone, Debug, Default)]
struct Alt {
    number: u8,
    alt: u8,
    class: u8,
    sub: u8,
    proto: u8,
    eps: Vec<Ep>,
    /// Union: first subordinate interface.
    union: Option<u8>,
    /// Call management: bDataInterface.
    call_data: Option<u8>,
    /// Ethernet networking: (iMACAddress, wMaxSegmentSize).
    ether: Option<(u8, u16)>,
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Interfaces, endpoints and CDC functional descriptors (header 0x00, call management 0x01,
/// union 0x06, ethernet networking 0x0F) of a configuration descriptor. At most 1024
/// descriptors, 64 interface settings, 32 endpoints each; a descriptor that does not fit
/// ends the walk.
fn parse_alts(cfg: &[u8]) -> Vec<Alt> {
    let total = le16(cfg, 2).map_or(cfg.len(), |t| (t as usize).min(cfg.len()));
    let cfg = cfg.get(..total).unwrap_or(cfg);
    let mut alts: Vec<Alt> = Vec::new();
    let mut i = 0usize;
    for _ in 0..1024 {
        let (Some(&len), Some(&ty)) = (cfg.get(i), cfg.get(i + 1)) else {
            break;
        };
        let len = len as usize;
        if len < 2 {
            break;
        }
        let Some(d) = cfg.get(i..i + len) else { break };
        match ty {
            0x04 if len >= 9 => {
                if alts.len() >= 64 {
                    break;
                }
                alts.push(Alt {
                    number: d[2],
                    alt: d[3],
                    class: d[5],
                    sub: d[6],
                    proto: d[7],
                    ..Default::default()
                });
            }
            0x05 if len >= 7 => {
                if let Some(a) = alts.last_mut() {
                    if a.eps.len() < 32 {
                        a.eps.push(Ep {
                            addr: d[2],
                            attr: d[3],
                            max: u16::from_le_bytes([d[4], d[5]]) & 0x07FF,
                        });
                    }
                }
            }
            0x24 if len >= 3 => {
                if let Some(a) = alts.last_mut() {
                    match d[2] {
                        0x01 if len >= 5 => a.call_data = Some(d[4]),
                        0x06 if len >= 5 && a.union.is_none() => a.union = Some(d[4]),
                        0x0F if len >= 13 => {
                            a.ether = Some((d[3], u16::from_le_bytes([d[8], d[9]])))
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        i += len;
    }
    alts
}

// ----------------------------------------------------------------- device data parsing

const NTH16_SIG: u32 = u32::from_le_bytes(*b"NCMH");
const NTH32_SIG: u32 = u32::from_le_bytes(*b"ncmh");
const NDP16_SIGS: [u32; 2] = [u32::from_le_bytes(*b"NCM0"), u32::from_le_bytes(*b"NCM1")];
const NDP32_SIGS: [u32; 2] = [u32::from_le_bytes(*b"ncm0"), u32::from_le_bytes(*b"ncm1")];
/// Most datagrams taken from one transfer.
const MAX_DATAGRAMS: usize = 1024;

/// The Ethernet frames in one NCM bulk transfer: one or more NTBs (NTH16/NDP16 or
/// NTH32/NDP32), each NDP chain followed with full bounds checks (no pointer outside the
/// block, no NDP visited twice, at most 32 NDPs per block, 16 blocks and 1024 datagrams per
/// transfer). Frames found before a problem are kept; the problem is the second value.
pub fn ncm_frames(buf: &[u8]) -> (Vec<&[u8]>, Option<String>) {
    let mut frames = Vec::new();
    let mut off = 0usize;
    for _ in 0..16 {
        let Some(rest) = buf.get(off..) else { break };
        if rest.is_empty() {
            return (frames, None);
        }
        if le32(rest, 0).is_none_or(|s| s != NTH16_SIG && s != NTH32_SIG)
            && rest.iter().all(|&b| b == 0)
        {
            return (frames, None); // padding after the last block
        }
        match ntb(rest, &mut frames) {
            Ok(used) if used > 0 && used < rest.len() => off += used,
            Ok(_) => return (frames, None),
            Err(e) => return (frames, Some(e)),
        }
    }
    (frames, Some("more than 16 blocks in one transfer".into()))
}

/// One NTB at the start of `b`; returns its length.
fn ntb<'a>(b: &'a [u8], frames: &mut Vec<&'a [u8]>) -> Result<usize, String> {
    let short = "transfer too short for an NTB header";
    let sig = le32(b, 0).ok_or(short)?;
    let wide = match sig {
        NTH16_SIG => false,
        NTH32_SIG => true,
        _ => return Err(format!("not an NCM block (signature {sig:08x})")),
    };
    let hlen = le16(b, 4).ok_or(short)? as usize;
    if hlen != if wide { 16 } else { 12 } {
        return Err(format!("bad NTB header length {hlen}"));
    }
    let (block, mut ndp) = if wide {
        (
            le32(b, 8).ok_or(short)? as usize,
            le32(b, 12).ok_or(short)? as usize,
        )
    } else {
        (
            le16(b, 8).ok_or(short)? as usize,
            le16(b, 10).ok_or(short)? as usize,
        )
    };
    // Zero means "until the short packet", i.e. the rest of this transfer.
    let block = if block == 0 { b.len() } else { block };
    if block < hlen || block > b.len() {
        return Err(format!(
            "NTB length {block} does not fit the {}-byte transfer",
            b.len()
        ));
    }
    let blk = &b[..block];
    let mut seen: Vec<usize> = Vec::new();
    while ndp != 0 {
        if seen.len() >= 32 {
            return Err("more than 32 NDPs in one block".into());
        }
        if seen.contains(&ndp) {
            return Err("NDP chain loops".into());
        }
        if ndp < hlen || ndp % 4 != 0 || ndp >= block {
            return Err(format!("NDP pointer {ndp} out of range"));
        }
        seen.push(ndp);
        let past = "NDP past the end of the block";
        let nsig = le32(blk, ndp).ok_or(past)?;
        let nlen = le16(blk, ndp + 4).ok_or(past)? as usize;
        let (sigs, head, entry, next) = if wide {
            (
                NDP32_SIGS,
                16usize,
                8usize,
                le32(blk, ndp + 8).map(|v| v as usize),
            )
        } else {
            (NDP16_SIGS, 8, 4, le16(blk, ndp + 6).map(|v| v as usize))
        };
        if !sigs.contains(&nsig) {
            return Err(format!("bad NDP signature {nsig:08x}"));
        }
        let next = next.ok_or(past)?;
        if nlen < head + 2 * entry || ndp + nlen > block {
            return Err(format!("NDP length {nlen} out of range"));
        }
        let mut at = ndp + head;
        while at + entry <= ndp + nlen {
            let (idx, len) = if wide {
                (
                    le32(blk, at).unwrap_or(0) as usize,
                    le32(blk, at + 4).unwrap_or(0) as usize,
                )
            } else {
                (
                    le16(blk, at).unwrap_or(0) as usize,
                    le16(blk, at + 2).unwrap_or(0) as usize,
                )
            };
            if idx == 0 || len == 0 {
                break; // terminator
            }
            let end = idx
                .checked_add(len)
                .filter(|&e| e <= block)
                .ok_or_else(|| format!("datagram {idx}+{len} outside the {block}-byte block"))?;
            if frames.len() >= MAX_DATAGRAMS {
                return Err("too many datagrams in one transfer".into());
            }
            frames.push(&blk[idx..end]);
            at += entry;
        }
        ndp = next;
    }
    Ok(block)
}

/// The Ethernet frames in one RNDIS bulk transfer: REMOTE_NDIS_PACKET_MSGs back to back,
/// each with its data inside its own MessageLength (at most 256 per transfer). Zero padding
/// at the end is fine; anything else that is not a data packet stops the walk.
pub fn rndis_packets(buf: &[u8]) -> (Vec<&[u8]>, Option<String>) {
    let mut out = Vec::new();
    let mut off = 0usize;
    while let Some(rest) = buf.get(off..) {
        let ty = le32(rest, 0);
        if ty.is_none_or(|t| t == 0) && rest.iter().all(|&b| b == 0) {
            break; // the end, or padding (one zero byte instead of a zero-length packet)
        }
        if out.len() >= 256 {
            return (out, Some("more than 256 packets in one transfer".into()));
        }
        let (Some(ty), Some(len)) = (ty, le32(rest, 4)) else {
            return (
                out,
                Some(format!(
                    "{} stray byte(s) after the last packet",
                    rest.len()
                )),
            );
        };
        if ty != 1 {
            return (
                out,
                Some(format!("not a data packet (message type {ty:#010x})")),
            );
        }
        let len = len as usize;
        if len < 44 || len > rest.len() {
            return (out, Some(format!("packet length {len} out of range")));
        }
        let (doff, dlen) = (
            le32(rest, 8).unwrap_or(0) as usize,
            le32(rest, 12).unwrap_or(0) as usize,
        );
        // DataOffset counts from the DataOffset field (byte 8).
        let span = doff
            .checked_add(8)
            .and_then(|s| Some((s, s.checked_add(dlen)?)));
        match span {
            Some((s, e)) if s >= 44 && e <= len => out.push(&rest[s..e]),
            _ => {
                return (
                    out,
                    Some(format!("data {doff}+{dlen} outside the {len}-byte packet")),
                );
            }
        }
        off += len;
    }
    (out, None)
}

/// An RNDIS control message from the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RndisReply {
    InitComplete {
        request_id: u32,
        status: u32,
        major: u32,
        minor: u32,
        medium: u32,
        max_packets: u32,
        max_transfer: u32,
        align: u32,
    },
    /// `info`: the information buffer, at most 256 bytes kept.
    QueryComplete {
        request_id: u32,
        status: u32,
        info: Vec<u8>,
    },
    SetComplete {
        request_id: u32,
        status: u32,
    },
    IndicateStatus {
        status: u32,
    },
    Keepalive {
        request_id: u32,
    },
    Other {
        msg_type: u32,
    },
}

impl RndisReply {
    pub fn request_id(&self) -> Option<u32> {
        match self {
            RndisReply::InitComplete { request_id, .. }
            | RndisReply::QueryComplete { request_id, .. }
            | RndisReply::SetComplete { request_id, .. } => Some(*request_id),
            _ => None,
        }
    }
}

/// Parses a GET_ENCAPSULATED_RESPONSE reply. `None` when MessageLength does not fit, or a
/// field or the information buffer lies outside it.
pub fn rndis_reply(b: &[u8]) -> Option<RndisReply> {
    let t = le32(b, 0)?;
    let len = le32(b, 4)? as usize;
    if len < 8 || len > b.len() {
        return None;
    }
    let m = &b[..len];
    Some(match t {
        0x8000_0002 => RndisReply::InitComplete {
            request_id: le32(m, 8)?,
            status: le32(m, 12)?,
            major: le32(m, 16)?,
            minor: le32(m, 20)?,
            medium: le32(m, 28)?,
            max_packets: le32(m, 32)?,
            max_transfer: le32(m, 36)?,
            align: le32(m, 40)?,
        },
        0x8000_0004 => {
            let (ilen, ioff) = (le32(m, 16)? as usize, le32(m, 20)? as usize);
            let info = if ilen == 0 {
                Vec::new()
            } else {
                // The offset counts from RequestId (byte 8).
                let start = ioff.checked_add(8)?;
                let i = m.get(start..start.checked_add(ilen)?)?;
                i[..i.len().min(256)].to_vec()
            };
            RndisReply::QueryComplete {
                request_id: le32(m, 8)?,
                status: le32(m, 12)?,
                info,
            }
        }
        0x8000_0005 => RndisReply::SetComplete {
            request_id: le32(m, 8)?,
            status: le32(m, 12)?,
        },
        0x0000_0007 => RndisReply::IndicateStatus {
            status: le32(m, 8)?,
        },
        0x0000_0008 => RndisReply::Keepalive {
            request_id: le32(m, 8)?,
        },
        t => RndisReply::Other { msg_type: t },
    })
}

pub fn describe_reply(r: &RndisReply) -> String {
    match r {
        RndisReply::IndicateStatus {
            status: 0x4001_000B,
        } => "RNDIS: link connected".into(),
        RndisReply::IndicateStatus {
            status: 0x4001_000C,
        } => "RNDIS: link disconnected".into(),
        RndisReply::IndicateStatus { status } => format!("RNDIS status indication {status:#010x}"),
        RndisReply::Keepalive { .. } => "RNDIS keepalive request (not answered)".into(),
        RndisReply::InitComplete {
            request_id, status, ..
        }
        | RndisReply::QueryComplete {
            request_id, status, ..
        }
        | RndisReply::SetComplete { request_id, status } => {
            format!("RNDIS reply to request {request_id}, status {status:#010x}")
        }
        RndisReply::Other { msg_type } => format!("RNDIS message type {msg_type:#010x}"),
    }
}

/// NCM GET_NTB_PARAMETERS reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtbParams {
    pub formats: u16,
    pub in_max: u32,
    pub in_divisor: u16,
    pub in_remainder: u16,
    pub in_align: u16,
    pub out_max: u32,
    pub out_divisor: u16,
    pub out_remainder: u16,
    pub out_align: u16,
}

pub fn ntb_params(b: &[u8]) -> Option<NtbParams> {
    if b.len() < 28 {
        return None;
    }
    Some(NtbParams {
        formats: le16(b, 2)?,
        in_max: le32(b, 4)?,
        in_divisor: le16(b, 8)?,
        in_remainder: le16(b, 10)?,
        in_align: le16(b, 12)?,
        out_max: le32(b, 16)?,
        out_divisor: le16(b, 20)?,
        out_remainder: le16(b, 22)?,
        out_align: le16(b, 24)?,
    })
}

/// How the host lays out an OUT NTB (NCM 1.0, 3.3.4 and 6.2.1): NDPs on `align`, each
/// datagram placed so that its payload (after the 14-byte Ethernet header) sits at
/// `remainder` modulo `divisor`. Values the device reports that make no sense are replaced
/// by the defaults (4, 0, 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NcmOut {
    pub divisor: u16,
    pub remainder: u16,
    pub align: u16,
}

impl Default for NcmOut {
    fn default() -> Self {
        NcmOut {
            divisor: 4,
            remainder: 0,
            align: 4,
        }
    }
}

impl NcmOut {
    pub fn from_params(p: Option<NtbParams>) -> NcmOut {
        let d = NcmOut::default();
        let Some(p) = p else { return d };
        let pow2 = |v: u16, lo: u16| v.is_power_of_two() && (lo..=64).contains(&v);
        let divisor = if pow2(p.out_divisor, 1) {
            p.out_divisor
        } else {
            d.divisor
        };
        NcmOut {
            divisor,
            remainder: p.out_remainder % divisor,
            align: if pow2(p.out_align, 4) {
                p.out_align
            } else {
                d.align
            },
        }
    }
}

/// One of the probe's Ethernet frames as the function's bulk OUT pipe takes it: as is (ECM),
/// in an NTB16 with one NDP16 (NCM, `seq` its wSequence), or in a REMOTE_NDIS_PACKET_MSG
/// (RNDIS). A transfer that would be a whole number of `max_packet`s gets one zero byte more
/// (inside the NTB / message for NCM / RNDIS), so it ends with a short packet and no
/// zero-length packet is needed.
pub fn wrap_out(kind: CdcKind, frame: &[u8], seq: u16, ncm: NcmOut, max_packet: u16) -> Vec<u8> {
    let full = |n: usize| max_packet >= 2 && n % max_packet as usize == 0;
    match kind {
        CdcKind::Ncm => {
            let ndp = 12usize.next_multiple_of(ncm.align.max(4) as usize);
            let divisor = ncm.divisor.max(1) as usize;
            let mut dg = ndp + 16;
            for _ in 0..divisor {
                if (dg + 14) % divisor == ncm.remainder as usize % divisor {
                    break;
                }
                dg += 1;
            }
            let mut v = vec![0u8; dg];
            v[0..4].copy_from_slice(b"NCMH");
            v[4..6].copy_from_slice(&12u16.to_le_bytes());
            v[6..8].copy_from_slice(&seq.to_le_bytes());
            v[10..12].copy_from_slice(&(ndp as u16).to_le_bytes());
            v[ndp..ndp + 4].copy_from_slice(b"NCM0");
            v[ndp + 4..ndp + 6].copy_from_slice(&16u16.to_le_bytes());
            v[ndp + 8..ndp + 10].copy_from_slice(&(dg as u16).to_le_bytes());
            v[ndp + 10..ndp + 12].copy_from_slice(&(frame.len() as u16).to_le_bytes());
            v.extend_from_slice(frame);
            if full(v.len()) {
                v.push(0);
            }
            let block = (v.len() as u16).to_le_bytes();
            v[8..10].copy_from_slice(&block);
            v
        }
        CdcKind::Rndis => {
            let len = frame.len() as u32;
            let mut v = le_words(&[1, 44 + len, 36, len, 0, 0, 0, 0, 0, 0, 0]);
            v.extend_from_slice(frame);
            if full(v.len()) {
                v.push(0);
                let m = (v.len() as u32).to_le_bytes();
                v[4..8].copy_from_slice(&m);
            }
            v
        }
        CdcKind::Ecm | CdcKind::Acm => {
            let mut v = frame.to_vec();
            if full(v.len()) {
                v.push(0);
            }
            v
        }
    }
}

fn fmt_mac(b: &[u8]) -> String {
    b.iter()
        .take(6)
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// An ECM/NCM iMACAddress string descriptor ("021A11000001", UTF-16LE) as aa:bb:..., or
/// `None` unless it is exactly 12 hex digits.
pub fn mac_from_string(desc: &[u8]) -> Option<String> {
    let n = (*desc.first()? as usize).min(desc.len());
    if *desc.get(1)? != 3 {
        return None;
    }
    let units: Vec<u16> = desc
        .get(2..n)?
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    if units.len() != 12 {
        return None;
    }
    let digit = |u: u16| char::from_u32(u as u32).and_then(|c| c.to_digit(16));
    let mut mac = Vec::with_capacity(6);
    for p in units.chunks_exact(2) {
        mac.push(((digit(p[0])? << 4) | digit(p[1])?) as u8);
    }
    Some(fmt_mac(&mac))
}

/// A CDC notification from the interrupt pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notification {
    NetworkConnection(bool),
    ResponseAvailable,
    SerialState(u16),
    SpeedChange { down: u32, up: u32 },
    Other { code: u8, value: u16, len: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parsed {
    /// A notification and how many bytes it used.
    Done(Notification, usize),
    /// Header or data not complete yet (a small endpoint splits it over packets).
    More,
    /// Not a notification.
    Bad,
}

/// The notification at the start of `b` (8-byte header, then wLength data bytes, at most 56).
pub fn notification(b: &[u8]) -> Parsed {
    if b.len() < 8 {
        return Parsed::More;
    }
    if b[0] != 0xA1 {
        return Parsed::Bad;
    }
    let (code, value) = (b[1], le16(b, 2).unwrap_or(0));
    let len = le16(b, 6).unwrap_or(0);
    if len > 56 {
        return Parsed::Bad;
    }
    let Some(data) = b.get(8..8 + len as usize) else {
        return Parsed::More;
    };
    let n = match code {
        0x00 => Notification::NetworkConnection(value != 0),
        0x01 => Notification::ResponseAvailable,
        0x20 if len >= 2 => Notification::SerialState(le16(data, 0).unwrap_or(0)),
        0x2A if len >= 8 => Notification::SpeedChange {
            down: le32(data, 0).unwrap_or(0),
            up: le32(data, 4).unwrap_or(0),
        },
        _ => Notification::Other { code, value, len },
    };
    Parsed::Done(n, 8 + len as usize)
}

fn rate(bps: u32) -> String {
    match bps {
        b if b >= 1_000_000_000 => format!("{:.1} Gbit/s", b as f64 / 1e9),
        b if b >= 1_000_000 => format!("{} Mbit/s", b / 1_000_000),
        b if b >= 1_000 => format!("{} kbit/s", b / 1_000),
        b => format!("{b} bit/s"),
    }
}

fn hex(b: &[u8]) -> String {
    let mut s: String = b.iter().take(16).map(|x| format!("{x:02x}")).collect();
    if b.len() > 16 {
        s.push_str("...");
    }
    s
}

// ------------------------------------------------------------------------- WinUSB I/O

/// Output: lines (rate-limited when driven by device data) and the packet log.
struct Io<'a, 'b> {
    emit: &'a mut dyn FnMut(&str, Vec<String>),
    log: &'b mut dyn FnMut(&str, u8, &str, u8, Option<&[u8]>, &[u8]),
    window: Instant,
    shown: u32,
    dropped: u32,
}

impl<'a, 'b> Io<'a, 'b> {
    fn new(
        emit: &'a mut dyn FnMut(&str, Vec<String>),
        log: &'b mut dyn FnMut(&str, u8, &str, u8, Option<&[u8]>, &[u8]),
    ) -> Self {
        Io {
            emit,
            log,
            window: Instant::now(),
            shown: 0,
            dropped: 0,
        }
    }

    fn status(&mut self, s: impl Into<String>) {
        (self.emit)("STATUS", vec![s.into()]);
    }

    fn note(&mut self, s: impl Into<String>) {
        (self.emit)("NOTE", vec![s.into()]);
    }

    /// A line caused by device data: at most `LINES_PER_SEC` per second, the rest counted.
    fn data(&mut self, kind: &str, fields: Vec<String>) {
        self.roll();
        if self.shown < LINES_PER_SEC {
            self.shown += 1;
            (self.emit)(kind, fields);
        } else {
            self.dropped += 1;
        }
    }

    fn roll(&mut self) {
        if self.window.elapsed() >= Duration::from_secs(1) {
            if self.dropped > 0 {
                let d = self.dropped;
                self.note(format!(
                    "{d} more line(s) in that second were not shown (too fast)"
                ));
            }
            self.window = Instant::now();
            self.shown = 0;
            self.dropped = 0;
        }
    }

    fn log(&mut self, dir: &str, ep: u8, kind: &str, class: u8, setup: Option<&[u8]>, d: &[u8]) {
        (self.log)(dir, ep, kind, class, setup, d);
    }
}

fn last_error() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

/// DEVICE_NOT_CONNECTED, BAD_COMMAND, OPERATION_ABORTED, INVALID_HANDLE: the device is gone.
fn gone(e: u32) -> bool {
    matches!(e, 1167 | 22 | 995 | 6)
}

/// One request from `Request`, logged as an OUT packet (setup + data stage) and, if it
/// succeeds, an IN packet (the reply, empty for OUT requests). `Err` is the Windows error.
fn control(io: &mut Io, h: usize, class: u8, req: Request) -> Result<Vec<u8>, u32> {
    let (setup, out) = req.encode();
    io.log("out", 0x00, "ctrl", class, Some(&setup), &out);
    if let Request::SetInterface { alt, .. } = req {
        if unsafe { WinUsb_SetCurrentAlternateSetting(h as WINUSB_INTERFACE_HANDLE, alt) } == 0 {
            return Err(last_error());
        }
        io.log("in", 0x80, "ctrl", class, Some(&setup), &[]);
        return Ok(Vec::new());
    }
    let reads = setup[0] & 0x80 != 0;
    let len = u16::from_le_bytes([setup[6], setup[7]]);
    let mut buf = if reads { vec![0u8; len as usize] } else { out };
    let packet = WINUSB_SETUP_PACKET {
        RequestType: setup[0],
        Request: setup[1],
        Value: u16::from_le_bytes([setup[2], setup[3]]),
        Index: u16::from_le_bytes([setup[4], setup[5]]),
        Length: len,
    };
    let mut got = 0u32;
    let ok = unsafe {
        WinUsb_ControlTransfer(
            h as WINUSB_INTERFACE_HANDLE,
            packet,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut got,
            std::ptr::null(),
        )
    } != 0;
    if !ok {
        return Err(last_error());
    }
    if reads {
        buf.truncate(got as usize);
    } else {
        buf.clear();
    }
    io.log("in", 0x80, "ctrl", class, Some(&setup), &buf);
    Ok(buf)
}

enum ReadErr {
    Timeout,
    Gone(u32),
    Other,
}

fn read_pipe(h: usize, ep: u8, buf: &mut [u8]) -> Result<usize, ReadErr> {
    let mut got = 0u32;
    let ok = unsafe {
        WinUsb_ReadPipe(
            h as WINUSB_INTERFACE_HANDLE,
            ep,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut got,
            std::ptr::null(),
        )
    } != 0;
    if ok {
        return Ok((got as usize).min(buf.len()));
    }
    match last_error() {
        121 => Err(ReadErr::Timeout), // ERROR_SEM_TIMEOUT: nothing within 500 ms
        e if gone(e) => Err(ReadErr::Gone(e)),
        _ => Err(ReadErr::Other),
    }
}

/// 500 ms per read (so `stop` is noticed) and stalls cleared automatically.
fn pipe_timeouts(h: usize, ep: u8) {
    let (t, one) = (500u32, 1u8);
    unsafe {
        WinUsb_SetPipePolicy(
            h as WINUSB_INTERFACE_HANDLE,
            ep,
            PIPE_TRANSFER_TIMEOUT,
            4,
            &t as *const u32 as *const _,
        );
        WinUsb_SetPipePolicy(
            h as WINUSB_INTERFACE_HANDLE,
            ep,
            AUTO_CLEAR_STALL,
            1,
            &one as *const u8 as *const _,
        );
    }
}

enum Msg {
    Bulk(Vec<u8>),
    Notify(Vec<u8>),
    Gone(u32),
}

fn reader(
    h: usize,
    ep: u8,
    size: usize,
    stop: &AtomicBool,
    quit: &AtomicBool,
    tx: SyncSender<Msg>,
    wrap: fn(Vec<u8>) -> Msg,
) {
    let mut buf = vec![0u8; size.clamp(8, 65536)];
    while !stop.load(Ordering::Acquire) && !quit.load(Ordering::Acquire) {
        match read_pipe(h, ep, &mut buf) {
            Ok(0) => {}
            Ok(n) => {
                if tx.send(wrap(buf[..n].to_vec())).is_err() {
                    break;
                }
            }
            Err(ReadErr::Timeout) => {}
            Err(ReadErr::Gone(e)) => {
                let _ = tx.send(Msg::Gone(e));
                break;
            }
            Err(ReadErr::Other) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Bulk read size: `want` rounded up to whole packets, at most `max`.
fn read_size(want: usize, packet: u16, max: usize) -> usize {
    let p = packet as usize;
    let n = if p == 0 { want } else { want.div_ceil(p) * p };
    n.clamp(64, max)
}

/// The bulk OUT pipe of a network function. It writes `OutFrame`s and nothing else, so only
/// the probe's frames ever reach the device.
struct Writer {
    h: usize,
    ep: u8,
    max: u16,
    class: u8,
    kind: CdcKind,
    seq: u16,
    ncm: NcmOut,
}

impl Writer {
    /// `None` for a serial port, or a network function without a bulk OUT endpoint.
    fn new(f: &CdcFunction, ntb: Option<NtbParams>) -> Option<Writer> {
        if f.kind == CdcKind::Acm {
            return None;
        }
        let ep = f.bulk_out?;
        pipe_timeouts(f.data_handle, ep);
        Some(Writer {
            h: f.data_handle,
            ep,
            max: f.bulk_out_max,
            class: f.data_class,
            kind: f.kind,
            seq: 0,
            ncm: NcmOut::from_params(ntb),
        })
    }

    /// One frame, wrapped for the function, logged, then written (500 ms at most). `Err` is
    /// the Windows error (0: only part of it was taken).
    fn send(&mut self, io: &mut Io, fr: &OutFrame) -> Result<(), u32> {
        let b = wrap_out(self.kind, fr.bytes(), self.seq, self.ncm, self.max);
        self.seq = self.seq.wrapping_add(1);
        io.log("out", self.ep, "bulk", self.class, None, &b);
        let mut n = 0u32;
        let ok = unsafe {
            WinUsb_WritePipe(
                self.h as WINUSB_INTERFACE_HANDLE,
                self.ep,
                b.as_ptr(),
                b.len() as u32,
                &mut n,
                std::ptr::null(),
            )
        } != 0;
        if !ok {
            return Err(last_error());
        }
        if n as usize != b.len() {
            return Err(0);
        }
        Ok(())
    }
}

// ------------------------------------------------------------ starting each function

/// A setup request: `Ok(Some(reply))`, `Ok(None)` when refused (noted, the capture goes
/// on), `Err` when the device is gone.
fn ask(io: &mut Io, f: &CdcFunction, r: Request) -> Result<Option<Vec<u8>>, String> {
    let (h, class) = match r {
        Request::SetInterface { .. } => (f.data_handle, f.data_class),
        Request::GetMacString { .. } => (f.control_handle, 0),
        _ => (f.control_handle, f.control_class),
    };
    match control(io, h, class, r) {
        Ok(b) => Ok(Some(b)),
        Err(e) if gone(e) => Err(format!("the device is gone (error {e})")),
        Err(e) => {
            io.note(format!("{} refused (error {e})", r.name()));
            Ok(None)
        }
    }
}

fn select_alt(f: &CdcFunction, io: &mut Io) -> Result<(), String> {
    if f.data_alt == 0 {
        return Ok(());
    }
    let r = Request::SetInterface {
        iface: f.data_iface,
        alt: f.data_alt,
    };
    match ask(io, f, r)? {
        Some(_) => Ok(()),
        None => Err(format!(
            "could not switch interface {} to alternate setting {}: its data pipes stay off",
            f.data_iface, f.data_alt
        )),
    }
}

fn start_acm(f: &CdcFunction, io: &mut Io) -> Result<usize, String> {
    select_alt(f, io)?;
    let iface = f.control_iface;
    ask(io, f, Request::SetLineCoding115200 { iface })?;
    ask(io, f, Request::SetControlLineState { iface })?;
    io.status(
        "serial: 115200 8N1, DTR and RTS raised; showing what it sends (nothing is ever \
         written to it)",
    );
    Ok(read_size(4096, f.bulk_in_max, 4096))
}

/// `ntb` gets the NCM parameters, if the device gave them (the probe's NTBs follow them).
fn start_net(f: &CdcFunction, io: &mut Io, ntb: &mut Option<NtbParams>) -> Result<usize, String> {
    let iface = f.control_iface;
    if f.mac_string != 0 {
        if let Some(b) = ask(
            io,
            f,
            Request::GetMacString {
                index: f.mac_string,
            },
        )? {
            match mac_from_string(&b) {
                Some(m) => io.status(format!("its MAC address (from its descriptors): {m}")),
                None => io.note("its MAC address string is not 12 hex digits"),
            }
        }
    }
    // ECM: one frame per transfer.
    let mut size = read_size((f.max_segment as usize).max(1518), f.bulk_in_max, 16384);
    if f.kind == CdcKind::Ncm {
        // Before the data interface is switched on (the NCM spec resets these on alt 0).
        size = 65536;
        if let Some(b) = ask(io, f, Request::GetNtbParameters { iface })? {
            match ntb_params(&b) {
                Some(p) => {
                    *ntb = Some(p);
                    size = read_size((p.in_max as usize).clamp(2048, 65536), f.bulk_in_max, 65536);
                    io.status(format!(
                        "NCM: it sends blocks of up to {} bytes ({})",
                        p.in_max,
                        if p.formats & 0x02 != 0 {
                            "NTB16 or NTB32"
                        } else {
                            "NTB16"
                        }
                    ));
                }
                None => io.note("NCM: short GET_NTB_PARAMETERS reply; reading 64 KiB blocks"),
            }
        }
    }
    select_alt(f, io)?;
    // After the alternate setting: gadgets reset their filter when it is selected.
    ask(io, f, Request::SetEthernetPacketFilter { iface })?;
    io.status("network: every frame it sends is decoded below");
    Ok(size)
}

/// One RNDIS control exchange: the message, then (after the device's "response available",
/// if it has an interrupt pipe) up to 10 polls for the matching reply. Unrelated replies
/// met on the way are shown. `Ok(None)` when nothing matching came; `Err` when the device is
/// gone or `stop` was set.
fn exchange(
    f: &CdcFunction,
    io: &mut Io,
    stop: &AtomicBool,
    msg: RndisMsg,
) -> Result<Option<RndisReply>, String> {
    if stop.load(Ordering::Acquire) {
        return Err("stopped by you".into());
    }
    let iface = f.control_iface;
    if ask(io, f, Request::SendEncapsulated { iface, msg })?.is_none() {
        return Ok(None);
    }
    if let Some(ep) = f.notify_in {
        let mut b = vec![0u8; f.notify_max.clamp(8, 1024) as usize];
        match read_pipe(f.control_handle, ep, &mut b) {
            Ok(n) if n > 0 => io.log("in", ep, "intr", f.control_class, None, &b[..n]),
            Err(ReadErr::Gone(e)) => return Err(format!("the device is gone (error {e})")),
            _ => {}
        }
    }
    for _ in 0..10 {
        if stop.load(Ordering::Acquire) {
            return Err("stopped by you".into());
        }
        let r = Request::GetEncapsulatedResponse { iface };
        match control(io, f.control_handle, f.control_class, r) {
            Ok(b) if !b.is_empty() => match rndis_reply(&b) {
                Some(r) if r.request_id() == Some(msg.request_id()) => return Ok(Some(r)),
                Some(r) => io.status(describe_reply(&r)),
                None => io.note(format!("RNDIS: unreadable control reply {}", hex(&b))),
            },
            Ok(_) => {}
            Err(e) if gone(e) => return Err(format!("the device is gone (error {e})")),
            Err(_) => {}
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(None)
}

fn start_rndis(f: &CdcFunction, io: &mut Io, stop: &AtomicBool) -> Result<usize, String> {
    select_alt(f, io)?;
    let size = RNDIS_MAX_TRANSFER as usize;
    let brief = |r: &Option<RndisReply>| r.as_ref().map_or("no answer".into(), describe_reply);
    match exchange(f, io, stop, RndisMsg::Initialize)? {
        Some(RndisReply::InitComplete {
            status: 0,
            major,
            minor,
            medium,
            max_packets,
            max_transfer,
            align,
            ..
        }) => io.status(format!(
            "RNDIS {major}.{minor} initialized: medium {}, it takes {max_packets} packet(s) / \
             {max_transfer} bytes per transfer, alignment factor {align}",
            if medium == 0 {
                "802.3".to_string()
            } else {
                format!("{medium}")
            }
        )),
        r => {
            io.note(format!(
                "RNDIS INITIALIZE failed ({}); reading anyway",
                brief(&r)
            ));
            return Ok(size);
        }
    }
    match exchange(f, io, stop, RndisMsg::QueryPermanentAddress)? {
        Some(RndisReply::QueryComplete {
            status: 0, info, ..
        }) if info.len() >= 6 => {
            io.status(format!("RNDIS: permanent MAC address {}", fmt_mac(&info)))
        }
        r => io.note(format!("RNDIS: no MAC address ({})", brief(&r))),
    }
    match exchange(f, io, stop, RndisMsg::QueryMaxFrameSize)? {
        Some(RndisReply::QueryComplete {
            status: 0, info, ..
        }) if info.len() >= 4 => io.status(format!(
            "RNDIS: maximum frame size {} bytes",
            le32(&info, 0).unwrap_or(0)
        )),
        r => io.note(format!("RNDIS: no maximum frame size ({})", brief(&r))),
    }
    match exchange(f, io, stop, RndisMsg::SetPacketFilter)? {
        Some(RndisReply::SetComplete { status: 0, .. }) => {
            io.status("RNDIS: packet filter set, frames can flow")
        }
        r => io.note(format!(
            "RNDIS: packet filter not accepted ({}); reading anyway",
            brief(&r)
        )),
    }
    Ok(size)
}

// ------------------------------------------------------------------- the data stream

/// The probe's results, as PROBE lines: "net", what, text. Few and bounded (once each), so
/// not rate-limited.
fn probe_lines(lines: Vec<(&'static str, String)>, io: &mut Io) {
    for (what, text) in lines {
        (io.emit)("PROBE", vec!["net".into(), what.into(), text]);
    }
}

/// Turns transfers into lines.
struct Stream {
    kind: CdcKind,
    line: Vec<u8>,
    after_cr: bool,
    last_rx: Instant,
    notif: Vec<u8>,
    fetch_window: Instant,
    fetches: u32,
    bytes: u64,
    frames: u64,
    lines: u64,
    signals: Vec<&'static str>,
    /// A network function's active probe (netprobe.rs), and when it started.
    probe: Option<Prober>,
    probe_clock: Instant,
}

impl Stream {
    fn new(kind: CdcKind) -> Stream {
        Stream {
            kind,
            line: Vec::new(),
            after_cr: false,
            last_rx: Instant::now(),
            notif: Vec::new(),
            fetch_window: Instant::now(),
            fetches: 0,
            bytes: 0,
            frames: 0,
            lines: 0,
            signals: Vec::new(),
            probe: None,
            probe_clock: Instant::now(),
        }
    }

    /// Moves the probe on and prints its results (PROBE net <what> <text>); returns the
    /// frames it wants sent now. A probe panic (a bug) ends the probe, not the capture.
    fn probe_step(&mut self, io: &mut Io) -> Vec<OutFrame> {
        let now = self.probe_clock.elapsed();
        let Some(p) = self.probe.as_mut() else {
            return Vec::new();
        };
        let r = std::panic::catch_unwind(AssertUnwindSafe(|| {
            p.tick(now);
            p.take()
        }));
        match r {
            Ok((frames, lines)) => {
                probe_lines(lines, io);
                frames
            }
            Err(_) => {
                self.probe = None;
                io.note("the network probe stopped (internal error)");
                Vec::new()
            }
        }
    }

    fn probe_write_failed(&mut self) {
        if let Some(p) = self.probe.as_mut() {
            p.write_failed();
        }
    }

    /// The capture ends: a probe still running ends too, saying why.
    fn end_probe(&mut self, why: &str, io: &mut Io) {
        let Some(p) = self.probe.as_mut() else { return };
        p.finish(Some(why));
        let (_, lines) = p.take();
        probe_lines(lines, io);
    }

    /// One bulk IN transfer. A decoder panic (a bug) loses this transfer, not the capture.
    fn bulk(&mut self, d: &[u8], io: &mut Io) {
        self.bytes += d.len() as u64;
        self.last_rx = Instant::now();
        let r = std::panic::catch_unwind(AssertUnwindSafe(|| self.decode(d, io)));
        if r.is_err() {
            io.note("a transfer could not be decoded");
        }
    }

    fn decode(&mut self, d: &[u8], io: &mut Io) {
        match self.kind {
            CdcKind::Acm => self.serial(d, io),
            CdcKind::Ecm => self.frame(d, io),
            CdcKind::Ncm | CdcKind::Rndis => {
                let (frames, err) = if self.kind == CdcKind::Ncm {
                    ncm_frames(d)
                } else {
                    rndis_packets(d)
                };
                for fr in frames {
                    self.frame(fr, io);
                }
                if let Some(e) = err {
                    let what = if self.kind == CdcKind::Ncm {
                        "NCM"
                    } else {
                        "RNDIS"
                    };
                    io.data("NOTE", vec![format!("{what}: {e}")]);
                }
            }
        }
    }

    fn frame(&mut self, fr: &[u8], io: &mut Io) {
        self.frames += 1;
        let s = summarize(fr);
        // The first frame showing each kind of attack signal always gets through.
        let mut new = false;
        for f in &s.flags {
            if !self.signals.contains(f) {
                self.signals.push(f);
                new = true;
            }
        }
        let fields = vec![s.proto.to_string(), s.text, s.flags.join(",")];
        if new {
            (io.emit)("NET", fields);
        } else {
            io.data("NET", fields);
        }
        if let Some(p) = self.probe.as_mut() {
            p.on_frame(fr, self.probe_clock.elapsed());
        }
    }

    fn serial(&mut self, d: &[u8], io: &mut Io) {
        for &b in d {
            match b {
                b'\n' if self.after_cr => self.after_cr = false,
                b'\n' | b'\r' => {
                    self.after_cr = b == b'\r';
                    self.flush(io);
                }
                _ => {
                    self.after_cr = false;
                    self.line.push(b);
                    if self.line.len() >= MAX_LINE {
                        self.flush(io);
                    }
                }
            }
        }
    }

    fn flush(&mut self, io: &mut Io) {
        let t = escape(&self.line, MAX_LINE);
        self.line.clear();
        self.lines += 1;
        io.data("SERIAL", vec![t]);
    }

    /// Called at least every 250 ms: a prompt without a newline shows after 500 ms of quiet.
    fn tick(&mut self, io: &mut Io) {
        if !self.line.is_empty() && self.last_rx.elapsed() >= Duration::from_millis(500) {
            self.flush(io);
        }
        io.roll();
    }

    fn finish(&mut self, io: &mut Io) {
        if !self.line.is_empty() {
            self.flush(io);
        }
        io.roll();
    }

    /// One interrupt transfer. A notification split over packets is put back together (at
    /// most 64 bytes held).
    fn notify(&mut self, d: &[u8], f: &CdcFunction, io: &mut Io) {
        // RNDIS "response available" is its own 8-byte format: 01 00 00 00 00 00 00 00.
        if self.kind == CdcKind::Rndis && d.get(..4) == Some(&[1, 0, 0, 0][..]) {
            self.fetch(f, io);
            return;
        }
        if self.notif.len() + d.len() > 64 {
            self.notif.clear();
            io.data("NOTE", vec![format!("oversized notification {}", hex(d))]);
            return;
        }
        self.notif.extend_from_slice(d);
        for _ in 0..8 {
            match notification(&self.notif) {
                Parsed::More => break,
                Parsed::Bad => {
                    io.data(
                        "NOTE",
                        vec![format!("unrecognised notification {}", hex(&self.notif))],
                    );
                    self.notif.clear();
                    break;
                }
                Parsed::Done(n, used) => {
                    self.notif.drain(..used.min(self.notif.len()));
                    self.on_notification(n, f, io);
                }
            }
        }
    }

    fn on_notification(&mut self, n: Notification, f: &CdcFunction, io: &mut Io) {
        let text = match n {
            Notification::NetworkConnection(up) => {
                format!("link {}", if up { "connected" } else { "disconnected" })
            }
            Notification::ResponseAvailable if self.kind == CdcKind::Rndis => {
                self.fetch(f, io);
                return;
            }
            Notification::ResponseAvailable => {
                "the device has a response waiting (not fetched)".into()
            }
            Notification::SerialState(bits) => {
                let names = [
                    (0x01, "DCD"),
                    (0x02, "DSR"),
                    (0x04, "break"),
                    (0x08, "ring"),
                    (0x10, "framing error"),
                    (0x20, "parity error"),
                    (0x40, "overrun"),
                ];
                let on: Vec<&str> = names
                    .iter()
                    .filter(|(m, _)| bits & m != 0)
                    .map(|(_, s)| *s)
                    .collect();
                format!(
                    "serial state: {}",
                    if on.is_empty() {
                        "all off".to_string()
                    } else {
                        on.join(", ")
                    }
                )
            }
            Notification::SpeedChange { down, up } => {
                format!("link speed {} down, {} up", rate(down), rate(up))
            }
            Notification::Other { code, value, len } => {
                format!("notification {code:#04x}, value {value:#06x}, {len} data byte(s)")
            }
        };
        io.data("STATUS", vec![text]);
    }

    /// RNDIS: read the waiting control message (at most 10 per second).
    fn fetch(&mut self, f: &CdcFunction, io: &mut Io) {
        if self.fetch_window.elapsed() >= Duration::from_secs(1) {
            self.fetch_window = Instant::now();
            self.fetches = 0;
        }
        if self.fetches >= 10 {
            return;
        }
        self.fetches += 1;
        let r = Request::GetEncapsulatedResponse {
            iface: f.control_iface,
        };
        if let Ok(b) = control(io, f.control_handle, f.control_class, r) {
            if !b.is_empty() {
                let text = rndis_reply(&b).map_or_else(
                    || format!("RNDIS: unreadable control message {}", hex(&b)),
                    |r| describe_reply(&r),
                );
                io.data("STATUS", vec![text]);
            }
        }
    }

    fn summary(&self, reason: &str) -> String {
        if self.kind == CdcKind::Acm {
            return format!(
                "{reason}; {} byte(s), {} serial line(s)",
                self.bytes, self.lines
            );
        }
        let signals = if self.signals.is_empty() {
            String::new()
        } else {
            format!("; attack signals: {}", self.signals.join(", "))
        };
        format!(
            "{reason}; {} frame(s), {} byte(s){signals}",
            self.frames, self.bytes
        )
    }
}

// --------------------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    // ---- descriptor builders

    fn cfg(parts: Vec<Vec<u8>>) -> Vec<u8> {
        let mut v = vec![9, 2, 0, 0, 2, 1, 0, 0x80, 50];
        for p in parts {
            v.extend(p);
        }
        let t = (v.len() as u16).to_le_bytes();
        v[2] = t[0];
        v[3] = t[1];
        v
    }
    fn iface(n: u8, alt: u8, eps: u8, class: u8, sub: u8, proto: u8) -> Vec<u8> {
        vec![9, 4, n, alt, eps, class, sub, proto, 0]
    }
    fn ep(addr: u8, attr: u8, max: u16) -> Vec<u8> {
        let m = max.to_le_bytes();
        vec![7, 5, addr, attr, m[0], m[1], 1]
    }
    fn header() -> Vec<u8> {
        vec![5, 0x24, 0x00, 0x10, 0x01]
    }
    fn union(c: u8, s: u8) -> Vec<u8> {
        vec![5, 0x24, 0x06, c, s]
    }
    fn call_mgmt(data: u8) -> Vec<u8> {
        vec![5, 0x24, 0x01, 0x00, data]
    }
    fn ether(mac: u8, seg: u16) -> Vec<u8> {
        let s = seg.to_le_bytes();
        vec![13, 0x24, 0x0F, mac, 0, 0, 0, 0, s[0], s[1], 0, 0, 0]
    }
    fn iad(first: u8, class: u8, sub: u8, proto: u8) -> Vec<u8> {
        vec![8, 0x0B, first, 2, class, sub, proto, 0]
    }

    fn acm_config() -> Vec<u8> {
        cfg(vec![
            iad(0, 2, 2, 1),
            iface(0, 0, 1, 2, 2, 1),
            header(),
            call_mgmt(1),
            vec![4, 0x24, 0x02, 0x02],
            union(0, 1),
            ep(0x83, 3, 10),
            iface(1, 0, 2, 0x0A, 0, 0),
            ep(0x81, 2, 512),
            ep(0x02, 2, 512),
        ])
    }

    fn net_config(sub: u8, data_proto: u8) -> Vec<u8> {
        let mut c = vec![
            iface(0, 0, 1, 2, sub, 0),
            header(),
            union(0, 1),
            ether(4, 1514),
        ];
        if sub == 0x0D {
            c.push(vec![6, 0x24, 0x1A, 0x00, 0x01, 0x00]);
        }
        c.extend([
            ep(0x83, 3, 16),
            iface(1, 0, 0, 0x0A, 0, data_proto),
            iface(1, 1, 2, 0x0A, 0, data_proto),
            ep(0x81, 2, 512),
            ep(0x02, 2, 512),
        ]);
        cfg(c)
    }

    const H: [(u8, usize); 4] = [(0, 100), (1, 101), (2, 102), (3, 103)];

    #[test]
    fn detects_acm() {
        let f = detect(&acm_config(), &H);
        assert_eq!(
            f,
            vec![CdcFunction {
                kind: CdcKind::Acm,
                control_iface: 0,
                control_class: 2,
                control_handle: 100,
                notify_in: Some(0x83),
                notify_max: 10,
                data_iface: 1,
                data_class: 0x0A,
                data_alt: 0,
                data_handle: 101,
                bulk_in: 0x81,
                bulk_in_max: 512,
                // A serial port never gets its bulk OUT endpoint.
                bulk_out: None,
                bulk_out_max: 0,
                mac_string: 0,
                max_segment: 0,
            }]
        );
        // No handle for the data interface: left out.
        assert!(detect(&acm_config(), &H[..1]).is_empty());
    }

    #[test]
    fn detects_ecm_and_ncm_with_their_data_alt() {
        for (sub, kind) in [(0x06, CdcKind::Ecm), (0x0D, CdcKind::Ncm)] {
            let f = detect(&net_config(sub, if sub == 0x0D { 1 } else { 0 }), &H);
            assert_eq!(f.len(), 1, "{kind:?}");
            let f = &f[0];
            assert_eq!(f.kind, kind);
            assert_eq!((f.control_iface, f.data_iface, f.data_alt), (0, 1, 1));
            assert_eq!(
                (f.bulk_in, f.notify_in, f.notify_max),
                (0x81, Some(0x83), 16)
            );
            assert_eq!((f.mac_string, f.max_segment), (4, 1514));
            assert_eq!((f.control_handle, f.data_handle), (100, 101));
            assert_eq!((f.bulk_out, f.bulk_out_max), (Some(0x02), 512));
        }
    }

    #[test]
    fn detects_rndis_in_a_composite_and_ignores_the_rest() {
        let rest = || {
            vec![
                iface(1, 0, 2, 0x0A, 0, 0),
                ep(0x82, 2, 64),
                ep(0x03, 2, 64),
                iface(2, 0, 2, 0x08, 0x06, 0x50),
                ep(0x84, 2, 64),
                ep(0x05, 2, 64),
                iface(3, 0, 1, 0x03, 0x01, 0x01),
                ep(0x86, 3, 8),
            ]
        };
        // Linux/Windows style: 02/02/FF with union.
        let mut a = vec![
            iad(0, 0xEF, 0x04, 0x01),
            iface(0, 0, 1, 2, 2, 0xFF),
            header(),
            call_mgmt(1),
            union(0, 1),
            ep(0x81, 3, 8),
        ];
        a.extend(rest());
        // Wireless-controller and misc RNDIS classes, without union: data is the next one.
        let b = |c: u8, s: u8, p: u8| {
            let mut v = vec![iface(0, 0, 1, c, s, p), ep(0x81, 3, 8)];
            v.extend(rest());
            cfg(v)
        };
        for config in [cfg(a), b(0xE0, 0x01, 0x03), b(0xEF, 0x04, 0x01)] {
            let f = detect(&config, &H);
            assert_eq!(f.len(), 1);
            let f = &f[0];
            assert_eq!(f.kind, CdcKind::Rndis);
            assert_eq!((f.control_iface, f.data_iface, f.data_alt), (0, 1, 0));
            assert_eq!(
                (f.bulk_in, f.bulk_in_max, f.notify_in),
                (0x82, 64, Some(0x81))
            );
            assert_eq!((f.bulk_out, f.bulk_out_max), (Some(0x03), 64));
        }
    }

    #[test]
    fn hostile_descriptors() {
        // Union naming an interface that does not exist, or a mass-storage interface.
        let bad_union = |s: u8| {
            cfg(vec![
                iface(0, 0, 1, 2, 6, 0),
                union(0, s),
                ep(0x83, 3, 16),
                iface(1, 0, 2, 0x08, 6, 0x50),
                ep(0x81, 2, 512),
            ])
        };
        assert!(detect(&bad_union(9), &H).is_empty());
        assert!(detect(&bad_union(1), &H).is_empty());
        // bLength 0, truncated descriptors, wTotalLength past the end, garbage.
        let mut z = acm_config();
        z[9] = 0;
        assert!(detect(&z, &H).is_empty());
        let full = net_config(0x06, 0);
        for len in 0..full.len() {
            let _ = detect(&full[..len], &H);
        }
        let mut long = acm_config();
        long[2] = 0xFF;
        long[3] = 0xFF;
        assert_eq!(detect(&long, &H).len(), 1);
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..3000 {
            let mut c = net_config(0x0D, 1);
            for _ in 0..4 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let i = seed as usize % c.len();
                c[i] = (seed >> 32) as u8;
            }
            for f in detect(&c, &H) {
                assert!(f.bulk_in & 0x80 != 0);
            }
        }
        // Two control interfaces claiming the same data interface: only one function.
        let twice = cfg(vec![
            iface(0, 0, 0, 2, 6, 0),
            union(0, 2),
            iface(1, 0, 0, 2, 6, 0),
            union(1, 2),
            iface(2, 0, 1, 0x0A, 0, 0),
            ep(0x81, 2, 64),
        ]);
        assert_eq!(detect(&twice, &H).len(), 1);
    }

    // ---- requests

    #[test]
    fn encoded_requests() {
        let enc = |r: Request| r.encode();
        assert_eq!(
            enc(Request::SetLineCoding115200 { iface: 2 }),
            (
                [0x21, 0x20, 0, 0, 2, 0, 7, 0],
                vec![0x00, 0xC2, 0x01, 0x00, 0, 0, 8]
            )
        );
        assert_eq!(
            enc(Request::SetControlLineState { iface: 2 }),
            ([0x21, 0x22, 3, 0, 2, 0, 0, 0], vec![])
        );
        assert_eq!(
            enc(Request::SetEthernetPacketFilter { iface: 0 }),
            ([0x21, 0x43, 0x1F, 0, 0, 0, 0, 0], vec![])
        );
        assert_eq!(
            enc(Request::GetNtbParameters { iface: 0 }),
            ([0xA1, 0x80, 0, 0, 0, 0, 28, 0], vec![])
        );
        assert_eq!(
            enc(Request::GetEncapsulatedResponse { iface: 0 }),
            ([0xA1, 0x01, 0, 0, 0, 0, 0x00, 0x10], vec![])
        );
        assert_eq!(
            enc(Request::GetMacString { index: 4 }),
            ([0x80, 0x06, 4, 3, 0x09, 0x04, 255, 0], vec![])
        );
        assert_eq!(
            enc(Request::SetInterface { iface: 1, alt: 1 }),
            ([0x01, 0x0B, 1, 0, 1, 0, 0, 0], vec![])
        );
        let send = |msg| enc(Request::SendEncapsulated { iface: 0, msg });
        let (s, d) = send(RndisMsg::Initialize);
        assert_eq!(s, [0x21, 0x00, 0, 0, 0, 0, 24, 0]);
        assert_eq!(
            d,
            vec![
                2, 0, 0, 0, 24, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0
            ]
        );
        let (s, d) = send(RndisMsg::QueryPermanentAddress);
        assert_eq!(s, [0x21, 0x00, 0, 0, 0, 0, 28, 0]);
        assert_eq!(
            d,
            vec![
                4, 0, 0, 0, 28, 0, 0, 0, 2, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0,
                0
            ]
        );
        let (_, d) = send(RndisMsg::QueryMaxFrameSize);
        assert_eq!(&d[8..16], &[3, 0, 0, 0, 0x06, 0x01, 0x01, 0x00]);
        let (s, d) = send(RndisMsg::SetPacketFilter);
        assert_eq!(s, [0x21, 0x00, 0, 0, 0, 0, 32, 0]);
        assert_eq!(
            d,
            vec![
                5, 0, 0, 0, 32, 0, 0, 0, 4, 0, 0, 0, 0x0E, 0x01, 0x01, 0x00, 4, 0, 0, 0, 20, 0, 0,
                0, 0, 0, 0, 0, 0x2F, 0, 0, 0
            ]
        );
    }

    /// The whole request set: class requests to an interface or two read-only standard
    /// ones; data stages only for line coding and RNDIS control messages, which are never
    /// data packets and whose only SET is the packet filter.
    #[test]
    fn requests_never_send_payload() {
        let msgs = [
            RndisMsg::Initialize,
            RndisMsg::QueryPermanentAddress,
            RndisMsg::QueryMaxFrameSize,
            RndisMsg::SetPacketFilter,
        ];
        let mut all = vec![
            Request::SetLineCoding115200 { iface: 0 },
            Request::SetControlLineState { iface: 0 },
            Request::SetEthernetPacketFilter { iface: 0 },
            Request::GetNtbParameters { iface: 0 },
            Request::GetEncapsulatedResponse { iface: 0 },
            Request::GetMacString { index: 1 },
            Request::SetInterface { iface: 1, alt: 1 },
        ];
        all.extend(msgs.map(|msg| Request::SendEncapsulated { iface: 0, msg }));
        for r in all {
            let (s, d) = r.encode();
            assert_eq!(u16::from_le_bytes([s[6], s[7]]) as usize >= d.len(), true);
            match s[0] {
                0x21 | 0xA1 => {}                               // class, interface
                0x80 => assert_eq!((s[1], s[3]), (0x06, 0x03)), // GET_DESCRIPTOR(string)
                0x01 => assert_eq!(s[1], 0x0B),                 // SET_INTERFACE
                t => panic!("unexpected request type {t:#x} in {r:?}"),
            }
            if s[0] & 0x80 != 0 {
                assert!(d.is_empty(), "{r:?}");
            }
            match r {
                Request::SetLineCoding115200 { .. } => assert_eq!(d.len(), 7),
                Request::SendEncapsulated { msg, .. } => {
                    let ty = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
                    assert!([2, 4, 5].contains(&ty), "{msg:?}");
                    assert_ne!(ty, 1, "never a REMOTE_NDIS_PACKET_MSG");
                    assert_eq!(
                        u32::from_le_bytes([d[4], d[5], d[6], d[7]]) as usize,
                        d.len()
                    );
                    if ty == 5 {
                        assert_eq!(&d[12..16], &OID_GEN_CURRENT_PACKET_FILTER.to_le_bytes());
                    }
                }
                _ => assert!(d.is_empty(), "{r:?}"),
            }
        }
    }

    // ---- NCM

    fn ntb16(frames: &[&[u8]]) -> Vec<u8> {
        let ndp_len = 8 + 4 * (frames.len() + 1);
        let mut v = vec![0u8; (12 + ndp_len + 3) & !3];
        v[0..4].copy_from_slice(b"NCMH");
        v[4] = 12;
        v[10] = 12; // NDP at 12
        v[12..16].copy_from_slice(b"NCM0");
        v[16..18].copy_from_slice(&(ndp_len as u16).to_le_bytes());
        for (k, f) in frames.iter().enumerate() {
            let idx = v.len() as u16;
            v.extend(*f);
            while v.len() % 4 != 0 {
                v.push(0);
            }
            v[20 + 4 * k..22 + 4 * k].copy_from_slice(&idx.to_le_bytes());
            v[22 + 4 * k..24 + 4 * k].copy_from_slice(&(f.len() as u16).to_le_bytes());
        }
        let bl = (v.len() as u16).to_le_bytes();
        v[8..10].copy_from_slice(&bl);
        v
    }

    fn ntb32(frames: &[&[u8]]) -> Vec<u8> {
        let ndp_len = 16 + 8 * (frames.len() + 1);
        let mut v = vec![0u8; 16 + ndp_len];
        v[0..4].copy_from_slice(b"ncmh");
        v[4] = 16;
        v[12] = 16;
        v[16..20].copy_from_slice(b"ncm0");
        v[20..22].copy_from_slice(&(ndp_len as u16).to_le_bytes());
        for (k, f) in frames.iter().enumerate() {
            let idx = v.len() as u32;
            v.extend(*f);
            let e = 32 + 8 * k;
            v[e..e + 4].copy_from_slice(&idx.to_le_bytes());
            v[e + 4..e + 8].copy_from_slice(&(f.len() as u32).to_le_bytes());
        }
        let bl = (v.len() as u32).to_le_bytes();
        v[8..12].copy_from_slice(&bl);
        v
    }

    const A: &[u8] = &[0xAA; 60];
    const B: &[u8] = &[0xBB; 75];

    #[test]
    fn ncm_valid_blocks() {
        let v = ntb16(&[A, B]);
        assert_eq!(ncm_frames(&v), (vec![A, B], None));
        let v = ntb32(&[B, A]);
        assert_eq!(ncm_frames(&v), (vec![B, A], None));
        // Two blocks back to back in one transfer, then zero padding.
        let mut two = ntb16(&[A]);
        two.extend(ntb16(&[B]));
        two.extend([0u8; 7]);
        assert_eq!(ncm_frames(&two), (vec![A, B], None));
        // Block length 0: the rest of the transfer.
        let mut z = ntb16(&[A]);
        z[8] = 0;
        z[9] = 0;
        assert_eq!(ncm_frames(&z), (vec![A], None));
        // Two NDPs chained.
        let mut c = ntb16(&[A, B]);
        let second = c.len();
        c.extend(b"NCM0");
        c.extend([16, 0, 0, 0]);
        c.extend((32u16).to_le_bytes()); // reuse frame A at offset 32
        c.extend((60u16).to_le_bytes());
        c.extend([0, 0, 0, 0]);
        c[18..20].copy_from_slice(&(second as u16).to_le_bytes());
        let bl = (c.len() as u16).to_le_bytes();
        c[8..10].copy_from_slice(&bl);
        assert_eq!(ncm_frames(&c), (vec![A, B, A], None));
        assert_eq!(ncm_frames(&[]), (vec![], None));
    }

    #[test]
    fn ncm_hostile_blocks() {
        let ok = ntb16(&[A, B]);
        // Truncated: the header says more than arrived.
        let (f, e) = ncm_frames(&ok[..ok.len() - 10]);
        assert!(f.is_empty() && e.unwrap().contains("does not fit"));
        // NDP pointer outside the block, inside the header, unaligned.
        for p in [0xFFF0u16, 4, 14] {
            let mut v = ok.clone();
            v[10..12].copy_from_slice(&p.to_le_bytes());
            let (f, e) = ncm_frames(&v);
            assert!(f.is_empty() && e.unwrap().contains("out of range"), "{p}");
        }
        // A datagram pointer past the end.
        let mut v = ok.clone();
        v[22..24].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let (f, e) = ncm_frames(&v);
        assert!(f.is_empty() && e.unwrap().contains("outside"));
        // NDP length running past the block.
        let mut v = ok.clone();
        v[16..18].copy_from_slice(&0x4000u16.to_le_bytes());
        assert!(ncm_frames(&v).1.unwrap().contains("NDP length"));
        // NDP chain pointing at itself, and two NDPs pointing at each other.
        let mut v = ok.clone();
        v[18..20].copy_from_slice(&12u16.to_le_bytes());
        let (f, e) = ncm_frames(&v);
        assert_eq!(f.len(), 2);
        assert!(e.unwrap().contains("loops"));
        // Bad signatures and wrong header length.
        let mut v = ok.clone();
        v[12] = b'X';
        assert!(ncm_frames(&v).1.unwrap().contains("NDP signature"));
        let mut v = ok.clone();
        v[4] = 16;
        assert!(ncm_frames(&v).1.unwrap().contains("header length"));
        assert!(
            ncm_frames(b"GARBAGE!")
                .1
                .unwrap()
                .contains("not an NCM block")
        );
        assert!(ncm_frames(&[1]).1.is_some());
        // Random corruption: never a panic, every frame inside the transfer.
        let mut seed = 0x0123_4567_89ab_cdefu64;
        for _ in 0..5000 {
            let mut v = if seed & 1 == 0 {
                ok.clone()
            } else {
                ntb32(&[A, B])
            };
            for _ in 0..3 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let i = seed as usize % v.len();
                v[i] = (seed >> 40) as u8;
            }
            let cut = (seed >> 20) as usize % (v.len() + 1);
            let (f, _) = ncm_frames(&v[..cut]);
            assert!(f.len() <= MAX_DATAGRAMS);
        }
    }

    // ---- RNDIS

    fn rpkt(data: &[u8]) -> Vec<u8> {
        let mut v = le_words(&[1, 44 + data.len() as u32, 36, data.len() as u32]);
        v.extend([0u8; 28]);
        v.extend(data);
        v
    }

    #[test]
    fn rndis_packet_unwrapping() {
        let mut t = rpkt(A);
        t.extend(rpkt(B));
        assert_eq!(rndis_packets(&t), (vec![A, B], None));
        t.push(0); // one-byte pad instead of a zero-length packet
        assert_eq!(rndis_packets(&t), (vec![A, B], None));
        assert_eq!(rndis_packets(&[]), (vec![], None));
        // Data outside its packet.
        let mut bad = rpkt(A);
        bad[12] = 0xFF;
        let (f, e) = rndis_packets(&bad);
        assert!(f.is_empty() && e.unwrap().contains("outside"));
        // Offset pointing into the header.
        let mut bad = rpkt(A);
        bad[8] = 4;
        assert!(rndis_packets(&bad).1.unwrap().contains("outside"));
        // Length 0 (would loop forever), length past the transfer.
        let mut bad = rpkt(A);
        bad[4..8].copy_from_slice(&[0; 4]);
        assert!(rndis_packets(&bad).1.unwrap().contains("length 0"));
        let mut bad = rpkt(A);
        bad[4] = 0xFF;
        bad[5] = 0xFF;
        assert!(rndis_packets(&bad).1.unwrap().contains("out of range"));
        // A control message on the data pipe, after a good packet.
        let mut mixed = rpkt(A);
        mixed.extend(le_words(&[7, 20, 0x4001_000B, 0, 0]));
        let (f, e) = rndis_packets(&mixed);
        assert_eq!(f, vec![A]);
        assert!(e.unwrap().contains("message type 0x00000007"));
        // Stray bytes.
        let mut s = rpkt(B);
        s.extend([1, 2, 3]);
        assert!(rndis_packets(&s).1.unwrap().contains("stray"));
        // Corruption fuzz.
        let mut seed = 0xdead_beef_cafe_f00du64;
        for _ in 0..5000 {
            let mut v = t.clone();
            for _ in 0..3 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let i = seed as usize % v.len();
                v[i] = (seed >> 40) as u8;
            }
            let (f, _) = rndis_packets(&v);
            assert!(f.len() <= 256);
        }
    }

    #[test]
    fn rndis_control_replies() {
        let init = le_words(&[0x8000_0002, 52, 1, 0, 1, 0, 1, 0, 1, 1600, 3, 0, 0]);
        assert_eq!(
            rndis_reply(&init),
            Some(RndisReply::InitComplete {
                request_id: 1,
                status: 0,
                major: 1,
                minor: 0,
                medium: 0,
                max_packets: 1,
                max_transfer: 1600,
                align: 3,
            })
        );
        let mut q = le_words(&[0x8000_0004, 30, 2, 0, 6, 16]);
        q.extend([2, 0x1a, 0x11, 0, 0, 1]);
        let r = rndis_reply(&q).unwrap();
        assert_eq!(
            r,
            RndisReply::QueryComplete {
                request_id: 2,
                status: 0,
                info: vec![2, 0x1a, 0x11, 0, 0, 1]
            }
        );
        assert_eq!(r.request_id(), Some(2));
        // Information buffer outside the message.
        let mut bad = q.clone();
        bad[20] = 200;
        assert_eq!(rndis_reply(&bad), None);
        let mut bad = q.clone();
        bad[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(rndis_reply(&bad), None);
        // MessageLength longer than what came, or too short to hold its fields.
        let mut bad = q.clone();
        bad[4] = 200;
        assert_eq!(rndis_reply(&bad), None);
        assert_eq!(rndis_reply(&le_words(&[0x8000_0002, 12, 1])), None);
        assert_eq!(rndis_reply(&[1, 2, 3]), None);
        let st = rndis_reply(&le_words(&[7, 20, 0x4001_000B, 0, 0])).unwrap();
        assert_eq!(describe_reply(&st), "RNDIS: link connected");
        assert_eq!(st.request_id(), None);
        assert_eq!(
            rndis_reply(&le_words(&[0x8000_0005, 16, 4, 0])),
            Some(RndisReply::SetComplete {
                request_id: 4,
                status: 0
            })
        );
        assert_eq!(
            rndis_reply(&le_words(&[8, 12, 9])),
            Some(RndisReply::Keepalive { request_id: 9 })
        );
    }

    // ---- small parsers

    #[test]
    fn notifications() {
        let conn = [0xA1, 0x00, 1, 0, 0, 0, 0, 0];
        assert_eq!(
            notification(&conn),
            Parsed::Done(Notification::NetworkConnection(true), 8)
        );
        let mut speed = vec![0xA1, 0x2A, 0, 0, 0, 0, 8, 0];
        assert_eq!(notification(&speed), Parsed::More); // data in the next packet
        speed.extend(1_000_000_000u32.to_le_bytes());
        speed.extend(100_000_000u32.to_le_bytes());
        assert_eq!(
            notification(&speed),
            Parsed::Done(
                Notification::SpeedChange {
                    down: 1_000_000_000,
                    up: 100_000_000
                },
                16
            )
        );
        let serial = [0xA1, 0x20, 0, 0, 0, 0, 2, 0, 0x03, 0x00];
        assert_eq!(
            notification(&serial),
            Parsed::Done(Notification::SerialState(3), 10)
        );
        assert_eq!(
            notification(&[0xA1, 0x2A, 0, 0, 0, 0, 0xFF, 0]),
            Parsed::Bad
        );
        assert_eq!(notification(&[0x21, 0, 0, 0, 0, 0, 0, 0]), Parsed::Bad);
        assert_eq!(notification(&[0xA1]), Parsed::More);
    }

    #[test]
    fn ntb_parameters_and_mac_string() {
        let mut p = vec![28, 0, 3, 0];
        p.extend(16384u32.to_le_bytes());
        p.extend([4, 0, 0, 0, 4, 0, 0, 0]);
        p.extend(16384u32.to_le_bytes());
        p.extend([4, 0, 0, 0, 4, 0, 16, 0]);
        assert_eq!(
            ntb_params(&p),
            Some(NtbParams {
                formats: 3,
                in_max: 16384,
                in_divisor: 4,
                in_remainder: 0,
                in_align: 4,
                out_max: 16384,
                out_divisor: 4,
                out_remainder: 0,
                out_align: 4,
            })
        );
        assert_eq!(ntb_params(&p[..27]), None);
        let s = |t: &str| {
            let mut d = vec![(2 + t.len() * 2) as u8, 3];
            for c in t.encode_utf16() {
                d.extend(c.to_le_bytes());
            }
            d
        };
        assert_eq!(
            mac_from_string(&s("021A11000001")).as_deref(),
            Some("02:1a:11:00:00:01")
        );
        assert_eq!(mac_from_string(&s("021A1100000")), None);
        assert_eq!(mac_from_string(&s("021A11000G01")), None);
        let mut lying = s("021A11000001");
        lying[0] = 200;
        assert_eq!(
            mac_from_string(&lying).as_deref(),
            Some("02:1a:11:00:00:01")
        );
        lying[0] = 1;
        assert_eq!(mac_from_string(&lying), None);
        assert_eq!(mac_from_string(&[]), None);
    }

    // ---- the stream (no device: transfers fed by hand)

    fn feed(kind: CdcKind, transfers: &[&[u8]]) -> (Vec<(String, Vec<String>)>, String) {
        let mut lines = Vec::new();
        let summary;
        {
            let mut emit = |k: &str, f: Vec<String>| lines.push((k.to_string(), f));
            let mut log = |_: &str, _: u8, _: &str, _: u8, _: Option<&[u8]>, _: &[u8]| {};
            let mut io = Io::new(&mut emit, &mut log);
            let mut st = Stream::new(kind);
            for t in transfers {
                st.bulk(t, &mut io);
            }
            st.finish(&mut io);
            summary = st.summary("stopped by you");
        }
        (lines, summary)
    }

    #[test]
    fn serial_lines_are_split_escaped_and_bounded() {
        let (lines, sum) = feed(
            CdcKind::Acm,
            &[b"hello\r\nwor", b"ld\x1b[31m\n\n", b"\x00\xff tail"],
        );
        let text: Vec<&str> = lines
            .iter()
            .filter(|(k, _)| k == "SERIAL")
            .map(|(_, f)| f[0].as_str())
            .collect();
        assert_eq!(text, vec!["hello", "world\\x1b[31m", "", "\\x00\\xff tail"]);
        assert_eq!(sum, "stopped by you; 26 byte(s), 4 serial line(s)");
        let big = vec![b'A'; 1000];
        let (lines, _) = feed(CdcKind::Acm, &[&big]);
        assert_eq!(lines.len(), 4);
        assert!(lines.iter().all(|(_, f)| f[0].len() <= MAX_LINE));
        let flood = b"x\n".repeat(5000);
        let (lines, _) = feed(CdcKind::Acm, &[&flood]);
        assert!(lines.len() < 1000, "{}", lines.len());
    }

    #[test]
    fn network_frames_become_net_lines() {
        let mut arp = vec![0xff; 6];
        arp.extend([2, 0x1a, 0x11, 0, 0, 1, 0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend([
            2, 0x1a, 0x11, 0, 0, 1, 192, 168, 7, 1, 0, 0, 0, 0, 0, 0, 192, 168, 7, 2,
        ]);
        let net =
            |lines: &[(String, Vec<String>)]| lines.iter().filter(|(k, _)| k == "NET").count();
        let (l, sum) = feed(CdcKind::Ecm, &[&arp, &arp]);
        assert_eq!(net(&l), 2);
        assert_eq!(l[0].1[0], "ARP");
        assert_eq!(l[0].1[2], "");
        assert_eq!(sum, "stopped by you; 2 frame(s), 84 byte(s)");
        let (l, _) = feed(CdcKind::Ncm, &[&ntb16(&[&arp, &arp, &arp])]);
        assert_eq!(net(&l), 3);
        let mut r = rpkt(&arp);
        r.extend(rpkt(&arp));
        r.extend(b"junk");
        let (l, _) = feed(CdcKind::Rndis, &[&r]);
        assert_eq!(net(&l), 2);
        assert!(
            l.iter()
                .any(|(k, f)| k == "NOTE" && f[0].starts_with("RNDIS: "))
        );
    }

    // ---- the probe's frames on the way out

    #[test]
    fn out_frames_wrap_and_unwrap() {
        let d = NcmOut::default();
        // ECM: as is; one zero byte more when it would end on a packet boundary.
        assert_eq!(wrap_out(CdcKind::Ecm, A, 0, d, 512), A.to_vec());
        let f64 = [0x11u8; 64];
        let w = wrap_out(CdcKind::Ecm, &f64, 0, d, 64);
        assert_eq!((w.len(), w[64]), (65, 0));
        assert_eq!(wrap_out(CdcKind::Ecm, &f64, 0, d, 0).len(), 64);
        // NCM: NTB16 our own reader takes apart; datagram payload on the divisor/remainder.
        for (ncm, ndp, dg) in [
            (d, 12usize, 30usize),
            (
                NcmOut {
                    divisor: 4,
                    remainder: 2,
                    align: 4,
                },
                12,
                28,
            ),
            (
                NcmOut {
                    divisor: 16,
                    remainder: 0,
                    align: 16,
                },
                16,
                34,
            ),
        ] {
            let w = wrap_out(CdcKind::Ncm, B, 7, ncm, 512);
            assert_eq!(ncm_frames(&w), (vec![B], None), "{ncm:?}");
            assert_eq!(&w[..4], b"NCMH");
            assert_eq!(le16(&w, 6), Some(7));
            assert_eq!(le16(&w, 8), Some(w.len() as u16));
            assert_eq!(le16(&w, 10), Some(ndp as u16));
            assert_eq!(&w[ndp..ndp + 4], b"NCM0");
            assert_eq!(le16(&w, ndp + 8), Some(dg as u16));
            assert_eq!((dg + 14) % ncm.divisor as usize, ncm.remainder as usize);
        }
        // 30 + 98 = 128 bytes: padded inside the block.
        let f98 = [0x22u8; 98];
        let w = wrap_out(CdcKind::Ncm, &f98, 0, d, 64);
        assert_eq!((w.len(), le16(&w, 8)), (129, Some(129)));
        assert_eq!(ncm_frames(&w), (vec![&f98[..]], None));
        // RNDIS: a REMOTE_NDIS_PACKET_MSG our own reader takes apart.
        let w = wrap_out(CdcKind::Rndis, A, 0, d, 512);
        assert_eq!(w.len(), 44 + A.len());
        assert_eq!(rndis_packets(&w), (vec![A], None));
        let f84 = [0x33u8; 84];
        let w = wrap_out(CdcKind::Rndis, &f84, 0, d, 64);
        assert_eq!((w.len(), le32(&w, 4)), (129, Some(129)));
        assert_eq!(le32(&w, 12), Some(84));
        assert_eq!(rndis_packets(&w), (vec![&f84[..]], None));
    }

    #[test]
    fn ncm_out_parameters_are_sanitised() {
        let p = |divisor, remainder, align| NtbParams {
            formats: 1,
            in_max: 2048,
            in_divisor: 4,
            in_remainder: 0,
            in_align: 4,
            out_max: 2048,
            out_divisor: divisor,
            out_remainder: remainder,
            out_align: align,
        };
        assert_eq!(NcmOut::from_params(None), NcmOut::default());
        assert_eq!(
            NcmOut::from_params(Some(p(8, 2, 8))),
            NcmOut {
                divisor: 8,
                remainder: 2,
                align: 8
            }
        );
        for (dv, rm, al) in [(0, 0, 0), (3, 1, 6), (1024, 9, 2), (0xFFFF, 0xFFFF, 0xFFFF)] {
            let n = NcmOut::from_params(Some(p(dv, rm, al)));
            assert!(n.divisor.is_power_of_two() && n.divisor <= 64, "{n:?}");
            assert!(
                n.remainder < n.divisor && n.align >= 4 && n.align <= 64,
                "{n:?}"
            );
            let w = wrap_out(CdcKind::Ncm, A, 0, n, 512);
            assert_eq!(ncm_frames(&w), (vec![A], None));
        }
    }

    /// The probe inside the stream: a DISCOVER at once, the device's offer (fed as an ECM
    /// transfer) gets a REQUEST, and the end of the capture ends the probe with a PROBE line.
    #[test]
    fn the_stream_drives_the_probe() {
        let mut lines: Vec<(String, Vec<String>)> = Vec::new();
        {
            let mut emit = |k: &str, f: Vec<String>| lines.push((k.to_string(), f));
            let mut log = |_: &str, _: u8, _: &str, _: u8, _: Option<&[u8]>, _: &[u8]| {};
            let mut io = Io::new(&mut emit, &mut log);
            let mut st = Stream::new(CdcKind::Ecm);
            st.probe = Some(Prober::new(3));
            let out = st.probe_step(&mut io);
            assert_eq!(out.len(), 1);
            let disc = out[0].bytes();
            assert_eq!(&disc[..6], &[0xFF; 6]);
            assert_eq!(&disc[12..14], &[0x08, 0x00]);
            let xid = &disc[14 + 20 + 8 + 4..14 + 20 + 8 + 8];
            // The offer: 172.16.64.10 for us from 172.16.64.1.
            let mut dhcp = vec![0u8; 236];
            dhcp[0] = 2;
            dhcp[4..8].copy_from_slice(xid);
            dhcp[16..20].copy_from_slice(&[172, 16, 64, 10]);
            dhcp.extend([0x63, 0x82, 0x53, 0x63, 53, 1, 2, 54, 4, 172, 16, 64, 1, 255]);
            let mut udp = vec![0, 67, 0, 68];
            udp.extend(((8 + dhcp.len()) as u16).to_be_bytes());
            udp.extend([0, 0]);
            udp.extend(&dhcp);
            let mut ip = vec![
                0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 172, 16, 64, 1, 255, 255, 255, 255,
            ];
            ip[2..4].copy_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
            ip.extend(&udp);
            let mut frame = vec![0xFF; 6];
            frame.extend([0x00, 0x13, 0x37, 0xA5, 0x00, 0x01, 0x08, 0x00]);
            frame.extend(&ip);
            st.bulk(&frame, &mut io);
            let out = st.probe_step(&mut io);
            assert_eq!(out.len(), 1);
            let req = out[0].bytes();
            let opts = &req[14 + 20 + 8 + 240..];
            assert_eq!(&opts[..3], &[53, 1, 3]);
            st.end_probe("stopped by you", &mut io);
            st.end_probe("stopped by you", &mut io);
        }
        let probes: Vec<&Vec<String>> = lines
            .iter()
            .filter(|(k, _)| k == "PROBE")
            .map(|(_, f)| f)
            .collect();
        assert_eq!(probes.len(), 1, "{lines:?}");
        assert_eq!(
            (probes[0][0].as_str(), probes[0][1].as_str()),
            ("net", "done")
        );
        assert!(
            probes[0][2].starts_with("DHCP: 172.16.64.1 offered 172.16.64.10 (no ACK)"),
            "{}",
            probes[0][2]
        );
        assert!(probes[0][2].ends_with("(ended early: stopped by you)"));
        // The offer itself was decoded as usual.
        assert!(lines.iter().any(|(k, f)| k == "NET" && f[0] == "DHCP"));
    }
}
