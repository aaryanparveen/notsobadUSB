//! USB/IP client side of the handshake (all fields big-endian), from the kernel's
//! Documentation/usb/usbip_protocol.rst: OP_REQ_DEVLIST/OP_REP_DEVLIST to see what the host
//! exports, OP_REQ_IMPORT/OP_REP_IMPORT to claim one. After a successful import the same TCP
//! connection carries URBs, and it is handed to the kernel (vhci_hcd) as is.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub const VERSION: u16 = 0x0111;
pub const OP_REQ_DEVLIST: u16 = 0x8005;
pub const OP_REP_DEVLIST: u16 = 0x0005;
pub const OP_REQ_IMPORT: u16 = 0x8003;
pub const OP_REP_IMPORT: u16 = 0x0003;
/// struct usbip_usb_device without the interface list.
pub const DEVICE_LEN: usize = 312;
/// More exported devices than this is not a usbipd we trust.
pub const MAX_DEVICES: u32 = 64;

/// struct usbip_usb_device (+ its interfaces in a DEVLIST reply).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsbDevice {
    pub path: String,
    pub busid: String,
    pub busnum: u32,
    pub devnum: u32,
    pub speed: u32,
    pub id_vendor: u16,
    pub id_product: u16,
    pub bcd_device: u16,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub configuration: u8,
    pub num_configurations: u8,
    pub num_interfaces: u8,
    /// (class, subclass, protocol) per interface; DEVLIST only.
    pub interfaces: Vec<(u8, u8, u8)>,
}

impl UsbDevice {
    pub fn vid_pid(&self) -> String {
        format!("{:04x}:{:04x}", self.id_vendor, self.id_product)
    }
    /// What vhci_hcd's attach file calls devid.
    pub fn devid(&self) -> u32 {
        (self.busnum << 16) | (self.devnum & 0xFFFF)
    }
}

/// enum usb_device_speed.
pub fn speed_name(s: u32) -> &'static str {
    match s {
        1 => "low",
        2 => "full",
        3 => "high",
        4 => "wireless",
        5 => "super",
        6 => "super-plus",
        _ => "unknown",
    }
}

fn op_common(code: u16) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0..2].copy_from_slice(&VERSION.to_be_bytes());
    b[2..4].copy_from_slice(&code.to_be_bytes());
    b
}

pub fn req_devlist() -> [u8; 8] {
    op_common(OP_REQ_DEVLIST)
}

pub fn req_import(busid: &str) -> Result<[u8; 40], String> {
    let id = busid.as_bytes();
    if id.is_empty() || id.len() >= 32 || !id.iter().all(|b| b.is_ascii_graphic()) {
        return Err(format!("bad busid {:?}", crate::proto::escape(id)));
    }
    let mut b = [0u8; 40];
    b[..8].copy_from_slice(&op_common(OP_REQ_IMPORT));
    b[8..8 + id.len()].copy_from_slice(id);
    Ok(b)
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    crate::proto::tidy(&String::from_utf8_lossy(&b[..end]), 256)
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// One struct usbip_usb_device (312 bytes).
pub fn parse_device(b: &[u8]) -> Option<UsbDevice> {
    if b.len() < DEVICE_LEN {
        return None;
    }
    Some(UsbDevice {
        path: cstr(&b[0..256]),
        busid: cstr(&b[256..288]),
        busnum: be32(b, 288),
        devnum: be32(b, 292),
        speed: be32(b, 296),
        id_vendor: be16(b, 300),
        id_product: be16(b, 302),
        bcd_device: be16(b, 304),
        class: b[306],
        subclass: b[307],
        protocol: b[308],
        configuration: b[309],
        num_configurations: b[310],
        num_interfaces: b[311],
        interfaces: Vec::new(),
    })
}

fn read_exact<R: Read>(r: &mut R, n: usize, what: &str) -> Result<Vec<u8>, String> {
    let mut b = vec![0u8; n];
    r.read_exact(&mut b).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            format!("truncated reply ({what})")
        } else {
            format!("reading {what}: {e}")
        }
    })?;
    Ok(b)
}

/// Reads op_common and checks the reply code; returns the status.
fn read_common<R: Read>(r: &mut R, code: u16) -> Result<u32, String> {
    let h = read_exact(r, 8, "header")?;
    let got = be16(&h, 2);
    if got != code {
        return Err(format!(
            "unexpected reply code {got:#06x} (want {code:#06x})"
        ));
    }
    Ok(be32(&h, 4))
}

/// OP_REP_DEVLIST.
pub fn read_devlist<R: Read>(r: &mut R) -> Result<Vec<UsbDevice>, String> {
    let status = read_common(r, OP_REP_DEVLIST)?;
    if status != 0 {
        return Err(format!("device list refused (status {status})"));
    }
    let n = be32(&read_exact(r, 4, "device count")?, 0);
    if n > MAX_DEVICES {
        return Err(format!("implausible device count {n}"));
    }
    let mut out = Vec::with_capacity(n as usize);
    for i in 0..n {
        let b = read_exact(r, DEVICE_LEN, &format!("device {i}"))?;
        let mut d = parse_device(&b).ok_or("short device record")?;
        let ifs = read_exact(
            r,
            4 * d.num_interfaces as usize,
            &format!("interfaces of device {i}"),
        )?;
        d.interfaces = ifs.chunks_exact(4).map(|c| (c[0], c[1], c[2])).collect();
        out.push(d);
    }
    Ok(out)
}

/// OP_REP_IMPORT.
pub fn read_import<R: Read>(r: &mut R) -> Result<UsbDevice, String> {
    let status = read_common(r, OP_REP_IMPORT)?;
    if status != 0 {
        let why = match status {
            1 => " (not available)",
            2 => " (device busy)",
            3 => " (device error)",
            4 => " (no such device)",
            _ => "",
        };
        return Err(format!("import refused (status {status}{why})"));
    }
    let b = read_exact(r, DEVICE_LEN, "imported device")?;
    parse_device(&b).ok_or_else(|| "short device record".into())
}

/// The device the host's reply describes must be the one we asked for: same bus id, same
/// VID:PID. Anything else is not attached.
pub fn check_import(d: &UsbDevice, want: &crate::proto::Target) -> Result<(), String> {
    if d.busid != want.busid {
        return Err(format!(
            "the host answered with bus {} instead of {}",
            crate::proto::escape(d.busid.as_bytes()),
            want.busid
        ));
    }
    if d.id_vendor != want.vid || d.id_product != want.pid {
        return Err(format!(
            "bus {} is {} now, not the {} the host checked",
            want.busid,
            d.vid_pid(),
            want.vid_pid()
        ));
    }
    Ok(())
}

fn connect(addr: SocketAddr) -> Result<TcpStream, String> {
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("connect to {addr}: {e}"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_nodelay(true);
    Ok(s)
}

/// Asks the host what it exports.
pub fn devlist(addr: SocketAddr) -> Result<Vec<UsbDevice>, String> {
    let mut s = connect(addr)?;
    s.write_all(&req_devlist())
        .map_err(|e| format!("send DEVLIST: {e}"))?;
    read_devlist(&mut s)
}

/// Imports one device. On success the stream is ready to hand to vhci_hcd: its timeouts are
/// cleared, since the kernel's receive thread would otherwise give up on an idle device.
pub fn import(addr: SocketAddr, busid: &str) -> Result<(TcpStream, UsbDevice), String> {
    let req = req_import(busid)?;
    let mut s = connect(addr)?;
    s.write_all(&req).map_err(|e| format!("send IMPORT: {e}"))?;
    let d = read_import(&mut s)?;
    s.set_read_timeout(None).map_err(|e| e.to_string())?;
    s.set_write_timeout(None).map_err(|e| e.to_string())?;
    Ok((s, d))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn device_bytes(
        busid: &str,
        busnum: u32,
        devnum: u32,
        speed: u32,
        vid: u16,
        pid: u16,
        nif: u8,
    ) -> Vec<u8> {
        let mut b = vec![0u8; DEVICE_LEN];
        let path = format!("/devices/usb{busnum}/{busid}");
        b[..path.len()].copy_from_slice(path.as_bytes());
        b[256..256 + busid.len()].copy_from_slice(busid.as_bytes());
        b[288..292].copy_from_slice(&busnum.to_be_bytes());
        b[292..296].copy_from_slice(&devnum.to_be_bytes());
        b[296..300].copy_from_slice(&speed.to_be_bytes());
        b[300..302].copy_from_slice(&vid.to_be_bytes());
        b[302..304].copy_from_slice(&pid.to_be_bytes());
        b[304..306].copy_from_slice(&0x0100u16.to_be_bytes());
        b[309] = 1;
        b[310] = 1;
        b[311] = nif;
        b
    }

    pub fn devlist_reply() -> Vec<u8> {
        let mut r = vec![0x01, 0x11, 0x00, 0x05, 0, 0, 0, 0, 0, 0, 0, 2];
        r.extend(device_bytes("1-4", 1, 5, 3, 0x0483, 0x5740, 2));
        r.extend([0x02, 0x02, 0x01, 0x00, 0x0A, 0x00, 0x00, 0x00]);
        r.extend(device_bytes("2-1", 2, 3, 5, 0x1234, 0xABCD, 1));
        r.extend([0x03, 0x01, 0x01, 0x00]);
        r
    }

    #[test]
    fn requests_are_encoded_big_endian() {
        assert_eq!(req_devlist(), [0x01, 0x11, 0x80, 0x05, 0, 0, 0, 0]);
        let r = req_import("1-4").unwrap();
        assert_eq!(&r[..8], &[0x01, 0x11, 0x80, 0x03, 0, 0, 0, 0]);
        assert_eq!(&r[8..11], b"1-4");
        assert!(r[11..].iter().all(|&b| b == 0));
        assert!(req_import("").is_err());
        assert!(req_import(&"1".repeat(32)).is_err());
        assert!(req_import("1-4\0x").is_err());
    }

    #[test]
    fn devlist_is_parsed() {
        let r = devlist_reply();
        let l = read_devlist(&mut &r[..]).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].busid, "1-4");
        assert_eq!(l[0].path, "/devices/usb1/1-4");
        assert_eq!(l[0].vid_pid(), "0483:5740");
        assert_eq!(l[0].speed, 3);
        assert_eq!(l[0].interfaces, vec![(2, 2, 1), (0x0A, 0, 0)]);
        assert_eq!(l[1].busid, "2-1");
        assert_eq!(l[1].devid(), (2 << 16) | 3);
        assert_eq!(speed_name(l[1].speed), "super");
        assert_eq!(l[1].interfaces, vec![(3, 1, 1)]);
    }

    #[test]
    fn truncated_and_bad_devlists_fail_cleanly() {
        let r = devlist_reply();
        // Every possible cut is an error, never a panic or a partial success.
        for cut in 0..r.len() {
            let e = read_devlist(&mut &r[..cut]).unwrap_err();
            assert!(e.contains("truncated"), "cut {cut}: {e}");
        }
        let mut bad = r.clone();
        bad[3] = 0x03;
        assert!(
            read_devlist(&mut &bad[..])
                .unwrap_err()
                .contains("reply code")
        );
        let mut refused = r.clone();
        refused[7] = 1;
        assert!(
            read_devlist(&mut &refused[..])
                .unwrap_err()
                .contains("status 1")
        );
        let mut huge = r.clone();
        huge[8..12].copy_from_slice(&100_000u32.to_be_bytes());
        assert!(
            read_devlist(&mut &huge[..])
                .unwrap_err()
                .contains("implausible")
        );
        let empty = [0x01, 0x11, 0x00, 0x05, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(read_devlist(&mut &empty[..]).unwrap(), vec![]);
    }

    #[test]
    fn import_reply_is_parsed() {
        let mut r = vec![0x01, 0x11, 0x00, 0x03, 0, 0, 0, 0];
        r.extend(device_bytes("1-4", 1, 7, 2, 0x046D, 0xC31C, 0));
        let d = read_import(&mut &r[..]).unwrap();
        assert_eq!(d.busid, "1-4");
        assert_eq!(d.devid(), 0x0001_0007);
        assert_eq!(d.speed, 2);
        for cut in 0..r.len() {
            assert!(
                read_import(&mut &r[..cut])
                    .unwrap_err()
                    .contains("truncated")
            );
        }
        let busy = [0x01, 0x11, 0x00, 0x03, 0, 0, 0, 2];
        assert!(read_import(&mut &busy[..]).unwrap_err().contains("busy"));
    }

    #[test]
    fn only_the_requested_device_passes() {
        let want = crate::proto::Target::parse("1-4", "046d:c31c").unwrap();
        let d = parse_device(&device_bytes("1-4", 1, 7, 2, 0x046D, 0xC31C, 0)).unwrap();
        assert!(check_import(&d, &want).is_ok());
        let other_bus = parse_device(&device_bytes("1-5", 1, 7, 2, 0x046D, 0xC31C, 0)).unwrap();
        assert!(
            check_import(&other_bus, &want)
                .unwrap_err()
                .contains("bus 1-5")
        );
        let other_id = parse_device(&device_bytes("1-4", 1, 7, 2, 0x1234, 0xC31C, 0)).unwrap();
        assert!(
            check_import(&other_id, &want)
                .unwrap_err()
                .contains("1234:c31c")
        );
    }

    #[test]
    fn hostile_strings_are_tidied() {
        let mut b = device_bytes("1-4", 1, 5, 3, 1, 2, 0);
        b[0..6].copy_from_slice(b"a\tb\nc\0");
        b[256..288].fill(b'x'); // no terminator at all
        let d = parse_device(&b).unwrap();
        assert_eq!(d.path, "abc");
        assert_eq!(d.busid, "x".repeat(32));
        assert!(parse_device(&b[..311]).is_none());
    }

    #[test]
    fn talks_to_a_fake_usbipd_over_tcp() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            // DEVLIST connection
            let (mut c, _) = l.accept().unwrap();
            let mut req = [0u8; 8];
            c.read_exact(&mut req).unwrap();
            assert_eq!(req, req_devlist());
            c.write_all(&devlist_reply()).unwrap();
            drop(c);
            // IMPORT connection
            let (mut c, _) = l.accept().unwrap();
            let mut req = [0u8; 40];
            c.read_exact(&mut req).unwrap();
            assert_eq!(&req[8..11], b"2-1");
            let mut rep = vec![0x01, 0x11, 0x00, 0x03, 0, 0, 0, 0];
            rep.extend(device_bytes("2-1", 2, 3, 5, 0x1234, 0xABCD, 0));
            c.write_all(&rep).unwrap();
            // The connection stays open for URB traffic.
            let mut more = [0u8; 1];
            let _ = c.read(&mut more);
        });
        let l = devlist(addr).unwrap();
        assert_eq!(l.len(), 2);
        let (s, d) = import(addr, &l[1].busid).unwrap();
        assert_eq!(d.vid_pid(), "1234:abcd");
        assert_eq!(s.read_timeout().unwrap(), None);
        drop(s);
        t.join().unwrap();
    }
}
