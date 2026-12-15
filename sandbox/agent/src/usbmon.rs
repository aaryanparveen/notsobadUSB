//! usbmon binary interface (Documentation/usb/usbmon.rst): events come as a 48-byte header
//! (API 0, MON_IOCX_GET) plus captured data. Each becomes a host `PKT` line when it is an
//! interesting half of a transfer, and every event goes into a pcap (LINKTYPE_USB_LINUX, 189).

use std::collections::HashMap;

pub const HDR_LEN: usize = 48;
/// _IOW(0x92, 6, struct mon_bin_get) on x86_64.
pub const MON_IOCX_GET: u64 = 0x4018_9206;
/// _IO(0x92, 4): set the ring size.
pub const MON_IOCT_RING_SIZE: u64 = 0x9204;
/// _IOR(0x92, 3, struct mon_bin_stats).
pub const MON_IOCG_STATS: u64 = 0x8008_9203;
/// Data bytes shown per PKT line (the length field keeps the real size).
pub const PKT_DATA_MAX: usize = 4096;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hdr {
    pub id: u64,
    /// b'S' submission, b'C' completion, b'E' submission error.
    pub typ: u8,
    /// 0 iso, 1 interrupt, 2 control, 3 bulk.
    pub xfer: u8,
    /// Endpoint address, 0x80 = IN.
    pub epnum: u8,
    pub devnum: u8,
    pub busnum: u16,
    /// 0 when `setup` holds a setup packet.
    pub flag_setup: i8,
    /// 0 when data follows.
    pub flag_data: i8,
    pub ts_sec: i64,
    pub ts_usec: i32,
    pub status: i32,
    pub len_urb: u32,
    pub len_cap: u32,
    pub setup: [u8; 8],
}

pub fn parse_hdr(b: &[u8]) -> Option<Hdr> {
    let b = b.get(..HDR_LEN)?;
    let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let mut i8b = [0u8; 8];
    i8b.copy_from_slice(&b[16..24]);
    let mut id = [0u8; 8];
    id.copy_from_slice(&b[0..8]);
    let mut setup = [0u8; 8];
    setup.copy_from_slice(&b[40..48]);
    Some(Hdr {
        id: u64::from_le_bytes(id),
        typ: b[8],
        xfer: b[9],
        epnum: b[10],
        devnum: b[11],
        busnum: u16::from_le_bytes([b[12], b[13]]),
        flag_setup: b[14] as i8,
        flag_data: b[15] as i8,
        ts_sec: i64::from_le_bytes(i8b),
        ts_usec: u32_at(24) as i32,
        status: u32_at(28) as i32,
        len_urb: u32_at(32),
        len_cap: u32_at(36),
        setup,
    })
}

pub fn xfer_name(x: u8) -> &'static str {
    match x {
        0 => "iso",
        1 => "intr",
        2 => "ctrl",
        _ => "bulk",
    }
}

impl Hdr {
    pub fn t_us(&self) -> u64 {
        (self.ts_sec.max(0) as u64)
            .saturating_mul(1_000_000)
            .saturating_add(self.ts_usec.max(0) as u64)
    }
    pub fn is_in(&self) -> bool {
        self.epnum & 0x80 != 0
    }
    pub fn has_setup(&self) -> bool {
        self.xfer == 2 && self.flag_setup == 0
    }
}

/// Remembers control setup packets from submission to completion (by URB id), so the data
/// stage of a control IN can be shown with the request it answers. Bounded.
#[derive(Default)]
pub struct SetupMemory {
    m: HashMap<u64, [u8; 8]>,
}

impl SetupMemory {
    pub fn remember(&mut self, h: &Hdr) {
        if h.typ == b'S' && h.has_setup() {
            if self.m.len() >= 1024 {
                self.m.clear();
            }
            self.m.insert(h.id, h.setup);
        }
    }
    pub fn take(&mut self, h: &Hdr) -> Option<[u8; 8]> {
        if h.typ == b'C' || h.typ == b'E' {
            self.m.remove(&h.id)
        } else {
            None
        }
    }
}

/// Whether an event is a half of a transfer that PKT lines show: control setups, OUT data
/// going to the device, IN data coming back (a failed completion with no data is not shown).
pub fn is_shown(h: &Hdr) -> bool {
    match h.typ {
        b'S' => h.has_setup() || !h.is_in(),
        b'C' => h.is_in() && !(h.status != 0 && h.len_urb == 0),
        _ => false,
    }
}

/// What a PKT line shows of one event: `None` for the halves that carry nothing new
/// (IN submissions, OUT completions, errors, empty failed completions).
/// `setup` is the remembered setup packet for a control completion.
pub fn pkt_fields(h: &Hdr, data: &[u8], class: u8, setup: Option<[u8; 8]>) -> Option<[String; 8]> {
    let data = if h.flag_data == 0 { data } else { &[][..] };
    if !is_shown(h) || (h.typ == b'C' && h.status != 0 && data.is_empty()) {
        return None;
    }
    let (dir_in, setup) = match h.typ {
        b'S' if h.has_setup() => (h.setup[0] & 0x80 != 0, Some(h.setup)),
        b'S' => (false, None),
        _ => (true, if h.xfer == 2 { setup } else { None }),
    };
    let shown = &data[..data.len().min(PKT_DATA_MAX)];
    Some([
        h.t_us().to_string(),
        if dir_in { "in" } else { "out" }.to_string(),
        format!("{:02X}", h.epnum),
        xfer_name(h.xfer).to_string(),
        format!("{class:02X}"),
        setup
            .map(|s| crate::proto::hex(&s))
            .unwrap_or_else(|| "-".into()),
        h.len_urb.to_string(),
        crate::proto::hex(shown),
    ])
}

/// For a control request to an interface, the interface number it addresses.
pub fn setup_interface(setup: &[u8; 8]) -> Option<u8> {
    (setup[0] & 0x1F == 1).then_some(setup[4])
}

/// pcap file header for LINKTYPE_USB_LINUX (189).
pub fn pcap_header(snaplen: u32) -> [u8; 24] {
    let mut h = [0u8; 24];
    h[0..4].copy_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
    h[4..6].copy_from_slice(&2u16.to_le_bytes());
    h[6..8].copy_from_slice(&4u16.to_le_bytes());
    h[16..20].copy_from_slice(&(snaplen + HDR_LEN as u32).to_le_bytes());
    h[20..24].copy_from_slice(&189u32.to_le_bytes());
    h
}

/// One pcap record: the raw usbmon header (its len_cap set to what is kept) and up to
/// `snaplen` data bytes.
pub fn pcap_record(raw_hdr: &[u8; HDR_LEN], data: &[u8], snaplen: usize) -> Vec<u8> {
    let h = parse_hdr(raw_hdr).unwrap_or_default();
    let kept = &data[..data.len().min(snaplen)];
    let mut hdr = *raw_hdr;
    hdr[36..40].copy_from_slice(&(kept.len() as u32).to_le_bytes());
    let incl = (HDR_LEN + kept.len()) as u32;
    let orig = HDR_LEN as u32 + h.len_urb.max(kept.len() as u32);
    let mut r = Vec::with_capacity(16 + incl as usize);
    r.extend_from_slice(&(h.ts_sec.clamp(0, u32::MAX as i64) as u32).to_le_bytes());
    r.extend_from_slice(&(h.ts_usec.max(0) as u32).to_le_bytes());
    r.extend_from_slice(&incl.to_le_bytes());
    r.extend_from_slice(&orig.to_le_bytes());
    r.extend_from_slice(&hdr);
    r.extend_from_slice(kept);
    r
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    pub fn raw(
        typ: u8,
        xfer: u8,
        ep: u8,
        dev: u8,
        bus: u16,
        flag_setup: u8,
        flag_data: u8,
        status: i32,
        len_urb: u32,
        len_cap: u32,
        setup: [u8; 8],
    ) -> [u8; HDR_LEN] {
        let mut b = [0u8; HDR_LEN];
        b[0..8].copy_from_slice(&0xFFFF_8880_1234_5678u64.to_le_bytes());
        b[8] = typ;
        b[9] = xfer;
        b[10] = ep;
        b[11] = dev;
        b[12..14].copy_from_slice(&bus.to_le_bytes());
        b[14] = flag_setup;
        b[15] = flag_data;
        b[16..24].copy_from_slice(&1_700_000_000i64.to_le_bytes());
        b[24..28].copy_from_slice(&123_456i32.to_le_bytes());
        b[28..32].copy_from_slice(&status.to_le_bytes());
        b[32..36].copy_from_slice(&len_urb.to_le_bytes());
        b[36..40].copy_from_slice(&len_cap.to_le_bytes());
        b[40..48].copy_from_slice(&setup);
        b
    }

    const GET_DESC: [u8; 8] = [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00];

    #[test]
    fn header_is_parsed() {
        let b = raw(b'S', 2, 0x80, 5, 3, 0, b'<', -115, 18, 0, GET_DESC);
        let h = parse_hdr(&b).unwrap();
        assert_eq!(h.id, 0xFFFF_8880_1234_5678);
        assert_eq!(
            (h.typ, h.xfer, h.epnum, h.devnum, h.busnum),
            (b'S', 2, 0x80, 5, 3)
        );
        assert_eq!(h.flag_setup, 0);
        assert_eq!(h.flag_data, b'<' as i8);
        assert_eq!(h.status, -115);
        assert_eq!((h.len_urb, h.len_cap), (18, 0));
        assert_eq!(h.setup, GET_DESC);
        assert_eq!(h.t_us(), 1_700_000_000_123_456);
        assert!(parse_hdr(&b[..47]).is_none());
    }

    #[test]
    fn control_in_becomes_setup_line_then_data_line() {
        let mut mem = SetupMemory::default();
        let s = parse_hdr(&raw(b'S', 2, 0x80, 5, 3, 0, b'<', -115, 18, 0, GET_DESC)).unwrap();
        mem.remember(&s);
        let f = pkt_fields(&s, &[], 0, None).unwrap();
        assert_eq!(
            f.join("\t"),
            "1700000000123456\tin\t80\tctrl\t00\t8006000100001200\t18\t"
        );
        let c = parse_hdr(&raw(b'C', 2, 0x80, 5, 3, b'-', 0, 0, 18, 18, [0; 8])).unwrap();
        let data: Vec<u8> = (0..18).collect();
        let setup = mem.take(&c);
        assert_eq!(setup, Some(GET_DESC));
        let f = pkt_fields(&c, &data, 0, setup).unwrap();
        assert_eq!(f[1], "in");
        assert_eq!(f[5], "8006000100001200");
        assert_eq!(f[6], "18");
        assert_eq!(f[7], "000102030405060708090A0B0C0D0E0F1011");
    }

    #[test]
    fn which_halves_are_shown() {
        // Bulk OUT submission with data (a CBW): shown.
        let cbw = parse_hdr(&raw(b'S', 3, 0x02, 5, 3, b'-', 0, -115, 31, 31, [0; 8])).unwrap();
        let f = pkt_fields(&cbw, b"USBC", 0x08, None).unwrap();
        assert_eq!(f[1..5].join(" "), "out 02 bulk 08");
        // Its completion: not shown.
        let done = parse_hdr(&raw(b'C', 3, 0x02, 5, 3, b'-', b'>', 0, 31, 0, [0; 8])).unwrap();
        assert!(pkt_fields(&done, &[], 0x08, None).is_none());
        // Interrupt IN submission: not shown; its completion with a key report: shown.
        let sub = parse_hdr(&raw(b'S', 1, 0x81, 5, 3, b'-', b'<', -115, 8, 0, [0; 8])).unwrap();
        assert!(pkt_fields(&sub, &[], 3, None).is_none());
        let key = parse_hdr(&raw(b'C', 1, 0x81, 5, 3, b'-', 0, 0, 8, 8, [0; 8])).unwrap();
        let f = pkt_fields(&key, &[0, 0, 0x15, 0, 0, 0, 0, 0], 3, None).unwrap();
        assert_eq!(f[1..].join(" "), "in 81 intr 03 - 8 0000150000000000");
        // A cancelled interrupt IN (unplug) with nothing in it: not shown.
        let gone = parse_hdr(&raw(b'C', 1, 0x81, 5, 3, b'-', b'<', -108, 0, 0, [0; 8])).unwrap();
        assert!(pkt_fields(&gone, &[], 3, None).is_none());
        // Submission errors: not shown.
        let err = parse_hdr(&raw(b'E', 3, 0x02, 5, 3, b'-', b'<', -19, 0, 0, [0; 8])).unwrap();
        assert!(pkt_fields(&err, &[], 0, None).is_none());
        // Control OUT with data (SET_REPORT: Caps Lock LED): out, setup and data.
        let set_report = [0x21, 0x09, 0x00, 0x02, 0x00, 0x00, 0x01, 0x00];
        let s = parse_hdr(&raw(b'S', 2, 0x00, 5, 3, 0, 0, -115, 1, 1, set_report)).unwrap();
        let f = pkt_fields(&s, &[0x02], 3, None).unwrap();
        assert_eq!(f[1..].join(" "), "out 00 ctrl 03 2109000200000100 1 02");
        assert_eq!(setup_interface(&set_report), Some(0));
        assert_eq!(setup_interface(&GET_DESC), None);
        // flag_data set means no data even if bytes were passed.
        let nodata = parse_hdr(&raw(b'C', 1, 0x81, 5, 3, b'-', b'<', 0, 8, 0, [0; 8])).unwrap();
        assert_eq!(pkt_fields(&nodata, &[1, 2], 3, None).unwrap()[7], "");
    }

    #[test]
    fn data_is_capped_but_length_kept() {
        let h = parse_hdr(&raw(b'C', 3, 0x81, 5, 3, b'-', 0, 0, 65536, 65536, [0; 8])).unwrap();
        let data = vec![0xAAu8; 65536];
        let f = pkt_fields(&h, &data, 8, None).unwrap();
        assert_eq!(f[6], "65536");
        assert_eq!(f[7].len(), PKT_DATA_MAX * 2);
    }

    #[test]
    fn pcap_layout() {
        let h = pcap_header(4096);
        assert_eq!(&h[0..4], &[0xD4, 0xC3, 0xB2, 0xA1]);
        assert_eq!(u32::from_le_bytes([h[16], h[17], h[18], h[19]]), 4096 + 48);
        assert_eq!(u32::from_le_bytes([h[20], h[21], h[22], h[23]]), 189);
        let r = raw(b'C', 3, 0x81, 5, 3, b'-', 0, 0, 10_000, 10_000, [0; 8]);
        let data = vec![1u8; 10_000];
        let rec = pcap_record(&r, &data, 4096);
        assert_eq!(rec.len(), 16 + 48 + 4096);
        let le = |o: usize| u32::from_le_bytes([rec[o], rec[o + 1], rec[o + 2], rec[o + 3]]);
        assert_eq!(le(0), 1_700_000_000);
        assert_eq!(le(4), 123_456);
        assert_eq!(le(8), 48 + 4096);
        assert_eq!(le(12), 48 + 10_000);
        // len_cap in the stored header says what is actually there.
        assert_eq!(le(16 + 36), 4096);
        assert_eq!(rec[16 + 8], b'C');
    }
}
