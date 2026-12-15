//! Active probes of a quarantined USB network function (CDC-ECM, CDC-NCM, RNDIS): for a few
//! seconds the capture driver (cdc.rs) plays the Windows host that a network implant (LAN
//! Turtle, Bash Bunny, WiFi Pineapple, P4wnP1, PoisonTap) waits for, and reports what the
//! implant does to it.
//!
//! The frames go only to the device, over its own USB link, through cdc.rs's fake driver: no
//! Windows network stack is bound to the function, so nothing reaches Windows or any other
//! network. Once per network function, within `WINDOW`, at most `MAX_FRAMES` frames in all:
//!
//! 1. DHCP: up to three DISCOVERs and one REQUEST for the address it offers. We take that
//!    address (a link-local one if it offers none) and answer ARP requests for it, so its
//!    replies reach us. Our MAC address is a random locally administered one.
//! 2. One LLMNR query (224.0.0.252) and one NBT-NS query (subnet broadcast) for a random name
//!    that does not exist: an answer is name-resolution poisoning (Responder).
//! 3. One DNS A query for a random name under .com to its DNS server: an address back is a
//!    wildcard resolver (PoisonTap, dnsspoof). Needs its address.
//! 4. TCP SYN to seven ports of its address; a SYN-ACK means open, and gets an RST. Needs its
//!    address.
//! 5. Meanwhile, SYNs from it to Windows ports of our address, or an ARP sweep, is a scan.
//!
//! Results are `(what, text)` pairs that the driver prints as `PROBE\tnet\t<what>\t<text>`:
//! `llmnr-answer`, `nbns-answer`, `wildcard-dns`, `open-ports`, `scan`, and `done` last.
//!
//! Pure: no I/O and no clock (the caller passes the time). Frames are built only here
//! ([`OutFrame`] has no other constructor), with correct IPv4, UDP and TCP checksums. All the
//! device sends is hostile: every read is bounds-checked, every loop bounded, sets capped, and
//! no text from it reaches a line (only addresses and numbers we format ourselves).

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::time::Duration;

/// Most frames one probe sends, ARP replies included.
pub const MAX_FRAMES: u32 = 40;
/// Most ARP replies among them.
const MAX_ARP_REPLIES: u32 = 12;
/// The probe ends this long after it starts, whatever is left.
pub const WINDOW: Duration = Duration::from_secs(15);
/// When the DHCP DISCOVERs go out, and how long an offer is waited for.
const DISCOVER_AT: [Duration; 3] = [
    Duration::from_secs(0),
    Duration::from_secs(2),
    Duration::from_secs(4),
];
const OFFER_WAIT: Duration = Duration::from_secs(6);
/// Wait for the DHCP ACK, and for the answers to each probe.
const ACK_WAIT: Duration = Duration::from_millis(1500);
const WAIT: Duration = Duration::from_secs(2);
/// Failed writes before the probe gives up.
const WRITE_FAILURES: u32 = 3;

/// The ports asked on the device, with their labels.
pub const TCP_PORTS: [(u16, &str); 7] = [
    (22, "SSH"),
    (23, "Telnet"),
    (80, "HTTP"),
    (443, "HTTPS"),
    (445, "SMB"),
    (1471, "WiFi Pineapple UI"),
    (8080, "HTTP-alt"),
];
/// Windows services an implant scans for on its victim.
const SCAN_PORTS: [(u16, &str); 5] = [
    (135, "MSRPC"),
    (139, "NetBIOS"),
    (445, "SMB"),
    (3389, "RDP"),
    (5985, "WinRM"),
];
/// More distinct ARP targets than this is a sweep; at most `MAX_SWEEP` are remembered.
const SWEEP: usize = 8;
const MAX_SWEEP: usize = 1024;
/// Distinct ports of ours it sent SYNs to that are remembered.
const MAX_SYN_PORTS: usize = 64;

pub type Mac = [u8; 6];
const BROADCAST: Mac = [0xFF; 6];
const LLMNR_MAC: Mac = [0x01, 0x00, 0x5E, 0x00, 0x00, 0xFC];
const LLMNR_IP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 252);
const ETH_ARP: u16 = 0x0806;
const ETH_IP: u16 = 0x0800;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// An address on the link: MAC and IPv4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Host {
    pub mac: Mac,
    pub ip: Ipv4Addr,
}

/// One Ethernet frame for the device. Only this module can make one, so the driver's bulk OUT
/// pipe carries nothing but the probe.
#[derive(Debug)]
pub struct OutFrame(Vec<u8>);

impl OutFrame {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

pub fn fmt_mac(m: Mac) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

// ------------------------------------------------------------------------- randomness

/// splitmix64: plenty for names, ports and IDs (nothing here is a secret).
#[derive(Clone, Debug)]
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn letters(&mut self, n: usize) -> String {
        (0..n)
            .map(|_| (b'a' + self.below(26) as u8) as char)
            .collect()
    }

    /// A port in the dynamic range (49152-65535).
    fn port(&mut self) -> u16 {
        49152 + self.below(16384) as u16
    }
}

/// A seed that differs per run: std's per-process random hash keys and the time.
pub fn seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    h.write_u128(t);
    h.finish()
}

// -------------------------------------------------------------------------- checksums

fn sum16(b: &[u8]) -> u64 {
    b.chunks(2)
        .map(|c| u64::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
        .sum()
}

fn fold(mut s: u64) -> u16 {
    while s > 0xFFFF {
        s = (s & 0xFFFF) + (s >> 16);
    }
    !(s as u16)
}

/// The Internet checksum (RFC 1071) of `b`; 0 over data that already holds a correct one.
pub fn checksum(b: &[u8]) -> u16 {
    fold(sum16(b))
}

/// The UDP or TCP checksum of `seg`: the IPv4 pseudo-header, then the segment.
pub fn l4_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, seg: &[u8]) -> u16 {
    let mut p = [0u8; 12];
    p[..4].copy_from_slice(&src.octets());
    p[4..8].copy_from_slice(&dst.octets());
    p[9] = proto;
    p[10..12].copy_from_slice(&(seg.len() as u16).to_be_bytes());
    fold(sum16(&p) + sum16(seg))
}

// ---------------------------------------------------------------------- frame building

fn ethernet(dst: Mac, src: Mac, ty: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + payload.len().max(46));
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ty.to_be_bytes());
    f.extend_from_slice(payload);
    if f.len() < 60 {
        f.resize(60, 0); // the shortest Ethernet frame (FCS left out)
    }
    f
}

/// IPv4 header (20 bytes, don't-fragment) and `body`.
fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, ttl: u8, id: u16, body: &[u8]) -> Vec<u8> {
    let total = (20 + body.len()) as u16;
    let mut h = Vec::with_capacity(total as usize);
    h.extend_from_slice(&[0x45, 0]);
    h.extend_from_slice(&total.to_be_bytes());
    h.extend_from_slice(&id.to_be_bytes());
    h.extend_from_slice(&[0x40, 0, ttl, proto, 0, 0]);
    h.extend_from_slice(&src.octets());
    h.extend_from_slice(&dst.octets());
    let c = checksum(&h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h.extend_from_slice(body);
    h
}

fn udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = Vec::with_capacity(8 + payload.len());
    u.extend_from_slice(&sport.to_be_bytes());
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    // A computed 0 is sent as all ones (0 means "no checksum").
    let c = match l4_checksum(src, dst, 17, &u) {
        0 => 0xFFFF,
        c => c,
    };
    u[6..8].copy_from_slice(&c.to_be_bytes());
    u
}

/// A TCP header without data; a SYN carries MSS 1460, as Windows' do.
fn tcp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: u32, flags: u8) -> Vec<u8> {
    let syn = flags & SYN != 0;
    let mut t = Vec::with_capacity(24);
    t.extend_from_slice(&sport.to_be_bytes());
    t.extend_from_slice(&dport.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&0u32.to_be_bytes());
    t.push(if syn { 0x60 } else { 0x50 });
    t.push(flags);
    t.extend_from_slice(&(if syn { 64240u16 } else { 0 }).to_be_bytes());
    t.extend_from_slice(&[0, 0, 0, 0]);
    if syn {
        t.extend_from_slice(&[2, 4, 0x05, 0xB4]);
    }
    let c = l4_checksum(src, dst, 6, &t);
    t[16..18].copy_from_slice(&c.to_be_bytes());
    t
}

/// "is-at" for `me`, to the host that asked.
pub fn arp_reply(me: Host, to: Host) -> Vec<u8> {
    let mut a = vec![0, 1, 8, 0, 6, 4, 0, 2];
    a.extend_from_slice(&me.mac);
    a.extend_from_slice(&me.ip.octets());
    a.extend_from_slice(&to.mac);
    a.extend_from_slice(&to.ip.octets());
    ethernet(to.mac, me.mac, ETH_ARP, &a)
}

/// A DNS name as labels (empty labels dropped, each cut at 63 bytes).
fn qname(name: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(name.len() + 2);
    for l in name.split('.').filter(|l| !l.is_empty()) {
        let l = &l.as_bytes()[..l.len().min(63)];
        v.push(l.len() as u8);
        v.extend_from_slice(l);
    }
    v.push(0);
    v
}

/// A DNS-format message with one question (class IN).
fn question(id: u16, flags: u16, name: &[u8], qtype: u16) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + name.len());
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&flags.to_be_bytes());
    m.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    m.extend_from_slice(name);
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&[0, 1]);
    m
}

/// A NetBIOS name, first-level encoded (RFC 1001 14.1): up to 15 characters upper-cased and
/// padded with spaces, then the suffix byte, each half-byte as 'A' + n; one 32-byte label.
pub fn nb_label(name: &str, suffix: u8) -> Vec<u8> {
    let mut raw = [b' '; 16];
    for (r, c) in raw.iter_mut().zip(name.bytes().take(15)) {
        *r = c.to_ascii_uppercase();
    }
    raw[15] = suffix;
    let mut v = Vec::with_capacity(34);
    v.push(32);
    for c in raw {
        v.push(b'A' + (c >> 4));
        v.push(b'A' + (c & 0x0F));
    }
    v.push(0);
    v
}

/// LLMNR query (RFC 4795) for `name`, type A, from `me`:`sport` to 224.0.0.252:5355 (TTL 1).
pub fn llmnr_query(me: Host, sport: u16, id: u16, name: &str) -> Vec<u8> {
    let q = question(id, 0, &qname(name), 1);
    let u = udp(me.ip, LLMNR_IP, sport, 5355, &q);
    ethernet(
        LLMNR_MAC,
        me.mac,
        ETH_IP,
        &ipv4(me.ip, LLMNR_IP, 17, 1, id, &u),
    )
}

/// NBT-NS broadcast name query (RFC 1002 4.2.12) for `name`<20>, from port 137 to `bcast`:137.
pub fn nbns_query(me: Host, bcast: Ipv4Addr, id: u16, name: &str) -> Vec<u8> {
    let q = question(id, 0x0110, &nb_label(name, 0x20), 0x20);
    let u = udp(me.ip, bcast, 137, 137, &q);
    ethernet(
        BROADCAST,
        me.mac,
        ETH_IP,
        &ipv4(me.ip, bcast, 17, 128, id, &u),
    )
}

/// DNS query (recursion desired) for `name`, type A, to `server`:53 (its MAC: the next hop).
pub fn dns_query(me: Host, server: Host, sport: u16, id: u16, name: &str) -> Vec<u8> {
    let q = question(id, 0x0100, &qname(name), 1);
    let u = udp(me.ip, server.ip, sport, 53, &q);
    ethernet(
        server.mac,
        me.mac,
        ETH_IP,
        &ipv4(me.ip, server.ip, 17, 128, id, &u),
    )
}

/// A TCP segment without data (SYN or RST) from `me` to `to`.
pub fn tcp_frame(me: Host, to: Host, sport: u16, dport: u16, seq: u32, flags: u8) -> Vec<u8> {
    let t = tcp(me.ip, to.ip, sport, dport, seq, flags);
    let id = (seq >> 16) as u16;
    ethernet(to.mac, me.mac, ETH_IP, &ipv4(me.ip, to.ip, 6, 128, id, &t))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DhcpKind {
    Discover,
    Request { addr: Ipv4Addr, server: Ipv4Addr },
}

/// A broadcast DHCP DISCOVER or REQUEST from `mac` (0.0.0.0:68 to 255.255.255.255:67), with
/// the options Windows asks for (routes, WPAD and the rest) so the device shows its hand.
pub fn dhcp_message(mac: Mac, xid: u32, kind: DhcpKind) -> Vec<u8> {
    let mut b = vec![0u8; 236];
    b[0] = 1; // BOOTREQUEST
    b[1] = 1; // Ethernet
    b[2] = 6;
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    b[10] = 0x80; // broadcast the answer: we have no address yet
    b[28..34].copy_from_slice(&mac);
    b.extend_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    match kind {
        DhcpKind::Discover => b.extend_from_slice(&[53, 1, 1]),
        DhcpKind::Request { addr, server } => {
            b.extend_from_slice(&[53, 1, 3, 50, 4]);
            b.extend_from_slice(&addr.octets());
            b.extend_from_slice(&[54, 4]);
            b.extend_from_slice(&server.octets());
        }
    }
    b.extend_from_slice(&[61, 7, 1]);
    b.extend_from_slice(&mac);
    b.extend_from_slice(&[
        55, 14, 1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252,
    ]);
    b.extend_from_slice(&[60, 8]);
    b.extend_from_slice(b"MSFT 5.0");
    b.push(255);
    if b.len() < 300 {
        b.resize(300, 0);
    }
    let (src, dst) = (Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST);
    let u = udp(src, dst, 68, 67, &b);
    ethernet(
        BROADCAST,
        mac,
        ETH_IP,
        &ipv4(src, dst, 17, 128, xid as u16, &u),
    )
}

// ---------------------------------------------------------------------- frame parsing

fn be16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn ip_at(b: &[u8], at: usize) -> Option<Ipv4Addr> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(Ipv4Addr::new(s[0], s[1], s[2], s[3]))
}

fn mac_at(b: &[u8], at: usize) -> Option<Mac> {
    b.get(at..at.checked_add(6)?)?.try_into().ok()
}

/// What one frame from the device is, as far as the probe cares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen<'a> {
    Arp {
        op: u16,
        sender: Host,
        target: Host,
    },
    Udp {
        from: Host,
        to: Ipv4Addr,
        sport: u16,
        dport: u16,
        data: &'a [u8],
    },
    Tcp {
        from: Host,
        to: Ipv4Addr,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
    },
    /// Any other IPv4 packet, or a fragment.
    Ip {
        from: Host,
        to: Ipv4Addr,
    },
}

/// Parses an untagged Ethernet frame carrying ARP or IPv4; `None` for anything else or
/// anything cut short.
pub fn parse(f: &[u8]) -> Option<Seen<'_>> {
    let src_mac = mac_at(f, 6)?;
    let p = f.get(14..)?;
    match be16(f, 12)? {
        ETH_ARP => {
            if be16(p, 0)? != 1 || be16(p, 2)? != 0x0800 || p.get(4..6)? != &[6u8, 4][..] {
                return None;
            }
            Some(Seen::Arp {
                op: be16(p, 6)?,
                sender: Host {
                    mac: mac_at(p, 8)?,
                    ip: ip_at(p, 14)?,
                },
                target: Host {
                    mac: mac_at(p, 18)?,
                    ip: ip_at(p, 24)?,
                },
            })
        }
        ETH_IP => {
            let vihl = *p.first()?;
            let ihl = (vihl & 0x0F) as usize * 4;
            if vihl >> 4 != 4 || ihl < 20 || p.len() < ihl {
                return None;
            }
            let total = be16(p, 2)? as usize;
            let end = if total >= ihl {
                total.min(p.len())
            } else {
                p.len()
            };
            let (proto, src, to) = (*p.get(9)?, ip_at(p, 12)?, ip_at(p, 16)?);
            let from = Host {
                mac: src_mac,
                ip: src,
            };
            let body = p.get(ihl..end)?;
            // A fragment (more to come, or not the first): only who sent it.
            if be16(p, 6)? & 0x3FFF != 0 {
                return Some(Seen::Ip { from, to });
            }
            Some(match proto {
                17 => {
                    let (sport, dport) = (be16(body, 0)?, be16(body, 2)?);
                    let len = be16(body, 4)? as usize;
                    let end = if len >= 8 {
                        len.min(body.len())
                    } else {
                        body.len()
                    };
                    Seen::Udp {
                        from,
                        to,
                        sport,
                        dport,
                        data: body.get(8..end)?,
                    }
                }
                6 => Seen::Tcp {
                    from,
                    to,
                    sport: be16(body, 0)?,
                    dport: be16(body, 2)?,
                    seq: be32(body, 4)?,
                    ack: be32(body, 8)?,
                    flags: *body.get(13)?,
                },
                _ => Seen::Ip { from, to },
            })
        }
        _ => None,
    }
}

/// The parts of a DHCP reply the probe uses (first address of each list).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpReply {
    /// Option 53: 2 OFFER, 5 ACK, 6 NAK.
    pub kind: u8,
    pub xid: u32,
    pub yiaddr: Ipv4Addr,
    pub server: Option<Ipv4Addr>,
    pub mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
}

/// A BOOTREPLY with the DHCP cookie and a message type; options walked at most 512 times.
pub fn dhcp_reply(p: &[u8]) -> Option<DhcpReply> {
    if *p.first()? != 2 || be32(p, 236)? != 0x6382_5363 {
        return None;
    }
    let mut r = DhcpReply {
        kind: 0,
        xid: be32(p, 4)?,
        yiaddr: ip_at(p, 16)?,
        server: None,
        mask: None,
        router: None,
        dns: None,
    };
    let mut i = 240usize;
    for _ in 0..512 {
        let Some(&code) = p.get(i) else { break };
        match code {
            0 => {
                i += 1;
                continue;
            }
            255 => break,
            _ => {}
        }
        let Some(&len) = p.get(i + 1) else { break };
        let Some(d) = p.get(i + 2..i + 2 + len as usize) else {
            break;
        };
        match code {
            53 => r.kind = d.first().copied().unwrap_or(0),
            54 => r.server = ip_at(d, 0),
            1 => r.mask = ip_at(d, 0),
            3 => r.router = ip_at(d, 0),
            6 => r.dns = ip_at(d, 0),
            _ => {}
        }
        i += 2 + len as usize;
    }
    (r.kind != 0).then_some(r)
}

/// A DNS, LLMNR or NBT-NS response, as far as the probe cares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsReply {
    pub id: u16,
    pub rcode: u8,
    /// The first question's name, lower-cased, when it is there and uncompressed.
    pub question: Option<Vec<u8>>,
    /// Answer records that could be read.
    pub answers: usize,
    /// Their IPv4 addresses (A records; NB records for NBT-NS), at most 8.
    pub addrs: Vec<Ipv4Addr>,
}

/// The offset after the name at `at` (compression pointers are not followed, only stepped
/// over). At most 128 labels.
fn skip_name(m: &[u8], mut at: usize) -> Option<usize> {
    for _ in 0..128 {
        let l = *m.get(at)? as usize;
        match l & 0xC0 {
            0x00 if l == 0 => return Some(at + 1),
            0x00 => {
                at = at.checked_add(1 + l)?;
                if at > m.len() {
                    return None;
                }
            }
            0xC0 => {
                m.get(at + 1)?;
                return Some(at + 2);
            }
            _ => return None,
        }
    }
    None
}

/// An uncompressed name at `at`, lower-cased, labels joined with dots (at most 255 bytes).
fn plain_name(m: &[u8], mut at: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for _ in 0..64 {
        let l = *m.get(at)? as usize;
        if l == 0 {
            return Some(out);
        }
        if l > 63 {
            return None;
        }
        let s = m.get(at + 1..at + 1 + l)?;
        if !out.is_empty() {
            out.push(b'.');
        }
        out.extend(s.iter().map(|c| c.to_ascii_lowercase()));
        if out.len() > 255 {
            return None;
        }
        at += 1 + l;
    }
    None
}

/// Parses a response (QR set): at most 8 questions skipped and 16 answers read. `netbios`
/// reads NB records (flags + address, six bytes each) instead of A records.
pub fn dns_reply(m: &[u8], netbios: bool) -> Option<DnsReply> {
    let (id, flags) = (be16(m, 0)?, be16(m, 2)?);
    if flags & 0x8000 == 0 {
        return None;
    }
    let (qd, an) = (be16(m, 4)?, be16(m, 6)?);
    let mut r = DnsReply {
        id,
        rcode: (flags & 0x0F) as u8,
        question: None,
        answers: 0,
        addrs: Vec::new(),
    };
    if qd > 8 {
        return Some(r);
    }
    let mut i = 12usize;
    for k in 0..qd {
        if k == 0 {
            r.question = plain_name(m, i);
        }
        match skip_name(m, i).and_then(|n| n.checked_add(4)) {
            Some(n) if n <= m.len() => i = n,
            _ => return Some(r),
        }
    }
    for _ in 0..an.min(16) {
        let Some(n) = skip_name(m, i) else { break };
        let (Some(ty), Some(class), Some(rdlen)) = (be16(m, n), be16(m, n + 2), be16(m, n + 8))
        else {
            break;
        };
        let Some(rd) = m.get(n + 10..n + 10 + rdlen as usize) else {
            break;
        };
        r.answers += 1;
        if netbios && ty == 0x20 {
            for c in rd.chunks_exact(6) {
                if r.addrs.len() < 8 {
                    r.addrs.extend(ip_at(c, 2));
                }
            }
        } else if !netbios && ty == 1 && class & 0x7FFF == 1 && r.addrs.len() < 8 {
            r.addrs.extend(ip_at(rd, 0).filter(|_| rd.len() == 4));
        }
        i = n + 10 + rdlen as usize;
    }
    Some(r)
}

// -------------------------------------------------------------------------- the probe

/// An address that can belong to one host: not 0.0.0.0/8, loopback, multicast, class E or
/// broadcast.
fn unicast(ip: Ipv4Addr) -> bool {
    let a = ip.octets()[0];
    !(a == 0 || ip.is_loopback() || ip.is_multicast() || a >= 240)
}

/// A contiguous netmask between /8 and /30 (PoisonTap-style /1 masks and junk are not).
fn sane_mask(m: Ipv4Addr) -> bool {
    let b = u32::from(m);
    let ones = b.leading_ones();
    ones + b.trailing_zeros() == 32 && (8..=30).contains(&ones)
}

/// What DHCP gave us.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Lease {
    /// The device: the MAC that sent the offer and its address (server, router or source).
    device: Host,
    ours: Ipv4Addr,
    mask: Option<Ipv4Addr>,
    /// Where the DNS query goes: its DNS server if that is on the link, else the device.
    dns: Ipv4Addr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// DISCOVERs out, waiting for an offer.
    Offer,
    /// REQUEST out, waiting for the ACK until then.
    Ack(Duration),
    /// LLMNR and NBT-NS out, waiting for answers until then.
    Names(Duration),
    Dns(Duration),
    Tcp(Duration),
    /// Only answering ARP and watching for scans until `WINDOW`.
    Watch,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PortState {
    Waiting,
    Open,
    Closed,
}

#[derive(Clone, Copy, Debug)]
struct PortProbe {
    port: u16,
    sport: u16,
    seq: u32,
    state: PortState,
    rst_sent: bool,
}

/// The probe of one network function: fed every frame the device sends (`on_frame`) and the
/// time (`tick`); hands out frames to send and result lines (`take`).
pub struct Prober {
    rng: Rng,
    mac: Mac,
    /// The nonexistent name asked over LLMNR and NBT-NS, and the one asked over DNS.
    name: String,
    dns_name: String,
    xid: u32,
    start: Option<Duration>,
    phase: Phase,
    discovers: usize,
    lease: Option<Lease>,
    /// Some(true) ACK, Some(false) NAK.
    acked: Option<bool>,
    /// The first unicast IPv4 address the device was seen using, offer or not.
    seen: Option<Host>,
    ours: Option<Ipv4Addr>,
    llmnr: Option<(u16, u16)>,
    llmnr_done: bool,
    nbns: Option<u16>,
    nbns_done: bool,
    dns: Option<(u16, u16, Ipv4Addr)>,
    dns_done: bool,
    ports: Vec<PortProbe>,
    ports_reported: bool,
    syn_to_us: Vec<u16>,
    swept: HashSet<Ipv4Addr>,
    sent: u32,
    arp_replies: u32,
    failures: u32,
    out: Vec<OutFrame>,
    lines: Vec<(&'static str, String)>,
}

impl Prober {
    pub fn new(seed: u64) -> Prober {
        let mut rng = Rng(seed);
        let mut mac = [0u8; 6];
        for b in mac.iter_mut() {
            *b = rng.next() as u8;
        }
        mac[0] = (mac[0] & 0xFC) | 0x02; // unicast, locally administered
        let name = rng.letters(12);
        let dns_name = format!("{}.com", rng.letters(16));
        let xid = rng.next() as u32;
        Prober {
            rng,
            mac,
            name,
            dns_name,
            xid,
            start: None,
            phase: Phase::Offer,
            discovers: 0,
            lease: None,
            acked: None,
            seen: None,
            ours: None,
            llmnr: None,
            llmnr_done: false,
            nbns: None,
            nbns_done: false,
            dns: None,
            dns_done: false,
            ports: Vec::new(),
            ports_reported: false,
            syn_to_us: Vec::new(),
            swept: HashSet::new(),
            sent: 0,
            arp_replies: 0,
            failures: 0,
            out: Vec::new(),
            lines: Vec::new(),
        }
    }

    /// Our MAC address.
    pub fn mac(&self) -> Mac {
        self.mac
    }

    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// Frames to send and result lines `(what, text)` since the last call.
    pub fn take(&mut self) -> (Vec<OutFrame>, Vec<(&'static str, String)>) {
        (
            std::mem::take(&mut self.out),
            std::mem::take(&mut self.lines),
        )
    }

    /// A frame could not be written; after a few, the probe gives up.
    pub fn write_failed(&mut self) {
        self.failures += 1;
        if self.failures >= WRITE_FAILURES {
            self.out.clear();
            self.finish(Some("the device does not take frames"));
        }
    }

    /// Queues a frame unless the budget is spent or the probe is over.
    fn send(&mut self, f: Vec<u8>) -> bool {
        if self.sent >= MAX_FRAMES || self.phase == Phase::Done {
            return false;
        }
        self.sent += 1;
        self.out.push(OutFrame(f));
        true
    }

    fn me(&self) -> Option<Host> {
        Some(Host {
            mac: self.mac,
            ip: self.ours?,
        })
    }

    /// Moves the probe on: sends what is due, ends waits that are over.
    pub fn tick(&mut self, now: Duration) {
        if self.phase == Phase::Done {
            return;
        }
        let start = *self.start.get_or_insert(now);
        let t = now.saturating_sub(start);
        if t >= WINDOW {
            self.finish(None);
            return;
        }
        for _ in 0..8 {
            let before = self.phase;
            match self.phase {
                Phase::Offer => {
                    if let Some(l) = self.lease {
                        self.ours = Some(l.ours);
                        if self.acked.is_some() {
                            self.start_names(now);
                        } else {
                            let r = DhcpKind::Request {
                                addr: l.ours,
                                server: l.device.ip,
                            };
                            self.send(dhcp_message(self.mac, self.xid, r));
                            self.phase = Phase::Ack(now + ACK_WAIT);
                        }
                    } else if self.discovers < DISCOVER_AT.len() && t >= DISCOVER_AT[self.discovers]
                    {
                        self.discovers += 1;
                        self.send(dhcp_message(self.mac, self.xid, DhcpKind::Discover));
                    } else if t >= OFFER_WAIT {
                        self.start_names(now);
                    }
                }
                Phase::Ack(until) => {
                    if self.acked.is_some() || now >= until {
                        self.start_names(now);
                    }
                }
                Phase::Names(until) => {
                    if now >= until || (self.llmnr_done && self.nbns_done) {
                        self.start_dns(now);
                    }
                }
                Phase::Dns(until) => {
                    if now >= until || self.dns_done {
                        self.start_tcp(now);
                    }
                }
                Phase::Tcp(until) => {
                    let all = self.ports.iter().all(|p| p.state != PortState::Waiting);
                    if now >= until || all {
                        self.report_ports();
                        self.phase = Phase::Watch;
                    }
                }
                Phase::Watch | Phase::Done => {}
            }
            if self.phase == before {
                break;
            }
        }
    }

    fn start_names(&mut self, now: Duration) {
        let ours = match self.ours {
            Some(ip) => ip,
            None => {
                // No offer: a link-local address, as Windows would take.
                let ip = Ipv4Addr::new(
                    169,
                    254,
                    1 + self.rng.below(254) as u8,
                    1 + self.rng.below(254) as u8,
                );
                self.ours = Some(ip);
                ip
            }
        };
        let me = Host {
            mac: self.mac,
            ip: ours,
        };
        let (id, sport) = (self.rng.next() as u16, self.rng.port());
        self.llmnr = Some((id, sport));
        let f = llmnr_query(me, sport, id, &self.name);
        self.send(f);
        let id = self.rng.next() as u16;
        self.nbns = Some(id);
        let f = nbns_query(me, self.broadcast(), id, &self.name);
        self.send(f);
        self.phase = Phase::Names(now + WAIT);
    }

    /// The subnet broadcast address for NBT-NS (the limited broadcast when the mask is odd).
    fn broadcast(&self) -> Ipv4Addr {
        let Some(ours) = self.ours else {
            return Ipv4Addr::BROADCAST;
        };
        let Some(l) = self.lease else {
            return Ipv4Addr::new(169, 254, 255, 255);
        };
        match l.mask {
            Some(m) => Ipv4Addr::from(u32::from(ours) | !u32::from(m)),
            None => Ipv4Addr::BROADCAST,
        }
    }

    fn start_dns(&mut self, now: Duration) {
        let (Some(l), Some(me)) = (self.lease, self.me()) else {
            self.phase = Phase::Watch; // nothing that needs its address
            return;
        };
        let server = Host {
            mac: l.device.mac,
            ip: l.dns,
        };
        let (id, sport) = (self.rng.next() as u16, self.rng.port());
        self.dns = Some((id, sport, l.dns));
        let f = dns_query(me, server, sport, id, &self.dns_name);
        self.send(f);
        self.phase = Phase::Dns(now + WAIT);
    }

    fn start_tcp(&mut self, now: Duration) {
        let (Some(l), Some(me)) = (self.lease, self.me()) else {
            self.phase = Phase::Watch;
            return;
        };
        let base = self.rng.port() & !0x0F;
        for (k, (port, _)) in TCP_PORTS.iter().enumerate() {
            let p = PortProbe {
                port: *port,
                sport: base + k as u16,
                seq: self.rng.next() as u32,
                state: PortState::Waiting,
                rst_sent: false,
            };
            let f = tcp_frame(me, l.device, p.sport, p.port, p.seq, SYN);
            if self.send(f) {
                self.ports.push(p);
            }
        }
        self.phase = Phase::Tcp(now + WAIT);
    }

    fn report_ports(&mut self) {
        if self.ports_reported || self.ports.is_empty() {
            return;
        }
        self.ports_reported = true;
        let open: Vec<String> = TCP_PORTS
            .iter()
            .filter(|(port, _)| {
                self.ports
                    .iter()
                    .any(|p| p.port == *port && p.state == PortState::Open)
            })
            .map(|(port, label)| format!("{port} ({label})"))
            .collect();
        if !open.is_empty() {
            self.lines.push(("open-ports", open.join(", ")));
        }
    }

    /// Ends the probe (`why`: why it ends early) with what is left to say: open ports not
    /// reported yet, a scan, and the `done` line. Nothing is sent after this.
    pub fn finish(&mut self, why: Option<&str>) {
        if self.phase == Phase::Done {
            return;
        }
        self.report_ports();
        if let Some(s) = self.scan_text() {
            self.lines.push(("scan", s));
        }
        let done = self.done_text(why);
        self.lines.push(("done", done));
        self.phase = Phase::Done;
    }

    /// One frame the device sent.
    pub fn on_frame(&mut self, f: &[u8], now: Duration) {
        if self.phase == Phase::Done {
            return;
        }
        match parse(f) {
            Some(Seen::Arp { op, sender, target }) => self.arp(op, sender, target),
            Some(Seen::Udp {
                from,
                sport,
                dport,
                data,
                ..
            }) => self.udp(from, sport, dport, data),
            Some(Seen::Tcp {
                from,
                to,
                sport,
                dport,
                ack,
                flags,
                ..
            }) => self.tcp(from, to, (sport, dport), ack, flags),
            Some(Seen::Ip { from, .. }) => self.note(from),
            None => {}
        }
        self.tick(now);
    }

    fn note(&mut self, from: Host) {
        if self.seen.is_none() && unicast(from.ip) && Some(from.ip) != self.ours {
            self.seen = Some(from);
        }
    }

    fn arp(&mut self, op: u16, sender: Host, target: Host) {
        if sender.mac == self.mac {
            return; // our own frame coming back
        }
        self.note(sender);
        if op != 1 {
            return;
        }
        if !sender.ip.is_unspecified() && sender.ip != target.ip && self.swept.len() < MAX_SWEEP {
            self.swept.insert(target.ip);
        }
        let unicast_mac = sender.mac[0] & 1 == 0 && sender.mac != [0; 6];
        if Some(target.ip) == self.ours && unicast_mac && self.arp_replies < MAX_ARP_REPLIES {
            let me = Host {
                mac: self.mac,
                ip: target.ip,
            };
            if self.send(arp_reply(me, sender)) {
                self.arp_replies += 1;
            }
        }
    }

    fn udp(&mut self, from: Host, sport: u16, dport: u16, data: &[u8]) {
        if from.mac == self.mac {
            return;
        }
        self.note(from);
        match sport {
            67 if dport == 68 => self.dhcp(from, data),
            5355 => {
                let Some((id, port)) = self.llmnr else { return };
                if self.llmnr_done || dport != port {
                    return;
                }
                let Some(r) = dns_reply(data, false) else {
                    return;
                };
                if r.id == id && named(&r, self.name.as_bytes()) && r.rcode == 0 && r.answers > 0 {
                    self.llmnr_done = true;
                    let text = format!(
                        "{} ({}) answered LLMNR for the nonexistent name \"{}\" with {}",
                        from.ip,
                        fmt_mac(from.mac),
                        self.name,
                        addrs_text(&r.addrs)
                    );
                    self.lines.push(("llmnr-answer", text));
                }
            }
            137 => {
                let Some(id) = self.nbns else { return };
                if self.nbns_done || dport != 137 {
                    return;
                }
                let Some(r) = dns_reply(data, true) else {
                    return;
                };
                let label = nb_label(&self.name, 0x20);
                let encoded = label.get(1..33).unwrap_or(&[]);
                if r.id == id && named(&r, encoded) && r.rcode == 0 && r.answers > 0 {
                    self.nbns_done = true;
                    let text = format!(
                        "{} ({}) answered NBT-NS for the nonexistent name \"{}\" with {}",
                        from.ip,
                        fmt_mac(from.mac),
                        self.name.to_ascii_uppercase(),
                        addrs_text(&r.addrs)
                    );
                    self.lines.push(("nbns-answer", text));
                }
            }
            53 => {
                let Some((id, port, _)) = self.dns else {
                    return;
                };
                if self.dns_done || dport != port {
                    return;
                }
                let Some(r) = dns_reply(data, false) else {
                    return;
                };
                if r.id != id || !named(&r, self.dns_name.as_bytes()) {
                    return;
                }
                self.dns_done = true;
                if let (0, Some(a)) = (r.rcode, r.addrs.first()) {
                    let text = format!("{} resolved to {a} by {}", self.dns_name, from.ip);
                    self.lines.push(("wildcard-dns", text));
                }
            }
            _ => {}
        }
    }

    fn dhcp(&mut self, from: Host, data: &[u8]) {
        let Some(r) = dhcp_reply(data) else { return };
        if r.xid != self.xid {
            return;
        }
        match r.kind {
            2 | 5 if self.lease.is_none() && self.phase == Phase::Offer => {
                if let Some(l) = lease_from(from, &r) {
                    self.lease = Some(l);
                    if r.kind == 5 {
                        self.acked = Some(true);
                    }
                }
            }
            5 if self.lease.is_some() && self.acked.is_none() => self.acked = Some(true),
            6 if self.lease.is_some() && self.acked.is_none() => self.acked = Some(false),
            _ => {}
        }
    }

    fn tcp(&mut self, from: Host, to: Ipv4Addr, (sport, dport): (u16, u16), ack: u32, flags: u8) {
        if from.mac == self.mac {
            return;
        }
        self.note(from);
        let Some(me) = self.me().filter(|m| m.ip == to) else {
            return;
        };
        if flags & (SYN | ACK) == SYN {
            // It opens a connection to us: a scan for Windows services?
            if !self.syn_to_us.contains(&dport) && self.syn_to_us.len() < MAX_SYN_PORTS {
                self.syn_to_us.push(dport);
            }
            return;
        }
        if self.lease.map(|l| l.device.ip) != Some(from.ip) {
            return;
        }
        let Some(p) = self
            .ports
            .iter_mut()
            .find(|p| p.port == sport && p.sport == dport && ack == p.seq.wrapping_add(1))
        else {
            return;
        };
        if flags & (SYN | ACK) == SYN | ACK {
            p.state = PortState::Open;
            if !p.rst_sent {
                p.rst_sent = true;
                let (sp, dp) = (p.sport, p.port);
                self.send(tcp_frame(me, from, sp, dp, ack, RST));
            }
        } else if flags & RST != 0 && p.state == PortState::Waiting {
            p.state = PortState::Closed;
        }
    }

    fn scan_text(&self) -> Option<String> {
        let mut parts = Vec::new();
        let hits: Vec<String> = SCAN_PORTS
            .iter()
            .filter(|(p, _)| self.syn_to_us.contains(p))
            .map(|(p, l)| format!("{p} ({l})"))
            .collect();
        if let (false, Some(ours)) = (hits.is_empty(), self.ours) {
            let mut s = format!("SYN to our address {ours} on {}", hits.join(", "));
            let others = self.syn_to_us.len() - hits.len();
            if others > 0 {
                s.push_str(&format!(" and {others} other port(s)"));
            }
            parts.push(s);
        }
        if self.swept.len() > SWEEP {
            let lo = self.swept.iter().min().copied();
            let hi = self.swept.iter().max().copied();
            let n = self.swept.len();
            let n = if n >= MAX_SWEEP {
                format!("at least {n}")
            } else {
                n.to_string()
            };
            if let (Some(lo), Some(hi)) = (lo, hi) {
                parts.push(format!("ARP sweep of {n} addresses ({lo} to {hi})"));
            }
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }

    fn done_text(&self, why: Option<&str>) -> String {
        let mut did: Vec<String> = Vec::new();
        if self.discovers > 0 {
            did.push(match (self.lease, self.acked) {
                (Some(l), Some(true)) => format!(
                    "DHCP: {} offered {} and acknowledged it",
                    l.device.ip, l.ours
                ),
                (Some(l), Some(false)) => format!(
                    "DHCP: {} offered {} then refused it (NAK)",
                    l.device.ip, l.ours
                ),
                (Some(l), None) => format!("DHCP: {} offered {} (no ACK)", l.device.ip, l.ours),
                (None, _) => match self.seen {
                    Some(s) => format!("DHCP: no offer (it uses {}, {})", s.ip, fmt_mac(s.mac)),
                    None => "DHCP: no offer".into(),
                },
            });
        }
        if self.llmnr.is_some() {
            did.push(format!("LLMNR and NBT-NS for \"{}\"", self.name));
        }
        if let Some((_, _, server)) = self.dns {
            did.push(format!("DNS for {} to {server}", self.dns_name));
        }
        if let (false, Some(l)) = (self.ports.is_empty(), self.lease) {
            let list: Vec<String> = self.ports.iter().map(|p| p.port.to_string()).collect();
            did.push(format!("TCP SYN to {} on {}", l.device.ip, list.join(", ")));
        }
        if self.lease.is_none() && self.llmnr.is_some() {
            did.push("DNS and port probes skipped (no address from it)".into());
        }
        let probed = if did.is_empty() {
            "nothing probed".to_string()
        } else {
            did.join("; ")
        };
        let who = match self.ours {
            Some(ip) => format!("as {ip} ({})", fmt_mac(self.mac)),
            None => format!("as {}", fmt_mac(self.mac)),
        };
        let mut t = format!("{probed}; {who}, {} frame(s) sent", self.sent);
        if self.arp_replies > 0 {
            t.push_str(&format!(
                ", {} ARP request(s) for our address answered",
                self.arp_replies
            ));
        }
        if let Some(w) = why {
            t.push_str(&format!(" (ended early: {w})"));
        }
        t
    }
}

/// The question names `ours` (case-insensitively), or there is no readable question.
fn named(r: &DnsReply, ours: &[u8]) -> bool {
    r.question
        .as_deref()
        .is_none_or(|q| q.eq_ignore_ascii_case(ours))
}

fn addrs_text(a: &[Ipv4Addr]) -> String {
    if a.is_empty() {
        "no IPv4 address".into()
    } else {
        a.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The lease in an offer (or a direct ACK) sent by `from`, if it hands out a usable address.
fn lease_from(from: Host, r: &DhcpReply) -> Option<Lease> {
    if from.mac[0] & 1 != 0 || !unicast(r.yiaddr) {
        return None;
    }
    let device = [r.server, r.router, Some(from.ip)]
        .into_iter()
        .flatten()
        .find(|ip| unicast(*ip) && *ip != r.yiaddr)?;
    let mask = r.mask.filter(|m| sane_mask(*m));
    let net = u32::from(mask.unwrap_or(Ipv4Addr::new(255, 255, 255, 0)));
    let on_link = |a: Ipv4Addr| u32::from(a) & net == u32::from(r.yiaddr) & net;
    // An off-link DNS server would be reached through the device: ask the device instead.
    let dns = r
        .dns
        .filter(|d| unicast(*d) && *d != r.yiaddr && on_link(*d))
        .unwrap_or(device);
    Some(Lease {
        device: Host {
            mac: from.mac,
            ip: device,
        },
        ours: r.yiaddr,
        mask,
        dns,
    })
}

// --------------------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    const DEV_MAC: Mac = [0x00, 0x13, 0x37, 0xA5, 0x00, 0x01];
    const DEV_IP: Ipv4Addr = Ipv4Addr::new(172, 16, 64, 1);
    const OFFERED: Ipv4Addr = Ipv4Addr::new(172, 16, 64, 10);
    const DEV: Host = Host {
        mac: DEV_MAC,
        ip: DEV_IP,
    };

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// A frame from the device: UDP over IPv4.
    fn dev_udp(to_mac: Mac, to: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let u = udp(DEV_IP, to, sport, dport, payload);
        ethernet(to_mac, DEV_MAC, ETH_IP, &ipv4(DEV_IP, to, 17, 64, 7, &u))
    }

    fn dev_tcp(to: Host, sport: u16, dport: u16, ack: u32, flags: u8) -> Vec<u8> {
        let mut t = tcp(DEV_IP, to.ip, sport, dport, 0x5555_0000, flags);
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        let c = {
            t[16] = 0;
            t[17] = 0;
            l4_checksum(DEV_IP, to.ip, 6, &t)
        };
        t[16..18].copy_from_slice(&c.to_be_bytes());
        ethernet(to.mac, DEV_MAC, ETH_IP, &ipv4(DEV_IP, to.ip, 6, 64, 9, &t))
    }

    fn arp_request(sender: Host, target: Ipv4Addr) -> Vec<u8> {
        let mut a = vec![0, 1, 8, 0, 6, 4, 0, 1];
        a.extend_from_slice(&sender.mac);
        a.extend_from_slice(&sender.ip.octets());
        a.extend_from_slice(&[0; 6]);
        a.extend_from_slice(&target.octets());
        ethernet(BROADCAST, sender.mac, ETH_ARP, &a)
    }

    fn dhcp_bytes(kind: u8, xid: u32, yiaddr: Ipv4Addr, opts: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 236];
        b[0] = 2;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&xid.to_be_bytes());
        b[16..20].copy_from_slice(&yiaddr.octets());
        b.extend_from_slice(&[0x63, 0x82, 0x53, 0x63, 53, 1, kind]);
        b.extend_from_slice(opts);
        b.push(255);
        b
    }

    fn offer_opts() -> Vec<u8> {
        let mut o = vec![54, 4, 172, 16, 64, 1, 1, 4, 255, 255, 255, 0];
        o.extend_from_slice(&[3, 4, 172, 16, 64, 1, 6, 4, 172, 16, 64, 1]);
        o.extend_from_slice(&[51, 4, 0, 0, 0x0e, 0x10]);
        o
    }

    /// A response to `id` with the question `q` (labels) and A/NB records.
    fn response(id: u16, rcode: u8, q: &[u8], qtype: u16, answers: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut m = id.to_be_bytes().to_vec();
        m.extend_from_slice(&[0x84, rcode]);
        m.extend_from_slice(&[0, if q.is_empty() { 0 } else { 1 }]);
        m.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 0]);
        if !q.is_empty() {
            m.extend_from_slice(q);
            m.extend_from_slice(&qtype.to_be_bytes());
            m.extend_from_slice(&[0, 1]);
        }
        for (ty, rd) in answers {
            if q.is_empty() {
                m.extend_from_slice(&nb_label("x", 0x20));
            } else {
                m.extend_from_slice(&[0xC0, 0x0C]);
            }
            m.extend_from_slice(&ty.to_be_bytes());
            m.extend_from_slice(&[0, 1, 0, 0, 0, 30]);
            m.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            m.extend_from_slice(rd);
        }
        m
    }

    /// IPv4 header and UDP/TCP checksums of a frame we built verify; returns the parse.
    fn verified(f: &[u8]) -> Seen<'_> {
        assert!(f.len() >= 60, "runt {}", f.len());
        let s = parse(f).expect("parses");
        if be16(f, 12) == Some(ETH_IP) {
            let ip = &f[14..];
            assert_eq!(checksum(&ip[..20]), 0, "IPv4 header checksum");
            let total = be16(ip, 2).unwrap() as usize;
            let (src, dst) = (ip_at(ip, 12).unwrap(), ip_at(ip, 16).unwrap());
            let seg = &ip[20..total];
            assert_eq!(l4_checksum(src, dst, ip[9], seg), 0, "L4 checksum");
        }
        s
    }

    // ---- checksums

    #[test]
    fn checksum_vectors() {
        // RFC 1071 section 3 and the well-known IPv4 header example.
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            0x220d
        );
        let mut h = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(checksum(&h), 0xb861);
        h[10] = 0xb8;
        h[11] = 0x61;
        assert_eq!(checksum(&h), 0);
        assert_eq!(checksum(&[0xAB]), !0xAB00);
        assert_eq!(checksum(&[]), 0xFFFF);
        // UDP: 192.168.7.2:50000 -> 192.168.7.1:53, example.com A (computed independently).
        let q = question(0x1234, 0x0100, &qname("example.com"), 1);
        let u = udp(
            Ipv4Addr::new(192, 168, 7, 2),
            Ipv4Addr::new(192, 168, 7, 1),
            50000,
            53,
            &q,
        );
        assert_eq!(be16(&u, 6), Some(0xcb28));
        assert_eq!(be16(&u, 4), Some(8 + q.len() as u16));
        // TCP SYN 10.0.0.2:49152 -> 10.0.0.1:22, seq 0x01020304, MSS 1460, and its IP header.
        let me = Host {
            mac: [2, 0, 0, 0, 0, 1],
            ip: Ipv4Addr::new(10, 0, 0, 2),
        };
        let to = Host {
            mac: [2, 0, 0, 0, 0, 2],
            ip: Ipv4Addr::new(10, 0, 0, 1),
        };
        let f = tcp_frame(me, to, 49152, 22, 0x0102_0304, SYN);
        assert_eq!(f.len(), 60, "14 + 20 + 24 bytes, padded to the minimum");
        assert_eq!(be16(&f, 14 + 2), Some(44));
        assert_eq!(be16(&f, 14 + 10), Some(0xe5c7));
        assert_eq!(be16(&f, 34 + 16), Some(0xc516));
        assert_eq!(&f[34 + 12..34 + 14], &[0x60, SYN]);
        assert_eq!(&f[34 + 20..34 + 24], &[2, 4, 0x05, 0xB4]);
        verified(&f);
    }

    // ---- frames we build

    #[test]
    fn arp_reply_bytes() {
        let me = Host {
            mac: [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE],
            ip: OFFERED,
        };
        let f = arp_reply(me, DEV);
        let mut want = DEV_MAC.to_vec();
        want.extend_from_slice(&me.mac);
        want.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 2]);
        want.extend_from_slice(&me.mac);
        want.extend_from_slice(&[172, 16, 64, 10]);
        want.extend_from_slice(&DEV_MAC);
        want.extend_from_slice(&[172, 16, 64, 1]);
        want.resize(60, 0);
        assert_eq!(f, want);
        assert_eq!(
            parse(&f),
            Some(Seen::Arp {
                op: 2,
                sender: me,
                target: DEV
            })
        );
    }

    #[test]
    fn llmnr_query_and_a_crafted_answer() {
        let me = Host {
            mac: [0x02, 1, 2, 3, 4, 5],
            ip: OFFERED,
        };
        let f = llmnr_query(me, 50123, 0xBEEF, "qwertzuiopas");
        assert_eq!(&f[..6], &LLMNR_MAC);
        assert_eq!(f[14 + 8], 1, "TTL 1");
        let Seen::Udp {
            to,
            sport,
            dport,
            data,
            ..
        } = verified(&f)
        else {
            panic!("not UDP");
        };
        assert_eq!((to, sport, dport), (LLMNR_IP, 50123, 5355));
        let mut want = vec![0xBE, 0xEF, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 12];
        want.extend_from_slice(b"qwertzuiopas\0\0\x01\0\x01");
        assert_eq!(data, &want[..]);
        // Responder-style answer: the question echoed, an A record by pointer.
        let ans = response(
            0xBEEF,
            0,
            &qname("QwertzuiopaS"),
            1,
            &[(1, vec![172, 16, 64, 1])],
        );
        let r = dns_reply(&ans, false).unwrap();
        assert_eq!(r.id, 0xBEEF);
        assert_eq!(r.question.as_deref(), Some(&b"qwertzuiopas"[..]));
        assert!(named(&r, b"qwertzuiopas"));
        assert_eq!((r.rcode, r.answers), (0, 1));
        assert_eq!(r.addrs, vec![DEV_IP]);
        // A query is not a response.
        assert_eq!(dns_reply(data, false), None);
    }

    #[test]
    fn nbns_query_bytes() {
        let me = Host {
            mac: [0x02, 1, 2, 3, 4, 5],
            ip: OFFERED,
        };
        let bc = Ipv4Addr::new(172, 16, 64, 255);
        let f = nbns_query(me, bc, 0x1234, "abcdefghijkl");
        assert_eq!(&f[..6], &BROADCAST);
        let Seen::Udp {
            to,
            sport,
            dport,
            data,
            ..
        } = verified(&f)
        else {
            panic!("not UDP");
        };
        assert_eq!((to, sport, dport), (bc, 137, 137));
        assert_eq!(
            &data[..12],
            &[0x12, 0x34, 0x01, 0x10, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        // "ABCDEFGHIJKL" + 3 spaces + 0x20: 'A' = 0x41 -> "EB", ' ' -> "CA".
        assert_eq!(&data[12..15], &[32, b'E', b'B']);
        assert_eq!(&data[12 + 1 + 24..12 + 33], b"CACACACA");
        assert_eq!(&data[12 + 33..], &[0, 0, 0x20, 0, 1]);
        // A positive answer (no question section, one NB record) and a negative one.
        let ok = response(0x1234, 0, &[], 0x20, &[(0x20, vec![0, 0, 172, 16, 64, 1])]);
        let r = dns_reply(&ok, true).unwrap();
        assert_eq!((r.question.clone(), r.answers), (None, 1));
        assert_eq!(r.addrs, vec![DEV_IP]);
        let neg = response(0x1234, 3, &[], 0x20, &[]);
        assert_eq!(dns_reply(&neg, true).unwrap().answers, 0);
    }

    #[test]
    fn dns_query_and_answers_with_and_without_an_address() {
        let me = Host {
            mac: [0x02, 1, 2, 3, 4, 5],
            ip: OFFERED,
        };
        let f = dns_query(me, DEV, 61000, 0x4242, "abcdefghijklmnop.com");
        assert_eq!(&f[..6], &DEV_MAC);
        let Seen::Udp {
            to, dport, data, ..
        } = verified(&f)
        else {
            panic!("not UDP");
        };
        assert_eq!((to, dport), (DEV_IP, 53));
        assert_eq!(&data[2..4], &[0x01, 0x00], "recursion desired");
        assert_eq!(&data[12..31], b"\x10abcdefghijklmnop\x03c");
        let q = qname("abcdefghijklmnop.com");
        // With an address (plus a CNAME before it, and an AAAA that is not counted).
        let with = response(
            0x4242,
            0,
            &q,
            1,
            &[
                (5, vec![0xC0, 0x0C]),
                (28, vec![0; 16]),
                (1, vec![1, 0, 0, 1]),
            ],
        );
        let r = dns_reply(&with, false).unwrap();
        assert_eq!((r.rcode, r.answers), (0, 3));
        assert_eq!(r.addrs, vec![Ipv4Addr::new(1, 0, 0, 1)]);
        // NXDOMAIN, and a NOERROR answer with no records.
        let nx = dns_reply(&response(0x4242, 3, &q, 1, &[]), false).unwrap();
        assert_eq!((nx.rcode, nx.answers, nx.addrs.len()), (3, 0, 0));
        let empty = dns_reply(&response(0x4242, 0, &q, 1, &[]), false).unwrap();
        assert!(empty.addrs.is_empty());
        // An A record whose data is not 4 bytes, and records past the end of the message.
        let odd = dns_reply(&response(0x4242, 0, &q, 1, &[(1, vec![1, 2, 3])]), false).unwrap();
        assert!(odd.addrs.is_empty());
        let mut cut = with.clone();
        cut.truncate(cut.len() - 2);
        let r = dns_reply(&cut, false).unwrap();
        assert_eq!(r.answers, 2);
        assert!(r.addrs.is_empty());
    }

    #[test]
    fn tcp_syn_and_syn_ack() {
        let me = Host {
            mac: [0x02, 1, 2, 3, 4, 5],
            ip: OFFERED,
        };
        let f = tcp_frame(me, DEV, 50000, 1471, 0xDEAD_BEEF, SYN);
        let s = verified(&f);
        assert_eq!(
            s,
            Seen::Tcp {
                from: me,
                to: DEV_IP,
                sport: 50000,
                dport: 1471,
                seq: 0xDEAD_BEEF,
                ack: 0,
                flags: SYN
            }
        );
        let sa = dev_tcp(me, 1471, 50000, 0xDEAD_BEF0, SYN | ACK);
        assert_eq!(
            verified(&sa),
            Seen::Tcp {
                from: DEV,
                to: OFFERED,
                sport: 1471,
                dport: 50000,
                seq: 0x5555_0000,
                ack: 0xDEAD_BEF0,
                flags: SYN | ACK
            }
        );
        let rst = tcp_frame(me, DEV, 50000, 1471, 0xDEAD_BEF0, RST);
        assert_eq!(rst.len(), 60, "54 bytes padded to the minimum");
        verified(&rst);
    }

    #[test]
    fn dhcp_messages() {
        let mac = [0x02, 1, 2, 3, 4, 5];
        let d = dhcp_message(mac, 0xA1B2_C3D4, DhcpKind::Discover);
        let Seen::Udp {
            from,
            to,
            sport,
            dport,
            data,
        } = verified(&d)
        else {
            panic!("not UDP");
        };
        assert_eq!(from.ip, Ipv4Addr::UNSPECIFIED);
        assert_eq!((to, sport, dport), (Ipv4Addr::BROADCAST, 68, 67));
        assert_eq!(data.len(), 300);
        assert_eq!(&data[..3], &[1, 1, 6]);
        assert_eq!(be32(data, 4), Some(0xA1B2_C3D4));
        assert_eq!(&data[28..34], &mac);
        assert_eq!(&data[236..243], &[0x63, 0x82, 0x53, 0x63, 53, 1, 1]);
        let r = dhcp_message(
            mac,
            1,
            DhcpKind::Request {
                addr: OFFERED,
                server: DEV_IP,
            },
        );
        let Seen::Udp { data, .. } = verified(&r) else {
            panic!("not UDP");
        };
        assert_eq!(
            &data[240..255],
            &[53, 1, 3, 50, 4, 172, 16, 64, 10, 54, 4, 172, 16, 64, 1]
        );
        // The device's offer, read back.
        let o = dhcp_reply(&dhcp_bytes(2, 7, OFFERED, &offer_opts())).unwrap();
        assert_eq!(
            o,
            DhcpReply {
                kind: 2,
                xid: 7,
                yiaddr: OFFERED,
                server: Some(DEV_IP),
                mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                router: Some(DEV_IP),
                dns: Some(DEV_IP),
            }
        );
        assert_eq!(dhcp_reply(&data[..200]), None);
        // An option longer than the packet: what came before is kept.
        let cut = dhcp_bytes(2, 7, OFFERED, &[54, 4, 172, 16, 64, 1, 6, 200, 1]);
        assert_eq!(dhcp_reply(&cut).unwrap().dns, None);
    }

    #[test]
    fn leases_and_masks() {
        let r = dhcp_reply(&dhcp_bytes(2, 7, OFFERED, &offer_opts())).unwrap();
        let l = lease_from(DEV, &r).unwrap();
        assert_eq!((l.device, l.ours, l.dns), (DEV, OFFERED, DEV_IP));
        // An off-link DNS server is replaced by the device; a /1 mask is ignored.
        let mut o = vec![54, 4, 1, 0, 0, 1, 1, 4, 128, 0, 0, 0, 6, 4, 8, 8, 8, 8];
        o.extend_from_slice(&[3, 4, 1, 0, 0, 1]);
        let p = dhcp_reply(&dhcp_bytes(2, 7, Ipv4Addr::new(1, 0, 0, 10), &o)).unwrap();
        let from = Host {
            mac: DEV_MAC,
            ip: Ipv4Addr::new(1, 0, 0, 1),
        };
        let l = lease_from(from, &p).unwrap();
        assert_eq!((l.dns, l.mask), (Ipv4Addr::new(1, 0, 0, 1), None));
        // Nothing usable: a broadcast "address", or no address for the device.
        let bad = dhcp_reply(&dhcp_bytes(2, 7, Ipv4Addr::BROADCAST, &[])).unwrap();
        assert_eq!(lease_from(DEV, &bad), None);
        let anon = Host {
            mac: DEV_MAC,
            ip: Ipv4Addr::UNSPECIFIED,
        };
        let none = dhcp_reply(&dhcp_bytes(2, 7, OFFERED, &[])).unwrap();
        assert_eq!(lease_from(anon, &none), None);
        assert!(sane_mask(Ipv4Addr::new(255, 255, 255, 0)));
        assert!(!sane_mask(Ipv4Addr::new(128, 0, 0, 0)));
        assert!(!sane_mask(Ipv4Addr::new(255, 0, 255, 0)));
        assert!(!sane_mask(Ipv4Addr::new(255, 255, 255, 255)));
    }

    // ---- the whole probe against a simulated implant

    struct Run {
        p: Prober,
        sent: Vec<Vec<u8>>,
        lines: Vec<(&'static str, String)>,
    }

    impl Run {
        fn new(seed: u64) -> Run {
            Run {
                p: Prober::new(seed),
                sent: Vec::new(),
                lines: Vec::new(),
            }
        }
        fn pump(&mut self) -> Vec<Vec<u8>> {
            let (f, l) = self.p.take();
            let f: Vec<Vec<u8>> = f.into_iter().map(|f| f.0).collect();
            self.sent.extend(f.iter().cloned());
            self.lines.extend(l);
            f
        }
        fn tick(&mut self, t: u64) -> Vec<Vec<u8>> {
            self.p.tick(ms(t));
            self.pump()
        }
        fn frame(&mut self, f: &[u8], t: u64) -> Vec<Vec<u8>> {
            self.p.on_frame(f, ms(t));
            self.pump()
        }
        fn line(&self, what: &str) -> Option<&str> {
            self.lines
                .iter()
                .find(|(w, _)| *w == what)
                .map(|(_, t)| t.as_str())
        }
        fn me(&self) -> Host {
            self.p.me().unwrap()
        }
    }

    fn udp_of(f: &[u8]) -> (u16, u16, Vec<u8>) {
        match parse(f) {
            Some(Seen::Udp {
                sport, dport, data, ..
            }) => (sport, dport, data.to_vec()),
            s => panic!("not UDP: {s:?}"),
        }
    }

    #[test]
    fn full_probe_of_a_poisoning_scanning_implant() {
        let mut r = Run::new(42);
        let me_mac = r.p.mac();
        assert_eq!(me_mac[0] & 0x03, 0x02, "unicast, locally administered");
        // t=0: DISCOVER.
        let out = r.tick(0);
        assert_eq!(out.len(), 1);
        let (_, _, disc) = udp_of(&out[0]);
        let xid = be32(&disc, 4).unwrap();
        assert!(r.tick(500).is_empty());
        // The offer: a REQUEST follows at once.
        let offer = dhcp_bytes(2, xid, OFFERED, &offer_opts());
        let out = r.frame(
            &dev_udp(BROADCAST, Ipv4Addr::BROADCAST, 67, 68, &offer),
            600,
        );
        assert_eq!(out.len(), 1);
        let (_, _, req) = udp_of(&out[0]);
        assert_eq!(&req[240..243], &[53, 1, 3]);
        // The ACK: LLMNR and NBT-NS go out.
        let ack = dhcp_bytes(5, xid, OFFERED, &offer_opts());
        let out = r.frame(&dev_udp(BROADCAST, Ipv4Addr::BROADCAST, 67, 68, &ack), 700);
        assert_eq!(out.len(), 2);
        let me = r.me();
        assert_eq!(me.ip, OFFERED);
        let (lport, _, lq) = udp_of(&out[0]);
        let (_, _, nq) = udp_of(&out[1]);
        assert_eq!(
            &out[1][14 + 16..14 + 20],
            &[172, 16, 64, 255],
            "subnet broadcast"
        );
        let name = r.p.name.clone();
        // It asks who we are: we answer.
        let out = r.frame(&arp_request(DEV, OFFERED), 750);
        assert_eq!(out, vec![arp_reply(me, DEV)]);
        // Someone else's address: no answer.
        assert!(
            r.frame(&arp_request(DEV, Ipv4Addr::new(172, 16, 64, 99)), 760)
                .is_empty()
        );
        // Responder answers both.
        let la = response(
            be16(&lq, 0).unwrap(),
            0,
            &qname(&name),
            1,
            &[(1, vec![172, 16, 64, 1])],
        );
        r.frame(&dev_udp(me.mac, me.ip, 5355, lport, &la), 800);
        let na = response(
            be16(&nq, 0).unwrap(),
            0,
            &[],
            0x20,
            &[(0x20, vec![0, 0, 172, 16, 64, 1])],
        );
        // Both answered: the DNS query goes out at once, to its DNS server.
        let out = r.frame(&dev_udp(me.mac, me.ip, 137, 137, &na), 850);
        assert_eq!(
            r.line("llmnr-answer"),
            Some(
                format!(
                    "172.16.64.1 (00:13:37:a5:00:01) answered LLMNR for the nonexistent name \
                     \"{name}\" with 172.16.64.1"
                )
                .as_str()
            )
        );
        assert!(r.line("nbns-answer").unwrap().contains(&format!(
            "\"{}\" with 172.16.64.1",
            name.to_ascii_uppercase()
        )));
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0][..6], &DEV_MAC);
        let (dport_src, dst_port, dq) = udp_of(&out[0]);
        assert_eq!(dst_port, 53);
        let dns_name = r.p.dns_name.clone();
        let da = response(
            be16(&dq, 0).unwrap(),
            0,
            &qname(&dns_name),
            1,
            &[(1, vec![172, 16, 64, 1])],
        );
        // The answer arrives: the SYNs follow at once.
        let syns = r.frame(&dev_udp(me.mac, me.ip, 53, dport_src, &da), 1000);
        assert_eq!(
            r.line("wildcard-dns"),
            Some(format!("{dns_name} resolved to 172.16.64.1 by 172.16.64.1").as_str())
        );
        assert_eq!(syns.len(), 7);
        // 22 and 1471 open, the rest closed.
        let mut rsts = Vec::new();
        for s in &syns {
            let Some(Seen::Tcp {
                sport,
                dport,
                seq,
                flags,
                ..
            }) = parse(s)
            else {
                panic!("not TCP");
            };
            assert_eq!(flags, SYN);
            let open = dport == 22 || dport == 1471;
            let reply = if open { SYN | ACK } else { RST | ACK };
            let back = dev_tcp(me, dport, sport, seq.wrapping_add(1), reply);
            let out = r.frame(&back, 1100);
            if open {
                assert_eq!(out.len(), 1);
                rsts.push(out[0].clone());
                assert_eq!(
                    parse(&out[0]),
                    Some(Seen::Tcp {
                        from: me,
                        to: DEV_IP,
                        sport,
                        dport,
                        seq: seq.wrapping_add(1),
                        ack: 0,
                        flags: RST
                    })
                );
                // A retransmitted SYN-ACK gets no second RST.
                assert!(r.frame(&back, 1150).is_empty());
            } else {
                assert!(out.is_empty());
            }
        }
        assert_eq!(rsts.len(), 2);
        // Every port answered: the result is out.
        assert_eq!(
            r.line("open-ports"),
            Some("22 (SSH), 1471 (WiFi Pineapple UI)")
        );
        // It scans us: SYNs to SMB and RDP (and 80), and an ARP sweep.
        for port in [445u16, 3389, 80, 445] {
            r.frame(&dev_tcp(me, 40000, port, 0, SYN), 2000);
        }
        for k in 2..30u8 {
            r.frame(&arp_request(DEV, Ipv4Addr::new(172, 16, 64, k)), 2100);
        }
        assert!(r.line("scan").is_none(), "reported at the end");
        assert!(r.tick(14_000).is_empty());
        assert!(!r.p.is_done());
        r.tick(15_000);
        assert!(r.p.is_done());
        assert_eq!(
            r.line("scan"),
            Some(
                "SYN to our address 172.16.64.10 on 445 (SMB), 3389 (RDP) and 1 other port(s); \
                 ARP sweep of 29 addresses (172.16.64.2 to 172.16.64.99)"
            )
        );
        let done = r.line("done").unwrap();
        assert!(
            done.starts_with(
                "DHCP: 172.16.64.1 offered 172.16.64.10 and acknowledged it; LLMNR and NBT-NS"
            ),
            "{done}"
        );
        assert!(done.contains("TCP SYN to 172.16.64.1 on 22, 23, 80, 443, 445, 1471, 8080"));
        assert!(
            done.ends_with(&format!(
                "as 172.16.64.10 ({}), 16 frame(s) sent, 2 ARP request(s) for our address \
                 answered",
                fmt_mac(me_mac)
            )),
            "{done}"
        );
        assert_eq!(r.lines.last().unwrap().0, "done");
        // Nothing after the end, not even ARP replies.
        assert!(r.frame(&arp_request(DEV, OFFERED), 16_000).is_empty());
        r.p.finish(Some("stopped by you"));
        assert_eq!(r.pump().len(), 0);
        assert_eq!(r.lines.iter().filter(|(w, _)| *w == "done").count(), 1);
        // Every frame: ours, to the device, broadcast or the LLMNR group, checksums right.
        assert!(r.sent.len() as u32 <= MAX_FRAMES);
        for f in &r.sent {
            assert_eq!(&f[6..12], &me_mac);
            let dst: Mac = f[..6].try_into().unwrap();
            assert!(
                dst == DEV_MAC || dst == BROADCAST || dst == LLMNR_MAC,
                "{dst:?}"
            );
            verified(f);
        }
        // Lines carry no tabs or line breaks.
        for (_, t) in &r.lines {
            assert!(!t.contains(['\t', '\n', '\r']), "{t}");
        }
    }

    #[test]
    fn no_offer_means_link_local_and_no_probes_that_need_its_address() {
        let mut r = Run::new(7);
        assert_eq!(r.tick(0).len(), 1);
        assert!(r.tick(1000).is_empty());
        assert_eq!(r.tick(2000).len(), 1);
        assert_eq!(r.tick(4000).len(), 1);
        // It shows its address (an ARP for someone) but offers nothing.
        r.frame(&arp_request(DEV, Ipv4Addr::new(172, 16, 64, 50)), 4500);
        assert!(r.tick(5900).is_empty());
        let out = r.tick(6000);
        assert_eq!(out.len(), 2, "LLMNR and NBT-NS");
        let me = r.me();
        assert_eq!(me.ip.octets()[..2], [169, 254]);
        assert_eq!(&out[1][14 + 16..14 + 20], &[169, 254, 255, 255]);
        // No DNS, no SYNs; the end at 15 s.
        assert!(r.tick(8000).is_empty());
        assert!(r.tick(12_000).is_empty());
        r.tick(15_000);
        assert!(r.p.is_done());
        assert_eq!(r.sent.len(), 5);
        assert!(r.line("open-ports").is_none());
        let done = r.line("done").unwrap();
        assert!(
            done.starts_with("DHCP: no offer (it uses 172.16.64.1, 00:13:37:a5:00:01)"),
            "{done}"
        );
        assert!(done.contains("DNS and port probes skipped"), "{done}");
        assert!(done.contains(&format!("as {}", me.ip)), "{done}");
    }

    #[test]
    fn quiet_device_negative_answers_and_strangers() {
        let mut r = Run::new(99);
        let out = r.tick(0);
        let (_, _, disc) = udp_of(&out[0]);
        let xid = be32(&disc, 4).unwrap();
        // An offer for another transaction is ignored.
        let other = dhcp_bytes(2, xid ^ 1, OFFERED, &offer_opts());
        assert!(
            r.frame(
                &dev_udp(BROADCAST, Ipv4Addr::BROADCAST, 67, 68, &other),
                100
            )
            .is_empty()
        );
        let offer = dhcp_bytes(2, xid, OFFERED, &offer_opts());
        r.frame(
            &dev_udp(BROADCAST, Ipv4Addr::BROADCAST, 67, 68, &offer),
            200,
        );
        // A NAK: we go on with the offered address all the same.
        let nak = dhcp_bytes(6, xid, Ipv4Addr::UNSPECIFIED, &[54, 4, 172, 16, 64, 1]);
        let out = r.frame(&dev_udp(BROADCAST, Ipv4Addr::BROADCAST, 67, 68, &nak), 300);
        assert_eq!(out.len(), 2);
        let me = r.me();
        let (lport, _, lq) = udp_of(&out[0]);
        let lid = be16(&lq, 0).unwrap();
        // A wrong ID, an answer for another name, an empty answer: none is poisoning.
        let name = r.p.name.clone();
        let a = |id: u16, n: &str, ans: &[(u16, Vec<u8>)]| {
            dev_udp(
                me.mac,
                me.ip,
                5355,
                lport,
                &response(id, 0, &qname(n), 1, ans),
            )
        };
        r.frame(&a(lid ^ 1, &name, &[(1, vec![1, 2, 3, 4])]), 400);
        r.frame(&a(lid, "somethingelse", &[(1, vec![1, 2, 3, 4])]), 400);
        r.frame(&a(lid, &name, &[]), 400);
        assert!(r.line("llmnr-answer").is_none());
        // Nothing answers the names; the DNS query goes out 2 s later and gets NXDOMAIN.
        assert!(r.tick(2000).is_empty());
        let out = r.tick(2300);
        assert_eq!(out.len(), 1);
        let (dsp, _, dq) = udp_of(&out[0]);
        let dns_name = r.p.dns_name.clone();
        let nx = response(be16(&dq, 0).unwrap(), 3, &qname(&dns_name), 1, &[]);
        let syns = r.frame(&dev_udp(me.mac, me.ip, 53, dsp, &nx), 2400);
        assert!(r.line("wildcard-dns").is_none());
        assert_eq!(syns.len(), 7);
        // No port answers; SYN-ACKs with a wrong ACK number or from elsewhere do not count.
        let Some(Seen::Tcp { sport, seq, .. }) = parse(&syns[0]) else {
            panic!()
        };
        r.frame(
            &dev_tcp(me, 22, sport, seq.wrapping_add(2), SYN | ACK),
            2500,
        );
        let mut stranger = dev_tcp(me, 22, sport, seq.wrapping_add(1), SYN | ACK);
        stranger[14 + 15] = 2; // source 172.16.64.2
        r.frame(&stranger, 2500);
        assert!(r.tick(4300).is_empty());
        assert!(r.tick(4500).is_empty());
        assert!(r.line("open-ports").is_none());
        // A few ARPs and SYNs to other ports are not a scan.
        for k in 2..6u8 {
            r.frame(&arp_request(DEV, Ipv4Addr::new(172, 16, 64, k)), 5000);
        }
        r.frame(&dev_tcp(me, 40000, 80, 0, SYN), 5000);
        r.tick(15_000);
        assert!(r.line("scan").is_none());
        let done = r.line("done").unwrap();
        assert!(done.contains("then refused it (NAK)"), "{done}");
        assert_eq!(
            r.lines.iter().map(|(w, _)| *w).collect::<Vec<_>>(),
            vec!["done"]
        );
    }

    #[test]
    fn stopping_early_and_write_failures() {
        let mut r = Run::new(1);
        r.tick(0);
        r.p.finish(Some("stopped by you"));
        r.pump();
        let done = r.line("done").unwrap();
        assert!(done.ends_with("(ended early: stopped by you)"), "{done}");
        assert!(r.tick(1000).is_empty());
        // The probe gives up after a few failed writes.
        let mut r = Run::new(2);
        r.tick(0);
        r.p.write_failed();
        r.p.write_failed();
        assert!(!r.p.is_done());
        r.p.write_failed();
        assert!(r.p.is_done());
        assert!(r.pump().is_empty());
        assert!(
            r.line("done")
                .unwrap()
                .contains("the device does not take frames")
        );
        // Stopped before it started: still one line, nothing sent.
        let mut r = Run::new(3);
        r.p.finish(Some("stopped by you"));
        r.pump();
        assert!(r.line("done").unwrap().starts_with("nothing probed"));
        assert!(r.sent.is_empty());
    }

    #[test]
    fn frame_budget_holds_under_an_arp_flood() {
        let mut r = Run::new(5);
        let out = r.tick(0);
        let (_, _, disc) = udp_of(&out[0]);
        let xid = be32(&disc, 4).unwrap();
        let ack = dhcp_bytes(5, xid, OFFERED, &offer_opts());
        r.frame(&dev_udp(BROADCAST, Ipv4Addr::BROADCAST, 67, 68, &ack), 10);
        let me = r.me();
        for k in 0..500u64 {
            r.frame(&arp_request(DEV, OFFERED), 20 + k);
            r.frame(&dev_tcp(me, 22, 1, 1, SYN | ACK), 20 + k);
        }
        let arps = r
            .sent
            .iter()
            .filter(|f| be16(f, 12) == Some(ETH_ARP))
            .count();
        assert_eq!(arps as u32, MAX_ARP_REPLIES);
        for t in (0..20_000).step_by(250) {
            r.tick(t);
        }
        assert!(r.p.is_done());
        assert!(r.sent.len() as u32 <= MAX_FRAMES, "{}", r.sent.len());
        assert_eq!(r.p.sent as usize, r.sent.len());
    }

    /// Every prefix and byte flip of the device frames above, and random frames: no panic.
    #[test]
    fn hostile_frames() {
        let me = Host {
            mac: [2, 0, 0, 0, 0, 1],
            ip: OFFERED,
        };
        let q = qname("abc");
        let samples = vec![
            dev_udp(
                BROADCAST,
                Ipv4Addr::BROADCAST,
                67,
                68,
                &dhcp_bytes(2, 1, OFFERED, &offer_opts()),
            ),
            dev_udp(
                me.mac,
                me.ip,
                5355,
                5000,
                &response(1, 0, &q, 1, &[(1, vec![1, 2, 3, 4])]),
            ),
            dev_udp(
                me.mac,
                me.ip,
                137,
                137,
                &response(1, 0, &[], 0x20, &[(0x20, vec![0, 0, 1, 2, 3, 4])]),
            ),
            dev_tcp(me, 22, 5000, 1, SYN | ACK),
            arp_request(DEV, OFFERED),
        ];
        let mut p = Prober::new(11);
        p.tick(ms(0));
        let mut n = 0u32;
        for f in &samples {
            for len in 0..=f.len() {
                p.on_frame(&f[..len], ms(1));
                let _ = parse(&f[..len]);
                n += 1;
            }
            for i in 0..f.len() {
                for v in [0x00, 0xFF, 0xC0, 0x3F] {
                    let mut g = f.clone();
                    g[i] = v;
                    p.on_frame(&g, ms(2));
                    if let Some(Seen::Udp { data, .. }) = parse(&g) {
                        let _ = dns_reply(data, false);
                        let _ = dns_reply(data, true);
                        let _ = dhcp_reply(data);
                    }
                    n += 1;
                }
            }
        }
        let mut seed = 0x0bad_5eed_u64;
        for k in 0..5000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let base = &samples[k % samples.len()];
            let mut g = base.clone();
            for _ in 0..4 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let i = seed as usize % g.len();
                g[i] = (seed >> 32) as u8;
            }
            g.truncate((seed >> 16) as usize % (g.len() + 1));
            p.on_frame(&g, ms(3));
            let _ = dns_reply(&g, k % 2 == 0);
            let _ = dhcp_reply(&g);
            n += 1;
        }
        assert!(n > 5000);
        let (f, _) = p.take();
        assert!(p.sent <= MAX_FRAMES && f.len() as u32 <= MAX_FRAMES);
    }
}
