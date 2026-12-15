//! What a fake USB network adapter says: one line per Ethernet frame, plus flags for what an
//! attacker would use the link for. PoisonTap, LAN Turtle, Bash Bunny and Pi Zero gadgets show
//! up as a network card and then hand the host an address, the default route (or the whole
//! address space in two halves), a DNS server and a proxy (WPAD). This module turns their
//! frames into text such as
//! `DHCP OFFER 192.168.7.2 from 192.168.7.1, router 192.168.7.1, DNS 192.168.7.1, lease 3600 s,
//! routes 0.0.0.0/1 128.0.0.0/1 via 192.168.7.1` with flags `dhcp-offer default-route
//! route-hijack dns-server`.
//!
//! Every byte comes from an untrusted device and is parsed in an elevated process: pure safe
//! Rust, every index checked, every loop bounded, every string taken from a frame escaped to
//! printable ASCII and capped. Nothing here does I/O.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Longest `Summary::text`, in bytes.
pub const MAX_TEXT: usize = 1024;

/// One frame, for people.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// Topmost protocol understood: "DHCP", "DHCPv6", "DNS", "mDNS", "LLMNR", "NBNS",
    /// "ICMPv6", "ICMP", "TCP", "UDP", "IPv4", "IPv6", "ARP", "LLDP", "802.3" or "ETH".
    pub proto: &'static str,
    /// One line, printable ASCII only, at most `MAX_TEXT` bytes.
    pub text: String,
    /// Attack signals, each at most once: "dhcp-offer", "default-route", "route-hijack",
    /// "dns-server", "wpad", "rogue-ra".
    pub flags: Vec<&'static str>,
}

/// Decodes one Ethernet frame (as it came off the wire, no FCS needed). Never panics.
pub fn summarize(frame: &[u8]) -> Summary {
    let mut fl = Flags::default();
    let (proto, text) = ethernet(frame, &mut fl);
    Summary {
        proto,
        text: cap(text),
        flags: fl.0,
    }
}

/// Device bytes as printable ASCII: `\\`, `\"`, `\t`, `\r`, `\n` and `\xNN` for anything
/// outside 0x20..=0x7E (so no control, escape or bidi characters survive). At most `max`
/// input bytes; "..." marks a cut.
pub fn escape(b: &[u8], max: usize) -> String {
    let mut s = String::with_capacity(b.len().min(max) + 3);
    for &c in b.iter().take(max) {
        match c {
            b'\\' => s.push_str("\\\\"),
            b'"' => s.push_str("\\\""),
            b'\t' => s.push_str("\\t"),
            b'\r' => s.push_str("\\r"),
            b'\n' => s.push_str("\\n"),
            0x20..=0x7E => s.push(c as char),
            _ => {
                let _ = write!(s, "\\x{c:02x}");
            }
        }
    }
    if b.len() > max {
        s.push_str("...");
    }
    s
}

// ------------------------------------------------------------------------------ helpers

type Out = (&'static str, String);

#[derive(Default)]
struct Flags(Vec<&'static str>);

impl Flags {
    fn add(&mut self, f: &'static str) {
        if !self.0.contains(&f) {
            self.0.push(f);
        }
    }
}

/// Source and destination of an IP packet, for "addr:port" text.
struct Ends {
    src: String,
    dst: String,
    v6: bool,
}

impl Ends {
    fn at(&self, addr: &str, port: u16) -> String {
        if self.v6 {
            format!("[{addr}]:{port}")
        } else {
            format!("{addr}:{port}")
        }
    }
    fn src_port(&self, port: u16) -> String {
        self.at(&self.src, port)
    }
    fn dst_port(&self, port: u16) -> String {
        self.at(&self.dst, port)
    }
}

fn cap(mut s: String) -> String {
    if s.len() > MAX_TEXT {
        let mut cut = MAX_TEXT - 3;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...");
    }
    s
}

fn get(b: &[u8], at: usize, n: usize) -> Option<&[u8]> {
    b.get(at..at.checked_add(n)?)
}

fn byte(b: &[u8], at: usize) -> Option<u8> {
    b.get(at).copied()
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    let s = get(b, at, 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = get(b, at, 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn v4(b: &[u8], at: usize) -> Option<Ipv4Addr> {
    let s = get(b, at, 4)?;
    Some(Ipv4Addr::new(s[0], s[1], s[2], s[3]))
}

fn v6(b: &[u8], at: usize) -> Option<Ipv6Addr> {
    let s: [u8; 16] = get(b, at, 16)?.try_into().ok()?;
    Some(Ipv6Addr::from(s))
}

fn mac(b: &[u8], at: usize) -> Option<String> {
    let s = get(b, at, 6)?;
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        s[0], s[1], s[2], s[3], s[4], s[5]
    ))
}

fn join<T: std::fmt::Display>(v: &[T], max: usize) -> String {
    let mut s: Vec<String> = v.iter().take(max).map(|x| x.to_string()).collect();
    if v.len() > max {
        s.push(format!("(+{} more)", v.len() - max));
    }
    s.join(" ")
}

/// A route this broad (or an on-link prefix this broad) takes over a large part of the
/// address space: no real LAN hands out /7 or shorter. PoisonTap uses two /1 halves.
fn too_broad(len: u8) -> bool {
    (1..=7).contains(&len)
}

// ----------------------------------------------------------------------------- Ethernet

fn ethernet(f: &[u8], fl: &mut Flags) -> Out {
    let (Some(dst), Some(src), Some(mut et)) = (mac(f, 0), mac(f, 6), be16(f, 12)) else {
        return ("ETH", format!("runt frame, {} bytes", f.len()));
    };
    let mut off = 14usize;
    let mut vlans = Vec::new();
    while matches!(et, 0x8100 | 0x88A8 | 0x9100) && vlans.len() < 2 {
        let (Some(tci), Some(next)) = (be16(f, off), be16(f, off + 2)) else {
            return (
                "ETH",
                format!("truncated VLAN tag from {src}, {} bytes", f.len()),
            );
        };
        vlans.push(tci & 0x0FFF);
        et = next;
        off += 4;
    }
    let p = f.get(off..).unwrap_or(&[]);
    let decoded = match et {
        0x0806 => arp(p),
        0x0800 => ipv4(p, fl),
        0x86DD => ipv6(p, fl),
        0x88CC => lldp(p),
        _ => None,
    };
    let (proto, mut text) = decoded.unwrap_or_else(|| other(et, &src, &dst, p));
    if !vlans.is_empty() {
        let v: Vec<String> = vlans.iter().map(|v| v.to_string()).collect();
        text = format!("vlan {}: {text}", v.join("/"));
    }
    (proto, text)
}

fn other(et: u16, src: &str, dst: &str, p: &[u8]) -> Out {
    if et <= 1500 {
        let dsap = byte(p, 0).unwrap_or(0);
        let what = match dsap {
            0x42 => " (STP)",
            0xAA => " (SNAP)",
            0xE0 => " (IPX)",
            0xF0 => " (NetBIOS)",
            0xFE => " (OSI)",
            _ => "",
        };
        return (
            "802.3",
            format!(
                "802.3 LLC {src} -> {dst}, dsap 0x{dsap:02x}{what}, {} bytes",
                p.len()
            ),
        );
    }
    let name = match et {
        0x0800 => " (IPv4, malformed or truncated)",
        0x0806 => " (ARP, malformed or truncated)",
        0x86DD => " (IPv6, malformed or truncated)",
        0x8035 => " (RARP)",
        0x8863 => " (PPPoE discovery)",
        0x8864 => " (PPPoE session)",
        0x888E => " (EAPOL)",
        0x8899 => " (Realtek RRCP)",
        0x88E1 => " (HomePlug AV)",
        0x88F7 => " (PTP)",
        0x893A => " (IEEE 1905.1)",
        0x9000 => " (loopback)",
        _ => "",
    };
    (
        "ETH",
        format!(
            "Ethernet {src} -> {dst}, type 0x{et:04x}{name}, {} bytes",
            p.len()
        ),
    )
}

fn arp(p: &[u8]) -> Option<Out> {
    let (htype, ptype, op) = (be16(p, 0)?, be16(p, 2)?, be16(p, 6)?);
    if htype != 1 || ptype != 0x0800 || byte(p, 4)? != 6 || byte(p, 5)? != 4 {
        return Some((
            "ARP",
            format!("ARP op {op}, hardware type {htype}, protocol 0x{ptype:04x}"),
        ));
    }
    let (sha, spa, tha, tpa) = (mac(p, 8)?, v4(p, 14)?, mac(p, 18)?, v4(p, 24)?);
    let t = match op {
        1 if spa.is_unspecified() => format!("ARP probe: who has {tpa}? (from {sha})"),
        1 if spa == tpa => format!("ARP announcement: {spa} is at {sha}"),
        1 => format!("ARP who has {tpa}? tell {spa} ({sha})"),
        2 if spa == tpa => format!("ARP gratuitous reply: {spa} is at {sha}"),
        2 => format!("ARP reply: {spa} is at {sha} (to {tpa} {tha})"),
        _ => format!("ARP op {op}: {spa} ({sha}) -> {tpa} ({tha})"),
    };
    Some(("ARP", t))
}

fn lldp(p: &[u8]) -> Option<Out> {
    let (mut chassis, mut port, mut name, mut desc) = (None, None, None, None);
    let mut i = 0usize;
    for _ in 0..64 {
        let Some(h) = be16(p, i) else { break };
        let (t, l) = (h >> 9, (h & 0x01FF) as usize);
        if t == 0 {
            break;
        }
        let Some(v) = get(p, i + 2, l) else { break };
        let id = |v: &[u8], mac_subtype: u8| match (byte(v, 0), v.len()) {
            (Some(s), 7) if s == mac_subtype => mac(v, 1),
            _ => Some(escape(v.get(1..).unwrap_or(&[]), 48)),
        };
        match t {
            1 => chassis = id(v, 4),
            2 => port = id(v, 3),
            5 => name = Some(escape(v, 64)),
            6 => desc = Some(escape(v, 96)),
            _ => {}
        }
        i += 2 + l;
    }
    let mut t = format!(
        "LLDP from \"{}\"",
        name.or(chassis).unwrap_or_else(|| "?".into())
    );
    if let Some(p) = port {
        let _ = write!(t, ", port \"{p}\"");
    }
    if let Some(d) = desc {
        let _ = write!(t, ", \"{d}\"");
    }
    Some(("LLDP", t))
}

// ---------------------------------------------------------------------------- IPv4/IPv6

fn proto_name(p: u8) -> String {
    match p {
        1 => "ICMP".into(),
        2 => "IGMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        41 => "IPv6-in-IPv4".into(),
        47 => "GRE".into(),
        50 => "ESP".into(),
        51 => "AH".into(),
        58 => "ICMPv6".into(),
        59 => "no next header".into(),
        132 => "SCTP".into(),
        _ => format!("protocol {p}"),
    }
}

fn ipv4(p: &[u8], fl: &mut Flags) -> Option<Out> {
    let vihl = byte(p, 0)?;
    let ihl = (vihl & 0x0F) as usize * 4;
    if vihl >> 4 != 4 || ihl < 20 || p.len() < ihl {
        return None;
    }
    let total = be16(p, 2)? as usize;
    let frag = be16(p, 6)?;
    let proto = byte(p, 9)?;
    let (src, dst) = (v4(p, 12)?, v4(p, 16)?);
    let end = if total >= ihl {
        total.min(p.len())
    } else {
        p.len()
    };
    let body = p.get(ihl..end).unwrap_or(&[]);
    if frag & 0x1FFF != 0 {
        return Some((
            "IPv4",
            format!(
                "IPv4 fragment {src} -> {dst}, {}, offset {}",
                proto_name(proto),
                (frag & 0x1FFF) as u32 * 8
            ),
        ));
    }
    let e = Ends {
        src: src.to_string(),
        dst: dst.to_string(),
        v6: false,
    };
    let l4 = match proto {
        1 => icmp4(body, &e, fl),
        6 => tcp(body, &e),
        17 => udp(body, &e, fl),
        _ => None,
    };
    Some(l4.unwrap_or_else(|| {
        let cut = if matches!(proto, 1 | 6 | 17) {
            " (truncated)"
        } else {
            ""
        };
        (
            "IPv4",
            format!(
                "IPv4 {src} -> {dst}, {}{cut}, {} bytes",
                proto_name(proto),
                body.len()
            ),
        )
    }))
}

fn ipv6(p: &[u8], fl: &mut Flags) -> Option<Out> {
    if byte(p, 0)? >> 4 != 6 {
        return None;
    }
    let plen = be16(p, 4)? as usize;
    let mut nh = byte(p, 6)?;
    let (src, dst) = (v6(p, 8)?, v6(p, 24)?);
    let end = if plen == 0 {
        p.len()
    } else {
        (40 + plen).min(p.len())
    };
    let mut body = p.get(40..end).unwrap_or(&[]);
    let short = |what: &str| Some(("IPv6", format!("IPv6 {src} -> {dst}, {what}")));
    // Extension headers (hop-by-hop carries MLD; at most 8 are walked).
    for _ in 0..8 {
        match nh {
            0 | 43 | 51 | 60 => {
                let (Some(next), Some(l)) = (byte(body, 0), byte(body, 1)) else {
                    return short("truncated extension header");
                };
                let len = if nh == 51 {
                    (l as usize + 2) * 4
                } else {
                    (l as usize + 1) * 8
                };
                let Some(rest) = body.get(len..) else {
                    return short("truncated extension header");
                };
                nh = next;
                body = rest;
            }
            44 => {
                let (Some(next), Some(fo)) = (byte(body, 0), be16(body, 2)) else {
                    return short("truncated fragment header");
                };
                if fo & 0xFFF8 != 0 {
                    return short(&format!(
                        "fragment of {}, offset {}",
                        proto_name(next),
                        fo & 0xFFF8
                    ));
                }
                let Some(rest) = body.get(8..) else {
                    return short("truncated fragment header");
                };
                nh = next;
                body = rest;
            }
            _ => break,
        }
    }
    let e = Ends {
        src: src.to_string(),
        dst: dst.to_string(),
        v6: true,
    };
    let l4 = match nh {
        58 => icmp6(body, &e, fl),
        6 => tcp(body, &e),
        17 => udp(body, &e, fl),
        _ => None,
    };
    Some(l4.unwrap_or_else(|| {
        let cut = if matches!(nh, 6 | 17 | 58) {
            " (truncated)"
        } else {
            ""
        };
        (
            "IPv6",
            format!(
                "IPv6 {src} -> {dst}, {}{cut}, {} bytes",
                proto_name(nh),
                body.len()
            ),
        )
    }))
}

fn tcp(b: &[u8], e: &Ends) -> Option<Out> {
    let (sp, dp) = (be16(b, 0)?, be16(b, 2)?);
    let off = (byte(b, 12)? >> 4) as usize * 4;
    let f = byte(b, 13)?;
    let names = [
        (0x02, "SYN"),
        (0x10, "ACK"),
        (0x01, "FIN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x20, "URG"),
    ];
    let set: Vec<&str> = names
        .iter()
        .filter(|(m, _)| f & m != 0)
        .map(|(_, n)| *n)
        .collect();
    let data = if off >= 20 {
        b.len().saturating_sub(off)
    } else {
        0
    };
    Some((
        "TCP",
        format!(
            "TCP {} -> {} [{}], {data} bytes",
            e.src_port(sp),
            e.dst_port(dp),
            set.join(",")
        ),
    ))
}

fn port_hint(sp: u16, dp: u16) -> &'static str {
    for p in [sp, dp] {
        let n = match p {
            69 => "TFTP",
            123 => "NTP",
            138 => "NetBIOS datagram",
            161 | 162 => "SNMP",
            443 => "QUIC",
            500 | 4500 => "IKE",
            514 => "syslog",
            1194 => "OpenVPN",
            1900 => "SSDP",
            3702 => "WS-Discovery",
            51820 => "WireGuard",
            _ => continue,
        };
        return n;
    }
    ""
}

fn udp(b: &[u8], e: &Ends, fl: &mut Flags) -> Option<Out> {
    let (sp, dp, len) = (be16(b, 0)?, be16(b, 2)?, be16(b, 4)? as usize);
    let end = if len >= 8 { len.min(b.len()) } else { b.len() };
    let pl = b.get(8..end).unwrap_or(&[]);
    let either = |p: u16| sp == p || dp == p;
    let (app, name): (Option<Out>, &str) = if matches!(sp, 67 | 68) && matches!(dp, 67 | 68) {
        (dhcp4(pl, e, fl).map(|t| ("DHCP", t)), "DHCP")
    } else if matches!(sp, 546 | 547) && matches!(dp, 546 | 547) {
        (dhcp6(pl, fl).map(|t| ("DHCPv6", t)), "DHCPv6")
    } else if either(5353) {
        (dns(pl, Dialect::Mdns, fl).map(|t| ("mDNS", t)), "mDNS")
    } else if either(5355) {
        (dns(pl, Dialect::Llmnr, fl).map(|t| ("LLMNR", t)), "LLMNR")
    } else if either(137) {
        (dns(pl, Dialect::Nbns, fl).map(|t| ("NBNS", t)), "NBNS")
    } else if either(53) {
        (dns(pl, Dialect::Dns, fl).map(|t| ("DNS", t)), "DNS")
    } else {
        (None, "")
    };
    Some(app.unwrap_or_else(|| {
        let hint = if !name.is_empty() {
            format!(" (malformed {name})")
        } else {
            match port_hint(sp, dp) {
                "" => String::new(),
                h => format!(" ({h})"),
            }
        };
        (
            "UDP",
            format!(
                "UDP {} -> {}, {} bytes{hint}",
                e.src_port(sp),
                e.dst_port(dp),
                pl.len()
            ),
        )
    }))
}

// ------------------------------------------------------------------------- ICMP/ICMPv6

fn icmp4(b: &[u8], e: &Ends, fl: &mut Flags) -> Option<Out> {
    let (t, c) = (byte(b, 0)?, byte(b, 1)?);
    let what = match t {
        0 => "echo reply".to_string(),
        8 => "echo request".into(),
        3 => format!("destination unreachable (code {c})"),
        11 => "time exceeded".into(),
        5 => format!(
            "redirect: use gateway {}",
            v4(b, 4).map_or("?".into(), |a| a.to_string())
        ),
        9 => {
            // ICMP router advertisement (RFC 1256): a default route by another name.
            let n = byte(b, 4).unwrap_or(0) as usize;
            let step = (byte(b, 5).unwrap_or(2) as usize).max(2) * 4;
            let life = be16(b, 6).unwrap_or(0);
            let routers: Vec<Ipv4Addr> =
                (0..n.min(8)).filter_map(|i| v4(b, 8 + i * step)).collect();
            if life > 0 && !routers.is_empty() {
                fl.add("default-route");
            }
            format!(
                "router advertisement: routers {}, lifetime {life} s",
                join(&routers, 8)
            )
        }
        10 => "router solicitation".into(),
        _ => format!("type {t} code {c}"),
    };
    Some(("ICMP", format!("ICMP {what}, {} -> {}", e.src, e.dst)))
}

/// Neighbor-discovery options from `at`: (type, whole option), at most 64. A zero length
/// is invalid (RFC 4861) and ends the walk.
fn nd_opts(b: &[u8], at: usize) -> Vec<(u8, &[u8])> {
    let mut v = Vec::new();
    let mut i = at;
    while v.len() < 64 {
        let (Some(t), Some(l)) = (byte(b, i), byte(b, i + 1)) else {
            break;
        };
        let len = l as usize * 8;
        if len == 0 {
            break;
        }
        let Some(o) = get(b, i, len) else { break };
        v.push((t, o));
        i += len;
    }
    v
}

fn nd_ll(b: &[u8], at: usize, want: u8) -> Option<String> {
    nd_opts(b, at)
        .into_iter()
        .find(|(t, _)| *t == want)
        .and_then(|(_, o)| mac(o, 2))
}

fn icmp6(b: &[u8], e: &Ends, fl: &mut Flags) -> Option<Out> {
    let (t, c) = (byte(b, 0)?, byte(b, 1)?);
    let what = match t {
        134 => return Some(("ICMPv6", format!("ICMPv6 {}", ra(b, e, fl)))),
        133 => "router solicitation".to_string(),
        135 => {
            let tgt = v6(b, 8)?;
            let from = if e.src == "::" {
                " (duplicate address check)".to_string()
            } else {
                nd_ll(b, 24, 1)
                    .map(|m| format!(" (from {m})"))
                    .unwrap_or_default()
            };
            format!("neighbor solicitation: who has {tgt}?{from}")
        }
        136 => {
            let (f, tgt) = (byte(b, 4)?, v6(b, 8)?);
            let ll = nd_ll(b, 24, 2)
                .map(|m| format!(" is at {m}"))
                .unwrap_or_default();
            let tags: Vec<&str> = [(0x80, "router"), (0x40, "solicited"), (0x20, "override")]
                .iter()
                .filter(|(m, _)| f & m != 0)
                .map(|(_, n)| *n)
                .collect();
            let tags = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(","))
            };
            format!("neighbor advertisement: {tgt}{ll}{tags}")
        }
        137 => format!("redirect: reach {} via {}", v6(b, 24)?, v6(b, 8)?),
        128 => "echo request".into(),
        129 => "echo reply".into(),
        1 => format!("destination unreachable (code {c})"),
        2 => "packet too big".into(),
        3 => "time exceeded".into(),
        130 => "multicast listener query".into(),
        131 | 143 => "multicast listener report".into(),
        132 => "multicast listener done".into(),
        _ => format!("type {t} code {c}"),
    };
    Some(("ICMPv6", format!("ICMPv6 {what}, {} -> {}", e.src, e.dst)))
}

/// Router Advertisement: whatever it says, a USB gadget sending one wants to be our router.
fn ra(b: &[u8], e: &Ends, fl: &mut Flags) -> String {
    fl.add("rogue-ra");
    let mo = byte(b, 5).unwrap_or(0);
    let life = be16(b, 6).unwrap_or(0);
    let mut parts = vec![format!(
        "router lifetime {life} s{}",
        if life > 0 { " (default router)" } else { "" }
    )];
    if life > 0 {
        fl.add("default-route");
    }
    if mo & 0x80 != 0 {
        parts.push("addresses by DHCPv6".into());
    } else if mo & 0x40 != 0 {
        parts.push("other settings by DHCPv6".into());
    }
    let mut dns: Vec<Ipv6Addr> = Vec::new();
    for (t, o) in nd_opts(b, 16) {
        match t {
            1 => {
                if let Some(m) = mac(o, 2) {
                    parts.push(format!("router MAC {m}"));
                }
            }
            3 => {
                if let (Some(plen), Some(f), Some(valid), Some(p)) =
                    (byte(o, 2), byte(o, 3), be32(o, 4), v6(o, 16))
                {
                    let mut s = format!("prefix {p}/{plen}");
                    if f & 0x40 != 0 {
                        s.push_str(" autoconf");
                    }
                    if f & 0x80 != 0 {
                        s.push_str(" on-link");
                        if valid > 0 && plen < 8 {
                            fl.add("route-hijack");
                        }
                    }
                    parts.push(s);
                }
            }
            5 => {
                if let Some(mtu) = be32(o, 4) {
                    parts.push(format!("MTU {mtu}"));
                }
            }
            24 => {
                // Route Information (RFC 4191): prefix of 0, 8 or 16 bytes.
                if let (Some(plen), Some(rl)) = (byte(o, 2), be32(o, 4)) {
                    let mut a = [0u8; 16];
                    let src = o.get(8..).unwrap_or(&[]);
                    let n = src.len().min(16);
                    a[..n].copy_from_slice(&src[..n]);
                    parts.push(format!(
                        "route {}/{plen} lifetime {rl} s",
                        Ipv6Addr::from(a)
                    ));
                    if rl > 0 && plen == 0 {
                        fl.add("default-route");
                    } else if rl > 0 && too_broad(plen) {
                        fl.add("route-hijack");
                    }
                }
            }
            25 => {
                // RDNSS (RFC 8106)
                let life = be32(o, 4).unwrap_or(0);
                let addrs: Vec<Ipv6Addr> = (8..o.len())
                    .step_by(16)
                    .filter_map(|i| v6(o, i))
                    .take(8)
                    .collect();
                if life > 0 && !addrs.is_empty() {
                    fl.add("dns-server");
                }
                dns.extend(addrs);
            }
            31 => {
                let n = plain_names(o.get(8..).unwrap_or(&[]));
                if !n.is_empty() {
                    parts.push(format!("search {}", n.join(" ")));
                }
            }
            37 => {
                let u = o.get(2..).unwrap_or(&[]);
                let end = u.iter().rposition(|&c| c != 0).map_or(0, |i| i + 1);
                parts.push(format!(
                    "captive portal \"{}\"",
                    escape(u.get(..end).unwrap_or(&[]), 200)
                ));
            }
            _ => {}
        }
    }
    if !dns.is_empty() {
        parts.push(format!("DNS {}", join(&dns, 4)));
    }
    format!("router advertisement from {}: {}", e.src, parts.join(", "))
}

/// Uncompressed DNS names one after another (DNSSL, DHCPv6 domain list): at most 8 names.
fn plain_names(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut labels: Vec<String> = Vec::new();
    let mut i = 0usize;
    for _ in 0..512 {
        if out.len() >= 8 {
            break;
        }
        let Some(l) = byte(b, i) else { break };
        let l = l as usize;
        if l == 0 {
            if !labels.is_empty() {
                out.push(labels.join("."));
                labels.clear();
            }
            i += 1;
            continue;
        }
        if l > 63 {
            break;
        }
        let Some(s) = get(b, i + 1, l) else { break };
        labels.push(escape(s, 63));
        i += 1 + l;
    }
    if !labels.is_empty() && out.len() < 8 {
        out.push(labels.join("."));
    }
    out
}

// ------------------------------------------------------------------------------- DHCPv4

#[derive(Default)]
struct Dhcp4 {
    msg: Option<u8>,
    server: Option<Ipv4Addr>,
    mask: Option<Ipv4Addr>,
    routers: Vec<Ipv4Addr>,
    dns: Vec<Ipv4Addr>,
    lease: Option<u32>,
    domain: Option<String>,
    host: Option<String>,
    requested: Option<Ipv4Addr>,
    routes: Vec<(Ipv4Addr, u8, Ipv4Addr)>,
    wpad: Option<String>,
    portal: Option<String>,
    truncated: bool,
}

fn v4_list(d: &[u8]) -> Vec<Ipv4Addr> {
    d.chunks_exact(4)
        .take(16)
        .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
        .collect()
}

/// Classless static routes (option 121, RFC 3442; Microsoft's 249 has the same layout):
/// width, the significant octets of the destination, router. At most 32 routes, duplicates
/// dropped (PoisonTap sends the same list as both 121 and 249).
fn classless(d: &[u8], out: &mut Vec<(Ipv4Addr, u8, Ipv4Addr)>) {
    let mut i = 0usize;
    while out.len() < 32 {
        let Some(w) = byte(d, i) else { break };
        if w > 32 {
            break;
        }
        let sig = (w as usize).div_ceil(8);
        let Some(dst) = get(d, i + 1, sig) else { break };
        let Some(gw) = v4(d, i + 1 + sig) else { break };
        let mut a = [0u8; 4];
        a[..sig].copy_from_slice(dst);
        let r = (Ipv4Addr::from(a), w, gw);
        if !out.contains(&r) {
            out.push(r);
        }
        i += 5 + sig;
    }
}

/// "0.0.0.0/1 128.0.0.0/1 via 192.168.7.1", consecutive routes through one router grouped.
fn routes_text(r: &[(Ipv4Addr, u8, Ipv4Addr)]) -> String {
    let mut groups: Vec<(Ipv4Addr, Vec<String>)> = Vec::new();
    for (dst, w, gw) in r {
        let s = format!("{dst}/{w}");
        match groups.last_mut() {
            Some((g, v)) if g == gw => v.push(s),
            _ => groups.push((*gw, vec![s])),
        }
    }
    groups
        .iter()
        .map(|(g, v)| format!("{} via {g}", v.join(" ")))
        .collect::<Vec<_>>()
        .join(", ")
}

fn dhcp4(p: &[u8], e: &Ends, fl: &mut Flags) -> Option<String> {
    let op = byte(p, 0)?;
    let ciaddr = v4(p, 12)?;
    let yiaddr = v4(p, 16)?;
    let chaddr = mac(p, 28)?;
    if be32(p, 236)? != 0x6382_5363 {
        return None;
    }
    let mut o = Dhcp4::default();
    let mut i = 240usize;
    // Each turn moves `i` forward, so this ends at the end of the packet anyway.
    for _ in 0..1500 {
        let Some(code) = byte(p, i) else { break };
        if code == 0 {
            i += 1;
            continue;
        }
        if code == 255 {
            break;
        }
        let Some(len) = byte(p, i + 1) else {
            o.truncated = true;
            break;
        };
        let Some(d) = get(p, i + 2, len as usize) else {
            o.truncated = true;
            break;
        };
        match code {
            1 => o.mask = v4(d, 0),
            3 => o.routers = v4_list(d),
            6 => o.dns = v4_list(d),
            12 => o.host = Some(escape(d, 64)),
            15 => o.domain = Some(escape(d, 64)),
            50 => o.requested = v4(d, 0),
            51 => o.lease = be32(d, 0),
            53 => o.msg = d.first().copied(),
            54 => o.server = v4(d, 0),
            114 => o.portal = Some(escape(d, 200)),
            121 | 249 => classless(d, &mut o.routes),
            252 => {
                let end = d.iter().rposition(|&c| c != 0).map_or(0, |i| i + 1);
                o.wpad = Some(escape(d.get(..end).unwrap_or(&[]), 200));
            }
            _ => {}
        }
        i += 2 + len as usize;
    }
    let kind = match o.msg {
        Some(1) => "DISCOVER",
        Some(2) => "OFFER",
        Some(3) => "REQUEST",
        Some(4) => "DECLINE",
        Some(5) => "ACK",
        Some(6) => "NAK",
        Some(7) => "RELEASE",
        Some(8) => "INFORM",
        Some(_) => "message",
        None if op == 2 => "BOOTP reply",
        None => "BOOTP request",
    };
    let server = o.server.map_or_else(|| e.src.clone(), |s| s.to_string());
    let mut t = format!("DHCP {kind}");
    let hands_out = matches!(o.msg, Some(2 | 5)) || (o.msg.is_none() && op == 2);
    if hands_out {
        let _ = write!(t, " {yiaddr} from {server}");
        fl.add("dhcp-offer");
    } else if o.msg == Some(6) {
        let _ = write!(t, " from {server}");
    } else {
        let addr = o.requested.or((!ciaddr.is_unspecified()).then_some(ciaddr));
        if let Some(a) = addr {
            let _ = write!(t, " {a}");
        }
        let _ = write!(t, " from {chaddr}");
        if let Some(h) = &o.host {
            let _ = write!(t, " (host \"{h}\")");
        }
        if let (Some(3), Some(s)) = (o.msg, o.server) {
            let _ = write!(t, " to server {s}");
        }
    }
    if let Some(m) = o.mask {
        let bits = u32::from(m);
        let ones = bits.leading_ones();
        // A contiguous mask this short puts a large part of the Internet "on the local link".
        if ones + bits.trailing_zeros() >= 32 && ones < 8 {
            let _ = write!(t, ", mask {m} (/{ones})");
            fl.add("route-hijack");
        }
    }
    if !o.routers.is_empty() {
        let _ = write!(t, ", router {}", join(&o.routers, 4));
        fl.add("default-route");
    }
    if !o.dns.is_empty() {
        let _ = write!(t, ", DNS {}", join(&o.dns, 4));
        fl.add("dns-server");
    }
    if let Some(l) = o.lease {
        let _ = write!(t, ", lease {l} s");
    }
    if let Some(d) = &o.domain {
        let _ = write!(t, ", domain \"{d}\"");
    }
    if !o.routes.is_empty() {
        let _ = write!(t, ", routes {}", routes_text(&o.routes));
        for (_, w, _) in &o.routes {
            if *w == 0 {
                fl.add("default-route");
            } else if too_broad(*w) {
                fl.add("route-hijack");
            }
        }
    }
    if let Some(w) = &o.wpad {
        let _ = write!(t, ", WPAD \"{w}\"");
        fl.add("wpad");
    }
    if let Some(c) = &o.portal {
        let _ = write!(t, ", captive portal \"{c}\"");
    }
    if o.truncated {
        t.push_str(" (options truncated)");
    }
    Some(t)
}

// ------------------------------------------------------------------------------- DHCPv6

/// DHCPv6 options from `at`: (code, data), at most 64.
fn opts6(b: &[u8], at: usize) -> Vec<(u16, &[u8])> {
    let mut v = Vec::new();
    let mut i = at;
    while v.len() < 64 {
        let (Some(c), Some(l)) = (be16(b, i), be16(b, i + 2)) else {
            break;
        };
        let Some(d) = get(b, i + 4, l as usize) else {
            break;
        };
        v.push((c, d));
        i += 4 + l as usize;
    }
    v
}

fn status6(d: &[u8]) -> Option<String> {
    let c = be16(d, 0)?;
    let m = escape(d.get(2..).unwrap_or(&[]), 64);
    Some(if m.is_empty() {
        format!("status {c}")
    } else {
        format!("status {c} \"{m}\"")
    })
}

fn dhcp6(p: &[u8], fl: &mut Flags) -> Option<String> {
    let t = byte(p, 0)?;
    let name = match t {
        1 => "SOLICIT",
        2 => "ADVERTISE",
        3 => "REQUEST",
        4 => "CONFIRM",
        5 => "RENEW",
        6 => "REBIND",
        7 => "REPLY",
        8 => "RELEASE",
        9 => "DECLINE",
        10 => "RECONFIGURE",
        11 => "INFORMATION-REQUEST",
        12 => "RELAY-FORW",
        13 => "RELAY-REPL",
        _ => return None,
    };
    let mut s = format!("DHCPv6 {name}");
    if t == 12 || t == 13 || p.len() < 4 {
        return Some(s);
    }
    let (mut addrs, mut prefixes, mut dns) = (Vec::new(), Vec::new(), Vec::new());
    let mut domains = Vec::new();
    let mut status = None;
    for (code, d) in opts6(p, 4) {
        match code {
            // IA_NA / IA_TA / IA_PD: their own options after IAID (+T1/T2).
            3 | 4 | 25 => {
                let skip = if code == 4 { 4 } else { 12 };
                for (c2, d2) in opts6(d, skip) {
                    match c2 {
                        5 => {
                            if let Some(a) = v6(d2, 0) {
                                addrs.push(a.to_string());
                            }
                        }
                        26 => {
                            if let (Some(pl), Some(pf)) = (byte(d2, 8), v6(d2, 9)) {
                                prefixes.push(format!("{pf}/{pl}"));
                            }
                        }
                        13 => status = status6(d2),
                        _ => {}
                    }
                }
            }
            13 => status = status6(d),
            23 => dns.extend(d.chunks_exact(16).take(8).filter_map(|c| v6(c, 0))),
            24 => domains = plain_names(d),
            _ => {}
        }
    }
    if !addrs.is_empty() {
        let _ = write!(s, ", address {}", join(&addrs, 4));
    }
    if !prefixes.is_empty() {
        let _ = write!(s, ", prefix {}", join(&prefixes, 4));
    }
    if !dns.is_empty() {
        let _ = write!(s, ", DNS {}", join(&dns, 4));
        fl.add("dns-server");
    }
    if !domains.is_empty() {
        let _ = write!(s, ", domain {}", domains.join(" "));
    }
    if let Some(st) = status {
        let _ = write!(s, ", {st}");
    }
    if matches!(t, 2 | 7) && !(addrs.is_empty() && prefixes.is_empty() && dns.is_empty()) {
        fl.add("dhcp-offer");
    }
    Some(s)
}

// ------------------------------------------------------------- DNS, mDNS, LLMNR, NBNS

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dialect {
    Dns,
    Mdns,
    Llmnr,
    Nbns,
}

impl Dialect {
    fn name(self) -> &'static str {
        match self {
            Dialect::Dns => "DNS",
            Dialect::Mdns => "mDNS",
            Dialect::Llmnr => "LLMNR",
            Dialect::Nbns => "NBNS",
        }
    }
}

/// The labels of the name at `at` and the offset just after it (in place). Compression
/// pointers are followed only backwards and at most 16 times; at most 64 labels / 255 bytes.
fn name(m: &[u8], at: usize) -> Option<(Vec<&[u8]>, usize)> {
    let mut labels = Vec::new();
    let mut pos = at;
    let mut after: Option<usize> = None;
    let (mut jumps, mut total) = (0u32, 0usize);
    loop {
        let len = byte(m, pos)? as usize;
        match len & 0xC0 {
            0x00 if len == 0 => return Some((labels, after.unwrap_or(pos + 1))),
            0x00 => {
                let l = get(m, pos + 1, len)?;
                total += len + 1;
                if total > 255 || labels.len() >= 64 {
                    return None;
                }
                labels.push(l);
                pos += 1 + len;
            }
            0xC0 => {
                let ptr = ((len & 0x3F) << 8) | byte(m, pos + 1)? as usize;
                if after.is_none() {
                    after = Some(pos + 2);
                }
                if ptr >= pos || jumps >= 16 {
                    return None;
                }
                jumps += 1;
                pos = ptr;
            }
            _ => return None, // extended label types: not used in the wild
        }
    }
}

fn dotted(labels: &[&[u8]]) -> String {
    if labels.is_empty() {
        return ".".into();
    }
    labels
        .iter()
        .map(|l| escape(l, 63))
        .collect::<Vec<_>>()
        .join(".")
}

/// A NetBIOS name ("first-level encoded": 32 letters A-P) as (name, suffix byte).
fn nb_name(labels: &[&[u8]]) -> Option<(String, u8)> {
    let l = labels.first()?;
    if l.len() != 32 || !l.iter().all(|c| (b'A'..=b'P').contains(c)) {
        return None;
    }
    let raw: Vec<u8> = l
        .chunks_exact(2)
        .map(|c| ((c[0] - b'A') << 4) | (c[1] - b'A'))
        .collect();
    let suffix = *raw.get(15)?;
    let base = raw.get(..15)?;
    let end = base.iter().rposition(|&c| c != b' ').map_or(0, |i| i + 1);
    Some((escape(base.get(..end).unwrap_or(&[]), 15), suffix))
}

fn show_name(labels: &[&[u8]], d: Dialect) -> String {
    if d == Dialect::Nbns {
        if let Some((n, sfx)) = nb_name(labels) {
            let scope = labels.get(1..).unwrap_or(&[]);
            return if scope.is_empty() {
                format!("{n}<{sfx:02X}>")
            } else {
                format!("{n}<{sfx:02X}>.{}", dotted(scope))
            };
        }
    }
    dotted(labels)
}

fn is_wpad(labels: &[&[u8]], d: Dialect) -> bool {
    if d == Dialect::Nbns {
        if let Some((n, _)) = nb_name(labels) {
            return n.eq_ignore_ascii_case("wpad");
        }
    }
    labels
        .first()
        .is_some_and(|l| l.eq_ignore_ascii_case(b"wpad"))
}

fn type_name(t: u16, d: Dialect) -> String {
    match (t, d) {
        (32, Dialect::Nbns) => "NB".into(),
        (33, Dialect::Nbns) => "NBSTAT".into(),
        (1, _) => "A".into(),
        (2, _) => "NS".into(),
        (5, _) => "CNAME".into(),
        (6, _) => "SOA".into(),
        (12, _) => "PTR".into(),
        (13, _) => "HINFO".into(),
        (15, _) => "MX".into(),
        (16, _) => "TXT".into(),
        (28, _) => "AAAA".into(),
        (33, _) => "SRV".into(),
        (41, _) => "OPT".into(),
        (47, _) => "NSEC".into(),
        (64, _) => "SVCB".into(),
        (65, _) => "HTTPS".into(),
        (255, _) => "ANY".into(),
        _ => format!("type {t}"),
    }
}

struct Rr<'a> {
    labels: Vec<&'a [u8]>,
    t: u16,
    rd: &'a [u8],
    rd_at: usize,
}

fn rr(m: &[u8], at: usize) -> Option<(Rr<'_>, usize)> {
    let (labels, i) = name(m, at)?;
    let t = be16(m, i)?;
    let rdlen = be16(m, i + 8)? as usize;
    let rd = get(m, i + 10, rdlen)?;
    Some((
        Rr {
            labels,
            t,
            rd,
            rd_at: i + 10,
        },
        i + 10 + rdlen,
    ))
}

fn rr_text(m: &[u8], r: &Rr, d: Dialect) -> String {
    let target = |at: usize| name(m, at).map(|(l, _)| dotted(&l));
    let val = match (r.t, d) {
        (32, Dialect::Nbns) => {
            let a: Vec<Ipv4Addr> =
                r.rd.chunks_exact(6)
                    .take(8)
                    .filter_map(|c| v4(c, 2))
                    .collect();
            Some(join(&a, 4))
        }
        (1, _) if r.rd.len() == 4 => v4(r.rd, 0).map(|a| a.to_string()),
        (28, _) if r.rd.len() == 16 => v6(r.rd, 0).map(|a| a.to_string()),
        (2 | 5 | 12, _) => target(r.rd_at),
        (15, _) => target(r.rd_at + 2),
        (33, _) => be16(r.rd, 4).and_then(|port| Some(format!("{}:{port}", target(r.rd_at + 6)?))),
        (16, _) => {
            let mut parts = Vec::new();
            let mut j = 0usize;
            while parts.len() < 8 {
                let Some(l) = byte(r.rd, j) else { break };
                let Some(s) = get(r.rd, j + 1, l as usize) else {
                    break;
                };
                parts.push(format!("\"{}\"", escape(s, 64)));
                j += 1 + l as usize;
            }
            Some(parts.join(" "))
        }
        _ => None,
    };
    format!(
        "{} {} {}",
        show_name(&r.labels, d),
        type_name(r.t, d),
        val.unwrap_or_else(|| format!("({} bytes)", r.rd.len()))
    )
}

fn dns(m: &[u8], d: Dialect, fl: &mut Flags) -> Option<String> {
    let flags = be16(m, 2)?;
    let (qd, an, ns, ar) = (be16(m, 4)?, be16(m, 6)?, be16(m, 8)?, be16(m, 10)?);
    let resp = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0x0F;
    let rcode = flags & 0x0F;
    let verb = match (d, opcode) {
        (_, 0) if resp => "response",
        (_, 0) => "query",
        (Dialect::Nbns, 5) => "registration",
        (Dialect::Nbns, 6) => "release",
        (Dialect::Nbns, 7) => "wait-for-ack",
        (Dialect::Nbns, 8 | 9) => "refresh",
        (Dialect::Nbns, 15) => "multi-homed registration",
        (_, 4) => "notify",
        (_, 5) => "update",
        _ => "message",
    };
    // A device answering for (or registering) a name claims it.
    let claims = resp || (d == Dialect::Nbns && opcode != 0);
    let mut i = 12usize;
    let mut qs = Vec::new();
    let mut whole = true;
    for _ in 0..qd {
        if qs.len() >= 16 {
            whole = false;
            break;
        }
        let Some((labels, next)) = name(m, i) else {
            whole = false;
            break;
        };
        let Some(qt) = be16(m, next) else {
            whole = false;
            break;
        };
        qs.push(format!("{} {}", type_name(qt, d), show_name(&labels, d)));
        i = next + 4;
    }
    let total = an as usize + ns as usize + ar as usize;
    let (mut rrs, mut parsed, mut hidden) = (Vec::new(), 0usize, 0usize);
    if whole {
        for _ in 0..total.min(32) {
            let Some((r, next)) = rr(m, i) else { break };
            i = next;
            parsed += 1;
            if r.t == 41 {
                continue; // EDNS OPT pseudo-record
            }
            if claims && is_wpad(&r.labels, d) {
                fl.add("wpad");
            }
            if rrs.len() < 10 {
                rrs.push(rr_text(m, &r, d));
            } else {
                hidden += 1;
            }
        }
    }
    hidden += total.saturating_sub(parsed);
    let mut t = format!("{} {verb}", d.name());
    if !qs.is_empty() && (rrs.is_empty() || !resp) {
        let _ = write!(t, " {}", qs.join(", "));
    }
    if !rrs.is_empty() {
        let _ = write!(t, ": {}", rrs.join(", "));
    }
    if hidden > 0 {
        let _ = write!(t, " (+{hidden} more records)");
    }
    if resp && rcode != 0 {
        let rc = match rcode {
            1 => "FORMERR".to_string(),
            2 => "SERVFAIL".into(),
            3 => "NXDOMAIN".into(),
            4 => "NOTIMP".into(),
            5 => "REFUSED".into(),
            _ => format!("rcode {rcode}"),
        };
        let _ = write!(t, " ({rc})");
    }
    if !whole {
        t.push_str(" (truncated)");
    }
    Some(t)
}

// --------------------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    const GADGET: [u8; 6] = [0x02, 0x1a, 0x11, 0x00, 0x00, 0x01];

    fn eth(et: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend(GADGET);
        f.extend(et.to_be_bytes());
        f.extend(payload);
        f
    }

    fn ip4(proto: u8, src: [u8; 4], dst: [u8; 4], body: &[u8]) -> Vec<u8> {
        let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
        h.extend(src);
        h.extend(dst);
        let tl = (20 + body.len()) as u16;
        h[2..4].copy_from_slice(&tl.to_be_bytes());
        h.extend(body);
        h
    }

    fn ip6(nh: u8, src: &str, dst: &str, body: &[u8]) -> Vec<u8> {
        let mut h = vec![0x60, 0, 0, 0];
        h.extend((body.len() as u16).to_be_bytes());
        h.push(nh);
        h.push(255);
        h.extend(src.parse::<Ipv6Addr>().unwrap().octets());
        h.extend(dst.parse::<Ipv6Addr>().unwrap().octets());
        h.extend(body);
        h
    }

    fn udp(sp: u16, dp: u16, body: &[u8]) -> Vec<u8> {
        let mut u = Vec::new();
        u.extend(sp.to_be_bytes());
        u.extend(dp.to_be_bytes());
        u.extend(((8 + body.len()) as u16).to_be_bytes());
        u.extend([0, 0]);
        u.extend(body);
        u
    }

    fn dhcp(op: u8, yiaddr: [u8; 4], opts: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 236];
        b[0] = op;
        b[1] = 1;
        b[2] = 6;
        b[16..20].copy_from_slice(&yiaddr);
        b[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
        b.extend([0x63, 0x82, 0x53, 0x63]);
        b.extend(opts);
        b.push(255);
        b
    }

    fn v4frame(proto: u8, body: &[u8]) -> Vec<u8> {
        eth(
            0x0800,
            &ip4(proto, [192, 168, 7, 1], [192, 168, 7, 2], body),
        )
    }

    fn poisontap_offer() -> Vec<u8> {
        let opts = [
            53, 1, 2, // OFFER
            54, 4, 192, 168, 7, 1, // server
            3, 4, 192, 168, 7, 1, // router
            6, 4, 192, 168, 7, 1, // DNS
            51, 4, 0, 0, 0x0e, 0x10, // lease 3600
            121, 12, 1, 0, 192, 168, 7, 1, 1, 128, 192, 168, 7, 1, // 0/1 + 128/1
            249, 12, 1, 0, 192, 168, 7, 1, 1, 128, 192, 168, 7, 1, // same, Microsoft
        ];
        let body = udp(67, 68, &dhcp(2, [192, 168, 7, 2], &opts));
        eth(0x0800, &ip4(17, [192, 168, 7, 1], [255; 4], &body))
    }

    fn ra_frame(lifetime: u16) -> Vec<u8> {
        let mut b = vec![134, 0, 0, 0, 64, 0];
        b.extend(lifetime.to_be_bytes());
        b.extend([0; 8]);
        b.extend([1, 1]);
        b.extend(GADGET);
        // prefix 2001:db8:1::/64, on-link + autoconf
        b.extend([
            3, 4, 64, 0xC0, 0, 0, 0x0e, 0x10, 0, 0, 0x0e, 0x10, 0, 0, 0, 0,
        ]);
        b.extend("2001:db8:1::".parse::<Ipv6Addr>().unwrap().octets());
        // RDNSS 2001:db8::53
        b.extend([25, 3, 0, 0, 0, 0, 0x07, 0x08]);
        b.extend("2001:db8::53".parse::<Ipv6Addr>().unwrap().octets());
        // routes ::/1 and 8000::/1
        b.extend([24, 2, 1, 0x08, 0, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0]);
        b.extend([24, 2, 1, 0x08, 0, 0, 0x07, 0x08, 0x80, 0, 0, 0, 0, 0, 0, 0]);
        eth(0x86DD, &ip6(58, "fe80::1", "ff02::1", &b))
    }

    fn dns_query() -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        m.extend(b"\x07example\x03com\x00");
        m.extend([0, 1, 0, 1]);
        m
    }

    fn nb_encode(n: &str, suffix: u8) -> Vec<u8> {
        let mut raw = [b' '; 16];
        raw[..n.len()].copy_from_slice(n.as_bytes());
        raw[15] = suffix;
        let mut v = vec![32u8];
        for c in raw {
            v.push(b'A' + (c >> 4));
            v.push(b'A' + (c & 0x0F));
        }
        v.push(0);
        v
    }

    /// Text is printable ASCII and within the cap.
    fn clean(s: &Summary) {
        assert!(s.text.len() <= MAX_TEXT, "{}", s.text.len());
        assert!(
            s.text.bytes().all(|c| (0x20..=0x7E).contains(&c)),
            "{:?}",
            s.text
        );
    }

    #[test]
    fn poisontap_dhcp_offer() {
        let s = summarize(&poisontap_offer());
        assert_eq!(s.proto, "DHCP");
        assert_eq!(
            s.text,
            "DHCP OFFER 192.168.7.2 from 192.168.7.1, router 192.168.7.1, DNS 192.168.7.1, \
             lease 3600 s, routes 0.0.0.0/1 128.0.0.0/1 via 192.168.7.1"
        );
        assert_eq!(
            s.flags,
            vec!["dhcp-offer", "default-route", "dns-server", "route-hijack"]
        );
    }

    #[test]
    fn dhcp_wpad_broad_mask_and_split_routes() {
        let mut opts = vec![53, 1, 5, 1, 4, 128, 0, 0, 0];
        opts.extend([252, 23]);
        opts.extend(b"http://1.0.0.1/wpad.dat");
        // /2 routes (more-specific-than-default split) via two routers; the 4th is cut short
        opts.extend([
            121, 20, 2, 0, 1, 0, 0, 1, 2, 64, 1, 0, 0, 1, 2, 128, 1, 0, 0, 2, 2, 192,
        ]);
        let body = udp(67, 68, &dhcp(2, [1, 0, 0, 10], &opts));
        let s = summarize(&eth(0x0800, &ip4(17, [1, 0, 0, 1], [255; 4], &body)));
        assert_eq!(s.proto, "DHCP");
        assert!(
            s.text.starts_with("DHCP ACK 1.0.0.10 from 1.0.0.1"),
            "{}",
            s.text
        );
        assert!(s.text.contains("mask 128.0.0.0 (/1)"), "{}", s.text);
        assert!(
            s.text.contains("WPAD \"http://1.0.0.1/wpad.dat\""),
            "{}",
            s.text
        );
        assert!(
            s.text
                .contains("routes 0.0.0.0/2 64.0.0.0/2 via 1.0.0.1, 128.0.0.0/2 via 1.0.0.2"),
            "{}",
            s.text
        );
        for f in ["dhcp-offer", "route-hijack", "wpad"] {
            assert!(s.flags.contains(&f), "{f} {:?}", s.flags);
        }
        assert!(!s.flags.contains(&"default-route"));
        // An option longer than what is left: what came before is kept.
        let body = udp(
            67,
            68,
            &dhcp(2, [1, 0, 0, 10], &[53, 1, 2, 6, 10, 1, 2, 3, 4]),
        );
        let s = summarize(&eth(0x0800, &ip4(17, [1, 0, 0, 1], [255; 4], &body)));
        assert_eq!(
            s.text,
            "DHCP OFFER 1.0.0.10 from 1.0.0.1 (options truncated)"
        );
        assert_eq!(s.flags, vec!["dhcp-offer"]);
    }

    #[test]
    fn dhcp_discover_from_gadget_is_not_a_signal() {
        let mut opts = vec![53, 1, 1, 12, 11];
        opts.extend(b"raspberrypi");
        opts.extend([50, 4, 192, 168, 7, 2]);
        let body = udp(68, 67, &dhcp(1, [0; 4], &opts));
        let s = summarize(&eth(0x0800, &ip4(17, [0; 4], [255; 4], &body)));
        assert_eq!(
            s.text,
            "DHCP DISCOVER 192.168.7.2 from 02:00:00:00:00:09 (host \"raspberrypi\")"
        );
        assert!(s.flags.is_empty());
        // Not DHCP at all on the DHCP ports: still described, marked malformed.
        let s = summarize(&v4frame(17, &udp(68, 67, b"hello")));
        assert_eq!(s.proto, "UDP");
        assert!(s.text.ends_with("(malformed DHCP)"), "{}", s.text);
    }

    #[test]
    fn rogue_router_advertisement() {
        let s = summarize(&ra_frame(1800));
        assert_eq!(s.proto, "ICMPv6");
        assert!(
            s.text
                .starts_with("ICMPv6 router advertisement from fe80::1: router lifetime 1800 s"),
            "{}",
            s.text
        );
        for part in [
            "prefix 2001:db8:1::/64 autoconf on-link",
            "route ::/1 lifetime 1800 s",
            "route 8000::/1 lifetime 1800 s",
            "DNS 2001:db8::53",
            "router MAC 02:1a:11:00:00:01",
        ] {
            assert!(s.text.contains(part), "{part}: {}", s.text);
        }
        assert_eq!(
            s.flags,
            vec!["rogue-ra", "default-route", "dns-server", "route-hijack"]
        );
        let s = summarize(&ra_frame(0));
        assert!(!s.flags.contains(&"default-route"), "{:?}", s.flags);
        assert!(s.flags.contains(&"rogue-ra"));
    }

    #[test]
    fn neighbor_discovery() {
        let mut ns = vec![135, 0, 0, 0, 0, 0, 0, 0];
        ns.extend("fe80::2".parse::<Ipv6Addr>().unwrap().octets());
        ns.extend([1, 1]);
        ns.extend(GADGET);
        let s = summarize(&eth(0x86DD, &ip6(58, "fe80::1", "ff02::1:ff00:2", &ns)));
        assert_eq!(
            s.text,
            "ICMPv6 neighbor solicitation: who has fe80::2? (from 02:1a:11:00:00:01), \
             fe80::1 -> ff02::1:ff00:2"
        );
        let s = summarize(&eth(0x86DD, &ip6(58, "::", "ff02::1:ff00:2", &ns)));
        assert!(s.text.contains("(duplicate address check)"), "{}", s.text);
        let mut na = vec![136, 0, 0, 0, 0xA0, 0, 0, 0];
        na.extend("fe80::1".parse::<Ipv6Addr>().unwrap().octets());
        na.extend([2, 1]);
        na.extend(GADGET);
        // behind a hop-by-hop header, to walk extension headers
        let mut hbh = vec![58, 0, 5, 2, 0, 0, 1, 0];
        hbh.extend(&na);
        let s = summarize(&eth(0x86DD, &ip6(0, "fe80::1", "ff02::1", &hbh)));
        assert_eq!(s.proto, "ICMPv6");
        assert!(
            s.text.starts_with(
                "ICMPv6 neighbor advertisement: fe80::1 is at 02:1a:11:00:00:01 [router,override]"
            ),
            "{}",
            s.text
        );
        assert!(s.flags.is_empty());
    }

    #[test]
    fn dhcpv6_advertise() {
        let mut m = vec![2, 0xaa, 0xbb, 0xcc];
        m.extend([0, 1, 0, 4, 1, 2, 3, 4]); // client id
        let mut iaaddr = vec![0, 5, 0, 24];
        iaaddr.extend("2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        iaaddr.extend([0, 0, 0x0e, 0x10, 0, 0, 0x1c, 0x20]);
        m.extend([0, 3]);
        m.extend(((12 + iaaddr.len()) as u16).to_be_bytes());
        m.extend([0; 12]);
        m.extend(&iaaddr);
        m.extend([0, 23, 0, 16]);
        m.extend("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        m.extend([0, 24, 0, 5, 3, b'l', b'a', b'n', 0]);
        let s = summarize(&eth(
            0x86DD,
            &ip6(17, "fe80::1", "fe80::2", &udp(547, 546, &m)),
        ));
        assert_eq!(s.proto, "DHCPv6");
        assert_eq!(
            s.text,
            "DHCPv6 ADVERTISE, address 2001:db8::2, DNS 2001:db8::1, domain lan"
        );
        assert_eq!(s.flags, vec!["dns-server", "dhcp-offer"]);
        let s = summarize(&eth(
            0x86DD,
            &ip6(17, "fe80::2", "ff02::1:2", &udp(546, 547, &[1, 0, 0, 1])),
        ));
        assert_eq!(s.text, "DHCPv6 SOLICIT");
        assert!(s.flags.is_empty());
    }

    #[test]
    fn dns_query_and_compressed_answer() {
        let s = summarize(&v4frame(17, &udp(40000, 53, &dns_query())));
        assert_eq!(s.proto, "DNS");
        assert_eq!(s.text, "DNS query A example.com");
        let mut m = dns_query();
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 1; // one answer
        m.extend([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        let s = summarize(&v4frame(17, &udp(53, 40000, &m)));
        assert_eq!(s.text, "DNS response: example.com A 93.184.216.34");
        assert!(s.flags.is_empty());
        // A pointer to itself (a loop) and a forward pointer: refused, nothing hangs.
        let mut bad = m.clone();
        let at = bad.len() - 16;
        bad[at] = 0xC0;
        bad[at + 1] = at as u8;
        let s = summarize(&v4frame(17, &udp(53, 40000, &bad)));
        assert_eq!(s.text, "DNS response A example.com (+1 more records)");
        bad[at + 1] = 0xF0;
        clean(&summarize(&v4frame(17, &udp(53, 40000, &bad))));
        // NXDOMAIN
        let mut nx = dns_query();
        nx[2] = 0x81;
        nx[3] = 0x83;
        let s = summarize(&v4frame(17, &udp(53, 40000, &nx)));
        assert_eq!(s.text, "DNS response A example.com (NXDOMAIN)");
    }

    #[test]
    fn mdns_announcement() {
        let mut m = vec![0, 0, 0x84, 0x00, 0, 0, 0, 3, 0, 0, 0, 0];
        // _http._tcp.local PTR pi._http._tcp.local
        m.extend(b"\x05_http\x04_tcp\x05local\x00");
        m.extend([0, 12, 0, 1, 0, 0, 0x11, 0x94, 0, 5]);
        m.extend(b"\x02pi\xC0\x0C");
        // pi._http._tcp.local TXT "path=/\x1b"
        m.extend([0xC0, 40, 0, 16, 0x80, 1, 0, 0, 0x11, 0x94, 0, 8, 7]);
        m.extend(b"path=/\x1b");
        // pi.local A 192.168.7.1 (name: "pi" + pointer to "local")
        m.extend(b"\x02pi\xC0\x17");
        m.extend([0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 7, 1]);
        let s = summarize(&eth(
            0x0800,
            &ip4(17, [192, 168, 7, 1], [224, 0, 0, 251], &udp(5353, 5353, &m)),
        ));
        assert_eq!(s.proto, "mDNS");
        assert_eq!(
            s.text,
            "mDNS response: _http._tcp.local PTR pi._http._tcp.local, \
             pi._http._tcp.local TXT \"path=/\\x1b\", pi.local A 192.168.7.1"
        );
        clean(&s);
    }

    #[test]
    fn llmnr_and_nbns_wpad_answers() {
        let mut m = vec![0, 7, 0x80, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
        m.extend(b"\x04wpad\x00");
        m.extend([
            0, 1, 0, 1, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 168, 7, 1,
        ]);
        let s = summarize(&eth(
            0x0800,
            &ip4(
                17,
                [192, 168, 7, 1],
                [192, 168, 7, 2],
                &udp(5355, 50000, &m),
            ),
        ));
        assert_eq!(s.proto, "LLMNR");
        assert_eq!(s.text, "LLMNR response: wpad A 192.168.7.1");
        assert_eq!(s.flags, vec!["wpad"]);
        // The query for it is not a signal.
        m[2] = 0;
        m[7] = 0;
        m.truncate(12 + 6 + 4);
        let s = summarize(&v4frame(17, &udp(50000, 5355, &m)));
        assert_eq!(s.text, "LLMNR query A wpad");
        assert!(s.flags.is_empty());

        let mut q = vec![0x80, 0x01, 0x01, 0x10, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend(nb_encode("WPAD", 0));
        q.extend([0, 0x20, 0, 1]);
        let s = summarize(&v4frame(17, &udp(137, 137, &q)));
        assert_eq!(s.proto, "NBNS");
        assert_eq!(s.text, "NBNS query NB WPAD<00>");
        assert!(s.flags.is_empty());
        let mut r = vec![0x80, 0x01, 0x85, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        r.extend(nb_encode("WPAD", 0));
        r.extend([0, 0x20, 0, 1, 0, 0, 0, 30, 0, 6, 0, 0, 192, 168, 7, 1]);
        let s = summarize(&v4frame(17, &udp(137, 137, &r)));
        assert_eq!(s.text, "NBNS response: WPAD<00> NB 192.168.7.1");
        assert_eq!(s.flags, vec!["wpad"]);
    }

    #[test]
    fn arp_tcp_icmp_vlan_lldp_and_fallbacks() {
        let mut a = vec![0, 1, 8, 0, 6, 4, 0, 1];
        a.extend(GADGET);
        a.extend([192, 168, 7, 1, 0, 0, 0, 0, 0, 0, 192, 168, 7, 2]);
        let s = summarize(&eth(0x0806, &a));
        assert_eq!(s.proto, "ARP");
        assert_eq!(
            s.text,
            "ARP who has 192.168.7.2? tell 192.168.7.1 (02:1a:11:00:00:01)"
        );
        let mut tagged = vec![0, 5, 0x08, 0x06];
        tagged.extend(&a);
        let s = summarize(&eth(0x8100, &tagged));
        assert!(s.text.starts_with("vlan 5: ARP who has"), "{}", s.text);

        let syn = [
            4, 0xd2, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ];
        let s = summarize(&v4frame(6, &syn));
        assert_eq!(
            s.text,
            "TCP 192.168.7.1:1234 -> 192.168.7.2:80 [SYN], 0 bytes"
        );
        let s = summarize(&v4frame(1, &[8, 0, 0, 0, 0, 1, 0, 1]));
        assert_eq!(s.text, "ICMP echo request, 192.168.7.1 -> 192.168.7.2");
        let s = summarize(&v4frame(17, &udp(5000, 1900, b"M-SEARCH")));
        assert_eq!(
            s.text,
            "UDP 192.168.7.1:5000 -> 192.168.7.2:1900, 8 bytes (SSDP)"
        );

        let mut l = vec![0x02, 0x07, 4];
        l.extend(GADGET);
        l.extend([0x04, 0x05, 5, b'u', b's', b'b', b'0', 0x06, 0x02, 0, 120]);
        l.extend([0x0A, 0x05, b'p', b'i', 0x1b, b'[', b'm', 0, 0]);
        let s = summarize(&eth(0x88CC, &l));
        assert_eq!(s.proto, "LLDP");
        assert_eq!(s.text, "LLDP from \"pi\\x1b[m\", port \"usb0\"");

        let s = summarize(&eth(0x88B5, &[1, 2, 3]));
        assert_eq!(s.proto, "ETH");
        assert_eq!(
            s.text,
            "Ethernet 02:1a:11:00:00:01 -> ff:ff:ff:ff:ff:ff, type 0x88b5, 3 bytes"
        );
        let s = summarize(&eth(38, &[0x42, 0x42, 3]));
        assert_eq!(s.proto, "802.3");
        assert!(s.text.contains("(STP)"), "{}", s.text);
        assert_eq!(summarize(&[1, 2, 3]).text, "runt frame, 3 bytes");
        assert_eq!(summarize(&[]).text, "runt frame, 0 bytes");
        // IPv4 header that lies about itself
        let s = summarize(&eth(0x0800, &[0x4F, 0, 0, 20]));
        assert!(
            s.text.contains("IPv4, malformed or truncated"),
            "{}",
            s.text
        );
        // IPv6 fragment (not the first): not decoded further
        let s = summarize(&eth(
            0x86DD,
            &ip6(
                44,
                "fe80::1",
                "fe80::2",
                &[17, 0, 0, 0x10, 0, 0, 0, 1, 1, 2],
            ),
        ));
        assert_eq!(
            s.text,
            "IPv6 fe80::1 -> fe80::2, fragment of UDP, offset 16"
        );
    }

    #[test]
    fn escape_keeps_only_printable_ascii() {
        assert_eq!(
            escape(b"a\\b\"c\td\r\n\x1b\xff\x7f", 64),
            "a\\\\b\\\"c\\td\\r\\n\\x1b\\xff\\x7f"
        );
        assert_eq!(escape(b"abcdef", 3), "abc...");
        let long = summarize(&v4frame(
            17,
            &udp(
                67,
                68,
                &dhcp(2, [1, 1, 1, 1], &{
                    let mut o = vec![53, 1, 2];
                    for code in [252, 252, 114] {
                        o.extend([code, 250]);
                        o.extend([0xffu8; 250]);
                    }
                    o
                }),
            ),
        ));
        clean(&long);
        assert!(long.text.ends_with("..."));
    }

    /// Every prefix of every sample frame, every byte set to 0x00 and 0xFF, and random
    /// frames (some with real headers in front): no panic, clean text.
    #[test]
    fn truncated_mutated_and_random_frames() {
        let mut ns = vec![135, 0, 0, 0, 0, 0, 0, 0];
        ns.extend([0xfe; 16]);
        ns.extend([1, 1, 1, 2, 3, 4, 5, 6]);
        let samples = vec![
            poisontap_offer(),
            ra_frame(1800),
            v4frame(17, &udp(40000, 53, &dns_query())),
            v4frame(
                17,
                &udp(137, 137, &{
                    let mut q = vec![0, 1, 0x85, 0, 0, 1, 0, 1, 0, 0, 0, 0];
                    q.extend(nb_encode("WPAD", 0));
                    q.extend([
                        0, 0x20, 0, 1, 0xC0, 0x0C, 0, 0x20, 0, 1, 0, 0, 0, 1, 0, 6, 0, 0, 1, 2, 3,
                        4,
                    ]);
                    q
                }),
            ),
            eth(0x86DD, &ip6(58, "fe80::1", "ff02::1", &ns)),
            eth(
                0x86DD,
                &ip6(
                    17,
                    "fe80::1",
                    "fe80::2",
                    &udp(
                        547,
                        546,
                        &[
                            2, 0, 0, 0, 0, 3, 0, 40, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0,
                            24, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0, 0, 0, 1,
                            0, 0, 0, 1,
                        ],
                    ),
                ),
            ),
        ];
        let mut n = 0u32;
        for f in &samples {
            for len in 0..=f.len() {
                clean(&summarize(&f[..len]));
                n += 1;
            }
            for i in 0..f.len() {
                for v in [0x00, 0xFF, 0xC0] {
                    let mut g = f.clone();
                    g[i] = v;
                    clean(&summarize(&g));
                    n += 1;
                }
            }
        }
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for k in 0..4000 {
            let len = (rnd() % 700) as usize;
            let mut f: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
            // Most of them get believable headers so the deeper parsers see garbage too.
            let base = &samples[k % samples.len()];
            let keep = (rnd() as usize % base.len()).min(f.len());
            f[..keep].copy_from_slice(&base[..keep]);
            clean(&summarize(&f));
            n += 1;
        }
        assert!(n > 7_000, "{n}");
    }
}
