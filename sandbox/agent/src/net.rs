//! One-line summaries of Ethernet frames from a USB network adapter (RNDIS, CDC ECM/NCM/EEM)
//! and the single DHCPDISCOVER the agent sends to draw out a PoisonTap-style DHCP server.
//! Every frame is hostile: all parsing is bounds-checked and bounded.

/// Locally administered, so it can't be a real vendor's ("NSBU" in the low bytes).
pub const FAKE_MAC: [u8; 6] = [0x02, 0x4E, 0x53, 0x42, 0x55, 0x01];
pub const DISCOVER_XID: u32 = 0x4E53_4255;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub proto: &'static str,
    pub text: String,
    pub flags: Vec<&'static str>,
}

fn sum(proto: &'static str, text: String) -> Summary {
    Summary {
        proto,
        text,
        flags: Vec::new(),
    }
}

fn be16(b: &[u8], o: usize) -> u16 {
    match b.get(o..o + 2) {
        Some(s) => u16::from_be_bytes([s[0], s[1]]),
        None => 0,
    }
}

fn be32(b: &[u8], o: usize) -> u32 {
    match b.get(o..o + 4) {
        Some(s) => u32::from_be_bytes([s[0], s[1], s[2], s[3]]),
        None => 0,
    }
}

pub fn mac(b: &[u8]) -> String {
    b.iter()
        .take(6)
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn ip4(b: &[u8]) -> String {
    match b.get(..4) {
        Some(a) => format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
        None => "?".into(),
    }
}

pub fn ip6(b: &[u8]) -> String {
    if b.len() < 16 {
        return "?".into();
    }
    let g: Vec<u16> = (0..8).map(|i| be16(b, 2 * i)).collect();
    let (mut best_s, mut best_l, mut i) = (0, 0, 0);
    while i < 8 {
        if g[i] == 0 {
            let s = i;
            while i < 8 && g[i] == 0 {
                i += 1;
            }
            if i - s > best_l {
                best_s = s;
                best_l = i - s;
            }
        } else {
            i += 1;
        }
    }
    let j = |s: &[u16]| {
        s.iter()
            .map(|x| format!("{x:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    if best_l < 2 {
        j(&g)
    } else {
        format!("{}::{}", j(&g[..best_s]), j(&g[best_s + best_l..]))
    }
}

/// Printable text from device bytes, at most `max` bytes shown.
fn text(b: &[u8], max: usize) -> String {
    crate::proto::escape(&b[..b.len().min(max)])
}

pub fn summarize(f: &[u8]) -> Summary {
    if f.len() < 14 {
        return sum("ETH", format!("runt frame of {} bytes", f.len()));
    }
    let (dst, src) = (&f[0..6], &f[6..12]);
    let mut et = be16(f, 12);
    let mut off = 14;
    let mut vlan = String::new();
    if (et == 0x8100 || et == 0x88A8) && f.len() >= 18 {
        vlan = format!("vlan {} ", be16(f, 14) & 0xFFF);
        et = be16(f, 16);
        off = 18;
    }
    let p = &f[off..];
    let mut s = match et {
        0x0806 => arp(p),
        0x0800 => ipv4(p),
        0x86DD => ipv6(p),
        0x88CC => sum(
            "LLDP",
            format!("{} > {} link layer discovery", mac(src), mac(dst)),
        ),
        0x888E => sum(
            "EAPOL",
            format!("{} > {} 802.1X authentication", mac(src), mac(dst)),
        ),
        t if t < 0x0600 => sum(
            "LLC",
            format!(
                "{} > {} 802.3 length {t} dsap {:02x} ssap {:02x}",
                mac(src),
                mac(dst),
                p.first().copied().unwrap_or(0),
                p.get(1).copied().unwrap_or(0)
            ),
        ),
        t => sum(
            "ETH",
            format!(
                "{} > {} ethertype 0x{t:04x}, {} bytes",
                mac(src),
                mac(dst),
                f.len()
            ),
        ),
    };
    if !vlan.is_empty() {
        s.text.insert_str(0, &vlan);
    }
    if dst == [0xFF; 6] {
        s.flags.push("broadcast");
    }
    s
}

fn arp(b: &[u8]) -> Summary {
    if b.len() < 28 || b[4] != 6 || b[5] != 4 {
        return sum("ARP", format!("ARP (not Ethernet/IPv4, {} bytes)", b.len()));
    }
    let (sha, spa, tpa) = (&b[8..14], &b[14..18], &b[24..28]);
    let t = match be16(b, 6) {
        1 if spa == tpa => format!("announce {} is-at {}", ip4(spa), mac(sha)),
        1 => format!("who-has {} tell {} ({})", ip4(tpa), ip4(spa), mac(sha)),
        2 => format!("{} is-at {} (to {})", ip4(spa), mac(sha), ip4(tpa)),
        op => format!("op {op} from {} ({})", ip4(spa), mac(sha)),
    };
    let mut s = sum("ARP", t);
    s.flags.push("arp");
    s
}

fn ipv4(b: &[u8]) -> Summary {
    if b.len() < 20 || b[0] >> 4 != 4 {
        return sum("IPv4", format!("malformed IPv4 ({} bytes)", b.len()));
    }
    let ihl = usize::from(b[0] & 15) * 4;
    if ihl < 20 || ihl > b.len() {
        return sum("IPv4", "malformed IPv4 header".into());
    }
    let total = usize::from(be16(b, 2));
    let end = if total >= ihl {
        total.min(b.len())
    } else {
        b.len()
    };
    let (src, dst) = (ip4(&b[12..16]), ip4(&b[16..20]));
    let proto = b[9];
    if be16(b, 6) & 0x1FFF != 0 {
        return sum("IPv4", format!("{src} > {dst} fragment, proto {proto}"));
    }
    let p = &b[ihl..end];
    match proto {
        1 => icmp(p, &src, &dst),
        6 => tcp(p, &src, &dst),
        17 => udp(p, &src, &dst),
        2 => sum(
            "IGMP",
            format!(
                "{src} > {dst} IGMP type 0x{:02x}",
                p.first().copied().unwrap_or(0)
            ),
        ),
        n => sum(
            "IPv4",
            format!("{src} > {dst} protocol {n}, {} bytes", p.len()),
        ),
    }
}

fn icmp(p: &[u8], src: &str, dst: &str) -> Summary {
    let (t, c) = (
        p.first().copied().unwrap_or(0),
        p.get(1).copied().unwrap_or(0),
    );
    let what = match t {
        0 => "echo reply".to_string(),
        3 => format!("destination unreachable (code {c})"),
        5 => "redirect".to_string(),
        8 => "echo request".to_string(),
        11 => "time exceeded".to_string(),
        _ => format!("type {t} code {c}"),
    };
    let mut s = sum("ICMP", format!("{src} > {dst} {what}"));
    if t == 5 {
        s.flags.push("redirect");
    }
    s
}

fn tcp_flags(f: u8) -> String {
    let names = [
        (0x02, "SYN"),
        (0x10, "ACK"),
        (0x01, "FIN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x20, "URG"),
    ];
    names
        .iter()
        .filter(|(b, _)| f & b != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(",")
}

fn tcp(p: &[u8], src: &str, dst: &str) -> Summary {
    if p.len() < 20 {
        return sum("TCP", format!("{src} > {dst} short TCP header"));
    }
    let (sp, dp) = (be16(p, 0), be16(p, 2));
    let doff = (usize::from(p[12] >> 4) * 4).clamp(20, p.len());
    let data = &p[doff..];
    let mut s = sum(
        "TCP",
        format!(
            "{src}:{sp} > {dst}:{dp} [{}] len {}",
            tcp_flags(p[13]),
            data.len()
        ),
    );
    const HTTP: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"CONNECT ",
        b"OPTIONS ",
        b"HTTP/1.",
        b"DELETE ",
    ];
    if HTTP.iter().any(|m| data.starts_with(m)) {
        let line_end = data
            .iter()
            .position(|&c| c == b'\r' || c == b'\n')
            .unwrap_or(data.len());
        s.proto = "HTTP";
        s.text
            .push_str(&format!(" | {}", text(&data[..line_end], 160)));
        s.flags.push("http");
    }
    s
}

fn udp(p: &[u8], src: &str, dst: &str) -> Summary {
    if p.len() < 8 {
        return sum("UDP", format!("{src} > {dst} short UDP header"));
    }
    let (sp, dp) = (be16(p, 0), be16(p, 2));
    let ulen = usize::from(be16(p, 4));
    let data = &p[8..if ulen >= 8 {
        ulen.min(p.len())
    } else {
        p.len()
    }];
    let port = |n: u16| sp == n || dp == n;
    let head = format!("{src}:{sp} > {dst}:{dp}");
    if port(67) || port(68) {
        return dhcp(data, src);
    }
    let dns_kind = if port(53) {
        Some("DNS")
    } else if port(5353) {
        Some("MDNS")
    } else if port(5355) {
        Some("LLMNR")
    } else if port(137) {
        Some("NBNS")
    } else {
        None
    };
    if let Some(k) = dns_kind {
        let (t, flags) = dns(data);
        let mut s = sum(k, format!("{head} {t}"));
        s.flags = flags;
        return s;
    }
    if port(1900) {
        let end = data
            .iter()
            .position(|&c| c == b'\r' || c == b'\n')
            .unwrap_or(data.len());
        return sum("SSDP", format!("{head} {}", text(&data[..end], 120)));
    }
    if port(123) {
        return sum(
            "NTP",
            format!(
                "{head} NTP mode {}",
                data.first().map(|b| b & 7).unwrap_or(0)
            ),
        );
    }
    if port(546) || port(547) {
        return dhcp6(data, &head);
    }
    sum("UDP", format!("{head} len {}", data.len()))
}

fn dhcp_type(t: u8) -> String {
    match t {
        1 => "DISCOVER".into(),
        2 => "OFFER".into(),
        3 => "REQUEST".into(),
        4 => "DECLINE".into(),
        5 => "ACK".into(),
        6 => "NAK".into(),
        7 => "RELEASE".into(),
        8 => "INFORM".into(),
        n => format!("type {n}"),
    }
}

fn ip_list(v: &[u8]) -> String {
    v.chunks_exact(4)
        .take(8)
        .map(ip4)
        .collect::<Vec<_>>()
        .join(",")
}

/// RFC 3442 classless static routes (option 121, and Microsoft's 249).
fn routes(v: &[u8]) -> String {
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() && out.len() < 16 {
        let width = v[i];
        if width > 32 {
            out.push(format!("bad width {width}"));
            break;
        }
        let n = usize::from(width).div_ceil(8);
        let Some(dest) = v.get(i + 1..i + 1 + n) else {
            break;
        };
        let Some(gw) = v.get(i + 1 + n..i + 5 + n) else {
            break;
        };
        let mut d = [0u8; 4];
        d[..n].copy_from_slice(dest);
        out.push(format!("{}/{width} via {}", ip4(&d), ip4(gw)));
        i += 5 + n;
    }
    out.join(", ")
}

fn dhcp(d: &[u8], src_ip: &str) -> Summary {
    if d.len() < 240 || d[236..240] != [99, 130, 83, 99] {
        return sum(
            "DHCP",
            format!("BOOTP without DHCP options ({} bytes)", d.len()),
        );
    }
    let op = d[0];
    let mut opts: Vec<(u8, &[u8])> = Vec::new();
    let mut i = 240;
    while i < d.len() && opts.len() < 128 {
        let code = d[i];
        if code == 0 {
            i += 1;
            continue;
        }
        if code == 255 {
            break;
        }
        let Some(&l) = d.get(i + 1) else { break };
        let Some(v) = d.get(i + 2..i + 2 + usize::from(l)) else {
            break;
        };
        opts.push((code, v));
        i += 2 + usize::from(l);
    }
    let get = |c: u8| opts.iter().find(|(k, _)| *k == c).map(|(_, v)| *v);
    let mtype = get(53).and_then(|v| v.first().copied()).unwrap_or(0);
    let mut t = format!("{} xid {:08x}", dhcp_type(mtype), be32(d, 4));
    let mut s = sum("DHCP", String::new());
    s.flags.push("dhcp");
    if op == 2 {
        s.flags.push("dhcp-server");
        t.push_str(&format!(" you {}", ip4(&d[16..20])));
        let server = get(54).map(ip4).unwrap_or_else(|| src_ip.to_string());
        t.push_str(&format!(" server {server}"));
    } else {
        t.push_str(&format!(" client {}", mac(&d[28..34])));
    }
    if let Some(v) = get(1) {
        t.push_str(&format!(" mask {}", ip4(v)));
    }
    if let Some(v) = get(3) {
        t.push_str(&format!(" router {}", ip_list(v)));
        s.flags.push("router");
    }
    if let Some(v) = get(6) {
        t.push_str(&format!(" dns {}", ip_list(v)));
        s.flags.push("dns-server");
    }
    if let Some(v) = get(51) {
        t.push_str(&format!(" lease {}s", be32(v, 0)));
    }
    if let Some(v) = get(15) {
        t.push_str(&format!(" domain {}", text(v, 64)));
    }
    if let Some(v) = get(12) {
        t.push_str(&format!(" hostname {}", text(v, 64)));
    }
    let mut has_routes = false;
    for c in [121u8, 249] {
        if let Some(v) = get(c) {
            t.push_str(&format!(" routes({c}) {}", routes(v)));
            has_routes = true;
        }
    }
    if has_routes {
        s.flags.push("routes");
    }
    if let Some(v) = get(252) {
        t.push_str(&format!(" wpad {}", text(v, 160)));
        s.flags.push("wpad");
    }
    if let Some(v) = get(66) {
        t.push_str(&format!(" tftp {}", text(v, 64)));
    }
    if let Some(v) = get(67) {
        t.push_str(&format!(" bootfile {}", text(v, 64)));
    }
    s.text = t;
    s
}

fn dhcp6(d: &[u8], head: &str) -> Summary {
    let t = match d.first().copied().unwrap_or(0) {
        1 => "SOLICIT",
        2 => "ADVERTISE",
        3 => "REQUEST",
        7 => "REPLY",
        11 => "INFORMATION-REQUEST",
        _ => "message",
    };
    let mut s = sum("DHCPv6", format!("{head} {t}"));
    if matches!(d.first(), Some(2) | Some(7)) {
        s.flags.push("dhcp-server");
    }
    s
}

/// A DNS name at `off` (compression pointers followed, bounded). Returns the name and the
/// offset after it in the record.
fn dns_name(msg: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut next = None;
    let (mut jumps, mut total) = (0, 0usize);
    loop {
        let l = *msg.get(off)?;
        if l == 0 {
            off += 1;
            break;
        }
        if l & 0xC0 == 0xC0 {
            let p = (usize::from(l & 0x3F) << 8) | usize::from(*msg.get(off + 1)?);
            if next.is_none() {
                next = Some(off + 2);
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            off = p;
            continue;
        }
        if l & 0xC0 != 0 {
            return None;
        }
        let lab = msg.get(off + 1..off + 1 + usize::from(l))?;
        total += lab.len() + 1;
        if total > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for &c in lab {
            if c.is_ascii_graphic() && c != b'\\' && c != b'.' {
                name.push(c as char);
            } else {
                name.push_str(&format!("\\x{c:02X}"));
            }
        }
        off += 1 + usize::from(l);
    }
    Some((
        if name.is_empty() { ".".into() } else { name },
        next.unwrap_or(off),
    ))
}

fn qtype(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        32 => "NB".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        n => format!("TYPE{n}"),
    }
}

fn dns(d: &[u8]) -> (String, Vec<&'static str>) {
    if d.len() < 12 {
        return (format!("short DNS message ({} bytes)", d.len()), vec![]);
    }
    let flags = be16(d, 2);
    let response = flags & 0x8000 != 0;
    let rcode = flags & 15;
    let (qd, an) = (be16(d, 4), be16(d, 6));
    let mut off = 12;
    let mut questions = Vec::new();
    let mut names = Vec::new();
    for _ in 0..qd.min(4) {
        let Some((n, o)) = dns_name(d, off) else {
            break;
        };
        let t = be16(d, o);
        off = o + 4;
        questions.push(format!("{} {n}", qtype(t)));
        names.push(n);
    }
    let mut t = format!(
        "{} {}",
        if response { "response" } else { "query" },
        if questions.is_empty() {
            "(no question)".to_string()
        } else {
            questions.join(", ")
        }
    );
    if response {
        let mut answers = Vec::new();
        for _ in 0..an.min(8) {
            let Some((_, o)) = dns_name(d, off) else {
                break;
            };
            let (rt, rdlen) = (be16(d, o), usize::from(be16(d, o + 8)));
            let Some(rdata) = d.get(o + 10..o + 10 + rdlen) else {
                break;
            };
            answers.push(match rt {
                1 if rdlen == 4 => ip4(rdata),
                28 if rdlen == 16 => ip6(rdata),
                5 | 12 | 2 => dns_name(d, o + 10)
                    .map(|(n, _)| n)
                    .unwrap_or_else(|| "?".into()),
                n => format!("{} ({} bytes)", qtype(n), rdlen),
            });
            off = o + 10 + rdlen;
        }
        if !answers.is_empty() {
            t.push_str(&format!(" = {}", answers.join(", ")));
        }
        if rcode != 0 {
            t.push_str(&format!(
                " rcode {rcode}{}",
                if rcode == 3 { " (NXDOMAIN)" } else { "" }
            ));
        }
    }
    let mut f = vec![if response {
        "dns-response"
    } else {
        "dns-query"
    }];
    if names
        .iter()
        .any(|n| n.to_ascii_lowercase().starts_with("wpad"))
    {
        f.push("wpad");
    }
    (t, f)
}

fn ipv6(b: &[u8]) -> Summary {
    if b.len() < 40 || b[0] >> 4 != 6 {
        return sum("IPv6", format!("malformed IPv6 ({} bytes)", b.len()));
    }
    let plen = usize::from(be16(b, 4));
    let mut nh = b[6];
    let (src, dst) = (ip6(&b[8..24]), ip6(&b[24..40]));
    let mut p = &b[40..(40 + plen).min(b.len())];
    // Hop-by-hop options (MLD reports carry one): skip it.
    if nh == 0 && p.len() >= 8 {
        let hl = (usize::from(p[1]) + 1) * 8;
        nh = p[0];
        p = p.get(hl..).unwrap_or(&[]);
    }
    match nh {
        58 => icmp6(p, &src, &dst),
        17 => udp(p, &src, &dst),
        6 => tcp(p, &src, &dst),
        n => sum(
            "IPv6",
            format!("{src} > {dst} next header {n}, {} bytes", p.len()),
        ),
    }
}

fn icmp6(p: &[u8], src: &str, dst: &str) -> Summary {
    let t = p.first().copied().unwrap_or(0);
    let target = || p.get(8..24).map(ip6).unwrap_or_else(|| "?".into());
    match t {
        133 => sum("ICMPv6", format!("{src} > {dst} router solicitation")),
        134 => ra(p, src),
        135 => sum(
            "ICMPv6",
            format!("{src} > {dst} neighbor solicitation who-has {}", target()),
        ),
        136 => sum(
            "ICMPv6",
            format!("{src} > {dst} neighbor advertisement {}", target()),
        ),
        137 => {
            let mut s = sum("ICMPv6", format!("{src} > {dst} redirect to {}", target()));
            s.flags.push("redirect");
            s
        }
        143 => sum("ICMPv6", format!("{src} > {dst} multicast listener report")),
        128 => sum("ICMPv6", format!("{src} > {dst} echo request")),
        129 => sum("ICMPv6", format!("{src} > {dst} echo reply")),
        n => sum("ICMPv6", format!("{src} > {dst} type {n}")),
    }
}

/// Router advertisement: lifetime, M/O flags, prefixes, RDNSS, MTU.
fn ra(p: &[u8], src: &str) -> Summary {
    let mut s = sum("RA", String::new());
    s.flags.push("ipv6-ra");
    if p.len() < 16 {
        s.text = format!("router advertisement from {src} (short)");
        return s;
    }
    let mut t = format!("router advertisement from {src} lifetime {}s", be16(p, 6));
    if p[5] & 0x80 != 0 {
        t.push_str(" managed");
    }
    if p[5] & 0x40 != 0 {
        t.push_str(" other-config");
    }
    let mut off = 16;
    let mut n = 0;
    while off + 2 <= p.len() && n < 32 {
        n += 1;
        let (ot, ol) = (p[off], usize::from(p[off + 1]) * 8);
        if ol == 0 {
            break;
        }
        let Some(o) = p.get(off..off + ol) else { break };
        match ot {
            1 => t.push_str(&format!(" from-mac {}", mac(&o[2..]))),
            3 if ol >= 32 => t.push_str(&format!(" prefix {}/{}", ip6(&o[16..32]), o[2])),
            5 if ol >= 8 => t.push_str(&format!(" mtu {}", be32(o, 4))),
            25 if ol >= 24 => {
                let servers: Vec<String> = o[8..].chunks_exact(16).take(4).map(ip6).collect();
                t.push_str(&format!(" rdnss {}", servers.join(",")));
                if !s.flags.contains(&"dns-server") {
                    s.flags.push("dns-server");
                }
            }
            31 => t.push_str(" dnssl"),
            24 => t.push_str(" route-info"),
            _ => {}
        }
        off += ol;
    }
    s.text = t;
    s
}

fn checksum(parts: &[&[u8]]) -> u16 {
    let mut s: u32 = 0;
    for part in parts {
        for c in part.chunks(2) {
            let w = (u32::from(c[0]) << 8) | u32::from(*c.get(1).unwrap_or(&0));
            s = s.wrapping_add(w);
        }
    }
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    !(s as u16)
}

/// An Ethernet + IPv4 + UDP frame with correct checksums.
pub fn udp_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ulen = (8 + payload.len()) as u16;
    let mut udp = Vec::with_capacity(ulen as usize);
    udp.extend(sport.to_be_bytes());
    udp.extend(dport.to_be_bytes());
    udp.extend(ulen.to_be_bytes());
    udp.extend([0, 0]);
    udp.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12);
    pseudo.extend(src);
    pseudo.extend(dst);
    pseudo.extend([0, 17]);
    pseudo.extend(ulen.to_be_bytes());
    let mut c = checksum(&[&pseudo, &udp]);
    if c == 0 {
        c = 0xFFFF;
    }
    udp[6..8].copy_from_slice(&c.to_be_bytes());
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
    ip[2..4].copy_from_slice(&(20 + ulen).to_be_bytes());
    ip.extend(src);
    ip.extend(dst);
    let c = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    let mut f = Vec::with_capacity(14 + ip.len() + udp.len());
    f.extend(dst_mac);
    f.extend(src_mac);
    f.extend([0x08, 0x00]);
    f.extend(ip);
    f.extend(udp);
    f
}

/// The one frame the agent ever sends on a device's network interface.
pub fn dhcp_discover(mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[0] = 1; // BOOTREQUEST
    b[1] = 1; // Ethernet
    b[2] = 6;
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    b[10] = 0x80; // broadcast reply
    b[28..34].copy_from_slice(&mac);
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    b.extend([53, 1, 1]);
    b.extend([61, 7, 1]);
    b.extend(mac);
    let wanted = [
        1u8, 3, 6, 12, 15, 28, 31, 33, 42, 44, 66, 67, 119, 121, 249, 252,
    ];
    b.push(55);
    b.push(wanted.len() as u8);
    b.extend(wanted);
    b.push(255);
    b.resize(300, 0);
    udp_frame(mac, [0xFF; 6], [0; 4], [0xFF; 4], 68, 67, &b)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV_MAC: [u8; 6] = [0x1A, 0x2B, 0x3C, 0x4D, 0x5E, 0x6F];

    fn offer() -> Vec<u8> {
        let mut b = vec![0u8; 240];
        b[0] = 2;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&DISCOVER_XID.to_be_bytes());
        b[16..20].copy_from_slice(&[10, 0, 0, 2]);
        b[28..34].copy_from_slice(&FAKE_MAC);
        b[236..240].copy_from_slice(&[99, 130, 83, 99]);
        b.extend([53, 1, 2]);
        b.extend([54, 4, 10, 0, 0, 1]);
        b.extend([1, 4, 255, 255, 255, 0]);
        b.extend([3, 4, 10, 0, 0, 1]);
        b.extend([6, 8, 10, 0, 0, 1, 8, 8, 8, 8]);
        b.extend([51, 4, 0, 0, 0x0E, 0x10]);
        // PoisonTap: the whole IPv4 space in two halves, via the device.
        b.extend([121, 12, 1, 0, 10, 0, 0, 1, 1, 128, 10, 0, 0, 1]);
        let wpad = b"http://10.0.0.1/wpad.dat";
        b.push(252);
        b.push(wpad.len() as u8);
        b.extend(wpad);
        b.push(255);
        udp_frame(DEV_MAC, [0xFF; 6], [10, 0, 0, 1], [255; 4], 67, 68, &b)
    }

    #[test]
    fn dhcp_offer_with_router_dns_routes_wpad() {
        let s = summarize(&offer());
        assert_eq!(s.proto, "DHCP");
        assert!(
            s.text
                .starts_with("OFFER xid 4e534255 you 10.0.0.2 server 10.0.0.1"),
            "{}",
            s.text
        );
        assert!(s.text.contains("mask 255.255.255.0"));
        assert!(s.text.contains("router 10.0.0.1"));
        assert!(s.text.contains("dns 10.0.0.1,8.8.8.8"));
        assert!(s.text.contains("lease 3600s"));
        assert!(
            s.text
                .contains("routes(121) 0.0.0.0/1 via 10.0.0.1, 128.0.0.0/1 via 10.0.0.1"),
            "{}",
            s.text
        );
        assert!(s.text.contains("wpad http://10.0.0.1/wpad.dat"));
        for f in [
            "dhcp",
            "dhcp-server",
            "router",
            "dns-server",
            "routes",
            "wpad",
            "broadcast",
        ] {
            assert!(s.flags.contains(&f), "{f} in {:?}", s.flags);
        }
    }

    #[test]
    fn our_discover_is_well_formed() {
        let f = dhcp_discover(FAKE_MAC, DISCOVER_XID);
        assert_eq!(&f[0..6], &[0xFF; 6]);
        assert_eq!(&f[6..12], &FAKE_MAC);
        // IPv4 header checksum verifies to zero.
        assert_eq!(checksum(&[&f[14..34]]), 0);
        // UDP checksum verifies with the pseudo-header.
        let udp = &f[34..];
        let mut pseudo = vec![0, 0, 0, 0, 255, 255, 255, 255, 0, 17];
        pseudo.extend((udp.len() as u16).to_be_bytes());
        assert_eq!(checksum(&[&pseudo, udp]), 0);
        let s = summarize(&f);
        assert_eq!(s.proto, "DHCP");
        assert_eq!(s.text, "DISCOVER xid 4e534255 client 02:4e:53:42:55:01");
        assert!(!s.flags.contains(&"dhcp-server"));
    }

    #[test]
    fn arp_frames() {
        let mut f = vec![0xFF; 6];
        f.extend(DEV_MAC);
        f.extend([0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]);
        f.extend(DEV_MAC);
        f.extend([10, 0, 0, 1]);
        f.extend([0; 6]);
        f.extend([10, 0, 0, 2]);
        let s = summarize(&f);
        assert_eq!(s.proto, "ARP");
        assert_eq!(s.text, "who-has 10.0.0.2 tell 10.0.0.1 (1a:2b:3c:4d:5e:6f)");
        assert_eq!(s.flags, vec!["arp", "broadcast"]);
        f[21] = 2;
        assert_eq!(
            summarize(&f).text,
            "10.0.0.1 is-at 1a:2b:3c:4d:5e:6f (to 10.0.0.2)"
        );
        f[21] = 1;
        f[38..42].copy_from_slice(&[10, 0, 0, 1]);
        assert!(summarize(&f).text.starts_with("announce 10.0.0.1"));
        assert_eq!(
            summarize(&f[..30]).text,
            "ARP (not Ethernet/IPv4, 16 bytes)"
        );
    }

    fn dns_query(name: &str, qt: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend(l.as_bytes());
        }
        q.push(0);
        q.extend(qt.to_be_bytes());
        q.extend([0, 1]);
        q
    }

    #[test]
    fn dns_query_and_response() {
        let q = dns_query("wpad.lan", 1);
        let f = udp_frame(
            DEV_MAC,
            FAKE_MAC,
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            40000,
            53,
            &q,
        );
        let s = summarize(&f);
        assert_eq!(s.proto, "DNS");
        assert_eq!(s.text, "10.0.0.1:40000 > 10.0.0.2:53 query A wpad.lan");
        assert_eq!(s.flags, vec!["dns-query", "wpad"]);
        // Response with a compressed answer.
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1]);
        let f = udp_frame(
            DEV_MAC,
            FAKE_MAC,
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            53,
            40000,
            &r,
        );
        assert_eq!(
            summarize(&f).text,
            "10.0.0.1:53 > 10.0.0.2:40000 response A wpad.lan = 10.0.0.1"
        );
        // A pointer loop or a name running off the end is not followed forever.
        let mut bad = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12];
        let f = udp_frame(DEV_MAC, FAKE_MAC, [10, 0, 0, 1], [10, 0, 0, 2], 1, 53, &bad);
        assert!(summarize(&f).text.ends_with("query (no question)"));
        bad.truncate(12);
        bad.extend([63, b'a']);
        let f = udp_frame(DEV_MAC, FAKE_MAC, [10, 0, 0, 1], [10, 0, 0, 2], 1, 53, &bad);
        assert!(summarize(&f).text.ends_with("query (no question)"));
    }

    #[test]
    fn tcp_http_and_ipv6_ra() {
        let mut f = vec![0u8; 14];
        f[12] = 0x08;
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1,
        ];
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp.extend(b"GET /evil HTTP/1.1\r\nHost: x\r\n\r\n");
        let total = (20 + tcp.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        f.extend(ip);
        f.extend(tcp);
        let s = summarize(&f);
        assert_eq!(s.proto, "HTTP");
        assert_eq!(
            s.text,
            "10.0.0.2:50000 > 10.0.0.1:80 [ACK,PSH] len 31 | GET /evil HTTP/1.1"
        );

        // Router advertisement with a prefix and RDNSS.
        let mut ra = vec![134, 0, 0, 0, 64, 0x40, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut pi = vec![
            3, 4, 64, 0xC0, 0, 0, 0x0E, 0x10, 0, 0, 0x0E, 0x10, 0, 0, 0, 0,
        ];
        pi.extend([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        ra.extend(pi);
        let mut rdnss = vec![25, 3, 0, 0, 0, 0, 0x0E, 0x10];
        rdnss.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ra.extend(rdnss);
        let mut f = vec![0x33, 0x33, 0, 0, 0, 1];
        f.extend(DEV_MAC);
        f.extend([0x86, 0xDD, 0x60, 0, 0, 0]);
        f.extend((ra.len() as u16).to_be_bytes());
        f.extend([58, 255]);
        f.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        f.extend([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        f.extend(ra);
        let s = summarize(&f);
        assert_eq!(s.proto, "RA");
        assert_eq!(
            s.text,
            "router advertisement from fe80::1 lifetime 1800s other-config prefix 2001:db8::/64 rdnss fe80::1"
        );
        assert_eq!(s.flags, vec!["ipv6-ra", "dns-server"]);
    }

    #[test]
    fn hostile_frames_never_panic() {
        assert_eq!(summarize(&[1, 2, 3]).text, "runt frame of 3 bytes");
        let base = offer();
        // Every truncation and a sweep of single-byte corruptions.
        for cut in 0..base.len() {
            let _ = summarize(&base[..cut]);
        }
        for i in 0..base.len() {
            for v in [0u8, 0x80, 0xFF] {
                let mut f = base.clone();
                f[i] = v;
                let _ = summarize(&f);
            }
        }
        let mut f = vec![0u8; 12];
        f.extend([0x86, 0xDD]);
        f.extend(vec![0x60; 200]);
        let _ = summarize(&f);
        assert_eq!(ip6(&[0; 16]), "::");
        assert_eq!(
            ip6(&[0x20, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]),
            "2001:0:0:1::1"
        );
        assert_eq!(routes(&[33, 1, 2]), "bad width 33");
        assert_eq!(routes(&[24, 10, 0]), "");
    }
}
