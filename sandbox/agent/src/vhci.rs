//! vhci_hcd's sysfs interface (drivers/usb/usbip/vhci_sysfs.c): `status`, `status.1`, ...
//! list every port of every controller; `attach` takes "port sockfd devid speed"; `detach`
//! takes a port. All files live under vhci_hcd.0, ports are numbered across controllers.

pub const BASE: &str = "/sys/devices/platform/vhci_hcd.0";
/// VDEV_ST_NULL: the port is free.
pub const ST_FREE: u32 = 4;
/// VDEV_ST_USED.
#[allow(dead_code)]
pub const ST_USED: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hub {
    /// USB 2 root hub: low, full and high speed devices.
    High,
    /// USB 3 root hub: super speed and faster.
    Super,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub hub: Hub,
    pub port: u32,
    pub sta: u32,
    pub spd: u32,
    pub devid: u32,
    pub sockfd: u32,
    pub busid: String,
}

/// Parses one status file. The header and anything malformed are skipped.
/// Line format: `hs  0000 004 000 00000000 000000 0-0`.
pub fn parse_status(text: &str) -> Vec<Port> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let hub = match *f.first()? {
                "hs" => Hub::High,
                "ss" => Hub::Super,
                _ => return None,
            };
            Some(Port {
                hub,
                port: f.get(1)?.parse().ok()?,
                sta: f.get(2)?.parse().ok()?,
                spd: f.get(3).and_then(|s| s.parse().ok()).unwrap_or(0),
                devid: f
                    .get(4)
                    .and_then(|s| u32::from_str_radix(s, 16).ok())
                    .unwrap_or(0),
                sockfd: f.get(5).and_then(|s| s.parse().ok()).unwrap_or(0),
                busid: f.get(6).unwrap_or(&"").to_string(),
            })
        })
        .collect()
}

pub fn hub_for_speed(speed: u32) -> Hub {
    if speed >= 5 { Hub::Super } else { Hub::High }
}

/// First free port on the right root hub, skipping ports already tried.
pub fn pick_free(ports: &[Port], hub: Hub, skip: &[u32]) -> Option<u32> {
    ports
        .iter()
        .filter(|p| p.hub == hub && p.sta == ST_FREE && !skip.contains(&p.port))
        .map(|p| p.port)
        .min()
}

pub fn attach_line(port: u32, sockfd: i32, devid: u32, speed: u32) -> String {
    format!("{port} {sockfd} {devid} {speed}")
}

/// `status`, `status.1`, ... file names in a directory listing, in controller order.
pub fn status_files(names: &[String]) -> Vec<String> {
    let mut v: Vec<(u32, String)> = names
        .iter()
        .filter_map(|n| {
            if n == "status" {
                Some((0, n.clone()))
            } else {
                n.strip_prefix("status.")
                    .and_then(|i| i.parse::<u32>().ok())
                    .map(|i| (i, n.clone()))
            }
        })
        .collect();
    v.sort();
    v.into_iter().map(|(_, n)| n).collect()
}

/// Every port of every controller, read from sysfs.
pub fn read_ports() -> std::io::Result<Vec<Port>> {
    let names = crate::sysfs::list(BASE);
    let files = status_files(&names);
    if files.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "vhci_hcd has no status file (is vhci-hcd loaded?)",
        ));
    }
    let mut all = Vec::new();
    for f in files {
        if let Ok(t) = std::fs::read_to_string(format!("{BASE}/{f}")) {
            all.extend(parse_status(&t));
        }
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "hub port sta spd dev      sockfd local_busid\n\
hs  0000 006 003 00010005 000004 3-1\n\
hs  0001 004 000 00000000 000000 0-0\n\
hs  0002 004 000 00000000 000000 0-0\n\
ss  0008 004 000 00000000 000000 0-0\n\
ss  0009 006 005 00020003 000005 4-1\n\
garbage line\n\
hs  zz 004\n";

    #[test]
    fn parses_ports() {
        let p = parse_status(STATUS);
        assert_eq!(p.len(), 5);
        assert_eq!(
            p[0],
            Port {
                hub: Hub::High,
                port: 0,
                sta: ST_USED,
                spd: 3,
                devid: 0x0001_0005,
                sockfd: 4,
                busid: "3-1".into()
            }
        );
        assert_eq!(p[3].hub, Hub::Super);
        assert_eq!(p[3].port, 8);
        assert_eq!(p[4].busid, "4-1");
    }

    #[test]
    fn picks_free_port_on_matching_hub() {
        let p = parse_status(STATUS);
        assert_eq!(pick_free(&p, hub_for_speed(3), &[]), Some(1));
        assert_eq!(pick_free(&p, hub_for_speed(2), &[1]), Some(2));
        assert_eq!(pick_free(&p, hub_for_speed(1), &[1, 2]), None);
        assert_eq!(pick_free(&p, hub_for_speed(5), &[]), Some(8));
        assert_eq!(pick_free(&p, hub_for_speed(6), &[8]), None);
        assert_eq!(hub_for_speed(0), Hub::High);
    }

    #[test]
    fn not_ready_controller_and_file_names() {
        // status_show_not_ready prints a longer sockfd column; still parsed.
        let p = parse_status(
            "hub port sta spd dev      sockfd local_busid\nhs  0016 001 000 00000000 0000000000000000 0-0\n",
        );
        assert_eq!(p[0].port, 16);
        assert_eq!(p[0].sta, 1);
        let names: Vec<String> = [
            "attach",
            "status.10",
            "status",
            "status.2",
            "statusx",
            "status.1",
            "detach",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            status_files(&names),
            vec!["status", "status.1", "status.2", "status.10"]
        );
        assert_eq!(attach_line(1, 5, (1 << 16) | 2, 3), "1 5 65538 3");
    }
}
