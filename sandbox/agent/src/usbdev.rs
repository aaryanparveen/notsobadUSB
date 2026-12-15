//! What sits on the vhci buses, from /sys/bus/usb/devices: devices and interfaces with IDs,
//! class triples and bound drivers. Consecutive snapshots are diffed into STATUS lines, so a
//! device that drops off and comes back as something else shows up as remove + add.
//! The snapshot also maps endpoints to their interface class for PKT lines.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use crate::proto::tidy;
use crate::sysfs;

pub const ROOT: &str = "/sys/bus/usb/devices";

/// (bus, device address, endpoint address or interface number) -> interface class.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClassMap {
    ep: HashMap<(u16, u8, u8), u8>,
    iface: HashMap<(u16, u8, u8), u8>,
}

impl ClassMap {
    /// The class a packet belongs to: the endpoint's interface, or for EP0 the interface a
    /// class/vendor request addresses; 0 otherwise (device requests).
    pub fn class_for(&self, bus: u16, dev: u8, ep: u8, setup: Option<&[u8; 8]>) -> u8 {
        if ep & 0x7F == 0 {
            return setup
                .and_then(crate::usbmon::setup_interface)
                .and_then(|i| self.iface.get(&(bus, dev, i)).copied())
                .unwrap_or(0);
        }
        self.ep.get(&(bus, dev, ep)).copied().unwrap_or(0)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// sysfs name -> one-line description.
    pub entries: BTreeMap<String, String>,
    pub classes: ClassMap,
    /// Every interface on the vhci buses, with its bound driver.
    pub ifaces: Vec<Iface>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iface {
    /// sysfs name (`3-1:1.0`).
    pub name: String,
    pub number: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub driver: Option<String>,
}

impl Iface {
    /// Identity across polls: the same name with the same class triple (a device that comes
    /// back as something else is a new interface). The driver is not part of it.
    pub fn key(&self) -> String {
        format!(
            "{}/{:02x}{:02x}{:02x}",
            self.name, self.class, self.subclass, self.protocol
        )
    }
}

/// Drivers whose output an agent reader takes in: block devices (storage), input devices,
/// network interfaces, serial ports; a hub's children are checked on their own. An interface
/// with any other driver, or none, shows only as raw USB packets.
pub fn covered(driver: Option<&str>) -> bool {
    matches!(
        driver,
        Some(
            "usb-storage"
                | "uas"
                | "usbhid"
                | "hub"
                | "cdc_acm"
                | "cdc_ether"
                | "cdc_ncm"
                | "cdc_eem"
                | "cdc_subset"
                | "rndis_host"
                | "ch341"
                | "ch341-uart"
                | "cp210x"
                | "ftdi_sio"
                | "pl2303"
                | "usbserial"
                | "usbserial_generic"
        )
    )
}

/// Read access to a /sys/bus/usb/devices-like tree (paths relative to its root).
pub trait Tree {
    /// Entry names in a directory ("" = the root), sorted.
    fn list(&self, dir: &str) -> Vec<String>;
    /// An attribute, trimmed.
    fn attr(&self, dir: &str, name: &str) -> Option<String>;
    /// The bound driver's name.
    fn driver(&self, dir: &str) -> Option<String>;
}

/// The real sysfs.
pub struct SysTree(pub std::path::PathBuf);

impl Tree for SysTree {
    fn list(&self, dir: &str) -> Vec<String> {
        sysfs::list(self.0.join(dir))
    }
    fn attr(&self, dir: &str, name: &str) -> Option<String> {
        sysfs::read(self.0.join(dir).join(name))
    }
    fn driver(&self, dir: &str) -> Option<String> {
        sysfs::driver(self.0.join(dir))
    }
}

fn hex8(t: &dyn Tree, dir: &str, attr: &str) -> u8 {
    t.attr(dir, attr)
        .and_then(|v| u32::from_str_radix(&v, 16).ok())
        .unwrap_or(0) as u8
}

/// Reads every device and interface below `root` that is on one of `buses` (root hubs skipped).
pub fn snapshot(root: &Path, buses: &[u16]) -> Snapshot {
    snapshot_of(&SysTree(root.to_path_buf()), buses)
}

pub fn snapshot_of(t: &dyn Tree, buses: &[u16]) -> Snapshot {
    let mut s = Snapshot::default();
    let names = t.list("");
    // Devices first, so interfaces can name their device's IDs.
    let mut ids: HashMap<String, (String, u16, u8)> = HashMap::new();
    for name in names.iter().filter(|n| !n.contains(':')) {
        let Some(bus) = sysfs::entry_bus(name) else {
            continue;
        };
        if !buses.contains(&bus) {
            continue;
        }
        let d = name.as_str();
        let vid_pid = format!(
            "{}:{}",
            t.attr(d, "idVendor")
                .map(|v| tidy(&v, 4))
                .unwrap_or_else(|| "????".into()),
            t.attr(d, "idProduct")
                .map(|v| tidy(&v, 4))
                .unwrap_or_else(|| "????".into())
        );
        let devnum = t
            .attr(d, "devnum")
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(0);
        let mut desc = format!(
            "{vid_pid} class {:02x}/{:02x}/{:02x} speed {}M dev {devnum}",
            hex8(t, d, "bDeviceClass"),
            hex8(t, d, "bDeviceSubClass"),
            hex8(t, d, "bDeviceProtocol"),
            t.attr(d, "speed")
                .map(|v| tidy(&v, 8))
                .unwrap_or_else(|| "?".into()),
        );
        for attr in ["manufacturer", "product", "serial"] {
            if let Some(v) = t.attr(d, attr) {
                desc.push_str(&format!(" {attr} \"{}\"", tidy(&v, 64)));
            }
        }
        if let Some(c) = t.attr(d, "bConfigurationValue") {
            desc.push_str(&format!(" config {}", tidy(&c, 4)));
        }
        ids.insert(name.clone(), (vid_pid, bus, devnum));
        s.entries.insert(name.clone(), desc);
    }
    for name in names.iter().filter(|n| n.contains(':')) {
        let parent = name.split(':').next().unwrap_or("");
        let Some((vid_pid, bus, devnum)) = ids.get(parent).cloned() else {
            continue;
        };
        let d = name.as_str();
        let ifnum = hex8(t, d, "bInterfaceNumber");
        let class = hex8(t, d, "bInterfaceClass");
        s.ifaces.push(Iface {
            name: name.clone(),
            number: ifnum,
            class,
            subclass: hex8(t, d, "bInterfaceSubClass"),
            protocol: hex8(t, d, "bInterfaceProtocol"),
            driver: t.driver(d).map(|v| tidy(&v, 32)),
        });
        let eps: Vec<u8> = t
            .list(d)
            .iter()
            .filter_map(|e| {
                e.strip_prefix("ep_")
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
            })
            .collect();
        for &ep in &eps {
            s.classes.ep.insert((bus, devnum, ep), class);
        }
        s.classes.iface.insert((bus, devnum, ifnum), class);
        let desc = format!(
            "{vid_pid} iface {ifnum} class {class:02x}/{:02x}/{:02x} driver {} eps {}",
            hex8(t, d, "bInterfaceSubClass"),
            hex8(t, d, "bInterfaceProtocol"),
            t.driver(d)
                .map(|v| tidy(&v, 32))
                .unwrap_or_else(|| "none".into()),
            if eps.is_empty() {
                "-".to_string()
            } else {
                eps.iter()
                    .map(|e| format!("{e:02x}"))
                    .collect::<Vec<_>>()
                    .join(",")
            }
        );
        s.entries.insert(name.clone(), desc);
    }
    s
}

/// STATUS texts for what changed between two snapshots.
pub fn diff(old: &BTreeMap<String, String>, new: &BTreeMap<String, String>) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in old {
        if !new.contains_key(k) {
            out.push(format!("usb remove {k} {v}"));
        }
    }
    for (k, v) in new {
        match old.get(k) {
            None => out.push(format!("usb add {k} {v}")),
            Some(o) if o != v => out.push(format!("usb change {k} {v}")),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "dir/attr" -> value; directories are implied by the keys.
    #[derive(Default)]
    struct Mem(BTreeMap<String, String>, BTreeMap<String, String>);

    impl Mem {
        fn put(&mut self, dir: &str, attr: &str, v: &str) {
            self.0.insert(format!("{dir}/{attr}"), v.to_string());
        }
    }

    impl Tree for Mem {
        fn list(&self, dir: &str) -> Vec<String> {
            let mut v: Vec<String> = self
                .0
                .keys()
                .filter_map(|k| {
                    let rest = if dir.is_empty() {
                        Some(k.as_str())
                    } else {
                        k.strip_prefix(&format!("{dir}/"))
                    }?;
                    Some(rest.split('/').next()?.to_string())
                })
                .collect();
            v.dedup();
            v
        }
        fn attr(&self, dir: &str, name: &str) -> Option<String> {
            self.0
                .get(&format!("{dir}/{name}"))
                .map(|s| s.trim().to_string())
        }
        fn driver(&self, dir: &str) -> Option<String> {
            self.1.get(dir).cloned()
        }
    }

    #[test]
    fn snapshot_diff_and_classes() {
        let mut t = Mem::default();
        // Root hub, a device on the vhci bus 3 with a HID interface, and a device on bus 1.
        t.put("usb3", "idVendor", "1d6b");
        for (a, v) in [
            ("idVendor", "0483"),
            ("idProduct", "5740"),
            ("devnum", "2"),
            ("bDeviceClass", "00"),
            ("speed", "12"),
            ("product", "Flipper\u{7} Zero\n"),
            ("bConfigurationValue", "1"),
        ] {
            t.put("3-1", a, v);
        }
        for (a, v) in [
            ("bInterfaceNumber", "00"),
            ("bInterfaceClass", "03"),
            ("bInterfaceSubClass", "01"),
            ("bInterfaceProtocol", "01"),
        ] {
            t.put("3-1:1.0", a, v);
        }
        t.put("3-1:1.0/ep_81", "bEndpointAddress", "81");
        t.put("1-1", "idVendor", "8087");

        let s1 = snapshot_of(&t, &[3]);
        assert_eq!(s1.entries.len(), 2, "{:?}", s1.entries);
        assert_eq!(
            s1.entries["3-1"],
            "0483:5740 class 00/00/00 speed 12M dev 2 product \"Flipper Zero\" config 1"
        );
        assert_eq!(
            s1.entries["3-1:1.0"],
            "0483:5740 iface 0 class 03/01/01 driver none eps 81"
        );
        assert_eq!(s1.ifaces.len(), 1);
        assert_eq!(s1.ifaces[0].key(), "3-1:1.0/030101");
        assert!(!covered(s1.ifaces[0].driver.as_deref()), "no driver yet");
        assert_eq!(s1.classes.class_for(3, 2, 0x81, None), 3);
        assert_eq!(s1.classes.class_for(3, 2, 0x02, None), 0);
        let set_idle = [0x21, 0x0A, 0, 0, 0, 0, 0, 0];
        assert_eq!(s1.classes.class_for(3, 2, 0x00, Some(&set_idle)), 3);
        let get_desc = [0x80, 0x06, 0, 1, 0, 0, 18, 0];
        assert_eq!(s1.classes.class_for(3, 2, 0x80, Some(&get_desc)), 0);

        let empty = BTreeMap::new();
        let added = diff(&empty, &s1.entries);
        assert_eq!(added.len(), 2);
        assert!(added[0].starts_with("usb add 3-1 0483:5740"));
        // The driver binds: a change line.
        t.1.insert("3-1:1.0".into(), "usbhid".into());
        let s2 = snapshot_of(&t, &[3]);
        assert!(covered(s2.ifaces[0].driver.as_deref()));
        assert_eq!(s2.ifaces[0].key(), s1.ifaces[0].key());
        assert!(!covered(Some("snd-usb-audio")) && !covered(Some("uvcvideo")) && !covered(None));
        assert_eq!(
            diff(&s1.entries, &s2.entries),
            vec!["usb change 3-1:1.0 0483:5740 iface 0 class 03/01/01 driver usbhid eps 81"]
        );
        // It drops off and comes back as a mass-storage device.
        t.put("3-1", "idProduct", "5741");
        t.put("3-1:1.0", "bInterfaceClass", "08");
        let s3 = snapshot_of(&t, &[3]);
        let ch = diff(&s2.entries, &s3.entries);
        assert_eq!(ch.len(), 2, "{ch:?}");
        assert!(ch.iter().any(|l| l.starts_with("usb change 3-1 0483:5741")));
        assert!(
            ch.iter()
                .any(|l| l.starts_with("usb change 3-1:1.0 0483:5741 iface 0 class 08"))
        );
        let gone = diff(&s3.entries, &empty);
        assert_eq!(gone.len(), 2);
        assert!(gone.iter().all(|l| l.starts_with("usb remove ")));
    }
}
