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
}

fn hex8(dir: &Path, attr: &str) -> u8 {
    sysfs::read_hex(dir.join(attr)).unwrap_or(0) as u8
}

/// Reads every device and interface below `root` that is on one of `buses` (root hubs skipped).
pub fn snapshot(root: &Path, buses: &[u16]) -> Snapshot {
    let mut s = Snapshot::default();
    let names = sysfs::list(root);
    // Devices first, so interfaces can name their device's IDs.
    let mut ids: HashMap<String, (String, u16, u8)> = HashMap::new();
    for name in names.iter().filter(|n| !n.contains(':')) {
        let Some(bus) = sysfs::entry_bus(name) else { continue };
        if !buses.contains(&bus) {
            continue;
        }
        let d = root.join(name);
        let vid_pid = format!(
            "{}:{}",
            sysfs::read(d.join("idVendor")).unwrap_or_else(|| "????".into()),
            sysfs::read(d.join("idProduct")).unwrap_or_else(|| "????".into())
        );
        let devnum = sysfs::read_u64(d.join("devnum")).unwrap_or(0) as u8;
        let mut desc = format!(
            "{vid_pid} class {:02x}/{:02x}/{:02x} speed {}M dev {devnum}",
            hex8(&d, "bDeviceClass"),
            hex8(&d, "bDeviceSubClass"),
            hex8(&d, "bDeviceProtocol"),
            sysfs::read(d.join("speed")).unwrap_or_else(|| "?".into()),
        );
        for (attr, label) in [("manufacturer", "manufacturer"), ("product", "product"), ("serial", "serial")] {
            if let Some(v) = sysfs::read(d.join(attr)) {
                desc.push_str(&format!(" {label} \"{}\"", tidy(&v, 64)));
            }
        }
        if let Some(c) = sysfs::read(d.join("bConfigurationValue")) {
            desc.push_str(&format!(" config {}", tidy(&c, 4)));
        }
        ids.insert(name.clone(), (vid_pid, bus, devnum));
        s.entries.insert(name.clone(), desc);
    }
    for name in names.iter().filter(|n| n.contains(':')) {
        let parent = name.split(':').next().unwrap_or("");
        let Some((vid_pid, bus, devnum)) = ids.get(parent).cloned() else { continue };
        let d = root.join(name);
        let ifnum = hex8(&d, "bInterfaceNumber");
        let class = hex8(&d, "bInterfaceClass");
        let eps: Vec<u8> = sysfs::list(&d)
            .iter()
            .filter_map(|e| e.strip_prefix("ep_").and_then(|h| u8::from_str_radix(h, 16).ok()))
            .collect();
        for &ep in &eps {
            s.classes.ep.insert((bus, devnum, ep), class);
        }
        s.classes.iface.insert((bus, devnum, ifnum), class);
        let desc = format!(
            "{vid_pid} iface {ifnum} class {class:02x}/{:02x}/{:02x} driver {} eps {}",
            hex8(&d, "bInterfaceSubClass"),
            hex8(&d, "bInterfaceProtocol"),
            sysfs::driver(&d).unwrap_or_else(|| "none".into()),
            if eps.is_empty() {
                "-".to_string()
            } else {
                eps.iter().map(|e| format!("{e:02x}")).collect::<Vec<_>>().join(",")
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
    use std::fs;

    fn put(dir: &Path, attr: &str, v: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(attr), format!("{v}\n")).unwrap();
    }

    #[test]
    fn snapshot_diff_and_classes() {
        let root = std::env::temp_dir().join(format!("nsbu-usbdev-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        // Root hub, a device on the vhci bus 3, its HID interface, and a device on bus 1.
        put(&root.join("usb3"), "idVendor", "1d6b");
        let d = root.join("3-1");
        for (a, v) in [("idVendor", "0483"), ("idProduct", "5740"), ("devnum", "2"), ("bDeviceClass", "00"), ("speed", "12"), ("product", "Flipper\u{7} Zero"), ("bConfigurationValue", "1")] {
            put(&d, a, v);
        }
        let i = root.join("3-1:1.0");
        for (a, v) in [("bInterfaceNumber", "00"), ("bInterfaceClass", "03"), ("bInterfaceSubClass", "01"), ("bInterfaceProtocol", "01")] {
            put(&i, a, v);
        }
        fs::create_dir_all(i.join("ep_81")).unwrap();
        put(&root.join("1-1"), "idVendor", "8087");

        let s1 = snapshot(&root, &[3]);
        assert_eq!(s1.entries.len(), 2);
        assert_eq!(
            s1.entries["3-1"],
            "0483:5740 class 00/00/00 speed 12M dev 2 product \"Flipper Zero\" config 1"
        );
        assert_eq!(s1.entries["3-1:1.0"], "0483:5740 iface 0 class 03/01/01 driver none eps 81");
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
        // It drops off and comes back as a mass-storage device.
        fs::remove_dir_all(&i).unwrap();
        put(&d, "idProduct", "5741");
        put(&root.join("3-1:1.0"), "bInterfaceClass", "08");
        let s2 = snapshot(&root, &[3]);
        let ch = diff(&s1.entries, &s2.entries);
        assert_eq!(ch.len(), 2, "{ch:?}");
        assert!(ch.iter().any(|l| l.starts_with("usb change 3-1 0483:5741")));
        assert!(ch.iter().any(|l| l.starts_with("usb change 3-1:1.0 0483:5741 iface 0 class 08")));
        let gone = diff(&s2.entries, &empty);
        assert!(gone.iter().all(|l| l.starts_with("usb remove ")));
        let _ = fs::remove_dir_all(&root);
    }
}
