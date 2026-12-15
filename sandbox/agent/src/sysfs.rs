//! Small sysfs helpers (plain std, so they compile everywhere; only meaningful on Linux).

use std::path::Path;

/// Directory entry names, sorted; empty if the directory can't be read.
pub fn list(dir: impl AsRef<Path>) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// A sysfs attribute, trimmed. `None` if missing or unreadable.
pub fn read(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

pub fn read_u64(path: impl AsRef<Path>) -> Option<u64> {
    read(path)?.parse().ok()
}

pub fn read_hex(path: impl AsRef<Path>) -> Option<u32> {
    u32::from_str_radix(&read(path)?, 16).ok()
}

/// The real device path behind a /sys/class or /sys/block entry.
pub fn real(path: impl AsRef<Path>) -> Option<String> {
    std::fs::canonicalize(path)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Name of the driver bound to a sysfs device, if any.
pub fn driver(dev: impl AsRef<Path>) -> Option<String> {
    std::fs::read_link(dev.as_ref().join("driver"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
}

/// "major:minor" from a `dev` attribute.
pub fn parse_majmin(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.trim().split_once(':')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// The kernel's 32-bit dev_t encoding (new_encode_dev), as mknod(2) takes it.
pub fn makedev(major: u32, minor: u32) -> u64 {
    u64::from((minor & 0xFF) | ((major & 0xFFF) << 8) | ((minor & !0xFF) << 12))
}

/// The bus number of a vhci root hub directory name (`usb3` -> 3).
pub fn root_hub_bus(name: &str) -> Option<u16> {
    name.strip_prefix("usb")?.parse().ok()
}

/// The bus of a /sys/bus/usb/devices entry (`3-1.2:1.0` -> 3); `None` for root hubs.
pub fn entry_bus(name: &str) -> Option<u16> {
    let (bus, _) = name.split_once('-')?;
    bus.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_numbers() {
        assert_eq!(parse_majmin("189:3\n"), Some((189, 3)));
        assert_eq!(parse_majmin("8:0"), Some((8, 0)));
        assert_eq!(parse_majmin("x"), None);
        assert_eq!(makedev(8, 0), 0x800);
        assert_eq!(makedev(13, 64), 0xD40);
        // Minors above 255 go to the high bits.
        assert_eq!(makedev(189, 300), (300 & 0xFF) | (189 << 8) | ((300 & !0xFF) << 12));
    }

    #[test]
    fn bus_names() {
        assert_eq!(root_hub_bus("usb3"), Some(3));
        assert_eq!(root_hub_bus("usbmon"), None);
        assert_eq!(entry_bus("3-1.2:1.0"), Some(3));
        assert_eq!(entry_bus("usb3"), None);
        assert_eq!(entry_bus("10-2"), Some(10));
    }
}
