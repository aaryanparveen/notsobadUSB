//! /dev/kmsg records (`prio,seq,usec,flags;message` plus ` KEY=value` continuation lines)
//! filtered to what a USB device makes the kernel say.

const KEYWORDS: [&str; 5] = ["usb", "hid", "input", "sd", "scsi"];

/// `[seconds.micros] message` for a record worth forwarding, `None` otherwise.
pub fn filter(record: &str) -> Option<String> {
    let first = record.lines().next()?;
    let (meta, msg) = first.split_once(';')?;
    let usec: u64 = meta
        .split(',')
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let lower = msg.to_ascii_lowercase();
    if !KEYWORDS.iter().any(|k| lower.contains(k)) {
        return None;
    }
    let msg: String = msg.chars().take(1000).collect();
    Some(format!(
        "[{}.{:06}] {}",
        usec / 1_000_000,
        usec % 1_000_000,
        msg
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_and_formats() {
        assert_eq!(
            filter("6,1234,5678901,-;usb 3-1: new high-speed USB device number 2 using vhci_hcd\n SUBSYSTEM=usb\n DEVICE=c189:257\n").unwrap(),
            "[5.678901] usb 3-1: new high-speed USB device number 2 using vhci_hcd"
        );
        assert!(
            filter("6,1,2,-;input: Flipper Keyboard as /devices/platform/vhci_hcd.0/...").is_some()
        );
        assert!(filter("5,2,3,-;sd 2:0:0:0: [sda] 7864320 512-byte logical blocks").is_some());
        assert!(filter("6,3,4,-;EXT4-fs (loop0): mounted filesystem").is_none());
        assert!(filter("garbage without separator").is_none());
        assert!(filter("").is_none());
    }
}
