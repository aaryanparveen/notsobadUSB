//! USB descriptors straight from the parent hub (the same IOCTLs USBView uses).
//! Works without admin: the hub interface opens with zero desired access.
//!
//! Every descriptor comes from a possibly hostile device, so every length is bounds-checked.

use windows_sys::Win32::Devices::Properties::DEVPKEY_Device_Address;
use windows_sys::Win32::Devices::Usb::GUID_DEVINTERFACE_USB_HUB;

use super::cfg;
use crate::win::{Handle, ioctl_inplace, le16, le32, open_device};

const IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION: u32 = 0x0022_0410;
const IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME: u32 = 0x0022_0420;
const IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX: u32 = 0x0022_0448;
const IOCTL_USB_GET_PORT_CONNECTOR_PROPERTIES: u32 = 0x0022_0458;
const IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2: u32 = 0x0022_045C;

pub const DT_DEVICE: u8 = 1;
pub const DT_CONFIG: u8 = 2;
pub const DT_STRING: u8 = 3;
pub const DT_INTERFACE: u8 = 4;
pub const DT_ENDPOINT: u8 = 5;
pub const DT_BOS: u8 = 0x0F;
pub const DT_IAD: u8 = 0x0B;
pub const DT_HID: u8 = 0x21;
pub const DT_HID_REPORT: u8 = 0x22;
pub const DT_CS_INTERFACE: u8 = 0x24;
pub const DT_SS_EP_COMPANION: u8 = 0x30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Speed {
    Low,
    Full,
    High,
    Super,
    SuperPlus,
    Unknown(u8),
}

impl Speed {
    pub fn label(self) -> String {
        match self {
            Speed::Low => "Low speed · 1.5 Mbit/s".into(),
            Speed::Full => "Full speed · 12 Mbit/s".into(),
            Speed::High => "High speed · 480 Mbit/s".into(),
            Speed::Super => "SuperSpeed · 5 Gbit/s".into(),
            Speed::SuperPlus => "SuperSpeed+ · 10 Gbit/s".into(),
            Speed::Unknown(v) => format!("unknown ({v})"),
        }
    }
    pub fn short(self) -> &'static str {
        match self {
            Speed::Low => "LS",
            Speed::Full => "FS",
            Speed::High => "HS",
            Speed::Super => "SS",
            Speed::SuperPlus => "SS+",
            Speed::Unknown(_) => "?",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct DeviceDescriptor {
    pub bcd_usb: u16,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub max_packet0: u8,
    pub vid: u16,
    pub pid: u16,
    pub bcd_device: u16,
    pub i_manufacturer: u8,
    pub i_product: u8,
    pub i_serial: u8,
    pub num_configs: u8,
}

impl DeviceDescriptor {
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < 18 || b[1] != DT_DEVICE {
            return None;
        }
        Some(DeviceDescriptor {
            bcd_usb: le16(b, 2),
            class: b[4],
            subclass: b[5],
            protocol: b[6],
            max_packet0: b[7],
            vid: le16(b, 8),
            pid: le16(b, 10),
            bcd_device: le16(b, 12),
            i_manufacturer: b[14],
            i_product: b[15],
            i_serial: b[16],
            num_configs: b[17],
        })
    }
}

#[derive(Clone, Debug)]
pub struct Endpoint {
    pub address: u8,
    pub attributes: u8,
    pub max_packet: u16,
    pub interval: u8,
    pub ss_max_burst: Option<u8>,
}

impl Endpoint {
    pub fn dir_in(&self) -> bool {
        self.address & 0x80 != 0
    }
    pub fn number(&self) -> u8 {
        self.address & 0x0F
    }
    pub fn transfer(&self) -> &'static str {
        match self.attributes & 0x03 {
            0 => "control",
            1 => "isochronous",
            2 => "bulk",
            _ => "interrupt",
        }
    }
}

#[derive(Clone, Debug)]
pub struct HidClassDesc {
    pub bcd_hid: u16,
    pub country: u8,
    pub report_len: u16,
}

#[derive(Clone, Debug)]
pub struct Interface {
    pub number: u8,
    pub alt: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub i_interface: u8,
    pub name: Option<String>,
    pub endpoints: Vec<Endpoint>,
    pub hid: Option<HidClassDesc>,
    /// Raw HID report descriptor, if the hub would fetch it.
    pub report_descriptor: Option<Vec<u8>>,
    pub class_specific: Vec<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct Iad {
    pub first: u8,
    pub count: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
}

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub total_len: u16,
    pub num_interfaces: u8,
    pub value: u8,
    pub i_config: u8,
    pub name: Option<String>,
    pub attributes: u8,
    pub max_power_ma: u32,
    pub interfaces: Vec<Interface>,
    pub iads: Vec<Iad>,
    /// Descriptors we could not attribute (type, raw).
    pub unknown: Vec<(u8, Vec<u8>)>,
    /// Problems found while parsing (truncation, bad lengths).
    pub anomalies: Vec<String>,
}

impl Config {
    pub fn self_powered(&self) -> bool {
        self.attributes & 0x40 != 0
    }
    pub fn remote_wakeup(&self) -> bool {
        self.attributes & 0x20 != 0
    }

    /// Parses a full configuration descriptor block defensively.
    pub fn parse(b: &[u8], super_speed: bool) -> Option<Config> {
        if b.len() < 9 || b[1] != DT_CONFIG {
            return None;
        }
        let mut c = Config {
            total_len: le16(b, 2),
            num_interfaces: b[4],
            value: b[5],
            i_config: b[6],
            attributes: b[7],
            max_power_ma: b[8] as u32 * if super_speed { 8 } else { 2 },
            ..Default::default()
        };
        if (c.total_len as usize) > b.len() {
            c.anomalies.push(format!(
                "wTotalLength {} but only {} bytes returned",
                c.total_len,
                b.len()
            ));
        }
        let end = (c.total_len as usize).min(b.len());
        let mut off = b[0].max(9) as usize;
        let mut guard = 0;
        while off + 2 <= end && guard < 512 {
            guard += 1;
            let len = b[off] as usize;
            let ty = b[off + 1];
            if len < 2 {
                c.anomalies
                    .push(format!("descriptor at offset {off} has bLength {len}"));
                break;
            }
            if off + len > end {
                c.anomalies.push(format!(
                    "descriptor type 0x{ty:02X} at offset {off} overruns the block"
                ));
                break;
            }
            let d = &b[off..off + len];
            match ty {
                DT_INTERFACE if len >= 9 => c.interfaces.push(Interface {
                    number: d[2],
                    alt: d[3],
                    class: d[5],
                    subclass: d[6],
                    protocol: d[7],
                    i_interface: d[8],
                    name: None,
                    endpoints: Vec::new(),
                    hid: None,
                    report_descriptor: None,
                    class_specific: Vec::new(),
                }),
                DT_ENDPOINT if len >= 7 => {
                    let ep = Endpoint {
                        address: d[2],
                        attributes: d[3],
                        max_packet: le16(d, 4),
                        interval: d[6],
                        ss_max_burst: None,
                    };
                    match c.interfaces.last_mut() {
                        Some(i) => i.endpoints.push(ep),
                        None => c.anomalies.push("endpoint before any interface".into()),
                    }
                }
                DT_SS_EP_COMPANION if len >= 2 => {
                    if let Some(ep) = c.interfaces.last_mut().and_then(|i| i.endpoints.last_mut()) {
                        ep.ss_max_burst = d.get(2).copied();
                    }
                }
                DT_IAD if len >= 8 => c.iads.push(Iad {
                    first: d[2],
                    count: d[3],
                    class: d[4],
                    subclass: d[5],
                    protocol: d[6],
                }),
                DT_HID if len >= 9 => {
                    let h = HidClassDesc {
                        bcd_hid: le16(d, 2),
                        country: d[4],
                        report_len: le16(d, 7),
                    };
                    match c.interfaces.last_mut() {
                        Some(i) => i.hid = Some(h),
                        None => c
                            .anomalies
                            .push("HID descriptor before any interface".into()),
                    }
                }
                DT_CS_INTERFACE => {
                    if let Some(i) = c.interfaces.last_mut() {
                        i.class_specific.push(d.to_vec());
                    }
                }
                _ => c.unknown.push((ty, d.to_vec())),
            }
            off += len;
        }
        let distinct = {
            let mut v: Vec<u8> = c.interfaces.iter().map(|i| i.number).collect();
            v.sort_unstable();
            v.dedup();
            v.len()
        };
        if distinct != c.num_interfaces as usize {
            c.anomalies.push(format!(
                "bNumInterfaces says {} but {} interfaces are described",
                c.num_interfaces, distinct
            ));
        }
        Some(c)
    }
}

#[derive(Clone, Debug)]
pub struct BosCap {
    pub kind: u8,
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct UsbInfo {
    pub hub_path: String,
    pub port: u32,
    pub speed: Speed,
    pub address: u16,
    pub current_config: u8,
    pub connection_status: u32,
    pub device: DeviceDescriptor,
    pub device_raw: Vec<u8>,
    pub open_pipes: Vec<Endpoint>,
    pub supported_protocols: Option<u32>,
    pub v2_flags: Option<u32>,
    pub config: Option<Config>,
    pub config_raw: Vec<u8>,
    pub languages: Vec<u16>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    /// Every string index referenced by any descriptor, with its text.
    pub strings: Vec<(u8, String)>,
    pub bos: Vec<BosCap>,
    pub driver_key: Option<String>,
    pub port_props: Option<u32>,
    pub errors: Vec<String>,
}

fn descriptor(
    hub: &Handle,
    port: u32,
    request_type: u8,
    dtype: u8,
    index: u8,
    w_index: u16,
    max: usize,
) -> Result<Vec<u8>, u32> {
    let mut buf = vec![0u8; 12 + max];
    buf[0..4].copy_from_slice(&port.to_le_bytes());
    buf[4] = request_type; // bmRequest
    buf[5] = 6; // GET_DESCRIPTOR
    buf[6..8].copy_from_slice(&(((dtype as u16) << 8) | index as u16).to_le_bytes());
    buf[8..10].copy_from_slice(&w_index.to_le_bytes());
    buf[10..12].copy_from_slice(&(max as u16).to_le_bytes());
    let n = ioctl_inplace(hub, IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION, &mut buf)?;
    if n < 12 {
        return Err(0);
    }
    buf.truncate(n);
    Ok(buf.split_off(12))
}

fn string(hub: &Handle, port: u32, index: u8, lang: u16) -> Option<String> {
    // ERROR_GEN_FAILURE (31) is what a device in selective suspend (or a STALL) returns;
    // retry briefly while it wakes. 433 = device gone, 1167 = not connected.
    let mut d = Err(0);
    for delay in [0u64, 100, 250] {
        if delay > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
        d = descriptor(hub, port, 0x80, DT_STRING, index, lang, 255);
        match d {
            Err(31) => continue,
            _ => break,
        }
    }
    let d = d.ok()?;
    if d.len() < 2 || d[1] != DT_STRING {
        return None;
    }
    let len = (d[0] as usize).min(d.len());
    if len < 2 {
        return None;
    }
    let units: Vec<u16> = d
        .get(2..len)
        .unwrap_or(&[])
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(crate::win::sanitize(&String::from_utf16_lossy(&units)))
}

fn driver_key_name(hub: &Handle, port: u32) -> Option<String> {
    let mut dk = vec![0u8; 4 + 4 + 512];
    dk[0..4].copy_from_slice(&port.to_le_bytes());
    let n = ioctl_inplace(hub, IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME, &mut dk).ok()?;
    let units: Vec<u16> = dk
        .get(8..n.max(8).min(dk.len()))
        .unwrap_or(&[])
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = crate::win::from_wide(&units);
    (!s.is_empty()).then_some(s)
}

fn hub_and_port(device_instance: &str) -> Option<(String, u32)> {
    let dn = cfg::locate(device_instance, false)?;
    let port = cfg::prop_u32(dn, &DEVPKEY_Device_Address)?;
    let parent = cfg::parent(dn)?;
    let pid = cfg::device_id(parent)?;
    let hub = cfg::interfaces_of(&GUID_DEVINTERFACE_USB_HUB, &pid)
        .into_iter()
        .next()?;
    Some((hub, port))
}

/// Reads everything the hub knows about the device on `device_instance`'s port.
pub fn read(device_instance: &str) -> Option<UsbInfo> {
    let (hub_path, port) = hub_and_port(device_instance)?;
    let hub = open_device(&hub_path)?;
    let mut errors = Vec::new();

    // The port could now hold a different device than the one we looked up (unplug and
    // swap between calls). The hub's driver key for the port must match the devnode's.
    let expected_driver = cfg::locate(device_instance, false).and_then(|dn| {
        cfg::prop_str(
            dn,
            &windows_sys::Win32::Devices::Properties::DEVPKEY_Device_Driver,
        )
    });
    if let (Some(want), Some(got)) = (
        expected_driver.as_deref(),
        driver_key_name(&hub, port).as_deref(),
    ) {
        if !want.eq_ignore_ascii_case(got) {
            return None;
        }
    }

    // Connection info: device descriptor, speed, address, open pipes.
    let mut ci = vec![0u8; 35 + 30 * 11];
    ci[0..4].copy_from_slice(&port.to_le_bytes());
    let n = ioctl_inplace(&hub, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, &mut ci).ok()?;
    if n < 35 {
        return None;
    }
    let device_raw = ci[4..22].to_vec();
    let device = DeviceDescriptor::parse(&device_raw).unwrap_or_default();
    let mut speed = match ci[23] {
        0 => Speed::Low,
        1 => Speed::Full,
        2 => Speed::High,
        3 => Speed::Super,
        v => Speed::Unknown(v),
    };
    let current_config = ci[22];
    let address = le16(&ci, 25);
    let pipes = le32(&ci, 27) as usize;
    let connection_status = le32(&ci, 31);
    let mut open_pipes = Vec::new();
    for p in 0..pipes.min(30) {
        let o = 35 + p * 11;
        if o + 7 > n {
            break;
        }
        let e = &ci[o..o + 7];
        open_pipes.push(Endpoint {
            address: e[2],
            attributes: e[3],
            max_packet: le16(e, 4),
            interval: e[6],
            ss_max_burst: None,
        });
    }

    // V2: which protocols the port/device support, and whether it runs at SuperSpeed+.
    let mut v2 = [0u8; 16];
    v2[0..4].copy_from_slice(&port.to_le_bytes());
    v2[4..8].copy_from_slice(&16u32.to_le_bytes());
    v2[8..12].copy_from_slice(&7u32.to_le_bytes());
    let (supported_protocols, v2_flags) = match ioctl_inplace(
        &hub,
        IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2,
        &mut v2,
    ) {
        Ok(_) => {
            let flags = le32(&v2, 12);
            if flags & 0x4 != 0 {
                speed = Speed::SuperPlus;
            } else if flags & 0x1 != 0 && speed == Speed::High {
                speed = Speed::Super;
            }
            (Some(le32(&v2, 8)), Some(flags))
        }
        Err(e) => {
            errors.push(format!("connection info v2: error {e}"));
            (None, None)
        }
    };
    let super_speed = matches!(speed, Speed::Super | Speed::SuperPlus);

    // Full configuration descriptor.
    let mut config_raw = Vec::new();
    let mut config = None;
    match descriptor(&hub, port, 0x80, DT_CONFIG, 0, 0, 9) {
        Ok(head) if head.len() >= 4 => {
            let total = (le16(&head, 2) as usize).clamp(9, 4096);
            match descriptor(&hub, port, 0x80, DT_CONFIG, 0, 0, total) {
                Ok(full) => {
                    config = Config::parse(&full, super_speed);
                    config_raw = full;
                }
                Err(e) => errors.push(format!("configuration descriptor: error {e}")),
            }
        }
        Ok(_) => errors.push("configuration descriptor: short read".into()),
        Err(e) => errors.push(format!("configuration descriptor: error {e}")),
    }

    // String descriptors: language list, then every referenced index.
    let mut languages = Vec::new();
    if let Ok(d) = descriptor(&hub, port, 0x80, DT_STRING, 0, 0, 255) {
        let len = (d.first().copied().unwrap_or(0) as usize).min(d.len());
        languages = d
            .get(2..len)
            .unwrap_or(&[])
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
    }
    let lang = languages.first().copied().unwrap_or(0x0409);
    let mut indices: Vec<u8> = vec![device.i_manufacturer, device.i_product, device.i_serial];
    if let Some(c) = &config {
        indices.push(c.i_config);
        indices.extend(c.interfaces.iter().map(|i| i.i_interface));
    }
    indices.retain(|&i| i != 0);
    indices.sort_unstable();
    indices.dedup();
    let mut strings = Vec::new();
    for i in indices.into_iter().take(32) {
        match string(&hub, port, i, lang) {
            Some(s) => strings.push((i, s)),
            None => errors.push(format!("string #{i}: not returned")),
        }
    }
    let lookup = |i: u8| {
        strings
            .iter()
            .find(|(k, _)| *k == i && i != 0)
            .map(|(_, s)| s.clone())
    };
    let manufacturer = lookup(device.i_manufacturer);
    let product = lookup(device.i_product);
    let serial = lookup(device.i_serial);
    if let Some(c) = config.as_mut() {
        c.name = lookup(c.i_config);
        for i in c.interfaces.iter_mut() {
            i.name = lookup(i.i_interface);
            // HID report descriptor: class request to the interface. Not every hub forwards it.
            if let Some(h) = &i.hid {
                let want = (h.report_len as usize).clamp(1, 4096);
                if let Ok(r) = descriptor(&hub, port, 0x81, DT_HID_REPORT, 0, i.number as u16, want)
                {
                    if !r.is_empty() {
                        i.report_descriptor = Some(r);
                    }
                }
            }
        }
    }

    // BOS (USB 2.01+): device capabilities such as USB 2.0 LPM, SuperSpeed, container ID.
    let mut bos = Vec::new();
    if device.bcd_usb >= 0x0201 {
        if let Ok(head) = descriptor(&hub, port, 0x80, DT_BOS, 0, 0, 5) {
            if head.len() >= 5 && head[1] == DT_BOS {
                let total = (le16(&head, 2) as usize).clamp(5, 1024);
                if let Ok(full) = descriptor(&hub, port, 0x80, DT_BOS, 0, 0, total) {
                    let mut off = 5;
                    while off + 3 <= full.len() {
                        let len = full[off] as usize;
                        if len < 3 || off + len > full.len() {
                            break;
                        }
                        bos.push(BosCap {
                            kind: full[off + 2],
                            raw: full[off..off + len].to_vec(),
                        });
                        off += len;
                    }
                }
            }
        }
    }

    // Driver key name and port connector properties.
    let driver_key = driver_key_name(&hub, port);
    let mut pp = vec![0u8; 16 + 512];
    pp[0..4].copy_from_slice(&port.to_le_bytes());
    let port_props = ioctl_inplace(&hub, IOCTL_USB_GET_PORT_CONNECTOR_PROPERTIES, &mut pp)
        .ok()
        .map(|_| le32(&pp, 8));

    Some(UsbInfo {
        hub_path,
        port,
        speed,
        address,
        current_config,
        connection_status,
        device,
        device_raw,
        open_pipes,
        supported_protocols,
        v2_flags,
        config,
        config_raw,
        languages,
        manufacturer,
        product,
        serial,
        strings,
        bos,
        driver_key,
        port_props,
        errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The flash drive from the BSides log: one mass-storage interface, two bulk endpoints.
    #[test]
    fn parses_mass_storage_config() {
        let b: Vec<u8> = vec![
            9, 2, 32, 0, 1, 1, 0, 0x80, 50, // config, 100 mA
            9, 4, 0, 0, 2, 0x08, 0x06, 0x50, 0, // interface 0: MSC SCSI BOT
            7, 5, 0x81, 2, 0, 2, 0, // EP1 IN bulk 512
            7, 5, 0x02, 2, 0, 2, 0, // EP2 OUT bulk 512
        ];
        let c = Config::parse(&b, false).unwrap();
        assert_eq!(c.max_power_ma, 100);
        assert_eq!(c.interfaces.len(), 1);
        assert_eq!(
            (
                c.interfaces[0].class,
                c.interfaces[0].subclass,
                c.interfaces[0].protocol
            ),
            (8, 6, 0x50)
        );
        assert_eq!(c.interfaces[0].endpoints.len(), 2);
        assert!(c.anomalies.is_empty());
    }

    #[test]
    fn hostile_device_descriptor_rejected() {
        assert!(DeviceDescriptor::parse(&[18, 1, 0]).is_none());
        assert!(DeviceDescriptor::parse(&[0u8; 18]).is_none());
    }

    #[test]
    fn hostile_lengths_do_not_panic() {
        let b: Vec<u8> = vec![9, 2, 0xFF, 0xFF, 3, 1, 0, 0x80, 50, 0, 4, 255, 4, 1];
        let c = Config::parse(&b, false).unwrap();
        assert!(!c.anomalies.is_empty());
        let b2: Vec<u8> = vec![
            9, 2, 20, 0, 1, 1, 0, 0x80, 50, 200, 4, 0, 0, 0, 3, 1, 1, 0, 0,
        ];
        assert!(!Config::parse(&b2, false).unwrap().anomalies.is_empty());
    }
}

/// SHA-256 over `data`, hex (Windows' built-in implementation).
pub fn sha256_hex(data: &[u8]) -> Option<String> {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};
    let mut out = [0u8; 32];
    let st = unsafe {
        BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            std::ptr::null(),
            0,
            data.as_ptr(),
            data.len() as u32,
            out.as_mut_ptr(),
            32,
        )
    };
    (st >= 0).then(|| out.iter().map(|b| format!("{b:02x}")).collect())
}

/// The identity a device presents, pinned: SHA-256 over its device and configuration
/// descriptors, read from the hub (works before any driver
/// loads). A clone that copies the IDs and serial but not every descriptor byte differs.
/// Retries for a moment: right at enumeration the hub may not answer yet.
pub fn pin(device_instance: &str) -> Option<String> {
    for attempt in 0..8 {
        if let Some(h) = pin_once(device_instance) {
            return Some(h);
        }
        if attempt < 7 {
            std::thread::sleep(std::time::Duration::from_millis(125));
        }
    }
    None
}

/// Device + configuration descriptors only (the serial number is in the instance ID the pin
/// is stored under; strings can fail to read now and then, and a pin must not flap).
fn pin_once(device_instance: &str) -> Option<String> {
    let (hub_path, port) = hub_and_port(device_instance)?;
    let hub = open_device(&hub_path)?;
    // The port must still hold this devnode (unplug and swap between calls).
    let want = cfg::locate(device_instance, false).and_then(|dn| {
        cfg::prop_str(
            dn,
            &windows_sys::Win32::Devices::Properties::DEVPKEY_Device_Driver,
        )
    });
    // Fail closed: a devnode with a driver key whose port reports none, or another one.
    if let Some(want) = want.as_deref() {
        if !driver_key_name(&hub, port).is_some_and(|got| want.eq_ignore_ascii_case(&got)) {
            return None;
        }
    }
    let mut ci = vec![0u8; 35 + 30 * 11];
    ci[0..4].copy_from_slice(&port.to_le_bytes());
    let n = ioctl_inplace(&hub, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, &mut ci).ok()?;
    if n < 22 {
        return None;
    }
    let head = descriptor(&hub, port, 0x80, DT_CONFIG, 0, 0, 9).ok()?;
    let total = (le16(&head, 2) as usize).clamp(9, 4096);
    let config = descriptor(&hub, port, 0x80, DT_CONFIG, 0, 0, total).ok()?;
    let mut buf = Vec::with_capacity(18 + 4 + config.len());
    buf.extend(&ci[4..22]);
    buf.extend((config.len() as u32).to_le_bytes());
    buf.extend(&config);
    sha256_hex(&buf)
}

#[cfg(test)]
mod pin_tests {
    /// Hardware check: every present USB device's pin is the same when read twice.
    #[test]
    #[ignore]
    fn pin_is_stable_on_present_devices() {
        let roots: Vec<String> = crate::device::cfg::present_device_ids()
            .into_iter()
            .filter(|i| {
                i.to_uppercase().starts_with("USB\\VID_") && !i.to_uppercase().contains("&MI_")
            })
            .filter(|i| crate::device::cfg::usb_root(i).as_deref() == Some(i.as_str()))
            .collect();
        assert!(!roots.is_empty());
        for r in roots {
            let a = super::pin(&r);
            let b = super::pin(&r);
            println!("{r}: {}", a.as_deref().unwrap_or("unreadable"));
            assert_eq!(a, b, "{r}");
        }
    }
}

#[cfg(test)]
mod port_map_tests {
    use super::*;
    /// Hardware check: every root-hub port, the protocols it carries, whether it is a Type-C
    /// connector, and its companion port on another hub (where the other half of a USB-C
    /// port's wires go).
    #[test]
    #[ignore]
    fn root_hub_port_map() {
        for path in cfg::interfaces_present(&GUID_DEVINTERFACE_USB_HUB) {
            if !path.to_uppercase().contains("ROOT_HUB") {
                continue;
            }
            let Some(hub) = open_device(&path) else {
                continue;
            };
            let mut ni = vec![0u8; 80];
            let ports =
                match ioctl_inplace(&hub, 0x0022_0408 /* GET_NODE_INFORMATION */, &mut ni) {
                    Ok(_) => ni[6] as u32,
                    Err(e) => {
                        println!("{path}: node info error {e}");
                        continue;
                    }
                };
            println!("ROOT HUB {path}  ({ports} ports)");
            for port in 1..=ports {
                let mut v2 = [0u8; 16];
                v2[0..4].copy_from_slice(&port.to_le_bytes());
                v2[4..8].copy_from_slice(&16u32.to_le_bytes());
                v2[8..12].copy_from_slice(&7u32.to_le_bytes());
                let protos = ioctl_inplace(
                    &hub,
                    IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2,
                    &mut v2,
                )
                .ok()
                .map(|_| le32(&v2, 8));
                let mut pp = vec![0u8; 16 + 512];
                pp[0..4].copy_from_slice(&port.to_le_bytes());
                let props =
                    ioctl_inplace(&hub, IOCTL_USB_GET_PORT_CONNECTOR_PROPERTIES, &mut pp).ok();
                let (flags, comp_port, comp_hub) = match props {
                    Some(_) => {
                        let flags = le32(&pp, 8);
                        let comp_port = u16::from_le_bytes([pp[14], pp[15]]);
                        let name: Vec<u16> = pp[16..]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .take_while(|&c| c != 0)
                            .collect();
                        (flags, comp_port, String::from_utf16_lossy(&name))
                    }
                    None => (0, 0, String::new()),
                };
                let p = protos.unwrap_or(0);
                println!(
                    "  port {port:>2}: usb1.1={} usb2={} usb3={}  user-connectable={} type-c={}  companion: port {comp_port} on {}",
                    p & 1 != 0,
                    p & 2 != 0,
                    p & 4 != 0,
                    flags & 1 != 0,
                    flags & 8 != 0,
                    if comp_hub.is_empty() {
                        "-".to_string()
                    } else {
                        comp_hub.clone()
                    }
                );
            }
        }
    }
}
