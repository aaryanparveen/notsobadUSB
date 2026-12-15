//! Builds a complete [`DeviceReport`] for one USB device and everything under it.

use windows_sys::Win32::Devices::HumanInterfaceDevice::{
    GUID_DEVINTERFACE_HID, GUID_DEVINTERFACE_KEYBOARD, GUID_DEVINTERFACE_MOUSE,
};
use windows_sys::Win32::Devices::Properties::*;
use windows_sys::Win32::NetworkManagement::Ndis::GUID_DEVINTERFACE_NET;
use windows_sys::Win32::System::Ioctl::{
    GUID_DEVINTERFACE_CDROM, GUID_DEVINTERFACE_COMPORT, GUID_DEVINTERFACE_DISK,
    GUID_DEVINTERFACE_VOLUME,
};
use windows_sys::core::GUID;

use super::cfg::{self, PropValue};
use super::hid::HidInfo;
use super::net::NetInfo;
use super::risk::Risk;
use super::storage::DiskInfo;
use super::usb::UsbInfo;
use super::{hid, ids, net, props, storage, usb};
use crate::engine::IfaceClass;
use crate::win::tick_ms;

#[derive(Clone, Debug)]
pub struct Prop {
    pub name: String,
    pub value: String,
    pub known: bool,
}

#[derive(Clone, Debug)]
pub struct Node {
    pub instance: String,
    pub depth: usize,
    pub description: String,
    pub class: Option<String>,
    pub service: Option<String>,
    pub manufacturer: Option<String>,
    pub driver_provider: Option<String>,
    pub driver_version: Option<String>,
    pub driver_date: Option<String>,
    pub driver_inf: Option<String>,
    pub stack: Vec<String>,
    pub status: Option<u32>,
    pub problem: Option<u32>,
    pub surfaces: Vec<IfaceClass>,
    pub interface_paths: Vec<(IfaceClass, String)>,
    pub props: Vec<Prop>,
}

#[derive(Clone, Debug)]
pub struct DeviceReport {
    pub instance: String,
    pub present: bool,
    /// Best display name. Device-claimed when the device supplied one (see `claimed_*`).
    pub title: String,
    /// Vendor registered for the VID in our offline table (authoritative), if known.
    pub vendor_label: String,
    /// What the device says about itself (iManufacturer / iProduct). Never authoritative.
    pub claimed_manufacturer: Option<String>,
    pub claimed_product: Option<String>,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub rev: Option<u16>,
    pub serial: Option<String>,
    pub serial_is_unique: bool,
    pub location: Option<String>,
    pub usb: Option<UsbInfo>,
    pub nodes: Vec<Node>,
    pub hid: Vec<HidInfo>,
    pub disks: Vec<DiskInfo>,
    pub nets: Vec<NetInfo>,
    pub ports: Vec<(String, String)>,
    pub surfaces: Vec<IfaceClass>,
    pub attack_match: Option<&'static ids::AttackId>,
    pub risk: Risk,
    pub inspect_ms: u64,
    pub error: Option<String>,
    /// No function driver loaded on the device node (held by the quarantine gate, or no
    /// driver available). Descriptors were still read from the hub.
    pub driverless: bool,
}

impl DeviceReport {
    pub fn has(&self, c: IfaceClass) -> bool {
        self.surfaces.contains(&c)
    }
    pub fn vid_pid(&self) -> String {
        match (self.vid, self.pid) {
            (Some(v), Some(p)) => format!("{v:04X}:{p:04X}"),
            _ => "----:----".into(),
        }
    }
}

const SURFACE_GUIDS: [(IfaceClass, GUID); 8] = [
    (IfaceClass::Keyboard, GUID_DEVINTERFACE_KEYBOARD),
    (IfaceClass::Mouse, GUID_DEVINTERFACE_MOUSE),
    (IfaceClass::Hid, GUID_DEVINTERFACE_HID),
    (IfaceClass::Network, GUID_DEVINTERFACE_NET),
    (IfaceClass::SerialPort, GUID_DEVINTERFACE_COMPORT),
    (IfaceClass::Disk, GUID_DEVINTERFACE_DISK),
    (IfaceClass::CdRom, GUID_DEVINTERFACE_CDROM),
    (IfaceClass::Volume, GUID_DEVINTERFACE_VOLUME),
];

/// Parses `VID_xxxx&PID_xxxx&REV_xxxx` out of a device or hardware ID.
pub fn parse_ids(s: &str) -> (Option<u16>, Option<u16>, Option<u16>) {
    let u = s.to_uppercase();
    let grab = |tag: &str| {
        u.find(tag)
            .and_then(|i| u.get(i + tag.len()..i + tag.len() + 4))
            .and_then(|h| u16::from_str_radix(h, 16).ok())
    };
    (grab("VID_"), grab("PID_"), grab("REV_"))
}

fn node(dn: u32, depth: usize) -> Option<Node> {
    let instance = cfg::device_id(dn)?;
    let s = |k| cfg::prop_str(dn, k);
    let mut surfaces = Vec::new();
    let mut interface_paths = Vec::new();
    for (c, g) in SURFACE_GUIDS.iter() {
        let paths = cfg::interfaces_of(g, &instance);
        if !paths.is_empty() {
            surfaces.push(*c);
            interface_paths.extend(paths.into_iter().map(|p| (*c, p)));
        }
    }
    let mut props: Vec<Prop> = cfg::all_props(dn)
        .into_iter()
        .map(|(k, v)| Prop {
            known: props::name(&k).is_some(),
            name: props::name(&k)
                .map(str::to_string)
                .unwrap_or_else(|| cfg::key_id(&k)),
            value: props::format(&k, &v),
        })
        .collect();
    props.sort_by(|a, b| b.known.cmp(&a.known).then(a.name.cmp(&b.name)));
    let (status, problem) = cfg::status(dn)
        .map(|(s, p)| (Some(s), Some(p)))
        .unwrap_or((None, None));
    let driver_date = match cfg::prop(dn, &DEVPKEY_Device_DriverDate) {
        Some(PropValue::FileTime(t)) => Some(crate::win::filetime_local(t)[..10].to_string()),
        _ => None,
    };
    Some(Node {
        description: s(&DEVPKEY_Device_FriendlyName)
            .or_else(|| s(&DEVPKEY_Device_DeviceDesc))
            .unwrap_or_else(|| instance.clone()),
        class: s(&DEVPKEY_Device_Class),
        service: s(&DEVPKEY_Device_Service),
        manufacturer: s(&DEVPKEY_Device_Manufacturer),
        driver_provider: s(&DEVPKEY_Device_DriverProvider),
        driver_version: s(&DEVPKEY_Device_DriverVersion),
        driver_date,
        driver_inf: s(&DEVPKEY_Device_DriverInfPath),
        stack: cfg::prop_list(dn, &DEVPKEY_Device_Stack),
        status,
        problem,
        surfaces,
        interface_paths,
        props,
        instance,
        depth,
    })
}

fn walk(dn: u32, depth: usize, out: &mut Vec<Node>) {
    if out.len() > 128 || depth > 8 {
        return;
    }
    if let Some(n) = node(dn, depth) {
        out.push(n);
    }
    for c in cfg::children(dn) {
        // Stay on the USB function tree. A Bluetooth radio's children are paired wireless
        // devices, audio endpoints etc.; they are not things this USB device exposes.
        if cfg::device_id(c)
            .map(|id| on_usb_tree(&id))
            .unwrap_or(false)
        {
            walk(c, depth + 1, out);
        }
    }
}

fn on_usb_tree(id: &str) -> bool {
    const ENUMS: [&str; 7] = [
        "USB\\",
        "HID\\",
        "USBSTOR\\",
        "UASPSTOR\\",
        "SCSI\\",
        "USBPRINT\\",
        "WPDBUSENUM\\",
    ];
    let u = id.to_uppercase();
    ENUMS.iter().any(|e| u.starts_with(e))
}

/// Inspects the USB device `instance` (a hub-attached `USB\VID_..` node). Never panics:
/// a parser panic on hostile data becomes `error` instead of taking the app down.
pub fn inspect(instance: &str, behaviour: &super::risk::Behaviour) -> DeviceReport {
    let inst = instance.to_string();
    let b = behaviour.clone();
    match std::panic::catch_unwind(move || inspect_inner(&inst, &b)) {
        Ok(r) => r,
        Err(_) => {
            // Fail closed: a device whose data crashes the parser is treated as hostile.
            let (vid, pid, rev) = parse_ids(instance);
            let mut r = empty(instance, vid, pid, rev);
            r.present = true;
            r.attack_match = match (vid, pid) {
                (Some(v), Some(p)) => ids::attack_match(v, p),
                _ => None,
            };
            r.error =
                Some("inspection aborted: the device returned data the parser rejected".into());
            r.risk = super::risk::assess(&r, behaviour);
            r
        }
    }
}

fn empty(instance: &str, vid: Option<u16>, pid: Option<u16>, rev: Option<u16>) -> DeviceReport {
    DeviceReport {
        instance: instance.to_string(),
        present: false,
        title: instance.to_string(),
        vendor_label: String::new(),
        claimed_manufacturer: None,
        claimed_product: None,
        vid,
        pid,
        rev,
        serial: None,
        serial_is_unique: false,
        location: None,
        usb: None,
        nodes: Vec::new(),
        hid: Vec::new(),
        disks: Vec::new(),
        nets: Vec::new(),
        ports: Vec::new(),
        surfaces: Vec::new(),
        attack_match: None,
        risk: Risk::default(),
        inspect_ms: 0,
        error: None,
        driverless: false,
    }
}

fn inspect_inner(instance: &str, behaviour: &super::risk::Behaviour) -> DeviceReport {
    let t0 = tick_ms();
    let (mut vid, mut pid, mut rev) = parse_ids(instance);
    let mut r = empty(instance, vid, pid, rev);
    let Some(dn) = cfg::locate(instance, false) else {
        r.risk = super::risk::assess(&r, behaviour);
        return r;
    };
    r.present = true;
    r.driverless = cfg::status(dn)
        .map(|(st, _)| st & 0x8 == 0 || st & 0x400 != 0)
        .unwrap_or(false);
    walk(dn, 0, &mut r.nodes);
    r.usb = usb::read(instance);

    if let Some(u) = &r.usb {
        vid = Some(u.device.vid);
        pid = Some(u.device.pid);
        rev = Some(u.device.bcd_device);
    }
    r.vid = vid;
    r.pid = pid;
    r.rev = rev;

    for n in &r.nodes {
        for s in &n.surfaces {
            if !r.surfaces.contains(s) {
                r.surfaces.push(*s);
            }
        }
        let up = n.instance.to_uppercase();
        if up.starts_with("HID\\") {
            if let Some(h) = hid::read(&n.instance) {
                r.hid.push(h);
            }
        }
        if n.surfaces.contains(&IfaceClass::Disk) {
            r.disks.extend(storage::read(&n.instance));
        }
        if n.surfaces.contains(&IfaceClass::Network) {
            if let Some(x) = net::read(&n.instance) {
                r.nets.push(x);
            }
        }
        if n.surfaces.contains(&IfaceClass::SerialPort) {
            if let Some(p) = net::com_port(&n.instance) {
                r.ports.push((n.instance.clone(), p));
            }
        }
    }
    // Volumes are not tree children of the disk; storage::read found them by extents.
    if r.disks.iter().any(|d| !d.volumes.is_empty()) && !r.surfaces.contains(&IfaceClass::Volume) {
        r.surfaces.push(IfaceClass::Volume);
    }

    let root = r.nodes.first();
    r.location = cfg::prop_str(dn, &DEVPKEY_Device_LocationInfo);
    r.serial_is_unique = cfg::prop_u32(dn, &DEVPKEY_Device_Capabilities)
        .map(|c| c & 0x10 != 0)
        .unwrap_or(false);
    r.serial = r.usb.as_ref().and_then(|u| u.serial.clone()).or_else(|| {
        r.serial_is_unique
            .then(|| instance.rsplit('\\').next().unwrap_or("").to_string())
    });
    // Bus-reported description is the product string Windows cached at enumeration.
    let bus_desc =
        cfg::prop_str(dn, &DEVPKEY_Device_BusReportedDeviceDesc).map(|s| crate::win::sanitize(&s));
    r.claimed_manufacturer = r.usb.as_ref().and_then(|u| u.manufacturer.clone());
    r.claimed_product = r.usb.as_ref().and_then(|u| u.product.clone()).or(bus_desc);
    r.title = r
        .claimed_product
        .clone()
        .or_else(|| root.map(|n| crate::win::sanitize(&n.description)))
        .unwrap_or_else(|| instance.to_string());
    r.vendor_label = vid
        .and_then(ids::vendor_label)
        .map(str::to_string)
        .unwrap_or_else(|| "Unregistered vendor ID".into());
    r.attack_match = match (vid, pid) {
        (Some(v), Some(p)) => ids::attack_match(v, p),
        _ => None,
    };
    r.risk = super::risk::assess(&r, behaviour);
    r.inspect_ms = tick_ms() - t0;
    r
}

/// Instance IDs of present USB devices attached to a hub port (not hubs, not composite children).
pub fn present_usb_devices() -> Vec<String> {
    let mut out = Vec::new();
    for id in cfg::present_device_ids() {
        let u = id.to_uppercase();
        if !u.starts_with("USB\\") || u.contains("&MI_") || u.starts_with("USB\\ROOT_HUB") {
            continue;
        }
        if let Some(dn) = cfg::locate(&id, false) {
            if cfg::is_hub(dn, &id) {
                continue;
            }
            // Its parent must be a hub, otherwise it is a function of a composite device.
            if let Some(p) = cfg::parent(dn) {
                if let Some(pid) = cfg::device_id(p) {
                    if cfg::is_hub(p, &pid) {
                        out.push(id);
                    }
                }
            }
        }
    }
    out
}
