//! CfgMgr32 wrappers: device IDs, the device tree, and generic property reading.
//! Everything here is read-only and works without admin rights.

use std::ptr::null;

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_GETIDLIST_FILTER_PRESENT, CM_Get_Child, CM_Get_DevNode_Property_Keys,
    CM_Get_DevNode_PropertyW, CM_Get_DevNode_Status, CM_Get_Device_ID_List_SizeW,
    CM_Get_Device_ID_ListW, CM_Get_Device_IDW, CM_Get_Device_Interface_PropertyW, CM_Get_Parent,
    CM_Get_Sibling, CM_LOCATE_DEVNODE_NORMAL, CM_LOCATE_DEVNODE_PHANTOM, CM_Locate_DevNodeW,
    CR_BUFFER_SMALL, CR_SUCCESS,
};
use windows_sys::Win32::Devices::Properties::{DEVPKEY_Device_InstanceId, DEVPROPTYPE};
use windows_sys::Win32::Foundation::DEVPROPKEY;
use windows_sys::core::GUID;

use crate::win::{from_wide, guid_str, multi_sz, wide};

/// Instance IDs of every device currently present.
pub fn present_device_ids() -> Vec<String> {
    for _ in 0..4 {
        let mut len = 0u32;
        if unsafe { CM_Get_Device_ID_List_SizeW(&mut len, null(), CM_GETIDLIST_FILTER_PRESENT) }
            != CR_SUCCESS
        {
            return Vec::new();
        }
        let mut buf = vec![0u16; len as usize + 64];
        let r = unsafe {
            CM_Get_Device_ID_ListW(
                null(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                CM_GETIDLIST_FILTER_PRESENT,
            )
        };
        if r == CR_SUCCESS {
            return multi_sz(&buf);
        }
        if r != CR_BUFFER_SMALL {
            break;
        }
    }
    Vec::new()
}

/// Device node handle for an instance ID (present devices only unless `phantom`).
pub fn locate(instance: &str, phantom: bool) -> Option<u32> {
    let mut dn = 0u32;
    let w = wide(instance);
    let flags = if phantom {
        CM_LOCATE_DEVNODE_PHANTOM
    } else {
        CM_LOCATE_DEVNODE_NORMAL
    };
    (unsafe { CM_Locate_DevNodeW(&mut dn, w.as_ptr(), flags) } == CR_SUCCESS).then_some(dn)
}

pub fn device_id(dn: u32) -> Option<String> {
    let mut buf = [0u16; 256];
    (unsafe { CM_Get_Device_IDW(dn, buf.as_mut_ptr(), buf.len() as u32, 0) } == CR_SUCCESS)
        .then(|| from_wide(&buf))
}

pub fn parent(dn: u32) -> Option<u32> {
    let mut p = 0u32;
    (unsafe { CM_Get_Parent(&mut p, dn, 0) } == CR_SUCCESS).then_some(p)
}

pub fn children(dn: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let mut c = 0u32;
    if unsafe { CM_Get_Child(&mut c, dn, 0) } != CR_SUCCESS {
        return out;
    }
    out.push(c);
    let mut cur = c;
    while out.len() < 256 {
        let mut s = 0u32;
        if unsafe { CM_Get_Sibling(&mut s, cur, 0) } != CR_SUCCESS {
            break;
        }
        out.push(s);
        cur = s;
    }
    out
}

/// (status flags, problem code)
pub fn status(dn: u32) -> Option<(u32, u32)> {
    let (mut st, mut prob) = (0u32, 0u32);
    (unsafe { CM_Get_DevNode_Status(&mut st, &mut prob, dn, 0) } == CR_SUCCESS)
        .then_some((st, prob))
}

/// The device instance an interface path belongs to (exact, from PnP; not string munging).
pub fn interface_instance(path: &str) -> Option<String> {
    let w = wide(path);
    let mut ty: DEVPROPTYPE = 0;
    let mut buf = [0u8; 1024];
    let mut size = buf.len() as u32;
    let r = unsafe {
        CM_Get_Device_Interface_PropertyW(
            w.as_ptr(),
            &DEVPKEY_Device_InstanceId,
            &mut ty,
            buf.as_mut_ptr(),
            &mut size,
            0,
        )
    };
    if r != CR_SUCCESS {
        return None;
    }
    let u16s: Vec<u16> = buf[..size as usize]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(from_wide(&u16s))
}

/// Best-effort instance ID from an interface path when the interface is already gone.
pub fn instance_from_path(path: &str) -> String {
    let s = path.strip_prefix(r"\\?\").unwrap_or(path);
    let s = match s.find("#{") {
        Some(i) => &s[..i],
        None => s,
    };
    s.replace('#', "\\").to_uppercase()
}

/// The USB *device* node (the one attached to a hub port) that `instance` belongs to.
/// Climbs from a HID/storage/interface child through `USB\..&MI_xx` composite nodes and
/// stops below the first hub.
pub fn usb_root(instance: &str) -> Option<String> {
    let mut dn = locate(instance, false)?;
    let mut best = None;
    for _ in 0..12 {
        let id = device_id(dn)?;
        let is_usb = id.len() > 4 && id[..4].eq_ignore_ascii_case("USB\\");
        if is_usb {
            if is_hub(dn, &id) {
                break;
            }
            best = Some(id);
        } else if best.is_some() {
            break;
        }
        match parent(dn) {
            Some(p) => dn = p,
            None => break,
        }
    }
    best
}

/// True for root hubs and external hubs.
pub fn is_hub(dn: u32, id: &str) -> bool {
    if id.to_uppercase().starts_with("USB\\ROOT_HUB") {
        return true;
    }
    use windows_sys::Win32::Devices::Properties::DEVPKEY_Device_Service;
    match prop_str(dn, &DEVPKEY_Device_Service) {
        Some(s) => {
            let s = s.to_ascii_lowercase();
            s == "usbhub" || s == "usbhub3" || s == "usbhub20"
        }
        None => false,
    }
}

// ---------------------------------------------------------------- properties

pub const DEVPROP_TYPEMOD_ARRAY: u32 = 0x1000;
pub const DEVPROP_TYPEMOD_LIST: u32 = 0x2000;

#[derive(Clone)]
pub enum PropValue {
    Str(String),
    StrList(Vec<String>),
    U8(u8),
    I16(i16),
    U16(u16),
    I32(i32),
    U32(u32),
    I64(i64),
    U64(u64),
    F64(f64),
    Bool(bool),
    Guid(GUID),
    FileTime(u64),
    Binary(Vec<u8>),
    Key(GUID, u32),
    Other(u32, Vec<u8>),
}

fn rd<const N: usize>(b: &[u8]) -> Option<[u8; N]> {
    b.get(..N).and_then(|s| s.try_into().ok())
}

fn read_guid(b: &[u8]) -> Option<GUID> {
    let b: [u8; 16] = rd(b)?;
    Some(GUID {
        data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        data2: u16::from_le_bytes([b[4], b[5]]),
        data3: u16::from_le_bytes([b[6], b[7]]),
        data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
    })
}

fn utf16(b: &[u8]) -> Vec<u16> {
    b.chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect()
}

pub fn decode(ty: u32, b: &[u8]) -> PropValue {
    let base = ty & 0x0FFF;
    let v = match (ty, base) {
        (0x12, _) | (0x19, _) => Some(PropValue::Str(from_wide(&utf16(b)))),
        (t, 0x12) if t & DEVPROP_TYPEMOD_LIST != 0 => Some(PropValue::StrList(multi_sz(&utf16(b)))),
        (t, 0x03) if t & DEVPROP_TYPEMOD_ARRAY != 0 => Some(PropValue::Binary(b.to_vec())),
        (0x03, _) => b.first().map(|&x| PropValue::U8(x)),
        (0x04, _) => rd(b).map(|a| PropValue::I16(i16::from_le_bytes(a))),
        (0x05, _) => rd(b).map(|a| PropValue::U16(u16::from_le_bytes(a))),
        (0x06, _) | (0x16, _) | (0x17, _) => rd(b).map(|a| PropValue::I32(i32::from_le_bytes(a))),
        (0x07, _) | (0x15, _) => rd(b).map(|a| PropValue::U32(u32::from_le_bytes(a))),
        (0x08, _) => rd(b).map(|a| PropValue::I64(i64::from_le_bytes(a))),
        (0x09, _) => rd(b).map(|a| PropValue::U64(u64::from_le_bytes(a))),
        (0x0B, _) => rd(b).map(|a| PropValue::F64(f64::from_le_bytes(a))),
        (0x0D, _) => read_guid(b).map(PropValue::Guid),
        (0x10, _) => rd(b).map(|a| PropValue::FileTime(u64::from_le_bytes(a))),
        (0x11, _) => b.first().map(|&x| PropValue::Bool(x != 0)),
        (0x14, _) => read_guid(b)
            .and_then(|g| rd(&b[16..]).map(|p| PropValue::Key(g, u32::from_le_bytes(p)))),
        _ => None,
    };
    v.unwrap_or_else(|| PropValue::Other(ty, b.to_vec()))
}

fn get_raw(dn: u32, key: &DEVPROPKEY) -> Option<(u32, Vec<u8>)> {
    let mut ty: DEVPROPTYPE = 0;
    let mut size = 0u32;
    let r =
        unsafe { CM_Get_DevNode_PropertyW(dn, key, &mut ty, std::ptr::null_mut(), &mut size, 0) };
    if r != CR_BUFFER_SMALL && r != CR_SUCCESS {
        return None;
    }
    if size == 0 {
        return Some((ty, Vec::new()));
    }
    let mut buf = vec![0u8; size as usize];
    let r = unsafe { CM_Get_DevNode_PropertyW(dn, key, &mut ty, buf.as_mut_ptr(), &mut size, 0) };
    (r == CR_SUCCESS).then(|| {
        buf.truncate(size as usize);
        (ty, buf)
    })
}

pub fn prop(dn: u32, key: &DEVPROPKEY) -> Option<PropValue> {
    get_raw(dn, key).map(|(t, b)| decode(t, &b))
}

pub fn prop_str(dn: u32, key: &DEVPROPKEY) -> Option<String> {
    match prop(dn, key)? {
        PropValue::Str(s) if !s.is_empty() => Some(s),
        PropValue::StrList(l) => l.into_iter().next(),
        _ => None,
    }
}

pub fn prop_list(dn: u32, key: &DEVPROPKEY) -> Vec<String> {
    match prop(dn, key) {
        Some(PropValue::StrList(l)) => l,
        Some(PropValue::Str(s)) if !s.is_empty() => vec![s],
        _ => Vec::new(),
    }
}

pub fn prop_u32(dn: u32, key: &DEVPROPKEY) -> Option<u32> {
    match prop(dn, key)? {
        PropValue::U32(v) => Some(v),
        PropValue::I32(v) => Some(v as u32),
        _ => None,
    }
}

/// Every property key the device node has.
pub fn all_keys(dn: u32) -> Vec<DEVPROPKEY> {
    let mut n = 0u32;
    let r = unsafe { CM_Get_DevNode_Property_Keys(dn, std::ptr::null_mut(), &mut n, 0) };
    if (r != CR_BUFFER_SMALL && r != CR_SUCCESS) || n == 0 {
        return Vec::new();
    }
    let mut keys = vec![
        DEVPROPKEY {
            fmtid: GUID::from_u128(0),
            pid: 0
        };
        n as usize
    ];
    let r = unsafe { CM_Get_DevNode_Property_Keys(dn, keys.as_mut_ptr(), &mut n, 0) };
    if r != CR_SUCCESS {
        return Vec::new();
    }
    keys.truncate(n as usize);
    keys
}

/// Every property of a device node, decoded.
pub fn all_props(dn: u32) -> Vec<(DEVPROPKEY, PropValue)> {
    all_keys(dn)
        .into_iter()
        .filter_map(|k| get_raw(dn, &k).map(|(t, b)| (k, decode(t, &b))))
        .collect()
}

pub fn key_id(k: &DEVPROPKEY) -> String {
    format!("{{{}}} {}", guid_str(&k.fmtid), k.pid)
}

/// Present device-interface paths of class `guid` that belong to `instance`.
pub fn interfaces_of(guid: &GUID, instance: &str) -> Vec<String> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_Device_Interface_List_SizeW,
        CM_Get_Device_Interface_ListW,
    };
    let w = wide(instance);
    for _ in 0..3 {
        let mut len = 0u32;
        if unsafe {
            CM_Get_Device_Interface_List_SizeW(
                &mut len,
                guid,
                w.as_ptr(),
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        } != CR_SUCCESS
        {
            return Vec::new();
        }
        if len <= 1 {
            return Vec::new();
        }
        let mut buf = vec![0u16; len as usize];
        let r = unsafe {
            CM_Get_Device_Interface_ListW(
                guid,
                w.as_ptr(),
                buf.as_mut_ptr(),
                len,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if r == CR_SUCCESS {
            return multi_sz(&buf);
        }
        if r != CR_BUFFER_SMALL {
            break;
        }
    }
    Vec::new()
}

/// Reads a string value from a device node's hardware (`software == false`) or driver key.
pub fn devnode_reg_string(dn: u32, software: bool, name: &str) -> Option<String> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Open_DevNode_Key, CM_REGISTRY_HARDWARE, CM_REGISTRY_SOFTWARE,
        RegDisposition_OpenExisting,
    };
    use windows_sys::Win32::System::Registry::{HKEY, KEY_READ, RegCloseKey, RegQueryValueExW};
    let mut hk: HKEY = std::ptr::null_mut();
    let flags = if software {
        CM_REGISTRY_SOFTWARE
    } else {
        CM_REGISTRY_HARDWARE
    };
    if unsafe { CM_Open_DevNode_Key(dn, KEY_READ, 0, RegDisposition_OpenExisting, &mut hk, flags) }
        != CR_SUCCESS
    {
        return None;
    }
    let n = wide(name);
    let mut buf = [0u16; 512];
    let mut cb = (buf.len() * 2) as u32;
    let mut ty = 0u32;
    let r = unsafe {
        RegQueryValueExW(
            hk,
            n.as_ptr(),
            std::ptr::null(),
            &mut ty,
            buf.as_mut_ptr() as *mut u8,
            &mut cb,
        )
    };
    unsafe { RegCloseKey(hk) };
    (r == 0).then(|| from_wide(&buf[..(cb as usize / 2).min(buf.len())]))
}

/// True if the device belongs to the computer itself (the "local machine" container),
/// e.g. a laptop's built-in keyboard, touchpad or webcam.
pub fn is_internal(instance: &str) -> bool {
    use windows_sys::Win32::Devices::Properties::DEVPKEY_Device_InLocalMachineContainer;
    let Some(dn) = locate(instance, false) else {
        return false;
    };
    matches!(
        prop(dn, &DEVPKEY_Device_InLocalMachineContainer),
        Some(PropValue::Bool(true))
    )
}

/// Every present interface path of class `guid` on the machine.
pub fn interfaces_present(guid: &GUID) -> Vec<String> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_Device_Interface_List_SizeW,
        CM_Get_Device_Interface_ListW,
    };
    for _ in 0..3 {
        let mut len = 0u32;
        if unsafe {
            CM_Get_Device_Interface_List_SizeW(
                &mut len,
                guid,
                std::ptr::null(),
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        } != CR_SUCCESS
            || len <= 1
        {
            return Vec::new();
        }
        let mut buf = vec![0u16; len as usize];
        let r = unsafe {
            CM_Get_Device_Interface_ListW(
                guid,
                std::ptr::null(),
                buf.as_mut_ptr(),
                len,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if r == CR_SUCCESS {
            return multi_sz(&buf);
        }
        if r != CR_BUFFER_SMALL {
            break;
        }
    }
    Vec::new()
}

/// True if the USB device an interface belongs to reports a unique serial number
/// (CM_DEVCAP_UNIQUEID), i.e. its instance ID does not just describe the port.
pub fn has_unique_serial(instance: &str) -> bool {
    use windows_sys::Win32::Devices::Properties::DEVPKEY_Device_Capabilities;
    let Some(root) = usb_root(instance) else {
        return false;
    };
    let Some(dn) = locate(&root, false) else {
        return false;
    };
    prop_u32(dn, &DEVPKEY_Device_Capabilities)
        .map(|c| c & 0x10 != 0)
        .unwrap_or(false)
}

/// Instance IDs of every device Windows knows about, plugged in or not.
pub fn all_device_ids() -> Vec<String> {
    for _ in 0..4 {
        let mut len = 0u32;
        if unsafe { CM_Get_Device_ID_List_SizeW(&mut len, null(), 0) } != CR_SUCCESS {
            return Vec::new();
        }
        let mut buf = vec![0u16; len as usize + 64];
        let r = unsafe { CM_Get_Device_ID_ListW(null(), buf.as_mut_ptr(), buf.len() as u32, 0) };
        if r == CR_SUCCESS {
            return multi_sz(&buf);
        }
        if r != CR_BUFFER_SMALL {
            break;
        }
    }
    Vec::new()
}
