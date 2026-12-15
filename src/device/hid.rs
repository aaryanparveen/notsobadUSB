//! HID capabilities via hid.dll. Keyboards and mice are opened exclusively by Windows,
//! so the handle is opened with zero desired access (attributes and caps still work).

use windows_sys::Win32::Devices::HumanInterfaceDevice::{
    GUID_DEVINTERFACE_HID, HIDD_ATTRIBUTES, HIDP_BUTTON_CAPS, HIDP_CAPS, HIDP_STATUS_SUCCESS,
    HidD_FreePreparsedData, HidD_GetAttributes, HidD_GetManufacturerString, HidD_GetPreparsedData,
    HidD_GetProductString, HidD_GetSerialNumberString, HidP_GetButtonCaps, HidP_GetCaps,
    HidP_Input, HidP_Output,
};

use super::cfg;
use crate::win::{Handle, from_wide, open_device};

#[derive(Clone, Debug)]
pub struct HidInfo {
    pub instance: String,
    pub path: String,
    pub vid: u16,
    pub pid: u16,
    pub version: u16,
    pub usage_page: u16,
    pub usage: u16,
    pub input_len: u16,
    pub output_len: u16,
    pub feature_len: u16,
    pub link_collections: u16,
    pub input_buttons: u16,
    pub input_values: u16,
    pub output_buttons: u16,
    pub output_values: u16,
    pub feature_buttons: u16,
    pub feature_values: u16,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    /// Keyboard has an LED output report (usage page 0x08). Real keyboards almost always do.
    pub has_led_output: bool,
    /// Range of key usages the keyboard can report (usage page 0x07).
    pub key_usage_range: Option<(u16, u16)>,
}

impl HidInfo {
    pub fn usage_name(&self) -> String {
        usage_name(self.usage_page, self.usage)
    }
    pub fn is_keyboard(&self) -> bool {
        self.usage_page == 0x01 && self.usage == 0x06
    }
}

pub fn usage_name(page: u16, usage: u16) -> String {
    let s = match (page, usage) {
        (0x01, 0x01) => "Pointer",
        (0x01, 0x02) => "Mouse",
        (0x01, 0x04) => "Joystick",
        (0x01, 0x05) => "Gamepad",
        (0x01, 0x06) => "Keyboard",
        (0x01, 0x07) => "Keypad",
        (0x01, 0x08) => "Multi-axis controller",
        (0x01, 0x80) => "System control",
        (0x0C, 0x01) => "Consumer control",
        (0x0D, 0x04) => "Touch screen",
        (0x0D, 0x05) => "Touch pad",
        (0x0D, 0x02) => "Pen",
        (0x0B, _) => "Telephony",
        (0x20, _) => "Sensor",
        (0x84, _) | (0x85, _) => "Power / battery",
        (0x0F, _) => "Physical interface (force feedback)",
        (0x12, _) => "Eye/head tracker",
        (0x14, _) => "Auxiliary display",
        (0x59, _) => "Lighting",
        (0xFF00..=0xFFFF, _) => {
            return format!("Vendor-defined (page 0x{page:04X}, usage 0x{usage:02X})");
        }
        _ => return format!("page 0x{page:04X} usage 0x{usage:02X}"),
    };
    s.to_string()
}

fn hid_string(
    h: &Handle,
    f: unsafe extern "system" fn(
        windows_sys::Win32::Foundation::HANDLE,
        *mut core::ffi::c_void,
        u32,
    ) -> bool,
) -> Option<String> {
    // Buffers of 4096 bytes or more are rejected with ERROR_INVALID_PARAMETER; 254 covers any USB string.
    let mut buf = [0u16; 127];
    let ok = unsafe { f(h.0, buf.as_mut_ptr() as *mut _, (buf.len() * 2) as u32) };
    let s = crate::win::sanitize(&from_wide(&buf));
    (ok && !s.is_empty()).then_some(s)
}

pub fn read_path(instance: &str, path: &str) -> Option<HidInfo> {
    let h = open_device(path)?;
    let mut attr = HIDD_ATTRIBUTES {
        Size: std::mem::size_of::<HIDD_ATTRIBUTES>() as u32,
        VendorID: 0,
        ProductID: 0,
        VersionNumber: 0,
    };
    if !unsafe { HidD_GetAttributes(h.0, &mut attr) } {
        return None;
    }
    let mut info = HidInfo {
        instance: instance.to_string(),
        path: path.to_string(),
        vid: attr.VendorID,
        pid: attr.ProductID,
        version: attr.VersionNumber,
        usage_page: 0,
        usage: 0,
        input_len: 0,
        output_len: 0,
        feature_len: 0,
        link_collections: 0,
        input_buttons: 0,
        input_values: 0,
        output_buttons: 0,
        output_values: 0,
        feature_buttons: 0,
        feature_values: 0,
        manufacturer: hid_string(&h, HidD_GetManufacturerString),
        product: hid_string(&h, HidD_GetProductString),
        serial: hid_string(&h, HidD_GetSerialNumberString),
        has_led_output: false,
        key_usage_range: None,
    };
    let mut pp: isize = 0;
    if unsafe { HidD_GetPreparsedData(h.0, &mut pp) } && pp != 0 {
        let mut caps: HIDP_CAPS = unsafe { std::mem::zeroed() };
        if unsafe { HidP_GetCaps(pp, &mut caps) } == HIDP_STATUS_SUCCESS {
            info.usage_page = caps.UsagePage;
            info.usage = caps.Usage;
            info.input_len = caps.InputReportByteLength;
            info.output_len = caps.OutputReportByteLength;
            info.feature_len = caps.FeatureReportByteLength;
            info.link_collections = caps.NumberLinkCollectionNodes;
            info.input_buttons = caps.NumberInputButtonCaps;
            info.input_values = caps.NumberInputValueCaps;
            info.output_buttons = caps.NumberOutputButtonCaps;
            info.output_values = caps.NumberOutputValueCaps;
            info.feature_buttons = caps.NumberFeatureButtonCaps;
            info.feature_values = caps.NumberFeatureValueCaps;

            let button_caps = |kind, n: u16| -> Vec<HIDP_BUTTON_CAPS> {
                if n == 0 {
                    return Vec::new();
                }
                let mut v: Vec<HIDP_BUTTON_CAPS> = vec![unsafe { std::mem::zeroed() }; n as usize];
                let mut len = n;
                if unsafe { HidP_GetButtonCaps(kind, v.as_mut_ptr(), &mut len, pp) }
                    == HIDP_STATUS_SUCCESS
                {
                    v.truncate(len as usize);
                    v
                } else {
                    Vec::new()
                }
            };
            for b in button_caps(HidP_Output, caps.NumberOutputButtonCaps) {
                if b.UsagePage == 0x08 {
                    info.has_led_output = true;
                }
            }
            for b in button_caps(HidP_Input, caps.NumberInputButtonCaps) {
                if b.UsagePage == 0x07 {
                    let (lo, hi) = if b.IsRange {
                        unsafe { (b.Anonymous.Range.UsageMin, b.Anonymous.Range.UsageMax) }
                    } else {
                        unsafe { (b.Anonymous.NotRange.Usage, b.Anonymous.NotRange.Usage) }
                    };
                    info.key_usage_range = Some(match info.key_usage_range {
                        Some((a, z)) => (a.min(lo), z.max(hi)),
                        None => (lo, hi),
                    });
                }
            }
        }
        unsafe { HidD_FreePreparsedData(pp) };
    }
    Some(info)
}

/// HID info for a `HID\...` device node.
pub fn read(instance: &str) -> Option<HidInfo> {
    let path = cfg::interfaces_of(&GUID_DEVINTERFACE_HID, instance)
        .into_iter()
        .next()?;
    read_path(instance, &path)
}
