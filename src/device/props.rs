//! Names and human formatting for PnP device properties.

use windows_sys::Win32::Foundation::DEVPROPKEY;
use windows_sys::core::GUID;

use super::cfg::PropValue;
use crate::win::{filetime_local, guid_str};

const DEVICE: u128 = 0xa45c254e_df1c_4efd_8020_67d146a850e0;
const STATUS: u128 = 0x4340a6c5_93fa_4706_972c_7b648008a5a7;
const DEVICE2: u128 = 0x540b947e_8b40_45bc_a8a2_6a0b894cbda2;
const DRIVER: u128 = 0xa8b865dd_2e3d_4094_ad97_e593a70c75d6;
const DATES: u128 = 0x83da6326_97a6_4088_9453_a1923f573b29;
const INST: u128 = 0x78c34fc8_104a_4aca_9ea4_524d52996e57;
const CONTAINER: u128 = 0x8c7ed206_3f8a_4827_b3ab_ae9e1faefc6c;
const NAME: u128 = 0xb725f130_47ef_101a_a5f1_02608c9ebac5;
const MODEL: u128 = 0x80d81ea6_7473_4b0c_8216_efc11a2c4c8b;
const REPORTED: u128 = 0x80497100_8c73_48b9_aad9_ce387e19c56e;
const SAFE_REMOVAL: u128 = 0xafd97640_86a3_4210_b67c_289c41aabe55;
const DRVPKG: u128 = 0xcf73bb51_3abf_44a2_85e0_9a3dc7a12132;

fn g(k: &GUID) -> u128 {
    ((k.data1 as u128) << 96)
        | ((k.data2 as u128) << 80)
        | ((k.data3 as u128) << 64)
        | u64::from_be_bytes(k.data4) as u128
}

/// Friendly name for a property key, if we know it.
pub fn name(k: &DEVPROPKEY) -> Option<&'static str> {
    Some(match (g(&k.fmtid), k.pid) {
        (NAME, 10) => "Name",
        (DEVICE, 2) => "Device description",
        (DEVICE, 3) => "Hardware IDs",
        (DEVICE, 4) => "Compatible IDs",
        (DEVICE, 6) => "Service",
        (DEVICE, 9) => "Setup class",
        (DEVICE, 10) => "Class GUID",
        (DEVICE, 11) => "Driver key",
        (DEVICE, 12) => "Config flags",
        (DEVICE, 13) => "Manufacturer",
        (DEVICE, 14) => "Friendly name",
        (DEVICE, 15) => "Location",
        (DEVICE, 16) => "PDO name",
        (DEVICE, 17) => "Capabilities",
        (DEVICE, 18) => "UI number",
        (DEVICE, 19) => "Upper filters",
        (DEVICE, 20) => "Lower filters",
        (DEVICE, 21) => "Bus type GUID",
        (DEVICE, 22) => "Legacy bus type",
        (DEVICE, 23) => "Bus number",
        (DEVICE, 24) => "Enumerator",
        (DEVICE, 25) => "Security descriptor",
        (DEVICE, 26) => "Security (SDDL)",
        (DEVICE, 27) => "Device type",
        (DEVICE, 28) => "Exclusive",
        (DEVICE, 29) => "Characteristics",
        (DEVICE, 30) => "Address (port)",
        (DEVICE, 31) => "UI number format",
        (DEVICE, 32) => "Power data",
        (DEVICE, 33) => "Removal policy",
        (DEVICE, 34) => "Removal policy (default)",
        (DEVICE, 35) => "Removal policy (override)",
        (DEVICE, 36) => "Install state",
        (DEVICE, 37) => "Location paths",
        (DEVICE, 38) => "Base container ID",
        (STATUS, 2) => "DevNode status",
        (STATUS, 3) => "Problem code",
        (STATUS, 4) => "Ejection relations",
        (STATUS, 5) => "Removal relations",
        (STATUS, 6) => "Power relations",
        (STATUS, 7) => "Bus relations",
        (STATUS, 8) => "Parent",
        (STATUS, 9) => "Children",
        (STATUS, 10) => "Siblings",
        (STATUS, 11) => "Transport relations",
        (STATUS, 12) => "Problem status",
        (DEVICE2, 1) => "NUMA proximity domain",
        (DEVICE2, 2) => "DHP rebalance policy",
        (DEVICE2, 3) => "NUMA node",
        (DEVICE2, 4) => "Bus-reported description",
        (DEVICE2, 5) => "Is present",
        (DEVICE2, 6) => "Has problem",
        (DEVICE2, 7) => "Configuration ID",
        (DEVICE2, 8) => "Reported device IDs hash",
        (DEVICE2, 9) => "Physical location",
        (DEVICE2, 10) => "BIOS device name",
        (DEVICE2, 11) => "Driver problem",
        (DEVICE2, 12) => "Debugger safe",
        (DEVICE2, 13) => "Post-install in progress",
        (DEVICE2, 14) => "Driver stack",
        (DEVICE2, 15) => "Extended configuration IDs",
        (DEVICE2, 16) => "Reboot required",
        (DEVICE2, 17) => "Firmware date",
        (DEVICE2, 18) => "Firmware version",
        (DEVICE2, 19) => "Firmware revision",
        (DEVICE2, 20) => "Dependency providers",
        (DEVICE2, 21) => "Dependency dependents",
        (DEVICE2, 22) => "Soft restart supported",
        (DEVICE2, 23) => "Extended address",
        (DEVICE2, 24) => "Assigned to guest",
        (DEVICE2, 25) => "Creator process ID",
        (DEVICE2, 26) => "Firmware vendor",
        (DEVICE2, 27) => "Session ID",
        (DATES, 6) => "Session ID",
        (DATES, 100) => "Install date",
        (DATES, 101) => "First install date",
        (DATES, 102) => "Last arrival",
        (DATES, 103) => "Last removal",
        (DRIVER, 2) => "Driver date",
        (DRIVER, 3) => "Driver version",
        (DRIVER, 4) => "Driver description",
        (DRIVER, 5) => "Driver INF",
        (DRIVER, 6) => "INF section",
        (DRIVER, 7) => "INF section ext",
        (DRIVER, 8) => "Matching device ID",
        (DRIVER, 9) => "Driver provider",
        (DRIVER, 10) => "Property page provider",
        (DRIVER, 11) => "Co-installers",
        (DRIVER, 12) => "Resource picker tags",
        (DRIVER, 13) => "Resource picker exceptions",
        (DRIVER, 14) => "Driver rank",
        (DRIVER, 15) => "Driver logo level",
        (DRIVER, 17) => "No connect sound",
        (DRIVER, 18) => "Generic driver installed",
        (DRIVER, 19) => "Additional software requested",
        (INST, 256) => "Instance ID",
        (INST, 39) => "Model",
        (CONTAINER, 2) => "Container ID",
        (CONTAINER, 4) => "In local machine container",
        (MODEL, 2) => "Model ID",
        (MODEL, 3) => "Friendly name attributes",
        (MODEL, 4) => "Manufacturer attributes",
        (MODEL, 5) => "Presence not for device",
        (MODEL, 6) => "Signal strength",
        (MODEL, 7) => "Associateable by user",
        (MODEL, 8) => "Show in uninstall UI",
        (REPORTED, 2) => "Reported",
        (REPORTED, 3) => "Legacy",
        (SAFE_REMOVAL, 2) => "Safe removal required",
        (SAFE_REMOVAL, 3) => "Safe removal override",
        (DRVPKG, 2) => "Package model",
        (DRVPKG, 3) => "Vendor website",
        (DRVPKG, 4) => "Detailed description",
        (DRVPKG, 5) => "Documentation link",
        _ => return None,
    })
}

pub fn capabilities(v: u32) -> String {
    const B: [(u32, &str); 11] = [
        (0x001, "lock"),
        (0x002, "eject"),
        (0x004, "removable"),
        (0x008, "dock"),
        (0x010, "unique ID"),
        (0x020, "silent install"),
        (0x040, "raw OK"),
        (0x080, "surprise removal OK"),
        (0x100, "hardware disabled"),
        (0x200, "non-dynamic"),
        (0x400, "secure device"),
    ];
    let names: Vec<&str> = B
        .iter()
        .filter(|(b, _)| v & b != 0)
        .map(|(_, n)| *n)
        .collect();
    format!("0x{v:03X} {}", names.join(" · "))
}

pub fn devnode_status(v: u32) -> String {
    const B: [(u32, &str); 13] = [
        (0x0000_0001, "root enumerated"),
        (0x0000_0002, "driver loaded"),
        (0x0000_0004, "enum loaded"),
        (0x0000_0008, "started"),
        (0x0000_0010, "manual"),
        (0x0000_0400, "has problem"),
        (0x0000_0800, "filtered"),
        (0x0000_2000, "disableable"),
        (0x0000_4000, "removable"),
        (0x0000_8000, "private problem"),
        (0x0001_0000, "multifunction parent"),
        (0x0002_0000, "multifunction child"),
        (0x4000_0000, "hidden in Device Manager"),
    ];
    let names: Vec<&str> = B
        .iter()
        .filter(|(b, _)| v & b != 0)
        .map(|(_, n)| *n)
        .collect();
    format!("0x{v:08X} {}", names.join(" · "))
}

pub fn problem_name(p: u32) -> &'static str {
    match p {
        0 => "none",
        1 => "not configured",
        3 => "driver failed to load / out of memory",
        10 => "failed to start",
        12 => "not enough resources",
        14 => "restart required",
        18 => "reinstall drivers",
        19 => "registry problem",
        21 => "being removed",
        22 => "disabled",
        24 => "not present / missing hardware",
        28 => "no driver installed",
        29 => "disabled by firmware",
        31 => "driver failed to load",
        32 => "start type disabled",
        37 => "driver initialization failed",
        39 => "driver missing or corrupt",
        43 => "device reported a problem",
        45 => "not connected",
        47 => "prepared for safe removal",
        48 => "blocked by policy (driver blocklist)",
        52 => "unsigned driver",
        _ => "other problem",
    }
}

fn removal_policy(v: u32) -> &'static str {
    match v {
        1 => "not removable",
        2 => "expect orderly removal",
        3 => "expect surprise removal",
        _ => "unknown",
    }
}

fn hex(b: &[u8], max: usize) -> String {
    let mut s: String = b.iter().take(max).map(|x| format!("{x:02X} ")).collect();
    if b.len() > max {
        s.push_str(&format!("… ({} bytes)", b.len()));
    }
    s.trim_end().to_string()
}

/// Human rendering of a property value, with special cases for well-known keys.
pub fn format(k: &DEVPROPKEY, v: &PropValue) -> String {
    let key = (g(&k.fmtid), k.pid);
    match (key, v) {
        ((DEVICE, 17), PropValue::U32(x)) => capabilities(*x),
        ((STATUS, 2), PropValue::U32(x)) => devnode_status(*x),
        ((STATUS, 3), PropValue::U32(x)) => format!("{x} · {}", problem_name(*x)),
        ((DEVICE, 33..=35), PropValue::U32(x)) => format!("{x} · {}", removal_policy(*x)),
        ((DEVICE, 30), PropValue::U32(x)) => format!("{x}"),
        _ => format_value(v),
    }
}

pub fn format_value(v: &PropValue) -> String {
    match v {
        PropValue::Str(s) => crate::win::sanitize(s),
        PropValue::StrList(l) => l
            .iter()
            .map(|s| crate::win::sanitize(s))
            .collect::<Vec<_>>()
            .join("\n"),
        PropValue::U8(x) => format!("{x}"),
        PropValue::I16(x) => format!("{x}"),
        PropValue::U16(x) => format!("{x} (0x{x:04X})"),
        PropValue::I32(x) => format!("{x}"),
        PropValue::U32(x) => format!("{x} (0x{x:08X})"),
        PropValue::I64(x) => format!("{x}"),
        PropValue::U64(x) => format!("{x}"),
        PropValue::F64(x) => format!("{x}"),
        PropValue::Bool(b) => if *b { "yes" } else { "no" }.into(),
        PropValue::Guid(g) => format!("{{{}}}", guid_str(g)),
        PropValue::FileTime(t) => filetime_local(*t),
        PropValue::Binary(b) => hex(b, 32),
        PropValue::Key(g, p) => format!("{{{}}} {p}", guid_str(g)),
        PropValue::Other(t, b) => format!("type 0x{t:X}: {}", hex(b, 24)),
    }
}
