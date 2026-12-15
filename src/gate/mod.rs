//! Quarantine gate: new USB devices get no driver until the user approves them.
//!
//! Mechanism: Windows' layered Device Installation Restriction policy
//! (`HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`), see
//! docs/research/zero-trust-usb.md §2.1. Everything present when the gate is enabled is
//! allowlisted by exact instance ID; everything new is denied by device ID / setup class /
//! removable, so the hub enumerates it (descriptors stay readable) but no function driver
//! loads: it cannot type, mount or reach the network.
//!
//! Safety rules (research §6.3): never retroactive, never deny Disk/Net/USB classes, exact
//! backup and restore of any pre-existing policy, a self-test that proves enforcement
//! before claiming protection, a keep-or-revert countdown after enabling, and only an
//! elevated (UAC) process can loosen anything.

pub mod elevate;
pub mod policy;
pub mod reg;
pub mod selftest;
pub mod service;

pub const RESTRICTIONS: &str = r"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions";
pub const APP_KEY: &str = r"SOFTWARE\notsobadUSB";
pub const GATE_KEY: &str = r"SOFTWARE\notsobadUSB\Gate";
pub const BACKUP_KEY: &str = r"SOFTWARE\notsobadUSB\Gate\Backup";
pub const ONCE_KEY: &str = r"SOFTWARE\notsobadUSB\Gate\Once";
pub const SERVICE_NAME: &str = "notsobadUSB";

/// Device IDs denied for anything not allowlisted. Matched against hardware AND compatible
/// IDs. Deliberately no `USB\Class_FF` (it would kill the usbipd/VBox capture stub) and no
/// root hubs or host controllers.
pub const DENY_DEVICE_IDS: &[&str] = &[
    r"USB\COMPOSITE",
    r"USB\Class_01",
    r"USB\Class_02",
    r"USB\Class_03",
    r"USB\Class_06",
    r"USB\Class_07",
    r"USB\Class_08",
    r"USB\Class_09",
    r"USB\Class_0A",
    r"USB\Class_0B",
    r"USB\Class_0E",
    r"USB\Class_E0",
    r"USB\Class_EF",
    "HID_DEVICE_SYSTEM_KEYBOARD",
    "HID_DEVICE_SYSTEM_MOUSE",
];

/// Setup classes denied as a backstop. NOT DiskDrive, Net, CDROM or USB: denying those can
/// brick a machine or break Hyper-V/WSL virtual NICs and ISO/VHD mounts.
pub const DENY_CLASSES: &[&str] = &[
    "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}", // HIDClass
    "{4d36e96b-e325-11ce-bfc1-08002be10318}", // Keyboard
    "{4d36e96f-e325-11ce-bfc1-08002be10318}", // Mouse
    "{4d36e978-e325-11ce-bfc1-08002be10318}", // Ports (COM)
    "{eec5ad98-8080-425f-922a-dabf3de3f69a}", // WPD
];

/// What the user approved a held device as.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// Every function of the device.
    Full,
    /// Mass storage only, disk set read-only; keyboard/network/serial functions stay blocked.
    StorageReadOnly,
    /// HID only (keyboard/mouse); storage/network/serial stay blocked.
    HidOnly,
}

impl Mode {
    pub fn arg(self) -> &'static str {
        match self {
            Mode::Full => "full",
            Mode::StorageReadOnly => "storage",
            Mode::HidOnly => "hid",
        }
    }
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "full" => Some(Mode::Full),
            "storage" => Some(Mode::StorageReadOnly),
            "hid" => Some(Mode::HidOnly),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Mode::Full => "everything it offers",
            Mode::StorageReadOnly => "read-only storage (keyboard, network and serial stay blocked)",
            Mode::HidOnly => "keyboard/mouse only (storage, network and serial stay blocked)",
        }
    }
}

/// Gate state as an unelevated process can see it (HKLM is readable by users).
#[derive(Clone, Debug, Default)]
pub struct GateState {
    pub enabled: bool,
    /// Policy values exist but were not written by us.
    pub foreign_policy: bool,
    pub allow_count: usize,
    pub self_test: Option<String>,
    pub since: Option<String>,
    pub service: service::SvcState,
    pub once: usize,
}

pub fn state() -> GateState {
    let mut s = GateState { service: service::status(), ..Default::default() };
    let ours = reg::open(GATE_KEY, false);
    s.enabled = ours.as_ref().and_then(|k| k.dword("Enabled")).unwrap_or(0) == 1;
    s.self_test = ours.as_ref().and_then(|k| k.sz("SelfTest"));
    s.since = ours.as_ref().and_then(|k| k.sz("Since"));
    s.allow_count = reg::read_list(&format!(r"{RESTRICTIONS}\AllowInstanceIDs")).len();
    s.foreign_policy = !s.enabled && reg::exists(RESTRICTIONS);
    s.once = reg::open(ONCE_KEY, false).map(|k| k.values().len()).unwrap_or(0);
    s
}

/// True when this process runs elevated (high integrity, admin token).
pub fn is_elevated() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}
