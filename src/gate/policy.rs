//! The device-install policy behind the gate, with a crash-safe state machine.
//! Design: docs/review/gate-grill.md §14. Everything that writes needs an elevated token;
//! `plan()`, `phase()` and `integrity()` are read-only.
//!
//! State (HKLM\SOFTWARE\notsobadUSB\Gate\State, flushed at every transition):
//!   Off --enable--> Enabling --self-test pass--> On
//!                   Enabling --any failure-----> Disabling --verified restore--> Off
//!   On --disable--> Disabling --verified restore--> Off
//! Any privileged entry point first finishes an interrupted Enabling/Disabling (recover()).
//! The backup of a pre-existing policy is written once and deleted only after a restore has
//! been read back and compared byte for byte.

use std::collections::BTreeSet;

use super::{BACKUP_KEY, DENY_CLASSES, DENY_DEVICE_IDS, GATE_KEY, Mode, ONCE_KEY, RESTRICTIONS, reg};
use crate::device::cfg;

pub const ALLOW_IDS: &str = "AllowInstanceIDs";
const DENY_IDS: &str = "DenyDeviceIDs";
const DENY_CLS: &str = "DenyDeviceClasses";
const ALLOW_CLS: &str = "AllowDeviceClasses";

/// Classes the removable-device rule must not catch (monitors, printers): collateral fix.
/// They lose to the device-ID denies, so a USB printer-class gadget is still blocked.
const ALLOW_CLASSES: &[&str] = &[
    "{4d36e96e-e325-11ce-bfc1-08002be10318}", // Monitor
    "{4d36e979-e325-11ce-bfc1-08002be10318}", // Printer
    "{1ed2bbf9-11f0-4084-b21f-ad83a8e6dcdc}", // PrintQueue
];

/// Extra device IDs: Microsoft OS-descriptor compatible IDs that turn a vendor-class (0xFF)
/// function into a network adapter or a phone without any USB class code.
const DENY_EXTRA: &[&str] = &[r"USB\MS_COMP_RNDIS", r"USB\MS_COMP_MTP"];

/// Removed from the denies in keyboard-friendly mode (new keyboards/mice are then the
/// Keyboard Shield's job: held until their code is typed). Lockout-proof for desktops.
const HID_DENIES: &[&str] = &[r"USB\COMPOSITE", r"USB\Class_03", "HID_DEVICE_SYSTEM_KEYBOARD", "HID_DEVICE_SYSTEM_MOUSE"];
const HID_CLASSES: &[&str] = &["{745a17a0-74d3-11d0-b6fe-00a0c90f57da}", "{4d36e96b-e325-11ce-bfc1-08002be10318}", "{4d36e96f-e325-11ce-bfc1-08002be10318}"];

pub type Log<'a> = &'a mut dyn FnMut(&str);

pub fn list_path(name: &str) -> String {
    format!(r"{RESTRICTIONS}\{name}")
}

// ------------------------------------------------------------------ state

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Off,
    Enabling,
    On,
    NotEnforced,
    Disabling,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Phase::Off => "Off",
            Phase::Enabling => "Enabling",
            Phase::On => "On",
            Phase::NotEnforced => "NotEnforced",
            Phase::Disabling => "Disabling",
        }
    }
}

pub fn phase() -> Phase {
    match reg::open(GATE_KEY, false).and_then(|k| k.sz("State")).as_deref() {
        Some("Enabling") => Phase::Enabling,
        Some("On") => Phase::On,
        Some("NotEnforced") => Phase::NotEnforced,
        Some("Disabling") => Phase::Disabling,
        _ => Phase::Off,
    }
}

fn set_phase(p: Phase) -> Result<(), String> {
    let k = reg::create(GATE_KEY).map_err(|e| format!("gate key: error {e}"))?;
    k.set_sz("State", p.name()).map_err(|e| format!("state: error {e}"))?;
    k.flush();
    Ok(())
}

fn gate_set(name: &str, v: &str) {
    if let Ok(k) = reg::create(GATE_KEY) {
        let _ = k.set_sz(name, v);
        k.flush();
    }
}

/// FNV-1a over the policy tree, to detect tampering or half-written states.
pub fn policy_hash() -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |b: &[u8]| {
        for x in b {
            h ^= *x as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    };
    for (rel, name, ty, data) in reg::snapshot(RESTRICTIONS).unwrap_or_default() {
        eat(rel.to_uppercase().as_bytes());
        eat(b"\0");
        eat(name.to_uppercase().as_bytes());
        eat(&ty.to_le_bytes());
        eat(&data);
    }
    format!("{h:016x}")
}

/// On: the live policy still matches what we last wrote.
pub fn integrity() -> Result<(), String> {
    let want = reg::open(GATE_KEY, false).and_then(|k| k.sz("PolicyHash")).unwrap_or_default();
    let k = reg::open(RESTRICTIONS, false).ok_or("the policy key is missing")?;
    for flag in ["AllowDenyLayered", ALLOW_IDS, DENY_IDS, DENY_CLS, "DenyRemovableDevices"] {
        if k.dword(flag) != Some(1) {
            return Err(format!("{flag} is not set"));
        }
    }
    if reg::read_list(&list_path(DENY_IDS)).is_empty() || reg::read_list(&list_path(ALLOW_IDS)).is_empty() {
        return Err("a policy list is empty".into());
    }
    if !want.is_empty() && policy_hash() != want {
        return Err("the policy was changed outside notsobadUSB".into());
    }
    Ok(())
}

fn record_hash() {
    gate_set("PolicyHash", &policy_hash());
}

// ------------------------------------------------------------------ plan

/// What enabling would write. Read-only.
pub struct Plan {
    pub allow: Vec<String>,
    pub deny_ids: Vec<String>,
    pub deny_classes: Vec<String>,
    pub allow_classes: Vec<String>,
    /// USB-related devices Windows remembers but that are not plugged in. Installed devices
    /// skip the policy forever, so these are forgotten (uninstalled) at enable by default.
    pub phantoms: Vec<String>,
    /// Pre-existing values that weaken the gate (they would stay in force).
    pub foreign: Vec<String>,
    pub existing_policy: bool,
    pub hid_friendly: bool,
}

fn usb_related(id: &str) -> bool {
    let u = id.to_uppercase();
    (u.starts_with("USB\\") && !u.starts_with("USB\\ROOT_HUB"))
        || u.starts_with("HID\\VID_")
        || u.starts_with("USBSTOR\\")
        || u.starts_with("UASPSTOR\\")
        || u.starts_with("STORAGE\\VOLUME\\_??_USBSTOR")
        || u.starts_with("SWD\\WPDBUSENUM\\")
}

/// Order for uninstalling: functions and volumes first, interfaces next, device roots last.
fn uninstall_rank(id: &str) -> u8 {
    let u = id.to_uppercase();
    if u.starts_with("STORAGE\\") || u.starts_with("SWD\\") || u.starts_with("HID\\") {
        0
    } else if u.starts_with("USBSTOR\\") || u.starts_with("UASPSTOR\\") {
        1
    } else if u.contains("&MI_") {
        2
    } else {
        3
    }
}

pub fn plan(hid_friendly: bool) -> Plan {
    let present: BTreeSet<String> = cfg::present_device_ids().into_iter().collect();
    let present_upper: BTreeSet<String> = present.iter().map(|s| s.to_uppercase()).collect();
    // Trust only what is really working now: a present device with an installed driver, or a
    // non-USB system device. A present USB device without a driver is not vouched for.
    let mut allow: BTreeSet<String> = reg::read_list(&list_path(ALLOW_IDS)).into_iter().collect();
    for id in &present {
        if !usb_related(id) || super::selftest::driver_installed(id) {
            allow.insert(id.clone());
        }
    }
    let mut deny_ids: BTreeSet<String> = reg::read_list(&list_path(DENY_IDS)).into_iter().collect();
    deny_ids.extend(DENY_DEVICE_IDS.iter().chain(DENY_EXTRA).map(|s| s.to_string()));
    let mut deny_classes: BTreeSet<String> = reg::read_list(&list_path(DENY_CLS)).into_iter().collect();
    deny_classes.extend(DENY_CLASSES.iter().map(|s| s.to_string()));
    if hid_friendly {
        deny_ids.retain(|d| !HID_DENIES.iter().any(|h| h.eq_ignore_ascii_case(d)));
        deny_classes.retain(|d| !HID_CLASSES.iter().any(|h| h.eq_ignore_ascii_case(d)));
    }
    let mut allow_classes: BTreeSet<String> = reg::read_list(&list_path(ALLOW_CLS)).into_iter().collect();
    allow_classes.extend(ALLOW_CLASSES.iter().map(|s| s.to_string()));

    let mut phantoms: Vec<String> = cfg::all_device_ids().into_iter().filter(|id| usb_related(id) && !present_upper.contains(&id.to_uppercase())).collect();
    phantoms.sort_by_key(|id| uninstall_rank(id));

    let mut foreign = Vec::new();
    if let Some(k) = reg::open(RESTRICTIONS, false) {
        if phase() == Phase::Off {
            for v in ["AllowDeviceIDs", ALLOW_CLS, "AllowDeviceInstanceIDs"] {
                let extra: Vec<String> = reg::read_list(&list_path(v)).into_iter().filter(|x| !ALLOW_CLASSES.iter().any(|a| a.eq_ignore_ascii_case(x))).collect();
                if k.dword(v) == Some(1) && !extra.is_empty() {
                    foreign.push(format!("{v}: {}", extra.join(", ")));
                }
            }
            for v in ["DenyUnspecified", "AllowAdminInstall", "DenyDeviceIDsRetroactive", "DenyDeviceClassesRetroactive"] {
                if k.dword(v) == Some(1) {
                    foreign.push(format!("{v}=1"));
                }
            }
        }
    }
    Plan {
        allow: allow.into_iter().collect(),
        deny_ids: deny_ids.into_iter().collect(),
        deny_classes: deny_classes.into_iter().collect(),
        allow_classes: allow_classes.into_iter().collect(),
        phantoms,
        foreign,
        existing_policy: reg::exists(RESTRICTIONS),
        hid_friendly,
    }
}

// ------------------------------------------------------------------ sync

fn run_hidden(exe: &str, args: &[&str]) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new(super::system32().join(exe)).args(args).creation_flags(CREATE_NO_WINDOW).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).to_string())
}

const SYNC_TASK: &str = r"\Microsoft\Windows\Plug and Play\Device Install Group Policy";

/// Runs the PnP policy-sync task and waits for it to finish (bounded). `full` also runs
/// gpupdate, which is slow; used at enable/disable, not for approvals.
pub fn sync(full: bool, log: Log) {
    let started = run_hidden("schtasks.exe", &["/run", "/tn", SYNC_TASK]).is_some();
    log(&format!("policy sync task: {}", if started { "started" } else { "FAILED to start" }));
    let t0 = crate::win::tick_ms();
    std::thread::sleep(std::time::Duration::from_millis(400));
    while crate::win::tick_ms() - t0 < 30_000 {
        let running = run_hidden("schtasks.exe", &["/query", "/tn", SYNC_TASK, "/fo", "csv", "/nh"]).map(|o| o.contains("\"Running\"")).unwrap_or(false);
        if !running {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    if full {
        let ok = run_hidden("gpupdate.exe", &["/target:computer", "/force"]).is_some();
        log(&format!("gpupdate: {}", if ok { "ok" } else { "failed (continuing)" }));
    }
}

// ------------------------------------------------------------------ write / restore

fn write_policy(p: &Plan) -> Result<(), String> {
    let k = reg::create(RESTRICTIONS).map_err(|e| format!("create policy key: error {e}"))?;
    // Lists first, then flags; the allow list is in force before any deny is.
    reg::write_list(&list_path(ALLOW_IDS), &p.allow).map_err(|e| format!("allow list: error {e}"))?;
    reg::write_list(&list_path(ALLOW_CLS), &p.allow_classes).map_err(|e| format!("allow classes: error {e}"))?;
    reg::write_list(&list_path(DENY_IDS), &p.deny_ids).map_err(|e| format!("deny ids: error {e}"))?;
    reg::write_list(&list_path(DENY_CLS), &p.deny_classes).map_err(|e| format!("deny classes: error {e}"))?;
    k.set_dword("AllowDenyLayered", 1).map_err(|e| format!("layered: error {e}"))?;
    k.set_dword(ALLOW_IDS, 1).map_err(|e| format!("allow flag: error {e}"))?;
    k.set_dword(ALLOW_CLS, 1).map_err(|e| format!("allow classes flag: error {e}"))?;
    k.set_dword(DENY_IDS, 1).map_err(|e| format!("deny ids flag: error {e}"))?;
    k.set_dword(DENY_CLS, 1).map_err(|e| format!("deny classes flag: error {e}"))?;
    k.set_dword("DenyRemovableDevices", 1).map_err(|e| format!("removable: error {e}"))?;
    // Never retroactive: an installed device is never yanked.
    k.delete_value("DenyDeviceIDsRetroactive");
    k.delete_value("DenyDeviceClassesRetroactive");
    k.flush();
    Ok(())
}

/// Puts back exactly what was there before enable, verified by read-back, then goes Off.
/// Deny flags are removed first so that at no instant a deny is active without its allows.
pub fn restore_verified(log: Log) -> Result<(), String> {
    set_phase(Phase::Disabling)?;
    if let Some(k) = reg::open(RESTRICTIONS, true) {
        for flag in ["DenyRemovableDevices", DENY_CLS, DENY_IDS] {
            k.delete_value(flag);
        }
        k.flush();
        for flag in [ALLOW_CLS, ALLOW_IDS, "AllowDenyLayered"] {
            k.delete_value(flag);
        }
        k.flush();
    }
    if !reg::delete_tree(RESTRICTIONS) || reg::exists(RESTRICTIONS) {
        return Err("could not remove the gate policy; state left at Disabling (retry disable)".into());
    }
    let backup = format!(r"{BACKUP_KEY}\Restrictions");
    let had_backup = reg::open(GATE_KEY, false).and_then(|k| k.dword("BackupPresent")) == Some(1);
    if had_backup {
        reg::copy_tree(&backup, RESTRICTIONS).map_err(|e| format!("restore backup: error {e}; backup kept"))?;
        reg::flush_path(RESTRICTIONS);
        if reg::snapshot(&backup) != reg::snapshot(RESTRICTIONS) {
            return Err("restored policy does not match the backup; backup kept, state left at Disabling".into());
        }
        log("restored the device-install policy that existed before (verified)");
    }
    sync(true, log);
    reg::delete_tree(ONCE_KEY);
    reg::delete_tree(BACKUP_KEY);
    reg::delete_tree(GATE_KEY); // last: absence = Off
    Ok(())
}

/// Finishes an interrupted transition. Called at the start of every privileged operation.
pub fn recover(log: Log) -> Result<(), String> {
    match phase() {
        Phase::Enabling | Phase::Disabling => {
            log("finishing an interrupted gate change: restoring the previous policy");
            restore_verified(log)
        }
        _ => Ok(()),
    }
}

pub struct EnableOptions {
    pub hid_friendly: bool,
    pub consent_foreign: bool,
    /// Phantom instance IDs the user chose to keep trusted.
    pub keep_phantoms: Vec<String>,
}

/// Enables the gate. Any failure ends in a verified restore (Off), never a half-on state.
pub fn enable(o: &EnableOptions, log: Log) -> Result<String, String> {
    recover(log)?;
    if phase() == Phase::On {
        return Ok("already on".into());
    }
    let p = plan(o.hid_friendly);
    if !p.foreign.is_empty() && !o.consent_foreign {
        return Err(format!("another tool set device-install policy that would weaken the gate: {}. Enable again with consent to keep it.", p.foreign.join("; ")));
    }
    log(&format!("snapshot: {} devices with drivers allowlisted; {} remembered USB devices to forget", p.allow.len(), p.phantoms.len()));

    // Backup, written once, before anything changes.
    reg::delete_tree(BACKUP_KEY);
    let g = reg::create(GATE_KEY).map_err(|e| format!("gate key: error {e}"))?;
    if p.existing_policy {
        reg::copy_tree(RESTRICTIONS, &format!(r"{BACKUP_KEY}\Restrictions")).map_err(|e| format!("backup existing policy: error {e}"))?;
        let _ = g.set_dword("BackupPresent", 1);
        log("backed up the existing device-install policy");
    } else {
        let _ = g.set_dword("BackupPresent", 0);
    }
    let _ = g.set_dword("HidFriendly", o.hid_friendly as u32);
    g.flush();
    set_phase(Phase::Enabling)?;

    let result = (|| {
        write_policy(&p)?;
        // Forget remembered USB devices: Windows never re-checks an installed devnode.
        let keep: BTreeSet<String> = o.keep_phantoms.iter().map(|s| s.to_uppercase()).collect();
        let mut forgot = 0;
        for id in &p.phantoms {
            if keep.contains(&id.to_uppercase()) {
                continue;
            }
            if let Some(dn) = cfg::locate(id, true) {
                if cfg::locate(id, false).is_none() && unsafe { windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Uninstall_DevNode(dn, 0) } == 0 {
                    forgot += 1;
                }
            }
        }
        log(&format!("forgot {forgot} remembered USB devices (they are checked again next time they are plugged in)"));
        sync(true, log);
        super::selftest::run(log)
    })();
    match result {
        Ok(msg) => {
            set_phase(Phase::On)?;
            let now = crate::win::local_timestamp();
            gate_set("Since", &now);
            gate_set("SelfTest", &format!("passed {now}"));
            record_hash();
            Ok(msg)
        }
        Err(e) => {
            log(&format!("enable failed: {e}; restoring"));
            match restore_verified(log) {
                Ok(()) => Err(format!("{e}. Nothing was left enabled.")),
                Err(r) => Err(format!("{e}. RESTORE ALSO FAILED: {r}")),
            }
        }
    }
}

pub fn disable(log: Log) -> Result<(), String> {
    recover(log)?;
    if phase() == Phase::Off && !reg::exists(GATE_KEY) {
        return Ok(());
    }
    restore_verified(log)
}

// ------------------------------------------------------------------ approvals (reworked in step 4)

pub fn add_allows(ids: &[String]) -> Result<usize, String> {
    let n = reg::append_list(&list_path(ALLOW_IDS), ids).map_err(|e| format!("allow list: error {e}"))?;
    record_hash();
    Ok(n)
}

pub fn remove_allows(ids: &[String]) -> Result<(), String> {
    reg::remove_from_list(&list_path(ALLOW_IDS), ids).map_err(|e| format!("allow list: error {e}"))?;
    record_hash();
    Ok(())
}

const DN_STARTED: u32 = 0x8;
const DN_HAS_PROBLEM: u32 = 0x400;

fn blocked(dn: u32) -> bool {
    match cfg::status(dn) {
        Some((st, _)) => st & DN_STARTED == 0 || st & DN_HAS_PROBLEM != 0,
        None => false,
    }
}

/// What kind of function a node is, from its hardware/compatible IDs.
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
enum Func {
    Composite,
    Storage,
    Hid,
    Other,
}

fn func(dn: u32, id: &str) -> Func {
    use windows_sys::Win32::Devices::Properties::{DEVPKEY_Device_CompatibleIds, DEVPKEY_Device_HardwareIds};
    let u = id.to_uppercase();
    if u.starts_with("USBSTOR\\") || u.starts_with("UASPSTOR\\") || u.starts_with("SCSI\\") || u.starts_with("STORAGE\\") || u.starts_with("SWD\\WPDBUSENUM\\") {
        return Func::Storage;
    }
    if u.starts_with("HID\\") {
        return Func::Hid;
    }
    let ids: Vec<String> = cfg::prop_list(dn, &DEVPKEY_Device_CompatibleIds).into_iter().chain(cfg::prop_list(dn, &DEVPKEY_Device_HardwareIds)).map(|s| s.to_uppercase()).collect();
    if ids.iter().any(|s| s == "USB\\COMPOSITE") {
        Func::Composite
    } else if ids.iter().any(|s| s.starts_with("USB\\CLASS_08")) {
        Func::Storage
    } else if ids.iter().any(|s| s.starts_with("USB\\CLASS_03")) {
        Func::Hid
    } else {
        Func::Other
    }
}

fn permitted(f: Func, mode: Mode) -> bool {
    match mode {
        Mode::Full => true,
        Mode::StorageReadOnly => matches!(f, Func::Composite | Func::Storage),
        Mode::HidOnly => matches!(f, Func::Composite | Func::Hid),
    }
}

/// The device's own nodes: the root and its functions, never another USB device plugged into
/// it. Approving a hub (or a dock) must not approve what is connected behind it; each of
/// those needs its own approval.
fn subtree(dn: u32, out: &mut Vec<(u32, String)>) {
    if out.len() > 256 {
        return;
    }
    let Some(id) = cfg::device_id(dn) else { return };
    let root_is_hub = cfg::is_hub(dn, &id);
    out.push((dn, id));
    // Children of a hub (at any depth) are separate devices on its ports, never functions of
    // the device being approved.
    if root_is_hub {
        return;
    }
    for c in cfg::children(dn) {
        subtree(c, out);
    }
}

/// Validates that `instance` is a present, hub-attached USB device (hubs included: a hub has
/// no function of its own and the devices behind it are gated one by one).
pub fn validate_root(instance: &str) -> Result<u32, String> {
    let u = instance.to_uppercase();
    if !super::safe_instance_id(instance) || !u.starts_with("USB\\") || u.contains("&MI_") || u.starts_with("USB\\ROOT_HUB") {
        return Err("not a USB device instance".into());
    }
    let dn = cfg::locate(instance, false).ok_or("device is not present")?;
    let parent = cfg::parent(dn).ok_or("no parent")?;
    let pid = cfg::device_id(parent).ok_or("no parent id")?;
    if !cfg::is_hub(parent, &pid) {
        return Err("not attached to a hub port".into());
    }
    Ok(dn)
}

/// Approves a held device for `mode`. Records only the allow entries it actually added.
pub fn approve(instance: &str, mode: Mode, persist: bool, log: Log) -> Result<Vec<String>, String> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Reenumerate_DevNode;
    const CM_REENUMERATE_SYNCHRONOUS: u32 = 0x1;
    const CM_REENUMERATE_RETRY_INSTALLATION: u32 = 0x2;
    recover(log)?;
    if phase() != Phase::On {
        return Err("the gate is not on".into());
    }
    validate_root(instance)?;
    let mut added: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for round in 0..8 {
        let Some(root) = cfg::locate(instance, false) else { break };
        let mut nodes = Vec::new();
        subtree(root, &mut nodes);
        let todo: Vec<(u32, String)> = nodes
            .into_iter()
            .filter(|(dn, id)| blocked(*dn) && !seen.contains(&id.to_uppercase()))
            .filter(|(dn, id)| {
                let f = func(*dn, id);
                (id.eq_ignore_ascii_case(instance) && (f == Func::Composite || mode == Mode::Full)) || permitted(f, mode)
            })
            .collect();
        if todo.is_empty() {
            break;
        }
        let ids: Vec<String> = todo.iter().map(|(_, id)| id.clone()).collect();
        let before: BTreeSet<String> = reg::read_list(&list_path(ALLOW_IDS)).into_iter().map(|s| s.to_uppercase()).collect();
        add_allows(&ids)?;
        for id in &ids {
            seen.insert(id.to_uppercase());
            if !before.contains(&id.to_uppercase()) {
                added.push(id.clone());
            }
            log(&format!("round {round}: allowed {id}"));
        }
        sync(false, log);
        for (dn, _) in &todo {
            unsafe { CM_Reenumerate_DevNode(*dn, CM_REENUMERATE_SYNCHRONOUS | CM_REENUMERATE_RETRY_INSTALLATION) };
        }
        std::thread::sleep(std::time::Duration::from_millis(1500));
    }
    if seen.is_empty() {
        return Err("nothing on this device is waiting for approval".into());
    }
    if mode == Mode::StorageReadOnly {
        // The mode promises read-only: if it cannot be applied, undo the approval.
        std::thread::sleep(std::time::Duration::from_millis(1500));
        let n = make_disks_read_only(instance, log);
        if n == 0 {
            log("could not set the disk read-only; rolling the approval back");
            let _ = remove_allows(&added);
            uninstall_nodes(&added);
            sync(false, log);
            return Err("the disk could not be made read-only, so nothing was allowed".into());
        }
        log(&format!("{n} disk(s) set read-only"));
    }
    if !persist {
        let k = reg::create(ONCE_KEY).map_err(|e| format!("once key: error {e}"))?;
        let mut all = k.multi(instance);
        all.extend(added.iter().cloned());
        k.set_multi(instance, &all).map_err(|e| format!("once record: error {e}"))?;
        k.flush();
        log("one-time approval: revoked when unplugged");
    }
    Ok(added)
}

/// Revokes a one-time approval: removes only the allow entries it added and uninstalls those
/// nodes, so the next plug is checked again (policy never re-checks an installed device).
pub fn revoke_once(root: &str, log: Log) {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Uninstall_DevNode;
    let Some(k) = reg::open(ONCE_KEY, true) else { return };
    let mut ids = k.multi(root);
    let _ = remove_allows(&ids);
    ids.sort_by_key(|id| uninstall_rank(id));
    for id in &ids {
        if let Some(dn) = cfg::locate(id, true) {
            if cfg::locate(id, false).is_none() {
                unsafe { CM_Uninstall_DevNode(dn, 0) };
            }
        }
        log(&format!("revoked {id}"));
    }
    k.delete_value(root);
    k.flush();
    sync(false, log);
}

fn uninstall_nodes(ids: &[String]) {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Uninstall_DevNode;
    let mut v = ids.to_vec();
    v.sort_by_key(|id| uninstall_rank(id));
    for id in &v {
        if let Some(dn) = cfg::locate(id, true) {
            unsafe { CM_Uninstall_DevNode(dn, 0) };
        }
    }
}

/// Sets every disk of the device read-only (until it is unplugged) and dismounts its volumes
/// so they remount read-only. Returns how many disks were set. Waits up to 10 s for the disk
/// to appear after the approval.
fn make_disks_read_only(instance: &str, log: Log) -> usize {
    use windows_sys::Win32::System::Ioctl::GUID_DEVINTERFACE_DISK;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const IOCTL_DISK_SET_DISK_ATTRIBUTES: u32 = 0x0007_C0F4;
    const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;
    let t0 = crate::win::tick_ms();
    loop {
        let Some(root) = cfg::locate(instance, false) else { return 0 };
        let mut nodes = Vec::new();
        subtree(root, &mut nodes);
        let disks: Vec<(String, String)> = nodes.iter().flat_map(|(_, id)| cfg::interfaces_of(&GUID_DEVINTERFACE_DISK, id).into_iter().map(move |p| (id.clone(), p))).collect();
        if disks.is_empty() {
            if crate::win::tick_ms() - t0 > 10_000 {
                return 0;
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
            continue;
        }
        let mut n = 0;
        for (id, path) in disks {
            let Some(h) = crate::win::open_device_access(&path, GENERIC_READ | GENERIC_WRITE) else {
                log(&format!("could not open {path} to set read-only"));
                continue;
            };
            // SET_DISK_ATTRIBUTES: Version=40, Persist=0 (until unplugged), READ_ONLY bit.
            let mut a = [0u8; 40];
            a[0..4].copy_from_slice(&40u32.to_le_bytes());
            a[8..16].copy_from_slice(&2u64.to_le_bytes());
            a[16..24].copy_from_slice(&2u64.to_le_bytes());
            if crate::win::ioctl(&h, IOCTL_DISK_SET_DISK_ATTRIBUTES, &a, &mut []).is_ok() {
                n += 1;
                let info = crate::device::storage::read_disk(&id, &path);
                for v in info.volumes {
                    if let Some(vh) = crate::win::open_device_access(v.guid_path.trim_end_matches('\\'), GENERIC_READ | GENERIC_WRITE) {
                        let _ = crate::win::ioctl(&vh, FSCTL_DISMOUNT_VOLUME, &[], &mut []);
                    }
                }
            }
        }
        return n;
    }
}

/// One-time roots whose device is no longer present.
pub fn unplugged_once() -> Vec<String> {
    let Some(k) = reg::open(ONCE_KEY, false) else { return Vec::new() };
    k.values().into_iter().map(|(n, _)| n).filter(|n| cfg::locate(n, false).is_none()).collect()
}
