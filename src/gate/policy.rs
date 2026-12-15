//! Writing, restoring and using the device-install policy. Everything here that writes
//! needs an elevated token; `plan()` is read-only.

use std::collections::BTreeSet;

use super::{BACKUP_KEY, DENY_CLASSES, DENY_DEVICE_IDS, GATE_KEY, Mode, ONCE_KEY, RESTRICTIONS, reg};
use crate::device::cfg;

const ALLOW_IDS: &str = "AllowInstanceIDs";
const DENY_IDS: &str = "DenyDeviceIDs";
const DENY_CLS: &str = "DenyDeviceClasses";

pub type Log<'a> = &'a mut dyn FnMut(&str);

fn list_path(name: &str) -> String {
    format!(r"{RESTRICTIONS}\{name}")
}

/// What enabling would write (dry run). Read-only.
pub struct Plan {
    pub allow: Vec<String>,
    pub deny_ids: Vec<String>,
    pub deny_classes: Vec<String>,
    pub existing_policy: bool,
}

pub fn plan() -> Plan {
    let mut allow: BTreeSet<String> = reg::read_list(&list_path(ALLOW_IDS)).into_iter().collect();
    allow.extend(cfg::present_device_ids());
    let mut deny_ids: BTreeSet<String> = reg::read_list(&list_path(DENY_IDS)).into_iter().collect();
    deny_ids.extend(DENY_DEVICE_IDS.iter().map(|s| s.to_string()));
    let mut deny_classes: BTreeSet<String> = reg::read_list(&list_path(DENY_CLS)).into_iter().collect();
    deny_classes.extend(DENY_CLASSES.iter().map(|s| s.to_string()));
    Plan { allow: allow.into_iter().collect(), deny_ids: deny_ids.into_iter().collect(), deny_classes: deny_classes.into_iter().collect(), existing_policy: reg::exists(RESTRICTIONS) }
}

fn system32(exe: &str) -> std::path::PathBuf {
    super::system32().join(exe)
}

fn run_hidden(exe: &str, args: &[&str]) -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new(system32(exe)).args(args).creation_flags(CREATE_NO_WINDOW).status().map(|s| s.success()).unwrap_or(false)
}

/// Pushes the registry policy into the kernel copy the PnP manager enforces from.
/// `full` also runs gpupdate (slow, ~5-15 s); approvals only need the PnP sync task.
pub fn sync(full: bool, log: Log) {
    let ok = run_hidden("schtasks.exe", &["/run", "/tn", r"\Microsoft\Windows\Plug and Play\Device Install Group Policy"]);
    log(&format!("policy sync task: {}", if ok { "started" } else { "FAILED" }));
    std::thread::sleep(std::time::Duration::from_millis(2500));
    if full {
        let ok = run_hidden("gpupdate.exe", &["/target:computer", "/force"]);
        log(&format!("gpupdate: {}", if ok { "ok" } else { "failed (continuing)" }));
    }
}

fn write_policy(p: &Plan) -> Result<(), String> {
    let k = reg::create(RESTRICTIONS).map_err(|e| format!("create policy key: error {e}"))?;
    reg::write_list(&list_path(ALLOW_IDS), &p.allow).map_err(|e| format!("allow list: {e}"))?;
    reg::write_list(&list_path(DENY_IDS), &p.deny_ids).map_err(|e| format!("deny ids: {e}"))?;
    reg::write_list(&list_path(DENY_CLS), &p.deny_classes).map_err(|e| format!("deny classes: {e}"))?;
    // Allow list first, denies after: at no point is a present device denied.
    k.set_dword("AllowDenyLayered", 1).map_err(|e| format!("layered: {e}"))?;
    k.set_dword(ALLOW_IDS, 1).map_err(|e| format!("allow flag: {e}"))?;
    k.set_dword(DENY_IDS, 1).map_err(|e| format!("deny ids flag: {e}"))?;
    k.set_dword(DENY_CLS, 1).map_err(|e| format!("deny classes flag: {e}"))?;
    k.set_dword("DenyRemovableDevices", 1).map_err(|e| format!("removable: {e}"))?;
    // Never retroactive: an installed device is never yanked.
    k.delete_value("DenyDeviceIDsRetroactive");
    k.delete_value("DenyDeviceClassesRetroactive");
    Ok(())
}

/// Puts back exactly what was there before we enabled (or removes the policy if nothing was).
pub fn restore(log: Log) -> Result<(), String> {
    reg::delete_tree(RESTRICTIONS);
    let backup = format!(r"{BACKUP_KEY}\Restrictions");
    if reg::exists(&backup) {
        reg::copy_tree(&backup, RESTRICTIONS).map_err(|e| format!("restore backup: error {e}"))?;
        log("restored the device-install policy that existed before");
    }
    reg::delete_tree(GATE_KEY);
    sync(true, log);
    Ok(())
}

/// Enables the gate: backup, snapshot allowlist, layered denies, sync, self-test.
/// On any failure everything is restored (no half-enabled state).
pub fn enable(log: Log) -> Result<String, String> {
    if super::state().enabled {
        return Ok("already enabled".into());
    }
    let p = plan();
    log(&format!("snapshot: {} present devices allowlisted", p.allow.len()));
    // Exact backup of any pre-existing policy (ours is recorded so disable restores it).
    reg::delete_tree(BACKUP_KEY);
    if p.existing_policy {
        reg::copy_tree(RESTRICTIONS, &format!(r"{BACKUP_KEY}\Restrictions")).map_err(|e| format!("backup existing policy: error {e}"))?;
        log("backed up the existing device-install policy");
    } else {
        reg::create(BACKUP_KEY).map_err(|e| format!("backup key: error {e}"))?;
    }
    if let Err(e) = write_policy(&p) {
        let _ = restore(log);
        return Err(e);
    }
    sync(true, log);
    match super::selftest::run(log) {
        Ok(msg) => {
            let g = reg::create(GATE_KEY).map_err(|e| format!("gate key: error {e}"))?;
            let now = crate::win::local_timestamp();
            let _ = g.set_dword("Enabled", 1);
            let _ = g.set_sz("Since", &now);
            let _ = g.set_sz("SelfTest", &format!("passed {now}"));
            Ok(msg)
        }
        Err(e) => {
            log(&format!("self-test failed: {e}; restoring"));
            let _ = restore(log);
            Err(format!("Windows did not enforce the policy on this machine ({e}). Nothing was left enabled."))
        }
    }
}

pub fn disable(log: Log) -> Result<(), String> {
    // Revoke one-time approvals first so they do not outlive the gate.
    reg::delete_tree(ONCE_KEY);
    restore(log)
}

// ------------------------------------------------------------------ approvals

fn add_allows(ids: &[String]) -> Result<usize, String> {
    let mut cur: Vec<String> = reg::read_list(&list_path(ALLOW_IDS));
    let have: BTreeSet<String> = cur.iter().map(|s| s.to_uppercase()).collect();
    let mut n = 0;
    for id in ids {
        if !have.contains(&id.to_uppercase()) {
            cur.push(id.clone());
            n += 1;
        }
    }
    if n > 0 {
        reg::write_list(&list_path(ALLOW_IDS), &cur).map_err(|e| format!("allow list: error {e}"))?;
    }
    Ok(n)
}

pub fn remove_allows(ids: &[String]) -> Result<(), String> {
    let gone: BTreeSet<String> = ids.iter().map(|s| s.to_uppercase()).collect();
    let cur: Vec<String> = reg::read_list(&list_path(ALLOW_IDS)).into_iter().filter(|s| !gone.contains(&s.to_uppercase())).collect();
    reg::write_list(&list_path(ALLOW_IDS), &cur).map_err(|e| format!("allow list: error {e}"))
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

fn subtree(dn: u32, out: &mut Vec<(u32, String)>) {
    if out.len() > 256 {
        return;
    }
    if let Some(id) = cfg::device_id(dn) {
        out.push((dn, id));
    }
    for c in cfg::children(dn) {
        subtree(c, out);
    }
}

/// Validates that `instance` is a present, hub-attached USB device (never a hub, controller
/// or anything that is not USB). Returns its devnode.
pub fn validate_root(instance: &str) -> Result<u32, String> {
    let u = instance.to_uppercase();
    if !super::safe_instance_id(instance) || !u.starts_with("USB\\") || u.contains("&MI_") || u.starts_with("USB\\ROOT_HUB") {
        return Err("not a USB device instance".into());
    }
    let dn = cfg::locate(instance, false).ok_or("device is not present")?;
    if cfg::is_hub(dn, instance) {
        return Err("hubs are approved by plugging devices into them".into());
    }
    let parent = cfg::parent(dn).ok_or("no parent")?;
    let pid = cfg::device_id(parent).ok_or("no parent id")?;
    if !cfg::is_hub(parent, &pid) {
        return Err("not attached to a hub port".into());
    }
    Ok(dn)
}

/// Approves a held device for `mode`: allows its blocked nodes that the mode permits, retries
/// their installation, and repeats as children appear. Returns the instance IDs allowed.
pub fn approve(instance: &str, mode: Mode, persist: bool, log: Log) -> Result<Vec<String>, String> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Reenumerate_DevNode;
    const CM_REENUMERATE_SYNCHRONOUS: u32 = 0x1;
    const CM_REENUMERATE_RETRY_INSTALLATION: u32 = 0x2;
    if !super::state().enabled {
        return Err("the gate is not enabled".into());
    }
    validate_root(instance)?;
    let mut allowed: Vec<String> = Vec::new();
    for round in 0..8 {
        let Some(root) = cfg::locate(instance, false) else { break };
        let mut nodes = Vec::new();
        subtree(root, &mut nodes);
        let todo: Vec<(u32, String)> = nodes
            .into_iter()
            .filter(|(dn, id)| blocked(*dn) && !allowed.iter().any(|a| a.eq_ignore_ascii_case(id)))
            // The root is checked like any node: only a composite parent (which has no
            // function of its own) is exempt, so 'read-only storage' can never enable a
            // single-function keyboard.
            .filter(|(dn, id)| {
                let f = func(*dn, id);
                (id.eq_ignore_ascii_case(instance) && f == Func::Composite) || permitted(f, mode)
            })
            .collect();
        if todo.is_empty() {
            break;
        }
        let ids: Vec<String> = todo.iter().map(|(_, id)| id.clone()).collect();
        add_allows(&ids)?;
        for id in &ids {
            log(&format!("round {round}: allowed {id}"));
        }
        allowed.extend(ids);
        sync(false, log);
        for (dn, _) in &todo {
            unsafe { CM_Reenumerate_DevNode(*dn, CM_REENUMERATE_SYNCHRONOUS | CM_REENUMERATE_RETRY_INSTALLATION) };
        }
        std::thread::sleep(std::time::Duration::from_millis(1500));
    }
    if allowed.is_empty() {
        return Err("nothing on this device is waiting for approval".into());
    }
    if !persist {
        let k = reg::create(ONCE_KEY).map_err(|e| format!("once key: error {e}"))?;
        k.set_multi(instance, &allowed).map_err(|e| format!("once record: error {e}"))?;
        log("one-time approval: revoked and uninstalled when unplugged");
    }
    if mode == Mode::StorageReadOnly {
        std::thread::sleep(std::time::Duration::from_millis(1500));
        let n = make_disks_read_only(instance, log);
        log(&format!("{n} disk(s) set read-only"));
    }
    Ok(allowed)
}

/// Revokes a one-time approval: removes its allow entries and uninstalls the nodes, so the
/// next plug is checked again (policy never re-checks an installed device).
pub fn revoke_once(root: &str, log: Log) {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Uninstall_DevNode;
    let Some(k) = reg::open(ONCE_KEY, true) else { return };
    let ids = k.multi(root);
    let _ = remove_allows(&ids);
    // Children first.
    for id in ids.iter().rev() {
        if let Some(dn) = cfg::locate(id, true) {
            unsafe { CM_Uninstall_DevNode(dn, 0) };
        }
        log(&format!("revoked {id}"));
    }
    k.delete_value(root);
    sync(false, log);
}

/// One-time roots whose device is no longer present.
pub fn unplugged_once() -> Vec<String> {
    let Some(k) = reg::open(ONCE_KEY, false) else { return Vec::new() };
    k.values().into_iter().map(|(n, _)| n).filter(|n| cfg::locate(n, false).is_none()).collect()
}

fn make_disks_read_only(instance: &str, log: Log) -> usize {
    use windows_sys::Win32::System::Ioctl::GUID_DEVINTERFACE_DISK;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const IOCTL_DISK_SET_DISK_ATTRIBUTES: u32 = 0x0007_C0F4;
    const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;
    let Some(root) = cfg::locate(instance, false) else { return 0 };
    let mut nodes = Vec::new();
    subtree(root, &mut nodes);
    let mut n = 0;
    for (_, id) in nodes {
        for path in cfg::interfaces_of(&GUID_DEVINTERFACE_DISK, &id) {
            let Some(h) = crate::win::open_device_access(&path, GENERIC_READ | GENERIC_WRITE) else {
                log(&format!("could not open {path} to set read-only"));
                continue;
            };
            // SET_DISK_ATTRIBUTES: Version=40, Persist=0 (until replug), READ_ONLY bit.
            let mut a = [0u8; 40];
            a[0..4].copy_from_slice(&40u32.to_le_bytes());
            a[8..16].copy_from_slice(&2u64.to_le_bytes());
            a[16..24].copy_from_slice(&2u64.to_le_bytes());
            if crate::win::ioctl(&h, IOCTL_DISK_SET_DISK_ATTRIBUTES, &a, &mut []).is_ok() {
                n += 1;
                // Volumes mounted before the flag was set remount read-only after a dismount.
                let info = crate::device::storage::read_disk(&id, &path);
                for v in info.volumes {
                    if let Some(vh) = crate::win::open_device_access(v.guid_path.trim_end_matches('\\'), GENERIC_READ | GENERIC_WRITE) {
                        let _ = crate::win::ioctl(&vh, FSCTL_DISMOUNT_VOLUME, &[], &mut []);
                    }
                }
            }
        }
    }
    n
}
