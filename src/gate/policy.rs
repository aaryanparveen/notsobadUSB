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

use super::{
    BACKUP_KEY, DENY_CLASSES, DENY_DEVICE_IDS, GATE_KEY, Mode, ONCE_KEY, RESTRICTIONS, reg,
};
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
const HID_DENIES: &[&str] = &[
    r"USB\COMPOSITE",
    r"USB\Class_03",
    "HID_DEVICE_SYSTEM_KEYBOARD",
    "HID_DEVICE_SYSTEM_MOUSE",
];
const HID_CLASSES: &[&str] = &[
    "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}",
    "{4d36e96b-e325-11ce-bfc1-08002be10318}",
    "{4d36e96f-e325-11ce-bfc1-08002be10318}",
];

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
    match reg::open(GATE_KEY, false)
        .and_then(|k| k.sz("State"))
        .as_deref()
    {
        Some("Enabling") => Phase::Enabling,
        Some("On") => Phase::On,
        Some("NotEnforced") => Phase::NotEnforced,
        Some("Disabling") => Phase::Disabling,
        _ => Phase::Off,
    }
}

fn set_phase(p: Phase) -> Result<(), String> {
    let k = reg::create(GATE_KEY).map_err(|e| format!("gate key: error {e}"))?;
    k.set_sz("State", p.name())
        .map_err(|e| format!("state: error {e}"))?;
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
    let want = reg::open(GATE_KEY, false)
        .and_then(|k| k.sz("PolicyHash"))
        .unwrap_or_default();
    let k = reg::open(RESTRICTIONS, false).ok_or("the policy key is missing")?;
    for flag in [
        "AllowDenyLayered",
        ALLOW_IDS,
        DENY_IDS,
        DENY_CLS,
        "DenyRemovableDevices",
    ] {
        if k.dword(flag) != Some(1) {
            return Err(format!("{flag} is not set"));
        }
    }
    if reg::read_list(&list_path(DENY_IDS)).is_empty()
        || reg::read_list(&list_path(ALLOW_IDS)).is_empty()
    {
        return Err("a policy list is empty".into());
    }
    if !want.is_empty() && policy_hash() != want {
        return Err("the policy was changed outside notsobadUSB".into());
    }
    Ok(())
}

/// Records the hash of the policy as we wrote it. Only while the gate is on or changing: the
/// standalone self-test (gate off) must not create our HKLM key.
pub(crate) fn record_hash() {
    if phase() != Phase::Off {
        gate_set("PolicyHash", &policy_hash());
    }
}

/// Records a self-test outcome for the status line (only while the gate exists).
pub(crate) fn record_self_test(result: &Result<String, String>) {
    if phase() == Phase::Off {
        return;
    }
    let ts = crate::win::local_timestamp();
    gate_set(
        "SelfTest",
        &match result {
            Ok(_) => format!("PASS {ts}"),
            Err(e) => format!("FAIL {ts}: {e}"),
        },
    );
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
/// The parent Windows stored for a device (kept for remembered, non-present devices too).
fn stored_parent(instance: &str) -> Option<String> {
    use windows_sys::Win32::Devices::Properties::DEVPKEY_Device_Parent;
    let dn = cfg::locate(instance, true)?;
    cfg::prop_str(dn, &DEVPKEY_Device_Parent).map(|s| s.to_uppercase())
}

/// A USB device of its own (USB\VID_...\..., not one of its &MI_ functions).
/// Only the device-ID segment is checked: the instance part is device-chosen (a serial number
/// can contain "&MI_").
fn is_usb_device_root(id_upper: &str) -> bool {
    let mut it = id_upper.splitn(3, '\\');
    it.next() == Some("USB") && it.next().is_some_and(|dev| !dev.contains("&MI_"))
}

/// The kept instance IDs plus every phantom whose stored parent chain leads to one of them.
fn with_children(keep: &BTreeSet<String>, phantoms: &[String]) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = keep.iter().map(|k| k.to_uppercase()).collect();
    let links: Vec<(String, Option<String>)> = phantoms
        .iter()
        .map(|p| (p.to_uppercase(), stored_parent(p)))
        .collect();
    loop {
        let before = out.len();
        for (id, parent) in &links {
            // Never another USB device (e.g. one that was plugged in behind a kept hub): only
            // the kept device's own functions (MI_xx, HID, storage nodes).
            if is_usb_device_root(id) {
                continue;
            }
            if parent.as_ref().is_some_and(|p| out.contains(p)) {
                out.insert(id.clone());
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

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
    deny_ids.extend(
        DENY_DEVICE_IDS
            .iter()
            .chain(DENY_EXTRA)
            .map(|s| s.to_string()),
    );
    let mut deny_classes: BTreeSet<String> =
        reg::read_list(&list_path(DENY_CLS)).into_iter().collect();
    deny_classes.extend(DENY_CLASSES.iter().map(|s| s.to_string()));
    if hid_friendly {
        deny_ids.retain(|d| !HID_DENIES.iter().any(|h| h.eq_ignore_ascii_case(d)));
        deny_classes.retain(|d| !HID_CLASSES.iter().any(|h| h.eq_ignore_ascii_case(d)));
    }
    let mut allow_classes: BTreeSet<String> =
        reg::read_list(&list_path(ALLOW_CLS)).into_iter().collect();
    allow_classes.extend(ALLOW_CLASSES.iter().map(|s| s.to_string()));

    let mut phantoms: Vec<String> = cfg::all_device_ids()
        .into_iter()
        .filter(|id| usb_related(id) && !present_upper.contains(&id.to_uppercase()))
        .collect();
    phantoms.sort_by_key(|id| uninstall_rank(id));

    let mut foreign = Vec::new();
    if let Some(k) = reg::open(RESTRICTIONS, false) {
        if phase() == Phase::Off {
            for v in ["AllowDeviceIDs", ALLOW_CLS, "AllowDeviceInstanceIDs"] {
                let extra: Vec<String> = reg::read_list(&list_path(v))
                    .into_iter()
                    .filter(|x| !ALLOW_CLASSES.iter().any(|a| a.eq_ignore_ascii_case(x)))
                    .collect();
                if k.dword(v) == Some(1) && !extra.is_empty() {
                    foreign.push(format!("{v}: {}", extra.join(", ")));
                }
            }
            for v in [
                "DenyUnspecified",
                "AllowAdminInstall",
                "DenyDeviceIDsRetroactive",
                "DenyDeviceClassesRetroactive",
            ] {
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
    let out = crate::win::privileged_command(&super::system32().join(exe))
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).to_string())
}

const SYNC_TASK: &str = r"\Microsoft\Windows\Plug and Play\Device Install Group Policy";

/// Runs the PnP policy-sync task and waits for it to finish (bounded). `full` also runs
/// gpupdate, which is slow; used at enable/disable, not for approvals.
/// Makes the PnP service pick up the policy now: runs Windows' own "Device Install Group
/// Policy" task and waits for it to finish. (A full `gpupdate /force` is not needed for the
/// device-install restrictions and cost ~8 s per change; the self-test proves the task alone
/// applies them.)
pub fn sync(log: Log) {
    let started = run_hidden("schtasks.exe", &["/run", "/tn", SYNC_TASK]).is_some();
    log(&format!(
        "policy sync task: {}",
        if started {
            "started"
        } else {
            "FAILED to start"
        }
    ));
    let t0 = crate::win::tick_ms();
    std::thread::sleep(std::time::Duration::from_millis(150));
    while crate::win::tick_ms() - t0 < 30_000 {
        let running = run_hidden(
            "schtasks.exe",
            &["/query", "/tn", SYNC_TASK, "/fo", "csv", "/nh"],
        )
        .map(|o| o.contains("\"Running\""))
        .unwrap_or(false);
        if !running {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

// ------------------------------------------------------------------ write / restore

fn write_policy(p: &Plan) -> Result<(), String> {
    let k = reg::create(RESTRICTIONS).map_err(|e| format!("create policy key: error {e}"))?;
    // Lists first, then flags; the allow list is in force before any deny is.
    reg::write_list(&list_path(ALLOW_IDS), &p.allow)
        .map_err(|e| format!("allow list: error {e}"))?;
    reg::write_list(&list_path(ALLOW_CLS), &p.allow_classes)
        .map_err(|e| format!("allow classes: error {e}"))?;
    reg::write_list(&list_path(DENY_IDS), &p.deny_ids)
        .map_err(|e| format!("deny ids: error {e}"))?;
    reg::write_list(&list_path(DENY_CLS), &p.deny_classes)
        .map_err(|e| format!("deny classes: error {e}"))?;
    k.set_dword("AllowDenyLayered", 1)
        .map_err(|e| format!("layered: error {e}"))?;
    k.set_dword(ALLOW_IDS, 1)
        .map_err(|e| format!("allow flag: error {e}"))?;
    k.set_dword(ALLOW_CLS, 1)
        .map_err(|e| format!("allow classes flag: error {e}"))?;
    k.set_dword(DENY_IDS, 1)
        .map_err(|e| format!("deny ids flag: error {e}"))?;
    k.set_dword(DENY_CLS, 1)
        .map_err(|e| format!("deny classes flag: error {e}"))?;
    k.set_dword("DenyRemovableDevices", 1)
        .map_err(|e| format!("removable: error {e}"))?;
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
        return Err(
            "could not remove the gate policy; state left at Disabling (retry disable)".into(),
        );
    }
    let backup = format!(r"{BACKUP_KEY}\Restrictions");
    let had_backup = reg::open(GATE_KEY, false).and_then(|k| k.dword("BackupPresent")) == Some(1);
    if had_backup {
        reg::copy_tree(&backup, RESTRICTIONS)
            .map_err(|e| format!("restore backup: error {e}; backup kept"))?;
        reg::flush_path(RESTRICTIONS);
        if reg::snapshot(&backup) != reg::snapshot(RESTRICTIONS) {
            return Err(
                "restored policy does not match the backup; backup kept, state left at Disabling"
                    .into(),
            );
        }
        log("restored the device-install policy that existed before (verified)");
    }
    sync(log);
    reg::delete_tree(ONCE_KEY);
    reg::delete_tree(BACKUP_KEY);
    reg::delete_tree(GATE_KEY); // last: absence = Off
    Ok(())
}

/// The sandbox moved to its own branch. A run of an older build that crashed may have left its
/// record and the one exception it adds (its usbipd stub's instance in AllowInstanceIDs, or
/// the stub's hardware ID an early version put in AllowDeviceIDs): both are taken out here,
/// and the records deleted. A VM it left (named nsbu-...) is only reported; Hyper-V Manager
/// removes it. The caller holds the gate lock.
pub(super) fn retire_sandbox(log: Log) {
    const RECORD: &str = r"SOFTWARE\notsobadUSB\Gate\Sandbox";
    const STUB_ID: &str = r"USB\VID_80EE&PID_CAFE";
    let Some(root) = reg::open(RECORD, false) else {
        return;
    };
    let mut stubs: Vec<String> = Vec::new();
    for k in root.subkeys() {
        if let Some(r) = reg::open(&format!(r"{RECORD}\{k}"), false) {
            if let Some(s) = r.sz("Stub") {
                stubs.push(s);
            }
            if let Some(vm) = r.sz("Vm").filter(|v| !v.is_empty()) {
                log(&format!(
                    "an old sandbox run left the VM {vm}; remove it in Hyper-V Manager"
                ));
            }
        }
    }
    drop(root);
    let mut changed = false;
    if !stubs.is_empty() {
        changed |= remove_allows(&stubs).is_ok();
    }
    let ids_path = list_path("AllowDeviceIDs");
    if reg::read_list(&ids_path)
        .iter()
        .any(|i| i.eq_ignore_ascii_case(STUB_ID))
    {
        changed |= reg::remove_from_list(&ids_path, &[STUB_ID.to_string()]).is_ok();
    }
    if changed {
        sync(log);
    }
    if reg::delete_tree(RECORD) {
        log("removed an old sandbox run's records and its gate exception");
    }
}

/// Finishes an interrupted transition. Called at the start of every privileged operation.
pub fn recover(log: Log) -> Result<(), String> {
    restore_write_protect(log);
    super::capture::recover(log);
    super::defender::remove_stale_copies();
    retire_sandbox(log);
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
    if orphaned_ours() {
        remove_orphan(log)?;
    }
    if !reg::exists(GATE_KEY) && policy_empty() {
        reg::delete_tree(RESTRICTIONS);
    }
    let p = plan(o.hid_friendly);
    if !p.foreign.is_empty() && !o.consent_foreign {
        return Err(format!(
            "another tool set device-install policy that would weaken the gate: {}. Enable again with consent to keep it.",
            p.foreign.join("; ")
        ));
    }
    log(&format!(
        "snapshot: {} devices with drivers allowlisted; {} remembered USB devices to forget",
        p.allow.len(),
        p.phantoms.len()
    ));

    // Backup, written once, before anything changes.
    reg::delete_tree(BACKUP_KEY);
    let g = reg::create(GATE_KEY).map_err(|e| format!("gate key: error {e}"))?;
    if p.existing_policy {
        reg::copy_tree(RESTRICTIONS, &format!(r"{BACKUP_KEY}\Restrictions"))
            .map_err(|e| format!("backup existing policy: error {e}"))?;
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
        // A kept device keeps its functions too (MI_xx and HID children), found through
        // Windows' own parent link: a child's instance suffix starts with its parent's
        // ParentIdPrefix. Never by VID/PID (another device can share those).
        let keep = with_children(&keep, &p.phantoms);
        let mut forgot = 0;
        for id in &p.phantoms {
            if keep.contains(&id.to_uppercase()) {
                continue;
            }
            if let Some(dn) = cfg::locate(id, true) {
                if cfg::locate(id, false).is_none()
                    && unsafe {
                        windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Uninstall_DevNode(dn, 0)
                    } == 0
                {
                    forgot += 1;
                }
            }
        }
        log(&format!(
            "forgot {forgot} remembered USB devices (they are checked again next time they are plugged in)"
        ));
        sync(log);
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

/// The gate's own policy, left in force with no gate state (its records were lost, e.g. a
/// cleanup that raced a quick off-and-on). Recognised by our exact deny list, so a policy
/// another tool wrote is never mistaken for it.
/// The policy key exists but holds no value anywhere (an empty shell): enforces nothing.
pub fn policy_empty() -> bool {
    reg::exists(RESTRICTIONS) && reg::snapshot(RESTRICTIONS).is_some_and(|v| v.is_empty())
}

pub fn orphaned_ours() -> bool {
    if reg::exists(GATE_KEY) || !reg::exists(RESTRICTIONS) {
        return false;
    }
    let deny: BTreeSet<String> = reg::read_list(&list_path(DENY_IDS))
        .into_iter()
        .map(|s| s.to_uppercase())
        .collect();
    super::DENY_DEVICE_IDS
        .iter()
        .all(|d| deny.contains(&d.to_uppercase()))
        && DENY_EXTRA.iter().all(|d| deny.contains(&d.to_uppercase()))
}

/// Removes an orphaned gate policy (see `orphaned_ours`). Its backup was lost with the
/// records; the gate only ever writes this policy over none or over a backed-up one, and a
/// backed-up one would have kept the records, so the state before it is "no policy".
fn remove_orphan(log: Log) -> Result<(), String> {
    log("found the gate's own policy left behind without its records; removing it");
    if let Some(k) = reg::open(RESTRICTIONS, true) {
        for flag in ["DenyRemovableDevices", DENY_CLS, DENY_IDS] {
            k.delete_value(flag);
        }
        k.flush();
    }
    if !reg::delete_tree(RESTRICTIONS) {
        return Err("could not remove the left-over gate policy".into());
    }
    sync(log);
    Ok(())
}

pub fn disable(log: Log) -> Result<(), String> {
    recover(log)?;
    if orphaned_ours() {
        return remove_orphan(log);
    }
    if !reg::exists(GATE_KEY) && policy_empty() {
        reg::delete_tree(RESTRICTIONS); // an empty shell enforces nothing; just tidy it away
        return Ok(());
    }
    if phase() == Phase::Off && !reg::exists(GATE_KEY) {
        return Ok(());
    }
    restore_verified(log)
}

// ------------------------------------------------------------------ approvals (reworked in step 4)

pub fn add_allows(ids: &[String]) -> Result<usize, String> {
    let n = reg::append_list(&list_path(ALLOW_IDS), ids)
        .map_err(|e| format!("allow list: error {e}"))?;
    record_hash();
    Ok(n)
}

pub fn remove_allows(ids: &[String]) -> Result<(), String> {
    reg::remove_from_list(&list_path(ALLOW_IDS), ids)
        .map_err(|e| format!("allow list: error {e}"))?;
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
    use windows_sys::Win32::Devices::Properties::{
        DEVPKEY_Device_CompatibleIds, DEVPKEY_Device_HardwareIds,
    };
    let u = id.to_uppercase();
    if u.starts_with("USBSTOR\\")
        || u.starts_with("UASPSTOR\\")
        || u.starts_with("SCSI\\")
        || u.starts_with("STORAGE\\")
        || u.starts_with("SWD\\WPDBUSENUM\\")
    {
        return Func::Storage;
    }
    if u.starts_with("HID\\") {
        return Func::Hid;
    }
    let ids: Vec<String> = cfg::prop_list(dn, &DEVPKEY_Device_CompatibleIds)
        .into_iter()
        .chain(cfg::prop_list(dn, &DEVPKEY_Device_HardwareIds))
        .map(|s| s.to_uppercase())
        .collect();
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
    if !super::safe_instance_id(instance)
        || !u.starts_with("USB\\")
        || u.contains("&MI_")
        || u.starts_with("USB\\ROOT_HUB")
    {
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
    recover(log)?;
    if phase() != Phase::On {
        return Err("the gate is not on".into());
    }
    // A one-time approval is only one-time if the service is there to revoke it on unplug.
    if !persist && super::service::status() != super::service::SvcState::Running {
        return Err("a one-time approval needs the notsobadUSB service running (it revokes the approval on unplug)".into());
    }
    validate_root(instance)?;
    if mode == Mode::StorageReadOnly {
        write_protect_new_disks(log)?;
    }
    let r = approve_inner(instance, mode, log);
    restore_write_protect(log);
    let (added, seen, failed) = r?;
    if mode == Mode::StorageReadOnly {
        // Checked after the global write-protect is back to normal: only the per-disk
        // attribute is left, and every disk must report itself write-protected.
        if let Err(e) = verify_read_only(&seen) {
            log(&format!("{e}; rolling the approval back"));
            let _ = remove_allows(&added);
            uninstall_nodes(&added);
            sync(log);
            return Err(format!("{e}, so nothing was allowed"));
        }
        log("every disk on the device verified read-only");
    }
    gate_set(
        "LastResult",
        &format!(
            "{} {} · {} allowed, {} not working{}",
            crate::win::local_timestamp(),
            instance,
            seen.len() - failed.len(),
            failed.len(),
            if failed.is_empty() {
                String::new()
            } else {
                format!(" ({})", failed.join(", "))
            }
        ),
    );
    if !persist {
        let k = reg::create(ONCE_KEY).map_err(|e| format!("once key: error {e}"))?;
        let mut all = k.multi(instance);
        all.extend(added.iter().cloned());
        k.set_multi(instance, &all)
            .map_err(|e| format!("once record: error {e}"))?;
        note_arrival(&k, instance);
        k.flush();
        log("one-time approval: revoked when unplugged");
    }
    if !failed.is_empty() {
        return Err(format!(
            "{} of {} parts did not start; see the gate log",
            failed.len(),
            seen.len()
        ));
    }
    Ok(added)
}

type Approved = (Vec<String>, Vec<String>, Vec<String>);

/// Allows the device's blocked nodes in rounds and waits for them to work. Returns
/// (entries this call added, every node allowed, nodes that did not start).
fn approve_inner(instance: &str, mode: Mode, log: Log) -> Result<Approved, String> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Reenumerate_DevNode;
    const CM_REENUMERATE_SYNCHRONOUS: u32 = 0x1;
    const CM_REENUMERATE_RETRY_INSTALLATION: u32 = 0x2;
    let mut added: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for round in 0..8 {
        let Some(root) = cfg::locate(instance, false) else {
            break;
        };
        let mut nodes = Vec::new();
        subtree(root, &mut nodes);
        let todo: Vec<(u32, String)> = nodes
            .into_iter()
            .filter(|(dn, id)| blocked(*dn) && !seen.contains(&id.to_uppercase()))
            .filter(|(dn, id)| {
                let f = func(*dn, id);
                (id.eq_ignore_ascii_case(instance) && (f == Func::Composite || mode == Mode::Full))
                    || permitted(f, mode)
            })
            .collect();
        if todo.is_empty() {
            break;
        }
        let ids: Vec<String> = todo.iter().map(|(_, id)| id.clone()).collect();
        let before: BTreeSet<String> = reg::read_list(&list_path(ALLOW_IDS))
            .into_iter()
            .map(|s| s.to_uppercase())
            .collect();
        add_allows(&ids)?;
        for id in &ids {
            seen.insert(id.to_uppercase());
            if !before.contains(&id.to_uppercase()) {
                added.push(id.clone());
            }
            log(&format!("round {round}: allowed {id}"));
        }
        sync(log);
        for (dn, _) in &todo {
            unsafe {
                CM_Reenumerate_DevNode(
                    *dn,
                    CM_REENUMERATE_SYNCHRONOUS | CM_REENUMERATE_RETRY_INSTALLATION,
                )
            };
        }
        std::thread::sleep(std::time::Duration::from_millis(1500));
    }
    if seen.is_empty() {
        return Err("nothing on this device is waiting for approval".into());
    }
    // Approved means working: every allowed node must get a driver and start (bounded).
    let pending: Vec<String> = seen.iter().cloned().collect();
    let t0 = crate::win::tick_ms();
    let failed = loop {
        let failed: Vec<String> = pending
            .iter()
            .filter(|id| {
                let ok_driver = super::selftest::driver_installed(id);
                let started = cfg::locate(id, false)
                    .and_then(cfg::status)
                    .map(|(st, _)| st & DN_STARTED != 0 && st & DN_HAS_PROBLEM == 0)
                    .unwrap_or(false);
                // A node that vanished (e.g. re-enumerated under a new parent) is not a failure.
                cfg::locate(id, true).is_some() && !(ok_driver && started)
            })
            .cloned()
            .collect();
        if failed.is_empty() || crate::win::tick_ms() - t0 > 20_000 {
            break failed;
        }
        std::thread::sleep(std::time::Duration::from_millis(400));
    };
    for f in &failed {
        log(&format!("not working after approval: {f}"));
    }
    if mode == Mode::StorageReadOnly {
        if let Err(e) = set_disks_read_only(&pending, log) {
            log(&format!("{e}; rolling the approval back"));
            let _ = remove_allows(&added);
            uninstall_nodes(&added);
            sync(log);
            return Err(format!("{e}, so nothing was allowed"));
        }
    }
    Ok((added, pending, failed))
}

/// Untrust at the gate: the device and its functions come off the allow list (whether they
/// were there since the gate was turned on or approved for good). Plugged in, it keeps working
/// (never retroactive) and is forgotten when unplugged, like a one-time approval; unplugged,
/// it is forgotten now. Either way its next plug-in waits at the gate. Returns how many allow
/// entries were removed.
pub fn untrust(root: &str, log: Log) -> Result<usize, String> {
    recover(log)?;
    if phase() != Phase::On {
        // Off: nothing is allowed; turning it on forgets unplugged devices you don't keep.
        return Ok(0);
    }
    let up = root.to_uppercase();
    if !super::safe_instance_id(root) || !is_usb_device_root(&up) {
        return Err("not a USB device".into());
    }
    let (ids, on_list) = untrust_ids(&up);
    remove_allows(&ids)?;
    for id in &on_list {
        log(&format!("untrusted {id}"));
    }
    if cfg::locate(&up, false).is_some() {
        // The service forgets it on unplug (see revoke_once).
        let k = reg::create(ONCE_KEY).map_err(|e| format!("once key: error {e}"))?;
        let mut all = k.multi(&up);
        all.extend(
            ids.iter()
                .filter(|i| !all.contains(i))
                .cloned()
                .collect::<Vec<_>>(),
        );
        k.set_multi(&up, &all)
            .map_err(|e| format!("once record: error {e}"))?;
        note_arrival(&k, &up);
        k.flush();
        log("untrusted while plugged in: forgotten when unplugged");
    } else {
        uninstall_nodes(&ids);
        log("untrusted: forgotten now");
    }
    sync(log);
    Ok(on_list.len())
}

/// What untrusting `up` (a USB device root, upper-case) covers: the device and its functions
/// (through Windows' stored parent links, kept for unplugged devices too), and which of them
/// are on the allow list. Read-only.
fn untrust_ids(up: &str) -> (Vec<String>, Vec<String>) {
    let allowed = reg::read_list(&list_path(ALLOW_IDS));
    let mut candidates: Vec<String> = allowed.clone();
    if let Some(dn) = cfg::locate(up, false) {
        let mut nodes = Vec::new();
        subtree(dn, &mut nodes);
        candidates.extend(nodes.into_iter().map(|(_, id)| id));
    }
    let ids: Vec<String> = with_children(&[up.to_string()].into_iter().collect(), &candidates)
        .into_iter()
        .collect();
    let on_list: Vec<String> = allowed
        .iter()
        .filter(|a| ids.contains(&a.to_uppercase()))
        .cloned()
        .collect();
    (ids, on_list)
}

/// Revokes a one-time approval: removes only the allow entries it added and uninstalls those
/// nodes, so the next plug is checked again (policy never re-checks an installed device).
pub fn revoke_once(root: &str, log: Log) {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Reenumerate_DevNode, CM_Uninstall_DevNode, DiUninstallDevice,
    };
    let Some(k) = reg::open(ONCE_KEY, true) else {
        return;
    };
    let mut ids = k.multi(root);
    let _ = remove_allows(&ids);
    ids.sort_by_key(|id| uninstall_rank(id));

    // Plugged back in before it could be forgotten (a quick replug): it would keep its drivers
    // and never meet the gate again. Remove it now, then have Windows find it again: it is
    // installed afresh, its allow entries are gone, and the gate holds it.
    let mut parent = None;
    if let Some(dn) = cfg::locate(root, false) {
        parent = cfg::parent(dn);
        let removed = super::capture::open(root).is_ok_and(|d| {
            let mut reboot = 0;
            unsafe { DiUninstallDevice(std::ptr::null_mut(), d.set, &d.dev, 0, &mut reboot) != 0 }
        });
        log(&format!(
            "{root} was back before it could be forgotten: {}",
            if removed {
                "removed it so the gate checks it again"
            } else {
                "could not remove it (retrying)"
            }
        ));
    }
    for id in &ids {
        if cfg::locate(id, false).is_none() {
            if let Some(dn) = cfg::locate(id, true) {
                unsafe { CM_Uninstall_DevNode(dn, 0) };
            }
        }
    }
    // Only what is really gone counts as revoked; the rest is kept and tried again.
    let left: Vec<String> = ids
        .iter()
        .filter(|id| cfg::locate(id, true).is_some())
        .cloned()
        .collect();
    for id in ids.iter().filter(|id| !left.contains(id)) {
        log(&format!("revoked {id}"));
    }
    if left.is_empty() {
        k.delete_value(root);
        k.delete_value(&arrival_name(root));
    } else {
        log(&format!(
            "could not forget {} part(s) of {root} yet; trying again",
            left.len()
        ));
        let _ = k.set_multi(root, &left);
        // Wait for the next unplug or replug rather than retrying every few seconds.
        note_arrival(&k, root);
    }
    k.flush();
    sync(log);
    if let Some(p) = parent {
        unsafe { CM_Reenumerate_DevNode(p, 0) };
    }
}

/// Where a one-time record keeps the root's arrival time when the record was written.
fn arrival_name(root: &str) -> String {
    format!("{root}|arrived")
}

/// The root's last arrival (FILETIME), when Windows has it.
fn arrival_of(root: &str) -> Option<u64> {
    use windows_sys::Win32::Devices::Properties::DEVPKEY_Device_LastArrivalDate;
    let dn = cfg::locate(root, true)?;
    match cfg::prop(dn, &DEVPKEY_Device_LastArrivalDate)? {
        cfg::PropValue::FileTime(t) => Some(t),
        _ => None,
    }
}

fn note_arrival(k: &reg::Key, root: &str) {
    if let Some(t) = arrival_of(root) {
        let _ = k.set_sz(&arrival_name(root), &t.to_string());
    }
}

/// A one-time record is due when its root is unplugged, or was unplugged and plugged back in
/// since the record was written (its arrival time moved), however quick the replug was.
fn once_due(present: bool, stored: Option<u64>, now: Option<u64>) -> bool {
    !present || matches!((stored, now), (Some(a), Some(b)) if a != b)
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

const STORAGE_POLICIES: &str = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies";
const WP_ABSENT: u32 = 0xFFFF_FFFF;

/// Windows' own switch that write-protects every USB disk that starts while it is set. Set for
/// the duration of a read-only approval, so the approved disk is write-protected from the
/// moment its driver loads (no writable window before the per-disk attribute). The previous
/// value is recorded (flushed) first, so recover() puts it back after a crash.
fn write_protect_new_disks(log: Log) -> Result<(), String> {
    let gate = reg::create(super::GATE_KEY).map_err(|e| format!("gate key: error {e}"))?;
    if gate.dword("WriteProtectPrev").is_none() {
        let prev = reg::open(STORAGE_POLICIES, false)
            .and_then(|k| k.dword("WriteProtect"))
            .unwrap_or(WP_ABSENT);
        gate.set_dword("WriteProtectPrev", prev)
            .map_err(|e| format!("write-protect record: error {e}"))?;
        gate.flush();
    }
    let k = reg::create(STORAGE_POLICIES).map_err(|e| format!("storage policy: error {e}"))?;
    k.set_dword("WriteProtect", 1)
        .map_err(|e| format!("write-protect: error {e}"))?;
    k.flush();
    log("USB disks that start now are write-protected until this approval finishes");
    Ok(())
}

/// Puts StorageDevicePolicies\WriteProtect back to what it was (no-op when nothing recorded).
fn restore_write_protect(log: Log) {
    let Some(gate) = reg::open(super::GATE_KEY, true) else {
        return;
    };
    let Some(prev) = gate.dword("WriteProtectPrev") else {
        return;
    };
    if let Ok(k) = reg::create(STORAGE_POLICIES) {
        if prev == WP_ABSENT {
            k.delete_value("WriteProtect");
        } else {
            let _ = k.set_dword("WriteProtect", prev);
        }
        k.flush();
    }
    gate.delete_value("WriteProtectPrev");
    gate.flush();
    log("USB disk write-protect setting restored");
}

/// Disk interfaces of the allowed nodes, and how many disk nodes there are.
fn disk_paths(nodes: &[String]) -> (Vec<(String, String)>, usize) {
    use windows_sys::Win32::System::Ioctl::GUID_DEVINTERFACE_DISK;
    let disk_nodes = nodes
        .iter()
        .filter(|id| id.to_uppercase().contains("\\DISK&"))
        .count();
    let paths = nodes
        .iter()
        .flat_map(|id| {
            cfg::interfaces_of(&GUID_DEVINTERFACE_DISK, id)
                .into_iter()
                .map(move |p| (id.clone(), p))
        })
        .collect();
    (paths, disk_nodes)
}

/// Whether the disk accepts writes (IOCTL_DISK_IS_WRITABLE; needs no access rights).
/// None = could not ask.
pub fn disk_writable(path: &str) -> Option<bool> {
    const IOCTL_DISK_IS_WRITABLE: u32 = 0x0007_0024;
    const ERROR_WRITE_PROTECT: u32 = 19;
    let h = crate::win::open_device(path)?;
    match crate::win::ioctl(&h, IOCTL_DISK_IS_WRITABLE, &[], &mut []) {
        Ok(_) => Some(true),
        Err(ERROR_WRITE_PROTECT) => Some(false),
        Err(_) => None,
    }
}

/// Sets EVERY disk of the approved nodes read-only until unplugged (all or nothing) and
/// dismounts their volumes so they remount read-only. Waits up to 10 s for every disk node
/// to expose its disk.
fn set_disks_read_only(nodes: &[String], log: Log) -> Result<(), String> {
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const IOCTL_DISK_SET_DISK_ATTRIBUTES: u32 = 0x0007_C0F4;
    const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;
    let t0 = crate::win::tick_ms();
    let disks = loop {
        let (paths, disk_nodes) = disk_paths(nodes);
        if !paths.is_empty() && paths.len() >= disk_nodes {
            break paths;
        }
        if crate::win::tick_ms() - t0 > 10_000 {
            return Err(format!(
                "{} of {} disks appeared",
                paths.len(),
                disk_nodes.max(1)
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    };
    for (id, path) in &disks {
        let h = crate::win::open_device_access(path, GENERIC_READ | GENERIC_WRITE)
            .ok_or_else(|| format!("could not open {path}"))?;
        // SET_DISK_ATTRIBUTES: Version=40, Persist=0 (until unplugged), READ_ONLY bit.
        let mut a = [0u8; 40];
        a[0..4].copy_from_slice(&40u32.to_le_bytes());
        a[8..16].copy_from_slice(&2u64.to_le_bytes());
        a[16..24].copy_from_slice(&2u64.to_le_bytes());
        crate::win::ioctl(&h, IOCTL_DISK_SET_DISK_ATTRIBUTES, &a, &mut [])
            .map_err(|e| format!("could not set {path} read-only (error {e})"))?;
        for v in crate::device::storage::read_disk(id, path).volumes {
            if let Some(vh) = crate::win::open_device_access(
                v.guid_path.trim_end_matches('\\'),
                GENERIC_READ | GENERIC_WRITE,
            ) {
                let _ = crate::win::ioctl(&vh, FSCTL_DISMOUNT_VOLUME, &[], &mut []);
            }
        }
    }
    log(&format!("{} disk(s) set read-only", disks.len()));
    Ok(())
}

/// Every disk of the approved nodes must report itself write-protected.
fn verify_read_only(nodes: &[String]) -> Result<(), String> {
    let (paths, disk_nodes) = disk_paths(nodes);
    if paths.is_empty() || paths.len() < disk_nodes {
        return Err("a disk of the device could not be checked".into());
    }
    for (_, p) in &paths {
        if disk_writable(p) != Some(false) {
            return Err(format!("{p} is still writable"));
        }
    }
    Ok(())
}

/// One-time roots whose device is no longer present.
pub fn unplugged_once() -> Vec<String> {
    let Some(k) = reg::open(ONCE_KEY, false) else {
        return Vec::new();
    };
    k.values()
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| !n.contains('|'))
        .filter(|n| {
            let stored = k
                .sz(&arrival_name(n))
                .and_then(|s| s.trim().parse::<u64>().ok());
            once_due(cfg::locate(n, false).is_some(), stored, arrival_of(n))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    /// The system disk answers IOCTL_DISK_IS_WRITABLE as writable (run with --ignored).
    #[test]
    #[ignore]
    fn system_disk_reports_writable() {
        assert_eq!(super::disk_writable(r"\\.\PhysicalDrive0"), Some(true));
    }
}

#[cfg(test)]
mod root_tests {
    /// A quick replug (arrival time moved while it stayed present) is due like an unplug.
    #[test]
    fn once_records_are_due_on_unplug_or_replug() {
        assert!(super::once_due(false, Some(1), Some(1)));
        assert!(super::once_due(false, None, None));
        assert!(super::once_due(true, Some(1), Some(2)));
        assert!(!super::once_due(true, Some(1), Some(1)));
        // Without arrival times, a present device is left alone (never yanked on a guess).
        assert!(!super::once_due(true, None, Some(2)));
        assert!(!super::once_due(true, Some(1), None));
    }

    /// Dry run on this machine: what untrusting the device in NSB_ROOT would cover (run with
    /// --ignored; reads only).
    #[test]
    #[ignore]
    fn untrust_dry_run() {
        let root = std::env::var("NSB_ROOT").unwrap_or_default().to_uppercase();
        let (ids, on_list) = super::untrust_ids(&root);
        println!("covers {}:", ids.len());
        for i in &ids {
            println!("  {i}");
        }
        println!("on the allow list {}:", on_list.len());
        for i in &on_list {
            println!("  {i}");
        }
    }
    #[test]
    fn device_root_ignores_the_device_chosen_serial() {
        assert!(super::is_usb_device_root(r"USB\VID_1234&PID_5678\X&MI_00"));
        assert!(super::is_usb_device_root(
            r"USB\VID_046D&PID_C529\5&274D72C6&0&1"
        ));
        assert!(!super::is_usb_device_root(
            r"USB\VID_046D&PID_C08B&MI_00\7&D1BA0A2&0&0000"
        ));
        assert!(!super::is_usb_device_root(
            r"HID\VID_046D&PID_C529&COL01\6&354EE8A6&3&0000"
        ));
    }
}

#[cfg(test)]
mod keep_tests {
    /// Reads this machine's device store (run with --ignored): a remembered device is kept
    /// when its stored parent is kept; an unrelated ID is not.
    #[test]
    #[ignore]
    fn children_follow_stored_parent() {
        let ids = crate::device::cfg::all_device_ids();
        let (child, parent) = ids
            .iter()
            .find_map(|i| {
                super::stored_parent(i)
                    .filter(|p| !p.starts_with("HTREE"))
                    .map(|p| (i.to_uppercase(), p))
            })
            .expect("a device with a stored parent");
        let keep: std::collections::BTreeSet<String> = [parent.clone()].into_iter().collect();
        let got = super::with_children(&keep, &ids);
        assert!(got.contains(&child), "{child} not kept under {parent}");
        let none = super::with_children(&std::collections::BTreeSet::new(), &ids);
        assert!(none.is_empty());
        // A kept hub never brings the devices behind it along.
        let hubs: std::collections::BTreeSet<String> = ids
            .iter()
            .filter(|i| i.to_uppercase().contains("ROOT_HUB"))
            .map(|i| i.to_uppercase())
            .collect();
        let behind = super::with_children(&hubs, &ids);
        assert!(
            behind
                .iter()
                .all(|i| hubs.contains(i) || !super::is_usb_device_root(i)),
            "{behind:?}"
        );
    }
}
