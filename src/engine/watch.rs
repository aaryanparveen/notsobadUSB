//! Device-arrival watcher: a hidden top-level window registered for every
//! device-interface class. Blocking decisions happen here, synchronously, the moment
//! Windows announces an interface, before the UI hears about it.

use std::collections::HashMap;
use std::ptr::null_mut;
use std::sync::atomic::Ordering::*;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};

use windows_sys::Win32::Devices::HumanInterfaceDevice::{
    GUID_DEVINTERFACE_HID, GUID_DEVINTERFACE_KEYBOARD, GUID_DEVINTERFACE_MOUSE,
};
use windows_sys::Win32::Devices::Usb::{GUID_DEVINTERFACE_USB_DEVICE, GUID_DEVINTERFACE_USB_HUB};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::NetworkManagement::Ndis::GUID_DEVINTERFACE_NET;
use windows_sys::Win32::System::Ioctl::{
    GUID_DEVINTERFACE_CDROM, GUID_DEVINTERFACE_COMPORT, GUID_DEVINTERFACE_DISK,
    GUID_DEVINTERFACE_VOLUME,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE, DBT_DEVTYP_DEVICEINTERFACE,
    DBT_DEVTYP_VOLUME, DEV_BROADCAST_DEVICEINTERFACE_W, DEV_BROADCAST_HDR, DEV_BROADCAST_VOLUME,
    DEVICE_NOTIFY_ALL_INTERFACE_CLASSES, DEVICE_NOTIFY_WINDOW_HANDLE, DefWindowProcW,
    DispatchMessageW, GetMessageW, MSG, RegisterClassExW, RegisterDeviceNotificationW,
    TranslateMessage, WM_DEVICECHANGE, WNDCLASSEXW, WS_EX_TOOLWINDOW, WS_POPUP,
};
use windows_sys::core::GUID;

use super::{AlertLevel, BlockReason, Event, IfaceClass, IfaceEvent, Shared};
use crate::device::cfg;
use crate::win::{from_wide_ptr, guid_eq, guid_str, wide};

/// GUID of portable-device (WPD) interfaces.
const GUID_DEVINTERFACE_WPD: GUID = GUID::from_u128(0x6ac27878_a6fa_4155_ba85_f98f491d4f33);
/// The extra WPD interface class seen on USB sticks.
const GUID_WPD_STORAGE: GUID = GUID::from_u128(0x10497b1b_ba51_44e5_8318_a65c837b6661);
/// NDIS LAN class interface.
const GUID_NDIS_LAN_CLASS: GUID = GUID::from_u128(0xad498944_762f_11d0_8dcb_00c04fc3358c);

struct Ctx {
    shared: Arc<Shared>,
    tx: Sender<Event>,
    /// interface path -> (instance id, class, usb root) recorded at arrival, for removals.
    seen: Mutex<HashMap<String, (String, IfaceClass, Option<String>)>>,
}

static CTX: OnceLock<Ctx> = OnceLock::new();
/// First enumeration tick per USB device instance (upper-case).
static ARRIVALS: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);

/// First-enumeration tick per USB device that exposed a keyboard interface.
static KBD_ARRIVALS: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);

/// Earliest arrival of a keyboard-class USB device within the last `window_ms`, if any.
pub fn earliest_keyboard_arrival_within(window_ms: u64) -> Option<u64> {
    let now = crate::win::tick_ms();
    KBD_ARRIVALS.lock().ok().and_then(|a| {
        a.as_ref().and_then(|m| {
            m.values()
                .copied()
                .filter(|t| now.saturating_sub(*t) <= window_ms)
                .min()
        })
    })
}

fn arrival_tick(usb_root: &str) -> Option<u64> {
    ARRIVALS.lock().ok().and_then(|a| {
        a.as_ref()
            .and_then(|m| m.get(&usb_root.to_uppercase()).copied())
    })
}
static HWND_WATCH: std::sync::atomic::AtomicPtr<core::ffi::c_void> =
    std::sync::atomic::AtomicPtr::new(null_mut());

pub fn hwnd() -> HWND {
    HWND_WATCH.load(Acquire)
}

pub fn classify(g: &GUID) -> IfaceClass {
    if guid_eq(g, &GUID_DEVINTERFACE_KEYBOARD) {
        IfaceClass::Keyboard
    } else if guid_eq(g, &GUID_DEVINTERFACE_MOUSE) {
        IfaceClass::Mouse
    } else if guid_eq(g, &GUID_DEVINTERFACE_HID) {
        IfaceClass::Hid
    } else if guid_eq(g, &GUID_DEVINTERFACE_NET) || guid_eq(g, &GUID_NDIS_LAN_CLASS) {
        IfaceClass::Network
    } else if guid_eq(g, &GUID_DEVINTERFACE_COMPORT) {
        IfaceClass::SerialPort
    } else if guid_eq(g, &GUID_DEVINTERFACE_DISK) {
        IfaceClass::Disk
    } else if guid_eq(g, &GUID_DEVINTERFACE_CDROM) {
        IfaceClass::CdRom
    } else if guid_eq(g, &GUID_DEVINTERFACE_VOLUME) {
        IfaceClass::Volume
    } else if guid_eq(g, &GUID_DEVINTERFACE_USB_DEVICE) {
        IfaceClass::UsbDevice
    } else if guid_eq(g, &GUID_DEVINTERFACE_USB_HUB) {
        IfaceClass::UsbHub
    } else if guid_eq(g, &GUID_DEVINTERFACE_WPD) || guid_eq(g, &GUID_WPD_STORAGE) {
        IfaceClass::Portable
    } else {
        IfaceClass::Other
    }
}

/// Device-ID prefixes that can only exist because of something on the USB bus.
fn usb_ish(inst: &str) -> bool {
    const P: [&str; 6] = [
        "USB\\",
        "USBSTOR\\",
        "UASPSTOR\\",
        "STORAGE\\VOLUME\\_??_USBSTOR",
        "SWD\\WPDBUSENUM\\_??_USBSTOR",
        "HID\\VID_",
    ];
    let u = inst.to_uppercase();
    P.iter().any(|p| u.starts_with(p))
}

/// Switches an untrusted device off. Only when running elevated, never a hub (that would
/// take down whatever is plugged in behind it). Not persistent: re-plugging brings it back
/// as a new arrival, which is checked again.
fn try_switch_off(shared: &super::Shared, root_upper: &str) -> bool {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Disable_DevNode;
    const CM_DISABLE_ABSOLUTE: u32 = 0x1;
    const CM_DISABLE_UI_NOT_OK: u32 = 0x4;
    if !crate::gate::is_elevated() {
        return false;
    }
    let Some(dn) = cfg::locate(root_upper, false) else {
        return false;
    };
    if cfg::is_hub(dn, root_upper) {
        return false;
    }
    if unsafe { CM_Disable_DevNode(dn, CM_DISABLE_ABSOLUTE | CM_DISABLE_UI_NOT_OK) } != 0 {
        return false;
    }
    if let Ok(mut s) = shared.switched_off.lock() {
        s.insert(root_upper.to_string());
    }
    true
}

/// True when Windows reports the device as disabled (problem 22) right now.
pub fn is_disabled(root_upper: &str) -> bool {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Get_DevNode_Status;
    let Some(dn) = cfg::locate(root_upper, false) else {
        return false;
    };
    let (mut st, mut pr) = (0u32, 0u32);
    unsafe { CM_Get_DevNode_Status(&mut st, &mut pr, dn, 0) == 0 && st & 0x400 != 0 && pr == 22 }
}

/// Switches a device back on (after you allowed it).
pub fn switch_on(root_upper: &str) -> bool {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Enable_DevNode;
    let Some(dn) = cfg::locate(root_upper, false) else {
        return false;
    };
    unsafe { CM_Enable_DevNode(dn, 0) == 0 }
}

/// True if a USB device other than `root` arrived within the settle window.
fn other_device_settling(root_upper: &str, settle_ms: u64) -> bool {
    let now = crate::win::tick_ms();
    ARRIVALS
        .lock()
        .ok()
        .and_then(|a| {
            a.as_ref().map(|m| {
                m.iter()
                    .any(|(r, t)| r != root_upper && now.saturating_sub(*t) < settle_ms)
            })
        })
        .unwrap_or(false)
}

fn on_interface(arrival: bool, class_guid: GUID, path: String) {
    let Some(ctx) = CTX.get() else { return };
    let class = classify(&class_guid);
    let shared = &ctx.shared;

    let (instance, usb_root) = if arrival {
        let inst = cfg::interface_instance(&path).unwrap_or_else(|| cfg::instance_from_path(&path));
        let root = cfg::usb_root(&inst);
        if let Ok(mut s) = ctx.seen.lock() {
            s.insert(path.clone(), (inst.clone(), class, root.clone()));
        }
        (inst, root)
    } else {
        match ctx.seen.lock().ok().and_then(|mut s| s.remove(&path)) {
            Some((i, _, r)) => (i, r),
            None => (cfg::instance_from_path(&path), None),
        }
    };
    let upper = instance.to_uppercase();
    let on_usb = usb_root.is_some() || usb_ish(&upper);
    // Known = this exact interface instance was in the arm-time baseline or was trusted by the
    // user. Never inherited from a parent: a known device that grows a new keyboard
    // collection must still be held. (Child IDs of serial-numbered devices are stable across
    // ports, so a trusted mouse stays trusted on any port.)
    let root_up = usb_root.as_deref().map(str::to_uppercase);
    // Functions of a device you allowed after a switch-off count as known until it is unplugged.
    // Trusted while switched off: the functions it brings back now are the ones trusted.
    if arrival {
        if let Some(r) = root_up.as_deref() {
            if upper != r && shared.trust_pending_for(r) {
                shared.trust_function_for_session(&upper);
            }
        }
    }
    // A trusted device whose descriptor pin failed (or is still being checked after 1.5 s) is
    // not the device you trusted: its functions are new.
    let pin_suspect = arrival
        && root_up
            .as_deref()
            .is_some_and(|r| shared.pin_suspect(r, 1_500));
    let is_new = (!shared.is_known(&upper) || pin_suspect)
        && !root_up.as_deref().is_some_and(|r| shared.root_allowed(r));
    let armed = shared.armed.load(Acquire);

    let _ = ctx.tx.send(Event::Iface(IfaceEvent {
        arrival,
        class,
        guid: guid_str(&class_guid),
        instance: instance.clone(),
        path,
        is_new,
        on_usb,
        usb_root: usb_root.clone(),
    }));

    // Unplug cleanup runs armed or not: session trust and arrival times must never survive
    // an unplug that happened while the shield was off.
    if !arrival {
        // Unplugged: its arrival time no longer says anything about future keys.
        if let Some(root) = usb_root.as_deref() {
            let r = root.to_uppercase();
            for map in [&ARRIVALS, &KBD_ARRIVALS] {
                if let Ok(mut a) = map.lock() {
                    if let Some(m) = a.as_mut() {
                        m.remove(&r);
                    }
                }
            }
        }
        shared.drop_session_trust(&upper);
        // The device itself left (not a function going away because we switched it off).
        if root_up.as_deref() == Some(upper.as_str()) && !shared.is_switched_off(&upper) {
            if let Ok(mut a) = shared.allowed_roots.write() {
                a.remove(&upper);
            }
            if let Ok(mut p) = shared.trust_pending.lock() {
                p.remove(&upper);
            }
            shared.set_pin_check(&upper, None);
        }
    }
    if !armed || !on_usb {
        return;
    }
    let cfg = &shared.cfg;
    let announce = |reason: BlockReason, ms: u64| {
        if let Some(started) = shared.block_for(ms, reason) {
            let until = shared.block_until.load(Acquire);
            let _ = ctx.tx.send(if started {
                Event::BlockStart { reason, until }
            } else {
                Event::BlockExtended { reason, until }
            });
        }
    };

    // The device's own USB interface arriving means it is running: whatever we switched off
    // before is gone (a disabled device produces no arrival).
    if arrival && root_up.as_deref() == Some(upper.as_str()) {
        if let Ok(mut s) = shared.switched_off.lock() {
            s.remove(&upper);
        }
    }
    if arrival {
        // Fresh hook at the moment it matters most (make-before-break, no gap).
        super::hook::request_reinstall(false);
        if is_new {
            announce(BlockReason::NewDevice, cfg.settle_ms.load(Relaxed) as u64);
        }
        if class == IfaceClass::Keyboard || class == IfaceClass::Mouse {
            if class == IfaceClass::Keyboard {
                if let Some(root) = usb_root.as_deref() {
                    let t = arrival_tick(root).unwrap_or_else(crate::win::tick_ms);
                    if let Ok(mut k) = KBD_ARRIVALS.lock() {
                        let m = k.get_or_insert_with(HashMap::new);
                        m.insert(root.to_uppercase(), t);
                    }
                }
            }
            // Running as admin: switch the whole untrusted device off (Device Manager style).
            // It then cannot type, click or press media keys, and nothing else needs holding:
            // your own keyboard and mouse keep working.
            // "Already switched off" only if Windows confirms it is disabled right now: a quick
            // unplug and re-plug brings it back running under the same ID.
            let switched = is_new
                && root_up.as_deref().is_some_and(|r| {
                    (shared.is_switched_off(r) && is_disabled(r)) || try_switch_off(shared, r)
                });
            if switched {
                if let Some(r) = root_up.as_deref() {
                    let _ = ctx.tx.send(Event::SwitchedOff {
                        root: r.to_string(),
                        class,
                    });
                    let _ = ctx.tx.send(Event::Alert {
                        level: AlertLevel::Danger,
                        class,
                        instance: instance.clone(),
                    });
                    // Nothing else is settling: release the short all-keys hold right away.
                    if !other_device_settling(r, cfg.settle_ms.load(Relaxed) as u64) {
                        shared.end_reason(BlockReason::NewDevice, 0);
                        shared.end_reason(BlockReason::KeyboardArrival, 0);
                    }
                }
            } else if is_new {
                // Deadline first, then mark the keyboard held: the bus must never see a held
                // keyboard without its deadline (it would read that as 'cap reached').
                announce(BlockReason::NewKeyboard, cfg.lock_ms.load(Relaxed) as u64);
                let code = shared.hold_keyboard(upper.clone());
                // A keyboard can start typing before Windows announces its interface: show
                // what got through since THIS device appeared (per-device, not a global tick
                // another enumeration could move).
                let now = crate::win::tick_ms();
                let since = usb_root
                    .as_deref()
                    .and_then(arrival_tick)
                    .unwrap_or(now)
                    .max(now.saturating_sub(3_000));
                super::hook::request_slipped(since);
                let _ = ctx.tx.send(Event::UnlockCode(code));
                let _ = ctx.tx.send(Event::Alert {
                    level: AlertLevel::Danger,
                    class,
                    instance: instance.clone(),
                });
            } else if cfg.block_known_keyboards.load(Relaxed) {
                // Instance IDs can be cloned; any keyboard arrival gets the settle window.
                announce(
                    BlockReason::KeyboardArrival,
                    cfg.settle_ms.load(Relaxed) as u64,
                );
            }
        } else if is_new && class.is_attack_surface() {
            let _ = ctx.tx.send(Event::Alert {
                level: AlertLevel::Warning,
                class,
                instance: instance.clone(),
            });
        }
    } else {
        // Unplugged: a removable device leaves the baseline, so a clone on the same port (or
        // the same device later) is treated as new. Internal devices stay (sleep/resume).
        shared.forget_baseline(&upper);
    }
    if !arrival && (class == IfaceClass::Keyboard || class == IfaceClass::Mouse) {
        if shared.unhold_keyboard(&upper) {
            let _ = ctx.tx.send(Event::KeyboardGone { instance });
            shared.end_reason(BlockReason::NewKeyboard, 3_000);
        }
    }
}

/// Earliest PnP signal: a device instance was enumerated (before its interfaces exist).
/// One atomic store, no parsing beyond the instance-ID prefix.
unsafe extern "system" fn on_instance(
    _h: windows_sys::Win32::Devices::DeviceAndDriverInstallation::HCMNOTIFICATION,
    _ctx: *const core::ffi::c_void,
    action: windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_NOTIFY_ACTION,
    data: *const windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_NOTIFY_EVENT_DATA,
    size: u32,
) -> u32 {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_NOTIFY_ACTION_DEVICEINSTANCEENUMERATED;
    if action != CM_NOTIFY_ACTION_DEVICEINSTANCEENUMERATED || data.is_null() || size < 10 {
        return 0;
    }
    let Some(ctx) = CTX.get() else { return 0 };
    let shared = &ctx.shared;
    // InstanceId starts at offset 8 (FilterType, Reserved, then the union).
    let max = (size as usize).saturating_sub(8) / 2;
    let id = unsafe { from_wide_ptr((data as *const u8).add(8) as *const u16, max.min(400)) };
    if id.len() > 4 && id[..4].eq_ignore_ascii_case("USB\\") {
        shared
            .last_usb_arrival
            .store(crate::win::tick_ms(), Release);
        if let Ok(mut a) = ARRIVALS.lock() {
            let m = a.get_or_insert_with(HashMap::new);
            if m.len() > 512 {
                m.clear();
            }
            // Earliest sighting wins; never moved later by re-enumeration noise.
            m.entry(id.to_uppercase())
                .or_insert_with(crate::win::tick_ms);
        }
        let _ = ctx.tx.send(Event::Enumerated {
            usb_root: cfg::usb_root(&id),
            instance: id.clone(),
        });
    }
    if !shared.armed.load(Acquire) {
        return 0;
    }
    // A pinned (trusted) device: check its descriptors now, before its functions get drivers.
    // Its functions count as new until the check passes (see on_interface).
    let up = id.to_uppercase();
    if shared.pin_of(&up).is_some() {
        let generation = shared.begin_pin_check(&up);
        let tx = ctx.tx.clone();
        std::thread::spawn(move || {
            let Some(ctx) = CTX.get() else { return };
            let result = super::check_pin(&ctx.shared, &up);
            let failed = !matches!(result, Some(Ok(())));
            // Only this check may end its own Checking state (a late check of an unplugged
            // device must not clear the check of whatever is plugged in now).
            if ctx.shared.finish_pin_check(&up, generation, failed) {
                if let Some(Err(why)) = result {
                    let _ = tx.send(Event::IdentityChanged { root: up, why });
                }
            }
        });
    }
    if !usb_ish(&id) || shared.is_known(&id.to_uppercase()) {
        return 0;
    }
    let ms = shared.cfg.settle_ms.load(Relaxed) as u64;
    if let Some(started) = shared.block_for(ms, BlockReason::NewDevice) {
        let until = shared.block_until.load(Acquire);
        let _ = ctx.tx.send(if started {
            Event::BlockStart {
                reason: BlockReason::NewDevice,
                until,
            }
        } else {
            Event::BlockExtended {
                reason: BlockReason::NewDevice,
                until,
            }
        });
    }
    0
}

fn register_instance_notifications() -> bool {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_NOTIFY_FILTER, CM_NOTIFY_FILTER_FLAG_ALL_DEVICE_INSTANCES,
        CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE, CM_Register_Notification, CR_SUCCESS,
        HCMNOTIFICATION,
    };
    let mut f: CM_NOTIFY_FILTER = unsafe { std::mem::zeroed() };
    f.cbSize = std::mem::size_of::<CM_NOTIFY_FILTER>() as u32;
    f.Flags = CM_NOTIFY_FILTER_FLAG_ALL_DEVICE_INSTANCES;
    f.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE;
    let mut h: HCMNOTIFICATION = null_mut();
    // The registration lives for the process; the handle is intentionally leaked.
    unsafe {
        CM_Register_Notification(&f, std::ptr::null(), Some(on_instance), &mut h) == CR_SUCCESS
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_DEVICECHANGE && lparam != 0 {
        let ev = wparam as u32;
        if ev == DBT_DEVICEARRIVAL || ev == DBT_DEVICEREMOVECOMPLETE {
            let arrival = ev == DBT_DEVICEARRIVAL;
            let hdr = unsafe { &*(lparam as *const DEV_BROADCAST_HDR) };
            if hdr.dbch_devicetype == DBT_DEVTYP_DEVICEINTERFACE {
                let di = lparam as *const DEV_BROADCAST_DEVICEINTERFACE_W;
                let size = unsafe { (*di).dbcc_size } as usize;
                let name_off = std::mem::offset_of!(DEV_BROADCAST_DEVICEINTERFACE_W, dbcc_name);
                let max = size.saturating_sub(name_off) / 2;
                let guid = unsafe { (*di).dbcc_classguid };
                let name = unsafe {
                    from_wide_ptr(
                        std::ptr::addr_of!((*di).dbcc_name) as *const u16,
                        max.max(1).min(2048),
                    )
                };
                on_interface(arrival, guid, name);
            } else if hdr.dbch_devicetype == DBT_DEVTYP_VOLUME {
                let v = unsafe { &*(lparam as *const DEV_BROADCAST_VOLUME) };
                let letters: String = (0..26u8)
                    .filter(|i| v.dbcv_unitmask & (1 << i) != 0)
                    .map(|i| (b'A' + i) as char)
                    .collect();
                if let Some(ctx) = CTX.get() {
                    let _ = ctx.tx.send(Event::Volume { arrival, letters });
                }
            }
        }
        return 1;
    }
    if let Some(r) = crate::tray::handle_message(hwnd, msg, wparam, lparam) {
        return r;
    }
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

pub fn spawn(shared: Arc<Shared>, tx: Sender<Event>) {
    crate::tray::set_sender(tx.clone());
    let _ = CTX.set(Ctx {
        shared,
        tx: tx.clone(),
        seen: Mutex::new(HashMap::new()),
    });
    let _ = std::thread::Builder::new()
        .name("notsobadusb-watch".into())
        .spawn(move || unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            let cls = wide("notsobadUSB.watch");
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(wndproc),
                hInstance: hinst,
                lpszClassName: cls.as_ptr(),
                ..std::mem::zeroed()
            };
            RegisterClassExW(&wc);
            let title = wide("notsobadUSB watcher");
            // A real (hidden) top-level window: message-only windows miss volume broadcasts.
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW,
                cls.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                hinst,
                std::ptr::null(),
            );
            HWND_WATCH.store(hwnd, Release);

            let mut filter: DEV_BROADCAST_DEVICEINTERFACE_W = std::mem::zeroed();
            filter.dbcc_size = std::mem::size_of::<DEV_BROADCAST_DEVICEINTERFACE_W>() as u32;
            filter.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE;
            let reg = RegisterDeviceNotificationW(
                hwnd,
                &filter as *const _ as *const core::ffi::c_void,
                DEVICE_NOTIFY_WINDOW_HANDLE | DEVICE_NOTIFY_ALL_INTERFACE_CLASSES,
            );
            let _ = tx.send(Event::WatchRegistered { ok: !reg.is_null() });
            if !register_instance_notifications() {
                let _ = tx.send(Event::Note(
                    "device-instance notifications unavailable; using interface arrivals only"
                        .into(),
                ));
            }
            crate::tray::install(hwnd);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            crate::tray::remove(hwnd);
        });
}
