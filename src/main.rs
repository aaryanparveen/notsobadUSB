#![windows_subsystem = "windows"]

use eframe::egui;
use notsobadusb::engine::Engine;
use notsobadusb::settings::Settings;
use notsobadusb::ui::{App, gfx};

fn main() -> eframe::Result {
    // Dynamic loads too: System32 only (and absolute paths), before anything else runs.
    unsafe { windows_sys::Win32::System::LibraryLoader::SetDefaultDllDirectories(0x0000_0800) };
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Service and gate commands run without a window.
    if args.first().map(String::as_str) == Some("--service") {
        notsobadusb::gate::service::run();
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("--gate") {
        unsafe {
            windows_sys::Win32::System::Console::AttachConsole(
                windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS,
            )
        };
        let code = notsobadusb::gate::elevate::cli(&args[1..]);
        std::process::exit(code as i32);
    }
    // Dev only (README screenshots, design checks): sample data and/or one captured frame.
    // Runs beside the user's own copy: no single-instance check, no elevation, no shield.
    if let Some(dev) = notsobadusb::ui::shot::parse(&args) {
        return notsobadusb::ui::shot::run(dev);
    }

    // One instance per user session: a second launch just shows the first one's window.
    // (An elevated first instance's mutex cannot be opened by a non-elevated launch: access
    // denied also means "already running".)
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError};
    let name = notsobadusb::win::wide("Local\\notsobadUSB.single-instance");
    let show_existing = || {
        let cls = notsobadusb::win::wide("notsobadUSB.watch");
        let h = unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW(cls.as_ptr(), std::ptr::null())
        };
        if !h.is_null() {
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW(
                    h,
                    notsobadusb::tray::WM_TRAY,
                    0,
                    windows_sys::Win32::UI::WindowsAndMessaging::WM_LBUTTONUP as isize,
                )
            };
        }
    };
    let probe = unsafe {
        windows_sys::Win32::System::Threading::OpenMutexW(
            windows_sys::Win32::System::Threading::SYNCHRONIZATION_SYNCHRONIZE,
            0,
            name.as_ptr(),
        )
    };
    if !probe.is_null() || unsafe { GetLastError() } == ERROR_ACCESS_DENIED {
        if !probe.is_null() {
            unsafe { windows_sys::Win32::Foundation::CloseHandle(probe) };
        }
        show_existing();
        return Ok(());
    }
    // Run as administrator: relaunch elevated (one UAC prompt) and let that copy run. If the
    // prompt is declined, carry on without admin rights.
    if Settings::load().run_as_admin
        && !notsobadusb::gate::is_elevated()
        && notsobadusb::gate::elevate::relaunch_elevated(&args)
    {
        return Ok(());
    }
    let mutex = unsafe {
        windows_sys::Win32::System::Threading::CreateMutexW(std::ptr::null(), 0, name.as_ptr())
    };
    let e = unsafe { GetLastError() };
    if e == ERROR_ALREADY_EXISTS || (mutex.is_null() && e == ERROR_ACCESS_DENIED) {
        show_existing();
        return Ok(());
    }
    let _keep = mutex;

    let tray_start = std::env::args().any(|a| a == "--tray");
    let mut settings = Settings::load();
    // Leftovers of a session that crashed or was killed (on_exit never ran).
    if settings.wipe_on_exit {
        notsobadusb::win::wipe_user_data();
    }
    // Testing/inspection only: start without installing the keyboard hook.
    if std::env::args().any(|a| a == "--disarmed") {
        settings.start_armed = false;
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("notsobadUSB")
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([1024.0, 680.0])
            .with_decorations(false)
            .with_resizable(true)
            .with_visible(!tray_start)
            .with_icon(gfx::app_icon(48)),
        vsync: true,
        ..Default::default()
    };
    eframe::run_native(
        "notsobadUSB",
        options,
        Box::new(move |cc| {
            let ctx = cc.egui_ctx.clone();
            let (engine, rx) = Engine::start(Box::new(move || ctx.request_repaint()));
            Ok(Box::new(App::new(cc, engine, rx, settings)))
        }),
    )
}
