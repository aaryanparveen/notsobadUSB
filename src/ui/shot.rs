//! Dev-only window modes, for the README screenshots and for checking the design:
//!
//! `notsobadusb --shot <out.png> [--demo]
//!  [--view main|held|gate|capture|settings|settle|rail-held|packets]
//!  [--tab overview|descriptors|interfaces|driver|storage|properties|dump] [--size 1280x800]
//!  [--fold] [--find <text>]`
//!
//! renders a few frames, captures one with `ViewportCommand::Screenshot`, writes a PNG and
//! exits. `--demo` fills the window with made-up sample data (without `--shot` it stays open).
//! Neither mode starts the shield: no keyboard hook, no device watcher, no journal, no tray
//! icon, no gate commands, no settings written, no single-instance check, no elevation.

use std::path::PathBuf;

use eframe::egui::{self, Context, ViewportCommand, vec2};

use super::Tab;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum View {
    Main,
    Held,
    Gate,
    Settings,
    /// A new device settling (the rail's countdown).
    Settle,
    /// A keyboard held, without the takeover on top (the rail's code view).
    RailHeld,
    /// The packet view with a demo capture of a Flipper-like device.
    Packets,
    /// A Flipper-like keyboard held by the quarantine gate, with its live capture open.
    Capture,
    /// A flash drive held by the gate, its files read through the capture driver.
    Stick,
    /// The same, with the Format confirmation open.
    Format,
    /// The same, with one file open in the Files tab.
    File,
}

pub struct Dev {
    pub out: Option<PathBuf>,
    pub demo: bool,
    pub view: View,
    pub tab: Tab,
    pub size: (u32, u32),
    /// Start with the dock folded (`--fold`).
    pub fold: bool,
    /// Pre-filled Dump search (`--find <text>`).
    pub find: String,
    frames: u32,
    stable: u32,
    asked: bool,
    started: std::time::Instant,
}

/// `Some` when the command line asks for a dev mode (`--shot` or `--demo`).
pub fn parse(args: &[String]) -> Option<Result<Dev, String>> {
    if !args.iter().any(|a| a == "--shot" || a == "--demo") {
        return None;
    }
    let mut d = Dev {
        out: None,
        demo: false,
        view: View::Main,
        tab: Tab::Overview,
        size: (1280, 800),
        fold: false,
        find: String::new(),
        frames: 0,
        stable: 0,
        asked: false,
        started: std::time::Instant::now(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--shot" => {
                d.out = Some(PathBuf::from(match val() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                }))
            }
            "--demo" => d.demo = true,
            "--fold" => d.fold = true,
            "--view" | "--tab" | "--size" | "--find" => {
                let v = match val() {
                    Ok(v) => v.to_ascii_lowercase(),
                    Err(e) => return Some(Err(e)),
                };
                if a == "--find" {
                    d.find = v;
                    continue;
                }
                let ok = match a.as_str() {
                    "--view" => match v.as_str() {
                        "main" => Some(d.view = View::Main),
                        "held" => Some(d.view = View::Held),
                        "gate" => Some(d.view = View::Gate),
                        "settings" => Some(d.view = View::Settings),
                        "settle" => Some(d.view = View::Settle),
                        "rail-held" => Some(d.view = View::RailHeld),
                        "packets" => Some(d.view = View::Packets),
                        "capture" => Some(d.view = View::Capture),
                        "stick" => Some(d.view = View::Stick),
                        "format" => Some(d.view = View::Format),
                        "file" => Some(d.view = View::File),
                        _ => None,
                    },
                    "--tab" => match v.as_str() {
                        "overview" => Some(d.tab = Tab::Overview),
                        "descriptors" => Some(d.tab = Tab::Descriptors),
                        "interfaces" => Some(d.tab = Tab::Interfaces),
                        "driver" => Some(d.tab = Tab::Driver),
                        "storage" => Some(d.tab = Tab::Storage),
                        "files" => Some(d.tab = Tab::Files),
                        "properties" => Some(d.tab = Tab::Properties),
                        "dump" => Some(d.tab = Tab::Dump),
                        _ => None,
                    },
                    _ => v
                        .split_once('x')
                        .and_then(|(w, h)| Some((w.parse::<u32>().ok()?, h.parse::<u32>().ok()?)))
                        .filter(|&(w, h)| (320..=7680).contains(&w) && (240..=4320).contains(&h))
                        .map(|s| d.size = s),
                };
                if ok.is_none() {
                    return Some(Err(format!("bad value for {a}: {v}")));
                }
            }
            _ => {}
        }
    }
    Some(Ok(d))
}

/// Runs the dev window. Messages go to the console that started us, if any.
pub fn run(d: Result<Dev, String>) -> eframe::Result {
    unsafe {
        windows_sys::Win32::System::Console::AttachConsole(
            windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS,
        )
    };
    let d = match d {
        Ok(d) => d,
        Err(e) => {
            eprintln!("notsobadusb: {e}");
            std::process::exit(2);
        }
    };
    let (w, h) = (d.size.0 as f32, d.size.1 as f32);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(if d.out.is_some() {
                "notsobadUSB (screenshot)"
            } else {
                "notsobadUSB (demo)"
            })
            .with_inner_size([w, h])
            .with_decorations(false)
            .with_resizable(d.out.is_none())
            .with_icon(super::gfx::app_icon(48)),
        vsync: true,
        persist_window: false,
        ..Default::default()
    };
    eframe::run_native(
        "notsobadUSB-dev",
        options,
        Box::new(move |cc| Ok(Box::new(super::App::dev(cc, d)))),
    )
}

impl Dev {
    /// Called at the end of every frame: drives the capture in `--shot` mode.
    pub fn step(&mut self, ctx: &Context, busy: bool) {
        let image = ctx.input(|i| {
            i.raw.events.iter().find_map(|e| match e {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });
        let Some(out) = self.out.clone() else { return };
        if let Some(img) = image {
            let [iw, ih] = img.size;
            let rgba: Vec<u8> = img
                .pixels
                .iter()
                .flat_map(|c| [c.r(), c.g(), c.b(), 255])
                .collect();
            let png = super::png::encode(iw as u32, ih as u32, &rgba);
            if let Some(dir) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
                let _ = std::fs::create_dir_all(dir);
            }
            match std::fs::write(&out, &png) {
                Ok(()) => {
                    println!(
                        "wrote {} ({iw}x{ih}, {} KB)",
                        out.display(),
                        png.len() / 1024
                    );
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("notsobadusb: cannot write {}: {e}", out.display());
                    std::process::exit(1);
                }
            }
        }
        self.frames += 1;
        // One pixel per point whatever the display scaling, so the PNG is exactly `size`.
        if let Some(native) = ctx.native_pixels_per_point() {
            if (ctx.zoom_factor() - 1.0 / native).abs() > 1e-4 {
                ctx.set_zoom_factor(1.0 / native);
            }
        }
        let want = vec2(self.size.0 as f32, self.size.1 as f32);
        let one_px = (ctx.pixels_per_point() - 1.0).abs() < 1e-3;
        let sized = (ctx.screen_rect().size() - want).length() < 0.5;
        if one_px && !sized && self.frames % 8 == 1 {
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(want));
        }
        self.stable = if one_px && sized && !busy {
            self.stable + 1
        } else {
            0
        };
        if !self.asked && (self.stable >= 6 || self.started.elapsed().as_secs() >= 20) {
            self.asked = true;
            ctx.send_viewport_cmd(ViewportCommand::Screenshot(egui::UserData::default()));
        }
        ctx.request_repaint();
    }
}
