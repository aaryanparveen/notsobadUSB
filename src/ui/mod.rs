//! The notsobadUSB window: THRESHOLD design (docs/design), custom-painted on egui.

pub mod dock;
pub mod gfx;
pub mod inspector;
pub mod pixdata;
pub mod rail;
pub mod settings_view;
pub mod state;
pub mod theme;
pub mod widgets;

use std::sync::mpsc::Receiver;

use eframe::egui::{self, Align2, Color32, Context, Rect, ResizeDirection, Sense, ViewportCommand, pos2, vec2};

use crate::engine::{BlockReason, Engine, Event, Stamped};
use crate::settings::Settings;
use crate::tray::{self, TrayState};
use gfx::{Gfx, Pattern, Pt};
use state::Model;
use theme::*;
use widgets::Cx;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Descriptors,
    Interfaces,
    Driver,
    Storage,
    Properties,
}

pub struct App {
    pub engine: Engine,
    rx: Receiver<Stamped>,
    pub model: Model,
    pub gfx: Gfx,
    pub settings: Settings,
    pub tab: Tab,
    pub new_only: bool,
    pub show_settings: bool,
    quitting: bool,
    was_takeover: bool,
    last_alarm: u64,
    pub prop_filter: String,
}

pub const TITLE_H: f32 = 40.0;
pub const RAIL_W: f32 = 320.0;
pub const DOCK_H: f32 = 192.0;

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, engine: Engine, rx: Receiver<Stamped>, settings: Settings) -> App {
        install_fonts(&cc.egui_ctx);
        install_style(&cc.egui_ctx);
        {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            if let Ok(h) = cc.window_handle() {
                if let RawWindowHandle::Win32(w) = h.as_raw() {
                    tray::set_main_window(w.hwnd.get() as *mut core::ffi::c_void);
                }
            }
        }
        settings.apply(&engine);
        if settings.start_armed {
            engine.arm();
        }
        let model = Model::new(cc.egui_ctx.clone());
        App {
            engine,
            rx,
            model,
            gfx: Gfx::default(),
            settings,
            tab: Tab::Overview,
            new_only: false,
            show_settings: false,
            quitting: false,
            was_takeover: false,
            last_alarm: 0,
            prop_filter: String::new(),
        }
    }

    pub fn save_settings(&mut self) {
        self.settings.apply(&self.engine);
        let mut persisted = self.settings.clone();
        if std::env::args().any(|a| a == "--disarmed") {
            persisted.start_armed = Settings::load().start_armed;
        }
        let _ = persisted.save();
        crate::autostart::set(self.settings.start_with_windows);
    }

    /// Runs a gate command in the elevated helper (UAC prompt) on a background thread; the
    /// result comes back as an event. Nothing here loosens anything by itself.
    pub fn gate_run(&mut self, action: &str, args: String) {
        if self.model.gate_busy {
            return;
        }
        self.model.gate_busy = true;
        let engine = self.engine.clone();
        let action = action.to_string();
        std::thread::spawn(move || {
            use crate::gate::elevate::*;
            let (ok, message) = match elevation_for(&action, &args).and_then(|(exe, args)| run_elevated(&exe, &args)) {
                Ok(EXIT_OK) => (true, match action.as_str() {
                    "enable" => "on · Windows enforcement verified by self-test".to_string(),
                    "disable" => "off · previous policy restored · helper removed".to_string(),
                    _ => "approved".to_string(),
                }),
                Ok(EXIT_DECLINED) => (false, "declined in the confirmation dialog".to_string()),
                Ok(EXIT_REVERTED) => (false, "reverted: not confirmed within 30 s".to_string()),
                Ok(c) => (false, format!("failed (code {c}); the helper showed the reason")),
                Err(e) => (false, e),
            };
            engine.send(Event::GateResult { action, ok, message });
        });
    }

    pub fn gate_approve(&mut self, id: &str, mode: crate::gate::Mode, always: bool, fingerprint: &str) {
        if !crate::gate::safe_instance_id(id) || fingerprint.len() != 16 {
            self.engine.send(Event::GateResult { action: "approve".into(), ok: false, message: "this device's ID has characters the gate refuses to pass on".into() });
            return;
        }
        let args = format!("--gate approve \"{id}\" {} {} {fingerprint}", mode.arg(), if always { "always" } else { "once" });
        if !self.model.gate_busy {
            self.model.gate_inflight = Some(id.to_string());
            self.model.gate_outcome = None;
        }
        self.gate_run("approve", args);
    }

    /// Current shield tone for the hero, tray and title bar.
    pub fn tone(&self) -> Tone {
        let s = &self.engine.shared;
        if !self.engine.is_armed() {
            Tone::Off
        } else if s.keyboard_held() || (s.blocking() && s.current_reason().is_threat()) {
            Tone::Locked
        } else if s.blocking() {
            Tone::Hold
        } else {
            Tone::Armed
        }
    }

    fn drain(&mut self, ctx: &Context) {
        while let Ok(s) = self.rx.try_recv() {
            match &s.ev {
                Event::Tray(cmd) => self.tray_cmd(ctx, *cmd),
                Event::ShowWindow => tray::show_main(),
                Event::KeyboardsTrusted(ids) => {
                    for id in ids {
                        self.settings.trusted.insert(id.to_uppercase());
                    }
                    let _ = self.settings.save();
                }
                _ => {}
            }
            self.model.apply(s);
        }
    }

    fn tray_cmd(&mut self, ctx: &Context, cmd: u32) {
        match cmd {
            tray::CMD_OPEN => {
                ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(ViewportCommand::Focus);
            }
            tray::CMD_TOGGLE_ARM => {
                if self.engine.is_armed() {
                    self.engine.disarm(); // refused while a keyboard is held
                } else {
                    self.engine.arm();
                }
            }
            tray::CMD_SELFTEST => self.engine.self_test(),
            tray::CMD_LOCK => self.engine.lock_now(60_000),
            tray::CMD_QUIT => {
                // Quitting would drop the hook: not while a keyboard is held.
                if self.engine.release_locked() {
                    tray::show_main();
                } else {
                    self.quitting = true;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
            _ => {}
        }
    }

    fn alarm(&mut self) {
        if !self.settings.sounds || self.model.muted {
            return;
        }
        let now = crate::win::tick_ms();
        if now.saturating_sub(self.last_alarm) > 2500 {
            self.last_alarm = now;
            unsafe { windows_sys::Win32::System::Diagnostics::Debug::MessageBeep(0x10) };
        }
    }

    fn title_bar(&mut self, ctx: &Context, ui: &mut egui::Ui, rect: Rect) {
        let p = ui.painter().clone();
        let tone = self.tone();
        if tone == Tone::Locked {
            p.rect_filled(rect, 0.0, VERM_FIELD);
        }
        // Drag + double-click maximize on the empty area.
        let drag = ui.interact(Rect::from_min_max(rect.min, pos2(rect.max.x - 230.0, rect.max.y - 2.0)), ui.id().with("tb"), Sense::click_and_drag());
        if drag.drag_started() {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
        if drag.double_clicked() {
            let m = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!m));
        }
        let fk = match tone {
            Tone::Locked => 4,
            Tone::Hold | Tone::Held => 2,
            _ => 1,
        };
        let cx = Cx { ctx, gfx: &mut self.gfx };
        cx.gfx.icon(ctx, &p, rect.min + vec2(14.0, 14.0), "shield", 1.0, tone.ink(), fk);
        let wm = cx.gfx.ptext(ctx, &p, rect.min + vec2(36.0, 13.0), "NOTSOBADUSB", 2.0, T1, Pt { dk: 8, ..Default::default() });
        let sub_x = wm.max.x + 16.0;
        // Subtitle
        let sub = self.subtitle();
        let mut j = egui::text::LayoutJob::default();
        for (i, (s, c)) in sub.iter().enumerate() {
            if i > 0 {
                j.append(" · ", 0.0, egui::TextFormat { font_id: ui_f(12.0), color: T3, ..Default::default() });
            }
            j.append(s, 0.0, egui::TextFormat { font_id: ui_f(12.0), color: *c, ..Default::default() });
        }
        widgets::job_at(ctx, &p, pos2(sub_x, rect.min.y + 12.0), j, rect.max.x - sub_x - 240.0);
        // Caption buttons: log folder, settings, min, max, close.
        let x = rect.max.x;
        let btns: [(&str, f32, u8); 5] = [("folder", x - 218.0, 0), ("sliders", x - 178.0, 1), ("min", x - 138.0, 2), ("max", x - 92.0, 3), ("close", x - 46.0, 4)];
        for (icon, bx, i) in btns {
            let w = if i < 2 { 40.0 } else { 46.0 };
            let r = Rect::from_min_size(pos2(bx, rect.min.y), vec2(w, 38.0));
            let resp = ui.interact(r, ui.id().with(("cap", i)), Sense::click());
            if resp.hovered() {
                p.rect_filled(r, 0.0, if i == 4 { VERM } else { RAISED });
            }
            let on = i == 1 && self.show_settings;
            let c = if resp.hovered() && i == 4 { ON_INK } else if resp.hovered() || on { T1 } else { T2 };
            self.gfx.icon(ctx, &p, pos2(r.center().x - 6.0, r.center().y - 6.0), icon, 1.0, c, 2);
            if resp.clicked() {
                match i {
                    0 => open_folder(&crate::win::data_dir().join("logs")),
                    1 => self.show_settings = !self.show_settings,
                    2 => ctx.send_viewport_cmd(ViewportCommand::Minimized(true)),
                    3 => {
                        let m = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                        ctx.send_viewport_cmd(ViewportCommand::Maximized(!m));
                    }
                    _ => ctx.send_viewport_cmd(ViewportCommand::Close),
                }
            }
        }
        // 2-px dithered state rule under the bar.
        let k = if tone == Tone::Locked { 4 } else { 2 };
        self.gfx.field(ctx, &p, Rect::from_min_size(pos2(rect.min.x, rect.max.y - 2.0), vec2(rect.width(), 2.0)), Pattern::Bayer { m: 2, k }, tone.ink(), None, 1.0);
    }

    fn subtitle(&self) -> Vec<(String, Color32)> {
        let s = &self.engine.shared;
        let mut v = Vec::new();
        match self.tone() {
            Tone::Off => v.push(("Shield off".into(), T2)),
            Tone::Locked if s.keyboard_held() => v.push(("Keyboard locked · unknown keyboard".into(), VERM)),
            Tone::Locked => v.push(("Keyboard locked".into(), VERM)),
            Tone::Hold | Tone::Held => v.push((format!("Holding input · {} s", s.remaining_ms().div_ceil(1000)), AMBER)),
            Tone::Armed => v.push(("Armed".into(), T2)),
        }
        let layers = self.engine.is_armed() as usize + crate::hardening::Toggle::ALL.iter().all(|t| t.is_on()) as usize;
        v.push((format!("{layers} layer{}", if layers == 1 { "" } else { "s" }), T2));
        if let Some(a) = &self.model.armed_clock {
            v.push((format!("since {a}"), T3));
        }
        if self.engine.is_armed() {
            v.push((format!("{} baseline devices", self.model.baseline), T3));
        }
        v
    }

    fn resize_edges(&self, ctx: &Context, ui: &egui::Ui, full: Rect) {
        if ctx.input(|i| i.viewport().maximized.unwrap_or(false)) {
            return;
        }
        let t = 5.0;
        let edges = [
            (Rect::from_min_max(full.min, pos2(full.max.x, full.min.y + t)), ResizeDirection::North, egui::CursorIcon::ResizeVertical),
            (Rect::from_min_max(pos2(full.min.x, full.max.y - t), full.max), ResizeDirection::South, egui::CursorIcon::ResizeVertical),
            (Rect::from_min_max(full.min, pos2(full.min.x + t, full.max.y)), ResizeDirection::West, egui::CursorIcon::ResizeHorizontal),
            (Rect::from_min_max(pos2(full.max.x - t, full.min.y), full.max), ResizeDirection::East, egui::CursorIcon::ResizeHorizontal),
            (Rect::from_min_max(pos2(full.max.x - 12.0, full.max.y - 12.0), full.max), ResizeDirection::SouthEast, egui::CursorIcon::ResizeNwSe),
        ];
        for (i, (r, dir, cur)) in edges.into_iter().enumerate() {
            let resp = ui.interact(r, ui.id().with(("edge", i)), Sense::drag());
            if resp.hovered() {
                ctx.set_cursor_icon(cur);
            }
            if resp.drag_started() {
                ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
            }
        }
    }
}

pub fn ui_f(size: f32) -> egui::FontId {
    theme::uif(size)
}

pub fn open_folder(path: &std::path::Path) {
    let _ = std::fs::create_dir_all(path);
    let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
}

impl eframe::App for App {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        let c = GROUND;
        [c.r() as f32 / 255.0, c.g() as f32 / 255.0, c.b() as f32 / 255.0, 1.0]
    }

    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.gfx.begin(ctx);
        self.drain(ctx);
        self.model.pump();

        // Tray icon follows the shield state.
        let tone = self.tone();
        tray::set_state(match tone {
            Tone::Off => TrayState::Off,
            Tone::Armed => TrayState::Armed,
            Tone::Hold | Tone::Held => TrayState::Settling,
            Tone::Locked => TrayState::Danger,
        });

        // Threat takeover: bring the window up and keep it on top while the threat lasts.
        let takeover = self.model.takeover && self.engine.shared.blocking();
        if takeover && !self.was_takeover && self.settings.alert_window {
            tray::show_main();
            ctx.send_viewport_cmd(ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(egui::WindowLevel::AlwaysOnTop));
            ctx.send_viewport_cmd(ViewportCommand::Focus);
            self.model.muted = false;
        }
        if !takeover && self.was_takeover {
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(egui::WindowLevel::Normal));
        }
        self.was_takeover = takeover;
        if takeover {
            self.alarm();
        }

        // A device the quarantine gate is holding: bring the window forward once and show
        // its card. The held device has no driver, so it cannot type into the window.
        if self.model.gate.enabled {
            let waiting = self.model.devices.iter().find(|d| {
                d.present && !self.model.gate_announced.contains(&d.id) && d.report.as_ref().map(|r| r.driverless).unwrap_or(false)
            });
            if let Some(id) = waiting.map(|d| d.id.clone()) {
                self.model.gate_announced.insert(id.clone());
                self.model.selected = Some(id);
                tray::show_main();
                ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(ViewportCommand::Focus);
            }
        }

        // Close → tray (unless quitting from the tray menu). Never close during a hold.
        if ctx.input(|i| i.viewport().close_requested()) {
            if self.engine.release_locked() {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                self.quitting = false;
            } else if self.settings.close_to_tray && !self.quitting {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            }
        }

        egui::CentralPanel::default().frame(egui::Frame::NONE.fill(GROUND)).show(ctx, |ui| {
            let full = ui.max_rect();
            let title = Rect::from_min_size(full.min, vec2(full.width(), TITLE_H));
            let rail_r = Rect::from_min_max(pos2(full.min.x, full.min.y + TITLE_H), pos2(full.min.x + RAIL_W, full.max.y));
            let dock_r = Rect::from_min_max(pos2(full.min.x + RAIL_W, full.max.y - DOCK_H), full.max);
            let insp_r = Rect::from_min_max(pos2(full.min.x + RAIL_W, full.min.y + TITLE_H), pos2(full.max.x, full.max.y - DOCK_H));

            self.title_bar(ctx, ui, title);
            rail::show(self, ctx, ui, rail_r);
            ui.painter().vline(rail_r.max.x - 0.5, rail_r.y_range(), egui::Stroke::new(1.0, RULE));
            inspector::show(self, ctx, ui, insp_r);
            dock::show(self, ctx, ui, dock_r);
            dock::toast(self, ctx, ui, insp_r);
            if self.show_settings {
                settings_view::show(self, ctx, ui, Rect::from_min_max(pos2(full.max.x - 440.0, full.min.y + TITLE_H), full.max));
            }
            if takeover {
                dock::takeover(self, ctx, ui, Rect::from_min_max(pos2(full.min.x, full.min.y + TITLE_H), full.max));
            }
            self.resize_edges(ctx, ui, full);
        });

        // Repaint only while something moves: countdowns, inspection, toasts. Idle = 0 % CPU.
        if self.engine.shared.blocking() {
            ctx.request_repaint_after(std::time::Duration::from_millis(125));
        } else if self.model.needs_pump() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        } else if let Some(t) = &self.model.toast {
            let left = 9_000u64.saturating_sub(crate::win::tick_ms().saturating_sub(t.at));
            if left == 0 {
                self.model.toast = None;
            }
            ctx.request_repaint_after(std::time::Duration::from_millis(left.max(16)));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.engine.shutdown();
        self.save_settings();
        if self.settings.wipe_on_exit {
            // Let the journal thread see Quit and stop writing first.
            std::thread::sleep(std::time::Duration::from_millis(150));
            crate::win::wipe_user_data();
        }
    }
}

/// A typing rule in plain words.
pub fn rule_words(r: crate::engine::TimingRule) -> &'static str {
    use crate::engine::TimingRule::*;
    match r {
        Burst => "keys less than 20 ms apart",
        Robotic => "perfectly even rhythm",
        Dwell => "keys held for under 15 ms",
        Chord => "a shortcut pressed in one instant",
    }
}

/// Paints a block reason in words.
pub fn reason_words(r: BlockReason) -> &'static str {
    match r {
        BlockReason::NewDevice => "A new USB device is settling",
        BlockReason::KeyboardArrival => "A keyboard just connected",
        BlockReason::NewKeyboard => "An unknown keyboard is plugged in",
        BlockReason::TypingBurst => "Something typed faster than a human",
        BlockReason::Manual => "You locked the keyboard",
    }
}

pub fn fmt_mmss(ms: u64) -> String {
    let s = ms.div_ceil(1000);
    format!("{}:{:02}", s / 60, s % 60)
}

pub fn center_text(p: &egui::Painter, r: Rect, s: &str, font: egui::FontId, c: Color32) {
    p.text(r.center(), Align2::CENTER_CENTER, s, font, c);
}
