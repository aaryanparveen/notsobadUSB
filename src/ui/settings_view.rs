//! Settings drawer: shield tunables, app behaviour, trusted devices, hardening.

use eframe::egui::{self, Align2, Context, Rect, Sense, Stroke, StrokeKind, Ui, pos2, vec2};

use super::App;
use super::gfx::{Pattern, Pt};
use super::theme::*;
use super::widgets::{self, Btn, Cx};
use crate::hardening::Toggle;

fn ui_f(s: f32) -> egui::FontId {
    uif(s)
}

pub fn show(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().with_clip_rect(r);
    // Shadow + panel
    app.gfx.field(
        ctx,
        ui.painter(),
        Rect::from_min_max(pos2(r.min.x - 8.0, r.min.y), pos2(r.min.x, r.max.y)),
        Pattern::Bayer { m: 4, k: 6 },
        egui::Color32::BLACK,
        None,
        1.0,
    );
    let _ = ui.interact(r, ui.id().with("settings-bg"), Sense::click_and_drag());
    p.rect_filled(r, 0.0, PANEL);
    p.vline(r.min.x + 0.5, r.y_range(), Stroke::new(1.0, RULE_STRONG));
    app.gfx.ptext(
        ctx,
        &p,
        r.min + vec2(24.0, 20.0),
        "SETTINGS",
        2.0,
        T2,
        Pt::default(),
    );
    let close = Rect::from_min_size(pos2(r.max.x - 44.0, r.min.y + 10.0), vec2(32.0, 32.0));
    let cr = widgets::hit(ui, close, "settings-close");
    app.gfx.icon(
        ctx,
        &p,
        close.min + vec2(10.0, 10.0),
        "close",
        1.0,
        if cr.hovered() { T1 } else { T2 },
        2,
    );
    if cr.clicked() {
        app.show_settings = false;
    }

    let body = Rect::from_min_max(pos2(r.min.x + 1.0, r.min.y + 52.0), r.max);
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(body)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    let mut changed = false;
    // Dev modes (--demo / --shot) never touch the registry.
    let live = app.engine.is_some();
    egui::ScrollArea::vertical()
        .id_salt("settings")
        .auto_shrink([false, false])
        .show(&mut child, |ui| {
            let (area, _) = ui.allocate_exact_size(vec2(body.width(), 960.0), Sense::hover());
            let p = ui.painter().clone();
            let x = area.min.x + 24.0;
            let w = area.width() - 48.0;
            let mut y = area.min.y + 4.0;
            let mut cx = Cx {
                ctx,
                gfx: &mut app.gfx,
            };
            let s = &mut app.settings;

            let head = |cx: &mut Cx, y: &mut f32, t: &str| {
                *y += widgets::section(cx, &p, pos2(x, *y), w, t, None) + 4.0;
            };
            head(&mut cx, &mut y, "KEYBOARD SHIELD");
            changed |= stepper(
                &mut cx,
                ui,
                &p,
                x,
                &mut y,
                w,
                "Hold after a new device",
                "longest; ends after 3 s if it is no keyboard",
                &mut s.settle_s,
                3,
                120,
                1,
                "s",
            );
            changed |= stepper(
                &mut cx,
                ui,
                &p,
                x,
                &mut y,
                w,
                "Unknown-keyboard cap",
                "then Windows locks; never auto-released",
                &mut s.lock_s,
                30,
                900,
                30,
                "s",
            );
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Hold on every keyboard arrival",
                "instance IDs can be cloned",
                &mut s.block_known_keyboards,
                "s1",
            );
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Typing-speed guard",
                "R1 burst · R2 robotic · R3 dwell",
                &mut s.typing_guard,
                "s2",
            );
            changed |= stepper(
                &mut cx,
                ui,
                &p,
                x,
                &mut y,
                w,
                "R1 gaps in a row",
                "consecutive key-down gaps",
                &mut s.burst_keys,
                3,
                30,
                1,
                "",
            );
            changed |= stepper(
                &mut cx,
                ui,
                &p,
                x,
                &mut y,
                w,
                "R1 max gap",
                "a person rarely types 3 keys under 20 ms apart",
                &mut s.burst_avg_ms,
                5,
                60,
                1,
                "ms",
            );
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Lock Windows when a rule fires",
                "recommended",
                &mut s.lock_on_burst,
                "s3",
            );
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Write captured key codes to the log",
                "off: captures can contain your own typing",
                &mut s.journal_keys,
                "s4",
            );
            changed |= stepper(
                &mut cx,
                ui,
                &p,
                x,
                &mut y,
                w,
                "Self-test interval",
                "only while you are active",
                &mut s.selftest_every_s,
                30,
                3600,
                30,
                "s",
            );
            y += 16.0;
            head(&mut cx, &mut y, "APP");
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Arm the shield at start",
                "",
                &mut s.start_armed,
                "a1",
            );
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Start with Windows",
                "per-user Run key, starts in the tray",
                &mut s.start_with_windows,
                "a2",
            );
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Close to the tray",
                "the shield keeps running",
                &mut s.close_to_tray,
                "a3",
            );
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Alarm sound",
                "while a keyboard is locked",
                &mut s.sounds,
                "a4",
            );
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Bring the window up on a threat",
                "topmost takeover",
                &mut s.alert_window,
                "a5",
            );
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Delete logs when the app closes",
                "logs and saved reports; settings stay",
                &mut s.wipe_on_exit,
                "a6",
            );
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Run as administrator",
                "one prompt at launch; no prompts for the gate; sees admin windows",
                &mut s.run_as_admin,
                "a7",
            );
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Capture quarantined devices",
                "starts by itself when the gate holds a keyboard or a stick",
                &mut s.auto_capture,
                "a8",
            );
            changed |= switch(
                ui,
                &p,
                x,
                &mut y,
                w,
                "Scan a held stick with Defender",
                "its files, copied out read-only, then deleted",
                &mut s.defender_scan,
                "a9",
            );
            y += 16.0;
            head(&mut cx, &mut y, "STORAGE HARDENING");
            for (i, t) in Toggle::ALL.iter().enumerate() {
                let mut on = t.is_on();
                if switch(
                    ui,
                    &p,
                    x,
                    &mut y,
                    w,
                    t.label(),
                    "Only for you. No admin needed.",
                    &mut on,
                    ("h", i),
                ) && live
                {
                    t.set(on);
                }
            }
            y += 16.0;
            head(&mut cx, &mut y, "TRUSTED DEVICES");
            if s.trusted.is_empty() {
                p.text(
                    pos2(x, y + 8.0),
                    Align2::LEFT_CENTER,
                    "None yet. Keyboards you allow with their code show up here.",
                    ui_f(12.0),
                    T3,
                );
                y += 24.0;
            }
            let mut remove = None;
            for (i, t) in s.trusted.iter().enumerate() {
                widgets::clip(ctx, &p, pos2(x, y + 4.0), t, monof(11.0), T1, w - 80.0);
                let br = Rect::from_min_size(pos2(x + w - 70.0, y), vec2(70.0, 24.0));
                if widgets::button(
                    &mut cx,
                    ui,
                    &p,
                    br,
                    "Forget",
                    None,
                    Btn::Ghost,
                    ("forget", i),
                )
                .clicked()
                {
                    remove = Some(t.clone());
                }
                y += 28.0;
            }
            if let Some(t) = remove {
                s.trusted.remove(&t);
                changed = true;
            }
            y += 16.0;
            head(&mut cx, &mut y, "FILES");
            let dir = crate::win::data_dir();
            p.text(
                pos2(x, y + 8.0),
                Align2::LEFT_CENTER,
                dir.display().to_string(),
                monof(11.0),
                T2,
            );
            y += 28.0;
            let br = Rect::from_min_size(
                pos2(x, y),
                vec2(widgets::button_w(ctx, "Open folder", true, true), 28.0),
            );
            if widgets::button(
                &mut cx,
                ui,
                &p,
                br,
                "Open folder",
                Some("folder"),
                Btn::Secondary,
                "openfolder",
            )
            .clicked()
            {
                super::open_folder(&dir);
            }
        });
    if changed {
        app.save_settings();
    }
}

#[allow(clippy::too_many_arguments)]
fn switch(
    ui: &Ui,
    p: &egui::Painter,
    x: f32,
    y: &mut f32,
    w: f32,
    label: &str,
    sub: &str,
    v: &mut bool,
    id: impl std::hash::Hash,
) -> bool {
    // One line per setting; the explanation is a tooltip.
    let row = Rect::from_min_size(pos2(x, *y), vec2(w, 32.0));
    p.text(
        pos2(x, *y + 16.0),
        Align2::LEFT_CENTER,
        label,
        uif(13.0),
        T1,
    );
    let tg = Rect::from_min_size(pos2(row.max.x - 36.0, *y + 7.0), vec2(36.0, 18.0));
    if !sub.is_empty() {
        ui.interact(
            Rect::from_min_max(row.min, pos2(tg.min.x - 8.0, row.max.y)),
            ui.id().with(("tip", label)),
            Sense::hover(),
        )
        .on_hover_text(sub);
    }
    let r = widgets::toggle(ui, p, tg, *v, true, MINT, id);
    *y += 36.0;
    if r.clicked() {
        *v = !*v;
        true
    } else {
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn stepper(
    cx: &mut Cx,
    ui: &Ui,
    p: &egui::Painter,
    x: f32,
    y: &mut f32,
    w: f32,
    label: &str,
    sub: &str,
    v: &mut u32,
    lo: u32,
    hi: u32,
    step: u32,
    unit: &str,
) -> bool {
    p.text(
        pos2(x, *y + 16.0),
        Align2::LEFT_CENTER,
        label,
        uif(13.0),
        T1,
    );
    ui.interact(
        Rect::from_min_size(pos2(x, *y), vec2(w - 136.0, 32.0)),
        ui.id().with(("tip", label)),
        Sense::hover(),
    )
    .on_hover_text(sub);
    let box_r = Rect::from_min_size(pos2(x + w - 128.0, *y + 2.0), vec2(128.0, 28.0));
    p.rect_stroke(box_r, 0.0, Stroke::new(1.0, CONTROL), StrokeKind::Inside);
    let minus = Rect::from_min_size(box_r.min, vec2(28.0, 28.0));
    let plus = Rect::from_min_size(pos2(box_r.max.x - 28.0, box_r.min.y), vec2(28.0, 28.0));
    let m = widgets::hit(ui, minus, (label, "-"));
    let pl = widgets::hit(ui, plus, (label, "+"));
    for (rr, resp, s) in [(minus, &m, "-"), (plus, &pl, "+")] {
        if resp.hovered() {
            p.rect_filled(rr.shrink(1.0), 0.0, RAISED);
        }
        cx.gfx.ptext(
            cx.ctx,
            p,
            rr.center() - vec2(2.5, 3.5),
            s,
            1.0,
            T1,
            Pt::default(),
        );
    }
    p.text(
        box_r.center(),
        Align2::CENTER_CENTER,
        format!("{v}{}{unit}", if unit.is_empty() { "" } else { " " }),
        monof(12.0),
        T1,
    );
    *y += 36.0;
    let old = *v;
    if m.clicked() {
        *v = v.saturating_sub(step).max(lo);
    }
    if pl.clicked() {
        *v = (*v + step).min(hi);
    }
    *v != old
}
