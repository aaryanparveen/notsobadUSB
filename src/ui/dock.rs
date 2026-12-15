//! Dock (timeline + keystroke capture), toast, and the LOCKED takeover.

use std::sync::atomic::Ordering::Relaxed;

use eframe::egui::{self, Align2, Color32, Context, Painter, Rect, Sense, Stroke, StrokeKind, Ui, pos2, vec2};

use super::gfx::{Pattern, Pt};
use super::state::{Hold, RowIcon};
use super::theme::*;
use super::widgets::{self, Badge, Btn, Cx};
use super::{App, fmt_mmss};
use crate::engine::BlockReason;
use crate::engine::keymap::Token;

const KS_W: f32 = 384.0;

pub fn show(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().with_clip_rect(r);
    p.rect_filled(r, 0.0, PANEL);
    widgets::hsep(&p, r.min.x, r.max.x, r.min.y);
    let tl = Rect::from_min_max(r.min, pos2(r.max.x - KS_W, r.max.y));
    let ks = Rect::from_min_max(pos2(r.max.x - KS_W, r.min.y), r.max);
    widgets::vsep(&p, ks.min.x - 1.0, r.min.y, r.max.y);
    timeline(app, ctx, ui, tl);
    capture(app, ctx, ui, ks);
}

fn row_icon(i: RowIcon) -> &'static str {
    match i {
        RowIcon::Check => "check",
        RowIcon::Info => "info",
        RowIcon::Warn => "warn",
        RowIcon::Danger => "danger",
        RowIcon::Lock => "lock",
        RowIcon::ArrowIn => "arrowin",
        RowIcon::ArrowOut => "arrowout",
        RowIcon::Volume => "volume",
        RowIcon::Keycap => "keycap",
        RowIcon::Shield => "shield",
    }
}

fn tone_color(t: u8) -> Color32 {
    match t {
        1 => AMBER,
        2 => VERM,
        3 => MINT,
        _ => T2,
    }
}

fn timeline(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().with_clip_rect(r);
    let h = app.gfx.ptext(ctx, &p, r.min + vec2(24.0, 13.0), "TIMELINE", 2.0, T2, Pt::default());
    p.text(pos2(h.max.x + 10.0, r.min.y + 20.0), Align2::LEFT_CENTER, format!("today · {} events", app.model.timeline.len()), monof(11.0), T3);
    let w = widgets::button_w(ctx, "Log folder", true, true);
    let br = Rect::from_min_size(pos2(r.max.x - 16.0 - w, r.min.y + 6.0), vec2(w, 28.0));
    let mut cx = Cx { ctx, gfx: &mut app.gfx };
    if widgets::button(&mut cx, ui, &p, br, "Log folder", Some("folder"), Btn::Ghost, "logf").clicked() {
        super::open_folder(&crate::win::data_dir().join("logs"));
    }
    let list = Rect::from_min_max(pos2(r.min.x, r.min.y + 40.0), r.max);
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(list).layout(egui::Layout::top_down(egui::Align::Min)));
    egui::ScrollArea::vertical().id_salt("timeline").auto_shrink([false, false]).show(&mut child, |ui| {
        let n = app.model.timeline.len();
        let (area, _) = ui.allocate_exact_size(vec2(list.width(), (n as f32 * 28.0).max(list.height())), Sense::hover());
        let p = ui.painter().clone();
        if n == 0 {
            p.text(area.min + vec2(24.0, 14.0), Align2::LEFT_CENTER, "Nothing yet. Events appear here as devices come and go.", ui_f(12.0), T3);
        }
        let clip = ui.clip_rect();
        for (i, row) in app.model.timeline.iter().enumerate() {
            let rr = Rect::from_min_size(pos2(area.min.x, area.min.y + i as f32 * 28.0), vec2(area.width(), 28.0));
            if !clip.intersects(rr) {
                continue;
            }
            let resp = ui.interact(rr, ui.id().with(("tl", i)), Sense::click());
            if resp.hovered() || i == 0 {
                p.rect_filled(rr, 0.0, RAISED);
            }
            p.text(rr.min + vec2(24.0, 14.0), Align2::LEFT_CENTER, &row.clock, monof(11.0), T3);
            app.gfx.icon(ctx, &p, rr.min + vec2(108.0, 8.0), row_icon(row.icon), 1.0, tone_color(row.tone), 2);
            widgets::clip(ctx, &p, rr.min + vec2(128.0, 6.0), &row.title, ui_f(12.0), T1, 176.0);
            widgets::clip(ctx, &p, rr.min + vec2(316.0, 6.0), &row.detail, monof(11.0), T2, rr.width() - 316.0 - 16.0);
            if resp.clicked() {
                widgets::copy(ctx, format!("{} {} · {}", row.stamp, row.title, row.detail));
            }
        }
    });
}

/// Renders decoded keystrokes into a strip: text in mono, keys as outlined caps.
fn tokens_strip(ctx: &Context, p: &Painter, r: Rect, toks: &[Token], font: f32, ink: Color32) {
    // Lay out right-aligned so the newest keys are always visible.
    let mut items: Vec<(bool, String)> = Vec::new();
    for t in toks {
        match t {
            Token::Text(s) => items.push((false, s.clone())),
            Token::Key(k) => items.push((true, k.clone())),
        }
    }
    let mut x = r.max.x - 12.0;
    let cy = r.center().y;
    for (is_key, s) in items.iter().rev() {
        if x < r.min.x {
            break;
        }
        if *is_key {
            let w = widgets::job_w(ctx, job(s, lbf(font * 0.55), T2, 0.06, None)) + 10.0;
            x -= w + 4.0;
            let kr = Rect::from_min_size(pos2(x, cy - 10.0), vec2(w, 20.0));
            p.rect_stroke(kr, 0.0, Stroke::new(1.0, CONTROL), StrokeKind::Inside);
            widgets::job_at(ctx, p, pos2(x + 5.0, cy - 7.0), job(s, lbf(font * 0.55), T2, 0.06, Some(14.0)), 200.0);
            x -= 2.0;
        } else {
            let g = ctx.fonts(|f| f.layout_no_wrap(s.clone(), monof(font), ink));
            x -= g.size().x;
            p.galley(pos2(x, cy - g.size().y / 2.0), g, ink);
        }
    }
}

/// Cadence ticks: one vertical tick per key-down over the hold's time axis.
fn cadence(p: &Painter, r: Rect, hold: &Hold, color: Color32) {
    let downs: Vec<u64> = hold.keys.iter().filter(|k| !k.up).map(|k| k.tick).collect();
    let (Some(&a), Some(&b)) = (downs.first(), downs.last()) else { return };
    let span = (b - a).max(1) as f32;
    for t in &downs {
        let x = r.min.x + (*t - a) as f32 / span * r.width();
        p.vline(x.round() + 0.5, r.y_range(), Stroke::new(1.0, color));
    }
}

fn capture(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().with_clip_rect(r);
    let live = app.model.hold.is_some();
    let hold = app.model.hold.as_ref().or(app.model.last_hold.as_ref());
    let title = if live { "THIS HOLD" } else { "LAST HOLD" };
    let ink = if live { AMBER } else { T2 };
    app.gfx.ptext(ctx, &p, r.min + vec2(20.0, 13.0), title, 2.0, ink, Pt::default());
    let Some(h) = hold else {
        p.text(r.min + vec2(20.0, 60.0), Align2::LEFT_TOP, "No hold yet. When a device arrives, keys typed\nduring the hold show up here, never delivered.", ui_f(12.0), T3);
        return;
    };
    let times = format!("{} → {}", &h.started_clock, h.ended_clock.as_deref().unwrap_or("now"));
    p.text(pos2(r.max.x - 16.0, r.min.y + 20.0), Align2::RIGHT_CENTER, times, monof(11.0), T3);
    let strip = Rect::from_min_size(r.min + vec2(20.0, 44.0), vec2(r.width() - 40.0, 44.0));
    p.rect_filled(strip, 0.0, GROUND);
    p.rect_stroke(strip, 0.0, Stroke::new(1.0, RULE), StrokeKind::Inside);
    let toks = h.tokens();
    if toks.is_empty() {
        p.text(strip.left_center() + vec2(10.0, 0.0), Align2::LEFT_CENTER, "nothing typed", ui_f(12.0), T3);
    } else {
        let sp = p.with_clip_rect(strip.shrink(1.0));
        tokens_strip(ctx, &sp, strip, &toks, 14.0, T1);
        // Fade mask on the left edge (D7).
        app.gfx.field(ctx, &sp, Rect::from_min_size(strip.min, vec2(40.0, strip.height())), Pattern::Bayer { m: 4, k: 10 }, GROUND, None, 1.0);
    }
    let ticks = Rect::from_min_size(pos2(strip.min.x, strip.max.y + 8.0), vec2(strip.width(), 12.0));
    let human = h.median_gap_ms().map(|m| m >= 60).unwrap_or(true);
    cadence(&p, ticks, h, if human { T3 } else { VERM });
    let mut j = egui::text::LayoutJob::default();
    let f = |c| egui::TextFormat { font_id: monof(11.0), color: c, ..Default::default() };
    j.append(&format!("{} keys · ", h.keydowns()), 0.0, f(T2));
    if h.keydowns() > 2 {
        j.append(if human { "human" } else { "machine" }, 0.0, f(if human { MINT } else { VERM }));
        if let Some(m) = h.median_gap_ms() {
            j.append(&format!(" · median {m} ms"), 0.0, f(T2));
        }
    } else {
        j.append("too few to judge", 0.0, f(T3));
    }
    widgets::job_at(ctx, &p, pos2(r.min.x + 20.0, ticks.max.y + 8.0), j, r.width() - 40.0);
    let b = Rect::from_min_size(pos2(r.min.x + 20.0, r.max.y - 40.0), vec2(widgets::button_w(ctx, "Copy keys", true, true), 28.0));
    let mut cx = Cx { ctx, gfx: &mut app.gfx };
    if widgets::button(&mut cx, ui, &p, b, "Copy keys", Some("copy"), Btn::Ghost, "copykeys").clicked() {
        widgets::copy(ctx, crate::engine::keymap::to_plain(&toks));
    }
    p.text(pos2(b.max.x + 10.0, b.center().y), Align2::LEFT_CENTER, "kept in memory only, never logged", ui_f(11.0), T3);
}

pub fn toast(app: &mut App, ctx: &Context, ui: &mut Ui, insp: Rect) {
    let Some(t) = app.model.toast.as_ref() else { return };
    let r = Rect::from_min_size(pos2(insp.max.x - 24.0 - 360.0, insp.max.y - 16.0 - 132.0), vec2(360.0, 132.0));
    let p = ui.painter().clone();
    // Dither shadow (D9).
    app.gfx.field(ctx, &p, r.translate(vec2(0.0, 4.0)).expand(2.0), Pattern::Bayer { m: 4, k: 6 }, Color32::BLACK, None, 1.0);
    p.rect_filled(r, 0.0, PANEL);
    p.rect_stroke(r, 0.0, Stroke::new(1.0, RULE_STRONG), StrokeKind::Inside);
    // Auto-dismiss band (D4b).
    let el = crate::win::tick_ms().saturating_sub(t.at) as f32 / 9000.0;
    let k = (16.0 * (1.0 - el)).clamp(0.0, 16.0) as u8;
    app.gfx.field(ctx, &p, Rect::from_min_size(r.min, vec2(r.width(), 2.0)), Pattern::Bayer { m: 4, k }, tone_color(t.tone), None, 1.0);
    let (icon, c) = if t.tone == 2 { ("danger", VERM) } else { ("check", MINT) };
    app.gfx.icon(ctx, &p, r.min + vec2(16.0, 18.0), icon, 1.0, c, 2);
    p.text(r.min + vec2(36.0, 24.0), Align2::LEFT_CENTER, &t.title, ui_strong(14.0), T1);
    let mut j = job(&t.body, ui_f(12.0), T2, 0.0, Some(18.0));
    j.wrap.max_width = 308.0;
    let g = ctx.fonts(|f| f.layout_job(j));
    p.galley(r.min + vec2(36.0, 38.0), g, T2);
    let mut cx = Cx { ctx, gfx: &mut app.gfx };
    let d = Rect::from_min_size(r.min + vec2(r.width() - 90.0, r.height() - 38.0), vec2(74.0, 28.0));
    if widgets::button(&mut cx, ui, &p, d, "Dismiss", None, Btn::Ghost, "tdismiss").clicked() {
        app.model.toast = None;
    }
}

// ------------------------------------------------------------------ takeover

pub fn takeover(app: &mut App, ctx: &Context, ui: &mut Ui, area: Rect) {
    let p = ui.painter().clone();
    // Block clicks to everything below.
    let _ = ui.interact(area, ui.id().with("takeover-block"), Sense::click_and_drag());
    // D6 scrim.
    app.gfx.field(ctx, &p, area, Pattern::Bayer { m: 4, k: 12 }, SCRIM, None, 1.0);
    let w = (area.width() - 80.0).min(1040.0);
    let h = (area.height() - 40.0).min(672.0);
    let r = Rect::from_center_size(area.center(), vec2(w, h));
    let panel = hex(0x110A08);
    p.rect_filled(r, 0.0, panel);
    p.rect_stroke(r, 0.0, Stroke::new(2.0, VERM), StrokeKind::Inside);
    let shared = app.engine.shared.clone();
    let held = shared.keyboard_held();
    let reason = shared.current_reason();

    // D12 hazard band.
    let band = Rect::from_min_size(r.min, vec2(r.width(), 40.0));
    p.rect_filled(band, 0.0, VERM);
    app.gfx.field(ctx, &p, band, Pattern::Hatch, hex(0x2A120C), None, 2.0);
    let title = if reason == BlockReason::TypingBurst && !held { "MACHINE TYPING DETECTED" } else { "POSSIBLE BADUSB ATTACK" };
    let ts = app.gfx.ptext_size(title, 2.0, false);
    let plate = Rect::from_min_size(band.min + vec2(24.0, 9.0), vec2(ts.x + 24.0, 22.0));
    p.rect_filled(plate, 0.0, VERM);
    app.gfx.ptext(ctx, &p, plate.min + vec2(12.0, 4.0), title, 2.0, ON_INK, Pt::default());
    let right = format!("{} · {}", app.model.hold.as_ref().map(|h| h.started_clock.clone()).unwrap_or_default(), if held { "NEW KEYBOARD" } else { "TYPING RULE" });
    let rw = widgets::text_w(ctx, &right, monof(12.0)) + 20.0;
    let rp = Rect::from_min_size(pos2(band.max.x - 24.0 - rw, band.min.y + 9.0), vec2(rw, 22.0));
    p.rect_filled(rp, 0.0, VERM);
    p.text(rp.center(), Align2::CENTER_CENTER, right, monof(12.0), ON_INK);

    // Left: UNPLUG / IT NOW.
    let lx = r.min.x + 40.0;
    let mut y = r.min.y + 80.0;
    let big = if r.width() < 1000.0 { 9.0 } else { 12.0 };
    let w1 = if held { "UNPLUG" } else { "HANDS" };
    let w2 = if held { "IT NOW" } else { "OFF" };
    let a = app.gfx.ptext(ctx, &p, pos2(lx, y), w1, big, VERM, Pt { shadow: Some((VERM_DIM, 8)), ..Default::default() });
    y = a.max.y + big * 2.0;
    let b = app.gfx.ptext(ctx, &p, pos2(lx, y), w2, big, VERM, Pt { shadow: Some((VERM_DIM, 8)), ..Default::default() });
    y = b.max.y + 24.0;
    let lead = if held {
        "A device just announced itself as a keyboard. notsobadUSB is holding every keystroke and decoding what it tries to type. Nothing reaches any window."
    } else {
        "A keyboard typed faster or more regularly than a person can. Every keystroke is now held. If that was you (a barcode scanner, a macro pad), wait for the hold to end."
    };
    let mut j = job(lead, ui_f(15.0), T1, 0.0, Some(22.0));
    j.wrap.max_width = r.width() * 0.52;
    let g = ctx.fonts(|f| f.layout_job(j));
    let gh = g.size().y;
    p.galley(pos2(lx, y), g, T1);
    y += gh + 20.0;
    // Device row
    if let Some(d) = app.model.devices.iter().find(|d| d.held_keyboard && d.present).or_else(|| app.model.devices.iter().find(|d| d.burst.is_some())) {
        let pl = Rect::from_min_size(pos2(lx, y), vec2(40.0, 40.0));
        p.rect_filled(pl, 0.0, hex(0x21110D));
        app.gfx.icon(ctx, &p, pl.min + vec2(8.0, 8.0), "keyboard", 2.0, VERM, 2);
        widgets::clip(ctx, &p, pos2(lx + 56.0, y + 2.0), &d.title(), ui_strong(14.0), T1, 360.0);
        let mut sub = d.report.as_ref().map(|r| r.vid_pid()).unwrap_or_default();
        if let Some(a) = d.report.as_ref().and_then(|r| r.attack_match) {
            sub.push_str(&format!(" · matches {}", a.name.split(' ').next().unwrap_or("")));
        }
        if let Some(u) = d.report.as_ref().and_then(|r| r.usb.as_ref()) {
            sub.push_str(&format!(" · Port {}", u.port));
        }
        widgets::clip(ctx, &p, pos2(lx + 56.0, y + 22.0), &sub, monof(12.0), T2, 360.0);
        let mut cx = Cx { ctx, gfx: &mut app.gfx };
        widgets::badge(&mut cx, &p, pos2(r.min.x + r.width() * 0.56, y + 11.0), Badge::Danger, None);
    }

    // Right column: countdown + reasons.
    let rx = r.min.x + r.width() * 0.62;
    let rw2 = r.max.x - 40.0 - rx;
    let mut ry = r.min.y + 80.0;
    app.gfx.icon(ctx, &p, pos2(rx, ry), "lock", 1.0, T2, 2);
    widgets::job_at(ctx, &p, pos2(rx + 18.0, ry), caps("keyboard locked", T2), 200.0);
    ry += 24.0;
    let left_ms = if held {
        shared.deadline(BlockReason::NewKeyboard).saturating_sub(crate::win::tick_ms())
    } else {
        shared.remaining_ms()
    };
    let cd = app.gfx.ptext(ctx, &p, pos2(rx, ry), &fmt_mmss(left_ms), 8.0, VERM, Pt { shadow: Some((VERM_DIM, 8)), ..Default::default() });
    p.text(pos2(cd.max.x + 12.0, cd.max.y - 10.0), Align2::LEFT_BOTTOM, if held { "until Windows locks" } else { "until released" }, ui_f(12.0), T2);
    ry = cd.max.y + 16.0;
    let total = shared.cfg.lock_ms.load(Relaxed) as f32;
    let frac = (left_ms as f32 / total.max(1.0)).clamp(0.0, 1.0);
    let bar = Rect::from_min_size(pos2(rx, ry), vec2(rw2, 8.0));
    p.rect_filled(bar, 0.0, hex(0x2A1510));
    let k = (64.0 * frac).round() as u8;
    app.gfx.field(ctx, &p, bar, Pattern::Bayer { m: 8, k }, VERM, None, 1.0);
    ry += 18.0;
    let note = if held {
        "Released when the device is unplugged, or when you type its code. If it is still plugged in at 0:00, Windows locks."
    } else {
        "The hold ends by itself; Windows was locked as a precaution."
    };
    let mut j = job(note, ui_f(12.0), T2, 0.0, Some(16.0));
    j.wrap.max_width = rw2;
    let g = ctx.fonts(|f| f.layout_job(j));
    let gh = g.size().y;
    p.galley(pos2(rx, ry), g, T2);
    ry += gh + 18.0;
    // Unlock code (D19): the only way to release an attached unknown keyboard besides
    // unplugging it. Typed digits fill solid; untyped ones are dithered.
    let code = shared.unlock_code.load(Relaxed);
    if held && code != 0 {
        let typed = shared.code_typed.load(Relaxed) as usize;
        let misses = shared.code_misses.load(Relaxed);
        widgets::job_at(ctx, &p, pos2(rx, ry), caps("is this your keyboard?", T1), rw2);
        ry += 22.0;
        let s = format!("{:03} {:03}", code / 1000, code % 1000);
        let mut x = rx;
        let mut di = 0;
        let mut bottom = ry;
        for ch in s.chars() {
            let filled = ch == ' ' || di < typed;
            let o = if filled { Pt::default() } else { Pt { fill: Some((4, 10)), ..Default::default() } };
            let gr = app.gfx.ptext(ctx, &p, pos2(x, ry), &ch.to_string(), 5.0, if filled && ch != ' ' { MINT } else { T1 }, o);
            x = gr.max.x + 5.0;
            bottom = gr.max.y;
            if ch != ' ' {
                di += 1;
            }
        }
        ry = bottom + 10.0;
        let tail = if misses > 0 {
            format!("Type it on that keyboard to trust it. {} of 3 tries left; Esc clears.", 3 - misses.min(3))
        } else {
            "Type it on that keyboard to trust it. Esc clears.".to_string()
        };
        let mut j = job(&tail, ui_f(12.0), T2, 0.0, Some(16.0));
        j.wrap.max_width = rw2;
        let g = ctx.fonts(|f| f.layout_job(j));
        let gh = g.size().y;
        p.galley(pos2(rx, ry), g, T2);
        ry += gh + 16.0;
    }
    if let Some(rep) = app.model.devices.iter().find(|d| d.held_keyboard && d.present).and_then(|d| d.report.clone()) {
        for reason in rep.risk.reasons.iter().take(3) {
            let (icon, c) = if reason.weight >= 20 { ("danger", VERM) } else { ("warn", AMBER) };
            app.gfx.icon(ctx, &p, pos2(rx, ry + 4.0), icon, 1.0, c, 2);
            widgets::clip(ctx, &p, pos2(rx + 20.0, ry + 1.0), &reason.text, ui_f(13.0), T1, rw2 - 20.0);
            ry += 26.0;
        }
    }

    // Capture strip.
    let cap_y = r.max.y - 196.0;
    let keys = app.model.hold.as_ref().map(|h| h.keydowns()).unwrap_or(0);
    app.gfx.icon(ctx, &p, pos2(lx, cap_y), "keycap", 1.0, T2, 2);
    let mut jj = caps("captured, not delivered", T2);
    jj.append(&format!(" · {keys} keys"), 0.0, egui::TextFormat { font_id: lbf(11.0), color: T1, ..Default::default() });
    widgets::job_at(ctx, &p, pos2(lx + 18.0, cap_y), jj, 400.0);
    if let Some(h) = &app.model.hold {
        if let Some(m) = h.median_gap_ms() {
            p.text(pos2(r.max.x - 40.0, cap_y + 6.0), Align2::RIGHT_CENTER, format!("decoding live · median {m} ms"), monof(11.0), T2);
        }
    }
    let strip = Rect::from_min_max(pos2(lx, cap_y + 20.0), pos2(r.max.x - 40.0, cap_y + 76.0));
    p.rect_filled(strip, 0.0, hex(0x080504));
    p.rect_stroke(strip, 0.0, Stroke::new(1.0, hex(0x3A1A13)), StrokeKind::Inside);
    if let Some(h) = &app.model.hold {
        let toks = h.tokens();
        let sp = p.with_clip_rect(strip.shrink(1.0));
        if toks.is_empty() {
            sp.text(strip.left_center() + vec2(14.0, 0.0), Align2::LEFT_CENTER, "nothing typed yet", ui_f(13.0), T3);
        } else {
            tokens_strip(ctx, &sp, strip.shrink2(vec2(10.0, 0.0)), &toks, 20.0, T1);
        }
        let ticks = Rect::from_min_size(pos2(strip.min.x, strip.max.y + 8.0), vec2(strip.width(), 12.0));
        cadence(&p, ticks, h, VERM);
    }

    // Footer: escape hatches + unlock code + mute.
    let fy = r.max.y - 72.0;
    p.hline(r.min.x + 2.0..=r.max.x - 2.0, fy + 0.5, Stroke::new(1.0, hex(0x3A1A13)));
    let mut j = egui::text::LayoutJob::default();
    j.append("Ctrl + Alt + Del always works. ", 0.0, egui::TextFormat { font_id: ui_strong(13.0), color: T1, ..Default::default() });
    j.append("The mouse is not blocked.", 0.0, egui::TextFormat { font_id: ui_f(13.0), color: T2, ..Default::default() });
    widgets::job_at(ctx, &p, pos2(lx, fy + 26.0), j, 380.0);

    let mut cx = Cx { ctx, gfx: &mut app.gfx };
    let mute_label = if app.model.muted { "Alarm muted" } else { "Mute alarm" };
    let mw = widgets::button_w(ctx, mute_label, true, false);
    let mr = Rect::from_min_size(pos2(r.max.x - 40.0 - mw, fy + 16.0), vec2(mw, 40.0));
    if widgets::button(&mut cx, ui, &p, mr, mute_label, Some("speaker"), Btn::Secondary, "mute").clicked() {
        app.model.muted = !app.model.muted;
    }
}

fn ui_f(s: f32) -> egui::FontId {
    uif(s)
}
