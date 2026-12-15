//! Dock (timeline + keystroke capture), toast, and the LOCKED takeover.

use eframe::egui::{
    self, Align2, Color32, Context, Painter, Rect, Sense, Stroke, StrokeKind, Ui, pos2, vec2,
};

use super::gfx::{Pattern, Pt};
use super::state::{Hold, RowIcon};
use super::theme::*;
use super::widgets::{self, Badge, Btn, Cx};
use super::{App, fmt_mmss};
use crate::engine::keymap::Token;

const KS_W: f32 = 384.0;

pub fn show(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().with_clip_rect(r);
    p.rect_filled(r, 0.0, PANEL);
    widgets::hsep(&p, r.min.x, r.max.x, r.min.y);
    let tl = Rect::from_min_max(r.min, pos2(r.max.x - KS_W, r.max.y));
    let ks = Rect::from_min_max(pos2(r.max.x - KS_W, r.min.y), r.max);
    widgets::vsep(&p, ks.min.x - 1.0, r.min.y, r.max.y);
    let folded = app.dock_collapsed;
    timeline(app, ctx, ui, tl, folded);
    capture(app, ctx, ui, ks, folded);
    // Fold control, at the right end of the header: folded, the dock is just this bar and the
    // inspector gets the room.
    let fr = Rect::from_min_size(pos2(r.max.x - 40.0, r.min.y + 6.0), vec2(28.0, 28.0));
    let resp = widgets::hit(ui, fr, "dock-fold").on_hover_text(if folded {
        "Show timeline"
    } else {
        "Hide timeline"
    });
    if resp.hovered() {
        p.rect_filled(fr, 0.0, RAISED);
    }
    app.gfx.icon(
        ctx,
        &p,
        fr.min + vec2(8.0, 8.0),
        if folded { "chevu" } else { "chevd" },
        1.0,
        if resp.hovered() { T1 } else { T2 },
        2,
    );
    if resp.clicked() {
        app.dock_collapsed = !folded;
    }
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

fn timeline(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect, folded: bool) {
    let p = ui.painter().with_clip_rect(r);
    let h = app.gfx.ptext(
        ctx,
        &p,
        r.min + vec2(24.0, 13.0),
        "TIMELINE",
        2.0,
        T2,
        Pt::default(),
    );
    let c = p.text(
        pos2(h.max.x + 10.0, r.min.y + 20.0),
        Align2::LEFT_CENTER,
        app.model.timeline.len().to_string(),
        monof(11.0),
        T3,
    );
    if folded {
        // Folded: the newest event stays readable in the bar.
        if let Some(row) = app.model.timeline.front() {
            let x = c.max.x + 24.0;
            let t = p.text(
                pos2(x, r.min.y + 20.0),
                Align2::LEFT_CENTER,
                &row.clock,
                monof(11.0),
                T3,
            );
            app.gfx.icon(
                ctx,
                &p,
                pos2(t.max.x + 12.0, r.min.y + 14.0),
                row_icon(row.icon),
                1.0,
                tone_color(row.tone),
                2,
            );
            widgets::clip(
                ctx,
                &p,
                pos2(t.max.x + 32.0, r.min.y + 12.0),
                &row.title,
                ui_f(12.0),
                T1,
                (r.max.x - t.max.x - 48.0).max(20.0),
            );
        }
        return;
    }
    let list = Rect::from_min_max(pos2(r.min.x, r.min.y + 40.0), r.max);
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(list)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    egui::ScrollArea::vertical()
        .id_salt("timeline")
        .auto_shrink([false, false])
        .show(&mut child, |ui| {
            let n = app.model.timeline.len();
            let (area, _) = ui.allocate_exact_size(
                vec2(list.width(), (n as f32 * 28.0).max(list.height())),
                Sense::hover(),
            );
            let p = ui.painter().clone();
            if n == 0 {
                p.text(
                    area.min + vec2(24.0, 14.0),
                    Align2::LEFT_CENTER,
                    "Nothing yet. Plug something in and it shows up here.",
                    ui_f(12.0),
                    T3,
                );
            }
            let clip = ui.clip_rect();
            for (i, row) in app.model.timeline.iter().enumerate() {
                let rr = Rect::from_min_size(
                    pos2(area.min.x, area.min.y + i as f32 * 28.0),
                    vec2(area.width(), 28.0),
                );
                if !clip.intersects(rr) {
                    continue;
                }
                let resp = ui.interact(rr, ui.id().with(("tl", i)), Sense::click());
                if resp.hovered() || i == 0 {
                    p.rect_filled(rr, 0.0, RAISED);
                }
                p.text(
                    rr.min + vec2(24.0, 14.0),
                    Align2::LEFT_CENTER,
                    &row.clock,
                    monof(11.0),
                    T3,
                );
                app.gfx.icon(
                    ctx,
                    &p,
                    rr.min + vec2(108.0, 8.0),
                    row_icon(row.icon),
                    1.0,
                    tone_color(row.tone),
                    2,
                );
                widgets::clip(
                    ctx,
                    &p,
                    rr.min + vec2(128.0, 6.0),
                    &row.title,
                    ui_f(12.0),
                    T1,
                    176.0,
                );
                if rr.width() - 316.0 - 16.0 >= 80.0 {
                    widgets::clip(
                        ctx,
                        &p,
                        rr.min + vec2(316.0, 6.0),
                        &row.detail,
                        monof(11.0),
                        T2,
                        rr.width() - 316.0 - 16.0,
                    );
                }
                if resp.clicked() {
                    widgets::copy(ctx, format!("{} {} · {}", row.stamp, row.title, row.detail));
                }
            }
        });
}

/// Renders decoded keystrokes into a strip: text in mono, keys as outlined caps.
fn tokens_strip(ctx: &Context, p: &Painter, r: Rect, toks: &[Token], font: f32, ink: Color32) {
    // Laid out right-aligned so the newest keys are always visible.
    let mut x = r.max.x - 12.0;
    let cy = r.center().y;
    for t in toks.iter().rev() {
        if x < r.min.x {
            break;
        }
        match t {
            Token::Key(s) => {
                let w = widgets::job_w(ctx, job(s, lbf(font * 0.55), T2, 0.06, None)) + 10.0;
                x -= w + 4.0;
                let kr = Rect::from_min_size(pos2(x, cy - 10.0), vec2(w, 20.0));
                p.rect_stroke(kr, 0.0, Stroke::new(1.0, CONTROL), StrokeKind::Inside);
                widgets::job_at(
                    ctx,
                    p,
                    pos2(x + 5.0, cy - 7.0),
                    job(s, lbf(font * 0.55), T2, 0.06, Some(14.0)),
                    200.0,
                );
                x -= 2.0;
            }
            Token::Text(s) => {
                let g = ctx.fonts(|f| f.layout_no_wrap(s.clone(), monof(font), ink));
                x -= g.size().x;
                p.galley(pos2(x, cy - g.size().y / 2.0), g, ink);
            }
        }
    }
}

/// Cadence ticks: one vertical tick per key-down over the hold's time axis.
fn cadence(p: &Painter, r: Rect, hold: &Hold, color: Color32) {
    let downs: Vec<u64> = hold.keys.iter().filter(|k| !k.up).map(|k| k.tick).collect();
    let (Some(&a), Some(&b)) = (downs.first(), downs.last()) else {
        return;
    };
    let span = (b - a).max(1) as f32;
    for t in &downs {
        let x = r.min.x + (*t - a) as f32 / span * r.width();
        p.vline(x.round() + 0.5, r.y_range(), Stroke::new(1.0, color));
    }
}

fn capture(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect, folded: bool) {
    let p = ui.painter().with_clip_rect(r);
    let live = app.model.hold.is_some();
    let hold = app.model.hold.as_ref().or(app.model.last_hold.as_ref());
    let title = if live { "THIS HOLD" } else { "LAST HOLD" };
    let ink = if live { AMBER } else { T2 };
    app.gfx.ptext(
        ctx,
        &p,
        r.min + vec2(20.0, 13.0),
        title,
        2.0,
        ink,
        Pt::default(),
    );
    let Some(h) = hold else {
        if !folded {
            p.text(
                r.min + vec2(20.0, 60.0),
                Align2::LEFT_TOP,
                "No hold yet.",
                ui_f(12.0),
                T3,
            );
        }
        return;
    };
    let times = format!(
        "{} → {}",
        &h.started_clock,
        h.ended_clock.as_deref().unwrap_or("now")
    );
    p.text(
        pos2(r.max.x - 52.0, r.min.y + 20.0),
        Align2::RIGHT_CENTER,
        times,
        monof(11.0),
        T3,
    );
    if folded {
        return;
    }
    let strip = Rect::from_min_size(r.min + vec2(20.0, 44.0), vec2(r.width() - 40.0, 44.0));
    p.rect_filled(strip, 0.0, GROUND);
    p.rect_stroke(strip, 0.0, Stroke::new(1.0, RULE), StrokeKind::Inside);
    let toks = h.tokens();
    if toks.is_empty() {
        p.text(
            strip.left_center() + vec2(10.0, 0.0),
            Align2::LEFT_CENTER,
            "Nothing was typed.",
            ui_f(12.0),
            T3,
        );
    } else {
        let sp = p.with_clip_rect(strip.shrink(1.0));
        tokens_strip(ctx, &sp, strip, &toks, 14.0, T1);
        // Fade mask on the left edge (D7).
        app.gfx.field(
            ctx,
            &sp,
            Rect::from_min_size(strip.min, vec2(40.0, strip.height())),
            Pattern::Bayer { m: 4, k: 10 },
            GROUND,
            None,
            1.0,
        );
    }
    let ticks = Rect::from_min_size(
        pos2(strip.min.x, strip.max.y + 8.0),
        vec2(strip.width(), 12.0),
    );
    let human = h.median_gap_ms().map(|m| m >= 60).unwrap_or(true);
    cadence(&p, ticks, h, if human { T3 } else { VERM });
    let mut j = egui::text::LayoutJob::default();
    let f = |c| egui::TextFormat {
        font_id: monof(11.0),
        color: c,
        ..Default::default()
    };
    j.append(&format!("{} keys · ", h.keydowns()), 0.0, f(T2));
    if h.keydowns() > 2 {
        j.append(
            if human { "human" } else { "machine" },
            0.0,
            f(if human { MINT } else { VERM }),
        );
        if let Some(m) = h.median_gap_ms() {
            j.append(&format!(" · median {m} ms"), 0.0, f(T2));
        }
    } else {
        j.append("too few to judge", 0.0, f(T3));
    }
    widgets::job_at(
        ctx,
        &p,
        pos2(r.min.x + 20.0, ticks.max.y + 8.0),
        j,
        r.width() - 40.0,
    );
    let b = Rect::from_min_size(
        pos2(r.min.x + 20.0, r.max.y - 40.0),
        vec2(widgets::button_w(ctx, "Copy keys", true, true), 28.0),
    );
    let mut cx = Cx {
        ctx,
        gfx: &mut app.gfx,
    };
    let privacy = if app.settings.journal_keys {
        "Key codes also go to the log (Settings)."
    } else {
        "Kept in memory only."
    };
    if widgets::button(
        &mut cx,
        ui,
        &p,
        b,
        "Copy keys",
        Some("copy"),
        Btn::Ghost,
        "copykeys",
    )
    .on_hover_text(privacy)
    .clicked()
    {
        widgets::copy(ctx, crate::engine::keymap::to_plain(&toks));
    }
}

pub fn toast(app: &mut App, ctx: &Context, ui: &mut Ui, insp: Rect) {
    let Some(t) = app.model.toast.as_ref() else {
        return;
    };
    let h = if t.body.is_empty() { 52.0 } else { 132.0 };
    let r = Rect::from_min_size(
        pos2(insp.max.x - 24.0 - 360.0, insp.max.y - 16.0 - h),
        vec2(360.0, h),
    );
    let p = ui.painter().clone();
    // Dither shadow (D9).
    app.gfx.field(
        ctx,
        &p,
        r.translate(vec2(0.0, 4.0)).expand(2.0),
        Pattern::Bayer { m: 4, k: 6 },
        Color32::BLACK,
        None,
        1.0,
    );
    p.rect_filled(r, 0.0, PANEL);
    p.rect_stroke(r, 0.0, Stroke::new(1.0, RULE_STRONG), StrokeKind::Inside);
    // Auto-dismiss band (D4b).
    let el = crate::win::tick_ms().saturating_sub(t.at) as f32 / 9000.0;
    let k = (16.0 * (1.0 - el)).clamp(0.0, 16.0) as u8;
    app.gfx.field(
        ctx,
        &p,
        Rect::from_min_size(r.min, vec2(r.width(), 2.0)),
        Pattern::Bayer { m: 4, k },
        tone_color(t.tone),
        None,
        1.0,
    );
    let (icon, c) = if t.tone == 2 {
        ("danger", VERM)
    } else {
        ("check", MINT)
    };
    app.gfx
        .icon(ctx, &p, r.min + vec2(16.0, 20.0), icon, 1.0, c, 2);
    p.text(
        r.min + vec2(36.0, 26.0),
        Align2::LEFT_CENTER,
        &t.title,
        ui_strong(14.0),
        T1,
    );
    let mut j = job(&t.body, ui_f(12.0), T2, 0.0, Some(18.0));
    j.wrap.max_width = 308.0;
    let g = ctx.fonts(|f| f.layout_job(j));
    p.galley(r.min + vec2(36.0, 38.0), g, T2);
    let mut cx = Cx {
        ctx,
        gfx: &mut app.gfx,
    };
    let d = Rect::from_min_size(
        r.min + vec2(r.width() - 90.0, r.height() - 40.0),
        vec2(74.0, 28.0),
    );
    if widgets::button(&mut cx, ui, &p, d, "Dismiss", None, Btn::Ghost, "tdismiss").clicked() {
        app.model.toast = None;
    }
}

// ------------------------------------------------------------------ takeover

const DIGITS: [&str; 10] = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"];

/// The unlock code in the Nib face, two groups of three. Typed digits turn mint; with `slots`
/// a bar under each digit shows progress (typed, next, still to type).
#[allow(clippy::too_many_arguments)]
pub fn code_digits(
    app: &mut App,
    ctx: &Context,
    p: &Painter,
    pos: egui::Pos2,
    code: u32,
    typed: u32,
    s: f32,
    slots: bool,
) -> Rect {
    let dw = app.gfx.nib_size("0", s, None).x;
    let mut x = pos.x;
    let mut out = Rect::NOTHING;
    for i in 0..6u32 {
        if i == 3 {
            x += s * 5.0;
        }
        let d = (code / 10u32.pow(5 - i) % 10) as usize;
        let done = i < typed;
        let gr = app.gfx.nib(
            ctx,
            p,
            pos2(x, pos.y),
            DIGITS[d],
            s,
            if done { MINT } else { T1 },
            None,
        );
        out = out.union(gr);
        if slots {
            let c = if done {
                MINT
            } else if i == typed {
                T1
            } else {
                hex(0x3A2523)
            };
            let bar =
                Rect::from_min_size(pos2(x, gr.max.y + s * 1.2), vec2(dw, (s * 0.5).max(3.0)));
            p.rect_filled(bar, 0.0, c);
            out = out.union(bar);
        }
        x = gr.max.x + s * 2.0;
    }
    out
}

fn wrapped(ctx: &Context, p: &Painter, pos: egui::Pos2, j: egui::text::LayoutJob, w: f32) -> f32 {
    let mut j = j;
    j.wrap.max_width = w;
    let g = ctx.fonts(|f| f.layout_job(j));
    let h = g.size().y;
    p.galley(pos, g, T1);
    h
}

pub fn takeover(app: &mut App, ctx: &Context, ui: &mut Ui, area: Rect) {
    let p = ui.painter().clone();
    // Block clicks to everything below; a click outside the alarm card closes the alarm
    // (and silences it). The hold itself keeps going.
    let scrim = ui.interact(
        area,
        ui.id().with("takeover-block"),
        Sense::click_and_drag(),
    );
    app.gfx.field(
        ctx,
        &p,
        area,
        Pattern::Bayer { m: 4, k: 12 },
        SCRIM,
        None,
        1.0,
    );
    let w = (area.width() - 80.0).min(1040.0);
    let h = (area.height() - 40.0).min(672.0);
    let r = Rect::from_center_size(area.center(), vec2(w, h));
    if scrim.clicked()
        && scrim
            .interact_pointer_pos()
            .is_some_and(|pos| !r.contains(pos))
    {
        app.model.takeover = false;
        app.model.muted = true;
        return;
    }
    p.rect_filled(r, 0.0, hex(0x110A08));
    p.rect_stroke(r, 0.0, Stroke::new(2.0, VERM), StrokeKind::Inside);
    let sh = app.sh;
    let held = sh.keyboard_held;
    let line = hex(0x3A1A13);

    // Hazard band.
    let band = Rect::from_min_size(r.min, vec2(r.width(), 40.0));
    p.rect_filled(band, 0.0, VERM);
    app.gfx
        .field(ctx, &p, band, Pattern::Hatch, hex(0x2A120C), None, 2.0);
    let title = if sh.reason == crate::engine::BlockReason::TypingBurst && !held {
        "MACHINE TYPING DETECTED"
    } else {
        "POSSIBLE BADUSB ATTACK"
    };
    let ts = app.gfx.ptext_size(title, 2.0, false);
    let plate = Rect::from_min_size(band.min + vec2(24.0, 9.0), vec2(ts.x + 24.0, 22.0));
    p.rect_filled(plate, 0.0, VERM);
    app.gfx.ptext(
        ctx,
        &p,
        plate.min + vec2(12.0, 4.0),
        title,
        2.0,
        ON_INK,
        Pt::default(),
    );
    let right = format!(
        "{} · {}",
        app.model
            .hold
            .as_ref()
            .map(|h| h.started_clock.as_str())
            .unwrap_or(""),
        if held { "NEW KEYBOARD" } else { "TYPING RULE" }
    );
    let rw = widgets::text_w(ctx, &right, monof(12.0)) + 20.0;
    let rp = Rect::from_min_size(
        pos2(band.max.x - 24.0 - rw, band.min.y + 9.0),
        vec2(rw, 22.0),
    );
    p.rect_filled(rp, 0.0, VERM);
    p.text(
        rp.center(),
        Align2::CENTER_CENTER,
        right,
        monof(12.0),
        ON_INK,
    );

    // Head: the alarmed mascot, what is happening, which device.
    let lx = r.min.x + 40.0;
    let y0 = r.min.y + 72.0;
    let rx = r.min.x + r.width() * 0.64;
    let colw = rx - 40.0 - lx;
    let (rows, id) = super::art::mascot_for(Tone::Locked);
    app.gfx
        .art(ctx, &p, pos2(lx, y0), rows, id, 3.0, VERM, VERM_SHADE, true);
    let tx = lx + 124.0;
    let tw = rx - 40.0 - tx;
    let (head, lead) = if held {
        ("A new keyboard is trying to type.", "Its keys are blocked.")
    } else {
        (
            "Something typed faster than a person.",
            "Keys are blocked until the hold ends. If it was you (a scanner, a macro pad), just wait.",
        )
    };
    let hh = wrapped(
        ctx,
        &p,
        pos2(tx, y0 + 2.0),
        job(head, ui_strong(26.0), T1, -0.01, Some(32.0)),
        tw,
    );
    let lh = wrapped(
        ctx,
        &p,
        pos2(tx, y0 + 10.0 + hh),
        job(lead, ui_f(15.0), T2, 0.0, Some(22.0)),
        tw,
    );
    let mut y = (y0 + 10.0 + hh + lh + 16.0).max(y0 + 112.0);
    let dev_i = app
        .model
        .devices
        .iter()
        .position(|d| d.held_keyboard && d.present)
        .or_else(|| app.model.devices.iter().position(|d| d.burst.is_some()));
    if let Some(d) = dev_i.map(|i| &app.model.devices[i]) {
        let pl = Rect::from_min_size(pos2(tx, y), vec2(36.0, 36.0));
        p.rect_filled(pl, 0.0, hex(0x21110D));
        app.gfx
            .icon(ctx, &p, pl.min + vec2(6.0, 6.0), "keyboard", 2.0, VERM, 2);
        let name = crate::gate::untrusted_label(Some(&d.title()));
        widgets::clip(
            ctx,
            &p,
            pos2(tx + 48.0, y),
            &name,
            ui_strong(14.0),
            T1,
            tw - 48.0 - 90.0,
        );
        let mut sub = d.report.as_ref().map(|r| r.vid_pid()).unwrap_or_default();
        if let Some(a) = d.report.as_ref().and_then(|r| r.attack_match) {
            sub.push_str(&format!(
                " · matches {}",
                a.name.split(' ').next().unwrap_or("")
            ));
        }
        if let Some(u) = d.report.as_ref().and_then(|r| r.usb.as_ref()) {
            sub.push_str(&format!(" · port {}", u.port));
        }
        widgets::clip(
            ctx,
            &p,
            pos2(tx + 48.0, y + 19.0),
            &sub,
            monof(12.0),
            T2,
            tw - 48.0 - 90.0,
        );
        let mut cx = Cx {
            ctx,
            gfx: &mut app.gfx,
        };
        widgets::badge(&mut cx, &p, pos2(rx - 40.0, y + 9.0), Badge::Danger, None);
        y += 36.0;
    }
    let _ = colw;

    // Right: when Windows locks.
    let rw2 = r.max.x - 40.0 - rx;
    let mut ry = y0;
    app.gfx.icon(ctx, &p, pos2(rx, ry), "lock", 1.0, T2, 2);
    widgets::job_at(
        ctx,
        &p,
        pos2(rx + 18.0, ry),
        caps(
            if held {
                "windows locks in"
            } else {
                "released in"
            },
            T2,
        ),
        200.0,
    );
    ry += 24.0;
    let left_ms = if held { sh.held_ms } else { sh.remaining_ms };
    let cd = p.text(
        pos2(rx - 2.0, ry - 6.0),
        Align2::LEFT_TOP,
        fmt_mmss(left_ms),
        lbf(56.0),
        VERM,
    );
    ry = cd.max.y + 6.0;
    let frac = (left_ms as f32
        / (if held {
            sh.lock_ms
        } else {
            sh.settle_ms.max(sh.remaining_ms)
        }) as f32)
        .clamp(0.0, 1.0);
    let bar = Rect::from_min_size(pos2(rx, ry), vec2(rw2, 8.0));
    p.rect_filled(bar, 0.0, hex(0x2A1510));
    app.gfx.field(
        ctx,
        &p,
        bar,
        Pattern::Bayer {
            m: 8,
            k: (64.0 * frac).round() as u8,
        },
        VERM,
        None,
        1.0,
    );
    ry += 18.0;
    if !held {
        wrapped(
            ctx,
            &p,
            pos2(rx, ry),
            job(
                "Windows was locked to be safe.",
                ui_f(12.0),
                T2,
                0.0,
                Some(16.0),
            ),
            rw2,
        );
    }

    // The way out for your own keyboard: the code, as big as the panel allows.
    y = y.max(ry + 24.0) + 28.0;
    if held && sh.code != 0 {
        let block = Rect::from_min_max(pos2(lx, y), pos2(r.max.x - 40.0, y + 150.0));
        p.rect_filled(block, 0.0, hex(0x1A0F0C));
        p.rect_filled(
            Rect::from_min_size(block.min, vec2(3.0, block.height())),
            0.0,
            MINT,
        );
        let s = 10.0;
        let bx = block.min.x + 28.0;
        let cy = block.min.y + 24.0;
        let t = p.text(
            pos2(bx, cy + 35.0),
            Align2::LEFT_CENTER,
            "Type",
            ui_strong(24.0),
            T1,
        );
        let dr = code_digits(
            app,
            ctx,
            &p,
            pos2(t.max.x + 22.0, cy),
            sh.code,
            sh.code_typed,
            s,
            true,
        );
        p.text(
            pos2(dr.max.x + 24.0, cy + 35.0),
            Align2::LEFT_CENTER,
            "on your keyboard",
            ui_strong(24.0),
            T1,
        );
        let who = format!("to let {} type.", super::rail::held_name(app));
        let mut j = job(&who, ui_f(17.0), T1, 0.0, Some(24.0));
        let tail = if sh.code_misses > 0 {
            format!(
                "   Not yours? Unplug it. {} of 3 tries left, Esc clears.",
                3 - sh.code_misses.min(3)
            )
        } else {
            "   Not yours? Unplug it.".to_string()
        };
        j.append(
            &tail,
            0.0,
            egui::TextFormat {
                font_id: ui_f(15.0),
                color: T2,
                ..Default::default()
            },
        );
        widgets::job_at(ctx, &p, pos2(bx, dr.max.y + 14.0), j, block.width() - 56.0);
        y = block.max.y + 24.0;
    }

    // Why it is flagged (top reasons from its verdict).
    if let Some(rep) = dev_i.and_then(|i| app.model.devices[i].report.clone()) {
        // The strongest finding only; what it typed is shown below.
        for reason in rep
            .risk
            .reasons
            .iter()
            .filter(|x| x.weight > 0 && !x.text.contains("key events"))
            .take(1)
        {
            if y > r.max.y - 216.0 {
                break;
            }
            let (icon, c) = if reason.weight >= 20 {
                ("danger", VERM)
            } else {
                ("warn", AMBER)
            };
            app.gfx.icon(ctx, &p, pos2(lx, y + 4.0), icon, 1.0, c, 2);
            widgets::clip(
                ctx,
                &p,
                pos2(lx + 20.0, y + 1.0),
                &reason.text,
                ui_f(13.0),
                T2,
                r.width() - 100.0,
            );
            y += 24.0;
        }
    }

    // What it tried to type.
    let cap_y = r.max.y - 184.0;
    let keys = app.model.hold.as_ref().map(|h| h.keydowns()).unwrap_or(0);
    app.gfx.icon(ctx, &p, pos2(lx, cap_y), "keycap", 1.0, T2, 2);
    let mut jj = caps("it tried to type", T2);
    jj.append(
        &format!("   {keys} keys"),
        0.0,
        egui::TextFormat {
            font_id: lbf(11.0),
            color: T1,
            ..Default::default()
        },
    );
    widgets::job_at(ctx, &p, pos2(lx + 18.0, cap_y), jj, 600.0);
    if let Some(m) = app.model.hold.as_ref().and_then(|h| h.median_gap_ms()) {
        p.text(
            pos2(r.max.x - 40.0, cap_y + 6.0),
            Align2::RIGHT_CENTER,
            format!("median {m} ms between keys"),
            monof(11.0),
            T2,
        );
    }
    let strip = Rect::from_min_max(pos2(lx, cap_y + 20.0), pos2(r.max.x - 40.0, cap_y + 72.0));
    p.rect_filled(strip, 0.0, hex(0x080504));
    p.rect_stroke(strip, 0.0, Stroke::new(1.0, line), StrokeKind::Inside);
    if let Some(h) = &app.model.hold {
        let toks = h.tokens();
        let sp = p.with_clip_rect(strip.shrink(1.0));
        if toks.is_empty() {
            sp.text(
                strip.left_center() + vec2(14.0, 0.0),
                Align2::LEFT_CENTER,
                "Nothing yet.",
                ui_f(13.0),
                T3,
            );
        } else {
            tokens_strip(ctx, &sp, strip.shrink2(vec2(10.0, 0.0)), &toks, 20.0, T1);
        }
        let ticks = Rect::from_min_size(
            pos2(strip.min.x, strip.max.y + 8.0),
            vec2(strip.width(), 12.0),
        );
        cadence(&p, ticks, h, VERM);
    }

    // Footer: the escape hatch and the alarm.
    let fy = r.max.y - 72.0;
    p.hline(
        r.min.x + 2.0..=r.max.x - 2.0,
        fy + 0.5,
        Stroke::new(1.0, line),
    );
    let mut j = egui::text::LayoutJob::default();
    j.append(
        "Ctrl + Alt + Del always works.",
        0.0,
        egui::TextFormat {
            font_id: ui_strong(13.0),
            color: T1,
            ..Default::default()
        },
    );
    widgets::job_at(ctx, &p, pos2(lx, fy + 26.0), j, 380.0);
    let mut cx = Cx {
        ctx,
        gfx: &mut app.gfx,
    };
    let mute_label = if app.model.muted {
        "Alarm muted"
    } else {
        "Mute alarm"
    };
    let mw = widgets::button_w(ctx, mute_label, true, false);
    let mr = Rect::from_min_size(pos2(r.max.x - 40.0 - mw, fy + 16.0), vec2(mw, 40.0));
    if widgets::button(
        &mut cx,
        ui,
        &p,
        mr,
        mute_label,
        Some("speaker"),
        Btn::Secondary,
        "mute",
    )
    .clicked()
    {
        app.model.muted = !app.model.muted;
    }
}

fn ui_f(s: f32) -> egui::FontId {
    uif(s)
}
