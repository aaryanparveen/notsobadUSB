//! Dock (timeline + keystroke capture), toast, and the LOCKED takeover.

use eframe::egui::{
    self, Align2, Color32, Context, Painter, Rect, Sense, Stroke, StrokeKind, Ui, pos2, vec2,
};

use super::gfx::{Pattern, Pt};
use super::state::{Hold, RowIcon};
use super::theme::*;
use super::widgets::{self, Btn, Cx};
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
                let g = ctx.fonts(|f| f.layout_job(key_label(s, font)));
                let w = g.size().x + 10.0;
                x -= w + 5.0;
                let kr = Rect::from_min_size(pos2(x, cy - 10.0), vec2(w, 20.0));
                p.rect_stroke(kr, 0.0, Stroke::new(1.0, CONTROL), StrokeKind::Inside);
                // Caps sit high in their line box: centre the letters, not the box.
                p.galley(pos2(x + 5.0, cy - g.size().y / 2.0 + 2.0), g, T2);
                x -= 5.0;
            }
            Token::Text(s) => {
                let g = ctx.fonts(|f| f.layout_no_wrap(s.clone(), monof(font), ink));
                x -= g.size().x;
                p.galley(pos2(x, cy - g.size().y / 2.0), g, ink);
            }
        }
    }
}

/// A key's name on its keycap in `tokens_strip`.
fn key_label(s: &str, font: f32) -> egui::text::LayoutJob {
    job(s, lbf((font * 0.62).max(9.0)), T2, 0.06, None)
}

/// Width `tokens_strip` needs for `toks`.
fn tokens_w(ctx: &Context, toks: &[Token], font: f32) -> f32 {
    toks.iter()
        .map(|t| match t {
            Token::Key(s) => widgets::job_w(ctx, key_label(s, font)) + 20.0,
            Token::Text(s) => widgets::text_w(ctx, s, monof(font)),
        })
        .sum()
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
                RULE_STRONG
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

/// The alarm card: shown while a threat is held, over the dimmed window. One message, the
/// device, the way out (its code, or unplugging it), what it tried to type, the countdown.
pub fn takeover(app: &mut App, ctx: &Context, ui: &mut Ui, area: Rect) {
    let p = ui.painter().clone();
    // Block clicks to everything below. A click outside the card ends the danger and trusts
    // what it was about until unplugged.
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
    let sh = app.sh;
    let held = sh.keyboard_held;
    let code = held && sh.code != 0;
    let misses = code && sh.code_misses > 0;
    let dev_i = app
        .model
        .devices
        .iter()
        .position(|d| d.held_keyboard && d.present)
        .or_else(|| {
            app.model
                .devices
                .iter()
                .position(|d| d.burst.is_some() && d.present)
        });

    // One column; every height is fixed, so the card can be centred before it is drawn.
    const PAD: f32 = 40.0;
    let w = (area.width() - 80.0).min(640.0);
    let cw = w - 2.0 * PAD;
    // Six digits and their gaps are 45 digit-pixels wide.
    let s = (cw / 45.0).floor().clamp(4.0, 10.0);
    let digits_h = 7.0 * s + 1.2 * s + (0.5 * s).max(3.0);
    let mut h = 3.0 + 37.0 + 34.0; // accent strip, top padding, headline
    if dev_i.is_some() {
        h += 24.0;
    }
    if code {
        h += 32.0 + 26.0 + digits_h;
        if misses {
            h += 30.0;
        }
    }
    h += 24.0 + if held { 20.0 } else { 44.0 }; // the other way out
    h += 32.0 + 24.0 + 24.0 + 44.0; // rule, label, what it typed
    h += 24.0 + 28.0 + 28.0; // countdown, bottom padding
    let r = Rect::from_center_size(area.center(), vec2(w, h.min(area.height() - 24.0)));
    if scrim.clicked()
        && scrim
            .interact_pointer_pos()
            .is_some_and(|pos| !r.contains(pos))
    {
        app.model.takeover = false;
        app.model.muted = true;
        // The danger ends and what it was about is trusted until unplugged.
        let roots: Vec<String> = app
            .model
            .devices
            .iter()
            .filter(|d| d.present && (d.held_keyboard || d.burst.is_some()))
            .map(|d| d.id.to_uppercase())
            .collect();
        if let Some(e) = app.engine.clone() {
            e.dismiss_alarm(&roots);
        }
        for d in app.model.devices.iter_mut() {
            if roots.contains(&d.id.to_uppercase()) {
                d.held_keyboard = false;
                d.burst = None;
            }
        }
        for r in roots {
            app.model.trusted_session.insert(r);
        }
        return;
    }
    let p = p.with_clip_rect(r);
    p.rect_filled(r, 0.0, PANEL);
    p.rect_stroke(r, 0.0, Stroke::new(1.0, RULE_STRONG), StrokeKind::Inside);
    // The accent strip drains as the countdown runs.
    let left_ms = if held { sh.held_ms } else { sh.remaining_ms };
    let total = if held {
        sh.lock_ms
    } else {
        sh.settle_ms.max(sh.remaining_ms)
    };
    let frac = (left_ms as f32 / total.max(1) as f32).clamp(0.0, 1.0);
    let strip = Rect::from_min_size(r.min, vec2(w, 3.0));
    p.rect_filled(strip, 0.0, VERM_DIM);
    p.rect_filled(
        Rect::from_min_size(r.min, vec2((w * frac).round(), 3.0)),
        0.0,
        VERM,
    );

    let x = r.min.x + PAD;
    let mut y = r.min.y + 40.0;
    let head = if held {
        "A new keyboard is blocked."
    } else {
        "Something typed faster than a person."
    };
    widgets::clip(ctx, &p, pos2(x, y), head, ui_strong(24.0), T1, cw);
    y += 34.0;

    if let Some(d) = dev_i.map(|i| &app.model.devices[i]) {
        y += 6.0;
        let name = crate::gate::untrusted_label(Some(&d.title()));
        let ids = d.report.as_ref().map(|r| r.vid_pid()).unwrap_or_default();
        app.gfx
            .icon(ctx, &p, pos2(x, y + 3.0), "keyboard", 1.0, VERM, 2);
        let ids_w = widgets::text_w(ctx, &ids, monof(12.0));
        let nr = widgets::clip(
            ctx,
            &p,
            pos2(x + 20.0, y),
            &name,
            ui_strong(14.0),
            T1,
            cw - 20.0 - ids_w - 12.0,
        );
        p.text(
            pos2(nr.max.x + 10.0, y + 9.0),
            Align2::LEFT_CENTER,
            ids,
            monof(12.0),
            T3,
        );
        y += 18.0;
    }

    // The way out for your own keyboard: its code, big.
    if code {
        y += 32.0;
        widgets::job_at(
            ctx,
            &p,
            pos2(x, y),
            caps("Type this on your keyboard to let it type", T2),
            cw,
        );
        y += 26.0;
        code_digits(app, ctx, &p, pos2(x, y), sh.code, sh.code_typed, s, true);
        y += digits_h;
        if misses {
            y += 12.0;
            let left = 3 - sh.code_misses.min(3);
            widgets::clip(
                ctx,
                &p,
                pos2(x, y),
                &format!("Wrong code: {left} of 3 tries left. Esc clears."),
                ui_f(14.0),
                AMBER,
                cw,
            );
            y += 18.0;
        }
    }

    // The other way out.
    y += 24.0;
    widgets::clip(
        ctx,
        &p,
        pos2(x, y),
        "Not yours? Unplug it.",
        ui_strong(15.0),
        T1,
        cw,
    );
    if !held {
        widgets::clip(
            ctx,
            &p,
            pos2(x, y + 24.0),
            "A scanner or macro pad of yours? Just wait.",
            ui_f(15.0),
            T2,
            cw,
        );
    }
    y += if held { 20.0 } else { 44.0 };

    // What it tried to type.
    y += 32.0;
    widgets::hsep(&p, r.min.x + 1.0, r.max.x - 1.0, y);
    y += 24.0;
    widgets::job_at(ctx, &p, pos2(x, y), caps("It tried to type", T2), cw);
    let hold = app.model.hold.as_ref();
    let keys = hold.map(|h| h.keydowns()).unwrap_or(0);
    if keys > 0 {
        p.text(
            pos2(x + cw, y + 7.0),
            Align2::RIGHT_CENTER,
            format!("{keys} keys"),
            monof(11.0),
            T3,
        );
    }
    y += 24.0;
    let tr = Rect::from_min_size(pos2(x, y), vec2(cw, 44.0));
    p.rect_filled(tr, 0.0, GROUND);
    p.rect_stroke(tr, 0.0, Stroke::new(1.0, RULE), StrokeKind::Inside);
    let toks = hold.map(|h| h.tokens()).unwrap_or_default();
    let tp = p.with_clip_rect(tr.shrink(1.0));
    if toks.is_empty() {
        tp.text(
            tr.left_center() + vec2(14.0, 0.0),
            Align2::LEFT_CENTER,
            "Nothing yet.",
            ui_f(13.0),
            T3,
        );
    } else {
        // From the left while it fits; past that the newest keys stay in view.
        let tw = tokens_w(ctx, &toks, 15.0);
        let fits = tw <= tr.width() - 26.0;
        let at = if fits {
            Rect::from_min_size(tr.min, vec2(tw + 26.0, tr.height()))
        } else {
            tr
        };
        tokens_strip(ctx, &tp, at, &toks, 15.0, T1);
        if !fits {
            app.gfx.field(
                ctx,
                &tp,
                Rect::from_min_size(tr.min, vec2(40.0, tr.height())),
                Pattern::Bayer { m: 4, k: 10 },
                GROUND,
                None,
                1.0,
            );
        }
    }
    y += 44.0;

    // When Windows locks (or the keys come back).
    y += 24.0;
    app.gfx.icon(ctx, &p, pos2(x, y + 8.0), "lock", 1.0, T2, 2);
    let mut j = egui::text::LayoutJob::default();
    let fmt = |font, color| egui::TextFormat {
        font_id: font,
        color,
        ..Default::default()
    };
    j.append(
        if held {
            "Windows locks in "
        } else {
            "Keys back in "
        },
        0.0,
        fmt(ui_f(14.0), T2),
    );
    j.append(&fmt_mmss(left_ms), 0.0, fmt(ui_strong(16.0), VERM));
    let g = ctx.fonts(|f| f.layout_job(j));
    p.galley(pos2(x + 20.0, y + 14.0 - g.size().y / 2.0), g, T2);
}

fn ui_f(s: f32) -> egui::FontId {
    uif(s)
}
