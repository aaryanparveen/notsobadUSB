//! Component kit (docs/design): everything is custom-painted on egui's painter.

use eframe::egui::{
    self, Align2, Color32, Context, CursorIcon, Painter, Pos2, Rect, Response, Sense, Stroke,
    StrokeKind, Ui, Vec2, pos2, vec2,
};

use super::gfx::{Gfx, Pattern, Pt};
use super::theme::*;
use crate::device::risk::Level;

pub struct Cx<'a> {
    pub ctx: &'a Context,
    pub gfx: &'a mut Gfx,
}

pub fn text(
    p: &Painter,
    pos: Pos2,
    anchor: Align2,
    s: &str,
    font: egui::FontId,
    color: Color32,
) -> Rect {
    p.text(pos, anchor, s, font, color)
}

/// Lays out `job` and paints it with its top-left at `pos`, clipped to `max_w` with an ellipsis.
pub fn job_at(
    ctx: &Context,
    p: &Painter,
    pos: Pos2,
    mut job: egui::text::LayoutJob,
    max_w: f32,
) -> Rect {
    job.wrap = egui::text::TextWrapping {
        max_width: max_w,
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    let g = ctx.fonts(|f| f.layout_job(job));
    let r = Rect::from_min_size(pos, g.size());
    p.galley(pos, g, T1);
    r
}

/// Single-line text clipped to width.
pub fn clip(
    ctx: &Context,
    p: &Painter,
    pos: Pos2,
    s: &str,
    font: egui::FontId,
    color: Color32,
    max_w: f32,
) -> Rect {
    job_at(ctx, p, pos, job(s, font, color, 0.0, None), max_w)
}

/// [`clip`], and a click copies the text (the cursor says so on hover).
#[allow(clippy::too_many_arguments)]
pub fn copyable(
    ctx: &Context,
    ui: &egui::Ui,
    p: &Painter,
    pos: Pos2,
    s: &str,
    font: egui::FontId,
    color: Color32,
    max_w: f32,
    id: impl std::hash::Hash,
) -> Rect {
    let r = clip(ctx, p, pos, s, font, color, max_w);
    let resp = ui.interact(r, ui.id().with(id), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::Copy);
    }
    if resp.clicked() {
        copy(ctx, s.to_string());
    }
    r
}

pub fn text_w(ctx: &Context, s: &str, font: egui::FontId) -> f32 {
    ctx.fonts(|f| f.layout_no_wrap(s.to_string(), font, T1).size().x)
}

pub fn job_w(ctx: &Context, job: egui::text::LayoutJob) -> f32 {
    ctx.fonts(|f| f.layout_job(job).size().x)
}

/// Hover/click handling for an arbitrary rect.
pub fn hit(ui: &Ui, rect: Rect, id: impl std::hash::Hash) -> Response {
    let r = ui.interact(rect, ui.id().with(id), Sense::click());
    if r.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    r
}

/// The 36x18 toggle: on = solid ink with a dark thumb right; off = outlined.
pub fn toggle(
    ui: &Ui,
    p: &Painter,
    rect: Rect,
    on: bool,
    enabled: bool,
    ink: Color32,
    id: impl std::hash::Hash,
) -> Response {
    let r = hit(ui, rect, id);
    if on {
        // On but locked (e.g. the shield while a keyboard is blocked): same shape, dimmed.
        p.rect_filled(
            rect,
            0.0,
            if enabled {
                ink
            } else {
                ink.gamma_multiply(0.45)
            },
        );
        p.rect_filled(
            Rect::from_min_size(rect.min + vec2(21.0, 3.0), vec2(12.0, 12.0)),
            0.0,
            ON_INK,
        );
    } else {
        let c = if enabled { CONTROL } else { RULE_STRONG };
        p.rect_stroke(
            rect.shrink(0.5),
            0.0,
            Stroke::new(1.0, c),
            StrokeKind::Inside,
        );
        if enabled {
            p.rect_filled(
                Rect::from_min_size(rect.min + vec2(3.0, 3.0), vec2(12.0, 12.0)),
                0.0,
                c,
            );
        }
    }
    r
}

/// Badge kind → (ink, background, swatch).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Badge {
    Clean,
    Caution,
    Danger,
    Settling,
    Held,
    Baseline,
    Unknown,
    /// Unplugged (still listed until removed).
    Disconnected,
    /// Switched off by the keyboard shield.
    SwitchedOff,
    /// Held at the quarantine gate, no driver.
    Waiting,
    /// Trusted by you (exempt from the shield).
    Trusted,
    /// Trusted until unplugged (no unique serial to remember it by).
    TrustedTemp,
}

impl Badge {
    pub fn of(level: Level) -> Badge {
        match level {
            Level::Clean => Badge::Clean,
            Level::Caution => Badge::Caution,
            Level::Danger => Badge::Danger,
            Level::Unknown => Badge::Unknown,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Badge::Clean => "CLEAN",
            Badge::Caution => "CAUTION",
            Badge::Danger => "DANGER",
            Badge::Settling => "SETTLING",
            Badge::Held => "HELD",
            Badge::Baseline => "BASELINE",
            Badge::Unknown => "READING",
            Badge::Disconnected => "DISCONNECTED",
            Badge::SwitchedOff => "SWITCHED OFF",
            Badge::Waiting => "WAITING",
            Badge::Trusted => "TRUSTED",
            Badge::TrustedTemp => "TEMP TRUSTED",
        }
    }
    pub fn ink(self) -> Color32 {
        match self {
            Badge::Clean | Badge::Trusted | Badge::TrustedTemp => MINT,
            Badge::Caution | Badge::Settling | Badge::Held | Badge::Waiting => AMBER,
            Badge::Danger | Badge::SwitchedOff => VERM,
            Badge::Baseline | Badge::Unknown => T3,
            Badge::Disconnected => T2,
        }
    }
}

/// Dithered 10x10 swatch that encodes the badge kind by density, not just colour.
pub fn swatch(cx: &mut Cx, p: &Painter, rect: Rect, kind: Badge, on_ink: bool) {
    match kind {
        Badge::Baseline | Badge::Unknown | Badge::Disconnected => {
            cx.gfx.field(cx.ctx, p, rect, Pattern::Hatch, T3, None, 1.0)
        }
        Badge::SwitchedOff => cx.gfx.field(
            cx.ctx,
            p,
            rect,
            Pattern::Bayer { m: 4, k: 10 },
            VERM,
            None,
            1.0,
        ),
        Badge::Danger => {
            let c = if on_ink { ON_INK } else { VERM };
            cx.gfx
                .field(cx.ctx, p, rect, Pattern::Bayer { m: 4, k: 6 }, c, None, 1.0)
        }
        Badge::Clean => cx.gfx.field(
            cx.ctx,
            p,
            rect,
            Pattern::Bayer { m: 4, k: 4 },
            MINT,
            None,
            1.0,
        ),
        Badge::Trusted => cx.gfx.field(
            cx.ctx,
            p,
            rect,
            Pattern::Bayer { m: 4, k: 12 },
            MINT,
            None,
            1.0,
        ),
        Badge::TrustedTemp => cx.gfx.field(
            cx.ctx,
            p,
            rect,
            Pattern::Bayer { m: 4, k: 6 },
            MINT,
            None,
            1.0,
        ),
        Badge::Caution | Badge::Settling | Badge::Held | Badge::Waiting => cx.gfx.field(
            cx.ctx,
            p,
            rect,
            Pattern::Bayer { m: 4, k: 8 },
            AMBER,
            None,
            1.0,
        ),
    }
}

/// Width of `badge` for `kind`.
pub fn badge_w(ctx: &Context, kind: Badge) -> f32 {
    job_w(ctx, caps(kind.label(), T1)) + 3.0 + 10.0 + 5.0 + 6.0
}

/// 18-px badge with a dither swatch; right-aligned at `right`. Returns its rect.
pub fn badge(cx: &mut Cx, p: &Painter, right: Pos2, kind: Badge, label: Option<&str>) -> Rect {
    let l = label.unwrap_or(kind.label());
    let w = job_w(cx.ctx, caps(l, T1)) + 3.0 + 10.0 + 5.0 + 6.0;
    let rect = Rect::from_min_size(pos2(right.x - w, right.y), vec2(w, 18.0));
    let danger = kind == Badge::Danger;
    let ink = if danger { ON_INK } else { kind.ink() };
    if danger {
        p.rect_filled(rect, 0.0, VERM);
    } else {
        let border = if matches!(kind, Badge::Baseline | Badge::Unknown | Badge::Disconnected) {
            RULE_STRONG
        } else {
            kind.ink()
        };
        p.rect_stroke(rect, 0.0, Stroke::new(1.0, border), StrokeKind::Inside);
    }
    swatch(
        cx,
        p,
        Rect::from_min_size(rect.min + vec2(3.0, 4.0), vec2(10.0, 10.0)),
        kind,
        danger,
    );
    job_at(cx.ctx, p, rect.min + vec2(18.0, 2.0), caps(l, ink), 200.0);
    rect
}

/// The 40-px verdict block in the inspector header (pixel word).
pub fn verdict_big(cx: &mut Cx, p: &Painter, right_top: Pos2, kind: Badge) -> Rect {
    let word = kind.label();
    let s = 3.0;
    let tsz = cx.gfx.ptext_size(word, s, false);
    let w = 7.0 + 18.0 + 9.0 + tsz.x + 12.0;
    let rect = Rect::from_min_size(pos2(right_top.x - w, right_top.y), vec2(w, 40.0));
    let danger = kind == Badge::Danger;
    let ink = if danger { ON_INK } else { kind.ink() };
    if danger {
        p.rect_filled(rect, 0.0, VERM);
    } else {
        p.rect_stroke(rect, 0.0, Stroke::new(1.0, kind.ink()), StrokeKind::Inside);
    }
    swatch(
        cx,
        p,
        Rect::from_min_size(rect.min + vec2(7.0, 11.0), vec2(18.0, 18.0)),
        kind,
        danger,
    );
    cx.gfx.ptext(
        cx.ctx,
        p,
        rect.min + vec2(34.0, 20.0 - tsz.y / 2.0),
        word,
        s,
        ink,
        Pt::default(),
    );
    rect
}

/// Section heading: pixel word, dotted leader, optional right note.
pub fn section(
    cx: &mut Cx,
    p: &Painter,
    pos: Pos2,
    width: f32,
    title: &str,
    note: Option<&str>,
) -> f32 {
    let r = cx.gfx.ptext(cx.ctx, p, pos, title, 2.0, T2, Pt::default());
    let mut lead_end = pos.x + width;
    if let Some(n) = note {
        let w = text_w(cx.ctx, n, uif(12.0));
        p.text(
            pos2(pos.x + width, pos.y + 7.0),
            Align2::RIGHT_CENTER,
            n,
            uif(12.0),
            T3,
        );
        lead_end -= w + 10.0;
    }
    cx.gfx.dotted_h(
        cx.ctx,
        p,
        r.max.x + 10.0,
        lead_end,
        pos.y + 8.0,
        RULE_STRONG,
    );
    24.0
}

/// Button variants.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Btn {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

pub fn button(
    cx: &mut Cx,
    ui: &Ui,
    p: &Painter,
    rect: Rect,
    label: &str,
    icon: Option<&str>,
    kind: Btn,
    id: impl std::hash::Hash,
) -> Response {
    let r = hit(ui, rect, id);
    let hov = r.hovered();
    let (fg, bg, border) = match kind {
        Btn::Primary => (GROUND, Some(if hov { Color32::WHITE } else { T1 }), None),
        Btn::Secondary => (T1, hov.then_some(RAISED), Some(CONTROL)),
        Btn::Ghost => (if hov { T1 } else { T2 }, hov.then_some(RAISED), None),
        Btn::Danger => (VERM, hov.then_some(VERM_FIELD), Some(VERM)),
    };
    if let Some(bg) = bg {
        p.rect_filled(rect, 0.0, bg);
    }
    if let Some(b) = border {
        p.rect_stroke(rect, 0.0, Stroke::new(1.0, b), StrokeKind::Inside);
    }
    let font = lbf(if rect.height() <= 28.0 { 12.0 } else { 13.0 });
    let tw = job_w(cx.ctx, job(label, font.clone(), fg, 0.02, None));
    let iw = match icon {
        Some(_) if label.is_empty() => 12.0,
        Some(_) => 12.0 + 8.0,
        None => 0.0,
    };
    let x0 = rect.center().x - (tw + iw) / 2.0;
    if let Some(i) = icon {
        cx.gfx
            .icon(cx.ctx, p, pos2(x0, rect.center().y - 6.0), i, 1.0, fg, 2);
    }
    let g = cx
        .ctx
        .fonts(|f| f.layout_job(job(label, font, fg, 0.02, None)));
    p.galley(pos2(x0 + iw, rect.center().y - g.size().y / 2.0), g, fg);
    r
}

/// Width a button needs for `label`.
pub fn button_w(ctx: &Context, label: &str, icon: bool, small: bool) -> f32 {
    let font = lbf(if small { 12.0 } else { 13.0 });
    job_w(ctx, job(label, font, T1, 0.02, None))
        + if icon { 20.0 } else { 0.0 }
        + if small { 20.0 } else { 28.0 }
}

/// Inspector tab; returns (response, width).
pub fn tab(
    ctx: &Context,
    ui: &Ui,
    p: &Painter,
    x: f32,
    y: f32,
    label: &str,
    count: Option<String>,
    on: bool,
    id: impl std::hash::Hash,
) -> (Response, f32) {
    let lw = job_w(ctx, job(label, lbf(13.0), T1, 0.02, None));
    let cw = count
        .as_ref()
        .map(|c| 6.0 + text_w(ctx, c, monof(11.0)))
        .unwrap_or(0.0);
    let w = 14.0 + lw + cw + 14.0;
    let rect = Rect::from_min_size(pos2(x, y), vec2(w, 39.0));
    let r = hit(ui, rect, id);
    let color = if on || r.hovered() { T1 } else { T2 };
    let g = ctx.fonts(|f| f.layout_job(job(label, lbf(13.0), color, 0.02, None)));
    p.galley(pos2(x + 14.0, y + 19.5 - g.size().y / 2.0), g, color);
    if let Some(c) = count {
        p.text(
            pos2(x + 14.0 + lw + 6.0, y + 20.0),
            Align2::LEFT_CENTER,
            c,
            monof(11.0),
            T3,
        );
    }
    if on {
        p.rect_filled(
            Rect::from_min_size(pos2(x + 14.0, y + 38.0), vec2(w - 28.0, 2.0)),
            0.0,
            T1,
        );
    }
    (r, w)
}

/// Key/value row with a dotted bottom rule. The label gets `label_w` (clipped with "…", full
/// name in the tooltip); the value starts after it and wraps under itself, so the two never
/// overlap. Returns the row response (click = copy) and its height (24 or more).
#[allow(clippy::too_many_arguments)]
pub fn kv(
    cx: &mut Cx,
    ui: &Ui,
    p: &Painter,
    pos: Pos2,
    width: f32,
    label_w: f32,
    k: &str,
    v: &str,
    vcolor: Color32,
    id: impl std::hash::Hash,
) -> (Response, f32) {
    let maxv = (width - label_w - 18.0).max(40.0);
    let mut vj = job(v, monof(12.0), vcolor, 0.0, Some(16.0));
    vj.wrap = egui::text::TextWrapping {
        max_width: maxv,
        max_rows: 8,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    let vg = cx.ctx.fonts(|f| f.layout_job(vj));
    let h = (vg.size().y + 8.0).max(24.0).round();
    let rect = Rect::from_min_size(pos, vec2(width, h));
    let mut r = ui.interact(rect, ui.id().with(id), Sense::click());
    let lmax = label_w - 8.0;
    let cut = text_w(cx.ctx, k, uif(12.0)) > lmax;
    if cut {
        r = r.on_hover_text(k);
    }
    if r.hovered() {
        p.rect_filled(rect.expand2(vec2(8.0, 0.0)), 0.0, RAISED);
        cx.gfx.icon(
            cx.ctx,
            p,
            pos2(rect.max.x - 14.0, rect.min.y + 6.0),
            "copy",
            1.0,
            T3,
            2,
        );
        ui.ctx().set_cursor_icon(CursorIcon::Copy);
    }
    clip(cx.ctx, p, pos2(pos.x, pos.y + 4.0), k, uif(12.0), T3, lmax);
    p.galley(pos2(pos.x + label_w, pos.y + 4.0), vg, vcolor);
    cx.gfx
        .dotted_h(cx.ctx, p, pos.x, pos.x + width, pos.y + h - 1.0, RULE);
    (r, h)
}

/// Chip: outlined, caps label + mono aside, optional 12px icon. Returns its rect.
pub fn chip(
    cx: &mut Cx,
    p: &Painter,
    pos: Pos2,
    icon: Option<&str>,
    label: &str,
    aside: &str,
    risk: bool,
) -> Rect {
    let lw = job_w(cx.ctx, caps(label, T1));
    let aw = if aside.is_empty() {
        0.0
    } else {
        7.0 + text_w(cx.ctx, aside, monof(11.0))
    };
    let iw = if icon.is_some() { 12.0 + 7.0 } else { 0.0 };
    let rect = Rect::from_min_size(pos, vec2(7.0 + iw + lw + aw + 9.0, 26.0));
    let (border, lc) = if risk {
        (VERM, VERM)
    } else {
        (RULE_STRONG, T1)
    };
    p.rect_stroke(rect, 0.0, Stroke::new(1.0, border), StrokeKind::Inside);
    let mut x = rect.min.x + 7.0;
    if let Some(i) = icon {
        cx.gfx
            .icon(cx.ctx, p, pos2(x, rect.min.y + 7.0), i, 1.0, lc, 2);
        x += 19.0;
    }
    job_at(cx.ctx, p, pos2(x, rect.min.y + 6.0), caps(label, lc), 300.0);
    if !aside.is_empty() {
        p.text(
            pos2(x + lw + 7.0, rect.min.y + 13.0),
            Align2::LEFT_CENTER,
            aside,
            monof(11.0),
            T3,
        );
    }
    rect
}

/// Little outlined tag used in the descriptor tree and on keycaps (10px Bahnschrift).
pub fn tag(
    ctx: &Context,
    p: &Painter,
    pos: Pos2,
    s: &str,
    color: Color32,
    border: Color32,
) -> Rect {
    let w = job_w(ctx, job(s, lbf(10.0), color, 0.08, None)) + 8.0;
    let rect = Rect::from_min_size(pos, vec2(w, 16.0));
    p.rect_stroke(rect, 0.0, Stroke::new(1.0, border), StrokeKind::Inside);
    job_at(
        ctx,
        p,
        pos2(pos.x + 4.0, pos.y + 1.0),
        job(s, lbf(10.0), color, 0.08, Some(14.0)),
        400.0,
    );
    rect
}

/// The small ADMIN tag (9px).
pub fn admin_tag(ctx: &Context, p: &Painter, pos: Pos2) -> Rect {
    let w = job_w(ctx, job("ADMIN", lbf(9.0), T3, 0.1, None)) + 6.0;
    let rect = Rect::from_min_size(pos, vec2(w, 14.0));
    p.rect_stroke(rect, 0.0, Stroke::new(1.0, RULE_STRONG), StrokeKind::Inside);
    job_at(
        ctx,
        p,
        pos2(pos.x + 3.0, pos.y + 1.0),
        job("ADMIN", lbf(9.0), T3, 0.1, Some(12.0)),
        100.0,
    );
    rect
}

/// Copies text to the clipboard.
pub fn copy(ctx: &Context, s: impl Into<String>) {
    ctx.copy_text(s.into());
}

pub fn icon_for_surfaces(
    r: Option<&crate::device::DeviceReport>,
    surfaces: &std::collections::BTreeSet<super::state::IfaceClassKey>,
) -> &'static str {
    use crate::engine::IfaceClass as C;
    let has = |c: C| {
        r.map(|r| r.has(c)).unwrap_or(false)
            || surfaces.contains(&super::state::IfaceClassKey::of(c))
    };
    if has(C::Keyboard) {
        "keyboard"
    } else if has(C::Network) {
        "network"
    } else if has(C::Disk) || has(C::Volume) {
        "usb"
    } else if has(C::Mouse) {
        "mouse"
    } else if has(C::SerialPort) {
        "serial"
    } else if has(C::CdRom) {
        "cdrom"
    } else if let Some(u) = r.and_then(|r| r.usb.as_ref()) {
        match (
            u.device.class,
            u.config
                .as_ref()
                .map(|c| c.interfaces.iter().map(|i| i.class).collect::<Vec<_>>())
                .unwrap_or_default(),
        ) {
            (0xE0, _) => "chip",
            (_, ifs) if ifs.contains(&0x0E) => "camera",
            (_, ifs) if ifs.contains(&0x01) => "speaker",
            _ => "plug",
        }
    } else {
        "plug"
    }
}

pub fn vsep(p: &Painter, x: f32, y0: f32, y1: f32) {
    p.vline(x + 0.5, y0..=y1, Stroke::new(1.0, RULE));
}

pub fn hsep(p: &Painter, x0: f32, x1: f32, y: f32) {
    p.hline(x0..=x1, y + 0.5, Stroke::new(1.0, RULE));
}

pub fn size(w: f32, h: f32) -> Vec2 {
    vec2(w, h)
}
