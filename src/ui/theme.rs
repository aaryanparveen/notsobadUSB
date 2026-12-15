//! Design tokens: the logo palette (docs/assets/logo.svg), type roles, spacing.

use eframe::egui::{self, Color32, FontFamily, FontId, TextFormat, text::LayoutJob};

pub const fn hex(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

pub const GROUND: Color32 = hex(0x0D0D0B);
pub const PANEL: Color32 = hex(0x141412);
pub const RAISED: Color32 = hex(0x1C1B18);
pub const SELECTED: Color32 = hex(0x262520);
pub const RULE: Color32 = hex(0x2F2E28);
pub const RULE_STRONG: Color32 = hex(0x4A473E);
pub const CONTROL: Color32 = hex(0x77725F);
pub const T1: Color32 = hex(0xECE8DC);
pub const T2: Color32 = hex(0xB4AF9F);
pub const T3: Color32 = hex(0x9A9483);
pub const T_DIS: Color32 = hex(0x5F5B50);
pub const MINT: Color32 = hex(0x5FDCA4);
pub const MINT_DIM: Color32 = hex(0x2B6049);
pub const MINT_FIELD: Color32 = hex(0x0E1411);
pub const AMBER: Color32 = hex(0xFFB224);
pub const AMBER_DIM: Color32 = hex(0x71501A);
pub const AMBER_FIELD: Color32 = hex(0x17120A);
pub const VERM: Color32 = hex(0xFF5233);
pub const VERM_DIM: Color32 = hex(0x7C2C1D);
pub const VERM_FIELD: Color32 = hex(0x1A0D0A);
pub const ASH: Color32 = hex(0x9A9483);
pub const ASH_DIM: Color32 = hex(0x3C3A33);
pub const ASH_FIELD: Color32 = hex(0x121211);
pub const ON_INK: Color32 = hex(0x0D0D0B);
pub const SCRIM: Color32 = hex(0x050504);
/// Darker partner of each state colour: the mascot's horns, its body checker and floor glow.
pub const MINT_SHADE: Color32 = hex(0x429A73);
pub const AMBER_SHADE: Color32 = hex(0xB27C19);
pub const VERM_SHADE: Color32 = hex(0xB23923);
pub const ASH_SHADE: Color32 = hex(0x6B675B);

/// Shield state → (ink, dim, field, word).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Armed,
    Hold,
    Held,
    Locked,
    Off,
}

impl Tone {
    pub fn ink(self) -> Color32 {
        match self {
            Tone::Armed => MINT,
            Tone::Hold | Tone::Held => AMBER,
            Tone::Locked => VERM,
            Tone::Off => ASH,
        }
    }
    pub fn dim(self) -> Color32 {
        match self {
            Tone::Armed => MINT_DIM,
            Tone::Hold | Tone::Held => AMBER_DIM,
            Tone::Locked => VERM_DIM,
            Tone::Off => ASH_DIM,
        }
    }
    pub fn field(self) -> Color32 {
        match self {
            Tone::Armed => MINT_FIELD,
            Tone::Hold | Tone::Held => AMBER_FIELD,
            Tone::Locked => VERM_FIELD,
            Tone::Off => ASH_FIELD,
        }
    }
    pub fn shade(self) -> Color32 {
        match self {
            Tone::Armed => MINT_SHADE,
            Tone::Hold | Tone::Held => AMBER_SHADE,
            Tone::Locked => VERM_SHADE,
            Tone::Off => ASH_SHADE,
        }
    }
    pub fn word(self) -> &'static str {
        match self {
            Tone::Armed => "ARMED",
            Tone::Hold => "HOLDING",
            Tone::Held => "HELD",
            Tone::Locked => "LOCKED",
            Tone::Off => "OFF",
        }
    }
}

// ------------------------------------------------------------------ type roles

pub fn lb() -> FontFamily {
    FontFamily::Name("lb".into())
}
pub fn mono() -> FontFamily {
    FontFamily::Name("mono".into())
}
pub fn semibold() -> FontFamily {
    FontFamily::Name("semibold".into())
}

pub fn uif(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}
pub fn ui_strong(size: f32) -> FontId {
    FontId::new(size, semibold())
}
pub fn lbf(size: f32) -> FontId {
    FontId::new(size, lb())
}
pub fn monof(size: f32) -> FontId {
    FontId::new(size, mono())
}

/// A single-format layout job with letter spacing (em) and optional line height.
pub fn job(
    text: &str,
    font: FontId,
    color: Color32,
    tracking_em: f32,
    line_height: Option<f32>,
) -> LayoutJob {
    let mut j = LayoutJob::default();
    let size = font.size;
    j.append(
        text,
        0.0,
        TextFormat {
            font_id: font,
            color,
            extra_letter_spacing: tracking_em * size,
            line_height,
            ..Default::default()
        },
    );
    j
}

/// Bahnschrift caps label: 11/14, +0.08em, upper-case.
pub fn caps(text: &str, color: Color32) -> LayoutJob {
    job(&text.to_uppercase(), lbf(11.0), color, 0.08, Some(14.0))
}

/// Metric label: Bahnschrift 10/12, +0.10em, upper-case.
pub fn micro(text: &str, color: Color32) -> LayoutJob {
    job(&text.to_uppercase(), lbf(10.0), color, 0.10, Some(12.0))
}

/// Loads Windows fonts at runtime (no font files are bundled or downloaded).
pub fn install_fonts(ctx: &egui::Context) {
    let dir = std::env::var_os("WINDIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "C:\\Windows".into())
        .join("Fonts");
    let load = |f: &str| std::fs::read(dir.join(f)).ok();
    let mut fonts = egui::FontDefinitions::default();
    let mut add = |key: &str, file: &str, family: FontFamily, primary: bool| {
        if let Some(bytes) = load(file) {
            fonts.font_data.insert(
                key.into(),
                std::sync::Arc::new(egui::FontData::from_owned(bytes)),
            );
            let list = fonts.families.entry(family).or_default();
            if primary {
                list.insert(0, key.into());
            } else {
                list.push(key.into());
            }
            true
        } else {
            false
        }
    };
    add("segoe", "segoeui.ttf", FontFamily::Proportional, true);
    let has_sb = add("segoe-sb", "seguisb.ttf", semibold(), true);
    if !has_sb {
        add("segoe-sb2", "segoeuib.ttf", semibold(), true);
    }
    add("bahn", "bahnschrift.ttf", lb(), true);
    add("cascadia", "CascadiaMono.ttf", mono(), true);
    add("consolas", "consola.ttf", mono(), false);
    add("segoe-sym", "seguisym.ttf", FontFamily::Proportional, false);
    // Every named family falls back to Segoe UI and then egui's defaults (no tofu).
    let prop = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    for fam in [lb(), mono(), semibold()] {
        let list = fonts.families.entry(fam).or_default();
        for d in &prop {
            if !list.contains(d) {
                list.push(d.clone());
            }
        }
    }
    ctx.set_fonts(fonts);
}

/// egui visuals matched to the palette (for the few stock widgets we use: scroll bars, text edits).
pub fn install_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    let v = &mut style.visuals;
    *v = egui::Visuals::dark();
    v.panel_fill = GROUND;
    v.window_fill = PANEL;
    v.extreme_bg_color = GROUND;
    v.faint_bg_color = PANEL;
    v.override_text_color = Some(T1);
    v.selection.bg_fill = SELECTED;
    v.selection.stroke = egui::Stroke::new(1.0, T1);
    v.hyperlink_color = T1;
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = egui::CornerRadius::ZERO;
        w.bg_stroke = egui::Stroke::new(1.0, RULE);
    }
    v.widgets.inactive.bg_fill = RAISED;
    v.widgets.inactive.weak_bg_fill = RAISED;
    v.widgets.hovered.bg_fill = SELECTED;
    v.widgets.hovered.weak_bg_fill = SELECTED;
    v.widgets.active.bg_fill = SELECTED;
    v.window_corner_radius = egui::CornerRadius::ZERO;
    v.menu_corner_radius = egui::CornerRadius::ZERO;
    v.window_shadow = egui::Shadow::NONE;
    v.popup_shadow = egui::Shadow::NONE;
    style.spacing.scroll = egui::style::ScrollStyle::thin();
    style.spacing.item_spacing = egui::vec2(8.0, 4.0);
    style.interaction.selectable_labels = false;
    ctx.set_style(style);
}
