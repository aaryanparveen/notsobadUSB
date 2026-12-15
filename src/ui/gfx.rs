//! Dither and pixel-art renderer.
//!
//! Every dither is a Bayer threshold evaluated per *device* pixel, anchored to the window
//! origin, exactly like the design mockup. Patterns are tiny repeating textures (NEAREST,
//! REPEAT) so a full-width dithered band costs one quad. Pixel text and icons are rendered
//! once into cached textures at the current DPI.

use std::collections::HashMap;

use eframe::egui::{self, Color32, ColorImage, Context, Painter, Pos2, Rect, Shape, TextureHandle, TextureOptions, Vec2, pos2, vec2};

use super::pixdata::{glyph, icon};

const NEAREST_REPEAT: TextureOptions = TextureOptions {
    magnification: egui::TextureFilter::Nearest,
    minification: egui::TextureFilter::Nearest,
    wrap_mode: egui::TextureWrapMode::Repeat,
    mipmap_mode: None,
};

pub fn bayer(n: usize) -> Vec<Vec<u8>> {
    if n <= 1 {
        return vec![vec![0]];
    }
    let h = n / 2;
    let s = bayer(h);
    let o = [[0u8, 2], [3, 1]];
    (0..n)
        .map(|y| (0..n).map(|x| 4 * s[y % h][x % h] + o[if y < h { 0 } else { 1 }][if x < h { 0 } else { 1 }]).collect())
        .collect()
}

thread_local! {
    static BM: [Vec<Vec<u8>>; 4] = [bayer(1), bayer(2), bayer(4), bayer(8)];
}

/// Is the cell lit for matrix size `m` (2, 4, 8) at threshold `k` (0..=m*m)?
#[inline]
pub fn lit(m: usize, k: u32, cx: i64, cy: i64) -> bool {
    let idx = match m {
        2 => 1,
        4 => 2,
        8 => 3,
        _ => 2,
    };
    let m = m as i64;
    BM.with(|b| (b[idx][cy.rem_euclid(m) as usize][cx.rem_euclid(m) as usize] as u32) < k)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Pattern {
    Bayer { m: u8, k: u8 },
    /// Diagonal hatch: every 4th diagonal.
    Hatch,
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct TileKey {
    pat: Pattern,
    fg: [u8; 4],
    bg: [u8; 4],
    cell_px: u16,
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct BitmapKey {
    what: String,
    u: u16,
    color: [u8; 4],
    bg: [u8; 4],
    shadow: [u8; 4],
    shk: u8,
    fill: (u8, u8),
    fk: u8,
    dk: u8,
}

/// Options for pixel text.
#[derive(Clone, Copy, Default)]
pub struct Pt {
    /// Dithered drop shadow one pixel down-right: (colour, Bayer-4 threshold).
    pub shadow: Option<(Color32, u8)>,
    /// Draw glyph ink through a dither: (matrix, threshold).
    pub fill: Option<(u8, u8)>,
    /// First `dk` characters drawn at 50% (the "GOOD" in NOTSOBADUSB).
    pub dk: u8,
}

pub struct Gfx {
    tiles: HashMap<TileKey, TextureHandle>,
    bitmaps: HashMap<BitmapKey, (TextureHandle, [usize; 2])>,
    ppp: f32,
}

impl Default for Gfx {
    fn default() -> Self {
        Gfx { tiles: HashMap::new(), bitmaps: HashMap::new(), ppp: 1.0 }
    }
}

fn rgba(c: Color32) -> [u8; 4] {
    c.to_array()
}

/// Snap a rect to the device-pixel grid.
pub fn snap(r: Rect, ppp: f32) -> Rect {
    Rect::from_min_max(
        pos2((r.min.x * ppp).round() / ppp, (r.min.y * ppp).round() / ppp),
        pos2((r.max.x * ppp).round() / ppp, (r.max.y * ppp).round() / ppp),
    )
}

impl Gfx {
    /// Call once per frame; drops caches when the DPI changes.
    pub fn begin(&mut self, ctx: &Context) {
        let ppp = ctx.pixels_per_point();
        if (ppp - self.ppp).abs() > 0.001 {
            self.tiles.clear();
            self.bitmaps.clear();
            self.ppp = ppp;
        }
        if self.bitmaps.len() > 600 {
            self.bitmaps.clear();
        }
    }

    pub fn ppp(&self) -> f32 {
        self.ppp
    }

    fn tile(&mut self, ctx: &Context, pat: Pattern, fg: Color32, bg: Option<Color32>, cell_dip: f32) -> (TextureHandle, f32) {
        let cell_px = ((cell_dip * self.ppp).round() as u16).max(1);
        let key = TileKey { pat, fg: rgba(fg), bg: rgba(bg.unwrap_or(Color32::TRANSPARENT)), cell_px };
        let m = match pat {
            Pattern::Bayer { m, .. } => m as usize,
            Pattern::Hatch => 4,
        };
        let size = m * cell_px as usize;
        let tex = self
            .tiles
            .entry(key)
            .or_insert_with(|| {
                let mut img = ColorImage::new([size, size], vec![bg.unwrap_or(Color32::TRANSPARENT); size * size]);
                for y in 0..size {
                    for x in 0..size {
                        let (cx, cy) = ((x / cell_px as usize) as i64, (y / cell_px as usize) as i64);
                        let on = match pat {
                            Pattern::Bayer { m, k } => lit(m as usize, k as u32, cx, cy),
                            Pattern::Hatch => (cx + cy).rem_euclid(4) == 0,
                        };
                        if on {
                            img.pixels[y * size + x] = fg;
                        }
                    }
                }
                ctx.load_texture(format!("tile{pat:?}{size}"), img, NEAREST_REPEAT)
            })
            .clone();
        (tex, size as f32)
    }

    /// Fills `rect` with a dither pattern anchored to the window origin.
    pub fn field(&mut self, ctx: &Context, painter: &Painter, rect: Rect, pat: Pattern, fg: Color32, bg: Option<Color32>, cell_dip: f32) {
        if rect.width() <= 0.0 || rect.height() <= 0.0 {
            return;
        }
        if let Pattern::Bayer { m, k } = pat {
            if k == 0 && bg.is_none() {
                return;
            }
            if k as u32 >= (m as u32) * (m as u32) {
                painter.rect_filled(snap(rect, self.ppp), 0.0, fg);
                return;
            }
        }
        let (tex, t) = self.tile(ctx, pat, fg, bg, cell_dip);
        let r = snap(rect, self.ppp);
        let p = self.ppp;
        let uv = Rect::from_min_max(pos2(r.min.x * p / t, r.min.y * p / t), pos2(r.max.x * p / t, r.max.y * p / t));
        painter.add(Shape::image(tex.id(), r, uv, Color32::WHITE));
    }

    /// Bayer-4 field shorthand.
    pub fn dither(&mut self, ctx: &Context, painter: &Painter, rect: Rect, k: u8, fg: Color32) {
        self.field(ctx, painter, rect, Pattern::Bayer { m: 4, k }, fg, None, 1.0);
    }

    /// A 1-px dotted horizontal rule (the "leader" between a heading and its note).
    pub fn dotted_h(&mut self, ctx: &Context, painter: &Painter, x0: f32, x1: f32, y: f32, color: Color32) {
        self.field(ctx, painter, Rect::from_min_max(pos2(x0, y), pos2(x1, y + 1.0 / self.ppp)), Pattern::Bayer { m: 2, k: 2 }, color, None, 1.0);
    }

    fn bitmap(&mut self, ctx: &Context, key: BitmapKey, build: impl FnOnce() -> ColorImage) -> (TextureHandle, [usize; 2]) {
        self.bitmaps
            .entry(key.clone())
            .or_insert_with(|| {
                let img = build();
                let size = img.size;
                (ctx.load_texture(format!("bm{}", key.what), img, TextureOptions::NEAREST), size)
            })
            .clone()
    }

    fn draw_bitmap(&self, painter: &Painter, pos: Pos2, tex: &TextureHandle, size: [usize; 2]) -> Rect {
        let p = self.ppp;
        let min = pos2((pos.x * p).round() / p, (pos.y * p).round() / p);
        let r = Rect::from_min_size(min, vec2(size[0] as f32 / p, size[1] as f32 / p));
        painter.add(Shape::image(tex.id(), r, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), Color32::WHITE));
        r
    }

    /// Size of pixel text at scale `s` (DIP per font pixel).
    pub fn ptext_size(&self, text: &str, s: f32, shadow: bool) -> Vec2 {
        let u = (s * self.ppp).round().max(1.0);
        let (cols, _) = text_mask(text);
        let sh = if shadow { 1.0 } else { 0.0 };
        vec2((cols as f32 + sh) * u / self.ppp, (7.0 + sh) * u / self.ppp)
    }

    /// Draws THRESHOLD 5x7 pixel text with its top-left at `pos`.
    pub fn ptext(&mut self, ctx: &Context, painter: &Painter, pos: Pos2, text: &str, s: f32, color: Color32, o: Pt) -> Rect {
        let u = ((s * self.ppp).round() as usize).max(1);
        let key = BitmapKey {
            what: format!("t:{text}"),
            u: u as u16,
            color: rgba(color),
            bg: [0; 4],
            shadow: o.shadow.map(|s| rgba(s.0)).unwrap_or([0; 4]),
            shk: o.shadow.map(|s| s.1).unwrap_or(0),
            fill: o.fill.unwrap_or((0, 0)),
            fk: 0,
            dk: o.dk,
        };
        let (tex, size) = self.bitmap(ctx, key, || {
            let (cols, mask) = text_mask(text);
            let sh = o.shadow.is_some() as usize;
            let (w, h) = ((cols + sh) * u, (7 + sh) * u);
            let mut img = ColorImage::new([w, h], vec![Color32::TRANSPARENT; w * h]);
            let mut block = |gx: usize, gy: usize, c: Color32, dither: Option<(u8, u8)>| {
                for y in gy * u..gy * u + u {
                    for x in gx * u..gx * u + u {
                        if let Some((m, k)) = dither {
                            if !lit(m as usize, k as u32, x as i64, y as i64) {
                                continue;
                            }
                        }
                        if x < w && y < h {
                            img.pixels[y * w + x] = c;
                        }
                    }
                }
            };
            if let Some((sc, sk)) = o.shadow {
                for &(gx, gy, _) in &mask {
                    block(gx + 1, gy + 1, sc, Some((4, sk)));
                }
            }
            for &(gx, gy, ci) in &mask {
                let d = if (ci as u8) < o.dk { Some((2, 2)) } else { o.fill };
                block(gx, gy, color, d);
            }
            img
        });
        self.draw_bitmap(painter, pos, &tex, size)
    }

    /// Draws a 12x12 pixel icon; `+` pixels are drawn through a 2x2 threshold `fk`.
    pub fn icon(&mut self, ctx: &Context, painter: &Painter, pos: Pos2, name: &str, s: f32, color: Color32, fk: u8) -> Rect {
        let u = ((s * self.ppp).round() as usize).max(1);
        let key = BitmapKey { what: format!("i:{name}"), u: u as u16, color: rgba(color), bg: [0; 4], shadow: [0; 4], shk: 0, fill: (0, 0), fk, dk: 0 };
        let (tex, size) = self.bitmap(ctx, key, || {
            let rows = icon(name);
            let (w, h) = (12 * u, 12 * u);
            let mut img = ColorImage::new([w, h], vec![Color32::TRANSPARENT; w * h]);
            for (gy, row) in rows.iter().enumerate() {
                for (gx, ch) in row.bytes().enumerate() {
                    let on = match ch {
                        b'#' => true,
                        b'+' => lit(2, fk as u32, gx as i64, gy as i64),
                        _ => false,
                    };
                    if !on {
                        continue;
                    }
                    for y in gy * u..gy * u + u {
                        for x in gx * u..gx * u + u {
                            img.pixels[y * w + x] = color;
                        }
                    }
                }
            }
            img
        });
        self.draw_bitmap(painter, pos, &tex, size)
    }

    pub fn icon_size(&self, s: f32) -> f32 {
        12.0 * (s * self.ppp).round().max(1.0) / self.ppp
    }
}

/// Glyph pixel positions (x, y, char index) and total columns for `text`.
fn text_mask(text: &str) -> (usize, Vec<(usize, usize, usize)>) {
    let mut out = Vec::new();
    let mut x0 = 0usize;
    for (i, ch) in text.chars().enumerate() {
        if i > 0 {
            x0 += 1;
        }
        let g = glyph(ch.to_ascii_uppercase());
        for (ry, row) in g.iter().enumerate() {
            for (rx, b) in row.bytes().enumerate() {
                if b == b'#' {
                    out.push((x0 + rx, ry, i));
                }
            }
        }
        x0 += g.first().map(|r| r.len()).unwrap_or(3);
    }
    (x0, out)
}

/// RGBA icon for the window/taskbar (shield glyph, `size` px).
pub fn app_icon(size: usize, color: Color32) -> egui::IconData {
    let rows = icon("shield");
    let u = (size / 12).max(1);
    let off = (size - 12 * u) / 2;
    let mut rgba = vec![0u8; size * size * 4];
    for (gy, row) in rows.iter().enumerate() {
        for (gx, ch) in row.bytes().enumerate() {
            let on = match ch {
                b'#' => true,
                b'+' => lit(2, 1, gx as i64, gy as i64),
                _ => false,
            };
            if !on {
                continue;
            }
            for y in 0..u {
                for x in 0..u {
                    let (px, py) = (off + gx * u + x, off + gy * u + y);
                    let i = (py * size + px) * 4;
                    rgba[i..i + 4].copy_from_slice(&color.to_array());
                }
            }
        }
    }
    egui::IconData { rgba, width: size as u32, height: size as u32 }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bayer4_is_a_permutation() {
        let b = bayer(4);
        let mut v: Vec<u8> = b.into_iter().flatten().collect();
        v.sort();
        assert_eq!(v, (0..16).collect::<Vec<u8>>());
    }
    #[test]
    fn threshold_density() {
        let n = (0..16).filter(|i| lit(4, 6, i % 4, i / 4)).count();
        assert_eq!(n, 6);
    }
}
