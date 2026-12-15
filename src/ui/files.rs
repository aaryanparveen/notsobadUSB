//! The Files tab: a stick's (or SSD's, phone's, CD's) file system as the capture read it,
//! browsable like Explorer, without Windows ever mounting it. Volumes (hidden partitions too)
//! along the top, a breadcrumb, the folder's entries with their size, time, attributes and
//! flags, and everything known about the selected entry below.

use super::state::{AvVerdict, CapFile, CaptureView};
use super::theme::*;
use super::widgets::{self, Cx};
use eframe::egui::{self, Align2, Painter, Rect, Sense, Ui, pos2, vec2};
use std::collections::{BTreeSet, HashMap};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum SortBy {
    #[default]
    Name,
    Size,
    Modified,
}

/// What the Files tab shows right now (per app; reset when another device is selected).
#[derive(Default)]
pub struct FilesView {
    device: String,
    pub volume: Option<(u16, usize)>,
    /// The folder shown: "" is the volume's root, else "\dir\sub".
    pub dir: String,
    pub selected: Option<String>,
    pub query: String,
    pub focus: bool,
    pub hide_deleted: bool,
    pub hide_hidden: bool,
    pub sort: SortBy,
    pub descending: bool,
    index: Option<Index>,
}

/// Folder -> its entries (indices into the file list), plus folders that only exist as
/// parents of other entries. Rebuilt when the listing or the volume changes.
struct Index {
    key: (usize, usize, (u16, usize)),
    children: HashMap<String, Vec<usize>>,
    implied: HashMap<String, BTreeSet<String>>,
}

fn parent(path: &str) -> &str {
    match path.rfind('\\') {
        Some(0) | None => "",
        Some(i) => &path[..i],
    }
}

fn leaf(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

fn build(files: &[CapFile], vol: (u16, usize)) -> Index {
    let mut children: HashMap<String, Vec<usize>> = HashMap::new();
    let mut implied: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut explicit_dirs: BTreeSet<&str> = BTreeSet::new();
    for (i, f) in files.iter().enumerate() {
        if (f.unit, f.volume) != vol {
            continue;
        }
        if f.dir {
            explicit_dirs.insert(f.path.as_str());
        }
        children
            .entry(parent(&f.path).to_string())
            .or_default()
            .push(i);
        // Every ancestor exists as a folder, listed or not.
        let mut p = parent(&f.path);
        while !p.is_empty() {
            let up = parent(p);
            implied
                .entry(up.to_string())
                .or_default()
                .insert(p.to_string());
            p = up;
        }
    }
    for set in implied.values_mut() {
        set.retain(|d| !explicit_dirs.contains(d.as_str()));
    }
    Index {
        key: (files.as_ptr() as usize, files.len(), vol),
        children,
        implied,
    }
}

/// What a flag means, in a sentence.
pub fn explain(flag: &str) -> &'static str {
    match flag {
        "executable" => "runs as a program",
        "script" => "runs as a script (batch, PowerShell, VBScript, JScript, HTA)",
        "shortcut" => "a shortcut: opening it runs whatever it points to (how LNK worms spread)",
        "autorun" => "autorun.inf or desktop.ini: tells Windows what to show or run",
        "double-extension" => "named like a document, but its last extension is a program's",
        "rtl-override" => "its name has a right-to-left override, so its end reads backwards",
        "hidden-dir" => "a hidden or system folder at the root (worms hide your files in one)",
        "ads" => "an alternate data stream: content attached to a file that Explorer never shows",
        "zone-id" => "the 'downloaded from the internet' marker",
        "deleted" => "deleted, but its entry is still on the stick",
        "hidden-partition" => "on a partition Windows hides or gives no letter",
        "hidden-in-metafile" => "filed under an NTFS system file, where Explorer wouldn't look",
        "index-only" => "only in the root folder's index, not in the file records",
        "fat-ambiguous" => "on a FAT volume other systems would read differently than Windows",
        "odd-time" => "its timestamps look forged",
        "alt-name" => {
            "Linux and macOS show it under another name (Rock Ridge); Windows shows this one"
        }
        _ => "",
    }
}

fn attrs_words(a: &str) -> String {
    let w: Vec<&str> = a
        .chars()
        .filter_map(|c| match c {
            'R' => Some("read-only"),
            'H' => Some("hidden"),
            'S' => Some("system"),
            'A' => Some("archive"),
            'D' => Some("folder"),
            'C' => Some("compressed"),
            'E' => Some("encrypted"),
            'T' => Some("temporary"),
            'O' => Some("offline"),
            'P' => Some("reparse point"),
            'L' => Some("sparse"),
            _ => None,
        })
        .collect();
    w.join(", ")
}

const INFO: [&str; 4] = ["zone-id", "deleted", "hidden-partition", "alt-name"];

fn risky(f: &CapFile) -> bool {
    f.flags.iter().any(|x| !INFO.contains(&x.as_str()))
}

/// One clickable line of text; returns whether it was clicked.
fn link(
    ui: &Ui,
    p: &Painter,
    at: egui::Pos2,
    text: &str,
    color: egui::Color32,
    id: impl std::hash::Hash,
) -> (bool, f32) {
    let g = ui.fonts(|f| f.layout_no_wrap(text.to_string(), monof(12.0), color));
    let w = g.size().x;
    let r = Rect::from_min_size(at, vec2(w, 18.0));
    let resp = ui.interact(r, ui.id().with(id), Sense::click());
    let c = if resp.hovered() { T1 } else { color };
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    p.text(
        at + vec2(0.0, 9.0),
        Align2::LEFT_CENTER,
        text,
        monof(12.0),
        c,
    );
    (resp.clicked(), w)
}

/// Draws the tab; returns its height.
pub fn tab(
    cx: &mut Cx,
    ui: &mut Ui,
    p: &Painter,
    a: Rect,
    id: &str,
    cap: Option<&CaptureView>,
    v: &mut FilesView,
) -> f32 {
    let x0 = a.min.x + 24.0;
    let w = (a.width() - 48.0).max(300.0);
    let mut y = a.min.y + 16.0;
    if v.device != id {
        *v = FilesView {
            device: id.to_string(),
            ..Default::default()
        };
    }
    let Some(cap) = cap.filter(|c| !c.volumes.is_empty() || !c.files.is_empty()) else {
        let mut j = job(
            "Nothing read from this device yet. Capture reads a held stick, SSD, phone or CD with read-only commands (nothing is mounted); its files show up here.",
            uif(13.0),
            T3,
            0.0,
            Some(18.0),
        );
        j.wrap.max_width = w;
        let g = cx.ctx.fonts(|f| f.layout_job(j));
        let h = g.size().y;
        p.galley(pos2(x0, y), g, T3);
        return h + 40.0;
    };

    // ---- volumes
    let mut vols: Vec<(u16, usize, String, bool)> = cap
        .volumes
        .iter()
        .map(|vl| {
            let size = cap
                .disks
                .iter()
                .find(|d| d.unit == vl.unit)
                .map(|d| {
                    crate::win::human_bytes(vl.sectors.saturating_mul(d.block_size.max(512) as u64))
                })
                .unwrap_or_default();
            let label = if vl.label.is_empty() {
                String::new()
            } else {
                format!(" \"{}\"", vl.label)
            };
            (
                vl.unit,
                vl.index,
                format!("{}{label} {size}", vl.fs),
                vl.hidden,
            )
        })
        .collect();
    // Entries on a volume the listing never described (a phone's storage, say).
    for f in cap.files.iter() {
        if !vols
            .iter()
            .any(|(l, i, _, _)| (*l, *i) == (f.unit, f.volume))
        {
            vols.push((f.unit, f.volume, format!("volume {}", f.volume), false));
        }
    }
    if v.volume.is_none() || !vols.iter().any(|(l, i, _, _)| Some((*l, *i)) == v.volume) {
        v.volume = vols.first().map(|(l, i, _, _)| (*l, *i));
    }
    let mut x = x0;
    for (l, i, text, hidden) in &vols {
        let label = if *hidden {
            format!("HIDDEN · {text}")
        } else {
            text.clone()
        };
        let bw = widgets::text_w(cx.ctx, &label, monof(11.5)) + 20.0;
        if x + bw > x0 + w {
            x = x0;
            y += 30.0;
        }
        let r = Rect::from_min_size(pos2(x, y), vec2(bw, 24.0));
        let on = v.volume == Some((*l, *i));
        let resp = ui.interact(r, ui.id().with(("vol", l, i)), Sense::click());
        p.rect_filled(r, 0.0, if on { RAISED } else { PANEL });
        if on || resp.hovered() {
            p.rect_stroke(
                r,
                0.0,
                egui::Stroke::new(1.0, if *hidden { AMBER } else { T2 }),
                egui::StrokeKind::Inside,
            );
        }
        p.text(
            r.center(),
            Align2::CENTER_CENTER,
            &label,
            monof(11.5),
            if *hidden {
                AMBER
            } else if on {
                T1
            } else {
                T2
            },
        );
        if resp.clicked() {
            v.volume = Some((*l, *i));
            v.dir.clear();
            v.selected = None;
        }
        x += bw + 8.0;
    }
    y += 34.0;
    let Some(vol) = v.volume else {
        return y - a.min.y;
    };

    // ---- index for this volume
    let files: &[CapFile] = &cap.files;
    let key = (files.as_ptr() as usize, files.len(), vol);
    if v.index.as_ref().is_none_or(|i| i.key != key) {
        v.index = Some(build(files, vol));
    }
    let idx = v.index.as_ref().expect("built above");

    // ---- breadcrumb, switches, search
    let mut bx = x0;
    let (c0, w0) = link(
        ui,
        p,
        pos2(bx, y),
        "\\",
        if v.dir.is_empty() { T1 } else { T2 },
        "crumb-root",
    );
    if c0 {
        v.dir.clear();
        v.selected = None;
    }
    bx += w0 + 6.0;
    let parts: Vec<String> = v
        .dir
        .split('\\')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let mut acc = String::new();
    for (n, part) in parts.iter().enumerate() {
        acc.push('\\');
        acc.push_str(part);
        let shown = super::inspector::shown_path(&format!("\\{part}"));
        let shown = shown.trim_start_matches('\\');
        let (c, wd) = link(
            ui,
            p,
            pos2(bx, y),
            shown,
            if n + 1 == parts.len() { T1 } else { T2 },
            ("crumb", n),
        );
        if c {
            v.dir = acc.clone();
            v.selected = None;
        }
        bx += wd + 4.0;
        p.text(
            pos2(bx, y + 9.0),
            Align2::LEFT_CENTER,
            "\\",
            monof(12.0),
            T3,
        );
        bx += 10.0;
    }
    // Switches and search at the right.
    let sw = 220.0;
    let sr = Rect::from_min_size(pos2(x0 + w - sw, y - 4.0), vec2(sw, 26.0));
    let te = ui.put(
        sr,
        egui::TextEdit::singleline(&mut v.query)
            .hint_text("Find on this volume (Ctrl+F)")
            .font(monof(12.0))
            .frame(true),
    );
    if v.focus {
        te.request_focus();
        v.focus = false;
    }
    let mut tx = sr.min.x - 12.0;
    for (label, flag) in [("hidden", 0u8), ("deleted", 1u8)] {
        let on = if flag == 0 {
            !v.hide_hidden
        } else {
            !v.hide_deleted
        };
        let text = format!("{} {label}", if on { "■" } else { "□" });
        let tw = widgets::text_w(cx.ctx, &text, monof(11.5));
        let r = Rect::from_min_size(pos2(tx - tw, y), vec2(tw, 18.0));
        let resp = ui.interact(r, ui.id().with(("sw", flag)), Sense::click());
        p.text(
            r.left_center(),
            Align2::LEFT_CENTER,
            &text,
            monof(11.5),
            if resp.hovered() { T1 } else { T2 },
        );
        if resp.clicked() {
            if flag == 0 {
                v.hide_hidden = !v.hide_hidden;
            } else {
                v.hide_deleted = !v.hide_deleted;
            }
        }
        tx -= tw + 16.0;
    }
    y += 30.0;

    // ---- the rows: this folder, or every match on the volume
    let q = v.query.trim().to_lowercase();
    let visible = |f: &CapFile| {
        (!v.hide_deleted || !f.deleted) && (!v.hide_hidden || !(f.hidden || f.system))
    };
    let mut rows: Vec<Row> = Vec::new();
    if q.is_empty() {
        if let Some(dirs) = idx.implied.get(&v.dir) {
            for d in dirs {
                rows.push(Row::Implied(d.clone()));
            }
        }
        for &i in idx.children.get(&v.dir).map(Vec::as_slice).unwrap_or(&[]) {
            if visible(&files[i]) {
                rows.push(Row::File(i));
            }
        }
    } else {
        for vals in idx.children.values() {
            for &i in vals {
                if visible(&files[i]) && files[i].path.to_lowercase().contains(&q) {
                    rows.push(Row::File(i));
                }
            }
        }
    }
    let name_of = |r: &Row| -> String {
        match r {
            Row::Implied(d) => leaf(d).to_lowercase(),
            Row::File(i) => {
                if q.is_empty() {
                    leaf(&files[*i].path).to_lowercase()
                } else {
                    files[*i].path.to_lowercase()
                }
            }
        }
    };
    let is_dir = |r: &Row| match r {
        Row::Implied(_) => true,
        Row::File(i) => files[*i].dir,
    };
    rows.sort_by(|a2, b2| {
        is_dir(b2).cmp(&is_dir(a2)).then_with(|| {
            let o = match v.sort {
                SortBy::Name => name_of(a2).cmp(&name_of(b2)),
                SortBy::Size => size_of(files, a2).cmp(&size_of(files, b2)),
                SortBy::Modified => mod_of(files, a2).cmp(mod_of(files, b2)),
            };
            if v.descending { o.reverse() } else { o }
        })
    });
    let total = rows.len();
    rows.truncate(2000);

    // Column header (click to sort).
    let (cw_size, cw_mod, cw_attr) = (84.0, 124.0, 56.0);
    let cx_attr = x0 + w - cw_attr;
    let cx_mod = cx_attr - cw_mod - 8.0;
    let cx_size = cx_mod - cw_size - 8.0;
    let flags_x = x0 + (w * 0.45).max(220.0);
    for (label, sort, at, right) in [
        ("NAME", Some(SortBy::Name), x0 + 22.0, false),
        ("FLAGS", None, flags_x, false),
        ("SIZE", Some(SortBy::Size), cx_size + cw_size, true),
        ("MODIFIED", Some(SortBy::Modified), cx_mod + cw_mod, true),
        ("ATTR", None, cx_attr + cw_attr, true),
    ] {
        let arrow = match sort {
            Some(s) if s == v.sort => {
                if v.descending {
                    " ▾"
                } else {
                    " ▴"
                }
            }
            _ => "",
        };
        let text = format!("{label}{arrow}");
        let tw = widgets::text_w(cx.ctx, &text, lbf(10.5));
        let pos = if right { pos2(at - tw, y) } else { pos2(at, y) };
        let r = Rect::from_min_size(pos, vec2(tw, 16.0));
        if let Some(s) = sort {
            let resp = ui.interact(r, ui.id().with(("sort", label)), Sense::click());
            if resp.clicked() {
                if v.sort == s {
                    v.descending = !v.descending;
                } else {
                    v.sort = s;
                    v.descending = false;
                }
            }
        }
        p.text(r.left_center(), Align2::LEFT_CENTER, &text, lbf(10.5), T3);
    }
    y += 20.0;
    p.rect_filled(Rect::from_min_size(pos2(x0, y), vec2(w, 1.0)), 0.0, RULE);
    y += 4.0;

    if !v.dir.is_empty() && q.is_empty() {
        let r = Rect::from_min_size(pos2(x0, y), vec2(w, 22.0));
        let resp = ui.interact(r, ui.id().with("up"), Sense::click());
        if resp.hovered() {
            p.rect_filled(r, 0.0, RAISED);
        }
        p.text(
            pos2(x0 + 22.0, y + 11.0),
            Align2::LEFT_CENTER,
            "..",
            monof(12.0),
            T2,
        );
        if resp.clicked() {
            v.dir = parent(&v.dir).to_string();
            v.selected = None;
        }
        y += 22.0;
    }
    if rows.is_empty() {
        p.text(
            pos2(x0 + 22.0, y + 11.0),
            Align2::LEFT_CENTER,
            if q.is_empty() {
                "empty folder"
            } else {
                "no match"
            },
            uif(12.5),
            T3,
        );
        y += 24.0;
    }
    let mut enter: Option<String> = None;
    let mut select: Option<String> = None;
    for (n, row) in rows.iter().enumerate() {
        let r = Rect::from_min_size(pos2(x0, y), vec2(w, 22.0));
        let resp = ui.interact(r, ui.id().with(("row", n, &v.dir)), Sense::click());
        let (path, dir) = match row {
            Row::Implied(d) => (d.clone(), true),
            Row::File(i) => (files[*i].path.clone(), files[*i].dir),
        };
        let sel = v.selected.as_deref() == Some(path.as_str());
        if sel {
            p.rect_filled(r, 0.0, RAISED);
        } else if resp.hovered() {
            p.rect_filled(r, 0.0, PANEL);
        }
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let f = match row {
            Row::File(i) => Some(&files[*i]),
            Row::Implied(_) => None,
        };
        let bad = f.is_some_and(risky);
        let dim = f.is_some_and(|f| f.deleted || f.hidden || f.system);
        let col = if bad {
            VERM
        } else if dim {
            T3
        } else {
            T1
        };
        p.text(
            pos2(x0 + 4.0, y + 11.0),
            Align2::LEFT_CENTER,
            if dir { "▸" } else { "·" },
            monof(12.0),
            if dir { AMBER } else { T3 },
        );
        let mut name = if q.is_empty() {
            super::inspector::shown_path(&format!("\\{}", leaf(&path)))
                .trim_start_matches('\\')
                .to_string()
        } else {
            super::inspector::shown_path(&path)
        };
        if dir {
            name.push('\\');
        }
        if f.is_some_and(|f| f.deleted) {
            name.push_str("  (deleted)");
        }
        widgets::clip(
            cx.ctx,
            p,
            pos2(x0 + 22.0, y + 4.0),
            &name,
            monof(12.0),
            col,
            flags_x - x0 - 30.0,
        );
        if let Some(f) = f {
            let flags = f.flags.join(" · ");
            widgets::clip(
                cx.ctx,
                p,
                pos2(flags_x, y + 5.0),
                &flags,
                monof(11.0),
                if bad { VERM } else { T3 },
                cx_size - flags_x - 8.0,
            );
            if !f.dir {
                p.text(
                    pos2(cx_size + cw_size, y + 11.0),
                    Align2::RIGHT_CENTER,
                    crate::win::human_bytes(f.size),
                    monof(11.5),
                    T2,
                );
            }
            p.text(
                pos2(cx_mod + cw_mod, y + 11.0),
                Align2::RIGHT_CENTER,
                &f.modified,
                monof(11.5),
                T3,
            );
            p.text(
                pos2(cx_attr + cw_attr, y + 11.0),
                Align2::RIGHT_CENTER,
                &f.attrs,
                monof(11.5),
                T3,
            );
        }
        if resp.clicked() {
            if dir && q.is_empty() {
                enter = Some(path.clone());
            } else {
                select = Some(path.clone());
            }
        }
        if resp.double_clicked() && dir {
            enter = Some(path);
        }
        y += 22.0;
    }
    if total > rows.len() {
        p.text(
            pos2(x0 + 22.0, y + 11.0),
            Align2::LEFT_CENTER,
            format!(
                "{} more not shown; narrow it down with Find",
                total - rows.len()
            ),
            uif(12.0),
            T3,
        );
        y += 24.0;
    }
    if let Some(d) = enter {
        v.dir = d;
        v.query.clear();
        v.selected = None;
    }
    if let Some(s) = select {
        v.selected = if v.selected.as_deref() == Some(s.as_str()) {
            None
        } else {
            Some(s)
        };
    }

    // ---- the selected entry
    if let Some(sel) = v.selected.clone() {
        if let Some(f) = files
            .iter()
            .find(|f| (f.unit, f.volume) == vol && f.path == sel)
        {
            y += 14.0;
            p.rect_filled(Rect::from_min_size(pos2(x0, y), vec2(w, 1.0)), 0.0, RULE);
            y += 10.0;
            let mut kv = |k: &str, val: &str, color: egui::Color32| {
                p.text(pos2(x0, y + 9.0), Align2::LEFT_CENTER, k, uif(12.0), T3);
                let mut j = job(val, monof(12.0), color, 0.0, Some(17.0));
                j.wrap.max_width = w - 140.0;
                let g = cx.ctx.fonts(|fo| fo.layout_job(j));
                let h = g.size().y.max(18.0);
                p.galley(pos2(x0 + 140.0, y), g, color);
                y += h + 2.0;
            };
            kv(
                "Name",
                &format!(
                    "\"{}\"",
                    super::inspector::shown_path(&format!("\\{}", leaf(&f.path)))
                        .trim_start_matches('\\')
                ),
                T1,
            );
            kv("Path", &super::inspector::shown_path(&f.path), T2);
            if !f.dir {
                kv(
                    "Size",
                    &format!("{} ({} bytes)", crate::win::human_bytes(f.size), f.size),
                    T2,
                );
            }
            for (k, t) in [
                ("Created", &f.created),
                ("Modified", &f.modified),
                ("Accessed", &f.accessed),
            ] {
                if !t.is_empty() {
                    kv(k, t, T2);
                }
            }
            if !f.attrs.is_empty() {
                kv(
                    "Attributes",
                    &format!("{}  ({})", f.attrs, attrs_words(&f.attrs)),
                    T2,
                );
            }
            if f.deleted {
                kv(
                    "Deleted",
                    "yes: its entry is still on the stick; its data may be partly overwritten",
                    AMBER,
                );
            }
            for fl in &f.flags {
                let e = explain(fl);
                kv(
                    fl,
                    if e.is_empty() { "-" } else { e },
                    if INFO.contains(&fl.as_str()) {
                        T2
                    } else {
                        VERM
                    },
                );
            }
            // Its alternate data streams, listed as "<path>:<stream>".
            let prefix = format!("{}:", f.path);
            for s in files
                .iter()
                .filter(|g| (g.unit, g.volume) == vol && g.path.starts_with(&prefix))
            {
                kv(
                    "Stream",
                    &format!(
                        "{}  {}",
                        super::inspector::shown_path(&s.path[prefix.len()..]),
                        crate::win::human_bytes(s.size)
                    ),
                    if risky(s) { VERM } else { T2 },
                );
            }
            let mut hit = false;
            for (_, _, _, threat) in cap
                .av
                .iter()
                .filter(|(l, v, pth, _)| (*l, *v) == vol && *pth == f.path)
            {
                hit = true;
                kv("Defender", threat, VERM);
            }
            if !hit && cap.av_asked() && !f.dir {
                match cap.av_verdict(vol.0) {
                    // The scan ran: this file is clean only if it was scanned whole.
                    AvVerdict::Clean(_) | AvVerdict::Partly { .. } | AvVerdict::Found(_) => {
                        if cap.av_ok.contains(&(vol.0, vol.1, f.path.clone())) {
                            kv("Defender", "scanned whole, nothing found", T2);
                        } else if cap.av_done.get(&vol.0).is_some_and(|d| d.ran) {
                            kv(
                                "Defender",
                                "not scanned (deleted, an alternate stream, cut at the size limit, or skipped)",
                                AMBER,
                            );
                        } else {
                            kv("Defender", "not scanned: the scan did not run", AMBER);
                        }
                    }
                    AvVerdict::NotScanned(why) => {
                        kv("Defender", &format!("not scanned: {why}"), AMBER);
                    }
                }
            }
        }
    }
    y + 12.0 - a.min.y
}

enum Row {
    Implied(String),
    File(usize),
}

fn size_of(files: &[CapFile], r: &Row) -> u64 {
    match r {
        Row::Implied(_) => 0,
        Row::File(i) => files[*i].size,
    }
}

fn mod_of<'a>(files: &'a [CapFile], r: &Row) -> &'a str {
    match r {
        Row::Implied(_) => "",
        Row::File(i) => &files[*i].modified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(path: &str, dir: bool) -> CapFile {
        CapFile {
            unit: 0,
            volume: 0,
            path: path.into(),
            dir,
            ..Default::default()
        }
    }

    #[test]
    fn folders_and_implied_parents() {
        let files = vec![
            f(r"\a", true),
            f(r"\a\x.txt", false),
            f(r"\<orphaned>\y.exe", false),
            f(r"\root.lnk", false),
        ];
        let i = build(&files, (0, 0));
        let root: Vec<&str> = i.children[""]
            .iter()
            .map(|&n| files[n].path.as_str())
            .collect();
        assert!(root.contains(&r"\a") && root.contains(&r"\root.lnk"));
        assert!(
            i.implied[""].contains(r"\<orphaned>"),
            "a folder only known as a parent is listed"
        );
        assert!(
            !i.implied[""].contains(r"\a"),
            "an explicit folder is not listed twice"
        );
        assert_eq!(i.children[r"\a"].len(), 1);
        assert_eq!(parent(r"\a\x.txt"), r"\a");
        assert_eq!(parent(r"\a"), "");
        assert_eq!(leaf(r"\a\x.txt"), "x.txt");
        assert_eq!(attrs_words("RHS"), "read-only, hidden, system");
    }
}
