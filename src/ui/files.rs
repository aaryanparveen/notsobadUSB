//! The Files tab: a stick's (or SSD's, phone's, CD's) file system as the capture read it,
//! browsable like Explorer, without Windows ever mounting it. Volumes (hidden partitions too)
//! along the top, a breadcrumb, the folder's entries with their size, time, attributes and
//! flags, and everything known about the selected entry below.

use super::state::{CapFile, CaptureView};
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
    /// The file opened in the detail view (its properties left, its content right).
    pub open: Option<String>,
    /// The open file is the deleted entry of that path (a live one can share it).
    pub open_deleted: bool,
    /// A content read to send to the helper: (unit, volume, path). Sent by the inspector.
    pub want_read: Option<(u16, usize, String, bool)>,
    /// Content shown as hex (else as text); None: chosen from what the bytes look like.
    pub hex: Option<bool>,
    /// Entries picked with Ctrl or Shift (paths in the folder shown), and where Shift starts.
    pub sel: std::collections::BTreeSet<String>,
    anchor: Option<String>,
    /// The folder (and volume and search) the selection was made in.
    sel_scope: (Option<(u16, usize)>, String, String),
    /// Export or scan asked for from the menu: done by the inspector, which can reach the helper.
    pub want: Option<FileAction>,
}

/// What the right-click menu (or the selection bar) asked for, on these listed paths.
pub enum FileAction {
    Export(Vec<String>),
    Scan(Vec<String>),
    /// Every file of this unit (the Scan with Defender button).
    ScanUnit(u16),
}

/// At most this much of a file is shown in its detail view (the export has no limit).
pub const PREVIEW_MAX: usize = 64 * 1024;

impl FilesView {
    /// A view with one file already open (the demo's screenshot).
    pub fn opened(device: &str, volume: (u16, usize), dir: &str, path: &str) -> FilesView {
        FilesView {
            device: device.to_string(),
            volume: Some(volume),
            dir: dir.to_string(),
            open: Some(path.to_string()),
            ..Default::default()
        }
    }
}

/// Folder -> its entries (indices into the file list), plus folders that only exist as
/// parents of other entries. Rebuilt when the listing or the volume changes.
struct Index {
    key: (usize, usize, (u16, usize)),
    built: std::time::Instant,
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
        built: std::time::Instant::now(),
        children,
        implied,
    }
}

/// What a flag means, in a sentence.
pub fn explain(flag: &str) -> &'static str {
    match flag {
        "executable" => "runs as a program",
        "timestamps-altered" => {
            "its NTFS times say it was created before its own name entry was, or are whole seconds unlike that entry's: set by a tool (timestomping), or copied with times kept"
        }
        "past-valid-data" => {
            "exFAT keeps more of it than its valid length; the rest reads as zeros but stays on the stick"
        }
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
    let Some(vol) = v.volume else {
        return 40.0;
    };

    // ---- index for this volume
    let files: &[CapFile] = &cap.files;
    let key = (files.as_ptr() as usize, files.len(), vol);
    // Rebuilt when the listing changes, but at most once a second while it streams in (a
    // stick with millions of entries would otherwise rebuild every frame).
    let stale = v.index.as_ref().is_none_or(|i| i.key != key);
    // Reused only while the listing grows, so every index it holds is still in range.
    let fresh_enough = v.index.as_ref().is_some_and(|i| {
        i.key.2 == vol
            && files.len() >= i.key.1
            && i.built.elapsed() < std::time::Duration::from_secs(1)
    });
    if stale && !fresh_enough {
        let mut ix = build(files, vol);
        ix.key = key;
        v.index = Some(ix);
    } else if stale {
        cx.ctx
            .request_repaint_after(std::time::Duration::from_millis(1000));
    }
    let open_i = v.open.clone().and_then(|o| {
        files
            .iter()
            .position(|f| (f.unit, f.volume) == vol && f.path == o && f.deleted == v.open_deleted)
    });
    if open_i.is_none() {
        v.open = None;
    }
    let scope = (v.volume, v.dir.clone(), v.query.clone());
    if v.sel_scope != scope {
        v.sel.clear();
        v.anchor = None;
        v.sel_scope = scope;
    }
    let can_read = cap.live;
    let mut action: Option<FileAction> = None;

    // ---- one toolbar: [◂] volume ▾  \path\  ...  find · view ▾ · scan
    // (while files are selected, the right side holds what can be done with them)
    let mid = y + 13.0;
    let mut lx = x0;
    let mut back = false;
    if open_i.is_some() {
        let (b, bw) = link(ui, p, pos2(lx, mid - 9.0), "◂", T1, "file-back");
        back = b;
        lx += bw + 14.0;
    }
    // The volume: a menu when there are several (hidden partitions marked).
    let label_of = |t: &str, hidden: bool| {
        if hidden {
            format!("hidden · {t}")
        } else {
            t.to_string()
        }
    };
    let cur = vols
        .iter()
        .find(|x| Some((x.0, x.1)) == v.volume)
        .map(|x| (label_of(&x.2, x.3), x.3))
        .unwrap_or_default();
    let many = vols.len() > 1;
    // The drive's name goes to its root; ▾ beside it picks another volume.
    let cw = widgets::text_w(cx.ctx, &cur.0, monof(12.0)) + 20.0;
    let chip = Rect::from_min_size(pos2(lx, mid - 13.0), vec2(cw, 26.0));
    let resp = ui.interact(chip, ui.id().with("vol-root"), Sense::click());
    p.rect_filled(chip, 0.0, if resp.hovered() { RAISED } else { PANEL });
    p.text(
        chip.center(),
        Align2::CENTER_CENTER,
        &cur.0,
        monof(12.0),
        if cur.1 { AMBER } else { T1 },
    );
    if resp.clicked() {
        v.dir.clear();
        v.open = None;
        v.query.clear();
        v.selected = None;
    }
    let mut pick: Option<(u16, usize)> = None;
    if many {
        let mr = Rect::from_min_size(pos2(chip.max.x + 2.0, chip.min.y), vec2(24.0, 26.0));
        let mresp = ui.interact(mr, ui.id().with("vol-menu"), Sense::click());
        p.rect_filled(mr, 0.0, if mresp.hovered() { RAISED } else { PANEL });
        p.text(mr.center(), Align2::CENTER_CENTER, "▾", monof(12.0), T2);
        egui::Popup::menu(&mresp).show(|ui| {
            ui.set_min_width(cw.max(220.0));
            for (l, i, text, hidden) in &vols {
                let on = v.volume == Some((*l, *i));
                let t = egui::RichText::new(label_of(text, *hidden))
                    .font(monof(12.0))
                    .color(if *hidden { AMBER } else { T1 });
                if ui.selectable_label(on, t).clicked() {
                    pick = Some((*l, *i));
                }
            }
        });
    }
    lx = chip.max.x + if many { 26.0 } else { 0.0 } + 10.0;
    // Hidden partitions are worth seeing at once: a hint when one isn't the volume shown.
    let hidden_other: Vec<(u16, usize)> = vols
        .iter()
        .filter(|x| x.3 && Some((x.0, x.1)) != v.volume)
        .map(|x| (x.0, x.1))
        .collect();
    if !hidden_other.is_empty() {
        let t = format!("+{} hidden", hidden_other.len());
        let (c, hw) = link(ui, p, pos2(lx, mid - 9.0), &t, AMBER, "vol-hidden");
        if c {
            pick = hidden_other.first().copied();
        }
        lx += hw + 14.0;
    }
    if let Some(nv) = pick {
        v.volume = Some(nv);
        v.dir.clear();
        v.open = None;
        v.selected = None;
    }

    // Right side, right to left.
    let mut rx = x0 + w;
    let mut right_link = |ui: &mut Ui, label: &str, color: egui::Color32, id: &str| -> bool {
        let tw = widgets::text_w(cx.ctx, label, monof(12.0));
        rx -= tw;
        let (c, _) = link(ui, p, pos2(rx, mid - 9.0), label, color, id);
        rx -= 18.0;
        c
    };
    if let Some(i) = open_i {
        let f = &files[i];
        if !f.dir {
            let can = can_read;
            let col = if can { T2 } else { T3 };
            if right_link(ui, "Scan with Defender", col, "d-scan") && can {
                action = Some(FileAction::Scan(vec![f.path.clone()]));
            }
            if right_link(ui, "Export…", col, "d-export") && can {
                action = Some(FileAction::Export(vec![f.path.clone()]));
            }
        }
    } else if !v.sel.is_empty() {
        let picked: Vec<String> = v.sel.iter().cloned().collect();
        let col = if can_read { T2 } else { T3 };
        if right_link(ui, "Clear", T2, "s-clear") {
            v.sel.clear();
        }
        if right_link(ui, "Scan with Defender", col, "s-scan") && can_read {
            action = Some(FileAction::Scan(picked.clone()));
        }
        if right_link(ui, "Export…", col, "s-export") && can_read {
            action = Some(FileAction::Export(picked));
        }
        let t = format!("{} selected", v.sel.len());
        let tw = widgets::text_w(cx.ctx, &t, uif(12.5));
        rx -= tw;
        p.text(pos2(rx, mid), Align2::LEFT_CENTER, &t, uif(12.5), MINT);
        rx -= 18.0;
    } else {
        // The whole stick, only when you ask.
        let unit = vol.0;
        let can = can_read && !cap.av_units_pending.contains(&unit);
        if right_link(
            ui,
            "Scan with Defender",
            if can { T2 } else { T3 },
            "scan-unit",
        ) && can
        {
            action = Some(FileAction::ScanUnit(unit));
        }
        // View ▾: what to show.
        let vt = "View ▾";
        let vw = widgets::text_w(cx.ctx, vt, monof(12.0));
        rx -= vw;
        let vr = Rect::from_min_size(pos2(rx, mid - 9.0), vec2(vw, 18.0));
        let vresp = ui.interact(vr, ui.id().with("view-menu"), Sense::click());
        p.text(
            vr.left_center(),
            Align2::LEFT_CENTER,
            vt,
            monof(12.0),
            if vresp.hovered() { T1 } else { T2 },
        );
        egui::Popup::menu(&vresp)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                ui.set_min_width(170.0);
                let mut show_hidden = !v.hide_hidden;
                let mut show_deleted = !v.hide_deleted;
                ui.checkbox(&mut show_hidden, "Hidden and system");
                ui.checkbox(&mut show_deleted, "Deleted");
                v.hide_hidden = !show_hidden;
                v.hide_deleted = !show_deleted;
            });
        rx -= 18.0;
        // Find, anywhere on the volume.
        let sw = 200.0;
        rx -= sw;
        let sr = Rect::from_min_size(pos2(rx, mid - 13.0), vec2(sw, 26.0));
        let te = ui.put(
            sr,
            egui::TextEdit::singleline(&mut v.query)
                .hint_text("Find (Ctrl+F)")
                .font(monof(12.0))
                .frame(true),
        );
        if v.focus {
            te.request_focus();
            v.focus = false;
        }
        rx -= 16.0;
    }

    // The path, in what room is left (leading folders give way to "…").
    let mut crumbs: Vec<(String, String)> = vec![("\\".into(), String::new())];
    let mut acc = String::new();
    for part in v.dir.split('\\').filter(|s| !s.is_empty()) {
        acc.push('\\');
        acc.push_str(part);
        let shown = super::inspector::shown_path(&format!("\\{part}"));
        crumbs.push((format!("{}\\", shown.trim_start_matches('\\')), acc.clone()));
    }
    let file_name = open_i.map(|i| {
        let f = &files[i];
        let n = super::inspector::shown_path(&format!("\\{}", leaf(&f.path)));
        (n.trim_start_matches('\\').to_string(), risky(f))
    });
    let room = (rx - lx).max(40.0);
    let fw = file_name
        .as_ref()
        .map(|(n, _)| widgets::text_w(cx.ctx, n, ui_strong(13.0)) + 6.0)
        .unwrap_or(0.0);
    let widths: Vec<f32> = crumbs
        .iter()
        .map(|(t, _)| widgets::text_w(cx.ctx, t, monof(12.0)) + 4.0)
        .collect();
    let mut first = 0;
    let ell = widgets::text_w(cx.ctx, "…\\", monof(12.0)) + 4.0;
    while first + 1 < crumbs.len()
        && widths[first..].iter().sum::<f32>() + fw + if first > 0 { ell } else { 0.0 } > room
    {
        first += 1;
    }
    let mut bx = lx;
    if first > 0 {
        p.text(pos2(bx, mid), Align2::LEFT_CENTER, "…\\", monof(12.0), T3);
        bx += ell;
    }
    let last_dir = crumbs.len() - 1;
    for (n, (t, target)) in crumbs.iter().enumerate().skip(first) {
        let here = n == last_dir && file_name.is_none();
        let (c, cw) = link(
            ui,
            p,
            pos2(bx, mid - 9.0),
            t,
            if here { T1 } else { T2 },
            ("crumb", n),
        );
        if c {
            v.dir = target.clone();
            v.open = None;
            v.selected = None;
            v.query.clear();
        }
        bx += cw + 4.0;
    }
    if let Some((n, bad)) = &file_name {
        widgets::clip(
            cx.ctx,
            p,
            pos2(bx + 2.0, mid - 9.0),
            n,
            ui_strong(13.0),
            if *bad { VERM } else { T1 },
            (rx - bx).max(20.0),
        );
    }
    y += 36.0;
    if action.is_some() {
        v.want = action.take();
    }
    if back {
        v.open = None;
        return y - a.min.y;
    }
    if let (Some(i), Some(_)) = (open_i, v.open.as_ref()) {
        return detail(cx, ui, p, a, y, cap, v, vol, i);
    }
    let idx = v.index.as_ref().expect("built above");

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
    let path_of = |r: &Row| match r {
        Row::Implied(d) => d.clone(),
        Row::File(i) => files[*i].path.clone(),
    };
    let typing = cx.ctx.wants_keyboard_input();
    if !typing {
        let (all, esc) = cx.ctx.input(|i| {
            (
                i.modifiers.command && i.key_pressed(egui::Key::A),
                i.key_pressed(egui::Key::Escape),
            )
        });
        if all {
            v.sel = rows.iter().map(path_of).collect();
        }
        if esc {
            v.sel.clear();
        }
    }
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
    let mut select: Option<(String, bool)> = None;
    let mut toggle: Option<String> = None;
    let mut range_to: Option<usize> = None;
    let mut menu_on: Option<String> = None;
    let clip = ui.clip_rect();
    for (n, row) in rows.iter().enumerate() {
        let r = Rect::from_min_size(pos2(x0, y), vec2(w, 22.0));
        // Every entry is listed; only the ones in view are drawn.
        if !clip.intersects(r) {
            y += 22.0;
            continue;
        }
        let resp = ui.interact(r, ui.id().with(("row", n, &v.dir)), Sense::click());
        let (path, dir) = match row {
            Row::Implied(d) => (d.clone(), true),
            Row::File(i) => (files[*i].path.clone(), files[*i].dir),
        };
        let picked = v.sel.contains(&path);
        let sel = picked || v.selected.as_deref() == Some(path.as_str());
        if sel {
            p.rect_filled(r, 0.0, RAISED);
        } else if resp.hovered() {
            p.rect_filled(r, 0.0, PANEL);
        } else if n % 2 == 1 {
            p.rect_filled(r, 0.0, egui::Color32::from_white_alpha(4));
        }
        if picked {
            p.rect_filled(Rect::from_min_size(r.min, vec2(2.0, r.height())), 0.0, MINT);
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
        let mods = ui.input(|i| i.modifiers);
        if resp.clicked() {
            if mods.command {
                toggle = Some(path.clone());
            } else if mods.shift {
                range_to = Some(n);
            } else if dir {
                enter = Some(path.clone());
            } else {
                select = Some((path.clone(), f.is_some_and(|f| f.deleted)));
            }
        }
        if resp.secondary_clicked() && !v.sel.contains(&path) {
            menu_on = Some(path.clone());
        }
        let deleted = f.is_some_and(|f| f.deleted);
        let in_sel = v.sel.contains(&path);
        let n_sel = if in_sel { v.sel.len() } else { 1 };
        let targets: Vec<String> = if in_sel {
            v.sel.iter().cloned().collect()
        } else {
            vec![path.clone()]
        };
        resp.context_menu(|ui| {
            ui.set_min_width(190.0);
            if n_sel == 1 && ui.button(if dir { "Open folder" } else { "Open" }).clicked() {
                if dir {
                    enter = Some(path.clone());
                } else {
                    select = Some((path.clone(), deleted));
                }
                ui.close();
            }
            let ok = can_read;
            let why = "The capture has stopped: capture the device again.";
            let label = if n_sel > 1 {
                format!("Export {n_sel} items…")
            } else {
                "Export…".into()
            };
            let b = ui
                .add_enabled(ok, egui::Button::new(label))
                .on_hover_text("Copies it off the stick, whole, to where you choose. Nothing on it is opened or run.")
                .on_disabled_hover_text(why);
            if b.clicked() {
                action = Some(FileAction::Export(targets.clone()));
                ui.close();
            }
            let b = ui
                .add_enabled(ok, egui::Button::new("Scan with Defender"))
                .on_hover_text("Defender scans it whole, in a throwaway folder that is deleted after.")
                .on_disabled_hover_text(why);
            if b.clicked() {
                action = Some(FileAction::Scan(targets.clone()));
                ui.close();
            }
        });
        y += 22.0;
    }
    if let Some(p0) = menu_on {
        v.sel.clear();
        v.sel.insert(p0);
    }
    if let Some(t) = toggle {
        if !v.sel.remove(&t) {
            v.sel.insert(t.clone());
        }
        v.anchor = Some(t);
    }
    if let Some(to) = range_to {
        let from = v
            .anchor
            .as_ref()
            .and_then(|a| rows.iter().position(|r| path_of(r) == *a))
            .unwrap_or(to);
        let (lo, hi) = (from.min(to), from.max(to));
        v.sel = rows[lo..=hi].iter().map(path_of).collect();
        if v.anchor.is_none() {
            v.anchor = Some(path_of(&rows[to]));
        }
    }
    if action.is_some() {
        v.want = action;
    }
    // Exports and Defender, once there is something to say: under the list, out of the way.
    y += 8.0;
    progress(cx, p, x0, w, &mut y, cap, id, vol.0);
    if let Some(d) = enter {
        v.dir = d;
        v.query.clear();
        v.selected = None;
    }
    if let Some((s, deleted)) = select {
        // Open it: properties left, content right (asked from the stick through the capture;
        // a deleted file too: what is still where its data was).
        if cap.live {
            v.want_read = Some((vol.0, vol.1, s.clone(), deleted));
        }
        v.selected = Some(s.clone());
        v.open = Some(s);
        v.open_deleted = deleted;
        v.hex = None;
    }

    y + 12.0 - a.min.y
}

enum Row {
    Implied(String),
    File(usize),
}

/// One line on how exports and hand-picked Defender scans of this device stand.
#[allow(clippy::too_many_arguments)]
fn progress(
    cx: &mut Cx,
    p: &Painter,
    x0: f32,
    w: f32,
    y: &mut f32,
    cap: &CaptureView,
    id: &str,
    unit: u16,
) {
    let mut parts: Vec<(String, egui::Color32)> = Vec::new();
    if let Some(s) = super::fileexport::summary(id) {
        let bytes = crate::win::human_bytes(s.bytes);
        if s.running {
            parts.push((
                format!("exporting: {} of {} done, {bytes} written", s.done, s.total),
                T2,
            ));
        } else if s.failed == 0 {
            let at = s
                .last
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            parts.push((
                if s.total == 1 {
                    format!("exported to {at}")
                } else {
                    format!("exported {} files ({bytes})", s.done)
                },
                MINT,
            ));
        }
        if let Some((part, why)) = &s.error {
            parts.push((
                format!(
                    "{} not exported: {why} (what arrived: {})",
                    s.failed,
                    part.display()
                ),
                VERM,
            ));
        }
    }
    if !cap.av_units_pending.is_empty() {
        parts.push((
            "Defender: copying out and scanning every file (read-only)…".into(),
            T2,
        ));
    } else if let Some(d) = cap.av_done.get(&unit) {
        let tail = if d.complete {
            String::new()
        } else {
            format!(
                ", {} not scanned",
                d.not_copied.max(d.listed.saturating_sub(d.whole))
            )
        };
        parts.push(if !d.ran {
            (format!("Defender did not run: {}", d.why), AMBER)
        } else if d.hits > 0 {
            (
                format!("Defender: {} found in {} files{tail}", d.hits, d.copied),
                VERM,
            )
        } else {
            (
                format!("Defender: {} files scanned, nothing found{tail}", d.copied),
                if d.complete { MINT } else { AMBER },
            )
        });
    }
    if !cap.av_pending.is_empty() {
        parts.push((
            format!("Defender: scanning {} file(s)…", cap.av_pending.len()),
            T2,
        ));
    } else if let Some((_, (n, hits, ran))) = cap.av_sel.iter().next_back() {
        parts.push(if !ran {
            ("Defender did not run".into(), AMBER)
        } else if *hits > 0 {
            (format!("Defender: {hits} found in {n} file(s)"), VERM)
        } else {
            (
                format!("Defender: {n} file(s) scanned, nothing found"),
                MINT,
            )
        });
    }
    for (t, c) in parts {
        widgets::clip(
            cx.ctx,
            p,
            pos2(x0, *y - 4.0),
            &show_line(&t),
            uif(12.0),
            c,
            w,
        );
        *y += 20.0;
    }
}

/// The listed files behind what was picked: a folder stands for every file under it, deleted
/// ones included.
pub fn expand(
    cap: &CaptureView,
    vol: (u16, usize),
    here: &str,
    picked: &[String],
) -> Vec<super::ExportItem> {
    let mut out: std::collections::BTreeMap<(String, bool), super::ExportItem> = Default::default();
    let on_vol = || cap.files.iter().filter(move |f| (f.unit, f.volume) == vol);
    let rel = |path: &str| -> String {
        let r = if here.is_empty() {
            path
        } else {
            path.strip_prefix(here).unwrap_or(path)
        };
        r.trim_start_matches('\\').to_string()
    };
    let item = |f: &CapFile, rel: String, in_folder: bool| super::ExportItem {
        unit: vol.0,
        volume: vol.1,
        path: f.path.clone(),
        rel,
        in_folder,
        deleted: f.deleted,
    };
    for pk in picked {
        let entries: Vec<&CapFile> = on_vol().filter(|f| f.path == *pk).collect();
        if entries.is_empty() || entries.iter().any(|f| f.dir) {
            let pre = format!("{pk}\\");
            for f in on_vol().filter(|f| f.path.starts_with(&pre) && !f.dir) {
                out.entry((f.path.clone(), f.deleted))
                    .or_insert_with(|| item(f, rel(&f.path), true));
            }
        } else {
            for f in entries {
                out.entry((f.path.clone(), f.deleted))
                    .or_insert_with(|| item(f, leaf(&f.path).to_string(), false));
            }
        }
    }
    out.into_values().collect()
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

/// What a file's first bytes say it is (its name can say anything).
pub fn sniff(b: &[u8]) -> Option<&'static str> {
    let starts = |m: &[u8]| b.starts_with(m);
    Some(if starts(b"MZ") {
        "a Windows program (PE)"
    } else if starts(&[0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0]) {
        "a Windows shortcut (LNK)"
    } else if starts(b"\x7FELF") {
        "a Linux program (ELF)"
    } else if starts(&[0xCF, 0xFA, 0xED, 0xFE]) || starts(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        "a macOS program"
    } else if starts(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        "an OLE file (old Office document or MSI installer)"
    } else if starts(b"PK\x03\x04") {
        "a ZIP archive (or an Office document)"
    } else if starts(b"Rar!") {
        "a RAR archive"
    } else if starts(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        "a 7-Zip archive"
    } else if starts(b"%PDF") {
        "a PDF document"
    } else if starts(b"{\\rtf") {
        "an RTF document"
    } else if starts(&[0x89, b'P', b'N', b'G']) {
        "a PNG image"
    } else if starts(&[0xFF, 0xD8, 0xFF]) {
        "a JPEG image"
    } else if starts(b"GIF8") {
        "a GIF image"
    } else if starts(b"#!") {
        "a script (#!)"
    } else if b.is_empty() {
        return None;
    } else if looks_text(b) {
        "text"
    } else {
        "binary data"
    })
}

fn looks_text(b: &[u8]) -> bool {
    let s = &b[..b.len().min(4096)];
    if s.starts_with(&[0xFF, 0xFE])
        || s.starts_with(&[0xFE, 0xFF])
        || s.starts_with(&[0xEF, 0xBB, 0xBF])
    {
        return true;
    }
    let printable = s
        .iter()
        .filter(|&&c| {
            c == b'\n' || c == b'\r' || c == b'\t' || (0x20..0x7F).contains(&c) || c >= 0x80
        })
        .count();
    printable * 100 >= s.len() * 95
}

/// A name whose content contradicts it: a "document" that is a program, a shortcut or a script.
fn disguise(name: &str, kind: &str) -> Option<String> {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let runs = [
        "exe", "scr", "com", "pif", "dll", "cpl", "msi", "sys", "efi", "lnk",
    ];
    let dangerous = kind.contains("program") || kind.contains("shortcut");
    (dangerous && !runs.contains(&ext.as_str())).then(|| {
        if ext.is_empty() {
            format!("its name has no extension, but its content is {kind}")
        } else {
            format!("named .{ext}, but its content is {kind}")
        }
    })
}

/// Text to show for one line of content: nothing that steers the layout (controls as ·,
/// bidi marks as ⁞).
fn show_line(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\t' => ' ',
            '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}' => '⁞',
            c if c.is_control() => '·',
            c => c,
        })
        .collect()
}

fn text_of(b: &[u8]) -> String {
    if b.starts_with(&[0xFF, 0xFE]) {
        let u: Vec<u16> = b[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u)
    } else if b.starts_with(&[0xFE, 0xFF]) {
        let u: Vec<u16> = b[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b)).into_owned()
    }
}

fn hex_line(b: &[u8], off: usize) -> String {
    let mut s = format!("{off:08x}  ");
    for i in 0..16 {
        match b.get(i) {
            Some(x) => s.push_str(&format!("{x:02x} ")),
            None => s.push_str("   "),
        }
        if i == 7 {
            s.push(' ');
        }
    }
    s.push(' ');
    for &x in b {
        s.push(if (0x20..0x7F).contains(&x) {
            x as char
        } else {
            '.'
        });
    }
    s
}

/// One file: its properties on the left, its content on the right (as text or hex, only the
/// lines that fit). Esc or Back returns to the folder.
#[allow(clippy::too_many_arguments)]
fn detail(
    cx: &mut Cx,
    ui: &mut Ui,
    p: &Painter,
    a: Rect,
    top: f32,
    cap: &CaptureView,
    v: &mut FilesView,
    vol: (u16, usize),
    i: usize,
) -> f32 {
    let files: &[CapFile] = &cap.files;
    let f = &files[i];
    let x0 = a.min.x + 24.0;
    let w = (a.width() - 48.0).max(300.0);
    // Esc or Backspace goes back (the toolbar has ◂, the name and the actions).
    let typing = cx.ctx.wants_keyboard_input();
    if !typing
        && cx
            .ctx
            .input(|i| i.key_pressed(egui::Key::Escape) || i.key_pressed(egui::Key::Backspace))
    {
        v.open = None;
        return 40.0;
    }
    let name = leaf(&f.path);
    let y = top + 6.0;

    // Columns: properties | content, laid out like the Properties tab.
    let lw = (w * 0.38).clamp(300.0, 460.0);
    let rx = x0 + lw + 32.0;
    let rw = (x0 + w - rx).max(200.0);
    let bottom = a.max.y.max(y + 300.0) - 16.0;

    // ---- left: properties
    let pv = cap
        .preview
        .as_ref()
        .filter(|pv| (pv.unit, pv.volume) == vol && pv.path == f.path && pv.deleted == f.deleted);
    let kind = pv
        .filter(|pv| !pv.bytes.is_empty())
        .and_then(|pv| sniff(&pv.bytes));
    let mut c_y = y + widgets::section(cx, p, pos2(x0, y), lw, "PROPERTIES", None);
    let label_w = 112.0;
    let mut n_row = 0usize;
    let mut row = |cx: &mut Cx, k: &str, val: &str, color: egui::Color32, tip: Option<&str>| {
        let (resp, h) = widgets::kv(
            cx,
            ui,
            p,
            pos2(x0, c_y),
            lw,
            label_w,
            k,
            val,
            color,
            ("file-prop", n_row),
        );
        n_row += 1;
        let resp = match tip {
            Some(t) => resp.on_hover_text(t),
            None => resp,
        };
        if resp.clicked() {
            widgets::copy(cx.ctx, val.to_string());
        }
        c_y += h;
    };
    row(cx, "Path", &super::inspector::shown_path(&f.path), T1, None);
    if !f.dir {
        row(
            cx,
            "Size",
            &format!("{} ({} bytes)", crate::win::human_bytes(f.size), f.size),
            T1,
            None,
        );
    }
    if let Some(k) = kind {
        row(cx, "Content", k, T1, None);
        if let Some(d) = disguise(name, k) {
            row(cx, "Disguised", &show_line(&d), VERM, None);
        }
    }
    for (k, t) in [
        ("Created", &f.created),
        ("Modified", &f.modified),
        ("Accessed", &f.accessed),
    ] {
        if !t.is_empty() {
            row(cx, k, t, T1, None);
        }
    }
    if !f.attrs.is_empty() {
        row(
            cx,
            "Attributes",
            &format!("{}  ({})", f.attrs, attrs_words(&f.attrs)),
            T1,
            None,
        );
    }
    if f.deleted {
        row(cx, "Deleted", "yes", AMBER, None);
    }
    if !f.flags.is_empty() {
        let bad = f.flags.iter().any(|fl| !INFO.contains(&fl.as_str()));
        let tip: Vec<String> = f
            .flags
            .iter()
            .map(|fl| format!("{fl}: {}", explain(fl)))
            .collect();
        row(
            cx,
            "Flags",
            &f.flags.join(" · "),
            if bad { VERM } else { T1 },
            Some(&tip.join("\n")),
        );
    }
    let prefix = format!("{}:", f.path);
    for st in files
        .iter()
        .filter(|g| (g.unit, g.volume) == vol && g.path.starts_with(&prefix))
    {
        row(
            cx,
            "Stream",
            &format!(
                "{}  {}",
                show_line(&st.path[prefix.len()..]),
                crate::win::human_bytes(st.size)
            ),
            if risky(st) { VERM } else { T1 },
            None,
        );
    }
    let hits: Vec<String> = cap
        .av
        .iter()
        .filter(|(l, vv, pth, _)| (*l, *vv) == vol && *pth == f.path)
        .map(|x| x.3.clone())
        .collect();
    for t in &hits {
        row(cx, "Defender", t, VERM, None);
    }
    let key = (vol.0, vol.1, f.path.clone());
    if hits.is_empty() && !f.dir {
        if cap.av_pending.contains(&key) {
            row(cx, "Defender", "scanning…", T2, None);
        } else if cap.av_ok.contains(&key) {
            row(cx, "Defender", "nothing found", T1, None);
        } else if cap.av_done.contains_key(&vol.0) || cap.av_sel.contains_key(&vol.0) {
            row(cx, "Defender", "not scanned", AMBER, None);
        }
    }
    // ---- on disk: where and how the file system keeps it (sent with the preview)
    if let Some(pv) = pv.filter(|pv| !pv.ondisk.is_empty()) {
        c_y += 16.0;
        c_y += widgets::section(cx, p, pos2(x0, c_y), lw, "ON DISK", None);
        for (n, (k, v)) in pv.ondisk.iter().enumerate() {
            let bad = k == "Timestamps";
            let (resp, h) = widgets::kv(
                cx,
                ui,
                p,
                pos2(x0, c_y),
                lw,
                label_w,
                k,
                v,
                if bad { VERM } else { T1 },
                ("file-disk", n),
            );
            if resp.clicked() {
                widgets::copy(cx.ctx, v.clone());
            }
            c_y += h;
        }
    }
    let ly = c_y;

    // ---- right: content, only the lines that fit
    let hex = v
        .hex
        .unwrap_or_else(|| pv.is_some_and(|pv| !looks_text(&pv.bytes)));
    let status = match pv {
        Some(pv) if !pv.done => "reading…".to_string(),
        Some(pv) if pv.status != "ok" => show_line(&pv.status),
        Some(pv) => format!(
            "{} of {}",
            crate::win::human_bytes(pv.bytes.len() as u64),
            crate::win::human_bytes(pv.size)
        ),
        None if cap.live && !f.dir => "reading…".to_string(),
        None => String::new(),
    };
    let toggles_w = 80.0;
    widgets::section(
        cx,
        p,
        pos2(rx, y),
        rw - toggles_w,
        "CONTENT",
        (!status.is_empty()).then_some(status.as_str()),
    );
    for (n, (label, on)) in [("text", !hex), ("hex", hex)].into_iter().enumerate() {
        let tw = widgets::text_w(cx.ctx, label, monof(12.0));
        let r = Rect::from_min_size(
            pos2(rx + rw - toggles_w + 18.0 + n as f32 * 38.0, y - 1.0),
            vec2(tw + 4.0, 18.0),
        );
        let resp = ui.interact(r, ui.id().with(("view", label)), Sense::click());
        p.text(
            r.left_center(),
            Align2::LEFT_CENTER,
            label,
            monof(12.0),
            if on {
                T1
            } else if resp.hovered() {
                T2
            } else {
                T3
            },
        );
        if resp.clicked() {
            v.hex = Some(label == "hex");
        }
    }
    let box_r = Rect::from_min_max(pos2(rx, y + 24.0), pos2(rx + rw, bottom));
    p.rect_filled(box_r, 0.0, GROUND);
    let line_h = 16.0;
    let fit = (((box_r.height() - 16.0) / line_h).floor().max(1.0)) as usize;
    let mut lines: Vec<String> = Vec::new();
    if let Some(pv) = pv.filter(|pv| pv.done && pv.status == "ok") {
        if hex {
            for (n, chunk) in pv.bytes.chunks(16).take(fit).enumerate() {
                lines.push(hex_line(chunk, n * 16));
            }
        } else {
            for l in text_of(&pv.bytes).lines().take(fit) {
                lines.push(show_line(l));
            }
        }
    }
    let clip = p.with_clip_rect(box_r.shrink(1.0));
    for (n, l) in lines.iter().enumerate() {
        widgets::clip(
            cx.ctx,
            &clip,
            pos2(box_r.min.x + 10.0, box_r.min.y + 8.0 + n as f32 * line_h),
            l,
            monof(12.0),
            T1,
            box_r.width() - 20.0,
        );
    }
    (bottom - a.min.y + 16.0).max(ly - a.min.y + 16.0)
}

#[cfg(test)]
mod content_tests {
    use super::*;

    #[test]
    fn content_is_sniffed_and_disguises_are_named() {
        assert_eq!(sniff(b"MZ\x90\x00"), Some("a Windows program (PE)"));
        assert_eq!(
            sniff(&[0x4C, 0, 0, 0, 1, 0x14, 2, 0, 0]),
            Some("a Windows shortcut (LNK)")
        );
        assert_eq!(sniff(b"hello\nworld\n"), Some("text"));
        assert_eq!(sniff(&[0u8; 64]), Some("binary data"));
        assert!(
            disguise("invoice.pdf", "a Windows program (PE)")
                .unwrap()
                .contains(".pdf")
        );
        assert!(disguise("setup.exe", "a Windows program (PE)").is_none());
        assert!(disguise("notes.txt", "text").is_none());
        assert_eq!(show_line("a\u{202E}b\u{1}c"), "a⁞b·c");
        assert!(hex_line(b"MZ", 0).starts_with("00000000  4d 5a"));
    }
}
