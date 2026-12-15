//! The packet view (bottom-left "USB capture"): every transfer between the capture driver
//! (WinUSB, the "fake driver") and the quarantined devices, like a packet analyser. Only
//! devices the quarantine gate holds can be captured: none of them ever gets its real driver.

use eframe::egui::{self, Align2, Context, Rect, Sense, Ui, pos2, vec2};

use super::App;
use super::state::Packet;
use super::theme::*;
use super::usbdecode;
use super::widgets::{self, Btn, Cx};

/// Filter results, rebuilt only when the filter or scope changes and extended as packets come.
#[derive(Default)]
pub struct PacketCache {
    key: String,
    scanned_upto: u64,
    pub matched: Vec<u64>,
}

const ROW_H: f32 = 22.0;
const COLS: [(&str, f32); 6] = [
    ("No.", 64.0),
    ("Time", 96.0),
    ("Device", 180.0),
    ("Endpoint", 76.0),
    ("Protocol", 96.0),
    ("Length", 64.0),
];

fn device_label(app: &App, id: &str) -> String {
    app.model
        .device(id)
        .map(|d| d.title())
        .unwrap_or_else(|| id.rsplit('\\').next().unwrap_or(id).to_string())
}

fn matches(app: &App, p: &Packet, q: &str, scope: Option<&str>) -> bool {
    if scope.is_some_and(|s| s != p.device) {
        return false;
    }
    if q.is_empty() {
        return true;
    }
    let hay = format!(
        "{} {} 0x{:02x} {} {} {}",
        usbdecode::protocol(p),
        usbdecode::info(p),
        p.ep,
        if p.dir_in { "in" } else { "out" },
        device_label(app, &p.device),
        p.data
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
    .to_lowercase();
    q.split_whitespace().all(|w| hay.contains(w))
}

fn refresh_cache(app: &mut App) {
    let scope = if app.packet_scope_all {
        None
    } else {
        app.model.selected.clone()
    };
    let q = app.packet_filter.trim().to_lowercase();
    let key = format!("{q}|{scope:?}");
    if app.packet_cache.key != key {
        app.packet_cache = PacketCache {
            key,
            ..Default::default()
        };
    }
    let from = app.packet_cache.scanned_upto;
    let new: Vec<u64> = app
        .model
        .packets
        .iter()
        .filter(|p| p.no > from)
        .filter(|p| matches(app, p, &q, scope.as_deref()))
        .map(|p| p.no)
        .collect();
    app.packet_cache.matched.extend(new);
    app.packet_cache.scanned_upto = app.model.packets.back().map(|p| p.no).unwrap_or(from);
    // Drop numbers the 50 000-packet ring no longer holds.
    if let Some(first) = app.model.packets.front().map(|p| p.no) {
        let cut = app.packet_cache.matched.partition_point(|n| *n < first);
        if cut > 0 {
            app.packet_cache.matched.drain(..cut);
        }
    }
}

fn packet(app: &App, no: u64) -> Option<&Packet> {
    let first = app.model.packets.front()?.no;
    app.model
        .packets
        .get(no.checked_sub(first)? as usize)
        .filter(|p| p.no == no)
}

/// Writes the shown packets to Downloads\notsobadusb-<time>.pcap and opens the folder.
fn save_pcap(app: &App) -> String {
    let shown: Vec<&Packet> = app
        .packet_cache
        .matched
        .iter()
        .filter_map(|n| packet(app, *n))
        .collect();
    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i128)
        .unwrap_or(0);
    let offset = now_epoch - crate::gate::capture::qpc_us() as i128;
    let bytes = super::pcap::build(&shown, offset);
    let dir = match downloads() {
        Ok(d) => d,
        Err(e) => return format!("could not save: {e}"),
    };
    let name = format!(
        "notsobadusb-{}.pcap",
        crate::win::local_timestamp().replace([':', '.'], "-")
    );
    match dir.create(&name, &bytes) {
        Ok(()) => {
            super::open_folder(&dir.path);
            format!("saved {} packets to Downloads\\{name}", shown.len())
        }
        Err(e) => format!("could not save: {e}"),
    }
}

/// A folder the elevated app may write exports into: checked, and held open (without delete
/// sharing, so it can't be renamed or replaced by a link) for as long as this lives.
pub(super) struct SafeDir {
    pub path: std::path::PathBuf,
    _held: crate::win::Handle,
}

impl SafeDir {
    /// Writes a new file `name` in the folder; an existing name (a file, or a link someone put
    /// there) is refused, never followed or overwritten.
    pub fn create(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        if name.contains(['\\', '/', ':']) || name.starts_with('.') {
            return Err(format!("{name}: not a plain file name"));
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.path.join(name))
            .map_err(|e| format!("{name}: {e}"))?;
        std::io::Write::write_all(&mut f, bytes).map_err(|e| format!("{name}: {e}"))
    }
}

/// Downloads, as the known-folder API resolves it, if it is safe to write into from this
/// (elevated) process. HKCU's User Shell Folders, which the desktop user (or malware running as
/// them) can point anywhere, decide that path: so it must be a real folder, not a junction or
/// symbolic link and with none on the way to it, owned by the user this process runs as.
pub(super) fn downloads() -> Result<SafeDir, String> {
    let path = crate::win::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Downloads)
        .ok_or("Windows reports no Downloads folder")?;
    safe_dir(&path).map_err(|e| format!("Downloads ({}): {e}; nothing saved", path.display()))
}

/// See [`downloads`]: `path` checked through a handle that stays open.
pub(super) fn safe_dir(path: &std::path::Path) -> Result<SafeDir, String> {
    use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        EqualSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        GetFinalPathNameByHandleW, OPEN_EXISTING, READ_CONTROL,
    };
    let w = crate::win::wide(&path.to_string_lossy());
    // The folder itself (a link is opened as the link, not followed), held without delete
    // sharing while the export is written.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(format!("could not open it (error {})", unsafe {
            GetLastError()
        }));
    }
    let held = crate::win::Handle(h);
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(held.0, &mut info) } == 0 {
        return Err("could not read its attributes".into());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err("it is a junction or symbolic link".into());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err("it is not a folder".into());
    }
    // Where the handle really is: a link anywhere on the way shows up as another path.
    let mut buf = vec![0u16; 1024];
    let n = unsafe { GetFinalPathNameByHandleW(held.0, buf.as_mut_ptr(), buf.len() as u32, 0) }
        as usize;
    if n == 0 || n >= buf.len() {
        return Err("could not tell where it really is".into());
    }
    let real = String::from_utf16_lossy(&buf[..n]);
    if !same_path(&real, &path.to_string_lossy()) {
        return Err(format!("it leads to {real} (a link on the way)"));
    }
    // Owned by the user this process runs as.
    let me = current_user_sid().ok_or("could not read this process's user")?;
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            held.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    let mine = rc == 0 && !owner.is_null() && unsafe { EqualSid(owner, me.as_ptr() as PSID) } != 0;
    if !sd.is_null() {
        unsafe { LocalFree(sd as _) };
    }
    if !mine {
        return Err("it is not owned by the user running the app".into());
    }
    Ok(SafeDir {
        path: path.to_path_buf(),
        _held: held,
    })
}

/// `real` (from GetFinalPathNameByHandleW, `\\?\` form) names the same place as `asked`.
fn same_path(real: &str, asked: &str) -> bool {
    let real = match real.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => real.strip_prefix(r"\\?\").unwrap_or(real).to_string(),
    };
    let trim = |s: &str| s.trim_end_matches('\\').to_lowercase();
    trim(&real) == trim(asked)
}

/// The SID of the user this process's token belongs to (a copy, as bytes).
fn current_user_sid() -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        GetLengthSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut tok: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
        return None;
    }
    let tok = crate::win::Handle(tok);
    let mut len = 0u32;
    unsafe { GetTokenInformation(tok.0, TokenUser, std::ptr::null_mut(), 0, &mut len) };
    if len == 0 || len > 4096 {
        return None;
    }
    // u64 storage keeps TOKEN_USER aligned.
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    if unsafe { GetTokenInformation(tok.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) } == 0
    {
        return None;
    }
    let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let sid = tu.User.Sid;
    if sid.is_null() {
        return None;
    }
    let n = unsafe { GetLengthSid(sid) } as usize;
    if n == 0 || n > 68 {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(sid as *const u8, n) }.to_vec())
}

pub fn show(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().clone();
    p.rect_filled(r, 0.0, GROUND);
    // Picking a device on the left shows its packets.
    if app.model.selected != app.packet_last_sel {
        if app.packet_last_sel.is_some() || app.model.selected.is_some() {
            app.packet_scope_all = app.model.selected.is_none();
        }
        app.packet_last_sel = app.model.selected.clone();
    }
    // Esc: back to the device view (nothing is saved anywhere).
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) && !ctx.wants_keyboard_input() {
        app.show_packets = false;
        return;
    }
    refresh_cache(app);

    // ---- toolbar
    let bar = Rect::from_min_size(r.min, vec2(r.width(), 56.0));
    p.rect_filled(bar, 0.0, PANEL);
    widgets::hsep(&p, bar.min.x, bar.max.x, bar.max.y);
    let t = app.gfx.ptext(
        ctx,
        &p,
        bar.min + vec2(20.0, 18.0),
        "USB CAPTURE",
        2.0,
        T1,
        Default::default(),
    );
    let mut x = t.max.x + 24.0;
    let y = bar.min.y + 14.0;
    for (i, label) in ["This device", "All quarantined"].iter().enumerate() {
        let on = (i == 1) == app.packet_scope_all;
        let w = widgets::job_w(ctx, caps(label, T1)) + 18.0;
        let sr = Rect::from_min_size(pos2(x, y), vec2(w, 28.0));
        let resp = widgets::hit(ui, sr, ("pscope", i));
        if on {
            p.rect_filled(sr, 0.0, RAISED);
        }
        widgets::job_at(
            ctx,
            &p,
            sr.min + vec2(9.0, 7.0),
            caps(label, if on { T1 } else { T3 }),
            200.0,
        );
        if resp.clicked() {
            app.packet_scope_all = i == 1;
        }
        x = sr.max.x;
    }
    x += 16.0;
    let live = app.capture_procs.len();
    let mut cx = Cx {
        ctx,
        gfx: &mut app.gfx,
    };
    let cap_w = widgets::button_w(ctx, "Capture", false, true);
    let cr = Rect::from_min_size(pos2(x, y), vec2(cap_w, 28.0));
    let can = app.model.gate.enabled && crate::gate::is_elevated();
    if widgets::button(&mut cx, ui, &p, cr, "Capture", None, Btn::Primary, "pcap-start")
        .on_hover_text(if can {
            "Puts the capture driver (WinUSB) on the quarantined device(s) and logs every transfer. They never get their real driver."
        } else {
            "Needs the quarantine gate on and the app running as administrator: only devices the gate holds can be captured."
        })
        .clicked()
        && can
    {
        let only = if app.packet_scope_all { None } else { app.model.selected.clone() };
        app.capture_all(only);
    }
    x = cr.max.x + 8.0;
    if live > 0 {
        let mut cx = Cx {
            ctx,
            gfx: &mut app.gfx,
        };
        let w = widgets::button_w(ctx, "Stop", false, true);
        let sr = Rect::from_min_size(pos2(x, y), vec2(w, 28.0));
        if widgets::button(
            &mut cx,
            ui,
            &p,
            sr,
            "Stop",
            None,
            Btn::Secondary,
            "pcap-stop",
        )
        .on_hover_text("Stops every capture; each device goes back to blocked.")
        .clicked()
        {
            app.capture_stop_all();
        }
        x = sr.max.x + 8.0;
    }
    {
        let mut cx = Cx {
            ctx,
            gfx: &mut app.gfx,
        };
        let w = widgets::button_w(ctx, "Clear", false, true);
        let cl = Rect::from_min_size(pos2(x, y), vec2(w, 28.0));
        if widgets::button(&mut cx, ui, &p, cl, "Clear", None, Btn::Ghost, "pcap-clear").clicked() {
            app.model.packets.clear();
            app.packet_cache = PacketCache::default();
            app.packet_sel = None;
        }
        x = cl.max.x + 8.0;
    }
    {
        let mut cx = Cx {
            ctx,
            gfx: &mut app.gfx,
        };
        let label = "Save .pcap";
        let w = widgets::button_w(ctx, label, false, true);
        let sr = Rect::from_min_size(pos2(x, y), vec2(w, 28.0));
        let n = app.packet_cache.matched.len();
        if widgets::button(
            &mut cx,
            ui,
            &p,
            sr,
            label,
            None,
            Btn::Secondary,
            "pcap-save",
        )
        .on_hover_text(
            "Saves the packets shown here as a Wireshark file (USBPcap format) in Downloads",
        )
        .clicked()
            && n > 0
        {
            app.packet_note = Some(save_pcap(app));
        }
        x = sr.max.x + 16.0;
    }
    let fw = (bar.max.x - x - 260.0).clamp(160.0, 420.0);
    let fr = Rect::from_min_size(pos2(x, y), vec2(fw, 28.0));
    ui.put(
        fr,
        egui::TextEdit::singleline(&mut app.packet_filter)
            .hint_text("Filter: hid, 0x81, descriptor, a word it typed…")
            .font(uif(13.0)),
    );
    let status = format!(
        "{} shown · {} total{}",
        app.packet_cache.matched.len(),
        app.model.packets.len(),
        if live > 0 {
            format!(" · {live} live")
        } else {
            String::new()
        }
    );
    p.text(
        pos2(bar.max.x - 56.0, bar.center().y),
        Align2::RIGHT_CENTER,
        status,
        monof(11.0),
        if live > 0 { AMBER } else { T3 },
    );
    if let Some(note) = &app.packet_note {
        p.text(
            pos2(bar.max.x - 56.0, bar.max.y - 8.0),
            Align2::RIGHT_BOTTOM,
            note,
            uif(11.0),
            T3,
        );
    }
    // Close: back to the device view.
    let xr = Rect::from_center_size(pos2(bar.max.x - 26.0, bar.center().y), vec2(28.0, 28.0));
    let xresp = widgets::hit(ui, xr, "pcap-close").on_hover_text("Back to the device view");
    app.gfx.icon(
        ctx,
        &p,
        xr.min + vec2(8.0, 8.0),
        "close",
        1.0,
        if xresp.hovered() { T1 } else { T3 },
        2,
    );
    if xresp.clicked() {
        app.show_packets = false;
    }

    // ---- packet list
    let body = Rect::from_min_max(pos2(r.min.x, bar.max.y), r.max);
    let list_h = (body.height() * app.packet_split).clamp(80.0, (body.height() - 34.0).max(80.0));
    let head = Rect::from_min_size(body.min, vec2(body.width(), 26.0));
    p.rect_filled(head, 0.0, PANEL);
    let mut cxp = head.min.x + 16.0;
    for (name, w) in COLS {
        p.text(
            pos2(cxp, head.center().y),
            Align2::LEFT_CENTER,
            name,
            ui_strong(12.0),
            T2,
        );
        cxp += w;
    }
    p.text(
        pos2(cxp, head.center().y),
        Align2::LEFT_CENTER,
        "Info",
        ui_strong(12.0),
        T2,
    );
    widgets::hsep(&p, head.min.x, head.max.x, head.max.y);
    let list = Rect::from_min_max(
        pos2(body.min.x, head.max.y),
        pos2(body.max.x, body.min.y + list_h),
    );
    let n = app.packet_cache.matched.len();
    let t0 = app.model.packets.front().map(|p| p.t_us).unwrap_or(0);
    if n == 0 {
        let msg = if app.model.packets.is_empty() {
            "No packets yet. With the quarantine gate on, plug a device in and press Capture. It gets the capture driver in place of its own, and every transfer shows up here."
        } else {
            "Nothing matches the filter."
        };
        let mut j = job(msg, uif(13.0), T3, 0.0, Some(19.0));
        j.wrap.max_width = (list.width() - 80.0).min(620.0);
        let g = ctx.fonts(|f| f.layout_job(j));
        p.galley(list.min + vec2(24.0, 24.0), g, T3);
    } else {
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(list)
                .layout(egui::Layout::top_down(egui::Align::Min)),
        );
        let matched = app.packet_cache.matched.clone();
        let mut clicked = None;
        egui::ScrollArea::vertical()
            .id_salt("pcap-list")
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show_rows(&mut child, ROW_H, n, |ui, range| {
                for i in range {
                    let Some(pk) = packet(app, matched[i]) else {
                        continue;
                    };
                    let (row, resp) =
                        ui.allocate_exact_size(vec2(list.width(), ROW_H), Sense::click());
                    let pp = ui.painter();
                    let sel = app.packet_sel == Some(pk.no);
                    let bg = if sel {
                        SELECTED
                    } else if resp.hovered() {
                        RAISED
                    } else if i % 2 == 0 {
                        GROUND
                    } else {
                        PANEL
                    };
                    pp.rect_filled(row, 0.0, bg);
                    let proto = usbdecode::protocol(pk);
                    let pc = match proto {
                        "USBHID" => AMBER,
                        "USB" => T2,
                        _ => MINT,
                    };
                    let ep = format!("0x{:02X} {}", pk.ep, if pk.dir_in { "IN" } else { "OUT" });
                    let cells = [
                        (pk.no.to_string(), T3),
                        (
                            format!("{:.6}", pk.t_us.saturating_sub(t0) as f64 / 1e6),
                            T3,
                        ),
                        (device_label(app, &pk.device), T2),
                        (ep, T2),
                        (proto.to_string(), pc),
                        (pk.len.to_string(), T2),
                    ];
                    let mut x = row.min.x + 16.0;
                    for ((text, c), (_, w)) in cells.iter().zip(COLS.iter()) {
                        widgets::clip(
                            ctx,
                            pp,
                            pos2(x, row.min.y + 4.0),
                            text,
                            monof(12.0),
                            *c,
                            w - 10.0,
                        );
                        x += w;
                    }
                    widgets::clip(
                        ctx,
                        pp,
                        pos2(x, row.min.y + 4.0),
                        &usbdecode::info(pk),
                        monof(12.0),
                        if sel { T1 } else { T2 },
                        (row.max.x - x - 16.0).max(40.0),
                    );
                    if resp.clicked() {
                        clicked = Some(pk.no);
                    }
                }
            });
        if let Some(c) = clicked {
            app.packet_sel = Some(c);
        }
    }

    // Drag the line to give the list or the details more room; double-click folds the details.
    let grip = Rect::from_min_size(pos2(body.min.x, list.max.y - 3.0), vec2(body.width(), 7.0));
    let g = ui
        .interact(grip, ui.id().with("pcap-split"), Sense::click_and_drag())
        .on_hover_cursor(egui::CursorIcon::ResizeVertical);
    if g.dragged() {
        app.packet_split = ((list_h + g.drag_delta().y) / body.height()).clamp(0.15, 0.97);
    }
    if g.double_clicked() {
        app.packet_split = if app.packet_split > 0.9 { 0.56 } else { 0.97 };
    }
    if g.hovered() || g.dragged() {
        p.rect_filled(
            Rect::from_min_size(pos2(body.min.x, list.max.y - 1.0), vec2(body.width(), 2.0)),
            0.0,
            AMBER,
        );
    }
    // ---- detail: decoded fields and the bytes
    let det = Rect::from_min_max(pos2(body.min.x, list.max.y), body.max);
    if det.height() < 40.0 {
        return;
    }
    p.rect_filled(det, 0.0, PANEL);
    widgets::hsep(&p, det.min.x, det.max.x, det.min.y);
    let Some(pk) = app.packet_sel.and_then(|n| packet(app, n)).cloned() else {
        p.text(
            det.min + vec2(24.0, 24.0),
            Align2::LEFT_TOP,
            "Pick a packet to see its fields and bytes.",
            uif(13.0),
            T3,
        );
        return;
    };
    let split = det.min.x + det.width() * 0.5;
    let fields_r = Rect::from_min_max(det.min + vec2(0.0, 1.0), pos2(split, det.max.y));
    let hex_r = Rect::from_min_max(pos2(split, det.min.y + 1.0), det.max);
    ui.painter()
        .vline(split, det.y_range(), egui::Stroke::new(1.0, RULE));
    let title = format!(
        "Packet {} · {} · {}",
        pk.no,
        device_label(app, &pk.device),
        usbdecode::protocol(&pk)
    );
    let mut fc = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(fields_r.shrink(12.0))
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    egui::ScrollArea::vertical()
        .id_salt("pcap-fields")
        .auto_shrink([false, false])
        .show(&mut fc, |ui| {
            ui.label(egui::RichText::new(title).font(ui_strong(13.0)).color(T1));
            ui.add_space(6.0);
            for (k, v) in usbdecode::fields(&pk) {
                let indent = k.len() - k.trim_start().len();
                ui.horizontal(|ui| {
                    ui.add_space(indent as f32 * 6.0);
                    let head = v.is_empty();
                    ui.label(
                        egui::RichText::new(k.trim_start())
                            .font(if head { ui_strong(12.0) } else { uif(12.0) })
                            .color(if head { T1 } else { T3 }),
                    );
                    if !head {
                        ui.label(egui::RichText::new(v).font(monof(12.0)).color(T1));
                    }
                });
            }
        });
    let mut hc = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(hex_r.shrink(12.0))
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    egui::ScrollArea::vertical()
        .id_salt("pcap-hex")
        .auto_shrink([false, false])
        .show(&mut hc, |ui| {
            if let Some(s) = pk.setup {
                ui.label(
                    egui::RichText::new(format!(
                        "setup  {}",
                        s.iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    ))
                    .font(monof(12.0))
                    .color(AMBER),
                );
                ui.add_space(4.0);
            }
            if pk.data.is_empty() {
                ui.label(egui::RichText::new("no data").font(monof(12.0)).color(T3));
            }
            for (off, hex, text) in usbdecode::hexdump(&pk.data) {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(off).font(monof(12.0)).color(T3));
                    ui.label(egui::RichText::new(hex).font(monof(12.0)).color(T1));
                    ui.label(egui::RichText::new(text).font(monof(12.0)).color(T2));
                });
            }
        });
}

#[cfg(test)]
mod safe_dir_tests {
    use super::*;

    #[test]
    fn final_paths_compare_without_their_prefix() {
        assert!(same_path(
            r"\\?\C:\Users\me\Downloads",
            r"C:\Users\me\Downloads"
        ));
        assert!(same_path(
            r"\\?\C:\Users\me\Downloads",
            r"c:\users\ME\downloads\"
        ));
        assert!(same_path(r"\\?\UNC\srv\share\d", r"\\srv\share\d"));
        assert!(!same_path(
            r"\\?\C:\Windows\System32",
            r"C:\Users\me\Downloads"
        ));
    }

    /// On a normal profile the user's own Downloads passes (run with --ignored; machines with
    /// a redirected or re-owned Downloads legitimately fail it).
    #[test]
    #[ignore]
    fn the_users_downloads_is_accepted() {
        if let Err(e) = downloads() {
            panic!("{e}");
        }
    }

    #[test]
    fn links_and_files_are_refused() {
        let base = std::env::temp_dir().join(format!("nsbu-safedir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real = base.join("real");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        // A folder this (not elevated) user made: accepted, and a name is never reused.
        if !crate::gate::is_elevated() {
            let d = safe_dir(&real).unwrap();
            d.create("a.json", b"{}").unwrap();
            assert!(d.create("a.json", b"x").is_err());
            assert!(d.create(r"..\escape.txt", b"x").is_err());
            assert_eq!(std::fs::read(real.join("a.json")).unwrap(), b"{}");
        }
        // A junction (no admin rights needed to make one), and a path through it.
        let link = base.join("link");
        let made = std::process::Command::new(crate::win::system32().join("cmd.exe"))
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if made {
            let e = safe_dir(&link).err().unwrap();
            assert!(e.contains("junction"), "{e}");
            let e = safe_dir(&link.join("sub")).err().unwrap();
            assert!(e.contains("leads to"), "{e}");
        }
        // A file, and nothing at all.
        std::fs::write(base.join("file"), b"x").unwrap();
        assert!(safe_dir(&base.join("file")).is_err());
        assert!(safe_dir(&base.join("missing")).is_err());
        // Owned by someone else (System32 belongs to TrustedInstaller).
        assert!(safe_dir(&crate::win::system32()).is_err());
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&base);
        assert!(made, "mklink /J failed: the junction case was not tested");
    }
}
