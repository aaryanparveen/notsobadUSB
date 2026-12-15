//! Inspector: header, verdict, tabs and every detail the report holds.

use eframe::egui::{self, Align2, Color32, Context, Painter, Pos2, Rect, Sense, Ui, pos2, vec2};

use super::gfx::Pt;
use super::theme::*;
use super::widgets::{self, Badge, Btn, Cx};
use super::{App, Tab};
use crate::device::DeviceReport;
use crate::device::ids;
use crate::device::usb::{Config, Interface, UsbInfo};
use crate::engine::IfaceClass;

pub fn show(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().with_clip_rect(r);
    let Some(dev) = app.model.selected_device() else {
        empty(app, ctx, &p, r);
        return;
    };
    let report = dev.report.clone();
    let present = dev.present;
    let held = dev.held_keyboard && present;
    let letters = dev.letters.clone();
    let id = dev.id.clone();
    let title = dev.title();
    let surfaces = dev.surfaces.clone();
    let inspecting = dev.inspecting;

    // ---- header
    let hx = r.min.x + 24.0;
    let hy = r.min.y + 20.0;
    let plate = Rect::from_min_size(pos2(hx, hy), vec2(56.0, 56.0));
    let danger = report.as_ref().map(|r| r.risk.level == crate::device::risk::Level::Danger).unwrap_or(false) || held;
    p.rect_filled(plate, 0.0, if danger { VERM } else { RAISED });
    let icon = widgets::icon_for_surfaces(report.as_deref(), &surfaces);
    app.gfx.icon(ctx, &p, plate.min + vec2(10.0, 10.0), icon, 3.0, if danger { ON_INK } else { T1 }, 2);
    widgets::clip(ctx, &p, pos2(hx + 72.0, hy - 2.0), &title, ui_strong(22.0), if present { T1 } else { T2 }, 560.0);
    let mut line = Vec::new();
    if let Some(r) = report.as_deref() {
        if let Some(c) = &r.claimed_manufacturer {
            line.push(format!("\"{c}\""));
        }
        let kinds = super::rail::surface_words(Some(r));
        if !kinds.is_empty() {
            line.push(kinds);
        }
        if let Some(u) = &r.usb {
            line.push(format!("Port {} · {}", u.port, u.speed.short()));
        }
    }
    if !letters.is_empty() {
        line.push(format!("{letters}:"));
    }
    line.push(if !present { "removed".into() } else if held { "held, no input delivered".into() } else { "connected".into() });
    widgets::clip(ctx, &p, pos2(hx + 72.0, hy + 28.0), &line.join(" · "), uif(13.0), T2, 560.0);
    let pr = widgets::clip(ctx, &p, pos2(hx + 72.0, hy + 48.0), &id, monof(12.0), T3, 520.0);
    let cr = Rect::from_min_size(pos2(pr.max.x + 6.0, hy + 48.0), vec2(14.0, 14.0));
    let cresp = widgets::hit(ui, cr.expand(3.0), ("copyid", &id)).on_hover_text("Copy instance ID");
    app.gfx.icon(ctx, &p, cr.min, "copy", 1.0, if cresp.hovered() { T1 } else { T3 }, 2);
    if cresp.clicked() {
        widgets::copy(ctx, id.clone());
    }
    let kind = if held {
        Badge::Danger
    } else {
        report.as_ref().map(|r| Badge::of(r.risk.level)).unwrap_or(Badge::Unknown)
    };
    let mut cx = Cx { ctx, gfx: &mut app.gfx };
    let vb = widgets::verdict_big(&mut cx, &p, pos2(r.max.x - 24.0, hy), kind);
    if let Some(rep) = report.as_deref() {
        let neg = rep.risk.reasons.iter().filter(|x| x.weight >= 8).count();
        let notes = rep.risk.reasons.len() - neg;
        let s = if inspecting { "re-reading…".to_string() } else { format!("score {} · {} finding{} · {} note{}", rep.risk.score, neg, if neg == 1 { "" } else { "s" }, notes, if notes == 1 { "" } else { "s" }) };
        p.text(pos2(vb.max.x, vb.max.y + 6.0), Align2::RIGHT_TOP, s, uif(12.0), T2);
    }

    // ---- tabs
    let ty = r.min.y + 100.0;
    widgets::hsep(&p, r.min.x, r.max.x, ty + 39.0);
    let (nifs, nprops) = report
        .as_deref()
        .map(|r| (r.usb.as_ref().and_then(|u| u.config.as_ref()).map(|c| c.interfaces.iter().filter(|i| i.alt == 0).count()).unwrap_or(0), r.nodes.iter().map(|n| n.props.len()).sum::<usize>()))
        .unwrap_or((0, 0));
    let has_storage = report.as_ref().map(|r| !r.disks.is_empty()).unwrap_or(false);
    let tabs: Vec<(Tab, &str, Option<String>)> = vec![
        (Tab::Overview, "Overview", None),
        (Tab::Descriptors, "Descriptors", (nifs > 0).then(|| format!("{nifs} IF"))),
        (Tab::Interfaces, "Interfaces", report.as_ref().map(|r| r.nodes.len().to_string())),
        (Tab::Driver, "Driver stack", None),
        (Tab::Storage, "Storage", has_storage.then(|| report.as_ref().map(|r| r.disks.len().to_string()).unwrap_or_default())),
        (Tab::Properties, "Properties", Some(nprops.to_string())),
    ];
    let mut x = r.min.x + 10.0;
    for (t, l, c) in tabs {
        let (resp, w) = widgets::tab(ctx, ui, &p, x, ty, l, c, app.tab == t, ("tab", l));
        if resp.clicked() {
            app.tab = t;
        }
        x += w;
    }
    // Actions
    if let Some(rep) = report.clone() {
        let mut cx = Cx { ctx, gfx: &mut app.gfx };
        let w2 = widgets::button_w(ctx, "Save report", true, true);
        let r2 = Rect::from_min_size(pos2(r.max.x - 16.0 - w2, ty + 6.0), vec2(w2, 28.0));
        if widgets::button(&mut cx, ui, &p, r2, "Save report", Some("arrowout"), Btn::Ghost, "save").clicked() {
            if let Some(path) = save_report(&rep) {
                super::open_folder(path.parent().unwrap_or(&path));
            }
        }
        let w1 = widgets::button_w(ctx, "Copy report", true, true);
        let r1 = Rect::from_min_size(pos2(r2.min.x - 4.0 - w1, ty + 6.0), vec2(w1, 28.0));
        if widgets::button(&mut cx, ui, &p, r1, "Copy report", Some("copy"), Btn::Ghost, "copyrep").clicked() {
            widgets::copy(ctx, report_text(&rep));
        }
    }

    let mut content_top = ty + 40.0;
    // ---- switched off by the keyboard shield: one click to allow (the device itself is
    // off, so it cannot click this for itself)
    let sel_id = app.model.selected.clone();
    if let Some(id) = sel_id.filter(|id| app.model.device(id).is_some_and(|d| d.switched_off)) {
        let bar = Rect::from_min_size(pos2(r.min.x, content_top), vec2(r.width(), 64.0));
        p.rect_filled(bar, 0.0, VERM_FIELD);
        p.rect_filled(Rect::from_min_size(bar.min, vec2(3.0, bar.height())), 0.0, VERM);
        app.gfx.icon(ctx, &p, pos2(bar.min.x + 24.0, bar.min.y + 12.0), "lock", 1.0, VERM, 2);
        p.text(pos2(bar.min.x + 44.0, bar.min.y + 18.0), Align2::LEFT_CENTER, "Switched off: it can't type or click. Your own keyboard and mouse work as normal.", uif(13.0), T1);
        let mut cx = Cx { ctx, gfx: &mut app.gfx };
        let w = widgets::button_w(ctx, "Allow it", false, true);
        let br = Rect::from_min_size(pos2(bar.min.x + 44.0, bar.min.y + 30.0), vec2(w, 28.0));
        if widgets::button(&mut cx, ui, &p, br, "Allow it", None, Btn::Primary, "allow-off").clicked() {
            app.engine.allow_switched_off(&id);
        }
        p.text(pos2(br.max.x + 12.0, br.center().y), Align2::LEFT_CENTER, "until you unplug it · or leave it off", uif(12.0), T3);
        content_top += 64.0;
    }
    // ---- approval card for devices the quarantine gate is holding
    let sel_off = app.model.selected.as_deref().and_then(|id| app.model.device(id)).is_some_and(|d| d.switched_off);
    if let Some(rep) = report.as_ref().filter(|r| r.driverless && r.present && app.model.gate.enabled && !sel_off) {
        let dev_id = app.model.selected.clone().unwrap_or_else(|| rep.instance.clone());
        let outcome = app.model.gate_outcome.as_ref().filter(|(d, _, _)| *d == dev_id).cloned();
        let busy = app.model.gate_busy;
        if app.model.gate_dismissed.contains(&dev_id) && !busy {
            // Collapsed: kept blocked this session.
            let bar = Rect::from_min_size(pos2(r.min.x, content_top), vec2(r.width(), 40.0));
            p.rect_filled(bar, 0.0, ASH_FIELD);
            app.gfx.icon(ctx, &p, pos2(bar.min.x + 24.0, bar.min.y + 12.0), "lock", 1.0, T3, 2);
            p.text(pos2(bar.min.x + 44.0, bar.center().y), Align2::LEFT_CENTER, "Kept blocked: no driver, nothing can reach this device.", uif(13.0), T2);
            let w = widgets::button_w(ctx, "Decide again", false, true);
            let br = Rect::from_min_size(pos2(bar.max.x - 16.0 - w, bar.min.y + 6.0), vec2(w, 28.0));
            let mut cx = Cx { ctx, gfx: &mut app.gfx };
            if widgets::button(&mut cx, ui, &p, br, "Decide again", None, Btn::Ghost, "gate-again").clicked() {
                app.model.gate_dismissed.remove(&dev_id);
            }
            content_top += 40.0;
        } else {
            let level = rep.risk.level;
            let (field, accent) = match level {
                crate::device::risk::Level::Danger => (VERM_FIELD, VERM),
                crate::device::risk::Level::Clean => (AMBER_FIELD, AMBER),
                _ => (AMBER_FIELD, AMBER),
            };
            const CARD_H: f32 = 132.0;
            let bar = Rect::from_min_size(pos2(r.min.x, content_top), vec2(r.width(), CARD_H));
            p.rect_filled(bar, 0.0, field);
            p.rect_filled(Rect::from_min_size(bar.min, vec2(3.0, bar.height())), 0.0, accent);
            app.gfx.icon(ctx, &p, pos2(bar.min.x + 24.0, bar.min.y + 12.0), "lock", 1.0, accent, 2);
            let head = p.text(pos2(bar.min.x + 44.0, bar.min.y + 18.0), Align2::LEFT_CENTER, "Waiting for your OK · no driver loaded", uif(14.0), T1);
            widgets::clip(ctx, &p, pos2(head.max.x + 12.0, bar.min.y + 11.0), &format!("{} · {}", level.label(), rep.risk.summary), uif(13.0), accent, (bar.max.x - head.max.x - 28.0).max(40.0));
            // Our own facts first: functions from the descriptors, VID:PID from our table.
            // Device-supplied names come after, quoted, capped and marked unverified.
            let funcs = format!("Functions: {}", crate::gate::functions_summary(rep));
            p.text(pos2(bar.min.x + 44.0, bar.min.y + 40.0), Align2::LEFT_CENTER, funcs, uif(13.0), T1);
            let names = format!(
                "{}  ·  {}  ·  names it gives itself (unverified): {} by {}",
                rep.vid_pid(),
                rep.vendor_label,
                crate::gate::untrusted_label(rep.claimed_product.as_deref()),
                crate::gate::untrusted_label(rep.claimed_manufacturer.as_deref())
            );
            widgets::clip(ctx, &p, pos2(bar.min.x + 44.0, bar.min.y + 52.0), &names, uif(12.0), T3, bar.width() - 60.0);
            let status: Option<(String, Color32)> = if busy && app.model.gate_inflight.as_deref() == Some(dev_id.as_str()) {
                Some(("Waiting for the admin prompt, then the helper's own confirmation…".into(), T2))
            } else {
                outcome.map(|(_, ok, msg)| (if ok { format!("Done: {msg}") } else { format!("Not allowed: {msg}") }, if ok { MINT } else { VERM }))
            };
            if let Some((t, c)) = status {
                widgets::clip(ctx, &p, pos2(bar.min.x + 44.0, bar.min.y + 70.0), &t, uif(12.0), c, bar.width() - 60.0);
            } else {
                let hint = if crate::gate::has_hid(rep) {
                    "Doing nothing keeps it blocked. If you allow its keyboard, the keyboard shield still holds it until you type the unlock code."
                } else {
                    "Allow only what you expect this device to be. Doing nothing keeps it blocked."
                };
                widgets::clip(ctx, &p, pos2(bar.min.x + 44.0, bar.min.y + 70.0), hint, uif(12.0), T3, bar.width() - 60.0);
            }
            let ifs: Vec<u8> = rep.usb.as_ref().and_then(|u| u.config.as_ref()).map(|c| c.interfaces.iter().map(|i| i.class).collect()).unwrap_or_default();
            let dev_class = rep.usb.as_ref().map(|u| u.device.class).unwrap_or(0);
            let has = |c: u8| ifs.contains(&c) || dev_class == c;
            // (label, mode, always); None mode = keep blocked.
            let mut btns: Vec<(&str, Option<crate::gate::Mode>, bool)> = Vec::new();
            if has(0x08) {
                btns.push(("Allow storage, read-only", Some(crate::gate::Mode::StorageReadOnly), false));
            }
            if has(0x03) {
                btns.push(("Allow keyboard/mouse only", Some(crate::gate::Mode::HidOnly), false));
            }
            let hid = crate::gate::has_hid(rep);
            btns.push((if hid { "Allow everything once, incl. keyboard" } else { "Allow everything once" }, Some(crate::gate::Mode::Full), false));
            if rep.serial_is_unique {
                btns.push((if hid { "Always, incl. keyboard" } else { "Allow always" }, Some(crate::gate::Mode::Full), true));
            }
            btns.push(("Keep blocked", None, false));
            let mut x = bar.min.x + 44.0;
            let mut clicked = None;
            for (i, (label, mode, always)) in btns.iter().enumerate() {
                let w = widgets::button_w(ctx, label, false, true);
                let br = Rect::from_min_size(pos2(x, bar.min.y + 90.0), vec2(w, 28.0));
                let kind = match mode {
                    None => Btn::Ghost,
                    Some(crate::gate::Mode::Full) => Btn::Danger,
                    _ if i == 0 => Btn::Primary,
                    _ => Btn::Secondary,
                };
                let mut cx = Cx { ctx, gfx: &mut app.gfx };
                if widgets::button(&mut cx, ui, &p, br, label, None, kind, ("gate", i)).clicked() && !busy {
                    clicked = Some((*mode, *always));
                }
                x = br.max.x + 8.0;
            }
            match clicked {
                Some((Some(mode), always)) => {
                    // An allowed keyboard still meets the keyboard shield: arm it first, so the
                    // new keyboard is held (keys blocked and shown) until the unlock code.
                    if hid && mode != crate::gate::Mode::StorageReadOnly && !app.engine.is_armed() {
                        app.engine.arm();
                    }
                    let fp = crate::gate::fingerprint(rep);
                    app.gate_approve(&rep.instance.clone(), mode, always, &fp);
                }
                Some((None, _)) => {
                    app.model.gate_dismissed.insert(dev_id);
                }
                None => {}
            }
            content_top += CARD_H;
        }
    }

    // ---- content
    let content = Rect::from_min_max(pos2(r.min.x, content_top), r.max);
    let Some(rep) = report else {
        let pc = ui.painter().with_clip_rect(content);
        app.gfx.ptext(ctx, &pc, content.min + vec2(24.0, 24.0), "READING", 3.0, T3, Pt::default());
        pc.text(content.min + vec2(24.0, 60.0), Align2::LEFT_TOP, "Asking the hub and Windows for everything about this device…", uif(13.0), T3);
        return;
    };
    let situation = {
        let e = app.model.selected.as_deref().and_then(|id| app.model.device(id));
        Situation {
            gate_on: app.model.gate.enabled,
            armed: app.engine.is_armed(),
            present: e.map(|e| e.present).unwrap_or(rep.present),
            held: e.map(|e| e.held_keyboard).unwrap_or(false),
            keys_blocked: e.map(|e| e.keys_while_held).unwrap_or(0),
            letters: e.map(|e| e.letters.clone()).unwrap_or_default(),
            burst: e.and_then(|e| e.burst.map(|(r, n)| (super::rule_words(r), n))),
            arrived_after_arming: e.map(|e| e.origin == super::state::Origin::New).unwrap_or(false),
            first_seen: e.map(|e| e.first_seen.clone()).unwrap_or_default(),
            switched_off: e.map(|e| e.switched_off).unwrap_or(false),
        }
    };
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(content).layout(egui::Layout::top_down(egui::Align::Min)));
    let key = format!("insp:{:?}:{}", app.tab as u8, rep.instance);
    let prev_h = ctx.data(|d| d.get_temp::<f32>(egui::Id::new(&key))).unwrap_or(content.height());
    egui::ScrollArea::vertical().id_salt(("insp", app.tab as u8, &rep.instance)).auto_shrink([false, false]).show(&mut child, |ui| {
        let (area, _) = ui.allocate_exact_size(vec2(content.width(), prev_h.max(content.height() - 2.0)), Sense::hover());
        let p = ui.painter().clone();
        let mut cx = Cx { ctx, gfx: &mut app.gfx };
        let h = match app.tab {
            Tab::Overview => overview(&mut cx, ui, &p, area, &rep, &situation),
            Tab::Descriptors => descriptors(&mut cx, ui, &p, area, &rep),
            Tab::Interfaces => interfaces(&mut cx, ui, &p, area, &rep),
            Tab::Driver => driver(&mut cx, ui, &p, area, &rep),
            Tab::Storage => storage_tab(&mut cx, ui, &p, area, &rep),
            Tab::Properties => properties(&mut cx, ui, &p, area, &rep),
        };
        let h = h + 32.0;
        if (h - prev_h).abs() > 0.5 {
            ctx.data_mut(|d| d.insert_temp(egui::Id::new(&key), h));
            ctx.request_repaint();
        }
    });
}

fn empty(app: &mut App, ctx: &Context, p: &Painter, r: Rect) {
    let c = r.center();
    let s = app.gfx.ptext_size("NO DEVICE", 4.0, false);
    app.gfx.ptext(ctx, p, pos2(c.x - s.x / 2.0, c.y - 40.0), "NO DEVICE", 4.0, T3, Pt::default());
    p.text(pos2(c.x, c.y + 10.0), Align2::CENTER_TOP, "Plug something in, or pick a device on the left.", uif(13.0), T3);
}

// ------------------------------------------------------------------ helpers

struct Col {
    x: f32,
    y: f32,
    w: f32,
}

fn reason_row(cx: &mut Cx, p: &Painter, c: &mut Col, icon: &str, color: Color32, text: &str, ev: &str) {
    cx.gfx.icon(cx.ctx, p, pos2(c.x, c.y + 7.0), icon, 1.0, color, 2);
    let ew = if ev.is_empty() { 0.0 } else { widgets::text_w(cx.ctx, ev, monof(12.0)) + 12.0 };
    widgets::clip(cx.ctx, p, pos2(c.x + 22.0, c.y + 4.0), text, uif(13.0), T1, c.w - 22.0 - ew);
    if !ev.is_empty() {
        p.text(pos2(c.x + c.w, c.y + 13.0), Align2::RIGHT_CENTER, ev, monof(12.0), T2);
    }
    c.y += 26.0;
}

fn kv(cx: &mut Cx, ui: &Ui, p: &Painter, c: &mut Col, k: &str, v: &str, aside: Option<&str>) {
    let resp = widgets::kv(cx, ui, p, pos2(c.x, c.y), c.w, k, v, aside, T1, ("kv", k, c.x as i32, c.y as i32));
    if resp.clicked() {
        widgets::copy(cx.ctx, v.to_string());
    }
    c.y += 24.0;
}

fn sec(cx: &mut Cx, p: &Painter, c: &mut Col, t: &str, note: Option<&str>) {
    c.y += widgets::section(cx, p, pos2(c.x, c.y), c.w, t, note);
}

fn wrap_text(cx: &Cx, p: &Painter, c: &mut Col, s: &str, font: egui::FontId, color: Color32, lh: f32) {
    let mut j = job(s, font, color, 0.0, Some(lh));
    j.wrap.max_width = c.w;
    let g = cx.ctx.fonts(|f| f.layout_job(j));
    let h = g.size().y;
    p.galley(pos2(c.x, c.y), g, color);
    c.y += h;
}

fn hex(v: u16) -> String {
    format!("0x{v:04X}")
}

// ------------------------------------------------------------------ overview

/// What the app knows about this device right now, beyond its report.
pub struct Situation {
    gate_on: bool,
    armed: bool,
    present: bool,
    held: bool,
    keys_blocked: u32,
    letters: String,
    burst: Option<(&'static str, u32)>,
    arrived_after_arming: bool,
    first_seen: String,
    switched_off: bool,
}

/// Plain-language account of what this device is, what it is doing and what the app is
/// doing about it. Facts first; device-supplied names are quoted and marked as claims.
fn story(r: &DeviceReport, s: &Situation) -> Vec<(Color32, String)> {
    let mut out: Vec<(Color32, String)> = Vec::new();
    let funcs = crate::gate::functions_summary(r);
    let has = |c: IfaceClass| r.nodes.iter().any(|n| n.interface_paths.iter().any(|(k, _)| *k == c));
    let kbd_fn = crate::gate::has_hid(r);
    out.push((T1, format!(
        "What it is: a USB device from {} ({}) with these functions: {}. It calls itself {} (unverified: any device can claim any name).",
        r.vendor_label, r.vid_pid(), funcs, crate::gate::untrusted_label(r.claimed_product.as_deref())
    )));
    if !s.present {
        out.push((T2, format!("Now: unplugged. First seen {}.", if s.first_seen.is_empty() { "earlier".into() } else { format!("at {}", s.first_seen) })));
    } else if s.switched_off {
        out.push((VERM, "Now: switched off by the keyboard shield because it has a keyboard or mouse you haven't trusted. Windows has it turned off, so it can't type, click or press media keys. Your own keyboard and mouse are not affected.".into()));
    } else if r.driverless && s.gate_on {
        out.push((AMBER, "Now: held by the quarantine gate. Windows has loaded no driver for it, so it cannot type, click, use the network or show files. Nothing it does reaches this PC until you decide on the card above.".into()));
    } else if r.driverless {
        out.push((T2, "Now: it has no driver (Windows did not install one), so it cannot act on this PC.".into()));
    } else {
        let mut acts: Vec<&str> = Vec::new();
        if has(IfaceClass::Keyboard) { acts.push("type as a keyboard"); }
        if has(IfaceClass::Mouse) { acts.push("move the pointer and click"); }
        if has(IfaceClass::Network) { acts.push("act as a network adapter"); }
        if has(IfaceClass::SerialPort) { acts.push("open a serial port"); }
        if has(IfaceClass::Disk) || has(IfaceClass::Volume) { acts.push("show up as a disk"); }
        if acts.is_empty() {
            out.push((T2, "Now: connected and working. Windows created nothing for it that can type, click, network or store files.".into()));
        } else {
            out.push((T1, format!("Now: connected with drivers loaded. Through Windows it can {}.", acts.join(", "))));
        }
    }
    if s.held {
        let mut t = format!("Keyboard shield: holding its keyboard. {} keystrokes blocked so far; none reached any program.", s.keys_blocked);
        if !s.letters.is_empty() {
            t.push_str(&format!(" It tried to type: \"{}\".", s.letters.chars().take(120).collect::<String>()));
        }
        t.push_str(" It stays blocked until you type the unlock code shown on the hold screen, or unplug it.");
        out.push((VERM, t));
    } else if let Some((rule, n)) = s.burst {
        out.push((VERM, format!("Keyboard shield: it typed like a machine ({rule}); {n} keystrokes were blocked.")));
    } else if (has(IfaceClass::Keyboard) || kbd_fn) && s.present && !r.driverless {
        out.push(if !s.armed {
            (AMBER, "Keyboard shield: OFF, so nothing stops this keyboard from typing. Turn the shield on in the left panel.".to_string())
        } else if s.arrived_after_arming {
            (T2, "Keyboard shield: you let this keyboard type (unlock code). The shield still blocks typing that is faster than a person.".to_string())
        } else {
            (T2, "Keyboard shield: this keyboard was here when the shield was turned on. The shield still blocks typing that is faster than a person.".to_string())
        });
    }
    let level = r.risk.level;
    let c = match level {
        crate::device::risk::Level::Danger => VERM,
        crate::device::risk::Level::Caution => AMBER,
        crate::device::risk::Level::Clean => MINT,
        _ => T2,
    };
    out.push((c, format!("Verdict: {}. {} The reasons are listed below.", level.label(), r.risk.summary)));
    out
}

fn overview(cx: &mut Cx, ui: &Ui, p: &Painter, a: Rect, r: &DeviceReport, s: &Situation) -> f32 {
    // WHAT'S HAPPENING: full width, plain sentences, before any detail.
    let mut top = Col { x: a.min.x + 24.0, y: a.min.y + 20.0, w: a.width() - 48.0 };
    sec(cx, p, &mut top, "WHAT'S HAPPENING", None);
    for (color, line) in story(r, s) {
        wrap_text(cx, p, &mut top, &line, uif(13.0), color, 19.0);
        top.y += 8.0;
    }
    top.y += 14.0;

    let colw = ((a.width() - 72.0) / 2.0).max(300.0);
    let mut l = Col { x: a.min.x + 24.0, y: top.y, w: colw };
    let mut rc = Col { x: a.min.x + 48.0 + colw, y: top.y, w: colw };

    // VERDICT
    sec(cx, p, &mut l, "VERDICT", Some(&format!("score {}", r.risk.score)));
    wrap_text(cx, p, &mut l, &r.risk.summary, ui_strong(13.0), T1, 18.0);
    l.y += 6.0;
    if let Some(e) = &r.error {
        reason_row(cx, p, &mut l, "danger", VERM, e, "");
    }
    for reason in &r.risk.reasons {
        let (icon, c) = if reason.weight >= 20 { ("danger", VERM) } else if reason.weight >= 8 { ("warn", AMBER) } else { ("info", T3) };
        reason_row(cx, p, &mut l, icon, c, &reason.text, &format!("+{}", reason.weight));
    }
    for (text, ev) in positives(r) {
        reason_row(cx, p, &mut l, "check", MINT, &text, &ev);
    }
    l.y += 20.0;

    // IDENTITY
    sec(cx, p, &mut l, "IDENTITY", Some("vendor from VID table · strings are claims"));
    let vendor = r.vid.and_then(ids::vendor_name);
    kv(cx, ui, p, &mut l, "Vendor ID", &r.vid.map(hex).unwrap_or("-".into()), Some(vendor.unwrap_or("no registered vendor name")));
    kv(cx, ui, p, &mut l, "Product ID", &r.pid.map(hex).unwrap_or("-".into()), None);
    let serial_note = if r.serial.is_some() {
        if r.serial_is_unique { "unique per device" } else { "from descriptor" }
    } else {
        "none: Windows tracks it by port"
    };
    kv(cx, ui, p, &mut l, "Serial number", r.serial.as_deref().unwrap_or("-"), Some(serial_note));
    if let Some(u) = &r.usb {
        let d = &u.device;
        kv(cx, ui, p, &mut l, "Manufacturer", &r.claimed_manufacturer.as_ref().map(|s| format!("\"{s}\"")).unwrap_or("-".into()), Some(&format!("iManufacturer · string {}", d.i_manufacturer)));
        kv(cx, ui, p, &mut l, "Product", &r.claimed_product.as_ref().map(|s| format!("\"{s}\"")).unwrap_or("-".into()), Some(&format!("iProduct · string {}", d.i_product)));
        kv(cx, ui, p, &mut l, "USB version", &hex(d.bcd_usb), Some(&format!("bcdUSB · USB {}", ids::bcd(d.bcd_usb))));
        kv(cx, ui, p, &mut l, "Device release", &hex(d.bcd_device), Some(&format!("bcdDevice · {}", ids::bcd(d.bcd_device))));
        kv(cx, ui, p, &mut l, "Class", &format!("{:02X} / {:02X} / {:02X}", d.class, d.subclass, d.protocol), Some(ids::class_name(d.class)));
        kv(cx, ui, p, &mut l, "Speed", u.speed.short(), Some(&u.speed.label()));
        kv(cx, ui, p, &mut l, "EP0 max packet", &format!("{} B", d.max_packet0), None);
        kv(cx, ui, p, &mut l, "Port", &format!("{} · address {}", u.port, u.address), r.location.as_deref());
    } else if let Some(c) = &r.claimed_product {
        kv(cx, ui, p, &mut l, "Product", &format!("\"{c}\""), Some("bus-reported"));
    }
    kv(cx, ui, p, &mut l, "Instance ID", &r.instance, None);
    if let Some(n) = r.nodes.first() {
        for key in ["Container ID", "First install date", "Last arrival", "Last removal"] {
            if let Some(pr) = n.props.iter().find(|x| x.name == key) {
                kv(cx, ui, p, &mut l, key, &pr.value, None);
            }
        }
    }
    kv(cx, ui, p, &mut l, "Inspected in", &format!("{} ms", r.inspect_ms), None);

    // INTERFACES (chips)
    sec(cx, p, &mut rc, "INTERFACES", Some(&format!("{} created by Windows", r.nodes.iter().map(|n| n.interface_paths.len()).sum::<usize>())));
    let mut x = rc.x;
    let mut y = rc.y;
    let mut chips: Vec<(&str, String, String, bool)> = Vec::new();
    let mut counts: std::collections::BTreeMap<String, (usize, &str, bool, String)> = Default::default();
    for n in &r.nodes {
        for (c, path) in &n.interface_paths {
            let (icon, risk) = match c {
                IfaceClass::Keyboard => ("keyboard", true),
                IfaceClass::Mouse => ("mouse", true),
                IfaceClass::Network => ("network", true),
                IfaceClass::SerialPort => ("serial", true),
                IfaceClass::CdRom => ("cdrom", true),
                IfaceClass::Disk => ("disk", false),
                IfaceClass::Volume => ("volume", false),
                _ => ("chip", false),
            };
            let short = path.rsplit('#').nth(1).map(|g| g.chars().take(8).collect::<String>()).unwrap_or_default();
            let e = counts.entry(c.label().to_string()).or_insert((0, icon, risk, short));
            e.0 += 1;
        }
    }
    for d in &r.disks {
        for v in &d.volumes {
            let m = v.mount_points.first().cloned().unwrap_or_default();
            counts.insert("VOLUME".into(), (1, "volume", false, format!("{} {}", m.trim_end_matches('\\'), v.filesystem.clone().unwrap_or_default())));
        }
    }
    for (label, (n, icon, risk, aside)) in counts {
        chips.push((icon, label, if n > 1 { format!("×{n}") } else { aside }, risk));
    }
    if chips.is_empty() {
        wrap_text(cx, p, &mut rc, "Windows created no attack-relevant interfaces for this device.", uif(12.0), T3, 16.0);
    }
    for (icon, label, aside, risk) in &chips {
        let w = widgets::job_w(cx.ctx, caps(label, T1)) + 40.0 + widgets::text_w(cx.ctx, aside, monof(11.0));
        if x + w > rc.x + rc.w {
            x = rc.x;
            y += 32.0;
        }
        let cr = widgets::chip(cx, p, pos2(x, y), Some(icon), label, aside, *risk);
        x = cr.max.x + 6.0;
    }
    if !chips.is_empty() {
        rc.y = y + 26.0;
    }
    rc.y += 20.0;

    // CONFIGURATION tree
    if let Some(u) = &r.usb {
        sec(cx, p, &mut rc, "CONFIGURATION", Some("read from the hub"));
        tree(cx, p, &mut rc, u, false);
        rc.y += 20.0;
    }

    // STORAGE
    for d in &r.disks {
        sec(cx, p, &mut rc, "STORAGE", Some("metadata only · never opened"));
        let ident = [d.vendor.clone(), d.product.clone(), d.revision.clone()].into_iter().flatten().collect::<Vec<_>>().join(" · ");
        kv(cx, ui, p, &mut rc, "SCSI identity", &ident, None);
        kv(cx, ui, p, &mut rc, "Disk serial", d.serial.as_deref().unwrap_or("-"), None);
        kv(cx, ui, p, &mut rc, "Capacity", &d.size.map(crate::win::human_bytes).unwrap_or("-".into()), d.bytes_per_sector.map(|b| format!("{b} B sectors")).as_deref());
        kv(cx, ui, p, &mut rc, "Partitions", &format!("{} · {}", d.partition_style.clone().unwrap_or("-".into()), d.partitions.len()), d.disk_id.as_deref());
        for v in &d.volumes {
            let m = v.mount_points.join(" ");
            let fsl = format!("{} {}", v.filesystem.clone().unwrap_or("not mounted".into()), v.label.clone().map(|l| format!("\"{l}\"")).unwrap_or_default());
            kv(cx, ui, p, &mut rc, "Volume", if m.is_empty() { "no drive letter" } else { &m }, Some(&fsl));
        }
        rc.y += 20.0;
    }
    // NETWORK
    for n in &r.nets {
        sec(cx, p, &mut rc, "NETWORK", Some("rogue adapters can reroute traffic"));
        kv(cx, ui, p, &mut rc, "Adapter", &n.friendly, Some(&n.description));
        kv(cx, ui, p, &mut rc, "MAC", &n.mac, Some(crate::device::net::if_type_name(n.if_type)));
        kv(cx, ui, p, &mut rc, "Status", if n.oper_up { "up" } else { "down" }, None);
        kv(cx, ui, p, &mut rc, "IPv4", &n.ipv4.join(", "), None);
        kv(cx, ui, p, &mut rc, "Gateway", &n.gateways.join(", "), Some("a stick that hands out a gateway can capture traffic"));
        rc.y += 20.0;
    }
    if !r.ports.is_empty() {
        sec(cx, p, &mut rc, "SERIAL", None);
        for (inst, port) in &r.ports {
            kv(cx, ui, p, &mut rc, port, inst, None);
        }
        rc.y += 20.0;
    }
    // HID
    if !r.hid.is_empty() {
        sec(cx, p, &mut rc, "HID", Some(&format!("{} collections", r.hid.len())));
        for h in &r.hid {
            let aside = format!("in {} · out {} · feat {}{}", h.input_len, h.output_len, h.feature_len, if h.is_keyboard() { if h.has_led_output { " · LEDs" } else { " · no LEDs" } } else { "" });
            kv(cx, ui, p, &mut rc, &format!("{:04X}:{:04X}", h.usage_page, h.usage), &h.usage_name(), Some(&aside));
        }
    }
    l.y.max(rc.y) - a.min.y
}

fn positives(r: &DeviceReport) -> Vec<(String, String)> {
    let mut v = Vec::new();
    let kb = r.has(IfaceClass::Keyboard);
    let att = [IfaceClass::Keyboard, IfaceClass::Mouse, IfaceClass::Network, IfaceClass::SerialPort, IfaceClass::CdRom];
    let n_att = att.iter().filter(|c| r.has(**c)).count();
    if r.usb.is_some() || !r.nodes.is_empty() {
        if r.has(IfaceClass::Disk) && n_att == 0 {
            v.push(("Exposes only a mass-storage interface".into(), "08/06/50".into()));
        }
        if n_att == 0 {
            v.push(("No keyboard, mouse, network, serial or CD-ROM".into(), "0 of 5".into()));
        }
        if r.attack_match.is_none() && r.vid.is_some() {
            v.push(("VID:PID is not on the attack-platform list".into(), r.vid_pid()));
        }
        if let Some(c) = r.usb.as_ref().and_then(|u| u.config.as_ref()) {
            if c.anomalies.is_empty() {
                v.push(("Descriptors are well-formed".into(), format!("{} B", c.total_len)));
            }
        }
        if kb && r.hid.iter().any(|h| h.is_keyboard() && h.has_led_output) {
            v.push(("Keyboard has an LED output report".into(), "Caps/Num".into()));
        }
        if let (Some(s), Some(d)) = (&r.serial, r.disks.first().and_then(|d| d.serial.as_ref())) {
            if d.contains(s.as_str()) || s.contains(d.as_str()) {
                v.push(("Serial number present, matches disk serial".into(), s.clone()));
            }
        }
    }
    v
}

// ------------------------------------------------------------------ descriptor tree

fn tree(cx: &mut Cx, p: &Painter, c: &mut Col, u: &UsbInfo, detailed: bool) {
    let d = &u.device;
    let row = |cx: &mut Cx, p: &Painter, c: &mut Col, indent: usize, tg: &str, risk: bool, text: &str, dim: &str| {
        let x = c.x + indent as f32 * 22.0;
        if indent > 0 {
            let lx = x - 13.0;
            p.line_segment([pos2(lx + 0.5, c.y - 6.0), pos2(lx + 0.5, c.y + 11.0)], egui::Stroke::new(1.0, RULE_STRONG));
            p.line_segment([pos2(lx, c.y + 11.5), pos2(x - 4.0, c.y + 11.5)], egui::Stroke::new(1.0, RULE_STRONG));
        }
        let (tc, bc) = if risk { (VERM, VERM) } else { (T2, RULE_STRONG) };
        let t = widgets::tag(cx.ctx, p, pos2(x, c.y + 3.0), tg, tc, bc);
        let mut j = egui::text::LayoutJob::default();
        j.append(text, 0.0, egui::TextFormat { font_id: monof(12.0), color: if risk { VERM } else { T1 }, ..Default::default() });
        if !dim.is_empty() {
            j.append(&format!(" {dim}"), 0.0, egui::TextFormat { font_id: monof(12.0), color: T3, ..Default::default() });
        }
        widgets::job_at(cx.ctx, p, pos2(t.max.x + 8.0, c.y + 3.0), j, c.x + c.w - t.max.x - 8.0);
        c.y += 22.0;
    };
    row(cx, p, c, 0, "DEVICE", false, &format!("USB {} · {} configuration{} · EP0 {} B", ids::bcd(d.bcd_usb), d.num_configs, if d.num_configs == 1 { "" } else { "s" }, d.max_packet0), &format!("{:02X}/{:02X}/{:02X}", d.class, d.subclass, d.protocol));
    let Some(cfg) = &u.config else {
        row(cx, p, c, 1, "CONFIG", false, "not readable", "");
        return;
    };
    let ifs: Vec<&Interface> = cfg.interfaces.iter().filter(|i| detailed || i.alt == 0).collect();
    row(
        cx,
        p,
        c,
        1,
        &format!("CONFIG {}", cfg.value),
        false,
        &format!("{} · {} mA · {} interface{}", if cfg.self_powered() { "self-powered" } else { "bus-powered" }, cfg.max_power_ma, cfg.num_interfaces, if cfg.num_interfaces == 1 { "" } else { "s" }),
        if cfg.remote_wakeup() { "· remote wakeup" } else { "" },
    );
    for iad in &cfg.iads {
        row(cx, p, c, 2, "IAD", false, &format!("IF {}..{} · {:02X}/{:02X}/{:02X}", iad.first, iad.first + iad.count.saturating_sub(1), iad.class, iad.subclass, iad.protocol), ids::interface_triple(iad.class, iad.subclass, iad.protocol).unwrap_or(""));
    }
    for i in ifs {
        let risky = matches!((i.class, i.subclass, i.protocol), (0x03, _, 0x01) | (0x02, 0x02, _) | (0x02, 0x06, _) | (0x02, 0x0D, _) | (0xE0, 0x01, 0x03) | (0xEF, 0x04, 0x01) | (0x08, 0x02, _));
        let tg = if i.alt > 0 { format!("IF {}.{}", i.number, i.alt) } else { format!("IF {}", i.number) };
        let desc = ids::interface_triple(i.class, i.subclass, i.protocol).unwrap_or(ids::class_name(i.class));
        let name = i.name.as_ref().map(|n| format!("\"{n}\"")).unwrap_or_default();
        row(cx, p, c, 2, &tg, risky, &format!("{:02X}/{:02X}/{:02X}", i.class, i.subclass, i.protocol), &format!("{desc} {name}"));
        if let Some(h) = &i.hid {
            let rd = i.report_descriptor.as_ref().map(|r| format!("· got {} B", r.len())).unwrap_or_default();
            row(cx, p, c, 3, "HID", false, &format!("{} · report descriptor {} B", ids::bcd(h.bcd_hid), h.report_len), &rd);
        }
        if detailed && !i.class_specific.is_empty() {
            row(cx, p, c, 3, "CS", false, &format!("{} class-specific descriptors", i.class_specific.len()), "");
        }
        for e in &i.endpoints {
            let iv = if e.attributes & 3 == 3 { format!(" · {} ms", e.interval) } else { String::new() };
            row(cx, p, c, 3, &format!("EP 0x{:02X}", e.address), false, &format!("{} {} {} B{}", if e.dir_in() { "IN " } else { "OUT" }, e.transfer(), e.max_packet & 0x7FF, iv), "");
        }
    }
    for a in &cfg.anomalies {
        row(cx, p, c, 1, "ANOMALY", true, a, "");
    }
}

// ------------------------------------------------------------------ descriptors tab

fn descriptors(cx: &mut Cx, ui: &Ui, p: &Painter, a: Rect, r: &DeviceReport) -> f32 {
    let colw = ((a.width() - 72.0) / 2.0).max(300.0);
    let mut l = Col { x: a.min.x + 24.0, y: a.min.y + 20.0, w: colw };
    let mut rc = Col { x: a.min.x + 48.0 + colw, y: a.min.y + 20.0, w: colw };
    let Some(u) = &r.usb else {
        wrap_text(cx, p, &mut l, "The hub did not return descriptors for this device (it may sit behind a non-standard hub or be gone).", ui_f(13.0), T3, 18.0);
        return l.y - a.min.y;
    };
    sec(cx, p, &mut l, "CONFIGURATION", Some("every alternate setting"));
    tree(cx, p, &mut l, u, true);
    l.y += 20.0;
    sec(cx, p, &mut l, "STRINGS", Some(&format!("langs {}", u.languages.iter().map(|x| format!("{x:04X}")).collect::<Vec<_>>().join(" "))));
    for (i, s) in &u.strings {
        kv(cx, ui, p, &mut l, &format!("string #{i}"), &format!("\"{s}\""), None);
    }
    if u.strings.is_empty() {
        wrap_text(cx, p, &mut l, "No string descriptors (device suspended, or it has none).", ui_f(12.0), T3, 16.0);
    }
    l.y += 20.0;
    if !u.bos.is_empty() {
        sec(cx, p, &mut l, "BOS", Some("device capabilities"));
        for b in &u.bos {
            let name = match b.kind {
                0x02 => "USB 2.0 extension (LPM)",
                0x03 => "SuperSpeed USB",
                0x04 => "Container ID",
                0x05 => "Platform",
                0x0A => "SuperSpeedPlus",
                _ => "capability",
            };
            kv(cx, ui, p, &mut l, &format!("0x{:02X}", b.kind), name, Some(&hexbytes(&b.raw, 12)));
        }
        l.y += 20.0;
    }
    if !u.errors.is_empty() {
        sec(cx, p, &mut l, "NOTES", None);
        for e in &u.errors {
            reason_row(cx, p, &mut l, "info", T3, e, "");
        }
    }

    // RAW
    sec(cx, p, &mut rc, "RAW DESCRIPTORS", Some(&format!("{} bytes", u.device_raw.len() + u.config_raw.len())));
    hexline(cx, p, &mut rc, "DEV", &u.device_raw, &format!("USB {} · EP0 {} B", ids::bcd(u.device.bcd_usb), u.device.max_packet0));
    let mut off = 0usize;
    let cfg = &u.config_raw;
    let mut guard = 0;
    while off + 2 <= cfg.len() && guard < 200 {
        guard += 1;
        let len = cfg[off] as usize;
        if len < 2 || off + len > cfg.len() {
            hexline(cx, p, &mut rc, "???", &cfg[off..], "malformed tail");
            break;
        }
        let d = &cfg[off..off + len];
        let (tag, note) = match d[1] {
            2 => ("CFG", format!("{} B total · {} interfaces · {} mA", u16::from_le_bytes([d.get(2).copied().unwrap_or(0), d.get(3).copied().unwrap_or(0)]), d.get(4).copied().unwrap_or(0), d.get(8).copied().unwrap_or(0) as u32 * 2)),
            4 => ("IF", d.get(5..8).map(|t| ids::interface_triple(t[0], t[1], t[2]).unwrap_or(ids::class_name(t[0])).to_string()).unwrap_or_default()),
            5 => ("EP", d.get(2..5).map(|t| format!("0x{:02X} {}", t[0], match t[1] & 3 { 0 => "control", 1 => "iso", 2 => "bulk", _ => "interrupt" })).unwrap_or_default()),
            0x0B => ("IAD", "interface association".into()),
            0x21 => ("HID", d.get(7..9).map(|t| format!("report {} B", u16::from_le_bytes([t[0], t[1]]))).unwrap_or_default()),
            0x24 => ("CS", "class-specific interface".into()),
            0x25 => ("CS", "class-specific endpoint".into()),
            0x30 => ("SSC", "SuperSpeed companion".into()),
            t => ("?", format!("type 0x{t:02X}")),
        };
        hexline(cx, p, &mut rc, tag, d, &note);
        off += len;
    }
    rc.y += 20.0;
    if let Some(cfgp) = &u.config {
        for i in cfgp.interfaces.iter().filter(|i| i.report_descriptor.is_some()) {
            let rd = i.report_descriptor.as_ref().unwrap();
            sec(cx, p, &mut rc, &format!("HID REPORT IF {}", i.number), Some(&format!("{} bytes", rd.len())));
            for (n, chunk) in rd.chunks(16).take(24).enumerate() {
                hexline(cx, p, &mut rc, &format!("{:03X}", n * 16), chunk, "");
            }
            if rd.len() > 16 * 24 {
                wrap_text(cx, p, &mut rc, &format!("… {} more bytes (Copy report has all of them)", rd.len() - 16 * 24), ui_f(11.0), T3, 16.0);
            }
            rc.y += 12.0;
        }
    }
    let _ = Config::default;
    l.y.max(rc.y) - a.min.y
}

fn hexbytes(b: &[u8], max: usize) -> String {
    let mut s: String = b.iter().take(max).map(|x| format!("{x:02X} ")).collect();
    if b.len() > max {
        s.push('…');
    }
    s.trim_end().to_string()
}

fn hexline(cx: &mut Cx, p: &Painter, c: &mut Col, tag: &str, bytes: &[u8], note: &str) {
    for (i, chunk) in bytes.chunks(10).enumerate() {
        if i == 0 {
            widgets::job_at(cx.ctx, p, pos2(c.x, c.y + 3.0), job(tag, lbf(10.0), T3, 0.08, Some(12.0)), 34.0);
        }
        let s = hexbytes(chunk, 10);
        p.text(pos2(c.x + 40.0, c.y + 9.0), Align2::LEFT_CENTER, s, monof(12.0), if i == 0 { T1 } else { T2 });
        if i == 0 && !note.is_empty() {
            widgets::job_at(cx.ctx, p, pos2(c.x + 40.0 + 10.0 * 22.0 + 8.0, c.y + 1.0), job(note, ui_f(11.0), T3, 0.0, Some(16.0)), c.w - 270.0);
        }
        c.y += 18.0;
    }
}

// ------------------------------------------------------------------ other tabs

fn interfaces(cx: &mut Cx, ui: &Ui, p: &Painter, a: Rect, r: &DeviceReport) -> f32 {
    let mut c = Col { x: a.min.x + 24.0, y: a.min.y + 20.0, w: a.width() - 48.0 };
    sec(cx, p, &mut c, "DEVICE TREE", Some("every node Windows created for this device"));
    for n in &r.nodes {
        let x = c.x + n.depth as f32 * 20.0;
        let risky = n.surfaces.iter().any(|s| s.is_attack_surface());
        cx.gfx.icon(cx.ctx, p, pos2(x, c.y + 6.0), if risky { "warn" } else { "chip" }, 1.0, if risky { AMBER } else { T3 }, 2);
        widgets::clip(cx.ctx, p, pos2(x + 20.0, c.y + 2.0), &n.description, ui_strong(13.0), T1, c.w - (x - c.x) - 20.0);
        c.y += 20.0;
        let mut sub = vec![n.class.clone().unwrap_or("-".into()), n.service.clone().map(|s| format!("svc {s}")).unwrap_or("no driver".into())];
        if !n.surfaces.is_empty() {
            sub.push(n.surfaces.iter().map(|s| s.label()).collect::<Vec<_>>().join(" + "));
        }
        widgets::clip(cx.ctx, p, pos2(x + 20.0, c.y), &sub.join(" · "), monof(11.0), T2, c.w - (x - c.x) - 20.0);
        c.y += 16.0;
        let resp = ui.interact(Rect::from_min_size(pos2(x + 20.0, c.y), vec2(c.w - (x - c.x) - 20.0, 16.0)), ui.id().with(("node", &n.instance)), Sense::click());
        widgets::clip(cx.ctx, p, pos2(x + 20.0, c.y), &n.instance, monof(11.0), if resp.hovered() { T1 } else { T3 }, c.w - (x - c.x) - 20.0);
        if resp.clicked() {
            widgets::copy(cx.ctx, n.instance.clone());
        }
        c.y += 16.0;
        for (cl, path) in &n.interface_paths {
            widgets::clip(cx.ctx, p, pos2(x + 20.0, c.y), &format!("{:<8} {path}", cl.label()), monof(11.0), T3, c.w - (x - c.x) - 20.0);
            c.y += 16.0;
        }
        c.y += 10.0;
    }
    c.y - a.min.y
}

fn driver(cx: &mut Cx, ui: &Ui, p: &Painter, a: Rect, r: &DeviceReport) -> f32 {
    let colw = ((a.width() - 72.0) / 2.0).max(300.0);
    let mut cols = [Col { x: a.min.x + 24.0, y: a.min.y + 20.0, w: colw }, Col { x: a.min.x + 48.0 + colw, y: a.min.y + 20.0, w: colw }];
    for (i, n) in r.nodes.iter().enumerate() {
        let c = if cols[0].y <= cols[1].y { &mut cols[0] } else { &mut cols[1] };
        let _ = i;
        sec(cx, p, c, "NODE", Some(&n.description.chars().take(36).collect::<String>()));
        kv(cx, ui, p, c, "Service", n.service.as_deref().unwrap_or("none"), None);
        kv(cx, ui, p, c, "Stack", &n.stack.iter().map(|s| s.trim_start_matches("\\Driver\\")).collect::<Vec<_>>().join(" › "), None);
        kv(cx, ui, p, c, "Provider", n.driver_provider.as_deref().unwrap_or("-"), n.driver_version.as_deref());
        kv(cx, ui, p, c, "Driver date", n.driver_date.as_deref().unwrap_or("-"), None);
        kv(cx, ui, p, c, "INF", n.driver_inf.as_deref().unwrap_or("-"), None);
        for f in ["Upper filters", "Lower filters"] {
            if let Some(pr) = n.props.iter().find(|x| x.name == f) {
                kv(cx, ui, p, c, f, &pr.value.replace('\n', ", "), None);
            }
        }
        let st = n.status.map(crate::device::props::devnode_status).unwrap_or("-".into());
        kv(cx, ui, p, c, "Status", &st, None);
        let prob = n.problem.map(|p| format!("{p} · {}", crate::device::props::problem_name(p))).unwrap_or("-".into());
        kv(cx, ui, p, c, "Problem", &prob, None);
        c.y += 20.0;
    }
    cols[0].y.max(cols[1].y) - a.min.y
}

fn storage_tab(cx: &mut Cx, ui: &Ui, p: &Painter, a: Rect, r: &DeviceReport) -> f32 {
    let mut c = Col { x: a.min.x + 24.0, y: a.min.y + 20.0, w: (a.width() - 48.0).min(720.0) };
    if r.disks.is_empty() {
        wrap_text(cx, p, &mut c, "This device exposes no disk.", ui_f(13.0), T3, 18.0);
        return c.y - a.min.y;
    }
    for d in &r.disks {
        sec(cx, p, &mut c, "DISK", Some("metadata only · no file is ever opened"));
        kv(cx, ui, p, &mut c, "Vendor", d.vendor.as_deref().unwrap_or("-"), Some("SCSI inquiry (device-supplied)"));
        kv(cx, ui, p, &mut c, "Product", d.product.as_deref().unwrap_or("-"), None);
        kv(cx, ui, p, &mut c, "Revision", d.revision.as_deref().unwrap_or("-"), None);
        kv(cx, ui, p, &mut c, "Serial", d.serial.as_deref().unwrap_or("-"), None);
        kv(cx, ui, p, &mut c, "Bus", d.bus_type.map(crate::device::storage::bus_type_name).unwrap_or("-"), None);
        kv(cx, ui, p, &mut c, "Removable media", &d.removable.map(|b| b.to_string()).unwrap_or("-".into()), d.hotplug.map(|h| format!("hotplug device={}", h.2)).as_deref());
        kv(cx, ui, p, &mut c, "Disk number", &d.disk_number.map(|n| format!("\\\\.\\PhysicalDrive{n}")).unwrap_or("-".into()), None);
        kv(cx, ui, p, &mut c, "Capacity", &d.size.map(|s| format!("{} ({s} bytes)", crate::win::human_bytes(s))).unwrap_or("-".into()), None);
        kv(cx, ui, p, &mut c, "Layout", d.partition_style.as_deref().unwrap_or("-"), d.disk_id.as_deref());
        for pt in &d.partitions {
            kv(cx, ui, p, &mut c, &format!("Partition {}", pt.number), &format!("{} · {}", crate::win::human_bytes(pt.length), pt.kind), Some(&format!("@ {} {}", pt.offset, pt.name)));
        }
        for v in &d.volumes {
            kv(cx, ui, p, &mut c, "Volume", &v.guid_path, None);
            kv(cx, ui, p, &mut c, "  mounted at", &v.mount_points.join(" "), None);
            kv(cx, ui, p, &mut c, "  filesystem", &v.filesystem.clone().unwrap_or("(not queried: would mount it)".into()), v.label.as_deref());
            kv(cx, ui, p, &mut c, "  volume serial", &v.serial.map(|s| format!("{:04X}-{:04X}", s >> 16, s & 0xFFFF)).unwrap_or("-".into()), None);
            if let (Some(t), Some(f)) = (v.total, v.free) {
                kv(cx, ui, p, &mut c, "  space", &format!("{} free of {}", crate::win::human_bytes(f), crate::win::human_bytes(t)), None);
            }
            if let Some(fl) = v.flags {
                kv(cx, ui, p, &mut c, "  flags", &crate::device::storage::volume_flag_names(fl).join(" · "), None);
            }
        }
        for e in &d.errors {
            reason_row(cx, p, &mut c, "info", T3, e, "");
        }
        c.y += 20.0;
    }
    c.y - a.min.y
}

fn properties(cx: &mut Cx, ui: &Ui, p: &Painter, a: Rect, r: &DeviceReport) -> f32 {
    let mut c = Col { x: a.min.x + 24.0, y: a.min.y + 20.0, w: a.width() - 48.0 };
    for n in &r.nodes {
        sec(cx, p, &mut c, "PROPERTIES", Some(&format!("{} · {}", n.description.chars().take(40).collect::<String>(), n.props.len())));
        for pr in &n.props {
            let v = pr.value.replace('\n', " | ");
            let resp = widgets::kv(cx, ui, p, pos2(c.x, c.y), c.w, &pr.name, &v, None, if pr.known { T1 } else { T2 }, ("prop", &n.instance, &pr.name));
            if resp.clicked() {
                widgets::copy(cx.ctx, pr.value.clone());
            }
            c.y += 24.0;
        }
        c.y += 20.0;
    }
    c.y - a.min.y
}

fn ui_f(s: f32) -> egui::FontId {
    uif(s)
}

// ------------------------------------------------------------------ export

pub fn report_text(r: &DeviceReport) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let _ = writeln!(s, "notsobadUSB device report · {}", crate::win::local_timestamp());
    let _ = writeln!(s, "{} · {} · {}", r.title, r.vendor_label, r.vid_pid());
    let _ = writeln!(s, "instance   {}", r.instance);
    let _ = writeln!(s, "serial     {:?} (unique id: {})", r.serial, r.serial_is_unique);
    let _ = writeln!(s, "verdict    {} (score {}) · {}", r.risk.level.label(), r.risk.score, r.risk.summary);
    for x in &r.risk.reasons {
        let _ = writeln!(s, "  +{:>3} {}", x.weight, x.text);
    }
    if let Some(u) = &r.usb {
        let d = &u.device;
        let _ = writeln!(s, "usb        {} · bcdUSB {} · class {:02X}/{:02X}/{:02X} · bcdDevice {} · port {} addr {}", u.speed.label(), ids::bcd(d.bcd_usb), d.class, d.subclass, d.protocol, ids::bcd(d.bcd_device), u.port, u.address);
        let _ = writeln!(s, "strings    {:?}", u.strings);
        let _ = writeln!(s, "device     {}", hexbytes(&u.device_raw, 64));
        let _ = writeln!(s, "config     {}", hexbytes(&u.config_raw, 4096));
        if let Some(c) = &u.config {
            for i in &c.interfaces {
                let _ = writeln!(s, "  if{} alt{} {:02X}/{:02X}/{:02X} {:?} eps {}", i.number, i.alt, i.class, i.subclass, i.protocol, i.name, i.endpoints.len());
                if let Some(rd) = &i.report_descriptor {
                    let _ = writeln!(s, "    hid report {}", hexbytes(rd, 4096));
                }
            }
            for a in &c.anomalies {
                let _ = writeln!(s, "  anomaly: {a}");
            }
        }
    }
    for h in &r.hid {
        let _ = writeln!(s, "hid        {} in{} out{} feat{} leds={} keys={:?}", h.usage_name(), h.input_len, h.output_len, h.feature_len, h.has_led_output, h.key_usage_range);
    }
    for d in &r.disks {
        let _ = writeln!(s, "disk       {:?} {:?} {:?} serial {:?} size {:?} {:?}", d.vendor, d.product, d.revision, d.serial, d.size, d.partition_style);
        for v in &d.volumes {
            let _ = writeln!(s, "  volume   {:?} {:?} {:?} serial {:?}", v.mount_points, v.filesystem, v.label, v.serial);
        }
    }
    for n in &r.nets {
        let _ = writeln!(s, "net        {} {} mac {} ipv4 {:?} gw {:?}", n.friendly, n.description, n.mac, n.ipv4, n.gateways);
    }
    for (i, p) in &r.ports {
        let _ = writeln!(s, "com        {p} ({i})");
    }
    for n in &r.nodes {
        let _ = writeln!(s, "\n[{}] {}", n.instance, n.description);
        for p in &n.props {
            let _ = writeln!(s, "  {:<28} {}", p.name, p.value.replace('\n', " | "));
        }
    }
    s
}

pub fn save_report(r: &DeviceReport) -> Option<std::path::PathBuf> {
    let dir = crate::win::data_dir().join("reports");
    std::fs::create_dir_all(&dir).ok()?;
    let stamp = crate::win::local_timestamp().replace([':', '.'], "-");
    let path = dir.join(format!("{}-{}.txt", r.vid_pid().replace(':', "_"), stamp));
    std::fs::write(&path, report_text(r)).ok()?;
    Some(path)
}

#[allow(dead_code)]
fn _unused(_: Pos2) {}
