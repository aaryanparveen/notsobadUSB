//! Left rail: status hero, protection layers, device list, self-test footer.

use eframe::egui::{self, Align2, Context, Rect, Sense, Ui, pos2, vec2};

use super::gfx::{Pattern, Pt};
use super::state::Origin;
use super::theme::*;
use super::widgets::{self, Badge, Cx};
use super::{App, fmt_mmss};
use crate::hardening::Toggle;

pub fn show(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().clone();
    p.rect_filled(r, 0.0, PANEL);
    let mut y = r.min.y;
    y += hero(app, ctx, ui, Rect::from_min_size(pos2(r.min.x, y), vec2(r.width() - 1.0, 0.0)));
    y += layers(app, ctx, ui, Rect::from_min_size(pos2(r.min.x, y), vec2(r.width() - 1.0, 197.0)));
    let foot = Rect::from_min_max(pos2(r.min.x, r.max.y - 40.0), pos2(r.max.x - 1.0, r.max.y));
    devices(app, ctx, ui, Rect::from_min_max(pos2(r.min.x, y), pos2(r.max.x - 1.0, foot.min.y)));
    footer(app, ctx, ui, foot);
}

fn hero(app: &mut App, ctx: &Context, ui: &mut Ui, top: Rect) -> f32 {
    let tone = app.tone();
    let shared = app.engine.shared.clone();
    let timed = matches!(tone, Tone::Hold | Tone::Locked) && shared.blocking();
    let h = if timed { 184.0 } else { 120.0 };
    let r = Rect::from_min_size(top.min, vec2(top.width(), h));
    let p = ui.painter().clone();
    p.rect_filled(r, 0.0, tone.field());
    let cx = Cx { ctx, gfx: &mut app.gfx };
    cx.gfx.ptext(ctx, &p, r.min + vec2(20.0, 20.0), tone.word(), 5.0, tone.ink(), Pt { shadow: Some((tone.dim(), 8)), ..Default::default() });

    // Master switch 60x28.
    let sw = Rect::from_min_size(r.min + vec2(240.0, 23.0), vec2(60.0, 28.0));
    let armed = app.engine.is_armed();
    let resp = widgets::hit(ui, sw, "master");
    if armed {
        p.rect_filled(sw, 0.0, tone.ink());
        cx.gfx.ptext(ctx, &p, sw.min + vec2(10.0, 10.0), "ON", 1.0, ON_INK, Pt::default());
        p.rect_filled(Rect::from_min_size(sw.min + vec2(36.0, 4.0), vec2(20.0, 20.0)), 0.0, ON_INK);
    } else {
        p.rect_stroke(sw.shrink(0.5), 0.0, egui::Stroke::new(1.0, CONTROL), egui::StrokeKind::Inside);
        p.rect_filled(Rect::from_min_size(sw.min + vec2(4.0, 4.0), vec2(20.0, 20.0)), 0.0, CONTROL);
        cx.gfx.ptext(ctx, &p, sw.min + vec2(33.0, 10.0), "OFF", 1.0, T2, Pt::default());
    }
    // A held unknown keyboard can't be disarmed away by a click (a BadUSB can be a mouse).
    if resp.clicked() && !shared.keyboard_held() {
        if armed {
            app.engine.disarm();
        } else {
            app.engine.arm();
        }
    }

    if !timed {
        let desc = match tone {
            Tone::Off => "Shield off. Devices are still inspected, but nothing is held.".to_string(),
            _ => format!(
                "Any new USB device holds the keyboard for {} s. Unknown keyboards stay held.",
                shared.cfg.settle_ms.load(std::sync::atomic::Ordering::Relaxed) / 1000
            ),
        };
        let g = ctx.fonts(|f| f.layout_job(wrap(job(&desc, ui_f(13.0), T2, 0.0, Some(18.0)), 280.0)));
        p.galley(r.min + vec2(20.0, 68.0), g, T2);
        return h;
    }

    // Timed: countdown, keys held, dissolve bar.
    let remain = shared.remaining_ms();
    let held_kb = shared.keyboard_held();
    let digits = if held_kb {
        let nk = shared.deadline(crate::engine::BlockReason::NewKeyboard).saturating_sub(crate::win::tick_ms());
        fmt_mmss(nk)
    } else if remain >= 60_000 {
        fmt_mmss(remain)
    } else {
        format!("{}", remain.div_ceil(1000))
    };
    let d = cx.gfx.ptext(ctx, &p, r.min + vec2(20.0, 72.0), &digits, 6.0, tone.ink(), Pt { shadow: Some((tone.dim(), 8)), ..Default::default() });
    if tone == Tone::Hold && remain < 60_000 {
        cx.gfx.ptext(ctx, &p, pos2(d.max.x + 10.0, d.max.y - 22.0), "SEC", 2.0, tone.ink(), Pt::default());
    }
    let keys = app.model.hold.as_ref().map(|h| h.keydowns()).unwrap_or(0);
    widgets::job_at(ctx, &p, r.min + vec2(206.0, 76.0), micro("keys held", T3), 100.0);
    p.text(r.min + vec2(206.0, 90.0), Align2::LEFT_TOP, keys.to_string(), lbf(20.0), T1);
    // Dissolve bar: density follows the remaining fraction of the window.
    let total = if held_kb { shared.cfg.lock_ms.load(std::sync::atomic::Ordering::Relaxed) as f32 } else { shared.cfg.settle_ms.load(std::sync::atomic::Ordering::Relaxed) as f32 };
    let frac = (remain as f32 / total.max(1.0)).clamp(0.0, 1.0);
    let bar = Rect::from_min_size(r.min + vec2(20.0, 132.0), vec2(280.0, 8.0));
    cx.gfx.field(ctx, &p, bar, Pattern::Bayer { m: 4, k: 2 }, tone.dim(), None, 1.0);
    let k = (2.0 + 14.0 * frac).round() as u8;
    cx.gfx.field(ctx, &p, Rect::from_min_size(bar.min, vec2(bar.width() * frac, 8.0)), Pattern::Bayer { m: 4, k }, tone.ink(), None, 1.0);
    let foot = if held_kb {
        "Unplug it, or type its code. At 0:00 Windows locks.".to_string()
    } else {
        format!("{} · keys are held, not delivered", super::reason_words(shared.current_reason()))
    };
    widgets::clip(ctx, &p, r.min + vec2(20.0, 150.0), &foot, ui_f(12.0), T2, 280.0);
    h
}

fn wrap(mut j: egui::text::LayoutJob, w: f32) -> egui::text::LayoutJob {
    j.wrap.max_width = w;
    j
}

fn layers(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) -> f32 {
    let p = ui.painter().clone();
    widgets::hsep(&p, r.min.x, r.max.x, r.min.y);
    let hardening_on = Toggle::ALL.iter().all(|t| t.is_on());
    let armed = app.engine.is_armed();
    let active = armed as usize + hardening_on as usize + app.model.gate.enabled as usize;
    let hr = app.gfx.ptext(ctx, &p, r.min + vec2(20.0, 9.0), "LAYERS", 2.0, T2, Pt::default());
    p.text(pos2(hr.max.x + 10.0, r.min.y + 16.0), Align2::LEFT_CENTER, format!("{active} of 4"), monof(11.0), T3);
    let svc_state = app.model.gate.service;
    let svc = match (app.model.gate.enabled, svc_state) {
        (false, crate::gate::service::SvcState::NotInstalled) => "NOTHING INSTALLED".to_string(),
        (true, crate::gate::service::SvcState::NotInstalled) => "SERVICE MISSING".to_string(),
        (_, s) => format!("SERVICE {}", s.label().to_uppercase()),
    };
    let svc = svc.as_str();
    let sw = widgets::job_w(ctx, micro(svc, T3));
    widgets::job_at(ctx, &p, pos2(r.max.x - 20.0 - sw, r.min.y + 10.0), micro(svc, T3), 200.0);
    app.gfx.field(ctx, &p, Rect::from_min_size(pos2(r.max.x - 20.0 - sw - 14.0, r.min.y + 11.0), vec2(8.0, 8.0)), Pattern::Hatch, T3, None, 1.0);

    struct L {
        name: &'static str,
        sub: String,
        admin: bool,
        on: bool,
        enabled: bool,
    }
    let settle = app.settings.settle_s;
    let rows = [
        L { name: "KEYBOARD SHIELD", sub: format!("{settle} s hold · unknown keyboards held"), admin: false, on: armed, enabled: true },
        L {
            name: "QUARANTINE GATE",
            sub: if app.model.gate_busy {
                "admin helper running · see its prompts…".into()
            } else if app.model.gate.enabled {
                format!("on · {} allowed · new devices wait", app.model.gate.allow_count)
            } else if app.model.gate.installed {
                "off · helper left over · switch to remove".into()
            } else {
                "off · new devices get drivers".into()
            },
            admin: true,
            on: app.model.gate.enabled,
            enabled: !app.model.gate_busy,
        },
        L { name: "SANDBOX READER", sub: "needs the privileged service".into(), admin: true, on: false, enabled: false },
        L { name: "STORAGE HARDENING", sub: if hardening_on { "AutoPlay off · AutoRun needs service".into() } else { "AutoPlay is on".into() }, admin: false, on: hardening_on, enabled: true },
    ];
    for (i, l) in rows.iter().enumerate() {
        let lr = Rect::from_min_size(pos2(r.min.x, r.min.y + 32.0 + 40.0 * i as f32), vec2(r.width(), 40.0));
        let sw = Rect::from_min_size(lr.min + vec2(20.0, 7.0), vec2(12.0, 12.0));
        if l.on {
            app.gfx.field(ctx, &p, sw, Pattern::Bayer { m: 4, k: 8 }, MINT, None, 1.0);
        } else {
            app.gfx.field(ctx, &p, sw, Pattern::Hatch, T3, None, 1.0);
        }
        let nc = if l.enabled { T1 } else { T3 };
        let nr = widgets::job_at(ctx, &p, lr.min + vec2(42.0, 4.0), job(l.name, lbf(12.0), nc, 0.06, Some(16.0)), 200.0);
        if l.admin {
            widgets::admin_tag(ctx, &p, pos2(nr.max.x + 6.0, lr.min.y + 5.0));
        }
        widgets::clip(ctx, &p, lr.min + vec2(42.0, 21.0), &l.sub, monof(11.0), T3, 220.0);
        let tg = Rect::from_min_size(pos2(lr.max.x - 56.0, lr.min.y + 11.0), vec2(36.0, 18.0));
        let resp = widgets::toggle(ui, &p, tg, l.on, l.enabled, MINT, ("layer", i));
        if i == 1 && app.model.gate_busy {
            resp.clone().on_hover_text("The admin helper is running: approve the UAC prompt, then answer its own dialogs.");
        } else if i == 2 {
            resp.clone().on_hover_text("Not built yet.");
        }
        if resp.clicked() && l.enabled {
            match i {
                0 if !app.engine.shared.keyboard_held() => {
                    if armed {
                        app.engine.disarm();
                    } else {
                        app.engine.arm();
                    }
                }
                1 => {
                    // A left-over helper (gate off) is removed by "disable".
                    let action = if app.model.gate.enabled || app.model.gate.installed { "disable" } else { "enable" };
                    let mut args = format!("--gate {action}");
                    if action == "enable" {
                        // Devices you used this session (even if unplugged right now) and keyboards
                        // you trusted stay known: only devices never seen here are re-checked.
                        let mut keep: std::collections::BTreeSet<String> = app.model.devices.iter().map(|d| d.id.to_uppercase()).collect();
                        keep.extend(app.settings.trusted.iter().cloned());
                        for k in keep.iter().filter(|k| crate::gate::safe_instance_id(k)).take(64) {
                            args.push_str(&format!(" --keep \"{k}\""));
                        }
                    }
                    app.gate_run(action, args);
                }
                3 => {
                    for t in Toggle::ALL {
                        t.set(!hardening_on);
                    }
                }
                _ => {}
            }
        }
    }
    r.height()
}

fn devices(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().clone();
    widgets::hsep(&p, r.min.x, r.max.x, r.min.y);
    let n = app.model.devices.iter().filter(|d| d.present).count();
    let hr = app.gfx.ptext(ctx, &p, r.min + vec2(20.0, 13.0), "DEVICES", 2.0, T2, Pt::default());
    p.text(pos2(hr.max.x + 10.0, r.min.y + 20.0), Align2::LEFT_CENTER, n.to_string(), monof(11.0), T3);
    // Segmented NEW / ALL.
    let seg_labels = ["NEW", "ALL"];
    let mut x = r.max.x - 16.0;
    for (i, l) in seg_labels.iter().enumerate().rev() {
        let w = widgets::job_w(ctx, caps(l, T1)) + 16.0;
        x -= w;
        let sr = Rect::from_min_size(pos2(x, r.min.y + 8.0), vec2(w, 22.0));
        let on = (i == 0) == app.new_only;
        let resp = widgets::hit(ui, sr, ("seg", i));
        if on {
            p.rect_filled(sr, 0.0, RAISED);
        }
        widgets::job_at(ctx, &p, sr.min + vec2(8.0, 4.0), caps(l, if on { T1 } else { T3 }), 60.0);
        if resp.clicked() {
            app.new_only = i == 0;
        }
    }
    p.rect_stroke(Rect::from_min_max(pos2(x, r.min.y + 8.0), pos2(r.max.x - 16.0, r.min.y + 30.0)), 0.0, egui::Stroke::new(1.0, RULE_STRONG), egui::StrokeKind::Inside);
    widgets::hsep(&p, r.min.x, r.max.x, r.min.y + 39.0);

    let list = Rect::from_min_max(pos2(r.min.x, r.min.y + 40.0), r.max);
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(list).layout(egui::Layout::top_down(egui::Align::Min)));
    egui::ScrollArea::vertical().id_salt("devlist").auto_shrink([false, false]).show(&mut child, |ui| {
        let groups: [(Origin, &str); 2] = [(Origin::New, "New since armed"), (Origin::Baseline, "Baseline")];
        let mut rows: Vec<(Option<(Origin, usize)>, Option<usize>)> = Vec::new();
        for (o, _) in groups {
            let idx: Vec<usize> = (0..app.model.devices.len())
                .filter(|&i| {
                    let d = &app.model.devices[i];
                    d.origin == o && (d.present || o == Origin::New)
                })
                .collect();
            if idx.is_empty() || (app.new_only && o == Origin::Baseline) {
                continue;
            }
            rows.push((Some((o, idx.len())), None));
            rows.extend(idx.into_iter().map(|i| (None, Some(i))));
        }
        let h: f32 = rows.iter().map(|(g, _)| if g.is_some() { 28.0 } else { 56.0 }).sum::<f32>().max(list.height());
        let (area, _) = ui.allocate_exact_size(vec2(list.width(), h), Sense::hover());
        let p = ui.painter().clone();
        let mut y = area.min.y;
        if rows.is_empty() {
            let msg = if app.new_only { "Nothing new since the shield was armed." } else { "No USB devices found." };
            p.text(pos2(area.min.x + 16.0, y + 20.0), Align2::LEFT_CENTER, msg, ui_f(12.0), T3);
        }
        for (g, d) in rows {
            if let Some((o, n)) = g {
                let label = if o == Origin::New { "New since armed" } else { "Baseline" };
                let lr = widgets::job_at(ctx, &p, pos2(area.min.x + 16.0, y + 9.0), micro(label, T3), 200.0);
                widgets::job_at(ctx, &p, pos2(lr.max.x + 6.0, y + 9.0), micro(&n.to_string(), T2), 40.0);
                y += 28.0;
                continue;
            }
            let i = d.unwrap();
            let row = Rect::from_min_size(pos2(area.min.x, y), vec2(area.width(), 56.0));
            y += 56.0;
            let resp = ui.interact(row, ui.id().with(("dev", i)), Sense::click());
            let dev = &app.model.devices[i];
            let sel = app.model.selected.as_deref().map(|s| s.eq_ignore_ascii_case(&dev.id)).unwrap_or(false);
            if sel {
                p.rect_filled(row, 0.0, SELECTED);
            } else if resp.hovered() {
                p.rect_filled(row, 0.0, RAISED);
            }
            let report = dev.report.as_deref();
            let plate = Rect::from_min_size(row.min + vec2(16.0, 12.0), vec2(32.0, 32.0));
            p.rect_filled(plate, 0.0, if sel { T1 } else { RAISED });
            let icon = widgets::icon_for_surfaces(report, &dev.surfaces);
            let ic = if !dev.present { T_DIS } else if sel { GROUND } else { T1 };
            app.gfx.icon(ctx, &p, plate.min + vec2(4.0, 4.0), icon, 2.0, ic, 2);
            let nc = if dev.present { T1 } else { T3 };
            widgets::clip(ctx, &p, row.min + vec2(60.0, 9.0), &dev.title(), ui_strong(13.0), nc, 150.0);
            let mut sub = report.map(|r| r.vid_pid()).unwrap_or_else(|| {
                let (v, pi, _) = crate::device::report::parse_ids(&dev.id);
                format!("{:04X}:{:04X}", v.unwrap_or(0), pi.unwrap_or(0))
            });
            let kinds = surface_words(report);
            if !kinds.is_empty() {
                sub.push_str(" · ");
                sub.push_str(&kinds);
            }
            if !dev.letters.is_empty() {
                sub.push_str(&format!(" · {}:", dev.letters));
            }
            widgets::clip(ctx, &p, row.min + vec2(60.0, 29.0), &sub, monof(11.0), T2, 166.0);
            let kind = if dev.held_keyboard && dev.present {
                Badge::Held
            } else if dev.origin == Origin::Baseline && report.map(|r| r.risk.level <= crate::device::risk::Level::Clean).unwrap_or(true) {
                Badge::Baseline
            } else {
                report.map(|r| Badge::of(r.risk.level)).unwrap_or(Badge::Unknown)
            };
            let mut cx = Cx { ctx, gfx: &mut app.gfx };
            widgets::badge(&mut cx, &p, pos2(row.max.x - 16.0, row.min.y + 9.0), kind, None);
            let note = if !dev.present {
                "removed".to_string()
            } else if dev.held_keyboard {
                "held".to_string()
            } else if dev.inspecting {
                "reading…".to_string()
            } else {
                dev.first_seen.clone()
            };
            p.text(pos2(row.max.x - 16.0, row.min.y + 39.0), Align2::RIGHT_CENTER, note, monof(11.0), T3);
            if resp.clicked() {
                app.model.selected = Some(app.model.devices[i].id.clone());
            }
        }
    });
}

pub fn surface_words(r: Option<&crate::device::DeviceReport>) -> String {
    use crate::engine::IfaceClass as C;
    let Some(r) = r else { return String::new() };
    let mut v = Vec::new();
    for (c, w) in [(C::Disk, "storage"), (C::Keyboard, "kbd"), (C::Mouse, "mouse"), (C::Network, "network"), (C::SerialPort, "serial"), (C::CdRom, "cd-rom")] {
        if r.has(c) {
            v.push(w);
        }
    }
    if v.is_empty() {
        if let Some(u) = &r.usb {
            let ifs: Vec<u8> = u.config.as_ref().map(|c| c.interfaces.iter().map(|i| i.class).collect()).unwrap_or_default();
            if u.device.class == 0xE0 || ifs.contains(&0xE0) {
                v.push("bluetooth");
            } else if ifs.contains(&0x0E) {
                v.push("video");
            } else if ifs.contains(&0x01) {
                v.push("audio");
            } else if ifs.contains(&0x03) {
                v.push("hid");
            }
        }
    }
    if v.len() > 2 {
        v.truncate(2);
        v[1] = "+";
    }
    v.join(" + ")
}

fn footer(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().clone();
    widgets::hsep(&p, r.min.x, r.max.x, r.min.y);
    let (icon, c, text) = match (&app.model.selftest, app.engine.is_armed()) {
        (_, false) => ("info", T3, "Shield off · hook not installed".to_string()),
        (Some((true, at, _)), _) => ("check", MINT, format!("Self-test passed {at} · hook intercepts input")),
        (Some((false, at, true)), _) => ("warn", AMBER, format!("{at} · elevated window in front: hook can't see it")),
        (Some((false, at, false)), _) => ("warn", AMBER, format!("Self-test failed {at} · re-installing hook")),
        (None, _) => ("pending", T3, "Self-test pending…".to_string()),
    };
    app.gfx.icon(ctx, &p, pos2(r.min.x + 16.0, r.center().y - 6.0), icon, 1.0, c, 2);
    widgets::clip(ctx, &p, pos2(r.min.x + 36.0, r.center().y - 8.0), &text, ui_f(12.0), T3, r.width() - 80.0);
    let fr = Rect::from_center_size(pos2(r.max.x - 26.0, r.center().y), vec2(28.0, 28.0));
    let resp = widgets::hit(ui, fr, "logfolder").on_hover_text("Open the log folder");
    app.gfx.icon(ctx, &p, fr.min + vec2(8.0, 8.0), "folder", 1.0, if resp.hovered() { T1 } else { T3 }, 2);
    if resp.clicked() {
        super::open_folder(&crate::win::data_dir().join("logs"));
    }
}

fn ui_f(s: f32) -> egui::FontId {
    super::theme::uif(s)
}
