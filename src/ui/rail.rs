//! Left rail: shield hero (the mascot), protection layers, device list, self-test footer.

use eframe::egui::{self, Align2, Context, Rect, Sense, Ui, pos2, vec2};

use super::gfx::{Pattern, Pt};
use super::state::Origin;
use super::theme::*;
use super::widgets::{self, Badge, Cx};
use super::{App, art, fmt_mmss};
use crate::hardening::Toggle;

pub fn show(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().clone();
    p.rect_filled(r, 0.0, PANEL);
    let mut y = r.min.y;
    y += hero(
        app,
        ctx,
        ui,
        Rect::from_min_size(pos2(r.min.x, y), vec2(r.width() - 1.0, 0.0)),
    );
    y += layers(
        app,
        ctx,
        ui,
        Rect::from_min_size(pos2(r.min.x, y), vec2(r.width() - 1.0, 0.0)),
    );
    // Bottom-left: the packet view. Above it, the self-test only when it has something to say.
    let cap = Rect::from_min_max(pos2(r.min.x, r.max.y - 44.0), pos2(r.max.x - 1.0, r.max.y));
    let foot_h = if selftest_problem(app).is_some() {
        36.0
    } else {
        0.0
    };
    let foot = Rect::from_min_max(
        pos2(r.min.x, cap.min.y - foot_h),
        pos2(r.max.x - 1.0, cap.min.y),
    );
    devices(
        app,
        ctx,
        ui,
        Rect::from_min_max(pos2(r.min.x, y), pos2(r.max.x - 1.0, foot.min.y)),
    );
    footer(app, ctx, ui, foot);
    capture_button(app, ctx, ui, cap);
}

/// The device a held keyboard belongs to (the hook cannot tell keyboards apart; this is the
/// one the watcher saw arrive), named as it names itself: quoted and capped.
pub fn held_name(app: &App) -> String {
    let d = app
        .model
        .devices
        .iter()
        .find(|d| d.held_keyboard && d.present);
    match d {
        Some(d) => crate::gate::untrusted_label(Some(&d.title())),
        None => "the new keyboard".into(),
    }
}

fn hero(app: &mut App, ctx: &Context, ui: &mut Ui, top: Rect) -> f32 {
    let tone = app.tone();
    let sh = app.sh;
    let timed = matches!(tone, Tone::Hold | Tone::Locked) && sh.blocking;
    let code = if sh.keyboard_held { sh.code } else { 0 };
    let h = if code != 0 {
        208.0
    } else if timed {
        150.0
    } else {
        96.0
    };
    let r = Rect::from_min_size(top.min, vec2(top.width(), h));
    let p = ui.painter().clone();
    p.rect_filled(r, 0.0, tone.field());
    // The state colour dissolves into the panel (the logo's dithered floor).
    for (i, k) in [10u8, 6, 2].into_iter().enumerate() {
        let band = Rect::from_min_size(
            pos2(r.min.x, r.max.y + i as f32 * 4.0),
            vec2(r.width(), 4.0),
        );
        app.gfx.field(
            ctx,
            &p,
            band,
            Pattern::Bayer { m: 4, k },
            tone.field(),
            None,
            2.0,
        );
    }
    let (rows, id) = art::mascot_for(tone);
    app.gfx.art(
        ctx,
        &p,
        r.min + vec2(16.0, 12.0),
        rows,
        id,
        2.0,
        tone.ink(),
        tone.shade(),
        true,
    );

    // State word, as big as fits beside the mascot. The switch is the KEYBOARD SHIELD layer below.
    let word = tone.word();
    let s = if app.gfx.ptext_size(word, 5.0, true).x <= 200.0 {
        5.0
    } else {
        4.0
    };
    let wr = app.gfx.ptext(
        ctx,
        &p,
        r.min + vec2(96.0, 18.0),
        word,
        s,
        tone.ink(),
        Pt {
            shadow: Some((tone.dim(), 8)),
            ..Default::default()
        },
    );

    let lx = r.min.x + 96.0;
    let ly = wr.max.y + 8.0;
    if !timed {
        if let (true, Some(a)) = (sh.armed, &app.model.armed_clock) {
            widgets::clip(
                ctx,
                &p,
                pos2(lx, ly),
                &format!("since {a}"),
                uif(12.0),
                T2,
                200.0,
            );
        }
        let tip = if sh.armed {
            format!(
                "New USB devices can't type for {} s. A keyboard you haven't allowed stays blocked until you type its code or unplug it.",
                sh.settle_ms / 1000
            )
        } else {
            "The shield is off: a new keyboard can type right away. Devices are still listed and checked.".to_string()
        };
        ui.interact(r, ui.id().with("hero-tip"), Sense::hover())
            .on_hover_text(tip);
        return h + 12.0;
    }

    let held_kb = sh.keyboard_held;
    if !held_kb {
        widgets::clip(
            ctx,
            &p,
            pos2(lx, ly),
            super::reason_words(sh.reason),
            uif(12.0),
            T1,
            200.0,
        );
    }

    let left = if held_kb { sh.held_ms } else { sh.remaining_ms };
    let total = if held_kb { sh.lock_ms } else { sh.settle_ms } as f32;
    let frac = (left as f32 / total.max(1.0)).clamp(0.0, 1.0);
    let x0 = r.min.x + 20.0;
    let (bar_y, foot) = if code != 0 {
        // The code is the way out for your own keyboard: as big as the rail allows.
        widgets::job_at(
            ctx,
            &p,
            pos2(x0, r.min.y + 96.0),
            micro("type this on your keyboard", T2),
            280.0,
        );
        let cr = super::dock::code_digits(
            app,
            ctx,
            &p,
            pos2(x0, r.min.y + 114.0),
            code,
            sh.code_typed,
            4.0,
            false,
        );
        let who = format!("to let {} type.", held_name(app));
        widgets::clip(
            ctx,
            &p,
            pos2(x0, cr.max.y + 10.0),
            &who,
            uif(12.0),
            T1,
            280.0,
        );
        (
            r.min.y + 174.0,
            format!("Or unplug it · Windows locks in {}", fmt_mmss(left)),
        )
    } else {
        let digits = if left >= 60_000 {
            fmt_mmss(left)
        } else {
            format!("{}", left.div_ceil(1000))
        };
        let d = app.gfx.ptext(
            ctx,
            &p,
            pos2(x0, r.min.y + 94.0),
            &digits,
            5.0,
            tone.ink(),
            Pt {
                shadow: Some((tone.dim(), 8)),
                ..Default::default()
            },
        );
        if left < 60_000 {
            app.gfx.ptext(
                ctx,
                &p,
                pos2(d.max.x + 10.0, d.max.y - 20.0),
                "SEC",
                2.0,
                tone.ink(),
                Pt::default(),
            );
        }
        let keys = app.model.hold.as_ref().map(|h| h.keydowns()).unwrap_or(0);
        widgets::job_at(
            ctx,
            &p,
            pos2(r.min.x + 206.0, r.min.y + 98.0),
            micro("keys held", T3),
            100.0,
        );
        p.text(
            pos2(r.min.x + 206.0, r.min.y + 112.0),
            Align2::LEFT_TOP,
            keys.to_string(),
            lbf(20.0),
            T1,
        );
        (r.min.y + 142.0, String::new())
    };
    let bar = Rect::from_min_size(pos2(x0, bar_y), vec2(280.0, 6.0));
    app.gfx.field(
        ctx,
        &p,
        bar,
        Pattern::Bayer { m: 4, k: 2 },
        tone.dim(),
        None,
        1.0,
    );
    let k = (2.0 + 14.0 * frac).round() as u8;
    app.gfx.field(
        ctx,
        &p,
        Rect::from_min_size(bar.min, vec2(bar.width() * frac, 6.0)),
        Pattern::Bayer { m: 4, k },
        tone.ink(),
        None,
        1.0,
    );
    if !foot.is_empty() {
        widgets::clip(
            ctx,
            &p,
            pos2(x0, bar.max.y + 8.0),
            &foot,
            uif(12.0),
            T2,
            280.0,
        );
    }
    h + 12.0
}

fn layers(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) -> f32 {
    let p = ui.painter().clone();
    let hardening_on = app.model.hardening_on;
    app.gfx.ptext(
        ctx,
        &p,
        r.min + vec2(20.0, 9.0),
        "LAYERS",
        2.0,
        T2,
        Pt::default(),
    );
    // The service only matters while the gate is on; say so only when something is wrong.
    if app.model.gate.enabled && app.model.gate.service != crate::gate::service::SvcState::Running {
        let svc = "SERVICE MISSING";
        let sw = widgets::job_w(ctx, micro(svc, AMBER));
        widgets::job_at(
            ctx,
            &p,
            pos2(r.max.x - 20.0 - sw, r.min.y + 10.0),
            micro(svc, AMBER),
            200.0,
        );
    }

    struct L {
        name: &'static str,
        sub: String,
        admin: bool,
        on: bool,
        enabled: bool,
    }
    let sh = app.sh;
    let rows = [
        L {
            name: "KEYBOARD SHIELD",
            sub: String::new(),
            admin: false,
            on: sh.armed,
            enabled: !sh.release_locked,
        },
        L {
            name: "QUARANTINE GATE",
            sub: if app.model.gate_busy {
                "answer the admin prompt".into()
            } else if app.model.gate.enabled {
                format!("{} allowed", app.model.gate.allow_count)
            } else if app.model.gate.orphaned {
                "left on by a failed switch · click to clear".into()
            } else if app.model.gate.installed {
                "helper left over".into()
            } else {
                String::new()
            },
            admin: true,
            on: app.model.gate.enabled,
            enabled: !app.model.gate_busy,
        },
        L {
            name: "STORAGE HARDENING",
            sub: String::new(),
            admin: false,
            on: hardening_on,
            enabled: true,
        },
        L {
            name: "SANDBOX",
            sub: if app.settings.sandbox && !app.model.gate.enabled {
                "needs the gate".into()
            } else if app.settings.sandbox && !app.sandbox_ready {
                "not set up".into()
            } else {
                String::new()
            },
            admin: true,
            on: app.settings.sandbox,
            enabled: true,
        },
    ];
    let selftest = match &app.model.selftest {
        Some((true, at, _)) if sh.armed => format!("\nSelf-test passed {at}."),
        _ => String::new(),
    };
    let mut y = r.min.y + 30.0;
    for (i, l) in rows.iter().enumerate() {
        let rh = if l.sub.is_empty() { 30.0 } else { 40.0 };
        let lr = Rect::from_min_size(pos2(r.min.x, y), vec2(r.width(), rh));
        y += rh;
        let sw = Rect::from_min_size(lr.min + vec2(20.0, 7.0), vec2(12.0, 12.0));
        if l.on {
            app.gfx
                .field(ctx, &p, sw, Pattern::Bayer { m: 4, k: 8 }, MINT, None, 1.0);
        } else {
            app.gfx.field(ctx, &p, sw, Pattern::Hatch, T3, None, 1.0);
        }
        let nc = if l.enabled { T1 } else { T3 };
        widgets::job_at(
            ctx,
            &p,
            lr.min + vec2(42.0, 4.0),
            job(l.name, lbf(12.0), nc, 0.06, Some(16.0)),
            200.0,
        );
        let _ = l.admin;
        if !l.sub.is_empty() {
            widgets::clip(
                ctx,
                &p,
                lr.min + vec2(42.0, 21.0),
                &l.sub,
                monof(11.0),
                T3,
                210.0,
            );
        }
        let tg = Rect::from_min_size(pos2(lr.max.x - 56.0, lr.min.y + 6.0), vec2(36.0, 18.0));
        let resp = widgets::toggle(ui, &p, tg, l.on, l.enabled, MINT, ("layer", i));
        let tip = match i {
            0 if !l.enabled => format!("Can't turn it off while a keyboard is blocked.{selftest}"),
            0 => format!("Blocks keyboards you haven't allowed.{selftest}"),
            1 => "New devices get no driver until you allow them. Asks for admin.".to_string(),
            2 => "Windows won't open USB drives by itself.".to_string(),
            _ => "Lets you send a device the gate holds to a throwaway Linux VM and see what it does there. Nothing of the VM stays once you stop it or close the app.".to_string(),
        };
        let resp = resp.on_hover_text(tip);
        if resp.clicked() && l.enabled && app.engine.is_some() {
            match i {
                0 => {
                    if sh.armed {
                        app.disarm();
                    } else {
                        app.arm();
                    }
                }
                1 => {
                    // A left-over helper (gate off) is removed by "disable".
                    let action = if app.model.gate.enabled
                        || app.model.gate.installed
                        || app.model.gate.orphaned
                    {
                        "disable"
                    } else {
                        "enable"
                    };
                    let mut args = format!("--gate {action}");
                    if action == "enable" {
                        // Kept (not forgotten): keyboards you trusted with their code, and devices
                        // that were already connected when the shield started and have a clean
                        // verdict. Anything that arrived later or was flagged is checked again.
                        let mut keep: std::collections::BTreeSet<String> = app
                            .model
                            .devices
                            .iter()
                            .filter(|d| {
                                d.origin == super::state::Origin::Baseline
                                    && !d.held_keyboard
                                    && d.burst.is_none()
                            })
                            .filter(|d| {
                                d.report.as_ref().is_some_and(|r| {
                                    r.risk.level == crate::device::risk::Level::Clean
                                })
                            })
                            .map(|d| d.id.to_uppercase())
                            .collect();
                        keep.extend(app.settings.trusted.iter().cloned());
                        for k in keep
                            .iter()
                            .filter(|k| crate::gate::safe_instance_id(k))
                            .take(64)
                        {
                            args.push_str(&format!(" --keep \"{k}\""));
                        }
                    }
                    app.gate_run(action, args);
                }
                2 => {
                    for t in Toggle::ALL {
                        t.set(!hardening_on);
                    }
                    app.model.hardening_on = Toggle::ALL.iter().all(|t| t.is_on());
                }
                3 => {
                    app.settings.sandbox = !app.settings.sandbox;
                    app.sandbox_ready = crate::gate::sandbox::missing().is_none();
                    let _ = app.settings.save();
                }
                _ => {}
            }
        }
    }
    y + 6.0 - r.min.y
}

/// What the row says about a device, in the badge slot: its state when that matters more
/// than the verdict (unplugged, switched off, held, waiting at the gate), else the verdict.
pub fn status_badge(app: &App, dev: &super::state::DeviceEntry) -> Badge {
    let report = dev.report.as_deref();
    if !dev.present {
        Badge::Disconnected
    } else if dev.switched_off {
        Badge::SwitchedOff
    } else if dev.held_keyboard && app.sh.armed && app.sh.keyboard_held {
        Badge::Held
    } else if app.model.gate.enabled && report.is_some_and(|r| r.driverless) {
        Badge::Waiting
    } else if let Some(saved) = app.trust_of(&dev.id) {
        if saved {
            Badge::Trusted
        } else {
            Badge::TrustedTemp
        }
    } else if dev.origin == Origin::Baseline
        && report
            .map(|r| r.risk.level <= crate::device::risk::Level::Clean)
            .unwrap_or(true)
    {
        Badge::Baseline
    } else {
        report
            .map(|r| Badge::of(r.risk.level))
            .unwrap_or(Badge::Unknown)
    }
}

fn devices(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().clone();
    widgets::hsep(&p, r.min.x, r.max.x, r.min.y);
    app.gfx.ptext(
        ctx,
        &p,
        r.min + vec2(20.0, 13.0),
        "DEVICES",
        2.0,
        T2,
        Pt::default(),
    );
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
        widgets::job_at(
            ctx,
            &p,
            sr.min + vec2(8.0, 4.0),
            caps(l, if on { T1 } else { T3 }),
            60.0,
        );
        if resp.clicked() {
            app.new_only = i == 0;
        }
    }
    p.rect_stroke(
        Rect::from_min_max(pos2(x, r.min.y + 8.0), pos2(r.max.x - 16.0, r.min.y + 30.0)),
        0.0,
        egui::Stroke::new(1.0, RULE_STRONG),
        egui::StrokeKind::Inside,
    );
    widgets::hsep(&p, r.min.x, r.max.x, r.min.y + 39.0);

    let list = Rect::from_min_max(pos2(r.min.x, r.min.y + 40.0), r.max);
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(list)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    let mut remove: Option<String> = None;
    let mut trust: Option<String> = None;
    let mut untrust: Option<String> = None;
    egui::ScrollArea::vertical()
        .id_salt("devlist")
        .auto_shrink([false, false])
        .show(&mut child, |ui| {
            let mut rows: Vec<(Option<(Origin, usize)>, Option<usize>)> = Vec::new();
            for o in [Origin::New, Origin::Baseline] {
                if app.new_only && o == Origin::Baseline {
                    continue;
                }
                let start = rows.len();
                rows.push((None, None));
                rows.extend(
                    (0..app.model.devices.len())
                        .filter(|&i| app.model.devices[i].origin == o)
                        .map(|i| (None, Some(i))),
                );
                let n = rows.len() - start - 1;
                if n == 0 {
                    rows.truncate(start);
                } else {
                    rows[start].0 = Some((o, n));
                }
            }
            let h: f32 = rows
                .iter()
                .map(|(g, _)| if g.is_some() { 28.0 } else { 56.0 })
                .sum::<f32>()
                .max(list.height());
            let (area, _) = ui.allocate_exact_size(vec2(list.width(), h), Sense::hover());
            let p = ui.painter().clone();
            let clip = ui.clip_rect();
            let mut y = area.min.y;
            if rows.is_empty() {
                let msg = if app.new_only {
                    "Nothing new since the shield was armed."
                } else {
                    "No USB devices found."
                };
                p.text(
                    pos2(area.min.x + 16.0, y + 20.0),
                    Align2::LEFT_CENTER,
                    msg,
                    uif(12.0),
                    T3,
                );
            }
            for (g, d) in rows {
                if let Some((o, n)) = g {
                    let label = if o == Origin::New {
                        "New since armed"
                    } else {
                        "Baseline"
                    };
                    let lr = widgets::job_at(
                        ctx,
                        &p,
                        pos2(area.min.x + 16.0, y + 9.0),
                        micro(label, T3),
                        200.0,
                    );
                    widgets::job_at(
                        ctx,
                        &p,
                        pos2(lr.max.x + 6.0, y + 9.0),
                        micro(&n.to_string(), T2),
                        40.0,
                    );
                    y += 28.0;
                    continue;
                }
                let Some(i) = d else { continue };
                let row = Rect::from_min_size(pos2(area.min.x, y), vec2(area.width(), 56.0));
                y += 56.0;
                if !clip.intersects(row) {
                    continue;
                }
                let resp = ui.interact(row, ui.id().with(("dev", i)), Sense::click());
                let kind = status_badge(app, &app.model.devices[i]);
                let resp = if kind == Badge::TrustedTemp {
                    resp.on_hover_text("Trusted until you unplug it (no serial number).")
                } else {
                    resp
                };
                let dev = &app.model.devices[i];
                let sel = app
                    .model
                    .selected
                    .as_deref()
                    .map(|s| s.eq_ignore_ascii_case(&dev.id))
                    .unwrap_or(false);
                if sel {
                    p.rect_filled(row, 0.0, SELECTED);
                } else if resp.hovered() {
                    p.rect_filled(row, 0.0, RAISED);
                }
                let report = dev.report.as_deref();
                let plate = Rect::from_min_size(row.min + vec2(16.0, 12.0), vec2(32.0, 32.0));
                let gone = !dev.present;
                p.rect_filled(plate, 0.0, if sel && !gone { T1 } else { RAISED });
                let icon = widgets::icon_for_surfaces(report, &dev.surfaces);
                let ic = if gone {
                    T_DIS
                } else if sel {
                    GROUND
                } else {
                    T1
                };
                app.gfx
                    .icon(ctx, &p, plate.min + vec2(4.0, 4.0), icon, 2.0, ic, 2);
                // The group header already says "Baseline": a clean baseline device needs no badge.
                let kind = (kind != Badge::Baseline).then_some(kind);
                let bw = kind.map(|k| widgets::badge_w(ctx, k)).unwrap_or(0.0);
                let tx = row.min.x + 60.0;
                widgets::clip(
                    ctx,
                    &p,
                    pos2(tx, row.min.y + 9.0),
                    &dev.title(),
                    ui_strong(13.0),
                    if gone { T2 } else { T1 },
                    row.max.x - 16.0 - bw - 8.0 - tx,
                );
                let note = if let Some(t) = &dev.gone_at {
                    t.clone()
                } else if dev.inspecting {
                    "reading…".to_string()
                } else if dev.origin == Origin::New {
                    dev.first_seen.clone()
                } else {
                    String::new()
                };
                let nw = widgets::text_w(ctx, &note, monof(11.0));
                let mut sub = report.map(|r| r.vid_pid()).unwrap_or_else(|| {
                    let (v, pi, _) = crate::device::report::parse_ids(&dev.id);
                    format!("{:04X}:{:04X}", v.unwrap_or(0), pi.unwrap_or(0))
                });
                let kinds = surface_words(report);
                if !kinds.is_empty() {
                    sub.push_str(" · ");
                    sub.push_str(&kinds);
                }
                if !dev.letters.is_empty() && !gone {
                    sub.push_str(&format!(" · {}:", dev.letters));
                }
                widgets::clip(
                    ctx,
                    &p,
                    pos2(tx, row.min.y + 29.0),
                    &sub,
                    monof(11.0),
                    if gone { T3 } else { T2 },
                    row.max.x - 16.0 - nw - 10.0 - tx,
                );
                let mut cx = Cx {
                    ctx,
                    gfx: &mut app.gfx,
                };
                if let Some(k) = kind {
                    widgets::badge(
                        &mut cx,
                        &p,
                        pos2(row.max.x - 16.0, row.min.y + 9.0),
                        k,
                        None,
                    );
                }
                p.text(
                    pos2(row.max.x - 16.0, row.min.y + 39.0),
                    Align2::RIGHT_CENTER,
                    note,
                    monof(11.0),
                    T3,
                );
                let id = app.model.devices[i].id.clone();
                let held = app.model.devices[i].held_keyboard && !gone;
                let trusted = app.trust_of(&id).is_some();
                let unique = app.model.devices[i]
                    .report
                    .as_ref()
                    .is_some_and(|r| r.serial_is_unique);
                // A click can't release a threat (a BadUSB can be a mouse too).
                let locked = held || app.sh.release_locked;
                let live = app.engine.is_some() && !gone;
                if resp.clicked() {
                    app.model.selected = Some(id.clone());
                }
                resp.context_menu(|ui| {
                    ui.set_min_width(170.0);
                    // Trusted: the menu offers to take it back (always allowed: it only ever
                    // makes the shield stricter).
                    if trusted {
                        if ui
                            .button("Untrust")
                            .on_hover_text("The shield treats it as new again; its saved trust and identity pin are removed.")
                            .clicked()
                        {
                            untrust = Some(id.clone());
                            ui.close();
                        }
                    }
                    if !trusted {
                        let t = ui.add_enabled(
                            !locked && live,
                            egui::Button::new("Trust"),
                        );
                        let t = if locked {
                            t.on_disabled_hover_text(
                                "Not while a keyboard is blocked. Type its code or unplug it.",
                            )
                        } else {
                            t.on_hover_text(if unique {
                                "The shield leaves it alone from now on."
                            } else {
                                "No serial number: trusted until you unplug it."
                            })
                        };
                        if t.clicked() {
                            trust = Some(id.clone());
                            ui.close();
                        }
                    }
                    let b = ui.add_enabled(!held, egui::Button::new("Remove from list"));
                    let b = if held {
                        b.on_disabled_hover_text(
                            "Not while it's blocked. Type its code or unplug it.",
                        )
                    } else if !gone {
                        b.on_hover_text("It comes back if you plug it in again.")
                    } else {
                        b
                    };
                    if b.clicked() {
                        remove = Some(id.clone());
                        ui.close();
                    }
                });
            }
        });
    if let Some(id) = remove {
        app.model.remove_device(&id);
    }
    if let Some(id) = trust {
        app.trust_device(&id);
    }
    if let Some(id) = untrust {
        app.untrust_device(&id);
    }
}

pub fn surface_words(r: Option<&crate::device::DeviceReport>) -> String {
    use crate::engine::IfaceClass as C;
    let Some(r) = r else { return String::new() };
    let mut v = Vec::new();
    for (c, w) in [
        (C::Disk, "storage"),
        (C::Keyboard, "kbd"),
        (C::Mouse, "mouse"),
        (C::Network, "network"),
        (C::SerialPort, "serial"),
        (C::CdRom, "cd-rom"),
    ] {
        if r.has(c) {
            v.push(w);
        }
    }
    if v.is_empty() {
        if let Some(u) = &r.usb {
            let ifs: Vec<u8> = u
                .config
                .as_ref()
                .map(|c| c.interfaces.iter().map(|i| i.class).collect())
                .unwrap_or_default();
            if u.device.class == 0xE0 || ifs.contains(&0xE0) {
                v.push("bluetooth");
            } else if ifs.contains(&0x0E) {
                v.push("video");
            } else if ifs.contains(&0x01) {
                v.push("audio");
            } else if ifs.contains(&0x08) {
                v.push("storage");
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

/// A self-test result worth showing: (text, tooltip). `None` when it passed or does not apply.
fn selftest_problem(app: &App) -> Option<(String, &'static str)> {
    if !app.sh.armed {
        return None;
    }
    match &app.model.selftest {
        Some((false, at, true)) => Some((
            format!("Self-test {at}: admin window in front"),
            "Windows hides keys typed into admin windows from a non-admin hook. Run as administrator to cover them.",
        )),
        Some((false, at, false)) => Some((
            format!("Self-test failed {at}, reinstalling"),
            "The hook did not see the test key.",
        )),
        _ => None,
    }
}

/// "USB capture": opens the packet view (live captures and how many packets so far).
fn capture_button(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let p = ui.painter().clone();
    widgets::hsep(&p, r.min.x, r.max.x, r.min.y);
    let resp = widgets::hit(ui, r, "usb-capture")
        .on_hover_text("Packet view of what quarantined devices send through the capture driver");
    if app.show_packets || resp.hovered() {
        p.rect_filled(
            r.shrink2(vec2(0.0, 1.0)),
            0.0,
            if app.show_packets { SELECTED } else { RAISED },
        );
    }
    let live = app.capture_procs.len();
    app.gfx.icon(
        ctx,
        &p,
        pos2(r.min.x + 18.0, r.center().y - 6.0),
        "chip",
        1.0,
        if live > 0 { AMBER } else { T2 },
        2,
    );
    let t = app.gfx.ptext(
        ctx,
        &p,
        pos2(r.min.x + 40.0, r.center().y - 6.0),
        "USB CAPTURE",
        1.0,
        if app.show_packets { T1 } else { T2 },
        Default::default(),
    );
    let n = app.model.packets.len();
    let note = if live > 0 {
        format!("{live} live · {n}")
    } else if n > 0 {
        n.to_string()
    } else {
        String::new()
    };
    p.text(
        pos2(r.max.x - 18.0, r.center().y),
        Align2::RIGHT_CENTER,
        note,
        monof(11.0),
        if live > 0 { AMBER } else { T3 },
    );
    let _ = t;
    if resp.clicked() {
        app.show_packets = !app.show_packets;
    }
}

fn footer(app: &mut App, ctx: &Context, ui: &mut Ui, r: Rect) {
    let Some((text, tip)) = selftest_problem(app) else {
        return;
    };
    let p = ui.painter().clone();
    widgets::hsep(&p, r.min.x, r.max.x, r.min.y);
    app.gfx.icon(
        ctx,
        &p,
        pos2(r.min.x + 16.0, r.center().y - 6.0),
        "warn",
        1.0,
        AMBER,
        2,
    );
    widgets::clip(
        ctx,
        &p,
        pos2(r.min.x + 36.0, r.center().y - 8.0),
        &text,
        uif(12.0),
        T2,
        r.width() - 52.0,
    );
    ui.interact(r, ui.id().with("selftest-tip"), Sense::hover())
        .on_hover_text(tip);
}
