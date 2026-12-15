//! Inspector: header, verdict, tabs and every detail the report holds.

use eframe::egui::{self, Align2, Color32, Context, Painter, Pos2, Rect, Sense, Ui, pos2, vec2};

use super::gfx::Pt;
use super::state::{AvVerdict, CapFile, CapGap, CaptureView, unit_label};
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
    let id = dev.id.clone();
    let title = dev.title();
    let surfaces = dev.surfaces.clone();
    // Header status, only when it is not plain "connected" and no card below says it already
    // (switched off and waiting at the gate have their own cards).
    let gone_at = dev.gone_at.clone();
    // What a capture found on a stick raises the verdict: the descriptors can look clean while
    // the files are a USB worm's (a shortcut posing as the drive, the real files hidden).
    // Network signals from a fake adapter: routes and router ads that take over traffic are
    // an attack; a DHCP or DNS server on a USB device is worth a look.
    let net_risk = dev.capture.as_ref().map_or(0, |c| {
        let has = |f: &str| c.net_flags.contains(f);
        if has("route-hijack") || has("wpad") || has("rogue-ra") {
            2
        } else if has("dhcp-offer") || has("default-route") || has("dns-server") || has("routes") {
            1
        } else {
            0
        }
    });
    let stick_risk = dev.capture.as_ref().map_or(0, |c| {
        let has = |flag: &str| c.files.iter().any(|f| f.flags.iter().any(|g| g == flag));
        let ads_payload = c.files.iter().any(|f| {
            f.flags.iter().any(|g| g == "ads")
                && f.flags.iter().any(|g| g == "executable" || g == "script")
        });
        // Detections, including ones past the kept list's cap or only counted in AVDONE.
        let av_found = !c.av.is_empty()
            || c.av_dropped > 0
            || c.av_hits.values().any(|n| *n > 0)
            || c.av_done.values().any(|d| d.hits > 0);
        if av_found
            || ads_payload
            || has("hidden-in-metafile")
            || has("double-extension")
            || has("rtl-override")
            || (has("shortcut") && has("hidden-dir"))
        {
            2
        } else if c
            .files
            .iter()
            .any(|f| f.flags.iter().any(|g| !INFO_FLAGS.contains(&g.as_str())))
            || c.listing_incomplete()
            || c.keys_incomplete.is_some()
            || c.gaps.iter().any(|g| g.nonzero)
        {
            1
        } else {
            0
        }
    });
    let allowed_kb = app.sh.armed
        && present
        && !held
        && !dev.switched_off
        && dev.origin == super::state::Origin::New
        && dev
            .surfaces
            .contains(&super::state::IfaceClassKey::of(IfaceClass::Keyboard))
        && !report.as_ref().is_some_and(|r| r.driverless);
    let status: Option<(Badge, &str)> = match super::rail::status_badge(app, dev) {
        Badge::Disconnected => Some((Badge::Disconnected, "DISCONNECTED")),
        Badge::Held => Some((Badge::Held, "HELD")),
        _ if allowed_kb => Some((Badge::Clean, "ALLOWED")),
        _ => None,
    };

    // ---- header: what it is, whether it is here, its ID; the verdict on the right
    let hx = r.min.x + 24.0;
    let hy = r.min.y + 20.0;
    let plate = Rect::from_min_size(pos2(hx, hy), vec2(56.0, 56.0));
    let danger = report
        .as_ref()
        .map(|r| r.risk.level == crate::device::risk::Level::Danger)
        .unwrap_or(false)
        || held;
    p.rect_filled(
        plate,
        0.0,
        if !present {
            RAISED
        } else if danger {
            VERM
        } else {
            RAISED
        },
    );
    let icon = widgets::icon_for_surfaces(report.as_deref(), &surfaces);
    app.gfx.icon(
        ctx,
        &p,
        plate.min + vec2(10.0, 10.0),
        icon,
        3.0,
        if !present {
            T_DIS
        } else if danger {
            ON_INK
        } else {
            T1
        },
        2,
    );
    let kind = if held {
        Badge::Danger
    } else {
        report
            .as_ref()
            .map(|r| Badge::of(r.risk.level))
            .unwrap_or(Badge::Unknown)
    };
    let kind = match (kind, stick_risk.max(net_risk)) {
        (_, 2) => Badge::Danger,
        (Badge::Clean | Badge::Unknown, 1) => Badge::Caution,
        (k, _) => k,
    };
    let vw = app.gfx.ptext_size(kind.label(), 3.0, false).x + 46.0;
    let text_w = (r.max.x - 24.0 - vw - 24.0 - (hx + 72.0)).max(120.0);
    widgets::clip(
        ctx,
        &p,
        pos2(hx + 72.0, hy - 2.0),
        &title,
        ui_strong(22.0),
        if present { T1 } else { T2 },
        text_w,
    );
    let mut idy = hy + 32.0;
    if let Some((skind, slabel)) = status {
        let bw = widgets::job_w(ctx, caps(slabel, T1)) + 24.0;
        let mut cx = Cx {
            ctx,
            gfx: &mut app.gfx,
        };
        let br = widgets::badge(
            &mut cx,
            &p,
            pos2(hx + 72.0 + bw, hy + 30.0),
            skind,
            Some(slabel),
        );
        if let Some(t) = gone_at.as_deref().filter(|_| skind == Badge::Disconnected) {
            p.text(
                pos2(br.max.x + 8.0, br.center().y),
                Align2::LEFT_CENTER,
                t,
                monof(12.0),
                T2,
            );
        }
        idy = hy + 54.0;
    }
    let pr = widgets::clip(
        ctx,
        &p,
        pos2(hx + 72.0, idy),
        &id,
        monof(12.0),
        T3,
        text_w - 24.0,
    );
    let cr = Rect::from_min_size(pos2(pr.max.x + 6.0, idy), vec2(14.0, 14.0));
    let cresp = widgets::hit(ui, cr.expand(3.0), ("copyid", &id)).on_hover_text("Copy instance ID");
    app.gfx.icon(
        ctx,
        &p,
        cr.min,
        "copy",
        1.0,
        if cresp.hovered() { T1 } else { T3 },
        2,
    );
    if cresp.clicked() {
        widgets::copy(ctx, id.clone());
    }
    let mut cx = Cx {
        ctx,
        gfx: &mut app.gfx,
    };
    widgets::verdict_big(&mut cx, &p, pos2(r.max.x - 24.0, hy), kind);

    // ---- tabs
    let ty = r.min.y + 100.0;
    widgets::hsep(&p, r.min.x, r.max.x, ty + 39.0);
    let (nifs, nprops) = report
        .as_deref()
        .map(|r| {
            (
                r.usb
                    .as_ref()
                    .and_then(|u| u.config.as_ref())
                    .map(|c| c.interfaces.iter().filter(|i| i.alt == 0).count())
                    .unwrap_or(0),
                r.nodes.iter().map(|n| n.props.len()).sum::<usize>(),
            )
        })
        .unwrap_or((0, 0));
    let has_storage = report
        .as_ref()
        .map(|r| !r.disks.is_empty())
        .unwrap_or(false);
    // Files read from it (capture or sandbox): the Files tab's count.
    let nfiles = app
        .model
        .selected
        .as_deref()
        .and_then(|id| app.model.device(id))
        .and_then(|d| d.capture.as_ref())
        .filter(|c| !c.files.is_empty())
        .map(|c| c.files.iter().filter(|f| !f.dir).count());
    let tabs: Vec<(Tab, &str, Option<String>)> = vec![
        (Tab::Overview, "Overview", None),
        (
            Tab::Descriptors,
            "Descriptors",
            (nifs > 0).then(|| format!("{nifs} IF")),
        ),
        (
            Tab::Interfaces,
            "Interfaces",
            report.as_ref().map(|r| r.nodes.len().to_string()),
        ),
        (Tab::Driver, "Driver stack", None),
        (
            Tab::Storage,
            "Storage",
            has_storage.then(|| {
                report
                    .as_ref()
                    .map(|r| r.disks.len().to_string())
                    .unwrap_or_default()
            }),
        ),
        (Tab::Files, "Files", nfiles.map(|n| n.to_string())),
        (Tab::Properties, "Properties", Some(nprops.to_string())),
        (Tab::Dump, "Dump", None),
    ];
    // Ctrl+F: find a file in the Files tab, else search everything about this device.
    if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::F)) {
        if app.tab == Tab::Files {
            app.files_view.focus = true;
        } else {
            app.tab = Tab::Dump;
            app.dump_focus = true;
        }
    }
    let mut x = r.min.x + 10.0;
    for (t, l, c) in tabs {
        let (resp, w) = widgets::tab(ctx, ui, &p, x, ty, l, c, app.tab == t, ("tab", l));
        if resp.clicked() {
            app.tab = t;
        }
        x += w;
    }
    // Actions; icons only when the tabs need the room (narrow window).
    if let Some(rep) = report.clone() {
        let tabs_end = x;
        let mut cx = Cx {
            ctx,
            gfx: &mut app.gfx,
        };
        let full = widgets::button_w(ctx, "Save report", true, true)
            + widgets::button_w(ctx, "Copy report", true, true)
            + 4.0;
        let compact = r.max.x - 16.0 - full < tabs_end + 8.0;
        let (l2, l1) = if compact {
            ("", "")
        } else {
            ("Save report", "Copy report")
        };
        let w2 = if compact {
            28.0
        } else {
            widgets::button_w(ctx, l2, true, true)
        };
        let r2 = Rect::from_min_size(pos2(r.max.x - 16.0 - w2, ty + 6.0), vec2(w2, 28.0));
        if widgets::button(
            &mut cx,
            ui,
            &p,
            r2,
            l2,
            Some("arrowout"),
            Btn::Ghost,
            "save",
        )
        .on_hover_text("Save report")
        .clicked()
        {
            if let Some(path) = save_report(&rep) {
                super::open_folder(path.parent().unwrap_or(&path));
            }
        }
        let w1 = if compact {
            28.0
        } else {
            widgets::button_w(ctx, l1, true, true)
        };
        let r1 = Rect::from_min_size(pos2(r2.min.x - 4.0 - w1, ty + 6.0), vec2(w1, 28.0));
        if widgets::button(&mut cx, ui, &p, r1, l1, Some("copy"), Btn::Ghost, "copyrep")
            .on_hover_text("Copy report")
            .clicked()
        {
            widgets::copy(ctx, report_text(&rep));
        }
    }

    let mut content_top = ty + 40.0;
    // ---- a trusted device came back with other descriptors: say so, offer to accept it
    let changed = app.model.selected.clone().and_then(|id| {
        app.model
            .device(&id)
            .and_then(|d| d.identity_changed.filter(|_| d.present))
            .map(|w| (id, w))
    });
    if let Some((id, why)) = changed {
        let bar = Rect::from_min_size(pos2(r.min.x, content_top), vec2(r.width(), 44.0));
        p.rect_filled(bar, 0.0, VERM_FIELD);
        p.rect_filled(
            Rect::from_min_size(bar.min, vec2(3.0, bar.height())),
            0.0,
            VERM,
        );
        app.gfx.icon(
            ctx,
            &p,
            pos2(bar.min.x + 24.0, bar.center().y - 6.0),
            "lock",
            1.0,
            VERM,
            2,
        );
        let t = p.text(
            pos2(bar.min.x + 44.0, bar.center().y),
            Align2::LEFT_CENTER,
            "Not the device you trusted",
            ui_strong(14.0),
            T1,
        );
        let label = "Trust it again";
        let w = widgets::button_w(ctx, label, false, true);
        let br = Rect::from_min_size(pos2(bar.max.x - 24.0 - w, bar.min.y + 8.0), vec2(w, 28.0));
        p.text(
            pos2(t.max.x + 14.0, bar.center().y),
            Align2::LEFT_CENTER,
            format!("Same IDs and serial, but {why}."),
            ui_f(12.5),
            T2,
        );
        let mut cx = Cx {
            ctx,
            gfx: &mut app.gfx,
        };
        if widgets::button(&mut cx, ui, &p, br, label, None, Btn::Ghost, "retrust")
            .on_hover_text("Accepts the descriptors it has now, for example after a firmware update. Only if this is really your device.")
            .clicked()
        {
            if let Some(e) = &app.engine {
                e.trust_root(&id);
            }
            if let Some(d) = app.model.device_mut(&id) {
                d.identity_changed = None;
            }
        }
        content_top += 44.0;
    }
    // ---- switched off by the keyboard shield: one click to allow (the device itself is
    // off, so it cannot click this for itself)
    let sel_id = app.model.selected.clone();
    if let Some(id) = sel_id.filter(|id| app.model.device(id).is_some_and(|d| d.switched_off)) {
        let bar = Rect::from_min_size(pos2(r.min.x, content_top), vec2(r.width(), 44.0));
        p.rect_filled(bar, 0.0, VERM_FIELD);
        p.rect_filled(
            Rect::from_min_size(bar.min, vec2(3.0, bar.height())),
            0.0,
            VERM,
        );
        app.gfx.icon(
            ctx,
            &p,
            pos2(bar.min.x + 24.0, bar.center().y - 6.0),
            "lock",
            1.0,
            VERM,
            2,
        );
        let t = p.text(
            pos2(bar.min.x + 44.0, bar.center().y),
            Align2::LEFT_CENTER,
            "Switched off",
            ui_strong(14.0),
            T1,
        );
        let mut cx = Cx {
            ctx,
            gfx: &mut app.gfx,
        };
        let w = widgets::button_w(ctx, "Allow it", false, true);
        let br = Rect::from_min_size(pos2(t.max.x + 16.0, bar.min.y + 8.0), vec2(w, 28.0));
        let resp = widgets::button(
            &mut cx,
            ui,
            &p,
            br,
            "Allow it",
            None,
            Btn::Primary,
            "allow-off",
        )
        .on_hover_text(
            "Until you unplug it. Your own keyboard and mouse are not affected either way.",
        );
        if resp.clicked() {
            if let Some(e) = &app.engine {
                e.allow_switched_off(&id);
            }
        }
        content_top += 44.0;
    }
    // The capture's own bar is folded into the gate's when both show.
    let mut merged_cap = false;
    // ---- approval card for devices the quarantine gate is holding
    let sel_off = app
        .model
        .selected
        .as_deref()
        .and_then(|id| app.model.device(id))
        .is_some_and(|d| d.switched_off);
    if let Some(rep) = report
        .as_ref()
        .filter(|r| r.driverless && r.present && app.model.gate.enabled && !sel_off)
    {
        let dev_id = app
            .model
            .selected
            .clone()
            .unwrap_or_else(|| rep.instance.clone());
        let outcome = app
            .model
            .gate_outcome
            .as_ref()
            .filter(|(d, _, _)| *d == dev_id)
            .cloned();
        let busy = app.model.gate_busy;
        if app.model.gate_dismissed.contains(&dev_id) && !busy {
            // Collapsed: kept blocked this session.
            let bar = Rect::from_min_size(pos2(r.min.x, content_top), vec2(r.width(), 40.0));
            p.rect_filled(bar, 0.0, ASH_FIELD);
            app.gfx.icon(
                ctx,
                &p,
                pos2(bar.min.x + 24.0, bar.min.y + 12.0),
                "lock",
                1.0,
                T3,
                2,
            );
            p.text(
                pos2(bar.min.x + 44.0, bar.center().y),
                Align2::LEFT_CENTER,
                "Kept blocked",
                uif(13.0),
                T2,
            );
            let w = widgets::button_w(ctx, "Decide again", false, true);
            let br =
                Rect::from_min_size(pos2(bar.max.x - 16.0 - w, bar.min.y + 6.0), vec2(w, 28.0));
            let mut cx = Cx {
                ctx,
                gfx: &mut app.gfx,
            };
            if widgets::button(
                &mut cx,
                ui,
                &p,
                br,
                "Decide again",
                None,
                Btn::Ghost,
                "gate-again",
            )
            .clicked()
            {
                app.model.gate_dismissed.remove(&dev_id);
            }
            content_top += 40.0;
        } else {
            // One calm bar: what is going on at the left (held, and a capture if one runs),
            // the actions at the right. The ways to allow it are one menu.
            const CARD_H: f32 = 48.0;
            let bar = Rect::from_min_size(pos2(r.min.x, content_top), vec2(r.width(), CARD_H));
            p.rect_filled(bar, 0.0, PANEL);
            p.rect_filled(
                Rect::from_min_size(bar.min, vec2(3.0, bar.height())),
                0.0,
                MINT,
            );
            app.gfx.icon(
                ctx,
                &p,
                pos2(bar.min.x + 24.0, bar.center().y - 6.0),
                "lock",
                1.0,
                MINT,
                2,
            );
            let head = p.text(
                pos2(bar.min.x + 44.0, bar.center().y),
                Align2::LEFT_CENTER,
                "Waiting",
                ui_strong(14.0),
                T1,
            );
            let ifs: Vec<u8> = rep
                .usb
                .as_ref()
                .and_then(|u| u.config.as_ref())
                .map(|c| c.interfaces.iter().map(|i| i.class).collect())
                .unwrap_or_default();
            let dev_class = rep.usb.as_ref().map(|u| u.device.class).unwrap_or(0);
            let has = |c: u8| ifs.contains(&c) || dev_class == c;
            let hid = crate::gate::has_hid(rep);
            // (label, mode, always, tooltip); None mode = keep blocked.
            let mut btns: Vec<(&str, Option<crate::gate::Mode>, bool, &str)> = Vec::new();
            if has(0x08) {
                btns.push((
                    "Allow storage, read-only",
                    Some(crate::gate::Mode::StorageReadOnly),
                    false,
                    "Files can be read, not changed. Everything else stays blocked.",
                ));
            }
            if has(0x03) {
                btns.push((
                    "Allow keyboard/mouse",
                    Some(crate::gate::Mode::HidOnly),
                    false,
                    "Only its keyboard and mouse. Storage, network and serial stay blocked.",
                ));
            }
            btns.push((
                "Allow all once",
                Some(crate::gate::Mode::Full),
                false,
                if hid {
                    "Everything, its keyboard included, until you unplug it."
                } else {
                    "Everything, until you unplug it."
                },
            ));
            if rep.serial_is_unique {
                btns.push(("Allow all always", Some(crate::gate::Mode::Full), true, if hid { "Everything, its keyboard included, whenever this exact device is plugged in." } else { "Everything, whenever this exact device is plugged in." }));
            }
            btns.push(("Keep blocked", None, false, "Hides this bar."));
            let by = bar.min.y + 10.0;
            let mut clicked = None;
            let cap_now = app
                .model
                .device(&dev_id)
                .and_then(|d| d.capture.as_ref())
                .map(|c| {
                    let storage = !c.disks.is_empty() && c.keys == 0;
                    (
                        c.live,
                        c.sandbox,
                        c.failed,
                        if storage {
                            format!("{} files", c.files.iter().filter(|f| !f.dir).count())
                        } else {
                            format!("{} keys", c.keys)
                        },
                        c.status.clone(),
                    )
                });
            merged_cap = cap_now.is_some();
            // Actions, right to left.
            let mut x = bar.max.x - 16.0;
            let mut put = |app: &mut super::App, label: &str, kind: Btn, id: &str| {
                let w = widgets::button_w(ctx, label, false, true);
                x -= w;
                let br = Rect::from_min_size(pos2(x, by), vec2(w, 28.0));
                x -= 8.0;
                let mut cx = Cx {
                    ctx,
                    gfx: &mut app.gfx,
                };
                widgets::button(&mut cx, ui, &p, br, label, None, kind, id)
            };
            if let Some((live, _, _, _, _)) = &cap_now {
                let (label, kind) = if *live {
                    ("Stop", Btn::Primary)
                } else {
                    ("Clear", Btn::Ghost)
                };
                if put(app, label, kind, "cap-btn").clicked() {
                    if *live {
                        app.capture_stop(&dev_id);
                    } else if let Some(d) = app.model.device_mut(&dev_id) {
                        d.capture = None;
                    }
                }
                if put(app, "Export", Btn::Ghost, "cap-export")
                    .on_hover_text("Saves a report (JSON), its packets (.pcap) and what it typed (.txt) where you choose. Nothing else keeps them.")
                    .clicked()
                {
                    app.ask_save(super::SaveFor::Report(dev_id.clone()));
                }
            } else {
                // Sandbox (fourth layer, off by default): its real drivers, in a throwaway VM.
                if app.settings.sandbox && app.sandbox_ready {
                    let running = app.capture_procs.contains_key(&rep.instance);
                    if put(app, "Sandbox", Btn::Secondary, "gate-sandbox")
                        .on_hover_text("Hands it to a throwaway Linux VM: its real drivers load there, and what it types, stores and sends shows up here. Windows never gets its drivers. Stop removes the VM.")
                        .clicked()
                        && !busy
                        && !running
                    {
                        let fp = crate::gate::fingerprint(rep);
                        app.sandbox_start(&rep.instance.clone(), &fp);
                    }
                }
                // Capture: watch what it tries to do under WinUSB, no real driver ever loaded.
                let busy_cap = app.capture_procs.contains_key(&rep.instance);
                if put(app, "Capture", Btn::Secondary, "gate-capture")
                    .on_hover_text("Puts Microsoft's WinUSB driver on it in place of its own and shows what it does. Nothing it sends reaches Windows. Stop puts it back.")
                    .clicked()
                    && !busy
                    && !busy_cap
                {
                    let fp = crate::gate::fingerprint(rep);
                    app.capture_start(&rep.instance.clone(), &fp);
                }
            }
            // Allow ▾: every way to let it in, and Keep blocked.
            let allow = put(app, "Allow ▾", Btn::Secondary, "gate-allow");
            egui::Popup::menu(&allow).show(|ui| {
                ui.set_min_width(220.0);
                for (label, mode, always, tip) in &btns {
                    let danger = matches!(mode, Some(crate::gate::Mode::Full));
                    let text = egui::RichText::new(*label).color(if danger { VERM } else { T1 });
                    if mode.is_none() {
                        ui.separator();
                    }
                    if ui
                        .add_enabled(!busy, egui::Button::new(text))
                        .on_hover_text(*tip)
                        .clicked()
                    {
                        clicked = Some((*mode, *always));
                    }
                }
            });
            let actions_x = x;
            // Left: the capture (click to show or fold its log), then any status.
            let mut lx = head.max.x + 16.0;
            if let Some((live, sandbox, failed, count, status)) = &cap_now {
                let folded = app.cap_h < 60.0;
                let what = match (sandbox, live) {
                    (true, true) => "in the sandbox",
                    (true, false) => "sandbox run ended",
                    (false, true) => "capturing",
                    (false, false) => "capture ended",
                };
                let t = format!("{} {what} · {count}", if folded { "▸" } else { "▾" });
                let tw = widgets::text_w(ctx, &t, uif(12.5));
                let tr = Rect::from_min_size(pos2(lx, bar.center().y - 10.0), vec2(tw, 20.0));
                let resp = widgets::hit(ui, tr, "cap-fold").on_hover_text(if folded {
                    "Show what it did"
                } else {
                    "Fold it"
                });
                p.text(
                    tr.left_center(),
                    Align2::LEFT_CENTER,
                    &t,
                    uif(12.5),
                    if *failed {
                        VERM
                    } else if resp.hovered() {
                        T1
                    } else {
                        T2
                    },
                );
                if resp.clicked() {
                    app.cap_h = if folded { 168.0 } else { 40.0 };
                }
                lx = tr.max.x + 12.0;
                widgets::clip(
                    ctx,
                    &p,
                    pos2(lx, bar.center().y - 8.0),
                    status,
                    uif(12.0),
                    if *failed { VERM } else { T3 },
                    (actions_x - lx - 16.0).max(0.0),
                );
            }
            // A status only while busy or after a result.
            let status: Option<(String, Color32)> =
                if busy && app.model.gate_inflight.as_deref() == Some(dev_id.as_str()) {
                    Some(("Answer the admin prompt…".into(), T2))
                } else {
                    outcome.map(|(_, ok, msg)| {
                        (
                            if ok {
                                format!("Done: {msg}")
                            } else {
                                format!("Not allowed: {msg}")
                            },
                            if ok { MINT } else { VERM },
                        )
                    })
                };
            if let (Some((t, c)), None) = (status, &cap_now) {
                widgets::clip(
                    ctx,
                    &p,
                    pos2(lx, bar.center().y - 8.0),
                    &t,
                    uif(12.0),
                    c,
                    (actions_x - lx - 16.0).max(0.0),
                );
            }
            match clicked {
                Some((Some(mode), always)) => {
                    // Allowing it here is final (no hold afterwards); the shield is armed so its
                    // typing-speed rules (Win+R in one instant, machine-speed typing) watch it.
                    if hid && mode != crate::gate::Mode::StorageReadOnly && !app.sh.armed {
                        app.arm();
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

    // ---- live capture of this device
    let cap = app
        .model
        .selected
        .as_deref()
        .and_then(|id| app.model.device(id))
        .and_then(|d| d.capture.clone());
    if let Some(c) = cap.filter(|_| !merged_cap || app.cap_h >= 60.0) {
        // Height is dragged by its bottom edge; at the minimum it is just its header bar. Under
        // the gate's bar it has no header of its own (that bar says it and holds its buttons).
        let max_h = ((r.max.y - content_top) * 0.75).max(80.0);
        let cap_h = app.cap_h.clamp(40.0, max_h);
        let collapsed = cap_h < 60.0;
        let head_h = if merged_cap { 0.0 } else { 40.0 };
        let bar_h = cap_h - 40.0 + head_h + if merged_cap { 12.0 } else { 0.0 };
        let bar = Rect::from_min_size(pos2(r.min.x, content_top), vec2(r.width(), bar_h));
        let accent = if c.failed {
            VERM
        } else if c.live {
            AMBER
        } else {
            MINT
        };
        p.rect_filled(bar, 0.0, PANEL);
        // Under the gate's bar it continues that bar (same green edge); alone it has its own.
        p.rect_filled(
            Rect::from_min_size(bar.min, vec2(3.0, bar.height())),
            0.0,
            if merged_cap { MINT } else { accent },
        );
        let storage = !c.disks.is_empty() && c.keys == 0;
        // The arrow folds the panel to its header and opens it again.
        if !merged_cap {
            let ar =
                Rect::from_center_size(pos2(bar.min.x + 16.0, bar.min.y + 20.0), vec2(20.0, 24.0));
            let aresp = widgets::hit(ui, ar, "cap-fold").on_hover_text(if collapsed {
                "Show it"
            } else {
                "Fold it"
            });
            p.text(
                ar.center(),
                Align2::CENTER_CENTER,
                if collapsed { "▸" } else { "▾" },
                monof(13.0),
                if aresp.hovered() { T1 } else { T2 },
            );
            if aresp.clicked() {
                app.cap_h = if collapsed { 168.0 } else { 40.0 };
            }
            let head = p.text(
                pos2(bar.min.x + 30.0, bar.min.y + 20.0),
                Align2::LEFT_CENTER,
                match (c.sandbox, c.live) {
                    (true, true) => "In the sandbox",
                    (true, false) => "Sandbox",
                    (false, true) => "Capturing",
                    (false, false) => "Capture",
                },
                ui_strong(14.0),
                T1,
            );
            p.text(
                pos2(head.max.x + 12.0, bar.min.y + 20.0),
                Align2::LEFT_CENTER,
                if storage {
                    format!("{} files", c.files.iter().filter(|f| !f.dir).count())
                } else {
                    format!("{} keys", c.keys)
                },
                monof(11.0),
                T3,
            );
            widgets::clip(
                ctx,
                &p,
                pos2(head.max.x + 90.0, bar.min.y + 13.0),
                &c.status,
                uif(12.0),
                if c.failed { VERM } else { T2 },
                (bar.max.x - head.max.x - 300.0).max(60.0),
            );
            let (label, kind) = if c.live {
                ("Stop", Btn::Primary)
            } else {
                ("Clear", Btn::Ghost)
            };
            let w = widgets::button_w(ctx, label, false, true);
            let br =
                Rect::from_min_size(pos2(bar.max.x - 16.0 - w, bar.min.y + 6.0), vec2(w, 28.0));
            // Export: the verdict, what it did, its packets and what it typed, where you choose.
            let ew = widgets::button_w(ctx, "Export", false, true);
            let er =
                Rect::from_min_size(pos2(br.min.x - 8.0 - ew, bar.min.y + 6.0), vec2(ew, 28.0));
            let mut cx = Cx {
                ctx,
                gfx: &mut app.gfx,
            };
            if widgets::button(&mut cx, ui, &p, er, "Export", None, Btn::Ghost, "cap-export")
            .on_hover_text("Saves a report (JSON), its packets (.pcap) and what it typed (.txt) where you choose. Nothing else keeps them.")
            .clicked()
        {
            if let Some(id) = app.model.selected.clone() {
                app.ask_save(super::SaveFor::Report(id));
            }
        }
            let mut cx = Cx {
                ctx,
                gfx: &mut app.gfx,
            };
            if widgets::button(&mut cx, ui, &p, br, label, None, kind, "cap-btn").clicked() {
                if c.live {
                    if let Some(id) = app.model.selected.clone() {
                        app.capture_stop(&id);
                    }
                } else if let Some(id) = app.model.selected.clone() {
                    if let Some(d) = app.model.device_mut(&id) {
                        d.capture = None;
                    }
                }
            }
        }
        // What it typed (or listed, sent, printed): all of it, monospace, special keys in
        // brackets, in a scroll area that follows the end while new lines come in.
        let tb_h = bar_h - head_h - 12.0;
        let shown: String = if storage {
            storage_summary(&c)
        } else if !c.net.is_empty() && c.keys == 0 {
            let flags: Vec<&str> = c.net_flags.iter().map(String::as_str).collect();
            let mut t = String::new();
            if !flags.is_empty() {
                t.push_str(&format!("signals: {}\n", flags.join(", ")));
            }
            t.push_str(&c.net.join("\n"));
            t
        } else if !c.serial.is_empty() && c.keys == 0 {
            c.serial.clone()
        } else {
            let body = if c.typed.is_empty() {
                if c.live {
                    "nothing typed yet".to_string()
                } else {
                    "nothing typed".to_string()
                }
            } else {
                c.typed.clone()
            };
            match &c.keys_incomplete {
                // Never "nothing typed" without saying keys may be missing.
                Some(why) => format!("keystrokes may be missing: {why}\n{body}"),
                None => body,
            }
        };
        let tb = Rect::from_min_size(
            pos2(bar.min.x + 24.0, bar.min.y + head_h.max(6.0)),
            vec2(bar.width() - 48.0, tb_h.max(0.0)),
        );
        if !collapsed && tb_h > 20.0 {
            p.rect_filled(tb, 0.0, GROUND);
            let color = if c.typed.is_empty() && !storage && c.net.is_empty() && c.serial.is_empty()
            {
                T3
            } else {
                T1
            };
            let lines: Vec<&str> = shown.lines().collect();
            let mut inner = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(tb.shrink2(vec2(10.0, 6.0)))
                    .layout(egui::Layout::top_down(egui::Align::Min)),
            );
            egui::ScrollArea::both()
                .id_salt(("cap-log", app.model.selected.clone().unwrap_or_default()))
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show_rows(&mut inner, 18.0, lines.len(), |ui, range| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for l in &lines[range] {
                        ui.allocate_ui_with_layout(
                            vec2(ui.available_width(), 18.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(*l).font(monof(13.0)).color(color),
                                    )
                                    .extend(),
                                );
                            },
                        );
                    }
                });
            if !shown.is_empty() {
                let cr =
                    Rect::from_min_size(pos2(tb.max.x - 30.0, tb.min.y + 6.0), vec2(24.0, 24.0));
                let resp = widgets::hit(ui, cr, "cap-copy").on_hover_text("Copy all of it");
                app.gfx.icon(
                    ctx,
                    &p,
                    cr.min + vec2(6.0, 6.0),
                    "copy",
                    1.0,
                    if resp.hovered() { T1 } else { T3 },
                    2,
                );
                if resp.clicked() {
                    widgets::copy(ctx, shown.clone());
                }
            }
        }
        // The grip: drag to resize, double-click to fold or unfold.
        let grip = Rect::from_min_size(pos2(bar.min.x, bar.max.y - 4.0), vec2(bar.width(), 8.0));
        let g = ui
            .interact(grip, ui.id().with("cap-grip"), Sense::click_and_drag())
            .on_hover_cursor(egui::CursorIcon::ResizeVertical);
        if g.dragged() {
            app.cap_h =
                (cap_h + g.drag_delta().y).clamp(if merged_cap { 60.0 } else { 40.0 }, max_h);
        }
        if g.double_clicked() {
            app.cap_h = if collapsed { 168.0 } else { 40.0 };
        }
        p.rect_filled(
            Rect::from_min_size(
                pos2(bar.center().x - 16.0, bar.max.y - 3.0),
                vec2(32.0, 2.0),
            ),
            0.0,
            if g.hovered() || g.dragged() {
                AMBER
            } else {
                RULE_STRONG
            },
        );
        content_top += bar_h;
    }

    // ---- content
    let content = Rect::from_min_max(pos2(r.min.x, content_top), r.max);
    let Some(rep) = report else {
        let pc = ui.painter().with_clip_rect(content);
        app.gfx.ptext(
            ctx,
            &pc,
            content.min + vec2(24.0, 24.0),
            "READING",
            3.0,
            T3,
            Pt::default(),
        );
        pc.text(
            content.min + vec2(24.0, 60.0),
            Align2::LEFT_TOP,
            "Reading its details…",
            uif(13.0),
            T3,
        );
        return;
    };
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(content)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    let key = format!("insp:{:?}:{}", app.tab as u8, rep.instance);
    let cap = app
        .model
        .selected
        .as_deref()
        .and_then(|id| app.model.device(id))
        .and_then(|d| d.capture.as_ref());
    let prev_h = ctx
        .data(|d| d.get_temp::<f32>(egui::Id::new(&key)))
        .unwrap_or(content.height());
    egui::ScrollArea::vertical()
        .id_salt(("insp", app.tab as u8, &rep.instance))
        .auto_shrink([false, false])
        .show(&mut child, |ui| {
            let (area, _) = ui.allocate_exact_size(
                vec2(content.width(), prev_h.max(content.height() - 2.0)),
                Sense::hover(),
            );
            let p = ui.painter().clone();
            let mut cx = Cx {
                ctx,
                gfx: &mut app.gfx,
            };
            let h = match app.tab {
                Tab::Overview => overview(&mut cx, ui, &p, area, &rep),
                Tab::Descriptors => descriptors(&mut cx, ui, &p, area, &rep),
                Tab::Interfaces => interfaces(&mut cx, ui, &p, area, &rep),
                Tab::Driver => driver(&mut cx, ui, &p, area, &rep),
                Tab::Storage => {
                    storage_tab(&mut cx, ui, &p, area, &rep, cap, &mut app.format_dialog)
                }
                Tab::Files => super::files::tab(
                    &mut cx,
                    ui,
                    &p,
                    area,
                    &rep.instance,
                    cap,
                    &mut app.files_view,
                ),
                Tab::Properties => properties(&mut cx, ui, &p, area, &rep),
                Tab::Dump => dump(
                    &mut cx,
                    ui,
                    &p,
                    area,
                    &rep,
                    &mut app.dump_query,
                    &mut app.dump_focus,
                ),
            };
            let h = h + 32.0;
            if (h - prev_h).abs() > 0.5 {
                ctx.data_mut(|d| d.insert_temp(egui::Id::new(&key), h));
                ctx.request_repaint();
            }
        });
    // The Files tab's right-click Export or Scan: the folders become their files, then Save
    // As (or a folder picker) or the helper's Defender pass.
    if let Some(act) = app.files_view.want.take() {
        let id = rep.instance.clone();
        let vol = app.files_view.volume;
        let here = app.files_view.dir.clone();
        let (paths, export) = match act {
            super::files::FileAction::Export(p) => (p, true),
            super::files::FileAction::Scan(p) => (p, false),
            super::files::FileAction::ScanUnit(u) => {
                app.send_scan_unit(&id, u);
                (Vec::new(), false)
            }
        };
        let picked = vol.and_then(|vol| {
            let cap = app.model.device(&id).and_then(|d| d.capture.as_ref())?;
            Some(super::files::expand(cap, vol, &here, &paths))
        });
        if let Some(items) = picked.filter(|i| !paths.is_empty() && !i.is_empty()) {
            if export {
                app.ask_save(super::SaveFor::Files { device: id, items });
            } else {
                app.send_scan(&id, &items);
            }
        }
    }
    // The Files tab asked for a file's first bytes: sent down the capture helper's pipe.
    if let Some((unit, vol, path, deleted)) = app.files_view.want_read.take() {
        let id = rep.instance.clone();
        if let Err(e) = app.send_read(&id, unit, vol, &path, deleted) {
            if let Some(c) = app.model.device_mut(&id).and_then(|d| d.capture.as_mut()) {
                c.preview = Some(super::state::Preview {
                    unit,
                    volume: vol,
                    path,
                    deleted,
                    done: true,
                    status: e,
                    ..Default::default()
                });
            }
        }
    }
    // The Format card: closed by Cancel; a confirmed one goes to the helper (which checks the
    // code, size and unit again); an error stays on the card.
    if let Some(d) = app.format_dialog.clone() {
        if d.unit == u16::MAX {
            app.format_dialog = None;
        } else if d.confirmed {
            match app.send_format(&d.device, d.unit, &d.label, d.wipe) {
                Ok(()) => app.format_dialog = None,
                Err(e) => {
                    if let Some(x) = app.format_dialog.as_mut() {
                        x.confirmed = false;
                        x.typed.clear();
                        x.error = Some(e);
                    }
                }
            }
        }
    }
}

fn empty(app: &mut App, ctx: &Context, p: &Painter, r: Rect) {
    let c = r.center();
    let s = app.gfx.ptext_size("NO DEVICE", 4.0, false);
    app.gfx.ptext(
        ctx,
        p,
        pos2(c.x - s.x / 2.0, c.y - 40.0),
        "NO DEVICE",
        4.0,
        T3,
        Pt::default(),
    );
    p.text(
        pos2(c.x, c.y + 10.0),
        Align2::CENTER_TOP,
        "Plug something in, or pick a device on the left.",
        uif(13.0),
        T3,
    );
}

// ------------------------------------------------------------------ helpers

struct Col {
    x: f32,
    y: f32,
    w: f32,
}

/// A finding: icon, sentence, evidence at the right. A sentence that does not fit ends in
/// "…"; clicking the row shows all of it (click again to fold).
#[allow(clippy::too_many_arguments)]
fn reason_row(
    cx: &mut Cx,
    ui: &Ui,
    p: &Painter,
    c: &mut Col,
    icon: &str,
    color: Color32,
    text: &str,
    ev: &str,
) {
    let ew = if ev.is_empty() {
        0.0
    } else {
        widgets::text_w(cx.ctx, ev, monof(12.0)) + 12.0
    };
    let tw = c.w - 22.0 - ew;
    let fits = widgets::text_w(cx.ctx, text, uif(13.0)) <= tw;
    let key = egui::Id::new(("reason-open", text));
    let open = !fits && cx.ctx.data(|d| d.get_temp::<bool>(key)).unwrap_or(false);
    let full = open.then(|| {
        let mut j = job(text, uif(13.0), T1, 0.0, Some(18.0));
        j.wrap.max_width = tw;
        cx.ctx.fonts(|f| f.layout_job(j))
    });
    let h = full.as_ref().map(|g| g.size().y + 8.0).unwrap_or(26.0);
    if !fits {
        let row = Rect::from_min_size(pos2(c.x, c.y), vec2(c.w, h));
        let resp = ui.interact(row, ui.id().with(key), Sense::click());
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            p.rect_filled(row.expand2(vec2(8.0, 0.0)), 0.0, RAISED);
        }
        if resp.clicked() {
            cx.ctx.data_mut(|d| d.insert_temp(key, !open));
            cx.ctx.request_repaint();
        }
    }
    cx.gfx
        .icon(cx.ctx, p, pos2(c.x, c.y + 7.0), icon, 1.0, color, 2);
    match full {
        Some(g) => p.galley(pos2(c.x + 22.0, c.y + 4.0), g, T1),
        None => {
            widgets::clip(
                cx.ctx,
                p,
                pos2(c.x + 22.0, c.y + 4.0),
                text,
                uif(13.0),
                T1,
                tw,
            );
        }
    }
    if !ev.is_empty() {
        p.text(
            pos2(c.x + c.w, c.y + 13.0),
            Align2::RIGHT_CENTER,
            ev,
            monof(12.0),
            T2,
        );
    }
    c.y += h;
}

/// A key/value row: label and value, nothing beside them (a fact worth keeping goes into the
/// value). Click copies the value.
fn kv(cx: &mut Cx, ui: &Ui, p: &Painter, c: &mut Col, k: &str, v: &str) {
    let (resp, h) = widgets::kv(
        cx,
        ui,
        p,
        pos2(c.x, c.y),
        c.w,
        132.0,
        k,
        v,
        T1,
        ("kv", k, c.x as i32, c.y as i32),
    );
    if resp.clicked() {
        widgets::copy(cx.ctx, v.to_string());
    }
    c.y += h;
}

fn sec(cx: &mut Cx, p: &Painter, c: &mut Col, t: &str, note: Option<&str>) {
    c.y += widgets::section(cx, p, pos2(c.x, c.y), c.w, t, note);
}

fn wrap_text(
    cx: &Cx,
    p: &Painter,
    c: &mut Col,
    s: &str,
    font: egui::FontId,
    color: Color32,
    lh: f32,
) {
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

/// USB speed: its short name and its rate ("FS · 12 Mb/s").
fn rate(s: crate::device::usb::Speed) -> String {
    use crate::device::usb::Speed::*;
    let r = match s {
        Low => "1.5 Mb/s",
        Full => "12 Mb/s",
        High => "480 Mb/s",
        Super => "5 Gb/s",
        SuperPlus => "10 Gb/s",
        Unknown(_) => return s.label(),
    };
    format!("{} · {r}", s.short())
}

/// A BCD version field (bcdUSB, bcdDevice): 0x0210 -> "2.10".
fn bcd(v: u16) -> String {
    format!("{:x}.{:02x}", v >> 8, v & 0xFF)
}

/// The descriptor field that points at string `i` (iManufacturer, iProduct, ...).
fn string_field(u: &UsbInfo, i: u8) -> &'static str {
    let d = &u.device;
    if i == d.i_manufacturer {
        "iManufacturer"
    } else if i == d.i_product {
        "iProduct"
    } else if i == d.i_serial {
        "iSerialNumber"
    } else if u.config.as_ref().is_some_and(|c| c.i_config == i) {
        "iConfiguration"
    } else if u
        .config
        .as_ref()
        .is_some_and(|c| c.interfaces.iter().any(|x| x.i_interface == i))
    {
        "iInterface"
    } else {
        "string"
    }
}

// ------------------------------------------------------------------ overview

fn overview(cx: &mut Cx, ui: &Ui, p: &Painter, a: Rect, r: &DeviceReport) -> f32 {
    // Every fact once: state is in the header and cards, what it is in IDENTITY and
    // CONFIGURATION, what it did in the verdict's findings. Only real findings are listed.
    let top = Col {
        x: a.min.x + 24.0,
        y: a.min.y + 20.0,
        w: a.width() - 48.0,
    };
    let colw = ((a.width() - 72.0) / 2.0).max(300.0);
    let mut l = Col {
        x: a.min.x + 24.0,
        y: top.y,
        w: colw,
    };
    let mut rc = Col {
        x: a.min.x + 48.0 + colw,
        y: top.y,
        w: colw,
    };

    // VERDICT
    sec(
        cx,
        p,
        &mut l,
        "VERDICT",
        Some(&format!("score {}", r.risk.score)),
    );
    // The verdict's first sentence; the advice that follows it is in the tooltip.
    let summary = &r.risk.summary;
    let first = summary
        .find(". ")
        .map(|i| &summary[..=i])
        .unwrap_or(summary);
    let y0 = l.y;
    wrap_text(cx, p, &mut l, first, ui_strong(13.0), T1, 18.0);
    if first.len() < summary.len() {
        ui.interact(
            Rect::from_min_size(pos2(l.x, y0), vec2(l.w, l.y - y0)),
            ui.id().with("verdict-tip"),
            Sense::hover(),
        )
        .on_hover_text(summary.as_str());
    }
    l.y += 6.0;
    if let Some(e) = &r.error {
        reason_row(cx, ui, p, &mut l, "danger", VERM, e, "");
    }
    for reason in r.risk.reasons.iter().filter(|x| x.weight > 0) {
        let (icon, c) = if reason.weight >= 20 {
            ("danger", VERM)
        } else if reason.weight >= 8 {
            ("warn", AMBER)
        } else {
            ("info", T3)
        };
        reason_row(
            cx,
            ui,
            p,
            &mut l,
            icon,
            c,
            &reason.text,
            &format!("+{}", reason.weight),
        );
    }
    l.y += 20.0;

    // IDENTITY: what is not already on screen (the name is the title; USB version, class
    // and EP0 are in the configuration tree; the rest is in the other tabs). Quoted values are
    // what the device says about itself.
    sec(cx, p, &mut l, "IDENTITY", None);
    // Registered names come from the USB ID list: who the ID belongs to, not who made it.
    let vendor = r.vid.and_then(ids::registered_vendor);
    let vid = r
        .vid
        .map(|v| format!("{} {}", hex(v), vendor.unwrap_or("not in the USB ID list")))
        .unwrap_or("-".into());
    kv(cx, ui, p, &mut l, "idVendor", &vid);
    let product = r
        .vid
        .zip(r.pid)
        .and_then(|(v, d)| ids::registered_product(v, d));
    kv(
        cx,
        ui,
        p,
        &mut l,
        "idProduct",
        &r.pid
            .map(|d| match product {
                Some(n) => format!("{} {n}", hex(d)),
                None => hex(d),
            })
            .unwrap_or("-".into()),
    );
    kv(
        cx,
        ui,
        p,
        &mut l,
        "iSerialNumber",
        r.serial.as_deref().unwrap_or("none"),
    );
    if let Some(m) = &r.claimed_manufacturer {
        kv(cx, ui, p, &mut l, "iManufacturer", &format!("\"{m}\""));
    }
    if let Some(u) = &r.usb {
        kv(cx, ui, p, &mut l, "bcdDevice", &bcd(u.device.bcd_device));
        kv(cx, ui, p, &mut l, "Speed", &rate(u.speed));
        kv(cx, ui, p, &mut l, "Port", &u.port.to_string());
    }

    // INTERFACES (chips), only when Windows made any.
    let mut chips: Vec<(&str, String, String, bool)> = Vec::new();
    let mut counts: std::collections::BTreeMap<String, (usize, &str, bool, String)> =
        Default::default();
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
            let _ = path;
            let e = counts
                .entry(c.label().to_string())
                .or_insert((0, icon, risk, String::new()));
            e.0 += 1;
        }
    }
    for d in &r.disks {
        for v in &d.volumes {
            let m = v.mount_points.first().cloned().unwrap_or_default();
            counts.insert(
                "VOLUME".into(),
                (
                    1,
                    "volume",
                    false,
                    format!(
                        "{} {}",
                        m.trim_end_matches('\\'),
                        v.filesystem.clone().unwrap_or_default()
                    ),
                ),
            );
        }
    }
    for (label, (n, icon, risk, aside)) in counts {
        chips.push((
            icon,
            label,
            if n > 1 { format!("×{n}") } else { aside },
            risk,
        ));
    }
    if !chips.is_empty() {
        sec(cx, p, &mut rc, "INTERFACES", None);
    }
    let mut x = rc.x;
    let mut y = rc.y;
    for (icon, label, aside, risk) in &chips {
        let w = widgets::job_w(cx.ctx, caps(label, T1))
            + 40.0
            + widgets::text_w(cx.ctx, aside, monof(11.0));
        if x + w > rc.x + rc.w {
            x = rc.x;
            y += 32.0;
        }
        let cr = widgets::chip(cx, p, pos2(x, y), Some(icon), label, aside, *risk);
        x = cr.max.x + 6.0;
    }
    if !chips.is_empty() {
        rc.y = y + 26.0 + 20.0;
    }

    // CONFIGURATION tree
    if let Some(u) = &r.usb {
        sec(cx, p, &mut rc, "CONFIGURATION", None);
        tree(cx, ui, p, &mut rc, u, false);
        rc.y += 20.0;
    }

    // STORAGE
    for d in &r.disks {
        sec(cx, p, &mut rc, "STORAGE", None);
        let ident = [d.vendor.clone(), d.product.clone(), d.revision.clone()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
        kv(cx, ui, p, &mut rc, "SCSI identity", &ident);
        if d.serial.is_some() && d.serial != r.serial {
            kv(
                cx,
                ui,
                p,
                &mut rc,
                "Disk serial",
                d.serial.as_deref().unwrap_or("-"),
            );
        }
        kv(
            cx,
            ui,
            p,
            &mut rc,
            "Capacity",
            &d.size.map(crate::win::human_bytes).unwrap_or("-".into()),
        );
        kv(
            cx,
            ui,
            p,
            &mut rc,
            "Partitions",
            &format!(
                "{} · {}",
                d.partition_style.clone().unwrap_or("-".into()),
                d.partitions.len()
            ),
        );
        for v in &d.volumes {
            let m = v.mount_points.join(" ");
            let mut val = if m.is_empty() {
                "no drive letter".to_string()
            } else {
                m
            };
            for x in [
                v.filesystem.clone(),
                v.label.clone().map(|l| format!("\"{l}\"")),
            ]
            .into_iter()
            .flatten()
            {
                val.push_str(" · ");
                val.push_str(&x);
            }
            kv(cx, ui, p, &mut rc, "Volume", &val);
        }
        rc.y += 20.0;
    }
    // NETWORK
    for n in &r.nets {
        sec(cx, p, &mut rc, "NETWORK", None);
        kv(
            cx,
            ui,
            p,
            &mut rc,
            "Adapter",
            &format!("{} · {}", n.friendly, n.description),
        );
        kv(
            cx,
            ui,
            p,
            &mut rc,
            "MAC",
            &format!(
                "{} · {}",
                n.mac,
                crate::device::net::if_type_name(n.if_type)
            ),
        );
        kv(
            cx,
            ui,
            p,
            &mut rc,
            "Status",
            if n.oper_up { "up" } else { "down" },
        );
        kv(cx, ui, p, &mut rc, "IPv4", &n.ipv4.join(", "));
        kv(cx, ui, p, &mut rc, "Gateway", &n.gateways.join(", "));
        rc.y += 20.0;
    }
    if !r.ports.is_empty() {
        sec(cx, p, &mut rc, "SERIAL", None);
        for (inst, port) in &r.ports {
            kv(cx, ui, p, &mut rc, port, inst);
        }
        rc.y += 20.0;
    }
    // HID
    if !r.hid.is_empty() {
        sec(
            cx,
            p,
            &mut rc,
            "HID",
            Some(&format!("{} collections", r.hid.len())),
        );
        for h in &r.hid {
            let v = format!(
                "{} · in {} · out {} · feat {}{}",
                h.usage_name(),
                h.input_len,
                h.output_len,
                h.feature_len,
                if h.is_keyboard() {
                    if h.has_led_output {
                        " · LEDs"
                    } else {
                        " · no LEDs"
                    }
                } else {
                    ""
                }
            );
            kv(
                cx,
                ui,
                p,
                &mut rc,
                &format!("{:04X}:{:04X}", h.usage_page, h.usage),
                &v,
            );
        }
    }
    l.y.max(rc.y) - a.min.y
}

// ------------------------------------------------------------------ descriptor tree

fn tree(cx: &mut Cx, ui: &Ui, p: &Painter, c: &mut Col, u: &UsbInfo, detailed: bool) {
    let d = &u.device;
    let row = |cx: &mut Cx,
               p: &Painter,
               c: &mut Col,
               indent: usize,
               tg: &str,
               risk: bool,
               text: &str,
               dim: &str| {
        let x = c.x + indent as f32 * 22.0;
        if indent > 0 {
            let lx = x - 13.0;
            p.line_segment(
                [pos2(lx + 0.5, c.y - 6.0), pos2(lx + 0.5, c.y + 11.0)],
                egui::Stroke::new(1.0, RULE_STRONG),
            );
            p.line_segment(
                [pos2(lx, c.y + 11.5), pos2(x - 4.0, c.y + 11.5)],
                egui::Stroke::new(1.0, RULE_STRONG),
            );
        }
        let (tc, bc) = if risk {
            (VERM, VERM)
        } else {
            (T2, RULE_STRONG)
        };
        let t = widgets::tag(cx.ctx, p, pos2(x, c.y + 3.0), tg, tc, bc);
        let mut j = egui::text::LayoutJob::default();
        j.append(
            text,
            0.0,
            egui::TextFormat {
                font_id: monof(12.0),
                color: if risk { VERM } else { T1 },
                ..Default::default()
            },
        );
        if !dim.is_empty() {
            j.append(
                &format!(" {dim}"),
                0.0,
                egui::TextFormat {
                    font_id: monof(12.0),
                    color: T3,
                    ..Default::default()
                },
            );
        }
        widgets::job_at(
            cx.ctx,
            p,
            pos2(t.max.x + 8.0, c.y + 3.0),
            j,
            c.x + c.w - t.max.x - 8.0,
        );
        // Click to copy the line.
        let rr = Rect::from_min_max(pos2(x, c.y), pos2(c.x + c.w, c.y + 22.0));
        let resp = ui.interact(
            rr,
            ui.id().with(("tree", tg, text, c.y as i32)),
            Sense::click(),
        );
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::Copy);
        }
        if resp.clicked() {
            let line = if dim.is_empty() {
                format!("{tg} {text}")
            } else {
                format!("{tg} {text} {dim}")
            };
            widgets::copy(cx.ctx, line);
        }
        c.y += 22.0;
    };
    row(
        cx,
        p,
        c,
        0,
        "DEVICE",
        false,
        &format!(
            "USB {} · {} configuration{} · EP0 {} B",
            bcd(d.bcd_usb),
            d.num_configs,
            if d.num_configs == 1 { "" } else { "s" },
            d.max_packet0
        ),
        &format!("{:02X}/{:02X}/{:02X}", d.class, d.subclass, d.protocol),
    );
    let Some(cfg) = &u.config else {
        row(cx, p, c, 1, "CONFIG", false, "not readable", "");
        return;
    };
    let ifs: Vec<&Interface> = cfg
        .interfaces
        .iter()
        .filter(|i| detailed || i.alt == 0)
        .collect();
    row(
        cx,
        p,
        c,
        1,
        &format!("CONFIG {}", cfg.value),
        false,
        &format!(
            "{} · {} mA · {} interface{}",
            if cfg.self_powered() {
                "self-powered"
            } else {
                "bus-powered"
            },
            cfg.max_power_ma,
            cfg.num_interfaces,
            if cfg.num_interfaces == 1 { "" } else { "s" }
        ),
        if cfg.remote_wakeup() {
            "· remote wakeup"
        } else {
            ""
        },
    );
    for iad in &cfg.iads {
        row(
            cx,
            p,
            c,
            2,
            "IAD",
            false,
            &format!(
                "IF {}..{} · {:02X}/{:02X}/{:02X}",
                iad.first,
                iad.first + iad.count.saturating_sub(1),
                iad.class,
                iad.subclass,
                iad.protocol
            ),
            ids::interface_triple(iad.class, iad.subclass, iad.protocol).unwrap_or(""),
        );
    }
    for i in ifs {
        let risky = matches!(
            (i.class, i.subclass, i.protocol),
            (0x03, _, 0x01)
                | (0x02, 0x02, _)
                | (0x02, 0x06, _)
                | (0x02, 0x0D, _)
                | (0xE0, 0x01, 0x03)
                | (0xEF, 0x04, 0x01)
                | (0x08, 0x02, _)
        );
        let tg = if i.alt > 0 {
            format!("IF {}.{}", i.number, i.alt)
        } else {
            format!("IF {}", i.number)
        };
        let desc = ids::interface_triple(i.class, i.subclass, i.protocol)
            .unwrap_or(ids::class_name(i.class));
        let name = i
            .name
            .as_ref()
            .map(|n| format!("\"{n}\""))
            .unwrap_or_default();
        row(
            cx,
            p,
            c,
            2,
            &tg,
            risky,
            &format!("{:02X}/{:02X}/{:02X}", i.class, i.subclass, i.protocol),
            &format!("{desc} {name}"),
        );
        if let Some(h) = &i.hid {
            let rd = i
                .report_descriptor
                .as_ref()
                .map(|r| format!("· got {} B", r.len()))
                .unwrap_or_default();
            row(
                cx,
                p,
                c,
                3,
                "HID",
                false,
                &format!("{} · report descriptor {} B", bcd(h.bcd_hid), h.report_len),
                &rd,
            );
        }
        if detailed && !i.class_specific.is_empty() {
            row(
                cx,
                p,
                c,
                3,
                "CS",
                false,
                &format!("{} class-specific descriptors", i.class_specific.len()),
                "",
            );
        }
        for e in &i.endpoints {
            let iv = if e.attributes & 3 == 3 {
                format!(" · {} ms", e.interval)
            } else {
                String::new()
            };
            row(
                cx,
                p,
                c,
                3,
                &format!("EP 0x{:02X}", e.address),
                false,
                &format!(
                    "{} {} {} B{}",
                    if e.dir_in() { "IN " } else { "OUT" },
                    e.transfer(),
                    e.max_packet & 0x7FF,
                    iv
                ),
                "",
            );
        }
    }
    for a in &cfg.anomalies {
        row(cx, p, c, 1, "ANOMALY", true, a, "");
    }
}

// ------------------------------------------------------------------ descriptors tab

fn descriptors(cx: &mut Cx, ui: &Ui, p: &Painter, a: Rect, r: &DeviceReport) -> f32 {
    let colw = ((a.width() - 72.0) / 2.0).max(300.0);
    let mut l = Col {
        x: a.min.x + 24.0,
        y: a.min.y + 20.0,
        w: colw,
    };
    let mut rc = Col {
        x: a.min.x + 48.0 + colw,
        y: a.min.y + 20.0,
        w: colw,
    };
    let Some(u) = &r.usb else {
        wrap_text(
            cx,
            p,
            &mut l,
            "No descriptors from the hub.",
            ui_f(13.0),
            T3,
            18.0,
        );
        return l.y - a.min.y;
    };
    sec(cx, p, &mut l, "CONFIGURATION", None);
    tree(cx, ui, p, &mut l, u, true);
    l.y += 20.0;
    if !u.strings.is_empty() {
        sec(
            cx,
            p,
            &mut l,
            "STRINGS",
            Some(&format!(
                "langs {}",
                u.languages
                    .iter()
                    .map(|x| format!("{x:04X}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            )),
        );
        for (i, s) in &u.strings {
            kv(cx, ui, p, &mut l, string_field(u, *i), &format!("\"{s}\""));
        }
        l.y += 20.0;
    }
    if !u.bos.is_empty() {
        sec(cx, p, &mut l, "BOS", None);
        for b in &u.bos {
            let name = match b.kind {
                0x02 => "USB 2.0 extension (LPM)",
                0x03 => "SuperSpeed USB",
                0x04 => "Container ID",
                0x05 => "Platform",
                0x0A => "SuperSpeedPlus",
                _ => "capability",
            };
            kv(cx, ui, p, &mut l, name, &hexbytes(&b.raw, 12));
        }
        l.y += 20.0;
    }
    if !u.errors.is_empty() {
        sec(cx, p, &mut l, "NOTES", None);
        for e in &u.errors {
            reason_row(cx, ui, p, &mut l, "info", T3, e, "");
        }
    }

    // RAW
    sec(
        cx,
        p,
        &mut rc,
        "RAW DESCRIPTORS",
        Some(&format!(
            "{} bytes",
            u.device_raw.len() + u.config_raw.len()
        )),
    );
    hexline(
        cx,
        p,
        &mut rc,
        "DEV",
        &u.device_raw,
        &format!(
            "USB {} · EP0 {} B",
            bcd(u.device.bcd_usb),
            u.device.max_packet0
        ),
    );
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
            2 => (
                "CFG",
                format!(
                    "{} B total · {} interfaces · {} mA",
                    u16::from_le_bytes([
                        d.get(2).copied().unwrap_or(0),
                        d.get(3).copied().unwrap_or(0)
                    ]),
                    d.get(4).copied().unwrap_or(0),
                    d.get(8).copied().unwrap_or(0) as u32 * 2
                ),
            ),
            4 => (
                "IF",
                d.get(5..8)
                    .map(|t| {
                        ids::interface_triple(t[0], t[1], t[2])
                            .unwrap_or(ids::class_name(t[0]))
                            .to_string()
                    })
                    .unwrap_or_default(),
            ),
            5 => (
                "EP",
                d.get(2..5)
                    .map(|t| {
                        format!(
                            "0x{:02X} {}",
                            t[0],
                            match t[1] & 3 {
                                0 => "control",
                                1 => "iso",
                                2 => "bulk",
                                _ => "interrupt",
                            }
                        )
                    })
                    .unwrap_or_default(),
            ),
            0x0B => ("IAD", "interface association".into()),
            0x21 => (
                "HID",
                d.get(7..9)
                    .map(|t| format!("report {} B", u16::from_le_bytes([t[0], t[1]])))
                    .unwrap_or_default(),
            ),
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
        for i in cfgp
            .interfaces
            .iter()
            .filter(|i| i.report_descriptor.is_some())
        {
            let rd = i.report_descriptor.as_ref().unwrap();
            sec(
                cx,
                p,
                &mut rc,
                &format!("HID REPORT IF {}", i.number),
                Some(&format!("{} bytes", rd.len())),
            );
            for (n, chunk) in rd.chunks(16).take(24).enumerate() {
                hexline(cx, p, &mut rc, &format!("{:03X}", n * 16), chunk, "");
            }
            if rd.len() > 16 * 24 {
                wrap_text(
                    cx,
                    p,
                    &mut rc,
                    &format!(
                        "… {} more bytes (Copy report has all of them)",
                        rd.len() - 16 * 24
                    ),
                    ui_f(11.0),
                    T3,
                    16.0,
                );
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
            widgets::job_at(
                cx.ctx,
                p,
                pos2(c.x, c.y + 3.0),
                job(tag, lbf(10.0), T3, 0.08, Some(12.0)),
                34.0,
            );
        }
        let s = hexbytes(chunk, 10);
        p.text(
            pos2(c.x + 40.0, c.y + 9.0),
            Align2::LEFT_CENTER,
            s,
            monof(12.0),
            if i == 0 { T1 } else { T2 },
        );
        if i == 0 && !note.is_empty() {
            widgets::job_at(
                cx.ctx,
                p,
                pos2(c.x + 40.0 + 10.0 * 22.0 + 8.0, c.y + 1.0),
                job(note, ui_f(11.0), T3, 0.0, Some(16.0)),
                c.w - 270.0,
            );
        }
        c.y += 18.0;
    }
}

// ------------------------------------------------------------------ other tabs

fn interfaces(cx: &mut Cx, ui: &Ui, p: &Painter, a: Rect, r: &DeviceReport) -> f32 {
    let mut c = Col {
        x: a.min.x + 24.0,
        y: a.min.y + 20.0,
        w: a.width() - 48.0,
    };
    sec(cx, p, &mut c, "DEVICE TREE", None);
    for n in &r.nodes {
        let x = c.x + n.depth as f32 * 20.0;
        let risky = n.surfaces.iter().any(|s| s.is_attack_surface());
        cx.gfx.icon(
            cx.ctx,
            p,
            pos2(x, c.y + 6.0),
            if risky { "warn" } else { "chip" },
            1.0,
            if risky { AMBER } else { T3 },
            2,
        );
        widgets::copyable(
            cx.ctx,
            ui,
            p,
            pos2(x + 20.0, c.y + 2.0),
            &n.description,
            ui_strong(13.0),
            T1,
            c.w - (x - c.x) - 20.0,
            ("node-desc", &n.instance),
        );
        c.y += 20.0;
        let mut sub = vec![
            n.class.clone().unwrap_or("-".into()),
            n.service
                .clone()
                .map(|s| format!("svc {s}"))
                .unwrap_or("no driver".into()),
        ];
        if !n.surfaces.is_empty() {
            sub.push(
                n.surfaces
                    .iter()
                    .map(|s| s.label())
                    .collect::<Vec<_>>()
                    .join(" + "),
            );
        }
        widgets::copyable(
            cx.ctx,
            ui,
            p,
            pos2(x + 20.0, c.y),
            &sub.join(" · "),
            monof(11.0),
            T2,
            c.w - (x - c.x) - 20.0,
            ("node-sub", &n.instance),
        );
        c.y += 16.0;
        let resp = ui.interact(
            Rect::from_min_size(pos2(x + 20.0, c.y), vec2(c.w - (x - c.x) - 20.0, 16.0)),
            ui.id().with(("node", &n.instance)),
            Sense::click(),
        );
        widgets::clip(
            cx.ctx,
            p,
            pos2(x + 20.0, c.y),
            &n.instance,
            monof(11.0),
            if resp.hovered() { T1 } else { T3 },
            c.w - (x - c.x) - 20.0,
        );
        if resp.clicked() {
            widgets::copy(cx.ctx, n.instance.clone());
        }
        c.y += 16.0;
        for (cl, path) in &n.interface_paths {
            widgets::copyable(
                cx.ctx,
                ui,
                p,
                pos2(x + 20.0, c.y),
                &format!("{:<8} {path}", cl.label()),
                monof(11.0),
                T3,
                c.w - (x - c.x) - 20.0,
                ("node-path", &n.instance, path),
            );
            c.y += 16.0;
        }
        c.y += 10.0;
    }
    c.y - a.min.y
}

fn driver(cx: &mut Cx, ui: &Ui, p: &Painter, a: Rect, r: &DeviceReport) -> f32 {
    let colw = ((a.width() - 72.0) / 2.0).max(300.0);
    let mut cols = [
        Col {
            x: a.min.x + 24.0,
            y: a.min.y + 20.0,
            w: colw,
        },
        Col {
            x: a.min.x + 48.0 + colw,
            y: a.min.y + 20.0,
            w: colw,
        },
    ];
    for (i, n) in r.nodes.iter().enumerate() {
        let c = if cols[0].y <= cols[1].y {
            &mut cols[0]
        } else {
            &mut cols[1]
        };
        let _ = i;
        sec(
            cx,
            p,
            c,
            "NODE",
            Some(&n.description.chars().take(36).collect::<String>()),
        );
        kv(
            cx,
            ui,
            p,
            c,
            "Service",
            n.service.as_deref().unwrap_or("none"),
        );
        kv(
            cx,
            ui,
            p,
            c,
            "Stack",
            &n.stack
                .iter()
                .map(|s| s.trim_start_matches("\\Driver\\"))
                .collect::<Vec<_>>()
                .join(" › "),
        );
        let provider = [n.driver_provider.as_deref(), n.driver_version.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        kv(
            cx,
            ui,
            p,
            c,
            "Provider",
            if provider.is_empty() { "-" } else { &provider },
        );
        kv(
            cx,
            ui,
            p,
            c,
            "Driver date",
            n.driver_date.as_deref().unwrap_or("-"),
        );
        kv(cx, ui, p, c, "INF", n.driver_inf.as_deref().unwrap_or("-"));
        for f in ["Upper filters", "Lower filters"] {
            if let Some(pr) = n.props.iter().find(|x| x.name == f) {
                kv(cx, ui, p, c, f, &pr.value.replace('\n', ", "));
            }
        }
        let st = n
            .status
            .map(crate::device::props::devnode_status)
            .unwrap_or("-".into());
        kv(cx, ui, p, c, "Status", &st);
        let prob = n
            .problem
            .map(|p| format!("{p} · {}", crate::device::props::problem_name(p)))
            .unwrap_or("-".into());
        kv(cx, ui, p, c, "Problem", &prob);
        c.y += 20.0;
    }
    cols[0].y.max(cols[1].y) - a.min.y
}

/// The Format confirmation: what will be erased, what a format can't do, a label, wipe or
/// not, and typing ERASE. Cancel is the default; nothing is sent until Format is clicked.
fn format_card(
    cx: &mut Cx,
    ui: &mut Ui,
    p: &Painter,
    c: &mut Col,
    cap: &CaptureView,
    d: &mut super::FormatDialog,
) {
    let unit = d.unit;
    let disk = cap.disks.iter().find(|x| x.unit == unit);
    let vols = cap.volumes.iter().filter(|v| v.unit == unit).count();
    let files = cap
        .files
        .iter()
        .filter(|f| f.unit == unit && !f.dir && !f.deleted)
        .count();
    let labels: Vec<String> = cap
        .volumes
        .iter()
        .filter(|v| v.unit == unit && !v.label.is_empty())
        .map(|v| format!("\"{}\"", v.label))
        .collect();
    let top = c.y;
    c.y += 12.0;
    let saved = (c.x, c.w);
    c.x += 16.0;
    c.w -= 32.0;
    wrap_text(
        cx,
        p,
        c,
        &format!("Format {}?", unit_label(unit)),
        ui_strong(15.0),
        T1,
        20.0,
    );
    if let Some(dk) = disk {
        let size = crate::win::human_bytes(dk.blocks.saturating_mul(dk.block_size as u64));
        wrap_text(
            cx,
            p,
            c,
            &format!(
                "\"{} {}\", {size}: {vols} partition(s), {files} file(s){}. All of it is erased.",
                dk.vendor,
                dk.product,
                if labels.is_empty() {
                    String::new()
                } else {
                    format!(", labelled {}", labels.join(", "))
                }
            ),
            ui_f(13.0),
            T1,
            18.0,
        );
    }
    c.y += 4.0;
    wrap_text(
        cx,
        p,
        c,
        "Formatting erases what the device shows. A malicious device's firmware can ignore writes, keep hidden storage, show the old contents or a CD drive again later, or come back as a keyboard: formatting does not make it trustworthy. The app writes a fresh FAT32 through the capture driver, reads every written block back and lists the unit again; it says whether that verified. The device stays held at the gate, and nothing is mounted.",
        ui_f(12.5),
        AMBER,
        17.0,
    );
    c.y += 8.0;
    // Label, wipe, and the typed confirmation.
    p.text(
        pos2(c.x, c.y + 13.0),
        Align2::LEFT_CENTER,
        "New label",
        ui_f(12.5),
        T2,
    );
    ui.put(
        Rect::from_min_size(pos2(c.x + 110.0, c.y), vec2(160.0, 26.0)),
        egui::TextEdit::singleline(&mut d.label)
            .char_limit(11)
            .font(monof(12.5)),
    );
    let wr = Rect::from_min_size(pos2(c.x + 290.0, c.y + 4.0), vec2(c.w - 290.0, 18.0));
    let wresp = ui.interact(wr, ui.id().with(("fmt-wipe", unit)), Sense::click());
    p.text(
        wr.left_center(),
        Align2::LEFT_CENTER,
        format!(
            "{} wipe every block first (slow; clears old data everywhere)",
            if d.wipe { "■" } else { "□" }
        ),
        ui_f(12.5),
        if wresp.hovered() { T1 } else { T2 },
    );
    if wresp.clicked() {
        d.wipe = !d.wipe;
    }
    c.y += 34.0;
    p.text(
        pos2(c.x, c.y + 13.0),
        Align2::LEFT_CENTER,
        "Type ERASE",
        ui_f(12.5),
        T2,
    );
    ui.put(
        Rect::from_min_size(pos2(c.x + 110.0, c.y), vec2(160.0, 26.0)),
        egui::TextEdit::singleline(&mut d.typed)
            .char_limit(8)
            .font(monof(12.5)),
    );
    let label_ok = crate::gate::format::check_label(&d.label);
    let ready = d.typed == "ERASE" && label_ok.is_ok();
    let cw = widgets::button_w(cx.ctx, "Cancel", false, true);
    let fw = widgets::button_w(cx.ctx, "Format", false, true);
    let cr = Rect::from_min_size(pos2(c.x + c.w - cw - fw - 8.0, c.y), vec2(cw, 26.0));
    let fr = Rect::from_min_size(pos2(c.x + c.w - fw, c.y), vec2(fw, 26.0));
    let cancel = widgets::button(
        cx,
        ui,
        p,
        cr,
        "Cancel",
        None,
        Btn::Primary,
        ("fmt-cancel", unit),
    )
    .clicked();
    let go = widgets::button(
        cx,
        ui,
        p,
        fr,
        "Format",
        None,
        if ready { Btn::Danger } else { Btn::Ghost },
        ("fmt-go", unit),
    )
    .on_hover_text(if ready {
        "Erase it and write FAT32"
    } else {
        "Type ERASE and a valid label first"
    })
    .clicked();
    c.y += 34.0;
    if let Err(e) = &label_ok {
        wrap_text(cx, p, c, &format!("Label: {e}"), ui_f(12.0), VERM, 16.0);
    }
    if let Some(e) = &d.error {
        wrap_text(cx, p, c, e, ui_f(12.0), VERM, 16.0);
    }
    if cancel {
        d.typed.clear();
        d.unit = u16::MAX; // closed below
    } else if go && ready {
        d.confirmed = true;
    }
    c.y += 8.0;
    (c.x, c.w) = saved;
    let card = Rect::from_min_max(pos2(c.x - 8.0, top), pos2(c.x + c.w + 8.0, c.y));
    p.rect_stroke(
        card,
        0.0,
        egui::Stroke::new(1.0, VERM),
        egui::StrokeKind::Inside,
    );
    c.y += 12.0;
}

/// The capture panel's text for a stick: what it is, what's on it, what to look at.
fn storage_summary(c: &CaptureView) -> String {
    let mut out = Vec::new();
    for d in &c.disks {
        let size = crate::win::human_bytes(d.blocks.saturating_mul(d.block_size as u64));
        let vols: Vec<String> = c
            .volumes
            .iter()
            .filter(|v| v.unit == d.unit)
            .map(|v| {
                if v.label.is_empty() {
                    v.fs.clone()
                } else {
                    format!("{} \"{}\"", v.fs, v.label)
                }
            })
            .collect();
        out.push(if d.error.is_empty() {
            format!(
                "{}: \"{} {}\", {size}, {}",
                unit_label(d.unit),
                d.vendor,
                d.product,
                if vols.is_empty() {
                    "no volume found".into()
                } else {
                    vols.join(", ")
                }
            )
        } else {
            format!(
                "{}: \"{} {}\", not read: {}",
                unit_label(d.unit),
                d.vendor,
                d.product,
                d.error
            )
        });
    }
    let files = c.files.iter().filter(|f| !f.dir).count();
    let risky: Vec<&CapFile> = c
        .files
        .iter()
        .filter(|f| f.flags.iter().any(|x| !INFO_FLAGS.contains(&x.as_str())))
        .collect();
    out.push(format!("{files} files, {} folders", c.files.len() - files));
    let hidden_parts = c.volumes.iter().filter(|v| v.hidden).count();
    if hidden_parts > 0 {
        out.push(format!("{hidden_parts} hidden partition(s)"));
    }
    let data_gaps = c.gaps.iter().filter(|g| g.nonzero).count();
    if data_gaps > 0 {
        out.push(format!(
            "data outside any file system in {data_gaps} place(s)"
        ));
    }
    // Per unit, and never "nothing found" for files Defender did not scan.
    for (u, v) in c.av_units() {
        out.push(v.text(u));
        if matches!(v, AvVerdict::Found(_)) {
            for (_, _, p, t) in c.av.iter().filter(|a| a.0 == u).take(4) {
                out.push(format!("  {}  {t}", shown_path(p)));
            }
        }
    }
    if c.listing_incomplete() {
        out.push("The listing is incomplete (a limit or read error cut it short).".into());
    }
    if !risky.is_empty() {
        out.push(format!("{} to look at:", risky.len()));
        for f in risky.iter().take(6) {
            out.push(format!(
                "  {}  ({})",
                shown_path(&f.path),
                f.flags.join(", ")
            ));
        }
        if risky.len() > 6 {
            out.push(format!("  and {} more", risky.len() - 6));
        }
    }
    out.push("Every file is listed in the Storage tab.".into());
    out.join("\n")
}

/// A stick read through the capture driver: what it says it is, its partitions and every
/// file, risky ones first. Nothing was mounted; only read commands were sent.
fn captured_storage(
    cx: &mut Cx,
    ui: &mut Ui,
    p: &Painter,
    c: &mut Col,
    cap: &CaptureView,
    device: &str,
    dlg: &mut Option<super::FormatDialog>,
) {
    // How formats ended, first: a unit's old listing is gone after one.
    for (unit, r) in &cap.format_results {
        let (color, head) = match r.outcome.as_str() {
            "verified" => (MINT, "Formatted and verified"),
            "unverified" => (
                VERM,
                "Written, but NOT verified: the device does not reliably hold what was written",
            ),
            "interrupted" => (VERM, "Interrupted: the device is partly written"),
            "nothing written" => (AMBER, "Not formatted: nothing was written"),
            _ => (AMBER, "Not formatted (refused)"),
        };
        wrap_text(
            cx,
            p,
            c,
            &format!(
                "{}: {head} ({} written)",
                super::state::unit_label(*unit),
                crate::win::human_bytes(r.bytes)
            ),
            ui_strong(13.0),
            color,
            18.0,
        );
        for n in &r.notes {
            wrap_text(cx, p, c, n, ui_f(12.0), T2, 16.0);
        }
        c.y += 8.0;
    }
    if let Some(d) = dlg.as_mut().filter(|d| d.device == device) {
        format_card(cx, ui, p, c, cap, d);
    }
    wrap_text(
        cx,
        p,
        c,
        "Read through the capture driver with read-only SCSI commands. Windows mounted nothing; \
         names below are as the stick stores them.",
        ui_f(12.5),
        T3,
        17.0,
    );
    c.y += 14.0;
    for d in &cap.disks {
        sec(cx, p, c, &unit_label(d.unit).to_uppercase(), None);
        // Format: offered by the helper for a unit it read as a disk (capture only).
        if cap.live && !cap.sandbox && cap.format_offers.contains_key(&d.unit) && dlg.is_none() {
            let label = "Format…";
            let w = widgets::button_w(cx.ctx, label, false, true);
            let br = Rect::from_min_size(pos2(c.x + c.w - w, c.y - 30.0), vec2(w, 26.0));
            if widgets::button(cx, ui, p, br, label, None, Btn::Ghost, ("fmt", d.unit))
                .on_hover_text("Erase this unit and write a fresh FAT32 file system, through the capture driver. Asks first.")
                .clicked()
            {
                *dlg = Some(super::FormatDialog {
                    device: device.to_string(),
                    unit: d.unit,
                    label: "USB".into(),
                    ..Default::default()
                });
            }
        }
        kv(cx, ui, p, c, "Vendor", &format!("\"{}\"", d.vendor));
        kv(cx, ui, p, c, "Product", &format!("\"{}\"", d.product));
        kv(cx, ui, p, c, "Revision", &format!("\"{}\"", d.revision));
        let kind = match d.device_type {
            0x00 => "direct access (disk)",
            0x05 => "CD/DVD",
            0x07 => "optical memory",
            0x0E => "simplified direct access",
            _ => "other",
        };
        kv(
            cx,
            ui,
            p,
            c,
            "Type",
            &format!("{kind}{}", if d.removable { " · removable" } else { "" }),
        );
        if d.blocks > 0 {
            let bytes = d.blocks.saturating_mul(d.block_size as u64);
            kv(
                cx,
                ui,
                p,
                c,
                "Capacity",
                &format!(
                    "{} ({} × {} B)",
                    crate::win::human_bytes(bytes),
                    d.blocks,
                    d.block_size
                ),
            );
        }
        if !d.error.is_empty() {
            kv(cx, ui, p, c, "Not read", &d.error);
        }
        for v in cap.volumes.iter().filter(|v| v.unit == d.unit) {
            let size =
                crate::win::human_bytes(v.sectors.saturating_mul(d.block_size.max(512) as u64));
            let label = if v.label.is_empty() {
                String::new()
            } else {
                format!(" · \"{}\"", v.label)
            };
            let name = if v.part_name.is_empty() {
                String::new()
            } else {
                format!(" · named \"{}\"", v.part_name)
            };
            kv(
                cx,
                ui,
                p,
                c,
                &format!("{} {}", if v.hidden { "HIDDEN" } else { "Volume" }, v.index),
                &format!(
                    "{} · {} · {size} at LBA {}{label}{name} · {}",
                    v.fs, v.scheme, v.start, v.part_type
                ),
            );
            // What the partition table and the file system say about it.
            let saved = c.x;
            c.x += 16.0;
            c.w -= 16.0;
            for (k, val) in &v.meta {
                kv(cx, ui, p, c, k, val);
            }
            c.x = saved;
            c.w += 16.0;
        }
        let gaps: Vec<&CapGap> = cap.gaps.iter().filter(|g| g.unit == d.unit).collect();
        if !gaps.is_empty() {
            c.y += 8.0;
            sec(cx, p, c, "OUTSIDE ANY FILE SYSTEM", None);
            for g in gaps {
                let size =
                    crate::win::human_bytes(g.sectors.saturating_mul(d.block_size.max(512) as u64));
                let what = if g.nonzero {
                    format!(
                        "{size} at LBA {}: holds data (found in {} sampled)",
                        g.start,
                        crate::win::human_bytes(g.sampled)
                    )
                } else {
                    format!("{size} at LBA {}: empty where sampled", g.start)
                };
                kv(cx, ui, p, c, &g.kind.replace('-', " "), &what);
            }
        }
    }
    if !cap.disk_notes.is_empty() {
        sec(cx, p, c, "NOTES", None);
        for n in &cap.disk_notes {
            wrap_text(cx, p, c, n, ui_f(12.5), T2, 17.0);
        }
        if cap.notes_dropped > 0 {
            wrap_text(
                cx,
                p,
                c,
                &format!("{} more note(s) not kept.", cap.notes_dropped),
                ui_f(12.5),
                T3,
                17.0,
            );
        }
    }
    if cap.lines_dropped > 0 || cap.not_kept > 0 || cap.pkts_dropped > 0 {
        let mut lost = Vec::new();
        if cap.lines_dropped > 0 {
            lost.push(format!(
                "{} line(s) from the reader were not taken",
                cap.lines_dropped
            ));
        }
        if cap.not_kept > 0 {
            lost.push(format!(
                "{} unit(s), volume(s) or gap(s) past the limits were not kept",
                cap.not_kept
            ));
        }
        if cap.pkts_dropped > 0 {
            lost.push(format!(
                "{} packet(s) came faster than the app could keep them",
                cap.pkts_dropped
            ));
        }
        wrap_text(
            cx,
            p,
            c,
            &format!("{}.", lost.join("; ")),
            ui_f(12.5),
            AMBER,
            17.0,
        );
    }
    let flagged: Vec<&CapFile> = cap
        .files
        .iter()
        .filter(|f| f.flags.iter().any(|x| !INFO_FLAGS.contains(&x.as_str())))
        .collect();
    let n_files = cap.files.iter().filter(|f| !f.dir).count();
    let note = format!(
        "{n_files} file(s), {} folder(s){}{}",
        cap.files.len() - n_files,
        if flagged.is_empty() {
            String::new()
        } else {
            format!(", {} to look at", flagged.len())
        },
        if cap.files_dropped > 0 {
            format!(", {} more not kept", cap.files_dropped)
        } else {
            String::new()
        }
    );
    let av_units = cap.av_units();
    if !av_units.is_empty() {
        c.y += 12.0;
        let clean = av_units
            .iter()
            .all(|(_, v)| matches!(v, AvVerdict::Clean(_)));
        sec(
            cx,
            p,
            c,
            "MICROSOFT DEFENDER",
            Some(if clean {
                "every file scanned"
            } else {
                "not every file scanned"
            }),
        );
        for (u, v) in &av_units {
            let tone = match v {
                AvVerdict::Found(_) => VERM,
                AvVerdict::Clean(_) => T2,
                _ => AMBER,
            };
            wrap_text(cx, p, c, &v.text(*u), ui_f(12.5), tone, 17.0);
        }
        if clean {
            wrap_text(
                cx,
                p,
                c,
                "Its files were copied out read-only, marked as from the internet, scanned and deleted again.",
                ui_f(12.5),
                T3,
                17.0,
            );
        }
        if !cap.av.is_empty() {
            for (_, _, path, threat) in &cap.av {
                widgets::clip(
                    cx.ctx,
                    p,
                    pos2(c.x, c.y + 3.0),
                    &shown_path(path),
                    monof(12.0),
                    VERM,
                    c.w * 0.55,
                );
                p.text(
                    pos2(c.x + c.w, c.y + 10.0),
                    Align2::RIGHT_CENTER,
                    threat,
                    monof(11.5),
                    VERM,
                );
                c.y += 20.0;
            }
            if cap.av_dropped > 0 {
                wrap_text(
                    cx,
                    p,
                    c,
                    &format!("and {} more detection(s)", cap.av_dropped),
                    ui_f(12.5),
                    VERM,
                    17.0,
                );
            }
        }
    }
    c.y += 12.0;
    sec(cx, p, c, "FILES", Some(&note));
    if cap.listing_incomplete() {
        wrap_text(
            cx,
            p,
            c,
            "Incomplete listing: a limit or read error cut it short, so files may be missing. The notes above say where.",
            ui_f(12.5),
            AMBER,
            17.0,
        );
        c.y += 4.0;
    }
    if cap.files.is_empty() {
        wrap_text(
            cx,
            p,
            c,
            if cap.live {
                "Listing…"
            } else {
                "No files found."
            },
            ui_f(13.0),
            T3,
            18.0,
        );
        return;
    }
    // Risky ones first, then the rest in the order found; at most 1500 rows drawn.
    let rest = cap
        .files
        .iter()
        .filter(|f| !f.flags.iter().any(|x| !INFO_FLAGS.contains(&x.as_str())));
    let mut shown = 0usize;
    for f in flagged.iter().copied().chain(rest) {
        if shown >= 1500 {
            wrap_text(
                cx,
                p,
                c,
                &format!("{} more not shown.", cap.files.len() - shown),
                ui_f(12.5),
                T3,
                17.0,
            );
            break;
        }
        shown += 1;
        file_row(cx, ui, p, c, f);
    }
}

/// Flags that describe a file without making it suspicious by themselves (a stick that boots
/// has an EFI partition; a downloaded file keeps its Zone.Identifier stream).
const INFO_FLAGS: [&str; 4] = ["zone-id", "deleted", "hidden-partition", "alt-name"];

/// A path as stored, with names that would be invisible shown as such (worms name the folder
/// they hide your files in with a space or a no-break space).
pub(super) fn shown_path(path: &str) -> String {
    path.split('\\')
        .enumerate()
        .map(|(i, part)| {
            if i > 0
                && part
                    .chars()
                    .all(|c| c.is_whitespace() || c == '\u{200B}' || c == '\u{FEFF}')
            {
                "[blank name]".to_string()
            } else {
                // Bidi controls can make 'exe.pdf' read as 'pdf.exe': shown, never applied.
                part.chars()
                    .map(|c| match c {
                        '\u{202E}' => "[RTL]".to_string(),
                        '\u{200E}'
                        | '\u{200F}'
                        | '\u{061C}'
                        | '\u{202A}'..='\u{202D}'
                        | '\u{2066}'..='\u{2069}' => "[BIDI]".to_string(),
                        c if c.is_control() => "?".to_string(),
                        c => c.to_string(),
                    })
                    .collect()
            }
        })
        .collect::<Vec<_>>()
        .join("\\")
}

fn file_row(cx: &mut Cx, ui: &Ui, p: &Painter, c: &mut Col, f: &CapFile) {
    let y = c.y + 10.0;
    let risky = f.flags.iter().any(|x| !INFO_FLAGS.contains(&x.as_str()));
    let name_col = if risky {
        VERM
    } else if f.hidden || f.system || f.deleted {
        T3
    } else {
        T1
    };
    // Its times and attributes on hover (the row stays one line).
    let row = Rect::from_min_size(pos2(c.x, c.y), vec2(c.w, 20.0));
    let mut tip = Vec::new();
    for (k, v) in [
        ("created", &f.created),
        ("modified", &f.modified),
        ("accessed", &f.accessed),
    ] {
        if !v.is_empty() {
            tip.push(format!("{k} {v}"));
        }
    }
    if !f.attrs.is_empty() {
        tip.push(format!("attributes {}", f.attrs));
    }
    if !tip.is_empty() {
        ui.interact(
            row,
            ui.id().with(("file", &f.path, f.unit, f.volume)),
            Sense::hover(),
        )
        .on_hover_text(tip.join("\n"));
    }
    let right = if f.dir {
        "folder".to_string()
    } else {
        crate::win::human_bytes(f.size)
    };
    let date_w = 118.0;
    let size_w = 78.0;
    let chips = f.flags.join(" · ");
    let chips_w = if !chips.is_empty() {
        widgets::text_w(cx.ctx, &chips, monof(11.0)) + 14.0
    } else {
        0.0
    };
    let name_w = (c.w - date_w - size_w - chips_w - 8.0).max(80.0);
    let mut name = shown_path(&f.path);
    if f.dir {
        name.push('\\');
    }
    if f.deleted {
        name.push_str("  (deleted)");
    } else if f.hidden {
        name.push_str("  (hidden)");
    }
    widgets::clip(
        cx.ctx,
        p,
        pos2(c.x, y - 7.0),
        &name,
        monof(12.0),
        name_col,
        name_w,
    );
    if !chips.is_empty() {
        p.text(
            pos2(c.x + name_w + 8.0, y),
            Align2::LEFT_CENTER,
            &chips,
            monof(11.0),
            if risky { VERM } else { T3 },
        );
    }
    p.text(
        pos2(c.x + c.w - date_w, y),
        Align2::RIGHT_CENTER,
        &right,
        monof(11.5),
        T2,
    );
    p.text(
        pos2(c.x + c.w, y),
        Align2::RIGHT_CENTER,
        &f.modified,
        monof(11.5),
        T3,
    );
    c.y += 20.0;
}

fn storage_tab(
    cx: &mut Cx,
    ui: &mut Ui,
    p: &Painter,
    a: Rect,
    r: &DeviceReport,
    cap: Option<&CaptureView>,
    dlg: &mut Option<super::FormatDialog>,
) -> f32 {
    let mut c = Col {
        x: a.min.x + 24.0,
        y: a.min.y + 20.0,
        w: (a.width() - 48.0).min(720.0),
    };
    if let Some(cap) = cap.filter(|v| !v.disks.is_empty()) {
        captured_storage(cx, ui, p, &mut c, cap, &r.instance, dlg);
        return c.y - a.min.y;
    }
    if r.disks.is_empty() {
        let msg = if cap.is_some_and(|v| v.live) {
            "Reading it through the capture driver…"
        } else if r.driverless {
            "No disk yet. The gate is holding this device: Windows has loaded no driver for it, \
             so no disk exists. Capture reads what is on it with read-only commands, without \
             Windows mounting anything. Allow storage, read-only, mounts it without write access."
        } else {
            "No disk."
        };
        wrap_text(cx, p, &mut c, msg, ui_f(13.0), T3, 18.0);
        return c.y - a.min.y;
    }
    for d in &r.disks {
        sec(cx, p, &mut c, "DISK", None);
        // SCSI inquiry strings are what the device says: quoted.
        let q = |x: &Option<String>| x.as_ref().map(|v| format!("\"{v}\"")).unwrap_or("-".into());
        kv(cx, ui, p, &mut c, "Vendor", &q(&d.vendor));
        kv(cx, ui, p, &mut c, "Product", &q(&d.product));
        kv(cx, ui, p, &mut c, "Revision", &q(&d.revision));
        kv(
            cx,
            ui,
            p,
            &mut c,
            "Serial",
            d.serial.as_deref().unwrap_or("-"),
        );
        kv(
            cx,
            ui,
            p,
            &mut c,
            "Bus",
            d.bus_type
                .map(crate::device::storage::bus_type_name)
                .unwrap_or("-"),
        );
        let removable = match (d.removable, d.hotplug.map(|h| h.2)) {
            (Some(r), Some(true)) => format!("{} · hotplug", if r { "yes" } else { "no" }),
            (Some(r), _) => (if r { "yes" } else { "no" }).to_string(),
            _ => "-".into(),
        };
        kv(cx, ui, p, &mut c, "Removable", &removable);
        kv(
            cx,
            ui,
            p,
            &mut c,
            "Disk",
            &d.disk_number
                .map(|n| format!("\\\\.\\PhysicalDrive{n}"))
                .unwrap_or("-".into()),
        );
        kv(
            cx,
            ui,
            p,
            &mut c,
            "Capacity",
            &d.size
                .map(|s| format!("{} ({s} bytes)", crate::win::human_bytes(s)))
                .unwrap_or("-".into()),
        );
        let layout = [d.partition_style.clone(), d.disk_id.clone()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
        kv(
            cx,
            ui,
            p,
            &mut c,
            "Layout",
            if layout.is_empty() { "-" } else { &layout },
        );
        for pt in &d.partitions {
            let mut v = format!(
                "{} · {} · offset {}",
                crate::win::human_bytes(pt.length),
                pt.kind,
                pt.offset
            );
            if !pt.name.is_empty() {
                v.push_str(&format!(" · {}", pt.name));
            }
            kv(cx, ui, p, &mut c, &format!("Partition {}", pt.number), &v);
        }
        for v in &d.volumes {
            kv(cx, ui, p, &mut c, "Volume", &v.guid_path);
            kv(cx, ui, p, &mut c, "  mounted at", &v.mount_points.join(" "));
            let mut fs = v
                .filesystem
                .clone()
                .unwrap_or("not read (would mount it)".into());
            if let Some(l) = &v.label {
                fs.push_str(&format!(" · \"{l}\""));
            }
            kv(cx, ui, p, &mut c, "  filesystem", &fs);
            kv(
                cx,
                ui,
                p,
                &mut c,
                "  volume serial",
                &v.serial
                    .map(|s| format!("{:04X}-{:04X}", s >> 16, s & 0xFFFF))
                    .unwrap_or("-".into()),
            );
            if let (Some(t), Some(f)) = (v.total, v.free) {
                kv(
                    cx,
                    ui,
                    p,
                    &mut c,
                    "  space",
                    &format!(
                        "{} free of {}",
                        crate::win::human_bytes(f),
                        crate::win::human_bytes(t)
                    ),
                );
            }
            if let Some(fl) = v.flags {
                kv(
                    cx,
                    ui,
                    p,
                    &mut c,
                    "  flags",
                    &crate::device::storage::volume_flag_names(fl).join(" · "),
                );
            }
        }
        for e in &d.errors {
            reason_row(cx, ui, p, &mut c, "info", T3, e, "");
        }
        c.y += 20.0;
    }
    c.y - a.min.y
}

fn properties(cx: &mut Cx, ui: &Ui, p: &Painter, a: Rect, r: &DeviceReport) -> f32 {
    let mut c = Col {
        x: a.min.x + 24.0,
        y: a.min.y + 20.0,
        w: a.width() - 48.0,
    };
    for n in r.nodes.iter().filter(|n| !n.props.is_empty()) {
        sec(
            cx,
            p,
            &mut c,
            "PROPERTIES",
            Some(&format!(
                "{} · {}",
                n.description.chars().take(40).collect::<String>(),
                n.props.len()
            )),
        );
        // Label column as wide as the longest name, up to 40 % of the row; longer names are
        // cut with "…" and shown whole in the tooltip.
        let longest = n
            .props
            .iter()
            .map(|pr| widgets::text_w(cx.ctx, &pr.name, uif(12.0)))
            .fold(0.0f32, f32::max);
        let label_w = (longest + 16.0).clamp(132.0, (c.w * 0.4).max(132.0));
        for pr in &n.props {
            let v = pr.value.replace('\n', " | ");
            let (resp, h) = widgets::kv(
                cx,
                ui,
                p,
                pos2(c.x, c.y),
                c.w,
                label_w,
                &pr.name,
                &v,
                if pr.known { T1 } else { T2 },
                ("prop", &n.instance, &pr.name),
            );
            if resp.clicked() {
                widgets::copy(cx.ctx, pr.value.clone());
            }
            c.y += h;
        }
        c.y += 20.0;
    }
    c.y - a.min.y
}

/// Everything the app knows about the device, as sections of name/value rows (the same rows
/// as Properties), including what the other tabs leave out.
fn dump_sections(r: &DeviceReport) -> Vec<(String, Vec<(String, String)>)> {
    let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let opt = |o: &Option<String>| o.clone().unwrap_or_else(|| "-".into());
    let mut dev = vec![
        ("Title".into(), r.title.clone()),
        ("Vendor".into(), r.vendor_label.clone()),
        ("VID:PID".into(), r.vid_pid()),
        ("Instance ID".into(), r.instance.clone()),
        (
            "Serial".into(),
            match &r.serial {
                Some(s) => format!("{s}{}", if r.serial_is_unique { " (unique)" } else { "" }),
                None => "none (Windows tracks it by port)".into(),
            },
        ),
        ("Claimed manufacturer".into(), opt(&r.claimed_manufacturer)),
        ("Claimed product".into(), opt(&r.claimed_product)),
        ("Location".into(), opt(&r.location)),
        ("Plugged in".into(), r.present.to_string()),
        ("Driver loaded".into(), (!r.driverless).to_string()),
        ("Inspected in".into(), format!("{} ms", r.inspect_ms)),
    ];
    if let Some(e) = &r.error {
        dev.push(("Parser error".into(), e.clone()));
    }
    out.push(("DEVICE".into(), dev));
    let mut v = vec![
        ("Level".into(), r.risk.level.label().to_string()),
        ("Score".into(), r.risk.score.to_string()),
        ("Summary".into(), r.risk.summary.clone()),
    ];
    for x in &r.risk.reasons {
        v.push((format!("+{}", x.weight), x.text.clone()));
    }
    v.push((
        "Attack-board list".into(),
        r.attack_match
            .map(|a| format!("matches {}", a.name))
            .unwrap_or_else(|| "no match".into()),
    ));
    out.push(("VERDICT".into(), v));
    if let Some(u) = &r.usb {
        let d = &u.device;
        let mut rows = vec![
            ("Speed".into(), u.speed.label()),
            ("bcdUSB".into(), ids::bcd(d.bcd_usb)),
            (
                "bDeviceClass".into(),
                format!("{:02X} {}", d.class, ids::class_name(d.class)),
            ),
            ("bDeviceSubClass".into(), format!("{:02X}", d.subclass)),
            ("bDeviceProtocol".into(), format!("{:02X}", d.protocol)),
            ("bMaxPacketSize0".into(), format!("{} B", d.max_packet0)),
            ("idVendor".into(), hex(d.vid)),
            ("idProduct".into(), hex(d.pid)),
            ("bcdDevice".into(), ids::bcd(d.bcd_device)),
            ("Port".into(), u.port.to_string()),
            ("Address".into(), u.address.to_string()),
            ("Hub".into(), u.hub_path.clone()),
        ];
        for (i, s) in &u.strings {
            rows.push((format!("String {i}"), format!("\"{s}\"")));
        }
        rows.push(("Device descriptor".into(), hexbytes(&u.device_raw, 64)));
        rows.push((
            "Configuration descriptor".into(),
            hexbytes(&u.config_raw, 4096),
        ));
        out.push(("USB DEVICE".into(), rows));
        if let Some(c) = &u.config {
            for i in &c.interfaces {
                let mut rows = vec![
                    (
                        "Class".into(),
                        format!(
                            "{:02X}/{:02X}/{:02X} {}",
                            i.class,
                            i.subclass,
                            i.protocol,
                            ids::interface_triple(i.class, i.subclass, i.protocol)
                                .unwrap_or(ids::class_name(i.class))
                        ),
                    ),
                    (
                        "iInterface".into(),
                        i.name
                            .clone()
                            .map(|n| format!("\"{n}\""))
                            .unwrap_or_else(|| "-".into()),
                    ),
                ];
                for e in &i.endpoints {
                    let kind = match e.attributes & 3 {
                        0 => "control",
                        1 => "isochronous",
                        2 => "bulk",
                        _ => "interrupt",
                    };
                    rows.push((
                        format!("Endpoint 0x{:02X}", e.address),
                        format!(
                            "{} {} · {} B · interval {}",
                            if e.dir_in() { "IN" } else { "OUT" },
                            kind,
                            e.max_packet,
                            e.interval
                        ),
                    ));
                }
                if let Some(rd) = &i.report_descriptor {
                    rows.push(("HID report descriptor".into(), hexbytes(rd, 4096)));
                }
                for (k, cs) in i.class_specific.iter().enumerate() {
                    rows.push((format!("Class-specific {k}"), hexbytes(cs, 256)));
                }
                out.push((format!("INTERFACE {} · ALT {}", i.number, i.alt), rows));
            }
            if !c.anomalies.is_empty() {
                out.push((
                    "DESCRIPTOR ANOMALIES".into(),
                    c.anomalies
                        .iter()
                        .enumerate()
                        .map(|(k, a)| (format!("#{}", k + 1), a.clone()))
                        .collect(),
                ));
            }
        }
    }
    for h in &r.hid {
        out.push((
            format!("HID · {}", h.usage_name()),
            vec![
                (
                    "Usage".into(),
                    format!("page {:04X} usage {:04X}", h.usage_page, h.usage),
                ),
                (
                    "Report lengths".into(),
                    format!(
                        "in {} · out {} · feature {}",
                        h.input_len, h.output_len, h.feature_len
                    ),
                ),
                (
                    "Buttons / values".into(),
                    format!(
                        "in {}/{} · out {}/{} · feature {}/{}",
                        h.input_buttons,
                        h.input_values,
                        h.output_buttons,
                        h.output_values,
                        h.feature_buttons,
                        h.feature_values
                    ),
                ),
                ("LED output".into(), h.has_led_output.to_string()),
                (
                    "Key usages".into(),
                    h.key_usage_range
                        .map(|(a, b)| format!("{a:02X}..{b:02X}"))
                        .unwrap_or_else(|| "-".into()),
                ),
                (
                    "HID strings".into(),
                    format!(
                        "{} / {} / {}",
                        opt(&h.manufacturer),
                        opt(&h.product),
                        opt(&h.serial)
                    ),
                ),
                ("Path".into(), h.path.clone()),
            ],
        ));
    }
    for d in &r.disks {
        let mut rows = vec![
            (
                "Identity".into(),
                [d.vendor.clone(), d.product.clone(), d.revision.clone()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" · "),
            ),
            ("Serial".into(), opt(&d.serial)),
            (
                "Size".into(),
                d.size
                    .map(crate::win::human_bytes)
                    .unwrap_or_else(|| "-".into()),
            ),
            (
                "Removable".into(),
                d.removable
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "-".into()),
            ),
            (
                "Disk number".into(),
                d.disk_number
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into()),
            ),
            ("Path".into(), d.path.clone()),
        ];
        for vol in &d.volumes {
            rows.push((
                format!(
                    "Volume {}",
                    vol.mount_points.first().cloned().unwrap_or_default()
                ),
                format!(
                    "{} · \"{}\" · serial {} · {} free of {}",
                    opt(&vol.filesystem),
                    opt(&vol.label),
                    vol.serial
                        .map(|s| format!("{s:08X}"))
                        .unwrap_or_else(|| "-".into()),
                    vol.free
                        .map(crate::win::human_bytes)
                        .unwrap_or_else(|| "-".into()),
                    vol.total
                        .map(crate::win::human_bytes)
                        .unwrap_or_else(|| "-".into())
                ),
            ));
        }
        out.push(("DISK".into(), rows));
    }
    for n in &r.nets {
        out.push((
            "NETWORK".into(),
            vec![
                ("Name".into(), n.friendly.clone()),
                ("Description".into(), n.description.clone()),
                ("MAC".into(), n.mac.clone()),
                ("IPv4".into(), format!("{:?}", n.ipv4)),
                ("Gateways".into(), format!("{:?}", n.gateways)),
            ],
        ));
    }
    if !r.ports.is_empty() {
        out.push((
            "SERIAL PORTS".into(),
            r.ports
                .iter()
                .map(|(i, p)| (p.clone(), i.clone()))
                .collect(),
        ));
    }
    for n in r.nodes.iter() {
        let mut rows: Vec<(String, String)> = n
            .props
            .iter()
            .map(|p| (p.name.clone(), p.value.replace('\n', " | ")))
            .collect();
        for (c, path) in &n.interface_paths {
            rows.push((format!("Interface {}", c.label()), path.clone()));
        }
        out.push((
            format!(
                "WINDOWS · {}",
                n.description.chars().take(48).collect::<String>()
            ),
            rows,
        ));
    }
    out
}

/// The Dump tab: every section, filtered by the Ctrl+F box (name or value, any case).
fn dump(
    cx: &mut Cx,
    ui: &mut Ui,
    p: &Painter,
    a: Rect,
    r: &DeviceReport,
    query: &mut String,
    focus: &mut bool,
) -> f32 {
    let mut c = Col {
        x: a.min.x + 24.0,
        y: a.min.y + 16.0,
        w: a.width() - 48.0,
    };
    let boxr = Rect::from_min_size(pos2(c.x, c.y), vec2((c.w * 0.5).min(420.0), 28.0));
    let resp = ui.put(
        boxr,
        egui::TextEdit::singleline(query)
            .hint_text("Find in this device (Ctrl+F)")
            .font(uif(13.0)),
    );
    if *focus {
        resp.request_focus();
        *focus = false;
    }
    if resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
        query.clear();
    }
    let q = query.trim().to_lowercase();
    let sections = dump_sections(r);
    let hit = |s: &str| q.is_empty() || s.to_lowercase().contains(&q);
    let matches: usize = if q.is_empty() {
        0
    } else {
        sections
            .iter()
            .map(|(_, rows)| rows.iter().filter(|(k, v)| hit(k) || hit(v)).count())
            .sum()
    };
    // Copy all: every section, as name: value lines.
    let cw = widgets::button_w(cx.ctx, "Copy all", false, true);
    let cr = Rect::from_min_size(pos2(boxr.max.x + 10.0, boxr.min.y), vec2(cw, 28.0));
    if widgets::button(cx, ui, p, cr, "Copy all", None, Btn::Ghost, "dump-copy-all").clicked() {
        let mut t = String::new();
        for (title, rows) in &sections {
            t.push_str(title);
            t.push('\n');
            for (k, v) in rows {
                t.push_str(&format!("  {k}: {v}\n"));
            }
            t.push('\n');
        }
        widgets::copy(cx.ctx, t);
    }
    if !q.is_empty() {
        p.text(
            pos2(cr.max.x + 12.0, boxr.center().y),
            Align2::LEFT_CENTER,
            format!("{matches} match{}", if matches == 1 { "" } else { "es" }),
            monof(11.0),
            if matches == 0 { VERM } else { T3 },
        );
    }
    c.y += 44.0;
    for (title, rows) in &sections {
        let title_hit = !q.is_empty() && hit(title);
        let shown: Vec<&(String, String)> = rows
            .iter()
            .filter(|(k, v)| title_hit || hit(k) || hit(v))
            .collect();
        if shown.is_empty() {
            continue;
        }
        sec(cx, p, &mut c, title, None);
        let longest = shown
            .iter()
            .map(|(k, _)| widgets::text_w(cx.ctx, k, uif(12.0)))
            .fold(0.0f32, f32::max);
        let label_w = (longest + 16.0).clamp(132.0, (c.w * 0.4).max(132.0));
        for (n, (k, v)) in shown.into_iter().enumerate() {
            // A finding (a +weight row of the verdict) is red, and opens to say what it means.
            let finding = title == "VERDICT" && k.starts_with('+') && k != "+0";
            let more = if finding {
                crate::device::risk::more_about(v)
            } else {
                None
            };
            let open_id = ui.id().with(("dump-open", title, n));
            let open = more.is_some()
                && ui
                    .ctx()
                    .data(|d| d.get_temp::<bool>(open_id))
                    .unwrap_or(false);
            let (resp, h) = widgets::kv(
                cx,
                ui,
                p,
                pos2(c.x, c.y),
                c.w,
                label_w,
                k,
                v,
                if finding { VERM } else { T1 },
                ("dump", title, n),
            );
            if more.is_some() {
                let ar = Rect::from_min_size(pos2(c.x - 20.0, c.y), vec2(18.0, h));
                let ares = ui
                    .interact(ar, ui.id().with(("dump-arrow", title, n)), Sense::click())
                    .on_hover_text(if open { "Fold" } else { "What this means" });
                p.text(
                    pos2(ar.center().x, c.y + 12.0),
                    Align2::CENTER_CENTER,
                    if open { "▾" } else { "▸" },
                    monof(12.0),
                    if ares.hovered() { T1 } else { VERM },
                );
                if ares.clicked() {
                    ui.ctx().data_mut(|d| d.insert_temp(open_id, !open));
                }
            }
            if !q.is_empty() && (hit(k) || hit(v)) {
                p.rect_filled(
                    Rect::from_min_size(pos2(c.x - 10.0, c.y), vec2(3.0, h)),
                    0.0,
                    AMBER,
                );
            }
            if resp.clicked() {
                widgets::copy(cx.ctx, v.clone());
            }
            c.y += h;
            if let (true, Some(m)) = (open, more) {
                let mut j = job(m, uif(12.5), T2, 0.0, Some(18.0));
                j.wrap.max_width = c.w - label_w - 18.0;
                let g = cx.ctx.fonts(|f| f.layout_job(j));
                let gh = g.size().y;
                p.galley(pos2(c.x + label_w, c.y + 4.0), g, T2);
                c.y += gh + 12.0;
            }
        }
        c.y += 20.0;
    }
    if !q.is_empty() && matches == 0 {
        p.text(
            pos2(c.x, c.y),
            Align2::LEFT_TOP,
            "Nothing about this device matches.",
            uif(13.0),
            T3,
        );
        c.y += 24.0;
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
    let _ = writeln!(
        s,
        "notsobadUSB device report · {}",
        crate::win::local_timestamp()
    );
    let _ = writeln!(s, "{} · {} · {}", r.title, r.vendor_label, r.vid_pid());
    let _ = writeln!(s, "instance   {}", r.instance);
    let _ = writeln!(
        s,
        "serial     {:?} (unique id: {})",
        r.serial, r.serial_is_unique
    );
    let _ = writeln!(
        s,
        "verdict    {} (score {}) · {}",
        r.risk.level.label(),
        r.risk.score,
        r.risk.summary
    );
    for x in &r.risk.reasons {
        let _ = writeln!(s, "  +{:>3} {}", x.weight, x.text);
    }
    if let Some(u) = &r.usb {
        let d = &u.device;
        let _ = writeln!(
            s,
            "usb        {} · bcdUSB {} · class {:02X}/{:02X}/{:02X} · bcdDevice {} · port {} addr {}",
            u.speed.label(),
            bcd(d.bcd_usb),
            d.class,
            d.subclass,
            d.protocol,
            bcd(d.bcd_device),
            u.port,
            u.address
        );
        let _ = writeln!(s, "strings    {:?}", u.strings);
        let _ = writeln!(s, "device     {}", hexbytes(&u.device_raw, 64));
        let _ = writeln!(s, "config     {}", hexbytes(&u.config_raw, 4096));
        if let Some(c) = &u.config {
            for i in &c.interfaces {
                let _ = writeln!(
                    s,
                    "  if{} alt{} {:02X}/{:02X}/{:02X} {:?} eps {}",
                    i.number,
                    i.alt,
                    i.class,
                    i.subclass,
                    i.protocol,
                    i.name,
                    i.endpoints.len()
                );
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
        let _ = writeln!(
            s,
            "hid        {} in{} out{} feat{} leds={} keys={:?}",
            h.usage_name(),
            h.input_len,
            h.output_len,
            h.feature_len,
            h.has_led_output,
            h.key_usage_range
        );
    }
    for d in &r.disks {
        let _ = writeln!(
            s,
            "disk       {:?} {:?} {:?} serial {:?} size {:?} {:?}",
            d.vendor, d.product, d.revision, d.serial, d.size, d.partition_style
        );
        for v in &d.volumes {
            let _ = writeln!(
                s,
                "  volume   {:?} {:?} {:?} serial {:?}",
                v.mount_points, v.filesystem, v.label, v.serial
            );
        }
    }
    for n in &r.nets {
        let _ = writeln!(
            s,
            "net        {} {} mac {} ipv4 {:?} gw {:?}",
            n.friendly, n.description, n.mac, n.ipv4, n.gateways
        );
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
