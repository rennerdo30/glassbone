//! Window chrome: background, glass sidebar navigation, page header, toasts
//! and the modal file picker.

use crate::app::{App, Page, PickKind};
use crate::font::Font;
use crate::gfx::{Color, R};
use crate::icons::Icon;
use crate::strings as tr;
use crate::ui::{Btn, Tone, Ui, id, idn, theme};
use crate::{view_apps, view_dash, view_drivers, view_logs};

pub const SIDEBAR_W: f32 = 244.0;
const CONTENT_PAD_X: f32 = 36.0;
const HEADER_TOP: f32 = 30.0;
const CONTENT_TOP: f32 = 112.0;
const NAV_TOP: f32 = 96.0;
const NAV_H: f32 = 40.0;
const NAV_GAP: f32 = 4.0;
const PICKER_W: f32 = 640.0;
const PICKER_H: f32 = 500.0;
const PICKER_ROW_H: f32 = 36.0;

pub fn page_title(p: Page) -> (&'static str, &'static str, Icon) {
    match p {
        Page::Dashboard => (tr::NAV_DASHBOARD, tr::SUB_DASHBOARD, Icon::Dashboard),
        Page::Apps => (tr::NAV_APPS, tr::SUB_APPS, Icon::Apps),
        Page::Drivers => (tr::NAV_DRIVERS, tr::SUB_DRIVERS, Icon::Chip),
        Page::Logs => (tr::NAV_LOGS, tr::SUB_LOGS, Icon::Terminal),
    }
}

pub fn frame(app: &mut App, ui: &mut Ui, w: f32, h: f32) {
    let sw = ui.p(SIDEBAR_W);
    if !ui.dry {
        ui.c.clear(Color::hexa(0, 0));
        let content = R::new(sw, 0.0, w - sw, h);
        ui.c.fill_rect(content, theme::BG_TOP);
        ui.c.rrect_vgrad(content, 0.0, theme::BG_TOP, theme::BG_BOTTOM);
        // Soft accent glow for depth.
        ui.c.push_clip(content);
        let gr = ui.p(170.0);
        ui.c.shadow(
            R::new(w - ui.p(260.0), -ui.p(200.0), gr * 2.0, gr * 2.0),
            gr,
            ui.p(220.0),
            theme::ACCENT_2.alpha(0.10),
        );
        ui.c.shadow(
            R::new(sw + ui.p(120.0), h - ui.p(140.0), gr * 2.0, gr * 2.0),
            gr,
            ui.p(240.0),
            theme::ACCENT.alpha(0.06),
        );
        ui.c.pop_clip();
    }
    let modal = app.picker.is_some();
    // While the picker is open, the page underneath must not react to input.
    let saved_in = ui.inp.mouse_in;
    if modal {
        ui.inp.mouse_in = false;
    }
    sidebar(app, ui, sw, h);
    header(app, ui, sw, w);
    let area = R::new(
        sw + ui.p(CONTENT_PAD_X),
        ui.p(CONTENT_TOP),
        w - sw - ui.p(CONTENT_PAD_X) * 2.0,
        h - ui.p(CONTENT_TOP),
    );
    match app.page {
        Page::Dashboard => view_dash::page(app, ui, area),
        Page::Apps => view_apps::page(app, ui, area),
        Page::Drivers => view_drivers::page(app, ui, area),
        Page::Logs => view_logs::page(app, ui, area),
    }
    ui.inp.mouse_in = saved_in;
    if modal {
        picker(app, ui, w, h);
    }
    toasts(app, ui, w, h);
}

fn sidebar(app: &mut App, ui: &mut Ui, sw: f32, h: f32) {
    if !ui.dry {
        let bg = if ui.glass {
            theme::SIDEBAR_GLASS
        } else {
            theme::SIDEBAR_SOLID
        };
        ui.c.fill_rect(R::new(0.0, 0.0, sw, h), bg);
        ui.c.fill_rect(R::new(sw - 1.0, 0.0, 1.0, h), theme::SIDEBAR_EDGE);
    }
    // Brand
    let logo = R::new(ui.p(20.0), ui.p(24.0), ui.p(40.0), ui.p(40.0));
    if !ui.dry {
        ui.c.shadow(
            R::new(logo.x, logo.y + ui.p(4.0), logo.w, logo.h),
            ui.p(12.0),
            ui.p(14.0),
            theme::ACCENT.alpha(0.35),
        );
        let (x0, lw) = (logo.x, logo.w);
        let rad = ui.p(12.0);
        ui.c.sdf(
            logo,
            &|x, y| crate::gfx::sd_rrect(x, y, &logo, rad),
            &|x, y| {
                let t = ((x - x0) + (y - logo.y)) / (2.0 * lw);
                theme::ACCENT.lerp(theme::ACCENT_2, t)
            },
        );
    }
    ui.icon(
        Icon::Bone,
        logo.cx(),
        logo.cy(),
        ui.p(26.0),
        Color::hex(0xffffff),
    );
    let tx = logo.right() + ui.p(12.0);
    ui.label(
        Font::Bold,
        16.5,
        R::new(tx, logo.y + ui.p(1.0), ui.p(160.0), ui.p(20.0)),
        tr::BRAND,
        theme::TEXT,
    );
    ui.label(
        Font::Regular,
        12.0,
        R::new(tx, logo.y + ui.p(21.0), ui.p(160.0), ui.p(18.0)),
        tr::BRAND_SUB,
        theme::TEXT_DIM,
    );

    // Navigation
    let mut y = ui.p(NAV_TOP);
    let running = app.procs.windows_programs;
    let drivers = app.snap.drivers.len();
    for (i, page) in Page::ALL.iter().enumerate() {
        let (label, _, icon) = page_title(*page);
        let r = R::new(ui.p(12.0), y, sw - ui.p(24.0), ui.p(NAV_H));
        let (hot, held, clicked) = ui.interact(idn("nav", i as u64), r);
        if clicked {
            app.page = *page;
        }
        let active = app.page == *page;
        if active {
            ui.fill(r, ui.p(10.0), theme::ACCENT.alpha(0.16));
            let bar = R::new(r.x, r.y + ui.p(10.0), ui.p(3.0), r.h - ui.p(20.0));
            ui.fill(bar, ui.p(1.5), theme::ACCENT);
        } else if held {
            ui.fill(r, ui.p(10.0), theme::PRESS);
        } else if hot {
            ui.fill(r, ui.p(10.0), theme::HOVER);
        }
        let fg = if active { theme::TEXT } else { theme::TEXT_DIM };
        let ic = if active {
            theme::ACCENT
        } else {
            theme::TEXT_DIM
        };
        ui.icon(icon, r.x + ui.p(24.0), r.cy(), ui.p(18.0), ic);
        ui.label(
            if active { Font::Semibold } else { Font::Medium },
            13.5,
            R::new(r.x + ui.p(44.0), r.y, r.w, r.h),
            label,
            fg,
        );
        let badge = match page {
            Page::Apps if running > 0 => Some((running.to_string(), theme::SUCCESS)),
            Page::Drivers if drivers > 0 => Some((drivers.to_string(), theme::ACCENT)),
            _ => None,
        };
        if let Some((text, col)) = badge {
            let bw = ui.measure(Font::Semibold, 11.0, &text) + ui.p(14.0);
            let br = R::new(
                r.right() - bw - ui.p(10.0),
                r.cy() - ui.p(10.0),
                bw.max(ui.p(20.0)),
                ui.p(20.0),
            );
            ui.fill(br, ui.p(10.0), col.alpha(0.18));
            ui.label_center(
                Font::Semibold,
                11.0,
                br,
                &text,
                col.lerp(Color::hex(0xffffff), 0.3),
            );
        }
        y += ui.p(NAV_H + NAV_GAP);
    }

    // System status block at the bottom.
    let block_h = ui.p(150.0);
    let by = h - block_h - ui.p(20.0);
    if by > y + ui.p(16.0) {
        let x = ui.p(24.0);
        ui.label(
            Font::Semibold,
            11.0,
            R::new(x, by, ui.p(180.0), ui.p(16.0)),
            tr::SIDEBAR_SYSTEM,
            theme::TEXT_FAINT,
        );
        let m = &app.snap.module;
        let b = &app.snap.binfmt;
        let rows: [(&str, String, Tone); 3] = [
            (
                tr::SIDEBAR_MODULE,
                if m.loaded {
                    m.version
                        .clone()
                        .map(|v| format!("v{v}"))
                        .unwrap_or_else(|| tr::LOADED.into())
                } else {
                    tr::NOT_LOADED.into()
                },
                if !app.snap_loaded {
                    Tone::Neutral
                } else if m.loaded {
                    Tone::Good
                } else {
                    Tone::Bad
                },
            ),
            (
                tr::SIDEBAR_BINFMT,
                match &b.glassbone {
                    Some(e) if e.enabled => tr::REGISTERED.into(),
                    Some(_) => tr::DISABLED.into(),
                    None => tr::NOT_REGISTERED.into(),
                },
                if !app.snap_loaded {
                    Tone::Neutral
                } else if b.glassbone.as_ref().is_some_and(|e| e.enabled) {
                    Tone::Good
                } else {
                    Tone::Warn
                },
            ),
            (
                tr::SIDEBAR_PROCS,
                if running > 0 {
                    tr::fill(tr::RUNNING_N, &[&running.to_string()])
                } else {
                    tr::NONE_RUNNING.into()
                },
                if running > 0 {
                    Tone::Good
                } else {
                    Tone::Neutral
                },
            ),
        ];
        let mut ry = by + ui.p(24.0);
        for (label, value, tone) in rows {
            if !ui.dry {
                ui.c.circle(x + ui.p(4.0), ry + ui.p(9.0), ui.p(3.5), tone.color());
            }
            ui.label(
                Font::Medium,
                12.5,
                R::new(x + ui.p(16.0), ry, ui.p(120.0), ui.p(18.0)),
                label,
                theme::TEXT,
            );
            ui.label_right(
                Font::Regular,
                12.0,
                R::new(x, ry, sw - ui.p(48.0), ui.p(18.0)),
                &value,
                theme::TEXT_DIM,
            );
            ry += ui.p(28.0);
        }
        let ver = tr::fill(tr::FOOTER, &[env!("CARGO_PKG_VERSION")]);
        ui.label_fit(
            Font::Regular,
            11.0,
            R::new(x, h - ui.p(36.0), sw - ui.p(40.0), ui.p(16.0)),
            &ver,
            theme::TEXT_FAINT,
            false,
        );
    }
}

fn header(app: &mut App, ui: &mut Ui, sw: f32, w: f32) {
    let (title, sub, _) = page_title(app.page);
    let x = sw + ui.p(CONTENT_PAD_X);
    let y = ui.p(HEADER_TOP);
    let bw = ui.button_width(tr::REFRESH, true);
    let br = R::new(w - ui.p(CONTENT_PAD_X) - bw, y + ui.p(6.0), bw, ui.p(36.0));
    if ui.button(
        id("refresh"),
        br,
        tr::REFRESH,
        Some(Icon::Refresh),
        Btn::Secondary,
    ) {
        app.refresh(true);
        app.rediscover_apps();
        if app.page == Page::Logs && app.kernel_log.is_some() {
            app.read_kernel_log(false);
        }
    }
    let tw = br.x - x - ui.p(16.0);
    ui.label(
        Font::Semibold,
        24.0,
        R::new(x, y, tw, ui.p(30.0)),
        title,
        theme::TEXT,
    );
    ui.label_fit(
        Font::Regular,
        13.0,
        R::new(x, y + ui.p(34.0), tw, ui.p(20.0)),
        sub,
        theme::TEXT_DIM,
        false,
    );
}

fn toasts(app: &mut App, ui: &mut Ui, w: f32, h: f32) {
    if ui.dry {
        return;
    }
    let mut y = h - ui.p(24.0);
    let tw_max = ui.p(420.0);
    let list: Vec<(String, Tone)> = app
        .toasts
        .iter()
        .rev()
        .map(|t| (t.text.clone(), t.tone))
        .collect();
    for (text, tone) in list {
        let th = ui.p(46.0);
        let fit =
            ui.c.ellipsize(Font::Medium, ui.px(13.0), &text, tw_max - ui.p(56.0), false);
        let tw = (ui.measure(Font::Medium, 13.0, &fit) + ui.p(60.0)).min(tw_max);
        let r = R::new(w - ui.p(28.0) - tw, y - th, tw, th);
        ui.c.shadow(
            R::new(r.x, r.y + ui.p(6.0), r.w, r.h),
            ui.p(12.0),
            ui.p(20.0),
            Color::hexa(0, 140),
        );
        ui.c.rrect(r, ui.p(12.0), Color::hex(0x1b2333));
        ui.c.rrect_border(r, ui.p(12.0), 1.0, tone.color().alpha(0.45));
        let ic = match tone {
            Tone::Good => Icon::Check,
            Tone::Bad => Icon::Cross,
            _ => Icon::Pulse,
        };
        let ir = R::new(
            r.x + ui.p(12.0),
            r.cy() - ui.p(12.0),
            ui.p(24.0),
            ui.p(24.0),
        );
        ui.c.rrect(ir, ui.p(12.0), tone.color().alpha(0.18));
        ui.icon(ic, ir.cx(), ir.cy(), ui.p(14.0), tone.color());
        ui.label(
            Font::Medium,
            13.0,
            R::new(ir.right() + ui.p(10.0), r.y, r.w, r.h),
            &fit,
            theme::TEXT,
        );
        y -= th + ui.p(10.0);
    }
}

fn picker(app: &mut App, ui: &mut Ui, w: f32, h: f32) {
    let Some(p) = app.picker.as_ref() else { return };
    let title = match p.kind {
        PickKind::Exe => tr::PICKER_TITLE_EXE,
        PickKind::Sys => tr::PICKER_TITLE_SYS,
    };
    let dir = p.dir.clone();
    let entries = p.entries.clone();
    let error = p.error.clone();
    if !ui.dry {
        ui.c.fill_rect(R::new(0.0, 0.0, w, h), Color::hexa(0x05070c, 150));
    }
    let pw = ui.p(PICKER_W).min(w - ui.p(40.0));
    let ph = ui.p(PICKER_H).min(h - ui.p(40.0));
    let r = R::new((w - pw) * 0.5, (h - ph) * 0.5, pw, ph);
    // Swallow clicks on the dialog body.
    ui.interact(id("picker-body"), r);
    if !ui.dry {
        ui.c.shadow(
            R::new(r.x, r.y + ui.p(12.0), r.w, r.h),
            ui.p(16.0),
            ui.p(36.0),
            Color::hexa(0, 170),
        );
        ui.c.rrect(r, ui.p(16.0), Color::hex(0x161d2b));
        ui.c.rrect_border(r, ui.p(16.0), 1.0, theme::CARD_BORDER);
    }
    let pad = ui.p(20.0);
    ui.label(
        Font::Semibold,
        16.0,
        R::new(r.x + pad, r.y + ui.p(18.0), r.w, ui.p(24.0)),
        title,
        theme::TEXT,
    );
    let close = R::new(
        r.right() - pad - ui.p(32.0),
        r.y + ui.p(14.0),
        ui.p(32.0),
        ui.p(32.0),
    );
    if ui.button(id("picker-close"), close, "", Some(Icon::Cross), Btn::Ghost) {
        app.picker = None;
        return;
    }
    // Path row with "Up".
    let row_y = r.y + ui.p(56.0);
    let upw = ui.button_width(tr::PICKER_UP, true);
    let up = R::new(r.x + pad, row_y, upw, ui.p(34.0));
    let mut nav_to = None;
    if ui.button(
        id("picker-up"),
        up,
        tr::PICKER_UP,
        Some(Icon::ArrowUp),
        Btn::Secondary,
    ) && let Some(parent) = dir.parent()
    {
        nav_to = Some(parent.to_path_buf());
    }
    let pr = R::new(
        up.right() + ui.p(10.0),
        row_y,
        r.right() - pad - up.right() - ui.p(10.0),
        ui.p(34.0),
    );
    ui.fill(pr, ui.p(9.0), theme::FIELD);
    ui.label_fit(
        Font::Mono,
        12.5,
        pr.inset(ui.p(10.0)),
        &dir.to_string_lossy(),
        theme::TEXT_DIM,
        true,
    );

    let list = R::new(
        r.x + ui.p(8.0),
        row_y + ui.p(46.0),
        r.w - ui.p(16.0),
        r.bottom() - row_y - ui.p(46.0) - ui.p(66.0),
    );
    let sid = id("picker-list");
    let off = ui.scroll_begin(sid, list);
    let rh = ui.p(PICKER_ROW_H);
    let mut chosen = None;
    if let Some(e) = &error {
        ui.label_fit(
            Font::Regular,
            13.0,
            R::new(list.x + pad, list.y + ui.p(10.0), list.w - 2.0 * pad, rh),
            e,
            theme::DANGER,
            false,
        );
    } else if entries.is_empty() {
        ui.label(
            Font::Regular,
            13.0,
            R::new(list.x + pad, list.y + ui.p(10.0), list.w, rh),
            tr::PICKER_EMPTY,
            theme::TEXT_DIM,
        );
    }
    let first = (off / rh).floor().max(0.0) as usize;
    let visible = (list.h / rh).ceil() as usize + 1;
    for (i, (name, is_dir)) in entries.iter().enumerate().skip(first).take(visible) {
        let row = R::new(
            list.x,
            list.y + i as f32 * rh - off,
            list.w - ui.p(12.0),
            rh,
        );
        let (hot, _, clicked) = ui.interact(idn("pick", i as u64), row);
        if hot {
            ui.fill(row, ui.p(8.0), theme::HOVER);
        }
        let (ic, col) = if *is_dir {
            (Icon::Folder, theme::ACCENT)
        } else {
            (Icon::File, theme::TEXT_DIM)
        };
        ui.icon(ic, row.x + ui.p(22.0), row.cy(), ui.p(17.0), col);
        ui.label_fit(
            Font::Regular,
            13.0,
            R::new(row.x + ui.p(42.0), row.y, row.w - ui.p(54.0), row.h),
            name,
            theme::TEXT,
            true,
        );
        if clicked {
            chosen = Some((name.clone(), *is_dir));
        }
    }
    ui.scroll_end(sid, list, entries.len() as f32 * rh);

    let cw = ui.button_width(tr::CANCEL, false);
    let cancel = R::new(
        r.right() - pad - cw,
        r.bottom() - ui.p(54.0),
        cw,
        ui.p(36.0),
    );
    if ui.button(
        id("picker-cancel"),
        cancel,
        tr::CANCEL,
        None,
        Btn::Secondary,
    ) {
        app.picker = None;
        return;
    }
    if let Some(d) = nav_to {
        app.picker_cd(d);
        ui.st.scroll.insert(sid, 0.0);
    }
    if let Some((name, is_dir)) = chosen {
        app.picker_choose(&name, is_dir);
        ui.st.scroll.insert(sid, 0.0);
    }
}
