//! Applications: run card, live process table and the app library grid.

use crate::app::{App, LogSource, Page, PickKind};
use crate::apps::{Gfx, OPENGL_SWITCH, Source};
use crate::font::Font;
use crate::gfx::{Color, R};
use crate::icons::Icon;
use crate::pe_icon::Arch;
use crate::strings as tr;
use crate::ui::{Btn, Tone, Ui, id, idn, theme};

const GAP: f32 = 18.0;
const ROW_H: f32 = 40.0;
const ROW_GAP: f32 = 12.0;
const SEG_W: f32 = 300.0;
const PROC_ROW_H: f32 = 46.0;
const TILE_MIN_W: f32 = 330.0;
const TILE_H: f32 = 100.0;
const ICON_BOX: f32 = 52.0;

pub fn page(app: &mut App, ui: &mut Ui, area: R) {
    let sid = id("scroll-apps");
    let view = R::new(area.x - ui.p(12.0), area.y, area.w + ui.p(24.0), area.h);
    let off = ui.scroll_begin(sid, view);
    let mut y = area.y + ui.p(4.0) - off;
    y = run_card(app, ui, area, y);
    if !app.procs.list.is_empty() {
        y += ui.p(GAP);
        y = procs_card(app, ui, area, y);
    }
    y += ui.p(GAP);
    y = library(app, ui, area, y);
    ui.scroll_end(sid, view, y - (area.y - off) + ui.p(28.0));
}

fn run_card(app: &mut App, ui: &mut Ui, area: R, y: f32) -> f32 {
    let rh = ui.p(ROW_H);
    let gap = ui.p(ROW_GAP);
    let h = ui.p(92.0) + rh * 3.0 + gap * 2.0 + ui.p(24.0);
    let r = R::new(area.x, y, area.w, h);
    ui.card(r);
    let body = ui.card_header(r, Some(Icon::Play), tr::CARD_RUN, Some(tr::CARD_RUN_SUB));
    let mut ry = body.y;

    // Row 1: executable + browse.
    let bw = ui.button_width(tr::BROWSE, true);
    let exe_r = R::new(body.x, ry, body.w - bw - ui.p(10.0), rh);
    let eid = id("field-exe");
    if app.focus_exe {
        ui.st.focus = Some(eid);
        app.focus_exe = false;
    }
    let resp = ui.text_field(eid, exe_r, &mut app.exe_field, tr::FIELD_EXE, true);
    if resp.submitted {
        app.launch_from_fields();
    }
    if ui.button(
        id("browse-exe"),
        R::new(exe_r.right() + ui.p(10.0), ry, bw, rh),
        tr::BROWSE,
        Some(Icon::Folder),
        Btn::Secondary,
    ) {
        app.open_picker(PickKind::Exe);
    }
    ry += rh + gap;

    // Row 2: arguments + graphics mode.
    let seg_w = ui.p(SEG_W).min(body.w * 0.45);
    let args_r = R::new(body.x, ry, body.w - seg_w - ui.p(10.0), rh);
    if ui
        .text_field(
            id("field-args"),
            args_r,
            &mut app.args_field,
            tr::FIELD_ARGS,
            true,
        )
        .submitted
    {
        app.launch_from_fields();
    }
    let seg_r = R::new(args_r.right() + ui.p(10.0), ry, seg_w, rh);
    ui.segmented(
        id("seg-gfx"),
        seg_r,
        &[tr::GFX_AUTO, tr::GFX_GL, tr::GFX_D3D],
        &mut app.gfx_sel,
    );
    ry += rh + ui.p(4.0);
    let hint = match Gfx::from_index(app.gfx_sel) {
        Gfx::Auto => tr::GFX_HINT_AUTO.to_string(),
        Gfx::OpenGl => tr::fill(tr::GFX_HINT_GL, &[OPENGL_SWITCH]),
        Gfx::Direct3d => tr::fill(tr::GFX_HINT_D3D, &[OPENGL_SWITCH]),
    };
    ui.label_fit(
        Font::Regular,
        12.0,
        R::new(seg_r.x, ry, seg_r.w, ui.p(18.0)),
        &hint,
        theme::TEXT_FAINT,
        false,
    );
    ry += ui.p(18.0) + gap - ui.p(4.0);

    // Row 3: options + actions.
    let lw = ui.button_width(tr::LAUNCH, true) + ui.p(12.0);
    let sw = ui.button_width(tr::SAVE_TO_LIBRARY, true);
    let launch_r = R::new(body.right() - lw, ry, lw, rh);
    let save_r = R::new(launch_r.x - ui.p(10.0) - sw, ry, sw, rh);
    let tw1 = ui.measure(Font::Regular, 13.0, tr::OPT_TRACE) + ui.p(50.0);
    ui.toggle(
        id("opt-trace"),
        R::new(body.x, ry, tw1, rh),
        &mut app.trace,
        tr::OPT_TRACE,
    );
    let tw2 = ui.measure(Font::Regular, 13.0, tr::OPT_TERMINAL) + ui.p(50.0);
    if body.x + tw1 + ui.p(24.0) + tw2 < save_r.x {
        ui.toggle(
            id("opt-term"),
            R::new(body.x + tw1 + ui.p(24.0), ry, tw2, rh),
            &mut app.in_terminal,
            tr::OPT_TERMINAL,
        );
    }
    let has_exe = !app.exe_field.text.trim().is_empty();
    if ui.button_ex(
        id("save-app"),
        save_r,
        tr::SAVE_TO_LIBRARY,
        Some(Icon::Plus),
        Btn::Secondary,
        has_exe,
    ) {
        app.save_custom_from_fields();
    }
    if ui.button_ex(
        id("launch"),
        launch_r,
        tr::LAUNCH,
        Some(Icon::Play),
        Btn::Primary,
        has_exe,
    ) {
        app.launch_from_fields();
    }
    y + h
}

fn uptime(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h {:02}m", secs / 3600, (secs / 60) % 60)
    } else if secs >= 60 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

fn procs_card(app: &mut App, ui: &mut Ui, area: R, y: f32) -> f32 {
    let n = app.procs.list.len();
    let rowh = ui.p(PROC_ROW_H);
    let has_exited = app.procs.list.iter().any(|p| !p.running());
    let h = ui.p(70.0) + ui.p(30.0) + rowh * n as f32 + ui.p(18.0);
    let r = R::new(area.x, y, area.w, h);
    ui.card(r);
    let body = ui.card_header(
        r,
        Some(Icon::Pulse),
        tr::CARD_RUNNING,
        Some(tr::CARD_RUNNING_SUB),
    );
    if has_exited {
        let dw = ui.button_width(tr::DISMISS, false);
        if ui.button(
            id("dismiss"),
            R::new(
                r.right() - ui.p(20.0) - dw,
                r.y + ui.p(16.0),
                dw,
                ui.p(32.0),
            ),
            tr::DISMISS,
            None,
            Btn::Ghost,
        ) {
            app.procs.dismiss_exited();
            return y + h;
        }
    }
    // Column layout.
    let actions_w = ui.p(190.0);
    let pid_w = ui.p(80.0);
    let state_w = ui.p(120.0);
    let up_w = ui.p(90.0);
    let name_w = (body.w - actions_w - pid_w - state_w - up_w).max(ui.p(120.0));
    let cols = [
        (tr::COL_NAME, body.x, name_w),
        (tr::COL_PID, body.x + name_w, pid_w),
        (tr::COL_STATE, body.x + name_w + pid_w, state_w),
        (tr::COL_UPTIME, body.x + name_w + pid_w + state_w, up_w),
    ];
    let hy = body.y;
    for (label, x, w) in cols {
        ui.label(
            Font::Semibold,
            11.5,
            R::new(x, hy, w, ui.p(22.0)),
            label,
            theme::TEXT_FAINT,
        );
    }
    let mut ry = hy + ui.p(30.0);
    let mut stop_pid = None;
    let mut view_log = None;
    for (i, p) in app.procs.list.iter().enumerate() {
        let row = R::new(body.x - ui.p(8.0), ry, body.w + ui.p(16.0), rowh);
        if i % 2 == 0 {
            ui.fill(row, ui.p(8.0), theme::ROW_ALT);
        }
        let running = p.running();
        let tone = if running { Tone::Good } else { Tone::Neutral };
        if !ui.dry {
            ui.c.circle(body.x + ui.p(5.0), row.cy(), ui.p(4.0), tone.color());
        }
        let nr = R::new(
            body.x + ui.p(18.0),
            ry + ui.p(5.0),
            name_w - ui.p(26.0),
            ui.p(20.0),
        );
        let name_w_used = ui.measure(Font::Medium, 13.5, &p.name).min(nr.w);
        ui.label_fit(Font::Medium, 13.5, nr, &p.name, theme::TEXT, false);
        if p.external && name_w_used + ui.p(70.0) < nr.w {
            ui.tag(
                nr.x + name_w_used + ui.p(8.0),
                nr.cy(),
                tr::EXTERNAL,
                theme::NEUTRAL,
            );
        }
        let cr = R::new(nr.x, nr.bottom(), nr.w, ui.p(17.0));
        ui.label_fit(Font::Mono, 10.5, cr, &p.cmdline, theme::TEXT_FAINT, true);
        ui.label(
            Font::Mono,
            12.5,
            R::new(cols[1].1, ry, pid_w, rowh),
            &p.pid.to_string(),
            theme::TEXT_DIM,
        );
        let state = match &p.exit {
            Some(e) => e.clone(),
            None if p.stopping() => tr::STATE_STOPPING.to_string(),
            None => tr::STATE_RUNNING.to_string(),
        };
        ui.label(
            Font::Regular,
            12.5,
            R::new(cols[2].1, ry, state_w, rowh),
            &state,
            if running {
                theme::SUCCESS
            } else {
                theme::TEXT_DIM
            },
        );
        let secs = app.now.saturating_duration_since(p.started).as_secs();
        ui.label(
            Font::Regular,
            12.5,
            R::new(cols[3].1, ry, up_w, rowh),
            &uptime(secs),
            theme::TEXT_DIM,
        );
        let bh = ui.p(32.0);
        let stop_w = ui.p(84.0);
        let log_w = ui.p(84.0);
        let sr = R::new(body.right() - stop_w, row.cy() - bh * 0.5, stop_w, bh);
        let lr = R::new(sr.x - ui.p(8.0) - log_w, sr.y, log_w, bh);
        if p.log.is_some()
            && ui.button(
                idn("proc-log", p.pid as u64),
                lr,
                tr::VIEW_LOG,
                Some(Icon::Terminal),
                Btn::Secondary,
            )
        {
            view_log = p.log.clone();
        }
        if running
            && ui.button(
                idn("proc-stop", p.pid as u64),
                sr,
                tr::STOP,
                Some(Icon::Stop),
                Btn::Danger,
            )
        {
            stop_pid = Some(p.pid);
        }
        ry += rowh;
    }
    if let Some(pid) = stop_pid {
        app.procs.stop(pid);
    }
    if let Some(log) = view_log {
        app.log_source = LogSource::Process(log);
        app.page = Page::Logs;
        app.follow = true;
    }
    y + h
}

fn library(app: &mut App, ui: &mut Ui, area: R, y: f32) -> f32 {
    let gap = ui.p(14.0);
    let tile_h = ui.p(TILE_H);
    let pad = ui.p(20.0);
    let inner = area.w - 2.0 * pad;
    let cols = (((inner + gap) / (ui.p(TILE_MIN_W) + gap)).floor() as usize).max(1);
    let tw = (inner - gap * (cols as f32 - 1.0)) / cols as f32;
    let n = app.apps.len();
    let rows = n.div_ceil(cols).max(1);
    let h = ui.p(70.0) + rows as f32 * (tile_h + gap) - gap + ui.p(22.0);
    let r = R::new(area.x, y, area.w, h);
    ui.card(r);
    let body = ui.card_header(
        r,
        Some(Icon::Apps),
        tr::CARD_LIBRARY,
        Some(tr::CARD_LIBRARY_SUB),
    );
    if n == 0 {
        let msg = if app.apps_loaded {
            tr::LIBRARY_EMPTY
        } else {
            tr::SCANNING
        };
        ui.label(
            Font::Regular,
            13.0,
            R::new(body.x, body.y, body.w, tile_h),
            msg,
            theme::TEXT_DIM,
        );
        return y + h;
    }
    let mut launch = None;
    let mut remove = None;
    for (i, a) in app.apps.iter().enumerate() {
        let col = i % cols;
        let row = i / cols;
        let t = R::new(
            body.x + col as f32 * (tw + gap),
            body.y + row as f32 * (tile_h + gap),
            tw,
            tile_h,
        );
        let hot = ui.hover(t);
        ui.fill(
            t,
            ui.p(12.0),
            Color::hexa(0xffffff, if hot { 12 } else { 7 }),
        );
        ui.border(
            t,
            ui.p(12.0),
            1.0,
            Color::hexa(0xffffff, if hot { 26 } else { 14 }),
        );
        let ib = R::new(
            t.x + ui.p(14.0),
            t.cy() - ui.p(ICON_BOX) * 0.5,
            ui.p(ICON_BOX),
            ui.p(ICON_BOX),
        );
        ui.fill(ib, ui.p(12.0), Color::hexa(0xffffff, 10));
        let key = a.key();
        if let Some(img) = app.icons.get(&key) {
            if !ui.dry {
                ui.c.image(img, ib.inset(ui.p(8.0)));
            }
        } else {
            let ic = if a.console {
                Icon::Terminal
            } else {
                Icon::File
            };
            ui.icon(ic, ib.cx(), ib.cy(), ui.p(24.0), theme::TEXT_DIM);
        }
        let launch_w = ui.p(96.0);
        let trash_w = if a.source == Source::Custom {
            ui.p(36.0)
        } else {
            0.0
        };
        let tx = ib.right() + ui.p(14.0);
        let text_w =
            (t.right() - ui.p(14.0) - launch_w - trash_w - ui.p(12.0) - tx).max(ui.p(40.0));
        ui.label_fit(
            Font::Semibold,
            14.0,
            R::new(tx, t.y + ui.p(12.0), text_w, ui.p(22.0)),
            &a.name,
            theme::TEXT,
            false,
        );
        ui.label_fit(
            Font::Mono,
            11.0,
            R::new(tx, t.y + ui.p(36.0), text_w, ui.p(18.0)),
            &a.exe.to_string_lossy(),
            theme::TEXT_FAINT,
            true,
        );
        let mut gx = tx;
        let cy = t.y + ui.p(72.0);
        if let Some(arch) = a.arch {
            let (txt, c) = match arch {
                Arch::X64 => ("x64", theme::ACCENT),
                Arch::X86 => ("x86 · WoW64", theme::ACCENT_2),
                Arch::Other => ("PE", theme::NEUTRAL),
            };
            gx += ui.tag(gx, cy, txt, c) + ui.p(6.0);
        }
        let (src, sc) = match a.source {
            Source::Shortcut => (tr::SRC_SHORTCUT, theme::SUCCESS),
            Source::Discovered => (tr::SRC_FOUND, theme::WARNING),
            Source::System => (tr::SRC_SYSTEM, theme::NEUTRAL),
            Source::Custom => (tr::SRC_CUSTOM, theme::ACCENT),
        };
        if gx + ui.measure(Font::Semibold, 11.0, src) + ui.p(14.0) < tx + text_w {
            gx += ui.tag(gx, cy, src, sc) + ui.p(6.0);
        }
        if a.console
            && gx + ui.measure(Font::Semibold, 11.0, tr::CONSOLE) + ui.p(14.0) < tx + text_w
        {
            ui.tag(gx, cy, tr::CONSOLE, theme::NEUTRAL);
        }
        let lr = R::new(
            t.right() - ui.p(14.0) - launch_w,
            t.cy() - ui.p(18.0),
            launch_w,
            ui.p(36.0),
        );
        if ui.button(
            idn("app-launch", i as u64),
            lr,
            tr::LAUNCH,
            Some(Icon::Play),
            Btn::Primary,
        ) {
            launch = Some(i);
        }
        if a.source == Source::Custom {
            let rr = R::new(
                lr.x - ui.p(6.0) - ui.p(32.0),
                t.cy() - ui.p(16.0),
                ui.p(32.0),
                ui.p(32.0),
            );
            if ui.button(
                idn("app-remove", i as u64),
                rr,
                "",
                Some(Icon::Trash),
                Btn::Ghost,
            ) {
                remove = Some(i);
            }
        }
    }
    if let Some(i) = launch {
        app.launch_app(i);
    }
    if let Some(i) = remove {
        app.remove_custom(i);
    }
    y + h
}
