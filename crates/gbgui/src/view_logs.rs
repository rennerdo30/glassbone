//! Logs & telemetry: source chips, filter, follow/copy/clear and a virtualized,
//! soft-wrapping monospace log pane.

use crate::app::{App, LogSource};
use crate::font::Font;
use crate::gfx::{Color, R};
use crate::icons::Icon;
use crate::strings as tr;
use crate::ui::{Btn, Ui, id, idn, theme};

const CHIP_H: f32 = 32.0;
const TOOL_H: f32 = 38.0;
const LINE_H: f32 = 19.0;
const MONO_SIZE: f32 = 12.5;
const PANE_PAD: f32 = 16.0;
const FILTER_W: f32 = 300.0;
const TAG_MAX: usize = 40;
/// Whole words (case-insensitive) that mark a line as an error or a warning.
const ERR_WORDS: [&str; 10] = [
    "error", "errors", "err", "fail", "failed", "failure", "panic", "fatal", "denied", "segfault",
];
const WARN_WORDS: [&str; 4] = ["warn", "warning", "unimplemented", "unsupported"];
const TAG_COLOR: Color = Color::hex(0x7dd3fc);
const ERR_COLOR: Color = Color::hex(0xfca5a5);
const WARN_COLOR: Color = Color::hex(0xfcd34d);
const LINE_COLOR: Color = Color::hex(0xcfd8e6);

pub fn page(app: &mut App, ui: &mut Ui, area: R) {
    let mut y = area.y + ui.p(4.0);
    y = chips(app, ui, area, y) + ui.p(14.0);
    let lines: Vec<String> = {
        let needle = app.filter_field.text.trim().to_lowercase();
        app.source_lines()
            .into_iter()
            .filter(|l| needle.is_empty() || l.to_lowercase().contains(&needle))
            .map(str::to_string)
            .collect()
    };
    y = toolbar(app, ui, area, y, &lines) + ui.p(14.0);
    let pane = R::new(
        area.x,
        y,
        area.w,
        (area.bottom() - y - ui.p(24.0)).max(ui.p(120.0)),
    );
    log_pane(app, ui, pane, &lines);
}

fn chip(
    ui: &mut Ui,
    wid: u64,
    x: f32,
    y: f32,
    label: &str,
    active: bool,
    dot: Option<Color>,
) -> (f32, bool) {
    let tw = ui.measure(Font::Medium, 12.5, label);
    let w = tw + ui.p(if dot.is_some() { 40.0 } else { 28.0 });
    let r = R::new(x, y, w, ui.p(CHIP_H));
    let (hot, _, clicked) = ui.interact(wid, r);
    let rad = r.h * 0.5;
    if active {
        ui.fill(r, rad, theme::ACCENT.alpha(0.18));
        ui.border(r, rad, 1.0, theme::ACCENT.alpha(0.5));
    } else {
        ui.fill(r, rad, Color::hexa(0xffffff, if hot { 16 } else { 9 }));
        ui.border(r, rad, 1.0, Color::hexa(0xffffff, 16));
    }
    let mut tx = r.x + ui.p(14.0);
    if let Some(c) = dot {
        if !ui.dry {
            ui.c.circle(tx + ui.p(4.0), r.cy(), ui.p(4.0), c);
        }
        tx += ui.p(14.0);
    }
    ui.label(
        Font::Medium,
        12.5,
        R::new(tx, r.y, tw, r.h),
        label,
        if active { theme::TEXT } else { theme::TEXT_DIM },
    );
    (w, clicked)
}

fn chips(app: &mut App, ui: &mut Ui, area: R, y: f32) -> f32 {
    let mut sources: Vec<(LogSource, String, Option<Color>)> = vec![
        (LogSource::Activity, tr::SRC_ACTIVITY.to_string(), None),
        (LogSource::Kernel, tr::SRC_KERNEL.to_string(), None),
    ];
    for p in &app.procs.list {
        if let Some(log) = &p.log
            && !sources
                .iter()
                .any(|s| s.0 == LogSource::Process(log.clone()))
        {
            let dot = if p.running() {
                theme::SUCCESS
            } else {
                theme::NEUTRAL
            };
            sources.push((
                LogSource::Process(log.clone()),
                format!("{} · {}", p.name, p.pid),
                Some(dot),
            ));
        }
    }
    let gap = ui.p(8.0);
    let mut x = area.x;
    let mut cy = y;
    let mut pick = None;
    for (i, (src, label, dot)) in sources.iter().enumerate() {
        let w =
            ui.measure(Font::Medium, 12.5, label) + ui.p(if dot.is_some() { 40.0 } else { 28.0 });
        if x > area.x && x + w > area.right() {
            x = area.x;
            cy += ui.p(CHIP_H) + gap;
        }
        let (cw, clicked) = chip(
            ui,
            idn("chip", i as u64),
            x,
            cy,
            label,
            app.log_source == *src,
            *dot,
        );
        if clicked {
            pick = Some(src.clone());
        }
        x += cw + gap;
    }
    if let Some(src) = pick {
        if src == LogSource::Kernel && app.kernel_log.is_none() {
            app.read_kernel_log(false);
        }
        app.log_source = src;
        app.follow = true;
    }
    cy + ui.p(CHIP_H)
}

fn toolbar(app: &mut App, ui: &mut Ui, area: R, y: f32, lines: &[String]) -> f32 {
    let h = ui.p(TOOL_H);
    let fw = ui.p(FILTER_W).min(area.w * 0.4);
    let fr = R::new(area.x, y, fw, h);
    ui.text_field(
        id("field-filter"),
        fr,
        &mut app.filter_field,
        tr::FIELD_FILTER,
        false,
    );
    let mut x = fr.right() + ui.p(18.0);
    let tw = ui.measure(Font::Regular, 13.0, tr::FOLLOW) + ui.p(50.0);
    ui.toggle(
        id("opt-follow"),
        R::new(x, y, tw, h),
        &mut app.follow,
        tr::FOLLOW,
    );
    x += tw + ui.p(12.0);
    if app.log_source == LogSource::Kernel {
        let tw2 = ui.measure(Font::Regular, 13.0, tr::ONLY_GLASSBONE) + ui.p(50.0);
        ui.toggle(
            id("opt-gbonly"),
            R::new(x, y, tw2, h),
            &mut app.only_glassbone,
            tr::ONLY_GLASSBONE,
        );
    }
    // Right-aligned actions.
    let clear_w = ui.button_width(tr::CLEAR, true);
    let copy_w = ui.button_width(tr::COPY, true);
    let clear_r = R::new(area.right() - clear_w, y, clear_w, h);
    let copy_r = R::new(clear_r.x - ui.p(8.0) - copy_w, y, copy_w, h);
    if ui.button_ex(
        id("log-clear"),
        clear_r,
        tr::CLEAR,
        Some(Icon::Trash),
        Btn::Secondary,
        !lines.is_empty(),
    ) {
        app.clear_source();
    }
    if ui.button_ex(
        id("log-copy"),
        copy_r,
        tr::COPY,
        Some(Icon::Copy),
        Btn::Secondary,
        !lines.is_empty(),
    ) {
        ui.st.wants_copy = Some(lines.join("\n"));
        app.toast(
            tr::fill(tr::COPIED_N, &[&lines.len().to_string()]),
            crate::ui::Tone::Good,
        );
    }
    let mut right = copy_r.x;
    if app.log_source == LogSource::Kernel && app.kernel_log.is_some() {
        let busy = app.busy.contains("kernel-log");
        let rw = ui.button_width(tr::REFRESH, true);
        let rr = R::new(right - ui.p(8.0) - rw, y, rw, h);
        if ui.button_ex(
            id("kernel-refresh"),
            rr,
            tr::REFRESH,
            Some(Icon::Refresh),
            Btn::Secondary,
            !busy,
        ) {
            app.read_kernel_log(true);
        }
        right = rr.x;
    }
    let count = tr::fill(tr::LINES_N, &[&lines.len().to_string()]);
    let cw = ui.measure(Font::Regular, 12.5, &count);
    if right - ui.p(14.0) - cw > x + ui.p(150.0) {
        ui.label(
            Font::Regular,
            12.5,
            R::new(right - ui.p(14.0) - cw, y, cw, h),
            &count,
            theme::TEXT_FAINT,
        );
    }
    y + h
}

fn line_color(l: &str) -> Color {
    let low = l.to_ascii_lowercase();
    let has = |set: &[&str]| {
        low.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| set.contains(&w))
    };
    if has(&ERR_WORDS) || low.contains("harderror") {
        ERR_COLOR
    } else if has(&WARN_WORDS) {
        WARN_COLOR
    } else {
        LINE_COLOR
    }
}

fn log_pane(app: &mut App, ui: &mut Ui, pane: R, lines: &[String]) {
    ui.card(pane);
    if !ui.dry {
        ui.c.rrect(pane.inset(1.0), ui.p(13.0), Color::hexa(0x080b12, 150));
    }
    let pad = ui.p(PANE_PAD);
    if app.log_source == LogSource::Kernel && app.kernel_log.is_none() {
        kernel_empty(app, ui, pane);
        return;
    }
    if lines.is_empty() {
        let msg = if app.filter_field.text.trim().is_empty() {
            tr::LOG_EMPTY
        } else {
            tr::LOG_NO_MATCH
        };
        ui.icon(
            Icon::Terminal,
            pane.cx(),
            pane.cy() - ui.p(18.0),
            ui.p(28.0),
            theme::TEXT_FAINT,
        );
        ui.label_center(
            Font::Medium,
            13.5,
            R::new(pane.x, pane.cy() + ui.p(6.0), pane.w, ui.p(22.0)),
            msg,
            theme::TEXT_DIM,
        );
        return;
    }
    let px = ui.px(MONO_SIZE);
    let adv = ui.c.measure(Font::Mono, px, "M").max(1.0);
    let lh = ui.p(LINE_H);
    let text_w = pane.w - 2.0 * pad - ui.p(10.0);
    let cpr = ((text_w / adv).floor() as usize).max(8);
    // Prefix sums of wrapped rows.
    let mut starts = Vec::with_capacity(lines.len() + 1);
    let mut total = 0usize;
    for l in lines {
        starts.push(total);
        total += l.chars().count().div_ceil(cpr).max(1);
    }
    starts.push(total);
    let view = pane.inset(ui.p(2.0));
    let sid = id("log-pane");
    if app.follow {
        ui.scroll_to_end(sid);
    }
    if ui.hover(view) && ui.inp.scroll < 0.0 {
        app.follow = false;
    }
    let off = ui
        .scroll_begin(sid, view)
        .min(((total as f32) * lh + 2.0 * pad - view.h).max(0.0));
    let first_row = ((off - pad) / lh).floor().max(0.0) as usize;
    let rows_visible = (view.h / lh).ceil() as usize + 2;
    let first_line = starts
        .partition_point(|&s| s <= first_row)
        .saturating_sub(1);
    let base_y = view.y + pad - off;
    let m = ui.c.fonts.metrics(Font::Mono, px);
    let mut row = starts[first_line];
    for l in &lines[first_line..] {
        if row > first_row + rows_visible {
            break;
        }
        let chars: Vec<char> = l.chars().collect();
        let color = line_color(l);
        let tag_end = if chars.first() == Some(&'[') {
            chars
                .iter()
                .take(TAG_MAX)
                .position(|&c| c == ']')
                .map(|p| p + 1)
        } else {
            None
        };
        let segments = chars.len().div_ceil(cpr).max(1);
        for seg in 0..segments {
            let y = base_y + (row + seg) as f32 * lh;
            if y + lh < view.y || y > view.bottom() {
                continue;
            }
            let a = seg * cpr;
            let b = ((seg + 1) * cpr).min(chars.len());
            let baseline = y + (lh + m.ascent - m.descent) * 0.5;
            let x0 = view.x + pad;
            if ui.dry {
                continue;
            }
            match tag_end {
                Some(t) if a < t => {
                    let split = t.min(b);
                    let head: String = chars[a..split].iter().collect();
                    let tail: String = chars[split..b].iter().collect();
                    let hw = ui.c.text(Font::Mono, px, x0, baseline, &head, TAG_COLOR);
                    ui.c.text(Font::Mono, px, x0 + hw, baseline, &tail, color);
                }
                _ => {
                    let s: String = chars[a..b].iter().collect();
                    ui.c.text(
                        Font::Mono,
                        px,
                        x0,
                        baseline,
                        &s,
                        if seg > 0 && tag_end.is_some() {
                            color.alpha(0.9)
                        } else {
                            color
                        },
                    );
                }
            }
        }
        row += segments;
    }
    ui.scroll_end(sid, view, total as f32 * lh + 2.0 * pad);
}

fn kernel_empty(app: &mut App, ui: &mut Ui, pane: R) {
    let cx = pane.cx();
    let cy = pane.cy() - ui.p(40.0);
    ui.fill(
        R::new(cx - ui.p(28.0), cy - ui.p(28.0), ui.p(56.0), ui.p(56.0)),
        ui.p(28.0),
        theme::WARNING.alpha(0.12),
    );
    ui.icon(Icon::Lock, cx, cy, ui.p(26.0), theme::WARNING);
    let err = app.kernel_err.clone();
    let title = if err.is_some() {
        tr::KERNEL_NEEDS_ADMIN
    } else {
        tr::SCANNING
    };
    ui.label_center(
        Font::Semibold,
        14.0,
        R::new(pane.x, cy + ui.p(40.0), pane.w, ui.p(22.0)),
        title,
        theme::TEXT,
    );
    ui.label_center(
        Font::Regular,
        12.5,
        R::new(pane.x, cy + ui.p(64.0), pane.w, ui.p(20.0)),
        tr::KERNEL_HINT,
        theme::TEXT_DIM,
    );
    let busy = app.busy.contains("kernel-log");
    let bw = ui.button_width(tr::READ_KERNEL, true) + ui.p(30.0);
    let br = R::new(cx - bw * 0.5, cy + ui.p(98.0), bw, ui.p(38.0));
    if ui.button_ex(
        id("kernel-read"),
        br,
        if busy { tr::WORKING } else { tr::READ_KERNEL },
        Some(Icon::Terminal),
        Btn::Primary,
        !busy,
    ) {
        app.read_kernel_log(true);
    }
    ui.icon(
        Icon::Lock,
        br.right() - ui.p(16.0),
        br.cy(),
        ui.p(12.0),
        Color::hex(0xffffff).alpha(0.8),
    );
}
