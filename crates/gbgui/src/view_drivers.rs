//! Kernel drivers: load `.sys` images and manage the Ring-0 driver table.

use crate::app::{App, PickKind};
use crate::font::Font;
use crate::gfx::R;
use crate::icons::Icon;
use crate::strings as tr;
use crate::ui::{Btn, Ui, id, idn, theme};

const GAP: f32 = 18.0;
const ROW_H: f32 = 40.0;
const TABLE_ROW_H: f32 = 48.0;
const EMPTY_H: f32 = 150.0;

pub fn page(app: &mut App, ui: &mut Ui, area: R) {
    let sid = id("scroll-drivers");
    let view = R::new(area.x - ui.p(12.0), area.y, area.w + ui.p(24.0), area.h);
    let off = ui.scroll_begin(sid, view);
    let mut y = area.y + ui.p(4.0) - off;
    if app.snap_loaded && !app.snap.module.loaded {
        y = module_banner(app, ui, area, y) + ui.p(GAP);
    }
    y = load_card(app, ui, area, y) + ui.p(GAP);
    y = table(app, ui, area, y);
    ui.scroll_end(sid, view, y - (area.y - off) + ui.p(28.0));
}

fn module_banner(app: &mut App, ui: &mut Ui, area: R, y: f32) -> f32 {
    let h = ui.p(76.0);
    let r = R::new(area.x, y, area.w, h);
    ui.fill(r, ui.p(14.0), theme::WARNING.alpha(0.10));
    ui.border(r, ui.p(14.0), 1.0, theme::WARNING.alpha(0.35));
    let ib = R::new(
        r.x + ui.p(20.0),
        r.cy() - ui.p(17.0),
        ui.p(34.0),
        ui.p(34.0),
    );
    ui.fill(ib, ui.p(10.0), theme::WARNING.alpha(0.18));
    ui.icon(Icon::Chip, ib.cx(), ib.cy(), ui.p(18.0), theme::WARNING);
    let bw = ui.button_width(tr::ACT_LOAD_KO, true) + ui.p(30.0);
    let br = R::new(
        r.right() - ui.p(20.0) - bw,
        r.cy() - ui.p(19.0),
        bw,
        ui.p(38.0),
    );
    let tx = ib.right() + ui.p(14.0);
    let tw = br.x - tx - ui.p(12.0);
    ui.label_fit(
        Font::Semibold,
        14.0,
        R::new(tx, r.y + ui.p(16.0), tw, ui.p(22.0)),
        tr::MODULE_REQUIRED,
        theme::TEXT,
        false,
    );
    ui.label_fit(
        Font::Regular,
        12.5,
        R::new(tx, r.y + ui.p(38.0), tw, ui.p(20.0)),
        tr::MODULE_REQUIRED_HINT,
        theme::TEXT_DIM,
        false,
    );
    let busy = app.busy.contains("module");
    if ui.button_ex(
        id("banner-load-ko"),
        br,
        if busy { tr::WORKING } else { tr::ACT_LOAD_KO },
        Some(Icon::Chip),
        Btn::Primary,
        !busy,
    ) {
        app.load_module();
    }
    ui.icon(
        Icon::Lock,
        br.right() - ui.p(16.0),
        br.cy(),
        ui.p(12.0),
        crate::gfx::Color::hex(0xffffff).alpha(0.8),
    );
    y + h
}

fn load_card(app: &mut App, ui: &mut Ui, area: R, y: f32) -> f32 {
    let rh = ui.p(ROW_H);
    let h = ui.p(70.0) + rh + ui.p(22.0);
    let r = R::new(area.x, y, area.w, h);
    ui.card(r);
    let body = ui.card_header(
        r,
        Some(Icon::Plus),
        tr::CARD_LOAD_DRIVER,
        Some(tr::CARD_LOAD_DRIVER_SUB),
    );
    let busy = app.busy.contains("driver");
    let lw = ui.button_width(tr::LOAD, true) + ui.p(8.0);
    let bw = ui.button_width(tr::BROWSE, true);
    let load_r = R::new(body.right() - lw, body.y, lw, rh);
    let browse_r = R::new(load_r.x - ui.p(10.0) - bw, body.y, bw, rh);
    let field_r = R::new(body.x, body.y, browse_r.x - ui.p(10.0) - body.x, rh);
    let submit = ui
        .text_field(
            id("field-sys"),
            field_r,
            &mut app.sys_field,
            tr::FIELD_SYS,
            true,
        )
        .submitted;
    if ui.button(
        id("browse-sys"),
        browse_r,
        tr::BROWSE,
        Some(Icon::Folder),
        Btn::Secondary,
    ) {
        app.open_picker(PickKind::Sys);
    }
    let enabled = app.snap.module.loaded && !busy && !app.sys_field.text.trim().is_empty();
    let clicked = ui.button_ex(
        id("load-sys"),
        load_r,
        if busy { tr::WORKING } else { tr::LOAD },
        Some(Icon::Plus),
        Btn::Primary,
        enabled,
    );
    if clicked || (submit && enabled) {
        let path = app.sys_field.text.clone();
        app.load_driver(&path);
    }
    y + h
}

fn table(app: &mut App, ui: &mut Ui, area: R, y: f32) -> f32 {
    let n = app.snap.drivers.len();
    let rowh = ui.p(TABLE_ROW_H);
    let content = if n == 0 {
        ui.p(EMPTY_H)
    } else {
        ui.p(30.0) + rowh * n as f32
    };
    let h = ui.p(70.0) + content + ui.p(18.0);
    let r = R::new(area.x, y, area.w, h);
    ui.card(r);
    let body = ui.card_header(
        r,
        Some(Icon::Chip),
        tr::CARD_LOADED,
        Some(tr::CARD_LOADED_SUB),
    );
    if n == 0 {
        let cx = body.cx();
        let cy = body.y + ui.p(48.0);
        ui.fill(
            R::new(cx - ui.p(26.0), cy - ui.p(26.0), ui.p(52.0), ui.p(52.0)),
            ui.p(26.0),
            theme::ACCENT.alpha(0.10),
        );
        ui.icon(Icon::Chip, cx, cy, ui.p(26.0), theme::ACCENT);
        let msg = app
            .snap
            .drivers_err
            .clone()
            .filter(|_| app.snap.module.loaded)
            .unwrap_or_else(|| tr::DRIVERS_EMPTY.to_string());
        ui.label_center(
            Font::Semibold,
            14.0,
            R::new(body.x, cy + ui.p(34.0), body.w, ui.p(22.0)),
            &msg,
            theme::TEXT,
        );
        ui.label_center(
            Font::Regular,
            12.5,
            R::new(body.x, cy + ui.p(58.0), body.w, ui.p(20.0)),
            tr::DRIVERS_EMPTY_HINT,
            theme::TEXT_DIM,
        );
        return y + h;
    }
    let w = body.w;
    let id_w = ui.p(50.0);
    let base_w = ui.p(170.0);
    let size_w = ui.p(90.0);
    let alloc_w = ui.p(100.0);
    let act_w = ui.p(110.0);
    let flex = (w - id_w - base_w - size_w - alloc_w - act_w).max(ui.p(200.0));
    let name_w = flex * 0.42;
    let dev_w = flex - name_w;
    let xs = [
        body.x,
        body.x + id_w,
        body.x + id_w + name_w,
        body.x + id_w + name_w + dev_w,
        body.x + id_w + name_w + dev_w + base_w,
        body.x + id_w + name_w + dev_w + base_w + size_w,
    ];
    let heads = [
        tr::COL_ID,
        tr::COL_DRIVER,
        tr::COL_DEVICE,
        tr::COL_BASE,
        tr::COL_SIZE,
        tr::COL_ALLOCS,
    ];
    for (hd, x) in heads.iter().zip(xs) {
        ui.label(
            Font::Semibold,
            11.5,
            R::new(x, body.y, ui.p(160.0), ui.p(22.0)),
            hd,
            theme::TEXT_FAINT,
        );
    }
    let mut ry = body.y + ui.p(30.0);
    let mut unload = None;
    let busy = app.busy.contains("driver");
    for (i, d) in app.snap.drivers.iter().enumerate() {
        let row = R::new(body.x - ui.p(8.0), ry, body.w + ui.p(16.0), rowh);
        if i % 2 == 0 {
            ui.fill(row, ui.p(8.0), theme::ROW_ALT);
        }
        ui.label(
            Font::Mono,
            12.5,
            R::new(xs[0], ry, id_w, rowh),
            &format!("#{}", d.id),
            theme::TEXT_DIM,
        );
        ui.label_fit(
            Font::Semibold,
            13.0,
            R::new(xs[1], ry, name_w - ui.p(10.0), rowh),
            &d.name,
            theme::TEXT,
            false,
        );
        let dev = if d.device.is_empty() {
            "-"
        } else {
            d.device.as_str()
        };
        ui.label_fit(
            Font::Mono,
            12.0,
            R::new(xs[2], ry, dev_w - ui.p(10.0), rowh),
            dev,
            theme::ACCENT,
            true,
        );
        let base = if d.base == 0 {
            "restricted".to_string()
        } else {
            format!("0x{:016x}", d.base)
        };
        ui.label(
            Font::Mono,
            12.0,
            R::new(xs[3], ry, base_w, rowh),
            &base,
            theme::TEXT_DIM,
        );
        ui.label(
            Font::Mono,
            12.0,
            R::new(xs[4], ry, size_w, rowh),
            &kib(d.size),
            theme::TEXT_DIM,
        );
        ui.label(
            Font::Mono,
            12.0,
            R::new(xs[5], ry, alloc_w, rowh),
            &d.allocs.to_string(),
            theme::TEXT_DIM,
        );
        let br = R::new(
            body.right() - act_w + ui.p(10.0),
            row.cy() - ui.p(16.0),
            act_w - ui.p(10.0),
            ui.p(32.0),
        );
        if ui.button_ex(
            idn("unload", d.id as u64),
            br,
            tr::UNLOAD,
            Some(Icon::Cross),
            crate::ui::Btn::Danger,
            !busy,
        ) {
            unload = Some(if d.device.is_empty() {
                d.name.clone()
            } else {
                d.device.clone()
            });
        }
        ry += rowh;
    }
    if let Some(name) = unload {
        app.unload_driver(name);
    }
    y + h
}

fn kib(bytes: u32) -> String {
    if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}
