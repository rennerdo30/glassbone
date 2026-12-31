//! Dashboard: status tiles, sysroot and graphics cards, quick actions.

use crate::app::{App, LogSource, Page};
use crate::font::Font;
use crate::gfx::R;
use crate::icons::Icon;
use crate::strings as tr;
use crate::system;
use crate::ui::{Btn, Tone, Ui, id, theme};

const TILE_H: f32 = 120.0;
const GAP: f32 = 18.0;
const KV_H: f32 = 34.0;
const KV_LABEL_W: f32 = 118.0;
const CARD_HEAD: f32 = 92.0;
/// Offset of the body below a card header with subtitle, and the bottom padding.
const CARD_BODY_TOP: f32 = 70.0;
const CARD_BOTTOM_PAD: f32 = 22.0;
const WIDE_TILES: f32 = 860.0;
const WIDE_CARDS: f32 = 820.0;

struct Tile {
    icon: Icon,
    label: &'static str,
    value: String,
    detail: String,
    tone: Tone,
}

pub fn page(app: &mut App, ui: &mut Ui, area: R) {
    let sid = id("scroll-dash");
    let view = R::new(area.x - ui.p(12.0), area.y, area.w + ui.p(24.0), area.h);
    let off = ui.scroll_begin(sid, view);
    let mut y = area.y + ui.p(4.0) - off;
    y = tiles(app, ui, area, y);
    y += ui.p(GAP);
    y = actions(app, ui, area, y);
    y += ui.p(GAP);
    y = info_cards(app, ui, area, y);
    let content_h = y - (area.y - off) + ui.p(28.0);
    ui.scroll_end(sid, view, content_h);
}

fn tiles(app: &App, ui: &mut Ui, area: R, y: f32) -> f32 {
    let s = &app.snap;
    let m = &s.module;
    let scanning = !app.snap_loaded;
    let dev = if !m.device {
        tr::DEV_MISSING
    } else if m.device_rw {
        tr::DEV_RW
    } else {
        tr::DEV_NO_ACCESS
    };
    let mut list = vec![Tile {
        icon: Icon::Chip,
        label: tr::TILE_MODULE,
        value: if scanning {
            tr::SCANNING.into()
        } else if m.loaded {
            tr::LOADED.into()
        } else {
            tr::NOT_LOADED.into()
        },
        detail: if m.loaded {
            tr::fill(
                tr::MODULE_DETAIL,
                &[m.version.as_deref().unwrap_or("?"), dev],
            )
        } else {
            tr::MODULE_DETAIL_OFF.into()
        },
        tone: if scanning {
            Tone::Neutral
        } else if m.loaded {
            Tone::Good
        } else {
            Tone::Bad
        },
    }];
    let b = &s.binfmt;
    let other = b.other_mz.iter().find(|e| e.enabled);
    list.push(Tile {
        icon: Icon::Bolt,
        label: tr::TILE_BINFMT,
        value: if scanning {
            tr::SCANNING.into()
        } else {
            match (&b.glassbone, other) {
                (Some(e), _) if e.enabled => tr::REGISTERED.into(),
                (Some(_), _) => tr::DISABLED.into(),
                (None, Some(_)) => tr::OTHER_HANDLER.into(),
                (None, None) => tr::NOT_REGISTERED.into(),
            }
        },
        detail: if !b.mounted {
            tr::BINFMT_NOT_MOUNTED.into()
        } else if let Some(e) = &b.glassbone {
            short(&e.interpreter)
        } else if let Some(o) = other {
            tr::fill(tr::BINFMT_HANDLED_BY, &[&o.name])
        } else {
            tr::BINFMT_NO_HANDLER.into()
        },
        tone: if scanning {
            Tone::Neutral
        } else if b.glassbone.as_ref().is_some_and(|e| e.enabled) {
            Tone::Good
        } else {
            Tone::Warn
        },
    });
    let sr = s.sysroot.as_ref();
    list.push(match sr {
        None => Tile {
            icon: Icon::Drive,
            label: tr::TILE_SYSROOT,
            value: tr::SCANNING.into(),
            detail: String::new(),
            tone: Tone::Neutral,
        },
        Some(r) if r.path.is_none() || r.system32_dlls == 0 => Tile {
            icon: Icon::Drive,
            label: tr::TILE_SYSROOT,
            value: tr::SYSROOT_MISSING.into(),
            detail: tr::SYSROOT_MISSING_DETAIL.into(),
            tone: Tone::Bad,
        },
        Some(r) => Tile {
            icon: Icon::Drive,
            label: tr::TILE_SYSROOT,
            value: tr::fill(tr::DLLS_N, &[&group(r.system32_dlls)]),
            detail: tr::fill(tr::SYSROOT_DETAIL, &[&group(r.syswow64_dlls)]),
            tone: if r.has_ntdll { Tone::Good } else { Tone::Warn },
        },
    });
    let n = s.drivers.len();
    list.push(Tile {
        icon: Icon::Pulse,
        label: tr::TILE_DRIVERS,
        value: if scanning {
            tr::SCANNING.into()
        } else {
            tr::fill(tr::DRIVERS_N, &[&n.to_string()])
        },
        detail: s
            .drivers
            .first()
            .map(|d| {
                if d.device.is_empty() {
                    d.name.clone()
                } else {
                    format!("{} · {}", d.name, d.device)
                }
            })
            .unwrap_or_else(|| tr::NO_DRIVERS.into()),
        tone: if n > 0 { Tone::Info } else { Tone::Neutral },
    });

    let cols = if area.w >= ui.p(WIDE_TILES) { 4 } else { 2 };
    let gap = ui.p(GAP);
    let tw = (area.w - gap * (cols as f32 - 1.0)) / cols as f32;
    let th = ui.p(TILE_H);
    for (i, t) in list.iter().enumerate() {
        let col = i % cols;
        let row = i / cols;
        let r = R::new(
            area.x + col as f32 * (tw + gap),
            y + row as f32 * (th + gap),
            tw,
            th,
        );
        ui.card(r);
        let pad = ui.p(18.0);
        let ib = R::new(r.x + pad, r.y + pad, ui.p(34.0), ui.p(34.0));
        let c = t.tone.color();
        ui.fill(ib, ui.p(10.0), c.alpha(0.15));
        ui.icon(t.icon, ib.cx(), ib.cy(), ui.p(18.0), c);
        let lx = ib.right() + ui.p(12.0);
        ui.label_fit(
            Font::Medium,
            12.5,
            R::new(lx, ib.y, r.right() - lx - pad - ui.p(16.0), ib.h),
            t.label,
            theme::TEXT_DIM,
            false,
        );
        if !ui.dry {
            ui.c.circle(r.right() - pad - ui.p(4.0), ib.cy(), ui.p(4.0), c);
        }
        ui.label_fit(
            Font::Semibold,
            20.0,
            R::new(
                r.x + pad,
                ib.bottom() + ui.p(10.0),
                r.w - 2.0 * pad,
                ui.p(28.0),
            ),
            &t.value,
            theme::TEXT,
            false,
        );
        ui.label_fit(
            Font::Regular,
            12.0,
            R::new(
                r.x + pad,
                ib.bottom() + ui.p(40.0),
                r.w - 2.0 * pad,
                ui.p(18.0),
            ),
            &t.detail,
            theme::TEXT_DIM,
            false,
        );
    }
    let rows = list.len().div_ceil(cols);
    y + rows as f32 * th + (rows as f32 - 1.0) * gap
}

fn short(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_string()
}

/// Thousands separators for counts.
fn group(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

enum Val {
    Text(String),
    Path(String),
    Status(String, Tone),
    Chips(Vec<(String, bool)>),
}

fn kv(ui: &mut Ui, x: f32, y: f32, w: f32, label: &str, val: &Val) {
    let h = ui.p(KV_H);
    let lw = ui.p(KV_LABEL_W);
    ui.label_fit(
        Font::Regular,
        12.5,
        R::new(x, y, lw - ui.p(8.0), h),
        label,
        theme::TEXT_DIM,
        false,
    );
    let vr = R::new(x + lw, y, w - lw, h);
    match val {
        Val::Text(t) => ui.label_fit(Font::Medium, 13.0, vr, t, theme::TEXT, false),
        Val::Path(t) => ui.label_fit(Font::Regular, 12.0, vr, t, theme::TEXT, true),
        Val::Status(t, tone) => {
            ui.pill(vr.x, vr.cy(), t, *tone);
        }
        Val::Chips(items) => {
            let mut cx = vr.x;
            for (name, ok) in items {
                let col = if *ok {
                    theme::SUCCESS
                } else {
                    theme::TEXT_FAINT
                };
                let tw = ui.measure(Font::Medium, 11.0, name);
                let cw = tw + ui.p(27.0);
                if cx + cw > vr.right() {
                    break;
                }
                let r = R::new(cx, vr.cy() - ui.p(11.0), cw, ui.p(22.0));
                ui.fill(r, ui.p(6.0), col.alpha(0.12));
                ui.icon(
                    if *ok { Icon::Check } else { Icon::Cross },
                    r.x + ui.p(10.0),
                    r.cy(),
                    ui.p(11.0),
                    col,
                );
                ui.label(
                    Font::Medium,
                    11.0,
                    R::new(r.x + ui.p(19.0), r.y, tw, r.h),
                    name,
                    if *ok { theme::TEXT } else { theme::TEXT_FAINT },
                );
                cx += cw + ui.p(6.0);
            }
        }
    }
    ui.divider(x, y + h - 1.0, w);
}

fn kv_card(ui: &mut Ui, r: R, icon: Icon, title: &str, sub: &str, rows: &[(&str, Val)]) {
    ui.card(r);
    let body = ui.card_header(r, Some(icon), title, Some(sub));
    let mut y = body.y;
    for (label, v) in rows {
        kv(ui, body.x, y, body.w, label, v);
        y += ui.p(KV_H);
    }
}

fn info_cards(app: &App, ui: &mut Ui, area: R, y: f32) -> f32 {
    let sr = app.snap.sysroot.clone().unwrap_or_default();
    let sys_rows: Vec<(&str, Val)> = vec![
        (
            tr::KV_PATH,
            Val::Path(
                sr.path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| tr::NOT_FOUND.into()),
            ),
        ),
        (
            tr::KV_SYSTEM32,
            Val::Text(tr::fill(tr::DLL_COUNT, &[&group(sr.system32_dlls)])),
        ),
        (
            tr::KV_SYSWOW64,
            Val::Text(tr::fill(tr::DLL_COUNT, &[&group(sr.syswow64_dlls)])),
        ),
        (
            tr::KV_NTDLL,
            Val::Chips(vec![
                ("x64".to_string(), sr.has_ntdll),
                ("x86".to_string(), sr.has_wow64_ntdll),
            ]),
        ),
        (
            tr::KV_HIVES,
            Val::Chips(
                sr.hives
                    .iter()
                    .filter(|(n, _)| system::REQUIRED_HIVES.contains(&n.as_str()))
                    .cloned()
                    .collect(),
            ),
        ),
        (
            tr::KV_OPTIONAL_HIVES,
            Val::Text({
                let found: Vec<&str> = sr
                    .hives
                    .iter()
                    .filter(|(n, ok)| *ok && !system::REQUIRED_HIVES.contains(&n.as_str()))
                    .map(|(n, _)| n.as_str())
                    .collect();
                if found.is_empty() {
                    tr::NONE.to_string()
                } else {
                    found.join(", ")
                }
            }),
        ),
    ];
    let g = app.snap.gpu.clone().unwrap_or_default();
    let session = if g.session.is_empty() {
        tr::NOT_FOUND.to_string()
    } else if g.desktop.is_empty() {
        format!("Wayland · {}", g.session)
    } else {
        format!("{} · Wayland · {}", g.desktop, g.session)
    };
    let gpu = if g.gpu_name.is_empty() {
        tr::NOT_FOUND.to_string()
    } else if g.kernel_driver.is_empty() {
        g.gpu_name.clone()
    } else {
        format!("{} · {}", g.gpu_name, g.kernel_driver)
    };
    let mesa = match (&g.mesa_version, g.egl) {
        (Some(v), true) => format!("Mesa {v} · EGL"),
        (Some(v), false) => format!("Mesa {v}"),
        (None, true) => "EGL".to_string(),
        (None, false) => tr::NOT_FOUND.to_string(),
    };
    let vk = if !g.vulkan_loader {
        Val::Status(tr::NOT_FOUND.into(), Tone::Warn)
    } else if g.vulkan_icds.is_empty() {
        Val::Text(tr::VULKAN_LOADER_ONLY.into())
    } else {
        Val::Text(tr::fill(tr::VULKAN_ICDS, &[&g.vulkan_icds.join(", ")]))
    };
    let gpu_rows: Vec<(&str, Val)> = vec![
        (tr::KV_SESSION, Val::Text(session)),
        (tr::KV_GPU, Val::Text(gpu)),
        (
            tr::KV_RENDER,
            Val::Path(
                g.render_node
                    .clone()
                    .unwrap_or_else(|| tr::NOT_FOUND.into()),
            ),
        ),
        (tr::KV_MESA, Val::Text(mesa)),
        (tr::KV_VULKAN, vk),
        (
            tr::KV_WDDM,
            Val::Status(
                if g.d3dkmt_bridge {
                    tr::WDDM_READY.into()
                } else {
                    tr::WDDM_MISSING.into()
                },
                if g.d3dkmt_bridge {
                    Tone::Good
                } else {
                    Tone::Warn
                },
            ),
        ),
    ];
    let gap = ui.p(GAP);
    let h_sys = ui.p(CARD_HEAD) + sys_rows.len() as f32 * ui.p(KV_H) + ui.p(8.0);
    let h_gpu = ui.p(CARD_HEAD) + gpu_rows.len() as f32 * ui.p(KV_H) + ui.p(8.0);
    if area.w >= ui.p(WIDE_CARDS) {
        let cw = (area.w - gap) / 2.0;
        let h = h_sys.max(h_gpu);
        kv_card(
            ui,
            R::new(area.x, y, cw, h),
            Icon::Drive,
            tr::CARD_SYSROOT,
            tr::CARD_SYSROOT_SUB,
            &sys_rows,
        );
        kv_card(
            ui,
            R::new(area.x + cw + gap, y, cw, h),
            Icon::Monitor,
            tr::CARD_GPU,
            tr::CARD_GPU_SUB,
            &gpu_rows,
        );
        y + h
    } else {
        kv_card(
            ui,
            R::new(area.x, y, area.w, h_sys),
            Icon::Drive,
            tr::CARD_SYSROOT,
            tr::CARD_SYSROOT_SUB,
            &sys_rows,
        );
        let y2 = y + h_sys + gap;
        kv_card(
            ui,
            R::new(area.x, y2, area.w, h_gpu),
            Icon::Monitor,
            tr::CARD_GPU,
            tr::CARD_GPU_SUB,
            &gpu_rows,
        );
        y2 + h_gpu
    }
}

fn actions(app: &mut App, ui: &mut Ui, area: R, y: f32) -> f32 {
    let registered = app.snap.binfmt.glassbone.is_some();
    let loaded = app.snap.module.loaded;
    let binfmt_busy = app.busy.contains("binfmt");
    let module_busy = app.busy.contains("module");
    let driver_busy = app.busy.contains("driver");
    // (id, label, icon, kind, admin, enabled)
    let items: [(&str, &str, Icon, Btn, bool, bool); 6] = [
        (
            "act-windows",
            tr::ACT_WINDOWS,
            Icon::Monitor,
            Btn::Primary,
            false,
            app.paths.gbctl.is_some(),
        ),
        (
            "act-binfmt",
            if binfmt_busy {
                tr::WORKING
            } else if registered {
                tr::ACT_UNREGISTER
            } else {
                tr::ACT_REGISTER
            },
            Icon::Bolt,
            if registered {
                Btn::Secondary
            } else {
                Btn::Primary
            },
            true,
            !binfmt_busy && app.snap_loaded,
        ),
        (
            "act-module",
            if module_busy {
                tr::WORKING
            } else if loaded {
                tr::ACT_UNLOAD_KO
            } else {
                tr::ACT_LOAD_KO
            },
            Icon::Chip,
            if loaded { Btn::Danger } else { Btn::Primary },
            true,
            !module_busy && app.snap_loaded,
        ),
        (
            "act-sample",
            if driver_busy {
                tr::WORKING
            } else {
                tr::ACT_LOAD_SAMPLE
            },
            Icon::Plus,
            Btn::Secondary,
            false,
            loaded && !driver_busy && app.paths.sample_driver().is_some(),
        ),
        (
            "act-launch",
            tr::ACT_LAUNCH,
            Icon::Play,
            Btn::Secondary,
            false,
            true,
        ),
        (
            "act-logs",
            tr::ACT_LOGS,
            Icon::Terminal,
            Btn::Secondary,
            false,
            true,
        ),
    ];
    let pad = ui.p(20.0);
    let bh = ui.p(38.0);
    let gap = ui.p(10.0);
    // Measure the flow layout first.
    let inner_w = area.w - 2.0 * pad;
    let widths: Vec<f32> = items
        .iter()
        .map(|it| ui.button_width(it.1, true) + if it.4 { ui.p(30.0) } else { 0.0 })
        .collect();
    let mut rows = 1;
    let mut x = 0.0;
    for w in &widths {
        if x > 0.0 && x + w > inner_w {
            rows += 1;
            x = 0.0;
        }
        x += w + gap;
    }
    let h = ui.p(CARD_BODY_TOP) + rows as f32 * (bh + gap) - gap + ui.p(CARD_BOTTOM_PAD);
    let r = R::new(area.x, y, area.w, h);
    ui.card(r);
    let body = ui.card_header(
        r,
        Some(Icon::Bolt),
        tr::CARD_ACTIONS,
        Some(tr::CARD_ACTIONS_SUB),
    );
    let mut bx = body.x;
    let mut by = body.y;
    for (it, w) in items.iter().zip(widths) {
        if bx > body.x && bx + w > body.right() {
            bx = body.x;
            by += bh + gap;
        }
        let br = R::new(bx, by, w, bh);
        let label = it.1;
        if ui.button_ex(id(it.0), br, label, Some(it.2), it.3, it.5) {
            match it.0 {
                "act-windows" => app.open_windows(),
                "act-binfmt" => {
                    if registered {
                        app.unregister_binfmt()
                    } else {
                        app.register_binfmt()
                    }
                }
                "act-module" => {
                    if loaded {
                        app.unload_module()
                    } else {
                        app.load_module()
                    }
                }
                "act-sample" => {
                    if let Some(p) = app.paths.sample_driver() {
                        app.load_driver(&p.to_string_lossy());
                    }
                }
                "act-launch" => {
                    app.page = Page::Apps;
                    app.focus_exe = true;
                }
                "act-logs" => {
                    app.page = Page::Logs;
                    app.log_source = LogSource::Activity;
                }
                _ => {}
            }
        }
        if it.4 {
            let col = if it.3 == Btn::Primary {
                crate::gfx::Color::hex(0xffffff).alpha(0.8)
            } else {
                theme::TEXT_FAINT
            };
            ui.icon(
                Icon::Lock,
                br.right() - ui.p(16.0),
                br.cy(),
                ui.p(12.0),
                col,
            );
        }
        bx += w + gap;
    }
    y + h
}
