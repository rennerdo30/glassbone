//! Clean-room `extern "win64"` `GDI32.dll` software renderer writing directly
//! into Glassbone's Wayland ARGB8888 shared-memory framebuffer.

use crate::fonts;
use crate::runtime::{SudGuard, read_wide_cstr};
use crate::user32::{GdiDcState, present_hwnd_now, with_window_dc, with_window_dc_offset};
use core::ffi::c_void;
use std::collections::HashMap;
use std::sync::Mutex;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[derive(Clone, Copy)]
pub enum GdiObject {
    Brush(u32), // COLORREF 0x00BBGGRR
    Pen {
        color: u32,
        width: i32,
    },
    Font {
        px_height: u32,
        bold: bool,
    },
    Bitmap {
        w: u32,
        h: u32,
        top_down: bool,
        bits: usize,
    },
}

struct GdiTable {
    next_id: usize,
    next_dc_id: usize,
    objects: HashMap<usize, GdiObject>,
    regions: HashMap<usize, Vec<WinRect>>,
    mem_dcs: HashMap<usize, (Option<usize>, GdiDcState)>,
}
unsafe impl Send for GdiTable {}

static GDI: Mutex<Option<GdiTable>> = Mutex::new(None);

/// Convert Win32 `COLORREF` (`0x00BBGGRR`) to Wayland `XRGB8888` (`0xFFRRGGBB`).
#[inline]
pub fn colorref_to_xrgb(cr: u32) -> u32 {
    let r = cr & 0xFF;
    let g = (cr >> 8) & 0xFF;
    let b = (cr >> 16) & 0xFF;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

fn alloc_obj(obj: GdiObject) -> *mut c_void {
    if let Ok(mut guard) = GDI.lock() {
        let tbl = guard.get_or_insert_with(|| GdiTable {
            next_id: 0x1000,
            next_dc_id: 0x2000_0000,
            objects: HashMap::new(),
            regions: HashMap::new(),
            mem_dcs: HashMap::new(),
        });
        let id = tbl.next_id;
        tbl.next_id += 1;
        tbl.objects.insert(id, obj);
        return id as *mut c_void;
    }
    core::ptr::null_mut()
}

pub fn lookup_obj(handle: *mut c_void) -> Option<GdiObject> {
    let id = handle as usize;
    // Built-in stock objects (0..=16)
    match id {
        0 => return Some(GdiObject::Brush(0x00FF_FFFF)), // WHITE_BRUSH
        4 => return Some(GdiObject::Brush(0x0000_0000)), // BLACK_BRUSH
        5 => return Some(GdiObject::Brush(0x0024_2428)), // NULL/DARK fallback
        6 => {
            return Some(GdiObject::Pen {
                color: 0x00FF_FFFF,
                width: 1,
            });
        }
        7 => {
            return Some(GdiObject::Pen {
                color: 0x0000_0000,
                width: 1,
            });
        }
        _ => {}
    }
    GDI.lock().ok()?.as_ref()?.objects.get(&id).copied()
}

/// Clean-room 8x8 ASCII bitmap glyph lookup (printable ASCII 0x20..=0x7E).
fn glyph_8x8(ch: char) -> [u8; 8] {
    match ch {
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '!' => [0x18, 0x18, 0x18, 0x18, 0x18, 0x00, 0x18, 0x00],
        '"' => [0x66, 0x66, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00],
        '#' => [0x6C, 0x6C, 0xFE, 0x6C, 0xFE, 0x6C, 0x6C, 0x00],
        '$' => [0x18, 0x7E, 0xC0, 0x7C, 0x06, 0xFC, 0x18, 0x00],
        '%' => [0xC6, 0xCC, 0x18, 0x30, 0x66, 0xC6, 0x00, 0x00],
        '&' => [0x38, 0x6C, 0x38, 0x76, 0xDC, 0xCC, 0x76, 0x00],
        '\'' => [0x18, 0x18, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00],
        '(' => [0x0C, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0C, 0x00],
        ')' => [0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x18, 0x30, 0x00],
        '*' => [0x00, 0x66, 0x3C, 0xFF, 0x3C, 0x66, 0x00, 0x00],
        '+' => [0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00, 0x00],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30],
        '-' => [0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00],
        '/' => [0x06, 0x0C, 0x18, 0x30, 0x60, 0xC0, 0x80, 0x00],
        '0' => [0x7C, 0xC6, 0xCE, 0xD6, 0xE6, 0xC6, 0x7C, 0x00],
        '1' => [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00],
        '2' => [0x7C, 0xC6, 0x06, 0x1C, 0x30, 0x60, 0xFE, 0x00],
        '3' => [0x7C, 0xC6, 0x06, 0x3C, 0x06, 0xC6, 0x7C, 0x00],
        '4' => [0x1C, 0x3C, 0x6C, 0xCC, 0xFE, 0x0C, 0x0C, 0x00],
        '5' => [0xFE, 0xC0, 0xFC, 0x06, 0x06, 0xC6, 0x7C, 0x00],
        '6' => [0x38, 0x60, 0xC0, 0xFC, 0xC6, 0xC6, 0x7C, 0x00],
        '7' => [0xFE, 0xC6, 0x0C, 0x18, 0x30, 0x30, 0x30, 0x00],
        '8' => [0x7C, 0xC6, 0xC6, 0x7C, 0xC6, 0xC6, 0x7C, 0x00],
        '9' => [0x7C, 0xC6, 0xC6, 0x7E, 0x06, 0x0C, 0x78, 0x00],
        ':' => [0x00, 0x18, 0x18, 0x00, 0x18, 0x18, 0x00, 0x00],
        ';' => [0x00, 0x18, 0x18, 0x00, 0x18, 0x18, 0x30, 0x00],
        '<' => [0x0C, 0x18, 0x30, 0x60, 0x30, 0x18, 0x0C, 0x00],
        '=' => [0x00, 0x00, 0x7E, 0x00, 0x7E, 0x00, 0x00, 0x00],
        '>' => [0x60, 0x30, 0x18, 0x0C, 0x18, 0x30, 0x60, 0x00],
        '?' => [0x7C, 0xC6, 0x0C, 0x18, 0x18, 0x00, 0x18, 0x00],
        '@' => [0x7C, 0xC6, 0xDE, 0xDE, 0xDC, 0xC0, 0x7C, 0x00],
        'A' => [0x38, 0x6C, 0xC6, 0xFE, 0xC6, 0xC6, 0xC6, 0x00],
        'B' => [0xFC, 0x66, 0x66, 0x7C, 0x66, 0x66, 0xFC, 0x00],
        'C' => [0x3C, 0x66, 0xC0, 0xC0, 0xC0, 0x66, 0x3C, 0x00],
        'D' => [0xF8, 0x6C, 0x66, 0x66, 0x66, 0x6C, 0xF8, 0x00],
        'E' => [0xFE, 0x62, 0x68, 0x78, 0x68, 0x62, 0xFE, 0x00],
        'F' => [0xFE, 0x62, 0x68, 0x78, 0x68, 0x60, 0xF0, 0x00],
        'G' => [0x3C, 0x66, 0xC0, 0xC0, 0xCE, 0x66, 0x3E, 0x00],
        'H' => [0xC6, 0xC6, 0xC6, 0xFE, 0xC6, 0xC6, 0xC6, 0x00],
        'I' => [0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00],
        'J' => [0x1E, 0x0C, 0x0C, 0x0C, 0xCC, 0xCC, 0x78, 0x00],
        'K' => [0xE6, 0x66, 0x6C, 0x78, 0x6C, 0x66, 0xE6, 0x00],
        'L' => [0xF0, 0x60, 0x60, 0x60, 0x62, 0x66, 0xFE, 0x00],
        'M' => [0xC6, 0xEE, 0xFE, 0xFE, 0xD6, 0xC6, 0xC6, 0x00],
        'N' => [0xC6, 0xE6, 0xF6, 0xDE, 0xCE, 0xC6, 0xC6, 0x00],
        'O' => [0x7C, 0xC6, 0xC6, 0xC6, 0xC6, 0xC6, 0x7C, 0x00],
        'P' => [0xFC, 0x66, 0x66, 0x7C, 0x60, 0x60, 0xF0, 0x00],
        'Q' => [0x7C, 0xC6, 0xC6, 0xC6, 0xD6, 0xDE, 0x7C, 0x06],
        'R' => [0xFC, 0x66, 0x66, 0x7C, 0x6C, 0x66, 0xE6, 0x00],
        'S' => [0x7C, 0xC6, 0x60, 0x38, 0x0C, 0xC6, 0x7C, 0x00],
        'T' => [0x7E, 0x5A, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00],
        'U' => [0xC6, 0xC6, 0xC6, 0xC6, 0xC6, 0xC6, 0x7C, 0x00],
        'V' => [0xC6, 0xC6, 0xC6, 0xC6, 0x6C, 0x38, 0x10, 0x00],
        'W' => [0xC6, 0xC6, 0xD6, 0xFE, 0xFE, 0xEE, 0xC6, 0x00],
        'X' => [0xC6, 0x6C, 0x38, 0x38, 0x6C, 0xC6, 0xC6, 0x00],
        'Y' => [0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x3C, 0x00],
        'Z' => [0xFE, 0xC6, 0x8C, 0x18, 0x32, 0x66, 0xFE, 0x00],
        '[' => [0x3C, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x00],
        '\\' => [0xC0, 0x60, 0x30, 0x18, 0x0C, 0x06, 0x02, 0x00],
        ']' => [0x3C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x3C, 0x00],
        '^' => [0x10, 0x38, 0x6C, 0xC6, 0x00, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF],
        'a' => [0x00, 0x00, 0x78, 0x0C, 0x7C, 0xCC, 0x76, 0x00],
        'b' => [0xE0, 0x60, 0x7C, 0x66, 0x66, 0x66, 0xDC, 0x00],
        'c' => [0x00, 0x00, 0x7C, 0xC6, 0xC0, 0xC6, 0x7C, 0x00],
        'd' => [0x1C, 0x0C, 0x7C, 0xCC, 0xCC, 0xCC, 0x76, 0x00],
        'e' => [0x00, 0x00, 0x7C, 0xC6, 0xFE, 0xC0, 0x7C, 0x00],
        'f' => [0x3C, 0x66, 0x60, 0xF8, 0x60, 0x60, 0xF0, 0x00],
        'g' => [0x00, 0x00, 0x76, 0xCC, 0xCC, 0x7C, 0x0C, 0xF8],
        'h' => [0xE0, 0x60, 0x6C, 0x76, 0x66, 0x66, 0xE6, 0x00],
        'i' => [0x18, 0x00, 0x38, 0x18, 0x18, 0x18, 0x3C, 0x00],
        'j' => [0x0C, 0x00, 0x1C, 0x0C, 0x0C, 0xCC, 0xCC, 0x78],
        'k' => [0xE0, 0x60, 0x66, 0x6C, 0x78, 0x6C, 0xE6, 0x00],
        'l' => [0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00],
        'm' => [0x00, 0x00, 0xEC, 0xFE, 0xD6, 0xC6, 0xC6, 0x00],
        'n' => [0x00, 0x00, 0xDC, 0x66, 0x66, 0x66, 0x66, 0x00],
        'o' => [0x00, 0x00, 0x7C, 0xC6, 0xC6, 0xC6, 0x7C, 0x00],
        'p' => [0x00, 0x00, 0xDC, 0x66, 0x66, 0x7C, 0x60, 0xF0],
        'q' => [0x00, 0x00, 0x76, 0xCC, 0xCC, 0x7C, 0x0C, 0x1E],
        'r' => [0x00, 0x00, 0xDC, 0x76, 0x60, 0x60, 0xF0, 0x00],
        's' => [0x00, 0x00, 0x7C, 0xC0, 0x7C, 0x06, 0xFC, 0x00],
        't' => [0x30, 0x30, 0xFC, 0x30, 0x30, 0x36, 0x1C, 0x00],
        'u' => [0x00, 0x00, 0xCC, 0xCC, 0xCC, 0xCC, 0x76, 0x00],
        'v' => [0x00, 0x00, 0xC6, 0xC6, 0xC6, 0x6C, 0x38, 0x00],
        'w' => [0x00, 0x00, 0xC6, 0xD6, 0xFE, 0xFE, 0x6C, 0x00],
        'x' => [0x00, 0x00, 0xC6, 0x6C, 0x38, 0x6C, 0xC6, 0x00],
        'y' => [0x00, 0x00, 0xC6, 0xC6, 0xC6, 0x7E, 0x06, 0xFC],
        'z' => [0x00, 0x00, 0xFE, 0x8C, 0x18, 0x32, 0xFE, 0x00],
        '{' => [0x0E, 0x18, 0x18, 0x70, 0x18, 0x18, 0x0E, 0x00],
        '|' => [0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00],
        '}' => [0x70, 0x18, 0x18, 0x0E, 0x18, 0x18, 0x70, 0x00],
        '~' => [0x76, 0xDC, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0x7E, 0x42, 0x5A, 0x42, 0x5A, 0x42, 0x7E, 0x00],
    }
}

pub fn fill_rect_raw(pixels: &mut [u32], w: u32, h: u32, r: WinRect, xrgb: u32) {
    let x0 = r.left.clamp(0, w as i32) as usize;
    let x1 = r.right.clamp(0, w as i32) as usize;
    let y0 = r.top.clamp(0, h as i32) as usize;
    let y1 = r.bottom.clamp(0, h as i32) as usize;
    let stride = w as usize;
    for y in y0..y1 {
        let row = y * stride;
        for x in x0..x1 {
            pixels[row + x] = xrgb;
        }
    }
}

fn stroke_rect_raw(pixels: &mut [u32], w: u32, h: u32, r: WinRect, xrgb: u32, thickness: i32) {
    let t = thickness.max(1);
    fill_rect_raw(
        pixels,
        w,
        h,
        WinRect {
            left: r.left,
            top: r.top,
            right: r.right,
            bottom: r.top + t,
        },
        xrgb,
    );
    fill_rect_raw(
        pixels,
        w,
        h,
        WinRect {
            left: r.left,
            top: r.bottom - t,
            right: r.right,
            bottom: r.bottom,
        },
        xrgb,
    );
    fill_rect_raw(
        pixels,
        w,
        h,
        WinRect {
            left: r.left,
            top: r.top,
            right: r.left + t,
            bottom: r.bottom,
        },
        xrgb,
    );
    fill_rect_raw(
        pixels,
        w,
        h,
        WinRect {
            left: r.right - t,
            top: r.top,
            right: r.right,
            bottom: r.bottom,
        },
        xrgb,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_text_raw(
    pixels: &mut [u32],
    w: u32,
    h: u32,
    x: i32,
    y: i32,
    text: &str,
    fg_xrgb: u32,
    bg_xrgb: Option<u32>,
    scale: u32,
) {
    let px_height = if scale >= 10 {
        scale
    } else if scale >= 2 {
        22
    } else {
        14
    };
    if bg_xrgb.is_none()
        && fonts::draw_text_aa(
            pixels,
            w,
            h,
            x,
            y,
            text,
            fg_xrgb,
            px_height,
            (2..10).contains(&scale),
        )
    {
        return;
    }
    let sc = scale.clamp(1, 4) as i32;
    let stride = w as usize;
    let mut cx = x;
    for ch in text.chars() {
        if ch == '\n' {
            continue;
        }
        let bits = glyph_8x8(ch);
        for (row_idx, &row_bits) in bits.iter().enumerate() {
            for col in 0..8 {
                let on = ((row_bits >> (7 - col)) & 1) != 0;
                let color = if on { Some(fg_xrgb) } else { bg_xrgb };
                if let Some(c) = color {
                    for dy in 0..sc {
                        let py = y + (row_idx as i32) * sc + dy;
                        if py < 0 || py >= h as i32 {
                            continue;
                        }
                        for dx in 0..sc {
                            let px = cx + col * sc + dx;
                            if px >= 0 && px < w as i32 {
                                pixels[(py as usize) * stride + (px as usize)] = c;
                            }
                        }
                    }
                }
            }
        }
        cx += 8 * sc;
    }
}

/* ---------------- GDI32.dll `extern "win64"` Exports ---------------- */

extern "win64" fn gdi_create_solid_brush(color: u32) -> *mut c_void {
    let _g = SudGuard::enter();
    alloc_obj(GdiObject::Brush(color))
}

extern "win64" fn gdi_create_pen(_style: i32, width: i32, color: u32) -> *mut c_void {
    let _g = SudGuard::enter();
    alloc_obj(GdiObject::Pen { color, width })
}

extern "win64" fn gdi_create_font_w(
    height: i32,
    _w: i32,
    _esc: i32,
    _ori: i32,
    weight: i32,
    _it: u32,
    _ul: u32,
    _so: u32,
    _cs: u32,
    _op: u32,
    _cp: u32,
    _q: u32,
    _pf: u32,
    _face: *const u16,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let px_height = height.unsigned_abs().clamp(11, 72);
    let bold = weight >= 600;
    alloc_obj(GdiObject::Font { px_height, bold })
}

extern "win64" fn gdi_get_stock_object(idx: i32) -> *mut c_void {
    (idx as usize) as *mut c_void
}

extern "win64" fn gdi_delete_object(handle: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let id = handle as usize;
    if id >= 0x1000
        && let Ok(mut guard) = GDI.lock()
        && let Some(tbl) = guard.as_mut()
    {
        tbl.objects.remove(&id);
        tbl.regions.remove(&id);
    }
    1
}

extern "win64" fn gdi_select_object(hdc: *mut c_void, obj: *mut c_void) -> *mut c_void {
    let _g = SudGuard::enter();
    let Some(gobj) = lookup_obj(obj) else {
        return core::ptr::null_mut();
    };
    let dc_id = hdc as usize;
    if dc_id >= 0x2000_0000 {
        if let Ok(mut guard) = GDI.lock()
            && let Some(tbl) = guard.as_mut()
            && let Some((bmp_slot, dc)) = tbl.mem_dcs.get_mut(&dc_id)
        {
            return match gobj {
                GdiObject::Bitmap { .. } => {
                    let prev = bmp_slot.unwrap_or(0) as *mut c_void;
                    *bmp_slot = Some(obj as usize);
                    prev
                }
                GdiObject::Brush(c) => {
                    let prev = dc.brush_handle;
                    dc.brush_handle = obj;
                    dc.brush_color = c;
                    prev
                }
                GdiObject::Pen { color, width } => {
                    let prev = dc.pen_handle;
                    dc.pen_handle = obj;
                    dc.pen_color = color;
                    dc.pen_width = width;
                    prev
                }
                GdiObject::Font { px_height, bold } => {
                    let prev = dc.font_handle;
                    dc.font_handle = obj;
                    dc.font_scale = px_height;
                    dc.font_bold = bold;
                    prev
                }
            };
        }
        return core::ptr::null_mut();
    }
    let mut prev = core::ptr::null_mut();
    with_window_dc(hdc, |dc: &mut GdiDcState, _, _, _| match gobj {
        GdiObject::Brush(c) => {
            prev = dc.brush_handle;
            dc.brush_handle = obj;
            dc.brush_color = c;
        }
        GdiObject::Pen { color, width } => {
            prev = dc.pen_handle;
            dc.pen_handle = obj;
            dc.pen_color = color;
            dc.pen_width = width;
        }
        GdiObject::Font { px_height, bold } => {
            prev = dc.font_handle;
            dc.font_handle = obj;
            dc.font_scale = px_height;
            dc.font_bold = bold;
        }
        GdiObject::Bitmap { .. } => {}
    });
    prev
}

extern "win64" fn gdi_set_text_color(hdc: *mut c_void, color: u32) -> u32 {
    let _g = SudGuard::enter();
    let mut prev = 0x00FF_FFFF;
    with_window_dc(hdc, |dc, _, _, _| {
        prev = dc.text_color;
        dc.text_color = color;
    });
    prev
}

extern "win64" fn gdi_set_bk_color(hdc: *mut c_void, color: u32) -> u32 {
    let _g = SudGuard::enter();
    let mut prev = 0;
    with_window_dc(hdc, |dc, _, _, _| {
        prev = dc.bk_color;
        dc.bk_color = color;
    });
    prev
}

extern "win64" fn gdi_set_bk_mode(hdc: *mut c_void, mode: i32) -> i32 {
    let _g = SudGuard::enter();
    let mut prev = 1;
    with_window_dc(hdc, |dc, _, _, _| {
        prev = dc.bk_mode;
        dc.bk_mode = mode;
    });
    prev
}

extern "win64" fn gdi_rectangle(
    hdc: *mut c_void,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
) -> i32 {
    let _g = SudGuard::enter();
    let r = WinRect {
        left,
        top,
        right,
        bottom,
    };
    with_window_dc(hdc, |dc, pixels, w, h| {
        fill_rect_raw(pixels, w, h, r, colorref_to_xrgb(dc.brush_color));
        stroke_rect_raw(
            pixels,
            w,
            h,
            r,
            colorref_to_xrgb(dc.pen_color),
            dc.pen_width,
        );
    });
    1
}

unsafe extern "win64" fn gdi_text_out_w(
    hdc: *mut c_void,
    x: i32,
    y: i32,
    ptr: *const u16,
    len: i32,
) -> i32 {
    let _g = SudGuard::enter();
    if ptr.is_null() || len <= 0 {
        return 1;
    }
    let slice = unsafe { core::slice::from_raw_parts(ptr, (len as usize).min(4096)) };
    let text = String::from_utf16_lossy(slice);
    with_window_dc(hdc, |dc, pixels, w, h| {
        let px = if dc.font_scale >= 10 {
            dc.font_scale
        } else {
            14
        };
        if dc.bk_mode != 2
            && fonts::draw_text_aa(
                pixels,
                w,
                h,
                x,
                y,
                &text,
                colorref_to_xrgb(dc.text_color),
                px,
                dc.font_bold,
            )
        {
            return;
        }
        let bg = if dc.bk_mode == 2 {
            Some(colorref_to_xrgb(dc.bk_color))
        } else {
            None
        };
        draw_text_raw(
            pixels,
            w,
            h,
            x,
            y,
            &text,
            colorref_to_xrgb(dc.text_color),
            bg,
            dc.font_scale,
        );
    });
    1
}

unsafe extern "win64" fn gdi_text_out_a(
    hdc: *mut c_void,
    x: i32,
    y: i32,
    ptr: *const u8,
    len: i32,
) -> i32 {
    let _g = SudGuard::enter();
    if ptr.is_null() || len <= 0 {
        return 1;
    }
    let slice = unsafe { core::slice::from_raw_parts(ptr, (len as usize).min(4096)) };
    let text = String::from_utf8_lossy(slice);
    with_window_dc(hdc, |dc, pixels, w, h| {
        let px = if dc.font_scale >= 10 {
            dc.font_scale
        } else {
            14
        };
        if dc.bk_mode != 2
            && fonts::draw_text_aa(
                pixels,
                w,
                h,
                x,
                y,
                &text,
                colorref_to_xrgb(dc.text_color),
                px,
                dc.font_bold,
            )
        {
            return;
        }
        let bg = if dc.bk_mode == 2 {
            Some(colorref_to_xrgb(dc.bk_color))
        } else {
            None
        };
        draw_text_raw(
            pixels,
            w,
            h,
            x,
            y,
            &text,
            colorref_to_xrgb(dc.text_color),
            bg,
            dc.font_scale,
        );
    });
    1
}

pub unsafe fn draw_text_w_in_rect(hdc: *mut c_void, ptr: *const u16, len: i32, rect: &WinRect) {
    let text = if len < 0 {
        unsafe { read_wide_cstr(ptr, 4096) }
    } else if !ptr.is_null() {
        let slice = unsafe { core::slice::from_raw_parts(ptr, (len as usize).min(4096)) };
        String::from_utf16_lossy(slice)
    } else {
        String::new()
    };
    with_window_dc(hdc, |dc, pixels, w, h| {
        let bg = if dc.bk_mode == 2 {
            Some(colorref_to_xrgb(dc.bk_color))
        } else {
            None
        };
        let line_h = (dc.font_scale.clamp(1, 4) as i32) * 10;
        for (i, line) in text.lines().enumerate() {
            draw_text_raw(
                pixels,
                w,
                h,
                rect.left,
                rect.top + (i as i32) * line_h,
                line,
                colorref_to_xrgb(dc.text_color),
                bg,
                dc.font_scale,
            );
        }
    });
}

extern "win64" fn gdi_get_device_caps(_hdc: *mut c_void, index: i32) -> i32 {
    let (w, h) = crate::runtime::host_display_size();
    match index {
        88 | 90 => 96,  // LOGPIXELSX / LOGPIXELSY (96 DPI = 100% scale)
        12 => 32,       // BITSPIXEL
        14 => 1,        // PLANES
        8 => w as i32,  // HORZRES
        10 => h as i32, // VERTRES
        _ => 1,
    }
}

extern "win64" fn gdi_create_compatible_dc(_hdc: *mut c_void) -> *mut c_void {
    let _g = SudGuard::enter();
    if let Ok(mut guard) = GDI.lock() {
        let tbl = guard.get_or_insert_with(|| GdiTable {
            next_id: 0x1000,
            next_dc_id: 0x2000_0000,
            objects: HashMap::new(),
            regions: HashMap::new(),
            mem_dcs: HashMap::new(),
        });
        let id = tbl.next_dc_id;
        tbl.next_dc_id += 1;
        tbl.mem_dcs.insert(id, (None, GdiDcState::default()));
        return id as *mut c_void;
    }
    0x2000_0000usize as *mut c_void
}

extern "win64" fn gdi_create_ic_w(
    _driver: *const u16,
    _dev: *const u16,
    _port: *const u16,
    _dm: *const c_void,
) -> *mut c_void {
    gdi_create_compatible_dc(core::ptr::null_mut())
}

extern "win64" fn gdi_delete_dc(hdc: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let id = hdc as usize;
    if id >= 0x2000_0000
        && let Ok(mut guard) = GDI.lock()
        && let Some(tbl) = guard.as_mut()
    {
        tbl.mem_dcs.remove(&id);
    }
    1
}

pub fn with_mem_dc<F>(hdc: *mut c_void, f: F) -> bool
where
    F: FnOnce(&mut GdiDcState, &mut [u32], u32, u32),
{
    let id = hdc as usize;
    if id < 0x2000_0000 {
        return false;
    }
    if let Ok(mut guard) = GDI.lock()
        && let Some(tbl) = guard.as_mut()
    {
        let bmp_info = tbl
            .mem_dcs
            .get(&id)
            .and_then(|(b, _)| *b)
            .and_then(|bid| tbl.objects.get(&bid).copied());
        if let Some((_, dc)) = tbl.mem_dcs.get_mut(&id) {
            if let Some(GdiObject::Bitmap { w, h, bits, .. }) = bmp_info
                && bits != 0
                && w > 0
                && h > 0
            {
                let slice = unsafe {
                    core::slice::from_raw_parts_mut(
                        bits as *mut u32,
                        (w as usize).saturating_mul(h as usize),
                    )
                };
                f(dc, slice, w, h);
            } else {
                let mut dummy = [0u32; 1];
                f(dc, &mut dummy, 0, 0);
            }
            return true;
        }
    }
    false
}

pub fn lookup_mem_dc_bitmap(hdc: *mut c_void) -> Option<(u32, u32, bool, usize)> {
    let id = hdc as usize;
    let guard = GDI.lock().ok()?;
    let tbl = guard.as_ref()?;
    let bmp_id = tbl.mem_dcs.get(&id)?.0?;
    match tbl.objects.get(&bmp_id).copied() {
        Some(GdiObject::Bitmap {
            w,
            h,
            top_down,
            bits,
        }) if bits != 0 => Some((w, h, top_down, bits)),
        _ => None,
    }
}

extern "win64" fn gdi_create_compatible_bitmap(
    _hdc: *mut c_void,
    w_in: i32,
    h_in: i32,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let w = w_in.clamp(1, 8192) as u32;
    let h = h_in.clamp(1, 8192) as u32;
    let bytes = (w as usize) * (h as usize) * 4;
    let buf = crate::runtime::heap_alloc(bytes, true);
    alloc_obj(GdiObject::Bitmap {
        w,
        h,
        top_down: true,
        bits: buf as usize,
    })
}

extern "win64" fn gdi_create_bitmap(
    w_in: i32,
    h_in: i32,
    _planes: u32,
    _bpp: u32,
    _bits: *const c_void,
) -> *mut c_void {
    gdi_create_compatible_bitmap(core::ptr::null_mut(), w_in, h_in)
}

#[allow(clippy::too_many_arguments)]
pub fn blit_bgra_to_hwnd(
    hdc_dst: *mut c_void,
    dx: i32,
    dy: i32,
    dw: i32,
    dh: i32,
    src_bits: *const u32,
    sw: u32,
    sh: u32,
    sx: i32,
    sy: i32,
    src_w: i32,
    src_h: i32,
    top_down: bool,
) {
    if src_bits.is_null() || sw == 0 || sh == 0 || dw <= 0 || dh <= 0 || src_w <= 0 || src_h <= 0 {
        return;
    }
    let src_slice =
        unsafe { core::slice::from_raw_parts(src_bits, (sw as usize).saturating_mul(sh as usize)) };
    let mut painted = false;
    let blit_into = |dst_pixels: &mut [u32],
                     dst_w: u32,
                     dst_h: u32,
                     off_x: i32,
                     off_y: i32,
                     dst_top_down: bool,
                     painted: &mut bool| {
        let dw_u = dw as usize;
        let dh_u = dh as usize;
        let eff_dx = dx + off_x;
        let eff_dy = dy + off_y;
        for row in 0..dh_u {
            let ty = eff_dy + row as i32;
            if ty < 0 || ty >= dst_h as i32 {
                continue;
            }
            let sy_rel = if dh == src_h {
                row as i32
            } else {
                ((row as i64) * (src_h as i64) / (dh as i64)) as i32
            };
            let srow = sy + sy_rel;
            if srow < 0 || srow >= sh as i32 {
                continue;
            }
            let mem_row = if top_down {
                srow as usize
            } else {
                (sh as usize - 1).saturating_sub(srow as usize)
            };
            let dst_mem_row = if dst_top_down {
                ty as usize
            } else {
                (dst_h as usize - 1).saturating_sub(ty as usize)
            };
            let d_row_off = dst_mem_row * (dst_w as usize);
            let s_row_off = mem_row * (sw as usize);
            if dw == src_w && eff_dx >= 0 && sx >= 0 {
                let avail_d = (dst_w as usize).saturating_sub(eff_dx as usize);
                let avail_s = (sw as usize).saturating_sub(sx as usize);
                let n = dw_u.min(avail_d).min(avail_s);
                let s0 = s_row_off + sx as usize;
                let d0 = d_row_off + eff_dx as usize;
                if s0 + n <= src_slice.len() && d0 + n <= dst_pixels.len() {
                    for i in 0..n {
                        dst_pixels[d0 + i] = src_slice[s0 + i] | 0xFF00_0000;
                    }
                    *painted = true;
                }
            } else {
                for col in 0..dw_u {
                    let tx = eff_dx + col as i32;
                    if tx < 0 || tx >= dst_w as i32 {
                        continue;
                    }
                    let sx_rel = ((col as i64) * (src_w as i64) / (dw as i64)) as i32;
                    let scol = sx + sx_rel;
                    if scol < 0 || scol >= sw as i32 {
                        continue;
                    }
                    let si = s_row_off + scol as usize;
                    let di = d_row_off + tx as usize;
                    if si < src_slice.len() && di < dst_pixels.len() {
                        dst_pixels[di] = src_slice[si] | 0xFF00_0000;
                        *painted = true;
                    }
                }
            }
        }
    };
    if with_mem_dc(hdc_dst, |_dc, dst_pixels, dst_w, dst_h| {
        blit_into(dst_pixels, dst_w, dst_h, 0, 0, true, &mut painted);
    }) {
        return;
    }
    with_window_dc_offset(hdc_dst, |_dc, dst_pixels, dst_w, dst_h, ox, oy| {
        blit_into(dst_pixels, dst_w, dst_h, ox, oy, true, &mut painted);
    });
    if painted {
        static BLIT_LOG_COUNT: core::sync::atomic::AtomicU32 =
            core::sync::atomic::AtomicU32::new(0);
        if crate::runtime::TRACE_SYSCALLS.load(core::sync::atomic::Ordering::Relaxed) != 0
            && BLIT_LOG_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 6
        {
            eprintln!(
                "[glassbone-gdi] Blit(HWND=0x{:x}, dst=({dx},{dy} {dw}x{dh}), src=({sw}x{sh}))",
                hdc_dst as usize
            );
        }
        present_hwnd_now(hdc_dst as usize);
    }
}

extern "win64" fn gdi_bit_blt(
    hdc_dst: *mut c_void,
    dx: i32,
    dy: i32,
    w: i32,
    h: i32,
    hdc_src: *mut c_void,
    sx: i32,
    sy: i32,
    _rop: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if let Some((sw, sh, top_down, bits)) = lookup_mem_dc_bitmap(hdc_src) {
        blit_bgra_to_hwnd(
            hdc_dst,
            dx,
            dy,
            w,
            h,
            bits as *const u32,
            sw,
            sh,
            sx,
            sy,
            w,
            h,
            top_down,
        );
    }
    1
}

extern "win64" fn gdi_stretch_blt(
    hdc_dst: *mut c_void,
    dx: i32,
    dy: i32,
    dw: i32,
    dh: i32,
    hdc_src: *mut c_void,
    sx: i32,
    sy: i32,
    sw_in: i32,
    sh_in: i32,
    _rop: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if let Some((sw, sh, top_down, bits)) = lookup_mem_dc_bitmap(hdc_src) {
        blit_bgra_to_hwnd(
            hdc_dst,
            dx,
            dy,
            dw,
            dh,
            bits as *const u32,
            sw,
            sh,
            sx,
            sy,
            sw_in,
            sh_in,
            top_down,
        );
    }
    1
}

unsafe extern "win64" fn gdi_stretch_dibits(
    hdc_dst: *mut c_void,
    dx: i32,
    dy: i32,
    dw: i32,
    dh: i32,
    sx: i32,
    sy: i32,
    sw_in: i32,
    sh_in: i32,
    lp_bits: *const c_void,
    lpbmi: *const u8,
    _usage: u32,
    _rop: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if lp_bits.is_null() || lpbmi.is_null() {
        return 0;
    }
    let bw = i32::from_le_bytes(unsafe { *(lpbmi.add(4) as *const [u8; 4]) }).unsigned_abs();
    let bh_raw = i32::from_le_bytes(unsafe { *(lpbmi.add(8) as *const [u8; 4]) });
    let bh = bh_raw.unsigned_abs();
    let top_down = bh_raw < 0;
    let bpp = u16::from_le_bytes(unsafe { *(lpbmi.add(14) as *const [u8; 2]) });
    if bpp == 32 && bw > 0 && bh > 0 && bw <= 8192 && bh <= 8192 {
        blit_bgra_to_hwnd(
            hdc_dst,
            dx,
            dy,
            dw,
            dh,
            lp_bits as *const u32,
            bw,
            bh,
            sx,
            sy,
            sw_in,
            sh_in,
            top_down,
        );
    }
    sh_in.max(0)
}

unsafe extern "win64" fn gdi_set_dibits_to_device(
    hdc_dst: *mut c_void,
    dx: i32,
    dy: i32,
    w: u32,
    h: u32,
    sx: i32,
    sy: i32,
    _start_scan: u32,
    _c_lines: u32,
    lp_bits: *const c_void,
    lpbmi: *const u8,
    usage: u32,
) -> i32 {
    unsafe {
        gdi_stretch_dibits(
            hdc_dst,
            dx,
            dy,
            w as i32,
            h as i32,
            sx,
            sy,
            w as i32,
            h as i32,
            lp_bits,
            lpbmi,
            usage,
            0x00CC_0020,
        )
    }
}

unsafe extern "win64" fn gdi_create_dib_section(
    _hdc: *mut c_void,
    bmi: *const u8,
    _usage: u32,
    ppv_bits: *mut *mut c_void,
    sec: *mut c_void,
    off: u32,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let (w, h, top_down) = if !bmi.is_null() {
        let bw = i32::from_le_bytes(unsafe { *(bmi.add(4) as *const [u8; 4]) }).unsigned_abs();
        let bh_raw = i32::from_le_bytes(unsafe { *(bmi.add(8) as *const [u8; 4]) });
        let bh = bh_raw.unsigned_abs();
        (bw.clamp(1, 8192), bh.clamp(1, 8192), bh_raw < 0)
    } else {
        (64, 64, true)
    };
    let bytes = (w as usize) * (h as usize) * 4;
    let buf = if !sec.is_null() {
        crate::nt_syscalls::map_section_for_dib(sec as u64, off as usize, bytes)
            .unwrap_or_else(|| crate::runtime::heap_alloc(bytes, true))
    } else if crate::runtime::WOW64_MODE.load(core::sync::atomic::Ordering::Relaxed) != 0 {
        crate::runtime::alloc_low32_pages(
            bytes.max(4096),
            0,
            crate::runtime::PROT_READ | crate::runtime::PROT_WRITE,
        )
        .map(|p| p as *mut c_void)
        .unwrap_or_else(|| crate::runtime::heap_alloc(bytes, true))
    } else {
        crate::runtime::heap_alloc(bytes, true)
    };
    if !ppv_bits.is_null() {
        unsafe { *ppv_bits = buf };
    }
    static DIB_LOG: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(core::sync::atomic::Ordering::Relaxed) != 0
        && DIB_LOG.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 8
    {
        eprintln!(
            "[glassbone-gdi] CreateDIBSection({w}x{h}, top_down={top_down}, sec=0x{:x}, bits=0x{:x})",
            sec as usize, buf as usize
        );
    }
    alloc_obj(GdiObject::Bitmap {
        w,
        h,
        top_down,
        bits: buf as usize,
    })
}

unsafe extern "win64" fn gdi_get_text_extent_point32_w(
    _hdc: *mut c_void,
    text: *const u16,
    len: i32,
    out_sz: *mut i32,
) -> i32 {
    let _g = SudGuard::enter();
    if !out_sz.is_null() {
        let (w, h) = if !text.is_null() && len > 0 {
            let slice = unsafe { core::slice::from_raw_parts(text, (len as usize).min(4096)) };
            let s = String::from_utf16_lossy(slice);
            fonts::measure_text_aa(&s, 14, false).unwrap_or((len * 8, 16))
        } else {
            (0, 16)
        };
        unsafe {
            *out_sz = w;
            *out_sz.add(1) = h;
        }
    }
    1
}

unsafe extern "win64" fn gdi_add_font_mem(
    pb: *const c_void,
    cb: u32,
    _res: *mut c_void,
    num_fonts: *mut u32,
) -> *mut c_void {
    let _g = SudGuard::enter();
    if !pb.is_null() && cb > 0 && (cb as usize) < 32 * 1024 * 1024 {
        let bytes = unsafe { core::slice::from_raw_parts(pb as *const u8, cb as usize) };
        let _ = fonts::register_memory_font(bytes);
    }
    if !num_fonts.is_null() {
        unsafe { *num_fonts = 1 };
    }
    0x10FF_0001usize as *mut c_void
}

extern "win64" fn gdi_ret_one(_a: u64) -> i32 {
    1
}

extern "win64" fn gdi_ret_zero(_a: u64) -> i32 {
    0
}

unsafe extern "win64" fn gdi_create_font_indirect_w(lf: *const u8) -> *mut c_void {
    let _g = SudGuard::enter();
    let (px_height, bold) = if !lf.is_null() {
        let h = i32::from_le_bytes(unsafe { *(lf as *const [u8; 4]) }).unsigned_abs();
        let w = i32::from_le_bytes(unsafe { *(lf.add(16) as *const [u8; 4]) });
        (h.clamp(11, 72), w >= 600)
    } else {
        (14, false)
    };
    alloc_obj(GdiObject::Font { px_height, bold })
}

unsafe extern "win64" fn gdi_get_text_metrics_w(_hdc: *mut c_void, tm: *mut u8) -> i32 {
    if tm.is_null() {
        return 0;
    }
    unsafe {
        core::ptr::write_bytes(tm, 0, 60);
        // tmHeight=16, tmAscent=13, tmDescent=3, tmAveCharWidth=8, tmMaxCharWidth=16
        core::ptr::copy_nonoverlapping(16i32.to_le_bytes().as_ptr(), tm, 4);
        core::ptr::copy_nonoverlapping(13i32.to_le_bytes().as_ptr(), tm.add(4), 4);
        core::ptr::copy_nonoverlapping(3i32.to_le_bytes().as_ptr(), tm.add(8), 4);
        core::ptr::copy_nonoverlapping(8i32.to_le_bytes().as_ptr(), tm.add(20), 4);
        core::ptr::copy_nonoverlapping(16i32.to_le_bytes().as_ptr(), tm.add(24), 4);
    }
    1
}

unsafe extern "win64" fn gdi_get_text_extent_point32_a(
    _hdc: *mut c_void,
    text: *const u8,
    len: i32,
    out_sz: *mut i32,
) -> i32 {
    let _g = SudGuard::enter();
    if !out_sz.is_null() {
        let (w, h) = if !text.is_null() && len > 0 {
            let slice = unsafe { core::slice::from_raw_parts(text, (len as usize).min(4096)) };
            let s = String::from_utf8_lossy(slice);
            fonts::measure_text_aa(&s, 14, false).unwrap_or((len * 8, 16))
        } else {
            (0, 16)
        };
        unsafe {
            *out_sz = w;
            *out_sz.add(1) = h;
        }
    }
    1
}

extern "win64" fn gdi_get_object_w(obj: *mut c_void, cb: i32, buf: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    let Some(gobj) = lookup_obj(obj) else {
        return 0;
    };
    match gobj {
        GdiObject::Bitmap { w, h, bits, .. } => {
            // BITMAP (x64): 32 bytes:
            // +0 bmType(4), +4 bmWidth(4), +8 bmHeight(4), +12 bmWidthBytes(4),
            // +16 bmPlanes(2), +18 bmBitsPixel(2), +24 bmBits(8)
            if buf.is_null() {
                return 32;
            }
            if cb < 32 {
                return 0;
            }
            unsafe {
                core::ptr::write_bytes(buf, 0, 32);
                core::ptr::copy_nonoverlapping((w as i32).to_le_bytes().as_ptr(), buf.add(4), 4);
                core::ptr::copy_nonoverlapping((h as i32).to_le_bytes().as_ptr(), buf.add(8), 4);
                core::ptr::copy_nonoverlapping(
                    ((w * 4) as i32).to_le_bytes().as_ptr(),
                    buf.add(12),
                    4,
                );
                core::ptr::copy_nonoverlapping(1u16.to_le_bytes().as_ptr(), buf.add(16), 2);
                core::ptr::copy_nonoverlapping(32u16.to_le_bytes().as_ptr(), buf.add(18), 2);
                core::ptr::copy_nonoverlapping(
                    (bits as u64).to_le_bytes().as_ptr(),
                    buf.add(24),
                    8,
                );
            }
            32
        }
        _ => 0,
    }
}

extern "win64" fn gdi_create_font_a(
    height: i32,
    width: i32,
    esc: i32,
    orient: i32,
    weight: i32,
    italic: u32,
    underline: u32,
    strike: u32,
    charset: u32,
    out_prec: u32,
    clip_prec: u32,
    qual: u32,
    pitch: u32,
    _face: *const u8,
) -> *mut c_void {
    gdi_create_font_w(
        height,
        width,
        esc,
        orient,
        weight,
        italic,
        underline,
        strike,
        charset,
        out_prec,
        clip_prec,
        qual,
        pitch,
        core::ptr::null(),
    )
}

unsafe extern "win64" fn gdi_ext_text_out_w(
    hdc: *mut c_void,
    x: i32,
    y: i32,
    _opts: u32,
    _lprc: *const WinRect,
    text: *const u16,
    len: u32,
    _dx: *const i32,
) -> i32 {
    unsafe { gdi_text_out_w(hdc, x, y, text, len as i32) }
}

unsafe extern "win64" fn gdi_ext_text_out_a(
    hdc: *mut c_void,
    x: i32,
    y: i32,
    _opts: u32,
    _lprc: *const WinRect,
    text: *const u8,
    len: u32,
    _dx: *const i32,
) -> i32 {
    unsafe { gdi_text_out_a(hdc, x, y, text, len as i32) }
}

extern "win64" fn gdi_set_dc_brush_color(hdc: *mut c_void, color: u32) -> u32 {
    let _g = SudGuard::enter();
    let mut prev = 0u32;
    if with_mem_dc(hdc, |dc, _, _, _| {
        prev = dc.brush_color;
        dc.brush_color = color;
    }) {
        return prev;
    }
    with_window_dc(hdc, |dc, _, _, _| {
        prev = dc.brush_color;
        dc.brush_color = color;
    });
    prev
}

unsafe extern "win64" fn gdi_get_clip_box(hdc: *mut c_void, out: *mut WinRect) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return 0;
    }
    let mut dims = (0i32, 0i32);
    if !with_mem_dc(hdc, |_, _, w, h| {
        dims = (w as i32, h as i32);
    }) {
        with_window_dc(hdc, |_, _, w, h| {
            dims = (w as i32, h as i32);
        });
    }
    unsafe {
        *out = WinRect {
            left: 0,
            top: 0,
            right: dims.0.max(320),
            bottom: dims.1.max(200),
        };
    }
    2 // SIMPLEREGION
}

unsafe extern "win64" fn gdi_get_char_abc_widths_w(
    _hdc: *mut c_void,
    first: u32,
    last: u32,
    out: *mut i32,
) -> i32 {
    if out.is_null() || last < first {
        return 0;
    }
    let count = (last - first + 1).min(65536) as usize;
    for i in 0..count {
        unsafe {
            *out.add(i * 3) = 0; // abcA
            *out.add(i * 3 + 1) = 8; // abcB
            *out.add(i * 3 + 2) = 0; // abcC
        }
    }
    1
}

extern "win64" fn gdi_create_dummy_obj() -> *mut c_void {
    let _g = SudGuard::enter();
    alloc_obj(GdiObject::Brush(0))
}

fn norm_rect(l: i32, t: i32, r: i32, b: i32) -> Option<WinRect> {
    let (left, right) = if l <= r { (l, r) } else { (r, l) };
    let (top, bottom) = if t <= b { (t, b) } else { (b, t) };
    if left < right && top < bottom {
        Some(WinRect {
            left,
            top,
            right,
            bottom,
        })
    } else {
        None
    }
}

fn rect_intersect(a: WinRect, b: WinRect) -> Option<WinRect> {
    let l = a.left.max(b.left);
    let t = a.top.max(b.top);
    let r = a.right.min(b.right);
    let bt = a.bottom.min(b.bottom);
    (l < r && t < bt).then_some(WinRect {
        left: l,
        top: t,
        right: r,
        bottom: bt,
    })
}

fn rect_subtract(a: WinRect, b: WinRect, out: &mut Vec<WinRect>) {
    let Some(inter) = rect_intersect(a, b) else {
        out.push(a);
        return;
    };
    if a.top < inter.top {
        out.push(WinRect {
            left: a.left,
            top: a.top,
            right: a.right,
            bottom: inter.top,
        });
    }
    if inter.bottom < a.bottom {
        out.push(WinRect {
            left: a.left,
            top: inter.bottom,
            right: a.right,
            bottom: a.bottom,
        });
    }
    if a.left < inter.left {
        out.push(WinRect {
            left: a.left,
            top: inter.top,
            right: inter.left,
            bottom: inter.bottom,
        });
    }
    if inter.right < a.right {
        out.push(WinRect {
            left: inter.right,
            top: inter.top,
            right: a.right,
            bottom: inter.bottom,
        });
    }
}

fn rgn_diff(a: &[WinRect], b: &[WinRect]) -> Vec<WinRect> {
    let mut cur: Vec<WinRect> = a.to_vec();
    for &sub in b {
        let mut next = Vec::with_capacity(cur.len());
        for r in cur {
            rect_subtract(r, sub, &mut next);
        }
        cur = next;
    }
    cur
}

fn rgn_kind(rects: &[WinRect]) -> i32 {
    match rects.len() {
        0 => 1, // NULLREGION
        1 => 2, // SIMPLEREGION
        _ => 3, // COMPLEXREGION
    }
}

fn alloc_rgn(rects: Vec<WinRect>) -> *mut c_void {
    if let Ok(mut guard) = GDI.lock() {
        let tbl = guard.get_or_insert_with(|| GdiTable {
            next_id: 0x1000,
            next_dc_id: 0x2000_0000,
            objects: HashMap::new(),
            regions: HashMap::new(),
            mem_dcs: HashMap::new(),
        });
        let id = tbl.next_id;
        tbl.next_id += 1;
        tbl.regions.insert(id, rects);
        return id as *mut c_void;
    }
    core::ptr::null_mut()
}

extern "win64" fn gdi_create_rect_rgn(l: i32, t: i32, r: i32, b: i32) -> *mut c_void {
    let _g = SudGuard::enter();
    let rects = norm_rect(l, t, r, b).into_iter().collect();
    alloc_rgn(rects)
}

unsafe extern "win64" fn gdi_create_rect_rgn_indirect(rc: *const WinRect) -> *mut c_void {
    let _g = SudGuard::enter();
    if rc.is_null() {
        return alloc_rgn(Vec::new());
    }
    let r = unsafe { *rc };
    let rects = norm_rect(r.left, r.top, r.right, r.bottom)
        .into_iter()
        .collect();
    alloc_rgn(rects)
}

extern "win64" fn gdi_set_rect_rgn(hrgn: *mut c_void, l: i32, t: i32, r: i32, b: i32) -> i32 {
    let _g = SudGuard::enter();
    let rects: Vec<WinRect> = norm_rect(l, t, r, b).into_iter().collect();
    if let Ok(mut guard) = GDI.lock()
        && let Some(tbl) = guard.as_mut()
    {
        tbl.regions.insert(hrgn as usize, rects);
        return 1;
    }
    0
}

extern "win64" fn gdi_combine_rgn(
    dst: *mut c_void,
    src1: *mut c_void,
    src2: *mut c_void,
    mode: i32,
) -> i32 {
    let _g = SudGuard::enter();
    if let Ok(mut guard) = GDI.lock()
        && let Some(tbl) = guard.as_mut()
    {
        let r1 = tbl
            .regions
            .get(&(src1 as usize))
            .cloned()
            .unwrap_or_default();
        let r2 = tbl
            .regions
            .get(&(src2 as usize))
            .cloned()
            .unwrap_or_default();
        let res = match mode {
            1 => {
                // RGN_AND
                let mut out = Vec::new();
                for &a in &r1 {
                    for &b in &r2 {
                        if let Some(i) = rect_intersect(a, b) {
                            out.push(i);
                        }
                    }
                }
                out
            }
            2 => {
                // RGN_OR
                let mut out = r1;
                out.extend_from_slice(&r2);
                out
            }
            3 => {
                // RGN_XOR
                let mut out = rgn_diff(&r1, &r2);
                out.extend(rgn_diff(&r2, &r1));
                out
            }
            4 => rgn_diff(&r1, &r2), // RGN_DIFF
            5 => r1,                 // RGN_COPY
            _ => r1,
        };
        let kind = rgn_kind(&res);
        tbl.regions.insert(dst as usize, res);
        return kind;
    }
    0
}

extern "win64" fn gdi_pt_in_region(hrgn: *mut c_void, x: i32, y: i32) -> i32 {
    let _g = SudGuard::enter();
    if let Ok(guard) = GDI.lock()
        && let Some(tbl) = guard.as_ref()
        && let Some(rects) = tbl.regions.get(&(hrgn as usize))
    {
        for r in rects {
            if x >= r.left && x < r.right && y >= r.top && y < r.bottom {
                return 1;
            }
        }
    }
    0
}

unsafe extern "win64" fn gdi_rect_in_region(hrgn: *mut c_void, rc: *const WinRect) -> i32 {
    let _g = SudGuard::enter();
    if rc.is_null() {
        return 0;
    }
    let query = unsafe { *rc };
    if let Ok(guard) = GDI.lock()
        && let Some(tbl) = guard.as_ref()
        && let Some(rects) = tbl.regions.get(&(hrgn as usize))
    {
        for &r in rects {
            if rect_intersect(r, query).is_some() {
                return 1;
            }
        }
    }
    0
}

extern "win64" fn gdi_offset_rgn(hrgn: *mut c_void, dx: i32, dy: i32) -> i32 {
    let _g = SudGuard::enter();
    if let Ok(mut guard) = GDI.lock()
        && let Some(tbl) = guard.as_mut()
        && let Some(rects) = tbl.regions.get_mut(&(hrgn as usize))
    {
        for r in rects.iter_mut() {
            r.left += dx;
            r.right += dx;
            r.top += dy;
            r.bottom += dy;
        }
        return rgn_kind(rects);
    }
    0
}

unsafe extern "win64" fn gdi_get_rgn_box(hrgn: *mut c_void, out: *mut WinRect) -> i32 {
    let _g = SudGuard::enter();
    if let Ok(guard) = GDI.lock()
        && let Some(tbl) = guard.as_ref()
        && let Some(rects) = tbl.regions.get(&(hrgn as usize))
    {
        if rects.is_empty() {
            if !out.is_null() {
                unsafe {
                    *out = WinRect {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    };
                }
            }
            return 1; // NULLREGION
        }
        let mut bbox = rects[0];
        for &r in &rects[1..] {
            bbox.left = bbox.left.min(r.left);
            bbox.top = bbox.top.min(r.top);
            bbox.right = bbox.right.max(r.right);
            bbox.bottom = bbox.bottom.max(r.bottom);
        }
        if !out.is_null() {
            unsafe { *out = bbox };
        }
        return rgn_kind(rects);
    }
    0
}

unsafe extern "win64" fn gdi_choose_pixel_format(_hdc: *mut c_void, _ppfd: *const u8) -> i32 {
    let _g = SudGuard::enter();
    1
}

unsafe extern "win64" fn gdi_set_pixel_format(
    _hdc: *mut c_void,
    format: i32,
    _ppfd: *const u8,
) -> i32 {
    let _g = SudGuard::enter();
    if format >= 1 { 1 } else { 0 }
}

unsafe extern "win64" fn gdi_get_pixel_format(_hdc: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    1
}

unsafe extern "win64" fn gdi_describe_pixel_format(
    _hdc: *mut c_void,
    _i_pixel_format: i32,
    n_bytes: u32,
    ppfd: *mut u8,
) -> i32 {
    let _g = SudGuard::enter();
    if !ppfd.is_null() && n_bytes >= 40 {
        unsafe {
            core::ptr::write_bytes(ppfd, 0, 40);
            // PIXELFORMATDESCRIPTOR (40 bytes, identical on x86 & x64):
            // +0 nSize=40, +2 nVersion=1, +4 dwFlags=PFD_DOUBLEBUFFER|PFD_DRAW_TO_WINDOW|PFD_SUPPORT_OPENGL (0x25)
            // +8 iPixelType=0 (RGBA), +9 cColorBits=32, +10 cRedBits=8, +12 cGreenBits=8, +13 cGreenShift=8,
            // +14 cBlueBits=8, +15 cBlueShift=16, +16 cAlphaBits=8, +17 cAlphaShift=24,
            // +23 cDepthBits=24, +24 cStencilBits=8
            core::ptr::copy_nonoverlapping(40u16.to_le_bytes().as_ptr(), ppfd, 2);
            core::ptr::copy_nonoverlapping(1u16.to_le_bytes().as_ptr(), ppfd.add(2), 2);
            core::ptr::copy_nonoverlapping(0x0000_0025u32.to_le_bytes().as_ptr(), ppfd.add(4), 4);
            *ppfd.add(8) = 0; // PFD_TYPE_RGBA
            *ppfd.add(9) = 32; // cColorBits
            *ppfd.add(10) = 8; // cRedBits
            *ppfd.add(11) = 0; // cRedShift
            *ppfd.add(12) = 8; // cGreenBits
            *ppfd.add(13) = 8; // cGreenShift
            *ppfd.add(14) = 8; // cBlueBits
            *ppfd.add(15) = 16; // cBlueShift
            *ppfd.add(16) = 8; // cAlphaBits
            *ppfd.add(17) = 24; // cAlphaShift
            *ppfd.add(23) = 24; // cDepthBits
            *ppfd.add(24) = 8; // cStencilBits
        }
    }
    1
}

unsafe extern "win64" fn gdi_swap_buffers(hdc: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    crate::opengl32::swap_buffers(hdc as usize)
}

unsafe extern "win64" fn gdi_get_device_gamma_ramp(_hdc: *mut c_void, ramp: *mut u16) -> i32 {
    let _g = SudGuard::enter();
    if ramp.is_null() {
        return 0;
    }
    unsafe {
        for ch in 0..3usize {
            for i in 0..256usize {
                *ramp.add(ch * 256 + i) = (i * 257) as u16;
            }
        }
    }
    1
}

unsafe extern "win64" fn gdi_set_device_gamma_ramp(_hdc: *mut c_void, _ramp: *const u16) -> i32 {
    let _g = SudGuard::enter();
    1
}

unsafe extern "win64" fn gdi_create_font_indirect_a(lf: *const u8) -> *mut c_void {
    let _g = SudGuard::enter();
    let (px_height, bold) = if !lf.is_null() {
        let h = i32::from_le_bytes(unsafe { *(lf as *const [u8; 4]) }).unsigned_abs();
        let w = i32::from_le_bytes(unsafe { *(lf.add(16) as *const [u8; 4]) });
        (h.clamp(8, 96), w >= 600)
    } else {
        (14, false)
    };
    alloc_obj(GdiObject::Font { px_height, bold })
}

pub fn resolve_gdi32_shim(dll: &str, sym: &str) -> Option<u64> {
    if dll.eq_ignore_ascii_case("MSIMG32.dll") {
        let addr: usize = match sym {
            "AlphaBlend" | "TransparentBlt" => gdi_stretch_blt as *const () as usize,
            "GradientFill" => gdi_ret_one as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }
    if !dll.eq_ignore_ascii_case("GDI32.dll") {
        return None;
    }
    let addr: usize = match sym {
        "CreateSolidBrush" => gdi_create_solid_brush as *const () as usize,
        "CreatePen" => gdi_create_pen as *const () as usize,
        "CreateFontW" => gdi_create_font_w as *const () as usize,
        "CreateFontA" => gdi_create_font_a as *const () as usize,
        "CreateFontIndirectW" => gdi_create_font_indirect_w as *const () as usize,
        "CreateFontIndirectA" => gdi_create_font_indirect_a as *const () as usize,
        "GetStockObject" => gdi_get_stock_object as *const () as usize,
        "GetDeviceCaps" => gdi_get_device_caps as *const () as usize,
        "CreateCompatibleDC" | "CreateDCW" | "CreateDCA" => {
            gdi_create_compatible_dc as *const () as usize
        }
        "CreateICW" | "CreateICA" => gdi_create_ic_w as *const () as usize,
        "GdiEntry13" => gdi_ret_one as *const () as usize,
        "DeleteDC" => gdi_delete_dc as *const () as usize,
        "CreateDIBSection" => gdi_create_dib_section as *const () as usize,
        "CreateBitmap" => gdi_create_bitmap as *const () as usize,
        "CreateCompatibleBitmap" => gdi_create_compatible_bitmap as *const () as usize,
        "CreateRectRgn" => gdi_create_rect_rgn as *const () as usize,
        "CreateRectRgnIndirect" => gdi_create_rect_rgn_indirect as *const () as usize,
        "SetRectRgn" => gdi_set_rect_rgn as *const () as usize,
        "CombineRgn" => gdi_combine_rgn as *const () as usize,
        "PtInRegion" => gdi_pt_in_region as *const () as usize,
        "RectInRegion" => gdi_rect_in_region as *const () as usize,
        "OffsetRgn" => gdi_offset_rgn as *const () as usize,
        "GetRgnBox" => gdi_get_rgn_box as *const () as usize,
        "GetCurrentObject" => gdi_create_dummy_obj as *const () as usize,
        "GetTextExtentPoint32W" => gdi_get_text_extent_point32_w as *const () as usize,
        "GetTextExtentPoint32A" => gdi_get_text_extent_point32_a as *const () as usize,
        "GetTextMetricsW" | "GetTextMetricsA" => gdi_get_text_metrics_w as *const () as usize,
        "GetCharABCWidthsW" => gdi_get_char_abc_widths_w as *const () as usize,
        "GetClipBox" => gdi_get_clip_box as *const () as usize,
        "SetDCBrushColor" => gdi_set_dc_brush_color as *const () as usize,
        "ExtTextOutW" => gdi_ext_text_out_w as *const () as usize,
        "ExtTextOutA" => gdi_ext_text_out_a as *const () as usize,
        "AddFontMemResourceEx" => gdi_add_font_mem as *const () as usize,
        "BitBlt" => gdi_bit_blt as *const () as usize,
        "StretchBlt" | "GdiAlphaBlend" | "GdiTransparentBlt" => {
            gdi_stretch_blt as *const () as usize
        }
        "GdiGradientFill" => gdi_ret_one as *const () as usize,
        "StretchDIBits" => gdi_stretch_dibits as *const () as usize,
        "SetDIBitsToDevice" => gdi_set_dibits_to_device as *const () as usize,
        "ChoosePixelFormat" => gdi_choose_pixel_format as *const () as usize,
        "SetPixelFormat" => gdi_set_pixel_format as *const () as usize,
        "GetPixelFormat" => gdi_get_pixel_format as *const () as usize,
        "DescribePixelFormat" => gdi_describe_pixel_format as *const () as usize,
        "SwapBuffers" => gdi_swap_buffers as *const () as usize,
        "GetDeviceGammaRamp" => gdi_get_device_gamma_ramp as *const () as usize,
        "SetDeviceGammaRamp" => gdi_set_device_gamma_ramp as *const () as usize,
        "RemoveFontMemResourceEx"
        | "GdiFlush"
        | "SetBrushOrgEx"
        | "SetViewportOrgEx"
        | "OffsetViewportOrgEx"
        | "GetViewportOrgEx"
        | "SelectClipRgn"
        | "SetMapMode"
        | "MoveToEx"
        | "Polyline"
        | "AddFontResourceA"
        | "AddFontResourceExA"
        | "RemoveFontResourceA"
        | "SetPixel"
        | "SetTextAlign"
        | "SetStretchBltMode"
        | "TranslateCharsetInfo" => gdi_ret_one as *const () as usize,
        "GetObjectA" | "GetObjectW" => gdi_get_object_w as *const () as usize,
        "GetDIBits" | "GetBitmapBits" | "GetICMProfileW" => gdi_ret_zero as *const () as usize,
        "DeleteObject" => gdi_delete_object as *const () as usize,
        "SelectObject" => gdi_select_object as *const () as usize,
        "SetTextColor" => gdi_set_text_color as *const () as usize,
        "SetBkColor" => gdi_set_bk_color as *const () as usize,
        "SetBkMode" => gdi_set_bk_mode as *const () as usize,
        "Rectangle" => gdi_rectangle as *const () as usize,
        "TextOutW" => gdi_text_out_w as *const () as usize,
        "TextOutA" => gdi_text_out_a as *const () as usize,
        _ => return None,
    };
    Some(addr as u64)
}
