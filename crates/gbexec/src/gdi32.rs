//! Clean-room `extern "win64"` `GDI32.dll` software renderer writing directly
//! into Glassbone's Wayland ARGB8888 shared-memory framebuffer.

use crate::fonts;
use crate::runtime::{SudGuard, read_wide_cstr};
use crate::user32::{GdiDcState, with_window_dc};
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
    Pen { color: u32, width: i32 },
    Font { px_height: u32, bold: bool },
}

struct GdiTable {
    next_id: usize,
    objects: HashMap<usize, GdiObject>,
}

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
            objects: HashMap::new(),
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
    }
    1
}

extern "win64" fn gdi_select_object(hdc: *mut c_void, obj: *mut c_void) -> *mut c_void {
    let _g = SudGuard::enter();
    let Some(gobj) = lookup_obj(obj) else {
        return core::ptr::null_mut();
    };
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
    match index {
        88 | 90 => 96, // LOGPIXELSX / LOGPIXELSY (96 DPI = 100% scale)
        12 => 32,      // BITSPIXEL
        14 => 1,       // PLANES
        8 => 1920,     // HORZRES
        10 => 1080,    // VERTRES
        _ => 1,
    }
}

extern "win64" fn gdi_create_compatible_dc(_hdc: *mut c_void) -> *mut c_void {
    0x10000usize as *mut c_void
}

extern "win64" fn gdi_create_ic_w(
    _driver: *const u16,
    _dev: *const u16,
    _port: *const u16,
    _dm: *const c_void,
) -> *mut c_void {
    0x10000usize as *mut c_void
}

extern "win64" fn gdi_delete_dc(_hdc: *mut c_void) -> i32 {
    1
}

unsafe extern "win64" fn gdi_create_dib_section(
    _hdc: *mut c_void,
    bmi: *const u8,
    _usage: u32,
    ppv_bits: *mut *mut c_void,
    _sec: *mut c_void,
    _off: u32,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let (w, h) = if !bmi.is_null() {
        let bw = i32::from_le_bytes(unsafe { *(bmi.add(4) as *const [u8; 4]) }).unsigned_abs();
        let bh = i32::from_le_bytes(unsafe { *(bmi.add(8) as *const [u8; 4]) }).unsigned_abs();
        (bw.clamp(1, 4096), bh.clamp(1, 4096))
    } else {
        (64, 64)
    };
    let bytes = (w as usize) * (h as usize) * 4;
    let buf = crate::runtime::heap_alloc(bytes, true);
    if !ppv_bits.is_null() {
        unsafe { *ppv_bits = buf };
    }
    alloc_obj(GdiObject::Brush(0))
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

extern "win64" fn gdi_create_dummy_obj() -> *mut c_void {
    let _g = SudGuard::enter();
    alloc_obj(GdiObject::Brush(0))
}

pub fn resolve_gdi32_shim(dll: &str, sym: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("GDI32.dll") {
        return None;
    }
    let addr: usize = match sym {
        "CreateSolidBrush" => gdi_create_solid_brush as *const () as usize,
        "CreatePen" => gdi_create_pen as *const () as usize,
        "CreateFontW" => gdi_create_font_w as *const () as usize,
        "CreateFontIndirectW" => gdi_create_font_indirect_w as *const () as usize,
        "GetStockObject" => gdi_get_stock_object as *const () as usize,
        "GetDeviceCaps" => gdi_get_device_caps as *const () as usize,
        "CreateCompatibleDC" | "CreateDCW" => gdi_create_compatible_dc as *const () as usize,
        "CreateICW" => gdi_create_ic_w as *const () as usize,
        "DeleteDC" => gdi_delete_dc as *const () as usize,
        "CreateDIBSection" => gdi_create_dib_section as *const () as usize,
        "CreateBitmap" | "CreateCompatibleBitmap" | "CreateRectRgn" | "GetCurrentObject" => {
            gdi_create_dummy_obj as *const () as usize
        }
        "GetTextExtentPoint32W" => gdi_get_text_extent_point32_w as *const () as usize,
        "GetTextExtentPoint32A" => gdi_get_text_extent_point32_a as *const () as usize,
        "GetTextMetricsW" => gdi_get_text_metrics_w as *const () as usize,
        "AddFontMemResourceEx" => gdi_add_font_mem as *const () as usize,
        "RemoveFontMemResourceEx"
        | "ChoosePixelFormat"
        | "SetPixelFormat"
        | "GetPixelFormat"
        | "DescribePixelFormat"
        | "SwapBuffers"
        | "BitBlt"
        | "StretchBlt"
        | "CombineRgn"
        | "GdiFlush"
        | "SetBrushOrgEx"
        | "SetPixel"
        | "SetTextAlign"
        | "SetStretchBltMode" => gdi_ret_one as *const () as usize,
        "GetObjectA" | "GetDIBits" | "GetBitmapBits" | "GetICMProfileW" => {
            gdi_ret_zero as *const () as usize
        }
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
