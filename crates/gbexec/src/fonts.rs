//! Clean-room anti-aliased TrueType font renderer backed by runtime-loaded
//! `libfreetype.so.6` (`dlopen`), with graceful automatic fallback when
//! FreeType or system TTF fonts are unavailable.

use core::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
use core::ptr;
use std::path::Path;
use std::sync::Mutex;

const RTLD_LAZY: c_int = 1;
const FT_LOAD_RENDER: i32 = 1 << 2;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

type FtInitFn = unsafe extern "C" fn(*mut *mut c_void) -> c_int;
type FtNewFaceFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, c_long, *mut *mut c_void) -> c_int;
type FtNewMemFaceFn =
    unsafe extern "C" fn(*mut c_void, *const u8, c_long, c_long, *mut *mut c_void) -> c_int;
type FtSetPixelSizesFn = unsafe extern "C" fn(*mut c_void, c_uint, c_uint) -> c_int;
type FtLoadCharFn = unsafe extern "C" fn(*mut c_void, c_ulong, i32) -> c_int;

/// Exact FreeType 2 (`libfreetype.so.6`) x86_64 ABI byte offsets.
const FT_FACE_GLYPH_OFF: usize = 152;
const FT_SLOT_ADVANCE_X_OFF: usize = 128;
const FT_SLOT_BITMAP_OFF: usize = 152;
const FT_SLOT_BITMAP_LEFT_OFF: usize = 192;
const FT_SLOT_BITMAP_TOP_OFF: usize = 196;

#[repr(C)]
struct FtBitmap {
    rows: c_uint,
    width: c_uint,
    pitch: c_int,
    _pad0: u32,
    buffer: *const u8,
    num_grays: u16,
    pixel_mode: u8,
    palette_mode: u8,
    palette: *mut c_void,
}

struct FontEngine {
    lib: *mut c_void,
    face_regular: *mut c_void,
    face_bold: *mut c_void,
    new_mem_face: FtNewMemFaceFn,
    set_pixel_sizes: FtSetPixelSizesFn,
    load_char: FtLoadCharFn,
    mem_fonts: Vec<Vec<u8>>,
}

unsafe impl Send for FontEngine {}

enum EngineState {
    Uninitialized,
    Available(FontEngine),
    Unavailable,
}

static FONT_ENGINE: Mutex<EngineState> = Mutex::new(EngineState::Uninitialized);

const REGULAR_CANDIDATES: &[&str] = &[
    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/gnu-free/FreeSans.ttf",
];

const BOLD_CANDIDATES: &[&str] = &[
    "/usr/share/fonts/noto/NotoSans-Bold.ttf",
    "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
];

fn load_symbol<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
    let ptr = unsafe { dlsym(handle, name.as_ptr() as *const c_char) };
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { core::mem::transmute_copy(&ptr) })
    }
}

fn try_init_engine() -> Option<FontEngine> {
    let handle = unsafe { dlopen(c"libfreetype.so.6".as_ptr(), RTLD_LAZY) };
    if handle.is_null() {
        return None;
    }

    let init_fn: FtInitFn = load_symbol(handle, b"FT_Init_FreeType\0")?;
    let new_face: FtNewFaceFn = load_symbol(handle, b"FT_New_Face\0")?;
    let new_mem_face: FtNewMemFaceFn = load_symbol(handle, b"FT_New_Memory_Face\0")?;
    let set_pixel_sizes: FtSetPixelSizesFn = load_symbol(handle, b"FT_Set_Pixel_Sizes\0")?;
    let load_char: FtLoadCharFn = load_symbol(handle, b"FT_Load_Char\0")?;

    let mut lib: *mut c_void = ptr::null_mut();
    if unsafe { init_fn(&mut lib) } != 0 || lib.is_null() {
        return None;
    }

    let open_face = |candidates: &[&str]| -> *mut c_void {
        for &path in candidates {
            if !Path::new(path).exists() {
                continue;
            }
            let mut cpath = path.as_bytes().to_vec();
            cpath.push(0);
            let mut face: *mut c_void = ptr::null_mut();
            if unsafe { new_face(lib, cpath.as_ptr() as *const c_char, 0, &mut face) } == 0
                && !face.is_null()
            {
                return face;
            }
        }
        ptr::null_mut()
    };

    let face_regular = open_face(REGULAR_CANDIDATES);
    if face_regular.is_null() {
        return None;
    }
    let face_bold = open_face(BOLD_CANDIDATES);

    Some(FontEngine {
        lib,
        face_regular,
        face_bold: if face_bold.is_null() {
            face_regular
        } else {
            face_bold
        },
        new_mem_face,
        set_pixel_sizes,
        load_char,
        mem_fonts: Vec::new(),
    })
}

fn with_engine<R>(f: impl FnOnce(&mut FontEngine) -> R) -> Option<R> {
    let mut guard = FONT_ENGINE.lock().ok()?;
    if matches!(*guard, EngineState::Uninitialized) {
        *guard = match try_init_engine() {
            Some(eng) => EngineState::Available(eng),
            None => EngineState::Unavailable,
        };
    }
    match &mut *guard {
        EngineState::Available(eng) => Some(f(eng)),
        _ => None,
    }
}

/// Register an in-memory TrueType font (from `GDI32!AddFontMemResourceEx`).
pub fn register_memory_font(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    with_engine(|eng| {
        let owned = bytes.to_vec();
        let mut face: *mut c_void = ptr::null_mut();
        let rc = unsafe {
            (eng.new_mem_face)(eng.lib, owned.as_ptr(), owned.len() as c_long, 0, &mut face)
        };
        if rc == 0 && !face.is_null() {
            eng.mem_fonts.push(owned);
            true
        } else {
            false
        }
    })
    .unwrap_or(false)
}

#[inline]
fn blend_xrgb(bg: u32, fg: u32, alpha: u32) -> u32 {
    if alpha == 0 {
        return bg;
    }
    if alpha >= 255 {
        return fg | 0xFF00_0000;
    }
    let inv = 255 - alpha;
    let br = (bg >> 16) & 0xFF;
    let bg_g = (bg >> 8) & 0xFF;
    let bb = bg & 0xFF;
    let fr = (fg >> 16) & 0xFF;
    let fg_g = (fg >> 8) & 0xFF;
    let fb = fg & 0xFF;
    let r = (fr * alpha + br * inv + 127) / 255;
    let g = (fg_g * alpha + bg_g * inv + 127) / 255;
    let b = (fb * alpha + bb * inv + 127) / 255;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

/// Render crisp anti-aliased TrueType text directly into an `XRGB8888` framebuffer.
/// Returns `true` if FreeType rendered the text, or `false` to fall back to bitmap font.
#[allow(clippy::too_many_arguments)]
pub fn draw_text_aa(
    pixels: &mut [u32],
    w: u32,
    h: u32,
    x: i32,
    y: i32,
    text: &str,
    fg_xrgb: u32,
    px_height: u32,
    bold: bool,
) -> bool {
    with_engine(|eng| {
        let face = if bold {
            eng.face_bold
        } else {
            eng.face_regular
        };
        let px = px_height.clamp(10, 96);
        if unsafe { (eng.set_pixel_sizes)(face, 0, px) } != 0 {
            return false;
        }
        let baseline = y + ((px as i32) * 4) / 5;
        let stride = w as usize;
        let mut pen_x = x;

        for ch in text.chars() {
            if ch == '\n' || ch == '\r' {
                continue;
            }
            if unsafe { (eng.load_char)(face, ch as c_ulong, FT_LOAD_RENDER) } != 0 {
                pen_x += (px as i32) / 2;
                continue;
            }
            let slot_ptr =
                unsafe { *(face.cast::<u8>().add(FT_FACE_GLYPH_OFF) as *const *const u8) };
            if slot_ptr.is_null() {
                continue;
            }
            let bm = unsafe { &*(slot_ptr.add(FT_SLOT_BITMAP_OFF) as *const FtBitmap) };
            let bm_left = unsafe { *(slot_ptr.add(FT_SLOT_BITMAP_LEFT_OFF) as *const c_int) };
            let bm_top = unsafe { *(slot_ptr.add(FT_SLOT_BITMAP_TOP_OFF) as *const c_int) };
            let adv_x = unsafe { *(slot_ptr.add(FT_SLOT_ADVANCE_X_OFF) as *const c_long) };
            if !bm.buffer.is_null() && bm.width > 0 && bm.rows > 0 {
                let gx0 = pen_x + bm_left;
                let gy0 = baseline - bm_top;
                let pitch = bm.pitch;
                for row in 0..bm.rows as i32 {
                    let py = gy0 + row;
                    if py < 0 || py >= h as i32 {
                        continue;
                    }
                    let row_ptr = if pitch >= 0 {
                        unsafe { bm.buffer.add((row as usize) * (pitch as usize)) }
                    } else {
                        unsafe {
                            bm.buffer
                                .add(((bm.rows as i32 - 1 - row) as usize) * ((-pitch) as usize))
                        }
                    };
                    for col in 0..bm.width as i32 {
                        let px_x = gx0 + col;
                        if px_x < 0 || px_x >= w as i32 {
                            continue;
                        }
                        let alpha = unsafe { *row_ptr.add(col as usize) } as u32;
                        if alpha > 0 {
                            let idx = (py as usize) * stride + (px_x as usize);
                            if idx < pixels.len() {
                                pixels[idx] = blend_xrgb(pixels[idx], fg_xrgb, alpha);
                            }
                        }
                    }
                }
            }
            pen_x += (adv_x >> 6) as i32;
        }
        true
    })
    .unwrap_or(false)
}

/// Measure rendered TrueType pixel dimensions `(width, height)` for `GetTextExtentPoint32W`.
pub fn measure_text_aa(text: &str, px_height: u32, bold: bool) -> Option<(i32, i32)> {
    with_engine(|eng| {
        let face = if bold {
            eng.face_bold
        } else {
            eng.face_regular
        };
        let px = px_height.clamp(10, 96);
        if unsafe { (eng.set_pixel_sizes)(face, 0, px) } != 0 {
            return (text.len() as i32 * 8, px as i32);
        }
        let mut width = 0i32;
        for ch in text.chars() {
            if unsafe { (eng.load_char)(face, ch as c_ulong, 0) } != 0 {
                width += (px as i32) / 2;
                continue;
            }
            let slot_ptr =
                unsafe { *(face.cast::<u8>().add(FT_FACE_GLYPH_OFF) as *const *const u8) };
            if !slot_ptr.is_null() {
                let adv_x = unsafe { *(slot_ptr.add(FT_SLOT_ADVANCE_X_OFF) as *const c_long) };
                width += (adv_x >> 6) as i32;
            }
        }
        (width, (px as i32) + 2)
    })
}
