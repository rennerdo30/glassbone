//! Anti-aliased text through a runtime-loaded FreeType (`libfreetype.so.6`,
//! `dlopen`), with a per-(face, size, char) glyph cache. Picks Inter for UI text
//! and JetBrains Mono for logs when installed, falling back to Noto/DejaVu.

use crate::sys;
use crate::{log_error, log_info};
use core::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
use std::collections::HashMap;
use std::path::Path;

const FT_LOAD_RENDER: i32 = 1 << 2;
const FT_LOAD_TARGET_LIGHT: i32 = 1 << 16;
const MIN_PX: u32 = 6;
const MAX_PX: u32 = 160;
const SUBPIXEL_UNITS: f32 = 64.0;

// FreeType 2 x86_64 ABI offsets (FT_FaceRec / FT_GlyphSlotRec / FT_SizeRec).
const FACE_NUM_FACES: usize = 0;
const FACE_FAMILY_NAME: usize = 40;
const FACE_STYLE_NAME: usize = 48;
const FACE_GLYPH: usize = 152;
const FACE_SIZE: usize = 160;
const SIZE_METRICS_ASCENDER: usize = 48;
const SIZE_METRICS_DESCENDER: usize = 56;
const SLOT_ADVANCE_X: usize = 128;
const SLOT_BITMAP: usize = 152;
const SLOT_BITMAP_LEFT: usize = 192;
const SLOT_BITMAP_TOP: usize = 196;

type FtInit = unsafe extern "C" fn(*mut *mut c_void) -> c_int;
type FtNewFace =
    unsafe extern "C" fn(*mut c_void, *const c_char, c_long, *mut *mut c_void) -> c_int;
type FtDoneFace = unsafe extern "C" fn(*mut c_void) -> c_int;
type FtSetPixelSizes = unsafe extern "C" fn(*mut c_void, c_uint, c_uint) -> c_int;
type FtLoadChar = unsafe extern "C" fn(*mut c_void, c_ulong, i32) -> c_int;
type FtGetCharIndex = unsafe extern "C" fn(*mut c_void, c_ulong) -> c_uint;

#[repr(C)]
struct FtBitmap {
    rows: c_uint,
    width: c_uint,
    pitch: c_int,
    buffer: *const u8,
    num_grays: u16,
    pixel_mode: u8,
    palette_mode: u8,
    palette: *mut c_void,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Font {
    Regular = 0,
    Medium = 1,
    Semibold = 2,
    Bold = 3,
    Mono = 4,
}

const FONT_COUNT: usize = 5;

pub struct Glyph {
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
    pub advance: f32,
    pub coverage: Vec<u8>,
}

#[derive(Clone, Copy)]
pub struct Metrics {
    pub ascent: f32,
    pub descent: f32,
}

struct Api {
    lib: *mut c_void,
    new_face: FtNewFace,
    done_face: FtDoneFace,
    set_pixel_sizes: FtSetPixelSizes,
    load_char: FtLoadChar,
    char_index: FtGetCharIndex,
}

struct Face {
    ptr: *mut c_void,
    px: u32,
}

pub struct Fonts {
    api: Option<Api>,
    faces: Vec<Face>,
    /// Index into `faces` for each `Font`, plus the shared fallback face.
    slots: [usize; FONT_COUNT],
    fallback: Option<usize>,
    glyphs: HashMap<(u8, u32, char), Glyph>,
    metrics: HashMap<(u8, u32), Metrics>,
}

const INTER_TTC: &str = "/usr/share/fonts/inter/Inter.ttc";
// Font locations per distro family: Arch (`noto/`, `TTF/`), Debian/Ubuntu
// (`truetype/<family>/`), Fedora (`dejavu-sans-fonts/`), openSUSE (`truetype/`).
const SANS_REGULAR: &[&str] = &[
    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/DejaVuSans.ttf",
    "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
];
const SANS_MEDIUM: &[&str] = &[
    "/usr/share/fonts/noto/NotoSans-Medium.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Medium.ttf",
];
const SANS_SEMIBOLD: &[&str] = &[
    "/usr/share/fonts/noto/NotoSans-SemiBold.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-SemiBold.ttf",
];
const SANS_BOLD: &[&str] = &[
    "/usr/share/fonts/noto/NotoSans-Bold.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
    "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/DejaVuSans-Bold.ttf",
];
const MONO: &[&str] = &[
    "/usr/share/fonts/TTF/JetBrainsMono-Regular.ttf",
    "/usr/share/fonts/noto/NotoSansMono-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/DejaVuSansMono.ttf",
];
const SYMBOL_FALLBACK: &[&str] = &[
    "/usr/share/fonts/noto/NotoSansSymbols2-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSansSymbols2-Regular.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
];

unsafe fn read_cstr(p: *const u8) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { core::ffi::CStr::from_ptr(p as *const c_char) }
        .to_string_lossy()
        .into_owned()
}

impl Fonts {
    pub fn new() -> Fonts {
        let mut f = Fonts {
            api: unsafe { load_api() },
            faces: Vec::new(),
            slots: [usize::MAX; FONT_COUNT],
            fallback: None,
            glyphs: HashMap::new(),
            metrics: HashMap::new(),
        };
        if f.api.is_none() {
            log_error!("libfreetype.so.6 not available: text cannot be rendered");
            return f;
        }
        let inter = f.open_ttc_styles(
            INTER_TTC,
            "Inter",
            &["Regular", "Medium", "SemiBold", "Bold"],
        );
        let pick = |f: &mut Fonts, inter_idx: Option<usize>, files: &[&str]| -> Option<usize> {
            inter_idx.or_else(|| f.open_first(files))
        };
        let regular = pick(&mut f, inter[0], SANS_REGULAR);
        let medium = pick(&mut f, inter[1], SANS_MEDIUM).or(regular);
        let semibold = pick(&mut f, inter[2], SANS_SEMIBOLD).or(medium);
        let bold = pick(&mut f, inter[3], SANS_BOLD).or(semibold);
        let mono = f.open_first(MONO).or(regular);
        let Some(regular) = regular else {
            log_error!("no usable TrueType UI font found");
            return f;
        };
        f.slots = [
            regular,
            medium.unwrap_or(regular),
            semibold.unwrap_or(regular),
            bold.unwrap_or(regular),
            mono.unwrap_or(regular),
        ];
        f.fallback = f.open_first(SYMBOL_FALLBACK);
        log_info!(
            "fonts: ui={} mono={} (faces loaded: {})",
            if inter[0].is_some() {
                "Inter"
            } else {
                "fallback sans"
            },
            if mono.is_some() { "monospace" } else { "ui" },
            f.faces.len()
        );
        f
    }

    fn open(&mut self, path: &str, index: c_long) -> Option<*mut c_void> {
        let api = self.api.as_ref()?;
        let mut c = path.as_bytes().to_vec();
        c.push(0);
        let mut face: *mut c_void = core::ptr::null_mut();
        let rc = unsafe { (api.new_face)(api.lib, c.as_ptr() as *const c_char, index, &mut face) };
        (rc == 0 && !face.is_null()).then_some(face)
    }

    fn push(&mut self, ptr: *mut c_void) -> usize {
        self.faces.push(Face { ptr, px: 0 });
        self.faces.len() - 1
    }

    fn open_first(&mut self, files: &[&str]) -> Option<usize> {
        for p in files {
            if Path::new(p).exists()
                && let Some(face) = self.open(p, 0)
            {
                return Some(self.push(face));
            }
        }
        None
    }

    /// Open the faces of a TrueType collection whose family matches exactly and
    /// whose style is one of `styles` (returned in the same order).
    fn open_ttc_styles(&mut self, path: &str, family: &str, styles: &[&str]) -> Vec<Option<usize>> {
        let mut out = vec![None; styles.len()];
        if !Path::new(path).exists() {
            return out;
        }
        let Some(first) = self.open(path, 0) else {
            return out;
        };
        let count = unsafe { *(first.cast::<u8>().add(FACE_NUM_FACES) as *const c_long) }.max(1);
        let done = self.api.as_ref().map(|a| a.done_face);
        let mut current = Some(first);
        for idx in 0..count {
            let face = match current.take() {
                Some(f) => f,
                None => match self.open(path, idx) {
                    Some(f) => f,
                    None => continue,
                },
            };
            let fam = unsafe {
                read_cstr(*(face.cast::<u8>().add(FACE_FAMILY_NAME) as *const *const u8))
            };
            let sty =
                unsafe { read_cstr(*(face.cast::<u8>().add(FACE_STYLE_NAME) as *const *const u8)) };
            let slot = styles.iter().position(|s| *s == sty);
            match slot {
                Some(i) if fam == family && out[i].is_none() => out[i] = Some(self.push(face)),
                _ => {
                    if let Some(done) = done {
                        unsafe { done(face) };
                    }
                }
            }
            if out.iter().all(Option::is_some) {
                break;
            }
        }
        out
    }

    pub fn available(&self) -> bool {
        self.api.is_some() && self.slots[0] != usize::MAX
    }

    fn set_size(&mut self, face_idx: usize, px: u32) -> bool {
        let Some(api) = &self.api else { return false };
        let face = &mut self.faces[face_idx];
        if face.px == px {
            return true;
        }
        if unsafe { (api.set_pixel_sizes)(face.ptr, 0, px) } != 0 {
            return false;
        }
        face.px = px;
        true
    }

    pub fn metrics(&mut self, font: Font, px: u32) -> Metrics {
        let px = px.clamp(MIN_PX, MAX_PX);
        if let Some(m) = self.metrics.get(&(font as u8, px)) {
            return *m;
        }
        let fallback = Metrics {
            ascent: px as f32 * 0.8,
            descent: px as f32 * 0.2,
        };
        if !self.available() {
            return fallback;
        }
        let idx = self.slots[font as usize];
        if !self.set_size(idx, px) {
            return fallback;
        }
        let face = self.faces[idx].ptr;
        let m = unsafe {
            let size = *(face.cast::<u8>().add(FACE_SIZE) as *const *const u8);
            if size.is_null() {
                fallback
            } else {
                let asc =
                    *(size.add(SIZE_METRICS_ASCENDER) as *const c_long) as f32 / SUBPIXEL_UNITS;
                let desc =
                    -(*(size.add(SIZE_METRICS_DESCENDER) as *const c_long) as f32) / SUBPIXEL_UNITS;
                Metrics {
                    ascent: asc,
                    descent: desc,
                }
            }
        };
        self.metrics.insert((font as u8, px), m);
        m
    }

    /// Cached glyph for `ch` (rendered from the fallback face if the primary lacks it).
    pub fn glyph(&mut self, font: Font, px: u32, ch: char) -> Option<&Glyph> {
        let px = px.clamp(MIN_PX, MAX_PX);
        let key = (font as u8, px, ch);
        if !self.glyphs.contains_key(&key) {
            let g = self.render_glyph(font, px, ch)?;
            self.glyphs.insert(key, g);
        }
        self.glyphs.get(&key)
    }

    fn render_glyph(&mut self, font: Font, px: u32, ch: char) -> Option<Glyph> {
        if !self.available() {
            return None;
        }
        let mut idx = self.slots[font as usize];
        {
            let api = self.api.as_ref()?;
            if unsafe { (api.char_index)(self.faces[idx].ptr, ch as c_ulong) } == 0
                && let Some(fb) = self.fallback
                && unsafe { (api.char_index)(self.faces[fb].ptr, ch as c_ulong) } != 0
            {
                idx = fb;
            }
        }
        if !self.set_size(idx, px) {
            return None;
        }
        let api = self.api.as_ref()?;
        let face = self.faces[idx].ptr;
        if unsafe { (api.load_char)(face, ch as c_ulong, FT_LOAD_RENDER | FT_LOAD_TARGET_LIGHT) }
            != 0
        {
            return Some(Glyph {
                left: 0,
                top: 0,
                width: 0,
                height: 0,
                advance: px as f32 * 0.5,
                coverage: Vec::new(),
            });
        }
        unsafe {
            let slot = *(face.cast::<u8>().add(FACE_GLYPH) as *const *const u8);
            if slot.is_null() {
                return None;
            }
            let bm = &*(slot.add(SLOT_BITMAP) as *const FtBitmap);
            let left = *(slot.add(SLOT_BITMAP_LEFT) as *const c_int);
            let top = *(slot.add(SLOT_BITMAP_TOP) as *const c_int);
            let adv = *(slot.add(SLOT_ADVANCE_X) as *const c_long) as f32 / SUBPIXEL_UNITS;
            let (w, h) = (bm.width, bm.rows);
            let mut coverage = vec![0u8; (w * h) as usize];
            if !bm.buffer.is_null() && w > 0 && h > 0 {
                for row in 0..h as usize {
                    let src = if bm.pitch >= 0 {
                        bm.buffer.add(row * bm.pitch as usize)
                    } else {
                        bm.buffer.add((h as usize - 1 - row) * (-bm.pitch) as usize)
                    };
                    core::ptr::copy_nonoverlapping(
                        src,
                        coverage.as_mut_ptr().add(row * w as usize),
                        w as usize,
                    );
                }
            }
            Some(Glyph {
                left,
                top,
                width: w,
                height: h,
                advance: adv,
                coverage,
            })
        }
    }

    pub fn measure(&mut self, font: Font, px: u32, text: &str) -> f32 {
        let mut w = 0.0;
        for ch in text.chars() {
            if let Some(g) = self.glyph(font, px, ch) {
                w += g.advance;
            }
        }
        w
    }

    /// Byte offset of each char boundary paired with its x advance (for caret hit-testing).
    pub fn char_positions(&mut self, font: Font, px: u32, text: &str) -> Vec<(usize, f32)> {
        let mut out = Vec::with_capacity(text.len() + 1);
        let mut x = 0.0;
        for (i, ch) in text.char_indices() {
            out.push((i, x));
            if let Some(g) = self.glyph(font, px, ch) {
                x += g.advance;
            }
        }
        out.push((text.len(), x));
        out
    }
}

unsafe fn load_api() -> Option<Api> {
    let h = unsafe { sys::dlopen(c"libfreetype.so.6".as_ptr(), sys::RTLD_NOW) };
    if h.is_null() {
        return None;
    }
    unsafe {
        let init: FtInit = sys::sym(h, c"FT_Init_FreeType")?;
        let mut lib: *mut c_void = core::ptr::null_mut();
        if init(&mut lib) != 0 || lib.is_null() {
            return None;
        }
        Some(Api {
            lib,
            new_face: sys::sym(h, c"FT_New_Face")?,
            done_face: sys::sym(h, c"FT_Done_Face")?,
            set_pixel_sizes: sys::sym(h, c"FT_Set_Pixel_Sizes")?,
            load_char: sys::sym(h, c"FT_Load_Char")?,
            char_index: sys::sym(h, c"FT_Get_Char_Index")?,
        })
    }
}
