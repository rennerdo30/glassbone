//! Clean-room Windows `opengl32.dll` → Linux Mesa EGL 1.5 + `libOpenGL.so.0` bridge.
//!
//! Creates a real hardware-accelerated (Mesa `virgl` / `llvmpipe`) OpenGL Compatibility Profile
//! context via `EGL_PLATFORM_SURFACELESS_MESA` pbuffer, forwards OpenGL 1.x/2.x/3.x + ARB/EXT
//! calls (including `f32`/`f64` arguments for both 64-bit Win64 and 32-bit WoW64 `stdcall`),
//! caches `glGetString` and `glMapBufferARB` buffers strictly below 2 GB for 32-bit WoW64 callers,
//! and blits the rendered framebuffer onto Glassbone's native Wayland `HWND` on `SwapBuffers`.

use crate::runtime::{PROT_READ, PROT_WRITE, SudGuard, alloc_low32_pages, read_ansi_cstr};
use crate::user32::{get_hwnd_size, present_hwnd_now, with_window_dc};
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use std::collections::HashMap;
use std::ffi::CString;
use std::sync::Mutex;

const RTLD_LAZY: c_int = 1;
const RTLD_GLOBAL: c_int = 0x100;

const EGL_PLATFORM_SURFACELESS_MESA: u32 = 0x31DD;
const EGL_OPENGL_API: u32 = 0x30A2;
const EGL_SURFACE_TYPE: i32 = 0x3033;
const EGL_PBUFFER_BIT: i32 = 0x0001;
const EGL_RENDERABLE_TYPE: i32 = 0x3040;
const EGL_OPENGL_BIT: i32 = 0x0008;
const EGL_RED_SIZE: i32 = 0x3024;
const EGL_GREEN_SIZE: i32 = 0x3023;
const EGL_BLUE_SIZE: i32 = 0x3022;
const EGL_ALPHA_SIZE: i32 = 0x3021;
const EGL_DEPTH_SIZE: i32 = 0x3025;
const EGL_STENCIL_SIZE: i32 = 0x3026;
const EGL_WIDTH: i32 = 0x3057;
const EGL_HEIGHT: i32 = 0x3056;
const EGL_NONE: i32 = 0x3038;

const GL_BGRA: u32 = 0x80E1;
const GL_UNSIGNED_BYTE: u32 = 0x1401;
const GL_PACK_ALIGNMENT: u32 = 0x0D05;
const GL_PACK_ROW_LENGTH: u32 = 0x0D02;
const GL_PIXEL_PACK_BUFFER_BINDING: u32 = 0x88ED;
const GL_PIXEL_PACK_BUFFER: u32 = 0x88EB;
const GL_BUFFER_SIZE: u32 = 0x8764;
const GL_READ_ONLY: u32 = 0x88B8;
const GL_WRITE_ONLY: u32 = 0x88B9;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

type FnEglGetPlatformDisplay = unsafe extern "C" fn(u32, *mut c_void, *const isize) -> *mut c_void;
type FnEglInitialize = unsafe extern "C" fn(*mut c_void, *mut i32, *mut i32) -> u32;
type FnEglBindApi = unsafe extern "C" fn(u32) -> u32;
type FnEglChooseConfig =
    unsafe extern "C" fn(*mut c_void, *const i32, *mut *mut c_void, i32, *mut i32) -> u32;
type FnEglCreatePbufferSurface =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const i32) -> *mut c_void;
type FnEglDestroySurface = unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32;
type FnEglCreateContext =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *const i32) -> *mut c_void;
type FnEglDestroyContext = unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32;
type FnEglMakeCurrent =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> u32;
type FnEglGetProcAddress = unsafe extern "C" fn(*const c_char) -> *mut c_void;

type FnGlReadPixels = unsafe extern "C" fn(i32, i32, i32, i32, u32, u32, *mut c_void);
type FnGlGetIntegerv = unsafe extern "C" fn(u32, *mut i32);
type FnGlPixelStorei = unsafe extern "C" fn(u32, i32);
type FnGlBindBuffer = unsafe extern "C" fn(u32, u32);
type FnGlGetBufferParameteriv = unsafe extern "C" fn(u32, u32, *mut i32);
type FnGlMapBuffer = unsafe extern "C" fn(u32, u32) -> *mut c_void;
type FnGlUnmapBuffer = unsafe extern "C" fn(u32) -> u8;
type FnGlGetString = unsafe extern "C" fn(u32) -> *const u8;
type FnGlFlush = unsafe extern "C" fn();

struct LinuxEglGl {
    lib_gl: *mut c_void,
    dpy: *mut c_void,
    cfg: *mut c_void,
    create_pbuf: FnEglCreatePbufferSurface,
    destroy_surf: FnEglDestroySurface,
    create_ctx: FnEglCreateContext,
    destroy_ctx: FnEglDestroyContext,
    make_current: FnEglMakeCurrent,
    get_proc: FnEglGetProcAddress,
    gl_read_pixels: Option<FnGlReadPixels>,
    gl_get_integerv: Option<FnGlGetIntegerv>,
    gl_pixel_storei: Option<FnGlPixelStorei>,
    gl_bind_buffer: Option<FnGlBindBuffer>,
    gl_get_buf_param: Option<FnGlGetBufferParameteriv>,
    gl_map_buffer: Option<FnGlMapBuffer>,
    gl_unmap_buffer: Option<FnGlUnmapBuffer>,
    gl_get_string: Option<FnGlGetString>,
    gl_flush: Option<FnGlFlush>,
}
unsafe impl Send for LinuxEglGl {}

struct GlContextInfo {
    egl_ctx: *mut c_void,
    egl_surf: *mut c_void,
    owns_surf: bool,
    hwnd: usize,
    width: u32,
    height: u32,
    readback_buf: Vec<u32>,
    frames: u64,
}
unsafe impl Send for GlContextInfo {}

struct PbufferInfo {
    egl_surf: *mut c_void,
    width: u32,
    height: u32,
}
unsafe impl Send for PbufferInfo {}

const PBUFFER_DC_TAG: usize = 0x5000_0000;

struct MappedBufShadow {
    real_ptr: *mut c_void,
    shadow_ptr: *mut u8,
    size: usize,
    access: u32,
}
unsafe impl Send for MappedBufShadow {}

struct GlState {
    egl: Option<LinuxEglGl>,
    egl_tried: bool,
    contexts: HashMap<u32, GlContextInfo>,
    next_hglrc: u32,
    pbuffers: HashMap<u32, PbufferInfo>,
    next_pbuf: u32,
    current_hglrc: u32,
    current_hdc: usize,
    /// Low-2GB cache for `glGetString` / `wglGetExtensionsStringARB` (safe for 32-bit WoW64 pointers)
    low_strings: HashMap<u32, u32>,
    wgl_ext_str32: u32,
    /// Active `< 2 GB` shadow mappings for `glMapBuffer` / `glMapBufferARB` in WoW64 mode
    mapped_buffers: HashMap<u32, MappedBufShadow>,
}

static GL_STATE: Mutex<Option<GlState>> = Mutex::new(None);

fn with_gl<R>(f: impl FnOnce(&mut GlState) -> R) -> R {
    let mut g = GL_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let st = g.get_or_insert_with(|| GlState {
        egl: None,
        egl_tried: false,
        contexts: HashMap::new(),
        next_hglrc: 0x1000,
        pbuffers: HashMap::new(),
        next_pbuf: 0x2000,
        current_hglrc: 0,
        current_hdc: 0,
        low_strings: HashMap::new(),
        wgl_ext_str32: 0,
        mapped_buffers: HashMap::new(),
    });
    f(st)
}

fn sym_gl<T: Copy>(h: *mut c_void, name: &[u8]) -> Option<T> {
    let p = unsafe { dlsym(h, name.as_ptr() as *const c_char) };
    if p.is_null() {
        None
    } else {
        Some(unsafe { core::mem::transmute_copy(&p) })
    }
}

fn ensure_egl(st: &mut GlState) -> Option<&LinuxEglGl> {
    if !st.egl_tried {
        st.egl_tried = true;
        st.egl = init_linux_egl_gl();
    }
    st.egl.as_ref()
}

fn init_linux_egl_gl() -> Option<LinuxEglGl> {
    let lib_egl = unsafe { dlopen(c"libEGL.so.1".as_ptr(), RTLD_LAZY | RTLD_GLOBAL) };
    if lib_egl.is_null() {
        eprintln!("[glassbone-gl] dlopen(libEGL.so.1) failed");
        return None;
    }
    let mut lib_gl = unsafe { dlopen(c"libOpenGL.so.0".as_ptr(), RTLD_LAZY | RTLD_GLOBAL) };
    if lib_gl.is_null() {
        lib_gl = unsafe { dlopen(c"libGL.so.1".as_ptr(), RTLD_LAZY | RTLD_GLOBAL) };
    }
    if lib_gl.is_null() {
        eprintln!("[glassbone-gl] dlopen(libOpenGL.so.0 / libGL.so.1) failed");
        return None;
    }
    let get_plat_dpy: FnEglGetPlatformDisplay = sym_gl(lib_egl, b"eglGetPlatformDisplay\0")?;
    let egl_init: FnEglInitialize = sym_gl(lib_egl, b"eglInitialize\0")?;
    let bind_api: FnEglBindApi = sym_gl(lib_egl, b"eglBindAPI\0")?;
    let choose_cfg: FnEglChooseConfig = sym_gl(lib_egl, b"eglChooseConfig\0")?;
    let create_pbuf: FnEglCreatePbufferSurface = sym_gl(lib_egl, b"eglCreatePbufferSurface\0")?;
    let destroy_surf: FnEglDestroySurface = sym_gl(lib_egl, b"eglDestroySurface\0")?;
    let create_ctx: FnEglCreateContext = sym_gl(lib_egl, b"eglCreateContext\0")?;
    let destroy_ctx: FnEglDestroyContext = sym_gl(lib_egl, b"eglDestroyContext\0")?;
    let make_current: FnEglMakeCurrent = sym_gl(lib_egl, b"eglMakeCurrent\0")?;
    let get_proc: FnEglGetProcAddress = sym_gl(lib_egl, b"eglGetProcAddress\0")?;

    let dpy = unsafe { get_plat_dpy(EGL_PLATFORM_SURFACELESS_MESA, ptr::null_mut(), ptr::null()) };
    if dpy.is_null() {
        eprintln!("[glassbone-gl] eglGetPlatformDisplay(SURFACELESS_MESA) failed");
        return None;
    }
    let mut maj = 0i32;
    let mut minv = 0i32;
    if unsafe { egl_init(dpy, &mut maj, &mut minv) } == 0 {
        eprintln!("[glassbone-gl] eglInitialize failed");
        return None;
    }
    if unsafe { bind_api(EGL_OPENGL_API) } == 0 {
        eprintln!("[glassbone-gl] eglBindAPI(EGL_OPENGL_API) failed");
        return None;
    }
    let cfg_attrs = [
        EGL_SURFACE_TYPE,
        EGL_PBUFFER_BIT,
        EGL_RENDERABLE_TYPE,
        EGL_OPENGL_BIT,
        EGL_RED_SIZE,
        8,
        EGL_GREEN_SIZE,
        8,
        EGL_BLUE_SIZE,
        8,
        EGL_ALPHA_SIZE,
        8,
        EGL_DEPTH_SIZE,
        24,
        EGL_STENCIL_SIZE,
        8,
        EGL_NONE,
    ];
    let mut cfg = ptr::null_mut();
    let mut ncfg = 0i32;
    if unsafe { choose_cfg(dpy, cfg_attrs.as_ptr(), &mut cfg, 1, &mut ncfg) } == 0
        || ncfg == 0
        || cfg.is_null()
    {
        eprintln!("[glassbone-gl] eglChooseConfig failed");
        return None;
    }

    let lookup = |name: &[u8]| -> *mut c_void {
        let p = unsafe { dlsym(lib_gl, name.as_ptr() as *const c_char) };
        if !p.is_null() {
            p
        } else {
            unsafe { get_proc(name.as_ptr() as *const c_char) }
        }
    };
    let get_fn = |name: &[u8]| -> Option<*mut c_void> {
        let p = lookup(name);
        if p.is_null() { None } else { Some(p) }
    };

    eprintln!(
        "[glassbone-gl] initialized native Linux Mesa EGL {maj}.{minv} (OpenGL Compatibility Profile)"
    );
    Some(LinuxEglGl {
        lib_gl,
        dpy,
        cfg,
        create_pbuf,
        destroy_surf,
        create_ctx,
        destroy_ctx,
        make_current,
        get_proc,
        gl_read_pixels: get_fn(b"glReadPixels\0").map(|p| unsafe { core::mem::transmute(p) }),
        gl_get_integerv: get_fn(b"glGetIntegerv\0").map(|p| unsafe { core::mem::transmute(p) }),
        gl_pixel_storei: get_fn(b"glPixelStorei\0").map(|p| unsafe { core::mem::transmute(p) }),
        gl_bind_buffer: get_fn(b"glBindBuffer\0").map(|p| unsafe { core::mem::transmute(p) }),
        gl_get_buf_param: get_fn(b"glGetBufferParameteriv\0")
            .map(|p| unsafe { core::mem::transmute(p) }),
        gl_map_buffer: get_fn(b"glMapBuffer\0").map(|p| unsafe { core::mem::transmute(p) }),
        gl_unmap_buffer: get_fn(b"glUnmapBuffer\0").map(|p| unsafe { core::mem::transmute(p) }),
        gl_get_string: get_fn(b"glGetString\0").map(|p| unsafe { core::mem::transmute(p) }),
        gl_flush: get_fn(b"glFlush\0").map(|p| unsafe { core::mem::transmute(p) }),
    })
}

pub fn lookup_linux_gl_proc(name: &str) -> *mut c_void {
    let Ok(cstr) = CString::new(name) else {
        return ptr::null_mut();
    };
    with_gl(|st| {
        let Some(egl) = ensure_egl(st) else {
            return ptr::null_mut();
        };
        let p = unsafe { dlsym(egl.lib_gl, cstr.as_ptr()) };
        if !p.is_null() {
            return p;
        }
        let p2 = unsafe { (egl.get_proc)(cstr.as_ptr()) };
        if !p2.is_null() {
            return p2;
        }
        // Fallback: strip ARB / EXT suffix for core-promoted GL functions
        for suf in ["ARB", "EXT"] {
            if let Some(core_name) = name.strip_suffix(suf)
                && let Ok(cc) = CString::new(core_name)
            {
                let p3 = unsafe { dlsym(egl.lib_gl, cc.as_ptr()) };
                if !p3.is_null() {
                    return p3;
                }
                let p4 = unsafe { (egl.get_proc)(cc.as_ptr()) };
                if !p4.is_null() {
                    return p4;
                }
            }
        }
        ptr::null_mut()
    })
}

/* ---------------- Pixel Format + WGL Context + SwapBuffers ---------------- */

pub fn wgl_create_context(hdc: usize) -> u32 {
    with_gl(|st| {
        let pbuf_id = if (hdc & 0xFFFF_0000) == PBUFFER_DC_TAG {
            Some((hdc & 0xFFFF) as u32)
        } else {
            None
        };
        let existing_pbuf = pbuf_id.and_then(|id| {
            st.pbuffers
                .get(&id)
                .map(|p| (p.egl_surf, p.width, p.height))
        });
        let share_ctx = st
            .contexts
            .values()
            .next()
            .map(|c| c.egl_ctx)
            .unwrap_or(ptr::null_mut());
        let Some(egl) = ensure_egl(st) else {
            return 0;
        };
        let dpy = egl.dpy;
        let cfg = egl.cfg;
        let create_pbuf = egl.create_pbuf;
        let destroy_surf = egl.destroy_surf;
        let create_ctx = egl.create_ctx;

        let (surf, owns_surf, w, h) = if let Some((ps, pw, ph)) = existing_pbuf {
            (ps, false, pw, ph)
        } else {
            let (gw, gh) = get_hwnd_size(hdc).unwrap_or((1024, 768));
            let w = gw.max(64);
            let h = gh.max(64);
            let pb_attrs = [EGL_WIDTH, w as i32, EGL_HEIGHT, h as i32, EGL_NONE];
            let s = unsafe { create_pbuf(dpy, cfg, pb_attrs.as_ptr()) };
            if s.is_null() {
                eprintln!("[glassbone-gl] eglCreatePbufferSurface({w}x{h}) failed");
                return 0;
            }
            (s, true, w, h)
        };
        let ctx = unsafe { create_ctx(dpy, cfg, share_ctx, ptr::null()) };
        if ctx.is_null() {
            if owns_surf {
                unsafe { destroy_surf(dpy, surf) };
            }
            eprintln!("[glassbone-gl] eglCreateContext failed");
            return 0;
        }
        let id = st.next_hglrc;
        st.next_hglrc += 1;
        st.contexts.insert(
            id,
            GlContextInfo {
                egl_ctx: ctx,
                egl_surf: surf,
                owns_surf,
                hwnd: if owns_surf { hdc } else { 0 },
                width: w,
                height: h,
                readback_buf: if owns_surf {
                    vec![0u32; (w as usize) * (h as usize)]
                } else {
                    Vec::new()
                },
                frames: 0,
            },
        );
        eprintln!(
            "[glassbone-gl] wglCreateContext(HDC=0x{hdc:x}, {w}x{h}, shared={}) -> HGLRC=0x{id:x} (EGL pbuffer)",
            !share_ctx.is_null()
        );
        id
    })
}

pub fn wgl_create_pbuffer_arb(w: i32, h: i32) -> u32 {
    let w = w.max(1) as u32;
    let h = h.max(1) as u32;
    with_gl(|st| {
        let Some(egl) = ensure_egl(st) else {
            return 0;
        };
        let pb_attrs = [EGL_WIDTH, w as i32, EGL_HEIGHT, h as i32, EGL_NONE];
        let surf = unsafe { (egl.create_pbuf)(egl.dpy, egl.cfg, pb_attrs.as_ptr()) };
        if surf.is_null() {
            eprintln!("[glassbone-gl] wglCreatePbufferARB({w}x{h}) failed");
            return 0;
        }
        let id = st.next_pbuf;
        st.next_pbuf += 1;
        st.pbuffers.insert(
            id,
            PbufferInfo {
                egl_surf: surf,
                width: w,
                height: h,
            },
        );
        id
    })
}

pub fn wgl_get_pbuffer_dc_arb(hpbuf: u32) -> u32 {
    with_gl(|st| {
        if st.pbuffers.contains_key(&hpbuf) {
            (PBUFFER_DC_TAG | (hpbuf as usize)) as u32
        } else {
            0
        }
    })
}

pub fn wgl_destroy_pbuffer_arb(hpbuf: u32) -> i32 {
    with_gl(|st| {
        let Some(pb) = st.pbuffers.remove(&hpbuf) else {
            return 1;
        };
        if let Some(egl) = st.egl.as_ref() {
            let _ = unsafe { (egl.destroy_surf)(egl.dpy, pb.egl_surf) };
        }
        1
    })
}

pub fn wgl_query_pbuffer_arb(hpbuf: u32, attr: i32, out: *mut i32) -> i32 {
    with_gl(|st| {
        let Some(pb) = st.pbuffers.get(&hpbuf) else {
            return 0;
        };
        if !out.is_null() {
            let v = match attr {
                0x2034 => pb.width as i32,  // WGL_PBUFFER_WIDTH_ARB
                0x2035 => pb.height as i32, // WGL_PBUFFER_HEIGHT_ARB
                0x2036 => 0,                // WGL_PBUFFER_LOST_ARB
                _ => 0,
            };
            unsafe { *out = v };
        }
        1
    })
}

pub fn wgl_make_current(hdc: usize, hglrc: u32) -> i32 {
    with_gl(|st| {
        let pbuf_surf = if (hdc & 0xFFFF_0000) == PBUFFER_DC_TAG {
            st.pbuffers
                .get(&((hdc & 0xFFFF) as u32))
                .map(|p| p.egl_surf)
        } else {
            None
        };
        let Some(egl) = ensure_egl(st) else {
            return 0;
        };
        let dpy = egl.dpy;
        let make_cur = egl.make_current;
        let gl_get_str = egl.gl_get_string;
        if hglrc == 0 {
            let _ = unsafe { make_cur(dpy, ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) };
            st.current_hglrc = 0;
            st.current_hdc = 0;
            return 1;
        }
        let Some(ci) = st.contexts.get_mut(&hglrc) else {
            return 0;
        };
        let surf = if let Some(ps) = pbuf_surf {
            ps
        } else {
            if hdc != 0 && ci.owns_surf {
                ci.hwnd = hdc;
            }
            ci.egl_surf
        };
        let ok = unsafe { make_cur(dpy, surf, surf, ci.egl_ctx) };
        if ok != 0 {
            st.current_hglrc = hglrc;
            st.current_hdc = hdc;
            if ci.frames == 0
                && pbuf_surf.is_none()
                && let Some(gs) = gl_get_str
            {
                let vend = unsafe { read_ansi_cstr(gs(0x1F00), 128) };
                let rend = unsafe { read_ansi_cstr(gs(0x1F01), 128) };
                let ver = unsafe { read_ansi_cstr(gs(0x1F02), 128) };
                eprintln!("[glassbone-gl] wglMakeCurrent active GPU: {vend} / {rend} / GL {ver}");
            }
            1
        } else {
            0
        }
    })
}

pub fn wgl_delete_context(hglrc: u32) -> i32 {
    with_gl(|st| {
        let Some(ci) = st.contexts.remove(&hglrc) else {
            return 1;
        };
        if let Some(egl) = st.egl.as_ref() {
            if st.current_hglrc == hglrc {
                let _ = unsafe {
                    (egl.make_current)(egl.dpy, ptr::null_mut(), ptr::null_mut(), ptr::null_mut())
                };
                st.current_hglrc = 0;
                st.current_hdc = 0;
            }
            let _ = unsafe { (egl.destroy_ctx)(egl.dpy, ci.egl_ctx) };
            if ci.owns_surf {
                let _ = unsafe { (egl.destroy_surf)(egl.dpy, ci.egl_surf) };
            }
        }
        1
    })
}

pub fn wgl_get_current_context() -> u32 {
    with_gl(|st| st.current_hglrc)
}

pub fn wgl_get_current_dc() -> usize {
    with_gl(|st| st.current_hdc)
}

pub fn wgl_get_extensions_string_low32() -> u32 {
    with_gl(|st| {
        if st.wgl_ext_str32 != 0 {
            return st.wgl_ext_str32;
        }
        let s = b"WGL_ARB_extensions_string WGL_EXT_swap_control WGL_ARB_pixel_format WGL_ARB_pbuffer\0";
        if let Some(p) = alloc_low32_pages(4096, 0, PROT_READ | PROT_WRITE) {
            unsafe {
                ptr::copy_nonoverlapping(s.as_ptr(), p, s.len());
            }
            st.wgl_ext_str32 = p as u32;
        }
        st.wgl_ext_str32
    })
}

pub fn gl_get_string_low32(name: u32) -> u32 {
    with_gl(|st| {
        if let Some(&cached) = st.low_strings.get(&name) {
            return cached;
        }
        let Some(egl) = ensure_egl(st) else {
            return 0;
        };
        let Some(gs) = egl.gl_get_string else {
            return 0;
        };
        let p = unsafe { gs(name) };
        if p.is_null() {
            return 0;
        }
        let mut len = 0usize;
        while len < 65535 && unsafe { *p.add(len) } != 0 {
            len += 1;
        }
        if let Some(low) = alloc_low32_pages(len + 1, 0, PROT_READ | PROT_WRITE) {
            unsafe {
                ptr::copy_nonoverlapping(p, low, len);
                *low.add(len) = 0;
            }
            let addr = low as u32;
            st.low_strings.insert(name, addr);
            addr
        } else {
            0
        }
    })
}

pub fn gl_map_buffer_low32(target: u32, access: u32) -> u32 {
    with_gl(|st| {
        let Some(egl) = ensure_egl(st) else {
            return 0;
        };
        let (Some(get_param), Some(map_fn)) = (egl.gl_get_buf_param, egl.gl_map_buffer) else {
            return 0;
        };
        let mut sz = 0i32;
        unsafe { get_param(target, GL_BUFFER_SIZE, &mut sz) };
        let real_ptr = unsafe { map_fn(target, access) };
        if real_ptr.is_null() {
            return 0;
        }
        if (real_ptr as usize) < 0x7FFF_0000 {
            return real_ptr as u32;
        }
        let bytes = (sz.max(4096)) as usize;
        let Some(shadow) = alloc_low32_pages(bytes, 0, PROT_READ | PROT_WRITE) else {
            return 0;
        };
        if access != GL_WRITE_ONLY {
            unsafe { ptr::copy_nonoverlapping(real_ptr as *const u8, shadow, bytes) };
        }
        st.mapped_buffers.insert(
            target,
            MappedBufShadow {
                real_ptr,
                shadow_ptr: shadow,
                size: bytes,
                access,
            },
        );
        shadow as u32
    })
}

pub fn gl_unmap_buffer_low32(target: u32) -> u8 {
    with_gl(|st| {
        if let Some(m) = st.mapped_buffers.remove(&target) {
            if m.access != GL_READ_ONLY {
                unsafe { ptr::copy_nonoverlapping(m.shadow_ptr, m.real_ptr as *mut u8, m.size) };
            }
            let aligned = (m.size + 0xFFFF) & !0xFFFF;
            unsafe { crate::runtime::munmap(m.shadow_ptr as *mut c_void, aligned) };
        }
        let Some(egl) = st.egl.as_ref() else {
            return 1;
        };
        if let Some(unmap_fn) = egl.gl_unmap_buffer {
            unsafe { unmap_fn(target) }
        } else {
            1
        }
    })
}

/// Read back the current EGL pbuffer and present it onto Glassbone's native Wayland `HWND`.
pub fn swap_buffers(hdc: usize) -> i32 {
    let present_hwnd = with_gl(|st| {
        let hglrc = st.current_hglrc;
        if hglrc == 0 {
            return 0usize;
        }
        let Some(egl) = st.egl.as_ref() else {
            return 0usize;
        };
        let (Some(read_px), Some(get_iv), Some(px_store)) =
            (egl.gl_read_pixels, egl.gl_get_integerv, egl.gl_pixel_storei)
        else {
            return 0usize;
        };
        let bind_buf = egl.gl_bind_buffer;
        let flush_fn = egl.gl_flush;
        let Some(ci) = st.contexts.get_mut(&hglrc) else {
            return 0usize;
        };
        let hwnd = if hdc != 0 { hdc } else { ci.hwnd };
        let (w, h) = (ci.width, ci.height);
        if let Some(f) = flush_fn {
            unsafe { f() };
        }
        // Save GL pixel pack state so we never disturb the app's PBO / pack alignment
        let mut old_align = 4i32;
        let mut old_row = 0i32;
        let mut old_pbo = 0i32;
        unsafe {
            get_iv(GL_PACK_ALIGNMENT, &mut old_align);
            get_iv(GL_PACK_ROW_LENGTH, &mut old_row);
            get_iv(GL_PIXEL_PACK_BUFFER_BINDING, &mut old_pbo);
            if old_pbo != 0
                && let Some(bb) = bind_buf
            {
                bb(GL_PIXEL_PACK_BUFFER, 0);
            }
            px_store(GL_PACK_ALIGNMENT, 4);
            px_store(GL_PACK_ROW_LENGTH, 0);
            read_px(
                0,
                0,
                w as i32,
                h as i32,
                GL_BGRA,
                GL_UNSIGNED_BYTE,
                ci.readback_buf.as_mut_ptr() as *mut c_void,
            );
            px_store(GL_PACK_ALIGNMENT, old_align);
            px_store(GL_PACK_ROW_LENGTH, old_row);
            if old_pbo != 0
                && let Some(bb) = bind_buf
            {
                bb(GL_PIXEL_PACK_BUFFER, old_pbo as u32);
            }
        }
        let src = &ci.readback_buf;
        let mut nonblack = 0usize;
        with_window_dc(hwnd as *mut c_void, |_dc, dst, dw, dh| {
            let cw = (w as usize).min(dw as usize);
            let ch = (h as usize).min(dh as usize);
            for y in 0..ch {
                // OpenGL origin is bottom-left; Wayland framebuffer origin is top-left
                let sy = (h as usize - 1).saturating_sub(y);
                let s0 = sy * (w as usize);
                let d0 = y * (dw as usize);
                for x in 0..cw {
                    let px = src[s0 + x];
                    if (px & 0x00FF_FFFF) != 0 {
                        nonblack += 1;
                    }
                    dst[d0 + x] = px | 0xFF00_0000;
                }
            }
        });
        ci.frames += 1;
        if ci.frames <= 5 || ci.frames % 120 == 0 {
            eprintln!(
                "[glassbone-gl] SwapBuffers frame #{} ({w}x{h}, nonblack={nonblack}) -> HWND=0x{hwnd:x}",
                ci.frames
            );
        }
        // If the window was resized since wglCreateContext, recreate the EGL pbuffer for the next frame
        if let Some((nw, nh)) = get_hwnd_size(hwnd)
            && nw >= 64
            && nh >= 64
            && (nw != ci.width || nh != ci.height)
        {
            let pb_attrs = [EGL_WIDTH, nw as i32, EGL_HEIGHT, nh as i32, EGL_NONE];
            let new_surf = unsafe { (egl.create_pbuf)(egl.dpy, egl.cfg, pb_attrs.as_ptr()) };
            if !new_surf.is_null() {
                let ok = unsafe { (egl.make_current)(egl.dpy, new_surf, new_surf, ci.egl_ctx) };
                if ok != 0 {
                    let old_surf = ci.egl_surf;
                    ci.egl_surf = new_surf;
                    ci.width = nw;
                    ci.height = nh;
                    ci.readback_buf.resize((nw as usize) * (nh as usize), 0);
                    unsafe { (egl.destroy_surf)(egl.dpy, old_surf) };
                } else {
                    unsafe { (egl.destroy_surf)(egl.dpy, new_surf) };
                }
            }
        }
        hwnd
    });
    if present_hwnd != 0 {
        present_hwnd_now(present_hwnd);
    }
    1
}

/* ---------------- 32-bit WoW64 OpenGL Signature & Dispatch Table ---------------- */

/// Argument signature category for 32-bit stdcall OpenGL/WGL calls.
#[derive(Clone, Copy)]
pub enum GlSig {
    /// Pure integer / pointer arguments (`n` x 32-bit args, returns u32)
    Int(u8),
    /// Void/int returning `f32` args in specific positions:
    F1, // (f32)
    U1F1,         // (u32, f32)
    U2F1,         // (u32, u32, f32)
    F2,           // (f32, f32)
    F4,           // (f32, f32, f32, f32)
    D1,           // (f64)
    D2,           // (f64, f64)
    U2F4,         // (u32, u32, f32, f32, f32, f32)
    Special(u16), // Handled directly (wgl*, glGetString, glMapBuffer, glUnmapBuffer)
}

impl GlSig {
    pub fn arg_bytes(self) -> u16 {
        match self {
            GlSig::Int(n) => (n as u16) * 4,
            GlSig::F1 => 4,
            GlSig::U1F1 | GlSig::F2 | GlSig::D1 => 8,
            GlSig::U2F1 => 12,
            GlSig::F4 | GlSig::D2 => 16,
            GlSig::U2F4 => 24,
            GlSig::Special(k) => match k {
                1 | 2 | 4 | 5 | 8 | 10 | 12 | 13 | 19 => 4, // 1-arg WGL/GL
                3 | 6 | 11 | 14 | 18 => 8,                  // 2-arg WGL/GL (incl. wglShareLists)
                7 | 9 => 0,                                 // 0-arg WGL
                15 => 12,                                   // wglQueryPbufferARB
                16 => 20,                                   // wglCreatePbufferARB
                17 => 24, // wglChoosePixelFormatARB / wglGetPixelFormatAttribivARB
                _ => 0,
            },
        }
    }
}

/// Return the 32-bit stdcall signature for any OpenGL 1.1..3.x / ARB / EXT / WGL function.
pub fn gl_signature(name: &str) -> Option<GlSig> {
    use GlSig::*;
    Some(match name {
        // WGL
        "wglCreateContext" => Special(1),
        "wglDeleteContext" => Special(2),
        "wglMakeCurrent" => Special(3),
        "wglGetProcAddress" => Special(4),
        "wglSwapLayerBuffers" => Special(6),
        "wglGetCurrentContext" => Special(7),
        "wglSwapIntervalEXT" => Special(8),
        "wglGetCurrentDC" => Special(9),
        "wglGetExtensionsStringARB" | "wglGetExtensionsStringEXT" => Special(10),
        "wglDestroyPbufferARB" => Special(13),
        "wglReleasePbufferDCARB" => Special(14),
        "wglQueryPbufferARB" => Special(15),
        "wglCreatePbufferARB" => Special(16),
        "wglChoosePixelFormatARB" | "wglGetPixelFormatAttribivARB" => Special(17),
        "wglShareLists" => Special(18),
        "wglGetPbufferDCARB" => Special(19),
        // Special WoW64 pointer-translating GL functions
        "glGetString" => Special(5),
        "glMapBuffer" | "glMapBufferARB" => Special(11),
        "glUnmapBuffer" | "glUnmapBufferARB" => Special(12),
        // Float / Double GL functions
        "glLineWidth" | "glPointSize" => F1,
        "glAlphaFunc"
        | "glFogf"
        | "glPointParameterf"
        | "glPointParameterfARB"
        | "glLightModelf"
        | "glCombinerParameterfNV" => U1F1,
        "glLightf" | "glMaterialf" | "glTexEnvf" | "glTexParameterf" | "glTexGenf" => U2F1,
        "glPolygonOffset" | "glVertex2f" | "glTexCoord2f" => F2,
        "glClearColor" | "glBlendColor" | "glBlendColorEXT" | "glColor4f" => F4,
        "glProgramLocalParameter4fARB" | "glProgramEnvParameter4fARB" => U2F4,
        "glClearDepth" => D1,
        "glDepthRange" => D2,
        // 0-arg integer GL functions
        "glGetError" | "glLoadIdentity" | "glFinish" | "glFlush" | "glUnlockArraysEXT"
        | "glPushMatrix" | "glPopMatrix" | "glEnd" => Int(0),
        // 1-arg integer GL functions
        "glEnable"
        | "glDisable"
        | "glCullFace"
        | "glMatrixMode"
        | "glDepthMask"
        | "glFrontFace"
        | "glDepthFunc"
        | "glClear"
        | "glEnableClientState"
        | "glDisableClientState"
        | "glLoadMatrixf"
        | "glMultMatrixf"
        | "glColor4fv"
        | "glColor3fv"
        | "glActiveTexture"
        | "glActiveTextureARB"
        | "glClientActiveTexture"
        | "glClientActiveTextureARB"
        | "glEnableVertexAttribArray"
        | "glEnableVertexAttribArrayARB"
        | "glDisableVertexAttribArray"
        | "glDisableVertexAttribArrayARB"
        | "glIsProgramARB"
        | "glCheckFramebufferStatus"
        | "glCheckFramebufferStatusEXT"
        | "glEndQuery"
        | "glEndQueryARB"
        | "glBegin"
        | "glReadBuffer"
        | "glDrawBuffer"
        | "glShadeModel"
        | "glClearStencil"
        | "glStencilMask"
        | "glBlendEquation"
        | "glBlendEquationEXT"
        | "glGenerateMipmap"
        | "glGenerateMipmapEXT" => Int(1),
        // 2-arg integer GL functions
        "glGenTextures"
        | "glDeleteTextures"
        | "glBindTexture"
        | "glGetIntegerv"
        | "glGetFloatv"
        | "glGetBooleanv"
        | "glBlendFunc"
        | "glClipPlane"
        | "glPolygonMode"
        | "glLightModelfv"
        | "glLightModeli"
        | "glFogfv"
        | "glFogi"
        | "glPixelStorei"
        | "glColorMaterial"
        | "glHint"
        | "glGenBuffers"
        | "glGenBuffersARB"
        | "glDeleteBuffers"
        | "glDeleteBuffersARB"
        | "glBindBuffer"
        | "glBindBufferARB"
        | "glGenProgramsARB"
        | "glDeleteProgramsARB"
        | "glBindProgramARB"
        | "glGenQueries"
        | "glGenQueriesARB"
        | "glDeleteQueries"
        | "glDeleteQueriesARB"
        | "glBeginQuery"
        | "glBeginQueryARB"
        | "glGenFramebuffers"
        | "glGenFramebuffersEXT"
        | "glDeleteFramebuffers"
        | "glDeleteFramebuffersEXT"
        | "glBindFramebuffer"
        | "glBindFramebufferEXT"
        | "glGenRenderbuffers"
        | "glGenRenderbuffersEXT"
        | "glDeleteRenderbuffers"
        | "glDeleteRenderbuffersEXT"
        | "glBindRenderbuffer"
        | "glBindRenderbufferEXT"
        | "glLockArraysEXT"
        | "glPointParameterfv"
        | "glPointParameterfvARB"
        | "glCombinerParameteriNV"
        | "glCombinerParameterfvNV"
        | "glDrawBuffers"
        | "glDrawBuffersARB"
        | "glIsEnabled"
        | "glBlendEquationSeparate"
        | "glBlendEquationSeparateEXT"
        | "glStencilMaskSeparate"
        | "glPointParameteri"
        | "glVertexAttrib4fv"
        | "glVertexAttrib4fvARB" => Int(2),
        // 3-arg integer GL functions
        "glTexParameteri"
        | "glTexParameteriv"
        | "glTexParameterfv"
        | "glTexGeni"
        | "glTexGenfv"
        | "glLightfv"
        | "glLighti"
        | "glMaterialfv"
        | "glMateriali"
        | "glTexEnvi"
        | "glTexEnviv"
        | "glTexEnvfv"
        | "glNormalPointer"
        | "glDrawArrays"
        | "glGetProgramivARB"
        | "glGetQueryiv"
        | "glGetQueryivARB"
        | "glGetQueryObjectiv"
        | "glGetQueryObjectivARB"
        | "glGetQueryObjectuiv"
        | "glGetQueryObjectuivARB"
        | "glProgramLocalParameter4fvARB"
        | "glProgramEnvParameter4fvARB"
        | "glCombinerStageParameterfvNV"
        | "glStencilFunc"
        | "glStencilOp"
        | "glGetBufferParameteriv"
        | "glGetBufferParameterivARB" => Int(3),
        // 4-arg integer GL functions
        "glViewport"
        | "glScissor"
        | "glColorMask"
        | "glVertexPointer"
        | "glColorPointer"
        | "glTexCoordPointer"
        | "glDrawElements"
        | "glBufferData"
        | "glBufferDataARB"
        | "glBufferSubData"
        | "glBufferSubDataARB"
        | "glProgramStringARB"
        | "glProgramLocalParameters4fvEXT"
        | "glProgramEnvParameters4fvEXT"
        | "glRenderbufferStorage"
        | "glRenderbufferStorageEXT"
        | "glFramebufferRenderbuffer"
        | "glFramebufferRenderbufferEXT"
        | "glBlendFuncSeparate"
        | "glBlendFuncSeparateEXT"
        | "glFinalCombinerInputNV"
        | "glStencilFuncSeparate"
        | "glStencilOpSeparate"
        | "glGetTexLevelParameteriv"
        | "glColor4ub" => Int(4),
        // 5-arg integer GL functions
        "glFramebufferTexture1D"
        | "glFramebufferTexture1DEXT"
        | "glFramebufferTexture2D"
        | "glFramebufferTexture2DEXT"
        | "glGetTexImage"
        | "glRenderbufferStorageMultisample"
        | "glRenderbufferStorageMultisampleEXT" => Int(5),
        // 6-arg integer GL functions
        "glVertexAttribPointer"
        | "glVertexAttribPointerARB"
        | "glDrawRangeElements"
        | "glDrawRangeElementsEXT"
        | "glFramebufferTexture3D"
        | "glFramebufferTexture3DEXT"
        | "glCombinerInputNV" => Int(6),
        // 7-arg integer GL functions
        "glReadPixels" => Int(7),
        // 8-arg integer GL functions
        "glCopyTexImage2D"
        | "glCopyTexSubImage2D"
        | "glCompressedTexImage2D"
        | "glCompressedTexImage2DARB"
        | "glCompressedTexImage2DEXT" => Int(8),
        // 9-arg integer GL functions
        "glTexImage2D"
        | "glTexSubImage2D"
        | "glCompressedTexSubImage2D"
        | "glCompressedTexSubImage2DARB"
        | "glCompressedTexSubImage2DEXT"
        | "glCompressedTexImage3D"
        | "glCompressedTexImage3DARB"
        | "glCopyTexSubImage3D" => Int(9),
        // 10-arg integer GL functions
        "glCombinerOutputNV"
        | "glTexImage3D"
        | "glTexImage3DEXT"
        | "glBlitFramebuffer"
        | "glBlitFramebufferEXT" => Int(10),
        _ => return None,
    })
}

/// Dispatch a 32-bit WoW64 OpenGL/WGL call (`args` points to `u32` stdcall stack args).
pub unsafe fn dispatch_wow64_gl(name: &str, sig: GlSig, args: *const u32) -> u64 {
    let a = |i: usize| -> usize { unsafe { *args.add(i) as usize } };
    let u = |i: usize| -> u32 { unsafe { *args.add(i) } };
    let f = |i: usize| -> f32 { f32::from_bits(unsafe { *args.add(i) }) };
    let d = |i: usize| -> f64 {
        let lo = unsafe { *args.add(i) } as u64;
        let hi = unsafe { *args.add(i + 1) } as u64;
        f64::from_bits(lo | hi.wrapping_shl(32))
    };

    if let GlSig::Special(k) = sig {
        return match k {
            1 => wgl_create_context(a(0)) as u64,
            2 => wgl_delete_context(u(0)) as u64,
            3 => wgl_make_current(a(0), u(1)) as u64,
            4 => {
                let s = unsafe { read_ansi_cstr(a(0) as *const u8, 256) };
                crate::wow64_bridge::wgl_get_proc_address_32(&s) as u64
            }
            5 => gl_get_string_low32(u(0)) as u64,
            6 => swap_buffers(a(0)) as u64,
            7 => wgl_get_current_context() as u64,
            8 => 1, // wglSwapIntervalEXT
            9 => wgl_get_current_dc() as u64,
            10 => wgl_get_extensions_string_low32() as u64,
            11 => gl_map_buffer_low32(u(0), u(1)) as u64,
            12 => gl_unmap_buffer_low32(u(0)) as u64,
            13 => wgl_destroy_pbuffer_arb(u(0)) as u64,
            14 => 1, // wglReleasePbufferDCARB
            15 => wgl_query_pbuffer_arb(u(0), u(1) as i32, a(2) as *mut i32) as u64,
            16 => wgl_create_pbuffer_arb(u(2) as i32, u(3) as i32) as u64,
            18 => 1, // wglShareLists (EGL contexts share automatically via share_ctx)
            19 => wgl_get_pbuffer_dc_arb(u(0)) as u64,
            17 => {
                // wglChoosePixelFormatARB(hdc, piAttr, pfAttr, nMax, piFormats, nNumFormats)
                // wglGetPixelFormatAttribivARB(hdc, iPixelFormat, iLayerPlane, nAttributes, piAttributes, piValues)
                if name == "wglChoosePixelFormatARB" {
                    let fmts = a(4) as *mut i32;
                    let nout = a(5) as *mut u32;
                    if !fmts.is_null() && u(3) >= 1 {
                        unsafe { *fmts = 1 };
                    }
                    if !nout.is_null() {
                        unsafe { *nout = 1 };
                    }
                    1
                } else {
                    let n_attrs = u(3) as usize;
                    let attrs = a(4) as *const i32;
                    let vals = a(5) as *mut i32;
                    if !attrs.is_null() && !vals.is_null() {
                        for i in 0..n_attrs.min(64) {
                            let attr = unsafe { *attrs.add(i) };
                            let v = match attr {
                                0x2000 => 1,             // WGL_NUMBER_PIXEL_FORMATS_ARB
                                0x2001 => 1,             // WGL_DRAW_TO_WINDOW_ARB
                                0x2002 => 0,             // WGL_DRAW_TO_BITMAP_ARB
                                0x2003 => 0x2027, // WGL_ACCELERATION_ARB -> WGL_FULL_ACCELERATION_ARB
                                0x2004 => 0,      // WGL_NEED_PALETTE_ARB
                                0x2005 => 0,      // WGL_NEED_SYSTEM_PALETTE_ARB
                                0x2006 => 0,      // WGL_SWAP_LAYER_BUFFERS_ARB
                                0x2007 => 0x2028, // WGL_SWAP_METHOD_ARB -> WGL_SWAP_EXCHANGE_ARB
                                0x2008 | 0x2009 => 0, // NUMBER_OVERLAYS / UNDERLAYS
                                0x200A => 0,      // WGL_TRANSPARENT_ARB
                                0x200D..=0x200F => 1, // SHARE_DEPTH / STENCIL / ACCUM
                                0x2010 => 0,      // WGL_SUPPORT_GDI_ARB
                                0x2011 => 1,      // WGL_SUPPORT_OPENGL_ARB
                                0x2012 => 1,      // WGL_DOUBLE_BUFFER_ARB
                                0x2013 => 0,      // WGL_STEREO_ARB
                                0x2014 => 0x202B, // WGL_PIXEL_TYPE_ARB -> WGL_TYPE_RGBA_ARB
                                0x2015 => 32,     // WGL_COLOR_BITS_ARB
                                0x2016 => 8,      // WGL_RED_BITS_ARB
                                0x2017 => 16,     // WGL_RED_SHIFT_ARB
                                0x2018 => 8,      // WGL_GREEN_BITS_ARB
                                0x2019 => 8,      // WGL_GREEN_SHIFT_ARB
                                0x201A => 8,      // WGL_BLUE_BITS_ARB
                                0x201B => 0,      // WGL_BLUE_SHIFT_ARB
                                0x201C => 8,      // WGL_ALPHA_BITS_ARB
                                0x201D => 24,     // WGL_ALPHA_SHIFT_ARB
                                0x201E..=0x2021 => 0, // ACCUM_BITS
                                0x2022 => 24,     // WGL_DEPTH_BITS_ARB
                                0x2023 => 8,      // WGL_STENCIL_BITS_ARB
                                0x2024 => 0,      // WGL_AUX_BUFFERS_ARB
                                0x202D => 1,      // WGL_DRAW_TO_PBUFFER_ARB
                                0x202E | 0x202F => 4096, // WGL_MAX_PBUFFER_WIDTH / HEIGHT_ARB
                                0x2030 => 16_777_216, // WGL_MAX_PBUFFER_PIXELS_ARB
                                0x2041 => 0,      // WGL_SAMPLE_BUFFERS_ARB
                                0x2042 => 0,      // WGL_SAMPLES_ARB
                                _ => 0,
                            };
                            unsafe { *vals.add(i) = v };
                        }
                    }
                    1
                }
            }
            _ => 0,
        };
    }

    let p = lookup_linux_gl_proc(name);
    if p.is_null() {
        return 0;
    }

    unsafe {
        match sig {
            GlSig::Int(0) => {
                let func: extern "C" fn() -> usize = core::mem::transmute(p);
                func() as u64
            }
            GlSig::Int(1) => {
                let func: extern "C" fn(usize) -> usize = core::mem::transmute(p);
                func(a(0)) as u64
            }
            GlSig::Int(2) => {
                let func: extern "C" fn(usize, usize) -> usize = core::mem::transmute(p);
                func(a(0), a(1)) as u64
            }
            GlSig::Int(3) => {
                let func: extern "C" fn(usize, usize, usize) -> usize = core::mem::transmute(p);
                func(a(0), a(1), a(2)) as u64
            }
            GlSig::Int(4) => {
                let func: extern "C" fn(usize, usize, usize, usize) -> usize =
                    core::mem::transmute(p);
                func(a(0), a(1), a(2), a(3)) as u64
            }
            GlSig::Int(5) => {
                let func: extern "C" fn(usize, usize, usize, usize, usize) -> usize =
                    core::mem::transmute(p);
                func(a(0), a(1), a(2), a(3), a(4)) as u64
            }
            GlSig::Int(6) => {
                let func: extern "C" fn(usize, usize, usize, usize, usize, usize) -> usize =
                    core::mem::transmute(p);
                func(a(0), a(1), a(2), a(3), a(4), a(5)) as u64
            }
            GlSig::Int(7) => {
                let func: extern "C" fn(usize, usize, usize, usize, usize, usize, usize) -> usize =
                    core::mem::transmute(p);
                func(a(0), a(1), a(2), a(3), a(4), a(5), a(6)) as u64
            }
            GlSig::Int(8) => {
                let func: extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                func(a(0), a(1), a(2), a(3), a(4), a(5), a(6), a(7)) as u64
            }
            GlSig::Int(9) => {
                let func: extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                func(a(0), a(1), a(2), a(3), a(4), a(5), a(6), a(7), a(8)) as u64
            }
            GlSig::Int(10) => {
                let func: extern "C" fn(
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                    usize,
                ) -> usize = core::mem::transmute(p);
                func(a(0), a(1), a(2), a(3), a(4), a(5), a(6), a(7), a(8), a(9)) as u64
            }
            GlSig::F1 => {
                let func: extern "C" fn(f32) = core::mem::transmute(p);
                func(f(0));
                0
            }
            GlSig::U1F1 => {
                let func: extern "C" fn(u32, f32) = core::mem::transmute(p);
                func(u(0), f(1));
                0
            }
            GlSig::U2F1 => {
                let func: extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
                func(u(0), u(1), f(2));
                0
            }
            GlSig::F2 => {
                let func: extern "C" fn(f32, f32) = core::mem::transmute(p);
                func(f(0), f(1));
                0
            }
            GlSig::F4 => {
                let func: extern "C" fn(f32, f32, f32, f32) = core::mem::transmute(p);
                func(f(0), f(1), f(2), f(3));
                0
            }
            GlSig::D1 => {
                let func: extern "C" fn(f64) = core::mem::transmute(p);
                func(d(0));
                0
            }
            GlSig::D2 => {
                let func: extern "C" fn(f64, f64) = core::mem::transmute(p);
                func(d(0), d(2));
                0
            }
            GlSig::U2F4 => {
                let func: extern "C" fn(u32, u32, f32, f32, f32, f32) = core::mem::transmute(p);
                func(u(0), u(1), f(2), f(3), f(4), f(5));
                0
            }
            GlSig::Int(_) | GlSig::Special(_) => 0,
        }
    }
}

/* ---------------- 64-bit Win64 `opengl32.dll` Exports ---------------- */

extern "win64" fn win64_wgl_create_context(hdc: *mut c_void) -> *mut c_void {
    let _g = SudGuard::enter();
    wgl_create_context(hdc as usize) as usize as *mut c_void
}

extern "win64" fn win64_wgl_delete_context(hglrc: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    wgl_delete_context(hglrc as u32)
}

extern "win64" fn win64_wgl_make_current(hdc: *mut c_void, hglrc: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    wgl_make_current(hdc as usize, hglrc as u32)
}

extern "win64" fn win64_wgl_get_current_context() -> *mut c_void {
    let _g = SudGuard::enter();
    wgl_get_current_context() as usize as *mut c_void
}

extern "win64" fn win64_wgl_get_current_dc() -> *mut c_void {
    let _g = SudGuard::enter();
    wgl_get_current_dc() as *mut c_void
}

extern "win64" fn win64_wgl_swap_layer_buffers(hdc: *mut c_void, _planes: u32) -> i32 {
    let _g = SudGuard::enter();
    swap_buffers(hdc as usize)
}

pub fn resolve_opengl32_shim(dll: &str, sym: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("opengl32.dll") {
        return None;
    }
    let addr: usize = match sym {
        "wglCreateContext" => win64_wgl_create_context as *const () as usize,
        "wglDeleteContext" => win64_wgl_delete_context as *const () as usize,
        "wglMakeCurrent" => win64_wgl_make_current as *const () as usize,
        "wglGetCurrentContext" => win64_wgl_get_current_context as *const () as usize,
        "wglGetCurrentDC" => win64_wgl_get_current_dc as *const () as usize,
        "wglSwapLayerBuffers" => win64_wgl_swap_layer_buffers as *const () as usize,
        _ => return None,
    };
    Some(addr as u64)
}
