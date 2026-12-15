//! Clean-room Glassbone WDDM D3D9 User-Mode Display Driver (`glassbone_umd32.dll`).
//!
//! Invoked directly by unmodified Microsoft Windows 11 `SysWOW64\d3d9.dll` through
//! `CreateDevice` -> `D3DDDI_DEVICEFUNCS`. Compiles D3D9 SM 1.x/2.0/3.0 bytecode to
//! GLSL 330 via `d3d9_shader` and executes hardware rendering on Linux Mesa EGL/OpenGL 4.3,
//! using the WDDM device interface.

use crate::d3d9_shader::{CompiledShader, compile_d3d9_shader};
use crate::runtime::{PROT_READ, PROT_WRITE, alloc_low32_pages, munmap};
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use std::collections::HashMap;
use std::ffi::CString;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

const S_OK: u32 = 0;
const E_NOTIMPL: u32 = 0x8000_4001;
const E_FAIL: u32 = 0x8000_4005;
const E_INVALIDARG: u32 = 0x8007_0057;
const E_OUTOFMEMORY: u32 = 0x8007_000E;
const S_FALSE: u32 = 1;
const GL_SAMPLES_PASSED: u32 = 0x8914;
const GL_TIMESTAMP: u32 = 0x8E28;
const GL_QUERY_RESULT: u32 = 0x8866;
const GL_QUERY_RESULT_AVAILABLE: u32 = 0x8867;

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

const GL_COLOR_BUFFER_BIT: u32 = 0x0000_4000;
const GL_DEPTH_BUFFER_BIT: u32 = 0x0000_0100;
const GL_STENCIL_BUFFER_BIT: u32 = 0x0000_0400;
const GL_POINTS: u32 = 0x0000;
const GL_LINES: u32 = 0x0001;
const GL_LINE_STRIP: u32 = 0x0003;
const GL_TRIANGLES: u32 = 0x0004;
const GL_TRIANGLE_STRIP: u32 = 0x0005;
const GL_TRIANGLE_FAN: u32 = 0x0006;

const GL_NEVER: u32 = 0x0200;
const GL_LESS: u32 = 0x0201;
const GL_EQUAL: u32 = 0x0202;
const GL_LEQUAL: u32 = 0x0203;
const GL_GREATER: u32 = 0x0204;
const GL_NOTEQUAL: u32 = 0x0205;
const GL_GEQUAL: u32 = 0x0206;
const GL_ALWAYS: u32 = 0x0207;

const GL_ZERO: u32 = 0;
const GL_ONE: u32 = 1;
const GL_SRC_COLOR: u32 = 0x0300;
const GL_ONE_MINUS_SRC_COLOR: u32 = 0x0301;
const GL_SRC_ALPHA: u32 = 0x0302;
const GL_ONE_MINUS_SRC_ALPHA: u32 = 0x0303;
const GL_DST_ALPHA: u32 = 0x0304;
const GL_ONE_MINUS_DST_ALPHA: u32 = 0x0305;
const GL_DST_COLOR: u32 = 0x0306;
const GL_ONE_MINUS_DST_COLOR: u32 = 0x0307;
const GL_SRC_ALPHA_SATURATE: u32 = 0x0308;
const GL_CONSTANT_COLOR: u32 = 0x8001;
const GL_ONE_MINUS_CONSTANT_COLOR: u32 = 0x8002;
const GL_FUNC_ADD: u32 = 0x8006;
const GL_MIN: u32 = 0x8007;
const GL_MAX: u32 = 0x8008;
const GL_FUNC_SUBTRACT: u32 = 0x800A;
const GL_FUNC_REVERSE_SUBTRACT: u32 = 0x800B;

const GL_CW: u32 = 0x0900;
const GL_CCW: u32 = 0x0901;
const GL_BACK: u32 = 0x0405;
const GL_FRONT_AND_BACK: u32 = 0x0408;
const GL_POINT_MODE: u32 = 0x1B00;
const GL_LINE_MODE: u32 = 0x1B01;
const GL_FILL_MODE: u32 = 0x1B02;

const GL_CULL_FACE: u32 = 0x0B44;
const GL_DEPTH_TEST: u32 = 0x0B71;
const GL_BLEND: u32 = 0x0BE2;
const GL_SCISSOR_TEST: u32 = 0x0C11;
const GL_UNPACK_ALIGNMENT: u32 = 0x0CF5;
const GL_UNPACK_ROW_LENGTH: u32 = 0x0CF2;

const GL_FRAMEBUFFER_COMPLETE: u32 = 0x8CD5;
const GL_PACK_ALIGNMENT: u32 = 0x0D05;
const GL_PACK_ROW_LENGTH: u32 = 0x0D02;
const GL_UNSIGNED_BYTE: u32 = 0x1401;
const GL_SHORT: u32 = 0x1402;
const GL_UNSIGNED_SHORT: u32 = 0x1403;
const GL_UNSIGNED_INT: u32 = 0x1405;
const GL_FLOAT: u32 = 0x1406;
const GL_HALF_FLOAT: u32 = 0x140B;

const GL_RED: u32 = 0x1903;
const GL_RGB: u32 = 0x1907;
const GL_RGBA: u32 = 0x1908;
const GL_RG: u32 = 0x8227;
const GL_BGR: u32 = 0x80E0;
const GL_BGRA: u32 = 0x80E1;
const GL_R8: u32 = 0x8229;
const GL_RG8: u32 = 0x822B;
const GL_R16F: u32 = 0x822D;
const GL_R32F: u32 = 0x822E;
const GL_RG16F: u32 = 0x822F;
const GL_RG32F: u32 = 0x8230;
const GL_RGBA8: u32 = 0x8058;
const GL_RGBA16F: u32 = 0x881A;
const GL_RGBA32F: u32 = 0x8814;
const GL_RGB565: u32 = 0x8D62;
const GL_RGB5_A1: u32 = 0x8057;
const GL_RGBA4: u32 = 0x8056;
const GL_UNSIGNED_SHORT_5_6_5: u32 = 0x8363;
const GL_UNSIGNED_SHORT_4_4_4_4_REV: u32 = 0x8365;
const GL_UNSIGNED_SHORT_1_5_5_5_REV: u32 = 0x8366;
const GL_COMPRESSED_RGBA_S3TC_DXT1_EXT: u32 = 0x83F1;
const GL_COMPRESSED_RGBA_S3TC_DXT3_EXT: u32 = 0x83F2;
const GL_COMPRESSED_RGBA_S3TC_DXT5_EXT: u32 = 0x83F3;

const GL_TEXTURE_2D: u32 = 0x0DE1;
const GL_TEXTURE_3D: u32 = 0x806F;
const GL_TEXTURE_CUBE_MAP: u32 = 0x8513;
const GL_TEXTURE_CUBE_MAP_POSITIVE_X: u32 = 0x8515;
const GL_TEXTURE0: u32 = 0x84C0;
const GL_TEXTURE_MAG_FILTER: u32 = 0x2800;
const GL_TEXTURE_MIN_FILTER: u32 = 0x2801;
const GL_TEXTURE_WRAP_S: u32 = 0x2802;
const GL_TEXTURE_WRAP_T: u32 = 0x2803;
const GL_TEXTURE_WRAP_R: u32 = 0x8072;
const GL_TEXTURE_BASE_LEVEL: u32 = 0x813C;
const GL_TEXTURE_MAX_LEVEL: u32 = 0x813D;
const GL_TEXTURE_SWIZZLE_RGBA: u32 = 0x8E46;
const GL_NEAREST: i32 = 0x2600;
const GL_LINEAR: i32 = 0x2601;
const GL_NEAREST_MIPMAP_NEAREST: i32 = 0x2700;
const GL_LINEAR_MIPMAP_NEAREST: i32 = 0x2701;
const GL_NEAREST_MIPMAP_LINEAR: i32 = 0x2702;
const GL_LINEAR_MIPMAP_LINEAR: i32 = 0x2703;
const GL_REPEAT: i32 = 0x2901;
const GL_MIRRORED_REPEAT: i32 = 0x8370;
const GL_CLAMP_TO_EDGE: i32 = 0x812F;
const GL_CLAMP_TO_BORDER: i32 = 0x812D;

const GL_ARRAY_BUFFER: u32 = 0x8892;
const GL_ELEMENT_ARRAY_BUFFER: u32 = 0x8893;
const GL_DYNAMIC_DRAW: u32 = 0x88E8;
const GL_FRAGMENT_SHADER: u32 = 0x8B30;
const GL_VERTEX_SHADER: u32 = 0x8B31;
const GL_COMPILE_STATUS: u32 = 0x8B81;
const GL_LINK_STATUS: u32 = 0x8B82;

const GL_FRAMEBUFFER: u32 = 0x8D40;
const GL_READ_FRAMEBUFFER: u32 = 0x8CA8;
const GL_DRAW_FRAMEBUFFER: u32 = 0x8CA9;
const GL_COLOR_ATTACHMENT0: u32 = 0x8CE0;
const GL_DEPTH_STENCIL_ATTACHMENT: u32 = 0x821A;
const GL_RENDERBUFFER: u32 = 0x8D41;
const GL_DEPTH24_STENCIL8: u32 = 0x88F0;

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
type FnEglCreateContext =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *const i32) -> *mut c_void;
type FnEglMakeCurrent =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> u32;
type FnEglGetProcAddress = unsafe extern "C" fn(*const c_char) -> *mut c_void;

type FnGlViewport = unsafe extern "C" fn(i32, i32, i32, i32);
type FnGlScissor = unsafe extern "C" fn(i32, i32, i32, i32);
type FnGlEnable = unsafe extern "C" fn(u32);
type FnGlDisable = unsafe extern "C" fn(u32);
type FnGlClearColor = unsafe extern "C" fn(f32, f32, f32, f32);
type FnGlClearDepth = unsafe extern "C" fn(f64);
type FnGlClearStencil = unsafe extern "C" fn(i32);
type FnGlClear = unsafe extern "C" fn(u32);
type FnGlPixelStorei = unsafe extern "C" fn(u32, i32);
type FnGlReadPixels = unsafe extern "C" fn(i32, i32, i32, i32, u32, u32, *mut c_void);
type FnGlCheckFramebufferStatus = unsafe extern "C" fn(u32) -> u32;
type FnGlGetError = unsafe extern "C" fn() -> u32;
type FnGlFlush = unsafe extern "C" fn();
type FnGlGenTextures = unsafe extern "C" fn(i32, *mut u32);
type FnGlDeleteTextures = unsafe extern "C" fn(i32, *const u32);
type FnGlActiveTexture = unsafe extern "C" fn(u32);
type FnGlBindTexture = unsafe extern "C" fn(u32, u32);
type FnGlTexParameteri = unsafe extern "C" fn(u32, u32, i32);
type FnGlTexParameteriv = unsafe extern "C" fn(u32, u32, *const i32);
type FnGlTexImage2D = unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void);
type FnGlCompressedTexImage2D =
    unsafe extern "C" fn(u32, i32, u32, i32, i32, i32, i32, *const c_void);
type FnGlGenerateMipmap = unsafe extern "C" fn(u32);
type FnGlGenFramebuffers = unsafe extern "C" fn(i32, *mut u32);
type FnGlBindFramebuffer = unsafe extern "C" fn(u32, u32);
type FnGlFramebufferTexture2D = unsafe extern "C" fn(u32, u32, u32, u32, i32);
type FnGlBlitFramebuffer = unsafe extern "C" fn(i32, i32, i32, i32, i32, i32, i32, i32, u32, u32);
type FnGlGenRenderbuffers = unsafe extern "C" fn(i32, *mut u32);
type FnGlDeleteRenderbuffers = unsafe extern "C" fn(i32, *const u32);
type FnGlBindRenderbuffer = unsafe extern "C" fn(u32, u32);
type FnGlRenderbufferStorage = unsafe extern "C" fn(u32, u32, i32, i32);
type FnGlFramebufferRenderbuffer = unsafe extern "C" fn(u32, u32, u32, u32);
type FnGlGenBuffers = unsafe extern "C" fn(i32, *mut u32);
type FnGlDeleteBuffers = unsafe extern "C" fn(i32, *const u32);
type FnGlBindBuffer = unsafe extern "C" fn(u32, u32);
type FnGlBufferData = unsafe extern "C" fn(u32, isize, *const c_void, u32);
type FnGlGenVertexArrays = unsafe extern "C" fn(i32, *mut u32);
type FnGlBindVertexArray = unsafe extern "C" fn(u32);
type FnGlEnableVertexAttribArray = unsafe extern "C" fn(u32);
type FnGlDisableVertexAttribArray = unsafe extern "C" fn(u32);
type FnGlVertexAttribPointer = unsafe extern "C" fn(u32, i32, u32, u8, i32, *const c_void);
type FnGlCreateShader = unsafe extern "C" fn(u32) -> u32;
type FnGlShaderSource = unsafe extern "C" fn(u32, i32, *const *const c_char, *const i32);
type FnGlCompileShader = unsafe extern "C" fn(u32);
type FnGlGetShaderiv = unsafe extern "C" fn(u32, u32, *mut i32);
type FnGlGetShaderInfoLog = unsafe extern "C" fn(u32, i32, *mut i32, *mut c_char);
type FnGlDeleteShader = unsafe extern "C" fn(u32);
type FnGlCreateProgram = unsafe extern "C" fn() -> u32;
type FnGlAttachShader = unsafe extern "C" fn(u32, u32);
type FnGlLinkProgram = unsafe extern "C" fn(u32);
type FnGlGetProgramiv = unsafe extern "C" fn(u32, u32, *mut i32);
type FnGlGetProgramInfoLog = unsafe extern "C" fn(u32, i32, *mut i32, *mut c_char);
type FnGlUseProgram = unsafe extern "C" fn(u32);
type FnGlDeleteProgram = unsafe extern "C" fn(u32);
type FnGlGetUniformLocation = unsafe extern "C" fn(u32, *const c_char) -> i32;
type FnGlUniform1i = unsafe extern "C" fn(i32, i32);
type FnGlUniform4fv = unsafe extern "C" fn(i32, i32, *const f32);
type FnGlUniform4iv = unsafe extern "C" fn(i32, i32, *const i32);
type FnGlUniform1iv = unsafe extern "C" fn(i32, i32, *const i32);
type FnGlUniform4f = unsafe extern "C" fn(i32, f32, f32, f32, f32);
type FnGlDrawArrays = unsafe extern "C" fn(u32, i32, i32);
type FnGlDrawElementsBaseVertex = unsafe extern "C" fn(u32, i32, u32, *const c_void, i32);
type FnGlDepthFunc = unsafe extern "C" fn(u32);
type FnGlDepthMask = unsafe extern "C" fn(u8);
type FnGlCullFace = unsafe extern "C" fn(u32);
type FnGlFrontFace = unsafe extern "C" fn(u32);
type FnGlBlendFuncSeparate = unsafe extern "C" fn(u32, u32, u32, u32);
type FnGlBlendEquationSeparate = unsafe extern "C" fn(u32, u32);
type FnGlBlendColor = unsafe extern "C" fn(f32, f32, f32, f32);
type FnGlColorMask = unsafe extern "C" fn(u8, u8, u8, u8);
type FnGlPolygonMode = unsafe extern "C" fn(u32, u32);
type FnGlGetString = unsafe extern "C" fn(u32) -> *const u8;

struct GlBackend {
    dpy: *mut c_void,
    ctx: *mut c_void,
    surf: *mut c_void,
    make_current: FnEglMakeCurrent,
    viewport: FnGlViewport,
    scissor: FnGlScissor,
    enable: FnGlEnable,
    disable: FnGlDisable,
    clear_color: FnGlClearColor,
    clear_depth: FnGlClearDepth,
    clear_stencil: FnGlClearStencil,
    clear: FnGlClear,
    pixel_store_i: FnGlPixelStorei,
    read_pixels: FnGlReadPixels,
    check_fbo: FnGlCheckFramebufferStatus,
    get_error: FnGlGetError,
    flush: FnGlFlush,
    gen_queries: unsafe extern "C" fn(i32, *mut u32),
    delete_queries: unsafe extern "C" fn(i32, *const u32),
    query_counter: unsafe extern "C" fn(u32, u32),
    begin_query: unsafe extern "C" fn(u32, u32),
    end_query: unsafe extern "C" fn(u32),
    get_query: unsafe extern "C" fn(u32, u32, *mut u64),
    occlusion_owner: Option<u32>,
    gen_textures: FnGlGenTextures,
    delete_textures: FnGlDeleteTextures,
    active_texture: FnGlActiveTexture,
    bind_texture: FnGlBindTexture,
    tex_param_i: FnGlTexParameteri,
    tex_param_iv: FnGlTexParameteriv,
    tex_image_2d: FnGlTexImage2D,
    compressed_tex_image_2d: FnGlCompressedTexImage2D,
    gen_mipmap: FnGlGenerateMipmap,
    gen_fbos: FnGlGenFramebuffers,
    bind_fbo: FnGlBindFramebuffer,
    fbo_tex_2d: FnGlFramebufferTexture2D,
    blit_fbo: FnGlBlitFramebuffer,
    gen_rbos: FnGlGenRenderbuffers,
    delete_rbos: FnGlDeleteRenderbuffers,
    bind_rbo: FnGlBindRenderbuffer,
    rbo_storage: FnGlRenderbufferStorage,
    fbo_rbo: FnGlFramebufferRenderbuffer,
    gen_buffers: FnGlGenBuffers,
    delete_buffers: FnGlDeleteBuffers,
    bind_buffer: FnGlBindBuffer,
    buffer_data: FnGlBufferData,
    gen_vaos: FnGlGenVertexArrays,
    bind_vao: FnGlBindVertexArray,
    enable_attrib: FnGlEnableVertexAttribArray,
    disable_attrib: FnGlDisableVertexAttribArray,
    attrib_ptr: FnGlVertexAttribPointer,
    create_shader: FnGlCreateShader,
    shader_source: FnGlShaderSource,
    compile_shader: FnGlCompileShader,
    get_shader_iv: FnGlGetShaderiv,
    get_shader_log: FnGlGetShaderInfoLog,
    delete_shader: FnGlDeleteShader,
    create_program: FnGlCreateProgram,
    attach_shader: FnGlAttachShader,
    link_program: FnGlLinkProgram,
    get_program_iv: FnGlGetProgramiv,
    get_program_log: FnGlGetProgramInfoLog,
    use_program: FnGlUseProgram,
    delete_program: FnGlDeleteProgram,
    get_uniform_loc: FnGlGetUniformLocation,
    uniform1i: FnGlUniform1i,
    uniform4fv: FnGlUniform4fv,
    uniform4iv: FnGlUniform4iv,
    uniform1iv: FnGlUniform1iv,
    uniform4f: FnGlUniform4f,
    draw_arrays: FnGlDrawArrays,
    draw_elems_base: FnGlDrawElementsBaseVertex,
    depth_func: FnGlDepthFunc,
    depth_mask: FnGlDepthMask,
    cull_face: FnGlCullFace,
    front_face: FnGlFrontFace,
    blend_func_sep: FnGlBlendFuncSeparate,
    blend_eq_sep: FnGlBlendEquationSeparate,
    blend_color: FnGlBlendColor,
    color_mask: FnGlColorMask,
    polygon_mode: FnGlPolygonMode,
    vao: u32,
    um_vb: u32,
    um_ib: u32,
    default_tex_2d: u32,
    default_tex_cube: u32,
    work_fbo: u32,
    read_fbo: u32,
    fallback_ds_rbo: u32,
    fallback_ds_w: u32,
    fallback_ds_h: u32,
}
unsafe impl Send for GlBackend {}

// The backend is shared, but EGL binds a context to one thread at a time.
// Release it before giving up the state mutex or re-entering the runtime.
struct CurrentGl(FnEglMakeCurrent, *mut c_void);

impl Drop for CurrentGl {
    fn drop(&mut self) {
        unsafe { (self.0)(self.1, ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) };
    }
}

impl GlBackend {
    #[allow(clippy::missing_transmute_annotations)]
    fn init() -> Option<Self> {
        let lib_egl = unsafe { dlopen(c"libEGL.so.1".as_ptr(), RTLD_LAZY | RTLD_GLOBAL) };
        let lib_gl = unsafe { dlopen(c"libOpenGL.so.0".as_ptr(), RTLD_LAZY | RTLD_GLOBAL) };
        if lib_egl.is_null() || lib_gl.is_null() {
            eprintln!("[glassbone-d3d9] failed to dlopen libEGL.so.1 / libOpenGL.so.0");
            return None;
        }
        unsafe {
            let egl_sym = |name: &str| -> *mut c_void {
                let cs = CString::new(name).unwrap();
                dlsym(lib_egl, cs.as_ptr())
            };
            let get_plat_dpy: FnEglGetPlatformDisplay =
                core::mem::transmute(egl_sym("eglGetPlatformDisplay"));
            let egl_init: FnEglInitialize = core::mem::transmute(egl_sym("eglInitialize"));
            let bind_api: FnEglBindApi = core::mem::transmute(egl_sym("eglBindAPI"));
            let choose_cfg: FnEglChooseConfig = core::mem::transmute(egl_sym("eglChooseConfig"));
            let create_pbuf: FnEglCreatePbufferSurface =
                core::mem::transmute(egl_sym("eglCreatePbufferSurface"));
            let create_ctx: FnEglCreateContext = core::mem::transmute(egl_sym("eglCreateContext"));
            let make_current: FnEglMakeCurrent = core::mem::transmute(egl_sym("eglMakeCurrent"));
            let get_proc: FnEglGetProcAddress = core::mem::transmute(egl_sym("eglGetProcAddress"));

            let dpy = get_plat_dpy(EGL_PLATFORM_SURFACELESS_MESA, ptr::null_mut(), ptr::null());
            if dpy.is_null() {
                return None;
            }
            let (mut maj, mut min) = (0i32, 0i32);
            if egl_init(dpy, &mut maj, &mut min) == 0 {
                return None;
            }
            bind_api(EGL_OPENGL_API);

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
            let mut cfg: *mut c_void = ptr::null_mut();
            let mut ncfg = 0i32;
            if choose_cfg(dpy, cfg_attrs.as_ptr(), &mut cfg, 1, &mut ncfg) == 0 || ncfg == 0 {
                return None;
            }
            let pbuf_attrs = [EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE];
            let surf = create_pbuf(dpy, cfg, pbuf_attrs.as_ptr());
            let ctx_attrs = [EGL_NONE];
            let ctx = create_ctx(dpy, cfg, ptr::null_mut(), ctx_attrs.as_ptr());
            if surf.is_null() || ctx.is_null() || make_current(dpy, surf, surf, ctx) == 0 {
                return None;
            }

            let gl_sym = |name: &str| -> *mut c_void {
                let cs = CString::new(name).unwrap();
                let p = get_proc(cs.as_ptr());
                if !p.is_null() {
                    p
                } else {
                    dlsym(lib_gl, cs.as_ptr())
                }
            };
            let get_string: FnGlGetString = core::mem::transmute(gl_sym("glGetString"));
            let renderer = get_string(0x1F01);
            let version = get_string(0x1F02);
            let rstr = if renderer.is_null() {
                "?"
            } else {
                core::ffi::CStr::from_ptr(renderer as *const c_char)
                    .to_str()
                    .unwrap_or("?")
            };
            let vstr = if version.is_null() {
                "?"
            } else {
                core::ffi::CStr::from_ptr(version as *const c_char)
                    .to_str()
                    .unwrap_or("?")
            };
            eprintln!("[glassbone-d3d9] Mesa EGL/GL backend active: {rstr} / {vstr}");

            let read_pixels = gl_sym("glReadPixels");
            let check_fbo = gl_sym("glCheckFramebufferStatus");
            let get_error = gl_sym("glGetError");
            let flush = gl_sym("glFlush");
            let gen_queries = gl_sym("glGenQueries");
            let delete_queries = gl_sym("glDeleteQueries");
            let query_counter = gl_sym("glQueryCounter");
            let begin_query = gl_sym("glBeginQuery");
            let end_query = gl_sym("glEndQuery");
            let get_query = gl_sym("glGetQueryObjectui64v");
            if [
                read_pixels,
                check_fbo,
                get_error,
                flush,
                gen_queries,
                delete_queries,
                query_counter,
                begin_query,
                end_query,
                get_query,
            ]
            .iter()
            .any(|p| p.is_null())
            {
                return None;
            }
            let mut be = Self {
                dpy,
                ctx,
                surf,
                make_current,
                viewport: core::mem::transmute(gl_sym("glViewport")),
                scissor: core::mem::transmute(gl_sym("glScissor")),
                enable: core::mem::transmute(gl_sym("glEnable")),
                disable: core::mem::transmute(gl_sym("glDisable")),
                clear_color: core::mem::transmute(gl_sym("glClearColor")),
                clear_depth: core::mem::transmute(gl_sym("glClearDepth")),
                clear_stencil: core::mem::transmute(gl_sym("glClearStencil")),
                clear: core::mem::transmute(gl_sym("glClear")),
                pixel_store_i: core::mem::transmute(gl_sym("glPixelStorei")),
                read_pixels: core::mem::transmute(read_pixels),
                check_fbo: core::mem::transmute(check_fbo),
                get_error: core::mem::transmute(get_error),
                flush: core::mem::transmute(flush),
                gen_queries: core::mem::transmute(gen_queries),
                delete_queries: core::mem::transmute(delete_queries),
                query_counter: core::mem::transmute(query_counter),
                begin_query: core::mem::transmute(begin_query),
                end_query: core::mem::transmute(end_query),
                get_query: core::mem::transmute(get_query),
                occlusion_owner: None,
                gen_textures: core::mem::transmute(gl_sym("glGenTextures")),
                delete_textures: core::mem::transmute(gl_sym("glDeleteTextures")),
                active_texture: core::mem::transmute(gl_sym("glActiveTexture")),
                bind_texture: core::mem::transmute(gl_sym("glBindTexture")),
                tex_param_i: core::mem::transmute(gl_sym("glTexParameteri")),
                tex_param_iv: core::mem::transmute(gl_sym("glTexParameteriv")),
                tex_image_2d: core::mem::transmute(gl_sym("glTexImage2D")),
                compressed_tex_image_2d: core::mem::transmute(gl_sym("glCompressedTexImage2D")),
                gen_mipmap: core::mem::transmute(gl_sym("glGenerateMipmap")),
                gen_fbos: core::mem::transmute(gl_sym("glGenFramebuffers")),
                bind_fbo: core::mem::transmute(gl_sym("glBindFramebuffer")),
                fbo_tex_2d: core::mem::transmute(gl_sym("glFramebufferTexture2D")),
                blit_fbo: core::mem::transmute(gl_sym("glBlitFramebuffer")),
                gen_rbos: core::mem::transmute(gl_sym("glGenRenderbuffers")),
                delete_rbos: core::mem::transmute(gl_sym("glDeleteRenderbuffers")),
                bind_rbo: core::mem::transmute(gl_sym("glBindRenderbuffer")),
                rbo_storage: core::mem::transmute(gl_sym("glRenderbufferStorage")),
                fbo_rbo: core::mem::transmute(gl_sym("glFramebufferRenderbuffer")),
                gen_buffers: core::mem::transmute(gl_sym("glGenBuffers")),
                delete_buffers: core::mem::transmute(gl_sym("glDeleteBuffers")),
                bind_buffer: core::mem::transmute(gl_sym("glBindBuffer")),
                buffer_data: core::mem::transmute(gl_sym("glBufferData")),
                gen_vaos: core::mem::transmute(gl_sym("glGenVertexArrays")),
                bind_vao: core::mem::transmute(gl_sym("glBindVertexArray")),
                enable_attrib: core::mem::transmute(gl_sym("glEnableVertexAttribArray")),
                disable_attrib: core::mem::transmute(gl_sym("glDisableVertexAttribArray")),
                attrib_ptr: core::mem::transmute(gl_sym("glVertexAttribPointer")),
                create_shader: core::mem::transmute(gl_sym("glCreateShader")),
                shader_source: core::mem::transmute(gl_sym("glShaderSource")),
                compile_shader: core::mem::transmute(gl_sym("glCompileShader")),
                get_shader_iv: core::mem::transmute(gl_sym("glGetShaderiv")),
                get_shader_log: core::mem::transmute(gl_sym("glGetShaderInfoLog")),
                delete_shader: core::mem::transmute(gl_sym("glDeleteShader")),
                create_program: core::mem::transmute(gl_sym("glCreateProgram")),
                attach_shader: core::mem::transmute(gl_sym("glAttachShader")),
                link_program: core::mem::transmute(gl_sym("glLinkProgram")),
                get_program_iv: core::mem::transmute(gl_sym("glGetProgramiv")),
                get_program_log: core::mem::transmute(gl_sym("glGetProgramInfoLog")),
                use_program: core::mem::transmute(gl_sym("glUseProgram")),
                delete_program: core::mem::transmute(gl_sym("glDeleteProgram")),
                get_uniform_loc: core::mem::transmute(gl_sym("glGetUniformLocation")),
                uniform1i: core::mem::transmute(gl_sym("glUniform1i")),
                uniform4fv: core::mem::transmute(gl_sym("glUniform4fv")),
                uniform4iv: core::mem::transmute(gl_sym("glUniform4iv")),
                uniform1iv: core::mem::transmute(gl_sym("glUniform1iv")),
                uniform4f: core::mem::transmute(gl_sym("glUniform4f")),
                draw_arrays: core::mem::transmute(gl_sym("glDrawArrays")),
                draw_elems_base: core::mem::transmute(gl_sym("glDrawElementsBaseVertex")),
                depth_func: core::mem::transmute(gl_sym("glDepthFunc")),
                depth_mask: core::mem::transmute(gl_sym("glDepthMask")),
                cull_face: core::mem::transmute(gl_sym("glCullFace")),
                front_face: core::mem::transmute(gl_sym("glFrontFace")),
                blend_func_sep: core::mem::transmute(gl_sym("glBlendFuncSeparate")),
                blend_eq_sep: core::mem::transmute(gl_sym("glBlendEquationSeparate")),
                blend_color: core::mem::transmute(gl_sym("glBlendColor")),
                color_mask: core::mem::transmute(gl_sym("glColorMask")),
                polygon_mode: core::mem::transmute(gl_sym("glPolygonMode")),
                vao: 0,
                um_vb: 0,
                um_ib: 0,
                default_tex_2d: 0,
                default_tex_cube: 0,
                work_fbo: 0,
                read_fbo: 0,
                fallback_ds_rbo: 0,
                fallback_ds_w: 0,
                fallback_ds_h: 0,
            };

            (be.gen_vaos)(1, &mut be.vao);
            (be.bind_vao)(be.vao);
            (be.gen_buffers)(1, &mut be.um_vb);
            (be.gen_buffers)(1, &mut be.um_ib);
            (be.gen_fbos)(1, &mut be.work_fbo);
            (be.gen_fbos)(1, &mut be.read_fbo);
            (be.gen_rbos)(1, &mut be.fallback_ds_rbo);

            let white: [u8; 4] = [255, 255, 255, 255];
            (be.gen_textures)(1, &mut be.default_tex_2d);
            (be.bind_texture)(GL_TEXTURE_2D, be.default_tex_2d);
            (be.tex_param_i)(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
            (be.tex_param_i)(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
            (be.tex_image_2d)(
                GL_TEXTURE_2D,
                0,
                GL_RGBA8 as i32,
                1,
                1,
                0,
                GL_RGBA,
                GL_UNSIGNED_BYTE,
                white.as_ptr() as *const c_void,
            );

            (be.gen_textures)(1, &mut be.default_tex_cube);
            (be.bind_texture)(GL_TEXTURE_CUBE_MAP, be.default_tex_cube);
            (be.tex_param_i)(GL_TEXTURE_CUBE_MAP, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
            (be.tex_param_i)(GL_TEXTURE_CUBE_MAP, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
            for f in 0..6u32 {
                (be.tex_image_2d)(
                    GL_TEXTURE_CUBE_MAP_POSITIVE_X + f,
                    0,
                    GL_RGBA8 as i32,
                    1,
                    1,
                    0,
                    GL_RGBA,
                    GL_UNSIGNED_BYTE,
                    white.as_ptr() as *const c_void,
                );
            }

            Some(be)
        }
    }

    fn acquire(&self) -> Result<CurrentGl, u32> {
        if unsafe { (self.make_current)(self.dpy, self.surf, self.surf, self.ctx) } == 0 {
            return Err(E_FAIL);
        }
        Ok(CurrentGl(self.make_current, self.dpy))
    }

    fn read_back(
        &self,
        texture: u32,
        layout: BlitLayout,
        pixels: &mut Vec<u32>,
    ) -> Result<(), u32> {
        let _current = self.acquire()?;
        let len = (layout.bytes / 4) as usize;
        pixels
            .try_reserve(len.saturating_sub(pixels.len()))
            .map_err(|_| E_OUTOFMEMORY)?;
        pixels.resize(len, 0);
        unsafe {
            (self.bind_fbo)(GL_READ_FRAMEBUFFER, self.read_fbo);
            (self.fbo_tex_2d)(
                GL_READ_FRAMEBUFFER,
                GL_COLOR_ATTACHMENT0,
                GL_TEXTURE_2D,
                texture,
                0,
            );
            let complete = (self.check_fbo)(GL_READ_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE;
            if complete {
                // The D3D9 vertex shader already inverts Y. Row zero in GL
                // storage is the top of the D3D render target.
                (self.pixel_store_i)(GL_PACK_ALIGNMENT, 4);
                (self.pixel_store_i)(GL_PACK_ROW_LENGTH, 0);
                (self.read_pixels)(
                    0,
                    0,
                    layout.width as i32,
                    layout.height as i32,
                    GL_BGRA,
                    GL_UNSIGNED_BYTE,
                    pixels.as_mut_ptr().cast(),
                );
            }
            (self.fbo_tex_2d)(
                GL_READ_FRAMEBUFFER,
                GL_COLOR_ATTACHMENT0,
                GL_TEXTURE_2D,
                0,
                0,
            );
            (self.bind_fbo)(GL_READ_FRAMEBUFFER, self.work_fbo);
            if (self.get_error)() != 0 || !complete {
                return Err(E_FAIL);
            }
        }
        Ok(())
    }

    fn delete_objects(&self, res: &mut D3dResource) {
        unsafe {
            if res.gl_tex != 0 {
                (self.delete_textures)(1, &res.gl_tex);
                res.gl_tex = 0;
            }
            if res.gl_buf != 0 {
                (self.delete_buffers)(1, &res.gl_buf);
                res.gl_buf = 0;
            }
            if res.gl_rbo != 0 {
                (self.delete_rbos)(1, &res.gl_rbo);
                res.gl_rbo = 0;
            }
        }
    }

    fn compile_gl_shader(&self, stage: u32, src: &str) -> Result<u32, String> {
        unsafe {
            let sh = (self.create_shader)(stage);
            let cs = CString::new(src).map_err(|e| e.to_string())?;
            let ptr = cs.as_ptr();
            (self.shader_source)(sh, 1, &ptr, ptr::null());
            (self.compile_shader)(sh);
            let mut ok = 0i32;
            (self.get_shader_iv)(sh, GL_COMPILE_STATUS, &mut ok);
            if ok == 0 {
                let mut buf = [0u8; 2048];
                let mut len = 0i32;
                (self.get_shader_log)(
                    sh,
                    buf.len() as i32,
                    &mut len,
                    buf.as_mut_ptr() as *mut c_char,
                );
                let msg = String::from_utf8_lossy(&buf[..(len.max(0) as usize)]).into_owned();
                (self.delete_shader)(sh);
                return Err(msg);
            }
            Ok(sh)
        }
    }

    fn link_program(&self, vs_src: &str, ps_src: &str) -> Result<u32, String> {
        let vs = self.compile_gl_shader(GL_VERTEX_SHADER, vs_src)?;
        let ps = match self.compile_gl_shader(GL_FRAGMENT_SHADER, ps_src) {
            Ok(s) => s,
            Err(e) => {
                unsafe { (self.delete_shader)(vs) };
                return Err(format!("PS compile: {e}"));
            }
        };
        unsafe {
            let prog = (self.create_program)();
            (self.attach_shader)(prog, vs);
            (self.attach_shader)(prog, ps);
            (self.link_program)(prog);
            (self.delete_shader)(vs);
            (self.delete_shader)(ps);
            let mut ok = 0i32;
            (self.get_program_iv)(prog, GL_LINK_STATUS, &mut ok);
            if ok == 0 {
                let mut buf = [0u8; 2048];
                let mut len = 0i32;
                (self.get_program_log)(
                    prog,
                    buf.len() as i32,
                    &mut len,
                    buf.as_mut_ptr() as *mut c_char,
                );
                let msg = String::from_utf8_lossy(&buf[..(len.max(0) as usize)]).into_owned();
                (self.delete_program)(prog);
                return Err(format!("link: {msg}"));
            }
            Ok(prog)
        }
    }
}

/* ---------------- x86 Direct3D runtime callbacks ---------------- */

// All nested pointers in a WoW64 DDI packet must be real 32-bit addresses.
// Keep ownership separate from D3D-supplied system memory, which is borrowed.
struct Low32 {
    va: u32,
    bytes: usize,
}

impl Low32 {
    fn new(len: usize) -> Result<Self, u32> {
        if !(1..=0x7e00_0000).contains(&len) {
            return Err(E_OUTOFMEMORY);
        }
        let bytes = len.next_multiple_of(0x10000);
        let p = alloc_low32_pages(bytes, 0, PROT_READ | PROT_WRITE).ok_or(E_OUTOFMEMORY)?;
        Ok(Self {
            va: p as u32,
            bytes,
        })
    }
}

impl Drop for Low32 {
    fn drop(&mut self) {
        unsafe { munmap(self.va as *mut c_void, self.bytes) };
    }
}

// Public D3DDDI_DEVICECALLBACKS indices. The runtime owns these addresses and
// the incoming hDevice. Never use our outgoing driver handle for a callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cb {
    Allocate = 0,
    Deallocate = 1,
    Present = 5,
    Lock = 7,
    Unlock = 8,
    CreateContext = 14,
    DestroyContext = 15,
}

trait Runtime32 {
    fn invoke(&mut self, cb: Cb, packet: u32) -> u32;
}

struct D3d9Runtime {
    device: u32,
    table: [u32; 16],
}

impl D3d9Runtime {
    fn new(device: u32, table: [u32; 16]) -> Result<Self, u32> {
        let required = [
            Cb::Allocate,
            Cb::Deallocate,
            Cb::Present,
            Cb::Lock,
            Cb::Unlock,
            Cb::CreateContext,
            Cb::DestroyContext,
        ];
        if device == 0
            || !required
                .iter()
                .all(|cb| crate::nt_syscalls::is_wow64_d3d9_runtime_code(table[*cb as usize]))
        {
            return Err(E_INVALIDARG);
        }
        Ok(Self { device, table })
    }
}

impl Runtime32 for D3d9Runtime {
    fn invoke(&mut self, cb: Cb, packet: u32) -> u32 {
        let target = self.table[cb as usize];
        if !crate::nt_syscalls::is_wow64_d3d9_runtime_code(target) {
            return E_FAIL;
        }
        // The mode switch restores the saved host RSP, so stdcall can pop
        // exactly its two arguments. The two unused stack slots stay zero.
        crate::wow64_bridge::call_win32_stdcall4(target, self.device, packet, 0, 0) as u32
    }
}

#[derive(Default)]
struct FrameAllocation {
    handle: u32,
    layout: Option<BlitLayout>,
    locked: bool,
}

struct Presenter<R> {
    runtime: R,
    packet: Low32,
    context: u32,
    accepted: u64,
}

impl<R: Runtime32> Presenter<R> {
    // D3DDDIARG_CREATEDEVICE requires a context before publishing hDevice.
    fn open(runtime: R) -> Result<Self, u32> {
        let mut this = Self {
            runtime,
            packet: Low32::new(4096)?,
            context: 0,
            accepted: 0,
        };
        let mut cc = [0; 14]; // D3DDDICB_CREATECONTEXT, including CommandBuffer VA
        cc[1] = 1; // first engine of node 0
        this.call(Cb::CreateContext, &mut cc)?;
        if cc[5] == 0 {
            return Err(E_FAIL);
        }
        this.context = cc[5];
        Ok(this)
    }

    // DDI structures here consist of x86 DWORDs, including pointers. A single
    // low allocation holds each packet along with its nested arrays. No Rust
    // reference into the packet survives the call back into Windows.
    fn call<const N: usize>(&mut self, cb: Cb, data: &mut [u32; N]) -> Result<(), u32> {
        const {
            assert!(N <= 1024);
        }
        let p = self.packet.va as *mut u32;
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), p, N) };
        let hr = self.runtime.invoke(cb, self.packet.va);
        if hr != S_OK {
            return Err(hr);
        }
        unsafe { ptr::copy_nonoverlapping(p, data.as_mut_ptr(), N) };
        Ok(())
    }

    fn allocate(&mut self, layout: BlitLayout) -> Result<u32, u32> {
        // D3DDDICB_ALLOCATE + D3DDDI_ALLOCATIONINFO + Glassbone KMD data.
        // This is a private, unshared staging allocation tied to the device.
        let mut alloc = [0; 17];
        alloc[4] = 1;
        alloc[5] = self.packet.va + 6 * 4;
        alloc[8] = self.packet.va + 12 * 4;
        alloc[9] = 20;
        alloc[12..].copy_from_slice(&[
            0x4742_414c,
            layout.bytes,
            layout.width,
            layout.height,
            layout.pitch,
        ]);
        self.call(Cb::Allocate, &mut alloc)?;
        if alloc[6] == 0 {
            return Err(E_FAIL);
        }
        Ok(alloc[6])
    }

    fn unlock(&mut self, alloc: &mut FrameAllocation) -> Result<(), u32> {
        if alloc.locked {
            let mut unlock = [1, self.packet.va + 8, alloc.handle];
            self.call(Cb::Unlock, &mut unlock)?;
            alloc.locked = false;
        }
        Ok(())
    }

    fn submit(
        &mut self,
        alloc: &mut FrameAllocation,
        layout: BlitLayout,
        pixels: &[u32],
    ) -> Result<(), u32> {
        if self.context == 0 || core::mem::size_of_val(pixels) != layout.bytes as usize {
            return Err(E_INVALIDARG);
        }
        // An allocation belongs to one immutable subresource. Even equal
        // byte counts can have different pitches and dimensions.
        if alloc.handle != 0 && alloc.layout != Some(layout) {
            return Err(E_INVALIDARG);
        }
        // Retain ownership across failed callbacks. A failed unlock must
        // complete before another lock or deallocation can be issued.
        self.unlock(alloc)?;
        if alloc.handle == 0 {
            alloc.handle = self.allocate(layout)?;
            alloc.layout = Some(layout);
        }
        let mut lock = [0; 8]; // D3DDDICB_LOCK
        lock[0] = alloc.handle;
        lock[5] = 0x12; // WriteOnly | LockEntire, synchronized, no discard
        self.call(Cb::Lock, &mut lock)?;
        alloc.locked = true;
        if lock[0] != 0 {
            alloc.handle = lock[0];
        }
        let dst = lock[4];
        let valid = lock[0] != 0 && dst >= 0x10000 && dst.checked_add(layout.bytes).is_some();
        if valid {
            // The validated runtime owns the mapping for this allocation
            // between a successful LockCb and its matching UnlockCb.
            unsafe {
                ptr::copy_nonoverlapping(
                    pixels.as_ptr().cast::<u8>(),
                    dst as *mut u8,
                    layout.bytes as usize,
                )
            };
        }
        self.unlock(alloc)?;
        if !valid {
            return Err(E_FAIL);
        }

        // D3DDDICB_PRESENT: no explicit destination for a windowed blit,
        // no additional broadcast contexts, no interval override.
        let mut present = [0; 75];
        present[0] = alloc.handle;
        present[2] = self.context;
        self.call(Cb::Present, &mut present)?;
        self.accepted += 1;
        Ok(())
    }

    fn free(&mut self, alloc: &mut FrameAllocation) -> Result<(), u32> {
        self.unlock(alloc)?;
        if alloc.handle != 0 {
            let mut free = [0, 1, self.packet.va + 12, alloc.handle];
            self.call(Cb::Deallocate, &mut free)?;
            alloc.handle = 0;
            alloc.layout = None;
        }
        Ok(())
    }

    fn close(&mut self) -> Result<(), u32> {
        if self.context != 0 {
            self.call(Cb::DestroyContext, &mut [self.context])?;
            self.context = 0;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BlitLayout {
    width: u32,
    height: u32,
    pitch: u32,
    bytes: u32,
}

impl BlitLayout {
    fn new(width: u32, height: u32) -> Result<Self, u32> {
        if !(1..=16384).contains(&width) || !(1..=16384).contains(&height) {
            return Err(E_INVALIDARG);
        }
        let pitch = width * 4;
        Ok(Self {
            width,
            height,
            pitch,
            bytes: pitch * height,
        })
    }
}

/* ---------------- D3D9 Resource / Pipeline State Structures ---------------- */

struct SubResource {
    owned: Option<Low32>,
    frame: FrameAllocation,
    width: u32,
    height: u32,
    pitch: u32,
    slice_pitch: u32,
    byte_size: usize,
    cpu_va: u32,
}

struct D3dResource {
    can_present: bool,
    format: u32,
    subs: Vec<SubResource>,
    gl_tex: u32,
    gl_buf: u32,
    gl_rbo: u32,
    dirty: bool,
    is_rt: bool,
    is_cube: bool,
}

#[derive(Clone, Copy, Debug)]
struct VertexElem {
    stream: u16,
    offset: u16,
    ty: u8,
    usage: u8,
    usage_idx: u8,
}

#[derive(Clone, Copy, Default)]
struct StreamBinding {
    h_vb: u32,
    offset: u32,
    stride: u32,
    um_ptr: u32,
}

struct LinkedProgram {
    prog: u32,
    u_vc: i32,
    u_vi: i32,
    u_vb: i32,
    u_pc: i32,
    u_pi: i32,
    u_pb: i32,
    u_vp_fix: i32,
    u_alpha_test: i32,
    vs_inputs: Vec<(u8, u8, u32)>,
    vs_max_c: usize,
    ps_max_c: usize,
    samplers: Vec<(u32, u8, i32)>,
}

// D3DDDIQUERYTYPE_EVENT through TIMESTAMPFREQ, advertised by the adapter.
// All results are asynchronous. A timestamp marker also acts as an event
// fence because GL records it only after earlier commands have completed.
struct GpuQuery {
    kind: u32,
    ids: [u32; 2],
    active: bool,
    issued: bool,
}

impl GpuQuery {
    fn create(gl: &GlBackend, kind: u32) -> Result<Self, u32> {
        if !(8..=12).contains(&kind) {
            return Err(E_NOTIMPL);
        }
        let mut ids = [0; 2];
        unsafe { (gl.gen_queries)(2, ids.as_mut_ptr()) };
        if ids.contains(&0) || unsafe { (gl.get_error)() } != 0 {
            unsafe { (gl.delete_queries)(2, ids.as_ptr()) };
            return Err(E_FAIL);
        }
        Ok(Self {
            kind,
            ids,
            active: false,
            issued: false,
        })
    }

    fn issue(&mut self, gl: &mut GlBackend, device: u32, flags: u32) -> u32 {
        if flags == 0 {
            return S_OK;
        }
        if unsafe { (gl.get_error)() } != 0 {
            return E_FAIL;
        }
        unsafe {
            match (self.kind, flags, self.active) {
                (9, 1, false) => {
                    if gl.occlusion_owner.is_some() {
                        return E_NOTIMPL;
                    }
                    (gl.begin_query)(GL_SAMPLES_PASSED, self.ids[0]);
                }
                (9, 2, true) => (gl.end_query)(GL_SAMPLES_PASSED),
                (11, 1, false) => (gl.query_counter)(self.ids[1], GL_TIMESTAMP),
                (11, 2, true) | (8 | 10 | 12, 2, false) => {
                    (gl.query_counter)(self.ids[0], GL_TIMESTAMP)
                }
                _ => return E_INVALIDARG,
            }
            if (gl.get_error)() != 0 {
                return E_FAIL;
            }
        }
        self.active = flags == 1;
        self.issued = flags == 2;
        if self.kind == 9 {
            gl.occlusion_owner = self.active.then_some(device);
        }
        S_OK
    }

    fn data(&self, gl: &GlBackend) -> Result<u64, u32> {
        if !self.issued {
            return Err(S_FALSE);
        }
        let read = |id| -> Result<u64, u32> {
            let mut value = 0;
            unsafe {
                (gl.get_query)(id, GL_QUERY_RESULT_AVAILABLE, &mut value);
                if (gl.get_error)() != 0 {
                    return Err(E_FAIL);
                }
                if value == 0 {
                    return Err(S_FALSE);
                }
                (gl.get_query)(id, GL_QUERY_RESULT, &mut value);
                if (gl.get_error)() != 0 {
                    return Err(E_FAIL);
                }
            }
            Ok(value)
        };
        let result = read(self.ids[0])?;
        Ok(match self.kind {
            8 => 1, // event fence is signaled
            9 => result.min(u32::MAX.into()),
            10 => result,
            11 => u64::from(result < read(self.ids[1])?),
            12 => 1_000_000_000, // GL_TIMESTAMP is measured in nanoseconds
            _ => return Err(E_NOTIMPL),
        })
    }

    fn destroy(self, gl: &mut GlBackend) {
        unsafe {
            if self.kind == 9 && self.active {
                (gl.end_query)(GL_SAMPLES_PASSED);
                gl.occlusion_owner = None;
            }
            (gl.delete_queries)(2, self.ids.as_ptr());
        }
    }
}

struct D3dDevice {
    presenter: Presenter<D3d9Runtime>,
    readback: Vec<u32>,
    rt_handles: [u32; 4],
    ds_handle: u32,
    vp: (u32, u32, u32, u32),
    scissor: (i32, i32, i32, i32),
    render_states: HashMap<u32, u32>,
    tex_stage_states: HashMap<(u32, u32), u32>,
    textures: HashMap<u32, u32>,
    streams: [StreamBinding; 16],
    ib_handle: u32,
    ib_stride: u32,
    ib_um_ptr: u32,
    cur_decl: u32,
    cur_vs: u32,
    cur_ps: u32,
    vs_const_f: Vec<[f32; 4]>,
    vs_const_i: [[i32; 4]; 16],
    vs_const_b: [i32; 16],
    ps_const_f: Vec<[f32; 4]>,
    ps_const_i: [[i32; 4]; 16],
    ps_const_b: [i32; 16],
    resources: HashMap<u32, D3dResource>,
    decls: HashMap<u32, Vec<VertexElem>>,
    vshaders: HashMap<u32, CompiledShader>,
    pshaders: HashMap<u32, CompiledShader>,
    programs: HashMap<(u32, u32), Option<LinkedProgram>>,
    queries: HashMap<u32, GpuQuery>,
    draw_calls: u64,
    clear_calls: u64,
    shader_err_count: u32,
}

impl D3dDevice {
    fn new(presenter: Presenter<D3d9Runtime>) -> Self {
        let mut rs = HashMap::new();
        rs.insert(7, 1); // ZENABLE = TRUE
        rs.insert(14, 1); // ZWRITEENABLE = TRUE
        rs.insert(23, 4); // ZFUNC = LESSEQUAL
        rs.insert(22, 3); // CULLMODE = CCW
        rs.insert(19, 2); // SRCBLEND = ONE
        rs.insert(20, 1); // DESTBLEND = ZERO
        rs.insert(27, 0); // ALPHABLENDENABLE = FALSE
        rs.insert(168, 0xF); // COLORWRITEENABLE = RGBA
        rs.insert(8, 3); // FILLMODE = SOLID
        Self {
            presenter,
            readback: Vec::new(),
            rt_handles: [0; 4],
            ds_handle: 0,
            vp: (0, 0, 1024, 768),
            scissor: (0, 0, 1024, 768),
            render_states: rs,
            tex_stage_states: HashMap::new(),
            textures: HashMap::new(),
            streams: [StreamBinding::default(); 16],
            ib_handle: 0,
            ib_stride: 2,
            ib_um_ptr: 0,
            cur_decl: 0,
            cur_vs: 0,
            cur_ps: 0,
            vs_const_f: vec![[0.0; 4]; 256],
            vs_const_i: [[0; 4]; 16],
            vs_const_b: [0; 16],
            ps_const_f: vec![[0.0; 4]; 224],
            ps_const_i: [[0; 4]; 16],
            ps_const_b: [0; 16],
            resources: HashMap::new(),
            decls: HashMap::new(),
            vshaders: HashMap::new(),
            pshaders: HashMap::new(),
            programs: HashMap::new(),
            queries: HashMap::new(),
            draw_calls: 0,
            clear_calls: 0,
            shader_err_count: 0,
        }
    }

    fn present(&mut self, args: [u32; 6]) -> Result<(), u32> {
        let [
            source,
            index,
            destination,
            destination_index,
            flags,
            _interval,
        ] = args;
        // Windowed, non-broadcast Blt only. ColorFill and Flip have different
        // allocation semantics. A specified destination requires its own
        // kernel allocation and cannot be treated as the desktop.
        if flags != 1 || destination != 0 || source == 0 {
            return Err(E_NOTIMPL);
        }
        if destination_index != 0 {
            return Err(E_INVALIDARG);
        }
        let res = self.resources.get_mut(&source).ok_or(E_INVALIDARG)?;
        let sub = res.subs.get_mut(index as usize).ok_or(E_INVALIDARG)?;
        if !res.can_present || index != 0 {
            return Err(E_NOTIMPL);
        }
        if res.gl_tex == 0 || res.dirty {
            return Err(E_FAIL);
        }
        let layout = BlitLayout::new(sub.width, sub.height)?;
        with_d3d9(|st| {
            st.gl
                .as_ref()
                .ok_or(E_FAIL)?
                .read_back(res.gl_tex, layout, &mut self.readback)
        })?;
        if res.format == 22 {
            // X8R8G8B8 has no alpha channel.
            for pixel in &mut self.readback {
                *pixel |= 0xff00_0000;
            }
        }
        self.presenter
            .submit(&mut sub.frame, layout, &self.readback)?;
        if self.presenter.accepted <= 3 || self.presenter.accepted.is_multiple_of(120) {
            eprintln!(
                "[glassbone-d3d9] WDDM Present accepted #{} ({}x{}, draws={}, clears={})",
                self.presenter.accepted,
                layout.width,
                layout.height,
                self.draw_calls,
                self.clear_calls
            );
        }
        Ok(())
    }

    fn destroy_resource(&mut self, handle: u32) -> Result<(), u32> {
        let res = self.resources.get_mut(&handle).ok_or(E_INVALIDARG)?;
        for sub in &mut res.subs {
            self.presenter.free(&mut sub.frame)?;
        }
        with_d3d9(|st| {
            let gl = st.gl.as_ref().ok_or(E_FAIL)?;
            let _current = gl.acquire()?;
            gl.delete_objects(res);
            Ok::<_, u32>(())
        })?;
        self.resources.remove(&handle);
        for rt in &mut self.rt_handles {
            if *rt == handle {
                *rt = 0;
            }
        }
        if self.ds_handle == handle {
            self.ds_handle = 0;
        }
        self.textures.retain(|_, res| *res != handle);
        for stream in &mut self.streams {
            if stream.h_vb == handle {
                *stream = StreamBinding::default();
            }
        }
        if self.ib_handle == handle {
            self.ib_handle = 0;
        }
        Ok(())
    }

    fn destroy(&mut self) -> Result<(), u32> {
        for res in self.resources.values_mut() {
            for sub in &mut res.subs {
                self.presenter.free(&mut sub.frame)?;
            }
        }
        with_d3d9(|st| {
            let gl = st.gl.as_mut().ok_or(E_FAIL)?;
            let _current = gl.acquire()?;
            for (_, query) in self.queries.drain() {
                query.destroy(gl);
            }
            for res in self.resources.values_mut() {
                gl.delete_objects(res);
            }
            for (_, lp) in self.programs.drain() {
                if let Some(lp) = lp {
                    unsafe { (gl.delete_program)(lp.prog) };
                }
            }
            Ok::<_, u32>(())
        })?;
        self.presenter.close()
    }

    fn rs(&self, id: u32, default: u32) -> u32 {
        self.render_states.get(&id).copied().unwrap_or(default)
    }

    fn tss(&self, stage: u32, state: u32, default: u32) -> u32 {
        self.tex_stage_states
            .get(&(stage, state))
            .copied()
            .unwrap_or(default)
    }
}

struct UmdD3d9State {
    dev_stubs: [u32; 99],
    stubs_ready: bool,
    devices: HashMap<u32, D3dDevice>,
    gl: Option<GlBackend>,
    gl_tried: bool,
}

static UMD_D3D9: Mutex<Option<UmdD3d9State>> = Mutex::new(None);
static NEXT_OBJ_HANDLE: AtomicU32 = AtomicU32::new(0x4300_0001);

fn alloc_handle() -> u32 {
    NEXT_OBJ_HANDLE.fetch_add(1, Ordering::Relaxed)
}

fn with_d3d9<R>(f: impl FnOnce(&mut UmdD3d9State) -> R) -> R {
    let mut g = UMD_D3D9.lock().unwrap_or_else(|e| e.into_inner());
    let st = g.get_or_insert_with(|| UmdD3d9State {
        dev_stubs: [0; 99],
        stubs_ready: false,
        devices: HashMap::new(),
        gl: None,
        gl_tried: false,
    });
    f(st)
}

fn ensure_gl(st: &mut UmdD3d9State) -> Option<&mut GlBackend> {
    if !st.gl_tried {
        st.gl_tried = true;
        st.gl = GlBackend::init();
    }
    st.gl.as_mut()
}

/* ---------------- D3D9 Format / GL Mapping Helpers ---------------- */

fn is_dxt_format(fmt: u32) -> bool {
    matches!(
        fmt,
        0x3154_5844 | 0x3254_5844 | 0x3354_5844 | 0x3454_5844 | 0x3554_5844
    )
}

fn calc_surface_layout(fmt: u32, w: u32, h: u32, d: u32, flags: u32) -> (u32, u32, usize) {
    let is_buf = (flags & 0x0018_0000) != 0 || fmt == 100 || fmt == 101 || fmt == 102;
    if is_buf {
        let len = w.max(1) as usize;
        return (len as u32, len as u32, len);
    }
    let w = w.max(1);
    let h = h.max(1);
    let d = d.max(1);
    match fmt {
        0x3154_5844 => {
            let bw = w.div_ceil(4);
            let bh = h.div_ceil(4);
            let pitch = bw * 8;
            let slice = pitch * bh;
            return (pitch, slice, (slice as usize) * (d as usize));
        }
        0x3254_5844 | 0x3354_5844 | 0x3454_5844 | 0x3554_5844 => {
            let bw = w.div_ceil(4);
            let bh = h.div_ceil(4);
            let pitch = bw * 16;
            let slice = pitch * bh;
            return (pitch, slice, (slice as usize) * (d as usize));
        }
        _ => {}
    }
    let bpp: u32 = match fmt {
        28 | 50 => 1,
        23 | 24 | 25 | 26 | 51 | 80 | 111 => 2,
        20 => 3,
        21 | 22 | 31 | 32 | 34 | 35 | 75 | 77 | 112 | 114 => 4,
        113 | 115 => 8,
        116 => 16,
        _ => 4,
    };
    let pitch = (w * bpp + 3) & !3;
    let slice = pitch * h;
    (pitch, slice, (slice as usize) * (d as usize))
}

fn gl_format_for_d3d(fmt: u32) -> (u32, u32, u32, u32, Option<[i32; 4]>) {
    // Returns (internal_fmt, upload_fmt, upload_type, bpp, optional swizzle_rgba)
    const R: i32 = GL_RED as i32;
    const G: i32 = 0x1904; // GL_GREEN
    const ONE: i32 = 1;
    match fmt {
        21 => (GL_RGBA8, GL_BGRA, GL_UNSIGNED_BYTE, 4, None), // A8R8G8B8
        22 => (
            GL_RGBA8,
            GL_BGRA,
            GL_UNSIGNED_BYTE,
            4,
            Some([R, G, 0x1905, ONE]),
        ), // X8R8G8B8
        32 => (GL_RGBA8, GL_RGBA, GL_UNSIGNED_BYTE, 4, None), // A8B8G8R8
        20 => (GL_RGBA8, GL_BGR, GL_UNSIGNED_BYTE, 3, None),  // R8G8B8
        23 => (GL_RGB565, GL_RGB, GL_UNSIGNED_SHORT_5_6_5, 2, None), // R5G6B5
        25 | 24 => (GL_RGB5_A1, GL_BGRA, GL_UNSIGNED_SHORT_1_5_5_5_REV, 2, None), // A1R5G5B5
        26 => (GL_RGBA4, GL_BGRA, GL_UNSIGNED_SHORT_4_4_4_4_REV, 2, None), // A4R4G4B4
        28 => (GL_R8, GL_RED, GL_UNSIGNED_BYTE, 1, Some([ONE, ONE, ONE, R])), // A8
        50 => (GL_R8, GL_RED, GL_UNSIGNED_BYTE, 1, Some([R, R, R, ONE])), // L8
        51 => (GL_RG8, GL_RG, GL_UNSIGNED_BYTE, 2, Some([R, R, R, G])), // A8L8
        111 => (GL_R16F, GL_RED, GL_HALF_FLOAT, 2, None),
        112 => (GL_RG16F, GL_RG, GL_HALF_FLOAT, 4, None),
        113 => (GL_RGBA16F, GL_RGBA, GL_HALF_FLOAT, 8, None),
        114 => (GL_R32F, GL_RED, GL_FLOAT, 4, None),
        115 => (GL_RG32F, GL_RG, GL_FLOAT, 8, None),
        116 => (GL_RGBA32F, GL_RGBA, GL_FLOAT, 16, None),
        _ => (GL_RGBA8, GL_BGRA, GL_UNSIGNED_BYTE, 4, None),
    }
}

fn gl_cmp(func: u32) -> u32 {
    match func {
        1 => GL_NEVER,
        2 => GL_LESS,
        3 => GL_EQUAL,
        4 => GL_LEQUAL,
        5 => GL_GREATER,
        6 => GL_NOTEQUAL,
        7 => GL_GEQUAL,
        _ => GL_ALWAYS,
    }
}

fn gl_blend(b: u32) -> u32 {
    match b {
        1 => GL_ZERO,
        2 => GL_ONE,
        3 => GL_SRC_COLOR,
        4 => GL_ONE_MINUS_SRC_COLOR,
        5 => GL_SRC_ALPHA,
        6 => GL_ONE_MINUS_SRC_ALPHA,
        7 => GL_DST_ALPHA,
        8 => GL_ONE_MINUS_DST_ALPHA,
        9 => GL_DST_COLOR,
        10 => GL_ONE_MINUS_DST_COLOR,
        11 => GL_SRC_ALPHA_SATURATE,
        14 => GL_CONSTANT_COLOR,
        15 => GL_ONE_MINUS_CONSTANT_COLOR,
        _ => GL_ONE,
    }
}

fn gl_blend_op(op: u32) -> u32 {
    match op {
        2 => GL_FUNC_SUBTRACT,
        3 => GL_FUNC_REVERSE_SUBTRACT,
        4 => GL_MIN,
        5 => GL_MAX,
        _ => GL_FUNC_ADD,
    }
}

fn gl_wrap(addr: u32) -> i32 {
    match addr {
        2 => GL_MIRRORED_REPEAT,
        3 => GL_CLAMP_TO_EDGE,
        4 => GL_CLAMP_TO_BORDER,
        _ => GL_REPEAT,
    }
}

fn gl_prim_mode(prim: u32, count: u32) -> (u32, i32) {
    match prim {
        1 => (GL_POINTS, count as i32),
        2 => (GL_LINES, (count * 2) as i32),
        3 => (GL_LINE_STRIP, (count + 1) as i32),
        4 => (GL_TRIANGLES, (count * 3) as i32),
        5 => (GL_TRIANGLE_STRIP, (count + 2) as i32),
        6 => (GL_TRIANGLE_FAN, (count + 2) as i32),
        _ => (GL_TRIANGLES, (count * 3) as i32),
    }
}

fn sync_gl_texture(gl: &GlBackend, res: &mut D3dResource) {
    let target = if res.is_cube {
        GL_TEXTURE_CUBE_MAP
    } else {
        GL_TEXTURE_2D
    };
    unsafe {
        if res.gl_tex == 0 {
            (gl.gen_textures)(1, &mut res.gl_tex);
            res.dirty = true;
        }
        if !res.dirty {
            return;
        }
        res.dirty = false;
        (gl.bind_texture)(target, res.gl_tex);
        let mips_per_face = if res.is_cube {
            (res.subs.len() / 6).max(1)
        } else {
            res.subs.len().max(1)
        };
        (gl.tex_param_i)(target, GL_TEXTURE_BASE_LEVEL, 0);
        (gl.tex_param_i)(target, GL_TEXTURE_MAX_LEVEL, (mips_per_face - 1) as i32);
        (gl.tex_param_i)(target, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        (gl.tex_param_i)(target, GL_TEXTURE_MAG_FILTER, GL_LINEAR);

        if is_dxt_format(res.format) {
            let gl_comp = match res.format {
                0x3154_5844 => GL_COMPRESSED_RGBA_S3TC_DXT1_EXT,
                0x3254_5844 | 0x3354_5844 => GL_COMPRESSED_RGBA_S3TC_DXT3_EXT,
                _ => GL_COMPRESSED_RGBA_S3TC_DXT5_EXT,
            };
            let faces = if res.is_cube { 6 } else { 1 };
            for f in 0..faces {
                for m in 0..mips_per_face {
                    let Some(sub) = res.subs.get(f * mips_per_face + m) else {
                        continue;
                    };
                    let face_tgt = if res.is_cube {
                        GL_TEXTURE_CUBE_MAP_POSITIVE_X + f as u32
                    } else {
                        GL_TEXTURE_2D
                    };
                    let (_, slice_sz, _) =
                        calc_surface_layout(res.format, sub.width, sub.height, 1, 0);
                    let data = if sub.cpu_va != 0 {
                        sub.cpu_va as *const c_void
                    } else {
                        ptr::null()
                    };
                    (gl.compressed_tex_image_2d)(
                        face_tgt,
                        m as i32,
                        gl_comp,
                        sub.width.max(1) as i32,
                        sub.height.max(1) as i32,
                        0,
                        slice_sz as i32,
                        data,
                    );
                }
            }
        } else {
            let (ifmt, ufmt, utype, bpp, swiz) = gl_format_for_d3d(res.format);
            if let Some(sw) = swiz {
                (gl.tex_param_iv)(target, GL_TEXTURE_SWIZZLE_RGBA, sw.as_ptr());
            }
            (gl.pixel_store_i)(GL_UNPACK_ALIGNMENT, 1);
            let faces = if res.is_cube { 6 } else { 1 };
            for f in 0..faces {
                for m in 0..mips_per_face {
                    let Some(sub) = res.subs.get(f * mips_per_face + m) else {
                        continue;
                    };
                    let face_tgt = if res.is_cube {
                        GL_TEXTURE_CUBE_MAP_POSITIVE_X + f as u32
                    } else {
                        GL_TEXTURE_2D
                    };
                    let row_px = if bpp > 0 && sub.pitch > 0 {
                        (sub.pitch / bpp) as i32
                    } else {
                        0
                    };
                    (gl.pixel_store_i)(GL_UNPACK_ROW_LENGTH, row_px);
                    let data = if res.is_rt || sub.cpu_va == 0 {
                        ptr::null()
                    } else {
                        sub.cpu_va as *const c_void
                    };
                    (gl.tex_image_2d)(
                        face_tgt,
                        m as i32,
                        ifmt as i32,
                        sub.width.max(1) as i32,
                        sub.height.max(1) as i32,
                        0,
                        ufmt,
                        utype,
                        data,
                    );
                }
            }
            (gl.pixel_store_i)(GL_UNPACK_ROW_LENGTH, 0);
        }
    }
}

fn sync_gl_buffer(gl: &GlBackend, res: &mut D3dResource, target: u32) {
    unsafe {
        if res.gl_buf == 0 {
            (gl.gen_buffers)(1, &mut res.gl_buf);
            res.dirty = true;
        }
        (gl.bind_buffer)(target, res.gl_buf);
        if res.dirty {
            res.dirty = false;
            if let Some(sub) = res.subs.first() {
                (gl.buffer_data)(
                    target,
                    sub.byte_size as isize,
                    sub.cpu_va as *const c_void,
                    GL_DYNAMIC_DRAW,
                );
            }
        }
    }
}

fn bind_active_fbo(gl: &mut GlBackend, dev: &mut D3dDevice) -> (u32, u32) {
    let rt0 = dev.rt_handles[0];
    let ds = dev.ds_handle;

    let (w, h, color_tex) = if let Some(res) = dev.resources.get_mut(&rt0) {
        res.is_rt = true;
        sync_gl_texture(gl, res);
        let (rw, rh) = res
            .subs
            .first()
            .map_or((1024, 768), |s| (s.width.max(1), s.height.max(1)));
        (rw, rh, res.gl_tex)
    } else {
        (1024, 768, 0)
    };

    let ds_rbo = if let Some(dres) = dev.resources.get_mut(&ds) {
        let (dw, dh) = dres
            .subs
            .first()
            .map_or((w, h), |s| (s.width.max(1), s.height.max(1)));
        if dres.gl_rbo == 0 {
            unsafe {
                (gl.gen_rbos)(1, &mut dres.gl_rbo);
                (gl.bind_rbo)(GL_RENDERBUFFER, dres.gl_rbo);
                (gl.rbo_storage)(GL_RENDERBUFFER, GL_DEPTH24_STENCIL8, dw as i32, dh as i32);
            }
        }
        dres.gl_rbo
    } else {
        if gl.fallback_ds_w != w || gl.fallback_ds_h != h {
            unsafe {
                (gl.bind_rbo)(GL_RENDERBUFFER, gl.fallback_ds_rbo);
                (gl.rbo_storage)(GL_RENDERBUFFER, GL_DEPTH24_STENCIL8, w as i32, h as i32);
            }
            gl.fallback_ds_w = w;
            gl.fallback_ds_h = h;
        }
        gl.fallback_ds_rbo
    };

    unsafe {
        (gl.bind_fbo)(GL_FRAMEBUFFER, gl.work_fbo);
        (gl.fbo_tex_2d)(
            GL_FRAMEBUFFER,
            GL_COLOR_ATTACHMENT0,
            GL_TEXTURE_2D,
            color_tex,
            0,
        );
        (gl.fbo_rbo)(
            GL_FRAMEBUFFER,
            GL_DEPTH_STENCIL_ATTACHMENT,
            GL_RENDERBUFFER,
            ds_rbo,
        );
    }
    (w, h)
}

fn ensure_program(gl: &GlBackend, dev: &mut D3dDevice, vs_h: u32, ps_h: u32) -> bool {
    if dev.programs.contains_key(&(vs_h, ps_h)) {
        return dev.programs.get(&(vs_h, ps_h)).is_some_and(|p| p.is_some());
    }
    let (Some(vs), Some(ps)) = (dev.vshaders.get(&vs_h), dev.pshaders.get(&ps_h)) else {
        dev.programs.insert((vs_h, ps_h), None);
        return false;
    };
    for pin in &ps.varyings {
        if !vs.varyings.contains(pin) {
            eprintln!(
                "[glassbone-d3d9] varying mismatch (vs=0x{vs_h:x}, ps=0x{ps_h:x}): PS wants {pin}, VS exports {:?}",
                vs.varyings
            );
        }
    }
    match gl.link_program(&vs.glsl, &ps.glsl) {
        Ok(prog) => {
            let loc = |name: &str| -> i32 {
                let cs = CString::new(name).unwrap();
                unsafe { (gl.get_uniform_loc)(prog, cs.as_ptr()) }
            };
            let mut samplers = Vec::new();
            for &(snum, dim) in &ps.samplers {
                let l = loc(&format!("u_s{snum}"));
                if l >= 0 {
                    samplers.push((snum, dim, l));
                }
            }
            let lp = LinkedProgram {
                prog,
                u_vc: loc("u_vc"),
                u_vi: loc("u_vi"),
                u_vb: loc("u_vb"),
                u_pc: loc("u_pc"),
                u_pi: loc("u_pi"),
                u_pb: loc("u_pb"),
                u_vp_fix: loc("u_vp_fix"),
                u_alpha_test: loc("u_alpha_test"),
                vs_inputs: vs.vs_inputs.clone(),
                vs_max_c: vs.max_const_f.clamp(1, 256),
                ps_max_c: ps.max_const_f.clamp(1, 224),
                samplers,
            };
            dev.programs.insert((vs_h, ps_h), Some(lp));
            true
        }
        Err(err) => {
            if dev.shader_err_count < 8 {
                dev.shader_err_count += 1;
                eprintln!("[glassbone-d3d9] shader link err (vs=0x{vs_h:x}, ps=0x{ps_h:x}): {err}");
            }
            dev.programs.insert((vs_h, ps_h), None);
            false
        }
    }
}

fn apply_render_states(gl: &GlBackend, dev: &D3dDevice, fbo_w: u32, fbo_h: u32) {
    unsafe {
        // Viewport (top-down FBO coordinates matching D3D9 directly since VS flips oPos.y)
        let (vx, vy, vw, vh) = dev.vp;
        let vw = if vw == 0 { fbo_w } else { vw };
        let vh = if vh == 0 { fbo_h } else { vh };
        (gl.viewport)(vx as i32, vy as i32, vw as i32, vh as i32);

        // Scissor (top-down matching D3D9)
        if dev.rs(174, 0) != 0 {
            let (l, t, r, b) = dev.scissor;
            let sw = (r - l).max(0);
            let sh = (b - t).max(0);
            (gl.enable)(GL_SCISSOR_TEST);
            (gl.scissor)(l, t, sw, sh);
        } else {
            (gl.disable)(GL_SCISSOR_TEST);
        }

        // Depth
        if dev.rs(7, 1) != 0 {
            (gl.enable)(GL_DEPTH_TEST);
            (gl.depth_func)(gl_cmp(dev.rs(23, 4)));
        } else {
            (gl.disable)(GL_DEPTH_TEST);
        }
        (gl.depth_mask)(u8::from(dev.rs(14, 1) != 0));

        // Culling (VS flips oPos.y, inverting screen-space winding once: D3D CCW -> GL CCW)
        match dev.rs(22, 3) {
            1 => (gl.disable)(GL_CULL_FACE),
            2 => {
                (gl.enable)(GL_CULL_FACE);
                (gl.front_face)(GL_CW);
                (gl.cull_face)(GL_BACK);
            }
            _ => {
                (gl.enable)(GL_CULL_FACE);
                (gl.front_face)(GL_CCW);
                (gl.cull_face)(GL_BACK);
            }
        }

        // Blending
        if dev.rs(27, 0) != 0 {
            (gl.enable)(GL_BLEND);
            let sb = gl_blend(dev.rs(19, 2));
            let db = gl_blend(dev.rs(20, 1));
            let op = gl_blend_op(dev.rs(171, 1));
            if dev.rs(206, 0) != 0 {
                let sba = gl_blend(dev.rs(207, 2));
                let dba = gl_blend(dev.rs(208, 1));
                let opa = gl_blend_op(dev.rs(209, 1));
                (gl.blend_func_sep)(sb, db, sba, dba);
                (gl.blend_eq_sep)(op, opa);
            } else {
                (gl.blend_func_sep)(sb, db, sb, db);
                (gl.blend_eq_sep)(op, op);
            }
            let bf = dev.rs(193, 0xFFFF_FFFF);
            (gl.blend_color)(
                ((bf >> 16) & 0xFF) as f32 / 255.0,
                ((bf >> 8) & 0xFF) as f32 / 255.0,
                (bf & 0xFF) as f32 / 255.0,
                ((bf >> 24) & 0xFF) as f32 / 255.0,
            );
        } else {
            (gl.disable)(GL_BLEND);
        }

        // Color mask
        let cm = dev.rs(168, 0xF);
        (gl.color_mask)(
            u8::from((cm & 1) != 0),
            u8::from((cm & 2) != 0),
            u8::from((cm & 4) != 0),
            u8::from((cm & 8) != 0),
        );

        // Fill mode
        let pm = match dev.rs(8, 3) {
            1 => GL_POINT_MODE,
            2 => GL_LINE_MODE,
            _ => GL_FILL_MODE,
        };
        (gl.polygon_mode)(GL_FRONT_AND_BACK, pm);
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_draw(
    gl: &mut GlBackend,
    dev: &mut D3dDevice,
    indexed: bool,
    prim_type: u32,
    base_vertex: i32,
    start_or_vstart: u32,
    prim_count: u32,
    inline_indices: Option<(u32, *const u8)>,
) {
    if prim_count == 0 {
        return;
    }
    let vs_h = dev.cur_vs;
    let ps_h = dev.cur_ps;
    if vs_h == 0 || ps_h == 0 {
        return;
    }

    let (fbo_w, fbo_h) = bind_active_fbo(gl, dev);
    if !ensure_program(gl, dev, vs_h, ps_h) {
        return;
    }
    apply_render_states(gl, dev, fbo_w, fbo_h);

    // Sync any bound vertex buffers + textures before borrowing program metadata
    let decl_elems = dev.decls.get(&dev.cur_decl).cloned().unwrap_or_default();
    for s in 0..16 {
        let h_vb = dev.streams[s].h_vb;
        if h_vb != 0
            && let Some(res) = dev.resources.get_mut(&h_vb)
        {
            sync_gl_buffer(gl, res, GL_ARRAY_BUFFER);
        }
    }
    if indexed && inline_indices.is_none() && dev.ib_handle != 0 {
        let ib_h = dev.ib_handle;
        if let Some(res) = dev.resources.get_mut(&ib_h) {
            sync_gl_buffer(gl, res, GL_ELEMENT_ARRAY_BUFFER);
        }
    }

    let samplers_to_bind = dev
        .programs
        .get(&(vs_h, ps_h))
        .and_then(|o| o.as_ref())
        .map(|p| p.samplers.clone())
        .unwrap_or_default();

    for &(snum, dim, _) in &samplers_to_bind {
        let h_tex = dev.textures.get(&snum).copied().unwrap_or(0);
        if h_tex != 0
            && let Some(res) = dev.resources.get_mut(&h_tex)
        {
            sync_gl_texture(gl, res);
        }
        let _ = dim;
    }

    let Some(Some(lp)) = dev.programs.get(&(vs_h, ps_h)) else {
        return;
    };

    unsafe {
        (gl.use_program)(lp.prog);
        (gl.bind_vao)(gl.vao);

        // Upload shader constants
        if lp.u_vc >= 0 {
            (gl.uniform4fv)(
                lp.u_vc,
                lp.vs_max_c as i32,
                dev.vs_const_f.as_ptr() as *const f32,
            );
        }
        if lp.u_vi >= 0 {
            (gl.uniform4iv)(lp.u_vi, 16, dev.vs_const_i.as_ptr() as *const i32);
        }
        if lp.u_vb >= 0 {
            (gl.uniform1iv)(lp.u_vb, 16, dev.vs_const_b.as_ptr());
        }
        if lp.u_pc >= 0 {
            (gl.uniform4fv)(
                lp.u_pc,
                lp.ps_max_c as i32,
                dev.ps_const_f.as_ptr() as *const f32,
            );
        }
        if lp.u_pi >= 0 {
            (gl.uniform4iv)(lp.u_pi, 16, dev.ps_const_i.as_ptr() as *const i32);
        }
        if lp.u_pb >= 0 {
            (gl.uniform1iv)(lp.u_pb, 16, dev.ps_const_b.as_ptr());
        }
        if lp.u_vp_fix >= 0 {
            let vw = (if dev.vp.2 == 0 { fbo_w } else { dev.vp.2 }).max(1) as f32;
            let vh = (if dev.vp.3 == 0 { fbo_h } else { dev.vp.3 }).max(1) as f32;
            (gl.uniform4f)(lp.u_vp_fix, -1.0 / vw, 1.0 / vh, 0.0, 0.0);
        }
        if lp.u_alpha_test >= 0 {
            let en = if dev.rs(15, 0) != 0 { 1.0 } else { 0.0 };
            let aref = (dev.rs(24, 0) & 0xFF) as f32 / 255.0;
            let afunc = dev.rs(25, 8) as f32;
            (gl.uniform4f)(lp.u_alpha_test, en, aref, afunc, 0.0);
        }

        // Bind textures & sampler states
        for &(snum, dim, uloc) in &lp.samplers {
            let unit = snum.min(15);
            (gl.active_texture)(GL_TEXTURE0 + unit);
            let h_tex = dev.textures.get(&snum).copied().unwrap_or(0);
            let (gl_tex, target, has_mips) = if let Some(res) = dev.resources.get(&h_tex) {
                let tgt = if res.is_cube {
                    GL_TEXTURE_CUBE_MAP
                } else {
                    GL_TEXTURE_2D
                };
                (
                    if res.gl_tex != 0 {
                        res.gl_tex
                    } else if dim == 3 {
                        gl.default_tex_cube
                    } else {
                        gl.default_tex_2d
                    },
                    tgt,
                    res.subs.len() > if res.is_cube { 6 } else { 1 },
                )
            } else if dim == 3 {
                (gl.default_tex_cube, GL_TEXTURE_CUBE_MAP, false)
            } else {
                (gl.default_tex_2d, GL_TEXTURE_2D, false)
            };
            (gl.bind_texture)(target, gl_tex);
            let addr_u = gl_wrap(dev.tss(snum, 13, 1));
            let addr_v = gl_wrap(dev.tss(snum, 14, 1));
            let addr_w = gl_wrap(dev.tss(snum, 25, 1));
            let mag_f = if dev.tss(snum, 16, 2) <= 1 {
                GL_NEAREST
            } else {
                GL_LINEAR
            };
            let min_raw = dev.tss(snum, 17, 2);
            let mip_raw = dev.tss(snum, 18, 0);
            let min_f = if !has_mips || mip_raw == 0 {
                if min_raw <= 1 { GL_NEAREST } else { GL_LINEAR }
            } else if mip_raw == 1 {
                if min_raw <= 1 {
                    GL_NEAREST_MIPMAP_NEAREST
                } else {
                    GL_LINEAR_MIPMAP_NEAREST
                }
            } else if min_raw <= 1 {
                GL_NEAREST_MIPMAP_LINEAR
            } else {
                GL_LINEAR_MIPMAP_LINEAR
            };
            (gl.tex_param_i)(target, GL_TEXTURE_WRAP_S, addr_u);
            (gl.tex_param_i)(target, GL_TEXTURE_WRAP_T, addr_v);
            if target == GL_TEXTURE_CUBE_MAP || target == GL_TEXTURE_3D {
                (gl.tex_param_i)(target, GL_TEXTURE_WRAP_R, addr_w);
            }
            (gl.tex_param_i)(target, GL_TEXTURE_MAG_FILTER, mag_f);
            (gl.tex_param_i)(target, GL_TEXTURE_MIN_FILTER, min_f);
            (gl.uniform1i)(uloc, unit as i32);
        }

        // Bind vertex attributes matching VS semantic inputs
        let mut enabled_mask = 0u32;
        for &(usage, uidx, loc) in &lp.vs_inputs {
            if let Some(el) = decl_elems
                .iter()
                .find(|e| e.usage == usage && e.usage_idx == uidx)
            {
                let si = el.stream as usize;
                if si >= dev.streams.len() {
                    continue;
                }
                let sb = dev.streams[si];
                let gl_vb = if sb.h_vb != 0 {
                    dev.resources.get(&sb.h_vb).map_or(0, |r| r.gl_buf)
                } else if sb.um_ptr != 0 {
                    let bytes = (sb.stride as usize).max(16) * (prim_count as usize * 3 + 64);
                    (gl.bind_buffer)(GL_ARRAY_BUFFER, gl.um_vb);
                    (gl.buffer_data)(
                        GL_ARRAY_BUFFER,
                        bytes as isize,
                        sb.um_ptr as *const c_void,
                        GL_DYNAMIC_DRAW,
                    );
                    gl.um_vb
                } else {
                    0
                };
                if gl_vb == 0 {
                    continue;
                }
                (gl.bind_buffer)(GL_ARRAY_BUFFER, gl_vb);
                let (size, ty, norm): (i32, u32, u8) = match el.ty {
                    0 => (1, GL_FLOAT, 0),
                    1 => (2, GL_FLOAT, 0),
                    2 => (3, GL_FLOAT, 0),
                    3 => (4, GL_FLOAT, 0),
                    4 => (GL_BGRA as i32, GL_UNSIGNED_BYTE, 1), // D3DCOLOR (BGRA -> RGBA normalized!)
                    5 => (4, GL_UNSIGNED_BYTE, 0),              // UBYTE4
                    6 => (2, GL_SHORT, 0),                      // SHORT2
                    7 => (4, GL_SHORT, 0),                      // SHORT4
                    8 => (4, GL_UNSIGNED_BYTE, 1),              // UBYTE4N
                    9 => (2, GL_SHORT, 1),                      // SHORT2N
                    10 => (4, GL_SHORT, 1),                     // SHORT4N
                    11 => (2, GL_UNSIGNED_SHORT, 1),            // USHORT2N
                    12 => (4, GL_UNSIGNED_SHORT, 1),            // USHORT4N
                    15 => (2, GL_HALF_FLOAT, 0),                // FLOAT16_2
                    16 => (4, GL_HALF_FLOAT, 0),                // FLOAT16_4
                    _ => (4, GL_FLOAT, 0),
                };
                let off = (sb.offset as usize) + (el.offset as usize);
                (gl.enable_attrib)(loc);
                (gl.attrib_ptr)(loc, size, ty, norm, sb.stride as i32, off as *const c_void);
                enabled_mask |= 1u32.wrapping_shl(loc);
            }
        }
        for loc in 0..16u32 {
            if (enabled_mask & 1u32.wrapping_shl(loc)) == 0 {
                (gl.disable_attrib)(loc);
            }
        }

        let (mode, count) = gl_prim_mode(prim_type, prim_count);
        if indexed {
            let (idx_stride, ib_buf, byte_off) = if let Some((isz, iptr)) = inline_indices {
                let bytes = (count.max(0) as usize) * (isz as usize);
                (gl.bind_buffer)(GL_ELEMENT_ARRAY_BUFFER, gl.um_ib);
                (gl.buffer_data)(
                    GL_ELEMENT_ARRAY_BUFFER,
                    bytes as isize,
                    iptr as *const c_void,
                    GL_DYNAMIC_DRAW,
                );
                (isz, gl.um_ib, 0usize)
            } else if dev.ib_handle != 0 {
                let buf = dev.resources.get(&dev.ib_handle).map_or(0, |r| r.gl_buf);
                (
                    dev.ib_stride,
                    buf,
                    (start_or_vstart as usize) * (dev.ib_stride as usize),
                )
            } else if dev.ib_um_ptr != 0 {
                let bytes = (count.max(0) as usize) * (dev.ib_stride as usize);
                (gl.bind_buffer)(GL_ELEMENT_ARRAY_BUFFER, gl.um_ib);
                (gl.buffer_data)(
                    GL_ELEMENT_ARRAY_BUFFER,
                    bytes as isize,
                    (dev.ib_um_ptr as usize + (start_or_vstart as usize) * (dev.ib_stride as usize))
                        as *const c_void,
                    GL_DYNAMIC_DRAW,
                );
                (dev.ib_stride, gl.um_ib, 0usize)
            } else {
                (2, 0, 0)
            };
            if ib_buf != 0 {
                (gl.bind_buffer)(GL_ELEMENT_ARRAY_BUFFER, ib_buf);
                let gl_itype = if idx_stride == 4 {
                    GL_UNSIGNED_INT
                } else {
                    GL_UNSIGNED_SHORT
                };
                (gl.draw_elems_base)(
                    mode,
                    count,
                    gl_itype,
                    byte_off as *const c_void,
                    base_vertex,
                );
            }
        } else {
            (gl.draw_arrays)(mode, start_or_vstart as i32, count);
        }
    }
}

/* ---------------- D3DDDI_DEVICEFUNCS Slot Table (WDDM 1.1) ---------------- */

const DEVICE_SLOTS: [(&str, u16); 99] = [
    ("SetRenderState", 8),
    ("UpdateWInfo", 8),
    ("ValidateDevice", 8),
    ("SetTextureStageState", 8),
    ("SetTexture", 12),
    ("SetPixelShader", 8),
    ("SetPixelShaderConst", 12),
    ("SetStreamSourceUm", 12),
    ("SetIndices", 8),
    ("SetIndicesUm", 12),
    ("DrawPrimitive", 8),
    ("DrawIndexedPrimitive", 8),
    ("DrawRectPatch", 16),
    ("DrawTriPatch", 16),
    ("DrawPrimitive2", 8),
    ("DrawIndexedPrimitive2", 20),
    ("VolBlt", 8),
    ("BufBlt", 8),
    ("TexBlt", 8),
    ("StateSet", 8),
    ("SetPriority", 8),
    ("Clear", 16),
    ("UpdatePalette", 12),
    ("SetPalette", 8),
    ("SetVertexShaderConst", 12),
    ("MultiplyTransform", 8),
    ("SetTransform", 8),
    ("SetViewport", 8),
    ("SetZRange", 8),
    ("SetMaterial", 8),
    ("SetLight", 12),
    ("CreateLight", 8),
    ("DestroyLight", 8),
    ("SetClipPlane", 8),
    ("GetInfo", 16),
    ("Lock", 8),
    ("Unlock", 8),
    ("CreateResource", 8),
    ("DestroyResource", 8),
    ("SetDisplayMode", 8),
    ("Present", 8),
    ("Flush", 4),
    ("CreateVertexShaderFunc", 12),
    ("DeleteVertexShaderFunc", 8),
    ("SetVertexShaderFunc", 8),
    ("CreateVertexShaderDecl", 12),
    ("DeleteVertexShaderDecl", 8),
    ("SetVertexShaderDecl", 8),
    ("SetVertexShaderConstI", 12),
    ("SetVertexShaderConstB", 12),
    ("SetScissorRect", 8),
    ("SetStreamSource", 8),
    ("SetStreamSourceFreq", 8),
    ("SetConvolutionKernelMono", 8),
    ("ComposeRects", 8),
    ("Blt", 8),
    ("ColorFill", 8),
    ("DepthFill", 8),
    ("CreateQuery", 8),
    ("DestroyQuery", 8),
    ("IssueQuery", 8),
    ("GetQueryData", 8),
    ("SetRenderTarget", 8),
    ("SetDepthStencil", 8),
    ("GenerateMipSubLevels", 8),
    ("SetPixelShaderConstI", 12),
    ("SetPixelShaderConstB", 12),
    ("CreatePixelShader", 12),
    ("DeletePixelShader", 8),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("DestroyDevice", 4),
    ("QueryResourceResidency", 8),
    ("OpenResource", 8),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
    ("", 0),
];

/// `HRESULT APIENTRY CreateDevice(HANDLE hAdapter, D3DDDIARG_CREATEDEVICE* pCreateData)`.
pub unsafe fn umd_create_device_32(
    args: *const u32,
    alloc_dev_cb: impl Fn(&str, u8, u16) -> u32,
) -> u64 {
    if args.is_null() {
        return E_INVALIDARG as u64;
    }
    let p = unsafe { *args.add(1) } as *mut u32;
    if p.is_null() {
        return E_INVALIDARG as u64;
    }
    let device = unsafe { *p };
    let callbacks = unsafe { *p.add(3) };
    let funcs_va = unsafe { *p.add(10) };
    if callbacks < 0x10000
        || callbacks.checked_add(64).is_none()
        || funcs_va < 0x10000
        || funcs_va
            .checked_add((DEVICE_SLOTS.len() * 4) as u32)
            .is_none()
    {
        return E_INVALIDARG as u64;
    }
    let table = unsafe { ptr::read_unaligned(callbacks as *const [u32; 16]) };
    let runtime = match D3d9Runtime::new(device, table) {
        Ok(runtime) => runtime,
        Err(hr) => return hr as u64,
    };
    let setup = with_d3d9(|st| {
        let _current = ensure_gl(st).ok_or(E_FAIL)?.acquire()?;
        if !st.stubs_ready {
            for (slot, &(name, ab)) in DEVICE_SLOTS.iter().enumerate() {
                if ab > 0 && st.dev_stubs[slot] == 0 {
                    let full = format!("glassbone_umd32!{name}");
                    st.dev_stubs[slot] = alloc_dev_cb(&full, slot as u8, ab);
                    if st.dev_stubs[slot] == 0 {
                        return Err(E_OUTOFMEMORY);
                    }
                }
            }
            st.stubs_ready = true;
        }
        Ok(())
    });
    if let Err(hr) = setup {
        return hr as u64;
    }
    // Never hold UMD_D3D9 while entering the Windows runtime.
    let presenter = match Presenter::open(runtime) {
        Ok(presenter) => presenter,
        Err(hr) => return hr as u64,
    };
    let hdev = alloc_handle();
    with_d3d9(|st| {
        let dst = funcs_va as *mut u32;
        for (slot, &stub_va) in st.dev_stubs.iter().enumerate() {
            if stub_va != 0 {
                unsafe { ptr::write_unaligned(dst.add(slot), stub_va) };
            }
        }
        st.devices.insert(hdev, D3dDevice::new(presenter));
    });
    unsafe { *p = hdev };
    eprintln!("[glassbone-d3d9] CreateDevice -> hDevice=0x{hdev:x}");
    S_OK as u64
}

/// Dispatch a 32-bit `D3DDDI_DEVICEFUNCS` callback (`slot` = 0..98).
pub unsafe fn umd_device_cb_32(slot: u8, args: *const u32) -> u64 {
    let Some(&(_, bytes)) = DEVICE_SLOTS.get(slot as usize) else {
        return E_INVALIDARG as u64;
    };
    if args.is_null() || bytes < 4 {
        return E_INVALIDARG as u64;
    }
    let params = unsafe { core::slice::from_raw_parts(args, usize::from(bytes / 4)) };
    let hdev = params[0];
    let a1 = params.get(1).copied().unwrap_or(0);
    let a2 = params.get(2).copied().unwrap_or(0);
    let a3 = params.get(3).copied().unwrap_or(0);

    if matches!(slot, 38 | 40 | 91) {
        // Temporarily detach this device. Reentrant DDIs cannot mutate or
        // destroy its resources while a callback is running, and other
        // devices can continue using the backend.
        let Some(mut dev) = with_d3d9(|st| st.devices.remove(&hdev)) else {
            return E_INVALIDARG as u64;
        };
        let result = match slot {
            38 => dev.destroy_resource(a1),
            40 if a1 < 0x10000 || a1.checked_add(24).is_none() => Err(E_INVALIDARG),
            40 => dev.present(unsafe { ptr::read_unaligned(a1 as *const [u32; 6]) }),
            _ => dev.destroy(),
        };
        if slot != 91 || result.is_err() {
            with_d3d9(|st| st.devices.insert(hdev, dev));
        }
        return result.err().unwrap_or(S_OK) as u64;
    }

    with_d3d9(|st| {
        if !st.devices.contains_key(&hdev) {
            return E_INVALIDARG as u64;
        }
        // GL_SAMPLES_PASSED is scoped to the shared GL context. Never count
        // another device's draws toward this device's occlusion result.
        if matches!(slot, 10 | 11 | 14 | 15)
            && st
                .gl
                .as_ref()
                .and_then(|gl| gl.occlusion_owner)
                .is_some_and(|owner| owner != hdev)
        {
            return E_NOTIMPL as u64;
        }
        let _current = if matches!(slot, 10 | 11 | 14 | 15 | 21 | 41 | 55 | 58..=61 | 64) {
            match st.gl.as_ref().ok_or(E_FAIL).and_then(GlBackend::acquire) {
                Ok(current) => Some(current),
                Err(hr) => return hr as u64,
            }
        } else {
            None
        };
        let hr: u32 = match slot {
            // 0: SetRenderState
            0 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    dev.render_states
                        .insert(unsafe { *p }, unsafe { *p.add(1) });
                }
                S_OK
            }
            // 2: ValidateDevice
            2 => {
                let p = a1 as *mut u32;
                if !p.is_null() {
                    unsafe { *p = 1 };
                }
                S_OK
            }
            // 3: SetTextureStageState (includes sampler states 13..30)
            3 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    dev.tex_stage_states
                        .insert((unsafe { *p }, unsafe { *p.add(1) }), unsafe { *p.add(2) });
                }
                S_OK
            }
            // 4: SetTexture(hDev, Stage, hResource)
            4 => {
                if let Some(dev) = st.devices.get_mut(&hdev) {
                    dev.textures.insert(a1, a2);
                }
                S_OK
            }
            // 5: SetPixelShader
            5 => {
                if let Some(dev) = st.devices.get_mut(&hdev) {
                    dev.cur_ps = a1;
                }
                S_OK
            }
            // 6: SetPixelShaderConst
            6 => {
                let p = a1 as *const u32;
                let vals = a2 as *const f32;
                if !p.is_null()
                    && !vals.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    let reg = unsafe { *p } as usize;
                    let cnt = unsafe { *p.add(1) } as usize;
                    for i in 0..cnt {
                        if reg + i < dev.ps_const_f.len() {
                            unsafe {
                                dev.ps_const_f[reg + i] = [
                                    *vals.add(i * 4),
                                    *vals.add(i * 4 + 1),
                                    *vals.add(i * 4 + 2),
                                    *vals.add(i * 4 + 3),
                                ];
                            }
                        }
                    }
                }
                S_OK
            }
            // 7: SetStreamSourceUm
            7 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    let stream = unsafe { *p } as usize;
                    if stream < dev.streams.len() {
                        dev.streams[stream] = StreamBinding {
                            h_vb: 0,
                            offset: 0,
                            stride: unsafe { *p.add(1) },
                            um_ptr: a2,
                        };
                    }
                }
                S_OK
            }
            // 8: SetIndices
            8 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    dev.ib_handle = unsafe { *p };
                    dev.ib_stride = unsafe { *p.add(1) };
                    dev.ib_um_ptr = 0;
                }
                S_OK
            }
            // 9: SetIndicesUm
            9 => {
                if let Some(dev) = st.devices.get_mut(&hdev) {
                    dev.ib_handle = 0;
                    dev.ib_stride = a1;
                    dev.ib_um_ptr = a2;
                }
                S_OK
            }
            // 10: DrawPrimitive(hDev, D3DDDIARG_DRAWPRIMITIVE*)
            10 => {
                let p = a1 as *const u32;
                if !p.is_null() {
                    let prim = unsafe { *p };
                    let vstart = unsafe { *p.add(1) };
                    let pcnt = unsafe { *p.add(2) };
                    if ensure_gl(st).is_some()
                        && let (Some(gl), Some(dev)) = (st.gl.as_mut(), st.devices.get_mut(&hdev))
                    {
                        dev.draw_calls += 1;
                        execute_draw(gl, dev, false, prim, 0, vstart, pcnt, None);
                    }
                }
                S_OK
            }
            // 11: DrawIndexedPrimitive(hDev, D3DDDIARG_DRAWINDEXEDPRIMITIVE*)
            11 => {
                let p = a1 as *const u32;
                if !p.is_null() {
                    let prim = unsafe { *p };
                    let base_v = unsafe { *p.add(1) } as i32;
                    let start_idx = unsafe { *p.add(4) };
                    let pcnt = unsafe { *p.add(5) };
                    if ensure_gl(st).is_some()
                        && let (Some(gl), Some(dev)) = (st.gl.as_mut(), st.devices.get_mut(&hdev))
                    {
                        dev.draw_calls += 1;
                        execute_draw(gl, dev, true, prim, base_v, start_idx, pcnt, None);
                    }
                }
                S_OK
            }
            // 14: DrawPrimitive2(hDev, D3DDDIARG_DRAWPRIMITIVE2*)
            14 => {
                let p = a1 as *const u32;
                if !p.is_null() {
                    let prim = unsafe { *p };
                    let voff = unsafe { *p.add(1) };
                    let pcnt = unsafe { *p.add(2) };
                    if ensure_gl(st).is_some()
                        && let (Some(gl), Some(dev)) = (st.gl.as_mut(), st.devices.get_mut(&hdev))
                    {
                        let stride = dev.streams[0].stride.max(1);
                        dev.draw_calls += 1;
                        execute_draw(gl, dev, false, prim, 0, voff / stride, pcnt, None);
                    }
                }
                S_OK
            }
            // 15: DrawIndexedPrimitive2(hDev, pData, IndexSize, pIndices, pFlagBuf)
            15 => {
                let p = a1 as *const u32;
                if !p.is_null() {
                    let prim = unsafe { *p };
                    let base_off = unsafe { *p.add(1) } as i32;
                    let start_off = unsafe { *p.add(4) };
                    let pcnt = unsafe { *p.add(5) };
                    if ensure_gl(st).is_some()
                        && let (Some(gl), Some(dev)) = (st.gl.as_mut(), st.devices.get_mut(&hdev))
                    {
                        let stride = dev.streams[0].stride.max(1) as i32;
                        let isz = a2.max(2);
                        let iptr = (a3 as usize + start_off as usize) as *const u8;
                        dev.draw_calls += 1;
                        execute_draw(
                            gl,
                            dev,
                            true,
                            prim,
                            base_off / stride,
                            0,
                            pcnt,
                            if a3 != 0 { Some((isz, iptr)) } else { None },
                        );
                    }
                }
                S_OK
            }
            // 17: BufBlt(hDev, D3DDDIARG_BUFFERBLT*)
            17 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    let h_dst = unsafe { *p };
                    let h_src = unsafe { *p.add(1) };
                    let dst_off = unsafe { *p.add(2) } as usize;
                    let src_off = unsafe { *p.add(3) } as usize;
                    let src_len = unsafe { *p.add(4) } as usize;
                    let src_info = dev
                        .resources
                        .get(&h_src)
                        .and_then(|r| r.subs.first())
                        .map(|s| (s.cpu_va, s.byte_size));
                    if let (Some((sva, ssz)), Some(dst)) = (src_info, dev.resources.get_mut(&h_dst))
                        && let Some(dsub) = dst.subs.first()
                        && sva != 0
                        && dsub.cpu_va != 0
                    {
                        let n = src_len
                            .min(ssz.saturating_sub(src_off))
                            .min(dsub.byte_size.saturating_sub(dst_off));
                        unsafe {
                            ptr::copy_nonoverlapping(
                                (sva as usize + src_off) as *const u8,
                                (dsub.cpu_va as usize + dst_off) as *mut u8,
                                n,
                            );
                        }
                        dst.dirty = true;
                    }
                }
                S_OK
            }
            // 18: TexBlt(hDev, D3DDDIARG_TEXBLT*)
            18 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    let h_dst = unsafe { *p };
                    let h_src = unsafe { *p.add(1) };
                    let dst_x = unsafe { *p.add(3) } as i32;
                    let dst_y = unsafe { *p.add(4) } as i32;
                    let src_l = unsafe { *p.add(5) } as i32;
                    let src_t = unsafe { *p.add(6) } as i32;
                    let src_r = unsafe { *p.add(7) } as i32;
                    let src_b = unsafe { *p.add(8) } as i32;
                    if h_src == h_dst {
                        return E_INVALIDARG as u64;
                    }
                    if let [Some(src), Some(dst)] = dev.resources.get_disjoint_mut([&h_src, &h_dst])
                    {
                        let full = (dst_x == 0 && dst_y == 0 && src_l == 0 && src_t == 0)
                            && ((src_r == 0 && src_b == 0)
                                || src.subs.first().is_some_and(|s| {
                                    src_r >= s.width as i32 && src_b >= s.height as i32
                                }));
                        if full || src.subs.len() > 1 {
                            let n = src.subs.len().min(dst.subs.len());
                            for i in 0..n {
                                let ss = &src.subs[i];
                                let ds = &dst.subs[i];
                                if ss.cpu_va != 0 && ds.cpu_va != 0 {
                                    let copy_bytes = ss.byte_size.min(ds.byte_size);
                                    unsafe {
                                        ptr::copy_nonoverlapping(
                                            ss.cpu_va as *const u8,
                                            ds.cpu_va as *mut u8,
                                            copy_bytes,
                                        );
                                    }
                                }
                            }
                        } else if let (Some(ss), Some(ds)) = (src.subs.first(), dst.subs.first())
                            && ss.cpu_va != 0
                            && ds.cpu_va != 0
                        {
                            let (_, _, _, bpp, _) = gl_format_for_d3d(dst.format);
                            let rw = (src_r - src_l).max(0) as usize;
                            let rh = (src_b - src_t).max(0) as usize;
                            if is_dxt_format(dst.format) {
                                let bsz = if dst.format == 0x3154_5844 { 8 } else { 16 };
                                let bx0 = (src_l.max(0) as usize) / 4;
                                let by0 = (src_t.max(0) as usize) / 4;
                                let dbx0 = (dst_x.max(0) as usize) / 4;
                                let dby0 = (dst_y.max(0) as usize) / 4;
                                let bw = rw.div_ceil(4);
                                let bh = rh.div_ceil(4);
                                for row in 0..bh {
                                    let so = (by0 + row) * (ss.pitch as usize) + bx0 * bsz;
                                    let do_ = (dby0 + row) * (ds.pitch as usize) + dbx0 * bsz;
                                    let len = bw * bsz;
                                    if so + len <= ss.byte_size && do_ + len <= ds.byte_size {
                                        unsafe {
                                            ptr::copy_nonoverlapping(
                                                (ss.cpu_va as usize + so) as *const u8,
                                                (ds.cpu_va as usize + do_) as *mut u8,
                                                len,
                                            );
                                        }
                                    }
                                }
                            } else {
                                let row_bytes = rw * (bpp as usize);
                                for row in 0..rh {
                                    let so = ((src_t.max(0) as usize) + row) * (ss.pitch as usize)
                                        + (src_l.max(0) as usize) * (bpp as usize);
                                    let do_ = ((dst_y.max(0) as usize) + row) * (ds.pitch as usize)
                                        + (dst_x.max(0) as usize) * (bpp as usize);
                                    if so + row_bytes <= ss.byte_size
                                        && do_ + row_bytes <= ds.byte_size
                                    {
                                        unsafe {
                                            ptr::copy_nonoverlapping(
                                                (ss.cpu_va as usize + so) as *const u8,
                                                (ds.cpu_va as usize + do_) as *mut u8,
                                                row_bytes,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        dst.dirty = true;
                    }
                }
                S_OK
            }
            // 19: StateSet
            19 => {
                let p = a1 as *mut u32;
                if !p.is_null() {
                    let op = unsafe { *p };
                    if op == 0 || op == 5 {
                        unsafe { *p.add(2) = alloc_handle() };
                    }
                }
                S_OK
            }
            // 21: Clear(hDev, D3DDDIARG_CLEAR*, NumRect, const RECT*)
            21 => {
                let p = a1 as *const u32;
                if !p.is_null() {
                    let flags = unsafe { *p };
                    let color = unsafe { *p.add(1) };
                    let depth = f32::from_bits(unsafe { *p.add(2) });
                    let stencil = unsafe { *p.add(3) };
                    if ensure_gl(st).is_some()
                        && let (Some(gl), Some(dev)) = (st.gl.as_mut(), st.devices.get_mut(&hdev))
                    {
                        dev.clear_calls += 1;
                        let (w, h) = bind_active_fbo(gl, dev);
                        let mut mask = 0u32;
                        unsafe {
                            (gl.viewport)(0, 0, w as i32, h as i32);
                            (gl.disable)(GL_SCISSOR_TEST);
                            (gl.color_mask)(1, 1, 1, 1);
                            (gl.depth_mask)(1);
                            if (flags & 1) != 0 {
                                let a = ((color >> 24) & 0xFF) as f32 / 255.0;
                                let r = ((color >> 16) & 0xFF) as f32 / 255.0;
                                let g = ((color >> 8) & 0xFF) as f32 / 255.0;
                                let b = (color & 0xFF) as f32 / 255.0;
                                (gl.clear_color)(r, g, b, a);
                                mask |= GL_COLOR_BUFFER_BIT;
                            }
                            if (flags & 2) != 0 {
                                (gl.clear_depth)(depth as f64);
                                mask |= GL_DEPTH_BUFFER_BIT;
                            }
                            if (flags & 4) != 0 {
                                (gl.clear_stencil)(stencil as i32);
                                mask |= GL_STENCIL_BUFFER_BIT;
                            }
                            if mask != 0 {
                                (gl.clear)(mask);
                            }
                        }
                    }
                }
                S_OK
            }
            // 24: SetVertexShaderConst
            24 => {
                let p = a1 as *const u32;
                let vals = a2 as *const f32;
                if !p.is_null()
                    && !vals.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    let reg = unsafe { *p } as usize;
                    let cnt = unsafe { *p.add(1) } as usize;
                    for i in 0..cnt {
                        if reg + i < dev.vs_const_f.len() {
                            unsafe {
                                dev.vs_const_f[reg + i] = [
                                    *vals.add(i * 4),
                                    *vals.add(i * 4 + 1),
                                    *vals.add(i * 4 + 2),
                                    *vals.add(i * 4 + 3),
                                ];
                            }
                        }
                    }
                }
                S_OK
            }
            // 27: SetViewport
            27 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    dev.vp = unsafe { (*p, *p.add(1), *p.add(2), *p.add(3)) };
                }
                S_OK
            }
            // 35: Lock
            35 => {
                let p = a1 as *mut u8;
                if p.is_null() {
                    return E_INVALIDARG as u64;
                }
                let hres = unsafe { *(p as *const u32) };
                let sub_idx = unsafe { *(p.add(4) as *const u32) } as usize;
                let res_info = st.devices.get_mut(&hdev).and_then(|dev| {
                    dev.resources
                        .get_mut(&hres)
                        .and_then(|r| r.subs.get_mut(sub_idx))
                        .and_then(|s| {
                            if s.cpu_va == 0 {
                                let mem = Low32::new(s.byte_size).ok()?;
                                s.cpu_va = mem.va;
                                s.owned = Some(mem);
                            }
                            Some((s.cpu_va, s.pitch, s.slice_pitch))
                        })
                });
                if let Some((va, pitch, slice)) = res_info {
                    unsafe {
                        ptr::copy_nonoverlapping(va.to_le_bytes().as_ptr(), p.add(32), 4);
                        ptr::copy_nonoverlapping(pitch.to_le_bytes().as_ptr(), p.add(36), 4);
                        ptr::copy_nonoverlapping(slice.to_le_bytes().as_ptr(), p.add(40), 4);
                    }
                    S_OK
                } else {
                    E_INVALIDARG
                }
            }
            // 36: Unlock
            36 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                    && let Some(res) = dev.resources.get_mut(unsafe { &*p })
                {
                    res.dirty = true;
                }
                S_OK
            }
            // 37: CreateResource
            37 => {
                let p = a1 as *mut u8;
                if p.is_null() {
                    return E_INVALIDARG as u64;
                }
                let fmt = unsafe { *(p as *const u32) };
                let multisample = unsafe { *(p.add(8) as *const u32) };
                let surf_list_va = unsafe { *(p.add(16) as *const u32) };
                let surf_count = unsafe { *(p.add(20) as *const u32) } as usize;
                let flags = unsafe { *(p.add(48) as *const u32) };
                if surf_count == 0
                    || surf_count > 4096
                    || surf_list_va < 0x10000
                    || surf_list_va.checked_add((surf_count * 24) as u32).is_none()
                {
                    return E_INVALIDARG as u64;
                }
                if flags & (0x800 | 0xc000_0000) != 0 {
                    // Shared or protected resources require a runtime resource
                    // handle and cannot use a private device allocation.
                    return E_NOTIMPL as u64;
                }
                let is_rt = (flags & 0x0000_8001) != 0; // RenderTarget | Primary
                let is_ds = (flags & 0x0000_0002) != 0; // ZBuffer
                let is_cube = (flags & 0x0002_0000) != 0; // CubeMap

                let is_buffer = flags & 0x0018_0000 != 0 || matches!(fmt, 100..=102);
                let mut subs = Vec::with_capacity(surf_count);
                for i in 0..surf_count {
                    let sp = (surf_list_va as usize + i * 24) as *const u32;
                    let [w, h, d, sys_ptr, sys_pitch, sys_slice] =
                        unsafe { ptr::read_unaligned(sp.cast::<[u32; 6]>()) };
                    if w == 0
                        || (!is_buffer
                            && (!(1..=16384).contains(&h)
                                || w > 16384
                                || d > 2048
                                || (w as u64) * (h as u64) * 16 > u32::MAX as u64))
                    {
                        return E_INVALIDARG as u64;
                    }
                    let (calc_pitch, calc_slice, byte_size) =
                        calc_surface_layout(fmt, w, h, d, flags);
                    let pitch = if sys_pitch != 0 {
                        sys_pitch
                    } else {
                        calc_pitch
                    };
                    let slice = if sys_slice != 0 {
                        sys_slice
                    } else {
                        calc_slice
                    };
                    let alloc_bytes = byte_size.max((slice as usize) * (d.max(1) as usize));
                    if alloc_bytes > 0x7e00_0000
                        || (sys_ptr != 0 && sys_ptr.checked_add(alloc_bytes as u32).is_none())
                    {
                        return E_INVALIDARG as u64;
                    }
                    let owned = if sys_ptr == 0 && !is_rt && !is_ds {
                        match Low32::new(alloc_bytes) {
                            Ok(mem) => Some(mem),
                            Err(hr) => return hr as u64,
                        }
                    } else {
                        None
                    };
                    subs.push(SubResource {
                        cpu_va: owned.as_ref().map_or(sys_ptr, |mem| mem.va),
                        owned,
                        frame: FrameAllocation::default(),
                        width: w,
                        height: h,
                        pitch,
                        slice_pitch: slice,
                        byte_size: alloc_bytes,
                    });
                }

                let hres = alloc_handle();
                if let Some(dev) = st.devices.get_mut(&hdev) {
                    dev.resources.insert(
                        hres,
                        D3dResource {
                            can_present: is_rt
                                && !is_ds
                                && !is_cube
                                && !is_buffer
                                && flags & (0x8000 | 0x40000) == 0
                                && matches!(fmt, 21 | 22)
                                && multisample == 0
                                && subs.len() == 1
                                && subs[0].cpu_va == 0,
                            format: fmt,
                            subs,
                            gl_tex: 0,
                            gl_buf: 0,
                            gl_rbo: 0,
                            dirty: true,
                            is_rt,
                            is_cube,
                        },
                    );
                }
                unsafe {
                    ptr::copy_nonoverlapping(hres.to_le_bytes().as_ptr(), p.add(44), 4);
                }
                S_OK
            }
            // 41: Flush. Rendering is immediate in Mesa. No WDDM command
            // buffers are queued by this driver.
            41 => {
                let Some(gl) = st.gl.as_ref() else {
                    return E_FAIL as u64;
                };
                unsafe {
                    (gl.flush)();
                    if (gl.get_error)() == 0 { S_OK } else { E_FAIL }
                }
            }
            // 42: CreateVertexShaderFunc
            42 => {
                let p = a1 as *mut u32;
                let code = a2 as *const u32;
                if p.is_null() {
                    return E_INVALIDARG as u64;
                }
                let dwords = (unsafe { *p } as usize) / 4;
                let mut words = Vec::with_capacity(dwords);
                if !code.is_null() {
                    for i in 0..dwords {
                        words.push(unsafe { *code.add(i) });
                    }
                }
                let h = alloc_handle();
                if let Some(dev) = st.devices.get_mut(&hdev)
                    && let Ok(cs) = compile_d3d9_shader(&words)
                {
                    dev.vshaders.insert(h, cs);
                }
                unsafe { *p.add(1) = h };
                S_OK
            }
            // 43: DeleteVertexShaderFunc
            43 => {
                if let Some(dev) = st.devices.get_mut(&hdev) {
                    dev.vshaders.remove(&a1);
                }
                S_OK
            }
            // 44: SetVertexShaderFunc
            44 => {
                if let Some(dev) = st.devices.get_mut(&hdev) {
                    dev.cur_vs = a1;
                }
                S_OK
            }
            // 45: CreateVertexShaderDecl
            45 => {
                let p = a1 as *mut u32;
                let elems_ptr = a2 as *const u8;
                if p.is_null() {
                    return E_INVALIDARG as u64;
                }
                let count = unsafe { *p } as usize;
                let mut elems = Vec::with_capacity(count);
                if !elems_ptr.is_null() {
                    for i in 0..count {
                        let ep = unsafe { elems_ptr.add(i * 8) };
                        elems.push(unsafe {
                            VertexElem {
                                stream: u16::from_le_bytes([*ep, *ep.add(1)]),
                                offset: u16::from_le_bytes([*ep.add(2), *ep.add(3)]),
                                ty: *ep.add(4),
                                usage: *ep.add(6),
                                usage_idx: *ep.add(7),
                            }
                        });
                    }
                }
                let h = alloc_handle();
                if let Some(dev) = st.devices.get_mut(&hdev) {
                    dev.decls.insert(h, elems);
                }
                unsafe { *p.add(1) = h };
                S_OK
            }
            // 46: DeleteVertexShaderDecl
            46 => {
                if let Some(dev) = st.devices.get_mut(&hdev) {
                    dev.decls.remove(&a1);
                }
                S_OK
            }
            // 47: SetVertexShaderDecl
            47 => {
                if let Some(dev) = st.devices.get_mut(&hdev) {
                    dev.cur_decl = a1;
                }
                S_OK
            }
            // 48: SetVertexShaderConstI
            48 => {
                let p = a1 as *const u32;
                let vals = a2 as *const i32;
                if !p.is_null()
                    && !vals.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    let reg = unsafe { *p } as usize;
                    let cnt = unsafe { *p.add(1) } as usize;
                    for i in 0..cnt {
                        if reg + i < 16 {
                            unsafe {
                                dev.vs_const_i[reg + i] = [
                                    *vals.add(i * 4),
                                    *vals.add(i * 4 + 1),
                                    *vals.add(i * 4 + 2),
                                    *vals.add(i * 4 + 3),
                                ];
                            }
                        }
                    }
                }
                S_OK
            }
            // 49: SetVertexShaderConstB
            49 => {
                let p = a1 as *const u32;
                let vals = a2 as *const i32;
                if !p.is_null()
                    && !vals.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    let reg = unsafe { *p } as usize;
                    let cnt = unsafe { *p.add(1) } as usize;
                    for i in 0..cnt {
                        if reg + i < 16 {
                            dev.vs_const_b[reg + i] = i32::from(unsafe { *vals.add(i) } != 0);
                        }
                    }
                }
                S_OK
            }
            // 50: SetScissorRect
            50 => {
                let p = a1 as *const i32;
                if !p.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    dev.scissor = unsafe { (*p, *p.add(1), *p.add(2), *p.add(3)) };
                }
                S_OK
            }
            // 51: SetStreamSource
            51 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    let stream = unsafe { *p } as usize;
                    if stream < dev.streams.len() {
                        dev.streams[stream] = StreamBinding {
                            h_vb: unsafe { *p.add(1) },
                            offset: unsafe { *p.add(2) },
                            stride: unsafe { *p.add(3) },
                            um_ptr: 0,
                        };
                    }
                }
                S_OK
            }
            // 55: Blt(hDev, D3DDDIARG_BLT*) — GPU FBO blit between render targets
            55 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && ensure_gl(st).is_some()
                    && let (Some(gl), Some(dev)) = (st.gl.as_mut(), st.devices.get_mut(&hdev))
                {
                    let h_src = unsafe { *p };
                    let sl = unsafe { *p.add(2) } as i32;
                    let st_y = unsafe { *p.add(3) } as i32;
                    let sr = unsafe { *p.add(4) } as i32;
                    let sb = unsafe { *p.add(5) } as i32;
                    let h_dst = unsafe { *p.add(6) };
                    let dl = unsafe { *p.add(8) } as i32;
                    let dt = unsafe { *p.add(9) } as i32;
                    let dr = unsafe { *p.add(10) } as i32;
                    let db = unsafe { *p.add(11) } as i32;
                    let src_info = dev.resources.get_mut(&h_src).map(|r| {
                        sync_gl_texture(gl, r);
                        (r.gl_tex, r.subs.first().map_or(1, |s| s.height as i32))
                    });
                    let dst_info = dev.resources.get_mut(&h_dst).map(|r| {
                        r.is_rt = true;
                        sync_gl_texture(gl, r);
                        (r.gl_tex, r.subs.first().map_or(1, |s| s.height as i32))
                    });
                    if let (Some((stex, sh)), Some((dtex, dh))) = (src_info, dst_info)
                        && stex != 0
                        && dtex != 0
                    {
                        unsafe {
                            (gl.bind_fbo)(GL_READ_FRAMEBUFFER, gl.read_fbo);
                            (gl.fbo_tex_2d)(
                                GL_READ_FRAMEBUFFER,
                                GL_COLOR_ATTACHMENT0,
                                GL_TEXTURE_2D,
                                stex,
                                0,
                            );
                            (gl.bind_fbo)(GL_DRAW_FRAMEBUFFER, gl.work_fbo);
                            (gl.fbo_tex_2d)(
                                GL_DRAW_FRAMEBUFFER,
                                GL_COLOR_ATTACHMENT0,
                                GL_TEXTURE_2D,
                                dtex,
                                0,
                            );
                            (gl.disable)(GL_SCISSOR_TEST);
                            (gl.blit_fbo)(
                                sl,
                                st_y,
                                sr,
                                sb,
                                dl,
                                dt,
                                dr,
                                db,
                                GL_COLOR_BUFFER_BIT,
                                GL_LINEAR as u32,
                            );
                            let _ = (sh, dh);
                        }
                    }
                }
                S_OK
            }
            // CreateQuery / DestroyQuery / IssueQuery / GetQueryData.
            58..=61 => {
                let (Some(gl), Some(dev)) = (st.gl.as_mut(), st.devices.get_mut(&hdev)) else {
                    return E_FAIL as u64;
                };
                if slot == 59 {
                    let Some(query) = dev.queries.remove(&a1) else {
                        return E_INVALIDARG as u64;
                    };
                    query.destroy(gl);
                    return S_OK as u64;
                }
                if a1 < 0x10000 || a1.checked_add(8).is_none() {
                    return E_INVALIDARG as u64;
                }
                let p = a1 as *mut u32;
                let key = unsafe { ptr::read_unaligned(p) };
                if slot == 58 {
                    let query = match GpuQuery::create(gl, key) {
                        Ok(query) => query,
                        Err(hr) => return hr as u64,
                    };
                    let handle = alloc_handle();
                    dev.queries.insert(handle, query);
                    unsafe { ptr::write_unaligned(p.add(1), handle) };
                    return S_OK as u64;
                }
                let Some(query) = dev.queries.get_mut(&key) else {
                    return E_INVALIDARG as u64;
                };
                let arg = unsafe { ptr::read_unaligned(p.add(1)) };
                if slot == 60 {
                    return query.issue(gl, hdev, arg) as u64;
                }
                let value = match query.data(gl) {
                    Ok(value) => value,
                    Err(hr) => return hr as u64,
                };
                if arg != 0 {
                    if arg < 0x10000 || arg.checked_add(8).is_none() {
                        return E_INVALIDARG as u64;
                    }
                    unsafe {
                        if matches!(query.kind, 10 | 12) {
                            ptr::write_unaligned(arg as *mut u64, value);
                        } else {
                            ptr::write_unaligned(arg as *mut u32, value as u32);
                        }
                    }
                }
                S_OK
            }
            // 62: SetRenderTarget
            62 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    let idx = unsafe { *p } as usize;
                    if idx < 4 {
                        dev.rt_handles[idx] = unsafe { *p.add(1) };
                    }
                }
                S_OK
            }
            // 63: SetDepthStencil
            63 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    dev.ds_handle = unsafe { *p };
                }
                S_OK
            }
            // 64: GenerateMipSubLevels
            64 => {
                let p = a1 as *const u32;
                if !p.is_null()
                    && let (Some(gl), Some(dev)) = (st.gl.as_ref(), st.devices.get_mut(&hdev))
                    && let Some(res) = dev.resources.get_mut(unsafe { &*p })
                    && res.gl_tex != 0
                {
                    let tgt = if res.is_cube {
                        GL_TEXTURE_CUBE_MAP
                    } else {
                        GL_TEXTURE_2D
                    };
                    unsafe {
                        (gl.bind_texture)(tgt, res.gl_tex);
                        (gl.gen_mipmap)(tgt);
                    }
                }
                S_OK
            }
            // 65: SetPixelShaderConstI
            65 => {
                let p = a1 as *const u32;
                let vals = a2 as *const i32;
                if !p.is_null()
                    && !vals.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    let reg = unsafe { *p } as usize;
                    let cnt = unsafe { *p.add(1) } as usize;
                    for i in 0..cnt {
                        if reg + i < 16 {
                            unsafe {
                                dev.ps_const_i[reg + i] = [
                                    *vals.add(i * 4),
                                    *vals.add(i * 4 + 1),
                                    *vals.add(i * 4 + 2),
                                    *vals.add(i * 4 + 3),
                                ];
                            }
                        }
                    }
                }
                S_OK
            }
            // 66: SetPixelShaderConstB
            66 => {
                let p = a1 as *const u32;
                let vals = a2 as *const i32;
                if !p.is_null()
                    && !vals.is_null()
                    && let Some(dev) = st.devices.get_mut(&hdev)
                {
                    let reg = unsafe { *p } as usize;
                    let cnt = unsafe { *p.add(1) } as usize;
                    for i in 0..cnt {
                        if reg + i < 16 {
                            dev.ps_const_b[reg + i] = i32::from(unsafe { *vals.add(i) } != 0);
                        }
                    }
                }
                S_OK
            }
            // 67: CreatePixelShader
            67 => {
                let p = a1 as *mut u32;
                let code = a2 as *const u32;
                if p.is_null() {
                    return E_INVALIDARG as u64;
                }
                let dwords = (unsafe { *p } as usize) / 4;
                let mut words = Vec::with_capacity(dwords);
                if !code.is_null() {
                    for i in 0..dwords {
                        words.push(unsafe { *code.add(i) });
                    }
                }
                let h = alloc_handle();
                if let Some(dev) = st.devices.get_mut(&hdev)
                    && let Ok(cs) = compile_d3d9_shader(&words)
                {
                    dev.pshaders.insert(h, cs);
                }
                unsafe { *p.add(1) = h };
                S_OK
            }
            // 68: DeletePixelShader
            68 => {
                if let Some(dev) = st.devices.get_mut(&hdev) {
                    dev.pshaders.remove(&a1);
                }
                S_OK
            }
            _ => E_NOTIMPL,
        };
        hr as u64
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Cb::*;

    const DEVICE_LOST: u32 = 0x8876_0868;
    const FRAME: [u32; 4] = [0xffbb_1122, 0xbb00_1122, 0x0102_0304, 0xff77_8899];

    // Inspect x86 packets directly so a mistaken native pointer width or
    // nested array offset cannot pass by round-tripping through the encoder.
    struct Trace {
        calls: Vec<Cb>,
        fail: Option<Cb>,
        zero: Option<Cb>,
        mapped: Low32,
    }

    impl Trace {
        fn new() -> Self {
            Self {
                calls: vec![],
                fail: None,
                zero: None,
                mapped: Low32::new(16).unwrap(),
            }
        }
    }

    impl Runtime32 for Trace {
        fn invoke(&mut self, cb: Cb, packet: u32) -> u32 {
            self.calls.push(cb);
            if self.fail == Some(cb) {
                return DEVICE_LOST;
            }
            let words = unsafe { core::slice::from_raw_parts_mut(packet as *mut u32, 75) };
            match cb {
                CreateContext => {
                    assert_eq!(&words[..6], &[0, 1, 0, 0, 0, 0]);
                    if self.zero != Some(cb) {
                        words[5] = 33;
                    }
                }
                Allocate => {
                    assert_eq!(&words[..6], &[0, 0, 0, 0, 1, packet + 24]);
                    assert_eq!(&words[6..12], &[0, 0, packet + 48, 20, 0, 0]);
                    assert_eq!(&words[12..17], &[0x4742_414c, 16, 2, 2, 8]);
                    if self.zero != Some(cb) {
                        words[6] = 44;
                    }
                }
                Lock => {
                    assert_eq!(&words[..8], &[44, 0, 0, 0, 0, 0x12, 0, 0]);
                    if self.zero != Some(cb) {
                        words[4] = self.mapped.va;
                    }
                }
                Unlock => assert_eq!(&words[..3], &[1, packet + 8, 44]),
                Present => {
                    assert_eq!(&words[..3], &[44, 0, 33]);
                    assert!(words[3..].iter().all(|&v| v == 0));
                    assert_eq!(unsafe { *(self.mapped.va as *const [u32; 4]) }, FRAME);
                }
                Deallocate => assert_eq!(&words[..4], &[0, 1, packet + 12, 44]),
                DestroyContext => assert_eq!(words[0], 33),
            }
            S_OK
        }
    }

    #[test]
    fn invalid_device_and_missing_argument_packets_do_not_dispatch() {
        let one_word = [0x77];
        let missing = [0x77, 0];
        unsafe {
            assert_eq!(umd_device_cb_32(91, one_word.as_ptr()), E_INVALIDARG as u64);
            assert_eq!(umd_device_cb_32(40, missing.as_ptr()), E_INVALIDARG as u64);
            assert_eq!(umd_device_cb_32(58, missing.as_ptr()), E_INVALIDARG as u64);
            assert_eq!(
                umd_create_device_32(missing.as_ptr(), |_, _, _| unreachable!()),
                E_INVALIDARG as u64
            );
        }
    }

    #[test]
    #[ignore = "requires Linux Mesa with surfaceless EGL"]
    fn mesa_readback_and_queries() {
        let mut gl = GlBackend::init().expect("Mesa GL context");
        let mut texture = 0;
        unsafe {
            let _current = gl.acquire().unwrap();
            (gl.gen_textures)(1, &mut texture);
            (gl.bind_texture)(GL_TEXTURE_2D, texture);
            (gl.tex_image_2d)(
                GL_TEXTURE_2D,
                0,
                GL_RGBA8 as i32,
                2,
                2,
                0,
                GL_BGRA,
                GL_UNSIGNED_BYTE,
                ptr::null(),
            );
            (gl.bind_fbo)(GL_FRAMEBUFFER, gl.work_fbo);
            (gl.fbo_tex_2d)(
                GL_FRAMEBUFFER,
                GL_COLOR_ATTACHMENT0,
                GL_TEXTURE_2D,
                texture,
                0,
            );
            assert_eq!((gl.check_fbo)(GL_FRAMEBUFFER), GL_FRAMEBUFFER_COMPLETE);
            (gl.enable)(GL_SCISSOR_TEST);
            for (index, value) in FRAME.into_iter().enumerate() {
                let channel = |shift: u32| ((value >> shift) & 0xff) as f32 / 255.0;
                (gl.scissor)(index as i32 % 2, index as i32 / 2, 1, 1);
                (gl.clear_color)(channel(16), channel(8), channel(0), channel(24));
                (gl.clear)(GL_COLOR_BUFFER_BIT);
            }
            (gl.disable)(GL_SCISSOR_TEST);
        }
        let layout = BlitLayout::new(2, 2).unwrap();
        let mut pixels = vec![];
        gl.read_back(texture, layout, &mut pixels).unwrap();
        assert_eq!(pixels, FRAME);
        let mut presenter = Presenter::open(Trace::new()).unwrap();
        let mut staging = FrameAllocation::default();
        presenter.submit(&mut staging, layout, &pixels).unwrap();
        presenter.free(&mut staging).unwrap();
        presenter.close().unwrap();

        let _current = gl.acquire().unwrap();
        assert!(matches!(GpuQuery::create(&gl, 7), Err(E_NOTIMPL)));
        for kind in 8..=12 {
            let mut query = GpuQuery::create(&gl, kind).unwrap();
            assert_eq!(query.data(&gl), Err(S_FALSE));
            if matches!(kind, 9 | 11) {
                assert_eq!(query.issue(&mut gl, 1, 2), E_INVALIDARG);
                assert_eq!(query.issue(&mut gl, 1, 1), S_OK);
                assert_eq!(query.data(&gl), Err(S_FALSE));
            } else {
                assert_eq!(query.issue(&mut gl, 1, 1), E_INVALIDARG);
            }
            assert_eq!(query.issue(&mut gl, 1, 2), S_OK);
            unsafe { (gl.flush)() };
            let mut result = query.data(&gl);
            for _ in 0..100 {
                if result != Err(S_FALSE) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
                result = query.data(&gl);
            }
            match kind {
                8 => assert_eq!(result, Ok(1)),
                9 | 11 => assert_eq!(result, Ok(0)),
                10 => assert!(result.unwrap() > 0),
                12 => assert_eq!(result, Ok(1_000_000_000)),
                _ => unreachable!(),
            }
            query.destroy(&mut gl);
        }
        assert!(gl.occlusion_owner.is_none());
        unsafe {
            (gl.delete_textures)(1, &texture);
            assert_eq!((gl.get_error)(), 0);
        }
    }

    #[test]
    fn blit_reuses_allocation_and_releases_in_order() {
        let mut presenter = Presenter::open(Trace::new()).unwrap();
        let mut frame = FrameAllocation::default();
        let layout = BlitLayout::new(2, 2).unwrap();
        presenter.submit(&mut frame, layout, &FRAME).unwrap();
        assert_eq!(
            presenter.submit(&mut frame, BlitLayout::new(4, 1).unwrap(), &FRAME),
            Err(E_INVALIDARG)
        );
        presenter.submit(&mut frame, layout, &FRAME).unwrap();
        assert_eq!(presenter.accepted, 2);
        presenter.free(&mut frame).unwrap();
        presenter.free(&mut frame).unwrap();
        presenter.close().unwrap();
        presenter.close().unwrap();
        assert_eq!(
            presenter.runtime.calls,
            [
                CreateContext,
                Allocate,
                Lock,
                Unlock,
                Present,
                Lock,
                Unlock,
                Present,
                Deallocate,
                DestroyContext
            ]
        );
    }

    #[test]
    fn rejected_callbacks_never_advance_the_frame_count() {
        for fail in [CreateContext, Allocate, Lock, Unlock, Present] {
            let mut trace = Trace::new();
            trace.fail = Some(fail);
            let open = Presenter::open(trace);
            if fail == CreateContext {
                assert!(matches!(open, Err(DEVICE_LOST)));
                continue;
            }
            let mut presenter = open.unwrap();
            let mut frame = FrameAllocation::default();
            let layout = BlitLayout::new(2, 2).unwrap();
            assert_eq!(
                presenter.submit(&mut frame, layout, &FRAME),
                Err(DEVICE_LOST)
            );
            assert_eq!(presenter.accepted, 0);
            assert_eq!(presenter.runtime.calls.last(), Some(&fail));
            assert_eq!(frame.locked, fail == Unlock);
            if fail == Unlock {
                assert_eq!(presenter.free(&mut frame), Err(DEVICE_LOST));
                assert!(!presenter.runtime.calls.contains(&Deallocate));
            }
            presenter.runtime.fail = None;
            presenter.free(&mut frame).unwrap();
            presenter.close().unwrap();
            assert_eq!(frame.handle, 0);
            assert!(!frame.locked);
        }
    }

    #[test]
    fn successful_callbacks_still_require_handles_and_a_mapping() {
        for zero in [CreateContext, Allocate, Lock] {
            let mut trace = Trace::new();
            trace.zero = Some(zero);
            let open = Presenter::open(trace);
            if zero == CreateContext {
                assert!(matches!(open, Err(E_FAIL)));
                continue;
            }
            let mut presenter = open.unwrap();
            let mut frame = FrameAllocation::default();
            assert_eq!(
                presenter.submit(&mut frame, BlitLayout::new(2, 2).unwrap(), &FRAME),
                Err(E_FAIL)
            );
            assert_eq!(presenter.runtime.calls.contains(&Unlock), zero == Lock);
            assert!(!presenter.runtime.calls.contains(&Present));
            assert_eq!(presenter.accepted, 0);
            presenter.free(&mut frame).unwrap();
            presenter.close().unwrap();
        }
    }

    #[test]
    fn failed_releases_remain_owned_and_retryable() {
        let mut presenter = Presenter::open(Trace::new()).unwrap();
        let mut frame = FrameAllocation::default();
        presenter
            .submit(&mut frame, BlitLayout::new(2, 2).unwrap(), &FRAME)
            .unwrap();
        presenter.runtime.fail = Some(Deallocate);
        assert_eq!(presenter.free(&mut frame), Err(DEVICE_LOST));
        assert_eq!(frame.handle, 44);
        presenter.runtime.fail = Some(DestroyContext);
        presenter.free(&mut frame).unwrap();
        assert_eq!(presenter.close(), Err(DEVICE_LOST));
        assert_eq!(presenter.context, 33);
        presenter.runtime.fail = None;
        presenter.close().unwrap();
        assert_eq!(presenter.context, 0);
    }

    #[test]
    fn invalid_frames_and_callback_targets_fail_before_submission() {
        assert!(D3d9Runtime::new(0, [0; 16]).is_err());
        assert!(D3d9Runtime::new(1, [1; 16]).is_err());
        assert_eq!(BlitLayout::new(0, 1), Err(E_INVALIDARG));
        assert_eq!(BlitLayout::new(1, u32::MAX), Err(E_INVALIDARG));
        assert_eq!(BlitLayout::new(16384, 16384).unwrap().bytes, 1 << 30);
        let mut presenter = Presenter::open(Trace::new()).unwrap();
        let mut frame = FrameAllocation::default();
        let layout = BlitLayout::new(2, 2).unwrap();
        assert_eq!(
            presenter.submit(&mut frame, layout, &FRAME[..3]),
            Err(E_INVALIDARG)
        );
        assert_eq!(presenter.runtime.calls, [CreateContext]);
        presenter.close().unwrap();
    }
}
